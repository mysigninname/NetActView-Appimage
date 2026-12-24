// SPDX-License-Identifier: GPL-2.0-or-later
// Process Bandwidth kernel side: counts IP-level bytes per socket, interface and remote
// address and ports, and records which process last used each socket. Nothing is copied to
// userspace except these counters; packet contents are never read beyond the IP and port fields.
#include <linux/bpf.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define PF_KTHREAD 0x00200000
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define LOOPBACK_IFINDEX 1
#define IPPROTO_TCP_ 6
#define IPPROTO_UDP_ 17
#define MAX_PID_LEVELS 8

struct ns_common { unsigned int inum; } __attribute__((preserve_access_index));
struct pid_namespace { struct ns_common ns; } __attribute__((preserve_access_index));
struct upid { int nr; struct pid_namespace *ns; } __attribute__((preserve_access_index));
struct pid { unsigned int level; struct upid numbers[1]; } __attribute__((preserve_access_index));
typedef struct { unsigned int val; } kuid_t;
struct cred { kuid_t uid; } __attribute__((preserve_access_index));

struct task_struct {
    unsigned int flags;
    int tgid;
    struct task_struct *group_leader;
    struct pid *thread_pid;
    const struct cred *cred;
    char comm[16];
    __u64 start_boottime;
} __attribute__((preserve_access_index));

struct net { struct ns_common ns; } __attribute__((preserve_access_index));
typedef struct { struct net *net; } possible_net_t;
struct sock_common { possible_net_t skc_net; } __attribute__((preserve_access_index));
struct sock { struct sock_common __sk_common; } __attribute__((preserve_access_index));
struct socket { struct sock *sk; } __attribute__((preserve_access_index));
struct file;
struct bpf_iter_meta;

struct bpf_iter__task_file {
    union { struct bpf_iter_meta *meta; };
    union { struct task_struct *task; };
    __u32 fd;
    union { struct file *file; };
};

// Keep these layouts in sync with helper/bandwidth.cpp. Ports are in host byte order;
// they are zero for protocols other than TCP and UDP.
struct flow_key {
    __u64 cookie;
    __u32 ifindex;
    __u8 family;
    __u8 protocol;
    __u16 local_port;
    __u16 remote_port;
    __u16 reserved;
    __u8 remote[16];
    __u32 reserved2;
};

struct flow_value {
    __u64 sent;
    __u64 received;
};

struct owner {
    __u32 pid;
    __u32 uid;
    __u64 start;
    __u32 netns;
    char comm[16];
    __u32 reserved;
};

struct config {
    __u32 ifindex; // 0: every interface except loopback
    __u32 reserved;
    __u64 pidns_dev; // PID namespace of the monitor, so PIDs match its /proc
    __u64 pidns_ino;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_value);
} flows SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct owner);
} owners SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} settings SEC(".maps");

// Bytes that could not be counted because the flow table was full.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} lost SEC(".maps");

static __always_inline void account(struct __sk_buff *skb, int egress)
{
    if (!skb->sk)
        return;
    const __u32 zero = 0;
    const struct config *config = bpf_map_lookup_elem(&settings, &zero);
    if (!config)
        return;
    const __u32 ifindex = skb->ifindex;
    if (config->ifindex ? ifindex != config->ifindex : ifindex == LOOPBACK_IFINDEX)
        return;
    struct flow_key key = {};
    __u32 transport = 0;
    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        __u8 header[10];
        key.family = 4;
        if (bpf_skb_load_bytes(skb, 0, header, sizeof header) ||
            bpf_skb_load_bytes(skb, egress ? 16 : 12, key.remote, 4))
            return;
        key.protocol = header[9];
        // Only the first fragment carries ports.
        if (!((header[6] & 0x1f) | header[7]))
            transport = (header[0] & 0x0f) * 4;
    } else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        __u8 next;
        key.family = 6;
        if (bpf_skb_load_bytes(skb, 6, &next, 1) ||
            bpf_skb_load_bytes(skb, egress ? 24 : 8, key.remote, 16))
            return;
        key.protocol = next;
        transport = 40; // extension headers are rare; their ports stay zero
    } else {
        return;
    }
    if (transport >= 20 && (key.protocol == IPPROTO_TCP_ || key.protocol == IPPROTO_UDP_)) {
        __u16 ports[2];
        if (bpf_skb_load_bytes(skb, transport, ports, sizeof ports) == 0) {
            key.local_port = bpf_ntohs(egress ? ports[0] : ports[1]);
            key.remote_port = bpf_ntohs(egress ? ports[1] : ports[0]);
        }
    }
    key.cookie = bpf_get_socket_cookie(skb);
    key.ifindex = ifindex;
    const __u64 length = skb->len;
    struct flow_value *value = bpf_map_lookup_elem(&flows, &key);
    if (!value) {
        struct flow_value initial = {};
        if (bpf_map_update_elem(&flows, &key, &initial, BPF_NOEXIST) &&
            !bpf_map_lookup_elem(&flows, &key)) {
            __u64 *dropped = bpf_map_lookup_elem(&lost, &zero);
            if (dropped)
                __sync_fetch_and_add(dropped, length);
            return;
        }
        value = bpf_map_lookup_elem(&flows, &key);
        if (!value)
            return;
    }
    if (egress)
        __sync_fetch_and_add(&value->sent, length);
    else
        __sync_fetch_and_add(&value->received, length);
}

SEC("cgroup_skb/egress")
int count_egress(struct __sk_buff *skb)
{
    account(skb, 1);
    return 1;
}

SEC("cgroup_skb/ingress")
int count_ingress(struct __sk_buff *skb)
{
    account(skb, 0);
    return 1;
}

static __always_inline void fill_owner(struct owner *value, struct task_struct *task, struct sock *sk, __u32 pid)
{
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    value->pid = pid;
    value->uid = BPF_CORE_READ(task, cred, uid.val);
    value->start = BPF_CORE_READ(leader, start_boottime);
    value->netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
    BPF_CORE_READ_INTO(&value->comm, leader, comm);
}

// Records the process using a socket. Called from system calls, so the current task
// owns the socket; kernel threads are skipped so kernel traffic stays unattributed.
static __always_inline void stamp(struct sock *sk)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    if (BPF_CORE_READ(task, flags) & PF_KTHREAD)
        return;
    const __u32 zero = 0;
    const struct config *config = bpf_map_lookup_elem(&settings, &zero);
    if (!config)
        return;
    __u64 cookie = bpf_get_socket_cookie(sk);
    struct bpf_pidns_info ids = {};
    // Processes outside the monitor's PID namespace keep their global PID.
    const __u32 pid = bpf_get_ns_current_pid_tgid(config->pidns_dev, config->pidns_ino, &ids, sizeof ids)
        ? bpf_get_current_pid_tgid() >> 32 : ids.tgid;
    const struct owner *existing = bpf_map_lookup_elem(&owners, &cookie);
    if (existing && existing->pid == pid)
        return;
    struct owner value = {};
    fill_owner(&value, task, sk, pid);
    bpf_map_update_elem(&owners, &cookie, &value, BPF_ANY);
}

// The process ID of a task's thread group as seen in the monitor's PID namespace, or the
// global ID for processes outside it.
static __always_inline __u32 namespace_pid(struct task_struct *task, __u64 pidns_ino)
{
    struct pid *pid = BPF_CORE_READ(task, group_leader, thread_pid);
    if (!pid)
        return BPF_CORE_READ(task, tgid);
    const unsigned int level = BPF_CORE_READ(pid, level);
    const __u64 base = (__u64)pid + bpf_core_field_offset(struct pid, numbers);
    for (int i = 0; i < MAX_PID_LEVELS; ++i) {
        if (i > level)
            break;
        struct upid entry = {};
        if (bpf_probe_read_kernel(&entry, sizeof entry, (void *)(base + i * sizeof(struct upid))))
            break;
        if (entry.ns && BPF_CORE_READ(entry.ns, ns.inum) == pidns_ino)
            return entry.nr;
    }
    return BPF_CORE_READ(task, tgid);
}

// Run once at start: records the owners of sockets that were opened before monitoring
// began, so their traffic is attributed even if the program does not use them again.
SEC("iter/task_file")
int snapshot_sockets(struct bpf_iter__task_file *ctx)
{
    struct task_struct *task = ctx->task;
    struct file *file = ctx->file;
    if (!task || !file || (BPF_CORE_READ(task, flags) & PF_KTHREAD))
        return 0;
    struct socket *socket = bpf_sock_from_file(file);
    if (!socket)
        return 0;
    struct sock *sk = socket->sk;
    if (!sk)
        return 0;
    const __u32 zero = 0;
    const struct config *config = bpf_map_lookup_elem(&settings, &zero);
    if (!config)
        return 0;
    __u64 cookie = bpf_get_socket_cookie(sk);
    struct owner value = {};
    fill_owner(&value, task, sk, namespace_pid(task, config->pidns_ino));
    // Never replace an owner recorded by a system call since monitoring started.
    bpf_map_update_elem(&owners, &cookie, &value, BPF_NOEXIST);
    return 0;
}

#define STAMP(function)                          \
    SEC("fentry/" #function)                     \
    int stamp_##function(__u64 *ctx)             \
    {                                            \
        stamp((struct sock *)ctx[0]);            \
        return 0;                                \
    }

STAMP(inet_csk_listen_start)
STAMP(inet_csk_accept)
STAMP(tcp_v4_connect)
STAMP(tcp_v6_connect)
STAMP(tcp_sendmsg)
STAMP(tcp_recvmsg)
STAMP(tcp_close)
STAMP(udp_sendmsg)
STAMP(udp_recvmsg)
STAMP(udpv6_sendmsg)
STAMP(udpv6_recvmsg)
STAMP(raw_sendmsg)
STAMP(rawv6_sendmsg)
STAMP(ping_v4_sendmsg)
STAMP(ping_v6_sendmsg)

char LICENSE[] SEC("license") = "GPL";
