// SPDX-License-Identifier: GPL-2.0-or-later
// Process Bandwidth kernel side: counts IP-level bytes per socket, interface and remote
// address, and records which process last used each socket. Nothing is copied to userspace
// except these counters; packet contents are never read beyond the IP addresses.
#include <linux/bpf.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define PF_KTHREAD 0x00200000
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define LOOPBACK_IFINDEX 1

struct task_struct {
    unsigned int flags;
    struct task_struct *group_leader;
    char comm[16];
    __u64 start_boottime;
} __attribute__((preserve_access_index));

struct ns_common { unsigned int inum; } __attribute__((preserve_access_index));
struct net { struct ns_common ns; } __attribute__((preserve_access_index));
typedef struct { struct net *net; } possible_net_t;
struct sock_common { possible_net_t skc_net; } __attribute__((preserve_access_index));
struct sock { struct sock_common __sk_common; } __attribute__((preserve_access_index));

// Keep these layouts in sync with helper/bandwidth.cpp.
struct flow_key {
    __u64 cookie;
    __u32 ifindex;
    __u32 family;
    __u8 remote[16];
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
    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        key.family = 4;
        if (bpf_skb_load_bytes(skb, egress ? 16 : 12, key.remote, 4))
            return;
    } else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        key.family = 6;
        if (bpf_skb_load_bytes(skb, egress ? 24 : 8, key.remote, 16))
            return;
    } else {
        return;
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
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    value.pid = pid;
    value.uid = (__u32)bpf_get_current_uid_gid();
    value.start = BPF_CORE_READ(leader, start_boottime);
    value.netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
    BPF_CORE_READ_INTO(&value.comm, leader, comm);
    bpf_map_update_elem(&owners, &cookie, &value, BPF_ANY);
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
STAMP(udp_sendmsg)
STAMP(udp_recvmsg)
STAMP(udpv6_sendmsg)
STAMP(udpv6_recvmsg)

char LICENSE[] SEC("license") = "GPL";
