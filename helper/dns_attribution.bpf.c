// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/bpf.h>
#include <linux/in6.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define MAX_PACKET 4096

struct task_struct {
    struct task_struct *group_leader;
    int tgid;
    char comm[16];
} __attribute__((preserve_access_index));

struct ns_common { unsigned int inum; } __attribute__((preserve_access_index));
struct net { struct ns_common ns; } __attribute__((preserve_access_index));
typedef struct { struct net *net; } possible_net_t;
struct sock_common {
    possible_net_t skc_net;
    __u32 skc_daddr;
    __u32 skc_rcv_saddr;
    __u16 skc_dport;
    __u16 skc_num;
    __u16 skc_family;
    struct in6_addr skc_v6_daddr;
    struct in6_addr skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));
struct sock {
    struct sock_common __sk_common;
    __u16 sk_protocol;
} __attribute__((preserve_access_index));
struct sk_buff {
    struct sock *sk;
    unsigned char *head;
    unsigned int tail;
    __u16 network_header;
} __attribute__((preserve_access_index));

struct attribution_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 length;
    char comm[16];
    __u8 packet[MAX_PACKET];
};

struct tcp_attribution_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u16 family;
    __u16 client_port;
    __u8 snapshot;
    __u8 reserved[7];
    char comm[16];
    __u8 client[16];
    __u8 server[16];
};

struct socket { struct sock *sk; } __attribute__((preserve_access_index));
struct file;
struct bpf_iter_meta;
struct bpf_iter__task_file {
    union { struct bpf_iter_meta *meta; };
    union { struct task_struct *task; };
    __u32 fd;
    union { struct file *file; };
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} capture_netns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, __u64);
} tcp_send_starts SEC(".maps");

static __always_inline int is_dns_tcp(struct sock *sk)
{
    const __u32 zero = 0;
    const __u32 *netns = bpf_map_lookup_elem(&capture_netns, &zero);
    return sk && netns && *netns &&
        BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum) == *netns &&
        BPF_CORE_READ(sk, sk_protocol) == 6 &&
        bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport)) == 53;
}

static __always_inline int record_tcp(struct sock *sk, struct task_struct *task, int snapshot,
                                      __u64 timestamp)
{
    if (!task || !is_dns_tcp(sk))
        return 0;
    const __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    const __u16 port = BPF_CORE_READ(sk, __sk_common.skc_num);
    if ((family != 2 && family != 10) || !port)
        return 0;
    struct tcp_attribution_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return 0;
    __builtin_memset(event, 0, sizeof(*event));
    event->timestamp_ns = timestamp;
    event->pid = BPF_CORE_READ(task, group_leader, tgid);
    event->family = family;
    event->client_port = port;
    event->snapshot = snapshot;
    if (BPF_CORE_READ_INTO(&event->comm, task, group_leader, comm)) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }
    if (family == 2) {
        __u32 client, server;
        if (BPF_CORE_READ_INTO(&client, sk, __sk_common.skc_rcv_saddr) ||
            BPF_CORE_READ_INTO(&server, sk, __sk_common.skc_daddr)) {
            bpf_ringbuf_discard(event, 0);
            return 0;
        }
        __builtin_memcpy(event->client, &client, sizeof client);
        __builtin_memcpy(event->server, &server, sizeof server);
    } else {
        if (BPF_CORE_READ_INTO(&event->client, sk, __sk_common.skc_v6_rcv_saddr) ||
            BPF_CORE_READ_INTO(&event->server, sk, __sk_common.skc_v6_daddr)) {
            bpf_ringbuf_discard(event, 0);
            return 0;
        }
    }
    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("fentry/tcp_sendmsg")
int trace_tcp_send(__u64 *ctx)
{
    if (is_dns_tcp((void *)ctx[0])) {
        const __u64 task = bpf_get_current_pid_tgid();
        const __u64 timestamp = bpf_ktime_get_ns();
        bpf_map_update_elem(&tcp_send_starts, &task, &timestamp, BPF_ANY);
    }
    return 0;
}

SEC("fexit/tcp_sendmsg")
int trace_tcp_send_return(__u64 *ctx)
{
    const __u64 task = bpf_get_current_pid_tgid();
    const __u64 *start = bpf_map_lookup_elem(&tcp_send_starts, &task);
    if (start) {
        const __u64 timestamp = *start;
        bpf_map_delete_elem(&tcp_send_starts, &task);
        if ((__s64)ctx[3] > 0)
            return record_tcp((void *)ctx[0], (void *)bpf_get_current_task(), 0, timestamp);
    }
    return 0;
}

SEC("iter/task_file")
int snapshot_tcp_sockets(struct bpf_iter__task_file *ctx)
{
    if (!ctx->task || !ctx->file)
        return 0;
    struct socket *socket = bpf_sock_from_file(ctx->file);
    if (socket)
        return record_tcp(socket->sk, ctx->task, 1, bpf_ktime_get_ns());
    return 0;
}

static __always_inline int record_udp(struct sk_buff *skb, int ipv6)
{
    struct sock *sk = BPF_CORE_READ(skb, sk);
    if (!sk || BPF_CORE_READ(sk, sk_protocol) != 17)
        return 0;
    const __u32 zero = 0;
    const __u32 *netns = bpf_map_lookup_elem(&capture_netns, &zero);
    if (!netns || !*netns || BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum) != *netns)
        return 0;
    const __u32 offset = BPF_CORE_READ(skb, network_header);
    const __u32 tail = BPF_CORE_READ(skb, tail);
    const unsigned char *head = BPF_CORE_READ(skb, head);
    const unsigned int header = ipv6 ? 40 : 20;
    unsigned char ip_udp[48];
    if (tail < offset + header + 8 || !head ||
        bpf_probe_read_kernel(ip_udp, header + 8, head + offset))
        return 0;
    if ((ipv6 ? ip_udp[0] >> 4 != 6 || ip_udp[6] != 17
              : ip_udp[0] != 0x45 || ip_udp[9] != 17) ||
        ip_udp[header + 2] != 0 || ip_udp[header + 3] != 53)
        return 0;
    const __u32 udp_length = ((__u32)ip_udp[header + 4] << 8) + ip_udp[header + 5];
    const __u64 length = header + udp_length;
    if (length < header + 8 + 12 || length > MAX_PACKET || length > tail - offset)
        return 0;
    struct attribution_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return 0;
    event->timestamp_ns = bpf_ktime_get_ns();
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->length = length;
    struct task_struct *task = (void *)bpf_get_current_task();
    if (BPF_CORE_READ_INTO(&event->comm, task, group_leader, comm) ||
        bpf_probe_read_kernel(event->packet, length, head + offset)) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }
    // IP length fields are filled by the output path after these hooks.
    if (ipv6) {
        event->packet[4] = udp_length >> 8;
        event->packet[5] = udp_length;
    } else {
        event->packet[2] = length >> 8;
        event->packet[3] = length;
    }
    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("fentry/ip_send_skb")
int trace_ipv4(__u64 *ctx)
{
    return record_udp((void *)ctx[1], 0);
}

SEC("fentry/ip6_send_skb")
int trace_ipv6(__u64 *ctx)
{
    return record_udp((void *)ctx[0], 1);
}

char LICENSE[] SEC("license") = "GPL";
