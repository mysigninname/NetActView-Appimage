// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/bpf.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#define MAX_PACKET 4096

struct task_struct {
    struct task_struct *group_leader;
    char comm[16];
} __attribute__((preserve_access_index));

struct ns_common { unsigned int inum; } __attribute__((preserve_access_index));
struct net { struct ns_common ns; } __attribute__((preserve_access_index));
typedef struct { struct net *net; } possible_net_t;
struct sock_common {
    possible_net_t skc_net;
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
