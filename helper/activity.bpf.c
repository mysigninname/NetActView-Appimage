// SPDX-License-Identifier: GPL-2.0-or-later
#include "activity_event.h"

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define AF_INET 2
#define AF_INET6 10
#define PF_KTHREAD 0x00200000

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
struct task_struct {
    struct task_struct *group_leader;
    unsigned int flags;
    char comm[16];
} __attribute__((preserve_access_index));
struct msghdr { void *msg_name; } __attribute__((preserve_access_index));

struct config {
    __u32 netns;
    __u32 reserved;
    __u64 pidns_dev;
    __u64 pidns_ino;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} settings SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} lost SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct activity_owner);
} connecting SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u64);
} active_tcp SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} next_tcp_id SEC(".maps");

static __always_inline void count_loss(void)
{
    const __u32 zero = 0;
    __u64 *count = bpf_map_lookup_elem(&lost, &zero);
    if (count)
        __sync_fetch_and_add(count, 1);
}

static __always_inline int in_namespace(struct sock *sk)
{
    const __u32 zero = 0;
    const struct config *config = bpf_map_lookup_elem(&settings, &zero);
    return sk && config && config->netns &&
        BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum) == config->netns;
}

static __always_inline void current_owner(struct activity_owner *owner)
{
    const __u32 zero = 0;
    const struct config *config = bpf_map_lookup_elem(&settings, &zero);
    struct bpf_pidns_info ids = {};
    struct task_struct *task = (void *)bpf_get_current_task();
    if (BPF_CORE_READ(task, flags) & PF_KTHREAD)
        return;
    if (!config || bpf_get_ns_current_pid_tgid(config->pidns_dev, config->pidns_ino,
                                                &ids, sizeof ids))
        return;
    owner->pid = ids.tgid;
    BPF_CORE_READ_INTO(&owner->comm, task, group_leader, comm);
}

static __always_inline struct activity_event *new_event(__u16 kind, struct sock *sk)
{
    struct activity_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        count_loss();
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));
    event->kind = kind;
    event->socket = (__u64)sk;
    event->timestamp_ns = bpf_ktime_get_ns();
    return event;
}

static __always_inline void socket_addresses(struct activity_event *event, struct sock *sk)
{
    event->family = BPF_CORE_READ(sk, __sk_common.skc_family);
    event->local_port = BPF_CORE_READ(sk, __sk_common.skc_num);
    event->remote_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (event->family == AF_INET) {
        __u32 local = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        __u32 remote = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        __builtin_memcpy(event->local, &local, sizeof local);
        __builtin_memcpy(event->remote, &remote, sizeof remote);
    } else if (event->family == AF_INET6) {
        struct in6_addr local = {}, remote = {};
        BPF_CORE_READ_INTO(&local, sk, __sk_common.skc_v6_rcv_saddr);
        BPF_CORE_READ_INTO(&remote, sk, __sk_common.skc_v6_daddr);
        __builtin_memcpy(event->local, &local, sizeof local);
        __builtin_memcpy(event->remote, &remote, sizeof remote);
    }
}

static __always_inline void connect_owner(struct sock *sk)
{
    if (!in_namespace(sk))
        return;
    __u64 key = (__u64)sk;
    struct activity_owner owner = {};
    current_owner(&owner);
    if (bpf_map_update_elem(&connecting, &key, &owner, BPF_ANY))
        count_loss();
}

SEC("fentry/tcp_v4_connect")
int tcp_v4_connect_owner(__u64 *ctx)
{
    connect_owner((void *)ctx[0]);
    return 0;
}

SEC("fentry/tcp_v6_connect")
int tcp_v6_connect_owner(__u64 *ctx)
{
    connect_owner((void *)ctx[0]);
    return 0;
}

static __always_inline int failed_connect(struct sock *sk, int result)
{
    if (result < 0 && in_namespace(sk)) {
        __u64 key = (__u64)sk;
        bpf_map_delete_elem(&connecting, &key);
    }
    return 0;
}

SEC("fexit/tcp_v4_connect")
int tcp_v4_connect_result(__u64 *ctx)
{
    return failed_connect((void *)ctx[0], (__s32)ctx[3]);
}

SEC("fexit/tcp_v6_connect")
int tcp_v6_connect_result(__u64 *ctx)
{
    return failed_connect((void *)ctx[0], (__s32)ctx[3]);
}

static __always_inline int record_accepted_owner(struct sock *sk)
{
    if ((__u64)sk >= (__u64)-4095 || !in_namespace(sk))
        return 0;
    __u64 key = (__u64)sk;
    const __u64 *id = bpf_map_lookup_elem(&active_tcp, &key);
    if (!id)
        return 0;
    struct activity_event *event = new_event(ACTIVITY_TCP_OWNER, sk);
    if (event) {
        event->socket = *id;
        current_owner(&event->owner);
        bpf_ringbuf_submit(event, 0);
    }
    return 0;
}

SEC("fexit/inet_csk_accept")
int accepted_owner_2(__u64 *ctx) { return record_accepted_owner((void *)ctx[2]); }
SEC("fexit/inet_csk_accept")
int accepted_owner_3(__u64 *ctx) { return record_accepted_owner((void *)ctx[3]); }
SEC("fexit/inet_csk_accept")
int accepted_owner_4(__u64 *ctx) { return record_accepted_owner((void *)ctx[4]); }

SEC("raw_tracepoint/inet_sock_set_state")
int tcp_state(struct bpf_raw_tracepoint_args *ctx)
{
    struct sock *sk = (void *)ctx->args[0];
    const int state = ctx->args[2];
    if (!in_namespace(sk) || BPF_CORE_READ(sk, sk_protocol) != IPPROTO_TCP)
        return 0;
    __u64 key = (__u64)sk;
    const __u32 zero = 0;
    const struct config *config = bpf_map_lookup_elem(&settings, &zero);
    if (config && config->reserved == 1) {
        if (state == 2) {
            struct activity_event *event = new_event(ACTIVITY_TCP_START, sk);
            if (event) {
                socket_addresses(event, sk);
                event->protocol = IPPROTO_TCP;
                const struct activity_owner *owner = bpf_map_lookup_elem(&connecting, &key);
                if (owner)
                    event->owner = *owner;
                bpf_ringbuf_submit(event, 0);
            }
            bpf_map_delete_elem(&connecting, &key);
        }
        return 0;
    }
    /* TCP_SYN_SENT and TCP_ESTABLISHED start a measured lifecycle. */
    if (state == 1 || state == 2) {
        const __u64 *existing = bpf_map_lookup_elem(&active_tcp, &key);
        if (state == 1 && existing) {
            struct activity_event *event = new_event(ACTIVITY_TCP_ESTABLISHED, sk);
            if (event) {
                event->socket = *existing;
                socket_addresses(event, sk);
                bpf_ringbuf_submit(event, 0);
            }
            return 0;
        }
        const __u32 zero = 0;
        __u64 *counter = bpf_map_lookup_elem(&next_tcp_id, &zero);
        if (!counter) {
            count_loss();
            return 0;
        }
        __u64 id = __sync_fetch_and_add(counter, 1) + 1;
        if (bpf_map_update_elem(&active_tcp, &key, &id, BPF_ANY)) {
            count_loss();
            bpf_map_delete_elem(&connecting, &key);
            return 0;
        }
        struct activity_event *event = new_event(ACTIVITY_TCP_START, sk);
        if (event) {
            event->socket = id;
            socket_addresses(event, sk);
            event->protocol = IPPROTO_TCP;
            event->incoming = state == 1;
            const struct activity_owner *owner = bpf_map_lookup_elem(&connecting, &key);
            if (owner)
                event->owner = *owner;
            bpf_ringbuf_submit(event, 0);
        }
        bpf_map_delete_elem(&connecting, &key);
    } else if (state == 6 || state == 7) { /* TCP_TIME_WAIT or TCP_CLOSE */
        const __u64 *found = bpf_map_lookup_elem(&active_tcp, &key);
        if (found) {
            const __u64 id = *found;
            bpf_map_delete_elem(&active_tcp, &key);
            struct activity_event *event = new_event(ACTIVITY_TCP_END, sk);
            if (event) {
                event->socket = id;
                bpf_ringbuf_submit(event, 0);
            }
        }
        bpf_map_delete_elem(&connecting, &key);
    }
    return 0;
}

static __always_inline void datagram(struct sock *sk, struct msghdr *msg, int incoming)
{
    if (!in_namespace(sk))
        return;
    const __u16 protocol = BPF_CORE_READ(sk, sk_protocol);
    if (protocol != IPPROTO_UDP && protocol != IPPROTO_ICMP && protocol != IPPROTO_ICMPV6)
        return;
    struct activity_event *event = new_event(ACTIVITY_DATAGRAM, sk);
    if (!event)
        return;
    socket_addresses(event, sk);
    event->socket = 0;
    event->protocol = protocol;
    event->incoming = incoming;
    if (protocol != IPPROTO_UDP)
        event->local_port = event->remote_port = 0;
    current_owner(&event->owner);
    void *name = msg ? BPF_CORE_READ(msg, msg_name) : 0;
    if (name && event->family == AF_INET) {
        struct sockaddr_in address = {};
        if (!bpf_probe_read_kernel(&address, sizeof address, name) && address.sin_family == AF_INET) {
            __builtin_memcpy(event->remote, &address.sin_addr, 4);
            if (protocol == IPPROTO_UDP)
                event->remote_port = bpf_ntohs(address.sin_port);
        }
    } else if (name && event->family == AF_INET6) {
        struct sockaddr_in6 address = {};
        if (!bpf_probe_read_kernel(&address, sizeof address, name) && address.sin6_family == AF_INET6) {
            __builtin_memcpy(event->remote, &address.sin6_addr, 16);
            if (protocol == IPPROTO_UDP)
                event->remote_port = bpf_ntohs(address.sin6_port);
        }
    }
    if (event->family == AF_INET || event->family == AF_INET6)
        bpf_ringbuf_submit(event, 0);
    else
        bpf_ringbuf_discard(event, 0);
}

#define TRACE_SEND(function)                                     \
    SEC("fexit/" #function) int trace_##function(__u64 *ctx)      \
    {                                                             \
        if ((__s32)ctx[3] >= 0)                                  \
            datagram((void *)ctx[0], (void *)ctx[1], 0);          \
        return 0;                                                 \
    }

#define TRACE_RECV(function)                                     \
    SEC("fexit/" #function) int trace_##function(__u64 *ctx)      \
    {                                                             \
        if ((__s32)ctx[5] >= 0)                                  \
            datagram((void *)ctx[0], (void *)ctx[1], 1);          \
        return 0;                                                 \
    }

TRACE_SEND(udp_sendmsg)
TRACE_SEND(udpv6_sendmsg)
TRACE_SEND(ping_v4_sendmsg)
TRACE_SEND(ping_v6_sendmsg)
TRACE_SEND(raw_sendmsg)
TRACE_SEND(rawv6_sendmsg)
TRACE_RECV(udp_recvmsg)
TRACE_RECV(udpv6_recvmsg)
TRACE_RECV(ping_recvmsg)
TRACE_RECV(raw_recvmsg)
TRACE_RECV(rawv6_recvmsg)

char LICENSE[] SEC("license") = "GPL";
