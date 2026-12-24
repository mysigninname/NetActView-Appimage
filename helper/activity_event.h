// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <linux/types.h>

enum activity_kind {
    ACTIVITY_TCP_START = 1,
    ACTIVITY_TCP_OWNER,
    ACTIVITY_TCP_END,
    ACTIVITY_DATAGRAM,
    ACTIVITY_TCP_ESTABLISHED,
};

struct activity_owner {
    __u32 pid;
    char comm[16];
};

struct activity_event {
    __u64 socket;
    __u64 timestamp_ns;
    struct activity_owner owner;
    __u16 kind;
    __u16 family;
    __u16 local_port;
    __u16 remote_port;
    __u8 protocol;
    __u8 incoming;
    __u8 reserved[2];
    __u8 local[16];
    __u8 remote[16];
};
