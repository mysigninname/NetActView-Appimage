// SPDX-License-Identifier: GPL-2.0-or-later
#include "activity_tracker.h"
#include "security_event.h"

#undef NDEBUG
#include <cassert>

int main()
{
    activity_event outbound{};
    outbound.kind = ACTIVITY_TCP_START;
    outbound.protocol = IPPROTO_TCP;
    assert(activity::isOutboundSecurityEvent(outbound));
    outbound.incoming = 1;
    assert(!activity::isOutboundSecurityEvent(outbound));
    outbound.incoming = 0;
    outbound.kind = ACTIVITY_TCP_END;
    assert(!activity::isOutboundSecurityEvent(outbound));
    outbound.kind = ACTIVITY_DATAGRAM;
    outbound.protocol = IPPROTO_UDP;
    assert(activity::isOutboundSecurityEvent(outbound));
    outbound.incoming = 1;
    assert(!activity::isOutboundSecurityEvent(outbound));
    outbound.incoming = 0;
    outbound.protocol = IPPROTO_ICMP;
    assert(!activity::isOutboundSecurityEvent(outbound));
    activity::Tracker tracker;
    activity_event event{};
    event.socket = 42;
    event.kind = ACTIVITY_TCP_START;
    event.timestamp_ns = 100;
    event.owner.pid = 123;
    assert(!tracker.apply(event));
    event.kind = ACTIVITY_TCP_END;
    event.timestamp_ns += activity::Tracker::maximumDurationNs;
    auto record = tracker.apply(event);
    assert(record && record->durationNs == activity::Tracker::maximumDurationNs);
    assert(record->event.owner.pid == 123);
    assert(!tracker.apply(event));

    event.kind = ACTIVITY_TCP_START;
    event.timestamp_ns = 100;
    assert(!tracker.apply(event));
    event.kind = ACTIVITY_TCP_OWNER;
    event.owner.pid = 456;
    assert(!tracker.apply(event));
    event.kind = ACTIVITY_TCP_END;
    event.timestamp_ns = 101;
    record = tracker.apply(event);
    assert(record && record->event.owner.pid == 456);

    event.kind = ACTIVITY_TCP_START;
    event.timestamp_ns = 100;
    event.incoming = 0;
    assert(!tracker.apply(event));
    event.kind = ACTIVITY_TCP_ESTABLISHED;
    event.local_port = 1234;
    assert(!tracker.apply(event));
    event.kind = ACTIVITY_TCP_END;
    event.timestamp_ns = 200;
    record = tracker.apply(event);
    assert(record && record->event.incoming == 1 && record->event.local_port == 1234);

    event.kind = ACTIVITY_TCP_START;
    event.timestamp_ns = 100;
    assert(!tracker.apply(event));
    event.kind = ACTIVITY_TCP_END;
    event.timestamp_ns += activity::Tracker::maximumDurationNs + 1;
    assert(!tracker.apply(event));

    event.kind = ACTIVITY_TCP_START;
    event.timestamp_ns = 100;
    assert(!tracker.apply(event));
    event.kind = ACTIVITY_TCP_END;
    event.timestamp_ns = 99;
    assert(!tracker.apply(event));

    event.kind = ACTIVITY_DATAGRAM;
    event.socket = 0;
    assert(tracker.apply(event));

    activity::Tracker limited;
    event = {};
    event.kind = ACTIVITY_TCP_START;
    event.timestamp_ns = 100;
    for (size_t i = 1; i <= activity::Tracker::maximumPending; ++i) {
        event.socket = i;
        assert(!limited.apply(event));
    }
    event.socket++;
    assert(!limited.apply(event));
    assert(limited.evicted() == 1);
    event.socket++;
    event.timestamp_ns += activity::Tracker::maximumDurationNs + 1;
    assert(!limited.apply(event));
    event.kind = ACTIVITY_TCP_END;
    event.timestamp_ns++;
    assert(limited.apply(event));
    assert(limited.evicted() == 1);
}
