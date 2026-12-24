// SPDX-License-Identifier: GPL-2.0-or-later
#include "activity_tracker.h"

namespace activity {
void Tracker::prune(uint64_t timestamp)
{
    if (timestamp > latestTimestamp)
        latestTimestamp = timestamp;
    while (!timeline.empty() && latestTimestamp - timeline.begin()->first > maximumDurationNs) {
        pending.erase(timeline.begin()->second);
        timeline.erase(timeline.begin());
    }
}

std::optional<Record> Tracker::apply(const activity_event &event)
{
    if (event.kind == ACTIVITY_DATAGRAM)
        return Record{event, 0};
    if (!event.socket)
        return std::nullopt;
    if (event.kind == ACTIVITY_TCP_START) {
        prune(event.timestamp_ns);
        if (latestTimestamp - event.timestamp_ns > maximumDurationNs) {
            ++evictedCount;
            return std::nullopt;
        }
        if (pending.size() >= maximumPending && !pending.count(event.socket)) {
            ++evictedCount;
            return std::nullopt;
        }
        auto it = pending.find(event.socket);
        if (it != pending.end()) {
            timeline.erase(it->second.time);
            pending.erase(it);
        }
        auto time = timeline.emplace(event.timestamp_ns, event.socket);
        pending.emplace(event.socket, Pending{event, time});
    } else if (event.kind == ACTIVITY_TCP_OWNER) {
        auto it = pending.find(event.socket);
        if (it != pending.end() && event.owner.pid)
            it->second.event.owner = event.owner;
    } else if (event.kind == ACTIVITY_TCP_ESTABLISHED) {
        auto it = pending.find(event.socket);
        if (it != pending.end()) {
            activity_event &start = it->second.event;
            start.incoming = 1;
            start.family = event.family;
            start.local_port = event.local_port;
            start.remote_port = event.remote_port;
            for (size_t i = 0; i < sizeof(start.local); ++i) {
                start.local[i] = event.local[i];
                start.remote[i] = event.remote[i];
            }
        }
    } else if (event.kind == ACTIVITY_TCP_END) {
        auto it = pending.find(event.socket);
        if (it == pending.end())
            return std::nullopt;
        activity_event start = it->second.event;
        timeline.erase(it->second.time);
        pending.erase(it);
        if (event.timestamp_ns < start.timestamp_ns) {
            ++evictedCount;
            return std::nullopt;
        }
        if (event.timestamp_ns - start.timestamp_ns > maximumDurationNs)
            return std::nullopt;
        return Record{start, event.timestamp_ns - start.timestamp_ns};
    }
    return std::nullopt;
}
}
