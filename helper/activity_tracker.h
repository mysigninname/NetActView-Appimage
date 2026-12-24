// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include "activity_event.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <unordered_map>

namespace activity {
struct Record {
    activity_event event{};
    uint64_t durationNs = 0;
};

class Tracker {
public:
    static constexpr uint64_t maximumDurationNs = 5'000'000'000ULL;
    static constexpr size_t maximumPending = 16384;

    std::optional<Record> apply(const activity_event &event);
    uint64_t evicted() const { return evictedCount; }

private:
    void prune(uint64_t timestamp);
    using Timeline = std::multimap<uint64_t, uint64_t>;
    struct Pending {
        activity_event event;
        Timeline::iterator time;
    };
    Timeline timeline;
    std::unordered_map<uint64_t, Pending> pending;
    uint64_t latestTimestamp = 0;
    uint64_t evictedCount = 0;
};
}
