// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include "dns_message.h"
#include <chrono>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace dns {
struct Endpoint {
    std::string address;
    uint16_t port = 0;
};
struct Event {
    std::string transport, client, server, name, result;
    uint16_t id = 0, clientPort = 0, serverPort = 0, recordClass = 0;
    uint64_t queryTimestampNs = 0;
    uint16_t type = 0;
    bool timedOut = false;
};

class Tracker {
public:
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;
    std::vector<Event> ingest(const Message &message, const std::string &transport,
                              const Endpoint &source, const Endpoint &destination, Time now);
    std::vector<Event> expire(Time now);
private:
    using Expirations = std::set<std::pair<Time, std::string>>;
    struct Pending {
        Event event;
        Time timestamp;
    };
    std::map<std::string, Pending> pending;
    Expirations expirations;
};
}
