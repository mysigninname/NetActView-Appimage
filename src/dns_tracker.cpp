// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_tracker.h"

#include <algorithm>
#include <cctype>

namespace dns {
namespace {
std::string key(const Message &message, const std::string &transport, const Endpoint &client,
                const Endpoint &server)
{
    std::string name = message.name;
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return transport + "|" + client.address + "|" + std::to_string(client.port) + "|" +
           server.address + "|" + std::to_string(server.port) + "|" + std::to_string(message.id) +
           "|" + std::to_string(message.type) + "|" + std::to_string(message.recordClass) + "|" + name;
}

std::string responseCodeName(uint8_t code)
{
    switch (code) {
    case 1: return "FORMERR";
    case 2: return "SERVFAIL";
    case 3: return "NXDOMAIN";
    case 4: return "NOTIMP";
    case 5: return "REFUSED";
    case 6: return "YXDOMAIN";
    case 7: return "YXRRSET";
    case 8: return "NXRRSET";
    case 9: return "NOTAUTH";
    case 10: return "NOTZONE";
    case 11: return "DSOTYPENI";
    default: return "DNS error " + std::to_string(code);
    }
}
}

std::vector<Event> Tracker::expire(Time now)
{
    std::vector<Event> events;
    while (!expirations.empty() &&
           now - expirations.begin()->first >= std::chrono::seconds(5)) {
        const auto expiration = expirations.begin();
        const auto found = pending.find(expiration->second);
        Event event = std::move(found->second.event);
        event.timedOut = true;
        event.result = "No response within 5 seconds";
        events.push_back(std::move(event));
        pending.erase(found);
        expirations.erase(expiration);
    }
    return events;
}

std::vector<Event> Tracker::ingest(const Message &message, const std::string &transport,
                                   const Endpoint &source, const Endpoint &destination, Time now)
{
    std::vector<Event> events = expire(now);
    const Endpoint &client = message.response ? destination : source;
    const Endpoint &server = message.response ? source : destination;
    const std::string id = key(message, transport, client, server);
    if (!message.response) {
        auto found = pending.find(id);
        if (found != pending.end()) {
            expirations.erase({found->second.timestamp, id});
            found->second.timestamp = now;
            expirations.emplace(now, id);
        } else if (pending.size() < 4096) {
            Event event{transport, client.address, server.address, message.name};
            event.id = message.id;
            event.clientPort = client.port;
            event.serverPort = server.port;
            event.recordClass = message.recordClass;
            event.queryTimestampNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
                now.time_since_epoch()).count();
            event.type = message.type;
            expirations.emplace(now, id);
            pending.emplace(id, Pending{std::move(event), now});
        } else {
            Event event{transport, client.address, server.address, message.name,
                        "Query not tracked: pending limit reached"};
            event.id = message.id;
            event.clientPort = client.port;
            event.serverPort = server.port;
            event.recordClass = message.recordClass;
            event.queryTimestampNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
                now.time_since_epoch()).count();
            event.type = message.type;
            events.push_back(std::move(event));
        }
        return events;
    }
    auto found = pending.find(id);
    if (found == pending.end()) return events;
    Event event = std::move(found->second.event);
    expirations.erase({found->second.timestamp, id});
    pending.erase(found);
    if (message.responseCode) {
        event.result = responseCodeName(message.responseCode);
    } else if (message.answers.empty()) {
        event.result = "No supported answers";
    } else {
        for (const auto &answer : message.answers) {
            if (!event.result.empty()) event.result += ", ";
            event.result += answer;
        }
    }
    if (message.truncated) event.result += " (truncated)";
    events.push_back(std::move(event));
    return events;
}
}
