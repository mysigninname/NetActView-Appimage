// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_pipeline.h"

#include <iterator>

namespace dns {
PacketResult Pipeline::ingest(const std::vector<uint8_t> &ipPacket,
                              const std::set<std::string> &localAddresses, Tracker::Time now)
{
    PacketResult result;
    result.events = tracker.expire(now);
    std::string error;
    const auto packet = parseIpPacket(ipPacket, localAddresses, error);
    if (!packet) {
        if (!error.empty()) result.warnings.push_back(error);
        return result;
    }
    std::vector<std::vector<uint8_t>> messages;
    if (packet->transport == "UDP") {
        messages.push_back(packet->payload);
    } else {
        const std::string flow = packet->source.address + "|" + std::to_string(packet->source.port) +
                                 "|" + packet->destination.address + "|" + std::to_string(packet->destination.port);
        auto assembled = tcp.ingest(flow, packet->sequence, packet->syn, packet->fin, packet->rst,
                                    packet->payload, now);
        messages = std::move(assembled.messages);
        if (!assembled.warning.empty()) result.warnings.push_back(assembled.warning);
    }
    for (const auto &wire : messages) {
        auto message = parseMessage(wire, error);
        if (!message) {
            result.warnings.push_back(error);
            continue;
        }
        if ((!message->response && packet->destination.port != 53) ||
            (message->response && packet->source.port != 53)) {
            result.warnings.emplace_back("DNS direction does not match server port");
            continue;
        }
        auto events = tracker.ingest(*message, packet->transport, packet->source, packet->destination, now);
        result.events.insert(result.events.end(), std::make_move_iterator(events.begin()),
                             std::make_move_iterator(events.end()));
    }
    return result;
}

std::vector<Event> Pipeline::expire(Tracker::Time now)
{
    tcp.expire(now);
    return tracker.expire(now);
}
}
