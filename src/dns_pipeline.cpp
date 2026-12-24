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
    ingestPacket(*packet, result, now);
    return result;
}

PacketResult Pipeline::ingest(const Packet &packet, Tracker::Time now)
{
    PacketResult result;
    result.events = tracker.expire(now);
    ingestPacket(packet, result, now);
    return result;
}

void Pipeline::ingestPacket(const Packet &packet, PacketResult &result, Tracker::Time now)
{
    std::string error;
    std::vector<std::vector<uint8_t>> messages;
    if (packet.transport == "UDP") {
        messages.push_back(packet.payload);
    } else {
        const std::string flow = packet.source.address + "|" + std::to_string(packet.source.port) +
                                 "|" + packet.destination.address + "|" + std::to_string(packet.destination.port);
        if (!packet.syn && !packet.fin && !packet.rst && packet.payload.empty() && !tcp.hasStream(flow, now))
            return;
        bool allowMidstream = false;
        if (!packet.syn && !tcp.hasStream(flow, now) && packet.payload.size() >= 14) {
            const size_t length = (static_cast<size_t>(packet.payload[0]) << 8) | packet.payload[1];
            if (length >= 12 && length + 2 <= packet.payload.size()) {
                const std::vector<uint8_t> first(packet.payload.begin() + 2,
                                                 packet.payload.begin() + 2 + length);
                const auto message = parseMessage(first, error);
                allowMidstream = message &&
                    ((!message->response && packet.destination.port == 53) ||
                     (message->response && packet.source.port == 53));
            }
        }
        auto assembled = tcp.ingest(flow, packet.sequence, packet.syn, packet.fin, packet.rst,
                                    packet.payload, now, allowMidstream);
        messages = std::move(assembled.messages);
        if (!assembled.warning.empty()) result.warnings.push_back(assembled.warning);
    }
    for (const auto &wire : messages) {
        auto message = parseMessage(wire, error);
        if (!message) {
            result.warnings.push_back(error);
            continue;
        }
        if ((!message->response && packet.destination.port != 53) ||
            (message->response && packet.source.port != 53)) {
            result.warnings.emplace_back("DNS direction does not match server port");
            continue;
        }
        auto events = tracker.ingest(*message, packet.transport, packet.source, packet.destination, now);
        result.events.insert(result.events.end(), std::make_move_iterator(events.begin()),
                             std::make_move_iterator(events.end()));
    }
}

std::vector<Event> Pipeline::expire(Tracker::Time now)
{
    tcp.expire(now);
    return tracker.expire(now);
}
}
