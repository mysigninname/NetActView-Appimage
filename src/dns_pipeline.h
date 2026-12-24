// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include "dns_packet.h"
#include "dns_tcp.h"
#include "dns_tracker.h"

namespace dns {
struct PacketResult {
    std::vector<Event> events;
    std::vector<std::string> warnings;
};

class Pipeline {
public:
    PacketResult ingest(const std::vector<uint8_t> &ipPacket,
                        const std::set<std::string> &localAddresses, Tracker::Time now);
    PacketResult ingest(const Packet &packet, Tracker::Time now);
    std::vector<Event> expire(Tracker::Time now);
private:
    void ingestPacket(const Packet &packet, PacketResult &result, Tracker::Time now);
    Tracker tracker;
    TcpReassembler tcp;
};
}
