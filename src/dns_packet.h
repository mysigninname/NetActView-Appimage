// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include "dns_tracker.h"
#include <optional>
#include <set>

namespace dns {
struct Packet {
    Endpoint source, destination;
    std::string transport;
    uint32_t sequence = 0;
    bool syn = false, fin = false, rst = false;
    std::vector<uint8_t> payload;
};

std::optional<Packet> parseIpPacket(const std::vector<uint8_t> &wire,
                                    const std::set<std::string> &localAddresses,
                                    std::string &error);
}
