// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_packet.h"

#include <arpa/inet.h>

namespace dns {
namespace {
uint16_t be16(const std::vector<uint8_t> &data, size_t offset)
{
    return static_cast<uint16_t>((data[offset] << 8) | data[offset + 1]);
}
uint32_t be32(const std::vector<uint8_t> &data, size_t offset)
{
    return (static_cast<uint32_t>(be16(data, offset)) << 16) | be16(data, offset + 2);
}
}

std::optional<Packet> parseIpPacket(const std::vector<uint8_t> &wire,
                                    const std::set<std::string> &localAddresses, std::string &error)
{
    error.clear();
    auto invalid = [&error](const char *message) -> std::optional<Packet> {
        error = message;
        return std::nullopt;
    };
    if (wire.empty()) return invalid("Empty IP packet");
    const unsigned version = wire[0] >> 4;
    size_t offset, end;
    unsigned protocol;
    char source[INET6_ADDRSTRLEN], destination[INET6_ADDRSTRLEN];
    if (version == 4) {
        if (wire.size() < 20) return invalid("Truncated IPv4 header");
        offset = (wire[0] & 15) * 4;
        end = be16(wire, 2);
        if (offset < 20 || end < offset || end > wire.size()) return invalid("Invalid IPv4 length");
        if (be16(wire, 6) & 0x3fff) return invalid("Fragmented IPv4 packet not supported");
        protocol = wire[9];
        if (!inet_ntop(AF_INET, wire.data() + 12, source, sizeof source) ||
            !inet_ntop(AF_INET, wire.data() + 16, destination, sizeof destination))
            return invalid("Invalid IPv4 address");
    } else if (version == 6) {
        if (wire.size() < 40) return invalid("Truncated IPv6 header");
        end = 40 + be16(wire, 4);
        if (end > wire.size() || end == 40) return invalid("Invalid or unsupported IPv6 length");
        protocol = wire[6];
        offset = 40;
        if (!inet_ntop(AF_INET6, wire.data() + 8, source, sizeof source) ||
            !inet_ntop(AF_INET6, wire.data() + 24, destination, sizeof destination))
            return invalid("Invalid IPv6 address");
        unsigned extensions = 0;
        while (protocol == 0 || protocol == 43 || protocol == 60) {
            if (++extensions > 8 || offset + 2 > end) return invalid("Invalid IPv6 extension header");
            const size_t length = (static_cast<size_t>(wire[offset + 1]) + 1) * 8;
            if (offset + length > end) return invalid("Truncated IPv6 extension header");
            protocol = wire[offset];
            offset += length;
        }
        if (protocol == 44) return invalid("Fragmented IPv6 packet not supported");
    } else {
        return invalid("Unsupported IP version");
    }
    if (!localAddresses.count(source) && !localAddresses.count(destination))
        return std::nullopt;
    if (protocol != 6 && protocol != 17) return std::nullopt;
    if (offset + (protocol == 6 ? 20 : 8) > end) return invalid("Truncated transport header");
    Packet packet;
    packet.source = {source, be16(wire, offset)};
    packet.destination = {destination, be16(wire, offset + 2)};
    if (packet.source.port != 53 && packet.destination.port != 53) return std::nullopt;
    if (protocol == 17) {
        const size_t length = be16(wire, offset + 4);
        if (length < 8 || offset + length != end) return invalid("Invalid UDP length");
        packet.transport = "UDP";
        offset += 8;
    } else {
        const size_t length = (wire[offset + 12] >> 4) * 4;
        if (length < 20 || offset + length > end) return invalid("Invalid TCP header length");
        packet.transport = "TCP";
        packet.sequence = be32(wire, offset + 4);
        packet.fin = wire[offset + 13] & 0x01;
        packet.syn = wire[offset + 13] & 0x02;
        packet.rst = wire[offset + 13] & 0x04;
        offset += length;
    }
    packet.payload.assign(wire.begin() + offset, wire.begin() + end);
    return packet;
}
}
