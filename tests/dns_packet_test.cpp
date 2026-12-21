// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_packet.h"
#include <cstdlib>
#include <iostream>

static void check(bool result, const char *description)
{
    if (!result) { std::cerr << "FAIL: " << description << '\n'; std::exit(1); }
}

int main()
{
    const std::set<std::string> local{"192.0.2.2", "::1"};
    std::string error;
    std::vector<uint8_t> packet{
        0x45,0,0,31, 0,0,0,0, 64,17,0,0, 192,0,2,2, 192,0,2,1,
        0xc3,0x50,0,53, 0,11,0,0, 1,2,3
    };
    auto parsed = dns::parseIpPacket(packet, local, error);
    check(parsed && parsed->transport == "UDP" && parsed->source.port == 50000 &&
          parsed->destination.port == 53 && parsed->payload.size() == 3, "decode local UDP");
    packet[15] = 9;
    check(!dns::parseIpPacket(packet, local, error) && error.empty(), "exclude non-local traffic");
    packet[15] = 2;
    packet[6] = 0x20;
    check(!dns::parseIpPacket(packet, local, error) && !error.empty(), "reject fragmented IPv4");
    packet[6] = 0;
    packet.pop_back();
    check(!dns::parseIpPacket(packet, local, error) && !error.empty(), "reject truncated IPv4");
    std::vector<uint8_t> tcp(60, 0);
    tcp[0] = 0x60; tcp[5] = 20; tcp[6] = 6; tcp[23] = 1; tcp[39] = 2;
    tcp[40] = 0xc3; tcp[41] = 0x50; tcp[43] = 53; tcp[47] = 42; tcp[52] = 0x50; tcp[53] = 0x02;
    parsed = dns::parseIpPacket(tcp, local, error);
    check(parsed && parsed->transport == "TCP" && parsed->syn && parsed->sequence == 42,
          "decode local IPv6 TCP");
    tcp[6] = 44;
    check(!dns::parseIpPacket(tcp, local, error) && !error.empty(), "reject IPv6 fragments");
    std::cout << "DNS packet tests passed\n";
}
