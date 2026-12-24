// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_tcp.h"

#include <cstdlib>
#include <iostream>

static void check(bool result, const char *description)
{
    if (!result) { std::cerr << "FAIL: " << description << '\n'; std::exit(1); }
}

int main()
{
    dns::TcpReassembler streams;
    const auto now = dns::TcpReassembler::Time{};
    const std::vector<uint8_t> frame{0,12,1,2,3,4,5,6,7,8,9,10,11,12};
    check(!streams.ingest("midstream", 1, false, false, false, frame, now).warning.empty(),
          "require SYN");
    check(streams.ingest("flow", 100, true, false, false, {}, now).messages.empty(), "initialize");
    check(streams.ingest("flow", 108, false, false, false,
                         {frame.begin() + 7, frame.end()}, now).messages.empty(), "hold out-of-order");
    const auto assembled = streams.ingest("flow", 101, false, false, false,
                                          {frame.begin(), frame.begin() + 7}, now);
    check(assembled.messages.size() == 1 && assembled.messages[0].size() == 12 &&
          assembled.messages[0][0] == 1, "reassemble DNS frame");
    check(streams.ingest("flow", 101, false, false, false, frame, now).messages.empty(), "ignore retransmission");
    check(streams.ingest("flow", 100, true, false, false, {}, now).warning.empty(),
          "accept a retransmitted SYN after data");
    auto two = frame;
    two.insert(two.end(), frame.begin(), frame.end());
    check(streams.ingest("flow", 115, false, false, false, two, now).messages.size() == 2,
          "decode pipelined messages");
    streams.ingest("wrap", UINT32_MAX - 2, true, false, false, {}, now);
    check(streams.ingest("wrap", UINT32_MAX - 1, false, false, false, frame, now).messages.size() == 1,
          "handle sequence wrap");
    streams.ingest("bad", 10, true, false, false, {}, now);
    check(!streams.ingest("bad", 11, false, false, false, {0, 3}, now).warning.empty(),
          "reject invalid frame length");
    streams.ingest("expiry", 100, true, false, false, {}, now);
    check(!streams.ingest("expiry", 101, false, false, false, frame, now + std::chrono::seconds(30)).warning.empty(),
          "expire idle streams");
    streams.ingest("gap", 0, true, false, false, {}, now);
    check(!streams.ingest("gap", 200000, false, false, false, frame, now).warning.empty(),
          "reject excessive gap");
    streams.ingest("overlap", 0, true, false, false, {}, now);
    streams.ingest("overlap", 5, false, false, false, {1, 2, 3}, now);
    check(!streams.ingest("overlap", 6, false, false, false, {9, 3}, now).warning.empty(),
          "reject conflicting overlap");
    std::cout << "DNS TCP tests passed\n";
}
