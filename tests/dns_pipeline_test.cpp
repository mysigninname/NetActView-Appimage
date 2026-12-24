// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_pipeline.h"
#include <cstdlib>
#include <iostream>

static void check(bool result, const char *description)
{
    if (!result) { std::cerr << "FAIL: " << description << '\n'; std::exit(1); }
}

static std::vector<uint8_t> ipUdp(const std::vector<uint8_t> &payload, bool response)
{
    std::vector<uint8_t> packet(28, 0);
    packet[0] = 0x45;
    const size_t length = packet.size() + payload.size();
    packet[2] = length >> 8; packet[3] = length;
    packet[8] = 64; packet[9] = 17;
    packet[12] = packet[16] = 192; packet[14] = packet[18] = 2;
    packet[15] = response ? 1 : 2; packet[19] = response ? 2 : 1;
    packet[20] = response ? 0 : 0xc3; packet[21] = response ? 53 : 0x50;
    packet[22] = response ? 0xc3 : 0; packet[23] = response ? 0x50 : 53;
    const size_t udpLength = 8 + payload.size();
    packet[24] = udpLength >> 8; packet[25] = udpLength;
    packet.insert(packet.end(), payload.begin(), payload.end());
    return packet;
}

static std::vector<uint8_t> ipTcp(const std::vector<uint8_t> &payload, bool response,
                                  uint32_t sequence, bool syn)
{
    std::vector<uint8_t> packet(40, 0);
    packet[0] = 0x45;
    const size_t length = packet.size() + payload.size();
    packet[2] = length >> 8; packet[3] = length; packet[8] = 64; packet[9] = 6;
    packet[12] = packet[16] = 192; packet[14] = packet[18] = 2;
    packet[15] = response ? 1 : 2; packet[19] = response ? 2 : 1;
    packet[20] = response ? 0 : 0xc3; packet[21] = response ? 53 : 0x50;
    packet[22] = response ? 0xc3 : 0; packet[23] = response ? 0x50 : 53;
    packet[24] = sequence >> 24; packet[25] = sequence >> 16;
    packet[26] = sequence >> 8; packet[27] = sequence;
    packet[32] = 0x50; packet[33] = syn ? 2 : 0x10;
    packet.insert(packet.end(), payload.begin(), payload.end());
    return packet;
}

int main()
{
    const std::set<std::string> local{"192.0.2.2"};
    const std::vector<uint8_t> query{
        0x12,0x34, 1,0, 0,1, 0,0, 0,0, 0,0,
        7,'e','x','a','m','p','l','e',3,'c','o','m',0, 0,1, 0,1
    };
    auto answer = query;
    answer[2] = 0x81; answer[3] = 0x80; answer[7] = 1;
    const std::vector<uint8_t> record{0xc0,0x0c, 0,1, 0,1, 0,0,0,1, 0,4, 192,0,2,3};
    answer.insert(answer.end(), record.begin(), record.end());
    const auto now = dns::Tracker::Time{};
    dns::Pipeline pipeline;
    check(pipeline.ingest(ipUdp(query, false), local, now).events.empty(), "UDP query pending");
    const auto udp = pipeline.ingest(ipUdp(answer, true), local, now);
    check(udp.events.size() == 1 && udp.events[0].name == "example.com" &&
          udp.events[0].result == "A: 192.0.2.3", "UDP query and response");
    auto refusedAnswer = query;
    refusedAnswer[2] = 0x81; refusedAnswer[3] = 0x85;
    pipeline.ingest(ipUdp(query, false), local, now);
    const auto refused = pipeline.ingest(ipUdp(refusedAnswer, true), local, now);
    check(refused.events.size() == 1 && refused.events[0].result == "REFUSED",
          "decode REFUSED response code from DNS wire");
    check(pipeline.ingest(ipUdp(query, false), {"198.51.100.1"}, now).events.empty(),
          "ignore packets outside local addresses");
    std::string parseError;
    const auto parsed = dns::parseIpPacket(ipUdp(query, false), local, parseError);
    check(parsed.has_value(), "parse packet before pipeline ingestion");
    dns::Pipeline parsedPipeline;
    check(parsedPipeline.ingest(*parsed, now).events.empty(),
          "ingest a parsed packet without parsing the IP packet again");
    const auto parsedAnswer = dns::parseIpPacket(ipUdp(answer, true), local, parseError);
    check(parsedAnswer.has_value(), "parse response before pipeline ingestion");
    const auto parsedResult = parsedPipeline.ingest(*parsedAnswer, now);
    check(parsedResult.events.size() == 1 && parsedResult.events[0].result == "A: 192.0.2.3",
          "match response after ingesting parsed packets");
    pipeline.ingest(ipTcp({}, false, 100, true), local, now);
    pipeline.ingest(ipTcp({}, true, 200, true), local, now);
    std::vector<uint8_t> framedQuery{0, static_cast<uint8_t>(query.size())};
    framedQuery.insert(framedQuery.end(), query.begin(), query.end());
    pipeline.ingest(ipTcp({framedQuery.begin(), framedQuery.begin() + 10}, false, 101, false), local, now);
    pipeline.ingest(ipTcp({framedQuery.begin() + 10, framedQuery.end()}, false, 111, false), local, now);
    std::vector<uint8_t> framedAnswer{0, static_cast<uint8_t>(answer.size())};
    framedAnswer.insert(framedAnswer.end(), answer.begin(), answer.end());
    const auto tcp = pipeline.ingest(ipTcp(framedAnswer, true, 201, false), local, now);
    check(tcp.events.size() == 1 && tcp.events[0].transport == "TCP" &&
          tcp.events[0].result == "A: 192.0.2.3", "segmented TCP query and response");
    dns::Pipeline existing;
    check(existing.ingest(ipTcp(framedQuery, false, 5000, false), local, now).events.empty(),
          "accept a complete query on a pre-existing TCP connection");
    const auto existingResponse = existing.ingest(ipTcp(framedAnswer, true, 9000, false), local, now);
    check(existingResponse.events.size() == 1 &&
          existingResponse.events[0].result == "A: 192.0.2.3",
          "match a response on a pre-existing TCP connection");
    dns::Pipeline unknownBoundary;
    const auto partial = unknownBoundary.ingest(
        ipTcp({framedQuery.begin(), framedQuery.begin() + 10}, false, 1000, false), local, now);
    check(partial.events.empty() && !partial.warnings.empty(),
          "do not infer a TCP frame boundary from an incomplete message");
    std::cout << "DNS pipeline tests passed\n";
}
