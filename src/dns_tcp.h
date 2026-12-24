// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace dns {
struct TcpResult {
    std::vector<std::vector<uint8_t>> messages;
    std::string warning;
};

class TcpReassembler {
public:
    using Time = std::chrono::steady_clock::time_point;
    TcpResult ingest(const std::string &flow, uint32_t sequence, bool syn, bool fin, bool rst,
                     const std::vector<uint8_t> &payload, Time now, bool allowMidstream = false);
    bool hasStream(const std::string &flow, Time now) const;
    void expire(Time now);
private:
    struct Segment {
        uint32_t sequence;
        std::vector<uint8_t> payload;
    };
    struct Stream {
        uint32_t initialSequence = 0;
        bool sawSyn = false;
        uint32_t next = 0;
        Time last;
        std::vector<uint8_t> buffer;
        std::vector<Segment> pending;
        size_t pendingBytes = 0;
    };
    std::map<std::string, Stream> streams;
};
}
