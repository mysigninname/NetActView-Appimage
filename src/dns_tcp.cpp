// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_tcp.h"

#include <algorithm>

namespace dns {
namespace {
constexpr size_t maxStreams = 256;
constexpr size_t maxBuffered = 256 * 1024;
constexpr size_t maxSegments = 128;
constexpr uint32_t maxGap = 128 * 1024;

int64_t relative(uint32_t value, uint32_t reference)
{
    const uint32_t delta = value - reference;
    return delta <= 0x7fffffffu ? static_cast<int64_t>(delta)
                                : static_cast<int64_t>(delta) - 0x100000000LL;
}
}

bool TcpReassembler::hasStream(const std::string &flow, Time now) const
{
    const auto it = streams.find(flow);
    return it != streams.end() && now - it->second.last < std::chrono::seconds(30);
}

void TcpReassembler::expire(Time now)
{
    for (auto it = streams.begin(); it != streams.end();) {
        if (now - it->second.last >= std::chrono::seconds(30))
            it = streams.erase(it);
        else
            ++it;
    }
}

TcpResult TcpReassembler::ingest(const std::string &flow, uint32_t sequence, bool syn, bool fin,
                                 bool rst, const std::vector<uint8_t> &payload, Time now,
                                 bool allowMidstream)
{
    TcpResult result;
    expire(now);
    if (rst) {
        streams.erase(flow);
        return result;
    }
    auto it = streams.find(flow);
    if (syn) {
        if (it == streams.end() && streams.size() >= maxStreams) {
            result.warning = "TCP stream limit reached";
            return result;
        }
        if (it == streams.end()) {
            Stream stream;
            stream.initialSequence = sequence;
            stream.sawSyn = true;
            stream.next = sequence + 1;
            stream.last = now;
            it = streams.emplace(flow, std::move(stream)).first;
        } else if (!it->second.sawSyn || it->second.initialSequence != sequence) {
            result.warning = "Unexpected TCP SYN; stream discarded";
            streams.erase(it);
            return result;
        }
        ++sequence;
    } else if (it == streams.end()) {
        if (!allowMidstream) {
            result.warning = "TCP stream started before capture";
            return result;
        }
        if (streams.size() >= maxStreams) {
            result.warning = "TCP stream limit reached";
            return result;
        }
        Stream stream;
        stream.next = sequence;
        stream.last = now;
        it = streams.emplace(flow, std::move(stream)).first;
    }
    Stream &stream = it->second;
    stream.last = now;
    if (payload.size() > maxBuffered) {
        result.warning = "TCP segment exceeds buffer limit";
        streams.erase(it);
        return result;
    }
    if (!payload.empty()) {
        const int64_t delta = relative(sequence, stream.next);
        if (delta > maxGap) {
            result.warning = "TCP sequence gap exceeds limit";
            streams.erase(it);
            return result;
        }
        for (const auto &existing : stream.pending) {
            const int64_t existingStart = relative(existing.sequence, stream.next);
            const int64_t start = std::max(delta, existingStart);
            const int64_t end = std::min(delta + static_cast<int64_t>(payload.size()),
                                         existingStart + static_cast<int64_t>(existing.payload.size()));
            for (int64_t pos = start; pos < end; ++pos) {
                if (payload[static_cast<size_t>(pos - delta)] !=
                    existing.payload[static_cast<size_t>(pos - existingStart)]) {
                    result.warning = "Conflicting overlapping TCP segments";
                    streams.erase(it);
                    return result;
                }
            }
        }
        if (delta > 0) {
            bool duplicate = false;
            for (const auto &existing : stream.pending) {
                if (existing.sequence == sequence && existing.payload == payload) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) {
                if (stream.pending.size() >= maxSegments ||
                    stream.pendingBytes + stream.buffer.size() + payload.size() > maxBuffered) {
                    result.warning = "TCP reassembly buffer limit reached";
                    streams.erase(it);
                    return result;
                }
                stream.pending.push_back({sequence, payload});
                stream.pendingBytes += payload.size();
            }
        } else {
            const size_t overlap = static_cast<size_t>(-delta);
            if (overlap < payload.size()) {
                const size_t count = payload.size() - overlap;
                if (stream.buffer.size() + stream.pendingBytes + count > maxBuffered) {
                    result.warning = "TCP reassembly buffer limit reached";
                    streams.erase(it);
                    return result;
                }
                stream.buffer.insert(stream.buffer.end(), payload.begin() + overlap, payload.end());
                stream.next += static_cast<uint32_t>(count);
            }
        }
    }
    for (;;) {
        auto candidate = stream.pending.end();
        for (auto pending = stream.pending.begin(); pending != stream.pending.end(); ++pending) {
            if (relative(pending->sequence, stream.next) <= 0) {
                candidate = pending;
                break;
            }
        }
        if (candidate == stream.pending.end()) break;
        const size_t overlap = static_cast<size_t>(-relative(candidate->sequence, stream.next));
        if (overlap < candidate->payload.size()) {
            const size_t count = candidate->payload.size() - overlap;
            stream.buffer.insert(stream.buffer.end(), candidate->payload.begin() + overlap, candidate->payload.end());
            stream.next += static_cast<uint32_t>(count);
        }
        stream.pendingBytes -= candidate->payload.size();
        stream.pending.erase(candidate);
    }
    size_t consumed = 0;
    while (stream.buffer.size() - consumed >= 2) {
        const size_t length = (stream.buffer[consumed] << 8) | stream.buffer[consumed + 1];
        if (length < 12) {
            result.warning = "Invalid TCP DNS message length";
            streams.erase(it);
            return result;
        }
        if (stream.buffer.size() - consumed < length + 2) break;
        result.messages.emplace_back(stream.buffer.begin() + consumed + 2,
                                     stream.buffer.begin() + consumed + 2 + length);
        consumed += length + 2;
    }
    if (consumed)
        stream.buffer.erase(stream.buffer.begin(), stream.buffer.begin() + consumed);
    if (fin) {
        if (!stream.buffer.empty() || !stream.pending.empty())
            result.warning = "TCP stream closed with incomplete DNS data";
        streams.erase(it);
    }
    return result;
}
}
