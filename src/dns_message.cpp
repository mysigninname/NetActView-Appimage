// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_message.h"

#include <arpa/inet.h>
#include <cstdio>

namespace dns {
namespace {
uint16_t read16(const std::vector<uint8_t> &data, size_t offset)
{
    return static_cast<uint16_t>((data[offset] << 8) | data[offset + 1]);
}

bool readName(const std::vector<uint8_t> &data, size_t &offset, std::string &name)
{
    size_t cursor = offset, afterPointer = 0, wireLength = 1;
    bool jumped = false;
    name.clear();
    for (size_t steps = 0; steps < 128; ++steps) {
        if (cursor >= data.size()) return false;
        const uint8_t length = data[cursor++];
        if ((length & 0xc0) == 0xc0) {
            if (cursor >= data.size()) return false;
            const size_t target = ((length & 0x3f) << 8) | data[cursor++];
            if (target >= cursor - 2) return false;
            if (!jumped) afterPointer = cursor;
            jumped = true;
            cursor = target;
            continue;
        }
        if ((length & 0xc0) != 0 || length > 63) return false;
        if (length == 0) {
            offset = jumped ? afterPointer : cursor;
            if (name.empty()) name = ".";
            return true;
        }
        if (cursor + length > data.size() || wireLength + length + 1 > 255) return false;
        wireLength += length + 1;
        if (!name.empty()) name += '.';
        for (size_t i = 0; i < length; ++i) {
            const unsigned char c = data[cursor++];
            if (c >= 33 && c <= 126 && c != '.' && c != '\\') {
                name += static_cast<char>(c);
            } else {
                char escaped[5];
                std::snprintf(escaped, sizeof escaped, "\\%03u", static_cast<unsigned>(c));
                name += escaped;
            }
        }
    }
    return false;
}
}

std::optional<Message> parseMessage(const std::vector<uint8_t> &wire, std::string &error)
{
    error.clear();
    auto invalid = [&error](const char *message) -> std::optional<Message> {
        error = message;
        return std::nullopt;
    };
    if (wire.size() < 12 || wire.size() > 65535)
        return invalid("Invalid DNS message size");
    const uint16_t flags = read16(wire, 2);
    const uint16_t questions = read16(wire, 4), answers = read16(wire, 6);
    const uint16_t authority = read16(wire, 8), additional = read16(wire, 10);
    if (questions != 1 || static_cast<unsigned>(answers) + authority + additional > 512)
        return invalid("Unsupported DNS record count");
    Message result;
    result.id = read16(wire, 0);
    result.response = (flags & 0x8000) != 0;
    result.truncated = (flags & 0x0200) != 0;
    result.responseCode = flags & 0x0f;
    size_t offset = 12;
    if (!readName(wire, offset, result.name) || offset + 4 > wire.size())
        return invalid("Invalid DNS question");
    result.type = read16(wire, offset);
    result.recordClass = read16(wire, offset + 2);
    offset += 4;
    const unsigned records = static_cast<unsigned>(answers) + authority + additional;
    for (unsigned i = 0; i < records; ++i) {
        std::string owner;
        if (!readName(wire, offset, owner) || offset + 10 > wire.size())
            return invalid("Invalid DNS record header");
        const uint16_t type = read16(wire, offset), cls = read16(wire, offset + 2);
        const size_t length = read16(wire, offset + 8);
        offset += 10;
        const size_t end = offset + length;
        if (end > wire.size()) return invalid("Truncated DNS record");
        if (i < answers && cls == 1) {
            char address[INET6_ADDRSTRLEN];
            if ((type == 1 && length == 4) || (type == 28 && length == 16)) {
                const int family = type == 1 ? AF_INET : AF_INET6;
                if (!inet_ntop(family, wire.data() + offset, address, sizeof address))
                    return invalid("Invalid DNS address");
                result.answers.emplace_back(std::string(type == 1 ? "A: " : "AAAA: ") + address);
            } else if (type == 5 || type == 12 || type == 2) {
                std::string target;
                size_t position = offset;
                if (!readName(wire, position, target) || position != end)
                    return invalid("Invalid DNS name record");
                result.answers.emplace_back(std::string(type == 5 ? "CNAME: " : type == 12 ? "PTR: " : "NS: ") + target);
            }
        }
        offset = end;
    }
    if (offset != wire.size()) return invalid("Unexpected trailing DNS data");
    return result;
}
}
