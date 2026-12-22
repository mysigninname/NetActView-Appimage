// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <cstdio>
#include <string>

namespace bandwidth_json {
inline size_t utf8SequenceLength(const std::string &text, size_t offset)
{
    const auto byte = [&](size_t index) { return static_cast<unsigned char>(text[index]); };
    const unsigned char first = byte(offset);
    size_t length;
    unsigned minimum;
    unsigned value;
    if (first < 0x80) return 1;
    if (first >= 0xc2 && first <= 0xdf) { length = 2; minimum = 0x80; value = first & 0x1f; }
    else if (first >= 0xe0 && first <= 0xef) { length = 3; minimum = 0x800; value = first & 0x0f; }
    else if (first >= 0xf0 && first <= 0xf4) { length = 4; minimum = 0x10000; value = first & 0x07; }
    else return 0;
    if (offset + length > text.size()) return 0;
    for (size_t i = 1; i < length; ++i) {
        if ((byte(offset + i) & 0xc0) != 0x80) return 0;
        value = (value << 6) | (byte(offset + i) & 0x3f);
    }
    if (value < minimum || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) return 0;
    return length;
}

// Encodes untrusted bytes as a JSON string of at most limit UTF-8 bytes, replacing
// invalid sequences with U+FFFD (counted as three bytes).
inline std::string string(const char *raw, size_t limit)
{
    const std::string text = raw ? raw : "";
    std::string result = "\"";
    size_t used = 0;
    for (size_t offset = 0; offset < text.size();) {
        const size_t length = utf8SequenceLength(text, offset);
        if (used + (length == 0 ? 3 : length) > limit) break;
        if (length == 0) {
            result += "\\ufffd";
            used += 3;
            ++offset;
            continue;
        }
        const unsigned char ch = static_cast<unsigned char>(text[offset]);
        if (length == 1 && (ch < 0x20 || ch == 0x7f)) {
            char buffer[7];
            std::snprintf(buffer, sizeof buffer, "\\u%04x", static_cast<unsigned>(ch));
            result += buffer;
        } else if (length == 1 && (ch == '"' || ch == '\\')) {
            result += '\\';
            result += static_cast<char>(ch);
        } else {
            result.append(text, offset, length);
        }
        used += length;
        offset += length;
    }
    return result + '"';
}
}
