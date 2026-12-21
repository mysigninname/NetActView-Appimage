// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace dns {
struct Message {
    uint16_t id = 0;
    uint16_t type = 0;
    uint16_t recordClass = 0;
    bool response = false;
    bool truncated = false;
    uint8_t responseCode = 0;
    std::string name;
    std::vector<std::string> answers;
};

std::optional<Message> parseMessage(const std::vector<uint8_t> &wire, std::string &error);
}
