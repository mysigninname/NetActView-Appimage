// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_message.h"

#include <cstdlib>
#include <iostream>

static void check(bool condition, const char *description)
{
    if (!condition) {
        std::cerr << "FAIL: " << description << '\n';
        std::exit(1);
    }
}

int main()
{
    const std::vector<uint8_t> query{
        0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
        0x07,'e','x','a','m','p','l','e',0x03,'c','o','m',0, 0,1, 0,1
    };
    std::string error;
    const auto parsed = dns::parseMessage(query, error);
    check(parsed && parsed->name == "example.com" && parsed->id == 0x1234 &&
          parsed->type == 1 && !parsed->response, "decode DNS question");
    auto response = query;
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    const std::vector<uint8_t> answer{0xc0,0x0c, 0,1, 0,1, 0,0,0,1, 0,4, 192,0,2,1};
    response.insert(response.end(), answer.begin(), answer.end());
    const auto reply = dns::parseMessage(response, error);
    check(reply && reply->response && reply->answers.size() == 1 &&
          reply->answers[0] == "A: 192.0.2.1", "decode compressed response");
    response.pop_back();
    check(!dns::parseMessage(response, error) && !error.empty(), "reject truncated answer");
    auto loop = query;
    loop[12] = 0xc0;
    loop[13] = 0x0c;
    check(!dns::parseMessage(loop, error), "reject compression loop");
    auto control = query;
    control[13] = '\n';
    const auto escaped = dns::parseMessage(control, error);
    check(escaped && escaped->name.find("\\010") != std::string::npos, "escape control characters");
    check(!dns::parseMessage({}, error), "reject short message");
    std::cout << "DNS message tests passed\n";
}
