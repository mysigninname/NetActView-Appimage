// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <memory>
#include <string>

class DnsAttribution;
struct DnsAttributionDeleter {
    void operator()(DnsAttribution *attribution) const;
};
using DnsAttributionHandle = std::unique_ptr<DnsAttribution, DnsAttributionDeleter>;

DnsAttributionHandle openDnsAttribution(std::string &error, std::string &warning);
int dnsAttributionFd(const DnsAttribution &attribution);
bool consumeDnsAttribution(DnsAttribution &attribution);
