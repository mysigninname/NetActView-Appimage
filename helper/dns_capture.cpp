// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_pipeline.h"
#include "dns_attribution.h"

#include <arpa/inet.h>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <linux/capability.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <pwd.h>
#include <set>
#include <string>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

void installHelper();
void installAllHelpers();

namespace {
std::string jsonString(const std::string &text)
{
    std::string result = "\"";
    for (unsigned char ch : text) {
        if (ch == '"' || ch == '\\') {
            result += '\\';
            result += static_cast<char>(ch);
        } else if (ch < 32 || ch >= 127) {
            char buffer[7];
            std::snprintf(buffer, sizeof buffer, "\\u%04x", static_cast<unsigned>(ch));
            result += buffer;
        } else {
            result += static_cast<char>(ch);
        }
    }
    return result + '"';
}

bool sendLine(const std::string &line)
{
    const std::string framed = line + '\n';
    size_t written = 0;
    while (written < framed.size()) {
        const ssize_t count = write(STDOUT_FILENO, framed.data() + written, framed.size() - written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            std::fprintf(stderr, "Cannot deliver capture output: %s\n", std::strerror(errno));
            return false;
        }
        written += static_cast<size_t>(count);
    }
    return true;
}

bool sendEvents(const std::vector<dns::Event> &events)
{
    for (const auto &event : events) {
        const std::string line = "{\"transport\":" + jsonString(event.transport) +
            ",\"client\":" + jsonString(event.client) + ",\"server\":" + jsonString(event.server) +
            ",\"name\":" + jsonString(event.name) + ",\"type\":" + std::to_string(event.type) +
            ",\"id\":" + std::to_string(event.id) + ",\"clientPort\":" +
            std::to_string(event.clientPort) + ",\"class\":" +
            std::to_string(event.recordClass) + ",\"serverPort\":" +
            std::to_string(event.serverPort) + ",\"queryTimestampNs\":" +
            jsonString(std::to_string(event.queryTimestampNs)) +
            ",\"result\":" + jsonString(event.result) + ",\"timedOut\":" +
            (event.timedOut ? "true" : "false") + "}";
        if (!sendLine(line)) return false;
    }
    return true;
}

bool localAddresses(const char *interfaceName, unsigned index,
                    std::set<std::string> &addresses, bool &loopback)
{
    if (if_nametoindex(interfaceName) != index) return false;
    ifaddrs *list = nullptr;
    if (getifaddrs(&list) != 0) return false;
    std::set<std::string> current;
    bool found = false;
    bool isLoopback = false;
    for (const ifaddrs *entry = list; entry; entry = entry->ifa_next) {
        if (entry->ifa_name && std::strcmp(entry->ifa_name, interfaceName) == 0) {
            found = true;
            isLoopback = (entry->ifa_flags & IFF_LOOPBACK) != 0;
        }
        if (!entry->ifa_addr) continue;
        char buffer[INET6_ADDRSTRLEN];
        const void *address = nullptr;
        const int family = entry->ifa_addr->sa_family;
        if (family == AF_INET)
            address = &reinterpret_cast<const sockaddr_in *>(entry->ifa_addr)->sin_addr;
        else if (family == AF_INET6)
            address = &reinterpret_cast<const sockaddr_in6 *>(entry->ifa_addr)->sin6_addr;
        if (address && inet_ntop(family, address, buffer, sizeof buffer))
            current.emplace(buffer);
    }
    freeifaddrs(list);
    if (!found || current.empty()) return false;
    addresses = std::move(current);
    loopback = isLoopback;
    return true;
}

int capture(const char *interfaceName, bool withAttribution)
{
    if (std::strlen(interfaceName) == 0 || std::strlen(interfaceName) >= IF_NAMESIZE ||
        std::strcmp(interfaceName, "any") == 0) {
        std::fputs("Select a specific network interface.\n", stderr);
        return 1;
    }
    const unsigned index = if_nametoindex(interfaceName);
    if (!index) {
        std::fprintf(stderr, "Cannot find interface: %s\n", std::strerror(errno));
        return 1;
    }
    char *end = nullptr;
    errno = 0;
    const char *invoker = std::getenv("PKEXEC_UID");
    const unsigned long invokingUid = std::strtoul(invoker, &end, 10);
    if (errno || end == invoker || *end || invokingUid == 0 || invokingUid > UINT_MAX) {
        std::fputs("Invalid invoking user.\n", stderr);
        return 1;
    }
    const passwd *account = getpwuid(static_cast<uid_t>(invokingUid));
    if (!account || account->pw_uid != invokingUid) {
        std::fputs("Cannot determine invoking user.\n", stderr);
        return 1;
    }
    struct stat inputStat{}, outputStat{};
    if (fstat(STDIN_FILENO, &inputStat) != 0 || fstat(STDOUT_FILENO, &outputStat) != 0 ||
        !S_ISFIFO(inputStat.st_mode) || !S_ISFIFO(outputStat.st_mode)) {
        std::fputs("Capture requires controller input and output pipes.\n", stderr);
        return 1;
    }
    const gid_t group = account->pw_gid;
    const int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, htons(ETH_P_ALL));
    if (fd < 0) {
        std::fprintf(stderr, "Cannot open capture socket: %s\n", std::strerror(errno));
        return 1;
    }
    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = static_cast<int>(index);
    if (bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof address) != 0) {
        std::fprintf(stderr, "Cannot bind capture interface: %s\n", std::strerror(errno));
        close(fd);
        return 1;
    }
    std::string attributionError;
    std::string attributionWarning;
    DnsAttributionHandle attribution;
    if (withAttribution)
        attribution = openDnsAttribution(attributionError, attributionWarning);
    __user_cap_header_struct capHeader{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct caps[2]{};
    uid_t realUid, effectiveUid, savedUid;
    gid_t realGid, effectiveGid, savedGid;
    if (setgroups(0, nullptr) != 0 || setresgid(group, group, group) != 0 ||
        setresuid(static_cast<uid_t>(invokingUid), static_cast<uid_t>(invokingUid),
                  static_cast<uid_t>(invokingUid)) != 0 ||
        syscall(SYS_capset, &capHeader, caps) != 0 ||
        prctl(PR_SET_DUMPABLE, 0) != 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        getresuid(&realUid, &effectiveUid, &savedUid) != 0 ||
        getresgid(&realGid, &effectiveGid, &savedGid) != 0 ||
        realUid != invokingUid || effectiveUid != invokingUid || savedUid != invokingUid ||
        realGid != group || effectiveGid != group || savedGid != group ||
        getgroups(0, nullptr) != 0 ||
        syscall(SYS_capget, &capHeader, caps) != 0 ||
        caps[0].effective || caps[0].permitted || caps[0].inheritable ||
        caps[1].effective || caps[1].permitted || caps[1].inheritable) {
        std::fprintf(stderr, "Cannot drop capture privileges: %s\n", std::strerror(errno));
        close(fd);
        return 1;
    }
    const int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags < 0 || fcntl(STDOUT_FILENO, F_SETFL, flags | O_NONBLOCK) < 0) {
        std::fprintf(stderr, "Cannot configure capture output: %s\n", std::strerror(errno));
        close(fd);
        return 1;
    }
    std::set<std::string> local;
    bool loopback = false;
    if (!localAddresses(interfaceName, index, local, loopback)) {
        std::fputs("Cannot obtain local IP addresses.\n", stderr);
        close(fd);
        return 1;
    }
    if (!sendLine(attribution ? "{\"ready\":true,\"attributionReady\":true}" : "{\"ready\":true}") ||
        (!attributionError.empty() &&
         !sendLine("{\"attributionError\":" + jsonString(attributionError) + "}")) ||
        (!attributionWarning.empty() &&
         !sendLine("{\"warning\":" + jsonString(attributionWarning) + ",\"count\":1}"))) {
        close(fd);
        return 1;
    }
    dns::Pipeline pipeline;
    auto refresh = dns::Tracker::Clock::now();
    unsigned long long warnings = 0;
    std::string firstWarning;
    pollfd descriptors[]{{fd, POLLIN, 0}, {STDIN_FILENO, POLLIN, 0},
                         {attribution ? dnsAttributionFd(*attribution) : -1, POLLIN, 0}};
    uint8_t bytes[65536];
    for (;;) {
        const int ready = poll(descriptors, 3, 500);
        if (ready < 0) {
            if (errno == EINTR) continue;
            std::fprintf(stderr, "Capture poll failed: %s\n", std::strerror(errno));
            close(fd);
            return 1;
        }
        if (descriptors[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) break;
        if (attribution && descriptors[2].revents &&
            (descriptors[2].revents != POLLIN || !consumeDnsAttribution(*attribution))) {
            attribution.reset();
            descriptors[2].fd = -1;
            if (!sendLine("{\"attributionError\":\"Cannot consume or forward eBPF events.\"}")) {
                close(fd);
                return 1;
            }
        }
        if (descriptors[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            std::fputs("Capture socket failed.\n", stderr);
            close(fd);
            return 1;
        }
        const auto now = dns::Tracker::Clock::now();
        if (now - refresh >= std::chrono::seconds(5)) {
            if (!localAddresses(interfaceName, index, local, loopback)) {
                std::fputs("Cannot refresh local IP addresses.\n", stderr);
                close(fd);
                return 1;
            }
            tpacket_stats stats{};
            socklen_t statsLength = sizeof stats;
            if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &stats, &statsLength) != 0) {
                std::fprintf(stderr, "Cannot read capture statistics: %s\n", std::strerror(errno));
                close(fd);
                return 1;
            }
            if (stats.tp_drops &&
                !sendLine("{\"dropped\":" + std::to_string(stats.tp_drops) + "}")) {
                close(fd);
                return 1;
            }
            if (warnings && !sendLine("{\"warning\":" + jsonString(firstWarning) +
                                      ",\"count\":" + std::to_string(warnings) + "}")) {
                close(fd);
                return 1;
            }
            warnings = 0;
            firstWarning.clear();
            refresh = now;
        }
        if (!sendEvents(pipeline.expire(now))) { close(fd); return 1; }
        if (!(descriptors[0].revents & POLLIN)) continue;
        sockaddr_ll packetAddress{};
        socklen_t addressLength = sizeof packetAddress;
        const ssize_t length = recvfrom(fd, bytes, sizeof bytes, 0,
                                        reinterpret_cast<sockaddr *>(&packetAddress), &addressLength);
        if (length < 0) {
            if (errno == EAGAIN || errno == EINTR) continue;
            std::fprintf(stderr, "Capture read failed: %s\n", std::strerror(errno));
            close(fd);
            return 1;
        }
        if (packetAddress.sll_protocol != htons(ETH_P_IP) &&
            packetAddress.sll_protocol != htons(ETH_P_IPV6))
            continue;
        const bool outgoing = packetAddress.sll_pkttype == PACKET_OUTGOING;
        if ((!outgoing && packetAddress.sll_pkttype != PACKET_HOST) || (loopback && outgoing))
            continue;
        std::vector<uint8_t> wire(bytes, bytes + length);
        std::string error;
        const auto candidate = dns::parseIpPacket(wire, local, error);
        if (!candidate) {
            if (!error.empty()) {
                if (warnings == 0) firstWarning = error;
                if (warnings < ULLONG_MAX) ++warnings;
            }
            continue;
        }
        if (!localAddresses(interfaceName, index, local, loopback)) {
            std::fputs("Cannot refresh local IP addresses.\n", stderr);
            close(fd);
            return 1;
        }
        if (!local.count(outgoing ? candidate->source.address : candidate->destination.address))
            continue;
        auto result = pipeline.ingest(*candidate, now);
        for (const auto &warning : result.warnings) {
            if (warnings == 0) firstWarning = warning;
            if (warnings < ULLONG_MAX) ++warnings;
        }
        if (!sendEvents(result.events)) { close(fd); return 1; }
    }
    close(fd);
    return 0;
}
}

int main(int argc, char **argv)
{
    if (argc == 2 && std::strcmp(argv[1], "--install") == 0) {
        if (geteuid() != 0 || !std::getenv("PKEXEC_UID")) {
            std::fputs("Installation must be authorized with pkexec.\n", stderr);
            return 1;
        }
        try {
            installHelper();
            return 0;
        } catch (const std::exception &error) {
            std::fprintf(stderr, "DNS capture helper installation failed: %s\n", error.what());
            return 1;
        }
    }
    if (argc == 2 && std::strcmp(argv[1], "--install-all") == 0) {
        if (geteuid() != 0 || !std::getenv("PKEXEC_UID")) {
            std::fputs("Installation must be authorized with pkexec.\n", stderr);
            return 1;
        }
        try {
            installAllHelpers();
            return 0;
        } catch (const std::exception &error) {
            std::fprintf(stderr, "Helper installation failed: %s\n", error.what());
            return 1;
        }
    }
    if (geteuid() != 0 || !std::getenv("PKEXEC_UID")) {
        std::fputs("DNS capture must be started by pkexec.\n", stderr);
        return 1;
    }
    const bool withAttribution = argc == 4 && std::strcmp(argv[3], "--with-attribution") == 0;
    if ((argc != 3 && !withAttribution) || std::strcmp(argv[1], "--capture") != 0) {
        std::fputs("Usage: netactview-dns-history --capture INTERFACE [--with-attribution]\n", stderr);
        return 1;
    }
    return capture(argv[2], withAttribution);
}
