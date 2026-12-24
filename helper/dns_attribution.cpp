// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_attribution_blob.h"
#include "dns_attribution.h"
#include "dns_message.h"
#include "dns_packet.h"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {
struct AttributionEvent {
    uint64_t timestampNs;
    uint32_t pid;
    uint32_t length;
    char comm[16];
    uint8_t packet[4096];
};

struct TcpAttributionEvent {
    uint64_t timestampNs;
    uint32_t pid;
    uint16_t family;
    uint16_t clientPort;
    uint8_t snapshot;
    uint8_t reserved[7];
    char comm[16];
    uint8_t client[16];
    uint8_t server[16];
};
static_assert(sizeof(TcpAttributionEvent) == 72);

std::string jsonString(const std::string &text)
{
    std::string result = "\"";
    for (unsigned char ch : text) {
        if (ch == '"' || ch == '\\') {
            result += '\\';
            result += static_cast<char>(ch);
        } else if (ch < 32 || ch >= 127) {
            char escaped[7];
            std::snprintf(escaped, sizeof escaped, "\\u%04x", static_cast<unsigned>(ch));
            result += escaped;
        } else {
            result += static_cast<char>(ch);
        }
    }
    return result + '"';
}

bool writeLine(const std::string &line)
{
    const std::string data = line + '\n';
    ssize_t written;
    do {
        written = write(STDOUT_FILENO, data.data(), data.size());
    } while (written < 0 && errno == EINTR);
    return written == static_cast<ssize_t>(data.size());
}

int ringCallback(void *, void *data, size_t size)
{
    if (size == sizeof(TcpAttributionEvent)) {
        const auto &event = *static_cast<const TcpAttributionEvent *>(data);
        if (!event.pid || !event.clientPort ||
            (event.family != AF_INET && event.family != AF_INET6)) return 0;
        int family = event.family;
        const uint8_t *clientBytes = event.client, *serverBytes = event.server;
        in6_addr client6{}, server6{};
        if (family == AF_INET6) {
            std::memcpy(&client6, clientBytes, sizeof client6);
            std::memcpy(&server6, serverBytes, sizeof server6);
            if (IN6_IS_ADDR_V4MAPPED(&client6) && IN6_IS_ADDR_V4MAPPED(&server6)) {
                family = AF_INET;
                clientBytes += 12;
                serverBytes += 12;
            }
        }
        char client[INET6_ADDRSTRLEN], server[INET6_ADDRSTRLEN];
        if (!inet_ntop(family, clientBytes, client, sizeof client) ||
            !inet_ntop(family, serverBytes, server, sizeof server)) return 0;
        return writeLine("{\"attribution\":true,\"timestampNs\":" +
            jsonString(std::to_string(event.timestampNs)) + ",\"pid\":" +
            jsonString(std::to_string(event.pid)) + ",\"process\":" +
            jsonString(std::string(event.comm, strnlen(event.comm, sizeof event.comm))) +
            ",\"transport\":\"TCP\",\"client\":" + jsonString(client) +
            ",\"clientPort\":" + std::to_string(event.clientPort) +
            ",\"server\":" + jsonString(server) + ",\"serverPort\":53,\"snapshot\":" +
            (event.snapshot ? "true" : "false") + "}") ? 0 : -EIO;
    }
    if (size != sizeof(AttributionEvent)) return -EPROTO;
    const auto &event = *static_cast<const AttributionEvent *>(data);
    if (event.length < 20 || event.length > sizeof(event.packet) || !event.pid) return 0;
    const bool ipv6 = event.packet[0] >> 4 == 6;
    if (ipv6 && event.length < 40) return 0;
    char source[INET6_ADDRSTRLEN];
    if (!inet_ntop(ipv6 ? AF_INET6 : AF_INET, event.packet + (ipv6 ? 8 : 12),
                   source, sizeof source)) return 0;
    std::string error;
    const auto packet = dns::parseIpPacket(
        std::vector<uint8_t>(event.packet, event.packet + event.length), {source}, error);
    if (!packet || packet->transport != "UDP" || packet->destination.port != 53) return 0;
    const auto message = dns::parseMessage(packet->payload, error);
    if (!message || message->response) return 0;
    return writeLine("{\"attribution\":true,\"timestampNs\":" +
        jsonString(std::to_string(event.timestampNs)) + ",\"pid\":" +
        jsonString(std::to_string(event.pid)) + ",\"process\":" +
        jsonString(std::string(event.comm, strnlen(event.comm, sizeof event.comm))) +
        ",\"transport\":\"UDP\",\"client\":" + jsonString(packet->source.address) +
        ",\"clientPort\":" + std::to_string(packet->source.port) +
        ",\"server\":" + jsonString(packet->destination.address) +
        ",\"serverPort\":" + std::to_string(packet->destination.port) +
        ",\"id\":" + std::to_string(message->id) + ",\"name\":" +
        jsonString(message->name) + ",\"type\":" + std::to_string(message->type) +
        ",\"class\":" + std::to_string(message->recordClass) + "}") ? 0 : -EIO;
}

}

class DnsAttribution {
public:
    using Link = std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)>;
    std::unique_ptr<bpf_object, decltype(&bpf_object__close)> object{nullptr, bpf_object__close};
    std::vector<Link> links;
    std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> ring{nullptr, ring_buffer__free};
};

void DnsAttributionDeleter::operator()(DnsAttribution *attribution) const
{
    delete attribution;
}

DnsAttributionHandle openDnsAttribution(std::string &error, std::string &warning)
{
    struct stat netns{};
    if (stat("/proc/self/ns/net", &netns) || !netns.st_ino || netns.st_ino > UINT32_MAX) {
        error = "Cannot determine the DNS attribution network namespace.";
        return {};
    }
    DnsAttributionHandle attribution(new DnsAttribution);
    auto load = [&](bool withSnapshot, bool withTcp) {
        attribution->object.reset(bpf_object__open_mem(dnsAttributionBpfObject, dnsAttributionBpfObjectSize, nullptr));
        if (!attribution->object) return false;
        if (!withSnapshot) {
            auto *snapshot = bpf_object__find_program_by_name(attribution->object.get(), "snapshot_tcp_sockets");
            if (!snapshot || bpf_program__set_autoload(snapshot, false)) return false;
        }
        if (!withTcp) {
            for (const char *name : {"trace_tcp_send", "trace_tcp_send_return"}) {
                auto *program = bpf_object__find_program_by_name(attribution->object.get(), name);
                if (!program || bpf_program__set_autoload(program, false)) return false;
            }
        }
        return bpf_object__load(attribution->object.get()) == 0;
    };
    if (!load(true, true)) {
        if (load(false, true))
            warning = "TCP socket snapshot unavailable; existing sockets may not be attributed.";
        else if (load(false, false))
            warning = "TCP process attribution unavailable; UDP attribution continues.";
        else {
            error = "Cannot load DNS attribution eBPF programs. Kernel BTF and tracing support are required.";
            return {};
        }
    }
    auto *object = attribution->object.get();
    if (!object) {
        error = "Cannot load DNS attribution eBPF programs. Kernel BTF and tracing support are required.";
        return {};
    }
    const int config = bpf_object__find_map_fd_by_name(object, "capture_netns");
    const uint32_t zero = 0, namespaceId = netns.st_ino;
    if (config < 0 || bpf_map_update_elem(config, &zero, &namespaceId, BPF_ANY)) {
        error = "Cannot configure the eBPF network namespace filter.";
        return {};
    }
    bpf_program *program, *snapshot = nullptr;
    bpf_object__for_each_program(program, object) {
        if (!bpf_program__autoload(program)) continue;
        if (bpf_program__expected_attach_type(program) == BPF_TRACE_ITER) {
            snapshot = program;
            continue;
        }
        DnsAttribution::Link link(bpf_program__attach_trace(program), bpf_link__destroy);
        if (!link) {
            error = std::string("Cannot attach ") + bpf_program__name(program) + ": " + std::strerror(errno);
            return {};
        }
        attribution->links.push_back(std::move(link));
    }
    const int events = bpf_object__find_map_fd_by_name(object, "events");
    if (events >= 0)
        attribution->ring.reset(ring_buffer__new(events, ringCallback, nullptr, nullptr));
    if (!attribution->ring || dnsAttributionFd(*attribution) < 0) {
        error = "Cannot open the eBPF event ring.";
        return {};
    }
    if (snapshot) {
        DnsAttribution::Link link(bpf_program__attach_iter(snapshot, nullptr), bpf_link__destroy);
        const int fd = link ? bpf_iter_create(bpf_link__fd(link.get())) : -1;
        if (fd < 0) {
            warning = "TCP socket snapshot unavailable; existing sockets may not be attributed.";
        } else {
            char buffer[256];
            ssize_t count;
            do {
                count = read(fd, buffer, sizeof buffer);
            } while (count > 0 || (count < 0 && errno == EINTR));
            if (count < 0)
                warning = "TCP socket snapshot incomplete; existing sockets may not be attributed.";
            close(fd);
        }
    }
    return attribution;
}

int dnsAttributionFd(const DnsAttribution &attribution)
{
    return ring_buffer__epoll_fd(attribution.ring.get());
}

bool consumeDnsAttribution(DnsAttribution &attribution)
{
    return ring_buffer__poll(attribution.ring.get(), 0) >= 0;
}
