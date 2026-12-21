// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_attribution_blob.h"
#include "dns_message.h"
#include "dns_packet.h"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <memory>
#include <poll.h>
#include <pwd.h>
#include <string>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>
#include <vector>

void installHelper();

namespace {
struct AttributionEvent {
    uint64_t timestampNs;
    uint32_t pid;
    uint32_t length;
    char comm[16];
    uint8_t packet[4096];
};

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

int trace()
{
    const char *invoker = std::getenv("PKEXEC_UID");
    if (geteuid() != 0 || !invoker) {
        std::fputs("DNS attribution must be started by pkexec.\n", stderr);
        return 1;
    }
    char *end = nullptr;
    errno = 0;
    const unsigned long uid = std::strtoul(invoker, &end, 10);
    if (errno || end == invoker || *end || uid == 0 || uid > UINT_MAX) {
        std::fputs("Invalid invoking user.\n", stderr);
        return 1;
    }
    struct stat input{}, output{}, netns{};
    if (fstat(STDIN_FILENO, &input) || fstat(STDOUT_FILENO, &output) ||
        !S_ISFIFO(input.st_mode) || !S_ISFIFO(output.st_mode) ||
        stat("/proc/self/ns/net", &netns) || !netns.st_ino || netns.st_ino > UINT32_MAX) {
        std::fputs("DNS attribution requires controller pipes and a network namespace.\n", stderr);
        return 1;
    }
    const passwd *account = getpwuid(static_cast<uid_t>(uid));
    if (!account || account->pw_uid != uid) {
        std::fputs("Cannot determine invoking user.\n", stderr);
        return 1;
    }
    const gid_t group = account->pw_gid;

    std::unique_ptr<bpf_object, decltype(&bpf_object__close)> object(
        bpf_object__open_mem(dnsAttributionBpfObject, dnsAttributionBpfObjectSize, nullptr),
        bpf_object__close);
    if (!object || bpf_object__load(object.get())) {
        std::fputs("Cannot load DNS attribution eBPF programs. Kernel BTF and tracing support are required.\n", stderr);
        return 1;
    }
    const int config = bpf_object__find_map_fd_by_name(object.get(), "capture_netns");
    const uint32_t zero = 0, namespaceId = netns.st_ino;
    if (config < 0 || bpf_map_update_elem(config, &zero, &namespaceId, BPF_ANY)) {
        std::fputs("Cannot configure the eBPF network namespace filter.\n", stderr);
        return 1;
    }
    using Link = std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)>;
    std::vector<Link> links;
    bpf_program *program;
    bpf_object__for_each_program(program, object.get()) {
        Link link(bpf_program__attach_trace(program), bpf_link__destroy);
        if (!link) {
            std::fprintf(stderr, "Cannot attach %s: %s\n", bpf_program__name(program), std::strerror(errno));
            return 1;
        }
        links.push_back(std::move(link));
    }
    const int events = bpf_object__find_map_fd_by_name(object.get(), "events");
    std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> ring(
        events >= 0 ? ring_buffer__new(events, ringCallback, nullptr, nullptr) : nullptr, ring_buffer__free);
    if (!ring) {
        std::fputs("Cannot open the eBPF event ring.\n", stderr);
        return 1;
    }

    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct caps[2]{};
    if (setgroups(0, nullptr) || setresgid(group, group, group) ||
        setresuid(uid, uid, uid) || syscall(SYS_capset, &header, caps) ||
        prctl(PR_SET_DUMPABLE, 0) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        getgroups(0, nullptr) != 0) {
        std::fprintf(stderr, "Cannot drop eBPF helper privileges: %s\n", std::strerror(errno));
        return 1;
    }
    const int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags < 0 || fcntl(STDOUT_FILENO, F_SETFL, flags | O_NONBLOCK) < 0 ||
        !writeLine("{\"ready\":true}")) {
        std::fputs("Cannot send eBPF readiness to the controller.\n", stderr);
        return 1;
    }
    pollfd descriptors[]{{ring_buffer__epoll_fd(ring.get()), POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
    for (;;) {
        if (poll(descriptors, 2, -1) < 0) {
            if (errno == EINTR) continue;
            std::fprintf(stderr, "eBPF poll failed: %s\n", std::strerror(errno));
            return 1;
        }
        if (descriptors[1].revents) return 0;
        if (descriptors[0].revents != POLLIN || ring_buffer__consume(ring.get()) < 0) {
            std::fputs("Cannot consume or forward eBPF events.\n", stderr);
            return 1;
        }
    }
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
            std::fprintf(stderr, "DNS attribution installation failed: %s\n", error.what());
            return 1;
        }
    }
    if (argc != 2 || std::strcmp(argv[1], "--trace") != 0) {
        std::fputs("Usage: netactview-dns-attribution --trace\n", stderr);
        return 1;
    }
    return trace();
}
