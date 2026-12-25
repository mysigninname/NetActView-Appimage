// SPDX-License-Identifier: GPL-2.0-or-later
#include "activity_blob.h"
#include "activity_tracker.h"
#include "bandwidth_json.h"
#include "monitor_security.h"
#include "security_event.h"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <chrono>
#include <climits>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <poll.h>
#include <pwd.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {
struct Config {
    uint32_t netns;
    uint32_t reserved;
    uint64_t pidnsDev;
    uint64_t pidnsIno;
};
static_assert(sizeof(Config) == 24);

int outputFd = -1;

bool sendLine(const std::string &line)
{
    const std::string framed = line + '\n';
    size_t written = 0;
    while (written < framed.size()) {
        const ssize_t count = write(outputFd, framed.data() + written, framed.size() - written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        written += static_cast<size_t>(count);
    }
    return true;
}

class Monitor {
public:
    explicit Monitor(bool security) : securityMode(security) {}
    bool open(std::string &error);
    bool consume();
    bool reportLoss();
    bool finish() { links.clear(); return consume() && reportLoss(); }
    const std::string &warnings() const { return missingHooks; }
    int fd() const { return ring_buffer__epoll_fd(ring.get()); }

private:
    static int callback(void *context, void *data, size_t size);
    bool output(const activity::Record &record);
    bool outputSecurity(const activity_event &event);

    std::unique_ptr<bpf_object, decltype(&bpf_object__close)> object{nullptr, bpf_object__close};
    std::vector<std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)>> links;
    std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> ring{nullptr, ring_buffer__free};
    activity::Tracker tracker;
    int lostFd = -1;
    uint64_t reportedKernelLoss = 0, reportedTrackerLoss = 0;
    std::string missingHooks;
    bool securityMode;
};

bool Monitor::open(std::string &error)
{
    struct stat netns{}, pidns{};
    if (stat("/proc/self/ns/net", &netns) || !netns.st_ino || netns.st_ino > UINT32_MAX ||
        stat("/proc/self/ns/pid", &pidns) || !pidns.st_ino) {
        error = "Cannot determine the network and process namespaces.";
        return false;
    }
    libbpf_set_print(nullptr);
    object.reset(bpf_object__open_mem(activityBpfObject, activityBpfObjectSize, nullptr));
    if (!object) {
        error = "Cannot open activity monitoring eBPF programs.";
        return false;
    }
    std::unique_ptr<btf, decltype(&btf__free)> btf(btf__load_vmlinux_btf(), btf__free);
    if (!btf) {
        error = "Cannot read kernel BTF for activity monitoring.";
        return false;
    }
    bpf_program *program;
    bpf_object__for_each_program(program, object.get()) {
        const std::string name = bpf_program__name(program);
        if (securityMode && name != "tcp_state" &&
            name.rfind("tcp_v4_connect_", 0) != 0 && name.rfind("tcp_v6_connect_", 0) != 0 &&
            name != "trace_udp_sendmsg" && name != "trace_udpv6_sendmsg") {
            if (bpf_program__set_autoload(program, false)) {
                error = "Cannot disable unused security hooks.";
                return false;
            }
            continue;
        }
        const char *section = bpf_program__section_name(program);
        const bool entry = std::strncmp(section, "fentry/", 7) == 0;
        const bool exit = std::strncmp(section, "fexit/", 6) == 0;
        if (!entry && !exit) continue;
        const char *function = section + (entry ? 7 : 6);
        const int id = btf__find_by_name_kind(btf.get(), function, BTF_KIND_FUNC);
        const btf_type *func = id > 0 ? btf__type_by_id(btf.get(), id) : nullptr;
        const btf_type *prototype = func ? btf__type_by_id(btf.get(), func->type) : nullptr;
        const int args = prototype && btf_is_func_proto(prototype) ? btf_vlen(prototype) : -1;
        bool supported = args >= 0;
        if (name.rfind("accepted_owner_", 0) == 0) {
            supported = args >= 2 && args <= 4 && name == "accepted_owner_" + std::to_string(args);
            if ((args < 2 || args > 4) && name == "accepted_owner_2")
                missingHooks += missingHooks.empty() ? function : std::string(", ") + function;
        } else if (std::strcmp(function, "tcp_v4_connect") == 0 ||
                   std::strcmp(function, "tcp_v6_connect") == 0) {
            supported = args == 3;
            if (!supported && entry)
                missingHooks += missingHooks.empty() ? function : std::string(", ") + function;
        } else if (exit) {
            const int expected = name.find("recvmsg") == std::string::npos ? 3 : 5;
            supported = args == expected;
            if (!supported)
                missingHooks += missingHooks.empty() ? function : std::string(", ") + function;
        } else if (!supported) {
            missingHooks += missingHooks.empty() ? function : std::string(", ") + function;
        }
        if (!supported && bpf_program__set_autoload(program, false)) {
            error = "Cannot disable an unsupported activity hook.";
            return false;
        }
    }
    if (bpf_object__load(object.get())) {
        error = "Cannot load activity monitoring eBPF programs. Kernel BTF and tracing support are required.";
        return false;
    }
    const uint32_t zero = 0;
    const Config config{static_cast<uint32_t>(netns.st_ino), securityMode ? 1u : 0u,
                        static_cast<uint64_t>(pidns.st_dev), static_cast<uint64_t>(pidns.st_ino)};
    const int settings = bpf_object__find_map_fd_by_name(object.get(), "settings");
    lostFd = bpf_object__find_map_fd_by_name(object.get(), "lost");
    const int events = bpf_object__find_map_fd_by_name(object.get(), "events");
    if (settings < 0 || lostFd < 0 || events < 0 ||
        bpf_map_update_elem(settings, &zero, &config, BPF_ANY)) {
        error = "Cannot configure activity monitoring eBPF maps.";
        return false;
    }
    ring.reset(ring_buffer__new(events, callback, this, nullptr));
    if (!ring || fd() < 0) {
        error = "Cannot open the activity event ring.";
        return false;
    }
    bpf_object__for_each_program(program, object.get()) {
        if (!bpf_program__autoload(program)) continue;
        bpf_link *link = bpf_program__attach(program);
        if (!link) {
            error = std::string("Cannot attach activity hook ") + bpf_program__name(program) +
                    ": " + std::strerror(errno);
            return false;
        }
        links.emplace_back(link, bpf_link__destroy);
    }
    return true;
}

int Monitor::callback(void *context, void *data, size_t size)
{
    if (size != sizeof(activity_event)) return -EPROTO;
    auto &monitor = *static_cast<Monitor *>(context);
    const auto &event = *static_cast<const activity_event *>(data);
    if (event.kind < ACTIVITY_TCP_START || event.kind > ACTIVITY_TCP_ESTABLISHED ||
        (event.kind != ACTIVITY_DATAGRAM && !event.socket))
        return -EPROTO;
    if (monitor.securityMode)
        return !activity::isOutboundSecurityEvent(event) || monitor.outputSecurity(event) ? 0 : -EIO;
    const auto record = monitor.tracker.apply(event);
    return !record || monitor.output(*record) ? 0 : -EIO;
}

bool Monitor::outputSecurity(const activity_event &event)
{
    if (event.family != AF_INET && event.family != AF_INET6) return false;
    char local[INET6_ADDRSTRLEN], remote[INET6_ADDRSTRLEN];
    if (!inet_ntop(event.family, event.local, local, sizeof local) ||
        !inet_ntop(event.family, event.remote, remote, sizeof remote))
        return false;
    const std::string name(event.owner.comm, strnlen(event.owner.comm, sizeof event.owner.comm));
    return sendLine("{\"event\":\"outbound\",\"protocol\":" +
                    bandwidth_json::string(event.protocol == IPPROTO_TCP ? "TCP" : "UDP", 16) +
                    ",\"pid\":" + std::to_string(event.owner.pid) +
                    ",\"process\":" + bandwidth_json::string(name.c_str(), 16) +
                    ",\"local\":" + bandwidth_json::string(local, INET6_ADDRSTRLEN) +
                    ",\"remote\":" + bandwidth_json::string(remote, INET6_ADDRSTRLEN) +
                    ",\"localPort\":" + std::to_string(event.local_port) +
                    ",\"remotePort\":" + std::to_string(event.remote_port) + "}");
}

bool Monitor::output(const activity::Record &record)
{
    const activity_event &event = record.event;
    if (event.family != AF_INET && event.family != AF_INET6) return false;
    char local[INET6_ADDRSTRLEN], remote[INET6_ADDRSTRLEN];
    if (!inet_ntop(event.family, event.local, local, sizeof local) ||
        !inet_ntop(event.family, event.remote, remote, sizeof remote))
        return false;
    const char *protocol = event.protocol == IPPROTO_TCP ? "TCP" :
                           event.protocol == IPPROTO_UDP ? "UDP" :
                           event.protocol == IPPROTO_ICMP ? "ICMP" :
                           event.protocol == IPPROTO_ICMPV6 ? "ICMPv6" : nullptr;
    if (!protocol) return false;
    const std::string name(event.owner.comm, strnlen(event.owner.comm, sizeof event.owner.comm));
    return sendLine("{\"event\":\"activity\",\"protocol\":" + bandwidth_json::string(protocol, 16) +
                    ",\"pid\":" + std::to_string(event.owner.pid) +
                    ",\"process\":" + bandwidth_json::string(name.c_str(), 16) +
                    ",\"local\":" + bandwidth_json::string(local, INET6_ADDRSTRLEN) +
                    ",\"remote\":" + bandwidth_json::string(remote, INET6_ADDRSTRLEN) +
                    ",\"localPort\":" + std::to_string(event.local_port) +
                    ",\"remotePort\":" + std::to_string(event.remote_port) +
                    ",\"direction\":" + bandwidth_json::string(
                        event.protocol == IPPROTO_TCP ? (event.incoming ? "connection" : "attempt")
                                                      : event.incoming ? "received" : "sent", 16) +
                    ",\"durationNs\":" + std::to_string(record.durationNs) + "}");
}

bool Monitor::consume()
{
    return ring_buffer__consume(ring.get()) >= 0;
}

bool Monitor::reportLoss()
{
    const uint32_t zero = 0;
    uint64_t kernelLoss = 0;
    if (bpf_map_lookup_elem(lostFd, &zero, &kernelLoss)) return false;
    const uint64_t trackerLoss = tracker.evicted();
    if (kernelLoss == reportedKernelLoss && trackerLoss == reportedTrackerLoss) return true;
    reportedKernelLoss = kernelLoss;
    reportedTrackerLoss = trackerLoss;
    return sendLine("{\"event\":\"loss\",\"kernel\":" + std::to_string(kernelLoss) +
                    ",\"pending\":" + std::to_string(trackerLoss) + "}");
}
}

int main(int argc, char **argv)
{
    if (geteuid() != 0 || !std::getenv("PKEXEC_UID")) {
        std::fputs("Activity monitoring must be started by pkexec.\n", stderr);
        return 1;
    }
    if (argc != 2 || (std::strcmp(argv[1], "--monitor") != 0 &&
                      std::strcmp(argv[1], "--monitor-security") != 0)) {
        std::fputs("Usage: netactview-activity --monitor|--monitor-security\n", stderr);
        return 1;
    }
    const bool securityMode = std::strcmp(argv[1], "--monitor-security") == 0;
    char *end = nullptr;
    errno = 0;
    const char *invoker = std::getenv("PKEXEC_UID");
    const unsigned long uid = std::strtoul(invoker, &end, 10);
    if (errno || end == invoker || *end || uid == 0 || uid >= UINT_MAX) {
        std::fputs("Invalid invoking user.\n", stderr);
        return 1;
    }
    const passwd *account = getpwuid(static_cast<uid_t>(uid));
    if (!account || account->pw_uid != uid) {
        std::fputs("Cannot determine invoking user.\n", stderr);
        return 1;
    }
    const gid_t gid = account->pw_gid;
    struct stat input{}, output{};
    if (fstat(STDIN_FILENO, &input) || fstat(STDOUT_FILENO, &output) ||
        !S_ISFIFO(input.st_mode) || !S_ISFIFO(output.st_mode)) {
        std::fputs("Monitoring requires controller input and output pipes.\n", stderr);
        return 1;
    }
    clearenv();
    umask(077);
    if (chdir("/") != 0) return 1;
    std::signal(SIGPIPE, SIG_IGN);
    outputFd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (outputFd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        std::fputs("Cannot configure monitor output.\n", stderr);
        return 1;
    }
    Monitor monitor(securityMode);
    std::string error;
    if (!monitor.open(error)) {
        std::fprintf(stderr, "%s\n", error.c_str());
        return 1;
    }
    if (!restrictMonitorPrivileges(static_cast<uid_t>(uid), gid, CAP_BPF)) {
        std::fprintf(stderr, "Cannot restrict monitor privileges: %s\n", std::strerror(errno));
        return 1;
    }
    if (!sendLine("{\"event\":\"ready\"}")) return 1;
    if (!monitor.warnings().empty() &&
        !sendLine("{\"event\":\"warning\",\"message\":" +
                  bandwidth_json::string(("Unavailable hooks: " + monitor.warnings()).c_str(), 1024) + "}"))
        return 1;
    auto next = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        const auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(next - now).count();
        pollfd descriptors[] = {{STDIN_FILENO, POLLIN, 0}, {monitor.fd(), POLLIN, 0}};
        const int result = poll(descriptors, 2, wait > 0 ? static_cast<int>(wait) : 0);
        if (result < 0 && errno != EINTR) return 1;
        if (descriptors[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            char buffer[256];
            const ssize_t count = read(STDIN_FILENO, buffer, sizeof buffer);
            if (count == 0)
                return monitor.finish() ? 0 : 1;
            if (count < 0 && errno != EINTR && errno != EAGAIN) return 1;
        }
        if ((descriptors[1].revents & (POLLIN | POLLHUP | POLLERR)) && !monitor.consume()) {
            std::fputs("Activity event consumption failed.\n", stderr);
            return 1;
        }
        if (std::chrono::steady_clock::now() >= next) {
            if (!monitor.reportLoss()) {
                std::fputs("Cannot report activity event loss.\n", stderr);
                return 1;
            }
            next = std::chrono::steady_clock::now() + std::chrono::seconds(1);
        }
    }
}
