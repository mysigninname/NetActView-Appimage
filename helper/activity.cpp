// SPDX-License-Identifier: GPL-2.0-or-later
#include "activity_blob.h"
#include "activity_tracker.h"
#include "bandwidth_json.h"
#include "monitor_security.h"
#include "security_event.h"

#include <arpa/inet.h>
#include <algorithm>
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
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <string>
#include <sstream>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/types.h>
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
bool sendLine(const std::string &line);

bool investigate(pid_t pid, uid_t uid, const std::string &expectedStart)
{
    if (pid <= 1 || pid == getpid()) {
        std::fputs("Invalid process identifier.\n", stderr);
        return false;
    }
    const int pidFd = static_cast<int>(syscall(SYS_pidfd_open, pid, 0));
    if (pidFd < 0) {
        std::fprintf(stderr, "Cannot pin the selected process identity: %s\n", std::strerror(errno));
        return false;
    }
    const std::string proc = "/proc/" + std::to_string(pid);
    struct stat processStat{};
    if (stat(proc.c_str(), &processStat) != 0 || processStat.st_uid != uid) {
        close(pidFd);
        std::fputs("The selected process is not owned by the invoking user or no longer exists.\n", stderr);
        return false;
    }
    const int procStat = open((proc + "/stat").c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (procStat < 0) {
        close(pidFd);
        std::fputs("Cannot verify the selected process identity.\n", stderr);
        return false;
    }
    char statBuffer[4096];
    const ssize_t statLength = read(procStat, statBuffer, sizeof statBuffer - 1);
    close(procStat);
    if (statLength <= 0) {
        close(pidFd);
        std::fputs("Cannot read the selected process identity.\n", stderr);
        return false;
    }
    statBuffer[statLength] = '\0';
    const std::string statLine(statBuffer, static_cast<size_t>(statLength));
    const size_t commandEnd = statLine.rfind(')');
    std::istringstream fields(commandEnd == std::string::npos ? std::string() : statLine.substr(commandEnd + 1));
    std::string field, startTime;
    for (int index = 0; index <= 19 && fields >> field; ++index)
        if (index == 19) startTime = field;
    if (startTime.empty() || startTime != expectedStart) {
        close(pidFd);
        std::fputs("The selected process exited or its PID was reused; select the process again.\n", stderr);
        return false;
    }
    const char *tracer = "/usr/bin/strace";
    struct stat tracerStat{};
    if (stat(tracer, &tracerStat) != 0 || !S_ISREG(tracerStat.st_mode) ||
        tracerStat.st_uid != 0 || (tracerStat.st_mode & (S_IWGRP | S_IWOTH)) ||
        !(tracerStat.st_mode & S_IXUSR)) {
        close(pidFd);
        std::fputs("A trusted /usr/bin/strace is required for connection investigation.\n", stderr);
        return false;
    }
    // -p PID alone misses existing worker threads; -f would also trace child processes.
    std::string threads = std::to_string(pid);
    DIR *tasks = opendir((proc + "/task").c_str());
    if (!tasks) {
        close(pidFd);
        std::fputs("Cannot enumerate the selected process's threads.\n", stderr);
        return false;
    }
    while (const auto *task = readdir(tasks)) {
        const std::string tid = task->d_name;
        if (tid.front() == '.' || tid == std::to_string(pid)) continue;
        struct stat threadStat{};
        if (fstatat(dirfd(tasks), task->d_name, &threadStat, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISDIR(threadStat.st_mode) && threadStat.st_uid == uid)
            threads += "," + tid;
        if (threads.size() > 65536) break;
    }
    closedir(tasks);
    pollfd identity{pidFd, POLLIN, 0};
    if (threads.size() > 65536 || poll(&identity, 1, 0) != 0) {
        close(pidFd);
        std::fputs("The selected process exited or has too many threads to investigate.\n", stderr);
        return false;
    }
    int pipeFds[2];
    if (pipe2(pipeFds, O_CLOEXEC | O_NONBLOCK) != 0) {
        close(pidFd);
        std::fprintf(stderr, "Cannot create tracer output pipe: %s\n", std::strerror(errno));
        return false;
    }
    const pid_t parent = getpid();
    const pid_t child = fork();
    if (child < 0) {
        close(pidFd);
        close(pipeFds[0]);
        close(pipeFds[1]);
        std::fprintf(stderr, "Cannot start strace: %s\n", std::strerror(errno));
        return false;
    }
    if (child == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent || poll(&identity, 1, 0) != 0)
            _exit(126);
        close(pidFd);
        close(pipeFds[0]);
        const int flags = fcntl(pipeFds[1], F_GETFL);
        if (flags >= 0) fcntl(pipeFds[1], F_SETFL, flags & ~O_NONBLOCK);
        if (dup2(pipeFds[1], STDOUT_FILENO) < 0 || dup2(pipeFds[1], STDERR_FILENO) < 0)
            _exit(126);
        close(pipeFds[1]);
        execl(tracer, tracer, "-tt", "-T", "-s", "256", "-k",
              "-e", "trace=connect", "-p", threads.c_str(), static_cast<char *>(nullptr));
        std::fprintf(stderr, "Cannot execute strace: %s\n", std::strerror(errno));
        _exit(127);
    }
    close(pidFd);
    close(pipeFds[1]);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    bool done = !sendLine("{\"event\":\"ready\",\"durationSeconds\":60}");
    if (done) kill(child, SIGINT);
    size_t total = 0;
    char buffer[2048];
    while (!done) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) {
            sendLine("{\"event\":\"notice\",\"message\":\"Investigation stopped after 60 seconds.\"}");
            kill(child, SIGINT);
            break;
        }
        pollfd fds[]{{STDIN_FILENO, POLLIN | POLLHUP | POLLERR, 0},
                     {pipeFds[0], POLLIN | POLLHUP | POLLERR, 0}};
        const int result = poll(fds, 2, static_cast<int>(std::min<int64_t>(remaining, 1000)));
        if (result < 0 && errno != EINTR) {
            kill(child, SIGINT);
            break;
        }
        if (fds[0].revents) {
            char input[256];
            const ssize_t count = read(STDIN_FILENO, input, sizeof input);
            if (count == 0 || (count < 0 && errno != EINTR && errno != EAGAIN)) {
                kill(child, SIGINT);
                break;
            }
        }
        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            for (;;) {
                const ssize_t count = read(pipeFds[0], buffer, sizeof buffer);
                if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                if (count < 0 && errno == EINTR) continue;
                if (count < 0) {
                    kill(child, SIGINT);
                    done = true;
                    break;
                }
                if (!count) {
                    done = true;
                    break;
                }
                total += static_cast<size_t>(count);
                if (total > 2 * 1024 * 1024) {
                    sendLine("{\"event\":\"notice\",\"message\":\"Investigation stopped at the 2 MiB output limit.\"}");
                    kill(child, SIGINT);
                    done = true;
                    break;
                }
                if (!sendLine("{\"event\":\"trace\",\"text\":" +
                              bandwidth_json::string(std::string(buffer, static_cast<size_t>(count)).c_str(),
                                                     static_cast<int>(count) * 6 + 1) + "}")) {
                    kill(child, SIGINT);
                    done = true;
                    break;
                }
            }
        }
    }
    close(pipeFds[0]);
    int status = 0;
    pid_t result;
    do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
    if (result < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        std::fputs("strace failed or was interrupted. Check the trace output for details.\n", stderr);
        return false;
    }
    return sendLine("{\"event\":\"finished\"}");
}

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
    const bool investigateMode = argc == 4 && std::strcmp(argv[1], "--investigate") == 0;
    if (!investigateMode && (argc != 2 || (std::strcmp(argv[1], "--monitor") != 0 &&
                      std::strcmp(argv[1], "--monitor-security") != 0))) {
        std::fputs("Usage: netactview-activity --monitor|--monitor-security|--investigate PID START_TIME\n", stderr);
        return 1;
    }
    const bool securityMode = !investigateMode && std::strcmp(argv[1], "--monitor-security") == 0;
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
    pid_t targetPid = 0;
    std::string targetStart;
    if (investigateMode) {
        char *pidEnd = nullptr;
        errno = 0;
        const unsigned long value = std::strtoul(argv[2], &pidEnd, 10);
        if (errno || pidEnd == argv[2] || *pidEnd || value <= 1 || value > INT_MAX) {
            std::fputs("Invalid process identifier.\n", stderr);
            return 1;
        }
        targetPid = static_cast<pid_t>(value);
        if (std::strlen(argv[3]) > 32 || std::strspn(argv[3], "0123456789") != std::strlen(argv[3])) {
            std::fputs("Invalid process start time.\n", stderr);
            return 1;
        }
        targetStart = argv[3];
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
    if (investigateMode)
        return investigate(targetPid, static_cast<uid_t>(uid), targetStart) ? 0 : 1;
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
