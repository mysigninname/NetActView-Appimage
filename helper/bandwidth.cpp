// SPDX-License-Identifier: GPL-2.0-or-later
// Privileged per-process bandwidth monitor built on the bundled libnethogs.
extern "C" {
#include "libnethogs.h"
}
#include "bandwidth_json.h"
#include "process.h"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <map>
#include <linux/capability.h>
#include <net/if.h>
#include <poll.h>
#include <pwd.h>
#include <string>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>

extern void (*netactview_process_hook)(int record_id, Process *process);

namespace {
int outputFd = -1;
constexpr size_t maximumRemotesPerRecord = 256;
constexpr size_t maximumNameBytes = 1024;
constexpr unsigned monitoringCapabilities[] = {
    CAP_DAC_READ_SEARCH, CAP_NET_ADMIN, CAP_NET_RAW, CAP_SYS_PTRACE};

void sendLine(const std::string &line)
{
    const std::string framed = line + '\n';
    size_t written = 0;
    while (written < framed.size()) {
        const ssize_t count = write(outputFd, framed.data() + written, framed.size() - written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) _exit(1);
        written += static_cast<size_t>(count);
    }
}

std::string rate(float kilobytesPerSecond)
{
    if (!std::isfinite(kilobytesPerSecond) || kilobytesPerSecond < 0) return "0";
    char buffer[32];
    std::snprintf(buffer, sizeof buffer, "%.0f", static_cast<double>(kilobytesPerSecond) * 1024.0);
    return buffer;
}

std::string rateValue(double bytesPerSecond)
{
    if (!std::isfinite(bytesPerSecond) || bytesPerSecond < 0) return "0";
    char buffer[32];
    std::snprintf(buffer, sizeof buffer, "%.0f", bytesPerSecond);
    return buffer;
}

// Per-record connection state, used to report traffic per remote address
// (ports are ignored) with totals that survive connection expiry.
struct SeenConnection {
    std::string remote;
    uint64_t sent = 0;
    uint64_t received = 0;
};
struct RemoteState {
    uint64_t retiredSent = 0, retiredReceived = 0;
    uint64_t reportedSent = 0, reportedReceived = 0;
    bool reported = false;
    bool moving = false;
};
struct RecordState {
    std::map<const Connection *, SeenConnection> connections;
    std::map<std::string, RemoteState> remotes;
    std::chrono::steady_clock::time_point last;
    bool hasLast = false;
};
std::map<int, RecordState> records;

std::string remoteAddress(Packet *packet)
{
    char buffer[INET6_ADDRSTRLEN] = "";
    const bool outgoing = packet->Outgoing();
    const int family = packet->getFamily();
    const void *address = family == AF_INET ? static_cast<const void *>(outgoing ? &packet->dip : &packet->sip)
                        : family == AF_INET6 ? static_cast<const void *>(outgoing ? &packet->dip6 : &packet->sip6)
                        : nullptr;
    if (!address || !inet_ntop(family, address, buffer, sizeof buffer)) return {};
    return buffer;
}

void retire(RecordState &state, const SeenConnection &seen)
{
    RemoteState &remote = state.remotes[seen.remote];
    remote.retiredSent += seen.sent;
    remote.retiredReceived += seen.received;
}

void processHook(int id, Process *process)
{
    if (id <= 0 || !process) return;
    RecordState &state = records[id];
    const auto now = std::chrono::steady_clock::now();
    const double elapsed = state.hasLast ? std::chrono::duration<double>(now - state.last).count() : 0;
    state.last = now;
    state.hasLast = true;
    std::map<const Connection *, SeenConnection> current;
    for (Connection *connection : process->connections) {
        if (!connection || !connection->refpacket) continue;
        std::string remote = remoteAddress(connection->refpacket);
        if (remote.empty()) continue;
        if (!state.remotes.count(remote) && state.remotes.size() >= maximumRemotesPerRecord)
            remote = "other";
        const auto previous = state.connections.find(connection);
        // A freed connection's address may be reused by a new one; retire the old totals.
        if (previous != state.connections.end() &&
            (previous->second.remote != remote || connection->sumSent < previous->second.sent ||
             connection->sumRecv < previous->second.received)) {
            retire(state, previous->second);
            state.connections.erase(previous);
        }
        current[connection] = {remote, connection->sumSent, connection->sumRecv};
        state.remotes[remote];
    }
    for (const auto &[pointer, seen] : state.connections)
        if (!current.count(pointer)) retire(state, seen);
    state.connections = std::move(current);
    std::map<std::string, std::pair<uint64_t, uint64_t>> totals;
    for (const auto &[address, remote] : state.remotes)
        totals[address] = {remote.retiredSent, remote.retiredReceived};
    for (const auto &[pointer, seen] : state.connections) {
        totals[seen.remote].first += seen.sent;
        totals[seen.remote].second += seen.received;
    }
    for (auto &[address, remote] : state.remotes) {
        const auto [sent, received] = totals[address];
        const bool changed = !remote.reported || sent != remote.reportedSent ||
                             received != remote.reportedReceived;
        if (!changed && !remote.moving) continue;
        const double sentRate = elapsed > 0 && sent >= remote.reportedSent
            ? (sent - remote.reportedSent) / elapsed : 0;
        const double receivedRate = elapsed > 0 && received >= remote.reportedReceived
            ? (received - remote.reportedReceived) / elapsed : 0;
        sendLine("{\"event\":\"remote\",\"id\":" + std::to_string(id) +
                 ",\"address\":" + bandwidth_json::string(address.c_str(), INET6_ADDRSTRLEN) +
                 ",\"sent\":" + std::to_string(sent) + ",\"received\":" + std::to_string(received) +
                 ",\"sentRate\":" + rateValue(sentRate) +
                 ",\"receivedRate\":" + rateValue(receivedRate) + "}");
        remote.reported = true;
        remote.reportedSent = sent;
        remote.reportedReceived = received;
        remote.moving = sentRate > 0 || receivedRate > 0;
    }
}

void monitorCallback(int action, const NethogsMonitorRecord *record)
{
    if (!record || record->record_id <= 0) return;
    if (action == NETHOGS_APP_ACTION_REMOVE) {
        records.erase(record->record_id);
        sendLine("{\"event\":\"remove\",\"id\":" + std::to_string(record->record_id) + "}");
        return;
    }
    if (action != NETHOGS_APP_ACTION_SET || record->pid < 0) return;
    sendLine("{\"event\":\"set\",\"id\":" + std::to_string(record->record_id) +
             ",\"name\":" + bandwidth_json::string(record->name, maximumNameBytes) +
             ",\"pid\":" + std::to_string(record->pid) +
             ",\"uid\":" + std::to_string(record->uid) +
             ",\"device\":" + bandwidth_json::string(record->device_name, IF_NAMESIZE - 1) +
             ",\"sent\":" + std::to_string(record->sent_bytes) +
             ",\"received\":" + std::to_string(record->recv_bytes) +
             ",\"sentRate\":" + rate(record->sent_kbs) +
             ",\"receivedRate\":" + rate(record->recv_kbs) + "}");
}

bool validInterfaceName(const char *name)
{
    const size_t length = std::strlen(name);
    if (length == 0 || length >= IF_NAMESIZE || std::strcmp(name, "any") == 0 ||
        std::strcmp(name, ".") == 0 || std::strcmp(name, "..") == 0)
        return false;
    for (size_t i = 0; i < length; ++i) {
        const unsigned char ch = static_cast<unsigned char>(name[i]);
        if (ch <= 0x20 || ch >= 0x7f || ch == '/' || ch == ':') return false;
    }
    return if_nametoindex(name) != 0;
}

bool hasAddress(const char *name)
{
    ifaddrs *list = nullptr;
    if (getifaddrs(&list) != 0) return false;
    bool found = false;
    for (const ifaddrs *entry = list; entry && !found; entry = entry->ifa_next)
        found = entry->ifa_name && entry->ifa_addr && std::strcmp(entry->ifa_name, name) == 0 &&
                (entry->ifa_addr->sa_family == AF_INET || entry->ifa_addr->sa_family == AF_INET6);
    freeifaddrs(list);
    return found;
}

bool dropPrivileges(uid_t uid, gid_t gid)
{
    unsigned lastCapability = CAP_LAST_CAP;
    if (FILE *file = std::fopen("/proc/sys/kernel/cap_last_cap", "re")) {
        unsigned value;
        if (std::fscanf(file, "%u", &value) == 1 && value < 64) lastCapability = value;
        std::fclose(file);
    }
    __u32 keep = 0;
    for (unsigned capability : monitoringCapabilities) keep |= 1u << capability;
    for (unsigned capability = 0; capability <= lastCapability; ++capability) {
        const bool retained = capability < 32 && (keep & (1u << capability));
        if (!retained && prctl(PR_CAPBSET_DROP, capability, 0, 0, 0) != 0 && errno != EINVAL)
            return false;
    }
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 || setgroups(0, nullptr) != 0 ||
        setresgid(gid, gid, gid) != 0 || setresuid(uid, uid, uid) != 0 ||
        prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0)
        return false;
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct caps[2]{};
    caps[0].effective = caps[0].permitted = keep;
    if (syscall(SYS_capset, &header, caps) != 0 ||
        prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 ||
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return false;
    uid_t realUid, effectiveUid, savedUid;
    gid_t realGid, effectiveGid, savedGid;
    __user_cap_data_struct check[2]{};
    return getresuid(&realUid, &effectiveUid, &savedUid) == 0 &&
           getresgid(&realGid, &effectiveGid, &savedGid) == 0 &&
           realUid == uid && effectiveUid == uid && savedUid == uid &&
           realGid == gid && effectiveGid == gid && savedGid == gid &&
           getgroups(0, nullptr) == 0 && syscall(SYS_capget, &header, check) == 0 &&
           check[0].effective == keep && check[0].permitted == keep && !check[0].inheritable &&
           !check[1].effective && !check[1].permitted && !check[1].inheritable;
}

void watchController()
{
    pollfd descriptor{STDIN_FILENO, POLLIN, 0};
    char buffer[256];
    for (;;) {
        if (poll(&descriptor, 1, -1) < 0) {
            if (errno == EINTR) continue;
            _exit(1);
        }
        const ssize_t count = read(STDIN_FILENO, buffer, sizeof buffer);
        if (count < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        // Closing the controller pipe stops monitoring without signalling a root process.
        _exit(0);
    }
}

int usage()
{
    std::fputs("Usage: netactview-bandwidth --monitor INTERFACE|--monitor-all [--udp]\n", stderr);
    return 1;
}
}

int main(int argc, char **argv)
{
    if (geteuid() != 0 || !std::getenv("PKEXEC_UID")) {
        std::fputs("Bandwidth monitoring must be started by pkexec.\n", stderr);
        return 1;
    }
    const char *interfaceName = nullptr;
    bool udp = false;
    int index = 1;
    if (argc >= 3 && std::strcmp(argv[1], "--monitor") == 0) {
        interfaceName = argv[2];
        index = 3;
    } else if (argc >= 2 && std::strcmp(argv[1], "--monitor-all") == 0) {
        index = 2;
    } else {
        return usage();
    }
    if (index < argc && std::strcmp(argv[index], "--udp") == 0) {
        udp = true;
        ++index;
    }
    if (index != argc) return usage();
    if (interfaceName && (!validInterfaceName(interfaceName) || !hasAddress(interfaceName))) {
        std::fputs("Select an existing network interface with an IP address.\n", stderr);
        return 1;
    }
    char *end = nullptr;
    errno = 0;
    const char *invoker = std::getenv("PKEXEC_UID");
    const unsigned long invokingUid = std::strtoul(invoker, &end, 10);
    if (errno || end == invoker || *end || invokingUid == 0 || invokingUid >= UINT_MAX) {
        std::fputs("Invalid invoking user.\n", stderr);
        return 1;
    }
    const passwd *account = getpwuid(static_cast<uid_t>(invokingUid));
    if (!account || account->pw_uid != invokingUid) {
        std::fputs("Cannot determine invoking user.\n", stderr);
        return 1;
    }
    const gid_t group = account->pw_gid;
    struct stat inputStat{}, outputStat{};
    if (fstat(STDIN_FILENO, &inputStat) != 0 || fstat(STDOUT_FILENO, &outputStat) != 0 ||
        !S_ISFIFO(inputStat.st_mode) || !S_ISFIFO(outputStat.st_mode)) {
        std::fputs("Monitoring requires controller input and output pipes.\n", stderr);
        return 1;
    }
    std::string device = interfaceName ? interfaceName : "";
    clearenv();
    umask(077);
    if (chdir("/") != 0) return 1;
    std::signal(SIGPIPE, SIG_IGN);
    // NetHogs may print diagnostics on stdout, so keep protocol output on a private descriptor.
    outputFd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (outputFd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        std::fprintf(stderr, "Cannot configure monitor output: %s\n", std::strerror(errno));
        return 1;
    }
    if (!dropPrivileges(static_cast<uid_t>(invokingUid), group)) {
        std::fprintf(stderr, "Cannot restrict monitor privileges: %s\n", std::strerror(errno));
        return 1;
    }
    std::thread(watchController).detach();
    nethogs_enable_udp(udp);
    netactview_process_hook = processHook;
    sendLine("{\"ready\":true}");
    char *devices[] = {device.data()};
    const int status = nethogsmonitor_loop_devices(monitorCallback, nullptr, interfaceName ? 1 : 0,
                                                   interfaceName ? devices : nullptr,
                                                   interfaceName != nullptr, 1000);
    if (status == NETHOGS_STATUS_NO_DEVICE)
        std::fputs("No running network interfaces are available to monitor.\n", stderr);
    else if (status != NETHOGS_STATUS_OK)
        std::fputs("Cannot open packet capture on the selected interfaces.\n", stderr);
    return 1;
}
