// SPDX-License-Identifier: GPL-2.0-or-later
// Privileged per-process bandwidth monitor. The kernel counts IP-level bytes per socket
// (helper/bandwidth.bpf.c); this process reads the counters once per second, attributes
// them to processes and reports JSON lines to NetactView.
#include "bandwidth_blob.h"
#include "bandwidth_json.h"

#include <arpa/inet.h>
#include <array>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <grp.h>
#include <ifaddrs.h>
#include <linux/capability.h>
#include <map>
#include <memory>
#include <net/if.h>
#include <poll.h>
#include <pwd.h>
#include <sstream>
#include <string>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {
// Layouts shared with helper/bandwidth.bpf.c.
struct FlowKey {
    uint64_t cookie;
    uint32_t ifindex;
    uint8_t family;
    uint8_t protocol;
    uint16_t localPort;
    uint16_t remotePort;
    uint16_t reserved;
    uint8_t remote[16];
    uint32_t reserved2;
};
struct FlowValue {
    uint64_t sent;
    uint64_t received;
};
struct Owner {
    uint32_t pid;
    uint32_t uid;
    uint64_t start;
    uint32_t netns;
    char comm[16];
    uint32_t reserved;
};
struct Config {
    uint32_t ifindex;
    uint32_t reserved;
    uint64_t pidnsDev;
    uint64_t pidnsIno;
};
static_assert(sizeof(FlowKey) == 40 && sizeof(FlowValue) == 16 && sizeof(Owner) == 40 && sizeof(Config) == 24);

constexpr auto interval = std::chrono::seconds(1);
constexpr int ownerGraceTicks = 3;       // wait for the owning process to use a socket
constexpr int idleFlowTicks = 30;        // forget unchanged kernel counters after this
constexpr int exitedRecordTicks = 5;     // keep exited processes briefly, as NetHogs did
constexpr int idleRecordTicks = 150;
constexpr int livenessTicks = 5;
// Connections are remembered this long after their last owned traffic, which covers TCP
// TIME_WAIT (60 seconds), so packets the kernel sends for them can still be attributed.
constexpr int connectionMemoryTicks = 180;
constexpr size_t maximumConnections = 65536;
constexpr size_t maximumRemotesPerRecord = 256;
constexpr size_t maximumNameBytes = 1024;
constexpr unsigned retainedCapability = CAP_BPF;
// IPv6 and ICMP hooks are optional so monitoring still works when those kernel symbols
// are unavailable. The socket snapshot is optional too.
const char *const optionalPrograms[] = {"stamp_tcp_v6_connect", "stamp_udpv6_sendmsg", "stamp_udpv6_recvmsg",
                                        "snapshot_sockets", "stamp_raw_sendmsg", "stamp_rawv6_sendmsg",
                                        "stamp_ping_v4_sendmsg", "stamp_ping_v6_sendmsg"};

int outputFd = -1;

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

std::string rateValue(double bytesPerSecond)
{
    if (!std::isfinite(bytesPerSecond) || bytesPerSecond < 0) return "0";
    char buffer[32];
    std::snprintf(buffer, sizeof buffer, "%.0f", bytesPerSecond);
    return buffer;
}

struct Remote {
    uint64_t sent = 0, received = 0;
    uint64_t reportedSent = 0, reportedReceived = 0;
    bool reported = false, moving = false;
};

struct Record {
    int id = 0;
    std::string name;
    uint32_t pid = 0, uid = 0;
    uint64_t start = 0;
    uint64_t sent = 0, received = 0;
    uint64_t reportedSent = 0, reportedReceived = 0;
    bool reported = false, moving = false, changed = false;
    std::map<std::string, uint64_t> deviceBytes;
    std::map<std::string, Remote> remotes;
    int idleTicks = 0;
};

using RecordKey = std::pair<uint32_t, uint64_t>; // PID and start time; {0, 0} is the kernel
const RecordKey kernelRecord{0, 0};

struct Delta {
    uint32_t ifindex;
    uint8_t family, protocol;
    uint16_t localPort, remotePort;
    std::array<uint8_t, 16> remote;
    uint64_t sent, received;
};

// Protocol, ports and remote address of a connection, independent of the socket.
std::string connectionKey(const Delta &delta)
{
    std::string key(reinterpret_cast<const char *>(delta.remote.data()), delta.remote.size());
    key += static_cast<char>(delta.family);
    key += static_cast<char>(delta.protocol);
    key.append(reinterpret_cast<const char *>(&delta.localPort), sizeof delta.localPort);
    key.append(reinterpret_cast<const char *>(&delta.remotePort), sizeof delta.remotePort);
    return key;
}

struct Connection {
    Owner owner{};
    int lastTick = 0;
};

struct CookieState {
    bool owned = false;
    Owner owner{};
    int age = 0;
    std::vector<Delta> pending;
};

struct FlowState {
    FlowValue last{};
    int idle = 0;
};

class Monitor {
public:
    bool open(uint32_t ifindex, std::string &error);
    void tick(double elapsed);

private:
    bool load(bool withOptional, std::string &error);
    void snapshot(bpf_program *program);
    void readFlows(std::vector<std::pair<FlowKey, FlowValue>> &entries);
    Record &record(const RecordKey &key, const Owner *owner);
    void add(const Owner *owner, const Delta &delta);
    void report(double elapsed);
    void checkLiveness();
    std::string device(uint32_t ifindex, const Owner *owner);

    std::unique_ptr<bpf_object, decltype(&bpf_object__close)> object{nullptr, bpf_object__close};
    std::vector<std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)>> links;
    int flowsFd = -1, ownersFd = -1, lostFd = -1;
    uint32_t selectedIfindex = 0;
    uint32_t hostNetns = 0;
    long clockTicks = 100;
    bool batchSupported = true;
    uint64_t reportedLost = 0;
    int ticks = 0;
    int nextId = 1;
    std::unordered_map<std::string, FlowState> flowStates;
    std::unordered_map<uint64_t, CookieState> cookies;
    std::unordered_map<std::string, Connection> connections;
    std::map<RecordKey, Record> records;
    std::unordered_map<uint32_t, std::string> interfaceNames;
};

std::string cgroupRoot()
{
    std::ifstream mounts("/proc/self/mountinfo");
    std::string line;
    while (std::getline(mounts, line)) {
        const size_t separator = line.find(" - ");
        if (separator == std::string::npos || line.compare(separator + 3, 8, "cgroup2 ") != 0) continue;
        std::istringstream fields(line.substr(0, separator));
        std::string id, parent, device, root, mountPoint;
        if (fields >> id >> parent >> device >> root >> mountPoint && mountPoint.find('\\') == std::string::npos)
            return mountPoint;
    }
    return {};
}

bool Monitor::load(bool withOptional, std::string &error)
{
    links.clear();
    object.reset(bpf_object__open_mem(bandwidthBpfObject, bandwidthBpfObjectSize, nullptr));
    if (!object) {
        error = "Cannot open the bandwidth eBPF object.";
        return false;
    }
    bpf_program *program;
    bpf_object__for_each_program(program, object.get()) {
        for (const char *name : optionalPrograms)
            if (!withOptional && std::strcmp(bpf_program__name(program), name) == 0)
                bpf_program__set_autoload(program, false);
    }
    if (bpf_object__load(object.get())) {
        error = "Cannot load the bandwidth eBPF programs. Linux 5.15 or later with BTF "
                "(/sys/kernel/btf/vmlinux) is required.";
        return false;
    }
    return true;
}

bool Monitor::open(uint32_t ifindex, std::string &error)
{
    struct stat netns{}, pidns{};
    if (stat("/proc/self/ns/net", &netns) || !netns.st_ino || netns.st_ino > UINT32_MAX ||
        stat("/proc/self/ns/pid", &pidns) || !pidns.st_ino) {
        error = "Cannot determine the network and process namespaces.";
        return false;
    }
    hostNetns = static_cast<uint32_t>(netns.st_ino);
    selectedIfindex = ifindex;
    clockTicks = sysconf(_SC_CLK_TCK);
    if (clockTicks <= 0) clockTicks = 100;
    libbpf_set_print(nullptr);
    if (!load(true, error) && !load(false, error)) return false;
    flowsFd = bpf_object__find_map_fd_by_name(object.get(), "flows");
    ownersFd = bpf_object__find_map_fd_by_name(object.get(), "owners");
    lostFd = bpf_object__find_map_fd_by_name(object.get(), "lost");
    const int settingsFd = bpf_object__find_map_fd_by_name(object.get(), "settings");
    const uint32_t zero = 0;
    const Config config{ifindex, 0, static_cast<uint64_t>(pidns.st_dev), static_cast<uint64_t>(pidns.st_ino)};
    if (flowsFd < 0 || ownersFd < 0 || lostFd < 0 || settingsFd < 0 ||
        bpf_map_update_elem(settingsFd, &zero, &config, BPF_ANY)) {
        error = "Cannot configure the bandwidth eBPF maps.";
        return false;
    }
    const std::string root = cgroupRoot();
    const int cgroup = root.empty() ? -1 : ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cgroup < 0) {
        error = "Process Bandwidth requires the unified cgroup v2 hierarchy.";
        return false;
    }
    bpf_program *program, *snapshotProgram = nullptr;
    bpf_object__for_each_program(program, object.get()) {
        if (!bpf_program__autoload(program)) continue;
        if (bpf_program__expected_attach_type(program) == BPF_TRACE_ITER) {
            snapshotProgram = program;
            continue;
        }
        const bool socketProgram = bpf_program__type(program) == BPF_PROG_TYPE_CGROUP_SKB;
        bpf_link *link = socketProgram ? bpf_program__attach_cgroup(program, cgroup)
                                       : bpf_program__attach_trace(program);
        if (!link) {
            error = std::string("Cannot attach ") + bpf_program__name(program) + ": " + std::strerror(errno);
            close(cgroup);
            return false;
        }
        links.emplace_back(link, bpf_link__destroy);
    }
    close(cgroup);
    // After the hooks are attached, so sockets opened meanwhile are stamped either way.
    if (snapshotProgram) snapshot(snapshotProgram);
    return true;
}

// Records the owners of all sockets that are already open by running the iterator once.
void Monitor::snapshot(bpf_program *program)
{
    std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)> link(bpf_program__attach_iter(program, nullptr),
                                                                 bpf_link__destroy);
    if (!link) return;
    const int iterator = bpf_iter_create(bpf_link__fd(link.get()));
    if (iterator < 0) return;
    char buffer[256];
    while (read(iterator, buffer, sizeof buffer) > 0 || errno == EINTR) {}
    close(iterator);
}

void Monitor::readFlows(std::vector<std::pair<FlowKey, FlowValue>> &entries)
{
    entries.clear();
    if (batchSupported) {
        std::vector<FlowKey> keys(1024);
        std::vector<FlowValue> values(keys.size());
        FlowKey batch{}, next{};
        bool first = true;
        for (;;) {
            uint32_t count = keys.size();
            const int result = bpf_map_lookup_batch(flowsFd, first ? nullptr : &batch, &next,
                                                    keys.data(), values.data(), &count, nullptr);
            const int error = result ? errno : 0;
            if (result && error != ENOENT) {
                if (first && (error == EINVAL || error == ENOTSUP || error == EOPNOTSUPP)) {
                    batchSupported = false;
                    break;
                }
                return; // try again next tick
            }
            for (uint32_t i = 0; i < count; ++i)
                entries.emplace_back(keys[i], values[i]);
            if (error == ENOENT) return;
            batch = next;
            first = false;
        }
    }
    FlowKey key{}, next{};
    bool first = true;
    while (bpf_map_get_next_key(flowsFd, first ? nullptr : &key, &next) == 0) {
        FlowValue value{};
        if (bpf_map_lookup_elem(flowsFd, &next, &value) == 0)
            entries.emplace_back(next, value);
        key = next;
        first = false;
    }
}

enum class Identity { Same, Gone, Unknown };

// Compares /proc/PID with the process start time recorded by the kernel (PIDs are reused).
Identity processIdentity(uint32_t pid, uint64_t startNs, long clockTicks)
{
    const std::string directory = "/proc/" + std::to_string(pid);
    std::ifstream statFile(directory + "/stat");
    std::string stat;
    if (!statFile || !std::getline(statFile, stat)) {
        struct stat info{};
        return ::stat(directory.c_str(), &info) == 0 ? Identity::Unknown : Identity::Gone;
    }
    const size_t close = stat.rfind(')');
    if (close == std::string::npos || close + 2 > stat.size()) return Identity::Unknown;
    std::istringstream fields(stat.substr(close + 2));
    std::string field;
    for (int i = 3; i <= 22 && fields >> field; ++i)
        if (i == 22)
            return std::strtoull(field.c_str(), nullptr, 10) ==
                           startNs / (1000000000ull / static_cast<uint64_t>(clockTicks))
                       ? Identity::Same : Identity::Gone;
    return Identity::Unknown;
}

std::string processName(const Owner &owner, long clockTicks)
{
    const std::string comm(owner.comm, strnlen(owner.comm, sizeof owner.comm));
    if (processIdentity(owner.pid, owner.start, clockTicks) != Identity::Same) return comm;
    std::ifstream cmdline("/proc/" + std::to_string(owner.pid) + "/cmdline", std::ios::binary);
    std::string argument;
    std::getline(cmdline, argument, '\0');
    return argument.empty() ? comm : argument;
}

Record &Monitor::record(const RecordKey &key, const Owner *owner)
{
    auto found = records.find(key);
    if (found != records.end()) return found->second;
    Record &created = records[key];
    created.id = nextId++;
    created.pid = key.first;
    created.start = key.second;
    created.uid = owner ? owner->uid : 0;
    created.name = owner ? processName(*owner, clockTicks) : "kernel";
    return created;
}

std::string Monitor::device(uint32_t ifindex, const Owner *owner)
{
    if (owner && owner->netns && owner->netns != hostNetns) return "container";
    auto found = interfaceNames.find(ifindex);
    if (found != interfaceNames.end()) return found->second;
    char name[IF_NAMESIZE] = "";
    std::string result = if_indextoname(ifindex, name) ? name : "if" + std::to_string(ifindex);
    if (interfaceNames.size() < 1024) interfaceNames.emplace(ifindex, result);
    return result;
}

void Monitor::add(const Owner *owner, const Delta &delta)
{
    // Traffic in other network namespaces uses their own interface numbers.
    if (selectedIfindex && owner && owner->netns && owner->netns != hostNetns) return;
    Record &target = owner ? record({owner->pid, owner->start}, owner) : record(kernelRecord, nullptr);
    target.sent += delta.sent;
    target.received += delta.received;
    target.deviceBytes[device(delta.ifindex, owner)] += delta.sent + delta.received;
    char text[INET6_ADDRSTRLEN] = "";
    if (!inet_ntop(delta.family == 6 ? AF_INET6 : AF_INET, delta.remote.data(), text, sizeof text))
        return;
    std::string address = text;
    if (!target.remotes.count(address) && target.remotes.size() >= maximumRemotesPerRecord)
        address = "other";
    Remote &remote = target.remotes[address];
    remote.sent += delta.sent;
    remote.received += delta.received;
    target.changed = true;
    target.idleTicks = 0;
}

void Monitor::tick(double elapsed)
{
    ++ticks;
    std::vector<std::pair<FlowKey, FlowValue>> entries;
    readFlows(entries);
    std::unordered_map<uint64_t, std::vector<Delta>> deltas;
    std::unordered_set<std::string> present;
    for (auto &[key, value] : entries) {
        std::string id(reinterpret_cast<const char *>(&key), sizeof key);
        FlowState &state = flowStates[id];
        auto difference = [](uint64_t now, uint64_t before) { return now >= before ? now - before : now; };
        uint64_t sent = difference(value.sent, state.last.sent);
        uint64_t received = difference(value.received, state.last.received);
        state.last = value;
        state.idle = sent || received ? 0 : state.idle + 1;
        if (state.idle >= idleFlowTicks) {
            FlowValue final{};
            if (bpf_map_lookup_and_delete_elem(flowsFd, &key, &final) == 0) {
                sent += difference(final.sent, value.sent);
                received += difference(final.received, value.received);
            } else {
                bpf_map_delete_elem(flowsFd, &key);
            }
            flowStates.erase(id);
        } else {
            present.insert(std::move(id));
        }
        if (!sent && !received) continue;
        Delta delta{key.ifindex, key.family, key.protocol, key.localPort, key.remotePort, {}, sent, received};
        std::memcpy(delta.remote.data(), key.remote, sizeof key.remote);
        deltas[key.cookie].push_back(delta);
    }
    for (auto it = flowStates.begin(); it != flowStates.end();)
        it = present.count(it->first) ? std::next(it) : flowStates.erase(it);

    for (auto &[cookie, list] : deltas) {
        CookieState &state = cookies[cookie];
        state.pending.insert(state.pending.end(), list.begin(), list.end());
    }
    std::unordered_set<uint64_t> live;
    for (const auto &[key, value] : entries) live.insert(key.cookie);
    // Owned sockets first, so their connections are known when matching unowned traffic.
    for (auto &[cookie, state] : cookies) {
        Owner owner{};
        uint64_t id = cookie;
        // The latest user of a socket receives its new traffic, e.g. after a fork.
        if (!state.pending.empty() && bpf_map_lookup_elem(ownersFd, &id, &owner) == 0 && owner.pid) {
            state.owned = true;
            state.owner = owner;
        }
        if (!state.owned) continue;
        for (const Delta &delta : state.pending) {
            add(&state.owner, delta);
            if (!delta.localPort || !delta.remotePort) continue;
            const std::string key = connectionKey(delta);
            auto found = connections.find(key);
            if (found == connections.end() && connections.size() >= maximumConnections) continue;
            Connection &connection = found != connections.end() ? found->second : connections[key];
            connection.owner = state.owner;
            connection.lastTick = ticks;
        }
        state.pending.clear();
    }
    // Packets the kernel sends or receives for a connection without its socket, such as
    // acknowledgements and resets after a program closed it, belong to the program that
    // last used the same connection.
    for (auto it = cookies.begin(); it != cookies.end();) {
        CookieState &state = it->second;
        if (!state.pending.empty()) {
            const bool expired = ++state.age >= ownerGraceTicks;
            std::vector<Delta> waiting;
            for (const Delta &delta : state.pending) {
                auto found = delta.localPort && delta.remotePort ? connections.find(connectionKey(delta))
                                                                 : connections.end();
                if (found != connections.end())
                    add(&found->second.owner, delta);
                else if (expired)
                    add(nullptr, delta);
                else
                    waiting.push_back(delta);
            }
            state.pending.swap(waiting);
        }
        it = state.pending.empty() && !live.count(it->first) ? cookies.erase(it) : std::next(it);
    }
    if (ticks % 30 == 0)
        for (auto it = connections.begin(); it != connections.end();)
            it = ticks - it->second.lastTick > connectionMemoryTicks ? connections.erase(it) : std::next(it);
    report(elapsed);
    if (ticks % livenessTicks == 0) checkLiveness();
    const uint32_t zero = 0;
    uint64_t lost = 0;
    if (bpf_map_lookup_elem(lostFd, &zero, &lost) == 0 && lost > reportedLost &&
        (reportedLost == 0 || ticks % 30 == 0)) {
        reportedLost = lost;
        sendLine("{\"event\":\"warning\",\"message\":" +
                 bandwidth_json::string("Too many simultaneous connections; some traffic was not counted.", 256) +
                 "}");
    }
}

void Monitor::report(double elapsed)
{
    for (auto &[key, record] : records) {
        if (!record.changed) ++record.idleTicks;
        if (!record.changed && !record.moving && record.reported) continue;
        const double sentRate = elapsed > 0 ? (record.sent - record.reportedSent) / elapsed : 0;
        const double receivedRate = elapsed > 0 ? (record.received - record.reportedReceived) / elapsed : 0;
        std::string busiest;
        uint64_t most = 0;
        for (const auto &[name, bytes] : record.deviceBytes)
            if (bytes >= most) { most = bytes; busiest = name; }
        sendLine("{\"event\":\"set\",\"id\":" + std::to_string(record.id) +
                 ",\"name\":" + bandwidth_json::string(record.name.c_str(), maximumNameBytes) +
                 ",\"pid\":" + std::to_string(record.pid) + ",\"uid\":" + std::to_string(record.uid) +
                 ",\"device\":" + bandwidth_json::string(busiest.c_str(), IF_NAMESIZE - 1) +
                 ",\"sent\":" + std::to_string(record.sent) + ",\"received\":" + std::to_string(record.received) +
                 ",\"sentRate\":" + rateValue(sentRate) + ",\"receivedRate\":" + rateValue(receivedRate) + "}");
        record.reported = true;
        record.reportedSent = record.sent;
        record.reportedReceived = record.received;
        record.moving = sentRate > 0 || receivedRate > 0;
        record.changed = false;
        for (auto &[address, remote] : record.remotes) {
            const bool changed = !remote.reported || remote.sent != remote.reportedSent ||
                                 remote.received != remote.reportedReceived;
            if (!changed && !remote.moving) continue;
            const double remoteSent = elapsed > 0 ? (remote.sent - remote.reportedSent) / elapsed : 0;
            const double remoteReceived = elapsed > 0 ? (remote.received - remote.reportedReceived) / elapsed : 0;
            sendLine("{\"event\":\"remote\",\"id\":" + std::to_string(record.id) +
                     ",\"address\":" + bandwidth_json::string(address.c_str(), INET6_ADDRSTRLEN) +
                     ",\"sent\":" + std::to_string(remote.sent) + ",\"received\":" + std::to_string(remote.received) +
                     ",\"sentRate\":" + rateValue(remoteSent) + ",\"receivedRate\":" + rateValue(remoteReceived) + "}");
            remote.reported = true;
            remote.reportedSent = remote.sent;
            remote.reportedReceived = remote.received;
            remote.moving = remoteSent > 0 || remoteReceived > 0;
        }
    }
}

void Monitor::checkLiveness()
{
    for (auto it = records.begin(); it != records.end();) {
        Record &record = it->second;
        const bool exited = record.pid &&
            processIdentity(record.pid, record.start, clockTicks) == Identity::Gone;
        const bool remove = record.idleTicks >= idleRecordTicks ||
                            (exited && record.idleTicks >= exitedRecordTicks);
        if (!remove || record.moving) {
            ++it;
            continue;
        }
        sendLine("{\"event\":\"remove\",\"id\":" + std::to_string(record.id) + "}");
        it = records.erase(it);
    }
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

// Runs as the invoking user, keeping only CAP_BPF, which reading the kernel counters
// requires when unprivileged BPF is disabled.
bool dropPrivileges(uid_t uid, gid_t gid)
{
    unsigned lastCapability = CAP_LAST_CAP;
    if (FILE *file = std::fopen("/proc/sys/kernel/cap_last_cap", "re")) {
        unsigned value;
        if (std::fscanf(file, "%u", &value) == 1 && value < 64) lastCapability = value;
        std::fclose(file);
    }
    if (lastCapability < retainedCapability) return false;
    for (unsigned capability = 0; capability <= lastCapability; ++capability) {
        if (capability != retainedCapability && prctl(PR_CAPBSET_DROP, capability, 0, 0, 0) != 0 &&
            errno != EINVAL)
            return false;
    }
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 || setgroups(0, nullptr) != 0 ||
        setresgid(gid, gid, gid) != 0 || setresuid(uid, uid, uid) != 0 ||
        prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0)
        return false;
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct caps[2]{};
    const unsigned word = retainedCapability / 32;
    const __u32 bit = 1u << (retainedCapability % 32);
    caps[word].effective = caps[word].permitted = bit;
    if (syscall(SYS_capset, &header, caps) != 0 ||
        prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 ||
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return false;
    uid_t realUid, effectiveUid, savedUid;
    gid_t realGid, effectiveGid, savedGid;
    __user_cap_data_struct check[2]{};
    if (getresuid(&realUid, &effectiveUid, &savedUid) != 0 ||
        getresgid(&realGid, &effectiveGid, &savedGid) != 0 ||
        realUid != uid || effectiveUid != uid || savedUid != uid ||
        realGid != gid || effectiveGid != gid || savedGid != gid ||
        getgroups(0, nullptr) != 0 || syscall(SYS_capget, &header, check) != 0)
        return false;
    for (unsigned i = 0; i < 2; ++i) {
        const __u32 expected = i == word ? bit : 0;
        if (check[i].effective != expected || check[i].permitted != expected || check[i].inheritable)
            return false;
    }
    return true;
}

int usage()
{
    std::fputs("Usage: netactview-bandwidth --monitor INTERFACE|--monitor-all\n", stderr);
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
    if (argc == 3 && std::strcmp(argv[1], "--monitor") == 0)
        interfaceName = argv[2];
    else if (!(argc == 2 && std::strcmp(argv[1], "--monitor-all") == 0))
        return usage();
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
    const uint32_t ifindex = interfaceName ? if_nametoindex(interfaceName) : 0;
    clearenv();
    umask(077);
    if (chdir("/") != 0) return 1;
    std::signal(SIGPIPE, SIG_IGN);
    outputFd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (outputFd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        std::fprintf(stderr, "Cannot configure monitor output: %s\n", std::strerror(errno));
        return 1;
    }
    Monitor monitor;
    std::string error;
    if (!monitor.open(ifindex, error)) {
        std::fprintf(stderr, "%s\n", error.c_str());
        return 1;
    }
    if (!dropPrivileges(static_cast<uid_t>(invokingUid), group)) {
        std::fprintf(stderr, "Cannot restrict monitor privileges: %s\n", std::strerror(errno));
        return 1;
    }
    sendLine("{\"ready\":true}");
    auto last = std::chrono::steady_clock::now();
    auto next = last + interval;
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        const auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(next - now).count();
        pollfd controller{STDIN_FILENO, POLLIN, 0};
        const int ready = poll(&controller, 1, wait > 0 ? static_cast<int>(wait) : 0);
        if (ready < 0 && errno != EINTR) return 1;
        if (ready > 0) {
            // Closing the controller pipe stops monitoring without signalling a root process.
            char buffer[256];
            const ssize_t count = read(STDIN_FILENO, buffer, sizeof buffer);
            if (count == 0 || (count < 0 && errno != EINTR && errno != EAGAIN)) return 0;
        }
        const auto current = std::chrono::steady_clock::now();
        if (current < next) continue;
        monitor.tick(std::chrono::duration<double>(current - last).count());
        last = current;
        next += interval;
        if (next <= current) next = current + interval;
    }
}
