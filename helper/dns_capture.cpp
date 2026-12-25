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
#include <map>
#include <vector>
#include <signal.h>
#include <sys/wait.h>
#include <string>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

void installHelper();
void installAllHelpers();
bool installedHelpersMatch();

namespace {
bool sendLine(const std::string &line);
std::string jsonString(const std::string &text);

std::string *sessionOutputQueue = nullptr;
bool sessionOutputOverflow = false;

std::string base64(const char *data, size_t length)
{
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    result.reserve(((length + 2) / 3) * 4);
    for (size_t i = 0; i < length; i += 3) {
        const unsigned a = static_cast<unsigned char>(data[i]);
        const unsigned b = i + 1 < length ? static_cast<unsigned char>(data[i + 1]) : 0;
        const unsigned c = i + 2 < length ? static_cast<unsigned char>(data[i + 2]) : 0;
        result += alphabet[a >> 2];
        result += alphabet[((a & 3) << 4) | (b >> 4)];
        result += i + 1 < length ? alphabet[((b & 15) << 2) | (c >> 6)] : '=';
        result += i + 2 < length ? alphabet[c & 63] : '=';
    }
    return result;
}

bool sessionSend(const std::string &line)
{
    if (!sessionOutputQueue || sessionOutputQueue->size() + line.size() + 1 > 16 * 1024 * 1024) {
        sessionOutputOverflow = true;
        return false;
    }
    *sessionOutputQueue += line;
    sessionOutputQueue->push_back('\n');
    return true;
}

struct SessionChild {
    pid_t pid = -1;
    pid_t processGroup = -1;
    int input = -1;
    int output = -1;
    int error = -1;
    bool connections;
};

bool validToken(const std::string &text)
{
    return !text.empty() && text.front() != '0' && text.size() <= 9 &&
        text.find_first_not_of("0123456789") == std::string::npos;
}

bool decodeBase64(const std::string &text, std::string &decoded)
{
    if (text.size() > 65536 || text.size() % 4) return false;
    auto digit = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    decoded.clear();
    for (size_t i = 0; i < text.size(); i += 4) {
        const int a = digit(text[i]), b = digit(text[i + 1]);
        const int c = text[i + 2] == '=' ? 0 : digit(text[i + 2]);
        const int d = text[i + 3] == '=' ? 0 : digit(text[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0 ||
            (text[i + 2] == '=' && text[i + 3] != '=') ||
            (i + 4 != text.size() && (text[i + 2] == '=' || text[i + 3] == '=')))
            return false;
        decoded += static_cast<char>((a << 2) | (b >> 4));
        if (text[i + 2] != '=') decoded += static_cast<char>((b << 4) | (c >> 2));
        if (text[i + 3] != '=') decoded += static_cast<char>((c << 6) | d);
    }
    return true;
}

bool interfaceName(const std::string &text)
{
    return !text.empty() && text.size() < IF_NAMESIZE &&
        text.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-") ==
            std::string::npos;
}

std::vector<std::string> childCommand(const std::vector<std::string> &fields)
{
    if (fields.size() < 3) return {};
    const std::string &kind = fields[2];
    std::vector<std::string> result;
    auto command = [&](const char *path) { result.emplace_back(path); };
    if (kind == "connections" && fields.size() == 3) {
        command(NETACTVIEW_CONNECTION_HELPER_PATH);
    } else if (kind == "activity" && fields.size() == 4 &&
               (fields[3] == "--monitor" || fields[3] == "--monitor-security")) {
        command(NETACTVIEW_ACTIVITY_PATH);
        result.push_back(fields[3]);
    } else if (kind == "bandwidth" && fields.size() == 4 && fields[3] == "--monitor-all") {
        command(NETACTVIEW_BANDWIDTH_PATH);
        result.push_back(fields[3]);
    } else if (kind == "bandwidth" && fields.size() == 5 && fields[3] == "--monitor" &&
               interfaceName(fields[4])) {
        command(NETACTVIEW_BANDWIDTH_PATH);
        result.push_back(fields[3]);
        result.push_back(fields[4]);
    } else if (kind == "dns" && (fields.size() == 5 || fields.size() == 6) &&
               fields[3] == "--capture" && interfaceName(fields[4]) &&
               (fields.size() == 5 || fields[5] == "--with-attribution")) {
        command(NETACTVIEW_HELPER_PATH);
        result.insert(result.end(), fields.begin() + 3, fields.end());
    } else if (kind == "investigate" && fields.size() == 6 && fields[3] == "--investigate" &&
               validToken(fields[4]) && !fields[5].empty() && fields[5].size() <= 32 &&
               fields[5].find_first_not_of("0123456789") == std::string::npos) {
        command(NETACTVIEW_ACTIVITY_PATH);
        result.insert(result.end(), fields.begin() + 3, fields.end());
    } else {
        return {};
    }
    return result;
}

bool spawnChild(const std::vector<std::string> &fields, std::map<std::string, SessionChild> &children)
{
    if (fields.size() < 3 || !validToken(fields[1]) || children.size() >= 16 ||
        children.count(fields[1])) return false;
    const auto command = childCommand(fields);
    if (command.empty()) return false;
    int in[2]{-1, -1}, out[2]{-1, -1}, err[2]{-1, -1};
    if (pipe2(in, O_CLOEXEC) || pipe2(out, O_CLOEXEC) || pipe2(err, O_CLOEXEC) ||
        fcntl(in[1], F_SETFL, O_NONBLOCK) || fcntl(out[0], F_SETFL, O_NONBLOCK) ||
        fcntl(err[0], F_SETFL, O_NONBLOCK)) {
        for (int fd : {in[0], in[1], out[0], out[1], err[0], err[1]})
            if (fd >= 0) close(fd);
        return false;
    }
    const pid_t pid = fork();
    if (pid < 0) {
        for (int fd : {in[0], in[1], out[0], out[1], err[0], err[1]}) close(fd);
        return false;
    }
    if (pid == 0) {
        if (setpgid(0, 0) != 0 || dup2(in[0], STDIN_FILENO) < 0 ||
            dup2(out[1], STDOUT_FILENO) < 0 || dup2(err[1], STDERR_FILENO) < 0)
            _exit(126);
        for (int fd : {in[0], in[1], out[0], out[1], err[0], err[1]}) close(fd);
        std::vector<char *> argv;
        for (const auto &arg : command) argv.push_back(const_cast<char *>(arg.c_str()));
        argv.push_back(nullptr);
        execv(argv[0], argv.data());
        _exit(127);
    }
    setpgid(pid, pid);
    close(in[0]);
    close(out[1]);
    close(err[1]);
    children.emplace(fields[1], SessionChild{pid, pid, in[1], out[0], err[0], fields[2] == "connections"});
    return sessionSend("{\"id\":" + fields[1] + ",\"event\":\"started\"}");
}

void drainStream(const std::string &id, int &fd, const char *name)
{
    char buffer[8192];
    for (;;) {
        const ssize_t count = read(fd, buffer, sizeof buffer);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (count <= 0) {
            close(fd);
            fd = -1;
            break;
        }
        const std::string encoded = base64(buffer, static_cast<size_t>(count));
        if (!sessionSend("{\"id\":" + id + ",\"stream\":\"" + name + "\",\"data\":\"" +
                         encoded + "\"}"))
            return;
    }
}

bool sessionBroker()
{
    if (geteuid() != 0 || !std::getenv("PKEXEC_UID")) return false;
    ::signal(SIGPIPE, SIG_IGN);
    struct stat input{}, output{};
    if (fstat(STDIN_FILENO, &input) || fstat(STDOUT_FILENO, &output) ||
        !S_ISFIFO(input.st_mode) || !S_ISFIFO(output.st_mode)) return false;
    const int outputFlags = fcntl(STDOUT_FILENO, F_GETFL);
    if (outputFlags < 0 || fcntl(STDOUT_FILENO, F_SETFL, outputFlags | O_NONBLOCK) < 0)
        return false;
    try {
        if (!installedHelpersMatch()) installAllHelpers();
    } catch (const std::exception &error) {
        std::fprintf(stderr, "Cannot install session helpers: %s\n", error.what());
        return false;
    }
    std::string outputQueue;
    size_t outputOffset = 0;
    sessionOutputQueue = &outputQueue;
    sessionOutputOverflow = false;
    if (!sessionSend("{\"event\":\"ready\"}")) return false;
    std::map<std::string, SessionChild> children;
    std::string inputBuffer;
    bool done = false;
    while (!done) {
        std::vector<pollfd> fds{{STDIN_FILENO, POLLIN | POLLHUP | POLLERR, 0}};
        std::vector<std::pair<std::string, std::pair<int, bool>>> references;
        for (auto &[id, child] : children) {
            if (child.output >= 0) {
                references.push_back({id, {child.output, false}});
                fds.push_back({child.output, POLLIN | POLLHUP | POLLERR, 0});
            }
            if (child.error >= 0) {
                references.push_back({id, {child.error, true}});
                fds.push_back({child.error, POLLIN | POLLHUP | POLLERR, 0});
            }
        }
        const size_t outputPollIndex = outputOffset < outputQueue.size() ? fds.size() : 0;
        if (outputPollIndex)
            fds.push_back({STDOUT_FILENO, POLLOUT | POLLHUP | POLLERR, 0});
        const int result = poll(fds.data(), fds.size(), 500);
        if (result < 0 && errno != EINTR) break;
        if (sessionOutputOverflow) done = true;
        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            char buffer[8192];
            const ssize_t count = read(STDIN_FILENO, buffer, sizeof buffer);
            if (count <= 0) {
                done = true;
            } else {
                inputBuffer.append(buffer, static_cast<size_t>(count));
                if (inputBuffer.size() > 65536) done = true;
                size_t newline;
                while (!done && (newline = inputBuffer.find('\n')) != std::string::npos) {
                    const std::string line = inputBuffer.substr(0, newline);
                    inputBuffer.erase(0, newline + 1);
                    std::vector<std::string> fields;
                    size_t start = 0, tab;
                    while ((tab = line.find('\t', start)) != std::string::npos) {
                        fields.push_back(line.substr(start, tab - start));
                        start = tab + 1;
                    }
                    fields.push_back(line.substr(start));
                    if (fields[0] == "start" && fields.size() >= 2 && validToken(fields[1])) {
                        if (!spawnChild(fields, children))
                            sessionSend("{\"id\":" + fields[1] +
                                        ",\"event\":\"error\",\"message\":\"Invalid or unavailable helper request.\"}");
                    } else if (fields.size() == 3 && fields[0] == "write" && validToken(fields[1])) {
                        const auto it = children.find(fields[1]);
                        if (it == children.end()) continue;
                        std::string data;
                        if (!it->second.connections || !decodeBase64(fields[2], data) ||
                            (data != "snapshot\n" && data != "quit\n")) {
                            done = true;
                            break;
                        }
                        const int fd = it->second.input;
                        ssize_t written;
                        do { written = write(fd, data.data(), data.size()); } while (written < 0 && errno == EINTR);
                        if (written != static_cast<ssize_t>(data.size()))
                            kill(it->second.pid, SIGTERM);
                    } else if (fields.size() == 2 && fields[0] == "close" && validToken(fields[1])) {
                        if (!children.count(fields[1])) continue;
                        auto &child = children[fields[1]];
                        if (child.input >= 0) { close(child.input); child.input = -1; }
                    } else if (fields.size() == 2 && fields[0] == "kill" && validToken(fields[1])) {
                        if (children.count(fields[1]))
                            kill(-children[fields[1]].processGroup, SIGTERM);
                    } else if (fields.size() == 1 && fields[0] == "install") {
                        try {
                            if (!installedHelpersMatch()) installAllHelpers();
                            sessionSend("{\"event\":\"installed\"}");
                        } catch (const std::exception &error) {
                            sessionSend("{\"event\":\"install-error\",\"message\":" +
                                        jsonString(error.what()) + "}");
                        }
                    } else if (fields.size() == 1 && fields[0] == "stop") {
                        done = true;
                    } else {
                        done = true;
                    }
                }
            }
        }
        for (size_t i = 0; i < references.size(); ++i) {
            if (!(fds[i + 1].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            auto it = children.find(references[i].first);
            if (it == children.end()) continue;
            auto &child = it->second;
            if (references[i].second.second) drainStream(it->first, child.error, "stderr");
            else drainStream(it->first, child.output, "stdout");
        }
        if (outputPollIndex) {
            const short events = fds[outputPollIndex].revents;
            if (events & (POLLHUP | POLLERR)) {
                done = true;
            } else if (events & POLLOUT) {
                const ssize_t written = write(STDOUT_FILENO, outputQueue.data() + outputOffset,
                                              outputQueue.size() - outputOffset);
                if (written > 0) outputOffset += static_cast<size_t>(written);
                else if (written == 0 ||
                         (written < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK))
                    done = true;
                if (outputOffset == outputQueue.size()) {
                    outputQueue.clear();
                    outputOffset = 0;
                } else if (outputOffset >= 65536) {
                    outputQueue.erase(0, outputOffset);
                    outputOffset = 0;
                }
            }
        }
        if (sessionOutputOverflow) done = true;
        for (auto it = children.begin(); it != children.end();) {
            int status = 0;
            if (waitpid(it->second.pid, &status, WNOHANG) == it->second.pid) {
                auto &child = it->second;
                if (child.output >= 0) drainStream(it->first, child.output, "stdout");
                if (child.error >= 0) drainStream(it->first, child.error, "stderr");
                sessionSend("{\"id\":" + it->first + ",\"event\":\"exit\",\"code\":" +
                            std::to_string(WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status)) + "}");
                for (int fd : {it->second.input, it->second.output, it->second.error})
                    if (fd >= 0) close(fd);
                it = children.erase(it);
            } else ++it;
        }
    }
    for (auto &[id, child] : children) { (void)id; kill(-child.processGroup, SIGTERM); }
    const auto shutdownDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    bool remaining = true;
    while (remaining && std::chrono::steady_clock::now() < shutdownDeadline) {
        remaining = false;
        for (auto &[id, child] : children) {
            (void)id;
            if (child.pid <= 0) continue;
            int status = 0;
            if (waitpid(child.pid, &status, WNOHANG) == child.pid)
                child.pid = -1;
            else
                remaining = true;
        }
        if (remaining) usleep(10000);
    }
    for (auto &[id, child] : children) {
        (void)id;
        if (child.pid > 0) {
            kill(-child.processGroup, SIGKILL);
            int status = 0;
            while (waitpid(child.pid, &status, 0) < 0 && errno == EINTR) {}
        }
        for (int fd : {child.input, child.output, child.error})
            if (fd >= 0) close(fd);
    }
    sessionOutputQueue = nullptr;
    if (sessionOutputOverflow)
        std::fputs("Privileged session output exceeded its safety limit.\n", stderr);
    return !sessionOutputOverflow;
}
}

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
    if (argc == 2 && std::strcmp(argv[1], "--check-install") == 0) {
        try {
            return installedHelpersMatch() ? 0 : 2;
        } catch (const std::exception &error) {
            std::fprintf(stderr, "Cannot check helper installation: %s\n", error.what());
            return 1;
        }
    }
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
    if (argc == 2 && std::strcmp(argv[1], "--session") == 0)
        return sessionBroker() ? 0 : 1;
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
