// SPDX-License-Identifier: GPL-2.0-or-later
#include <chrono>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <unistd.h>

void installHelper();

namespace {
constexpr size_t maxBytes = 4 * 1024 * 1024;
constexpr int maxSockets = 20000;
constexpr int maxDescriptors = 200000;

bool numericName(const std::string &name)
{
    return !name.empty() && name.find_first_not_of("0123456789") == std::string::npos;
}

std::string jsonString(const std::string &text)
{
    std::string out = "\"";
    for (size_t i = 0; i < text.size();) {
        const unsigned char c = text[i];
        if (c < 0x80) {
            if (c == '"' || c == '\\')
                out += '\\';
            if (c < 0x20) {
                char escaped[7];
                std::snprintf(escaped, sizeof escaped, "\\u%04x", c);
                out += escaped;
            } else {
                out += static_cast<char>(c);
            }
            ++i;
            continue;
        }
        const size_t count = c >= 0xc2 && c <= 0xdf ? 2 : c >= 0xe0 && c <= 0xef ? 3 :
                             c >= 0xf0 && c <= 0xf4 ? 4 : 0;
        bool valid = count && i + count <= text.size();
        unsigned int codepoint = count ? c & ((1u << (7 - count)) - 1) : 0;
        for (size_t j = 1; valid && j < count; ++j) {
            const unsigned char next = text[i + j];
            valid = (next & 0xc0) == 0x80;
            codepoint = (codepoint << 6) | (next & 0x3f);
        }
        valid = valid && codepoint <= 0x10ffff && !(codepoint >= 0xd800 && codepoint <= 0xdfff) &&
                (count != 3 || codepoint >= 0x800) && (count != 4 || codepoint >= 0x10000);
        if (valid) {
            out.append(text, i, count);
            i += count;
        } else {
            out += "\\ufffd";
            ++i;
        }
    }
    return out + '"';
}

std::string readCommand(const std::string &path, bool &inaccessible, bool &truncated)
{
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno != ENOENT && errno != ESRCH)
            inaccessible = true;
        return {};
    }
    char buffer[1025];
    ssize_t n;
    do { n = read(fd, buffer, sizeof buffer); } while (n < 0 && errno == EINTR);
    close(fd);
    if (n < 0) {
        inaccessible = true;
        return {};
    }
    if (n > 1024) {
        n = 1024;
        truncated = true;
    }
    std::string command(buffer, static_cast<size_t>(n));
    for (char &c : command)
        if (c == '\0') c = ' ';
    while (!command.empty() && command.back() == ' ')
        command.pop_back();
    return command;
}

std::string snapshot()
{
    std::string entries, enumerationError;
    int denied = 0, scanned = 0, sockets = 0;
    bool truncated = false, commandsTruncated = false;
    const auto start = std::chrono::steady_clock::now();
    auto expired = [&] { return std::chrono::steady_clock::now() - start > std::chrono::seconds(5); };
    DIR *proc = opendir("/proc");
    if (!proc)
        return "{\"error\":" + jsonString(std::string("Cannot open /proc: ") + std::strerror(errno)) + "}";
    for (;;) {
        errno = 0;
        dirent *process = readdir(proc);
        if (!process) {
            if (errno) enumerationError = std::strerror(errno);
            break;
        }
        if (expired()) { truncated = true; break; }
        const std::string pid(process->d_name);
        if (!numericName(pid)) continue;
        const std::string base = "/proc/" + pid;
        DIR *fds = opendir((base + "/fd").c_str());
        if (!fds) {
            if (errno != ENOENT && errno != ESRCH) ++denied;
            continue;
        }
        bool inaccessible = false;
        char exe[4096];
        const ssize_t length = readlink((base + "/exe").c_str(), exe, sizeof exe);
        if ((length < 0 && errno != ENOENT && errno != ESRCH) || length == sizeof exe)
            inaccessible = true;
        std::string name = length > 0 && length < sizeof exe ? std::string(exe, length) : std::string();
        const size_t slash = name.rfind('/');
        if (slash != std::string::npos) name.erase(0, slash + 1);
        const std::string command = readCommand(base + "/cmdline", inaccessible, commandsTruncated);
        for (;;) {
            errno = 0;
            dirent *fd = readdir(fds);
            if (!fd) {
                if (errno) inaccessible = true;
                break;
            }
            if (++scanned > maxDescriptors || expired()) { truncated = true; break; }
            if (!numericName(fd->d_name)) continue;
            char target[128];
            const ssize_t n = readlinkat(dirfd(fds), fd->d_name, target, sizeof target - 1);
            if (n < 0 && errno != ENOENT && errno != ESRCH) inaccessible = true;
            if (n < 10 || n >= static_cast<ssize_t>(sizeof target - 1) ||
                std::strncmp(target, "socket:[", 8) != 0 || target[n - 1] != ']')
                continue;
            const std::string inode(target + 8, n - 9);
            if (!numericName(inode)) continue;
            const std::string entry = "{\"inode\":" + jsonString(inode) + ",\"pid\":" + jsonString(pid) +
                ",\"name\":" + jsonString(name) + ",\"command\":" + jsonString(command) + "}";
            if (sockets >= maxSockets || entries.size() + entry.size() + 1 > maxBytes) {
                truncated = true;
                break;
            }
            if (sockets++) entries += ',';
            entries += entry;
        }
        closedir(fds);
        if (inaccessible) ++denied;
        if (truncated) break;
    }
    closedir(proc);
    return "{\"processes\":[" + entries + "],\"inaccessible\":" + std::to_string(denied) +
        ",\"truncated\":" + (truncated ? "true" : "false") +
        ",\"commandsTruncated\":" + (commandsTruncated ? "true" : "false") +
        ",\"enumerationError\":" + jsonString(enumerationError) + "}";
}

bool send(const std::string &text)
{
    return std::fwrite(text.data(), 1, text.size(), stdout) == text.size() &&
        std::fputc('\n', stdout) != EOF && std::fflush(stdout) == 0;
}
}

int main(int argc, char **argv)
{
    if (geteuid() != 0 || !std::getenv("PKEXEC_UID")) {
        std::fputs("This helper must be started by pkexec.\n", stderr);
        return 1;
    }
    try {
        if (argc == 2 && std::strcmp(argv[1], "--install") == 0) {
            installHelper();
            return 0;
        }
        if (argc != 1) {
            std::fputs("Invalid arguments.\n", stderr);
            return 1;
        }
        if (!send("{\"ready\":true}")) return 1;
        char command[32];
        while (std::fgets(command, sizeof command, stdin)) {
            if (std::strcmp(command, "snapshot\n") == 0) {
                if (!send(snapshot())) return 1;
            } else if (std::strcmp(command, "quit\n") == 0) {
                return 0;
            } else {
                std::fputs("Invalid request.\n", stderr);
                return 1;
            }
        }
        return std::ferror(stdin) ? 1 : 0;
    } catch (const std::exception &error) {
        std::fprintf(stderr, "Process helper failed: %s\n", error.what());
        return 1;
    }
}
