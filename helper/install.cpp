// SPDX-License-Identifier: GPL-2.0-or-later
#ifdef DNS_CAPTURE_BUILD
#include "dns_policy.h"
#include "policy.h"
#include "netactview_connection_helper.h"
#include "bandwidth_policy.h"
#include "netactview_bandwidth_helper.h"
#include "activity_policy.h"
#include "netactview_activity_helper.h"
#else
#include "policy.h"
#endif

#include <cerrno>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <system_error>
#include <sys/stat.h>
#include <unistd.h>

namespace {
class Descriptor {
public:
    explicit Descriptor(int value) : value(value) {}
    ~Descriptor() { if (value >= 0) close(value); }
    Descriptor(const Descriptor &) = delete;
    Descriptor &operator=(const Descriptor &) = delete;
    int get() const { return value; }
private:
    int value;
};

[[noreturn]] void fail(const std::string &operation)
{
    throw std::system_error(errno, std::generic_category(), operation);
}

void checkDirectory(int fd, const std::string &path)
{
    struct stat st{};
    if (fstat(fd, &st) < 0) fail("Cannot inspect " + path);
    if (!S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
        throw std::runtime_error("Untrusted installation directory: " + path);
}

int openParent(const std::string &path)
{
    if (path.empty() || path.front() != '/')
        throw std::runtime_error("Installation path must be absolute");
    int current = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (current < 0) fail("Cannot open /");
    try {
        checkDirectory(current, "/");
        size_t position = 1, slash;
        while ((slash = path.find('/', position)) != std::string::npos) {
            const std::string component = path.substr(position, slash - position);
            if (component.empty() || component == "." || component == "..")
                throw std::runtime_error("Invalid installation path");
            if (mkdirat(current, component.c_str(), 0755) < 0 && errno != EEXIST)
                fail("Cannot create " + path.substr(0, slash));
            const int next = openat(current, component.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (next < 0) fail("Cannot open " + path.substr(0, slash));
            close(current);
            current = next;
            checkDirectory(current, path.substr(0, slash));
            position = slash + 1;
        }
        return current;
    } catch (...) {
        close(current);
        throw;
    }
}

void writeAll(int fd, const char *data, size_t length)
{
    while (length) {
        const ssize_t written = write(fd, data, length);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) fail("Cannot write installation file");
        data += written;
        length -= written;
    }
}

template<typename Writer>
void installFile(const std::string &path, mode_t mode, Writer writer)
{
    const Descriptor parent(openParent(path));
    const std::string name = path.substr(path.rfind('/') + 1);
    struct stat existing{};
    if (fstatat(parent.get(), name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(existing.st_mode) || existing.st_uid != 0 ||
            (existing.st_mode & (S_IWGRP | S_IWOTH)))
            throw std::runtime_error("Refusing to replace untrusted file: " + path);
    } else if (errno != ENOENT) {
        fail("Cannot inspect " + path);
    }
    const std::string temporary = ".netactview-install-" + std::to_string(getpid()) + "-" + name;
    const Descriptor output(openat(parent.get(), temporary.c_str(),
                                   O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (output.get() < 0) fail("Cannot stage " + path);
    try {
        writer(output.get());
        if (fchown(output.get(), 0, 0) < 0 || fchmod(output.get(), mode) < 0 || fsync(output.get()) < 0)
            fail("Cannot secure " + path);
        if (renameat(parent.get(), temporary.c_str(), parent.get(), name.c_str()) < 0)
            fail("Cannot install " + path);
        if (fsync(parent.get()) < 0) fail("Cannot synchronize " + path);
    } catch (...) {
        unlinkat(parent.get(), temporary.c_str(), 0);
        throw;
    }
}

void removeInstalledFile(const std::string &path)
{
    const Descriptor parent(openParent(path));
    const std::string name = path.substr(path.rfind('/') + 1);
    struct stat existing{};
    if (fstatat(parent.get(), name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) < 0) {
        if (errno == ENOENT) return;
        fail("Cannot inspect " + path);
    }
    if (!S_ISREG(existing.st_mode) || existing.st_uid != 0 ||
        (existing.st_mode & (S_IWGRP | S_IWOTH)))
        throw std::runtime_error("Refusing to remove untrusted file: " + path);
    if (unlinkat(parent.get(), name.c_str(), 0) < 0 || fsync(parent.get()) < 0)
        fail("Cannot remove " + path);
}
}

void installHelper()
{
    const Descriptor source(open("/proc/self/exe", O_RDONLY | O_CLOEXEC));
    if (source.get() < 0) fail("Cannot read helper executable");
    installFile(NETACTVIEW_HELPER_PATH, 0755, [&](int output) {
        char buffer[65536];
        size_t total = 0;
        for (;;) {
            const ssize_t n = read(source.get(), buffer, sizeof buffer);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) fail("Cannot copy helper executable");
            if (!n) break;
            total += n;
            if (total > 64 * 1024 * 1024)
                throw std::runtime_error("Helper executable exceeds size limit");
            writeAll(output, buffer, n);
        }
    });
    installFile(NETACTVIEW_POLICY_PATH, 0644, [](int output) {
#ifdef DNS_ATTRIBUTION_BUILD
        writeAll(output, dnsAttributionPolicy, sizeof dnsAttributionPolicy - 1);
#elif defined(DNS_CAPTURE_BUILD)
        writeAll(output, dnsCapturePolicy, sizeof dnsCapturePolicy - 1);
#else
        writeAll(output, helperPolicy, sizeof helperPolicy - 1);
#endif
    });
}

#ifdef DNS_CAPTURE_BUILD
void installAllHelpers()
{
    installHelper();
    installFile(NETACTVIEW_CONNECTION_HELPER_PATH, 0755, [](int output) {
        writeAll(output, reinterpret_cast<const char *>(netactviewConnectionHelper),
                 netactviewConnectionHelperSize);
    });
    installFile(NETACTVIEW_CONNECTION_POLICY_PATH, 0644, [](int output) {
        writeAll(output, helperPolicy, sizeof helperPolicy - 1);
    });
    installFile(NETACTVIEW_BANDWIDTH_PATH, 0755, [](int output) {
        writeAll(output, reinterpret_cast<const char *>(netactviewBandwidthHelper),
                 netactviewBandwidthHelperSize);
    });
    installFile(NETACTVIEW_BANDWIDTH_POLICY_PATH, 0644, [](int output) {
        writeAll(output, bandwidthPolicy, sizeof bandwidthPolicy - 1);
    });
    installFile(NETACTVIEW_ACTIVITY_PATH, 0755, [](int output) {
        writeAll(output, reinterpret_cast<const char *>(netactviewActivityHelper),
                 netactviewActivityHelperSize);
    });
    installFile(NETACTVIEW_ACTIVITY_POLICY_PATH, 0644, [](int output) {
        writeAll(output, activityPolicy, sizeof activityPolicy - 1);
    });
    removeInstalledFile(NETACTVIEW_OLD_DNS_CAPTURE_PATH);
    removeInstalledFile(NETACTVIEW_OLD_DNS_ATTRIBUTION_PATH);
    removeInstalledFile(NETACTVIEW_OLD_DNS_ATTRIBUTION_POLICY_PATH);
}
#endif
