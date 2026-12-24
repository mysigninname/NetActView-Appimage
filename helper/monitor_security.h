// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <cerrno>
#include <cstdio>
#include <grp.h>
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

inline bool restrictMonitorPrivileges(uid_t uid, gid_t gid, unsigned retainedCapability)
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
