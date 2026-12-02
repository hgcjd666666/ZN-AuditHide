/*
 * ZN - Audit Patch
 *
 * Mirrors the AOSP change (platform/system/logging 3725346) that keeps
 * application-triggered procfs AVC records out of the log buffers:
 *
 *     if (uid >= AID_APP_START && strstr(str, "dev=\"proc\"")) {
 *         free(str);
 *         return 0;
 *     }
 *
 * logd formats every audit record with vasprintf() in LogAudit::logPrint(),
 * and logPrint() gives up as soon as that call fails, so returning -1 from the
 * hook drops the record before it reaches any buffer.  The uid AOSP reads from
 * pidToUid() is recovered here from the " pid=" field of the record itself.
 */

#include <dlfcn.h>
#include <link.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "zygisk_next_api.h"

namespace {

using Vasprintf = int (*)(char**, const char*, va_list);

constexpr char kAvcMarker[] = "avc:";
constexpr char kProcDev[] = "dev=\"proc\"";
constexpr int kAidAppStart = 10000;

Vasprintf g_vasprintf = nullptr;

// "` pid=`" is the field logd itself parses in LogAudit::log().
int audit_pid(const char* record) {
    const char* field = strstr(record, " pid=");
    if (field == nullptr) {
        return -1;
    }
    field += sizeof(" pid=") - 1;
    if (*field < '0' || *field > '9') {
        return -1;
    }
    const long pid = strtol(field, nullptr, 10);
    return pid > 0 ? static_cast<int>(pid) : -1;
}

// Owner of /proc/<pid> is the effective uid of the process that raised the
// record, which is what pidToUid() resolves to on the logd side.
int process_uid(int pid) {
    char path[32];
    const int length = snprintf(path, sizeof(path), "/proc/%d", pid);
    if (length <= 0 || static_cast<size_t>(length) >= sizeof(path)) {
        return -1;
    }
    struct stat info;
    if (stat(path, &info) != 0) {
        return -1;
    }
    return static_cast<int>(info.st_uid);
}

int hooked_vasprintf(char** out, const char* format, va_list args) {
    const int size = g_vasprintf(out, format, args);
    if (size < 0 || *out == nullptr) {
        return size;
    }

    if (strstr(*out, kAvcMarker) == nullptr || strstr(*out, kProcDev) == nullptr) {
        return size;
    }

    const int pid = audit_pid(*out);
    if (pid <= 0) {
        return size;
    }

    const int uid = process_uid(pid);
    if (uid < kAidAppStart) {
        return size;
    }

    free(*out);
    *out = nullptr;
    return -1;
}

// The main executable is the only image dl_iterate_phdr() reports without a
// path; filtering the linker out through AT_BASE depends on linker internals.
void* main_executable_base() {
    void* base = nullptr;
    dl_iterate_phdr(
            [](dl_phdr_info* info, size_t, void* data) -> int {
                if (info->dlpi_name == nullptr || info->dlpi_name[0] == '\0') {
                    *static_cast<void**>(data) = reinterpret_cast<void*>(info->dlpi_addr);
                    return 1;
                }
                return 0;
            },
            &base);
    return base;
}

void on_module_loaded(void* /*self_handle*/, const ZygiskNextAPI* api) {
    if (api == nullptr) {
        return;
    }

    // logd reaches vasprintf() through libc, so hooking the symbol covers every
    // call site; the PLT of the executable stays as a fallback.
    int result = ZN_FAILED;
    void* target = dlsym(RTLD_DEFAULT, "vasprintf");
    if (target != nullptr && api->inlineHook != nullptr) {
        result = api->inlineHook(target, reinterpret_cast<void*>(&hooked_vasprintf),
                                 reinterpret_cast<void**>(&g_vasprintf));
        if (result != ZN_SUCCESS) {
            g_vasprintf = nullptr;
        }
    }

    if (result == ZN_SUCCESS && g_vasprintf != nullptr) {
        return;
    }

    void* base = main_executable_base();
    if (base == nullptr || api->pltHook == nullptr) {
        return;
    }
    (void)api->pltHook(base, "vasprintf", reinterpret_cast<void*>(&hooked_vasprintf),
                       reinterpret_cast<void**>(&g_vasprintf));
}

}  // namespace

__attribute__((visibility("default"), unused))
struct ZygiskNextModule zn_module = {
        .target_api_version = ZYGISK_NEXT_API_VERSION_1,
        .onModuleLoaded = on_module_loaded,
};
