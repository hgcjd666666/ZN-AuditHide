/*
 * ZN - Audit Patch companion daemon
 *
 * Source-level reimplementation of the prebuilt bin/daemon that ships in the
 * upstream release.  It is not part of the module payload here; it exists so
 * the behaviour of that blob is documented in source form.
 *
 * What it does:
 *
 *   - watches sched_process_exec / sched_process_fork / sched_process_exit via
 *     perf tracepoints, and does one full /proc sweep at startup;
 *   - for every process whose SELinux context is u:r:su:s0, u:r:ksu:s0 or
 *     u:r:magisk:s0, it creates <cgroup>/uid_1000/pid_<pid>, gives it (and
 *     everything inside) owner 1000:1000, mode 0755 and randomised
 *     atime/mtime, so the directory blends into the system's own cgroup
 *     layout instead of advertising a root process;
 *   - removes the directory again once the process is gone.
 *
 * Build (dynamic libc++, PIE, Android 26):
 *
 *   $CC --target=aarch64-linux-android26 -x c++ -std=c++20 -O2 -fPIE -pie \
 *       -fno-exceptions -fno-rtti -Wall -Wextra daemon.cpp -lc++ -o daemon
 *
 * Needs /system/lib64/libc++_shared.so at runtime, same as the upstream blob.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include <linux/perf_event.h>

#include <string>
#include <unordered_set>
#include <vector>

namespace {

constexpr const char* kRootContexts[] = {
        "u:r:su:s0",
        "u:r:ksu:s0",
        "u:r:magisk:s0",
};

// Tracepoints in the order the upstream callback table expects them: the
// first entry doubles as the slot for the initial /proc walk.
constexpr const char* kTracepoints[] = {
        "sched_process_exec",
        "sched_process_fork",
        "sched_process_exit",
};
constexpr size_t kTracepointCount = sizeof(kTracepoints) / sizeof(kTracepoints[0]);

constexpr int kExecIndex = 0;
constexpr int kForkIndex = 1;
constexpr int kExitIndex = 2;

constexpr unsigned kDirMode = 0755;
constexpr uid_t kSystemUid = 1000;
constexpr gid_t kSystemGid = 1000;

constexpr int kContextRetries = 3;
constexpr int kContextRetryDelayUs = 25000;

std::string g_cgroup_root;
std::unordered_set<int> g_tracked;

/* ---------------------------------------------------------------- helpers */

bool is_numeric(const char* text) {
    if (text == nullptr || *text == '\0') {
        return false;
    }
    for (const char* c = text; *c != '\0'; ++c) {
        if (*c < '0' || *c > '9') {
            return false;
        }
    }
    return true;
}

std::string proc_path(int pid) {
    return "/proc/" + std::to_string(pid);
}

std::string cgroup_path(int pid) {
    return g_cgroup_root + "/uid_1000/pid_" + std::to_string(pid);
}

// logd's pidToUid() equivalent: owner of the /proc entry is the process euid.
bool read_selinux_context(int pid, std::string* out) {
    const std::string path = proc_path(pid);
    char buffer[512];
    const ssize_t length = getxattr(path.c_str(), "security.selinux", buffer, sizeof(buffer) - 1);
    if (length < 0) {
        return false;
    }
    buffer[length] = '\0';
    out->assign(buffer, static_cast<size_t>(length));
    return true;
}

bool is_root_context(const std::string& context) {
    for (const char* candidate : kRootContexts) {
        if (context == candidate) {
            return true;
        }
    }
    return false;
}

// exec() land in the new image with the old context still visible for a
// moment, so give the kernel a few chances to settle.
bool is_root_process(int pid, bool retry) {
    std::string context;
    const int attempts = retry ? kContextRetries : 1;
    for (int attempt = 0; attempt < attempts; ++attempt) {
        if (read_selinux_context(pid, &context) && is_root_context(context)) {
            return true;
        }
        if (attempt + 1 < attempts) {
            usleep(kContextRetryDelayUs);
        }
    }
    return false;
}

int read_status_field(int pid, const char* field) {
    const std::string path = proc_path(pid) + "/status";
    FILE* file = fopen(path.c_str(), "r");
    if (file == nullptr) {
        return -1;
    }

    char line[256];
    int value = -1;
    const size_t field_length = strlen(field);
    while (fgets(line, sizeof(line), file) != nullptr) {
        if (strncmp(line, field, field_length) != 0 || line[field_length] != ':') {
            continue;
        }
        const char* digits = line + field_length + 1;
        while (*digits == ' ' || *digits == '\t') {
            ++digits;
        }
        value = static_cast<int>(strtol(digits, nullptr, 10));
        break;
    }

    fclose(file);
    return value;
}

/* --------------------------------------------------------- cgroup forging */

// Give the directory the footprint of something the system created: a little
// while after the current instant, jittered per entry.
void randomize_times(const std::string& path) {
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        return;
    }

    long nanoseconds = now.tv_nsec + 3000000L + (rand() % 2000001);
    if (nanoseconds > 999999999L) {
        now.tv_sec += 1;
        nanoseconds -= 1000000000L;
    }

    const struct timespec times[2] = {
            {now.tv_sec, nanoseconds},
            {now.tv_sec, nanoseconds},
    };
    (void)utimensat(AT_FDCWD, path.c_str(), times, 0);
}

void disguise_entry(const std::string& path) {
    (void)chmod(path.c_str(), kDirMode);
    (void)chown(path.c_str(), kSystemUid, kSystemGid);
    randomize_times(path);
}

void ensure_cgroup_dir(int pid) {
    const std::string path = cgroup_path(pid);

    if (access(path.c_str(), F_OK) == 0) {
        if (g_tracked.count(pid) != 0 && access(proc_path(pid).c_str(), F_OK) != 0) {
            // Left over from a process that exited while we were not looking.
            g_tracked.erase(pid);
            (void)rmdir(path.c_str());
        }
        if (access(path.c_str(), F_OK) == 0) {
            return;
        }
    }

    if (mkdir(path.c_str(), kDirMode) != 0) {
        return;
    }

    if (DIR* dir = opendir(path.c_str()); dir != nullptr) {
        while (struct dirent* entry = readdir(dir)) {
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            disguise_entry(path + "/" + entry->d_name);
        }
        closedir(dir);
    }

    // The directory itself keeps the mode mkdir() gave it.
    (void)chown(path.c_str(), kSystemUid, kSystemGid);
    randomize_times(path);
    g_tracked.insert(pid);
}

void remove_cgroup_dir(int pid) {
    if (g_tracked.erase(pid) == 0) {
        return;
    }
    (void)rmdir(cgroup_path(pid).c_str());
}

/* --------------------------------------------------------------- handlers */

void on_exec(int pid) {
    if (pid <= 0) {
        return;
    }
    if (is_root_process(pid, true)) {
        ensure_cgroup_dir(pid);
    }
}

// sched_process_fork reports the forking task as sample pid and puts the new
// task in the raw payload.  The child inherits the parent's context, so a root
// parent means the child needs a directory too.  Threads (Tgid != pid) are
// skipped because their leader already went through exec.
void on_fork(int parent, int child) {
    if (parent <= 0 || child <= 0) {
        return;
    }
    if (read_status_field(child, "Tgid") != child) {
        return;
    }
    if (is_root_process(parent, false)) {
        ensure_cgroup_dir(child);
    }
}

// Only the thread group leader owns the cgroup directory.
void on_exit(int pid, int tid) {
    if (pid < 1 || pid != tid) {
        return;
    }
    remove_cgroup_dir(pid);
}

// Startup sweep: processes that were already running never produce an exec
// event for us.
void scan_proc() {
    DIR* dir = opendir("/proc");
    if (dir == nullptr) {
        return;
    }

    while (struct dirent* entry = readdir(dir)) {
        if (entry->d_type != DT_DIR || !is_numeric(entry->d_name)) {
            continue;
        }
        const int pid = static_cast<int>(strtol(entry->d_name, nullptr, 10));
        if (pid <= 0) {
            continue;
        }
        if (is_root_process(pid, false)) {
            ensure_cgroup_dir(pid);
        }
    }

    closedir(dir);
}

/* ------------------------------------------------------------------- perf */

// The cgroup check gates everything: on layouts without uid_0 there is
// nothing for us to blend into.
bool has_uid_0_processes() {
    DIR* dir = opendir((g_cgroup_root + "/uid_0").c_str());
    if (dir == nullptr) {
        return false;
    }

    bool found = false;
    while (struct dirent* entry = readdir(dir)) {
        if (strncmp(entry->d_name, "pid_", 4) == 0) {
            found = true;
            break;
        }
    }

    closedir(dir);
    return found;
}

bool select_cgroup_root() {
    static const char* kCandidates[] = {"/sys/fs/cgroup/system", "/sys/fs/cgroup"};
    for (const char* candidate : kCandidates) {
        if (access(candidate, F_OK) == 0) {
            g_cgroup_root = candidate;
            return true;
        }
    }
    return false;
}

int tracepoint_id(const char* name) {
    static const char* kTracefs[] = {"/sys/kernel/tracing", "/sys/kernel/debug/tracing"};
    char path[256];

    for (const char* root : kTracefs) {
        snprintf(path, sizeof(path), "%s/events/sched/%s/id", root, name);
        FILE* file = fopen(path, "r");
        if (file == nullptr) {
            continue;
        }
        int id = -1;
        const bool parsed = fscanf(file, "%d", &id) == 1;
        fclose(file);
        if (parsed && id >= 0) {
            return id;
        }
    }

    return -1;
}

struct Ring {
    int fd = -1;
    size_t page_size = 0;
    size_t data_size = 0;
    char* mapping = nullptr;
};

bool open_tracepoint(Ring* ring, int id, int cpu) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_TRACEPOINT;
    attr.size = sizeof(attr);
    attr.config = static_cast<uint64_t>(id);
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_TID | PERF_SAMPLE_RAW;
    attr.disabled = 1;
    attr.wakeup_events = 1;

    const int fd = static_cast<int>(
            syscall(__NR_perf_event_open, &attr, -1, cpu, -1, 0));
    if (fd < 0) {
        return false;
    }

    // The upstream build asks for 128 data pages.
    const size_t page_size = static_cast<size_t>(getpagesize());
    const size_t data_size = page_size * 128;
    void* mapping = mmap(nullptr, page_size + data_size, PROT_READ | PROT_WRITE,
                         MAP_SHARED, fd, 0);
    if (mapping == MAP_FAILED) {
        close(fd);
        return false;
    }

    if (ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 || ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        munmap(mapping, page_size + data_size);
        close(fd);
        return false;
    }

    ring->fd = fd;
    ring->page_size = page_size;
    ring->data_size = data_size;
    ring->mapping = static_cast<char*>(mapping);
    return true;
}

void close_ring(Ring* ring) {
    if (ring->mapping != nullptr) {
        (void)ioctl(ring->fd, PERF_EVENT_IOC_DISABLE, 0);
        munmap(ring->mapping, ring->page_size + ring->data_size);
    }
    if (ring->fd >= 0) {
        close(ring->fd);
    }
    *ring = Ring{};
}

int raw_field_offset(const char* tracepoint, const char* field) {
    static const char* kTracefs[] = {"/sys/kernel/tracing", "/sys/kernel/debug/tracing"};
    char path[256];
    char marker[64];
    // format lines read "field:pid_t parent_pid;\toffset:24;\tsize:4;"
    snprintf(marker, sizeof(marker), " %s;", field);

    for (const char* root : kTracefs) {
        snprintf(path, sizeof(path), "%s/events/sched/%s/format", root, tracepoint);
        FILE* file = fopen(path, "r");
        if (file == nullptr) {
            continue;
        }

        char line[512];
        int offset = -1;
        while (fgets(line, sizeof(line), file) != nullptr) {
            if (strstr(line, marker) == nullptr) {
                continue;
            }
            const char* position = strstr(line, "offset:");
            if (position != nullptr) {
                offset = static_cast<int>(strtol(position + 7, nullptr, 10));
            }
            break;
        }

        fclose(file);
        if (offset >= 0) {
            return offset;
        }
    }

    return -1;
}

void dispatch(int index, const struct perf_event_header* header, int raw_field_offset) {
    const auto* bytes = reinterpret_cast<const uint8_t*>(header);
    // PERF_SAMPLE_TID | PERF_SAMPLE_RAW: pid, tid, raw size, raw data.
    if (header->size < 20) {
        return;
    }

    int pid = 0;
    memcpy(&pid, bytes + 8, sizeof(pid));

    switch (index) {
        case kExecIndex:
            on_exec(pid);
            break;
        case kForkIndex: {
            uint32_t raw_size = 0;
            memcpy(&raw_size, bytes + 16, sizeof(raw_size));
            int child = 0;
            if (raw_field_offset >= 0 &&
                static_cast<uint64_t>(raw_field_offset) + sizeof(child) <= raw_size) {
                memcpy(&child, bytes + 20 + raw_field_offset, sizeof(child));
            }
            on_fork(pid, child);
            break;
        }
        case kExitIndex: {
            int tid = 0;
            memcpy(&tid, bytes + 12, sizeof(tid));
            on_exit(pid, tid);
            break;
        }
        default:
            break;
    }
}

void consume(Ring* ring, int index, int raw_field_offset) {
    auto* meta = reinterpret_cast<struct perf_event_mmap_page*>(ring->mapping);
    char* data = ring->mapping + ring->page_size;

    const uint64_t head = meta->data_head;
    __sync_synchronize();
    uint64_t tail = meta->data_tail;

    const uint64_t mask = ring->data_size - 1;
    while (tail < head) {
        struct perf_event_header header;
        uint8_t scratch[4096];

        const uint64_t offset = tail & mask;
        const size_t first = ring->data_size - static_cast<size_t>(offset);
        const size_t header_size = first < sizeof(header) ? first : sizeof(header);
        memcpy(&header, data + offset, header_size);
        if (header_size < sizeof(header)) {
            memcpy(reinterpret_cast<uint8_t*>(&header) + header_size, data,
                   sizeof(header) - header_size);
        }

        if (header.size < sizeof(header) || header.size > sizeof(scratch)) {
            break;
        }

        if (header.type == PERF_RECORD_SAMPLE) {
            const size_t body = header.size - sizeof(header);
            const size_t body_first = first < sizeof(header) ? 0 : first - sizeof(header);
            if (body <= body_first) {
                memcpy(scratch + sizeof(header), data + offset + sizeof(header), body);
            } else {
                memcpy(scratch + sizeof(header), data + offset + sizeof(header), body_first);
                memcpy(scratch + sizeof(header) + body_first, data, body - body_first);
            }
            memcpy(scratch, &header, sizeof(header));
            dispatch(index, reinterpret_cast<const struct perf_event_header*>(scratch),
                     raw_field_offset);
        }

        tail += header.size;
    }

    meta->data_tail = tail;
}

int run() {
    struct tracepoint {
        int id;
        int index;
    };

    // All three ids must resolve; the upstream daemon bails out otherwise.
    std::vector<struct tracepoint> pending;
    for (size_t i = 0; i < kTracepointCount; ++i) {
        const int id = tracepoint_id(kTracepoints[i]);
        if (id < 0) {
            return 1;
        }
        pending.push_back({id, static_cast<int>(i)});
    }

    // sched_process_fork carries the freshly created task in its raw payload.
    const int child_pid_offset = raw_field_offset("sched_process_fork", "child_pid");

    const long cpu_count = sysconf(_SC_NPROCESSORS_CONF);
    std::vector<Ring> rings;
    std::vector<int> indices;

    for (long cpu = 0; cpu < cpu_count; ++cpu) {
        for (const auto& item : pending) {
            Ring ring;
            if (!open_tracepoint(&ring, item.id, static_cast<int>(cpu))) {
                continue;
            }
            rings.push_back(ring);
            indices.push_back(item.index);
        }
    }

    if (rings.empty()) {
        return 1;
    }

    scan_proc();

    std::vector<struct pollfd> pollers(rings.size());
    for (;;) {
        for (size_t i = 0; i < rings.size(); ++i) {
            pollers[i].fd = rings[i].fd;
            pollers[i].events = POLLIN;
            pollers[i].revents = 0;
        }

        const int ready = poll(pollers.data(), pollers.size(), -1);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        for (size_t i = 0; i < rings.size(); ++i) {
            if ((pollers[i].revents & POLLIN) == 0) {
                continue;
            }
            consume(&rings[i], indices[i], child_pid_offset);
        }
    }

    for (Ring& ring : rings) {
        close_ring(&ring);
    }
    return 0;
}

}  // namespace

int main() {
    srand(static_cast<unsigned>(time(nullptr)));

    if (!select_cgroup_root()) {
        return 1;
    }
    if (!has_uid_0_processes()) {
        return 1;
    }

    return run();
}
