#include <jni.h>
#include <android/log.h>
#include <string>
#include <vector>
#include <set>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <dirent.h>
#include <cstring>
#include <cstdlib>
#include <cctype>
#include <dlfcn.h>
#include <signal.h>
#include <setjmp.h>
#include <link.h>      // dl_iterate_phdr
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <limits.h>

#include "signatures.h"

#define TAG "RDNative"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)

// =============================================================================
// Helpers
// =============================================================================

// Portable stat via direct syscall — bypasses libc hooks on the fstatat family.
// __NR_newfstatat (arm64/x86_64=262, arm64=79) vs __NR_fstatat64 (arm32=327, x86=300)
static bool file_exists_syscall(const char* path) {
    struct stat st{};
#if defined(__NR_newfstatat)
    return syscall(__NR_newfstatat, AT_FDCWD, path, &st, AT_SYMLINK_NOFOLLOW) == 0;
#elif defined(__NR_fstatat64)
    return syscall(__NR_fstatat64, AT_FDCWD, path, &st, AT_SYMLINK_NOFOLLOW) == 0;
#else
    return stat(path, &st) == 0;
#endif
}


// =============================================================================
// 1. ENHANCED /proc/self/maps analysis
//
//    Improvements over v1:
//    - Filter out paths under /system/, /apex/, /vendor/ (signed system libs)
//    - Filter out this app's own APK path
//    - Only flag anonymous paths (injected code not from any file)
// =============================================================================

// Filtering + patterns live in signatures.h (sig::is_suspicious_maps_line).
static std::vector<std::string> scan_maps_suspicious_libs() {
    std::vector<std::string> hits;
    std::ifstream maps("/proc/self/maps");
    if (!maps.is_open()) return hits;
    std::string line;
    while (std::getline(maps, line)) {
        if (sig::is_suspicious_maps_line(line)) hits.push_back(line);
    }
    return hits;
}

// =============================================================================
// 2. Anonymous RWX mapping detection
//
//    Injected shellcode/patches appear as anonymous executable pages.
//    Legitimate JIT pages are named (dalvik-jit-code-cache, etc.) on modern
//    Android. Truly anonymous rwx pages > 16KB are a strong code-injection signal.
// =============================================================================

static std::vector<std::string> find_anonymous_rwx_mappings() {
    std::vector<std::string> hits;
    std::ifstream maps("/proc/self/maps");
    if (!maps.is_open()) return hits;

    std::string line;
    while (std::getline(maps, line)) {
        // Address width varies (8–12+ hex digits on arm64), so perms must be PARSED,
        // not read at a fixed offset — the old substr(18,4) missed every 64-bit mapping.
        std::string perms = sig::maps_perms(line);
        if (perms.size() < 3 || perms[1] != 'w' || perms[2] != 'x') continue;  // writable+executable

        // Anonymous only: a real pathname OR a "[anon:dalvik-*]"/"[stack]" label means NOT injected.
        // sig::maps_path returns "" only for a truly unnamed mapping (where a Frida agent lives).
        std::string path = sig::maps_path(line);
        if (!path.empty()) continue;

        // Compute mapping size
        size_t dash = line.find('-');
        if (dash == std::string::npos) continue;
        unsigned long long start = strtoull(line.c_str(), nullptr, 16);
        unsigned long long end   = strtoull(line.c_str() + dash + 1, nullptr, 16);
        unsigned long long size  = end - start;

        // Only flag significant-size anonymous rwx regions (> 16KB)
        if (size > 16384) {
            char buf[128];
            snprintf(buf, sizeof(buf), "anon rwx %llx-%llx size=%llukB", start, end, size/1024);
            hits.push_back(buf);
        }
    }
    return hits;
}

// =============================================================================
// 2b. Frida-in-memory signature scan
//     Frida 16 maps its agent as an ANONYMOUS region with no "frida"/"gum" name, so the
//     name-based maps scan misses it. The agent code still contains distinctive Gum/Frida
//     byte-strings, so scan readable+executable regions that are NOT backed by a signed
//     system/app file (the app's own code lives under /data/app and is skipped, so our own
//     "frida" literals never self-trigger). Each region is capped and only own, readable
//     memory is touched, so this cannot fault.
// =============================================================================

static std::vector<std::string> scan_exec_memory_for_frida() {
    std::vector<std::string> hits;
    std::ifstream maps("/proc/self/maps");
    if (!maps.is_open()) return hits;

    static const char* const SIGS[] = {
        "gum-js-loop", "GumScript", "frida:rpc", "frida-agent",
        "FridaScriptEngine", "re.frida.server", "frida_agent_main", nullptr
    };
    std::string line;
    int scanned = 0;
    while (std::getline(maps, line) && scanned < 96) {
        std::string perms = sig::maps_perms(line);
        if (perms.size() < 3 || perms[0] != 'r' || perms[2] != 'x') continue;  // readable + executable
        std::string path = sig::maps_path(line);
        if (!path.empty() && sig::is_system_path(path)) continue;              // skip signed system/app code
        if (path == "[vdso]" || path == "[vsyscall]") continue;

        size_t dash = line.find('-');
        if (dash == std::string::npos) continue;
        unsigned long long start = strtoull(line.c_str(), nullptr, 16);
        unsigned long long end   = strtoull(line.c_str() + dash + 1, nullptr, 16);
        if (end <= start) continue;
        size_t len = (size_t)(end - start);
        if (len > 8u * 1024 * 1024) len = 8u * 1024 * 1024;                     // cap per region
        const void* base = (const void*)(uintptr_t)start;
        scanned++;
        for (int i = 0; SIGS[i]; i++) {
            if (memmem(base, len, SIGS[i], strlen(SIGS[i]))) {
                hits.push_back(std::string(SIGS[i]) + " in exec region " + line.substr(0, dash));
                break;
            }
        }
    }
    return hits;
}

// =============================================================================
// 3. KernelSU syscall probe — safe version with SIGSYS handler
// =============================================================================

static sigjmp_buf g_ksu_jmp;
static volatile sig_atomic_t g_sigsys_caught = 0;

static void sigsys_handler(int, siginfo_t*, void*) {
    g_sigsys_caught = 1;
    siglongjmp(g_ksu_jmp, 1);
}

static bool probe_kernelsu_syscall_safe() {
#if defined(__aarch64__) || defined(__arm__)
    struct sigaction new_sa{}, old_sa{};
    new_sa.sa_sigaction = sigsys_handler;
    new_sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
    sigemptyset(&new_sa.sa_mask);
    if (sigaction(SIGSYS, &new_sa, &old_sa) != 0) return false;

    g_sigsys_caught = 0;
    bool detected = false;
    if (sigsetjmp(g_ksu_jmp, 1) == 0) {
        long ret = syscall(0xDEADBEEF, 2 /*KSU_CMD_GET_VERSION*/, nullptr, nullptr, nullptr);
        if (ret != -1 || errno != ENOSYS) detected = true;
    }
    sigaction(SIGSYS, &old_sa, nullptr);
    return detected && (g_sigsys_caught == 0);
#else
    return false;
#endif
}

// =============================================================================
// 4. APatch probe
// =============================================================================

static bool probe_apatch() {
    return file_exists_syscall("/dev/kp") || file_exists_syscall("/dev/apatch");
}

// =============================================================================
// 5. dlopen — check already-loaded root libraries
// =============================================================================

static std::vector<std::string> probe_loaded_libs() {
    std::vector<std::string> found;
    const char* libs[] = {
        "libzygisk.so", "liblspd.so", "libriru.so",
        "libedxp.so", "libshamiko.so", nullptr
    };
    for (int i = 0; libs[i]; i++) {
        void* h = dlopen(libs[i], RTLD_NOLOAD);
        if (h) { found.push_back(libs[i]); dlclose(h); }
    }
    return found;
}

// =============================================================================
// 6. Symbol probe
//    dlsym(RTLD_DEFAULT, sym) searches ALL loaded libraries in link order.
//    If these symbols exist, the corresponding framework is injected.
// =============================================================================

static std::vector<std::string> probe_root_symbols() {
    std::vector<std::string> found;
    struct { const char* sym; const char* tag; } probes[] = {
        // Xposed / LSPosed
        { "xposedInit",                    "Classic Xposed module init"        },
        { "lspd_context",                  "LSPosed context"                   },
        // Zygisk
        { "zygisk_module_entry",           "Zygisk module entry"               },
        // Riru
        { "riru_api_version",              "Riru framework API version"        },
        { "riru_api_version_backup",       "Riru backup symbol"                },
        // KSU
        { "ksu_hook_func",                 "KernelSU hook function"            },
        // Pine / Dreamland
        { "pine_bridge_init",              "Pine bridge init"                  },
        { "dreamland_init",                "Dreamland init"                    },
        // Frida — present in ANY Frida gadget/agent regardless of filename or rename
        { "frida_agent_main",              "Frida agent main entry"            },
        { "gum_init_embedded",             "Frida Gum embedded init"           },
        { "gum_process_enumerate_modules", "Frida Gum module enumerator"       },
        { "frida_deinit",                  "Frida runtime deinit"              },
        { "gum_interceptor_obtain",        "Frida Gum interceptor"             },
        { "gum_memory_scan",               "Frida Gum memory scan"             },
        { nullptr, nullptr }
    };
    for (int i = 0; probes[i].sym; i++) {
        if (dlsym(RTLD_DEFAULT, probes[i].sym) != nullptr) {
            found.push_back(std::string(probes[i].sym) + " [" + probes[i].tag + "]");
        }
    }
    return found;
}

// =============================================================================
// 6b. Frida port probe — /proc/net/tcp[6] for port 27042 (0x69A2)
//
//     Port 27042 is Frida's well-known default. It won't appear for a renamed
//     gadget (which is in-process), but catches standalone frida-server even
//     if the binary is renamed, since the port remains the same unless explicitly
//     changed. Reported as FRIDA_PORT to distinguish from in-process detection.
// =============================================================================

static bool probe_frida_port() {
    // 27042 in big-endian hex = 0x69A2
    const char* tcp_files[] = { "/proc/net/tcp", "/proc/net/tcp6", nullptr };
    for (int f = 0; tcp_files[f]; f++) {
        std::ifstream tcp(tcp_files[f]);
        if (!tcp.is_open()) continue;
        std::string line;
        while (std::getline(tcp, line)) {
            if (sig::tcp_local_port_is(line, "69A2")) return true;
        }
    }
    return false;
}

// =============================================================================
// 7. Capability elevation check
//
//    A normal Android app has CapEff = 0000000000000000 in /proc/self/status.
//    ANY non-zero CapEff means the process was granted elevated Linux capabilities
//    (e.g., CAP_SYS_ADMIN, CAP_DAC_READ_SEARCH) by a root mechanism.
//
//    False positive risk: ZERO for user-installed APKs.
//    System apps MAY have non-zero CapEff, but we're a third-party app.
// =============================================================================

static std::string get_cap_eff() {
    std::ifstream status("/proc/self/status");
    if (!status.is_open()) return "";
    std::string line;
    while (std::getline(status, line)) {
        if (line.substr(0, 7) == "CapEff:") {
            std::string val = line.substr(7);
            val.erase(0, val.find_first_not_of(" \t"));
            val.erase(val.find_last_not_of(" \t\r\n") + 1);
            return val;
        }
    }
    return "";
}

static bool has_elevated_capabilities(std::string& cap_out) {
    cap_out = get_cap_eff();
    if (cap_out.empty()) return false;
    for (char c : cap_out) {
        if (c != '0') return true;
    }
    return false;
}

// =============================================================================
// 8. UID consistency check — getuid() libc vs raw syscall
//
//    Root hiding tools (Magisk HideMyRoot, some KSU configs) can hook libc's
//    getuid() to return the original UID while the process actually runs as root.
//    Direct syscall bypasses the hook.
// =============================================================================

static bool check_uid_consistency(long& uid_syscall_out, uid_t& uid_libc_out) {
    uid_libc_out   = getuid();
    uid_syscall_out = syscall(__NR_getuid);
    return (long)uid_libc_out != uid_syscall_out;
}

static bool is_root_uid() {
    return syscall(__NR_getuid) == 0;
}

// =============================================================================
// 9. File hiding detection — libc open() vs direct SYS_openat
//
//    Root hiding tools (MagiskHide, Shamiko, KSU SuHide) hook open/stat in libc
//    to make root paths return ENOENT for processes on the DenyList/hide list.
//    Raw kernel syscalls bypass these userspace hooks.
//
//    Detection logic:
//      libc says ENOENT (not found)
//      AND syscall says EACCES (exists but no permission) or opens successfully
//      → the file IS being hidden from our process via libc hooking
// =============================================================================

struct FileHideResult {
    bool hiding_detected;
    const char* path;
    int libc_errno;
    int syscall_errno;
};

static FileHideResult check_single_path_hiding(const char* path) {
    // Test via libc
    int libc_fd = open(path, O_RDONLY | O_CLOEXEC);
    int libc_err = errno;
    if (libc_fd >= 0) { close(libc_fd); libc_err = 0; }

    // Test via direct syscall (bypasses libc PLT hooks)
    int raw_fd = (int)syscall(__NR_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    int raw_err = errno;
    if (raw_fd >= 0) { close(raw_fd); raw_err = 0; }

    // Hiding: libc says "doesn't exist" but kernel says "exists, no permission" or "success"
    bool libc_not_found   = (libc_fd < 0 && libc_err == ENOENT);
    bool syscall_found     = (raw_fd >= 0) || (raw_fd < 0 && raw_err == EACCES);

    return { libc_not_found && syscall_found, path, libc_err, raw_err };
}

static std::vector<std::string> detect_file_hiding() {
    const char* root_paths[] = {
        "/data/adb/magisk",
        "/data/adb/magisk.db",
        "/data/adb/ksu",
        "/data/adb/ksunext",
        "/data/adb/ap",
        "/data/adb/modules",
        nullptr
    };
    std::vector<std::string> hits;
    for (int i = 0; root_paths[i]; i++) {
        auto res = check_single_path_hiding(root_paths[i]);
        if (res.hiding_detected) {
            char buf[256];
            snprintf(buf, sizeof(buf), "%s [libc=ENOENT, syscall=%s]",
                     res.path,
                     res.syscall_errno == 0 ? "SUCCESS" : strerror(res.syscall_errno));
            hits.push_back(buf);
        }
    }
    return hits;
}

// =============================================================================
// 10. Function interposition detection via dladdr
//
//     If a library was LD_PRELOADed or RTLD_INTERPOSEd, dlsym(RTLD_DEFAULT)
//     returns the interposer's address instead of libc's.
//     dladdr on that address tells us which .so "owns" it.
//     If a critical libc symbol is "owned" by a non-system library → hook.
// =============================================================================

static std::vector<std::string> check_function_interposition() {
    std::vector<std::string> hits;
    const char* funcs[] = {
        "open", "openat", "stat", "stat64",
        "opendir", "readdir", "readdir64",
        "getuid", "getgid", "getpid",
        "kill", "access", "fstatat64",
        nullptr
    };
    for (int i = 0; funcs[i]; i++) {
        void* sym = dlsym(RTLD_DEFAULT, funcs[i]);
        if (!sym) continue;
        Dl_info info{};
        if (!dladdr(sym, &info) || !info.dli_fname) continue;
        const char* fname = info.dli_fname;
        if (sig::is_foreign_symbol_owner(fname)) {
            char buf[256];
            snprintf(buf, sizeof(buf), "%s() owned by non-system lib: %s", funcs[i], fname);
            hits.push_back(buf);
        }
    }
    return hits;
}

// =============================================================================
// 10b. Inline hook detection — in-memory libc code vs the bytes on disk
//
//      Frida's Interceptor and most native hooking frameworks overwrite the first
//      instructions of the target function with a jump. Name-independent: a renamed
//      Frida build or a custom hooker patches the same bytes. We compare the first
//      16 bytes of critical libc functions in memory against libc.so on disk, read
//      through raw syscalls so a hooked open/read cannot lie to us.
// =============================================================================

struct PhdrQuery {
    uintptr_t base;
    std::vector<sig::LoadSegment> segs;
    bool found;
};

static int collect_load_segments(struct dl_phdr_info* info, size_t, void* data) {
    auto* q = reinterpret_cast<PhdrQuery*>(data);
    if ((uintptr_t)info->dlpi_addr != q->base) return 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const auto& ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD) continue;
        q->segs.push_back({ (unsigned long long)ph.p_vaddr, (unsigned long long)ph.p_memsz,
                            (unsigned long long)ph.p_filesz, (unsigned long long)ph.p_offset });
    }
    q->found = true;
    return 1;
}

static bool read_file_bytes(const char* path, unsigned long long off, unsigned char* buf, size_t n) {
    int fd = (int)syscall(__NR_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return false;
    ssize_t r = (ssize_t)syscall(__NR_pread64, fd, buf, n, (off_t)off);
    close(fd);
    return r == (ssize_t)n;
}

static std::vector<std::string> check_inline_hooks() {
    std::vector<std::string> hits;
    const char* funcs[] = {
        "open", "openat", "read", "access", "stat", "fstatat", "fopen",
        "readlink", "getuid", "kill", "ptrace", "dlopen", "__system_property_get",
        nullptr
    };
    const size_t N = 16;
    for (int i = 0; funcs[i]; i++) {
        void* sym = dlsym(RTLD_DEFAULT, funcs[i]);
        if (!sym) continue;
        Dl_info info{};
        if (!dladdr(sym, &info) || !info.dli_fname || !info.dli_fbase) continue;
        // Only system libraries: interposers are reported by FUNC_HOOK already.
        if (info.dli_fname[0] != '/' || sig::is_foreign_symbol_owner(info.dli_fname)) continue;

        PhdrQuery q{ (uintptr_t)info.dli_fbase, {}, false };
        dl_iterate_phdr(collect_load_segments, &q);
        if (!q.found) continue;

        unsigned long long rel = (unsigned long long)((uintptr_t)sym - (uintptr_t)info.dli_fbase);
        unsigned long long off = 0;
        if (!sig::vaddr_to_file_offset(q.segs, rel, N, off)) continue;

        unsigned char disk[N], mem[N];
        if (!read_file_bytes(info.dli_fname, off, disk, N)) continue;
        // Reading the in-memory function bytes faults (SIGSEGV/SEGV_ACCERR) on Android 10+
        // execute-only (XOM) .text pages, which are mapped --x (not readable). Make the page(s)
        // temporarily readable first; if that fails, skip this function rather than crash the scan.
        {
            long ps = sysconf(_SC_PAGESIZE);
            uintptr_t pstart = (uintptr_t)sym & ~((uintptr_t)ps - 1);
            uintptr_t pend   = ((uintptr_t)sym + N - 1) & ~((uintptr_t)ps - 1);
            if (mprotect((void*)pstart, (size_t)(pend - pstart) + (size_t)ps,
                         PROT_READ | PROT_EXEC) != 0) continue;
        }
        memcpy(mem, sym, N);
        if (memcmp(disk, mem, N) != 0) {
            hits.push_back(std::string(funcs[i]) + "() in " + info.dli_fname +
                           " patched: mem=" + sig::hex_bytes(mem, N) +
                           " disk=" + sig::hex_bytes(disk, N));
        }
    }
    return hits;
}

// =============================================================================
// 11. File descriptor scan
//
//     Enumerate /proc/self/fd and resolve each link. Flag FDs pointing to
//     root-daemon sockets, /data/adb paths, or APatch device nodes.
// =============================================================================

static std::vector<std::string> scan_file_descriptors() {
    std::vector<std::string> hits;

    // Matching rules: sig::is_suspicious_fd_target (signatures.h).
    DIR* dir = opendir("/proc/self/fd");
    if (!dir) return hits;
    dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        if (!isdigit((unsigned char)entry->d_name[0])) continue;
        char link[PATH_MAX]{};
        char proc_path[64];
        snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%s", entry->d_name);
        ssize_t len = readlink(proc_path, link, sizeof(link) - 1);
        if (len <= 0) continue;
        link[len] = '\0';
        bool hit = sig::is_suspicious_fd_target(link);

        if (hit) {
            char buf[PATH_MAX + 32];
            snprintf(buf, sizeof(buf), "fd[%s] -> %s", entry->d_name, link);
            hits.push_back(buf);
        }
    }
    closedir(dir);
    return hits;
}

// =============================================================================
// 12. /proc/net/unix socket scan (existing, slightly optimized)
// =============================================================================

static std::vector<std::string> scan_unix_sockets() {
    std::vector<std::string> hits;
    std::ifstream f("/proc/net/unix");
    if (!f.is_open()) return hits;
    std::string line;
    while (std::getline(f, line)) {
        if (sig::is_root_unix_socket(line)) hits.push_back(line.substr(0, 120)); // cap length
    }
    return hits;
}

// =============================================================================
// 13. dl_iterate_phdr divergence
//
//     Manual mmap() injection (used by some Zygisk loaders) adds .so sections
//     to /proc/self/maps but does NOT register them with the linker, so they
//     won't appear in dl_iterate_phdr. We compare both lists to find "ghost" libs.
//
//     Approach:
//     - Collect all library paths from dl_iterate_phdr
//     - Scan /proc/self/maps for .so paths NOT in the linker list AND not system
//     - Those "ghost" entries were manually mapped (injected without dlopen)
// =============================================================================

static int phdr_callback(struct dl_phdr_info* info, size_t, void* data) {
    if (info->dlpi_name && info->dlpi_name[0] != '\0') {
        auto* set = reinterpret_cast<std::set<std::string>*>(data);
        set->insert(info->dlpi_name);
    }
    return 0;
}

static std::vector<std::string> find_ghost_libraries() {
    std::set<std::string> linker_libs;
    dl_iterate_phdr(phdr_callback, &linker_libs);

    std::vector<std::string> ghosts;
    std::ifstream maps("/proc/self/maps");
    if (!maps.is_open()) return ghosts;

    std::set<std::string> seen;
    std::string line;
    while (std::getline(maps, line)) {
        // Extract path
        size_t pos = 0;
        for (int f = 0; f < 5 && pos < line.size(); f++) {
            while (pos < line.size() && line[pos] == ' ') pos++;
            while (pos < line.size() && line[pos] != ' ') pos++;
        }
        while (pos < line.size() && line[pos] == ' ') pos++;
        if (pos >= line.size()) continue;
        std::string path = line.substr(pos);
        if (path.empty() || path[0] == '[') continue;
        if (path.find(".so") == std::string::npos) continue;
        if (seen.count(path)) continue;
        seen.insert(path);

        // Skip system paths
        if (sig::is_system_path(path)) continue;
        // Skip known app paths
        if (path.find("/data/app/") != std::string::npos) continue;
        if (path.find("rootdetector") != std::string::npos) continue;

        // Not registered with the linker → ghost injection
        if (linker_libs.find(path) == linker_libs.end()) {
            // Double-check it has suspicious name to reduce noise
            if (sig::has_suspicious_name(sig::lower(path)))
                ghosts.push_back("GHOST: " + path);
        }
    }
    return ghosts;
}

// =============================================================================
// Kernel version string — /proc/version is kernel-owned, cannot be spoofed by userspace.
// Custom root kernels (KernelSU, Kitsune, APatch) often leave strings here.
// =============================================================================
static std::vector<std::string> check_kernel_version_strings() {
    std::ifstream f("/proc/version");
    if (!f.is_open()) return {};
    std::string ver;
    std::getline(f, ver);

    // Matching rules (token-safe for short names): sig::kernel_version_hits.
    return sig::kernel_version_hits(ver);
}

// =============================================================================
// /sbin path scan — direct syscall, bypasses any in-process libc hooks
// Kitsune Mask DenyList may leave /sbin accessible when stock Magisk DenyList does not.
// =============================================================================
static std::vector<std::string> scan_sbin_paths() {
    static const char* kSbinPaths[] = {
        "/sbin/su",
        "/sbin/magisk",
        "/sbin/magisk64",
        "/sbin/magisk32",
        "/sbin/.magisk",
        "/sbin/magiskpolicy",
        "/sbin/magiskinit",
        "/sbin/kitsune",
        "/sbin/ksud",
        "/sbin/apd",
        nullptr
    };
    std::vector<std::string> hits;
    for (int i = 0; kSbinPaths[i]; i++) {
        if (file_exists_syscall(kSbinPaths[i]))
            hits.push_back(kSbinPaths[i]);
    }
    return hits;
}

// =============================================================================
// Process table scan via /proc/<pid>/comm + cmdline
//
// DenyList = mount namespace isolation ONLY. It does NOT hide processes.
// magiskd/ksud/apd appear in /proc regardless of DenyList or Shamiko.
// /proc/<pid>/comm is readable by untrusted_app per Android SELinux policy.
// =============================================================================
// Returns strings prefixed with "ROOT_PROC:" or "XPOSED_PROC:" depending on daemon type.
static std::vector<std::string> scan_proc_for_root_daemons() {
    std::vector<std::string> hits;

    static const char* kRootComms[] = {
        "magiskd", "magisk32", "magisk64", "magiskinit", "magiskpolicy",
        "ksud", "ksumd",
        "apd", "kpatch",
        nullptr
    };
    // Xposed-layer daemons — not UID-0 but indicate active Xposed framework.
    // "lspd" is the LSPosed daemon; always present when LSPosed is active.
    static const char* kXposedComms[] = {
        "lspd",
        nullptr
    };

    DIR* dir = opendir("/proc");
    if (!dir) return hits;

    struct dirent* ent;
    while ((ent = readdir(dir)) != nullptr) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        const char* pid = ent->d_name;
        bool found_this_pid = false;

        // 1. /proc/<pid>/comm — short name (≤15 chars), exact process name
        char path[64];
        snprintf(path, sizeof(path), "/proc/%s/comm", pid);
        char comm[32] = {};
        int fd = open(path, O_RDONLY);
        if (fd >= 0) {
            read(fd, comm, sizeof(comm) - 1);
            close(fd);
            for (int i = 0; comm[i]; i++) if (comm[i] == '\n') { comm[i] = 0; break; }
            for (int k = 0; kRootComms[k]; k++) {
                if (strcmp(comm, kRootComms[k]) == 0) {
                    hits.push_back("ROOT_PROC:" + std::string(comm) + " (PID " + pid + ")");
                    found_this_pid = true;
                    break;
                }
            }
            if (!found_this_pid) {
                for (int k = 0; kXposedComms[k]; k++) {
                    if (strcmp(comm, kXposedComms[k]) == 0) {
                        hits.push_back("XPOSED_PROC:" + std::string(comm) + " (PID " + pid + ")");
                        found_this_pid = true;
                        break;
                    }
                }
            }
        }

        if (found_this_pid) continue;

        // 2. /proc/<pid>/cmdline — full argv[0] (comm is often "main" for renamed daemons)
        snprintf(path, sizeof(path), "/proc/%s/cmdline", pid);
        char cmdline[256] = {};
        fd = open(path, O_RDONLY);
        if (fd >= 0) {
            ssize_t n = read(fd, cmdline, sizeof(cmdline) - 1);
            close(fd);
            if (n > 0) {
                for (ssize_t i = 0; i < n; i++) if (cmdline[i] == '\0') cmdline[i] = ' ';
                std::string cmd(cmdline, n);
                // Trim trailing whitespace for exact matching
                while (!cmd.empty() && (cmd.back() == ' ' || cmd.back() == '\n')) cmd.pop_back();
                std::string lower = cmd;
                for (char& c : lower) c = (char)tolower((unsigned char)c);
                if (lower.find("magiskd") != std::string::npos ||
                    lower.find("magisk --") != std::string::npos ||
                    lower.find("/magisk64") != std::string::npos ||
                    lower.find("/magisk32") != std::string::npos) {
                    hits.push_back("ROOT_PROC:PID " + std::string(pid) + ": " + cmd.substr(0, 60));
                    found_this_pid = true;
                }
                // LSPosed daemon — cmdline is "lspd" but comm is "main".
                // Note: hidepid=2 on /proc hides foreign PIDs from untrusted_app,
                // so this only fires on devices where /proc is less restricted.
                if (!found_this_pid && (lower == "lspd" || lower.find("/lspd") != std::string::npos)) {
                    hits.push_back("XPOSED_PROC:lspd (PID " + std::string(pid) + ")");
                    found_this_pid = true;
                }
            }
        }

        // NOTE: /proc/<pid>/exe readlink is permission-denied even for shell user on
        // Magisk-protected devices — skip it to avoid wasted open() calls per PID.
    }
    closedir(dir);
    return hits;
}

// =============================================================================
// Unknown UID=0 process scan.
//
// Every legitimate root process is known (init, kthreadd, vold, etc.).
// magiskd or any renamed root daemon will NOT be in the system whitelist.
// We read /proc/<pid>/status for Uid field and cross-check against the whitelist.
// Even if comm/cmdline/exe are obfuscated, we can still detect "unknown UID-0 process".
// =============================================================================
static std::vector<std::string> find_unknown_root_processes() {
    std::vector<std::string> hits;

    // Whitelist + kernel-thread filtering: sig::classify_uid0_status (signatures.h).
    DIR* dir = opendir("/proc");
    if (!dir) return hits;

    struct dirent* ent;
    int checked = 0;
    while ((ent = readdir(dir)) != nullptr && checked < 512) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        const char* pid = ent->d_name;
        checked++;

        char path[64];
        snprintf(path, sizeof(path), "/proc/%s/status", pid);
        int fd = open(path, O_RDONLY);
        if (fd < 0) continue;

        char buf[2048] = {};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;

        std::string hit = sig::classify_uid0_status(std::string(buf, (size_t)n), pid);
        if (!hit.empty()) hits.push_back(hit);
    }
    closedir(dir);
    return hits;
}

// =============================================================================
// Magisk daemon abstract socket probe.
//
// Magisk daemon listens on an abstract Unix socket. Old versions used known names
// (@magisk_daemon, @/dev/socket/magisk_daemon). Even with randomized names,
// trying these historical names might catch un-patched or older installs.
// A successful connect (not ECONNREFUSED) means the socket exists.
// =============================================================================
static std::string probe_magisk_socket() {
    // Abstract sockets — DenyList CANNOT block these (they live in network namespace,
    // not mount namespace). Only work with older/specific Magisk builds.
    static const char* kAbstractSockets[] = {
        "magisk_daemon",
        "MAGISKTMP",
        nullptr
    };

    for (int k = 0; kAbstractSockets[k]; k++) {
        int sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (sock < 0) continue;

        struct sockaddr_un addr = {};
        addr.sun_family = AF_UNIX;
        const char* name = kAbstractSockets[k];
        size_t namelen = strlen(name);
        memcpy(addr.sun_path + 1, name, namelen);
        socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + namelen);

        int ret = connect(sock, (const struct sockaddr*)&addr, addrlen);
        int err = errno;
        close(sock);

        if (ret == 0 || (err != ENOENT && err != ECONNREFUSED)) {
            return std::string("abstract:@") + name + " (err=" + std::to_string(err) + ")";
        }
    }

    // Filesystem sockets — blocked by DenyList (mount namespace isolation).
    // But if DenyList is NOT active for our app, these paths are accessible.
    // Check via direct SYS_newfstatat (bypasses libc stat hook), then connect.
    static const char* kFsSockets[] = {
        "/sbin/.magisk/socket",
        "/dev/.magisk.unblock",
        "/sbin/.core/mirror",
        nullptr
    };

    for (int k = 0; kFsSockets[k]; k++) {
        // First verify the path exists at VFS level (not hidden at VFS layer)
        if (!file_exists_syscall(kFsSockets[k])) continue;

        int sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (sock < 0) continue;

        struct sockaddr_un addr = {};
        addr.sun_family = AF_UNIX;
        strncpy(addr.sun_path, kFsSockets[k], sizeof(addr.sun_path) - 1);
        socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(kFsSockets[k]) + 1);

        errno = 0;  // reset before connect so we capture the real error
        int ret = connect(sock, (const struct sockaddr*)&addr, addrlen);
        int err = errno;
        close(sock);

        if (ret == 0) {
            // Successfully connected to Magisk daemon socket
            return std::string("fs:") + kFsSockets[k] + " (connected)";
        }
        if (err == ECONNREFUSED) {
            // ECONNREFUSED → socket file exists and is a valid Unix socket, daemon not accepting.
            // Still conclusive evidence of Magisk.
            return std::string("fs:") + kFsSockets[k] + " (ECONNREFUSED — socket exists)";
        }
        if (err != ENOENT && err != EACCES) {
            // Any other error besides "not found" or "permission denied" → socket is there
            return std::string("fs:") + kFsSockets[k] + " (err=" + std::to_string(err) + ")";
        }
    }

    return "";
}

// =============================================================================
// Environment variable scan — check /proc/self/environ for root-set vars.
// Zygisk/Magisk might leave traces in env before DenyList cleanup.
// =============================================================================
static std::vector<std::string> scan_environ_for_root() {
    std::vector<std::string> hits;
    int fd = open("/proc/self/environ", O_RDONLY);
    if (fd < 0) return hits;
    char buf[8192] = {};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return hits;

    static const char* kEnvKeywords[] = {
        "MAGISK", "ZYGISK", "KITSUNE", "KSU", "APATCH", nullptr
    };
    size_t i = 0;
    while (i < (size_t)n) {
        const char* entry = buf + i;
        size_t len = strnlen(entry, (size_t)n - i);
        if (len > 0) {
            std::string s(entry, len);
            std::string upper = s;
            for (char& c : upper) c = (char)toupper((unsigned char)c);
            for (int k = 0; kEnvKeywords[k]; k++) {
                if (upper.find(kEnvKeywords[k]) != std::string::npos) {
                    hits.push_back(s);
                    break;
                }
            }
        }
        i += len + 1;
    }
    return hits;
}

// =============================================================================
// Emulator detection via direct syscalls + bionic property API
//
// Java-layer EmulatorDetector reads Build.* and calls File.exists() —
// both are trivially hookable by Frida (Java.use("android.os.Build").HARDWARE
// and File.exists.implementation override). This native version bypasses those:
//
//   - file_exists_syscall() uses __NR_newfstatat directly → Frida's stat64 hook
//     (attached via Module.findExportByName("libc.so","stat64")) has no effect.
//   - __system_property_get() reads from /dev/__properties__ shared memory,
//     not through the subprocess route that Java Runtime.exec intercepts.
//   - /proc/cpuinfo read via SYS_openat → bypasses Java FileInputStream hook.
// =============================================================================

// bionic exposes this; not in the NDK headers but always available at link time.
extern "C" int __system_property_get(const char* name, char* value);

static std::vector<std::string> detect_emulator_native() {
    std::vector<std::string> hits;

    // --- /dev device nodes — direct fstatat syscall, not libc stat() ---
    static const char* kEmuDevs[] = {
        "/dev/goldfish_pipe",   // Goldfish/Ranchu primary communication pipe (AVD)
        "/dev/goldfish_sync",   // Goldfish sync driver (AVD)
        "/dev/qemu_pipe",       // Older QEMU pipe (still present in many AVDs)
        "/dev/socket/qemud",    // QEMU daemon socket
        "/dev/vboxguest",       // VirtualBox guest additions (Genymotion)
        "/dev/vboxuser",        // VirtualBox user-mode interface
        nullptr
    };
    for (int i = 0; kEmuDevs[i]; i++) {
        if (file_exists_syscall(kEmuDevs[i]))
            hits.push_back(std::string("dev:") + kEmuDevs[i]);
    }

    // --- ro.hardware + ro.kernel.qemu via bionic system property API ---
    // Not intercepted by Java Runtime.exec() hook; separate function pointer.
    char prop[96] = {};
    if (__system_property_get("ro.hardware", prop) > 0) {
        std::string hw = sig::lower(std::string(prop));
        if (hw == "goldfish" || hw == "ranchu" || hw.substr(0, 4) == "vbox")
            hits.push_back(std::string("ro.hardware=") + prop);
    }
    memset(prop, 0, sizeof(prop));
    if (__system_property_get("ro.kernel.qemu", prop) > 0 && strcmp(prop, "1") == 0)
        hits.push_back("ro.kernel.qemu=1");

    memset(prop, 0, sizeof(prop));
    if (__system_property_get("ro.product.model", prop) > 0) {
        std::string model = sig::lower(std::string(prop));
        if (model.find("android sdk built for") != std::string::npos ||
            model == "emulator" || model == "google_sdk")
            hits.push_back(std::string("ro.product.model=") + prop);
    }

    memset(prop, 0, sizeof(prop));
    if (__system_property_get("ro.build.characteristics", prop) > 0) {
        if (strstr(prop, "emulator"))
            hits.push_back(std::string("ro.build.characteristics=") + prop);
    }

    // --- /proc/cpuinfo via SYS_openat — bypasses Java FileInputStream hook ---
    // Frida bypass script said "read filtering not implemented"; even if it were,
    // native syscall read bypasses Java-layer interception.
    {
        char cpu_buf[8192] = {};
        int fd = (int)syscall(__NR_openat, AT_FDCWD, "/proc/cpuinfo", O_RDONLY | O_CLOEXEC, 0);
        if (fd >= 0) {
            ssize_t n = read(fd, cpu_buf, (int)sizeof(cpu_buf) - 1);
            close(fd);
            if (n > 0) {
                std::string cpu = sig::lower(std::string(cpu_buf, (size_t)n));
                if (cpu.find("goldfish") != std::string::npos)
                    hits.push_back("cpuinfo:Hardware=Goldfish (QEMU AVD)");
                else if (cpu.find("ranchu") != std::string::npos)
                    hits.push_back("cpuinfo:Hardware=Ranchu (QEMU AVD)");
            }
        }
    }

    return hits;
}

// =============================================================================
// APatch + KPM behavioral probes (panda-hide / tphide).
// Provoke the kernel hooks and catch the kernel lying. ~zero false positives.
// =============================================================================

#ifndef PTRACE_TRACEME
#define PTRACE_TRACEME 0
#endif
#ifndef PTRACE_ATTACH
#define PTRACE_ATTACH 16
#endif
#ifndef PTRACE_DETACH
#define PTRACE_DETACH 17
#endif

// Small /proc text reader (no ifstream/sstream dependency).
static std::string rd_read_text(const char* path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::string s;
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) s.append(buf, (size_t)n);
    close(fd);
    return s;
}

// openat/faccessat hidden-path honeypot: a file we create (via rename, which is not hooked)
// stats OK but cannot be opened by name -> kernel openat hook is hiding paths.
static std::vector<std::string> detect_openat_hiding_honeypot(const char* writable_dir) {
    std::vector<std::string> hits;
    if (!writable_dir || !*writable_dir) return hits;

    static const char* kBaitNames[] = {
        "frida-agent-64.so", "frida-agent.so", "re.frida.server",
        "frida-gadget.so", "linjector.so", nullptr
    };

    char srcpath[PATH_MAX];
    snprintf(srcpath, sizeof(srcpath), "%s/rd_src_probe.tmp", writable_dir);

    auto make_src = [&]() -> bool {
        int fd = (int)syscall(__NR_openat, AT_FDCWD, srcpath,
                              O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        (void)!write(fd, "x", 1);
        close(fd);
        return true;
    };

    // negative control: a benign name MUST create/rename/stat/open cleanly here
    {
        if (!make_src()) return hits;
        char ctl[PATH_MAX];
        snprintf(ctl, sizeof(ctl), "%s/rd_benign_probe.so", writable_dir);
        bool renamed = rename(srcpath, ctl) == 0;
        bool ctl_stat = renamed && file_exists_syscall(ctl);
        int cfd = ctl_stat ? (int)syscall(__NR_openat, AT_FDCWD, ctl, O_RDONLY | O_CLOEXEC, 0) : -1;
        bool ctl_open = cfd >= 0;
        if (cfd >= 0) close(cfd);
        unlink(ctl);
        unlink(srcpath);
        if (!ctl_stat || !ctl_open) return hits;  // odd environment -> avoid FP
    }

    for (int i = 0; kBaitNames[i]; i++) {
        if (!make_src()) continue;
        char bait[PATH_MAX];
        snprintf(bait, sizeof(bait), "%s/%s", writable_dir, kBaitNames[i]);
        if (rename(srcpath, bait) != 0) { unlink(srcpath); continue; }

        bool exists_stat = file_exists_syscall(bait);
        errno = 0;
        int bfd = (int)syscall(__NR_openat, AT_FDCWD, bait, O_RDONLY | O_CLOEXEC, 0);
        int oerr = errno;
        bool open_ok = bfd >= 0;
        if (bfd >= 0) close(bfd);
        errno = 0;
        long acc = syscall(__NR_faccessat, AT_FDCWD, bait, F_OK);
        int aerr = errno;
        unlink(bait);

        if (exists_stat && !open_ok && oerr == ENOENT) {
            char buf[256];
            snprintf(buf, sizeof(buf),
                     "openat hook: created '%s' stat=OK but open=ENOENT (kernel hides frida paths)",
                     kBaitNames[i]);
            hits.push_back(buf);
        } else if (exists_stat && acc != 0 && aerr == ENOENT) {
            char buf[256];
            snprintf(buf, sizeof(buf),
                     "faccessat hook: created '%s' stat=OK but access=ENOENT", kBaitNames[i]);
            hits.push_back(buf);
        }
    }
    return hits;
}

// PTRACE_TRACEME idempotency: clean kernels return EPERM on the 2nd call; tphide returns 0 twice.
static bool detect_ptrace_traceme_fake() {
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        long r1 = syscall(__NR_ptrace, PTRACE_TRACEME, 0, 0, 0);
        long r2 = syscall(__NR_ptrace, PTRACE_TRACEME, 0, 0, 0);
        _exit((r1 == 0 && r2 == 0) ? 42 : 0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 42;
}

// Self-trace consistency: attach a forked child; its TracerPid must be nonzero and stat state 't'.
static std::vector<std::string> detect_tracerpid_hiding() {
    std::vector<std::string> hits;
    pid_t child = fork();
    if (child < 0) return hits;
    if (child == 0) {
        for (volatile unsigned long i = 0; i < 300000000UL; i++) { }
        _exit(0);
    }
    long ar = syscall(__NR_ptrace, PTRACE_ATTACH, child, 0, 0);
    int status = 0;
    if (ar == 0) {
        waitpid(child, &status, 0);
        char p[64];
        snprintf(p, sizeof(p), "/proc/%d/status", child);
        std::string s = rd_read_text(p);
        long tracer = -1;
        size_t pos = s.find("TracerPid:");
        if (pos != std::string::npos) tracer = strtol(s.c_str() + pos + 10, nullptr, 10);

        char sp[64];
        snprintf(sp, sizeof(sp), "/proc/%d/stat", child);
        std::string stt = rd_read_text(sp);
        char state = '?';
        size_t rp = stt.rfind(") ");
        if (rp != std::string::npos && rp + 2 < stt.size()) state = stt[rp + 2];

        if (tracer == 0)
            hits.push_back("TracerPid hidden: PTRACE_ATTACH ok but /proc/<pid>/status TracerPid=0");
        if (state != 't' && state != 'T' && state != '?') {
            char b[112];
            snprintf(b, sizeof(b),
                     "trace-stop state hidden: /proc/<pid>/stat state='%c' (expected 't')", state);
            hits.push_back(b);
        }
        syscall(__NR_ptrace, PTRACE_DETACH, child, 0, 0);
    }
    kill(child, SIGKILL);
    waitpid(child, &status, 0);
    return hits;
}

// APatch sucompat su-path redirect: stat(/system/bin/kp)=OK (redirected to sh) but open=ENOENT.
static std::vector<std::string> detect_apatch_supath_divergence() {
    std::vector<std::string> hits;
    static const char* kSuPaths[] = { "/system/bin/kp", "/system/bin/su", nullptr };
    for (int i = 0; kSuPaths[i]; i++) {
        if (!file_exists_syscall(kSuPaths[i])) continue;  // stat/faccessat says it exists
        errno = 0;
        int fd = (int)syscall(__NR_openat, AT_FDCWD, kSuPaths[i], O_RDONLY | O_CLOEXEC, 0);
        int oerr = errno;
        bool open_ok = fd >= 0;
        if (fd >= 0) close(fd);
        if (!open_ok && oerr == ENOENT) {
            char buf[200];
            snprintf(buf, sizeof(buf),
                     "%s: stat/access=OK but open=ENOENT -> APatch sucompat su-path redirect",
                     kSuPaths[i]);
            hits.push_back(buf);
        }
    }
    return hits;
}

// Native-side signature pin — redundant with the Kotlin SelfIntegrityDetector. Reads the app's
// signing certificate (JNI -> PackageManager) and the pinned release signer set
// (RootDetector.expectedSignaturesSha256), compares in native code, and returns the actual signer
// SHA-256 (lowercase hex) when it matches NONE of the pinned signers — i.e. the APK was repackaged
// and re-signed. Returns "" when the check passes, no pin is configured, or anything is unreadable
// (never throws into the host app). Because the logic lives in the .so, defeating it requires
// patching native ARM code, not just editing one smali method in the Kotlin layer.
static std::string native_self_signature_mismatch(JNIEnv* env, jobject context) {
    auto clearEx = [&]() { if (env->ExceptionCheck()) env->ExceptionClear(); };
    if (!context) return "";

    jclass rdCls = env->FindClass("id/jayatech/rootdetector/RootDetector");
    if (!rdCls) { clearEx(); return ""; }
    jmethodID getExpected = env->GetStaticMethodID(rdCls, "getExpectedSignaturesSha256", "()Ljava/util/Set;");
    if (!getExpected) { clearEx(); return ""; }
    jobject expectedSet = env->CallStaticObjectMethod(rdCls, getExpected);
    if (env->ExceptionCheck() || !expectedSet) { clearEx(); return ""; }

    jclass setCls = env->FindClass("java/util/Set");
    jmethodID setIsEmpty = env->GetMethodID(setCls, "isEmpty", "()Z");
    if (!setIsEmpty || env->CallBooleanMethod(expectedSet, setIsEmpty)) { clearEx(); return ""; } // no pin

    std::vector<std::string> expected;
    {
        jmethodID setIter = env->GetMethodID(setCls, "iterator", "()Ljava/util/Iterator;");
        jobject it = setIter ? env->CallObjectMethod(expectedSet, setIter) : nullptr;
        if (!it) { clearEx(); return ""; }
        jclass itCls = env->GetObjectClass(it);
        jmethodID hasNext = env->GetMethodID(itCls, "hasNext", "()Z");
        jmethodID next = env->GetMethodID(itCls, "next", "()Ljava/lang/Object;");
        while (hasNext && next && env->CallBooleanMethod(it, hasNext)) {
            jstring s = (jstring)env->CallObjectMethod(it, next);
            if (!s) continue;
            const char* c = env->GetStringUTFChars(s, nullptr);
            if (c) {
                std::string v(c);
                for (auto& ch : v) ch = (char)tolower((unsigned char)ch);
                expected.push_back(v);
                env->ReleaseStringUTFChars(s, c);
            }
            env->DeleteLocalRef(s);
        }
        env->DeleteLocalRef(it);
    }
    if (expected.empty()) { clearEx(); return ""; }

    jint sdk = 0;
    {
        jclass verCls = env->FindClass("android/os/Build$VERSION");
        if (verCls) {
            jfieldID sdkFid = env->GetStaticFieldID(verCls, "SDK_INT", "I");
            if (sdkFid) sdk = env->GetStaticIntField(verCls, sdkFid);
        }
    }

    jclass ctxCls = env->GetObjectClass(context);
    jmethodID getPM = env->GetMethodID(ctxCls, "getPackageManager", "()Landroid/content/pm/PackageManager;");
    jmethodID getPkg = env->GetMethodID(ctxCls, "getPackageName", "()Ljava/lang/String;");
    if (!getPM || !getPkg) { clearEx(); return ""; }
    jobject pm = env->CallObjectMethod(context, getPM);
    jstring pkg = (jstring)env->CallObjectMethod(context, getPkg);
    if (env->ExceptionCheck() || !pm || !pkg) { clearEx(); return ""; }

    jclass pmCls = env->GetObjectClass(pm);
    jmethodID getPI = env->GetMethodID(pmCls, "getPackageInfo", "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;");
    if (!getPI) { clearEx(); return ""; }
    jint flags = (sdk >= 28) ? 0x08000000 /*GET_SIGNING_CERTIFICATES*/ : 0x40 /*GET_SIGNATURES*/;
    jobject pi = env->CallObjectMethod(pm, getPI, pkg, flags);
    if (env->ExceptionCheck() || !pi) { clearEx(); return ""; }

    jclass piCls = env->GetObjectClass(pi);
    jobjectArray sigs = nullptr;
    if (sdk >= 28) {
        jfieldID siFid = env->GetFieldID(piCls, "signingInfo", "Landroid/content/pm/SigningInfo;");
        jobject si = siFid ? env->GetObjectField(pi, siFid) : nullptr;
        if (si) {
            jclass siCls = env->GetObjectClass(si);
            jmethodID hasMulti = env->GetMethodID(siCls, "hasMultipleSigners", "()Z");
            jmethodID getApk = env->GetMethodID(siCls, "getApkContentsSigners", "()[Landroid/content/pm/Signature;");
            jmethodID getHist = env->GetMethodID(siCls, "getSigningCertificateHistory", "()[Landroid/content/pm/Signature;");
            jboolean multi = hasMulti ? env->CallBooleanMethod(si, hasMulti) : JNI_FALSE;
            jmethodID use = multi ? getApk : getHist;
            if (use) sigs = (jobjectArray)env->CallObjectMethod(si, use);
        }
    } else {
        jfieldID sigFid = env->GetFieldID(piCls, "signatures", "[Landroid/content/pm/Signature;");
        if (sigFid) sigs = (jobjectArray)env->GetObjectField(pi, sigFid);
    }
    if (env->ExceptionCheck() || !sigs) { clearEx(); return ""; }
    jsize n = env->GetArrayLength(sigs);
    if (n <= 0) { clearEx(); return ""; }

    jclass mdCls = env->FindClass("java/security/MessageDigest");
    jmethodID mdGet = mdCls ? env->GetStaticMethodID(mdCls, "getInstance",
        "(Ljava/lang/String;)Ljava/security/MessageDigest;") : nullptr;
    if (!mdGet) { clearEx(); return ""; }
    jstring algo = env->NewStringUTF("SHA-256");
    jobject md = env->CallStaticObjectMethod(mdCls, mdGet, algo);
    env->DeleteLocalRef(algo);
    if (env->ExceptionCheck() || !md) { clearEx(); return ""; }
    jmethodID mdDigest = env->GetMethodID(mdCls, "digest", "([B)[B");
    jclass sigCls = env->FindClass("android/content/pm/Signature");
    jmethodID toBytes = sigCls ? env->GetMethodID(sigCls, "toByteArray", "()[B") : nullptr;
    if (!mdDigest || !toBytes) { clearEx(); return ""; }

    static const char* HEX = "0123456789abcdef";
    std::string firstActual;
    for (jsize i = 0; i < n; i++) {
        jobject sg = env->GetObjectArrayElement(sigs, i);
        if (!sg) continue;
        jbyteArray certBytes = (jbyteArray)env->CallObjectMethod(sg, toBytes);
        if (certBytes) {
            jbyteArray dig = (jbyteArray)env->CallObjectMethod(md, mdDigest, certBytes);
            if (dig) {
                jsize dn = env->GetArrayLength(dig);
                std::vector<unsigned char> buf((size_t)dn);
                env->GetByteArrayRegion(dig, 0, dn, (jbyte*)buf.data());
                std::string hx; hx.reserve((size_t)dn * 2);
                for (jsize k = 0; k < dn; k++) {
                    hx.push_back(HEX[(buf[(size_t)k] >> 4) & 0xf]);
                    hx.push_back(HEX[buf[(size_t)k] & 0xf]);
                }
                if (firstActual.empty()) firstActual = hx;
                for (auto& e : expected) {
                    if (e == hx) {  // a pinned signer matched -> genuine build
                        env->DeleteLocalRef(dig); env->DeleteLocalRef(certBytes); env->DeleteLocalRef(sg);
                        clearEx(); return "";
                    }
                }
                env->DeleteLocalRef(dig);
            }
            env->DeleteLocalRef(certBytes);
        }
        env->DeleteLocalRef(sg);
    }
    clearEx();
    return firstActual;  // no pinned signer matched -> re-signed / repackaged
}

// =============================================================================
// JNI bridge — aggregate all results
// =============================================================================

extern "C" {

JNIEXPORT jobjectArray JNICALL
Java_id_jayatech_rootdetector_detector_NativeDetector_nativeScan(JNIEnv* env, jobject) {
    std::vector<std::string> results;

    // --- Emulator detection via direct syscalls (not bypassable by Frida Java hooks) ---
    for (auto& s : detect_emulator_native())
        results.push_back("EMU:" + s);

    // --- su binary via direct syscall — Java File.exists() can be blocked by SELinux on A16
    //     even without an audit log. __NR_newfstatat syscall uses a different code path.
    {
        static const char* kSuPaths[] = {
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/sbin/su", "/vendor/bin/su", "/product/bin/su",
            nullptr
        };
        std::vector<std::string> found_su;
        for (int i = 0; kSuPaths[i]; i++) {
            if (file_exists_syscall(kSuPaths[i]))
                found_su.push_back(kSuPaths[i]);
        }
        if (!found_su.empty()) {
            std::string detail = "su binary detected via direct SYS_newfstatat:";
            for (auto& p : found_su) detail += " " + p;
            results.push_back("SU_BIN:" + detail);
        }
    }

    // --- Maps: suspicious libs (filtered for system paths) ---
    for (auto& s : scan_maps_suspicious_libs())
        results.push_back("MAPS:" + s);

    // --- Frida gadget/agent library by exact name (incl. /data/app, where the general keyword
    //     scan is suppressed) — redundant with the thread-name and port signals ---
    {
        std::ifstream fmaps("/proc/self/maps");
        std::string fline; std::set<std::string> seen;
        while (std::getline(fmaps, fline)) {
            if (sig::is_injection_lib_line(fline)) {
                std::string p = sig::maps_path(fline);
                if (seen.insert(p).second) results.push_back("FRIDA_LIB:" + p);
            }
        }
    }

    // --- Anonymous RWX pages ---
    for (auto& s : find_anonymous_rwx_mappings())
        results.push_back("ANON_RWX:" + s);

    // --- Frida agent byte-signatures in anonymous/non-system exec memory ---
    for (auto& s : scan_exec_memory_for_frida())
        results.push_back("FRIDA_MEM:" + s);

    // --- Ghost libraries (mmap'd without dlopen) ---
    for (auto& s : find_ghost_libraries())
        results.push_back("GHOST_LIB:" + s);

    // --- KernelSU syscall probe ---
    if (probe_kernelsu_syscall_safe())
        results.push_back("KSU_SYSCALL:syscall 0xDEADBEEF responded — KernelSU kernel hook active");

    // --- APatch kernel device ---
    if (probe_apatch())
        results.push_back("APATCH_DEV:/dev/kp or /dev/apatch found");

    // --- Already-loaded root libs (dlopen RTLD_NOLOAD) ---
    for (auto& s : probe_loaded_libs())
        results.push_back("LOADED_LIB:" + s);

    // --- Symbol probe (injected frameworks export known symbols, incl. Frida gadget) ---
    for (auto& s : probe_root_symbols())
        results.push_back("ROOT_SYMBOL:" + s);

    // --- Frida port 27042 (catches renamed standalone frida-server) ---
    if (probe_frida_port())
        results.push_back("FRIDA_PORT:TCP port 27042 (0x69A2) is open — frida-server running (possibly renamed)");

    // --- /sbin path scan via direct syscall (bypasses Zygisk libc hooks) ---
    // Kitsune Mask DenyList may leave /sbin unmounted in app namespace unlike stock Magisk.
    for (auto& s : scan_sbin_paths())
        results.push_back("SBIN_PATH:" + s);

    // --- Process table scan — DenyList hides mounts, NOT processes ---
    // magiskd/ksud/apd remain visible in /proc regardless of DenyList or Shamiko.
    // Strings are pre-prefixed with ROOT_PROC: or XPOSED_PROC: by the scanner.
    for (auto& s : scan_proc_for_root_daemons())
        results.push_back(s);

    // --- Unknown UID=0 process scan (catches renamed/obfuscated root daemons) ---
    for (auto& s : find_unknown_root_processes())
        results.push_back("ROOT_UID0:" + s);

    // --- Magisk daemon abstract socket probe ---
    {
        auto sock_hit = probe_magisk_socket();
        if (!sock_hit.empty())
            results.push_back("MAGISK_SOCK:" + sock_hit);
    }

    // --- Environment variable scan ---
    for (auto& s : scan_environ_for_root())
        results.push_back("ROOT_ENV:" + s);

    // --- Kernel version strings — kernel-owned, zero userspace spoofability ---
    for (auto& s : check_kernel_version_strings())
        results.push_back("KERNEL_STR:" + s);

    // --- Capability elevation ---
    std::string cap_eff;
    if (has_elevated_capabilities(cap_eff))
        results.push_back("CAPABILITY:CapEff=" + cap_eff + " (non-zero — process has elevated Linux capabilities)");

    // --- UID = 0 via direct syscall ---
    if (is_root_uid())
        results.push_back("UID_ZERO:process is running as UID 0 (root) via kernel syscall");

    // --- getuid() consistency (libc vs syscall) ---
    long uid_sys; uid_t uid_lib;
    if (check_uid_consistency(uid_sys, uid_lib)) {
        char buf[128];
        snprintf(buf, sizeof(buf),
                 "UID_HOOK:getuid() libc=%u but SYS_getuid=%ld — libc is hooked", uid_lib, uid_sys);
        results.push_back(buf);
    }

    // --- File hiding detection ---
    for (auto& s : detect_file_hiding())
        results.push_back("FILE_HIDE:" + s);

    // --- Function interposition (LD_PRELOAD/RTLD_INTERPOSE) ---
    for (auto& s : check_function_interposition())
        results.push_back("FUNC_HOOK:" + s);

    // --- Inline hooks (patched libc prologues) ---
    for (auto& s : check_inline_hooks())
        results.push_back("INLINE_HOOK:" + s);

    // --- FD scan ---
    for (auto& s : scan_file_descriptors())
        results.push_back("FD:" + s);

    // --- Unix sockets ---
    for (auto& s : scan_unix_sockets())
        results.push_back("UNIX_SOCKET:" + s);

    jclass strCls = env->FindClass("java/lang/String");
    jobjectArray arr = env->NewObjectArray((jsize)results.size(), strCls, nullptr);
    if (!arr) return nullptr;
    for (int i = 0; i < (int)results.size(); i++) {
        // jni_safe: raw /proc data is not guaranteed Modified UTF-8 (CheckJNI would abort).
        jstring js = env->NewStringUTF(sig::jni_safe(results[i]).c_str());
        if (!js) continue;
        env->SetObjectArrayElement(arr, i, js);
        env->DeleteLocalRef(js);  // results can exceed the local reference table limit
    }
    return arr;
}

JNIEXPORT jboolean JNICALL
Java_id_jayatech_rootdetector_detector_NativeDetector_nativeProbeKernelSU(JNIEnv*, jobject) {
    return probe_kernelsu_syscall_safe() ? JNI_TRUE : JNI_FALSE;
}

// Native redundant signature pin. Returns the actual signer SHA-256 hex if the running app's
// signer matches none of the pinned release signers (re-signed / repackaged), else "".
JNIEXPORT jstring JNICALL
Java_id_jayatech_rootdetector_detector_NativeDetector_nativeVerifySignature(JNIEnv* env, jobject, jobject context) {
    std::string m = native_self_signature_mismatch(env, context);
    if (env->ExceptionCheck()) env->ExceptionClear();
    return env->NewStringUTF(m.c_str());
}

// APatch + KPM behavioral probes. Needs the app's writable dir for the openat honeypot.
JNIEXPORT jobjectArray JNICALL
Java_id_jayatech_rootdetector_detector_ApatchKpmDetector_nativeKpmProbe(JNIEnv* env, jobject, jstring jdir) {
    std::vector<std::string> results;

    const char* dir = jdir ? env->GetStringUTFChars(jdir, nullptr) : nullptr;
    for (auto& s : detect_openat_hiding_honeypot(dir))
        results.push_back("KPM_OPENAT_HIDE:" + s);
    if (dir) env->ReleaseStringUTFChars(jdir, dir);

    if (detect_ptrace_traceme_fake())
        results.push_back("KPM_PTRACE_FAKE:PTRACE_TRACEME returns 0 twice — ptrace syscall hooked");

    for (auto& s : detect_tracerpid_hiding())
        results.push_back("KPM_TRACERPID_HIDE:" + s);

    for (auto& s : detect_apatch_supath_divergence())
        results.push_back("APATCH_SUPATH:" + s);

    jclass strCls = env->FindClass("java/lang/String");
    jobjectArray arr = env->NewObjectArray((jsize)results.size(), strCls, env->NewStringUTF(""));
    for (int i = 0; i < (int)results.size(); i++)
        env->SetObjectArrayElement(arr, i, env->NewStringUTF(results[i].c_str()));
    return arr;
}

} // extern "C"
