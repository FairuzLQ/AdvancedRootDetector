package id.jayatech.rootdetector.detector

import android.content.Context
import id.jayatech.rootdetector.model.DetectorCategory
import id.jayatech.rootdetector.model.RiskLevel
import id.jayatech.rootdetector.model.RootIndicator

/**
 * JNI bridge to native C++ detection.
 *
 * Native layer bypasses Java-level hooks because:
 *  - Xposed/LSPosed can only hook Java methods and libc PLT/GOT entries
 *  - Direct Linux syscalls (SYS_openat, SYS_getuid, etc.) cannot be hooked in userspace
 *  - dl_iterate_phdr operates on the linker's internal state, not Java-visible state
 *
 * Each result is prefixed to indicate the detection type:
 *   MAPS:        — suspicious .so path in /proc/self/maps
 *   ANON_RWX:    — anonymous executable memory region (injected shellcode)
 *   GHOST_LIB:   — .so in maps but NOT registered with linker (manual mmap injection)
 *   KSU_SYSCALL: — KernelSU kernel hook responded to syscall 0xDEADBEEF
 *   APATCH_DEV:  — APatch /dev/kp or /dev/apatch device node present
 *   LOADED_LIB:  — root library already loaded (dlopen RTLD_NOLOAD hit)
 *   ROOT_SYMBOL: — known root framework symbol found via dlsym
 *   CAPABILITY:  — CapEff != 0 (process has elevated Linux capabilities)
 *   UID_ZERO:    — process runs as UID 0 (root) per kernel
 *   UID_HOOK:    — getuid() libc and SYS_getuid disagree (libc is hooked)
 *   FILE_HIDE:   — root path hidden by libc hook but visible via direct syscall
 *   FUNC_HOOK:   — libc function owned by non-system library (interposition)
 *   INLINE_HOOK: — libc function prologue in memory differs from libc.so on disk
 *   FD:          — open file descriptor pointing to root daemon
 *   UNIX_SOCKET: — root daemon socket in /proc/net/unix
 *   SBIN_PATH:   — /sbin root binary found via direct syscall (Kitsune/Magisk /sbin leak)
 *   KERNEL_STR:  — root-related string in /proc/version (kernel-level, unspoofable)
 *   ROOT_PROC:   — root daemon found in /proc process table (DenyList doesn't hide processes)
 *   XPOSED_PROC: — Xposed-layer daemon (lspd) found in /proc — LSPosed is active
 */
internal class NativeDetector(context: Context, props: PropSnapshot = PropSnapshot()) : BaseDetector(context, props) {

    companion object {
        private var nativeAvailable = false
        init {
            nativeAvailable = try {
                System.loadLibrary("rootdetector_native")
                true
            } catch (_: UnsatisfiedLinkError) { false }
        }
    }

    private external fun nativeScan(): Array<String>
    private external fun nativeProbeKernelSU(): Boolean
    private external fun nativeVerifySignature(context: Context): String

    override fun detect(): List<RootIndicator> {
        // A legitimate build always ships librootdetector_native.so for every Android ABI
        // (arm64/armeabi/x86/x86_64). If it failed to load, it was stripped or replaced to disable
        // the native checks — tampering. (An unsupported CPU ABI is the only benign cause.)
        if (!nativeAvailable) return listOf(RootIndicator(
            id = "native_component_missing",
            category = DetectorCategory.INTEGRITY,
            title = "Native Detection Component Removed",
            detail = "The bundled native library failed to load. On a supported device this means the " +
                "native detection component was stripped or replaced from the APK (tampering).",
            risk = RiskLevel.HIGH,
            evidence = listOf("System.loadLibrary(rootdetector_native) failed")
        ))
        val findings = mutableListOf<RootIndicator>()

        // Native redundant signature pin — runs the SelfIntegrityDetector check again, but in the
        // .so, and BEFORE the scan-results guard so it fires on an otherwise-clean device too. If an
        // attacker smali-patches SelfIntegrityDetector to go silent, this still fires: disabling it
        // means patching native ARM code (Ghidra/radare2), not one Kotlin method.
        val resignedSig = try { nativeVerifySignature(context) } catch (_: Throwable) { "" }
        if (resignedSig.isNotEmpty()) {
            findings += RootIndicator(
                id = "integrity_resigned_native",
                category = DetectorCategory.INTEGRITY,
                title = "App Re-signed (native check)",
                detail = "The native library independently verified the app's signing certificate against " +
                    "the pinned release signer(s) and found no match — the APK was repackaged and re-signed. " +
                    "This runs in native code, so patching the Kotlin layer does not disable it.",
                risk = RiskLevel.CRITICAL,
                evidence = listOf("native signer sha256=${resignedSig.take(32)}…")
            )
        }

        val rawResults = try { nativeScan() } catch (_: Exception) { emptyArray() }
        if (rawResults.isEmpty()) return findings

        val byPrefix = rawResults.groupBy { it.substringBefore(':') }
            .mapValues { (_, v) -> v.map { it.substringAfter(':') } }

        // Suspicious .so files in process maps (system paths already filtered in C++)
        byPrefix["MAPS"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_maps",
                category = DetectorCategory.NATIVE,
                title = "[Native] Root Libraries in Process Maps",
                detail = "Root/hook .so files found in /proc/self/maps — system paths pre-filtered",
                risk = RiskLevel.CRITICAL,
                evidence = it.take(6)
            )
        }

        // Frida gadget/agent library mapped (high-confidence name, caught even in the app's own
        // /data/app lib dir — e.g. a frida-gadget repackaged into the APK).
        byPrefix["FRIDA_LIB"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_frida_lib",
                category = DetectorCategory.DEBUG,
                title = "[Native] Frida Library Mapped",
                detail = "A Frida gadget/agent library (libgadget.so / libfrida / frida-agent) is mapped " +
                    "into the process — in-process dynamic instrumentation is active.",
                risk = RiskLevel.CRITICAL,
                evidence = it.take(6)
            )
        }

        // Anonymous RWX pages (injected shellcode)
        byPrefix["ANON_RWX"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_anon_rwx",
                category = DetectorCategory.NATIVE,
                title = "[Native] Anonymous Executable Memory",
                detail = "Large anonymous rwx mappings — likely injected code (not ART JIT)",
                risk = RiskLevel.HIGH,
                evidence = it
            )
        }

        // Frida agent byte-signature in anonymous/non-system executable memory — catches a
        // renamed or anonymously-mapped Frida 16 agent that the name-based maps scan misses.
        byPrefix["FRIDA_MEM"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_frida_mem",
                category = DetectorCategory.DEBUG,
                title = "[Native] Frida Signature in Memory",
                detail = "A Frida/Gum byte-signature is present in an injected executable memory region — " +
                    "proves Frida instrumentation regardless of the frida-server's name or TCP port.",
                risk = RiskLevel.CRITICAL,
                evidence = it.take(6)
            )
        }

        // Ghost libraries (manually mmap'd, bypass linker)
        byPrefix["GHOST_LIB"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_ghost",
                category = DetectorCategory.NATIVE,
                title = "[Native] Ghost Library (Linker Bypass)",
                detail = ".so in process maps but not registered with linker — manually injected",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // KernelSU syscall probe
        byPrefix["KSU_SYSCALL"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_ksu_syscall",
                category = DetectorCategory.NATIVE,
                title = "[Native] KernelSU Syscall Probe Positive",
                detail = "Syscall 0xDEADBEEF responded without SIGSYS — KernelSU kernel hook active",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // APatch device node
        byPrefix["APATCH_DEV"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_apatch",
                category = DetectorCategory.NATIVE,
                title = "[Native] APatch Kernel Device Found",
                detail = "/dev/kp or /dev/apatch present — APatch kernel patcher active",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // Root libs loaded in process
        byPrefix["LOADED_LIB"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_loaded_lib",
                category = DetectorCategory.NATIVE,
                title = "[Native] Root Library Loaded in Process",
                detail = "Known root/hook library is already in process memory (RTLD_NOLOAD hit)",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // Known root framework symbols
        byPrefix["ROOT_SYMBOL"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_symbols",
                category = DetectorCategory.NATIVE,
                title = "[Native] Root Framework Symbol Found",
                detail = "Xposed/Zygisk/Riru-specific exported symbol found via dlsym",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // Elevated Linux capabilities
        byPrefix["CAPABILITY"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_capability",
                category = DetectorCategory.NATIVE,
                title = "[Native] Elevated Linux Capabilities",
                detail = "CapEff is non-zero — process received root-level capabilities. No stock app has this.",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // Process running as UID 0
        byPrefix["UID_ZERO"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_uid_zero",
                category = DetectorCategory.NATIVE,
                title = "[Native] Process Runs as Root (UID=0)",
                detail = "Direct kernel syscall confirms process UID is 0",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // getuid() hook — libc lies about UID
        byPrefix["UID_HOOK"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_uid_hook",
                category = DetectorCategory.NATIVE,
                title = "[Native] getuid() Is Hooked",
                detail = "libc getuid() and SYS_getuid syscall return different UIDs — libc is patched",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // File hiding (libc hides paths that kernel can still see)
        byPrefix["FILE_HIDE"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_file_hide",
                category = DetectorCategory.NATIVE,
                title = "[Native] Root Paths Hidden by Libc Hook",
                detail = "open() via libc returns ENOENT but direct SYS_openat sees the file — active hiding",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // Function interposition (LD_PRELOAD / RTLD_INTERPOSE)
        byPrefix["FUNC_HOOK"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_func_hook",
                category = DetectorCategory.NATIVE,
                title = "[Native] Libc Function Interposed",
                detail = "Critical libc function is owned by a non-system library — LD_PRELOAD or RTLD_INTERPOSE",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // Inline hooks — libc function prologues differ from libc.so on disk
        byPrefix["INLINE_HOOK"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_inline_hook",
                category = DetectorCategory.NATIVE,
                title = "[Native] Inline Hook in libc",
                detail = "Critical libc function code in memory differs from libc.so on disk — " +
                         "patched by Frida Interceptor or another native hooking framework",
                risk = RiskLevel.CRITICAL,
                evidence = it.take(6)
            )
        }

        // Open FD pointing to root daemon
        byPrefix["FD"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_fd",
                category = DetectorCategory.NATIVE,
                title = "[Native] FD Connected to Root Daemon",
                detail = "Open file descriptor resolves to a root daemon path or device",
                risk = RiskLevel.CRITICAL,
                evidence = it.take(6)
            )
        }

        // Unix sockets
        byPrefix["UNIX_SOCKET"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_sockets",
                category = DetectorCategory.NATIVE,
                title = "[Native] Root Daemon Sockets",
                detail = "Root daemon UNIX sockets found in /proc/net/unix",
                risk = RiskLevel.HIGH,
                evidence = it.take(4)
            )
        }

        // Frida port 27042 — catches standalone frida-server even when binary is renamed
        byPrefix["FRIDA_PORT"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_frida_port",
                category = DetectorCategory.NATIVE,
                title = "[Native] Frida Server Port Open",
                detail = "TCP port 27042 is active — frida-server running (binary may be renamed to evade file-based detection)",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // /sbin root paths — direct syscall (bypasses Zygisk libc hooks on stat/fstatat).
        // Kitsune Mask DenyList leaves /sbin visible in app mount namespace.
        byPrefix["SBIN_PATH"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_sbin_paths",
                category = DetectorCategory.NATIVE,
                title = "[Native] /sbin Root Paths Found",
                detail = "Root binaries in /sbin detected via direct syscall — Kitsune/Magisk DenyList incomplete unmount",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // Kernel version strings — /proc/version is kernel-owned, cannot be spoofed.
        val kernelStrEvidence = byPrefix["KERNEL_STR"]?.filter { !it.startsWith("CUSTOM_KERNEL:") }
        kernelStrEvidence?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_kernel_str",
                category = DetectorCategory.NATIVE,
                title = "[Native] Root String in Kernel Version",
                detail = "Root-related keyword found in /proc/version — custom/modified kernel",
                risk = RiskLevel.HIGH,
                evidence = it
            )
        }

        // Known custom kernel builders — high correlation with root but not conclusive alone
        val customKernelEvidence = byPrefix["KERNEL_STR"]?.filter { it.startsWith("CUSTOM_KERNEL:") }
            ?.map { it.removePrefix("CUSTOM_KERNEL:") }
        customKernelEvidence?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_custom_kernel",
                category = DetectorCategory.PROPS,
                title = "Custom Kernel Detected",
                detail = "Known aftermarket kernel builder found in /proc/version — stock OEM kernels never have these strings",
                risk = RiskLevel.MEDIUM,
                evidence = it
            )
        }

        // Unknown UID=0 process — catches renamed magiskd even when comm is obfuscated.
        byPrefix["ROOT_UID0"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_uid0_proc",
                category = DetectorCategory.NATIVE,
                title = "[Native] Unknown Root Process Running",
                detail = "UID=0 process not in known system whitelist — likely renamed root daemon",
                risk = RiskLevel.CRITICAL,
                evidence = it.take(8)
            )
        }

        // Magisk daemon abstract socket probe
        byPrefix["MAGISK_SOCK"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_magisk_socket",
                category = DetectorCategory.NATIVE,
                title = "[Native] Magisk Daemon Socket Found",
                detail = "Magisk daemon abstract socket responded — daemon is running",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // Root daemon process in /proc — DenyList is mount namespace isolation only.
        // It cannot hide processes. magiskd/ksud/apd appear in /proc regardless.
        byPrefix["ROOT_PROC"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_root_proc",
                category = DetectorCategory.NATIVE,
                title = "[Native] Root Daemon Process Running",
                detail = "Root daemon found in /proc (comm/cmdline/exe) — DenyList cannot hide processes",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // Xposed-layer daemon in /proc — lspd is always running when LSPosed is active.
        // Not UID-0, but its presence definitively indicates LSPosed framework is loaded.
        byPrefix["XPOSED_PROC"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_xposed_proc",
                category = DetectorCategory.XPOSED,
                title = "[Native] LSPosed Daemon Process Running",
                detail = "lspd process found in /proc — LSPosed framework is active on this device",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // su binary via direct SYS_newfstatat — bypasses Java File.exists() SELinux quirks on A16+
        byPrefix["SU_BIN"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_su_bin",
                category = DetectorCategory.BINARY,
                title = "[Native] su Binary Detected via Syscall",
                detail = "su binary found using direct kernel syscall — bypasses SELinux audit suppression on Android 16+",
                risk = RiskLevel.CRITICAL,
                evidence = it
            )
        }

        // Emulator detection via direct syscalls — NOT interceptable by Frida Java hooks.
        // Build.HARDWARE and File.exists() are hookable; __system_property_get() and
        // direct SYS_newfstatat/SYS_openat syscalls are not.
        byPrefix["EMU"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_emulator",
                category = DetectorCategory.EMULATOR,
                title = "[Native] Emulator Confirmed via Syscall",
                detail = "Emulator artifacts verified through direct kernel syscalls — " +
                         "bypasses Frida Java hooks on Build.* and File.exists()",
                risk = RiskLevel.HIGH,
                evidence = it
            )
        }

        // Root-related env var left in our process by Zygisk/Magisk before DenyList cleanup
        byPrefix["ROOT_ENV"]?.takeIf { it.isNotEmpty() }?.let {
            findings += RootIndicator(
                id = "native_root_env",
                category = DetectorCategory.NATIVE,
                title = "[Native] Root Env Variable Found",
                detail = "Root-related environment variable in /proc/self/environ — set by Magisk/Zygisk at injection",
                risk = RiskLevel.HIGH,
                evidence = it
            )
        }

        return findings
    }
}
