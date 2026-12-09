package id.jayatech.rootdetector.rules

/**
 * Pure signature-matching rules shared by the detectors.
 *
 * Everything here is plain Kotlin with NO Android dependencies, so the exact same code is
 * compiled into the library and into the host-side lab (`lab/`), where it is exercised
 * against fixtures captured from clean and rooted devices. Detectors do the I/O
 * (read /proc, run getprop/ps/pm) and hand the raw text to these functions.
 *
 * FALSE POSITIVE rule of thumb: short keywords ("ksu", "apd") must be matched as whole
 * tokens, never as substrings — "ro.boot.emmc_checksum" contains "ksu".
 */
internal object Rules {

    // -------------------------------------------------------------------------
    // Token matching
    // -------------------------------------------------------------------------

    /** True if [token] occurs in [hay] bounded by non-alphanumeric chars (or string edges). */
    fun containsToken(hay: String, token: String, ignoreCase: Boolean = true): Boolean {
        if (token.isEmpty()) return false
        var from = 0
        while (true) {
            val idx = hay.indexOf(token, from, ignoreCase)
            if (idx < 0) return false
            val before = if (idx == 0) ' ' else hay[idx - 1]
            val afterIdx = idx + token.length
            val after = if (afterIdx >= hay.length) ' ' else hay[afterIdx]
            if (!before.isLetterOrDigit() && !after.isLetterOrDigit()) return true
            from = idx + 1
        }
    }

    // -------------------------------------------------------------------------
    // /proc/version
    // -------------------------------------------------------------------------

    fun kernelSuInVersion(version: String): Boolean =
        version.contains("kernelsu", ignoreCase = true) ||
        version.contains("ksunext", ignoreCase = true) ||
        containsToken(version, "ksu")

    fun apatchInVersion(version: String): Boolean =
        version.contains("apatch", ignoreCase = true)

    // -------------------------------------------------------------------------
    // /proc/net/unix
    // -------------------------------------------------------------------------

    fun magiskSocketLines(lines: List<String>): List<String> = lines.filter { line ->
        val lower = line.lowercase().trim()
        lower.contains("@magisk") || lower.contains("/.magisk") ||
            lower.endsWith("magisk") || lower.contains("/magisk.")
    }.map { it.trim() }

    fun apatchSocketLines(lines: List<String>): List<String> = lines.filter { line ->
        line.contains("apatch", ignoreCase = true) ||
            line.contains("kpatch", ignoreCase = true) ||
            containsToken(line, "apd")
    }.map { it.trim() }

    // -------------------------------------------------------------------------
    // System properties
    // -------------------------------------------------------------------------

    private val GETPROP_LINE = Regex("""^\[(.+?)]: \[(.*)]$""")

    /** Parses `getprop` dump output ("[key]: [value]" per line). */
    fun parseGetprop(dump: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (line in dump.lineSequence()) {
            val m = GETPROP_LINE.matchEntire(line.trim()) ?: continue
            out[m.groupValues[1]] = m.groupValues[2]
        }
        return out
    }

    private val ROOT_PROP_KEYWORDS = listOf("magisk", "zygisk", "kitsune", "apatch", "kernelsu", "supersu")

    /** Props whose key or value names a root tool. Mirrors `getprop | grep -iE ...`. */
    fun rootRuntimeProps(props: Map<String, String>): List<String> =
        props.filter { (k, v) ->
            ROOT_PROP_KEYWORDS.any { k.contains(it, ignoreCase = true) || v.contains(it, ignoreCase = true) }
        }.map { (k, v) -> "[$k]: [$v]" }

    enum class SelinuxVerdict { PERMISSIVE, BOOT_PARAM_ONLY, OK }

    /**
     * [enforce] = contents of /sys/fs/selinux/enforce ("" if unreadable), [bootProp] = ro.boot.selinux.
     * Only the kernel's live state proves permissive mode: stock Samsung user builds keep
     * enforcing with androidboot.selinux=permissive (SC-51C, Firebase Test Lab).
     */
    fun selinuxVerdict(enforce: String, bootProp: String): SelinuxVerdict = when {
        enforce.trim() == "0" -> SelinuxVerdict.PERMISSIVE
        bootProp.trim() == "permissive" -> SelinuxVerdict.BOOT_PARAM_ONLY
        else -> SelinuxVerdict.OK
    }

    // -------------------------------------------------------------------------
    // Mounts (/proc/self/mounts format: device mountpoint fstype options ...)
    // -------------------------------------------------------------------------

    data class MountEntry(val device: String, val mountPoint: String, val fsType: String, val options: String, val raw: String)

    fun parseMounts(lines: List<String>): List<MountEntry> = lines.mapNotNull { line ->
        val p = line.trim().split(" ")
        if (p.size < 4) null else MountEntry(p[0], p[1], p[2], p[3], line.trim())
    }

    private val SYSTEM_TARGETS = listOf("/system", "/vendor", "/product", "/odm")

    private fun underSystem(mp: String) = SYSTEM_TARGETS.any { mp == it || mp.startsWith("$it/") }

    /** Overlay on a system partition whose options reference root-tool storage. */
    fun rootOverlayOnSystem(mounts: List<MountEntry>): List<String> = mounts.filter { m ->
        (m.fsType == "overlay" || m.fsType == "overlayfs") &&
            !m.mountPoint.startsWith("/apex") &&
            underSystem(m.mountPoint) &&
            (m.options.contains("/data/adb") || m.options.contains("magisk", ignoreCase = true) ||
                containsToken(m.options, "ksu") || m.device.equals("KSU", ignoreCase = true) ||
                m.device.equals("APatch", ignoreCase = true))
    }.map { it.raw }

    /**
     * /system mounted rw. On system-as-root devices /system is the root "/" mount,
     * so a rw "/" backed by a real block filesystem counts as well (rootfs/tmpfs "/" do not).
     */
    fun rwSystem(mounts: List<MountEntry>): List<String> = mounts.filter { m ->
        val rw = m.options.split(",").contains("rw")
        rw && (m.mountPoint == "/system" ||
            (m.mountPoint == "/" && m.fsType in setOf("ext4", "erofs", "f2fs", "squashfs")))
    }.map { it.raw }

    fun dataAdbMounts(mounts: List<MountEntry>): List<String> =
        mounts.filter { it.raw.contains("/data/adb") }.map { it.raw }

    fun magiskTmpfs(mounts: List<MountEntry>): List<String> = mounts.filter { m ->
        val deviceIsMagisk = m.device.equals("magisk", ignoreCase = true)
        val pathIsMagisk = m.mountPoint.contains("magisk", ignoreCase = true) || m.mountPoint.contains(".core")
        m.fsType == "tmpfs" && (deviceIsMagisk || pathIsMagisk) && !m.mountPoint.contains("libzygisk")
    }.map { it.raw }

    fun zygiskLibMount(mounts: List<MountEntry>): List<String> = mounts.filter { m ->
        m.device.equals("magisk", ignoreCase = true) && m.mountPoint.contains("libzygisk", ignoreCase = true)
    }.map { it.raw }

    fun ksuApMounts(mounts: List<MountEntry>): List<String> = mounts.filter { m ->
        m.raw.contains("/data/adb/ksu") || m.raw.contains("/data/adb/ksunext") || m.raw.contains("/data/adb/ap/") ||
            m.device.equals("KSU", ignoreCase = true) || m.device.equals("APatch", ignoreCase = true)
    }.map { it.raw }

    /**
     * /proc/self/mountinfo bind mounts sourced from root-tool storage.
     *
     * Magic-mount (Magisk / KernelSU / APatch modules) bind-mounts single files from
     * /data/adb/modules onto /system. /proc/mounts only shows the backing block device
     * (looks like any /data mount), but mountinfo's 4th column ("root" inside that
     * filesystem) reveals "/adb/modules/<id>/system/...".
     * Format: id parent maj:min root mountpoint opts [optional...] - fstype source superopts
     */
    fun mountinfoRootBinds(lines: List<String>): List<String> = lines.filter { l ->
        val f = l.trim().split(" ")
        if (f.size < 5) return@filter false
        val root = f[3]
        val mountPoint = f[4]
        val dash = f.indexOf("-")
        val source = if (dash >= 0) f.getOrNull(dash + 2).orEmpty() else ""
        val fromRootStorage = root.startsWith("/adb/modules") || root.startsWith("/adb/magisk") ||
            root.startsWith("/adb/ksu") || root.startsWith("/adb/ap/") ||
            root.startsWith("/data/adb/") ||
            source.equals("magisk", true) || source.equals("KSU", true) || source.equals("APatch", true)
        fromRootStorage && !mountPoint.startsWith("/data")
    }.map { it.trim() }

    private val DENYLIST_MARKERS = listOf(
        "/data/adb/magisk", "/data/adb/ksu", "/data/adb/ksunext", "/data/adb/ap/",
        "/data/adb/modules", "/.magisk", "/sbin/.core", "/debug_ramdisk"
    )

    /** Root mount markers visible to init (PID 1) but hidden from our namespace. */
    fun denyListHidden(initMounts: String, selfMounts: String): List<String> =
        DENYLIST_MARKERS.filter { initMounts.contains(it) && !selfMounts.contains(it) }

    /**
     * DenyList / Shamiko "active hiding" signal, readable entirely from OUR OWN namespace (no
     * /proc/1, which untrusted_app is denied on Android 8+). Logic, validated on a real Magisk 28.1
     * + Zygisk DenyList + Shamiko device (Redmi 5, A8.1):
     *   - the Magisk daemon socket is still visible in /proc/net/unix (it is global; Shamiko hides
     *     mounts/files/su but not the daemon socket), AND
     *   - NO Magisk mount is visible in our own namespace (tmpfs overlay, libzygisk bind, module
     *     binds) — they were unmounted from our process by the DenyList isolation.
     * That combination = Magisk is running yet actively hiding its mounts from us.
     *
     * FALSE-POSITIVE safety:
     *   - gated on a REAL Magisk daemon socket, so a clean (non-rooted) device never triggers it;
     *   - only fires when the mounts are ABSENT — a normal (non-denylisted) rooted app still sees the
     *     mounts, which raise their own indicators, so this does not double-count there.
     * Returns the socket evidence lines when active hiding is detected, empty otherwise.
     * (On Android 11+ /proc/net/unix is itself unreadable by untrusted_app, so this yields nothing —
     * safe, just not available there; that case is covered by the IntegrityDetector / native layer.)
     */
    fun denyListActive(
        netUnixLines: List<String>,
        selfMountLines: List<String>,
        mountinfoLines: List<String>,
    ): List<String> {
        val sockets = magiskSocketLines(netUnixLines)
        if (sockets.isEmpty()) return emptyList()
        val mounts = parseMounts(selfMountLines)
        val magiskMountsVisible = magiskTmpfs(mounts).isNotEmpty() ||
            zygiskLibMount(mounts).isNotEmpty() ||
            mountinfoRootBinds(mountinfoLines).isNotEmpty()
        return if (magiskMountsVisible) emptyList() else sockets.take(2)
    }

    // -------------------------------------------------------------------------
    // /proc/self/maps
    // -------------------------------------------------------------------------

    private val ZYGISK_MAP_PATTERNS = listOf("zygisk", "shamiko", "rezygisk", "lspatch_loader", "zygisksu", "libzn_")
    private val XPOSED_MAP_PATTERNS = listOf("XposedBridge", "liblspd", "libedxp", "libriru", "lspatch_loader", "lspd.dex", "/lspd/")

    fun zygiskMapsLines(lines: List<String>): List<String> =
        lines.filter { l -> ZYGISK_MAP_PATTERNS.any { l.contains(it, ignoreCase = true) } }.map { it.trim() }

    fun xposedMapsLines(lines: List<String>): List<String> =
        lines.filter { l -> XPOSED_MAP_PATTERNS.any { l.contains(it) } }.map { it.trim() }

    // -------------------------------------------------------------------------
    // Process list (ps / comm / exe) — subprocess output
    // -------------------------------------------------------------------------

    private val ROOT_DAEMONS = listOf("magiskd", "magisk64", "magisk32", "ksud", "apd", "kpatch")

    /**
     * `ps -A` lines whose NAME column (last field, basename) IS a root daemon.
     * Matching tokens anywhere in the line is not enough: vendor services such as
     * "vendor.x.hardware.snap_apd@1.0-service" contain "apd" as a token.
     */
    fun rootDaemonPsLines(psOutput: String): List<String> = psOutput.lines().filter { l ->
        val name = l.trim().split(Regex("\\s+")).lastOrNull()?.substringAfterLast('/') ?: return@filter false
        ROOT_DAEMONS.any { name.equals(it, ignoreCase = true) }
    }

    /** Exact matches among /proc/<pid>/comm values. */
    fun rootDaemonComms(commOutput: String): List<String> =
        commOutput.lines().map { it.trim() }.filter { c -> ROOT_DAEMONS.any { c.equals(it, ignoreCase = true) } }.distinct()

    /** `ls -la /proc/<pid>/exe` lines whose link target is a root binary. */
    fun rootExeLines(lsOutput: String): List<String> = lsOutput.lines().filter { l ->
        if (l.isBlank()) return@filter false
        val target = l.substringAfter("->", "").trim()
        if (target.isEmpty()) return@filter false
        val base = target.substringAfterLast('/')
        target.contains("magisk", ignoreCase = true) || target.contains("kitsune", ignoreCase = true) ||
            base == "ksud" || base == "apd"
    }

    // -------------------------------------------------------------------------
    // Packages
    // -------------------------------------------------------------------------

    /** Root managers looked up in `pm list packages` subprocess output. */
    val ROOT_MANAGER_PACKAGES = listOf(
        "com.topjohnwu.magisk",
        "io.github.huskydg.magisk",
        "io.github.vvb2060.magisk",
        "io.github.huskydg.magisk.stub",
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "com.sukisu.ultra",
        "me.bmax.apatch",
        "io.github.huskydg.shamiko",
        "io.github.rezygisk",
        "org.lsposed.manager",
    )

    fun rootPackagesInPmList(output: String): List<String> {
        val installed = packagesFromPmList(output)
        return ROOT_MANAGER_PACKAGES.filter { it in installed }
    }

    /** Privileged / tampering tools that do NOT prove root (reported as INFO). */
    val TOOLING_PACKAGES = linkedMapOf(
        "com.aistra.hail" to "Hail (app freezer — root/Shizuku/Dhizuku/Owner)",
        "com.catchingnow.icebox" to "Ice Box (app freezer)",
        "moe.shizuku.privileged.api" to "Shizuku (adb-level privileged API)",
        "com.rosan.dhizuku" to "Dhizuku (shared Device Owner)",
        "com.tsng.hidemyapplist" to "Hide My Applist (hides apps from other apps — needs LSPosed)",
        "org.frknkrc44.hma_oss" to "Hide My Applist OSS",
        "com.chelpus.lackypatch" to "Lucky Patcher (APK/licence tampering)",
        "bin.mt.plus" to "MT Manager (APK modding)",
        "com.gmail.heagoo.apkeditor.pro" to "APK Editor Pro",
    )

    /** Package names from `pm list packages` output. */
    fun packagesFromPmList(output: String): Set<String> =
        output.lines().map { it.trim() }.filter { it.startsWith("package:") }
            .map { it.removePrefix("package:").substringAfterLast('=') }.toSet()

    // -------------------------------------------------------------------------
    // Files in /data/local/tmp
    // -------------------------------------------------------------------------

    private val TMP_TOOL_NAMES = listOf("frida", "magisk", "ksud", "ksu", "apd", "su", "daemonsu", "objection")

    /** Name equals a tool name, or starts with it followed by a separator ("frida-server-16.5"). */
    fun isRootToolFileName(name: String): Boolean {
        val n = name.lowercase()
        return TMP_TOOL_NAMES.any { t ->
            n == t || (n.startsWith(t) && n.length > t.length && n[t.length] in "-_.") ||
                (t == "frida" && n.startsWith("frida"))
        }
    }

    // -------------------------------------------------------------------------
    // Debugging / instrumentation
    // -------------------------------------------------------------------------

    /** TracerPid from /proc/self/status (0 = not traced). */
    fun tracerPid(status: String): Int =
        status.lineSequence().firstOrNull { it.startsWith("TracerPid:") }
            ?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0

    // Only Frida creates these thread names.
    private val FRIDA_THREADS = listOf("gum-js-loop", "pool-frida", "linjector", "pool-spawner")
    // GLib threads — Frida always has them, but so can any app bundling GLib/GStreamer,
    // so they are reported only alongside a Frida-specific thread.
    private val GLIB_THREADS = listOf("gmain", "gdbus")

    /** Thread names (from /proc/self/task/<tid>/comm) that belong to a Frida agent. */
    fun fridaThreadNames(names: List<String>): List<String> {
        val trimmed = names.map { it.trim() }
        val specific = trimmed.filter { n -> FRIDA_THREADS.any { n.equals(it, true) } || n.startsWith("frida", true) }
        if (specific.isEmpty()) return emptyList()
        return (specific + trimmed.filter { n -> GLIB_THREADS.any { n.equals(it, true) } }).distinct()
    }

    /** /proc/self/maps lines revealing a Frida agent/gadget, wherever it was loaded from. */
    fun fridaMapsLines(lines: List<String>): List<String> = lines.filter { l ->
        l.contains("frida-agent", true) || l.contains("frida-gadget", true) ||
            l.contains("libfrida", true) || l.contains("memfd:frida", true) || l.contains("gum-js", true)
    }.map { it.trim() }

    /**
     * Well-known TCP ports of on-device instrumentation / debug servers, probed on 127.0.0.1.
     * An app can *connect* to loopback even on Android 10+ where it may not *read* /proc/net/tcp,
     * so a successful connect catches a server the port-table scan cannot, and it works even when
     * the server binary was renamed (the port is what the tool defaults to, not the file name).
     * All of these ports are tool-exclusive, so a successful connect is a low-false-positive signal.
     */
    val DEBUG_SERVER_PORTS: Map<Int, String> = linkedMapOf(
        27042 to "Frida",                  // frida-server D-Bus (default)
        27043 to "Frida",                  // frida alternate
        23946 to "IDA Pro android_server", // IDA remote debugger stub (default)
        23000 to "IDA Pro android_server", // IDA alternate
        5039 to "gdbserver",               // gdbserver / gdb remote stub (default)
    )

    // -------------------------------------------------------------------------
    // Device-safety axis: accessibility abuse, remote access / screen share, MITM.
    // These describe a user in danger (scam / fraud), not a rooted OS, so they are scored
    // on a separate axis and never flip isRooted.
    // -------------------------------------------------------------------------

    /**
     * Remote-control apps. Legitimate for IT support, but the #1 vector for "refund"/bank
     * scams: the victim is talked into installing one so the scammer drives the phone.
     */
    val REMOTE_CONTROL_PACKAGES = linkedMapOf(
        "com.teamviewer.quicksupport.market" to "TeamViewer QuickSupport",
        "com.teamviewer.teamviewer.market.mobile" to "TeamViewer",
        "com.anydesk.anydeskandroid" to "AnyDesk",
        "com.sand.airdroid" to "AirDroid",
        "com.sand.airmirror" to "AirMirror",
        "com.rustdesk.rustdesk" to "RustDesk",
        "com.microsoft.rdc.androidx" to "Microsoft Remote Desktop",
        "com.google.chromeremotedesktop" to "Chrome Remote Desktop",
        "com.splashtop.remote.pad.v2hd" to "Splashtop",
        "com.qihoo.antivirus" to "360 Remote (support)",
        "com.aircast.control" to "AirControl",
        "com.monect.core" to "Monect Remote",
        "org.libvncserver" to "VNC server",
        "com.realvnc.viewer.android" to "RealVNC Viewer",
        "com.iiordanov.freebVNC" to "bVNC",
        "com.zoho.assist.agent" to "Zoho Assist",
    )

    /** Screen-mirroring / casting apps — used for "share your screen with support" scams. */
    val SCREEN_SHARE_PACKAGES = linkedMapOf(
        "com.apowersoft.mirror" to "ApowerMirror",
        "com.apowersoft.mirrorcast" to "ApowerMirror Cast",
        "com.letv.leui.screenshare" to "Screen Share",
        "com.miui.miscreenrecorder" to "MIUI Screen Recorder",
        "com.instantbits.cast.webvideo" to "Web Video Cast",
        "de.tutao.screencast" to "Screen Cast",
        "com.connectsdk.screenmirror" to "Screen Mirror",
    )

    /**
     * Accessibility service components that ship on stock/system software (screen readers,
     * password managers, launchers). Enabling these is normal, so they must NOT be flagged.
     * Matched by package prefix against the component's package.
     */
    private val SYSTEM_A11Y_PACKAGE_PREFIXES = listOf(
        "com.google.android.marvin.talkback",   // TalkBack
        "com.android.talkback",
        "com.samsung.android.accessibility",
        "com.samsung.accessibility",
        "com.google.android.accessibility",      // Select to Speak, Switch Access, Live Transcribe
        "com.google.android.apps.accessibility",
        "com.android.switchaccess",
        "com.android.settings",                  // built-in accessibility shortcuts
    )

    /** Well-known password managers that legitimately use an accessibility service to autofill. */
    private val PASSWORD_MANAGER_PREFIXES = listOf(
        "com.lastpass.lpandroid", "com.agilebits.onepassword", "com.dashlane",
        "com.keepersecurity.android", "com.bitwarden", "com.x8bit.bitwarden",
        "com.microsoft.authenticator", "com.google.android.apps.authenticator2",
    )

    /**
     * Parse a colon-separated list of flattened components ("pkg1/svc1:pkg2/svc2") as used by
     * several Settings.Secure keys (enabled accessibility services, enabled notification
     * listeners…). Handles blanks, trailing separators and stray spaces.
     */
    fun parseFlattenedComponents(setting: String?): List<String> =
        setting.orEmpty().split(':').map { it.trim() }.filter { it.contains('/') }

    /** Package name from a flattened component string "pkg/.ServiceClass". */
    fun flattenedComponentPackage(component: String): String =
        component.substringBefore('/').trim()

    /** Parse Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES into component strings. */
    fun parseEnabledAccessibilityServices(setting: String?): List<String> =
        parseFlattenedComponents(setting)

    /** Package name from an accessibility component string "pkg/.ServiceClass". */
    fun accessibilityComponentPackage(component: String): String =
        flattenedComponentPackage(component)

    /** True if this accessibility component belongs to stock/system software (not a threat). */
    fun isSystemAccessibilityComponent(component: String): Boolean {
        val pkg = accessibilityComponentPackage(component)
        return SYSTEM_A11Y_PACKAGE_PREFIXES.any { pkg == it || pkg.startsWith("$it.") } ||
            PASSWORD_MANAGER_PREFIXES.any { pkg == it || pkg.startsWith("$it.") }
    }

    /**
     * Third-party accessibility component packages worth reporting: everything enabled that is
     * not stock/system. Returns the distinct package names.
     */
    fun thirdPartyAccessibilityPackages(setting: String?): List<String> =
        parseEnabledAccessibilityServices(setting)
            .filterNot { isSystemAccessibilityComponent(it) }
            .map { accessibilityComponentPackage(it) }
            .filter { it.isNotEmpty() }
            .distinct()

    /** A system HTTP proxy is "set" if the host is non-empty and the port is a real port. */
    fun proxyIsSet(host: String?, port: String?): Boolean {
        val h = host?.trim().orEmpty()
        if (h.isEmpty() || h.equals("null", true)) return false
        val p = port?.trim()?.toIntOrNull() ?: return false
        return p in 1..65535
    }

    /** Parse the single-string Settings.Global.HTTP_PROXY ("host:port") into (host, port). */
    fun parseHttpProxySetting(value: String?): Pair<String, String>? {
        val v = value?.trim().orEmpty()
        if (v.isEmpty() || v == ":0" || v.equals("null", true)) return null
        val host = v.substringBeforeLast(':', v)
        val port = v.substringAfterLast(':', "")
        return if (host.isNotEmpty()) host to port else null
    }

    /** Network interface names that indicate a VPN/tunnel is up (tun0, ppp0, tap0, ipsec0). */
    fun isVpnInterfaceName(name: String): Boolean {
        val n = name.trim().lowercase()
        return listOf("tun", "tap", "ppp", "ipsec", "wireguard", "wg").any { p ->
            n == p || (n.startsWith(p) && n.length > p.length && (n[p.length].isDigit() || n[p.length] == '-'))
        }
    }

    /**
     * A user-added CA in the AndroidCAStore is aliased "user:<n>"; a system CA is "system:<n>".
     * A user CA is the classic enabler of TLS interception (a proxy's root cert installed).
     */
    fun isUserCaAlias(alias: String): Boolean = alias.trim().startsWith("user:", ignoreCase = true)

    /**
     * Instrumentation / test-harness packages installed only while an automated test runs
     * (Firebase Test Lab, Espresso, the AndroidX test orchestrator). They are never present on
     * a real user's device, so the package scans skip them — otherwise the lab flags its own
     * harness (the test-services APK holds SYSTEM_ALERT_WINDOW and is not a system app).
     */
    val TEST_INFRASTRUCTURE_PACKAGES = setOf(
        "androidx.test.services",
        "androidx.test.orchestrator",
        "com.google.android.apps.common.testing.services",
        "com.google.android.apps.common.testing.services.test",
    )

    fun isTestInfrastructurePackage(pkg: String): Boolean = pkg in TEST_INFRASTRUCTURE_PACKAGES

    // -------------------------------------------------------------------------
    // Runtime device-safety (DeviceSafetyGuard): tapjacking and screen mirroring.
    // Constants mirror the Android framework values so this stays Android-free.
    // -------------------------------------------------------------------------

    /** MotionEvent.FLAG_WINDOW_IS_OBSCURED — another visible window covers the touched window. */
    const val MOTION_FLAG_WINDOW_IS_OBSCURED = 0x1

    /** MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED (API 29) — an overlay covers part of it. */
    const val MOTION_FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x2

    enum class ObscuredTouch { NONE, PARTIAL, FULL }

    /**
     * Classify a touch by its MotionEvent flags. FULL/PARTIAL mean another app's window was on
     * top when the user touched — the signature of tapjacking or a fake overlay over a
     * sensitive screen (PIN, transfer confirmation).
     */
    fun classifyTouchFlags(flags: Int): ObscuredTouch = when {
        flags and MOTION_FLAG_WINDOW_IS_OBSCURED != 0 -> ObscuredTouch.FULL
        flags and MOTION_FLAG_WINDOW_IS_PARTIALLY_OBSCURED != 0 -> ObscuredTouch.PARTIAL
        else -> ObscuredTouch.NONE
    }

    /** Display.DEFAULT_DISPLAY, Display.FLAG_PRIVATE and Display.FLAG_PRESENTATION. */
    const val DEFAULT_DISPLAY_ID = 0
    const val DISPLAY_FLAG_PRIVATE = 4
    const val DISPLAY_FLAG_PRESENTATION = 8

    /**
     * True if a display looks like the screen is being mirrored/cast elsewhere: any non-default
     * display that is a public presentation display (Cast, Miracast, HDMI/USB-C mirroring).
     * Private virtual displays (an app's own offscreen surfaces) are ignored.
     */
    fun isMirroringDisplay(displayId: Int, flags: Int): Boolean =
        displayId != DEFAULT_DISPLAY_ID &&
            flags and DISPLAY_FLAG_PRIVATE == 0 &&
            flags and DISPLAY_FLAG_PRESENTATION != 0

    // -------------------------------------------------------------------------
    // SELinux kernel policy (selinuxfs) — DenyList/Shamiko-proof signals.
    //
    // Magisk/KernelSU/APatch all have to PATCH the live SELinux policy (magiskpolicy
    // --live, ksud sepolicy, apd) so their daemons and injected code can run. That patch
    // is visible in the kernel's loaded policy regardless of how well files, mounts and
    // props are hidden from our mount namespace — the policy is global kernel state, not a
    // file a root-hider can unmount. These rules operate on the raw selinuxfs bytes handed
    // over by SELinuxPolicyDetector, so they stay Android-free and testable in the lab.
    // -------------------------------------------------------------------------

    /**
     * Parsed `/sys/fs/selinux/status` page (kernel `struct selinux_status_t`, 20 bytes,
     * native byte order): version, sequence, enforcing, policyload, deny_unknown.
     */
    data class SelinuxStatus(
        val version: Int,
        val sequence: Int,
        val enforcing: Int,
        val policyload: Int,
        val denyUnknown: Int,
    )

    /** Parse the first 20 bytes of the selinux status page (little-endian; Android is LE). */
    fun parseSelinuxStatus(bytes: ByteArray): SelinuxStatus? {
        if (bytes.size < 20) return null
        fun le(off: Int): Int =
            (bytes[off].toInt() and 0xFF) or
                ((bytes[off + 1].toInt() and 0xFF) shl 8) or
                ((bytes[off + 2].toInt() and 0xFF) shl 16) or
                ((bytes[off + 3].toInt() and 0xFF) shl 24)
        return SelinuxStatus(le(0), le(4), le(8), le(12), le(16))
    }

    enum class SelinuxPolicyVerdict {
        /** policyload/sequence match a clean AOSP boot — nothing patched the policy. */
        CLEAN,
        /** Softer anomaly: counters drifted from the clean baseline (possible live edit). */
        SEQUENCE_ANOMALY,
        /** The policy was (re)loaded after boot — the fingerprint of magiskpolicy/ksud/apd. */
        POLICY_RELOADED,
    }

    /**
     * Classify the status-page counters. `policyload` counts how many times a full policy image
     * has been loaded into the kernel; `sequence` bumps on every such load *and* on every
     * enforcing toggle (see the kernel's `selinux_notify_policy_change`). On a clean device init
     * loads the policy once during early boot and then leaves it alone, so by the time an app
     * runs `policyload` is 0 or 1 and `sequence` is within one step of it.
     *
     * Derived thresholds (measured on clean google_apis/AOSP images: policyload=0, sequence=0):
     *  - `policyload > 1` → a policy image was loaded again after init's initial load, i.e. the
     *    policy was live-patched. This is the high-confidence signal (HIGH).
     *  - `sequence` running well ahead of `policyload` → setenforce was flipped after boot
     *    (manual permissive/enforcing switch). Softer signal, kept conservative to avoid the
     *    one legitimate enforcing transition some OEM ROMs perform at boot.
     */
    fun selinuxPolicyVerdict(s: SelinuxStatus): SelinuxPolicyVerdict = when {
        s.policyload > 1 -> SelinuxPolicyVerdict.POLICY_RELOADED
        s.sequence - s.policyload >= 2 -> SelinuxPolicyVerdict.SEQUENCE_ANOMALY
        else -> SelinuxPolicyVerdict.CLEAN
    }

    /**
     * Stock Android policy is compiled with `--handle-unknown deny` (deny_unknown=1). Magisk's
     * magiskpolicy historically recompiles with handle_unknown=allow (deny_unknown=0) so its
     * injected rules over unknown classes do not get denied. deny_unknown != 1 is therefore a
     * custom-policy signal. version!=1 means we do not understand the page — treat as unknown.
     */
    fun selinuxDenyUnknownAnomaly(s: SelinuxStatus): Boolean = s.version == 1 && s.denyUnknown != 1

    /** SELinux type/context tokens that only a root/hooking framework adds to the policy. */
    private val SELINUX_ROOT_TYPES = listOf(
        "magisk", "ksu", "apatch", "kpatch", "zygisk", "zygiskd", "lsposed", "xposed",
    )

    /**
     * Scan a readable SELinux policy blob (or an `seinfo`/context dump) for type names that only
     * exist when a root framework patched the policy. Matched as whole tokens so "ksu" does not
     * hit unrelated bytes. Clean policies contain none of these.
     */
    fun policyBlobRootTypes(blob: String): List<String> =
        SELINUX_ROOT_TYPES.filter { containsToken(blob, it) }.distinct()

    /** SELinux contexts to probe for existence against the loaded policy (security_check_context). */
    val SELINUX_ROOT_CONTEXTS: List<String> = listOf(
        "u:r:magisk:s0",
        "u:object_r:magisk_file:s0",
        "u:r:ksu:s0",
        "u:object_r:ksu_file:s0",
        "u:r:apatch:s0",
        "u:object_r:apatch_file:s0",
        "u:object_r:lsposed_file:s0",
        "u:object_r:xposed_file:s0",
        "u:object_r:xposed_data:s0",
    )
}
