package id.jayatech.rootdetector.detector

import android.content.Context
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import id.jayatech.rootdetector.model.DetectorCategory
import id.jayatech.rootdetector.model.RiskLevel
import id.jayatech.rootdetector.model.RootIndicator
import id.jayatech.rootdetector.rules.Rules

/**
 * SELinux **kernel-policy** detector — the DenyList/Shamiko-proof axis.
 *
 * Every modern root framework (Magisk `magiskpolicy --live`, KernelSU `ksud`, APatch `apd`) has
 * to patch the live SELinux policy so its daemon, its injected code and its su transitions are
 * allowed. That patch lives in the kernel's loaded policy, which is *global state* — a root-hider
 * can unmount `/sbin`, strip `/data/adb`, spoof props and hide its package from PackageManager,
 * but it cannot remove the SELinux types and rules it needed the kernel to accept. This detector
 * reads that state straight from selinuxfs, so it fires even when every file/mount/prop check is
 * defeated.
 *
 * The signals come from the public selinuxfs interfaces documented in the Linux kernel SELinux
 * ABI (`security/selinux/selinuxfs.c`) and Android's `libselinux`: the `status` page for policy
 * counters, `security_check_context` for context validation, and the exported policy image.
 * The counters are global kernel state (not per-process), so the host app observes the same
 * values a system service would. Everything is wrapped so an unreadable node (the common case
 * for a locked-down stock device) yields *no* finding rather than a false positive.
 */
internal class SELinuxPolicyDetector(context: Context, props: PropSnapshot = PropSnapshot()) :
    BaseDetector(context, props) {

    override fun detect(): List<RootIndicator> {
        val findings = mutableListOf<RootIndicator>()
        detectStatusAnomaly()?.let { findings += it }
        findings += detectRootContextsInPolicy()
        detectRootTypesInPolicyBlob()?.let { findings += it }
        return findings
    }

    /**
     * Read `/sys/fs/selinux/status` (a world-readable page every stock device exposes) and flag a
     * live policy reload or a non-stock deny_unknown flag.
     */
    private fun detectStatusAnomaly(): RootIndicator? {
        val raw = try {
            java.io.File("/sys/fs/selinux/status").readBytes()
        } catch (_: Throwable) {
            return null
        }
        val status = Rules.parseSelinuxStatus(raw) ?: return null
        // version != 1 means a status layout we do not understand — do not guess.
        if (status.version != 1) return null

        val evidence = mutableListOf(
            "version=${status.version}",
            "sequence=${status.sequence}",
            "policyload=${status.policyload}",
            "deny_unknown=${status.denyUnknown}",
            "enforcing=${status.enforcing}",
        )
        val verdict = Rules.selinuxPolicyVerdict(status)
        val denyUnknownAnomaly = Rules.selinuxDenyUnknownAnomaly(status)

        return when {
            verdict == Rules.SelinuxPolicyVerdict.POLICY_RELOADED -> RootIndicator(
                id = "selinux_policy_reloaded",
                category = DetectorCategory.SELINUX,
                title = "SELinux Policy Reloaded After Boot",
                detail = "The kernel SELinux policy was (re)loaded ${status.policyload} times — the " +
                    "signature of magiskpolicy/ksud/apd injecting allow rules at boot. This is global " +
                    "kernel state: it survives DenyList, Shamiko and mount-namespace hiding.",
                risk = RiskLevel.HIGH,
                evidence = evidence,
            )

            denyUnknownAnomaly -> RootIndicator(
                id = "selinux_deny_unknown",
                category = DetectorCategory.SELINUX,
                title = "Non-Stock SELinux Policy (deny_unknown)",
                detail = "SELinux deny_unknown=${status.denyUnknown}; stock Android compiles its policy " +
                    "with handle_unknown=deny (deny_unknown=1). A relaxed value is left behind by a " +
                    "recompiled/patched policy (magiskpolicy).",
                risk = RiskLevel.MEDIUM,
                evidence = evidence,
            )

            verdict == Rules.SelinuxPolicyVerdict.SEQUENCE_ANOMALY -> RootIndicator(
                id = "selinux_status_anomaly",
                category = DetectorCategory.SELINUX,
                title = "SELinux Status Counters Drifted",
                detail = "SELinux status counters differ from a clean AOSP boot baseline — a live " +
                    "policy edit or an enforcing toggle happened after boot.",
                risk = RiskLevel.LOW,
                evidence = evidence,
            )

            else -> null
        }
    }

    /**
     * Ask the kernel whether root-framework SELinux *contexts* exist in the loaded policy by writing
     * them to `/sys/fs/selinux/context` (the security_check_context interface). A context built on a
     * type that is not in the policy is rejected with EINVAL; one that exists is accepted. Clean
     * devices have no `magisk`/`ksu`/`xposed` types, so EINVAL is the normal (no-finding) result.
     * Uses `android.system.Os` (public API) so there is no hidden-API dependency; if the node is not
     * even writable by our domain we learn nothing and emit nothing.
     */
    private fun detectRootContextsInPolicy(): List<RootIndicator> {
        val found = mutableListOf<String>()
        var anyConclusive = false
        for (ctx in Rules.SELINUX_ROOT_CONTEXTS) {
            when (contextExists(ctx)) {
                CtxResult.EXISTS -> { anyConclusive = true; found += ctx }
                CtxResult.ABSENT -> anyConclusive = true
                CtxResult.UNKNOWN -> { /* node not usable by our domain; ignore */ }
            }
        }
        // If not a single probe was conclusive the interface is simply inaccessible — say nothing.
        if (!anyConclusive || found.isEmpty()) return emptyList()
        return listOf(
            RootIndicator(
                id = "selinux_root_context",
                category = DetectorCategory.SELINUX,
                title = "Root Framework Type in SELinux Policy",
                detail = "The loaded SELinux policy defines a type that only a root/hooking framework " +
                    "adds (${found.joinToString(", ")}). The kernel validated these contexts, so the " +
                    "framework's policy patch is present even if its files are hidden.",
                risk = RiskLevel.HIGH,
                evidence = found,
            )
        )
    }

    private enum class CtxResult { EXISTS, ABSENT, UNKNOWN }

    private fun contextExists(ctx: String): CtxResult {
        val bytes = ctx.toByteArray(Charsets.UTF_8)
        var fd: java.io.FileDescriptor? = null
        return try {
            fd = Os.open("/sys/fs/selinux/context", OsConstants.O_RDWR, 0)
            Os.write(fd, bytes, 0, bytes.size)
            CtxResult.EXISTS
        } catch (e: ErrnoException) {
            // EINVAL == security_check_context rejected it → the type is not in the policy.
            if (e.errno == OsConstants.EINVAL) CtxResult.ABSENT else CtxResult.UNKNOWN
        } catch (_: Throwable) {
            CtxResult.UNKNOWN
        } finally {
            if (fd != null) try { Os.close(fd) } catch (_: Throwable) {}
        }
    }

    /**
     * Last resort, usually only reachable on an already-permissive/rooted device: if the compiled
     * policy blob (`/sys/fs/selinux/policy`) is readable, scan it for root-framework type names.
     * Normal apps are denied read_policy, so an unreadable blob is the clean case (no finding).
     */
    private fun detectRootTypesInPolicyBlob(): RootIndicator? {
        val cap = 4 * 1024 * 1024
        val blob = try {
            val f = java.io.File("/sys/fs/selinux/policy")
            if (!f.canRead()) return null
            // Policy blobs are a few hundred KB; cap the read so a surprise never hurts the scan.
            f.inputStream().use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(65536)
                var total = 0
                while (total < cap) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    out.write(buf, 0, n)
                    total += n
                }
                out.toByteArray()
            }
        } catch (_: Throwable) {
            return null
        }
        val text = String(blob, Charsets.ISO_8859_1)
        val types = Rules.policyBlobRootTypes(text)
        return if (types.isNotEmpty()) RootIndicator(
            id = "selinux_policy_blob",
            category = DetectorCategory.SELINUX,
            title = "Root Framework Types in Compiled Policy",
            detail = "The readable SELinux policy blob contains type names that only a root/hooking " +
                "framework introduces (${types.joinToString(", ")}).",
            risk = RiskLevel.HIGH,
            evidence = types,
        ) else null
    }
}
