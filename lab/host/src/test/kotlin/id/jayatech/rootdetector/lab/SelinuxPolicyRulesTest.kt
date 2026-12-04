package id.jayatech.rootdetector.lab

import id.jayatech.rootdetector.rules.Rules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-rule tests for the SELinux kernel-policy signals (SELinuxPolicyDetector).
 * These are the DenyList/Shamiko-proof checks that read the global kernel policy via selinuxfs.
 */
class SelinuxPolicyRulesTest {

    /** Build a 20-byte little-endian selinux status page. */
    private fun statusBytes(
        version: Int, sequence: Int, enforcing: Int, policyload: Int, denyUnknown: Int,
    ): ByteArray {
        val b = ByteArray(20)
        fun put(off: Int, v: Int) {
            b[off] = (v and 0xFF).toByte()
            b[off + 1] = ((v ushr 8) and 0xFF).toByte()
            b[off + 2] = ((v ushr 16) and 0xFF).toByte()
            b[off + 3] = ((v ushr 24) and 0xFF).toByte()
        }
        put(0, version); put(4, sequence); put(8, enforcing); put(12, policyload); put(16, denyUnknown)
        return b
    }

    @Test fun parsesStatusPage() {
        val s = Rules.parseSelinuxStatus(statusBytes(1, 4, 1, 1, 1))!!
        assertEquals(1, s.version)
        assertEquals(4, s.sequence)
        assertEquals(1, s.enforcing)
        assertEquals(1, s.policyload)
        assertEquals(1, s.denyUnknown)
    }

    @Test fun shortBufferIsNull() {
        assertNull(Rules.parseSelinuxStatus(ByteArray(10)))
    }

    @Test fun cleanBootBaselineIsClean() {
        // Clean baselines measured on AOSP/google_apis images: policyload 0 or a single boot load,
        // with sequence within one step of it.
        val a = Rules.parseSelinuxStatus(statusBytes(1, 0, 1, 0, 1))!!
        val b = Rules.parseSelinuxStatus(statusBytes(1, 1, 1, 1, 1))!!
        assertEquals(Rules.SelinuxPolicyVerdict.CLEAN, Rules.selinuxPolicyVerdict(a))
        assertEquals(Rules.SelinuxPolicyVerdict.CLEAN, Rules.selinuxPolicyVerdict(b))
        assertFalse(Rules.selinuxDenyUnknownAnomaly(a))
        assertFalse(Rules.selinuxDenyUnknownAnomaly(b))
    }

    @Test fun livePolicyReloadIsHighSignal() {
        // Magisk/KSU/APatch reload the policy → policyload climbs past the boot baseline.
        val rooted = Rules.parseSelinuxStatus(statusBytes(1, 9, 1, 2, 1))!!
        assertEquals(Rules.SelinuxPolicyVerdict.POLICY_RELOADED, Rules.selinuxPolicyVerdict(rooted))
    }

    @Test fun sequenceDriftIsSofterSignal() {
        val drift = Rules.parseSelinuxStatus(statusBytes(1, 7, 1, 1, 1))!!
        assertEquals(Rules.SelinuxPolicyVerdict.SEQUENCE_ANOMALY, Rules.selinuxPolicyVerdict(drift))
    }

    @Test fun denyUnknownAnomalyFlagsPatchedPolicy() {
        val patched = Rules.parseSelinuxStatus(statusBytes(1, 4, 1, 1, 0))!!
        assertTrue(Rules.selinuxDenyUnknownAnomaly(patched))
        // An unknown status version must never be treated as an anomaly.
        val unknownVersion = Rules.parseSelinuxStatus(statusBytes(2, 4, 1, 1, 0))!!
        assertFalse(Rules.selinuxDenyUnknownAnomaly(unknownVersion))
    }

    @Test fun policyBlobTypeScanIsTokenBounded() {
        assertTrue(Rules.policyBlobRootTypes("...u:object_r:magisk_file:s0...").contains("magisk"))
        assertTrue(Rules.policyBlobRootTypes("type ksu_file;").contains("ksu"))
        // "ro.boot.emmc_checksum" contains the substring "ksu" but not the token — no false positive.
        assertFalse(Rules.policyBlobRootTypes("ro.boot.emmc_checksum ext4 untrusted_app").isNotEmpty())
    }
}
