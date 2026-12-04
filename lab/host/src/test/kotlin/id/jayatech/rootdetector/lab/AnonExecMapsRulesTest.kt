package id.jayatech.rootdetector.lab

import id.jayatech.rootdetector.rules.Rules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests for anonymousExecWritableMaps — the W^X signal that catches an anonymously-mapped
 * Frida 16 agent (which the name-based fridaMapsLines misses). Lines are real /proc/self/maps
 * samples captured on an Android 11 emulator (clean vs Frida-injected).
 */
class AnonExecMapsRulesTest {

    // Clean Android 11 app: rwx exists only on file-backed relocation segments + labelled JIT.
    private val cleanMaps = listOf(
        "767cbf1000-767cbf3000 rwxp 00126000 fd:00 1633  /system/lib64/libandroid_runtime.so",
        "767cef0000-767cef2000 rwxp 0004a000 07:b8 17    /apex/com.android.runtime/lib64/bionic/libc.so",
        "7a00000000-7a00010000 rwxp 00000000 00:00 0      [anon:dalvik-jit-code-cache]",
        "12c00000-12d00000 rw-p 00000000 00:00 0          [anon:dalvik-main space]",
        "767d000000-767d001000 r-xp 00000000 00:00 0",   // anon exec but NOT writable -> not W^X
    )

    // Frida-injected app: one unnamed anonymous rwx region (captured live).
    private val fridaMaps = cleanMaps + "7679aaf000-7679ab6000 rwxp 00000000 00:00 0 "

    @Test fun cleanAppHasNoAnonymousWX() {
        assertEquals(emptyList<String>(), Rules.anonymousExecWritableMaps(cleanMaps))
    }

    @Test fun fridaAnonymousAgentIsFlagged() {
        val hits = Rules.anonymousExecWritableMaps(fridaMaps)
        assertEquals(1, hits.size)
        assertTrue(hits[0].contains("7679aaf000-7679ab6000"))
    }

    @Test fun fileBackedAndLabelledRegionsAreIgnored() {
        // Only the unnamed anon rwx counts; libc.so rwx and [anon:dalvik-jit] must be ignored.
        val hits = Rules.anonymousExecWritableMaps(fridaMaps)
        assertTrue(hits.none { it.contains(".so") || it.contains("[anon") })
    }
}
