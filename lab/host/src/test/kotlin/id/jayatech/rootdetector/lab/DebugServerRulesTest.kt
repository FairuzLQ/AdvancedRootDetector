package id.jayatech.rootdetector.lab

import id.jayatech.rootdetector.rules.Rules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Tests for the instrumentation/debug-server port map and the D-Bus auth banner recognizer. */
class DebugServerRulesTest {

    @Test fun coversFridaAndIdaDefaults() {
        assertEquals("Frida", Rules.DEBUG_SERVER_PORTS[27042])
        assertEquals("Frida", Rules.DEBUG_SERVER_PORTS[27043])
        assertTrue(Rules.DEBUG_SERVER_PORTS[23946]!!.contains("IDA"))
    }

    @Test fun recognisesDbusAuthReplies() {
        assertTrue(Rules.looksLikeDbusAuth("REJECTED EXTERNAL\r\n"))
        assertTrue(Rules.looksLikeDbusAuth("OK 1234deadbeef\r\n"))
        assertTrue(Rules.looksLikeDbusAuth("AGREE_UNIX_FD"))
    }

    @Test fun ignoresNonDbusNoise() {
        assertFalse(Rules.looksLikeDbusAuth(""))
        assertFalse(Rules.looksLikeDbusAuth("HTTP/1.1 200"))
        assertFalse(Rules.looksLikeDbusAuth("random banner"))
    }
}
