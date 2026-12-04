package id.jayatech.rootdetector.lab

import id.jayatech.rootdetector.rules.Rules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Tests for the instrumentation/debug-server port map used by the loopback connect-probe. */
class DebugServerRulesTest {

    @Test fun coversFridaIdaAndGdb() {
        assertEquals("Frida", Rules.DEBUG_SERVER_PORTS[27042])
        assertEquals("Frida", Rules.DEBUG_SERVER_PORTS[27043])
        assertTrue(Rules.DEBUG_SERVER_PORTS[23946]!!.contains("IDA"))
        assertTrue(Rules.DEBUG_SERVER_PORTS[23000]!!.contains("IDA"))
        assertEquals("gdbserver", Rules.DEBUG_SERVER_PORTS[5039])
    }

    @Test fun onlyToolExclusivePortsListed() {
        // No common app/service ports (80/443/8080/3000/5037-adb) should be in the map.
        for (p in listOf(80, 443, 8080, 3000, 5037, 8443)) {
            assertTrue("port $p must not be in the probe list", !Rules.DEBUG_SERVER_PORTS.containsKey(p))
        }
    }
}
