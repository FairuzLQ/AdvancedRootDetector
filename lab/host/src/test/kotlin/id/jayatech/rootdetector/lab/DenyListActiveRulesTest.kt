package id.jayatech.rootdetector.lab

import id.jayatech.rootdetector.rules.Rules
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests for denyListActive — the "Magisk daemon running but all its mounts hidden from our
 * namespace" signal. Lines modelled on real Redmi 5 (Magisk 28.1 + Zygisk DenyList + Shamiko) data.
 */
class DenyListActiveRulesTest {

    // Magisk daemon control socket, visible to an app in /proc/net/unix on Android <= 10.
    private val magiskSocket = listOf(
        "0000000000000000: 00000002 00000000 00010000 0001 01 14014 /sbin/.magisk/device/socket",
    )
    private val cleanSockets = listOf(
        "0000000000000000: 00000003 00000000 00000000 0001 03 20016 @android:init",
        "0000000000000000: 00000002 00000000 00010000 0001 01 20110 /dev/socket/logd",
    )
    // Magisk tmpfs overlay mounts a non-denylisted rooted app would see.
    private val magiskMounts = listOf(
        "magisk /system/lib tmpfs ro,seclabel,relatime,size=1438336k,nr_inodes=359584,mode=755 0 0",
        "magisk /system/lib/libzygisk.so tmpfs ro,seclabel,relatime,size=1438336k,mode=755 0 0",
    )
    // A denylisted app's own mounts: ordinary, no magisk entries.
    private val hiddenMounts = listOf(
        "/dev/block/dm-0 / ext4 ro,seclabel,relatime 0 0",
        "tmpfs /dev tmpfs rw,seclabel,nosuid,relatime,size=1438336k,mode=755 0 0",
    )

    @Test fun cleanDeviceNeverFires() {
        // No magisk daemon socket at all -> cannot conclude hiding (no false positive).
        assertTrue(Rules.denyListActive(cleanSockets, hiddenMounts, emptyList()).isEmpty())
    }

    @Test fun nonDenylistedRootedDoesNotDoubleCount() {
        // Socket present AND magisk mounts visible -> not "hidden"; the mount indicators fire instead.
        assertTrue(Rules.denyListActive(magiskSocket, magiskMounts, emptyList()).isEmpty())
    }

    @Test fun denylistedShamikoFires() {
        // Socket present but all magisk mounts gone from our namespace -> active hiding.
        val hits = Rules.denyListActive(magiskSocket, hiddenMounts, emptyList())
        assertTrue(hits.isNotEmpty())
        assertTrue(hits[0].contains(".magisk"))
    }

    @Test fun moduleBindInMountinfoStillCountsAsVisible() {
        // If module bind-mounts are still visible in mountinfo, mounts are NOT hidden -> no fire.
        val mountinfo = listOf(
            "27358 27357 253:0 /adb/modules/trustusercerts/system/etc/security/cacerts/x.0 " +
                "/system/etc/security/cacerts/x.0 ro,noatime master:20 - ext4 /dev/block/dm-0 rw,seclabel",
        )
        assertFalse(Rules.denyListActive(magiskSocket, hiddenMounts, mountinfo).isNotEmpty())
    }
}
