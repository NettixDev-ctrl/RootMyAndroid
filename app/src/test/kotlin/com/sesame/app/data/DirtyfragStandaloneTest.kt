package com.sesame.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DirtyfragStandaloneTest {
    @Test
    fun `6_1 is not a supported DirtyFrag branch`() {
        assertNull(DirtyfragStandalone.matchKmi("6.1.138-android14-11-g44bda9e8f6e9"))
        assertTrue(DirtyfragStandalone.supportedKmis.none { it.major == 6 && it.minor == 1 })
    }

    @Test
    fun `known managers cover SukiSU KernelSU Next and ReSukiSU`() {
        assertTrue(
            DirtyfragStandalone.knownManagers.containsAll(
                listOf(
                    "com.sukisu.nova",
                    "com.sukisu.ultra",
                    "com.rifsxd.ksunext",
                    "com.resukisu.resukisu",
                ),
            ),
        )
    }

    @Test
    fun `supported branches match their KMI`() {
        assertEquals(
            "android12-5.10",
            DirtyfragStandalone.matchKmi("5.10.198-android12-9-g226a9632f13d")?.label,
        )
        assertEquals(
            "android13-5.10",
            DirtyfragStandalone.matchKmi("5.10.198-android13-8-g226a9632f13d")?.label,
        )
        assertEquals(
            "android13-5.15",
            DirtyfragStandalone.matchKmi("5.15.104-android13-8-g1234567890ab")?.label,
        )
        assertEquals(
            "android14-5.15",
            DirtyfragStandalone.matchKmi("5.15.194-android14-11-g1234567890ab")?.label,
        )
        assertEquals(
            "android15-6.6",
            DirtyfragStandalone.matchKmi("6.6.100-android15-8-g1234567890ab")?.label,
        )
        assertEquals(
            "android16-6.12",
            DirtyfragStandalone.matchKmi("6.12.23-android16-5-abA165MUBS6CYL1")?.label,
        )
        assertEquals(
            "android17-6.18",
            DirtyfragStandalone.matchKmi("6.18.1-android17-5-g1234567890ab")?.label,
        )
    }
}
