package com.sesame.app.shizuku

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The timer route's root evidence: the parked-hit marker only counts when the
 * tool's own child report did not say the child stayed unprivileged (the
 * 2026-11-29 CN run printed both lines and the app said "Root 已就绪").
 */
class TimerVerdictTest {
    @Test
    fun hitWithRootedChildCounts() {
        val log = """
            [child] woke uid=0 euid=0
            [+] cred writes landed, child released
            [+] done; fake cred page held by this process, reboot to clean
            KSU_LOADED
        """.trimIndent()
        assertTrue(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun parkedFailureWithUnrootedChildDoesNotCount() {
        val log = """
            [child] woke uid=2000 euid=2000
            [-] child uid is not 0: cred write did not land
            [!] child did not reach euid 0
            [+] done; fake cred page held by this process, reboot to clean
        """.trimIndent()
        assertFalse(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun missingChildReportDoesNotCount() {
        val log = """
            [+] cred writes landed, child released
            [!] child report missing (n=-1)
            [+] done; fake cred page held by this process, reboot to clean
        """.trimIndent()
        assertFalse(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun noMarkerDoesNotCount() {
        assertFalse(TimerVerdict.rootedEvidence("nothing happened"))
    }

    @Test
    fun ksuLoadedIsEnough() {
        assertTrue(TimerVerdict.rootedEvidence("KSU_LOADED"))
    }

    @Test
    fun parkedHitWithoutHandoffEvidenceDoesNotCount() {
        val log = """
            [+] child verify round=0 uid=0 euid=-128
            [+] done; fake cred page held by this process, reboot to clean
        """.trimIndent()
        assertFalse(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun workerExitZeroCounts() {
        val log = """
            [+] stage: worker exited with code 0; stage output after the restore was denied by SELinux
            [+] done; fake cred page held by this process, reboot to clean
        """.trimIndent()
        assertTrue(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun workerNonZeroExitVetoesTheParkedHit() {
        val log = """
            [+] stage: worker exited with code 9; stage output after the restore was denied by SELinux
            [+] done; fake cred page held by this process, reboot to clean
        """.trimIndent()
        assertFalse(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun workerKilledBySignalVetoesTheParkedHit() {
        val log = """
            [+] stage: worker killed by signal 11; stage output after the restore was denied by SELinux
            [+] done; fake cred page held by this process, reboot to clean
        """.trimIndent()
        assertFalse(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun kernelSuModuleLoadedCounts() {
        val log = """
            [+] KernelSU module loaded
            [+] done; fake cred page held by this process, reboot to clean
        """.trimIndent()
        assertTrue(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun kernelSuAlreadyLoadedCounts() {
        val log = """
            [+] KernelSU already loaded
            [+] done; fake cred page held by this process, reboot to clean
        """.trimIndent()
        assertTrue(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun kernelSuNotLoadedVetoesTheParkedHit() {
        val log = """
            [!] KernelSU module not loaded
            [+] done; fake cred page held by this process, reboot to clean
        """.trimIndent()
        assertFalse(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun vivoChildKilledBySignalVetoesTheParkedHit() {
        val log = """
            [fake] child uid=0 euid=-128; forking worker
            [+] cred writes done, child released
            [+] child context=u:r:shell:s0
            [+] child exit status=0x9
            [+] stage tail: enforce=0
            [+] done; fake cred page held by this process, reboot to clean
        """.trimIndent()
        assertFalse(TimerVerdict.rootedEvidence(log))
        assertFalse(TimerVerdict.rootedEvidence("KSU_LOADED\n$log"))
    }

    @Test
    fun childExitZeroCounts() {
        val log = """
            [+] child exit status=0
            [+] done; fake cred page held by this process, reboot to clean
        """.trimIndent()
        assertTrue(TimerVerdict.rootedEvidence(log))
    }
}
