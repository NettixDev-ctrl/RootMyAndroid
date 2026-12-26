package com.sesame.app.shizuku

/**
 * The timer tool's (CVE-2026-98260) terminal log markers. The tool parks on a
 * hit and on several failures, so its exit is not the outcome: a hit prints
 * the hold line and then parks, and a parked failure prints the park line and
 * then parks. Both processes must be left alive (the hit holds the fake cred
 * page, the failure holds the failed plants' zombies) until the reboot.
 *
 * See docs/analysis/timer-w3-app-delivery-plan.md §3.2.
 */
internal object TimerVerdict {
    /** A hit: the fake cred page is held by the parked process. */
    const val Success = 0

    /** A parked failure: reboot is the only cleanup. */
    const val ParkedFailure = 2

    /** No terminal marker before the watchdog (a wedged run). */
    const val NoVerdict = 3

    /** The run never reached the tool (Shizuku not ready or the UserService failed). */
    const val NotStarted = -2

    /**
     * The timer route's own "root was delivered" evidence for the run status.
     * The parked-hit line is printed by a parked tool, but a failed child also
     * parks — its own "child did not reach euid 0" (or a missing child report)
     * must veto the marker (2026-11-29: the CN run showed "Root 已就绪" with
     * the child still uid 2000).
     *
     * The parked line alone is not enough: it only proves the parent holds the
     * fake cred page. The KernelSU handoff runs in the worker child, and its
     * stdout is often SELinux-denied after the restore; the parent reports the
     * worker's exit code instead. A non-zero worker exit (or a "not loaded"
     * line when stdout survived) means the manager never became ready, even
     * though the parked parent still printed the hit line — the vivo V2446
     * report showed "Root активен" while KernelSU-Next said "Не установлен".
     */
    fun rootedEvidence(log: String): Boolean {
        val childFailed = log.contains("child did not reach euid 0") ||
            log.contains("child report missing") ||
            log.contains("child uid is not 0")
        if (childFailed) return false
        val workerExit = Regex("""\[\+\] stage: worker exited with code (\d+)""")
        val workerSignal = Regex("""\[\+\] stage: worker killed by signal (\d+)""")
        /* Raw waitpid status: 0x9 is signal 9 (the vivo V2446 report), 0x900
         * would be exit code 9. A non-zero status means the worker did not
         * finish cleanly, so it vetoes even a KSU_LOADED line. */
        val childStatus = Regex("""\[\+\] child exit status=(?:0x)?([0-9a-fA-F]+)""")
        val childStatuses = childStatus.findAll(log)
            .mapNotNull { it.groupValues[1].toLongOrNull(16) }
            .toList()
        val handoffFailed = log.contains("KernelSU module not loaded") ||
            log.contains("HANDOFF-SUMMARY handoff=manager-not-ready") ||
            workerSignal.containsMatchIn(log) ||
            workerExit.findAll(log).any { it.groupValues[1] != "0" } ||
            childStatuses.any { it != 0L }
        if (handoffFailed) return false
        return log.contains("KSU_LOADED") ||
            log.contains("[+] KernelSU module loaded") ||
            log.contains("[+] KernelSU already loaded") ||
            log.contains("HANDOFF-SUMMARY handoff=ok") ||
            workerExit.findAll(log).any { it.groupValues[1] == "0" } ||
            childStatuses.any { it == 0L }
    }

    fun of(line: String): Int? = when {
        line.contains("[+] done; fake cred page held") -> Success
        line.contains("[!] ") && line.contains("parking without reap") -> ParkedFailure
        else -> null
    }
}
