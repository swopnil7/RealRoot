package com.swopnil7.realroot.ui

import android.content.Context
import android.util.Log
import com.swopnil7.realroot.shizuku.AntiRootGuard
import com.swopnil7.realroot.shizuku.BinaryDeployer
import com.swopnil7.realroot.shizuku.ManagerInstaller
import com.swopnil7.realroot.shizuku.ManagerKind
import com.swopnil7.realroot.shizuku.Priv
import com.swopnil7.realroot.shizuku.ShellExecutionManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object RootController {
    private const val TAG = "RootController"
    private const val BOOT_PREFS = "realroot_boot_state"
    private const val VERIFY_TIMEOUT_MS = 150_000L
    private const val DETACHED_LOG_INITIAL_DELAY_MS = 3_000L
    private const val DETACHED_LOG_POLL_MS = 1_500L

    private val SLIDE_REGEX = Regex("""slide=0x([0-9a-fA-F]+)""")
    private val PAIR_BASE_REGEX = Regex("""pair_base=0x([0-9a-fA-F]+).*agree=1(?![0-9])""")
    private val MANAGER_REGEX = Regex("""manager=(\S+)""")

    private val timeFormatter = SimpleDateFormat("HH:mm:ss.SSS", Locale.getDefault())

    fun stampedLine(line: String): String {
        val stamp = synchronized(timeFormatter) { timeFormatter.format(Date()) }
        return "[$stamp] $line"
    }

    private data class KnownBootValues(val baseHex: String?, val slideHex: String?)

    suspend fun runOneTap(
        context: Context,
        kind: ManagerKind,
        log: suspend (String) -> Unit,
        onStep: (RootStep) -> Unit,
        onFailedStep: (Int?) -> Unit,
        onDeviceInfo: (kernel: String, profile: String) -> Unit,
        onManagerKinds: (Set<ManagerKind>) -> Unit,
        onDeployed: () -> Unit,
        runId: String = System.currentTimeMillis().toString(),
        shouldContinue: () -> Boolean = { true }
    ): RootStep {
        onFailedStep(null)
        try {
            onStep(RootStep.PREFLIGHT)

            var selection: BinaryDeployer.KernelSelection? = null
            repeat(BACKEND_ATTEMPTS) { attempt ->
                if (Priv.probeShell(context)) {
                    selection = BinaryDeployer.selectBinaryForDevice(context)
                }
                if (selection != null) return@repeat
                if (attempt < BACKEND_ATTEMPTS - 1) {
                    log("[PREFLIGHT] Shizuku shell not answering yet, retrying…")
                    delay(1_000)
                }
            }
            if (selection == null) {
                onStep(RootStep.FAILED); onFailedStep(0)
                log("[ERROR] Could not verify a working Shizuku shell backend. Start Shizuku, grant RealRoot permission, then try again.")
                return RootStep.FAILED
            }

            onDeviceInfo(selection.kernelRelease, selection.profileLabel)
            log("[PREFLIGHT] kernel=${selection.kernelRelease} profile=${selection.profileLabel}")
            if (selection.profileLabel.startsWith("unknown")) {
                onStep(RootStep.UNSUPPORTED); onFailedStep(0)
                log("[ERROR] Unsupported kernel: stopping without touching the kernel.")
                return RootStep.UNSUPPORTED
            }

            val bootId = readBootId(context)
            val known = loadKnownBootValues(context, bootId)
            if (known.baseHex != null) {
                log("[PREFLIGHT] Same-boot KASLR facts remembered: re-run will skip calibration.")
            }

            onStep(RootStep.MANAGER)
            val kinds = ManagerInstaller.installedKinds(context)
            onManagerKinds(kinds)
            if (kinds.isEmpty()) {
                onStep(RootStep.FAILED); onFailedStep(1)
                log("[ERROR] No KernelSU manager installed. Install KernelSU-Next, KernelSU, SukiSU-Nova, BakaSU or YukiSU first, then tap Root now again.")
                return RootStep.FAILED
            }

            val effectiveKind = if (kind in kinds) kind else kinds.first().also {
                log("[MANAGER] ${kind.label} is not installed - using ${it.label} instead.")
            }

            // One bounded check is enough here: KernelSU module presence
            // is the pre-filter inside checkSuWorks, and a second su
            // attempt only fires when ksud is still initialising.
            val alreadyRooted = ShellExecutionManager.checkSuWorks(context) ||
                (ShellExecutionManager.kernelSuModuleLoaded(context) &&
                    ShellExecutionManager.awaitSuWorks(context, timeoutMs = 3_000, intervalMs = 1_000))
            if (alreadyRooted) {
                markSuccessForBoot(context, bootId, effectiveKind.packageName)
                onStep(RootStep.SUCCESS)
                log("[PREFLIGHT] su already works: root is active this boot. Not re-running the exploit.")
                log("[PREFLIGHT] To switch managers: tap Turn off root, then Root now with the new manager selected.")
                return RootStep.SUCCESS
            }

            // A previous app process may have been restarted while its
            // shell-owned exploit continued. Do not start a second plant
            // on top of it. Attach to the newest run log and verify live
            // su; the parked exploit must not be killed or reaped.
            val stalePid = ShellExecutionManager.findRunningDetachedExploit(context)
            if (stalePid != null) {
                val staleOutcome = attachToRunningExploit(context, stalePid, log)
                return when (staleOutcome) {
                    VerifyOutcome.Kind.SUCCESS -> {
                        markSuccessForBoot(context, bootId, effectiveKind.packageName)
                        onStep(RootStep.SUCCESS)
                        log("[SUCCESS] Root ready. Temporary until reboot: after reboot, start Shizuku and tap Root now again.")
                        RootStep.SUCCESS
                    }
                    else -> {
                        onStep(RootStep.FAILED); onFailedStep(2)
                        RootStep.FAILED
                    }
                }
            }

            if (!shouldContinue()) {
                onStep(RootStep.FAILED); onFailedStep(0)
                log("[AUTO] Auto-root disabled: stopped before running the exploit.")
                return RootStep.FAILED
            }

            ManagerInstaller.writePreferredPackage(context, effectiveKind)
            onStep(RootStep.RUNNING)

            val ensure = ShellExecutionManager.ensureBinaryDeployed(context)
            when (ensure) {
                is ShellExecutionManager.EnsureBinaryResult.Skipped -> {
                    log("[PREPARE] Binary already deployed (checksum verified).")
                    onDeployed()
                }
                is ShellExecutionManager.EnsureBinaryResult.Deployed -> {
                    log("[PREPARE] Binary deployed (checksum verified).")
                    onDeployed()
                }
                is ShellExecutionManager.EnsureBinaryResult.Error -> {
                    onStep(RootStep.FAILED); onFailedStep(2)
                    log("[ERROR] ${ensure.message}")
                    return RootStep.FAILED
                }
            }

            onStep(RootStep.VERIFYING)
            val antiRootHeld = AntiRootGuard.disableForExploit(context, log)
            val outcome = try {
                log("[RUN] Starting exploit in live mode (run $runId).")
                runLiveFakeAndVerify(
                    context = context,
                    bootId = bootId,
                    destPath = selection.destPath,
                    knownBase = known.baseHex,
                    knownSlide = known.slideHex,
                    log = log
                )
            } catch (e: LiveTimeoutSignal) {
                log("[ERROR] Exploit timed out without live su confirmation. Reboot before retrying if unsure.")
                VerifyOutcome(VerifyOutcome.Kind.STUCK)
            } finally {
                if (antiRootHeld) {
                    withContext(NonCancellable) { AntiRootGuard.restore(context, log) }
                }
            }

            return when (outcome.kind) {
                VerifyOutcome.Kind.SUCCESS -> {
                    markSuccessForBoot(context, bootId, effectiveKind.packageName)
                    val loadedManager = MANAGER_REGEX.find(outcome.logText)
                        ?.groupValues?.get(1)
                    if (loadedManager != null && loadedManager != effectiveKind.packageName) {
                        log("[VERIFY] WARNING: loaded manager $loadedManager differs from selected ${effectiveKind.label} (${effectiveKind.packageName}).")
                    }
                    log("[SUCCESS] Root ready. Temporary until reboot: after reboot, start Shizuku and tap Root now again.")
                    onStep(RootStep.SUCCESS)
                    RootStep.SUCCESS
                }
                VerifyOutcome.Kind.MANAGER_FAILED -> {
                    onStep(RootStep.FAILED); onFailedStep(3)
                    RootStep.FAILED
                }
                VerifyOutcome.Kind.STUCK -> {
                    onStep(RootStep.FAILED); onFailedStep(3)
                    RootStep.FAILED
                }
            }
        } catch (e: CancellationException) {
            // Keep the detached child from being orphaned silently: log
            // the cancellation, but do not pretend the run succeeded.
            withContext(NonCancellable) {
                runCatching { log("[ERROR] Root run cancelled by the app; the detached exploit may still be running. Reboot before retrying.") }
            }
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "Error in one-tap root", e)
            onStep(RootStep.FAILED)
            onFailedStep(3)
            log("[ERROR] One-tap root failed: ${e.message}")
            return RootStep.FAILED
        }
    }

    private data class VerifyOutcome(val kind: Kind, val logText: String = "") {
        enum class Kind { SUCCESS, MANAGER_FAILED, STUCK }
    }

    private suspend fun attachToRunningExploit(
        context: Context,
        pid: String,
        log: suspend (String) -> Unit
    ): VerifyOutcome.Kind {
        log("[RUN] A previous RealRoot exploit (pid $pid) is still running. Attaching to its log instead of starting another plant; do not kill it.")
        val newest = ShellExecutionManager.detachedLogPathForPid(context, pid)
        if (newest == null) {
            log("[ERROR] Could not find the log for running exploit pid $pid. It may have been launched by an older build in a previous boot. Reboot, start Shizuku again, then tap Root now once.")
            return VerifyOutcome.Kind.STUCK
        }
        log("[RUN] Attaching to $newest …")
        val startNanos = System.nanoTime()
        var seen = 0
        var lastProgressMs = 0L
        while (true) {
            val fetched = ShellExecutionManager.fetchDetachedLogLinesSince(context, newest, seen)
            if (fetched != null) {
                val (total, fresh) = fetched
                seen = total
                fresh.forEach { line ->
                    // Only lines from this pid's run; header lines from
                    // other pids in a shared log must not drive verify.
                    val headerMatch = Regex("""^=== start pid=(\d+) """).find(line)
                    if (headerMatch != null && headerMatch.groupValues[1] != pid) {
                        return@forEach
                    }
                    log(line)
                    if (line.contains("KSU_LOADED") && ShellExecutionManager.checkSuWorks(context)) {
                        return VerifyOutcome.Kind.SUCCESS
                    }
                    if (line.contains("KSU_MISSING") || line.contains("KSU_STALE")) {
                        log("[ERROR] The running exploit reached a definitive manager-stage failure. Reboot, start Shizuku again, then tap Root now once.")
                        return VerifyOutcome.Kind.MANAGER_FAILED
                    }
                }
            }
            val loopElapsedMs = (System.nanoTime() - startNanos) / 1_000_000
            if (loopElapsedMs - lastProgressMs >= 10_000 && ShellExecutionManager.checkSuWorks(context)) {
                return VerifyOutcome.Kind.SUCCESS
            }
            if (loopElapsedMs >= 10_000 && !ShellExecutionManager.detachedExploitPidStillRunning(context, pid)) {
                log("[RUN] Previous exploit pid $pid has exited. Checking live su once more.")
                return if (ShellExecutionManager.checkSuWorks(context)) {
                    VerifyOutcome.Kind.SUCCESS
                } else {
                    VerifyOutcome.Kind.STUCK
                }
            }
            if (loopElapsedMs >= VERIFY_TIMEOUT_MS) {
                log("[ERROR] The previous exploit is still parked without live su after ${loopElapsedMs / 1000}s. It cannot safely be killed in place. Reboot is the supported cleanup for this stuck state; after reboot, start Shizuku and tap Root now once.")
                return VerifyOutcome.Kind.STUCK
            }
            if (loopElapsedMs - lastProgressMs >= 15_000) {
                lastProgressMs = loopElapsedMs
                log("[RUN] Still attached to pid $pid… ${loopElapsedMs / 1000}s elapsed.")
            }
            delay(DETACHED_LOG_POLL_MS)
        }
    }

    private suspend fun runLiveFakeAndVerify(
        context: Context,
        bootId: String,
        destPath: String,
        knownBase: String?,
        knownSlide: String?,
        log: suspend (String) -> Unit
    ): VerifyOutcome {
        val envPrefix = buildString {
            if (!knownBase.isNullOrBlank()) append("FPS_KNOWN_BASE=$knownBase ")
            if (!knownSlide.isNullOrBlank()) append("FPS_KNOWN_SLIDE=$knownSlide ")
        }
        val allLines = mutableListOf<String>()
        var sawLoaded = false
        var failureMarker: String? = null
        var lastProgressMs = 0L
        var lastSuProbeMs = 0L
        val startNanos = System.nanoTime()

        try {
        ShellExecutionManager.streamCommand(
            sessionId = "realroot-live-fake",
            command = "${envPrefix}$destPath fake"
        ).collect { event ->
            when (event) {
                is ShellExecutionManager.StreamEvent.Line -> {
                    val line = event.text
                    allLines += line
                    persistBootFacts(context, bootId, line)
                    log(line)
                    if (line.contains("insane slide")) {
                        failureMarker = "INSANE_SLIDE: assumed static block is wrong for this kernel; refusing to plant"
                    }
                    when {
                        line.contains("KSU_STALE") -> failureMarker = "KSU_STALE: loaded module is incompatible with the manager"
                        line.contains("KSU_MISSING") -> failureMarker = "KSU_MISSING: ksud late-load did not load the module"
                        line.contains("KSU_LOADED") -> sawLoaded = true
                    }
                    if (sawLoaded && ShellExecutionManager.checkSuWorks(context)) {
                        // Keep the session alive: the parked binary holds
                        // the fake-cred page that root depends on.
                        throw LiveSuccessSignal
                    }
                }
                is ShellExecutionManager.StreamEvent.Failed -> {
                    log("[ERROR] ${event.message}")
                }
                is ShellExecutionManager.StreamEvent.Finished -> {
                    log("[PROCESS ENDED] Exit code: ${event.exitCode}")
                }
                is ShellExecutionManager.StreamEvent.Heartbeat -> Unit
            }

            val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000
            if (elapsedMs >= VERIFY_TIMEOUT_MS) {
                ShellExecutionManager.killSession("realroot-live-fake")
                throw LiveTimeoutSignal
            }
            if (sawLoaded && elapsedMs - lastSuProbeMs >= 2_000) {
                lastSuProbeMs = elapsedMs
                if (ShellExecutionManager.checkSuWorks(context)) {
                    throw LiveSuccessSignal
                }
            }
            if (elapsedMs - lastProgressMs >= 10_000) {
                lastProgressMs = elapsedMs
                log("[VERIFY] Still waiting for su... ${elapsedMs / 1000}s elapsed (KSU_LOADED ${if (sawLoaded) "seen" else "not seen yet"}).")
                if (!sawLoaded && ShellExecutionManager.checkSuWorks(context)) {
                    throw LiveSuccessSignal
                }
            }
        }
        } catch (e: LiveSuccessSignal) {
            return VerifyOutcome(VerifyOutcome.Kind.SUCCESS, allLines.joinToString("\n"))
        }

        if (ShellExecutionManager.checkSuWorks(context)) {
            return VerifyOutcome(VerifyOutcome.Kind.SUCCESS, allLines.joinToString("\n"))
        }
        if (failureMarker != null) {
            log("[VERIFY] $failureMarker: giving su a final check window.")
            val recovered = ShellExecutionManager.awaitSuWorks(context, timeoutMs = 6_000, intervalMs = 1_500)
            if (recovered) {
                log("[VERIFY] WARNING: su works despite the manager-stage marker above.")
                return VerifyOutcome(VerifyOutcome.Kind.SUCCESS, allLines.joinToString("\n"))
            }
            log("[ERROR] Manager stage failed and su does not answer. Reboot, then try Root now again.")
            return VerifyOutcome(VerifyOutcome.Kind.MANAGER_FAILED, allLines.joinToString("\n"))
        }
        if (sawLoaded) {
            log("[VERIFY] KSU_LOADED was seen: giving su a final check window.")
            if (ShellExecutionManager.awaitSuWorks(context, timeoutMs = 6_000, intervalMs = 1_500)) {
                return VerifyOutcome(VerifyOutcome.Kind.SUCCESS, allLines.joinToString("\n"))
            }
            log("[ERROR] KernelSU module loaded but su still does not answer. Reboot, then try Root now again.")
            return VerifyOutcome(VerifyOutcome.Kind.STUCK, allLines.joinToString("\n"))
        }
        log("[ERROR] Exploit finished without live su confirmation. KSU_LOADED was not seen. Reboot before retrying if unsure.")
        return VerifyOutcome(VerifyOutcome.Kind.STUCK, allLines.joinToString("\n"))
    }

    private object LiveTimeoutSignal : RuntimeException()
    private object LiveSuccessSignal : RuntimeException()

    private fun markSuccessForBoot(context: Context, bootId: String, packageName: String) {
        if (bootId.isBlank()) return
        context.getSharedPreferences(BOOT_PREFS, Context.MODE_PRIVATE).edit()
            .putString("boot_id", bootId)
            .putString("fake_done_boot_id", bootId)
            .putString("fake_done_pkg", packageName)
            .apply()
    }

    suspend fun readBootId(context: Context): String = withContext(Dispatchers.IO) {
        readBootIdBlocking(context)
    }

    fun readBootIdBlocking(context: Context): String = runCatching {
        java.io.File("/proc/sys/kernel/random/boot_id").readText().trim()
    }.getOrDefault("")

    private fun loadKnownBootValues(context: Context, bootId: String): KnownBootValues {
        if (bootId.isBlank()) return KnownBootValues(null, null)
        val prefs = context.getSharedPreferences(BOOT_PREFS, Context.MODE_PRIVATE)
        if (prefs.getString("boot_id", null) != bootId) return KnownBootValues(null, null)
        return KnownBootValues(
            baseHex = prefs.getString("base", null),
            slideHex = prefs.getString("slide", null)
        )
    }

    private fun persistBootFacts(context: Context, bootId: String, line: String) {
        if (bootId.isBlank()) return
        val prefs = context.getSharedPreferences(BOOT_PREFS, Context.MODE_PRIVATE)
        val edit = prefs.edit()
        var changed = false
        SLIDE_REGEX.find(line)?.let { m ->
            val slide = "0x" + m.groupValues[1].lowercase()
            if (m.groupValues[1] != "0" && prefs.getString("slide", null) != slide) {
                edit.putString("slide", slide)
                changed = true
            }
        }
        PAIR_BASE_REGEX.find(line)?.let { m ->
            val base = "0x" + m.groupValues[1].lowercase()
            if (prefs.getString("base", null) != base) {
                edit.putString("base", base)
                changed = true
            }
        }
        if (changed) {
            edit.putString("boot_id", bootId)
            edit.apply()
            Log.i(TAG, "persisted per-boot KASLR facts")
        }
    }

    private const val BACKEND_ATTEMPTS = 6
}
