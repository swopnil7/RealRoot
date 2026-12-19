package com.swopnil7.realroot.ui

import android.content.Context
import android.util.Log
import com.swopnil7.realroot.shizuku.BinaryDeployer
import com.swopnil7.realroot.shizuku.ManagerInstaller
import com.swopnil7.realroot.shizuku.ManagerKind
import com.swopnil7.realroot.shizuku.Priv
import com.swopnil7.realroot.shizuku.ShellExecutionManager
import kotlinx.coroutines.delay

/**
 * The one-tap root flow, shared by the UI (MainViewModel) and the
 * boot watchdog service (AutostartService) so auto-root at boot does
 * not depend on an activity being launchable from the background.
 *
 * Returns the final [RootStep]; progress/failure details are reported
 * through the callbacks.
 */
object RootController {
    private const val TAG = "RootController"

    suspend fun runOneTap(
        context: Context,
        kind: ManagerKind,
        log: suspend (String) -> Unit,
        onStep: (RootStep) -> Unit,
        onFailedStep: (Int?) -> Unit,
        onDeviceInfo: (kernel: String, profile: String) -> Unit,
        onManagerKinds: (Set<ManagerKind>) -> Unit,
        onDeployed: () -> Unit
    ): RootStep {
        onFailedStep(null)
        try {
            onStep(RootStep.PREFLIGHT)
            // The backend can be flaky for a few seconds after it first
            // appears at boot (adbd still initialising): retry briefly.
            var selection: BinaryDeployer.KernelSelection? = null
            repeat(6) { attempt ->
                selection = BinaryDeployer.selectBinaryForDevice(context)
                if (selection != null) return@repeat
                if (attempt < 5) {
                    log("[PREFLIGHT] Backend not answering yet, retrying…")
                    delay(2000)
                }
            }
            if (selection == null) {
                onStep(RootStep.FAILED); onFailedStep(0)
                log("[ERROR] Could not detect kernel (no privileged backend?).")
                return RootStep.FAILED
            }
            onDeviceInfo(selection.kernelRelease, selection.profileLabel)
            log("[PREFLIGHT] kernel=${selection.kernelRelease} profile=${selection.profileLabel}")
            if (selection.profileLabel.startsWith("unknown")) {
                onStep(RootStep.UNSUPPORTED); onFailedStep(0)
                log("[ERROR] Unsupported kernel: stopping without touching the kernel.")
                return RootStep.UNSUPPORTED
            }

            // Per-boot KASLR facts from a previous run in this same kernel
            // boot let the binary skip calibration on re-runs (the timer
            // slab cache is warm then, so calibration finds nothing).
            val bootId = readBootId(context)
            val known = loadKnownBootValues(context, bootId)
            if (known.baseHex != null) {
                log("[PREFLIGHT] Same-boot base remembered: re-run will skip calibration.")
            }

            onStep(RootStep.MANAGER)
            val kinds = ManagerInstaller.installedKinds(context)
            onManagerKinds(kinds)
            if (kinds.isEmpty()) {
                onStep(RootStep.FAILED); onFailedStep(1)
                log("[ERROR] No KernelSU manager installed. Install KernelSU-Next, KernelSU, SukiSU-Nova, BakaSU or YukiSU first, then tap Root now again.")
                return RootStep.FAILED
            }
            // Use the selected manager when present, otherwise any installed
            // one (the UI preselects an installed manager, the boot watchdog
            // uses the stored preference which may have gone stale).
            val effectiveKind = if (kind in kinds) kind else kinds.first().also {
                log("[MANAGER] ${kind.label} is not installed - using ${it.label} instead.")
            }
            // Already rooted this boot (re-tap after a backend hiccup, or
            // switching the manager dropdown while a module is loaded):
            // never run the exploit on top of a live KernelSU module.
            // Short retry window: a single transient su/backend failure
            // must not trick us into re-running the exploit on a live root.
            val alreadyRooted = ShellExecutionManager.awaitSuWorks(
                context, timeoutMs = 6_000, intervalMs = 1_500,
                onAttempt = { attempt, _ ->
                    if (attempt == 2) {
                        log("[PREFLIGHT] su not answering yet: retrying briefly before deciding root is off...")
                    }
                }
            )
            if (alreadyRooted) {
                onStep(RootStep.SUCCESS)
                log("[PREFLIGHT] su already works: root is active this boot. Not re-running the exploit.")
                log("[PREFLIGHT] To switch managers: tap Turn off root, then Root now with the new manager selected.")
                return RootStep.SUCCESS
            }
            ManagerInstaller.writePreferredPackage(context, effectiveKind)

            // Per-boot exploit lock: a fake already succeeded in this
            // kernel boot and root was not turned off since. The su
            // guard above handles the live-root case; this covers
            // module-gone-but-machine-dirty (warm slab caches make a
            // second fake fail calibration and risk a bad plant).
            run {
                val bootPrefs = context.getSharedPreferences(BOOT_PREFS, Context.MODE_PRIVATE)
                if (bootId.isNotBlank() && bootPrefs.getString("fake_done_boot_id", null) == bootId) {
                    onStep(RootStep.FAILED); onFailedStep(2)
                    log("[ERROR] Exploit already ran successfully this boot (manager ${bootPrefs.getString("fake_done_pkg", "?")}). Turn off root & reboot, or reboot, then root again.")
                    return RootStep.FAILED
                }
            }

            onStep(RootStep.RUNNING)
            ShellExecutionManager.runStartFake(
                context, isDetached = true,
                knownBase = known.baseHex, knownSlide = known.slideHex
            ).collect { line ->
                persistBootFacts(context, bootId, line)
                log(line)
            }
            onDeployed()

            onStep(RootStep.VERIFYING)
            // Verify by polling live su until a generous deadline: the
            // detached exploit takes a variable time (calibration, plant,
            // ksud late-load), KSU_LOADED only means the module reached
            // /proc/modules (su/ksud init can lag behind it), and a single
            // su shot races all of that. The old fixed 20s window plus one
            // check reported FAILED while the detached run went on to
            // succeed seconds later. Live su is the ground truth; log
            // markers only provide progress and a fast definitive-failure
            // exit (KSU_MISSING / KSU_STALE from the manager stage).
            log("[VERIFY] Waiting for live su confirmation (up to ${VERIFY_TIMEOUT_MS / 1000}s; KSU_LOADED alone is not proof)...")
            val verifyStartNanos = System.nanoTime()
            var markerLoaded = false
            var markerLogged = false
            var failureMarker: String? = null
            var lastText = ""
            var success = false
            var lastProgressMs = 0L
            while (true) {
                val text = ShellExecutionManager.readDetachedLogText(context)
                if (text.isNotBlank() && text != lastText) {
                    lastText = text
                    when {
                        text.contains("KSU_STALE") ->
                            failureMarker = "KSU_STALE: loaded module is incompatible with the manager"
                        text.contains("KSU_MISSING") ->
                            failureMarker = "KSU_MISSING: ksud late-load did not load the module"
                        text.contains("KSU_LOADED") -> markerLoaded = true
                    }
                }
                if (markerLoaded && !markerLogged) {
                    markerLogged = true
                    log("[VERIFY] KSU_LOADED seen in detached log: waiting for su to answer.")
                }
                if (ShellExecutionManager.checkSuWorks(context)) {
                    success = true
                    break
                }
                if (failureMarker != null) {
                    // Manager stage definitively failed; still give su a
                    // short final window in case the marker raced ksud
                    // finishing init, then fail fast instead of waiting
                    // out the full deadline.
                    log("[VERIFY] $failureMarker: giving su a final check window.")
                    success = ShellExecutionManager.awaitSuWorks(
                        context, timeoutMs = 6_000, intervalMs = 1_500
                    )
                    if (!success) {
                        log("[ERROR] Manager stage failed and su does not answer. Reboot, then try Root now again.")
                    } else {
                        log("[VERIFY] WARNING: su works despite the manager-stage marker above.")
                    }
                    break
                }
                val elapsedMs = (System.nanoTime() - verifyStartNanos) / 1_000_000
                if (elapsedMs >= VERIFY_TIMEOUT_MS) {
                    log("[ERROR] No su confirmation after ${elapsedMs / 1000}s. The detached exploit may still be finishing in the background: wait a minute and check whether root appears, and reboot before retrying if unsure. Do not tap Root now again right away.")
                    break
                }
                if (elapsedMs - lastProgressMs >= 15_000) {
                    lastProgressMs = elapsedMs
                    log("[VERIFY] Still waiting for su... ${elapsedMs / 1000}s elapsed (KSU_LOADED ${if (markerLoaded) "seen" else "not seen yet"}).")
                }
                delay(2_000)
            }

            if (success) {
                if (bootId.isNotBlank()) {
                    context.getSharedPreferences(BOOT_PREFS, Context.MODE_PRIVATE).edit()
                        .putString("fake_done_boot_id", bootId)
                        .putString("fake_done_pkg", effectiveKind.packageName)
                        .apply()
                }
                onStep(RootStep.SUCCESS)
                // The exploit endgame reports which manager it actually
                // loaded; warn loudly if it isn't the selected one (can
                // happen when several managers are installed and the
                // script's package resolution falls back to traversal
                // order instead of the preferred package).
                val loadedManager = Regex("""manager=(\S+)""").find(lastText)?.groupValues?.get(1)
                if (loadedManager != null && loadedManager != effectiveKind.packageName) {
                    log("[VERIFY] WARNING: loaded manager $loadedManager differs from selected ${effectiveKind.label} (${effectiveKind.packageName}).")
                }
                log("[SUCCESS] Root ready. Temporary until reboot: after reboot, start Shizuku and tap Root now again.")
                return RootStep.SUCCESS
            }
            // Every verify-loop exit above already logged its specific
            // error (manager-stage failure or deadline with guidance).
            onStep(RootStep.FAILED); onFailedStep(3)
            return RootStep.FAILED
        } catch (e: Exception) {
            Log.e(TAG, "Error in one-tap root", e)
            onStep(RootStep.FAILED)
            log("[ERROR] One-tap root failed: ${e.message}")
            return RootStep.FAILED
        }
    }

    // ---- Per-boot KASLR facts (slide + direct-map base) -------------------
    // The slide and direct-map base are constant for a kernel boot. A
    // second exploit run in the same boot cannot re-derive them (the timer
    // slab cache is warm, so calibration sees no new slab pages), but the
    // values from the first run's plant lines are still valid: the app
    // persists them keyed by boot_id and passes them back via
    // FPS_KNOWN_BASE / FPS_KNOWN_SLIDE (see ShellExecutionManager).

    private const val BOOT_PREFS = "realroot_boot_state"

    // Overall verify deadline. Legit runs usually confirm far sooner
    // (the loop exits on the first working su); this only bounds the
    // wait when confirmation never comes.
    private const val VERIFY_TIMEOUT_MS = 150_000L
    private val SLIDE_REGEX = Regex("""slide=0x([0-9a-fA-F]+)""")
    private val PAIR_BASE_REGEX = Regex("""pair_base=0x([0-9a-fA-F]+).*agree=1(?![0-9])""")

    private data class KnownBootValues(val baseHex: String?, val slideHex: String?)

    private suspend fun readBootId(context: Context): String = runCatching {
        Priv.exec(context, "cat /proc/sys/kernel/random/boot_id")
            .substringBeforeLast("EXIT_CODE:")
            .trim()
            .lines()
            .firstOrNull()
            ?.trim()
            .orEmpty()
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

    /** Persists slide/base facts as they appear in the exploit log stream. */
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
        // Only a plant whose pair_base agreed with its voted base counts as
        // validated: that value is the direct-map base.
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

}
