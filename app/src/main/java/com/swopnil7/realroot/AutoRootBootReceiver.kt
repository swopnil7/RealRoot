package com.swopnil7.realroot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Persisted state for the "Auto-root on boot" switch.
 *
 * Limitations (by design): the Shizuku server does not survive a reboot
 * and cannot restart itself, so after boot the user still has to start
 * Shizuku once. RealRoot then notices the binder,
 * runs the one-tap flow automatically, and clears the running flag.
 * If automatic attempts are interrupted by rebooting in three
 * distinct kernel boots, the receiver disarms the feature instead of
 * risking a boot loop. Duplicate BOOT_COMPLETED broadcasts within
 * one boot share a boot_id and never trip the guard by themselves.
 */
object BootPrefs {
    private const val FILE = "realroot_auto_root"
    const val KEY_ENABLED = "auto_root_on_boot"
    const val KEY_RUNNING = "auto_root_in_progress"
    const val KEY_RUNNING_BOOT_ID = "auto_root_running_boot_id"
    const val KEY_DISARMED = "auto_root_disarmed"
    const val KEY_SUSPECT_BOOT_ID = "auto_root_suspect_boot_id"
    const val KEY_SUSPECT_COUNT = "auto_root_suspect_count"
    const val KEY_LAST_SUCCESS_BOOT_ID = "auto_root_last_success_boot_id"
    const val KEY_RUN_LOG_RUN_ID = "auto_root_run_log_run_id"

    private fun prefs(context: Context) =
        context.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    fun isEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, value: Boolean) {
        val edit = prefs(context).edit()
            .putBoolean(KEY_ENABLED, value)
            .putBoolean(KEY_DISARMED, false)
        if (!value) {
            edit.remove(KEY_RUNNING_BOOT_ID)
                .putBoolean(KEY_RUNNING, false)
                .remove(KEY_SUSPECT_BOOT_ID)
                .putInt(KEY_SUSPECT_COUNT, 0)
        }
        edit.apply()
    }

    /** True when the boot-loop guard disarmed auto-root (distinct from a manual toggle-off). */
    fun isDisarmed(context: Context): Boolean =
        prefs(context).getBoolean(KEY_DISARMED, false)

    fun runningBootId(context: Context): String? =
        prefs(context).getString(KEY_RUNNING_BOOT_ID, null)

    fun isRunningForBoot(context: Context, bootId: String?): Boolean {
        if (!prefs(context).getBoolean(KEY_RUNNING, false)) return false
        val runningBoot = runningBootId(context)
        return bootId.isNullOrBlank() || runningBoot.isNullOrBlank() || runningBoot == bootId
    }

    /** Legacy callers without a boot id use the plain flag. */
    fun isRunning(context: Context): Boolean =
        prefs(context).getBoolean(KEY_RUNNING, false)

    fun setRunning(context: Context, value: Boolean, bootId: String? = null) {
        if (!value) {
            clearRunning(context, bootId)
            return
        }
        prefs(context).edit()
            .putBoolean(KEY_RUNNING, true)
            .putString(KEY_RUNNING_BOOT_ID, bootId?.takeIf { it.isNotBlank() })
            .apply()
    }

    fun clearRunningIfBoot(context: Context, bootId: String?) {
        clearRunning(context, bootId)
    }

    fun clearRunning(context: Context, bootId: String? = null) {
        val runningBoot = runningBootId(context)
        if (!bootId.isNullOrBlank() && !runningBoot.isNullOrBlank() && runningBoot != bootId) return
        prefs(context).edit()
            .putBoolean(KEY_RUNNING, false)
            .remove(KEY_RUNNING_BOOT_ID)
            .apply()
    }

    fun markAutoRootSucceeded(context: Context) {
        val bootId = prefs(context).getString(KEY_RUNNING_BOOT_ID, null)
        prefs(context).edit()
            .putBoolean(KEY_RUNNING, false)
            .remove(KEY_RUNNING_BOOT_ID)
            .remove(KEY_SUSPECT_BOOT_ID)
            .putInt(KEY_SUSPECT_COUNT, 0)
            .putString(KEY_LAST_SUCCESS_BOOT_ID, bootId)
            .apply()
    }

    /**
     * Called on the next boot. A running flag left from a *different*
     * boot_id means the previous attempt was interrupted by that reboot.
     * Count it as one suspect boot; only repeated suspect boots across
     * distinct kernel boots disarm auto-root. Duplicate BOOT_COMPLETED
     * broadcasts inside one boot share the boot_id and are ignored.
     */
    fun recordInterruptedPreviousBootIfNeeded(context: Context, currentBootId: String?): Boolean {
        val p = prefs(context)
        if (!p.getBoolean(KEY_RUNNING, false)) return false
        val runningBoot = p.getString(KEY_RUNNING_BOOT_ID, null)
        if (currentBootId.isNullOrBlank() || runningBoot.isNullOrBlank() || runningBoot == currentBootId) {
            return false
        }
        if (p.getString(KEY_SUSPECT_BOOT_ID, null) == runningBoot) {
            // Already counted this interrupted boot; just clear stale state.
            p.edit().putBoolean(KEY_RUNNING, false).remove(KEY_RUNNING_BOOT_ID).apply()
            return false
        }
        val count = p.getInt(KEY_SUSPECT_COUNT, 0) + 1
        if (count >= MAX_SUSPECT_BOOT_COUNT) {
            disarm(context)
            return true
        }
        p.edit()
            .putBoolean(KEY_RUNNING, false)
            .remove(KEY_RUNNING_BOOT_ID)
            .putString(KEY_SUSPECT_BOOT_ID, runningBoot)
            .putInt(KEY_SUSPECT_COUNT, count)
            .apply()
        return false
    }

    fun disarm(context: Context) {
        prefs(context).edit()
            .putBoolean(KEY_ENABLED, false)
            .putBoolean(KEY_RUNNING, false)
            .remove(KEY_RUNNING_BOOT_ID)
            .putBoolean(KEY_DISARMED, true)
            .apply()
    }

    fun appendRunLog(context: Context, runId: String, line: String) {
        val dir = File(context.filesDir, "runlogs").apply { mkdirs() }
        val file = File(dir, "$runId.log")
        runCatching { file.appendText("$line\n") }
        prefs(context).edit().putString(KEY_RUN_LOG_RUN_ID, runId).apply()
    }

    fun readRunLog(context: Context, runId: String): List<String> {
        val file = File(File(context.filesDir, "runlogs"), "$runId.log")
        if (!file.exists()) return emptyList()
        return runCatching { file.readLines().filter { it.isNotBlank() } }.getOrDefault(emptyList())
    }

    fun lastRunLogRunId(context: Context): String? =
        prefs(context).getString(KEY_RUN_LOG_RUN_ID, null)

    private const val MAX_SUSPECT_BOOT_COUNT = 3
}

/**
 * Starts the one-tap root flow after boot when "Auto-root on boot" is on.
 * Opens MainActivity with the auto-root extra; MainViewModel then waits
 * for Shizuku to come up before running the flow.
 */
/** Append-only boot-attempt log (files/bootlog.txt), surfaced in the app log on launch. */
object BootLog {
    private fun file(context: Context) = java.io.File(context.filesDir, "bootlog.txt")

    fun append(context: Context, msg: String) {
        runCatching {
            val stamp = java.text.SimpleDateFormat("MM-dd HH:mm:ss", java.util.Locale.US).format(java.util.Date())
            file(context).appendText("[$stamp] $msg\n")
        }
    }

    fun drain(context: Context): List<String> {
        val f = file(context)
        if (!f.exists()) return emptyList()
        val lines = f.readLines().filter { it.isNotBlank() }
        runCatching { f.writeText("") }
        return lines
    }
}

class AutoRootBootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED &&
            intent.action != "android.intent.action.QUICKBOOT_POWERON"
        ) return

        val bootId = readBootIdBlocking(context)
        BootLog.append(context, "receiver fired action=$intent.action enabled=${BootPrefs.isEnabled(context)} running=${BootPrefs.isRunning(context)} boot_id=$bootId")
        if (!BootPrefs.isEnabled(context)) return

        val disarmedNow = BootPrefs.recordInterruptedPreviousBootIfNeeded(context, bootId)
        if (disarmedNow) {
            BootLog.append(context, "repeated interrupted auto-root boots -> disarmed (boot-loop guard)")
            Log.w(TAG, "Repeated interrupted auto-root boots; disabled")
            return
        }
        if (BootPrefs.isRunningForBoot(context, bootId)) {
            BootLog.append(context, "auto-root already running for this boot; ignoring duplicate broadcast")
            return
        }

        BootPrefs.setRunning(context, true, bootId)
        // Prefer the watchdog service: it survives activity-launch blocks
        // and retries until Shizuku appears (it can take minutes to come
        // up after boot: the user starts its server manually).
        val serviceStarted = runCatching {
            AutostartService.start(context)
            BootLog.append(context, "watchdog service started")
            true
        }.onFailure {
            BootLog.append(context, "watchdog service start FAILED: $it")
            Log.w(TAG, "Could not start watchdog service: $it")
        }.getOrDefault(false)

        if (!serviceStarted) {
            // Fallback: launch the activity directly (may be BAL-blocked;
            // the running flag lets a later manual open resume the attempt).
            val launch = Intent(context, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                putExtra(MainActivity.EXTRA_AUTO_ROOT, true)
            }
            runCatching { context.startActivity(launch) }
                .onSuccess { BootLog.append(context, "activity launch requested (fallback)") }
                .onFailure {
                    BootLog.append(context, "activity launch FAILED: $it (running flag cleared)")
                    BootPrefs.clearRunning(context, bootId)
                    Log.w(TAG, "Could not start auto root: $it")
                }
        }
    }

    private companion object {
        const val TAG = "RealRootAutoRoot"
    }
}

private fun readBootIdBlocking(context: Context): String = runCatching {
    File("/proc/sys/kernel/random/boot_id").readText().trim()
}.getOrDefault("")
