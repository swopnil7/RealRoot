package com.swopnil7.realroot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Auto-root on boot state. Repeated interrupted attempts across distinct boots
 * disarm Auto-root; duplicate BOOT_COMPLETED broadcasts share a boot_id.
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
                .apply()
            clearRunLogs(context)
            return
        }
        edit.apply()
    }

    /** True when the boot-loop guard disarmed auto-root (distinct from a manual toggle-off). */
    fun isDisarmed(context: Context): Boolean =
        prefs(context).getBoolean(KEY_DISARMED, false)

    /** True when root was confirmed for this exact boot (ColorOS soft restarts reuse boot_id). */
    fun isRootedForBoot(context: Context, bootId: String?): Boolean {
        if (bootId.isNullOrBlank()) return false
        val bootState = context.getSharedPreferences("realroot_boot_state", Context.MODE_PRIVATE)
        return bootState.getString("fake_done_boot_id", null) == bootId &&
            !bootState.getString("fake_done_pkg", null).isNullOrBlank()
    }

    fun runningBootId(context: Context): String? =
        prefs(context).getString(KEY_RUNNING_BOOT_ID, null)

    fun isRunningForBoot(context: Context, bootId: String?): Boolean {
        if (!prefs(context).getBoolean(KEY_RUNNING, false)) return false
        val runningBoot = runningBootId(context)
        return bootId.isNullOrBlank() || runningBoot.isNullOrBlank() || runningBoot == bootId
    }

    /** Plain running flag. */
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

    /** Counts interrupted attempts across distinct boots and disarms after repeated ones. */
    fun recordInterruptedPreviousBootIfNeeded(context: Context, currentBootId: String?): Boolean {
        val p = prefs(context)
        if (!p.getBoolean(KEY_RUNNING, false)) return false
        val runningBoot = p.getString(KEY_RUNNING_BOOT_ID, null)
        if (currentBootId.isNullOrBlank() || runningBoot.isNullOrBlank() || runningBoot == currentBootId) {
            return false
        }
        if (p.getString(KEY_SUSPECT_BOOT_ID, null) == runningBoot) {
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
        clearRunLogs(context)
    }

    /** Starts a fresh auto-root run log and drops logs from earlier runs. */
    fun beginRunLog(context: Context, runId: String) {
        val dir = File(context.filesDir, "runlogs")
        runCatching { dir.listFiles()?.forEach { it.delete() } }
        dir.mkdirs()
        prefs(context).edit().putString(KEY_RUN_LOG_RUN_ID, runId).apply()
    }

    fun appendRunLog(context: Context, runId: String, line: String) {
        val dir = File(context.filesDir, "runlogs").apply { mkdirs() }
        val file = File(dir, "$runId.log")
        runCatching { file.appendText("$line\n") }
    }

    fun readRunLog(context: Context, runId: String): List<String> {
        val file = File(File(context.filesDir, "runlogs"), "$runId.log")
        if (!file.exists()) return emptyList()
        return runCatching { file.readLines().filter { it.isNotBlank() } }.getOrDefault(emptyList())
    }

    fun lastRunLogRunId(context: Context): String? =
        prefs(context).getString(KEY_RUN_LOG_RUN_ID, null)

    fun clearRunLogs(context: Context) {
        val dir = File(context.filesDir, "runlogs")
        runCatching { dir.listFiles()?.forEach { it.delete() } }
        prefs(context).edit().remove(KEY_RUN_LOG_RUN_ID).apply()
    }

    private const val MAX_SUSPECT_BOOT_COUNT = 3
}

/** Append-only boot-attempt log (files/bootlog.txt), surfaced in the app log on launch. */
object BootLog {
    private fun file(context: Context) = File(context.filesDir, "bootlog.txt")

    fun append(context: Context, msg: String) {
        runCatching {
            val stamp = SimpleDateFormat("MM-dd HH:mm:ss", Locale.US).format(Date())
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

    fun clear(context: Context) {
        runCatching { file(context).writeText("") }
    }
}

/** Starts the auto-root flow after boot when the switch is enabled. */
class AutoRootBootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED &&
            intent.action != "android.intent.action.QUICKBOOT_POWERON"
        ) return

        if (!BootPrefs.isEnabled(context)) {
            BootPrefs.clearRunning(context)
            BootLog.clear(context)
            BootPrefs.clearRunLogs(context)
            return
        }

        val bootId = readBootIdBlocking(context)
        BootLog.append(context, "receiver fired action=$intent.action enabled=true running=${BootPrefs.isRunning(context)} boot_id=$bootId")
        val disarmedNow = BootPrefs.recordInterruptedPreviousBootIfNeeded(context, bootId)
        if (disarmedNow) {
            BootLog.append(context, "repeated interrupted auto-root boots -> disarmed (boot-loop guard)")
            return
        }
        if (BootPrefs.isRunningForBoot(context, bootId)) {
            BootLog.append(context, "auto-root already running for this boot; ignoring duplicate broadcast")
            return
        }
        if (BootPrefs.isRootedForBoot(context, bootId)) {
            BootLog.append(context, "root already active for this boot; skipping auto-root (soft restart)")
            BootPrefs.clearRunning(context, bootId)
            return
        }

        BootPrefs.setRunning(context, true, bootId)
        // Prefer the watchdog service; it retries until Shizuku appears.
        val serviceStarted = runCatching {
            AutostartService.start(context)
            BootLog.append(context, "watchdog service started")
            true
        }.onFailure {
            BootLog.append(context, "watchdog service start FAILED: $it")
        }.getOrDefault(false)

        if (!serviceStarted) {
            // Fallback launch; the running flag lets a later manual open resume.
            val launch = Intent(context, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                putExtra(MainActivity.EXTRA_AUTO_ROOT, true)
            }
            runCatching { context.startActivity(launch) }
                .onSuccess { BootLog.append(context, "activity launch requested (fallback)") }
                .onFailure {
                    BootLog.append(context, "activity launch FAILED: $it (running flag cleared)")
                    BootPrefs.clearRunning(context, bootId)
                }
        }
    }
}

private fun readBootIdBlocking(context: Context): String = runCatching {
    File("/proc/sys/kernel/random/boot_id").readText().trim()
}.getOrDefault("")
