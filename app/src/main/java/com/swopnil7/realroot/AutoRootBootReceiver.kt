package com.swopnil7.realroot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * Persisted state for the "Auto-root on boot" switch.
 *
 * Limitations (by design): the Shizuku server does not survive a reboot
 * and cannot restart itself, so after boot the user still has to start
 * Shizuku once. RealRoot then notices the binder,
 * runs the one-tap flow automatically, and clears the running flag.
 * If a previous automatic attempt never finished (e.g. the device
 * rebooted mid-run), the receiver disarms the feature instead of
 * risking a boot loop: same guard as Shark-en's receiver.
 */
object BootPrefs {
    private const val FILE = "realroot_auto_root"
    const val KEY_ENABLED = "auto_root_on_boot"
    const val KEY_RUNNING = "auto_root_in_progress"
    const val KEY_DISARMED = "auto_root_disarmed"

    private fun prefs(context: Context) =
        context.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    fun isEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, value: Boolean) {
        prefs(context).edit()
            .putBoolean(KEY_ENABLED, value)
            .putBoolean(KEY_DISARMED, false)
            .apply()
    }

    /** True when the boot-loop guard disarmed auto-root (distinct from a manual toggle-off). */
    fun isDisarmed(context: Context): Boolean =
        prefs(context).getBoolean(KEY_DISARMED, false)

    fun isRunning(context: Context): Boolean =
        prefs(context).getBoolean(KEY_RUNNING, false)

    fun setRunning(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_RUNNING, value).apply()
    }

    fun disarm(context: Context) {
        prefs(context).edit()
            .putBoolean(KEY_ENABLED, false)
            .putBoolean(KEY_RUNNING, false)
            .putBoolean(KEY_DISARMED, true)
            .apply()
    }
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

        BootLog.append(context, "receiver fired action=$intent.action enabled=${BootPrefs.isEnabled(context)} running=${BootPrefs.isRunning(context)}")
        if (!BootPrefs.isEnabled(context)) return

        if (BootPrefs.isRunning(context)) {
            BootPrefs.disarm(context)
            BootLog.append(context, "previous attempt never finished -> disarmed (boot-loop guard)")
            Log.w(TAG, "Previous auto-root attempt never finished; disabled")
            return
        }

        BootPrefs.setRunning(context, true)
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
                    BootPrefs.setRunning(context, false)
                    Log.w(TAG, "Could not start auto root: $it")
                }
        }
    }

    private companion object {
        const val TAG = "RealRootAutoRoot"
    }
}
