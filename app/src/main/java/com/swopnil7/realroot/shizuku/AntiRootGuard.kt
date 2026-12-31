package com.swopnil7.realroot.shizuku

import android.content.Context
import android.os.Build
import android.util.Log
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * OPlus AntiRoot dialog bypass: disables com.oplus.exsystemservice during a run
 * and restores it in a finally block and on the next app start.
 */
object AntiRootGuard {
    private const val TAG = "AntiRootGuard"
    const val PACKAGE = "com.oplus.exsystemservice"
    private const val PREFS = "realroot_antiroot"
    private const val KEY_ENABLED = "bypass_enabled"
    private const val KEY_DISABLED_BY_US = "disabled_by_us"

    private val mutex = Mutex()

    /** True while this process is holding the package disabled for an active run. */
    @Volatile
    private var heldForRun = false

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun isBypassEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_ENABLED, true)

    fun setBypassEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_ENABLED, enabled).apply()
    }

    private fun isOPlusDevice(): Boolean {
        val brand = Build.BRAND.orEmpty().lowercase()
        val manufacturer = Build.MANUFACTURER.orEmpty().lowercase()
        return brand.contains("oppo") || brand.contains("realme") ||
            brand.contains("oneplus") || manufacturer.contains("oppo") ||
            manufacturer.contains("realme") || manufacturer.contains("oneplus")
    }

    private fun output(result: String): String =
        if (result.contains("EXIT_CODE:")) result.substringBeforeLast("EXIT_CODE:") else result

    private suspend fun isApplicable(context: Context): Boolean {
        if (!isOPlusDevice()) return false
        val out = output(Priv.exec(context, "pm path $PACKAGE 2>&1"))
        // `pm path` prints `package:/path`, not `package:<name>`.
        return out.lineSequence().any { it.trim().startsWith("package:/") }
    }

    private suspend fun restoreLocked(
        context: Context,
        log: suspend (String) -> Unit
    ): Boolean {
        if (!prefs(context).getBoolean(KEY_DISABLED_BY_US, false)) return true
        val out = output(
            Priv.exec(
                context,
                "pm enable --user 0 $PACKAGE >/dev/null 2>&1; " +
                    "if pm list packages -d 2>/dev/null | grep -q '^package:$PACKAGE$'; then " +
                    "echo __RR_STILL_DISABLED__; else echo __RR_ENABLED__; fi"
            )
        )
        return if (out.contains("__RR_ENABLED__")) {
            prefs(context).edit().putBoolean(KEY_DISABLED_BY_US, false).apply()
            log("[ANTIROOT] $PACKAGE re-enabled.")
            true
        } else {
            Log.w(TAG, "Could not re-enable $PACKAGE; will retry on next app start")
            log("[ANTIROOT] WARN: could not re-enable $PACKAGE yet; will retry on next app start.")
            false
        }
    }

    /** Disables the package for one run; returns true when it must be restored. */
    suspend fun disableForExploit(
        context: Context,
        log: suspend (String) -> Unit
    ): Boolean = mutex.withLock {
        if (!isBypassEnabled(context)) {
            log("[ANTIROOT] Bypass disabled in Developer options; skipping.")
            return@withLock false
        }
        if (!isOPlusDevice()) {
            return@withLock false
        }
        if (!isApplicable(context)) {
            log("[ANTIROOT] $PACKAGE not detected; skipping.")
            return@withLock false
        }
        restoreLocked(context, log)
        prefs(context).edit().putBoolean(KEY_DISABLED_BY_US, true).commit()
        val out = output(
            Priv.exec(
                context,
                "pm disable-user --user 0 $PACKAGE >/dev/null 2>&1; " +
                    "if pm list packages -d 2>/dev/null | grep -q '^package:$PACKAGE$'; then " +
                    "echo __RR_DISABLED__; else echo __RR_DISABLE_FAILED__; fi"
            )
        )
        if (out.contains("__RR_DISABLED__")) {
            heldForRun = true
            log("[ANTIROOT] $PACKAGE disabled for this run (AntiRoot dialog suppressed).")
            true
        } else {
            heldForRun = false
            prefs(context).edit().putBoolean(KEY_DISABLED_BY_US, false).apply()
            log("[ANTIROOT] WARN: could not disable $PACKAGE; continuing without bypass. The AntiRoot dialog may appear.")
            false
        }
    }

    suspend fun restore(
        context: Context,
        log: suspend (String) -> Unit = {}
    ): Boolean = mutex.withLock {
        heldForRun = false
        restoreLocked(context, log)
    }

    /** Re-enables the package if an interrupted run left it disabled. */
    suspend fun recoverIfNeeded(
        context: Context,
        log: suspend (String) -> Unit = {}
    ): Boolean = mutex.withLock {
        if (heldForRun) return@withLock false
        restoreLocked(context, log)
    }
}
