package com.swopnil7.realroot.shizuku

import android.content.Context
import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.ProducerScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.text.isNotBlank

/**
 * Shell Execution Manager for running Shizuku process commands.
 *
 * A single multi-profile binary (realroot) is deployed for every supported
 * kernel and auto-selects its profile from `uname -r` at startup:
 *   6.1.141 (build 1200), 6.1.157 (build 1310), 6.1.157 (build 1320),
 *   6.1.157 gb97151f644be (Realme GT6 RMX3851 build 1310),
 *   6.1.157 gfa18a61ca1b1 (Realme GT6 RMX3851 Android 17 build 17.0.1.200, derived + survey cross-checked),
 *   6.1.157 ga6a5f9ef684f (Realme P3 Pro RMX5032 build 1310),
 *   6.1.157 g27a80b5f4580 (Realme P4 RMX5110 build 1300, Android 16),
 *   6.1.157 g8efbdb60faf9 (Realme P3 RMX5070 build 1310),
 *   6.1.157 gb2e0d6cd47c6 (Realme P3 Ultra build 1310, Android 16)
 */
object ShellExecutionManager {
    private const val TAG = "ShellExecutionManager"

    private fun targetCommand(path: String) = "$path target"

    private fun fakeDetachedCommand(path: String, envPrefix: String = "") =
        "${envPrefix}setsid nohup $path fake > /data/local/tmp/realroot_fake.log 2>&1 < /dev/null & sleep 2"

    private fun singleCommand(path: String, arg: String, envPrefix: String = "") = "${envPrefix}$path $arg"

    /**
     * Executes a given shell command via ShizukuManager.newProcess.
     * Streams stdout and stderr line-by-line and returns the exit code.
     */
    private suspend fun ProducerScope<String>.executeCommand(
        context: Context,
        command: String,
        logLabel: String = "EXEC"
    ): Int {
        send("[$logLabel] $command")

        return try {
            val result = Priv.exec(context, command)

            val output = if (result.contains("EXIT_CODE:")) {
                result.substringBeforeLast("EXIT_CODE:")
            } else {
                result
            }

            val exitCode = if (result.contains("EXIT_CODE:")) {
                result.substringAfterLast("EXIT_CODE:").trim().toIntOrNull() ?: -1
            } else -1

            output.lines().forEach { line ->
                if (line.isNotBlank()) send("[STDOUT/STDERR] $line")
            }

            send("[PROCESS ENDED] Exit code: $exitCode")
            exitCode
        } catch (e: Exception) {
            send("[ERROR] ${e.message}")
            -1
        }
    }

    /**
     * Detects the kernel, deploys the matching asset, and prints the
     * selection so it is visible in the on-screen log.
     */
    private suspend fun ProducerScope<String>.prepare(
        context: Context
    ): BinaryDeployer.KernelSelection? {
        send("[PREPARE] Detecting kernel version via Shizuku...")
        return when (val result = BinaryDeployer.prepareBinary(context)) {
            is BinaryDeployer.PrepareResult.Success -> {
                val selection = result.selection
                send("[PREPARE] Kernel: ${selection.kernelRelease}")
                send("[PREPARE] Profile: ${selection.profileLabel}")
                send(
                    "[PREPARE] Deployed assets/${selection.assetName} -> " +
                        "${selection.destPath} (chmod 755)"
                )
                selection
            }
            is BinaryDeployer.PrepareResult.Error -> {
                send("[ERROR] Failed to deploy binary: ${result.message}")
                null
            }
        }
    }

    /**
     * Prepare Action:
     * Detects the kernel, deploys the matching binary, then runs `<binary> target`.
     * Streams stdout/stderr and status logs.
     */
    fun prepareBinaryAndRunTarget(context: Context): Flow<String> = channelFlow {
        if (Priv.pick(context) == null) {
            send("[ERROR] No privileged backend (start the Shizuku server and grant RealRoot permission).")
            return@channelFlow
        }

        val selection = prepare(context) ?: return@channelFlow
        executeCommand(context, targetCommand(selection.destPath), logLabel = "TARGET EXEC")
    }.flowOn(Dispatchers.IO)

    /**
     * Start Action:
     * Detects the kernel, deploys the matching binary, and runs `<binary> fake`.
     * - If [isDetached] is true: runs via `nohup ... &` in the background.
     * - If [isDetached] is false: runs directly attached so live stdout/stderr streams to the terminal console!
     */
    /**
     * [knownBase]/[knownSlide] are hex strings ("0x…") persisted from a
     * previous successful run in the same kernel boot. The KASLR slide and
     * direct-map base don't change within a boot, so supplying them lets
     * the binary skip trace calibration, which fails on re-runs once the
     * timer slab cache is warm.
     */
    fun runStartFake(
        context: Context,
        isDetached: Boolean,
        knownBase: String? = null,
        knownSlide: String? = null
    ): Flow<String> = channelFlow {
        if (Priv.pick(context) == null) {
            send("[ERROR] No privileged backend (start the Shizuku server and grant RealRoot permission).")
            return@channelFlow
        }

        val envPrefix = buildString {
            if (!knownBase.isNullOrBlank()) append("FPS_KNOWN_BASE=$knownBase ")
            if (!knownSlide.isNullOrBlank()) append("FPS_KNOWN_SLIDE=$knownSlide ")
        }

        val selection = prepare(context) ?: return@channelFlow
        // Drop any stale log from a previous boot/run so verification
        // cannot false-positive on an old KSU_LOADED marker.
        executeCommand(context, "rm -f /data/local/tmp/realroot_fake.log", logLabel = "PREP")
        if (isDetached) {
            try {
                val exitCode = executeCommand(
                    context,
                    fakeDetachedCommand(selection.destPath, envPrefix),
                    logLabel = "EXEC DETACHED"
                )
                send(
                    "[DETACHED LAUNCHED] Shell exited with code $exitCode. " +
                        "Detached process running in background (/data/local/tmp/realroot_fake.log)."
                )
                delay(500)
                readLogFileInternal(context, this)
            } catch (e: Exception) {
                Log.e(TAG, "Error executing start fake detached command", e)
                send("[ERROR] Exception: ${e.message}")
            }
        } else {
            send("[ATTACHED EXEC] Running ${selection.destPath} fake live...")
            executeCommand(context, singleCommand(selection.destPath, "fake", envPrefix), logLabel = "FAKE EXEC")
        }
    }.flowOn(Dispatchers.IO)

    /**
     * Legacy helper kept for backward compatibility.
     */
    fun runStartFakeDetached(context: Context): Flow<String> = runStartFake(context, isDetached = true)

    /**
     * Reads and streams the current contents of `/data/local/tmp/realroot_fake.log`.
     */
    fun readDetachedLog(context: Context): Flow<String> = channelFlow {
        readLogFileInternal(context, this)
    }.flowOn(Dispatchers.IO)

    /** Raw contents of the detached fake log ("" when unavailable). */
    suspend fun readDetachedLogText(context: Context): String {
        return try {
            val result = Priv.exec(context, "cat /data/local/tmp/realroot_fake.log")
            if (result.contains("EXIT_CODE:")) {
                result.substringBeforeLast("EXIT_CODE:").trim()
            } else {
                result.trim()
            }
        } catch (e: Exception) {
            ""
        }
    }

    /**
     * True when `su -c id` through the privileged backend reports uid 0.
     *
     * Bounded two ways so a slow or hung su during ksud init can never
     * wedge the caller (or the UserService binder thread parked in
     * waitFor): shell-side `timeout 4` where toybox provides it, plus a
     * coroutine timeout as backstop. Falls back to a plain `su -c id`
     * when the timeout wrapper is unavailable.
     */
    suspend fun checkSuWorks(context: Context): Boolean {
        return try {
            val bounded = withTimeoutOrNull(6_000) {
                Priv.exec(context, "timeout 4 su -c id 2>/dev/null")
                    .contains("uid=0(")
            }
            if (bounded == true) return true
            withTimeoutOrNull(6_000) {
                Priv.exec(context, "su -c id 2>/dev/null").contains("uid=0(")
            } ?: false
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Polls [checkSuWorks] until it passes or [timeoutMs] elapses.
     * [onAttempt] fires after each failed attempt (attempt is 1-based)
     * so callers can log progress without spamming the log tab.
     */
    suspend fun awaitSuWorks(
        context: Context,
        timeoutMs: Long = 120_000,
        intervalMs: Long = 2_000,
        onAttempt: suspend (attempt: Int, elapsedMs: Long) -> Unit = { _, _ -> }
    ): Boolean {
        val startNanos = System.nanoTime()
        var attempt = 0
        while (true) {
            attempt++
            if (checkSuWorks(context)) return true
            val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000
            onAttempt(attempt, elapsedMs)
            if (elapsedMs >= timeoutMs) return false
            delay(intervalMs)
        }
    }

    private suspend fun readLogFileInternal(context: Context, scope: ProducerScope<String>) {
        try {
            scope.send("[LOG READ] Fetching /data/local/tmp/realroot_fake.log...")
            val result = Priv.exec(context, "cat /data/local/tmp/realroot_fake.log")
            val output = if (result.contains("EXIT_CODE:")) {
                result.substringBeforeLast("EXIT_CODE:")
            } else {
                result
            }
            val lines = output.lines().filter { it.isNotBlank() }
            if (lines.isEmpty()) {
                scope.send("[LOG READ] File /data/local/tmp/realroot_fake.log is empty or not created yet.")
            } else {
                lines.forEach { line ->
                    scope.send("[BG LOG] $line")
                }
            }
        } catch (e: Exception) {
            scope.send("[ERROR] Failed to read log file: ${e.message}")
        }
    }

    /**
     * Runs `<selected binary> <arg>` via the Shizuku shell process.
     * Supports "target", "probe", "fake", etc.
     */
    fun runSingleCommand(context: Context, arg: String): Flow<String> = channelFlow {
        if (Priv.pick(context) == null) {
            send("[ERROR] No privileged backend (start the Shizuku server and grant RealRoot permission).")
            return@channelFlow
        }

        val selection = prepare(context) ?: return@channelFlow
        val command = singleCommand(selection.destPath, arg)
        try {
            executeCommand(context, command, logLabel = "SINGLE EXEC")
        } catch (e: Exception) {
            Log.e(TAG, "Error executing single command: $command", e)
            send("[ERROR] Exception: ${e.message}")
        }
    }.flowOn(Dispatchers.IO)
}
