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
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.text.isNotBlank

object ShellExecutionManager {
    private const val TAG = "ShellExecutionManager"
    private const val STREAM_POLL_INTERVAL_MS = 150L
    private const val STREAM_HEARTBEAT_MS = 1_000L

    sealed class EnsureBinaryResult {
        data class Skipped(val selection: BinaryDeployer.KernelSelection) : EnsureBinaryResult()
        data class Deployed(val selection: BinaryDeployer.KernelSelection) : EnsureBinaryResult()
        data class Error(val message: String) : EnsureBinaryResult()
    }

    sealed class StreamEvent {
        data class Line(val text: String) : StreamEvent()
        data class Finished(val exitCode: Int) : StreamEvent()
        data class Failed(val message: String) : StreamEvent()
        data object Heartbeat : StreamEvent()
    }

    private suspend fun ensureUserService(): Boolean {
        if (!ShizukuManager.isShizukuAvailable() || !ShizukuManager.hasPermission()) return false
        if (!ShizukuManager.isUserServiceBound()) {
            ShizukuManager.bindUserService()
            var retries = 15
            while (!ShizukuManager.isUserServiceBound() && retries > 0) {
                delay(200)
                retries--
            }
        }
        return ShizukuManager.isUserServiceBound()
    }

    suspend fun ensureBinaryDeployed(context: Context): EnsureBinaryResult = withContext(Dispatchers.IO) {
        if (Priv.pick(context) == null) {
            return@withContext EnsureBinaryResult.Error("Shizuku shell backend is not answering.")
        }
        when (val result = BinaryDeployer.prepareBinary(context)) {
            is BinaryDeployer.PrepareResult.Success -> {
                if (result.deployed) {
                    EnsureBinaryResult.Deployed(result.selection)
                } else {
                    EnsureBinaryResult.Skipped(result.selection)
                }
            }
            is BinaryDeployer.PrepareResult.Error -> EnsureBinaryResult.Error(result.message)
        }
    }

    suspend fun fetchDetachedLogLines(context: Context, logPath: String): List<String>? =
        withContext(Dispatchers.IO) {
            val result = withTimeoutOrNull(5_000) {
                Priv.exec(context, "tail -n 300 $logPath 2>/dev/null")
            } ?: return@withContext null
            if (result.contains("EXIT_CODE:-1")) return@withContext null
            val output = if (result.contains("EXIT_CODE:")) {
                result.substringBeforeLast("EXIT_CODE:")
            } else {
                result
            }
            output.lines().filter { it.isNotBlank() }
        }

    suspend fun fetchDetachedLogLinesSince(
        context: Context,
        logPath: String,
        alreadySeen: Int
    ): Pair<Int, List<String>>? = withContext(Dispatchers.IO) {
        val all = fetchDetachedLogLines(context, logPath) ?: return@withContext null
        val from = alreadySeen.coerceIn(0, all.size)
        all.size to all.subList(from, all.size)
    }

    fun streamCommand(sessionId: String, command: String): Flow<StreamEvent> = channelFlow {
        if (!ensureUserService()) {
            send(StreamEvent.Failed("Shizuku UserService is not bound."))
            return@channelFlow
        }
        val service = ShizukuManager.userService
        if (service == null) {
            send(StreamEvent.Failed("Shizuku UserService is not bound."))
            return@channelFlow
        }
        val started = runCatching { service.startProcess(sessionId, command) }
            .onFailure { ShizukuManager.clearStaleUserService() }
            .getOrDefault(false)
        if (!started) {
            send(StreamEvent.Failed("Failed to start shell process."))
            return@channelFlow
        }
        try {
        var lastOutputNanos = System.nanoTime()
        while (true) {
            val chunk = runCatching { service.readProcessOutput(sessionId) }.getOrDefault("")
            if (chunk.isNotEmpty()) {
                lastOutputNanos = System.nanoTime()
                chunk.lines().forEach { line -> if (line.isNotBlank()) send(StreamEvent.Line(line)) }
            }
            val running = runCatching { service.isProcessRunning(sessionId) }.getOrDefault(false)
            if (!running) {
                val tail = runCatching { service.readProcessOutput(sessionId) }.getOrDefault("")
                if (tail.isNotEmpty()) {
                    tail.lines().forEach { line -> if (line.isNotBlank()) send(StreamEvent.Line(line)) }
                }
                val exitCode = runCatching { service.getProcessExitCode(sessionId) }.getOrDefault(-1)
                send(StreamEvent.Finished(exitCode))
                return@channelFlow
            }
            val now = System.nanoTime()
            if (now - lastOutputNanos >= STREAM_HEARTBEAT_MS * 1_000_000L) {
                lastOutputNanos = now
                send(StreamEvent.Heartbeat)
            }
            delay(STREAM_POLL_INTERVAL_MS)
        }
        } catch (e: CancellationException) {
            runCatching { service.killProcess(sessionId) }
            throw e
        }
    }.flowOn(Dispatchers.IO)

    suspend fun killSession(sessionId: String) = withContext(Dispatchers.IO) {
        val service = ShizukuManager.userService ?: return@withContext
        runCatching { service.killProcess(sessionId) }
            .onFailure { Log.e(TAG, "Failed to kill session $sessionId", it) }
    }

    private suspend fun ProducerScope<String>.prepare(context: Context): BinaryDeployer.KernelSelection? {
        send("[PREPARE] Detecting kernel version via Shizuku...")
        return when (val result = BinaryDeployer.prepareBinary(context)) {
            is BinaryDeployer.PrepareResult.Success -> {
                val selection = result.selection
                send("[PREPARE] Kernel: ${selection.kernelRelease}")
                send("[PREPARE] Profile: ${selection.profileLabel}")
                send(
                    "[PREPARE] " + if (result.deployed) {
                        "Deployed assets/${selection.assetName} -> ${selection.destPath} (checksum verified)"
                    } else {
                        "Binary unchanged at ${selection.destPath} (checksum verified)"
                    }
                )
                selection
            }
            is BinaryDeployer.PrepareResult.Error -> {
                send("[ERROR] Failed to deploy binary: ${result.message}")
                null
            }
        }
    }

    /** Skips the slow su probe when no KernelSU module is loaded. */
    suspend fun kernelSuModuleLoaded(context: Context): Boolean {
        if (Priv.pick(context) == null) return false
        return runCatching {
            withTimeoutOrNull(3_000) {
                Priv.exec(context, "grep -q '^kernelsu ' /proc/modules 2>/dev/null")
            }?.contains("EXIT_CODE:0") ?: false
        }.getOrDefault(false)
    }

    suspend fun checkSuWorks(context: Context): Boolean {
        if (Priv.pick(context) == null) return false
        if (!kernelSuModuleLoaded(context)) return false
        return try {
            withTimeoutOrNull(5_000) {
                Priv.exec(context, "timeout 3 su -c id 2>/dev/null").contains("uid=0(")
            } ?: false
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            false
        }
    }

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

    /** Wipe the hidden workdir (binary, stage script, logs, prefs). */
    suspend fun cleanupWorkdir(context: Context) {
        // Keep the log while a parked exploit still needs it for attach.
        if (findRunningDetachedExploit(context) != null) return
        // Wait briefly for the user service to bind on cold start.
        var attempts = 0
        while (Priv.pick(context) == null && attempts < 10) {
            delay(300)
            attempts++
        }
        if (Priv.pick(context) == null) return
        if (findRunningDetachedExploit(context) != null) return
        withTimeoutOrNull(5_000) {
            Priv.exec(
                context,
                "rm -rf /data/local/tmp/.rr /data/local/tmp/realroot /data/local/tmp/realroot_stage.sh " +
                    "/data/local/tmp/realroot_preferred_pkg /data/local/tmp/realroot_fake*.log " +
                    "/data/local/tmp/timer_last.log /data/local/tmp/libksud.so 2>/dev/null; true"
            )
        }
    }

    suspend fun findRunningDetachedExploit(context: Context): String? {
        if (Priv.pick(context) == null) return null
        val result = withTimeoutOrNull(5_000) {
            Priv.exec(context, "pgrep -f '^/data/local/tmp/(\\.rr/|realroot)realroot fake$' 2>/dev/null | head -1")
        } ?: return null
        return result.lineSequence().map { it.trim() }.firstOrNull { it.matches(Regex("[0-9]+")) }
    }

    suspend fun detachedLogPathForPid(context: Context, pid: String): String? {
        if (Priv.pick(context) == null) return null
        val result = withTimeoutOrNull(5_000) {
            Priv.exec(context, "grep -l '^=== start pid=$pid ' /data/local/tmp/.rr/fake*.log /data/local/tmp/realroot_fake*.log 2>/dev/null | head -1")
        } ?: return null
        return result.lineSequence().map { it.trim() }.firstOrNull { path ->
            path.endsWith(".log") &&
                (path.startsWith("/data/local/tmp/.rr/fake") ||
                    path.startsWith("/data/local/tmp/realroot_fake"))
        }
    }

    suspend fun detachedExploitPidStillRunning(context: Context, pid: String): Boolean {
        if (Priv.pick(context) == null) return false
        return withTimeoutOrNull(5_000) {
            Priv.exec(context, "kill -0 $pid 2>/dev/null")
        }?.contains("EXIT_CODE:0") ?: false
    }

    fun runSingleCommand(context: Context, arg: String): Flow<String> = channelFlow {
        if (!Priv.isShellReady(context)) {
            send("[ERROR] No working Shizuku shell backend.")
            return@channelFlow
        }
        val selection = prepare(context) ?: return@channelFlow
        streamCommand("diag-$arg", "${selection.destPath} $arg").collect { event ->
            when (event) {
                is StreamEvent.Line -> send(event.text)
                is StreamEvent.Failed -> send("[ERROR] ${event.message}")
                is StreamEvent.Finished -> send("[PROCESS ENDED] Exit code: ${event.exitCode}")
                is StreamEvent.Heartbeat -> Unit
            }
        }
    }.flowOn(Dispatchers.IO)
}
