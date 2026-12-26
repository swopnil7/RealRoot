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

    sealed class EnsureBinaryResult {
        data class Skipped(val selection: BinaryDeployer.KernelSelection) : EnsureBinaryResult()
        data class Deployed(val selection: BinaryDeployer.KernelSelection) : EnsureBinaryResult()
        data class Error(val message: String) : EnsureBinaryResult()
    }

    sealed class StreamEvent {
        data class Line(val text: String) : StreamEvent()
        data class Finished(val exitCode: Int) : StreamEvent()
        data class Failed(val message: String) : StreamEvent()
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
        // RootController already probed the shell once this run; do not
        // probe again here (each probe can cost seconds when unbound).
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

    /**
     * Launches the exploit detached without holding the launcher shell open.
     * Each one-tap run uses its own log, preventing stale markers and giving
     * verification an unambiguous source.
     */
    suspend fun launchDetachedFake(
        context: Context,
        destPath: String,
        runId: String,
        knownBase: String? = null,
        knownSlide: String? = null
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            if (!ensureUserService()) {
                return@withContext Result.failure(IllegalStateException("Shizuku UserService is not bound."))
            }
            val service = ShizukuManager.userService
                ?: return@withContext Result.failure(IllegalStateException("Shizuku UserService is not bound."))
            val logPath = detachedLogPath(runId)
            service.execCommand(": > $logPath")
            val envPrefix = buildString {
                if (!knownBase.isNullOrBlank()) append("FPS_KNOWN_BASE=$knownBase ")
                if (!knownSlide.isNullOrBlank()) append("FPS_KNOWN_SLIDE=$knownSlide ")
            }
            val command = "${envPrefix}nohup $destPath fake </dev/null >$logPath 2>&1 &"
            val started = runCatching { service.startProcess("realroot-launcher-$runId", command) }
                .getOrElse {
                    ShizukuManager.clearStaleUserService()
                    false
                }
            if (started) Result.success(logPath) else Result.failure(IllegalStateException("Failed to launch detached exploit."))
        } catch (e: Exception) {
            Log.e(TAG, "Error launching detached fake", e)
            ShizukuManager.clearStaleUserService()
            Result.failure(e)
        }
    }

    fun detachedLogPath(runId: String): String =
        "/data/local/tmp/.rr/fake_${runId}.log"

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

    suspend fun readDetachedLogText(context: Context, logPath: String = currentLogPath): String {
        return try {
            val result = withTimeoutOrNull(5_000) {
                Priv.exec(context, "tail -n 300 $logPath 2>/dev/null")
            } ?: return ""
            if (result.contains("EXIT_CODE:-1")) "" else {
                if (result.contains("EXIT_CODE:")) {
                    result.substringBeforeLast("EXIT_CODE:").trim()
                } else {
                    result.trim()
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            ""
        }
    }

    @Volatile
    var currentLogPath: String = "/data/local/tmp/.rr/fake.log"
        private set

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
        while (true) {
            val chunk = runCatching { service.readProcessOutput(sessionId) }.getOrDefault("")
            if (chunk.isNotEmpty()) {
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
            output.lines().forEach { line -> if (line.isNotBlank()) send("[STDOUT/STDERR] $line") }
            send("[PROCESS ENDED] Exit code: $exitCode")
            exitCode
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            send("[ERROR] ${e.message}")
            -1
        }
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

    fun prepareBinaryAndRunTarget(context: Context): Flow<String> = channelFlow {
        if (!Priv.isShellReady(context)) {
            send("[ERROR] No working Shizuku shell backend.")
            return@channelFlow
        }
        val selection = prepare(context) ?: return@channelFlow
        executeCommand(context, "${selection.destPath} target", logLabel = "TARGET EXEC")
    }.flowOn(Dispatchers.IO)

    /**
     * Compatibility path for the diagnostics screen. RootController uses
     * [launchDetachedFake] plus incremental polling instead of this older
     * blocking launcher.
     */
    fun runStartFake(
        context: Context,
        isDetached: Boolean,
        knownBase: String? = null,
        knownSlide: String? = null
    ): Flow<String> = channelFlow {
        if (!Priv.isShellReady(context)) {
            send("[ERROR] No working Shizuku shell backend.")
            return@channelFlow
        }
        val selection = prepare(context) ?: return@channelFlow
        if (!isDetached) {
            val envPrefix = buildString {
                if (!knownBase.isNullOrBlank()) append("FPS_KNOWN_BASE=$knownBase ")
                if (!knownSlide.isNullOrBlank()) append("FPS_KNOWN_SLIDE=$knownSlide ")
            }
            send("[ATTACHED EXEC] Running ${selection.destPath} fake live...")
            streamCommand("diag-fake", "${envPrefix}${selection.destPath} fake").collect { event ->
                when (event) {
                    is StreamEvent.Line -> send(event.text)
                    is StreamEvent.Failed -> send("[ERROR] ${event.message}")
                    is StreamEvent.Finished -> send("[PROCESS ENDED] Exit code: ${event.exitCode}")
                }
            }
            return@channelFlow
        }

        val runId = System.currentTimeMillis().toString()
        val launched = launchDetachedFake(context, selection.destPath, runId, knownBase, knownSlide)
        if (launched.isFailure) {
            send("[ERROR] ${launched.exceptionOrNull()?.message ?: "Detached launch failed"}")
            return@channelFlow
        }
        val logPath = launched.getOrThrow()
        currentLogPath = logPath
        send("[DETACHED LAUNCHED] Exploit running in background ($logPath).")
        delay(500)
        readLogFileInternal(context, logPath, this)
    }.flowOn(Dispatchers.IO)

    fun runStartFakeDetached(context: Context): Flow<String> =
        runStartFake(context, isDetached = true)

    fun readDetachedLog(context: Context, logPath: String = currentLogPath): Flow<String> = channelFlow {
        val target = if (logPath == "/data/local/tmp/.rr/fake.log" || logPath == "/data/local/tmp/realroot_fake.log") {
            listDetachedLogPaths(context).firstOrNull() ?: logPath
        } else {
            logPath
        }
        readLogFileInternal(context, target, this)
    }.flowOn(Dispatchers.IO)

    /**
     * Cheap module pre-filter: without a loaded KernelSU module `su`
     * cannot succeed, so skip the (slow, sometimes hanging) su probe.
     */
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
        // Never wipe while a previous exploit is still parked in this
        // boot: its log is the attach target for the next tap, and
        // deleting it strands the user with a misleading error.
        if (findRunningDetachedExploit(context) != null) return
        // On cold start the user service may not be bound yet; wait
        // briefly for it instead of silently leaving traces behind.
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
        return result.lineSequence().map { it.trim() }
            .firstOrNull { it.startsWith("/data/local/tmp/realroot_fake") && it.endsWith(".log") }
    }

    suspend fun listDetachedLogPaths(context: Context): List<String> {
        if (Priv.pick(context) == null) return emptyList()
        val result = withTimeoutOrNull(5_000) {
            Priv.exec(context, "ls -t /data/local/tmp/.rr/fake*.log /data/local/tmp/realroot_fake*.log 2>/dev/null")
        } ?: return emptyList()
        return result.lineSequence().map { it.trim() }
            .filter { it.startsWith("/data/local/tmp/realroot_fake") && it.endsWith(".log") }
            .toList()
    }

    suspend fun detachedExploitPidStillRunning(context: Context, pid: String): Boolean {
        if (Priv.pick(context) == null) return false
        return withTimeoutOrNull(5_000) {
            Priv.exec(context, "kill -0 $pid 2>/dev/null")
        }?.contains("EXIT_CODE:0") ?: false
    }

    private suspend fun readLogFileInternal(
        context: Context,
        logPath: String,
        scope: ProducerScope<String>
    ) {
        try {
            scope.send("[LOG READ] Fetching $logPath...")
            val result = Priv.exec(context, "cat $logPath 2>/dev/null")
            val output = if (result.contains("EXIT_CODE:")) {
                result.substringBeforeLast("EXIT_CODE:")
            } else {
                result
            }
            val lines = output.lines().filter { it.isNotBlank() }
            if (lines.isEmpty()) {
                scope.send("[LOG READ] File $logPath is empty or not created yet.")
            } else {
                lines.forEach { line -> scope.send("[BG LOG] $line") }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            scope.send("[ERROR] Failed to read log file: ${e.message}")
        }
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
            }
        }
    }.flowOn(Dispatchers.IO)
}
