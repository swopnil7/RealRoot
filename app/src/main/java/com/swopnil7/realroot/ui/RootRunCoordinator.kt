package com.swopnil7.realroot.ui

import android.content.Context
import com.swopnil7.realroot.BootPrefs
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.UUID

enum class RootRunSource { UI, SERVICE }

data class RootRunState(
    val runId: String? = null,
    val source: RootRunSource? = null,
    val step: RootStep = RootStep.IDLE,
    val failedStep: Int? = null,
    val lines: List<String> = emptyList(),
    val finished: Boolean = false
) {
    val isActive: Boolean get() = runId != null && !finished
}

/**
 * The only owner of an exploit run in this process.
 *
 * MainActivity and AutostartService previously each called RootController
 * independently. That allowed two detached exploits against the same
 * /data/local/tmp/realroot_fake.log and let one coroutine cancellation
 * abandon the other run while its shell-owned child continued. Every UI
 * or service request now attaches to this coordinator instead.
 */
object RootRunCoordinator {
    private val mutex = Mutex()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeJob: Job? = null

    private val _state = MutableStateFlow(RootRunState())
    val state: StateFlow<RootRunState> = _state.asStateFlow()

    suspend fun startOrAttach(
        context: Context,
        source: RootRunSource,
        kind: com.swopnil7.realroot.shizuku.ManagerKind,
        auto: Boolean,
        appendLog: suspend (String) -> Unit = {},
        onFinished: (RootStep) -> Unit = {}
    ): RootStep {
        val appContext = context.applicationContext
        val (job, runId, owner) = mutex.withLock {
            val current = _state.value
            if (current.isActive && activeJob?.isActive == true) {
                Triple(activeJob!!, current.runId!!, false)
            } else {
                val newRunId = UUID.randomUUID().toString().replace("-", "").take(12)
                val steps = MutableStateFlow(RootStep.PREFLIGHT)
                val failed = MutableStateFlow<Int?>(null)
                val info = MutableStateFlow<Pair<String, String>?>(null)
                val kinds = MutableStateFlow<Set<com.swopnil7.realroot.shizuku.ManagerKind>>(emptySet())
                val deployed = MutableStateFlow(false)
                _state.value = RootRunState(
                    runId = newRunId,
                    source = source,
                    step = RootStep.PREFLIGHT
                )
                val launched = scope.launch {
                    var result = RootStep.FAILED
                    try {
                        withContext(NonCancellable) {
                            appendCoordinatorLog(appContext, newRunId, if (auto) "auto-root started" else "one-tap root started")
                            result = RootController.runOneTap(
                                context = appContext,
                                kind = kind,
                                runId = newRunId,
                                log = { line ->
                                    appendCoordinatorLog(appContext, newRunId, line)
                                    appendLog(line)
                                },
                                onStep = { step ->
                                    steps.value = step
                                    _state.value = _state.value.copy(step = step, failedStep = failed.value)
                                },
                                onFailedStep = { index ->
                                    failed.value = index
                                    _state.value = _state.value.copy(failedStep = index)
                                },
                                onDeviceInfo = { kernel, profile -> info.value = kernel to profile },
                                onManagerKinds = { installed -> kinds.value = installed },
                                onDeployed = { deployed.value = true }
                            )
                        }
                        _state.value = _state.value.copy(
                            step = result,
                            failedStep = failed.value ?: if (result == RootStep.FAILED) 3 else null,
                            finished = true
                        )
                        if (result == RootStep.SUCCESS) {
                            BootPrefs.markAutoRootSucceeded(appContext)
                        }
                        withContext(NonCancellable) {
                            RootRunHistory.save(
                                context = appContext,
                                title = if (auto) "auto-root (boot)" else "one-tap root",
                                lines = _state.value.lines
                            )
                        }
                        onFinished(result)
                    } catch (e: CancellationException) {
                        _state.value = _state.value.copy(
                            step = RootStep.FAILED,
                            failedStep = 3,
                            finished = true
                        )
                        throw e
                    } catch (e: Exception) {
                        _state.value = _state.value.copy(
                            step = RootStep.FAILED,
                            failedStep = failed.value ?: 3,
                            finished = true
                        )
                        onFinished(RootStep.FAILED)
                    } finally {
                        if (auto) BootPrefs.clearRunningIfBoot(appContext, RootController.readBootIdBlocking(appContext))
                        // Leave no trace in /data/local/tmp: wipe binary,
                        // stage script, logs and prefs. The parked binary
                        // process itself is unaffected (already loaded).
                        withContext(NonCancellable) {
                            runCatching {
                                com.swopnil7.realroot.shizuku.ShellExecutionManager.cleanupWorkdir(appContext)
                            }
                        }
                    }
                }
                activeJob = launched
                Triple(launched, newRunId, true)
            }
        }

        if (!owner) {
            appendLog("[RUN] Attaching to active root run $runId.")
        }
        return try {
            job.join()
            _state.value.step
        } catch (e: CancellationException) {
            // A caller being cancelled must not cancel the shared exploit.
            // The service/UI creates this job under its own supervisor, so
            // this is only a defensive path.
            throw e
        }
    }

    fun clearLog(runId: String? = null) {
        if (runId == null || runId == _state.value.runId) {
            _state.updateLines(emptyList())
        }
    }

    internal fun appendCoordinatorLog(context: Context, runId: String, line: String) {
        val stamped = RootController.stampedLine(line)
        BootPrefs.appendRunLog(context, runId, stamped)
        _state.updateLines(_state.value.lines + stamped)
    }

    private fun MutableStateFlow<RootRunState>.updateLines(lines: List<String>) {
        value = value.copy(lines = lines.takeLast(MAX_LINES))
    }

    private const val MAX_LINES = 1000
}
