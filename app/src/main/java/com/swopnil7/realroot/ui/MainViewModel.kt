package com.swopnil7.realroot.ui

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.swopnil7.realroot.AutostartService
import com.swopnil7.realroot.BootLog
import com.swopnil7.realroot.BootPrefs
import com.swopnil7.realroot.shizuku.AntiRootGuard
import com.swopnil7.realroot.shizuku.BinaryDeployer
import com.swopnil7.realroot.shizuku.ManagerInstaller
import com.swopnil7.realroot.shizuku.ManagerKind
import com.swopnil7.realroot.shizuku.Priv
import com.swopnil7.realroot.shizuku.ShellExecutionManager
import com.swopnil7.realroot.shizuku.ShizukuManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.swopnil7.realroot.ui.theme.ThemeMode
import kotlinx.coroutines.CancellationException
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import rikka.shizuku.Shizuku
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class ShizukuPermissionStatus {
    GRANTED,
    DENIED,
    NOT_AVAILABLE
}

sealed class BinaryDeploymentStatus {
    object NotDeployed : BinaryDeploymentStatus()
    object Deploying : BinaryDeploymentStatus()
    object Deployed : BinaryDeploymentStatus()
    data class Error(val message: String) : BinaryDeploymentStatus()
}

enum class RootStep {
    IDLE, PREFLIGHT, MANAGER, RUNNING, VERIFYING, SUCCESS, FAILED, UNSUPPORTED
}

data class MainUiState(
    val shizukuPermissionState: ShizukuPermissionStatus = ShizukuPermissionStatus.NOT_AVAILABLE,
    val isUserServiceBound: Boolean = false,
    val binaryDeploymentState: BinaryDeploymentStatus = BinaryDeploymentStatus.NotDeployed,
    val isExecuting: Boolean = false,
    val logs: List<String> = emptyList(),
    val kernelRelease: String = "unknown",
    val selectedProfile: String = "auto",
    val rootStep: RootStep = RootStep.IDLE,
    val managerInstalled: Boolean? = null,
    val autoRootEnabled: Boolean = false,
    val antiRootBypassEnabled: Boolean = true,
    val backendReady: Boolean = false,
    val backendLabel: String = "Shizuku",
    val shizukuInstalled: Boolean = false,
    val autoRootDisarmed: Boolean = false,
    val rooted: Boolean = false,
    val managerKind: ManagerKind = ManagerKind.STOCK,
    val installedKinds: Set<ManagerKind> = emptySet(),
    val progressFailedIndex: Int? = null,
)

private data class DeviceInfo(
    val kernelRelease: String = "unknown",
    val profile: String = "auto",
)

private data class ExtraUiState(
    val logs: List<String>,
    val info: DeviceInfo,
    val step: RootStep,
    val manager: Boolean?,
    val autoRoot: Boolean,
    val rooted: Boolean = false,
    val kind: ManagerKind = ManagerKind.STOCK,
    val installedKinds: Set<ManagerKind> = emptySet(),
    val failedStep: Int? = null,
    val disarmed: Boolean = false,
    val antiRootBypass: Boolean = true,
)

data class AvailableUpdateUi(
    val versionName: String,
    val releaseNotes: String,
    val apkUrl: String,
    val apkSizeBytes: Long,
    val releaseUrl: String,
)

sealed interface UpdateCheckState {
    data object Idle : UpdateCheckState
    data object Checking : UpdateCheckState
    data class UpToDate(val latest: String) : UpdateCheckState
    data class Available(val update: AvailableUpdateUi) : UpdateCheckState
    data class Downloading(val update: AvailableUpdateUi, val progress: Float?) : UpdateCheckState
    data class Downloaded(val update: AvailableUpdateUi, val installBlocked: Boolean) : UpdateCheckState
    data class Failed(val message: String) : UpdateCheckState
}

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val _shizukuInstalled = MutableStateFlow(false)
    val shizukuInstalled: StateFlow<Boolean> = _shizukuInstalled.asStateFlow()

    private val _autoRootDisarmed = MutableStateFlow(BootPrefs.isDisarmed(getApplication()))
    val autoRootDisarmed: StateFlow<Boolean> = _autoRootDisarmed.asStateFlow()

    private val _shizukuPermissionState = MutableStateFlow(ShizukuPermissionStatus.NOT_AVAILABLE)
    val shizukuPermissionState: StateFlow<ShizukuPermissionStatus> = _shizukuPermissionState.asStateFlow()

    private val _isUserServiceBound = MutableStateFlow(false)
    val isUserServiceBound: StateFlow<Boolean> = _isUserServiceBound.asStateFlow()

    private val _binaryDeploymentState = MutableStateFlow<BinaryDeploymentStatus>(BinaryDeploymentStatus.NotDeployed)
    val binaryDeploymentState: StateFlow<BinaryDeploymentStatus> = _binaryDeploymentState.asStateFlow()

    private val _isExecuting = MutableStateFlow(false)
    val isExecuting: StateFlow<Boolean> = _isExecuting.asStateFlow()

    init {
        viewModelScope.launch {
            RootRunCoordinator.state.collect { shared ->
                if (shared.runId != null) {
                    _isExecuting.value = shared.isActive
                    _rootStep.value = shared.step
                    _failedStep.value = shared.failedStep
                    _logs.value = shared.lines
                    if (shared.finished) {
                        _rooted.value = when (shared.step) {
                            RootStep.SUCCESS -> true
                            RootStep.FAILED, RootStep.UNSUPPORTED -> false
                            else -> _rooted.value
                        }
                    }
                }
            }
        }
    }

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs.asStateFlow()

    private val uiPrefs
        get() = getApplication<Application>().getSharedPreferences("realroot_ui", Context.MODE_PRIVATE)

    /** Last known values are restored so the cards are populated on the
     *  first frame; the background refresh corrects them moments later. */
    private val _deviceInfo = MutableStateFlow(DeviceInfo(
        kernelRelease = uiPrefs.getString("kernel", "unknown") ?: "unknown",
        profile = uiPrefs.getString("profile", "auto") ?: "auto"
    ))

    private fun setDeviceInfo(info: DeviceInfo) {
        _deviceInfo.value = info
        uiPrefs.edit()
            .putString("kernel", info.kernelRelease)
            .putString("profile", info.profile)
            .apply()
    }

    private val _rootStep = MutableStateFlow(RootStep.IDLE)
    val rootStep: StateFlow<RootStep> = _rootStep.asStateFlow()

    private val _managerInstalled = MutableStateFlow<Boolean?>(
        if (uiPrefs.contains("manager_installed")) uiPrefs.getBoolean("manager_installed", false) else null
    )

    private fun setManagerInstalled(value: Boolean?) {
        _managerInstalled.value = value
        if (value != null) uiPrefs.edit().putBoolean("manager_installed", value).apply()
    }
    val managerInstalled: StateFlow<Boolean?> = _managerInstalled.asStateFlow()

    private val _autoRootEnabled =
        MutableStateFlow(BootPrefs.isEnabled(getApplication()))
    val autoRootEnabled: StateFlow<Boolean> = _autoRootEnabled.asStateFlow()

    private val _antiRootBypassEnabled =
        MutableStateFlow(AntiRootGuard.isBypassEnabled(getApplication()))
    val antiRootBypassEnabled: StateFlow<Boolean> = _antiRootBypassEnabled.asStateFlow()

    private var autoRootHandled = false
    private var autoRootLaunchJob: Job? = null

    private val _installedKinds = MutableStateFlow<Set<ManagerKind>>(emptySet())
    private val _failedStep = MutableStateFlow<Int?>(null)

    private val _rooted = MutableStateFlow(false)
    val rooted: StateFlow<Boolean> = _rooted.asStateFlow()

    private val _managerKind = MutableStateFlow(loadManagerKind())
    val managerKind: StateFlow<ManagerKind> = _managerKind.asStateFlow()

    private fun loadManagerKind(): ManagerKind {
        val prefs = getApplication<Application>().getSharedPreferences("realroot_manager", Context.MODE_PRIVATE)
        val name = prefs.getString("kind", ManagerKind.STOCK.name)
        return runCatching { ManagerKind.valueOf(name ?: ManagerKind.STOCK.name) }
            .getOrDefault(ManagerKind.STOCK)
    }

    fun setManagerKind(kind: ManagerKind) {
        _managerKind.value = kind
        getApplication<Application>().getSharedPreferences("realroot_manager", Context.MODE_PRIVATE)
            .edit().putString("kind", kind.name).apply()
        addLog("Manager preference: ${kind.label} (${kind.packageName})")
    }

    /**
     * Single entry point for every manager-detection result: publishes the
     * installed set and moves the selection onto an installed manager
     * (first in priority order: KernelSU, KernelSU-Next, then forks)
     * whenever the stored preference isn't installed.
     */
    private fun syncInstalledKinds(kinds: Set<ManagerKind>) {
        _installedKinds.value = kinds
        setManagerInstalled(kinds.isNotEmpty())
        if (kinds.isNotEmpty() && _managerKind.value !in kinds) {
            setManagerKind(kinds.first())
        }
    }

    /**
     * Manager detection never needs a backend (PackageManager query), so it
     * works on first launch and after installing a manager while running.
     */
    fun refreshManagers() {
        viewModelScope.launch {
            syncInstalledKinds(ManagerInstaller.installedKinds(getApplication()))
        }
    }

    // ---- Appearance (persisted; applied by MainActivity) ----------------

    private val appearancePrefs
        get() = getApplication<Application>().getSharedPreferences("realroot_appearance", Context.MODE_PRIVATE)

    private val _themeMode = MutableStateFlow(
        runCatching {
            ThemeMode.valueOf(
                appearancePrefs.getString("theme_mode", ThemeMode.SYSTEM.name) ?: ThemeMode.SYSTEM.name
            )
        }.getOrDefault(ThemeMode.SYSTEM)
    )
    val themeMode: StateFlow<ThemeMode> = _themeMode.asStateFlow()

    fun setThemeMode(mode: ThemeMode) {
        _themeMode.value = mode
        appearancePrefs.edit().putString("theme_mode", mode.name).apply()
    }

    private val _dynamicColor = MutableStateFlow(appearancePrefs.getBoolean("dynamic_color", true))
    val dynamicColor: StateFlow<Boolean> = _dynamicColor.asStateFlow()

    fun setDynamicColor(enabled: Boolean) {
        _dynamicColor.value = enabled
        appearancePrefs.edit().putBoolean("dynamic_color", enabled).apply()
    }

    /** 0 = system default; otherwise force this refresh rate (Hz) while open. */
    private val _refreshRateHz = MutableStateFlow(appearancePrefs.getFloat("refresh_rate", 0f))
    val refreshRateHz: StateFlow<Float> = _refreshRateHz.asStateFlow()

    fun setRefreshRateHz(hz: Float) {
        _refreshRateHz.value = hz
        appearancePrefs.edit().putFloat("refresh_rate", hz).apply()
    }

    // ---- App updates (GitHub latest-release check) -------------------------

    private val _updateState = MutableStateFlow<UpdateCheckState>(UpdateCheckState.Idle)
    val updateState: StateFlow<UpdateCheckState> = _updateState.asStateFlow()

    private val _updateDialogVisible = MutableStateFlow(false)
    val updateDialogVisible: StateFlow<Boolean> = _updateDialogVisible.asStateFlow()

    private val updater = AppUpdater(getApplication())
    private var downloadedUpdateFile: java.io.File? = null

    fun checkForUpdates(manual: Boolean = true) {
        val current = _updateState.value
        if (current is UpdateCheckState.Checking || current is UpdateCheckState.Downloading) return
        // Any cached APK is stale once we re-check (installed, dismissed
        // in a previous process, or superseded) — wipe it up front.
        if (current !is UpdateCheckState.Downloaded) {
            updater.clearCachedUpdate()
            downloadedUpdateFile = null
        }
        viewModelScope.launch {
            _updateState.value = UpdateCheckState.Checking
            runCatching { updater.checkForUpdate(currentAppVersion()) }
                .onSuccess { available ->
                    if (available != null) {
                        val ui = AvailableUpdateUi(
                            versionName = available.versionName,
                            releaseNotes = available.releaseNotes,
                            apkUrl = available.apkUrl,
                            apkSizeBytes = available.apkSizeBytes,
                            releaseUrl = available.releaseUrl,
                        )
                        _updateState.value = UpdateCheckState.Available(ui)
                        if (manual || !isUpdateDismissed(ui.versionName)) {
                            _updateDialogVisible.value = true
                        }
                    } else {
                        _updateState.value = UpdateCheckState.UpToDate(currentAppVersion())
                    }
                }
                .onFailure {
                    _updateState.value = UpdateCheckState.Failed(it.message ?: "network error")
                }
        }
    }

    fun dismissUpdateDialog() {
        (_updateState.value as? UpdateCheckState.Available)?.update?.let { update ->
            uiPrefs.edit().putString("ignored_update", update.versionName).apply()
        }
        _updateDialogVisible.value = false
        if (_updateState.value is UpdateCheckState.Downloaded) {
            updater.deleteUpdateFiles(downloadedUpdateFile)
            downloadedUpdateFile = null
            _updateState.value = UpdateCheckState.Available(
                (_updateState.value as UpdateCheckState.Downloaded).update
            )
        }
    }

    fun onUpdateInstalled() {
        updater.deleteUpdateFiles(downloadedUpdateFile)
        downloadedUpdateFile = null
        _updateDialogVisible.value = false
    }

    fun downloadUpdate() {
        val update = (listOfNotNull(
            (_updateState.value as? UpdateCheckState.Available)?.update,
            (_updateState.value as? UpdateCheckState.Downloading)?.update,
            (_updateState.value as? UpdateCheckState.Downloaded)?.update,
        ).firstOrNull()) ?: return
        if (_updateState.value is UpdateCheckState.Downloading) return
        viewModelScope.launch {
            _updateState.value = UpdateCheckState.Downloading(update, null)
            runCatching {
                updater.downloadApk(
                    AvailableUpdate(update.versionName, update.releaseNotes, update.apkUrl, update.apkSizeBytes, update.releaseUrl)
                ) { progress ->
                    _updateState.value = UpdateCheckState.Downloading(update, progress)
                }
            }.onSuccess { file ->
                downloadedUpdateFile = file
                val blocked = !updater.canInstallPackages()
                _updateState.value = UpdateCheckState.Downloaded(update, blocked)
                _updateDialogVisible.value = true
                if (!blocked) updater.installApk(file)
            }.onFailure {
                _updateState.value = UpdateCheckState.Failed(it.message ?: "download failed")
            }
        }
    }

    fun installDownloadedUpdate() {
        val file = downloadedUpdateFile ?: return
        if (!updater.canInstallPackages()) {
            (_updateState.value as? UpdateCheckState.Downloaded)?.let { state ->
                _updateState.value = UpdateCheckState.Downloaded(state.update, installBlocked = true)
            }
            updater.openUnknownSourcesSettings()
            return
        }
        updater.installApk(file)
    }

    fun refreshInstallPermission() {
        val state = _updateState.value as? UpdateCheckState.Downloaded ?: return
        val blocked = !updater.canInstallPackages()
        if (blocked != state.installBlocked) {
            _updateState.value = UpdateCheckState.Downloaded(state.update, blocked)
        }
    }

    private fun isUpdateDismissed(version: String): Boolean =
        uiPrefs.getString("ignored_update", null) == version

    private fun currentAppVersion(): String = runCatching {
        getApplication<Application>().packageManager
            .getPackageInfo(getApplication<Application>().packageName, 0).versionName ?: "1.1"
    }.getOrDefault("1.1")

    fun refreshRooted() {
        if (_isExecuting.value || RootRunCoordinator.state.value.isActive) return
        viewModelScope.launch {
            val ready = Priv.isShellReady(getApplication())
            if (!ready) return@launch
            val nowRooted = ShellExecutionManager.checkSuWorks(getApplication())
            _rooted.value = nowRooted
            if (!nowRooted && _rootStep.value == RootStep.SUCCESS) {
                _rootStep.value = RootStep.IDLE
                _failedStep.value = null
            }
        }
    }

    val uiState: StateFlow<MainUiState> = combine(
        combine(shizukuPermissionState, isUserServiceBound, shizukuInstalled) { perm, bound, inst ->
            Triple(perm, bound, inst)
        },
        binaryDeploymentState,
        isExecuting,
        combine(
            combine(_installedKinds, _failedStep) { kinds, failed -> kinds to failed },
            combine(logs, _deviceInfo) { logList, info ->
                ExtraUiState(logList, info, RootStep.IDLE, null, false)
            },
            combine(
                combine(rootStep, managerInstalled, autoRootEnabled, rooted, managerKind) { step, manager, auto, isRooted, kind ->
                    listOf<Any?>(step, manager, auto, isRooted, kind)
                },
                combine(antiRootBypassEnabled, autoRootDisarmed) { bypass, disarmed -> bypass to disarmed }
            ) { parts, (bypass, disarmed) ->
                parts + listOf<Any?>(bypass, disarmed)
            }
        ) { (kinds, failed), extra, parts ->
            @Suppress("UNCHECKED_CAST")
            extra.copy(
                step = parts[0] as RootStep,
                manager = parts[1] as Boolean?,
                autoRoot = parts[2] as Boolean,
                rooted = parts[3] as Boolean,
                kind = parts[4] as ManagerKind,
                antiRootBypass = parts[5] as Boolean,
                installedKinds = kinds,
                failedStep = failed,
                disarmed = parts[6] as Boolean
            )
        }
    ) { (permState, boundState, installedState), deployState, executing, extra ->
        MainUiState(
            shizukuPermissionState = permState,
            isUserServiceBound = boundState,
            binaryDeploymentState = deployState,
            isExecuting = executing,
            logs = extra.logs,
            kernelRelease = extra.info.kernelRelease,
            selectedProfile = extra.info.profile,
            rootStep = extra.step,
            managerInstalled = extra.manager,
            autoRootEnabled = extra.autoRoot,
            antiRootBypassEnabled = extra.antiRootBypass,
            rooted = extra.rooted,
            managerKind = extra.kind,
            installedKinds = extra.installedKinds,
            progressFailedIndex = extra.failedStep,
            backendReady = permState == ShizukuPermissionStatus.GRANTED && boundState,
            backendLabel = if (permState == ShizukuPermissionStatus.GRANTED && boundState) "Shizuku" else "none",
            shizukuInstalled = installedState,
            autoRootDisarmed = extra.disarmed,
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = MainUiState()
    )

    private val timeFormatter = SimpleDateFormat("HH:mm:ss.SSS", Locale.getDefault())

    private val permissionResultListener = Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
        if (requestCode == ShizukuManager.REQUEST_CODE_SHIZUKU_PERMISSION) {
            if (grantResult == PackageManager.PERMISSION_GRANTED) {
                _shizukuPermissionState.value = ShizukuPermissionStatus.GRANTED
                addLog("Shizuku permission GRANTED")
                updateShizukuPermissionState()
            } else {
                _shizukuPermissionState.value = ShizukuPermissionStatus.DENIED
                _isUserServiceBound.value = false
                addLog("Shizuku permission DENIED")
            }
        }
    }

    private val binderReceivedListener = Shizuku.OnBinderReceivedListener {
        addLog("Shizuku binder received")
        updateShizukuPermissionState()
    }

    private val binderDeadListener = Shizuku.OnBinderDeadListener {
        _shizukuPermissionState.value = ShizukuPermissionStatus.NOT_AVAILABLE
        _isUserServiceBound.value = false
        addLog("Shizuku binder DEAD / Service stopped")
    }

    private val userServiceConnectionListener = object : ShizukuManager.UserServiceConnectionListener {
        override fun onUserServiceConnected() {
            _isUserServiceBound.value = true
            addLog("Shizuku UserService connected and bound.")
            checkBinaryStatus()
            viewModelScope.launch {
                AntiRootGuard.recoverIfNeeded(getApplication()) { addLog(it) }
            }
        }

        override fun onUserServiceDisconnected() {
            _isUserServiceBound.value = false
            addLog("Shizuku UserService disconnected.")
        }
    }

    init {
        ShizukuManager.addPermissionResultListener(permissionResultListener)
        ShizukuManager.addBinderReceivedListener(binderReceivedListener)
        ShizukuManager.addBinderDeadListener(binderDeadListener)
        ShizukuManager.addUserServiceConnectionListener(userServiceConnectionListener)
        updateShizukuPermissionState()
        refreshManagers()
        // Clear traces from any previous run/process on every launch.
        viewModelScope.launch { ShellExecutionManager.cleanupWorkdir(getApplication()) }
        viewModelScope.launch {
            AntiRootGuard.recoverIfNeeded(getApplication()) { addLog(it) }
        }
        checkForUpdates(manual = false)
        viewModelScope.launch {
            val app = getApplication<Application>()
            if (BootPrefs.isEnabled(app) || BootPrefs.isDisarmed(app)) {
                BootLog.drain(app).forEach { addLog("[BOOT] $it") }
                BootPrefs.lastRunLogRunId(app)?.let { runId ->
                    val lines = BootPrefs.readRunLog(app, runId)
                    if (lines.isNotEmpty() && _logs.value.isEmpty()) {
                        _logs.value = lines
                    }
                }
            } else {
                BootLog.clear(app)
            }
        }
    }

    fun updateShizukuPermissionState() {
        _shizukuInstalled.value = runCatching {
            getApplication<Application>().packageManager
                .getPackageInfo("moe.shizuku.privileged.api", 0)
            true
        }.getOrDefault(false)
        _autoRootDisarmed.value = BootPrefs.isDisarmed(getApplication())
        val newState = when {
            !ShizukuManager.isShizukuAvailable() -> ShizukuPermissionStatus.NOT_AVAILABLE
            ShizukuManager.hasPermission() -> ShizukuPermissionStatus.GRANTED
            else -> ShizukuPermissionStatus.DENIED
        }
        _shizukuPermissionState.value = newState
        if (newState == ShizukuPermissionStatus.GRANTED) {
            if (!ShizukuManager.isUserServiceBound()) {
                ShizukuManager.bindUserService()
            } else {
                _isUserServiceBound.value = true
                checkBinaryStatus()
            }
        } else {
            _isUserServiceBound.value = false
            _binaryDeploymentState.value = BinaryDeploymentStatus.NotDeployed
        }
    }

    fun checkBinaryStatus() {
        viewModelScope.launch {
            val backendReady = Priv.isShellReady(getApplication())
            val selection = if (backendReady) {
                BinaryDeployer.selectBinaryForDevice(getApplication())
            } else {
                null
            }
            if (selection != null) {
                setDeviceInfo(DeviceInfo(selection.kernelRelease, selection.profileLabel))
            }
            val kinds = ManagerInstaller.installedKinds(getApplication())
            syncInstalledKinds(kinds)
            val exists = if (backendReady && selection != null) {
                val expected = BinaryDeployer.expectedChecksum(getApplication(), selection)
                BinaryDeployer.isBinaryDeployed(getApplication(), selection.destPath, expected)
            } else {
                false
            }
            if (exists) {
                _binaryDeploymentState.value = BinaryDeploymentStatus.Deployed
            } else {
                _binaryDeploymentState.value = BinaryDeploymentStatus.NotDeployed
            }
            refreshRooted()
        }
    }

    fun checkPermissionAndRequest() {
        if (!ShizukuManager.isShizukuAvailable()) {
            _shizukuPermissionState.value = ShizukuPermissionStatus.NOT_AVAILABLE
            addLog("Shizuku service is not available or binder is dead.")
            return
        }

        if (ShizukuManager.hasPermission()) {
            _shizukuPermissionState.value = ShizukuPermissionStatus.GRANTED
            addLog("Shizuku permission already GRANTED.")
            checkBinaryStatus()
        } else {
            addLog("Requesting Shizuku permission...")
            ShizukuManager.requestPermission()
        }
    }

    /** Primary status action: request permission when the server runs,
     *  otherwise open Shizuku so the user can start it (no app can start
     *  the server itself). */
    fun startShizukuOrRequestPermission(context: Context = getApplication()) {
        if (ShizukuManager.isShizukuAvailable()) {
            checkPermissionAndRequest()
            return
        }
        _shizukuPermissionState.value = ShizukuPermissionStatus.NOT_AVAILABLE
        addLog("Shizuku server is stopped: opening Shizuku so you can start it.")
        val intent = context.packageManager.getLaunchIntentForPackage("moe.shizuku.privileged.api")
            ?: android.content.Intent(
                android.content.Intent.ACTION_VIEW,
                android.net.Uri.parse("https://play.google.com/store/apps/details?id=moe.shizuku.privileged.api")
            )
        runCatching { context.startActivity(intent) }
            .onFailure { addLog("[ERROR] Could not open Shizuku: ${it.message}") }
    }

    fun prepareBinaryAndRunTarget(context: Context = getApplication()) {
        if (_isExecuting.value || RootRunCoordinator.state.value.isActive) {
            addLog("[WARN] Process execution already in progress.")
            return
        }

        viewModelScope.launch {
            _isExecuting.value = true
            _binaryDeploymentState.value = BinaryDeploymentStatus.Deploying
            addLog("Triggered prepare binary and run target...")

            try {
                ShellExecutionManager.prepareBinaryAndRunTarget(context).collect { logLine ->
                    addLog(logLine)
                }
                BinaryDeployer.lastSelection?.let {
                    setDeviceInfo(DeviceInfo(it.kernelRelease, it.profileLabel))
                }
                checkBinaryStatus()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e("MainViewModel", "Error running prepare binary and target", e)
                addLog("[ERROR] Failed prepare and target execution: ${e.message}")
                _binaryDeploymentState.value = BinaryDeploymentStatus.Error(e.message ?: "Prepare failed")
            } finally {
                _isExecuting.value = false
            }
        }
    }

    fun runStartFake(context: Context = getApplication()) {
        if (_isExecuting.value || RootRunCoordinator.state.value.isActive) {
            addLog("[WARN] Process execution already in progress.")
            return
        }

        viewModelScope.launch {
            _isExecuting.value = true
            addLog("Triggered start fake process (live terminal)...")

            try {
                ShellExecutionManager.runStartFake(context, isDetached = false).collect { logLine ->
                    addLog(logLine)
                }
                BinaryDeployer.lastSelection?.let {
                    setDeviceInfo(DeviceInfo(it.kernelRelease, it.profileLabel))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e("MainViewModel", "Error running fake process", e)
                addLog("[ERROR] Failed to run fake process: ${e.message}")
            } finally {
                _isExecuting.value = false
            }
        }
    }

    fun runStartFakeDetached(context: Context = getApplication()) {
        runStartFake(context)
    }

    fun runSingleCommand(arg: String, context: Context = getApplication()) {
        if (_isExecuting.value || RootRunCoordinator.state.value.isActive) {
            addLog("[WARN] Process execution already in progress.")
            return
        }

        viewModelScope.launch {
            _isExecuting.value = true
            addLog("Triggered single command (auto-selected binary $arg)...")

            try {
                ShellExecutionManager.runSingleCommand(context, arg).collect { logLine ->
                    addLog(logLine)
                }
                BinaryDeployer.lastSelection?.let {
                    setDeviceInfo(DeviceInfo(it.kernelRelease, it.profileLabel))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e("MainViewModel", "Error running single command $arg", e)
                addLog("[ERROR] Failed to run command $arg: ${e.message}")
            } finally {
                _isExecuting.value = false
            }
        }
    }

    private fun stopPendingAutoRoot() {
        autoRootLaunchJob?.cancel()
        autoRootLaunchJob = null
        runCatching {
            getApplication<Application>().stopService(
                Intent(getApplication(), AutostartService::class.java)
            )
        }
    }

    fun setAutoRootEnabled(enabled: Boolean) {
        BootPrefs.setEnabled(getApplication(), enabled)
        _autoRootEnabled.value = enabled
        _autoRootDisarmed.value = false
        if (!enabled) {
            stopPendingAutoRoot()
            BootLog.clear(getApplication())
        }
        addLog("Auto-root on boot ${if (enabled) "ON: after reboot, start Shizuku once and RealRoot will run automatically" else "OFF"}")
    }

    fun setAntiRootBypassEnabled(enabled: Boolean) {
        AntiRootGuard.setBypassEnabled(getApplication(), enabled)
        _antiRootBypassEnabled.value = enabled
        addLog("AntiRoot dialog bypass ${if (enabled) "ON" else "OFF"}")
        if (!enabled) {
            viewModelScope.launch {
                AntiRootGuard.recoverIfNeeded(getApplication()) { addLog(it) }
            }
        }
    }

    /** Runs the one-tap root flow. */
    fun oneTapRoot(context: Context = getApplication(), auto: Boolean = false) {
        if (auto && !BootPrefs.isEnabled(getApplication())) {
            addLog("[AUTO] Auto-root disabled; not starting.")
            BootPrefs.clearRunning(context)
            return
        }
        if (_isExecuting.value || RootRunCoordinator.state.value.isActive) {
            addLog("[WARN] A root run is already active; attaching to it instead of starting another.")
            return
        }
        viewModelScope.launch {
            _isExecuting.value = true
            _failedStep.value = null
            val tag = if (auto) "auto-root" else "one-tap root"
            addLog("=== $tag started ===")
            try {
                val result = RootRunCoordinator.startOrAttach(
                    context = context,
                    source = if (auto) RootRunSource.SERVICE else RootRunSource.UI,
                    kind = _managerKind.value,
                    auto = auto,
                    appendLog = { line -> addLog(line) }
                )
                val shared = RootRunCoordinator.state.value
                _rootStep.value = shared.step
                _failedStep.value = shared.failedStep
                _logs.value = shared.lines
                if (result == RootStep.SUCCESS) {
                    _rooted.value = true
                    setManagerInstalled(true)
                } else if (result == RootStep.FAILED) {
                    _rooted.value = false
                }
            } catch (e: CancellationException) {
                // The shared run continues in RootRunCoordinator's scope.
                throw e
            } finally {
                _isExecuting.value = false
                if (auto) BootPrefs.clearRunning(context)
                checkBinaryStatus()
            }
        }
    }

    /** Waits for Shizuku after boot and runs the one-tap flow once. */
    fun handleAutoRootLaunch() {
        if (autoRootHandled) return
        autoRootHandled = true
        autoRootLaunchJob = viewModelScope.launch {
            if (!BootPrefs.isEnabled(getApplication())) {
                addLog("[AUTO] Auto-root is off; not waiting.")
                BootPrefs.clearRunning(getApplication())
                return@launch
            }
            addLog("[AUTO] Auto-root armed: waiting for Shizuku...")
            if (RootRunCoordinator.state.value.isActive) {
                addLog("[AUTO] A root run is already active; not starting another.")
                return@launch
            }
            repeat(120) {
                if (!BootPrefs.isEnabled(getApplication())) {
                    addLog("[AUTO] Auto-root disabled while waiting; stopping.")
                    BootPrefs.clearRunning(getApplication())
                    return@launch
                }
                updateShizukuPermissionState()
                val ready = _shizukuPermissionState.value == ShizukuPermissionStatus.GRANTED &&
                    _isUserServiceBound.value && Priv.isShellReady(getApplication())
                if (ready) {
                    if (ShellExecutionManager.checkSuWorks(getApplication())) {
                        addLog("[AUTO] Root already active this boot; skipping auto-root.")
                        BootPrefs.clearRunning(getApplication())
                        return@launch
                    }
                    if (!BootPrefs.isEnabled(getApplication())) {
                        addLog("[AUTO] Auto-root disabled; stopping before root.")
                        BootPrefs.clearRunning(getApplication())
                        return@launch
                    }
                    addLog("[AUTO] Backend ready: running one-tap root.")
                    oneTapRoot(auto = true)
                    return@launch
                }
                delay(5000)
            }
            addLog("[AUTO] Timed out waiting for Shizuku. Start the Shizuku server and tap Root now manually.")
            BootPrefs.clearRunning(getApplication())
        }
    }


    /**
     * Turns root off the only reliable way on this platform: unload the
     * KernelSU module (`ksud unload`, LKM only), restore SELinux
     * enforcing, then reboot the phone. A ksud unload alone is not
     * dependable: observed on device: first unload only soft-rebooted
     * userspace and the module survived (still rooted afterwards);
     * a second tap completed it and hard-rebooted the kernel. The
     * explicit reboot makes the outcome deterministic and also cleans
     * the parked exploit process, which a userspace soft-reboot cannot.
     * Root is off after the restart (the late-loaded module does not
     * survive a kernel reboot); this app process dies with the reboot,
     * so history is saved BEFORE issuing it.
     */
    fun turnOffRoot(context: Context = getApplication()) {
        if (_isExecuting.value || RootRunCoordinator.state.value.isActive) return
        viewModelScope.launch {
            _isExecuting.value = true
            try {
                addLog("[ROOT-OFF] Unloading KernelSU module, restoring enforcing, and rebooting: root will be off after the restart...")
                // Save history before rebooting: the process dies with the device.
                // Also clear the per-boot exploit lock (see RootController):
                // turning root off is what re-arms a same-boot re-root.
                context.getSharedPreferences("realroot_boot_state", Context.MODE_PRIVATE).edit()
                    .remove("fake_done_boot_id").remove("fake_done_pkg").apply()
                // Off means off: also disable Auto-root on boot, otherwise the
                // watchdog would simply re-root after this reboot. (Manual
                // Root now still works; re-enable the toggle any time.)
                BootPrefs.setEnabled(context, false)
                BootPrefs.clearRunning(context)
                _autoRootEnabled.value = false
                _autoRootDisarmed.value = false
                addLog("[ROOT-OFF] Auto-root on boot disabled — root stays off after the restart until you Root now again or re-enable it.")
                HistoryStore.save(context, "turn off root", _logs.value)
                val out = runCatching {
                    Priv.exec(
                        context,
                        "su -c 'setenforce 1; if [ -x /data/adb/ksud ]; then /data/adb/ksud unload; " +
                            "elif [ -x /data/adb/ksu/bin/ksud ]; then /data/adb/ksu/bin/ksud unload; fi; sync; reboot; echo __REBOOT_SENT__'"
                    )
                }.onFailure {
                    // Unload-triggered or our own reboot kills the backend
                    // mid-command: expected, and the desired outcome.
                    addLog("[ROOT-OFF] Device is rebooting: ${it.message}")
                }.getOrNull()
                if (out != null) {
                    addLog("[ROOT-OFF] " + out.replace("\n", " ").take(180))
                    if (out.contains("__REBOOT_SENT__")) {
                        addLog("[ROOT-OFF] Reboot issued: root will be off after the restart. Start Shizuku again after boot to root again.")
                    } else if (Priv.isShellReady(context)) {
                        addLog("[ROOT-OFF] Reboot command did not take effect: reboot the phone manually to finish turning root off.")
                        _rooted.value = ShellExecutionManager.checkSuWorks(context)
                    } else {
                        addLog("[ROOT-OFF] Backend stopped while rebooting; root state will be rechecked after the restart.")
                    }
                    runCatching { HistoryStore.save(context, "turn off root", _logs.value) }
                }
            } catch (e: Exception) {
                addLog("[ERROR] Turn off root failed: ${e.message}")
            } finally {
                _isExecuting.value = false
            }
        }
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }

    fun addLog(msg: String) {
        val timestamp = synchronized(timeFormatter) {
            timeFormatter.format(Date())
        }
        val entry = "[$timestamp] $msg"
        _logs.update { current -> current + entry }
    }

    override fun onCleared() {
        ShizukuManager.removePermissionResultListener(permissionResultListener)
        ShizukuManager.removeBinderReceivedListener(binderReceivedListener)
        ShizukuManager.removeBinderDeadListener(binderDeadListener)
        ShizukuManager.removeUserServiceConnectionListener(userServiceConnectionListener)
        ShizukuManager.unbindUserService()
    }
}
