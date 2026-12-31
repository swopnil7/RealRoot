package com.swopnil7.realroot

import android.content.res.Configuration
import android.content.Intent
import android.hardware.display.DisplayManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.Display
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import com.swopnil7.realroot.ui.theme.ThemeMode
import com.swopnil7.realroot.ui.UpdateCheckState
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.TextButton
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.sp
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.launch
import com.swopnil7.realroot.ui.MainUiState
import com.swopnil7.realroot.ui.MainViewModel
import com.swopnil7.realroot.ui.ShizukuPermissionStatus
import com.swopnil7.realroot.ui.screens.AboutScreen
import com.swopnil7.realroot.ui.screens.HistoryScreen
import com.swopnil7.realroot.ui.screens.HomeScreen
import com.swopnil7.realroot.ui.screens.LogScreen
import com.swopnil7.realroot.ui.theme.RealRootTheme

private enum class AppDestination(
    val label: String,
    val icon: ImageVector
) {
    HOME("Home", Icons.Rounded.Home),
    LOG("Log", Icons.Rounded.Terminal),
    HISTORY("History", Icons.Rounded.History),
    ABOUT("About", Icons.Rounded.Settings)
}

class MainActivity : ComponentActivity() {

    private val mainViewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val autoRoot = intent?.getBooleanExtra(EXTRA_AUTO_ROOT, false) == true
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                mainViewModel.refreshRateHz.collect(::applyRefreshRate)
            }
        }
        setContent {
            val vm = mainViewModel
            val themeMode by vm.themeMode.collectAsStateWithLifecycle()
            val dynamicColor by vm.dynamicColor.collectAsStateWithLifecycle()
            val systemDark = isSystemInDarkTheme()
            RealRootTheme(
                darkTheme = when (themeMode) {
                    ThemeMode.SYSTEM -> systemDark
                    ThemeMode.LIGHT -> false
                    ThemeMode.DARK -> true
                },
                dynamicColor = dynamicColor
            ) {
                RealRootApp(viewModel = vm, autoRootLaunch = autoRoot)
            }
        }
    }

    private fun applyRefreshRate(hz: Float) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val attrs = window.attributes
        if (hz <= 0f) {
            attrs.preferredRefreshRate = 0f
            attrs.preferredDisplayModeId = 0
            window.attributes = attrs
            return
        }

        val display = getSystemService(DisplayManager::class.java)
            ?.getDisplay(Display.DEFAULT_DISPLAY)
        val currentMode = display?.mode
        val matchingMode = display?.supportedModes
            ?.asSequence()
            ?.filter { mode ->
                currentMode == null ||
                    (mode.physicalWidth == currentMode.physicalWidth &&
                        mode.physicalHeight == currentMode.physicalHeight)
            }
            ?.filter { kotlin.math.abs(it.refreshRate - hz) <= 1f }
            ?.minByOrNull { kotlin.math.abs(it.refreshRate - hz) }

        if (matchingMode != null) {
            attrs.preferredRefreshRate = matchingMode.refreshRate
            attrs.preferredDisplayModeId = matchingMode.modeId
        } else {
            attrs.preferredRefreshRate = 0f
            attrs.preferredDisplayModeId = 0
        }
        window.attributes = attrs
    }

    override fun onResume() {
        super.onResume()
        mainViewModel.updateShizukuPermissionState()
        // A manager installed while RealRoot was running must show up
        // without a process restart.
        mainViewModel.refreshManagers()
    }

    companion object {
        const val EXTRA_AUTO_ROOT = "auto_root"
    }
}

@Composable
fun RealRootApp(
    viewModel: MainViewModel = viewModel(),
    autoRootLaunch: Boolean = false
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val themeMode by viewModel.themeMode.collectAsStateWithLifecycle()
    val dynamicColor by viewModel.dynamicColor.collectAsStateWithLifecycle()
    val refreshRateHz by viewModel.refreshRateHz.collectAsStateWithLifecycle()
    val updateState by viewModel.updateState.collectAsStateWithLifecycle()
    val updateDialogVisible by viewModel.updateDialogVisible.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current

    LaunchedEffect(updateDialogVisible) {
        if (updateDialogVisible) viewModel.refreshInstallPermission()
    }

    if (updateDialogVisible) {
        val available = (updateState as? UpdateCheckState.Available)?.update
        val downloading = (updateState as? UpdateCheckState.Downloading)
        val downloaded = (updateState as? UpdateCheckState.Downloaded)
        if (downloaded != null) {
            AlertDialog(
                onDismissRequest = { viewModel.dismissUpdateDialog() },
                title = { Text("Update downloaded") },
                text = {
                    Text(
                        if (downloaded.installBlocked) {
                            "Tap Install, then allow installs for RealRoot in system settings."
                        } else {
                            "Tap Install to update."
                        }
                    )
                },
                confirmButton = {
                    TextButton(onClick = { viewModel.installDownloadedUpdate() }) { Text("Install") }
                },
                dismissButton = {
                    TextButton(onClick = { viewModel.dismissUpdateDialog() }) { Text("Later") }
                }
            )
        } else if (downloading != null) {
            val pct = downloading.progress?.let { (it * 100).toInt() }
            val sizeText = downloading.update.apkSizeBytes.takeIf { it > 0 }?.let {
                " · %.1f MB".format(it / 1_048_576.0)
            } ?: ""
            AlertDialog(
                onDismissRequest = {},
                title = { Text("Downloading v${downloading.update.versionName}") },
                text = {
                    Column {
                        Text(
                            if (pct != null) "Downloading… $pct%$sizeText" else "Downloading…$sizeText"
                        )
                        Spacer(Modifier.height(12.dp))
                        if (downloading.progress != null) {
                            LinearProgressIndicator(
                                progress = { downloading.progress },
                                modifier = Modifier.fillMaxWidth()
                            )
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                },
                confirmButton = {},
                dismissButton = {
                    TextButton(onClick = { viewModel.dismissUpdateDialog() }) { Text("Later") }
                }
            )
        } else if (available != null) {
            AlertDialog(
                onDismissRequest = { viewModel.dismissUpdateDialog() },
                title = { Text("Update available: v${available.versionName}") },
                text = {
                    Column(
                        modifier = Modifier.heightIn(max = 220.dp).verticalScroll(rememberScrollState())
                    ) {
                        Text(
                            available.releaseNotes.lineSequence().take(12).joinToString("\n")
                                .ifBlank { "A newer RealRoot release is ready." }
                        )
                    }
                },
                confirmButton = {
                    TextButton(onClick = { viewModel.downloadUpdate() }) { Text("Download") }
                },
                dismissButton = {
                    Row {
                        TextButton(onClick = { runCatching { uriHandler.openUri(available.releaseUrl) } }) {
                            Text("Release page")
                        }
                        TextButton(onClick = { viewModel.dismissUpdateDialog() }) { Text("Later") }
                    }
                }
            )
        }
    }
    var currentTab by rememberSaveable { mutableStateOf(AppDestination.HOME) }

    LaunchedEffect(autoRootLaunch) {
        if (autoRootLaunch) viewModel.handleAutoRootLaunch()
    }

    RealRootScaffold(
        uiState = uiState,
        currentTab = currentTab,
        onSelectTab = { currentTab = it },
        onRequestPermission = { viewModel.startShizukuOrRequestPermission(context) },
        onRefreshStatus = {
            viewModel.updateShizukuPermissionState()
            viewModel.checkBinaryStatus()
        },
        onSetAutoRoot = { viewModel.setAutoRootEnabled(it) },
        onSetAntiRootBypass = { viewModel.setAntiRootBypassEnabled(it) },
        onOneTapRoot = { viewModel.oneTapRoot(context) },
        onSelectManager = { viewModel.setManagerKind(it) },
        onTurnOffRoot = { viewModel.turnOffRoot(context) },
        onReadDetachedLog = { viewModel.readDetachedLog() },
        onClearLogs = { viewModel.clearLogs() },
        onRunCommand = { arg ->
            viewModel.runSingleCommand(arg, context)
            currentTab = AppDestination.LOG
        },
        themeMode = themeMode,
        dynamicColor = dynamicColor,
        refreshRateHz = refreshRateHz,
        updateState = updateState,
        onThemeModeChange = { viewModel.setThemeMode(it) },
        onDynamicColorChange = { viewModel.setDynamicColor(it) },
        onRefreshRateChange = { viewModel.setRefreshRateHz(it) },
        onCheckUpdates = { viewModel.checkForUpdates(manual = true) },
        onDownloadUpdate = { viewModel.downloadUpdate() },
        onInstallUpdate = { viewModel.installDownloadedUpdate() },
        onOpenReleaseUrl = { url -> runCatching { uriHandler.openUri(url) } }
    )
}

@Composable
private fun RealRootScaffold(
    uiState: MainUiState,
    currentTab: AppDestination,
    onSelectTab: (AppDestination) -> Unit,
    onRequestPermission: () -> Unit,
    onRefreshStatus: () -> Unit,
    onSetAutoRoot: (Boolean) -> Unit,
    onSetAntiRootBypass: (Boolean) -> Unit,
    onOneTapRoot: () -> Unit,
    onSelectManager: (com.swopnil7.realroot.shizuku.ManagerKind) -> Unit,
    onTurnOffRoot: () -> Unit,
    onReadDetachedLog: () -> Unit,
    onClearLogs: () -> Unit,
    onRunCommand: (String) -> Unit,
    themeMode: ThemeMode,
    dynamicColor: Boolean,
    refreshRateHz: Float,
    updateState: UpdateCheckState,
    onThemeModeChange: (ThemeMode) -> Unit,
    onDynamicColorChange: (Boolean) -> Unit,
    onRefreshRateChange: (Float) -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadUpdate: () -> Unit,
    onInstallUpdate: () -> Unit,
    onOpenReleaseUrl: (String) -> Unit = {}
) {
    val isShizukuReady =
        uiState.shizukuPermissionState == ShizukuPermissionStatus.GRANTED && uiState.isUserServiceBound

    Scaffold(
        topBar = {
            Surface(color = MaterialTheme.colorScheme.surface, modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.fillMaxWidth().statusBarsPadding()
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    horizontalArrangement = androidx.compose.foundation.layout.Arrangement.SpaceBetween,
                    verticalAlignment = androidx.compose.ui.Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.Terminal,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp)
                        )
                        Text(
                            text = "RealRoot",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        },
        bottomBar = {
            RealRootNavigationBar(
                currentTab = currentTab,
                onSelectTab = onSelectTab,
                showLogDot = uiState.logs.isNotEmpty()
            )
        }
    ) { innerPadding ->
        Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
            Crossfade(targetState = currentTab, label = "tabCrossfade") { tab ->
                when (tab) {
                    AppDestination.HOME -> HomeScreen(
                        uiState = uiState,
                        onRequestPermission = onRequestPermission,
                        onRefreshStatus = onRefreshStatus,
                        onOneTapRoot = onOneTapRoot,
                        onSelectManager = onSelectManager,
                        onTurnOffRoot = onTurnOffRoot,
                        onSetAutoRoot = onSetAutoRoot
                    )
                    AppDestination.LOG -> LogScreen(
                        logs = uiState.logs,
                        isExecuting = uiState.isExecuting,
                        isShizukuReady = isShizukuReady,
                        onReadDetachedLog = onReadDetachedLog,
                        onClearLogs = onClearLogs
                    )
                    AppDestination.HISTORY -> HistoryScreen()
                    AppDestination.ABOUT -> AboutScreen(
                        isShizukuReady = isShizukuReady,
                        isExecuting = uiState.isExecuting,
                        onRunCommand = onRunCommand,
                        antiRootBypassEnabled = uiState.antiRootBypassEnabled,
                        onSetAntiRootBypass = onSetAntiRootBypass,
                        themeMode = themeMode,
                        dynamicColor = dynamicColor,
                        refreshRateHz = refreshRateHz,
                        updateState = updateState,
                        onThemeModeChange = onThemeModeChange,
                        onDynamicColorChange = onDynamicColorChange,
                        onRefreshRateChange = onRefreshRateChange,
                        onCheckUpdates = onCheckUpdates,
                        onDownloadUpdate = onDownloadUpdate,
                        onInstallUpdate = onInstallUpdate,
                        onOpenReleaseUrl = onOpenReleaseUrl
                    )
                }
            }
        }
    }
}


@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun RealRootNavigationBar(
    currentTab: AppDestination,
    onSelectTab: (AppDestination) -> Unit,
    showLogDot: Boolean
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = MaterialTheme.colorScheme.surfaceContainer,
        tonalElevation = 3.dp
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().navigationBarsPadding()
                .padding(horizontal = 8.dp, vertical = 6.dp),
            verticalAlignment = androidx.compose.ui.Alignment.CenterVertically
        ) {
            AppDestination.entries.forEach { destination ->
                RealRootNavigationItem(
                    destination = destination,
                    selected = destination == currentTab,
                    showDot = destination == AppDestination.LOG && showLogDot,
                    onClick = { onSelectTab(destination) },
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun RealRootNavigationItem(
    destination: AppDestination,
    selected: Boolean,
    showDot: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val motionScheme = MaterialTheme.motionScheme
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by androidx.compose.runtime.remember { mutableStateOf(false) }
    val indicatorScale by animateFloatAsState(
        targetValue = if (selected || pressed) 1f else 0f,
        animationSpec = motionScheme.fastSpatialSpec(),
        label = "navIndicatorScale"
    )
    val container by animateColorAsState(
        targetValue = when {
            selected -> MaterialTheme.colorScheme.secondaryContainer
            pressed -> MaterialTheme.colorScheme.onSurface.copy(alpha = 0.08f)
            else -> Color.Transparent
        },
        animationSpec = motionScheme.fastEffectsSpec(),
        label = "navPillContainer"
    )
    val contentColor by animateColorAsState(
        targetValue = if (selected) MaterialTheme.colorScheme.onSecondaryContainer
        else MaterialTheme.colorScheme.onSurfaceVariant,
        animationSpec = motionScheme.fastEffectsSpec(),
        label = "navContentColor"
    )
    val iconSize = if (selected) 21.dp else 22.dp

    Column(
        modifier = modifier.height(54.dp)
            .clickable(interactionSource = interactionSource, indication = null, onClick = onClick)
            .padding(vertical = 4.dp),
        horizontalAlignment = androidx.compose.ui.Alignment.CenterHorizontally,
        verticalArrangement = androidx.compose.foundation.layout.Arrangement.Center
    ) {
        Box(modifier = Modifier.width(48.dp).height(28.dp), contentAlignment = androidx.compose.ui.Alignment.Center) {
            Box(
                modifier = Modifier.matchParentSize()
                    .graphicsLayer { scaleX = indicatorScale; scaleY = indicatorScale }
                    .clip(RoundedCornerShape(14.dp))
                    .background(container)
            )
            Icon(
                imageVector = destination.icon,
                contentDescription = destination.label,
                tint = contentColor,
                modifier = Modifier.size(iconSize)
            )
        }
        Text(
            text = destination.label,
            style = MaterialTheme.typography.labelSmall,
            fontSize = 10.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            color = contentColor,
            maxLines = 1,
            overflow = TextOverflow.Clip
        )
    }
}

@Preview(showBackground = true, name = "Home Dark Preview", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun RealRootDarkPreview() {
    RealRootTheme(darkTheme = true) {
        Surface {
            RealRootScaffold(
                uiState = MainUiState(
                    shizukuPermissionState = ShizukuPermissionStatus.GRANTED,
                    isUserServiceBound = true,
                    kernelRelease = "6.1.157-android14-11-o-gb97151f644be",
                    selectedProfile = "gt6-1310",
                    logs = listOf("[19:20:01.100] [PREPARE] Profile: gt6-1310")
                ),
                currentTab = AppDestination.HOME,
                onSelectTab = {},
                onRequestPermission = {},
                onRefreshStatus = {},
                onSetAutoRoot = {},
                onSetAntiRootBypass = {},
                onOneTapRoot = {},
                onSelectManager = {},
                onTurnOffRoot = {},
                onReadDetachedLog = {},
                onClearLogs = {},
                onRunCommand = {},
                themeMode = ThemeMode.SYSTEM,
                dynamicColor = true,
                refreshRateHz = 0f,
                updateState = UpdateCheckState.Idle,
                onThemeModeChange = {},
                onDynamicColorChange = {},
                onRefreshRateChange = {},
                onCheckUpdates = {},
                onDownloadUpdate = {},
                onInstallUpdate = {}
            )
        }
    }
}
