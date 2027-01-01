package com.swopnil7.realroot.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.MenuBook
import androidx.compose.material.icons.rounded.NewReleases
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Sensors
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.TrackChanges
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.LinearWavyProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.swopnil7.realroot.ui.UpdateCheckState
import com.swopnil7.realroot.ui.components.KeyValueRow
import com.swopnil7.realroot.ui.components.ReleaseNotesContent
import com.swopnil7.realroot.ui.components.SectionHeader
import com.swopnil7.realroot.ui.theme.ThemeMode

private val GroupTopShape = RoundedCornerShape(
    topStart = 20.dp, topEnd = 20.dp, bottomStart = 4.dp, bottomEnd = 4.dp
)
private val GroupBottomShape = RoundedCornerShape(
    topStart = 4.dp, topEnd = 4.dp, bottomStart = 20.dp, bottomEnd = 20.dp
)
private val GroupMiddleShape = RoundedCornerShape(4.dp)
private val ButtonShape = RoundedCornerShape(18.dp)
private val CardColor @Composable get() = MaterialTheme.colorScheme.surfaceContainerLow

private fun groupedShape(index: Int, count: Int): Shape = when {
    count == 1 -> RoundedCornerShape(20.dp)
    index == 0 -> GroupTopShape
    index == count - 1 -> GroupBottomShape
    else -> GroupMiddleShape
}

private const val REPO_URL = "https://github.com/swopnil7/RealRoot"
private const val RELEASES_URL = "https://github.com/swopnil7/RealRoot/releases"
private const val LATEST_RELEASE_URL = "https://github.com/swopnil7/RealRoot/releases/latest"

private enum class AboutPage { MAIN, UPDATES, APPEARANCE, USAGE, DEVICES, DIAGNOSTICS }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AboutScreen(
    isShizukuReady: Boolean,
    isExecuting: Boolean,
    onRunCommand: (String) -> Unit,
    antiRootBypassEnabled: Boolean,
    onSetAntiRootBypass: (Boolean) -> Unit,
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
    onOpenReleaseUrl: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val uriHandler = LocalUriHandler.current
    val context = LocalContext.current
    val versionName = runCatching {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName
    }.getOrNull() ?: "1.1"

    var page by remember { mutableStateOf(AboutPage.MAIN) }

    BackHandler(enabled = page != AboutPage.MAIN) { page = AboutPage.MAIN }
    LaunchedEffect(page) {
        if (page == AboutPage.UPDATES) onCheckUpdates()
    }

    fun openUrl(url: String) {
        runCatching { uriHandler.openUri(url) }
    }

    when (page) {
        AboutPage.MAIN -> AboutMainPage(
            versionName = versionName,
            updateState = updateState,
            antiRootBypassEnabled = antiRootBypassEnabled,
            onSetAntiRootBypass = onSetAntiRootBypass,
            themeMode = themeMode,
            dynamicColor = dynamicColor,
            refreshRateHz = refreshRateHz,
            onNavigate = { page = it },
            onOpenRepo = { openUrl(REPO_URL) },
            onOpenReleases = { openUrl(RELEASES_URL) }
        )
        AboutPage.UPDATES -> UpdatesPage(
            versionName = versionName,
            updateState = updateState,
            onBack = { page = AboutPage.MAIN },
            onCheckUpdates = onCheckUpdates,
            onDownloadUpdate = onDownloadUpdate,
            onInstallUpdate = onInstallUpdate,
            onOpenUrl = { openUrl(it) }
        )
        AboutPage.APPEARANCE -> AppearancePage(
            themeMode = themeMode,
            dynamicColor = dynamicColor,
            refreshRateHz = refreshRateHz,
            onBack = { page = AboutPage.MAIN },
            onThemeModeChange = onThemeModeChange,
            onDynamicColorChange = onDynamicColorChange,
            onRefreshRateChange = onRefreshRateChange
        )
        AboutPage.USAGE -> UsagePage(onBack = { page = AboutPage.MAIN })
        AboutPage.DEVICES -> DevicesPage(onBack = { page = AboutPage.MAIN })
        AboutPage.DIAGNOSTICS -> DiagnosticsPage(
            isShizukuReady = isShizukuReady,
            isExecuting = isExecuting,
            onRunCommand = onRunCommand,
            onBack = { page = AboutPage.MAIN }
        )
    }
}

@Composable
private fun SubpageScaffold(
    title: String,
    onBack: () -> Unit,
    content: LazyListScope.() -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescription = "Back"
                    )
                }
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Medium
                )
            }
        }
        content()
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AboutMainPage(
    versionName: String,
    updateState: UpdateCheckState,
    antiRootBypassEnabled: Boolean,
    onSetAntiRootBypass: (Boolean) -> Unit,
    themeMode: ThemeMode,
    dynamicColor: Boolean,
    refreshRateHz: Float,
    onNavigate: (AboutPage) -> Unit,
    onOpenRepo: () -> Unit,
    onOpenReleases: () -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = CardColor
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    AboutIconBadge(
                        icon = Icons.Rounded.Terminal,
                        container = MaterialTheme.colorScheme.primaryContainer,
                        content = MaterialTheme.colorScheme.onPrimaryContainer
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "RealRoot v$versionName",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            text = "Root controller for supported Realme devices",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
        item {
            Column {
                SectionHeader(title = "App")
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = GroupTopShape,
                        color = CardColor,
                        onClick = { onNavigate(AboutPage.UPDATES) }
                    ) {
                        NavRow(
                            icon = Icons.Rounded.SystemUpdate,
                            headline = "App updates",
                            supporting = updateSupportingText(updateState),
                            external = false
                        )
                    }
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = GroupMiddleShape,
                        color = CardColor,
                        onClick = onOpenRepo
                    ) {
                        NavRow(
                            icon = Icons.Rounded.Code,
                            headline = "Source code",
                            supporting = "github.com/swopnil7/RealRoot",
                            external = true
                        )
                    }
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = GroupBottomShape,
                        color = CardColor,
                        onClick = onOpenReleases
                    ) {
                        NavRow(
                            icon = Icons.Rounded.NewReleases,
                            headline = "Releases",
                            supporting = "Download page on GitHub",
                            external = true
                        )
                    }
                }
            }
        }
        item {
            Column {
                SectionHeader(title = "Appearance")
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(20.dp),
                        color = CardColor,
                        onClick = { onNavigate(AboutPage.APPEARANCE) }
                    ) {
                        NavRow(
                            icon = Icons.Rounded.Palette,
                            headline = "Appearance",
                            supporting = appearanceSummary(themeMode, dynamicColor, refreshRateHz),
                            external = false
                        )
                    }
                }
            }
        }
        item {
            Column {
                SectionHeader(title = "Guides & info")
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = GroupTopShape,
                        color = CardColor,
                        onClick = { onNavigate(AboutPage.USAGE) }
                    ) {
                        NavRow(
                            icon = Icons.Rounded.MenuBook,
                            headline = "Usage & safety",
                            supporting = "Setup steps and safety notes",
                            external = false
                        )
                    }
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = GroupBottomShape,
                        color = CardColor,
                        onClick = { onNavigate(AboutPage.DEVICES) }
                    ) {
                        NavRow(
                            icon = Icons.Rounded.Devices,
                            headline = "Supported devices",
                            supporting = "Kernels with a profile in this build",
                            external = false
                        )
                    }
                }
            }
        }
        item {
            Column {
                SectionHeader(title = "Developer options")
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = GroupTopShape,
                        color = CardColor
                    ) {
                        AboutToggleRowContent(
                            icon = Icons.Rounded.Security,
                            tone = MaterialTheme.colorScheme.secondaryContainer to
                                MaterialTheme.colorScheme.onSecondaryContainer,
                            title = "AntiRoot dialog bypass",
                            subtitle = "On OPlus builds with the AntiRoot dialog, pauses com.oplus.exsystemservice during a run and re-enables it automatically.",
                            checked = antiRootBypassEnabled,
                            onCheckedChange = onSetAntiRootBypass
                        )
                    }
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = GroupBottomShape,
                        color = CardColor,
                        onClick = { onNavigate(AboutPage.DIAGNOSTICS) }
                    ) {
                        NavRow(
                            icon = Icons.Rounded.TrackChanges,
                            headline = "Binary diagnostics",
                            supporting = "Run fps target / probe / leak",
                            external = false
                        )
                    }
                }
            }
        }
        item {
            Text(
                text = "Derived from upstream TimerRoot by boXken: original CVE-2026-98260 exploit by YuKongA et al. Fork by swopnil7.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 4.dp)
            )
        }
    }
}

@Composable
private fun NavRow(
    icon: ImageVector,
    headline: String,
    supporting: String,
    external: Boolean
) {
    Row(
        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        AboutIconBadge(
            icon = icon,
            container = MaterialTheme.colorScheme.secondaryContainer,
            content = MaterialTheme.colorScheme.onSecondaryContainer
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = headline,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = supporting,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Icon(
            imageVector = if (external) Icons.AutoMirrored.Rounded.OpenInNew
            else Icons.Rounded.ChevronRight,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(18.dp)
        )
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun UpdatesPage(
    versionName: String,
    updateState: UpdateCheckState,
    onBack: () -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadUpdate: () -> Unit,
    onInstallUpdate: () -> Unit,
    onOpenUrl: (String) -> Unit
) {
    val availableUpdate = when (updateState) {
        is UpdateCheckState.Available -> updateState.update
        is UpdateCheckState.Downloading -> updateState.update
        is UpdateCheckState.Installing -> updateState.update
        is UpdateCheckState.Downloaded -> updateState.update
        is UpdateCheckState.Installed -> updateState.update
        is UpdateCheckState.Failed -> updateState.update
        else -> null
    }
    val (latestText, statusText) = when (updateState) {
        is UpdateCheckState.Idle ->
            "Not checked" to "Checks GitHub for the latest RealRoot release."
        is UpdateCheckState.Checking ->
            "Checking…" to "Checking GitHub…"
        is UpdateCheckState.UpToDate ->
            "v${updateState.latest}" to "You're on the latest release."
        is UpdateCheckState.Available ->
            "v${updateState.update.versionName}" to "Update available. Download it here or view the release."
        is UpdateCheckState.Downloading ->
            "v${updateState.update.versionName}" to "Downloading update…"
        is UpdateCheckState.Installing ->
            "v${updateState.update.versionName}" to "Installing update through Shizuku…"
        is UpdateCheckState.Downloaded ->
            "v${updateState.update.versionName}" to if (updateState.installBlocked) {
                "Update downloaded. Allow installs to continue with the system installer."
            } else {
                "Update downloaded. Ready for the system installer."
            }
        is UpdateCheckState.Installed ->
            "v${updateState.update.versionName}" to "Update installed."
        is UpdateCheckState.Failed -> {
            val latest = updateState.update?.let { "v${it.versionName}" } ?: "Unknown"
            latest to "Couldn't check or download: ${updateState.message}"
        }
    }
    SubpageScaffold(title = "App updates", onBack = onBack) {
        item {
            Column {
                SectionHeader(title = "Version")
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = GroupTopShape,
                        color = CardColor
                    ) {
                        Box(modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp)) {
                            KeyValueRow(label = "Installed", value = "v$versionName", monospaceValue = true)
                        }
                    }
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = GroupMiddleShape,
                        color = CardColor
                    ) {
                        Box(modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp)) {
                            KeyValueRow(label = "Latest", value = latestText, monospaceValue = true)
                        }
                    }
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = GroupBottomShape,
                        color = CardColor
                    ) {
                        Text(
                            text = statusText,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp)
                        )
                    }
                }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                FilledTonalButton(
                    onClick = onCheckUpdates,
                    enabled = updateState !is UpdateCheckState.Checking &&
                        updateState !is UpdateCheckState.Downloading,
                    shape = ButtonShape,
                    modifier = Modifier.weight(1f).height(44.dp)
                ) {
                    Text(if (updateState is UpdateCheckState.Checking) "Checking…" else "Check again")
                }
                when (updateState) {
                    is UpdateCheckState.Available -> {
                        Button(
                            onClick = onDownloadUpdate,
                            shape = ButtonShape,
                            modifier = Modifier.weight(1f).height(44.dp)
                        ) { Text("Download") }
                    }
                    is UpdateCheckState.Downloading -> {
                        FilledTonalButton(
                            onClick = {},
                            enabled = false,
                            shape = ButtonShape,
                            modifier = Modifier.weight(1f).height(44.dp)
                        ) {
                            val pct = updateState.progress?.let { " · ${(it * 100).toInt()}%" } ?: ""
                            Text("Downloading$pct")
                        }
                    }
                    is UpdateCheckState.Installing -> {
                        FilledTonalButton(
                            onClick = {},
                            enabled = false,
                            shape = ButtonShape,
                            modifier = Modifier.weight(1f).height(44.dp)
                        ) { Text("Installing") }
                    }
                    is UpdateCheckState.Downloaded -> {
                        Button(
                            onClick = onInstallUpdate,
                            shape = ButtonShape,
                            modifier = Modifier.weight(1f).height(44.dp)
                        ) { Text(if (updateState.installBlocked) "Allow installs" else "Install") }
                    }
                    else -> Unit
                }
            }
            if (updateState is UpdateCheckState.Downloading) {
                LinearWavyProgressIndicator(
                    progress = { updateState.progress ?: 0f },
                    modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
                )
            } else if (updateState is UpdateCheckState.Installing) {
                LinearWavyProgressIndicator(
                    modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
                )
            }
        }
        if (availableUpdate != null) {
            item {
                Column {
                    SectionHeader(title = "What's new in v${availableUpdate.versionName}")
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(20.dp),
                        color = CardColor
                    ) {
                        Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp)) {
                            ReleaseNotesContent(text = availableUpdate.releaseNotes)
                            if (availableUpdate.releaseUrl.isNotBlank()) {
                                OutlinedButton(
                                    onClick = { onOpenUrl(availableUpdate.releaseUrl) },
                                    shape = ButtonShape,
                                    modifier = Modifier.padding(top = 10.dp).height(40.dp)
                                ) { Text("View release on GitHub") }
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AppearancePage(
    themeMode: ThemeMode,
    dynamicColor: Boolean,
    refreshRateHz: Float,
    onBack: () -> Unit,
    onThemeModeChange: (ThemeMode) -> Unit,
    onDynamicColorChange: (Boolean) -> Unit,
    onRefreshRateChange: (Float) -> Unit
) {
    val themeOptions = listOf(
        Triple(ThemeMode.SYSTEM, "System", "Follows the system dark/light setting"),
        Triple(ThemeMode.LIGHT, "Light", "Always use the light theme"),
        Triple(ThemeMode.DARK, "Dark", "Always use the dark theme")
    )
    val refreshOptions = listOf(
        0f to ("Auto" to "System default"),
        60f to ("60 Hz" to "Lock while RealRoot is open"),
        90f to ("90 Hz" to "Lock while RealRoot is open"),
        120f to ("120 Hz" to "Lock while RealRoot is open")
    )
    SubpageScaffold(title = "Appearance", onBack = onBack) {
        item {
            Column {
                SectionHeader(title = "Theme")
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    themeOptions.forEachIndexed { index, (mode, label, desc) ->
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = groupedShape(index, themeOptions.size),
                            color = CardColor,
                            onClick = { onThemeModeChange(mode) }
                        ) {
                            SelectableRowContent(
                                headline = label,
                                supporting = desc,
                                selected = themeMode == mode
                            )
                        }
                    }
                }
            }
        }
        item {
            Column {
                SectionHeader(title = "Color")
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(20.dp),
                    color = CardColor
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        AboutIconBadge(
                            icon = Icons.Rounded.Palette,
                            container = MaterialTheme.colorScheme.secondaryContainer,
                            content = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Dynamic color",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "Use wallpaper-based Material You colors",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = dynamicColor, onCheckedChange = onDynamicColorChange)
                    }
                }
            }
        }
        item {
            Column {
                SectionHeader(title = "Refresh rate")
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    refreshOptions.forEachIndexed { index, (hz, labelAndDesc) ->
                        val (label, desc) = labelAndDesc
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = groupedShape(index, refreshOptions.size),
                            color = CardColor,
                            onClick = { onRefreshRateChange(hz) }
                        ) {
                            SelectableRowContent(
                                headline = label,
                                supporting = desc,
                                selected = refreshRateHz == hz
                            )
                        }
                    }
                }
            }
        }
        item {
            Text(
                text = "Settings are saved on this device. Refresh rate needs Android 12+; unsupported rates fall back to the system choice.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 4.dp)
            )
        }
    }
}

@Composable
private fun SelectableRowContent(headline: String, supporting: String, selected: Boolean) {
    Row(
        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = headline,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = supporting,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        if (selected) {
            Icon(
                imageVector = Icons.Rounded.Check,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(20.dp)
            )
        } else {
            Box(modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
private fun UsagePage(onBack: () -> Unit) {
    val steps = listOf(
        "Install KernelSU-Next or KernelSU first (RealRoot never installs a manager).",
        "Start the Shizuku server and grant RealRoot permission.",
        "Tap Root now on the Home tab.",
        "Watch the Log tab; success shows Root is active and ends with KSU_LOADED. Allow apps in the KernelSU manager afterwards.",
        "On OPlus builds with the anti_root_dialog service, RealRoot automatically pauses com.oplus.exsystemservice during a run so the dialog cannot force-reboot the phone, then re-enables it automatically (toggle in About > Developer options).",
        "Root is temporary: after a reboot, start Shizuku again and tap Root now, or enable Auto-root on boot (needs Shizuku running after boot; seamless with autostart-capable Shizuku like Shizuku-Next).",
        "If a run fails, reboot to clean parked processes; never force-kill them."
    )
    SubpageScaffold(title = "Usage & Safety", onBack = onBack) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                steps.forEachIndexed { index, step ->
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = groupedShape(index, steps.size),
                        color = CardColor
                    ) {
                        GuideStep(number = (index + 1).toString(), text = step)
                    }
                }
            }
        }
    }
}

@Composable
private fun DevicesPage(onBack: () -> Unit) {
    val profiles = listOf(
        "gt6t-1200" to "6.1.141-android14-11-o-gf61012bbfa24",
        "gt6t-1310" to "6.1.157-android14-11-o-g00d81d97d759",
        "gt6t-1320" to "6.1.157-android14-11-o-g81a959b30460",
        "gt6-1310" to "6.1.157-android14-11-o-gb97151f644be",
        "gt6-1701" to "6.1.157-android14-11-o-gfa18a61ca1b1",
        "k13-1701" to "6.1.157-android14-11-o-gfa18a61ca1b1",
        "p3-1310" to "6.1.157-android14-11-o-g8efbdb60faf9",
        "p3-1701" to "6.1.157-android14-11-o-g459d796344bf",
        "p3pro-1300" to "6.1.157-android14-11-o-g00d81d97d759",
        "p3pro-1310" to "6.1.157-android14-11-o-ga6a5f9ef684f",
        "p3ultra-1310" to "6.1.157-android14-11-o-gb2e0d6cd47c6",
        "p3ultra-1702" to "6.1.172-android14-11-o-gf87ad508a2ff",
        "p4-1300" to "6.1.157-android14-11-o-g27a80b5f4580",
        "p4-1700" to "6.1.157-android14-11-o-ga11e33d2fead",
        "gt7-a16" to "6.1.157-android14-11-o-g78d995d4a8ab",
        "gt7-1702" to "6.1.172-android14-11-o-gda8dce8b8555",
        "reno13-cos16" to "6.1.157-android14-11-o-gbf9fbdc161f1",
        "reno13-1701" to "6.1.172-android14-11-o-gf87ad508a2ff",
        "reno14-cos17" to "6.1.157-android14-11-o-gad1c2d96acb2",
        "k13t-1701" to "6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k",
        "gt7pro-1701" to "6.6.118-android15-8-gcfe96e1b603c-ab16683816-4k",
        "gt7t-1701" to "6.6.118-android15-8-g443a198f58bf-ab16467009-4k",
        "rmx5171-cos17" to "6.18.21-android17-5-o-g7ce1be52d785-4k",
        "rmx5266-cos17" to "6.18.21-android17-5-o-g0c713bb30395-4k",
        "rmx5120-cos17" to "6.1.172-android14-11-o-gf87ad508a2ff",
        "k14plus-cos17" to "6.1.172-android14-11-g91529065029f-ab16631367"
    )
    SubpageScaffold(title = "Supported devices", onBack = onBack) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                profiles.forEachIndexed { index, (profile, kernel) ->
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = groupedShape(index, profiles.size + 1),
                        color = CardColor
                    ) {
                        Column(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)
                        ) {
                            Text(
                                text = profile,
                                style = MaterialTheme.typography.titleSmall,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = kernel,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = GroupBottomShape,
                    color = CardColor
                ) {
                    Text(
                        text = "One multi-profile realroot binary covers every listed 6.1, 6.6 and 6.18 kernel; all profiles use the same CVE-2026-98260 timer exploit. Some builds share one GKI image (for example GT6T/GT6/P3 Pro .1300 and P3 Ultra/Reno13/Realme 16 Pro 6.1.172) and are pinned by model. Unrecognized kernels are rejected safely without touching the kernel.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun AboutToggleRowContent(
    icon: ImageVector,
    tone: Pair<Color, Color>,
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        AboutIconBadge(icon = icon, container = tone.first, content = tone.second)
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Medium)
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            thumbContent = {
                if (checked) {
                    Icon(
                        imageVector = Icons.Rounded.Check,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }
        )
    }
}

@Composable
private fun DiagnosticsPage(
    isShizukuReady: Boolean,
    isExecuting: Boolean,
    onRunCommand: (String) -> Unit,
    onBack: () -> Unit
) {
    SubpageScaffold(title = "Binary diagnostics", onBack = onBack) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = GroupTopShape,
                    color = CardColor
                ) {
                    DiagnosticCommandRow(
                        icon = Icons.Rounded.TrackChanges,
                        command = "target",
                        description = "Detect kernel, print profile and timer site. No writes.",
                        enabled = isShizukuReady && !isExecuting,
                        onRun = { onRunCommand("target") }
                    )
                }
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = GroupMiddleShape,
                    color = CardColor
                ) {
                    DiagnosticCommandRow(
                        icon = Icons.Rounded.Sensors,
                        command = "probe",
                        description = "Run the page-type probe only.",
                        enabled = isShizukuReady && !isExecuting,
                        onRun = { onRunCommand("probe") }
                    )
                }
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = GroupBottomShape,
                    color = CardColor
                ) {
                    DiagnosticCommandRow(
                        icon = Icons.Rounded.BugReport,
                        command = "leak",
                        description = "Run the fake-cred leak only. No plant writes.",
                        enabled = isShizukuReady && !isExecuting,
                        onRun = { onRunCommand("leak") }
                    )
                }
            }
        }
    }
}

private fun updateSupportingText(state: UpdateCheckState): String = when (state) {
    is UpdateCheckState.Idle -> "Check if a newer version is available"
    is UpdateCheckState.Checking -> "Checking…"
    is UpdateCheckState.UpToDate -> "Up to date · v${state.latest}"
    is UpdateCheckState.Available -> "Update available: v${state.update.versionName}"
    is UpdateCheckState.Downloading -> "Downloading v${state.update.versionName}…"
    is UpdateCheckState.Installing -> "Installing v${state.update.versionName}…"
    is UpdateCheckState.Downloaded -> "Downloaded v${state.update.versionName}: tap to install"
    is UpdateCheckState.Installed -> "Installed v${state.update.versionName}"
    is UpdateCheckState.Failed -> "Couldn't check: tap to retry"
}

private fun appearanceSummary(mode: ThemeMode, dynamic: Boolean, refreshHz: Float): String {
    val themeLabel = when (mode) {
        ThemeMode.SYSTEM -> "System"
        ThemeMode.LIGHT -> "Light"
        ThemeMode.DARK -> "Dark"
    }
    val refreshLabel = if (refreshHz > 0f) "${refreshHz.toInt()} Hz" else "Auto"
    return if (dynamic) "$themeLabel · Dynamic · $refreshLabel"
    else "$themeLabel · Static · $refreshLabel"
}

@Composable
private fun AboutIconBadge(icon: ImageVector, container: Color, content: Color) {
    Surface(shape = CircleShape, color = container, contentColor = content) {
        Box(modifier = Modifier.size(40.dp), contentAlignment = Alignment.Center) {
            Icon(imageVector = icon, contentDescription = null, modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
private fun DiagnosticCommandRow(
    icon: ImageVector,
    command: String,
    description: String,
    enabled: Boolean,
    onRun: () -> Unit
) {
    Row(
        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        AboutIconBadge(
            icon = icon,
            container = MaterialTheme.colorScheme.secondaryContainer,
            content = MaterialTheme.colorScheme.onSecondaryContainer
        )

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = "fps $command",
                style = MaterialTheme.typography.titleSmall.copy(fontFamily = FontFamily.Monospace),
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        FilledTonalButton(
            onClick = onRun,
            enabled = enabled,
            shape = ButtonShape,
            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
            modifier = Modifier.height(36.dp)
        ) {
            Text("Run", style = MaterialTheme.typography.labelMedium, maxLines = 1)
        }
    }
}

@Composable
private fun GuideStep(
    number: String,
    text: String
) {
    Row(
        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.Top
    ) {
        Surface(
            shape = CircleShape,
            color = MaterialTheme.colorScheme.primaryContainer,
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
            modifier = Modifier.size(26.dp)
        ) {
            Box(contentAlignment = Alignment.Center, modifier = Modifier.fillMaxSize()) {
                Text(
                    text = number,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f)
        )
    }
}
