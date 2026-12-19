package com.swopnil7.realroot.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.KeyboardArrowUp
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenu
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.material3.TextField
import androidx.compose.material3.Switch
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.swopnil7.realroot.ui.MainUiState
import com.swopnil7.realroot.ui.RootStep
import com.swopnil7.realroot.shizuku.ManagerKind
import com.swopnil7.realroot.ui.ShizukuPermissionStatus
import com.swopnil7.realroot.ui.components.KeyValueRow
import com.swopnil7.realroot.ui.components.SectionHeader

// Concentric grouped-card shapes: outer corners 20dp, inner corners 4dp,
// rows stacked 4dp apart so the group reads as one card.
private val GroupTopShape = RoundedCornerShape(
    topStart = 20.dp, topEnd = 20.dp, bottomStart = 4.dp, bottomEnd = 4.dp
)
private val GroupBottomShape = RoundedCornerShape(
    topStart = 4.dp, topEnd = 4.dp, bottomStart = 20.dp, bottomEnd = 20.dp
)
private val GroupMiddleShape = RoundedCornerShape(4.dp)
private val GroupSingleShape = RoundedCornerShape(20.dp)
private val ButtonShape = RoundedCornerShape(18.dp)
private val CardColor @Composable get() = MaterialTheme.colorScheme.surfaceContainerLow

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    uiState: MainUiState,
    onRequestPermission: () -> Unit,
    onRefreshStatus: () -> Unit,
    onOneTapRoot: () -> Unit,
    onSelectManager: (ManagerKind) -> Unit,
    onTurnOffRoot: () -> Unit,
    onOpenShizuku: () -> Unit,
    onSetAutoRoot: (Boolean) -> Unit,
    onSetDetachedMode: (Boolean) -> Unit,
    onOpenLog: () -> Unit,
    modifier: Modifier = Modifier
) {
    val isReady = uiState.backendReady
    val unsupported = uiState.selectedProfile.startsWith("unknown")

    val (toneContainer, toneContent, statusIcon) = when {
        isReady ->
            Triple(MaterialTheme.colorScheme.secondaryContainer,
                MaterialTheme.colorScheme.onSecondaryContainer, Icons.Rounded.Check)
        uiState.shizukuPermissionState == ShizukuPermissionStatus.DENIED ->
            Triple(MaterialTheme.colorScheme.errorContainer,
                MaterialTheme.colorScheme.onErrorContainer, Icons.Rounded.Warning)
        else ->
            Triple(MaterialTheme.colorScheme.tertiaryContainer,
                MaterialTheme.colorScheme.onTertiaryContainer, Icons.Rounded.Info)
    }
    val statusTitle = when {
        isReady -> "Shizuku ready"
        !uiState.shizukuInstalled -> "Shizuku not installed"
        uiState.shizukuPermissionState == ShizukuPermissionStatus.DENIED -> "Permission needed"
        else -> "Shizuku server stopped"
    }
    val statusSubtitle = when {
        isReady -> "Shizuku server is running"
        !uiState.shizukuInstalled -> "Install Shizuku to provide the privileged shell backend."
        uiState.shizukuPermissionState == ShizukuPermissionStatus.DENIED -> "Grant RealRoot permission in Shizuku."
        else -> "Start the Shizuku server, then grant RealRoot permission"
    }
    // Details row is the group's bottom row when no actions row follows it.
    val detailShape = if (isReady) GroupBottomShape else GroupMiddleShape

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        // 16dp side margin everywhere; bottom padding clears the nav bar with room to spare.
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 120.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Status group
        item {
            SectionHeader(title = "Status")
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Surface(shape = GroupTopShape, color = CardColor) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        IconBadge(icon = statusIcon, container = toneContainer, content = toneContent)
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = statusTitle,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = statusSubtitle,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
                Surface(shape = detailShape, color = CardColor) {
                    Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                        KeyValueRow(label = "Kernel", value = uiState.kernelRelease, monospaceValue = true)
                        KeyValueRow(label = "Profile", value = uiState.selectedProfile, monospaceValue = true)
                        KeyValueRow(label = "Backend", value = uiState.backendLabel)
                        KeyValueRow(
                            label = "Manager",
                            value = when (uiState.managerInstalled) {
                                true -> "installed"
                                false -> "not installed"
                                else -> "unknown"
                            }
                        )


                }
                }
                if (!isReady) {
                    Surface(shape = GroupBottomShape, color = CardColor) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            FilledTonalButton(
                                onClick = onRequestPermission,
                                shape = ButtonShape,
                                modifier = Modifier.weight(1f).height(44.dp)
                            ) {
                                Text(
                                    text = if (uiState.shizukuPermissionState == ShizukuPermissionStatus.DENIED)
                                        "Grant permission" else "Start Shizuku",
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            OutlinedButton(
                                onClick = onOpenShizuku,
                                shape = ButtonShape,
                                modifier = Modifier.height(44.dp)
                            ) {
                                Text(
                                    text = if (uiState.shizukuInstalled) "Open Shizuku" else "Get Shizuku",
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            OutlinedButton(
                                onClick = onRefreshStatus,
                                shape = ButtonShape,
                                modifier = Modifier.height(44.dp)
                            ) { Text("Refresh") }
                        }
                    }
                }
            }
            if (unsupported) {
                Text(
                    text = "Unsupported kernel: RealRoot will refuse to run. See the About tab for supported kernels.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(top = 10.dp, start = 4.dp)
                )
            }
        }

        if (uiState.autoRootDisarmed) {
            item {
                Surface(
                    shape = GroupSingleShape,
                    color = MaterialTheme.colorScheme.tertiaryContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        IconBadge(
                            icon = Icons.Rounded.Warning,
                            container = MaterialTheme.colorScheme.onTertiaryContainer,
                            content = MaterialTheme.colorScheme.tertiaryContainer
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Auto-root was turned off",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Medium,
                                color = MaterialTheme.colorScheme.onTertiaryContainer
                            )
                            Text(
                                text = "An automatic attempt did not finish, so the boot-loop guard disabled it. Re-enable to try again after the next reboot.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onTertiaryContainer
                            )
                        }
                        TextButton(onClick = { onSetAutoRoot(true) }) {
                            Text(
                                text = "Re-enable",
                                color = MaterialTheme.colorScheme.onTertiaryContainer
                            )
                        }
                    }
                }
            }
        }

        // Root CTA (hidden while already rooted: show turn-off instead)
        item {
            SectionHeader(title = "Root")
            var managerExpanded by remember { mutableStateOf(false) }
                        ExposedDropdownMenuBox(
                            expanded = managerExpanded,
                            onExpandedChange = { if (!uiState.isExecuting) managerExpanded = it }
                        ) {
                            TextField(
                                value = uiState.managerKind.label,
                                onValueChange = {},
                                readOnly = true,
                                enabled = !uiState.isExecuting,
                                label = { Text("Manager") },
                                trailingIcon = {
                                    ExposedDropdownMenuDefaults.TrailingIcon(expanded = managerExpanded)
                                },
                                colors = TextFieldDefaults.colors(
                                    focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                                    unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHighest
                                ),
                                modifier = Modifier.menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable).fillMaxWidth()
                            )
                            ExposedDropdownMenu(
                                expanded = managerExpanded,
                                onDismissRequest = { managerExpanded = false }
                            ) {
                                ManagerKind.entries.forEach { kind ->
                                    val installed = kind in uiState.installedKinds
                                    DropdownMenuItem(
                                        text = {
                                            Text(
                                                text = kind.label,
                                                color = if (installed) MaterialTheme.colorScheme.onSurface
                                                else MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        },
                                        trailingIcon = {
                                            if (installed) {
                                                Icon(
                                                    imageVector = Icons.Rounded.Check,
                                                    contentDescription = null,
                                                    modifier = Modifier.size(18.dp)
                                                )
                                            } else {
                                                Text(
                                                    "Not installed",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                                )
                                            }
                                        },
                                        enabled = installed,
                                        onClick = {
                                            onSelectManager(kind)
                                            managerExpanded = false
                                        }
                                    )
                                }
                            }
                        }
                        if (uiState.installedKinds.isEmpty()) {
                            Text(
                                text = "No manager installed: install KernelSU-Next or KernelSU, then reopen RealRoot.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(top = 8.dp)
                            )
                        }
            Spacer(Modifier.height(12.dp))
            if (uiState.rooted) {
                Surface(shape = GroupSingleShape, color = CardColor, modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            IconBadge(
                                icon = Icons.Rounded.Check,
                                container = MaterialTheme.colorScheme.secondaryContainer,
                                content = MaterialTheme.colorScheme.onSecondaryContainer
                            )
                            Column(Modifier.weight(1f)) {
                                Text("Root is active", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Medium)
                                Text(
                                    "KernelSU is loaded this boot. Turning off unloads the module and reboots the phone; root is off after the restart.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        var showTurnOff by remember { mutableStateOf(false) }
                        Button(
                            onClick = { showTurnOff = true },
                            enabled = !uiState.isExecuting,
                            shape = ButtonShape,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.errorContainer,
                                contentColor = MaterialTheme.colorScheme.onErrorContainer
                            ),
                            modifier = Modifier.fillMaxWidth().padding(top = 12.dp).height(48.dp)
                        ) { Text("Turn off root & reboot", fontWeight = FontWeight.SemiBold) }
                        if (showTurnOff) {
                            AlertDialog(
                                onDismissRequest = { showTurnOff = false },
                                title = { Text("Turn off root?") },
                                text = { Text("This unloads the KernelSU module, restores SELinux enforcing, turns off Auto-root on boot, and reboots the phone. Root will be off after the restart (the parked exploit process is cleaned up too) and stays off until you Root now again or re-enable Auto-root. Unsaved work will be lost.") },
                                confirmButton = {
                                    TextButton(onClick = { showTurnOff = false; onTurnOffRoot() }) { Text("Turn off & reboot") }
                                },
                                dismissButton = {
                                    TextButton(onClick = { showTurnOff = false }) { Text("Cancel") }
                                }
                            )
                        }
                    }
                }
            } else {
            Button(
                onClick = onOneTapRoot,
                enabled = isReady && !uiState.isExecuting && !unsupported,
                shape = ButtonShape,
                modifier = Modifier.fillMaxWidth().height(56.dp)
            ) {
                if (uiState.isExecuting) {
                    ExpressiveSpinner()
                    Text("  Working…", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                } else {
                    Text("Root now", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                }
            }
            Text(
                text = "Deploys the exploit, loads the selected manager, and verifies `su`.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 8.dp)
            )
            }
        }

        // Progress: one grouped card, rows divided, current step emphasised.
        if (uiState.rootStep != RootStep.IDLE) {
            item {
                SectionHeader(title = "Progress")
                val steps = listOf(
                    RootStep.PREFLIGHT to "Check kernel",
                    RootStep.MANAGER to "KernelSU manager",
                    RootStep.RUNNING to "Run exploit",
                    RootStep.VERIFYING to "Verify su"
                )
                val reached = when (uiState.rootStep) {
                    RootStep.PREFLIGHT, RootStep.UNSUPPORTED -> 0
                    RootStep.MANAGER -> 1
                    RootStep.RUNNING -> 2
                    RootStep.VERIFYING -> 3
                    RootStep.SUCCESS, RootStep.FAILED -> 4
                    RootStep.IDLE -> -1
                }
                Surface(shape = GroupSingleShape, color = CardColor, modifier = Modifier.fillMaxWidth()) {
                    Column {
                        steps.forEachIndexed { index, (_, label) ->
                            if (index > 0) {
                                HorizontalDivider(
                                    modifier = Modifier.padding(start = 66.dp),
                                    color = MaterialTheme.colorScheme.outlineVariant
                                )
                            }
                            val failedIndex = uiState.progressFailedIndex
                            val done = if (failedIndex != null) index < failedIndex
                                else index < reached || uiState.rootStep == RootStep.SUCCESS
                            val active = index == reached && uiState.isExecuting
                            val failed = failedIndex == index ||
                                (uiState.rootStep == RootStep.UNSUPPORTED && index == 0)
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                IconBadge(
                                    icon = when {
                                        done -> Icons.Rounded.Check
                                        failed -> Icons.Rounded.Warning
                                        else -> Icons.Rounded.Info
                                    },
                                    container = when {
                                        done -> MaterialTheme.colorScheme.secondaryContainer
                                        failed -> MaterialTheme.colorScheme.errorContainer
                                        else -> MaterialTheme.colorScheme.surfaceContainerHighest
                                    },
                                    content = when {
                                        done -> MaterialTheme.colorScheme.onSecondaryContainer
                                        failed -> MaterialTheme.colorScheme.onErrorContainer
                                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                )
                                Text(
                                    text = label,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = if (active || done) FontWeight.Medium else FontWeight.Normal,
                                    color = if (index <= reached) MaterialTheme.colorScheme.onSurface
                                    else MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.weight(1f)
                                )
                                if (active) ExpressiveSpinner(small = true)
                            }
                        }
                    }
                }
                if (uiState.rootStep == RootStep.SUCCESS) {
                    Text(
                        text = "Root ready. Open KernelSU-Next to manage grants.",
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(top = 10.dp, start = 4.dp)
                    )
                }
            }
        }

        // Options group
        item {
            SectionHeader(title = "Options")
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Surface(shape = GroupTopShape, color = CardColor) {
                    ToggleRowContent(
                        icon = Icons.Rounded.PowerSettingsNew,
                        tone = MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer,
                        title = "Auto-root on boot",
                        subtitle = "After a reboot, runs automatically once Shizuku is up; seamless with autostart-capable builds like Shizuku-Next.",
                        checked = uiState.autoRootEnabled,
                        onCheckedChange = onSetAutoRoot
                    )
                }
                Surface(shape = GroupBottomShape, color = CardColor) {
                    ToggleRowContent(
                        icon = Icons.Rounded.Terminal,
                        tone = MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer,
                        title = "Detached mode",
                        subtitle = "Run in the background, read the log afterwards. Recommended.",
                        checked = uiState.isDetachedMode,
                        onCheckedChange = onSetDetachedMode
                    )
                }
            }
            if (uiState.autoRootEnabled) {
                val ctx = LocalContext.current
                Text(
                    text = "On ColorOS, also allow Auto-start for RealRoot and set Battery to “No restrictions”: otherwise the boot receiver may never run.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 10.dp, start = 4.dp)
                )
                OutlinedButton(
                    onClick = {
                        runCatching {
                            ctx.startActivity(
                                android.content.Intent(
                                    android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                    android.net.Uri.parse("package:com.swopnil7.realroot")
                                )
                            )
                        }
                    },
                    shape = ButtonShape,
                    modifier = Modifier.fillMaxWidth().padding(top = 8.dp).height(44.dp)
                ) { Text("Open app settings") }
            }
            FilledTonalButton(
                onClick = onOpenLog,
                shape = ButtonShape,
                modifier = Modifier.fillMaxWidth().padding(top = 12.dp).height(48.dp)
            ) { Text("Open Log") }
        }

        // Warning (collapsed by default: tap to expand the safety notes)
        item {
            var warningExpanded by remember { mutableStateOf(false) }
            Surface(
                shape = GroupSingleShape,
                color = MaterialTheme.colorScheme.tertiaryContainer,
                modifier = Modifier.fillMaxWidth(),
                onClick = { warningExpanded = !warningExpanded }
            ) {
                Column {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        IconBadge(
                            icon = Icons.Rounded.Warning,
                            container = MaterialTheme.colorScheme.onTertiaryContainer,
                            content = MaterialTheme.colorScheme.tertiaryContainer
                        )
                        Text(
                            text = "Temporary root: safety notes",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.onTertiaryContainer,
                            modifier = Modifier.weight(1f)
                        )
                        Icon(
                            imageVector = if (warningExpanded) Icons.Rounded.KeyboardArrowUp
                            else Icons.Rounded.KeyboardArrowDown,
                            contentDescription = if (warningExpanded) "Collapse" else "Expand",
                            tint = MaterialTheme.colorScheme.onTertiaryContainer,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                    if (warningExpanded) {
                        Text(
                            text = "Temporary root: gone after reboot (repeat Root now each boot). " +
                                "If a run fails with “base calibration failed”, reboot before retrying. " +
                                "Never kill the parked exploit process; rebooting cleans it up.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onTertiaryContainer,
                            modifier = Modifier.padding(start = 14.dp, end = 14.dp, bottom = 12.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun IconBadge(icon: ImageVector, container: Color, content: Color) {
    Surface(shape = CircleShape, color = container, contentColor = content) {
        Box(modifier = Modifier.size(40.dp), contentAlignment = Alignment.Center) {
            Icon(imageVector = icon, contentDescription = null, modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
private fun ToggleRowContent(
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
        IconBadge(icon = icon, container = tone.first, content = tone.second)
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Medium)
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

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun ExpressiveSpinner(small: Boolean = false) {
    LoadingIndicator(modifier = Modifier.size(if (small) 18.dp else 22.dp))
}
