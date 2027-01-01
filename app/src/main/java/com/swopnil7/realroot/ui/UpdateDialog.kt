package com.swopnil7.realroot.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearWavyProgressIndicator
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.swopnil7.realroot.ui.components.ReleaseNotesContent
import com.swopnil7.realroot.ui.theme.LocalTerminalPalette

private val DialogButtonShape = RoundedCornerShape(20.dp)

private enum class UpdateDialogPhase {
    AVAILABLE,
    DOWNLOADING,
    INSTALLING,
    DOWNLOADED,
    INSTALLED,
    FAILED
}

private sealed interface UpdateDialogModel {
    val update: AvailableUpdateUi
    val phase: UpdateDialogPhase

    data class Available(override val update: AvailableUpdateUi) : UpdateDialogModel {
        override val phase = UpdateDialogPhase.AVAILABLE
    }

    data class Downloading(
        override val update: AvailableUpdateUi,
        val progress: Float?
    ) : UpdateDialogModel {
        override val phase = UpdateDialogPhase.DOWNLOADING
    }

    data class Installing(override val update: AvailableUpdateUi) : UpdateDialogModel {
        override val phase = UpdateDialogPhase.INSTALLING
    }

    data class Downloaded(
        override val update: AvailableUpdateUi,
        val installBlocked: Boolean,
        val reason: String?
    ) : UpdateDialogModel {
        override val phase = UpdateDialogPhase.DOWNLOADED
    }

    data class Installed(override val update: AvailableUpdateUi) : UpdateDialogModel {
        override val phase = UpdateDialogPhase.INSTALLED
    }

    data class Failed(
        override val update: AvailableUpdateUi,
        val message: String
    ) : UpdateDialogModel {
        override val phase = UpdateDialogPhase.FAILED
    }
}

private fun UpdateCheckState.toDialogModel(): UpdateDialogModel? = when (this) {
    is UpdateCheckState.Available -> UpdateDialogModel.Available(update)
    is UpdateCheckState.Downloading -> UpdateDialogModel.Downloading(update, progress)
    is UpdateCheckState.Installing -> UpdateDialogModel.Installing(update)
    is UpdateCheckState.Downloaded -> UpdateDialogModel.Downloaded(update, installBlocked, reason)
    is UpdateCheckState.Installed -> UpdateDialogModel.Installed(update)
    is UpdateCheckState.Failed -> update?.let { UpdateDialogModel.Failed(it, message) }
    else -> null
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun UpdateDialog(
    state: UpdateCheckState,
    onDismiss: () -> Unit,
    onDownload: () -> Unit,
    onCancelDownload: () -> Unit,
    onInstall: () -> Unit,
    onRetry: () -> Unit,
    onDone: () -> Unit
) {
    val model = state.toDialogModel() ?: return
    val effects = MaterialTheme.motionScheme.defaultEffectsSpec<Float>()
    val spatial = MaterialTheme.motionScheme.defaultSpatialSpec<IntSize>()
    val palette = LocalTerminalPalette.current
    val dismissible = when (model.phase) {
        UpdateDialogPhase.AVAILABLE,
        UpdateDialogPhase.DOWNLOADED,
        UpdateDialogPhase.INSTALLED,
        UpdateDialogPhase.FAILED -> true
        UpdateDialogPhase.DOWNLOADING,
        UpdateDialogPhase.INSTALLING -> false
    }
    Dialog(
        onDismissRequest = { if (dismissible) onDismiss() },
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = dismissible,
            dismissOnClickOutside = dismissible
        )
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = 0.42f))
                .pointerInput(dismissible) {
                    detectTapGestures { if (dismissible) onDismiss() }
                }
                .padding(horizontal = 16.dp, vertical = 24.dp),
            contentAlignment = Alignment.Center
        ) {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 560.dp)
                    .pointerInput(Unit) { detectTapGestures { } },
                shape = MaterialTheme.shapes.extraLarge,
                color = palette.bg,
                contentColor = MaterialTheme.colorScheme.onSurface,
                shadowElevation = 18.dp
            ) {
                Column(
                    modifier = Modifier.padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(20.dp)
                ) {
                    UpdateDialogHeader(model)
                    AnimatedContent(
                        targetState = model,
                        contentKey = { it.phase },
                        transitionSpec = {
                            (fadeIn(effects) togetherWith fadeOut(effects)).using(
                                SizeTransform(clip = false) { _, _ -> spatial }
                            )
                        },
                        label = "updateDialogContent"
                    ) { target ->
                        UpdateDialogBody(
                            model = target,
                            onDismiss = onDismiss,
                            onDownload = onDownload,
                            onCancelDownload = onCancelDownload,
                            onInstall = onInstall,
                            onRetry = onRetry,
                            onDone = onDone
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun UpdateDialogHeader(model: UpdateDialogModel) {
    val label = when (model.phase) {
        UpdateDialogPhase.AVAILABLE -> "Update available"
        UpdateDialogPhase.DOWNLOADING -> "Downloading update"
        UpdateDialogPhase.INSTALLING -> "Installing update"
        UpdateDialogPhase.DOWNLOADED -> "Ready to install"
        UpdateDialogPhase.INSTALLED -> "Update installed"
        UpdateDialogPhase.FAILED -> "Update failed"
    }
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Surface(
            shape = CircleShape,
            color = MaterialTheme.colorScheme.primaryContainer,
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer
        ) {
            Box(modifier = Modifier.size(52.dp), contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = Icons.Rounded.SystemUpdate,
                    contentDescription = null,
                    modifier = Modifier.size(26.dp)
                )
            }
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontWeight = FontWeight.Medium
            )
            Text(
                text = "RealRoot v${model.update.versionName}",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun UpdateDialogBody(
    model: UpdateDialogModel,
    onDismiss: () -> Unit,
    onDownload: () -> Unit,
    onCancelDownload: () -> Unit,
    onInstall: () -> Unit,
    onRetry: () -> Unit,
    onDone: () -> Unit
) {
    when (model) {
        is UpdateDialogModel.Available -> DialogBodyLayout(
            content = { ReleaseNotesPanel(model.update) },
            actions = {
                DialogActions {
                    DialogTextButton("Later", onDismiss)
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = onDownload,
                        shape = DialogButtonShape,
                        modifier = Modifier.height(48.dp)
                    ) {
                        Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Download")
                    }
                }
            }
        )
        is UpdateDialogModel.Downloading -> DialogBodyLayout(
            content = {
                Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    Text(
                        text = if (model.progress != null) {
                            "Downloading the update package."
                        } else {
                            "Preparing the download."
                        },
                        style = MaterialTheme.typography.bodyLarge.copy(
                            fontSize = 12.8.sp,
                            lineHeight = 18.sp
                        ),
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (model.progress != null) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.Bottom
                        ) {
                            Text(
                                text = "${(model.progress * 100).toInt()}%",
                                style = MaterialTheme.typography.headlineMedium,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary
                            )
                            DownloadSizeLabel(model.update.apkSizeBytes, model.progress)
                        }
                        LinearWavyProgressIndicator(
                            progress = { model.progress },
                            modifier = Modifier.fillMaxWidth(),
                            color = MaterialTheme.colorScheme.primary,
                            trackColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.22f)
                        )
                    } else {
                        LinearWavyProgressIndicator(
                            modifier = Modifier.fillMaxWidth(),
                            color = MaterialTheme.colorScheme.primary,
                            trackColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.22f)
                        )
                    }
                }
            },
            actions = {
                DialogActions {
                    DialogTextButton("Cancel", onCancelDownload)
                }
            }
        )
        is UpdateDialogModel.Installing -> DialogBodyLayout(content = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                LoadingIndicator(
                    modifier = Modifier.size(56.dp),
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "Installing through Shizuku",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "RealRoot will restart automatically when installation finishes.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center
                )
            }
        })
        is UpdateDialogModel.Downloaded -> DialogBodyLayout(
            content = {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    StatusBadge(Icons.Rounded.SystemUpdate)
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = if (model.installBlocked) {
                                "Install permission needed"
                            } else {
                                "Ready for the system installer"
                            },
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = if (model.installBlocked) {
                                "Allow RealRoot to install updates, then continue with the system installer."
                            } else {
                                "The update is downloaded. Use the system installer to finish."
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (!model.reason.isNullOrBlank()) {
                            Text(
                                text = "Shizuku: ${model.reason}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.72f)
                            )
                        }
                    }
                }
            },
            actions = {
                DialogActions {
                    DialogTextButton("Later", onDismiss)
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = onInstall,
                        shape = DialogButtonShape,
                        modifier = Modifier.height(48.dp)
                    ) {
                        Text(if (model.installBlocked) "Allow installs" else "Install")
                    }
                }
            }
        )
        is UpdateDialogModel.Installed -> DialogBodyLayout(
            content = {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Surface(
                        shape = CircleShape,
                        color = MaterialTheme.colorScheme.primaryContainer,
                        contentColor = MaterialTheme.colorScheme.onPrimaryContainer
                    ) {
                        Box(modifier = Modifier.size(60.dp), contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.Check,
                                contentDescription = null,
                                modifier = Modifier.size(30.dp)
                            )
                        }
                    }
                    Text(
                        text = "RealRoot v${model.update.versionName} is installed",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                        textAlign = TextAlign.Center
                    )
                    Text(
                        text = "Reopen RealRoot if it does not restart on its own.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )
                }
            },
            actions = {
                DialogActions {
                    Button(
                        onClick = onDone,
                        shape = DialogButtonShape,
                        modifier = Modifier.height(48.dp)
                    ) {
                        Text("Close")
                    }
                }
            }
        )
        is UpdateDialogModel.Failed -> DialogBodyLayout(
            content = {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Surface(
                        shape = CircleShape,
                        color = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer
                    ) {
                        Box(modifier = Modifier.size(44.dp), contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.Warning,
                                contentDescription = null,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                    }
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = "Couldn't finish updating",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = model.message,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            },
            actions = {
                DialogActions {
                    DialogTextButton("Close", onDismiss)
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = onRetry,
                        shape = DialogButtonShape,
                        modifier = Modifier.height(48.dp)
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Retry")
                    }
                }
            }
        )
    }
}

@Composable
private fun DialogBodyLayout(
    content: @Composable () -> Unit,
    actions: (@Composable () -> Unit)? = null
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(20.dp)
    ) {
        content()
        if (actions != null) {
            Box(modifier = Modifier.fillMaxWidth()) {
                actions()
            }
        }
    }
}

@Composable
private fun ReleaseNotesPanel(update: AvailableUpdateUi) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        contentColor = MaterialTheme.colorScheme.onSurface
    ) {
        Column(
            modifier = Modifier.padding(vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "What's new",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.SemiBold
                )
                if (update.apkSizeBytes > 0) {
                    Text(
                        text = formatBytes(update.apkSizeBytes),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            ScrollableReleaseNotes(
                text = update.releaseNotes,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 260.dp)
            )
        }
    }
}

@Composable
private fun ScrollableReleaseNotes(text: String, modifier: Modifier = Modifier) {
    val scrollState = rememberScrollState()
    var viewportHeight by remember { mutableIntStateOf(0) }
    val trackColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.16f)
    val thumbColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.85f)
    Box(modifier = modifier) {
        ReleaseNotesContent(
            text = text,
            modifier = Modifier
                .fillMaxWidth()
                .onSizeChanged { viewportHeight = it.height }
                .verticalScroll(scrollState)
                .padding(start = 16.dp, end = 24.dp),
            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
            headingColor = MaterialTheme.colorScheme.onSurface
        )
        if (scrollState.maxValue > 0 && viewportHeight > 0) {
            val density = LocalDensity.current
            Canvas(
                modifier = Modifier
                    .matchParentSize()
            ) {
                val barWidth = with(density) { 4.dp.toPx() }
                val barInset = with(density) { 8.dp.toPx() }
                val barLeft = size.width - barInset - barWidth
                val thumbHeight = (viewportHeight.toFloat() * viewportHeight /
                    (viewportHeight + scrollState.maxValue).toFloat())
                    .coerceAtLeast(with(density) { 24.dp.toPx() })
                    .coerceAtMost(size.height)
                val maxOffset = size.height - thumbHeight
                val offset = if (scrollState.maxValue > 0) {
                    scrollState.value.toFloat() / scrollState.maxValue * maxOffset
                } else {
                    0f
                }
                val radius = CornerRadius(barWidth / 2f, barWidth / 2f)
                drawRoundRect(
                    color = trackColor,
                    topLeft = Offset(barLeft, 0f),
                    size = Size(barWidth, size.height),
                    cornerRadius = radius
                )
                drawRoundRect(
                    color = thumbColor,
                    topLeft = Offset(barLeft, offset),
                    size = Size(barWidth, thumbHeight),
                    cornerRadius = radius
                )
            }
        }
    }
}

@Composable
private fun DownloadSizeLabel(sizeBytes: Long, progress: Float) {
    if (sizeBytes <= 0) return
    val total = sizeBytes / 1_048_576.0
    val downloaded = total * progress.coerceIn(0f, 1f)
    Text(
        text = "%.1f of %.1f MB".format(downloaded, total),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
}

private fun formatBytes(bytes: Long): String =
    "%.1f MB".format(bytes / 1_048_576.0)

@Composable
private fun StatusBadge(icon: ImageVector) {
    Surface(
        shape = CircleShape,
        color = MaterialTheme.colorScheme.primaryContainer,
        contentColor = MaterialTheme.colorScheme.onPrimaryContainer
    ) {
        Box(modifier = Modifier.size(44.dp), contentAlignment = Alignment.Center) {
            Icon(imageVector = icon, contentDescription = null, modifier = Modifier.size(22.dp))
        }
    }
}

@Composable
private fun DialogActions(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit
) {
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End,
        verticalAlignment = Alignment.CenterVertically,
        content = { content() }
    )
}

@Composable
private fun DialogTextButton(label: String, onClick: () -> Unit) {
    TextButton(
        onClick = onClick,
        shape = DialogButtonShape,
        colors = ButtonDefaults.textButtonColors(
            contentColor = MaterialTheme.colorScheme.onSurface
        ),
        contentPadding = PaddingValues(horizontal = 18.dp),
        modifier = Modifier.height(48.dp)
    ) {
        Text(label)
    }
}
