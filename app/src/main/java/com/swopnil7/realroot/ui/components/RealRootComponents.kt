package com.swopnil7.realroot.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.swopnil7.realroot.ui.theme.LocalTerminalPalette
import java.util.Locale

/** Small scheme-toned status pill with an icon. Colors come from the caller (scheme roles). */
@Composable
fun StatusPill(
    label: String,
    containerColor: Color,
    contentColor: Color,
    icon: ImageVector? = null,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier,
        shape = MaterialTheme.shapes.extraSmall,
        color = containerColor,
        contentColor = contentColor
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            if (icon != null) {
                Icon(imageVector = icon, contentDescription = null, modifier = Modifier.size(14.dp))
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold
            )
        }
    }
}

/** BirthMark-style section label: uppercase labelMedium, primary, tracked out. */
@Composable
fun SectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    trailing: (@Composable () -> Unit)? = null
) {
    val locale = LocalConfiguration.current.locales[0]
    Row(
        modifier = modifier.fillMaxWidth().padding(start = 4.dp, bottom = 6.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = title.uppercase(locale),
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.primary,
            letterSpacing = 1.2.sp,
            fontWeight = FontWeight.SemiBold
        )
        trailing?.invoke()
    }
}

/**
 * Label/value row with a fixed label column; the value takes the
 * remaining width and wraps instead of truncating, so long tokens
 * (kernel releases) stay readable and rows align with each other.
 */
@Composable
fun KeyValueRow(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    monospaceValue: Boolean = false,
    valueColor: Color = MaterialTheme.colorScheme.onSurface
) {
    Row(
        modifier = modifier.fillMaxWidth().padding(vertical = 2.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(92.dp)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = if (monospaceValue) FontFamily.Monospace else FontFamily.Default,
            fontWeight = FontWeight.Medium,
            color = valueColor,
            modifier = Modifier.weight(1f)
        )
    }
}

@Composable
fun resolveLogLineColor(logLine: String): Color {
    val palette = LocalTerminalPalette.current
    return when {
        logLine.contains("[ERROR]", ignoreCase = true) ||
            logLine.contains("[STDERR]", ignoreCase = true) -> palette.red
        logLine.contains("[WARN]", ignoreCase = true) -> palette.yellow
        logLine.contains("[PREPARE]", ignoreCase = true) ||
            logLine.contains("[DETACHED", ignoreCase = true) ||
            logLine.contains("[PROCESS ENDED]", ignoreCase = true) -> palette.purple
        logLine.contains("[STDOUT", ignoreCase = true) ||
            logLine.contains("GRANTED", ignoreCase = true) ||
            logLine.contains("successful", ignoreCase = true) -> palette.green
        logLine.contains("[LOG READ]", ignoreCase = true) ||
            logLine.contains("[BG LOG]", ignoreCase = true) -> palette.cyan
        else -> palette.text
    }
}

@Composable
fun LogLineText(
    logLine: String,
    modifier: Modifier = Modifier,
    fontSizeSp: Int = 12
) {
    Text(
        text = logLine,
        fontFamily = FontFamily.Monospace,
        fontSize = fontSizeSp.sp,
        lineHeight = (fontSizeSp + 5).sp,
        color = resolveLogLineColor(logLine),
        modifier = modifier
    )
}
