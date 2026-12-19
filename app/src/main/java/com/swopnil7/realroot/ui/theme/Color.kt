package com.swopnil7.realroot.ui.theme

import androidx.compose.ui.graphics.Color

// Brand & Accent: Precision Technical Emerald / Slate
val EmeraldDark = Color(0xFF2EE6A8)
val OnEmeraldDark = Color(0xFF003826)
val EmeraldContainerDark = Color(0xFF005138)
val OnEmeraldContainerDark = Color(0xFF7BF8C8)

val SlateBlueDark = Color(0xFF8EC5FC)
val OnSlateBlueDark = Color(0xFF003258)
val SlateBlueContainerDark = Color(0xFF1A4971)
val OnSlateBlueContainerDark = Color(0xFFCDE5FF)

val AmberDark = Color(0xFFFFC266)
val OnAmberDark = Color(0xFF452B00)
val AmberContainerDark = Color(0xFF633F00)
val OnAmberContainerDark = Color(0xFFFFDDB0)

val ErrorDark = Color(0xFFFF6B6B)
val OnErrorDark = Color(0xFF5F0008)
val ErrorContainerDark = Color(0xFF8C1D24)
val OnErrorContainerDark = Color(0xFFFFDAD8)

val BgDark = Color(0xFF0B0F14)
val SurfaceDark = Color(0xFF10151C)
val SurfaceContainerLowDark = Color(0xFF141B24)
val SurfaceContainerDark = Color(0xFF18202B)
val SurfaceContainerHighDark = Color(0xFF1F2937)
val SurfaceContainerHighestDark = Color(0xFF283444)
val OnSurfaceDark = Color(0xFFE6EDF3)
val OnSurfaceVariantDark = Color(0xFF9BA7B4)
val OutlineDark = Color(0xFF4A5568)
val OutlineVariantDark = Color(0xFF2B3544)

// Light Palette
val EmeraldLight = Color(0xFF006C4E)
val OnEmeraldLight = Color(0xFFFFFFFF)
val EmeraldContainerLight = Color(0xFFB5F5DA)
val OnEmeraldContainerLight = Color(0xFF002116)

val SlateBlueLight = Color(0xFF245B8C)
val OnSlateBlueLight = Color(0xFFFFFFFF)
val SlateBlueContainerLight = Color(0xFFD2E5FA)
val OnSlateBlueContainerLight = Color(0xFF001C37)

val AmberLight = Color(0xFF8A5000)
val OnAmberLight = Color(0xFFFFFFFF)
val AmberContainerLight = Color(0xFFFFDDB0)
val OnAmberContainerLight = Color(0xFF2C1700)

val ErrorLight = Color(0xFFBA1A1A)
val OnErrorLight = Color(0xFFFFFFFF)
val ErrorContainerLight = Color(0xFFFFDAD6)
val OnErrorContainerLight = Color(0xFF410002)

val BgLight = Color(0xFFF5F7FA)
val SurfaceLight = Color(0xFFFFFFFF)
val SurfaceContainerLowLight = Color(0xFFF8FAFC)
val SurfaceContainerLight = Color(0xFFEEF2F6)
val SurfaceContainerHighLight = Color(0xFFE4E9F0)
val SurfaceContainerHighestLight = Color(0xFFD9E0EA)
val OnSurfaceLight = Color(0xFF111827)
val OnSurfaceVariantLight = Color(0xFF526071)
val OutlineLight = Color(0xFF7B8794)
val OutlineVariantLight = Color(0xFFD5DCE4)

// Semantic Status & Terminal Palette
object RealRootColors {
    val StatusReady = Color(0xFF22C55E)
    val StatusWarning = Color(0xFFF59E0B)
    val StatusError = Color(0xFFEF4444)
    val StatusInfo = Color(0xFF38BDF8)

    val TerminalBg = Color(0xFF0D1117)
    val TerminalSurface = Color(0xFF161B22)
    val TerminalBorder = Color(0xFF262E3A)
    val TerminalText = Color(0xFFE6EDF3)
    val TerminalMuted = Color(0xFF7D8590)
    val TerminalGreen = Color(0xFF3FB950)
    val TerminalRed = Color(0xFFF85149)
    val TerminalYellow = Color(0xFFD29922)
    val TerminalPurple = Color(0xFFA371F7)
    val TerminalCyan = Color(0xFF58A6FF)
}

/** Theme-aware console palette: a light panel in light mode, not a black box. */
data class TerminalPalette(
    val bg: Color,
    val text: Color,
    val muted: Color,
    val green: Color,
    val red: Color,
    val yellow: Color,
    val purple: Color,
    val cyan: Color
)

val DarkTerminalPalette = TerminalPalette(
    bg = Color(0xFF0D1117),
    text = Color(0xFFE6EDF3),
    muted = Color(0xFF7D8590),
    green = Color(0xFF3FB950),
    red = Color(0xFFF85149),
    yellow = Color(0xFFD29922),
    purple = Color(0xFFA371F7),
    cyan = Color(0xFF58A6FF)
)

val LightTerminalPalette = TerminalPalette(
    bg = Color(0xFFF6F8FA),
    text = Color(0xFF1F2328),
    muted = Color(0xFF656D76),
    green = Color(0xFF1A7F37),
    red = Color(0xFFCF222E),
    yellow = Color(0xFF9A6700),
    purple = Color(0xFF8250DF),
    cyan = Color(0xFF0969DA)
)
