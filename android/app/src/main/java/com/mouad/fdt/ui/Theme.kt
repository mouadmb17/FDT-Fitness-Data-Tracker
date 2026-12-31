package com.mouad.fdt.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.mouad.fdt.core.model.PiiCategory
import com.mouad.fdt.core.model.Transport
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/*
 * Neutral surfaces; colour is used only for state.
 *   Leak    = sent without encryption (the serious case)
 *   Caution = personal data inside HTTPS, or a known issue
 *   Safe    = blocked in time, or the app rejects fake certificates
 *   Info    = encrypted, only metadata visible
 */
val Backdrop = Color(0xFFF3F4F6)
val Paper = Color(0xFFFFFFFF)
val Ink = Color(0xFF17191C)
val Muted = Color(0xFF6E737B)
val Line = Color(0xFFE5E7EB)
val Fill = Color(0xFFF0F1F3)
val Leak = Color(0xFFD12C3F)
val Caution = Color(0xFFB86E00)
val Safe = Color(0xFF12805C)
val Info = Color(0xFF2E62D9)

private val scheme = lightColorScheme(
    primary = Ink, onPrimary = Paper,
    secondary = Safe, onSecondary = Paper,
    tertiary = Info,
    error = Leak, onError = Paper,
    background = Backdrop, onBackground = Ink,
    surface = Paper, onSurface = Ink,
    surfaceVariant = Fill, onSurfaceVariant = Muted,
    surfaceContainer = Paper, surfaceContainerHigh = Paper, surfaceContainerLow = Backdrop,
    surfaceContainerLowest = Paper, surfaceContainerHighest = Fill,
    secondaryContainer = Fill, onSecondaryContainer = Ink,
    outline = Line, outlineVariant = Line,
)

private val sans = FontFamily.Default

private val type = Typography(
    headlineLarge = TextStyle(fontFamily = sans, fontWeight = FontWeight.SemiBold, fontSize = 30.sp, lineHeight = 36.sp, letterSpacing = (-0.4).sp, color = Ink),
    headlineSmall = TextStyle(fontFamily = sans, fontWeight = FontWeight.SemiBold, fontSize = 22.sp, lineHeight = 28.sp, letterSpacing = (-0.2).sp, color = Ink),
    titleLarge = TextStyle(fontFamily = sans, fontWeight = FontWeight.SemiBold, fontSize = 19.sp, lineHeight = 25.sp),
    titleMedium = TextStyle(fontFamily = sans, fontWeight = FontWeight.SemiBold, fontSize = 17.sp, lineHeight = 23.sp),
    titleSmall = TextStyle(fontFamily = sans, fontWeight = FontWeight.Medium, fontSize = 15.sp, lineHeight = 21.sp),
    bodyLarge = TextStyle(fontFamily = sans, fontSize = 16.sp, lineHeight = 23.sp),
    bodyMedium = TextStyle(fontFamily = sans, fontSize = 15.sp, lineHeight = 21.sp),
    bodySmall = TextStyle(fontFamily = sans, fontSize = 13.sp, lineHeight = 18.sp, color = Muted),
    labelLarge = TextStyle(fontFamily = sans, fontWeight = FontWeight.Medium, fontSize = 15.sp),
    labelMedium = TextStyle(fontFamily = sans, fontWeight = FontWeight.Medium, fontSize = 13.sp),
    labelSmall = TextStyle(fontFamily = sans, fontWeight = FontWeight.Medium, fontSize = 12.sp),
)

val Mono = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.5.sp, lineHeight = 18.sp, color = Ink)

@Composable
fun FdtTheme(content: @Composable () -> Unit) = MaterialTheme(colorScheme = scheme, typography = type, content = content)

fun transportColor(t: Transport): Color = when (t) {
    Transport.HTTP, Transport.TCP_EN_CLARO -> Leak
    Transport.HTTPS_DESCIFRADO -> Caution
    Transport.HTTPS_NO_DESCIFRABLE -> Safe
    Transport.HTTPS_METADATOS -> Info
    else -> Muted
}

/** Short transport label for lists. */
fun transportShort(t: Transport): String = when (t) {
    Transport.HTTP -> "Unencrypted"
    Transport.TCP_EN_CLARO -> "Unencrypted TCP"
    Transport.HTTPS_DESCIFRADO -> "Decrypted"
    Transport.HTTPS_METADATOS -> "Encrypted"
    Transport.HTTPS_NO_DESCIFRABLE -> "Encrypted, verified"
    Transport.UDP -> "UDP"
    Transport.OTRO -> "Other"
    Transport.PENDIENTE -> "Analyzing"
}

fun isCleartext(t: Transport) = t == Transport.HTTP || t == Transport.TCP_EN_CLARO

fun categoryColor(c: PiiCategory): Color = when (c) {
    PiiCategory.SALUD, PiiCategory.PROPIO, PiiCategory.CREDENCIAL, PiiCategory.UBICACION -> Leak
    PiiCategory.CONTACTO, PiiCategory.IDENTIDAD -> Caution
    PiiCategory.DISPOSITIVO -> Muted
}

/** Short category name for the UI. */
fun categoryShort(c: PiiCategory): String = when (c) {
    PiiCategory.SALUD -> "Health"
    PiiCategory.IDENTIDAD -> "Identity"
    PiiCategory.CONTACTO -> "Contact"
    PiiCategory.UBICACION -> "Location"
    PiiCategory.CREDENCIAL -> "Credentials"
    PiiCategory.DISPOSITIVO -> "Device ID"
    PiiCategory.PROPIO -> "Your data"
}

fun formatBytes(b: Long): String = when {
    b < 1024 -> "$b B"
    b < 1024 * 1024 -> String.format(Locale.US, "%.1f KB", b / 1024.0)
    else -> String.format(Locale.US, "%.1f MB", b / 1024.0 / 1024.0)
}

private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)
fun formatTime(t: Long): String = synchronized(timeFmt) { timeFmt.format(Date(t)) }

fun ago(t: Long, now: Long = System.currentTimeMillis()): String {
    val s = (now - t) / 1000
    return when {
        s < 5 -> "now"
        s < 60 -> "${s}s ago"
        s < 3600 -> "${s / 60} min ago"
        else -> formatTime(t)
    }
}

/** "1 connection", "3 connections". */
fun plural(n: Int, one: String, many: String = one + "s") = "$n ${if (n == 1) one else many}"
