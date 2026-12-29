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
 * Paleta "informe clínico": fondo porcelana, tinta azul marino y colores con significado fijo.
 *   Arteria  = viaja sin cifrar (lo grave)
 *   Vena     = cifrado, solo vemos metadatos
 *   Quirófano= descifrado por FDT o bloqueado a tiempo
 *   Yodo     = aviso / datos en HTTPS
 */
val Porcelain = Color(0xFFF1F4F7)
val Paper = Color(0xFFFFFFFF)
val Ink = Color(0xFF13233A)
val Slate = Color(0xFF5B6B80)
val Hairline = Color(0xFFD9E1E9)
val Artery = Color(0xFFC62839)
val Vein = Color(0xFF2F5FD0)
val Surgical = Color(0xFF0E8070)
val Iodine = Color(0xFFB7791F)

private val scheme = lightColorScheme(
    primary = Ink, onPrimary = Paper,
    secondary = Surgical, onSecondary = Paper,
    tertiary = Vein,
    error = Artery, onError = Paper,
    background = Porcelain, onBackground = Ink,
    surface = Paper, onSurface = Ink,
    surfaceVariant = Porcelain, onSurfaceVariant = Slate,
    surfaceContainer = Paper, surfaceContainerHigh = Paper, surfaceContainerLow = Porcelain,
    surfaceContainerLowest = Paper, surfaceContainerHighest = Porcelain,
    secondaryContainer = Color(0xFFDCEFEA), onSecondaryContainer = Ink,
    outline = Hairline, outlineVariant = Hairline,
)

/** Serif para títulos (tono de informe), sans para el texto, mono solo para lo capturado. */
private val type = Typography(
    headlineMedium = TextStyle(fontFamily = FontFamily.Serif, fontWeight = FontWeight.SemiBold, fontSize = 28.sp, lineHeight = 34.sp, color = Ink),
    headlineSmall = TextStyle(fontFamily = FontFamily.Serif, fontWeight = FontWeight.SemiBold, fontSize = 23.sp, lineHeight = 29.sp, color = Ink),
    titleLarge = TextStyle(fontFamily = FontFamily.Serif, fontWeight = FontWeight.SemiBold, fontSize = 19.sp, lineHeight = 25.sp),
    titleMedium = TextStyle(fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.SemiBold, fontSize = 16.sp, lineHeight = 22.sp),
    titleSmall = TextStyle(fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, lineHeight = 20.sp),
    bodyLarge = TextStyle(fontFamily = FontFamily.SansSerif, fontSize = 16.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontFamily = FontFamily.SansSerif, fontSize = 14.sp, lineHeight = 21.sp),
    bodySmall = TextStyle(fontFamily = FontFamily.SansSerif, fontSize = 12.sp, lineHeight = 17.sp, color = Slate),
    labelLarge = TextStyle(fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.SemiBold, fontSize = 14.sp),
    labelMedium = TextStyle(fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.Medium, fontSize = 12.sp),
)

val Mono = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.5.sp, lineHeight = 18.sp, color = Ink)

@Composable
fun FdtTheme(content: @Composable () -> Unit) = MaterialTheme(colorScheme = scheme, typography = type, content = content)

fun transportColor(t: Transport): Color = when (t) {
    Transport.HTTP, Transport.TCP_EN_CLARO -> Artery
    Transport.HTTPS_DESCIFRADO -> Surgical
    Transport.HTTPS_NO_DESCIFRABLE -> Iodine
    Transport.HTTPS_METADATOS -> Vein
    else -> Slate
}

fun categoryColor(c: PiiCategory): Color = when (c) {
    PiiCategory.SALUD -> Artery
    PiiCategory.PROPIO -> Color(0xFF8E1B3A)
    PiiCategory.CREDENCIAL -> Iodine
    PiiCategory.UBICACION -> Color(0xFF6B46C1)
    PiiCategory.CONTACTO, PiiCategory.IDENTIDAD -> Vein
    PiiCategory.DISPOSITIVO -> Slate
}

/** Nombre corto para la UI. */
fun categoryShort(c: PiiCategory): String = when (c) {
    PiiCategory.SALUD -> "Cuerpo y salud"
    PiiCategory.IDENTIDAD -> "Identidad"
    PiiCategory.CONTACTO -> "Contacto"
    PiiCategory.UBICACION -> "Ubicación"
    PiiCategory.CREDENCIAL -> "Credenciales"
    PiiCategory.DISPOSITIVO -> "Dispositivo"
    PiiCategory.PROPIO -> "Tus datos"
}

fun formatBytes(b: Long): String = when {
    b < 1024 -> "$b B"
    b < 1024 * 1024 -> "%.1f KB".format(b / 1024.0)
    else -> "%.1f MB".format(b / 1024.0 / 1024.0)
}

private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
fun formatTime(t: Long): String = synchronized(timeFmt) { timeFmt.format(Date(t)) }

fun ago(t: Long, now: Long = System.currentTimeMillis()): String {
    val s = (now - t) / 1000
    return when {
        s < 5 -> "ahora"
        s < 60 -> "hace $s s"
        s < 3600 -> "hace ${s / 60} min"
        else -> formatTime(t)
    }
}
