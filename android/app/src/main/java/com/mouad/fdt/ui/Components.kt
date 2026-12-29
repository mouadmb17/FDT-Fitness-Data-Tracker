package com.mouad.fdt.ui

import android.graphics.Bitmap
import android.provider.Settings
import android.util.LruCache
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlin.math.PI
import kotlin.math.exp
import kotlin.math.max
import kotlin.math.sin

// ----------------------------------------------------------------------------- estructura

@Composable
fun ScreenTitle(title: String, subtitle: String? = null, onBack: (() -> Unit)? = null, trailing: @Composable RowScope.() -> Unit = {}) {
    Column(Modifier.fillMaxWidth().padding(top = 8.dp, bottom = 12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (onBack != null) {
                IconButton(onClick = onBack, modifier = Modifier.padding(end = 4.dp)) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Volver", tint = Ink)
                }
            }
            Text(title, style = MaterialTheme.typography.headlineSmall, modifier = Modifier.weight(1f), maxLines = 2, overflow = TextOverflow.Ellipsis)
            trailing()
        }
        if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = Slate, modifier = Modifier.padding(top = 2.dp))
    }
}

/** Título de sección: frase normal en serif, sin mayúsculas forzadas. */
@Composable
fun SectionHeading(text: String, detail: String? = null) {
    Row(Modifier.fillMaxWidth().padding(top = 22.dp, bottom = 6.dp), verticalAlignment = Alignment.Bottom) {
        Text(text, style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
        if (detail != null) Text(detail, style = MaterialTheme.typography.bodySmall)
    }
}

/** Bloque blanco sobre el fondo porcelana. [edge] pinta una franja lateral con significado. */
@Composable
fun Sheet(modifier: Modifier = Modifier, edge: Color? = null, onClick: (() -> Unit)? = null, content: @Composable () -> Unit) {
    val shape = RoundedCornerShape(14.dp)
    Row(
        modifier.fillMaxWidth().height(IntrinsicSize.Min).clip(shape).background(Paper).border(1.dp, Hairline, shape)
            .let { if (onClick != null) it.clickable(onClick = onClick) else it }
    ) {
        if (edge != null) Box(Modifier.width(4.dp).fillMaxHeight().background(edge))
        Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp).weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) { content() }
    }
}

@Composable
fun RowDivider() = HorizontalDivider(color = Hairline, thickness = 1.dp)

/** Etiqueta: punto de color + texto, sin fondo tintado. */
@Composable
fun Tag(text: String, color: Color, modifier: Modifier = Modifier) {
    Row(modifier.border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(50)).padding(horizontal = 8.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(7.dp).background(color, CircleShape))
        Spacer(Modifier.width(5.dp))
        Text(text, color = Ink, fontSize = 11.5.sp, fontWeight = FontWeight.Medium, maxLines = 1)
    }
}

@Composable
fun KeyValue(key: String, value: String, valueColor: Color = Ink, mono: Boolean = false) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), verticalAlignment = Alignment.Top) {
        Text(key, style = MaterialTheme.typography.bodySmall, modifier = Modifier.width(112.dp).padding(top = 1.dp))
        Text(value, color = valueColor, style = if (mono) Mono else MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
    }
}

@Composable
fun Code(text: String) {
    Text(
        text, style = Mono,
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(Color(0xFFEAEFF4))
            .horizontalScroll(rememberScrollState()).padding(12.dp),
    )
}

@Composable
fun EmptyState(title: String, body: String) {
    Column(Modifier.fillMaxWidth().padding(vertical = 28.dp, horizontal = 8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(title, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
        Text(body, style = MaterialTheme.typography.bodyMedium, color = Slate, textAlign = TextAlign.Center, modifier = Modifier.padding(top = 4.dp))
    }
}

/** Cifra grande con su significado debajo; para el resumen del inicio. */
@Composable
fun Figure(value: String, label: String, color: Color, modifier: Modifier = Modifier, onClick: (() -> Unit)? = null) {
    Column(modifier.let { if (onClick != null) it.clickable(onClick = onClick) else it }.padding(vertical = 6.dp)) {
        Text(value, color = color, fontSize = 30.sp, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.headlineMedium)
        Text(label, style = MaterialTheme.typography.bodySmall, maxLines = 2)
    }
}

// ----------------------------------------------------------------------------- iconos de apps

private object IconCache {
    val cache = LruCache<String, ImageBitmap>(200)
}

@Composable
fun AppIcon(packageName: String, label: String, size: Dp = 40.dp) {
    val context = LocalContext.current
    val px = with(LocalDensity.current) { size.roundToPx() }
    val icon by produceState<ImageBitmap?>(IconCache.cache.get(packageName), packageName) {
        if (value == null) value = withContext(Dispatchers.IO) {
            runCatching {
                val d = context.packageManager.getApplicationIcon(packageName)
                val bmp = Bitmap.createBitmap(px, px, Bitmap.Config.ARGB_8888)
                val c = android.graphics.Canvas(bmp)
                d.setBounds(0, 0, px, px)
                d.draw(c)
                bmp.asImageBitmap().also { IconCache.cache.put(packageName, it) }
            }.getOrNull()
        }
    }
    val shape = RoundedCornerShape(size * 0.28f)
    val bmp = icon
    if (bmp != null) Image(bitmap = bmp, contentDescription = null, modifier = Modifier.size(size).clip(shape))
    else Box(Modifier.size(size).clip(shape).background(Hairline), contentAlignment = Alignment.Center) {
        Text(label.take(1).uppercase(), color = Slate, fontWeight = FontWeight.SemiBold)
    }
}

// ----------------------------------------------------------------------------- anillo de riesgo

@Composable
fun RiskRing(score: Int, color: Color, size: Dp = 44.dp) {
    Box(Modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(size)) {
            val w = this.size.minDimension * 0.11f
            val inset = w / 2
            val arcSize = Size(this.size.width - w, this.size.height - w)
            drawArc(Hairline, -90f, 360f, false, Offset(inset, inset), arcSize, style = Stroke(w))
            if (score > 0) drawArc(color, -90f, 360f * score / 100f, false, Offset(inset, inset), arcSize, style = Stroke(w, cap = StrokeCap.Round))
        }
        Text(if (score > 0) "$score" else "–", color = if (score > 0) color else Slate, fontSize = (size.value * 0.30f).sp, fontWeight = FontWeight.SemiBold)
    }
}

// ----------------------------------------------------------------------------- trazo tipo ECG

/** Un envío para el trazo: cuándo y de qué tipo. */
data class TraceEvent(val time: Long, val color: Color, val strength: Float)

/**
 * Monitor tipo electrocardiograma de los últimos 2 minutos. Plano si la captura está parada,
 * late suave si está activa, y cada petición con datos personales es un pico de su color
 * (rojo = sin cifrar, verde = bloqueada, ámbar = en HTTPS).
 */
@Composable
fun LeakTrace(events: List<TraceEvent>, running: Boolean, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val reduceMotion = remember {
        runCatching { Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE) == 0f }.getOrDefault(false)
    }
    val now by produceState(System.currentTimeMillis(), running, reduceMotion) {
        while (true) {
            value = System.currentTimeMillis()
            delay(if (running && !reduceMotion) 40 else 1000)
        }
    }
    val window = 120_000L
    Canvas(modifier.fillMaxWidth().height(132.dp).clip(RoundedCornerShape(14.dp)).background(Paper).border(1.dp, Hairline, RoundedCornerShape(14.dp))) {
        val w = size.width
        val h = size.height
        val mid = h * 0.62f
        // Papel milimetrado de ECG
        val minor = 12.dp.toPx()
        var x = 0f
        var i = 0
        while (x < w) {
            drawLine(if (i % 5 == 0) Color(0xFFF2D7DA) else Color(0xFFF8EBEC), Offset(x, 0f), Offset(x, h), strokeWidth = 1f)
            x += minor; i++
        }
        var y = 0f
        i = 0
        while (y < h) {
            drawLine(if (i % 5 == 0) Color(0xFFF2D7DA) else Color(0xFFF8EBEC), Offset(0f, y), Offset(w, y), strokeWidth = 1f)
            y += minor; i++
        }
        // Línea base: latido suave cada ~1,1 s mientras captura
        val t = now
        val base = Path()
        val step = 3f
        var px = 0f
        while (px <= w) {
            val tAt = t - ((w - px) / w * window).toLong()
            var dy = 0f
            if (running) {
                val phase = ((tAt % 1100L) / 1100f)
                dy = (-7f * exp(-((phase - 0.18f) * 38f).let { it * it })) + (3f * exp(-((phase - 0.26f) * 40f).let { it * it })) +
                    (-2f * sin(phase * 2 * PI.toFloat()) * 0.3f)
            }
            if (px == 0f) base.moveTo(px, mid + dy) else base.lineTo(px, mid + dy)
            px += step
        }
        drawPath(base, Ink.copy(alpha = if (running) 0.55f else 0.25f), style = Stroke(1.6.dp.toPx(), join = StrokeJoin.Round))
        // Picos de cada envío con datos personales
        for (e in events) {
            val age = t - e.time
            if (age < 0 || age > window) continue
            val ex = w - age.toFloat() / window * w
            val peak = h * (0.30f + 0.38f * e.strength.coerceIn(0f, 1f))
            val spike = Path().apply {
                moveTo(ex - 9f, mid)
                lineTo(ex - 4f, mid + 6f)
                lineTo(ex, mid - peak)
                lineTo(ex + 5f, mid + 12f)
                lineTo(ex + 10f, mid)
            }
            drawPath(spike, e.color, style = Stroke(2.2.dp.toPx(), join = StrokeJoin.Round, cap = StrokeCap.Round))
            drawCircle(e.color, radius = 3.dp.toPx(), center = Offset(ex, mid - peak))
        }
        // Cursor de "ahora"
        if (running) drawCircle(Ink, radius = max(2.5f, 3.dp.toPx()), center = Offset(w - 2f, mid))
    }
}
