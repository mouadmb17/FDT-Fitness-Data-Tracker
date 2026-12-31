package com.mouad.fdt.ui

import android.graphics.Bitmap
import android.provider.Settings
import android.util.LruCache
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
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
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

// ----------------------------------------------------------------------------- titles

/** Large title for the top-level screens. */
@Composable
fun LargeTitle(title: String, subtitle: String? = null, action: (@Composable () -> Unit)? = null) {
    Column(Modifier.fillMaxWidth().padding(top = 20.dp, bottom = 16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(title, style = MaterialTheme.typography.headlineLarge, modifier = Modifier.weight(1f))
            if (action != null) action()
        }
        if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = Muted, modifier = Modifier.padding(top = 2.dp))
    }
}

/** Top bar for detail screens: back arrow and a one-line title. */
@Composable
fun DetailBar(title: String, onBack: () -> Unit, action: (@Composable () -> Unit)? = null) {
    Row(Modifier.fillMaxWidth().height(56.dp).offset(x = (-12).dp), verticalAlignment = Alignment.CenterVertically) {
        IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = Ink) }
        Text(title, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
        if (action != null) action()
    }
}

/** Small label above a group. */
@Composable
fun SectionLabel(text: String, trailing: String? = null, onTrailing: (() -> Unit)? = null) {
    Row(Modifier.fillMaxWidth().padding(top = 24.dp, bottom = 8.dp, start = 4.dp, end = 4.dp), verticalAlignment = Alignment.Bottom) {
        Text(text, style = MaterialTheme.typography.labelMedium, color = Muted, modifier = Modifier.weight(1f))
        if (trailing != null) Text(
            trailing, style = MaterialTheme.typography.labelMedium, color = if (onTrailing != null) Info else Muted,
            modifier = if (onTrailing != null) Modifier.clickable(onClick = onTrailing) else Modifier,
        )
    }
}

// ----------------------------------------------------------------------------- groups

/** White rounded group. Rows inside are separated with [GroupDivider]. */
@Composable
fun Group(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Paper), content = content)
}

@Composable
fun GroupDivider(inset: Dp = 16.dp) = HorizontalDivider(Modifier.padding(start = inset), thickness = 1.dp, color = Line)

/** One cell of a group drawn across several lazy items: rounded only at the ends. */
fun Modifier.groupCell(index: Int, count: Int): Modifier {
    val r = 16.dp
    val shape = when {
        count <= 1 -> RoundedCornerShape(r)
        index == 0 -> RoundedCornerShape(topStart = r, topEnd = r)
        index == count - 1 -> RoundedCornerShape(bottomStart = r, bottomEnd = r)
        else -> RectangleShape
    }
    return this.fillMaxWidth().clip(shape).background(Paper)
}

@Composable
fun ListRow(
    title: String,
    subtitle: String? = null,
    modifier: Modifier = Modifier,
    subtitleColor: Color = Muted,
    leading: (@Composable () -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
    chevron: Boolean = false,
    onClick: (() -> Unit)? = null,
) {
    Row(
        modifier.fillMaxWidth().let { if (onClick != null) it.clickable(onClick = onClick) else it }
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (leading != null) { leading(); Spacer(Modifier.width(12.dp)) }
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodySmall, color = subtitleColor, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        if (trailing != null) { Spacer(Modifier.width(8.dp)); trailing() }
        if (chevron) Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = Muted, modifier = Modifier.size(20.dp))
    }
}

@Composable
fun ValueRow(label: String, value: String, valueColor: Color = Ink, mono: Boolean = false) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 11.dp), verticalAlignment = Alignment.Top) {
        Text(label, style = MaterialTheme.typography.bodyMedium, color = Muted, modifier = Modifier.width(118.dp))
        Text(value, color = valueColor, style = if (mono) Mono else MaterialTheme.typography.bodyMedium, textAlign = TextAlign.End, modifier = Modifier.weight(1f))
    }
}

class ValueItem(val label: String, val value: String, val color: Color = Ink, val mono: Boolean = false)

@Composable
fun ValueGroup(items: List<ValueItem>) {
    Group {
        items.forEachIndexed { i, v ->
            if (i > 0) GroupDivider()
            ValueRow(v.label, v.value, v.color, v.mono)
        }
    }
}

@Composable
fun ToggleRow(title: String, subtitle: String? = null, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().clickable { onChange(!checked) }.padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodySmall)
        }
        Switch(
            checked = checked, onCheckedChange = onChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Paper, checkedTrackColor = Ink,
                uncheckedThumbColor = Muted, uncheckedTrackColor = Fill, uncheckedBorderColor = Line,
            ),
        )
    }
}

/** Single-choice row with a check mark, like a system settings list. */
@Composable
fun ChoiceRow(title: String, subtitle: String?, selected: Boolean, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodySmall)
        }
        if (selected) Icon(Icons.Filled.Check, contentDescription = "Selected", tint = Ink, modifier = Modifier.size(20.dp))
        else Spacer(Modifier.size(20.dp))
    }
}

// ----------------------------------------------------------------------------- small parts

@Composable
fun Pill(text: String, color: Color, modifier: Modifier = Modifier) {
    Text(
        text, color = color, style = MaterialTheme.typography.labelSmall, maxLines = 1,
        modifier = modifier.clip(RoundedCornerShape(50)).background(color.copy(alpha = 0.10f)).padding(horizontal = 9.dp, vertical = 3.dp),
    )
}

@Composable
fun Dot(color: Color, size: Dp = 8.dp) = Box(Modifier.size(size).clip(CircleShape).background(color))

/** Tinted card with a coloured dot, for verdicts and warnings. */
@Composable
fun Notice(
    title: String,
    body: String?,
    color: Color,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    content: (@Composable ColumnScope.() -> Unit)? = null,
) {
    Row(
        modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(if (color == Muted) Paper else color.copy(alpha = 0.08f))
            .let { if (onClick != null) it.clickable(onClick = onClick) else it }.padding(16.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Box(Modifier.padding(top = 6.dp)) { Dot(color, 8.dp) }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = if (color == Muted) Ink else color)
            if (body != null) Text(body, style = MaterialTheme.typography.bodySmall, color = Ink.copy(alpha = 0.72f))
            if (content != null) content()
        }
    }
}

@Composable
fun Stat(value: String, label: String, color: Color, modifier: Modifier = Modifier, onClick: (() -> Unit)? = null) {
    Column(
        modifier.clip(RoundedCornerShape(16.dp)).background(Paper)
            .let { if (onClick != null) it.clickable(onClick = onClick) else it }.padding(horizontal = 14.dp, vertical = 14.dp),
    ) {
        Text(value, style = MaterialTheme.typography.headlineSmall, color = color)
        Text(label, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun CodeBlock(text: String) {
    Text(
        text, style = Mono,
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Paper)
            .horizontalScroll(rememberScrollState()).padding(16.dp),
    )
}

@Composable
fun EmptyHint(title: String, body: String) {
    Column(Modifier.fillMaxWidth().padding(vertical = 36.dp, horizontal = 24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(title, style = MaterialTheme.typography.titleSmall, textAlign = TextAlign.Center)
        Text(body, style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center, modifier = Modifier.padding(top = 4.dp))
    }
}

@Composable
fun <T> FilterPills(options: List<T>, selected: T, label: (T) -> String, onSelect: (T) -> Unit) {
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        options.forEach { o ->
            val on = o == selected
            Text(
                label(o), style = MaterialTheme.typography.labelMedium, color = if (on) Paper else Ink, maxLines = 1,
                modifier = Modifier.clip(RoundedCornerShape(50)).background(if (on) Ink else Paper).clickable { onSelect(o) }
                    .padding(horizontal = 14.dp, vertical = 8.dp),
            )
        }
    }
}

@Composable
fun SearchField(value: String, onChange: (String) -> Unit, placeholder: String) {
    TextField(
        value = value, onValueChange = onChange, singleLine = true,
        placeholder = { Text(placeholder, color = Muted) },
        leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null, tint = Muted) },
        trailingIcon = {
            if (value.isNotEmpty()) IconButton(onClick = { onChange("") }) { Icon(Icons.Filled.Close, contentDescription = "Clear search", tint = Muted) }
        },
        shape = RoundedCornerShape(14.dp),
        colors = TextFieldDefaults.colors(
            focusedContainerColor = Paper, unfocusedContainerColor = Paper,
            focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent, cursorColor = Ink,
        ),
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
fun FormField(value: String, onChange: (String) -> Unit, label: String, modifier: Modifier = Modifier.fillMaxWidth(), singleLine: Boolean = true, minLines: Int = 1, placeholder: String? = null) {
    OutlinedTextField(
        value = value, onValueChange = onChange, label = { Text(label) }, singleLine = singleLine, minLines = minLines, modifier = modifier,
        placeholder = if (placeholder != null) { { Text(placeholder, color = Muted) } } else null,
        shape = RoundedCornerShape(12.dp),
        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = Ink, unfocusedBorderColor = Line, focusedLabelColor = Ink, cursorColor = Ink),
    )
}

@Composable
fun PrimaryButton(text: String, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Button(
        onClick = onClick, modifier = modifier.height(48.dp), shape = RoundedCornerShape(50),
        colors = ButtonDefaults.buttonColors(containerColor = Ink, contentColor = Paper),
    ) { Text(text, style = MaterialTheme.typography.labelLarge, maxLines = 1) }
}

@Composable
fun SecondaryButton(text: String, modifier: Modifier = Modifier, color: Color = Ink, onClick: () -> Unit) {
    Button(
        onClick = onClick, modifier = modifier.height(48.dp), shape = RoundedCornerShape(50),
        colors = ButtonDefaults.buttonColors(containerColor = Fill, contentColor = color),
    ) { Text(text, style = MaterialTheme.typography.labelLarge, maxLines = 1) }
}

/** Plain text action inside a group. */
@Composable
fun ActionRow(text: String, color: Color = Info, onClick: () -> Unit) {
    Text(
        text, color = color, style = MaterialTheme.typography.titleSmall,
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 14.dp),
    )
}

// ----------------------------------------------------------------------------- app icons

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
    val shape = RoundedCornerShape(size * 0.26f)
    val bmp = icon
    if (bmp != null) Image(bitmap = bmp, contentDescription = null, modifier = Modifier.size(size).clip(shape))
    else Box(Modifier.size(size).clip(shape).background(Fill), contentAlignment = Alignment.Center) {
        Text(label.take(1).uppercase(), color = Muted, fontWeight = FontWeight.SemiBold)
    }
}

// ----------------------------------------------------------------------------- monitor button

/** The one big control: a round button that starts and stops monitoring. */
@Composable
fun MonitorButton(running: Boolean, onClick: () -> Unit) {
    val context = LocalContext.current
    val reduceMotion = remember {
        runCatching { Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE) == 0f }.getOrDefault(false)
    }
    Box(Modifier.size(188.dp), contentAlignment = Alignment.Center) {
        if (running) {
            if (reduceMotion) Box(Modifier.size(172.dp).clip(CircleShape).background(Safe.copy(alpha = 0.10f)))
            else PulseRing()
        }
        Box(
            Modifier.size(136.dp).clip(CircleShape).background(if (running) Ink else Paper)
                .border(1.dp, if (running) Ink else Line, CircleShape).clickable(onClick = onClick),
            contentAlignment = Alignment.Center,
        ) {
            PowerGlyph(if (running) Paper else Ink, 42.dp)
        }
    }
}

@Composable
private fun PulseRing() {
    val transition = rememberInfiniteTransition(label = "pulse")
    val phase by transition.animateFloat(
        initialValue = 0f, targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(durationMillis = 2400, easing = LinearEasing)), label = "phase",
    )
    Canvas(Modifier.size(188.dp)) {
        val r = this.size.minDimension / 2
        drawCircle(Safe.copy(alpha = 0.22f * (1f - phase)), radius = r * (0.72f + 0.28f * phase))
        drawCircle(Safe.copy(alpha = 0.10f), radius = r * 0.78f)
    }
}

@Composable
private fun PowerGlyph(color: Color, glyphSize: Dp) {
    Canvas(Modifier.size(glyphSize)) {
        val w = this.size.minDimension
        val stroke = w * 0.09f
        val inset = stroke / 2 + w * 0.08f
        drawArc(
            color = color, startAngle = -60f, sweepAngle = 300f, useCenter = false,
            topLeft = Offset(inset, inset), size = Size(w - 2 * inset, w - 2 * inset), style = Stroke(stroke, cap = StrokeCap.Round),
        )
        drawLine(color, Offset(w / 2, w * 0.04f), Offset(w / 2, w * 0.46f), strokeWidth = stroke, cap = StrokeCap.Round)
    }
}
