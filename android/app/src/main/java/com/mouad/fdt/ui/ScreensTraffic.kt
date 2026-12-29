@file:OptIn(ExperimentalLayoutApi::class)

package com.mouad.fdt.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.mouad.fdt.core.inspect.PiiDetector
import com.mouad.fdt.core.model.ConnectionRecord
import com.mouad.fdt.core.model.Finding
import com.mouad.fdt.core.model.HttpExchange
import com.mouad.fdt.core.model.Transport
import com.mouad.fdt.core.policy.BLOCK_CONFIDENCE
import org.json.JSONArray
import org.json.JSONObject

// ============================================================================ TRÁFICO

private enum class TrafficFilter(val label: String) { TODO("Todo"), CLARO("Sin cifrar"), HTTPS("HTTPS"), DATOS("Con datos"), BLOQ("Bloqueado") }

@Composable
fun ConnectionLine(c: ConnectionRecord, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        AppIcon(c.app.packageName, c.app.label, 34.dp)
        Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
            Text("${c.displayHost}:${c.dstPort}", style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(c.app.label, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            FlowRow(Modifier.padding(top = 4.dp), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Tag(c.transport.label, transportColor(c.transport))
                if (c.findingCount > 0) Tag("${c.findingCount} datos personales", Iodine)
                if (c.blockedReason != null) Tag("Bloqueada", Surgical)
            }
        }
        Column(horizontalAlignment = Alignment.End) {
            Text(formatTime(c.startedAt), style = MaterialTheme.typography.bodySmall)
            Text("↑ ${formatBytes(c.bytesUp.get())}", style = MaterialTheme.typography.bodySmall)
            Text("↓ ${formatBytes(c.bytesDown.get())}", style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
fun TrafficScreen(vm: MainViewModel, nav: Nav) {
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    var filter by rememberSaveable { mutableStateOf(TrafficFilter.TODO) }
    var query by rememberSaveable { mutableStateOf("") }
    val q = query.trim().lowercase()
    val blockedConn = snap.exchanges.filter { it.blockedReason != null }.map { it.connectionId }.toSet()
    val list = snap.connections.filter { c ->
        when (filter) {
            TrafficFilter.TODO -> true
            TrafficFilter.CLARO -> c.transport == Transport.HTTP || c.transport == Transport.TCP_EN_CLARO
            TrafficFilter.HTTPS -> c.transport.name.startsWith("HTTPS")
            TrafficFilter.DATOS -> c.findingCount > 0
            TrafficFilter.BLOQ -> c.blockedReason != null || c.id in blockedConn
        } && (q.isEmpty() || c.displayHost.contains(q) || c.app.label.lowercase().contains(q) || c.app.packageName.contains(q))
    }
    LazyColumn(contentPadding = PaddingValues(horizontal = 18.dp, vertical = 12.dp)) {
        item {
            // «Borrar» empieza de cero sin parar la captura: útil para probar una acción concreta de una app.
            ScreenTitle("Tráfico", "${snap.connections.size} conexiones en esta sesión, las últimas primero",
                trailing = { OutlinedButton(onClick = { vm.clearSession() }) { Text("Borrar", color = Ink) } })
        }
        item {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically) {
                TrafficFilter.entries.forEach { f -> InkChip(f.label, filter == f) { filter = f } }
            }
        }
        item {
            OutlinedTextField(query, { query = it }, placeholder = { Text("Buscar dominio o app") }, singleLine = true,
                modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp))
        }
        items(list.take(500), key = { it.id }) { c ->
            Column(Modifier.background(Paper).padding(horizontal = 12.dp)) {
                ConnectionLine(c) { nav.open(Detail.Connection(c.id)) }
                RowDivider()
            }
        }
        if (list.isEmpty()) item {
            EmptyState(
                if (snap.connections.isEmpty()) "Todavía no hay tráfico" else "Nada con este filtro",
                if (snap.connections.isEmpty()) "Inicia la captura en Inicio y abre cualquier app." else "Cambia el filtro o la búsqueda.",
            )
        }
    }
}

@Composable
fun ConnectionDetailScreen(vm: MainViewModel, id: Long, nav: Nav) {
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    val c = snap.connections.firstOrNull { it.id == id }
    if (c == null) {
        Column(Modifier.padding(18.dp)) {
            ScreenTitle("Conexión", onBack = nav.back)
            EmptyState("Ya no está en memoria", "FDT guarda las últimas 3000 conexiones de la sesión.")
        }
        return
    }
    val exchanges = snap.exchanges.filter { it.connectionId == id }
    val stream = snap.streamFindings[id].orEmpty()
    LazyColumn(contentPadding = PaddingValues(horizontal = 18.dp, vertical = 12.dp)) {
        item { ScreenTitle(c.displayHost, c.app.label, nav.back) }
        item {
            Sheet(edge = transportColor(c.transport)) {
                KeyValue("Transporte", c.transport.label, transportColor(c.transport))
                KeyValue("App", "${c.app.label}\n${c.app.packageName}, uid ${c.app.uid}")
                KeyValue("Destino", "${c.dstIp}:${c.dstPort} (${c.protocol})", mono = true)
                c.sni?.let { KeyValue("SNI", it, mono = true) }
                c.alpn?.let { KeyValue("ALPN", it, mono = true) }
                KeyValue("Abierta", formatTime(c.startedAt) + if (c.endedAt > 0) ", cerrada ${formatTime(c.endedAt)}" else ", sigue abierta")
                KeyValue("Enviado", formatBytes(c.bytesUp.get()))
                KeyValue("Recibido", formatBytes(c.bytesDown.get()))
                c.blockedReason?.let { KeyValue("Bloqueo", it, Surgical) }
                c.note?.let { KeyValue("Nota", it, Iodine) }
            }
        }
        if (c.transport == Transport.HTTPS_METADATOS || c.transport == Transport.HTTPS_NO_DESCIFRABLE) item {
            Text(
                "El contenido va cifrado. Para verlo, el certificado de FDT tiene que estar en el almacén del sistema y la app no debe usar certificate pinning.",
                style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 8.dp),
            )
        }
        if (stream.isNotEmpty()) {
            item { SectionHeading("Datos personales en el flujo TCP", "${stream.size}") }
            item { Sheet { stream.forEachIndexed { i, f -> if (i > 0) RowDivider(); FindingLine(f, reveal = false) } } }
        }
        if (exchanges.isNotEmpty()) {
            item { SectionHeading("Peticiones HTTP", "${exchanges.size}") }
            items(exchanges, key = { "e-" + it.id }) { e ->
                Column(Modifier.background(Paper).padding(horizontal = 12.dp)) {
                    ExchangeLine(e, showApp = false) { nav.open(Detail.Exchange(e.id)) }
                    RowDivider()
                }
            }
        }
        item { Spacer(Modifier.height(24.dp)) }
    }
}

// ============================================================================ HALLAZGOS

@Composable
fun ExchangeLine(e: HttpExchange, showApp: Boolean = true, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 10.dp), verticalAlignment = Alignment.Top) {
        if (showApp) { AppIcon(e.app.packageName, e.app.label, 34.dp); Spacer(Modifier.width(12.dp)) }
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(if (showApp) e.app.label else e.host, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(formatTime(e.time), style = MaterialTheme.typography.bodySmall)
            }
            Text("${e.method} ${e.url.substringAfter("://")}", style = Mono, maxLines = 2, overflow = TextOverflow.Ellipsis)
            FlowRow(Modifier.padding(top = 5.dp), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (e.blockedReason != null) Tag("Bloqueada antes de salir", Surgical)
                else Tag(e.transport.label, transportColor(e.transport))
                e.findings.filter { it.confidence >= BLOCK_CONFIDENCE }.map { it.category }.distinct().forEach { Tag(categoryShort(it), categoryColor(it)) }
            }
        }
    }
}

@Composable
fun FindingLine(f: Finding, reveal: Boolean) {
    Column(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Tag(categoryShort(f.category), categoryColor(f.category))
            Spacer(Modifier.weight(1f))
            Text("${f.location.label}, confianza ${f.confidence} %", style = MaterialTheme.typography.bodySmall)
        }
        Text(f.key, style = Mono.copy(color = Ink), modifier = Modifier.padding(top = 4.dp))
        Text(f.reason, style = MaterialTheme.typography.bodySmall)
        Text(if (reveal) f.value else PiiDetector.mask(f.value), style = Mono.copy(color = if (reveal) Artery else Slate), maxLines = 4, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun FindingsScreen(vm: MainViewModel, nav: Nav) {
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    var showLow by rememberSaveable { mutableStateOf(false) }
    var onlyClear by rememberSaveable { mutableStateOf(false) }
    val min = if (showLow) 1 else BLOCK_CONFIDENCE
    val list = snap.exchanges.filter { e -> (e.maxConfidence >= min || e.blockedReason != null) && (!onlyClear || e.isCleartext) }
    val streams = snap.connections.filter { (snap.streamFindings[it.id]?.maxOfOrNull { f -> f.confidence } ?: 0) >= min }
    val byCat = list.flatMap { e -> e.findings.filter { it.confidence >= min } }.groupingBy { it.category }.eachCount()

    LazyColumn(contentPadding = PaddingValues(horizontal = 18.dp, vertical = 12.dp)) {
        item { ScreenTitle("Hallazgos", "Peticiones en las que FDT ha visto datos personales") }
        if (byCat.isNotEmpty()) item {
            FlowRow(Modifier.padding(bottom = 10.dp), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                byCat.entries.sortedByDescending { it.value }.forEach { (c, n) -> Tag("${categoryShort(c)}: $n", categoryColor(c)) }
            }
        }
        item {
            Sheet {
                SwitchLine("Solo lo que viaja sin cifrar", onlyClear) { onlyClear = it }
                RowDivider()
                SwitchLine("Incluir coincidencias de baja confianza", showLow) { showLow = it }
            }
            Spacer(Modifier.height(12.dp))
        }
        items(streams, key = { "c-" + it.id }) { c ->
            Column(Modifier.background(Paper).padding(horizontal = 12.dp)) {
                ConnectionLine(c) { nav.open(Detail.Connection(c.id)) }
                RowDivider()
            }
        }
        items(list.take(500), key = { it.id }) { e ->
            Column(Modifier.background(Paper).padding(horizontal = 12.dp)) {
                ExchangeLine(e) { nav.open(Detail.Exchange(e.id)) }
                RowDivider()
            }
        }
        if (list.isEmpty() && streams.isEmpty()) item {
            EmptyState("Nada por ahora", "Inicia la captura, abre tu app de salud y haz algo que sincronice: pesarte, iniciar sesión o editar tu perfil.")
        }
    }
}

@Composable
fun SwitchLine(text: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().clickable { onChange(!checked) }.padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onChange, colors = SwitchDefaults.colors(checkedTrackColor = Ink, checkedThumbColor = Paper))
    }
}

@Composable
fun ExchangeDetailScreen(vm: MainViewModel, id: Long, nav: Nav) {
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    val e = snap.exchanges.firstOrNull { it.id == id }
    var reveal by rememberSaveable { mutableStateOf(false) }
    val context = LocalContext.current
    if (e == null) {
        Column(Modifier.padding(18.dp)) {
            ScreenTitle("Petición", onBack = nav.back)
            EmptyState("Ya no está en memoria", "FDT guarda las últimas 1500 peticiones de la sesión.")
        }
        return
    }
    val bodyText = String(e.requestBody, Charsets.UTF_8)
    val edge = when { e.blockedReason != null -> Surgical; e.isCleartext && e.maxConfidence >= BLOCK_CONFIDENCE -> Artery; else -> transportColor(e.transport) }
    LazyColumn(contentPadding = PaddingValues(horizontal = 18.dp, vertical = 12.dp)) {
        item { ScreenTitle("${e.method} ${e.host}", e.app.label, nav.back) }
        item {
            Sheet(edge = edge) {
                Text(e.url, style = Mono)
                Spacer(Modifier.height(6.dp))
                KeyValue("Transporte", e.transport.label, transportColor(e.transport))
                KeyValue("App", "${e.app.label}\n${e.app.packageName}")
                KeyValue("Hora", formatTime(e.time))
                KeyValue("Respuesta",
                    when { e.blockedReason != null -> "No se envió. ${e.blockedReason}"; e.status > 0 -> "${e.status} ${e.statusText}, ${formatBytes(e.responseBytes)}"; else -> "Esperando" },
                    if (e.blockedReason != null) Surgical else Ink)
                KeyValue("Cuerpo", formatBytes(e.requestBodySize) + if (e.requestBodyTruncated) ", recortado" else "")
            }
        }
        if (e.isCleartext) item {
            Text("Esta petición viajó sin cifrar: cualquiera en tu misma red wifi podía leerla.", color = Artery,
                style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 10.dp))
        }
        item {
            Row(Modifier.padding(top = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                Switch(checked = reveal, onCheckedChange = { reveal = it }, colors = SwitchDefaults.colors(checkedTrackColor = Artery, checkedThumbColor = Paper))
                Text("Mostrar valores reales", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f).padding(start = 10.dp))
                OutlinedButton(onClick = { copy(context, rawRequest(e)) }) { Text("Copiar petición", color = Ink) }
            }
        }
        // El cuerpo va arriba: es lo que más se mira y así se ve sin desplazarse.
        if (e.requestBody.isNotEmpty()) {
            item { SectionHeading("Cuerpo") }
            item { Code(if (reveal) pretty(bodyText) else "Oculto. Activa «Mostrar valores reales» para verlo.") }
        }
        item { SectionHeading("Datos personales", if (e.findings.isEmpty()) "ninguno" else "${e.findings.size}") }
        if (e.findings.isNotEmpty()) item { Sheet { e.findings.forEachIndexed { i, f -> if (i > 0) RowDivider(); FindingLine(f, reveal) } } }
        item { SectionHeading("Cabeceras") }
        item {
            Code(e.requestHeaders.joinToString("\n") { (k, v) ->
                val sensitive = k.equals("authorization", true) || k.equals("cookie", true)
                "$k: ${if (sensitive && !reveal) PiiDetector.mask(v) else v}"
            })
        }
        if (e.responseHeaders.isNotEmpty()) {
            item { SectionHeading("Respuesta del servidor") }
            item { Code("${e.status} ${e.statusText}\n" + e.responseHeaders.joinToString("\n") { "${it.first}: ${it.second}" }) }
        }
        item { Spacer(Modifier.height(24.dp)) }
    }
}

private fun pretty(s: String): String = runCatching {
    val t = s.trim()
    when {
        t.startsWith("{") -> JSONObject(t).toString(2)
        t.startsWith("[") -> JSONArray(t).toString(2)
        else -> s
    }
}.getOrDefault(s).take(20_000)

private fun rawRequest(e: HttpExchange): String =
    "${e.method} ${e.url} ${e.httpVersion}\n" + e.requestHeaders.joinToString("\n") { "${it.first}: ${it.second}" } + "\n\n" + String(e.requestBody, Charsets.UTF_8)

private fun copy(context: Context, text: String) {
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("FDT", text))
}
