@file:OptIn(ExperimentalLayoutApi::class)

package com.mouad.fdt.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import com.mouad.fdt.core.report.Explain
import com.mouad.fdt.core.report.TlsCheck
import org.json.JSONArray
import org.json.JSONObject

// ============================================================================ ACTIVITY

private enum class TrafficFilter(val label: String) { ALL("All"), CLEAR("Unencrypted"), HTTPS("HTTPS"), DATA("Personal data"), BLOCKED("Blocked") }

private fun hostLabel(c: ConnectionRecord) = if (c.dstPort == 443 || c.dstPort == 80) c.displayHost else "${c.displayHost}:${c.dstPort}"

@Composable
fun ConnectionRow(c: ConnectionRecord, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        AppIcon(c.app.packageName, c.app.label, 36.dp)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(hostLabel(c), style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(c.app.label, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            FlowRow(Modifier.padding(top = 6.dp), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Pill(transportShort(c.transport), transportColor(c.transport))
                if (c.findingCount > 0) Pill(plural(c.findingCount, "finding"), Caution)
                if (c.blockedReason != null) Pill("Blocked", Safe)
            }
        }
        Spacer(Modifier.width(8.dp))
        Column(horizontalAlignment = Alignment.End) {
            Text(formatTime(c.startedAt), style = MaterialTheme.typography.bodySmall)
            Text("↑ ${formatBytes(c.bytesUp.get())}", style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
fun TrafficScreen(vm: MainViewModel, nav: Nav) {
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    var filter by rememberSaveable { mutableStateOf(TrafficFilter.ALL) }
    var query by rememberSaveable { mutableStateOf("") }
    val q = query.trim().lowercase()
    val blockedConn = snap.exchanges.filter { it.blockedReason != null }.map { it.connectionId }.toSet()
    val list = snap.connections.filter { c ->
        when (filter) {
            TrafficFilter.ALL -> true
            TrafficFilter.CLEAR -> isCleartext(c.transport)
            TrafficFilter.HTTPS -> c.transport.name.startsWith("HTTPS")
            TrafficFilter.DATA -> c.findingCount > 0
            TrafficFilter.BLOCKED -> c.blockedReason != null || c.id in blockedConn
        } && (q.isEmpty() || c.displayHost.contains(q) || c.app.label.lowercase().contains(q) || c.app.packageName.contains(q))
    }.take(500)

    LazyColumn(contentPadding = PaddingValues(horizontal = 20.dp, vertical = 4.dp)) {
        item {
            // "Clear" starts again without stopping capture: handy to test one action of an app.
            LargeTitle("Activity", "${plural(snap.connections.size, "connection")} this session, newest first",
                action = { TextButton(onClick = { vm.clearSession() }) { Text("Clear", color = Info, style = MaterialTheme.typography.labelLarge) } })
        }
        item {
            SearchField(query, { query = it }, "Search domain or app")
            Spacer(Modifier.height(12.dp))
            FilterPills(TrafficFilter.entries, filter, { it.label }) { filter = it }
            Spacer(Modifier.height(12.dp))
        }
        itemsIndexed(list, key = { _, c -> c.id }) { i, c ->
            Column(Modifier.groupCell(i, list.size)) {
                if (i > 0) GroupDivider(64.dp)
                ConnectionRow(c) { nav.open(Detail.Connection(c.id)) }
            }
        }
        if (list.isEmpty()) item {
            Group {
                EmptyHint(
                    if (snap.connections.isEmpty()) "No traffic yet" else "Nothing with this filter",
                    if (snap.connections.isEmpty()) "Start monitoring on Home and open any app." else "Change the filter or the search.",
                )
            }
        }
        item { Spacer(Modifier.height(32.dp)) }
    }
}

@Composable
fun ConnectionDetailScreen(vm: MainViewModel, id: Long, nav: Nav) {
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    val ca by vm.caStatus.collectAsStateWithLifecycle()
    val c = snap.connections.firstOrNull { it.id == id }
    if (c == null) {
        Column(Modifier.padding(horizontal = 20.dp)) {
            DetailBar("Connection", nav.back)
            Group { EmptyHint("No longer in memory", "FDT keeps the last 3,000 connections of the session.") }
        }
        return
    }
    val exchanges = snap.exchanges.filter { it.connectionId == id }
    val stream = snap.streamFindings[id].orEmpty()
    val tls = TlsCheck.verdict(listOf(c), ca.toTrust())

    LazyColumn(contentPadding = PaddingValues(horizontal = 20.dp, vertical = 4.dp)) {
        item { DetailBar(c.displayHost, nav.back) }
        item {
            Notice(c.transport.label, Explain.transport(c.transport), transportColor(c.transport).let { if (it == Info) Muted else it })
            if (tls != null) {
                Spacer(Modifier.height(10.dp))
                Notice(tls.title, tls.detail, Leak)
            }
        }
        item {
            SectionLabel("Details")
            ValueGroup(listOfNotNull(
                ValueItem("App", c.app.label),
                ValueItem("Package", "${c.app.packageName}, uid ${c.app.uid}"),
                ValueItem("Destination", "${c.dstIp}:${c.dstPort} (${c.protocol})", mono = true),
                c.sni?.let { ValueItem("SNI", it, mono = true) },
                c.alpn?.let { ValueItem("ALPN", it, mono = true) },
                ValueItem("Opened", formatTime(c.startedAt)),
                ValueItem("Closed", if (c.endedAt > 0) formatTime(c.endedAt) else "Still open"),
                ValueItem("Sent", formatBytes(c.bytesUp.get())),
                ValueItem("Received", formatBytes(c.bytesDown.get())),
                c.blockedReason?.let { ValueItem("Blocked", it, Safe) },
            ))
            c.note?.let { Text(it, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 8.dp, start = 4.dp, end = 4.dp)) }
        }
        if (c.transport == Transport.HTTPS_METADATOS) item {
            Text(
                "To see the content, FDT's certificate must be in the system store and the app must not pin its certificate.",
                style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 8.dp, start = 4.dp, end = 4.dp),
            )
        }
        if (stream.isNotEmpty()) item {
            SectionLabel("Personal data in the TCP stream", "${stream.size}")
            Group { stream.forEachIndexed { i, f -> if (i > 0) GroupDivider(); FindingRow(f, reveal = false) } }
        }
        if (exchanges.isNotEmpty()) {
            item { SectionLabel("HTTP requests", "${exchanges.size}") }
            itemsIndexed(exchanges, key = { _, e -> "e-" + e.id }) { i, e ->
                Column(Modifier.groupCell(i, exchanges.size)) {
                    if (i > 0) GroupDivider()
                    RequestRow(e, showApp = false) { nav.open(Detail.Exchange(e.id)) }
                }
            }
        }
        item { Spacer(Modifier.height(32.dp)) }
    }
}

// ============================================================================ ALERTS

@Composable
fun RequestRow(e: HttpExchange, showApp: Boolean = true, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.Top) {
        if (showApp) { AppIcon(e.app.packageName, e.app.label, 36.dp); Spacer(Modifier.width(12.dp)) }
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(if (showApp) e.app.label else e.host, style = MaterialTheme.typography.titleSmall, maxLines = 1,
                    overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                Text(formatTime(e.time), style = MaterialTheme.typography.bodySmall)
            }
            Text("${e.method} ${e.url.substringAfter("://")}", style = Mono.copy(color = Muted), maxLines = 2, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 2.dp))
            FlowRow(Modifier.padding(top = 6.dp), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (e.blockedReason != null) Pill("Blocked", Safe) else Pill(transportShort(e.transport), transportColor(e.transport))
                e.findings.filter { it.confidence >= BLOCK_CONFIDENCE }.map { it.category }.distinct()
                    .forEach { Pill(categoryShort(it), categoryColor(it)) }
            }
        }
    }
}

@Composable
fun FindingRow(f: Finding, reveal: Boolean) {
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Pill(categoryShort(f.category), categoryColor(f.category))
            Spacer(Modifier.weight(1f))
            Text("${f.location.label}, ${f.confidence}% confidence", style = MaterialTheme.typography.bodySmall)
        }
        Text(f.key, style = Mono, modifier = Modifier.padding(top = 4.dp))
        Text(f.reason, style = MaterialTheme.typography.bodySmall)
        Text(if (reveal) f.value else PiiDetector.mask(f.value), style = Mono.copy(color = if (reveal) Leak else Muted),
            maxLines = 4, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun FindingsScreen(vm: MainViewModel, nav: Nav) {
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    val ca by vm.caStatus.collectAsStateWithLifecycle()
    var showLow by rememberSaveable { mutableStateOf(false) }
    var onlyClear by rememberSaveable { mutableStateOf(false) }
    var appFilter by rememberSaveable { mutableStateOf<String?>(null) }
    val min = if (showLow) 1 else BLOCK_CONFIDENCE
    val allList = snap.exchanges.filter { e -> (e.maxConfidence >= min || e.blockedReason != null) && (!onlyClear || e.isCleartext) }
    val allStreams = snap.connections.filter { (snap.streamFindings[it.id]?.maxOfOrNull { f -> f.confidence } ?: 0) >= min }
    // Apps with at least one finding, to filter by a single one.
    val appsWithFindings = (allList.map { it.app } + allStreams.map { it.app }).distinctBy { it.packageName }
    val list = allList.filter { appFilter == null || it.app.packageName == appFilter }.take(500)
    val streams = allStreams.filter { appFilter == null || it.app.packageName == appFilter }
    val byCat = list.flatMap { e -> e.findings.filter { it.confidence >= min } }.groupingBy { it.category }.eachCount()
    val brokenTls = snap.connections.groupBy { it.app.packageName }
        .mapNotNull { (pkg, cs) -> TlsCheck.verdict(cs, ca.toTrust())?.let { Triple(pkg, cs.first().app.label, it) } }

    LazyColumn(contentPadding = PaddingValues(horizontal = 20.dp, vertical = 4.dp)) {
        item { LargeTitle("Alerts", "Requests where FDT found personal data") }

        if (brokenTls.isNotEmpty()) item {
            val worst = brokenTls.minByOrNull { it.third.ordinal }!!.third
            Notice(worst.title, "Their HTTPS doesn't protect you: FDT read it without its certificate being trusted.", Leak) {
                brokenTls.forEach { (pkg, label, _) ->
                    Text(label, color = Info, style = MaterialTheme.typography.labelLarge,
                        modifier = Modifier.fillMaxWidth().clickable { nav.open(Detail.App(pkg)) }.padding(vertical = 6.dp))
                }
            }
            Spacer(Modifier.height(12.dp))
        }

        if (byCat.isNotEmpty()) item {
            FlowRow(Modifier.padding(bottom = 12.dp), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                byCat.entries.sortedByDescending { it.value }.forEach { (c, n) -> Pill("${categoryShort(c)} $n", categoryColor(c)) }
            }
        }

        if (appsWithFindings.size > 1) item {
            val labels = appsWithFindings.associate { it.packageName to it.label }
            FilterPills(listOf<String?>(null) + appsWithFindings.map { it.packageName }, appFilter, { p -> if (p == null) "All apps" else labels[p] ?: p }) { appFilter = it }
            Spacer(Modifier.height(12.dp))
        }

        item {
            Group {
                ToggleRow("Only unencrypted", null, onlyClear) { onlyClear = it }
                GroupDivider()
                ToggleRow("Include low confidence", null, showLow) { showLow = it }
            }
            Spacer(Modifier.height(12.dp))
        }

        if (streams.isNotEmpty()) {
            itemsIndexed(streams, key = { _, c -> "c-" + c.id }) { i, c ->
                Column(Modifier.groupCell(i, streams.size)) {
                    if (i > 0) GroupDivider(64.dp)
                    ConnectionRow(c) { nav.open(Detail.Connection(c.id)) }
                }
            }
            item { Spacer(Modifier.height(12.dp)) }
        }
        itemsIndexed(list, key = { _, e -> e.id }) { i, e ->
            Column(Modifier.groupCell(i, list.size)) {
                if (i > 0) GroupDivider(64.dp)
                RequestRow(e) { nav.open(Detail.Exchange(e.id)) }
            }
        }
        if (list.isEmpty() && streams.isEmpty()) item {
            Group { EmptyHint("Nothing yet", "Start monitoring, open a health app and do something that syncs: weigh yourself, log in or edit your profile.") }
        }
        item { Spacer(Modifier.height(32.dp)) }
    }
}

@Composable
fun ExchangeDetailScreen(vm: MainViewModel, id: Long, nav: Nav) {
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    val e = snap.exchanges.firstOrNull { it.id == id }
    var reveal by rememberSaveable { mutableStateOf(false) }
    val context = LocalContext.current
    if (e == null) {
        Column(Modifier.padding(horizontal = 20.dp)) {
            DetailBar("Request", nav.back)
            Group { EmptyHint("No longer in memory", "FDT keeps the last 1,500 requests of the session.") }
        }
        return
    }
    val bodyText = String(e.requestBody, Charsets.UTF_8)

    LazyColumn(contentPadding = PaddingValues(horizontal = 20.dp, vertical = 4.dp)) {
        item { DetailBar("${e.method} ${e.host}", nav.back) }
        item {
            when {
                e.blockedReason != null -> Notice("Blocked before it left the phone", e.blockedReason, Safe)
                e.isCleartext -> Notice("Sent without encryption", "Anyone on the same Wi-Fi could read this request.", Leak)
                else -> Notice(e.transport.label, Explain.transport(e.transport), transportColor(e.transport).let { if (it == Info) Muted else it })
            }
            Spacer(Modifier.height(12.dp))
            CodeBlock(e.url)
        }
        item {
            SectionLabel("Details")
            ValueGroup(listOf(
                ValueItem("App", e.app.label),
                ValueItem("Time", formatTime(e.time)),
                ValueItem("Response", when {
                    e.blockedReason != null -> "Not sent"
                    e.status > 0 -> "${e.status} ${e.statusText}, ${formatBytes(e.responseBytes)}"
                    else -> "Waiting"
                }, if (e.blockedReason != null) Safe else Ink),
                ValueItem("Body", formatBytes(e.requestBodySize) + if (e.requestBodyTruncated) ", truncated" else ""),
            ))
        }
        item {
            Spacer(Modifier.height(12.dp))
            Group {
                ToggleRow("Show real values", "Values are masked until you turn this on.", reveal) { reveal = it }
                GroupDivider()
                ActionRow("Copy request") { copy(context, rawRequest(e)); Toast.makeText(context, "Request copied", Toast.LENGTH_SHORT).show() }
            }
        }
        // The body goes first: it is what people look at most.
        if (e.requestBody.isNotEmpty()) item {
            SectionLabel("Body")
            CodeBlock(if (reveal) pretty(bodyText) else "Hidden. Turn on \"Show real values\" to see it.")
        }
        item {
            SectionLabel("Personal data", if (e.findings.isEmpty()) "None" else "${e.findings.size}")
            if (e.findings.isNotEmpty()) Group { e.findings.forEachIndexed { i, f -> if (i > 0) GroupDivider(); FindingRow(f, reveal) } }
        }
        item {
            SectionLabel("Headers")
            CodeBlock(e.requestHeaders.joinToString("\n") { (k, v) ->
                val sensitive = k.equals("authorization", true) || k.equals("cookie", true)
                "$k: ${if (sensitive && !reveal) PiiDetector.mask(v) else v}"
            })
        }
        if (e.responseHeaders.isNotEmpty()) item {
            SectionLabel("Server response")
            CodeBlock("${e.status} ${e.statusText}\n" + e.responseHeaders.joinToString("\n") { "${it.first}: ${it.second}" })
        }
        item { Spacer(Modifier.height(32.dp)) }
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
