@file:OptIn(ExperimentalLayoutApi::class)

package com.mouad.fdt.ui

import android.content.Intent
import androidx.compose.foundation.background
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.mouad.fdt.core.model.ConnectionRecord
import com.mouad.fdt.core.policy.AppRule
import com.mouad.fdt.core.policy.BLOCK_CONFIDENCE
import com.mouad.fdt.core.report.AppReport
import com.mouad.fdt.core.report.Explain
import com.mouad.fdt.core.report.TlsCheck
import com.mouad.fdt.data.AppCatalog
import com.mouad.fdt.data.Candidates
import com.mouad.fdt.data.InstalledApp
import com.mouad.fdt.data.KnownIssue
import com.mouad.fdt.data.MonitorMode

// ============================================================================ APPS

private enum class AppFilter(val label: String) { HEALTH("Health"), ACTIVE("With traffic"), KNOWN("Known issues"), TOTEST("To test"), ALL("All") }

@Composable
fun AppsScreen(vm: MainViewModel, nav: Nav) {
    val apps by vm.installed.collectAsStateWithLifecycle()
    val loading by vm.loadingApps.collectAsStateWithLifecycle()
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    val ca by vm.caStatus.collectAsStateWithLifecycle()
    val exp = remember(snap.revision, apps, ca) { exposures(snap, apps, ca.toTrust()) }
    var filter by rememberSaveable { mutableStateOf(AppFilter.HEALTH) }
    var query by rememberSaveable { mutableStateOf("") }
    val q = query.trim().lowercase()
    val list = apps.filter {
        when (filter) {
            AppFilter.HEALTH -> it.isFitness
            AppFilter.ACTIVE -> snap.stats.containsKey(it.packageName)
            AppFilter.KNOWN, AppFilter.TOTEST -> false
            AppFilter.ALL -> true
        } && (q.isEmpty() || it.label.lowercase().contains(q) || it.packageName.contains(q))
    }.sortedByDescending { exp[it.packageName]?.score ?: 0 }
    // Apps with traffic that are not in the installed list (system UIDs, shared UIDs...).
    val extra = if (filter == AppFilter.ACTIVE) snap.stats.values.filter { s -> apps.none { it.packageName == s.app.packageName } } else emptyList()
    val context = LocalContext.current

    LazyColumn(contentPadding = PaddingValues(horizontal = 20.dp, vertical = 4.dp)) {
        item {
            LargeTitle("Apps", if (loading) "Reading installed apps…" else "${plural(apps.count { it.isFitness }, "health app")} out of ${apps.size} installed")
        }
        item {
            SearchField(query, { query = it }, "Search apps")
            Spacer(Modifier.height(12.dp))
            FilterPills(AppFilter.entries, filter, { it.label }) { filter = it }
            Spacer(Modifier.height(12.dp))
        }

        when (filter) {
            AppFilter.HEALTH, AppFilter.ACTIVE, AppFilter.ALL -> {
                val total = list.size + extra.size
                itemsIndexed(list, key = { _, a -> a.packageName }) { i, a ->
                    Column(Modifier.groupCell(i, total)) {
                        if (i > 0) GroupDivider(68.dp)
                        val e = exp[a.packageName]
                        AppRow(a.packageName, a.label, e?.summary ?: if (a.isFitness) "Health app. No traffic yet." else a.packageName, e) {
                            nav.open(Detail.App(a.packageName))
                        }
                    }
                }
                itemsIndexed(extra, key = { _, s -> "x-" + s.app.packageName }) { j, s ->
                    val i = list.size + j
                    Column(Modifier.groupCell(i, total)) {
                        if (i > 0) GroupDivider(68.dp)
                        AppRow(s.app.packageName, s.app.label, "${plural(s.connections, "connection")}, uid ${s.app.uid}", exp[s.app.packageName]) {
                            nav.open(Detail.App(s.app.packageName))
                        }
                    }
                }
                if (!loading && total == 0) item {
                    Group {
                        EmptyHint(
                            if (filter == AppFilter.ACTIVE) "No app has sent anything yet" else "Nothing matches",
                            if (filter == AppFilter.ACTIVE) "Start monitoring and use your apps." else "Try another filter or search.",
                        )
                    }
                }
            }

            AppFilter.KNOWN -> {
                val catalog = AppCatalog.catalog.filter { q.isEmpty() || it.issue.title.lowercase().contains(q) }
                item {
                    Text(
                        "Apps with published reports of unencrypted traffic or weak TLS (CVEs, CISA advisories, Citizen Lab, Trovent, Checkmarx). Many are old: check the current version with FDT.",
                        style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(start = 4.dp, end = 4.dp, bottom = 12.dp),
                    )
                }
                items(catalog) { entry ->
                    val installed = apps.firstOrNull { a -> a.knownIssue == entry.issue }
                    CatalogCard(entry.issue, installed) { installed?.let { nav.open(Detail.App(it.packageName)) } }
                    Spacer(Modifier.height(10.dp))
                }
            }

            AppFilter.TOTEST -> {
                val candidates = Candidates.list.filter { q.isEmpty() || it.name.lowercase().contains(q) }
                item {
                    Text(
                        "Start with the ones that have recent history. Install them from Google Play only, open them while monitoring and check their page.",
                        style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(start = 4.dp, end = 4.dp, bottom = 12.dp),
                    )
                }
                itemsIndexed(candidates, key = { _, c -> "c-" + c.name }) { i, c ->
                    val inst = apps.firstOrNull { a -> (c.pkg != null && a.packageName == c.pkg) || a.label.equals(c.name, ignoreCase = true) }
                    Column(Modifier.groupCell(i, candidates.size)) {
                        if (i > 0) GroupDivider()
                        ListRow(
                            title = c.name,
                            subtitle = "${c.kind}. ${c.why}",
                            trailing = { Text(if (inst != null) "View" else "Get", color = Info, style = MaterialTheme.typography.labelLarge) },
                            onClick = { if (inst != null) nav.open(Detail.App(inst.packageName)) else Candidates.openInPlay(context, c) },
                        )
                    }
                }
            }
        }
        item { Spacer(Modifier.height(32.dp)) }
    }
}

@Composable
fun CatalogCard(k: KnownIssue, installed: InstalledApp?, onClick: () -> Unit) {
    Column(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Paper)
            .let { if (installed != null) it.clickable(onClick = onClick) else it }.padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (installed != null) { AppIcon(installed.packageName, installed.label, 28.dp); Spacer(Modifier.width(10.dp)) }
            Text(k.title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Pill(k.kindLabel, if (k.kind == "OBSERVACION") Caution else Leak)
            Pill(if (k.year > 0) "${k.status}, ${k.year}" else k.status, if (k.isFixed) Safe else Caution)
            if (installed != null) Pill("Installed", Info)
        }
        Text(k.detail, style = MaterialTheme.typography.bodyMedium)
        Text(k.source, style = MaterialTheme.typography.bodySmall)
    }
}

// ============================================================================ APP PAGE

@Composable
fun AppDetailScreen(vm: MainViewModel, pkg: String, nav: Nav, running: Boolean) {
    val apps by vm.installed.collectAsStateWithLifecycle()
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    val sv by vm.settingsVersion.collectAsStateWithLifecycle()
    val ca by vm.caStatus.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) { vm.refreshCaStatus() }
    val app = apps.firstOrNull { it.packageName == pkg }
    val stats = snap.stats[pkg]
    val settings = vm.settings
    val rule = remember(sv) { settings.appRules[pkg] ?: AppRule.PERMITIR }
    val selected = remember(sv) { pkg in settings.selectedPackages }
    val mitm = remember(sv) { settings.mitmEnabled }
    val conns = snap.connections.filter { it.app.packageName == pkg }
    val exchanges = snap.exchanges.filter { it.app.packageName == pkg }
    val exposure = remember(snap.revision, apps, ca) { exposures(snap, apps, ca.toTrust())[pkg] }
        ?: Risk.of(stats, exchanges, emptyList(), AppCatalog.knownIssueFor(pkg), TlsCheck.verdict(conns, ca.toTrust()))
    val label = app?.label ?: stats?.app?.label ?: pkg
    val known = app?.knownIssue ?: AppCatalog.knownIssueFor(pkg)
    val context = LocalContext.current
    val launch = remember(pkg) { context.packageManager.getLaunchIntentForPackage(pkg) }

    LazyColumn(contentPadding = PaddingValues(horizontal = 20.dp, vertical = 4.dp)) {
        item { DetailBar(label, nav.back) }

        // ---------------------------------------------------------------- header
        item {
            Column(Modifier.fillMaxWidth().padding(top = 4.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                AppIcon(pkg, label, 72.dp)
                Spacer(Modifier.height(12.dp))
                Text(label, style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center)
                Text(pkg, style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center)
                app?.versionName?.let { Text("Version $it", style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center) }
                Spacer(Modifier.height(12.dp))
                Pill(exposure.level, exposure.color)
                Spacer(Modifier.height(8.dp))
                Text(exposure.summary, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
                Spacer(Modifier.height(16.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (launch != null) SecondaryButton("Open app", Modifier.weight(1f)) { context.startActivity(launch) }
                    // Text report of what was captured (values hidden), to email or keep.
                    if (stats != null) PrimaryButton("Share report", Modifier.weight(1f)) {
                        val text = AppReport.build(AppReport.Input(
                            label = label, packageName = pkg, version = app?.versionName, connections = conns, exchanges = exchanges,
                            streamFindings = conns.flatMap { snap.streamFindings[it.id].orEmpty() }, tls = exposure.tls,
                            knownIssue = known?.let { "${it.title}: ${it.source}" }, minConfidence = BLOCK_CONFIDENCE,
                        ))
                        val send = Intent(Intent.ACTION_SEND).setType("text/plain")
                            .putExtra(Intent.EXTRA_SUBJECT, "FDT report: $label").putExtra(Intent.EXTRA_TEXT, text)
                        context.startActivity(Intent.createChooser(send, "Share report"))
                    }
                }
            }
        }

        // ---------------------------------------------------------------- certificate check
        item {
            SectionLabel("Certificate check")
            val tls = exposure.tls
            val rejected = TlsCheck.rejectedHosts(conns)
            when {
                tls != null -> {
                    val hosts = TlsCheck.acceptedHosts(conns)
                    Notice(tls.title, tls.detail + if (hosts.isNotEmpty()) "\n\nDomains: " + hosts.take(8).joinToString(", ") else "", Leak)
                }
                rejected.isNotEmpty() -> Notice(
                    "Rejects fake certificates",
                    "It refused FDT's certificate on ${Explain.humanList(rejected.take(3))}" +
                        (if (rejected.size > 3) " and ${rejected.size - 3} more" else "") + ". Someone on your network can't read its HTTPS.",
                    Safe,
                )
                !mitm -> Notice("Not tested", "Turn on HTTPS inspection in Settings, without installing the certificate, then use the app.", Muted)
                ca == CaStatus.SISTEMA -> Notice("Can't tell", "FDT's certificate is in the system store, so any app is expected to accept it.", Muted)
                else -> Notice("Not tested yet", "Use the app while monitoring. FDT checks every HTTPS connection it opens.", Muted)
            }
        }

        // ---------------------------------------------------------------- what leaked
        if (exposure.cleartextCategories.isNotEmpty()) {
            item {
                SectionLabel("Sent without encryption")
                Group {
                    Explain.bySeverity(exposure.cleartextCategories).forEachIndexed { i, c ->
                        if (i > 0) GroupDivider()
                        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.Top) {
                            Pill(categoryShort(c), categoryColor(c))
                            Spacer(Modifier.width(10.dp))
                            Text(Explain.cleartextRisk(c), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                        }
                    }
                }
                Text("To stop it, choose \"Block unencrypted personal data\" below.", style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 8.dp, start = 4.dp))
            }
        }
        if (exposure.encryptedCategories.isNotEmpty()) item {
            SectionLabel("Sent over HTTPS")
            Group {
                FlowRow(Modifier.padding(16.dp), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Explain.bySeverity(exposure.encryptedCategories).forEach { Pill(categoryShort(it), categoryColor(it)) }
                }
            }
        }

        // ---------------------------------------------------------------- known issue
        known?.let { k ->
            item {
                SectionLabel("Known issue")
                CatalogCard(k, null) {}
            }
        }

        // ---------------------------------------------------------------- session
        item {
            SectionLabel("This session")
            if (stats == null) Group {
                EmptyHint("No traffic yet", if (running) "Open the app and do something that syncs: log in, edit your profile, weigh yourself." else "Start monitoring, then use the app.")
            } else ValueGroup(listOf(
                ValueItem("Connections", "${stats.connections}"),
                ValueItem("Unencrypted", "${stats.cleartextConnections}", if (stats.cleartextConnections > 0) Leak else Ink),
                ValueItem("Decrypted", "${stats.decryptedConnections}"),
                ValueItem("Encrypted", "${stats.metadataOnlyConnections}"),
                ValueItem("HTTP requests", "${stats.httpRequests}"),
                ValueItem("Personal data", "${stats.findings}, ${stats.cleartextFindings} unencrypted", if (stats.cleartextFindings > 0) Leak else Ink),
                ValueItem("Blocked", "${stats.blocked}"),
                ValueItem("Sent", formatBytes(stats.bytesUp)),
                ValueItem("Received", formatBytes(stats.bytesDown)),
            ))
        }

        // ---------------------------------------------------------------- rule
        item {
            SectionLabel("Traffic rule", "Applies right away")
            Group {
                AppRule.entries.forEachIndexed { i, r ->
                    if (i > 0) GroupDivider()
                    ChoiceRow(r.label, r.description, rule == r) { vm.updateSettings { it.setRule(pkg, r) } }
                }
            }
        }
        if (settings.monitorMode == MonitorMode.SELECCIONADAS) item {
            Spacer(Modifier.height(10.dp))
            Group {
                ToggleRow("Monitor this app", "Applies when monitoring restarts.", selected) { c ->
                    vm.updateSettings { s -> s.selectedPackages = if (c) s.selectedPackages + pkg else s.selectedPackages - pkg }
                }
            }
        }

        // ---------------------------------------------------------------- destinations
        if (conns.isNotEmpty()) {
            val byHost = conns.groupBy { it.displayHost }
                .map { (h, cs) -> Triple(h, cs, cs.any { isCleartext(it.transport) }) }
                .sortedWith(compareByDescending<Triple<String, List<ConnectionRecord>, Boolean>> { it.third }.thenByDescending { it.second.size })
            item {
                SectionLabel("Destinations", "${byHost.size}")
                Group {
                    byHost.take(30).forEachIndexed { i, (host, cs, _) ->
                        if (i > 0) GroupDivider()
                        val t = cs.map { it.transport }.groupingBy { it }.eachCount().maxByOrNull { it.value }?.key ?: com.mouad.fdt.core.model.Transport.OTRO
                        ListRow(
                            title = host, subtitle = "${transportShort(t)}, ${plural(cs.size, "connection")}", subtitleColor = transportColor(t),
                            trailing = { Text(formatBytes(cs.sumOf { it.bytesUp.get() }), style = MaterialTheme.typography.bodySmall) },
                        )
                    }
                }
                if (byHost.size > 30) Text("And ${byHost.size - 30} more. Export the session to see them all.", style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 8.dp, start = 4.dp))
            }
        }

        // ---------------------------------------------------------------- requests
        if (exchanges.isNotEmpty()) {
            val shown = exchanges.take(200)
            item { SectionLabel("Requests", "${exchanges.size}") }
            itemsIndexed(shown, key = { _, e -> "e-" + e.id }) { i, e ->
                Column(Modifier.groupCell(i, shown.size)) {
                    if (i > 0) GroupDivider()
                    RequestRow(e, showApp = false) { nav.open(Detail.Exchange(e.id)) }
                }
            }
        }
        item { Spacer(Modifier.height(32.dp)) }
    }
}
