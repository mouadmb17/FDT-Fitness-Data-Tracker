package com.mouad.fdt.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.mouad.fdt.core.policy.BLOCK_CONFIDENCE
import com.mouad.fdt.core.report.CaTrust
import com.mouad.fdt.core.report.TlsCheck
import com.mouad.fdt.data.AppCatalog
import com.mouad.fdt.data.InstalledApp
import com.mouad.fdt.vpn.FdtVpnService

/** Exposure of every app (by package) from what was captured this session. */
fun exposures(snap: CaptureSnapshot, apps: List<InstalledApp>, ca: CaTrust = CaTrust.DESCONOCIDO): Map<String, Exposure> {
    val exByPkg = snap.exchanges.groupBy { it.app.packageName }
    val connByPkg = snap.connections.groupBy { it.app.packageName }
    val streamByPkg = connByPkg.mapValues { (_, cs) -> cs.flatMap { snap.streamFindings[it.id].orEmpty() } }
    val pkgs = snap.stats.keys + apps.filter { it.isFitness || it.knownIssue != null }.map { it.packageName }
    val byPkg = apps.associateBy { it.packageName }
    return pkgs.associateWith { p ->
        Risk.of(snap.stats[p], exByPkg[p].orEmpty(), streamByPkg[p].orEmpty(), byPkg[p]?.knownIssue ?: AppCatalog.knownIssueFor(p),
            TlsCheck.verdict(connByPkg[p].orEmpty(), ca))
    }
}

/** App row: icon, name, one-line summary and a risk pill. */
@Composable
fun AppRow(pkg: String, label: String, summary: String, exposure: Exposure?, onClick: () -> Unit) {
    ListRow(
        title = label, subtitle = summary,
        leading = { AppIcon(pkg, label, 40.dp) },
        trailing = { if (exposure != null) Pill(exposure.level, exposure.color) },
        onClick = onClick,
    )
}

@Composable
fun HomeScreen(vm: MainViewModel, nav: Nav, running: Boolean, onStart: () -> Unit, onStop: () -> Unit) {
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    val apps by vm.installed.collectAsStateWithLifecycle()
    val error by FdtVpnService.lastError.collectAsStateWithLifecycle()
    val ca by vm.caStatus.collectAsStateWithLifecycle()
    val sv by vm.settingsVersion.collectAsStateWithLifecycle()
    val settings = remember(sv) { vm.settings }
    val exp = remember(snap.revision, apps, ca) { exposures(snap, apps, ca.toTrust()) }
    LaunchedEffect(Unit) { vm.refreshCaStatus() }
    val byPkg = remember(apps) { apps.associateBy { it.packageName } }

    val cleartext = snap.connections.count { isCleartext(it.transport) }
    val withPii = snap.exchanges.count { it.maxConfidence >= BLOCK_CONFIDENCE } + snap.streamFindings.size
    val blocked = snap.exchanges.count { it.blockedReason != null } + snap.connections.count { it.blockedReason != null }
    val ranking = exp.entries.filter { snap.stats.containsKey(it.key) && it.value.score >= 25 }.sortedByDescending { it.value.score }.take(4)
    val health = apps.filter { it.isFitness }

    LazyColumn(contentPadding = PaddingValues(horizontal = 20.dp, vertical = 4.dp)) {
        item { LargeTitle("Overview") }

        item {
            Column(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).background(Paper).padding(vertical = 24.dp, horizontal = 20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                MonitorButton(running) { if (running) onStop() else onStart() }
                Spacer(Modifier.height(8.dp))
                Text(if (running) "Monitoring" else "Not monitoring", style = MaterialTheme.typography.titleLarge)
                val monitored = FdtVpnService.monitoredPackages
                val https = if (settings.mitmEnabled) "HTTPS inspection on" else "HTTPS metadata only"
                Text(
                    when {
                        running && monitored != null -> "${plural(monitored.size, "app")}. $https."
                        running -> "All apps. $https."
                        else -> "Tap to start. Android asks to allow a local VPN; your traffic never goes to an FDT server."
                    },
                    style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center, modifier = Modifier.padding(top = 4.dp),
                )
                if (error != null) Text("Could not start: $error", color = Leak, style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center, modifier = Modifier.padding(top = 8.dp))
            }
        }

        item {
            Row(Modifier.fillMaxWidth().padding(top = 12.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Stat("${snap.connections.size}", "Connections", Ink, Modifier.weight(1f)) { nav.tab(Tab.ACTIVITY) }
                Stat("$cleartext", "Unencrypted", if (cleartext > 0) Leak else Ink, Modifier.weight(1f)) { nav.tab(Tab.ACTIVITY) }
                Stat("$withPii", "Personal data", if (withPii > 0) Caution else Ink, Modifier.weight(1f)) { nav.tab(Tab.ALERTS) }
            }
            if (blocked > 0) Text(
                "${plural(blocked, "request")} blocked before leaving the phone", color = Safe,
                style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 8.dp, start = 4.dp),
            )
        }

        if (snap.connections.isEmpty()) {
            item { SectionLabel("Get started") }
            item {
                Group {
                    val steps = listOf(
                        "Start monitoring" to "Allow the local VPN. Nothing is sent to FDT.",
                        "Use a health app" to "Log in, weigh yourself, edit your profile or finish a workout.",
                        "Check Alerts" to "See what left your phone and whether it was encrypted.",
                    )
                    steps.forEachIndexed { i, (title, body) ->
                        if (i > 0) GroupDivider(56.dp)
                        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                            Box(Modifier.size(28.dp).clip(CircleShape).background(Fill), contentAlignment = Alignment.Center) {
                                Text("${i + 1}", style = MaterialTheme.typography.labelMedium)
                            }
                            Spacer(Modifier.width(12.dp))
                            Column(Modifier.weight(1f)) {
                                Text(title, style = MaterialTheme.typography.titleSmall)
                                Text(body, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }
        }

        if (ranking.isNotEmpty()) {
            item { SectionLabel("Needs attention") }
            item {
                Group {
                    ranking.forEachIndexed { i, (pkg, e) ->
                        if (i > 0) GroupDivider(68.dp)
                        val label = byPkg[pkg]?.label ?: snap.stats[pkg]?.app?.label ?: pkg
                        AppRow(pkg, label, e.summary, e) { nav.open(Detail.App(pkg)) }
                    }
                }
            }
        }

        item {
            SectionLabel("Health apps", if (health.size > 5) "See all ${health.size}" else null,
                if (health.size > 5) ({ nav.tab(Tab.APPS) }) else null)
        }
        item {
            Group {
                if (health.isEmpty()) EmptyHint("No health apps found", "Install the app you want to check from Google Play, then come back.")
                health.take(5).forEachIndexed { i, a ->
                    if (i > 0) GroupDivider(68.dp)
                    val e = exp[a.packageName]
                    AppRow(a.packageName, a.label, e?.summary ?: "No traffic this session", e) { nav.open(Detail.App(a.packageName)) }
                }
            }
        }

        item {
            SectionLabel("HTTPS")
            Group {
                ListRow(
                    title = if (settings.mitmEnabled) "Inspection on" else "Inspection off",
                    subtitle = when {
                        !settings.mitmEnabled -> "Only the server, time and size of encrypted traffic are visible."
                        ca == CaStatus.SISTEMA -> "Certificate in the system store. FDT can read HTTPS unless the app pins its certificate."
                        else -> "Certificate not installed. FDT flags any app that accepts a fake certificate."
                    },
                    chevron = true, onClick = { nav.tab(Tab.SETTINGS) },
                )
            }
            Spacer(Modifier.height(32.dp))
        }
    }
}
