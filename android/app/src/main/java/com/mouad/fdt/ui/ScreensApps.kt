@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)

package com.mouad.fdt.ui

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
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.mouad.fdt.core.model.Transport
import com.mouad.fdt.core.policy.AppRule
import com.mouad.fdt.core.policy.BLOCK_CONFIDENCE
import com.mouad.fdt.data.AppCatalog
import com.mouad.fdt.data.InstalledApp
import com.mouad.fdt.data.MonitorMode
import com.mouad.fdt.vpn.FdtVpnService

/** Exposición de cada app (por paquete) con lo capturado en la sesión. */
fun exposures(snap: CaptureSnapshot, apps: List<InstalledApp>): Map<String, Exposure> {
    val exByPkg = snap.exchanges.groupBy { it.app.packageName }
    val streamByPkg = snap.connections.groupBy { it.app.packageName }
        .mapValues { (_, cs) -> cs.flatMap { snap.streamFindings[it.id].orEmpty() } }
    val pkgs = snap.stats.keys + apps.filter { it.isFitness || it.knownIssue != null }.map { it.packageName }
    val byPkg = apps.associateBy { it.packageName }
    return pkgs.associateWith { p ->
        Risk.of(snap.stats[p], exByPkg[p].orEmpty(), streamByPkg[p].orEmpty(), byPkg[p]?.knownIssue ?: AppCatalog.knownIssueFor(p))
    }
}

private fun traceEvents(snap: CaptureSnapshot): List<TraceEvent> {
    val cutoff = System.currentTimeMillis() - 130_000
    val fromHttp = snap.exchanges.asSequence().filter { it.time > cutoff && (it.maxConfidence >= BLOCK_CONFIDENCE || it.blockedReason != null) }
        .map { e ->
            val color = when { e.blockedReason != null -> Surgical; e.isCleartext -> Artery; else -> Iodine }
            TraceEvent(e.time, color, e.maxConfidence / 100f)
        }
    val fromStream = snap.connections.asSequence().filter { it.startedAt > cutoff && (snap.streamFindings[it.id]?.isNotEmpty() == true) }
        .map { TraceEvent(it.startedAt, Artery, 0.8f) }
    return (fromHttp + fromStream).toList()
}

// ============================================================================ INICIO

@Composable
fun HomeScreen(vm: MainViewModel, nav: Nav, running: Boolean, onStart: () -> Unit, onStop: () -> Unit) {
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    val apps by vm.installed.collectAsStateWithLifecycle()
    val error by FdtVpnService.lastError.collectAsStateWithLifecycle()
    val ca by vm.caStatus.collectAsStateWithLifecycle()
    val sv by vm.settingsVersion.collectAsStateWithLifecycle()
    val settings = remember(sv) { vm.settings }
    val exp = remember(snap.revision, apps) { exposures(snap, apps) }
    val events = remember(snap.revision) { traceEvents(snap) }
    val byPkg = remember(apps) { apps.associateBy { it.packageName } }

    val cleartext = snap.connections.count { it.transport == Transport.HTTP || it.transport == Transport.TCP_EN_CLARO }
    val withPii = snap.exchanges.count { it.maxConfidence >= BLOCK_CONFIDENCE } + snap.streamFindings.size
    val blocked = snap.exchanges.count { it.blockedReason != null } + snap.connections.count { it.blockedReason != null }
    val ranking = exp.entries.filter { snap.stats.containsKey(it.key) && it.value.score > 0 }.sortedByDescending { it.value.score }.take(5)
    val health = apps.filter { it.isFitness }

    LazyColumn(contentPadding = PaddingValues(horizontal = 18.dp, vertical = 12.dp)) {
        item {
            ScreenTitle("Fitness Data Tracker",
                if (running) "Capturando. Cada envío pasa por aquí antes de salir a Internet."
                else "Detenido. Las apps se conectan directamente, sin pasar por FDT.")
        }
        item {
            LeakTrace(events, running)
            Text(
                "Últimos 2 minutos. Rojo: datos personales sin cifrar. Ámbar: dentro de HTTPS. Verde: bloqueado antes de salir.",
                style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 6.dp, bottom = 14.dp),
            )
        }
        item {
            if (running) OutlinedButton(onClick = onStop, modifier = Modifier.fillMaxWidth().height(52.dp)) { Text("Detener captura", color = Ink) }
            else Button(onClick = onStart, modifier = Modifier.fillMaxWidth().height(52.dp), colors = ButtonDefaults.buttonColors(containerColor = Ink)) {
                Text("Iniciar captura")
            }
            val monitored = FdtVpnService.monitoredPackages
            Text(
                when {
                    running && monitored != null -> "Vigilando ${monitored.size} app(s). HTTPS: ${if (settings.mitmEnabled) "se descifra cuando se puede" else "solo dominio y volumen"}."
                    running -> "Vigilando todas las apps. HTTPS: ${if (settings.mitmEnabled) "se descifra cuando se puede" else "solo dominio y volumen"}."
                    else -> "Android te pedirá permiso para una conexión VPN. Es local: el tráfico no va a ningún servidor de FDT."
                },
                style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 8.dp),
            )
            if (error != null) Text("No se pudo iniciar: $error", color = Artery, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 6.dp))
        }
        item {
            Row(Modifier.fillMaxWidth().padding(top = 18.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Figure("${snap.connections.size}", "conexiones", Ink, Modifier.weight(1f)) { nav.tab(Tab.TRAFICO) }
                Figure("$cleartext", "sin cifrar", if (cleartext > 0) Artery else Slate, Modifier.weight(1f)) { nav.tab(Tab.TRAFICO) }
                Figure("$withPii", "con datos personales", if (withPii > 0) Iodine else Slate, Modifier.weight(1f)) { nav.tab(Tab.HALLAZGOS) }
                Figure("$blocked", "bloqueadas", if (blocked > 0) Surgical else Slate, Modifier.weight(1f)) { nav.tab(Tab.HALLAZGOS) }
            }
        }
        if (ranking.isNotEmpty()) {
            item { SectionHeading("Qué apps te exponen más") }
            item {
                Sheet {
                    ranking.forEachIndexed { i, (pkg, e) ->
                        if (i > 0) RowDivider()
                        val label = byPkg[pkg]?.label ?: snap.stats[pkg]?.app?.label ?: pkg
                        AppLine(pkg, label, e.summary, e) { nav.open(Detail.App(pkg)) }
                    }
                }
            }
        }
        item { SectionHeading("Tus apps de salud", if (health.isEmpty()) null else "${health.size} detectadas") }
        item {
            if (health.isEmpty()) EmptyState("No hay apps de salud instaladas", "Instala la app que quieras analizar (por ejemplo PICOOC) y vuelve aquí.")
            else Sheet {
                health.take(6).forEachIndexed { i, a ->
                    if (i > 0) RowDivider()
                    val e = exp[a.packageName]
                    AppLine(a.packageName, a.label, e?.summary ?: "Aún sin tráfico en esta sesión", e) { nav.open(Detail.App(a.packageName)) }
                }
                if (health.size > 6) {
                    RowDivider()
                    Text("Ver las ${health.size}", color = Vein, style = MaterialTheme.typography.labelLarge,
                        modifier = Modifier.fillMaxWidth().clickable { nav.tab(Tab.APPS) }.padding(vertical = 10.dp))
                }
            }
        }
        item { SectionHeading("Tráfico cifrado") }
        item {
            Sheet(edge = if (ca == CaStatus.SISTEMA) Surgical else Iodine, onClick = { nav.tab(Tab.AJUSTES) }) {
                Text(if (ca == CaStatus.SISTEMA) "FDT puede descifrar HTTPS" else "Del HTTPS solo ves dominio, hora y volumen", style = MaterialTheme.typography.titleSmall)
                Text(
                    if (ca == CaStatus.SISTEMA) "Su certificado está en el almacén del sistema. Las apps con certificate pinning seguirán sin descifrarse."
                    else "Para ver el contenido, instala el certificado de FDT en el sistema de un emulador rooteado. El HTTP sin cifrar ya se ve entero.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

/** Fila de app: icono, nombre, resumen y anillo de riesgo. */
@Composable
fun AppLine(pkg: String, label: String, summary: String, exposure: Exposure?, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        AppIcon(pkg, label, 40.dp)
        Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
            Text(label, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(summary, style = MaterialTheme.typography.bodySmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        RiskRing(exposure?.score ?: 0, exposure?.color ?: Slate, 40.dp)
    }
}

// ============================================================================ APPS

private enum class AppFilter(val label: String) { SALUD("Salud y fitness"), TRAFICO("Con tráfico"), ANTECEDENTES("Con antecedentes"), PROBAR("Para probar"), TODAS("Todas") }

@Composable
fun AppsScreen(vm: MainViewModel, nav: Nav) {
    val apps by vm.installed.collectAsStateWithLifecycle()
    val loading by vm.loadingApps.collectAsStateWithLifecycle()
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    val exp = remember(snap.revision, apps) { exposures(snap, apps) }
    var filter by rememberSaveable { mutableStateOf(AppFilter.SALUD) }
    var query by rememberSaveable { mutableStateOf("") }
    val q = query.trim().lowercase()
    val list = apps.filter {
        when (filter) {
            AppFilter.SALUD -> it.isFitness
            AppFilter.TRAFICO -> snap.stats.containsKey(it.packageName)
            AppFilter.ANTECEDENTES, AppFilter.PROBAR -> false
            AppFilter.TODAS -> true
        } && (q.isEmpty() || it.label.lowercase().contains(q) || it.packageName.contains(q))
    }.sortedByDescending { exp[it.packageName]?.score ?: 0 }
    val extra = if (filter == AppFilter.TRAFICO) snap.stats.values.filter { s -> apps.none { it.packageName == s.app.packageName } } else emptyList()

    LazyColumn(contentPadding = PaddingValues(horizontal = 18.dp, vertical = 12.dp)) {
        item {
            ScreenTitle("Apps", if (loading) "Leyendo las apps instaladas…" else "${apps.count { it.isFitness }} de salud o fitness, de ${apps.size} instaladas")
        }
        item {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                AppFilter.entries.forEach { f -> InkChip(f.label, filter == f) { filter = f } }
            }
        }
        item {
            OutlinedTextField(query, { query = it }, placeholder = { Text("Buscar por nombre o paquete") }, singleLine = true,
                modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp))
        }
        items(list, key = { it.packageName }) { a ->
            Column(Modifier.background(Paper).padding(horizontal = 12.dp)) {
                val e = exp[a.packageName]
                AppLine(a.packageName, a.label, e?.summary ?: if (a.isFitness) "App de salud. Aún sin tráfico" else a.packageName, e) { nav.open(Detail.App(a.packageName)) }
                RowDivider()
            }
        }
        items(extra, key = { "x-" + it.app.packageName }) { s ->
            Column(Modifier.background(Paper).padding(horizontal = 12.dp)) {
                AppLine(s.app.packageName, s.app.label, "${s.connections} conexiones, uid ${s.app.uid}", exp[s.app.packageName]) { nav.open(Detail.App(s.app.packageName)) }
                RowDivider()
            }
        }
        if (filter == AppFilter.PROBAR) {
            item {
                Text("Apps con el mismo perfil que PICOOC: pulseras, relojes y básculas baratas con analítica china. Instálalas desde Google Play, ábrelas con la captura activa y mira su ficha.",
                    style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(bottom = 10.dp))
            }
            item {
                val context = androidx.compose.ui.platform.LocalContext.current
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    com.mouad.fdt.data.Candidates.list.forEach { c ->
                        val inst = apps.firstOrNull { a -> (c.pkg != null && a.packageName == c.pkg) || a.label.equals(c.name, ignoreCase = true) }
                        OutlinedButton(
                            onClick = { if (inst != null) nav.open(Detail.App(inst.packageName)) else com.mouad.fdt.data.Candidates.openInPlay(context, c) },
                            modifier = Modifier.fillMaxWidth(0.48f),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        ) {
                            Column {
                                Text(c.name, color = Ink, style = MaterialTheme.typography.labelLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(if (inst != null) "Instalada: ver ficha" else c.kind, color = if (inst != null) Surgical else Slate,
                                    style = MaterialTheme.typography.labelSmall, maxLines = 1)
                            }
                        }
                    }
                }
            }
        }
        if (filter == AppFilter.ANTECEDENTES) {
            val catalog = AppCatalog.catalog.filter { q.isEmpty() || it.issue.title.lowercase().contains(q) }
            item {
                Text("Apps con problemas publicados de tráfico sin cifrar o TLS débil (CVE, avisos de CISA, Citizen Lab, Trovent, Checkmarx…). Muchos casos son antiguos: comprueba la versión actual con FDT.",
                    style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(bottom = 10.dp))
            }
            items(catalog) { entry ->
                val installed = apps.firstOrNull { a -> a.knownIssue == entry.issue }
                CatalogCard(entry.issue, installed) { installed?.let { nav.open(Detail.App(it.packageName)) } }
                Spacer(Modifier.height(10.dp))
            }
        }
        if (!loading && list.isEmpty() && extra.isEmpty() && filter != AppFilter.ANTECEDENTES && filter != AppFilter.PROBAR) item {
            EmptyState(
                if (filter == AppFilter.TRAFICO) "Ninguna app ha enviado nada todavía" else "Nada coincide",
                if (filter == AppFilter.TRAFICO) "Inicia la captura y usa tus apps." else "Prueba con otro filtro o búsqueda.",
            )
        }
    }
}

@Composable
fun CatalogCard(k: com.mouad.fdt.data.KnownIssue, installed: InstalledApp?, onClick: () -> Unit) {
    val edge = when { k.kind == "OBSERVACION" -> Iodine; k.status.startsWith("Corregido") -> Slate; else -> Artery }
    Sheet(edge = edge, onClick = if (installed != null) onClick else null) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (installed != null) { AppIcon(installed.packageName, installed.label, 32.dp); Spacer(Modifier.width(10.dp)) }
            Text(k.title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Tag(k.kindLabel, if (k.kind == "OBSERVACION") Iodine else Artery)
            Tag(if (k.year > 0) "${k.status}, ${k.year}" else k.status, if (k.status.startsWith("Corregido")) Surgical else Iodine)
            if (installed != null) Tag("Instalada en este móvil", Vein)
        }
        Text(k.detail, style = MaterialTheme.typography.bodyMedium)
        Text(k.source, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
fun InkChip(label: String, selected: Boolean, onClick: () -> Unit) {
    FilterChip(
        selected = selected, onClick = onClick, label = { Text(label) },
        colors = FilterChipDefaults.filterChipColors(selectedContainerColor = Ink, selectedLabelColor = Paper, containerColor = Paper, labelColor = Ink),
    )
}

// ============================================================================ FICHA DE APP

@Composable
fun AppDetailScreen(vm: MainViewModel, pkg: String, nav: Nav, running: Boolean) {
    val apps by vm.installed.collectAsStateWithLifecycle()
    val snap by vm.snapshot.collectAsStateWithLifecycle()
    val sv by vm.settingsVersion.collectAsStateWithLifecycle()
    val app = apps.firstOrNull { it.packageName == pkg }
    val stats = snap.stats[pkg]
    val settings = vm.settings
    val rule = remember(sv) { settings.appRules[pkg] ?: AppRule.PERMITIR }
    val selected = remember(sv) { pkg in settings.selectedPackages }
    val conns = snap.connections.filter { it.app.packageName == pkg }
    val exchanges = snap.exchanges.filter { it.app.packageName == pkg }
    val exposure = remember(snap.revision, apps) { exposures(snap, apps)[pkg] }
        ?: Risk.of(stats, exchanges, emptyList(), AppCatalog.knownIssueFor(pkg))
    val label = app?.label ?: stats?.app?.label ?: pkg

    LazyColumn(contentPadding = PaddingValues(horizontal = 18.dp, vertical = 12.dp)) {
        item { ScreenTitle(label, pkg, onBack = nav.back) }
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppIcon(pkg, label, 56.dp)
                Column(Modifier.weight(1f).padding(horizontal = 14.dp)) {
                    Text(exposure.level, color = exposure.color, style = MaterialTheme.typography.titleMedium)
                    Text(exposure.summary, style = MaterialTheme.typography.bodyMedium, color = Slate)
                }
                RiskRing(exposure.score, exposure.color, 60.dp)
            }
            val context = androidx.compose.ui.platform.LocalContext.current
            val launch = remember(pkg) { context.packageManager.getLaunchIntentForPackage(pkg) }
            if (launch != null) OutlinedButton(onClick = { context.startActivity(launch) }, modifier = Modifier.padding(top = 12.dp).fillMaxWidth()) {
                Text("Abrir $label", color = Ink)
            }
        }
        if (conns.isNotEmpty()) item {
            // Resumen de destinos: lo sin cifrar primero. Visible sin desplazarse.
            val byHost = conns.groupBy { it.displayHost + ":" + it.dstPort }
                .map { (h, cs) -> Triple(h, cs, cs.any { it.transport == Transport.HTTP || it.transport == Transport.TCP_EN_CLARO }) }
                .sortedWith(compareByDescending<Triple<String, List<com.mouad.fdt.core.model.ConnectionRecord>, Boolean>> { it.third }
                    .thenByDescending { t -> t.second.sumOf { it.bytesUp.get() } })
            Column(Modifier.padding(top = 12.dp).background(Paper).padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text("Destinos (${byHost.size})", style = MaterialTheme.typography.labelMedium, color = Slate)
                byHost.take(8).forEach { (h, cs, clear) ->
                    val up = cs.sumOf { it.bytesUp.get() }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(if (clear) "EN CLARO" else "cifrado", color = if (clear) Artery else Surgical,
                            style = MaterialTheme.typography.labelSmall, modifier = Modifier.width(58.dp))
                        Text(h, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        Text("×${cs.size} ↑${formatBytes(up)}", style = MaterialTheme.typography.labelSmall, color = Slate)
                    }
                }
                if (byHost.size > 8) Text("y ${byHost.size - 8} más (exporta la sesión para verlos todos)", style = MaterialTheme.typography.labelSmall, color = Slate)
            }
        }
        if (exposure.cleartextCategories.isNotEmpty() || exposure.encryptedCategories.isNotEmpty()) item {
            Column(Modifier.padding(top = 14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (exposure.cleartextCategories.isNotEmpty()) {
                    Text("Sin cifrar", style = MaterialTheme.typography.labelMedium, color = Artery)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        exposure.cleartextCategories.forEach { Tag(categoryShort(it), categoryColor(it)) }
                    }
                }
                if (exposure.encryptedCategories.isNotEmpty()) {
                    Text("Dentro de HTTPS", style = MaterialTheme.typography.labelMedium, color = Slate)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        exposure.encryptedCategories.forEach { Tag(categoryShort(it), categoryColor(it)) }
                    }
                }
            }
        }
        app?.knownIssue?.let { k ->
            item { SectionHeading("Antecedentes publicados") }
            item {
                Sheet(edge = if (k.kind == "OBSERVACION") Iodine else Artery) {
                    Text(k.title, style = MaterialTheme.typography.titleSmall)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Tag(k.kindLabel, if (k.kind == "OBSERVACION") Iodine else Artery)
                        Tag(if (k.year > 0) "${k.status}, ${k.year}" else k.status, if (k.status.startsWith("Corregido")) Surgical else Iodine)
                    }
                    Text(k.detail, style = MaterialTheme.typography.bodyMedium)
                    Text(if (k.url.isNotEmpty()) "${k.source}\n${k.url}" else k.source, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        item { SectionHeading("Esta sesión") }
        item {
            if (stats == null) Sheet {
                Text(if (running) "Abre la app y usa lo que sincroniza: iniciar sesión, editar el perfil, pesarte." else "Inicia la captura y usa la app.",
                    style = MaterialTheme.typography.bodyMedium, color = Slate)
            } else Sheet {
                KeyValue("Conexiones", "${stats.connections}")
                KeyValue("Sin cifrar", "${stats.cleartextConnections}", if (stats.cleartextConnections > 0) Artery else Ink)
                KeyValue("HTTPS descifrado", "${stats.decryptedConnections}")
                KeyValue("HTTPS cerrado", "${stats.metadataOnlyConnections}")
                KeyValue("Peticiones HTTP", "${stats.httpRequests}")
                KeyValue("Datos personales", "${stats.findings}, de ellos ${stats.cleartextFindings} sin cifrar", if (stats.cleartextFindings > 0) Artery else Ink)
                KeyValue("Bloqueadas", "${stats.blocked}")
                KeyValue("Enviado", formatBytes(stats.bytesUp))
                KeyValue("Recibido", formatBytes(stats.bytesDown))
            }
        }
        item { SectionHeading("Qué hacer con su tráfico", "se aplica al momento") }
        item {
            Sheet {
                AppRule.entries.forEachIndexed { i, r ->
                    if (i > 0) RowDivider()
                    Row(Modifier.fillMaxWidth().clickable { vm.updateSettings { it.setRule(pkg, r) } }.padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = rule == r, onClick = { vm.updateSettings { it.setRule(pkg, r) } },
                            colors = RadioButtonDefaults.colors(selectedColor = Ink))
                        Column {
                            Text(r.label, style = MaterialTheme.typography.titleSmall)
                            Text(r.description, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
        if (settings.monitorMode == MonitorMode.SELECCIONADAS) item {
            Row(Modifier.padding(top = 8.dp).clickable {
                vm.updateSettings { s -> s.selectedPackages = if (selected) s.selectedPackages - pkg else s.selectedPackages + pkg }
            }, verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = selected, onCheckedChange = { c -> vm.updateSettings { s -> s.selectedPackages = if (c) s.selectedPackages + pkg else s.selectedPackages - pkg } })
                Text("Vigilar esta app. Se aplica al reiniciar la captura.", style = MaterialTheme.typography.bodyMedium)
            }
        }
        if (conns.isNotEmpty()) {
            val byHost = conns.groupBy { it.displayHost }.entries.sortedByDescending { it.value.size }
            item { SectionHeading("A dónde se conecta", "${byHost.size} dominios") }
            item {
                Sheet {
                    byHost.take(40).forEachIndexed { i, (host, cs) ->
                        if (i > 0) RowDivider()
                        Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                            Text(host, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                            val t = cs.map { it.transport }.groupingBy { it }.eachCount().maxByOrNull { it.value }?.key ?: Transport.OTRO
                            Tag(t.label, transportColor(t))
                            Spacer(Modifier.width(8.dp))
                            Text("${cs.size}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
        if (exchanges.isNotEmpty()) {
            item { SectionHeading("Peticiones", "${exchanges.size}") }
            items(exchanges.take(200), key = { "e-" + it.id }) { e ->
                Column(Modifier.background(Paper).padding(horizontal = 12.dp)) {
                    ExchangeLine(e, showApp = false) { nav.open(Detail.Exchange(e.id)) }
                    RowDivider()
                }
            }
        }
        item { Spacer(Modifier.height(24.dp)) }
    }
}
