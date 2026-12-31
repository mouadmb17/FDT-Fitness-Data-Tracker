package com.mouad.fdt.ui

import android.content.Intent
import android.provider.Settings as AndroidSettings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.mouad.fdt.core.report.Explain
import com.mouad.fdt.data.MonitorMode

@Composable
private fun Hint(text: String, color: androidx.compose.ui.graphics.Color = Muted) =
    Text(text, style = MaterialTheme.typography.bodySmall, color = color, modifier = Modifier.padding(top = 8.dp, start = 4.dp, end = 4.dp))

/** Padded column inside a group, for forms. */
@Composable
private fun FormBlock(content: @Composable () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) { content() }
}

@Composable
fun SettingsScreen(vm: MainViewModel, running: Boolean) {
    val sv by vm.settingsVersion.collectAsStateWithLifecycle()
    val ca by vm.caStatus.collectAsStateWithLifecycle()
    val selfTest by vm.selfTest.collectAsStateWithLifecycle()
    val s = vm.settings
    val context = LocalContext.current
    val mode = remember(sv) { s.monitorMode }
    var my by remember { mutableStateOf(s.myData) }
    var blocked by rememberSaveable { mutableStateOf(s.blockedHosts) }
    var noMitm by rememberSaveable { mutableStateOf(s.noMitmHosts) }
    var dns by rememberSaveable { mutableStateOf(s.customDns) }
    var modeChanged by rememberSaveable { mutableStateOf(false) }
    var confirmClear by remember { mutableStateOf(false) }
    var showPem by remember { mutableStateOf(false) }
    var showGlossary by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) { vm.refreshCaStatus() }

    LazyColumn(contentPadding = PaddingValues(horizontal = 20.dp, vertical = 4.dp)) {
        item { LargeTitle("Settings") }

        // ---------------------------------------------------------------- capture
        item {
            SectionLabel("Monitor")
            Group {
                MonitorMode.entries.forEachIndexed { i, m ->
                    if (i > 0) GroupDivider()
                    ChoiceRow(m.label, m.description, mode == m) { vm.updateSettings { it.monitorMode = m }; modeChanged = true }
                }
            }
            if (modeChanged && running) Hint("Stop and start monitoring to apply this.", Caution)
        }

        // ---------------------------------------------------------------- HTTPS
        item {
            SectionLabel("HTTPS inspection")
            Group {
                ToggleRow(
                    "Inspect HTTPS",
                    "Without installing the certificate, FDT flags apps that accept a fake one. To read HTTPS, the certificate must be in the system store.",
                    remember(sv) { s.mitmEnabled },
                ) { v -> vm.updateSettings { it.mitmEnabled = v } }
                GroupDivider()
                ListRow(
                    title = "Certificate",
                    subtitle = ca.label,
                    subtitleColor = if (ca == CaStatus.SISTEMA) Safe else Muted,
                    trailing = { TextButton(onClick = { vm.refreshCaStatus() }) { Text("Check", color = Info) } },
                )
                GroupDivider()
                ActionRow("Export certificate") { vm.exportCa() }
                GroupDivider()
                ActionRow("Open Android security settings") { context.startActivity(Intent(AndroidSettings.ACTION_SECURITY_SETTINGS)) }
                GroupDivider()
                ActionRow(if (showPem) "Hide certificate details" else "Show certificate details") { showPem = !showPem }
            }
            if (showPem) {
                Spacer(Modifier.height(10.dp))
                CodeBlock("SHA-256 ${vm.caFingerprint()}\n\n${vm.caPem()}")
            }
            Hint("To read HTTPS: export the certificate, install it as a CA certificate in Android settings, then move it to the system store with Magisk on a rooted emulator and restart.")
        }
        item {
            Spacer(Modifier.height(12.dp))
            Group {
                FormBlock {
                    FormField(noMitm, { noMitm = it }, "Never inspect these domains", singleLine = false, minLines = 3)
                    Text("For services that pin their certificate and would break.", style = MaterialTheme.typography.bodySmall)
                    Row { SecondaryButton("Save list") { vm.updateSettings { it.noMitmHosts = noMitm } } }
                }
            }
        }

        // ---------------------------------------------------------------- blocking
        item {
            SectionLabel("Blocking")
            Group {
                ToggleRow(
                    "Block unencrypted personal data",
                    "In every app. The app gets a 403 error and the server never sees the request. Per-app rules are on each app's page.",
                    remember(sv) { s.globalBlockCleartextPii },
                ) { v -> vm.updateSettings { it.globalBlockCleartextPii = v } }
                GroupDivider()
                FormBlock {
                    FormField(blocked, { blocked = it }, "Blocked domains, one per line", singleLine = false, minLines = 2, placeholder = "tracker.example.com")
                    Row { SecondaryButton("Save domains") { vm.updateSettings { it.blockedHosts = blocked } } }
                }
            }
        }

        // ---------------------------------------------------------------- my data
        item {
            SectionLabel("Your data to watch for")
            Group {
                FormBlock {
                    Text("FDT looks for these as plain text, URL-encoded, in base64 and as MD5, SHA-1 or SHA-256 hashes. They stay on this phone.",
                        style = MaterialTheme.typography.bodySmall)
                    FormField(my.email, { my = my.copy(email = it) }, "Email")
                    FormField(my.name, { my = my.copy(name = it) }, "Name or username")
                    FormField(my.phone, { my = my.copy(phone = it) }, "Phone")
                    FormField(my.birthdate, { my = my.copy(birthdate = it) }, "Date of birth, as entered in the app")
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        FormField(my.weight, { my = my.copy(weight = it) }, "Weight (kg)", Modifier.weight(1f))
                        FormField(my.height, { my = my.copy(height = it) }, "Height (cm)", Modifier.weight(1f))
                    }
                    FormField(my.extra, { my = my.copy(extra = it) }, "Other text, one per line", singleLine = false, minLines = 2)
                    Row { PrimaryButton("Save") { vm.updateSettings { it.myData = my } } }
                }
            }
        }

        // ---------------------------------------------------------------- notifications and network
        item {
            SectionLabel("Notifications")
            Group {
                ToggleRow("Unencrypted data", "Notify right away when an app sends personal data over HTTP, or when FDT blocks it.",
                    remember(sv) { s.notifyFindings }) { v -> vm.updateSettings { it.notifyFindings = v } }
                GroupDivider()
                ToggleRow("Decrypted HTTPS too", "Shows which third parties, such as analytics or ads, receive your data.",
                    remember(sv) { s.notifyDecrypted }) { v -> vm.updateSettings { it.notifyDecrypted = v } }
            }
        }
        item {
            SectionLabel("Network")
            Group {
                FormBlock {
                    FormField(dns, { dns = it }, "Custom DNS, for example 1.1.1.1")
                    Text("Leave empty to use the network's DNS. Applies when monitoring restarts.", style = MaterialTheme.typography.bodySmall)
                    Row { SecondaryButton("Save DNS") { vm.updateSettings { it.customDns = dns } } }
                }
            }
        }

        // ---------------------------------------------------------------- self-test and help
        item {
            SectionLabel("Check that it works")
            Group {
                FormBlock {
                    Text("Sends made-up health data over unencrypted HTTP and one HTTPS request through the monitor. Both should appear in Activity and Alerts.",
                        style = MaterialTheme.typography.bodySmall)
                    Row { SecondaryButton("Run self-test") { vm.runSelfTest() } }
                    selfTest?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
                }
            }
        }
        item {
            SectionLabel("Help")
            Group {
                ActionRow(if (showGlossary) "Hide glossary" else "What the terms mean") { showGlossary = !showGlossary }
                if (showGlossary) Explain.glossary.forEach { (term, meaning) ->
                    GroupDivider()
                    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp)) {
                        Text(term, style = MaterialTheme.typography.titleSmall)
                        Text(meaning, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        // ---------------------------------------------------------------- data
        item {
            SectionLabel("Data")
            Group {
                ActionRow("Export HAR without values") { vm.exportHar(false) { context.startActivity(it) } }
                GroupDivider()
                ActionRow("Export HAR with values") { vm.exportHar(true) { context.startActivity(it) } }
                GroupDivider()
                ActionRow("Clear session", Leak) { confirmClear = true }
            }
            Hint("HAR files open in Chrome developer tools or any HAR viewer.")
            Text("FDT 2.0. Everything stays on this phone.", style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.fillMaxWidth().padding(top = 28.dp, bottom = 32.dp, start = 4.dp))
        }
    }

    if (confirmClear) AlertDialog(
        onDismissRequest = { confirmClear = false },
        title = { Text("Clear session?") },
        text = { Text("All captured connections, requests and findings are removed from memory. This can't be undone.") },
        confirmButton = { TextButton(onClick = { vm.clearSession(); confirmClear = false }) { Text("Clear", color = Leak) } },
        dismissButton = { TextButton(onClick = { confirmClear = false }) { Text("Cancel", color = Ink) } },
        containerColor = Paper,
    )
}
