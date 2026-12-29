package com.mouad.fdt.ui

import android.content.Intent
import android.provider.Settings as AndroidSettings
import androidx.compose.foundation.clickable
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
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.mouad.fdt.data.MonitorMode

@Composable
private fun SwitchBlock(title: String, body: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Column {
        SwitchLine(title, checked, onChange)
        Text(body, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(bottom = 6.dp))
    }
}

@Composable
private fun PrimaryButton(text: String, onClick: () -> Unit) =
    Button(onClick = onClick, colors = ButtonDefaults.buttonColors(containerColor = Ink)) { Text(text) }

@Composable
private fun SecondaryButton(text: String, onClick: () -> Unit) =
    OutlinedButton(onClick = onClick) { Text(text, color = Ink) }

@Composable
fun SettingsScreen(vm: MainViewModel, running: Boolean) {
    val sv by vm.settingsVersion.collectAsStateWithLifecycle()
    val ca by vm.caStatus.collectAsStateWithLifecycle()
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

    LaunchedEffect(Unit) { vm.refreshCaStatus() }
    val selfTest by vm.selfTest.collectAsStateWithLifecycle()

    LazyColumn(contentPadding = PaddingValues(horizontal = 18.dp, vertical = 12.dp)) {
        item { ScreenTitle("Ajustes") }

        item { SectionHeading("Comprobar que funciona") }
        item {
            Sheet {
                Text("Envía datos de salud de prueba (inventados) por HTTP sin cifrar y una petición HTTPS, a través de la captura. Si todo va bien, salen en Tráfico y Hallazgos.",
                    style = MaterialTheme.typography.bodySmall)
                Row(Modifier.padding(top = 6.dp)) { PrimaryButton("Hacer autoprueba") { vm.runSelfTest() } }
                selfTest?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
            }
        }

        // ---------------------------------------------------------------- qué capturar
        item { SectionHeading("Qué apps capturar") }
        item {
            Sheet {
                MonitorMode.entries.forEachIndexed { i, m ->
                    if (i > 0) RowDivider()
                    Row(Modifier.fillMaxWidth().clickable { vm.updateSettings { it.monitorMode = m }; modeChanged = true }.padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = mode == m, onClick = { vm.updateSettings { it.monitorMode = m }; modeChanged = true },
                            colors = RadioButtonDefaults.colors(selectedColor = Ink))
                        Column { Text(m.label, style = MaterialTheme.typography.titleSmall); Text(m.description, style = MaterialTheme.typography.bodySmall) }
                    }
                }
            }
            if (modeChanged && running) Text("Detén e inicia la captura para aplicar el cambio.", color = Iodine,
                style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 6.dp))
        }

        // ---------------------------------------------------------------- bloqueo
        item { SectionHeading("Bloqueo") }
        item {
            Sheet {
                SwitchBlock("Cortar datos personales sin cifrar en todas las apps",
                    "La app recibe un error 403 y el servidor no llega a ver la petición. Las reglas de cada app están en su ficha.",
                    remember(sv) { s.globalBlockCleartextPii }) { v -> vm.updateSettings { it.globalBlockCleartextPii = v } }
                RowDivider()
                OutlinedTextField(blocked, { blocked = it }, label = { Text("Dominios bloqueados, uno por línea") },
                    placeholder = { Text("tracker.ejemplo.com") }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp), minLines = 2)
                Row(Modifier.padding(top = 6.dp)) { SecondaryButton("Guardar dominios") { vm.updateSettings { it.blockedHosts = blocked } } }
            }
        }

        // ---------------------------------------------------------------- mis datos
        item { SectionHeading("Tus datos a vigilar") }
        item {
            Sheet {
                Text("FDT los busca tal cual, codificados en URL o base64 y como hash MD5, SHA-1 o SHA-256, que es como los mandan muchos SDK de publicidad. Solo se guardan en este móvil.",
                    style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(my.email, { my = my.copy(email = it) }, label = { Text("Email") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(my.name, { my = my.copy(name = it) }, label = { Text("Nombre o usuario") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(my.phone, { my = my.copy(phone = it) }, label = { Text("Teléfono") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(my.birthdate, { my = my.copy(birthdate = it) }, label = { Text("Fecha de nacimiento, como la pusiste en la app") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(my.weight, { my = my.copy(weight = it) }, label = { Text("Peso (kg)") }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(my.height, { my = my.copy(height = it) }, label = { Text("Altura (cm)") }, singleLine = true, modifier = Modifier.weight(1f))
                }
                OutlinedTextField(my.extra, { my = my.copy(extra = it) }, label = { Text("Otros textos, uno por línea") }, modifier = Modifier.fillMaxWidth(), minLines = 2)
                Row(Modifier.padding(top = 6.dp)) { PrimaryButton("Guardar mis datos") { vm.updateSettings { it.myData = my } } }
            }
        }

        // ---------------------------------------------------------------- HTTPS
        item { SectionHeading("Tráfico cifrado (HTTPS)") }
        item {
            Sheet(edge = if (ca == CaStatus.SISTEMA) Surgical else Iodine) {
                SwitchBlock("Intentar descifrar HTTPS",
                    "Solo funciona con el certificado de FDT en el almacén del sistema (emulador con root y Magisk). Si una app lo rechaza, FDT deja pasar esa conexión sin descifrar durante 30 minutos.",
                    remember(sv) { s.mitmEnabled }) { v -> vm.updateSettings { it.mitmEnabled = v } }
                RowDivider()
                Text("Certificado: ${ca.label}", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 8.dp))
                if (ca != CaStatus.NO_CREADA) Text("SHA-256 ${vm.caFingerprint()}", style = Mono.copy(color = Slate, fontSize = MaterialTheme.typography.bodySmall.fontSize))
                Column(Modifier.padding(vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    listOf(
                        "Exporta el certificado. Queda en Descargas como fdt-ca.crt.",
                        "En Ajustes de Android: Seguridad, Cifrado y credenciales, Instalar un certificado, Certificado de CA.",
                        "En el emulador rooteado, el módulo de Magisk lo pasa al almacén del sistema. Reinicia.",
                        "Vuelve aquí y pulsa Comprobar: debe decir «instalado en el almacén del sistema».",
                    ).forEachIndexed { i, t -> Text("${i + 1}. $t", style = MaterialTheme.typography.bodySmall) }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    PrimaryButton("Exportar certificado") { vm.exportCa() }
                    SecondaryButton("Abrir Seguridad") { context.startActivity(Intent(AndroidSettings.ACTION_SECURITY_SETTINGS)) }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(onClick = { vm.refreshCaStatus() }) { Text("Comprobar", color = Vein) }
                    TextButton(onClick = { showPem = !showPem }) { Text(if (showPem) "Ocultar PEM" else "Ver PEM", color = Vein) }
                }
                if (showPem) Code(vm.caPem())
            }
        }
        item {
            Spacer(Modifier.height(10.dp))
            Sheet {
                OutlinedTextField(noMitm, { noMitm = it }, label = { Text("Nunca descifrar estos dominios") }, modifier = Modifier.fillMaxWidth(), minLines = 3)
                Text("Para servicios con certificate pinning, que se romperían si FDT los descifrara.", style = MaterialTheme.typography.bodySmall)
                Row(Modifier.padding(top = 6.dp)) { SecondaryButton("Guardar lista") { vm.updateSettings { it.noMitmHosts = noMitm } } }
            }
        }

        // ---------------------------------------------------------------- avisos y red
        item { SectionHeading("Avisos") }
        item {
            Sheet {
                SwitchBlock("Avisar cuando algo salga sin cifrar", "Notificación al momento si una app envía datos personales por HTTP o si FDT la bloquea.",
                    remember(sv) { s.notifyFindings }) { v -> vm.updateSettings { it.notifyFindings = v } }
                RowDivider()
                SwitchBlock("Avisar también en HTTPS descifrado", "Útil para ver a qué terceros, como analítica o publicidad, van tus datos.",
                    remember(sv) { s.notifyDecrypted }) { v -> vm.updateSettings { it.notifyDecrypted = v } }
            }
        }
        item { SectionHeading("Red") }
        item {
            Sheet {
                OutlinedTextField(dns, { dns = it }, label = { Text("DNS propio, por ejemplo 1.1.1.1") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Text("Vacío: usa el DNS de la red actual. Se aplica al reiniciar la captura.", style = MaterialTheme.typography.bodySmall)
                Row(Modifier.padding(top = 6.dp)) { SecondaryButton("Guardar DNS") { vm.updateSettings { it.customDns = dns } } }
            }
        }

        // ---------------------------------------------------------------- exportar
        item { SectionHeading("Exportar y borrar") }
        item {
            Sheet {
                Text("El archivo HAR se abre con el index.html del repositorio, con las herramientas de desarrollo de Chrome o con cualquier visor HAR.",
                    style = MaterialTheme.typography.bodySmall)
                Row(Modifier.padding(top = 6.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SecondaryButton("HAR sin valores") { vm.exportHar(false) { context.startActivity(it) } }
                    SecondaryButton("HAR con valores") { vm.exportHar(true) { context.startActivity(it) } }
                }
                RowDivider()
                TextButton(onClick = { confirmClear = true }) { Text("Borrar la sesión capturada", color = Artery) }
            }
            Spacer(Modifier.height(28.dp))
        }
    }

    if (confirmClear) AlertDialog(
        onDismissRequest = { confirmClear = false },
        title = { Text("¿Borrar la sesión?") },
        text = { Text("Se borran de la memoria todas las conexiones, peticiones y hallazgos capturados. No se puede deshacer.") },
        confirmButton = { TextButton(onClick = { vm.clearSession(); confirmClear = false }) { Text("Borrar", color = Artery) } },
        dismissButton = { TextButton(onClick = { confirmClear = false }) { Text("Cancelar", color = Ink) } },
    )
}
