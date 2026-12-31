package com.mouad.fdt.core.report

import com.mouad.fdt.core.model.ConnectionRecord
import com.mouad.fdt.core.model.Transport

/** Where FDT's certificate is installed on the phone. */
enum class CaTrust { NO_INSTALADA, USUARIO, SISTEMA, DESCONOCIDO }

enum class TlsVerdict(val title: String, val detail: String) {
    ACEPTA_CUALQUIERA(
        "Accepts fake certificates",
        "FDT decrypted its HTTPS without its certificate being installed on the phone. The app does not check who it is talking to: " +
            "anyone on your network can read and change that encrypted traffic (CWE-295).",
    ),
    CONFIA_USUARIO(
        "Trusts user certificates",
        "FDT decrypted its HTTPS with its certificate installed only as a user certificate. Since Android 7, apps " +
            "should not trust those unless they opt in; a certificate installed through a trick would be enough to read its traffic.",
    ),
}

/**
 * If an app completes TLS with FDT's certificate while that certificate is not in the system store,
 * the app validates certificates badly. With the certificate in the system store nothing can be concluded.
 */
object TlsCheck {
    fun verdict(decrypted: Boolean, ca: CaTrust): TlsVerdict? = if (!decrypted) null else when (ca) {
        CaTrust.NO_INSTALADA -> TlsVerdict.ACEPTA_CUALQUIERA
        CaTrust.USUARIO -> TlsVerdict.CONFIA_USUARIO
        CaTrust.SISTEMA, CaTrust.DESCONOCIDO -> null
    }

    fun verdict(conns: Collection<ConnectionRecord>, ca: CaTrust): TlsVerdict? =
        verdict(conns.any { it.transport == Transport.HTTPS_DESCIFRADO }, ca)

    /** Domains whose HTTPS accepted FDT's certificate. */
    fun acceptedHosts(conns: Collection<ConnectionRecord>): List<String> =
        conns.filter { it.transport == Transport.HTTPS_DESCIFRADO }.map { it.displayHost }.distinct().sorted()

    /** Domains where the app rejected FDT's certificate: it checks certificates properly there. */
    fun rejectedHosts(conns: Collection<ConnectionRecord>): List<String> =
        conns.filter { it.transport == Transport.HTTPS_NO_DESCIFRABLE }.map { it.displayHost }.distinct().sorted()
}
