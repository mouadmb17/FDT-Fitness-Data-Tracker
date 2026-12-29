package com.mouad.fdt.core.tls

import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.net.InetAddress
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

/** Codificador DER mínimo para construir certificados X.509 sin BouncyCastle. */
object Der {
    fun tlv(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val n = content.size
        when {
            n < 0x80 -> out.write(n)
            n < 0x100 -> { out.write(0x81); out.write(n) }
            n < 0x10000 -> { out.write(0x82); out.write(n ushr 8); out.write(n and 0xff) }
            else -> { out.write(0x83); out.write(n ushr 16); out.write((n ushr 8) and 0xff); out.write(n and 0xff) }
        }
        out.write(content)
        return out.toByteArray()
    }
    fun seq(vararg items: ByteArray) = tlv(0x30, concat(*items))
    fun set(vararg items: ByteArray) = tlv(0x31, concat(*items))
    fun int(v: BigInteger) = tlv(0x02, v.toByteArray())
    fun int(v: Int) = int(BigInteger.valueOf(v.toLong()))
    fun bool(v: Boolean) = tlv(0x01, byteArrayOf(if (v) 0xff.toByte() else 0))
    fun nul() = byteArrayOf(0x05, 0x00)
    fun octets(b: ByteArray) = tlv(0x04, b)
    fun bits(b: ByteArray) = tlv(0x03, byteArrayOf(0) + b)
    fun utf8(s: String) = tlv(0x0c, s.toByteArray(Charsets.UTF_8))
    fun explicit(n: Int, content: ByteArray) = tlv(0xa0 or n, content)
    fun implicit(n: Int, content: ByteArray) = tlv(0x80 or n, content)
    fun oid(s: String): ByteArray {
        val p = s.split('.').map { it.toLong() }
        val out = ByteArrayOutputStream()
        out.write((p[0] * 40 + p[1]).toInt())
        for (x in p.drop(2)) {
            val stack = ArrayList<Int>()
            var v = x
            stack += (v and 0x7f).toInt(); v = v ushr 7
            while (v > 0) { stack += ((v and 0x7f) or 0x80).toInt(); v = v ushr 7 }
            for (b in stack.reversed()) out.write(b)
        }
        return tlv(0x06, out.toByteArray())
    }
    fun time(d: Date): ByteArray {
        val utc = TimeZone.getTimeZone("UTC")
        val year = SimpleDateFormat("yyyy", Locale.US).apply { timeZone = utc }.format(d).toInt()
        return if (year in 1950..2049) tlv(0x17, SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply { timeZone = utc }.format(d).toByteArray())
        else tlv(0x18, SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US).apply { timeZone = utc }.format(d).toByteArray())
    }
    fun concat(vararg a: ByteArray): ByteArray { val o = ByteArrayOutputStream(); a.forEach { o.write(it) }; return o.toByteArray() }
}

/**
 * CA propia de la app. Genera (una vez) un certificado raíz y firma al vuelo certificados para
 * cada dominio interceptado. Para que una app de terceros acepte estos certificados, la CA tiene
 * que estar en el almacén del SISTEMA (root/Magisk en el emulador): ver README.
 */
class CertAuthority private constructor(private val caKey: PrivateKey, val caCert: X509Certificate) {
    private val random = SecureRandom()
    private val leafKeys: KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    private val contexts = object : LinkedHashMap<String, SSLContext>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, SSLContext>?) = size > 300
    }

    val caPem: String get() = pem("CERTIFICATE", caCert.encoded)
    val fingerprintSha256: String get() = MessageDigest.getInstance("SHA-256").digest(caCert.encoded).joinToString(":") { "%02X".format(it) }

    /** SSLContext de servidor con un certificado para [host] firmado por esta CA. */
    fun serverContext(host: String): SSLContext = synchronized(contexts) {
        contexts.getOrPut(host.lowercase()) {
            val leaf = issueLeaf(host)
            val pw = "fdt".toCharArray()
            val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
            ks.setKeyEntry("leaf", leafKeys.private, pw, arrayOf(leaf, caCert))
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, pw) }
            SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, random) }
        }
    }

    fun issueLeaf(host: String): X509Certificate {
        val now = System.currentTimeMillis()
        val isIp = host.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$"""))
        val san = if (isIp) Der.implicit(7, InetAddress.getByName(host).address)   // iPAddress
        else Der.implicit(2, host.toByteArray(Charsets.US_ASCII))                      // dNSName
        val ext = Der.seq(
            Der.seq(Der.oid("2.5.29.19"), Der.bool(true), Der.octets(Der.seq())),                    // basicConstraints CA:false
            Der.seq(Der.oid("2.5.29.15"), Der.bool(true), Der.octets(Der.tlv(0x03, byteArrayOf(5, 0xa0.toByte())))), // keyUsage: digitalSignature, keyEncipherment
            Der.seq(Der.oid("2.5.29.37"), Der.octets(Der.seq(Der.oid("1.3.6.1.5.5.7.3.1")))),        // extKeyUsage serverAuth
            Der.seq(Der.oid("2.5.29.17"), Der.octets(Der.seq(san))),                                  // subjectAltName
            Der.seq(Der.oid("2.5.29.35"), Der.octets(Der.seq(Der.implicit(0, ski(caCert.publicKey))))), // authorityKeyIdentifier
            Der.seq(Der.oid("2.5.29.14"), Der.octets(Der.octets(ski(leafKeys.public)))),
        )
        val cn = if (host.length > 64) host.takeLast(64) else host
        return sign(
            subject = name(cn, "FDT intercept"),
            issuerDer = caCert.subjectX500Principal.encoded,
            pub = leafKeys.public,
            notBefore = Date(now - 86_400_000L),
            notAfter = Date(now + 365L * 86_400_000L),
            extensions = ext,
            key = caKey,
        )
    }

    companion object {
        private const val KEY_FILE = "fdt_ca_key.pk8"
        private const val CERT_FILE = "fdt_ca_cert.der"

        /** Carga la CA de [dir] o crea una nueva. */
        fun loadOrCreate(dir: File): CertAuthority {
            val kf = File(dir, KEY_FILE)
            val cf = File(dir, CERT_FILE)
            if (kf.exists() && cf.exists()) {
                runCatching {
                    val key = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(kf.readBytes()))
                    val cert = CertificateFactory.getInstance("X.509").generateCertificate(cf.inputStream()) as X509Certificate
                    cert.checkValidity()
                    return CertAuthority(key, cert)
                }
            }
            val ca = create()
            dir.mkdirs()
            kf.writeBytes(ca.caKey.encoded)
            cf.writeBytes(ca.caCert.encoded)
            return ca
        }

        fun create(): CertAuthority {
            val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
            val now = System.currentTimeMillis()
            val subject = name("FDT Fitness Data Tracker CA", "FDT")
            val ext = Der.seq(
                Der.seq(Der.oid("2.5.29.19"), Der.bool(true), Der.octets(Der.seq(Der.bool(true)))),     // CA:true
                Der.seq(Der.oid("2.5.29.15"), Der.bool(true), Der.octets(Der.tlv(0x03, byteArrayOf(1, 0x06)))), // keyCertSign, cRLSign
                Der.seq(Der.oid("2.5.29.14"), Der.octets(Der.octets(ski(kp.public)))),
            )
            val cert = sign(subject, subject, kp.public, Date(now - 86_400_000L), Date(now + 10L * 365 * 86_400_000L), ext, kp.private)
            return CertAuthority(kp.private, cert)
        }

        private fun name(cn: String, o: String) = Der.seq(
            Der.set(Der.seq(Der.oid("2.5.4.10"), Der.utf8(o))),
            Der.set(Der.seq(Der.oid("2.5.4.3"), Der.utf8(cn))),
        )

        private fun ski(pub: PublicKey): ByteArray {
            // SHA-1 del BIT STRING subjectPublicKey (método 1 de RFC 5280)
            val spki = pub.encoded
            val bits = extractSpkiBits(spki)
            return MessageDigest.getInstance("SHA-1").digest(bits)
        }

        private fun extractSpkiBits(spki: ByteArray): ByteArray {
            // SEQ { SEQ algId, BIT STRING key }
            var p = 0
            fun len(): Int {
                val b = spki[p++].toInt() and 0xff
                if (b < 0x80) return b
                var n = 0
                repeat(b and 0x7f) { n = (n shl 8) or (spki[p++].toInt() and 0xff) }
                return n
            }
            p++; len()               // SEQ externo
            p++; p += len()          // algId
            p++; val l = len()       // BIT STRING
            return spki.copyOfRange(p + 1, p + l)
        }

        private fun sign(subject: ByteArray, issuerDer: ByteArray, pub: PublicKey, notBefore: Date, notAfter: Date, extensions: ByteArray, key: PrivateKey): X509Certificate {
            val serial = BigInteger(127, SecureRandom()).add(BigInteger.ONE)
            val algId = Der.seq(Der.oid("1.2.840.113549.1.1.11"), Der.nul()) // sha256WithRSAEncryption
            val tbs = Der.seq(
                Der.explicit(0, Der.int(2)),
                Der.int(serial),
                algId,
                issuerDer,
                Der.seq(Der.time(notBefore), Der.time(notAfter)),
                subject,
                pub.encoded,
                Der.explicit(3, extensions),
            )
            val sig = Signature.getInstance("SHA256withRSA").apply { initSign(key); update(tbs) }.sign()
            val der = Der.seq(tbs, algId, Der.bits(sig))
            return CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
        }

        fun pem(type: String, der: ByteArray): String =
            "-----BEGIN $type-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) + "\n-----END $type-----\n"
    }
}
