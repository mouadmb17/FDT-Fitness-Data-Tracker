# FDT Fitness Data Tracker — app Android

App Android (Kotlin + Jetpack Compose) que se pone **en medio** de tus apps y sus servidores, como
una VPN **local** (no hay ningún servidor remoto). Cada conexión entra en la app, se inspecciona,
se le aplican tus reglas y **solo después** se reenvía al servidor real.

- Lista todas tus apps instaladas y marca las de **fitness / salud** (permisos de actividad física,
  sensores, Health Connect, nombre del paquete…) y las que tienen **antecedentes públicos**.
- Atribuye cada conexión a su app (por UID, `getConnectionOwnerUid`).
- **HTTP sin cifrar**: lee la petición completa (cabeceras + cuerpo, también gzip/deflate y chunked)
  y detecta datos personales.
- **HTTPS**: siempre ves dominio (SNI), app, hora y bytes. Si activas el descifrado y la CA de FDT
  está en el almacén del **sistema** (emulador con root), también ves el contenido.
- **Bloqueo antes de que salga**: por app o dominio; o "solo si lleva datos personales". La app
  recibe un `403` local y el servidor nunca ve la petición.
- Exporta la sesión a **HAR** (se abre con el `index.html` del repo o con las DevTools de Chrome).

---

## 1. Qué se puede ver y qué no

| Situación | Contenido | Dominio / app / bytes | Bloqueo |
|---|---|---|---|
| HTTP sin cifrar (el caso PICOOC) | ✅ completo | ✅ | ✅ por petición, antes de reenviar |
| TCP en claro no-HTTP (protocolos propios) | ✅ se analiza el flujo | ✅ | ✅ por app/dominio |
| HTTPS, sin root | ❌ (Android ≥ 7 ignora CAs de usuario) | ✅ SNI | ✅ por app/dominio |
| HTTPS, emulador rooteado + CA en el sistema | ✅ descifrado | ✅ | ✅ por petición |
| HTTPS con *certificate pinning* | ❌ (FDT lo detecta y deja pasar sin descifrar 30 min) | ✅ | ✅ por app/dominio |
| QUIC / HTTP/3 (UDP 443) | Se bloquea a propósito → la app vuelve a TCP/TLS, que sí se inspecciona | | |
| IPv6 | El DNS no devuelve AAAA y el IPv6 se descarta → todo va por IPv4 | | |
| Bluetooth báscula → móvil | ❌ no es tráfico de red (el móvil luego lo sube por red: eso sí se ve) | | |

---

## 2. Compilar (Android Studio)

1. Abre la carpeta `android/` en Android Studio (File → Open).
2. El proyecto fija **Gradle 8.13** con `gradle/wrapper/gradle-wrapper.properties` (AGP 8.13.2, Kotlin 2.2.21,
   Compose BOM 2026.03.00).
3. **Gradle JDK = Java 17.** Gradle 8.13 no arranca con Java 25 (el JDK que trae Android Studio). Si la
   sincronización dice *"Incompatible Gradle JVM version"*: Settings → Build Tools → Gradle → Gradle JDK →
   `temurin-17` (o cualquier JDK 17–24).
4. ▶ Run. Pruebas del motor en la JVM: `./gradlew test`.

`minSdk` es 29 (Android 10): hace falta para saber qué app abrió cada conexión.

---

## 3. Probarlo en el emulador paso a paso

### 3.1 Solo HTTP (sin root) — suficiente para PICOOC

1. Android Studio → Device Manager → crea un **Pixel** con imagen **API 34 o 35 "Google Play"**.
2. Arranca el emulador e instala FDT (▶ Run).
3. En el emulador, abre Play Store e instala **PICOOC** (u otra app de fitness).
4. FDT → **Ajustes → Tus datos a vigilar**: pon el email, nombre y peso que usarás en la app.
   (Así FDT detecta tus datos aunque vayan en base64 o como hash MD5/SHA.)
5. FDT → **Inicio → Iniciar captura** → acepta el aviso de VPN.
6. Abre PICOOC: regístrate / inicia sesión / edita tu perfil / añade una medición.
7. Vuelve a FDT:
   - **Apps → PICOOC**: conexiones, dominios, cuánto va sin cifrar.
   - **Hallazgos**: cada petición con datos personales; toca una para ver campo, valor (oculto
     por defecto) y por qué se marcó.
8. Para bloquear: ficha de PICOOC → regla **"Bloquear datos personales sin cifrar"**. Se aplica
   al momento; la siguiente petición con datos ya no llega al servidor.

### 3.2 HTTPS descifrado (emulador rooteado)

Android 14+ guarda las CAs del sistema en `/apex/com.android.conscrypt/cacerts` (inmutable); la
forma práctica es Magisk + un módulo que copia las CAs de usuario al sistema.

1. Rootea el AVD con **rootAVD** (Magisk). Funciona con imágenes "Google Play".
2. Instala en Magisk el módulo **AlwaysTrustUserCerts** (NVISO; soporta Android 7–16) o
   **Cert-Fixer**. Reinicia.
3. FDT → **Ajustes → HTTPS → Exportar CA** → queda en `Descargas/fdt-ca.crt`.
4. Ajustes de Android → Seguridad → Cifrado y credenciales → **Instalar un certificado → Certificado de CA**
   → elige `fdt-ca.crt`. Reinicia el emulador (el módulo la pasa al sistema).
5. FDT → Ajustes → **Comprobar de nuevo**: debe decir *"Instalada en el almacén del sistema"*.
6. Activa **"Intentar descifrar HTTPS"**. Ya funciona en caliente, sin reiniciar la captura.

Si una app usa pinning, verás la conexión como *"HTTPS (la app rechaza la CA)"* una vez, y luego
pasará sin descifrar (para no romperla). Puedes añadir dominios a *"Nunca descifrar"*.

> El certificado del servidor **real** se valida siempre con las CAs del sistema y su nombre de
> host. FDT no relaja la seguridad hacia fuera: si el servidor presenta un certificado falso, se corta.

---

## 4. Cómo funciona por dentro

```
App fitness ──► TUN (VpnService) ──► TunEngine ──► TcpNat ──► ProxyServer (10.120.0.1:puerto)
                                        │                         │
                                        │ DNS / UDP               ▼
                                        ▼                    ProxyEngine
                              DNS real (protegido)     ┌─────────┼──────────┐
                                                      HTTP      TLS        otro TCP
                                                   (parser)  (SNI / MITM)  (análisis flujo)
                                                       └─► PiiDetector ─► Policy (¿bloquear?)
                                                                              │
                                                     socket protegido ◄───────┘ ──► servidor real
```

- **TcpNat**: reescribe los paquetes TCP de la TUN para que entren al `ServerSocket` local; así la
  pila TCP la hace el propio kernel de Android (nada de reimplementar TCP). Con IP:puerto de origen
  se recupera el destino original.
- **ProxyEngine**: lee los primeros bytes → HTTP, TLS u otro. En HTTP lee cada petición **entera**
  (contesta él mismo `100 Continue`), la analiza, decide y solo entonces la reenvía.
- **PiiDetector**: nombres de campo en ES/EN (peso, grasa, IMC, impedancia, frecuencia cardiaca,
  sueño, pasos, email, teléfono, fecha de nacimiento, coordenadas, contraseñas, tokens, MAC, IMEI…),
  patrones de valor (email, JWT, MAC, coordenadas, Basic auth) y coincidencia exacta con tus datos
  (texto, URL-encoding, base64, MD5/SHA-1/SHA-256). Cada hallazgo lleva una confianza; para bloquear
  cuentan los ≥ 60 %.
- **CertAuthority**: CA propia generada en el móvil (codificador DER propio, sin BouncyCastle) y
  certificados por dominio al vuelo.

| Paquete | Qué contiene |
|---|---|
| `core/net` | Paquetes IPv4/TCP/UDP, checksums, NAT, DNS, bucle de la TUN |
| `core/proxy` | Servidor y motor del proxy (HTTP, TLS, relé) |
| `core/inspect` | Parser HTTP/1.1, ClientHello (SNI/ALPN), JSON, detector |
| `core/tls` | CA, certificados, SSLEngine como streams |
| `core/policy`, `core/store`, `core/export` | Reglas, sesión en memoria, HAR |
| `vpn/` | `FdtVpnService` (VpnService, notificaciones) |
| `data/` | Ajustes, catálogo de apps instaladas y antecedentes |
| `ui/` | Pantallas Compose: tema "informe clínico", trazo tipo ECG, anillos de riesgo, iconos reales de las apps |

`core/` es Kotlin/JVM puro (sin `android.*`), por eso se puede probar fuera del móvil.

---

## 5. Apps con antecedentes (investigación)

El informe completo está en `docs/Apps de salud sin cifrar.md`. Dentro de la app, el catálogo
(`app/src/main/assets/catalogo_fdt.json`, 53 entradas) se consulta en **Apps → Con antecedentes**,
y cada app instalada que coincide (por paquete o por nombre visible, a palabra completa) muestra
sus antecedentes en su ficha.

| Prioridad para probar | App | Por qué |
|---|---|---|
| 1 | VeryFitPro (`com.veryfit2hr.second`) | CVE-2021-32612: toda la API por HTTP; sin parche documentado. Basta la VPN, sin descifrar |
| 2 | VitaFit < 2.8.1.0 (`com.vt.vitafit`) | Aceptaba cualquier certificado: sirve para validar el modo de descifrado |
| 3 | Dario (glucómetro) | CVE-2025-24849, único aviso de CISA de una app que envía en claro a su nube |
| — | PICOOC | Sin ningún antecedente publicado: lo que mida FDT sería un hallazgo propio |

Los casos de Bluetooth (BPL Be Well, POPS! Rebel, Qardio…) no los ve una VPN y están fuera del catálogo.
Si pruebas APK antiguos, descárgalos de una fuente de confianza, verifica la firma y usa cuentas de prueba.

---

## 6. Qué está verificado y qué no

| Parte | Estado |
|---|---|
| Motor `core/` (NAT, checksums, DNS, HTTP keep-alive/gzip/chunked/100-continue, bloqueo, MITM, relé TCP, HAR) | ✅ Compilado y probado en JVM (`./gradlew test`) |
| NAT contra un kernel Linux real con interfaz TUN (HTTP, 1 MB, 40 conexiones simultáneas, HTTPS descifrado, DNS) | ✅ Probado con `tools/tun-test` |
| Capa Android (`vpn/`, `ui/`, `data/`) | ✅ Compilada en Android Studio (Gradle 8.13, JDK 17) e instalada en un emulador API 37 |
| VPN + NAT en Android real | ✅ Captura tráfico real con app (UID), dominio (SNI) y bytes en ambos sentidos |
| Autoprueba (Ajustes) | ✅ HTTP sin cifrar 200 detectado con peso, IMC, email y ubicación; HTTPS 200 con metadatos |
| Bloqueo | ✅ Con «Cortar datos personales sin cifrar» la autoprueba recibe 403 y no sale nada |
| PICOOC 4.3.0 | ✅ Envía sin cifrar a `sensor.picooc-int.com:8106` (ver sección 8) |
| Diseño de la interfaz | Maqueta HTML equivalente revisada visualmente: `docs/vista-previa.html` |

---

## 7. Resultado con PICOOC 4.3.0 (emulador, 29-12-2026)

**Análisis del APK**
- `network_security_config.xml` tiene `<base-config cleartextTrafficPermitted="true"/>`: toda la app puede usar HTTP sin cifrar.
- La API principal va por HTTPS (`api2.picooc-int.com/v1/api/`, `bpg.picooc-int.com`).
- El SDK de analítica Sensors Data está configurado en `http://sensor.picooc-int.com:8106/sa?project=production`, sin cifrar.

**Tráfico real capturado con FDT**
- Solo con abrir la app, sin iniciar sesión, hace varios `POST http://sensor.picooc-int.com:8106/sa?project=production` en claro.
- El campo `data_list` va en base64+gzip, y FDT lo descomprime. Dentro van, entre otros:
  - `properties.$device_id`
  - `identities.$identity_android_id`
  - `properties.current_role_sex`
- En total, 24–33 datos personales por petición.
- El servidor no llegó a responder (0 B recibidos), pero los datos ya habían salido sin cifrar.
- **Siguiente paso:** iniciar sesión con una cuenta de prueba y pesarse, para ver si los eventos incluyen peso o medidas corporales.

---

## 8. Uso responsable

Úsala con **tus** apps, tu móvil/emulador y tus cuentas. Las capturas pueden contener contraseñas
y datos de salud: no las subas al repositorio (`*.har` está en `.gitignore`). Los datos de
"Tus datos a vigilar" se guardan solo en el móvil.
