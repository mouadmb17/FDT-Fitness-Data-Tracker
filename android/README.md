# FDT

Android app that shows which health and fitness apps send personal data over the network, and whether they protect it.

FDT runs a local VPN on the phone. Every connection goes through FDT before it reaches the internet, so it can tell which app opened it, whether it is encrypted, and what personal data it carries. Nothing is sent to an FDT server.

## What it does

- **Monitors traffic per app.** Each connection is attributed to the app that opened it.
- **Reads unencrypted HTTP in full** and looks for personal data: credentials, location, body measurements, contact details, device identifiers and any value you add yourself (also as base64 or MD5/SHA hashes).
- **Checks certificate validation.** With HTTPS inspection on and FDT's certificate *not* installed, an app that still completes HTTPS accepts fake certificates (CWE-295). Apps that refuse it are marked as verifying certificates.
- **Blocks before sending.** Per-app rules or a global switch stop requests with unencrypted personal data; the server never receives them.
- **Shares a report** per app with values hidden, and exports the session as HAR.
- **Known issues catalog** of health apps with published reports (CVEs, CISA advisories, academic studies).

## Build

Open the `android` folder in Android Studio and press Run. Requirements: Android Studio with JDK 17, Android SDK 36, minSdk 29 (Android 10).

This version installs as `com.mouad.fdt.minimal`, so it can live next to the original FDT on the same device. Only one VPN app can be active at a time.

## Reading HTTPS

To read HTTPS content, FDT's certificate must be in the system store (rooted emulator with Magisk): export it from Settings, install it as a CA certificate, move it to the system store and restart. Apps that pin their certificate stay unreadable, which is the expected, safe behaviour.
