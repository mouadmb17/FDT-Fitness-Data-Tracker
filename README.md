# FDT – Fitness Data Tracker

Android app that shows which personal data health and fitness apps send, and blocks it before it leaves the phone.

It works as a local VPN: it attributes every connection to its app, reads unencrypted HTTP requests, detects personal data, checks whether apps accept fake TLS certificates and can block a request before forwarding it. Written in Kotlin with Jetpack Compose.

This branch (`minimal`) is the English version with a simpler interface. It installs as `com.mouad.fdt.minimal`, so it can sit next to the original app. The code is in [`android/`](android/); build instructions are in [`android/README.md`](android/README.md).

## Responsible use

Only use it with your own or authorized traffic. Do not commit real captures: they can contain health data, tokens or passwords.
