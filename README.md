# FDT – Fitness Data Tracker

App Android que muestra qué datos personales envían las apps de salud y fitness, y los bloquea antes de que salgan del móvil.

Funciona como una VPN local: atribuye cada conexión a su app, lee las peticiones HTTP sin cifrar, detecta datos personales y puede bloquear la petición antes de reenviarla. Está escrita en Kotlin con Jetpack Compose.

El código está en [`android/`](android/). Las instrucciones para compilarla y probarla en el emulador están en [`android/README.md`](android/README.md).

## Uso responsable

Úsala solo con tráfico propio o autorizado. No subas capturas reales al repositorio: pueden contener datos de salud, tokens o contraseñas.
