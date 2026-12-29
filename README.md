# FDT – Fitness Data Tracker

Herramienta para ver qué datos personales envían las apps de salud y fitness, y bloquearlos antes de que salgan del móvil.

| Carpeta | Qué es |
|---|---|
| [`android/`](android/) | App Android (Kotlin, Jetpack Compose). Funciona como una VPN local: atribuye cada conexión a su app, lee las peticiones HTTP sin cifrar, detecta datos personales y puede bloquearlas. Instrucciones en [`android/README.md`](android/README.md). |
| `index.html` | Visor web de capturas HAR. Abre las sesiones que exporta la app, o cualquier HAR con `log.entries`. |

## Visor HAR (`index.html`)

Ábrelo en un navegador; no necesita instalación. Permite buscar, filtrar por transporte y ver el detalle de cada petición. Detecta por heurística nombres de campos con datos personales en parámetros de consulta, formularios y cuerpos JSON. Los valores están ocultos por defecto.

Límites: no captura tráfico por sí mismo ni importa PCAP. Un HAR puede contener HTTPS ya descifrado, así que ver una petición en el visor no significa que viajara en claro. Las coincidencias requieren revisión humana. Todo se procesa en local, sin llamadas de red.

## Uso responsable

Úsala solo con tráfico propio o autorizado. No subas capturas reales al repositorio: pueden contener datos de salud, tokens o contraseñas.
