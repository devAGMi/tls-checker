# TLS Diagnostic — Android 16/17

Proyecto independiente, sin root ni cambios del almacén del sistema. Usa HttpsURLConnection (A/B/C), OkHttp (D) o Android WebView (E), con las políticas predeterminadas correspondientes salvo el control DebugCA. Solo para servidores HTTPS de prueba propios o autorizados, sin credenciales. No sigue redirecciones, no lee el cuerpo de la respuesta y no instala certificados. Las cinco variantes son aplicaciones independientes.

| Variante | Paquete | targetSdk | Política |
|---|---|---:|---|
| A | com.example.tlsdiagnostic.api36 | 36 | Predeterminada |
| B | com.example.tlsdiagnostic.api37 | 37 | Predeterminada |
| C | com.example.tlsdiagnostic.debugca | 37 | Predeterminada + CA de usuario en debug-overrides (solo compilación debug) |
| D | com.example.tlsdiagnostic.okhttp37 | 37 | Predeterminada (OkHttp 5.3.2) |
| E | com.example.tlsdiagnostic.webview37 | 37 | Predeterminada de WebView (Chromium) |

C está diseñada como control de laboratorio, no para distribución. Confía en las CA instaladas como usuario exclusivamente dentro de esta aplicación de depuración; desinstálala al terminar. Ninguna variante desactiva la comprobación de nombre de host ni usa un TrustManager permisivo.

## Compilar

Instalar Android Studio compatible con API 37 (Panda 3 o superior), SDK Platform 37, JDK 17 y Gradle 9.3.1. El proyecto usa AGP 9.1.1. No incluye el binario del Gradle Wrapper. Abrir la carpeta que contiene settings.gradle en Android Studio y seleccionar una distribución local Gradle 9.3.1 o instalar Gradle y ejecutar desde la raíz:

```
gradle :app:assembleApi36Debug :app:assembleApi37Debug :app:assembleDebugCaDebug :app:assembleOkhttp37Debug :app:assembleWebview37Debug
```

Alternativamente, subir el contenido a un repositorio GitHub independiente y usar Actions > Build diagnostic APKs > Run workflow. Descargar el artifact tls-diagnostic-apks. No requiere credenciales adicionales. Los APK quedan en app/build/outputs/apk/<flavor>/debug/. No se ha compilado ni ejecutado este proyecto en el entorno de generación.

## Probar

1. Mantener instalado el certificado de usuario para la variante C. No conceder root a las aplicaciones de prueba. Utilizar la misma red y servidor controlado en las cinco variantes.
2. En cada app introducir el fingerprint SHA-256 X.509 de la CA, sin modificar su contenido (se aceptan dos puntos). Pulsar Inspeccionar almacén y copiar informe.
3. Usar una URL HTTPS de prueba sin credenciales, parámetros ni fragmento. Primero comprobar la conexión normal, después la configuración de laboratorio autorizada. Usar el mismo host no localhost para comparar CT; Android 17 tiene reglas especiales para localhost.
4. Pulsar Inspeccionar y probar HTTPS. Copiar el informe o consultar `adb logcat -d -s TLS-Diagnostic:I`.

Un alias system: confirma enumeración del almacén; un alias user: confirma presencia como CA de usuario. acceptedIssuers no garantiza confianza por dominio. Un código HTTP incluso 4xx/5xx confirma que la conexión TLS se estableció; la cadena mostrada permite comprobar su emisor. No interpretar éxito si no se probó la cadena de laboratorio prevista. Si A funciona, B falla explícitamente por CT y C funciona, es evidencia de CT para esta prueba; sin una excepción específica no es concluyente. Si A/B fallan por trust anchor y C funciona, investigar reconocimiento del almacén de sistema. Si todas funcionan, no extrapolar a políticas TLS de otras apps. Si todas fallan, verificar URL, cadena, red y proxy del laboratorio.

Referencias: https://developer.android.com/privacy-and-security/security-config ; https://developer.android.com/build/releases/agp-9-1-0-release-notes

## Diagnóstico CT (v1.1)

Introduce la URL HTTPS de tu servidor de laboratorio y pulsa Inspeccionar almacén para consultar la política efectiva de CT sin conexión, o Inspeccionar y probar HTTPS para registrar también el resultado TLS. El informe incluye `CT hostname` y `CT verification required: true/false/unknown`, obtenidos de la API pública `NetworkSecurityPolicy.isCertificateTransparencyVerificationRequired(hostname)` (API 36+). No se modifica la política de seguridad ni el TrustManager. Un error de consulta se registra como unknown, nunca como false. Compara el mismo dominio, cadena y configuración de red en A/B/C. La política requerida no demuestra por sí sola que un fallo TLS concreto se deba a CT. Los registros se emiten por líneas para evitar truncar excepciones largas en logcat.

Referencia: https://developer.android.com/reference/android/security/NetworkSecurityPolicy

## Acceso a red local (v1.2)

Android 17 requiere el permiso de ejecución ACCESS_LOCAL_NETWORK para aplicaciones con targetSdk 37 que acceden directamente a la LAN. Las variantes B, C, D y E muestran un botón para solicitarlo voluntariamente; la variante A no lo solicita. Concede el permiso si vas a probar tu servidor local. El informe registra el estado del permiso, la selección del proxy y, si TLS se establece, si la conexión usa proxy. No se modifican la política CT, la validación de certificados ni el hostname verifier.

Referencia: https://developer.android.com/privacy-and-security/local-network-permission

## Inspector de SCT (v1.3)

Después de una conexión HTTPS validada por Android, se inspecciona la extensión SCT del certificado hoja (OID 1.3.6.1.4.1.11129.2.4.2, RFC 6962 §3.3). Se muestran cantidad, versiones, log IDs distintos, timestamps UTC, algoritmos y tamaños. La aplicación no verifica independientemente las firmas SCT ni consulta registros; tampoco inspecciona SCT entregados por OCSP o extensiones TLS. La ausencia de SCT embebidos no implica ausencia de evidencia CT. Los fallos de análisis se distinguen de un fallo TLS. En una conexión TLS rechazada no se inspecciona una cadena no autenticada. No se cambian las políticas de confianza.

Prueba de interoperabilidad reportada el 16 de diciembre de 2026: servidor de laboratorio con certificado público y dos SCT embebidos, Android 17 targetSdk 37, CT requerida, HTTP 200 directo y mediante Charles 5.2.2; el propietario confirmó contenido HTTP visible en el proxy. Para repetir, comparar fingerprint de hoja y metadatos SCT entre ambas rutas con el mismo servidor propio. El éxito de TLS no certifica por separado cada SCT ni prueba inclusión en un registro.

Referencia: https://www.rfc-editor.org/rfc/rfc6962#section-3.3

## Verificación independiente de SCT (v1.4)

La aplicación incluye una copia de metadatos y claves públicas de la lista Chromium (versión 101.0, 2026-12-15T13:42:09Z, blob e65121f3281d8e11799b6e7cae937bcff5ce1dd8); incluye logs clásicos y tiled. El archivo se usa únicamente para análisis offline después de TLS autenticado, no como almacén de confianza Android. Se comprueba el Log ID contra SHA-256 de SPKI, el emisor de la hoja, y la firma v1 RFC 6962 sobre el TBSCertificate reconstruido sin la extensión SCT y el hash SPKI del emisor. Se admiten SHA-256/ECDSA y SHA-256/RSA. No se realizan pruebas de inclusión, evaluación de vigencia/estado del log, ni reemplazo de la política CT de Android. Una firma válida no demuestra inclusión ni cumplimiento de CT. La lista es una instantánea y puede quedar obsoleta; un log ausente se informa como UNKNOWN_LOG. No se comprueban SCT de OCSP/TLS ni casos especiales de emisores no disponibles. Las pruebas JVM son estructurales; la verificación de firmas reales debe contrastarse con el certificado del laboratorio.

Fuente: https://github.com/chromium/chromium/blob/main/components/certificate_transparency/data/log_list.json

## Comparación controlada en Android 17 (2026-12-18)

Resultados reportados por el propietario en el mismo servidor HTTPS de laboratorio, usando TLS Diagnostic 1.4 y Charles 5.2.2:

| Caso | CT requerida | HTTPS | SCT embebidos | Firmas independientes |
|---|---|---|---|---|
| API37, acceso directo | Sí | HTTP 200 | 2 | Ambas válidas |
| API37, proxy con certificado público personalizado | Sí | HTTP 200 | 2 | Ambas válidas |
| API37, proxy con CA habitual | Sí | Handshake rechazado | No inspeccionados | No verificadas |
| DebugCA, proxy con CA habitual | No | HTTP 200 | 2 | Ambas inválidas |

En los primeros dos casos la huella de la hoja y las de la cadena coincidieron. En el último caso cambió la huella de la hoja y la cadena terminó en la CA del proxy; se mantuvieron los identificadores de log y timestamps de los SCT originales, aunque sus firmas ya no verificaron. No se compararon byte por byte las firmas SCT completas. Esto es coherente con RFC 6962: la evidencia SCT de un precertificado está vinculada al contenido certificado y a la clave del emisor. Su presencia no basta para demostrar validez.

La excepción genérica de trust anchor no identifica por sí sola el motivo del rechazo. Comparar la política efectiva y la cadena junto a la matriz de controles aporta evidencia de la intervención de CT, pero no equivale a disponer de una traza interna del verificador Android. Las pruebas independientes de inclusión y consistencia de Willow realizadas fuera de Android fueron válidas; Geomys quedó pendiente por HTTP 429. No confundir estas auditorías con la evaluación de la política CT realizada por Android.

### Opciones para depuración de aplicaciones propias

- Dominio propio con certificado público válido y certificado personalizado del servidor en el proxy: conserva la validación CT, según el resultado anterior. Utilizar únicamente claves privadas de servidores de prueba propios o autorizados; protegerlas y no distribuirlas.
- Aplicación propia de desarrollo con CA de laboratorio: usar Network Security Configuration y limitar la CA a un dominio concreto, solo en recursos de la variante debug. Android documenta que los certificados de confianza privados pueden estar exentos de CT; la comprobación de cadena y nombre del host sigue siendo necesaria. Mantener la política de producción y probar que otros dominios conservan su política CT predeterminada.
- Tráfico fuera del alcance autorizado: mantener el cifrado TLS y no modificar los registros CT ni las políticas de confianza del sistema.

HTTP Toolkit describe un enfoque diferente, que añade autoridades de registro privadas a la política de confianza del dispositivo y genera evidencia SCT para sus certificados de prueba. No es equivalente a cargar un P12 ni a copiar la extensión original. No se implementa esa modificación en TLS Diagnostic, ni se ha demostrado compatibilidad general de Charles 5.2.2 con ese mecanismo.

Referencias:
- https://www.rfc-editor.org/rfc/rfc6962
- https://developer.android.com/privacy-and-security/security-config
- https://httptoolkit.com/blog/android-17-certificate-transparency/


## Exportador externo y prueba OkHttp (v1.5)

El exportador offline usa el certificado hoja, la clave privada existente y los intermediarios de un dominio propio o autorizado. No genera certificados nuevos, no copia firmas SCT a otras hojas, no instala CA ni modifica el almacén de Android. Funciona con Python 3.12 y dependencias declaradas. Usa certifi/Mozilla como referencia local (no equivale al almacén de Android); valida cadena, nombre, vigencia, clave y las firmas SCT de la instantánea pública incluida en el repo. El perfil de exportación exige dos firmas válidas de operadores distintos y rechaza SCT no verificables; esto es un control de laboratorio conservador, no una evaluación completa de la política CT, estado de logs, revocación o inclusión. La instantánea puede quedar obsoleta y no se actualiza por red.

Desde la raíz del clon en PowerShell:

```powershell
py -3 -m pip install -r tools/requirements.txt
$dir = "C:\TLS-Lab\certificates-ct"
$hostName = "mi-dominio-de-prueba.example"
$cert = "$dir\$hostName-crt.pem"
$key = "$dir\$hostName-key.pem"
$chain = "$dir\$hostName-chain-only.pem"

py -3 tools/charles_p12.py --hostname $hostName --cert $cert --key $key --chain $chain --check-only
py -3 tools/charles_p12.py --hostname $hostName --cert $cert --key $key --chain $chain --output "$dir\$hostName-charles.p12"
```

Sustituye el nombre por tu dominio real y usa los nombres de archivo ya exportados por ACME. Introduce la contraseña PKCS#12 interactivamente: nunca la incluyas en la línea de comandos. No subas claves, contraseñas o P12 al repositorio. El archivo contiene la clave privada: guárdalo localmente con acceso restringido. El exportador no sobrescribe archivos y comprueba el P12 después de serializarlo. Si una CA pública recién incorporada no está en certifi o el snapshot no contiene sus logs, no fuerces la exportación: actualiza fuentes confiables y vuelve a verificar.

La variante D conserva la política predeterminada de API 37 y usa OkHttp sin TrustManager, SSLContext, hostname verifier ni proxy personalizados. Registra la ruta proxy realmente utilizada, protocolo HTTP, TLS, huellas de cadena y SCT. Solo se realiza un GET de laboratorio sin credenciales ni redirecciones y no se lee el contenido. Una conexión rechazada no expone una cadena no autenticada. OkHttp puede devolver una cadena construida/limpiada distinta de la presentada literalmente por el servidor; comparar principalmente la huella hoja e intermediario emisor.

1. Instala el APK okhttp37 de GitHub Actions. Concede permiso de red local para tu servidor de prueba si Android lo solicita.
2. Prueba la URL que funcionó en B sin proxy. Espera CT requerida, HTTP 200, hoja y SCT válidos.
3. Importa el P12 nuevo del mismo dominio en Charles y prueba la misma URL con SSL Proxying limitado al dominio propio. Verifica CT requerida, uso del proxy, huella de hoja idéntica, SCT válidos y contenido HTTP visible en Charles.
4. Control negativo opcional: retira temporalmente la asociación P12 solo para ese dominio, conserva SSL Proxying y comprueba el rechazo esperado en D. Restaura la asociación al terminar.

Pruebas locales del exportador: `python -m unittest discover -s tools -v`. No generan evidencias CT utilizables ni usan claves reales. La compilación Android y la ejecución en el dispositivo deben confirmarse en CI y en el laboratorio respectivamente.


## Diagnóstico WebView (v1.6)

La compilación de v1.5 fue correcta tras añadir los reintentos limitados por HTTP 429 de Maven Central. El propietario confirmó que el exportador y las pruebas HTTPS del laboratorio (incluido OkHttp) resultaron válidos, con HTTP 200 y contenido `Local TLS CT lab OK` visible en Charles.

La variante E utiliza una actividad independiente, `WebViewActivity`, que carga una única URL de laboratorio introducida por el usuario mediante el WebView estándar del sistema. No cambia la política de CT ni la confianza TLS, no continúa ante SSL errors y cancela autenticación HTTP y mTLS. JavaScript, cookies, almacenamiento DOM, acceso a archivos, imágenes de red, subrecursos y navegación adicional están deshabilitados o bloqueados por el cliente de diagnóstico. No es un navegador general.

1. Instala el APK `app-webview37-debug.apk` y concede permiso de red local si es necesario.
2. Con el proxy desactivado, introduce la URL HTTPS del laboratorio y pulsa Abrir HTTPS. Comprueba que se muestra el contenido esperado y que el informe enumera el proveedor WebView, el certificado hoja y sus SCT.
3. Cierra completamente la aplicación y repite con Charles y el P12 previamente validado, con SSL Proxying limitado al dominio de prueba. Comprueba el mismo SHA-256 de hoja, SCT presentes, y el HTTP 200 y el texto de respuesta en Charles.
4. Control opcional: retira temporalmente la asociación del P12 del mismo dominio, cierra completamente la app y repite. Si WebView rechaza el certificado, registrará el error sin continuar. Si lo acepta, registra la huella real y el resultado sin inferir que la política de WebView es idéntica a la de HttpsURLConnection. Restaura la configuración original al finalizar.

WebView expone mediante API pública el certificado X.509 de la página principal, no la cadena de emisores completa. Por eso E inspecciona metadatos SCT pero no verifica sus firmas independientemente (usar A/D o el exportador para ello). La política CT de NetworkSecurityPolicy y el ProxySelector de Java se muestran solo como contexto; no demuestran la política CT interna ni la ruta real de Chromium. `WEBVIEW PAGE FINISHED` no equivale a un código HTTP 200: WebViewClient comunica errores HTTP >=400, no el estado de todas las respuestas exitosas. Confirmar el HTTP 200 y el contenido en Charles. No hay capturas de tráfico de apps ajenas ni cambios en el dispositivo.

Pruebas JVM de alcance de URL: `LabUrlPolicyTest` (11 comprobaciones), en el workflow junto a las pruebas del exportador y SCT. Compilación del nuevo APK y ejecución en dispositivo pendientes de CI y laboratorio.

Referencias:
- https://developer.android.com/reference/android/webkit/WebViewClient
- https://developer.android.com/reference/android/webkit/WebView
- https://developer.android.com/reference/android/net/http/SslCertificate

### Resultados reportados el 19 de diciembre de 2026

La compilación CI de v1.6 finalizó correctamente y el propietario ejecutó los tres controles en Android 17 / SDK 37, WebView `com.android.webview` 156.0.8078.47.

| Configuración | Resultado | Evidencia de la hoja |
|---|---|---|
| Directa | Página HTTPS visible con la respuesta esperada | Let's Encrypt YR2, 2 SCT |
| Charles + P12 del dominio de prueba | Página HTTPS visible con la misma respuesta | Huella SHA-256 exacta y 2 SCT idénticos en metadatos a la conexión directa |
| Charles sin P12 personalizado | Rechazo de SSL (`primary=3`, `SSL_UNTRUSTED`) | No inspeccionada, como corresponde a una conexión no autenticada |

La API de política de plataforma indicó CT requerida en los tres casos. Este resultado no demuestra por sí solo que Chromium use idéntica política CT ni que CT sea el motivo exacto del rechazo: `SSL_UNTRUSTED` es un error genérico de confianza. El selector Java indicó DIRECT y luego HTTP; no es una observación independiente de la ruta de Chromium. En este ensayo se confirmó visualmente la respuesta del laboratorio en ambas pruebas exitosas, no se aportó una captura del código HTTP de WebView.

Queda confirmada la interoperabilidad en el dominio propio con HttpsURLConnection, OkHttp y WebView. Esto no implica compatibilidad genérica con dominios ajenos ni con emisión dinámica de certificados por Charles.

Referencia para código 3: https://developer.android.com/reference/android/net/http/SslError#SSL_UNTRUSTED
