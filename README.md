# TLS Diagnostic — Android 16/17

Proyecto independiente, sin root ni cambios del almacén del sistema. Usa HttpsURLConnection y el TrustManager predeterminado. Solo para servidores HTTPS de prueba propios o autorizados, sin credenciales. No sigue redirecciones, no lee el cuerpo de la respuesta y no instala certificados. Las tres variantes son aplicaciones independientes.

| Variante | Paquete | targetSdk | Política |
|---|---|---:|---|
| A | com.example.tlsdiagnostic.api36 | 36 | Predeterminada |
| B | com.example.tlsdiagnostic.api37 | 37 | Predeterminada |
| C | com.example.tlsdiagnostic.debugca | 37 | Predeterminada + CA de usuario en debug-overrides (solo compilación debug) |

C está diseñada como control de laboratorio, no para distribución. Confía en las CA instaladas como usuario exclusivamente dentro de esta aplicación de depuración; desinstálala al terminar. Ninguna variante desactiva la comprobación de nombre de host ni usa un TrustManager permisivo.

## Compilar

Instalar Android Studio compatible con API 37 (Panda 3 o superior), SDK Platform 37, JDK 17 y Gradle 9.3.1. El proyecto usa AGP 9.1.1. No incluye el binario del Gradle Wrapper. Abrir la carpeta que contiene settings.gradle en Android Studio y seleccionar una distribución local Gradle 9.3.1 o instalar Gradle y ejecutar desde la raíz:

```
gradle :app:assembleApi36Debug :app:assembleApi37Debug :app:assembleDebugCaDebug
```

Alternativamente, subir el contenido a un repositorio GitHub independiente y usar Actions > Build diagnostic APKs > Run workflow. Descargar el artifact tls-diagnostic-apks. No requiere credenciales adicionales. Los APK quedan en app/build/outputs/apk/<flavor>/debug/. No se ha compilado ni ejecutado este proyecto en el entorno de generación.

## Probar

1. Mantener instalado el certificado de usuario para la variante C. No conceder root a las aplicaciones de prueba. Utilizar la misma red y servidor controlado en las tres variantes.
2. En cada app introducir el fingerprint SHA-256 X.509 de la CA, sin modificar su contenido (se aceptan dos puntos). Pulsar Inspeccionar almacén y copiar informe.
3. Usar una URL HTTPS de prueba sin credenciales, parámetros ni fragmento. Primero comprobar la conexión normal, después la configuración de laboratorio autorizada. Usar el mismo host no localhost para comparar CT; Android 17 tiene reglas especiales para localhost.
4. Pulsar Inspeccionar y probar HTTPS. Copiar el informe o consultar `adb logcat -d -s TLS-Diagnostic:I`.

Un alias system: confirma enumeración del almacén; un alias user: confirma presencia como CA de usuario. acceptedIssuers no garantiza confianza por dominio. Un código HTTP incluso 4xx/5xx confirma que la conexión TLS se estableció; la cadena mostrada permite comprobar su emisor. No interpretar éxito si no se probó la cadena de laboratorio prevista. Si A funciona, B falla explícitamente por CT y C funciona, es evidencia de CT para esta prueba; sin una excepción específica no es concluyente. Si A/B fallan por trust anchor y C funciona, investigar reconocimiento del almacén de sistema. Si todas funcionan, no extrapolar a políticas TLS de otras apps. Si todas fallan, verificar URL, cadena, red y proxy del laboratorio.

Referencias: https://developer.android.com/privacy-and-security/security-config ; https://developer.android.com/build/releases/agp-9-1-0-release-notes
