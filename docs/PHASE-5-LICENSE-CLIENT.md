# Fase 5: cliente reutilizable de licencias

## Objetivo

Construir y validar el cliente separado de la autoridad local antes de integrarlo
en cualquier producto. La autoridad sigue residiendo en eShok App Manager, en la
PC administradora. El SDK vive en `clients/dart/eshok_license_client` y no
depende de Flutter ni de eShokFix.

## Reglas de esta fase

- Infraestructura externa: $0.
- Autoridad y datos: PC del administrador.
- La clave privada nunca sale de la autoridad.
- El SDK exige la clave pública Ed25519 fijada dentro del producto.
- El código de activación no se guarda en el cliente.
- Tokens y documentos firmados se guardan exclusivamente mediante un
  `LicenseKeyValueStore` seguro proporcionado por el host.
- No abrir LAN ni firewall; App Manager permanece en loopback.
- No integrar pantallas ni dependencias en eShokFix hasta completar las pruebas.

## Implementación existente

El SDK incluye activación, validación online, verificación local offline,
comprobación de firmas del documento y comprobante, vinculación a instalación,
permisos, fechas, gracia offline, estado revocado/suspendido y control básico de
retroceso del reloj.

## Criterios de salida

1. `dart format`, `dart analyze` y `dart test` limpios.
2. Pruebas negativas de firma, clave no confiable, documento alterado, permisos,
   instalación, reloj, vencimiento y gracia offline.
3. Prueba de contrato contra la API real del App Manager en loopback:
   emisión, activación, validación y lectura offline del comprobante.
4. Confirmar que la revocación se detecta en la siguiente validación online.
5. Publicar una versión del paquete y consumirla desde eShokFix solo después de
   cumplir los criterios anteriores.

## Límite de conectividad

La API escucha actualmente en `127.0.0.1:8787`. El SDK rechaza HTTP remoto.
No se debe modificar la configuración de red para permitir Android por Wi-Fi
durante esta fase. La conectividad desde otro dispositivo requiere un trabajo
posterior de TLS, autenticación y endurecimiento de red.
## Estado de trabajo

El pipeline de CI de Windows completó correctamente: 72 pruebas Python, Ruff, formato Dart, análisis estático y 13 pruebas del SDK.


La suite automatizada cubre activación y validación, estado offline, expiración de gracia, retroceso y desfase del reloj, alteración de documentos, clave no confiable, firma de comprobante inválida, permisos, revocación, entrada de activación inválida y restricciones de transporte HTTP/HTTPS.


El paquete está separado del repositorio móvil y tiene una suite de pruebas local y un
smoke test preparado para la autoridad real. La fase no se considera cerrada hasta
que el CI de Dart y la prueba loopback contra una licencia temporal del App Manager
hayan sido ejecutados y aprobados. No fusionar ni consumir el SDK desde eShokFix antes.

## Prueba real contra App Manager (30/11/2026)

Ejecutada manualmente en la misma PC Windows donde corre la autoridad local,
con Dart SDK 3.13.5 y el servicio en `127.0.0.1:8787`.

Comprobaciones previas:

- `dart pub get`: correcto.
- `dart analyze`: `No issues found!`.
- `dart test`: 13 pruebas aprobadas.

Resultado de `dart run bin/license_smoke.dart` con una licencia temporal
dedicada:

- Activación: `active`.
- Validación online: `active`.
- Verificación del comprobante y caché offline: `active`.
- El límite offline reportado por el comprobante firmado fue el 08/12/2026
  02:14:31 UTC.

La prueba usó el almacenamiento efímero en memoria que incluye el smoke test.
Esto valida el ciclo de protocolo y la verificación criptográfica dentro del
proceso, pero **no** demuestra persistencia segura entre reinicios. Tampoco
convierte la clave consultada al endpoint local en una distribución de clave
pública apta para producción: el pin de producción debe proceder de un registro
de release confiable e independiente del canal de activación.

Pendientes antes de cerrar la fase e integrar en eShokFix:

1. Probar que una revocación en App Manager se detecta en la siguiente
   validación online del SDK.
2. Implementar y probar el almacenamiento seguro real en el host Flutter
   (Android Keystore mediante un plugin mantenido, sin guardar tokens en
   SQLite ni preferencias planas).
3. Fijar la clave pública de producción desde el registro confiable de release.
4. Integrar el paquete en eShokFix Mobile y validar el flujo completo dentro
   de la aplicación.
