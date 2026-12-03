# Licenciamiento empresarial y confianza de dispositivos

## Responsabilidades

- **App Manager** es la autoridad única: emite y valida claves comerciales, registra identidades, asigna plazas, aprueba o rechaza dispositivos, firma leases, conserva auditoría y expone el gateway remoto restringido.
- **eShokFix Mobile** crea la identidad privada del teléfono dentro de Android Keystore. La clave privada nunca sale del dispositivo. La app envía la clave pública, su prueba de posesión y metadatos no sensibles del equipo.
- **El dispositivo principal** autoriza los secundarios. App Manager verifica la decisión y emite el lease del equipo autorizado.
- **La sincronización** transporta operaciones de negocio por eventos y cursores. No copia ni reemplaza archivos SQLite completos entre teléfonos.

## Identidad de cada teléfono

1. La instalación genera un par ECDSA P-256 en Android Keystore.
2. La app envía la clave pública, installation ID y metadatos permitidos (fabricante, modelo, versión Android y versión de aplicación).
3. App Manager emite un desafío aleatorio de un solo uso con propósito y caducidad.
4. La app firma el documento canónico con la clave privada local.
5. App Manager verifica la firma, consume el desafío y calcula el fingerprint SHA-256 de la clave pública.

El fingerprint identifica la identidad criptográfica registrada, no es un número de serie físico ni un identificador publicitario. La capacidad de Android Keystore para mantener la clave en hardware depende del dispositivo; el cliente debe informar el nivel real disponible y no afirmar hardware-backed cuando no pueda demostrarlo.

## Alta del principal

- Se presenta la clave comercial y una prueba de posesión firmada con propósito `primary_activation`.
- El primer dispositivo queda enlazado a la plaza principal y guarda el PIN de aprobación de seis dígitos como hash.
- Una segunda instalación no puede ocupar el principal. `recover_existing=true` se rechaza y la activación sin prueba criptográfica se rechaza.
- Un lease incluye identidad, licencia, sucursal, rol de dispositivo y fingerprint.

## Incorporación de sucursales secundarias

1. El teléfono secundario presenta la clave comercial, metadatos y prueba de posesión firmada con propósito `access_request`.
2. App Manager registra una solicitud pendiente. No consume una plaza activa mientras no se apruebe.
3. El principal recibe una notificación por `/api/v1/live/primary`. La consulta de solicitudes pendientes permite recuperar notificaciones perdidas.
4. Para aprobar o rechazar, el principal obtiene un documento canónico ligado al ID de solicitud, licencia, fingerprint del principal y decisión.
5. La decisión puede autenticarse con el PIN guardado por App Manager o con una firma ECDSA del principal después de BiometricPrompt/Android Keystore. La firma no se puede reutilizar para otra solicitud o decisión.
6. Al aprobar, App Manager crea el dispositivo/sucursal y entrega al solicitante un lease firmado de un solo intercambio.

Los equipos secundarios nunca reciben capacidad para aprobar nuevas solicitudes ni se promocionan automáticamente a principal.

## Liberación pagada del principal

La liberación no forma parte del flujo de cliente:

- La revocación normal solo puede retirar dispositivos secundarios.
- El endpoint de activación rechaza cualquier recuperación solicitada por el cliente.
- Un administrador de App Manager debe tener sesión válida, introducir su PIN de seis dígitos, confirmar que recibió el pago, proporcionar referencia de recibo y motivo.
- El endpoint administrativo `POST /api/v1/licenses/{license_id}/devices/{device_id}/release-primary` registra la liberación en una tabla con referencia de pago única y en la auditoría de la licencia.
- La liberación invalida el token anterior y rechaza solicitudes secundarias pendientes. Solo entonces otra identidad puede ocupar la plaza principal.

App Manager registra la confirmación y referencia del pago; no procesa cobros bancarios ni verifica por sí mismo la liquidación externa.

## Gateway, Lectura y actualizaciones

El gateway remoto publica únicamente las rutas de cliente, identidad, aprobación, Lectura y descarga de actualizaciones que necesita eShokFix. La API administrativa, las sesiones de propietario y la base de datos permanecen en loopback.

Lectura mantiene un log de operaciones por licencia, autenticación por dispositivo/sucursal, push idempotente, pull por cursor, notificaciones WebSocket y recuperación por polling. El payload contiene cambios de entidades; nunca se transmite el archivo SQLite del dispositivo completo.

El gateway sirve el manifiesto firmado de actualización móvil y el APK desde la configuración de releases. eShokFix debe consultar el manifiesto, avisar al usuario, verificar firma/hash e instalar el APK conservando su almacenamiento local. La comprobación, descarga e instalación dentro de Android pertenece al cliente móvil, no a App Manager.

## Datos y migraciones

- Esquema v7: claves públicas, fingerprints, metadatos, PIN hash, protección por intentos, rol principal, desafíos y solicitudes de acceso. Migración aditiva y backfill del dispositivo principal activo de instalaciones anteriores.
- Esquema v8: registro auditable de liberaciones pagadas del principal con referencia de pago única.
- No se eliminan licencias, sucursales, dispositivos ni eventos anteriores durante estas migraciones.

## Verificación de aceptación

- La activación principal sin prueba ECDSA falla.
- Una segunda identidad no puede ocupar el principal con la clave comercial solamente.
- Una solicitud secundaria queda pendiente y no obtiene lease activo antes de la aprobación.
- PIN o firma del principal autorizan solo la solicitud y decisión que firmaron.
- Un secundario no puede aprobar otros equipos.
- El principal no puede liberarse por la ruta normal ni por `recover_existing`.
- La liberación especial requiere sesión de administrador, PIN, confirmación de pago, referencia única y motivo; invalida el token viejo.
- El nuevo principal se vincula después de la liberación, y ningún secundario se convierte en principal.
- Lectura sincroniza eventos, sin transferencia de base SQLite.
- El gateway remoto no publica endpoints administrativos.
