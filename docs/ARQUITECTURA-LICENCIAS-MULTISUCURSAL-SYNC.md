# Arquitectura objetivo: licencias empresariales, dispositivos y sincronización de eShokFix

**Estado:** especificación aprobada para implementación por fases  
**Fecha:** 3 de diciembre de 2026  
**Repositorios:** `eShokTech/eShokAppManager` y `eShokTech/eShokFixMobile`

Este documento conserva el comportamiento objetivo acordado para la siguiente etapa de eShokFix. No describe funciones ya terminadas: cada fase debe implementarse, probarse y marcarse como completada por separado.

## 1. Principios que no se deben romper

1. App Manager es la autoridad central de licencias, la identidad del servicio, el túnel remoto y el intermediario de comunicación entre dispositivos.
2. eShokFix Mobile mantiene su base SQLite local para poder trabajar sin conexión, pero **no se copian bases SQLite completas entre teléfonos**.
3. La comunicación y sincronización usan API, eventos incrementales y un canal en vivo administrado por App Manager.
4. El cliente de una sucursal no debe ver ni poder reutilizar la clave maestra para autorizar otro equipo.
5. La incorporación de un equipo nuevo requiere aprobación explícita del dispositivo principal.
6. La conexión multisucursal es información de estado dentro de **Configuración**, no un botón manual de conexión para el cliente.
7. La interfaz de App Manager usa el espacio completo, mantiene siempre visible la lista de licencias y abre operaciones en vistas internas con regreso, sin nuevas ventanas administrativas.
8. Las mejoras no deben iniciar otro servicio Windows, otro servidor HTTP local ni un lanzador externo.
9. No borrar automáticamente licencias, registros, bases locales ni datos existentes durante migraciones. Las pruebas limpias se preparan mediante las herramientas explícitas de administración y con respaldo.

## 2. Modelo de licencia y equipos

### Equipo principal

- La primera asociación de una licencia eShokFix queda ligada a un equipo principal.
- La clave comercial se utiliza para el alta inicial/autorización de la licencia, no como una contraseña compartida para todos los equipos.
- App Manager conserva la relación licencia → empresa → sucursal principal → dispositivo principal.
- El resumen de App Manager debe mostrar fabricante/modelo, versión de Android, nombre del equipo, huella criptográfica, fecha de alta y última validación.
- El principal es la raíz de confianza para aprobar nuevas incorporaciones, sujeto a límites de licencia.

### Equipo secundario

- En una instalación nueva, eShokFix obtiene la identidad de la instalación y valida el servidor por HTTPS.
- El usuario introduce la referencia/clave comercial para **solicitar** acceso. Esto no activa ni liga el equipo automáticamente.
- App Manager comprueba que la licencia existe y tiene capacidad. Registra una solicitud pendiente y avisa al principal por el canal en vivo.
- El principal muestra un diálogo de aprobación con el dispositivo solicitante, su sucursal propuesta y la licencia relacionada.
- El propietario aprueba con el PIN de autorización de eShokFix o autenticación biométrica local. El rechazo no consume una plaza.
- Solo después de la aprobación, App Manager registra el dispositivo, emite su autorización firmada y devuelve el lease al solicitante.
- La misma clave no puede registrar por sí sola un segundo equipo. Reemplazos y liberaciones requieren una operación explícita y auditada.
- Los límites existentes de sucursales y dispositivos por sucursal se mantienen como autoridad de capacidad. No inferir que todas las licencias permiten tres equipos: respetar los valores emitidos en cada licencia.

### Información en Configuración de eShokFix

Al final de Configuración, bloque **Conexión multisucursal** (sin botón de conexión manual):

- Rol: principal o sucursal.
- Sucursal asociada.
- Estado de conexión al App Manager.
- Dispositivos autorizados / capacidad permitida.
- Identidad resumida del equipo actual.
- Solicitudes pendientes de aprobación, cuando el dispositivo sea principal.
- Estado de sincronización y última sincronización exitosa.

Las solicitudes nuevas deben aparecer automáticamente como diálogo/aviso dentro de la aplicación principal cuando está activa. Al volver a primer plano, el principal también consulta solicitudes pendientes. No prometer avisos push con la app cerrada hasta que exista y se pruebe un transporte push específico.

## 3. Identidad segura del dispositivo móvil

No copiar el método de CPU/placa base de Windows ni depender de IMEI o serial telefónico.

En Android 10 y posteriores, IMEI y serial son identificadores no restablecibles restringidos a permisos privilegiados; una app normal no debe depender de ellos. La identidad debe usar:

- Un par de claves criptográficas por instalación, preferentemente generado y conservado en Android Keystore.
- La clave privada no debe salir del almacenamiento seguro del sistema.
- App Manager registra la clave pública y calcula una huella SHA-256 de esa clave.
- Desafíos firmados prueban que la instalación que solicita/valida acceso posee la clave privada asociada.
- Metadatos visibles: fabricante, modelo, versión del sistema, versión de eShokFix y etiqueta editable del equipo.
- Si el dispositivo ofrece TEE/StrongBox, se puede preferir almacenamiento respaldado por hardware, con fallback documentado cuando no esté disponible.

La aprobación biométrica debe proteger una operación criptográfica de autorización, no limitarse a mostrar una pantalla de huella que devuelva un booleano sin vinculación al desafío. Un PIN alternativo debe tener hash fuerte en servidor, límites de intentos, expiración y auditoría. Nunca guardar ni registrar el PIN en claro.

Referencias técnicas:
- Android restringe identificadores no restablecibles: https://developer.android.com/about/versions/10/privacy/changes
- Guía de identificadores de Android: https://developer.android.com/identity/user-data-ids
- Android Keystore y autenticación ligada a criptografía: https://developer.android.com/identity/sign-in/biometric-auth
- Flutter local authentication: https://pub.dev/packages/local_auth

## 4. App Manager: autoridad y transporte

El servicio Windows existente debe seguir siendo el único proceso residente.

Responsabilidades:

- Emitir y validar licencias, límites, sucursales y dispositivos.
- Registrar identidad pública y huellas de dispositivos.
- Crear solicitudes de acceso pendientes, entregar la solicitud al principal y aceptar/rechazar una respuesta autenticada.
- Revocar dispositivos/sucursales y emitir leases firmados.
- Administrar el túnel HTTPS público y publicar su URL vigente.
- Exponer API versionada para sincronización y actualizaciones.
- Mantener un registro durable de eventos de sincronización y cursores por dispositivo, sin recibir ni distribuir archivos de base SQLite.
- Entregar a cada dispositivo solo eventos para los que tenga permiso de empresa/sucursal.
- Mantener auditoría de altas, aprobaciones, rechazos, liberaciones, cambios de rol y conflictos.

El gateway público debe permanecer limitado a las rutas de cliente necesarias. Nunca exponer por el túnel la consola administrativa, login de administrador, emisión de claves, configuración local o rutas de administración general.

### Transporte en vivo

- WebSocket sobre HTTPS/WSS a través del túnel de App Manager para solicitudes de aprobación, eventos y avisos de cambios.
- Polling/API de recuperación al iniciar o volver a primer plano para no perder solicitudes cuando no había conexión.
- Eventos con ID único, orden/versión, actor, dispositivo, sucursal, empresa, fecha y payload validado.
- La reconexión no debe duplicar operaciones: usar IDs idempotentes y cursores.

## 5. Sincronización entre eShokFix Mobile

Reemplazar cualquier flujo que exporte, transfiera, sustituya o copie la base de datos completa por sincronización incremental.

### En cada teléfono

- SQLite local permanece como almacenamiento operativo offline-first.
- La cola local registra cambios transaccionales.
- Cada cambio se convierte en un evento idempotente con UUID, entidad, operación, versión/base, dispositivo, sucursal, marca de tiempo y payload.
- Al recuperar conexión, la app envía lotes pendientes a App Manager y confirma solo los eventos aceptados.
- La app solicita cambios posteriores al último cursor local y aplica deltas dentro de transacciones SQLite.
- Mantener evidencia local y sus archivos; sincronizar metadatos y transferir medios por endpoints separados, con límites y hashes.

### En App Manager

- Persistir eventos recibidos y su estado de entrega en tablas propias.
- Rechazar eventos de dispositivos revocados, licencias suspendidas, ramas no autorizadas o entidades fuera de su alcance.
- Entregar nuevos eventos a los demás equipos conectados por WebSocket y a equipos desconectados mediante consulta incremental al volver.
- Deduplicar por event UUID y aplicar control de concurrencia/versiones.
- Registrar conflictos explícitos; no resolver silenciosamente sobrescribiendo datos.

### Reglas de consistencia iniciales

Definir por entidad antes de activar producción:

- Clientes y dispositivos: IDs globales estables; cambios mergeables con auditoría.
- Órdenes de servicio: eventos de estado validados por workflow; no retroceder estados por llegada tardía.
- Pagos, caja y ventas: operaciones append-only; no sumas duplicadas, deduplicación obligatoria.
- Inventario: movimientos append-only, saldo calculado/aplicado por operación idempotente y control de existencias.
- Evidencias: metadatos/eventos sincronizados y contenido transferido como archivo independiente.
- Usuarios/permisos/configuración: alcance de empresa/sucursal y permisos definidos por rol.

## 6. Actualizaciones de eShokFix desde el teléfono

- App Manager consulta la publicación oficial de eShokFix Mobile y sirve metadatos y APK por el gateway HTTPS.
- El gateway público necesita exponer una superficie read-only específica para comprobar versión y descargar el paquete; las rutas actuales de actualización del API local no bastan por sí solas para el teléfono remoto.
- El manifiesto de actualización debe incluir versionName, versionCode, tamaño, SHA-256, notas de versión y procedencia.
- Mobile consulta al iniciar y al volver a primer plano, con intervalo razonable para no saturar el servicio.
- Si hay versión nueva, muestra aviso claro: versión instalada, versión disponible y notas.
- Al pulsar Actualizar, descarga, verifica tamaño/hash y solicita al instalador del sistema Android completar la actualización.
- No prometer instalación silenciosa en teléfonos Android normales. Android puede requerir aprobación del usuario y permiso de instalar aplicaciones desconocidas; instalaciones silenciosas dependen de condiciones privilegiadas/gestión del dispositivo.

Referencias:
- PackageInstaller y estados de instalación: https://developer.android.com/reference/android/content/pm/PackageInstaller
- Permiso/flujo para solicitar instalación: https://developer.android.com/reference/android/content/pm/PackageManager#canRequestPackageInstalls()

## 7. Plan de implementación por fases

### Fase A: consola y datos visibles
- [x] Lista de licencias como pantalla principal.
- [x] Vistas internas con botón de regreso.
- [x] Usar el espacio disponible de la ventana sin scroll externo anidado.
- [x] Mostrar sucursales y dispositivos lado a lado.
- [x] Devolver equipo principal desde el resumen de licencia.
- [ ] Validación visual manual con ventanas de distinto tamaño y licencias con distinta cantidad de sucursales.

### Fase B: identidad y vínculo primario
- [ ] Proveedor de identidad por instalación en Android Keystore.
- [ ] Recolección de metadatos de equipo sin IMEI/serial.
- [ ] Desafío firmado de dispositivo y registro de clave pública.
- [ ] Activación primaria vinculada al fingerprint criptográfico.
- [ ] Migración compatible con licencias/dispositivos existentes.

### Fase C: solicitudes y aprobación del principal
- [ ] Solicitud de acceso desde instalación secundaria.
- [ ] Estado pendiente, expiración, cancelación y rate limit.
- [ ] Aviso en vivo al principal y recuperación al reanudar.
- [ ] Aprobación con PIN seguro o autenticación biométrica vinculada a firma.
- [ ] Emisión de lease solo tras aprobar y comprobar capacidad.
- [ ] Rechazo, revocación y reemplazo con auditoría.

### Fase D: sincronización incremental en vivo
- [ ] Contrato de eventos, IDs globales, versiones y cursores.
- [ ] Tablas de eventos/outbox/entrega en App Manager.
- [ ] API de push/pull idempotente.
- [ ] WebSocket para distribución en vivo.
- [ ] Worker de sincronización móvil y reconciliación offline.
- [ ] Resolución de conflictos y pruebas de duplicado/reintento/reinicio.

### Fase E: actualizador móvil
- [ ] Metadatos y descarga de APK a través del gateway público.
- [ ] Hash/manifiesto verificable.
- [ ] Comprobación automática de versión.
- [ ] Aviso y descarga desde eShokFix.
- [ ] Instalación mediante el flujo permitido por Android y pruebas de actualización real.

### Fase F: pruebas de fuego
- [ ] Una licencia, un principal y las sucursales/dispositivos configurados.
- [ ] Solicitar desde un segundo y tercer dispositivo.
- [ ] Rechazar, aprobar por PIN y aprobar por biometría.
- [ ] Intentar reutilizar una clave fuera de la aprobación y comprobar rechazo.
- [ ] Revocar un dispositivo y comprobar pérdida de acceso.
- [ ] Crear cliente/orden, cambiar estado, hacer pago y mover inventario en un teléfono; comprobar propagación al otro sin copiar DB.
- [ ] Desconectar, registrar cambios, reconectar y comprobar recuperación sin duplicados.
- [ ] Publicar una versión nueva, mostrar aviso y actualizar desde el teléfono.

## 8. Reglas de entrega

- Implementar por PR pequeños y revisables, con pruebas del servidor y del cliente.
- No fusionar ni dar instrucciones de instalación hasta pasar CI.
- No detener el servicio Windows para cambios solo de UI. Para cambios de API/servicio, indicar si se requiere reinicio y dar pasos completos.
- No limpiar licencias/datos existentes automáticamente. La prueba limpia se ejecutará cuando el usuario retire las licencias de prueba y se haya verificado el nuevo flujo.
- La URL Quick Tunnel puede cambiar. En desarrollo se permite introducirla manualmente; la solución estable requerirá un túnel con dominio/nombre permanente.
