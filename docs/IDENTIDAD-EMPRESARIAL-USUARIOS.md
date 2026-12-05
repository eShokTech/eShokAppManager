# Identidad empresarial compartida de eShokFix

**Estado del servidor:** implementado en App Manager; integración del cliente móvil pendiente.  
**Alcance:** usuarios y roles móviles de una empresa identificada por licencia eShokFix.

## Principios

- Los usuarios pertenecen a una licencia/empresa, no a una instalación ni a una sucursal.
- El dispositivo principal autorizado es el único que puede crear, actualizar, desactivar o eliminar usuarios.
- Las sucursales secundarias autorizadas pueden descargar el directorio y autenticar a sus usuarios.
- La identidad se sincroniza por API a través del gateway HTTPS existente. No se transfieren archivos SQLite completos.
- El login y la administración de empleados son independientes de las cuentas que usan los operadores para entrar al panel de escritorio de App Manager.
- Solo existe un administrador principal por licencia. Los demás usuarios usan los roles ENCARGADO, TECNICO o CAJA.

## Rutas del gateway público

Todas las rutas requieren activation_token e installation_id en el cuerpo JSON. App Manager valida que ambos correspondan a un dispositivo vigente, no revocado y autorizado para la licencia.

### Crear el administrador inicial

POST /api/v1/identity/users/bootstrap

Solo lo puede ejecutar el dispositivo principal. Registra una única cuenta ADMIN. La operación es idempotente si se repite con el mismo nombre de usuario y el mismo material de PIN.

### Crear usuarios

POST /api/v1/identity/users

Solo el principal. Acepta username, display_name, role, pin_salt y pin_hash. No acepta crear otro rol ADMIN.

### Actualizar o desactivar usuarios

PUT /api/v1/identity/users/{user_id}

Solo el principal. Permite actualizar nombre, rol, estado activo y, cuando corresponda, el material del PIN. El administrador principal no puede desactivarse ni convertirse en otro rol.

### Eliminar usuarios

DELETE /api/v1/identity/users/{user_id}

Solo el principal. La eliminación es lógica: se conserva una marca de eliminación y un evento de auditoría para que las demás sucursales puedan retirar el usuario de su catálogo local.

### Descargar el directorio

POST /api/v1/identity/users/pull

Puede ejecutarse desde cualquier dispositivo autorizado. Recibe since_revision. Si no hubo cambios devuelve unchanged: true; de lo contrario devuelve la instantánea completa, incluyendo usuarios inactivos y tombstones, para que la sucursal pueda reconciliar su directorio local.

### Autenticar un empleado

POST /api/v1/identity/authenticate

Puede ejecutarse desde cualquier dispositivo autorizado. Valida usuario y PIN contra el directorio central. Tiene límite de cinco intentos fallidos y bloqueo temporal de quince minutos por licencia y usuario.

## Contrato de credenciales

eShokFix Mobile ya deriva el PIN con PBKDF2-HMAC-SHA256, 120,000 iteraciones, salt aleatorio de 16 bytes y salida de 32 bytes. El API recibe únicamente pin_salt y pin_hash codificados en Base64; nunca necesita recibir el PIN al crear o actualizar cuentas.

La descarga del directorio devuelve ese material derivado para que el cliente móvil pueda mantener su autenticación local cuando no tenga Internet. El PIN en texto claro no se devuelve ni se almacena. La ruta authenticate permite además validación central en línea y aplica bloqueo de intentos.

## Persistencia y auditoría

- enterprise_users: directorio por licencia, rol, estado, revisión, material derivado del PIN y fechas.
- enterprise_user_events: historial de creación, cambios y eliminación lógica.
- enterprise_identity_login_attempts: contadores y bloqueos de intentos por licencia/usuario.
- La migración de esquema es aditiva (versión 10); no elimina ni modifica licencias ni cuentas del panel App Manager.

## Pendiente en eShokFix Mobile

1. Tras validar la licencia, una sucursal secundaria debe consultar el directorio antes de decidir mostrar el asistente de configuración inicial.
2. El principal debe enviar el administrador local existente a bootstrap y publicar altas/cambios/desactivaciones/eliminaciones después de cada operación.
3. Todas las sucursales deben ejecutar pull al iniciar sesión, al volver a primer plano y al reconectar; solo deben aplicar snapshots cuando cambie server_revision.
4. El login de la aplicación debe usar el directorio compartido y conservar una caché local para el trabajo offline.
5. Los permisos visibles y las autorizaciones de acciones deben seguir la política de roles del producto, no el rol del dispositivo principal/secundario.
