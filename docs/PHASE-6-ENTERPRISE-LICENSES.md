# Fase 6: licenciamiento empresarial centralizado en eShok App Manager

## Autoridad única

eShok App Manager es el único emisor y verificador de licencias del ecosistema eShok. Su autoridad usa la base SQLite y la clave Ed25519 que ya protege App Manager mediante Windows DPAPI y ACL NTFS. La Fase 6 no instala ni requiere el antiguo eShok Licensing Server. El ZIP de aquel proyecto se conserva únicamente como referencia de reglas empresariales.

App Manager administra:
- Catálogo de productos.
- Claves comerciales y titular de la empresa.
- Sucursales principales y secundarias.
- Asientos de dispositivos por sucursal.
- Invitaciones de un solo uso y su vencimiento.
- Renovación y revocación de licencias, sucursales y dispositivos.
- Auditoría de emisión, activación, incorporación, validación y revocación.

La clave comercial de cliente es exactamente `ESHK-XXXX-XXXX-XXXX-XXXX`. Contiene 80 bits aleatorios del alfabeto Base32 `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`. App Manager solo almacena el hash de la clave; la muestra una sola vez al emitirla o regenerarla. El identificador UUID interno nunca se le pide al cliente.

## Límites de la licencia eShokFix

Una licencia eShokFix representa una empresa, no una instalación individual. Durante la emisión el administrador define:
- `branch_limit`: máximo de sucursales, contando también la sucursal principal.
- `devices_per_branch`: máximo de dispositivos activos de cada sucursal.

La capacidad total se deriva como `branch_limit * devices_per_branch` y se limita a 100 dispositivos. Por ejemplo, 2 sucursales con 1 dispositivo por sucursal significan 2 asientos totales.

Los demás productos conservan el modelo genérico de activaciones. App Manager rechaza expresamente las rutas genéricas de activación y validación para eShokFix, para impedir que se omita el control empresarial.

## Flujo de activación

1. El primer equipo envía la clave ESHK, identificador estable de instalación, etiqueta del dispositivo y nombre de la sucursal principal a `POST /api/v1/licenses/activate-primary`.
2. App Manager verifica la clave y el estado de la licencia, crea la sucursal principal y asocia el primer dispositivo.
3. El equipo principal solicita una invitación a `POST /api/v1/licenses/invitations`. Puede crear una sucursal secundaria o invitar otro equipo a una sucursal existente.
4. La invitación es aleatoria, de un solo uso y expira entre 1 y 72 horas (24 horas por defecto). Solo se guarda su hash.
5. El dispositivo receptor canjea la invitación en `POST /api/v1/licenses/join`. App Manager consume la invitación en la misma transacción que registra el dispositivo y activa la sucursal secundaria. Reutilizarla se rechaza.
6. Todos los equipos renuevan su lease con `POST /api/v1/licenses/verify`, que requiere el token de activación y el mismo identificador de instalación.

## Lease Ed25519 y modo sin conexión

El lease firmado incluye organización, licencia, sucursal, rol de sucursal, dispositivo, instalación, límites comerciales, momento de emisión y vencimiento. App Manager firma con la misma clave Ed25519 del producto, y el cliente valida la firma localmente con la clave pública que obtiene de App Manager.

El cliente consulta la autoridad cada 8 días. Cada lease tiene una ventana de vigencia superior al intervalo de comprobación para permitir la renovación antes de expirar. Si no hay conexión, el cliente conserva acceso a datos locales hasta que venza el lease firmado; la sincronización remota requiere autorización vigente. La revocación se aplica cuando el dispositivo vuelve a validar online.

## API empresarial del cliente

| Método | Ruta | Uso |
|---|---|---|
| GET | `/api/v1/licensing/public-key` | Clave pública Ed25519 de App Manager |
| POST | `/api/v1/licenses/activate-primary` | Alta o reautenticación del dispositivo principal |
| POST | `/api/v1/licenses/invitations` | Crear invitación de sucursal o dispositivo |
| POST | `/api/v1/licenses/join` | Canjear invitación de un solo uso |
| POST | `/api/v1/licenses/verify` | Validar dispositivo y emitir lease renovado |

El API local administrativo añade:
- `GET /api/v1/licenses` y `GET /api/v1/licenses/{license_id}` para consultar licencias y topología.
- `POST /api/v1/licenses` para emitir una clave ESHK con límites de empresa.
- `POST /api/v1/licenses/{license_id}/reissue-key` para sustituir la clave comercial.
- `POST /api/v1/licenses/{license_id}/renew` y `POST /api/v1/licenses/{license_id}/revoke`.
- `POST /api/v1/licenses/{license_id}/branches/{branch_id}/revoke`.
- `POST /api/v1/licenses/{license_id}/devices/{device_id}/revoke`.

La consola de escritorio muestra sucursales, dispositivos, estados y límites en el detalle de cada licencia e incluye controles para revocar una sucursal secundaria o un dispositivo. La sucursal principal está protegida contra una revocación individual; para cerrar la organización se revoca su licencia.

## Gateway remoto

El gateway de pruebas remoto de App Manager comparte la misma base de datos y la misma clave de firma de App Manager. Expone únicamente endpoints de cliente para activar, invitar, incorporarse y validar. El inicio de sesión administrativo, emisión de licencias, panel y endpoints de revocación permanecen en la API local.

La URL HTTPS de ese gateway es un dato de conexión de App Manager, no un servidor de licencias independiente. No se debe volver a instalar ni iniciar eShok Licensing Server.

## Migración y compatibilidad

La migración SQLite v3 agrega los límites empresariales y las tablas de sucursales, dispositivos e invitaciones sin borrar licencias, claves hasheadas, sesiones ni eventos existentes. Las claves previas sin prefijo siguen resolviéndose para compatibilidad con registros ya emitidos; las nuevas claves y regeneraciones usan siempre el formato ESHK.

La app eShokFix Mobile deja de mostrar un campo para configurar una dirección de un servidor de licencias antiguo. Su cliente empresarial usa el API de App Manager y verifica los leases Ed25519 con la clave pública de App Manager.
