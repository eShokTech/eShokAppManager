# Contratos de API e integración

**Estado:** contrato inicial propuesto para API alojada en la PC. No representa endpoints ya implementados.

## 1. Convenciones

- Base URL LAN: `https://<pc-lan-host>:<port>/api/v1`.
- Base URL remota: nombre DNS o dirección pública de la PC, siempre HTTPS.
- JSON UTF-8, UUID y fechas UTC ISO 8601.
- El servidor PC es la única autoridad de datos y licencias.
- La API no se conecta a un backend cloud.
- No se publica ni comparte el archivo SQLite.
- Toda operación administrativa requiere autenticación, permiso y auditoría.

## 2. Sesión y seguridad

| Método | Ruta | Propósito |
|---|---|---|
| POST | `/auth/session` | Iniciar sesión |
| POST | `/auth/refresh` | Renovar sesión |
| DELETE | `/auth/session` | Cerrar sesión |
| GET | `/auth/me` | Consultar identidad y permisos |
| POST | `/auth/mfa/verify` | Verificar segundo factor |

PIN de seis dígitos almacenado con Argon2id, MFA TOTP para administradores antes del acceso remoto y tokens aleatorios de duración limitada. La API bloquea durante 15 minutos tras cinco intentos fallidos. El restablecimiento del PIN se realiza localmente con permisos de administrador de Windows y revoca las sesiones.

## 3. Estado del servidor y dispositivos

| Método | Ruta | Propósito |
|---|---|---|
| GET | `/server/status` | Estado del servicio PC |
| GET | `/server/network` | Estado LAN/remoto conocido |
| POST | `/installations/register` | Registrar instalación eShok |
| POST | `/devices/pair` | Vincular móvil/dispositivo mediante código de un solo uso |
| GET | `/devices` | Consultar dispositivos autorizados |
| DELETE | `/devices/{device_id}` | Revocar dispositivo |

El emparejamiento inicial requiere confirmación física desde la consola PC o un secreto de un solo uso mostrado allí.

## 4. Administración remota

| Método | Ruta | Propósito |
|---|---|---|
| POST | `/commands` | Crear comando tipado |
| GET | `/commands/{command_id}` | Consultar resultado |

Cada comando contiene actor, tipo permitido, parámetros validados, expiración, nonce e identificador de correlación. No se permite shell remoto genérico.

## 5. Licencias

| Método | Ruta | Propósito |
|---|---|---|
| POST | `/licenses` | Emitir licencia |
| GET | `/licenses` | Listar licencias |
| GET | `/licenses/{license_id}` | Consultar licencia |
| POST | `/licenses/{license_id}/activate` | Activar |
| POST | `/licenses/{license_id}/validate` | Validar |
| POST | `/licenses/{license_id}/renew` | Renovar |
| POST | `/licenses/{license_id}/revoke` | Revocar |

La PC firma documentos de licencia con Ed25519. El cliente verifica con clave pública. El documento incluye identificador, producto, titular, activaciones permitidas, permisos, emisión, inicio, expiración y versión de esquema. El cliente puede verificar offline la firma y la vigencia; la revocación se conoce al sincronizar con la PC.

## 6. Conexiones

| Método | Ruta | Propósito |
|---|---|---|
| POST | `/connections/pairing` | Crear emparejamiento temporal |
| POST | `/connections/sessions` | Solicitar sesión |
| POST | `/connections/sessions/{id}/signal` | Intercambiar señalización |
| DELETE | `/connections/sessions/{id}` | Cerrar sesión |

La PC actúa como señalizador cuando está en línea. STUN puede facilitar P2P, pero no garantiza conexión bajo todos los NAT. No existe relay TURN contratado ni se garantiza acceso remoto bajo CGNAT sin ruta pública alternativa.

## 7. Seguridad y soporte

| Método | Ruta | Propósito |
|---|---|---|
| POST | `/security/events` | Reportar evento |
| GET | `/security/events` | Consultar eventos |
| POST | `/support/tickets` | Crear ticket |
| GET | `/support/tickets` | Listar tickets |
| GET | `/support/tickets/{id}` | Consultar ticket |
| POST | `/support/tickets/{id}/messages` | Agregar mensaje |
| PATCH | `/support/tickets/{id}` | Actualizar estado/prioridad |

Diagnósticos con consentimiento, redacción de secretos, límites de tamaño y almacenamiento local en la PC.

## 8. WebSocket

Ruta conceptual: `/api/v1/events`. Requiere token válido y autorización por canal. Eventos: server.status, device.status, license.changed, security.alert, support.ticket.updated y command.result.

## 9. Formato de error

```json
{
  "error": {
    "code": "LICENSE_REVOKED",
    "message": "La licencia fue revocada.",
    "request_id": "uuid",
    "details": {}
  }
}
```

No incluir tokens, secretos, rutas privadas ni trazas internas.
