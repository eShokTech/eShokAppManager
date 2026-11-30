# Contratos de API e integración

**Estado:** contrato inicial propuesto. No representa endpoints ya implementados.

## 1. Convenciones

- Base URL conceptual: `/api/v1`.
- Transporte: HTTPS con TLS.
- JSON UTF-8 para solicitudes y respuestas.
- Identificadores opacos UUID.
- Fechas en UTC, formato ISO 8601.
- Toda operación administrativa requiere autenticación y permiso explícito.
- Las rutas sensibles registran auditoría.
- Cambios incompatibles requieren nueva versión mayor del contrato.

## 2. Identidad y sesión

| Método | Ruta | Propósito |
|---|---|---|
| POST | `/auth/session` | Iniciar sesión |
| POST | `/auth/refresh` | Renovar sesión |
| DELETE | `/auth/session` | Cerrar sesión |
| GET | `/auth/me` | Consultar identidad y permisos |

Se recomienda MFA para cuentas administrativas. Los tokens deben tener duración limitada y revocación de sesiones.

## 3. Registro de productos, instalaciones y nodos

| Método | Ruta | Propósito |
|---|---|---|
| POST | `/products` | Registrar producto, solo rol autorizado |
| GET | `/products` | Consultar productos |
| POST | `/installations/register` | Registrar instalación |
| POST | `/nodes/register` | Registrar agente PC |
| POST | `/nodes/heartbeat` | Informar estado del agente |
| GET | `/nodes/{node_id}` | Consultar estado autorizado |

Una instalación no debe confiar en un identificador enviado por el cliente como prueba suficiente de identidad. El registro debe emitir credenciales propias y revocables.

## 4. Administración remota

| Método | Ruta | Propósito |
|---|---|---|
| POST | `/nodes/{node_id}/commands` | Crear comando tipado |
| GET | `/nodes/{node_id}/commands/{command_id}` | Consultar resultado |

El comando contiene: identificador, tipo permitido, parámetros validados, actor, destino, expiración, nonce y correlación. El agente rechaza órdenes expiradas, repetidas, no autorizadas o de tipo desconocido. No se admite shell remoto genérico.

## 5. Licencias

| Método | Ruta | Propósito |
|---|---|---|
| POST | `/licenses` | Emitir licencia firmada |
| GET | `/licenses/{license_id}` | Consultar licencia |
| POST | `/licenses/{license_id}/activate` | Activar |
| POST | `/licenses/{license_id}/validate` | Validar estado |
| POST | `/licenses/{license_id}/renew` | Renovar |
| POST | `/licenses/{license_id}/revoke` | Revocar |

El documento firmado debe incluir como mínimo: identificador, producto, titular o cuenta, política de activación, permisos/entitlements, fecha de emisión, inicio, expiración y versión del esquema. La firma Ed25519 se verifica en el cliente con clave pública. La clave privada permanece en la autoridad protegida.

La respuesta de validación debe distinguir: válida, vencida, revocada, activación no autorizada, producto incorrecto y servicio temporalmente no disponible.

## 6. Señalización de conexión

| Método | Ruta | Propósito |
|---|---|---|
| POST | `/connections/sessions` | Solicitar sesión |
| POST | `/connections/sessions/{id}/signal` | Intercambiar señalización |
| DELETE | `/connections/sessions/{id}` | Cerrar sesión |

La señalización no sustituye el cifrado de extremo a extremo de la sesión. Las credenciales TURN, cuando se utilicen, serán temporales y limitadas.

## 7. Seguridad y soporte

| Método | Ruta | Propósito |
|---|---|---|
| POST | `/security/events` | Reportar evento |
| GET | `/security/events` | Consultar eventos autorizados |
| POST | `/support/tickets` | Crear ticket |
| GET | `/support/tickets` | Listar tickets autorizados |
| GET | `/support/tickets/{id}` | Consultar ticket |
| POST | `/support/tickets/{id}/messages` | Agregar mensaje |
| PATCH | `/support/tickets/{id}` | Actualizar estado/prioridad |

Los archivos de diagnóstico requieren consentimiento, límites de tamaño, validación de tipo y redacción de secretos.

## 8. Formato de error

Formato uniforme propuesto:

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

No incluir secretos, tokens, rutas privadas ni trazas internas en errores entregados al cliente.

## 9. Eventos

Eventos de nodo, licencia, conexión, seguridad y soporte usarán un sobre común: `event_id`, `event_type`, `schema_version`, `occurred_at`, `actor_id`, `resource_id`, `correlation_id` y `payload`. El backend validará esquema, tamaño y autorización antes de aceptar el evento.
