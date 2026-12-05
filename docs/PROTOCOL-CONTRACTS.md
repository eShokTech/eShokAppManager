# Contratos de API e integración

**Estado:** API local administrativa y gateway HTTPS restringido implementados. La administración móvil se canaliza por un proxy allowlist que conserva las sesiones, roles, validaciones y auditoría de la API local.

## 1. Convenciones

- Base URL local: http://127.0.0.1:8787/api/v1.
- LAN/remoto: solo se habilitará cuando exista TLS válido y autenticación fuerte.
- JSON UTF-8, UUID y fechas UTC ISO 8601.
- El servidor PC es la única autoridad de datos y licencias.
- La API no se conecta a un backend cloud.
- No se publica ni comparte el archivo SQLite.
- Toda operación administrativa requiere autenticación, autorización y registro de evento.

## 2. Sesión y seguridad

| Método | Ruta | Propósito |
|---|---|---|
| POST | /auth/session | Iniciar sesión |
| DELETE | /auth/session | Cerrar sesión |
| GET | /auth/me | Consultar identidad |

PIN de seis dígitos almacenado con Argon2id, tokens aleatorios de duración limitada y bloqueo durante 15 minutos tras cinco intentos fallidos. El restablecimiento del PIN se realiza localmente con permisos de administrador de Windows y revoca las sesiones.

## 3. Estado del servidor y dispositivos

| Método | Ruta | Propósito |
|---|---|---|
| GET | /server/status | Estado del servicio PC |

El registro y emparejamiento completo de dispositivos pertenece a fases posteriores; no se expone todavía.

## 4. Productos y licencias

Todas las rutas de administración de productos/licencias requieren una sesión válida de propietario o administrador.

| Método | Ruta | Propósito |
|---|---|---|
| GET | /licensing/public-key | Consultar clave pública Ed25519 actual |
| GET | /products | Listar productos |
| POST | /products | Registrar producto y gracia offline |
| POST | /licenses | Emitir una licencia |
| GET | /licenses | Listar licencias |
| GET | /licenses/{license_id} | Consultar licencia |
| POST | /licenses/{license_id}/renew | Extender vigencia y volver a firmar |
| POST | /licenses/{license_id}/revoke | Revocar licencia |
| POST | /licenses/{license_id}/activate | Activar con código secreto de emisión |
| POST | /licenses/{license_id}/validate | Validar con token de activación |

### Producto

Campos: code único, name, offline_grace_days (0 a 30; 7 por defecto) y estado. El producto debe estar activo para emitir o activar licencias.

### Documento de licencia firmado

El documento versión 1 incluye:

- license_id, product_code y product_name.
- subject, permissions y max_activations.
- issued_at, not_before, expires_at.
- offline_grace_days y key_id.

La firma Ed25519 se calcula sobre JSON UTF-8 canónico: claves ordenadas, separadores compactos y Unicode sin escape. La clave pública se expresa en Base64 y su identificador corresponde a los primeros 16 caracteres hexadecimales de SHA-256 sobre los 32 bytes públicos.

### Activación y validación

La emisión devuelve un código de activación aleatorio de alta entropía. Se revela únicamente en la respuesta de emisión y solo se conserva su hash SHA-256. El código es un secreto de autorización y puede utilizarse para activar instalaciones hasta alcanzar el límite definido en la licencia.

La activación acepta activation_code, installation_id y una etiqueta opcional; entrega un activation_token aleatorio. Solo se almacena el hash de ese token. Reactivar la misma instalación rota el token anterior sin consumir otra plaza.

La validación usa el token de activación. Tanto la activación como la validación devuelven el documento firmado, la clave pública y un comprobante firmado validation_receipt con licencia, instalación, momento de validación y límite offline. El token de activación nunca forma parte del documento firmado.

El cliente debe verificar ambas firmas Ed25519 y comprobar localmente vigencia, producto, permisos, identificador de instalación y límite del comprobante offline. La PC es la autoridad online. La revocación se conocerá cuando el cliente vuelva a sincronizarse.

Límites actuales:

- Activaciones concurrentes limitadas por licencia, máximo 100.
- El límite puede configurarse de 1 a 100 activaciones.
- El código secreto de emisión permanece válido para las activaciones permitidas por la licencia.
- TLS/MFA y acceso remoto no están habilitados en esta fase.

## 5. Administración móvil a través del gateway HTTPS

El gateway público expone `/api/v1/mobile/admin/{path}` únicamente para rutas administrativas permitidas: sesión, identidad, cambio de PIN, estado del servidor, productos, licencias, sucursales/dispositivos, registros de dispositivos, resumen y auditoría. El gateway reenvía a `127.0.0.1:8787`; no acepta un host de destino del cliente, limita el cuerpo a 1 MiB y aplica timeout al upstream.

El bearer token es emitido por la API local y validado nuevamente por ella en cada operación. El gateway no crea sesiones paralelas ni almacena credenciales. Las rutas de archivos, base de datos, shell, claves privadas y configuración del túnel no forman parte de la allowlist.

## 6. Conexiones, comandos, seguridad y soporte

Los contratos conceptuales de señalización WebRTC, comandos tipados, eventos de seguridad y soporte continúan reservados para sus fases correspondientes. No existen aún endpoints de shell remoto ni acceso SQLite remoto.

## 7. Formato de error

~~~json
{
  "detail": {
    "code": "ACTIVATION_LIMIT_REACHED",
    "message": "La licencia alcanzó su límite de activaciones."
  }
}
~~~

No incluir tokens, secretos, rutas privadas ni trazas internas.
