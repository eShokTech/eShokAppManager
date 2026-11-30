# Modelo de seguridad inicial

**Estado:** controles propuestos para revisión.

## 1. Activos que proteger

- Claves privadas de firma de licencias.
- Cuentas administrativas y sesiones.
- Licencias, activaciones y estado de revocación.
- Credenciales de agentes PC y aplicaciones.
- Comandos remotos y sesiones de conexión.
- Datos de diagnóstico y tickets de soporte.
- Registros de auditoría y eventos de seguridad.

## 2. Límites de confianza

1. **Servicio central:** autoridad para identidad, permisos, estado de licencia y auditoría.
2. **Agente PC:** proceso local con credencial propia, sujeto a revocación.
3. **Aplicación móvil:** cliente administrativo; no es autoridad de licencias.
4. **Aplicaciones integradas:** clientes que verifican firmas y reportan estado.
5. **Red externa:** no confiable, incluso cuando el tráfico esté cifrado.

## 3. Controles obligatorios

### Identidad y acceso
- MFA para administración.
- Roles y permisos de mínimo privilegio.
- Sesiones limitadas, revocables y protegidas.
- Confirmación adicional para revocar licencias o ejecutar acciones críticas.
- Auditoría de acciones administrativas.

### Licencias
- Firma asimétrica Ed25519.
- Clave privada únicamente en la autoridad central protegida.
- Clave pública distribuida con clientes.
- Identificador único, producto, política de activación y vigencia incluidos en el documento firmado.
- Estado de revocación consultado al servicio central.
- Protección contra repetición mediante nonce, expiración e identificadores de solicitud.
- Rotación de claves con identificador de clave y periodo de transición.

### Comunicación
- TLS para conexiones cliente-servidor.
- Credenciales distintas por instalación/nodo.
- Credenciales TURN temporales.
- Sesiones directas autorizadas y con expiración.
- No exponer API administrativa en interfaces públicas sin autenticación.

### Agente PC
- Servicio Windows separado de la interfaz.
- Validación estricta de comandos permitidos.
- No aceptar ejecución arbitraria de shell.
- Secretos almacenados con protección del sistema operativo.
- Registro de operaciones y errores sin incluir credenciales.

### Seguridad y detección
- Verificación de integridad de componentes y versiones.
- Detección de firmas inválidas, archivos inesperados y comportamiento anómalo.
- Clasificación por severidad y evidencia.
- Evitar bloqueos irreversibles basados en una única señal.
- Permitir revisión administrativa y registrar falsos positivos.

### Soporte
- Consentimiento antes de recopilar diagnósticos.
- Redacción de tokens, contraseñas y datos sensibles.
- Retención limitada y acceso restringido.
- Validación de archivos adjuntos y límites de tamaño.

## 4. Amenazas y mitigaciones

| Amenaza | Mitigación inicial |
|---|---|
| Robo de cuenta administrativa | MFA, sesiones revocables, alertas y auditoría |
| Robo de licencia | Firma criptográfica, vinculación y control de activación |
| Falsificación de licencia | Verificación Ed25519 en cliente |
| Manipulación del cliente | Integridad, señales múltiples y validación central |
| Repetición de comandos | Nonce, expiración e idempotencia |
| Agente comprometido | Credencial revocable, permisos mínimos y auditoría |
| Intercepción de tráfico | TLS y cifrado de sesión |
| Abuso del centro de soporte | Consentimiento, permisos y redacción de datos |
| Falso positivo de detección | Niveles de confianza y revisión antes de sancionar |

## 5. Límites honestos

Ningún cliente instalado en un dispositivo controlado por el usuario puede considerarse imposible de modificar. La meta es elevar el coste de manipulación, detectar señales fiables, proteger la autoridad central y permitir respuesta controlada. La detección no debe presentarse como garantía absoluta.

## 6. Decisiones de seguridad pendientes

- MFA obligatorio para todos los administradores o solo roles privilegiados.
- Duración de sesión y política de renovación.
- Ventana de gracia offline por tipo de licencia.
- Política de retención de eventos y tickets.
- Proveedor/infraestructura de TURN.
- Procedimiento de rotación y recuperación de claves.
