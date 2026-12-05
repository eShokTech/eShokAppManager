# Modelo de seguridad inicial

**Modelo:** servidor local alojado en PC Windows, sin backend cloud. La API administrativa permanece ligada a loopback; un gateway HTTPS de superficie limitada permite administración móvil autenticada y mantiene a la API local como autoridad.

## 1. Activos

- Clave privada de firma Ed25519.
- Base SQLite, copias de seguridad y tickets.
- Cuentas, PIN de acceso y sesiones.
- Códigos de activación, tokens de activación, licencias y revocaciones.
- Credenciales de dispositivos vinculados.
- Comandos remotos, eventos y diagnósticos.

## 2. Límites de confianza

1. **PC servidor:** autoridad local de identidad, licencias, datos y auditoría.
2. **Servicio Windows:** proceso servidor; ejecuta operaciones locales autorizadas.
3. **Interfaz PC:** cliente local de la API, no autoridad independiente.
4. **Móvil/aplicaciones eShok:** clientes que verifican firmas y se sincronizan con la PC.
5. **Internet/LAN:** redes no confiables.

## 3. Controles obligatorios

### Cuenta y acceso

- PIN numérico de seis dígitos, almacenado con hash Argon2id.
- Bloqueo temporal de 15 minutos tras cinco intentos fallidos consecutivos por usuario.
- Recuperación del PIN exclusivamente desde la PC servidor, mediante comando local ejecutado como administrador de Windows.
- El restablecimiento del PIN revoca todas las sesiones activas y no elimina datos.
- Tokens aleatorios, expirables y revocables.
- Roles administrativos para operaciones de gestión.

### Licencias

- Firma Ed25519 mediante la clave privada de la PC.
- Clave privada cifrada con Windows DPAPI en ámbito de máquina; nunca se almacena en SQLite ni se devuelve por API.
- Archivo y carpeta de clave protegidos con ACL NTFS explícita para SYSTEM y Administradores.
- Clave pública disponible para clientes; identificador derivado del hash SHA-256 de la clave pública.
- Documento firmado con producto, titular, permisos, límite de activaciones y vigencia.
- Código de activación aleatorio de alta entropía; la base conserva solamente SHA-256. Se revela solo al emitir y autoriza las activaciones permitidas.
- Token de activación aleatorio; la base conserva solamente SHA-256. La reactivación de una instalación rota el token anterior.
- Comprobante de validación firmado que ancla el tiempo del último contacto y el límite de gracia offline.
- Gracia offline inicial de 7 días, configurable por producto entre 0 y 30.
- Revocaciones se propagan cuando el cliente vuelve a sincronizar.
- Si la clave privada registrada falta o no se puede descifrar, no se crea otra automáticamente.

### Red

- API administrativa local ligada exclusivamente a loopback.
- Tailscale Funnel publica solo el gateway HTTPS restringido, nunca la API local ni SQLite.
- El proxy administrativo móvil usa una allowlist de rutas y reenvía el bearer token a la API local para que esta valide sesión, rol y reglas de negocio.
- No exponer puertos de SQLite ni paneles internos.
- No confiar en STUN como garantía universal; sin TURN no hay fallback de relay.
- La activación usa un código secreto de alta entropía; la validación usa un token de activación separado.

### Gateway administrativo móvil

- La superficie remota solo permite rutas explícitas de autenticación, resumen, productos, licencias, registros de dispositivos y auditoría.
- No se exponen shell, archivos, SQLite, secretos, claves privadas ni operaciones de configuración del host.
- El cuerpo de solicitudes se limita a 1 MiB y el upstream tiene timeout.
- El gateway no mantiene una autoridad de identidad ni sesiones paralelas.

### Servicio Windows

- UI separada del servicio.
- Cuenta de servicio con privilegios mínimos posibles.
- Comandos remotos tipados, autorizados, con nonce y expiración (pendiente de implementación).
- Nunca ejecutar shell genérico ni comandos recibidos sin lista permitida.
- Logs sin PIN, códigos de activación, tokens ni claves privadas.

### SQLite y respaldo

- Base fuera de carpetas públicas.
- Permisos NTFS restrictivos.
- WAL, transacciones, migraciones versionadas y copias de seguridad.
- Restauración probada periódicamente.
- La base almacena hashes de secretos de activación, no sus valores en claro.

### Detección y soporte

- Verificar integridad, firmas y versiones.
- Correlacionar múltiples indicadores.
- Registrar evidencia y severidad.
- No imponer bloqueo permanente por un solo indicador.
- Diagnósticos con consentimiento, redacción de secretos y almacenamiento local.

## 4. Riesgos y mitigaciones

| Riesgo | Mitigación |
|---|---|
| PC apagada | Indicar servicio no disponible |
| CGNAT o NAT restrictivo | Diagnóstico; no prometer acceso remoto sin ruta pública |
| Robo de cuenta | Bloqueo de PIN, MFA antes de acceso remoto y auditoría |
| Robo de clave privada | DPAPI, ACL NTFS y copia de seguridad controlada |
| Falsificación de licencia | Verificación Ed25519 |
| Robo del código de activación | Código aleatorio y hash en DB |
| Robo de token de activación | Token aleatorio, hash en DB y rotación al reactivar |
| Revocación con cliente offline | Advertir que llega en la próxima sincronización |
| Pérdida de datos | Copias locales y prueba de restauración |
| Falso positivo | Evidencia múltiple y revisión antes de sanción |

## 5. Límites

No existe protección absoluta contra manipulación en un equipo bajo control del usuario. DPAPI en ámbito de máquina no sustituye la protección física/administrativa del equipo; las ACL limitan el acceso ordinario local. Un cliente desconectado no puede conocer una revocación reciente. La exportación/recuperación de backup de la clave y la rotación coordinada son endurecimientos pendientes. La PC es un punto único de disponibilidad y debe protegerse y respaldarse.
