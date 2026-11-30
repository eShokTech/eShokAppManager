# Modelo de seguridad inicial

**Modelo:** servidor local alojado en PC Windows, sin backend cloud.

## 1. Activos

- Clave privada de firma Ed25519.
- Base SQLite, copias de seguridad y tickets.
- Cuentas, PIN de acceso, MFA y sesiones.
- Licencias, activaciones y revocaciones.
- Credenciales de dispositivos vinculados.
- Comandos remotos, eventos y diagnósticos.

## 2. Límites de confianza

1. **PC servidor:** autoridad local de identidad, licencias, datos y auditoría.
2. **Servicio Windows:** proceso privilegiado solo en lo necesario; API con permisos limitados.
3. **Interfaz PC:** cliente local de la API, no autoridad independiente.
4. **Móvil:** cliente remoto emparejado, no almacena claves privadas.
5. **Aplicaciones eShok:** clientes que verifican firmas y se sincronizan con la PC.
6. **Internet/LAN:** redes no confiables.

## 3. Controles obligatorios

### Cuenta y acceso
- PIN numérico de seis dígitos, almacenado con hash Argon2id.
- Bloqueo temporal de 15 minutos tras cinco intentos fallidos consecutivos por usuario.
- Recuperación del PIN exclusivamente desde la PC servidor, mediante comando local ejecutado como administrador de Windows.
- El restablecimiento del PIN revoca todas las sesiones activas y no elimina datos.
- MFA TOTP para administradores antes de habilitar acceso remoto.
- Tokens aleatorios, expirables y revocables.
- Roles de mínimo privilegio.
- Emparejamiento móvil con código de un solo uso y confirmación en PC.
- Rate limiting y bloqueo temporal progresivo.

### Licencias
- Firma Ed25519.
- Clave privada exclusivamente en la PC servidor.
- Clave pública integrada en clientes.
- Licencia con producto, identificador, titular, permisos, límites de activación y vigencia.
- Validación online contra la PC y verificación criptográfica offline.
- Gracia offline inicial de 7 días, ajustable por producto.
- Revocaciones se propagan cuando el cliente vuelve a sincronizar.
- Copia de seguridad de la clave privada cifrada, con acceso controlado.

### Red
- HTTPS obligatorio en acceso remoto.
- API vinculada a loopback/LAN según configuración.
- No exponer puertos de SQLite ni paneles internos.
- Reenvío de un único puerto HTTPS en router cuando se habilite acceso remoto.
- Firewall de Windows limitado a los perfiles/interfaz necesarios.
- No confiar en STUN como garantía universal; sin TURN no hay fallback de relay.
- No abrir acceso remoto si no se puede establecer TLS válido.

### Servicio Windows
- UI separada del servicio.
- Cuenta de servicio con privilegios mínimos posibles.
- Comandos remotos tipados, autorizados, con nonce y expiración.
- Nunca ejecutar shell genérico ni comandos recibidos sin lista permitida.
- Secretos en almacenamiento protegido por Windows.
- Logs sin contraseñas ni tokens.

### SQLite y respaldo
- Base fuera de carpetas públicas.
- Permisos NTFS restrictivos.
- WAL, transacciones, migraciones y copias de seguridad.
- Restauración probada periódicamente.
- Cifrado de respaldo con contraseña que no se guarda junto al archivo.

### Detección
- Verificar integridad, firmas y versiones.
- Correlacionar múltiples indicadores.
- Registrar evidencia y severidad.
- No imponer bloqueo permanente por un solo indicador.
- Permitir revisión manual y documentar falsos positivos.

### Soporte
- Consentimiento explícito para diagnósticos.
- Redacción de datos sensibles.
- Límites de tamaño y tipos permitidos.
- Retención local y acceso por rol.

## 4. Riesgos y mitigaciones

| Riesgo | Mitigación |
|---|---|
| PC apagada | Indicar servicio no disponible; no prometer administración remota |
| CGNAT o NAT restrictivo | Diagnóstico de conectividad; no prometer acceso remoto sin ruta pública |
| Robo de cuenta | MFA, rate limit, bloqueo temporal y recuperación local |
| Robo de clave privada | Permisos NTFS, cifrado de respaldo, rotación |
| Falsificación de licencia | Verificación Ed25519 |
| Repetición de comandos | Nonce, expiración e idempotencia |
| Agente comprometido | Credencial revocable y permisos mínimos |
| Exposición de API | TLS, firewall, autenticación y auditoría |
| Pérdida de datos | Copias locales y prueba de restauración |
| Falso positivo | Evidencia múltiple y revisión antes de sanción |

## 5. Límites

No existe protección absoluta contra manipulación en un equipo bajo control del usuario. La arquitectura busca proteger la autoridad, elevar el coste de ataque, detectar señales confiables y responder sin falsos positivos destructivos. La PC es un punto único de disponibilidad y debe protegerse y respaldarse.
