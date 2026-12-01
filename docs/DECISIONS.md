# Registro de decisiones técnicas

**Criterio rector:** todo el sistema central debe ejecutarse en la PC existente y el coste adicional obligatorio debe ser $0.

## Decisiones aprobadas

| ID | Decisión | Estado |
|---|---|---|
| SCOPE-01 | Mantener únicamente los cinco pilares aprobados | Aprobado |
| SCOPE-02 | No agregar módulos extra | Aprobado |
| ARCH-01 | La PC Windows aloja API, autoridad de licencias, datos, eventos y soporte | Aprobado |
| ARCH-02 | No usar VPS, backend cloud ni base de datos alojada | Aprobado |
| ARCH-03 | El servicio Windows permanece separado de la interfaz de escritorio | Aprobado |
| ARCH-04 | La aplicación móvil se conecta directamente a la PC | Aprobado |
| ARCH-05 | Si la PC está apagada o desconectada, las funciones centrales no están disponibles | Aprobado |
| STACK-01 | FastAPI para API/servicio | Aprobado |
| STACK-02 | PySide6 para consola de escritorio | Aprobado |
| STACK-03 | Flutter para Android | Aprobado |
| DATA-01 | SQLite local con WAL, migraciones y backups | Aprobado |
| LIC-01 | Ed25519 para firma de licencias | Aprobado |
| LIC-02 | Clave privada cifrada con DPAPI en la PC y restringida por ACL NTFS | Aprobado |
| LIC-03 | Documentos y comprobantes offline firmados; clientes verifican con clave pública | Aprobado |
| LIC-04 | Código y token de activación se almacenan únicamente por hash | Aprobado |
| AUTH-01 | Argon2id, TOTP antes de acceso remoto, roles y tokens revocables | Aprobado |
| NET-01 | HTTPS remoto y acceso LAN directo | Aprobado |
| NET-02 | STUN/P2P solo como mejor esfuerzo; no TURN de pago ni relay externo | Aprobado |
| OFFLINE-01 | Gracia offline inicial de 7 días, configurable por producto | Aprobado |
| COST-01 | Sin costes obligatorios de hosting, APIs o software | Aprobado |

## Condiciones y límites aceptados

1. Acceso remoto requiere PC encendida, servicio activo e internet.
2. Fuera de la LAN, la PC necesita IPv4 pública con port forwarding o IPv6 pública enrutable.
3. Si el ISP usa CGNAT y no ofrece IPv6 ni IP pública gratuita, no se puede garantizar acceso remoto sin un relay externo.
4. STUN no atraviesa todos los tipos de NAT; sin TURN no existe relay de respaldo.
5. Let's Encrypt y DNS dinámico gratuito pueden utilizarse si cumplen las condiciones técnicas y del proveedor.
6. El coste $0 cubre software e infraestructura adicional obligatoria, no electricidad, internet ni hardware ya existente.
7. La revocación de una licencia no llega a un cliente offline hasta que vuelva a sincronizar.
8. Una clave privada perdida requiere recuperación controlada; nunca se sustituye automáticamente.

## Decisiones de implementación derivadas

- El servicio Windows será el proceso servidor.
- La interfaz de escritorio y el móvil consumirán la misma API.
- SQLite será la fuente única de verdad.
- Las claves privadas de firma no salen de la PC.
- La clave privada Ed25519 se protege con DPAPI de máquina y ACL NTFS.
- Los documentos de licencia y comprobantes de validación usan JSON canónico firmado.
- El código de activación se revela solo en la respuesta de emisión; se almacena por hash y autoriza únicamente las plazas permitidas.
- No se expondrá el archivo SQLite ni un shell remoto.
- Se realizarán copias de seguridad locales y se probará su restauración.

## Criterio para cambiar decisiones

Solo se cambia una decisión si aparece una limitación técnica demostrada, una vulnerabilidad o una necesidad funcional dentro de los cinco pilares. Cualquier cambio que introduzca coste debe requerir aprobación expresa del propietario.
