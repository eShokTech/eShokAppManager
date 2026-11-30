# eShok App Manager

Plataforma central del ecosistema eShok, alojada íntegramente en la PC del administrador.

## Alcance

1. Aplicación de escritorio y servicio Windows.
2. Aplicación móvil para administración remota.
3. Sistema centralizado de licencias.
4. Seguridad y detección de manipulaciones/fallos.
5. Centro de soporte.

No se agregarán módulos fuera de estos cinco pilares.

## Restricción económica y operativa

- Coste obligatorio adicional: $0.
- Sin VPS, backend cloud, base de datos alojada ni relay TURN de pago.
- API, base de datos, autoridad de licencias, soporte y registros viven en la PC.
- La PC debe estar encendida y conectada para prestar los servicios centrales.
- El acceso remoto desde otra red depende de una ruta entrante pública; CGNAT puede impedirlo.

## Stack aprobado

- Python + FastAPI.
- Servicio Windows separado de la interfaz.
- PySide6 para escritorio.
- Flutter para Android.
- SQLite local con WAL.
- Ed25519 para firma de licencias.
- HTTPS y WebSocket autenticados.

## Documentación

- [Arquitectura](docs/PHASE-0-ARCHITECTURE.md)
- [Contratos API](docs/PROTOCOL-CONTRACTS.md)
- [Seguridad](docs/SECURITY-MODEL.md)
- [Decisiones](docs/DECISIONS.md)

## Estado

Fase 0: decisiones arquitectónicas y contratos documentados. La implementación aún no ha comenzado.
