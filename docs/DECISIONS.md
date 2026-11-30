# Registro de decisiones técnicas

Este documento separa decisiones de alcance ya acordadas de propuestas técnicas que requieren validación.

## Acordado por alcance

| ID | Decisión | Estado |
|---|---|---|
| SCOPE-01 | El producto tiene cinco pilares: escritorio, móvil, licencias, seguridad/detección y soporte | Acordado |
| SCOPE-02 | No agregar ideas o módulos extra por ahora | Acordado |
| SCOPE-03 | Unificar licencias para los productos eShok | Acordado |
| SCOPE-04 | Administrar desde el móvil incluso estando lejos de la PC | Acordado |

## Propuestas técnicas

| ID | Propuesta | Motivo | Estado |
|---|---|---|---|
| ARCH-01 | Servicio central independiente de la PC | Mantener administración remota y licencias disponibles con la PC apagada | Pendiente de aprobación |
| ARCH-02 | PC como servicio Windows + interfaz separada | Aislar operación de fondo de la UI | Pendiente |
| ARCH-03 | API central HTTPS y WebSocket | API y eventos en tiempo real | Pendiente |
| ARCH-04 | Flutter para móvil | Reutilizar experiencia y base técnica existente | Pendiente |
| ARCH-05 | FastAPI para backend | Reutilizar experiencia técnica existente | Pendiente |
| NET-01 | WebRTC con STUN y TURN de respaldo | Conectividad entre redes con NAT restrictivo | Pendiente |
| LIC-01 | Ed25519 para firma de licencias | Firma asimétrica verificable por clientes | Pendiente |
| DATA-01 | PostgreSQL para datos centrales | Persistencia relacional transaccional | Pendiente |

## Decisiones que deben cerrarse antes de Fase 1

1. **Infraestructura central:** VPS propio, proveedor cloud administrado o servidor dedicado.
2. **Disponibilidad remota:** confirmar que el servicio central seguirá operativo independientemente de la PC del administrador.
3. **Política offline:** duración de gracia por producto/tipo de licencia.
4. **Identidad administrativa:** cuentas individuales, MFA y roles.
5. **Licenciamiento:** modelo de activación por usuario, dispositivo o combinación según producto.
6. **TURN:** proveedor inicial y límites de transferencia.
7. **Retención:** cuánto tiempo conservar auditoría, eventos y tickets.

## Regla de cambio

Toda decisión aprobada se registra aquí con fecha, contexto, alternativas consideradas y consecuencias. No se implementará una propuesta como si ya estuviera aprobada.
