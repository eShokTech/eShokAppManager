# eShok App Manager

Plataforma central del ecosistema eShok. Su alcance inicial se limita a cinco pilares: aplicación de escritorio, aplicación móvil, sistema de licencias, seguridad/detección y centro de soporte.

## Estado

Fase 0: arquitectura y contratos técnicos. Todavía no hay servicios de producción ni licencias operativas.

## Documentación

- [Arquitectura general](docs/PHASE-0-ARCHITECTURE.md)
- [Contratos e integración](docs/PROTOCOL-CONTRACTS.md)
- [Modelo de seguridad](docs/SECURITY-MODEL.md)
- [Decisiones técnicas](docs/DECISIONS.md)

## Principios

- Una autoridad central de licencias para todos los productos eShok.
- La PC es un nodo/puerta de enlace, no el único punto de disponibilidad remota.
- El móvil administra mediante el servicio central y permisos explícitos.
- Ninguna clave privada de firma se distribuye a clientes.
- Ninguna función remota se expone sin autenticación, autorización y auditoría.
- No se incorporan módulos fuera de los cinco pilares acordados.

## Estado de implementación

Esta fase documenta el diseño. Las decisiones marcadas como propuestas deberán validarse antes de iniciar la implementación.