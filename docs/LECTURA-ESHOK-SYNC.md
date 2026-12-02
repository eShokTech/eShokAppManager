# Lectura eShok: protocolo de sincronización

## Objetivo

Lectura eShok es la capa común de sincronización del ecosistema. App Manager conserva la autoridad de licencias, empresas, sucursales y dispositivos. Cada aplicación conserva su propio modelo de datos y adapta sus cambios al protocolo de operaciones de Lectura.

Todos los dispositivos autorizados pertenecientes a una licencia comparten el mismo espacio de sincronización. El rol principal/secundario se conserva por compatibilidad administrativa, pero no implica que un dispositivo sea el único que pueda escribir datos. La aplicación cliente y la configuración del negocio decidirán permisos funcionales.

## Transporte: «hacer ruido»

El gateway público de App Manager ofrece tres rutas en el puerto restringido 8788:

- `POST /api/v1/lectura/operations`: registra una operación autenticada.
- `POST /api/v1/lectura/changes`: descarga operaciones posteriores a un cursor.
- `WS /api/v1/lectura/listen`: mantiene una conexión WebSocket saliente desde el dispositivo y recibe mensajes `noise` cuando otro equipo registra cambios.

El WebSocket solo transporta avisos ligeros. El aviso no contiene el registro completo ni es la fuente de verdad. Cuando una app recibe `noise`, consulta el endpoint de cambios usando su cursor local. Si el teléfono está dormido, Android detiene la conexión o pierde Internet, la app vuelve a consultar al regresar a primer plano. El registro persistente permite recuperar los cambios que no se recibieron en tiempo real.

Las credenciales se envían en el cuerpo HTTPS o en el primer mensaje WebSocket, nunca como parámetros de URL. Se exige token de activación empresarial y el mismo identificador de instalación vinculado a la licencia.

## Contrato de operación

Una operación tiene:

- `operation_id`: UUID generado una sola vez por el cliente. Hace idempotente el reintento.
- `entity_type`: tipo namespaced, por ejemplo `catalog.product`, `inventory.movement` o `sales.ticket`.
- `entity_id`: identificador estable del registro en el producto.
- `action`: `upsert` o `delete`.
- `base_sequence`: última versión del registro que el cliente conoce.
- `payload`: objeto JSON del adaptador del producto.

El gateway asigna una secuencia monotónica, almacena la operación en un registro append-only y evita duplicados por licencia + operation_id. El tamaño máximo del payload es 256 KiB. Las operaciones quedan separadas por licencia y se comparten entre sus dispositivos, aunque estén asociados a sucursales diferentes.

## Conflictos

Si el servidor ya conoce una operación posterior para la misma entidad que la versión base enviada por el cliente, acepta y conserva la nueva operación, pero devuelve `conflict: true` y `conflict_with_sequence`. No descarta ni sobrescribe silenciosamente ninguno de los cambios.

Esta primera fase detecta y conserva conflictos, pero no impone todavía una política de resolución. El adaptador de eShokFix deberá presentar/resolver los conflictos según el tipo de dato. Por ejemplo, las ventas y movimientos de inventario se deben registrar como operaciones inmutables, no como reemplazos del saldo total de existencias. Las modificaciones concurrentes del nombre/precio de un artículo pueden requerir elegir o combinar una versión.

## Responsabilidades

- App Manager: licencias, autorización, transporte, secuencias y registro durable de operaciones.
- Lectura eShok: contrato compartido y avisos de disponibilidad de cambios.
- Adaptador eShokFix: artículos, servicios, clientes, tickets, pagos, inventario, precios y respaldos de su base local.
- Adaptador Debloater: comandos y estados de agentes Windows, con entidades propias.
- Aplicaciones cliente: cola local, reintentos, cursor, deduplicación y presentación de conflictos.

No se comparte el archivo SQLite del teléfono ni se permite que App Manager interprete directamente las tablas privadas de cada aplicación. Cada aplicación conserva una base local y traduce sus cambios al contrato.

## Red y nombres gratuitos

El servicio puede usar un hostname DDNS gratuito integrado en el instalador. Dynu ofrece hostnames/subdominios gratuitos y actualización de IP; dynv6 ofrece hostnames dinámicos, especialmente para IPv6. La conexión directa solo funcionará si el ISP permite tráfico entrante y la PC es alcanzable (IPv4 pública con port-forwarding o IPv6 global con firewall correctamente configurado). CGNAT puede impedir la conexión directa.

Si no hay entrada directa, se necesita un relay/túnel. Cloudflare Quick Tunnel no es producción: el hostname cambia al reiniciarlo y no tiene SLA. Cloudflare Tunnel con hostname publicado estable requiere un dominio incorporado a Cloudflare. Por tanto, el proveedor DDNS no es una solución universal por sí solo.

La API administrativa local de App Manager (8787) no debe publicarse. Solo el gateway restringido (8788) se expone, con TLS obligatorio, autenticación por dispositivo, límites de tamaño, validación de licencias y reglas de firewall explícitas.

## Estado de esta entrega

Implementado en el servidor:
- migración SQLite del registro de operaciones;
- autorización de dispositivos contra el estado de la licencia/sucursal;
- push idempotente de operaciones;
- pull paginado por cursor;
- detección y conservación de cambios concurrentes;
- WebSocket de avisos `noise`.

Pendiente antes de declarar sincronización completa:
- cliente Dart reutilizable y reconexión en segundo plano/primer plano;
- integrar el adaptador de eShokFix con su SQLite real;
- definir resolución por tipo de entidad y consistencia de ventas/inventario;
- respaldos y restauración de la base de datos del negocio;
- agente Windows para Debloater;
- validar el transporte de producción (DDNS/IPv6 o relay) en conexiones de terceros;
- pruebas end-to-end con dos móviles y dos redes diferentes.
