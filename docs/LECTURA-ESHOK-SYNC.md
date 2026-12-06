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

El servidor conserva el conflicto en el registro append-only y lo expone al monitor administrativo. App Manager no elige automáticamente qué versión comercial debe ganar. El cliente debe presentar/resolver los conflictos según el tipo de dato. Las ventas y los movimientos de inventario deben ser operaciones inmutables; nunca se deben resolver sobrescribiendo el saldo total de existencias.

## Responsabilidades

- App Manager: licencias, autorización, transporte, secuencias y registro durable de operaciones.
- Lectura eShok: contrato compartido y avisos de disponibilidad de cambios.
- Adaptador eShokFix: artículos, servicios, clientes, tickets, pagos, inventario, precios y respaldos de su base local.
- Adaptador Debloater: comandos y estados de agentes Windows, con entidades propias.
- Aplicaciones cliente: cola local, reintentos, cursor, deduplicación y presentación de conflictos.

No se comparte el archivo SQLite del teléfono ni se permite que App Manager interprete directamente las tablas privadas de cada aplicación. Cada aplicación conserva una base local y traduce sus cambios al contrato.

## Red y nombres gratuitos

El servicio puede usar un hostname DDNS gratuito integrado en el instalador. Dynu ofrece hostnames/subdominios gratuitos y actualización de IP; dynv6 ofrece hostnames dinámicos, especialmente para IPv6. undefined

## Estado del servidor App Manager

Implementado en el servidor:
- migración SQLite durable del registro de operaciones;
- autorización por token de activación + instalación, con comprobación de licencia y sucursal;
- recepción idempotente mediante `POST /api/v1/lectura/operations`;
- descarga paginada mediante `POST /api/v1/lectura/changes`;
- cursores monotónicos reconocidos por dispositivo: el cursor enviado en la siguiente petición confirma el lote que el cliente ya aplicó localmente;
- marcas de último envío y última descarga por dispositivo;
- estado autenticado `POST /api/v1/lectura/status` con cursor del servidor, cursor reconocido y cantidad de cambios pendientes;
- detección y conservación de cambios concurrentes;
- avisos WebSocket `noise` al registrar una operación;
- monitor administrativo local, protegido por sesión de administrador, con operaciones, sucursales, dispositivos, cursores, pendientes y conflictos;
- listado administrativo de operaciones sin incluir payload por defecto; el payload completo requiere solicitarlo explícitamente.

El monitor permite distinguir:
- **No recibido:** la operación no aparece en el registro durable de App Manager.
- **Recibido:** la operación tiene una secuencia en `lectura_operations`.
- **Pendiente de recoger:** la secuencia supera el cursor reconocido por el dispositivo de destino.
- **Reconocido:** el dispositivo vuelve a consultar cambios con el cursor que ya aplicó localmente.

El WebSocket no transporta los datos comerciales: solo despierta al cliente. El contenido se entrega por el endpoint paginado de cambios. La sincronización de extremo a extremo sigue dependiendo de los adaptadores y de las pruebas reales con los móviles autorizados.
