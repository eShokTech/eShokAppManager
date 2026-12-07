# eShok App Manager 0.3.0: perfiles y capacidades de licencia

## Objetivo

App Manager mantiene la autoridad única de emisión, validación y administración de las licencias eShok. La versión 0.3.0 añade perfiles reutilizables y una clasificación explícita de cada licencia sin sustituir las claves ni las identidades ya activadas.

## Tres dimensiones independientes

- **Modalidad:** individual, multidispositivo, multisucursal o personalizada.
- **Límites:** número máximo de sucursales, dispositivos totales y dispositivos por sucursal.
- **Capacidades:** permisos y funciones habilitadas, identificadas por claves estables, por ejemplo `use`, `updates` y `lectura.sync`.

Una empresa con una sucursal y cuatro dispositivos se clasifica como multidispositivo. Una empresa con varias ubicaciones se clasifica como multisucursal. Ambas pueden compartir el transporte de Lectura eShok cuando la capacidad `lectura.sync` está habilitada.

## Perfiles iniciales

Los perfiles sembrados para eShokFix son plantillas comerciales para emisiones futuras:

| Perfil | Sucursales | Dispositivos totales | Dispositivos por sucursal | Capacidades iniciales |
|---|---:|---:|---:|---|
| Individual | 1 | 1 | 1 | use, updates |
| Multidispositivo | 1 | 4 | 4 | use, updates, lectura.sync |
| Multisucursal | 4 | 8 | 2 | use, updates, lectura.sync |

Los números son valores iniciales editables, no precios ni obligaciones comerciales. App Manager permite crear perfiles personalizados y cambiar los valores para próximas emisiones.

## Fotografía congelada por licencia

Al emitir una licencia a partir de un perfil, App Manager copia sus límites, permisos, modalidad y capacidades en `profile_snapshot_json`, y además conserva el identificador del perfil de origen.

Editar o deshabilitar una plantilla no modifica las licencias ya emitidas. Las nuevas condiciones de una licencia existente requieren una operación explícita de actualización de esa licencia; no se aplican indirectamente al cambiar una plantilla.

## Límite global de dispositivos

El máximo de dispositivos de una licencia es independiente de la capacidad combinada por sucursal. El servidor verifica ambos límites.

Las plazas reservadas incluyen:
- dispositivos autorizados y no revocados;
- solicitudes de acceso pendientes y no vencidas;
- invitaciones vigentes, no utilizadas y no revocadas.

Las reservas se contabilizan durante solicitudes, aprobación, creación de invitaciones y canje de invitaciones. Así se evita sobreasignar dispositivos por solicitudes simultáneas.

## Migración de licencias existentes

La migración de esquema v13 es aditiva. Para cada licencia antigua crea un perfil preservado y una fotografía con los límites y permisos que ya estaban guardados.

No regenera la clave comercial ni modifica el hash, la copia cifrada, el documento firmado existente, su firma, la identidad empresarial, las sucursales, los dispositivos, los tokens ni el registro de operaciones de Lectura. El límite total se inicializa con el valor antiguo de `max_activations`, que corresponde a la capacidad previamente emitida.

Las licencias eShokFix antiguas conservan `lectura.sync` cuando sus límites anteriores ya permitían más de un dispositivo/sucursal o cuando existe historial de operaciones Lectura. Las individuales sin ese historial no reciben el permiso de sincronización. El gateway de Lectura verifica esa capacidad al autorizar cada dispositivo, por lo que una licencia individual no puede subir, descargar ni escuchar operaciones. Los leases nuevos incluyen modalidad, límite global, perfil y capacidades, además de los campos heredados de sucursal y dispositivos. Los leases antiguos siguen siendo válidos hasta que el dispositivo realice la validación correspondiente.

## Compatibilidad y aplicación cliente

Los campos antiguos `branch_limit`, `devices_per_branch`, `max_activations` y `permissions` se mantienen como contrato de compatibilidad. La aplicación cliente puede adoptar gradualmente los nuevos campos firmados.

El servidor aplica los límites globales de dispositivos y sucursales y la capacidad `lectura.sync` en las rutas de sincronización. El bloqueo de módulos comerciales específicos (POS, inventario, órdenes y reportes, por ejemplo) en la interfaz de eShokFix requiere que el cliente móvil consuma las capacidades firmadas del lease; esa integración del cliente es una etapa posterior y no debe considerarse terminada por esta versión.

## Actualización

En una instalación existente, usar el actualizador de App Manager desde PowerShell elevado:

```powershell
.\scripts\actualizar_app_manager.ps1
```

El actualizador realiza un respaldo consistente de SQLite antes de que el servicio arranque con el esquema v13. No se debe borrar ni recrear la base de datos para obtener el nuevo modelo.
