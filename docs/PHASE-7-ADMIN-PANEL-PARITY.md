# Fase 7: consola administrativa unificada

Esta fase incorpora en eShok App Manager el flujo administrativo del antiguo eShok Licensing Server. No recupera ni instala el servidor anterior: App Manager permanece como la única autoridad de emisión, validación, firma y auditoría.

## Navegación de una sola ventana

La consola mantiene un encabezado global y un menú lateral:

- **Resumen:** disponibles, activadas, bloqueadas, productos activos y actividad reciente.
- **Licencias:** búsqueda, filtros, carga por lotes de 100, emisión, detalle, liberar, bloquear, renovar y eliminar bloqueadas.
- **Auditoría:** operaciones globales y sus motivos.
- **Configuración:** conexión local y cambio del PIN administrativo.

No se abren ventanas independientes para formularios o captura de motivos. El PIN para consultar una clave y los motivos de liberación/eliminación se capturan dentro del panel. Los diálogos se reservan para confirmaciones y avisos.

## Emisión y datos comerciales

La emisión desde la consola exige marcar la confirmación de pago y aceptar la confirmación final. Se registra la cuenta administrativa, hora de confirmación y nota de venta opcional. La API rechaza emisiones administrativas si no llega explícitamente `payment_confirmed=true`.

Para eShokFix, una licencia representa a la empresa y contiene límites de sucursales y dispositivos por sucursal. Para otros productos se mantiene el límite tradicional de activaciones.

## Custodia de claves comerciales

La clave comercial mantiene su formato `ESHK-XXXX-XXXX-XXXX-XXXX`.

La base de datos conserva el hash de búsqueda/validación y una copia cifrada del serial. La llave Fernet del almacén local se protege con el mismo protector Windows DPAPI de ámbito máquina que se utiliza para la autoridad de firma, y vive en la carpeta local protegida `keys`. La clave privada Ed25519 sigue cifrada con DPAPI y protegida por ACL NTFS.

Consultar número de serie requiere que el administrador reintroduzca su PIN. Los intentos correctos y fallidos se registran en `license_events`. El serial no se devuelve en las listas ni en los detalles normales.

Las licencias emitidas antes de esta fase no tienen ciphertext; no existe forma segura de reconstruir su texto original desde el hash. La consola ofrece generar una nueva clave para esa misma licencia. La rotación invalida la clave anterior para nuevas activaciones, pero conserva el UUID, las activaciones y los tokens de los dispositivos ya autorizados.

**Copia de seguridad:** además de la base SQLite, conserva la carpeta `keys` dentro del directorio de datos de App Manager. Si se pierde la llave DPAPI de recuperación, no se podrán revelar las claves cifradas; si se pierde la llave de firma, App Manager se niega a crear una sustituta automáticamente.

## Ciclo de vida y reglas de seguridad

- **Liberar genérica:** desactiva las vinculaciones actuales y permite volver a activar la clave.
- **Liberar eShokFix:** se realiza sobre un dispositivo o sucursal secundaria; la sucursal primaria está protegida.
- **Bloquear:** revoca la licencia y sus autorizaciones empresariales. El cambio se aplica cuando los clientes vuelven a validar online.
- **Renovar:** actualiza vencimiento y vuelve a firmar el documento de licencia.
- **Eliminar bloqueada:** solo admite licencias ya revocadas. Elimina la estructura dependiente y conserva el evento de auditoría con ID anterior y motivo.

El panel no elimina licencias activas ni permite eliminar la sucursal primaria como una sucursal secundaria.

## Migración

La migración de base de datos es aditiva. La versión 5 incorpora ciphertext y metadatos de confirmación de pago/nota de venta; no borra licencias, activaciones, sucursales, dispositivos, invitaciones ni eventos anteriores. Las licencias antiguas quedan con ciphertext nulo hasta que se rote su clave.

## Validación

El pipeline debe completar:

~~~powershell
python -m pytest -q
python -m ruff check src tests
~~~

También ejecuta el análisis y las pruebas del SDK Dart. No publicar ni usar un nuevo release de App Manager mientras falle alguna de estas comprobaciones.
