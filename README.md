# eShok App Manager

Plataforma central del ecosistema eShok, alojada íntegramente en la PC del administrador.

## Estado

- Fase 0: arquitectura y decisiones aprobadas.
- Fase 1: API local, SQLite, autenticación por PIN y servicio Windows.
- Fase 2: consola de escritorio conectada al servicio Windows existente.
- Fase 3: autoridad local de licencias, firma Ed25519, activaciones y revocación.
- Fase 4: módulo visual de productos y licencias en la consola de escritorio.
- Fase 5: SDK Dart independiente para activar y validar licencias.
- Fase 6: licencias empresariales centralizadas en App Manager, con clave ESHK, sucursales, dispositivos, invitaciones de un solo uso y leases Ed25519 para eShokFix.
- Fase 7: consola unificada con Resumen, Licencias, Auditoría y Configuración, recuperación cifrada de claves, liberación, bloqueo y eliminación auditada.
- Fase 8 (base del servidor): Lectura eShok, registro durable de operaciones, sincronización paginada y avisos WebSocket entre dispositivos autorizados.
- Versión 0.3.2: emisión de licencias mediante ventana modal, tres modalidades comerciales predefinidas (eShok, eShok Empresarial y eShok Experience), configuración personalizada editable, permisos visuales en español, snapshots firmados y preservación de licencias heredadas.

## Requisitos

Windows 10/11 de 64 bits y Python 3.11 o superior. La instalación de pywin32 se realiza automáticamente en Windows.

## Instalar en Windows

~~~powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
eshok-manager init-db
eshok-manager create-owner --username admin
~~~

El PIN se solicita dos veces y debe contener exactamente 6 dígitos numéricos. Se almacena únicamente como hash Argon2id.

### Recuperar el acceso del propietario

Si olvidas el PIN, abre PowerShell **como administrador** en la PC servidor, activa el entorno virtual y ejecuta:

~~~powershell
cd C:\eShokAppManager
.\.venv\Scripts\Activate.ps1
eshok-manager reset-owner-pin --username admin
~~~

El sistema pedirá el nuevo PIN dos veces. La recuperación solo funciona localmente con permisos de administrador de Windows; no requiere Internet ni un servicio externo. Por seguridad, restablecer el PIN revoca todas las sesiones existentes. No borra la base de datos ni los datos del sistema.

Si actualizas desde la primera compilación de Fase 1 y ya habías creado una cuenta con contraseña, deberás ejecutar esta recuperación una vez para establecer tu nuevo PIN de seis dígitos. La migración conserva la cuenta y sus datos, pero no puede convertir una contraseña antigua en un PIN porque el hash no permite recuperar el texto original.

## Servicio Windows

Define primero la carpeta de datos que ya inicializaste y ejecuta la instalación desde una terminal elevada:

~~~powershell
$env:ESHOK_APP_MANAGER_DATA = "C:\ProgramData\eShok\AppManager"
eshok-manager-service --startup auto install
eshok-manager-service start
~~~

Al instalar o actualizar el servicio, eShok App Manager guarda la carpeta de datos seleccionada en la configuración propia del servicio de Windows. Así el proceso LocalSystem usa la misma base de datos aunque su entorno heredado no incluya cambios recientes de variables de máquina.

Para actualizar la configuración del servicio después de un cambio:

~~~powershell
$env:ESHOK_APP_MANAGER_DATA = "C:\ProgramData\eShok\AppManager"
eshok-manager-service --startup auto update
~~~

Para detener, iniciar o desinstalar:

~~~powershell
Stop-Service -Name eShokAppManager -Force
Start-Service -Name eShokAppManager
eshok-manager-service remove
~~~

También se pueden utilizar los comandos `eshok-manager-service stop` y `eshok-manager-service start`. Los comandos `stop` y `remove` no preparan ni copian DLL: esa preparación se reserva para instalar, actualizar o iniciar el host. Así no se intenta sobrescribir una DLL que Windows ya tiene cargada por un servicio en ejecución.

Comprueba el estado y la API:

~~~powershell
Get-Service -Name eShokAppManager
Invoke-RestMethod http://127.0.0.1:8787/healthz
~~~

El servicio utiliza la carpeta de datos guardada durante la instalación/actualización. Cerrar la consola gráfica no detiene el servicio Windows.

### Actualizar una instalación existente

Después de incorporar la versión aprobada en el repositorio local, abre PowerShell como administrador en la carpeta del repositorio y ejecuta:

~~~powershell
.\scripts\actualizar_app_manager.ps1
~~~

El actualizador comprueba la carpeta de datos registrada por el servicio, detiene App Manager, crea una copia SQLite consistente en `backups`, actualiza el código y dependencias, actualiza el servicio Windows y verifica la API local y el gateway Lectura en `127.0.0.1:8788/healthz`. Se cancela si no encuentra la base original o si el repositorio tiene cambios locales sin guardar. No ejecuta `init-db`, no crea propietario y no elimina licencias, dispositivos ni claves.

Para un repositorio que ya fue actualizado manualmente y no necesita descargar cambios de GitHub, puede utilizarse `-SkipGitPull`.

## Operación diaria sin ADB

El servicio `eShokAppManager` arranca automáticamente con Windows y mantiene el gateway local listo para Tailscale Funnel. Para uso remoto normal no necesitas abrir App Manager Desktop, ejecutar un BAT ni conectar el teléfono: cuando Tailscale Funnel está configurado, el teléfono usa directamente la URL HTTPS pública.

Para abrir el panel administrativo de la PC, puedes ejecutar `INICIAR_ESHOK.bat` o `eshok-manager-desktop`. El lanzador verifica el servicio y abre el panel, pero **omite ADB por defecto**. No necesita un teléfono conectado.

ADB queda como herramienta opcional de depuración local. Para habilitar únicamente esa función, ejecuta:

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\iniciar_eshok.ps1 -EnableAdbBridge
~~~

## Acceso remoto permanente sin ADB

La forma recomendada para pruebas remotas es **Tailscale Funnel**. Da a esta PC una dirección HTTPS estable `*.ts.net`, accesible desde cualquier red. El teléfono no necesita instalar Tailscale y no necesita USB, ADB, `adb reverse`, Quick Tunnel ni abrir puertos en el router.

### Configuración única

1. Instala Tailscale en la PC: https://tailscale.com/download/windows
2. Inicia sesión en Tailscale desde Windows y espera a que este equipo aparezca conectado.
3. En la consola de administración de Tailscale, habilita MagicDNS, certificados HTTPS y Funnel para esta PC si todavía no están habilitados.
4. Mantén iniciado el servicio `eShokAppManager` y abre `eshok-manager-desktop`.
5. Entra a **Configuración → Conexión remota sin ADB → Activar conexión remota**.
6. App Manager ejecuta `tailscale funnel --bg 8788`, comprueba el estado y guarda la dirección HTTPS pública. La URL queda copiada automáticamente.
7. En eShokFix Mobile, pega esa URL en **Activación empresarial → Conexión HTTPS de App Manager**, guarda la conexión y ya puedes activar, sincronizar y buscar actualizaciones.

Tailscale mantiene Funnel desde su propio servicio de Windows. Después de la configuración inicial no hay que abrir una consola, ejecutar un BAT ni conectar teléfonos por ADB. El servicio de eShok App Manager inicia el gateway restringido en `127.0.0.1:8788` cada vez que Windows arranca. Funnel solo publica ese gateway, nunca la API administrativa de `127.0.0.1:8787`.

### Qué queda publicado

El gateway público restringido expone salud, clave pública y desafío Ed25519, activación empresarial, invitaciones, incorporación, validación, Lectura push/pull/WebSocket y manifiesto/descarga del APK firmado. Para eShok App Manager Mobile añade un proxy HTTPS con allowlist de rutas administrativas: reenvía la sesión y operaciones permitidas a la API local, que vuelve a validar el token, rol y reglas de negocio. La API administrativa directa, el panel de escritorio, la base SQLite, shell, claves privadas y operaciones internas permanecen en loopback.

El teléfono solo guarda la URL HTTPS de App Manager y el token de autorización propio del dispositivo. Nunca recibe el token de Tailscale ni el token de lectura de GitHub. El token fine-grained de GitHub se guarda únicamente en la PC como variable de entorno de máquina `ESHOK_APP_MANAGER_GITHUB_TOKEN`, con permiso **Contents: Read-only** para `eShokTech/eShokFixMobile`; consulta la sección [Actualizaciones privadas de eShokFix Mobile](#actualizaciones-privadas-de-eshokfix-mobile) si falta configurarlo.

La PC debe permanecer encendida y conectada a Internet para que actúe como servidor central. Si Windows se apaga o pierde conexión, el gateway vuelve a estar disponible al restaurarse el servicio y la conexión de Tailscale.

**Licencia Tailscale:** Funnel está disponible técnicamente en los planes de Tailscale, pero el plan Personal gratuito está destinado a uso personal/no comercial. Para operar eShok como servicio comercial, verifica las condiciones del plan Tailscale aplicable antes de producción. El modo no requiere dominio propio ni abrir puertos del router.

### Compatibilidad heredada

Se conserva la integración anterior de Cloudflare Named Tunnel para instalaciones que ya la utilicen. Requiere un hostname/dominio configurado en Cloudflare, `cloudflared.exe` y un token de túnel; ya no es el camino recomendado para configurar una PC nueva. Los Quick Tunnels temporales no se usan como URL permanente.

## Consola de escritorio

Con el servicio Windows iniciado, abre una terminal en el entorno virtual y ejecuta:

~~~powershell
eshok-manager-desktop
~~~

La consola se conecta al servicio existente en http://127.0.0.1:8787. Permite iniciar sesión con el usuario y PIN del propietario y consultar el estado del servicio, la base SQLite, las cuentas registradas y las sesiones activas. La sesión se mantiene únicamente en memoria y se revoca al cerrar sesión.

**Importante:** la consola gráfica ya no inicia una segunda instancia de Uvicorn ni administra un servidor de desarrollo propio. El servicio Windows es el único servidor permanente. Si el servicio está detenido, inicia el servicio antes de abrir la consola.

Para desarrollo sin instalar el servicio, puedes iniciar la API en una terminal:

~~~powershell
eshok-manager run
~~~

En otra terminal, ejecuta eshok-manager-desktop. Ambos procesos deben usar el mismo entorno y configuración local.

## Autoridad de licencias (Fase 3)

La PC es la única autoridad que emite y firma licencias. La clave privada Ed25519 se cifra con Windows DPAPI en ámbito de máquina y su archivo/carpeta se protege mediante ACL NTFS para SYSTEM y Administradores. La clave privada no se guarda en SQLite ni se devuelve por la API. La clave pública se puede consultar en GET /api/v1/licensing/public-key.

Antes de emitir licencias, registra el producto desde una sesión administradora:

~~~http
POST /api/v1/products
Content-Type: application/json
Authorization: Bearer <sesion-administradora>

{
  "code": "eshokfix",
  "name": "eShokFix",
  "offline_grace_days": 7
}
~~~

Emite una licencia con POST /api/v1/licenses. El servidor devuelve un documento firmado y una **clave comercial `ESHK-XXXX-XXXX-XXXX-XXXX`**. Los 16 caracteres aleatorios usan el alfabeto Base32 `23456789ABCDEFGHJKLMNPQRSTUVWXYZ` (80 bits, sin I/O ni 0/1 ambiguos). La clave representa a la empresa completa. App Manager conserva un hash para validarla y una copia cifrada localmente con una llave protegida por Windows DPAPI para permitir su consulta posterior con el PIN administrativo. La API nunca devuelve la clave cifrada ni la revela sin reautenticación. Entrégala al cliente por un canal privado.

Los productos genéricos activan mediante POST /api/v1/licenses/activate, enviando `product_code`, `license_key` e identificador estable de instalación. eShokFix usa exclusivamente el flujo empresarial: POST /api/v1/licenses/activate-primary, POST /api/v1/licenses/invitations, POST /api/v1/licenses/join y POST /api/v1/licenses/verify. App Manager controla la empresa, las sucursales y los dispositivos; el teléfono no recibe ni necesita el UUID interno para activar. Para validar posteriormente se usa POST /api/v1/licenses/{license_id}/validate con el token de activación; ese UUID queda en el almacenamiento seguro del cliente y nunca se pide al usuario. La ruta anterior por UUID se conserva temporalmente para compatibilidad con SDKs y claves `EAM1-` ya emitidas.

Si una clave se expuso o debe entregarse de nuevo, la consola permite **Nueva clave** sobre una licencia existente. POST /api/v1/licenses/{license_id}/reissue-key rota el hash y muestra una clave nueva una sola vez. La clave anterior deja de autorizar nuevas activaciones, pero los dispositivos ya activados conservan sus tokens y siguen validando. Esto permite migrar licencias antiguas sin modificar sus UUID, documentos firmados, activaciones ni vencimientos.

La respuesta de activación/validación incluye un comprobante firmado que fija el momento de la última conexión y el límite de gracia offline. El cliente puede verificar el documento de licencia y el comprobante con Ed25519 sin conocer la clave privada. El valor inicial de gracia offline es de 7 días y se configura por producto entre 0 y 30 días.

Administración:

- GET /api/v1/products y POST /api/v1/products.
- GET /api/v1/licenses y POST /api/v1/licenses.
- GET /api/v1/licenses/{license_id}.
- POST /api/v1/licenses/{license_id}/renew.
- POST /api/v1/licenses/{license_id}/revoke.
- POST /api/v1/licenses/{license_id}/reissue-key (rotación de clave comercial de un solo uso).

La revocación se aplica al siguiente contacto online del cliente. Ningún sistema offline puede conocer una revocación que todavía no ha sincronizado. Si se pierde la clave privada registrada, el servicio se niega a crear otra automáticamente para evitar romper silenciosamente las firmas existentes.

## Administración visual de licencias (Fase 4)

La consola de escritorio usa una sola ventana principal con encabezado y menú lateral persistente: **Resumen**, **Licencias**, **Auditoría** y **Configuración**. Las secciones cambian en el área central sin abrir ventanas adicionales ni iniciar un segundo servidor.

**Resumen** muestra licencias disponibles, activadas y bloqueadas, productos activos y actividad reciente. Incluye accesos rápidos para generar una licencia o revisar todas las licencias.

**Licencias** conserva el módulo de productos y la administración de claves. La lista ofrece búsqueda por cliente, producto, estado, UUID, dispositivo y huella; filtros por disponibles, activadas, bloqueadas y vencidas; carga en lotes de 100 y vista de detalle. En el detalle se muestran empresa, dispositivo, huella, límites, vigencia, sucursales, equipos y auditoría de esa licencia. eShokFix se administra como empresa, sucursales y dispositivos; los productos genéricos conservan las activaciones tradicionales.

La emisión solicita confirmar la recepción del pago y permite guardar una nota de venta o referencia. La clave comercial aparece con formato ESHK-XXXX-XXXX-XXXX-XXXX, con opciones de copiar y ocultar. App Manager conserva el hash de validación y un ciphertext local; la llave de cifrado queda protegida por DPAPI de Windows. **Consultar número de serie** exige reintroducir el PIN administrativo y registra el acceso en Auditoría. Las licencias antiguas que fueron creadas antes de este resguardo no pueden reconstruirse; en ese caso la consola permite rotar la clave sin cambiar el UUID ni los dispositivos ya autorizados.

Las acciones **Liberar**, **Bloquear**, **Renovar** y **Eliminar bloqueada** conservan las reglas del panel anterior. Liberar un producto genérico desactiva sus vinculaciones actuales. En eShokFix la liberación se realiza sobre una sucursal secundaria o un dispositivo, y la sucursal principal queda protegida. Bloquear revoca la licencia y sus autorizaciones empresariales. Eliminar solo está permitido para licencias bloqueadas y conserva un evento de auditoría con ID y motivo.

**Auditoría** muestra emisiones, activaciones, consultas de clave, cambios, liberaciones, renovaciones, bloqueos y eliminaciones. **Configuración** permite comprobar la conexión local y cambiar el PIN de administrador; al cambiar el PIN las sesiones anteriores se revocan.

Los formularios y entradas de PIN o motivos permanecen dentro de la misma pantalla. Solo se usan avisos y confirmaciones puntuales como cuadros de diálogo.

## Cliente de licencias (Fase 5)

El SDK reutilizable vive en `clients/dart/eshok_license_client`. Es independiente de Flutter y de eShokFix; la autoridad y la clave privada permanecen en esta PC. Consulta [la guía de Fase 5](docs/PHASE-5-LICENSE-CLIENT.md). No integres el SDK en una aplicación hasta completar las pruebas contra la API local real. El servidor sigue limitado a loopback y no debe abrirse a LAN.

## Configuración

Variables opcionales:

- ESHOK_APP_MANAGER_DATA: carpeta de datos.
- ESHOK_APP_MANAGER_HOST: host de escucha, por defecto 127.0.0.1.
- ESHOK_APP_MANAGER_PORT: puerto, por defecto 8787.
- ESHOK_APP_MANAGER_TOKEN_TTL_HOURS: vigencia de sesión, por defecto 12 horas.

**Seguridad:** la consola administrativa y la API de propietario solo aceptan HTTP en loopback (localhost, 127.0.0.1 o ::1). No cambiar el host a 0.0.0.0 ni abrir el firewall. El gateway HTTPS remoto es una app separada y de superficie limitada; nunca monta las rutas administrativas. El token Cloudflare queda cifrado con DPAPI Machine. Tras cinco intentos de PIN incorrectos para una cuenta, el acceso administrativo se bloquea durante 15 minutos.

- POST /api/v1/licensing/challenge: demuestra posesión de la clave privada de firma para verificar la identidad del servidor.
- POST /api/v1/licenses/activate: activa mediante clave comercial y código de producto, sin UUID en la interfaz.

## API inicial

- GET /healthz: salud del proceso.
- POST /api/v1/auth/session: iniciar sesión con username y pin.
- GET /api/v1/auth/me: identidad autenticada.
- DELETE /api/v1/auth/session: cerrar sesión.
- GET /api/v1/server/status: estado autenticado.

## Pruebas

~~~powershell
python -m pytest -q
python -m ruff check src tests
~~~

## Documentación

- [Arquitectura](docs/PHASE-0-ARCHITECTURE.md)
- [Contratos API](docs/PROTOCOL-CONTRACTS.md)
- [Seguridad](docs/SECURITY-MODEL.md)
- [Licencias empresariales centralizadas](docs/PHASE-6-ENTERPRISE-LICENSES.md)
- [Consola administrativa unificada y recuperación de claves](docs/PHASE-7-ADMIN-PANEL-PARITY.md)
- [Decisiones](docs/DECISIONS.md)


## Actualizaciones privadas de eShokFix Mobile

App Manager sirve el manifiesto y el APK release firmado desde el gateway HTTPS remoto. El teléfono no recibe credenciales de GitHub y no necesita ADB.

El asistente \`CONFIGURAR_ESHOK_REMOTO.bat\` solicita una sola vez un token fine-grained de GitHub limitado al repositorio \`eShokTech/eShokFixMobile\`, con permiso **Contents: Read-only**. Ese token se cifra con Windows DPAPI Machine junto al token del túnel; el servicio lo descifra al arrancar. No guardes el token en código, archivos .env, scripts ni en eShokFix Mobile.

Con el túnel nombrado y el gateway activos, el teléfono consulta estas rutas desde cualquier red:

- \`GET /api/v1/apps/eshokfix/updates/latest\`
- \`GET /api/v1/apps/eshokfix/updates/latest/apk\`

El gateway usa el token de solo lectura para consultar la última publicación privada, valida el manifiesto y descarga el APK firmado a la carpeta de datos de App Manager. El teléfono verifica tamaño y formato de APK antes de abrir el instalador de Android. No se publica ningún token en el cliente.



## Administración desde eShok App Manager Mobile

La aplicación Android utiliza el gateway HTTPS publicado por Tailscale Funnel, nunca se conecta directamente al puerto administrativo local. Actualiza App Manager en la PC a una versión que incluya la ruta `/api/v1/mobile/admin/{path}` y reinicia el servicio Windows para habilitarla.

El gateway acepta únicamente rutas administrativas enumeradas (sesión, identidad, estado, productos, licencias, sucursales/dispositivos, solicitudes de registro, resumen y auditoría). Reenvía cada solicitud a `127.0.0.1:8787`; la API local sigue validando el bearer token, rol, PIN de reautenticación, reglas de negocio y auditoría. Las rutas de shell, SQLite, archivos, claves privadas y configuración del túnel no se publican. El proxy limita los cuerpos a 1 MiB y las solicitudes upstream tienen timeout.

En la app móvil introduce la URL HTTPS `*.ts.net`, usuario administrador y PIN. El PIN solo se usa para iniciar sesión o reautenticar una acción sensible; el token de sesión se cifra localmente con Android Keystore. Si cambias el PIN, se revocan las sesiones anteriores y debes iniciar sesión de nuevo.

El móvil y el panel de escritorio operan sobre la misma base SQLite del servidor. No existe una base de datos administrativa móvil ni una autoridad de licencias duplicada.


## Sitio web de eShok alojado por App Manager

eShok App Manager también sirve el sitio promocional del ecosistema eShok desde la misma PC, pero en un puerto HTTP independiente:

- API administrativa privada: `127.0.0.1:8787`.
- Gateway restringido para licencias/sincronización: `127.0.0.1:8788`.
- Sitio estático eShok: `0.0.0.0:8791` (solo contenido del directorio `DataDirectory\\website`).

El servidor web no comparte rutas, sesiones, base SQLite ni credenciales de App Manager. No se publica la API administrativa en el puerto 8791. El firewall crea una regla TCP 8791 limitada a `LocalSubnet` en cualquier perfil de red; sigue aceptando únicamente conexiones procedentes de la subred local. Desde otra PC conectada a la misma red se abre usando la IPv4 de la PC servidor:

```text
http://localhost:8791/
http://IP-DE-LA-PC:8791/
```

### Publicar o actualizar la página

El repositorio fuente del sitio es [eShokTech/WebeShok](https://github.com/eShokTech/WebeShok). En una PC donde App Manager ya esté instalado, abre PowerShell como administrador en el repositorio local de App Manager:

```powershell
.\\scripts\\actualizar_web_eshok.ps1
```

El script toma automáticamente el `DataDirectory` registrado para el servicio, descarga la rama `main` de WebeShok, despliega los archivos estáticos y conserva la carpeta `website\\downloads`. El actualizador normal de App Manager también ejecuta este despliegue después de actualizar el servicio. Durante el despliegue intenta copiar a `website\\downloads\\eShokFix.apk` la última compilación estable firmada usando el descargador ya integrado en App Manager; si el token no está disponible, conserva el APK anterior si existía.

### Instalar los archivos de descarga directa

Los instaladores no se guardan en el repositorio público del sitio. El APK de eShokFix se sincroniza automáticamente cuando el entorno tiene configurado el token de lectura. Para Debloater, copia el instalador oficial en:

```text
<DataDirectory>\\website\\downloads\\eShokFix.apk
<DataDirectory>\\website\\downloads\\eShokDebloater.exe
```

La página enlaza directamente a `/downloads/eShokFix.apk` y `/downloads/eShokDebloater.exe` en el mismo puerto 8791. No usa páginas de releases ni redirecciones a GitHub. Si un archivo todavía no existe, el botón de descarga informa que falta el instalador y no envía al visitante a otro sitio.

El puerto 8791 queda disponible para la red privada local. Esta configuración no lo publica automáticamente en Internet. Para usar un dominio público se debe configurar después un proxy/túnel o una publicación de dominio hacia este puerto, sin exponer los puertos 8787 ni 8788.
