# eShok App Manager

Plataforma central del ecosistema eShok, alojada íntegramente en la PC del administrador.

## Estado

- Fase 0: arquitectura y decisiones aprobadas.
- Fase 1: API local, SQLite, autenticación por PIN y servicio Windows.
- Fase 2: consola de escritorio conectada al servicio Windows existente.

## Requisitos

Windows 10/11 de 64 bits y Python 3.11 o superior. La instalación de pywin32 se realiza automáticamente en Windows.

## Instalar en Windows

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
eshok-manager init-db
eshok-manager create-owner --username admin
```

El PIN se solicita dos veces y debe contener exactamente 6 dígitos numéricos. Se almacena únicamente como hash Argon2id.

### Recuperar el acceso del propietario

Si olvidas el PIN, abre PowerShell **como administrador** en la PC servidor, activa el entorno virtual y ejecuta:

```powershell
cd C:\eShokAppManager
.\.venv\Scripts\Activate.ps1
eshok-manager reset-owner-pin --username admin
```

El sistema pedirá el nuevo PIN dos veces. La recuperación solo funciona localmente con permisos de administrador de Windows; no requiere Internet ni un servicio externo. Por seguridad, restablecer el PIN revoca todas las sesiones existentes. No borra la base de datos ni los datos del sistema.

Si actualizas desde la primera compilación de Fase 1 y ya habías creado una cuenta con contraseña, deberás ejecutar esta recuperación una vez para establecer tu nuevo PIN de seis dígitos. La migración conserva la cuenta y sus datos, pero no puede convertir una contraseña antigua en un PIN porque el hash no permite recuperar el texto original.

## Servicio Windows

Define primero la carpeta de datos que ya inicializaste y ejecuta la instalación desde una terminal elevada:

```powershell
$env:ESHOK_APP_MANAGER_DATA = "C:\ProgramData\eShok\AppManager"
eshok-manager-service --startup auto install
eshok-manager-service start
```

Al instalar o actualizar el servicio, eShok App Manager guarda la carpeta de datos seleccionada en la configuración propia del servicio de Windows. Así el proceso LocalSystem usa la misma base de datos aunque su entorno heredado no incluya cambios recientes de variables de máquina.

Para actualizar la configuración del servicio después de un cambio:

```powershell
$env:ESHOK_APP_MANAGER_DATA = "C:\ProgramData\eShok\AppManager"
eshok-manager-service --startup auto update
```

Para detener o desinstalar:

```powershell
eshok-manager-service stop
eshok-manager-service remove
```

El servicio utiliza la carpeta de datos guardada durante la instalación/actualización. Cerrar la consola gráfica no detiene el servicio Windows.

## Consola de escritorio

Con el servicio Windows iniciado, abre una terminal en el entorno virtual y ejecuta:

```powershell
eshok-manager-desktop
```

La consola se conecta al servicio existente en `http://127.0.0.1:8787`. Permite iniciar sesión con el usuario y PIN del propietario y consultar el estado del servicio, la base SQLite, las cuentas registradas y las sesiones activas. La sesión se mantiene únicamente en memoria y se revoca al cerrar sesión.

**Importante:** la consola gráfica ya no inicia una segunda instancia de Uvicorn ni administra un servidor de desarrollo propio. El servicio Windows es el único servidor permanente. Si el servicio está detenido, inicia el servicio antes de abrir la consola.

Para desarrollo sin instalar el servicio, puedes iniciar la API en una terminal:

```powershell
eshok-manager run
```

En otra terminal, ejecuta `eshok-manager-desktop`. Ambos procesos deben usar el mismo entorno y configuración local.

## Configuración

Variables opcionales:

- `ESHOK_APP_MANAGER_DATA`: carpeta de datos.
- `ESHOK_APP_MANAGER_HOST`: host de escucha, por defecto `127.0.0.1`.
- `ESHOK_APP_MANAGER_PORT`: puerto, por defecto `8787`.
- `ESHOK_APP_MANAGER_TOKEN_TTL_HOURS`: vigencia de sesión, por defecto 12 horas.

**Seguridad:** la consola de esta fase solo acepta HTTP en una dirección loopback (`localhost`, `127.0.0.1` o `::1`). La API rechaza hosts no locales. No cambiar el host a `0.0.0.0` ni abrir firewall para LAN/Internet en esta versión. El acceso remoto se habilitará después de implementar TLS, MFA y endurecimiento de red. Tras cinco intentos de PIN incorrectos para una cuenta, el acceso se bloquea durante 15 minutos.

## API inicial

- `GET /healthz`: salud del proceso.
- `POST /api/v1/auth/session`: iniciar sesión con `username` y `pin`.
- `GET /api/v1/auth/me`: identidad autenticada.
- `DELETE /api/v1/auth/session`: cerrar sesión.
- `GET /api/v1/server/status`: estado autenticado.

## Pruebas

```powershell
python -m pytest -q
python -m ruff check src tests
```

## Documentación

- [Arquitectura](docs/PHASE-0-ARCHITECTURE.md)
- [Contratos API](docs/PROTOCOL-CONTRACTS.md)
- [Seguridad](docs/SECURITY-MODEL.md)
- [Decisiones](docs/DECISIONS.md)
