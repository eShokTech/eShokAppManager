# eShok App Manager

Plataforma central del ecosistema eShok, alojada íntegramente en la PC del administrador.

## Estado

- Fase 0: arquitectura y decisiones aprobadas.
- Fase 1: API local, SQLite, autenticación inicial, consola de escritorio y host de servicio Windows.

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

La contraseña se solicita de forma interactiva y debe tener al menos 12 caracteres.

## Ejecutar para desarrollo

```powershell
eshok-manager run
```

API local por defecto: `http://127.0.0.1:8787`.

Comprobar salud:

```powershell
Invoke-RestMethod http://127.0.0.1:8787/healthz
```

Consola gráfica:

```powershell
eshok-manager-desktop
```

La consola inicia/detiene el servidor en modo desarrollo. Para instalar el servicio Windows desde una terminal elevada:

```powershell
eshok-manager-service install --startup auto
eshok-manager-service start
```

Para detener o desinstalar:

```powershell
eshok-manager-service stop
eshok-manager-service remove
```

El servicio usa la misma configuración y base de datos. Cerrar la consola gráfica no detiene el servicio Windows.

## Configuración

Variables opcionales:
- `ESHOK_APP_MANAGER_DATA`: carpeta de datos.
- `ESHOK_APP_MANAGER_HOST`: host de escucha, por defecto `127.0.0.1`.
- `ESHOK_APP_MANAGER_PORT`: puerto, por defecto `8787`.
- `ESHOK_APP_MANAGER_TOKEN_TTL_HOURS`: vigencia de sesión, por defecto 12 horas.

**Seguridad:** no cambiar el host a `0.0.0.0` ni abrir firewall para LAN/Internet en esta versión. El acceso remoto se habilitará después de implementar TLS, MFA y endurecimiento de red.

## API inicial

- `GET /healthz`: salud del proceso.
- `POST /api/v1/auth/session`: iniciar sesión.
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
