[CmdletBinding()]
param(
    [switch]$SkipGitPull
)

$ErrorActionPreference = "Stop"
$ServiceName = "eShokAppManager"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$ServiceExe = Join-Path $RepoRoot ".venv\Scripts\eshok-manager-service.exe"
$ServiceParameters = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\Parameters"

function Write-Step {
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Host "[eShok App Manager] $Message" -ForegroundColor Cyan
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Description
    )
    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Description terminó con código $LASTEXITCODE."
    }
}

function Wait-ForHealth {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$Service,
        [int]$Attempts = 30
    )
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            $response = Invoke-RestMethod -Uri $Uri -Method Get -TimeoutSec 3
            if ($response.status -eq "ok" -and $response.service -eq $Service) {
                return $response
            }
        } catch {
            Start-Sleep -Seconds 1
        }
    }
    throw "No respondió correctamente $Uri después de $Attempts intentos."
}

if (-not (Test-Administrator)) {
    throw "Abre PowerShell como administrador y vuelve a ejecutar este script."
}
if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) {
    throw "No existe el Python del entorno virtual: $Python. No se modificó el servicio."
}
if (-not (Test-Path -LiteralPath $ServiceExe -PathType Leaf)) {
    throw "No existe eshok-manager-service.exe. Repara la instalación editable antes de actualizar."
}
if (-not (Test-Path -LiteralPath $ServiceParameters)) {
    throw "No se encontró la configuración del servicio Windows. No se buscará ni creará otra base de datos."
}

$service = Get-Service -Name $ServiceName -ErrorAction Stop
$dataDirectory = [string](Get-ItemProperty -LiteralPath $ServiceParameters -Name "DataDirectory" -ErrorAction Stop).DataDirectory
if ([string]::IsNullOrWhiteSpace($dataDirectory)) {
    throw "El servicio no tiene DataDirectory. Se cancela para evitar inicializar una base alternativa."
}
$databasePath = Join-Path $dataDirectory "data\app-manager.sqlite3"
if (-not (Test-Path -LiteralPath $databasePath -PathType Leaf)) {
    throw "No existe la base de datos registrada del servidor: $databasePath. No se creará una nueva."
}

if (-not $SkipGitPull) {
    $git = Get-Command git.exe -ErrorAction SilentlyContinue
    if (-not $git) {
        throw "Git no está instalado. Usa -SkipGitPull solo si ya descargaste la versión aprobada en esta carpeta."
    }
    $status = @(& $git.Source -C $RepoRoot status --porcelain)
    if ($LASTEXITCODE -ne 0) {
        throw "No se pudo comprobar el estado del repositorio."
    }
    if ($status.Count -gt 0) {
        throw "Hay cambios locales sin guardar. No se sobrescribirán. Guarda los cambios o usa una copia limpia del repositorio."
    }
}

Write-Step "Carpeta de datos confirmada: $dataDirectory"
Write-Step "Deteniendo el servicio para actualizar sin archivos SQLite abiertos."
if ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
    Stop-Service -Name $ServiceName -Force
    (Get-Service -Name $ServiceName).WaitForStatus(
        [System.ServiceProcess.ServiceControllerStatus]::Stopped,
        [TimeSpan]::FromSeconds(45)
    )
}

try {
    $backupDirectory = Join-Path $dataDirectory "backups"
    New-Item -ItemType Directory -Path $backupDirectory -Force | Out-Null
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $backupPath = Join-Path $backupDirectory "app-manager-$stamp.sqlite3"
    Write-Step "Creando copia consistente de la base antes de migrar."
    Invoke-Native -FilePath $Python -Arguments @(
        "-c",
        "import sqlite3,sys; source=sqlite3.connect(sys.argv[1]); target=sqlite3.connect(sys.argv[2]); source.backup(target); target.close(); source.close()",
        $databasePath,
        $backupPath
    ) -Description "Copia de seguridad SQLite"
    if (-not (Test-Path -LiteralPath $backupPath -PathType Leaf)) {
        throw "No se creó la copia de seguridad SQLite."
    }

    if (-not $SkipGitPull) {
        Write-Step "Actualizando el repositorio desde main."
        Invoke-Native -FilePath $git.Source -Arguments @("-C", $RepoRoot, "fetch", "origin") -Description "git fetch"
        Invoke-Native -FilePath $git.Source -Arguments @("-C", $RepoRoot, "switch", "main") -Description "git switch main"
        Invoke-Native -FilePath $git.Source -Arguments @("-C", $RepoRoot, "pull", "--ff-only", "origin", "main") -Description "git pull"
    }

    Write-Step "Instalando la versión de App Manager en el entorno virtual."
    Invoke-Native -FilePath $Python -Arguments @("-m", "pip", "install", "-e", ".[dev]") -Description "Instalación de dependencias"

    $env:ESHOK_APP_MANAGER_DATA = $dataDirectory
    Write-Step "Actualizando el registro del servicio con la misma carpeta de datos."
    Invoke-Native -FilePath $ServiceExe -Arguments @("--startup", "auto", "update") -Description "Actualización del servicio Windows"

    Write-Step "Iniciando el servicio actualizado."
    Start-Service -Name $ServiceName
    (Get-Service -Name $ServiceName).WaitForStatus(
        [System.ServiceProcess.ServiceControllerStatus]::Running,
        [TimeSpan]::FromSeconds(45)
    )

    Write-Step "Comprobando API local y gateway público restringido."
    $localHealth = Wait-ForHealth -Uri "http://127.0.0.1:8787/healthz" -Service "eshok-app-manager"
    $gatewayHealth = Wait-ForHealth -Uri "http://127.0.0.1:8788/healthz" -Service "eshok-public-license-gateway"
    if ($gatewayHealth.lectura.status -ne "ready") {
        throw "El gateway inició, pero Lectura no reporta estado ready."
    }

    $websiteScript = Join-Path $PSScriptRoot "actualizar_web_eshok.ps1"
    if (Test-Path -LiteralPath $websiteScript -PathType Leaf) {
        try {
            Write-Step "Sincronizando WebeShok y publicándolo en el puerto 8790."
            & $websiteScript -DataDirectory $dataDirectory
            $websiteResponse = Invoke-WebRequest -Uri "http://127.0.0.1:8790/" -Method Get -TimeoutSec 8 -UseBasicParsing
            if ($websiteResponse.StatusCode -ne 200) {
                throw "El puerto 8790 respondió con HTTP $($websiteResponse.StatusCode)."
            }
            Write-Step "Sitio eShok atendiendo correctamente en http://localhost:8790/."
        } catch {
            Write-Host "El servicio principal está activo, pero el sitio WebeShok no quedó disponible: $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Host "Puedes volver a desplegarlo con .\scripts\actualizar_web_eshok.ps1" -ForegroundColor Yellow
        }
    }

    $version = & $Python -c "from eshok_app_manager import __version__; print(__version__)"
    if ($LASTEXITCODE -ne 0) {
        throw "No se pudo consultar la versión instalada."
    }
    Write-Host ""
    Write-Host "Actualización completada." -ForegroundColor Green
    Write-Host "Versión: $version"
    Write-Host "Lectura: $($gatewayHealth.lectura.status)"
    Write-Host "Operaciones conservadas: $($gatewayHealth.lectura.operations)"
    Write-Host "Dispositivos autorizados: $($gatewayHealth.lectura.authorized_devices)"
    Write-Host "Copia de seguridad: $backupPath"
} catch {
    Write-Host "La actualización no terminó: $($_.Exception.Message)" -ForegroundColor Red
    if ($backupPath) {
        Write-Host "Copia de seguridad SQLite: $backupPath" -ForegroundColor Yellow
    }
    try {
        $currentService = Get-Service -Name $ServiceName -ErrorAction Stop
        if ($currentService.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
            Write-Host "Intentando dejar el servicio anterior disponible..." -ForegroundColor Yellow
            Start-Service -Name $ServiceName
            (Get-Service -Name $ServiceName).WaitForStatus(
                [System.ServiceProcess.ServiceControllerStatus]::Running,
                [TimeSpan]::FromSeconds(30)
            )
        }
    } catch {
        Write-Host "El servicio no pudo reiniciarse automáticamente: $($_.Exception.Message)" -ForegroundColor Red
    }
    Write-Host "La base original y las claves no se borraron." -ForegroundColor Yellow
    throw
}
