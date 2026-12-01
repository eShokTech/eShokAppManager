[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$GatewayExe = Join-Path $RepoRoot ".venv\Scripts\eshok-manager-public-gateway.exe"
$CloudflaredCommand = Get-Command "cloudflared.exe" -ErrorAction SilentlyContinue
$CloudflaredPath = if ($CloudflaredCommand) { $CloudflaredCommand.Source } else { $null }
$LocalApi = "http://127.0.0.1:8787/healthz"
$GatewayHealthUrl = "http://127.0.0.1:8788/healthz"
$GatewayProcess = $null

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Status([string]$Message, [ConsoleColor]$Color = [ConsoleColor]::Gray) {
    Write-Host $Message -ForegroundColor $Color
}

try {
    Write-Status "============================================" Cyan
    Write-Status "   eShok App Manager | Prueba entre redes" Cyan
    Write-Status "============================================" Cyan

    if (-not (Test-Administrator)) {
        Write-Status "Se requieren permisos de administrador para leer la clave de firma protegida por Windows." Yellow
        $args = '-NoLogo -NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"'
        Start-Process -FilePath (Join-Path $PSHOME "powershell.exe") -Verb RunAs -ArgumentList $args
        exit 0
    }

    if (-not (Test-Path -LiteralPath $GatewayExe -PathType Leaf)) {
        $PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
        if (-not (Test-Path -LiteralPath $PythonExe -PathType Leaf)) {
            throw "No existe el entorno virtual en $PythonExe. Primero completa la instalación inicial de App Manager."
        }

        Write-Status "Actualizando el comando del gateway desde el código local (sin descargar dependencias)..." Yellow
        & $PythonExe -m pip install --editable $RepoRoot --no-deps
        if ($LASTEXITCODE -ne 0) {
            throw "No se pudo registrar el comando del gateway. Código de salida: $LASTEXITCODE"
        }
        if (-not (Test-Path -LiteralPath $GatewayExe -PathType Leaf)) {
            throw "La instalación editable terminó pero no generó $GatewayExe."
        }
    }
    if (-not $CloudflaredPath) {
        Write-Status "No encontré cloudflared. Instálalo con este comando y vuelve a abrir este archivo:" Yellow
        Write-Status "winget install --id Cloudflare.cloudflared -e" White
        throw "Falta Cloudflare Tunnel (cloudflared)."
    }

    try {
        $health = Invoke-RestMethod -Uri $LocalApi -TimeoutSec 3
        if ($health.status -ne "ok") { throw "Respuesta de salud inválida." }
    } catch {
        throw "El servicio principal de App Manager no responde en 127.0.0.1:8787. Ejecuta primero INICIAR_ESHOK.bat."
    }
    Write-Status "Autoridad local: OK." Green

    $existingGateway = Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 8788 -State Listen -ErrorAction SilentlyContinue
    if ($existingGateway) {
        throw "Ya hay un proceso escuchando en 127.0.0.1:8788. Cierra la prueba remota anterior antes de iniciar otra."
    }

    Write-Status "Iniciando gateway restringido (solo licencias, sin panel administrativo)..." Yellow
    $LogDirectory = Join-Path $env:LOCALAPPDATA "eShok\AppManager"
    New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
    $GatewayStdoutLog = Join-Path $LogDirectory "public-license-gateway.stdout.log"
    $GatewayStderrLog = Join-Path $LogDirectory "public-license-gateway.stderr.log"
    $GatewayProcess = Start-Process -FilePath $GatewayExe -WorkingDirectory $RepoRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput $GatewayStdoutLog -RedirectStandardError $GatewayStderrLog

    $ready = $false
    for ($attempt = 1; $attempt -le 30; $attempt++) {
        if ($GatewayProcess.HasExited) {
            throw "El gateway de licencias terminó inesperadamente. Comprueba que el servicio use la misma carpeta de datos."
        }
        try {
            $gatewayHealthResponse = Invoke-RestMethod -Uri $GatewayHealthUrl -TimeoutSec 2
            if ($gatewayHealthResponse.status -eq "ok" -and $gatewayHealthResponse.service -eq "eshok-public-license-gateway") {
                $ready = $true
                break
            }
        } catch {
            Start-Sleep -Seconds 1
        }
    }
    if (-not $ready) { throw "El gateway restringido no respondió en 127.0.0.1:8788." }
    Write-Status "Gateway limitado a activar/validar licencias: OK." Green
    Write-Status "Registro gateway stdout: $GatewayStdoutLog" DarkGray
    Write-Status "Registro gateway stderr: $GatewayStderrLog" DarkGray

    Write-Status "" Gray
    Write-Status "Abriendo túnel HTTPS temporal. Copia la URL https://....trycloudflare.com que aparecerá abajo." Cyan
    Write-Status "Pégala en eShokFix Mobile > Licenciamiento > Conexión de servidor y pulsa Verificar y guardar." Cyan
    Write-Status "Mantén esta ventana abierta durante la prueba. Cierra con Ctrl+C para apagar el túnel." Yellow
    Write-Status "" Gray

    & $CloudflaredPath tunnel --url http://127.0.0.1:8788
    if ($LASTEXITCODE -ne 0) {
        Write-Status "cloudflared terminó con código $LASTEXITCODE." Red
    }
} catch {
    Write-Status "ERROR: $($_.Exception.Message)" Red
} finally {
    if ($GatewayProcess -and -not $GatewayProcess.HasExited) {
        Stop-Process -Id $GatewayProcess.Id -Force -ErrorAction SilentlyContinue
        Write-Status "Gateway local detenido." DarkGray
    }
}
