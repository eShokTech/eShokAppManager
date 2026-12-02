$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $RepoRoot ".venv\Scripts\python.exe"

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Administrator)) {
    throw "Ejecuta CONFIGURAR_ESHOK_REMOTO.bat como administrador."
}
if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) {
    throw "No existe .venv. Completa primero la instalación de App Manager."
}

$Cloudflared = Get-Command "cloudflared.exe" -ErrorAction SilentlyContinue
if (-not $Cloudflared) {
    throw "No se encontró cloudflared.exe. Instálalo con: winget install --id Cloudflare.cloudflared -e"
}

$DestinationDirectory = Join-Path $env:ProgramFiles "eShok\AppManager"
New-Item -ItemType Directory -Path $DestinationDirectory -Force | Out-Null
$Destination = Join-Path $DestinationDirectory "cloudflared.exe"
if (-not [string]::Equals($Cloudflared.Source, $Destination, [StringComparison]::OrdinalIgnoreCase)) {
    Copy-Item -LiteralPath $Cloudflared.Source -Destination $Destination -Force
}

Write-Host ""
Write-Host "En Cloudflare crea un Named Tunnel con Public Hostname HTTPS dirigido a http://127.0.0.1:8788." -ForegroundColor Cyan
Write-Host "Introduce el hostname público, no la URL de administración de Cloudflare." -ForegroundColor Cyan
$PublicUrl = Read-Host "URL HTTPS pública (ej. https://app-manager.tudominio.com)"

& $Python -m eshok_app_manager.cli configure-remote --public-url $PublicUrl --cloudflared-path $Destination
if ($LASTEXITCODE -ne 0) { throw "No se pudo guardar la configuración del túnel." }

$Service = Get-Service -Name "eShokAppManager" -ErrorAction Stop
if ($Service.Status -eq "Running") {
    Restart-Service -Name "eShokAppManager" -Force
} else {
    Start-Service -Name "eShokAppManager"
}
Start-Sleep -Seconds 3
$Service = Get-Service -Name "eShokAppManager"
if ($Service.Status -ne "Running") {
    throw "El servicio no quedó iniciado. Revisa el Visor de eventos de Windows."
}

Write-Host ""
Write-Host "Conexión remota persistente configurada." -ForegroundColor Green
Write-Host "URL pública: $PublicUrl"
Write-Host "El servicio mantendrá el túnel activo en segundo plano; no necesitas ADB ni una ventana de túnel."
