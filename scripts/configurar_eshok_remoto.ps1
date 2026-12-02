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

$BaseUrl = $PublicUrl.TrimEnd("/")
$GatewayReady = $false
for ($Attempt = 1; $Attempt -le 30; $Attempt++) {
    try {
        $Health = Invoke-RestMethod -Uri "$BaseUrl/healthz" -TimeoutSec 5
        if ($Health.status -eq "ok" -and $Health.service -eq "eshok-public-license-gateway") {
            $GatewayReady = $true
            break
        }
    } catch {
        Start-Sleep -Seconds 2
    }
}
if (-not $GatewayReady) {
    throw "El servicio inició, pero el gateway HTTPS no respondió. Comprueba que el Public Hostname de Cloudflare apunte a http://127.0.0.1:8788 y que el túnel esté conectado."
}

try {
    $Manifest = Invoke-RestMethod -Uri "$BaseUrl/api/v1/apps/eshokfix/updates/latest" -TimeoutSec 25
} catch {
    throw "El gateway HTTPS responde, pero no pudo consultar el release privado de eShokFix. Comprueba el token GitHub Contents: Read-only guardado por el asistente. Detalle: $($_.Exception.Message)"
}
if ([int]$Manifest.version_code -le 0 -or [int64]$Manifest.asset_size -le 1024 -or -not $Manifest.download_url) {
    throw "El gateway respondió, pero el manifiesto de actualización está incompleto."
}

Write-Host ""
Write-Host "Conexión remota persistente verificada." -ForegroundColor Green
Write-Host "URL pública: $PublicUrl"
Write-Host "Gateway HTTPS: OK"
Write-Host "Actualización eShokFix: $($Manifest.version) (build $($Manifest.version_code))"
Write-Host "El servicio mantendrá el túnel activo en segundo plano; no necesitas ADB ni una ventana de túnel."
