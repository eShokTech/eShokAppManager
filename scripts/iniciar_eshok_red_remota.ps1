[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$SetupScript = Join-Path $RepoRoot "scripts\configurar_eshok_remoto.ps1"

Write-Host "El Quick Tunnel temporal fue retirado del flujo de producción." -ForegroundColor Yellow
Write-Host "Usa CONFIGURAR_ESHOK_REMOTO.bat para configurar el túnel HTTPS permanente." -ForegroundColor Cyan

if (-not (Test-Path -LiteralPath $SetupScript -PathType Leaf)) {
    throw "No se encontró el configurador persistente: $SetupScript"
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = '-NoLogo -NoProfile -ExecutionPolicy Bypass -File "' + $SetupScript + '"'
    Start-Process -FilePath (Join-Path $PSHOME "powershell.exe") -Verb RunAs -ArgumentList $arguments -Wait
    exit 0
}

& $SetupScript
