[CmdletBinding()]
param(
    [string]$DataDirectory = ""
)

$ErrorActionPreference = "Stop"
$RepositoryArchive = "https://codeload.github.com/eShokTech/WebeShok/zip/refs/heads/main"
$WebsitePort = 8791
$FirewallRuleName = "eShok Website TCP 8791 - Private LAN"

function Write-Step {
    param([string]$Message)
    Write-Host "[eShok Website] $Message" -ForegroundColor Cyan
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Administrator)) {
    throw "Abre PowerShell como administrador para desplegar el sitio y configurar el firewall."
}

if ([string]::IsNullOrWhiteSpace($DataDirectory)) {
    $serviceParameters = "HKLM:\SYSTEM\CurrentControlSet\Services\eShokAppManager\Parameters"
    if (Test-Path -LiteralPath $serviceParameters) {
        $DataDirectory = [string](Get-ItemProperty -LiteralPath $serviceParameters -Name "DataDirectory" -ErrorAction Stop).DataDirectory
    }
}
if ([string]::IsNullOrWhiteSpace($DataDirectory)) {
    throw "No se pudo resolver la carpeta DataDirectory registrada por eShok App Manager."
}
if (-not [System.IO.Path]::IsPathRooted($DataDirectory)) {
    throw "DataDirectory debe ser una ruta absoluta."
}

$DataDirectory = [System.IO.Path]::GetFullPath($DataDirectory)
New-Item -ItemType Directory -Path $DataDirectory -Force | Out-Null
$WebsiteRoot = Join-Path $DataDirectory "website"
$WorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("eshok-website-" + [guid]::NewGuid().ToString("N"))
$ArchivePath = Join-Path $WorkRoot "website.zip"
$ExtractRoot = Join-Path $WorkRoot "extract"
$StageRoot = Join-Path $DataDirectory ("website.stage-" + [guid]::NewGuid().ToString("N"))
$PreviousRoot = Join-Path $DataDirectory "website.previous"

try {
    New-Item -ItemType Directory -Path $WorkRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $ExtractRoot -Force | Out-Null
    Write-Step "Descargando el sitio WebeShok desde su rama main."
    Invoke-WebRequest -Uri $RepositoryArchive -OutFile $ArchivePath -UseBasicParsing
    Expand-Archive -LiteralPath $ArchivePath -DestinationPath $ExtractRoot -Force

    $SourceRoot = Join-Path $ExtractRoot "WebeShok-main"
    if (-not (Test-Path -LiteralPath (Join-Path $SourceRoot "index.html") -PathType Leaf)) {
        throw "El repositorio WebeShok no contiene index.html en la raíz."
    }

    New-Item -ItemType Directory -Path $StageRoot -Force | Out-Null
    foreach ($name in @("index.html", "styles.css", "readability.css", "app.js", "site-config.js", "favicon.svg", "README.md")) {
        $sourceFile = Join-Path $SourceRoot $name
        if (-not (Test-Path -LiteralPath $sourceFile -PathType Leaf)) {
            throw "Falta el archivo requerido del sitio: $name"
        }
        Copy-Item -LiteralPath $sourceFile -Destination (Join-Path $StageRoot $name) -Force
    }

    $sourceAssets = Join-Path $SourceRoot "assets"
    if (-not (Test-Path -LiteralPath $sourceAssets -PathType Container)) {
        throw "No existe la carpeta assets del sitio."
    }
    Copy-Item -LiteralPath $sourceAssets -Destination (Join-Path $StageRoot "assets") -Recurse -Force

    # Keep installer files outside the source repository. Site refreshes must
    # never delete the APK/EXE already deployed by the operator.
    $existingDownloads = Join-Path $WebsiteRoot "downloads"
    if (Test-Path -LiteralPath $existingDownloads -PathType Container) {
        Copy-Item -LiteralPath $existingDownloads -Destination (Join-Path $StageRoot "downloads") -Recurse -Force
    } else {
        New-Item -ItemType Directory -Path (Join-Path $StageRoot "downloads") -Force | Out-Null
    }

    # Stage the current signed stable APK using App Manager's existing
    # release validation/download code. Visitors receive the local copy.
    $RepoRoot = Split-Path -Parent $PSScriptRoot
    $Python = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (Test-Path -LiteralPath $Python -PathType Leaf) {
        $apkDestination = Join-Path $StageRoot "downloads\eShokFix.apk"
        $previousPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = "Continue"
            & $Python -c "import sys; from pathlib import Path; from eshok_app_manager.config import Settings; from eshok_app_manager.app_updates import download_latest_mobile_apk; from eshok_app_manager.remote_access import read_remote_tunnel_configuration; settings = Settings.from_env(); token = settings.github_token or ''; remote = read_remote_tunnel_configuration() if not token else None; token = token or (remote.github_token if remote else ''); download_latest_mobile_apk(token, Path(sys.argv[1]))" $apkDestination
            $apkExitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousPreference
        }
        if ($apkExitCode -eq 0 -and (Test-Path -LiteralPath $apkDestination -PathType Leaf)) {
            Write-Step "APK estable firmado de eShokFix actualizado para descarga directa."
        } else {
            Write-Host "No se pudo actualizar el APK automáticamente. Se conservará el archivo anterior si existe; revisa el token de lectura de GitHub." -ForegroundColor Yellow
        }
    } else {
        Write-Host "No se encontró el entorno virtual de App Manager para descargar el APK. Se conservará el instalador existente si lo hay." -ForegroundColor Yellow
    }

    if (Test-Path -LiteralPath $PreviousRoot) {
        Remove-Item -LiteralPath $PreviousRoot -Recurse -Force
    }
    if (Test-Path -LiteralPath $WebsiteRoot) {
        Move-Item -LiteralPath $WebsiteRoot -Destination $PreviousRoot
    }
    try {
        Move-Item -LiteralPath $StageRoot -Destination $WebsiteRoot
    } catch {
        if (-not (Test-Path -LiteralPath $WebsiteRoot) -and (Test-Path -LiteralPath $PreviousRoot)) {
            Move-Item -LiteralPath $PreviousRoot -Destination $WebsiteRoot
        }
        throw
    }
    if (Test-Path -LiteralPath $PreviousRoot) {
        Remove-Item -LiteralPath $PreviousRoot -Recurse -Force
    }

    Write-Step "Sitio actualizado en: $WebsiteRoot"

    $existingRule = Get-NetFirewallRule -DisplayName $FirewallRuleName -ErrorAction SilentlyContinue
    if ($existingRule) {
        $existingRule | Remove-NetFirewallRule
    }
    New-NetFirewallRule -DisplayName $FirewallRuleName -Direction Inbound -Action Allow -Protocol TCP -LocalPort $WebsitePort -Profile Any -RemoteAddress LocalSubnet | Out-Null
    Write-Step "Puerto TCP $WebsitePort permitido únicamente desde subredes locales."

    Write-Host ""
    Write-Host "Sitio eShok publicado en esta PC:" -ForegroundColor Green
    Write-Host "  http://localhost:$WebsitePort/"
    $addresses = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.IPAddress -ne "127.0.0.1" -and
            $_.IPAddress -notlike "169.254.*" -and
            $_.AddressState -eq "Preferred"
        } |
        Select-Object -ExpandProperty IPAddress -Unique
    foreach ($address in $addresses) {
        Write-Host "  http://$($address):$WebsitePort/"
    }
    Write-Host ""
    Write-Host "Descargas directas esperadas:" -ForegroundColor Gray
    Write-Host "  $WebsiteRoot\downloads\eShokFix.apk"
    Write-Host "  $WebsiteRoot\downloads\eShokDebloater.exe"
    Write-Host "Coloca allí los instaladores oficiales para habilitar los botones de descarga." -ForegroundColor Yellow
} finally {
    if (Test-Path -LiteralPath $WorkRoot) {
        Remove-Item -LiteralPath $WorkRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $StageRoot) {
        Remove-Item -LiteralPath $StageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
