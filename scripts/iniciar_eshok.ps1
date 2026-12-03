[CmdletBinding()]
param(
    [switch]$EnsureService,
    [switch]$EnableAdbBridge
)

$ErrorActionPreference = "Stop"

$ServiceName = "eShokAppManager"
$ApiBase = "http://127.0.0.1:8787"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DesktopExe = Join-Path $RepoRoot ".venv\Scripts\eshok-manager-desktop.exe"

$LogPath = $null
try {
    $LogDirectory = Join-Path $env:LOCALAPPDATA "eShok\AppManager"
    New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
    $LogPath = Join-Path $LogDirectory "launcher.log"
} catch {
    $LogPath = $null
}

function Write-Status {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ConsoleColor]$Color = [ConsoleColor]::Gray
    )
    Write-Host $Message -ForegroundColor $Color
    if ($script:LogPath) {
        try {
            $stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Add-Content -LiteralPath $script:LogPath -Value "[$stamp] $Message" -Encoding UTF8
        } catch {
            # Logging must never block startup.
        }
    }
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-ElevatedServiceSetup {
    $arguments = '-NoLogo -NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -EnsureService'
    $powershell = Join-Path $PSHOME "powershell.exe"
    $process = Start-Process -FilePath $powershell -Verb RunAs -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        throw "Windows no pudo preparar o iniciar el servicio. Codigo: $($process.ExitCode)"
    }
}

function Invoke-Adb {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )

    # ADB writes its first-start daemon banner to stderr even when startup
    # succeeds. With ErrorActionPreference=Stop, PowerShell can abort here.
    # Temporarily collect native stderr as ordinary output and judge success
    # exclusively by the process exit code.
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $nativeOutput = @(& $Executable @Arguments 2>&1)
        $nativeExitCode = $LASTEXITCODE
        return [pscustomobject]@{
            Output = $nativeOutput
            ExitCode = $nativeExitCode
        }
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
}

if ($EnsureService) {
    try {
        $service = Get-Service -Name $ServiceName -ErrorAction Stop
        Set-Service -Name $ServiceName -StartupType Automatic
        $service = Get-Service -Name $ServiceName

        if ($service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            Start-Service -Name $ServiceName
        } elseif ($service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Paused) {
            Resume-Service -Name $ServiceName
        } elseif ($service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
            $service.WaitForStatus(
                [System.ServiceProcess.ServiceControllerStatus]::Stopped,
                [TimeSpan]::FromSeconds(30)
            )
            Start-Service -Name $ServiceName
        }

        $service = Get-Service -Name $ServiceName
        $service.WaitForStatus(
            [System.ServiceProcess.ServiceControllerStatus]::Running,
            [TimeSpan]::FromSeconds(30)
        )
        exit 0
    } catch {
        Write-Host "No se pudo iniciar el servicio: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}

try {
    Write-Status "============================================" Cyan
    Write-Status "       eShok App Manager | Inicio rapido" Cyan
    Write-Status "============================================" Cyan
    Write-Status "[1/4] Comprobando el servicio de Windows..." Yellow

    if (-not (Test-Path -LiteralPath $DesktopExe -PathType Leaf)) {
        throw "No existe $DesktopExe. El entorno virtual o la instalacion editable no estan completos. Repara con: .\.venv\Scripts\python.exe -m pip install -e ."
    }

    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $service) {
        throw "No esta instalado el servicio '$ServiceName'. No voy a crear ni inicializar otra base de datos automaticamente. Revisa la seccion Servicio Windows del README."
    }

    $serviceInfo = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
    $needsSetup = (
        $service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running -or
        $serviceInfo.StartMode -ne "Auto"
    )

    if ($needsSetup) {
        if (Test-Administrator) {
            Set-Service -Name $ServiceName -StartupType Automatic
            $service = Get-Service -Name $ServiceName
            if ($service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                Start-Service -Name $ServiceName
            } elseif ($service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Paused) {
                Resume-Service -Name $ServiceName
            } elseif ($service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
                $service.WaitForStatus(
                    [System.ServiceProcess.ServiceControllerStatus]::Stopped,
                    [TimeSpan]::FromSeconds(30)
                )
                Start-Service -Name $ServiceName
            }
        } else {
            Write-Status "Se necesita permiso de administrador para iniciar el servicio o dejarlo en arranque automatico. Windows mostrara la confirmacion UAC." Yellow
            Invoke-ElevatedServiceSetup
        }
    }

    $service = Get-Service -Name $ServiceName
    $service.WaitForStatus(
        [System.ServiceProcess.ServiceControllerStatus]::Running,
        [TimeSpan]::FromSeconds(30)
    )
    Write-Status "Servicio Windows: en ejecucion." Green

    Write-Status "[2/4] Verificando la API local..." Yellow
    $healthOk = $false
    $health = $null
    for ($attempt = 1; $attempt -le 30; $attempt++) {
        try {
            $health = Invoke-RestMethod -Uri "$ApiBase/healthz" -Method Get -TimeoutSec 2
            if ($health.status -eq "ok" -and $health.service -eq "eshok-app-manager") {
                $healthOk = $true
                break
            }
        } catch {
            Start-Sleep -Seconds 1
        }
    }

    if (-not $healthOk) {
        throw "El servicio aparece iniciado, pero $ApiBase/healthz no respondio correctamente. Revisa el Visor de eventos de Windows, Registro de Windows > Aplicacion."
    }
    Write-Status "API local: OK en $ApiBase" Green

    if ($EnableAdbBridge) {
        Write-Status "[3/4] Conexion de dispositivos..." Yellow
        $adbCandidates = @()
        $adbCommand = Get-Command "adb.exe" -ErrorAction SilentlyContinue
        if ($adbCommand) {
            $adbCandidates += $adbCommand.Source
        }
        if ($env:ANDROID_SDK_ROOT) {
            $adbCandidates += (Join-Path $env:ANDROID_SDK_ROOT "platform-tools\adb.exe")
        }
        if ($env:ANDROID_HOME) {
            $adbCandidates += (Join-Path $env:ANDROID_HOME "platform-tools\adb.exe")
        }
        if ($env:LOCALAPPDATA) {
            $adbCandidates += (Join-Path $env:LOCALAPPDATA "Android\Sdk\platform-tools\adb.exe")
        }
    
        $adbPath = $null
        foreach ($candidate in ($adbCandidates | Select-Object -Unique)) {
            if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
                $adbPath = $candidate
                break
            }
        }
    
        if (-not $adbPath) {
            Write-Status "No encontre adb.exe. El servidor y el panel se iniciaran, pero la conexion USB no se configurara." Yellow
            Write-Status "Instala Android SDK Platform-Tools o agrega platform-tools al PATH." Yellow
        } else {
            $devicesResult = Invoke-Adb -Executable $adbPath -Arguments @("devices")
            $adbOutput = $devicesResult.Output
            if ($devicesResult.ExitCode -ne 0) {
                Write-Status "ADB esta instalado, pero no pudo consultar los dispositivos. Codigo: $($devicesResult.ExitCode)" Yellow
                foreach ($adbLine in $adbOutput) {
                    Write-Status ([string]$adbLine) DarkGray
                }
            } else {
                $onlineSerials = @()
                $unauthorized = @()
                foreach ($line in $adbOutput) {
                    $lineText = [string]$line
                    if ($lineText -match '^\s*(\S+)\s+device(?:\s|$)') {
                        $onlineSerials += $Matches[1]
                    } elseif ($lineText -match '^\s*(\S+)\s+unauthorized(?:\s|$)') {
                        $unauthorized += $Matches[1]
                    }
                }
    
                if ($onlineSerials.Count -eq 0) {
                    if ($unauthorized.Count -gt 0) {
                        Write-Status "El telefono aparece como no autorizado. Desbloquealo y acepta la huella RSA de depuracion USB." Yellow
                    } else {
                        Write-Status "No hay telefonos Android autorizados. Conecta el cable, activa Depuracion USB y vuelve a ejecutar este acceso directo." Yellow
                    }
                } else {
                    foreach ($serial in $onlineSerials) {
                        $reverseResult = Invoke-Adb -Executable $adbPath -Arguments @("-s", $serial, "reverse", "tcp:8787", "tcp:8787")
                        if ($reverseResult.ExitCode -eq 0) {
                            Write-Status "Tunel USB listo para $($serial): localhost:8787 -> PC:8787" Green
    
                            $mobilePackage = "com.eshokfix.mobile"
                            $packageResult = Invoke-Adb -Executable $adbPath -Arguments @("-s", $serial, "shell", "pm", "path", $mobilePackage)
                            $packageInfo = $packageResult.Output
                            $isInstalled = (
                                $packageResult.ExitCode -eq 0 -and
                                @($packageInfo | Where-Object { ([string]$_) -match '^package:' }).Count -gt 0
                            )
                            if ($isInstalled) {
                                $launchResult = Invoke-Adb -Executable $adbPath -Arguments @("-s", $serial, "shell", "monkey", "-p", $mobilePackage, "-c", "android.intent.category.LAUNCHER", "1")
                                if ($launchResult.ExitCode -eq 0) {
                                    Write-Status "eShokFix Mobile abierto en el telefono $($serial)." Green
                                } else {
                                    Write-Status "El tunel USB esta listo, pero no pude abrir eShokFix Mobile en $($serial)." Yellow
                                }
                            } else {
                                Write-Status "eShokFix Mobile no esta instalado en $($serial); instala el APK y vuelve a iniciar." Yellow
                            }
                        } else {
                            Write-Status "No se pudo crear el tunel USB para $serial." Yellow
                        }
                    }
                }
            }
        }
    
    
    } else {
        Write-Status "ADB omitido. La conexión remota funciona por HTTPS y no requiere USB." Green
        Write-Status "Para depuración local opcional, ejecuta este lanzador con -EnableAdbBridge." Gray
    }

    Write-Status "[4/4] Abriendo la consola de eShok..." Yellow
    $existingDesktop = Get-Process -Name "eshok-manager-desktop" -ErrorAction SilentlyContinue
    if ($existingDesktop) {
        Write-Status "La consola ya estaba abierta; no se duplico." Green
    } else {
        Start-Process -FilePath $DesktopExe -WorkingDirectory $RepoRoot
        Write-Status "Consola iniciada." Green
    }

    # A visual separator is not a status message, so write it directly.
    Write-Host ""
    Write-Status "LISTO. El servidor sigue ejecutandose como servicio de Windows." Green
    Write-Status "Log de este lanzador: $LogPath" Gray
    exit 0
} catch {
    Write-Status "ERROR: $($_.Exception.Message)" Red
    Write-Status "No se modificaron la base de datos ni las claves de firma." Yellow
    exit 1
}
