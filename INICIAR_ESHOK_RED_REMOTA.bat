@echo off
setlocal
cd /d "%~dp0"
title eShok App Manager - Prueba entre redes

set "SCRIPT=%~dp0scripts\iniciar_eshok_red_remota.ps1"
if not exist "%SCRIPT%" (
    echo ERROR: No se encontro "%SCRIPT%"
    echo Actualiza el repositorio y extrae todos los archivos nuevos.
    echo.
    pause
    exit /b 1
)

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"
echo.
pause
