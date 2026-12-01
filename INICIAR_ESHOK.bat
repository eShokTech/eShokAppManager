@echo off
setlocal
cd /d "%~dp0"
title eShok App Manager - Inicio rapido

set "LAUNCHER=%~dp0scripts\iniciar_eshok.ps1"
if not exist "%LAUNCHER%" (
    echo ERROR: No se encontro "%LAUNCHER%"
    echo Verifica que la carpeta scripts este completa.
    echo.
    pause
    exit /b 1
)

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%LAUNCHER%"
set "EXIT_CODE=%ERRORLEVEL%"

echo.
if not "%EXIT_CODE%"=="0" (
    echo El inicio termino con errores. Revisa el mensaje anterior.
) else (
    echo eShok App Manager esta listo.
)
echo.
pause
exit /b %EXIT_CODE%
