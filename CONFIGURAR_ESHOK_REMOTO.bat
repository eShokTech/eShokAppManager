@echo off
setlocal
cd /d "%~dp0"
title eShok App Manager - Configurar acceso remoto permanente
set "SCRIPT=%~dp0scripts\configurar_eshok_remoto.ps1"
if not exist "%SCRIPT%" (
  echo ERROR: No se encontro el asistente de acceso remoto.
  pause
  exit /b 1
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "$arguments = '-NoLogo -NoProfile -ExecutionPolicy Bypass -File ""%SCRIPT%""'; Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -ArgumentList $arguments -Wait"
