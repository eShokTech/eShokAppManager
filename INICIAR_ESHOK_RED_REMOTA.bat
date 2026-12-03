@echo off
setlocal
cd /d "%~dp0"
title eShok App Manager - Acceso remoto permanente
echo El Quick Tunnel temporal fue retirado del flujo de produccion.
echo Se abrira el asistente para configurar la conexion HTTPS permanente.
echo Esta configuracion se realiza una sola vez y no requiere ADB.
echo.
call "%~dp0CONFIGURAR_ESHOK_REMOTO.bat"
