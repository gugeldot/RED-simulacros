@echo off
rem Doble clic para instalar. Para quitar los accesos: instalar.bat desinstalar
setlocal
set "OPCION="
if /i "%~1"=="desinstalar" set "OPCION=-Desinstalar"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0instalar.ps1" %OPCION%
set "RESULTADO=%ERRORLEVEL%"
pause
exit /b %RESULTADO%
