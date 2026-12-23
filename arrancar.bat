@echo off
title Juego Redes
cd /d "%~dp0"
set "PY="
py -3 -c "" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "" >nul 2>&1 && set "PY=python"
if not defined PY (
  echo Hace falta Python 3.8 o posterior: https://www.python.org/downloads/
  pause
  exit /b 1
)
echo Juego en marcha. Cierra esta ventana para pararlo.
%PY% serve.py %*
if errorlevel 1 pause
