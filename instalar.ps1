# Crea los accesos directos del juego en Windows. Lo ejecuta instalar.bat.
param([switch]$Desinstalar)
$ErrorActionPreference = 'Stop'

$aqui = $PSScriptRoot
$accesos = @(
    (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Juego Redes.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Programs')) 'Juego Redes.lnk')
)

if ($Desinstalar) {
    $accesos | Where-Object { Test-Path -LiteralPath $_ } | Remove-Item
    Write-Host 'Accesos directos quitados.'
    exit 0
}

# Devuelve la ruta de Python 3.8+. Ejecutarlo descarta el alias vacío de la Microsoft Store.
function Find-Python {
    $codigo = 'import sys; print(sys.executable if sys.version_info >= (3, 8) else str())'
    foreach ($orden in @(@('py', '-3'), @('python'), @('python3'))) {
        if (-not (Get-Command $orden[0] -ErrorAction SilentlyContinue)) { continue }
        $previos = @($orden | Select-Object -Skip 1)
        try { $ruta = & $orden[0] @previos -c $codigo 2>$null | Select-Object -First 1 } catch { continue }
        if ($ruta -and (Test-Path -LiteralPath $ruta)) { return $ruta }
    }
}

$python = Find-Python
if (-not $python) {
    Write-Host 'Hace falta Python 3.8 o posterior.'
    Write-Host 'Instálalo desde https://www.python.org/downloads/ o con:'
    Write-Host '  winget install Python.Python.3.13'
    Write-Host 'Después, vuelve a ejecutar instalar.bat.'
    exit 1
}

# pythonw no abre ventana de consola
$sinConsola = Join-Path (Split-Path -Parent $python) 'pythonw.exe'
if (Test-Path -LiteralPath $sinConsola) { $python = $sinConsola }

$shell = New-Object -ComObject WScript.Shell
foreach ($ruta in $accesos) {
    $acceso = $shell.CreateShortcut($ruta)
    $acceso.TargetPath = $python
    $acceso.Arguments = '"' + (Join-Path $aqui 'serve.py') + '"'
    $acceso.WorkingDirectory = $aqui
    $acceso.IconLocation = (Join-Path $aqui 'icono.ico') + ',0'
    $acceso.Description = 'Practica iptables, Snort y Squid'
    $acceso.Save()
}
Write-Host 'Listo. Abre "Juego Redes" desde el escritorio o el menú Inicio.'
