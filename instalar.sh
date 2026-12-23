#!/usr/bin/env bash
# Crea los accesos directos del juego en Linux.
#   ./instalar.sh                escritorio y menú de aplicaciones
#   ./instalar.sh --desinstalar  los quita (no borra el juego ni el progreso)
set -euo pipefail

aqui="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
menu="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
escritorio="$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")"
en_menu="$menu/juego-redes.desktop"
en_escritorio="$escritorio/Juego Redes.desktop"

case "${1:-}" in
  '') ;;
  --desinstalar)
    rm -f -- "$en_menu" "$en_escritorio"
    echo 'Accesos directos quitados.'
    exit 0 ;;
  *)
    echo "Uso: $0 [--desinstalar]" >&2
    exit 2 ;;
esac

if ! python="$(command -v python3)" || ! "$python" -c 'import sys; sys.exit(sys.version_info < (3, 8))'; then
  echo 'Hace falta Python 3.8 o posterior. Instálalo con tu gestor de paquetes:' >&2
  echo '  Debian/Ubuntu: sudo apt install python3' >&2
  echo '  Fedora:        sudo dnf install python3' >&2
  echo '  Arch:          sudo pacman -S python' >&2
  exit 1
fi

# Escapa una ruta para ir entre comillas en Exec
escapa() { printf '%s' "$1" | sed -e 's/[\\"`$]/\\\\&/g' -e 's/%/%%/g'; }

lanzador() {
  cat <<FIN
[Desktop Entry]
Type=Application
Name=Juego Redes
Comment=Practica iptables, Snort y Squid
Comment[en]=Practise iptables, Snort and Squid
Exec="$(escapa "$python")" "$(escapa "$aqui/serve.py")"
Icon=$aqui/icono.svg
Terminal=false
Categories=Education;
FIN
}

mkdir -p "$menu"
lanzador > "$en_menu"
if [ -d "$escritorio" ] && [ "$escritorio" != "$HOME" ]; then
  lanzador > "$en_escritorio"
  chmod +x "$en_escritorio"
  # GNOME pide marcar el acceso como de confianza
  gio set "$en_escritorio" metadata::trusted true 2>/dev/null || true
fi
echo 'Listo. Abre «Juego Redes» desde el escritorio o el menú.'
