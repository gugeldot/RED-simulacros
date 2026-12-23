#!/bin/sh
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null; then
  echo 'Hace falta Python 3.8 o posterior.' >&2
  exit 1
fi
exec python3 serve.py "$@"
