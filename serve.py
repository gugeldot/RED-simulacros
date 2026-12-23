#!/usr/bin/env python3
"""Sirve el juego en local y guarda el progreso en progreso.json.

    python3 serve.py                 abre el navegador
    python3 serve.py --no-browser    solo el servidor

Si ya está en marcha, solo abre el navegador. Si otro programa ocupa el
puerto, usa el siguiente libre. Variables opcionales:
REGLAS_PORT (puerto, 8766) y REGLAS_PROG (fichero de progreso).
"""
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import urllib.request
import webbrowser

AQUI = os.path.dirname(os.path.abspath(__file__))
PUERTO = int(os.environ.get('REGLAS_PORT', 8766))
PROGRESO = os.environ.get('REGLAS_PROG', os.path.join(AQUI, 'progreso.json'))
# Identifica esta copia del juego, para no confundirla con otra
COPIA = hashlib.sha256((AQUI + PROGRESO).encode()).hexdigest()[:16]


class Juego(http.server.SimpleHTTPRequestHandler):
    # El registro de Windows puede asociar mal estas extensiones
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml',
    }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=AQUI, **kwargs)

    def end_headers(self):
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Reglas', COPIA)
        super().end_headers()

    def do_GET(self):
        if self.path.split('?')[0] != '/progreso.json':
            return super().do_GET()
        try:
            with open(PROGRESO, encoding='utf-8') as f:
                cuerpo = json.dumps(json.load(f)).encode()
        except FileNotFoundError:
            cuerpo = b'{}'
        except ValueError:
            return self.send_error(500)
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def do_PUT(self):
        if self.path != '/progreso.json':
            return self.send_error(404)
        try:
            datos = json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))))
            if not (isinstance(datos['niv'], dict) and isinstance(datos['rec'], dict)):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self.send_error(400)
        if os.path.exists(PROGRESO):
            shutil.copy(PROGRESO, PROGRESO + '.bak')
        with open(PROGRESO + '.tmp', 'w', encoding='utf-8') as f:
            json.dump(datos, f, ensure_ascii=False, indent=1)
        os.replace(PROGRESO + '.tmp', PROGRESO)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


class Servidor(http.server.ThreadingHTTPServer):
    daemon_threads = True
    # En Windows, reutilizar la dirección dejaría a dos programas en el mismo puerto
    allow_reuse_address = os.name != 'nt'


def abre_navegador(puerto):
    if '--no-browser' in sys.argv:
        return
    url = f'http://127.0.0.1:{puerto}/'
    librewolf = shutil.which('librewolf')
    if librewolf:
        subprocess.Popen([librewolf, url], start_new_session=True)
    else:
        webbrowser.open(url)


def es_esta_copia(puerto):
    try:
        sin_proxy = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with sin_proxy.open(f'http://127.0.0.1:{puerto}/', timeout=2) as r:
            return r.headers.get('X-Reglas') == COPIA
    except OSError:
        return False


def main():
    for puerto in range(PUERTO, PUERTO + 20):
        try:
            servidor = Servidor(('127.0.0.1', puerto), Juego)
        except OSError:
            if es_esta_copia(puerto):
                return abre_navegador(puerto)
            continue
        abre_navegador(puerto)
        try:
            servidor.serve_forever()
        except KeyboardInterrupt:
            pass
        return
    sys.exit('No hay ningún puerto libre.')


if __name__ == '__main__':
    main()
