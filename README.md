# Reglas

Juego para aprender a leer y escribir reglas de **iptables**, **Snort** y **Squid**, con un bloque de protocolos (Wi-Fi, IPsec y TLS). En español e inglés.

[English](README.en.md)

![Inicio](docs/inicio.png)

## Empezar

Hace falta [Python](https://www.python.org/downloads/) 3.8 o posterior y un navegador. Descarga o clona el repositorio en su carpeta definitiva y crea los accesos directos:

**Linux**

```
./instalar.sh
```

**Windows**: doble clic en `instalar.bat`.

Queda un acceso «Juego Redes» en el escritorio y en el menú. Si mueves la carpeta, vuelve a instalar.

Para quitar los accesos: `./instalar.sh --desinstalar` o `instalar.bat desinstalar`. El juego y el progreso no se borran.

Sin instalar: `python3 serve.py` (en Windows, `py serve.py`).

## Modos

| Modo | Qué se hace |
|---|---|
| Preguntas | Teoría y test |
| Leer | Elegir qué hace una regla |
| Piezas | Montar la regla |
| Con trampas | Lo mismo, con piezas que sobran |
| Caza el fallo | Encontrar la pieza equivocada |
| A mano | Escribirla |
| Contrarreloj | 90 segundos |
| Simulacro | 10 preguntas y 3 reglas, sin pistas |
| Recuperación | Lo fallado vuelve ese día y, según se acierta, a los 1, 3 y 7 días |

Cada nivel se aprueba con un 5. Idioma, sonido, animaciones y niveles abiertos se cambian en Ajustes.

![Un reto](docs/reto.png)

## El corrector

Compara significado, no texto: acepta las condiciones en otro orden, `-m state` o `-m conntrack`, `22` o `ssh`. Si algo falla, dice qué revisar sin dar la respuesta.

| | Cada fallo | Tres o más |
|---|---|---|
| iptables | −0,25 (−0,5 en la cadena) | 0 |
| Snort | −0,75 sobre 2,5 | 0 |
| Squid y protocolos | −0,25 | 0 |

No ejecuta las reglas ni toca el cortafuegos del equipo. La sintaxis es la de Snort 2.9.

## Progreso

Se guarda en `progreso.json`, que no se sube al repositorio. En un hosting estático se guarda en el navegador.

## Código

```
index.html
serve.py            servidor local
instalar.sh         accesos directos en Linux
instalar.bat, .ps1  accesos directos en Windows
css/estilo.css
js/retos.js         retos de iptables, Snort y Squid
js/conceptos.js     teoría, preguntas y protocolos
js/i18n.js          inglés
js/corrector.js     análisis, corrección y nota
js/efectos.js       sonidos y animaciones
js/estado.js        niveles y progreso
js/pantallas.js     inicio, programas y ajustes
js/partida.js       desarrollo de una partida
tests/test.js
```

Sin dependencias. Las pruebas usan Node:

```
npm test
```

Para añadir un reto: escríbelo en `js/retos.js` y su traducción, con el mismo `id`, en `js/i18n.js`. Las pruebas avisan si falta algo.
