# Reglas

Juego para aprender a leer y escribir reglas de **iptables**, **Snort** y **Squid**, con bloques de protocolos (Wi-Fi, IPsec y TLS) y criptografía (cifrado, AES, hash, Diffie-Hellman, RSA y firma). En español e inglés.

[English](README.en.md)

![Inicio](docs/inicio.png)

## Empezar

Hace falta [Python](https://www.python.org/downloads/) 3.8 o posterior y un navegador. No hay nada que instalar.

- **Linux**: `./arrancar.sh`
- **Windows**: doble clic en `arrancar.bat`

El juego se abre en el navegador. Para pararlo, cierra la terminal.

## Modos

| Modo | Qué se hace |
|---|---|
| Test | Preguntas con opciones y elegir qué hace una regla |
| Práctica | En Fácil, montar la regla o el proceso con piezas, y alguna sobra. Desde Media, escribir la regla, la respuesta o la cuenta |
| Caza el fallo | Encontrar la pieza equivocada |
| Simulacro | 10 preguntas y 3 reglas, sin pistas |
| Recuperación | Lo fallado vuelve ese día y, según se acierta, a los 1, 3 y 7 días |

Protocolos y criptografía tienen tres dificultades (Fácil, Media y Examen); iptables, Snort y Squid, dos (Fácil y Media), porque en un examen solo se piden reglas sencillas. Son más de 8 500 preguntas distintas. Una partida son 10, y salen primero las que menos has visto.

Todas las partidas quedan guardadas con su nota. Se pueden revisar, repetir con las mismas preguntas o continuar si se dejaron a medias. Se aprueba con un 5.

![Partidas](docs/partidas.png)

Idioma, sonido y animaciones se cambian en Ajustes.

![Un reto](docs/reto.png)

## El corrector

Compara significado, no texto: acepta las condiciones en otro orden, `-m state` o `-m conntrack`, `22` o `ssh`. Si algo falla, dice qué revisar sin dar la respuesta.

| | Cada fallo | Tres o más |
|---|---|---|
| iptables | −0,25 (−0,5 en la cadena) | 0 |
| Snort | −0,75 sobre 2,5 | 0 |
| Squid, protocolos y criptografía | −0,25 | 0 |

No ejecuta las reglas ni toca el cortafuegos del equipo. La sintaxis es la de Snort 2.9.

## Progreso

Se guarda en `progreso.json`, que no se sube al repositorio. En un hosting estático se guarda en el navegador.

## Código

```
index.html
serve.py            servidor local
arrancar.sh         arranque en Linux
arrancar.bat        arranque en Windows
css/estilo.css
js/retos.js         retos de iptables, Snort y Squid
js/conceptos.js     teoría, preguntas y protocolos
js/cripto.js        criptografía y sus ejercicios
js/i18n.js          inglés
js/banco.js         reparte las preguntas por dificultad y modo
js/banco-*.js       familias que las generan
js/corrector.js     análisis, corrección y nota
js/efectos.js       sonidos y animaciones
js/estado.js        niveles, partidas y progreso
js/pantallas.js     inicio, programas, niveles y ajustes
js/partida.js       desarrollo de una partida
tests/test.js       corrector, retos y traducciones
tests/banco.js      todas las preguntas generadas
tests/reglas-largas.js  reglas largas, solo para probar el corrector
```

Sin dependencias. Las pruebas usan Node:

```
npm test
```

Para añadir un reto suelto: escríbelo en `js/retos.js` y su traducción, con el mismo `id`, en `js/i18n.js`.

Para añadir muchos: una familia en `js/banco-*.js`, es decir, una función que devuelve un reto al azar con los textos en pareja, `['español', 'inglés']`. El azar lleva semilla, así que las preguntas son siempre las mismas. Cambiar o añadir familias cambia parte del banco; las partidas guardadas omiten las preguntas que ya no existan.

Las pruebas resuelven todas las preguntas y avisan si alguna se repite, no tiene inglés o admite una respuesta mala.
