# Rules

A game to learn how to read and write **iptables**, **Snort** and **Squid** rules, plus a protocols section (Wi-Fi, IPsec and TLS). In Spanish and English.

[Español](README.md)

![Home](docs/home.png)

## Getting started

You need [Python](https://www.python.org/downloads/) 3.8 or later and a browser. Download or clone the repository to its final folder and create the shortcuts:

**Linux**

```
./instalar.sh
```

**Windows**: double-click `instalar.bat`.

You get a “Juego Redes” shortcut on the desktop and in the menu. If you move the folder, install again.

To remove the shortcuts: `./instalar.sh --desinstalar` or `instalar.bat desinstalar`. The game and your progress stay.

Without installing: `python3 serve.py` (`py serve.py` on Windows).

The game starts in Spanish; switch to English in Settings (top right).

## Modes

| Mode | What you do |
|---|---|
| Questions | Theory and quiz |
| Read | Choose what a rule does |
| Tiles | Build the rule |
| With decoys | Same, with extra tiles |
| Spot the bug | Find the wrong tile |
| By hand | Type it |
| Time trial | 90 seconds |
| Mock exam | 10 questions and 3 rules, no hints |
| Recovery | What you miss comes back that day and, as you get it right, after 1, 3 and 7 days |

You need 5 out of 10 to pass a level.

## The checker

It compares meaning, not text: conditions in any order, `-m state` or `-m conntrack`, `22` or `ssh`. When something is wrong it tells you what to check without giving the answer away.

| | Each mistake | Three or more |
|---|---|---|
| iptables | −0.25 (−0.5 for the chain) | 0 |
| Snort | −0.75 out of 2.5 | 0 |
| Squid and protocols | −0.25 | 0 |

It never runs the rules or touches your firewall. Syntax is Snort 2.9.

## Progress

Saved in `progreso.json`, which is not committed. On static hosting it is saved in the browser.

## Code

No dependencies. Challenges live in `js/retos.js`, theory and questions in `js/conceptos.js`, English in `js/i18n.js` and the checker in `js/corrector.js`. Tests need Node:

```
npm test
```
