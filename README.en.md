# Rules

A game to learn how to read and write **iptables**, **Snort** and **Squid** rules, plus sections on protocols (Wi-Fi, IPsec and TLS) and cryptography (encryption, AES, hashes, Diffie-Hellman, RSA and signatures). In Spanish and English.

[Español](README.md)

![Home](docs/home.png)

## Getting started

You need [Python](https://www.python.org/downloads/) 3.8 or later and a browser. Nothing to install.

- **Linux**: `./arrancar.sh`
- **Windows**: double-click `arrancar.bat`

The game opens in the browser. Close the terminal to stop it.

The game starts in Spanish; switch to English in Settings (top right).

## Modes

| Mode | What you do |
|---|---|
| Quiz | Multiple choice, and choosing what a rule does |
| Practice | On Easy, build the rule or process from tiles, some of them extra. From Medium up, type the rule, the answer or the maths |
| Spot the bug | Find the wrong tile |
| Mock exam | 10 questions and 3 rules, no hints |
| Recovery | What you miss comes back that day and, as you get it right, after 1, 3 and 7 days |

Protocols and cryptography have three difficulties (Easy, Medium and Exam); iptables, Snort and Squid have two (Easy and Medium), since an exam only asks for simple rules. There are over 8,500 different questions. A run is 10, and the ones you have seen least come first.

Every run is saved with its score. You can review it, repeat the same questions or continue it if you left halfway. You need 5 out of 10 to pass.

## The checker

It compares meaning, not text: conditions in any order, `-m state` or `-m conntrack`, `22` or `ssh`. When something is wrong it tells you what to check without giving the answer away.

| | Each mistake | Three or more |
|---|---|---|
| iptables | −0.25 (−0.5 for the chain) | 0 |
| Snort | −0.75 out of 2.5 | 0 |
| Squid, protocols and cryptography | −0.25 | 0 |

It never runs the rules or touches your firewall. Syntax is Snort 2.9.

## Progress

Saved in `progreso.json`, which is not committed. On static hosting it is saved in the browser.

## Code

No dependencies. Challenges live in `js/retos.js`, theory and questions in `js/conceptos.js`, cryptography in `js/cripto.js`, the generated question bank in `js/banco*.js`, English in `js/i18n.js` and the checker in `js/corrector.js`. Tests need Node:

```
npm test
```
