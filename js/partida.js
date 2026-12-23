/* Una partida: niveles, recuperación, contrarreloj y simulacro */
'use strict';
let G = null; // partida en curso
const RUBRICA = { ipt: 'Cadena −0,5 · otro fallo −0,25 · 3 fallos, 0', sno: 'Cada fallo −0,75 sobre 2,5 · 3 fallos, 0' };
const salida = () => (G?.n ? ir(G.n.k) : '#');
const partida = (datos) => {
  G = { cola: [], i: 0, notas: [], racha: 0, ...datos };
  G.total = G.cola.length;
  titulo(G.tit);
};
const tarjetas = (k) =>
  `<div class="lec">${[k]
    .flat()
    .flatMap((x) => I.leccion(C, x))
    .map(([t, x, c]) => `<article><h3>${h(t)}</h3><p>${h(x)}</p>${c ? `<pre>${h(c)}</pre>` : ''}</article>`)
    .join('')}</div>`;

/* ---------- arranque de cada modo ---------- */
const modoDe = (n, id) => (ITEM[id].tipo === 'test' ? 'test' : n.modo === 'reloj' ? 'caza' : n.modo === 'sim' ? 'mano' : n.modo);
/* Con una partida anterior: la sigue donde se dejó o, si está entera, repite sus preguntas */
function empieza(n, r) {
  if (n.modo === 'reloj') return contrarreloj(n);
  const sigue = r && r.n === undefined && r.r.length < r.i.length,
    ids = r
      ? r.i.filter((id) => ITEM[id])
      : n === SIM
        ? sorteaSimulacro()
        : elige(
            n.items.filter((x) => !tema || x.lec === tema),
            cuantas(n),
          ).map((x) => x.id);
  const run =
    sigue && ids.length === r.i.length
      ? r
      : { k: n.k, f: Date.now(), i: ids, r: [], ...((r ? r.m : tema) && n !== SIM ? { m: r ? r.m : tema } : {}) };
  partida({
    n,
    run,
    sim: n === SIM,
    t: n.t,
    tit: tituloNivel(n) + (n.dif ? ` · ${T(n.dif)}` : ''),
    i: run.r.length,
    notas: [...run.r],
    antes: P.niv[n.k],
    cola: ids.map((id) => ({ id, modo: modoDe(n, id), peso: n !== SIM ? 1 : ITEM[id].tipo === 'test' ? 0.4 : 2 })),
  });
  reto();
}
/* Como el examen: diez de test, dos por programa, y una regla de cada uno, sin las fáciles */
function sorteaSimulacro() {
  const de = (t, modo) => DIF.slice(1).flatMap((d) => B[t][d][modo]);
  return [
    ...J.baraja(Object.keys(MUNDO).flatMap((t) => elige(de(t, 'test'), 2))),
    ...J.baraja(Object.keys(J.RETOS)).flatMap((t) => elige(de(t, 'mano'), 1)),
  ].map((x) => x.id);
}
const calcula = () => {
  const pesos = G.notas.map((_, i) => G.cola[i].peso || 1);
  return G.reloj ? Math.min(10, G.aciertos) : Math.round((100 * suma(G.notas.map((x, i) => x * pesos[i]))) / suma(pesos)) / 10;
};
/* Guarda la partida respuesta a respuesta; con la última, su nota */
function apunta(nota) {
  const { run, n } = G;
  G.notas.push(nota);
  if (!run) return;
  if (!P.runs.includes(run)) P.runs.push(run);
  if (G.reloj) run.i.push(G.q.id);
  run.r.push(Math.round(100 * nota) / 100);
  if (!G.reloj && run.r.length < run.i.length) return;
  run.n = calcula();
  P.niv[n.k] = Math.max(run.n, P.niv[n.k] ?? 0);
}

function recupera() {
  const ids = paraHoy();
  if (!ids.length) {
    const prox = Object.values(P.rec)
      .map((r) => r.due)
      .sort()[0];
    titulo(T('Recuperación'));
    app.innerHTML = `<div class="juego"><h1>${T('Nada para hoy')}</h1><p class="mut">${prox ? T('Lo próximo, el {d}.', { d: new Date(prox + 'T12:00').toLocaleDateString(P.idioma, { day: 'numeric', month: 'long' }) }) : T('Aquí vuelven las que falles.')}</p><div><a class="btn pri" href="#">${T('Inicio')}</a></div></div>`;
    return;
  }
  /* recién fallada, con piezas; si ya la acertó una vez, a mano */
  const modo = (id) => (ITEM[id].tipo === 'regla' && P.rec[id].b ? 'mano' : 'trampas');
  partida({ rec: true, tit: T('Recuperación'), cola: J.baraja(ids).map((id) => ({ id, modo: modo(id) })) });
  reto();
}

function contrarreloj(n) {
  partida({
    n,
    reloj: true,
    t: n.t,
    tit: `${tituloNivel(n)} · ${T(n.dif)}`,
    aciertos: 0,
    antes: P.niv[n.k],
    run: { k: n.k, f: Date.now(), i: [], r: [] },
  });
  const g = G;
  let ultimo = 99;
  g.hasta = Date.now() + SEGUNDOS * 1000;
  FX.son('toca');
  reto();
  const reloj = setInterval(() => {
    if (G !== g) return clearInterval(reloj);
    const queda = Math.max(0, (g.hasta - Date.now()) / 1000),
      s = Math.ceil(queda);
    $('#tiempo').style.width = (100 * queda) / SEGUNDOS + '%';
    $('#tiempo').classList.toggle('poco', s <= 10);
    $('#seg').textContent = s + ' s';
    if (s && s <= 10 && s !== ultimo) {
      ultimo = s;
      FX.son('tic');
    }
    if (!queda) {
      clearInterval(reloj);
      fin();
    }
  }, 100);
}

/* ---------- pantalla de un reto ---------- */
const esquema = () =>
  `<div class="red" role="img" aria-label="${T('Internet por eth0, DMZ por eth1 y red interna por eth2')}"><div class="net n0">Internet<br>10.5.0.0/24<br><code>eth0</code></div><div class="fw">${T('Cortafuegos')}</div><div class="n1">DMZ 10.5.1.0/24<br><code>eth1</code></div><div class="n2">${T('Red interna')} 10.5.2.0/24<br><code>eth2</code></div></div>`;

function reto() {
  if (G.reloj && G.i >= G.cola.length)
    G.cola.push(...elige(G.n.items, G.n.items.length).map((x) => ({ id: x.id, modo: modoDe(G.n, x.id) })));
  const q = G.cola[G.i];
  if (!q) return fin();
  const it = C.sortea(I.loc(ITEM[q.id])),
    regla = it.tipo === 'regla';
  const fallos = P.rec[q.id]?.m,
    resiste = G.rec && fallos >= 3;
  /* linea = línea en curso · restan = fallos que puntúan · intentos · pista usada · malo = va a recuperación */
  Object.assign(G, { q, it, linea: 0, restan: [], intentos: 0, pista: false, malo: false, contado: false, acabada: false, avisos: null });
  const pregunta = q.modo === 'lee' ? T(it.l.length > 1 ? '¿Qué hacen estas reglas?' : '¿Qué hace esta línea?') : it.g || it.p;
  const teoria = !resiste && it.tipo !== 'test' && q.modo !== 'lee' && !G.sim && !G.reloj;
  const avance = G.reloj
    ? `<div class="prog"><i id="tiempo" style="width:${Math.max(0, (G.hasta - Date.now()) / SEGUNDOS / 10)}%"></i></div>`
    : `<div class="prog" role="progressbar" aria-valuemin="0" aria-valuemax="${G.cola.length}" aria-valuenow="${G.i}" aria-label="${T('Avance')}"><i id="barra" style="width:${(100 * G.i) / G.cola.length}%"></i></div>`;
  app.innerHTML = `<div class="juego ${it.t}">
    <div class="cab"><div class="fila"><p class="mut">${G.tit}${q.rep ? ' · ' + T('repaso') : ''}</p>
      <div class="fila"><span class="racha" id="racha" ${G.racha > 1 ? '' : 'hidden'}>${T('Racha {n}', { n: G.racha })}</span>${G.reloj ? `<b>${T('{n} aciertos', { n: G.aciertos })}</b><span id="seg"></span>` : ''}<a class="btn plano" href="${salida()}">${T('Salir')}</a></div></div>${avance}</div>
    ${resiste ? `<p class="mut">${T('{n} fallos. Repasa antes:', { n: fallos })}</p>${tarjetas(it.lec)}` : ''}
    <h1 class="meta">${h(pregunta)}</h1>${it.c ? `<pre>${h(it.c)}</pre>` : ''}
    ${it.t === 'ipt' && regla && !G.reloj ? esquema() : ''}
    <div id="z" class="zonaReto"></div><div id="r" aria-live="polite"></div>
    ${teoria ? `<details><summary>${T('Teoría')}</summary>${tarjetas(it.lec)}</details>` : ''}</div>`;
  scrollTo(0, 0);
  if (q.modo === 'lee') pideLeer();
  else if (q.modo === 'caza') pideCaza();
  else if (it.tipo === 'test') pideOpcion(it.r, it.r[0]);
  else if (it.tipo === 'esc' || (regla && q.modo === 'mano')) pideTexto();
  else pidePiezas();
}

/* ---------- formas de contestar ---------- */
function pideOpcion(opciones, buena) {
  $('#z').insertAdjacentHTML(
    'beforeend',
    `<div class="op ${G.it.cod && G.q.modo === 'test' ? 'cod' : ''}">${J.baraja(opciones)
      .map((x) => `<button class="btn">${h(x)}</button>`)
      .join('')}</div>`,
  );
  const botones = $$('.op .btn');
  botones.forEach((b) => {
    b.onclick = () => {
      const ok = b.textContent === buena;
      botones.forEach((x) => {
        x.disabled = true;
        if (x.textContent === buena) x.classList.add('bien');
      });
      if (!ok) {
        b.classList.add('mal');
        G.malo = true;
      }
      cierra(ok ? 1 : 0, ok, b);
    };
  });
}

/* Las otras tres salen de la misma familia y son las que más se parecen */
function parecidas(it) {
  const palabras = (s) => new Set(s.split(/[\s.,;:]+/)),
    mias = palabras(ITEM[it.id].g),
    pool =
      NIV.find((n) => n.modo === 'lee' && n.items.some((x) => x.id === it.id))?.items ||
      Object.values(ITEM).filter((x) => x.t === it.t && x.tipo === 'regla');
  const otras = J.baraja(pool.filter((x) => x.l.join() !== it.l.join() && I.loc(x).g !== it.g)),
    fam = otras.filter((x) => x.fam === it.fam).slice(0, 14);
  return [...fam, ...otras.filter((x) => x.fam !== it.fam).slice(0, 14)]
    .map((x) => ({ x, n: [...palabras(x.g)].filter((y) => mias.has(y)).length + (x.fam === it.fam ? 2 : 0) }))
    .sort((a, b) => b.n - a.n)
    .map((y) => I.loc(y.x).g)
    .filter((g, i, l) => l.indexOf(g) === i)
    .slice(0, 3);
}
function pideLeer() {
  const { it } = G;
  $('#z').innerHTML = `<pre>${it.l.map(h).join('\n')}</pre>`;
  pideOpcion([it.g, ...parecidas(it)], it.g);
}

function pideCaza() {
  const { it } = G,
    m = J.estropea(it.t, it);
  let fallos = 0;
  const linea = (l, n) =>
    `<div class="zona">${(n === m.lin ? m.ps : J.piezas(it.t, l)).map((p, k) => `<button class="pz" data-m="${n === m.lin && k === m.k ? 1 : ''}">${h(p)}</button>`).join('')}</div>`;
  $('#z').innerHTML =
    `<p class="mut">${T('Toca la pieza que está mal.')}</p>${it.l.map(linea).join('')}<p id="ayuda" class="mut" hidden></p>`;
  const mala = $('.pz[data-m="1"]'),
    piezas = $$('#z .pz');
  const acaba = (ok, b) => {
    piezas.forEach((x) => {
      x.disabled = true;
    });
    mala.innerHTML = `<s>${h(m.mal)}</s> ${h(m.bien)}`;
    mala.classList.add('cazada');
    cierra(1 - fallos / 2, ok, b);
  };
  piezas.forEach((b) => {
    b.onclick = () => {
      if (b === mala) return acaba(true, b);
      fallos++;
      G.malo = true;
      b.disabled = true;
      b.classList.add('mal');
      if (G.reloj || fallos > 1) {
        fallos = 2;
        return acaba(false, b);
      }
      FX.son('mal');
      FX.tiembla(b);
      ayuda(T('Esa está bien. Un intento más.'));
    };
  });
}

function pidePiezas() {
  const { it, q } = G,
    orden = it.tipo === 'ord',
    linea = orden ? null : it.l[G.linea];
  const sol = orden ? it.z : J.piezas(it.t, linea);
  const cuantas = q.modo === 'piezas' ? (sol.length < 4 ? 2 : 0) : Math.min(5, Math.max(3, Math.ceil(sol.length / 2)));
  const sobran = orden ? it.x : J.trampas(it.t, sol).slice(0, cuantas);
  const todas = J.baraja([...sol, ...sobran]).map((x, i) => ({ x, i }));
  let mias = [];
  const varias = !orden && it.l.length > 1;
  $('#z').innerHTML = `${
    varias
      ? it.l
          .slice(0, G.linea)
          .map((x) => `<pre>${h(x)}</pre>`)
          .join('')
      : ''
  }
    ${varias ? `<p><b>${T('Línea {a} de {b}.', { a: G.linea + 1, b: it.l.length })}</b> ${h(it.p[G.linea])}</p>` : ''}
    <div class="zona" id="zona" aria-label="${T('Tu respuesta')}"></div><div class="caja" id="caja" aria-label="${T('Piezas')}"></div>${controles()}`;

  const pinta = (foco) => {
    const antes = {},
      boton = (p, accion) => `<button class="pz" data-i="${p.i}" aria-label="${accion} ${h(p.x)}">${h(p.x)}</button>`;
    $$('#z .pz').forEach((b) => {
      antes[b.dataset.i] = b.getBoundingClientRect();
    });
    $('#zona').innerHTML = mias.length
      ? mias.map((p) => boton(p, T('Quitar'))).join('')
      : `<span class="hueco">${T('Toca las piezas en orden')}</span>`;
    $('#caja').innerHTML = todas
      .filter((p) => !mias.includes(p))
      .map((p) => boton(p, T('Poner')))
      .join('');
    $$('#z .pz').forEach((b) => {
      b.onclick = () => mueve(b);
    });
    FX.desliza($$('#z .pz'), antes);
    if (foco) {
      const l = $$(foco.de + ' .pz');
      (l[Math.min(foco.n, l.length - 1)] || $('#ver')).focus({ preventScroll: true });
    }
  };
  const mueve = (b) => {
    if (G.acabada) return;
    const p = todas[b.dataset.i],
      puesta = mias.includes(p),
      foco = { de: puesta ? '#zona' : '#caja', n: [...b.parentNode.children].indexOf(b) };
    mias = puesta ? mias.filter((x) => x !== p) : [...mias, p];
    $('#r').innerHTML = '';
    FX.son(puesta ? 'quita' : 'pon', mias.length);
    pinta(foco);
  };
  pinta();
  conecta(() => {
    if (!mias.length) return { vacio: 'Pon alguna pieza.' };
    const txt = mias.map((p) => p.x).join(' ');
    if (!orden) {
      const avisos = J.corrige(it.t, [linea], txt, it.n);
      return { avisos, restan: J.fallos(it.t, [linea], txt, avisos) };
    }
    if (txt === sol.join(' ')) return { avisos: [] };
    return {
      avisos: [
        mias.some((p) => it.x.includes(p.x))
          ? 'Hay alguna pieza que no va aquí.'
          : mias.length < sol.length
            ? 'Faltan piezas.'
            : 'Están todas, pero no en ese orden.',
      ],
    };
  });
}

function pideTexto() {
  const { it } = G,
    corta = it.tipo === 'esc',
    lineas = corta ? 1 : it.l.length;
  $('#z').innerHTML = `${lineas > 1 ? `<p class="mut">${T('{n} líneas · Ctrl + Intro comprueba', { n: lineas })}</p>` : ''}
    <textarea id="txt" ${/^\d+$/.test(it.ac?.[0]) ? 'inputmode="numeric"' : ''} rows="${lineas > 1 ? lineas + 2 : corta ? 1 : 3}" spellcheck="false" autocapitalize="off" autocomplete="off" aria-label="${T('Tu respuesta')}"></textarea>${controles()}`;
  const txt = $('#txt');
  txt.focus({ preventScroll: true });
  txt.onkeydown = (e) => {
    if (e.key !== 'Enter' || e.shiftKey || (lineas > 1 && !e.ctrlKey && !e.metaKey)) return;
    e.preventDefault();
    if (!G.acabada) $('#ver').click();
  };
  conecta(() => {
    if (!txt.value.trim()) return { vacio: 'Está vacío.' };
    if (corta) return { avisos: C.vale(it, txt.value) ? [] : ['No es eso.'] };
    const avisos = J.corrige(it.t, it.l, txt.value, it.n, it.ord);
    return { avisos, restan: J.fallos(it.t, it.l, txt.value, avisos) };
  });
}

/* ---------- comprobar, pista y solución ---------- */
const controles = () =>
  `<div class="fila acc" id="acc"><button class="btn pri" id="ver">${T('Comprobar')}</button><button class="btn" id="pista" ${G.sim ? 'hidden' : ''}>${T('Pista')}</button><button class="btn plano" id="sol" ${G.intentos > 1 ? '' : 'hidden'}>${T('Solución')}</button></div><p id="ayuda" class="mut" hidden></p>`;
function ayuda(s) {
  $('#ayuda').textContent = s;
  $('#ayuda').hidden = false;
}
function textoPista() {
  const { it, q } = G;
  if (it.f) return it.f;
  if (it.tipo === 'esc') return T('Empieza por «{a}» y tiene {n} caracteres.', { a: it.ac[0][0], n: it.ac[0].length });
  if (it.tipo === 'ord') return T('La primera pieza es «{a}».', { a: it.z[0] });
  return (q.modo === 'mano' ? it.l : [it.l[G.linea]])
    .map((l) =>
      J.piezas(it.t, l)
        .map((p) => T(J.glosa(it.t, p)))
        .join(', '),
    )
    .join(' / ');
}
const listaAvisos = (l) =>
  `<ul>${[...new Set(l)]
    .map((x) => {
      const n = l.filter((y) => y === x).length;
      return `<li>${h(T(x))}${n > 1 ? ` (×${n})` : ''}</li>`;
    })
    .join('')}</ul>`;

function conecta(mira) {
  $('#pista').onclick = () => {
    G.pista = true;
    ayuda(textoPista());
  };
  $('#sol').onclick = () => {
    G.malo = true;
    cierra(0, false);
  };
  $('#ver').onclick = () => {
    const { vacio, avisos, restan = avisos } = mira();
    if (vacio) return ayuda(T(vacio));
    if (avisos.length && G.sim) {
      G.malo = true;
      G.avisos = avisos;
      return cierra(J.nota(G.it.t, restan), false);
    }
    if (avisos.length) return falla(avisos, restan);
    G.contado = false;
    $('#r').innerHTML = '';
    if (G.it.tipo === 'regla' && G.q.modo !== 'mano' && G.linea < G.it.l.length - 1) {
      G.linea++;
      FX.son('linea');
      FX.chispas($('#zona'), 14);
      return pidePiezas();
    }
    cierra(Math.max(0, J.nota(G.it.t, G.restan) - (G.pista ? 0.25 : 0)), true);
  };
}
function falla(avisos, restan) {
  if (!G.contado) {
    G.contado = true;
    G.restan.push(...restan);
  } // solo puntúa el primer intento
  G.malo = true;
  G.intentos++;
  G.racha = 0;
  $('#racha').hidden = true;
  $('#sol').hidden = G.intentos < 2;
  $('#r').innerHTML = `<div class="res no"><h3><span>${T('Todavía no')}</span></h3>${listaAvisos(avisos)}</div>`;
  $('#r').scrollIntoView({ block: 'nearest' });
  FX.son('mal');
  FX.tiembla($('#zona') || $('#txt'));
}

/* ---------- resultado ---------- */
function celebra(nota, ok, el) {
  const racha = $('#racha');
  if (!ok) {
    G.racha = 0;
    racha.hidden = true;
    FX.son('mal');
    FX.tiembla(el || $('#z'));
    return;
  }
  G.racha = nota === 1 ? G.racha + 1 : 0;
  const puntos = G.q.rep ? 3 : Math.round(10 * nota) + 2 * Math.min(5, Math.max(0, G.racha - 1));
  FX.son('bien', G.racha);
  FX.chispas(el || $('#zona') || $('#txt') || $('#z'), 18 + 8 * Math.min(6, G.racha));
  if (puntos) {
    gana(puntos);
    FX.sube(el || $('#z'), `+${puntos} XP`);
  }
  racha.hidden = G.racha < 2;
  racha.textContent = T('Racha {n}', { n: G.racha });
  if (G.racha > 1) FX.late(racha);
}
/* Lo que dejaría la regla en el registro */
function registro(it) {
  const l = it.l.find((x) => /^(alert|drop|reject|http_access)/.test(x));
  if (!l) return '';
  if (it.t === 'sno')
    return `[**] [1:${l.match(/sid:(\d+)/)[1]}:1] ${l.match(/msg:"([^"]*)"/)[1]} [**]${l.startsWith('alert') ? '' : ' [Drop]'}`;
  return (l.includes(' deny') ? 'TCP_DENIED/403' : 'TCP_MISS/200') + ' GET http://www.example.com/';
}
function explicada(it, ok) {
  if (it.tipo === 'ord') return `<pre>${it.z.map(h).join('  →  ')}</pre>`;
  if (it.pasos) return `<pre>${h(it.pasos.join('\n'))}</pre>`;
  if (it.tipo === 'esc') return ok ? '' : `<pre>${h(it.ac[0])}</pre>`;
  if (it.tipo !== 'regla') return '';
  const cadenas = it.t === 'ipt' ? J.cadenas(it) : [],
    reg = ok && registro(it);
  const linea = (l) =>
    `<div class="expl term">${J.piezas(it.t, l)
      .map((p) => `<span>${h(p)}<small>${T(J.glosa(it.t, p))}</small></span>`)
      .join('')}</div>`;
  return (
    it.l.map(linea).join('') +
    (cadenas.length
      ? `<div class="via" aria-label="${T('Cadenas que usa')}">${J.CAD.map((c) => `<span class="${cadenas.includes(c) ? 'on' : ''}">${c}</span>`).join('')}</div>`
      : '') +
    (reg ? `<div class="salida"><code>${h(reg)}</code></div>` : '')
  );
}
function cierra(nota, ok, el) {
  const { it, q } = G,
    g = G;
  G.acabada = true;
  celebra(nota, ok, el);
  if (G.reloj) {
    if (ok) G.aciertos++;
    apunta(nota);
    if (!ok) {
      G.hasta -= 5000;
      apuntaFallo(q.id);
    }
    guarda();
    setTimeout(
      () => {
        if (G === g && !g.fin) {
          G.i++;
          reto();
        }
      },
      ok ? 500 : 1900,
    );
    return;
  }
  if (q.rep) {
    if (G.malo && !ok) G.cola.push({ ...q });
  } else {
    apunta(nota);
    if (G.malo) {
      apuntaFallo(q.id);
      if (!G.sim) G.cola.push({ ...q, rep: true });
    } else if (G.rec && !G.pista) apuntaAcierto(q.id);
  }
  guarda();
  $('#barra').style.width = (100 * (G.i + 1)) / G.cola.length + '%';
  $$('#acc,#ayuda,#caja').forEach((x) => x.remove());
  if ($('#txt')) $('#txt').readOnly = true;
  const elige = it.tipo === 'test' || q.modo === 'lee',
    ultima = G.i + 1 >= G.cola.length;
  $('#r').innerHTML =
    `<div class="res ${ok ? 'si' : 'no'}"><h3><span>${T(ok ? 'Correcto' : elige ? 'No' : 'Solución')}</span><span class="mut">${q.rep || elige ? '' : `${num(nota * 10)}/10`}</span></h3>
    ${G.avisos ? listaAvisos(G.avisos) : ''}<p>${h(it.w)}</p>${explicada(it, ok)}
    <div class="fila acc"><button class="btn pri" id="sig">${T(ultima ? 'Terminar' : 'Siguiente')}</button></div></div>`;
  if (ok && it.t === 'ipt' && it.tipo === 'regla') FX.paquete($('.red'), it.ord ? it.l.at(-1) : it.l[0]);
  $('#sig').onclick = () => {
    FX.son('toca');
    G.i++;
    reto();
  };
  $('#sig').focus({ preventScroll: true });
  $('#r').scrollIntoView({ block: 'nearest', behavior: FX.quieto() ? 'auto' : 'smooth' });
}

function fin() {
  G.fin = true;
  const perfectas = G.notas.filter((x) => x === 1).length;
  if (G.rec) {
    app.innerHTML = `<div class="juego"><h1>${T('{a} de {b}', { a: perfectas, b: G.total })}</h1><div class="fila"><a class="btn pri" href="#">${T('Inicio')}</a>${paraHoy().length ? `<button class="btn" id="otra">${T('Repetir falladas')}</button>` : ''}</div></div>`;
    if ($('#otra')) $('#otra').onclick = recupera;
    if (perfectas) {
      FX.son('gana');
      FX.confeti();
    }
    return scrollTo(0, 0);
  }
  const { n, antes } = G,
    nota = G.notas.length ? calcula() : 0;
  const ap = nota >= 5,
    est = estrellas(nota),
    record = antes !== undefined && nota > antes;
  if (ap) gana(20 * est);
  guarda();
  const l = deMundo(n.t),
    sig = l.slice(l.indexOf(n) + 1).find((x) => x.modo !== 'reloj');
  const cuenta = G.reloj ? T('{a} de {b}', { a: G.aciertos, b: G.notas.length }) : T('{a} de {b} perfectas', { a: perfectas, b: G.total });
  const rubrica = ['piezas', 'trampas', 'mano'].includes(n.modo) && RUBRICA[n.t];
  app.innerHTML = `<div class="juego fin ${n.t}"><p class="mut">${G.tit}</p><h1>${T(G.reloj ? 'Tiempo' : ap ? 'Aprobado' : 'Suspenso')}</h1>${dibujaEstrellas(est)}
    <p class="nota"><span id="nota">${num(nota)}</span><small> / 10</small></p>
    <p>${cuenta}${record ? ' · ' + T('récord') : ''}</p>${rubrica ? `<p class="mut peq">${T(rubrica)}</p>` : ''}
    <div class="fila acc"><button class="btn pri" id="otra">${T('Otra partida')}</button>${ap && sig && !G.sim ? `<a class="btn" href="${ir(sig.k)}">${nombre(sig)}</a>` : ''}<a class="btn plano" href="${salida()}">${T('Partidas')}</a></div></div>`;
  $('#otra').onclick = () => empieza(n);
  scrollTo(0, 0);
  FX.cuenta($('#nota'), 0, nota, '', num);
  FX.son(ap ? 'gana' : 'pierde', est);
  FX.estrellas($$('.fin .est .on'));
  if (ap) FX.confeti(40 + 50 * est);
}

(async () => {
  await carga();
  aplica();
  document.addEventListener('click', (e) => {
    const a = e.target.closest('a');
    if (!a) return;
    FX.son('toca');
    /* salir de una partida lleva a la dirección en la que ya se está */
    if (a.hash === location.hash) {
      e.preventDefault();
      navega();
    }
  });
  addEventListener('hashchange', navega);
  navega();
})();
