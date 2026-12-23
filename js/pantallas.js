/* Inicio, pantalla de cada programa, contrarreloj, ajustes y navegación */
'use strict';
const ESCENA = {
  ipt: `<g class="muro">${[
    [80, 6, 40, 20],
    [80, 32, 18, 14],
    [102, 32, 18, 14],
    [80, 74, 18, 20],
    [102, 74, 18, 20],
    [80, 98, 40, 20],
  ]
    .map(([x, y, w, a]) => `<rect x="${x}" y="${y}" width="${w}" height="${a}" rx="4"/>`)
    .join(
      '',
    )}</g><rect class="p1" x="4" y="51" width="18" height="18" rx="4"/><rect class="p2" x="4" y="84" width="18" height="18" rx="4"/>`,
  sno: '<path class="onda" d="M4 70h34l6-12 8 22 6-10h26l7-46 9 72 7-26h30l6-10 7 16 5-6h41"/><path class="pico" d="M84 70l7-46 9 72 7-26"/><rect class="haz" x="0" y="8" width="3" height="104" rx="1.5"/>',
  squ: '<g class="hilos"><path d="M26 26L96 60M26 60h70M26 94l70-34M104 60h70"/></g><circle cx="22" cy="26" r="9"/><circle cx="22" cy="60" r="9"/><circle cx="22" cy="94" r="9"/><rect x="82" y="42" width="36" height="36" rx="9"/><circle cx="178" cy="60" r="12"/><circle class="v1" cx="22" cy="60" r="5"/><circle class="v2" cx="22" cy="94" r="5"/>',
  pro: '<rect class="tubo" x="6" y="30" width="188" height="60" rx="30"/><rect class="tubo t2" x="20" y="42" width="160" height="36" rx="18"/><g class="sobre"><rect x="34" y="50" width="28" height="20" rx="4"/><path d="M36 53l12 9 12-9"/></g>',
  cri: '<circle class="tubo" cx="100" cy="60" r="52"/><path class="marcas" d="M100.0 22.0L100.0 16.0M119.0 27.1L122.0 21.9M132.9 41.0L138.1 38.0M138.0 60.0L144.0 60.0M132.9 79.0L138.1 82.0M119.0 92.9L122.0 98.1M100.0 98.0L100.0 104.0M81.0 92.9L78.0 98.1M67.1 79.0L61.9 82.0M62.0 60.0L56.0 60.0M67.1 41.0L61.9 38.0M81.0 27.1L78.0 21.9"/><g class="aguja"><path d="M100 60V30"/><circle cx="100" cy="28" r="6"/></g><circle cx="100" cy="60" r="5"/>',
};
const escena = (t) => `<svg class="escena" viewBox="0 0 200 120" aria-hidden="true">${ESCENA[t]}</svg>`;
const ir = (k) => '#' + encodeURIComponent(k);
const hechos = (l) => l.filter((x) => hecho(x.k)).length;
const barra = (l) => `<span class="prog"><i style="width:${(100 * hechos(l)) / l.length}%"></i></span>`;
const dibujaEstrellas = (n) =>
  `<span class="est" role="img" aria-label="${T('{n} de 3 estrellas', { n })}">${[1, 2, 3].map((i) => `<i class="${i <= n ? 'on' : ''}"></i>`).join('')}</span>`;
const nombre = (n) => `${T(MODO[n.modo])}, ${T(n.dif).toLowerCase()}`;
/* Grupo de opciones: [valor, texto, href o nada] */
const elector = (nombre, l, elegida, dato) =>
  `<div class="dos" role="group" aria-label="${nombre}">${l
    .map(([k, txt]) => `<button class="btn" data-${dato}="${h(k)}" aria-pressed="${k === elegida}">${txt}</button>`)
    .join('')}</div>`;
const eligeDif = (t) =>
  elector(
    T('Dificultad'),
    DIF.map((d) => [d, T(d)]),
    difDe(t),
    'dif',
  );
const alElegirDif = (t, f) =>
  $$('[data-dif]').forEach((b) => {
    b.onclick = () => {
      P.dif = { ...P.dif, [t]: b.dataset.dif };
      guarda();
      FX.son('toca');
      f(b.dataset.dif);
    };
  });
const volver = () => `<a class="btn plano volver" href="#">${T('← Inicio')}</a>`;

function titulo(s) {
  document.title = s;
}
function entrada() {
  if (FX.quieto()) return;
  $$('.entra').forEach((e, i) =>
    e.animate(
      [
        { opacity: 0, transform: 'translateY(18px)' },
        { opacity: 1, transform: 'none' },
      ],
      { duration: 320, delay: i * 45, easing: 'cubic-bezier(.2,.9,.3,1)', fill: 'backwards' },
    ),
  );
}

function inicio() {
  titulo(T('Reglas · juego de redes'));
  const sig = pendiente(P.vista) || pendiente(),
    hoy = paraHoy().length,
    sim = P.niv.simulacro;
  const marcas = NIV.filter((x) => x.modo === 'reloj' && P.niv[x.k] !== undefined).map((x) => P.niv[x.k]);
  const modo = (href, clase, tit, texto, extra = '') =>
    `<a class="modo entra ${clase}" href="${href}"><b>${tit}</b><span>${texto}</span>${extra}</a>`;
  const seguidos = P.dias.n > 1 && P.dias.ult >= dia(-1);
  app.innerHTML = `
    ${seguidos ? `<p class="mut entra seguidos">${T('{n} días seguidos', { n: P.dias.n })}</p>` : ''}
    <div class="modos">
      ${sig ? modo(ir(sig.k), sig.t + ' gordo', T(Object.keys(P.niv).length ? 'Continuar' : 'Empezar'), `${T(MUNDO[sig.t])}, ${nombre(sig)}`) : ''}
      ${modo('#rec', 'mrec', T('Recuperación'), hoy ? T('{n} para hoy', { n: hoy }) : T('Al día'), hoy ? `<i class="bola">${hoy}</i>` : '')}
      ${modo('#reloj', 'mrel', T('Contrarreloj'), marcas.length ? T('Récord: {n}', { n: Math.max(...marcas) }) : `${SEGUNDOS} s`)}
      ${modo('#simulacro', 'sim', T('Simulacro'), sim === undefined ? T('10 de test + 3 reglas') : T('Mejor nota: {n}', { n: num(sim) }))}
    </div>
    <div class="progs">${Object.keys(MUNDO)
      .map((t) => {
        const l = deMundo(t);
        return `
      <a class="programa entra ${t}" href="#${t}">${escena(t)}<span class="txt"><b>${T(MUNDO[t])}</b><small>${hechos(l)}/${l.length}</small>${barra(l)}</span></a>`;
      })
      .join('')}
    </div>`;
  entrada();
}

function programa(t) {
  P.vista = t;
  titulo(T(MUNDO[t]));
  const l = deMundo(t),
    sig = pendiente(t),
    v = vistas();
  const tarjeta = (x) => {
    const nota = P.niv[x.k],
      runs = runsDe(x.k).length;
    return `<a class="niv entra ${x === sig ? 'ahora' : ''}" href="${ir(x.k)}"><b>${T(MODO[x.modo])}</b>
      <span>${nota === undefined ? T('Sin jugar') : `${dibujaEstrellas(estrellas(nota))} ${num(nota)}`}</span>
      <small>${[runs && T(runs === 1 ? '1 partida' : '{n} partidas', { n: runs }), x.modo !== 'reloj' && T('{a}/{b} vistas', { a: x.items.filter((y) => v.has(y.id)).length, b: x.items.length })].filter(Boolean).join(' · ')}</small></a>`;
  };
  const total = suma(l.map((x) => estrellas(P.niv[x.k] ?? 0)));
  app.innerHTML = `<div class="${t}">${volver()}
    <div class="heroe entra">${escena(t)}<div><h1>${T(MUNDO[t])}</h1>
      <p class="mut">${T('{a}/{b} niveles · {c}/{d} estrellas', { a: hechos(l), b: l.length, c: total, d: 3 * l.length })}</p>${barra(l)}</div></div>
    ${eligeDif(t)}
    <div class="nivs">${l
      .filter((x) => x.dif === difDe(t))
      .map(tarjeta)
      .join('')}</div></div>`;
  alElegirDif(t, () => {
    programa(t);
    $('[data-dif][aria-pressed=true]').focus({ preventScroll: true });
  });
  entrada();
}

/* ---------- pantalla de un nivel: empezar y partidas anteriores ---------- */
let tema = ''; // en protocolos y criptografía, solo un tema
const tituloNivel = (n) => (n === SIM ? T('Simulacro') : `${T(MUNDO[n.t])} · ${T(MODO[n.modo])}`);
const fecha = (f) => new Date(f).toLocaleString(P.idioma, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
const nombreTema = (t, k) => T(TEMAS[t].find((x) => x.k === k).n);

function detalle(r) {
  const fila = (id, i) => {
    const it = ITEM[id] && I.loc(ITEM[id]),
      nota = r.r[i];
    if (!it || nota === undefined) return '';
    const sol = it.tipo === 'regla' ? it.l.join('\n') : it.tipo === 'test' ? it.r[0] : it.tipo === 'ord' ? it.z.join('  →  ') : it.ac[0];
    return `<li class="${nota === 1 ? 'si' : nota ? '' : 'no'}"><p><b>${num(10 * nota)}</b> ${h(it.g || it.p)}</p>${it.c ? `<pre>${h(it.c)}</pre>` : ''}<pre class="sol">${h(sol)}</pre></li>`;
  };
  return `<ol>${r.i.map(fila).join('')}</ol>`;
}
function historial(n) {
  const l = runsDe(n.k);
  if (!l.length) return '';
  const fila = (r, i) => {
    const bien = r.r.filter((x) => x === 1).length,
      est = r.n === undefined ? T('A medias') : num(r.n);
    return `<details class="run" data-run="${P.runs.indexOf(r)}"><summary><span class="mut">${i + 1}</span><span>${fecha(r.f)}${r.m && TEMAS[n.t] ? ` · ${nombreTema(n.t, r.m)}` : ''}</span><span class="mut">${T('{a} de {b}', { a: bien, b: r.n === undefined ? r.i.length : r.r.length })}</span><b class="${r.n === undefined ? 'mut' : r.n >= 5 ? 'si' : 'no'}">${est}</b></summary></details>`;
  };
  const filas = l.map(fila).reverse();
  return `<section class="runs"><h2>${T('Partidas')}</h2>${filas.slice(0, 20).join('')}${filas.length > 20 ? `<button class="btn plano" id="masRuns">${T('Ver las {n}', { n: filas.length })}</button><div id="viejas" hidden>${filas.slice(20).join('')}</div>` : ''}</section>`;
}

function ficha(n) {
  const sim = n === SIM,
    nota = P.niv[n.k],
    v = vistas(),
    reloj = n.modo === 'reloj';
  if (!sim) {
    P.vista = n.t;
    P.dif = { ...P.dif, [n.t]: n.dif };
  }
  const temas = sim || !TEMAS[n.t] || reloj ? [] : TEMAS[n.t].filter((b) => n.items.some((x) => x.lec === b.k));
  if (!temas.some((b) => b.k === tema)) tema = '';
  const items = sim ? [] : n.items.filter((x) => !tema || x.lec === tema);
  const lecs = sim ? [] : [...new Set(items.flatMap((x) => x.lec))].filter(Boolean);
  titulo(tituloNivel(n));
  const datos = sim
    ? T('10 de test + 3 reglas')
    : reloj
      ? T('90 s. Cada fallo quita 5.')
      : T('{n} preguntas por partida · {a} de {b} vistas', {
          n: Math.min(items.length, cuantas(n)),
          a: items.filter((x) => v.has(x.id)).length,
          b: items.length,
        });
  app.innerHTML = `<div class="juego ficha ${n.t}"><a class="btn plano volver" href="${sim ? '#' : '#' + n.t}">← ${sim ? T('Inicio') : T(MUNDO[n.t])}</a>
    <div class="fila cabeza"><h1>${sim ? T('Simulacro') : T(MODO[n.modo])}</h1>${nota === undefined ? '' : `<span>${dibujaEstrellas(estrellas(nota))} ${T('Mejor: {n}', { n: num(nota) })}</span>`}</div>
    ${sim ? '' : eligeDif(n.t)}
    ${temas.length > 1 ? elector(T('Tema'), [['', T('Todos')], ...temas.map((b) => [b.k, T(b.n)])], tema, 'tema') : ''}
    <div class="fila acc"><button class="btn pri" id="ya">${T('Empezar')}</button><span class="mut peq">${datos}</span></div>
    ${lecs.length ? `<details><summary>${T('Teoría')}</summary>${tarjetas(lecs)}</details>` : ''}
    ${historial(n)}</div>`;
  $('#ya').onclick = () => empieza(n);
  if (!sim)
    alElegirDif(n.t, (d) => {
      location.replace(ir(`${n.t}-${d}-${n.modo}`));
    });
  $$('[data-tema]').forEach((b) => {
    b.onclick = () => {
      tema = b.dataset.tema;
      FX.son('toca');
      ficha(n);
      $(`[data-tema="${tema}"]`).focus({ preventScroll: true });
    };
  });
  if ($('#masRuns'))
    $('#masRuns').onclick = (e) => {
      $('#viejas').hidden = false;
      e.target.remove();
    };
  $$('.run').forEach((d) => {
    d.ontoggle = () => {
      if (!d.open || d.children.length > 1) return;
      const r = P.runs[d.dataset.run],
        sigue = r.n === undefined && r.r.length < r.i.length;
      d.insertAdjacentHTML(
        'beforeend',
        `<div class="dentro">${reloj ? '' : `<button class="btn">${T(sigue ? 'Continuar' : 'Repetir estas')}</button>`}${detalle(r)}</div>`,
      );
      if (!reloj) d.querySelector('.dentro .btn').onclick = () => empieza(n, r);
    };
  });
}

function eligeReloj() {
  titulo(T('Contrarreloj'));
  app.innerHTML = `${volver()}<div class="saludo entra"><h1>${T('Contrarreloj')}</h1><p class="mut">${T('90 s. Cada fallo quita 5.')}</p></div>
    <div class="progs">${Object.keys(MUNDO)
      .map((t) => {
        const k = `${t}-${difDe(t)}-reloj`,
          marca = P.niv[k];
        return `<a class="programa entra ${t}" href="${ir(k)}">${escena(t)}<span class="txt"><b>${T(MUNDO[t])}</b><span>${T(difDe(t))}${marca === undefined ? '' : ' · ' + T('Récord: {n}', { n: marca })}</span></span></a>`;
      })
      .join('')}</div>`;
  entrada();
}

function ajustes() {
  titulo(T('Ajustes'));
  const casilla = (id, txt, si) =>
    `<div class="ajuste"><label for="${id}">${txt}</label><input type="checkbox" role="switch" id="${id}" ${si ? 'checked' : ''}></div>`;
  app.innerHTML = `<div class="ajustes">${volver()}<h1>${T('Ajustes')}</h1>
    <div class="ajuste"><span id="lIdioma">${T('Idioma')}</span><div class="dos" role="group" aria-labelledby="lIdioma">${[
      ['es', 'Español'],
      ['en', 'English'],
    ]
      .map(([k, n]) => `<button class="btn" lang="${k}" data-idioma="${k}" aria-pressed="${P.idioma === k}">${n}</button>`)
      .join('')}</div></div>
    ${casilla('sonido', T('Sonido'), !P.mudo)}
    <div class="ajuste"><label for="volumen">${T('Volumen')}</label><input type="range" id="volumen" min="5" max="100" step="5" value="${P.volumen}" ${P.mudo ? 'disabled' : ''}></div>
    ${casilla('efectos', T('Efectos y animaciones'), P.efectos)}
    <div class="ajuste"><span>${T('Progreso')}</span><button class="btn peligro" id="borra">${T('Borrar')}</button></div></div>`;
  const cambia = (id, f) => {
    $(id).onchange = (e) => {
      f(e.target);
      aplica();
      guarda();
      FX.son('bien', 1);
    };
  };
  cambia('#sonido', (e) => {
    P.mudo = !e.checked;
    $('#volumen').disabled = P.mudo;
  });
  cambia('#volumen', (e) => {
    P.volumen = +e.value;
  });
  cambia('#efectos', (e) => {
    P.efectos = e.checked;
  });
  $$('[data-idioma]').forEach((b) => {
    b.onclick = () => {
      P.idioma = b.dataset.idioma;
      aplica();
      guarda();
      FX.son('toca');
      ajustes();
      $(`[data-idioma=${P.idioma}]`).focus();
    };
  });
  let seguro = false;
  $('#borra').onclick = (e) => {
    if (!seguro) {
      seguro = true;
      e.target.textContent = T('¿Seguro? Borrar todo');
      return;
    }
    const { idioma, mudo, volumen, efectos } = P;
    P = { ...structuredClone(NUEVO), idioma, mudo, volumen, efectos };
    aplica();
    guarda();
    ajustes();
  };
}

/* Lleva los ajustes a la página */
function aplica() {
  I.idioma = document.documentElement.lang = P.idioma;
  FX.mudo = P.mudo;
  FX.volumen = P.volumen / 100;
  FX.efectos = P.efectos;
  document.documentElement.classList.toggle('quieto', !P.efectos);
  $('#xp').textContent = P.xp + ' XP';
  $('#marca').textContent = T('Reglas');
  $('#irAjustes').setAttribute('aria-label', T('Ajustes'));
}

function navega() {
  G = null;
  const k = decodeURIComponent(location.hash.slice(1)),
    n = k === SIM.k ? SIM : NIV.find((x) => x.k === k);
  if (k === 'rec') recupera();
  else if (k === 'reloj') eligeReloj();
  else if (k === 'ajustes') ajustes();
  else if (MUNDO[k]) programa(k);
  else if (n) ficha(n);
  else inicio();
  scrollTo(0, 0);
}
