/* Niveles, progreso guardado y utilidades comunes */
'use strict';
const $ = (s) => document.querySelector(s),
  $$ = (s) => [...document.querySelectorAll(s)],
  app = $('#app');
const T = I.T,
  h = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
const num = (x) => (Math.round(x * 100) / 100).toLocaleString(P.idioma);
const suma = (l) => l.reduce((a, b) => a + b, 0);

/* ---------- niveles ---------- */
const MUNDO = { ipt: 'iptables', sno: 'Snort', squ: 'Squid', pro: 'Protocolos', cri: 'Criptografía' };
const MODO = {
  test: 'Test',
  trampas: 'Práctica',
  caza: 'Caza el fallo',
  sim: 'Simulacro',
};
const { DIF, difs } = BANCO,
  PREGUNTAS = 10;
const NIV = [],
  ITEM = {}; // cada nivel es un tipo de ejercicio en una dificultad
const registra = (x) => {
  ITEM[x.id] = x;
};
/* También los retos con números al azar, que no están en el banco pero pueden seguir en recuperación */
for (const [t, bloques] of [
  ['pro', C.PRO],
  ['cri', C.CRI],
])
  for (const b of bloques) {
    b.ord.forEach((x) => registra({ ...x, t, tipo: 'ord', lec: b.k }));
    b.esc.forEach((x) => registra({ ...x, t, tipo: 'esc', lec: b.k }));
  }
const B = BANCO.crea();
for (const t in B)
  for (const dif of difs(t)) {
    const b = B[t][dif];
    Object.values(b).flat().forEach(registra);
    /* los retos escritos a mano están en varios modos del banco: al unirlos, una sola vez */
    const une = (...l) => [...new Map(l.flat().map((x) => [x.id, x])).values()];
    const niveles = {
      test: une(b.test, b.lee || []),
      trampas: b.caza
        ? une(b.trampas, b.piezas, b.mano)
        : une(b.piezas, dif === DIF[0] ? [] : b.mano, dif === DIF[1] ? B[t][DIF[0]].mano : []), // en Fácil no se escribe
      ...(b.caza && { caza: b.caza }),
    };
    for (const modo in niveles) NIV.push({ k: `${t}-${dif}-${modo}`, t, dif, modo, items: niveles[modo] });
  }
const TEMAS = { pro: C.PRO, cri: C.CRI };
const SIM = { k: 'simulacro', t: 'sim', modo: 'sim' };

/* Práctica: con piezas en Fácil; desde Media se escribe */
const deReglas = (n) => n.modo === 'trampas' && !!J.RETOS[n.t];
const escribe = (n) => n.modo === 'trampas' && n.dif !== DIF[0];
const nombreModo = (n) => T(MODO[n.modo]);

const deMundo = (t) => NIV.filter((x) => x.t === t);
const hecho = (k) => (P.niv[k] ?? -1) >= 5;
const estrellas = (nota) => (nota >= 9 ? 3 : nota >= 7 ? 2 : nota >= 5 ? 1 : 0);
/* quien se quedó en una que ya no existe pasa a la más alta que haya */
const difDe = (t) => (difs(t).includes(P.dif[t]) ? P.dif[t] : P.dif[t] ? difs(t).at(-1) : DIF[0]);
/* Lo primero sin aprobar, empezando por la dificultad elegida */
const pendiente = (t) => {
  const l = NIV.filter((n) => (!t || n.t === t) && !hecho(n.k));
  return l.find((n) => n.dif === difDe(n.t)) || l[0];
};

/* ---------- progreso ---------- */
/* niv = mejor nota por nivel · dif = dificultad elegida por programa · runs = partidas, de la más vieja a la más nueva:
   k nivel, f fecha, i preguntas, r nota de cada una, n nota final (sin ella, a medias), m tema ·
   rec = falladas: m fallos, b aciertos seguidos, due cuándo vuelve */
const NUEVO = {
  niv: {},
  rec: {},
  runs: [],
  dif: {},
  xp: 0,
  dias: { ult: '', n: 0 },
  vista: 'ipt',
  idioma: 'es',
  mudo: false,
  volumen: 70,
  efectos: true,
};
let P = structuredClone(NUEVO);

function dia(mas = 0) {
  const d = new Date(),
    dos = (n) => String(n).padStart(2, '0');
  d.setDate(d.getDate() + mas);
  return `${d.getFullYear()}-${dos(d.getMonth() + 1)}-${dos(d.getDate())}`;
}
const avisaSinGuardar = (si) => {
  $('#aviso').textContent = si ? T('Sin guardar') : '';
};
/* Con serve.py se guarda en progreso.json; en un hosting estático, en el navegador */
let hayServidor = false,
  cola = Promise.resolve();
function guarda() {
  const body = JSON.stringify(P);
  let enNavegador = true;
  try {
    localStorage.setItem('reglas', body);
  } catch {
    enNavegador = false;
  }
  if (!hayServidor) return avisaSinGuardar(!enNavegador);
  cola = cola
    .then(() => fetch('progreso.json', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body }))
    .then(
      (r) => avisaSinGuardar(!r.ok),
      () => avisaSinGuardar(true),
    );
}
async function carga() {
  try {
    const r = await fetch('progreso.json');
    if (!r.ok) throw 0;
    P = { ...P, ...(await r.json()) };
    hayServidor = true;
  } catch {
    try {
      P = { ...P, ...JSON.parse(localStorage.getItem('reglas') || '{}') };
    } catch {}
  }
  /* niveles que se unieron a otro: Conceptos y Leer, a Test; Piezas y Manual, a Práctica */
  const une = [
    ['lee', 'test'],
    ['piezas', 'trampas'],
    ['mano', 'trampas'],
  ];
  const pasa = (viejo, k) => {
    if (P.niv[viejo] !== undefined) P.niv[k] = Math.max(P.niv[viejo], P.niv[k] ?? 0);
  };
  for (const t in MUNDO) {
    pasa(`${t}-Conceptos-test`, `${t}-${DIF[0]}-test`);
    for (const d of DIF) for (const [de, a] of une) pasa(`${t}-${d}-${de}`, `${t}-${d}-${a}`);
  }
  for (const r of P.runs) for (const [de, a] of une) if (r.k.endsWith('-' + de)) r.k = r.k.slice(0, -de.length) + a;
}

/* ---------- partidas ---------- */
const runsDe = (k) => P.runs.filter((r) => r.k === k);
function vistas() {
  const v = new Map();
  for (const r of P.runs) r.i.slice(0, r.r.length).forEach((id) => v.set(id, (v.get(id) || 0) + 1));
  return v;
}
/* Primero las que menos han salido, y no más de dos de la misma familia si hay dónde elegir */
function elige(items, n) {
  const v = vistas(),
    l = J.baraja(items).sort((a, b) => (v.get(a.id) || 0) - (v.get(b.id) || 0)),
    fam = {},
    van = [],
    resto = [];
  for (const x of l) (van.length < n && !v.has(x.id) && (fam[x.fam] = (fam[x.fam] || 0) + 1) <= 2 ? van : resto).push(x);
  return J.baraja([...van, ...resto].slice(0, n));
}
function gana(puntos) {
  const antes = P.xp;
  P.xp += puntos;
  if (P.dias.ult !== dia()) P.dias = { ult: dia(), n: P.dias.ult === dia(-1) ? P.dias.n + 1 : 1 };
  FX.cuenta($('#xp'), antes, P.xp, ' XP');
}

/* Repetición espaciada: vuelve hoy, y tras cada acierto a los 1, 3 y 7 días */
const paraHoy = () => Object.keys(P.rec).filter((id) => ITEM[id] && P.rec[id].due <= dia());
const apuntaFallo = (id) => {
  P.rec[id] = { m: (P.rec[id]?.m || 0) + 1, b: 0, due: dia() };
};
function apuntaAcierto(id) {
  const r = P.rec[id];
  if (!r) return;
  if (r.b >= 3) delete P.rec[id];
  else {
    r.due = dia([1, 3, 7][r.b]);
    r.b++;
  }
}
