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
  test: 'Preguntas',
  lee: 'Leer',
  piezas: 'Piezas',
  trampas: 'Con trampas',
  caza: 'Caza el fallo',
  mano: 'A mano',
  reloj: 'Contrarreloj',
  sim: 'Simulacro',
};
const EXTRA = ['lee', 'caza', 'reloj']; // no bloquean el siguiente nivel
const SEGUNDOS = 90;
const NIV = [],
  ITEM = {},
  TANDA = {};
const nivel = (t, tramo, modo, items, leccion) => NIV.push({ k: `${t}-${tramo}-${modo}`, t, tramo, modo, items, leccion });
const registra = (x, t, tipo, leccion) => {
  ITEM[x.id] = { ...x, t, tipo, leccion };
};

for (const t of ['ipt', 'sno', 'squ']) {
  C.TEST[t].forEach((x) => registra(x, t, 'test', t));
  nivel(t, 'Conceptos', 'test', C.TEST[t], t);
  nivel(t, 'Contrarreloj', 'reloj', [...C.TEST[t], ...J.RETOS[t].slice(0, 3).flat()]);
  J.RETOS[t].forEach((retos, d) => {
    const basico = d < 3,
      caso = d === 3 && t !== 'squ';
    const tramo = basico ? ['Fácil', 'Media', 'Examen'][d] : caso ? 'Caso práctico' : 'Experto';
    const leccion = d === 0 ? t : basico || caso ? t + d : t + 2;
    retos.forEach((x) => {
      registra(x, t, 'regla', leccion);
      TANDA[x.id] = retos;
    });
    for (const modo of basico ? ['lee', 'piezas', 'trampas', 'caza', 'mano'] : ['trampas', 'caza', 'mano']) {
      const presenta = d > 0 && (modo === 'lee' || modo === 'piezas' || (caso && modo === 'trampas'));
      nivel(t, tramo, modo, retos, presenta && leccion);
    }
  });
}
for (const [t, bloques] of [
  ['pro', C.PRO],
  ['cri', C.CRI],
])
  bloques.forEach((b, i) => {
    C.TEST[b.k].forEach((x) => registra(x, t, 'test', b.k));
    b.ord.forEach((x) => registra(x, t, 'ord', b.k));
    b.esc.forEach((x) => registra(x, t, 'esc', b.k));
    nivel(t, b.n, 'test', C.TEST[b.k], b.k);
    const preguntas = bloques.flatMap((x) => C.TEST[x.k]);
    if (!i) nivel(t, 'Contrarreloj', 'reloj', preguntas);
    nivel(t, b.n, 'piezas', b.ord);
    nivel(t, b.n, 'mano', b.esc);
  });
const SIM = { k: 'simulacro', t: 'sim', tramo: 'Simulacro', modo: 'sim' };

const deMundo = (t) => NIV.filter((x) => x.t === t);
const hecho = (k) => (P.niv[k] ?? -1) >= 5;
const estrellas = (nota) => (nota >= 9 ? 3 : nota >= 7 ? 2 : nota >= 5 ? 1 : 0);
function abierto(n) {
  if (P.abierto || n.t === 'sim' || P.niv[n.k] !== undefined) return true;
  const l = deMundo(n.t),
    previo = l
      .slice(0, l.indexOf(n))
      .filter((x) => !EXTRA.includes(x.modo))
      .pop();
  return !previo || hecho(previo.k);
}
const pendiente = (t) => NIV.find((n) => (!t || n.t === t) && !hecho(n.k) && abierto(n) && n.modo !== 'reloj');

/* ---------- progreso ---------- */
/* niv = mejor nota por nivel · rec = falladas: m fallos, b aciertos seguidos, due cuándo vuelve */
const NUEVO = {
  niv: {},
  rec: {},
  xp: 0,
  dias: { ult: '', n: 0 },
  vista: 'ipt',
  abierto: false,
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
