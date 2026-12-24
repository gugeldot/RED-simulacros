/* Banco de preguntas: cada familia genera retos y crea() los reparte por dificultad y modo.
   El azar va con semilla, así que el banco es siempre el mismo y los id no cambian.
   Los textos van en pareja, [español, inglés]; si son iguales en los dos, una cadena suelta. */
(function (root) {
  'use strict';
  const nodo = typeof module !== 'undefined';
  const C = nodo ? require('./cripto.js') : root.C,
    J = nodo ? require('./corrector.js') : root.J;
  const DIF = ['Fácil', 'Media', 'Examen'],
    /* iptables, Snort y Squid acaban en Media: en el examen solo caen reglas sencillas */
    difs = (t) => (t === 'pro' || t === 'cri' ? DIF : DIF.slice(0, 2)),
    REGLAS = ['lee', 'piezas', 'trampas', 'caza', 'mano'],
    POR_MODO = 160;

  const contrae = (s) => (typeof s === 'string' ? s.replace(/(^| )(a|de) el /gi, (_, i, p) => `${i}${p}l `) : s);
  const es = (x) => contrae(Array.isArray(x) ? x[0] : x),
    en = (x) => (Array.isArray(x) ? x[1] : x);
  function huella(s) {
    let a = 0xdeadbeef,
      b = 0x41c6ce57;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      a = Math.imul(a ^ c, 2654435761);
      b = Math.imul(b ^ c, 1597334677);
    }
    a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909);
    b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909);
    return 4294967296 * (2097151 & b) + (a >>> 0);
  }
  function azar(semilla) {
    let e = huella(semilla) >>> 0;
    const r = () => {
      e = (e + 0x6d2b79f5) | 0;
      let t = Math.imul(e ^ (e >>> 15), 1 | e);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    return {
      r,
      n: (a, b) => a + Math.floor(r() * (b - a + 1)),
      el: (l) => l[Math.floor(r() * l.length)],
      mezcla: (l) => J.baraja(l, r),
      varios: (l, n) => J.baraja(l, r).slice(0, n),
    };
  }

  /* ---------- constructores de retos ---------- */
  const doble = (o, campos) => {
    const e = {};
    for (const [k, lista] of campos) {
      if (o[k] === undefined) continue;
      const v = o[k];
      o[k] = lista ? v.map(es) : es(v);
      e[k] = lista ? v.map(en) : en(v);
    }
    return { ...o, en: e };
  };
  const regla = (o) => ({ ...doble(o, [['g'], ['w'], ['p', 1]]), tipo: 'regla' });
  const test = (o) => ({ ...doble(o, [['p'], ['w'], ['c'], ['r', 1]]), tipo: 'test' });
  const ord = (o) => ({ ...doble({ x: [], ...o }, [['g'], ['w'], ['z', 1], ['x', 1]]), tipo: 'ord' });
  const esc = (o) => ({ ...doble(o, [['g'], ['w'], ['c'], ['f'], ['ac', 1]]), tipo: 'esc' });

  /* ---------- familias que se agotan: listas y tablas ---------- */
  const lista = (l) => {
    let cola;
    return (R) => (cola ||= R.mezcla(l)).pop();
  };
  /* buena + tres distintas de la buena y entre sí, en los dos idiomas */
  function opciones(R, buena, resto) {
    const r = [buena];
    for (const x of R.mezcla(resto)) if (r.length < 4 && !r.some((y) => es(y) === es(x) || en(y) === en(x))) r.push(x);
    return r.length === 4 ? r : null;
  }
  /* Tabla [a, b, porqué]: pregunta b sabiendo a y, si b no se repite, a sabiendo b */
  const tabla = (filas, deA, deB) => {
    let cola;
    return (R) => {
      if (!cola) {
        cola = [];
        for (const [a, b, w] of filas) {
          if (deA)
            cola.push({
              p: deA(a),
              r: opciones(
                R,
                b,
                filas.map((f) => f[1]),
              ),
              w,
            });
          if (deB && filas.filter((f) => es(f[1]) === es(b)).length === 1)
            cola.push({
              p: deB(b),
              r: opciones(
                R,
                a,
                filas.map((f) => f[0]),
              ),
              w,
            });
        }
        cola = R.mezcla(cola.filter((x) => x.r));
      }
      const x = cola.pop();
      return x && test({ ...x, w: x.w || [`${es(x.r[0])}.`, `${en(x.r[0])}.`] });
    };
  };
  /* Preguntas sueltas: [p, [buena, mala, mala, mala], w, código] con textos en pareja */
  const sueltas = (l) => lista(l.map(([p, r, w, c]) => test({ p, r, w, ...(c ? { c } : {}) })));
  /* Un proceso largo da muchos retos: se piden solo unos pasos, en orden */
  const tramos = (procesos, min, max) => (R) => {
    const { g, z, x = [], w } = R.el(procesos),
      n = Math.min(z.length, R.n(min, max)),
      van = new Set(R.varios([...z.keys()], n));
    return ord({ g, z: z.filter((_, i) => van.has(i)), x: R.varios(x, 1), w });
  };

  /* ---------- registro ---------- */
  const fams = {};
  /* modo: 'regla' (se reparte entre los cinco modos), 'test', 'piezas' o 'mano' */
  const familia = (t, d, modo, nombre, peso, fn, lec) => {
    for (const x of [].concat(d)) (fams[`${t}-${x}-${modo}`] ||= []).push({ nombre, peso, fn, lec });
  };
  const plano = (l) => l.trim().split(/\s+/).sort().join(' ');
  const clave = (x) =>
    x.clave ||
    (x.tipo === 'regla' ? x.l.map(plano).join('\n') : [x.p || x.g, x.c, x.tipo === 'ord' && x.z.join()].filter(Boolean).join('|'));

  function llena(lista, total, R, vistos) {
    const out = [];
    let vivas = lista.slice();
    while (out.length < total && vivas.length)
      vivas = vivas.filter((f) => {
        for (let i = 0; i < f.peso; i++) {
          let x,
            k,
            n = 0;
          do {
            x = f.fn(R);
            k = x && clave(x);
          } while (x && vistos.has(k) && ++n < 80);
          if (!x || n >= 80) return false;
          vistos.add(k);
          out.push({
            ...x,
            id: 'g' + huella(k + '|' + (x.g || x.p) + ({ esc: '|esc', ord: '|ord' }[x.tipo] || '')).toString(36),
            fam: f.nombre,
            lec: f.lec,
          });
        }
        return true;
      });
    return out.slice(0, total);
  }

  /* ---------- retos escritos a mano ---------- */
  const NIVEL = {
    // los que no son de Fácil
    Media:
      'ti7 ti9 ts3 ts4 ts5 ts6 ts8 tq5 tq6 tw3 tw4 tp1 tp3 tp5 tt1 tt3 tt5 kc1 kc3 kc11 kc6 kc7 ka3 kh2 kd2 kd4 kr3 kr5 kf3 kf5 ti8 ts7 tq1 tq2 ow3 op1 op2 ot2 ot4 oc4 oa1 od1 or2 or3 of1 of3 ep2 ep5 et3 et5 ew4 ec4 ec6 eh4 ef3',
    Examen: 'tp6 tp7 tp2 tt2 tt4 kc8 kc10 ka4 ka5 kh3 kr6 kf6 op3 op4 oc5 oa2 od2 or1 or4 of2 oh1 ep3 ep6 et6 nd4 ef1',
  };
  const DE = Object.fromEntries(Object.entries(NIVEL).flatMap(([d, s]) => s.split(' ').map((id) => [id, d])));
  const amano = (d) => (x) => (DE[x.id] || 'Fácil') === d;

  /* ---------- banco: B[programa][dificultad][modo] = [retos] ---------- */
  function crea() {
    const B = {};
    for (const t of ['ipt', 'sno', 'squ', 'pro', 'cri']) {
      const bloques = { pro: C.PRO, cri: C.CRI }[t];
      B[t] = {};
      difs(t).forEach((d, i) => {
        const R = azar(`${t}-${d}`),
          vistos = new Set(),
          b = (B[t][d] = {});
        const mete = (modo, propias, total) => {
          propias.forEach((x) => vistos.add(clave(x)));
          b[modo] = [...propias, ...llena(fams[`${t}-${d}-${modo}`] || [], total - propias.length, R, vistos)];
        };
        if (bloques) {
          const de = (campo, tipo) =>
            bloques.flatMap((x) => (campo === 'test' ? C.TEST[x.k] : x[campo]).map((y) => ({ ...y, tipo, lec: x.k })));
          const fijas = (l) => l.filter((x) => (!x.sorteo || x.id === 'nd4') && amano(d)(x));
          mete('test', fijas(de('test', 'test')), 170);
          mete('piezas', fijas(de('ord', 'ord')), 170);
          mete('mano', fijas(de('esc', 'esc')), 170);
        } else {
          const lec = i ? [t + 1, t + 2].filter((k) => C.LECCION[k]) : [t];
          const propias = J.RETOS[t][i].map((x) => ({ ...x, tipo: 'regla', fam: x.id }));
          propias.forEach((x) => vistos.add(clave(x)));
          /* un sexto lote alimenta las preguntas de «¿qué línea hace esto?» */
          const todas = llena(fams[`${t}-${d}-regla`], 6 * POR_MODO, R, vistos).sort((a, c) =>
            a.fam < c.fam ? -1 : a.fam > c.fam ? 1 : 0,
          );
          REGLAS.forEach((m, k) => (b[m] = [...propias, ...todas.filter((_, n) => n % 6 === k)]));
          const lote = todas.filter((_, n) => n % 6 === 5);
          familia(t, d, 'test', 'cual', 2, cual(t, lote));
          familia(t, d, 'test', 'pieza', 1, pieza(t, [...propias, ...todas]));
          mete(
            'test',
            C.TEST[t].filter(amano(d)).map((x) => ({ ...x, tipo: 'test' })),
            170,
          );
          for (const m in b) b[m] = b[m].map((x) => ({ ...x, lec }));
        }
        for (const m in b) b[m] = b[m].map((x) => ({ fam: x.id, ...x, t }));
      });
    }
    return B;
  }

  /* «¿Qué línea hace esto?»: la buena y tres con una pieza cambiada */
  function cual(t, lote) {
    const sig = lista(lote.filter((x) => x.l.length === 1));
    return function otra(R) {
      const it = sig(R);
      if (!it) return;
      const ps = J.piezas(t, it.l[0]),
        malas = [];
      ps.forEach((p, k) =>
        J.trampas(t, [p])
          .sort()
          .forEach((y) => {
            const l = ps
              .map((x, n) => (n === k ? y : x))
              .join(' ')
              .replace('( ', '(')
              .replace(' )', ')');
            if (J.corrige(t, it.l, l, it.n).length) malas.push(l);
          }),
      );
      const r = opciones(R, it.l[0], malas);
      return r
        ? test({ p: [`¿Qué línea hace esto? ${it.g}`, `Which line does this? ${it.en.g}`], r, w: [it.w, it.en.w], cod: true })
        : otra(R);
    };
  }
  /* «¿Qué significa esta parte?», una vez por pieza */
  function pieza(t, retos) {
    const I = nodo ? require('./i18n.js') : root.I,
      par = (s) => [s, I.en(s)];
    let cola;
    return (R) => {
      if (!cola) {
        const v = new Map();
        for (const x of R.mezcla(retos))
          for (const l of x.l)
            for (const p of J.piezas(t, l)) if (!/^(iptables|snort|any|\d.*|[()]|"\S*|\w+)$/.test(p) && !v.has(p)) v.set(p, l);
        const glosas = [...new Set([...v.keys()].map((p) => J.glosa(t, p)))].map(par),
          usos = {};
        cola = R.mezcla([...v])
          .filter(([p]) => (usos[J.glosa(t, p)] = (usos[J.glosa(t, p)] || 0) + 1) <= 2)
          .map(([p, l]) => {
            const g = par(J.glosa(t, p)),
              r = opciones(R, g, glosas);
            return r && test({ p: [`¿Qué indica «${p}»?`, `What does “${p}” mean?`], r, w: [`${p}: ${g[0]}.`, `${p}: ${g[1]}.`], c: l });
          })
          .filter(Boolean);
      }
      return cola.pop();
    };
  }

  const API = { DIF, difs, REGLAS, POR_MODO, familia, regla, test, ord, esc, lista, tabla, sueltas, tramos, opciones, azar, huella, crea };
  if (nodo) module.exports = API;
  else root.BANCO = API;
})(this);
