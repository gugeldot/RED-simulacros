// Comprueba el banco: cantidad, que no se repita nada, que toda solución valga y toda trampa falle, y que
// la respuesta sea la correcta recalculándola aparte, solo con lo que lee el jugador
const J = require('../js/corrector.js'),
  C = require('../js/cripto.js'),
  I = require('../js/i18n.js'),
  BANCO = require('../js/banco.js');
for (const f of ['reglas', 'test', 'pro', 'cri']) require(`../js/banco-${f}.js`);

module.exports = (ok, tr) => {
  const pot = (b, e, m) => Number(BigInt(b) ** BigInt(e) % BigInt(m));
  const dentro = (ip, r) => ip.startsWith(r.replace(/0\/24$/, '')) && (r.endsWith('/24') || ip === r);
  const B = BANCO.crea();
  const vistos = new Map();
  let total = 0;
  const limpio = (x, de) => {
    for (const s of [x].flat()) ok(typeof s === 'string' && s && !/undefined|NaN|\[object|null/.test(s), `${de}: ${s}`);
  };
  for (const t in B)
    for (const d in B[t])
      for (const m in B[t][d]) {
        const l = B[t][d][m],
          de = `${t} ${d} ${m}`;
        ok(l.length >= 150 && l.length <= 200, `${de}: ${l.length} preguntas`);
        ok(new Set(l.map((x) => x.id)).size === l.length, de + ': id repetidos');
        const enun = l.map((x) =>
          [
            x.p && x.tipo === 'test' ? x.p : x.g,
            x.c,
            x.tipo === 'ord' ? x.z.slice().sort().join() : '',
            /elegir|secrecy|cambiar|grave|atacar|vuelta/.test(x.p) ? x.r?.join() : '',
          ].join('|'),
        );
        enun.forEach((e, i) => ok(enun.indexOf(e) === i, `${de}: enunciado repetido: ${e}`));
        for (const x of l) {
          total++;
          const nuevo = !vistos.has(x.id);
          ok(nuevo || vistos.get(x.id).tipo === x.tipo, `${de}: ${x.id} es de dos tipos`);
          vistos.set(x.id, x);
          if (nuevo) revisa(x, de);
        }
      }

  function revisa(x, de) {
    const e = { ...x, ...x.en },
      id = `${de} [${x.fam}] ${x.g || x.p}`;
    if (x.en) {
      for (const k of Object.keys(x.en)) (limpio(x[k], id), limpio(x.en[k], id + ' (en)'));
      const ing = [e.g, e.p, e.w, e.r, e.z, e.x, e.f]
        .flat()
        .filter(Boolean)
        .join(' ')
        .replace(/Raúl|Iván/g, '');
      ok(!/[áéíóúñ¿¡«»]/i.test(ing), id + ' sin traducir: ' + ing);
    }
    if (x.tipo === 'test') for (const y of [x, e]) ok(y.r.length === 4 && new Set(y.r).size === 4 && y.w, id + ' opciones: ' + y.r);
    else if (x.tipo === 'ord')
      for (const y of [x, e]) {
        ok(new Set(y.z).size === y.z.length && !y.x.some((z) => y.z.includes(z)), id + ' piezas ' + y.z + ' / ' + y.x);
        ok(y.z.length > 2, id + ' corto');
      }
    else if (x.tipo === 'esc')
      for (const y of [x, e]) {
        const z = C.sortea(y);
        ok(C.vale(z, z.ac[0]) && !C.vale(z, 'zzz'), id);
      }
    else {
      ok(x.l.length === 1 || (x.p?.length === x.l.length && (!x.en || x.en.p.length === x.l.length)), id + ' subenunciados');
      const av = J.corrige(x.t, x.l, x.l.join('\n'), x.n, x.ord);
      ok(!av.length, id + ' solución: ' + av);
      const r = J.estropea(x.t, x);
      ok(r && r.ps[r.k] !== r.bien, id + ' cazar');
      if (x.ord) ok(J.corrige(x.t, x.l, x.l.slice().reverse().join('\n'), x.n, true).length, id + ' orden');
      x.l.forEach((s) => {
        const ps = J.piezas(x.t, s);
        ok(!J.corrige(x.t, [s], ps.join(' '), x.n).length, id + ' piezas');
        ok(J.trampas(x.t, ps).length, id + ' sin trampas');
        ps.forEach((p, k) => {
          const g = J.glosa(x.t, p);
          ok(g, id + ' sin glosa ' + p);
          if (g) tr(g, 'glosa');
          const con = (y) => J.corrige(x.t, [s], ps.map((z, n) => (n === k ? y : z)).join(' '), x.n);
          if (!/^any/.test(p) && !x.opc?.test(p)) ok(con('').length, id + ' acepta sin ' + p);
          J.trampas(x.t, [p]).forEach((y) => {
            const a = con(y);
            ok(a.length, `${id} acepta ${y} por ${p}`);
            a.forEach((z) => tr(z, 'aviso'));
          });
        });
      });
    }
    aparte(x, id);
  }

  /* ---------- la respuesta, calculada de otra manera ---------- */
  function aparte(x, id) {
    const p = x.p || x.g,
      da = (v) => ok(String(v) === (x.tipo === 'test' ? x.r[0] : x.ac[0]), `${id} | ${x.c || ''} → ${x.r?.[0] || x.ac?.[0]}, y sale ${v}`),
      v = Object.fromEntries([...String(p).matchAll(/([A-Zαa-zΦ]\d?) = (\d+)/g)].map((m) => [m[1], +m[2]]));
    if (/^(recorre|quien)$/.test(x.fam)) {
      const [, es, s] = p.match(/paquete(?: (\w+))? de ([\d.]+) a/),
        puerto = p.match(/(\w+) (\d+)\)/),
        cad = /propio cortafuegos/.test(p) ? 'INPUT' : 'FORWARD',
        [pol, ...rs] = x.c.split('\n');
      let anota = false,
        gana = -1,
        j = pol.split(' ')[3];
      for (const [i, r] of rs.entries()) {
        const k = r.split(' '),
          a = (o) => (k.includes(o) ? k[k.indexOf(o) + 1] : null);
        if (
          a('-A') !== cad ||
          (a('-s') && !dentro(s, a('-s'))) ||
          (a('--dport') && a('--dport') !== puerto[2]) ||
          (a('-p') && a('-p').toUpperCase() !== puerto[1])
        )
          continue;
        if (a('--state') && !a('--state').split(',').includes(es)) continue;
        if (a('-j') === 'LOG') anota = true;
        else {
          gana = i + 1;
          j = a('-j');
          break;
        }
      }
      if (x.fam === 'quien') return da(gana < 0 ? 'La política por defecto' : `La regla ${gana}`);
      const f = { ACCEPT: 'se acepta', DROP: 'se descarta en silencio', REJECT: 'se rechaza con aviso' }[j];
      return da(anota ? 'Se anota y ' + f : f.replace('se', 'Se'));
    }
    if (x.fam === 'cuantas') {
      const n = +p.match(/llegan (\d+)/)[1],
        c = +x.c.match(/count (\d+)/)[1],
        t = x.c.match(/type (\w+)/)[1];
      let al = 0;
      for (let i = 1; i <= n; i++) if (t === 'limit' ? i <= c : t === 'threshold' ? i % c === 0 : i === c) al++;
      return da(al);
    }
    if (x.fam === 'significa') {
      const [k, , a, , , b, q] = x.c.split(' '),
        n = { any: 'cualquier sitio' };
      const hace = { alert: 'Alerta', log: 'Guarda sin alertar', pass: 'Ignora', drop: 'Bloquea sin avisar', reject: 'Bloquea y avisa al remitente' }[k];
      ok(x.c.includes(`msg:"${x.r[0].split(': ')[1].split(' de ')[0]}"`) && +q > 0, id);
      return da(`${hace}: ${x.c.match(/msg:"(.+?)"/)[1]} de ${n[a] || a} a ${n[b] || b}`);
    }
    if (x.fam === 'contenido') {
      const y = x.c.match(/content:"(.+?)"/)[1],
        o = +(x.c.match(/offset:(\d+)/)?.[1] || 0),
        d = x.c.match(/depth:(\d+)/)?.[1];
      ok(!d || +d === y.length, id + ' ' + x.c);
      return da(d ? `Si los ${d} primeros bytes son «${y}»` : o ? `Si «${y}» aparece a partir del byte ${o}` : `Si «${y}» aparece en cualquier parte`);
    }
    if (x.fam === 'posicion') {
      const [, y, z, o, i, n] = x.c.match(/content:"(.+?)"; content:"(.+?)"; (\w+):(\d+); \w+:(\d+);/);
      ok(+n >= z.length, id + ' no cabe: ' + x.c);
      return da(`${o === 'distance' ? `Tras «${y}»` : 'Desde el inicio'}: salta ${i} bytes y mira ${n}`);
    }
    if (x.fam === 'acceso') {
      const lee = (re) => (p.match(re)?.[1] || '').split(', '),
        si = lee(/cumple: ([^.]+)\./),
        l = x.c.split('\n').map((z) => z.split(' ').slice(1));
      const i = l.findIndex(([, ...k]) => k.every((z) => z === 'all' || (z[0] === '!' ? !si.includes(z.slice(1)) : si.includes(z))));
      return da(`Línea ${i + 1}: ${l[i][0] === 'allow' ? 'permite' : 'deniega'}`);
    }
    if (x.fam === 'horario' && x.tipo === 'test') {
      const [, d, h] = p.match(/el (\S+) a las (\d\d:\d\d)/),
        [, dias, a, b] = x.c.match(/time (\w+) (\d\d:\d\d)-(\d\d:\d\d)/),
        L = { domingo: 'S', lunes: 'M', martes: 'T', miércoles: 'W', jueves: 'H', viernes: 'F', sábado: 'A' }[d];
      const D = dias.includes(L),
        H = h >= a && h <= b;
      return da(D && H ? 'Sí' : H ? 'No: ese día no' : D ? 'No: a esa hora no' : 'No: ni el día ni la hora');
    }
    if (x.fam === 'dnat') return da(x.c.match(/--to-destination (\S+)/)[1]);
    if (x.fam === 'snat' && x.tipo === 'test') return da(x.c.match(/--to-source (\S+)/)[1]);
    if (x.fam === 'suite-parte') {
      const [, k, f, r] = x.c.match(/^TLS_(\w+?)_(\w+?)_WITH_(\w+)$/),
        i = r.lastIndexOf('_');
      return da(/integridad/.test(p) ? r.slice(i + 1) : /cifra/.test(p) ? r.slice(0, i) : /autentica/.test(p) ? f : k);
    }
    if (x.fam === 'suite-entera') {
      const [, k, f, c, h] = p.match(/: (\w+) para la clave, firma (\w+), (\S+) y (\S+)\.$/);
      return da(`TLS_${k}_${f}_WITH_${c.replace(/-/g, '_')}_${h === 'SHA-1' ? 'SHA' : h.replace('-', '')}`);
    }
    if (x.fam === 'version') {
      const V = ['SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3'],
        tope = V.indexOf(p.match(/hasta (.+?)\./)[1] + p.match(/hasta .+?(\.\d)/)[1]);
      return da(V.filter((z, i) => i <= tope && p.split('Servidor:')[1].includes(z)).at(-1));
    }
    if (x.fam === 'e-valido') {
      const f = (v.p - 1) * (v.q - 1);
      return x.r.forEach((e, i) => {
        let m = 0;
        for (let k = 1; k <= +e; k++) if (+e % k === 0 && f % k === 0) m = k;
        ok((m === 1) === !i, id + ' e=' + e);
      });
    }
    if (!x.num) return;
    if (x.fam === 'resto') return da(+p.match(/es (\d+)/)[1] % +p.match(/mod (\d+)/)[1]);
    if (x.fam === 'n-fi') return da(/Φ/.test(p) ? v.p * v.q - v.p - v.q + 1 : v.p * v.q);
    if (x.fam === 'dh-envio') return da(pot(v.α, v.a ?? v.b, v.p));
    if (x.fam === 'dh-clave') return da(pot(+p.match(/recibe (\d+)/)[1], v.a, v.p));
    if (x.fam === 'dh-entero') return da(pot(v.α, v.a * v.b, v.p));
    const inv = (e, f) => {
      let d = 1;
      while ((d * e) % f !== 1) d++;
      return d;
    };
    if (x.fam === 'inverso') return da(inv(v.e, v.Φ));
    if (x.fam === 'rsa-claves') return da(inv(v.e, (v.p - 1) * (v.q - 1)));
    const busca = (s) => {
      for (let m = 0; m < v.n; m++) if (pot(m, v.e, v.n) === s) return m;
    };
    if (x.fam === 'rsa-cifrar') return da(v.M ? pot(v.M, v.e, v.n) : busca(v.C));
    if (x.fam === 'romper') return da(busca(v.C));
    if (x.fam === 'rsa-firma') return da(v.H ? busca(v.H) : pot(v.S, v.e, v.n));
    if (/^(xor|addroundkey|reutilizar)$/.test(x.fam))
      return da(
        [...p.matchAll(/[01]{4} [01]{4}/g)]
          .map((m) => parseInt(m[0].replace(' ', ''), 2))
          .reduce((a, b) => a ^ b)
          .toString(2)
          .padStart(8, '0')
          .replace(/^(.{4})/, '$1 '),
      );
    if (x.fam === 'shiftrows') {
      const l = p.match(/: ([0-9A-F ]+)\./)[1].split(' ');
      for (let i = 1; i < +p.match(/fila (\d)/)[1]; i++) l.push(l.shift());
      return da(l.join(' '));
    }
    if (x.fam === 'bloques') {
      const b = / DES| 3DES/.test(p) ? 8 : 16;
      let k = 0;
      for (let t = +p.match(/de (\d+) bytes/)[1]; t > 0; t -= b) k++;
      return da(k);
    }
    ok(false, 'cálculo sin comprobar: ' + x.fam);
  }
  return { total, distintas: vistos.size, B };
};
