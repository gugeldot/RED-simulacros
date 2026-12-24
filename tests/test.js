// npm test — comprueba que cada solución vale (escrita y con piezas) y que cada trampa falla
const J = require('../js/corrector.js'),
  LARGAS = require('./reglas-largas.js');
const RETOS = Object.fromEntries(Object.entries(J.RETOS).map(([t, l]) => [t, [...l, LARGAS[t]]]));
let n = 0,
  mal = 0;
const ok = (c, m) => {
  n++;
  if (!c) {
    mal++;
    console.log('FALLO', m);
  }
};
const ids = new Set();
for (const t in RETOS)
  RETOS[t].flat().forEach((r) => {
    ok(!ids.has(r.id), 'id repetido ' + r.id);
    ids.add(r.id);
    ok(r.l.length === 1 || r.p?.length === r.l.length, r.id + ' subenunciados');
    ok(!J.corrige(t, r.l, r.l.join('\n'), r.n, r.ord).length, r.id + ' solución: ' + J.corrige(t, r.l, r.l.join('\n'), r.n, r.ord));
    for (let z = 0; z < 5; z++) {
      const m = J.estropea(t, r);
      ok(m && m.ps[m.k] !== m.bien, r.id + ' cazar');
    }
    if (r.ord) ok(J.corrige(t, r.l, r.l.slice().reverse().join('\n'), r.n, true).length, r.id + ' orden');
    r.l.forEach((l, i) => {
      const ps = J.piezas(t, l);
      ok(!J.corrige(t, [l], ps.join(' '), r.n).length, r.id + ' piezas ' + JSON.stringify(ps));
      ps.forEach((p) => ok(J.glosa(t, p), r.id + ' sin glosa: ' + p));
      ok(J.trampas(t, ps).length >= 1, r.id + ' sin trampas');
      ps.forEach((p, k) => {
        if (!/^any/.test(p) && !r.opc?.test(p))
          ok(J.corrige(t, [l], ps.filter((_, x) => x !== k).join(' '), r.n).length, r.id + ' acepta sin ' + p);
        J.trampas(t, [p]).forEach((d) => {
          const q = ps.slice();
          q[k] = d;
          ok(J.corrige(t, [l], q.join(' '), r.n).length, r.id + ` acepta ${d} por ${p}`);
        });
      });
    });
  });
const R = (id) => {
  for (const t in RETOS) for (const r of RETOS[t].flat()) if (r.id === id) return [t, r.l, r.n];
};
const si = (id, x) => {
  const [t, l, f] = R(id);
  const e = J.corrige(t, l, x, f);
  ok(!e.length, id + ' debería valer: ' + x + ' → ' + e);
};
const no = (id, x, re) => {
  const [t, l, f] = R(id);
  const e = J.corrige(t, l, x, f);
  ok(e.length && re.test(e.join(' ')), id + ' aviso inesperado: ' + e);
};
si('i8', 'sudo iptables -t filter -A INPUT -m conntrack --ctstate NEW -p tcp --dport http -j ACCEPT');
si('i9', 'iptables -A INPUT -p tcp -s 10.5.2.50/32 --dport 22 -m state --state ESTABLISHED,NEW -j ACCEPT');
si('i15', R('i15')[1].slice().reverse().join('\n'));
no('i8', 'iptables -A INPUT --dport 80 -p tcp -m state --state NEW -j ACCEPT', /antes de/);
no('i8', 'iptables -A FORWARD -p tcp --dport 80 -m state --state NEW -j ACCEPT', /cadena/);
no('i8', 'iptables -A INPUT -p tcp --dport 80 --state NEW -j ACCEPT', /-m state/);
si('s1', 'snort -v -d -e');
si('s4', 'alert tcp any any -> 192.168.1.0/24 22 (sid:1000005;rev:3;\n msg:“otro texto”;)');
no('s4', 'alert tcp any any -> 192.168.1.0/24 22 (msg:"x"; sid:5; rev:1;)', /reservados/);
no('s4', 'alert tcp any any -> 192.168.1.0/24 22 (msg:"x"; sid:1000005; rev:1)', /punto y coma/);
si('q14', 'http_access allow password localnet !extens !malas !vetados');
no(
  'q17',
  [
    'acl vetados dstdomain "/etc/squid/restric-dominios"',
    'http_access allow localnet',
    'http_access deny vetados',
    'http_access deny all',
  ].join('\n'),
  /orden/,
);
no('q5', 'acl vetados dstdomain /etc/squid/restric-dominios', /comillas/);
// casos de corrección finos
const A = 'alert tcp $RED_EXTERNA any -> $SERV_WEB 8180 (msg:"x"; flow:to_server,established; ',
  F = ' sid:1000009; rev:1;)';
si('b2', A + 'content:"GET /manager/html"; offset:0;' + F);
no('b2', A + 'content:"GET /manager/html"; depth:20;' + F, /escríbelo/);
no('b2', A + 'content:"GET /manager/html"; offset:0; depth:200;' + F, /depth/);
si(
  'b3',
  A +
    'content:"PUT"; offset:0; depth:4; content:"metasploit"; offset:0; depth:256; content:"WEB-INF"; depth:256; content:"/manager/deploy/?path=/"; offset:3; depth:256;' +
    F,
);
{
  const [t, l, f] = R('b3');
  const e = J.corrige(
    t,
    l,
    A +
      'content:"PUT"; offset:0; depth:3; content:"/manager/deploy/?path=/"; distance:0; within:256; content:"WEB-INF"; distance:0; within:256; content:"metasploit"; distance:0; within:256;' +
      F,
    f,
  );
  ok(e.length === 3 && J.nota('sno', e) === 0, 'distance/within puntúa 0 ' + e);
}
no('b4', 'alert tcp $RED_LOCAL any -> $RED_EXTERNA 6800:7000 (msg:"x"; content:"JOIN";' + F, /pcre/);
si('b1', R('b1')[1].slice().reverse().join('\n').replace('$RED_LOCAL,$RED_DMZ', '$RED_DMZ, $RED_LOCAL'));
si('a6', R('a6')[1].join('\n').replace('-d 10.5.0.0/24', '-d 10.5.0.0/16'));
no('a6', R('a6')[1].join('\n').replace('-d 10.5.0.0/24', '-d 0.0.0.0/0'), /destino/);
no('a6', R('a6')[1].join('\n').replace('PREROUTING -i eth2', 'PREROUTING -i eth2 -o eth0'), /interfaz de salida/);
si('a9', R('a9')[1].join('\n').replaceAll('-s 10.5.0.254 ', ''));
no('a4', R('a4')[1].join('\n').replaceAll('ESTABLISHED', 'ESTABLISHED,RELATED'), /a secas/);
ok(J.nota('ipt', ['Revisa la cadena: x']) === 0.5 && J.nota('ipt', ['a', 'b']) === 0.5 && J.nota('ipt', ['a', 'b', 'c']) === 0, 'rúbrica');
if (require('fs').existsSync(__dirname + '/../js/conceptos.js')) {
  const C = require('../js/cripto.js');
  for (const q of [...Object.values(C.TEST).flat()]) {
    ok(!ids.has(q.id), 'id ' + q.id);
    ids.add(q.id);
    ok(q.r.length === 4 && new Set(q.r).size === 4 && q.w, q.id + ' opciones');
  }
  for (const b of [...C.PRO, ...C.CRI]) {
    b.ord.forEach((o) => {
      ok(!ids.has(o.id), o.id);
      ids.add(o.id);
      ok(!o.x.some((x) => o.z.includes(x)), o.id);
    });
    b.esc.forEach((o) => {
      ok(!ids.has(o.id), o.id);
      ids.add(o.id);
      const x = C.sortea(o);
      ok(C.vale(x, x.ac[0]) && !C.vale(x, 'zzz'), o.id);
    });
  }
}
{
  const pt = (id, x) => {
    const [t, l, f] = R(id);
    return J.nota(t, J.fallos(t, l, x, J.corrige(t, l, x, f)));
  };
  for (const t in RETOS)
    for (const x of RETOS[t].flat())
      if (x.l.flatMap((l) => J.piezas(t, l)).length > 5) ok(pt(x.id, 'hola') === 0, x.id + ' texto sin sentido puntúa');
  ok(pt('s4', 'alert tcp any any -> 192.168.1.0/24 22 (msg:"x"; sid:1000005; rev:1)') === 0.7, 'un ; olvidado es un fallo');
  ok(pt('i8', 'iptables -A INPUT -p tcp --dport 80 --state NEW -j ACCEPT') === 0.75, 'falta -m state: un fallo');
}
// ---- inglés: todo traducido, incluidos los avisos del corrector
const I = require('../js/i18n.js'),
  C = require('../js/cripto.js');
I.idioma = 'en';
const vistos = new Set();
const tr = (x, de) => {
  if (!vistos.has(x)) {
    vistos.add(x);
    ok(I.T(x) !== x, 'sin traducir (' + de + '): ' + x);
  }
};
const forma = (id, a, k) => {
  const b = I.EN.items[id]?.[k];
  ok(Array.isArray(a) ? Array.isArray(b) && a.length === b.length : typeof b === 'string' && b, id + '.' + k + ' en inglés');
};
for (const t in J.RETOS)
  for (const x of J.RETOS[t].flat()) {
    forma(x.id, x.g, 'g');
    forma(x.id, x.w, 'w');
    if (x.p) forma(x.id, x.p, 'p');
    const L = I.loc(x);
    ok(!J.corrige(t, L.l, L.l.join('\n'), x.n, x.ord).length, x.id + ' solución en inglés');
    x.l.forEach((l) => {
      const m = l.match(/msg:"([^"]*)"/);
      if (m) ok(I.EN.msg[m[1]], 'msg ' + m[1]);
      const ps = J.piezas(t, l);
      ps.forEach((p, k) => {
        const g = J.glosa(t, p);
        if (!['anotar'].includes(g)) tr(g, 'glosa');
        for (const y of ['', ...J.trampas(t, [p])]) {
          const q = ps.slice();
          q[k] = y;
          J.corrige(t, [l], q.join(' '), x.n).forEach((a) => tr(a, 'aviso'));
        }
      });
    });
    for (const y of [
      'hola',
      'iptables -A input',
      'iptables -A nada',
      'iptables -A INPUT -m otro -j ACCEPT',
      'iptables -A INPUT -m state -j ACCEPT',
      'iptables -A INPUT -j drop',
      'iptables -s',
      'iptables -A INPUT -n',
      'iptables -A INPUT -A INPUT',
      'iptables -A INPUT --state NEW',
      'iptables -A INPUT -m state --state NEW, ESTABLISHED',
      'snort x',
      'snort -l',
      'snort -z',
      'alert (',
      'alert tcp any any <- any any (msg:"x";)',
      'alert tcp any any - any any (msg:"x";)',
      'alert tcp any any -> any any (msg:"x;)',
      'alert tcp any any -> any any (msg:x;)',
      'alert tcp any any -> any any (content:x;)',
      'alert tcp any any -> any any (nocase;)',
      'alert tcp any any -> any any (content:"x"; depth:a;)',
      'alert tcp any any -> any any (sid:1;)',
      'alert tcp any any -> any any (rev:a;)',
      'alert tcp any any -> any any (rev:1; rev:1;)',
      'alert tcp any any -> any any (cosa:1;)',
      'alert tcp any any -> any any (9;)',
      'alert tcp any any -> any any (pcre:x;)',
      'alert tcp any any -> any any (pcre:"/x/"; msg:"a"; content:"x";)',
      'ipvar',
      'ipvar $A 1',
      'ipvar A 1',
      'acl',
      'acl src a b',
      'acl a b c',
      'acl a src /x',
      'http_access x',
      'http_access deny',
      'http_access deny ! a',
      'http_acces',
      'http_port 1',
      'acl a src 1',
      'http_access deny z',
    ])
      J.corrige(t, x.l, y, x.n).forEach((a) => tr(a, 'aviso'));
  }
for (const x of Object.values(C.TEST).flat()) {
  forma(x.id, x.p, 'p');
  forma(x.id, x.r, 'r');
  forma(x.id, x.w, 'w');
  ok(new Set(I.loc(x).r).size === 4, x.id + ' opciones en inglés');
}
for (const b of [...C.PRO, ...C.CRI]) {
  b.ord.forEach((x) => {
    forma(x.id, x.g, 'g');
    forma(x.id, x.w, 'w');
    const L = I.loc(x);
    ok(L.z.length === x.z.length && L.x.length === x.x.length && !L.x.some((y) => L.z.includes(y)), x.id);
  });
  b.esc.forEach((x) => {
    forma(x.id, x.g, 'g');
    forma(x.id, x.w, 'w');
    const L = C.sortea(I.loc(x));
    ok(C.vale(L, L.ac[0]), x.id);
  });
}
for (const k in C.LECCION) {
  const e = I.EN.lecciones[k];
  ok(e && e.length === C.LECCION[k].length && e.every((x) => x.length >= 2), 'lección ' + k);
}
{
  const src = require('fs'),
    app = ['pantallas', 'partida', 'estado'].map((f) => src.readFileSync(`${__dirname}/../js/${f}.js`, 'utf8')).join('\n');
  for (const m of app.matchAll(/\bT\('((?:[^'\\]|\\.)*)'/g)) tr(m[1], 'interfaz');
}
/* Ejercicios con números: se resuelven solo con el enunciado, por otro camino, y los pasos tienen que cuadrar */
{
  const pot = (b, e, m) => Number(BigInt(b) ** BigInt(e) % BigInt(m));
  const busca = (f) => {
    let i = 1;
    while (!f(i)) i++;
    return i;
  };
  const oct = (g) => [...g.matchAll(/[01]{4} [01]{4}/g)].map((m) => parseInt(m[0].replace(' ', ''), 2));
  const bin = (x) =>
    x
      .toString(2)
      .padStart(8, '0')
      .replace(/^(.{4})/, '$1 ');
  const todos = (v, g) => bin(oct(g).reduce((a, b) => a ^ b));
  const resuelve = {
    nx1: todos,
    nx2: todos,
    nx3: todos,
    na2: todos,
    na1: (v, g) => {
      const l = g.match(/: ([0-9A-F ]+)\./)[1].split(' ');
      for (let i = 1; i < +g.match(/fila (\d)/)[1]; i++) l.push(l.shift());
      return l.join(' ');
    },
    na3: (v, g) => +g.match(/de (\d+) bits/)[1] / 32 + 6,
    nd0: (v, g) => +g.match(/(\d+) mod/)[1] % +g.match(/mod (\d+)/)[1],
    nd1: (v) => pot(v.α, v.a, v.p),
    nd2: (v, g) => pot(+g.match(/recibe (\d+)/)[1], v.a, v.p),
    nd3: (v) => pot(v.α, v.a * v.b, v.p),
    nd4: (v) => pot(v.α, v.a * v.b, v.p),
    nr1: (v) => v.p * v.q,
    nr2: (v) => v.p * v.q - v.p - v.q + 1,
    nr3: (v) => busca((d) => (d * v.e) % v.Φ === 1),
    nr4: (v) => pot(v.M, v.e, v.n),
    nr5: (v) => busca((m) => pot(m, v.e, v.n) === v.C),
    nr6: (v) => busca((s) => pot(s, v.e, v.n) === v.H),
    nr7: (v) => pot(v.S, v.e, v.n),
  };
  const calcula = (t) => Function(`return ${t.replace(/−/g, '-').replace(/·/g, '*').replace(/\^/g, '**').replace(/\d+/g, '$&n')}`)();
  for (const o of C.CRI.flatMap((b) => b.esc).filter((x) => x.sorteo))
    for (let i = 0; i < 300; i++) {
      const x = C.sortea(o),
        v = Object.fromEntries([...x.g.matchAll(/([\wα-ωΦ]+) = (\d+)/g)].map((m) => [m[1], +m[2]]));
      ok(String(resuelve[o.id](v, x.g)) === x.ac[0] && !/[{}]/.test(x.g), `${o.id}: ${x.g} → ${x.ac[0]}`);
      ok(C.vale(x, 'K = ' + x.ac[0]) && !C.vale(x, x.ac[0] + '1'), o.id + ' respuesta');
      ok(x.pasos.at(-1).endsWith(x.ac[0]), `${o.id} pasos: ${x.pasos}`);
      if (!/^n[dr][1-9]/.test(o.id)) continue;
      const n = BigInt(v.n || v.p || 1);
      for (const p of x.pasos.filter((y) => y && !y.includes('✗') && !y.includes('X') && !y.includes('K'))) {
        const [izq, der] = p.replace(/ {2}\(mod.*/, '').split(' ≡ '),
          t = izq.split(' = ').map(calcula);
        if (o.id !== 'nr3') ok(t.every((y) => (y - t[0]) % n === 0n) && (!der || (calcula(der) - t[0]) % n === 0n), `${o.id} paso: ${p}`);
      }
    }
}
for (const x of [...require('../js/banco.js').DIF, ...[...C.PRO, ...C.CRI].map((b) => b.n)])
  if (/[a-záéíóúñ]{4}/.test(x) && x !== 'Diffie-Hellman') tr(x, 'interfaz');
const { total, distintas } = require('./banco.js')(ok, tr);
console.log(`${n} comprobaciones, ${mal} fallos, ${total} preguntas en el banco (${distintas} distintas)`);
process.exit(mal ? 1 : 0);
