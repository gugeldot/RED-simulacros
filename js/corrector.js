/* Corrige por significado: el orden de las condiciones y las formas equivalentes dan igual. */
(function (root) {
  'use strict';
  /* ---------- utilidades ---------- */
  const limpia = (s) =>
    s
      .replace(/[“”«»]/g, '"')
      .replace(/[‘’]/g, "'")
      .replace(/→/g, '->')
      .replace(/[—–]/g, '--')
      .replace(/\u00a0/g, ' ')
      .trim();
  const trozos = (s) => s.match(/"[^"]*"|[^\s"]+/g) || [];
  class Err extends Error {}
  const falla = (m) => {
    throw new Err(m);
  };

  /* ---------- iptables ---------- */
  const NOM = {
    v: 'el modo detallado (-v)',
    t: 'la tabla (-t)',
    cmd: 'el comando (-A, -D, -P…)',
    chain: 'la cadena',
    p: 'el protocolo (-p)',
    s: 'la IP de origen (-s)',
    d: 'la IP de destino (-d)',
    i: 'la interfaz de entrada (-i)',
    o: 'la interfaz de salida (-o)',
    sport: 'el puerto de origen (--sport)',
    dport: 'el puerto de destino (--dport)',
    state: 'el estado (-m state --state)',
    j: 'la acción (-j)',
    todest: 'el nuevo destino (--to-destination)',
    tosrc: 'el nuevo origen (--to-source)',
    toport: 'el nuevo puerto (--to-port)',
    pol: 'la política (DROP o ACCEPT)',
  };
  const LARGO = {
    '--table': '-t',
    '--append': '-A',
    '--delete': '-D',
    '--policy': '-P',
    '--flush': '-F',
    '--list': '-L',
    '--insert': '-I',
    '--protocol': '-p',
    '--source': '-s',
    '--destination': '-d',
    '--in-interface': '-i',
    '--out-interface': '-o',
    '--jump': '-j',
    '--source-port': '--sport',
    '--destination-port': '--dport',
    '--to-ports': '--to-port',
  };
  const CAD = ['PREROUTING', 'INPUT', 'FORWARD', 'OUTPUT', 'POSTROUTING'];
  const SERV = { ssh: '22', http: '80', https: '443', telnet: '23', domain: '53', ftp: '21' };
  function pIpt(txt) {
    let k = trozos(txt);
    if (k[0] === 'sudo') k.shift();
    if (k[0] !== 'iptables') falla('Todas las líneas empiezan por iptables, en minúsculas.');
    const r = { t: 'filter' },
      mods = new Set();
    let n = 1;
    const val = (o) => {
      const v = k[n++];
      if (v === undefined || /^-/.test(v)) falla(`A ${o} le falta el valor.`);
      return v;
    };
    const pon = (c, v, o) => {
      if (c in r && c !== 't') falla(`Has puesto ${o} dos veces.`);
      r[c] = v;
    };
    const cadena = (v) => {
      if (!CAD.includes(v)) falla(CAD.includes(v.toUpperCase()) ? 'Las cadenas se escriben en mayúsculas.' : `«${v}» no es una cadena.`);
      return v;
    };
    while (n < k.length) {
      const orig = k[n++],
        o = LARGO[orig] || orig;
      switch (o) {
        case '-t':
          r.t = val(o);
          break;
        case '-A':
        case '-D':
        case '-I':
          pon('cmd', o, 'el comando');
          r.chain = cadena(val(o));
          break;
        case '-P':
          pon('cmd', o, 'el comando');
          r.chain = cadena(val(o));
          r.pol = val('la política -P');
          break;
        case '-F':
        case '-L':
          pon('cmd', o, 'el comando');
          if (k[n] && !/^-/.test(k[n])) r.chain = cadena(k[n++]);
          break;
        case '-n':
        case '-v':
        case '-nv':
        case '-vn':
          if (r.cmd !== '-L') falla(`«${o}» solo tiene sentido al listar.`);
          if (o.includes('v')) r.v = true;
          break;
        case '-p':
          pon('p', val(o).toLowerCase(), o);
          break;
        case '-s':
        case '-d':
          pon(o[1], val(o).replace(/\/32$/, ''), o);
          break;
        case '-i':
        case '-o':
          pon(o[1], val(o), o);
          break;
        case '--sport':
        case '--dport':
          if (!r.p) falla(`Pon -p tcp o -p udp antes de ${o}: sin protocolo no hay puertos.`);
          {
            const v = val(o);
            pon(o.slice(2), SERV[v] || v, o);
          }
          break;
        case '-m':
          mods.add(val(o));
          break;
        case '--state':
        case '--ctstate': {
          const m = o === '--state' ? 'state' : 'conntrack';
          if (!mods.has(m)) falla(`Antes de ${o} hace falta -m ${m}.`);
          const v = val(o);
          if (k[n] && !/^-/.test(k[n])) falla('Los estados van separados por coma y sin espacios.');
          pon('state', v.split(',').filter(Boolean).sort().join(','), o);
          break;
        }
        case '-j':
          pon('j', val(o), o);
          if (r.j !== r.j.toUpperCase()) falla('La acción de -j va en mayúsculas.');
          break;
        case '--to-destination':
          pon('todest', val(o), o);
          break;
        case '--to-source':
          pon('tosrc', val(o), o);
          break;
        case '--to-port':
          pon('toport', val(o), o);
          break;
        default:
          falla(`No reconozco «${orig}».`);
      }
    }
    if (!r.cmd) falla('Falta el comando: -A, -D, -P, -F o -L.');
    for (const m of mods)
      if (!['state', 'conntrack', 'tcp', 'udp'].includes(m)) falla(`No reconozco el módulo «${m}».`);
      else if ((m === 'state' || m === 'conntrack') && !r.state) falla(`Has cargado -m ${m}, pero falta el estado.`);
    return r;
  }
  function dIpt(e, r) {
    const out = [];
    for (const c of new Set([...Object.keys(e), ...Object.keys(r)])) {
      if (e[c] === r[c]) continue;
      if (!(c in r)) out.push(`Falta ${NOM[c]}.`);
      else if (c === 'o' && !(c in e) && e.chain === 'PREROUTING')
        out.push('En PREROUTING no hay interfaz de salida: aún no se ha enrutado.');
      else if (!(c in e)) out.push(`Sobra ${NOM[c]}: el enunciado no lo pide.`);
      else if (c === 'chain')
        out.push(
          `Revisa la cadena: ${/ROUTING/.test(e.chain) ? '¿se cambia antes o después de enrutar?' : '¿el paquete va para el cortafuegos, sale de él o lo atraviesa?'}`,
        );
      else if (c === 'state' && e.state === 'ESTABLISHED' && r.state === 'ESTABLISHED,RELATED')
        out.push('Si el enunciado dice «establecidas», lo correcto es ESTABLISHED a secas.');
      else if (c === 't')
        out.push(
          e.t === 'nat' ? 'Revisa la tabla: aquí se cambian direcciones o puertos.' : 'Revisa la tabla: aquí solo se acepta o se descarta.',
        );
      else out.push(`Revisa ${NOM[c]}.`);
    }
    return out;
  }

  /* ---------- Snort ---------- */
  const CABE = [
    'la acción',
    'el protocolo',
    'la IP de origen',
    'el puerto de origen',
    'la dirección (->)',
    'la IP de destino',
    'el puerto de destino',
  ];
  function pSnoCmd(txt) {
    const k = trozos(txt);
    if (k[0] === 'sudo') k.shift();
    const r = {};
    let n = 1;
    while (n < k.length) {
      const o = k[n++];
      if (!/^-[a-zA-Z]+$/.test(o)) falla(`No esperaba «${o}» ahí.`);
      if (/^-[clirA]$/.test(o)) {
        if (!k[n] || /^-/.test(k[n])) falla(`A ${o} le falta el valor.`);
        r[o] = k[n++].replace(/"/g, '').replace(/(.)\/$/, '$1');
      } else
        for (const c of o.slice(1)) {
          if (!'devbDq'.includes(c)) falla(`«-${c}» no va así.`);
          r['-' + c] = true;
        }
    }
    return { cmd: r };
  }
  function pSno(txt) {
    if (/^(sudo\s+)?snort\b/.test(txt)) return pSnoCmd(txt);
    if (/^(ip|port)?var\b/.test(txt)) {
      const k = trozos(txt);
      if (k.length < 3) falla('Una variable lleva tres partes: ipvar, nombre y valor.');
      if (k[1][0] === '$') falla('Al definir la variable, el nombre va sin $.');
      return {
        va: {
          tipo: k[0],
          nombre: k[1],
          valor: k
            .slice(2)
            .join('')
            .replace(/\/32$/, '')
            .replace(/\[(.*)\]/, (_, x) => '[' + x.split(',').sort().join(',') + ']'),
        },
      };
    }
    const a = txt.indexOf('(');
    if (a < 0) falla('Faltan las opciones entre paréntesis.');
    if (!/\)$/.test(txt)) falla('Falta cerrar el paréntesis al final.');
    const cab = trozos(txt.slice(0, a));
    if (cab.length !== 7) falla(`La cabecera lleva 7 partes (acción, protocolo, IP, puerto, ->, IP, puerto) y has puesto ${cab.length}.`);
    if (cab[4] === '<-') falla('En Snort no existe <-. Se usa -> y se cambian los lados.');
    if (!['->', '<>'].includes(cab[4])) falla('Entre origen y destino va la flecha ->.');
    const cuerpo = txt.slice(a + 1, -1),
      ops = [];
    let act = '',
      q = false;
    for (const c of cuerpo) {
      if (c === '"') q = !q;
      if (c === ';' && !q) {
        ops.push(act.trim());
        act = '';
      } else act += c;
    }
    if (q) falla('Hay unas comillas sin cerrar.');
    if (act.trim()) falla('Cada opción termina en punto y coma, también la última.');
    const r = { cab, op: {}, con: [] };
    for (const o of ops) {
      const m = o.match(/^([a-z_]+)\s*(?::\s*([\s\S]*))?$/);
      if (!m) falla(`No entiendo la opción «${o}».`);
      const [, c, v = ''] = m;
      if (c === 'content') {
        if (!/^"[^"]+"$/.test(v)) falla('El texto de content va entre comillas.');
        r.con.push({ content: v });
      } else if (['offset', 'depth', 'distance', 'within', 'nocase'].includes(c)) {
        if (!r.con.length) falla(`${c} modifica a un content: ponlo detrás.`);
        if (c !== 'nocase' && !/^-?\d+$/.test(v)) falla(`${c} necesita un número.`);
        r.con[r.con.length - 1][c] = c === 'nocase' ? true : v;
      } else if (['msg', 'sid', 'rev', 'flags', 'threshold', 'classtype', 'flow', 'pcre'].includes(c)) {
        if (c in r.op) falla(`Has puesto ${c} dos veces.`);
        if (c === 'msg' && !/^"[^"]+"$/.test(v)) falla('El texto de msg va entre comillas.');
        if (c === 'sid' && !(/^\d+$/.test(v) && +v > 1000000))
          falla('El sid propio tiene que ser mayor de 1000000: los anteriores están reservados.');
        if (c === 'rev' && !/^\d+$/.test(v)) falla('rev es un número.');
        if (c === 'pcre') {
          const m = v.match(/^"\/(.*)\/([a-zA-Z]*)"$/);
          if (!m) falla('pcre va así: "/expresión/".');
          r.op.pcre = m[1]
            .replace(/^\((?:\?:)?(.*)\)$/, '$1')
            .split('|')
            .map((x) => x.trim())
            .sort()
            .join('|');
          continue;
        }
        r.op[c] =
          c === 'threshold'
            ? v
                .split(',')
                .map((x) => x.trim().replace(/\s+/g, ' '))
                .sort()
                .join(',')
            : v;
      } else falla(`No reconozco la opción «${c}».`);
    }
    return r;
  }
  function dSno(e, r) {
    if (!!e.va !== !!r.va) return [e.va ? 'Aquí se define una variable: empieza por ipvar.' : 'Aquí se pide una regla, no una variable.'];
    if (e.va)
      return ['tipo', 'nombre', 'valor']
        .filter((c) => e.va[c] !== r.va[c])
        .map((c) => (c === 'tipo' ? 'Para direcciones y redes se usa ipvar.' : `Revisa el ${c} de la variable.`));
    if (!!e.cmd !== !!r.cmd)
      return [e.cmd ? 'Aquí se pide una orden de terminal: empieza por snort.' : 'Aquí se pide una regla, no una orden de terminal.'];
    const out = [];
    if (e.cmd) {
      for (const c of new Set([...Object.keys(e.cmd), ...Object.keys(r.cmd)]))
        if (e.cmd[c] !== r.cmd[c])
          out.push(!(c in r.cmd) ? `Falta una opción: ${NCMD[c]}.` : !(c in e.cmd) ? `Sobra ${c}.` : `Revisa el valor de ${c}.`);
      return out;
    }
    e.cab.forEach((v, n) => {
      const x = r.cab[n];
      if ((n === 1 ? x.toLowerCase() : x) !== v) out.push(`Revisa ${CABE[n]}.`);
    });
    for (const c of ['msg', 'sid', 'rev']) if (!(c in r.op)) out.push(`Falta ${c}.`);
    for (const c of ['flags', 'threshold', 'pcre'])
      if (e.op[c] !== r.op[c])
        out.push(
          !(c in r.op)
            ? `Falta ${c}.`
            : !(c in e.op)
              ? `Sobra ${c}.`
              : `Revisa ${c}${c === 'threshold' ? ': type, track, count y seconds' : ''}.`,
        );
    const rel = (x) => x.con.some((c) => 'distance' in c || 'within' in c);
    if (e.op.pcre && r.con.length)
      return [...out, 'content busca ese texto literal, y varios content son un Y. Para «cualquiera de estos» hace falta pcre.'];
    if (!rel(e)) {
      if (rel(r))
        return [
          ...out,
          ...r.con
            .filter((c) => 'distance' in c || 'within' in c)
            .map(() => 'distance/within impone un orden y cuenta desde el patrón anterior: aquí se cuenta desde el inicio (offset/depth).'),
        ];
      const ord = (x) => x.con.slice().sort((a, b) => (a.content < b.content ? -1 : 1));
      e = { ...e, con: ord(e) };
      r = { ...r, con: ord(r) };
    }
    if (e.con.length !== r.con.length)
      out.push(`Hay que buscar ${e.con.length || 'ningún'} texto${e.con.length === 1 ? '' : 's'} con content.`);
    else
      e.con.forEach((x, n) => {
        for (const c of new Set([...Object.keys(x), ...Object.keys(r.con[n])]))
          if (x[c] !== r.con[n][c])
            out.push(
              c in r.con[n] && !(c in x)
                ? `Sobra ${c} en el content ${x.content}.`
                : !(c in r.con[n])
                  ? `Falta ${c} en el content ${x.content}${c === 'offset' && x.offset === '0' ? ': escríbelo aunque 0 sea el valor por defecto' : ''}.`
                  : c === 'content'
                    ? 'Revisa el texto que buscas con content.'
                    : `Revisa ${c} en el content ${x.content}.`,
            );
      });
    return out;
  }
  const NCMD = {
    '-d': 'ver los datos',
    '-e': 'ver las cabeceras de enlace',
    '-v': 'mostrar los paquetes',
    '-l': 'el directorio de registro',
    '-c': 'el fichero de configuración',
    '-i': 'la interfaz',
    '-r': 'leer una captura',
  };

  /* ---------- Squid ---------- */
  const TIPOS = ['src', 'dst', 'proxy_auth', 'url_regex', 'urlpath_regex', 'dstdomain', 'time', 'arp'];
  function pSqu(txt) {
    const k = trozos(txt),
      c = k[0];
    if (c === 'acl') {
      if (k.length < 4) falla('Una acl lleva cuatro partes: acl, nombre, tipo y valor.');
      if (!TIPOS.includes(k[2]))
        falla(TIPOS.includes(k[1]) ? 'El nombre va antes que el tipo.' : `«${k[2]}» no es un tipo de lista conocido.`);
      if (/^\//.test(k[3])) falla('La ruta del fichero va entre comillas.');
      let v = k.slice(3);
      if (k[2] === 'time') v = v.map((x) => (/^[SMTWHFA]+$/.test(x) ? [...x].sort().join('') : x));
      return { c, nombre: k[1], tipo: k[2], valor: v.join(' ') };
    }
    if (c === 'http_access') {
      if (!['allow', 'deny'].includes(k[1])) falla('Después de http_access va allow o deny.');
      if (k.length < 3) falla('Falta a quién se aplica.');
      if (k.includes('!')) falla('El ! va pegado al nombre, sin espacio.');
      return { c, permiso: k[1], listas: k.slice(2).sort().join(' ') };
    }
    if (['http_port', 'service', 'auth_param', 'sudo'].includes(c)) {
      if (c === 'sudo') k.shift();
      return {
        c: k[0],
        valor: k
          .slice(1)
          .join(' ')
          .replace(/^squid restart$/, 'squid reload'),
      };
    }
    falla(c === 'http_acces' ? 'Es http_access, con dos eses.' : `Ninguna línea empieza por «${c}».`);
  }
  const NSQ = {
    nombre: 'el nombre de la lista',
    tipo: 'el tipo de lista',
    valor: 'el valor',
    permiso: 'si es allow o deny',
    listas: 'a qué listas se aplica (y el ! si niega)',
  };
  const dSqu = (e, r) =>
    e.c !== r.c
      ? [
          e.c === 'acl'
            ? 'Aquí hay que definir: eso lo hace acl.'
            : e.c === 'http_access'
              ? 'Aquí hay que aplicar: eso lo hace http_access.'
              : 'Esa no es la directiva que se pide.',
        ]
      : Object.keys(e)
          .filter((c) => e[c] !== r[c])
          .map((c) => `Revisa ${NSQ[c]}.`);

  const M = { ipt: [pIpt, dIpt], sno: [pSno, dSno], squ: [pSqu, dSqu] };

  /* Devuelve [] si está bien, o una lista de avisos sin revelar la respuesta */
  function corrige(tool, sol, texto, norm, ord) {
    const dif = M[tool][1],
      parse = (x) => {
        const y = M[tool][0](x);
        if (norm) norm(y);
        return y;
      };
    let t = limpia(texto).replace(/\\\s*\n/g, ' ');
    if (!t) return ['Todavía no has escrito nada.'];
    const lin =
      tool === 'sno' && !/^(ip|port)?var\b/.test(t)
        ? [t.replace(/\s*\n\s*/g, ' ')]
        : t
            .split('\n')
            .map((x) => x.trim())
            .filter(Boolean);
    const pre = (n) => (sol.length > 1 ? `Línea ${n + 1}: ` : '');
    const mio = [];
    for (let n = 0; n < lin.length; n++)
      try {
        mio.push(parse(lin[n]));
      } catch (e) {
        if (!(e instanceof Err)) throw e;
        return Object.assign([pre(n) + e.message], { corto: true });
      }
    if (mio.length !== sol.length)
      return Object.assign([`Se ${sol.length === 1 ? 'pide 1 línea' : `piden ${sol.length} líneas`} y has escrito ${mio.length}.`], {
        corto: true,
      });
    const esp = sol.map((x) => parse(x)),
      libres = new Set(mio.keys()),
      quedan = [];
    esp.forEach((e) => {
      const n = [...libres].find((x) => !dif(e, mio[x]).length);
      n === undefined ? quedan.push(e) : libres.delete(n);
    });
    if (quedan.length) {
      const out = [];
      for (const e of quedan) {
        let mejor = null;
        for (const n of libres) {
          const d = dif(e, mio[n]);
          if (!mejor || d.length < mejor.d.length) mejor = { n, d };
        }
        libres.delete(mejor.n);
        out.push(...mejor.d.map((x) => pre(mejor.n) + x));
      }
      return out;
    }
    if (ord && esp.some((e, n) => dif(e, mio[n]).length)) return ['Las reglas están bien, pero no el orden: gana la primera que coincide.'];
    if (tool === 'squ' && sol.length > 1) {
      const seq = (a) =>
        a
          .filter((x) => x.c === 'http_access')
          .map((x) => x.permiso + x.listas)
          .join('|');
      if (seq(esp) !== seq(mio)) return ['Las líneas están bien, pero no el orden: las http_access se leen de arriba abajo.'];
      for (const [n, x] of mio.entries())
        if (
          x.c === 'acl' &&
          mio.slice(0, n).some((y) => y.c === 'http_access' && y.listas.split(' ').some((z) => z.replace('!', '') === x.nombre))
        )
          return ['Una lista se define con acl antes de usarla.'];
    }
    return [];
  }

  /* Nota sobre 1. iptables: -0,5 cadena y -0,25 el resto. Snort: -0,75 de 2,5 = -0,3.
   Tres o más fallos: 0. Squid y protocolos: -0,25 por fallo. */
  function nota(tool, av) {
    if (av.length >= 3) return 0;
    return Math.max(0, 1 - av.reduce((t, x) => t + (tool === 'ipt' && /la cadena/i.test(x) ? 0.5 : tool === 'sno' ? 0.3 : 0.25), 0));
  }

  /* Si la corrección se cortó por sintaxis, cuenta como fallo cada pieza de la solución que no aparece */
  function fallos(tool, sol, txt, av) {
    if (!av.corto) return av;
    const t = limpia(txt).replace(/\s+/g, ' '),
      n = sol.flatMap((l) => piezas(tool, l)).filter((p) => !/^(msg|sid|rev|-t filter|any$|[()]$)/.test(p) && !t.includes(p)).length;
    return [...av, ...Array(Math.max(0, n - 1)).fill('Falta una parte.')];
  }

  /* ---------- piezas ---------- */
  function piezas(tool, linea) {
    if (tool === 'ipt') return linea.match(/^iptables|-m state --state \S+|--?[a-zA-Z-]+(?: (?!-)\S+)?|\S+/g);
    if (linea.startsWith('ipvar')) return trozos(linea);
    if (tool === 'sno' && !linea.startsWith('snort')) {
      const a = linea.indexOf('(');
      return [...trozos(linea.slice(0, a)), '(', ...linea.slice(a + 1, -1).match(/[a-z_]+(?::(?:"[^"]*"|[^;"])*)?;/g), ')'];
    }
    if (tool === 'sno') return linea.match(/^snort|-[a-zA-Z]+(?: [^-\s]\S*)?/g);
    return trozos(linea);
  }
  const CAMBIO = {
    ipt: [
      [/^-A INPUT$/, '-A FORWARD', '-A OUTPUT'],
      [/^-A OUTPUT$/, '-A INPUT', '-A FORWARD'],
      [/^-A FORWARD$/, '-A INPUT', '-A OUTPUT'],
      [/^-A PREROUTING$/, '-A POSTROUTING', '-A INPUT'],
      [/^-A POSTROUTING$/, '-A PREROUTING', '-A FORWARD'],
      [/^-P (\w+)$/, '-A $1', '-P OUTPUT'],
      [/^-D (\w+)$/, '-A $1'],
      [/^-F$/, '-L', '-P'],
      [/^-F (\w+)$/, '-L $1', '-P $1'],
      [/^-L (\w+)$/, '-F $1', '-A $1'],
      [/^-L$/, '-F', '-A'],
      [/^--dport (.+)$/, '--sport $1'],
      [/^--sport (.+)$/, '--dport $1'],
      [/^-s (.+)$/, '-d $1'],
      [/^-d (.+)$/, '-s $1'],
      [/^-i (.+)$/, '-o $1'],
      [/^-o (.+)$/, '-i $1'],
      [/^-p tcp$/, '-p udp'],
      [/^-p udp$/, '-p tcp'],
      [/^-p icmp$/, '-p tcp'],
      [/^-j ACCEPT$/, '-j DROP'],
      [/^-j DROP$/, '-j REJECT', '-j ACCEPT'],
      [/^-j REJECT$/, '-j DROP'],
      [/^-j LOG$/, '-j ACCEPT'],
      [/^-j DNAT$/, '-j SNAT'],
      [/^-j SNAT$/, '-j DNAT'],
      [/^-j REDIRECT$/, '-j ACCEPT'],
      [/^DROP$/, 'ACCEPT', '-j DROP'],
      [/^ACCEPT$/, 'DROP', '-j ACCEPT'],
      [/^-t nat$/, '-t filter'],
      [/^-t filter$/, '-t nat'],
      [/^-v$/, '-D'],
      [/^--to-destination (.+)$/, '--to-source $1'],
      [/^--to-source (.+)$/, '--to-destination $1'],
      [/^-m state --state NEW$/, '-m state --state ESTABLISHED'],
      [/^-m state --state ESTABLISHED$/, '-m state --state NEW'],
      [/^-m state --state NEW,ESTABLISHED$/, '-m state --state ESTABLISHED'],
      [/^-m state --state ESTABLISHED,RELATED$/, '-m state --state NEW'],
    ],
    sno: [
      [/^alert$/, 'log'],
      [/^log$/, 'alert'],
      [/^pass$/, 'drop'],
      [/^drop$/, 'sdrop', 'reject'],
      [/^reject$/, 'drop'],
      [/^->$/, '<-'],
      [/^tcp$/, 'udp'],
      [/^udp$/, 'tcp'],
      [/^icmp$/, 'tcp'],
      [/^offset:(.+)$/, 'distance:$1'],
      [/^depth:(.+)$/, 'within:$1'],
      [/^distance:(.+)$/, 'offset:$1'],
      [/^within:(.+)$/, 'depth:$1'],
      [/^flags:S;$/, 'flags:A;'],
      [/^(threshold:)type both(.+)$/, '$1type limit$2'],
      [/^(threshold:)type limit(.+)$/, '$1type both$2'],
      [/^(\d\d)$/, '443'],
      [/^(threshold:.+)by_src(.+)$/, '$1by_dst$2'],
      [/^(threshold:.+)by_dst(.+)$/, '$1by_src$2'],
      [/^(threshold:)type threshold(.+)$/, '$1type both$2'],
      [/^\$HOME_NET$/, '$$EXTERNAL_NET'],
      [/^\$EXTERNAL_NET$/, '$$HOME_NET'],
      [/^(\d+):(\d+)$/, '$1-$2'],
      [/^ipvar$/, 'portvar'],
      [/^!(\[.+)$/, '$1'],
      [/^(RED|SERV)_/, '$$$&'],
      [/^pcre:"\/\((.*)\)\/";$/, 'content:"$1";'],
      [/^\$RED_EXTERNA$/, '$RED_LOCAL'],
      [/^8180$/, '80'],
      [/^6800:7000$/, '6800-7000'],
      [/^-dev$/, '-D', '-b'],
      [/^-l (.+)$/, '-r $1'],
      [/^-c (.+)$/, '-l /etc/snort/snort.conf'],
      [/^-r (.+)$/, '-i $1'],
      [/^-i (.+)$/, '-r $1'],
    ],
    squ: [
      [/^allow$/, 'deny'],
      [/^deny$/, 'allow'],
      [/^!(.+)$/, '$1'],
      [/^acl$/, 'http_access'],
      [/^http_access$/, 'acl'],
      [/^dstdomain$/, 'src', 'url_regex'],
      [/^src$/, 'dst'],
      [/^dst$/, 'src'],
      [/^url_regex$/, 'dstdomain', 'urlpath_regex'],
      [/^urlpath_regex$/, 'url_regex'],
      [/^arp$/, 'src'],
      [/^time$/, 'arp'],
      [/^MTWHF$/, 'SMTWH', 'MTWTF'],
      [/^([MTW]*)H([FA]*)$/, '$1J$2', '$1S$2'],
      [/^([MTWHF]+)A$/, '$1S'],
      [/^MWF$/, 'MXF', 'MWH'],
      [/^MTW$/, 'LMX', 'MTH'],
      [/^SA$/, 'SM', 'SF'],
      [/^proxy_auth$/, 'src'],
      [/^REQUIRED$/, '"/etc/squid/usrpass"'],
      [/^3128$/, '8080', '80'],
      [/^http_port$/, 'acl'],
      [/^reload$/, 'start'],
      [/^squid$/, 'snort'],
      [/^basic$/, 'allow'],
      [/^vetados$/, '!vetados'],
      [/^all$/, 'localnet'],
    ],
  };
  const baraja = (a, rnd = Math.random) => {
    a = a.slice();
    for (let n = a.length - 1; n > 0; n--) {
      const m = Math.floor(rnd() * (n + 1));
      [a[n], a[m]] = [a[m], a[n]];
    }
    return a;
  };
  function trampas(tool, ps) {
    const c = new Set();
    for (const p of ps)
      for (const [re, ...rs] of CAMBIO[tool])
        if (re.test(p))
          for (const x of rs) {
            const y = p.replace(re, x);
            if (!ps.includes(y)) c.add(y);
          }
    return baraja([...c]);
  }

  /* Una regla con una sola pieza cambiada, que el corrector rechaza */
  function estropea(tool, it) {
    const c = [];
    it.l.forEach((l, lin) => {
      const ps = piezas(tool, l);
      ps.forEach((p, k) =>
        trampas(tool, [p]).forEach((y) => {
          const q = ps.slice();
          q[k] = y;
          if (corrige(tool, [l], q.join(' '), it.n).length) c.push({ lin, k, bien: p, mal: y, ps: q });
        }),
      );
    });
    return baraja(c)[0];
  }

  /* ---------- qué significa cada pieza ---------- */
  const GLO = {
    ipt: [
      [/^iptables$/, 'programa'],
      [/^-F/, 'vaciar'],
      [/^-L/, 'listar'],
      [/^-t nat/, 'tabla nat'],
      [/^-t filter/, 'tabla filter'],
      [/^-v$/, 'detallado'],
      [/^-A INPUT/, 'añadir: para el cortafuegos'],
      [/^-A OUTPUT/, 'añadir: sale del cortafuegos'],
      [/^-A FORWARD/, 'añadir: lo atraviesa'],
      [/^-A PRER/, 'añadir: antes de enrutar'],
      [/^-A POSTR/, 'añadir: ya enrutado'],
      [/^-D/, 'borrar de la cadena'],
      [/^-P/, 'política por defecto'],
      [/^ACCEPT$/, 'dejar pasar'],
      [/^-s /, 'origen'],
      [/^-d /, 'destino'],
      [/^-i /, 'entra por'],
      [/^-o /, 'sale por'],
      [/^-p /, 'protocolo'],
      [/^--sport/, 'puerto origen'],
      [/^--dport/, 'puerto destino'],
      [/^-m state/, 'estado de la conexión'],
      [/^-j ACC/, 'dejar pasar'],
      [/DROP$/, 'descartar en silencio'],
      [/^-j REJ/, 'descartar y avisar'],
      [/^-j LOG/, 'anotar y seguir'],
      [/^-j DNAT/, 'cambiar destino'],
      [/^-j SNAT/, 'cambiar origen'],
      [/^-j REDI/, 'redirigir'],
      [/^--to-/, 'nuevo valor'],
    ],
    sno: [
      [/^snort$/, 'programa'],
      [/^alert$/, 'alertar y guardar'],
      [/^log$/, 'solo guardar'],
      [/^pass$/, 'ignorar'],
      [/^drop$/, 'bloquear y guardar'],
      [/^reject$/, 'bloquear y avisar'],
      [/^(tcp|udp|icmp)$/, 'protocolo'],
      [/^any$/, 'cualquiera'],
      [/^->$/, 'hacia'],
      [/^\$HOME/, 'red interna'],
      [/^\$EXT/, 'red externa'],
      [/^\d+$/, 'puerto'],
      [/^\d+:\d+$/, 'rango de puertos'],
      [/^ipvar$/, 'definir variable'],
      [/^!\[/, 'todo menos estas'],
      [/^\$?RED_LOCAL$/, 'red interna'],
      [/^\$?RED_DMZ$/, 'la DMZ'],
      [/^\$?RED_EXT/, 'Internet'],
      [/^\$?SERV/, 'servidor web'],
      [/^pcre/, 'uno u otro (O)'],
      [/^[\d.]+(\/\d+)?$/, 'dirección'],
      [/^[()]$/, 'opciones'],
      [/^msg/, 'texto de la alerta'],
      [/^sid/, 'identificador'],
      [/^rev/, 'versión'],
      [/^content/, 'texto a buscar'],
      [/^offset/, 'desde el inicio, empezar en'],
      [/^depth/, 'cuántos bytes mirar'],
      [/^distance/, 'saltar desde el anterior'],
      [/^within/, 'dentro de los siguientes'],
      [/^nocase/, 'sin mirar mayúsculas'],
      [/^flags:S/, 'paquete SYN'],
      [/^threshold/, 'cuántas veces avisar'],
      [/^-dev/, 'datos, enlace, paquetes'],
      [/^-l/, 'guardar en'],
      [/^-c/, 'configuración'],
      [/^-i/, 'interfaz'],
      [/^-r/, 'leer captura'],
    ],
    squ: [
      [/^acl$/, 'definir lista'],
      [/^http_access$/, 'aplicar'],
      [/^allow$/, 'permitir'],
      [/^deny$/, 'denegar'],
      [/^all$/, 'todos'],
      [/^!/, 'que NO sea'],
      [/^src$/, 'por IP de origen'],
      [/^dst$/, 'por IP de destino'],
      [/^dstdomain$/, 'por dominio'],
      [/^url_regex$/, 'por texto en la URL'],
      [/^urlpath_regex$/, 'por ruta o extensión'],
      [/^time$/, 'por horario'],
      [/^arp$/, 'por MAC'],
      [/^proxy_auth$/, 'por usuario'],
      [/^REQUIRED$/, 'obligatorio'],
      [/^MTWHF$/, 'lunes a viernes'],
      [/^SA$/, 'domingo y sábado'],
      [/^[SMTWHFA]+$/, 'días'],
      [/^\.[a-z]/, 'dominio'],
      [/^\d\d:/, 'horas'],
      [/^"/, 'fichero con los valores'],
      [/^http_port$/, 'puerto de escucha'],
      [/^auth_param$/, 'ajuste de autenticación'],
      [/^basic$/, 'método'],
      [/ncsa_auth$/, 'módulo NCSA'],
      [/usrpass$/, 'fichero de claves'],
      [/^program$/, 'programa a usar'],
      [/^reload$/, 'recargar'],
      [/^\d/, 'valor'],
      [/^(service|squid)$/, 'servicio'],
      [/./, 'lista'],
    ],
  };
  const glosa = (tool, p) => (GLO[tool].find(([re]) => re.test(p)) || [0, ''])[1];
  const cadenas = (r) => [...new Set(r.l.flatMap((x) => CAD.filter((c) => x.includes(' ' + c))))];

  const RETOS = typeof module !== 'undefined' ? require('./retos.js') : root.RETOS;
  const API = { RETOS, corrige, nota, fallos, piezas, trampas, estropea, baraja, glosa, cadenas, CAD };
  if (typeof module !== 'undefined') module.exports = API;
  else root.J = API;
})(this);
