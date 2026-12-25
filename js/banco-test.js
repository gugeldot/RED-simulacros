/* Preguntas de iptables, Snort y Squid: la respuesta se calcula simulando la regla. Y los conceptos de cada tema. */
(function (root) {
'use strict';
const nodo = typeof module !== 'undefined';
const {familia, test, tabla, sueltas, opciones} = nodo ? require('./banco.js') : root.BANCO;
const {SERV, sv, lados, sitio, ACS, equipo, externa, ZONA, IF, dos, DIAS, HORAS, GENTE, WEBS, PAL, INI} = nodo ? require('./banco-reglas.js') : root.PIEZAS;
const F = 'Fácil', M = 'Media';

/* ==================== iptables ==================== */
familia('ipt', F, 'test', 'opciones', 2, tabla([
  ['-A',['Añade una regla al final','Appends a rule at the end']],['-D',['Borra una regla','Deletes a rule']],['-L',['Lista las reglas','Lists the rules']],['-F',['Vacía las reglas','Flushes the rules']],['-P',['Fija la política por defecto','Sets the default policy']],
  ['-t',['Elige la tabla','Selects the table']],['-p',['El protocolo','The protocol']],['-s',['La IP de origen','The source IP']],['-d',['La IP de destino','The destination IP']],['-i',['La interfaz de entrada','The input interface']],['-o',['La interfaz de salida','The output interface']],
  ['--sport',['El puerto de origen','The source port']],['--dport',['El puerto de destino','The destination port']],['-m state --state',['El estado de la conexión','The connection state']],['-j',['Qué se hace con el paquete','What to do with the packet']],['-v',['Listado detallado','Verbose listing']],
], (a) => [`¿Qué indica ${a} en iptables?`,`What does ${a} mean in iptables?`], (b) => [`¿Qué opción de iptables es esta? ${b[0]}.`,`Which iptables option is this? ${b[1]}.`]));
familia('ipt', F, 'test', 'acciones', 1, tabla([
  ['ACCEPT',['Deja pasar el paquete','Lets the packet through']],['DROP',['Descarta sin avisar','Discards without notice']],['REJECT',['Descarta y avisa al remitente','Discards and notifies the sender']],['LOG',['Anota y sigue mirando reglas','Records and keeps checking rules']],['DNAT',['Cambia el destino','Changes the destination']],['SNAT',['Cambia el origen','Changes the source']],['REDIRECT',['Manda el paquete a un puerto del propio equipo','Sends the packet to a port on this machine']],
], (a) => [`¿Qué hace -j ${a}?`,`What does -j ${a} do?`], (b) => [`¿Qué acción es? ${b[0]}.`,`Which action is it? ${b[1]}.`]));
familia('ipt', F, 'test', 'puertos', 2, tabla(SERV.map(([n, p, q]) => [n, `${p.toUpperCase()} ${q}`]), (a) => [`¿Qué puerto usa ${a}?`,`Which port does ${a} use?`], (b) => [`¿Qué servicio usa ${b}?`,`Which service uses ${b}?`]));
const FW = ['el cortafuegos','the firewall'];
familia('ipt', F, 'test', 'cadena', 3, (R) => {
  const s = R.el(SERV), t = R.el(['INPUT','OUTPUT','FORWARD','FORWARD']), [a, b] = dos(R), x = t === 'OUTPUT' ? FW : [a.ip, a.ip], y = t === 'INPUT' ? FW : [b.ip, b.ip];
  const vuelta = R.r() < .3, c = vuelta ? {INPUT: 'OUTPUT', OUTPUT: 'INPUT', FORWARD: 'FORWARD'}[t] : t;
  return test({p: vuelta ? [`${x[0]} se conecta por ${s[0]} a ${y[0]}. ¿Qué cadena filtra la respuesta?`,`${x[1]} connects to ${y[1]} over ${s[0]}. Which chain filters the reply?`].map(mayus) : [`${x[0]} se conecta por ${s[0]} a ${y[0]}. ¿Qué cadena filtra la petición?`,`${x[1]} connects to ${y[1]} over ${s[0]}. Which chain filters the request?`].map(mayus),
    r: [c, ...['INPUT','OUTPUT','FORWARD','PREROUTING'].filter((z) => z !== c)], w: {INPUT: ['Llega al cortafuegos.','It reaches the firewall.'], OUTPUT: ['Sale del cortafuegos.','It leaves the firewall.'], FORWARD: ['Ni origen ni destino es el cortafuegos.','The firewall is neither source nor destination.']}[c]});
});
const mayus = (s) => s[0].toUpperCase() + s.slice(1);

/* Recorre las reglas como el cortafuegos: gana la primera que coincide y LOG sigue */
const FINAL = {ACCEPT: ['se acepta','is accepted'], DROP: ['se descarta en silencio','is silently discarded'], REJECT: ['se rechaza con aviso','is rejected with notice']};
function recorre({n, estados, log, mezcla, quien}) {
  return (R) => {
    const c = R.el(['INPUT','FORWARD']), [a, b] = dos(R), s = R.el(SERV), e = estados ? R.el(['NEW','ESTABLISHED']) : '';
    const red = (ip) => ip.replace(/\d+$/, '0/24'), otro = () => R.el(SERV.filter((x) => x[2] !== s[2])), pol = R.r() < .7 ? 'DROP' : 'ACCEPT';
    const reglas = Array.from({length: n}, () => {
      const con = [], q = {};
      const cad = mezcla && R.r() < .25 ? (c === 'INPUT' ? 'FORWARD' : 'INPUT') : c;
      let va = cad === c;
      if (R.r() < .5) { const ok = R.r() < .6, d = ok ? a.ip : equipo(R, R.el(['int','dmz'])); q.s = R.r() < .5 ? d : red(d); va &&= q.s === d ? d === a.ip : red(d) === red(a.ip); con.push(`-s ${q.s}`); }
      if (R.r() < .75 || !con.length) { const v = R.r() < .6 ? s : otro(); va &&= v === s; con.push(`-p ${v[1]} --dport ${v[2]}`); }
      if (estados && R.r() < .5) { const v = R.el(['NEW','ESTABLISHED','NEW,ESTABLISHED']); va &&= v.split(',').includes(e); con.push(`-m state --state ${v}`); }
      return {l: `iptables -A ${cad} ${con.join(' ')} -j `, j: R.el(['ACCEPT','DROP','REJECT', ...(log ? ['LOG'] : [])]), va};
    });
    if (new Set(reglas.map((x) => x.l)).size < n) return recorre({n, estados, log, mezcla, quien})(R);
    let anota = false, fin = -1;
    for (const [i, x] of reglas.entries()) if (x.va) { if (x.j === 'LOG') { anota = true; continue; } fin = i; break; }
    const j = fin < 0 ? pol : reglas[fin].j;
    const cod = `iptables -P ${c} ${pol}\n` + reglas.map((x) => x.l + x.j).join('\n');
    const paq = [`Llega un paquete${e && ` ${e}`} de ${a.ip} a ${c === 'INPUT' ? 'el propio cortafuegos' : b.ip}, ${sv(s)}.`,`A${e && ` ${e}`} packet arrives from ${a.ip} to ${c === 'INPUT' ? 'the firewall itself' : b.ip}, ${sv(s)}.`];
    const w = fin < 0 ? ['No coincide ninguna: política por defecto.','Nothing matches: default policy.'] : [`Decide la regla ${fin + 1}, la primera que coincide.`,`Rule ${fin + 1} decides: the first match.`];
    if (anota) { w[0] += ' LOG solo anota.'; w[1] += ' LOG only records.'; }
    if (quien) {
      const op = [...reglas.keys()].map((i) => [`La regla ${i + 1}`,`Rule ${i + 1}`]), pd = ['La política por defecto','The default policy'];
      const buena = fin < 0 ? pd : op[fin];
      return test({p: paq.map((x, k) => x + (k ? ' What decides its fate?' : ' ¿Quién decide qué le pasa?')), r: opciones(R, buena, [...op, pd]), w, c: cod});
    }
    const t = (x, an) => [0, 1].map((k) => an ? (k ? 'It is logged and ' : 'Se anota y ') + x[k] : mayus((k ? 'it ' : '') + x[k]));
    const buena = t(FINAL[j], anota), resto = Object.keys(FINAL).filter((x) => x !== j).map((x) => t(FINAL[x], anota));
    return test({p: paq.map((x, k) => x + (k ? ' What happens to it?' : ' ¿Qué le pasa?')), r: [buena, ...resto, log ? t(FINAL[j], !anota) : ['Se devuelve al router','It goes back to the router']], w, c: cod});
  };
}
familia('ipt', F, 'test', 'recorre', 3, recorre({n: 2}));
familia('ipt', M, 'test', 'recorre', 3, recorre({n: 3, estados: true, log: true}));
familia('ipt', M, 'test', 'quien', 2, recorre({n: 3, estados: true, quien: true}));

familia('ipt', M, 'test', 'vuelta', 3, (R) => {
  const s = R.el(SERV), [a, b] = dos(R), f = (o, d, p, e) => `iptables -A FORWARD -s ${o} -d ${d} -p ${s[1]} --${p} ${s[2]} -m state --state ${e} -j ACCEPT`;
  return test({p: ['Esta es la ida. ¿Cuál es la vuelta?','This is the outbound rule. Which is the return?'], c: f(a.ip, b.ip, 'dport', 'NEW,ESTABLISHED'), r: [f(b.ip, a.ip, 'sport', 'ESTABLISHED'), f(b.ip, a.ip, 'dport', 'ESTABLISHED'), f(a.ip, b.ip, 'sport', 'ESTABLISHED'), f(b.ip, a.ip, 'sport', 'NEW')], cod: true, w: ['Se cambian -s y -d, --dport pasa a --sport y solo ESTABLISHED.','-s and -d swap, --dport becomes --sport, and only ESTABLISHED.']});
});
familia('ipt', M, 'test', 'estados', 1, sueltas([
  [['¿Qué estado tiene el primer paquete de una conexión?','What state is the first packet of a connection in?'],['NEW','ESTABLISHED','RELATED','INVALID'],['Los siguientes ya son ESTABLISHED.','The following ones are ESTABLISHED.']],
  [['¿Qué estado tiene la respuesta de un servidor web?','What state is a web server reply in?'],['ESTABLISHED','NEW','RELATED','INVALID'],['La conexión ya existe.','The connection already exists.']],
  [['El canal de datos de FTP, ligado al de control, ¿qué estado tiene?','The FTP data channel, tied to the control one: which state?'],['RELATED','ESTABLISHED','INVALID','NEW'],['Nueva, pero ligada a otra.','New, but tied to another one.']],
  [['El enunciado dice «conexiones establecidas». ¿Qué pones?','The statement says “established connections”. What do you write?'],['ESTABLISHED','ESTABLISHED,RELATED','NEW,ESTABLISHED','RELATED'],['A secas.','Just that.']],
  [['Política DROP y solo una regla que acepta la ida NEW. ¿Qué ocurre?','DROP policy and a single rule accepting the NEW outbound packet. What happens?'],[['La respuesta se descarta','The reply is discarded'],['Funciona: la vuelta es automática','It works: the return is automatic'],['Se descarta el primer paquete','The first packet is discarded'],['La respuesta se anota','The reply is logged']],['Falta la regla de vuelta.','The return rule is missing.']],
  [['¿Qué estado no pertenece a ninguna conexión conocida?','Which state belongs to no known connection?'],['INVALID','NEW','RELATED','ESTABLISHED'],['Suele descartarse.','It is usually discarded.']],
  [['UDP no tiene conexión. ¿Puedes usar --state con él?','UDP is connectionless. Can you use --state with it?'],[['Sí: iptables sigue igualmente el estado','Yes: iptables tracks state anyway'],['No: da error','No: it fails'],['Solo con RELATED','Only with RELATED'],['Solo en la tabla nat','Only in the nat table']],['Por eso las reglas de DNS llevan NEW.','That is why DNS rules use NEW.']],
]));
familia('ipt', M, 'test', 'tablas', 1, tabla([
  ['filter',['Aceptar o descartar','Accept or discard']],['nat',['Traducir direcciones y puertos','Translate addresses and ports']],['mangle',['Modificar cabeceras, como el TTL','Modify headers, such as the TTL']],['raw',['Actuar antes del seguimiento de estado','Act before connection tracking']],['security',['Políticas de SELinux','SELinux policies']],
], (a) => [`¿Para qué sirve la tabla ${a}?`,`What is the ${a} table for?`], (b) => [`¿Qué tabla de iptables es? ${b[0]}.`,`Which iptables table is it? ${b[1]}.`]));
familia('ipt', M, 'test', 'momento', 1, tabla([
  ['PREROUTING',['Recién llegado, antes de enrutar','Just arrived, before routing']],['INPUT',['Con destino al propio cortafuegos','Bound for the firewall itself']],['FORWARD',['De paso: ni origen ni destino es el cortafuegos','Passing by: the firewall is neither end']],['OUTPUT',['Creado por el propio cortafuegos','Created by the firewall itself']],['POSTROUTING',['A punto de salir, ya enrutado','About to leave, already routed']],
], (a) => [`¿Qué paquetes pasan por ${a}?`,`Which packets go through ${a}?`], (b) => [`¿Qué cadena ve este paquete? ${b[0]}.`,`Which chain sees this packet? ${b[1]}.`]));
familia('ipt', F, 'test', 'cortafuegos', 1, sueltas([
  [['¿Qué separa un cortafuegos?','What does a firewall separate?'],[['Zonas con políticas de seguridad distintas','Zones with different security policies'],['Equipos de distinto fabricante','Machines from different vendors'],['Usuarios con distinta contraseña','Users with different passwords'],['Tráfico TCP y UDP','TCP and UDP traffic']],['Política distinta, reglas distintas, red distinta.','Different policy, different rules, different network.']],
  [['¿Contra qué NO protege un cortafuegos perimetral?','What does a perimeter firewall NOT protect against?'],[['El movimiento lateral dentro de la LAN','Lateral movement inside the LAN'],['Escaneos desde Internet','Scans from the Internet'],['Accesos a servicios bloqueados','Access to blocked services'],['IP suplantadas que llegan de fuera','Spoofed IPs arriving from outside']],['No ve lo que no pasa por él.','It does not see what does not go through it.']],
  [['El cortafuegos de Windows Defender, ¿de qué tipo es?','What kind is the Windows Defender firewall?'],[['De host','Host-based'],['De red','Network-based'],['De circuito','Circuit-level'],['Proxy inverso','Reverse proxy']],['Protege un solo equipo.','It protects a single machine.']],
  [['¿Por qué filtrar también lo que sale?','Why filter outgoing traffic too?'],[['El malware habla con su servidor de control','Malware talks to its control server'],['Para que Internet vaya más rápido','To make the Internet faster'],['Porque lo exige NAT','Because NAT requires it'],['Para ahorrar direcciones IP','To save IP addresses']],['A veces se detecta antes por lo que sale.','Sometimes what leaves gives it away first.']],
  [['¿Qué hace que una red use una política permisiva?','When is a permissive policy reasonable?'],[['Pruebas en un entorno aislado','Tests in an isolated environment'],['Un servidor en producción','A production server'],['Una DMZ','A DMZ'],['La salida a Internet','The Internet gateway']],['Es cómoda, pero deja pasar lo no previsto.','Convenient, but it lets the unforeseen through.']],
  [['¿Qué módulo del núcleo maneja iptables?','Which kernel module does iptables drive?'],['Netfilter','SELinux','Snort','Squid'],['iptables es la interfaz de Netfilter.','iptables is the interface to Netfilter.']],
]));
familia('ipt', M, 'test', 'tipos', 1, tabla([
  [['Filtrado de paquetes','Packet filtering'],['Mira solo cabeceras: IP, puertos y protocolo','Checks headers only: IP, ports and protocol']],[['De estado','Stateful'],['Lleva una tabla de conexiones','Keeps a connection table']],[['Pasarela de aplicación','Application gateway'],['Entiende el contenido: HTTP, FTP, SMTP','Understands the content: HTTP, FTP, SMTP']],[['Pasarela de circuito','Circuit gateway'],['Autentica al abrir la conexión y luego solo reenvía','Authenticates on opening, then just relays']],[['NGFW','NGFW'],['Añade DPI, prevención de intrusiones e inteligencia externa','Adds DPI, intrusion prevention and external intelligence']],
], (a) => [`Cortafuegos: ${a[0]}. ¿Qué lo define?`,`Firewall: ${a[1]}. What defines it?`], (b) => [`¿Qué tipo de cortafuegos es? ${b[0]}.`,`Which type of firewall is it? ${b[1]}.`]));

const pub = (R) => ({s: R.el(SERV.filter((x) => x[1] === 'tcp')), ip: equipo(R, 'dmz'), q: R.el([2222, 8080, 8443, 5000, 9000, 10022])});
familia('ipt', M, 'test', 'dnat', 3, (R) => {
  const {s, ip, q} = pub(R), fw = '203.0.113.' + R.n(2, 20), cad = R.r() < .5;
  return test({p: cad ? [`Llega de fuera un paquete a ${fw}:${q}. ¿Qué destino ve la cadena FORWARD?`,`A packet arrives from outside for ${fw}:${q}. Which destination does FORWARD see?`] : [`Con política DROP, ¿qué destino tiene que aceptar la regla FORWARD que falta? Entran por ${fw}:${q}.`,`With a DROP policy, which destination must the missing FORWARD rule accept? They come in through ${fw}:${q}.`],
    c: `iptables -t nat -A PREROUTING -i eth0 -p tcp --dport ${q} -j DNAT --to-destination ${ip}:${s[2]}`, r: [`${ip}:${s[2]}`, `${ip}:${q}`, `${fw}:${q}`, `${fw}:${s[2]}`], w: ['PREROUTING va antes: el destino ya está cambiado.','PREROUTING goes first: the destination is already changed.']});
});
familia('ipt', M, 'test', 'snat', 2, (R) => {
  const z = R.el(['int','dmz']), a = equipo(R, z), p = externa(R), d = externa(R), v = R.r() < .5;
  const c = `iptables -t nat -A POSTROUTING -s ${ZONA[z].red} -o eth0 -j SNAT --to-source ${p}`, gw = ZONA[z].ip + '254';
  return v ? test({p: [`${a} abre una web de ${d}. ¿Qué origen ve el servidor?`,`${a} opens a site on ${d}. Which source does the server see?`], c, r: [p, a, gw, d], w: ['SNAT cambia el origen al salir.','SNAT changes the source on the way out.']})
    : test({p: [`${a} abre una web de ${d}. ¿A qué IP responde el servidor?`,`${a} opens a site on ${d}. Which IP does the server answer?`], c, r: [p, a, gw, d], w: ['Responde a la IP que ha visto; el cortafuegos deshace el cambio.','It answers the IP it saw; the firewall undoes the change.']});
});
familia('ipt', M, 'test', 'explica', 3, (R) => {
  const {s, ip, q} = pub(R), n = `${s[0]}`;
  return test({p: ['¿Qué hacen estas dos reglas juntas?','What do these two rules do together?'], c: `iptables -t nat -A PREROUTING -i eth0 -p tcp --dport ${q} -j DNAT --to-destination ${ip}:${s[2]}\niptables -A FORWARD -i eth0 -d ${ip} -p tcp --dport ${s[2]} -m state --state NEW,ESTABLISHED -j ACCEPT`,
    r: [[`Publican el ${n} de ${ip} en el puerto ${q}`,`They publish ${n} on ${ip} through port ${q}`],[`Publican el puerto ${q} de ${ip} en el ${s[2]}`,`They publish port ${q} of ${ip} on ${s[2]}`],[`Dejan que ${ip} salga a Internet por el puerto ${q}`,`They let ${ip} reach the Internet through port ${q}`],[`Dejan entrar por ${n} al propio cortafuegos`,`They allow ${n} into the firewall itself`]], w: ['La primera cambia el destino; la segunda deja pasar el paquete ya cambiado.','The first changes the destination; the second lets the changed packet pass.']});
});
familia('ipt', M, 'test', 'donde', 2, (R) => {
  const s = R.el(SERV), ip = equipo(R, 'dmz'), x = externa(R), T = ['nat · PREROUTING','nat · POSTROUTING','filter · FORWARD','filter · INPUT','filter · OUTPUT'];
  const [k, es, en] = R.el([
    [0, `Mandar a ${ip} el ${s[0]} que llega de Internet`, `Send ${s[0]} arriving from the Internet to ${ip}`],
    [1, `Que ${ip} salga por ${s[0]} con la IP pública ${x}`, `Let ${ip} go out over ${s[0]} with public IP ${x}`],
    [2, `Permitir que ${x} use el ${s[0]} de ${ip}`, `Let ${x} use ${s[0]} on ${ip}`],
    [3, `Permitir que ${ip} use el ${s[0]} del propio cortafuegos`, `Let ${ip} use ${s[0]} on the firewall itself`],
    [4, `Permitir que el cortafuegos use el ${s[0]} de ${x}`, `Let the firewall use ${s[0]} on ${x}`]]);
  return test({p: [`${es}. ¿Tabla y cadena?`,`${en}. Table and chain?`], r: opciones(R, T[k], T), w: k < 2 ? ['Se cambia una dirección: nat.','An address changes: nat.'] : ['Solo se acepta o descarta: filter.','It is only accepted or discarded: filter.']});
});
familia('ipt', M, 'test', 'arquitecturas', 1, tabla([
  ['APP-1',['Un solo cortafuegos','A single firewall']],['APP-2',['Un proxy en lugar del cortafuegos','A proxy instead of the firewall']],['APP-3',['Cortafuegos y proxy, sin DMZ','Firewall and proxy, no DMZ']],['APP-4',['Un cortafuegos con el proxy en una DMZ','One firewall with the proxy in a DMZ']],['APP-5',['Dos cortafuegos en el mismo segmento, con el proxy en la DMZ','Two firewalls on the same segment, proxy in the DMZ']],['APP-6',['El proxy en medio separa físicamente los dos cortafuegos','The proxy in the middle physically separates both firewalls']],['APP-7',['Pasarela de intercambio seguro o diodo','Secure exchange gateway or data diode']],
], (a) => [`Arquitectura ${a} del ENS. ¿Cómo es?`,`Spanish ENS architecture ${a}. What is it?`], (b) => [`¿Qué arquitectura del ENS es? ${b[0]}.`,`Which Spanish ENS architecture is it? ${b[1]}.`]));
familia('ipt', M, 'test', 'zonas', 1, sueltas([
  [['¿Por qué se analiza el tráfico que sale de la DMZ?','Why analyse traffic leaving the DMZ?'],[['Si la han comprometido, se pueden estar robando datos','If it is compromised, data may be leaking'],['Porque consume más ancho de banda','Because it uses more bandwidth'],['Porque NAT lo necesita','Because NAT needs it'],['Porque la DMZ no tiene cortafuegos','Because the DMZ has no firewall']],['El malware es bidireccional.','Malware goes both ways.']],
  [['¿Qué problema tiene un diodo de datos con TCP?','What is the issue between a data diode and TCP?'],[['TCP necesita ida y vuelta','TCP needs both directions'],['TCP va cifrado','TCP is encrypted'],['TCP no tiene puertos','TCP has no ports'],['TCP es demasiado lento','TCP is too slow']],['El diodo solo deja pasar en un sentido, por hardware.','A diode only lets data go one way, in hardware.']],
  [['Dos cortafuegos en serie. ¿Cómo conviene que sean?','Two firewalls in series. What should they be like?'],[['De distinto fabricante','From different vendors'],['Idénticos','Identical'],['Los dos de host','Both host-based'],['Uno permisivo','One permissive']],['Si no, el mismo fallo rompe los dos.','Otherwise the same flaw breaks both.']],
  [['¿Por qué APP-6 admite dos cortafuegos del mismo fabricante?','Why can APP-6 use two firewalls from the same vendor?'],[['La única vía entre ellos es el proxy','The only path between them is the proxy'],['Están en el mismo segmento','They share a segment'],['Uno está apagado','One is switched off'],['Usa un diodo','It uses a diode']],['En APP-5 el salto directo solo lo impide la configuración.','In APP-5 only configuration prevents the direct jump.']],
  [['Desde la DMZ, ¿se puede entrar a la red interna?','Can the DMZ reach the internal network?'],[['No','No'],['Sí, siempre','Yes, always'],['Solo por SSH','Only over SSH'],['Solo el servidor web','Only the web server']],['Aunque caiga la DMZ, la interna sigue protegida.','Even if the DMZ falls, the internal network stays protected.']],
  [['¿Qué zona aloja logs y administración?','Which zone hosts logs and administration?'],[['Zona de gestión','Management zone'],['DMZ externa','External DMZ'],['Extranet','Extranet'],['Zona empresarial','Business zone']],['Con privilegios altos: es un objetivo principal.','High privileges: a prime target.']],
  [['¿Dónde van los servicios de terceros de confianza?','Where do trusted third-party services go?'],[['Extranet','Extranet'],['Zona restringida','Restricted zone'],['Zona de gestión','Management zone'],['DMZ interna','Internal DMZ']],['Fuera de nuestro control: se filtran.','Outside our control: they are filtered.']],
  [['¿Qué guarda la zona restringida?','What does the restricted zone hold?'],[['Sistemas críticos y datos sensibles','Critical systems and sensitive data'],['El servidor web público','The public web server'],['Las impresoras','The printers'],['Los servicios de terceros','Third-party services']],['Máxima protección.','Maximum protection.']],
  [['¿Qué es un equipo bastión?','What is a bastion host?'],[['Un equipo muy protegido, expuesto entre dos redes','A hardened machine exposed between two networks'],['Un servidor trampa','A decoy server'],['La copia de seguridad del cortafuegos','The firewall backup'],['Un equipo sin conexión','An offline machine']],['Está expuesto, por eso se endurece.','It is exposed, so it is hardened.']],
  [['¿Qué distingue NAT por puerto de NAT por IP?','What sets port NAT apart from IP NAT?'],[['Varios equipos comparten una IP pública','Several machines share one public IP'],['Cada equipo tiene su IP pública','Each machine has its own public IP'],['Solo funciona con UDP','It only works with UDP'],['No cambia el origen','It does not change the source']],['Se distinguen por el puerto.','The port tells them apart.']],
]));

/* ==================== Snort ==================== */
familia('sno', F, 'test', 'acciones', 1, tabla([
  ['alert',['Alerta y guarda','Alerts and logs']],['log',['Solo guarda','Only logs']],['pass',['Ignora el paquete','Ignores the packet']],['drop',['Bloquea y guarda, sin avisar','Blocks and logs, no notice']],['reject',['Bloquea, guarda y avisa al remitente','Blocks, logs and notifies the sender']],['sdrop',['Bloquea sin guardar','Blocks without logging']],
], (a) => [`¿Qué hace la acción ${a} de Snort?`,`What does the Snort action ${a} do?`], (b) => [`¿Qué acción de Snort es? ${b[0]}.`,`Which Snort action is it? ${b[1]}.`]));
familia('sno', F, 'test', 'ordenes', 1, tabla([
  ['-v',['Muestra los paquetes','Shows the packets']],['-d',['Muestra los datos','Shows the data']],['-e',['Muestra las cabeceras de enlace','Shows the link headers']],['-l',['Guarda en un directorio','Logs to a directory']],['-c',['Carga la configuración y las reglas','Loads the configuration and rules']],['-i',['Elige la interfaz','Selects the interface']],['-r',['Lee una captura','Reads a capture']],
], (a) => [`En la orden snort, ¿qué hace ${a}?`,`In the snort command, what does ${a} do?`], (b) => [`¿Qué opción de la orden snort es? ${b[0]}.`,`Which snort command option is it? ${b[1]}.`]));
const CAB = [['La acción','The action'],['El protocolo','The protocol'],['La IP de origen','The source IP'],['El puerto de origen','The source port'],['La dirección','The direction'],['La IP de destino','The destination IP'],['El puerto de destino','The destination port']];
const red = (R) => R.el(['$HOME_NET','$EXTERNAL_NET', `192.168.${R.n(1, 9)}.0/24`, `10.0.${R.n(1, 9)}.${R.n(10, 99)}`]);
familia('sno', F, 'test', 'cabecera', 2, (R) => {
  const s = R.el(SERV), a = red(R), b = red(R); if (a === b) return CAB && test({p: ['¿Cuántas partes lleva la cabecera de una regla?','How many parts does a rule header have?'], r: ['7','4','5','6'], w: ['Acción, protocolo, IP, puerto, ->, IP, puerto.','Action, protocol, IP, port, ->, IP, port.']});
  const der = R.r() < .6, l = ['alert', s[1], a, der ? 'any' : s[2], '->', b, der ? s[2] : 'any'], k = R.el([2, 5, der ? 6 : 3]);
  return test({p: [`¿Qué es «${l[k]}» en esta regla?`,`What is “${l[k]}” in this rule?`], c: l.join(' ') + ' (…)', r: opciones(R, CAB[k], CAB.slice(2).filter((x) => x !== CAB[4])), w: ['Izquierda de la flecha, origen; derecha, destino.','Left of the arrow, source; right, destination.']});
});
/* ¿Salta?: la regla y un paquete que falla en una sola cosa, o en ninguna */
const SI = ['Sí','Yes'];
familia('sno', F, 'test', 'salta', 4, (R) => {
  const s = R.el(SERV), casa = `192.168.1.${R.n(10, 99)}`, ext = externa(R), dentro = R.r() < .5;
  const [ra, rb, a, b] = dentro ? ['any','$HOME_NET', ext, casa] : ['$HOME_NET','any', casa, ext];
  const NO = [['No: el puerto no coincide','No: the port does not match'],['No: el protocolo no coincide','No: the protocol does not match'],['No: va en sentido contrario','No: it goes the other way']], k = R.n(-1, 2);
  const o = R.el(SERV.filter((x) => x[1] === s[1] && x[2] !== s[2])), p = k === 0 ? o[2] : s[2], t = (k === 1 ? {tcp: 'udp', udp: 'tcp'}[s[1]] : s[1]).toUpperCase(), [x, y] = k === 2 ? [b, a] : [a, b];
  return test({p: [`$HOME_NET es 192.168.1.0/24. Paquete ${t} de ${x} al puerto ${p} de ${y}. ¿Salta la regla?`,`$HOME_NET is 192.168.1.0/24. ${t} packet from ${x} to port ${p} on ${y}. Does the rule fire?`], c: `alert ${s[1]} ${ra} any -> ${rb} ${s[2]} (msg:"${s[0]}"; sid:1000001; rev:1;)`, r: k < 0 ? [SI, ...NO] : [NO[k], SI, ...NO.filter((_, i) => i !== k)], w: k < 0 ? ['Coincide todo.','Everything matches.'] : ['Basta con que falle una parte.','One mismatch is enough.']});
});
familia('sno', F, 'test', 'ids', 2, sueltas([
  [['¿Qué diferencia a un IPS de un IDS?','What sets an IPS apart from an IDS?'],[['El IPS bloquea','The IPS blocks'],['El IDS bloquea','The IDS blocks'],['El IPS solo mira logs','The IPS only reads logs'],['El IDS va en línea','The IDS sits inline']],['El IDS solo detecta.','An IDS only detects.']],
  [['¿Qué vigila un HIDS?','What does a HIDS watch?'],[['El propio equipo','The machine itself'],['El tráfico de toda la red','All network traffic'],['Solo el correo','Only email'],['El router','The router']],['H de host.','H for host.']],
  [['¿Qué vigila un NIDS?','What does a NIDS watch?'],[['El tráfico de la red','Network traffic'],['Los ficheros de un equipo','Files on one machine'],['Las contraseñas','Passwords'],['La memoria RAM','RAM']],['N de network.','N for network.']],
  [['¿En qué modo pone la interfaz un NIDS?','Which mode does a NIDS put the interface in?'],[['Promiscuo','Promiscuous'],['Gestionado','Managed'],['Transporte','Transport'],['Seguro','Safe']],['Ve también lo que no es para él.','It also sees what is not meant for it.']],
  [['¿Por qué la interfaz de monitorización no lleva IP?','Why does the monitoring interface have no IP?'],[['Para que no la descubran','So it cannot be discovered'],['Para ir más rápido','To go faster'],['Porque Snort no usa IP','Because Snort does not use IP'],['Para ahorrar direcciones','To save addresses']],['La de gestión, aparte.','Management uses a separate one.']],
  [['¿Cómo detecta un IDS por firmas?','How does a signature-based IDS detect?'],[['Compara con ataques conocidos','Compares with known attacks'],['Compara con lo normal','Compares with normal behaviour'],['Pregunta al usuario','Asks the user'],['Descifra todo','Decrypts everything']],['Rápido, pero no ve lo nuevo.','Fast, but blind to new attacks.']],
  [['¿Cómo detecta un IDS por anomalías?','How does an anomaly-based IDS detect?'],[['Compara con el comportamiento normal','Compares with normal behaviour'],['Compara con una lista de ataques','Compares with a list of attacks'],['Bloquea los puertos raros','Blocks unusual ports'],['Busca contraseñas','Looks for passwords']],['Necesita una línea base.','It needs a baseline.']],
  [['¿Qué inconveniente tiene detectar por anomalías?','What is the drawback of anomaly detection?'],[['Muchos falsos positivos','Many false positives'],['No ve ataques nuevos','It misses new attacks'],['Necesita una firma por ataque','It needs one signature per attack'],['Solo vale en un equipo','It only works on one machine']],['Hay que modelar la red.','The network has to be modelled.']],
  [['Un ataque 0-day, ¿qué método lo puede ver?','Which method can spot a 0-day?'],[['Por anomalías','Anomaly-based'],['Por firmas','Signature-based'],['Ninguno','Neither'],['Solo un cortafuegos','Only a firewall']],['Aún no tiene firma.','It has no signature yet.']],
  [['¿Qué busca un honeypot?','What is a honeypot for?'],[['Atraer al atacante y aprender de él','Attracting attackers and learning from them'],['Cifrar los datos','Encrypting data'],['Repartir la carga','Balancing load'],['Guardar copias','Keeping backups']],['Aparenta ser débil.','It pretends to be weak.']],
  [['¿Qué hace que un IPS pueda bloquear?','What lets an IPS block?'],[['Está en línea, por medio del tráfico','It sits inline, in the traffic path'],['Tiene más reglas','It has more rules'],['Usa Wi-Fi','It uses Wi-Fi'],['Conoce las claves','It knows the keys']],['El tráfico pasa por él.','Traffic goes through it.']],
  [['¿Qué tres opciones hay que saber de memoria?','Which three options must you know by heart?'],['msg, sid, rev','content, depth, within','flags, flow, pcre','msg, offset, track'],['El sid propio, mayor de 1000000.','Your own sid must exceed 1000000.']],
  [['¿Qué sid es válido para una regla tuya?','Which sid is valid for your own rule?'],['1000001','1','999','100000'],['Mayor de 1000000: el resto está reservado.','Above 1000000: the rest is reserved.']],
]));
/* Leer una regla: acción y sentido */
const HACE = {alert: ['Alerta','Alerts'], log: ['Guarda sin alertar','Logs without alerting'], pass: ['Ignora','Ignores'], drop: ['Bloquea sin avisar','Blocks without notice'], reject: ['Bloquea y avisa al remitente','Blocks and notifies the sender']};
familia('sno', M, 'test', 'significa', 4, (R) => {
  const s = R.el(SERV), [a, b] = lados(R), [k, z] = R.varios(ACS, 2);
  const m = (h, x, y) => [`${HACE[h][0]}: ${s[0]} de ${sitio(x)[0]} a ${sitio(y)[0]}`,`${HACE[h][1]}: ${s[0]} from ${sitio(x)[1]} to ${sitio(y)[1]}`];
  return test({p: ['¿Qué hace esta regla?','What does this rule do?'], c: `${k} ${s[1]} ${a} any -> ${b} ${s[2]} (msg:"${s[0]}"; sid:1000001; rev:1;)`, r: [m(k, a, b), m(z, a, b), m(k, b, a), m(z, b, a)], w: ['Primero la acción; a la izquierda de la flecha, el origen.','The action comes first; the source is left of the arrow.']});
});
/* Leer un content: al principio, en cualquier parte o a partir de un byte */
familia('sno', M, 'test', 'contenido', 2, (R) => {
  const x = R.el(INI), n = x.length, k = R.n(0, 2);
  const r = [[`Si los ${n} primeros bytes son «${x}»`,`If the first ${n} bytes are “${x}”`],[`Si «${x}» aparece en cualquier parte`,`If “${x}” appears anywhere`],[`Si «${x}» aparece a partir del byte ${n}`,`If “${x}” appears from byte ${n} onwards`]];
  return test({p: ['¿Cuándo alerta esta regla?','When does this rule alert?'], c: `alert tcp any any -> $HOME_NET ${R.el([80, 21, 25, 8080])} (msg:"${x}"; content:"${x}"; ${[`offset:0; depth:${n}; `, '', `offset:${n}; `][k]}sid:1000001; rev:1;)`, r: [r[k], ...r.filter((_, i) => i !== k), [`Si «${x}» no aparece`,`If “${x}” does not appear`]], w: ['offset: dónde empezar. depth: cuántos bytes mirar. Sin ellos, todo.','offset: where to begin. depth: how many bytes to check. Without them, everything.']});
});
/* offset y depth, desde el inicio; distance y within, desde el patrón anterior */
familia('sno', M, 'test', 'posicion', 2, (R) => {
  const x = R.el(INI), y = R.el(PAL.filter((z) => z.length > 4)), w = y.length + R.n(0, 6), rel = R.r() < .5;
  let d; do d = R.n(1, 20); while (d === w);
  const re = (i, n) => [`Tras «${x}»: salta ${i} bytes y mira ${n}`,`After “${x}”: skips ${i} bytes and checks ${n}`], ab = (i, n) => [`Desde el inicio: salta ${i} bytes y mira ${n}`,`From the start: skips ${i} bytes and checks ${n}`], [si, no] = rel ? [re, ab] : [ab, re];
  return test({p: [`¿Dónde busca «${y}»?`,`Where does it look for “${y}”?`], c: `content:"${x}"; content:"${y}"; ${rel ? `distance:${d}; within:${w};` : `offset:${d}; depth:${w};`}`, r: [si(d, w), no(d, w), si(w, d), no(w, d)], w: ['offset y depth, desde el inicio; distance y within, desde el patrón anterior.','offset and depth, from the start; distance and within, from the previous pattern.']});
});
familia('sno', M, 'test', 'opciones', 2, tabla([
  ['content',['El texto que se busca','The text to look for']],['nocase',['Ignora mayúsculas y minúsculas','Ignores case']],['offset',['Byte por el que se empieza, desde el inicio','Byte to start at, from the beginning']],['depth',['Cuántos bytes se miran','How many bytes are checked']],['distance',['Bytes que se saltan desde el patrón anterior','Bytes skipped after the previous pattern']],['within',['En cuántos bytes tras el anterior tiene que estar','How many bytes after the previous one it must be in']],['flags:S',['Paquetes SYN','SYN packets']],['msg',['El texto de la alerta','The alert text']],['sid',['El identificador de la regla','The rule identifier']],['rev',['La versión de la regla','The rule version']],
], (a) => [`¿Qué indica ${a} en una regla de Snort?`,`What does ${a} mean in a Snort rule?`], (b) => [`¿Qué opción de regla es? ${b[0]}.`,`Which rule option is it? ${b[1]}.`]));
familia('sno', M, 'test', 'trampa', 1, sueltas([
  [['¿Dónde suele ir un honeypot?','Where does a honeypot usually go?'],[['Detrás del cortafuegos','Behind the firewall'],['En el portátil del jefe','On the boss laptop'],['En la zona restringida','In the restricted zone'],['En la CA','In the CA']],['Delante recibe un aluvión de peticiones.','In front it gets flooded with requests.']],
  [['Honeypot que emula servicios sin implementarlos:','A honeypot that emulates services without implementing them:'],[['Baja interacción','Low interaction'],['Alta interacción','High interaction'],['Honeynet','Honeynet'],['Media interacción','Medium interaction']],['Poco riesgo, poca información.','Low risk, little information.']],
  [['Honeypot con sistema y servicios reales, y datos falsos:','A honeypot with a real system and services, and fake data:'],[['Alta interacción','High interaction'],['Baja interacción','Low interaction'],['Padded cell','Padded cell'],['HIDS','HIDS']],['Mucha información y más riesgo.','Plenty of information and more risk.']],
  [['¿Cuál es el riesgo de un honeypot de alta interacción?','What is the risk of a high-interaction honeypot?'],[['Que sirva de trampolín al resto de la red','It becomes a springboard to the rest of the network'],['Que dé falsos positivos','It gives false positives'],['Que cifre los logs','It encrypts the logs'],['Que nadie lo ataque','Nobody attacks it']],['Hay que aislarlo bien.','It must be well isolated.']],
  [['¿Qué es Cowrie?','What is Cowrie?'],[['Un honeypot de SSH','An SSH honeypot'],['Un proxy','A proxy'],['Un IDS por firmas','A signature-based IDS'],['Un cifrador','A cipher']],['Acepta cualquier contraseña y lo registra todo.','It accepts any password and records everything.']],
  [['Una red entera de sistemas trampa reales es…','A whole network of real decoy systems is…'],[['una honeynet','a honeynet'],['una padded cell','a padded cell'],['una extranet','an extranet'],['una DMZ interna','an internal DMZ']],['Padded cell: el IDS te redirige a un entorno falso.','Padded cell: the IDS redirects you to a fake environment.']],
  [['Dos IDS redundantes en el mismo segmento. ¿Cómo conviene que sean?','Two redundant IDSs on one segment. What should they be like?'],[['De distinto fabricante','From different vendors'],['Idénticos','Identical'],['Sin actualizar','Never updated'],['Los dos de host','Both host-based']],['Así un fallo no afecta a los dos.','So one flaw does not affect both.']],
]));
familia('sno', M, 'test', 'teoria', 3, sueltas([
  [['¿Cuántas interfaces necesita, como mínimo, un IPS en línea?','How many interfaces does an inline IPS need at least?'],[['Tres','Three'],['Una','One'],['Dos','Two'],['Cinco','Five']],['Entrada, salida a la red interna y gestión.','Inbound, outbound to the internal network and management.']],
  [['Un NIDS en modo escucha tiene dos interfaces. ¿Para qué?','A NIDS in tap mode has two interfaces. What for?'],[['Monitorizar y gestionar','Monitoring and management'],['Entrada y salida del tráfico','Traffic in and out'],['Cifrar y descifrar','Encrypting and decrypting'],['Una para TCP y otra para UDP','One for TCP and one for UDP']],['La de monitorización va al network tap, sin IP.','The monitoring one goes to the network tap, with no IP.']],
  [['¿En qué se diferencian los IDS y los IPS?','How do IDSs and IPSs differ?'],[['En las acciones que pueden tomar','In the actions they can take'],['En cómo recogen la información','In how they gather information'],['En que solo el IDS usa firmas','Only the IDS uses signatures'],['En nada: son lo mismo','They do not: they are the same']],['Recogen la información de forma parecida.','They gather information in a similar way.']],
  [['¿Qué hace un switch de nivel de aplicación?','What does an application-level switch do?'],[['Reparte la carga mirando la capa 7','Balances load by looking at layer 7'],['Traduce direcciones IP','Translates IP addresses'],['Emula servicios vulnerables','Emulates vulnerable services'],['Guarda páginas web','Caches web pages']],['Algunos también frenan DoS y DDoS.','Some also mitigate DoS and DDoS.']],
  [['¿Cómo decide qué bloquear un IPS de host a nivel de aplicación?','How does an application-level host IPS decide what to block?'],[['Bloquea lo que se sale del perfil entrenado','It blocks whatever falls outside the trained profile'],['Compara con una lista de virus','It compares with a virus list'],['Pregunta al usuario','It asks the user'],['Bloquea todo por la noche','It blocks everything at night']],['Es un IPS basado en anomalías.','It is an anomaly-based IPS.']],
  [['¿Con qué se puede configurar un conmutador híbrido?','What can a hybrid switch be configured from?'],[['Los datos de un escáner de vulnerabilidades','Data from a vulnerability scanner'],['El registro de un honeypot','The log of a honeypot'],['Las reglas de iptables','iptables rules'],['Un certificado digital','A digital certificate']],['Se instala como un switch de aplicación y usa políticas.','It is installed like an application switch and uses policies.']],
  [['¿Qué hace un padded cell?','What does a padded cell do?'],[['Recibe el tráfico malicioso que le redirige el IDS','Receives malicious traffic redirected by the IDS'],['Cifra las comunicaciones web','Encrypts web communications'],['Rechaza los ataques de red','Rejects network attacks'],['Reparte la carga entre servidores','Balances load between servers']],['Un entorno simulado donde no se hace daño.','A simulated environment where no harm is done.']],
  [['¿Qué IDS usa Bait and Switch?','Which IDS does Bait and Switch use?'],[['Snort','Snort'],['Zeek','Zeek'],['Suricata','Suricata'],['Squid','Squid']],['Sirve para montar un padded cell, con tres interfaces.','It is used to build a padded cell, with three interfaces.']],
  [['¿En qué se diferencia una honeynet de un honeypot?','How does a honeynet differ from a honeypot?'],[['Es una red entera con equipos reales','It is a whole network of real machines'],['Solo emula un servicio','It only emulates one service'],['Va siempre sin cortafuegos','It never has a firewall'],['No registra nada','It records nothing']],['Los equipos pueden ser físicos o virtuales.','The machines can be physical or virtual.']],
  [['¿Cuál es la principal desventaja de una honeynet?','What is the main drawback of a honeynet?'],[['Exige mucha experiencia','It takes a lot of expertise'],['No atrae atacantes','It does not attract attackers'],['Solo funciona con Wi-Fi','It only works over Wi-Fi'],['Da muchos falsos positivos','It gives many false positives']],['Igual que un padded cell.','The same goes for a padded cell.']],
  [['Honeypot que combina ventajas con virtualización a nivel de aplicación:','A honeypot that combines advantages using application-level virtualisation:'],[['Media interacción','Medium interaction'],['Baja interacción','Low interaction'],['Alta interacción','High interaction'],['Honeynet','Honeynet']],['Más interacción que uno de baja, menos riesgo que uno de alta.','More interaction than low, less risk than high.']],
  [['¿Qué aporta un honeypot a la prevención?','What does a honeypot add to prevention?'],[['El atacante pierde tiempo en algo sin valor','The attacker wastes time on something worthless'],['Bloquea las conexiones','It blocks connections'],['Cambia las contraseñas','It changes passwords'],['Parchea los servidores','It patches servers']],['Además quedan registrados sus patrones.','Their patterns are recorded too.']],
  [['¿Qué es T-Pot?','What is T-Pot?'],[['Un conjunto de honeypots en Docker','A set of honeypots in Docker'],['Un modo de Snort','A Snort mode'],['Un cortafuegos','A firewall'],['Un protocolo de cifrado','An encryption protocol']],['Los datos se ven con Elasticsearch y Kibana.','The data is viewed with Elasticsearch and Kibana.']],
  [['¿Cuáles son los tres modos de Snort?','What are the three modes of Snort?'],[['Sniffer, logger y NIDS','Sniffer, logger and NIDS'],['Alerta, bloqueo y rechazo','Alert, drop and reject'],['Bajo, medio y alto','Low, medium and high'],['Host, red y aplicación','Host, network and application']],['Muestra, guarda o aplica reglas.','It shows, saves or applies rules.']],
  [['¿En qué orden trabajan los componentes de Snort?','In which order do the Snort components work?'],[['Sniffer, preprocesador, detección, salida','Sniffer, preprocessor, detection, output'],['Preprocesador, sniffer, salida, detección','Preprocessor, sniffer, output, detection'],['Detección, sniffer, preprocesador, salida','Detection, sniffer, preprocessor, output'],['Sniffer, salida, detección, preprocesador','Sniffer, output, detection, preprocessor']],['Captura, prepara, compara con las reglas y avisa.','Capture, prepare, compare with the rules and alert.']],
  [['¿Qué hace el preprocesador de Snort?','What does the Snort preprocessor do?'],[['Prepara los paquetes para el motor de detección','Prepares packets for the detection engine'],['Captura los paquetes','Captures the packets'],['Decide si hay alerta','Decides whether to alert'],['Guarda los registros','Saves the logs']],['Quien aplica las reglas es el motor de detección.','The detection engine applies the rules.']],
  [['¿Qué envía reject si el protocolo es TCP?','What does reject send if the protocol is TCP?'],[['Un TCP reset','A TCP reset'],['Un ICMP port unreachable','An ICMP port unreachable'],['Un SYN','A SYN'],['Nada','Nothing']],['En UDP, un ICMP port unreachable.','For UDP, an ICMP port unreachable.']],
  [['¿Qué hace una regla dynamic?','What does a dynamic rule do?'],[['Espera a que la active una regla activate','Waits until an activate rule turns it on'],['Cambia de puerto sola','Changes port on its own'],['Bloquea sin guardar','Blocks without logging'],['Se borra al usarse','Is deleted once used']],['Una vez activa, actúa como log.','Once active, it acts like log.']],
  [['Cambias una regla tuya que ya tenía rev:1. ¿Qué pones?','You change a rule of yours that had rev:1. What do you write?'],[['El mismo sid y rev:2','The same sid and rev:2'],['Otro sid y rev:1','Another sid and rev:1'],['El mismo sid y rev:1','The same sid and rev:1'],['Ni sid ni rev','Neither sid nor rev']],['rev es la versión de la misma regla.','rev is the version of the same rule.']],
  [['¿Qué opción de snort permite analizar una captura tras un incidente?','Which snort option analyses a capture after an incident?'],[['-r','-r'],['-i','-i'],['-e','-e'],['-v','-v']],['Lee de un fichero: útil en forense.','It reads from a file: useful in forensics.']],
]));
/* Registro de un honeypot SSH: qué hace cada algoritmo */
const LOG = {kex: ['curve25519-sha256','ecdh-sha2-nistp256','diffie-hellman-group14-sha256','diffie-hellman-group14-sha1','diffie-hellman-group-exchange-sha256'], key: ['ssh-ed25519','ssh-rsa','ecdsa-sha2-nistp256','rsa-sha2-512'], cif: ['aes128-ctr','aes256-ctr','aes192-ctr','aes256-cbc','aes128-cbc','3des-cbc','chacha20-poly1305@openssh.com'], mac: ['hmac-sha2-256','hmac-sha2-512','hmac-sha1','hmac-md5']};
const cowrie = (R) => { const v = {kex: R.el(LOG.kex), key: R.el(LOG.key), cif: R.el(LOG.cif), mac: R.el(LOG.mac)}; return {v, c: `kex alg: b'${v.kex}' key alg: b'${v.key}'\noutgoing: b'${v.cif}' b'${v.mac}' b'none'`}; };
const QUE = {kex: [['¿Qué algoritmo acuerda la clave?','Which algorithm agrees the key?'],['kex: key exchange.','kex: key exchange.']], key: [['¿Qué algoritmo autentica al servidor?','Which algorithm authenticates the server?'],['key alg: la clave de firma del servidor.','key alg: the server signing key.']], cif: [['¿Qué algoritmo cifra los datos?','Which algorithm encrypts the data?'],['Es el primero de outgoing.','It is the first in outgoing.']], mac: [['¿Qué algoritmo da la integridad?','Which algorithm gives integrity?'],['HMAC: un hash con clave.','HMAC: a keyed hash.']]};
const honeypot = (R) => { const {v, c} = cowrie(R), k = R.el(Object.keys(QUE)); return test({p: [`Log de un honeypot SSH. ${QUE[k][0][0]}`,`SSH honeypot log. ${QUE[k][0][1]}`], c, r: [v[k], ...Object.keys(v).filter((x) => x !== k).map((x) => v[x])], w: QUE[k][1]}); };
familia('sno', M, 'test', 'honeypot', 2, honeypot);

/* ==================== Squid, proxy, DLP y SIEM ==================== */
familia('squ', F, 'test', 'tipos', 2, tabla([
  ['src',['La IP de origen','The source IP']],['dst',['La IP de destino','The destination IP']],['dstdomain',['El dominio de destino','The destination domain']],['url_regex',['Texto en la URL entera','Text anywhere in the URL']],['urlpath_regex',['La ruta: sirve para extensiones','The path: useful for extensions']],['time',['Días y horas','Days and hours']],['arp',['La dirección MAC','The MAC address']],['proxy_auth',['Usuario y contraseña','User and password']],
], (a) => [`En una acl, ¿qué mira ${a}?`,`In an acl, what does ${a} check?`], (b) => [`¿Qué tipo de acl necesitas? ${b[0]}.`,`Which acl type do you need? ${b[1]}.`]));
familia('squ', F, 'test', 'dias', 1, tabla([['S',['Domingo','Sunday']],['M',['Lunes','Monday']],['T',['Martes','Tuesday']],['W',['Miércoles','Wednesday']],['H',['Jueves','Thursday']],['F',['Viernes','Friday']],['A',['Sábado','Saturday']]], (a) => [`En Squid, ¿qué día es ${a}?`,`In Squid, which day is ${a}?`], (b) => [`En Squid, ¿qué letra es el ${b[0].toLowerCase()}?`,`In Squid, which letter is ${b[1]}?`]));
familia('squ', F, 'test', 'proxy', 1, tabla([
  [['Transparente','Transparent'],['El cliente no configura nada','The client configures nothing']],[['Inverso','Reverse'],['Delante de los servidores, reparte la carga','In front of the servers, balances load']],[['Web caché','Web cache'],['Guarda las páginas más visitadas','Stores the most visited pages']],[['De aplicación','Application'],['Filtra una aplicación concreta, como HTTP','Filters a specific application, such as HTTP']],[['De circuito','Circuit'],['Redirige TCP o UDP sin mirar el contenido','Relays TCP or UDP without checking content']],[['NAT','NAT'],['Traduce IP privadas y puertos','Translates private IPs and ports']],
], (a) => [`Proxy: ${a[0].toLowerCase()}. ¿Qué lo define?`,`Proxy: ${a[1].toLowerCase()}. What defines it?`], (b) => [`¿Qué tipo de proxy es? ${b[0]}.`,`Which type of proxy is it? ${b[1]}.`]));
familia('squ', F, 'test', 'basico', 1, sueltas([
  [['¿En qué puerto escucha Squid por defecto?','Which port does Squid listen on by default?'],['3128','8080','80','443'],['Se cambia con http_port.','Change it with http_port.']],
  [['¿Dónde está la configuración de Squid?','Where is the Squid configuration?'],['/etc/squid/squid.conf','/etc/snort/snort.conf','/var/log/squid','/etc/proxy.conf'],['Se aplica con service squid reload.','Apply it with service squid reload.']],
  [['¿Qué línea aplica una lista ya definida?','Which directive applies an already defined list?'],['http_access','acl','http_port','auth_param'],['acl solo define.','acl only defines.']],
  [['¿Con qué se niega una lista?','What negates a list?'],['!','-','not','~'],['Pegado al nombre: !vetados.','Attached to the name: !vetados.']],
  [['¿En qué capa trabaja un proxy?','Which layer does a proxy work at?'],[['Aplicación','Application'],['Red','Network'],['Enlace','Link'],['Física','Physical']],['Por eso puede filtrar por usuario.','That is why it can filter by user.']],
  [['¿Qué suele ser la última línea?','What is usually the last line?'],['http_access deny all','http_access allow all','acl all src','http_port 3128'],['Política restrictiva.','Restrictive policy.']],
  [['¿Con qué se crea el fichero de claves de NCSA?','What creates the NCSA password file?'],['htpasswd','passwd','useradd','ssh-keygen'],['Usuarios aparte de los del sistema.','Users separate from the system ones.']],
  [['¿Qué ganas con la caché?','What do you gain from the cache?'],[['Menos tráfico y más velocidad','Less traffic and more speed'],['Cifrado','Encryption'],['Anonimato total','Total anonymity'],['Más direcciones IP','More IP addresses']],['Responde sin salir a Internet.','It answers without going to the Internet.']],
]));
const NOM_DIA = {S: ['domingo','Sunday'], M: ['lunes','Monday'], T: ['martes','Tuesday'], W: ['miércoles','Wednesday'], H: ['jueves','Thursday'], F: ['viernes','Friday'], A: ['sábado','Saturday']};
const minutos = (s) => +s.slice(0, 2) * 60 + +s.slice(3), reloj = (m) => `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;
familia('squ', [F, M], 'test', 'horario', 3, (R) => {
  const [d] = R.el(DIAS), h = R.el(HORAS), [i, f] = h.split('-').map(minutos), x = R.el(Object.keys(NOM_DIA)), m = R.r() < .55 ? R.n(i / 15 + 1, f / 15 - 1) * 15 : R.el([i - 60, i - 30, f + 30, f + 60]), a = d.includes(x), b = m > i && m < f;
  const O = [['Sí','Yes'],['No: ese día no','No: not that day'],['No: a esa hora no','No: not at that time'],['No: ni el día ni la hora','No: neither the day nor the time']], k = a && b ? 0 : b ? 1 : a ? 2 : 3;
  return test({p: [`¿Se cumple el ${NOM_DIA[x][0]} a las ${reloj(m)}?`,`Does it match on ${NOM_DIA[x][1]} at ${reloj(m)}?`], c: `acl ${R.el(['laboral','clases','turno'])} time ${d} ${h}`, r: [O[k], ...O.filter((_, z) => z !== k)], w: ['S M T W H F A: de domingo a sábado.','S M T W H F A: Sunday to Saturday.']});
});
function acceso(n, negar) {
  return (R) => {
    const g = R.el(GENTE), v = R.varios(WEBS, 2), todas = [g, ...v, 'password','laboral'], cumple = new Set(todas.filter(() => R.r() < .5));
    const l = [], ya = new Set();
    while (l.length < n) { const k = R.varios(todas, R.n(1, 2)).map((x) => (negar && R.r() < .35 ? '!' : '') + x), t = k.join(' '); if (ya.has(t)) continue; ya.add(t); l.push({a: R.el(['allow','deny']), k}); }
    l.push({a: 'deny', k: ['all']});
    const i = l.findIndex((x) => x.k.every((y) => y === 'all' || (y[0] === '!' ? !cumple.has(y.slice(1)) : cumple.has(y))));
    const o = (x, j) => [`Línea ${j + 1}: ${x.a === 'allow' ? 'permite' : 'deniega'}`,`Line ${j + 1}: ${x.a === 'allow' ? 'allows' : 'denies'}`], no = todas.filter((x) => !cumple.has(x)), us = new Set(l.flatMap((x) => x.k.map((y) => y.replace('!', '')))), f = (s) => s.filter((x) => us.has(x));
    const si = f([...cumple]), non = f(no); if (l.length < 4) return;
    return test({p: [`${si.length ? `La petición cumple: ${si.join(', ')}.` : 'La petición no cumple ninguna lista.'}${non.length && si.length ? ` No cumple: ${non.join(', ')}.` : ''} ¿Qué línea decide?`,`${si.length ? `The request matches: ${si.join(', ')}.` : 'The request matches no list.'}${non.length && si.length ? ` Not: ${non.join(', ')}.` : ''} Which line decides?`], c: l.map((x) => `http_access ${x.a} ${x.k.join(' ')}`).join('\n'), r: opciones(R, o(l[i], i), l.map(o)), w: ['La primera que se cumple entera. En la misma línea, Y.','The first one fully met. On the same line, AND.']});
  };
}
familia('squ', F, 'test', 'acceso', 4, acceso(3, false));
familia('squ', M, 'test', 'acceso', 3, acceso(3, true));
familia('squ', M, 'test', 'dlp', 1, tabla([
  ['EDM',['Hash de datos exactos registrados','Hash of exact registered data']],['IDM',['Huella del documento, con un % de similitud','Document fingerprint, with a similarity %']],['VML',['Análisis estadístico tras un entrenamiento','Statistical analysis after training']],['DCM',['Palabras clave y expresiones regulares','Keywords and regular expressions']],[['Detección por tipo de fichero','File type detection'],['Compara con una lista de tipos, también en comprimidos','Checks a list of types, inside archives too']],
], (a) => [`DLP: ¿cómo detecta ${Array.isArray(a) ? a[0].toLowerCase() : a}?`,`DLP: how does ${Array.isArray(a) ? a[1].toLowerCase() : a} detect?`], (b) => [`¿Qué mecanismo de DLP es? ${b[0]}.`,`Which DLP mechanism is it? ${b[1]}.`]));
familia('squ', M, 'test', 'dlp-tipos', 1, sueltas([
  [['Un fichero guardado en un NAS, ¿en qué estado está el dato?','A file stored on a NAS: what state is the data in?'],[['En reposo','At rest'],['En uso','In use'],['En movimiento','In motion'],['Cifrado','Encrypted']],['Almacenado: en reposo.','Stored: at rest.']],
  [['Un documento abierto en la RAM, ¿en qué estado está?','A document open in RAM: what state is it in?'],[['En uso','In use'],['En reposo','At rest'],['En movimiento','In motion'],['Borrado','Deleted']],['Abierto: en uso.','Open: in use.']],
  [['Un adjunto saliendo por correo, ¿en qué estado está?','An attachment leaving by email: what state is it in?'],[['En movimiento','In motion'],['En reposo','At rest'],['En uso','In use'],['Indexado','Indexed']],['Viaja por la red.','It travels over the network.']],
  [['¿Dónde se pone un DLP de red?','Where does a network DLP go?'],[['Cerca del perímetro','Near the perimeter'],['En cada equipo','On every machine'],['En el NAS','On the NAS'],['En la CA','In the CA']],['Analiza lo que sale.','It analyses what leaves.']],
  [['¿Qué DLP vigila copias a un USB?','Which DLP watches copies to a USB drive?'],[['De estación de trabajo','Endpoint'],['De red','Network'],['De centro de datos','Data centre'],['Ninguno','None']],['Está en el propio equipo.','It lives on the machine.']],
  [['¿Qué DLP busca datos guardados donde no deben?','Which DLP looks for data stored where it should not be?'],[['De centro de datos','Data centre'],['De red','Network'],['De estación de trabajo','Endpoint'],['De circuito','Circuit']],['Recorre el almacenamiento.','It scans storage.']],
  [['¿Qué hace un DLP si algo incumple la política?','What does a DLP do on a policy violation?'],[['Bloquea y alerta','Blocks and alerts'],['Descifra','Decrypts'],['Cambia la IP','Changes the IP'],['Nada','Nothing']],['Evita la fuga.','It prevents the leak.']],
  [['Buscas facturas parecidas a una plantilla. ¿Qué mecanismo?','You look for invoices similar to a template. Which mechanism?'],['IDM','EDM','DCM','VML'],['Huella y % de similitud.','Fingerprint and similarity %.']],
  [['Buscas números de tarjeta con una expresión regular. ¿Qué mecanismo?','You look for card numbers with a regular expression. Which mechanism?'],['DCM','EDM','IDM','VML'],['Describe el contenido.','It describes the content.']],
  [['Buscas los DNI exactos de tu base de clientes. ¿Qué mecanismo?','You look for the exact IDs in your customer database. Which mechanism?'],['EDM','IDM','VML','DCM'],['Coincidencia exacta, por hash.','Exact match, by hash.']],
]));
familia('squ', M, 'test', 'siem', 2, sueltas([
  [['¿Qué aporta un SIEM frente a mirar cada log?','What does a SIEM add over reading each log?'],[['Correlaciona eventos de muchas fuentes','It correlates events from many sources'],['Bloquea el tráfico','It blocks traffic'],['Cifra los logs','It encrypts logs'],['Sustituye al cortafuegos','It replaces the firewall']],['Menos falsos positivos y ataques complejos visibles.','Fewer false positives and complex attacks become visible.']],
  [['El DLP bloquea 5 envíos, hay un acceso de noche y un cambio de permisos del mismo usuario. ¿Qué hace el SIEM?','The DLP blocks 5 uploads, there is a night login and a permission change, all by one user. What does the SIEM do?'],[['Los une en un incidente crítico','Joins them into a critical incident'],['Los trata como tres avisos sueltos','Treats them as three separate alerts'],['Borra los repetidos','Deletes duplicates'],['Desactiva el DLP','Disables the DLP']],['Eso es correlacionar.','That is correlation.']],
  [['Snort ve la descarga de un fichero raro y luego el DLP ve datos saliendo a ese mismo servidor. ¿Qué indica?','Snort sees an odd download, then the DLP sees data leaving to that same server. What does it suggest?'],[['Malware que exfiltra datos','Malware exfiltrating data'],['Un falso positivo','A false positive'],['Una copia de seguridad','A backup'],['Un fallo de NAT','A NAT failure']],['Dos eventos sueltos que juntos dicen mucho.','Two loose events that say a lot together.']],
  [['¿Qué hay que hacer antes de correlacionar?','What must be done before correlating?'],[['Normalizar los formatos','Normalise the formats'],['Cifrar los eventos','Encrypt the events'],['Borrar los antiguos','Delete old ones'],['Avisar al operador','Notify the operator']],['Cada fuente escribe a su manera.','Each source writes its own way.']],
  [['¿Qué orden sigue un SIEM?','What order does a SIEM follow?'],[['Recolección, correlación, alerta','Collection, correlation, alert'],['Alerta, recolección, correlación','Alert, collection, correlation'],['Correlación, alerta, recolección','Correlation, alert, collection'],['Recolección, alerta, correlación','Collection, alert, correlation']],['Primero reunir, luego relacionar.','Gather first, relate later.']],
  [['¿Qué módulo del SIEM está en las fuentes de logs?','Which SIEM module sits at the log sources?'],[['Agente','Agent'],['Servidor','Server'],['Base de datos','Database'],['Interfaz','Interface']],['El servidor correlaciona.','The server correlates.']],
  [['¿Qué módulo del SIEM correlaciona?','Which SIEM module correlates?'],[['Servidor','Server'],['Agente','Agent'],['Base de datos','Database'],['Interfaz','Interface']],['El agente recoge.','The agent collects.']],
  [['¿Cuál de estos es un SIEM?','Which of these is a SIEM?'],['Wazuh','Squid','Cowrie','strongSwan'],['Libre, como lo fue OSSIM.','Free, as OSSIM was.']],
  [['El usuario entra con el proxy puesto solo en el navegador. ¿Qué problema hay?','The proxy is only set in the browser. What is the problem?'],[['Lo puede quitar','They can remove it'],['No guarda caché','It does not cache'],['No funciona con HTTP','It does not work with HTTP'],['Cambia su MAC','It changes their MAC']],['Se impone en el sistema o en la red.','Enforce it in the system or the network.']],
  [['Sin la clave, ¿qué ve un proxy del tráfico HTTPS?','Without the key, what does a proxy see of HTTPS traffic?'],[['Solo metadatos','Only metadata'],['Todo','Everything'],['Las contraseñas','Passwords'],['El contenido, pero no la IP','The content, but not the IP']],['Para el contenido hace falta la clave.','The content needs the key.']],
  [['Filtras por MAC con arp y no funciona con otra planta. ¿Por qué?','You filter by MAC with arp and another floor does not match. Why?'],[['Está en otra VLAN','It is on another VLAN'],['arp solo mira IP','arp only checks IPs'],['Falta la contraseña','The password is missing'],['arp no admite ficheros','arp does not take files']],['La MAC no cruza el router.','The MAC does not cross the router.']],
]));
/* Una configuración con un solo fallo */
familia('squ', M, 'test', 'fallo', 3, (R) => {
  const g = R.el(GENTE), v = R.el(WEBS), net = `192.168.${R.n(1, 30)}.0/24`, base = [`acl ${g} src ${net}`, `acl ${v} dstdomain "/etc/squid/${v}"`, 'acl password proxy_auth REQUIRED', `http_access deny ${v}`, `http_access allow ${g} password`, 'http_access deny all'];
  const X = {
    orden: [['El deny va detrás del allow','The deny comes after the allow'], () => [base[0], base[1], base[2], base[4], base[3], base[5]], [`${g} entra antes de llegar al deny.`,`${g} gets in before reaching the deny.`]],
    local: [['localhost entra sin contraseña','localhost gets in without a password'], () => [...base.slice(0, 5), 'http_access allow localhost', base[5]], ['Mala práctica: que se autentique como los demás.','Bad practice: it should authenticate like the rest.']],
    clave: [['La red entra sin contraseña','The network gets in without a password'], () => [...base.slice(0, 4), `http_access allow ${g}`, base[5]], ['password está definida, pero nadie la usa.','password is defined, but nobody uses it.']],
    resto: [['Lo que no encaja se permite','Whatever does not match is allowed'], () => [...base.slice(0, 5), 'http_access allow all'], ['La última línea tiene que ser deny all.','The last line must be deny all.']],
    nada: [['La lista de webs se define y no se usa','The site list is defined but never used'], () => [...base.slice(0, 3), ...base.slice(4)], ['acl solo define.','acl only defines.']],
  };
  const k = R.el(Object.keys(X));
  return test({p: ['Se quiere: red con contraseña, webs vetadas y lo demás denegado. ¿Qué falla?','Goal: network with password, banned sites, everything else denied. What is wrong?'], c: X[k][1]().join('\n'), r: opciones(R, X[k][0], Object.values(X).map((x) => x[0])), w: X[k][2]});
});

const API = {honeypot, cowrie, QUE};
if (nodo) module.exports = API; else root.LOGS = API;
})(this);
