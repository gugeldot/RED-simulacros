/* Familias de reglas de iptables, Snort y Squid. El enunciado dice todo lo que lleva la solución. */
(function (root) {
'use strict';
const nodo = typeof module !== 'undefined';
const {familia, regla} = nodo ? require('./banco.js') : root.BANCO;
const F = 'Fácil', M = 'Media';
const SERV = [['SSH','tcp',22],['HTTP','tcp',80],['HTTPS','tcp',443],['DNS','udp',53],['FTP','tcp',21],['Telnet','tcp',23],['SMTP','tcp',25],['RDP','tcp',3389],['POP3','tcp',110],['IMAP','tcp',143],['IMAPS','tcp',993],['MySQL','tcp',3306],['PostgreSQL','tcp',5432],['SMB','tcp',445],['LDAP','tcp',389],['NTP','udp',123],['SNMP','udp',161],['Syslog','udp',514],['TFTP','udp',69],['VNC','tcp',5900]];
const sv = ([n, p, q]) => `${n} (${p.toUpperCase()} ${q})`;

/* ==================== iptables ==================== */
const ZONA = {
  int: {i:'eth2', red:'10.5.2.0/24', ip:'10.5.2.', n:['la red interna','the internal network']},
  dmz: {i:'eth1', red:'10.5.1.0/24', ip:'10.5.1.', n:['la DMZ','the DMZ']},
};
const NET = {i:'eth0', n:['Internet','the Internet']};
const IF = ['eth0','eth1','eth2'];
const equipo = (R, z) => ZONA[z].ip + R.n(10, 99);
const externa = (R) => R.el(['203.0.113.','198.51.100.','192.0.2.']) + R.n(2, 250);
const alguien = (R) => R.el([() => equipo(R, 'int'), () => equipo(R, 'dmz'), () => externa(R), () => R.el(['10.5.1.0/24','10.5.2.0/24','203.0.113.0/24','198.51.100.0/24'])])();
/* imperativo y tercera persona */
const ACC = {
  ACCEPT: [['Acepta','Accept'],['acepta','accepts']],
  DROP: [['Descarta en silencio','Silently discard'],['descarta en silencio','silently discards']],
  REJECT: [['Rechaza, avisando al remitente,','Reject, notifying the sender,'],['rechaza, con aviso,','rejects, with notice,']],
  LOG: [['Anota en el registro','Log'],['anota','logs']],
};
const ACCS = Object.keys(ACC);
const WA = {ACCEPT: ['','' ], DROP: [' En silencio: DROP.',' Silently: DROP.'], REJECT: [' Con aviso: REJECT.',' With notice: REJECT.'], LOG: [' LOG anota y sigue mirando reglas.',' LOG records and keeps checking rules.']};
const WC = {
  INPUT: ['Va para el cortafuegos: INPUT.','It is addressed to the firewall: INPUT.'],
  OUTPUT: ['Sale del cortafuegos: OUTPUT.','It leaves the firewall: OUTPUT.'],
  FORWARD: ['Lo atraviesa: FORWARD.','It passes through: FORWARD.'],
};
const mas = (...l) => [0, 1].map((k) => l.map((x) => typeof x === 'string' ? x : x[k]).join(''));
const CADENA = {
  INPUT: ['dirigido al propio cortafuegos','addressed to the firewall itself'],
  OUTPUT: ['que inicia el propio cortafuegos','started by the firewall itself'],
  FORWARD: ['que atraviesa el cortafuegos','passing through the firewall'],
};
const CADS = Object.keys(CADENA);
const una = (g, l, w, x) => regla({g, l: [l], w, ...x});
const ACC_F = (R) => R.el(ACCS);

familia('ipt', F, 'regla', 'servicio', 2, (R) => {
  const s = R.el(SERV), c = R.el(CADS), a = ACC_F(R);
  return una(mas(ACC[a][0], [' el ',' '], sv(s), ' ', CADENA[c], '.'), `iptables -A ${c} -p ${s[1]} --dport ${s[2]} -j ${a}`, mas(WC[c], WA[a]));
});
familia('ipt', F, 'regla', 'direccion', 3, (R) => {
  const x = alguien(R), a = ACC_F(R);
  const [c, o, t] = R.el([
    ['INPUT','-s',[` todo lo que ${x} envíe al propio cortafuegos.`,` everything ${x} sends to the firewall itself.`]],
    ['FORWARD','-s',[` todo lo que ${x} envíe a través del cortafuegos.`,` everything ${x} sends through the firewall.`]],
    ['OUTPUT','-d',[` todo lo que el propio cortafuegos envíe a ${x}.`,` everything the firewall itself sends to ${x}.`]],
    ['FORWARD','-d',[` todo lo que vaya a ${x} a través del cortafuegos.`,` everything going to ${x} through the firewall.`]]]);
  return una(mas(ACC[a][0], t), `iptables -A ${c} ${o} ${x} -j ${a}`, mas(WC[c], WA[a]));
});
familia('ipt', F, 'regla', 'interfaz', 1, (R) => {
  const i = R.el(IF), o = R.el(IF.filter((x) => x !== i)), a = ACC_F(R);
  const [c, op, t] = R.el([
    ['INPUT',`-i ${i}`,[` todo lo que llegue por ${i} para el propio cortafuegos.`,` everything arriving on ${i} for the firewall itself.`]],
    ['OUTPUT',`-o ${o}`,[` todo lo que el propio cortafuegos mande por ${o}.`,` everything the firewall itself sends out on ${o}.`]],
    ['FORWARD',`-i ${i} -o ${o}`,[` todo lo que entre por ${i} y salga por ${o}.`,` everything coming in on ${i} and going out on ${o}.`]]]);
  return una(mas(ACC[a][0], t), `iptables -A ${c} ${op} -j ${a}`, mas(WC[c], WA[a]));
});
familia('ipt', F, 'regla', 'protocolo', 1, (R) => {
  const p = R.el(['icmp','udp','tcp']), c = R.el(CADS), a = ACC_F(R);
  return una(mas(ACC[a][0], [' todo el ',' all '], p.toUpperCase(), ' ', CADENA[c], '.'), `iptables -A ${c} -p ${p} -j ${a}`, mas(WC[c], WA[a]));
});
familia('ipt', F, 'regla', 'entrada', 2, (R) => {
  const s = R.el(SERV), i = R.el(IF), a = ACC_F(R);
  return una(mas(ACC[a][0], [' el ',' '], sv(s), [` que llegue por ${i} para el propio cortafuegos.`,` arriving on ${i} for the firewall itself.`]), `iptables -A INPUT -i ${i} -p ${s[1]} --dport ${s[2]} -j ${a}`, mas(WC.INPUT, WA[a]));
});
familia('ipt', F, 'regla', 'gestion', 1, (() => {
  const l = [], QUE = {INPUT:['lo que va al propio cortafuegos','what is addressed to the firewall itself'], OUTPUT:['lo que sale del propio cortafuegos','what leaves the firewall itself'], FORWARD:['lo que atraviesa el cortafuegos','what passes through the firewall']};
  for (const c of CADS) {
    l.push(una(mas(['Por defecto, acepta ','By default, accept '], QUE[c], '.'), `iptables -P ${c} ACCEPT`, ['La política por defecto va con -P y sin -j.','The default policy uses -P and no -j.']));
    l.push(una(mas(['Por defecto, descarta ','By default, discard '], QUE[c], '.'), `iptables -P ${c} DROP`, ['La política por defecto va con -P y sin -j.','The default policy uses -P and no -j.']));
    l.push(una([`Vacía solo las reglas de la cadena ${c}.`,`Flush only the rules in the ${c} chain.`], `iptables -F ${c}`, ['-F vacía. Con una cadena detrás, solo esa.','-F flushes. With a chain after it, only that one.']));
    l.push(una([`Lista solo las reglas de la cadena ${c}.`,`List only the rules in the ${c} chain.`], `iptables -L ${c}`, ['-L lista. Con una cadena detrás, solo esa.','-L lists. With a chain after it, only that one.']));
  }
  const ya = (nodo ? require('./retos.js') : root.RETOS).ipt.flat().map((x) => x.l[0]);
  let cola;
  return (R) => (cola ||= R.mezcla(l.filter((x) => !ya.includes(x.l[0])))).pop();
})());
familia('ipt', F, 'regla', 'borrar', 2, (R) => {
  const s = R.el(SERV), c = R.el(CADS), a = ACC_F(R), con = R.r() < .5 && c === 'INPUT' ? alguien(R) : '';
  return una(mas(['Borra la regla que ','Delete the rule that '], ACC[a][1], [' el ',' '], sv(s), ' ', CADENA[c], con && [` desde ${con}`,` from ${con}`], '.'),
    `iptables -D ${c} ${con ? `-s ${con} ` : ''}-p ${s[1]} --dport ${s[2]} -j ${a}`, ['Se borra con -D y la misma regla.','Delete with -D and the same rule.']);
});

const EST = {NEW: ['solo conexiones nuevas','new connections only'], 'NEW,ESTABLISHED': ['conexiones nuevas y establecidas','new and established connections'], ESTABLISHED: ['solo conexiones establecidas','established connections only']};
const IDA = ['NEW','NEW,ESTABLISHED'];
const st = (e) => `-m state --state ${e}`;
const dos = (R) => { const a = R.el(['int','dmz','net']), b = R.el(['int','dmz','net'].filter((x) => x !== a)); return [a, b].map((z) => z === 'net' ? {i: 'eth0', ip: externa(R), n: NET.n} : {i: ZONA[z].i, ip: equipo(R, z), n: ZONA[z].n}); };
const VUELTA = ['En la vuelta se invierte todo: --sport en vez de --dport.','On the way back everything flips: --sport instead of --dport.'];
familia('ipt', M, 'regla', 'al-cortafuegos', 3, (R) => {
  const s = R.el(SERV), x = alguien(R), e = R.el(IDA);
  return una([`${x} usa el ${sv(s)} del propio cortafuegos. Acepta la ida: ${EST[e][0]}.`,`${x} uses ${sv(s)} on the firewall itself. Accept the outbound leg: ${EST[e][1]}.`], `iptables -A INPUT -s ${x} -p ${s[1]} --dport ${s[2]} ${st(e)} -j ACCEPT`, WC.INPUT);
});
familia('ipt', M, 'regla', 'respuesta', 3, (R) => {
  const s = R.el(SERV), x = alguien(R);
  return una([`El propio cortafuegos responde por ${sv(s)} a ${x}. Acepta la vuelta: solo conexiones establecidas.`,`The firewall itself answers ${x} over ${sv(s)}. Accept the return leg: established connections only.`], `iptables -A OUTPUT -d ${x} -p ${s[1]} --sport ${s[2]} ${st('ESTABLISHED')} -j ACCEPT`, mas(WC.OUTPUT, ' ', VUELTA));
});
familia('ipt', M, 'regla', 'cliente', 3, (R) => {
  const s = R.el(SERV), x = externa(R), e = R.el(IDA);
  return R.r() < .5
    ? una([`El propio cortafuegos se conecta por ${sv(s)} a ${x}. Acepta la ida: ${EST[e][0]}.`,`The firewall itself connects to ${x} over ${sv(s)}. Accept the outbound leg: ${EST[e][1]}.`], `iptables -A OUTPUT -d ${x} -p ${s[1]} --dport ${s[2]} ${st(e)} -j ACCEPT`, WC.OUTPUT)
    : una([`El propio cortafuegos se conectó por ${sv(s)} a ${x}. Acepta la respuesta: solo conexiones establecidas.`,`The firewall itself connected to ${x} over ${sv(s)}. Accept the reply: established connections only.`], `iptables -A INPUT -s ${x} -p ${s[1]} --sport ${s[2]} ${st('ESTABLISHED')} -j ACCEPT`, mas(WC.INPUT, ' ', VUELTA));
});
familia('ipt', M, 'regla', 'entre-equipos', 3, (R) => {
  const s = R.el(SERV), [a, b] = dos(R), e = R.el(IDA);
  return R.r() < .5
    ? una([`${a.ip} se conecta por ${sv(s)} a ${b.ip} a través del cortafuegos. Acepta la ida: ${EST[e][0]}.`,`${a.ip} connects to ${b.ip} over ${sv(s)} through the firewall. Accept the outbound leg: ${EST[e][1]}.`], `iptables -A FORWARD -s ${a.ip} -d ${b.ip} -p ${s[1]} --dport ${s[2]} ${st(e)} -j ACCEPT`, WC.FORWARD)
    : una([`${a.ip} se conectó por ${sv(s)} a ${b.ip} a través del cortafuegos. Acepta la vuelta: solo conexiones establecidas.`,`${a.ip} connected to ${b.ip} over ${sv(s)} through the firewall. Accept the return leg: established connections only.`], `iptables -A FORWARD -s ${b.ip} -d ${a.ip} -p ${s[1]} --sport ${s[2]} ${st('ESTABLISHED')} -j ACCEPT`, mas(WC.FORWARD, ' ', VUELTA));
});
familia('ipt', M, 'regla', 'entre-redes', 3, (R) => {
  const s = R.el(SERV), i = R.el(IF), o = R.el(IF.filter((x) => x !== i)), e = R.el(['', ...IDA]), a = e ? 'ACCEPT' : ACC_F(R);
  return una(mas(ACC[a][0], [' el ',' '], sv(s), [` que entra por ${i} y sale por ${o}`,` coming in on ${i} and going out on ${o}`], e ? mas(': ', EST[e], '.') : ['. Sin indicar estado.','. No state.']), `iptables -A FORWARD -i ${i} -o ${o} -p ${s[1]} --dport ${s[2]} ${e ? st(e) + ' ' : ''}-j ${a}`, mas(WC.FORWARD, WA[a]));
});
familia('ipt', M, 'regla', 'vetar', 2, (R) => {
  const s = R.el(SERV), [a, b] = dos(R), j = R.el(['DROP','REJECT','LOG']);
  return una(mas(ACC[j][0], [' el ',' '], sv(s), [` de ${a.ip} a ${b.ip}, a través del cortafuegos.`,` from ${a.ip} to ${b.ip}, through the firewall.`]), `iptables -A FORWARD -s ${a.ip} -d ${b.ip} -p ${s[1]} --dport ${s[2]} -j ${j}`, mas(WC.FORWARD, WA[j]));
});
familia('ipt', M, 'regla', 'estado', 1, (R) => {
  const c = R.el(CADS), i = R.el(IF), o = R.el(IF.filter((x) => x !== i)), e = R.el(['ESTABLISHED','ESTABLISHED,RELATED']);
  const [op, t] = {INPUT: [`-i ${i}`, [`que llegan por ${i} para el propio cortafuegos`,`arriving on ${i} for the firewall itself`]], OUTPUT: [`-o ${o}`, [`que salen del propio cortafuegos por ${o}`,`leaving the firewall itself on ${o}`]], FORWARD: [`-i ${i} -o ${o}`, [`que entran por ${i} y salen por ${o}`,`coming in on ${i} and going out on ${o}`]]}[c];
  return una(mas(['Acepta las conexiones establecidas','Accept established'], e.includes('R,') || e.endsWith('RELATED') ? [' y relacionadas ',' and related connections '] : [' ',' connections '], t, '.'), `iptables -A ${c} ${op} ${st(e)} -j ACCEPT`, WC[c]);
});

const IV = {p: [['Ida: nuevas y establecidas','Outbound: new and established'],['Vuelta: establecidas','Return: established']]};
const FIN = ['Ida: nuevas y establecidas. Vuelta: establecidas.','Outbound: new and established. Return: established.'];
familia('ipt', M, 'regla', 'ida-vuelta', 5, (R) => {
  const s = R.el(SERV), [a, b] = dos(R);
  return regla({g: mas([`Con política DROP, permite ${sv(s)} de ${a.ip} a ${b.ip} a través del cortafuegos. `,`With a DROP policy, allow ${sv(s)} from ${a.ip} to ${b.ip} through the firewall. `], FIN), ...IV,
    l: [`iptables -A FORWARD -s ${a.ip} -d ${b.ip} -p ${s[1]} --dport ${s[2]} ${st('NEW,ESTABLISHED')} -j ACCEPT`, `iptables -A FORWARD -s ${b.ip} -d ${a.ip} -p ${s[1]} --sport ${s[2]} ${st('ESTABLISHED')} -j ACCEPT`],
    w: ['La vuelta intercambia -s y -d, y --dport pasa a --sport.','The return swaps -s and -d, and --dport becomes --sport.']});
});

/* ==================== Snort ==================== */
const op = (m, x = '') => ` (msg:"${m}"; ${x}sid:1000001; rev:1;)`;
const AS = {
  alert: [['Alerta del tráfico ','Alert on '],['alert guarda y alerta.','alert logs and alerts.']],
  log: [['Guarda, sin alertar, el tráfico ','Log, without alerting, '],['log guarda sin alertar.','log saves without alerting.']],
  pass: [['Ignora el tráfico ','Ignore '],['pass ignora el paquete.','pass ignores the packet.']],
  drop: [['Bloquea y guarda, sin avisar al remitente, el tráfico ','Block and log, without notifying the sender, '],['drop bloquea y guarda sin avisar.','drop blocks and logs without notice.']],
  reject: [['Bloquea y guarda, avisando al remitente, el tráfico ','Block and log, notifying the sender, '],['reject bloquea y avisa.','reject blocks and notifies.']],
};
const lado = (R) => R.el(['$HOME_NET','$EXTERNAL_NET','any', `192.168.${R.n(1, 9)}.0/24`, `192.168.${R.n(1, 9)}.${R.n(10, 99)}`, `10.0.${R.n(1, 9)}.0/24`]);
const lados = (R) => { let a, b; do { a = lado(R); b = lado(R); } while (a === b); return [a, b]; };
const sitio = (x) => x === 'any' ? ['cualquier sitio','anywhere'] : [x, x];
const deA = (a, b) => [` de ${sitio(a)[0]} a ${sitio(b)[0]}`,` from ${sitio(a)[1]} to ${sitio(b)[1]}`];
const nom = (x) => [x, x + ' traffic'];
familia('sno', F, 'regla', 'servicio', 4, (R) => {
  const s = R.el(SERV), k = R.el(['alert','log','pass']), [a, b] = lados(R);
  return una(mas(AS[k][0], nom(sv(s)), deA(a, b), '.'), `${k} ${s[1]} ${a} any -> ${b} ${s[2]}` + op(s[0]), mas(AS[k][1], [' El puerto del servicio va en el destino.',' The service port goes on the destination side.']));
});
familia('sno', F, 'regla', 'respuestas', 2, (R) => {
  const s = R.el(SERV), k = R.el(['alert','log','pass']), [a, b] = lados(R);
  return una(mas(AS[k][0], [`que sale del puerto ${s[1].toUpperCase()} ${s[2]}`,`traffic leaving ${s[1].toUpperCase()} port ${s[2]}`], deA(a, b), '.'), `${k} ${s[1]} ${a} ${s[2]} -> ${b} any` + op(s[0]), mas(AS[k][1], [' Es el puerto de origen: a la izquierda.',' It is the source port: on the left.']));
});
familia('sno', F, 'regla', 'protocolo', 2, (R) => {
  const p = R.el(['icmp','tcp','udp']), k = R.el(['alert','log','pass']), [a, b] = lados(R);
  return una(mas(AS[k][0], nom(p.toUpperCase()), deA(a, b), p === 'icmp' ? '.' : [', a cualquier puerto.',', any port.']), `${k} ${p} ${a} any -> ${b} any` + op(p.toUpperCase()), mas(AS[k][1], [' La cabecera siempre lleva las 7 partes.',' The header always has all 7 parts.']));
});
const DIRS = ['/var/log/snort','/tmp/snort','/srv/registros','/home/ana/snort','/var/log/ids'], PCAPS = ['captura.pcap','lunes.pcap','incidente.pcap','dmz.pcap','sospechoso.pcap','noche.pcap'], CONF = ['/etc/snort/snort.conf','/etc/snort/dmz.conf','/etc/snort/pruebas.conf'];
familia('sno', F, 'regla', 'orden', 1, (R) => R.r() < .4
  ? ((d) => una([`Sniffer completo (-dev) que guarda en ${d}.`,`Full sniffer (-dev) that saves to ${d}.`], `snort -dev -l ${d}`, ['Con -l pasa a modo logger.','With -l it becomes logger mode.']))(R.el(DIRS))
  : ((f) => una([`Lee la captura ${f} mostrando datos, enlace y paquetes.`,`Read the capture ${f} showing data, link headers and packets.`], `snort -dev -r ${f}`, ['-r lee de un fichero en vez de la red.','-r reads from a file instead of the network.']))(R.el(PCAPS)));

const PAL = ['admin','passwd','login','root','cmd.exe','powershell','wget','shell','DELETE','token','base64','exec','union select','/etc/shadow','.htaccess','phpmyadmin','eval(','backup.zip','xp_cmdshell','id_rsa','sudo','netcat','config.php','secret'];
const INI = ['GET','POST','PUT','HEAD','DELETE','USER','PASS','EHLO','OPTIONS','TRACE','CONNECT','RETR','STOR','QUIT','NICK','JOIN'];
const TXT = [['HTTP','tcp',80],['HTTP','tcp',8080],['FTP','tcp',21],['Telnet','tcp',23],['SMTP','tcp',25],['IRC','tcp',6667],['POP3','tcp',110],['SMB','tcp',445]];
familia('sno', M, 'regla', 'nids', 1, (R) => {
  const c = R.el(CONF), d = R.el(DIRS), i = R.el(['eth0','eth1','eth2','wlan0']), f = R.el(PCAPS);
  return R.r() < .75
    ? una([`Arranca Snort como NIDS: configuración ${c}, registro en ${d}, interfaz ${i}.`,`Start Snort as a NIDS: configuration ${c}, logging to ${d}, interface ${i}.`], `snort -c ${c} -l ${d} -i ${i}`, ['Con -c carga las reglas: modo NIDS.','-c loads the rules: NIDS mode.'])
    : una([`Analiza la captura ${f} con la configuración ${c} y guarda en ${d}.`,`Analyse the capture ${f} with configuration ${c} and save to ${d}.`], `snort -r ${f} -c ${c} -l ${d}`, ['-r lee una captura; -c carga las reglas.','-r reads a capture; -c loads the rules.']);
});
familia('sno', M, 'regla', 'texto', 3, (R) => {
  const s = R.el(TXT), x = R.el(PAL), n = R.r() < .5, [a, b] = lados(R);
  return una([`Alerta si aparece «${x}», ${n ? 'en mayúsculas o minúsculas' : 'tal cual'}, en el tráfico ${sv(s)}${deA(a, b)[0]}.`,`Alert if “${x}” appears, ${n ? 'in upper or lower case' : 'exactly as written'}, in ${sv(s)} traffic${deA(a, b)[1]}.`], `alert tcp ${a} any -> ${b} ${s[2]}` + op(s[0], `content:"${x}"; ${n ? 'nocase; ' : ''}`), n ? ['nocase va detrás del content al que afecta.','nocase goes after the content it affects.'] : ['Sin nocase, content distingue mayúsculas.','Without nocase, content is case-sensitive.']);
});
familia('sno', M, 'regla', 'syn', 2, (R) => {
  const s = R.el(SERV.filter((x) => x[1] === 'tcp')), k = R.el(['alert','drop','reject']), [a, b] = lados(R);
  return una(mas(AS[k][0], ['SYN','SYN traffic'], [` al ${sv(s)}`,` to ${sv(s)}`], deA(a, b), '.'), `${k} tcp ${a} any -> ${b} ${s[2]}` + op(s[0], 'flags:S; '), mas(AS[k][1], [' flags:S es el inicio de una conexión.',' flags:S is the start of a connection.']));
});
familia('sno', M, 'regla', 'bloquear', 2, (R) => {
  const s = R.el(SERV), k = R.el(['drop','reject']), [a, b] = lados(R);
  return una(mas(AS[k][0], nom(sv(s)), deA(a, b), '.'), `${k} ${s[1]} ${a} any -> ${b} ${s[2]}` + op(s[0]), AS[k][1]);
});
const RANGO = [[1,1023],[6660,6669],[6800,7000],[135,139],[5900,5910],[20,21],[8000,8099],[27015,27030],[1024,65535]];
familia('sno', M, 'regla', 'rango', 1, (R) => {
  const p = R.el(['tcp','udp']), [x, y] = R.el(RANGO), k = R.el(['alert','log','drop']), [a, b] = lados(R);
  return una(mas(AS[k][0], nom(p.toUpperCase()), deA(a, b), [`, puertos ${x} a ${y}.`,`, ports ${x} to ${y}.`]), `${k} ${p} ${a} any -> ${b} ${x}:${y}` + op(p.toUpperCase()), ['Los rangos van con dos puntos.','Ranges use a colon.']);
});

/* ==================== Squid ==================== */
const GENTE = ['ventas','direccion','aula','invitados','soporte','taller','contabilidad','becarios','localnet','oficina','almacen','laboratorio'];
const WEBS = ['redes','juegos','vetados','streaming','apuestas','descargas','compras','noticias'];
const DOM = ['.facebook.com','.youtube.com','.twitch.tv','.tiktok.com','.netflix.com','.steampowered.com','.instagram.com','.marca.com','.reddit.com','.amazon.es'];
const FICH = ['restric-dominios','redes','juegos','lista-negra','vetados','ocio','dominios-2'];
const redq = (R) => R.r() < .6 ? `192.168.${R.n(1, 30)}.0/24` : R.r() < .5 ? `10.${R.n(1, 20)}.0.0/16` : `192.168.${R.n(1, 30)}.${R.n(2, 99)}`;
const DEF = ['acl: nombre, tipo y valor.','acl: name, type and value.'];
const PER = {allow: ['Permite','Allow'], deny: ['Deniega','Deny']};
familia('squ', F, 'regla', 'origen', 3, (R) => { const n = R.el(GENTE), x = redq(R); return una([`Define la lista «${n}» con el origen ${x}.`,`Define the list “${n}” with source ${x}.`], `acl ${n} src ${x}`, mas(DEF, [' src es el origen.',' src is the source.'])); });
familia('squ', F, 'regla', 'destino', 2, (R) => { const n = R.el(['intranet','servidores','banco','nube','impresoras','archivo','correo']), x = redq(R); return una([`Define la lista «${n}» con la IP de destino ${x}.`,`Define the list “${n}” with destination IP ${x}.`], `acl ${n} dst ${x}`, mas(DEF, [' dst es el destino.',' dst is the destination.'])); });
familia('squ', F, 'regla', 'dominio', 2, (R) => { const n = R.el(WEBS), x = R.el(DOM); return una([`Define «${n}» con el dominio ${x} (el punto incluye sus subdominios).`,`Define “${n}” with the domain ${x} (the dot includes its subdomains).`], `acl ${n} dstdomain ${x}`, ['dstdomain: dominio de destino.','dstdomain: destination domain.']); });
familia('squ', F, 'regla', 'fichero', 2, (R) => { const n = R.el(WEBS), x = R.el(FICH); return una([`Define «${n}» con los dominios del fichero /etc/squid/${x}.`,`Define “${n}” with the domains in the file /etc/squid/${x}.`], `acl ${n} dstdomain "/etc/squid/${x}"`, ['dstdomain, y el fichero entre comillas.','dstdomain, with the file in quotes.']); });
familia('squ', F, 'regla', 'aplicar', 2, (R) => { const a = R.el(['allow','deny']), n = R.el([...GENTE, ...WEBS]); return una([`${PER[a][0]} el acceso a la lista «${n}».`,`${PER[a][1]} access to the list “${n}”.`], `http_access ${a} ${n}`, ['acl define; http_access aplica.','acl defines; http_access applies.']); });
familia('squ', F, 'regla', 'dos-listas', 3, (R) => { const a = R.el(['allow','deny']), n = R.el(GENTE), m = R.el([...WEBS, 'password']); return una([`En una línea: ${PER[a][0].toLowerCase()} si se cumplen «${n}» y «${m}» a la vez.`,`In one line: ${PER[a][1].toLowerCase()} if “${n}” and “${m}” both match.`], `http_access ${a} ${n} ${m}`, ['En la misma línea, las listas son un Y.','On the same line, lists are an AND.']); });
familia('squ', F, 'regla', 'puerto', 1, (R) => { const p = R.el([8080, 8888, 3129, 8000, 8118, 9090]); return una([`Haz que Squid escuche en el puerto ${p}.`,`Make Squid listen on port ${p}.`], `http_port ${p}`, ['Por defecto sería el 3128.','The default would be 3128.']); });

const DIAS = [['MTWHF',['de lunes a viernes','Monday to Friday']],['MTWH',['de lunes a jueves','Monday to Thursday']],['SA',['sábados y domingos','Saturdays and Sundays']],['MWF',['lunes, miércoles y viernes','Mondays, Wednesdays and Fridays']],['TH',['martes y jueves','Tuesdays and Thursdays']],['MTW',['de lunes a miércoles','Monday to Wednesday']],['WHF',['de miércoles a viernes','Wednesday to Friday']],['HF',['jueves y viernes','Thursdays and Fridays']],['FA',['viernes y sábados','Fridays and Saturdays']],['MTWHFA',['de lunes a sábado','Monday to Saturday']]];
const HORAS = ['08:00-15:00','09:00-18:00','08:30-14:30','10:00-14:00','16:00-20:00','07:00-22:00','14:00-16:00','09:30-13:30'];
const HORARIO = ['laboral','clases','turno','jornada','recreo','manana','apertura'];
familia('squ', M, 'regla', 'horario', 4, (R) => { const n = R.el(HORARIO), [d, t] = R.el(DIAS), h = R.el(HORAS), [i, f] = h.split('-'); return una([`Define «${n}»: ${t[0]}, de ${i} a ${f}.`,`Define “${n}”: ${t[1]}, from ${i} to ${f}.`], `acl ${n} time ${d} ${h}`, ['H es jueves y A es sábado.','H is Thursday and A is Saturday.']); });
familia('squ', M, 'regla', 'url', 2, (R) => { const n = R.el(['malas','palabras','busquedas','anuncios','torrent']), x = R.el(['restric-exp-reg','palabras','expresiones','anuncios','patrones']); return una([`Define «${n}» con las expresiones para la URL entera del fichero /etc/squid/${x}.`,`Define “${n}” with the whole-URL expressions in the file /etc/squid/${x}.`], `acl ${n} url_regex "/etc/squid/${x}"`, ['url_regex mira la URL entera.','url_regex checks the whole URL.']); });
familia('squ', M, 'regla', 'extension', 2, (R) => { const n = R.el(['extens','ejecutables','videos','comprimidos','musica']), x = R.el(['restrict-extensiones','extensiones','ejecutables','multimedia','ficheros']); return una([`Define «${n}» con las extensiones del fichero /etc/squid/${x}.`,`Define “${n}” with the extensions in the file /etc/squid/${x}.`], `acl ${n} urlpath_regex "/etc/squid/${x}"`, ['urlpath_regex mira solo la ruta: ahí está la extensión.','urlpath_regex checks only the path, where the extension is.']); });
familia('squ', M, 'regla', 'mac', 2, (R) => { const n = R.el(['equipos','portatiles','aulas','recepcion','moviles']), x = R.el(['permit-mac-direcciones','macs','equipos','inventario','portatiles']); return una([`Define «${n}» con las direcciones MAC del fichero /etc/squid/${x}.`,`Define “${n}” with the MAC addresses in the file /etc/squid/${x}.`], `acl ${n} arp "/etc/squid/${x}"`, ['arp filtra por MAC.','arp filters by MAC.']); });
familia('squ', M, 'regla', 'negar', 4, (R) => { const a = R.el(['allow','deny']), [n, m] = R.r() < .5 ? [R.el(GENTE), R.el([...WEBS, 'malas','extens'])] : [R.el(WEBS), R.el([...GENTE, 'jefe'])]; return una([`En una línea: ${PER[a][0].toLowerCase()} «${n}» siempre que NO sea «${m}».`,`In one line: ${PER[a][1].toLowerCase()} “${n}” as long as it is NOT “${m}”.`], `http_access ${a} ${n} !${m}`, ['El ! niega y va pegado al nombre.','! negates and is attached to the name.']); });
familia('squ', M, 'regla', 'tres', 4, (R) => { const n = R.el(GENTE), y = R.el(['password', ...HORARIO.slice(0, 4)]), [m, k] = R.varios([...WEBS, 'malas','extens'], 2), q = R.r() < .5; return una([`En una línea: permite a «${n}» si cumple «${y}», siempre que no sea «${m}»${q ? ` ni «${k}»` : ''}.`,`In one line: allow “${n}” if it matches “${y}”, as long as it is not “${m}”${q ? ` or “${k}”` : ''}.`], `http_access allow ${n} ${y} !${m}${q ? ` !${k}` : ''}`, ['Todo en la misma línea: Y. Lo negado, con !.','Everything on one line: AND. Negated ones take !.']); });

const API = {SERV, sv, equipo, externa, ZONA, NET, IF, dos, DIAS, HORAS, GENTE, WEBS, DOM, PAL, INI, mas, SEMANA: ['S','M','T','W','H','F','A']};
if (nodo) module.exports = API; else root.PIEZAS = API;
})(this);
