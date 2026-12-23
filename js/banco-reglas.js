/* Familias de reglas de iptables, Snort y Squid. El enunciado dice todo lo que lleva la solución. */
(function (root) {
'use strict';
const nodo = typeof module !== 'undefined';
const {familia, regla} = nodo ? require('./banco.js') : root.BANCO;
const F = 'Fácil', M = 'Media', E = 'Examen';
const SERV = [['SSH','tcp',22],['HTTP','tcp',80],['HTTPS','tcp',443],['DNS','udp',53],['FTP','tcp',21],['Telnet','tcp',23],['SMTP','tcp',25],['RDP','tcp',3389],['POP3','tcp',110],['IMAP','tcp',143],['IMAPS','tcp',993],['MySQL','tcp',3306],['PostgreSQL','tcp',5432],['SMB','tcp',445],['LDAP','tcp',389],['NTP','udp',123],['SNMP','udp',161],['Syslog','udp',514],['TFTP','udp',69],['VNC','tcp',5900]];
/* en Examen, el puerto de los básicos hay que sabérselo */
const BASICOS = ['SSH','HTTP','HTTPS','DNS','FTP','Telnet','SMTP','RDP'];
const sv = ([n, p, q]) => `${n} (${p.toUpperCase()} ${q})`, svx = (s) => BASICOS.includes(s[0]) ? s[0] : sv(s);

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
familia('ipt', E, 'regla', 'ida-vuelta', 3, (R) => {
  const s = R.el(SERV), [a, b] = dos(R);
  return regla({g: mas([`Con política DROP, permite ${svx(s)} de ${a.ip} a ${b.ip} a través del cortafuegos. `,`With a DROP policy, allow ${svx(s)} from ${a.ip} to ${b.ip} through the firewall. `], FIN), ...IV,
    l: [`iptables -A FORWARD -s ${a.ip} -d ${b.ip} -p ${s[1]} --dport ${s[2]} ${st('NEW,ESTABLISHED')} -j ACCEPT`, `iptables -A FORWARD -s ${b.ip} -d ${a.ip} -p ${s[1]} --sport ${s[2]} ${st('ESTABLISHED')} -j ACCEPT`],
    w: ['La vuelta intercambia -s y -d, y --dport pasa a --sport.','The return swaps -s and -d, and --dport becomes --sport.']});
});
familia('ipt', E, 'regla', 'servidor', 3, (R) => {
  const s = R.el(SERV), [a, b] = dos(R);
  return regla({g: mas([`Permite que desde ${a.n[0]} (${a.i}) se llegue al servidor ${b.ip} (${b.i}) por ${svx(s)}. Indica las dos interfaces y la IP del servidor. `,`Let ${a.n[1]} (${a.i}) reach the server ${b.ip} (${b.i}) over ${svx(s)}. Give both interfaces and the server IP. `], FIN), ...IV,
    l: [`iptables -A FORWARD -i ${a.i} -o ${b.i} -d ${b.ip} -p ${s[1]} --dport ${s[2]} ${st('NEW,ESTABLISHED')} -j ACCEPT`, `iptables -A FORWARD -i ${b.i} -o ${a.i} -s ${b.ip} -p ${s[1]} --sport ${s[2]} ${st('ESTABLISHED')} -j ACCEPT`],
    w: ['El servidor no es el cortafuegos: FORWARD, no INPUT.','The server is not the firewall: FORWARD, not INPUT.']});
});
familia('ipt', E, 'regla', 'publicar', 3, (R) => {
  const s = R.el(SERV), ip = equipo(R, 'dmz'), pub = R.r() < .5 ? s[2] : R.el([2222, 8080, 8443, 5000, 9000, 10022, 4433]);
  return regla({g: [`Publica el ${svx(s)} de ${ip}: lo que entra por eth0 al puerto ${s[1].toUpperCase()} ${pub} va a ${ip}, puerto ${s[2]}. Después déjalo pasar, indicando eth0 y la IP: nuevas y establecidas.`,`Publish ${svx(s)} on ${ip}: what comes in on eth0 to ${s[1].toUpperCase()} port ${pub} goes to ${ip}, port ${s[2]}. Then let it pass, giving eth0 and the IP: new and established.`],
    p: [[`Cambia el destino a ${ip}:${s[2]}`,`Change the destination to ${ip}:${s[2]}`],['Deja pasar el paquete ya cambiado','Let the changed packet pass']],
    l: [`iptables -t nat -A PREROUTING -i eth0 -p ${s[1]} --dport ${pub} -j DNAT --to-destination ${ip}:${s[2]}`, `iptables -A FORWARD -i eth0 -d ${ip} -p ${s[1]} --dport ${s[2]} ${st('NEW,ESTABLISHED')} -j ACCEPT`],
    w: pub === s[2] ? ['Un DNAT necesita dos reglas: nat PREROUTING y filter FORWARD.','A DNAT needs two rules: nat PREROUTING and filter FORWARD.'] : [`En FORWARD el puerto ya es el ${s[2]}, no el ${pub}.`,`In FORWARD the port is already ${s[2]}, not ${pub}.`]});
});
familia('ipt', E, 'regla', 'snat', 2, (R) => {
  const z = R.el(['int','dmz']), quien = R.r() < .5 ? ZONA[z].red : equipo(R, z), pub = externa(R);
  return una([`${quien} sale a Internet por eth0 con la IP pública ${pub}.`,`${quien} goes out to the Internet on eth0 with public IP ${pub}.`], `iptables -t nat -A POSTROUTING -s ${quien} -o eth0 -j SNAT --to-source ${pub}`, ['SNAT cambia el origen al salir, ya enrutado: POSTROUTING.','SNAT changes the source on the way out, after routing: POSTROUTING.']);
});
familia('ipt', E, 'regla', 'redirigir', 1, (R) => {
  const i = R.el(IF), s = R.el(SERV.filter((x) => x[1] === 'tcp')), a = R.el([3128, 8080, 8888, 8000, 9090]);
  return una([`Lo que entra por ${i} al ${svx(s)}, redirígelo al puerto ${a} del propio equipo.`,`Redirect what comes in on ${i} for ${svx(s)} to port ${a} on this machine.`], `iptables -t nat -A PREROUTING -i ${i} -p tcp --dport ${s[2]} -j REDIRECT --to-port ${a}`, ['Se cambia el destino antes de enrutar: tabla nat, PREROUTING.','The destination changes before routing: nat table, PREROUTING.']);
});
familia('ipt', E, 'regla', 'completa', 4, (R) => {
  const s = R.el(SERV), [a, b] = dos(R), red = (x) => x.i === 'eth0' || R.r() < .5 ? x.ip : x.ip.replace(/\d+$/, '0/24'), o = red(a), d = red(b);
  return una([`Permite las nuevas conexiones ${svx(s)} de ${o} (${a.n[0]}) a ${d} (${b.n[0]}). Indica las interfaces y los puertos de cliente, 1024:65535.`,`Allow new ${svx(s)} connections from ${o} (${a.n[1]}) to ${d} (${b.n[1]}). Give the interfaces and the client ports, 1024:65535.`],
    `iptables -t filter -A FORWARD -i ${a.i} -o ${b.i} -s ${o} -d ${d} -p ${s[1]} --sport 1024:65535 --dport ${s[2]} ${st('NEW')} -j ACCEPT`, [`Entra por ${a.i} y sale por ${b.i}: FORWARD.`,`In on ${a.i}, out on ${b.i}: FORWARD.`], {opc: /^-t filter/});
});
familia('ipt', E, 'regla', 'orden', 2, (R) => {
  const z = R.el(['int','dmz']), ip = equipo(R, z), s = R.el(SERV), o = R.el(IF.filter((x) => x !== ZONA[z].i));
  return regla({ord: true, g: [`Descarta en silencio todo lo que envíe ${ip} a través del cortafuegos y, después, acepta que la red ${ZONA[z].red} salga por ${o} al ${svx(s)}. Sin estado.`,`Silently discard everything ${ip} sends through the firewall and, after that, let the network ${ZONA[z].red} go out on ${o} to ${svx(s)}. No state.`],
    p: [['Primero, el equipo vetado','First, the banned machine'],['Después, el resto de la red','Then, the rest of the network']],
    l: [`iptables -A FORWARD -s ${ip} -j DROP`, `iptables -A FORWARD -s ${ZONA[z].red} -o ${o} -p ${s[1]} --dport ${s[2]} -j ACCEPT`],
    w: [`${ip} también está en la red, y gana la primera regla que coincide.`,`${ip} is also in the network, and the first match wins.`]});
});
familia('ipt', E, 'regla', 'anotar', 2, (R) => {
  const s = R.el(SERV), c = R.el(CADS), a = R.el(['DROP','REJECT','ACCEPT']), q = {DROP: [['descarta en silencio','silently discard'],['Descarta','Discard']], REJECT: [['rechaza, avisando al remitente,','reject, notifying the sender,'],['Rechaza','Reject']], ACCEPT: [['acepta','accept'],['Acepta','Accept']]}[a];
  return regla({ord: true, g: mas(['Anota y, después, ','Log and, after that, '], q[0], [' el ',' '], svx(s), ' ', CADENA[c], '.'),
    p: [['Anota','Log'], q[1]],
    l: ['LOG', a].map((j) => `iptables -A ${c} -p ${s[1]} --dport ${s[2]} -j ${j}`), w: [`LOG sigue evaluando y ${a} termina. Al revés, no se anotaría nada.`,`LOG keeps going and ${a} stops. The other way round nothing would be logged.`]});
});
familia('ipt', E, 'regla', 'propio', 3, (R) => {
  const s = R.el(SERV), x = R.r() < .5 ? externa(R) : equipo(R, 'int'), sirve = R.r() < .5;
  const l = sirve ? [`INPUT -s ${x} -p ${s[1]} --dport`, `OUTPUT -d ${x} -p ${s[1]} --sport`] : [`OUTPUT -d ${x} -p ${s[1]} --dport`, `INPUT -s ${x} -p ${s[1]} --sport`];
  return regla({g: mas(['Con política DROP, ','With a DROP policy, '], sirve ? [`${x} se conecta por ${svx(s)} al propio cortafuegos. `,`${x} connects to the firewall itself over ${svx(s)}. `] : [`el propio cortafuegos se conecta por ${svx(s)} a ${x}. `,`the firewall itself connects to ${x} over ${svx(s)}. `], FIN), ...IV,
    l: [`iptables -A ${l[0]} ${s[2]} ${st('NEW,ESTABLISHED')} -j ACCEPT`, `iptables -A ${l[1]} ${s[2]} ${st('ESTABLISHED')} -j ACCEPT`],
    w: sirve ? ['Destino, el cortafuegos: INPUT. La respuesta sale por OUTPUT.','The firewall is the destination: INPUT. The reply leaves through OUTPUT.'] : ['Origen, el cortafuegos: OUTPUT. La respuesta vuelve por INPUT.','The firewall is the source: OUTPUT. The reply comes back through INPUT.']});
});

/* Como en una práctica completa: interfaz, IP, protocolo, puertos de los dos lados y estado */
const CLI = '1024:65535', OPC = /^-t filter/;
const TODO = ['Indica las interfaces y los puertos de cliente, 1024:65535.','Give the interfaces and the client ports, 1024:65535.'];
const RESOL = [['Cloudflare','1.1.1.1','1.0.0.1'],['Google','8.8.8.8','8.8.4.4'],['Quad9','9.9.9.9','149.112.112.112'],['OpenDNS','208.67.222.222','208.67.220.220']];
familia('ipt', E, 'regla', 'dos-destinos', 2, (R) => {
  const z = ZONA[R.el(['int','dmz'])], s = R.el(['DNS','NTP','HTTPS','Syslog']), v = SERV.find((x) => x[0] === s), [n, a, b] = s === 'DNS' ? R.el(RESOL) : ['', externa(R), externa(R)];
  return regla({g: mas([`Permite las nuevas conexiones ${svx(v)} de ${z.red} (${z.n[0]}) a ${a} y ${b}${n && ` (${n})`}, en Internet. `,`Allow new ${svx(v)} connections from ${z.red} (${z.n[1]}) to ${a} and ${b}${n && ` (${n})`}, on the Internet. `], TODO), p: [a, b].map((x) => [`Hacia ${x}`,`To ${x}`]),
    l: [a, b].map((d) => `iptables -t filter -A FORWARD -i ${z.i} -o eth0 -s ${z.red} -d ${d} -p ${v[1]} --sport ${CLI} --dport ${v[2]} ${st('NEW')} -j ACCEPT`), opc: OPC, w: ['Dos destinos, dos reglas. Atraviesa: FORWARD.','Two destinations, two rules. It passes through: FORWARD.']});
});
familia('ipt', E, 'regla', 'reasignar', 3, (R) => {
  const s = R.el(SERV.filter((x) => x[1] === 'tcp')), ip = equipo(R, 'dmz'), r = ZONA.int.red, ext = R.el(['10.5.0.0/24', externa(R)]), P = s[1].toUpperCase();
  return regla({g: [`Las nuevas conexiones ${svx(s)} de ${r} (eth2) hacia ${ext} se reasignan al servidor ${ip} de la DMZ, mismo puerto. Permite después el paquete ya reasignado. Puertos de cliente: ${CLI}.`,`New ${svx(s)} connections from ${r} (eth2) to ${ext} are redirected to the DMZ server ${ip}, same port. Then allow the redirected packet. Client ports: ${CLI}.`],
    p: [['Reasigna el destino','Change the destination'],['Permite el paquete ya reasignado, con sus dos interfaces','Allow the redirected packet, with both interfaces']],
    l: [`iptables -t nat -A PREROUTING -i eth2 -s ${r} -d ${ext} -p tcp --sport ${CLI} --dport ${s[2]} ${st('NEW')} -j DNAT --to-destination ${ip}:${s[2]}`, `iptables -t filter -A FORWARD -i eth2 -o eth1 -s ${r} -d ${ip} -p tcp --sport ${CLI} --dport ${s[2]} ${st('NEW')} -j ACCEPT`], opc: OPC, w: ['En PREROUTING no se pone -o. En FORWARD el destino ya es el nuevo.','No -o in PREROUTING. In FORWARD the destination is already the new one.']});
});
familia('ipt', E, 'regla', 'actualizar', 2, (R) => {
  const [a, b] = R.varios(SERV.filter((x) => BASICOS.includes(x[0])), 2), d = externa(R);
  return regla({g: [`Permite las nuevas conexiones ${a[0]} y ${b[0]} del propio cortafuegos a ${d}, que sale por eth0. Puertos de cliente: ${CLI}.`,`Allow new ${a[0]} and ${b[0]} connections from the firewall itself to ${d}, going out on eth0. Client ports: ${CLI}.`], p: [a, b].map((x) => [x[0], x[0]]),
    l: [a, b].map((x) => `iptables -t filter -A OUTPUT -o eth0 -d ${d} -p ${x[1]} --sport ${CLI} --dport ${x[2]} ${st('NEW')} -j ACCEPT`), opc: OPC, w: ['El origen es el cortafuegos: OUTPUT, sin interfaz de entrada.','The firewall is the source: OUTPUT, no input interface.']});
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
familia('sno', M, 'regla', 'inicio', 3, (R) => {
  const s = R.el(TXT), x = R.el(INI), [a, b] = lados(R);
  return una([`Alerta si los ${x.length} primeros bytes de datos son «${x}», en el tráfico ${sv(s)}${deA(a, b)[0]}.`,`Alert if the first ${x.length} data bytes are “${x}”, in ${sv(s)} traffic${deA(a, b)[1]}.`], `alert tcp ${a} any -> ${b} ${s[2]}` + op(s[0], `content:"${x}"; offset:0; depth:${x.length}; `), ['offset y depth cuentan desde el inicio.','offset and depth count from the start.']);
});
familia('sno', M, 'regla', 'salto', 2, (R) => {
  const s = R.el(TXT), x = R.el(PAL), o = R.n(2, 30), d = R.el([20, 32, 40, 50, 64, 100, 128, 200]), [a, b] = lados(R);
  return una([`Alerta en el tráfico ${sv(s)}${deA(a, b)[0]}: sáltate los ${o} primeros bytes y busca «${x}» en los ${d} siguientes.`,`Alert in ${sv(s)} traffic${deA(a, b)[1]}: skip the first ${o} bytes and look for “${x}” in the next ${d}.`], `alert tcp ${a} any -> ${b} ${s[2]}` + op(s[0], `content:"${x}"; offset:${o}; depth:${d}; `), ['offset: dónde empezar. depth: cuántos bytes mirar.','offset: where to start. depth: how many bytes to check.']);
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

const POR = {by_src: ['de origen','source'], by_dst: ['de destino','destination']};
familia('sno', E, 'regla', 'threshold', 2, (R) => {
  const s = R.el(SERV.filter((x) => x[1] === 'tcp')), k = R.el(['both','limit','threshold']), t = R.el(['by_src','by_dst']), n = R.el([3, 5, 10, 15, 20, 30, 50]), sg = R.el([10, 30, 60, 120, 300]), syn = R.r() < .5, [a, b] = lados(R), [oe, oi] = POR[t];
  const q = {
    both: [`una sola alerta cuando una IP ${oe} llegue a ${n} en ${sg} s`,`a single alert when one ${oi} IP reaches ${n} in ${sg} s`],
    limit: [`avisa solo las ${n} primeras veces por IP ${oe} cada ${sg} s`,`alert only the first ${n} times per ${oi} IP every ${sg} s`],
    threshold: [`una alerta cada ${n} paquetes de una misma IP ${oe}, contando en ${sg} s`,`one alert every ${n} packets from the same ${oi} IP, counted over ${sg} s`]}[k];
  if (t === 'by_dst' && k === 'threshold') { q[0] = `una alerta cada ${n} paquetes hacia una misma IP de destino, contando en ${sg} s`; q[1] = `one alert every ${n} packets to the same destination IP, counted over ${sg} s`; }
  return una([`${syn ? 'SYN al ' : ''}${svx(s)}${deA(a, b)[0]}: ${q[0]}.`,`${syn ? 'SYN to ' : ''}${svx(s)}${deA(a, b)[1]}: ${q[1]}.`], `alert tcp ${a} any -> ${b} ${s[2]}` + op(s[0], `${syn ? 'flags:S; ' : ''}threshold:type ${k}, track ${t}, count ${n}, seconds ${sg}; `),
    {both: ['both: una por intervalo, al llegar a N.','both: one per interval, on reaching N.'], limit: ['limit: las N primeras y calla.','limit: the first N, then silence.'], threshold: ['threshold: una cada N.','threshold: one every N.']}[k]);
});
familia('sno', E, 'regla', 'relativo', 3, (R) => {
  const s = R.el(TXT), x = R.el(INI), y = R.el(PAL), d = R.n(0, 20), w = R.r() < .5 ? y.length : R.el([50, 100, 200]), n = R.r() < .4, [a, b] = lados(R);
  return una([`${sv(s)}${deA(a, b)[0]}: «${x}» en los ${x.length} primeros bytes; luego salta ${d} y busca «${y}» en los ${w} siguientes${n ? `, sin distinguir mayúsculas en «${y}»` : ''}.`,`${sv(s)}${deA(a, b)[1]}: “${x}” in the first ${x.length} bytes; then skip ${d} and look for “${y}” in the next ${w}${n ? `, ignoring case in “${y}”` : ''}.`],
    `alert tcp ${a} any -> ${b} ${s[2]}` + op(s[0], `content:"${x}"; offset:0; depth:${x.length}; content:"${y}"; distance:${d}; within:${w}; ${n ? 'nocase; ' : ''}`), ['offset/depth desde el inicio; distance/within desde el patrón anterior.','offset/depth from the start; distance/within from the previous pattern.']);
});
familia('sno', E, 'regla', 'todos', 3, (R) => {
  const s = R.el(TXT), l = R.varios(PAL, R.n(2, 3)), m = R.r() < .5 ? R.el([64, 100, 128, 256]) : 0, [a, b] = lados(R), j = (o, y) => l.map((x) => o ? `“${x}”` : `«${x}»`).join(', ').replace(/, ([^,]+)$/, y);
  return una([`${sv(s)}${deA(a, b)[0]}: alerta si aparecen ${j(0, ' y $1')}, todos y en cualquier orden${m ? `, en los ${m} primeros bytes` : ''}.`,`${sv(s)}${deA(a, b)[1]}: alert if ${j(1, ' and $1')} all appear, in any order${m ? `, within the first ${m} bytes` : ''}.`],
    `alert tcp ${a} any -> ${b} ${s[2]}` + op(s[0], l.map((x) => `content:"${x}"; ${m ? `depth:${m}; ` : ''}`).join('')), ['Varios content son un Y sin orden. distance/within impondría uno.','Several contents are an unordered AND. distance/within would impose an order.'],
    {n: (x) => x.con && x.con.forEach((c) => { if (c.offset === '0') delete c.offset; })});
});
familia('sno', E, 'regla', 'cualquiera', 3, (R) => {
  const s = R.el(TXT), l = R.varios(['JOIN','NICK','SERVER','SELECT','UNION','DROP','INSERT','USER','PASS','DELETE','UPDATE','EXEC','ALTER','KILL'], 3), [a, b] = lados(R), k = R.el(['alert','drop']);
  return una([`${k === 'alert' ? 'Alerta' : 'Bloquea y guarda, sin avisar,'} si en ${sv(s)}${deA(a, b)[0]} aparece ${l[0]}, ${l[1]} o ${l[2]}: cualquiera de los tres.`,`${k === 'alert' ? 'Alert' : 'Block and log, without notice,'} if ${sv(s)}${deA(a, b)[1]} contains ${l[0]}, ${l[1]} or ${l[2]}: any of the three.`], `${k} tcp ${a} any -> ${b} ${s[2]}` + op(s[0], `pcre:"/(${l.join('|')})/"; `), ['Cualquiera de varios es un O: pcre.','Any of several is an OR: pcre.']);
});

/* Con variables propias, como en una práctica: de fuera a un servidor, o de dentro a fuera */
const RUTAS = ['/manager/html','/admin/','/login.php','/wp-admin/','/phpmyadmin/','/cgi-bin/','/config.php','/backup/','/console/','/api/users','/setup.php','/server-status','/.git/config','/pass.html','/actuator/env'];
const PW = [80, 8080, 8180, 8443, 8000];
familia('sno', E, 'regla', 'servidor-web', 3, (R) => {
  const x = `${R.el(['GET','GET','POST','PUT','DELETE'])} ${R.el(RUTAS)}`, p = R.el(PW);
  return una([`Con las variables: alerta si «${x}» está en los primeros caracteres de los paquetes que van de $RED_EXTERNA a $SERV_WEB, TCP ${p}.`,`Using the variables: alert if “${x}” is in the first characters of packets going from $RED_EXTERNA to $SERV_WEB, TCP ${p}.`], `alert tcp $RED_EXTERNA any -> $SERV_WEB ${p}` + op('Web', `content:"${x}"; offset:0; depth:${x.length}; `), ['Escribe offset:0 aunque sea el valor por defecto.','Write offset:0 even though it is the default.'],
    {opc: /^depth/, n: (y) => y.con && y.con.forEach((c) => { if (+c.depth >= x.length && +c.depth <= x.length + 3) delete c.depth; })});
});
familia('sno', E, 'regla', 'exploit', 3, (R) => {
  const v = R.el(['PUT','POST','GET','DELETE']), l = R.varios([...RUTAS, 'WEB-INF','metasploit','cmd=','.war','payload','<script>','passwd','base64'], R.n(2, 3)), m = R.el([128, 256, 512]), p = R.el(PW), j = (o) => l.map((x) => o ? `“${x}”` : `«${x}»`).join(', ').replace(/, ([^,]+)$/, o ? ' and $1' : ' y $1');
  return una([`De $RED_EXTERNA a $SERV_WEB, TCP ${p}: «${v}» en los primeros caracteres y, en los primeros ${m} y en cualquier orden, ${j(0)}.`,`From $RED_EXTERNA to $SERV_WEB, TCP ${p}: “${v}” in the first characters and, within the first ${m} and in any order, ${j(1)}.`], `alert tcp $RED_EXTERNA any -> $SERV_WEB ${p}` + op('Exploit', `content:"${v}"; offset:0; depth:${v.length}; ${l.map((x) => `content:"${x}"; depth:${m}; `).join('')}`), [`Con distance/within impondrías un orden. depth:${m} en cada texto.`,`distance/within would impose an order. depth:${m} on each text.`],
    {n: (x) => x.con && x.con.forEach((c) => { if (c.content !== `"${v}"` && ['0', String(v.length), String(v.length + 1)].includes(c.offset)) delete c.offset; })});
});
familia('sno', E, 'regla', 'comandos', 3, (R) => {
  const l = R.varios(['JOIN','NICK','SERVER','PRIVMSG','PING','QUIT','MODE','KICK','USER','PASS'], R.n(2, 4)), [x, y] = R.el([[6800,7000],[6660,6669],[6000,6100],[8000,8099],[5000,5050],[2000,2100]]), [a, b] = R.el([['$RED_LOCAL','$RED_EXTERNA'],['$RED_DMZ','$RED_EXTERNA'],['$RED_EXTERNA','$RED_LOCAL']]);
  return una([`De ${a} a ${b}, puertos TCP ${x} a ${y}: alerta si aparece ${l.join(', ').replace(/, (\w+)$/, ' o $1')}, cualquiera de ellos.`,`From ${a} to ${b}, TCP ports ${x} to ${y}: alert if ${l.join(', ').replace(/, (\w+)$/, ' or $1')} appears, any of them.`], `alert tcp ${a} any -> ${b} ${x}:${y}` + op('IRC', `pcre:"/(${l.join('|')})/"; `), ['Varios content son un Y; para un O hace falta pcre.','Several contents are an AND; an OR needs pcre.']);
});
familia('sno', E, 'regla', 'variables', 1, (R) => {
  const n = R.n(16, 31), [a, b] = R.varios([1, 2, 3, 4, 5, 6, 7, 8, 9], 2), L = `172.${n}.${a}.0/24`, D = `172.${n}.${b}.0/24`, W = `172.${n}.${b}.${R.n(10, 99)}`;
  return regla({g: [`Define RED_LOCAL (${L}), RED_DMZ (${D}), SERV_WEB (${W}) y RED_EXTERNA (ni red local ni DMZ).`,`Define RED_LOCAL (${L}), RED_DMZ (${D}), SERV_WEB (${W}) and RED_EXTERNA (neither local network nor DMZ).`], p: [['La red local','The local network'],['La DMZ','The DMZ'],['El servidor web','The web server'],['Todo lo demás','Everything else']],
    l: [`ipvar RED_LOCAL ${L}`, `ipvar RED_DMZ ${D}`, `ipvar SERV_WEB ${W}`, 'ipvar RED_EXTERNA ![$RED_LOCAL,$RED_DMZ]'], w: ['! niega y los corchetes agrupan. Al definir no lleva $; al usarla, sí.','! negates and brackets group. No $ when defining; $ when using.']});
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

const RESTO = [['El resto, denegado','Everything else, denied']], NADA = 'http_access deny all';
const horq = (R) => { const n = R.el(HORARIO), [d, t] = R.el(DIAS), h = R.el(HORAS); return {n, l: `acl ${n} time ${d} ${h}`, t: [`«${n}» (${t[0]}, ${h})`,`“${n}” (${t[1]}, ${h})`]}; };
const PASOS = {def: ['Define la red','Define the network'], web: ['Define los dominios','Define the domains'], hor: ['Define el horario','Define the schedule'], per: ['Permite','Allow'], den: ['Deniega','Deny']};
familia('squ', E, 'regla', 'minima', 2, (R) => {
  const n = R.el(GENTE), x = redq(R), p = R.el([3128, 8080, 8888]);
  return regla({g: [`Configuración mínima: puerto ${p}, lista «${n}» con origen ${x}, permítela y deniega el resto.`,`Minimal configuration: port ${p}, list “${n}” with source ${x}, allow it and deny everything else.`], p: [['Puerto de escucha','Listening port'], PASOS.def, PASOS.per, ...RESTO], l: [`http_port ${p}`, `acl ${n} src ${x}`, `http_access allow ${n}`, NADA], w: ['Puerto, definir, permitir y cerrar.','Port, define, allow and close.']});
});
familia('squ', E, 'regla', 'en-horario', 3, (R) => {
  const n = R.el(GENTE), h = horq(R);
  return regla({g: [`Define ${h.t[0]}, permite a «${n}» solo en ese horario y deniega el resto.`,`Define ${h.t[1]}, allow “${n}” only during it and deny everything else.`], p: [PASOS.hor, PASOS.per, ...RESTO], l: [h.l, `http_access allow ${n} ${h.n}`, NADA], w: ['Primero se define y luego se aplica.','Define first, then apply.']});
});
familia('squ', E, 'regla', 'vetar', 3, (R) => {
  const n = R.el(GENTE), v = R.el(WEBS), f = R.el(FICH);
  return regla({g: [`Define «${v}» (dominios de /etc/squid/${f}). Con una línea propia deniégalos, luego permite a «${n}» y deniega el resto.`,`Define “${v}” (domains in /etc/squid/${f}). Deny them on their own line, then allow “${n}” and deny everything else.`], p: [PASOS.web, PASOS.den, PASOS.per, ...RESTO], l: [`acl ${v} dstdomain "/etc/squid/${f}"`, `http_access deny ${v}`, `http_access allow ${n}`, NADA], w: [`El deny va antes: si no, ${n} ya habría entrado.`,`The deny goes first: otherwise ${n} would already be in.`]});
});
familia('squ', E, 'regla', 'vetar-en-horario', 3, (R) => {
  const n = R.el(GENTE), v = R.el(WEBS), d = R.el(DOM), h = horq(R);
  return regla({g: [`Define «${v}» (dominio ${d}) y ${h.t[0]}. Deniega «${v}» solo en ese horario, permite a «${n}» y deniega el resto.`,`Define “${v}” (domain ${d}) and ${h.t[1]}. Deny “${v}” only during it, allow “${n}” and deny everything else.`], p: [PASOS.web, PASOS.hor, ['Deniega si se cumplen las dos','Deny if both match'], PASOS.per, ...RESTO], l: [`acl ${v} dstdomain ${d}`, h.l, `http_access deny ${v} ${h.n}`, `http_access allow ${n}`, NADA], w: ['En la misma línea es un Y: esa web y ese horario.','On the same line it is an AND: that site and that schedule.']});
});
familia('squ', E, 'regla', 'excepcion', 3, (R) => {
  const n = R.el(GENTE), v = R.el(WEBS), j = R.el(['jefe','admin','direccion2','auditor','profesor']), ip = `192.168.${R.n(1, 30)}.${R.n(2, 99)}`;
  return regla({g: [`Define «${j}» con el origen ${ip}. Deniega «${v}» a todos menos a «${j}», permite a «${n}» y deniega el resto.`,`Define “${j}” with source ${ip}. Deny “${v}” to everyone except “${j}”, allow “${n}” and deny everything else.`], p: [[`Define «${j}»`,`Define “${j}”`], [`Deniega «${v}», salvo a «${j}»`,`Deny “${v}”, except for “${j}”`], PASOS.per, ...RESTO], l: [`acl ${j} src ${ip}`, `http_access deny ${v} !${j}`, `http_access allow ${n}`, NADA], w: [`!${j}: esa línea no se le aplica.`,`!${j}: that line does not apply to it.`]});
});
familia('squ', E, 'regla', 'autenticar', 3, (R) => {
  const n = R.el(GENTE), x = redq(R), a = R.el(['password','clave','usuarios','credenciales']);
  return regla({g: [`Define «${n}» (origen ${x}) y «${a}», que exige usuario y contraseña. Permite a «${n}» solo con «${a}» y deniega el resto.`,`Define “${n}” (source ${x}) and “${a}”, which requires user and password. Allow “${n}” only with “${a}” and deny everything else.`], p: [PASOS.def, ['Exige contraseña','Require a password'], PASOS.per, ...RESTO], l: [`acl ${n} src ${x}`, `acl ${a} proxy_auth REQUIRED`, `http_access allow ${n} ${a}`, NADA], w: ['proxy_auth REQUIRED exige autenticarse; en la misma línea, se cumplen las dos.','proxy_auth REQUIRED forces authentication; on the same line, both must match.']});
});
familia('squ', E, 'regla', 'mac', 2, (R) => {
  const n = R.el(['equipos','portatiles','aulas','recepcion']), f = R.el(['permit-mac-direcciones','macs','inventario']), h = horq(R);
  return regla({g: [`Define «${n}» (MAC de /etc/squid/${f}) y ${h.t[0]}. Permite a esos equipos solo en ese horario y deniega el resto.`,`Define “${n}” (MACs in /etc/squid/${f}) and ${h.t[1]}. Allow those machines only during it and deny everything else.`], p: [['Define los equipos','Define the machines'], PASOS.hor, PASOS.per, ...RESTO], l: [`acl ${n} arp "/etc/squid/${f}"`, h.l, `http_access allow ${n} ${h.n}`, NADA], w: ['Dos condiciones a la vez: equipo y horario.','Two conditions at once: machine and schedule.']});
});

const API = {SERV, sv, equipo, externa, ZONA, NET, IF, dos, DIAS, HORAS, GENTE, WEBS, DOM, PAL, INI, mas, SEMANA: ['S','M','T','W','H','F','A']};
if (nodo) module.exports = API; else root.PIEZAS = API;
})(this);
