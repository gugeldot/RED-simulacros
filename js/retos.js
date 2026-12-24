/* Los retos de iptables, Snort y Squid. */
(function (root) {
'use strict';
const S = (s) => ` (msg:"${s}"; sid:1000001; rev:1;)`;
/* g = enunciado · l = líneas de solución · p = qué pide cada línea (retos de varias líneas) · w = por qué
   opc = piezas opcionales · n = normaliza variantes válidas · ord = importa el orden de las líneas */
const net16 = (x) => { if (x.d === '10.5.0.0/16') x.d = '10.5.0.0/24'; };
const RETOS = {
ipt: [[
 {id:'i1', g:'Vacía todas las reglas del cortafuegos.', l:['iptables -F'], w:'-F (flush) borra las reglas, pero no cambia la política por defecto.'},
 {id:'i2', g:'Muestra la lista de reglas.', l:['iptables -L'], w:'Sin -t, siempre trabaja sobre la tabla filter.'},
 {id:'i3', g:'Política restrictiva: por defecto, descarta en silencio lo que va dirigido al propio cortafuegos.', l:['iptables -P INPUT DROP'], w:'La política se aplica cuando ninguna regla coincide. No lleva -j.'},
 {id:'i4', g:'Política restrictiva: por defecto, descarta en silencio lo que atraviesa el cortafuegos.', l:['iptables -P FORWARD DROP'], w:'Atraviesa = ni el origen ni el destino es el cortafuegos: FORWARD.'},
 {id:'i5', g:'Acepta lo que entra por la interfaz local (lo).', l:['iptables -A INPUT -i lo -j ACCEPT'], w:'-i es la interfaz de entrada; -o, la de salida.'},
 {id:'i6', g:'Descarta en silencio todo lo que la IP 203.0.113.9 envíe al propio cortafuegos.', l:['iptables -A INPUT -s 203.0.113.9 -j DROP'], w:'-s es el origen (source). En silencio = DROP.'},
 {id:'i7', g:'Rechaza, avisando al remitente, los paquetes ICMP dirigidos al cortafuegos.', l:['iptables -A INPUT -p icmp -j REJECT'], w:'REJECT descarta y avisa; DROP descarta sin decir nada.'},
],[
 {id:'i8', g:'Acepta conexiones nuevas (solo NEW) al puerto TCP 80 del propio cortafuegos.', l:['iptables -A INPUT -p tcp --dport 80 -m state --state NEW -j ACCEPT'], w:'El destino es el cortafuegos: INPUT. El 80 es el puerto de destino.'},
 {id:'i9', g:'El administrador (10.5.2.50) entra por SSH al propio cortafuegos. Acepta la ida: conexiones nuevas y establecidas.', l:['iptables -A INPUT -s 10.5.2.50 -p tcp --dport 22 -m state --state NEW,ESTABLISHED -j ACCEPT'], w:'Va para el cortafuegos: INPUT. SSH es TCP, puerto 22.'},
 {id:'i10', g:'Ahora la vuelta: el cortafuegos responde por SSH al administrador (10.5.2.50). Solo conexiones establecidas.', l:['iptables -A OUTPUT -d 10.5.2.50 -p tcp --sport 22 -m state --state ESTABLISHED -j ACCEPT'], w:'En la vuelta todo se invierte: OUTPUT, -d en vez de -s y --sport en vez de --dport.'},
 {id:'i11', g:'Deja pasar entre otras máquinas las conexiones establecidas y las relacionadas.', l:['iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT'], w:'RELATED es una conexión nueva ligada a otra, como el canal de datos de FTP.'},
 {id:'i12', g:'Deja que la red interna (entra por eth2) consulte DNS en Internet (sale por eth0): UDP, puerto 53. Sin indicar estado.', l:['iptables -A FORWARD -i eth2 -o eth0 -p udp --dport 53 -j ACCEPT'], w:'Entra por una interfaz y sale por otra: atraviesa, así que es FORWARD.'},
 {id:'i13', g:'Anota en el registro el tráfico Telnet (TCP 23) que atraviesa el cortafuegos.', l:['iptables -A FORWARD -p tcp --dport 23 -j LOG'], w:'LOG anota y sigue evaluando: no acepta ni descarta.'},
 {id:'i14', g:'Borra esta regla ya existente: aceptar en el propio cortafuegos TCP al puerto 23.', l:['iptables -D INPUT -p tcp --dport 23 -j ACCEPT'], w:'Se borra con -D y la misma regla. Añadir la contraria al final no sirve: gana la primera que coincide.'},
 {id:'i15', g:'Con política DROP, permite SSH de 10.5.2.30 a 10.5.1.20 a través del cortafuegos. Ida: nuevas y establecidas. Vuelta: solo establecidas.', p:['Ida: de 10.5.2.30 a 10.5.1.20, NEW y ESTABLISHED','Vuelta: de 10.5.1.20 a 10.5.2.30, ESTABLISHED'], l:['iptables -A FORWARD -s 10.5.2.30 -d 10.5.1.20 -p tcp --dport 22 -m state --state NEW,ESTABLISHED -j ACCEPT','iptables -A FORWARD -s 10.5.1.20 -d 10.5.2.30 -p tcp --sport 22 -m state --state ESTABLISHED -j ACCEPT'], w:'La vuelta intercambia -s y -d, y --dport pasa a --sport.'},
 {id:'i16', g:'Permite que desde Internet (eth0) se llegue al servidor web 10.5.1.10 (eth1), TCP 80. Indica las dos interfaces y la IP del servidor. Ida: nuevas y establecidas. Vuelta: establecidas.', p:['Ida: de eth0 a eth1, hacia 10.5.1.10','Vuelta: de eth1 a eth0, desde 10.5.1.10'], l:['iptables -A FORWARD -i eth0 -o eth1 -d 10.5.1.10 -p tcp --dport 80 -m state --state NEW,ESTABLISHED -j ACCEPT','iptables -A FORWARD -i eth1 -o eth0 -s 10.5.1.10 -p tcp --sport 80 -m state --state ESTABLISHED -j ACCEPT'], w:'El servidor no es el cortafuegos: FORWARD, no INPUT.'},
]],
sno: [[
 {id:'s1', g:'Arranca Snort como sniffer: datos, cabeceras de enlace y paquetes.', l:['snort -dev'], w:'-d datos, -e enlace, -v muestra los paquetes.'},
 {id:'s2', g:'Igual que el sniffer (-dev), pero guardando en /var/log/snort.', l:['snort -dev -l /var/log/snort'], w:'Al añadir -l pasa a modo logger.'},
 {id:'s3', g:'Alerta de cualquier ICMP hacia $HOME_NET, venga de donde venga.', l:['alert icmp any any -> $HOME_NET any'+S('Ping a la red interna')], w:'ICMP no tiene puertos, pero la cabecera los lleva igual: any.'},
 {id:'s4', g:'Alerta de cualquier acceso SSH (TCP 22) a la red 192.168.1.0/24.', l:['alert tcp any any -> 192.168.1.0/24 22'+S('Acceso SSH a red interna')], w:'El 22 es el puerto de destino: va a la derecha de la flecha.'},
 {id:'s5', g:'Solo guarda, sin alertar, el Telnet (TCP 23) hacia $HOME_NET.', l:['log tcp any any -> $HOME_NET 23'+S('Telnet')], w:'log guarda; alert guarda y además alerta.'},
 {id:'s6', g:'Ignora el tráfico TCP del equipo 192.168.1.10 hacia $HOME_NET, a cualquier puerto.', l:['pass tcp 192.168.1.10 any -> $HOME_NET any'+S('Equipo de confianza')], w:'pass ignora el paquete.'},
],[
 {id:'s7', g:'Arranca Snort como NIDS: configuración /etc/snort/snort.conf, registro en /var/log/snort, interfaz eth0.', l:['snort -c /etc/snort/snort.conf -l /var/log/snort -i eth0'], w:'Con -c carga las reglas: modo NIDS.'},
 {id:'s8', g:'Analiza la captura captura.pcap con la configuración /etc/snort/snort.conf.', l:['snort -r captura.pcap -c /etc/snort/snort.conf'], w:'-r lee una captura: útil en forense.'},
 {id:'s9', g:'Alerta de paquetes SYN al puerto TCP 22 de $HOME_NET.', l:['alert tcp any any -> $HOME_NET 22 (msg:"Intento SSH"; flags:S; sid:1000001; rev:1;)'], w:'flags:S = paquete SYN, inicio de conexión.'},
 {id:'s10', g:'Alerta si aparece «admin», en mayúsculas o minúsculas, en el tráfico TCP al puerto 80 de $HOME_NET.', l:['alert tcp any any -> $HOME_NET 80 (msg:"Busca admin"; content:"admin"; nocase; sid:1000001; rev:1;)'], w:'nocase afecta al content anterior: va detrás.'},
 {id:'s12', g:'Bloquea y guarda el Telnet (TCP 23) hacia $HOME_NET, sin avisar al remitente.', l:['drop tcp any any -> $HOME_NET 23'+S('Telnet bloqueado')], w:'drop bloquea y guarda; sdrop bloquea sin guardar.'},
 {id:'s13', g:'Bloquea, guarda y avisa al remitente: FTP (TCP 21) hacia $HOME_NET.', l:['reject tcp any any -> $HOME_NET 21'+S('FTP rechazado')], w:'reject avisa: en TCP, con un reset.'},
]],
squ: [[
 {id:'q1', g:'Haz que Squid escuche en su puerto por defecto.', l:['http_port 3128'], w:'El puerto por defecto de Squid es el 3128.'},
 {id:'q2', g:'Aplica los cambios de configuración (orden de terminal).', l:['service squid reload'], w:'La configuración está en /etc/squid/squid.conf.'},
 {id:'q3', g:'Define la lista «localnet» con el origen 192.168.1.0/24.', l:['acl localnet src 192.168.1.0/24'], w:'Siempre: acl, nombre, tipo, valor.'},
 {id:'q4', g:'Define la lista «password», que exige usuario y contraseña.', l:['acl password proxy_auth REQUIRED'], w:'El nombre lo eliges tú; lo que exige autenticación es proxy_auth REQUIRED.'},
 {id:'q5', g:'Define «vetados» con los dominios del fichero /etc/squid/restric-dominios.', l:['acl vetados dstdomain "/etc/squid/restric-dominios"'], w:'dstdomain = dominio de destino. El fichero va entre comillas.'},
 {id:'q6', g:'Deniega todo.', l:['http_access deny all'], w:'Suele ser la última línea: política restrictiva.'},
 {id:'q7', g:'Permite a «localnet» solo si además cumple «password».', l:['http_access allow localnet password'], w:'Varias listas en la misma línea se unen con Y: hay que cumplirlas todas.'},
],[
 {id:'q8', g:'Define «malas» con las expresiones para la URL del fichero /etc/squid/restric-exp-reg.', l:['acl malas url_regex "/etc/squid/restric-exp-reg"'], w:'url_regex mira la URL entera.'},
 {id:'q9', g:'Define «extens» con las extensiones del fichero /etc/squid/restrict-extensiones.', l:['acl extens urlpath_regex "/etc/squid/restrict-extensiones"'], w:'urlpath_regex mira solo la ruta, donde está la extensión.'},
 {id:'q10', g:'Define «entre_semana»: de lunes a viernes, de 08:30 a 19:30.', l:['acl entre_semana time MTWHF 08:30-19:30'], w:'H es jueves y A es sábado.'},
 {id:'q11', g:'Define «equipos» con las direcciones MAC del fichero /etc/squid/permit-mac-direcciones.', l:['acl equipos arp "/etc/squid/permit-mac-direcciones"'], w:'arp filtra por MAC; el proxy tiene que estar en la misma VLAN.'},
 {id:'q12', g:'Deniega el acceso a los de la lista «vetados».', l:['http_access deny vetados'], w:'acl solo define; quien aplica es http_access.'},
 {id:'q13', g:'En una línea: permite a «localnet» siempre que NO sea «vetados».', l:['http_access allow localnet !vetados'], w:'El ! niega y va pegado al nombre.'},
]]};
if (typeof module !== 'undefined') module.exports = RETOS; else root.RETOS = RETOS;
})(this);
