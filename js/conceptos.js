/* Lecciones, preguntas de concepto y bloque de protocolos. En TEST, la primera opción es la correcta. */
(function (root) {
'use strict';
const LECCION = {
 ipt: [
  ['Orden', 'Las reglas se leen de arriba abajo y gana la primera que coincide. Si no hay ninguna, política por defecto.'],
  ['¿Qué cadena?', 'Va para el cortafuegos: INPUT. Sale de él: OUTPUT. Lo atraviesa: FORWARD.'],
  ['Anatomía', 'Cadena, condiciones y acción. -p va antes de los puertos.', 'iptables -A INPUT -s 10.5.2.50 -p tcp --dport 22 -j ACCEPT'],
  ['Acciones', 'ACCEPT deja pasar. DROP descarta en silencio. REJECT descarta y avisa. LOG anota y sigue mirando reglas.']],
 ipt1: [
  ['Los puertos', 'Ida a una web, va AL 80: --dport 80. Respuesta, sale DEL 80: --sport 80.'],
  ['Los estados', 'NEW: primer paquete. ESTABLISHED: conexión ya abierta. RELATED: nueva, ligada a otra. Si pide «establecidas», ESTABLISHED a secas.', '-m state --state NEW,ESTABLISHED'],
  ['La vuelta', 'Con política DROP hay que permitir la respuesta. Se invierte todo: -s/-d, -i/-o, --dport/--sport.']],
 ipt2: [
  ['Cambiar direcciones', 'DNAT: destino, en PREROUTING. SNAT: origen, en POSTROUTING. Las dos, en la tabla nat.'],
  ['Publicar un servidor: dos reglas', 'PREROUTING cambia el destino; FORWARD deja pasar el paquete ya cambiado.', 'iptables -t nat -A PREROUTING … -j DNAT --to-destination 10.5.1.10:443\niptables -A FORWARD … -d 10.5.1.10 … -j ACCEPT'],
  ['Así puede caer', 'Explicar un PREROUTING con su FORWARD, o permitir SSH entre dos máquinas.']],
 ipt3: [
  ['Una empresa entera', 'Se especifica todo: interfaces, IP, protocolo, los dos puertos y estado.'],
  ['Cómo puntúa', 'Cadena −0,5. Otro fallo u omisión −0,25. Tres o más, 0.']],
 sno: [
  ['Detectar, no bloquear', 'Tres modos: sniffer (muestra), logger (guarda) y NIDS (aplica reglas).'],
  ['La cabecera: 7 partes', 'Acción, protocolo, IP y puerto de origen, ->, IP y puerto de destino.', 'alert tcp any any -> $HOME_NET 22 (…)'],
  ['Las opciones', 'Cada una acaba en punto y coma, también la última. De memoria: msg, sid (mayor de 1000000) y rev.', '(msg:"Acceso SSH"; sid:1000001; rev:1;)'],
  ['Acciones', 'alert alerta y guarda. log solo guarda. pass ignora. drop bloquea y guarda. reject bloquea y avisa.']],
 sno1: [
  ['Buscar texto', 'content busca un texto. nocase, justo detrás, ignora las mayúsculas.'],
  ['Desde el inicio', 'offset: dónde empezar. depth: cuántos bytes mirar. Escribe siempre offset:0; si falta, resta.', 'content:"GET"; offset:0; depth:3;']],
 sno2: [
  ['Desde el patrón anterior', 'distance: cuántos bytes saltar. within: en cuántos buscar. Imponen un orden.', 'content:"USER"; offset:0; depth:4; content:"root"; distance:1; within:4;'],
  ['No los mezcles', 'offset con depth (desde el inicio). distance con within (desde el anterior).'],
  ['Contar repeticiones', 'threshold: type limit: las N primeras. type threshold: cada N. type both: una por intervalo al llegar a N.', 'threshold:type both, track by_src, count 20, seconds 60;']],
 sno3: [
  ['Cuidado con el orden', 'En la regla del PUT, distance/within está mal: impone un orden que no se pide. Es depth:256 en los tres textos.'],
  ['Cómo puntúa', 'Cada fallo −0,75 sobre 2,5. Tres o más, 0. msg es libre; flow y classtype no cuentan.'],
  ['Y frente a O', 'Varios content: todos. Cualquiera de ellos: pcre.', 'pcre:"/(JOIN|NICK|SERVER)/";']],
 squ: [
  ['Proxy caché', 'Entre los usuarios e Internet: guarda páginas y filtra. Puerto 3128.'],
  ['Definir y aplicar', 'acl define (nombre, tipo, valor). http_access aplica (allow o deny).', 'acl localnet src 192.168.1.0/24\nhttp_access allow localnet']],
 squ1: [
  ['Tipos de lista', 'src: IP. dstdomain: dominio. url_regex: texto en la URL. urlpath_regex: extensión. time: horario. arp: MAC. proxy_auth: usuario.'],
  ['Días', 'S M T W H F A, de domingo a sábado. Ojo: H es jueves y A es sábado.'],
  ['Negar', '! pegado al nombre: !vetados.']],
 squ2: [
  ['Juntas o separadas', 'En la misma línea, se cumplen todas. Entre líneas, gana la primera que coincide: los deny concretos, antes.'],
  ['Así puede caer', 'Líneas de configuración y qué hacen. Ojo: localhost sin contraseña es mala práctica.']],
 wif: [
  ['De peor a mejor', 'WEP usa RC4 con un IV de solo 24 bits: roto. WPA añade TKIP y Michael sobre el mismo hardware. WPA2 usa AES-CCMP. WPA3 usa SAE.'],
  ['Personal y Enterprise', 'Personal: una clave compartida (PSK). Enterprise: 802.1X con un servidor RADIUS y credenciales por usuario.'],
  ['El ataque típico', 'Desautenticar, capturar el handshake al reconectar y probar un diccionario.']],
 ips: [
  ['AH y ESP', 'AH da integridad, pero no cifra, y choca con NAT. ESP cifra y es el que usan las VPN.'],
  ['Transporte y túnel', 'Transporte: protege la carga, IP visible, equipo a equipo. Túnel: paquete entero con IP nueva, red a red.'],
  ['SA e IKE', 'SA: el contrato, en un solo sentido. IKE la negocia; mejor IKEv2.']],
 tls: [
  ['Dos cifrados', 'El asimétrico, lento, sirve para acordar la clave. El simétrico, rápido, cifra los datos.'],
  ['El handshake', 'ClientHello ofrece, ServerHello elige, el servidor manda su certificado y se intercambia la clave. Luego ChangeCipherSpec y Finished.'],
  ['Leer una cipher suite', 'Intercambio de claves, firma, cifrado e integridad, en ese orden.', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384']],
};
const q = (id, p, r, w, c) => ({id, p, r, w, c});
const TEST = {
 ipt: [
  q('ti1','La red interna navega por Internet a través del cortafuegos. ¿Qué cadena lo filtra?',['FORWARD','INPUT','OUTPUT','POSTROUTING'],'Ni origen ni destino es el cortafuegos: lo atraviesa.'),
  q('ti2','El cortafuegos se descarga sus actualizaciones. ¿Qué cadena filtra la petición?',['OUTPUT','INPUT','FORWARD','PREROUTING'],'El origen es el propio cortafuegos. Va de dentro afuera.'),
  q('ti3','¿En qué se diferencian DROP y REJECT?',['REJECT avisa al remitente y DROP no','DROP avisa al remitente y REJECT no','REJECT solo anota el paquete','DROP deja pasar las conexiones establecidas'],'DROP descarta en silencio.'),
  q('ti4','Un paquete coincide con la regla 2 (DROP) y con la regla 5 (ACCEPT) de la misma cadena. ¿Qué pasa?',['Se descarta','Se acepta','Se aplica la política por defecto','Se rechaza con aviso'],'Gana la primera que coincide y no se miran más.'),
  q('ti5','¿Qué política por defecto es más segura?',['Restrictiva: se descarta lo no permitido','Permisiva: se acepta lo no prohibido','La que acepta todo y lo anota','Son igual de seguras'],'Es el principio de mínimo privilegio.'),
  q('ti6','Si no escribes -t, ¿qué tabla se usa?',['filter','nat','mangle','raw'],'filter es la tabla por defecto.'),
  q('ti7','¿Qué hace esta regla?',['Permite conexiones nuevas al puerto 80 del propio cortafuegos','Permite a la red interna navegar por el puerto 80','Permite las respuestas del servidor web','Redirige el puerto 80 al cortafuegos'],'INPUT: el destino es el cortafuegos.','iptables -A INPUT -p tcp --dport 80 -m state --state NEW -j ACCEPT'),
  q('ti8','¿Qué hace esta regla?',['Cambia el destino del HTTPS entrante a 10.5.1.10','Cambia el origen del HTTPS saliente a 10.5.1.10','Permite por sí sola que el paquete llegue al servidor','Bloquea el HTTPS que no vaya a 10.5.1.10'],'Solo cambia el destino. Con política DROP falta la regla FORWARD que lo deja pasar.','iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 443 -j DNAT --to-destination 10.5.1.10:443'),
  q('ti9','¿Por qué no se pone -o en una regla de PREROUTING?',['Todavía no se ha decidido por dónde saldrá','Porque la tabla nat no admite interfaces','Porque el paquete es para el cortafuegos','Porque solo se pone con UDP'],'PREROUTING ocurre antes de la decisión de enrutamiento.'),
  q('ti10','¿Qué diferencia a un cortafuegos de red de uno de host?',['El de red separa redes y el de host protege un equipo','El de red es siempre software y el de host, hardware','El de host separa zonas con políticas distintas','El de red solo filtra la entrada'],'Los dos se pueden usar a la vez.')],
 sno: [
  q('ts1','¿Qué desventaja tiene un IPS frente a un IDS más un cortafuegos?',['Es un solo dispositivo: menos redundancia','No puede bloquear tráfico','Solo detecta ataques conocidos','Necesita la clave de todo el tráfico'],'Si cae, pierdes las dos cosas.'),
  q('ts2','¿Por qué un honeypot casi no da falsos positivos?',['Nadie legítimo debería tocarlo','Porque usa firmas actualizadas','Porque está delante del cortafuegos','Porque cifra lo que registra'],'Toda interacción es sospechosa.'),
  q('ts3','¿Desde dónde cuenta distance?',['Desde el final del último patrón encontrado','Desde el inicio de los datos','Desde el final del paquete','Desde la cabecera IP'],'distance es relativo; offset cuenta desde el inicio.'),
  q('ts4','¿Con qué opción se empareja offset?',['depth','within','distance','nocase'],'offset + depth, desde el inicio; distance + within, desde el anterior.'),
  q('ts5','¿Qué hace esta regla?',['Alerta del SSH que entra en la red interna','Bloquea el SSH que entra en la red interna','Alerta del SSH que sale de la red interna','Guarda el SSH sin alertar'],'alert no bloquea, y el 22 está en el lado del destino.','alert tcp any any -> $HOME_NET 22 (msg:"SSH"; sid:1000001; rev:1;)'),
  q('ts6','Una regla con tres content salta cuando…',['aparecen los tres','aparece cualquiera de los tres','aparecen seguidos y sin nada en medio','aparecen en paquetes distintos'],'Varios content son un Y. Para un O, pcre.'),
  q('ts7','Quieres una sola alerta por intervalo cuando se llegue a 20 paquetes. ¿Qué tipo de threshold?',['both','limit','threshold','track'],'limit avisa las primeras; threshold, cada N.'),
  q('ts8','¿Qué ventaja tiene detectar por anomalías?',['Puede detectar ataques desconocidos','Genera menos falsos positivos','No necesita conocer la red','Es más rápido que por firmas'],'A cambio da muchos falsos positivos y hay que modelar lo normal.'),
  q('ts9','¿Qué hace reject que no hace drop?',['Avisar al remitente','Guardar el paquete','Bloquear el paquete','Activar otra regla'],'Los dos bloquean y guardan.')],
 squ: [
  q('tq1','¿Qué hace esta línea?',['Permite a la red local con contraseña, salvo dominios vetados','Permite a la red local o a quien tenga contraseña','Permite solo los dominios vetados con contraseña','Deniega a la red local los dominios vetados y permite el resto a todos'],'En la misma línea las listas son un Y, y ! niega.','http_access allow localnet password !vetados'),
  q('tq2','¿Qué tiene de malo esta configuración?',['localhost entra sin contraseña','La red local entra sin contraseña','Se deniega todo a todos','Falta indicar el puerto en cada línea'],'Debería autenticarse como los demás.','http_access allow localnet password\nhttp_access allow localhost\nhttp_access deny all'),
  q('tq3','Has escrito solo una línea acl con dominios vetados. ¿Qué consigues?',['Nada hasta que la use un http_access','Bloquear esos dominios','Permitir solo esos dominios','Pedir contraseña en esos dominios'],'acl define y http_access aplica.'),
  q('tq4','¿Qué días son MTWHF?',['De lunes a viernes','De lunes a sábado','De domingo a jueves','Lunes, martes, miércoles, sábado y viernes'],'H es jueves.'),
  q('tq5','¿Qué hace falta para inspeccionar el contenido del tráfico HTTPS?',['La clave','Un puerto distinto','Una lista de dominios','Un proxy caché'],'Sin ella solo se ven metadatos.'),
  q('tq6','¿Qué es un proxy transparente?',['El que actúa sin que el cliente configure nada','El que está delante de los servidores y reparte carga','El que se configura a mano en el navegador','El que no registra el tráfico'],'El que reparte carga delante de los servidores es el inverso.'),
  q('tq7','¿Por qué el empleado no debe ser administrador de su equipo?',['Podría quitar la configuración del proxy','El proxy no funciona con administradores','Perdería la caché','No podría autenticarse'],'Mínimo privilegio.')],
 wif: [
  q('tw1','¿Cuál es la gran debilidad de WEP?',['Un IV de solo 24 bits, que se repite','Que usa AES con claves cortas','Que obliga a usar RADIUS','Que cambia de clave en cada paquete'],'Al repetirse el IV se puede recuperar la clave.'),
  q('tw2','¿Qué cifrado usa WPA2?',['AES-CCMP','RC4 con TKIP','RC4 con IV de 24 bits','DES en modo CBC'],'CTR para cifrar y CBC-MAC para la integridad.'),
  q('tw3','¿Para qué sirve desautenticar a un cliente en un ataque a WPA2?',['Para capturar el handshake cuando vuelva a conectarse','Para obtener la clave en claro','Para bajar la red a WEP','Para saltarse el servidor RADIUS'],'Después viene el diccionario, sin conexión.'),
  q('tw4','¿Qué aporta SAE en WPA3?',['Resistencia a los diccionarios sin conexión','Compatibilidad con WEP','Claves de 24 bits','Un servidor RADIUS integrado'],'Sustituye a la PSK clásica y da forward secrecy.'),
  q('tw5','¿Qué distingue a WPA-Enterprise de WPA-Personal?',['Autentica por usuario con RADIUS','Usa una sola clave para todos','No cifra el tráfico','Solo funciona con WPA3'],'Usa 802.1X y EAP.')],
 ips: [
  q('tp1','En modo túnel con AH, ¿por qué se ve la IP original?',['Porque AH no cifra','Porque el túnel no añade una IP nueva','Porque AH solo protege la IP','Porque falta el NAT'],'AH da integridad, no confidencialidad.'),
  q('tp2','¿Qué combinación protege más?',['Túnel + ESP','Transporte + ESP','Túnel + AH','Transporte + AH'],'Cifra el paquete entero, IP original incluida.'),
  q('tp3','¿Por qué AH choca con NAT?',['NAT cambia la IP y el hash ya no cuadra','NAT no admite paquetes cifrados','AH usa siempre el puerto 443','NAT borra la SA'],'AH protege también la cabecera IP.'),
  q('tp4','Vas a unir las redes de dos sedes. ¿Qué modo usas?',['Túnel','Transporte','Agresivo','Principal'],'Transporte es de equipo a equipo.'),
  q('tp5','¿Cuál es el fallo más grave de esta línea?',['SHA-1 está roto','AES-256 es demasiado corto','Falta el puerto','ESP no cifra'],'AES-256 está bien; hay que cambiar a SHA-2 o SHA-3.','esp=aes256-sha1'),
  q('tp6','¿Quién cifra los paquetes cuando usas strongSwan?',['El kernel','strongSwan','El navegador','El servidor RADIUS'],'strongSwan gestiona la configuración y las claves.'),
  q('tp7','Un cortafuegos tiene una VPN en los dos sentidos. ¿Cuántas SA hacen falta como mínimo?',['Dos, una por sentido','Una para todo','Cuatro, una por fase','Ninguna si usa ESP'],'La SA es unidireccional.')],
 tls: [
  q('tt1','¿Qué función tiene ECDHE en la cipher suite?',['Intercambio de claves','Firma del servidor','Cifrado de los datos','Integridad'],'Diffie-Hellman efímero con curvas elípticas.','TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'),
  q('tt2','¿Y RSA, en esa misma suite?',['Autentica al servidor con su firma','Cifra los datos','Acuerda la clave de sesión','Comprueba la integridad'],'De acordar la clave se encarga ECDHE.','TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'),
  q('tt3','Los mensajes Hello van en claro. ¿Es un problema?',['No: solo muestran algoritmos y valores aleatorios','Sí: revelan la clave de sesión','Sí: contienen la premaestra','No, porque los cifra IPsec'],'Lo secreto es la premaestra.'),
  q('tt4','¿Qué ataque es un fallo de OpenSSL y no del protocolo?',['Heartbleed','POODLE','Logjam','BEAST'],'Permitía leer la memoria del servidor.'),
  q('tt5','¿Qué hace POODLE?',['Degrada la conexión a SSL 3.0','Fuerza RSA de 512 bits','Fuerza un Diffie-Hellman débil','Lee la memoria del servidor'],'RSA de 512 bits es FREAK; Diffie-Hellman débil, Logjam.'),
  q('tt6','¿Qué versiones de TLS son aceptables hoy?',['1.2 bien configurada y 1.3','1.0 y 1.1','Todas menos SSL 2.0','Solo SSL 3.0 y TLS 1.3'],'1.0 y 1.1 están obsoletas.'),
  q('tt7','¿Para qué se usa el cifrado simétrico en TLS?',['Para cifrar los datos, porque es rápido','Para firmar el certificado','Para acordar la clave','Para validar la cadena de confianza'],'El asimétrico se usa al principio, para acordar la clave.')],
};
/* ord = piezas en orden (z), con sobrantes (x) · esc = respuesta corta */
const PRO = [
 {k:'wif', n:'Wi-Fi', ord:[
  {id:'ow1', g:'Ordena de menos a más seguro.', z:['WEP','WPA','WPA2','WPA3'], x:[], w:'Cada uno corrige al anterior.'},
  {id:'ow2', g:'Ordena el ataque a una red WPA2-Personal.', z:['Desautenticar a un cliente','El cliente se reconecta','Capturar el handshake','Probar un diccionario'], x:['Pedir la clave al RADIUS'], w:'El diccionario se prueba sin conexión, sobre lo capturado.'},
  {id:'ow3', g:'Forma la pareja de WPA (2003): cifrado, claves dinámicas e integridad.', z:['RC4','TKIP','Michael'], x:['AES','CCMP','CRC-32'], w:'CRC-32 es de WEP; AES y CCMP, de WPA2.'}],
  esc:[
  {id:'ew1', g:'¿Cuántos bits tiene el IV de WEP?', ac:['24','24 bits'], w:'Tan corto que se repite.'},
  {id:'ew2', g:'Siglas del intercambio que sustituye a la PSK clásica en WPA3.', ac:['SAE','dragonfly'], w:'También llamado Dragonfly.'},
  {id:'ew3', g:'¿Qué servidor autentica a los usuarios en WPA-Enterprise?', ac:['RADIUS','servidor radius'], w:'Con 802.1X y EAP.'},
  {id:'ew4', g:'¿Qué ataque de 2017 a WPA2 reinstala la clave?', ac:['KRACK'], w:'Key Reinstallation Attack.'},
  {id:'ew5', g:'¿Qué cifrador de flujo usan WEP y WPA?', ac:['RC4'], w:'WPA2 ya pasa a AES.'}]},
 {k:'ips', n:'IPsec', ord:[
  {id:'op1', g:'Monta el paquete en modo túnel con ESP.', z:['IP nueva','ESP','IP original','TCP','Datos'], x:['AH'], w:'Todo lo que va detrás de ESP queda cifrado, IP original incluida.'},
  {id:'op2', g:'Monta el paquete en modo transporte con ESP.', z:['IP original','ESP','TCP','Datos'], x:['IP nueva','AH'], w:'No hay IP nueva: la original queda fuera y visible.'},
  {id:'op3', g:'Monta el paquete en modo túnel con AH.', z:['IP nueva','AH','IP original','TCP','Datos'], x:['ESP'], w:'Nada va cifrado: la IP original se puede leer.'},
  {id:'op4', g:'Ordena la negociación de IKEv2.', z:['IKE_SA_INIT','IKE_AUTH','CHILD_SA'], x:['Modo agresivo','Modo rápido'], w:'Los modos agresivo y rápido son de IKEv1.'}],
  esc:[
  {id:'ep1', g:'¿Qué protocolo de IPsec cifra?', ac:['ESP'], w:'AH no cifra.'},
  {id:'ep2', g:'strongSwan: escribe la línea que elige la versión 2 de IKE.', ac:['keyexchange=ikev2'], w:'ikev1 está anticuado.'},
  {id:'ep3', g:'Corrige esta línea para que use SHA-2 de 256 bits: esp=aes256-sha1', ac:['esp=aes256-sha256','esp=aes256-sha2_256'], w:'SHA-1 está roto.'},
  {id:'ep4', g:'¿En qué capa del modelo OSI trabaja IPsec? (número)', ac:['3','capa 3','la 3','red','layer 3','network'], w:'La capa de red: es transparente para las aplicaciones.'},
  {id:'ep5', g:'Siglas del «contrato» entre las dos partes, en un solo sentido.', ac:['SA'], w:'Asociación de seguridad. Se identifica con el SPI, la IP de destino y el protocolo.'},
  {id:'ep6', g:'Con authby=secret se usa una clave compartida. ¿Qué sería mejor para autenticar?', ac:['certificados','certificates','certificate','digital certificates','certificado','certificados digitales'], w:'La clave prueba que la conoces, no quién eres.'}]},
 {k:'tls', n:'TLS', ord:[
  {id:'ot1', g:'Ordena el handshake de TLS.', z:['ClientHello','ServerHello','Certificate','Intercambio de clave','ChangeCipherSpec','Finished'], x:['IKE_AUTH'], w:'Después de Finished ya viajan los datos, cifrados.'},
  {id:'ot2', g:'Monta la cipher suite: ECDHE para la clave, RSA para la firma, AES-256-GCM y SHA-384.', z:['TLS','ECDHE','RSA','WITH','AES_256_GCM','SHA384'], x:['SHA1','RC4_128'], w:'Intercambio, firma, cifrado e integridad.'},
  {id:'ot3', g:'Ordena la cadena de confianza, del servidor hacia arriba.', z:['Certificado del servidor','CA intermedia','CA raíz'], x:['Clave de sesión'], w:'El cliente ya confía en la raíz.'},
  {id:'ot4', g:'Ordena el Record Protocol.', z:['Fragmentar','Comprimir','Añadir MAC','Cifrar','Añadir cabecera'], x:['Firmar'], w:'Comprimir es opcional y no existe en TLS 1.3.'}],
  esc:[
  {id:'et1', g:'¿Qué puerto usa HTTPS?', ac:['443'], w:'HTTPS es HTTP sobre TLS.'},
  {id:'et2', g:'¿Qué ataque lee la memoria del servidor por un fallo de OpenSSL?', ac:['heartbleed'], w:'No es un fallo del protocolo.'},
  {id:'et3', g:'En TLS_DHE_RSA_WITH_AES_128_CBC_SHA256, ¿qué trozo da la integridad?', ac:['SHA256','sha-256'], w:'El último trozo.'},
  {id:'et4', g:'¿Qué versión de TLS es la recomendada?', ac:['1.3','tls 1.3','tls1.3'], w:'La 1.2 vale si está bien configurada.'},
  {id:'et5', g:'¿Qué mensaje avisa de «a partir de ahora, cifro»?', ac:['ChangeCipherSpec','change cipher spec'], w:'Va justo antes de Finished.'},
  {id:'et6', g:'¿Qué ataque fuerza claves RSA de 512 bits?', ac:['FREAK'], w:'Logjam hace lo parecido con Diffie-Hellman.'}]},
];
const llano = (s) => s.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[\s"'«».]+$/,'').replace(/^[\s"'«»]+/, '').replace(/\s*=\s*/g, '=').replace(/\s+/g, ' ');
const vale = (o, t) => o.ac.some((a) => llano(a) === llano(t));
const API = {LECCION, TEST, PRO, vale};
if (typeof module !== 'undefined') module.exports = API; else root.C = API;
})(this);
