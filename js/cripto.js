/* Criptografía: teoría, preguntas y ejercicios con números al azar. Amplía C (conceptos.js) */
(function (root) {
'use strict';
const C = typeof module !== 'undefined' ? require('./conceptos.js') : root.C;

/* ---------- aritmética modular ---------- */
const azar = (l) => l[Math.floor(Math.random() * l.length)];
const rango = (a, b) => Array.from({length: b - a + 1}, (_, i) => a + i);
const mod = (x, n) => ((x % n) + n) % n;
const potencia = (b, e, n) => { let r = 1; for (let i = 0; i < e; i++) r = mod(r * b, n); return r; };
const num = (x) => String(x).replace('-', '−'), par = (x) => x < 0 ? `(${num(x)})` : String(x);
/* resto con signo: 31 mod 33 es más cómodo como −2 */
const corto = (x, n) => { const r = mod(x, n); return r > n / 2 ? r - n : r; };

/* b^e mod n como se hace a mano: cuadrados sucesivos y reducir en cada paso */
function pasos(b, e, n) {
  const l = [], b1 = corto(b, n), pot = {1: b1};
  if (b1 !== b) l.push(`${b} ≡ ${num(b1)}  (mod ${n})`);
  const reduce = (izq, x) => { const r = corto(x, n); l.push(`${izq} = ${num(x)}${r === x ? '' : ` ≡ ${num(r)}`}`); return r; };
  for (let k = 2; k <= e; k *= 2) pot[k] = reduce(`${par(b1)}^${k}${k > 2 ? ` = ${par(pot[k / 2])}^2` : ''}`, pot[k / 2] ** 2);
  const partes = Object.keys(pot).map(Number).filter((k) => e & k).reverse();
  let r = pot[partes[0]], hecho = partes[0];
  for (const k of partes.slice(1)) { const x = r * pot[k]; hecho += k; r = reduce(`${par(b1)}^${hecho} = ${par(r)}·${par(pot[k])}`, x); }
  if (r < 0) l.push(`${num(r)} + ${n} = ${r + n}`);
  return l;
}

/* ---------- sorteos: devuelven los números del enunciado, el resultado r y los pasos ---------- */
const repite = (f, vale) => { let v; do v = f(); while (!vale(v)); return v; };
const DH = [[7, 3], [11, 2], [13, 2], [17, 3]]; // p y un generador
const dh = () => repite(() => {
  const [p, g] = azar(DH), a = azar(rango(2, 5)), b = azar(rango(2, 5));
  return {p, g, a, b, x1: potencia(g, a, p), x2: potencia(g, b, p), k: potencia(g, a * b, p)};
}, (v) => v.a !== v.b && v.k > 1 && v.x1 > 1 && v.x2 > 1);

const CLAVES = [[3, 11, 3, 7], [3, 11, 7, 3], [3, 17, 3, 11], [3, 17, 11, 3], [3, 23, 5, 9], [5, 17, 5, 13]]; // p, q, e, d
const rsa = () => repite(() => {
  const [p, q, e, d] = azar(CLAVES), n = p * q, m = azar(rango(2, Math.min(n - 2, 20)));
  return {n, e, d, m, c: potencia(m, e, n), s: potencia(m, d, n)};
}, (v) => v.c !== v.m && v.s !== v.m && v.c !== v.s);

const primos = () => { const [p, q] = azar([[3, 11], [3, 17], [5, 11], [5, 13], [5, 17], [7, 11], [7, 13], [7, 17], [11, 13]]); return {p, q, n: p * q, fi: (p - 1) * (q - 1)}; };
const inverso = () => {
  const [fi, e] = azar([[20, 3], [20, 7], [40, 3], [40, 7], [32, 3], [32, 5], [64, 3], [64, 5], [44, 3], [44, 5], [48, 5], [60, 7], [72, 5], [96, 5]]);
  const l = []; let x = 1;
  for (; (1 + x * fi) % e; x++) l.push(`(1 + ${x}·${fi}) / ${e} = ${1 + x * fi}/${e}  ✗`);
  const r = (1 + x * fi) / e;
  return {fi, e, r, pasos: [...l, `(1 + ${x}·${fi}) / ${e} = ${1 + x * fi}/${e} = ${r}`]};
};

const bits = () => Array.from({length: 8}, () => azar([0, 1])).join('').replace(/^(.{4})/, '$1 ');
const xor = (a, b) => [...a].map((x, i) => x === ' ' ? x : +(x !== b[i])).join('');
/* un mensaje, una secuencia y lo que sale; sin casos triviales */
const flujo = () => repite(() => { const a = bits(), b = bits(), s = bits(); return {a, b, s, c1: xor(a, s), c2: xor(b, s)}; }, (v) => new Set(Object.values(v)).size === 5 && /1.*1/.test(v.s) && v.a !== v.b);
const fila = () => {
  const l = Array.from({length: 4}, () => rango(0, 255)).map((x) => azar(x).toString(16).toUpperCase().padStart(2, '0')), i = azar([1, 2, 3]);
  return {l: l.join(' '), i, f: i + 1, r: [...l.slice(i), ...l.slice(0, i)].join(' ')};
};

/* f = fórmula que da la pista · los {x} del texto salen del sorteo */
const XOR = [
  {id:'nx1', g:'Mensaje {a}, secuencia {s}. ¿Qué sale al cifrar en flujo?', f:'C = M ⊕ S', w:'Iguales, 0; distintos, 1.', sorteo() { const v = flujo(); return {...v, r: v.c1, pasos: [`  ${v.a}`, `⊕ ${v.s}`, `= ${v.c1}`]}; }},
  {id:'nx2', g:'Llega {c1} y la secuencia es {s}. ¿Qué mensaje era?', f:'M = C ⊕ S', w:'Descifrar es repetir la misma operación.', sorteo() { const v = flujo(); return {...v, r: v.a, pasos: [`  ${v.c1}`, `⊕ ${v.s}`, `= ${v.a}`]}; }},
  {id:'nx3', g:'Misma secuencia para dos mensajes: C1 = {c1}, C2 = {c2}. Sabes que A = {a}. ¿Cuánto vale B?', f:'C1 ⊕ C2 = A ⊕ B', w:'Sin saber la clave. Por eso no se reutiliza la secuencia.', sorteo() { const v = flujo(), x = xor(v.c1, v.c2); return {...v, r: v.b, pasos: [`C1 ⊕ C2 = ${x}`, `   ⊕ A  = ${v.b}`]}; }},
];
const AES = [
  {id:'na1', g:'ShiftRows sobre la fila {f} del estado: {l}. ¿Cómo queda?', f:'Fila 1: 0 · fila 2: 1 · fila 3: 2 · fila 4: 3', w:'Los bytes que salen por la izquierda entran por la derecha.', sorteo() { const v = fila(); return {...v, pasos: [`${v.l}  →  ${v.r}`]}; }},
  {id:'na2', g:'AddRoundKey: byte del estado {a}, byte de la subclave {s}. ¿Qué sale?', f:'estado ⊕ subclave', w:'Es un XOR.', sorteo() { const v = flujo(); return {...v, r: v.c1, pasos: [`  ${v.a}`, `⊕ ${v.s}`, `= ${v.c1}`]}; }},
  {id:'na3', g:'¿Cuántas rondas hace AES con clave de {k} bits?', f:'10, 12 o 14', w:'128: 10. 192: 12. 256: 14.', sorteo() { const k = azar([128, 192, 256]), r = k / 32 + 6; return {k, r, pasos: [`${k} → ${r}`]}; }},
  {id:'ec1', g:'¿De cuántos bits es el bloque de AES?', ac:['128','128 bits'], w:'Con cualquier tamaño de clave.'},
  {id:'ec3', g:'¿Qué operación sustituye cada byte según una tabla?', ac:['SubBytes','sub bytes'], w:'S de sustituir.'},
  {id:'ec6', g:'¿Qué operación multiplica cada columna por una matriz?', ac:['MixColumns','mix columns'], w:'Es la que falta en la última ronda.'},
  {id:'ec7', g:'¿Qué operación mezcla el estado con la subclave?', ac:['AddRoundKey','add round key'], w:'También va sola antes de la primera ronda.'},
];
const HASH = [
  {id:'eh1', g:'¿Cuántos bits da SHA-1?', ac:['160','160 bits'], w:'MD5 da 128.'},
  {id:'eh2', g:'¿Cuántos bits da MD5?', ac:['128','128 bits'], w:'Además de corto, está roto.'},
  {id:'eh3', g:'Se compara el hash de un fichero antes y después. ¿Qué servicio comprueba?', ac:['integridad','la integridad'], w:'Un cambio mínimo cambia todo el resumen.'},
  {id:'eh4', g:'¿Qué función tiene estructura de esponja?', ac:['SHA-3','SHA3','keccak'], w:'También llamada Keccak.'},
  {id:'eh5', g:'¿Qué guarda el servidor en lugar de tu contraseña?', ac:['el hash','hash','su hash','un hash','el resumen','the hash','its hash'], w:'Si roban la base de datos, no la ven en claro.'},
];
const DH_NUM = [
  {id:'nd0', g:'¿Cuánto es {x} mod {n}?', f:'El resto de la división', w:'Como un reloj de {n} horas.', sorteo() { const n = azar([12, 17, 20, 33]), x = azar(rango(n + 1, 8 * n)), c = Math.floor(x / n); return {x, n, r: x % n, pasos: [`${x} − ${c}·${n} = ${x % n}`]}; }},
  {id:'nd1', g:'p = {p}, α = {g}. Alicia elige a = {a}. ¿Qué número envía?', f:'X1 = α^a mod p', w:'α elevado a su secreto, módulo p.', sorteo() { const v = dh(); return {...v, r: v.x1, pasos: pasos(v.g, v.a, v.p)}; }},
  {id:'nd2', g:'p = {p}. Alicia tiene a = {a} y recibe {x2} de Bernardo. ¿Qué clave calcula?', f:'K = X2^a mod p', w:'Lo recibido, elevado a su propio secreto.', sorteo() { const v = dh(); return {...v, r: v.k, pasos: pasos(v.x2, v.a, v.p)}; }},
  {id:'nd3', g:'α = {g}, p = {p}, a = {a}, b = {b}. ¿Qué clave comparten?', f:'X2 = α^b mod p,  K = X2^a mod p', w:'Los dos llegan a α^(a·b) mod p.', sorteo() { const v = dh(); return {...v, r: v.k, pasos: [...pasos(v.g, v.b, v.p), `X2 = ${v.x2}`, '', ...pasos(v.x2, v.a, v.p), `K = ${v.k}`]}; }},
  {id:'nd4', g:'α = 3, p = 17, a = 2, b = 4. ¿Qué clave comparten?', f:'X2 = α^b mod p,  K = X2^a mod p', w:'Comprueba por el otro lado: 9^4 mod 17 da lo mismo.', sorteo: () => ({r: 16, pasos: ['X1 = 3^2 = 9', 'X2 = 3^4 = 81 ≡ 13', 'K = 13^2 = 169 ≡ 16']})},
];
const RSA_NUM = [
  {id:'nr1', g:'p = {p}, q = {q}. ¿Cuánto vale n?', f:'n = p·q', w:'n es público; p y q, secretos.', sorteo() { const v = primos(); return {...v, r: v.n, pasos: [`${v.p}·${v.q} = ${v.n}`]}; }},
  {id:'nr2', g:'p = {p}, q = {q}. ¿Cuánto vale Φ(n)?', f:'Φ = (p−1)(q−1)', w:'Φ es secreto: quien lo tenga saca d.', sorteo() { const v = primos(); return {...v, r: v.fi, pasos: [`${v.p - 1}·${v.q - 1} = ${v.fi}`]}; }},
  {id:'nr3', g:'Φ = {fi}, e = {e}. ¿Cuánto vale d?', f:'d = (1 + x·Φ) / e,  x = 1, 2, 3…', w:'Prueba x hasta que la división sea exacta.', sorteo: inverso},
  {id:'nr4', g:'Bernardo: n = {n}, e = {e}, d = {d}. Alicia le cifra M = {m}. ¿Qué C envía?', f:'C = M^e mod n', w:'Se cifra con la pública del destinatario: e.', sorteo() { const v = rsa(); return {...v, r: v.c, pasos: pasos(v.m, v.e, v.n)}; }},
  {id:'nr5', g:'Bernardo: n = {n}, e = {e}, d = {d}. Recibe C = {c}. ¿Qué mensaje era?', f:'M = C^d mod n', w:'Solo él puede: hace falta su privada, d.', sorteo() { const v = rsa(); return {...v, r: v.m, pasos: pasos(v.c, v.d, v.n)}; }},
  {id:'nr6', g:'Alicia: n = {n}, e = {e}, d = {d}. Firma el hash H = {m}. ¿Qué S sale?', f:'S = H^d mod n', w:'Se firma con la privada del emisor: d.', sorteo() { const v = rsa(); return {...v, r: v.s, pasos: pasos(v.m, v.d, v.n)}; }},
  {id:'nr7', g:'Alicia: n = {n}, e = {e}. Llega su firma S = {s}. ¿Qué hash sale al verificarla?', f:'H = S^e mod n', w:'Con la pública del emisor. Después se compara con h(M).', sorteo() { const v = rsa(); return {...v, r: v.m, pasos: pasos(v.s, v.e, v.n)}; }},
];
const rellena = (s, v) => s.replace(/\{(\w+)\}/g, (_, k) => v[k]);
/* Pone números a un ejercicio; los demás retos salen igual */
function sortea(it) {
  if (!it.sorteo) return it;
  const v = it.sorteo();
  return {...it, g: rellena(it.g, v), w: rellena(it.w, v), ac: [String(v.r)], pasos: v.pasos};
}

/* ---------- teoría ---------- */
Object.assign(C.LECCION, {
  cif: [
    ['Simétrico', 'Una clave compartida. Rápido: cifra los datos. Problema: hacer llegar la clave.', 'AES, DES, 3DES, RC4'],
    ['Asimétrico', 'Par de claves, pública y privada. Unas 1000 veces más lento: acuerda claves y firma.', 'Diffie-Hellman, RSA, curvas elípticas'],
    ['Flujo', 'Bit a bit o byte a byte: XOR con una secuencia sacada de la clave. RC4 es de flujo y está roto.', '1 ⊕ 1 = 0    1 ⊕ 0 = 1'],
    ['Nunca la misma secuencia', 'Se anula y quedan los dos mensajes combinados. Se evita con un nonce.', 'C1 ⊕ C2 = A ⊕ S ⊕ B ⊕ S = A ⊕ B'],
    ['Bloque', 'Trocea, rellena y repite rondas. ECB: bloques iguales, cifrados iguales; no usar. CBC: encadena, con IV. CTR: cifra un contador y se paraleliza.', 'DES: bloque 64, clave 56, roto\n3DES: cifrar K1, descifrar K2, cifrar K3']],
  aes: [
    ['Tamaños', 'Bloque siempre de 128 bits, en una matriz de 4×4 bytes. Cambia la clave.', '128 → 10 rondas\n192 → 12\n256 → 14'],
    ['Las cuatro operaciones', 'SubBytes sustituye con una tabla. ShiftRows rota las filas 0, 1, 2 y 3. MixColumns multiplica las columnas. AddRoundKey hace XOR con la subclave.'],
    ['El orden', 'Un AddRoundKey al empezar. Rondas completas. La última, sin MixColumns.', 'SubBytes → ShiftRows → MixColumns → AddRoundKey']],
  has: [
    ['Qué es', 'Resumen de tamaño fijo. Sin clave ni vuelta atrás: no es cifrado.'],
    ['Para qué', 'Integridad, firma digital y guardar contraseñas.'],
    ['Cuáles', 'MD5 y SHA-1, rotos. SHA-2 y SHA-3, seguros.', 'MD5    128 bits\nSHA-1  160\nSHA-2  224 a 512']],
  dh: [
    ['Para qué', 'Acordar una clave por un canal inseguro. No cifra ni autentica.'],
    ['Cómo', 'Públicos: p (primo) y α. Secretos: a y b.', 'Alicia envía    X1 = α^a mod p\nBernardo envía  X2 = α^b mod p\nK = X2^a = X1^b = α^(a·b) mod p'],
    ['A mano', 'Reduce tras cada multiplicación. Los restos negativos ayudan.', '3^4 = 81 = 4·17 + 13  →  13\n31 mod 33  →  −2']],
  rsa: [
    ['Claves', 'Pública: (n, e). Privada: d. Se apoya en lo difícil que es factorizar n.', 'n = p·q\nΦ = (p−1)(q−1)\ne coprimo con Φ\ne·d mod Φ = 1'],
    ['Sacar d', 'Prueba x = 1, 2, 3… hasta que dé entero.', 'd = (1 + x·Φ) / e\nΦ = 20, e = 3  →  21/3 = 7'],
    ['Usarlas', 'De memoria: X^(e·d) mod n = X.', 'Cifrar      C = M^e mod n\nDescifrar   M = C^d mod n\nFirmar      S = H^d mod n\nVerificar   H = S^e mod n']],
  fir: [
    ['Firmar', 'Hash del documento y cifrarlo con la privada del emisor. Se envían documento y firma.', 'S = h(M)^d mod n'],
    ['Verificar', 'Descifrar S con la pública del emisor, calcular el hash del documento y comparar.'],
    ['Qué da', 'Integridad, autenticidad y no repudio. No da confidencialidad: el documento viaja legible.'],
    ['Certificado X.509', 'Une una clave pública a una identidad. Lo emite una CA. Se guarda en el sistema, el navegador, una tarjeta o un token USB.']],
});

/* ---------- preguntas (la primera opción es la buena) ---------- */
const q = (id, p, r, w, c) => ({id, p, r, w, c});
Object.assign(C.TEST, {
 cif: [
  q('kc1','¿Por qué la asimétrica necesita claves más grandes?',['Se ataca su problema matemático, no clave a clave','Porque cifra más datos','Porque usa dos claves a la vez','Porque es más rápida y hay que compensarlo'],'Con números pequeños, factorizar es inmediato.'),
  q('kc2','¿Cuál es el gran problema del cifrado simétrico?',['Intercambiar la clave','La lentitud','Las claves enormes','Que no da confidencialidad'],'Hace falta un canal seguro, o uno asimétrico para acordarla.'),
  q('kc3','¿Qué es el cifrado híbrido?',['Asimétrico para la clave y simétrico para los datos','Simétrico para la clave y asimétrico para los datos','Dos cifrados simétricos seguidos','Cifrar y firmar con la misma clave'],'Es lo que hacen TLS y las VPN.'),
  q('kc8','Reutilizas la secuencia en un cifrado de flujo. ¿Qué obtiene el atacante con C1 ⊕ C2?',['A ⊕ B: los dos mensajes combinados','La clave','La secuencia','Nada'],'S ⊕ S = 0. Se evita con un nonce distinto.'),
  q('kc10','¿Por qué está roto RC4?',['Sus primeros bytes no son del todo aleatorios','Su bloque es demasiado pequeño','No usa clave','Es demasiado lento'],'Filtran parte de la clave. Por eso cae WEP.'),
  q('kc11','¿Para qué sirve el relleno (padding)?',['Completar el último bloque','Alargar la clave','Ocultar el IV','Acelerar el cifrado'],'En flujo no hace falta.'),
  q('kc5','¿Qué modo no se recomienda porque bloques iguales dan cifrados iguales?',['ECB','CBC','CTR','GCM'],'Cada bloque va por separado.'),
  q('kc12','¿Por qué se abandonó DES?',['Su clave de 56 bits es muy corta','Porque es asimétrico','Porque era de pago','Porque no usa rondas'],'3DES lo encadena tres veces. Lo sustituyó AES.')],
 aes: [
  q('kc6','Con una clave de 256 bits, ¿cómo trabaja AES?',['Bloques de 128 bits y 14 rondas','Bloques de 256 bits y 14 rondas','Bloques de 128 bits y 10 rondas','Bloques de 256 bits y 10 rondas'],'Cambia la clave; el bloque siempre es de 128.'),
  q('kc7','¿Qué operación falta en la última ronda?',['MixColumns','SubBytes','ShiftRows','AddRoundKey'],'Las otras tres sí están.'),
  q('ka1','¿Qué hace ShiftRows?',['Rota cada fila 0, 1, 2 o 3 posiciones','Sustituye bytes con una tabla','Multiplica las columnas por una matriz','Hace XOR con la subclave'],'La primera fila no se mueve.'),
  q('ka2','¿Qué operación usa la clave?',['AddRoundKey','SubBytes','ShiftRows','MixColumns'],'XOR con una subclave distinta en cada ronda.'),
  q('ka3','¿Con qué se empieza, antes de la primera ronda?',['AddRoundKey','SubBytes','MixColumns','Un hash de la clave'],'Con la primera subclave.'),
  q('ka4','¿Sobre qué trabaja AES?',['Una matriz de 4×4 bytes','Una secuencia de bits','Dos mitades, como Feistel','Dos números primos'],'16 bytes: los 128 bits del bloque.'),
  q('ka5','Cambias un solo bit de la entrada. ¿Qué pasa con la salida?',['Cambia alrededor de la mitad de los bits','Cambia un bit','No cambia nada','Cambia solo ese byte'],'Efecto avalancha.')],
 has: [
  q('kc4','¿Por qué un hash no es un cifrado?',['No tiene clave ni se deshace','Porque es más lento','Porque su salida es más larga','Porque solo admite números'],'Sirve para integridad, firmas y contraseñas.'),
  q('kc9','¿Qué funciones hash están rotas?',['MD5 y SHA-1','SHA-1 y SHA-2','SHA-2 y SHA-3','Solo MD5'],'Usa SHA-2 o SHA-3.'),
  q('kh1','¿Cuánto mide el SHA-256 de un fichero de 1 GB?',['256 bits','1 GB','Depende del contenido','256 bytes'],'El tamaño es siempre el mismo.'),
  q('kh2','Log de un honeypot SSH. ¿Qué cifrado usa el cliente?',['AES-128 en modo CTR','AES-256 en modo CBC','SHA-256','Curve25519'],'curve25519 acuerda la clave y hmac-sha2-256 da la integridad.',"kex alg: b'curve25519-sha256' key alg: b'ssh-ed25519'\noutgoing: b'aes128-ctr' b'hmac-sha2-256' b'none'"),
  q('kh3','En ese mismo log, ¿qué función hash da la integridad?',['SHA-256','AES-128','Ed25519','MD5'],'Es SHA-2 de 256 bits, dentro de un HMAC.',"kex alg: b'curve25519-sha256' key alg: b'ssh-ed25519'\noutgoing: b'aes128-ctr' b'hmac-sha2-256' b'none'")],
 dh: [
  q('kd1','¿Para qué sirve Diffie-Hellman?',['Acordar una clave por un canal inseguro','Cifrar mensajes','Firmar documentos','Autenticar al servidor'],'Ni cifra ni autentica.'),
  q('kd2','¿Qué viaja por el canal?',['α^a mod p y α^b mod p','a y b','La clave K','a·b mod p'],'a, b y K nunca salen de cada extremo.'),
  q('kd3','¿En qué problema se apoya?',['Logaritmo discreto','Factorización','Colisiones de hash','Residuos cuadráticos'],'La factorización es de RSA.'),
  q('kd4','¿Qué ataque permite no autenticar los extremos?',['Hombre en el medio','Fuerza bruta','Diccionario','Repetición de IV'],'El atacante acuerda una clave con cada uno.')],
 rsa: [
  q('kr1','¿En qué problema se apoya RSA?',['Factorizar el producto de dos primos','Logaritmo discreto','Invertir un hash','Resolver curvas elípticas'],'Diffie-Hellman usa el logaritmo discreto.'),
  q('kr2','¿Qué es público en RSA?',['n y e','p y q','d y n','Φ y e'],'Con p, q o Φ se saca d.'),
  q('kr3','Con Φ = 20, ¿qué e es válido?',['3','4','5','10'],'Tiene que ser coprimo con 20.'),
  q('kr4','¿Con qué clave cifras un mensaje para Bernardo?',['La pública de Bernardo','La privada de Bernardo','Tu privada','Tu pública'],'Solo su privada lo abre.'),
  q('kr5','¿Qué puede hacer RSA que Diffie-Hellman no?',['Cifrar y firmar','Acordar una clave','Funcionar por un canal inseguro','Usar aritmética modular'],'Diffie-Hellman solo acuerda una clave.'),
  q('kr6','¿Por qué al descifrar vuelve a salir M?',['M^(e·d) mod n = M','e + d = n','d es primo','M es menor que e'],'e y d son inversos módulo Φ.')],
 fir: [
  q('kf1','¿Con qué clave se firma?',['La privada del emisor','La pública del emisor','La privada del receptor','La pública del receptor'],'Solo el emisor la tiene.'),
  q('kf2','¿Qué NO da una firma digital?',['Confidencialidad','Integridad','Autenticidad','No repudio'],'El documento viaja legible.'),
  q('kf3','¿Por qué se firma el hash y no el documento?',['RSA es lento y solo admite números pequeños','El hash oculta el documento','Porque así no hace falta clave','Para que el receptor no lo lea'],'El hash tiene tamaño fijo.'),
  q('kf4','¿Qué asocia un certificado X.509?',['Una clave pública a una identidad','Una clave privada a una identidad','Un hash a un documento','Una IP a un dominio'],'Lo firma una CA.'),
  q('kf5','¿Dónde se almacenan los certificados?',['En el sistema, el navegador, una tarjeta o un token USB','Solo en la CA','En el DNS','En la cabecera IP'],'También en el móvil. Sistema y navegador tienen almacenes propios.'),
  q('kf6','¿Qué compromiso es más grave?',['El de la CA raíz','El de una CA intermedia','El de un servidor','El de un usuario'],'Toda la cadena confía en ella.')],
});

/* ---------- piezas (ord) y respuesta escrita (esc) ---------- */
C.CRI = [
 {k:'cif', n:'Cifrado', ord:[
  {id:'oc2', g:'Ordena el cifrado híbrido.', z:['Acordar la clave con asimétrico','Tener la misma clave de sesión','Cifrar los datos con simétrico'], x:['Cifrar los datos con asimétrico'], w:'Lo lento, una vez; lo rápido, para todo lo demás.'},
  {id:'oc4', g:'Ordena 3DES.', z:['Cifrar con K1','Descifrar con K2','Cifrar con K3'], x:['Firmar con K2'], w:'Tres DES encadenados.'},
  {id:'oc5', g:'Dos cifrados con la misma secuencia: monta lo que queda.', z:['C1 ⊕ C2','=','A ⊕ B'], x:['S','K'], w:'La secuencia desaparece: S ⊕ S = 0.'}],
  esc: [...XOR,
  {id:'ec4', g:'Siglas del modo que cifra un contador y se puede paralelizar.', ac:['CTR'], w:'CBC encadena, así que no.'},
  {id:'ec5', g:'¿Qué operación combina texto y secuencia en un cifrado de flujo?', ac:['XOR','o exclusivo','⊕'], w:'Cifrar y descifrar es la misma operación.'},
  {id:'ec8', g:'¿Qué cifrador de flujo hace inseguro a WEP?', ac:['RC4'], w:'Muy rápido, pero roto.'}]},
 {k:'aes', n:'AES', ord:[
  {id:'oc1', g:'Ordena una ronda completa.', z:['SubBytes','ShiftRows','MixColumns','AddRoundKey'], x:['KSA'], w:'KSA es de RC4.'},
  {id:'oa1', g:'Ordena la última ronda.', z:['SubBytes','ShiftRows','AddRoundKey'], x:['MixColumns'], w:'Es la única sin MixColumns.'},
  {id:'oa2', g:'Ordena el cifrado entero.', z:['Expandir la clave','AddRoundKey inicial','Rondas completas','Ronda sin MixColumns'], x:['Factorizar la clave'], w:'La expansión saca una subclave por ronda.'}],
  esc: AES},
 {k:'has', n:'Hash', ord:[
  {id:'oc3', g:'Ordena por tamaño de salida, de menor a mayor.', z:['MD5','SHA-1','SHA-256','SHA-512'], x:['AES'], w:'128, 160, 256 y 512 bits. AES no es un hash.'},
  {id:'oh1', g:'Ordena la comprobación de una contraseña.', z:['Recibir la contraseña','Calcular su hash','Compararlo con el guardado'], x:['Descifrar el hash guardado'], w:'Un hash no se descifra.'}],
  esc: HASH},
 {k:'dh', n:'Diffie-Hellman', ord:[
  {id:'od1', g:'Monta lo que envía Alicia.', z:['X1 =','α','^a','mod p'], x:['^b','mod Φ'], w:'a es su secreto; α y p, públicos.'},
  {id:'od2', g:'Monta la clave que calcula Alicia con lo que recibe (X2).', z:['K =','X2','^a','mod p'], x:['X1','^b'], w:'Bernardo hace X1^b mod p y le sale lo mismo.'},
  {id:'od3', g:'Ordena el intercambio.', z:['Acordar p y α','Elegir a y b en secreto','Enviar X1 y X2','Calcular K'], x:['Enviar a y b'], w:'Lo secreto no viaja.'}],
  esc: DH_NUM},
 {k:'rsa', n:'RSA', ord:[
  {id:'or1', g:'Ordena la generación de claves (n antes que Φ).', z:['Elegir primos p y q','n = p·q','Φ = (p−1)(q−1)','e coprimo con Φ','d = e⁻¹ mod Φ'], x:['d = e⁻¹ mod n'], w:'El inverso es módulo Φ, no módulo n.'},
  {id:'or2', g:'Monta la fórmula para cifrar.', z:['C =','M','^e','mod n'], x:['^d','mod Φ'], w:'Con la pública del destinatario.'},
  {id:'or3', g:'Monta la fórmula para descifrar.', z:['M =','C','^d','mod n'], x:['^e','mod Φ'], w:'Con su privada.'},
  {id:'or4', g:'Monta la condición que cumplen e y d.', z:['e·d','mod Φ','= 1'], x:['mod n','= 0'], w:'Son inversos módulo Φ.'}],
  esc: RSA_NUM},
 {k:'fir', n:'Firma', ord:[
  {id:'of1', g:'Ordena lo que hace el emisor.', z:['Calcular el hash de M','Cifrarlo con su privada','Enviar M y S'], x:['Cifrarlo con la pública del receptor'], w:'S es el hash cifrado con la privada.'},
  {id:'of2', g:'Ordena lo que hace el receptor (primero, la firma).', z:['Descifrar S con la pública del emisor','Calcular el hash de M','Comparar los dos'], x:['Descifrar S con su privada'], w:'Si coinciden, la firma es válida.'},
  {id:'of3', g:'Monta la fórmula de la firma.', z:['S =','H','^d','mod n'], x:['^e','mod Φ'], w:'Se verifica con S^e mod n.'}],
  esc:[
  {id:'ef1', g:'¿Qué se cifra al firmar un documento?', ac:['el hash','hash','el resumen','resumen','h(M)','su hash','the hash'], w:'No el documento entero.'},
  {id:'ef2', g:'Siglas de quien emite los certificados.', ac:['CA','AC','autoridad de certificación','certificate authority'], w:'Autoridad de certificación.'},
  {id:'ef3', g:'¿Qué estándar siguen los certificados digitales?', ac:['X.509','X509'], w:'Es el que usa TLS.'},
  {id:'ef4', g:'El emisor no puede negar que firmó. ¿Qué servicio es?', ac:['no repudio','el no repudio'], w:'Solo él tiene su clave privada.'}]},
];

const antes = C.vale;
/* En los ejercicios vale «16» y también «K = 16»; los espacios dan igual */
const limpia = (s) => s.replace(/^.*[=≡]/s, '').replace(/\s/g, '').toUpperCase();
C.vale = (it, t) => it.sorteo || it.num ? limpia(t) === limpia(it.ac[0]) : antes(it, t);
C.sortea = sortea;
C.calc = {pasos, potencia, xor};
if (typeof module !== 'undefined') module.exports = C;
})(this);
