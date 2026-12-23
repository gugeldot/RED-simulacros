'use strict';
/* Sonidos sintetizados (sin ficheros) y efectos. Con «reducir movimiento» solo quedan los sonidos. */
const FX = (() => {
  const quieto = () => !api.efectos || matchMedia('(prefers-reduced-motion:reduce)').matches;
  let ac = null,
    vol,
    cv,
    cx,
    ps = [],
    anda = false;
  function tono(f, en, dur, tipo = 'triangle', v = 0.2, hasta) {
    const t = ac.currentTime + en,
      o = ac.createOscillator(),
      g = ac.createGain();
    o.type = tipo;
    o.frequency.setValueAtTime(f, t);
    if (hasta) o.frequency.exponentialRampToValueAtTime(hasta, t + dur);
    g.gain.setValueAtTime(0.0001, t);
    g.gain.exponentialRampToValueAtTime(v, t + 0.008);
    g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
    o.connect(g).connect(vol);
    o.start(t);
    o.stop(t + dur + 0.02);
  }
  /* Como tono, pero entra y se va despacio; corte = filtro que lo apaga */
  function acorde(f, en, dur, tipo, v, corte = 2600) {
    const t = ac.currentTime + en,
      o = ac.createOscillator(),
      g = ac.createGain(),
      b = ac.createBiquadFilter();
    o.type = tipo;
    o.frequency.value = f;
    b.type = 'lowpass';
    b.frequency.setValueAtTime(corte, t);
    b.frequency.exponentialRampToValueAtTime(corte / 2, t + dur);
    g.gain.setValueAtTime(0.0001, t);
    g.gain.linearRampToValueAtTime(v, t + 0.09);
    g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
    o.connect(b).connect(g).connect(vol);
    o.start(t);
    o.stop(t + dur + 0.05);
  }
  const nota = (n) => 440 * 2 ** (n / 12),
    ESC = [0, 2, 4, 7, 9, 12, 14, 16, 19, 21];
  const SON = {
    toca: () => tono(520, 0, 0.07, 'triangle', 0.12),
    pon: (n = 1) => {
      tono(nota(-5 + ESC[Math.min(n, 9)]), 0, 0.09, 'triangle', 0.2);
      tono(1800, 0, 0.02, 'square', 0.03);
    },
    quita: () => tono(300, 0, 0.09, 'triangle', 0.16, 200),
    linea: () => {
      tono(nota(3), 0, 0.12);
      tono(nota(10), 0.07, 0.18);
    },
    bien: (r = 1) => {
      const b = Math.min(Math.max(r - 1, 0), 7);
      [0, 4, 7, 12].forEach((x, i) => tono(nota(3 + b + x), i * 0.06, 0.24, 'triangle', 0.18));
      if (r > 2) tono(nota(27 + b), 0.26, 0.3, 'sine', 0.08);
    },
    mal: () => {
      tono(190, 0, 0.16, 'sawtooth', 0.1, 130);
      tono(140, 0.11, 0.22, 'sawtooth', 0.1, 90);
    },
    /* Fácil, mayor y cálido; Media, suspendido; Examen, menor con tritono, grave y con un golpe debajo */
    dif: (n = 0) => {
      if (n === 0) [-9, -5, -2, 3, 7].forEach((x, i) => acorde(nota(x), i * 0.05, 1.5, 'sine', 0.13));
      else if (n === 1) [-12, -7, -5, 0, 2].forEach((x, i) => acorde(nota(x), i * 0.04, 1.4, 'triangle', 0.1));
      else {
        [-36, -29, -24, -21, -18].forEach((x, i) => acorde(nota(x), i * 0.03, 2.4, 'sawtooth', 0.09, 420));
        acorde(nota(-35.7), 0, 2.4, 'sawtooth', 0.06, 300);
        tono(70, 0, 0.5, 'sine', 0.3, 32);
      }
    },
    gana: (e = 1) => {
      [0, 4, 7, 12, 16, 19, 24].slice(0, 4 + e).forEach((x, i) => tono(nota(-2 + x), i * 0.09, 0.32, 'triangle', 0.2));
      [10, 14, 17].forEach((x) => tono(nota(x), 0.75, 0.8, 'sine', 0.08));
    },
    pierde: () => [7, 3, 0].forEach((x, i) => tono(nota(-7 + x), i * 0.16, 0.3, 'triangle', 0.16)),
    llega: () => tono(700, 0, 0.16, 'sine', 0.14, 1100),
    cae: () => tono(320, 0, 0.28, 'square', 0.07, 60),
  };
  const api = {
    mudo: false,
    efectos: true,
    volumen: 0.7,
    quieto,
    son(q, x) {
      if (api.mudo) return;
      try {
        if (!ac) {
          ac = new AudioContext();
          vol = ac.createGain();
          vol.connect(ac.destination);
        }
        vol.gain.value = 2.3 * api.volumen;
        if (ac.state === 'suspended') ac.resume();
        SON[q](x);
      } catch {}
    },
    chispas(el, n = 20, col) {
      if (!el || quieto()) return;
      const r = el.getBoundingClientRect();
      lanza(n, () => {
        const a = Math.random() * 6.28,
          v = 2 + Math.random() * 6;
        return {
          x: r.left + r.width * (0.25 + Math.random() * 0.5),
          y: r.top + r.height / 2,
          vx: Math.cos(a) * v,
          vy: Math.sin(a) * v - 3,
          g: 0.18,
          t: 4 + Math.random() * 4,
          c: col,
        };
      });
    },
    confeti(n = 90) {
      if (quieto()) return;
      lanza(n, (i) => {
        const izq = i % 2;
        return {
          x: izq ? 0 : innerWidth,
          y: innerHeight * 0.75,
          vx: (izq ? 1 : -1) * (4 + (Math.random() * innerWidth) / 90),
          vy: -9 - Math.random() * 10,
          g: 0.28,
          t: 6 + Math.random() * 6,
          vida: 1.6,
        };
      });
    },
    tiembla(el) {
      if (el && !quieto())
        el.animate(
          [0, -9, 8, -6, 4, 0].map((x) => ({ transform: `translateX(${x}px)` })),
          { duration: 320 },
        );
      if (navigator.vibrate) navigator.vibrate(60);
    },
    late(el) {
      if (!quieto())
        el.animate([{ transform: 'scale(1)' }, { transform: 'scale(1.35) rotate(-3deg)' }, { transform: 'scale(1)' }], {
          duration: 340,
          easing: 'cubic-bezier(.3,1.6,.6,1)',
        });
    },
    estrellas(els) {
      if (!quieto())
        els.forEach((e, i) => {
          const a = e.animate(
            [{ transform: 'scale(0) rotate(-120deg)' }, { transform: 'scale(1.35) rotate(8deg)', offset: 0.7 }, { transform: 'none' }],
            { duration: 480, delay: 250 + i * 260, fill: 'backwards' },
          );
          a.finished.then(() => api.chispas(e, 16, '#ffcf5c')).catch(() => {});
        });
    },
    sube(el, txt) {
      if (!el || quieto()) return;
      const r = el.getBoundingClientRect(),
        s = document.createElement('span');
      s.className = 'sube';
      s.textContent = txt;
      s.style.left = Math.min(innerWidth - 90, r.left + r.width / 2) + 'px';
      s.style.top = Math.max(70, r.top) + 'px';
      document.body.append(s);
      s.animate(
        [
          { opacity: 0, transform: 'translateY(10px) scale(.7)' },
          { opacity: 1, transform: 'translateY(-14px) scale(1.1)', offset: 0.3 },
          { opacity: 0, transform: 'translateY(-60px)' },
        ],
        { duration: 1100, easing: 'ease-out' },
      ).finished.finally(() => s.remove());
    },
    desliza(els, antes) {
      if (quieto()) return;
      els.forEach((b) => {
        const a = antes[b.dataset.i];
        if (!a) return;
        const d = b.getBoundingClientRect(),
          x = a.left - d.left,
          y = a.top - d.top;
        if (x || y)
          b.animate([{ transform: `translate(${x}px,${y}px)` }, { transform: 'none' }], {
            duration: 210,
            easing: 'cubic-bezier(.2,1.25,.4,1)',
          });
      });
    },
    cuenta(el, a, b, suf = '', fmt = String) {
      if (!el) return;
      if (quieto() || a === b) {
        el.textContent = fmt(b) + suf;
        return;
      }
      const id = (el.cuenta = {}),
        t0 = performance.now();
      const p = (t) => {
        if (el.cuenta !== id) return;
        const k = Math.min(1, Math.max(0, (t - t0) / 700));
        el.textContent = fmt(k === 1 ? b : Math.round(a + (b - a) * k)) + suf;
        if (k < 1) requestAnimationFrame(p);
      };
      requestAnimationFrame(p);
    },
    /* El paquete recorre el esquema según la regla: llega, rebota o se pierde en el cortafuegos */
    paquete(red, l) {
      if (!red || quieto()) return;
      const cad = (l.match(/-[AP] (\w+)/) || [])[1];
      if (!cad || /\blo\b/.test(l)) return;
      const red_ = (re) => {
          const m = l.match(re);
          return m && +m[1] < 3 ? 'n' + m[1] : null;
        },
        ip = (o) => {
          const m = l.match(new RegExp(` -${o} ([\\d.]+)`));
          return m ? red_(new RegExp(` -${o} 10\\.5\\.(\\d)\\.`)) || 'n0' : null;
        };
      let de = red_(/-i eth(\d)/) || ip('s') || 'n0',
        a = red_(/-o eth(\d)/) || ip('d');
      if (cad === 'INPUT') a = 'fw';
      if (cad === 'OUTPUT') de = 'fw';
      if (cad === 'PREROUTING') a = red_(/--to-destination 10\.5\.(\d)/) || 'fw';
      if (cad === 'OUTPUT' && !a) a = 'n0';
      if (!red_(/-i eth(\d)/) && !ip('s') && a === 'n0' && de === 'n0') de = 'n2';
      if (!a || a === de) a = de === 'n0' ? 'n2' : 'n0';
      const no = /DROP/.test(l),
        rebota = /REJECT/.test(l),
        R = red.getBoundingClientRect(),
        c = (k) => {
          const r = red.querySelector('.' + k).getBoundingClientRect();
          return { transform: `translate(${r.left - R.left + r.width / 2}px,${r.top - R.top + r.height * 0.82}px)` };
        };
      const via =
          de === 'fw' ? (no ? ['fw'] : ['fw', a]) : no ? [de, 'fw'] : rebota ? [de, 'fw', de] : a === 'fw' ? [de, 'fw'] : [de, 'fw', a],
        p = document.createElement('i');
      p.className = 'pkt';
      red.append(p);
      p.animate(via.length > 1 ? via.map(c) : [c('fw'), c('fw')], { duration: 480 * via.length, easing: 'ease-in-out', fill: 'forwards' })
        .finished.then(() => {
          if (!p.isConnected) return;
          const mal = no || rebota;
          api.son(mal ? 'cae' : 'llega');
          api.chispas(p, 22, mal ? '#ff7d75' : '#4cc27d');
          if (no) p.remove();
          else p.style.background = mal ? '#ff7d75' : '#4cc27d';
        })
        .catch(() => {});
    },
  };
  /* Llamas de dibujo animado al pie de la pantalla, detrás del contenido; crecen al encenderse y encogen al apagarse */
  const ALTO = 220,
    CAPAS = [
      { col: '#d9352b', paso: 92, alto: 128, base: 34, v: 1, borde: '#5a1216' },
      { col: '#ff8a1f', paso: 74, alto: 88, base: 20, v: 1.35 },
      { col: '#ffd84a', paso: 58, alto: 50, base: 8, v: 1.7 },
    ];
  let fv,
    fx,
    gotas = [],
    arde = false,
    fuerza = 0,
    quema = false;
  /* Una fila de lenguas: valle redondo, punta que se balancea */
  function capa({ col, paso, alto, base, v, borde }, w, t) {
    const suelo = ALTO + 6,
      valle = (i) => suelo - (base + 6 * Math.sin(t * 1.7 * v + i * 2.1)) * fuerza,
      n = Math.ceil(w / paso) + 1;
    fx.beginPath();
    fx.moveTo(-paso, suelo + 20);
    fx.lineTo(-paso, valle(-1));
    for (let i = -1; i < n; i++) {
      const x0 = i * paso,
        x1 = x0 + paso,
        h = alto * (0.62 + 0.24 * Math.sin(t * 2.6 * v + i * 1.9) + 0.14 * Math.sin(t * 4.3 * v + i * 4.7)) * fuerza,
        x = x0 + paso / 2 + paso * 0.3 * Math.sin(t * 2.1 * v + i * 1.3),
        y = suelo - base * fuerza - h;
      fx.bezierCurveTo(x0 + paso * 0.42, valle(i), x - paso * 0.3, y + h * 0.5, x, y);
      fx.bezierCurveTo(x + paso * 0.08, y + h * 0.5, x1 - paso * 0.42, valle(i + 1), x1, valle(i + 1));
    }
    fx.lineTo(w + 2 * paso, suelo + 20);
    fx.closePath();
    fx.fillStyle = col;
    fx.fill();
    if (borde) {
      fx.strokeStyle = borde;
      fx.lineWidth = 4;
      fx.lineJoin = 'round';
      fx.stroke();
    }
  }
  /* Llamita suelta con forma de gota */
  function gota(x, y, r, col, borde) {
    fx.beginPath();
    fx.moveTo(x, y - r * 2);
    fx.bezierCurveTo(x + r * 0.3, y - r, x + r, y - r * 0.6, x + r, y);
    fx.arc(x, y, r, 0, Math.PI);
    fx.bezierCurveTo(x - r, y - r * 0.6, x - r * 0.3, y - r, x, y - r * 2);
    fx.fillStyle = col;
    fx.fill();
    if (borde) {
      fx.strokeStyle = borde;
      fx.lineWidth = 3;
      fx.stroke();
    }
  }
  function prende() {
    if (quema) return;
    if (!fv) {
      fv = document.createElement('canvas');
      fv.id = 'fuego';
      fv.setAttribute('aria-hidden', 'true');
      document.body.append(fv);
      fx = fv.getContext('2d');
    }
    quema = true;
    let ant = performance.now();
    const paso = (ms) => {
      const d = Math.min(3, Math.max(0, (ms - ant) / 16.7)),
        w = innerWidth,
        z = devicePixelRatio || 1,
        si = arde && !quieto();
      ant = ms;
      if (fv.width !== Math.round(w * z) || fv.height !== Math.round(ALTO * z)) {
        fv.width = Math.round(w * z);
        fv.height = Math.round(ALTO * z);
        fv.style.width = w + 'px';
        fv.style.height = ALTO + 'px';
      }
      fuerza = quieto() ? 0 : Math.max(0, Math.min(1, fuerza + (si ? 0.018 : -0.03) * d));
      fx.setTransform(z, 0, 0, z, 0, 0);
      fx.clearRect(0, 0, w, ALTO);
      if (!fuerza && !si) {
        gotas = [];
        quema = false;
        return;
      }
      if (gotas.length < w / 130 && Math.random() < 0.05 * d * fuerza)
        gotas.push({ x: Math.random() * w, y: ALTO - 70, r: 5 + Math.random() * 6, v: 0.8 + Math.random() * 0.8, f: Math.random() * 6 });
      gotas = gotas.filter((p) => {
        p.y -= p.v * d;
        p.r -= 0.055 * d;
        if (p.r < 1.5) return false;
        const x = p.x + 7 * Math.sin(ms / 260 + p.f);
        gota(x, p.y, p.r, '#ff8a1f', '#5a1216');
        gota(x, p.y + p.r * 0.2, p.r * 0.5, '#ffd84a');
        return true;
      });
      CAPAS.forEach((c) => capa(c, w, ms / 1000));
      requestAnimationFrame(paso);
    };
    requestAnimationFrame(paso);
  }
  api.fuego = (si) => {
    arde = si;
    if (si && !quieto()) prende();
  };
  const COL = ['#8ea2ff', '#4cc27d', '#ffcf5c', '#f07aa5', '#4cc9b9'];
  function lanza(n, f) {
    if (!cv) {
      cv = document.createElement('canvas');
      cv.id = 'lienzo';
      document.body.append(cv);
      cx = cv.getContext('2d');
    }
    if (cv.width !== innerWidth || cv.height !== innerHeight) {
      cv.width = innerWidth;
      cv.height = innerHeight;
    }
    for (let i = 0; i < n && ps.length < 500; i++) {
      const p = f(i);
      ps.push({ vida: 0.8, ...p, c: p.c || COL[i % COL.length], r: Math.random() * 6, a: 1 });
    }
    if (!anda) {
      anda = true;
      let ant = performance.now();
      const paso = (t) => {
        const d = Math.min(3, Math.max(0, (t - ant) / 16.7));
        ant = t;
        cx.clearRect(0, 0, cv.width, cv.height);
        ps = ps.filter((p) => {
          p.vy += p.g * d;
          p.vx *= 0.985 ** d;
          p.x += p.vx * d;
          p.y += p.vy * d;
          p.r += 0.15 * d;
          p.a -= d / 60 / p.vida;
          if (p.a <= 0) return false;
          cx.globalAlpha = Math.min(1, p.a * 2);
          cx.fillStyle = p.c;
          cx.save();
          cx.translate(p.x, p.y);
          cx.rotate(p.r);
          cx.fillRect(-p.t / 2, -p.t / 3, p.t, p.t * 0.66);
          cx.restore();
          return true;
        });
        if (ps.length) requestAnimationFrame(paso);
        else {
          anda = false;
          cx.clearRect(0, 0, cv.width, cv.height);
        }
      };
      requestAnimationFrame(paso);
    }
  }
  return api;
})();
