"use strict";
/* Homeview: the House tab in 3D. A doll's-house cutaway built from layout.json's rooms (their front-view shapes become
   real rooms), furnished by room type and lit by the actual lamps: colour, brightness, TV, fireplace, sun and weather.
   Plain WebGL2, no libraries. House3D.create() returns null where WebGL2 is missing, and app.js then draws the flat view.

   Units are feet, roughly: 10 layout pixels = 1. x to the right, y up, z towards the viewer; the cut is at z = 0. */

const House3D = (() => {
  const DEPTH = 14, WALL = 0.28;
  // ------------------------------------------------------------------------------------------------ small maths
  const sub = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
  const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
  const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
  const norm = (a) => { const l = Math.hypot(a[0], a[1], a[2]) || 1; return [a[0] / l, a[1] / l, a[2] / l]; };
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const mix = (a, b, t) => a + (b - a) * t;
  const smooth = (a, b, v) => { const t = clamp((v - a) / (b - a), 0, 1); return t * t * (3 - 2 * t); };
  function mul(a, b) {
    const o = new Float32Array(16);
    for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) o[c * 4 + r] = a[r] * b[c * 4] + a[4 + r] * b[c * 4 + 1] + a[8 + r] * b[c * 4 + 2] + a[12 + r] * b[c * 4 + 3];
    return o;
  }
  function look(eye, at) {
    const f = norm(sub(eye, at)), s = norm(cross([0, 1, 0], f)), u = cross(f, s);
    return new Float32Array([s[0], u[0], f[0], 0, s[1], u[1], f[1], 0, s[2], u[2], f[2], 0, -dot(s, eye), -dot(u, eye), -dot(f, eye), 1]);
  }
  function persp(fov, asp, n, f) {
    const t = 1 / Math.tan(fov / 2);
    return new Float32Array([t / asp, 0, 0, 0, 0, t, 0, 0, 0, 0, (f + n) / (n - f), -1, 0, 0, 2 * f * n / (n - f), 0]);
  }
  function ortho(r, n, f) { return new Float32Array([1 / r, 0, 0, 0, 0, 1 / r, 0, 0, 0, 0, -2 / (f - n), 0, 0, 0, -(f + n) / (f - n), 1]); }
  const move = (x, y, z, a = 0) => new Float32Array([Math.cos(a), 0, -Math.sin(a), 0, 0, 1, 0, 0, Math.sin(a), 0, Math.cos(a), 0, x, y, z, 1]);
  function rng(seed) { return () => ((seed = (seed * 16807) % 2147483647) / 2147483647); }
  const lin = (rgb) => rgb.map((c) => Math.pow(c / 255, 2.2));

  // ------------------------------------------------------------------------------------------------ materials
  const M = { PLAIN: 0, WOOD: 1, TILE: 2, CARPET: 3, SIDING: 4, SHINGLE: 5, SOIL: 6, GRASS: 7, CONCRETE: 8, BRICK: 9, GRAIN: 10,
    PINE: 11, WINDOW: 12, XWINDOW: 13, LAMP_A: 14, LAMP_B: 15, LAMP_C: 16, TV: 17, RACK: 18, FIRE: 19, TRIM: 20, WATER: 21,
    TREE_LIGHT: 22, STAR: 23, SCREEN: 24, THERMO: 25, FIGURE: 26, METAL: 27, CAM: 28, FABRIC: 29, XLAMP: 32 };

  // ------------------------------------------------------------------------------------------------ mesh builder
  class Mesh {
    constructor(tess) { this.p = []; this.n = []; this.c = []; this.id = []; this.ix = []; this.occ = new Map(); this.tess = tess; }
    get count() { return this.p.length / 3; }
    vert(p, n, c, room, mat) { this.p.push(p[0], p[1], p[2]); this.n.push(n[0], n[1], n[2]); this.c.push(c[0], c[1], c[2]); this.id.push(room, mat); return this.count - 1; }
    block(room, b) { if (!this.occ.has(room)) this.occ.set(room, []); this.occ.get(room).push(b); }
    // a parallelogram o + u*s + v*t, facing u x v; opt.uv stores s,t in the colour for materials that draw on themselves
    quad(o, u, v, c, room, mat, tess = this.tess, uv = false) {
      const n = norm(cross(u, v)), nu = Math.max(1, Math.round(Math.hypot(...u) / tess)), nv = Math.max(1, Math.round(Math.hypot(...v) / tess));
      const base = this.count;
      for (let j = 0; j <= nv; j++) for (let i = 0; i <= nu; i++) {
        const s = i / nu, t = j / nv;
        this.vert([o[0] + u[0] * s + v[0] * t, o[1] + u[1] * s + v[1] * t, o[2] + u[2] * s + v[2] * t], n, uv ? [s * 255, t * 255, c[2]] : c, room, mat);
      }
      for (let j = 0; j < nv; j++) for (let i = 0; i < nu; i++) {
        const a = base + j * (nu + 1) + i, b = a + 1, d = a + nu + 1, e = d + 1;
        if ((i + j) % 2) this.ix.push(a, b, e, a, e, d); else this.ix.push(a, b, d, b, e, d);
      }
    }
    tri(a, b, c, col, room, mat) {
      const n = norm(cross(sub(b, a), sub(c, a)));
      this.ix.push(this.vert(a, n, col, room, mat), this.vert(b, n, col, room, mat), this.vert(c, n, col, room, mat));
    }
    box(x0, y0, z0, x1, y1, z1, c, room, mat = 0, o = {}) {
      const dx = x1 - x0, dy = y1 - y0, dz = z1 - z0, t = o.tess || Math.max(this.tess, 1.1), skip = o.skip || "";
      if (!skip.includes("f")) this.quad([x0, y0, z1], [dx, 0, 0], [0, dy, 0], c, room, o.front ?? mat, t, o.uv);
      if (!skip.includes("b")) this.quad([x1, y0, z0], [-dx, 0, 0], [0, dy, 0], c, room, mat, t);
      if (!skip.includes("l")) this.quad([x0, y0, z0], [0, 0, dz], [0, dy, 0], c, room, mat, t);
      if (!skip.includes("r")) this.quad([x1, y0, z1], [0, 0, -dz], [0, dy, 0], c, room, mat, t);
      if (!skip.includes("t")) this.quad([x0, y1, z1], [dx, 0, 0], [0, 0, -dz], o.top || c, room, o.topMat ?? mat, t);
      if (!skip.includes("d")) this.quad([x0, y0, z0], [dx, 0, 0], [0, 0, dz], c, room, mat, t);
      if (o.occ !== false && dx * dy * dz > 0.02) this.block(room, [x0, y0, z0, x1, y1, z1]);
    }
    // a box with rounded edges: cushions, appliances, mattresses
    soft(x0, y0, z0, x1, y1, z1, r, c, room, mat = 0, o = {}) {
      const lo = [x0, y0, z0], hi = [x1, y1, z1], size = sub(hi, lo);
      r = Math.min(r, size[0] / 2, size[1] / 2, size[2] / 2);
      const stops = size.map((L) => {
        const m = L - 2 * r, k = Math.max(1, Math.round(m / 1.6)), a = [0, r * 0.22, r * 0.55, r];
        for (let i = 1; i < k; i++) a.push(r + (m * i) / k);
        if (m > 1e-4) a.push(L - r);
        a.push(L - r * 0.55, L - r * 0.22, L);
        return a;
      });
      for (const [ax, u, v, side] of [[0, 1, 2, 1], [0, 2, 1, 0], [1, 2, 0, 1], [1, 0, 2, 0], [2, 0, 1, 1], [2, 1, 0, 0]]) {
        const su = stops[u], sv = stops[v], base = this.count;
        for (const b of sv) for (const a of su) {
          const p = [0, 0, 0]; p[ax] = side ? hi[ax] : lo[ax]; p[u] = lo[u] + a; p[v] = lo[v] + b;
          const inn = p.map((q, i) => clamp(q, lo[i] + r, hi[i] - r)), n = norm(sub(p, inn));
          this.vert([inn[0] + n[0] * r, inn[1] + n[1] * r, inn[2] + n[2] * r], n, c, room, mat);
        }
        const w = su.length;
        for (let j = 0; j < sv.length - 1; j++) for (let i = 0; i < w - 1; i++) {
          const a = base + j * w + i; this.ix.push(a, a + 1, a + w + 1, a, a + w + 1, a + w);
        }
      }
      if (o.occ !== false) this.block(room, [x0 + r * 0.5, y0 + r * 0.5, z0 + r * 0.5, x1 - r * 0.5, y1 - r * 0.5, z1 - r * 0.5]);
    }
    // upright cylinder or cone
    cyl(x, z, y0, y1, r0, r1, c, room, mat = 0, o = {}) {
      const seg = o.seg || 18, h = y1 - y0, base = this.count, ny = (r0 - r1) / h;
      for (let i = 0; i <= seg; i++) {
        const a = (i / seg) * Math.PI * 2, n = norm([Math.cos(a), ny, Math.sin(a)]);
        this.vert([x + Math.cos(a) * r0, y0, z + Math.sin(a) * r0], n, c, room, mat);
        this.vert([x + Math.cos(a) * r1, y1, z + Math.sin(a) * r1], n, c, room, mat);
      }
      for (let i = 0; i < seg; i++) { const a = base + i * 2; this.ix.push(a, a + 1, a + 3, a, a + 3, a + 2); }
      if (r1 > 0.01 && !o.open) {
        const m = this.vert([x, y1, z], [0, 1, 0], o.top || c, room, o.topMat ?? mat), s = this.count;
        for (let i = 0; i <= seg; i++) { const a = (i / seg) * Math.PI * 2; this.vert([x + Math.cos(a) * r1, y1, z + Math.sin(a) * r1], [0, 1, 0], o.top || c, room, o.topMat ?? mat); }
        for (let i = 0; i < seg; i++) this.ix.push(m, s + i + 1, s + i);
      }
      const q = Math.max(r0, r1) * 0.8;
      if (o.occ !== false && q > 0.12) this.block(room, [x - q, y0, z - q, x + q, y1, z + q]);
    }
    ball(x, y, z, r, c, room, mat = 0, o = {}) {
      const [rx, ry, rz] = Array.isArray(r) ? r : [r, r, r], a = o.seg || 14, b = Math.ceil(a / 2), base = this.count, wob = o.wobble || 0, rnd = rng(o.seed || 7);
      for (let j = 0; j <= b; j++) for (let i = 0; i <= a; i++) {
        const th = (j / b) * Math.PI, ph = (i / a) * Math.PI * 2, n = [Math.sin(th) * Math.cos(ph), Math.cos(th), Math.sin(th) * Math.sin(ph)];
        const k = 1 + (i % a && j % b ? (rnd() - 0.5) * wob : 0);
        this.vert([x + n[0] * rx * k, y + n[1] * ry * k, z + n[2] * rz * k], norm([n[0] / rx, n[1] / ry, n[2] / rz]), c, room, mat);
      }
      for (let j = 0; j < b; j++) for (let i = 0; i < a; i++) { const q = base + j * (a + 1) + i; this.ix.push(q, q + 1, q + a + 2, q, q + a + 2, q + a + 1); }
      if (o.occ !== false && rx > 0.3) this.block(room, [x - rx * 0.7, y - ry * 0.7, z - rz * 0.7, x + rx * 0.7, y + ry * 0.7, z + rz * 0.7]);
    }
  }

  // ------------------------------------------------------------------------------------------------ furniture
  // Each room type furnishes a room given in local units: x 0..W from the left, y 0..H from the floor, z 0..D from the back wall.
  const C = { oak: [176, 128, 84], walnut: [112, 76, 52], white: [232, 230, 224], cream: [222, 210, 188], dark: [44, 47, 54], black: [20, 21, 25],
    steel: [150, 156, 164], navy: [52, 74, 112], teal: [60, 118, 122], rust: [176, 92, 62], sage: [128, 146, 118], sand: [206, 188, 158],
    grey: [130, 134, 142], leaf: [70, 116, 66], pot: [186, 112, 78], red: [168, 52, 48], brass: [196, 156, 88], blue: [86, 124, 168] };
  const STYLE = {      // wall, floor, floor material
    bedroom: [[142, 158, 178], [168, 158, 146], M.CARPET], spare: [[170, 160, 182], [170, 162, 152], M.CARPET], bath: [[176, 206, 206], [206, 212, 214], M.TILE],
    kitchen: [[218, 206, 180], [172, 126, 84], M.WOOD], living: [[178, 160, 138], [142, 98, 64], M.WOOD], entry: [[196, 190, 172], [152, 108, 72], M.WOOD],
    garage: [[172, 174, 176], [140, 142, 146], M.CONCRETE], server: [[126, 140, 164], [112, 116, 126], M.TILE], office: [[134, 156, 148], [160, 114, 76], M.WOOD],
    laundry: [[190, 202, 214], [186, 190, 196], M.TILE], dining: [[196, 176, 152], [156, 110, 74], M.WOOD], room: [[186, 178, 166], [160, 116, 80], M.WOOD] };

  function kindOf(r) {
    if (r.furniture && STYLE[r.furniture]) return r.furniture;
    const t = `${r.id} ${r.label}`.toLowerCase(), hit = (re) => re.test(t);
    if (hit(/garage|carport|workshop/)) return "garage";
    if (hit(/foyer|entry|\bhall|mud|porch|landing|\bstairs?\b/) && !hit(/kitchen/)) return "entry";
    if (hit(/kitchen|pantry/)) return "kitchen";
    if (hit(/dining/)) return "dining";
    if (hit(/bath|toilet|wc|shower|powder/)) return "bath";
    if (hit(/laundry|utility|washer/)) return "laundry";
    if (hit(/server|rack|computer|lab\b|network/)) return "server";
    if (hit(/office|study|den\b/)) return "office";
    if (hit(/spare|guest|upstairs|nursery|kid|loft|attic/)) return "spare";
    if (hit(/bed/)) return "bedroom";
    if (hit(/living|family|lounge|sitting|media|basement/) || r.tv) return "living";
    return "room";
  }

  function furnish(g, ctx) {
    const { room: R, W, H, D, x: X, y: Y, props } = ctx, Z = -D;
    const box = (x0, y0, z0, x1, y1, z1, c, mat, o) => g.box(X + x0, Y + y0, Z + z0, X + x1, Y + y1, Z + z1, c, R, mat, o);
    const soft = (x0, y0, z0, x1, y1, z1, r, c, mat = M.PLAIN, o) => g.soft(X + x0, Y + y0, Z + z0, X + x1, Y + y1, Z + z1, r, c, R, mat, o);
    const cyl = (x, z, y0, y1, r0, r1, c, mat, o) => g.cyl(X + x, Z + z, Y + y0, Y + y1, r0, r1, c, R, mat, o);
    const ball = (x, y, z, r, c, mat, o) => g.ball(X + x, Y + y, Z + z, r, c, R, mat, o);
    const at = (x, y, z) => [X + x, Y + y, Z + z];
    const lampA = (x, y, z) => { ctx.A = at(x, y, z); };
    const lampB = (x, y, z) => { ctx.B = at(x, y, z); };

    const F = {
      rug(x0, z0, x1, z1, c, edge) { box(x0, 0.02, z0, x1, 0.09, z1, edge || c, M.CARPET, { occ: false, tess: 1 }); box(x0 + 0.35, 0.08, z0 + 0.35, x1 - 0.35, 0.12, z1 - 0.35, c, M.CARPET, { occ: false, tess: 1 }); },
      window(x, y, w, h) {
        g.quad(at(x, y, 0.07), [w, 0, 0], [0, h, 0], C.white, R, M.WINDOW, 1, true);
        const f = C.white;
        box(x - 0.25, y - 0.25, 0, x, y + h + 0.25, 0.28, f, 0, { occ: false }); box(x + w, y - 0.25, 0, x + w + 0.25, y + h + 0.25, 0.28, f, 0, { occ: false });
        box(x, y + h, 0, x + w, y + h + 0.25, 0.28, f, 0, { occ: false }); box(x - 0.4, y - 0.3, 0, x + w + 0.4, y, 0.5, f, 0, { occ: false });
        box(x + w / 2 - 0.07, y, 0, x + w / 2 + 0.07, y + h, 0.2, f, 0, { occ: false }); box(x, y + h * 0.55, 0, x + w, y + h * 0.55 + 0.12, 0.2, f, 0, { occ: false });
      },
      curtains(x, y, w, h, c) {
        for (const s of [x - 0.9, x + w - 0.2]) for (let i = 0; i < 4; i++) soft(s + i * 0.28, y - 1.2, 0.25, s + i * 0.28 + 0.3, y + h + 0.5, 0.62, 0.14, c, M.FABRIC, { occ: false });
        box(x - 1.2, y + h + 0.45, 0.35, x + w + 1.2, y + h + 0.58, 0.48, C.brass, M.METAL, { occ: false });
      },
      picture(x, y, w, h, a, b) {
        box(x, y, 0, x + w, y + h, 0.14, C.dark, 0, { occ: false }); box(x + 0.14, y + 0.14, 0.1, x + w - 0.14, y + h - 0.14, 0.17, a, 0, { occ: false });
        box(x + 0.14, y + 0.14, 0.12, x + w - 0.14, y + h * 0.42, 0.18, b, 0, { occ: false });
      },
      pendant(x, z, y, r = 0.75) { cyl(x, z, y + 0.5, H, 0.05, 0.05, C.dark, 0, { seg: 6, occ: false }); cyl(x, z, y, y + 0.75, r, r * 0.35, C.dark, M.METAL, { open: true, occ: false }); ball(x, y + 0.08, z, r * 0.62, C.white, M.LAMP_A, { occ: false }); lampA(x, y - 0.5, z); },
      ceiling(x, z, r = 1) { cyl(x, z, H - 0.42, H, r * 0.86, r, C.white, M.LAMP_A, { occ: false, seg: 24 }); g.cyl(X + x, Z + z, Y + H - 0.44, Y + H - 0.4, r * 0.86, 0.02, C.white, R, M.LAMP_A, { occ: false, seg: 24 }); g.quad(at(x - r * 0.7, H - 0.44, z - r * 0.7), [r * 1.4, 0, 0], [0, 0, r * 1.4], C.white, R, M.LAMP_A, 2); lampA(x, H - 1.3, z); },
      floorLamp(x, z, h = 5.4) { cyl(x, z, 0, 0.16, 0.7, 0.65, C.dark, M.METAL, { occ: false }); cyl(x, z, 0.1, h - 0.9, 0.07, 0.07, C.dark, M.METAL, { seg: 8, occ: false }); cyl(x, z, h - 1.1, h, 0.85, 0.6, C.white, M.LAMP_B, { occ: false, seg: 22 }); lampB(x, h - 0.5, z); },
      tableLamp(x, y, z) { cyl(x, z, y, y + 0.7, 0.28, 0.14, C.teal, 0, { occ: false, seg: 12 }); cyl(x, z, y + 0.65, y + 1.45, 0.58, 0.36, C.white, M.LAMP_B, { occ: false, seg: 18 }); lampB(x, y + 1.1, z); },
      plant(x, z, s = 1, y = 0) {
        cyl(x, z, y, y + 0.95 * s, 0.42 * s, 0.58 * s, C.pot, 0, { seg: 14 });
        for (let i = 0; i < 9; i++) { const a = i * 2.4, q = 0.2 + (i % 3) * 0.24; ball(x + Math.cos(a) * q * s, y + (1.35 + i * 0.16) * s, z + Math.sin(a) * q * s, [0.42 * s, 0.34 * s, 0.42 * s], [58 + (i % 3) * 16, 108 + (i % 4) * 12, 60], M.PINE, { occ: i < 3, wobble: 0.3, seg: 9, seed: i + 3 }); }
      },
      books(x, y, z, w, seed) {
        const r = rng(seed), pal = [C.rust, C.navy, C.sage, C.cream, C.red, C.teal, C.dark, C.sand];
        for (let u = x; u < x + w - 0.25;) { const t = 0.14 + r() * 0.16, h = 0.72 + r() * 0.42; if (r() > 0.1) box(u, y, z, u + t * 0.94, y + h, z + 0.72, pal[Math.floor(r() * 8)], 0, { occ: false, tess: 3 }); u += t; }
      },
      shelf(x, w, h, seed) {
        const n = Math.max(2, Math.round(h / 1.6));
        box(x, 0, 0.05, x + 0.15, h, 1.15, C.walnut, M.GRAIN); box(x + w - 0.15, 0, 0.05, x + w, h, 1.15, C.walnut, M.GRAIN);
        for (let i = 0; i <= n; i++) { const y = (h - 0.14) * (i / n); box(x, y, 0.05, x + w, y + 0.14, 1.15, C.walnut, M.GRAIN, { occ: i % 2 === 0 }); if (i < n) F.books(x + 0.2, y + 0.14, 0.15, w - 0.4, seed + i * 13); }
      },
      bed(x, z0, w, len, cover, pillows = 2) {
        box(x - 0.15, 0, z0, x + w + 0.15, 4.1, z0 + 0.35, C.walnut, M.GRAIN);
        box(x, 0.35, z0 + 0.3, x + w, 1.05, z0 + len, C.walnut, M.GRAIN);
        soft(x + 0.05, 0.95, z0 + 0.35, x + w - 0.05, 2.0, z0 + len - 0.05, 0.3, C.white, M.FABRIC);
        soft(x - 0.12, 0.85, z0 + 2.5, x + w + 0.12, 2.18, z0 + len + 0.08, 0.34, cover, M.FABRIC);
        soft(x - 0.14, 1.4, z0 + 2.15, x + w + 0.14, 2.26, z0 + 3.1, 0.3, C.cream, M.FABRIC, { occ: false });
        const pw = (w - 0.3) / pillows;
        for (let i = 0; i < pillows; i++) soft(x + 0.2 + i * pw, 1.9, z0 + 0.45, x + 0.05 + (i + 1) * pw, 2.65, z0 + 1.95, 0.36, [240, 238, 232], M.FABRIC, { occ: false });
      },
      nightstand(x, z) { box(x, 0, z, x + 1.5, 1.8, z + 1.4, C.walnut, M.GRAIN); box(x + 0.15, 0.95, z + 1.38, x + 1.35, 1.6, z + 1.46, C.oak, M.GRAIN, { occ: false }); ball(x + 0.75, 1.27, z + 1.5, 0.08, C.brass, M.METAL, { occ: false, seg: 8 }); },
      // seat rows face the back wall when flip is set (seen from behind)
      sofa(x, z, w, c, flip) {
        const d = 3, bz = flip ? z + d - 0.9 : z, sz = flip ? z : z + 0.8;
        soft(x, 0.25, z, x + w, 1.25, z + d, 0.2, c, M.FABRIC);
        soft(x, 0.5, bz, x + w, 2.75, bz + 0.9, 0.35, c, M.FABRIC);
        soft(x, 0.4, z, x + 0.85, 2.0, z + d, 0.35, c, M.FABRIC); soft(x + w - 0.85, 0.4, z, x + w, 2.0, z + d, 0.35, c, M.FABRIC);
        const n = Math.max(1, Math.round((w - 1.7) / 2.4)), q = (w - 1.7) / n;
        for (let i = 0; i < n; i++) soft(x + 0.86 + i * q, 1.1, sz, x + 0.84 + (i + 1) * q, 1.75, sz + 2.15, 0.25, c.map((v) => Math.min(255, v * 1.08)), M.FABRIC, { occ: false });
      },
      table(x0, z0, x1, z1, h, c = C.oak) { box(x0, h - 0.2, z0, x1, h, z1, c, M.GRAIN); for (const [a, b] of [[x0 + 0.1, z0 + 0.1], [x1 - 0.32, z0 + 0.1], [x0 + 0.1, z1 - 0.32], [x1 - 0.32, z1 - 0.32]]) box(a, 0, b, a + 0.22, h - 0.2, b + 0.22, c, M.GRAIN, { occ: false }); },
      chair(x, z, c, back = 1) { box(x, 1.45, z, x + 1.5, 1.65, z + 1.5, c, M.GRAIN); const b = back > 0 ? z + 1.36 : z; box(x, 1.6, b, x + 1.5, 3.3, b + 0.14, c, M.GRAIN); for (const [a, q] of [[0.05, 0.05], [1.3, 0.05], [0.05, 1.3], [1.3, 1.3]]) box(x + a, 0, z + q, x + a + 0.14, 1.5, z + q + 0.14, c, 0, { occ: false }); },
      deskChair(x, z) { cyl(x, z, 0.1, 0.3, 0.9, 0.2, C.dark, M.METAL, { seg: 5, occ: false }); cyl(x, z, 0.2, 1.5, 0.1, 0.1, C.steel, M.METAL, { seg: 8, occ: false }); soft(x - 0.9, 1.45, z - 0.85, x + 0.9, 1.9, z + 0.85, 0.2, C.dark, M.FABRIC); soft(x - 0.8, 2.1, z + 0.6, x + 0.8, 4.1, z + 0.95, 0.17, C.dark, M.FABRIC); },
      monitor(x, y, z, w = 2.3, h = 1.35) { cyl(x, z, y, y + 0.08, 0.5, 0.45, C.dark, M.METAL, { occ: false }); box(x - 0.08, y, z - 0.08, x + 0.08, y + 0.6, z + 0.02, C.dark, M.METAL, { occ: false }); box(x - w / 2, y + 0.45, z, x + w / 2, y + 0.45 + h, z + 0.12, C.black, 0, { occ: false }); g.quad(at(x - w / 2 + 0.07, y + 0.52, z + 0.125), [w - 0.14, 0, 0], [0, h - 0.14, 0], C.blue, R, M.SCREEN, 2, true); },
      tv(x, y, w, z = 0) {
        const h = w * 0.565;
        box(x - 0.2, y - 0.2, z + 0.02, x + w + 0.2, y + h + 0.2, z + 0.1, C.white, M.LAMP_C, { occ: false, tess: 1 });
        box(x, y, z + 0.12, x + w, y + h, z + 0.42, C.black, 0, { occ: false });
        g.quad(at(x + 0.09, y + 0.09, z + 0.43), [w - 0.18, 0, 0], [0, h - 0.18, 0], C.black, R, M.TV, 1, true);
        ctx.C = at(x + w / 2, y + h / 2, z + 1.5);
      },
      fireplace(x, w = 4.4) {
        box(x, 0, 0, x + w, H, 0.9, [146, 92, 76], M.BRICK); box(x - 0.4, 4.1, 0, x + w + 0.4, 4.45, 1.5, C.walnut, M.GRAIN); box(x - 0.2, 0, 0.8, x + w + 0.2, 0.28, 2.2, C.grey, M.CONCRETE);
        box(x + 0.7, 0.4, 0.86, x + w - 0.7, 3.2, 1.0, C.black, 0, { occ: false }); g.quad(at(x + 0.85, 0.5, 1.01), [w - 1.7, 0, 0], [0, 2.5, 0], C.black, R, M.FIRE, 1, true);
        cyl(x + 0.9, 0.7, 4.45, 5.1, 0.2, 0.14, C.brass, M.METAL, { occ: false }); F.picture(x + w / 2 - 0.9, 5.1, 1.8, 1.5, C.sand, C.teal);
        ctx.fire = at(x + w / 2, 1.6, 2.4);
      },
      tree(x, z, h = 7.6) {
        cyl(x, z, 0, 1, 0.24, 0.2, C.walnut, 0, { seg: 8, occ: false });
        for (let i = 0; i < 6; i++) { const y = 0.8 + i * (h - 1.6) / 6.4, r = 2.05 * (1 - i / 6.6); cyl(x, z, y, y + (h - 1.4) / 4, r, r * 0.22, [36 + i * 3, 86 + i * 5, 52], M.PINE, { seg: 16, occ: i < 5, open: true }); }
        const r = rng(91);
        for (let i = 0; i < 90; i++) { const t = r(), a = r() * 6.283, y = 1 + t * (h - 2.2), q = 2.0 * (1 - t * 0.93) * (0.86 + 0.14 * r()); ball(x + Math.cos(a) * q, y, z + Math.sin(a) * q, 0.095, [r() * 255, 0, 0], M.TREE_LIGHT, { occ: false, seg: 6 }); }
        for (let i = 0; i < 10; i++) {                                         // the star on top
          const pt = (k) => { const a = Math.PI / 2 + (k * Math.PI) / 5, q = k % 2 ? 0.27 : 0.68; return at(x + Math.cos(a) * q, h - 0.05 + Math.sin(a) * q, z); };
          g.tri(at(x, h - 0.05, z + 0.2), pt(i), pt(i + 1), C.brass, R, M.STAR); g.tri(at(x, h - 0.05, z - 0.2), pt(i + 1), pt(i), C.brass, R, M.STAR);
        }
        const gift = [[C.red, -1.6, 1.3, 0.9], [C.navy, 0.8, 1.9, 1.1], [C.sage, 1.9, 0.6, 0.8]];
        for (const [c, dx, dz, s] of gift) { box(x + dx, 0, z + dz, x + dx + s, s * 0.75, z + dz + s, c); box(x + dx + s * 0.42, 0, z + dz - 0.01, x + dx + s * 0.58, s * 0.76, z + dz + s + 0.01, C.cream, 0, { occ: false }); }
        ctx.tree = at(x, h * 0.45, z + 2);
      },
      counter(x0, x1, z1 = 2.1) { box(x0, 0.3, 0, x1, 2.8, z1, [92, 116, 122], M.PLAIN); box(x0, 0, 0, x1, 0.3, z1 - 0.25, C.dark, 0, { occ: false }); box(x0 - 0.05, 2.8, 0, x1 + 0.05, 3.0, z1 + 0.12, [236, 234, 228], M.CONCRETE); for (let x = x0; x < x1 - 0.8; x += 1.5) { const e = Math.min(x1, x + 1.5); box(x + 0.08, 0.42, z1, e - 0.08, 2.68, z1 + 0.06, [104, 130, 136], 0, { occ: false }); box(e - 0.32, 1.9, z1 + 0.05, e - 0.24, 2.4, z1 + 0.13, C.brass, M.METAL, { occ: false }); } },
      washer(x, c, z = 0.3) { soft(x, 0, z, x + 2.5, 3.3, z + 2.6, 0.14, c); cyl2(x + 1.25, 1.65, z + 2.6, 0.92, C.steel, 0.1); cyl2(x + 1.25, 1.65, z + 2.66, 0.72, [40, 50, 66], 0.1); box(x + 0.2, 2.85, z + 2.58, x + 2.3, 3.15, z + 2.63, C.dark, 0, { occ: false }); },
    };
    // a disc facing the viewer (washer doors, clocks)
    function cyl2(x, y, z, r, c, t) {
      const seg = 24, m = g.vert(at(x, y, z + t), [0, 0, 1], c, R, M.METAL), s = g.count;
      for (let i = 0; i <= seg; i++) { const a = (i / seg) * Math.PI * 2; g.vert(at(x + Math.cos(a) * r, y + Math.sin(a) * r, z + t), [0, 0, 1], c, R, M.METAL); }
      for (let i = 0; i < seg; i++) g.ix.push(m, s + i, s + i + 1);
    }
    const mid = W / 2;
    const T = {
      bedroom() {
        const bw = Math.min(6, W * 0.42), bx = W * 0.36;
        F.window(W * 0.8 - 1.2, 3.8, 2.4, 3.6); F.curtains(W * 0.8 - 1.2, 3.8, 2.4, 3.6, C.navy);
        F.rug(bx - 1.6, 3.6, bx + bw + 1.6, 10.6, C.sand, C.cream); F.bed(bx, 0.15, bw, 7.4, C.navy);
        F.nightstand(bx - 1.95, 0.3); F.nightstand(bx + bw + 0.45, 0.3); F.tableLamp(bx - 1.2, 1.8, 0.95);
        F.picture(bx + bw / 2 - 1.5, 5.3, 3, 1.9, C.rust, C.sand);
        box(0.05, 0, 5.6, 1.7, 3.2, 10.4, C.oak, M.GRAIN); F.plant(0.9, 11.8, 1.05); F.ceiling(mid, D * 0.5);
      },
      spare() {
        F.window(W * 0.66, 4, 2.6, 3.4); F.shelf(0.4, 3, Math.min(7.2, H - 1.8), 11); F.rug(3.6, 5, W - 1.2, 11, C.teal, C.cream);
        const w = 4; F.bed(W - w - 0.5, 0.15, w, 6.8, C.rust, 1); F.floorLamp(W - w - 1.8, 1.4, 5.2);
        soft(1, 0.4, 7.4, 3.6, 1.5, 9.8, 0.5, C.sage, M.FABRIC); F.ceiling(mid, D * 0.55);
      },
      bath() {
        for (const s of [0, 1]) box(0.02, 0, s ? 0.02 : 0, W - 0.02, 4.6, s ? 0.08 : 0.05, [214, 230, 230], M.TILE, { occ: false });
        soft(0.3, 0, 0.5, 3.3, 2, 6.6, 0.4, C.white); soft(0.65, 1.7, 0.85, 2.95, 2.06, 6.2, 0.3, [176, 208, 218], 0, { occ: false });
        const v = Math.min(3.6, W * 0.4), vx = W - v - 0.3;
        box(vx, 0.3, 0.1, vx + v, 2.7, 2.1, C.oak, M.GRAIN); box(vx - 0.08, 2.7, 0.1, vx + v + 0.08, 2.9, 2.2, C.white); soft(vx + v / 2 - 0.8, 2.85, 0.55, vx + v / 2 + 0.8, 3.15, 1.75, 0.14, [250, 250, 250], 0, { occ: false });
        cyl(vx + v / 2, 0.45, 2.9, 3.7, 0.07, 0.07, C.steel, M.METAL, { seg: 8, occ: false });
        box(vx + 0.2, 4.3, 0.02, vx + v - 0.2, 7.4, 0.12, C.brass, M.METAL, { occ: false }); box(vx + 0.32, 4.42, 0.05, vx + v - 0.32, 7.28, 0.15, [150, 176, 190], M.METAL, { occ: false });
        box(vx + 0.4, 7.7, 0.05, vx + v - 0.4, 8.0, 0.4, C.white, M.LAMP_B, { occ: false }); lampB(vx + v / 2, 7.4, 1.4);
        soft(W * 0.5 - 0.7, 0, 0.3, W * 0.5 + 0.7, 1.45, 2.6, 0.35, C.white); soft(W * 0.5 - 0.8, 1.2, 0.15, W * 0.5 + 0.8, 3, 0.9, 0.2, C.white);
        F.rug(W * 0.42, 5.4, W - 0.8, 9, C.teal, C.white); F.plant(W - 1.1, 11.4, 0.8); F.ceiling(mid, D * 0.5, 0.8);
      },
      kitchen() {
        const fr = 2.9, wx = W * 0.42;
        soft(0.3, 0, 0.1, 0.3 + fr, 6.6, 2.7, 0.12, C.steel, M.METAL); box(0.45, 2.45, 2.68, 0.15 + fr, 2.52, 2.73, C.dark, 0, { occ: false }); box(2.75, 2.9, 2.7, 2.87, 5.2, 2.86, C.dark, M.METAL, { occ: false });
        F.counter(fr + 0.6, W - 0.2);
        box(fr + 0.6, 3, 0, W - 0.2, 5.1, 0.08, [226, 232, 230], M.TILE, { occ: false });
        F.window(wx, 4.0, 3.4, 3.2);
        for (const [a, b] of [[fr + 0.6, wx - 0.6], [wx + 4.0, W - 0.2]]) if (b - a > 1.2) { box(a, 5.3, 0, b, 8.1, 1.25, [232, 228, 216]); for (let x = a; x < b - 0.7; x += 1.5) box(x + 0.07, 5.4, 1.25, Math.min(b, x + 1.5) - 0.07, 8.0, 1.31, [242, 239, 230], 0, { occ: false }); }
        const sx = W - 5.2; box(sx, 0.35, 0, sx + 2.6, 3.06, 2.26, C.dark, M.METAL); box(sx + 0.25, 0.7, 2.25, sx + 2.35, 2.2, 2.31, [30, 32, 38], 0, { occ: false }); for (const q of [0.7, 1.9]) cyl(sx + q, 1.1, 3.05, 3.12, 0.42, 0.42, C.black, 0, { occ: false });
        cyl(sx + 0.75, 1.1, 3.12, 3.8, 0.42, 0.45, C.red, 0, { seg: 14, occ: false });
        F.rug(W * 0.24, 5.2, W * 0.8, 11.8, C.sage, C.cream);
        const ix = W * 0.32, iw = W * 0.4; box(ix, 0, 6.6, ix + iw, 2.85, 9.4, [92, 116, 122]); box(ix - 0.35, 2.85, 6.3, ix + iw + 0.35, 3.1, 9.8, C.oak, M.GRAIN);
        for (let i = 0; i < 3; i++) { const x = ix + iw * (0.18 + i * 0.32); cyl(x, 10.9, 0, 1.95, 0.5, 0.08, C.dark, M.METAL, { seg: 10, occ: false }); cyl(x, 10.9, 1.9, 2.15, 0.58, 0.62, C.walnut, M.GRAIN, { seg: 18 }); }
        cyl(ix + iw * 0.5, 7.9, 3.1, 3.4, 0.4, 0.75, C.cream, 0, { seg: 18, occ: false }); for (let i = 0; i < 5; i++) ball(ix + iw * 0.5 + Math.cos(i * 1.3) * 0.36, 3.5, 7.9 + Math.sin(i * 1.3) * 0.36, 0.22, i % 2 ? [206, 74, 50] : [222, 160, 58], 0, { occ: false, seg: 10 });
        F.pendant(ix + iw * 0.2, 8, 6.9, 0.72); F.pendant(ix + iw * 0.8, 8, 6.9, 0.72); lampA(ix + iw * 0.5, 6.7, 8);
        F.plant(W - 1.2, 11.2, 1.15); lampB(fr + 2.5, 4.9, 1.8);
      },
      living() {
        const tw = Math.min(7.1, W * 0.42), fire = props.has("fireplace"), tree = props.has("tree") || props.has("star");
        const tx = fire ? W * 0.29 : mid - tw / 2;
        F.tv(tx, 3.7, tw); box(tx - 0.4, 0.3, 0.2, tx + tw + 0.4, 1.7, 1.9, C.walnut, M.GRAIN); box(tx - 0.3, 0, 0.4, tx + tw + 0.3, 0.3, 1.7, C.dark, 0, { occ: false });
        soft(tx + 0.4, 1.7, 0.6, tx + tw - 0.4, 2.1, 1.2, 0.15, C.black, 0, { occ: false });
        if (fire) F.fireplace(W - 5.1); else F.shelf(W - 3.4, 3, 7, 5);
        F.rug(W * 0.2, 4, W * 0.76, 11.6, C.rust, C.sand); F.sofa(W * 0.27, 9.0, Math.min(8, W * 0.42), C.teal, true);
        F.table(W * 0.33, 5.2, W * 0.6, 7.2, 1.35); F.books(W * 0.36, 1.35, 5.9, 0.9, 3);
        if (tree) F.tree(2.5, 3, Math.min(8.6, H - 2.2)); else F.plant(1.5, 1.7, 1.5);
        F.floorLamp(tree ? 1.5 : W * 0.2, tree ? 9.6 : 2, 5.6);
        if (W > 15) { soft(W - 3.7, 0.3, 7.6, W - 0.6, 1.6, 10.4, 0.35, C.sand, M.FABRIC); soft(W - 1.4, 0.4, 7.6, W - 0.5, 3, 10.4, 0.35, C.sand, M.FABRIC); }
        F.ceiling(mid, D * 0.45, 1.1);
      },
      server() {
        const rx = 0.6, rh = 5.6; box(rx, 0.25, 0.4, rx + 3, rh, 3.9, C.dark, M.METAL); g.quad(at(rx + 0.18, 0.45, 3.92), [2.64, 0, 0], [0, rh - 0.65, 0], C.dark, R, M.RACK, 1, true);
        for (const q of [0.1, 2.6]) box(rx + q, 0, 0.6, rx + q + 0.3, 0.25, 3.7, C.black, 0, { occ: false });
        ctx.fan = at(rx + 1.5, rh + 0.12, 2.2); cyl(rx + 1.5, 2.2, rh, rh + 0.1, 1.05, 1.05, C.black, 0, { occ: false, seg: 24 });
        const dx = Math.max(4.2, W - 5.6), dw = W - dx - 0.3; F.table(dx, 0.3, dx + dw, 2.9, 2.6, C.oak);
        if (dw > 4.3) { F.monitor(dx + dw * 0.28, 2.6, 0.95, 2.2); F.monitor(dx + dw * 0.76, 2.6, 0.95, 2.2); } else F.monitor(dx + dw / 2, 2.6, 0.95, Math.min(2.6, dw - 0.4));
        box(dx + dw / 2 - 0.9, 2.6, 1.8, dx + dw / 2 + 0.9, 2.7, 2.4, C.black, 0, { occ: false }); F.deskChair(dx + dw / 2, 4.9);
        F.rug(dx - 0.6, 3.4, W - 0.5, 8.4, C.navy, C.blue); F.picture(dx + dw * 0.3, 6.2, 2.2, 1.5, C.blue, C.dark);
        soft(dx + dw - 0.5, 2.6, 0.4, dx + dw - 0.05, 3.5, 0.85, 0.2, C.white, M.LAMP_B, { occ: false }); lampB(dx + dw - 0.7, 4.2, 1.9);
        box(0.5, 0, 9.4, 2.6, 1.6, 11.5, [176, 138, 96]); box(0.7, 1.6, 9.7, 2.3, 2.8, 11.2, [190, 150, 106]); F.ceiling(mid, D * 0.55, 0.9);
      },
      office() {
        F.window(W * 0.56, 4.2, 3, 3.2); F.shelf(0.4, Math.min(4.4, W * 0.3), Math.min(7.6, H - 1.6), 23);
        const x = W * 0.42, w = Math.min(7, W * 0.46); F.rug(x - 0.8, 3.6, x + w + 0.6, 10, C.navy, C.sand); F.table(x, 3.6, x + w, 6, 2.6); F.monitor(x + w * 0.35, 2.6, 4.2, 2.6); F.tableLamp(x + w - 0.8, 2.6, 4.4); F.deskChair(x + w * 0.4, 7.6);
        F.plant(W - 1.3, 1.6, 1.3); F.ceiling(mid, D * 0.5);
      },
      laundry() {
        F.washer(0.5, C.white); if (W > 5.8) F.washer(3.1, [214, 218, 222]);
        const e = Math.min(W - 0.4, 5.8); box(0.4, 3.34, 0.2, e, 3.54, 3, C.oak, M.GRAIN); box(0.4, 6, 0.05, W - 0.5, 6.18, 1.3, C.oak, M.GRAIN);
        for (let i = 0; i < 4; i++) { const x = 0.7 + i * (W - 1.8) / 3.6; i % 2 ? cyl(x + 0.4, 0.7, 6.18, 7.3, 0.36, 0.34, [C.blue, C.rust, C.sage, C.cream][i], 0, { seg: 14, occ: false }) : box(x, 6.18, 0.3, x + 1, 7, 1.1, [C.sand, C.rust, C.teal][i / 2]); }
        soft(W - 2.6, 0, 5.4, W - 0.5, 1.9, 7.3, 0.3, C.sand, M.FABRIC); soft(W - 2.4, 1.6, 5.6, W - 0.7, 2.4, 7.1, 0.4, C.white, M.FABRIC, { occ: false });
        F.rug(1, 5, W - 3, 9.4, C.blue, C.white); F.ceiling(mid, D * 0.5, 0.8);
      },
      entry() {
        F.rug(W * 0.2, 5, W * 0.8, 12.4, C.rust, C.navy); box(0.8, 1.9, 0.1, 5.4, 2.1, 1.4, C.oak, M.GRAIN); for (const x of [0.9, 5.1]) box(x, 0, 0.2, x + 0.2, 1.9, 1.3, C.dark, M.METAL, { occ: false });
        for (let i = 0; i < 3; i++) soft(1.1 + i * 1.35, 0, 0.3, 2.0 + i * 1.35, 0.55, 1.3, 0.2, [C.dark, C.rust, C.sand][i], 0, { occ: false });
        box(0.8, 5.3, 0, 5.4, 5.7, 0.16, C.walnut, M.GRAIN, { occ: false }); for (let i = 0; i < 4; i++) { const x = 1.3 + i * 1.15; box(x, 5.1, 0.12, x + 0.1, 5.4, 0.45, C.brass, M.METAL, { occ: false }); if (i !== 2) soft(x - 0.42, 2.9, 0.18, x + 0.52, 5.3, 0.65, 0.22, [C.navy, C.red, C.sage, C.dark][i], M.FABRIC, { occ: false }); }
        F.pendant(W * 0.55, D * 0.5, H - 3.2, 0.9); F.plant(W - 1.1, 1.3, 1.2);
      },
      garage() {
        box(W * 0.3, 0, 0.1, W - 0.5, 3, 2.3, C.oak, M.GRAIN); box(W * 0.3 - 0.1, 3, 0, W - 0.4, 3.2, 2.5, C.walnut, M.GRAIN); box(W * 0.3, 4, 0, W - 0.5, 6.8, 0.1, [120, 104, 82], 0, { occ: false });
        for (let i = 0; i < 7; i++) { const x = W * 0.34 + i * (W * 0.62 - 0.6) / 7; box(x, 4.5 + (i % 3) * 0.3, 0.1, x + 0.16, 6, 0.24, [C.red, C.steel, C.brass][i % 3], M.METAL, { occ: false }); if (i % 2) box(x - 0.2, 5.8, 0.1, x + 0.36, 6.2, 0.3, C.steel, M.METAL, { occ: false }); }
        box(W * 0.6, 3.2, 0.5, W * 0.6 + 1.6, 4.1, 1.5, C.red, M.METAL);
        for (let i = 0; i < 4; i++) { box(0.3, 0.2 + i * 1.75, 0.1, W * 0.26, 0.34 + i * 1.75, 2, C.steel, M.METAL, { occ: i < 2 }); if (i < 3) { box(0.5, 0.34 + i * 1.75, 0.4, 1.9, 1.4 + i * 1.75, 1.8, [[176, 138, 96], C.blue, C.sand][i]); box(2.2, 0.34 + i * 1.75, 0.4, W * 0.25, 1.2 + i * 1.75, 1.8, [C.teal, [190, 150, 106], C.grey][i]); } }
        for (const x of [W * 0.42, W * 0.42 + 3.1]) { ring(x, 1.25, 8, 1.2); } bar(W * 0.42, 1.25, W * 0.42 + 1.1, 2.7); bar(W * 0.42 + 1.1, 2.7, W * 0.42 + 2.7, 2.8); bar(W * 0.42 + 2.7, 2.8, W * 0.42 + 3.1, 1.25); bar(W * 0.42 + 1.1, 2.7, W * 0.42 + 1.4, 1.1); bar(W * 0.42 + 1.4, 1.1, W * 0.42 + 2.7, 2.6); bar(W * 0.42, 1.25, W * 0.42 + 1.4, 1.1); bar(W * 0.42 + 2.65, 2.7, W * 0.42 + 2.5, 3.5); soft(W * 0.42 + 0.7, 2.85, 7.85, W * 0.42 + 1.5, 3.05, 8.15, 0.1, C.black, 0, { occ: false });
        F.ceiling(mid, D * 0.5, 0.9);
      },
      dining() {
        F.window(W * 0.6, 4, 3, 3.4); F.rug(mid - 4.4, 3.6, mid + 4.4, 11.4, C.navy, C.sand); F.table(mid - 3, 5.6, mid + 3, 8.8, 2.6, C.walnut);
        for (const x of [mid - 2.4, mid + 0.9]) { F.chair(x, 3.9, C.oak, -1); F.chair(x, 9.1, C.oak, 1); } F.pendant(mid, 7.2, 6.4, 1.1); F.plant(1.4, 1.6, 1.4); F.picture(1.6, 5, 2.4, 2, C.rust, C.cream);
      },
      room() {
        F.window(W * 0.58, 4, 2.8, 3.4); F.rug(W * 0.2, 4, W * 0.8, 11, C.sage, C.cream); F.shelf(0.4, Math.min(3.4, W * 0.3), Math.min(7, H - 1.8), 31);
        F.sofa(W * 0.42, 1.2, Math.min(6, W * 0.46), C.rust); F.table(W * 0.44, 5.4, W * 0.44 + 3, 7.2, 1.35); F.plant(W - 1.2, 10.5, 1.2); F.floorLamp(W * 0.36, 1.6, 5.4); F.ceiling(mid, D * 0.5);
      },
    };
    function bar(x0, y0, x1, y1) {                      // a thin bicycle tube in the z = 8 plane
      const d = norm([x1 - x0, y1 - y0, 0]), p = [-d[1] * 0.07, d[0] * 0.07, 0], u = [x1 - x0, y1 - y0, 0];
      g.quad(at(x0 - p[0], y0 - p[1], 8.07), u, [p[0] * 2, p[1] * 2, 0], C.red, R, M.METAL, 9); g.quad(at(x0 + p[0], y0 + p[1], 8.07), u, [0, 0, -0.14], C.red, R, M.METAL, 9);
    }
    function ring(x, y, z, r) {
      const seg = 28, s = g.count;
      for (let i = 0; i <= seg; i++) { const a = (i / seg) * 6.2832, c = Math.cos(a), q = Math.sin(a); g.vert(at(x + c * r, y + q * r, z), [0, 0, 1], C.black, R, 0); g.vert(at(x + c * (r - 0.14), y + q * (r - 0.14), z), [0, 0, 1], C.black, R, 0); }
      for (let i = 0; i < seg; i++) { const a = s + i * 2; g.ix.push(a, a + 2, a + 1, a + 1, a + 2, a + 3); }
    }
    T[ctx.kind]();
    if (props.has("fan") && !ctx.fan) { ctx.fan = at(W - 1.6, H - 1, 3); }
    if (ctx.climate) { box(W * 0.62, 4.6, 0, W * 0.62 + 0.75, 5.35, 0.14, C.black, 0, { occ: false }); g.quad(at(W * 0.62 + 0.06, 4.66, 0.145), [0.63, 0, 0], [0, 0.63, 0], C.white, R, M.THERMO, 1, true); }
    if (ctx.cams) { cyl(W - 0.9, 0.9, H - 0.5, H, 0.3, 0.3, C.white, 0, { occ: false }); ball(W - 0.9, H - 0.55, 0.9, 0.26, C.black, M.CAM, { occ: false }); }
  }

  // ------------------------------------------------------------------------------------------------ the whole scene
  function buildScene(house, tess) {
    const g = new Mesh(tess), indoor = house.rooms.filter((r) => r.type !== "door" && r.type !== "yard"), doors = house.rooms.filter((r) => r.type === "door"), yards = house.rooms.filter((r) => r.type === "yard");
    if (!indoor.length) return null;
    const groundPx = doors.length ? doors[0].shape.y + doors[0].shape.h : yards.length ? yards[0].shape.y + yards[0].shape.h
      : Math.max(...indoor.map((r) => r.shape.y + r.shape.h));
    const ux = (px) => (px - 500) / 10, uy = (py) => (groundPx - py) / 10;
    const rooms = indoor.map((r, i) => ({ r, id: r.id, i: i + 1, x0: ux(r.shape.x), x1: ux(r.shape.x + r.shape.w), y0: uy(r.shape.y + r.shape.h), y1: uy(r.shape.y) }));
    const lamps = [], roomOf = new Map(rooms.map((q) => [q.id, q]));
    const minX = Math.min(...rooms.map((q) => q.x0)), maxX = Math.max(...rooms.map((q) => q.x1)), minY = Math.min(0, ...rooms.map((q) => q.y0));
    let topY = Math.max(...rooms.map((q) => q.y1));
    const siding = [158, 170, 184], trim = [226, 228, 230], roofC = [70, 78, 96];

    for (const q of rooms) {
      const { x0, x1, y0, y1, i } = q, t = WALL, a = x0 + t, b = x1 - t, c = y0 + t, d = y1 - t, z = -DEPTH + t;
      const kind = kindOf(q.r), [wall, floor, fmat] = STYLE[kind], W = b - a, H = d - c, D = DEPTH - t;
      g.quad([a, c, z], [W, 0, 0], [0, H, 0], wall, i, M.PLAIN);                                             // back wall
      g.quad([a, c, 0], [0, 0, -D], [0, H, 0], wall.map((v) => v * 0.94), i, M.PLAIN); g.quad([b, c, z], [0, 0, D], [0, H, 0], wall.map((v) => v * 0.94), i, M.PLAIN);
      g.quad([a, c, 0], [W, 0, 0], [0, 0, -D], floor, i, fmat); g.quad([a, d, z], [W, 0, 0], [0, 0, D], [236, 234, 230], i, M.PLAIN);
      const sk = [238, 236, 230];                                                                                  // skirting
      g.box(a, c, z, b, c + 0.45, z + 0.1, sk, i, 0, { occ: false, skip: "bd" });
      for (const [ax, bx] of [[a, a + 0.1], [b - 0.1, b]]) g.box(ax, c, z, bx, c + 0.45, -0.02, sk, i, 0, { occ: false, skip: "bd" });
      // the cut through walls and floors
      g.quad([x0, y0, 0.02], [x1 - x0, 0, 0], [0, t, 0], trim, i, M.TRIM, 1); g.quad([x0, d, 0.02], [x1 - x0, 0, 0], [0, t, 0], trim, i, M.TRIM, 1);
      g.quad([x0, c, 0.02], [t, 0, 0], [0, H, 0], trim, i, M.TRIM, 1); g.quad([b, c, 0.02], [t, 0, 0], [0, H, 0], trim, i, M.TRIM, 1);
      // outside faces
      const low = Math.max(y0, minY);
      g.quad([x0, low, -DEPTH], [0, 0, DEPTH], [0, y1 - low, 0], siding, 0, M.SIDING, 1.4); g.quad([x1, low, 0], [0, 0, -DEPTH], [0, y1 - low, 0], siding, 0, M.SIDING, 1.4);
      g.quad([x1, low, -DEPTH], [x0 - x1, 0, 0], [0, y1 - low, 0], siding, 0, M.SIDING, 1.4); g.quad([x0, y1, 0], [x1 - x0, 0, 0], [0, 0, -DEPTH], roofC, 0, M.SHINGLE, 1.4);
      if (y1 > 4) g.quad([x1 - (x1 - x0) * 0.3, Math.max(y1 - 6, y0 + 3), -DEPTH - 0.03], [-(x1 - x0) * 0.4, 0, 0], [0, 3, 0], C.white, i, M.XWINDOW, 2, true);
      g.block(0, [x0 + 0.1, y0, -DEPTH + 0.1, x1 - 0.1, y1, -0.1]);
      const items = q.r.items || [], props = new Set(items.filter((it) => it.kind === "prop").map((it) => it.prop));
      const ctx = { room: i, W, H, D, x: a, y: c, kind, props, climate: items.some((it) => it.kind === "climate"), cams: (q.r.cameras || []).length, A: null, B: null, C: null };
      furnish(g, ctx);
      const mid = [(a + b) / 2, d - 1.4, -DEPTH / 2];
      Object.assign(q, { kind, box: [a, c, z, b, d, 0], A: ctx.A || mid, B: ctx.B || ctx.A || mid, C: ctx.C || ctx.fire || ctx.tree || ctx.B || mid, hasTv: !!ctx.C, fire: ctx.fire, tree: ctx.tree, fan: ctx.fan, stand: [a + W * (kind === "living" ? 0.8 : 0.72), c, -1.7] });
    }

    // roofs: each layout polygon becomes a gabled volume with overhanging slabs
    for (const text of house.roofs || []) {
      const p = String(text).trim().split(/\s+/).map((q) => q.split(",").map(Number)).map(([x, y]) => [ux(x), uy(y)]);
      if (p.length < 3 || p.flat().some(isNaN)) continue;
      const base = Math.min(...p.map((q) => q[1])), area = p.reduce((s, q, i) => { const n = p[(i + 1) % p.length]; return s + q[0] * n[1] - n[0] * q[1]; }, 0);
      if (area < 0) p.reverse();
      topY = Math.max(topY, ...p.map((q) => q[1]));
      p.forEach((q, i) => {                                              // an eave that would run into a taller room stops at its wall
        const top = [p[(i + 1) % p.length], p[(i + p.length - 1) % p.length]].find((n) => n[1] > q[1] + 0.5);
        const wall = top && rooms.find((r) => q[0] > r.x0 && q[0] < r.x1 && r.y1 > q[1] + 0.8 && r.y0 < q[1] && (top[0] < r.x0 || top[0] > r.x1));
        if (wall) { const x = top[0] < q[0] ? wall.x0 : wall.x1, k = (x - top[0]) / (q[0] - top[0]); q[1] = top[1] + (q[1] - top[1]) * k; q[0] = x; }
      });
      const cx = p.reduce((s, q) => s + q[0], 0) / p.length, cy = p.reduce((s, q) => s + q[1], 0) / p.length;
      for (let i = 1; i < p.length - 1; i++) { g.tri([p[0][0], p[0][1], -0.35], [p[i][0], p[i][1], -0.35], [p[i + 1][0], p[i + 1][1], -0.35], siding, 0, M.SIDING); g.tri([p[0][0], p[0][1], -DEPTH], [p[i + 1][0], p[i + 1][1], -DEPTH], [p[i][0], p[i][1], -DEPTH], siding, 0, M.SIDING); }
      p.forEach((q, i) => {
        const n = p[(i + 1) % p.length];
        if (Math.min(q[1], n[1]) < cy && Math.max(q[1], n[1]) < cy) return;                                   // the eaves line
        const [s, e] = [q, n], k = 0.45, u = [s[0] - e[0], s[1] - e[1], 0], up = norm(cross([0, 0, -1], u)), f = up[1] < 0 ? -1 : 1, off = [up[0] * k * f, up[1] * k * f, 0];
        const z0 = 0.9, len = DEPTH + 1.8, a = [s[0], s[1], z0], b = [e[0], e[1], z0], at = (v, w = 0) => [v[0] + off[0], v[1] + off[1], v[2] + w];
        const right = (s[0] + e[0]) / 2 > cx;
        if (right) g.quad(at(e[1] < s[1] ? b : a), sub([0, 0, 0], [0, 0, len]), sub(e[1] < s[1] ? a : b, e[1] < s[1] ? b : a), roofC, 0, M.SHINGLE, 1.2);
        else g.quad(at(e[1] < s[1] ? b : a, -len), [0, 0, len], sub(e[1] < s[1] ? a : b, e[1] < s[1] ? b : a), roofC, 0, M.SHINGLE, 1.2);
        const lo = e[1] < s[1] ? b : a, hi = e[1] < s[1] ? a : b;
        const back0 = [lo[0], lo[1], z0 - len]; g.quad(back0, sub(hi, lo), [0, 0, len], trim, 0, M.PLAIN, 3); g.quad(back0, [0, 0, len], sub(hi, lo), trim, 0, M.PLAIN, 3);      // the underside
        if (right) { g.quad(at(lo), sub([0, 0, 0], off), sub(hi, lo), trim, 0, M.PLAIN, 3); g.quad(lo, sub(hi, lo), off, trim, 0, M.PLAIN, 3); } else { g.quad(lo, off, sub(hi, lo).map((v) => v), trim, 0, M.PLAIN, 3); g.quad(at(lo), sub([0, 0, 0], off), sub(hi, lo), trim, 0, M.PLAIN, 3); }
        g.quad([lo[0], lo[1], z0 - len], right ? [0, 0, len] : off, right ? off : [0, 0, len], trim, 0, M.PLAIN, 3); g.quad([lo[0], lo[1], z0 - len], right ? off : [0, 0, len], right ? [0, 0, len] : off, trim, 0, M.PLAIN, 3);
      });
      const w = (Math.max(...p.map((q) => q[0])) - Math.min(...p.map((q) => q[0]))), r = Math.min(1.1, w * 0.05), y = cy - 0.1;   // attic window
      if (Math.max(...p.map((q) => q[1])) - base > 5) { g.box(cx - r - 0.25, y - r - 0.25, -0.4, cx + r + 0.25, y + r + 0.25, -0.2, trim, 0, 0, { occ: false }); g.box(cx - r, y - r, -0.3, cx + r, y + r, -0.16, [34, 44, 62], 0, M.METAL, { occ: false }); g.box(cx - 0.06, y - r, -0.2, cx + 0.06, y + r, -0.1, trim, 0, 0, { occ: false }); g.box(cx - r, y - 0.06, -0.2, cx + r, y + 0.06, -0.1, trim, 0, 0, { occ: false }); }
      g.block(0, [cx - w * 0.3, base, -DEPTH, cx + w * 0.3, cy, -0.4]);
    }
    if (Array.isArray(house.chimney)) {
      const [x, y, w, h] = house.chimney, a = ux(x), b = uy(y);
      g.box(a, b - h / 10, -DEPTH * 0.6, a + w / 10, b, -DEPTH * 0.6 + 2.4, [150, 96, 80], 0, M.BRICK); g.box(a - 0.25, b, -DEPTH * 0.6 - 0.25, a + w / 10 + 0.25, b + 0.4, -DEPTH * 0.6 + 2.65, C.grey, 0, M.CONCRETE);
    }

    // the ground: one block of earth, cut open in front of any room below ground level
    const left = minX - 5, right = Math.max(maxX + 4, ...yards.map((y) => ux(y.shape.x + y.shape.w) + 2)), back = -DEPTH - 10, front = 9, deep = minY - 2.4;
    const pits = [];
    for (const q of rooms.filter((r) => r.y0 < -0.5).sort((a, b) => a.x0 - b.x0)) { const l = pits[pits.length - 1]; if (l && q.x0 <= l[1] + 1) { l[1] = Math.max(l[1], q.x1); l[2] = Math.min(l[2], q.y0); } else pits.push([q.x0, q.x1, q.y0]); }
    const grass = [92, 128, 70], soil = [112, 92, 74];
    g.quad([left, 0, -DEPTH], [right - left, 0, 0], [0, 0, back + DEPTH], grass, 0, M.GRASS, 1.5);
    let cur = left; const flat = [];
    for (const [a, b] of pits) { if (a > cur) flat.push([cur, a]); cur = b; } if (right > cur) flat.push([cur, right]);
    for (const [a, b] of flat) {
      const open = pits.some((p) => Math.abs(p[1] - a) < 0.01);                     // right of a pit the lawn stops at the cut, so the lower rooms stay in view
      const z = open ? 0 : front;
      g.quad([a, 0, z], [b - a, 0, 0], [0, 0, -DEPTH - z], grass, 0, M.GRASS, 0.9); g.quad([a, deep, z], [b - a, 0, 0], [0, -deep, 0], soil, 0, M.SOIL, 1.2);
      if (z > 0) { g.quad([b, deep, z], [0, 0, -z], [0, -deep, 0], soil, 0, M.SOIL, 1.2); }
    }
    for (const [a, b, y] of pits) g.quad([a, deep, 0], [b - a, 0, 0], [0, y - deep, 0], soil, 0, M.SOIL, 1.2);
    g.quad([left, deep, back], [0, 0, (flat[0] && flat[0][0] === left ? front : 0) - back], [0, -deep, 0], soil, 0, M.SOIL, 2);
    g.quad([right, deep, flat.some((f) => f[1] === right && !pits.some((p) => Math.abs(p[1] - f[0]) < 0.01)) ? front : 0], [0, 0, back - (flat.some((f) => f[1] === right && !pits.some((p) => Math.abs(p[1] - f[0]) < 0.01)) ? front : 0)], [0, -deep, 0], soil, 0, M.SOIL, 2);
    g.quad([right, deep, back], [left - right, 0, 0], [0, -deep, 0], soil, 0, M.SOIL, 3);
    const lawn = (x) => flat.find(([a, b]) => x > a && x < b && !pits.some((p) => Math.abs(p[1] - a) < 0.01));

    const xl = (role, p) => { lamps.push({ role, p }); return M.XLAMP + lamps.length - 1; };
    for (const q of rooms) if (q.kind === "garage" && lawn((q.x0 + q.x1) / 2) && Math.abs(q.y0) < 0.6) g.box(q.x0 + 1, 0, 0.05, q.x1 - 1, 0.1, front, [132, 136, 142], 0, M.CONCRETE, { occ: false, skip: "bd", tess: 1 });
    for (const dr of doors) {
      const a = ux(dr.shape.x), b = ux(dr.shape.x + dr.shape.w), h = Math.max(6.2, dr.shape.h / 10), m = (a + b) / 2, red = [148, 52, 44];
      if (lawn(m)) { g.box(m - 2.6, 0, 0.05, m + 2.6, 0.32, 2.6, [150, 150, 150], 0, M.CONCRETE); g.box(m - 1.5, 0, 2.6, m + 1.5, 0.1, front, [140, 142, 146], 0, M.CONCRETE, { occ: false, skip: "bd", tess: 1 }); }
      g.box(a - 0.35, 0.3, 0.05, a, h + 0.6, 0.6, trim, 0); g.box(b, 0.3, 0.05, b + 0.35, h + 0.6, 0.6, trim, 0); g.box(a - 0.6, h + 0.5, 0, b + 0.6, h + 1, 0.9, trim, 0);
      g.box(a, 0.3, 0.15, b, h + 0.5, 0.45, red, 0, M.PLAIN);
      for (const [y0, y1] of [[0.9, 2.7], [3.1, 4.4]]) for (const [u, v] of [[0.14, 0.47], [0.53, 0.86]]) g.box(mix(a, b, u), y0, 0.44, mix(a, b, v), y1, 0.52, [170, 66, 54], 0, 0, { occ: false });
      g.box(mix(a, b, 0.14), 4.75, 0.42, mix(a, b, 0.86), h + 0.1, 0.5, [120, 150, 176], 0, M.METAL, { occ: false }); g.ball(b - 0.42, 2.95, 0.66, 0.14, C.brass, 0, M.METAL, { occ: false });
      const cy = 6.0;
      for (const [role, x] of [["porch", b + 0.95], ["porch2", a - 0.95]]) { const id = xl(role, [x, cy - 0.2, 1.7]); g.box(x - 0.16, cy - 0.9, 0.05, x + 0.16, cy + 0.5, 0.3, C.black, 0, M.METAL, { occ: false }); g.cyl(x, 0.55, cy - 0.5, cy + 0.25, 0.2, 0.3, C.white, 0, id, { occ: false, seg: 10 }); g.cyl(x, 0.55, cy + 0.25, cy + 0.6, 0.4, 0.05, C.black, 0, M.METAL, { occ: false, seg: 10 }); }
      if ((dr.cameras || []).length) { g.box(a - 0.27, 3.1, 0.55, a - 0.05, 3.9, 0.7, C.black, 0, M.METAL, { occ: false }); g.ball(a - 0.16, 3.42, 0.72, 0.09, C.white, 0, M.CAM, { occ: false, seg: 8 }); }
      dr._box = [a - 1.4, 0, 0, b + 1.4, h + 1.2, 2]; dr._anchor = [m, -0.5, front];
    }
    for (const yd of yards) {
      const a = ux(yd.shape.x), b = ux(yd.shape.x + yd.shape.w), side = a >= maxX - 1 ? 1 : -1, wallX = side > 0 ? maxX : minX, far = side > 0 ? right : left, z1 = -0.7;
      const post = [142, 108, 76];
      for (let x = Math.min(wallX, far) + 0.6; x < Math.max(wallX, far) - 0.3; x += 0.95) g.box(x, 0, back + 1.4, x + 0.8, 4 + 0.12 * Math.sin(x * 9), back + 1.6, post, 0, M.GRAIN, { occ: false, tess: 5 });
      for (let z = back + 1.7; z < z1 - 0.9; z += 0.95) g.box(far - side * 0.6 - 0.1, 0, z, far - side * 0.6 + 0.1, 4 + 0.12 * Math.sin(z * 9), z + 0.8, post, 0, M.GRAIN, { occ: false, tess: 5 });
      const sx = (wallX + far) / 2 + side * 0.4, sz = -5.2, sid = xl("spa", [sx, 2.6, sz]);
      g.cyl(sx, sz, 0, 2.1, 3, 3.05, [122, 90, 66], 0, M.GRAIN, { seg: 28, open: true }); g.cyl(sx, sz, 1.6, 2.2, 3.15, 3.15, [208, 204, 196], 0, M.PLAIN, { seg: 28, occ: false }); g.cyl(sx, sz, 1.7, 2.24, 2.7, 2.7, [70, 150, 176], 0, M.WATER, { seg: 28, occ: false });
      void sid;
      const fx = wallX + side * 0.7, fy = Math.min(9, topY - 6), fid = xl("flood", [wallX + side * 3, fy - 1, -2.4]);
      g.box(Math.min(wallX, fx), fy - 0.15, -3, Math.max(wallX, fx), fy + 0.15, -2.7, C.white, 0, M.METAL, { occ: false }); for (const z of [-3.5, -2.2]) g.ball(fx, fy - 0.1, z, [0.34, 0.3, 0.42], C.white, 0, fid, { occ: false, seg: 10 });
      const lid = xl("string", [(wallX + far) / 2, 4.6, back + 3.2]);
      for (let i = 0; i <= 16; i++) { const t = i / 16; g.ball(mix(wallX, far, t), 6.4 - Math.sin(((t * 2) % 1) * Math.PI) * 1.2, back + 2.6, 0.16, C.white, 0, lid, { occ: false, seg: 8 }); }
      for (const t of [0.5, 0.98]) g.cyl(mix(wallX, far, t), back + 2.6, 0, 6.5, 0.12, 0.12, C.dark, 0, 0, { seg: 8, occ: false });
      if ((yd.cameras || []).length) { g.box(Math.min(wallX, fx), fy + 1, -4.6, Math.max(wallX, fx), fy + 1.25, -4.35, C.white, 0, 0, { occ: false }); g.ball(fx + side * 0.1, fy + 0.95, -4.4, 0.34, C.white, 0, 0, { occ: false }); g.ball(fx + side * 0.32, fy + 0.85, -4.2, 0.17, C.black, 0, M.CAM, { occ: false }); }
      yd._box = [Math.min(wallX, far), 0, back, Math.max(wallX, far), 7, 0]; yd._yaw = side * 0.42; yd._anchor = [(wallX + far) / 2, 9, -9];
    }

    // planting: pines behind the house and at its edges
    const rnd = rng(4711);
    const pine = (x, z, h) => { g.cyl(x, z, 0, h * 0.2, 0.35, 0.3, C.walnut, 0, 0, { seg: 8 }); for (let i = 0; i < 5; i++) { const y = h * (0.12 + i * 0.165), r = h * 0.235 * (1 - i / 5.6); g.cyl(x + (rnd() - 0.5) * 0.2, z, y, y + h * 0.3, r, r * 0.1, [44 + i * 5 + rnd() * 10, 84 + i * 7, 58], 0, M.PINE, { seg: 13, open: true, occ: i < 3 }); } };
    for (let x = left + 2.5; x < right - 6; x += 5.2 + rnd() * 3.5) pine(x, back + 2.6 + rnd() * 3, 11 + rnd() * 9);
    if (flat[0] && flat[0][0] === left) { pine(left + 2.1, 3.4, 10); pine(left + 1.6, -6, 12); }
    const bush = (x, z, s) => { for (let i = 0; i < 4; i++) g.ball(x + (i - 1.5) * 0.6 * s, 0.55 * s + (i % 2) * 0.2, z + (i % 2) * 0.3, [0.75 * s, 0.7 * s, 0.7 * s], [64 + i * 6, 104 + i * 5, 62], 0, M.PINE, { wobble: 0.22, seg: 11, seed: i + 5 + Math.round(Math.abs(x)) }); };
    for (const dr of doors) { const m = ux(dr.shape.x + dr.shape.w / 2); for (const dx of [-5, 5.4]) if (lawn(m + dx) && !rooms.some((q) => q.kind === "garage" && m + dx > q.x0 && m + dx < q.x1)) bush(m + dx, 4.4, 0.95); }
    const lx = flat.find(([a, b]) => lawn((a + b) / 2)); if (lx) bush(lx[1] - 3, 6.2, 1.1);
    while (lamps.length > 8) lamps.pop();
    return { g, rooms, roomOf, doors, yards, lamps, bounds: { minX, maxX, minY, topY, left, right, front, back, deep } };
  }

  function figureMesh() {
    const g = new Mesh(3), c = [126, 224, 255];
    // a turned playing piece: it marks where something moves, not who
    const prof = [[0.95, 0], [1, 0.12], [0.96, 0.26], [0.7, 0.42], [0.56, 0.8], [0.5, 1.5], [0.56, 2.3], [0.7, 3], [0.8, 3.5], [0.74, 3.85], [0.5, 4.08], [0.3, 4.2], [0.02, 4.26]], seg = 24, w = prof.length;
    for (let i = 0; i <= seg; i++) prof.forEach(([r, y], k) => {
      const a = (i / seg) * Math.PI * 2, p = prof[Math.max(0, k - 1)], n = prof[Math.min(w - 1, k + 1)], m = norm([(n[1] - p[1]) * Math.cos(a), p[0] - n[0], (n[1] - p[1]) * Math.sin(a)]);
      g.vert([Math.cos(a) * r, y, Math.sin(a) * r * 0.8], m, c, 0, M.FIGURE);
    });
    for (let i = 0; i < seg; i++) for (let k = 0; k < w - 1; k++) { const a = i * w + k; g.ix.push(a, a + 1, a + w + 1, a, a + w + 1, a + w); }
    g.ball(0, 4.86, 0, 0.62, c, 0, M.FIGURE, { seg: 22 });
    return g;
  }
  function fanMesh() {
    const g = new Mesh(3);
    for (let i = 0; i < 5; i++) { const a = (i / 5) * Math.PI * 2, u = [Math.cos(a) * 0.92, 0, Math.sin(a) * 0.92], v = [Math.sin(a) * 0.5, 0.12, -Math.cos(a) * 0.5]; g.quad([0, 0, 0], u, v, C.steel, 0, M.METAL); }
    g.cyl(0, 0, 0, 0.18, 0.24, 0.24, C.dark, 0, M.METAL, { seg: 12 });
    return g;
  }

  // ------------------------------------------------------------------------------------------------ baked light
  // Per vertex: ambient occlusion, plus how much of each lamp in the room it can see (soft shadows). Done once, in slices.
  function hit(o, d, b, far) {
    let t0 = 0.001, t1 = far;
    for (let k = 0; k < 3; k++) {
      const inv = 1 / (d[k] || 1e-9); let a = (b[k] - o[k]) * inv, c = (b[k + 3] - o[k]) * inv;
      if (a > c) { const q = a; a = c; c = q; }
      if (a > t0) t0 = a; if (c < t1) t1 = c;
      if (t0 > t1) return -1;
    }
    return t0;
  }
  async function bake(sc, rays, shadow, alive) {
    const { g, rooms } = sc, n = g.count, vis = new Uint8Array(n * 4).fill(255), byI = new Map(rooms.map((q) => [q.i, q])), rnd = rng(99);
    const dirs = Array.from({ length: 64 }, (_, i) => { const u = (i + 0.5) / 64, a = i * 2.399963; const r = Math.sqrt(u); return [r * Math.cos(a), r * Math.sin(a), Math.sqrt(1 - u)]; });
    const jit = Array.from({ length: 64 }, () => norm([rnd() - 0.5, rnd() - 0.5, rnd() - 0.5]).map((v) => v * 0.55));
    let clock = performance.now();
    for (let i = 0; i < n; i++) {
      if ((i & 127) === 0 && performance.now() - clock > 14) { await new Promise((r) => setTimeout(r)); if (!alive()) return null; clock = performance.now(); }
      const room = g.id[i * 2], N = [g.n[i * 3], g.n[i * 3 + 1], g.n[i * 3 + 2]], o = [g.p[i * 3] + N[0] * 0.06, g.p[i * 3 + 1] + N[1] * 0.06, g.p[i * 3 + 2] + N[2] * 0.06];
      const mat = g.id[i * 2 + 1]; if (mat === M.TREE_LIGHT || mat === M.LAMP_A || mat === M.TRIM) continue;
      const q = byI.get(room), far = room ? 7 : 9, all = g.occ.get(room) || [];
      const near = all.filter((b) => b[0] < o[0] + far && b[3] > o[0] - far && b[1] < o[1] + far && b[4] > o[1] - far && b[2] < o[2] + far && b[5] > o[2] - far);
      const up = Math.abs(N[1]) > 0.9 ? [1, 0, 0] : [0, 1, 0], T = norm(cross(up, N)), B = cross(N, T), k0 = Math.floor(rnd() * 64);
      let occ = 0;
      for (let k = 0; k < rays; k++) {
        const s = dirs[(k0 + k * Math.floor(64 / rays)) % 64], d = [T[0] * s[0] + B[0] * s[1] + N[0] * s[2], T[1] * s[0] + B[1] * s[1] + N[1] * s[2], T[2] * s[0] + B[2] * s[1] + N[2] * s[2]];
        let best = far, w = 1;
        for (const b of near) { const t = hit(o, d, b, best); if (t >= 0 && t < best) best = t; }
        if (q) {                                                         // the room's own walls, open at the cut
          for (let a = 0; a < 3; a++) { const t = d[a] > 0 ? (a === 2 ? 1e9 : (q.box[a + 3] - o[a]) / d[a]) : (q.box[a] - o[a]) / d[a]; if (t < best) { best = Math.max(0, t); w = 0.75; } }
        } else if (d[1] < 0) { const t = (0 - o[1]) / d[1]; if (t > 0 && t < best) { best = t; w = 0.6; } }
        if (best < far) occ += w * Math.pow(1 - best / far, 1.6);
      }
      vis[i * 4] = Math.round(255 * clamp(1 - occ / rays * 1.15, 0.06, 1));
      if (!q) continue;
      const seen = [q.A, q.B, q.C].map((L) => {
        let v = 0;
        for (let k = 0; k < shadow; k++) {
          const j = jit[(k0 + k * 5) % 64], to = [L[0] + j[0] - o[0], L[1] + j[1] - o[1], L[2] + j[2] - o[2]], len = Math.hypot(...to), d = [to[0] / len, to[1] / len, to[2] / len];
          let clear = 1;
          for (const b of all) if (hit(o, d, b, len) >= 0 && !(L[0] > b[0] && L[0] < b[3] && L[1] > b[1] && L[1] < b[4] && L[2] > b[2] && L[2] < b[5])) { clear = 0; break; }
          v += clear;
        }
        return Math.round((255 * v) / shadow);
      });
      vis.set(seen, i * 4 + 1);
    }
    return vis;
  }

  // ------------------------------------------------------------------------------------------------ shaders
  const NOISE = `
float h1(float n){return fract(sin(n)*43758.5453);}
float h2(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453);}
float vn(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(h2(i),h2(i+vec2(1,0)),f.x),mix(h2(i+vec2(0,1)),h2(i+vec2(1,1)),f.x),f.y);}
float fbm(vec2 p){float a=.5,s=0.;for(int i=0;i<4;i++){s+=a*vn(p);p=p*2.03+7.1;a*=.5;}return s;}
vec3 tone(vec3 c){c=max(c,0.);c=(c*(2.51*c+.03))/(c*(2.43*c+.59)+.14);return pow(clamp(c,0.,1.),vec3(1./2.2));}`;
  const VS = `#version 300 es
layout(location=0) in vec3 aP;layout(location=1) in vec3 aN;layout(location=2) in vec3 aC;layout(location=3) in vec4 aV;layout(location=4) in uvec2 aI;
uniform mat4 uVP,uModel,uSunVP;uniform int uRoomO;
out vec3 vP,vN,vC;out vec4 vV;out vec4 vS;flat out int vR,vM;
void main(){vec4 w=uModel*vec4(aP,1.);vP=w.xyz;vN=mat3(uModel)*aN;vC=aC;vV=aV;vR=uRoomO>0?uRoomO:int(aI.x);vM=int(aI.y);vS=uSunVP*vec4(w.xyz+vN*.12,1.);gl_Position=uVP*w;}`;
  const FS = `#version 300 es
precision highp float;precision highp sampler2DShadow;
in vec3 vP,vN,vC;in vec4 vV;in vec4 vS;flat in int vR,vM;out vec4 o;
uniform vec3 uEye,uSunD,uSunC,uSky,uGnd,uWin;uniform float uT,uNight,uMode,uSnow,uWet,uExpo,uBake;uniform int uPost,uRooms,uLamps;
uniform sampler2DShadow uSh;uniform highp sampler2D uD;uniform vec3 uXP[8],uXC[8];
${NOISE}
vec4 R(int k){return texelFetch(uD,ivec2(k,vR),0);}
float line_(float x,float w){float d=abs(fract(x-.5)-.5);float f=fwidth(x);return (1.-smoothstep(w,w+f*1.5,d))*(1.-smoothstep(.25,.7,f));}
vec3 lamp(vec3 L,vec3 C,vec3 n,float v){vec3 d=L-vP;float r=dot(d,d);return C*v*(max(dot(n,d)/sqrt(r),0.)*.9+.1)*5.2/(3.+r*.16);}
void main(){
  vec3 n=normalize(vN),V=normalize(uEye-vP),c=pow(vC,vec3(2.2)),em=vec3(0.);float ao=mix(.8,vV.x,uBake),spec=.04,gl=18.;vec2 uv=vC.xy;int m=vM;
  vec4 f=vec4(0.);if(vR>0)f=R(6);
  if(m==1){float w=.62;float r=floor(vP.z/w);float x=vP.x+h1(r)*9.;float k=h2(vec2(r,floor(x/4.6)));c*=.78+.4*k;c*=.92+.14*vn(vec2(vP.x*.9+k*9.,vP.z*11.));c*=1.-.5*max(line_(vP.z/w,.018),line_(x/4.6,.004));spec=.3;gl=34.;}
  else if(m==2){vec2 q=abs(n.y)>.5?vP.xz:abs(n.z)>.5?vP.xy:vP.zy;float s=abs(n.y)>.5?1.25:.62;q/=s;c*=.95+.08*h2(floor(q));c*=1.-.28*max(line_(q.x,.02),line_(q.y,.02));spec=.35;gl=50.;}
  else if(m==3){c*=.84+.3*vn(vP.xz*13.)*(1.-smoothstep(.1,.5,fwidth(vP.x)));spec=0.;}
  else if(m==4){float y=fract(vP.y/.62);c*=.8+.24*y;c*=1.-.34*line_(vP.y/.62,.05);}
  else if(m==5){float r=floor(vP.y/.5);float x=vP.z/1.1+h1(r)*.8;c*=.72+.5*h2(vec2(r,floor(x)));c*=1.-.4*max(line_(vP.y/.5,.06),line_(x,.03));spec=.06;}
  else if(m==6){float s=vP.x*.9+vP.z*.9;float y=vP.y+.9*fbm(vec2(s*.22,3.));c*=.62+.4*fbm(vec2(s*.8,vP.y*1.4));c=mix(c,c*vec3(1.25,1.02,.78),smoothstep(-3.,-3.4,y));c=mix(c,c*vec3(.68,.72,.82),smoothstep(-6.2,-6.7,y));c=mix(c,vec3(.05,.035,.022),smoothstep(-1.1,-.6,y));
    c=mix(c,pow(vec3(.33,.46,.25),vec3(2.2)),smoothstep(-.42,-.3,vP.y+.2*vn(vec2(s*2.5,1.))));vec2 q=vec2(s*.55,vP.y*.8),i=floor(q);float d=1.;for(int a=-1;a<2;a++)for(int b=-1;b<2;b++){vec2 g=i+vec2(a,b);float k=h2(g);if(k>.8&&g.y<-1.)d=min(d,length((q-g-vec2(h2(g+3.),h2(g+9.)))*vec2(1.,1.5))/(.16+.24*k));}c=mix(c,vec3(.17,.165,.17),1.-smoothstep(.85,1.,d));spec=0.;}
  else if(m==7){float a=fbm(vP.xz*.35),b=vn(vP.xz*6.);c*=.62+.55*a+.22*b;spec=0.;}
  else if(m==8){c*=.86+.22*fbm(vP.xz*1.7+vP.y);spec=.1;}
  else if(m==9){vec2 q=(abs(n.z)>.5?vP.xy:vP.zy)/vec2(1.05,.42);float r=floor(q.y);q.x+=mod(r,2.)*.5;c*=.72+.55*h2(vec2(floor(q.x),r));c=mix(c,vec3(.36,.33,.3),.75*max(line_(q.x,.035),line_(q.y,.08)));spec=0.;}
  else if(m==10){vec2 q=abs(n.y)>.5?vP.xz:abs(n.z)>.5?vP.xy:vP.zy;c*=.82+.34*vn(vec2(q.x*1.3,q.y*10.));spec=.16;gl=26.;}
  else if(m==11){c*=.55+.8*vn(vP.xz*4.+vP.y*3.);spec=0.;}
  else if(m==29){c*=.9+.16*vn((vP.xy+vP.zz)*9.);spec=0.;}
  else if(m==27){spec=.7;gl=44.;}
  if(m==21){c*=.6;spec=.9;gl=90.;n=normalize(n+vec3(vn(vP.xz*2.6+uT*.7)-.5,0.,vn(vP.zx*2.6-uT*.6)-.5)*.35);}
  if(vR==0&&uSnow>0.&&n.y>.35&&m!=21&&m<14)c=mix(c,vec3(.82,.86,.93),uSnow*smoothstep(.35,.7,n.y)*(m==11?.75:1.)*smoothstep(.2,.55,.35+.5*vn(vP.xz*1.1)+.2*uSnow));
  if(vR==0)spec+=uWet*.35;
  // light arriving here
  float sun=0.;vec3 s=vS.xyz/vS.w*.5+.5;float nl=dot(n,uSunD);
  if(nl>0.&&s.x>0.&&s.x<1.&&s.y>0.&&s.y<1.){float px=1./2048.;for(int a=-1;a<2;a++)for(int b=-1;b<2;b++)sun+=texture(uSh,vec3(s.xy+vec2(a,b)*px*1.2,s.z-.0012));sun*=nl/9.;}
  vec3 hemi=mix(uGnd,uSky,n.y*.5+.5),l=uSunC*sun,sp=uSunC*sun*pow(max(dot(n,normalize(uSunD+V)),0.),gl)*spec*3.;
  if(vR>0){
    vec4 pa=R(0),pb=R(1),pc=R(2);vec3 ca=R(3).rgb,cb=R(4).rgb,cc=R(5).rgb;vec3 v=mix(vec3(.7),vV.yzw,uBake);
    l+=lamp(pa.xyz,ca,n,v.x)+lamp(pb.xyz,cb,n,v.y)*.75+lamp(pc.xyz,cc,n,v.z)*.6;
    l+=(ca*.36+cb*.24+cc*.16)*(ao*.95+.05)*mix(vec3(1.),c*1.4+.25,.25);
    l+=hemi*ao*mix(.5,.8,smoothstep(-13.,-1.,vP.z));l+=vec3(.05,.062,.09)*ao*uNight;
    vec3 hv=normalize(normalize(pa.xyz-vP)+V);sp+=ca*v.x*pow(max(dot(n,hv),0.),gl)*spec*1.5;
  }else{
    l+=hemi*ao;
    for(int i=0;i<uLamps;i++){vec3 d=uXP[i]-vP;float r=dot(d,d);l+=uXC[i]*(max(dot(n,d)/sqrt(r),0.)*.85+.15)*ao*7./(3.+r*.3);}
    if(vP.z>-.4)for(int i=1;i<=uRooms;i++){vec4 b=texelFetch(uD,ivec2(8,i),0);vec3 k=texelFetch(uD,ivec2(3,i),0).rgb+texelFetch(uD,ivec2(4,i),0).rgb*.6+texelFetch(uD,ivec2(5,i),0).rgb*.4;vec3 d=vec3(clamp(vP.x,b.x,b.z),clamp(vP.y,b.y,b.w),-1.)-vP;float r=dot(d,d);l+=k*(max(dot(n,d)/sqrt(r+.01),0.)*.8+.12)*ao*1.6/(3.+r*.32);}
  }
  vec3 col=c*l+sp;
  // things that glow
  if(vR>0){vec3 ca=R(3).rgb,cb=R(4).rgb,cc=R(5).rgb;
    if(m==14)em=ca*1.5+.02;if(m==15)em=cb*1.5+.02;if(m==16)em=cc*1.15*(1.-f.z);
    if(m==12){vec2 q=uv;vec3 w=uWin*(.65+.5*q.y);w+=uNight*step(.985,h2(floor(q*vec2(26.,30.))))*.5;col=w+col*.04;}
    if(m==13)em=uv.x>.06&&uv.x<.94&&uv.y>.05&&uv.y<.95&&abs(uv.x-.5)>.025?(ca+cb*.6+cc*.4)*.7+uWin*.12:vec3(.5)*l;
    if(m==17){vec2 q=uv;float t=uT*.25;vec3 pic=mix(vec3(.1,.35,.9),vec3(.95,.35,.5),smoothstep(.2,.8,fbm(q*2.4+t)));pic=mix(pic,vec3(.2,.9,.75),smoothstep(.45,.8,fbm(q*3.1-t+4.)));col=mix(vec3(.004)+pow(1.-max(dot(n,V),0.),4.)*.1+smoothstep(.0,.012,.004-abs(q.x+q.y*.5-.9)*.02)*.01,pic*1.7,f.z);}
    if(m==24){vec2 q=uv;float on=.22+.5*step(.001,dot(ca+cb,vec3(1.)));float row=floor(q.y*11.);float w=step(q.x,.12+.7*h2(vec2(row,3.)))*step(.08,q.x)*step(.3,fract(q.y*11.));col=(vec3(.02,.05,.1)+w*mix(vec3(.15,.75,.5),vec3(.3,.55,1.),h1(row)))*on;}
    if(m==18){vec2 q=uv*vec2(12.,18.),i=floor(q),g=fract(q);float u=step(.14,g.y);col=vec3(.035,.038,.045)*l*u+vec3(.005);float b=h2(i+4.);float d=length((g-vec2(.5,.55))*vec2(1.1,.75));float bl=step(.35,fract(h2(i)*7.+uT*(.4+2.*h2(i+9.))));
      if((i.x<4.&&b>.35)||(i.x>9.&&b>.7))em=(b>.94?vec3(1.,.5,.08):b>.6?vec3(.1,1.,.42):vec3(.12,.5,1.))*(1.-smoothstep(.12,.24,d))*mix(.45,1.7,bl);}
    if(m==19){vec2 q=uv;float y=q.y*1.25;float k=fbm(vec2(q.x*5.,q.y*3.2-uT*1.7))+.35*fbm(vec2(q.x*11.,q.y*6.-uT*3.));float e=smoothstep(0.,.35,k*1.25-y-pow(abs(q.x-.5)*1.9,3.));col=vec3(.012,.008,.007)+vec3(.05,.02,.01)*step(q.y,.1);em=f.w*(e*mix(vec3(1.6,.28,.03),vec3(2.6,1.5,.4),smoothstep(.1,.8,e*(1.1-y)))*1.8+vec3(.7,.13,.02)*(1.-smoothstep(0.,.16,q.y)));}
    vec4 g=R(7);
    if(m==22){float k=vC.x;vec3 h=k<.3?vec3(1.,.15,.1):k<.5?vec3(.1,.9,.25):k<.7?vec3(.15,.4,1.):k<.85?vec3(1.,.65,.12):vec3(1.,.3,.75);col=h*.05;em=h*g.x*(2.6+1.4*sin(uT*1.6+k*70.));}
    if(m==23)em=vec3(2.6,1.9,.7)*g.y;
    if(m==25){float d=length(uv-.5);vec3 h=g.z>.5?vec3(1.,.42,.1):g.z<-.5?vec3(.2,.6,1.):vec3(.35,.85,.7);em=h*(1.-smoothstep(.02,.05,abs(d-.36)))*1.5+h*.12;}
    if(m==20){col=vec3(.62,.66,.72)*(.32+.55*(1.-uNight)+.1)+c*l*.12;col=mix(col,vec3(.12,1.,.55)*1.1,f.x);col=mix(col,vec3(.16,.78,1.)*1.3,f.y*(.55+.45*sin(uT*3.)));}
  }
  if(m==28)em=vec3(.1,.75,1.)*1.5;
  if(m==26){float r=pow(1.-max(dot(n,V),0.),1.6);col=vec3(.02,.13,.19)+.12*c*l;em=vec3(.22,.78,1.)*(r*1.3+.1+.05*sin(vP.y*5.-uT*3.));}
  if(m==21)em+=uXC[max(0,uLamps>2?2:0)]*vec3(.25,.75,.95)*.16*(.7+.6*vn(vP.xz*2.+uT*.5));
  if(m>=32&&m<40)em=uXC[m-32]*1.7+.02;
  col+=em;
  if(uMode>0.){float shade=.3+.7*ao*(.75+.25*max(n.y,0.)+.15*n.z);if(vR>0){vec4 t=R(9);vec3 q=t.a>.5?t.rgb:vec3(.075,.085,.105);float k=m==20||m==26?.0:1.;col=mix(col,q*shade*(.8+.5*dot(c,vec3(.33))),uMode*k);}else col*=1.-.55*uMode;}
  col*=uExpo;o=uPost>0?vec4(col,1.):vec4(tone(col),1.);
}`;
  const VS_FULL = `#version 300 es
out vec2 q;void main(){q=vec2((gl_VertexID<<1)&2,gl_VertexID&2);gl_Position=vec4(q*2.-1.,.9999,1.);}`;
  const FS_SKY = `#version 300 es
precision highp float;in vec2 q;out vec4 o;uniform vec3 uTop,uLow,uBase;uniform vec4 uOrb;uniform vec2 uAsp;uniform float uStars,uCloud,uT,uPhase,uYaw,uNight,uExpo,uHor;uniform int uPost;
${NOISE}
void main(){vec2 p=vec2(q.x*uAsp.x/uAsp.y,q.y);float h=smoothstep(uHor-.12,1.05,q.y);vec3 c=mix(uLow,uTop,pow(h,.75));c=mix(uBase,c,smoothstep(uHor-.42,uHor+.1,q.y));
  vec2 sp=p*vec2(34.)+vec2(uYaw*22.,0.);vec2 i=floor(sp),f=fract(sp)-.5;float k=h2(i);vec2 off=vec2(h2(i+5.),h2(i+11.))*.7-.35;float tw=.75+.25*sin(uT*1.3+k*60.);
  c+=vec3(.85,.92,1.)*step(.86,k)*(1.-smoothstep(.0,.05+.07*(k-.86)*7.,length(f-off)))*uStars*tw*smoothstep(uHor,uHor+.25,q.y);
  vec2 d=p-vec2(uOrb.x*uAsp.x/uAsp.y,uOrb.y);float r=length(d),R0=uOrb.z;
  if(uNight>.5){float disc=1.-smoothstep(R0*.96,R0*1.02,r);vec2 u=d/R0;float z=sqrt(max(0.,1.-dot(u,u)));float a=uPhase*6.28318;float lit=smoothstep(-.06,.12,dot(vec3(u,z),vec3(sin(a),0.,-cos(a))));c=mix(c,vec3(.03,.045,.08)+vec3(.92,.94,1.)*lit*(.78+.3*fbm(u*2.4+3.)),disc*uOrb.w);c+=vec3(.5,.62,.9)*.05*uOrb.w*exp(-r*7.)*(.5-.5*cos(a));}
  else{c+=vec3(1.,.86,.55)*uOrb.w*(1.6*(1.-smoothstep(R0*.8,R0,r))+.35*exp(-r*5.));}
  if(uCloud>0.){float n=fbm(vec2(p.x*1.5+uYaw+uT*.008,q.y*3.6))+.35*fbm(vec2(p.x*4.+uT*.012,q.y*8.))-.18;float a=smoothstep(1.02-uCloud,1.35-uCloud*.75,n+.18)*smoothstep(uHor-.02,uHor+.3,q.y);vec3 cl=mix(vec3(.92,.95,1.),uLow*1.25+.012,uNight);c=mix(c,cl,a*mix(.75,.62,uNight));}
  c*=uExpo;c+=(h2(gl_FragCoord.xy)-.5)/300.;o=uPost>0?vec4(c,1.):vec4(tone(c),1.);}`;
  const VS_DEPTH = `#version 300 es
layout(location=0) in vec3 aP;uniform mat4 uVP,uModel;void main(){gl_Position=uVP*uModel*vec4(aP,1.);}`;
  const FS_NONE = `#version 300 es
precision lowp float;void main(){}`;
  const FS_DOWN = `#version 300 es
precision highp float;in vec2 q;out vec4 o;uniform sampler2D uA;uniform vec2 uPx;uniform float uCut;
void main(){vec3 c=vec3(0.);for(int i=0;i<4;i++){vec2 d=vec2(i&1,i>>1)*2.-1.;c+=min(texture(uA,q+d*uPx).rgb,vec3(6.));}c*=.25;float l=max(c.r,max(c.g,c.b));if(uCut>0.)c*=smoothstep(uCut,uCut*2.2,l);o=vec4(c,1.);}`;
  const FS_UP = `#version 300 es
precision highp float;in vec2 q;out vec4 o;uniform sampler2D uA;uniform vec2 uPx;
void main(){vec3 c=texture(uA,q).rgb*4.;for(int i=0;i<4;i++){vec2 d=vec2(i&1,i>>1)*2.-1.;c+=texture(uA,q+d*uPx).rgb*2.;}c+=texture(uA,q+vec2(uPx.x*2.,0.)).rgb+texture(uA,q-vec2(uPx.x*2.,0.)).rgb+texture(uA,q+vec2(0.,uPx.y*2.)).rgb+texture(uA,q-vec2(0.,uPx.y*2.)).rgb;o=vec4(c/16.,1.);}`;
  const FS_OUT = `#version 300 es
precision highp float;in vec2 q;out vec4 o;uniform sampler2D uA,uB;uniform float uGlow;
${NOISE}
void main(){vec3 c=texture(uA,q).rgb+texture(uB,q).rgb*uGlow;vec2 d=q-.5;c*=1.-dot(d,d)*.42;c=tone(c);c+=(h2(gl_FragCoord.xy)-.5)/255.;o=vec4(c,1.);}`;
  const VS_FALL = `#version 300 es
layout(location=0) in vec4 aF;layout(location=1) in vec2 aG;uniform mat4 uVP;uniform float uT,uTop,uSpeed,uSize,uRain,uWind;out float a;out vec2 g;
void main(){float h=uTop-aF.y;float y=uTop-mod(uT*uSpeed*(.75+.5*aF.w)+aF.w*97.,h);vec3 p=vec3(aF.x+mix(sin(uT*.9+aF.w*40.)*.5,0.,uRain)+uWind*(uTop-y)*.05,y,aF.z);vec4 c=uVP*vec4(p,1.);vec4 e=uVP*vec4(p+vec3(uWind*.05,-1.,0.),1.);
  vec2 dir=normalize(e.xy/e.w-c.xy/c.w);vec2 s=uRain>.5?(dir*aG.y*uSize*9.+vec2(dir.y,-dir.x)*aG.x*uSize*.35):aG*uSize*(.6+.8*aF.w);c.xy+=s*c.w*.01;gl_Position=c;g=aG;a=smoothstep(0.,1.5,y-aF.y)*smoothstep(0.,2.,uTop-y);}`;
  const FS_FALL = `#version 300 es
precision highp float;in float a;in vec2 g;out vec4 o;uniform float uRain,uBright;
void main(){float k=uRain>.5?(1.-abs(g.x))*(1.-abs(g.y))*.42:(1.-smoothstep(.25,1.,length(g)))*.9;o=vec4(vec3(.85,.91,1.)*uBright,k*a);}`;

  // ------------------------------------------------------------------------------------------------ renderer
  function create({ canvas, house, lite = false, still = false, onSlow }) {
    const gl = canvas.getContext("webgl2", { antialias: lite, alpha: false, powerPreference: lite ? "default" : "high-performance", preserveDrawingBuffer: false });
    if (!gl) return null;
    const sc = buildScene(house, lite ? 1.15 : 0.55);
    if (!sc) return null;
    const post = !lite && !!gl.getExtension("EXT_color_buffer_float");
    gl.getExtension("OES_texture_float_linear");
    let dead = false;

    function program(vs, fs) {
      const p = gl.createProgram();
      for (const [t, s] of [[gl.VERTEX_SHADER, vs], [gl.FRAGMENT_SHADER, fs]]) { const h = gl.createShader(t); gl.shaderSource(h, s); gl.compileShader(h); gl.attachShader(p, h); if (!gl.getShaderParameter(h, gl.COMPILE_STATUS)) throw new Error(`house3d shader: ${gl.getShaderInfoLog(h)}`); }
      gl.linkProgram(p);
      if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(`house3d link: ${gl.getProgramInfoLog(p)}`);
      const u = {};
      for (let i = 0, n = gl.getProgramParameter(p, gl.ACTIVE_UNIFORMS); i < n; i++) { const a = gl.getActiveUniform(p, i), k = a.name.replace("[0]", ""); u[k] = gl.getUniformLocation(p, a.name); }
      return { p, u };
    }
    const P = { main: program(VS, FS), sky: program(VS_FULL, FS_SKY), depth: program(VS_DEPTH, FS_NONE), fall: program(VS_FALL, FS_FALL) };
    if (post) Object.assign(P, { down: program(VS_FULL, FS_DOWN), up: program(VS_FULL, FS_UP), out: program(VS_FULL, FS_OUT) });

    function upload(g) {
      const vao = gl.createVertexArray(); gl.bindVertexArray(vao);
      const buf = (loc, data, size, type, normd, int) => { const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW); gl.enableVertexAttribArray(loc); if (int) gl.vertexAttribIPointer(loc, size, type, 0, 0); else gl.vertexAttribPointer(loc, size, type, normd, 0, 0); return b; };
      buf(0, new Float32Array(g.p), 3, gl.FLOAT, false); buf(1, new Float32Array(g.n), 3, gl.FLOAT, false);
      buf(2, new Uint8Array(g.c.map((v) => clamp(Math.round(v), 0, 255))), 3, gl.UNSIGNED_BYTE, true);
      const vis = buf(3, new Uint8Array(g.count * 4).fill(235), 4, gl.UNSIGNED_BYTE, true); buf(4, new Uint8Array(g.id), 2, gl.UNSIGNED_BYTE, false, true);
      const e = gl.createBuffer(); gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, e); gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, new Uint32Array(g.ix), gl.STATIC_DRAW);
      gl.bindVertexArray(null);
      return { vao, vis, n: g.ix.length };
    }
    const world = upload(sc.g), figure = upload(figureMesh()), fan = upload(fanMesh()), empty = gl.createVertexArray();

    // shadow map for the sun or moon
    const SH = lite ? 1024 : 2048, shTex = gl.createTexture(), shFb = gl.createFramebuffer();
    gl.bindTexture(gl.TEXTURE_2D, shTex); gl.texStorage2D(gl.TEXTURE_2D, 1, gl.DEPTH_COMPONENT24, SH, SH);
    for (const [k, v] of [[gl.TEXTURE_COMPARE_MODE, gl.COMPARE_REF_TO_TEXTURE], [gl.TEXTURE_MIN_FILTER, gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, k, v);
    gl.bindFramebuffer(gl.FRAMEBUFFER, shFb); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.TEXTURE_2D, shTex, 0); gl.drawBuffers([gl.NONE]); gl.readBuffer(gl.NONE);

    // per-room data: lamp positions and colours, flags, temperature tint (one row a room)
    const NR = sc.rooms.length + 1, COLS = 10, data = new Float32Array(COLS * NR * 4), dTex = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, dTex); gl.texStorage2D(gl.TEXTURE_2D, 1, gl.RGBA32F, COLS, NR);
    for (const k of [gl.TEXTURE_MIN_FILTER, gl.TEXTURE_MAG_FILTER]) gl.texParameteri(gl.TEXTURE_2D, k, gl.NEAREST);
    const put = (row, col, v) => data.set(v, (row * COLS + col) * 4);
    for (const q of sc.rooms) { put(q.i, 0, q.A); put(q.i, 1, q.B); put(q.i, 2, q.C); put(q.i, 8, [q.box[0], q.box[1], q.box[3], q.box[4]]); }

    // rain and snow: each drop knows the roof or ground under it
    const drops = lite ? 260 : 1100, rnd = rng(31), fallData = [], b = sc.bounds, corners = [[-1, -1], [1, -1], [1, 1], [-1, -1], [1, 1], [-1, 1]];
    for (let i = 0; i < drops; i++) {
      const x = mix(b.left, b.right, rnd()), z = mix(b.back, b.front, rnd()), over = z < 0.6 && z > -DEPTH ? sc.rooms.filter((q) => x > q.x0 && x < q.x1).map((q) => q.y1 + 2) : [];
      const y = Math.max(z > 0 && !over.length && sc.rooms.some((q) => q.y0 < -0.5 && x > q.x0 && x < q.x1) ? b.deep : 0, ...over), s = rnd();
      for (const c of corners) fallData.push(x, y, z, s, c[0], c[1]);
    }
    const fallVao = gl.createVertexArray(), fallBuf = gl.createBuffer(); gl.bindVertexArray(fallVao); gl.bindBuffer(gl.ARRAY_BUFFER, fallBuf); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(fallData), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 4, gl.FLOAT, false, 24, 0); gl.enableVertexAttribArray(1); gl.vertexAttribPointer(1, 2, gl.FLOAT, false, 24, 16); gl.bindVertexArray(null);

    // ---- targets for the bloom pass
    let W = 0, H = 0, targets = null;
    function freeTargets() { if (!targets) return; gl.deleteFramebuffer(targets.ms); gl.deleteRenderbuffer(targets.rc); gl.deleteRenderbuffer(targets.rd); for (const t of [targets.full, ...targets.mips]) { gl.deleteTexture(t.tex); gl.deleteFramebuffer(t.fb); } targets = null; }
    function target(w, h) {
      const tex = gl.createTexture(), fb = gl.createFramebuffer(); gl.bindTexture(gl.TEXTURE_2D, tex); gl.texStorage2D(gl.TEXTURE_2D, 1, gl.RGBA16F, w, h);
      for (const [k, v] of [[gl.TEXTURE_MIN_FILTER, gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, k, v);
      gl.bindFramebuffer(gl.FRAMEBUFFER, fb); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, tex, 0);
      return { tex, fb, w, h };
    }
    function resize(cssW, cssH) {
      const dpr = lite ? 1 : Math.min(devicePixelRatio || 1, 2), w = Math.max(2, Math.round(cssW * dpr)), h = Math.max(2, Math.round(cssH * dpr));
      if (w === W && h === H) return;
      W = canvas.width = w; H = canvas.height = h; view.w = cssW; view.h = cssH;
      if (post) {
        freeTargets();
        const n = Math.min(4, gl.getParameter(gl.MAX_SAMPLES)), ms = gl.createFramebuffer(), rc = gl.createRenderbuffer(), rd = gl.createRenderbuffer();
        gl.bindRenderbuffer(gl.RENDERBUFFER, rc); gl.renderbufferStorageMultisample(gl.RENDERBUFFER, n, gl.RGBA16F, w, h); gl.bindRenderbuffer(gl.RENDERBUFFER, rd); gl.renderbufferStorageMultisample(gl.RENDERBUFFER, n, gl.DEPTH_COMPONENT24, w, h);
        gl.bindFramebuffer(gl.FRAMEBUFFER, ms); gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.RENDERBUFFER, rc); gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, rd);
        const mips = []; for (let i = 1; i < 6; i++) mips.push(target(Math.max(2, w >> i), Math.max(2, h >> i)));
        targets = { ms, rc, rd, full: target(w, h), mips };
      }
      fly(true); wake();
    }

    // ---------------------------------------------------------------------------------- camera
    const FOV = 0.46, HOME = { yaw: 0.2, pitch: 0.17 };
    const view = { w: 2, h: 2 }, cam = { yaw: HOME.yaw, pitch: HOME.pitch, zoom: 1, t: [0, 0, 0], d: 100 }, goal = { yaw: HOME.yaw, pitch: HOME.pitch, zoom: 1, t: [0, 0, 0], d: 100 };
    let vp = null, eye = [0, 0, 1], selected = null;
    const roofs = sc.bounds, boxOf = (id) => sc.roomOf.get(id)?.box || house.rooms.find((r) => r.id === id && r._box)?._box;
    const yawOf = (id) => house.rooms.find((r) => r.id === id)?._yaw;       // a yard is seen from its own side, past the house wall
    function fitDistance(bx, yaw, pitch, margin, target_) {
      const ty = Math.tan(FOV / 2) * margin, tx = ty * (view.w / view.h), f = [Math.sin(yaw) * Math.cos(pitch), Math.sin(pitch), Math.cos(yaw) * Math.cos(pitch)], s = [Math.cos(yaw), 0, -Math.sin(yaw)], u = cross(f, s);
      let d = 0;
      for (let i = 0; i < 8; i++) { const q = sub([bx[i & 1 ? 3 : 0], bx[i & 2 ? 4 : 1], bx[i & 4 ? 5 : 2]], target_), z = dot(q, f); d = Math.max(d, Math.abs(dot(q, s)) / tx + z, Math.abs(dot(q, u)) / ty + z); }
      return d;
    }
    function fly(now) {
      const bx = selected && boxOf(selected);
      if (bx) { goal.t = [(bx[0] + bx[3]) / 2, (bx[1] + bx[4]) / 2 - 0.2, Math.min(-4, (bx[2] + bx[5]) / 2)]; if (bx[2] >= 0) goal.t[2] = 0; goal.base = fitDistance(bx, goal.yaw, goal.pitch, 0.8, goal.t); }
      else { const all = [roofs.minX - 1, Math.max(roofs.deep, roofs.minY - 1.6), -DEPTH, sc.yards.length ? Math.max(roofs.right - 1, roofs.maxX + 9) : roofs.maxX + 5, roofs.topY, 0]; goal.t = [(all[0] + all[3]) / 2, (all[1] + all[4]) / 2 + 2.6, -5]; goal.base = fitDistance(all, goal.yaw, goal.pitch, 0.97, goal.t); }
      goal.d = goal.base * goal.zoom;
      if (now || still) Object.assign(cam, { yaw: goal.yaw, pitch: goal.pitch, d: goal.d, t: goal.t.slice() });
      wake(true);
    }
    const project = (p) => { const m = vp; if (!m) return null; const w = m[3] * p[0] + m[7] * p[1] + m[11] * p[2] + m[15]; if (w <= 0) return null; return [((m[0] * p[0] + m[4] * p[1] + m[8] * p[2] + m[12]) / w * 0.5 + 0.5) * view.w, (0.5 - (m[1] * p[0] + m[5] * p[1] + m[9] * p[2] + m[13]) / w * 0.5) * view.h]; };
    function pick(x, y) {
      const ndc = [(x / view.w) * 2 - 1, 1 - (y / view.h) * 2], t = Math.tan(FOV / 2), f = norm(sub(cam.t, eye)), s = norm(cross(f, [0, 1, 0])), u = cross(s, f);
      const d = norm([0, 1, 2].map((k) => f[k] + s[k] * ndc[0] * t * (view.w / view.h) + u[k] * ndc[1] * t));
      let best = null, bt = 1e9;
      const cand = [...house.rooms.filter((r) => r._box).map((r) => [r.id, r._box]), ...sc.rooms.map((q) => [q.id, [q.x0, q.y0, -DEPTH, q.x1, q.y1, 0]])];
      for (const [id, bx] of cand) { const h = hit(eye, d, bx, 1e6); if (h >= 0 && h < bt) { bt = h; best = id; } }
      return best;
    }

    // ---------------------------------------------------------------------------------- state from Home Assistant
    const cur = data.slice(), want = data, live = { night: 1, day: 0, snow: 0, rain: 0, wind: 0, cloud: 0, sun: null, mode: 0, modeGoal: 0, bake: 0, anim: false, sky: null };
    const xc = sc.lamps.map(() => [0, 0, 0]), xw = sc.lamps.map(() => [0, 0, 0]), figs = new Map(sc.rooms.map((q) => [q.id, 0])), figW = new Map(figs), spin = { v: 0, goal: 0, a: 0 };
    let hover = null, shadowDirty = true, extShadow = [0, 1, 0], sunVP = null;
    function lampColor(l) {
      if (!l.on) return [0, 0, 0];
      const k = (0.18 + 0.82 * Math.pow((l.bri || 100) / 100, 1.3)); let c = lin(l.rgb || [255, 206, 156]); const m = Math.max(...c, 0.001);
      c = c.map((v) => mix(v / m, 0.82, 0.16)); const lum = 0.3 * c[0] + 0.59 * c[1] + 0.11 * c[2];
      return c.map((v) => (v / Math.pow(lum, 0.55)) * k);
    }
    const add = (a, b_) => a.map((v, i) => v + b_[i]);
    function update(h, sel, tint, override) {
      const w = h.weather?.state || "", o = override || {}, elev = o.elevation ?? h.sun?.elevation ?? 35, az = o.azimuth ?? h.sun?.azimuth ?? 180, weather = o.weather ?? w;
      for (const q of sc.rooms) {
        const r = h.rooms.find((x) => x.id === q.id); if (!r) continue;
        let A = [0, 0, 0], B = [0, 0, 0], Cc = [0, 0, 0], na = 0, nb = 0; const same = q.A === q.B;
        const tv = r.items.some((i) => i.kind === "media" && i.on && (i.dc === "tv" || /tv|uhd|television/i.test(i.name)));
        r.items.filter((i) => i.kind === "light").forEach((l, k) => {
          const c = lampColor(l);
          if (q.hasTv && /tv|backlight|bias|screen/i.test(l.name)) Cc = add(Cc, c);
          else if (!same && (/lamp|bloom|strip|mirror|vanity|desk|bedside|under/i.test(l.name) || (k > 0 && na > nb))) { B = add(B, c); nb++; } else { A = add(A, c); na++; }
        });
        A = A.map((v) => v / Math.max(1, na * 0.75)); B = B.map((v) => v / Math.max(1, nb * 0.75));
        const prop = (n) => r.items.some((i) => i.kind === "prop" && i.prop === n && i.on), fire = prop("fireplace"), tree = prop("tree");
        if (tv && q.hasTv) Cc = add(Cc.map((v) => v * 0.3), [0.3, 0.45, 0.8]);
        if (fire) Cc = add(Cc, [1.25, 0.42, 0.1]); if (tree) Cc = add(Cc, [0.26, 0.19, 0.12]);
        put(q.i, 3, A); put(q.i, 4, B); put(q.i, 5, Cc);
        put(q.i, 6, [sel === q.id ? 1 : 0, r.motion ? 1 : 0, tv ? 1 : 0, fire ? 1 : 0]);
        const cl = r.items.find((i) => i.kind === "climate");
        put(q.i, 7, [tree ? 1 : 0, prop("star") ? 1 : 0, cl ? (cl.action === "heating" ? 1 : cl.action === "cooling" ? -1 : 0) : 0, 0]);
        const t = r.temp != null ? tint(r.temp) : null; put(q.i, 9, t ? [...t, 1] : [0, 0, 0, 0]);
        figW.set(q.id, r.motion ? 1 : 0);
        if (q.fan) spin.goal = prop("fan") ? 1 : 0;
      }
      xw.forEach((v) => v.fill(0));
      for (const r of [...sc.doors, ...sc.yards]) {
        const now = h.rooms.find((x) => x.id === r.id), door = r.type === "door"; let n = 0;
        for (const l of now?.items.filter((i) => i.kind === "light") || []) {
          const role = door ? (n++ ? "porch2" : "porch") : /spa|pool|tub/i.test(l.name) ? "spa" : /flood|spot|security/i.test(l.name) ? "flood" : "string";
          const k = sc.lamps.findIndex((x) => x.role === role); if (k >= 0) xw[k] = add(xw[k], lampColor(l).map((v) => v * (role === "flood" ? 1.5 : role === "string" ? 0.75 : 0.9)));
        }
      }
      const night = 1 - smooth(-7, 5, elev), cloud = { sunny: 0, "clear-night": 0, partlycloudy: 0.42, windy: 0.3, "windy-variant": 0.5 }[weather] ?? (weather ? 0.85 : 0.2);
      const snow = /snow|hail/.test(weather), rain = /rain|pouring|lightning/.test(weather) && !/^snowy$/.test(weather);
      Object.assign(live, { night, cloud, snow: snow ? 1 : 0, rain: rain ? 1 : 0, wind: Math.min(1.6, (h.weather?.wind || 0) / 14), elev, az, pour: weather === "pouring" });
      const day = 1 - night, dim = 1 - cloud * 0.62, low = smooth(22, 1, elev) * (1 - smooth(-3, -9, elev));
      const a = clamp((az - 180) / 90, -1.1, 1.1), e = Math.max(0.12, Math.sin((Math.max(elev, 5) * Math.PI) / 180));
      const dir = night > 0.55 ? norm([-0.5, 0.95, 0.62]) : norm([a * 0.9, e + 0.22, 0.75]);
      if (Math.abs(dot(dir, extShadow) - 1) > 1e-4) { extShadow = dir; shadowDirty = true; }
      const sunC = night > 0.55 ? [0.1, 0.135, 0.23].map((v) => v * (0.5 + 0.5 * dim)) : [mix(3.1, 2.9, low), mix(2.75, 1.45, low), mix(2.35, 0.62, low)].map((v) => v * dim * dim * smooth(-7, 8, elev));
      const grey = (c) => { const l = (c[0] + c[1] + c[2]) / 3; return c.map((v) => mix(v, l, cloud * 0.6)); };
      const m3 = (p, q, t) => p.map((v, i) => mix(v, q[i], t));
      live.sky = {
        dir, sunC, top: grey(m3(m3([0.075, 0.2, 0.44], [0.05, 0.09, 0.24], low), [0.0022, 0.0042, 0.0125], night)), low: grey(m3(m3([0.38, 0.56, 0.74], [0.85, 0.36, 0.17], low), [0.013, 0.022, 0.052], night)), base: [0.0031, 0.0048, 0.0091],
        amb: grey(m3([0.62, 0.78, 1.02], [0.032, 0.046, 0.085], night)).map((v) => v * (0.55 + 0.45 * dim)), gnd: m3([0.2, 0.19, 0.16], [0.012, 0.014, 0.02], night),
        win: grey(m3(m3([0.55, 0.78, 1.05], [1.05, 0.5, 0.26], low), [0.014, 0.024, 0.06], night)), stars: night * (1 - cloud * 0.72),
        orb: night > 0.55 ? [0.84, 0.86, 0.042, 0.8 - cloud * 0.8] : [clamp(0.5 + a * 0.36, 0.1, 0.9), clamp(0.5 + elev / 95, 0.5, 0.92), 0.046, (1 - cloud * 0.85) * day], phase: ((Date.now() / 86400000 - 10962.76) / 29.530588) % 1 };
      live.anim = !still && !lite;
      live.slowAnim = !still && lite && (snow || rain || h.rooms.some((r) => r.items.some((i) => i.kind === "prop" && i.prop === "fireplace" && i.on)));
      if (sel !== selected) { const was = selected; selected = sel; goal.zoom = 1; if (sel) { goal.yaw = yawOf(sel) ?? clamp(goal.yaw, -0.14, 0.14); goal.pitch = yawOf(sel) ? 0.2 : 0.11; } else if (was) { goal.yaw = HOME.yaw; goal.pitch = HOME.pitch; } fly(); }
      wake();
    }

    // ---------------------------------------------------------------------------------- drawing
    let raf = 0, last = 0, lastDraw = 0, dirty = true, busy = 0, t = 0, slow = 0, frames = 0;
    const I = move(0, 0, 0);
    function wake(moving) { dirty = true; if (moving) busy = performance.now() + 900; if (!raf && !dead) raf = requestAnimationFrame(frame); }
    const quad = (p) => { gl.useProgram(p.p); gl.bindVertexArray(empty); };
    function drawWorld(p, main) {
      gl.uniformMatrix4fv(p.u.uModel, false, I); if (main) gl.uniform1i(p.u.uRoomO, 0);
      gl.bindVertexArray(world.vao); gl.drawElements(gl.TRIANGLES, world.n, gl.UNSIGNED_INT, 0);
      if (!main) return;
      gl.disable(gl.CULL_FACE);
      for (const q of sc.rooms) {
        if (q.fan) { gl.uniformMatrix4fv(p.u.uModel, false, move(...q.fan, spin.a)); gl.uniform1i(p.u.uRoomO, q.i); gl.bindVertexArray(fan.vao); gl.drawElements(gl.TRIANGLES, fan.n, gl.UNSIGNED_INT, 0); }
        const v = figs.get(q.id); if (v > 0.02) { const m = move(q.stand[0], q.stand[1], q.stand[2], 0.35), s = Math.min(1, (q.box[4] - q.box[1]) / 8.2); for (let k = 0; k < 11; k++) if (k % 4 !== 3) m[k] *= s * (k > 3 && k < 7 ? v : 1); gl.uniformMatrix4fv(p.u.uModel, false, m); gl.uniform1i(p.u.uRoomO, q.i); gl.bindVertexArray(figure.vao); gl.drawElements(gl.TRIANGLES, figure.n, gl.UNSIGNED_INT, 0); }
      }
      gl.enable(gl.CULL_FACE);
    }
    function frame(now) {
      raf = 0; if (dead || !live.sky || !W) return;
      const moving = now < busy, gap = moving ? 0 : live.anim ? 45 : live.slowAnim ? 180 : 0;
      const running = moving || live.anim || live.slowAnim;
      if (!dirty && !running) return;
      if (!dirty && now - lastDraw < gap) { raf = requestAnimationFrame(frame); return; }
      const dt = Math.min(0.5, (now - (last || now)) / 1000); last = now; lastDraw = now; dirty = false; if (!still) t += dt;
      // ease everything towards its goal
      const k = still ? 1 : 1 - Math.exp(-dt * 5.5), kc = still ? 1 : 1 - Math.exp(-dt * 6.5); let rest = 0;
      for (let i = 0; i < cur.length; i++) { const e = want[i] - cur[i]; if (Math.abs(e) > 0.002) { cur[i] += e * k; rest = 1; } else cur[i] = want[i]; }
      xc.forEach((v, i) => v.forEach((_, j) => { const e = xw[i][j] - v[j]; if (Math.abs(e) > 0.002) { v[j] += e * k; rest = 1; } else v[j] = xw[i][j]; }));
      for (const [id, v] of figs) { const e = figW.get(id) - v; if (Math.abs(e) > 0.01) { figs.set(id, v + e * k); rest = 1; } else figs.set(id, figW.get(id)); }
      live.mode += (live.modeGoal - live.mode) * k; if (Math.abs(live.modeGoal - live.mode) > 0.004) rest = 1; else live.mode = live.modeGoal;
      if (live.baked && live.bake < 1) { live.bake = Math.min(1, live.bake + (still ? 1 : dt * 2.2)); rest = 1; }
      spin.v += (spin.goal - spin.v) * k; spin.a += spin.v * dt * 14;
      for (const n of ["yaw", "pitch", "d"]) { const e = goal[n] - cam[n]; if (Math.abs(e) > 0.0006 * (n === "d" ? 60 : 1)) { cam[n] += e * kc; rest = 1; } else cam[n] = goal[n]; }
      for (let i = 0; i < 3; i++) { const e = goal.t[i] - cam.t[i]; if (Math.abs(e) > 0.01) { cam.t[i] += e * kc; rest = 1; } else cam.t[i] = goal.t[i]; }
      if (rest) { busy = Math.max(busy, now + 60); dirty = true; }          // keep going until settled, however slow the device

      const f = [Math.sin(cam.yaw) * Math.cos(cam.pitch), Math.sin(cam.pitch), Math.cos(cam.yaw) * Math.cos(cam.pitch)];
      eye = [cam.t[0] + f[0] * cam.d, cam.t[1] + f[1] * cam.d, cam.t[2] + f[2] * cam.d];
      vp = mul(persp(FOV, view.w / view.h, Math.max(1, cam.d - 110), cam.d + 170), look(eye, cam.t));
      const S_ = live.sky;
      gl.enable(gl.DEPTH_TEST); gl.enable(gl.CULL_FACE); gl.disable(gl.BLEND);
      if (shadowDirty) {
        const c = [(b.left + b.right) / 2, 4, -6], r = Math.hypot(b.right - b.left, 40) / 2 + 2;
        sunVP = mul(ortho(r, 1, 260), look([c[0] + S_.dir[0] * 130, c[1] + S_.dir[1] * 130, c[2] + S_.dir[2] * 130], c));
        gl.bindFramebuffer(gl.FRAMEBUFFER, shFb); gl.viewport(0, 0, SH, SH); gl.clear(gl.DEPTH_BUFFER_BIT); gl.useProgram(P.depth.p); gl.uniformMatrix4fv(P.depth.u.uVP, false, sunVP);
        gl.enable(gl.POLYGON_OFFSET_FILL); gl.polygonOffset(2, 4); drawWorld(P.depth, false); gl.disable(gl.POLYGON_OFFSET_FILL); shadowDirty = false;
      }
      const expo = mix(0.72, 1.12, live.night);
      gl.bindFramebuffer(gl.FRAMEBUFFER, post ? targets.ms : null); gl.viewport(0, 0, W, H); gl.clear(gl.DEPTH_BUFFER_BIT);
      // sky
      let p = P.sky; gl.depthMask(false); quad(p);
      gl.uniform3fv(p.u.uTop, S_.top); gl.uniform3fv(p.u.uLow, S_.low); gl.uniform3fv(p.u.uBase, S_.base); gl.uniform4fv(p.u.uOrb, S_.orb); gl.uniform2f(p.u.uAsp, W, H); gl.uniform1f(p.u.uStars, S_.stars); gl.uniform1f(p.u.uCloud, live.cloud);
      gl.uniform1f(p.u.uT, t); gl.uniform1f(p.u.uPhase, S_.phase); gl.uniform1f(p.u.uYaw, cam.yaw * 0.6); gl.uniform1f(p.u.uNight, live.night > 0.55 ? 1 : 0); gl.uniform1f(p.u.uExpo, expo); gl.uniform1i(p.u.uPost, post ? 1 : 0);
      const hz = project([cam.t[0], 0, b.back]); gl.uniform1f(p.u.uHor, clamp(hz ? 1 - hz[1] / view.h : 0.4, -0.3, 0.75));
      gl.drawArrays(gl.TRIANGLES, 0, 3); gl.depthMask(true);
      // the house
      p = P.main; gl.useProgram(p.p); const u = p.u;
      gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, shTex); gl.uniform1i(u.uSh, 0);
      const flick = still ? 1 : 0.86 + 0.14 * Math.sin(t * 9) * Math.sin(t * 5.3 + 1);
      const up = cur.slice(); for (const q of sc.rooms) { const o = (q.i * COLS + 5) * 4, fire = cur[(q.i * COLS + 6) * 4 + 3]; if (fire > 0) for (let i = 0; i < 3; i++) up[o + i] *= mix(1, flick, fire); if (hover === q.id) { const h = (q.i * COLS + 6) * 4; up[h] = Math.max(up[h], 0.45); } }
      gl.activeTexture(gl.TEXTURE1); gl.bindTexture(gl.TEXTURE_2D, dTex); gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, COLS, NR, gl.RGBA, gl.FLOAT, up); gl.uniform1i(u.uD, 1);
      gl.uniformMatrix4fv(u.uVP, false, vp); gl.uniformMatrix4fv(u.uSunVP, false, sunVP); gl.uniform3fv(u.uEye, eye); gl.uniform3fv(u.uSunD, S_.dir); gl.uniform3fv(u.uSunC, S_.sunC); gl.uniform3fv(u.uSky, S_.amb); gl.uniform3fv(u.uGnd, S_.gnd); gl.uniform3fv(u.uWin, S_.win);
      gl.uniform1f(u.uT, t); gl.uniform1f(u.uNight, live.night); gl.uniform1f(u.uMode, live.mode); gl.uniform1f(u.uSnow, live.snow); gl.uniform1f(u.uWet, live.rain); gl.uniform1f(u.uExpo, expo); gl.uniform1f(u.uBake, live.bake); gl.uniform1i(u.uPost, post ? 1 : 0); gl.uniform1i(u.uRooms, lite ? 0 : NR - 1); gl.uniform1i(u.uLamps, sc.lamps.length);
      if (sc.lamps.length) { gl.uniform3fv(u.uXP, sc.lamps.flatMap((l) => l.p)); gl.uniform3fv(u.uXC, xc.flat()); }
      drawWorld(p, true);
      if (live.snow || live.rain) {
        p = P.fall; gl.useProgram(p.p); gl.enable(gl.BLEND); gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA); gl.depthMask(false); gl.disable(gl.CULL_FACE);
        const rain = live.rain && !live.snow; gl.uniformMatrix4fv(p.u.uVP, false, vp); gl.uniform1f(p.u.uT, t); gl.uniform1f(p.u.uTop, b.topY + 14); gl.uniform1f(p.u.uSpeed, rain ? 34 : 2.6); gl.uniform1f(p.u.uSize, rain ? 0.32 : 0.36); gl.uniform1f(p.u.uRain, rain ? 1 : 0); gl.uniform1f(p.u.uWind, live.wind); gl.uniform1f(p.u.uBright, mix(1.25, 0.5, live.night));
        gl.bindVertexArray(fallVao); gl.drawArrays(gl.TRIANGLES, 0, drops * 6 * (live.pour || live.snow ? 1 : 0.6) | 0); gl.depthMask(true); gl.disable(gl.BLEND);
      }
      if (post) bloom();
      gl.bindVertexArray(null);
      api.onframe?.();
      if (lite && onSlow && live.baked && frames < 6) { const px = new Uint8Array(4), s = performance.now(); gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px); if (frames++ > 1 && performance.now() - s > 260 && ++slow > 2) { onSlow(); return; } dirty = dirty || frames < 6; }
      if (dirty || performance.now() < busy || running) raf = requestAnimationFrame(frame);
    }
    function bloom() {
      const T = targets, pass = (p, src, dst, cut) => { gl.bindFramebuffer(gl.FRAMEBUFFER, dst.fb); gl.viewport(0, 0, dst.w, dst.h); quad(p); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, src.tex); gl.uniform1i(p.u.uA, 0); gl.uniform2f(p.u.uPx, 0.5 / dst.w, 0.5 / dst.h); if (p.u.uCut) gl.uniform1f(p.u.uCut, cut || 0); gl.drawArrays(gl.TRIANGLES, 0, 3); };
      gl.bindFramebuffer(gl.READ_FRAMEBUFFER, T.ms); gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, T.full.fb); gl.blitFramebuffer(0, 0, W, H, 0, 0, W, H, gl.COLOR_BUFFER_BIT, gl.NEAREST);
      gl.disable(gl.DEPTH_TEST); gl.disable(gl.CULL_FACE);
      T.mips.forEach((m, i) => pass(P.down, i ? T.mips[i - 1] : T.full, m, i ? 0 : 0.85));
      gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE); for (let i = T.mips.length - 1; i > 0; i--) pass(P.up, T.mips[i], T.mips[i - 1]); gl.disable(gl.BLEND);
      gl.bindFramebuffer(gl.FRAMEBUFFER, null); gl.viewport(0, 0, W, H); quad(P.out); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, T.full.tex); gl.uniform1i(P.out.u.uA, 0); gl.activeTexture(gl.TEXTURE1); gl.bindTexture(gl.TEXTURE_2D, T.mips[0].tex); gl.uniform1i(P.out.u.uB, 1); gl.uniform1f(P.out.u.uGlow, mix(0.07, 0.17, live.night)); gl.drawArrays(gl.TRIANGLES, 0, 3); gl.activeTexture(gl.TEXTURE0);
    }

    bake(sc, lite ? 8 : 18, lite ? 4 : 12, () => !dead).then((vis) => {
      if (!vis || dead) return;
      gl.bindBuffer(gl.ARRAY_BUFFER, world.vis); gl.bufferSubData(gl.ARRAY_BUFFER, 0, vis); live.baked = true; wake(true);
    });

    const api = {
      update, resize, project, pick, wake,
      hover(id) { if (id !== hover) { hover = id; wake(); } },
      orbit(dx, dy) { const s = selected ? 0.6 : 1; goal.yaw = clamp(goal.yaw - dx * 0.005, -1.0 * s, 1.0 * s); goal.pitch = clamp(goal.pitch + dy * 0.004, 0.03, 0.95); if (still) Object.assign(cam, { yaw: goal.yaw, pitch: goal.pitch }); wake(true); },
      zoom(f) { goal.zoom = clamp(goal.zoom * f, 0.42, 1.3); goal.d = goal.base * goal.zoom; if (still) cam.d = goal.d; wake(true); },
      home() { goal.yaw = selected ? yawOf(selected) ?? 0 : HOME.yaw; goal.pitch = selected ? (yawOf(selected) ? 0.2 : 0.11) : HOME.pitch; goal.zoom = 1; fly(); },
      moved: () => goal.zoom !== 1 || (!selected && (Math.abs(goal.yaw - HOME.yaw) > 0.02 || Math.abs(goal.pitch - HOME.pitch) > 0.02)),
      mode(m) { live.modeGoal = m ? 1 : 0; wake(true); },
      // where a label belongs, and how wide its room is on screen
      anchor(id) {
        const q = sc.roomOf.get(id);
        if (!q) { const r = house.rooms.find((x) => x.id === id && x._anchor); const at = r && project(r._anchor), over = at && r.type !== "door" && sc.roomOf.has(pick(...at)); return r ? { p: over ? null : at, w: 999, below: r.type === "door" } : null; }
        const l = project([q.box[0], q.box[4] - 0.35, 0]), r = project([q.box[3], q.box[4] - 0.35, 0]); return l && r ? { p: [(l[0] + r[0]) / 2, (l[1] + r[1]) / 2], w: r[0] - l[0], inside: true } : null;
      },
      stats: () => ({ vertices: sc.g.count, triangles: world.n / 3, post, baked: !!live.baked }),
      destroy() { dead = true; cancelAnimationFrame(raf); freeTargets(); gl.getExtension("WEBGL_lose_context")?.loseContext(); },
    };
    canvas.addEventListener("webglcontextlost", (e) => { if (!dead) { e.preventDefault(); dead = true; onSlow?.(); } });
    return api;
  }
  return { create };
})();
