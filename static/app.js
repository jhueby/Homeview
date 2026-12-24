"use strict";
/* Homeview: interactive, read-only view of the house (Home Assistant) and the home lab (Prometheus).
   Data: GET /api/state every 5 s; charts from /api/history/{prom,ha}; camera stills from /api/camera. */

const $ = (s, el = document) => el.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const NS = "http://www.w3.org/2000/svg";
// /?kiosk : the House view for a wall tablet, embedded in a Home Assistant dashboard. House only, no lab or exposure,
// a Home button, and touches reported up to the parent page by postMessage (they don't cross the frame otherwise).
const KIOSK = new URLSearchParams(location.search).has("kiosk");
const EMBEDDED = window.parent !== window;
const S = { data: null, tab: "house", sel: { house: null, lab: null, surface: null, attack: null }, hours: 24, guest: null, stopped: false,
            fails: 0, keys: { house: "", lab: "" }, cache: new Map() };

// ------------------------------------------------------------------------------------ formatting
const num = (v, d = 0) => (v == null || isNaN(v) ? "—" : Number(v).toFixed(d));
const pct = (v) => (v == null ? "—" : `${Math.round(v)}%`);
function bytes(b) {
  if (b == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b.toFixed(b >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}
function bits(bps) {               // bytes/s -> bits/s text
  if (bps == null) return "—";
  let b = bps * 8; const u = ["b/s", "kb/s", "Mb/s", "Gb/s"]; let i = 0;
  while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
  return `${b.toFixed(b >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}
function dur(s) {
  if (!s) return "—";
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}
function ago(iso) {
  if (!iso) return "";
  const s = (Date.now() - new Date(iso)) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}
const time = (t) => new Date(t * 1000).toLocaleString([], { weekday: "short", hour: "numeric", minute: "2-digit" });
// room temperatures come in Home Assistant's own unit; the colours are defined in F
const unit = () => S.data?.house?.unit || "°C";
const inF = (t) => (t == null ? null : unit() === "°F" ? t : t * 9 / 5 + 32);
// temperature -> colour: cold blue, comfortable green, warm amber, hot red
function tempHue(t) {
  const f = inF(t), stops = [[58, 215], [64, 185], [68, 145], [72, 95], [76, 40], [82, 6]];
  if (f <= stops[0][0]) return stops[0][1];
  for (let i = 1; i < stops.length; i++) {
    if (f <= stops[i][0]) {
      const [f0, h0] = stops[i - 1], [f1, h1] = stops[i];
      return h0 + (h1 - h0) * ((f - f0) / (f1 - f0));
    }
  }
  return stops[stops.length - 1][1];
}
const tempFill = (f) => (f == null ? "#1b2433" : `hsl(${tempHue(f).toFixed(0)} 52% 30%)`);
const tempInk = (f) => (f == null ? "#9aa7b8" : `hsl(${tempHue(f).toFixed(0)} 75% 68%)`);

// ------------------------------------------------------------------------------------ svg + tooltip
function el(tag, attrs = {}, parent) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) e.setAttribute(k, v);
  if (parent) parent.appendChild(e);
  return e;
}
// Fit an SVG text into `max` user units: shrink the font down to `min` px, then trim with an ellipsis.
// (Lengths are in the drawing's own units, so this holds at any zoom. Needs the SVG to be visible.)
function fitText(t, max, size, min) {
  const full = t.textContent;                         // callers set the text right before fitting it
  let s = size;
  t.style.fontSize = `${s}px`;
  while (t.getComputedTextLength() > max && s > min) { s -= 0.5; t.style.fontSize = `${s}px`; }
  for (let n = full.length; n > 1 && t.getComputedTextLength() > max; n--) t.textContent = `${full.slice(0, n - 1).trimEnd()}…`;
}

const tip = $("#tip");
function showTip(ev, html) { tip.innerHTML = html; tip.classList.add("on"); moveTip(ev); }
function moveTip(ev) {
  const x = Math.min(ev.clientX + 16, innerWidth - tip.offsetWidth - 8);
  const y = Math.min(ev.clientY + 16, innerHeight - tip.offsetHeight - 8);
  tip.style.left = `${x}px`; tip.style.top = `${y}px`;
}
const hideTip = () => tip.classList.remove("on");

// Select something on a tab (null = back to that tab's overview). Selecting from the overview adds a history
// entry, so the browser's back button / a phone's back gesture returns to the overview.
function select(tab, id) {
  const was = S.sel[tab];
  if (!id && was && history.state && history.state.sel === tab) { history.back(); return; }   // popstate clears it
  S.sel[tab] = id;
  S.guest = null;
  S.keys[tab] = "";
  if (id && !was) history.pushState({ sel: tab }, "", location.hash);
  render();
}
addEventListener("popstate", () => {
  if (S.sel[S.tab]) { S.sel[S.tab] = null; S.guest = null; S.keys[S.tab] = ""; render(); }
});
const backBtn = (label) => `<button class="back" data-back>← ${label}</button>`;

// ------------------------------------------------------------------------------------ data loop
async function poll() {
  try {
    const r = await fetch("/api/state", { cache: "no-store" });
    if (!r.ok) throw new Error(r.status);
    S.data = await r.json();
    S.fails = 0;
    render();
  } catch (e) {
    S.fails++;
  }
  $("#dot").className = `dot ${S.fails ? "bad" : "ok"}`;
}
function tick() { $("#clock").textContent = new Date().toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }); }

function setTab(tab) {
  S.tab = tab;
  for (const b of document.querySelectorAll(".tabs button")) b.setAttribute("aria-selected", String(b.dataset.tab === tab));
  for (const t of ["house", "lab", "surface", "attack"]) $(`#view-${t}`).classList.toggle("on", tab === t);
  history.replaceState(null, "", `#${tab}`);
  S.keys[tab] = "";                                   // redraw that tab's panel
  render();
}

function render() {
  if (!S.data) return;
  const feat = S.data.features || {};                  // tabs with nothing configured behind them are hidden
  for (const t of ["house", "lab", "attack"]) document.querySelector(`.tabs [data-tab="${t}"]`).hidden = feat[t] === false;
  if (feat[S.tab] === false && !KIOSK) return setTab("surface");
  const where = $("#where");
  where.hidden = !S.data.external;
  where.textContent = "External · via Cloudflare";
  renderChips();
  if (S.tab === "surface") { renderSurface(); renderDrawer("surface"); return; }
  if (S.tab === "attack") { renderAttack(); return; }
  if (S.tab === "house") { renderHouse(); renderDrawer("house"); }
  else { renderLab(); renderDrawer("lab"); }
}

// ------------------------------------------------------------------------------------ header chips
function renderChips() {
  const h = S.data.house, lab = S.data.lab, out = [];
  if (h?.weather?.temp != null) {
    out.push(`<span class="chip" title="Outside (forecast)">${weatherIcon(h.weather.state)} <b>${num(h.weather.temp)}°</b> ${esc(prettyWeather(h.weather.state))}</span>`);
  }
  const temps = (h?.rooms || []).filter((r) => r.level !== "outside" && r.temp != null).map((r) => r.temp);
  if (temps.length) out.push(`<span class="chip click" data-go="house" title="Average of the rooms with a sensor">🏠 Inside <b>${num(temps.reduce((a, b) => a + b, 0) / temps.length, 1)}°</b></span>`);
  if (h) out.push(`<span class="chip click" data-go="house">💡 <b>${h.lights_on_total}</b> on</span>`);
  for (const p of h?.persons || []) {
    const home = p.state === "home";
    out.push(`<span class="chip" title="Presence from the Home Assistant app"><span class="sd" style="background:${home ? "var(--up)" : "var(--off)"}"></span>${esc(p.name)} · <b>${home ? "Home" : esc(p.state === "not_home" ? "Away" : p.state || "?")}</b></span>`);
  }
  if (KIOSK) { $("#chips").innerHTML = out.join(""); return; }
  if (lab) {
    const net = lab.nodes.find((n) => n.source === "wan");
    if (net?.metrics?.rtt != null) out.push(`<span class="chip click" data-go="lab" data-node="${esc(net.id)}"><span class="sd" style="background:var(--${net.status === "up" ? "up" : net.status === "warn" ? "warn" : "down"})"></span>Internet <b>${num(net.metrics.rtt)} ms</b></span>`);
    const plex = lab.nodes.find((n) => n.source === "plex");
    if (plex?.metrics?.sessions) out.push(`<span class="chip click" data-go="lab" data-node="${esc(plex.id)}">▶ Plex <b>${plex.metrics.sessions}</b> playing</span>`);
    const live = lab.nodes.filter((n) => ["up", "warn", "down"].includes(n.status));
    const bad = live.filter((n) => n.status === "down").length, warn = live.filter((n) => n.status === "warn").length;
    out.push(`<span class="chip click" data-go="lab"><span class="sd" style="background:var(--${bad ? "down" : warn ? "warn" : "up"})"></span>Lab <b>${live.length - bad}/${live.length}</b> up</span>`);
    const fresh = (S.data.lab.network?.devices || []).filter((d) => d.new).length;
    if (fresh) out.push(`<span class="chip click" data-go="lab" title="First seen on the network recently"><span class="sd" style="background:var(--warn)"></span>New on network <b>${fresh}</b></span>`);
  }
  const upd = (lab?.nodes || []).filter((n) => n.updates?.pending);
  if (upd.length) {
    const sec = upd.reduce((a, n) => a + (n.updates.security || 0), 0);
    out.push(`<span class="chip click" data-go="lab" title="Pending updates across the lab"><span class="sd" style="background:var(--${sec ? "warn" : "off"})"></span>Updates <b>${sec ? `${sec} security` : `${upd.length} systems`}</b></span>`);
  }
  const sv = S.data.surface?.severity;
  if (sv) {
    const top_ = sv.high ? ["high", "var(--down)"] : sv.medium ? ["medium", "var(--tunnel)"] : null;
    out.push(`<span class="chip click" data-go="surface" title="External attack surface"><span class="sd" style="background:${top_ ? top_[1] : "var(--up)"}"></span>Exposure <b>${top_ ? `${sv[top_[0]]} ${top_[0]}` : "clean"}</b></span>`);
  }
  const am = S.data.attack;
  if (am?.ok && am.total != null) out.push(`<span class="chip click" data-go="attack" title="Outside connections reaching the edge firewall in the last hour"><span class="sd" style="background:#ff6b61"></span>Inbound <b>${Number(am.total).toLocaleString()}</b>/h</span>`);
  $("#chips").innerHTML = out.join("");
}
function weatherIcon(s) {
  return { sunny: "☀️", "clear-night": "🌙", partlycloudy: "⛅", cloudy: "☁️", rainy: "🌧️", pouring: "🌧️", snowy: "🌨️",
    "snowy-rainy": "🌨️", lightning: "⛈️", "lightning-rainy": "⛈️", fog: "🌫️", windy: "💨", "windy-variant": "💨", hail: "🌨️" }[s] || "🌡️";
}
const prettyWeather = (s) => ({ partlycloudy: "Partly cloudy", "clear-night": "Clear", "lightning-rainy": "Storms",
  "snowy-rainy": "Sleet", "windy-variant": "Windy" }[s] || (s ? s[0].toUpperCase() + s.slice(1) : ""));

// ====================================================================================== HOUSE
const H = { built: false, rooms: new Map() };
const outdoor = (r) => r.type === "door" || r.type === "yard";      // layout.json room "type"

function buildHouse(house) {
  const rooms = house.rooms;
  const svg = $("#housesvg");
  svg.innerHTML = "";
  svg.onclick = (ev) => { if (!ev.target.closest(".room,.hot") && S.sel.house) select("house", null); };
  const defs = el("defs", {}, svg);
  defs.innerHTML = `
    <linearGradient id="skyDay" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#23507e"/><stop offset="1" stop-color="#6f9fc7"/></linearGradient>
    <linearGradient id="skyNight" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#040811"/><stop offset="1" stop-color="#15223a"/></linearGradient>
    <linearGradient id="soil" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2b2117"/><stop offset="1" stop-color="#140f0a"/></linearGradient>
    <radialGradient id="glowG"><stop offset="0" stop-color="#ffd98a" stop-opacity=".95"/><stop offset=".55" stop-color="#ffc864" stop-opacity=".35"/><stop offset="1" stop-color="#ffc864" stop-opacity="0"/></radialGradient>
    <filter id="soft" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="5"/></filter>`;
  el("rect", { id: "sky", x: 0, y: 0, width: 1000, height: 400, fill: "url(#skyDay)" }, svg);
  const stars = el("g", { id: "stars", opacity: 0 }, svg);
  let seed = 7;
  const rnd = () => ((seed = (seed * 9301 + 49297) % 233280) / 233280);
  for (let i = 0; i < 70; i++) el("circle", { cx: (rnd() * 1000).toFixed(0), cy: (rnd() * 210).toFixed(0), r: (rnd() * 1.3 + 0.3).toFixed(2), fill: "#dfe8ff", opacity: (0.4 + rnd() * 0.6).toFixed(2) }, stars);
  el("circle", { id: "sun", cx: 120, cy: 90, r: 26, fill: "#ffd76a" }, svg);
  // ground; roofs and level labels come from layout.json (house.roofs, house.levels)
  el("rect", { x: 0, y: 400, width: 1000, height: 160, fill: "#141d16" }, svg);
  el("rect", { x: 0, y: 398, width: 1000, height: 6, fill: "#25402b" }, svg);
  for (const points of house.roofs || []) el("polygon", { points, fill: "#2f3a52", stroke: "#0b111b", "stroke-width": 2 }, svg);
  const lv = el("g", {}, svg);
  for (const l of house.levels || []) if (l.y != null) el("text", { x: 8, y: l.y, class: "lvl" }, lv).textContent = l.label.toUpperCase();

  H.rooms.clear();
  for (const r of rooms) {
    const { x, y, w, h } = r.shape;
    const g = el("g", { class: outdoor(r) ? "hot" : "room", "data-id": r.id }, svg);
    const parts = { g };
    if (r.type === "door") {                      // a door with a porch light and doorbell camera
      parts.body = el("rect", { x, y, width: w, height: h, rx: 2, fill: "#6a3e22", stroke: "#0b111b", "stroke-width": 2 }, g);
      el("rect", { x: x + 5, y: y + 6, width: w - 10, height: h * 0.35, rx: 1, fill: "#5a3420" }, g);
      el("circle", { cx: x + w - 7, cy: y + h * 0.58, r: 2.2, fill: "#e0b25c" }, g);
      parts.lamp = el("circle", { cx: x + w + 9, cy: y + 8, r: 5, fill: "#5b5340" }, g);
      parts.glow = el("ellipse", { cx: x + w + 9, cy: y + 14, rx: 34, ry: 30, fill: "url(#glowG)", class: "glow", opacity: 0, filter: "url(#soft)" }, g);
      parts.cam = el("circle", { cx: x - 7, cy: y + h * 0.5, r: 4, fill: "#9aa7b8", stroke: "#0b111b" }, g);
      parts.ring = el("circle", { cx: x - 7, cy: y + h * 0.5, r: 7, fill: "none", stroke: "#7ee0ff", "stroke-width": 2, opacity: 0 }, g);
    } else if (r.type === "yard") {               // an outdoor zone: camera and floodlight
      parts.body = el("rect", { x, y, width: w, height: h, fill: "transparent" }, g);
      parts.lamp = el("rect", { x: x + 8, y: y + 52, width: 14, height: 8, rx: 2, fill: "#5b5340" }, g);
      parts.glow = el("ellipse", { cx: x + 30, cy: y + 86, rx: 60, ry: 34, fill: "url(#glowG)", class: "glow", opacity: 0, filter: "url(#soft)" }, g);
      parts.cam = el("rect", { x: x + 58, y: y + 58, width: 14, height: 9, rx: 2, fill: "#9aa7b8", stroke: "#0b111b" }, g);
      parts.ring = el("circle", { cx: x + 65, cy: y + 62, r: 11, fill: "none", stroke: "#7ee0ff", "stroke-width": 2, opacity: 0 }, g);
      const t = el("text", { x: x + w / 2, y: y + 16, class: "rlabel", "text-anchor": "middle" }, g); t.textContent = r.label;
    } else {
      parts.body = el("rect", { x, y, width: w, height: h, rx: 2, fill: "#1b2433", class: "body" }, g);
      parts.win = el("rect", { x: x + w * 0.56, y: y + 22, width: w * 0.34, height: h * 0.34, rx: 2, class: "win", fill: "#0d1726", stroke: "#0b111b" }, g);
      el("line", { x1: x + w * 0.73, y1: y + 22, x2: x + w * 0.73, y2: y + 22 + h * 0.34, stroke: "#0b111b", "stroke-width": 1.5 }, g);
      parts.glow = el("ellipse", { cx: x + w / 2, cy: y + 18, rx: w * 0.55, ry: h * 0.5, fill: "url(#glowG)", class: "glow", opacity: 0, filter: "url(#soft)" }, g);
      const lab = el("text", { x: x + 8, y: y + 17, class: "rlabel" }, g); lab.textContent = r.label;
      parts.temp = el("text", { x: x + 8, y: y + 46, class: "rtemp" }, g);
      parts.meta = el("text", { x: x + 8, y: y + h - 10, class: "rmeta" }, g);
      if (r.tv) {                                 // a TV on the wall
        parts.tv = el("rect", { x: x + 12, y: y + h - 52, width: 64, height: 32, rx: 2, fill: "#0a0e14", stroke: "#2a3346", "stroke-width": 2 }, g);
      }
    }
    g.addEventListener("mouseenter", (ev) => showTip(ev, roomTip(r.id)));
    g.addEventListener("mousemove", moveTip);
    g.addEventListener("mouseleave", hideTip);
    g.addEventListener("click", () => select("house", S.sel.house === r.id ? null : r.id));
    H.rooms.set(r.id, parts);
  }
  const person = el("g", { id: "person", opacity: 0 }, svg);
  el("circle", { cx: 352, cy: 418, r: 6.5, fill: "#e6ecf5" }, person);
  el("path", { d: "M341 450 q11 -30 22 0 z", fill: "#e6ecf5" }, person);
  H.built = true;
}

function roomTip(id) {
  const r = (S.data.house?.rooms || []).find((x) => x.id === id);
  if (!r) return "";
  const bits_ = [];
  if (r.temp != null) bits_.push(`${num(r.temp, 1)}${unit()}${r.humidity != null ? ` · ${num(r.humidity)}% RH` : ""}`);
  if (r.lights) bits_.push(`💡 ${r.lights_on}/${r.lights} lights on`);
  if (r.motion) bits_.push("motion now");
  for (const p of r.items.filter((i) => i.kind === "prop" && i.on)) bits_.push(`${esc(p.name)} on`);
  if (r.media_on) bits_.push("📺 TV on");
  if (r.cameras?.length) bits_.push("📷 camera");
  return `<b>${esc(r.label)}</b><div class="m">${bits_.join("<br>") || "nothing reporting"}</div>`;
}

// ------------------------------------------------------------------------------------ the house in 3D (static/house3d.js)
const H3 = { api: null, tried: false, labels: new Map(), temp: false };
const rgbOf = (css) => { const m = css.match(/hsl\(([\d.]+) ([\d.]+)% ([\d.]+)%\)/).slice(1).map(Number), s = m[1] / 100, l = m[2] / 100, a = s * Math.min(l, 1 - l);
  return [0, 8, 4].map((n) => { const k = (n + m[0] / 30) % 12; return Math.pow(l - a * Math.max(-1, Math.min(k - 3, 9 - k, 1)), 2.2); }); };
const tempTint = (t) => rgbOf(`hsl(${tempHue(t).toFixed(0)} 72% 50%)`);

function start3d(h) {
  H3.tried = true;
  const q = new URLSearchParams(location.search), box = $("#h3d"), canvas = $("#housegl");
  if (q.has("flat") || typeof House3D === "undefined") return;
  const flat = () => { H3.api = null; box.hidden = true; $("#housesvg").style.display = ""; H.built = false; render(); };
  try {
    H3.api = House3D.create({ canvas, house: h, lite: KIOSK || q.has("lite"), still: matchMedia("(prefers-reduced-motion: reduce)").matches, onSlow: flat });
  } catch (e) { console.error(e); H3.api = null; }
  if (!H3.api) return;
  box.hidden = false;
  $("#housesvg").style.display = "none";
  const fit = () => { const r = box.getBoundingClientRect(); if (r.width > 1) { H3.api?.resize(r.width, r.height); place3d(); } };
  new ResizeObserver(fit).observe(box); fit();
  H3.api.onframe = place3d;
  const labels = $("#h3labels"); labels.innerHTML = "";
  for (const r of h.rooms) {
    const b = document.createElement("button");
    b.className = "h3l"; b.dataset.id = r.id; labels.appendChild(b); H3.labels.set(r.id, b);
    b.addEventListener("click", () => select("house", S.sel.house === r.id ? null : r.id));
    b.addEventListener("mouseenter", (ev) => { H3.api?.hover(r.id); showTip(ev, roomTip(r.id)); });
    b.addEventListener("mousemove", moveTip);
    b.addEventListener("mouseleave", () => { H3.api?.hover(null); hideTip(); });
  }
  // drag turns the house, a tap picks a room, wheel or pinch zooms
  const ptr = new Map(); let travel = 0, pinch = 0;
  const pos = (ev) => { const r = canvas.getBoundingClientRect(); return [ev.clientX - r.left, ev.clientY - r.top]; };
  canvas.addEventListener("pointerdown", (ev) => { ptr.set(ev.pointerId, [ev.clientX, ev.clientY]); if (ptr.size === 1) travel = 0; pinch = 0; canvas.setPointerCapture(ev.pointerId); hideTip(); });
  canvas.addEventListener("pointermove", (ev) => {
    const was = ptr.get(ev.pointerId);
    if (!was) { if (ev.pointerType === "mouse") { const id = H3.api?.pick(...pos(ev)); H3.api?.hover(id); canvas.style.cursor = id ? "pointer" : "grab"; id ? showTip(ev, roomTip(id)) : hideTip(); } return; }
    const dx = ev.clientX - was[0], dy = ev.clientY - was[1]; ptr.set(ev.pointerId, [ev.clientX, ev.clientY]); travel += Math.abs(dx) + Math.abs(dy);
    if (ptr.size === 2) { const [a, b] = [...ptr.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]); if (pinch) H3.api?.zoom(pinch / d); pinch = d; }
    else if (travel > 6) H3.api?.orbit(dx, ev.pointerType === "mouse" ? dy : 0);
  });
  const up = (ev) => { const tap = ptr.size === 1 && travel <= 6 && ev.type === "pointerup"; ptr.delete(ev.pointerId); pinch = 0; if (tap) { const id = H3.api?.pick(...pos(ev)); if (id || S.sel.house) select("house", id && id !== S.sel.house ? id : null); } };
  canvas.addEventListener("pointerup", up); canvas.addEventListener("pointercancel", up);
  canvas.addEventListener("pointerleave", () => { H3.api?.hover(null); hideTip(); });
  canvas.addEventListener("wheel", (ev) => { if (innerWidth <= 980 && !ev.ctrlKey) return; ev.preventDefault(); H3.api?.zoom(Math.exp(ev.deltaY * 0.0011)); }, { passive: false });
  box.addEventListener("click", (ev) => {
    const m = ev.target.closest("[data-h3]");
    if (m) { H3.temp = m.dataset.h3 === "temp"; H3.api?.mode(H3.temp); for (const b of box.querySelectorAll("[data-h3]")) b.setAttribute("aria-pressed", String(b === m)); $("#h3scale").hidden = !H3.temp; }
    if (ev.target.closest("#h3home")) H3.api?.home();
  });
}
// pin the labels to their rooms (hovering or opening a room always names it)
function place3d() {
  if (!H3.api) return;
  for (const [id, b] of H3.labels) {
    const a = H3.api.anchor(id), w = b._w || [40, 0], mine = id === S.sel.house;
    const tight = !!a?.inside && !mine && a.w < w[0] + 4;                 // no room for the name: the temperature alone, or nothing
    const show = !!a?.p && (S.sel.house ? mine : !tight || (w[1] > 0 && a.w > w[1])) && !(innerWidth < 560 && !a.inside && !mine);
    b.classList.toggle("tight", tight);
    b.style.visibility = show ? "" : "hidden";
    if (a?.p) b.style.transform = `translate(${a.p[0].toFixed(1)}px,${a.p[1].toFixed(1)}px) translate(-50%,${a.inside || a.below ? "0" : "-100%"})`;
  }
  $("#h3home").hidden = !H3.api.moved();
}
function render3d(h) {
  const dbg = S.sky || (() => { const p = new URLSearchParams(location.search).get("sky"); if (!p) return null; const [elevation, weather, azimuth] = p.split(","); return { elevation: +elevation, weather: weather || undefined, azimuth: azimuth ? +azimuth : undefined }; })();
  H3.api.update(h, S.sel.house, tempTint, dbg);                        // ?sky=40,sunny,150 previews another hour and weather
  for (const r of h.rooms) {
    const b = H3.labels.get(r.id); if (!b) continue;
    const html = `${r.motion ? `<i class="mv" title="Motion now"></i>` : ""}<span>${esc(r.label)}</span>${r.temp != null ? `<b style="color:${tempInk(r.temp)}">${num(r.temp)}°</b>` : ""}`;
    if (b._html !== html) { b.innerHTML = b._html = html; b.classList.remove("tight"); const full = b.offsetWidth; b.classList.add("tight"); b._w = [full, r.temp != null ? b.offsetWidth : 0]; b.setAttribute("aria-label", `${r.label}${r.temp != null ? `, ${num(r.temp)} degrees` : ""}, ${r.lights_on} lights on`); }
    b.classList.toggle("sel", S.sel.house === r.id);
  }
  const ends = $("#h3scale").querySelectorAll("b"), f = unit() === "°F"; ends[0].textContent = f ? "58°" : "14°"; ends[1].textContent = f ? "82°" : "28°";
  place3d();
  $("#hlegend").innerHTML = `<span><i style="background:#7ee0ff;border-radius:50%"></i>someone or something is moving there</span><span>${KIOSK ? "Tap a room" : matchMedia("(pointer: coarse)").matches || innerWidth <= 980 ? "Tap a room to step inside · drag to turn · pinch to zoom" : "Click a room to step inside · drag to turn · scroll to zoom"}</span>`;
}

function renderHouse() {
  const h = S.data.house;
  if (!h) return;
  if (!H3.tried) start3d(h);
  if (H3.api) return render3d(h);
  if (!H.built) buildHouse(h);
  const day = h.sun?.state === "above_horizon";
  $("#sky").setAttribute("fill", day ? "url(#skyDay)" : "url(#skyNight)");
  $("#stars").setAttribute("opacity", day ? 0 : 1);
  const elev = h.sun?.elevation ?? 30;
  const sun = $("#sun");
  sun.setAttribute("cy", Math.max(40, 230 - elev * 3.2).toFixed(0));
  sun.setAttribute("fill", day ? "#ffd76a" : "#d9e2f2");
  sun.setAttribute("r", day ? 26 : 18);
  $("#person").setAttribute("opacity", (h.persons || []).some((p) => p.state === "home") ? 1 : 0);

  for (const r of h.rooms) {
    const p = H.rooms.get(r.id);
    if (!p) continue;
    const on = r.items.filter((i) => i.kind === "light" && i.on);
    const bri = on.length ? on.reduce((a, l) => a + (l.bri || 100), 0) / on.length / 100 : 0;
    p.glow.setAttribute("opacity", on.length ? (0.35 + 0.55 * bri).toFixed(2) : 0);
    if (outdoor(r)) {
      p.lamp.setAttribute("fill", on.length ? "#ffe08a" : "#5b5340");
      p.ring.setAttribute("opacity", r.motion ? 1 : 0);
    } else {
      p.body.setAttribute("fill", tempFill(r.temp));
      p.win.setAttribute("fill", on.length ? `rgba(255,214,130,${(0.45 + 0.5 * bri).toFixed(2)})` : day ? "#5d86ad" : "#0d1726");
      p.temp.textContent = r.temp != null ? `${num(r.temp, 0)}°` : "";
      p.temp.setAttribute("fill", tempInk(r.temp));
      const m = [];
      if (r.lights) m.push(`💡${r.lights_on}/${r.lights}`);
      if (r.humidity != null) m.push(`${num(r.humidity)}%`);
      if (r.media_on) m.push("📺");
      p.meta.textContent = m.join("  ");
      if (p.tv) p.tv.setAttribute("fill", r.media_on ? "#1d6fa5" : "#0a0e14");
    }
    p.g.classList.toggle("motion", !!r.motion && !outdoor(r));
    p.g.classList.toggle("sel", S.sel.house === r.id);
  }
  $("#hlegend").innerHTML = `<span><i class="grad"></i> ${unit() === "°F" ? "58° → 82°F" : "14° → 28°C"} room colour</span><span><i style="background:var(--light)"></i>lights on</span>
    <span>pulsing outline = motion</span><span>click a room or the door for details</span>`;
}

// ====================================================================================== LAB
const L = { built: false, nodes: new Map(), links: [] };
const SIZE = { host: [240, 112], service: [150, 56], cloud: [160, 66], default: [150, 66] };
const ICON = { cloud: "☁️", firewall: "🛡️", switch: "🔀", host: "🖥️", nas: "🗄️", gpu: "⚡", pc: "💻", service: "◆", ap: "📶", vlan: "🔒" };
const sz = (n) => SIZE[n.kind] || SIZE.default;

function buildLab(lab) {
  const svg = $("#labsvg");
  svg.innerHTML = "";
  svg.onclick = (ev) => { if (!ev.target.closest(".nd") && S.sel.lab) select("lab", null); };
  const defs = el("defs", {}, svg);
  defs.innerHTML = `<pattern id="grid" width="28" height="28" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" fill="#1a2436"/></pattern>`;
  el("rect", { x: 0, y: 0, width: 1400, height: 760, fill: "url(#grid)" }, svg);
  const byId = Object.fromEntries(lab.nodes.map((n) => [n.id, n]));
  const lg = el("g", {}, svg);
  L.links = lab.links.map(([a, b, kind]) => {
    const A = byId[a], B = byId[b];
    if (!A || !B) return null;
    let d;
    if (kind === "tunnel") {
      const mx = (A.x + B.x) / 2, my = Math.min(A.y, B.y) - 10;
      d = `M${A.x},${A.y} Q${mx + 120},${my + 140} ${B.x},${B.y}`;
    } else d = `M${A.x},${A.y} L${B.x},${B.y}`;
    const path = el("path", { d, class: `lk ${kind}` }, lg);
    return { a, b, kind, path };
  }).filter(Boolean);
  L.nodes.clear();
  for (const n of lab.nodes) {
    const [w, h] = sz(n);
    const g = el("g", { class: "nd", "data-id": n.id, transform: `translate(${n.x - w / 2},${n.y - h / 2})` }, svg);
    el("rect", { class: "card", width: w, height: h, rx: 12 }, g);
    const tx = n.kind === "service" ? 14 : 38;           // small service cards skip the icon to fit their names
    if (n.kind !== "service") { const ic = el("text", { x: 12, y: 27, class: "ic" }, g); ic.textContent = ICON[n.kind] || "●"; }
    const nm = el("text", { x: tx, y: 24, class: "nm" }, g); nm.textContent = n.label;
    const sb = el("text", { x: tx, y: 40, class: "sb" }, g); sb.textContent = n.sub || "";
    fitText(nm, n.kind === "host" ? 90 : w - tx - 24, 15, 11);   // clear of the status dot (and host temp label)
    fitText(sb, w - tx - 10, 11.5, 9.5);
    const dot = el("circle", { cx: w - 14, cy: 16, r: 5.5, class: "sdot st-unknown" }, g);
    const parts = { g, dot, w, h };
    if (n.kind === "host") {
      parts.bars = ["CPU", "MEM", "DISK"].map((label, i) => {
        const y = 54 + i * 14;
        const t = el("text", { x: 12, y: y + 8, class: "mt" }, g); t.textContent = label;
        el("rect", { x: 48, y, width: 110, height: 7, rx: 3.5, class: "gbar" }, g);
        const f = el("rect", { x: 48, y, width: 0, height: 7, rx: 3.5, class: "gfill", fill: "var(--accent)" }, g);
        const v = el("text", { x: 164, y: y + 8, class: "mt" }, g);
        return { f, v };
      });
      parts.foot = el("text", { x: w - 28, y: 21, class: "mt", "text-anchor": "end" }, g);   // beside the dot, clear of the subtitle
    } else if (n.kind !== "service") {
      parts.line = el("text", { x: 12, y: h - 10, class: "mt" }, g);
    }
    parts.upd = el("text", { x: w - 12, y: h - 9, class: "upd", "text-anchor": "end" }, g);
    g.addEventListener("mouseenter", (ev) => { focusNode(n.id, true); showTip(ev, nodeTip(n.id)); });
    g.addEventListener("mousemove", moveTip);
    g.addEventListener("mouseleave", () => { focusNode(n.id, false); hideTip(); });
    g.addEventListener("click", () => select("lab", S.sel.lab === n.id ? null : n.id));
    L.nodes.set(n.id, parts);
  }
  L.built = true;
}

function focusNode(id, on) {
  const near = new Set([id]);
  for (const l of L.links) {
    const hit = l.a === id || l.b === id;
    if (hit) { near.add(l.a); near.add(l.b); }
    l.path.classList.toggle("hi", on && hit);
    l.path.classList.toggle("dimmed", on && !hit);
  }
  for (const [nid, p] of L.nodes) p.g.classList.toggle("dimmed", on && !near.has(nid));
}

function nodeTip(id) {
  const n = (S.data.lab?.nodes || []).find((x) => x.id === id);
  if (!n) return "";
  return `<b>${esc(n.label)}</b><div class="m">${esc(n.sub || "")}<br>${esc(statusText(n.status))}${summary(n) ? ` · ${esc(summary(n))}` : ""}</div>`;
}
const statusText = (s) => ({ up: "Up", warn: "Needs attention", down: "Down", off: "Off", info: "", unknown: "No data" }[s] ?? s);

function summary(n) {
  const m = n.metrics || {};
  if (n.source === "wan") return m.rtt != null ? `${num(m.rtt)} ms · ${num(m.loss)}% loss` : "";
  if (n.source === "plex" && m.sessions != null) return `${m.sessions || 0} playing${m.transcoding ? ` · ${m.transcoding} transcoding` : ""}`;
  if (n.source === "synology") { const v = Object.entries(m.volumes || {})[0]; if (v) return `${v[0]} ${num(v[1])}% full`; }
  if (m.services) { const s = Object.values(m.services); return `${s.filter(Boolean).length}/${s.length} services up`; }
  if (n.kind === "host") {
    const run = (n.guests || []).filter((g) => g.up).length;
    return n.guests ? `${run} guests running` : (m.uptime ? `up ${dur(m.uptime)}` : "");
  }
  if (n.show?.length) return n.show.slice(0, 2).map((x) => `${x.label} ${num(x.value, 0)}${x.unit}`).join(" · ");
  if (m.cpu != null) return `CPU ${num(m.cpu)}% · RAM ${num(m.mem)}%`;
  return n.status === "up" ? "reachable" : n.status === "off" ? "powered off" : "";
}

function renderLab() {
  const lab = S.data.lab;
  if (!lab) return;
  if (!L.built) buildLab(lab);
  const byId = Object.fromEntries(lab.nodes.map((n) => [n.id, n]));
  for (const n of lab.nodes) {
    const p = L.nodes.get(n.id);
    if (!p) continue;
    p.dot.setAttribute("class", `sdot st-${n.status}`);
    const u = n.updates;
    const vs = n.vulns || [];
    const vBad = vs.some((v) => ["critical", "high"].includes(v.severity));
    p.upd.textContent = [vs.length ? `⚠ ${vs.length}` : "", u?.pending ? `⬆ ${u.pending}${u.security ? ` · ${u.security} sec` : ""}` : ""]
      .filter(Boolean).join("  ");
    p.upd.setAttribute("class", `upd ${vBad ? "vuln" : u?.security || vs.length ? "sec" : ""}`);
    p.g.classList.toggle("down", n.status === "down");
    p.g.classList.toggle("off", n.status === "off");
    p.g.classList.toggle("sel", S.sel.lab === n.id);
    const m = n.metrics || {};
    if (p.bars) {
      [m.cpu, m.mem, m.root].forEach((v, i) => {
        const b = p.bars[i];
        b.f.setAttribute("width", ((Math.min(100, v || 0) / 100) * 110).toFixed(1));
        b.f.setAttribute("fill", v >= 90 ? "var(--down)" : v >= 75 ? "var(--warn)" : "var(--accent)");
        b.v.textContent = v == null ? "—" : `${Math.round(v)}%`;
      });
      const run = (n.guests || []).filter((g) => g.up).length;
      p.foot.textContent = [m.temp != null ? `${num(m.temp)}°C` : "", n.guests ? `${run} running` : ""].filter(Boolean).join(" · ");
      fitText(p.foot, 120, 12, 10);
    } else if (p.line) {
      p.line.textContent = summary(n);
      fitText(p.line, n.updates?.pending ? p.w - 84 : p.w - 22, 12, 10);
    }
  }
  for (const l of L.links) {
    const A = byId[l.a], B = byId[l.b];
    const bad = [A?.status, B?.status].includes("down");
    l.path.classList.toggle("bad", bad);
    if (l.kind === "tunnel" || l.kind === "guest") continue;
    // traffic: host links run at the host's NIC rate; the rest drift slowly while both ends are up
    let bps = null;
    const host = [A, B].find((x) => x?.kind === "host");
    if (host?.metrics) bps = (host.metrics.rx || 0) + (host.metrics.tx || 0);
    const alive = !bad && [A?.status, B?.status].every((s) => s !== "off");
    l.path.classList.toggle("flow", alive);
    const secs = bps != null ? Math.max(0.5, 7 - Math.log10(bps + 10)) : 6;
    l.path.style.animationDuration = `${secs.toFixed(2)}s`;
    l.path.style.strokeWidth = bps != null ? Math.min(6, 1.5 + Math.log10(bps + 10) / 2).toFixed(1) : "";
  }
  $("#llegend").innerHTML = `<span><i style="background:var(--up)"></i>up</span><span><i style="background:var(--warn)"></i>needs attention</span>
    <span><i style="background:var(--down)"></i>down</span><span><i style="background:var(--off)"></i>off</span>
    <span><i style="background:var(--tunnel)"></i>Cloudflare tunnel</span><span><i style="background:var(--vlan)"></i>segmented VLAN</span><span>line speed = traffic</span><span>hover to trace, click for details</span>`;
}

// ====================================================================================== DRAWERS
// Each drawer has three parts: a live top + bottom (re-rendered every poll) and a chart area that is
// only rebuilt when the selection or time range changes (so charts and camera images don't flicker).
function renderDrawer(tab) {
  const box = $(`#drawer-${tab}`);
  const view = tab === "house" ? houseDrawer() : tab === "lab" ? labDrawer() : surfaceDrawer();
  const key = `${tab}|${S.sel[tab]}|${S.hours}|${S.guest}|${view.chartKey || ""}`;
  if (S.keys[tab] !== key) {
    box.innerHTML = `<div class="d-top"></div><div class="d-charts">${view.charts || ""}</div><div class="d-bottom"></div>`;
    S.keys[tab] = key;
    loadCharts(box);
  }
  box.querySelector(".d-top").innerHTML = view.top;
  box.querySelector(".d-bottom").innerHTML = view.bottom || "";
}

const ranges = () => `<span class="ranges">${[[6, "6h"], [24, "24h"], [168, "7d"]].map(([h, l]) =>
  `<button data-hours="${h}" class="${S.hours === h ? "on" : ""}">${l}</button>`).join("")}</span>`;
const gauge = (label, v, txt) => `<div class="gauge"><div class="l">${label}</div><div class="v">${txt ?? pct(v)}</div>
  <div class="bar"><span style="width:${Math.min(100, v || 0)}%;background:${v >= 90 ? "var(--down)" : v >= 75 ? "var(--warn)" : "var(--accent)"}"></span></div></div>`;
// chart placeholder; filled by loadCharts()
const chart = (title, series, unit, fmt = "n1") =>
  `<div class="chart" data-chart='${esc(JSON.stringify({ series, unit, fmt }))}'><div class="t"><span>${esc(title)}</span><b>…</b></div><svg viewBox="0 0 320 90" preserveAspectRatio="none"></svg><div class="hv"></div></div>`;

// ------------------------------------------------------------------------------------ house drawer
function houseDrawer() {
  const h = S.data.house;
  if (!h) return { top: `<div class="empty">Waiting for Home Assistant…</div>` };
  const r = h.rooms.find((x) => x.id === S.sel.house);
  if (!r) return houseOverview(h);
  const items = r.items;
  const clim = items.find((i) => i.kind === "climate");
  const tempEnt = items.find((i) => i.kind === "temperature" && !i.equipment);
  const lights = items.filter((i) => i.kind === "light");
  const sensors = items.filter((i) => i.kind === "binary");
  const media = items.filter((i) => i.kind === "media");
  const lvl = (h.levels || []).find((l) => l.id === r.level)?.label || r.level || "";
  let top = `${backBtn("House overview")}<h2>${esc(r.label)}</h2><div class="sub"><span class="pill">${esc(lvl)}</span>
    ${r.motion ? `<span class="pill warn">motion now</span>` : ""}${r.lights_on ? `<span class="pill on">${r.lights_on} light${r.lights_on > 1 ? "s" : ""} on</span>` : ""}</div>`;
  if (r.temp != null) {
    top += `<div class="big"><span class="n" style="color:${tempInk(r.temp)}">${num(r.temp, 1)}°</span>
      <span class="u">${r.humidity != null ? `${num(r.humidity)}% humidity` : unit()}</span></div>`;
  }
  if (clim) {
    const set = clim.low != null ? `${num(clim.low)}–${num(clim.high)}°` : clim.target != null ? `${num(clim.target)}°` : "—";
    const act = { heating: "🔥 heating", cooling: "❄️ cooling", idle: "idle", off: "off", fan: "fan" }[clim.action] || clim.action || "—";
    top += `<h3>Thermostat</h3><dl class="kv"><dt>Mode</dt><dd>${esc(clim.mode)}</dd><dt>Now</dt><dd>${esc(act)}</dd>
      <dt>Set to</dt><dd>${set}</dd>${clim.fan ? `<dt>Fan</dt><dd>${esc(clim.fan)}</dd>` : ""}</dl>`;
  }
  let charts = "";
  if (tempEnt || r.cameras.length) {
    if (tempEnt) charts += `<h3>Temperature ${ranges()}</h3>` + chart(tempEnt.name, [{ src: "ha", entity: tempEnt.id, color: tempInk(r.temp) }], unit());
    for (const c of r.cameras) charts += `<h3>Camera</h3><img class="cam" data-cam="${esc(c)}" alt="${esc(c)}" src="/api/camera?entity=${encodeURIComponent(c)}&t=${Date.now()}">`;
  }
  let bottom = "";
  if (lights.length) bottom += `<h3>Lights</h3>` + lights.map((l) => `<div class="row"><span class="name">${esc(l.name)}</span>
      ${l.on ? `<div class="bar light"><span style="width:${l.bri || 100}%"></span></div><span class="pill on">${l.bri || 100}%</span>` : `<span class="pill off">off</span>`}</div>`).join("");
  if (media.length) bottom += `<h3>Media</h3>` + media.map((m) => `<div class="row"><span class="name">${esc(m.name)}</span>
      <span class="meta">${esc(m.on ? [m.app, m.title].filter(Boolean).join(" · ") || m.state : "off")}</span></div>`).join("");
  const props = items.filter((i) => i.kind === "prop");
  if (props.length) bottom += `<h3>Devices</h3>` + props.map((d) => `<div class="row"><span class="name">${esc(d.name)}</span><span class="pill ${d.on ? "on" : "off"}">${esc(d.state)}</span></div>`).join("");
  if (sensors.length) bottom += `<h3>Sensors</h3>` + sensors.map((s) => `<div class="row"><span class="name">${esc(s.name)}</span>
      <span class="pill ${s.on ? "warn" : ""}">${s.on ? "detected" : "clear"}</span><span class="meta">${ago(s.changed)}</span></div>`).join("");
  const others = items.filter((i) => i.kind === "temperature" && i !== tempEnt);
  if (others.length) bottom += `<h3>${others.every((s) => s.equipment) ? "Equipment temperatures" : "Other sensors"}</h3>` + others.map((s) => `<div class="row"><span class="name">${esc(s.name)}</span><span class="meta">${num(s.value, 1)}${esc(s.unit || "")}</span></div>`).join("");
  if (!items.length && !r.cameras.length) bottom += `<div class="hint" style="margin-top:14px">Nothing in Home Assistant is assigned to this room yet.</div>`;
  return { top, charts, bottom };
}

function houseOverview(h) {
  const levels = (h.levels || []).map((l) => [l.id, l.label]); if (h.rooms.some((r) => !levels.some(([id]) => id === (r.level || "")))) levels.push(["", "Rooms"]);
  const avg = (a) => (a.length ? a.reduce((x, y) => x + y, 0) / a.length : null);
  const home = (h.persons || []).filter((p) => p.state === "home").map((p) => esc(p.name)), move = h.rooms.filter((r) => r.motion).map((r) => esc(r.label));
  const sum = [home.length ? `${home.join(" and ")} ${home.length > 1 ? "are" : "is"} home` : h.persons?.length ? "Nobody is home" : "", h.lights_on_total ? `${h.lights_on_total} light${h.lights_on_total > 1 ? "s" : ""} on` : "all lights off", move.length ? `motion in ${move.join(" and ")}` : "no motion"].filter(Boolean).join(", ");
  let top = `<h2>House</h2><p class="lede">${sum[0].toUpperCase()}${sum.slice(1)}.</p>`;
  const clim = h.rooms.flatMap((r) => r.items).find((i) => i.kind === "climate");
  if (clim) {
    const set = clim.low != null ? `${num(clim.low)}–${num(clim.high)}°` : clim.target != null ? `${num(clim.target)}°` : "";
    const act = { heating: "Heating", cooling: "Cooling", idle: "Resting", off: "Off", fan: "Fan only" }[clim.action] || clim.mode;
    top += `<div class="thermo ${esc(clim.action || "")}"><span class="t">${num(clim.current)}°</span><span><b>${esc(act)}</b><br>${set ? `Holding ${set}` : esc(clim.mode)}</span></div>`;
  }
  // one row a room, grouped by floor; the dots are the lamps in their real colours
  const row = (r) => {
    const on = r.items.filter((i) => i.kind === "light" && i.on), extra = r.items.filter((i) => (i.kind === "prop" || i.kind === "media") && i.on).map((i) => i.prop ? i.name : "TV on");
    const dots = on.slice(0, 5).map((l) => `<i style="background:rgb(${(l.rgb || [255, 214, 160]).map(Number).join(",")});opacity:${(0.45 + 0.55 * (l.bri || 100) / 100).toFixed(2)}" title="${esc(l.name)} ${l.bri || 100}%"></i>`).join("");
    const note = [on.map((l) => `${esc(l.name)} ${l.bri || 100}%`).join(", "), ...extra.map(esc)].filter(Boolean).join(", ") || (r.lights ? "Lights off" : r.items.length || r.cameras.length ? "" : "Nothing connected");
    return `<button class="rm" data-room="${esc(r.id)}"><span class="rn">${r.motion ? `<i class="mv" title="Motion now"></i>` : ""}${esc(r.label)}</span><span class="rd">${dots}</span><span class="rt" style="color:${r.temp != null ? tempInk(r.temp) : "var(--dim)"}">${r.temp != null ? `${num(r.temp, 1)}°` : ""}</span>${note ? `<span class="rs">${note}</span>` : ""}</button>`;
  };
  for (const [id, label] of levels) {
    const rs = h.rooms.filter((r) => (r.level || "") === id); if (!rs.length) continue;
    const a = avg(rs.filter((r) => r.temp != null).map((r) => r.temp));
    top += `<h3><span>${esc(label)}</span>${a != null ? `<span style="color:${tempInk(a)}">${num(a, 1)}${unit()}</span>` : ""}</h3>${rs.map(row).join("")}`;
  }
  // the last day in every room that has its own sensor
  const colors = ["#58a6ff", "#f0883e", "#e6ecf5", "#b48cf2"], series = h.rooms.filter((r) => r.level !== "outside" && r.temp != null)
    .map((r) => ({ r, e: r.items.find((i) => i.kind === "temperature" && !i.equipment) })).filter((x) => x.e).slice(0, 4).map((x, i) => ({ src: "ha", entity: x.e.id, color: colors[i], label: x.r.label, now: x.r.temp }));
  const charts = series.length ? `<h3><span>Room temperatures</span> ${ranges()}</h3><div class="multi">${chart("", series, unit())}<div class="ckey">${series.map((s) => `<span><i style="background:${s.color}"></i>${esc(s.label)} <b>${num(s.now, 1)}°</b></span>`).join("")}</div></div>` : "";
  let bottom = "";
  if (h.weather) bottom += `<h3>Weather</h3><dl class="kv"><dt>Now</dt><dd>${weatherIcon(h.weather.state)} ${esc(prettyWeather(h.weather.state))}, ${num(h.weather.temp)}°</dd>
    ${h.weather.humidity != null ? `<dt>Humidity</dt><dd>${num(h.weather.humidity)}%</dd>` : ""}
    ${h.sun?.next_setting ? `<dt>${h.sun.state === "above_horizon" ? "Sunset" : "Sunrise"}</dt><dd>${new Date(h.sun.state === "above_horizon" ? h.sun.next_setting : h.sun.next_rising).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}</dd>` : ""}</dl>`;
  return { top, charts, bottom, chartKey: series.map((s) => s.entity).join() };
}

// ------------------------------------------------------------------------------------ lab drawer
function labDrawer() {
  const lab = S.data.lab;
  if (!lab) return { top: `<div class="empty">Waiting for Prometheus…</div>` };
  const n = lab.nodes.find((x) => x.id === S.sel.lab);
  if (!n) return labOverview(lab);
  const m = n.metrics || {};
  let top = `${backBtn("Lab overview")}<h2>${n.kind === "service" ? "" : ICON[n.kind] || ""} ${esc(n.label)}</h2><div class="sub"><span class="pill ${esc(n.status)}">${esc(statusText(n.status) || "info")}</span>
    ${n.sub ? `<span>${esc(n.sub)}</span>` : ""}${n.ip ? `<span class="hint">${esc(n.ip)}</span>` : ""}</div>`;
  top += portalLinks(n) + factsList(n);
  let charts = "", bottom = "";
  if (n.kind === "host") {
    top += `<div class="gauges">${gauge("CPU", m.cpu)}${gauge("Memory", m.mem)}${gauge("Disk /", m.root)}</div>
      <h3>Now</h3><dl class="kv"><dt>Uptime</dt><dd>${dur(m.uptime)}</dd><dt>Load</dt><dd>${num(m.load, 2)} on ${num(m.cores)} cores</dd>
      <dt>Memory</dt><dd>${bytes(m.mem_total)}</dd><dt>Network</dt><dd>↓ ${bits(m.rx)} · ↑ ${bits(m.tx)}</dd>
      <dt>Hottest sensor</dt><dd>${m.temp != null ? `${num(m.temp)}°C` : "—"}</dd>
      <dt>Disks</dt><dd>${m.disks != null ? `${num(m.disks)} watched${m.smart_bad ? `, <b style="color:var(--down)">${num(m.smart_bad)} failing SMART</b>` : ", all healthy"}` : "—"}</dd>
      ${(n.zfs || []).map((z) => `<dt>ZFS ${esc(z.pool)}</dt><dd>${esc(z.state)}${z.used != null ? ` · ${num(z.used * 100)}% full` : ""}</dd>`).join("")}</dl>`;
    if (S.guest) {
      const g = (n.guests || []).find((x) => x.vmid === S.guest);
      charts += `<h3>${esc(g ? `${g.name} (${g.type === "lxc" ? "CT" : "VM"} ${g.vmid})` : S.guest)} ${ranges()}</h3>
        ${chart("CPU", [{ src: "prom", key: "guest_cpu", node: n.id, vmid: S.guest, color: "#3ddc97" }], "%")}
        ${chart("Memory", [{ src: "prom", key: "guest_mem", node: n.id, vmid: S.guest, color: "#7aa2d6" }], "%")}
        <button class="toggle" data-guest="">← back to ${esc(n.label)}</button>`;
    } else {
      charts += `<h3>History ${ranges()}</h3>
        ${chart("CPU", [{ src: "prom", key: "cpu", node: n.id, color: "#3ddc97" }], "%")}
        ${chart("Memory", [{ src: "prom", key: "mem", node: n.id, color: "#7aa2d6" }], "%")}
        ${chart("Network (↓ in, ↑ out)", [{ src: "prom", key: "net_rx", node: n.id, color: "#3ddc97" }, { src: "prom", key: "net_tx", node: n.id, color: "#f6913d" }], "bps", "bits")}
        ${chart("Hottest sensor", [{ src: "prom", key: "temp", node: n.id, color: "#ff8a6b" }], "°C")}`;
    }
    bottom += guestList(n);
  } else if (n.source === "wan") {
    top += `<dl class="kv"><dt>Latency</dt><dd>${num(m.rtt, 1)} ms</dd><dt>Packet loss</dt><dd>${num(m.loss, 1)}%</dd>
      <dt>Last speed test</dt><dd>${m.down ? `↓ ${num(m.down)} Mb/s · ↑ ${num(m.up)} Mb/s` : "—"}</dd></dl>`;
    charts += `<h3>History ${ranges()}</h3>${chart("Latency", [{ src: "prom", key: "wan_rtt", node: n.id, color: "#3ddc97" }], "ms")}
      ${chart("Packet loss", [{ src: "prom", key: "wan_loss", node: n.id, color: "#ff6b61" }], "%")}`;
  } else if (n.source === "plex") {
    top += `<div class="gauges">${gauge("Playing", Math.min(100, (m.sessions || 0) * 20), num(m.sessions || 0))}
      ${gauge("Transcoding", Math.min(100, (m.transcoding || 0) * 25), num(m.transcoding || 0))}${gauge("GPU", m.gpu)}</div>
      <dl class="kv" style="margin-top:12px"><dt>Bandwidth</dt><dd>${m.bandwidth != null ? `${num(m.bandwidth / 1000, 1)} Mb/s` : "—"}</dd>
      <dt>GPU temp</dt><dd>${m.gpu_temp != null ? `${num(m.gpu_temp)}°C` : "—"}</dd></dl>`;
    charts += `<h3>History ${ranges()}</h3>${chart("Streams", [{ src: "prom", key: "plex_sessions", node: n.id, color: "#f5b84b" }], "", "n0")}
      ${chart("Bandwidth", [{ src: "prom", key: "plex_bandwidth", node: n.id, color: "#3ddc97" }], "Mb/s")}
      ${chart("GPU", [{ src: "prom", key: "plex_gpu", node: n.id, color: "#7aa2d6" }], "%")}`;
  } else if (n.source === "synology") {
    top += `<h3>Volumes</h3>` + Object.entries(m.volumes || {}).map(([v, u]) => `<div class="row"><span class="name">${esc(v)}</span>
      <div class="bar" style="width:120px"><span style="width:${u}%;background:${u >= 90 ? "var(--down)" : u >= 80 ? "var(--warn)" : "var(--accent)"}"></span></div><span class="meta">${num(u)}%</span></div>`).join("")
      + (m.degraded ? `<div class="hint" style="color:var(--down);margin-top:8px">A RAID array is degraded.</div>` : `<div class="hint" style="margin-top:8px">RAID healthy.</div>`);
  } else if (m.services) {
    const s = m.services || {};
    top += `<h3>Services</h3>` + (Object.keys(s).length ? Object.entries(s).map(([k, v]) => `<div class="row"><span class="name">${esc(k)}</span><span class="pill ${v ? "up" : "down"}">${v ? "up" : "down"}</span></div>`).join("") : `<div class="hint">No service data.</div>`);
  } else if (n.source === "homeassistant") {
    top += `<p class="hint">Home Assistant runs the house. Its rooms, lights and cameras are on the House tab.</p><button class="linkbtn" data-tabgo="house">Open the House tab →</button>`;
  } else {
    const s = summary(n);
    top += `<dl class="kv">${s ? `<dt>Now</dt><dd>${esc(s)}</dd>` : ""}${m.cpu != null ? `<dt>CPU</dt><dd>${num(m.cpu)}%</dd><dt>Memory</dt><dd>${num(m.mem)}%</dd>` : ""}</dl>`;
    if (n.status === "info") top += `<p class="hint">Shown for context; there's no live signal for this one.</p>`;
    if (n.status === "off") top += `<p class="hint">Not answering right now. This one is usually powered off.</p>`;
  }
  if (n.show?.length) top += `<h3>Readings</h3><dl class="kv">${n.show.map((x) => `<dt>${esc(x.label)}</dt><dd>${num(x.value, Math.abs(x.value) >= 100 || Number.isInteger(x.value) ? 0 : 1)} ${esc(x.unit)}</dd>`).join("")}</dl>`;
  bottom = vulnSection(n.vulns, S.data.lab.scan) + updatesSection(n) + bottom;
  return { top, charts, bottom, chartKey: n.id };
}

// Plain facts about a node from layout.json (LAN-only: the server drops them for outside viewers).
function factsList(n) {
  const f = (n.facts || []).filter((x) => Array.isArray(x) && x.length === 2);
  return f.length ? `<dl class="kv">${f.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>` : "";
}

// Web management portals. Inside: the LAN address (+ the public one when it's published through Cloudflare).
// Outside: the server already reduced the list to the published ones, with their public URL.
function portalLinks(n) {
  const links = (n.links || []).filter((l) => /^https?:\/\//.test(l.url || ""));
  if (!links.length) return S.data.external && n.kind !== "cloud" && n.status !== "info"
    ? `<div class="hint lnkhint">No web console published for outside access.</div>` : "";
  const a = (url, text, cls = "lnk") => `<a class="${cls}" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>`;
  return `<div class="links">${links.map((l) => `<span class="lnkset">${a(l.url, `${esc(l.label)} <span class="arr">↗</span>`)}${
    !S.data.external && l.public && l.public !== l.url ? a(l.public, "public ↗", "lnk alt") : ""}</span>`).join("")}</div>
    ${!S.data.external && links.some((l) => /^https:\/\/(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(l.url)) ? `<div class="hint lnkhint">LAN consoles use self-signed certificates, so expect a browser warning the first time.</div>` : ""}`;
}

const VSEV = { critical: "#ff4d6d", high: "#ff6b61", medium: "#f6913d", low: "#f5d04b", info: "#7aa2d6", unknown: "#6b7890" };
function cveTag(i) {
  return `<a href="https://nvd.nist.gov/vuln/detail/${esc(i.cve)}" target="_blank" rel="noopener noreferrer">${esc(i.cve)}</a>`
    + (i.kev ? ` <span class="kev" title="On CISA's Known Exploited Vulnerabilities list${i.kev_added ? ` since ${esc(i.kev_added)}` : ""}">${i.ransomware ? "KEV · ransomware" : "KEV"}</span>` : "")
    + (i.epss != null ? ` <span class="epss" title="EPSS: chance of exploitation in the next 30 days (percentile ${Math.round(i.percentile * 100)})">EPSS ${(i.epss * 100).toFixed(i.epss < 0.01 ? 2 : 0)}%</span>` : "");
}
function vulnRows(items) {
  return items.map((v) => `<div class="finding"><span class="sevtag" style="--c:${VSEV[v.severity] || "#6b7890"}">${esc(v.severity)}</span>
    <div><div class="ft">${v.ref ? `<a href="${esc(v.ref)}" target="_blank" rel="noopener noreferrer">${esc(v.name)} ↗</a>` : esc(v.name)}</div>
    ${v.why?.length ? `<div class="fd why">${v.rated === v.severity ? "Also" : `Rated ${esc(v.rated)} by the scanner, raised`}: ${v.why.map(esc).join("; ")}</div>` : ""}
    <div class="fd">${(v.intel?.length ? v.intel : (v.cves || []).map((c) => ({ cve: c }))).map(cveTag).join(" ")}
      ${v.cvss != null ? ` · CVSS ${esc(v.cvss)}` : ""}${v.at ? ` · ${esc(v.at)}` : ""}</div>
    ${v.description ? `<div class="fd">${esc(v.description)}</div>` : ""}</div></div>`).join("");
}
function vulnSection(items, scan) {
  if (!scan?.installed) return "";
  if (!items?.length) return "";
  return `<h3>Vulnerability scan <span class="hint">${scan.last_run ? ago(scan.last_run) : ""}</span></h3>` + vulnRows(items);
}

function updatesSection(n) {
  const u = n.updates;
  if (!u || !u.pending) return n.kind === "host" ? `<h3>Updates</h3><div class="hint">Up to date.</div>` : "";
  let h = `<h3>Updates <span class="pill ${u.security ? "warn" : ""}">${u.pending} pending${u.security ? ` · ${u.security} security` : ""}</span></h3>`;
  if (u.reboot) h += `<div class="hint" style="color:var(--warn)">A reboot is needed to finish earlier updates.</div>`;
  h += u.items.map((i) => i.count != null
    ? `<div class="row"><span class="name">${esc(i.name)}</span><span class="pill ${i.security ? "warn" : ""}">${i.count}</span></div>`
    : `<div class="row"><span class="name">${i.url ? `<a href="${esc(i.url)}" target="_blank" rel="noopener noreferrer">${esc(i.name)} ↗</a>` : esc(i.name)}</span>
       <span class="meta">${esc([i.kind, [i.from, i.to].filter(Boolean).join(" → ")].filter(Boolean).join(" · "))}</span></div>`).join("");
  if (n.kind === "host") h += `<div class="hint">Security updates come from Debian's security archive. Apply them from the Proxmox UI (node → Updates) or with apt.</div>`;
  return h;
}

function guestList(n) {
  if (!n.guests) {
    return `<h3>Guests</h3><div class="hint">The VM / container list needs the small guest exporter on this host
      (it publishes <code>pve_guest_*</code> metrics for Prometheus). See deploy/pve-guests-prom.py.</div>`;
  }
  const run = n.guests.filter((g) => g.up), stop = n.guests.filter((g) => !g.up);
  const row = (g) => `<div class="row guest ${g.up ? "" : "stopped"}" data-guest="${esc(g.vmid)}">
    <span class="pill">${g.type === "lxc" ? "CT" : "VM"} ${esc(g.vmid)}</span><span class="name">${esc(g.name)}</span>
    ${g.up ? `<span class="meta">${num((g.cpu_ratio || 0) * 100)}% · ${bytes(g.mem_bytes)}/${bytes(g.maxmem_bytes)}</span>` : `<span class="meta">stopped</span>`}</div>`;
  return `<h3>Running guests (${run.length})</h3>${run.map(row).join("") || `<div class="hint">None running.</div>`}
    ${stop.length ? `<button class="toggle" data-stopped="1">${S.stopped ? "Hide" : "Show"} ${stop.length} stopped</button>${S.stopped ? stop.map(row).join("") : ""}` : ""}`;
}

function labOverview(lab) {
  const live = lab.nodes.filter((n) => ["up", "warn", "down"].includes(n.status));
  const bad = lab.nodes.filter((n) => n.status === "down" || n.status === "warn");
  const hosts = lab.nodes.filter((n) => n.kind === "host");
  let top = `<h2>Home lab</h2><div class="sub">${live.length - lab.nodes.filter((n) => n.status === "down").length} of ${live.length} watched systems up · hover to trace, click for details</div>`;
  top += `<h3>Needs attention</h3>` + (bad.length ? bad.map((n) => `<div class="row" data-node="${esc(n.id)}" style="cursor:pointer"><span class="name">${esc(n.label)}</span><span class="pill ${n.status}">${esc(statusText(n.status))}</span></div>`).join("")
    : `<div class="hint">Everything that reports is up.</div>`);
  top += networkSection(lab.network);
  top += `<h3>Hypervisors</h3>` + hosts.map((n) => {
    const m = n.metrics || {};
    return `<div class="row" data-node="${esc(n.id)}" style="cursor:pointer"><span class="name">${esc(n.label)}</span>
      <span class="meta">CPU ${pct(m.cpu)} · RAM ${pct(m.mem)} · ${m.temp != null ? `${num(m.temp)}°C` : ""}</span></div>`;
  }).join("");
  const sc = lab.scan || {};
  top += `<h3>Vulnerability scan</h3>`;
  if (!sc.installed) top += `<div class="hint">Not run yet. The weekly Nuclei scan writes its results where Homeview reads them.</div>`;
  else {
    const hit = lab.nodes.filter((n) => n.vulns?.length);
    const ext = Object.keys(sc.external || {}).length;
    top += `<div class="hint" style="margin-bottom:6px">Last run ${sc.last_run ? ago(sc.last_run) : "?"} · ${sc.targets ?? "?"} targets · ${sc.total || 0} finding${sc.total === 1 ? "" : "s"}</div>`
      + `<div class="hint" style="margin-bottom:6px">Severity starts from each check's own rating and goes up a level for each of: reachable from the internet,
        on CISA's actively-exploited list (KEV, and at least high), and ${sc.intel?.kev_count ? "" : "(once loaded) "}an EPSS exploit chance of 10% or more.</div>`
      + (hit.length ? hit.map((n) => `<div class="row" data-node="${esc(n.id)}" style="cursor:pointer"><span class="name">${esc(n.label)}</span>
          <span class="pill" style="color:${VSEV[n.vulns[0].severity]}">${n.vulns.length} · worst ${esc(n.vulns[0].severity)}</span></div>`).join("")
        : `<div class="hint">Nothing found on the LAN consoles.</div>`)
      + (ext ? `<div class="row" data-go="surface" style="cursor:pointer"><span class="name">Public names</span><span class="pill">${ext} with findings → Attack surface</span></div>` : "");
  }
  const pend = lab.nodes.filter((n) => n.updates?.pending)
    .sort((a, b) => (b.updates.security - a.updates.security) || (b.updates.pending - a.updates.pending));
  top += `<h3>Updates waiting</h3>` + (pend.length ? pend.map((n) => `<div class="row" data-node="${esc(n.id)}" style="cursor:pointer">
      <span class="name">${esc(n.label)}</span>${n.updates.security ? `<span class="pill warn">${n.updates.security} security</span>` : ""}
      <span class="meta">${n.updates.pending} total${n.updates.reboot ? " · reboot" : ""}</span></div>`).join("")
    : `<div class="hint">Everything that reports is up to date.</div>`);
  const off = lab.nodes.filter((n) => n.status === "off");
  if (off.length) top += `<h3>Powered off</h3><div class="hint">${off.map((n) => esc(n.label)).join(", ")}</div>`;
  return { top };
}

// lab.network: the scheduled LAN scan (lanwatch.py). Outside viewers get no addresses.
function networkSection(net) {
  if (!net) return "";
  const at = (t) => new Date(t * 1000).toISOString();
  const row = (d) => `<div class="row"><span class="name">${esc(d.name || "Unnamed device")}${d.hint ? `<br><small class="hint">${esc(d.hint)}</small>` : ""}</span>
    ${d.new ? `<span class="pill warn">new · ${ago(at(d.first))}</span>` : ""}<span class="meta">${esc(d.ip || "")}${d.online ? "" : ` · seen ${ago(at(d.last))}`}</span></div>`;
  const fresh = net.devices.filter((d) => d.new), rest = net.devices.filter((d) => !d.new);
  let h = `<h3>On the network</h3>`;
  if (net.error) h += `<div class="hint">The last scan failed: ${esc(net.error)}</div>`;
  if (!net.last) return h + `<div class="hint">The first scan is running.</div>`;
  h += `<div class="hint" style="margin-bottom:6px">${net.online} devices answering · checked ${ago(at(net.last))}${net.alert ? " · new ones are pushed to your phone" : ""}</div>`;
  if (net.learning_until) h += `<div class="hint" style="margin-bottom:6px">Learning what belongs here until ${new Date(net.learning_until * 1000).toLocaleString([], { weekday: "short", hour: "numeric", minute: "2-digit" })}. Anything that first appears after that is listed as new.</div>`;
  h += fresh.length ? fresh.map(row).join("") : net.learning_until ? "" : `<div class="hint">Nothing new.</div>`;
  if (rest.length) h += `<button class="toggle" data-netall="1">${S.netAll ? "Hide" : "Show"} ${rest.length} known devices that aren't on the map</button>` + (S.netAll ? rest.map(row).join("") : "");
  return h;
}

// ------------------------------------------------------------------------------------ charts
async function getSeries(s) {
  const url = s.src === "ha"
    ? `/api/history/ha?entity=${encodeURIComponent(s.entity)}&hours=${S.hours}`
    : `/api/history/prom?key=${encodeURIComponent(s.key)}&node=${encodeURIComponent(s.node || "")}${s.vmid ? `&vmid=${encodeURIComponent(s.vmid)}` : ""}&hours=${S.hours}`;
  const hit = S.cache.get(url);
  if (hit && Date.now() - hit.t < 60000) return hit.v;
  const r = await fetch(url);
  const v = r.ok ? (await r.json()).points || [] : [];
  S.cache.set(url, { t: Date.now(), v });
  return v;
}

function fmtVal(v, unit, fmt) {
  if (v == null) return "—";
  if (fmt === "bits") return bits(v / 8);
  if (fmt === "n0") return `${Math.round(v)}${unit ? ` ${unit}` : ""}`;
  return `${Number(v).toFixed(Math.abs(v) >= 100 ? 0 : 1)}${unit === "%" || unit.startsWith("°") ? "" : " "}${unit}`;
}

async function loadCharts(box) {
  for (const c of box.querySelectorAll("[data-chart]")) {
    const cfg = JSON.parse(c.dataset.chart);
    const data = await Promise.all(cfg.series.map((s) => getSeries(s).catch(() => [])));
    drawChart(c, cfg, data);
  }
}

function drawChart(c, cfg, data) {
  const svg = c.querySelector("svg"), head = c.querySelector(".t b"), hv = c.querySelector(".hv");
  const W = 320, H = 90, P = 6;
  const all = data.flat();
  if (!all.length) { head.textContent = "no data"; svg.innerHTML = ""; return; }
  const t0 = Math.min(...all.map((p) => p[0])), t1 = Math.max(...all.map((p) => p[0]));
  let v0 = Math.min(...all.map((p) => p[1])), v1 = Math.max(...all.map((p) => p[1]));
  if (cfg.unit === "%" ) { v0 = Math.min(v0, 0); v1 = Math.max(v1, 5); }
  if (v1 - v0 < 1e-9) { v1 += 1; v0 -= 1; }
  const pad = (v1 - v0) * 0.08; v0 -= pad; v1 += pad;
  const X = (t) => ((t - t0) / Math.max(1, t1 - t0)) * W, Y = (v) => H - P - ((v - v0) / (v1 - v0)) * (H - 2 * P);
  let html = "";
  data.forEach((pts, i) => {
    if (!pts.length) return;
    const color = cfg.series[i].color || "#3ddc97";
    const line = pts.map((p, j) => `${j ? "L" : "M"}${X(p[0]).toFixed(1)},${Y(p[1]).toFixed(1)}`).join("");
    if (i === 0) html += `<path d="${line}L${X(pts[pts.length - 1][0]).toFixed(1)},${H}L${X(pts[0][0]).toFixed(1)},${H}Z" fill="${color}" opacity=".12"/>`;
    html += `<path d="${line}" fill="none" stroke="${color}" stroke-width="1.8" vector-effect="non-scaling-stroke" stroke-linejoin="round"/>`;
  });
  html += `<line class="xh" x1="0" x2="0" y1="0" y2="${H}" stroke="#9fb3cf" stroke-width="1" vector-effect="non-scaling-stroke" opacity="0"/>`;
  svg.innerHTML = html;
  const last = data.map((pts) => pts.length ? pts[pts.length - 1][1] : null);
  const vals = data[0].map((p) => p[1]);
  const span = last.length > 2 ? all.map((p) => p[1]) : vals;
  head.textContent = `${last.length > 2 ? "Range " : `${last.map((v) => fmtVal(v, cfg.unit, cfg.fmt)).join(" / ")}   ·   `}${fmtVal(Math.min(...span), cfg.unit, cfg.fmt)}–${fmtVal(Math.max(...span), cfg.unit, cfg.fmt)}`;
  const xh = svg.querySelector(".xh");
  svg.onmousemove = (ev) => {
    const rect = svg.getBoundingClientRect();
    const t = t0 + ((ev.clientX - rect.left) / rect.width) * (t1 - t0);
    const near = data.map((pts) => pts.reduce((a, p) => (Math.abs(p[0] - t) < Math.abs(a[0] - t) ? p : a), pts[0] || [t, null]));
    xh.setAttribute("x1", X(near[0][0])); xh.setAttribute("x2", X(near[0][0])); xh.setAttribute("opacity", 0.7);
    hv.style.display = "block";
    hv.textContent = `${time(near[0][0])}  ${near.map((p) => fmtVal(p[1], cfg.unit, cfg.fmt)).join(" / ")}`;
  };
  svg.onmouseleave = () => { xh.setAttribute("opacity", 0); hv.style.display = "none"; };
}

// ------------------------------------------------------------------------------------ events
document.addEventListener("click", (ev) => {
  const rm = ev.target.closest("[data-room]");
  if (rm) { select("house", rm.dataset.room); return; }
  const t = ev.target.closest("[data-back],[data-shost],[data-allports],[data-netall],[data-fwdscan],[data-tab],[data-hours],[data-guest],[data-stopped],[data-node],[data-go],[data-tabgo]");
  if (!t) return;
  if (t.dataset.back !== undefined) return select(S.tab, null);
  if (t.dataset.shost) return select("surface", t.dataset.shost);
  if (t.dataset.allports) { S.allPorts = !S.allPorts; return render(); }
  if (t.dataset.netall) { S.netAll = !S.netAll; return render(); }
  if (t.dataset.fwdscan) { S.fwdScan = S.fwdScan === t.dataset.fwdscan ? null : t.dataset.fwdscan; return render(); }
  if (t.dataset.tab) return setTab(t.dataset.tab);
  if (t.dataset.hours) { S.hours = Number(t.dataset.hours); return render(); }
  if (t.dataset.guest !== undefined) { S.guest = t.dataset.guest || null; return render(); }
  if (t.dataset.stopped) { S.stopped = !S.stopped; return render(); }
  if (t.dataset.tabgo) return setTab(t.dataset.tabgo);
  if (t.dataset.go) {
    if (t.dataset.node) S.sel.lab = t.dataset.node;
    return setTab(t.dataset.go);
  }
  if (t.dataset.node) return select("lab", t.dataset.node);
});
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && S.sel[S.tab]) select(S.tab, null);
});
setInterval(() => {                                    // camera stills refresh while visible
  for (const img of document.querySelectorAll(".view.on img[data-cam]")) img.src = `/api/camera?entity=${encodeURIComponent(img.dataset.cam)}&t=${Date.now()}`;
}, 10000);

if (KIOSK) {
  document.body.classList.add("kiosk");
  const up = (msg) => EMBEDDED && window.parent.postMessage({ source: "homeview", ...msg }, "*");
  const home = new URLSearchParams(location.search).get("home") || "/";
  const btn = $("#homebtn");
  btn.hidden = !EMBEDDED;
  btn.addEventListener("click", () => up({ type: "navigate", path: home }));
  let lastUp = 0, quiet = null;
  addEventListener("pointerdown", () => {
    if (Date.now() - lastUp > 3000) { lastUp = Date.now(); up({ type: "activity" }); }
    clearTimeout(quiet);                               // a room left open goes back to the overview after 90 s
    quiet = setTimeout(() => S.sel.house && select("house", null), 90000);
  }, { capture: true, passive: true });
}
// the header grows when its chips wrap onto a second row; keep the page exactly one screen tall
if (!KIOSK && window.ResizeObserver) new ResizeObserver(() => document.documentElement.style.setProperty("--top", `${$(".top").offsetHeight}px`)).observe($(".top"));
const tabFromHash = () => KIOSK ? "house" : ({ "#lab": "lab", "#surface": "surface", "#attack": "attack" }[location.hash] || "house");
addEventListener("hashchange", () => { const t = tabFromHash(); if (t !== S.tab) setTab(t); });
setTab(tabFromHash());
tick(); setInterval(tick, 1000);
poll(); setInterval(poll, 5000);
