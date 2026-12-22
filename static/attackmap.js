"use strict";
/* Homeview: Attack map tab. Outside connections reaching the edge firewall, drawn as arcs from where they come
   from to home. Data: GET /api/attackmap every 5 s while the tab is open. Loaded before app.js; uses its shared
   helpers ($, el, esc, showTip, moveTip, hideTip, S) when it runs. */

const AM = { built: false, data: null, since: 0, epoch: 0, loading: false, live: 0, feed: [], spots: new Map(),
             home: null, timers: [], replay: false, fails: 0, g: {} };
const AM_COL = { blocked: "#ff6b61", allowed: "#5cc8ff" };
const AM_PORTS = { 21: "FTP", 22: "SSH", 23: "Telnet", 25: "Mail", 53: "DNS", 80: "Web", 110: "Mail", 123: "Time", 135: "Windows RPC",
  139: "Windows sharing", 143: "Mail", 161: "SNMP", 443: "Web (HTTPS)", 445: "Windows sharing", 500: "VPN", 1433: "SQL Server",
  1723: "VPN", 1900: "UPnP", 2222: "SSH", 3306: "MySQL", 3389: "Remote Desktop", 4500: "VPN", 5060: "Phone (SIP)", 5432: "Postgres",
  5900: "Remote screen (VNC)", 6379: "Redis", 8080: "Web", 8443: "Web (HTTPS)", 8728: "MikroTik", 8291: "MikroTik", 32400: "Plex",
  51820: "WireGuard" };
const amReduced = matchMedia("(prefers-reduced-motion: reduce)");
const amNum = (n) => Number(n || 0).toLocaleString();
const amClock = (t, sec) => new Date(t).toLocaleTimeString([], sec ? { hour: "numeric", minute: "2-digit", second: "2-digit" } : { hour: "numeric", minute: "2-digit" });
const amPort = (e) => (AM_PORTS[e.dport] ? `${AM_PORTS[e.dport]} (${e.dport})` : e.dport ? `port ${e.dport}` : esc(e.proto || "other"));
const amPlace = (e) => [e.city, e.country].filter(Boolean).join(", ") || "Unknown place";

// Web Mercator on a 1000-wide canvas; must match deploy/geo/build_world.py
function amXY(lat, lon) {
  const la = Math.max(-85, Math.min(85, lat)) * Math.PI / 180;
  return [(lon + 180) / 360 * 1000, (1 - Math.log(Math.tan(Math.PI / 4 + la / 2)) / Math.PI) / 2 * 1000];
}

function renderAttack() {
  if (!AM.built) { AM.built = true; amBuild(); }
  if (!AM.data && !AM.loading) amPoll();
}

async function amBuild() {
  const svg = $("#attacksvg");
  for (const k of ["land", "spots", "arcs", "home"]) AM.g[k] = el("g", { class: `am-${k}` }, svg);
  $("#alegend").innerHTML = `<span><i style="background:${AM_COL.blocked}"></i>Blocked</span>`
    + `<span><i style="background:${AM_COL.allowed}"></i>Allowed in</span><span>Dot size: connections in the last hour</span>`
    + `<button class="toggle" data-amreplay>Replay the last hour</button><span id="amattr" class="am-attr"></span>`;
  try {
    const r = await fetch("world.json");
    const w = await r.json();
    svg.setAttribute("viewBox", w.viewBox.join(" "));
    for (const c of w.countries) el("path", { d: c.d }, AM.g.land);
  } catch (e) {
    $("#amhud").textContent = "The world outline did not load. Reload the page to try again.";
  }
}

// ------------------------------------------------------------------------------------ data
async function amPoll() {
  if (AM.loading) return;
  AM.loading = true;
  try {
    const r = await fetch(`/api/attackmap?since=${AM.since}&epoch=${AM.epoch}&limit=${AM.data ? 300 : 60}`, { cache: "no-store" });
    if (!r.ok) throw new Error(r.status);
    const d = await r.json();
    const first = !AM.data || d.epoch !== AM.epoch;
    if (first) AM.feed = [];
    AM.data = d; AM.epoch = d.epoch; AM.since = d.seq; AM.fails = 0;
    if (d.home) { AM.home = amXY(d.home.lat, d.home.lon); amHome(); }
    AM.feed = d.events.slice(-14).reverse().concat(AM.feed).slice(0, 14);
    amSpots(d.spots);
    if (!AM.replay) amSchedule(d.events.slice(first ? -25 : -40), first ? 5500 : 4600);
    amDrawer();
  } catch (e) {
    AM.fails++;
    if (AM.fails > 2) amDrawer();
  }
  AM.loading = false;
}

// Spread a batch of events over `span` ms so they arrive one after another, not all at once.
function amSchedule(events, span) {
  if (!events.length || S.tab !== "attack" || document.hidden) return;
  const step = Math.min(450, span / events.length);
  events.forEach((e, i) => AM.timers.push(setTimeout(() => amFire(e), i * step)));
  if (AM.timers.length > 4000) AM.timers = AM.timers.slice(-2000);
}

// ------------------------------------------------------------------------------------ drawing
function amHome() {
  if (AM.g.home.childNodes.length || !AM.home) return;
  const [x, y] = AM.home;
  el("circle", { cx: x, cy: y, r: 9, class: "am-home-ring" }, AM.g.home);
  el("circle", { cx: x, cy: y, r: 3.2, class: "am-home-dot" }, AM.g.home);
  el("text", { x: x, y: y + 17, class: "am-home-label", "text-anchor": "middle" }, AM.g.home).textContent = "Home";
}

function amSpots(spots) {
  const keep = new Set();
  for (const s of spots) {
    const key = `${s.lat},${s.lon}`;
    keep.add(key);
    let g = AM.spots.get(key);
    if (!g) {
      const [x, y] = amXY(s.lat, s.lon);
      g = el("g", { class: "am-spot" }, AM.g.spots);
      el("circle", { cx: x, cy: y, class: "v" }, g);
      el("circle", { cx: x, cy: y, class: "hit" }, g);
      g.addEventListener("mouseenter", (ev) => showTip(ev, amSpotTip(g.amData)));
      g.addEventListener("mousemove", moveTip);
      g.addEventListener("mouseleave", hideTip);
      AM.spots.set(key, g);
    }
    g.amData = s;
    const r = Math.min(9, 1.8 + Math.sqrt(s.n) * 0.85), col = s.n > s.blocked ? AM_COL.allowed : AM_COL.blocked;
    g.firstChild.setAttribute("r", r.toFixed(1));
    g.firstChild.setAttribute("fill", col);
    g.firstChild.setAttribute("stroke", col);
    g.lastChild.setAttribute("r", (r + 5).toFixed(1));
  }
  for (const [key, g] of AM.spots) if (!keep.has(key)) { g.remove(); AM.spots.delete(key); }
}
function amSpotTip(s) {
  const allowed = s.n - s.blocked;
  return `<b>${esc(amPlace(s))}</b><span class="m">${amNum(s.n)} connection${s.n === 1 ? "" : "s"} in the last hour<br>`
    + `${amNum(s.blocked)} blocked${allowed ? `, ${amNum(allowed)} allowed in` : ""}</span>`;
}

function amRipple(x, y, r, col, layer) {
  const c = el("circle", { cx: x, cy: y, r: r, class: "am-ripple", stroke: col }, layer);
  setTimeout(() => c.remove(), 1700);
}

// One connection: a ripple where it comes from, then a streak along an arc to home.
function amFire(e) {
  if (S.tab !== "attack" || document.hidden || AM.live >= 70) return;
  const [x1, y1] = amXY(e.lat, e.lon), col = e.blocked ? AM_COL.blocked : AM_COL.allowed;
  $("#amhud").innerHTML = `<span class="sd" style="background:${col}"></span>${esc(amPlace(e))} → ${amPort(e)} · ${e.blocked ? "blocked" : "allowed in"}`;
  amRipple(x1, y1, 11, col, AM.g.arcs);
  if (!AM.home || amReduced.matches) return;
  const [x2, y2] = AM.home, d = Math.hypot(x2 - x1, y2 - y1);
  if (d < 4) return;
  const top = $("#attacksvg").viewBox.baseVal.y + 6;
  const path = `M${x1.toFixed(1)} ${y1.toFixed(1)}Q${((x1 + x2) / 2).toFixed(1)} ${Math.max(top, Math.min(y1, y2) - Math.max(16, d * 0.3)).toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`;
  const trail = el("path", { d: path, class: "am-trail", stroke: col }, AM.g.arcs);
  const comet = el("path", { d: path, class: `am-comet${e.blocked ? "" : " in"}`, stroke: col }, AM.g.arcs);
  const len = comet.getTotalLength(), seg = Math.min(70, Math.max(14, len * 0.22)), ms = 900 + len * 2.4;
  comet.setAttribute("stroke-dasharray", `${seg.toFixed(1)} ${(len + seg).toFixed(1)}`);
  AM.live++;
  trail.animate([{ opacity: 0 }, { opacity: 0.5, offset: 0.35 }, { opacity: 0 }], { duration: ms + 1500, fill: "forwards" });
  const run = comet.animate([{ strokeDashoffset: seg }, { strokeDashoffset: -len }], { duration: ms, easing: "cubic-bezier(.45,0,.55,1)", fill: "forwards" });
  run.onfinish = () => { comet.remove(); AM.live--; amRipple(x2, y2, 8, col, AM.g.arcs); };
  setTimeout(() => trail.remove(), ms + 1600);
}

// ------------------------------------------------------------------------------------ side panel
function amRows(rows, max, label, meta) {
  return rows.map((r) => `<div class="row"><span class="name">${label(r)}</span><span class="bar am"><span style="width:${Math.max(3, r.n / max * 100).toFixed(0)}%"></span></span><span class="meta">${meta ? meta(r) : amNum(r.n)}</span></div>`).join("");
}
function amMinutes(mins) {
  const W = 344, H = 58, n = mins.length, bw = W / n, peak = Math.max(1, ...mins.map((m) => m[0] + m[1]));
  let out = `<svg class="am-min" viewBox="0 0 ${W} ${H + 2}" role="img" aria-label="Connections per minute, last hour">`;
  mins.forEach((m, i) => {
    const hb = m[0] / peak * H, ha = m[1] / peak * H, x = (i * bw + 0.8).toFixed(1), w = (bw - 1.6).toFixed(1);
    if (hb) out += `<rect x="${x}" y="${(H - hb).toFixed(1)}" width="${w}" height="${hb.toFixed(1)}" rx="1.2" fill="${AM_COL.blocked}"/>`;
    if (ha) out += `<rect x="${x}" y="${Math.max(0, H - hb - ha - (hb ? 1.5 : 0)).toFixed(1)}" width="${w}" height="${Math.max(2, ha).toFixed(1)}" rx="1.2" fill="${AM_COL.allowed}"/>`;
    out += `<rect class="hov" data-ammin="${i}" x="${(i * bw).toFixed(1)}" y="0" width="${bw.toFixed(1)}" height="${H}" fill="transparent"/>`;
  });
  return `${out}<line x1="0" x2="${W}" y1="${H + 1}" y2="${H + 1}" stroke="var(--line2)"/></svg>`
    + `<div class="am-axis"><span>60 min ago</span><span>busiest minute: ${amNum(peak)}</span><span>now</span></div>`;
}
function amDrawer() {
  const d = AM.data, box = $("#drawer-attack");
  if (!d) { box.innerHTML = `<div class="empty">${AM.fails > 2 ? "The attack map data is not loading. It will keep trying." : "Loading the last hour…"}</div>`; return; }
  let h = `<h2>Inbound traffic</h2><div class="sub">Outside connections reaching the edge firewall in the last ${d.window_min} minutes</div>`;
  if (d.geo_error) h += `<p class="am-warn">The location database is not available, so connections cannot be placed on the map.</p>`;
  if (d.error || AM.fails > 2) h += `<p class="am-warn">The log store is not answering right now. This shows what was loaded before.</p>`;
  h += `<div class="big"><span class="n">${amNum(d.total)}</span><span class="u">connection${d.total === 1 ? "" : "s"}<br>from ${amNum(d.country_count)} countr${d.country_count === 1 ? "y" : "ies"}</span></div>`;
  h += `<div class="am-split"><span><i style="background:${AM_COL.blocked}"></i><b>${amNum(d.blocked)}</b> blocked</span><span><i style="background:${AM_COL.allowed}"></i><b>${amNum(d.allowed)}</b> allowed in</span></div>`;
  if (!d.total) { box.innerHTML = `${h}<div class="empty">No outside connections were logged in the last hour.</div>`; return; }
  h += `<h3>Per minute</h3>${amMinutes(d.minutes)}`;
  h += `<h3>Top countries</h3>${amRows(d.countries, d.countries[0].n, (c) => `<span class="am-cc">${esc(c.cc || "??")}</span>${esc(c.name)}`)}`;
  h += `<h3>Most targeted ports</h3>${amRows(d.ports, d.ports[0].n, (p) => `${p.port || "—"}<span class="am-svc">${esc(AM_PORTS[p.port] || p.proto || "")}</span>`)}`;
  h += `<h3>Firewall rules that handled it</h3>${amRows(d.rules, d.rules[0].n, (r) => esc(r.rule), (r) => `${amNum(r.n)} · ${r.blocked === r.n ? "blocked" : r.blocked ? "mixed" : "allowed"}`)}`;
  h += `<h3>Latest</h3>` + AM.feed.map((e) => `<div class="row am-ev" title="${esc(e.src)} · rule: ${esc(e.rule)}"><span class="sd" style="background:${e.blocked ? AM_COL.blocked : AM_COL.allowed}"></span>`
    + `<span class="name">${esc(amPlace(e))}<span class="am-svc">${esc(e.src)}</span></span><span class="meta">${amPort(e)} · ${e.blocked ? "blocked" : "allowed"}<br>${amClock(e.t, true)}</span></div>`).join("");
  if (d.unlocated) h += `<p class="hint">${amNum(d.unlocated)} connection${d.unlocated === 1 ? "" : "s"} since the last restart could not be placed and ${d.unlocated === 1 ? "is" : "are"} not shown.</p>`;
  box.innerHTML = h;
  const built = d.geo_built ? new Date(d.geo_built * 1000).toLocaleDateString([], { month: "short", year: "numeric", timeZone: "UTC" }) : "";
  $("#amattr").innerHTML = `Places are approximate. <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">IP Geolocation by DB-IP</a>${built ? ` (${built})` : ""}`;
}

// ------------------------------------------------------------------------------------ replay
async function amReplay() {
  const btn = $("[data-amreplay]");
  if (AM.replay) return amReplayStop();
  let events;
  try {
    const r = await fetch(`/api/attackmap?since=0&epoch=${AM.epoch}&limit=3000`, { cache: "no-store" });
    events = (await r.json()).events;
  } catch (e) { return; }
  if (!events.length) return;
  AM.timers.forEach(clearTimeout); AM.timers = [];
  AM.replay = true;
  btn.textContent = "Stop the replay";
  const t0 = events[0].t, span = Math.max(1, events[events.length - 1].t - t0), total = Math.min(45000, 1500 + events.length * 220);
  for (const e of events) AM.timers.push(setTimeout(() => { amFire(e); $("#amclock").textContent = `Replay · ${amClock(e.t)}`; }, (e.t - t0) / span * total));
  AM.timers.push(setTimeout(amReplayStop, total + 2500));
}
function amReplayStop() {
  AM.timers.forEach(clearTimeout); AM.timers = [];
  AM.replay = false;
  $("#amclock").textContent = "Live";
  const btn = $("[data-amreplay]");
  if (btn) btn.textContent = "Replay the last hour";
}

document.addEventListener("click", (ev) => { if (ev.target.closest("[data-amreplay]")) amReplay(); });
document.addEventListener("mouseover", (ev) => {
  const b = ev.target.closest && ev.target.closest("[data-ammin]");
  if (!b || !AM.data) return;
  const i = Number(b.dataset.ammin), m = AM.data.minutes[i], t = AM.data.now - (AM.data.minutes.length - 1 - i) * 60000;
  showTip(ev, `<b>${amClock(t)}</b><span class="m">${amNum(m[0])} blocked${m[1] ? `, ${amNum(m[1])} allowed in` : ""}</span>`);
});
document.addEventListener("mouseout", (ev) => { if (ev.target.closest && ev.target.closest("[data-ammin]")) hideTip(); });
setInterval(() => { if (typeof S !== "undefined" && S.tab === "attack" && !document.hidden) amPoll(); }, 5000);
