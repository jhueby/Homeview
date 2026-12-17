"use strict";
/* Homeview: External attack surface tab. Loaded before app.js; only declares functions, which use app.js's
   shared helpers (S, el, esc, fitText, select, backBtn, tips) when they run. */

const EXPO = {   // exposure -> [short label, explanation, colour]
  "access":      ["Cloudflare login", "Cloudflare Access asks for a login before anything reaches the app.", "#3ddc97"],
  "public-ok":   ["Public by design", "Open to everyone, as intended.", "#7aa2d6"],
  "redirect":    ["Redirects", "Answers only by sending visitors to another public name.", "#8ea3bd"],
  "app-login":   ["App's own login", "Reachable from the internet; only the app's own password protects it.", "#f5d04b"],
  "origin-auth": ["Origin login", "The server asks for credentials itself (HTTP 401); no Cloudflare login in front.", "#f5d04b"],
  "blocked":     ["Blocked (403)", "Reachable, but refuses anonymous visitors.", "#8ea3bd"],
  "public":      ["Open, no login", "Answers anyone on the internet without asking who they are.", "#ff6b61"],
  "home":        ["Your home IP", "Resolves straight to your home connection, not through Cloudflare.", "#f6913d"],
  "private-dns": ["Private address", "Public DNS hands out a LAN address; nothing to reach, but it leaks internal addressing.", "#6b7890"],
  "third-party": ["Third party", "Served by an outside provider, not your network.", "#6b7890"],
  "unreachable": ["Not answering", "The name exists but nothing answers on it.", "#c0646a"],
  "no-dns":      ["No DNS", "The name doesn't resolve publicly.", "#6b7890"],
};
const SEV = { high: "#ff6b61", medium: "#f6913d", low: "#f5d04b", info: "#7aa2d6" };
const expo = (e) => EXPO[e] || [e, "", "#6b7890"];
const SF = { built: null };

function lanes(sf) {
  return [
    { id: "cf", title: "Through Cloudflare", sub: "your home IP stays hidden", hosts: sf.hosts.filter((h) => ["tunnel", "worker"].includes(h.kind)) },
    { id: "home", title: "Straight to your home IP", sub: "reachable without Cloudflare", hosts: sf.hosts.filter((h) => h.kind === "ddns") },
    { id: "dns", title: "DNS records only / third parties", sub: "nothing of yours answers here", hosts: sf.hosts.filter((h) => ["thirdparty", "dnsonly"].includes(h.kind)) },
  ];
}

function renderSurface() {
  const sf = S.data.surface, svg = $("#surfsvg");
  if (!sf) {
    if (!SF.built) svg.innerHTML = `<text x="700" y="380" text-anchor="middle" fill="#9aa7b8" font-size="18">Running the first outside-in check… (about a minute after start)</text>`;
    return;
  }
  if (SF.built !== sf.checked) buildSurface(sf);
  for (const g of svg.querySelectorAll("[data-host]")) g.classList.toggle("sel", S.sel.surface === g.dataset.host);
  $("#slegend").innerHTML = ["access", "public-ok", "app-login", "public", "home", "private-dns"].map((k) =>
    `<span><i style="background:${expo(k)[2]}"></i>${expo(k)[0]}</span>`).join("") + "<span>click anything for details</span>";
}

function buildSurface(sf) {
  const svg = $("#surfsvg");
  svg.innerHTML = "";
  svg.onclick = (ev) => { if (!ev.target.closest("[data-host]") && S.sel.surface) select("surface", null); };
  el("rect", { x: 0, y: 0, width: 1400, height: 760, fill: "url(#sgrid)" }, svg);
  el("defs", {}, svg).innerHTML = `<pattern id="sgrid" width="28" height="28" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" fill="#1a2436"/></pattern>`;
  const L = lanes(sf);
  const COLS = 4, PW = 262, PH = 46, GX = 10, GY = 8, X0 = 270;
  let y = 24;
  const boxes = L.map((lane) => {
    const n = Math.max(1, lane.hosts.length + (lane.id === "home" ? 1 : 0));
    const rows = Math.ceil(n / COLS);
    const h = 52 + rows * (PH + GY) + 6;
    const box = { lane, y, h };
    y += h + 16;
    return box;
  });
  const worst = (hs) => {
    const sev = { public: 3, home: 2, "app-login": 1, "origin-auth": 1 };
    return Math.max(0, ...hs.map((h) => sev[h.exposure] || 0));
  };
  const cx = 105, cy = 380;
  for (const b of boxes) {                         // internet -> lane connectors
    const scanOpen = (sf.scan?.results || []).some((r) => r.state === "open");
    const w = b.lane.id === "home" ? Math.min(4, Math.max(2, worst(b.lane.hosts)) + (sf.shodan?.ports?.length || scanOpen ? 2 : 0)) : worst(b.lane.hosts);
    const color = b.lane.id === "dns" ? "#3a4659" : ["#2f8f66", "#d9b23b", "#f6913d", "#ff6b61", "#ff6b61"][w];
    const my = b.y + b.h / 2;
    el("path", { d: `M${cx + 56},${cy} C${cx + 120},${cy} ${X0 - 90},${my} ${X0 - 12},${my}`, fill: "none", stroke: color,
      "stroke-width": b.lane.id === "dns" ? 2 : 3, "stroke-dasharray": b.lane.id === "dns" ? "4 6" : null, class: "lk flow",
      style: "animation-duration:3.5s" }, svg);
  }
  const inet = el("g", {}, svg);
  el("circle", { cx, cy, r: 56, fill: "#111827", stroke: "#2c3a52", "stroke-width": 2 }, inet);
  el("text", { x: cx, y: cy - 4, "text-anchor": "middle", "font-size": 34 }, inet).textContent = "🌐";
  el("text", { x: cx, y: cy + 82, "text-anchor": "middle", class: "nd-nm", fill: "#e6ecf5", "font-weight": 800, "font-size": 15 }, inet).textContent = "The internet";
  el("text", { x: cx, y: cy + 100, "text-anchor": "middle", fill: "#9aa7b8", "font-size": 12 }, inet).textContent = "anyone, anywhere";

  for (const b of boxes) {
    const g = el("g", {}, svg);
    el("rect", { x: X0 - 12, y: b.y, width: COLS * (PW + GX) + 14, height: b.h, rx: 16, fill: "rgba(17,24,39,.75)", stroke: "#222d40" }, g);
    el("text", { x: X0, y: b.y + 24, fill: "#e6ecf5", "font-size": 15, "font-weight": 800 }, g).textContent = b.lane.title;
    el("text", { x: X0, y: b.y + 41, fill: "#9aa7b8", "font-size": 12 }, g).textContent =
      `${b.lane.sub} · ${b.lane.hosts.length} name${b.lane.hosts.length === 1 ? "" : "s"}`;
    const items = b.lane.id === "home" ? [{ __ip: true }, ...b.lane.hosts] : b.lane.hosts;
    items.forEach((h, i) => {
      const x = X0 + (i % COLS) * (PW + GX), py = b.y + 52 + Math.floor(i / COLS) * (PH + GY);
      h.__ip ? ipPill(svg, sf, x, py, PW, PH) : hostPill(svg, h, x, py, PW, PH);
    });
  }
  SF.built = sf.checked;
}

function hostPill(svg, h, x, y, w, ht) {
  const [label, , color] = expo(h.exposure);
  const g = el("g", { class: "spill", "data-host": h.host, transform: `translate(${x},${y})` }, svg);
  el("rect", { width: w, height: ht, rx: 10, class: "spbg" }, g);
  el("rect", { width: 5, height: ht, rx: 2.5, fill: color }, g);
  const nm = el("text", { x: 14, y: 19, class: "spnm" }, g); nm.textContent = h.host;
  fitText(nm, w - 24, 13.5, 10.5);
  const sb = el("text", { x: 14, y: 36, class: "spsb", fill: color }, g);
  sb.textContent = `${label}${h.target ? ` · ${h.target}` : ""}`;
  fitText(sb, w - 24, 11.5, 9.5);
  hookPill(g, h.host, () => `<b>${esc(h.host)}</b><div class="m">${esc(label)}${h.target ? ` · ${esc(h.target)}` : ""}</div>`);
}

function ipPill(svg, sf, x, y, w, ht) {
  const sh = sf.shodan || {};
  const scanned = sf.scan?.results || [];
  const scanOpen = scanned.filter((r) => r.state === "open").map((r) => r.port);
  const open = (sh.ports || []).length + scanOpen.length;
  const color = open ? "#ff6b61" : "#3ddc97";
  const g = el("g", { class: "spill", "data-host": "__ip", transform: `translate(${x},${y})` }, svg);
  el("rect", { width: w, height: ht, rx: 10, class: "spbg" }, g);
  el("rect", { width: 5, height: ht, rx: 2.5, fill: color }, g);
  el("text", { x: 14, y: 19, class: "spnm" }, g).textContent = `Home IP ${sf.public_ip || "?"}`;
  const sb = el("text", { x: 14, y: 36, class: "spsb", fill: color }, g);
  const shTxt = sh.known === false ? "Shodan: nothing seen" : (sh.ports || []).length ? `Shodan: ports ${sh.ports.join(", ")}` : sh.error ? "Shodan: lookup failed" : "Shodan: nothing open";
  const scTxt = scanned.length ? (scanOpen.length ? `Scan: OPEN ${scanOpen.join(", ")}` : `Scan: 0 of ${scanned.length} open`) : "";
  sb.textContent = [scTxt, shTxt].filter(Boolean).join(" · ");
  fitText(sb, w - 24, 11.5, 9.5);
  hookPill(g, "__ip", () => `<b>Your home IP</b><div class="m">${esc(sb.textContent)}</div>`);
}

function hookPill(g, id, tipHtml) {
  g.addEventListener("mouseenter", (ev) => showTip(ev, tipHtml()));
  g.addEventListener("mousemove", moveTip);
  g.addEventListener("mouseleave", hideTip);
  g.addEventListener("click", () => select("surface", S.sel.surface === id ? null : id));
}

// ------------------------------------------------------------------------------------ drawer
function surfaceDrawer() {
  const sf = S.data.surface;
  if (!sf) return { top: `<div class="empty">The first outside-in check runs about a minute after the server starts.</div>` };
  const id = S.sel.surface;
  if (id === "__ip") return ipDetail(sf);
  const h = id && sf.hosts.find((x) => x.host === id);
  if (h) return hostDetail(sf, h);
  const sev = sf.severity || {};
  let top = `<h2>External attack surface</h2><div class="sub">What someone on the internet can see and reach · checked ${ago(new Date(sf.checked * 1000).toISOString())}</div>
    <div class="sevrow">${["high", "medium", "low", "info"].map((s) => `<span class="sevchip" style="--c:${SEV[s]}"><b>${sev[s] || 0}</b> ${s}</span>`).join("")}</div>`;
  top += `<h3>Findings</h3>` + (sf.findings.length ? sf.findings.map(findingRow).join("") : `<div class="hint">Nothing to report.</div>`);
  top += surfaceUpdates(sf) + appsSection(sf) + loginsSection(sf);
  const scan = S.data.lab?.scan;
  if (scan?.installed) {
    const ext = Object.entries(scan.external || {}), fwd = Object.entries(scan.forwards || {});
    top += `<h3>Vulnerability scan of public names and port forwards <span class="hint">${scan.last_run ? ago(scan.last_run) : "not run yet"}</span></h3>`
      + (ext.length ? ext.map(([host, items]) => `<div class="row" data-shost="${esc(host)}" style="cursor:pointer"><span class="name">${esc(host)}</span>
          <span class="pill" style="color:${VSEV[items[0].severity]}">${items.length} · worst ${esc(items[0].severity)}</span></div>`).join("") : "")
      + (fwd.length ? fwd.map(([label, items]) => `<div class="row" data-fwdscan="${esc(label)}" style="cursor:pointer"><span class="name">${esc(label)}</span>
          <span class="pill" style="color:${VSEV[items[0].severity]}">${items.length} · worst ${esc(items[0].severity)}</span></div>`
          + (S.fwdScan === label ? vulnRows(items) : "")).join("") : "")
      + (ext.length || fwd.length ? "" : `<div class="hint">The weekly Nuclei scan found nothing on the names that answer without a login or the forwarded services.</div>`);
  }
  top += appsTable(sf) + zonesSection(sf);
  const order = ["access", "public-ok", "redirect", "app-login", "origin-auth", "public", "home", "private-dns", "third-party", "unreachable", "no-dns", "blocked"];
  top += `<h3>Exposure</h3>` + order.filter((k) => sf.counts[k]).map((k) =>
    `<div class="row"><span class="sd" style="background:${expo(k)[2]};width:9px;height:9px;border-radius:50%;display:inline-block"></span>
     <span class="name">${esc(expo(k)[0])}</span><span class="meta">${sf.counts[k]}</span></div>`).join("");
  top += `<h3>How this is checked</h3><p class="hint">Each name is looked up through Cloudflare's public DNS (not your own DNS server), then one ordinary
    HTTPS request goes to the public address it resolves to, the same thing an outsider's browser would do. Your home IP's open ports come from
    <a href="https://internetdb.shodan.io" target="_blank" rel="noopener noreferrer">Shodan InternetDB</a> (what internet-wide scanners have
    seen; it can lag by days). Certificate-transparency logs flag public names missing from the inventory${sf.ct_checked ? "" : " (crt.sh hasn't answered yet)"}.
    Every ${sf.every.portscan_hours} hours a Cloudflare Worker TCP-scans the home IP from outside (click the home IP); weekly, Nuclei checks the names that answer
    without a login and the services behind the port forwards for known vulnerabilities (safe templates only: no brute force, no DoS).
    New hostnames need adding to <code>layout.json</code>.</p>`;
  return { top };
}

// ------------------------------------------------------------------------- public apps (Seerr, Plex)
function appsSection(sf) {
  const a = sf.apps;
  if (!a) return "";
  const when = (t) => t ? new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "?";
  const onoff = (v, good) => `<span style="color:${!!v === good ? "var(--up, #4caf50)" : "var(--warn)"}">${v ? "on" : "off"}</span>`;
  const mb = (b) => b >= 1e9 ? (b / 1e9).toFixed(1) + " GB" : b >= 1e6 ? (b / 1e6).toFixed(1) + " MB" : Math.round((b || 0) / 1e3) + " kB";
  let h = `<h3>Public apps</h3>`;
  const s = a.seerr;
  if (s && !s.error) {
    const adv = s.advisories || {};
    h += `<div class="row" data-shost="${esc(s.host)}" style="cursor:pointer"><span class="name">Seerr · ${esc(s.host)}</span>
      <span class="meta">${esc(s.version || "?")}${s.update_available ? " · update waiting" : ""}</span></div>
      <dl class="kv">
      <dt>Vulnerabilities</dt><dd>${adv.error ? esc(adv.error) : (adv.affecting?.length ? adv.affecting.map((x) => `<a href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${esc(x.cve || x.id)}</a>`).join(", ")
        : `none known for this version (${adv.advisories ?? "?"} advisories checked)`)}</dd>
      ${s.users ? `<dt>Accounts</dt><dd>${Object.entries(s.users).filter(([, n]) => n).map(([t, n]) => `${n} ${esc(t)}`).join(", ") || "none"} · admin/manage: ${(s.privileged || []).map(esc).join(", ") || "none"}</dd>
      <dt>Signed in</dt><dd>${s.sessions ?? "?"} active sessions · ${Object.values(s.signins_24h || {}).reduce((x, y) => x + y, 0)} new sign-ins in 24 h</dd>
      <dt>Recent activity</dt><dd>${(s.activity || []).slice(0, 5).map((x) => `${esc(x.user)} ${when(x.t)}`).join("<br>") || "none"}</dd>
      ${s.new_accounts?.length ? `<dt>New accounts (7 d)</dt><dd>${s.new_accounts.map((x) => `${esc(x.user)} ${when(x.t)}${x.privileged ? " (admin)" : ""}`).join("<br>")}</dd>` : ""}
      <dt>Settings</dt><dd>new Plex sign-in ${onoff(s.settings?.new_plex_login, false)} · local login ${onoff(s.settings?.local_login, false)} ·
        proxy support ${onoff(s.settings?.trust_proxy, true)} · CSRF protection ${onoff(s.settings?.csrf_protection, true)} · Secure cookie ${onoff(s.cookie_secure, true)}</dd>` : ""}
      <dt>Cloudflare, 24 h</dt><dd>${s.cloudflare?.error === "needs-permission" ? `needs "Analytics Read" on the read-only token: run <code>python deploy/create_ro_token.py --update</code>`
        : s.cloudflare?.error ? esc(s.cloudflare.error)
        : `${s.cloudflare.requests} requests · logins ${s.cloudflare.auth_ok} ok / ${s.cloudflare.auth_fail} failed${s.cloudflare.auth_fail_countries?.length ? " (" + s.cloudflare.auth_fail_countries.map(([c, n]) => `${esc(c)} ${n}`).join(", ") + ")" : ""}
           · from ${s.cloudflare.countries.slice(0, 4).map(([c, n]) => `${esc(c)} ${n}`).join(", ")}${s.cloudflare.firewall?.length ? " · WAF/bot actions " + s.cloudflare.firewall.map(([ac, src, n]) => `${esc(ac)} ${n}`).join(", ") : ""}`}</dd>
      </dl>`;
  } else if (s?.error) h += `<div class="hint">Seerr: ${esc(s.error)}</div>`;
  const p = a.plex;
  if (p && !p.error) {
    const st = p.settings || {}, net = p.internet;
    h += `<div class="row"><span class="name">Plex · port 32400</span><span class="meta">${esc((p.version || "?").split("-")[0])}${p.latest && p.version && p.latest !== p.version ? " · latest " + esc(p.latest.split("-")[0]) : " · latest"}</span></div>
      <dl class="kv">
      <dt>Vulnerabilities</dt><dd>${p.cves?.error ? esc(p.cves.error) : p.cves?.affecting?.length ? p.cves.affecting.map((c) => `${esc(c.cve)} (${c.score})`).join(", ") : `none known for this version (${p.cves?.checked ?? "?"} NVD entries checked)`}</dd>
      ${p.settings ? `<dt>Settings</dt><dd>secure connections <span style="color:${st.secure_connections === "Required" ? "var(--up, #4caf50)" : "var(--warn)"}">${esc(st.secure_connections)}</span> ·
        LAN without login <span style="color:${st.lan_without_login ? "var(--warn)" : "var(--up, #4caf50)"}">${esc(st.lan_without_login || "off")}</span> ·
        relay ${st.relay ? "on" : "off"} · DLNA ${st.dlna ? "on" : "off"}</dd>` : p.prefs_error ? `<dt>Settings</dt><dd>${esc(p.prefs_error)}</dd>` : ""}
      ${net ? `<dt>From the internet, 24 h</dt><dd>${net.sessions} connections · ${net.sources} addresses · ${mb(net.bytes)} ·
        ${net.clients} real client${net.clients === 1 ? "" : "s"}, ${net.probes} probe${net.probes === 1 ? "" : "s"}</dd>` : ""}
      </dl>`;
    if (net?.by_source?.length) h += `<div class="hint" style="margin-bottom:6px">${net.by_source.map((x) => `<span style="color:${x.kind === "client" ? "inherit" : "var(--muted, #8892a6)"}">
        ${x.kind === "client" ? "●" : "○"} ${esc(x.country || "?")} · ${x.sessions} conn · ${mb(x.bytes)} · ${esc((x.apps || []).join("/"))}${x.ip ? " · " + esc(x.ip) : ""}${x.known === true ? " · known viewer" : x.known === false ? " · unfamiliar" : ""}</span>`).join("<br>")}
        <br>● real client (moved data) ○ probe / scanner · from the firewall's log</div>`;
  } else if (p?.error) h += `<div class="hint">Plex: ${esc(p.error)}</div>`;
  return h;
}

// ------------------------------------------------------------------------- login attempts
function loginsSection(sf) {
  const lg = sf.logins;
  if (!lg?.sources?.length) return "";
  let h = `<h3>Login attempts <span class="hint">${lg.last_event ? "last event " + ago(new Date(lg.last_event * 1000).toISOString()) : "no events yet"}</span></h3>`;
  for (const s of lg.sources) {
    const max = Math.max(1, ...s.days.map((d) => d[1]));
    const bars = s.days.map(([day, fail, ok]) => `<span title="${esc(day)}: ${fail} failed, ${ok} ok" style="display:inline-block;width:10px;margin-right:2px;
      height:${Math.max(2, Math.round(28 * fail / max))}px;background:${fail >= (sf.login_levels?.high ?? 500) ? "var(--down)" : fail >= (sf.login_levels?.medium ?? 50) ? "var(--warn)" : "var(--muted, #6b7890)"};vertical-align:bottom"></span>`).join("");
    h += `<div class="row"><span class="name">${esc(s.name)}</span><span class="meta">${s.fail24} failed · ${s.ok24} ok · 24 h</span></div>
      <div style="height:30px;margin:2px 0 4px 0;line-height:0">${bars}</div>
      <div class="hint">${s.addresses ? `${s.addresses} addresses` : ""}${s.regions.length ? " · " + s.regions.map(([c, n]) => `${esc(c)} ${n}`).join(", ") : ""}
        ${s.tried.length ? `<br>Usernames tried: ${s.tried.map(esc).join(", ")}` : ""}
        ${s.recent_ok.length ? `<br>Last successful login: ${new Date(s.recent_ok[0].t * 1000).toLocaleString()} (${esc(s.recent_ok[0].region || "?")})` : ""}</div>`;
  }
  return h + `<p class="hint">Pushed by the devices themselves (syslog to the Homeview host); bars = failed logins per day, last 14 days.</p>`;
}

// ------------------------------------------------------------------------- updates waiting
function surfaceUpdates(sf) {
  const up = sf.updates;
  if (!up) return "";
  const tag = (txt, c) => `<span class="kev" style="background:${c};color:#111">${esc(txt)}</span>`;
  const n = (k, v) => v ? `${v} ${k}` : null;
  const hostRow = (x) => {
    const role = [x.connector ? "tunnel connector" : null, x.serves.length ? `serves ${x.serves.length} name${x.serves.length === 1 ? "" : "s"}` : null].filter(Boolean).join(" · ");
    const counts = [n("security", x.security), n("Proxmox", x.proxmox), n("other", x.other)].filter(Boolean).join(" · ");
    const flags = [x.eol ? tag(`${x.eol.release} end of life`, "#ff6b61") : "", x.cloudflared ? tag("cloudflared", "var(--warn)") : "",
      x.reboot ? tag("reboot", "#7aa2d6") : ""].join(" ");
    return `<div class="vr static"><div class="vl1"><span class="vn">${esc(x.node)}</span>
      <span class="vx" style="color:${x.security || x.eol ? "var(--warn)" : "var(--soft)"}">${esc(counts || "up to date")}</span></div>
      <div class="vl2"><span class="va">${esc([role || "internal only", x.os].filter(Boolean).join(" · "))} ${flags}</span></div></div>`;
  };
  let out = `<h3>Updates waiting</h3><div class="vtab">` + up.hosts.map(hostRow).join("");
  out += up.apps.map((a) => `<div class="vr" data-shost="${esc(a.host)}"><div class="vl1"><span class="vn">${esc(a.app || a.host)}</span>
      <span class="vx" style="color:var(--warn)">${esc(a.version || "?")} → ${esc(a.latest || "newer")}${a.behind ? ` (${a.behind} commits)` : ""}</span></div>
      <div class="vl2"><span class="vp">public app</span><span class="va">${esc(a.host)}</span></div></div>`).join("");
  if (up.media.length) out += `<div class="vr static"><div class="vl1"><span class="vn">Other apps</span><span class="vx" style="color:var(--warn)">${up.media.length} waiting</span></div>
      <div class="vl2"><span class="vp">lab</span><span class="va">${up.media.map(esc).join(", ")}</span></div></div>`;
  if (up.ha.length) out += `<div class="vr static"><div class="vl1"><span class="vn">Home Assistant</span><span class="vx" style="color:var(--soft)">${up.ha.length} waiting</span></div>
      <div class="vl2"><span class="va">${[...up.ha.filter((u) => u.core).map((u) => `<b>${esc(u.name.replace("Home Assistant ", ""))} ${esc(u.installed || "")} → ${esc(u.latest || "")}</b>`),
        ...(up.ha.some((u) => !u.core) ? [`Add-ons, integrations and cards: ${up.ha.filter((u) => !u.core).map((u) => esc(u.name)).join(", ")}`] : [])].join("<br>")}</span></div></div>`;
  out += `</div>`;
  if (up.errors.length) out += `<p class="hint">Couldn't read: ${up.errors.map(esc).join("; ")}</p>`;
  return out + `<p class="hint">Hosts: pending apt packages reported by node_exporter on the Proxmox hosts, refreshed when apt updates its lists.
    Apps: their own update check, Home Assistant, or the project's latest GitHub release. Hosts that run a tunnel connector or serve a public
    name are graded higher. Containers and VMs don't report their packages yet.</p>`;
}

// ------------------------------------------------------------------------- apps, versions, Cloudflare config
const appLabel = (s) => !s ? "" : s.app ? `${s.app}${s.version ? ` ${s.version}` : ""}`
  : s.redirect ? `redirects → ${s.redirect.replace(/^https?:\/\//, "")}` : s.stack ? `unidentified, behind ${s.stack}` : `unidentified (HTTP ${s.status ?? "?"})`;
const REACH = { public: "anyone", "public-ok": "anyone (intended)", "app-login": "anyone, to its login", "origin-auth": "anyone, to its login",
  access: "after Cloudflare login", redirect: "redirects", home: "home IP", unreachable: "not answering" };

function appsTable(sf) {
  const rows = sf.hosts.filter((h) => h.service);
  const sh = sf.shodan || {}, open = (sf.scan?.results || []).filter((r) => r.state === "open");
  if (!rows.length && !open.length && !(sh.ports || []).length) return "";
  const pn = sf.port_names || {};
  const row = (id, name, port, app, reach, color) => `<div class="vr" data-shost="${esc(id)}">
    <div class="vl1"><span class="vn">${esc(name)}</span><span class="vx" style="color:${color}">${esc(reach)}</span></div>
    <div class="vl2"><span class="vp">${esc(port)}</span><span class="va">${app}</span></div></div>`;
  return `<h3>Apps and versions behind each name</h3><div class="vtab">
    ${rows.map((h) => {
      const s = h.service;
      return row(h.host, h.host, `${s.public_port || "?"} → ${(s.origin_port || "").split(" :")[1] || "?"}`,
        (s.error ? `<span class="hint">origin not answering</span>` : esc(appLabel(s))) + (s.update?.available ? ` <span class="kev upd">update</span>` : ""),
        REACH[h.exposure] || expo(h.exposure)[0], expo(h.exposure)[2]);
    }).join("")}
    ${open.map((r) => row("__ip", "home IP", String(r.port), esc(pn[r.port] || "unknown"), "anyone, directly", "var(--down)")).join("")}
    ${(sh.ports || []).filter((p) => !open.some((r) => r.port === p)).map((p) =>
      row("__ip", "home IP", String(p), `${esc(pn[p] || "unknown")} <span class="hint">(Shodan)</span>`, "anyone, directly", "var(--down)")).join("")}
    </div><p class="hint">Port is the public port → the port on the internal machine. Versions are read from each app directly on the LAN
    (status endpoints, banners, page assets) or from Home Assistant's update entities, every 6 hours.</p>`;
}

const CF_SSL = { off: "Off", flexible: "Flexible (origin unencrypted)", full: "Full (origin cert not verified)", strict: "Full (strict)" };
function zoneKV(z) {
  const s = z.settings || {}, hsts = s.security_header?.strict_transport_security || {};
  const bad = (cond, txt) => cond ? `<span style="color:var(--warn)">${esc(txt)}</span>` : esc(txt);
  const rules = Object.entries(z.rules || {});
  return `<dl class="kv">
    <dt>SSL/TLS mode</dt><dd>${bad(["off", "flexible"].includes(s.ssl), CF_SSL[s.ssl] || s.ssl || "?")}</dd>
    <dt>Minimum TLS</dt><dd>${bad(["1.0", "1.1"].includes(s.min_tls_version), s.min_tls_version || "?")}${s.tls_1_3 ? ` · TLS 1.3 ${esc(s.tls_1_3)}` : ""}</dd>
    <dt>Always use HTTPS</dt><dd>${bad(s.always_use_https === "off", s.always_use_https || "?")}</dd>
    <dt>HSTS</dt><dd>${bad(!hsts.enabled, hsts.enabled ? `on · max-age ${hsts.max_age}${hsts.include_subdomains ? " · subdomains" : ""}${hsts.preload ? " · preload" : ""}` : "off")}</dd>
    <dt>Security level</dt><dd>${esc(s.security_level || "?")}${s.browser_check ? ` · browser check ${esc(s.browser_check)}` : ""}</dd>
    ${z.bot_fight_mode != null ? `<dt>Bot Fight Mode</dt><dd>${z.bot_fight_mode ? "on" : "off"}${z.ai_bots ? ` · AI bots ${esc(z.ai_bots)}` : ""}</dd>` : ""}
    ${rules.map(([label, rs]) => `<dt>${esc(label)}</dt><dd>${rs.length ? rs.map((r) => `${esc(r.description)} → <b>${esc(r.action)}</b>${r.enabled ? "" : " (disabled)"}`).join("<br>") : `<span class="hint">none</span>`}</dd>`).join("")}
  </dl>`;
}

function zonesSection(sf) {
  const cf = sf.cloudflare || {};
  if (!cf.configured) return `<h3>Cloudflare security config</h3><p class="hint">Not connected: Homeview needs a read-only Cloudflare API token
    (<code>CF_RO_TOKEN</code> in its env file) to show Access policies, tunnel routes and zone settings.</p>`;
  return `<h3>Cloudflare zone security</h3>` + Object.entries(cf.zones || {}).map(([zn, z]) =>
    `<div class="zname">${esc(zn)}</div>${zoneKV(z)}`).join("")
    + (cf.errors?.length ? `<p class="hint">Couldn't read: ${cf.errors.map(esc).join("; ")}</p>` : "")
    + `<p class="hint">Per-name Access policies and tunnel routes are on each name's page.</p>`;
}

function serviceSection(h) {
  const s = h.service;
  if (!s && !h.origin) return "";
  if (!s) return `<h3>Inside, it reaches</h3><dl class="kv"><dt>Origin</dt><dd>${esc(h.origin)}</dd></dl>`;
  return `<h3>App behind it</h3><dl class="kv">
    ${s.error ? `<dt>Origin</dt><dd style="color:var(--warn)">${esc(s.error)}</dd>` : `<dt>App</dt><dd>${esc(s.app || appLabel(s))}</dd>
    <dt>Version</dt><dd>${s.version ? esc(s.version) : `<span class="hint">not revealed</span>`}${s.how ? ` <span class="hint">· from ${esc(s.how)}</span>` : ""}</dd>`}
    ${s.update ? `<dt>Update</dt><dd>${s.update.available ? `<span style="color:var(--warn)">available${s.update.latest ? `: ${esc(s.update.latest)}` : ""}${s.update.behind ? ` (${s.update.behind} commits behind)` : ""}</span>` : "up to date"}</dd>` : ""}
    ${s.detail ? `<dt>Build</dt><dd>${esc(s.detail)}</dd>` : ""}
    ${s.stack ? `<dt>Web server</dt><dd>${esc(s.stack)}</dd>` : ""}
    <dt>Ports</dt><dd>public ${esc(s.public_port || "?")} → ${h.origin ? esc(h.origin) : esc(s.origin_port || "?")}</dd>
    ${s.note ? `<dt>Note</dt><dd>${esc(s.note)}</dd>` : ""}
    <dt>Reachable by</dt><dd style="color:${expo(h.exposure)[2]}">${esc(REACH[h.exposure] || expo(h.exposure)[0])}</dd></dl>`;
}

function policyRow(p) {
  const dc = { allow: "#3ddc97", bypass: "#f5b84b", deny: "#ff6b61", non_identity: "#7aa2d6" }[p.decision] || "#9aa7b8";
  const part = (k, l) => p[k]?.length ? `<div class="fd"><b>${l}</b> ${p[k].map(esc).join(", ")}</div>` : "";
  return `<div class="finding"><span class="sevtag" style="--c:${dc}">${esc(p.decision)}</span>
    <div><div class="ft">${esc(p.name || "(unnamed)")}${p.reusable ? ` <span class="hint">reusable</span>` : ""}${p.wide_open ? ` <span class="kev">wide open</span>` : ""}</div>
    ${part("include", "Include:")}${part("require", "Require:")}${part("exclude", "Exclude:")}
    ${p.session_duration ? `<div class="fd">Session ${esc(p.session_duration)}</div>` : ""}</div></div>`;
}

function cfSection(sf, h) {
  const c = h.cloudflare;
  if (!c) return sf.cloudflare && !sf.cloudflare.configured && h.kind === "tunnel"
    ? `<h3>Cloudflare security</h3><p class="hint">Connect a read-only Cloudflare token to see this name's Access policies and tunnel route.</p>` : "";
  let out = `<h3>Cloudflare security</h3>`;
  for (const r of c.routes) {
    const opts = Object.entries(r.options || {}).map(([k, v]) => `${k}${v === true ? "" : `=${v}`}`);
    out += `<dl class="kv"><dt>Tunnel</dt><dd>${esc(r.tunnel)} · ${esc(r.tunnel_status || "?")} · ${r.connectors} connector${r.connectors === 1 ? "" : "s"}</dd>
      ${r.origin ? `<dt>Routes to</dt><dd>${esc(r.origin)}</dd>` : ""}
      ${opts.length ? `<dt>Origin options</dt><dd>${opts.map(esc).join(", ")}</dd>` : ""}</dl>`;
  }
  if (c.access.length) {
    for (const a of c.access) {
      out += `<div class="zname">Access app: ${esc(a.name)} <span class="hint">${a.paths.map(esc).join(", ")}</span></div>
        <dl class="kv"><dt>Session</dt><dd>${esc(a.session_duration || "?")}</dd>
        <dt>Login methods</dt><dd>${a.idps.length ? a.idps.map(esc).join(", ") : "all configured"}${a.auto_redirect ? " · auto-redirect" : ""}</dd>
        <dt>Cookie</dt><dd>${[a.http_only ? "HttpOnly" : "not HttpOnly", a.same_site ? `SameSite=${a.same_site}` : null, a.binding_cookie ? "binding cookie" : null].filter(Boolean).map(esc).join(" · ")}</dd></dl>`
        + (a.policies.length ? a.policies.map(policyRow).join("") : `<div class="hint">No policies: nobody can get in.</div>`);
    }
  } else if (sf.cloudflare?.apps_unreadable) {
    out += `<p class="hint">Access apps couldn't be read: the read-only token is missing a permission.</p>`;
  } else if (h.kind === "tunnel") {
    out += `<p class="hint" style="color:var(--warn)">No Cloudflare Access app covers this name: requests go straight to the app.</p>`;
  }
  const rules = Object.entries(c.rules || {}).filter(([, rs]) => rs.length);
  out += rules.map(([label, rs]) => `<div class="zname">${esc(label)} that apply</div>` + rs.map((r) =>
    `<div class="row"><span class="name">${esc(r.description)}</span><span class="pill">${esc(r.action)}</span></div>`).join("")).join("");
  const z = sf.cloudflare?.zones?.[c.zone];
  if (z) out += `<div class="zname">Zone ${esc(c.zone)}</div>` + zoneKV(z);
  return out;
}

function findingRow(f) {
  return `<div class="finding" ${f.host ? `data-shost="${esc(f.host)}" style="cursor:pointer"` : ""}>
    <span class="sevtag" style="--c:${SEV[f.sev]}">${esc(f.sev)}</span>
    <div><div class="ft">${esc(f.title)}</div><div class="fd">${esc(f.detail || "")}</div></div></div>`;
}

function hostDetail(sf, h) {
  const [label, why, color] = expo(h.exposure);
  const w = h.web || {};
  const days = w.cert_expires ? Math.round((w.cert_expires * 1000 - Date.now()) / 86400000) : null;
  let top = `${backBtn("Attack surface overview")}<h2>${esc(h.host)}</h2>
    <div class="sub"><span class="pill" style="background:${color}22;color:${color}">${esc(label)}</span>${h.target ? `<span>${esc(h.target)}</span>` : ""}</div>
    <p class="hint" style="margin-top:0">${esc(why)}${h.note ? ` ${esc(h.note)}` : ""}</p>`;
  if (!["thirdparty", "dnsonly"].includes(h.kind)) {
    top += `<div class="links"><a class="lnk" href="https://${esc(h.host)}/" target="_blank" rel="noopener noreferrer">Open https://${esc(h.host)} <span class="arr">↗</span></a></div>`;
  }
  top += `<h3>Public DNS</h3>` + (h.dns.length ? `<dl class="kv">${h.dns.map((d) => `<dt>${esc(d.ip || "address")}</dt><dd>${esc({ cloudflare: "Cloudflare edge", home: "your home IP", private: "private (LAN) address", other: "other public address" }[d.class] || d.class)}</dd>`).join("")}</dl>`
    : `<div class="hint">${esc(h.dns_error || (h.kind === "thirdparty" ? "CNAME to the provider" : "No public A/AAAA records."))}</div>`);
  if (h.web) {
    const loc = w.location ? (w.location.includes("cloudflareaccess.com") ? "Cloudflare Access login" : w.location) : null;
    top += `<h3>What an outsider gets</h3><dl class="kv">
      ${w.status != null ? `<dt>HTTP</dt><dd>${w.status}${loc ? ` → ${esc(loc)}` : ""}</dd>` : ""}
      ${w.server ? `<dt>Server header</dt><dd>${esc(w.server)}</dd>` : ""}
      ${w.tls_ok === false ? `<dt>Certificate</dt><dd style="color:var(--down)">invalid: ${esc(w.tls_error)}</dd>` : ""}
      ${w.cert_issuer ? `<dt>Certificate</dt><dd>${esc(w.cert_issuer)}</dd>` : ""}
      ${days != null ? `<dt>Expires</dt><dd style="color:${days < 7 ? "var(--down)" : days < 21 ? "var(--warn)" : "inherit"}">${new Date(w.cert_expires * 1000).toLocaleDateString()} · ${days} days</dd>` : ""}
      ${w.error ? `<dt>Error</dt><dd>${esc(w.error)}</dd>` : ""}</dl>${w.note ? `<p class="hint">${esc(w.note)}</p>` : ""}`;
  }
  top += serviceSection(h) + cfSection(sf, h);
  const scan = S.data.lab?.scan;
  const hits = scan?.external?.[h.host];
  if (hits?.length) top += `<h3>Vulnerability scan <span class="hint">${scan.last_run ? ago(scan.last_run) : ""}</span></h3>` + vulnRows(hits);
  const fs = sf.findings.filter((f) => f.host === h.host);
  if (fs.length) top += `<h3>Findings</h3>` + fs.map(findingRow).join("");
  return { top, chartKey: h.host };
}

function answersAs(r) {   // mirrors surface.answers_as(): what the Worker's banner grab saw on an open port
  for (const [k, label] of [["https", "HTTPS"], ["http", "HTTP"]]) {
    const h = r[k];
    if (h) return [`${label} ${h.status}`, h.server && `server "${h.server}"`, h.title && `title "${h.title}"`,
      h.plex && "Plex", h.location && `redirects to ${h.location}`].filter(Boolean).join(", ");
  }
  if (r.banner) return `banner "${r.banner.slice(0, 100)}"`;
  if (r.tls) return "a TLS service" + (r.tls_error ? " whose certificate isn't publicly trusted" : "");
  if (r.tls_error) return "something that didn't answer plain HTTP and refused a trusted TLS handshake (self-signed certificate?)";
  return "nothing identifiable";
}

function ipDetail(sf) {
  const sh = sf.shodan || {}, ip = sf.public_ip;
  const names = sf.hosts.filter((h) => h.exposure === "home").map((h) => h.host);
  let top = `${backBtn("Attack surface overview")}<h2>Your home IP</h2><div class="sub"><span>${esc(ip || "unknown")}</span></div>`;
  const sc = sf.scan, pnames = sf.port_names || {};
  if (sc?.results) {
    const open = sc.results.filter((r) => r.state === "open");
    const filt = sc.results.filter((r) => r.state === "filtered").length, closed = sc.results.length - open.length - filt;
    top += `<h3>External scan <span class="hint">from Cloudflare ${esc(sc.colo || "")} · ${ago(sc.scanned_at)}</span></h3>`;
    top += open.length
      ? open.map((r) => `<div class="row"><span class="pill down">open</span><span class="name">${r.port} · ${esc(pnames[r.port] || "unknown service")}</span></div>`
          + `<div class="hint" style="margin:-2px 0 6px 0">Answers outsiders as: ${esc(answersAs(r))}</div>`).join("")
      : `<p class="hint">Nothing answered on any of the ${sc.results.length} ports tried from outside. ${filt} were silently dropped
         (a firewall ignoring them) and ${closed} refused. Good.</p>`;
    top += `<button class="toggle" data-allports="1">${S.allPorts ? "Hide" : "Show"} all ${sc.results.length} ports</button>`;
    if (S.allPorts) top += sc.results.map((r) => `<div class="row"><span class="name">${r.port} · ${esc(pnames[r.port] || "")}</span>
      <span class="pill ${r.state === "open" ? "down" : r.state === "closed" ? "warn" : ""}">${r.state}</span></div>`).join("");
    if (sc.last_error) top += `<p class="hint">The latest run failed (${esc(sc.last_error)}); showing the previous result.</p>`;
    top += `<p class="hint">TCP only, ${sc.results.length} common ports in ${sc.batches || 1} batches, every ${sf.every.portscan_hours} hours, by the <code>homeview-scanner</code>
      Worker. It can only scan the address that calls it. Port 25 and UDP (most VPNs) can't be tested from Workers.</p>`;
  } else if (sc?.error) {
    top += `<h3>External scan</h3><p class="hint">Didn't run: ${esc(sc.error)}</p>`;
  } else {
    top += `<h3>External scan</h3><p class="hint">Not set up.</p>`;
  }
  top += `<h3>Seen by internet-wide scanners (Shodan)</h3>`;
  if (sh.error) top += `<div class="hint">Lookup failed: ${esc(sh.error)}</div>`;
  else if (sh.known === false) top += `<p class="hint">Shodan has no record of this address: none of the ports its scanners probe were seen open. Good.</p>`;
  else {
    top += `<dl class="kv"><dt>Open ports</dt><dd>${(sh.ports || []).join(", ") || "none"}</dd>
      ${sh.hostnames?.length ? `<dt>Hostnames</dt><dd>${sh.hostnames.map(esc).join(", ")}</dd>` : ""}
      ${sh.cpes?.length ? `<dt>Software</dt><dd>${sh.cpes.map(esc).join("<br>")}</dd>` : ""}
      ${sh.tags?.length ? `<dt>Tags</dt><dd>${sh.tags.map(esc).join(", ")}</dd>` : ""}</dl>`;
    if (sh.vulns?.length) top += `<h3>Reported vulnerabilities <span class="hint">inferred from software versions</span></h3>`
      + (sh.intel || sh.vulns.map((v) => ({ cve: v }))).map((i) => `<div class="row"><span class="name">${cveTag(i)}</span></div>`).join("");
  }
  top += `<h3>Names pointing here</h3>` + (names.length ? names.map((n) => `<div class="row" data-shost="${esc(n)}" style="cursor:pointer"><span class="name">${esc(n)}</span></div>`).join("") : `<div class="hint">None in the inventory.</div>`);
  if (ip) top += `<h3>Look it up yourself</h3><div class="links">
    <a class="lnk" href="https://www.shodan.io/host/${esc(ip)}" target="_blank" rel="noopener noreferrer">Shodan <span class="arr">↗</span></a>
    <a class="lnk" href="https://search.censys.io/hosts/${esc(ip)}" target="_blank" rel="noopener noreferrer">Censys <span class="arr">↗</span></a></div>`;
  return { top, chartKey: "__ip" };
}
