// homeview-scanner: an outside-in TCP port check, run from Cloudflare's network.
// It only ever scans the public IP of whoever calls it (CF-Connecting-IP); there is no target parameter, so it
// can't be pointed at anyone else. Calls must carry the shared secret (SCAN_KEY) in X-Scan-Key.
//
// Batched on purpose: the free plan allows only 6 open connections per request, and a port the firewall silently
// drops keeps its connection slot busy even after close(). Scan everything in one request and every probe after the
// first six dropped ports times out *queued inside Cloudflare*, never sent: "all filtered" while ports are open.
// So each request scans one small batch, all at once (BATCH <= 4, so 2 slots stay free for
// the banner grab), and the caller asks for batch 0..batches-1: GET /scan?batch=N.
import { connect } from "cloudflare:sockets";

// Commonly exposed TCP ports; deploy_scanner.py replaces them with layout.json's surface.scan_ports (the PORTS
// binding) if that's set. Port 25 is blocked for Workers outbound, so mail isn't covered. UDP can't be tested.
const DEFAULT_PORTS = [21, 22, 23, 53, 80, 81, 110, 135, 139, 143, 443, 445, 465, 587, 993, 995, 1194, 1433, 1723, 1883,
  2222, 2375, 3000, 3306, 3389, 4443, 5000, 5001, 5003, 5432, 5900, 6379, 6690, 7547, 8000, 8006, 8080, 8081, 8123,
  8443, 8888, 9000, 9090, 9100, 9443, 10000, 10443, 32400, 51413];
const BATCH = 4;
const TIMEOUT_MS = 4000;
const BANNER_MS = 2500;
const TLS_PORTS = new Set([443, 465, 993, 995, 4443, 5001, 5003, 8006, 8443, 9443, 10000, 10443, 32400]);

const sleep = (ms, v) => new Promise((r) => setTimeout(() => r(v), ms));
const clean = (s) => s.replace(/[^\x20-\x7e\n]/g, ".").slice(0, 600);

// One reader per socket for its whole life: a read that outlives a timeout stays pending and is picked up by the
// next readSome (releasing the lock with a read in flight fails, which silently broke the HTTP probe).
function reader(sock) {
  const r = sock.readable.getReader();
  return { r, pending: null, dec: new TextDecoder("latin1") };
}

async function readSome(rd, ms) {             // whatever the server sends within ms (up to ~4 KB)
  let out = "";
  const deadline = Date.now() + ms;
  try {
    while (out.length < 4096) {
      const left = deadline - Date.now();
      if (left <= 0) break;
      rd.pending = rd.pending || rd.r.read();
      const res = await Promise.race([rd.pending, sleep(left, null)]);
      if (!res) break;                           // timed out; the read stays pending for next time
      rd.pending = null;
      if (res.done) break;
      out += rd.dec.decode(res.value, { stream: true });
    }
  } catch (e) { rd.pending = null; /* reset by peer: keep what we have */ }
  return out;
}

const isTlsAlert = (raw) => raw.length >= 2 && raw.charCodeAt(0) === 0x15 && raw.charCodeAt(1) === 0x03;

function parseHttp(raw) {
  const m = raw.match(/^HTTP\/[\d.]+ (\d{3})/);
  if (!m) return null;
  const head = raw.split("\r\n\r\n")[0];
  const hdr = (n) => (head.match(new RegExp(`^${n}:\\s*(.+)$`, "im")) || [])[1]?.trim().slice(0, 120) || null;
  const title = (raw.match(/<title[^>]*>([^<]{0,120})/i) || [])[1]?.trim() || null;
  return { status: +m[1], server: hdr("server"), location: hdr("location"), title,
           plex: /x-plex-protocol/i.test(head) || null };
}

async function httpOver(sock, rd, ip) {
  const w = sock.writable.getWriter();
  await w.write(new TextEncoder().encode(`GET / HTTP/1.1\r\nHost: ${ip}\r\nUser-Agent: homeview-scanner\r\nConnection: close\r\n\r\n`));
  w.releaseLock();
  return readSome(rd, BANNER_MS);
}

// What does an outsider learn from an open port? A server-first banner (SSH, FTP...), else a plain HTTP reply
// (a TLS-only port answers that with a TLS alert), else (TLS ports) an HTTPS reply over one more connection.
async function identify(ip, port, sock) {
  const out = {};
  const rd = reader(sock);
  let raw = await readSome(rd, 1200);
  if (raw) out.banner = clean(raw.split("\n")[0]);
  else {
    try { raw = await httpOver(sock, rd, ip); } catch (e) { raw = ""; out.http_error = String(e).slice(0, 100); }
    const h = parseHttp(raw);
    if (h) out.http = h;
    else if (isTlsAlert(raw)) out.tls = true;
    else if (raw) out.banner = clean(raw.split("\n")[0]);
  }
  if (TLS_PORTS.has(port) && !out.banner && !(out.http && out.http.status < 400)) {
    let t;
    try {
      t = connect({ hostname: ip, port }, { secureTransport: "on" });
      await Promise.race([t.opened, sleep(TIMEOUT_MS).then(() => { throw new Error("TLS timeout"); })]);
      const h = parseHttp(await httpOver(t, reader(t), ip));
      out.tls = true;
      if (h) out.https = h;
    } catch (e) {
      out.tls_error = String(e).slice(0, 140);    // e.g. a self-signed certificate: still tells us TLS answered
    } finally { try { t && t.close(); } catch (e) {} }
  }
  return out;
}

async function probe(ip, port) {
  const t0 = Date.now();
  let sock;
  try {
    sock = connect({ hostname: ip, port });
    const state = await Promise.race([sock.opened.then(() => "open"), sleep(TIMEOUT_MS, "filtered")]);
    const res = { port, state, ms: Date.now() - t0 };
    if (state === "open") Object.assign(res, await identify(ip, port, sock));
    return res;
  } catch (e) {
    return { port, state: "closed", ms: Date.now() - t0 };                 // actively refused
  } finally {
    try { sock && sock.close(); } catch (e) { /* already gone */ }
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname !== "/scan") return new Response("not found", { status: 404 });
    if (!env.SCAN_KEY || req.headers.get("x-scan-key") !== env.SCAN_KEY) return new Response("forbidden", { status: 403 });
    const ip = req.headers.get("cf-connecting-ip");
    if (!ip) return Response.json({ error: "no caller IP" }, { status: 400 });
    const custom = (env.PORTS || "").split(",").map(Number).filter((p) => Number.isInteger(p) && p > 0 && p < 65536);
    const PORTS = custom.length ? custom : DEFAULT_PORTS;
    const batches = Math.ceil(PORTS.length / BATCH);
    const n = Number.parseInt(url.searchParams.get("batch") ?? "0", 10);
    if (!(n >= 0 && n < batches)) return Response.json({ error: "bad batch", batches }, { status: 400 });
    const started = Date.now();
    const results = await Promise.all(PORTS.slice(n * BATCH, n * BATCH + BATCH).map((p) => probe(ip, p)));
    return Response.json({
      ip, family: ip.includes(":") ? "ipv6" : "ipv4", scanned_at: new Date().toISOString(), batch: n, batches,
      colo: req.cf && req.cf.colo, took_ms: Date.now() - started, ports: PORTS.length, results,
    }, { headers: { "cache-control": "no-store" } });
  },
};
