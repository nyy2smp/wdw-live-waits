// WDW Wait Times — alert checker (Cloudflare Worker)
// Runs every minute, compares live waits to your alert list and sends push notifications.
// Needs one KV namespace bound as ALERTS and a cron trigger. It makes its own push keys on first run,
// so there are no secrets to paste anywhere.

const APP_ORIGIN = "https://nyy2smp.github.io";
const APP_URL = APP_ORIGIN + "/wdw-live-waits/";
const API = "https://api.themeparks.wiki/v1";
const MAX_ALERTS = 40, MAX_SUBS = 10;

// ---------- small helpers ----------
const te = new TextEncoder();
const enc = s => te.encode(s);
const concat = (...parts) => { const a = parts.map(p => p instanceof Uint8Array ? p : new Uint8Array(p)); const out = new Uint8Array(a.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of a) { out.set(p, o); o += p.length; } return out; };
const b64u = bytes => { let s = ""; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const b64uDec = str => { const s = atob(str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4)); return Uint8Array.from(s, c => c.charCodeAt(0)); };
const hash = async s => b64u(await crypto.subtle.digest("SHA-256", enc(s))).slice(0, 16);
async function hmac(key, data){
  const k = await crypto.subtle.importKey("raw", key, {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}
const kvGet = async (env, k, d) => (await env.ALERTS.get(k, "json")) ?? d;
const kvPut = (env, k, v) => env.ALERTS.put(k, JSON.stringify(v));

// ---------- push keys (made once, kept in KV) ----------
async function vapid(env){
  let v = await kvGet(env, "vapid", null);
  if (!v) {
    const kp = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, true, ["sign", "verify"]);
    v = { publicKey: b64u(await crypto.subtle.exportKey("raw", kp.publicKey)), privateJwk: await crypto.subtle.exportKey("jwk", kp.privateKey) };
    await kvPut(env, "vapid", v);
  }
  return v;
}
async function vapidAuth(v, endpoint){
  const header = b64u(enc(JSON.stringify({typ: "JWT", alg: "ES256"})));
  const claims = b64u(enc(JSON.stringify({aud: new URL(endpoint).origin, exp: Math.floor(Date.now()/1000) + 12*3600, sub: APP_URL})));
  const key = await crypto.subtle.importKey("jwk", v.privateJwk, {name: "ECDSA", namedCurve: "P-256"}, false, ["sign"]);
  const sig = await crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"}, key, enc(header + "." + claims));
  return `vapid t=${header}.${claims}.${b64u(sig)}, k=${v.publicKey}`;
}

// ---------- push payload encryption (RFC 8291, aes128gcm) ----------
async function encryptPayload(sub, payload){
  const uaPub = b64uDec(sub.keys.p256dh), auth = b64uDec(sub.keys.auth);
  const as = await crypto.subtle.generateKey({name: "ECDH", namedCurve: "P-256"}, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", as.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, {name: "ECDH", namedCurve: "P-256"}, false, []);
  const secret = new Uint8Array(await crypto.subtle.deriveBits({name: "ECDH", public: uaKey}, as.privateKey, 256));
  const ikm = await hmac(await hmac(auth, secret), concat(enc("WebPush: info\0"), uaPub, asPub, [1]));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, concat(enc("Content-Encoding: aes128gcm\0"), [1]))).slice(0, 16);
  const nonce = (await hmac(prk, concat(enc("Content-Encoding: nonce\0"), [1]))).slice(0, 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({name: "AES-GCM", iv: nonce}, key, concat(enc(payload), [2])));
  return concat(salt, [0, 0, 16, 0], [65], asPub, ct);
}
async function sendPush(env, sub, msg){
  const v = await vapid(env);
  const r = await fetch(sub.endpoint, { method: "POST", body: await encryptPayload(sub, JSON.stringify(msg)),
    headers: { Authorization: await vapidAuth(v, sub.endpoint), "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: "900", Urgency: "high" } });
  return r.status;
}
async function pushAll(env, msgs, only){
  let subs = await kvGet(env, "subs", []);
  const targets = only ? subs.filter(s => s.id === only) : subs;
  const dead = new Set(), results = [];
  for (const m of msgs) for (const s of targets) {
    try { const st = await sendPush(env, s, m); results.push({to: s.name, status: st}); if (st === 404 || st === 410) dead.add(s.id); }
    catch (e) { results.push({to: s.name, error: String(e)}); }
  }
  if (dead.size) await kvPut(env, "subs", subs.filter(s => !dead.has(s.id)));
  return results;
}

// ---------- the every-minute check ----------
async function check(env){
  const alerts = await kvGet(env, "alerts", []);
  if (!alerts.length) return {checked: 0};
  const live = {};
  for (const pid of [...new Set(alerts.map(a => a.parkId))]) {
    try {
      const d = await (await fetch(`${API}/entity/${pid}/live`, {headers: {"User-Agent": "wdw-wait-times-alerts"}})).json();
      for (const x of d.liveData || []) live[x.id] = {status: x.status, w: x.queue?.STANDBY?.waitTime ?? null};
    } catch (e) { /* try again next minute */ }
  }
  const state = await kvGet(env, "state", {s: {}, on: {}});
  let changed = false; const fires = [];
  for (const a of alerts) {
    const r = live[a.rideId]; if (!r) continue;
    if (a.type === "under") {
      const cond = r.status === "OPERATING" && typeof r.w === "number" && r.w <= a.minutes;
      if (cond && !state.on[a.id]) fires.push({title: `${a.rideName}: ${r.w} min`, body: `Under your ${a.minutes}-minute alert · ${a.parkName}`, tag: a.id, url: APP_URL});
      if (!!state.on[a.id] !== cond) { state.on[a.id] = cond; changed = true; }
    } else if (a.type === "reopen") {
      if (state.s[a.rideId] === "DOWN" && r.status === "OPERATING")
        fires.push({title: `${a.rideName} just reopened`, body: `${typeof r.w === "number" ? r.w + " min wait right now" : "Back up and running"} · ${a.parkName}`, tag: a.id, url: APP_URL});
    }
  }
  for (const id of new Set(alerts.map(a => a.rideId))) if (live[id] && state.s[id] !== live[id].status) { state.s[id] = live[id].status; changed = true; }
  if (changed) await kvPut(env, "state", state);
  if (fires.length) {
    await pushAll(env, fires);
    const log = await kvGet(env, "log", []);
    await kvPut(env, "log", [...fires.map(f => ({t: Date.now(), title: f.title, body: f.body})), ...log].slice(0, 20));
  }
  return {checked: alerts.length, fired: fires.length};
}

// ---------- API for the app ----------
const cors = req => ({ "Access-Control-Allow-Origin": APP_ORIGIN, "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS", "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Max-Age": "86400", Vary: "Origin" });
const json = (req, data, status = 200) => new Response(JSON.stringify(data), {status, headers: {"Content-Type": "application/json", ...cors(req)}});
const clean = (s, n) => String(s ?? "").replace(/[\u0000-\u001f<>]/g, "").slice(0, n);

async function handle(req, env){
  const url = new URL(req.url), path = url.pathname.replace(/\/+$/, "");
  if (req.method === "OPTIONS") return new Response(null, {status: 204, headers: cors(req)});
  if (req.method === "POST" && req.headers.get("Origin") !== APP_ORIGIN) return json(req, {error: "Not allowed"}, 403);
  const body = req.method === "POST" ? await req.json().catch(() => ({})) : {};

  if (path === "" || path === "/") {
    const [alerts, subs] = await Promise.all([kvGet(env, "alerts", []), kvGet(env, "subs", [])]);
    return new Response(`WDW Wait Times alert checker is running.\n${alerts.length} alert(s), ${subs.length} phone(s) connected.\n`, {headers: {"Content-Type": "text/plain"}});
  }
  if (path === "/api/vapid") return json(req, {publicKey: (await vapid(env)).publicKey});
  if (path === "/api/alerts" && req.method === "GET") {
    const [alerts, subs, log] = await Promise.all([kvGet(env, "alerts", []), kvGet(env, "subs", []), kvGet(env, "log", [])]);
    return json(req, {alerts, phones: subs.map(s => ({id: s.id, name: s.name})), log});
  }
  if (path === "/api/subscribe" && req.method === "POST") {
    const s = body.subscription;
    if (!s?.endpoint?.startsWith("https://") || !s.keys?.p256dh || !s.keys?.auth) return json(req, {error: "Bad subscription"}, 400);
    const id = await hash(s.endpoint);
    const subs = (await kvGet(env, "subs", [])).filter(x => x.id !== id);
    subs.unshift({id, endpoint: s.endpoint, keys: {p256dh: s.keys.p256dh, auth: s.keys.auth}, name: clean(body.name, 30) || "Phone", added: Date.now()});
    await kvPut(env, "subs", subs.slice(0, MAX_SUBS));
    return json(req, {ok: true, id});
  }
  if (path === "/api/unsubscribe" && req.method === "POST") {
    const id = await hash(String(body.endpoint || ""));
    await kvPut(env, "subs", (await kvGet(env, "subs", [])).filter(x => x.id !== id));
    return json(req, {ok: true});
  }
  if (path === "/api/alerts" && req.method === "POST") {
    const a = { id: crypto.randomUUID().slice(0, 8), rideId: clean(body.rideId, 64), rideName: clean(body.rideName, 80), parkId: clean(body.parkId, 64), parkName: clean(body.parkName, 40),
      type: body.type === "reopen" ? "reopen" : "under", minutes: Math.max(5, Math.min(180, Math.round(+body.minutes || 30))), added: Date.now() };
    if (!/^[\w-]{8,64}$/.test(a.rideId) || !/^[\w-]{8,64}$/.test(a.parkId) || !a.rideName) return json(req, {error: "Bad alert"}, 400);
    const alerts = await kvGet(env, "alerts", []);
    if (alerts.length >= MAX_ALERTS) return json(req, {error: "Too many alerts"}, 400);
    alerts.push(a); await kvPut(env, "alerts", alerts);
    return json(req, {ok: true, alert: a});
  }
  if (path === "/api/alerts/delete" && req.method === "POST") {
    await kvPut(env, "alerts", (await kvGet(env, "alerts", [])).filter(a => a.id !== body.id));
    return json(req, {ok: true});
  }
  if (path === "/api/test" && req.method === "POST") {
    const only = body.endpoint ? await hash(String(body.endpoint)) : null;
    const results = await pushAll(env, [{title: "WDW Wait Times", body: "Test alert: notifications are working on this phone.", tag: "test", url: APP_URL}], only);
    return json(req, {ok: true, results});
  }
  if (path === "/api/check" && req.method === "POST") return json(req, await check(env));
  return json(req, {error: "Not found"}, 404);
}

export default {
  async fetch(req, env){ try { return await handle(req, env); } catch (e) { return json(req, {error: "Server error"}, 500); } },
  async scheduled(event, env, ctx){ ctx.waitUntil(check(env)); }
};
