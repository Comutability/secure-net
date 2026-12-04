// A complete relying site in one file, with no framework: Node.js 20+, run from the repository root
// after `npm run build`:
//
//   SITE_ORIGIN=https://your-public-name.example node signin/example/relying-site.mjs
//
// The origin must be https and must be how browsers reach this server (for example through a
// tunnel or reverse proxy that serves https and forwards to port 8787). Sessions and challenges are
// kept in memory, so restarting signs everyone out: use your database in a real site.
// Behind a reverse proxy you trust, set TRUST_PROXY=1 so rate limits use the client address it
// reports (the last X-Forwarded-For entry) rather than the proxy's own.
import http from "node:http";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { createRelyingSite, setCookieHeader, clearCookieHeader, readCookie, sameOrigin } from "../relying.js";
import { memoryStore } from "../memory-store.js";
import { randomToken } from "../shared.js";

const origin = process.env.SITE_ORIGIN;
const secureNet = createRequire(import.meta.url)("../../pkg/node/secure_net_wasm.js");
const site = createRelyingSite({ origin, secureNet, store: memoryStore() });
const SESSION_MS = 14 * 24 * 3600 * 1000;
const sessions = new Map(); // session cookie -> { actorId, handle, expiresAt }. Key your accounts by actorId.
function session(token) {
  const s = token && sessions.get(token);
  if (s && s.expiresAt > Date.now()) return s;
  if (s) sessions.delete(token);
  return null;
}
function addSession(who) {
  for (const [t, s] of sessions) if (s.expiresAt <= Date.now()) sessions.delete(t);
  const token = randomToken();
  sessions.set(token, { ...who, expiresAt: Date.now() + SESSION_MS });
  return token;
}
const clientAddress = (req) => (process.env.TRUST_PROXY === "1" && String(req.headers["x-forwarded-for"] || "").split(",").pop().trim()) || req.socket.remoteAddress;
// start fetches from other sites: limit it per address (20 an hour) and in total (2,000 an hour).
const starts = new Map();
function allowStart(address) {
  const hour = Math.floor(Date.now() / 3600000), key = `${hour}|${address}`, total = `${hour}|*`;
  for (const k of starts.keys()) if (!k.startsWith(`${hour}|`)) starts.delete(k);
  if ((starts.get(key) || 0) >= 20 || (starts.get(total) || 0) >= 2000) return false;
  starts.set(key, (starts.get(key) || 0) + 1); starts.set(total, (starts.get(total) || 0) + 1);
  return true;
}

const page = (body) => `<!doctype html><html lang="en-GB"><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Example site</title><body>${body}</body></html>`;
const send = (res, status, body, headers = {}) => { res.writeHead(status, { "content-type": "text/html; charset=utf-8", "x-content-type-options": "nosniff", ...headers }); res.end(body); };
const json = (res, status, data, headers = {}) => send(res, status, JSON.stringify(data), { "content-type": "application/json", "cache-control": "no-store", ...headers });
async function body(req) { let s = ""; for await (const c of req) { s += c; if (s.length > 70000) throw new Error("too large"); } return JSON.parse(s || "{}"); }

http.createServer(async (req, res) => {
  const url = new URL(req.url, origin);
  try {
    if (req.method === "GET" && url.pathname === "/") {
      const me = session(readCookie(req.headers.cookie, "session"));
      return send(res, 200, page(me ? `<p>Signed in as ${me.handle.replace(/[<>&"]/g, "")}</p>` : `<div id="signin"></div><script type="module">import { mountSignInButton } from "/signin/button.js"; mountSignInButton(document.getElementById("signin"));</script>`));
    }
    if (req.method === "GET" && url.pathname === "/signin/button.js") return send(res, 200, await readFile(new URL("../button.js", import.meta.url)), { "content-type": "text/javascript" });
    if (req.method === "GET" && url.pathname === "/secure-net/return") {
      return send(res, 200, page(`<p id="msg">Checking your sign-in…</p><script type="module">import { finishSignIn } from "/signin/button.js"; finishSignIn().then(() => location.replace("/")).catch((e) => { document.getElementById("msg").textContent = e.message; });</script>`));
    }
    if (req.method === "POST" && (url.pathname === "/secure-net/start" || url.pathname === "/secure-net/complete")) {
      if (!sameOrigin(req.headers.origin, origin) || !String(req.headers["content-type"]).startsWith("application/json")) return json(res, 403, { message: "Same-origin JSON requests only." });
      const data = await body(req);
      if (url.pathname === "/secure-net/start") {
        if (!allowStart(clientAddress(req))) return json(res, 429, { message: "Too many sign-in attempts. Try again later." });
        const r = await site.start(data.handle);
        return json(res, 200, { redirect: r.redirect }, { "set-cookie": setCookieHeader(r.cookie) });
      }
      try {
        const who = await site.complete({ record: data.record, browserToken: readCookie(req.headers.cookie) });
        const token = addSession(who);
        return json(res, 200, { handle: who.handle }, { "set-cookie": [clearCookieHeader(), `session=${token}; Path=/; Max-Age=${SESSION_MS / 1000}; SameSite=Lax; Secure; HttpOnly`] });
      } catch (e) { e.clear = true; throw e; }
    }
    send(res, 404, page("Not found"));
  } catch (e) {
    json(res, e.status || 500, { message: e.status ? e.message : "Something went wrong." }, e.clear ? { "set-cookie": clearCookieHeader() } : {});
  }
}).listen(8787, () => console.log(`Listening on 8787 for ${origin}`));
