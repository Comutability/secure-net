// Sign in with Secure Net, for the site people sign in TO (the relying site).
// Draft SNIP-0012 section 2.3. Server side; runs anywhere with fetch and Web Crypto
// (Node.js 20 or later, Deno, Cloudflare Workers). Experimental: not independently security reviewed.
//
// What it does: finds the person's home site, checks their identity with the Secure Net reference
// code, issues a one-time challenge bound to their browser, and on return checks the signed answer
// against everything it pinned. What it leaves to you: creating your own account and session for
// the identity it returns, keyed by `actorId`.
import {
  CHALLENGE_TTL_MS, DEFAULT_RETURN_PATH, PRE_SESSION_COOKIE, SignInError,
  ask, decodeRecord, homeAllowed, homeSignInUrl, nonceOk, originOk, parseHandle, pathOk, randomToken,
} from "./shared.js";

const MAX_DOC = 64 * 1024, TIMEOUT_MS = 8000;
const enc = new TextEncoder();
const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));

// Read at most MAX_DOC bytes (after any decompression), stopping as soon as the limit is passed,
// so a hostile home site can't make this server buffer a huge body.
async function readCapped(res) {
  const tooLarge = () => new SignInError("TOO_LARGE", "The home site sent more data than allowed.", 502);
  if (Number(res.headers.get("content-length")) > MAX_DOC) { await res.body?.cancel(); throw tooLarge(); }
  if (!res.body) return "";
  const reader = res.body.getReader(), parts = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_DOC) { await reader.cancel(); throw tooLarge(); }
    parts.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const p of parts) { all.set(p, at); at += p.byteLength; }
  return new TextDecoder().decode(all);
}

/**
 * @param {object} o
 * @param {string} o.origin       Your site's https origin, exactly, e.g. "https://cards.example". The audience.
 * @param {{call(json: string): string}} o.secureNet  The loaded Secure Net WebAssembly package.
 * @param {object} o.store        Where challenges live: { save(row), take(nonce, browserHash) } (see memory-store.js).
 * @param {object} [o.policy]     Your site policy (SNIP-0012 section 2.2); only `signIn` and `block` are used here.
 * @param {string} [o.returnPath] The path of your return page. Default "/secure-net/return".
 * @param {Function} [o.fetch]    For tests. Defaults to the global fetch.
 * @param {Function} [o.now]      For tests. Defaults to Date.now.
 */
export function createRelyingSite({ origin, secureNet, store, policy = { signIn: { homes: "any" } }, returnPath = DEFAULT_RETURN_PATH, fetch = globalThis.fetch, now = Date.now } = {}) {
  if (!originOk(origin)) throw new SignInError("CONFIG", "origin must be your site's https origin, e.g. https://cards.example");
  if (!secureNet?.call) throw new SignInError("CONFIG", "secureNet must be the loaded Secure Net WebAssembly package");
  if (typeof store?.save !== "function" || typeof store?.take !== "function") throw new SignInError("CONFIG", "store needs save(row) and take(nonce, browserHash)");
  if (!pathOk(returnPath)) throw new SignInError("CONFIG", "returnPath must be a path on your site");
  const host = new URL(origin).hostname;

  async function getJson(url) {
    let res;
    try { res = await fetch(url, { redirect: "error", headers: { accept: "application/json" }, signal: AbortSignal.timeout(TIMEOUT_MS) }); }
    catch { throw new SignInError("UNREACHABLE", "The home site could not be reached. It may be offline.", 502); }
    if (res.status === 404) { await res.body?.cancel(); return null; }
    if (!res.ok) { await res.body?.cancel(); throw new SignInError("UNREACHABLE", `The home site answered with an error (${res.status}).`, 502); }
    const text = await readCapped(res);
    try { return JSON.parse(text); } catch { throw new SignInError("BAD_HOME", "The home site didn't send a Secure Net record.", 502); }
  }

  // The home's site document must say it's a Secure Net site that offers cvp.signin version 1.
  async function homeSite(home) {
    const doc = await getJson(`https://${home}/.well-known/commonveil`);
    if (!doc || doc.protocol !== "secure-net" || doc.host !== home) throw new SignInError("NOT_SECURE_NET", "That site doesn't run Secure Net, or doesn't describe itself correctly.", 404);
    const signIn = doc.endpoints?.signIn, actorPath = doc.endpoints?.actor ?? "/.well-known/commonveil/actor";
    if (doc.features?.["cvp.signin"] !== 1 || !pathOk(signIn)) throw new SignInError("NO_SIGN_IN", "That site doesn't offer signing in to other sites yet.", 404);
    if (!pathOk(actorPath)) throw new SignInError("BAD_HOME", "That site's identity address isn't usable.", 502);
    return { signIn, actorPath };
  }

  // Fetch the actor from its home only (CVP-017 discovery) and verify it with the reference code.
  async function homeActor(home, actorPath, query, expect) {
    const record = await getJson(`https://${home}${actorPath}?${new URLSearchParams(query)}`);
    if (!record) throw new SignInError("NOT_FOUND", "The home site has no findable identity with that name. It needs to be made findable there first.", 404);
    let body;
    try { body = ask(secureNet, { op: "social.verifyActor", record, ...(expect.handle ? { handle: expect.handle } : {}) }); }
    catch (e) { throw new SignInError("BAD_IDENTITY", `The identity record didn't verify: ${e.message}`, 422); }
    if (body.handle.split("@")[1] !== home || (expect.id && body.id !== expect.id)) throw new SignInError("BAD_IDENTITY", "The home site sent a different identity from the one asked for.", 422);
    return { record, body };
  }

  return {
    /**
     * Steps 1 to 4. Call from your POST /secure-net/start handler (same-origin requests only).
     * Set `cookie` on the response, then send the browser to `redirect` with no Referer.
     */
    async start(handleInput) {
      const { host: home, handle } = parseHandle(handleInput);
      if (home === host) throw new SignInError("SAME_SITE", "That identity's home is this site. Sign in here directly.");
      if (!homeAllowed(policy, home)) throw new SignInError("POLICY", "This site doesn't accept sign-ins from that site.", 403);
      const site = await homeSite(home);
      const { body } = await homeActor(home, site.actorPath, { handle }, { handle });
      const nonce = randomToken(), browserToken = randomToken(), t = now();
      await store.save({ nonce, browserHash: await sha256(browserToken), actorId: body.id, seq: body.seq, handle: body.handle, home, expiresAt: t + CHALLENGE_TTL_MS });
      return {
        redirect: homeSignInUrl(home, site.signIn, { audience: origin, nonce, returnUrl: origin + returnPath }),
        cookie: { name: PRE_SESSION_COOKIE, value: browserToken, options: { httpOnly: true, secure: true, sameSite: "Lax", path: "/", maxAge: CHALLENGE_TTL_MS / 1000 } },
        actorId: body.id, handle: body.handle,
      };
    },

    /**
     * Step 7. Call from your POST /secure-net/complete handler with the `record` your return page
     * posted (the base64url text from the fragment) and the pre-session cookie's value. Clear that
     * cookie whatever happens. On success, sign the person in as `handle`, keyed by `actorId`.
     */
    async complete({ record, browserToken }) {
      if (!nonceOk(browserToken)) throw new SignInError("NO_BROWSER", "This sign-in didn't start in this browser, or it has expired. Start again.", 401);
      const rec = typeof record === "string" ? decodeRecord(record) : record;
      const challenge = rec?.body?.challenge;
      if (!nonceOk(challenge)) throw new SignInError("BAD_INPUT", "The sign-in answer isn't valid.");
      // Single use: take() must remove or mark the row in the same step, so a second attempt finds nothing.
      const row = await store.take(challenge, await sha256(browserToken));
      if (!row || row.expiresAt < now()) throw new SignInError("EXPIRED", "This sign-in has expired or was already used. Start again.", 401);
      // The policy is checked again: blocking a home also stops sign-ins it had already started.
      if (!homeAllowed(policy, row.home)) throw new SignInError("POLICY", "This site doesn't accept sign-ins from that site.", 403);
      const site = await homeSite(row.home);
      // Fetched again now: a device removed since the start can't complete a sign-in.
      const { record: actorRecord } = await homeActor(row.home, site.actorPath, { id: row.actorId }, { id: row.actorId });
      const ok = ask(secureNet, { op: "social.verifySignIn", record: rec, actorRecord, actorId: row.actorId, audience: origin, challenge: row.nonce, minSeq: row.seq, now: now() });
      // And once more after the network waits, in case the home was blocked meanwhile.
      if (!homeAllowed(policy, row.home)) throw new SignInError("POLICY", "This site doesn't accept sign-ins from that site.", 403);
      return { actorId: ok.actor, handle: ok.handle, home: row.home, device: ok.device, seq: ok.seq };
    },
  };
}

/** Serialise a cookie from start() for a Set-Cookie header, for servers without a cookie helper. */
export function setCookieHeader({ name, value, options }) {
  const parts = [`${name}=${value}`, `Path=${options.path}`, `Max-Age=${options.maxAge}`, `SameSite=${options.sameSite}`];
  if (options.secure) parts.push("Secure");
  if (options.httpOnly) parts.push("HttpOnly");
  return parts.join("; ");
}
export const clearCookieHeader = (name = PRE_SESSION_COOKIE) => `${name}=; Path=/; Max-Age=0; SameSite=Lax; Secure; HttpOnly`;

/** Read one cookie from a Cookie header. */
export function readCookie(header, name = PRE_SESSION_COOKIE) {
  for (const part of String(header || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

/** True only for a same-origin browser request: use on both POST endpoints against cross-site forgery. */
export const sameOrigin = (originHeader, origin) => originHeader === origin;
