// Sign in with Secure Net: pieces shared by browsers and servers (draft SNIP-0012 section 2.3,
// feature cvp.signin version 1). No storage, no network, no dependencies.
// Experimental: not independently security reviewed.

export const SIGN_IN_KIND = "auth.sign-in";
export const CHALLENGE_TTL_MS = 10 * 60 * 1000;
export const DEFAULT_RETURN_PATH = "/secure-net/return";
export const PRE_SESSION_COOKIE = "__Host-secure-net-signin";

const LABEL = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
const HOST_RE = new RegExp(`^${LABEL}(\\.${LABEL})+$`);
const NAME_RE = /^[a-z0-9_]([a-z0-9_.-]{0,62}[a-z0-9_])?$/;
const NONCE_RE = /^[A-Za-z0-9_-]{43}$/;
const PATH_RE = /^\/[A-Za-z0-9/_.-]{0,200}$/;

export class SignInError extends Error {
  constructor(code, message, status = 400) { super(message); this.name = "SignInError"; this.code = code; this.status = status; }
}

/**
 * A home host: a lower-case DNS name of two or more labels, with no port and no IP address. URL
 * parsers treat a host whose last label starts with a digit as IPv4 (including hex forms such as
 * 0x7f.0x1), and no public top-level domain starts with one, so those are refused.
 */
export const hostOk = (h) => typeof h === "string" && h.length <= 253 && HOST_RE.test(h) && !/^[0-9]/.test(h.slice(h.lastIndexOf(".") + 1));
export const nonceOk = (n) => typeof n === "string" && NONCE_RE.test(n);
export const pathOk = (p) => typeof p === "string" && PATH_RE.test(p);

export function b64url(bytes) {
  let s = "";
  for (const x of bytes) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function fromB64url(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) throw new SignInError("BAD_INPUT", "Not base64url");
  return Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), (c) => c.charCodeAt(0));
}
/** 32 random bytes, base64url: a challenge or a pre-session cookie value. */
export const randomToken = () => b64url(crypto.getRandomValues(new Uint8Array(32)));

/** "name@home" (an optional leading @, any case) to { name, host, handle }. */
export function parseHandle(input) {
  const t = String(input ?? "").trim().toLowerCase().replace(/^@/, "");
  const at = t.lastIndexOf("@");
  if (at < 1 || t.length > 300) throw new SignInError("BAD_INPUT", "Enter your identity as name@site, for example alex@chat.example.org.");
  const name = t.slice(0, at), host = t.slice(at + 1);
  if (!NAME_RE.test(name)) throw new SignInError("BAD_INPUT", "That name isn't a valid Secure Net name.");
  if (!hostOk(host)) throw new SignInError("BAD_INPUT", "That site address isn't valid. Use the domain name only, without https:// or a port.");
  return { name, host, handle: `${name}@${host}` };
}

/** An https origin with nothing after it: what a relying site's audience must be. */
export function originOk(o) {
  if (typeof o !== "string" || o.length > 300) return false;
  try { const u = new URL(o); return u.protocol === "https:" && u.origin === o && hostOk(u.hostname); } catch { return false; }
}

/** The home site's sign-in page address. Parameters go in the fragment, which browsers don't send to servers. */
export function homeSignInUrl(host, signInPath, { audience, nonce, returnUrl }) {
  if (!hostOk(host) || !pathOk(signInPath)) throw new SignInError("BAD_HOME", "The home site's sign-in page address isn't usable.", 502);
  return `https://${host}${signInPath}#${new URLSearchParams({ audience, nonce, return: returnUrl })}`;
}

/** Home side: read what a relying site asked for from location.hash. Throws if anything is off. */
export function parseSignInRequest(hash) {
  const p = new URLSearchParams(String(hash || "").replace(/^#/, ""));
  const audience = p.get("audience"), nonce = p.get("nonce"), returnUrl = p.get("return");
  if (!originOk(audience)) throw new SignInError("BAD_REQUEST", "The site asking you to sign in didn't give a valid https address.");
  if (!nonceOk(nonce)) throw new SignInError("BAD_REQUEST", "The sign-in request is incomplete. Start again from the other site.");
  let r;
  try { r = new URL(returnUrl); } catch { throw new SignInError("BAD_REQUEST", "The sign-in request has no valid return address."); }
  // The answer may only go back to the exact site it was made for.
  if (r.origin !== audience || r.hash || returnUrl.length > 500) throw new SignInError("BAD_REQUEST", "The return address doesn't belong to the site asking you to sign in, so nothing was signed.");
  return { audience, nonce, returnUrl: r.toString(), site: r.hostname };
}

/** The signed record travels back in the return address fragment as base64url JSON. */
export const encodeRecord = (record) => b64url(new TextEncoder().encode(JSON.stringify(record)));
export function decodeRecord(text) {
  if (typeof text !== "string" || text.length < 10 || text.length > 60000) throw new SignInError("BAD_INPUT", "The sign-in answer is missing or too large.");
  try { return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromB64url(text))); }
  catch { throw new SignInError("BAD_INPUT", "The sign-in answer is damaged."); }
}

/** A site policy's signIn rule (draft SNIP-0012 section 2.2) for one home host. block wins. */
export function homeAllowed(policy, host) {
  if ((policy?.block || []).includes(host)) return false;
  const s = policy?.signIn || { homes: "any" };
  return s.homes === "any" || (s.homes === "listed" && (s.listed || []).includes(host));
}

/** Call the Secure Net reference implementation's JSON API (the WebAssembly package). */
export function ask(secureNet, req) {
  const out = JSON.parse(secureNet.call(JSON.stringify(req)));
  if (out.error) throw new SignInError(out.error.code, out.error.message, out.error.code === "BAD_INPUT" ? 400 : 401);
  return out.ok;
}
