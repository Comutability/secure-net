// Sign in with Secure Net kit: the whole flow between a home site and a relying site, against the
// reference implementation, with the network replaced by an in-memory fake. Run after `npm run build`:
//   node --test signin/test/
import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { createRelyingSite, readCookie, setCookieHeader } from "../relying.js";
import { answerSignIn, returnAddress, siteDocumentAdditions } from "../home.js";
import { memoryStore } from "../memory-store.js";
import { SignInError, ask, decodeRecord, parseHandle, parseSignInRequest } from "../shared.js";

const secureNet = createRequire(import.meta.url)("../../pkg/node/secure_net_wasm.js");
const HOME = "chat.example.org", ORIGIN = "https://cards.example";

// A home site with one findable member, served through a fake fetch.
function homeSite() {
  const account = ask(secureNet, { op: "createAccount" });
  const device = ask(secureNet, { op: "createDevice" });
  const pub = (d) => ({ kid: d.kid, sign: d.sign.publicKey, dh: d.dh.pk });
  const publish = (devices, seq) => {
    const list = ask(secureNet, { op: "signDeviceList", account, devices: devices.map(pub), seq, now: Date.now() });
    return ask(secureNet, { op: "social.createActor", account, params: { handle: `alice@${HOME}`, devices: list, seq, now: Date.now(), discoverable: true } });
  };
  const home = { device, actor: publish([device], 1), publish, requests: [] };
  home.fetch = async (url, init) => {
    home.requests.push({ url, init });
    const u = new URL(url);
    const ok = (o) => new Response(JSON.stringify(o), { status: 200 });
    if (u.host !== HOME) return new Response("", { status: 404 });
    if (u.pathname === "/.well-known/commonveil") return ok({ protocol: "secure-net", host: HOME, ...siteDocumentAdditions(), endpoints: { actor: "/.well-known/commonveil/actor", signIn: "/secure-net/sign-in" } });
    if (u.pathname === "/.well-known/commonveil/actor") {
      const hit = u.searchParams.get("handle") === `alice@${HOME}` || u.searchParams.get("id") === home.actor.body.id;
      return hit ? ok(home.actor) : new Response("{}", { status: 404 });
    }
    return new Response("", { status: 404 });
  };
  return home;
}

function relying(home, extra = {}) {
  const store = memoryStore();
  return { store, site: createRelyingSite({ origin: ORIGIN, secureNet, store, fetch: home.fetch, ...extra }) };
}

// What the browser does between the two sites: follow the redirect, confirm, come back.
async function browserRoundTrip(home, started, device = home.device) {
  const request = parseSignInRequest(new URL(started.redirect).hash);
  const record = answerSignIn({ secureNet, device, actor: home.actor, request });
  return new URL(returnAddress(request, record)).hash.slice("#record=".length);
}

test("a person signs in to another site with their Secure Net identity", async () => {
  const home = homeSite(), { site, store } = relying(home);
  const started = await site.start("@Alice@Chat.Example.org");
  assert.match(started.redirect, /^https:\/\/chat\.example\.org\/secure-net\/sign-in#audience=https%3A%2F%2Fcards\.example&nonce=/);
  assert.match(setCookieHeader(started.cookie), /^__Host-secure-net-signin=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=600; SameSite=Lax; Secure; HttpOnly$/);
  const record = await browserRoundTrip(home, started);
  assert.equal(decodeRecord(record).sig.alg, "Ed25519+ML-DSA-65", "hybrid post-quantum signature");
  const who = await site.complete({ record, browserToken: started.cookie.value });
  assert.deepEqual({ actorId: who.actorId, handle: who.handle, home: who.home }, { actorId: home.actor.body.id, handle: `alice@${HOME}`, home: HOME });
  assert.equal(store.size(), 0, "challenge spent");
  // The home site was never told where the person signed in: it only served public records.
  for (const r of home.requests) assert.doesNotMatch(r.url, /cards\.example/);
  assert.ok(home.requests.every((r) => r.init.redirect === "error"));
});

test("a challenge works once, only in the browser that started it", async () => {
  const home = homeSite(), { site } = relying(home);
  const started = await site.start(`alice@${HOME}`);
  const record = await browserRoundTrip(home, started);
  // Login CSRF: someone else's browser (a different pre-session cookie) can't use this answer...
  await assert.rejects(site.complete({ record, browserToken: "A".repeat(43) }), { code: "EXPIRED" });
  // ...and the attempt spent it, so it can't be replayed afterwards either.
  await assert.rejects(site.complete({ record, browserToken: started.cookie.value }), { code: "EXPIRED" });
  await assert.rejects(site.complete({ record, browserToken: undefined }), { code: "NO_BROWSER" });
});

test("expired challenges, other sites' answers, foreign devices and removed devices are refused", async () => {
  const home = homeSite();
  let t = Date.now();
  const { site } = relying(home, { now: () => t });
  const s1 = await site.start(`alice@${HOME}`), r1 = await browserRoundTrip(home, s1);
  t += 11 * 60 * 1000;
  await assert.rejects(site.complete({ record: r1, browserToken: s1.cookie.value }), { code: "EXPIRED" });
  t = Date.now();

  // An answer made for a different relying site.
  const other = createRelyingSite({ origin: "https://elsewhere.example", secureNet, store: memoryStore(), fetch: home.fetch });
  const s2 = await site.start(`alice@${HOME}`), s2b = await other.start(`alice@${HOME}`);
  const forOther = await browserRoundTrip(home, s2b);
  await assert.rejects(site.complete({ record: forOther, browserToken: s2.cookie.value }), { code: "EXPIRED" }); // different challenge

  // A device that isn't on the person's list can't produce an answer at all.
  const s3 = await site.start(`alice@${HOME}`), stranger = ask(secureNet, { op: "createDevice" });
  await assert.rejects(browserRoundTrip(home, s3, stranger), { code: "UNTRUSTED" });

  // A device removed between start and complete: the actor is fetched again and checked.
  const s4 = await site.start(`alice@${HOME}`), r4 = await browserRoundTrip(home, s4);
  const replacement = ask(secureNet, { op: "createDevice" });
  home.actor = home.publish([replacement], 2);
  await assert.rejects(site.complete({ record: r4, browserToken: s4.cookie.value }), { code: "UNTRUSTED" });
});

test("site policy, bad handles and non-Secure Net sites", async () => {
  const home = homeSite();
  const listed = relying(home, { policy: { signIn: { homes: "listed", listed: ["friends.example"] } } }).site;
  await assert.rejects(listed.start(`alice@${HOME}`), { code: "POLICY", status: 403 });
  const blocked = relying(home, { policy: { signIn: { homes: "any" }, block: [HOME] } }).site;
  await assert.rejects(blocked.start(`alice@${HOME}`), { code: "POLICY" });
  const { site } = relying(home);
  await assert.rejects(site.start("bob@nowhere.example"), { code: "NOT_SECURE_NET" });
  await assert.rejects(site.start(`nobody@${HOME}`), { code: "NOT_FOUND" });
  await assert.rejects(site.start("alice@cards.example"), { code: "SAME_SITE" });
  for (const bad of ["alice", "alice@localhost", "alice@10.0.0.1", "alice@chat.example.org:8443", "a b@x.example"]) assert.throws(() => parseHandle(bad), SignInError);
  assert.throws(() => createRelyingSite({ origin: "http://cards.example", secureNet, store: memoryStore() }), { code: "CONFIG" });
});

test("hex and other IPv4 forms are refused as homes, and huge home responses are cut off", async () => {
  for (const bad of ["alice@0x7f.0x1", "alice@0xa9.0xfe.0xa9.0xfe", "alice@example.0x1", "alice@a.1e"]) assert.throws(() => parseHandle(bad), SignInError, bad);
  assert.equal(parseHandle("alice@1chat.example.org").host, "1chat.example.org");
  const huge = () => new Response(new ReadableStream({ pull(c) { c.enqueue(new Uint8Array(16384).fill(32)); } }), { status: 200 });
  let pulled = 0;
  const fetch = async () => { pulled++; return huge(); };
  const site = createRelyingSite({ origin: ORIGIN, secureNet, store: memoryStore(), fetch });
  await assert.rejects(site.start(`alice@${HOME}`), { code: "TOO_LARGE" });
  assert.equal(pulled, 1);
  const declared = createRelyingSite({ origin: ORIGIN, secureNet, store: memoryStore(), fetch: async () => new Response("{}", { status: 200, headers: { "content-length": "999999" } }) });
  await assert.rejects(declared.start(`alice@${HOME}`), { code: "TOO_LARGE" });
});

test("the memory store prunes expired challenges as new ones arrive", async () => {
  const store = memoryStore(), t = Date.now();
  await store.save({ nonce: "old1", browserHash: "h", expiresAt: t - 1000 });
  await store.save({ nonce: "old2", browserHash: "h", expiresAt: t - 1 });
  await store.save({ nonce: "live", browserHash: "h", expiresAt: t + 600000 });
  assert.equal(store.size(), 1);
  assert.equal((await store.take("live", "h")).nonce, "live");
  const small = memoryStore({ maxRows: 2 });
  await small.save({ nonce: "a", browserHash: "h", expiresAt: t + 600000 });
  await small.save({ nonce: "b", browserHash: "h", expiresAt: t + 600000 });
  await assert.rejects(small.save({ nonce: "c", browserHash: "h", expiresAt: t + 600000 }), { code: "BUSY", status: 503 });
});

test("blocking a home also stops sign-ins it had already started", async () => {
  const home = homeSite(), policy = { signIn: { homes: "any" }, block: [] };
  const { site } = relying(home, { policy });
  const started = await site.start(`alice@${HOME}`), record = await browserRoundTrip(home, started);
  policy.block.push(HOME);
  await assert.rejects(site.complete({ record, browserToken: started.cookie.value }), { code: "POLICY" });
});

test("the home page refuses requests whose return address points elsewhere", () => {
  const nonce = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY";
  const hash = (o) => "#" + new URLSearchParams({ audience: ORIGIN, nonce, return: ORIGIN + "/secure-net/return", ...o });
  assert.equal(parseSignInRequest(hash({})).site, "cards.example");
  assert.throws(() => parseSignInRequest(hash({ return: "https://attacker.example/steal" })), /doesn't belong/);
  assert.throws(() => parseSignInRequest(hash({ audience: "http://cards.example" })), SignInError);
  assert.equal(readCookie("a=1; __Host-secure-net-signin=xyz; b=2"), "xyz");
});
