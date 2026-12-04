// Sign in with Secure Net, for the site where people's identities live (the home site).
// Draft SNIP-0012 section 2.3. Runs in the person's browser, on a static page that reads the
// request from the URL fragment, so the browser never tells the home server where its members sign
// in. (The relying site's server still fetches the member's public identity record from the home
// site, so the home server can see that some server looked it up.)
// The device key never leaves the browser. Experimental: not independently security reviewed.
import { SignInError, ask, encodeRecord, parseSignInRequest } from "./shared.js";

/**
 * Read the request from location.hash, then clear it from the address bar and history.
 * Show the person `request.site` and ask them to confirm before calling answerSignIn.
 */
export function readSignInRequest(location = globalThis.location, history = globalThis.history) {
  const request = parseSignInRequest(location.hash);
  history?.replaceState?.(null, "", location.pathname);
  return request;
}

/**
 * Sign the answer with one of the person's devices, after they confirm.
 * @param {object} o
 * @param {{call(json: string): string}} o.secureNet  The loaded Secure Net WebAssembly package.
 * @param {object} o.device   The device as the package's createDevice made it (it holds the private key).
 * @param {object} o.actor    The person's actor document as their home site publishes it now.
 * @param {object} o.request  From readSignInRequest.
 * @returns {object} the signed auth.sign-in record, already checked by the reference code
 */
export function answerSignIn({ secureNet, device, actor, request, now = Date.now() }) {
  const record = ask(secureNet, { op: "social.signInRecord", device, actor: actor?.body?.id, audience: request.audience, challenge: request.nonce, now });
  // Check it the way the relying site will, before sending anything.
  try { ask(secureNet, { op: "social.verifySignIn", record, actorRecord: actor, actorId: actor.body.id, audience: request.audience, challenge: request.nonce, minSeq: actor.body.seq, now }); }
  catch (e) { throw new SignInError(e.code || "UNTRUSTED", `Nothing was sent: ${e.message}. Is this device on your identity's current device list?`); }
  return record;
}

/** Where to send the browser next: the relying site's return page, with the answer in the fragment. */
export const returnAddress = (request, record) => `${request.returnUrl}#record=${encodeRecord(record)}`;

/** The members to add to your site document (/.well-known/commonveil) so other sites find your sign-in page. */
export function siteDocumentAdditions(signInPath = "/secure-net/sign-in") {
  return { features: { "cvp.signin": 1 }, endpoints: { signIn: signInPath } };
}
