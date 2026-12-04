# Sign in with Secure Net

**Status: experimental.** This follows draft SNIP-0012 section 2.3 (feature `cvp.signin`, version
1). It hasn't been reviewed by an independent security reviewer. Don't use it as the only way into
accounts that matter until it has been.

This lets people sign in to your site, or sign up, with an identity they already have on any
Secure Net site, as `name@theirsite`. It works like "Sign in with Google", with three differences:

- No company sits in the middle.
- No password exists.
- The person's private key never leaves their own device.

After the first time, the button offers one click: **Continue as alice@chat.example.org**.

## What it protects, and what it doesn't

**What it protects**

- **No passwords, no shared secrets.**
  - The person proves who they are by signing a one-time challenge with a device key that only
    their browser holds.
  - Nothing secret crosses the network, so a leak of your database gives an attacker nothing to
    sign in with.
- **Quantum-resistant signatures.**
  - Every sign-in record is signed with both Ed25519 and ML-DSA-65 (CVP-015).
  - Both signatures must verify, so breaking one algorithm alone isn't enough to forge a sign-in.
- **Your browser doesn't tell the home site where you sign in.**
  - The request travels in the URL fragment, which browsers never send to servers.
  - It is read by a static page.
  - Browsers move between the sites with no `Referer`.
  - The relying site's server does fetch your public identity record from your home site (see
    below).
- **Phishing-resistant by construction.**
  - The answer is bound to the exact site that asked (the audience), to its one challenge, and to
    the browser that started it, with a pre-session cookie against login forgery.
  - It is valid for 5 minutes.
  - A site that tricks someone into signing can't replay the answer on another site.
- **Current devices only.**
  - Your site fetches the person's identity again from their home when they return.
  - A device they removed can't finish a sign-in, and an identity record rolled back to an older
    version is refused.

**What it doesn't do**

- **It isn't a zero-knowledge proof, and it isn't anonymous.**
  - Your site learns the person's public handle and public identity number. These are the same
    on every site they use, so sites can link them.
  - Separate personas per site would need a further proposal.
- **It isn't encryption.**
  - Signing in exchanges only public, signed records.
  - Secure Net's end-to-end encryption is for messages (CVP-016 and CVP-019), not for this step.
- **It doesn't hide the sign-in from the home site's server logs.**
  - The relying site's server fetches your public identity record from your home site twice, at
    the start and at the end.
  - The home site can see that request: the server's address, the time and its headers. From
    that it can often work out which site you signed in to, and when.
- **One sign-in at a time per browser.**
  - The pre-session cookie is shared, so starting a second sign-in in the same browser before the
    first finishes can make one of them fail.
  - It fails safe: the person starts again, and neither attempt can sign in as the other.
- **It trusts the home site to publish the right device list.**
  - A home site that is compromised, or acting maliciously, could add a device of its own and
    sign in as its members.
  - Choose your home site the way you would choose an email provider.
- **It says nothing about age or real-world identity.**
  - Your site applies its own rules, including any age checks, to accounts made this way.

## Add the button to your site (relying site)

You need:

- three small endpoints;
- a return page;
- the Secure Net package: `npm install @comutability/secure-net`.

`signin/example/relying-site.mjs` is a complete working site in about 60 lines of plain Node.js.

1. **Server: create the relying site once.**

   ```js
   import { createRequire } from "node:module";
   import { createRelyingSite } from "@comutability/secure-net/signin/relying";
   import { memoryStore } from "@comutability/secure-net/signin/memory-store";
   const secureNet = createRequire(import.meta.url)("@comutability/secure-net/node");

   const signIn = createRelyingSite({
     origin: "https://cards.example",        // your site, exactly
     secureNet,
     store: memoryStore(),                   // use your database in production (see below)
     policy: { signIn: { homes: "any" }, block: [] },
   });
   ```

   On Cloudflare Workers or Deno, load the web build (`@comutability/secure-net/web`) by passing
   its `.wasm` bytes to its default export, and pass the module as `secureNet`.

2. **`POST /secure-net/start`** takes `{ handle }`.
   - Call `signIn.start(handle)`.
   - Set `result.cookie` on the response (`setCookieHeader(result.cookie)` if you have no cookie
     helper).
   - Answer `{ redirect: result.redirect }`.

3. **`GET /secure-net/return`** is a page that runs `finishSignIn()` from `signin/button.js`.
   - It reads the answer from the fragment, wipes it from the address bar and history, and posts
     it to your complete endpoint.
   - Give the page `<meta name="referrer" content="no-referrer">`.

4. **`POST /secure-net/complete`** takes `{ record }`.
   - Call `signIn.complete({ record, browserToken: readCookie(request.headers.cookie) })`.
   - Clear the pre-session cookie whatever the result.
   - On success, sign the person in with your own session and answer `{ handle }`.

5. **Put the button on your sign-in page.**

   ```html
   <div id="secure-net-signin"></div>
   <script type="module">
     import { mountSignInButton } from "/assets/secure-net/button.js";
     mountSignInButton(document.getElementById("secure-net-signin"));
   </script>
   ```

**Rules your endpoints must keep**

- **Same-origin only.** Accept only same-origin JSON POSTs on both endpoints:
  `sameOrigin(request.headers.origin, yourOrigin)`, plus a `content-type: application/json` check.
- **Key accounts by `actorId`, never by handle.**
  - A later sign-in with the same handle but a different `actorId` is a different person.
  - Don't merge the two silently.
- **Production store.** Your `take(nonce, browserHash)` must return the row and delete it, or mark
  it used, in one atomic step, so each challenge works once.
  - Rows look like `{ nonce, browserHash, actorId, seq, handle, home, expiresAt }`.
  - Clear expired rows from time to time, and cap how many can be live at once
    (`memoryStore` keeps at most 10,000 by default).
- **Rate-limit `start`.** It fetches from other sites, so limit it per address (and in total).
- **Run `start` and `complete` where they can't reach your private network.**
  - The kit refuses IP addresses (including hex forms), ports and plain-http homes.
  - It caps each response at 64 KB as it is read, and refuses redirects.
  - It can't stop a public name that resolves to a private address. Give the process egress that
    can't reach internal services, as serverless platforms such as Cloudflare Workers already do.
- **Announce your policy.** Publish your `policy` in your site document, so other sites know whose
  sign-ins you accept.

## Let your members sign in elsewhere (home site)

A home site already holds its members' device keys in their browsers or apps. It needs:

1. **Announce the sign-in page.** Add `siteDocumentAdditions("/secure-net/sign-in")` from
   `signin/home.js` to your site document at `/.well-known/commonveil`:
   - `features["cvp.signin"] = 1`;
   - `endpoints.signIn`.
2. **Make identities findable.** Your members' actor documents must be findable through CVP-017
   discovery (`endpoints.actor`). The member chooses this.
3. **Serve the sign-in page as a static client page.** It must not send the fragment to your server.
   - Call `readSignInRequest()`.
   - Show the person which site is asking (`request.site`).
   - Only after they confirm and unlock their device key, call
     `answerSignIn({ secureNet, device, actor, request })`.
   - Then `location.assign(returnAddress(request, record))`.

`answerSignIn` checks its own answer with the reference code before anything is sent.

## Testing

```
npm run build                 # builds pkg/ (the WebAssembly package)
node --test signin/test/*.test.mjs
```

The tests run the whole flow between a home and a relying site against the reference
implementation, with the network faked. They cover:

- replays and login forgery;
- expiry;
- foreign devices, and devices removed mid-sign-in;
- site policy;
- return addresses that point elsewhere.

## Live implementations

- **CardCanvas Studio** is both a home and a relying site. Its relying side is off until its owner
  turns it on.
- **Commonveil:** not yet.
