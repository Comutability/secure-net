// "Sign in with Secure Net" button, for the relying site's pages. Browser only, no dependencies.
// After someone signs in once, the button offers one click: "Continue as name@home". Only the
// public handle is remembered in this browser (localStorage); nothing secret is stored here.
// Experimental: not independently security reviewed.
const REMEMBER = "secure-net-signin-handle";

function el(tag, attrs = {}, text) {
  const e = Object.assign(document.createElement(tag), attrs);
  if (text !== undefined) e.textContent = text;
  return e;
}
const remembered = () => { try { return localStorage.getItem(REMEMBER) || ""; } catch { return ""; } };
const remember = (h) => { try { if (h) localStorage.setItem(REMEMBER, h); else localStorage.removeItem(REMEMBER); } catch { /* storage may be blocked */ } };

// Leave for the home site with no Referer, so it isn't told where the person came from.
function go(url) {
  const a = el("a", { href: url, rel: "noreferrer noopener", referrerPolicy: "no-referrer" });
  document.body.append(a); a.click(); a.remove();
}

async function post(url, data) {
  const res = await fetch(url, { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify(data) });
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(out.message || `Sign-in failed (${res.status}).`);
  return out;
}

/**
 * Render the button into `container`. Your server's start endpoint takes { handle } and answers
 * { redirect } (see relying.js). Style it with the classes sn-signin, sn-signin__*.
 */
export function mountSignInButton(container, { startEndpoint = "/secure-net/start", label = "Sign in with Secure Net" } = {}) {
  container.replaceChildren();
  const box = el("div", { className: "sn-signin" });
  const status = el("p", { className: "sn-signin__status", role: "status" });

  async function begin(handle, button) {
    button.disabled = true; status.textContent = "Contacting your home site…";
    try { go((await post(startEndpoint, { handle })).redirect); }
    catch (e) { status.textContent = e.message; button.disabled = false; }
  }

  function full() {
    const form = el("form", { className: "sn-signin__form" });
    const id = `sn-signin-${Math.random().toString(36).slice(2)}`;
    const input = el("input", { id, name: "handle", type: "text", required: true, maxLength: 300, autocomplete: "username", autocapitalize: "none", spellcheck: false, placeholder: "name@yoursite.example", className: "sn-signin__input" });
    const button = el("button", { type: "submit", className: "sn-signin__button" }, label);
    form.append(el("label", { htmlFor: id, className: "sn-signin__label" }, "Your Secure Net identity"), input, button);
    form.addEventListener("submit", (ev) => { ev.preventDefault(); begin(input.value, button); });
    box.replaceChildren(form, status);
  }

  const known = remembered();
  if (known) {
    const button = el("button", { type: "button", className: "sn-signin__button" }, `Continue as ${known}`);
    const other = el("button", { type: "button", className: "sn-signin__other" }, "Use a different identity");
    button.addEventListener("click", () => begin(known, button));
    other.addEventListener("click", () => { remember(""); full(); });
    box.replaceChildren(button, other, status);
  } else full();
  container.append(box);
}

/**
 * On your return page: read the answer from the fragment, clear it from the address bar and
 * history, and post it to your server's complete endpoint (which answers { handle, ... }).
 */
export async function finishSignIn({ completeEndpoint = "/secure-net/complete" } = {}) {
  const record = new URLSearchParams(location.hash.replace(/^#/, "")).get("record");
  history.replaceState(null, "", location.pathname);
  if (!record) throw new Error("No sign-in answer arrived. Start again.");
  const out = await post(completeEndpoint, { record });
  remember(out.handle);
  return out;
}

/** Forget the remembered handle in this browser (for example on sign-out, if the person asks). */
export const forgetRememberedIdentity = () => remember("");
