# How Secure Net works

This explains what Secure Net is, what exists today, and how people, developers and site operators
use it. It's written to be read by anyone; the technical names in brackets point to the
specifications in [`spec/`](../spec/README.md) for those who want the detail.

**Status: draft.** Everything not marked *proposal* is implemented and tested in this repository, but
none of it has had a human cryptographic review, and no proposal has been accepted yet. Sections
marked *proposal* are still open pull requests.

## 1. Two layers: identity and transport

Secure Net keeps two things separate.

**Identity** says who someone is.

- Each platform (Commonveil, CardCanvas, or any site that joins) **runs** its own identities. It
  decides who can sign up and how people are named. It also sets age checks, rules and moderation,
  and hosts accounts.
- The person **owns** their identity. The keys that speak for them are made on, and stay on, their
  own devices. No platform can sign as them or read their private messages.
- Platforms that want to work together use the **standard identity**. A platform can also define
  its own kind of identity, if it gives the protocol the few things it needs (*proposal*:
  SNIP-0014, still an open pull request: [#36](https://github.com/Comutability/secure-net/pull/36)).

**Transport** carries what someone sends.

- This covers chats, group chats, posts, replies, likes, follows, votes, shared documents, and
  anything a platform defines.
- It goes from the sender's devices, through their site's outbox, across to the recipients'
  sites, into their mailboxes, and on to their devices.
- Anything private is encrypted on the sender's device and only decrypted on the recipients'
  devices. The sites in between carry it without being able to read it.

The protocol doesn't care which platform someone uses. Once their identity checks out, everything
they send is carried the same way.

## 2. What's protected, and what isn't

| Kind of content | Protection | Who can read it |
| --- | --- | --- |
| Chats and direct messages (CVP-016, CVP-019) | End to end encrypted, quantum-resistant, unsigned so they can be denied later; once two people have spoken, sent so that even the sites don't learn who sent them | Only the people in the conversation |
| Group chats and communities (CVP-022) | End to end encrypted with MLS and a post-quantum suite; removing a member locks them out of new messages | Current members |
| Followers-only and audience posts (CVP-019) | End to end encrypted to the audience | That audience |
| Public posts and profiles (CVP-018, CVP-019) | Signed on the device, so nobody can forge or alter them; not encrypted | Anyone |
| Site-to-site traffic (CVP-005, CVP-015) | Every request signed by the sending site; can also be sealed for the receiving site, quantum-resistantly | The two sites |

What sites **can** still see:

- which mailboxes and sites messages go between (unless sealed sending hides the sender);
- when messages are sent, how big they are, and how often;
- network addresses;
- everything in public posts and profiles;
- who's in a community, where hosting it needs that.

"Zero-knowledge" in Secure Net means the relaying sites learn nothing about what a private message
says. It doesn't mean sites learn nothing at all, and the protocol doesn't use zero-knowledge
proofs. Signing in somewhere with a Secure Net identity proves who you are; it doesn't encrypt
anything and isn't anonymous.

**Quantum-resistant** means every key exchange pairs a classical algorithm with a post-quantum one
(X25519 with ML-KEM-768, or X-Wing in groups). Identity records, actor documents, device lists
and prekeys are signed with both Ed25519 and ML-DSA, so a forger has to break both. Direct messages
are authenticated by the session they travel in, which starts from those signed keys. Two
group signatures use one algorithm: MLS groups sign with ML-DSA-87 alone (CVP-022), and messages
sealed with a sender key are signed with Ed25519 alone (CVP-016), so for those a forger has to
break only that one.

## 3. Identity in practice

### Your keys and devices

- **Your account key** is made on your device when you create a Secure Net identity. It signs the
  list of your devices.
- **Each device** has its own keys, so a lost phone can be removed without changing who you are or
  invalidating what you sent before (CVP-016, CVP-017).

### Your name

- You're known as `name@site`, like an email address. For example, `alex@commonveil.online`.
- Under the lasting-identity proposal (*proposal*: [SNIP-0013](../snips/SNIP-0013.md)), you can
  use a domain you own, such as `alex@alex.example`. You can also keep the same identity when you
  change keys or sites.

### Recovery (*proposal*, SNIP-0013)

- You can name up to four recovery keys, kept somewhere safe, for example printed or on another
  device.
- If your account key is stolen, a recovery key can take your identity back. The sites hosting it
  record when they first saw each change. If enough independent sites saw the recovery soon
  enough after the theft, other sites accept it automatically. Otherwise you're asked to decide.
- Nobody can take over your identity without one of your keys.

### Signing in elsewhere (experimental)

- You can sign in to another Secure Net site with your identity, for example signing in to
  CardCanvas as `alex@commonveil.online`.
- Your device proves it's you, and the site you sign in to checks that proof itself. No passwords
  are shared. See [Sign in with Secure Net](../signin/README.md).
- The site you sign in to still applies its own rules. CardCanvas, for example, runs its own age
  check before you can interact.

## 4. How a private message travels

1. **Find the recipient.** Your app looks them up by handle (WebFinger, then their actor
   document). It checks their signed list of devices, and warns you if their keys have changed
   since last time.
2. **Encrypt on your device.** Your app encrypts the message on your device, once for each of their
   devices, using a session that combines X25519 with ML-KEM-768 (CVP-016).
3. **Send to your site.** Your app hands the sealed message to your own site's outbox. Your site
   can't read it.
4. **Your site passes it on.** It signs a delivery request to their site (CVP-005), sealed for
   that site where it supports it (CVP-015).
5. **Their site stores it.** It checks the request and puts the sealed message in their mailbox.
6. **Their devices decrypt it.** Their devices collect it and decrypt it. Only they can.

Posts to followers work the same way, with one key shared by the audience (a "sender key").
Group chats use MLS (CVP-022). Public posts skip the encryption, but are still signed.

## 5. For developers

There are three ways in, from quickest to most complete:

1. **Sign in with Secure Net** (`signin/`, experimental). This adds a button and a few server
   calls, so people can sign in or sign up with an identity from any Secure Net site. See
   [`signin/README.md`](../signin/README.md).
2. **The WebAssembly package** (`@comutability/secure-net`), for browsers, Node.js and Deno. Every
   operation is one JSON request and one JSON reply. See the main [README](../README.md#using-it).
3. **The Rust crate** (`secure-net-core`). Run the examples (`two_party`, `social`, `groups`) to
   see every layer working.

The rules that keep everyone compatible:

- **Never hold someone's private keys on your server.** Their devices make and keep them.
- **Check everything yourself.** Check actor documents, device lists, key changes and signatures,
  as the specifications say. Don't trust another site to have done it.
- **Use the standard identity, or register your own** through a SNIP (*proposal*, SNIP-0014).
  Sites refuse identities they don't recognise.
- **Say plainly what's protected and what isn't** (section 2).
- **Show conformance.** Run the conformance tests, and publish a CVP-010 conformance statement.

[Build an independent application](ADOPTING_SECURE_NET.md) has the full checklist.

## 6. For site operators

- **Commonveil.** Commonveil is the first site built on Secure Net. It can be self-hosted with
  Docker; see its repository.
- **The relay.** Its Secure Net relay (inbox, outbox and mailbox for Secure Net identities) is
  experimental and off unless the operator turns it on.
- **Lasting identities.** Hosting SNIP-0013 identities on the relay is an open proposal (*proposal*).
- **Limits.** A site can refuse, delay or rate-limit, and it sets its own content policy
  (SNIP-0012). It can't forge anyone's messages or read their private ones.
- **What you take on.** Running a site means you see the metadata in section 2. You're
  responsible for your own sign-up, age rules, moderation and the law where you operate.

## 7. Why everyone has to follow the standard

There's no central server to fix mistakes. Every app and site checks everything itself, so they
all have to check the same things in the same way:

- **Different encodings break signatures.** Two implementations that encode a signed record
  differently get different record ids, and signatures stop matching (CVP-002).
- **A skipped device check leaks messages.** A site that skips the device-list check can send
  messages to a device the person never approved.
- **Accepting an unsigned key change hands over identities.** A site that does this lets anyone
  hosting an identity take it over.
- **Holding keys breaks the promise.** A platform that holds keys "for convenience" turns end to
  end encryption into a promise it can break.

That's why the specifications use **MUST**, why the registries list every name implementations
have to agree on, and why changes go through public proposals.

## 8. How it's governed

- **The Technical Steering Committee decides changes.** Protocol changes are proposed in public
  as numbered SNIPs, in [`snips/`](../snips/README.md). The committee decides them, and a
  Community Council hears appeals (SNIP-0010, draft).
- **Licences.** The specification text is CC BY 4.0, with a royalty-free patent pledge
  (SNIP-0009, draft). The code is AGPL-3.0-only.
- **Comutability is the steward, not the owner.** Comutability publishes the standard and looks
  after this repository. Anyone can implement the protocol, run a site or propose a change.
- **Two approvals before anything ships.** A change has to be accepted by a qualified human
  security reviewer and by the committee. Until then it stays experimental and off by default.

See [GOVERNANCE.md](../GOVERNANCE.md).
