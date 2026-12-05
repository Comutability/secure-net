# Start here

Secure Net is an open protocol for private, end-to-end encrypted, quantum-resistant communication
between websites and apps run by different people. This page points you to the right document for
what you want to do.

**Status: draft.** Nothing in Secure Net has had a human cryptographic review yet, and no proposal
has been accepted by the Technical Steering Committee. Use it to build and test, not to protect
anything that matters, until that changes.

## The idea in one paragraph

Secure Net does two jobs. **Identity**: who someone is, what they're called and which site hosts
them. That is run by each platform (Commonveil, CardCanvas, or yours), but the keys belong to the
person, on their own devices. **Transport**: carrying what someone sends (chats, posts, replies,
votes, shared documents) from their devices to the people it's for, through each site's inbox and
outbox, encrypted so that the sites in between can't read it, now or with a quantum computer later.
Public posts are the exception: they're signed, not encrypted, because they're public.
[How Secure Net works](HOW_IT_WORKS.md) explains both in detail.

## Pick your path

| You are | Read |
| --- | --- |
| Someone who uses Commonveil, CardCanvas or another Secure Net site | [How Secure Net works](HOW_IT_WORKS.md), sections 1 to 3 |
| Building an app or website that uses Secure Net | [Build an independent application](ADOPTING_SECURE_NET.md), then [Sign in with Secure Net](../signin/README.md) |
| Running a site | [How Secure Net works](HOW_IT_WORKS.md), section 6, and the Commonveil repository's Docker guide |
| Reviewing the protocol or writing another implementation | [The specifications](../spec/README.md), [conformance](../spec/CVP-010-conformance.md) and [interoperability](../spec/INTEROPERABILITY.md) |
| Proposing a change | [Governance](../GOVERNANCE.md) and [the proposals](../snips/README.md) |
| Looking for the printable guide | [The Secure Net guide](guide/README.md) |

## What's where in this repository

| Folder | What it holds |
| --- | --- |
| `rust/secure-net-core/` | The reference implementation, in Rust. Also compiled to WebAssembly for browsers, Node.js and Deno |
| `rust/secure-net-wasm/`, `rust/secure-net-tools/` | The WebAssembly wrapper, and tools that check the standard and build releases |
| `signin/` | Sign in with Secure Net: a kit for adding one-click sign-in to any site (experimental) |
| `spec/` | The specifications (CVP parts), the registries every implementation must agree on, and test vectors |
| `snips/` | Secure Net Improvement Proposals: every change to the protocol, decided in public |
| `docs/` | These guides |
| `GOVERNANCE.md` | Who decides, and how |
