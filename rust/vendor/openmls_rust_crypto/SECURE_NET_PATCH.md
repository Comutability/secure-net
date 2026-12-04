# Secure Net patch

A copy of the crates.io release with one change: the ciphersuite
`MLS_256_XWING_AES256GCM_SHA512_MLDSA87` (code point 0x0057, the value ts-mls uses) is added,
built only from primitives this crate already has: X-Wing (HPKE KEM 0x647a), AES-256-GCM,
HKDF-SHA512 and ML-DSA-87. Search for `MLS_256_XWING_AES256GCM_SHA512_MLDSA87` to see every
line changed. Licence unchanged: MIT, in `LICENSE` (copied from the OpenMLS repository). Drop this copy once the suite is
assigned an IANA code point and supported upstream.

## RUSTSEC-2026-0620 (December 2026)

A second change moves this copy from ed25519-dalek 2 and hpke-rs 0.7 to ed25519-dalek 3 and
hpke-rs, hpke-rs-crypto and hpke-rs-rust-crypto 0.8, so nothing in Secure Net builds
curve25519-dalek 4.1.3 (docs/security/RUSTSEC-2026-0620.md). Ed25519 key generation fills a
32-byte seed from the provider's own generator and zeroises it (ed25519-dalek 3 takes
rand_core 0.10), and the ECDSA signing calls name the p256/p384 `Signer` trait, because
ed25519-dalek 3 brings a newer `signature` crate. No arithmetic or encoding changes. Search for
`RUSTSEC-2026-0620` to see every line changed.
