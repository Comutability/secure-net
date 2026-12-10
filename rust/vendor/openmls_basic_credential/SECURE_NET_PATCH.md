# Secure Net patch

A copy of the crates.io release (0.6.0) with one change, made for RUSTSEC-2026-0620
(docs/security/RUSTSEC-2026-0620.md): it uses ed25519-dalek 3, and so curve25519-dalek 5.1.0, in
place of ed25519-dalek 2 and curve25519-dalek 4.1.3. ed25519-dalek 3 takes rand_core 0.10, so a
new Ed25519 key is built from a 32-byte seed filled from the same `OsRng` and then zeroised, and
signing names the ed25519-dalek trait explicitly. No arithmetic or key format changes; search for
`RUSTSEC-2026-0620` to see every line changed. Licence unchanged: MIT, in `LICENSE` (copied from
the OpenMLS repository). Drop this copy once a crates.io release uses ed25519-dalek 3.
