# Secure Net Improvement Proposals (SNIPs)

Every change to the Secure Net protocol starts as a numbered, public proposal here. Anyone may
write one: copy [SNIP-TEMPLATE.md](SNIP-TEMPLATE.md), open a pull request, and say who the
responsible human proposer is. [SNIP-0001](SNIP-0001.md) and [GOVERNANCE.md](../GOVERNANCE.md)
describe the process.

A proposal is accepted only when a qualified human security reviewer has reviewed it and the
Technical Steering Committee has decided. **No SNIP has been accepted yet.** Some are implemented
in the reference code ahead of review, as experimental features that are off by default.

| SNIP | Title | Status | Code |
| --- | --- | --- | --- |
| [0001](SNIP-0001.md) | The proposal process | Draft | |
| [0002](SNIP-0002.md) | The sealed relay and quantum-resistant signatures | Public Review | Implemented (CVP-015) |
| [0003](SNIP-0003.md) | Post-quantum end-to-end sessions | Draft | Implemented (CVP-016) |
| [0004](SNIP-0004.md) | Protocol standards: framework, registries and conformance | Draft | Implemented (CVP-000, CVP-010) |
| [0005](SNIP-0005.md) | A federated social protocol, end to end encrypted and quantum-resistant | Draft | Implemented (CVP-017 to CVP-021) |
| [0006](SNIP-0006.md) | Sessions version 2, sealed sending, deniable direct messages and MLS groups | Draft | Implemented (CVP-016 v2, CVP-019 v2, CVP-022) |
| [0007](SNIP-0007.md) | Sovereign identity, private account migration and portable mail | Draft | Experimental (`transfer`, 0.8.0) |
| [0008](SNIP-0008.md) | Brand-neutral discovery and interoperable transport | Draft | Not implemented |
| [0009](SNIP-0009.md) | Publishing the Secure Net standard (licences, patents) | Draft | |
| [0010](SNIP-0010.md) | The Technical Steering Committee and the Community Council | Draft | |
| [0011](SNIP-0011.md) | Privacy disclosure, local social controls and privacy-preserving capabilities | Draft | |
| [0012](SNIP-0012.md) | Site content policy, signing in with a Secure Net identity, cross-site interactions | Draft | Experimental (0.9.0, and `signin/` in 0.10.0) |
| [0013](SNIP-0013.md) | Lasting identity: stable actor ids, recovery keys, identity logs | Draft, decisions recorded | Experimental reference code under review in pull request #35 |
| 0014 | Identity profiles: platforms run identities, people own them, the protocol carries what they send | Draft, in pull request #36 | Text only |

Each proposal's own status line is authoritative; this table is a summary and is updated with
every proposal.
