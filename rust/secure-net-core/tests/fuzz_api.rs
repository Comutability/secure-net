//! Fuzzing the JSON API (task 83): bent, truncated and random input must never panic, and a
//! signed record that has been changed must never verify.
//!
//! Plain Rust with a seeded generator, so it runs on stable in every `cargo test` (a few hundred
//! cases) and for as long as you like locally:
//!
//!     SECURE_NET_FUZZ_ITERS=200000 SECURE_NET_FUZZ_SEED=7 cargo test --release --test fuzz_api
//!
//! A failure prints the seed and the request, so it can be replayed exactly.

use secure_net_core::api::{call, call_text};
use serde_json::{json, Value};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// xorshift64*: small, fast and deterministic, which is all fuzzing needs.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn settings() -> (u64, usize) {
    let seed = std::env::var("SECURE_NET_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x05EC_04E7);
    let iters = std::env::var("SECURE_NET_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(300);
    (seed.max(1), iters)
}

fn ok(req: Value) -> Value {
    call(&req).unwrap_or_else(|e| panic!("{} failed: {}", req["op"], e.message))
}

/// Every leaf's path, so a mutation can pick one.
fn leaves(v: &Value, path: &mut Vec<Value>, out: &mut Vec<Vec<Value>>) {
    match v {
        Value::Object(m) => {
            for (k, c) in m {
                path.push(json!(k));
                leaves(c, path, out);
                path.pop();
            }
        }
        Value::Array(a) => {
            for (i, c) in a.iter().enumerate() {
                path.push(json!(i));
                leaves(c, path, out);
                path.pop();
            }
        }
        _ => out.push(path.clone()),
    }
}

fn at<'a>(v: &'a mut Value, path: &[Value]) -> &'a mut Value {
    path.iter().fold(v, |cur, p| match p {
        Value::String(k) => &mut cur[k.as_str()],
        Value::Number(i) => &mut cur[i.as_u64().unwrap() as usize],
        _ => unreachable!(),
    })
}

/// One small change to one leaf, of the kinds that break parsers: a flipped character, another
/// type, an empty or very long value, a removed field.
fn mutate(rng: &mut Rng, v: &Value) -> Value {
    let mut out = v.clone();
    let mut paths = vec![];
    leaves(&out, &mut vec![], &mut paths);
    if paths.is_empty() {
        return json!(null);
    }
    let path = paths[rng.below(paths.len())].clone();
    let leaf = at(&mut out, &path);
    *leaf = match rng.below(9) {
        0 => match leaf {
            Value::String(s) if !s.is_empty() => {
                let mut b = s.clone().into_bytes();
                let i = rng.below(b.len());
                b[i] = if b[i] == b'A' { b'B' } else { b'A' };
                json!(String::from_utf8_lossy(&b))
            }
            Value::Number(n) => json!(n.as_i64().unwrap_or(0).wrapping_add(1)),
            Value::Bool(b) => json!(!*b),
            _ => json!("A"),
        },
        1 => json!(null),
        2 => json!(""),
        3 => json!(-1),
        4 => json!(u64::MAX),
        5 => json!([]),
        6 => json!({}),
        7 => json!("A".repeat(10_000)),
        _ => json!("\u{0}\n\u{FFFF}é😀"),
    };
    out
}

/// Run one request; a panic is the bug this test looks for.
fn must_not_panic(seed: u64, req: &Value) -> Value {
    let text = req.to_string();
    let reply = catch_unwind(AssertUnwindSafe(|| call_text(&text))).unwrap_or_else(|_| panic!("panicked (seed {seed}): {text}"));
    let v: Value = serde_json::from_str(&reply).unwrap_or_else(|_| panic!("not JSON (seed {seed}): {reply}"));
    assert!(v.get("ok").is_some() != v.get("error").is_some(), "neither ok nor error (seed {seed}): {reply}");
    v
}

#[test]
fn bent_requests_never_panic() {
    let (seed, iters) = settings();
    let mut rng = Rng(seed);
    let account = ok(json!({ "op": "createAccount" }));
    let device = ok(json!({ "op": "createDevice" }));
    let list = ok(json!({ "op": "signDeviceList", "account": account, "devices": [{ "kid": device["kid"], "sign": device["sign"]["publicKey"], "dh": device["dh"]["pk"] }], "seq": 1, "now": 1_800_000_000_000i64 }));
    let record = ok(json!({ "op": "sign", "kind": "test.thing", "body": { "a": 1, "b": "two" }, "key": account }));
    let kem = ok(json!({ "op": "cv.kemKeygen", "seed": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=" }));
    let sealed = ok(json!({ "op": "cv.kemSeal", "pub": kem["kem_pub"], "plaintext": "aGVsbG8=", "context": "test/v1" }));
    // Valid requests to start from: each is bent many times.
    let seeds = [
        json!({ "op": "canonical", "value": { "b": [1, 2, { "c": "ü" }], "a": null } }),
        json!({ "op": "check", "record": record, "publicKey": account["publicKey"] }),
        json!({ "op": "verifyDeviceList", "record": list, "accountKey": account["publicKey"] }),
        json!({ "op": "recordId", "record": record }),
        json!({ "op": "cv.kemOpen", "priv": kem["kem_priv"], "sealed": sealed, "context": "test/v1" }),
        json!({ "op": "cv.canonical", "context": "test/v1", "fields": ["a", "b"] }),
        json!({ "op": "wire.normHost", "host": "Example.COM:443" }),
        json!({ "op": "social.parseHandle", "handle": "alex@example.com" }),
        json!({ "op": "wire.negotiate", "ours": { "v": 1 }, "theirs": { "v": 1 } }),
    ];
    // Each starting point must work unchanged, or bending it tests nothing past the first check.
    for s in &seeds {
        assert!(call(s).is_ok(), "starting point fails: {s} -> {:?}", call(s).err().map(|e| e.message));
    }
    for i in 0..iters {
        let base = &seeds[i % seeds.len()];
        let mut req = mutate(&mut rng, base);
        // Keep the op most of the time, so the bent input reaches the code behind it.
        if rng.below(8) != 0 {
            req["op"] = base["op"].clone();
        }
        must_not_panic(seed ^ i as u64, &req);
    }
}

#[test]
fn changed_records_never_verify() {
    let (seed, iters) = settings();
    let mut rng = Rng(seed.rotate_left(17));
    let account = ok(json!({ "op": "createAccount" }));
    let record = ok(json!({ "op": "sign", "kind": "test.thing", "body": { "a": 1, "b": "two", "c": [true, null] }, "key": account }));
    assert_eq!(ok(json!({ "op": "check", "record": record, "publicKey": account["publicKey"] })), json!(true));
    for i in 0..iters {
        // Change the signed parts only: the kind, the body or the signature itself.
        let mut bent = record.clone();
        let part = ["kind", "body", "sig"][rng.below(3)];
        bent[part] = mutate(&mut rng, &record[part]);
        if bent == record {
            continue;
        }
        let reply = must_not_panic(seed ^ i as u64, &json!({ "op": "check", "record": bent, "publicKey": account["publicKey"] }));
        if reply["ok"] == json!(true) {
            let diff: Vec<String> = ["kind", "body", "sig"].iter().flat_map(|k| {
                let (a, b) = (&record[*k], &bent[*k]);
                if a == b { return vec![]; }
                match (a.as_object(), b.as_object()) {
                    (Some(x), Some(y)) => x.keys().chain(y.keys()).filter(|f| x.get(*f) != y.get(*f)).map(|f| format!("{k}.{f}: {:?} -> {:?}", x.get(f).map(|v| v.to_string().chars().rev().take(12).collect::<String>()), y.get(f).map(|v| v.to_string().chars().rev().take(12).collect::<String>()))).collect(),
                    _ => vec![format!("{k}: {a} -> {b}")],
                }
            }).collect();
            panic!("a changed record verified (seed {seed}, case {i}): {diff:?}");
        }
    }
}

#[test]
fn random_text_never_panics() {
    let (seed, iters) = settings();
    let mut rng = Rng(seed.rotate_left(33));
    let pieces = ["{", "}", "[", "]", "\"op\"", ":", ",", "\"check\"", "\"canonical\"", "null", "1e999", "-0", "\"\\u0000\"", "\"\\ud800\"", " ", "true", "\"cv.kemOpen\""];
    for i in 0..iters {
        let n = rng.below(40);
        let text: String = (0..n).map(|_| pieces[rng.below(pieces.len())]).collect();
        let reply = catch_unwind(|| call_text(&text)).unwrap_or_else(|_| panic!("panicked (seed {seed}, case {i}): {text}"));
        assert!(serde_json::from_str::<Value>(&reply).is_ok(), "not JSON: {reply}");
    }
}

#[test]
fn a_signature_has_one_spelling() {
    let account = ok(json!({ "op": "createAccount" }));
    let record = ok(json!({ "op": "sign", "kind": "test.thing", "body": { "a": 1 }, "key": account }));
    let value = record["sig"]["value"].as_str().unwrap().to_string();
    // A 64-byte Ed25519 signature leaves 4 unused bits in its last base64url character.
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = alphabet.find(value.chars().last().unwrap()).unwrap();
    let mut verified = 0;
    for other in (last & !0b1111)..=(last | 0b1111) {
        let mut bent = record.clone();
        bent["sig"]["value"] = json!(format!("{}{}", &value[..value.len() - 1], &alphabet[other..other + 1]));
        if ok(json!({ "op": "check", "record": bent, "publicKey": account["publicKey"] })) == json!(true) {
            verified += 1;
        }
    }
    assert_eq!(verified, 1, "only the canonical spelling verifies");
}

#[test]
fn a_revocation_counts_however_it_is_spelled() {
    let now = 1_800_000_000_000i64;
    let grantor = ok(json!({ "op": "createAccount" }));
    let grant = json!({ "audience": ["bob"], "actions": ["read"], "resource": "photos", "expires": "2030-01-01T00:00:00.000Z" });
    let capsule = ok(json!({ "op": "consent.grant", "grant": grant, "key": grantor, "now": now }));
    let revocation = ok(json!({ "op": "consent.revoke", "capsule": capsule, "key": grantor, "reason": "", "now": now }));
    // Re-spell the revocation's signature: the last character's unused bits.
    let value = revocation["sig"]["value"].as_str().unwrap().to_string();
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = alphabet.find(value.chars().last().unwrap()).unwrap();
    let other = last ^ 1;
    let mut respelled = revocation.clone();
    respelled["sig"]["value"] = json!(format!("{}{}", &value[..value.len() - 1], &alphabet[other..other + 1]));
    let check = |revocations: Value| ok(json!({ "op": "consent.check", "capsule": capsule, "grantorPub": grantor["publicKey"], "actor": "bob", "action": "read", "resource": "photos", "now": now + 1, "revocations": revocations }));
    assert_eq!(check(json!([]))["allowed"], json!(true));
    assert_eq!(check(json!([revocation]))["allowed"], json!(false));
    assert_eq!(check(json!([respelled]))["allowed"], json!(false), "a re-spelled revocation still revokes");
}
