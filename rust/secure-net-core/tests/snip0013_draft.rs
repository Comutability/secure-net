//! Draft SNIP-0013 through the JSON API: identity logs, stable ids, recovery decided from receipts,
//! version 2 actor documents, sign-in, handles checked both ways and WebFinger.
use secure_net_core::api::call;
use serde_json::{json, Value};

const T0: i64 = 1_800_000_000_000;
const H: i64 = 3_600_000;
const HOSTS: [&str; 3] = ["a.example", "b.example", "c.example"];

fn raw(req: Value) -> Result<Value, String> {
    call(&req).map_err(|e| format!("{}: {}", e.code, e.message))
}
/// As the API, but `identity.resolve` defaults `expect` to the first genesis's actor id.
fn ask(mut req: Value) -> Result<Value, String> {
    if req["op"] == "identity.resolve" && req.get("expect").is_none() {
        if let Some(g) = req["ops"].as_array().and_then(|o| o.iter().find(|x| x["body"]["prev"].is_null())).cloned() {
            req["expect"] = raw(json!({ "op": "identity.actorId", "genesis": g }))?;
        }
    }
    raw(req)
}
fn ok(req: Value) -> Value {
    ask(req).unwrap()
}
fn id_of(record: &Value) -> String {
    ok(json!({ "op": "recordId", "record": record })).as_str().unwrap().to_string()
}

struct Person {
    account: Value,
    recovery: Value,
    genesis: Value,
}

fn person() -> Person {
    let account = ok(json!({ "op": "createAccount" }));
    let recovery = ok(json!({ "op": "createAccount" }));
    let genesis = ok(json!({ "op": "identity.genesis", "account": account, "params": {
        "recovery": [recovery["publicKey"]], "handles": ["alex@a.example", "alex@alex.example"], "hosts": HOSTS, "now": T0 } }));
    Person { account, recovery, genesis }
}

struct Sites(Vec<Value>);
impl Sites {
    fn new() -> Self {
        Sites(HOSTS.iter().map(|_| ok(json!({ "op": "createAccount" }))).collect())
    }
    fn keys(&self) -> Value {
        let mut m = serde_json::Map::new();
        for (h, k) in HOSTS.iter().zip(&self.0) {
            m.insert(h.to_string(), k["publicKey"].clone());
        }
        Value::Object(m)
    }
    /// Receipts from the first `n` sites for `op`, seen at `at[i]`.
    fn receipts(&self, actor: &str, op: &str, at: &[i64]) -> Vec<Value> {
        at.iter().enumerate().map(|(i, t)| ok(json!({ "op": "identity.receipt", "siteKey": self.0[i], "site": HOSTS[i], "actor": actor, "operation": op, "seen": t }))).collect()
    }
}

fn resolve(ops: &[&Value], receipts: &[Value], sites: &Sites, extra: Value) -> Value {
    let mut req = json!({ "op": "identity.resolve", "ops": ops, "receipts": receipts, "siteKeys": sites.keys() });
    for (k, v) in extra.as_object().unwrap() {
        req[k] = v.clone();
    }
    ok(req)
}

#[test]
fn a_log_gives_a_stable_id_while_keys_change() {
    let p = person();
    let sites = Sites::new();
    let actor = ok(json!({ "op": "identity.actorId", "genesis": p.genesis })).as_str().unwrap().to_string();
    let new_account = ok(json!({ "op": "createAccount" }));
    let op2 = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "account": new_account["publicKey"] }, "now": T0 + H }));
    let r = resolve(&[&p.genesis, &op2], &[], &sites, json!({}));
    assert_eq!(r["status"], "ok");
    assert_eq!(r["actor"], actor.as_str());
    assert_eq!(r["head"], id_of(&op2).as_str());
    assert_eq!(r["state"]["account"], new_account["publicKey"]);
    // The old account key no longer signs: only the keys op2 names do.
    assert!(ask(json!({ "op": "identity.next", "signer": p.account, "prev": op2, "changes": {}, "now": T0 + 2 * H })).is_err());
}

#[test]
fn version_2_documents_sign_in_handles_and_webfinger() {
    let p = person();
    let sites = Sites::new();
    let device = ok(json!({ "op": "createDevice" }));
    let devices = ok(json!({ "op": "signDeviceList", "account": p.account, "devices": [{ "kid": device["kid"], "sign": device["sign"]["publicKey"], "dh": device["dh"]["pk"] }], "seq": 1, "now": T0 }));
    let r = resolve(&[&p.genesis], &[], &sites, json!({}));
    let doc = ok(json!({ "op": "identity.actorDocument", "account": p.account, "resolved": r, "params": { "devices": devices, "now": T0, "name": "Alex" } }));
    let body = ok(json!({ "op": "identity.verifyActor", "record": doc, "resolved": r }));
    assert_eq!(body["handle"], "alex@a.example");
    assert_eq!(body["v"], 2);

    let ch = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY";
    let rec = ok(json!({ "op": "social.signInRecord", "device": device, "actor": r["actor"], "audience": "https://cards.example", "challenge": ch, "now": T0 }));
    let signed_in = ok(json!({ "op": "identity.verifySignIn", "record": rec, "actorRecord": doc, "resolved": r, "audience": "https://cards.example", "challenge": ch, "now": T0 + 60_000 }));
    assert_eq!(signed_in["handle"], "alex@a.example");
    assert!(ask(json!({ "op": "identity.verifySignIn", "record": rec, "actorRecord": doc, "resolved": r, "audience": "https://evil.example", "challenge": ch, "now": T0 })).is_err());

    // Handles count only both ways: the domain points here, and the log lists the handle.
    assert_eq!(ok(json!({ "op": "identity.handleCheck", "handle": "alex@alex.example", "pointer": { "actor": r["actor"] }, "resolved": r }))["ok"], true);
    assert_eq!(ok(json!({ "op": "identity.handleCheck", "handle": "alex@alex.example", "pointer": { "actor": "AAAAAAAAAAAAAAAAAAAAAA" }, "resolved": r }))["ok"], false);
    assert_eq!(ok(json!({ "op": "identity.handleCheck", "handle": "sam@alex.example", "pointer": { "actor": r["actor"] }, "resolved": r }))["ok"], false);

    let wf = ok(json!({ "op": "identity.webfinger", "handle": "alex@a.example", "actorUrl": "https://a.example/.well-known/commonveil/actor?handle=alex" }));
    assert_eq!(wf["subject"], "acct:alex@a.example");
    assert_eq!(wf["links"].as_array().unwrap().len(), 1, "no ActivityPub link without a bridge");

    // A document naming a different log head is refused.
    let new_account = ok(json!({ "op": "createAccount" }));
    let op2 = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "account": new_account["publicKey"] }, "now": T0 + H }));
    let r2 = resolve(&[&p.genesis, &op2], &[], &sites, json!({}));
    assert!(ask(json!({ "op": "identity.verifyActor", "record": doc, "resolved": r2 })).is_err());
}

/// The attacker steals the account key and replaces it; the owner recovers from genesis.
fn takeover(p: &Person) -> (Value, Value) {
    let attacker = ok(json!({ "op": "createAccount" }));
    let stolen = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "account": attacker["publicKey"], "recovery": [] }, "now": T0 + H }));
    let fresh = ok(json!({ "op": "createAccount" }));
    let recovery = ok(json!({ "op": "identity.next", "signer": p.recovery, "prev": p.genesis, "changes": { "account": fresh["publicKey"] }, "now": T0 + 11 * H }));
    (stolen, recovery)
}

#[test]
fn recovery_within_the_window_replaces_a_takeover() {
    let p = person();
    let sites = Sites::new();
    let actor = ok(json!({ "op": "identity.actorId", "genesis": p.genesis })).as_str().unwrap().to_string();
    let (stolen, recovery) = takeover(&p);
    let (s, r) = (id_of(&stolen), id_of(&recovery));
    let seen_s = [T0 + H, T0 + H + 1000, T0 + H + 5000];
    let seen_r = [T0 + 11 * H, T0 + 11 * H + 2000, T0 + 12 * H];
    let receipts: Vec<Value> = [sites.receipts(&actor, &s, &seen_s), sites.receipts(&actor, &r, &seen_r)].concat();

    // Even a receiver that had pinned the attacker's head follows the recovery, and re-pins.
    let out = resolve(&[&p.genesis, &stolen, &recovery], &receipts, &sites, json!({ "pinned": s }));
    assert_eq!(out["status"], "recovered");
    assert_eq!(out["head"], r.as_str());

    // Too few independent sites: the person decides; nothing is automatic.
    let two: Vec<Value> = [sites.receipts(&actor, &s, &seen_s[..2]), sites.receipts(&actor, &r, &seen_r[..2])].concat();
    let manual = resolve(&[&p.genesis, &stolen, &recovery], &two, &sites, json!({}));
    assert_eq!(manual["status"], "manual");
    assert!(manual["head"].is_null());
    assert_eq!(manual["candidates"].as_array().unwrap().len(), 2);
    // ...keeping what it had pinned, or following the person's choice.
    assert_eq!(resolve(&[&p.genesis, &stolen, &recovery], &two, &sites, json!({ "pinned": s }))["head"], s.as_str());
    assert_eq!(resolve(&[&p.genesis, &stolen, &recovery], &two, &sites, json!({ "pinned": s, "choice": r }))["head"], r.as_str());
}

#[test]
fn late_or_disputed_recoveries_go_to_the_person() {
    let p = person();
    let sites = Sites::new();
    let actor = ok(json!({ "op": "identity.actorId", "genesis": p.genesis })).as_str().unwrap().to_string();
    let (stolen, recovery) = takeover(&p);
    let (s, r) = (id_of(&stolen), id_of(&recovery));
    // One site saw the takeover 80 hours before the recovery (window 72): manual, whatever the median.
    let receipts: Vec<Value> = [sites.receipts(&actor, &s, &[T0 + H, T0 + 5 * H, T0 + 5 * H]), sites.receipts(&actor, &r, &[T0 + 81 * H, T0 + 15 * H, T0 + 15 * H])].concat();
    let out = resolve(&[&p.genesis, &stolen, &recovery], &receipts, &sites, json!({}));
    assert_eq!(out["status"], "manual");

    // A site that signs two different times for one operation is left out, and named.
    let mut lying = [sites.receipts(&actor, &s, &[T0 + H, T0 + H, T0 + H]), sites.receipts(&actor, &r, &[T0 + 2 * H, T0 + 2 * H, T0 + 2 * H])].concat();
    lying.extend(sites.receipts(&actor, &s, &[T0 - 500 * H]));
    let out = resolve(&[&p.genesis, &stolen, &recovery], &lying, &sites, json!({}));
    assert_eq!(out["inconsistentSites"], json!(["a.example"]));
    assert_eq!(out["status"], "manual", "two honest sites left: not enough");

    // Receipts signed by a key that isn't the site's are ignored.
    let impostor = ok(json!({ "op": "createAccount" }));
    let fake = ok(json!({ "op": "identity.receipt", "siteKey": impostor, "site": "a.example", "actor": actor, "operation": s, "seen": T0 }));
    let out = resolve(&[&p.genesis, &stolen, &recovery], &[fake], &sites, json!({}));
    assert_eq!(out["status"], "manual");
}

#[test]
fn forged_broken_and_rolled_back_logs_are_refused() {
    let p = person();
    let sites = Sites::new();
    let stranger = ok(json!({ "op": "createAccount" }));
    // Signed by a key the previous operation doesn't name.
    assert!(ask(json!({ "op": "identity.next", "signer": stranger, "prev": p.genesis, "changes": {}, "now": T0 })).is_err());
    let mut forged = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": {}, "now": T0 + H }));
    forged["body"]["hosts"] = json!(["evil.example"]);
    // A forged operation is left out, not followed (and doesn't make the log unreadable).
    let out = ok(json!({ "op": "identity.resolve", "ops": [p.genesis, forged], "siteKeys": sites.keys() }));
    assert_eq!(out["head"], id_of(&p.genesis).as_str());
    assert_eq!(out["dropped"], 1);
    // The expected actor id is required, and picks the genesis.
    let other = person();
    assert!(raw(json!({ "op": "identity.resolve", "ops": [p.genesis, other.genesis], "siteKeys": sites.keys() })).is_err());
    let mine = ok(json!({ "op": "identity.actorId", "genesis": p.genesis }));
    assert_eq!(ok(json!({ "op": "identity.resolve", "ops": [p.genesis, other.genesis], "siteKeys": sites.keys(), "expect": mine }))["actor"], mine);
    let op2 = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": {}, "now": T0 + H }));
    let op3 = ok(json!({ "op": "identity.next", "signer": p.account, "prev": op2, "changes": {}, "now": T0 + 2 * H }));
    // A missing link: what hangs off it is left out.
    assert_eq!(ok(json!({ "op": "identity.resolve", "ops": [p.genesis, op3], "siteKeys": sites.keys() }))["dropped"], 1);
    // A site serving an older log than the pinned head: refused.
    let out = resolve(&[&p.genesis, &op2], &[], &sites, json!({ "pinned": id_of(&op3) }));
    assert_eq!(out["status"], "refused");
    // Two branches both signed by the account key (equivocation): the person decides.
    let alt = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "window": 96 }, "now": T0 + H }));
    let out = resolve(&[&p.genesis, &op2, &alt], &[], &sites, json!({}));
    assert_eq!(out["status"], "manual");
    // Shape rules: classical keys, too many hosts, a bad window.
    for params in [json!({ "handles": ["x@a.example"], "hosts": ["a.example"], "window": 10, "now": T0 }), json!({ "handles": ["x@a.example"], "hosts": ["a.example", "b.example", "c.example", "d.example"], "now": T0 })] {
        assert!(ask(json!({ "op": "identity.genesis", "account": p.account, "params": params })).is_err());
    }
    // A classical-only account key is refused anywhere in a log.
    let mut classical = p.genesis.clone();
    let ed_half = p.genesis["body"]["account"].as_str().unwrap().split('.').next().unwrap().to_string();
    classical["body"]["account"] = json!(ed_half);
    assert!(ask(json!({ "op": "identity.resolve", "ops": [classical], "siteKeys": sites.keys() })).is_err());
}

#[test]
fn review_findings_on_the_reference_code() {
    let p = person();
    let sites = Sites::new();
    let actor = ok(json!({ "op": "identity.actorId", "genesis": p.genesis })).as_str().unwrap().to_string();
    // A recovery "key" that isn't two well-formed halves, and a non-string handle, are refused.
    for params in [json!({ "recovery": ["."], "handles": ["x@a.example"], "hosts": ["a.example"], "now": T0 }), json!({ "handles": [null], "hosts": ["a.example"], "now": T0 })] {
        assert!(ask(json!({ "op": "identity.genesis", "account": p.account, "params": params })).is_err());
    }
    // A genesis without an explicit "prev": null is refused, even when properly signed.
    let mut body = p.genesis["body"].clone();
    body.as_object_mut().unwrap().remove("prev");
    let no_prev = ok(json!({ "op": "sign", "kind": "actor.operation", "body": body, "key": p.account }));
    assert!(ask(json!({ "op": "identity.resolve", "ops": [no_prev], "siteKeys": sites.keys() })).is_err());
    // Members the signature doesn't cover (which would change the record id) are refused.
    let mut padded = p.genesis.clone();
    padded["cosigs"] = json!([]);
    assert!(ask(json!({ "op": "identity.resolve", "ops": [padded], "siteKeys": sites.keys() })).is_err());
    let mut padded = p.genesis.clone();
    padded["sig"]["extra"] = json!("x");
    assert!(ask(json!({ "op": "identity.resolve", "ops": [padded], "siteKeys": sites.keys() })).is_err());

    // The attacker adds their own recovery key on the stolen branch and signs with it: the owner's
    // original recovery key still outranks it, judged by the fork point's keys.
    let attacker_rec = ok(json!({ "op": "createAccount" }));
    let stolen = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "recovery": [attacker_rec["publicKey"]] }, "now": T0 + H }));
    let entrench = ok(json!({ "op": "identity.next", "signer": attacker_rec, "prev": stolen, "changes": { "account": ok(json!({ "op": "createAccount" }))["publicKey"] }, "now": T0 + 2 * H }));
    let recovery = ok(json!({ "op": "identity.next", "signer": p.recovery, "prev": p.genesis, "changes": { "account": ok(json!({ "op": "createAccount" }))["publicKey"] }, "now": T0 + 11 * H }));
    let (s, r) = (id_of(&stolen), id_of(&recovery));
    let receipts: Vec<Value> = [sites.receipts(&actor, &s, &[T0 + H, T0 + H, T0 + H]), sites.receipts(&actor, &r, &[T0 + 11 * H, T0 + 11 * H, T0 + 11 * H])].concat();
    let out = resolve(&[&p.genesis, &stolen, &entrench, &recovery], &receipts, &sites, json!({}));
    assert_eq!(out["status"], "recovered");
    assert_eq!(out["head"], r.as_str());

    // Hosts under one registrable domain count as one observer.
    let account = ok(json!({ "op": "createAccount" }));
    let rec = ok(json!({ "op": "createAccount" }));
    let subs = ["a.one.example", "b.one.example", "one.example"];
    let g = ok(json!({ "op": "identity.genesis", "account": account, "params": { "recovery": [rec["publicKey"]], "handles": ["x@one.example"], "hosts": subs, "now": T0 } }));
    let a2 = ok(json!({ "op": "identity.actorId", "genesis": g })).as_str().unwrap().to_string();
    let st = ok(json!({ "op": "identity.next", "signer": account, "prev": g, "changes": { "account": ok(json!({ "op": "createAccount" }))["publicKey"] }, "now": T0 + H }));
    let rc = ok(json!({ "op": "identity.next", "signer": rec, "prev": g, "changes": { "account": ok(json!({ "op": "createAccount" }))["publicKey"] }, "now": T0 + 2 * H }));
    let mut keys = serde_json::Map::new();
    let mut rs = vec![];
    for (i, h) in subs.iter().enumerate() {
        keys.insert(h.to_string(), sites.0[i]["publicKey"].clone());
        rs.push(ok(json!({ "op": "identity.receipt", "siteKey": sites.0[i], "site": h, "actor": a2, "operation": id_of(&st), "seen": T0 + H })));
        rs.push(ok(json!({ "op": "identity.receipt", "siteKey": sites.0[i], "site": h, "actor": a2, "operation": id_of(&rc), "seen": T0 + 2 * H })));
    }
    let out = ok(json!({ "op": "identity.resolve", "ops": [g, st, rc], "receipts": rs, "siteKeys": Value::Object(keys) }));
    assert_eq!(out["status"], "manual", "one domain is one observer, so too few");

    // When a pin decides a manual fork, the conflict is still reported.
    let alt = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "window": 96 }, "now": T0 + H }));
    let alt2 = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "window": 48 }, "now": T0 + H }));
    let out = resolve(&[&p.genesis, &alt, &alt2], &[], &sites, json!({ "pinned": id_of(&alt) }));
    assert_eq!(out["head"], id_of(&alt).as_str());
    assert_eq!(out["conflicts"].as_array().unwrap().len(), 1);

    // A retired identity can't sign in.
    let device = ok(json!({ "op": "createDevice" }));
    let devices = ok(json!({ "op": "signDeviceList", "account": p.account, "devices": [{ "kid": device["kid"], "sign": device["sign"]["publicKey"], "dh": device["dh"]["pk"] }], "seq": 1, "now": T0 }));
    let end = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "end": true }, "now": T0 + H }));
    let res = resolve(&[&p.genesis, &end], &[], &sites, json!({}));
    assert_eq!(res["ended"], true);
    // A properly signed child of the end is still refused: nothing may follow an ended identity.
    let mut body = end["body"].clone();
    body["prev"] = json!(id_of(&end));
    body["seq"] = json!(3);
    body.as_object_mut().unwrap().remove("end");
    let after = ok(json!({ "op": "sign", "kind": "actor.operation", "key": p.account, "body": body }));
    let res2 = resolve(&[&p.genesis, &end, &after], &[], &sites, json!({}));
    assert_eq!(res2["head"], id_of(&end).as_str(), "the end stays the head");
    assert_eq!(res2["dropped"], 1, "the child is dropped");
    // No new document for an ended identity, and an old one no longer checks out.
    assert!(ask(json!({ "op": "identity.actorDocument", "account": p.account, "resolved": res, "params": { "devices": devices, "now": T0 } })).is_err());
    let before = resolve(&[&p.genesis], &[], &sites, json!({}));
    let doc = ok(json!({ "op": "identity.actorDocument", "account": p.account, "resolved": before, "params": { "devices": devices, "now": T0 } }));
    assert!(ask(json!({ "op": "identity.verifyActor", "record": doc, "resolved": res })).is_err());
    let ch = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY";
    let rec = ok(json!({ "op": "social.signInRecord", "device": device, "actor": res["actor"], "audience": "https://cards.example", "challenge": ch, "now": T0 }));
    assert!(ask(json!({ "op": "identity.verifySignIn", "record": rec, "actorRecord": doc, "resolved": res, "audience": "https://cards.example", "challenge": ch, "now": T0 })).is_err());

    // Link evidence is per type and id: the same URL can verify as a web link but not as ActivityPub.
    let url = "https://social.example/@alex";
    let linked = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "links": [{ "type": "web", "id": url }, { "type": "activitypub", "id": url }] }, "now": T0 + H }));
    let res = resolve(&[&p.genesis, &linked], &[], &sites, json!({}));
    let v = ok(json!({ "op": "identity.verifiedLinks", "resolved": res, "backlinks": { format!("web {url}"): true } }));
    assert_eq!(v[format!("web {url}")], true);
    assert_eq!(v[format!("activitypub {url}")], false);
}

/// Second-round review of the reference code: re-encoded signatures, several attacker branches,
/// pruning, ports, final choices and the expected id.
#[test]
fn second_review_findings() {
    let p = person();
    let sites = Sites::new();
    let actor = ok(json!({ "op": "identity.actorId", "genesis": p.genesis })).as_str().unwrap().to_string();
    let op2 = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "window": 48 }, "now": T0 + H }));

    // 1. Flipping the ignored bits of a signature's last character no longer makes a second id.
    let mut twin = op2.clone();
    let v = twin["sig"]["value"].as_str().unwrap().to_string();
    let last = v.chars().last().unwrap();
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let i = alphabet.find(last).unwrap();
    let flipped = alphabet.chars().nth(i ^ 1).unwrap();
    twin["sig"]["value"] = json!(format!("{}{flipped}", &v[..v.len() - 1]));
    let out = ok(json!({ "op": "identity.resolve", "ops": [p.genesis, op2, twin], "receipts": [], "siteKeys": {} }));
    assert_eq!(out["status"], "ok", "the re-spelled copy is dropped, not a fork");
    assert_eq!(out["dropped"], 1);

    // 2. Two attacker branches don't stop an in-window recovery seen by three sites.
    let (stolen, recovery) = takeover(&p);
    let attacker2 = ok(json!({ "op": "createAccount" }));
    let stolen2 = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "account": attacker2["publicKey"], "recovery": [] }, "now": T0 + H }));
    let (s, s2, r) = (id_of(&stolen), id_of(&stolen2), id_of(&recovery));
    let receipts: Vec<Value> = [
        sites.receipts(&actor, &s, &[T0 + H, T0 + H, T0 + H]),
        sites.receipts(&actor, &s2, &[T0 + 2 * H, T0 + 2 * H, T0 + 2 * H]),
        sites.receipts(&actor, &r, &[T0 + 11 * H, T0 + 11 * H, T0 + 12 * H]),
    ]
    .concat();
    let out = resolve(&[&p.genesis, &stolen, &stolen2, &recovery], &receipts, &sites, json!({ "pinned": s }));
    assert_eq!(out["status"], "recovered");
    assert_eq!(out["head"], r.as_str());

    // 5. The person's decision is final: later receipts don't overturn it.
    let chosen = resolve(&[&p.genesis, &stolen, &recovery], &receipts, &sites, json!({ "choice": s }));
    assert_eq!(chosen["head"], s.as_str());

    // 6. A host serving someone else's log is caught by the expected id.
    assert!(ask(json!({ "op": "identity.resolve", "ops": [p.genesis], "receipts": [], "siteKeys": sites.keys(), "expect": "AAAAAAAAAAAAAAAAAAAAAA" })).is_err());

    // 3. A flood of siblings from one key is pruned, not fatal; the recovery stays.
    let mut flood: Vec<Value> = (0..20).map(|i| ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "window": 25 + i }, "now": T0 + H }))).collect();
    flood.push(p.genesis.clone());
    flood.push(recovery.clone());
    let refs: Vec<&Value> = flood.iter().collect();
    let out = resolve(&refs, &[], &sites, json!({ "choice": r }));
    assert_eq!(out["head"], r.as_str());
    // A pinned branch is never pruned, however low its id sorts.
    let pin = id_of(&flood[19]);
    assert_eq!(resolve(&refs, &[], &sites, json!({ "pinned": pin }))["head"], pin.as_str());

    // 4. One host on three ports is one observer.
    let account = ok(json!({ "op": "createAccount" }));
    let rec_key = ok(json!({ "op": "createAccount" }));
    let ported = ["one.example:443", "one.example:8443", "one.example:9443"];
    let g = ok(json!({ "op": "identity.genesis", "account": account, "params": { "recovery": [rec_key["publicKey"]], "handles": ["alex@one.example"], "hosts": ported, "now": T0 } }));
    let a = ok(json!({ "op": "identity.actorId", "genesis": g })).as_str().unwrap().to_string();
    let thief = ok(json!({ "op": "createAccount" }));
    let bad = ok(json!({ "op": "identity.next", "signer": account, "prev": g, "changes": { "account": thief["publicKey"], "recovery": [] }, "now": T0 + H }));
    let replacement = ok(json!({ "op": "createAccount" }));
    let good = ok(json!({ "op": "identity.next", "signer": rec_key, "prev": g, "changes": { "account": replacement["publicKey"] }, "now": T0 + 2 * H }));
    let keys: Vec<Value> = ported.iter().map(|_| ok(json!({ "op": "createAccount" }))).collect();
    let mut site_keys = serde_json::Map::new();
    let mut rs = vec![];
    for (h, k) in ported.iter().zip(&keys) {
        site_keys.insert(h.to_string(), k["publicKey"].clone());
        rs.push(ok(json!({ "op": "identity.receipt", "siteKey": k, "site": h, "actor": a, "operation": id_of(&bad), "seen": T0 + H })));
        rs.push(ok(json!({ "op": "identity.receipt", "siteKey": k, "site": h, "actor": a, "operation": id_of(&good), "seen": T0 + 2 * H })));
    }
    let out = ok(json!({ "op": "identity.resolve", "ops": [g, bad, good], "receipts": rs, "siteKeys": site_keys }));
    assert_eq!(out["status"], "manual");
}

/// Third-round review: re-signed copies, re-signed genesis, flooding hosts, poisoned merges and
/// sites that missed the replaced branch.
#[test]
fn third_review_findings() {
    let p = person();
    let sites = Sites::new();
    let actor = ok(json!({ "op": "identity.actorId", "genesis": p.genesis })).as_str().unwrap().to_string();
    let (stolen, recovery) = takeover(&p);
    let (s, r) = (id_of(&stolen), id_of(&recovery));

    // A. The thief re-signs the recovery's body with the stolen account key. That's a separate
    // operation (signed by a lower-priority key), and the real recovery still wins.
    let copy = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "account": recovery["body"]["account"] }, "now": T0 + 11 * H }));
    let c = id_of(&copy);
    let receipts: Vec<Value> = [
        sites.receipts(&actor, &s, &[T0 + H, T0 + H, T0 + H]),
        sites.receipts(&actor, &c, &[T0 + 11 * H, T0 + 11 * H, T0 + 11 * H]),
        sites.receipts(&actor, &r, &[T0 + 11 * H, T0 + 11 * H, T0 + 12 * H]),
    ]
    .concat();
    let out = resolve(&[&p.genesis, &stolen, &copy, &recovery], &receipts, &sites, json!({ "pinned": s }));
    assert_eq!(out["status"], "recovered");
    assert_eq!(out["head"], r.as_str());

    // C. A re-signed genesis is the same genesis: the honest log still reads.
    let g2 = ok(json!({ "op": "identity.genesis", "account": p.account, "params": {
        "recovery": p.genesis["body"]["recovery"], "handles": p.genesis["body"]["handles"], "hosts": p.genesis["body"]["hosts"], "now": T0 } }));
    assert_ne!(id_of(&g2), id_of(&p.genesis));
    let child = ok(json!({ "op": "identity.next", "signer": p.account, "prev": g2, "changes": { "window": 30 }, "now": T0 + H }));
    let out = resolve(&[&p.genesis, &g2, &child], &[], &sites, json!({}));
    assert_eq!(out["status"], "ok");
    assert_eq!(out["head"], id_of(&child).as_str());

    // D. A bad operation from one source is dropped; it doesn't make the log unreadable.
    let mut forged = stolen.clone();
    forged["body"]["window"] = json!(500);
    let end = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "end": true }, "now": T0 + H }));
    let mut after_end = end.clone();
    after_end["body"]["prev"] = json!(id_of(&end));
    after_end["body"]["seq"] = json!(3);
    let out = resolve(&[&p.genesis, &forged, &after_end, &recovery], &[], &sites, json!({}));
    assert_eq!(out["status"], "ok");
    assert_eq!(out["dropped"], 2);
    assert_eq!(out["head"], r.as_str());

    // E. A site that never saw the replaced branch doesn't count.
    let only_r: Vec<Value> = [sites.receipts(&actor, &s, &[T0 + H, T0 + H]), sites.receipts(&actor, &r, &[T0 + 11 * H, T0 + 11 * H, T0 + 11 * H])].concat();
    assert_eq!(resolve(&[&p.genesis, &stolen, &recovery], &only_r, &sites, json!({}))["status"], "manual");
}

/// Hosts keep one main chain and a few short recovery branches, whatever anyone sends; a recovery
/// from before a takeover always has room; and the host only follows it when told to.
#[test]
fn hosts_keep_one_chain_and_recoveries() {
    let p = person();
    let actor = ok(json!({ "op": "identity.actorId", "genesis": p.genesis })).as_str().unwrap().to_string();
    let append = |stored: &[Value], head: Option<&str>, incoming: &[Value]| ok(json!({ "op": "identity.hostAppend", "stored": stored, "head": head, "incoming": incoming, "actor": actor }));
    let next = |signer: &Value, prev: &Value, changes: Value| ok(json!({ "op": "identity.next", "signer": signer, "prev": prev, "changes": changes, "now": T0 + H }));
    let ids = |v: &Value| v["ops"].as_array().unwrap().iter().map(id_of).collect::<Vec<_>>();

    // The owner's operation extends the head; later siblings of an old point are refused.
    let h2 = next(&p.account, &p.genesis, json!({ "window": 48 }));
    let late: Vec<Value> = (0..3).map(|i| next(&p.account, &p.genesis, json!({ "window": 100 + i }))).collect();
    let mut incoming = vec![p.genesis.clone(), h2.clone()];
    incoming.extend(late.iter().cloned());
    let out = append(&[], None, &incoming);
    assert_eq!(out["head"], id_of(&h2).as_str());
    assert_eq!(ids(&out).len(), 2);
    assert_eq!(out["refused"].as_array().unwrap().len(), 3);

    // A thief with the account key takes over, names their own recovery keys and forks four
    // recovery branches off their own chain.
    let thief = ok(json!({ "op": "createAccount" }));
    let thief_rec: Vec<Value> = (0..4).map(|_| ok(json!({ "op": "createAccount" }))).collect();
    let t1 = next(&p.account, &h2, json!({ "account": thief["publicKey"], "recovery": thief_rec.iter().map(|k| k["publicKey"].clone()).collect::<Vec<_>>() }));
    let mut chain = vec![t1.clone()];
    for i in 0..5 {
        let prev = chain.last().unwrap().clone();
        chain.push(next(&thief, &prev, json!({ "window": 30 + i })));
    }
    let forks: Vec<Value> = (0..5).map(|i| next(&thief_rec[0], &chain[i], json!({ "account": ok(json!({ "op": "createAccount" }))["publicKey"] }))).collect();
    let mut incoming = chain.clone();
    incoming.extend(forks.iter().cloned());
    let out = append(out["ops"].as_array().unwrap(), out["head"].as_str(), &incoming);
    assert_eq!(out["head"], id_of(chain.last().unwrap()).as_str());
    assert_eq!(out["refused"].as_array().unwrap().len(), 1, "a fifth branch is refused");

    // The owner's recovery forks earlier than all of them, so it is still kept, and can grow.
    let fresh = ok(json!({ "op": "createAccount" }));
    let r = ok(json!({ "op": "identity.next", "signer": p.recovery, "prev": h2, "changes": { "account": fresh["publicKey"] }, "now": T0 + 2 * H }));
    let r2 = next(&fresh, &r, json!({ "window": 60 }));
    // A recovery that keeps the stolen account key isn't a recovery.
    let keeps = raw(json!({ "op": "identity.next", "signer": p.recovery, "prev": h2, "changes": {}, "now": T0 + 2 * H }));
    assert!(keeps.is_err());
    let stored = out["ops"].as_array().unwrap().clone();
    let head = out["head"].as_str().unwrap().to_string();
    let out = append(&stored, Some(&head), &[r.clone(), r2.clone()]);
    assert!(ids(&out).contains(&id_of(&r)) && ids(&out).contains(&id_of(&r2)));
    assert_eq!(out["head"], head.as_str(), "the host still follows its main chain");
    // Nothing stored is ever removed, and the stored part isn't judged again.
    assert!(stored.iter().all(|x| ids(&out).contains(&id_of(x))));

    // When the host's app decides to follow the recovery, its tip becomes the head.
    let r3 = next(&fresh, &r2, json!({ "window": 61 }));
    let adopted = append(out["ops"].as_array().unwrap(), Some(&id_of(&r2)), std::slice::from_ref(&r3));
    assert_eq!(adopted["head"], id_of(&r3).as_str());
}

/// Fourth-round review: repeats can't push a log over the limit, conflicts stay small, and a
/// re-signed genesis doesn't move a receiver's pinned head.
#[test]
fn fourth_review_findings() {
    let p = person();
    let sites = Sites::new();
    let (_, recovery) = takeover(&p);
    // 1. Ten thousand copies of one operation are one operation.
    let mut ops = vec![p.genesis.clone(), recovery.clone()];
    ops.extend(std::iter::repeat_n(recovery.clone(), 10_000));
    let refs: Vec<&Value> = ops.iter().collect();
    assert_eq!(resolve(&refs, &[], &sites, json!({}))["head"], id_of(&recovery).as_str());
    // 4. Conflicts name branches, not every leaf.
    let alt = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "window": 96 }, "now": T0 + H }));
    let out = resolve(&[&p.genesis, &alt, &recovery], &[], &sites, json!({ "choice": id_of(&recovery) }));
    assert!(out["conflicts"][0]["branches"].is_array());
    // 6. A receiver pinned at the genesis keeps that id even if a re-signed copy sorts lower.
    let mut found = None;
    for _ in 0..16 {
        let g2 = ok(json!({ "op": "identity.genesis", "account": p.account, "params": {
            "recovery": p.genesis["body"]["recovery"], "handles": p.genesis["body"]["handles"], "hosts": p.genesis["body"]["hosts"], "now": T0 } }));
        if id_of(&g2) < id_of(&p.genesis) {
            found = Some(g2);
            break;
        }
    }
    if let Some(g2) = found {
        let out = resolve(&[&p.genesis, &g2], &[], &sites, json!({ "pinned": id_of(&p.genesis) }));
        assert_eq!(out["status"], "ok");
        assert_eq!(out["head"], id_of(&p.genesis).as_str());
    }
}

/// Fifth-round review: branches admitted by forking earlier stay short, and a re-signed genesis
/// can't lock a new host out of the owner's log.
#[test]
fn fifth_review_findings() {
    let p = person();
    let actor = ok(json!({ "op": "identity.actorId", "genesis": p.genesis })).as_str().unwrap().to_string();
    let append = |stored: &[Value], head: Option<&str>, incoming: &[Value]| ok(json!({ "op": "identity.hostAppend", "stored": stored, "head": head, "incoming": incoming, "actor": actor }));
    let next = |signer: &Value, prev: &Value, changes: Value| ok(json!({ "op": "identity.next", "signer": signer, "prev": prev, "changes": changes, "now": T0 + H }));
    let fresh = || ok(json!({ "op": "createAccount" }));

    // B1. The thief keeps its own recovery key named on its chain and forks branches in decreasing
    // order. Only the four that fork earliest may grow past 3.
    let thief = fresh();
    let thief_rec = fresh();
    let mut chain = vec![next(&p.account, &p.genesis, json!({ "account": thief["publicKey"], "recovery": [thief_rec["publicKey"]] }))];
    for i in 0..8 {
        let prev = chain.last().unwrap().clone();
        chain.push(next(&thief, &prev, json!({ "window": 30 + i })));
    }
    let mut incoming = vec![p.genesis.clone()];
    incoming.extend(chain.iter().cloned());
    let mut out = append(&[], None, &incoming);
    let head = out["head"].as_str().unwrap().to_string();
    // Branches off chain[7], chain[6], ... chain[1]: each forks earlier than all before it.
    let mut lens = vec![];
    for i in (1..8).rev() {
        let k = fresh();
        let root = next(&thief_rec, &chain[i], json!({ "account": k["publicKey"] }));
        let mut branch = vec![root];
        for j in 0..6 {
            let prev = branch.last().unwrap().clone();
            branch.push(next(&k, &prev, json!({ "window": 40 + j })));
        }
        out = append(out["ops"].as_array().unwrap(), Some(&head), &branch);
        lens.push(7 - out["refused"].as_array().unwrap().len());
    }
    // The first four branches to arrive may grow; later ones (admitted by forking earlier) stop at 3.
    assert_eq!(lens, vec![7, 7, 7, 7, 3, 3, 3]);

    // M2. A re-signed genesis sent first to an empty host doesn't lock out the owner's operations.
    let q = person();
    let q_actor = ok(json!({ "op": "identity.actorId", "genesis": q.genesis })).as_str().unwrap().to_string();
    let alias = ok(json!({ "op": "identity.genesis", "account": q.account, "params": {
        "recovery": q.genesis["body"]["recovery"], "handles": q.genesis["body"]["handles"], "hosts": q.genesis["body"]["hosts"], "now": T0 } }));
    assert_ne!(id_of(&alias), id_of(&q.genesis));
    let h2 = next(&q.account, &q.genesis, json!({ "window": 48 }));
    let out = ok(json!({ "op": "identity.hostAppend", "stored": [], "incoming": [alias, q.genesis, h2], "actor": q_actor }));
    assert_eq!(out["head"], id_of(&h2).as_str());
    assert_eq!(out["refused"], json!([]));
    // Stored order is checked: a log host_append didn't produce is refused, not silently trimmed.
    let mut reordered = out["ops"].as_array().unwrap().clone();
    reordered.remove(0);
    reordered.push(ok(json!({ "op": "createAccount" })));
    assert!(raw(json!({ "op": "identity.hostAppend", "stored": reordered, "incoming": [], "actor": q_actor })).is_err());
}

/// A host that already follows the owner refuses the thief's sibling but notices it, so it can
/// receipt it and count as a witness to the takeover.
#[test]
fn hosts_notice_refused_takeovers() {
    let p = person();
    let actor = ok(json!({ "op": "identity.actorId", "genesis": p.genesis })).as_str().unwrap().to_string();
    let h2 = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "window": 48 }, "now": T0 + H }));
    let (stolen, _) = takeover(&p);
    let out = ok(json!({ "op": "identity.hostAppend", "stored": [], "incoming": [p.genesis, h2, stolen], "actor": actor }));
    assert_eq!(out["noticed"], json!([{ "op": id_of(&stolen), "prev": id_of(&p.genesis) }]));
    let mut forged = stolen.clone();
    forged["body"]["window"] = json!(99);
    let out = ok(json!({ "op": "identity.hostAppend", "stored": out["ops"], "head": out["head"], "incoming": [forged], "actor": actor }));
    assert_eq!(out["noticed"], json!([]), "only valid operations are noticed");
}

/// Sixth-round review and CodeRabbit: a lifetime host limit that survives following a recovery,
/// only valid operations count at receivers, and per-site receipt checks.
#[test]
fn sixth_review_findings() {
    let p = person();
    let sites = Sites::new();
    let actor = ok(json!({ "op": "identity.actorId", "genesis": p.genesis })).as_str().unwrap().to_string();
    let append = |stored: &Value, head: &Value, incoming: Vec<Value>| ok(json!({ "op": "identity.hostAppend", "stored": stored, "head": head, "incoming": incoming, "actor": actor, "totalLimit": 100 }));
    let next = |signer: &Value, prev: &Value, changes: Value| ok(json!({ "op": "identity.next", "signer": signer, "prev": prev, "changes": changes, "now": T0 + H }));
    let fresh = || ok(json!({ "op": "createAccount" }));

    // B1. The thief takes over, names its own recovery key, and gets a host to follow a recovery
    // it signed itself; the host's lifetime limit still holds.
    let (a1, k1) = (fresh(), fresh());
    let t1 = next(&p.account, &p.genesis, json!({ "account": a1["publicKey"], "recovery": [k1["publicKey"]] }));
    let mut chain = vec![t1.clone()];
    for i in 0..60 {
        let prev = chain.last().unwrap().clone();
        chain.push(next(&a1, &prev, json!({ "window": 24 + i })));
    }
    let mut incoming = vec![p.genesis.clone()];
    incoming.extend(chain.iter().cloned());
    let out = append(&json!([]), &Value::Null, incoming);
    let a2 = fresh();
    let x = next(&k1, &t1, json!({ "account": a2["publicKey"] }));
    let out = append(&out["ops"], &out["head"], vec![x.clone()]);
    // The host's app decides to follow X; its limit doesn't start again.
    let mut more = vec![];
    let mut prev = x.clone();
    for i in 0..80 {
        let n = next(&a2, &prev, json!({ "window": 100 + i }));
        more.push(n.clone());
        prev = n;
    }
    let out = append(&out["ops"], &json!(id_of(&x)), more);
    assert_eq!(out["ops"].as_array().unwrap().len(), 100, "the lifetime limit holds after following a recovery");
    // The owner's recovery from before the takeover is still kept past the limit.
    let r = ok(json!({ "op": "identity.next", "signer": p.recovery, "prev": p.genesis, "changes": { "account": fresh()["publicKey"] }, "now": T0 + 2 * H }));
    let out = append(&out["ops"], &out["head"], vec![r.clone()]);
    assert!(out["ops"].as_array().unwrap().iter().any(|o| id_of(o) == id_of(&r)));
    // But nothing else is, past the limit.
    let late = next(&k1, &t1, json!({ "account": fresh()["publicKey"], "window": 30 }));
    let out2 = append(&out["ops"], &out["head"], vec![late]);
    assert_eq!(out2["ops"].as_array().unwrap().len(), out["ops"].as_array().unwrap().len());
    // A full host still notices (and so can receipt) a valid takeover it refuses.
    let sibling = next(&p.account, &p.genesis, json!({ "account": fresh()["publicKey"], "window": 31 }));
    let out3 = append(&out["ops"], &out["head"], vec![sibling.clone()]);
    assert_eq!(out3["noticed"][0]["op"], id_of(&sibling).as_str());
    assert_eq!(out3["ops"].as_array().unwrap().len(), out["ops"].as_array().unwrap().len());

    // B2. A different takeover at each host: merged as they are (within the receiver's limit),
    // each host's receipt for its own takeover counts, and the recovery is accepted.
    let ta = next(&p.account, &p.genesis, json!({ "account": fresh()["publicKey"], "recovery": [] }));
    let tb = next(&p.account, &p.genesis, json!({ "account": fresh()["publicKey"], "recovery": [], "window": 25 }));
    let tc = next(&p.account, &p.genesis, json!({ "account": fresh()["publicKey"], "recovery": [], "window": 26 }));
    let rr = id_of(&r);
    let receipts: Vec<Value> = [
        sites.receipts(&actor, &id_of(&ta), &[T0 + H]),
        vec![ok(json!({ "op": "identity.receipt", "siteKey": sites.0[1], "site": HOSTS[1], "actor": actor, "operation": id_of(&tb), "seen": T0 + H }))],
        vec![ok(json!({ "op": "identity.receipt", "siteKey": sites.0[2], "site": HOSTS[2], "actor": actor, "operation": id_of(&tc), "seen": T0 + H }))],
        sites.receipts(&actor, &rr, &[T0 + 11 * H, T0 + 11 * H, T0 + 11 * H]),
    ]
    .concat();
    let out = resolve(&[&p.genesis, &ta, &tb, &tc, &r], &receipts, &sites, json!({}));
    assert_eq!(out["status"], "recovered");
    // Junk without keys doesn't count toward the receiver's limit.
    let mut flood = vec![p.genesis.clone(), r.clone()];
    for i in 0..2000 {
        let mut j = ta.clone();
        j["body"]["window"] = json!(24 + (i % 600));
        j["body"]["issued"] = json!(T0 + i);
        flood.push(j);
    }
    let refs: Vec<&Value> = flood.iter().collect();
    let out = resolve(&refs, &[], &sites, json!({}));
    assert_eq!(out["head"], rr.as_str());

    // A site whose own receipts are out of order is left out, even if another site saw the
    // replaced operation earlier.
    let (stolen, recovery) = takeover(&p);
    let (s, rv) = (id_of(&stolen), id_of(&recovery));
    let mixed: Vec<Value> = [sites.receipts(&actor, &s, &[T0, T0 + H, T0 + 20 * H]), sites.receipts(&actor, &rv, &[T0 + 10 * H, T0 + 10 * H, T0 + 15 * H])].concat();
    assert_eq!(resolve(&[&p.genesis, &stolen, &recovery], &mixed, &sites, json!({}))["status"], "manual");
    // A site that saw only a later operation on the replaced branch still counts.
    let a4 = fresh();
    let s2 = next(&p.account, &p.genesis, json!({ "account": a4["publicKey"], "recovery": [] }));
    let s3 = next(&a4, &s2, json!({ "window": 40 }));
    let partial: Vec<Value> = [
        sites.receipts(&actor, &id_of(&s2), &[T0 + H, T0 + H]),
        vec![ok(json!({ "op": "identity.receipt", "siteKey": sites.0[2], "site": HOSTS[2], "actor": actor, "operation": id_of(&s3), "seen": T0 + 2 * H }))],
        sites.receipts(&actor, &rv, &[T0 + 11 * H, T0 + 11 * H, T0 + 11 * H]),
    ]
    .concat();
    assert_eq!(resolve(&[&p.genesis, &s2, &s3, &recovery], &partial, &sites, json!({}))["status"], "recovered");
    // A decision naming an operation the log doesn't hold is reported.
    let out = resolve(&[&p.genesis, &stolen, &recovery], &[], &sites, json!({ "choice": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }));
    assert!(out["notes"].as_array().unwrap().iter().any(|n| n.as_str().unwrap().contains("couldn't be applied")));
}

/// Seventh review: receivers check each source separately and leave out a bad one, instead of
/// letting it make the merged log unreadable.
#[test]
fn sources_are_checked_one_at_a_time() {
    let p = person();
    let other = person();
    let actor = ok(json!({ "op": "identity.actorId", "genesis": p.genesis })).as_str().unwrap().to_string();
    let (stolen, recovery) = takeover(&p);
    let out = raw(json!({ "op": "identity.resolve", "expect": actor, "receipts": [], "siteKeys": {},
        "sources": [[p.genesis, stolen], [other.genesis], [p.genesis, recovery], []] }))
    .unwrap();
    let notes = out["sourceNotes"].as_array().unwrap();
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(notes[0].as_str().unwrap().starts_with("Source 2 left out"));
    // Both branches from the two good sources are there to judge.
    assert_eq!(out["status"], "manual");
    assert_eq!(out["candidates"].as_array().unwrap().len(), 2);
    // Nothing usable at all is an error, not an empty answer.
    assert!(raw(json!({ "op": "identity.resolve", "expect": actor, "sources": [[other.genesis]] })).is_err());
}
