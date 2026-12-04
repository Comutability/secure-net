//! Draft SNIP-0012 through the JSON API that the WebAssembly package exposes: create an account,
//! a device and an actor, sign in to a relying site, and evaluate a content policy.
use secure_net_core::api::call;
use serde_json::{json, Value};

const NOW: i64 = 1_800_000_000_000;
const AUD: &str = "https://card-canvas.example";
const CH: &str = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY";

fn ask(req: Value) -> Result<Value, String> {
    call(&req).map_err(|e| e.code.to_string())
}

#[test]
fn sign_in_and_policy_over_the_api() {
    let account = ask(json!({ "op": "createAccount" })).unwrap();
    let device = ask(json!({ "op": "createDevice" })).unwrap();
    let public = json!({ "kid": device["kid"], "sign": device["sign"]["publicKey"], "dh": device["dh"]["pk"] });
    let list = ask(json!({ "op": "signDeviceList", "account": account, "devices": [public], "seq": 1, "now": NOW })).unwrap();
    let actor = ask(json!({ "op": "social.createActor", "account": account, "params": { "handle": "alice@chat.example.org", "devices": list, "seq": 1, "now": NOW } })).unwrap();
    let id = actor["body"]["id"].clone();
    let rec = ask(json!({ "op": "social.signInRecord", "device": device, "actor": id, "audience": AUD, "challenge": CH, "now": NOW })).unwrap();
    let ok = ask(json!({ "op": "social.verifySignIn", "record": rec, "actorRecord": actor, "actorId": id, "audience": AUD, "challenge": CH, "minSeq": 1, "now": NOW + 60_000 })).unwrap();
    assert_eq!(ok["handle"], "alice@chat.example.org");
    assert_eq!(ask(json!({ "op": "social.verifySignIn", "record": rec, "actorRecord": actor, "actorId": id, "audience": "https://other.example", "challenge": CH, "minSeq": 1, "now": NOW })).unwrap_err(), "UNTRUSTED");
    assert_eq!(ask(json!({ "op": "social.verifySignIn", "record": rec, "actorRecord": actor, "actorId": id, "audience": AUD, "challenge": CH, "minSeq": 1, "now": NOW + 400_000 })).unwrap_err(), "BAD_TIME");
    let other = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI";
    assert_eq!(ask(json!({ "op": "social.verifySignIn", "record": rec, "actorRecord": actor, "actorId": id, "audience": AUD, "challenge": other, "minSeq": 1, "now": NOW })).unwrap_err(), "UNTRUSTED");
    // A rolled-back actor document, and a missing pinned sequence number, are refused.
    assert!(ask(json!({ "op": "social.verifySignIn", "record": rec, "actorRecord": actor, "actorId": id, "audience": AUD, "challenge": CH, "minSeq": 2, "now": NOW })).is_err());
    assert_eq!(ask(json!({ "op": "social.verifySignIn", "record": rec, "actorRecord": actor, "actorId": id, "audience": AUD, "challenge": CH, "now": NOW })).unwrap_err(), "BAD_INPUT");
    // A device that isn't on the actor's list.
    let stranger = ask(json!({ "op": "createDevice" })).unwrap();
    let rec2 = ask(json!({ "op": "social.signInRecord", "device": stranger, "actor": id, "audience": AUD, "challenge": CH, "now": NOW })).unwrap();
    assert_eq!(ask(json!({ "op": "social.verifySignIn", "record": rec2, "actorRecord": actor, "actorId": id, "audience": AUD, "challenge": CH, "minSeq": 1, "now": NOW })).unwrap_err(), "UNTRUSTED");

    let like = json!({ "v": 1, "mode": "public", "activity": { "kind": "social.activity", "body": { "type": "Like", "object": "x" } } });
    assert_eq!(ask(json!({ "op": "social.deliveryClass", "envelope": like })).unwrap(), "Like");
    let policy = json!({ "v": 1, "updated": NOW, "default": { "show": [], "accept": [] }, "sites": { "chat.example.org": { "show": ["Note"], "accept": ["Like", "reply"] } } });
    assert_eq!(ask(json!({ "op": "social.policyProblems", "policy": policy })).unwrap(), json!([]));
    assert_eq!(ask(json!({ "op": "social.policyDecision", "policy": policy, "host": "chat.example.org", "purpose": "accept", "class": "Like" })).unwrap()["allowed"], true);
    assert_eq!(ask(json!({ "op": "social.policyDecision", "policy": policy, "host": "chat.example.org", "purpose": "accept", "class": "direct" })).unwrap()["code"], "POLICY");
    assert_eq!(ask(json!({ "op": "social.policyDecision", "policy": policy, "host": 7, "purpose": "accept", "class": "Like" })).unwrap_err(), "BAD_INPUT");
    // A different actor than the one pinned when the challenge started is refused.
    assert_eq!(ask(json!({ "op": "social.verifySignIn", "record": rec, "actorRecord": actor, "actorId": "AAAAAAAAAAAAAAAAAAAAAA", "audience": AUD, "challenge": CH, "minSeq": 1, "now": NOW })).unwrap_err(), "UNTRUSTED");
}
