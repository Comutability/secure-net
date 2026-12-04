//! Draft SNIP-0012 (experimental, not accepted): site content policy, signing in to another site
//! with a Secure Net identity, and classifying deliveries for that policy. Nothing here changes
//! existing records or envelopes; applications use it only behind experimental settings.
use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::js::safe_int;
use crate::session::keys::Device;
use crate::signed::{sign, verify};
use crate::social::actor::verify_actor_document;

pub const SIGN_IN: &str = "auth.sign-in";
/// How far `issued` may be from the relying site's clock.
pub const SIGN_IN_SKEW_MS: i64 = 5 * 60_000;
const SIGN_IN_FIELDS: [&str; 6] = ["v", "actor", "device", "audience", "challenge", "issued"];
/// Activity types classified by their own name (SNIP-0012 section 2.1).
const OWN_CLASS: [&str; 4] = ["Like", "Follow", "Announce", "Flag"];

fn err(code: &'static str, msg: impl Into<String>) -> Error {
    Error::new(code, msg)
}

/// An origin as SNIP-0012 uses it: `https://host` with an optional port, lower case, no path.
fn origin_ok(o: &str) -> bool {
    let Some(rest) = o.strip_prefix("https://") else { return false };
    !rest.is_empty()
        && rest.len() <= 260
        && rest.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b':')
}

fn challenge_ok(c: &str) -> bool {
    c.len() == 43 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Sign in to `audience` (the relying site's origin) as `actor_id`, answering `challenge`.
pub fn sign_in_record(device: &Device, actor_id: &str, audience: &str, challenge: &str, now: i64) -> Result<Value> {
    if !origin_ok(audience) {
        return Err(err("BAD_INPUT", "audience must be an https origin"));
    }
    if !challenge_ok(challenge) {
        return Err(err("BAD_INPUT", "challenge must be 32 bytes, base64url"));
    }
    let body = json!({ "v": 1, "actor": actor_id, "device": device.kid, "audience": audience, "challenge": challenge, "issued": now });
    sign(SIGN_IN, &body, &device.sign)
}

/// The relying site's check (SNIP-0012 section 2.3, step 7), against an actor document fetched
/// again at this step. `expected_actor` and `min_seq` are the actor id and sequence number the
/// relying site pinned when the challenge started; both are required, so a sign-in can only
/// complete as the identity it began as. The caller still checks that the challenge was issued
/// to this browser and is spent.
pub fn verify_sign_in(record: &Value, actor_record: &Value, expected_actor: &str, audience: &str, challenge: &str, min_seq: i64, now: i64) -> Result<Value> {
    if min_seq < 1 {
        return Err(err("BAD_INPUT", "min_seq must be the pinned sequence number (1 or more)"));
    }
    if expected_actor.is_empty() {
        return Err(err("BAD_INPUT", "expected_actor must be the pinned actor id"));
    }
    let actor = verify_actor_document(actor_record, Some(expected_actor), None, min_seq)?;
    let b = &record["body"];
    let Some(obj) = b.as_object() else { return Err(err("BAD_MESSAGE", "Not a sign-in record")) };
    if record["kind"] != SIGN_IN || obj.len() != SIGN_IN_FIELDS.len() || !SIGN_IN_FIELDS.iter().all(|k| obj.contains_key(*k)) || b["v"] != 1 {
        return Err(err("BAD_MESSAGE", "Not a sign-in record"));
    }
    if b["actor"] != actor["id"] {
        return Err(err("UNTRUSTED", "The sign-in is for a different actor"));
    }
    if b["audience"] != audience {
        return Err(err("UNTRUSTED", "The sign-in is for a different site"));
    }
    if b["challenge"] != challenge {
        return Err(err("UNTRUSTED", "The sign-in answers a different challenge"));
    }
    let issued = safe_int(&b["issued"]).ok_or_else(|| err("BAD_MESSAGE", "issued must be a time"))?;
    if (issued - now).abs() > SIGN_IN_SKEW_MS {
        return Err(err("BAD_TIME", "The sign-in is too old or dated in the future"));
    }
    let device = b["device"].as_str().unwrap_or_default();
    let key = actor["devices"]["body"]["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|d| d["kid"] == device)
        .and_then(|d| d["sign"].as_str().map(str::to_string))
        .ok_or_else(|| err("UNTRUSTED", "The signing device isn't on the actor's current device list"))?;
    verify(record, |kid| (kid == device).then(|| key.clone()), Some(&[SIGN_IN])).map_err(|e| err("UNTRUSTED", format!("Sign-in: {}", e.message)))?;
    Ok(json!({ "actor": actor["id"], "handle": actor["handle"], "device": device, "seq": actor["seq"] }))
}

/// The one class of an item for accepting a delivery (SNIP-0012 section 2.1).
pub fn delivery_class(envelope: &Value) -> Result<String> {
    match envelope["mode"].as_str() {
        Some("direct") => return Ok("direct".into()),
        Some("audience") => return Ok("audience".into()),
        Some("group") => return Ok("group".into()),
        Some("public") => {}
        _ => return Err(err("BAD_INPUT", "Unknown envelope mode")),
    }
    let a = &envelope["activity"]["body"];
    let t = a["type"].as_str().ok_or_else(|| err("BAD_INPUT", "The activity has no type"))?;
    Ok(match t {
        "Create" if a["object"]["inReplyTo"].is_string() => "reply".into(),
        "Create" | "Update" => a["object"]["type"].as_str().ok_or_else(|| err("BAD_INPUT", "The object has no type"))?.to_string(),
        t if OWN_CLASS.contains(&t) => t.to_string(),
        other => other.to_string(),
    })
}

/// Shape problems in a site policy; empty when it's usable.
pub fn policy_problems(policy: &Value) -> Vec<String> {
    let mut p = Vec::new();
    if policy["v"] != 1 {
        p.push("v must be 1".to_string());
    }
    let rules_ok = |r: &Value| {
        ["show", "accept"].iter().all(|k| r[*k].as_array().is_some_and(|a| a.len() <= 200 && a.iter().all(|c| c.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 200))))
    };
    if !rules_ok(&policy["default"]) {
        p.push("default must have show and accept lists of class names".to_string());
    }
    match policy["sites"].as_object() {
        Some(m) => {
            for (host, r) in m {
                if !host_ok(host) || !rules_ok(r) {
                    p.push(format!("sites.{host} is invalid"));
                }
            }
        }
        None if policy.get("sites").is_some() => p.push("sites must be an object".to_string()),
        None => {}
    }
    if let Some(b) = policy.get("block") {
        if !b.as_array().is_some_and(|a| a.iter().all(|h| h.as_str().is_some_and(host_ok))) {
            p.push("block must be a list of hosts".to_string());
        }
    }
    p
}

// The same host form as handles (CVP-017), lower case, with an optional port.
fn host_ok(h: &str) -> bool {
    h == h.to_ascii_lowercase() && crate::wire::federation::host_ok(h)
}

/// SNIP-0012 section 2.2: may this site `accept` (or `show`) `class` from `host`?
/// `withdrawal_of_accepted` is true for an `Undo` or `Delete` of something accepted earlier,
/// which is always allowed. `host` is the authenticated sending host, or `None` only for sealed
/// sending, which hides it: a sealed delivery is then judged as `direct` by the default rule,
/// whatever its own class (SNIP-0012 section 2.2, rule 2). Returns `{ allowed, class, code? }`.
pub fn policy_decision(policy: &Value, host: Option<&str>, purpose: &str, class: &str, withdrawal_of_accepted: bool) -> Result<Value> {
    if purpose != "accept" && purpose != "show" {
        return Err(err("BAD_INPUT", "purpose is accept or show"));
    }
    if host.is_some_and(|h| !host_ok(h)) {
        return Err(err("BAD_INPUT", "host must be a lower-case host, as in handles"));
    }
    let class = if host.is_none() && purpose == "accept" { "direct" } else { class };
    let problems = policy_problems(policy);
    if !problems.is_empty() {
        return Err(err("BAD_INPUT", problems.join("; ")));
    }
    let deny = |code: &str| Ok(json!({ "allowed": false, "class": class, "code": code }));
    if withdrawal_of_accepted && purpose == "accept" {
        return Ok(json!({ "allowed": true, "class": class }));
    }
    // Sealed sending hides the sender, so only the default rule applies (host is None).
    if let Some(h) = host {
        if policy["block"].as_array().is_some_and(|a| a.iter().any(|b| b == h)) {
            return deny("BLOCKED");
        }
    }
    let rules = host.and_then(|h| policy["sites"].get(h)).unwrap_or(&policy["default"]);
    let list = rules[purpose].as_array().map(Vec::as_slice).unwrap_or_default();
    if list.iter().any(|c| c == "*" || c == class) {
        Ok(json!({ "allowed": true, "class": class }))
    } else {
        deny("POLICY")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::keys::{create_account, create_device, device_public, sign_device_list};
    use crate::social::actor::create_actor_document;

    fn setup() -> (Device, Value, String) {
        let account = create_account();
        let device = create_device();
        let devices = sign_device_list(&account, vec![device_public(&device)], 1, 1_000).unwrap();
        let actor = create_actor_document(&account, &json!({ "handle": "alice@chat.example.org", "devices": devices, "seq": 1, "now": 1_000 })).unwrap();
        let id = actor["body"]["id"].as_str().unwrap().to_string();
        (device, actor, id)
    }

    const AUD: &str = "https://card-canvas.example";
    const CH: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn sign_in_round_trip_and_refusals() {
        let (device, actor, id) = setup();
        let now = 2_000_000;
        let rec = sign_in_record(&device, &id, AUD, CH, now).unwrap();
        let ok = verify_sign_in(&rec, &actor, &id, AUD, CH, 1, now + 1000).unwrap();
        assert_eq!(ok["actor"], id.as_str());
        assert_eq!(ok["handle"], "alice@chat.example.org");
        assert_eq!(verify_sign_in(&rec, &actor, &id, "https://evil.example", CH, 1, now).unwrap_err().code, "UNTRUSTED");
        assert_eq!(verify_sign_in(&rec, &actor, &id, AUD, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", 1, now).unwrap_err().code, "UNTRUSTED");
        assert_eq!(verify_sign_in(&rec, &actor, &id, AUD, CH, 1, now + SIGN_IN_SKEW_MS + 1).unwrap_err().code, "BAD_TIME");
        let mut tampered = rec.clone();
        tampered["body"]["issued"] = json!(now + 1);
        assert_eq!(verify_sign_in(&tampered, &actor, &id, AUD, CH, 1, now).unwrap_err().code, "UNTRUSTED");
        let mut extra = rec.clone();
        extra["body"]["admin"] = json!(true);
        assert_eq!(verify_sign_in(&extra, &actor, &id, AUD, CH, 1, now).unwrap_err().code, "BAD_MESSAGE");
        // A device that isn't on the list, and another actor's document.
        let stranger = create_device();
        let rec2 = sign_in_record(&stranger, &id, AUD, CH, now).unwrap();
        assert_eq!(verify_sign_in(&rec2, &actor, &id, AUD, CH, 1, now).unwrap_err().code, "UNTRUSTED");
        let (_, other_actor, _) = setup();
        assert_eq!(verify_sign_in(&rec, &other_actor, &id, AUD, CH, 1, now).unwrap_err().code, "UNTRUSTED");
        // A rolled-back actor document is refused.
        assert!(verify_sign_in(&rec, &actor, &id, AUD, CH, 2, now).is_err());
        assert_eq!(sign_in_record(&device, &id, "http://card-canvas.example", CH, now).unwrap_err().code, "BAD_INPUT");
        // The floor and the pinned actor are required.
        assert_eq!(verify_sign_in(&rec, &actor, &id, AUD, CH, 0, now).unwrap_err().code, "BAD_INPUT");
        assert_eq!(verify_sign_in(&rec, &actor, "", AUD, CH, 1, now).unwrap_err().code, "BAD_INPUT");
    }

    #[test]
    fn classes_and_policy() {
        let public = |a: Value| json!({ "v": 1, "mode": "public", "activity": { "kind": "social.activity", "body": a } });
        assert_eq!(delivery_class(&public(json!({ "type": "Like", "object": "x" }))).unwrap(), "Like");
        assert_eq!(delivery_class(&public(json!({ "type": "Create", "object": { "type": "Note", "inReplyTo": "x" } }))).unwrap(), "reply");
        assert_eq!(delivery_class(&public(json!({ "type": "Create", "object": { "type": "example.cardcanvas.pokemoncard" } }))).unwrap(), "example.cardcanvas.pokemoncard");
        assert_eq!(delivery_class(&public(json!({ "type": "Move", "object": "x" }))).unwrap(), "Move");
        assert_eq!(delivery_class(&json!({ "v": 2, "mode": "direct" })).unwrap(), "direct");
        assert_eq!(delivery_class(&json!({ "v": 1, "mode": "audience" })).unwrap(), "audience");
        let policy = json!({ "v": 1, "updated": 1,
            "default": { "show": ["example.cardcanvas.pokemoncard"], "accept": [] },
            "sites": { "chat.example.org": { "show": ["Note"], "accept": ["Like", "reply"] } },
            "block": ["spam.example.net"] });
        assert!(policy_problems(&policy).is_empty());
        let d = |h: Option<&str>, p: &str, c: &str| policy_decision(&policy, h, p, c, false).unwrap();
        assert_eq!(d(Some("chat.example.org"), "accept", "Like")["allowed"], true);
        assert_eq!(d(Some("chat.example.org"), "accept", "reply")["allowed"], true);
        assert_eq!(d(Some("chat.example.org"), "accept", "direct")["code"], "POLICY");
        assert_eq!(d(Some("other.example.org"), "accept", "Like")["code"], "POLICY");
        assert_eq!(d(Some("other.example.org"), "show", "example.cardcanvas.pokemoncard")["allowed"], true);
        assert_eq!(d(Some("spam.example.net"), "show", "example.cardcanvas.pokemoncard")["code"], "BLOCKED");
        assert_eq!(d(None, "accept", "direct")["code"], "POLICY");
        // Sealed sending is judged as direct whatever its own class.
        assert_eq!(d(None, "accept", "group")["class"], "direct");
        // Hosts take the handle form, with a port; malformed or upper-case hosts are refused.
        let ported = json!({ "v": 1, "default": { "show": [], "accept": [] }, "sites": { "chat.example.org:8443": { "show": [], "accept": ["Like"] } } });
        assert!(policy_problems(&ported).is_empty());
        assert_eq!(policy_decision(&ported, Some("chat.example.org:8443"), "accept", "Like", false).unwrap()["allowed"], true);
        assert!(policy_decision(&policy, Some("Chat.Example.org"), "accept", "Like", false).is_err());
        assert!(policy_decision(&policy, Some("bad host"), "accept", "Like", false).is_err());
        assert_eq!(policy_decision(&policy, Some("spam.example.net"), "accept", "Like", true).unwrap()["allowed"], true);
        assert!(policy_decision(&json!({ "v": 2 }), None, "accept", "Like", false).is_err());
        assert!(policy_decision(&policy, None, "read", "Like", false).is_err());
    }
}
