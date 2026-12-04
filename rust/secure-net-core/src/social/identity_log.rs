//! Draft SNIP-0013 (experimental, not accepted): identity logs, stable version 2 actor ids,
//! recovery keys, first-seen receipts, handles checked both ways and WebFinger answers.
//!
//! The person holds every key: the account key, every recovery key and every device key. Sites host
//! logs, issue handles and sign receipts; they never sign operations. Recovery is decided by each
//! app from the receipts it has (section 3.10, decision 1), so a decision here is one receiver's.
use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::{json, Map, Value};

use crate::bytes::sha256_b64u;
use crate::canonical::canonical_json;
use crate::error::{Error, Result};
use crate::js::safe_int;
use crate::session::keys::verify_device_list;
use crate::signed::{key_id, record_id, sign, verify, SigningKey};
use crate::social::actor::{handle_of, ACTOR};
use crate::social::vocabulary::ACTOR_TYPES;
use crate::wire::federation::norm_host;

pub const OPERATION: &str = "actor.operation";
pub const RECEIPT: &str = "actor.receipt";
const HOUR_MS: i64 = 3_600_000;
const MAX_OPS: usize = 1000;
const LINK_TYPES: [&str; 4] = ["activitypub", "atproto", "web", "secure-net"];
const OP_FIELDS: [&str; 12] = ["v", "prev", "seq", "account", "recovery", "window", "handles", "hosts", "links", "issued", "end", "from"];
/// Priority of the account key: lower than every recovery key (recovery key `i` has priority `i`).
const ACCOUNT: i64 = 100;

fn err(code: &'static str, msg: impl Into<String>) -> Error {
    Error::new(code, msg)
}

/// A quantum-resistant public key: a 32-byte Ed25519 key and a 1,952-byte ML-DSA-65 key, base64url,
/// joined by a full stop.
fn hybrid(v: &Value) -> Option<&str> {
    let k = v.as_str()?;
    let (ed, pq) = k.split_once('.')?;
    let ok = crate::bytes::from_b64u(ed).is_ok_and(|b| b.len() == 32) && crate::bytes::from_b64u(pq).is_ok_and(|b| b.len() == 1952);
    ok.then_some(k)
}

fn record_id_ok(v: &Value) -> bool {
    v.as_str().is_some_and(|s| s.len() == 43 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

fn actor_id_ok(v: &Value) -> bool {
    v.as_str().is_some_and(|s| s.len() == 22 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

/// A version 2 actor id: the first 22 base64url characters of
/// SHA-256("secure-net/actor-id/v2\n" + canonical genesis body).
pub fn actor_id(genesis: &Value) -> Result<String> {
    let mut bytes = b"secure-net/actor-id/v2\n".to_vec();
    bytes.extend(canonical_json(&genesis["body"])?.into_bytes());
    Ok(sha256_b64u(&bytes)[..22].to_string())
}

/// Shape rules for an operation body (SNIP-0013 section 3.1).
fn check_body(b: &Value) -> Result<()> {
    let Some(obj) = b.as_object() else { return Err(err("BAD_MESSAGE", "Not an identity operation")) };
    if let Some(k) = obj.keys().find(|k| !OP_FIELDS.contains(&k.as_str())) {
        return Err(err("BAD_MESSAGE", format!("Unknown member {k}")));
    }
    let genesis = b["prev"].is_null();
    if b["v"] != 1 || !obj.contains_key("prev") || !(genesis || record_id_ok(&b["prev"])) {
        return Err(err("BAD_MESSAGE", "Bad version or prev"));
    }
    match safe_int(&b["seq"]) {
        Some(1) if genesis => {}
        Some(n) if !genesis && n > 1 => {}
        _ => return Err(err("BAD_MESSAGE", "Bad seq")),
    }
    let Some(account) = hybrid(&b["account"]) else { return Err(err("BAD_MESSAGE", "The account key must be quantum-resistant")) };
    let Some(recovery) = b["recovery"].as_array().filter(|r| r.len() <= 4) else { return Err(err("BAD_MESSAGE", "At most 4 recovery keys")) };
    let mut seen = HashSet::from([account.to_string()]);
    for r in recovery {
        let Some(k) = hybrid(r) else { return Err(err("BAD_MESSAGE", "Recovery keys must be quantum-resistant")) };
        if !seen.insert(k.to_string()) {
            return Err(err("BAD_MESSAGE", "A key appears twice"));
        }
    }
    if !safe_int(&b["window"]).is_some_and(|w| (24..=720).contains(&w)) {
        return Err(err("BAD_MESSAGE", "window is 24 to 720 hours"));
    }
    let Some(handles) = b["handles"].as_array().filter(|h| (1..=4).contains(&h.len())) else { return Err(err("BAD_MESSAGE", "1 to 4 handles")) };
    for h in handles {
        if !h.as_str().is_some_and(|s| handle_of(h).as_deref() == Some(s)) {
            return Err(err("BAD_MESSAGE", "Bad handle"));
        }
    }
    let Some(hosts) = b["hosts"].as_array().filter(|h| (1..=3).contains(&h.len())) else { return Err(err("BAD_MESSAGE", "1 to 3 hosts")) };
    for h in hosts {
        if !h.as_str().is_some_and(|s| norm_host(s).as_deref() == Some(s)) {
            return Err(err("BAD_MESSAGE", "Bad host"));
        }
    }
    let Some(links) = b["links"].as_array().filter(|l| l.len() <= 16) else { return Err(err("BAD_MESSAGE", "At most 16 links")) };
    for l in links {
        let ok = l.as_object().is_some_and(|o| o.len() == 2)
            && l["type"].as_str().is_some_and(|t| LINK_TYPES.contains(&t))
            && l["id"].as_str().is_some_and(|i| !i.is_empty() && i.len() <= 500);
        if !ok {
            return Err(err("BAD_MESSAGE", "Bad link"));
        }
    }
    if safe_int(&b["issued"]).is_none() {
        return Err(err("BAD_MESSAGE", "Bad issued time"));
    }
    if b.get("end").is_some() && b["end"] != true {
        return Err(err("BAD_MESSAGE", "end is true or absent"));
    }
    if b.get("from").is_some() && !(genesis && actor_id_ok(&b["from"])) {
        return Err(err("BAD_MESSAGE", "from is a version 1 actor id, on genesis only"));
    }
    Ok(())
}

/// The first operation. `p`: `{ recovery, window, handles, hosts, links, from, now }`.
pub fn genesis(account: &SigningKey, p: &Value) -> Result<Value> {
    let mut body = json!({
        "v": 1, "prev": null, "seq": 1, "account": account.public_key,
        "recovery": p.get("recovery").cloned().unwrap_or(json!([])), "window": p.get("window").cloned().unwrap_or(json!(72)),
        "handles": p["handles"], "hosts": p["hosts"], "links": p.get("links").cloned().unwrap_or(json!([])), "issued": p["now"],
    });
    if let Some(f) = p.get("from") {
        body["from"] = f.clone();
    }
    check_body(&body)?;
    sign(OPERATION, &body, account)
}

/// The priority of the key that signed `op`, as named in `prev`: recovery key `i` is `i`, the
/// account key is lower than all of them. None if neither signed it.
fn signer_priority(op: &Value, prev: &Value) -> Option<i64> {
    let kid = op["sig"]["kid"].as_str()?;
    if key_id(prev["account"].as_str()?).ok()? == kid {
        return Some(ACCOUNT);
    }
    prev["recovery"].as_array()?.iter().position(|r| r.as_str().and_then(|k| key_id(k).ok()).as_deref() == Some(kid)).map(|i| i as i64)
}

/// The next operation after `prev`, signed by `signer` (its account key or one of its recovery
/// keys). `changes` replaces any of `account`, `recovery`, `window`, `handles`, `hosts`, `links`, `end`.
pub fn next(signer: &SigningKey, prev: &Value, changes: &Value, now: i64) -> Result<Value> {
    let pb = &prev["body"];
    if pb["end"] == true {
        return Err(err("BAD_INPUT", "This identity has ended"));
    }
    let mut body = pb.clone();
    let obj = body.as_object_mut().ok_or_else(|| err("BAD_INPUT", "prev isn't an operation"))?;
    obj.remove("from");
    for k in ["account", "recovery", "window", "handles", "hosts", "links", "end"] {
        if let Some(v) = changes.get(k) {
            obj.insert(k.into(), v.clone());
        }
    }
    obj.insert("prev".into(), json!(record_id(prev)?));
    let seq = safe_int(&pb["seq"]).unwrap_or(0) + 1;
    if seq as usize > MAX_OPS {
        return Err(err("BAD_INPUT", format!("A log holds at most {MAX_OPS} operations; this version can't extend it further")));
    }
    obj.insert("seq".into(), json!(seq));
    obj.insert("issued".into(), json!(now));
    check_body(&body)?;
    let op = sign(OPERATION, &body, signer)?;
    if signer_priority(&op, pb).is_none() {
        return Err(err("BAD_INPUT", "Only the account key or a recovery key named in the previous operation may sign"));
    }
    Ok(op)
}

struct Node {
    record: Value,
    parent: Option<String>,
    /// Priority of the signer relative to the parent (genesis: the account key).
    priority: i64,
    /// The signer's public key.
    signer: String,
    children: Vec<String>,
}

/// A checked identity log: every operation verified against the keys of the one before it.
pub struct Log {
    pub actor: String,
    genesis: String,
    nodes: HashMap<String, Node>,
}

/// Check every operation of a log (in any order; forks allowed). Returns the checked log.
pub fn verify_log(ops: &[Value]) -> Result<Log> {
    if ops.is_empty() || ops.len() > MAX_OPS {
        return Err(err("BAD_LOG", format!("A log has 1 to {MAX_OPS} operations")));
    }
    let mut by_id: BTreeMap<String, &Value> = BTreeMap::new();
    for op in ops {
        if op["kind"] != OPERATION {
            return Err(err("BAD_LOG", "Not an identity operation"));
        }
        // Only kind, body and one signature: anything else would change the record id unsigned.
        let strict = op.as_object().is_some_and(|o| o.keys().all(|k| ["kind", "body", "sig"].contains(&k.as_str())))
            && op["sig"].as_object().is_some_and(|o| o.keys().all(|k| ["kid", "alg", "value", "pq"].contains(&k.as_str())));
        if !strict {
            return Err(err("BAD_LOG", "An operation carries members its signature doesn't cover"));
        }
        check_body(&op["body"])?;
        by_id.insert(record_id(op)?, op);
    }
    let geneses: Vec<_> = by_id.iter().filter(|(_, o)| o["body"]["prev"].is_null()).collect();
    if geneses.len() != 1 {
        return Err(err("BAD_LOG", "A log has exactly one genesis"));
    }
    let (gid, g) = (geneses[0].0.clone(), *geneses[0].1);
    let account = g["body"]["account"].as_str().unwrap_or_default().to_string();
    let gkid = key_id(&account)?;
    verify(g, |k| (k == gkid).then(|| account.clone()), Some(&[OPERATION])).map_err(|e| err("UNTRUSTED", format!("Genesis: {}", e.message)))?;
    let mut nodes = HashMap::from([(gid.clone(), Node { record: g.clone(), parent: None, priority: ACCOUNT, signer: account.clone(), children: vec![] })]);
    let mut rest: Vec<(&String, &&Value)> = by_id.iter().filter(|(id, _)| **id != gid).collect();
    rest.sort_by_key(|(_, o)| safe_int(&o["body"]["seq"]).unwrap_or(0));
    for (id, op) in rest {
        let prev = op["body"]["prev"].as_str().unwrap_or_default().to_string();
        let Some(parent) = nodes.get(&prev) else { return Err(err("BAD_LOG", "An operation's prev isn't in the log")) };
        let pb = parent.record["body"].clone();
        if pb["end"] == true {
            return Err(err("BAD_LOG", "Nothing may follow an ended identity"));
        }
        if safe_int(&op["body"]["seq"]) != safe_int(&pb["seq"]).map(|s| s + 1) {
            return Err(err("BAD_LOG", "seq isn't continuous"));
        }
        let priority = signer_priority(op, &pb).ok_or_else(|| err("UNTRUSTED", "Signed by a key the previous operation doesn't name"))?;
        let mut keys = HashMap::new();
        for k in std::iter::once(&pb["account"]).chain(pb["recovery"].as_array().into_iter().flatten()) {
            if let Some(k) = k.as_str() {
                keys.insert(key_id(k)?, k.to_string());
            }
        }
        verify(op, |k| keys.get(k).cloned(), Some(&[OPERATION])).map_err(|e| err("UNTRUSTED", format!("Operation {}: {}", op["body"]["seq"], e.message)))?;
        nodes.get_mut(&prev).unwrap().children.push(id.clone());
        let signer = if priority == ACCOUNT { pb["account"].as_str() } else { pb["recovery"][priority as usize].as_str() }.unwrap_or_default().to_string();
        nodes.insert(id.clone(), Node { record: (*op).clone(), parent: Some(prev), priority, signer, children: vec![] });
    }
    for n in nodes.values_mut() {
        n.children.sort();
    }
    Ok(Log { actor: actor_id(g)?, genesis: gid, nodes })
}

impl Log {
    fn subtree(&self, id: &str) -> Vec<String> {
        let mut out = vec![id.to_string()];
        let mut i = 0;
        while i < out.len() {
            out.extend(self.nodes[&out[i]].children.iter().cloned());
            i += 1;
        }
        out
    }

    fn is_ancestor_or_self(&self, a: &str, b: &str) -> bool {
        let mut cur = b.to_string();
        loop {
            if a == cur {
                return true;
            }
            match self.nodes.get(&cur).and_then(|n| n.parent.clone()) {
                Some(p) => cur = p,
                None => return false,
            }
        }
    }

    pub fn contains(&self, id: &str) -> bool {
        self.nodes.contains_key(id)
    }
}

/// A site's receipt that it first received operation `op` of `actor` at `seen` (milliseconds).
pub fn receipt(site_key: &SigningKey, site: &str, actor: &str, op: &str, seen: i64) -> Result<Value> {
    let site = norm_host(site).filter(|h| h == site).ok_or_else(|| err("BAD_INPUT", "Bad site host"))?;
    sign(RECEIPT, &json!({ "v": 1, "actor": actor, "op": op, "site": site, "seen": seen }), site_key)
}

/// `(site, op) -> seen` from receipts signed by the sites' keys (`site_keys`: host -> public key),
/// one per site and operation. A site that signed two different times for one operation is left
/// out entirely, and named in the returned list.
pub fn receipt_times(receipts: &[Value], site_keys: &Value, actor: &str) -> (HashMap<(String, String), i64>, Vec<String>) {
    let mut times: HashMap<(String, String), i64> = HashMap::new();
    let mut liars = HashSet::new();
    for r in receipts {
        let b = &r["body"];
        let (Some(site), Some(op), Some(seen)) = (b["site"].as_str(), b["op"].as_str(), safe_int(&b["seen"])) else { continue };
        if b["v"] != 1 || b["actor"] != actor {
            continue;
        }
        let Some(public) = site_keys[site].as_str() else { continue };
        let Ok(kid) = key_id(public) else { continue };
        if verify(r, |k| (k == kid).then(|| public.to_string()), Some(&[RECEIPT])).is_err() {
            continue;
        }
        let key = (site.to_string(), op.to_string());
        match times.get(&key) {
            Some(t) if *t != seen => {
                liars.insert(site.to_string());
            }
            _ => {
                times.insert(key, seen);
            }
        }
    }
    times.retain(|(site, _), _| !liars.contains(site));
    let mut liars: Vec<_> = liars.into_iter().collect();
    liars.sort();
    (times, liars)
}

/// The registrable domain of a host, approximately: its last two labels, or three under common
/// two-level public suffixes (co.uk, com.au and the like). Without the full Public Suffix List this
/// can merge two independent sites under an unusual suffix, which only makes recovery more cautious.
pub fn registrable_domain(host: &str) -> String {
    const TWO_LEVEL: [&str; 12] = ["co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "co.za"];
    let labels: Vec<&str> = host.split('.').collect();
    let take = if labels.len() >= 3 && TWO_LEVEL.contains(&labels[labels.len() - 2..].join(".").as_str()) { 3 } else { 2 };
    labels[labels.len().saturating_sub(take)..].join(".")
}

enum Verdict {
    Accept,
    Manual(String),
}

/// Section 3.2: may recovery operation `r` replace branch `b`, both children of fork point `f`?
fn judge(log: &Log, f: &Value, r: &str, b: &str, times: &HashMap<(String, String), i64>, witnesses: &[String], notes: &mut Vec<String>) -> Verdict {
    // Priorities are judged by the fork point's keys: a key added on the replaced branch ranks
    // below every key the fork point names.
    let at_fork = |key: &str| -> i64 {
        if f["account"].as_str() == Some(key) {
            return ACCOUNT;
        }
        f["recovery"].as_array().and_then(|r| r.iter().position(|k| k.as_str() == Some(key))).map_or(ACCOUNT + 1, |i| i as i64)
    };
    let rp = at_fork(&log.nodes[r].signer);
    if log.subtree(b).iter().any(|id| at_fork(&log.nodes[id].signer) <= rp) {
        return Verdict::Manual("The replaced branch was signed by a key of equal or higher priority".into());
    }
    let window = safe_int(&f["window"]).unwrap_or(72) * HOUR_MS;
    let mut sites: Vec<String> = f["hosts"].as_array().into_iter().flatten().filter_map(|h| h.as_str().map(str::to_string)).collect();
    sites.extend(witnesses.iter().cloned());
    sites.sort();
    sites.dedup();
    // One delay per registrable domain: several hosts of one domain are one observer. Where they
    // disagree, the longest delay counts (the cautious choice).
    let mut by_domain: BTreeMap<String, i64> = BTreeMap::new();
    for s in &sites {
        if let (Some(tb), Some(tr)) = (times.get(&(s.clone(), b.to_string())), times.get(&(s.clone(), r.to_string()))) {
            if tr < tb {
                notes.push(format!("{s} reports the recovery before the operation it replaces, and is left out"));
            } else {
                let d = by_domain.entry(registrable_domain(s)).or_insert(tr - tb);
                *d = (*d).max(tr - tb);
            }
        }
    }
    let delays: Vec<i64> = by_domain.into_values().collect();
    if delays.len() < 3 {
        return Verdict::Manual(format!("Only {} independent sites saw both operations; three are needed", delays.len()));
    }
    if delays.iter().any(|d| *d >= window) {
        return Verdict::Manual("A site saw the recovery a full window or more after the operation it replaces".into());
    }
    // Every counted delay is now under the window, so their median is too (section 3.2); a late
    // recovery never gets here, it goes to the person (section 3.10, decision 3).
    Verdict::Accept
}

/// Decide which branch of a log this receiver follows (SNIP-0013 sections 3.2, 3.3 and 3.10).
/// `o`: `{ witnesses: [host], pinned: <op id>, choice: <op id> }` where `choice` is the person's
/// decision on a manual fork. Returns `{ actor, status, head, seq, state, notes, candidates }`;
/// status is `ok`, `recovered`, `manual` or `refused`. With `manual` and no head, the person must
/// choose between `candidates`. Finality (section 3.2) is the app's to track: it keeps the branches
/// and receipts, and stops calling this for a fork once the decision is final.
pub fn resolve(log: &Log, times: &HashMap<(String, String), i64>, o: &Value) -> Value {
    let witnesses: Vec<String> = o["witnesses"].as_array().into_iter().flatten().filter_map(|w| w.as_str().map(str::to_string)).collect();
    if let Some(p) = o["pinned"].as_str().filter(|p| !log.contains(p)) {
        return json!({ "actor": log.actor, "status": "refused", "head": null, "notes": [format!("The log doesn't contain the pinned head {p}")], "candidates": [] });
    }
    let pinned = o["pinned"].as_str();
    let choice = o["choice"].as_str().filter(|c| log.contains(c));
    let mut notes = vec![];
    let mut replaced: Vec<String> = vec![];
    let mut status = "ok";
    let mut conflicts: Vec<Value> = vec![];
    let mut cur = log.genesis.clone();
    loop {
        let children = log.nodes[&cur].children.clone();
        if children.is_empty() {
            break;
        }
        if children.len() == 1 {
            cur = children[0].clone();
            continue;
        }
        let leaves = |c: &String| json!(log.subtree(c).into_iter().filter(|id| log.nodes[id].children.is_empty()).collect::<Vec<_>>());
        let f = log.nodes[&cur].record["body"].clone();
        let follow = |want: Option<&str>| want.and_then(|w| children.iter().find(|c| log.is_ancestor_or_self(c, w)).cloned());
        let verdict = if children.len() > 2 {
            Verdict::Manual("More than two branches fork here".into())
        } else {
            let (a, b) = (&children[0], &children[1]);
            let (pa, pb) = (log.nodes[a].priority, log.nodes[b].priority);
            if pa == pb {
                Verdict::Manual("Two branches were signed by the same key".into())
            } else {
                let (r, other) = if pa < pb { (a, b) } else { (b, a) };
                match judge(log, &f, r, other, times, &witnesses, &mut notes) {
                    Verdict::Accept => {
                        replaced.push(other.clone());
                        status = "recovered";
                        cur = r.clone();
                        continue;
                    }
                    m => m,
                }
            }
        };
        let Verdict::Manual(why) = verdict else { unreachable!() };
        notes.push(why);
        // Manual: the person's choice wins, then whatever this receiver had pinned.
        // The conflict is always reported, even when a choice or pin decides which branch to follow.
        let candidates: Vec<Value> = children.iter().map(leaves).collect();
        conflicts.push(json!({ "forkPoint": cur, "candidates": candidates }));
        match follow(choice).or_else(|| follow(pinned)) {
            Some(next) => {
                status = "manual";
                cur = next;
            }
            None => {
                return json!({ "actor": log.actor, "status": "manual", "head": null, "forkPoint": cur, "notes": notes, "candidates": candidates, "conflicts": conflicts });
            }
        }
    }
    if let Some(p) = pinned {
        let on_path = log.is_ancestor_or_self(p, &cur);
        let was_replaced = replaced.iter().any(|r| log.is_ancestor_or_self(r, p));
        if !on_path && !was_replaced && choice.is_none() {
            notes.push("The log doesn't contain the pinned head and no recovery replaced it".into());
            return json!({ "actor": log.actor, "status": "refused", "head": null, "notes": notes, "candidates": [] });
        }
    }
    let state = &log.nodes[&cur].record["body"];
    json!({ "actor": log.actor, "status": status, "head": cur, "seq": state["seq"], "state": state, "notes": notes, "candidates": [], "conflicts": conflicts, "ended": state["end"] == true })
}

/// A version 2 actor document for a resolved log head. `p`: `{ type, name, summary, icon, devices,
/// former, discoverable, now }`.
pub fn actor_document(account: &SigningKey, resolved: &Value, p: &Value) -> Result<Value> {
    let state = &resolved["state"];
    if state["account"] != account.public_key.as_str() {
        return Err(err("BAD_INPUT", "That isn't the account key of this log head"));
    }
    let or = |k: &str, d: Value| p.get(k).cloned().unwrap_or(d);
    let mut body = json!({
        "v": 2, "type": or("type", json!("Person")), "id": resolved["actor"], "handle": state["handles"][0],
        "account": account.public_key, "log": { "seq": resolved["seq"], "head": resolved["head"] },
        "devices": p["devices"], "former": or("former", json!([])), "discoverable": or("discoverable", json!(true)), "updated": p["now"],
    });
    for k in ["name", "summary", "icon"] {
        if let Some(v) = p.get(k) {
            body[k] = v.clone();
        }
    }
    let doc = sign(ACTOR, &body, account)?;
    verify_actor_document(&doc, resolved)?;
    Ok(doc)
}

/// Check a version 2 actor document against this receiver's resolved log. Returns its body.
pub fn verify_actor_document(doc: &Value, resolved: &Value) -> Result<Value> {
    let b = &doc["body"];
    let state = &resolved["state"];
    if doc["kind"] != ACTOR || b["v"] != 2 {
        return Err(err("BAD_MESSAGE", "Not a version 2 actor document"));
    }
    if resolved["head"].is_null() {
        return Err(err("UNTRUSTED", "This identity's log isn't resolved here"));
    }
    if b["id"] != resolved["actor"] || b["account"] != state["account"] || b["log"] != json!({ "seq": resolved["seq"], "head": resolved["head"] }) {
        return Err(err("UNTRUSTED", "The document doesn't match the identity's log"));
    }
    if b["handle"] != state["handles"][0] {
        return Err(err("UNTRUSTED", "The document's handle isn't the log's primary handle"));
    }
    if !b["type"].as_str().is_some_and(|t| ACTOR_TYPES.contains(&t)) || safe_int(&b["updated"]).is_none() || !b["discoverable"].is_boolean() {
        return Err(err("BAD_MESSAGE", "Bad type, updated time or discoverable"));
    }
    let account = state["account"].as_str().unwrap_or_default().to_string();
    let kid = key_id(&account)?;
    verify(doc, |k| (k == kid).then(|| account.clone()), Some(&[ACTOR])).map_err(|e| err("UNTRUSTED", format!("Actor document: {}", e.message)))?;
    verify_device_list(&b["devices"], &account, 0)?;
    Ok(b.clone())
}

/// Whether `handle` counts for this actor: the domain points to the actor id (`pointer`, the
/// parsed `{ actor }` from HTTPS or DNS) and the resolved log lists the handle.
pub fn handle_check(handle: &str, pointer: &Value, resolved: &Value) -> Value {
    let Some(h) = handle_of(&json!(handle)) else { return json!({ "ok": false, "reason": "Not a handle" }) };
    if pointer["actor"] != resolved["actor"] {
        return json!({ "ok": false, "reason": "The domain points to a different identity" });
    }
    let listed = resolved["state"]["handles"].as_array().into_iter().flatten().any(|x| x.as_str() == Some(h.as_str()));
    if !listed {
        return json!({ "ok": false, "reason": "The identity's log doesn't list this handle" });
    }
    json!({ "ok": true, "handle": h, "primary": resolved["state"]["handles"][0] == h.as_str() })
}

/// The WebFinger (RFC 7033) answer for a handle (section 3.7). `activitypub` is the bridged
/// ActivityPub actor URL, if the site runs a bridge.
pub fn webfinger(handle: &str, actor_url: &str, activitypub: Option<&str>) -> Result<Value> {
    let h = handle_of(&json!(handle)).ok_or_else(|| err("BAD_INPUT", "Not a handle"))?;
    let mut links = vec![json!({ "rel": "self", "type": "application/secure-net-actor+json", "href": actor_url })];
    if let Some(ap) = activitypub {
        links.push(json!({ "rel": "self", "type": "application/activity+json", "href": ap }));
    }
    Ok(json!({ "subject": format!("acct:{h}"), "links": links }))
}

/// Links that verify both ways (section 3.7): `backlinks` maps `"<type> <id>"` to whether the other
/// side links back, as the app found out for that kind of link. Only those are shown as verified.
pub fn verified_links(resolved: &Value, backlinks: &Value) -> Value {
    let mut m = Map::new();
    for l in resolved["state"]["links"].as_array().into_iter().flatten() {
        if let (Some(t), Some(id)) = (l["type"].as_str(), l["id"].as_str()) {
            let k = format!("{t} {id}");
            m.insert(k.clone(), json!(backlinks[&k] == true));
        }
    }
    Value::Object(m)
}

/// Signing in (SNIP-0012 section 2.3) as a version 2 actor: the same checks as
/// `federation::verify_sign_in`, against the actor document and the receiver's resolved log.
pub fn verify_sign_in(record: &Value, doc: &Value, resolved: &Value, audience: &str, challenge: &str, now: i64) -> Result<Value> {
    use crate::social::federation::{SIGN_IN, SIGN_IN_SKEW_MS};
    if resolved["state"]["end"] == true {
        return Err(err("UNTRUSTED", "This identity has been retired"));
    }
    let actor = verify_actor_document(doc, resolved)?;
    let b = &record["body"];
    let fields = ["v", "actor", "device", "audience", "challenge", "issued"];
    let shape = record["kind"] == SIGN_IN && b.as_object().is_some_and(|o| o.len() == fields.len() && fields.iter().all(|f| o.contains_key(*f))) && b["v"] == 1;
    if !shape {
        return Err(err("BAD_MESSAGE", "Not a sign-in record"));
    }
    if b["actor"] != actor["id"] || b["audience"] != audience || b["challenge"] != challenge {
        return Err(err("UNTRUSTED", "The sign-in is for a different identity, site or challenge"));
    }
    let issued = safe_int(&b["issued"]).ok_or_else(|| err("BAD_MESSAGE", "issued must be a time"))?;
    if (issued - now).abs() > SIGN_IN_SKEW_MS {
        return Err(err("BAD_TIME", "The sign-in is too old or dated in the future"));
    }
    let device = b["device"].as_str().unwrap_or_default();
    let key = actor["devices"]["body"]["devices"].as_array().into_iter().flatten().find(|d| d["kid"] == device).and_then(|d| d["sign"].as_str().map(str::to_string)).ok_or_else(|| err("UNTRUSTED", "The signing device isn't on the actor's current device list"))?;
    verify(record, |kid| (kid == device).then(|| key.clone()), Some(&[SIGN_IN])).map_err(|e| err("UNTRUSTED", format!("Sign-in: {}", e.message)))?;
    Ok(json!({ "actor": actor["id"], "handle": actor["handle"], "device": device, "head": resolved["head"] }))
}
