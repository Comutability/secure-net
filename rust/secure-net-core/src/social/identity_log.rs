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
/// How deep a log may grow (its highest seq), and how many operations a receiver keeps.
const MAX_OPS: usize = 1000;
/// A receiver reads at most `MAX_RAW` entries and accepts at most `MAX_INPUT` operations that check
/// out (signatures included), so three hosts' full logs (at most `HOST_MAX` each) always fit together.
const MAX_INPUT: usize = 16_000;
/// The most operations a host following SNIP-0013 ever serves for one identity: `HOST_TOTAL`, plus
/// one genesis spelling stored with its child at the limit, plus at most 1,000 one-operation
/// recovery branches past it. A source serving more is not following the rules (`verify_sources`).
pub const HOST_MAX: usize = 4_901;
/// The smallest lifetime limit a host may choose.
const MIN_HOST_TOTAL: usize = 100;
const MAX_RAW: usize = 50_000;
/// Hosts: at most this many operations stored over an identity's whole life, whatever is followed.
/// Past it, a host keeps only one-operation recovery branches, each forking earlier than every
/// operation it kept past the limit, so at most 1,000 more (`HOST_MAX` in all), and a recovery
/// from before a takeover always has room.
const HOST_TOTAL: usize = 3_900;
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
    let ok = canonical_b64u(ed).is_some_and(|b| b.len() == 32) && canonical_b64u(pq).is_some_and(|b| b.len() == 1952);
    ok.then_some(k)
}

/// Decoded bytes, only if `s` is the one canonical base64url spelling of them. The decoder ignores
/// leftover bits in the last character, so without this one signature or key has several spellings,
/// and each would give a record a different id.
fn canonical_b64u(s: &str) -> Option<Vec<u8>> {
    crate::bytes::from_b64u(s).ok().filter(|b| crate::bytes::b64u(b) == s)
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
        return Err(err("BAD_INPUT", format!("A log is at most {MAX_OPS} operations deep; this version can't extend it further")));
    }
    obj.insert("seq".into(), json!(seq));
    obj.insert("issued".into(), json!(now));
    check_body(&body)?;
    let op = sign(OPERATION, &body, signer)?;
    if signer_priority(&op, pb).is_some_and(|p| p < ACCOUNT) && body["account"] == pb["account"] {
        return Err(err("BAD_INPUT", "A recovery must replace the account key"));
    }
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
    /// Other spellings of the genesis (the same body, signed again), and their records.
    aliases: HashMap<String, String>,
    alias_records: Vec<Value>,
    /// Operations left out because they didn't check out (bad shape or signature, unknown prev,
    /// a parent that ended the identity, a broken seq, deeper than 1,000).
    pub dropped: usize,
}

/// The shape checks that don't depend on the rest of the log. Returns the record id.
fn well_formed(op: &Value) -> Option<String> {
    if op["kind"] != OPERATION {
        return None;
    }
    // Only kind, body and one signature: anything else would change the record id unsigned.
    let strict = op.as_object().is_some_and(|o| o.keys().all(|k| ["kind", "body", "sig"].contains(&k.as_str())))
        && op["sig"].as_object().is_some_and(|o| o.keys().all(|k| ["kid", "alg", "value", "pq"].contains(&k.as_str())));
    // Canonical base64url only: otherwise one signature has several spellings and so several ids.
    let canonical = |k: &str| op["sig"].get(k).is_none_or(|v| v.as_str().and_then(canonical_b64u).is_some());
    if !strict || !canonical("value") || !canonical("pq") || check_body(&op["body"]).is_err() {
        return None;
    }
    if safe_int(&op["body"]["seq"]).is_none_or(|s| s as usize > MAX_OPS) {
        return None;
    }
    record_id(op).ok()
}

/// Check every operation of a log (in any order; forks allowed). Returns the checked log.
/// The log must have one genesis body; use `verify_log_for` when the actor id is known.
pub fn verify_log(ops: &[Value]) -> Result<Log> {
    verify_log_for(ops, None)
}

/// Check a log for the actor `expect` (if given). Operations that don't check out are left out
/// (`Log::dropped`) rather than making the whole log unreadable, so one bad source can't poison a
/// receiver that merges what several hosts serve. Nothing valid is ever pruned: limits on size are
/// the hosts' job (`host_append`); a receiver refuses more than 16,000 operations that check out
/// (junk and duplicates don't count), and reads at most 50,000 entries.
pub fn verify_log_for(ops: &[Value], expect: Option<&str>) -> Result<Log> {
    if ops.is_empty() || ops.len() > MAX_RAW {
        return Err(err("BAD_LOG", format!("At most {MAX_RAW} entries")));
    }
    let mut by_id: BTreeMap<String, &Value> = BTreeMap::new();
    let mut dropped = 0;
    for op in ops {
        match well_formed(op) {
            Some(id) => {
                by_id.insert(id, op);
            }
            None => dropped += 1,
        }
    }
    let mut log = start(&by_id, expect)?;
    log.dropped += dropped;
    let mut rest: Vec<(i64, &String, &&Value)> = by_id.iter().filter(|(id, _)| !log.nodes.contains_key(*id) && !log.aliases.contains_key(*id)).map(|(id, op)| (safe_int(&op["body"]["seq"]).unwrap_or(0), id, op)).collect();
    rest.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    for (_, id, op) in rest {
        // An operation whose parent isn't here is dropped before any signature is checked.
        let prev = op["body"]["prev"].as_str().unwrap_or_default();
        if !log.nodes.contains_key(log.canon(prev)) || log.add(id, op).is_err() {
            log.dropped += 1;
        }
        // Stop checking signatures as soon as the limit is passed.
        if log.nodes.len() > MAX_INPUT {
            break;
        }
    }
    // Only operations that check out count, so junk and repeats can't push a log over the limit.
    if log.nodes.len() > MAX_INPUT {
        return Err(err("BAD_LOG", format!("More than {MAX_INPUT} valid operations; three hosts following SNIP-0013 never serve that many")));
    }
    for n in log.nodes.values_mut() {
        n.children.sort();
    }
    Ok(log)
}

/// Check what several sources serve for `expect`, one source at a time, and merge them in the order
/// given (SNIP-0013 section 3.1, "Receivers"): the hosts named at the head this receiver follows (or
/// at the genesis, on first contact) in their listed order, then witnesses. A source whose log
/// doesn't check out, or that serves more than a host following SNIP-0013 ever holds (`HOST_MAX`),
/// is left out; so is a source that would take the merged log past `MAX_INPUT`. Only operations that
/// checked out are merged. Returns the merged log and a note for every source left out.
pub fn verify_sources(sources: &[&[Value]], expect: &str) -> Result<(Log, Vec<String>)> {
    let mut merged: Vec<Value> = vec![];
    let mut seen: HashSet<String> = HashSet::new();
    let mut notes = vec![];
    for (i, src) in sources.iter().enumerate() {
        let log = match verify_log_for(src, Some(expect)) {
            Ok(l) => l,
            Err(e) => {
                notes.push(format!("Source {} left out: {}", i + 1, e.message));
                continue;
            }
        };
        let ops = log.ops();
        if ops.len() > HOST_MAX {
            notes.push(format!("Source {} left out: it serves {} operations, more than a host following SNIP-0013 ever holds", i + 1, ops.len()));
            continue;
        }
        let fresh: Vec<(String, Value)> = ops.into_iter().filter_map(|o| record_id(&o).ok().map(|id| (id, o))).filter(|(id, _)| !seen.contains(id)).collect();
        if seen.len() + fresh.len() > MAX_INPUT {
            notes.push(format!("Source {} left out: it would take the merged log past {MAX_INPUT} operations", i + 1));
            continue;
        }
        for (id, o) in fresh {
            seen.insert(id);
            merged.push(o);
        }
    }
    if merged.is_empty() {
        return Err(err("BAD_LOG", format!("No source served a usable log. {}", notes.join(" "))));
    }
    Ok((verify_log_for(&merged, Some(expect))?, notes))
}

/// The genesis: the one valid genesis (for `expect`, if given). Every genesis with that body is the
/// same operation, whoever re-signed it, so their children all hang off one node.
fn start(by_id: &BTreeMap<String, &Value>, expect: Option<&str>) -> Result<Log> {
    let mut found: Vec<(String, &Value, String)> = vec![];
    for (id, g) in by_id.iter().filter(|(_, o)| o["body"]["prev"].is_null()) {
        let account = g["body"]["account"].as_str().unwrap_or_default().to_string();
        let Ok(gkid) = key_id(&account) else { continue };
        if verify(g, |k| (k == gkid).then(|| account.clone()), Some(&[OPERATION])).is_err() {
            continue;
        }
        let actor = actor_id(g)?;
        if expect.is_none_or(|e| e == actor) {
            found.push((id.clone(), *g, actor));
        }
    }
    let mut actors: Vec<&String> = found.iter().map(|f| &f.2).collect();
    actors.sort();
    actors.dedup();
    if actors.len() != 1 {
        return Err(err("BAD_LOG", "A log has exactly one genesis"));
    }
    let (gid, g, actor) = found[0].clone();
    let account = g["body"]["account"].as_str().unwrap_or_default().to_string();
    let mut nodes = HashMap::from([(gid.clone(), Node { record: g.clone(), parent: None, priority: ACCOUNT, signer: account, children: vec![] })]);
    let mut aliases = HashMap::new();
    for (id, _, _) in &found[1..] {
        aliases.insert(id.clone(), gid.clone());
    }
    let alias_records = found[1..].iter().map(|f| f.1.clone()).collect();
    Ok(Log { actor, genesis: gid, nodes: std::mem::take(&mut nodes), aliases, alias_records, dropped: 0 })
}

impl Log {
    /// Attach `op` (already well formed) to its parent, checking seq, end and signer.
    fn add(&mut self, id: &str, op: &Value) -> std::result::Result<(), &'static str> {
        if self.nodes.contains_key(id) || self.aliases.contains_key(id) {
            return Ok(());
        }
        let (prev, priority, signer) = self.check(op)?;
        self.nodes.get_mut(&prev).ok_or("its prev isn't in the log")?.children.push(id.to_string());
        self.nodes.insert(id.to_string(), Node { record: op.clone(), parent: Some(prev), priority, signer, children: vec![] });
        Ok(())
    }

    /// Whether `op` would attach: its parent, signer priority and signer key.
    fn check(&self, op: &Value) -> std::result::Result<(String, i64, String), &'static str> {
        let raw = op["body"]["prev"].as_str().ok_or("a second genesis")?;
        let prev = self.aliases.get(raw).cloned().unwrap_or_else(|| raw.to_string());
        let pb = self.nodes.get(&prev).ok_or("its prev isn't in the log")?.record["body"].clone();
        if pb["end"] == true {
            return Err("nothing may follow an ended identity");
        }
        if safe_int(&op["body"]["seq"]) != safe_int(&pb["seq"]).map(|s| s + 1) {
            return Err("seq isn't continuous");
        }
        let priority = signer_priority(op, &pb).ok_or("signed by a key the previous operation doesn't name")?;
        if priority < ACCOUNT && op["body"]["account"] == pb["account"] {
            return Err("a recovery must replace the account key");
        }
        let mut keys = HashMap::new();
        for k in std::iter::once(&pb["account"]).chain(pb["recovery"].as_array().into_iter().flatten()) {
            if let Some(k) = k.as_str() {
                keys.insert(key_id(k).map_err(|_| "bad key")?, k.to_string());
            }
        }
        verify(op, |k| keys.get(k).cloned(), Some(&[OPERATION])).map_err(|_| "bad signature")?;
        let signer = if priority == ACCOUNT { pb["account"].as_str() } else { pb["recovery"][priority as usize].as_str() }.unwrap_or_default().to_string();
        Ok((prev, priority, signer))
    }
}

/// Hosts: at most this many recovery branches, unless a new one forks from an earlier point than
/// all of them (only someone holding a recovery key from before a takeover can do that).
const MAX_RECOVERY_BRANCHES: usize = 4;
/// Hosts: the first four branches to arrive may grow to this many operations before the host
/// follows them; a branch admitted because it forks earlier than all of them, to
/// `MAX_LATE_BRANCH_LEN` (room for a recovery and two more). So a host holds at most
/// 1,000 + 4 x 32 + 996 x 3 operations (under 4,200), whatever order branches arrive in.
const MAX_BRANCH_LEN: usize = 32;
const MAX_LATE_BRANCH_LEN: usize = 3;
/// Hosts: at most this many incoming operations per call.
const MAX_INCOMING: usize = 1000;

/// What a host holds after `host_append`.
pub struct Hosted {
    /// Every operation stored, in the order it was accepted (parents before children).
    pub ops: Vec<Value>,
    /// The head the host follows: the tip of its main chain.
    pub head: String,
    /// Record ids refused (empty strings for operations too malformed to have one).
    pub refused: Vec<String>,
    /// Valid operations refused at a point of the main chain, at most one per point in this call,
    /// as `{ op, prev }`. The host signs receipts for these too (keeping one per point), so it can
    /// witness a takeover it refused.
    pub noticed: Vec<Value>,
}

impl Log {
    /// Rebuild a node from a host's own storage, already checked when it was accepted.
    fn attach_trusted(&mut self, id: &str, op: &Value) -> bool {
        let Some(raw) = op["body"]["prev"].as_str() else { return false };
        let prev = self.canon(raw).to_string();
        let Some(parent) = self.nodes.get(&prev) else { return false };
        let pb = parent.record["body"].clone();
        let Some(priority) = signer_priority(op, &pb) else { return false };
        let signer = if priority == ACCOUNT { pb["account"].as_str() } else { pb["recovery"][priority as usize].as_str() }.unwrap_or_default().to_string();
        if let Some(p) = self.nodes.get_mut(&prev) {
            p.children.push(id.to_string());
        }
        self.nodes.insert(id.to_string(), Node { record: op.clone(), parent: Some(prev), priority, signer, children: vec![] });
        true
    }

    fn seq_of(&self, id: &str) -> i64 {
        safe_int(&self.nodes[id].record["body"]["seq"]).unwrap_or(0)
    }

    /// Another valid spelling of this log's genesis (the same body, signed again).
    fn is_genesis_twin(&self, op: &Value) -> bool {
        let g = &self.nodes[&self.genesis].record;
        op["body"]["prev"].is_null() && op["body"] == g["body"] && {
            let account = g["body"]["account"].as_str().unwrap_or_default().to_string();
            key_id(&account).is_ok_and(|kid| verify(op, |k| (k == kid).then(|| account.clone()), Some(&[OPERATION])).is_ok())
        }
    }
}

/// Hosts (SNIP-0013 "Size"): add `incoming` operations, in arrival order, to the `stored` log of
/// `actor`, whose main chain ends at `head` (the genesis if `None`). `stored` must be an earlier
/// `Hosted::ops`; it is trusted, not judged again, and nothing in it is ever removed. An operation
/// is kept only if it is valid and:
///
/// - **extends the head**: it becomes the new head (first come, first kept: a second child of an
///   old point on the main chain is refused, so equivocation can't grow the log);
/// - **starts a recovery branch**: signed by a recovery key its parent names, forking from the main
///   chain at a point with no recovery branch yet, while there are fewer than four such branches or
///   it forks earlier than all of them; or
/// - **extends a recovery branch**: added to its tip while the branch is short enough (32 for the
///   four branches that fork earliest, 3 for any other).
///
/// Another spelling of the genesis is kept only when an operation that is kept hangs off it, so
/// a re-signed genesis can't lock a new host out of the owner's log, nor grow it.
///
/// A host moves its head onto a recovery branch only when its app decides to (`resolve`, or the
/// person's decision), by passing that branch's tip as `head`; the branch is then its main chain.
pub fn host_append(stored: &[Value], head: Option<&str>, incoming: &[Value], actor: &str) -> Result<Hosted> {
    host_append_within(stored, head, incoming, actor, HOST_TOTAL)
}

/// As `host_append`, with a smaller lifetime limit than SNIP-0013's 3,900 (for hosts that keep less;
/// a larger one is capped at 3,900). The same limit must be used every time for one identity.
pub fn host_append_within(stored: &[Value], head: Option<&str>, incoming: &[Value], actor: &str, total: usize) -> Result<Hosted> {
    let total = total.clamp(MIN_HOST_TOTAL, HOST_TOTAL);
    if incoming.len() > MAX_INCOMING {
        return Err(err("BAD_INPUT", format!("At most {MAX_INCOMING} operations at a time")));
    }
    let mut log: Option<Log> = None;
    let mut ops = vec![];
    // Rebuild from storage, shallowest first (a stable sort keeps arrival order within a depth).
    let mut order: Vec<&Value> = stored.iter().collect();
    order.sort_by_key(|op| safe_int(&op["body"]["seq"]).unwrap_or(0));
    for op in order {
        let id = well_formed(op).ok_or_else(|| err("BAD_INPUT", "The stored log holds a malformed operation"))?;
        let attached = match log.as_mut() {
            None => {
                log = Some(start(&BTreeMap::from([(id, op)]), Some(actor))?);
                true
            }
            Some(l) if op["body"]["prev"].is_null() => {
                let twin = l.is_genesis_twin(op);
                if twin {
                    l.aliases.insert(id, l.genesis.clone());
                    l.alias_records.push(op.clone());
                }
                twin
            }
            Some(l) => l.attach_trusted(&id, op),
        };
        if !attached {
            return Err(err("BAD_INPUT", "The stored log isn't one host_append returned"));
        }
    }
    ops.extend(stored.iter().cloned());
    // Arrival order, for telling the first four branches from later ones.
    let mut arrived: HashMap<String, usize> = stored.iter().enumerate().filter_map(|(i, op)| well_formed(op).map(|id| (id, i))).collect();
    let mut refused = vec![];
    let mut noticed: Vec<Value> = vec![];
    let mut rest = incoming.iter();
    if log.is_none() {
        // The first valid genesis for this actor to arrive.
        for op in rest.by_ref() {
            let id = well_formed(op);
            if let Some(l) = id.as_ref().filter(|_| op["body"]["prev"].is_null()).and_then(|id| start(&BTreeMap::from([(id.clone(), op)]), Some(actor)).ok()) {
                log = Some(l);
                ops.push(op.clone());
                break;
            }
            refused.push(id.unwrap_or_default());
        }
    }
    let Some(mut log) = log else { return Err(err("BAD_LOG", "No genesis for this identity")) };
    let mut head = head.map(|h| log.canon(h).to_string()).unwrap_or_else(|| log.genesis.clone());
    if !log.nodes.contains_key(&head) {
        return Err(err("BAD_INPUT", "The head isn't in the stored log"));
    }
    let mut main: HashSet<String> = HashSet::new();
    let mut c = Some(head.clone());
    while let Some(id) = c {
        c = log.nodes[&id].parent.clone();
        main.insert(id);
    }
    // Genesis spellings in this batch, kept only if something kept hangs off them.
    let twins: HashMap<String, &Value> = incoming.iter().filter(|op| log.is_genesis_twin(op)).filter_map(|op| well_formed(op).map(|id| (id, op))).filter(|(id, _)| !log.contains(id)).collect();
    for op in rest {
        let Some(id) = well_formed(op) else {
            refused.push(String::new());
            continue;
        };
        if log.contains(&id) || twins.contains_key(&id) {
            continue;
        }
        let raw = op["body"]["prev"].as_str().unwrap_or_default().to_string();
        let new_twin = twins.get(&raw).copied();
        let prev = if new_twin.is_some() { log.genesis.clone() } else { log.canon(&raw).to_string() };
        if !log.nodes.contains_key(&prev) {
            refused.push(id);
            continue;
        }
        // Checks below see a supplied genesis spelling; it is kept only if the operation is.
        if new_twin.is_some() {
            log.aliases.insert(raw.clone(), log.genesis.clone());
        }
        let priority = signer_priority(op, &log.nodes[&prev].record["body"]);
        let recovery = priority.is_some_and(|p| p < ACCOUNT);
        // Past the lifetime limit, only a one-operation recovery branch that forks earlier than
        // every operation kept past the limit (see HOST_TOTAL).
        if ops.len() >= total {
            let past: i64 = ops[total.min(ops.len())..].iter().filter_map(|o| safe_int(&o["body"]["seq"])).min().unwrap_or(i64::MAX);
            let ok = recovery && main.contains(&prev) && prev != head && log.seq_of(&prev) + 1 < past && log.check(op).is_ok();
            if !ok {
                // A full host still witnesses a takeover it refuses.
                if main.contains(&prev) && !noticed.iter().any(|n| n["prev"] == prev.as_str()) && log.check(op).is_ok() {
                    noticed.push(json!({ "op": id, "prev": prev }));
                }
                if new_twin.is_some() {
                    log.aliases.remove(&raw);
                }
                refused.push(id);
                continue;
            }
        }
        let forks: Vec<String> = main.iter().filter(|m| log.nodes[*m].children.iter().any(|ch| !main.contains(ch) && log.nodes[ch].priority < ACCOUNT)).cloned().collect();
        let kind = if prev == head {
            Some("extend")
        } else if main.contains(&prev) {
            // A new recovery branch.
            let free_here = !forks.contains(&prev);
            let earliest = forks.iter().map(|f| log.seq_of(f)).min().unwrap_or(i64::MAX);
            (recovery && free_here && (forks.len() < MAX_RECOVERY_BRANCHES || log.seq_of(&prev) < earliest)).then_some("branch")
        } else {
            // The tip of a recovery branch that is still short enough.
            let mut root = prev.clone();
            while let Some(p) = log.nodes[&root].parent.clone().filter(|p| !main.contains(p)) {
                root = p;
            }
            // Every recovery-signed operation the host ever admitted, in arrival order (followed
            // branches included, so a branch's limit never changes when the head moves): a branch
            // whose root is among the first four gets the long limit.
            let mut roots: Vec<(usize, String)> = log
                .nodes
                .iter()
                .filter(|(_, n)| n.parent.is_some() && n.priority < ACCOUNT)
                .map(|(id, _)| (arrived.get(id).copied().unwrap_or(usize::MAX), id.clone()))
                .collect();
            roots.sort();
            let early = roots.iter().take(MAX_RECOVERY_BRANCHES).any(|(_, r)| *r == root);
            let limit = if early { MAX_BRANCH_LEN } else { MAX_LATE_BRANCH_LEN };
            let ok = log.nodes[&prev].children.is_empty() && log.nodes[&root].priority < ACCOUNT && log.subtree(&root).len() < limit;
            ok.then_some("tip")
        };
        if kind.is_none() {
            if main.contains(&prev) && !noticed.iter().any(|n| n["prev"] == prev.as_str()) && log.check(op).is_ok() {
                noticed.push(json!({ "op": id, "prev": prev }));
            }
            if new_twin.is_some() {
                log.aliases.remove(&raw);
            }
            refused.push(id);
            continue;
        }
        if log.add(&id, op).is_err() {
            if new_twin.is_some() {
                log.aliases.remove(&raw);
            }
            refused.push(id);
            continue;
        }
        if let Some(t) = new_twin {
            log.alias_records.push(t.clone());
            ops.push(t.clone());
        }
        arrived.insert(id.clone(), ops.len());
        if kind == Some("extend") {
            main.insert(id.clone());
            head = id;
        }
        ops.push(op.clone());
    }
    Ok(Hosted { ops, head, refused, noticed })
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
        self.nodes.contains_key(id) || self.aliases.contains_key(id)
    }

    /// The node id for `id`: other spellings of the genesis are the genesis.
    fn canon<'a>(&'a self, id: &'a str) -> &'a str {
        self.aliases.get(id).map_or(id, String::as_str)
    }

    /// Up to 16 leaves under `id`, for showing a branch to the person.
    fn some_leaves(&self, id: &str) -> Value {
        json!(self.subtree(id).into_iter().filter(|x| self.nodes[x].children.is_empty()).take(16).collect::<Vec<_>>())
    }

    /// The operations kept after pruning, shallowest first: what a host stores and serves.
    pub fn ops(&self) -> Vec<Value> {
        let mut v: Vec<(i64, &String, &Node)> = self.nodes.iter().map(|(id, n)| (safe_int(&n.record["body"]["seq"]).unwrap_or(0), id, n)).collect();
        v.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        v.into_iter().map(|(_, _, n)| n.record.clone()).chain(self.alias_records.iter().cloned()).collect()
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
    // One host on several ports is one observer; an IP literal is its own domain.
    if let Some(v6) = host.strip_prefix('[') {
        return format!("[{}]", v6.split(']').next().unwrap_or_default());
    }
    let host = match host.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    };
    if host.split('.').all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit())) {
        return host.to_string();
    }
    let labels: Vec<&str> = host.split('.').collect();
    let take = if labels.len() >= 3 && TWO_LEVEL.contains(&labels[labels.len() - 2..].join(".").as_str()) { 3 } else { 2 };
    labels[labels.len().saturating_sub(take)..].join(".")
}

enum Verdict {
    Accept,
    Manual(String),
}

/// Section 3.2: may recovery operation `r` replace branch `b`, both children of fork point `f`?
/// `others`: every other child of the fork point; their subtrees are what the recovery replaces.
fn judge(log: &Log, f: &Value, r: &str, others: &[String], times: &HashMap<(String, String), i64>, witnesses: &[String], notes: &mut Vec<String>) -> Verdict {
    // Priorities are judged by the fork point's keys: a key added on the replaced branch ranks
    // below every key the fork point names.
    let at_fork = |key: &str| -> i64 {
        if f["account"].as_str() == Some(key) {
            return ACCOUNT;
        }
        f["recovery"].as_array().and_then(|r| r.iter().position(|k| k.as_str() == Some(key))).map_or(ACCOUNT + 1, |i| i as i64)
    };
    let rp = at_fork(&log.nodes[r].signer);
    if others.iter().flat_map(|b| log.subtree(b)).any(|id| at_fork(&log.nodes[&id].signer) <= rp) {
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
    // Everything on the replaced branches counts as replaced, not only their first operations.
    let replaced: Vec<String> = others.iter().flat_map(|b| log.subtree(b)).collect();
    let first_seen = |s: &String| replaced.iter().filter_map(|b| times.get(&(s.clone(), b.clone()))).min().copied();
    // A site counts if it has receipts for a replaced operation and for the recovery, in order.
    let mut counted: Vec<(&String, i64, i64)> = vec![];
    for s in &sites {
        if let (Some(own), Some(tr)) = (first_seen(s), times.get(&(s.clone(), r.to_string()))) {
            if *tr < own {
                notes.push(format!("{s} reports the recovery before the operation it replaces, and is left out"));
            } else {
                counted.push((s, own, *tr));
            }
        }
    }
    // Delays run from the first time any counted site saw any replaced operation. A site that
    // isn't counted can't move that start; a counted site backdating its receipt only makes delays
    // longer, which goes to the person.
    let Some(tb) = counted.iter().map(|c| c.1).min() else {
        return Verdict::Manual("No counted site saw both the operations the recovery would replace and the recovery".into());
    };
    for (s, _, tr) in counted {
        let d = by_domain.entry(registrable_domain(s)).or_insert(tr - tb);
        *d = (*d).max(tr - tb);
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
    if let Some(e) = o["expect"].as_str().filter(|e| *e != log.actor) {
        return json!({ "actor": log.actor, "status": "refused", "head": null, "notes": [format!("This is the log of {}, not of {e}", log.actor)], "candidates": [] });
    }
    let pinned = o["pinned"].as_str().map(|p| log.canon(p));
    // The person's decisions (section 3.10, decision 4): final, so they win over any verdict.
    let choices: Vec<&str> = match &o["choice"] {
        Value::String(c) => vec![c.as_str()],
        Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    // A decision naming an operation this log doesn't hold is reported, never silently ignored.
    let missing: Vec<&str> = choices.iter().copied().filter(|c| !log.contains(c)).collect();
    let choices: Vec<&str> = choices.into_iter().filter(|c| log.contains(c)).map(|c| log.canon(c)).collect();
    let mut notes: Vec<String> = missing.iter().map(|m| format!("The decision for {m} couldn't be applied: this log doesn't hold it")).collect();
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
        let f = log.nodes[&cur].record["body"].clone();
        let follow = |want: Option<&str>| want.and_then(|w| children.iter().find(|c| log.is_ancestor_or_self(c, w)).cloned());
        // Conflicts name the fork point and its branches only, so a crafted log can't make this
        // answer huge; the leaves are listed (16 per branch at most) only where the person must choose.
        if let Some(next) = choices.iter().find_map(|c| follow(Some(c))) {
            notes.push(format!("Followed the person's decision at fork {cur}"));
            conflicts.push(json!({ "forkPoint": cur, "branches": children }));
            status = "manual";
            cur = next;
            continue;
        }
        // The single highest-priority child may replace all the others; a tie goes to the person.
        let top = children.iter().map(|c| log.nodes[c].priority).min().unwrap_or(ACCOUNT);
        let best: Vec<&String> = children.iter().filter(|c| log.nodes[*c].priority == top).collect();
        let verdict = if best.len() > 1 {
            Verdict::Manual("Two branches were signed by the same key".into())
        } else {
            let r = best[0].clone();
            let others: Vec<String> = children.iter().filter(|c| **c != r).cloned().collect();
            match judge(log, &f, &r, &others, times, &witnesses, &mut notes) {
                Verdict::Accept => {
                    replaced.extend(others);
                    status = "recovered";
                    cur = r;
                    continue;
                }
                m => m,
            }
        };
        let Verdict::Manual(why) = verdict else { unreachable!() };
        notes.push(why);
        // Manual: the person's choice wins, then whatever this receiver had pinned.
        // The conflict is always reported, even when a choice or pin decides which branch to follow.
        conflicts.push(json!({ "forkPoint": cur, "branches": children }));
        match follow(pinned) {
            Some(next) => {
                status = "manual";
                cur = next;
            }
            None => {
                let candidates: Vec<Value> = children.iter().map(|c| log.some_leaves(c)).collect();
                return json!({ "actor": log.actor, "status": "manual", "head": null, "forkPoint": cur, "notes": notes, "candidates": candidates, "conflicts": conflicts });
            }
        }
    }
    if let Some(p) = pinned {
        let on_path = log.is_ancestor_or_self(p, &cur);
        let was_replaced = replaced.iter().any(|r| log.is_ancestor_or_self(r, p));
        if !on_path && !was_replaced && choices.is_empty() {
            notes.push("The log doesn't contain the pinned head and no recovery replaced it".into());
            return json!({ "actor": log.actor, "status": "refused", "head": null, "notes": notes, "candidates": [] });
        }
    }
    let state = &log.nodes[&cur].record["body"];
    // If the head is the genesis, a pinned other spelling of it is the head this receiver knows.
    let head = match o["pinned"].as_str() {
        Some(p) if cur == log.genesis && log.canon(p) == cur => p.to_string(),
        _ => cur.clone(),
    };
    json!({ "actor": log.actor, "status": status, "head": head, "seq": state["seq"], "state": state, "notes": notes, "candidates": [], "conflicts": conflicts, "ended": state["end"] == true })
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
    if resolved["ended"] == true || state["end"] == true {
        return Err(err("UNTRUSTED", "This identity has ended"));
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
    if resolved["ended"] == true {
        return json!({ "ok": false, "reason": "This identity has ended" });
    }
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
    if resolved["ended"] == true {
        return json!({});
    }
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
