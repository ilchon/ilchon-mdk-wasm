use ilchon_mdk_wasm::Facade;
use nostr::prelude::*;
use serde_json::{Value, json};

fn call(f: &mut Facade, name: &str, input: Value) -> Value {
    serde_json::from_str(&f.call(name, &input.to_string())).unwrap()
}
fn ok(f: &mut Facade, name: &str, input: Value) -> Value {
    let out = call(f, name, input);
    assert_eq!(out["ok"], true, "{name}: {out}");
    out["value"].clone()
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
fn keys() -> Keys {
    Keys::generate()
}
fn open(f: &mut Facade, k: &Keys, state: Value) -> Value {
    ok(
        f,
        "open",
        json!({"state":state,"now_ms":now(),"identity_pubkey":k.public_key().to_hex()}),
    )
}
fn complete(f: &mut Facade, k: &Keys, r: &Value) -> Value {
    let unsigned: UnsignedEvent = serde_json::from_value(r["unsigned"].clone()).unwrap();
    let signed = unsigned.finalize(k).unwrap();
    ok(
        f,
        "sign_complete",
        json!({"results":[{"request_id":r["request_id"],"sig":signed.sig.to_string()}]}),
    )
}
fn ready() -> (Facade, Keys) {
    let k = keys();
    let mut f = Facade::new();
    let opened = open(&mut f, &k, Value::Null);
    complete(&mut f, &k, &opened["sign_requests"][0]);
    (f, k)
}
fn publish(f: &mut Facade) -> Value {
    ok(
        f,
        "key_package_publish",
        json!({"slot_d":"ab".repeat(32),"targets":["wss://relay.example"],"created_at":now()/1000}),
    )
}

#[test]
fn fi_25_no_account_secret_in_facade() {
    let (mut f, k) = ready();
    let state = ok(&mut f, "export_state", json!({}));
    let bytes: Vec<u8> = serde_json::from_value(state).unwrap();
    let secret = k.secret_key().to_secret_bytes();
    assert!(!bytes.windows(32).any(|w| w == secret));
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains(&hex::encode(secret)[..16]));
    let out = call(
        &mut Facade::new(),
        "open",
        json!({"state":null,"now_ms":now(),"identity_pubkey":k.public_key().to_hex(),"secret_key":"forbidden"}),
    );
    assert_eq!(out["code"], "bad_input");
}

#[test]
fn fi_26_sign_complete_checks() {
    let (mut f, k) = ready();
    let p = publish(&mut f);
    let r = &p["sign_requests"][0];
    assert_eq!(r["purpose"], "event");
    assert_eq!(r["unsigned"]["kind"], 30443);
    assert_eq!(r["unsigned"]["pubkey"], k.public_key().to_hex());
    let mut unsigned: UnsignedEvent = serde_json::from_value(r["unsigned"].clone()).unwrap();
    unsigned.id = None;
    unsigned.ensure_id();
    assert_eq!(
        unsigned.id.unwrap().to_string(),
        r["unsigned"]["id"].as_str().unwrap()
    );
    assert!(
        ok(&mut f, "obligations", json!({}))
            .as_array()
            .unwrap()
            .is_empty()
    );
    let revision = ok(&mut f, "state_revision", json!({}));
    let bad = call(
        &mut f,
        "sign_complete",
        json!({"results":[{"request_id":r["request_id"],"sig":"00".repeat(64)}]}),
    );
    assert_eq!(bad["code"], "bad_input");
    assert_eq!(ok(&mut f, "state_revision", json!({})), revision);
    complete(&mut f, &k, r);
    let obligations = ok(&mut f, "obligations", json!({}));
    assert_eq!(obligations.as_array().unwrap().len(), 1);
    assert_eq!(obligations[0]["id"], r["unsigned"]["id"]);
}

#[test]
fn fi_27_pending_sign_survives_reopen() {
    let (mut f, k) = ready();
    let p = publish(&mut f);
    let state = ok(&mut f, "export_state", json!({}));
    let mut f = Facade::new();
    let reopened = open(&mut f, &k, state);
    assert_eq!(reopened["sign_requests"], p["sign_requests"]);
    complete(&mut f, &k, &p["sign_requests"][0]);
    let revision = ok(&mut f, "state_revision", json!({}));
    let unsigned: UnsignedEvent =
        serde_json::from_value(p["sign_requests"][0]["unsigned"].clone()).unwrap();
    let signed = unsigned.finalize(&k).unwrap();
    let out = call(
        &mut f,
        "sign_complete",
        json!({"results":[{"request_id":p["sign_requests"][0]["request_id"],"sig":signed.sig.to_string()}]}),
    );
    assert_eq!(out["code"], "bad_input");
    assert_eq!(ok(&mut f, "state_revision", json!({})), revision);
}

#[test]
fn fi_40_first_open_requires_identity_proof() {
    let mut f = Facade::new();
    let k = keys();
    let v = open(&mut f, &k, Value::Null);
    assert_eq!(v["status"], "needs_signature");
    assert_eq!(v["sign_requests"].as_array().unwrap().len(), 1);
    let r = &v["sign_requests"][0];
    assert_eq!(r["unsigned"]["kind"], 450);
    assert_eq!(call(&mut f, "rooms", json!({}))["code"], "not_ready");
    let v = complete(&mut f, &k, r);
    assert!(v["sign_requests"].as_array().unwrap().is_empty());
    assert!(
        ok(&mut f, "rooms", json!({}))
            .as_array()
            .unwrap()
            .is_empty()
    );
    let kp = publish(&mut f);
    assert_eq!(kp["sign_requests"][0]["unsigned"]["kind"], 30443);
}

#[test]
fn fi_41_stored_proof_reused_on_reopen() {
    let (mut f, k) = ready();
    let state = ok(&mut f, "export_state", json!({}));
    let mut f = Facade::new();
    let v = open(&mut f, &k, state);
    assert!(v["sign_requests"].as_array().unwrap().is_empty());
    ok(&mut f, "rooms", json!({}));
    let room=ok(&mut f,"room_create",json!({"members_kp_events":[],"name":"proof repair","description":"","relays":["wss://relay.example"],"inbox_targets":{},"created_at":now()/1000}))["room_id"].clone();
    let sent = ok(
        &mut f,
        "app_send",
        json!({"room_id":room,"kind":9,"tags":[],"content":"retained across proof repair","created_at":now()/1000}),
    );
    let state = ok(&mut f, "export_state", json!({}));
    let bytes: Vec<u8> = serde_json::from_value(state).unwrap();
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    db.deserialize_read_exact(
        "main",
        std::io::Cursor::new(&bytes[26..]),
        bytes.len() - 26,
        false,
    )
    .unwrap();
    let record: Vec<u8> = db
        .query_row("SELECT record FROM cgka_account_device_signers", [], |r| {
            r.get(0)
        })
        .unwrap();
    let mut record: Value = serde_json::from_slice(&record).unwrap();
    let signature_byte = record["account_identity_proof"][103].as_u64().unwrap();
    record["account_identity_proof"][103] = json!(signature_byte ^ 1);
    db.execute(
        "UPDATE cgka_account_device_signers SET record=?1",
        [serde_json::to_vec(&record).unwrap()],
    )
    .unwrap();
    let mut damaged = bytes[..26].to_vec();
    damaged.extend_from_slice(&db.serialize("main").unwrap());
    let mut f = Facade::new();
    let v = open(&mut f, &k, json!(damaged));
    assert_eq!(v["sign_requests"].as_array().unwrap().len(), 1);
    assert_eq!(v["sign_requests"][0]["unsigned"]["kind"], 450);
    complete(&mut f, &k, &v["sign_requests"][0]);
    assert!(
        ok(&mut f, "obligations", json!({}))
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["app_event_id"] == sent["app_event_id"])
    );
}

#[test]
fn fi_42_invalid_proof_keeps_request() {
    let mut f = Facade::new();
    let k = keys();
    let v = open(&mut f, &k, Value::Null);
    let r = &v["sign_requests"][0];
    let before = ok(&mut f, "export_state", json!({}));
    for id in [
        r["request_id"].as_str().unwrap().to_string(),
        "ff".repeat(32),
    ] {
        assert_eq!(
            call(
                &mut f,
                "sign_complete",
                json!({"results":[{"request_id":id,"sig":"00".repeat(64)}]})
            )["code"],
            "bad_input"
        );
        assert_eq!(ok(&mut f, "export_state", json!({})), before);
    }
    complete(&mut f, &k, r);
    let duplicate = complete(&mut f, &k, r);
    assert!(duplicate["sign_requests"].as_array().unwrap().is_empty());
}

#[test]
fn fi_43_pending_proof_survives_reopen() {
    let mut f = Facade::new();
    let k = keys();
    let v = open(&mut f, &k, Value::Null);
    let state = ok(&mut f, "export_state", json!({}));
    let mut f = Facade::new();
    let reopened = open(&mut f, &k, state);
    assert_eq!(reopened["sign_requests"], v["sign_requests"]);
    complete(&mut f, &k, &v["sign_requests"][0]);
}

#[test]
fn fi_26_sign_complete_rejects_wrong_welcome_recipient() {
    let (mut a, ka) = ready();
    let (mut b, kb) = ready();
    let p = publish(&mut b);
    let signed = complete(&mut b, &kb, &p["sign_requests"][0]);
    let kp = signed["obligations"][0]["event"].clone();
    let v = ok(
        &mut a,
        "room_create",
        json!({"members_kp_events":[kp],"name":"signature","description":"","relays":["wss://relay.example"],"inbox_targets":{kb.public_key().to_hex():["wss://relay.example"]},"created_at":now()/1000}),
    );
    let r = &v["sign_requests"][0];
    let unsigned: UnsignedEvent = serde_json::from_value(r["unsigned"].clone()).unwrap();
    let wrong = nostr::nips::nip59::GiftWrapBuilder::new(ka.public_key(), unsigned.clone())
        .finalize(&ka)
        .unwrap();
    let before = ok(&mut a, "export_state", json!({}));
    let bad = call(
        &mut a,
        "sign_complete",
        json!({"results":[{"request_id":r["request_id"],"wrap":wrong}]}),
    );
    assert_eq!(bad["code"], "bad_input");
    assert_eq!(ok(&mut a, "export_state", json!({})), before);
    let correct = nostr::nips::nip59::GiftWrapBuilder::new(kb.public_key(), unsigned)
        .finalize(&ka)
        .unwrap();
    let signed = ok(
        &mut a,
        "sign_complete",
        json!({"results":[{"request_id":r["request_id"],"wrap":correct}]}),
    );
    assert_eq!(signed["obligations"][0]["id"], correct.id.to_hex());
}
