#![allow(dead_code)]
use ilchon_mdk_wasm::Facade;
use nostr::prelude::*;
use serde_json::{Value, json};
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
pub fn call(f: &mut Facade, name: &str, input: Value) -> Value {
    serde_json::from_str(&f.call(name, &input.to_string())).unwrap()
}
pub fn ok(f: &mut Facade, name: &str, input: Value) -> Value {
    let v = call(f, name, input);
    assert_eq!(v["ok"], true, "{name}: {v}");
    v["value"].clone()
}
pub fn sign(f: &mut Facade, k: &Keys, request: &Value) -> Value {
    let event: UnsignedEvent = serde_json::from_value(request["unsigned"].clone()).unwrap();
    let result = if request["purpose"] == "welcome_wrap" {
        let recipient = PublicKey::from_hex(request["recipient"].as_str().unwrap()).unwrap();
        let wrap = nostr::nips::nip59::GiftWrapBuilder::new(recipient, event)
            .finalize(k)
            .unwrap();
        json!({"request_id":request["request_id"],"wrap":wrap})
    } else {
        let event = event.finalize(k).unwrap();
        json!({"request_id":request["request_id"],"sig":event.sig.to_string()})
    };
    ok(f, "sign_complete", json!({"results":[result]}))
}
pub fn ready() -> (Facade, Keys) {
    let mut f = Facade::new();
    let k = Keys::generate();
    let v = ok(
        &mut f,
        "open",
        json!({"state":null,"now_ms":now(),"identity_pubkey":k.public_key().to_hex()}),
    );
    sign(&mut f, &k, &v["sign_requests"][0]);
    (f, k)
}
pub fn reopen(f: &mut Facade, k: &Keys) -> Facade {
    let state = ok(f, "export_state", json!({}));
    let mut g = Facade::new();
    let opened = ok(
        &mut g,
        "open",
        json!({"state":state,"now_ms":now(),"identity_pubkey":k.public_key().to_hex()}),
    );
    assert!(opened["hydration_rollbacks"].as_array().unwrap().is_empty());
    g
}
pub fn kp(f: &mut Facade, k: &Keys) -> Value {
    let v = ok(
        f,
        "key_package_publish",
        json!({"slot_d":"ab".repeat(32),"targets":["wss://relay.example"],"created_at":now()/1000}),
    );
    let id = v["sign_requests"][0]["unsigned"]["id"].clone();
    let v = sign(f, k, &v["sign_requests"][0]);
    v["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["id"] == id)
        .unwrap()["event"]
        .clone()
}
pub fn empty_room(f: &mut Facade) -> String {
    ok(f,"room_create",json!({"members_kp_events":[],"name":"room","description":"test","relays":["wss://relay.example"],"inbox_targets":{},"created_at":now()/1000}))["room_id"].as_str().unwrap().into()
}
pub fn pair() -> (Facade, Keys, Facade, Keys, String) {
    let (mut a, ka) = ready();
    let (mut b, kb) = ready();
    let kp = kp(&mut b, &kb);
    let v = ok(
        &mut a,
        "room_create",
        json!({"members_kp_events":[kp],"name":"room","description":"test","relays":["wss://relay.example"],"inbox_targets":{kb.public_key().to_hex():["wss://relay.example"]},"created_at":now()/1000}),
    );
    let request = &v["sign_requests"][0];
    let signed = sign(&mut a, &ka, request);
    let wrap = &signed["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["kind"] == "welcome")
        .unwrap()["event"];
    let input = json!({"wrap_id":wrap["id"],"rumor":request["unsigned"],"seal_pubkey":ka.public_key().to_hex()});
    ok(&mut b, "welcome_preview", input.clone());
    let joined = ok(&mut b, "welcome_join", input);
    assert_eq!(joined["room_id"], v["room_id"]);
    (a, ka, b, kb, v["room_id"].as_str().unwrap().into())
}
pub fn send(f: &mut Facade, room: &str, content: &str) -> Value {
    ok(
        f,
        "app_send",
        json!({"room_id":room,"kind":9,"content":content,"tags":[],"created_at":now()/1000}),
    )
}
