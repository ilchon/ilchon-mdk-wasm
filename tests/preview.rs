mod common;
use common::*;
use serde_json::{Value, json};
#[test]
fn fi_4_preview_pure() {
    let (mut a, ka) = ready();
    let (mut b, kb) = ready();
    let event = kp(&mut b, &kb);
    let mut invitations = vec![];
    for _ in 0..2 {
        let v = ok(
            &mut a,
            "room_create",
            json!({"members_kp_events":[event],"name":"preview","description":"","relays":["wss://relay.example"],"inbox_targets":{kb.public_key().to_hex():["wss://relay.example"]},"created_at":now()/1000}),
        );
        let r = &v["sign_requests"][0];
        let signed = sign(&mut a, &ka, r);
        let wrap = &signed["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["kind"] == "welcome" && o["room_id"] == v["room_id"])
            .unwrap()["event"];
        invitations.push((v["room_id"].clone(),json!({"wrap_id":wrap["id"],"rumor":r["unsigned"],"seal_pubkey":ka.public_key().to_hex()})));
    }
    let revision = ok(&mut b, "state_revision", json!({}));
    let state = ok(&mut b, "export_state", json!({}));
    for _ in 0..61 {
        let v = ok(&mut b, "welcome_preview", invitations[0].1.clone());
        assert_eq!(v["room_id"], invitations[0].0);
        assert_eq!(ok(&mut b, "state_revision", json!({})), revision);
        assert_eq!(ok(&mut b, "export_state", json!({})), state);
    }
    for (room, input) in invitations {
        ok(&mut b, "welcome_join", input);
        let sent = send(&mut a, room.as_str().unwrap(), "after preview");
        let received = ok(
            &mut b,
            "ingest",
            json!({"event":sent["obligations"][0]["event"]}),
        );
        assert!(
            received["effects"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["content"] == "after preview")
        );
    }
}
#[test]
fn fi_21_welcome_preview_from_unwrapped() {
    let (mut f, k) = ready();
    let before = ok(&mut f, "export_state", json!({}));
    for rumor in [
        json!({"id":"ab".repeat(32),"pubkey":k.public_key().to_hex(),"created_at":1,"kind":445,"tags":[],"content":""}),
        Value::Null,
    ] {
        let out = call(
            &mut f,
            "welcome_preview",
            json!({"wrap_id":"ab".repeat(32),"rumor":rumor,"seal_pubkey":k.public_key().to_hex()}),
        );
        assert_eq!(out["code"], "bad_input");
        assert_eq!(ok(&mut f, "export_state", json!({})), before);
    }
}

#[test]
fn fi_21_invalid_welcome_payload_is_bad_input() {
    use nostr::prelude::*;
    let (mut f, k) = ready();
    let mut rumor = EventBuilder::new(Kind::Custom(444), "not base64")
        .tags([
            Tag::custom("e", ["ab".repeat(32)]),
            Tag::custom("relays", ["wss://relay.example"]),
        ])
        .finalize_unsigned(k.public_key());
    rumor.ensure_id();
    let before = ok(&mut f, "export_state", json!({}));
    let out = call(
        &mut f,
        "welcome_preview",
        json!({"wrap_id":"ab".repeat(32),"rumor":rumor,"seal_pubkey":k.public_key().to_hex()}),
    );
    assert_eq!(out["code"], "bad_input");
    assert_eq!(ok(&mut f, "export_state", json!({})), before);
}
