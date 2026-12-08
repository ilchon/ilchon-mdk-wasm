mod common;
use common::*;
use serde_json::json;
#[test]
fn fi_13_welcome_hold() {
    let (mut a, ka) = ready();
    let room = empty_room(&mut a);
    let (mut b, kb) = ready();
    let event = kp(&mut b, &kb);
    let v = ok(
        &mut a,
        "room_invite",
        json!({"room_id":room,"kp_events":[event],"inbox_targets":{kb.public_key().to_hex():["wss://relay.example"]}}),
    );
    let r = &v["sign_requests"][0];
    let signed = sign(&mut a, &ka, r);
    assert!(
        signed["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["kind"] != "welcome")
    );
    let id = &v["obligations"][0]["id"];
    ok(
        &mut a,
        "attempts_begin",
        json!({"obligation_id":id,"target_indexes":[0],"now_ms":now()}),
    );
    ok(
        &mut a,
        "attempt_report",
        json!({"obligation_id":id,"target_index":0,"outcome":{"result":"rejected","prefix":"blocked"},"now_ms":now()}),
    );
    assert!(
        ok(&mut a, "obligations", json!({}))
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["kind"] != "welcome")
    );
}
#[test]
fn fi_15_refusal_record_survives_retire() {
    let (mut f, k) = ready();
    let at = now();
    let room=ok(&mut f,"room_create",json!({"members_kp_events":[],"name":"refusal","description":"","relays":["wss://one.example","wss://two.example"],"inbox_targets":{},"created_at":at/1000}))["room_id"].clone();
    let v = ok(&mut f, "room_self_update", json!({"room_id":room}));
    let id = &v["obligations"][0]["id"];
    ok(
        &mut f,
        "attempts_begin",
        json!({"obligation_id":id,"target_indexes":[0,1],"now_ms":at}),
    );
    for (index, outcome) in [
        (0, json!({"result":"accepted"})),
        (1, json!({"result":"rejected","prefix":"blocked"})),
    ] {
        ok(
            &mut f,
            "attempt_report",
            json!({"obligation_id":id,"target_index":index,"outcome":outcome,"now_ms":at}),
        );
    }
    assert!(
        ok(&mut f, "obligations", json!({}))
            .as_array()
            .unwrap()
            .is_empty()
    );
    let mut f = reopen(&mut f, &k);
    assert_eq!(
        call(&mut f, "room_self_update", json!({"room_id":room}))["detail"],
        "commit_delivery_hold"
    );
}
#[test]
fn relay_list_requests_use_nostr_tags() {
    let (mut f, _) = ready();
    let v = ok(
        &mut f,
        "relay_lists_prepare",
        json!({"write_relays":["wss://relay.example"],"inbox_relays":["wss://relay.example"],"targets":["wss://relay.example"],"created_at":now()/1000}),
    );
    assert_eq!(
        v["sign_requests"][0]["unsigned"]["tags"],
        json!([["r", "wss://relay.example", "write"]])
    );
    assert_eq!(
        v["sign_requests"][1]["unsigned"]["tags"],
        json!([["relay", "wss://relay.example"]])
    );
}

#[test]
fn invalid_invite_does_not_stage_commit() {
    let (mut a, _) = ready();
    let room = empty_room(&mut a);
    let (mut b, kb) = ready();
    let event = kp(&mut b, &kb);
    let before = ok(&mut a, "export_state", json!({}));
    let out = call(
        &mut a,
        "room_invite",
        json!({"room_id":room,"kp_events":[event],"inbox_targets":{}}),
    );
    assert_eq!(out["code"], "bad_input");
    assert!(
        before == ok(&mut a, "export_state", json!({})),
        "invalid invite changed durable state"
    );
}
