#![cfg(feature = "conformance")]
mod common;
use common::*;
use serde_json::json;
#[test]
fn fi_10_injected_clock() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let at = now();
    ok(&mut f, "set_clock_ms", json!({"ms":at}));
    let sent = send(&mut f, &room, "clock");
    let id = &sent["obligations"][0]["id"];
    ok(
        &mut f,
        "attempts_begin",
        json!({"obligation_id":id,"target_indexes":[0],"now_ms":at}),
    );
    ok(
        &mut f,
        "attempt_report",
        json!({"obligation_id":id,"target_index":0,"outcome":{"result":"unknown"},"now_ms":at}),
    );
    ok(&mut f, "set_clock_ms", json!({"ms":at+30000}));
    assert_eq!(
        ok(&mut f, "obligations", json!({}))[0]["targets"][0]["due_in_ms"],
        0
    );
    assert_eq!(
        call(&mut f, "wake_plan", json!({"now_ms":at}))["code"],
        "bad_input"
    );
}
#[test]
fn fi_19_commit_delivery_hold() {
    let (mut f, _) = ready();
    let at = now();
    let room=ok(&mut f,"room_create",json!({"members_kp_events":[],"name":"hold","description":"","relays":["wss://one.example","wss://two.example"],"inbox_targets":{},"created_at":at/1000}))["room_id"].clone();
    let v = ok(&mut f, "room_self_update", json!({"room_id":room}));
    let id = &v["obligations"][0]["id"];
    ok(
        &mut f,
        "attempts_begin",
        json!({"obligation_id":id,"target_indexes":[0],"now_ms":at}),
    );
    ok(
        &mut f,
        "attempt_report",
        json!({"obligation_id":id,"target_index":0,"outcome":{"result":"accepted"},"now_ms":at}),
    );
    ok(&mut f, "set_clock_ms", json!({"ms":at+59*60000}));
    assert_eq!(
        call(&mut f, "room_self_update", json!({"room_id":room}))["detail"],
        "commit_delivery_hold"
    );
    assert!(
        ok(&mut f, "wake_plan", json!({"now_ms":at+59*60000}))
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["why"] == "retry")
    );
    ok(&mut f, "set_clock_ms", json!({"ms":at+61*60000}));
    ok(&mut f, "room_self_update", json!({"room_id":room}));
}
#[test]
fn fi_28_no_periodic_self_update() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let at = now();
    let original = ok(&mut f, "room", json!({"room_id":room}))["epoch"].clone();
    for day in 1..=400 {
        let ms = at + day * 86400000;
        ok(&mut f, "set_clock_ms", json!({"ms":ms}));
        ok(&mut f, "wake_plan", json!({"now_ms":ms}));
        ok(&mut f, "advance", json!({"room_id":room,"now_ms":ms}));
    }
    assert_eq!(
        ok(&mut f, "room", json!({"room_id":room}))["epoch"],
        original
    );
    assert!(
        ok(&mut f, "obligations", json!({}))
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["kind"] != "commit")
    );
}

#[test]
fn fi_19_delivery_hold_starts_at_first_accepted_attempt() {
    let (mut f, _) = ready();
    let at = now();
    let room=ok(&mut f,"room_create",json!({"members_kp_events":[],"name":"late accept","description":"","relays":["wss://one.example","wss://two.example"],"inbox_targets":{},"created_at":at/1000}))["room_id"].clone();
    let commit = ok(&mut f, "room_self_update", json!({"room_id":room}));
    let id = &commit["obligations"][0]["id"];
    let accepted = at + 7200000;
    ok(&mut f, "set_clock_ms", json!({"ms":accepted}));
    ok(
        &mut f,
        "attempts_begin",
        json!({"obligation_id":id,"target_indexes":[0],"now_ms":accepted}),
    );
    ok(
        &mut f,
        "attempt_report",
        json!({"obligation_id":id,"target_index":0,"outcome":{"result":"accepted"},"now_ms":accepted}),
    );
    assert_eq!(
        call(&mut f, "room_self_update", json!({"room_id":room}))["detail"],
        "commit_delivery_hold"
    );
}
#[test]
fn key_package_check_uses_facade_clock_for_expiry() {
    let (mut f, k) = ready();
    let event = kp(&mut f, &k);
    let future = now() + 31 * 86400000;
    ok(&mut f, "set_clock_ms", json!({"ms":future}));
    let result = ok(
        &mut f,
        "key_package_check",
        json!({"event":event,"expected_pubkey":k.public_key().to_hex()}),
    );
    assert_eq!(result["ok"], false);
    assert!(
        result["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("kp_expired"))
    );
}
