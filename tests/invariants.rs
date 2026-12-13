mod common;
use common::*;
use serde_json::{Value, json};
fn obs(f: &mut ilchon_mdk_wasm::Facade) -> Value {
    ok(f, "obligations", json!({}))
}
fn begin(f: &mut ilchon_mdk_wasm::Facade, id: &Value, ms: u64) -> Value {
    ok(
        f,
        "attempts_begin",
        json!({"obligation_id":id,"target_indexes":[0],"now_ms":ms}),
    )
}
fn report(f: &mut ilchon_mdk_wasm::Facade, id: &Value, outcome: Value, ms: u64) -> Value {
    ok(
        f,
        "attempt_report",
        json!({"obligation_id":id,"target_index":0,"outcome":outcome,"now_ms":ms}),
    )
}
#[test]
fn fi_1_no_orphan_pending() {
    let (mut f, k) = ready();
    let room = empty_room(&mut f);
    ok(&mut f, "room_self_update", json!({"room_id":room}));
    let mut f = reopen(&mut f, &k);
    assert!(
        obs(&mut f)
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["kind"] == "commit" && o["mls"] == "pending")
    );
}
#[test]
fn interrupted_commit_retries_immediately_after_reopen() {
    let (mut f, keys) = ready();
    let room = empty_room(&mut f);
    let at = now();
    let epoch = ok(&mut f, "room", json!({"room_id":room}))["epoch"]
        .as_u64()
        .unwrap();
    let update = ok(&mut f, "room_self_update", json!({"room_id":room}));
    let commit = &update["obligations"][0];
    let id = &commit["id"];
    let first = begin(&mut f, id, at);
    assert_eq!(first["persist_required"], true);
    assert_eq!(first["targets"][0]["status"], "attempting");
    let state = ok(&mut f, "export_state", json!({}));
    let stored_event = commit["event"].to_string();
    drop(f);

    let mut f = ilchon_mdk_wasm::Facade::new();
    let opened = ok(
        &mut f,
        "open",
        json!({"state":state,"now_ms":at,"identity_pubkey":keys.public_key().to_hex()}),
    );
    assert_eq!(opened["hydration_rollbacks"], json!([]));
    assert_eq!(
        ok(&mut f, "room", json!({"room_id":room}))["lifecycle"],
        "pending_publish"
    );
    let restored = obs(&mut f);
    let retry = &restored[0];
    assert_eq!(&retry["id"], id);
    assert_eq!(retry["event"].to_string(), stored_event);
    assert_eq!(retry["mls"], "pending");
    assert_eq!(retry["targets"][0]["attempts"], 1);
    assert_eq!(retry["targets"][0]["due_in_ms"], 0);
    assert_eq!(begin(&mut f, id, at)["targets"][0]["held"], false);
    assert_eq!(obs(&mut f)[0]["targets"][0]["attempts"], 2);

    let result = report(&mut f, id, json!({"result":"accepted_duplicate"}), at);
    let resolutions: Vec<_> = result["effects"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|effect| effect["type"] == "pending_resolved")
        .collect();
    assert_eq!(resolutions.len(), 1);
    assert_eq!(resolutions[0]["result"], "confirmed");
    assert_eq!(&resolutions[0]["obligation_id"], id);
    assert_eq!(
        ok(&mut f, "room", json!({"room_id":room}))["epoch"],
        epoch + 1
    );
    assert_eq!(obs(&mut f), json!([]));
}

#[test]
fn fi_2_every_output_staged() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let v = send(&mut f, &room, "staged");
    let ids = obs(&mut f);
    for o in v["obligations"].as_array().unwrap() {
        assert!(ids.as_array().unwrap().iter().any(|x| x["id"] == o["id"]));
    }
    assert_eq!(v["obligations"].as_array().unwrap().len(), 1);
}
#[test]
fn fi_3_monotonic_targets() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let v = send(&mut f, &room, "target");
    let id = &v["obligations"][0]["id"];
    begin(&mut f, id, now());
    report(&mut f, id, json!({"result":"accepted"}), now());
    report(&mut f, id, json!({"result":"unknown"}), now());
    assert_eq!(obs(&mut f)[0]["targets"][0]["status"], "accepted");
}
#[test]
fn fi_5_resolution_rules() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let v = ok(&mut f, "room_self_update", json!({"room_id":room}));
    let id = &v["obligations"][0]["id"];
    begin(&mut f, id, now());
    let v = report(
        &mut f,
        id,
        json!({"result":"rejected","prefix":"blocked"}),
        now(),
    );
    assert!(
        v["effects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["result"] == "rolled_back")
    );
    assert!(obs(&mut f).as_array().unwrap().is_empty());
}
#[test]
fn fi_6_retry_delays() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let v = send(&mut f, &room, "retry");
    let id = &v["obligations"][0]["id"];
    let mut ms = now();
    for expected in [
        30000, 60000, 120000, 240000, 480000, 960000, 1920000, 3600000,
    ] {
        begin(&mut f, id, ms);
        report(&mut f, id, json!({"result":"unknown"}), ms);
        assert_eq!(obs(&mut f)[0]["targets"][0]["due_in_ms"], expected);
        ms += expected;
    }
}
#[test]
fn fi_7_error_detail_redacted() {
    let (mut f, k) = ready();
    let out = call(
        &mut f,
        "open",
        json!({"state":[1,2,3],"now_ms":now(),"identity_pubkey":k.public_key().to_hex()}),
    );
    assert_eq!(out["code"], "state_corrupt");
    let detail = out["detail"].as_str().unwrap();
    assert!(!detail.contains(&k.public_key().to_hex()[..16]));
    assert!(!detail.contains("wss:"));
}
#[test]
fn fi_9_recall_drops_only_unattempted_app() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let b = send(&mut f, &room, "b");
    let a = send(&mut f, &room, "a");
    let c = send(&mut f, &room, "c");
    let hello = send(&mut f, &room, "hello");
    begin(&mut f, &b["obligations"][0]["id"], now());
    let v = ok(
        &mut f,
        "recall",
        json!({"room_id":room,"keys":[a["app_event_id"],b["app_event_id"],c["app_event_id"]]}),
    );
    assert_eq!(v["dropped"], json!([a["app_event_id"], c["app_event_id"]]));
    let values = obs(&mut f);
    assert!(
        values
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["app_event_id"] == hello["app_event_id"])
    );
    assert_eq!(values.as_array().unwrap().len(), 2);
    let v = ok(
        &mut f,
        "recall",
        json!({"room_id":room,"keys":[a["app_event_id"],b["app_event_id"],c["app_event_id"]]}),
    );
    assert_eq!(v["dropped"], json!([]));
}
#[test]
fn fi_11_kp_created_at_monotonic() {
    let (mut f, _) = ready();
    let at = now() / 1000;
    let input = json!({"slot_d":"ab".repeat(32),"targets":["wss://relay.example"],"created_at":at});
    let a = ok(&mut f, "key_package_publish", input.clone());
    let b = ok(&mut f, "key_package_publish", input);
    assert_eq!(
        b["created_at"].as_u64().unwrap(),
        a["created_at"].as_u64().unwrap() + 1
    );
    let out = call(
        &mut f,
        "key_package_publish",
        json!({"slot_d":"ab".repeat(32),"targets":["wss://relay.example"],"created_at":at+301}),
    );
    assert_eq!(out["code"], "clock_skew");
}
#[test]
fn fi_12_kp_retire_after_accept() {
    let (mut f, k) = ready();
    let old = kp(&mut f, &k);
    report(&mut f, &old["id"], json!({"result":"accepted"}), now());
    let next = kp(&mut f, &k);
    assert_eq!(
        call(
            &mut f,
            "key_package_retire",
            json!({"event_id":old["id"],"now_ms":now()})
        )["code"],
        "bad_input"
    );
    report(&mut f, &next["id"], json!({"result":"accepted"}), now());
    ok(
        &mut f,
        "key_package_retire",
        json!({"event_id":old["id"],"now_ms":now()}),
    );
    let all = ok(&mut f, "key_packages", json!({}));
    assert!(
        all.as_array()
            .unwrap()
            .iter()
            .any(|r| r["event_id"] == old["id"] && r["state"] == "retired")
    );
}
#[test]
fn fi_16_connectivity_wake() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let v = send(&mut f, &room, "wake");
    let id = &v["obligations"][0]["id"];
    let mut ms = now();
    for _ in 0..8 {
        begin(&mut f, id, ms);
        report(&mut f, id, json!({"result":"unknown"}), ms);
        ms += 3600000;
    }
    let attempts = obs(&mut f)[0]["targets"][0]["attempts"].clone();
    ok(
        &mut f,
        "connectivity_restored",
        json!({"now_ms":ms-3600000}),
    );
    assert_eq!(obs(&mut f)[0]["targets"][0]["due_in_ms"], 0);
    assert_eq!(obs(&mut f)[0]["targets"][0]["attempts"], attempts);
}
#[test]
fn fi_17_retained_commit_lifecycle() {
    const DAY_MS: u64 = 86_400_000;
    const RELAYS: [&str; 2] = ["wss://one.example", "wss://two.example"];

    fn accept_one_and_retire(f: &mut ilchon_mdk_wasm::Facade, at: u64) -> (Value, Value, u64) {
        let room = ok(
            f,
            "room_create",
            json!({
                "members_kp_events": [], "name": "retained", "description": "",
                "relays": RELAYS, "inbox_targets": {}, "created_at": at/1000,
            }),
        )["room_id"]
            .clone();
        let source = ok(f, "room", json!({"room_id":room}))["epoch"]
            .as_u64()
            .unwrap();
        let commit = ok(f, "room_self_update", json!({"room_id":room}))["obligations"][0].clone();
        let id = &commit["id"];
        begin(f, id, at);
        report(f, id, json!({"result":"accepted"}), at);
        assert_eq!(ok(f, "retained_commits", json!({})), json!([]));
        ok(
            f,
            "attempts_begin",
            json!({"obligation_id":id,"target_indexes":[1],"now_ms":at}),
        );
        ok(
            f,
            "attempt_report",
            json!({
                "obligation_id":id,"target_index":1,"now_ms":at,
                "outcome":{"result":"rejected","prefix":"blocked"}
            }),
        );
        assert!(obs(f).as_array().unwrap().is_empty());
        let retained = ok(f, "retained_commits", json!({}));
        assert_eq!(
            retained,
            json!([{
                "event_id":id,"room_id":room,"acknowledged_relay":RELAYS[0],"check_at_ms":at+DAY_MS,
            }])
        );
        (room, commit, source)
    }

    let at = now();
    let (mut f, keys) = ready();
    let (room, commit, source) = accept_one_and_retire(&mut f, at);
    let id = &commit["id"];
    let mut f = reopen(&mut f, &keys);
    assert_eq!(
        ok(&mut f, "retained_commits", json!({}))[0]["event_id"],
        *id
    );
    assert_eq!(
        ok(
            &mut f,
            "republish_same_bytes",
            json!({
                "event_id":id,"now_ms":at+DAY_MS-1,
            })
        )["staged"],
        false
    );
    let staged = ok(
        &mut f,
        "republish_same_bytes",
        json!({
            "event_id":id,"targets":RELAYS,"now_ms":at+DAY_MS,
        }),
    );
    assert_eq!(staged["staged"], true);
    assert_eq!(staged["obligations"][0]["event"], commit["event"]);
    assert_eq!(staged["obligations"][0]["mls"], "not_applicable");
    assert_eq!(
        ok(
            &mut f,
            "republish_same_bytes",
            json!({
                "event_id":id,"now_ms":at+DAY_MS,
            })
        )["staged"],
        false
    );
    begin(&mut f, id, at + DAY_MS);
    report(
        &mut f,
        id,
        json!({"result":"accepted_duplicate"}),
        at + DAY_MS,
    );
    assert_eq!(
        ok(&mut f, "retained_commits", json!({}))[0]["event_id"],
        *id
    );
    ok(
        &mut f,
        "attempts_begin",
        json!({"obligation_id":id,"target_indexes":[1],"now_ms":at+DAY_MS}),
    );
    ok(
        &mut f,
        "attempt_report",
        json!({
            "obligation_id":id,"target_index":1,"now_ms":at+DAY_MS,"outcome":{"result":"accepted"},
        }),
    );
    assert_eq!(ok(&mut f, "retained_commits", json!({})), json!([]));
    assert_eq!(
        ok(&mut f, "room", json!({"room_id":room}))["epoch"],
        source + 1
    );

    let (mut f, _) = ready();
    let (room, _, source) = accept_one_and_retire(&mut f, at);
    ok(
        &mut f,
        "peer_progress_seen",
        json!({"room_id":room,"epoch":source}),
    );
    assert_eq!(
        ok(&mut f, "retained_commits", json!({}))
            .as_array()
            .unwrap()
            .len(),
        1
    );
    ok(
        &mut f,
        "peer_progress_seen",
        json!({"room_id":room,"epoch":source+1}),
    );
    assert_eq!(ok(&mut f, "retained_commits", json!({})), json!([]));

    let (mut f, keys) = ready();
    let (_, commit, _) = accept_one_and_retire(&mut f, at);
    assert_eq!(
        ok(&mut f, "retained_commits", json!({"now_ms":at+7*DAY_MS-1}))
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        ok(
            &mut f,
            "republish_same_bytes",
            json!({
                "event_id":commit["id"],"now_ms":at+7*DAY_MS,
            })
        )["staged"],
        false
    );
    let mut f = reopen(&mut f, &keys);
    assert_eq!(ok(&mut f, "retained_commits", json!({})), json!([]));

    let (mut f, _) = ready();
    let (room, _, _) = accept_one_and_retire(&mut f, at);
    ok(&mut f, "room_forget", json!({"room_id":room}));
    assert_eq!(ok(&mut f, "retained_commits", json!({})), json!([]));
}
#[test]
fn fi_18_app_fanout_retires_on_ack() {
    let (mut f, k) = ready();
    let room = empty_room(&mut f);
    let v = send(&mut f, &room, "ack");
    let id = &v["obligations"][0]["id"];
    begin(&mut f, id, now());
    report(&mut f, id, json!({"result":"accepted"}), now());
    let mut f = reopen(&mut f, &k);
    assert_eq!(obs(&mut f).as_array().unwrap().len(), 1);
    ok(&mut f, "app_published_ack", json!({"event_ids":[id]}));
    assert!(obs(&mut f).as_array().unwrap().is_empty());
}
#[test]
fn fi_22_size_refusal_before_mark() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let v = ok(&mut f, "room_self_update", json!({"room_id":room}));
    let id = &v["obligations"][0]["id"];
    let v = ok(
        &mut f,
        "attempts_begin",
        json!({"obligation_id":id,"target_indexes":[0],"now_ms":now(),"limits":[{"index":0,"max_event_bytes":1,"reachable":true}]}),
    );
    assert_eq!(v["persist_required"], false);
    assert_eq!(v["targets"][0]["refused"], true);
    assert_eq!(v["targets"][0]["status"], "failed");
    assert!(obs(&mut f).as_array().unwrap().is_empty());
}
#[test]
fn fi_23_kp_last_resort_and_slot() {
    let (mut f, k) = ready();
    for slot in ["ab".repeat(31), "AB".repeat(32)] {
        assert_eq!(
            call(
                &mut f,
                "key_package_publish",
                json!({"slot_d":slot,"targets":["wss://relay.example"],"created_at":now()/1000})
            )["code"],
            "bad_input"
        );
    }
    let event = kp(&mut f, &k);
    let checked = ok(
        &mut f,
        "key_package_check",
        json!({"event":event,"expected_pubkey":k.public_key().to_hex()}),
    );
    assert_eq!(checked["last_resort"], true);
}
#[test]
fn fi_24_escaped_len_matches_serde() {
    for (c, n) in [
        ('"', 2),
        ('\\', 2),
        ('\u{8}', 2),
        ('\u{c}', 2),
        ('\n', 2),
        ('\r', 2),
        ('\t', 2),
        ('\0', 6),
        ('\u{1f}', 6),
        ('\u{7f}', 1),
        ('/', 1),
        ('\u{2028}', 3),
        ('가', 3),
        ('😀', 4),
    ] {
        assert_eq!(serde_json::to_string(&c.to_string()).unwrap().len() - 2, n);
    }
}
#[test]
fn same_room_blocks_later_obligation_until_quorum() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let a = send(&mut f, &room, "first");
    let b = send(&mut f, &room, "second");
    let id = &b["obligations"][0]["id"];
    assert_eq!(obs(&mut f)[1]["targets"][0]["due_in_ms"], Value::Null);
    let held = begin(&mut f, id, now());
    assert_eq!(held["targets"][0]["held"], true);
    assert_eq!(obs(&mut f)[1]["targets"][0]["attempts"], 0);
    begin(&mut f, &a["obligations"][0]["id"], now());
    report(
        &mut f,
        &a["obligations"][0]["id"],
        json!({"result":"accepted"}),
        now(),
    );
    assert_eq!(obs(&mut f)[1]["targets"][0]["due_in_ms"], 0);
}

#[cfg(not(feature = "conformance"))]
#[test]
fn fi_8_release_excludes_test_exports() {
    let (mut f, _) = ready();
    assert_eq!(ok(&mut f, "info", json!({}))["features"], json!([]));
    assert_eq!(
        call(&mut f, "set_clock_ms", json!({"ms":now()}))["code"],
        "bad_input"
    );
    assert_eq!(
        call(&mut f, "conformance_snapshot", json!({"room_id":"00"}))["code"],
        "bad_input"
    );
}

#[test]
fn null_mutation_envelopes_expose_revision() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let before = ok(&mut f, "state_revision", json!({})).as_u64().unwrap();
    let result = call(&mut f, "commit_refusals_ack", json!({"room_id":room}));
    assert_eq!(result["value"], Value::Null);
    assert_eq!(result["dirty"], true);
    assert!(result["revision"].as_u64().unwrap() > before);
}

#[test]
fn standalone_retry_counts_elapsed_time() {
    let (mut f, k) = ready();
    let e = kp(&mut f, &k);
    let at = now();
    begin(&mut f, &e["id"], at);
    report(&mut f, &e["id"], json!({"result":"unknown"}), at);
    let plan = ok(&mut f, "wake_plan", json!({"now_ms":at+15000}));
    assert_eq!(plan[0]["due_in_ms"], 15000);
    let plan = ok(&mut f, "wake_plan", json!({"now_ms":at+30000}));
    assert_eq!(plan[0]["due_in_ms"], 0);
}
#[test]
fn fi_9_recall_cancels_queued_app() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let commit = ok(&mut f, "room_self_update", json!({"room_id":room}));
    let sent = send(&mut f, &room, "queued recall");
    assert_eq!(sent["queued"], true);
    let dropped = ok(
        &mut f,
        "recall",
        json!({"room_id":room,"keys":[sent["app_event_id"]]}),
    );
    assert_eq!(dropped["dropped"], json!([sent["app_event_id"]]));
    let at = now();
    let id = &commit["obligations"][0]["id"];
    begin(&mut f, id, at);
    report(&mut f, id, json!({"result":"accepted"}), at);
    ok(&mut f, "advance", json!({"room_id":room,"now_ms":at+10000}));
    assert!(
        obs(&mut f)
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["app_event_id"] != sent["app_event_id"])
    );
}

#[test]
fn queued_app_is_not_republished_after_ack() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let commit = ok(&mut f, "room_self_update", json!({"room_id":room}));
    let sent = send(&mut f, &room, "queued publication");
    assert_eq!(sent["queued"], true);
    let app_event_id = &sent["app_event_id"];

    let at = now();
    let commit_id = &commit["obligations"][0]["id"];
    begin(&mut f, commit_id, at);
    report(&mut f, commit_id, json!({"result":"accepted"}), at);
    let at = at + 10000;
    let advanced = ok(&mut f, "advance", json!({"room_id":room,"now_ms":at}));
    let app = advanced["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|obligation| &obligation["app_event_id"] == app_event_id)
        .expect("advance must stage the queued app");
    let app_obligation_id = &app["id"];

    assert_eq!(
        begin(&mut f, app_obligation_id, at)["targets"][0]["held"],
        false
    );
    report(&mut f, app_obligation_id, json!({"result":"unknown"}), at);
    let at = at + 30000;
    begin(&mut f, app_obligation_id, at);
    let accepted = report(&mut f, app_obligation_id, json!({"result":"accepted"}), at);
    assert!(
        accepted["effects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|effect| {
                effect["type"] == "own_published" && &effect["app_event_id"] == app_event_id
            })
    );
    ok(
        &mut f,
        "app_published_ack",
        json!({"event_ids":[app_obligation_id]}),
    );
    assert!(
        obs(&mut f)
            .as_array()
            .unwrap()
            .iter()
            .all(|obligation| &obligation["id"] != app_obligation_id)
    );

    ok(&mut f, "advance", json!({"room_id":room,"now_ms":at+10000}));
    assert!(
        obs(&mut f)
            .as_array()
            .unwrap()
            .iter()
            .all(|obligation| &obligation["app_event_id"] != app_event_id),
        "advance staged the same app again after publication was acknowledged"
    );
}

#[test]
fn terminal_app_failure_retires_and_reports_failure() {
    let (mut f, _) = ready();
    let room = empty_room(&mut f);
    let sent = send(&mut f, &room, "terminal");
    let id = &sent["obligations"][0]["id"];
    let at = now();
    begin(&mut f, id, at);
    let result = report(
        &mut f,
        id,
        json!({"result":"rejected","prefix":"blocked"}),
        at,
    );
    assert!(
        result["effects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["type"] == "own_failed" && e["app_event_id"] == sent["app_event_id"])
    );
    assert!(obs(&mut f).as_array().unwrap().is_empty());
    let next = send(&mut f, &room, "next");
    assert_eq!(
        begin(&mut f, &next["obligations"][0]["id"], at)["targets"][0]["held"],
        false
    );
}

#[test]
fn fi_17_peer_app_retires_retained_commit() {
    let (mut a, _, mut b, kb, room) = pair();
    let source_epoch = ok(&mut a, "room", json!({"room_id":room}))["epoch"]
        .as_u64()
        .unwrap();
    let peer = kb.public_key().to_hex();
    let receive_peer_app = |a: &mut ilchon_mdk_wasm::Facade, sent: &Value, epoch: u64| {
        let received = ok(
            a,
            "ingest",
            json!({"event":sent["obligations"][0]["event"]}),
        );
        assert_eq!(received["disposition"], "processed");
        assert!(
            received["effects"]
                .as_array()
                .unwrap()
                .iter()
                .any(|effect| effect["type"] == "delivered"
                    && effect["sender"] == peer
                    && effect["epoch"] == epoch
                    && effect["app_event_id"] == sent["app_event_id"])
        );
    };

    let before_update = send(&mut b, &room, "before update");
    let first = &before_update["obligations"][0]["id"];
    begin(&mut b, first, now());
    report(&mut b, first, json!({"result":"accepted"}), now());
    ok(&mut b, "app_published_ack", json!({"event_ids":[first]}));
    receive_peer_app(&mut a, &before_update, source_epoch);

    let update = ok(&mut a, "room_self_update", json!({"room_id":room}));
    let commit = &update["obligations"][0];
    let at = now();
    begin(&mut a, &commit["id"], at);
    report(&mut a, &commit["id"], json!({"result":"accepted"}), at);
    assert_eq!(
        ok(&mut a, "room", json!({"room_id":room}))["epoch"],
        source_epoch + 1
    );
    let retained = ok(&mut a, "retained_commits", json!({}));
    assert_eq!(retained.as_array().unwrap().len(), 1);
    assert_eq!(retained[0]["event_id"], commit["id"]);

    let received = ok(
        &mut b,
        "ingest",
        json!({"event":commit["event"],"now_ms":at}),
    );
    assert_eq!(received["disposition"], "buffered");
    // Commits are selected at convergence, before the reply can use the new epoch.
    let plan = ok(&mut b, "wake_plan", json!({"now_ms":at}));
    let due = plan
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["room_id"] == room && row["why"] == "convergence")
        .unwrap()["due_in_ms"]
        .as_u64()
        .unwrap();
    ok(&mut b, "advance", json!({"room_id":room,"now_ms":at+due}));
    assert_eq!(
        ok(&mut b, "room", json!({"room_id":room}))["epoch"],
        source_epoch + 1
    );
    assert_eq!(ok(&mut a, "retained_commits", json!({})), retained);

    let reply = send(&mut b, &room, "after update");
    receive_peer_app(&mut a, &reply, source_epoch + 1);
    assert_eq!(ok(&mut a, "retained_commits", json!({})), json!([]));
}
