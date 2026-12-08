mod common;
use common::*;
use ilchon_mdk_wasm::{Effect, Facade, ObligationView, SignRequest};
use nostr::prelude::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;
const NAMES: &[&str] = &[
    "info",
    "open",
    "export_state",
    "state_revision",
    "close",
    "relay_lists_prepare",
    "key_package_publish",
    "key_package_retire",
    "key_package_sweep",
    "key_package_check",
    "key_packages",
    "room_create",
    "room_invite",
    "room_self_update",
    "room_forget",
    "room_retry_parked",
    "rooms",
    "room",
    "app_send",
    "welcome_preview",
    "welcome_join",
    "ingest",
    "obligations",
    "attempts_begin",
    "attempt_report",
    "wake_plan",
    "advance",
    "conformance_snapshot",
    "set_clock_ms",
    "connectivity_restored",
    "app_published_ack",
    "commit_refusals_ack",
    "sign_complete",
    "recall",
];
fn record(f: &mut Facade, name: &str, input: Value, out: &mut Vec<Value>) -> Value {
    let raw = call(f, name, input.clone());
    assert_eq!(raw["ok"], true, "{name}: {raw}");
    let error: Value = serde_json::from_str(&f.call(name, "{")).unwrap();
    assert_eq!(error["ok"], false);
    out.push(json!({"function":name,"input":input,"output":raw,"error_input_json":"{","error_output":error}));
    raw["value"].clone()
}
fn signed_result(k: &Keys, r: &Value) -> Value {
    let u: UnsignedEvent = serde_json::from_value(r["unsigned"].clone()).unwrap();
    json!({"request_id":r["request_id"],"sig":u.finalize(k).unwrap().sig.to_string()})
}
fn generate() -> Value {
    assert!(cfg!(feature = "conformance"));
    let (mut a, ka) = ready();
    let (mut b, kb) = ready();
    let mut out = vec![];
    let at = now();
    record(&mut a, "info", json!({}), &mut out);
    record(
        &mut Facade::new(),
        "open",
        json!({"state":null,"now_ms":at,"identity_pubkey":ka.public_key().to_hex()}),
        &mut out,
    );
    record(&mut a, "export_state", json!({}), &mut out);
    record(&mut a, "state_revision", json!({}), &mut out);
    let lists = record(
        &mut a,
        "relay_lists_prepare",
        json!({"write_relays":["wss://relay.example"],"inbox_relays":["wss://relay.example"],"targets":["wss://relay.example"],"created_at":at/1000}),
        &mut out,
    );
    record(
        &mut a,
        "sign_complete",
        json!({"results":[signed_result(&ka,&lists["sign_requests"][0])]}),
        &mut out,
    );
    let p = record(
        &mut a,
        "key_package_publish",
        json!({"slot_d":"ab".repeat(32),"targets":["wss://relay.example"],"created_at":at/1000}),
        &mut out,
    );
    let signed = sign(&mut a, &ka, &p["sign_requests"][0]);
    let event = &signed["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["kind"] == "key_package")
        .unwrap()["event"];
    record(
        &mut a,
        "key_package_check",
        json!({"event":event,"expected_pubkey":ka.public_key().to_hex()}),
        &mut out,
    );
    record(&mut a, "key_packages", json!({}), &mut out);
    ok(
        &mut a,
        "attempt_report",
        json!({"obligation_id":event["id"],"target_index":0,"outcome":{"result":"accepted"},"now_ms":at}),
    );
    let replacement = kp(&mut a, &ka);
    ok(
        &mut a,
        "attempt_report",
        json!({"obligation_id":replacement["id"],"target_index":0,"outcome":{"result":"accepted"},"now_ms":at}),
    );
    record(
        &mut a,
        "key_package_retire",
        json!({"event_id":event["id"],"now_ms":at}),
        &mut out,
    );
    record(&mut a, "key_package_sweep", json!({"now_ms":at}), &mut out);
    let room=record(&mut a,"room_create",json!({"members_kp_events":[],"name":"vectors","description":"","relays":["wss://relay.example"],"inbox_targets":{},"created_at":at/1000}),&mut out)["room_id"].clone();
    record(&mut a, "rooms", json!({}), &mut out);
    record(&mut a, "room", json!({"room_id":room}), &mut out);
    let bkp = kp(&mut b, &kb);
    let invited = record(
        &mut a,
        "room_invite",
        json!({"room_id":room,"kp_events":[bkp],"inbox_targets":{kb.public_key().to_hex():["wss://relay.example"]}}),
        &mut out,
    );
    let request = &invited["sign_requests"][0];
    sign(&mut a, &ka, request);
    let id = &invited["obligations"][0]["id"];
    record(
        &mut a,
        "attempts_begin",
        json!({"obligation_id":id,"target_indexes":[0],"now_ms":at}),
        &mut out,
    );
    let settled = record(
        &mut a,
        "attempt_report",
        json!({"obligation_id":id,"target_index":0,"outcome":{"result":"accepted"},"now_ms":at}),
        &mut out,
    );
    let wrap = &settled["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["kind"] == "welcome")
        .unwrap()["event"];
    let input = json!({"wrap_id":wrap["id"],"rumor":request["unsigned"],"seal_pubkey":ka.public_key().to_hex()});
    record(&mut b, "welcome_preview", input.clone(), &mut out);
    record(&mut b, "welcome_join", input, &mut out);
    let sent = record(
        &mut a,
        "app_send",
        json!({"room_id":room,"kind":9,"content":"boundary example","tags":[],"created_at":at/1000}),
        &mut out,
    );
    record(
        &mut b,
        "ingest",
        json!({"event":sent["obligations"][0]["event"]}),
        &mut out,
    );
    record(&mut a, "obligations", json!({}), &mut out);
    record(
        &mut a,
        "recall",
        json!({"room_id":room,"keys":[sent["app_event_id"]]}),
        &mut out,
    );
    let sent = send(&mut a, room.as_str().unwrap(), "ack example");
    let id = &sent["obligations"][0]["id"];
    ok(
        &mut a,
        "attempts_begin",
        json!({"obligation_id":id,"target_indexes":[0],"now_ms":at}),
    );
    ok(
        &mut a,
        "attempt_report",
        json!({"obligation_id":id,"target_index":0,"outcome":{"result":"accepted"},"now_ms":at}),
    );
    record(
        &mut a,
        "app_published_ack",
        json!({"event_ids":[id]}),
        &mut out,
    );
    record(
        &mut a,
        "room_self_update",
        json!({"room_id":room}),
        &mut out,
    );
    record(&mut a, "wake_plan", json!({"now_ms":at}), &mut out);
    record(
        &mut a,
        "advance",
        json!({"room_id":room,"now_ms":at}),
        &mut out,
    );
    record(
        &mut a,
        "room_retry_parked",
        json!({"room_id":room,"now_ms":at}),
        &mut out,
    );
    record(
        &mut a,
        "conformance_snapshot",
        json!({"room_id":room}),
        &mut out,
    );
    record(&mut a, "set_clock_ms", json!({"ms":at}), &mut out);
    record(
        &mut a,
        "connectivity_restored",
        json!({"now_ms":at}),
        &mut out,
    );
    record(
        &mut a,
        "commit_refusals_ack",
        json!({"room_id":room}),
        &mut out,
    );
    record(&mut a, "room_forget", json!({"room_id":room}), &mut out);
    record(&mut a, "close", json!({}), &mut out);
    json!({"facade_api":"1.1","mdk_commit":"4df811aea99269b437a6023be9446a5141e93cbe","purpose":"JSON decoding examples; cryptographic outputs are randomized","examples":out})
}
#[test]
fn boundary_vectors_cover_facade_and_decode() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/boundary.json");
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(&path, serde_json::to_vec(&generate()).unwrap()).unwrap();
    }
    let data: Value =
        serde_json::from_slice(&std::fs::read(path).expect("generate boundary vectors first"))
            .unwrap();
    assert_eq!(data["facade_api"], "1.1");
    let rows = data["examples"].as_array().unwrap();
    let actual = rows
        .iter()
        .map(|r| r["function"].as_str().unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, NAMES.iter().copied().collect());
    for row in rows {
        assert_eq!(row["output"]["ok"], true);
        assert_eq!(row["error_output"]["code"], "bad_input");
        let v = &row["output"]["value"];
        if let Some(requests) = v["sign_requests"].as_array() {
            for r in requests {
                let decoded: SignRequest = serde_json::from_value(r.clone()).unwrap();
                assert_eq!(serde_json::to_value(decoded).unwrap(), *r);
            }
        }
        if let Some(effects) = v["effects"].as_array() {
            for e in effects {
                serde_json::from_value::<Effect>(e.clone()).unwrap();
            }
        }
        let obligations = if row["function"] == "obligations" {
            v.as_array()
        } else {
            v["obligations"].as_array()
        };
        if let Some(obligations) = obligations {
            for o in obligations {
                serde_json::from_value::<ObligationView>(o.clone()).unwrap();
            }
        }
    }
}
