mod common;
use common::*;
use serde_json::json;
#[test]
fn two_identities_exchange_and_reopen() {
    let (mut a, ka, mut b, kb, room) = pair();
    let sent = send(&mut a, &room, "hello");
    assert_eq!(sent["queued"], false);
    let event = &sent["obligations"][0]["event"];
    let received = ok(&mut b, "ingest", json!({"event":event}));
    assert_eq!(received["disposition"], "processed");
    let effects = received["effects"].as_array().unwrap();
    assert!(effects.iter().any(|e| e["type"] == "delivered"
        && e["content"] == "hello"
        && e["sender"] == ka.public_key().to_hex()));
    let mut a = reopen(&mut a, &ka);
    let mut b = reopen(&mut b, &kb);
    let sent = send(&mut b, &room, "reply");
    let event = &sent["obligations"][0]["event"];
    let received = ok(&mut a, "ingest", json!({"event":event}));
    assert!(
        received["effects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["content"] == "reply")
    );
}
