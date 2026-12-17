use super::*;
use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, UnsignedEvent};
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
async fn live_duplicate_checkpoints_without_persisting() {
    const RELAY: &str = "wss://relay.example";
    const STAMP: u64 = 12_000;
    let keys = Keys::generate();
    let account = keys.public_key().to_hex();
    let images = Rc::new(RefCell::new(Vec::<String>::new()));
    let saved = images.clone();
    let callback =
        Closure::<dyn FnMut(String, String) -> String>::new(move |op: String, input: String| {
            match op.as_str() {
                "sign" => {
                    let unsigned: UnsignedEvent = serde_json::from_str(&input).unwrap();
                    json!(unsigned.finalize(&keys).unwrap().sig.to_string())
                }
                "persist" => {
                    saved
                        .borrow_mut()
                        .push(serde_json::from_str(&input).unwrap());
                    Value::Null
                }
                _ => panic!("unexpected host operation {op}"),
            }
            .to_string()
        });
    let open = |image: Option<String>| {
        BrowserSession::open_browser(
            json!({"account": account, "slot": "test", "origin_relays": [RELAY], "image": image})
                .to_string(),
            callback.as_ref().unchecked_ref::<Function>().clone(),
        )
    };
    let mut session = open(None).await.unwrap();
    let group = session.diff_create().await.unwrap()["group"]
        .as_str()
        .unwrap()
        .to_owned();
    let id = group_id(&group).unwrap();
    let route = session.group_route(&id).unwrap();
    let sender = Keys::generate();
    // The outer events are signed and routed. The fresh input exercises the
    // raw ingress save before the runtime attempts to peel its payload.
    let frame = |content| {
        EventBuilder::new(Kind::Custom(445), content)
            .tags([Tag::custom("h", [hex::encode(route.nostr_group_id)])])
            .finalize(&sender)
            .unwrap()
    };
    let duplicate = frame("processed payload");
    let host = session.host.0.host().unwrap();
    let message = seam::verified_message(&json!(duplicate)).unwrap();
    host.store
        .storage
        .put_processed_transport_id(&id, &message.id)
        .unwrap();
    {
        let mut state = host.state.borrow_mut();
        let history = state.history.get_mut(&group).unwrap();
        history.begin(RELAY, 1);
        assert!(history.complete(RELAY, 1, false));
        history.observe_processed(RELAY, STAMP);
    }
    session.persist().await.unwrap();
    drop(host);

    let baseline = images.borrow().len();
    let previous_image = images.borrow().last().cloned();
    let ingress = json!({"event": duplicate, "relay": RELAY, "live_drained": true});
    let checkpoint = |session: &BrowserSession| {
        let host = session.host.0.host().unwrap();
        serde_json::to_value(&host.state.borrow().history[&group]).unwrap()["sub_since"]
            .as_u64()
            .unwrap()
    };
    let advanced = STAMP - history::HISTORY_OVERLAP_S;
    assert!(checkpoint(&session) < advanced);
    assert_eq!(
        session.ingest(&ingress, false).await.unwrap()["outcome"],
        "duplicate"
    );
    assert_eq!(checkpoint(&session), advanced);
    assert_eq!(images.borrow().len(), baseline);

    drop(session);
    let mut session = open(previous_image).await.unwrap();
    assert!(checkpoint(&session) < advanced);
    assert_eq!(
        session.ingest(&ingress, false).await.unwrap()["outcome"],
        "duplicate"
    );
    assert_eq!(images.borrow().len(), baseline);

    let fresh = frame("new payload");
    let fresh_id = fresh.id.to_hex();
    let ingress = json!({"event": fresh, "relay": RELAY, "live_drained": true});
    session.ingest(&ingress, false).await.unwrap();
    let images = images.borrow();
    assert!(images.len() > baseline);
    let saved = Store::new(Some(&B64.decode(&images[baseline]).unwrap())).unwrap();
    let projection = saved.load().unwrap().unwrap();
    assert_eq!(
        projection["raw_ingress"][fresh_id]["event"],
        ingress["event"]
    );
    assert_eq!(projection["history"][group]["sub_since"], advanced);
}

#[wasm_bindgen_test]
async fn groups_distinguish_first_ack_stall_from_history_stall() {
    const RELAY: &str = "wss://relay.example";
    const CREATED_AT_MS: u64 = 12_000;
    let keys = Keys::generate();
    let account = keys.public_key().to_hex();
    let callback =
        Closure::<dyn FnMut(String, String) -> String>::new(move |op: String, input: String| {
            match op.as_str() {
                "sign" => {
                    let unsigned: UnsignedEvent = serde_json::from_str(&input).unwrap();
                    json!(unsigned.finalize(&keys).unwrap().sig.to_string())
                }
                "persist" => Value::Null,
                _ => panic!("unexpected host operation {op}"),
            }
            .to_string()
        });
    let mut session = BrowserSession::open_browser(
        json!({"account": account, "slot": "test", "origin_relays": [RELAY]}).to_string(),
        callback.as_ref().unchecked_ref::<Function>().clone(),
    )
    .await
    .unwrap();
    let created = session.diff_create().await.unwrap();
    let room = created["group"].as_str().unwrap();
    let group_id = group_id(room).unwrap();
    let route = session.group_route(&group_id).unwrap();
    let host = session.host.0.host().unwrap();
    let fanout = OutboundFanout::stage(
        TransportPublishRequest {
            account_id: session.runtime.self_id().clone(),
            message: TransportMessage {
                id: MessageId::new(vec![1; 32]),
                payload: vec![],
                timestamp: Timestamp(CREATED_AT_MS / 1000),
                causal_deps: vec![],
                source: TransportSource("nostr".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: route.nostr_group_id.to_vec(),
                },
            },
            target: TransportPublishTarget::Group {
                group_id,
                transport_group_id: route.nostr_group_id.to_vec(),
                endpoints: route
                    .relays
                    .iter()
                    .cloned()
                    .map(TransportEndpoint)
                    .collect(),
            },
            required_acks: 1,
        },
        None,
        None,
        CREATED_AT_MS,
    )
    .unwrap();
    seed_group_fanout(&host.store, &fanout);

    let projection = |now_ms| session.groups_at(now_ms).unwrap()[0].clone();
    let threshold = CREATED_AT_MS + 600_000;
    let sending = projection(threshold - 1);
    assert_eq!(sending["health"], "sending");
    assert_eq!(sending["publication_stuck"], false);

    let stalled = projection(threshold);
    assert_eq!(stalled["health"], "stuck");
    assert_eq!(stalled["publication_stuck"], true);
    assert_eq!(stalled["publication_stuck_at_ms"], threshold);

    {
        let mut state = host.state.borrow_mut();
        let history = state.history.entry(room.to_owned()).or_default();
        history.begin(&route.relays[0], 1);
        assert!(history.complete(&route.relays[0], 1, true));
    }
    let history_stalled = projection(threshold);
    assert_eq!(history_stalled["health"], "stuck");
    assert_eq!(history_stalled["publication_stuck"], false);
    assert!(history_stalled["publication_stuck_at_ms"].is_null());
}

#[wasm_bindgen_test]
fn acknowledgement_survives_vacuum_failure() {
    let store = Store::new(None).unwrap();
    // MDK deletes on its own writable connection. Only the separate facade
    // connection used for the optional vacuum is made read-only.
    store.db.execute_batch(
        "CREATE TABLE spare(value); INSERT INTO spare VALUES(zeroblob(1048576)); DROP TABLE spare;
         INSERT INTO pending_application_events VALUES(x'01', x'02', 1, x'00');
         PRAGMA query_only=ON;"
    ).unwrap();
    assert!(
        store.reclaim_after_ack().is_err(),
        "fixture must fail incremental vacuum"
    );
    delete_applied_messages(&store, &[MessageId::new(vec![1])]).unwrap();
    let left: u32 = store
        .db
        .query_row(
            "SELECT count(*) FROM pending_application_events",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(left, 0);
}
