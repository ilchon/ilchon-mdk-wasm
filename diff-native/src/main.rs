mod commit;
mod pair;

use cgka_traits::engine::{CreateGroupRequest, SendIntent};
use cgka_traits::*;
use marmot_session::{
    AccountDeviceRuntime, NoopKeyPackagePublisher, PendingResolution, SessionConfig, SessionError,
    TransportRoutingError, TransportRoutingPolicy,
};
use nostr::prelude::*;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

fn relays() -> Vec<String> {
    (1..=3).map(|i| format!("wss://r{i}.example")).collect()
}
fn row(kind: &str, target: &str, value: &str) -> Value {
    json!({"actor":"A","kind":kind,"obligation":"O1","target":target,"delay_ms":0,"value":value})
}
fn target(s: &str) -> String {
    relays()
        .iter()
        .position(|r| r == s)
        .map(|i| format!("R{}", i + 1))
        .unwrap()
}
struct Signer(Keys);
impl cgka_engine::account_identity_proof::AccountIdentityProofSigner for Signer {
    fn sign_account_identity_proof(
        &self,
        r: &cgka_engine::account_identity_proof::AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        let e = r.proof_event()?.finalize(&self.0).map_err(|_| "sign")?;
        r.signature_from_signed_event(e)
    }
}
#[derive(Clone)]
struct Recorder(Arc<Mutex<Vec<Value>>>);
impl marmot_forensics::ForensicRecorder for Recorder {
    fn record(&self, r: marmot_forensics::AuditRecord) {
        use marmot_forensics::AuditEventKind::*;
        match r.kind {
            PublishAttempt {
                relay_url,
                relay_urls,
                ..
            } => {
                let urls = relay_url.map(|r| vec![r]).unwrap_or(relay_urls);
                for url in urls {
                    self.0
                        .lock()
                        .unwrap()
                        .push(row("attempt", &target(&url), ""));
                }
            }
            PublishOutcome { failed_relays, .. } => {
                for f in failed_relays {
                    self.0
                        .lock()
                        .unwrap()
                        .push(row("failed", &target(&f.relay_url), "blocked"));
                }
            }
            _ => (),
        }
    }
}
struct Clock(AtomicU64);
impl marmot_session::WallClock for Clock {
    fn now(&self) -> cgka_traits::Timestamp {
        cgka_traits::Timestamp(self.0.load(Ordering::Relaxed) / 1000)
    }
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
impl marmot_session::MonotonicClock for Clock {
    fn elapsed(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.0.load(Ordering::Relaxed))
    }
}
impl marmot_session::MaintenanceRandom for Clock {
    fn next_u64(&self) -> u64 {
        0
    }
}
#[derive(Clone)]
struct Adapter;
#[async_trait::async_trait]
impl TransportAdapter for Adapter {
    async fn activate_account(
        &self,
        _: TransportAccountActivation,
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }
    async fn sync_account_groups(
        &self,
        _: TransportGroupSync,
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }
    async fn deactivate_account(&self, _: &MemberId) -> Result<(), TransportAdapterError> {
        Ok(())
    }
    async fn receive(&self) -> Result<Option<TransportDelivery>, TransportAdapterError> {
        Ok(None)
    }
    async fn publish(
        &self,
        r: TransportPublishRequest,
    ) -> Result<TransportPublishReport, TransportAdapterError> {
        let failed = r
            .target
            .endpoints()
            .iter()
            .cloned()
            .map(|endpoint| TransportEndpointFailure {
                endpoint,
                reason: "blocked".into(),
                kind: TransportEndpointFailureKind::TerminalRejected,
                rejection_category: Some(TransportEndpointRejectionCategory::Blocked),
                size_class: None,
                pre_send: false,
            })
            .collect();
        Ok(TransportPublishReport {
            message_id: r.message.id,
            accepted: vec![],
            failed,
            required_acks: r.required_acks,
        })
    }
}
struct Routing(Arc<Mutex<Option<GroupId>>>);
impl TransportRoutingPolicy for Routing {
    fn local_inbox_endpoints(&self) -> Vec<TransportEndpoint> {
        relays().into_iter().map(TransportEndpoint).collect()
    }
    fn key_package_endpoints(&self) -> Vec<TransportEndpoint> {
        self.local_inbox_endpoints()
    }
    fn group_subscriptions(&self) -> Vec<TransportGroupSubscription> {
        vec![]
    }
    fn publish_target(
        &self,
        m: &cgka_traits::transport::TransportMessage,
    ) -> Result<TransportPublishTarget, TransportRoutingError> {
        if let cgka_traits::transport::TransportEnvelope::GroupMessage { transport_group_id } =
            &m.envelope
        {
            Ok(TransportPublishTarget::Group {
                group_id: self.0.lock().unwrap().clone().unwrap(),
                transport_group_id: transport_group_id.clone(),
                endpoints: self.local_inbox_endpoints(),
            })
        } else {
            Err(TransportRoutingError::MissingInboxRoute)
        }
    }
    fn required_acks(&self, _: &TransportPublishTarget) -> usize {
        1
    }
}
async fn native() -> Vec<Value> {
    let keys = Keys::generate();
    let trace = Arc::new(Mutex::new(vec![]));
    let group = Arc::new(Mutex::new(None));
    let clock = Arc::new(Clock(AtomicU64::new(1800000000000)));
    let storage = storage_sqlite::SqliteAccountStorage::in_memory_with_options(
        storage_sqlite::SqliteStorageOptions {
            cipher_memory_security: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut components = default_group_components();
    components.insert(NOSTR_ROUTING_COMPONENT_ID);
    let config = SessionConfig::with_storage(
        storage,
        std::time::Duration::ZERO,
        keys.public_key().to_bytes().to_vec(),
        Box::new(transport_nostr_peeler::NostrMlsPeeler::new()),
    )
    .account_identity_proof_signer(Arc::new(Signer(keys)))
    .supported_app_components(components)
    .maintenance_sources(clock.clone(), clock.clone())
    .recorder(Box::new(Recorder(trace.clone())));
    let mut runtime = AccountDeviceRuntime::open(config, || {
        Ok::<_, SessionError>((Adapter, Routing(group.clone()), NoopKeyPackagePublisher))
    })
    .unwrap()
    .with_maintenance_sources(clock.clone(), clock.clone(), clock);
    let routing = NostrRoutingV1::new([1; 32], relays()).unwrap();
    let (id, _) = runtime
        .create_group(CreateGroupRequest {
            name: "comparison".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: encode_nostr_routing_v1(&routing).unwrap(),
            }],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    *group.lock().unwrap() = Some(id.clone());
    trace.lock().unwrap().clear();
    let effects = runtime
        .send(SendIntent::SelfUpdate { group_id: id })
        .await
        .unwrap();
    for pending in effects.pending {
        if matches!(pending, PendingResolution::RolledBack { .. }) {
            trace
                .lock()
                .unwrap()
                .push(row("rollback", "", "rolled_back"));
        }
    }
    let out = trace.lock().unwrap().clone();
    out
}
fn ok(f: &mut ilchon_mdk_wasm::Facade, n: &str, v: Value) -> Value {
    let out: Value = serde_json::from_str(&f.call(n, &v.to_string())).unwrap();
    assert_eq!(out["ok"], true, "{out}");
    out["value"].clone()
}
fn facade() -> Vec<Value> {
    let mut f = ilchon_mdk_wasm::Facade::new();
    let key = Keys::generate();
    let at = 1800000000000u64;
    let opened = ok(
        &mut f,
        "open",
        json!({"state":null,"now_ms":at,"identity_pubkey":key.public_key().to_hex()}),
    );
    let r = &opened["sign_requests"][0];
    let unsigned: UnsignedEvent = serde_json::from_value(r["unsigned"].clone()).unwrap();
    let sig = unsigned.finalize(&key).unwrap().sig.to_string();
    ok(
        &mut f,
        "sign_complete",
        json!({"results":[{"request_id":r["request_id"],"sig":sig}]}),
    );
    let room=ok(&mut f,"room_create",json!({"members_kp_events":[],"name":"comparison","description":"","relays":relays(),"inbox_targets":{},"created_at":at/1000}))["room_id"].clone();
    let result = ok(&mut f, "room_self_update", json!({"room_id":room}));
    let id = &result["obligations"][0]["id"];
    ok(
        &mut f,
        "attempts_begin",
        json!({"obligation_id":id,"target_indexes":[0,1,2],"now_ms":at}),
    );
    let mut trace = (1..=3)
        .map(|i| row("attempt", &format!("R{i}"), ""))
        .collect::<Vec<_>>();
    for i in 0..3 {
        let out = ok(
            &mut f,
            "attempt_report",
            json!({"obligation_id":id,"target_index":i,"outcome":{"result":"rejected","prefix":"blocked"},"now_ms":at}),
        );
        trace.push(row("failed", &format!("R{}", i + 1), "blocked"));
        if out["effects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["result"] == "rolled_back")
        {
            trace.push(row("rollback", "", "rolled_back"));
        }
    }
    trace
}
fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    let scenario = args
        .windows(2)
        .find(|w| w[0] == "--scenario")
        .map(|w| w[1].as_str())
        .unwrap_or("DIFF-02");
    let trace = if args.iter().any(|a| a == "--facade") {
        assert_eq!(scenario, "DIFF-02", "only DIFF-02 supports --facade");
        facade()
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                match scenario {
                    "DIFF-01" => commit::replica_recovers().await,
                    "DIFF-02" => native().await,
                    "DIFF-03" => commit::reopen_before_ack().await,
                    "DIFF-04" => pair::simultaneous_update().await,
                    "DIFF-05" => commit::queued_application().await,
                    "DIFF-06" => pair::reopen_invite().await,
                    "DIFF-07" => commit::retry_backoff().await,
                    "DIFF-08" => pair::deferred_app().await,
                    _ => panic!("unsupported comparison scenario: {scenario}"),
                }
            })
    };
    let output = args
        .windows(2)
        .find(|w| w[0] == "--out")
        .map(|w| w[1].as_str())
        .unwrap();
    let lines = trace
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(output, lines).unwrap();
}
