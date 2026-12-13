use super::{Clock, Signer, row};
use cgka_traits::app_components::{
    AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, default_group_components,
    encode_nostr_routing_v1,
};
use cgka_traits::engine::{CreateGroupRequest, SendIntent};
use cgka_traits::*;
use marmot_session::{
    AccountDeviceEffects, AccountDeviceRuntime, KeyPackagePublication, KeyPackagePublishError,
    KeyPackagePublishReceipt, KeyPackagePublisher, NoopKeyPackagePublisher, PendingResolution,
    SessionConfig, SessionError, StaticTransportRouting,
};
use nostr::prelude::Keys;
use serde_json::Value;
use std::collections::VecDeque;
use std::future::{Future, pending, poll_fn};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::Duration;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage, SqliteStorageOptions};

const ROUTE: [u8; 32] = [1; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    StoredWithoutAck,
    Duplicate,
    Accept,
    AcceptAfterOffline,
    Offline,
    NoAcknowledgement,
}

struct Attempt {
    relay: String,
    message: cgka_traits::transport::TransportMessage,
    at: u64,
    reply: Reply,
}

struct Relay {
    outcomes: VecDeque<Reply>,
    attempts: Vec<Attempt>,
    stored: Option<cgka_traits::transport::TransportMessage>,
    offline_reported: bool,
    waiting_primary: Option<Waker>,
}

#[derive(Clone)]
struct Adapter {
    relay: Arc<Mutex<Relay>>,
    clock: Arc<Clock>,
}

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
        request: TransportPublishRequest,
    ) -> Result<TransportPublishReport, TransportAdapterError> {
        let mut report = TransportPublishReport {
            message_id: request.message.id.clone(),
            accepted: Vec::new(),
            failed: Vec::new(),
            required_acks: request.required_acks,
        };
        for endpoint in request.target.endpoints() {
            let reply = {
                let mut relay = self.relay.lock().unwrap();
                let reply = relay
                    .outcomes
                    .pop_front()
                    .expect("unexpected relay attempt");
                relay.attempts.push(Attempt {
                    relay: endpoint.0.clone(),
                    message: request.message.clone(),
                    at: self.clock.0.load(Ordering::Relaxed),
                    reply,
                });
                match reply {
                    Reply::StoredWithoutAck => {
                        assert!(relay.stored.replace(request.message.clone()).is_none());
                    }
                    Reply::Duplicate => {
                        if let Some(stored) = &relay.stored {
                            assert_eq!(stored.id, request.message.id);
                            assert_eq!(stored.payload, request.message.payload);
                        }
                    }
                    _ => {}
                }
                reply
            };
            if matches!(reply, Reply::AcceptAfterOffline) {
                poll_fn(|context| {
                    let mut relay = self.relay.lock().unwrap();
                    if relay.offline_reported {
                        Poll::Ready(())
                    } else {
                        relay.waiting_primary = Some(context.waker().clone());
                        Poll::Pending
                    }
                })
                .await;
            }
            if matches!(reply, Reply::Offline) {
                let waker = {
                    let mut relay = self.relay.lock().unwrap();
                    relay.offline_reported = true;
                    relay.waiting_primary.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            }
            match reply {
                Reply::StoredWithoutAck => pending::<()>().await,
                Reply::Duplicate | Reply::Accept | Reply::AcceptAfterOffline => {
                    report.accepted.push(TransportEndpointReceipt {
                        endpoint: endpoint.clone(),
                        accepted_at: Some(request.message.timestamp),
                        ack_kind: Some(match reply {
                            Reply::Duplicate => TransportEndpointAckKind::Duplicate,
                            _ => TransportEndpointAckKind::Affirmative,
                        }),
                    })
                }
                Reply::Offline | Reply::NoAcknowledgement => {
                    report.failed.push(TransportEndpointFailure {
                        endpoint: endpoint.clone(),
                        reason: "fixture".into(),
                        kind: match reply {
                            Reply::Offline => TransportEndpointFailureKind::RetryableUnavailable,
                            _ => TransportEndpointFailureKind::PossiblyExposed,
                        },
                        rejection_category: None,
                        size_class: None,
                        pre_send: matches!(reply, Reply::Offline),
                    })
                }
            }
        }
        Ok(report)
    }
}

struct FixturePublisher;

#[async_trait::async_trait]
impl KeyPackagePublisher for FixturePublisher {
    fn legacy_slot_id(&self, _: &MemberId) -> Result<Option<String>, KeyPackagePublishError> {
        Ok(Some("fixture-slot".into()))
    }

    async fn prepare_key_package(
        &self,
        publication: KeyPackagePublication,
    ) -> Result<cgka_traits::maintenance::SignedPublicationArtifact, KeyPackagePublishError> {
        NoopKeyPackagePublisher
            .prepare_key_package(publication)
            .await
    }

    async fn publish_prepared_key_package(
        &self,
        publication: &KeyPackagePublication,
        artifact: &cgka_traits::maintenance::SignedPublicationArtifact,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        NoopKeyPackagePublisher
            .publish_prepared_key_package(publication, artifact)
            .await
    }
}

type Runtime = AccountDeviceRuntime<Adapter, StaticTransportRouting, FixturePublisher>;

struct Fixture {
    start_ms: u64,
    retry_ms: u64,
    delays_ms: Vec<u64>,
    keys: Keys,
    path: PathBuf,
    clock: Arc<Clock>,
    relay: Arc<Mutex<Relay>>,
    endpoints: Vec<TransportEndpoint>,
}

impl Fixture {
    fn new(scenario: &str) -> Self {
        let fixtures: Value =
            serde_json::from_str(include_str!("../../tests/browser_session/scenarios.json"))
                .unwrap();
        let case = &fixtures[scenario];
        let start_ms = fixtures["start_ms"].as_u64().unwrap();
        let replies =
            case["replies"]
                .as_array()
                .unwrap()
                .iter()
                .map(|reply| match reply.as_str().unwrap() {
                    "accepted_after_offline" => Reply::AcceptAfterOffline,
                    "unreachable" => Reply::Offline,
                    "accepted" => Reply::Accept,
                    "no_acknowledgement" => Reply::NoAcknowledgement,
                    "duplicate" => Reply::Duplicate,
                    "stored_without_ack" => Reply::StoredWithoutAck,
                    _ => panic!("unexpected configured relay reply"),
                });
        let keys = Keys::generate();
        let path = std::env::temp_dir().join(format!("mdk-commit-fixture-{}", keys.public_key()));
        std::fs::create_dir(&path).unwrap();
        Self {
            start_ms,
            retry_ms: case["retry_ms"].as_u64().unwrap(),
            delays_ms: case["delays_ms"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|delay| delay.as_u64().unwrap())
                .collect(),
            keys,
            path,
            clock: Arc::new(Clock(AtomicU64::new(start_ms))),
            relay: Arc::new(Mutex::new(Relay {
                outcomes: replies.into_iter().collect(),
                attempts: vec![],
                stored: None,
                offline_reported: false,
                waiting_primary: None,
            })),
            endpoints: case["relays"]
                .as_array()
                .unwrap()
                .iter()
                .map(|relay| TransportEndpoint(relay.as_str().unwrap().to_string()))
                .collect(),
        }
    }

    fn config(&self) -> SessionConfig {
        let key = SqlCipherKey::raw(self.keys.public_key().to_bytes());
        let store = SqliteAccountStorage::open_encrypted_with_options(
            self.path.join("fixture.db"),
            &key,
            SqliteStorageOptions {
                cipher_memory_security: false,
                ..Default::default()
            },
        )
        .unwrap();
        let mut components = default_group_components();
        components.insert(NOSTR_ROUTING_COMPONENT_ID);
        SessionConfig::with_storage(
            store,
            Duration::ZERO,
            self.keys.public_key().to_bytes().to_vec(),
            Box::new(
                transport_nostr_peeler::NostrMlsPeeler::new()
                    .with_welcome_signer(self.keys.clone()),
            ),
        )
        .account_identity_proof_signer(Arc::new(Signer(self.keys.clone())))
        .supported_app_components(components)
        .maintenance_sources(self.clock.clone(), self.clock.clone())
    }

    fn open(&self, group: Option<&GroupId>) -> Runtime {
        let mut routing = StaticTransportRouting::new(self.endpoints.clone());
        if let Some(group) = group {
            routing =
                routing.with_group_route(group.clone(), ROUTE.to_vec(), self.endpoints.clone());
        }
        let adapter = Adapter {
            relay: self.relay.clone(),
            clock: self.clock.clone(),
        };
        AccountDeviceRuntime::open(self.config(), || {
            Ok::<_, SessionError>((adapter, routing, FixturePublisher))
        })
        .unwrap()
        .with_maintenance_sources(
            self.clock.clone(),
            self.clock.clone(),
            self.clock.clone(),
        )
    }

    async fn create(&self) -> GroupId {
        let mut runtime = self.open(None);
        let route = NostrRoutingV1::new(
            ROUTE,
            self.endpoints.iter().map(|relay| relay.0.clone()).collect(),
        )
        .unwrap();
        let (id, _) = runtime
            .create_group(CreateGroupRequest {
                name: "comparison".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: encode_nostr_routing_v1(&route).unwrap(),
                }],
                initial_admins: vec![],
            })
            .await
            .unwrap();
        id
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn confirmed(effects: &AccountDeviceEffects) -> bool {
    assert!(
        !effects
            .pending
            .iter()
            .any(|result| matches!(result, PendingResolution::RolledBack { .. }))
    );
    effects
        .pending
        .iter()
        .any(|result| matches!(result, PendingResolution::Confirmed { .. }))
}

fn at(kind: &str, target: &str, value: &str, elapsed_ms: u64) -> Value {
    let mut value = row(kind, target, value);
    value["delay_ms"] = elapsed_ms.into();
    value
}

pub(super) async fn replica_recovers() -> Vec<Value> {
    let fixture = Fixture::new("DIFF-01");
    let group = fixture.create().await;
    let mut runtime = fixture.open(Some(&group));
    let epoch = runtime.group_record(&group).unwrap().epoch.0;
    let initial = runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    assert!(confirmed(&initial));
    assert_eq!(runtime.group_record(&group).unwrap().epoch.0, epoch + 1);
    assert_eq!(fixture.relay.lock().unwrap().attempts.len(), 2);
    let delay = runtime
        .outbound_fanout_retry_delay_ms(&group)
        .unwrap()
        .unwrap();
    assert_eq!(delay, fixture.retry_ms);
    fixture
        .clock
        .0
        .store(fixture.start_ms + delay - 1, Ordering::Relaxed);
    assert!(!confirmed(
        &runtime.resume_outbound_fanouts().await.unwrap()
    ));
    assert_eq!(fixture.relay.lock().unwrap().attempts.len(), 2);
    fixture
        .clock
        .0
        .store(fixture.start_ms + delay, Ordering::Relaxed);
    assert!(!confirmed(
        &runtime.resume_outbound_fanouts().await.unwrap()
    ));
    assert_eq!(runtime.group_record(&group).unwrap().epoch.0, epoch + 1);
    let relay = fixture.relay.lock().unwrap();
    assert!(relay.outcomes.is_empty());
    let [first, offline, replica] = relay.attempts.as_slice() else {
        panic!("one secondary retry expected")
    };
    assert_eq!(first.relay, fixture.endpoints[0].0);
    assert_eq!(offline.relay, fixture.endpoints[1].0);
    assert_eq!(replica.relay, offline.relay);
    assert_eq!(first.message.id, replica.message.id);
    assert_eq!(first.message.payload, replica.message.payload);
    assert_eq!(replica.at - first.at, delay);
    vec![
        row("attempt", "R1", ""),
        row("attempt", "R2", ""),
        row("failed", "R2", "offline"),
        row("accepted", "R1", ""),
        row("confirm", "", "confirmed"),
        at(
            "attempt",
            "R2",
            "same_signed_bytes",
            replica.at - fixture.start_ms,
        ),
        at(
            "accepted",
            "R2",
            "replicated",
            replica.at - fixture.start_ms,
        ),
    ]
}

pub(super) async fn queued_application() -> Vec<Value> {
    use cgka_traits::app_event::MarmotAppEvent;

    let fixture = Fixture::new("DIFF-05");
    let group = fixture.create().await;
    let mut runtime = fixture.open(Some(&group));
    let old_epoch = runtime.group_record(&group).unwrap().epoch.0;
    let commit = runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    assert!(!confirmed(&commit));
    let app = MarmotAppEvent::new(
        fixture.keys.public_key().to_hex(),
        fixture.start_ms / 1000,
        4242,
        vec![],
        r#"{"t":"chat","id":"fixture","text":"queued"}"#,
    );
    let queued = runtime
        .send(SendIntent::AppMessage {
            group_id: group.clone(),
            payload: app.encode().unwrap(),
            expected_epoch: None,
        })
        .await
        .unwrap();
    assert_eq!(queued.queued.len(), 1);
    assert_eq!(queued.queued[0].group_id, group);
    assert!(queued.published_app_messages.is_empty());
    assert_eq!(fixture.relay.lock().unwrap().attempts.len(), 1);
    let due = fixture.start_ms
        + runtime
            .outbound_fanout_retry_delay_ms(&group)
            .unwrap()
            .unwrap();
    assert_eq!(due - fixture.start_ms, fixture.retry_ms);
    drop(runtime);
    let mut runtime = fixture.open(Some(&group));
    assert_eq!(runtime.group_record(&group).unwrap().epoch.0, old_epoch);
    assert_eq!(fixture.relay.lock().unwrap().attempts.len(), 1);
    fixture.clock.0.store(due, Ordering::Relaxed);
    let resumed = runtime.advance_convergence(&group).await.unwrap();
    assert!(confirmed(&resumed));
    let [published] = resumed.published_app_messages.as_slice() else {
        panic!("exactly one queued application must publish")
    };
    assert_eq!(published.app_event_id, app.id);
    assert_eq!(published.source_epoch.0, old_epoch + 1);
    let relay = fixture.relay.lock().unwrap();
    assert!(relay.outcomes.is_empty());
    let [first, retry, application] = relay.attempts.as_slice() else {
        panic!("expected both commit attempts and a single application")
    };
    assert_eq!(first.message.id, retry.message.id);
    assert_eq!(first.message.payload, retry.message.payload);
    assert_eq!(application.message.id, published.message_id);
    assert_ne!(application.message.id, first.message.id);
    let mut trace = vec![row("attempt", "R1", "")];
    let mut queued = row("disposition", "", "queued");
    queued["obligation"] = "O2".into();
    trace.push(queued);
    trace.push(at(
        "attempt",
        "R1",
        "same_signed_bytes",
        retry.at - fixture.start_ms,
    ));
    trace.push(at(
        "accepted",
        "R1",
        "duplicate",
        retry.at - fixture.start_ms,
    ));
    trace.push(at("confirm", "", "confirmed", retry.at - fixture.start_ms));
    for (kind, relay, value) in [
        ("attempt", "R1", "regenerated_after_commit"),
        ("accepted", "R1", "published"),
    ] {
        let mut event = at(kind, relay, value, application.at - fixture.start_ms);
        event["obligation"] = "O2".into();
        trace.push(event);
    }
    trace
}

fn single_relay_attempt(fixture: &Fixture, index: usize, reply: Reply) -> Value {
    let relay = fixture.relay.lock().unwrap();
    assert_eq!(fixture.endpoints.len(), 1);
    assert_eq!(relay.attempts.len(), index + 1);
    let attempt = &relay.attempts[index];
    let first = &relay.attempts[0];
    assert_eq!(attempt.relay, fixture.endpoints[0].0);
    assert_eq!(attempt.reply, reply);
    assert_eq!(attempt.message.id, first.message.id);
    assert_eq!(attempt.message.payload, first.message.payload);
    at(
        "attempt",
        "R1",
        if index == 0 { "" } else { "same_signed_bytes" },
        attempt.at - fixture.start_ms,
    )
}

fn assert_confirmed_once(effects: &AccountDeviceEffects) {
    assert!(confirmed(effects));
    assert_eq!(
        effects
            .pending
            .iter()
            .filter(|result| matches!(result, PendingResolution::Confirmed { .. }))
            .count(),
        1
    );
}

pub(super) async fn reopen_before_ack() -> Vec<Value> {
    let fixture = Fixture::new("DIFF-03");
    let group = fixture.create().await;
    let mut runtime = fixture.open(Some(&group));
    let epoch = runtime.group_record(&group).unwrap().epoch.0;
    {
        let mut send = std::pin::pin!(runtime.send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        }));
        poll_fn(|context| {
            assert!(
                send.as_mut().poll(context).is_pending(),
                "send completed before the relay acknowledgement"
            );
            if fixture.relay.lock().unwrap().stored.is_some() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
    let first = single_relay_attempt(&fixture, 0, Reply::StoredWithoutAck);
    assert_eq!(runtime.group_record(&group).unwrap().epoch.0, epoch);
    drop(runtime);

    let mut runtime = fixture.open(Some(&group));
    assert_eq!(runtime.group_record(&group).unwrap().epoch.0, epoch);
    assert_eq!(fixture.relay.lock().unwrap().attempts.len(), 1);
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
        Some(0)
    );
    let resumed = runtime.advance_convergence(&group).await.unwrap();
    assert_confirmed_once(&resumed);
    assert_eq!(runtime.group_record(&group).unwrap().epoch.0, epoch + 1);
    let retry = single_relay_attempt(&fixture, 1, Reply::Duplicate);
    let elapsed = retry["delay_ms"].as_u64().unwrap();
    assert_eq!(elapsed, 0);
    assert!(fixture.relay.lock().unwrap().outcomes.is_empty());
    vec![
        first,
        at("lifecycle", "", "reopened", 0),
        retry,
        at("accepted", "R1", "duplicate", elapsed),
        at("confirm", "", "confirmed", elapsed),
    ]
}

pub(super) async fn retry_backoff() -> Vec<Value> {
    let fixture = Fixture::new("DIFF-07");
    assert_eq!(fixture.delays_ms.len(), 8);
    assert_eq!(fixture.delays_ms[0], fixture.retry_ms);
    let group = fixture.create().await;
    let mut runtime = fixture.open(Some(&group));
    let epoch = runtime.group_record(&group).unwrap().epoch.0;
    let mut effects = runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    let mut trace = vec![];
    let mut elapsed = 0;
    for (index, &delay) in fixture.delays_ms.iter().enumerate() {
        assert!(!confirmed(&effects));
        assert_eq!(runtime.group_record(&group).unwrap().epoch.0, epoch);
        assert!(effects.reports.iter().any(|report| {
            report.accepted.is_empty()
                && report.failed.iter().any(|failure| {
                    failure.endpoint == fixture.endpoints[0]
                        && failure.kind == TransportEndpointFailureKind::PossiblyExposed
                })
        }));
        let attempt = single_relay_attempt(&fixture, index, Reply::NoAcknowledgement);
        assert_eq!(attempt["delay_ms"].as_u64(), Some(elapsed));
        trace.push(attempt);
        trace.push(at("failed", "R1", "possibly_exposed", elapsed));
        let retry_delay = runtime
            .outbound_fanout_retry_delay_ms(&group)
            .unwrap()
            .unwrap();
        assert_eq!(retry_delay, delay);
        trace.push(at("retry_due", "R1", &retry_delay.to_string(), elapsed));

        elapsed += delay;
        fixture
            .clock
            .0
            .store(fixture.start_ms + elapsed - 1, Ordering::Relaxed);
        let early = runtime.advance_convergence(&group).await.unwrap();
        assert!(!confirmed(&early));
        assert_eq!(fixture.relay.lock().unwrap().attempts.len(), index + 1);
        fixture
            .clock
            .0
            .store(fixture.start_ms + elapsed, Ordering::Relaxed);
        effects = runtime.advance_convergence(&group).await.unwrap();
    }
    assert_confirmed_once(&effects);
    assert_eq!(runtime.group_record(&group).unwrap().epoch.0, epoch + 1);
    let attempt = single_relay_attempt(&fixture, fixture.delays_ms.len(), Reply::Accept);
    assert_eq!(attempt["delay_ms"].as_u64(), Some(elapsed));
    assert!(fixture.relay.lock().unwrap().outcomes.is_empty());
    trace.push(attempt);
    trace.push(at("accepted", "R1", "", elapsed));
    trace.push(at("confirm", "", "confirmed", elapsed));
    trace
}
