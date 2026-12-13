use super::{Clock, Signer};
use cgka_traits::app_components::{
    AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, default_group_components,
    encode_nostr_routing_v1,
};
use cgka_traits::app_event::MarmotAppEvent;
use cgka_traits::engine::{CreateGroupRequest, GroupEvent, KeyPackage, KeyPackageSource, SendIntent};
use cgka_traits::error::EngineError;
use cgka_traits::ingest::{IngestOutcome, InputRejectionCategory};
use cgka_traits::*;
use marmot_session::{
    AccountDeviceEffects, AccountDeviceRuntime, AccountError, KeyPackagePublishError, KeyPackagePublishReceipt,
    KeyPackagePublication, KeyPackagePublisher, NoopKeyPackagePublisher, PendingResolution,
    PreparedSessionSend, SessionConfig, SessionError, StaticTransportRouting,
    TransportRoutingError, TransportRoutingPolicy,
};
use nostr::prelude::{Keys, SecretKey};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage, SqliteStorageOptions};
use transport_nostr_peeler::NostrMlsPeeler;

const START_MS: u64 = 1_800_000_000_000;
const RELAY_URL: &str = "wss://r1.example";
const ROUTE: [u8; 32] = [1; 32];
const SEED_A: [u8; 32] = [0xa5; 32];
const SEED_B: [u8; 32] = [0x5a; 32];

fn actor_keys(actor: &str) -> Keys {
    let seed = match actor {
        "A" => SEED_A,
        "B" => SEED_B,
        _ => panic!("unknown pair actor: {actor}"),
    };
    Keys::new(SecretKey::from_slice(&seed).expect("valid fixed seed"))
}

struct Trace {
    rows: Vec<Value>,
    events: HashMap<MessageId, String>,
    relays: HashMap<String, String>,
}

impl Trace {
    fn new() -> Self {
        Self {
            rows: Vec::new(),
            events: HashMap::new(),
            relays: HashMap::new(),
        }
    }

    fn event_ordinal(&mut self, id: &MessageId) -> String {
        let next = self.events.len() + 1;
        self.events
            .entry(id.clone())
            .or_insert_with(|| format!("O{next}"))
            .clone()
    }

    fn relay_ordinal(&mut self, url: &str) -> String {
        let next = self.relays.len() + 1;
        self.relays
            .entry(url.to_string())
            .or_insert_with(|| format!("R{next}"))
            .clone()
    }

    fn push(
        &mut self,
        actor: &str,
        delay_ms: u64,
        kind: &str,
        obligation: Option<&MessageId>,
        relay: Option<&str>,
        value: &str,
    ) {
        let obligation = obligation
            .map(|id| self.event_ordinal(id))
            .unwrap_or_default();
        let target = relay.map(|url| self.relay_ordinal(url)).unwrap_or_default();
        self.rows.push(json!({
            "actor": actor,
            "delay_ms": delay_ms,
            "kind": kind,
            "obligation": obligation,
            "target": target,
            "value": value,
        }));
    }
}

struct KeyPkgPublisher;

#[async_trait::async_trait]
impl KeyPackagePublisher for KeyPkgPublisher {
    fn legacy_slot_id(&self, _: &MemberId) -> Result<Option<String>, KeyPackagePublishError> {
        Ok(Some("pair-fixture-slot".into()))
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

#[derive(Clone, Default)]
struct RelayLog {
    publishes: Arc<Mutex<Vec<TransportMessage>>>,
    welcomes: Arc<Mutex<Vec<TransportMessage>>>,
}

#[derive(Clone)]
struct AcceptAdapter {
    log: RelayLog,
}

#[async_trait::async_trait]
impl TransportAdapter for AcceptAdapter {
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
        assert_eq!(request.target.endpoints(), &[TransportEndpoint(RELAY_URL.into())]);
        self.log.publishes.lock().unwrap().push(request.message.clone());
        if matches!(request.target, TransportPublishTarget::Inbox { .. }) {
            self.log.welcomes.lock().unwrap().push(request.message.clone());
        }
        let accepted = request
            .target
            .endpoints()
            .iter()
            .cloned()
            .map(|endpoint| TransportEndpointReceipt {
                endpoint,
                accepted_at: Some(request.message.timestamp),
                ack_kind: Some(TransportEndpointAckKind::Affirmative),
            })
            .collect();
        Ok(TransportPublishReport {
            message_id: request.message.id,
            accepted,
            failed: Vec::new(),
            required_acks: request.required_acks,
        })
    }
}

#[derive(Clone)]
struct SharedRouting(Arc<Mutex<StaticTransportRouting>>);

impl TransportRoutingPolicy for SharedRouting {
    fn local_inbox_endpoints(&self) -> Vec<TransportEndpoint> {
        self.0.lock().unwrap().local_inbox_endpoints()
    }

    fn key_package_endpoints(&self) -> Vec<TransportEndpoint> {
        TransportRoutingPolicy::key_package_endpoints(&*self.0.lock().unwrap())
    }

    fn group_subscriptions(&self) -> Vec<TransportGroupSubscription> {
        self.0.lock().unwrap().group_subscriptions()
    }

    fn publish_target(
        &self,
        message: &TransportMessage,
    ) -> Result<TransportPublishTarget, TransportRoutingError> {
        self.0.lock().unwrap().publish_target(message)
    }

    fn required_acks(&self, target: &TransportPublishTarget) -> usize {
        TransportRoutingPolicy::required_acks(&*self.0.lock().unwrap(), target)
    }
}

type PairRuntime = AccountDeviceRuntime<AcceptAdapter, SharedRouting, KeyPkgPublisher>;

struct PeerEnv {
    keys: Keys,
    db_path: PathBuf,
    clock: Arc<Clock>,
    routing: SharedRouting,
    relay: RelayLog,
}

impl PeerEnv {
    fn new(dir: &Path, actor: &'static str, clock: Arc<Clock>) -> Self {
        let endpoint = TransportEndpoint(RELAY_URL.into());
        Self {
            keys: actor_keys(actor),
            db_path: dir.join(format!("{actor}.sqlite")),
            clock,
            routing: SharedRouting(Arc::new(Mutex::new(StaticTransportRouting::new(vec![
                endpoint,
            ])))),
            relay: RelayLog::default(),
        }
    }

    fn member_id(&self) -> MemberId {
        MemberId::new(self.keys.public_key().to_bytes().to_vec())
    }

    fn add_inbox_route(&self, peer: &MemberId) {
        let mut inner = self.routing.0.lock().unwrap();
        let next = inner
            .clone()
            .with_inbox_route(peer.clone(), vec![TransportEndpoint(RELAY_URL.into())]);
        *inner = next;
    }

    fn add_group_route(&self, group: &GroupId) {
        let mut inner = self.routing.0.lock().unwrap();
        let next = inner.clone().with_group_route(
            group.clone(),
            ROUTE.to_vec(),
            vec![TransportEndpoint(RELAY_URL.into())],
        );
        *inner = next;
    }

    fn open(&self) -> PairRuntime {
        let key = SqlCipherKey::raw(self.keys.public_key().to_bytes());
        let storage = SqliteAccountStorage::open_encrypted_with_options(
            &self.db_path,
            &key,
            SqliteStorageOptions {
                cipher_memory_security: false,
                ..Default::default()
            },
        )
        .expect("open encrypted sqlite");
        let mut components = default_group_components();
        components.insert(NOSTR_ROUTING_COMPONENT_ID);
        let config = SessionConfig::with_storage(
            storage,
            Duration::ZERO,
            self.keys.public_key().to_bytes().to_vec(),
            Box::new(NostrMlsPeeler::new().with_welcome_signer(self.keys.clone())),
        )
        .account_identity_proof_signer(Arc::new(Signer(self.keys.clone())))
        .supported_app_components(components)
        .maintenance_sources(self.clock.clone(), self.clock.clone());
        let adapter = AcceptAdapter {
            log: self.relay.clone(),
        };
        let routing = self.routing.clone();
        AccountDeviceRuntime::open(config, || Ok::<_, SessionError>((adapter, routing, KeyPkgPublisher)))
            .expect("open AccountDeviceRuntime")
            .with_maintenance_sources(self.clock.clone(), self.clock.clone(), self.clock.clone())
    }

    fn take_publication(&self) -> TransportMessage {
        let mut published = self.relay.publishes.lock().unwrap();
        assert_eq!(published.len(), 1);
        published.pop().unwrap()
    }

    fn clear_logs(&self) {
        self.relay.publishes.lock().unwrap().clear();
        self.relay.welcomes.lock().unwrap().clear();
    }
}

struct PairWorkspace {
    dir: PathBuf,
    clock: Arc<Clock>,
}

impl PairWorkspace {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mdk-pair-{tag}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir(&dir).expect("create temp pair dir");
        Self {
            dir,
            clock: Arc::new(Clock(AtomicU64::new(START_MS))),
        }
    }

    fn peer(&self, actor: &'static str) -> PeerEnv {
        PeerEnv::new(&self.dir, actor, self.clock.clone())
    }
}

impl Drop for PairWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn routing_component() -> AppComponentData {
    let routing = NostrRoutingV1::new(ROUTE, vec![RELAY_URL.into()]).expect("valid routing");
    AppComponentData {
        component_id: NOSTR_ROUTING_COMPONENT_ID,
        data: encode_nostr_routing_v1(&routing).expect("encode routing"),
    }
}

fn delivery(account_id: MemberId, group_id: &GroupId, message: TransportMessage) -> TransportDelivery {
    let (group_id_hint, plane) = match &message.envelope {
        TransportEnvelope::Welcome { .. } => (None, TransportDeliveryPlane::AccountInbox),
        TransportEnvelope::GroupMessage { .. } => (Some(group_id.clone()), TransportDeliveryPlane::Group),
    };
    TransportDelivery {
        account_id,
        group_id_hint,
        message,
        received_at: Timestamp(START_MS / 1000),
        source: TransportDeliverySource {
            transport: TransportSource("pair-comparison".into()),
            plane,
            endpoint: None,
            subscription_id: None,
            wire: None,
        },
    }
}

fn assert_confirmed(effects: &AccountDeviceEffects) {
    assert!(!effects
        .pending
        .iter()
        .any(|p| matches!(p, PendingResolution::RolledBack { .. })));
    assert_eq!(
        effects
            .pending
            .iter()
            .filter(|p| matches!(p, PendingResolution::Confirmed { .. }))
            .count(),
        1
    );
}

fn rollback_count(events: &[GroupEvent]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, GroupEvent::CommitRolledBack { .. }))
        .count()
}

async fn key_package(b: &mut PairRuntime) -> KeyPackage {
    let mut kp = b.publish_fresh_key_package().await.expect("B fresh KP");
    let event_id = b.key_package_maintenance_status().unwrap().unwrap()
        .authored_event_id.expect("published key package");
    kp.source = Some(KeyPackageSource { event_id });
    kp
}

async fn setup_paired_group(
    a_env: &PeerEnv,
    b_env: &PeerEnv,
) -> (PairRuntime, PairRuntime, GroupId) {
    a_env.add_inbox_route(&b_env.member_id());
    b_env.add_inbox_route(&a_env.member_id());
    let mut a_rt = a_env.open();
    let mut b_rt = b_env.open();
    let b_kp = key_package(&mut b_rt).await;
    let (group_id, created) = a_rt
        .create_group(CreateGroupRequest {
            name: "pair-comparison".into(),
            description: String::new(),
            members: vec![b_kp],
            required_features: Vec::new(),
            app_components: vec![routing_component()],
            initial_admins: Vec::new(),
        })
        .await
        .expect("create paired group");
    assert!(created.pending.is_empty());
    assert!(created.welcome_failures.is_empty());
    assert_eq!(a_env.relay.welcomes.lock().unwrap().len(), 1);
    let welcome = a_env
        .relay
        .welcomes
        .lock()
        .unwrap()
        .pop()
        .expect("welcome published on create");
    let joined = b_rt
        .ingest_delivery(&delivery(b_env.member_id(), &group_id, welcome))
        .await
        .expect("B joins welcome");
    assert!(joined.effects.events.iter().any(|e| matches!(
        e,
        GroupEvent::GroupJoined { group_id: g, .. } if g == &group_id
    )));
    a_env.add_group_route(&group_id);
    b_env.add_group_route(&group_id);
    a_env.clear_logs();
    b_env.clear_logs();
    (a_rt, b_rt, group_id)
}

/// DIFF-04: Concurrent self-updates from the same epoch converge to the same
/// winner and final epoch across native and WASM.
pub(super) async fn simultaneous_update() -> Vec<Value> {
    let ws = PairWorkspace::new("diff04");
    let a_env = ws.peer("A");
    let b_env = ws.peer("B");
    let (mut a_rt, mut b_rt, group_id) = setup_paired_group(&a_env, &b_env).await;
    let a_init = a_rt.epoch_pin(&group_id).expect("A epoch_pin");
    let b_init = b_rt.epoch_pin(&group_id).expect("B epoch_pin");
    assert_eq!(a_init, b_init);
    assert_eq!(a_init.epoch.0, 1);

    let mut trace = Trace::new();
    trace.push("A", 0, "epoch", None, None, &format!("initial:{}", a_init.epoch.0));
    trace.push("B", 0, "epoch", None, None, &format!("initial:{}", b_init.epoch.0));

    let a_update = a_rt
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .expect("A self_update");
    assert_confirmed(&a_update);
    let a_commit = a_env.take_publication();
    let a_staged = a_rt.epoch_pin(&group_id).expect("A staged");
    assert_eq!(a_staged.epoch.0, 2);
    trace.push("A", 0, "attempt", Some(&a_commit.id), Some(RELAY_URL), "");
    trace.push("A", 0, "accepted", Some(&a_commit.id), Some(RELAY_URL), "");
    trace.push("A", 0, "confirm", Some(&a_commit.id), None, "confirmed");
    trace.push("A", 0, "epoch", None, None, &format!("staged:{}", a_staged.epoch.0));

    let b_update = b_rt
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .expect("B self_update");
    assert_confirmed(&b_update);
    let b_commit = b_env.take_publication();
    let b_staged = b_rt.epoch_pin(&group_id).expect("B staged");
    assert_eq!(b_staged.epoch.0, 2);
    assert_ne!(a_commit.id, b_commit.id);
    assert_ne!(a_staged, b_staged);
    trace.push("B", 0, "attempt", Some(&b_commit.id), Some(RELAY_URL), "");
    trace.push("B", 0, "accepted", Some(&b_commit.id), Some(RELAY_URL), "");
    trace.push("B", 0, "confirm", Some(&b_commit.id), None, "confirmed");
    trace.push("B", 0, "epoch", None, None, &format!("staged:{}", b_staged.epoch.0));

    let to_a = a_rt
        .ingest_delivery(&delivery(a_env.member_id(), &group_id, b_commit.clone()))
        .await
        .expect("A ingests B commit");
    assert!(matches!(to_a.outcome, IngestOutcome::Buffered { .. }));
    trace.push("A", 0, "disposition", Some(&b_commit.id), None, "other_commit:buffered");

    let to_b = b_rt
        .ingest_delivery(&delivery(b_env.member_id(), &group_id, a_commit.clone()))
        .await
        .expect("B ingests A commit");
    assert!(matches!(to_b.outcome, IngestOutcome::Buffered { .. }));
    trace.push("B", 0, "disposition", Some(&a_commit.id), None, "other_commit:buffered");

    let a_delay = a_rt
        .prepare_convergence_cutoff_delay_ms(&group_id)
        .expect("A cutoff")
        .expect("A opens convergence pass");
    let b_delay = b_rt
        .prepare_convergence_cutoff_delay_ms(&group_id)
        .expect("B cutoff")
        .expect("B opens convergence pass");
    assert!((1..=5_000).contains(&a_delay));
    assert!((1..=5_000).contains(&b_delay));
    trace.push("A", 0, "retry_due", None, None, "convergence");
    trace.push("B", 0, "retry_due", None, None, "convergence");

    tokio::time::sleep(Duration::from_millis(a_delay.max(b_delay) + 50)).await;
    let settled_ms = 10_000u64;
    ws.clock.0.store(START_MS + settled_ms, Ordering::Relaxed);
    let a_adv = a_rt.advance_convergence(&group_id).await.expect("A advance");
    let b_adv = b_rt.advance_convergence(&group_id).await.expect("B advance");

    let a_final = a_rt.epoch_pin(&group_id).expect("A final");
    let b_final = b_rt.epoch_pin(&group_id).expect("B final");
    assert_eq!(a_final, b_final);
    assert_eq!(a_final.epoch.0, 2);
    // Both peers retract the losing branch, including a buffered rival.
    assert_eq!(rollback_count(&a_adv.events), 1);
    assert_eq!(rollback_count(&b_adv.events), 1);
    let winner = if a_final == a_staged {
        "A"
    } else {
        assert_eq!(a_final, b_staged);
        "B"
    };
    // With equal branch scores, the lower tip_committer wins before the digest.
    let expected = if a_env.member_id().as_slice() < b_env.member_id().as_slice() {
        "A"
    } else {
        "B"
    };
    assert_eq!(winner, expected);
    for actor in ["A", "B"] {
        trace.push(actor, settled_ms, "effect", None, None, "advance:commit_rolled_back");
    }
    trace.push("A", settled_ms, "epoch", None, None, &format!("final:{}", a_final.epoch.0));
    trace.push("B", settled_ms, "epoch", None, None, &format!("final:{}", b_final.epoch.0));
    trace.push(winner, settled_ms, "epoch", None, None, &format!("winner:{}", a_final.epoch.0));
    trace.rows
}

/// DIFF-06: Staged invite holds Welcome until commit confirmation, survives
/// reopen right after confirm, publishes Welcome once, and rejects replay.
pub(super) async fn reopen_invite() -> Vec<Value> {
    let ws = PairWorkspace::new("diff06");
    let a_env = ws.peer("A");
    let b_env = ws.peer("B");
    a_env.add_inbox_route(&b_env.member_id());
    b_env.add_inbox_route(&a_env.member_id());
    let mut a_rt = a_env.open();
    let mut b_rt = b_env.open();
    let (group_id, _) = a_rt
        .create_group(CreateGroupRequest {
            name: "reopen-invite".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: vec![routing_component()],
            initial_admins: Vec::new(),
        })
        .await
        .expect("A creates room");
    a_env.add_group_route(&group_id);
    a_env.clear_logs();

    let mut trace = Trace::new();
    let initial_epoch = a_rt.group_record(&group_id).expect("A group").epoch.0;
    assert_eq!(initial_epoch, 0);
    trace.push("A", 0, "epoch", None, None, &format!("initial:{initial_epoch}"));

    let b_kp = key_package(&mut b_rt).await;
    let PreparedSessionSend::Commit(prepared) = a_rt
        .confirm_commit_without_publish_with_audit_context(
            SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: vec![b_kp],
                initial_admins: Vec::new(),
            },
            Default::default(),
        )
        .await
        .expect("prepare invite")
    else {
        panic!("expected staged invite commit");
    };
    let (session_effects, welcomes) = prepared.into_effects_and_welcomes();
    assert_eq!(welcomes.len(), 1);
    assert!(a_rt.outstanding_welcome_deliveries().expect("owed").is_empty());
    trace.push("A", 0, "effect", None, None, "eligible_welcomes:0");

    let confirmed = a_rt
        .publish_prepared_session_effects_with_audit_context(session_effects, Default::default())
        .await
        .expect("confirm invite commit");
    assert_confirmed(&confirmed);
    let commit_msg = a_env.take_publication();
    assert!(a_env.relay.welcomes.lock().unwrap().is_empty());
    let epoch_after_commit = a_rt.group_record(&group_id).expect("A group").epoch.0;
    assert_eq!(epoch_after_commit, 1);
    trace.push("A", 0, "attempt", Some(&commit_msg.id), Some(RELAY_URL), "");
    trace.push("A", 0, "accepted", Some(&commit_msg.id), Some(RELAY_URL), "");
    trace.push("A", 0, "confirm", Some(&commit_msg.id), None, "confirmed");
    trace.push("A", 0, "epoch", None, None, &format!("confirmed:{epoch_after_commit}"));

    drop(a_rt);
    a_rt = a_env.open();
    let reopened_epoch = a_rt.group_record(&group_id).expect("A reopened").epoch.0;
    assert_eq!(reopened_epoch, 1);
    trace.push("A", 0, "lifecycle", None, None, "reopened");
    trace.push("A", 0, "epoch", None, None, &format!("reopened:{reopened_epoch}"));

    let owed = a_rt.outstanding_welcome_deliveries().expect("owed after reopen");
    assert_eq!(owed.len(), 1);
    let (owed_group, owed_welcome) = owed.into_iter().next().unwrap();
    assert_eq!(owed_group, group_id);
    assert_eq!(owed_welcome.id, welcomes[0].id);
    trace.push("A", 0, "effect", None, None, "eligible_welcomes:1");

    let delivered = a_rt
        .deliver_owed_welcomes_with_audit_context(
            &[owed_welcome.id.clone()],
            group_id.clone(),
            Default::default(),
        )
        .await
        .expect("deliver welcome");
    assert!(delivered.welcome_failures.is_empty());
    let published_welcomes = a_env.relay.welcomes.lock().unwrap().clone();
    assert_eq!(published_welcomes.len(), 1);
    let welcome_msg = published_welcomes[0].clone();
    assert_eq!(welcome_msg.id, owed_welcome.id);
    trace.push("A", 0, "attempt", Some(&welcome_msg.id), Some(RELAY_URL), "");
    trace.push("A", 0, "accepted", Some(&welcome_msg.id), Some(RELAY_URL), "");
    trace.push("A", 0, "effect", None, None, "published_welcomes:1");

    let invite = delivery(b_env.member_id(), &group_id, welcome_msg.clone());
    let joined = b_rt
        .ingest_delivery(&invite)
        .await
        .expect("B joins welcome");
    assert!(joined.effects.events.iter().any(|e| matches!(
        e,
        GroupEvent::GroupJoined { group_id: g, via_welcome, .. }
            if g == &group_id && via_welcome == &welcome_msg.id
    )));
    trace.push("B", 0, "effect", Some(&welcome_msg.id), None, "welcome_join:joined");

    a_env.clear_logs();
    drop(a_rt);
    drop(b_rt);
    a_rt = a_env.open();
    b_rt = b_env.open();
    trace.push("A", 0, "lifecycle", None, None, "reopened");
    trace.push("B", 0, "lifecycle", None, None, "reopened");

    let later = a_rt.run_due_maintenance().await.expect("A maintenance");
    assert!(later.welcome_failures.is_empty());
    assert!(a_env.relay.welcomes.lock().unwrap().is_empty());
    let remaining = a_rt.outstanding_welcome_deliveries().expect("remaining");
    assert!(remaining.is_empty());
    trace.push("A", 0, "effect", None, None, "published_welcomes:0");
    trace.push("A", 0, "effect", None, None, "eligible_welcomes:0");

    match b_rt.ingest_delivery(&invite).await {
        Ok(res) => assert!(matches!(
            res.outcome,
            IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate
            }
        )),
        Err(AccountError::Session(SessionError::Engine(EngineError::WelcomeAlreadyProcessed))) => {}
        Err(other) => panic!("unexpected replay outcome: {other:?}"),
    }
    trace.push(
        "B",
        0,
        "disposition",
        Some(&welcome_msg.id),
        None,
        "welcome_duplicate:duplicate",
    );

    let a_pin = a_rt.epoch_pin(&group_id).expect("A final pin");
    let b_pin = b_rt.epoch_pin(&group_id).expect("B final pin");
    assert_eq!(a_pin, b_pin);
    assert_eq!(a_pin.epoch.0, 1);
    trace.push("A", 0, "epoch", None, None, &format!("final:{}", a_pin.epoch.0));
    trace.push("B", 0, "epoch", None, None, &format!("final:{}", b_pin.epoch.0));
    trace.rows
}

/// DIFF-08: Future-epoch application arrives first (`deferred`), converges after
/// its preceding commit arrives, delivers once at the new epoch, and ignores replay.
pub(super) async fn deferred_app() -> Vec<Value> {
    let ws = PairWorkspace::new("diff08");
    let a_env = ws.peer("A");
    let b_env = ws.peer("B");
    let (mut a_rt, mut b_rt, group_id) = setup_paired_group(&a_env, &b_env).await;
    let a_init = a_rt.epoch_pin(&group_id).expect("A epoch_pin");
    let b_init = b_rt.epoch_pin(&group_id).expect("B epoch_pin");
    assert_eq!(a_init, b_init);
    assert_eq!(a_init.epoch.0, 1);

    let mut trace = Trace::new();
    trace.push("A", 0, "epoch", None, None, &format!("initial:{}", a_init.epoch.0));
    trace.push("B", 0, "epoch", None, None, &format!("initial:{}", b_init.epoch.0));

    let update = a_rt
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .expect("A self_update");
    assert_confirmed(&update);
    let commit = a_env.take_publication();
    let a_epoch = a_rt.epoch_pin(&group_id).expect("A new epoch");
    assert_eq!(a_epoch.epoch.0, 2);
    trace.push("A", 0, "attempt", Some(&commit.id), Some(RELAY_URL), "");
    trace.push("A", 0, "accepted", Some(&commit.id), Some(RELAY_URL), "");
    trace.push("A", 0, "confirm", Some(&commit.id), None, "confirmed");
    trace.push("A", 0, "epoch", None, None, &format!("confirmed:{}", a_epoch.epoch.0));

    let app_event = MarmotAppEvent::new(
        a_env.keys.public_key().to_hex(),
        START_MS / 1000,
        9,
        vec![],
        "next-epoch-message",
    );
    let encoded_payload = app_event.encode().expect("encode app event");
    let sent = a_rt
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: encoded_payload.clone(),
            expected_epoch: Some(a_epoch.clone()),
        })
        .await
        .expect("A app_send");
    assert_eq!(sent.published_app_messages.len(), 1);
    let app_msg = a_env.take_publication();
    assert_ne!(app_msg.id, commit.id);
    trace.push("A", 0, "attempt", Some(&app_msg.id), Some(RELAY_URL), "");
    trace.push("A", 0, "accepted", Some(&app_msg.id), Some(RELAY_URL), "");
    trace.push("A", 0, "effect", Some(&app_msg.id), None, "own_published");

    let app_delivery = delivery(b_env.member_id(), &group_id, app_msg.clone());
    let early = b_rt
        .ingest_delivery(&app_delivery)
        .await
        .expect("B ingests future app");
    assert!(matches!(
        early.outcome,
        IngestOutcome::TransportDeferred { .. }
    ));
    assert!(!early
        .effects
        .events
        .iter()
        .any(|e| matches!(e, GroupEvent::MessageReceived { .. })));
    let b_early = b_rt.epoch_pin(&group_id).expect("B early epoch");
    assert_eq!(b_early, b_init);
    trace.push("B", 0, "disposition", Some(&app_msg.id), None, "app_first:deferred");
    trace.push("B", 0, "epoch", None, None, &format!("app_first:{}", b_early.epoch.0));

    let commit_result = b_rt
        .ingest_delivery(&delivery(b_env.member_id(), &group_id, commit.clone()))
        .await
        .expect("B ingests commit");
    assert!(matches!(commit_result.outcome, IngestOutcome::Buffered { .. }));
    trace.push("B", 0, "disposition", Some(&commit.id), None, "commit:buffered");

    let delay = b_rt
        .prepare_convergence_cutoff_delay_ms(&group_id)
        .expect("B cutoff")
        .expect("B opens convergence pass");
    assert!((1..=2_000).contains(&delay));
    trace.push("B", 0, "retry_due", None, None, "convergence");

    tokio::time::sleep(Duration::from_millis(delay + 50)).await;
    let settled_ms = 2_000u64;
    ws.clock.0.store(START_MS + settled_ms, Ordering::Relaxed);
    let settled = b_rt.advance_convergence(&group_id).await.expect("B advance");

    assert!(!commit_result.effects.events.iter().any(|e| matches!(e, GroupEvent::MessageReceived { .. })));
    let delivered: Vec<_> = settled.events.iter()
        .filter_map(|e| match e {
            GroupEvent::MessageReceived {
                group_id: g,
                sender,
                payload,
                epoch,
                ..
            } => Some((g, sender, payload, epoch.0)),
            _ => None,
        })
        .collect();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].0, &group_id);
    assert_eq!(delivered[0].1, &a_env.member_id());
    let decoded = MarmotAppEvent::decode(delivered[0].2).expect("decode delivered");
    assert_eq!(decoded.id, app_event.id);
    assert_eq!(decoded.kind, 9);
    assert_eq!(decoded.content, "next-epoch-message");
    assert_eq!(delivered[0].3, 2);
    trace.push(
        "B",
        settled_ms,
        "effect",
        Some(&app_msg.id),
        None,
        "advance:delivered:next-epoch-message:A:2",
    );

    let replay = b_rt
        .ingest_delivery(&app_delivery)
        .await
        .expect("B replays app");
    assert!(matches!(
        replay.outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    ));
    assert!(!replay
        .effects
        .events
        .iter()
        .any(|e| matches!(e, GroupEvent::MessageReceived { .. })));
    let after_replay = b_rt.advance_convergence(&group_id).await.expect("B advance 2");
    assert!(!after_replay
        .events
        .iter()
        .any(|e| matches!(e, GroupEvent::MessageReceived { .. })));
    trace.push("B", settled_ms, "disposition", Some(&app_msg.id), None, "duplicate:ignored");

    let b_final = b_rt.epoch_pin(&group_id).expect("B final");
    assert_eq!(b_final, a_epoch);
    trace.push("A", 0, "epoch", None, None, &format!("final:{}", a_epoch.epoch.0));
    trace.push("B", settled_ms, "epoch", None, None, &format!("final:{}", b_final.epoch.0));
    trace.rows
}
