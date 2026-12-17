//! Browser boundary for the account-device runtime.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use cgka_traits::app_components::{
    AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, decode_nostr_routing_v1,
    default_group_components, encode_nostr_routing_v1,
};
use cgka_traits::app_event::MarmotAppEvent;
use cgka_traits::engine::{
    AppMessageInvalidationReason, CreateGroupRequest, GroupEvent, SendIntent, WelcomeMetadata,
};
use cgka_traits::error::PeelerError;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::group_recovery::{AuthenticatedGroupRecovery, GroupRecoveryMessage};
use cgka_traits::ingest::{IngestOutcome, InputRejectionCategory, PeeledContent, PeeledMessage};
use cgka_traits::maintenance::{MaintenancePhase, MaintenanceTrigger, SignedPublicationArtifact};
use cgka_traits::message::{MessageState, StoredMessagePayload};
use cgka_traits::peeler::{GroupMessageMetadata, PreparedGroupMessage, TransportPeeler};
use cgka_traits::storage::{
    ConvergencePassStorage, GroupStorage, MessageStorage, OpenMlsContentFilter,
    OutboundFanoutStorage, OutboundIntentStorage, StorageError,
};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::{
    EpochId, FanoutMlsState, FanoutPendingKind, FanoutTargetStatus, GroupId, MemberId, MessageId,
    OutboundFanout, TransportAccountActivation, TransportAdapter, TransportAdapterError,
    TransportDelivery, TransportDeliveryPlane, TransportDeliverySource, TransportEndpoint,
    TransportEndpointAckKind, TransportEndpointFailure, TransportEndpointFailureKind,
    TransportEndpointReceipt, TransportEndpointRejectionCategory, TransportGroupSubscription,
    TransportGroupSync, TransportPublishReport, TransportPublishRequest, TransportPublishTarget,
};
use futures::FutureExt;
use futures::channel::oneshot;
use futures::future::{BoxFuture, Shared};
use js_sys::{Function, Promise};
use marmot_session::{
    AccountDeviceEffects, AccountDeviceRuntime, AccountError, KeyPackagePublication,
    KeyPackagePublishError, KeyPackagePublishReceipt, KeyPackagePublisher,
    PublishedApplicationMessage, SessionConfig, SessionError, StaticTransportRouting,
    TransportRoutingError, TransportRoutingPolicy,
};
use nostr::prelude::PublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use transport_nostr_peeler::{
    GROUP_RECOVERY_PROTOCOL_TAG, GROUP_RECOVERY_PROTOCOL_VERSION, KIND_MARMOT_WELCOME_RUMOR,
    KIND_MDK_GROUP_RECOVERY_RUMOR, MAX_GROUP_RECOVERY_EVENT_BYTES,
};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_time::Instant;

use crate::boundary::{BoundaryError, Event, UnsignedEvent};
use crate::retained_commit::original_commit;
use crate::seam::{self, BoundaryPeeler, ProofSigner, ProofState, Store};
use crate::session_browser_park::Admission;

#[path = "session_browser_history.rs"]
mod history;
#[cfg(feature = "conformance")]
#[path = "session_browser_keys.rs"]
mod keys;
#[path = "session_browser_state.rs"]
mod state;
use history::{RoomHistory, WELCOME_HISTORY_S};
use state::{BrowserState, Inbox, Invite, Outbound, OutboundState, RawIngress};

#[cfg(feature = "conformance")]
#[path = "session_browser_observation.rs"]
mod observation;
#[cfg(all(test, feature = "conformance"))]
#[path = "session_browser_test.rs"]
mod tests;

#[cfg(all(test, feature = "conformance"))]
fn seed_group_fanout(store: &Store, fanout: &OutboundFanout) {
    store.storage.put_outbound_fanout(fanout).unwrap();
}

const MAX_RAW_INGRESS: usize = 2_048;
const ACK_GRACE_MS: i32 = 250;

type BridgeResult<T> = Result<T, &'static str>;
type Runtime = AccountDeviceRuntime<BrowserTransport, BrowserRouting, BrowserKeyPackages>;

thread_local! {
    static HOSTS: RefCell<HashMap<u32, Rc<BrowserHost>>> = RefCell::default();
    static NEXT_HOST: Cell<u32> = const { Cell::new(0) };
}

// Rebuilt from MDK and the facade projection on each open; never serialized.
#[derive(Default)]
struct PendingInbox {
    // An unprojected legacy output may have outlived its ACK. Keep its source
    // in MDK without feeding the old chat back into the bounded app history.
    unconfirmed: HashSet<String>,
    deletable: HashMap<String, HashSet<MessageId>>,
}

impl PendingInbox {
    fn restore(store: &Store, state: &BrowserState) -> BridgeResult<Self> {
        let mut pending = Self::default();
        let inbox: HashSet<_> = state.inbox.iter().map(|row| row.id.as_str()).collect();
        let mut applied = Vec::new();
        for event in store
            .storage
            .list_pending_application_events()
            .map_err(|_| "storage_unavailable")?
        {
            let GroupEvent::MessageReceived {
                group_id,
                message_id,
                sender,
                payload,
                authority,
                ..
            } = event
            else {
                continue;
            };
            let Ok(app) = MarmotAppEvent::decode(&payload) else {
                continue;
            };
            if app
                .validate_sender(&hex::encode(sender.as_slice()))
                .is_err()
            {
                continue;
            }
            let id = format!("{}:{}", hex::encode(group_id.as_slice()), app.id);
            let can_delete =
                authority.is_some() || !cgka_traits::reporting::requires_source_authority(app.kind);
            if !inbox.contains(id.as_str()) {
                if can_delete && state.acked_inbox.contains_key(&id) {
                    applied.push(message_id);
                } else {
                    pending.unconfirmed.insert(id);
                }
            } else if can_delete {
                pending.deletable.entry(id).or_default().insert(message_id);
            }
        }
        delete_applied_messages(store, &applied)?;
        Ok(pending)
    }
}

fn delete_applied_messages(store: &Store, ids: &[MessageId]) -> BridgeResult<()> {
    if !ids.is_empty() {
        store
            .storage
            .delete_pending_application_events(ids)
            .map_err(|_| "storage_unavailable")?;
        // Page reuse is still safe if optional compaction cannot run.
        let _ = store.reclaim_after_ack();
    }
    Ok(())
}

struct BrowserHost {
    call: Function,
    store: Store,
    staging: Cell<bool>,
    blocked: RefCell<HashSet<MessageId>>,
    ack_waves: RefCell<HashMap<MessageId, Weak<Mutex<AckWave>>>>,
    persist_lock: futures::lock::Mutex<()>,
    snapshot_digest: Cell<Option<[u8; 32]>>,
    #[cfg(feature = "conformance")]
    saved_image: Cell<Option<[u8; 32]>>,
    reclaim_on_image_limit: bool,
    #[cfg(feature = "conformance")]
    conformance_point: Cell<Option<&'static str>>,
    state: RefCell<BrowserState>,
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = setTimeout)]
    fn set_timeout(callback: &Function, delay_ms: i32);
}

struct AckWave {
    remaining: usize,
    grace_started: bool,
    release: Option<oneshot::Sender<()>>,
    finished: Shared<BoxFuture<'static, ()>>,
}

impl AckWave {
    fn new(remaining: usize) -> Self {
        let (release, finished) = oneshot::channel();
        Self {
            remaining,
            grace_started: false,
            release: Some(release),
            finished: finished.map(|_| ()).boxed().shared(),
        }
    }

    async fn settle(wave: &Arc<Mutex<Self>>, reply: &RelayReply) {
        let positive = matches!(
            reply,
            RelayReply::Accepted | RelayReply::Duplicate | RelayReply::Observed
        );
        let finished = {
            let mut state = wave.lock().unwrap();
            state.remaining -= 1;
            if state.remaining == 0 {
                if let Some(release) = state.release.take() {
                    let _ = release.send(());
                }
            } else if positive && !state.grace_started {
                state.grace_started = true;
                let wave = Arc::downgrade(wave);
                let callback = Closure::once_into_js(move || {
                    if let Some(wave) = wave.upgrade() {
                        if let Some(release) = wave.lock().unwrap().release.take() {
                            let _ = release.send(());
                        }
                    }
                });
                set_timeout(callback.unchecked_ref(), ACK_GRACE_MS);
            }
            state.finished.clone()
        };
        if positive {
            finished.await;
        }
    }
}

impl BrowserHost {
    fn ack_wave(&self, fanout: &OutboundFanout) -> Option<Arc<Mutex<AckWave>>> {
        if fanout.outcome().accepted_targets >= fanout.request().required_acks.max(1) {
            return None;
        }
        // MDK marks all due non-commit targets before starting their requests.
        // A retained commit is republished in a new transport-only fanout.
        let replay = fanout.mls_state() == FanoutMlsState::NotApplicable
            && self
                .state
                .borrow()
                .retained_commits
                .is_retired(fanout.message_id());
        let targets = if fanout.application_message().is_some() || replay {
            fanout
                .target_statuses()
                .iter()
                .filter(|status| **status == FanoutTargetStatus::Attempting)
                .count()
        } else if matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
            && fanout.pending_kind() == Some(FanoutPendingKind::GroupEvolution)
            && matches!(
                fanout.request().message.envelope,
                TransportEnvelope::GroupMessage { .. }
            )
        {
            // The runtime prepares commit targets independently; another target
            // may still be in its size check when the first publish begins.
            fanout.outcome().outstanding_targets
        } else {
            return None;
        };
        if targets < 2 {
            return None;
        }
        let mut waves = self.ack_waves.borrow_mut();
        if let Some(wave) = waves.get(fanout.message_id()).and_then(Weak::upgrade) {
            return Some(wave);
        }
        waves.retain(|_, wave| wave.strong_count() != 0);
        let wave = Arc::new(Mutex::new(AckWave::new(targets)));
        waves.insert(fanout.message_id().clone(), Arc::downgrade(&wave));
        Some(wave)
    }
}

#[derive(Clone, Copy)]
struct HostId(u32);

impl HostId {
    fn host(self) -> BridgeResult<Rc<BrowserHost>> {
        HOSTS.with_borrow(|hosts| hosts.get(&self.0).cloned().ok_or("closed"))
    }

    fn key_package_enabled(self) -> BridgeResult<bool> {
        Ok(self.host()?.state.borrow().key_package_enabled)
    }

    async fn call(self, operation: &str, input: Value) -> BridgeResult<Value> {
        let output = self
            .host()?
            .call
            .call2(
                &JsValue::NULL,
                &JsValue::from_str(operation),
                &JsValue::from_str(&input.to_string()),
            )
            .map_err(|_| "host_call")?;
        let output = JsFuture::from(Promise::resolve(&output))
            .await
            .map_err(|_| "host_call")?;
        serde_json::from_str(&output.as_string().ok_or("host_result")?).map_err(|_| "host_result")
    }

    async fn persist(self) -> BridgeResult<()> {
        let host = self.host()?;
        let _guard = host.persist_lock.lock().await;
        if host.staging.get() {
            return Err("staging");
        }
        let projection = {
            let mut state = host.state.borrow_mut();
            state.retained_commits.sweep(js_sys::Date::now() as u64);
            state
                .retained_commits
                .reconcile_retirements(|fanout, origin| {
                    if host
                        .store
                        .storage
                        .outbound_fanout(fanout)
                        .map_err(|_| "storage_unavailable")?
                        .is_some()
                    {
                        return Ok(None);
                    }
                    match host.store.storage.get_message(origin) {
                        Ok(record) => Ok(Some(record.state == MessageState::Processed)),
                        Err(StorageError::NotFound) => Ok(Some(false)),
                        Err(_) => Err("storage_unavailable"),
                    }
                })?;
            serde_json::to_value(&*state).map_err(|_| "storage_unavailable")?
        };
        host.store
            .save(&projection)
            .map_err(|_| "storage_unavailable")?;
        let image = host.store.image().map_err(|_| "storage_unavailable")?;
        let digest: [u8; 32] = Sha256::digest(&image).into();
        if host.snapshot_digest.get() != Some(digest) {
            #[cfg(feature = "conformance")]
            self.checkpoint("CP-01").await;
            let operation = if host.reclaim_on_image_limit {
                "persist_or_reclaim"
            } else {
                "persist"
            };
            let result = self
                .call(operation, json!(B64.encode(&image)))
                .await
                .map_err(|_| "storage_unavailable")?;
            let stored = if host.reclaim_on_image_limit && result == "reclaim" {
                // The first attempt made no durable write. Keep the live database
                // untouched and retry the same logical snapshot once.
                let compact = seam::reclaim_image(&image).map_err(|_| "storage_unavailable")?;
                let result = self
                    .call("persist", json!(B64.encode(&compact)))
                    .await
                    .map_err(|_| "storage_unavailable")?;
                if !result.is_null() {
                    return Err("storage_unavailable");
                }
                Some(compact)
            } else {
                if host.reclaim_on_image_limit && !result.is_null() {
                    return Err("storage_unavailable");
                }
                None
            };
            #[cfg(feature = "conformance")]
            host.saved_image.set(Some(
                stored
                    .as_ref()
                    .map_or(digest, |image| Sha256::digest(image).into()),
            ));
            #[cfg(not(feature = "conformance"))]
            drop(stored);
            host.snapshot_digest.set(Some(digest));
        }
        Ok(())
    }

    async fn publish(
        self,
        endpoint: &TransportEndpoint,
        event: &Value,
    ) -> BridgeResult<RelayReply> {
        self.publish_with_metadata(endpoint, event, None).await
    }

    async fn publish_with_metadata(
        self,
        endpoint: &TransportEndpoint,
        event: &Value,
        metadata: Option<&Value>,
    ) -> BridgeResult<RelayReply> {
        let mut input = metadata.cloned().unwrap_or_else(|| json!({}));
        input["relay"] = json!(endpoint.0);
        input["event"] = event.clone();
        let reply = self.call("publish", input).await?;
        serde_json::from_value(reply).map_err(|_| "relay_reply")
    }

    async fn unwrap(self, message: &TransportMessage) -> BridgeResult<UnsignedEvent> {
        let event = seam::event_value(message).map_err(|_| "event")?;
        let wrapper = self.call("unwrap", event).await?;
        let rumor: UnsignedEvent =
            serde_json::from_value(wrapper["rumor"].clone()).map_err(|_| "event")?;
        seam::check_unsigned(&rumor).map_err(|_| "event")?;
        if wrapper["seal_pubkey"].as_str() != Some(&rumor.pubkey)
            || parse_id(wrapper["wrap_id"].as_str().ok_or("event")?)? != message.id
        {
            return Err("event");
        }
        Ok(rumor)
    }

    async fn sign(self, unsigned: &UnsignedEvent) -> BridgeResult<String> {
        let signature = self.call("sign", json!(unsigned)).await?;
        let signature = signature.as_str().ok_or("signature")?;
        seam::verify_signature(unsigned, signature).map_err(|_| "signature")?;
        Ok(signature.to_owned())
    }
}

struct HostRegistration(HostId);

impl HostRegistration {
    fn new(host: BrowserHost) -> BridgeResult<Self> {
        let key = NEXT_HOST.with(|counter| {
            let key = counter.get().checked_add(1).ok_or("host_limit")?;
            counter.set(key);
            Ok::<_, &'static str>(key)
        })?;
        HOSTS.with_borrow_mut(|hosts| hosts.insert(key, Rc::new(host)));
        Ok(Self(HostId(key)))
    }
}

impl Drop for HostRegistration {
    fn drop(&mut self) {
        HOSTS.with_borrow_mut(|hosts| hosts.remove(&self.0.0));
    }
}

// KeyPackagePublisher requires a Send future. JS values stay on the browser
// thread, while a one-shot channel carries only the Rust result.
fn on_browser<T: Send + 'static>(
    action: impl Future<Output = T> + 'static,
) -> impl Future<Output = Result<T, futures::channel::oneshot::Canceled>> + Send {
    let (send, receive) = futures::channel::oneshot::channel();
    spawn_local(async move {
        let _ = send.send(action.await);
    });
    receive
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RelayReply {
    Accepted,
    Duplicate,
    Observed,
    #[serde(alias = "none", alias = "mute")]
    Refused,
    Blocked,
    Invalid,
    Pow,
    Restricted,
    Unsupported,
    RateLimited,
    AuthRequired,
    Error,
    Unreachable,
    NoAcknowledgement,
}

impl RelayReply {
    fn rejection(
        self,
    ) -> (
        TransportEndpointFailureKind,
        bool,
        Option<TransportEndpointRejectionCategory>,
    ) {
        use TransportEndpointRejectionCategory as Category;
        let category = match self {
            Self::Blocked => Some(Category::Blocked),
            Self::Invalid => Some(Category::Invalid),
            Self::Pow => Some(Category::Pow),
            Self::Restricted => Some(Category::Restricted),
            Self::Unsupported => Some(Category::Unsupported),
            Self::RateLimited => Some(Category::RateLimited),
            Self::AuthRequired => Some(Category::AuthRequired),
            Self::Error => Some(Category::Error),
            _ => None,
        };
        let kind = match self {
            Self::RateLimited | Self::AuthRequired => {
                TransportEndpointFailureKind::RetryableUnavailable
            }
            _ => TransportEndpointFailureKind::TerminalRejected,
        };
        (kind, false, category)
    }
}

#[derive(Clone)]
struct BrowserRouting(Arc<Mutex<StaticTransportRouting>>);

impl TransportRoutingPolicy for BrowserRouting {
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

struct BrowserTransport(HostId);

#[derive(Serialize)]
struct Subscription<'a> {
    key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    history_revision: Option<String>,
    relays: &'a [TransportEndpoint],
    filter: Value,
}

impl BrowserTransport {
    async fn subscriptions(
        &self,
        inbox: Option<(&MemberId, &[TransportEndpoint])>,
        groups: &[TransportGroupSubscription],
        since: Option<Timestamp>,
    ) -> Result<(), TransportAdapterError> {
        let mut subscriptions = Vec::new();
        if let Some((account, relays)) = inbox {
            subscriptions.push(Subscription {
                key: "inbox".to_owned(),
                group: None,
                history_revision: None,
                relays,
                filter: json!({
                    "kinds": [1059],
                    "#p": [hex::encode(account.as_slice())],
                    "since": now().0.saturating_sub(WELCOME_HISTORY_S),
                }),
            });
        }
        let host = self
            .0
            .host()
            .map_err(|error| TransportAdapterError::Subscription(error.into()))?;
        for group in groups {
            let group_id = hex::encode(group.group_id.as_slice());
            let history_revision = host
                .state
                .borrow()
                .history
                .get(&group_id)
                .map_or_else(|| "0".to_owned(), RoomHistory::revision);
            let id = hex::encode(&group.transport_group_id);
            let mut filter = json!({"kinds": [445], "#h": [id]});
            if let Some(since) = since.or(group.retained_since) {
                filter["since"] = json!(since.0);
            }
            subscriptions.push(Subscription {
                key: id,
                group: Some(group_id),
                history_revision: Some(history_revision),
                relays: &group.endpoints,
                filter,
            });
        }
        self.0
            .call(
                "subscriptions",
                json!({"replace_inbox": inbox.is_some(), "subscriptions": subscriptions}),
            )
            .await
            .map_err(|error| TransportAdapterError::Subscription(error.into()))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl TransportAdapter for BrowserTransport {
    async fn activate_account(
        &self,
        activation: TransportAccountActivation,
    ) -> Result<(), TransportAdapterError> {
        self.subscriptions(
            Some((&activation.account_id, &activation.inbox_endpoints)),
            &activation.group_subscriptions,
            activation.since,
        )
        .await
    }

    async fn sync_account_groups(
        &self,
        sync: TransportGroupSync,
    ) -> Result<(), TransportAdapterError> {
        self.subscriptions(None, &sync.group_subscriptions, sync.since)
            .await
    }

    async fn deactivate_account(&self, _: &MemberId) -> Result<(), TransportAdapterError> {
        self.0
            .call(
                "subscriptions",
                json!({"replace_inbox": true, "subscriptions": []}),
            )
            .await
            .map(|_| ())
            .map_err(|error| TransportAdapterError::Subscription(error.into()))
    }

    async fn publish(
        &self,
        request: TransportPublishRequest,
    ) -> Result<TransportPublishReport, TransportAdapterError> {
        request.validate_envelope_matches_target()?;
        let event = seam::event_value(&request.message)
            .map_err(|_| TransportAdapterError::InvalidInboundEncoding)?;
        let host = self
            .0
            .host()
            .map_err(|error| TransportAdapterError::Backend(error.into()))?;
        if host.staging.get() {
            host.blocked.borrow_mut().insert(request.message.id.clone());
        }
        let fanout = host
            .store
            .storage
            .outbound_fanout(&request.message.id)
            .ok()
            .flatten();
        let mut metadata = fanout
            .as_ref()
            .and_then(|fanout| {
                let identity = fanout.application_message()?;
                let room = hex::encode(identity.group_id.as_slice());
                let mut state = host.state.borrow_mut();
                let message_id = hex::encode(request.message.id.as_slice());
                let row = state.bind_outgoing(&room, &identity.app_event_id, &message_id)?;
                let kind = row.wire_type.as_deref()?;
                Some(json!({"room": room, "type": kind, "app_id": row.app_id}))
            })
            .unwrap_or_else(|| json!({}));
        // Match the runtime's secondary retry yield boundary. No pending MLS
        // confirmation or below-quorum publication may be interrupted.
        if fanout.as_ref().is_some_and(|fanout| {
            fanout.outcome().accepted_targets >= fanout.request().required_acks.max(1)
                && !matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
        }) {
            metadata["secondary"] = json!(true);
        }
        let ack_wave = fanout.as_ref().and_then(|fanout| host.ack_wave(fanout));
        let saved = self.0.persist().await.is_ok();
        #[cfg(feature = "conformance")]
        if saved {
            self.0.checkpoint("CP-03").await;
            if matches!(request.message.envelope, TransportEnvelope::Welcome { .. })
                && self.0.confirmed_invite_welcome(&request.message.id)
            {
                self.0.checkpoint("CP-07").await;
            }
        }
        let results =
            futures::future::join_all(request.target.endpoints().iter().map(|endpoint| async {
                let reply = if saved {
                    let reply = self
                        .0
                        .publish_with_metadata(endpoint, &event, Some(&metadata))
                        .await
                        .unwrap_or(RelayReply::NoAcknowledgement);
                    // Retain the original MDK attempt until the other ready
                    // receipts settle or the short first-acceptance grace expires.
                    if let Some(wave) = &ack_wave {
                        AckWave::settle(wave, &reply).await;
                    }
                    #[cfg(feature = "conformance")]
                    if matches!(reply, RelayReply::Accepted | RelayReply::Duplicate) {
                        self.0.checkpoint("CP-05").await;
                    }
                    reply
                } else {
                    RelayReply::Unreachable
                };
                (endpoint.clone(), reply)
            }))
            .await;
        let mut report = TransportPublishReport {
            message_id: request.message.id,
            accepted: Vec::new(),
            failed: Vec::new(),
            required_acks: request.required_acks,
        };
        for (endpoint, reply) in results {
            let (kind, pre_send, category) = match reply {
                RelayReply::Accepted | RelayReply::Duplicate | RelayReply::Observed => {
                    report.accepted.push(TransportEndpointReceipt {
                        endpoint,
                        accepted_at: Some(now()),
                        ack_kind: match reply {
                            RelayReply::Accepted => Some(TransportEndpointAckKind::Affirmative),
                            RelayReply::Duplicate => Some(TransportEndpointAckKind::Duplicate),
                            _ => None,
                        },
                    });
                    continue;
                }
                RelayReply::Unreachable => (
                    TransportEndpointFailureKind::RetryableUnavailable,
                    true,
                    None,
                ),
                RelayReply::NoAcknowledgement => {
                    (TransportEndpointFailureKind::PossiblyExposed, false, None)
                }
                other => other.rejection(),
            };
            report.failed.push(TransportEndpointFailure {
                endpoint,
                kind,
                reason: "relay_publish".into(),
                rejection_category: category,
                size_class: None,
                pre_send,
            });
        }
        if let Some(fanout) = &fanout {
            // Other relay futures may have recorded their acknowledgements
            // while this publish was awaiting its own reply.
            let current = host
                .store
                .storage
                .outbound_fanout(fanout.message_id())
                .map_err(|_| TransportAdapterError::Backend("retained_commit_fanout".into()))?;
            let fanout = current.as_ref().unwrap_or(fanout);
            let accepted = report
                .accepted
                .iter()
                .map(|receipt| receipt.endpoint.clone());
            let mut state = host.state.borrow_mut();
            if let Some(origin) = original_commit(fanout) {
                let record =
                    host.store.storage.get_message(origin).map_err(|_| {
                        TransportAdapterError::Backend("retained_commit_origin".into())
                    })?;
                // Keep the exact signed request beside the acknowledgement before
                // the runtime can commit and retire the native fanout.
                state.retained_commits.track_original(
                    fanout,
                    record.epoch.0,
                    accepted,
                    js_sys::Date::now() as u64,
                    false,
                );
            } else if fanout.mls_state() == FanoutMlsState::NotApplicable {
                state
                    .retained_commits
                    .observe_replication(fanout.message_id(), accepted);
            }
        }
        Ok(report)
    }

    async fn receive(&self) -> Result<Option<TransportDelivery>, TransportAdapterError> {
        Err(TransportAdapterError::Backend(
            "receive is driven by the browser".into(),
        ))
    }
}

struct BrowserKeyPackages {
    host: HostId,
    first_slot: String,
}

#[async_trait]
impl KeyPackagePublisher for BrowserKeyPackages {
    fn legacy_slot_id(&self, _: &MemberId) -> Result<Option<String>, KeyPackagePublishError> {
        // The runtime owns the slot after staging the first signed KeyPackage.
        Ok(self
            .host
            .key_package_enabled()
            .map_err(KeyPackagePublishError::unexposed)?
            .then(|| self.first_slot.clone()))
    }

    async fn prepare_key_package(
        &self,
        publication: KeyPackagePublication,
    ) -> Result<SignedPublicationArtifact, KeyPackagePublishError> {
        let host = self.host;
        on_browser(async move {
            if !host.key_package_enabled()? {
                return Err("key_package_not_enabled");
            }
            let (content, _, tags) =
                seam::key_package_parts(&publication.key_package, &publication.slot_id)
                    .map_err(|_| "key_package")?;
            let unsigned = seam::unsigned(
                &hex::encode(publication.account_id.as_slice()),
                30443,
                publication.created_at.0,
                tags,
                content,
            )
            .map_err(|_| "key_package")?;
            let sig = host.sign(&unsigned).await?;
            let id = parse_id(&unsigned.id)?;
            let bytes = serde_json::to_vec(&Event { unsigned, sig }).map_err(|_| "key_package")?;
            #[cfg(feature = "conformance")]
            host.checkpoint("CP-14").await;
            Ok::<_, &'static str>(SignedPublicationArtifact {
                id,
                created_at: publication.created_at,
                bytes,
            })
        })
        .await
        .map_err(|_| KeyPackagePublishError::unexposed("browser_closed"))?
        .map_err(KeyPackagePublishError::unexposed)
    }

    async fn publish_prepared_key_package(
        &self,
        publication: &KeyPackagePublication,
        artifact: &SignedPublicationArtifact,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        let host = self.host;
        let endpoints = publication.endpoints.clone();
        let bytes = artifact.bytes.clone();
        on_browser(async move {
            if !host
                .key_package_enabled()
                .map_err(KeyPackagePublishError::unexposed)?
            {
                return Err(KeyPackagePublishError::unexposed("key_package_not_enabled"));
            }
            let event = serde_json::from_slice(&bytes)
                .map_err(|_| KeyPackagePublishError::unexposed("key_package"))?;
            host.persist()
                .await
                .map_err(KeyPackagePublishError::unexposed)?;
            let mut receipt = KeyPackagePublishReceipt::default();
            for (endpoint, reply) in
                futures::future::join_all(endpoints.iter().map(|endpoint| async {
                    (endpoint.clone(), host.publish(endpoint, &event).await)
                }))
                .await
            {
                if matches!(
                    reply,
                    Ok(RelayReply::Accepted | RelayReply::Duplicate | RelayReply::Observed)
                ) {
                    receipt.accepted.push(endpoint);
                } else {
                    receipt.failed.push(endpoint);
                }
            }
            Ok(receipt)
        })
        .await
        .map_err(|_| KeyPackagePublishError::exposed("browser_closed"))?
    }
}

struct BrowserPeeler {
    host: HostId,
    boundary: BoundaryPeeler,
    identity: String,
}

fn welcome_error() -> PeelerError {
    PeelerError::Malformed("invalid_welcome".into())
}

#[async_trait(?Send)]
impl TransportPeeler for BrowserPeeler {
    fn prepare_group_message<'a>(
        &self,
        message: &'a TransportMessage,
    ) -> Result<PreparedGroupMessage<'a>, PeelerError> {
        self.boundary.prepare_group_message(message)
    }

    async fn peel_group_message(
        &self,
        message: &PreparedGroupMessage<'_>,
        context: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        self.boundary.peel_group_message(message, context).await
    }

    async fn peel_welcome(&self, message: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        let rumor = self
            .host
            .unwrap(message)
            .await
            .map_err(|_| welcome_error())?;
        if rumor.kind == KIND_MDK_GROUP_RECOVERY_RUMOR {
            if message.payload.len() > MAX_GROUP_RECOVERY_EVENT_BYTES {
                return Err(welcome_error());
            }
            if singleton_tag(&rumor, GROUP_RECOVERY_PROTOCOL_TAG)
                != Some(GROUP_RECOVERY_PROTOCOL_VERSION)
                || singleton_tag(&rumor, "p") != Some(self.identity.as_str())
            {
                return Err(welcome_error());
            }
            let sender = MemberId::new(seam_bytes(&rumor.pubkey).map_err(|_| welcome_error())?);
            let recovery = GroupRecoveryMessage::decode(rumor.content.as_bytes())?;
            return Ok(PeeledMessage {
                id: message.id.clone(),
                group_id: None,
                sender: None,
                content: PeeledContent::GroupRecovery {
                    recovery: Box::new(AuthenticatedGroupRecovery {
                        sender,
                        message: recovery,
                    }),
                },
                origin: message.clone(),
            });
        }
        if rumor.kind != KIND_MARMOT_WELCOME_RUMOR {
            return Err(welcome_error());
        }
        let mut peeled = message.clone();
        peeled.payload = serde_json::to_vec(&rumor).map_err(|_| welcome_error())?;
        let mut result = self.boundary.peel_welcome(&peeled).await?;
        result.origin = message.clone();
        Ok(result)
    }

    async fn wrap_group_recovery(
        &self,
        message: &GroupRecoveryMessage,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        let recipient_hex = hex::encode(recipient.as_slice());
        let content = String::from_utf8(message.encode()?).map_err(|_| welcome_error())?;
        let rumor = seam::unsigned(
            &self.identity,
            KIND_MDK_GROUP_RECOVERY_RUMOR,
            now().0,
            vec![
                vec![
                    GROUP_RECOVERY_PROTOCOL_TAG.into(),
                    GROUP_RECOVERY_PROTOCOL_VERSION.into(),
                ],
                vec!["p".into(), recipient_hex.clone()],
            ],
            content,
        )
        .map_err(|_| welcome_error())?;
        let signed = self
            .host
            .call(
                "wrap_group_recovery",
                json!({
                    "rumor": rumor, "recipient": recipient_hex,
                }),
            )
            .await
            .map_err(|_| welcome_error())?;
        let wrapped = seam::verified_message(&signed).map_err(|_| welcome_error())?;
        if !matches!(&wrapped.envelope, TransportEnvelope::Welcome { recipient: target } if *target == *recipient)
        {
            return Err(welcome_error());
        }
        Ok(wrapped)
    }

    async fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        context: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        self.boundary.wrap_group_message(payload, context).await
    }

    async fn wrap_group_message_with_metadata(
        &self,
        payload: &EncryptedPayload,
        context: &GroupContextSnapshot,
        metadata: &GroupMessageMetadata,
    ) -> Result<TransportMessage, PeelerError> {
        self.boundary
            .wrap_group_message_with_metadata(payload, context, metadata)
            .await
    }

    async fn wrap_welcome(
        &self,
        payload: &EncryptedPayload,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        self.boundary.wrap_welcome(payload, recipient).await
    }

    async fn wrap_welcome_with_metadata(
        &self,
        payload: &EncryptedPayload,
        recipient: &MemberId,
        metadata: &WelcomeMetadata,
    ) -> Result<TransportMessage, PeelerError> {
        let rumor = self
            .boundary
            .wrap_welcome_with_metadata(payload, recipient, metadata)
            .await?;
        let event = self
            .host
            .call(
                "wrap",
                json!({
                    "rumor": seam::event_value(&rumor).map_err(|_| welcome_error())?,
                    "recipient": hex::encode(recipient.as_slice()),
                }),
            )
            .await
            .map_err(|_| welcome_error())?;
        let message = seam::verified_message(&event).map_err(|_| welcome_error())?;
        if message.envelope != rumor.envelope {
            return Err(welcome_error());
        }
        Ok(message)
    }
}

fn singleton_tag<'a>(rumor: &'a UnsignedEvent, name: &str) -> Option<&'a str> {
    let mut tags = rumor
        .tags
        .iter()
        .filter(|tag| tag.first().is_some_and(|key| key == name));
    let tag = tags.next()?;
    (tag.len() == 2 && tags.next().is_none()).then(|| tag[1].as_str())
}

const FIRST_ACK_STUCK_AFTER_MS: u64 = 600_000;

fn awaiting_first_group_ack(fanout: &OutboundFanout) -> bool {
    if !matches!(
        fanout.request().message.envelope,
        TransportEnvelope::GroupMessage { .. }
    ) || fanout.mls_state() == FanoutMlsState::RolledBack
    {
        return false;
    }
    let outcome = fanout.outcome();
    outcome.accepted_targets == 0 && outcome.outstanding_targets > 0
}

fn waits_too_long_for_first_ack(fanout: &OutboundFanout, now_ms: u64) -> bool {
    awaiting_first_group_ack(fanout)
        && now_ms.saturating_sub(fanout.created_at_ms()) >= FIRST_ACK_STUCK_AFTER_MS
}

fn now() -> Timestamp {
    Timestamp((js_sys::Date::now() / 1000.0).floor() as u64)
}

fn parse_id(id: &str) -> BridgeResult<MessageId> {
    Ok(MessageId::new(seam_bytes(id)?))
}

fn seam_bytes(hex: &str) -> BridgeResult<Vec<u8>> {
    crate::boundary::hex_bytes(hex, Some(32)).map_err(|_| "id")
}

fn session_error(error: SessionError) -> &'static str {
    error.as_engine_error().privacy_safe_kind()
}

/// A storage failure while opening says whether it is temporary or damage.
fn open_error(error: SessionError) -> &'static str {
    match error.as_engine_error() {
        cgka_traits::error::EngineError::Storage(error) => seam::storage_open_reason(error),
        error => error.privacy_safe_kind(),
    }
}

fn invite_preview_error(error: BoundaryError) -> &'static str {
    match (error.code, error.detail) {
        ("kp_gone" | "kp_expired", _)
        // The account's authenticated Welcome no longer addresses held device
        // material after MDK retires the old KeyPackage and its recorded id.
        | ("internal", "welcome_not_addressed_to_this_device") => "invite_expired",
        ("transient", _) => "room_busy",
        _ => "event",
    }
}

fn account_error(error: AccountError) -> &'static str {
    error
        .as_engine_error()
        .map(|error| error.privacy_safe_kind())
        .unwrap_or(match error {
            AccountError::KeyPackage(error) => match error.message.as_str() {
                "no KeyPackage relay acknowledged the replacement" => "key_package_no_ack",
                "host_call" => "key_package_host_call",
                "signature" => "key_package_signature",
                "image" => "key_package_image",
                _ => "key_package",
            },
            AccountError::Transport(_) | AccountError::TransportRouting(_) => "transport",
            _ => "account",
        })
}

#[derive(Deserialize)]
struct OpenInput {
    account: String,
    slot: String,
    origin_relays: Vec<TransportEndpoint>,
    image: Option<String>,
    #[serde(default)]
    reclaim_on_image_limit: bool,
}

#[derive(Deserialize)]
struct CreateInput {
    peer: String,
    package: Value,
    peer_relays: Vec<TransportEndpoint>,
    tag: Option<String>,
    operation: Option<String>,
    group: Option<String>,
}

#[derive(Deserialize)]
struct SendInput {
    group: String,
    key: String,
    text: String,
    kind: u64,
    tags: Vec<Vec<String>>,
    created_at: u64,
}

struct NetworkBarrier(Rc<BrowserHost>);

impl NetworkBarrier {
    fn new(host: Rc<BrowserHost>) -> Self {
        host.staging.set(true);
        Self(host)
    }
}

impl Drop for NetworkBarrier {
    fn drop(&mut self) {
        self.0.staging.set(false);
    }
}

#[wasm_bindgen]
pub struct BrowserSession {
    pending_inbox: PendingInbox,
    runtime: Runtime,
    host: HostRegistration,
    routing: BrowserRouting,
    origin_relays: Vec<TransportEndpoint>,
    started: bool,
    needs_flush: bool,
    queued_send_cutoff: Option<Instant>,
    parked_dropped: bool,
    announced_history: HashMap<String, String>,
    #[cfg(feature = "conformance")]
    startup_hydration_quarantines: Vec<String>,
}

#[wasm_bindgen]
impl BrowserSession {
    #[wasm_bindgen(js_name = apiVersion)]
    pub fn api_version() -> u32 {
        1
    }

    pub async fn open(input: String, call: Function) -> Result<BrowserSession, JsValue> {
        Self::open_browser(input, call)
            .await
            .map_err(JsValue::from_str)
    }

    pub async fn call(&mut self, name: String, input: String) -> String {
        let result = match serde_json::from_str(&input) {
            Ok(input) => self.dispatch(&name, input).await,
            Err(_) => Err("input"),
        };
        let mut value = result.unwrap_or_else(|error| json!({"error": error}));
        if value.is_object() && value.get("error").is_none() && self.parked_dropped {
            value["diagnostics"] = json!(["MDK_PARKED_DROPPED"]);
            self.parked_dropped = false;
        }
        if self.started
            && (value.is_object() || value.is_null())
            && let Some(cutoff) = self.queued_send_cutoff.take()
        {
            let remaining = cutoff.saturating_duration_since(Instant::now());
            value["queued_send_wake_ms"] = json!(remaining.as_nanos().div_ceil(1_000_000));
        }
        value.to_string()
    }
}

impl BrowserSession {
    async fn open_browser(input: String, call: Function) -> BridgeResult<Self> {
        let args: OpenInput = serde_json::from_str(&input).map_err(|_| "input")?;
        let identity = seam_bytes(&args.account)?;
        PublicKey::from_slice(&identity).map_err(|_| "id")?;
        let image = args
            .image
            .map(|image| B64.decode(image).map_err(|_| "storage_corrupt"))
            .transpose()?;
        let store = Store::new(image.as_deref()).map_err(|_| "storage_corrupt")?;
        let mut state = store
            .load()
            .map_err(|_| "storage_corrupt")?
            .map(serde_json::from_value::<BrowserState>)
            .transpose()
            .map_err(|_| "storage_corrupt")?
            .unwrap_or_default();
        let pending_inbox = PendingInbox::restore(&store, &state)?;
        state.migrate_resolved_outgoing();
        // Older snapshots marked an ambiguous first attempt as stuck.
        for row in state.outbox.values_mut() {
            if row.state == OutboundState::Stuck {
                row.state = OutboundState::Pending;
            }
        }
        let host = HostRegistration::new(BrowserHost {
            call,
            store,
            state: RefCell::new(state),
            staging: Cell::new(false),
            blocked: RefCell::default(),
            ack_waves: RefCell::default(),
            persist_lock: Default::default(),
            snapshot_digest: Cell::new(None),
            #[cfg(feature = "conformance")]
            saved_image: Cell::new(None),
            reclaim_on_image_limit: args.reclaim_on_image_limit,
            #[cfg(feature = "conformance")]
            conformance_point: Cell::new(None),
        })?;
        let slot = args.slot;
        let host_id = host.0;
        let proof = Arc::new(Mutex::new(ProofState::default()));
        let routing = BrowserRouting(Arc::new(Mutex::new(StaticTransportRouting::new(
            args.origin_relays.clone(),
        ))));

        let open = |time_ms: u64| {
            // The clock guard stays inside a single synchronous MDK open.
            let _clock = seam::pin_clock(time_ms).map_err(|_| "clock")?;
            let mut components = default_group_components();
            components.insert(NOSTR_ROUTING_COMPONENT_ID);
            let config = SessionConfig::with_storage(
                host_id.host()?.store.storage.clone(),
                Duration::ZERO,
                identity.clone(),
                Box::new(BrowserPeeler {
                    host: host_id,
                    boundary: BoundaryPeeler::new(args.account.clone()),
                    identity: args.account.clone(),
                }),
            )
            .supported_app_components(components)
            .account_identity_proof_signer(Arc::new(ProofSigner(proof.clone())));
            AccountDeviceRuntime::open(config, || {
                Ok::<_, SessionError>((
                    BrowserTransport(host_id),
                    routing.clone(),
                    BrowserKeyPackages {
                        host: host_id,
                        first_slot: slot.clone(),
                    },
                ))
            })
            .map_err(open_error)
        };
        let runtime = match open(js_sys::Date::now() as u64) {
            Ok(runtime) => runtime,
            Err(error) => {
                let request = proof
                    .lock()
                    .map_err(|_| "proof")?
                    .request
                    .clone()
                    .ok_or(error)?;
                let signature = host_id.sign(&request.unsigned).await?;
                let signature = hex::decode(signature)
                    .map_err(|_| "proof")?
                    .try_into()
                    .map_err(|_| "proof")?;
                proof.lock().map_err(|_| "proof")?.signature =
                    Some((request.unsigned.id, signature));
                open(request.unsigned.created_at * 1000)?
            }
        };
        *proof.lock().map_err(|_| "proof")? = ProofState::default();
        #[cfg(feature = "conformance")]
        let startup_hydration_quarantines = {
            let mut groups = runtime
                .quarantined_groups()
                .into_iter()
                .map(|(group, _)| hex::encode(group.as_slice()))
                .collect::<Vec<_>>();
            groups.sort_unstable();
            groups
        };
        let session = Self {
            pending_inbox,
            host,
            runtime,
            routing,
            origin_relays: args.origin_relays,
            started: false,
            needs_flush: false,
            queued_send_cutoff: None,
            parked_dropped: false,
            announced_history: HashMap::new(),
            #[cfg(feature = "conformance")]
            startup_hydration_quarantines,
        };
        session
            .runtime
            .set_periodic_maintenance_policy(
                cgka_traits::maintenance::PeriodicMaintenancePolicy::Disabled,
            )
            .map_err(account_error)?;
        session.refresh_routes()?;
        Ok(session)
    }

    async fn persist(&mut self) -> BridgeResult<()> {
        // Preparing a collecting pass may rebase its durable deadline after
        // reopen. Save that change in the same image as the queued intent.
        self.needs_flush = true;
        let mut cutoff = None;
        for group in self.runtime.live_group_ids().map_err(account_error)? {
            self.record_queued_send_cutoff(&group, &mut cutoff)?;
        }
        self.host.0.persist().await?;
        self.queued_send_cutoff = cutoff;
        self.needs_flush = false;
        Ok(())
    }

    fn refresh_routes(&self) -> BridgeResult<bool> {
        let host = self.host.0.host()?;
        let mut routing = StaticTransportRouting::new(self.origin_relays.clone());
        for (peer, relays) in &host.state.borrow().routes {
            routing = routing.with_inbox_route(MemberId::new(seam_bytes(peer)?), relays.clone());
        }
        for group in self.runtime.live_group_ids().map_err(account_error)? {
            let Ok(route) = self.group_route(&group) else {
                continue;
            };
            {
                let id = hex::encode(group.as_slice());
                let mut state = host.state.borrow_mut();
                let history = state.history.entry(id).or_default();
                for relay in &route.relays {
                    history.seed_relay(relay);
                }
            }
            routing = routing.with_group_route(
                group,
                route.nostr_group_id.to_vec(),
                route.relays.into_iter().map(TransportEndpoint).collect(),
            );
        }
        let mut current = self.routing.0.lock().map_err(|_| "routing")?;
        let changed = current.group_subscriptions() != routing.group_subscriptions();
        *current = routing;
        Ok(changed)
    }

    fn group_route(&self, group: &GroupId) -> BridgeResult<NostrRoutingV1> {
        let route = self
            .runtime
            .app_component(group, NOSTR_ROUTING_COMPONENT_ID)
            .map_err(account_error)?
            .ok_or("room_unreadable")?;
        decode_nostr_routing_v1(&route).map_err(|_| "room_unreadable")
    }

    fn response_with_reference(&self) -> BridgeResult<Value> {
        let lifecycle = self
            .runtime
            .key_package_maintenance_status()
            .map_err(account_error)?;
        let reference = lifecycle
            .as_ref()
            .and_then(|row| row.authored_event_id.as_ref());
        let created_at = if reference.is_some() {
            lifecycle
                .as_ref()
                .and_then(|row| row.authored_event_created_at)
                .map(|stamp| stamp.0)
        } else {
            None
        };
        self.response(json!({
            "ref": reference.map(|id| hex::encode(id.as_slice())),
            "ref_created_at": created_at,
        }))
    }

    fn response(&self, mut result: Value) -> BridgeResult<Value> {
        let host = self.host.0.host()?;
        let state = host.state.borrow();
        result["events"] = json!(state.events());
        if !state.retained_commits.is_empty() {
            result["retained_commits"] = json!(
                state
                    .retained_commits
                    .view(js_sys::Date::now() as u64)
                    .collect::<Vec<_>>()
            );
        }
        Ok(result)
    }

    fn check_direct_key_package(
        &self,
        event: &Value,
        expected: &str,
        request: &CreateGroupRequest,
    ) -> BridgeResult<seam::KeyPackageCheck> {
        let requirements = self
            .runtime
            .create_key_package_requirements(request)
            .map_err(|error| error.privacy_safe_kind())?;
        seam::check_key_package(event, expected, js_sys::Date::now() as u64, &requirements)
            .map_err(|error| error.code)
    }

    async fn republish_same_bytes(&mut self, input: &Value) -> BridgeResult<Value> {
        let key = required(input, "event_id")?;
        let id = parse_id(key)?;
        let now_ms = self.history_now_ms();
        let host = self.host.0.host()?;
        if host
            .store
            .storage
            .outbound_fanout(&id)
            .map_err(|_| "storage_unavailable")?
            .is_some()
        {
            return Ok(json!({"staged": false}));
        }
        let targets = if input["targets"].is_null() {
            None
        } else {
            Some(serde_json::from_value(input["targets"].clone()).map_err(|_| "input")?)
        };
        let expired = host.state.borrow_mut().retained_commits.sweep(now_ms);
        let fanout = host
            .state
            .borrow()
            .retained_commits
            .stage(key, targets, now_ms)
            .map_err(|_| "input")?;
        if let Some(fanout) = fanout {
            self.runtime
                .put_outbound_fanout(&fanout)
                .map_err(session_error)?;
            self.persist().await?;
            return Ok(json!({"staged": true}));
        }
        if expired {
            self.persist().await?;
        }
        Ok(json!({"staged": false}))
    }

    async fn peer_progress_seen(&mut self, input: &Value) -> BridgeResult<Value> {
        let group = group_id(required(input, "room_id")?)?;
        let epoch = input["epoch"].as_u64().ok_or("input")?;
        let host = self.host.0.host()?;
        if host
            .state
            .borrow_mut()
            .retained_commits
            .peer_progress(&group, epoch)
        {
            self.persist().await?;
        }
        Ok(Value::Null)
    }

    async fn create(&mut self, args: CreateInput) -> BridgeResult<Value> {
        let host = self.host.0.host()?;
        let peer = MemberId::new(seam_bytes(&args.peer)?);
        if peer == self.runtime.self_id() || args.peer_relays.is_empty() {
            return Err("peer_invite_ref_invalid");
        }
        let tag = args.tag.unwrap_or_default();
        let route_id = args
            .group
            .as_deref()
            .map(seam_bytes)
            .transpose()?
            .map(|bytes| bytes.try_into().map_err(|_| "id"))
            .transpose()?
            .unwrap_or_else(rand::random);
        let relays = self
            .origin_relays
            .iter()
            .map(|relay| relay.0.clone())
            .collect();
        let route = NostrRoutingV1::new(route_id, relays).map_err(|_| "route")?;
        let mut request = seam::direct_room_request(
            tag.clone(),
            encode_nostr_routing_v1(&route).map_err(|_| "route")?,
        );
        let package = self
            .check_direct_key_package(&args.package, &args.peer, &request)?
            .into_package()
            .ok_or("peer_invite_ref_invalid")?;
        request.members.push(package);
        let operation = json!([
            args.peer,
            tag,
            args.operation
                .as_deref()
                .or_else(|| args.package["id"].as_str())
        ])
        .to_string();
        let existing = host.state.borrow().opened.get(&operation).cloned();
        if let Some(group) = existing {
            self.retry_welcome(&group_id(&group)?).await?;
            return self.response(json!({"group": group}));
        }

        host.state
            .borrow_mut()
            .routes
            .insert(args.peer, args.peer_relays);
        self.refresh_routes()?;
        let prepared = self
            .runtime
            .prepare_create_group_with_audit_context(request, Default::default())
            .await
            .map_err(account_error)?;
        let group = hex::encode(prepared.group_id.as_slice());
        {
            let mut state = host.state.borrow_mut();
            state.opened.insert(operation, group.clone());
            state
                .history
                .insert(group.clone(), RoomHistory::at_epoch(now().0));
        }
        self.refresh_routes()?;
        self.persist().await?;

        let effects = self
            .runtime
            .publish_prepared_session_effects_with_audit_context(
                prepared.effects,
                Default::default(),
            )
            .await
            .map_err(account_error)?;
        let failed = !effects.welcome_failures.is_empty()
            || !effects.failures.is_empty()
            || !effects.unresolved_publishes.is_empty();
        self.commit_effects(effects).await?;
        self.sync_groups().await?;
        if failed {
            return Err("invite_not_delivered");
        }
        self.response(json!({"group": group}))
    }

    async fn retry_welcome(&mut self, group: &GroupId) -> BridgeResult<()> {
        let owed = self
            .runtime
            .outstanding_welcome_deliveries()
            .map_err(account_error)?
            .into_iter()
            .filter_map(|(id, message)| (id == *group).then_some(message))
            .collect::<Vec<_>>();
        if owed.is_empty() {
            self.runtime.group_record(group).map_err(account_error)?;
            return Ok(());
        }
        let effects = self
            .runtime
            .retry_welcome_messages_with_audit_context(owed, Default::default())
            .await
            .map_err(account_error)?;
        let failed = !effects.welcome_failures.is_empty()
            || !effects.failures.is_empty()
            || !effects.unresolved_publishes.is_empty();
        self.commit_effects(effects).await?;
        if failed {
            return Err("invite_not_delivered");
        }
        Ok(())
    }

    async fn ingest(&mut self, input: &Value, allow_test_room: bool) -> BridgeResult<Value> {
        let message = seam::verified_message(&input["event"]).map_err(|_| "event")?;
        let mut relay = input["relay"].as_str().map(str::to_owned);
        let live_drained = input["live_drained"].as_bool() == Some(true);
        let host = self.host.0.host()?;
        let account = self.runtime.self_id();
        let id = hex::encode(message.id.as_slice());
        let hint = match &message.envelope {
            TransportEnvelope::Welcome { recipient } if *recipient == account => {
                let already_handled = {
                    let state = host.state.borrow();
                    state.invites.contains_key(&id)
                        || state.ignored.contains(&id)
                        || state.joined.contains_key(&id)
                };
                if already_handled {
                    return self.response(json!({"outcome": "duplicate"}));
                }
                let rumor = self.host.0.unwrap(&message).await?;
                if rumor.kind == KIND_MARMOT_WELCOME_RUMOR {
                    let inviter = MemberId::new(seam_bytes(&rumor.pubkey)?);
                    let prepared =
                        seam::rumor_message(&rumor, &id, &account).map_err(|_| "event")?;
                    let (preview, author) = host
                        .store
                        .preview_welcome(account.as_slice(), prepared)
                        .map_err(invite_preview_error)?;
                    let members = preview["members"].as_array().ok_or("event")?;
                    let self_hex = hex::encode(account.as_slice());
                    if inviter == account
                        || author.as_ref() != Some(&inviter)
                        || (!allow_test_room && members.len() != 2)
                        || (allow_test_room && !(2..=3).contains(&members.len()))
                        || !members.iter().any(|member| member == &rumor.pubkey)
                        || !members.iter().any(|member| member == &self_hex)
                    {
                        return Err("event");
                    }
                    host.state.borrow_mut().invites.insert(
                        id,
                        Invite {
                            inviter: rumor.pubkey,
                            received_at: js_sys::Date::now() as u64,
                            group: required(&preview, "room_id")?.to_owned(),
                            tag: required(&preview, "description")?.to_owned(),
                            event: input["event"].clone(),
                            relay,
                        },
                    );
                    self.persist().await?;
                    return self.response(json!({"outcome": "invite"}));
                }
                None
            }
            TransportEnvelope::GroupMessage { transport_group_id } => {
                let route = self
                    .routing
                    .group_subscriptions()
                    .into_iter()
                    .find(|route| route.transport_group_id == *transport_group_id);
                let Some(route) = route else {
                    let now = self.history_now_ms();
                    let admission = host.state.borrow_mut().unassigned.observe(
                        id,
                        transport_group_id,
                        &input["event"],
                        relay,
                        now,
                    );
                    let outcome = match admission {
                        Admission::Waiting => {
                            let known = self
                                .routing
                                .group_subscriptions()
                                .into_iter()
                                .map(|route| route.transport_group_id)
                                .collect();
                            let (_, dropped) =
                                host.state.borrow_mut().unassigned.maintain(now, &known);
                            self.persist().await?;
                            self.parked_dropped |= dropped;
                            "unknown_group"
                        }
                        Admission::Unchanged => "unknown_group",
                        Admission::Refused => "resource_refused",
                    };
                    return self.response(json!({"outcome": outcome}));
                };
                let group = hex::encode(route.group_id.as_slice());
                let saved = host
                    .state
                    .borrow()
                    .raw_ingress
                    .get(&id)
                    .map(|row| row.relay.clone());
                if let Some(saved_relay) = saved {
                    relay = saved_relay;
                } else if relay.as_ref().is_some_and(|relay| {
                    !route.endpoints.iter().any(|endpoint| endpoint.0 == *relay)
                }) {
                    return self.response(json!({"outcome": "other"}));
                } else if host
                    .store
                    .storage
                    .has_processed_transport_id(&message.id)
                    .map_err(|_| "storage_unavailable")?
                {
                    // The event is already durable. If we lose this cursor
                    // advance on restart, the older range can be replayed safely.
                    if live_drained {
                        if let Some(relay) = &relay {
                            host.state
                                .borrow_mut()
                                .history
                                .entry(group)
                                .or_default()
                                .checkpoint_live(relay);
                        }
                    } else {
                        self.sync_groups().await?;
                    }
                    return self.response(json!({"outcome": "duplicate"}));
                } else {
                    if host.state.borrow().raw_ingress.len() >= MAX_RAW_INGRESS {
                        if let Some(relay) = &relay {
                            host.state
                                .borrow_mut()
                                .history
                                .entry(group)
                                .or_default()
                                .preserve_gap(relay, message.timestamp.0);
                            self.persist().await?;
                        }
                        return self.response(json!({"outcome": "resource_refused"}));
                    }
                    host.state.borrow_mut().raw_ingress.insert(
                        id.clone(),
                        RawIngress {
                            group,
                            event: input["event"].clone(),
                            relay: relay.clone(),
                            first_ms: self.history_now_ms(),
                        },
                    );
                    self.persist().await?;
                    #[cfg(feature = "conformance")]
                    self.host.0.checkpoint("CP-10").await;
                }
                Some(route.group_id)
            }
            _ => return Err("event"),
        };
        let delivery = delivery(account, hint, message, relay);
        let ingested = {
            // Save the native ingress cursor and app effects in one image
            // before any automation created by ingress reaches a relay.
            let _barrier = NetworkBarrier::new(Rc::clone(&host));
            self.runtime
                .ingest_delivery(&delivery)
                .await
                .map_err(account_error)?
        };
        #[cfg(feature = "conformance")]
        self.host.0.checkpoint("CP-11").await;
        let outcome = match ingested.outcome {
            IngestOutcome::Processed => "processed",
            IngestOutcome::Buffered { .. } => "buffered",
            IngestOutcome::TransportDeferred { .. } => "deferred",
            IngestOutcome::ResourceRefused { .. } => "resource_refused",
            IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate,
            } => "duplicate",
            _ if delivery.group_id_hint.is_some() && ingested.left_object_unpersisted => {
                "resource_refused"
            }
            _ => "other",
        };
        self.commit_effects_with_ingress(
            ingested.effects,
            Some((&delivery, outcome, live_drained)),
        )
        .await?;
        self.sync_groups().await?;
        self.response(json!({"outcome": outcome}))
    }

    async fn drain_raw_ingress(&mut self) -> BridgeResult<()> {
        let host = self.host.0.host()?;
        let mut pending = host
            .state
            .borrow()
            .raw_ingress
            .iter()
            .map(|(id, row)| (row.first_ms, id.clone()))
            .collect::<Vec<_>>();
        pending.sort_unstable();
        for (_, id) in pending {
            let row = host.state.borrow().raw_ingress.get(&id).cloned();
            if let Some(row) = row {
                let input = json!({"event": row.event, "relay": row.relay});
                if let Err(error) = self.ingest(&input, false).await {
                    // An unavailable store leaves the old sealed input intact.
                    // A native transient failure leaves this row for the next wake.
                    if self.needs_flush
                        || matches!(error, "storage" | "storage_unavailable" | "storage_corrupt")
                    {
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }

    async fn accept(&mut self, id: &str) -> BridgeResult<Value> {
        let host = self.host.0.host()?;
        let joined = host.state.borrow().joined.get(id).cloned();
        if let Some(group) = joined {
            self.sync_groups().await?;
            return self.response(json!({"group": group}));
        }
        let invite = host
            .state
            .borrow()
            .invites
            .get(id)
            .cloned()
            .ok_or("invite_expired")?;
        let message = seam::verified_message(&invite.event).map_err(|_| "event")?;
        let result = {
            let _barrier = NetworkBarrier::new(host.clone());
            self.runtime
                .ingest_delivery(&delivery(
                    self.runtime.self_id(),
                    None,
                    message,
                    invite.relay,
                ))
                .await
                .map_err(account_error)?
        };
        let group = group_id(&invite.group)?;
        if !result.effects.events.iter().any(|event| {
            matches!(event,
                GroupEvent::GroupJoined { group_id, via_welcome, welcomer, .. }
                    if *group_id == group
                        && hex::encode(via_welcome.as_slice()) == id
                        && welcomer.as_ref().is_some_and(|peer|
                            hex::encode(peer.as_slice()) == invite.inviter)
            )
        }) {
            return Err("invite_expired");
        }
        {
            let mut state = host.state.borrow_mut();
            state.invites.remove(id);
            state.joined.insert(id.to_owned(), invite.group.clone());
            state
                .history
                .insert(invite.group.clone(), RoomHistory::at_epoch(now().0));
        }
        self.commit_effects(result.effects).await?;
        #[cfg(feature = "conformance")]
        self.host.0.checkpoint("CP-18").await;
        self.sync_groups().await?;
        self.response(json!({"group": invite.group}))
    }

    fn history_now_ms(&self) -> u64 {
        js_sys::Date::now() as u64
    }

    fn history_plan(&self) -> BridgeResult<HashMap<String, String>> {
        let host = self.host.0.host()?;
        let state = host.state.borrow();
        Ok(self
            .routing
            .group_subscriptions()
            .into_iter()
            .map(|route| {
                let id = hex::encode(route.group_id.as_slice());
                let revision = state
                    .history
                    .get(&id)
                    .map_or_else(|| "0".to_owned(), RoomHistory::revision);
                (id, revision)
            })
            .collect())
    }

    fn arm_history_refetch(&self) -> BridgeResult<bool> {
        let host = self.host.0.host()?;
        let mut state = host.state.borrow_mut();
        let mut changed = false;
        for route in self.routing.group_subscriptions() {
            let id = hex::encode(route.group_id.as_slice());
            if let Some(history) = state.history.get_mut(&id) {
                let epoch = self
                    .runtime
                    .group_record(&route.group_id)
                    .map_err(account_error)?
                    .epoch
                    .0;
                let relays = route
                    .endpoints
                    .into_iter()
                    .map(|relay| relay.0)
                    .collect::<Vec<_>>();
                changed |= history.refetch_due(epoch, self.history_now_ms(), &relays);
            }
        }
        Ok(changed)
    }

    async fn sync_groups(&mut self) -> BridgeResult<()> {
        let changed = self.refresh_routes()?;
        if self.started {
            if self.arm_history_refetch()? {
                self.persist().await?;
            }
            let plan = self.history_plan()?;
            if changed || self.announced_history != plan {
                self.runtime
                    .sync_transport_groups(None)
                    .await
                    .map_err(account_error)?;
                self.announced_history = plan;
            }
        }
        Ok(())
    }

    async fn history_begin(&mut self, group: &str, relay: &str) -> BridgeResult<Value> {
        let group_id = group_id(group)?;
        let route = self.group_route(&group_id)?;
        if !route.relays.iter().any(|endpoint| endpoint == relay) {
            return Err("route");
        }
        let host = self.host.0.host()?;
        // As in marmot-app's post-join runner, start one MDK deadline for
        // the joined copy. A relay reconnect must not postpone it.
        if self
            .runtime
            .post_join_history_fetch(&group_id)
            .map_err(account_error)?
            .is_some_and(|fetch| fetch.completion.is_none() && fetch.deadline_at.is_none())
        {
            let since = self
                .runtime
                .group_record(&group_id)
                .map_err(account_error)?
                .local_copy_welcome_created_at
                .map_or(0, |stamp| {
                    stamp.0.saturating_sub(history::HISTORY_OVERLAP_S)
                });
            self.runtime
                .start_post_join_history_fetch(&group_id)
                .map_err(account_error)?;
            let mut state = host.state.borrow_mut();
            let history = state.history.entry(group.to_owned()).or_default();
            for endpoint in &route.relays {
                history.preserve_gap(endpoint, since);
            }
        }
        // Start the EOSE deadline before the relay request, including after
        // reopen. Save it in the same image as the relay gap.
        self.runtime
            .mark_post_join_subscription_installed(&group_id)
            .map_err(account_error)?;
        let (since, generation) = {
            let mut state = host.state.borrow_mut();
            state.history_generation = state
                .history_generation
                .checked_add(1)
                .ok_or("storage_corrupt")?;
            let generation = state.history_generation;
            let since = state
                .history
                .entry(group.to_owned())
                .or_default()
                .begin(relay, generation);
            (since, generation)
        };
        self.persist().await?;
        Ok(json!({"since": since, "generation": generation.to_string()}))
    }

    async fn history_complete(&mut self, input: &Value, stuck: bool) -> BridgeResult<Value> {
        let group = required(input, "group")?;
        let relay = required(input, "relay")?;
        let generation: u64 = required(input, "generation")?
            .parse()
            .map_err(|_| "input")?;
        if generation == 0 {
            return Err("input");
        }
        let host = self.host.0.host()?;
        let epoch = group_id(group)
            .ok()
            .and_then(|id| self.runtime.group_record(&id).ok())
            .map(|record| record.epoch.0);
        let applied = host
            .state
            .borrow_mut()
            .history
            .get_mut(group)
            .is_some_and(|history| {
                let applied = history.complete(relay, generation, stuck);
                if applied && let Some(epoch) = epoch {
                    history.clear_recovered_stall(epoch);
                }
                applied
            });
        if applied {
            if !stuck {
                self.update_join_fetch(&group_id(group)?, group, false)?;
            }
            self.persist().await?;
        }
        Ok(json!({"applied": applied}))
    }

    fn update_join_fetch(&self, id: &GroupId, group: &str, expire: bool) -> BridgeResult<bool> {
        let Some(fetch) = self
            .runtime
            .post_join_history_fetch(id)
            .map_err(account_error)?
            .filter(|fetch| fetch.completion.is_none() && fetch.deadline_at.is_some())
        else {
            return Ok(false);
        };
        // An EOSE on just the connected subset is enough to start maintenance
        // grace, but only a drained, complete range on every route proves coverage.
        let host = self.host.0.host()?;
        let route = self.group_route(id)?;
        let covered = {
            let state = host.state.borrow();
            state
                .history
                .get(group)
                .is_some_and(|h| h.covers(&route.relays))
                && !state.raw_ingress.values().any(|row| row.group == group)
        };
        let result = if covered {
            self.runtime
                .finish_post_join_history_fetch(id, &fetch.obligation_id)
        } else if expire {
            self.runtime
                .expire_post_join_history_fetch(id, &fetch.obligation_id)
        } else {
            return Ok(false);
        };
        Ok(result.map_err(account_error)?.is_some())
    }

    async fn stage_send(&mut self, args: SendInput) -> BridgeResult<Value> {
        let host = self.host.0.host()?;
        if host.state.borrow().has_outgoing(&args.key) {
            return self.response(json!({"receipt": args.key}));
        }
        let group = group_id(&args.group)?;
        self.runtime.epoch_pin(&group).map_err(account_error)?;
        let wire_type = serde_json::from_str::<Value>(&args.text)
            .ok()
            .and_then(|body| {
                let kind = body["t"].as_str()?;
                matches!(
                    kind,
                    "hello" | "offer" | "withdraw" | "chat" | "done" | "reads"
                )
                .then(|| kind.to_owned())
            });
        let event = MarmotAppEvent::new(
            hex::encode(self.runtime.self_id().as_slice()),
            args.created_at,
            args.kind,
            args.tags,
            args.text,
        );
        let previous = {
            let mut state = host.state.borrow_mut();
            state.send_order = state
                .send_order
                .checked_add(1)
                .ok_or("storage_unavailable")?;
            let order = state.send_order;
            state.outbox.insert(
                args.key.clone(),
                Outbound {
                    group: args.group,
                    app_id: event.id.clone(),
                    #[cfg(feature = "conformance")]
                    payload_hash: Some(observation::payload_hash(&event.content)),
                    message_id: None,
                    event: Some(event),
                    order,
                    wire_type,
                    state: OutboundState::Queued,
                },
            )
        };
        if let Err(error) = self.persist().await {
            let mut state = host.state.borrow_mut();
            state.send_order -= 1;
            state.outbox.remove(&args.key);
            if let Some(row) = previous {
                state.outbox.insert(args.key, row);
            }
            return Err(error);
        }
        #[cfg(feature = "conformance")]
        self.host.0.checkpoint("CP-19").await;
        self.response(json!({"receipt": args.key}))
    }

    fn recall(
        &mut self,
        room: &str,
        keys: &BTreeSet<String>,
        all: bool,
    ) -> BridgeResult<Vec<String>> {
        let host = self.host.0.host()?;
        let group = group_id(room)?;
        let fanouts = self
            .runtime
            .outbound_fanouts_for_group(&group)
            .map_err(session_error)?;
        let queued = host
            .store
            .storage
            .list_queued_outbound_intents(&group)
            .map_err(|_| "storage_unavailable")?;
        let mut recalled = Vec::new();
        for (key, row) in &mut host.state.borrow_mut().outbox {
            if row.group != room
                || !row.state.is_pending()
                || !(keys.contains(key) || (all && !key.starts_with("hello:")))
            {
                continue;
            }
            let staged = fanouts
                .iter()
                .filter(|fanout| {
                    fanout
                        .application_message()
                        .is_some_and(|msg| msg.app_event_id == row.app_id)
                })
                .collect::<Vec<_>>();
            if staged.iter().any(|fanout| {
                fanout.possible_exposure()
                    || fanout.outcome().accepted_targets > 0
                    || fanout
                        .target_statuses()
                        .iter()
                        .enumerate()
                        .any(|(index, _)| {
                            fanout.target_attempt_count(index) != 0
                                && !fanout
                                    .target_failure(index)
                                    .is_some_and(TransportEndpointFailure::proves_nothing_sent)
                        })
            }) {
                continue;
            }
            for fanout in staged {
                host.store
                    .storage
                    .delete_outbound_fanout(fanout.message_id())
                    .map_err(|_| "storage_unavailable")?;
            }
            for intent in &queued {
                if matches!(&intent.intent, SendIntent::AppMessage { payload, .. }
                    if MarmotAppEvent::decode(payload).is_ok_and(|event| event.id == row.app_id))
                {
                    host.store
                        .storage
                        .delete_queued_outbound_intent(&intent.id)
                        .map_err(|_| "storage_unavailable")?;
                }
            }
            row.event = None;
            row.state = OutboundState::Recalled;
            recalled.push(key.clone());
        }
        Ok(recalled)
    }

    fn publication_matches_current_handoff(
        state: &BrowserState,
        group: &str,
        app_id: &str,
        message_id: &str,
    ) -> bool {
        let same_app = |row: &Outbound| row.group == group && row.app_id == app_id;
        let same_message = |row: &Outbound| row.message_id.as_deref() == Some(message_id);
        let mut active = state.outbox.values().filter(|row| same_app(row));
        active
            .clone()
            .any(|row| row.state == OutboundState::Published && same_message(row))
            && !active.any(|row| row.state.is_pending() || row.state == OutboundState::ResendOwed)
            && !state
                .retired_outbox
                .values()
                .any(|row| same_app(row) && same_message(row))
    }

    fn retire_accepted_app_intents(
        host: &BrowserHost,
        state: &BrowserState,
        accepted: &[PublishedApplicationMessage],
    ) -> BridgeResult<()> {
        let mut accepted_by_group = HashMap::<_, HashSet<_>>::new();
        for published in accepted {
            let group = hex::encode(published.group_id.as_slice());
            let message_id = hex::encode(published.message_id.as_slice());
            let app_id = published.app_event_id.as_str();
            if Self::publication_matches_current_handoff(state, &group, app_id, &message_id) {
                accepted_by_group
                    .entry(&published.group_id)
                    .or_default()
                    .insert(app_id);
            }
        }
        let storage = &host.store.storage;
        for (group, app_ids) in accepted_by_group {
            let queued = storage
                .list_queued_outbound_intents(group)
                .map_err(|_| "storage_unavailable")?;
            for row in queued {
                if matches!(row.intent, SendIntent::AppMessage { payload, .. }
                    if MarmotAppEvent::decode(&payload).is_ok_and(|event| app_ids.contains(event.id.as_str())))
                {
                    storage
                        .delete_queued_outbound_intent(&row.id)
                        .map_err(|_| "storage_unavailable")?;
                }
            }
        }
        Ok(())
    }

    fn record_history_epochs(
        &self,
        host: &BrowserHost,
        state: &mut BrowserState,
        events: &[GroupEvent],
    ) {
        let changed_groups = events
            .iter()
            .filter_map(|event| match event {
                GroupEvent::EpochChanged { group_id, .. }
                | GroupEvent::GroupStateInvalidated { group_id, .. }
                | GroupEvent::GroupStateRevalidated { group_id, .. } => Some(group_id),
                _ => None,
            })
            .collect::<HashSet<_>>();
        for group in changed_groups {
            let Ok(record) = self.runtime.group_record(group) else {
                continue;
            };
            let id = hex::encode(group.as_slice());
            let timestamp = record
                .epoch
                .0
                .checked_sub(1)
                .and_then(|parent| processed_commit_at(host, group, EpochId(parent)));
            if let Some(timestamp) = timestamp {
                state
                    .history
                    .entry(id.clone())
                    .or_default()
                    .set_epoch_since(timestamp.min(now().0));
            }
            if let Some(history) = state.history.get_mut(&id) {
                history.clear_recovered_stall(record.epoch.0);
            }
        }
    }

    fn selected_peer_commit(
        &self,
        host: &BrowserHost,
        group: &GroupId,
        epoch: EpochId,
        me: &MemberId,
    ) -> bool {
        let Some(parent) = epoch.0.checked_sub(1).map(EpochId) else {
            return false;
        };
        let Some(payload) = processed_commit_payload(host, group, parent) else {
            return false;
        };
        // An inbound canonical Commit has no local sealed-send provenance.
        // A pure SelfUpdate has no state-change actor, so only infer the peer
        // on this direct-session path when this account has exactly one leaf.
        payload.as_openmls_wire().is_some()
            && payload.own_commit_stamp().is_none()
            && payload.as_exact_transport().is_none()
            && self
                .runtime
                .canonical_group_membership(group)
                .is_ok_and(|membership| {
                    membership.local_leaf_active
                        && membership
                            .member_leaves
                            .iter()
                            .filter(|leaf| leaf.member == *me)
                            .count()
                            == 1
                        && membership
                            .member_leaves
                            .iter()
                            .any(|leaf| leaf.member != *me)
                })
    }

    async fn commit_effects(&mut self, effects: AccountDeviceEffects) -> BridgeResult<()> {
        self.commit_effects_with_ingress(effects, None).await
    }

    async fn commit_effects_with_ingress(
        &mut self,
        effects: AccountDeviceEffects,
        ingress: Option<(&TransportDelivery, &str, bool)>,
    ) -> BridgeResult<()> {
        let host = self.host.0.host()?;
        #[cfg(feature = "conformance")]
        let mut delivered = false;
        let mut already_applied = Vec::new();
        let resend_owed = {
            let mut state = host.state.borrow_mut();
            self.record_history_epochs(&host, &mut state, &effects.events);
            let me = self.runtime.self_id();
            for event in &effects.events {
                match event {
                    GroupEvent::MessageReceived {
                        group_id,
                        sender,
                        epoch,
                        ..
                    } if *sender != me => {
                        state.retained_commits.peer_progress(group_id, epoch.0);
                    }
                    GroupEvent::GroupStateChanged {
                        group_id,
                        actor: Some(sender),
                        epoch,
                        ..
                    } if *sender != me => {
                        state
                            .retained_commits
                            .peer_progress(group_id, epoch.0.saturating_sub(1));
                    }
                    GroupEvent::EpochChanged { group_id, to, .. }
                        if self.selected_peer_commit(&host, group_id, *to, &me) =>
                    {
                        state
                            .retained_commits
                            .peer_progress(group_id, to.0.saturating_sub(1));
                    }
                    _ => {}
                }
            }
            let mut resend_owed = false;
            let now_ms = js_sys::Date::now() as u64;
            for app in &effects.unresolved_app_messages {
                let group = hex::encode(app.group_id.as_slice());
                let message_id = hex::encode(app.message_id.as_slice());
                if let Some(row) = state.bind_outgoing(&group, &app.app_event_id, &message_id) {
                    if !row.state.is_pending() {
                        continue;
                    }
                    let fanout = host
                        .store
                        .storage
                        .outbound_fanout(&app.message_id)
                        .map_err(|_| "storage_unavailable")?;
                    row.state = if fanout
                        .as_ref()
                        .is_some_and(|fanout| waits_too_long_for_first_ack(fanout, now_ms))
                    {
                        OutboundState::Stuck
                    } else {
                        OutboundState::Pending
                    };
                }
            }
            for app in &effects.failed_app_messages {
                let group = hex::encode(app.group_id.as_slice());
                let message_id = hex::encode(app.message_id.as_slice());
                if let Some(row) = state.bind_outgoing(&group, &app.app_event_id, &message_id) {
                    if !row.state.is_pending() {
                        continue;
                    }
                    row.event = None;
                    row.state = OutboundState::Failed;
                }
            }
            for app in &effects.published_app_messages {
                let group = hex::encode(app.group_id.as_slice());
                let message_id = hex::encode(app.message_id.as_slice());
                if let Some(row) = state.bind_outgoing(&group, &app.app_event_id, &message_id) {
                    if !row.state.is_pending() {
                        continue;
                    }
                    row.event = None;
                    row.state = OutboundState::Published;
                }
            }
            for event in effects.events {
                if let GroupEvent::AppMessageInvalidated {
                    group_id,
                    message_id,
                    reason: AppMessageInvalidationReason::LosingBranch,
                    ..
                } = &event
                {
                    resend_owed |= state.owe_resend(
                        &hex::encode(group_id.as_slice()),
                        &hex::encode(message_id.as_slice()),
                    );
                }
                if let GroupEvent::MessageReceived {
                    group_id,
                    message_id,
                    authority,
                    sender,
                    payload,
                    ..
                } = event
                {
                    let group = hex::encode(group_id.as_slice());
                    let sender = hex::encode(sender.as_slice());
                    if let Ok(app) = MarmotAppEvent::decode(&payload) {
                        let id = format!("{group}:{}", app.id);
                        if app.validate_sender(&sender).is_err() {
                            continue;
                        }
                        let can_delete = authority.is_some()
                            || !cgka_traits::reporting::requires_source_authority(app.kind);
                        if state.acked_inbox.contains_key(&id) {
                            if can_delete {
                                already_applied.push(message_id);
                            }
                            continue;
                        }
                        if self.pending_inbox.unconfirmed.contains(&id) {
                            continue;
                        }
                        if can_delete {
                            self.pending_inbox
                                .deletable
                                .entry(id.clone())
                                .or_default()
                                .insert(message_id);
                        }
                        if !state.inbox.iter().any(|row| row.id == id) {
                            #[cfg(feature = "conformance")]
                            state.conformance_delivered.entry(id.clone()).or_insert_with(|| json!({
                                "id": id, "group": group, "app_event_id": app.id, "sender": sender,
                                "payload_hash": observation::payload_hash(&app.content),
                            }));
                            let seq = app
                                .first_tag_value("seq")
                                .and_then(|seq| seq.parse().ok())
                                .unwrap_or(0);
                            #[cfg(feature = "conformance")]
                            {
                                delivered = true;
                            }
                            state.inbox.push(Inbox {
                                id,
                                group,
                                sender,
                                message_id: app.id,
                                content: app.content,
                                created_at: app.created_at,
                                seq,
                            });
                        }
                    }
                }
            }
            if let Some((delivery, outcome, live_drained)) = ingress {
                if let Some(group) = &delivery.group_id_hint {
                    let group_hex = hex::encode(group.as_slice());
                    let history = state.history.entry(group_hex).or_default();
                    if outcome == "processed" {
                        if let Some(relay) = &delivery.source.endpoint {
                            history.observe_processed(&relay.0, delivery.message.timestamp.0);
                        }
                    } else if outcome == "deferred" {
                        let epoch = self
                            .runtime
                            .group_record(group)
                            .map_err(account_error)?
                            .epoch
                            .0;
                        history.observe_deferred(epoch, self.history_now_ms());
                    } else if outcome == "resource_refused"
                        && let Some(relay) = &delivery.source.endpoint
                    {
                        history.preserve_gap(&relay.0, delivery.message.timestamp.0);
                    }
                    if live_drained && let Some(relay) = &delivery.source.endpoint {
                        history.checkpoint_live(&relay.0);
                    }
                }
                state
                    .raw_ingress
                    .remove(&hex::encode(delivery.message.id.as_slice()));
            }
            // Resuming the frozen fanout reports acceptance without the
            // native intent reference. Retire it only if the final projection
            // still matches that handoff after applying branch invalidations.
            Self::retire_accepted_app_intents(&host, &state, &effects.published_app_messages)?;
            resend_owed
        };
        if !already_applied.is_empty() {
            host.store
                .storage
                .delete_pending_application_events(&already_applied)
                .map_err(|_| "storage_unavailable")?;
        }
        #[cfg(feature = "conformance")]
        if effects
            .pending
            .iter()
            .any(|effect| matches!(effect, marmot_session::PendingResolution::Confirmed { .. }))
        {
            self.host.0.checkpoint("CP-06").await;
        }
        self.persist().await?;
        if resend_owed {
            #[cfg(feature = "conformance")]
            self.host.0.checkpoint("CP-13").await;
        }
        #[cfg(feature = "conformance")]
        {
            if delivered {
                self.host.0.checkpoint("CP-15").await;
            }
            if !effects.pending.is_empty()
                || !effects.published_app_messages.is_empty()
                || !effects.failed_app_messages.is_empty()
            {
                self.host.0.checkpoint("CP-17").await;
            }
        }
        // Keep the publication projection durable before releasing its fanout.
        // Retiring the fanout changes the SQLite image again.
        if !effects.published_app_messages.is_empty() {
            // MDK matches the published id to the frozen row and checks all
            // targets and the MLS state. Persist that deletion before returning.
            self.runtime
                .acknowledge_published_app_messages(&effects.published_app_messages)
                .map_err(account_error)?;
            self.persist().await?;
        }
        Ok(())
    }

    fn wake_fanouts(&self, wake: bool) -> BridgeResult<bool> {
        let host = self.host.0.host()?;
        let blocked = host.blocked.take();
        let mut changed = false;
        for mut fanout in self.runtime.outbound_fanouts().map_err(session_error)? {
            let woken = if wake {
                fanout.wake_targets_for_restored_connectivity()
            } else if blocked.contains(fanout.message_id()) {
                fanout.wake_retryable_unavailable_targets()
            } else {
                0
            };
            if woken > 0 {
                changed = true;
                self.runtime
                    .put_outbound_fanout(&fanout)
                    .map_err(session_error)?;
            }
        }
        Ok(changed)
    }

    async fn retry_unassigned_inputs(&mut self) -> BridgeResult<()> {
        let host = self.host.0.host()?;
        let known = self
            .routing
            .group_subscriptions()
            .into_iter()
            .map(|route| route.transport_group_id)
            .collect();
        let (changed, dropped) = host
            .state
            .borrow_mut()
            .unassigned
            .maintain(self.history_now_ms(), &known);
        if changed {
            self.persist().await?;
            self.parked_dropped |= dropped;
        }
        let mut consumed_any = false;
        let ready = host.state.borrow().unassigned.ready(&known);
        for (id, input) in ready {
            let consumed = match self.ingest(&input, false).await {
                Ok(result) => !matches!(
                    result["outcome"].as_str(),
                    Some("resource_refused" | "unknown_group")
                ),
                Err("event") => true,
                Err(error @ ("persist" | "storage_corrupt" | "storage_unavailable")) => {
                    return Err(error);
                }
                Err(_) => false,
            };
            if consumed {
                host.state.borrow_mut().unassigned.remove(&id);
                consumed_any = true;
            }
        }
        if consumed_any {
            self.persist().await?;
        }
        Ok(())
    }

    fn convergence_ready(&mut self, group: &GroupId) -> BridgeResult<bool> {
        // The outbound ambiguity gate omits canonical application input and
        // deferred transport rows ready to try a new epoch or commit graph.
        let cutoff = self
            .runtime
            .prepare_convergence_cutoff_delay_ms(group)
            .map_err(account_error)?;
        let ready = cutoff == Some(0)
            || self
                .runtime
                .deferred_peel_cutoff_delay_ms(group)
                .map_err(account_error)?
                == Some(0);
        Ok(ready)
    }

    fn has_owed_post_join_rotation(&self) -> BridgeResult<bool> {
        for group in self.runtime.live_group_ids().map_err(account_error)? {
            let obligations = self
                .runtime
                .maintenance_obligations_for_group(&group)
                .map_err(session_error)?;
            if obligations.iter().any(|row| {
                row.trigger == MaintenanceTrigger::PostJoin
                    && !matches!(
                        row.phase,
                        MaintenancePhase::Complete | MaintenancePhase::Failed
                    )
            }) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn record_queued_send_cutoff(
        &mut self,
        group: &GroupId,
        earliest: &mut Option<Instant>,
    ) -> BridgeResult<()> {
        if self
            .runtime
            .has_queued_outbound_intents(group)
            .map_err(account_error)?
            && self
                .host
                .0
                .host()?
                .store
                .storage
                .convergence_pass(group)
                .map_err(|_| "storage_unavailable")?
                .is_some_and(|pass| pass.phase == cgka_traits::ConvergencePassPhase::Collecting)
            && let Some(delay) = self
                .runtime
                .prepare_convergence_cutoff_delay_ms(group)
                .map_err(account_error)?
        {
            let cutoff = Instant::now() + Duration::from_millis(delay);
            *earliest = Some(earliest.map_or(cutoff, |prior| prior.min(cutoff)));
        }
        Ok(())
    }

    async fn resume(&mut self, wake: bool) -> BridgeResult<Value> {
        self.drain_raw_ingress().await?;
        self.retry_unassigned_inputs().await?;
        let host = self.host.0.host()?;
        let mut history_changed = false;
        for group in self.runtime.live_group_ids().map_err(account_error)? {
            history_changed |=
                self.update_join_fetch(&group, &hex::encode(group.as_slice()), true)?;
            if self.convergence_ready(&group)?
                || self
                    .runtime
                    .has_pending_convergence_inputs(&group)
                    .map_err(account_error)?
                || self
                    .runtime
                    .has_queued_outbound_intents(&group)
                    .map_err(account_error)?
            {
                let effects = {
                    let _barrier = NetworkBarrier::new(host.clone());
                    self.runtime
                        .advance_convergence(&group)
                        .await
                        .map_err(account_error)?
                };
                #[cfg(feature = "conformance")]
                self.host.0.checkpoint("CP-09").await;
                self.commit_effects(effects).await?;
            }
        }
        if history_changed {
            self.persist().await?;
        }
        self.wake_fanouts(wake)?;
        let effects = self
            .runtime
            .resume_outbound_fanouts()
            .await
            .map_err(account_error)?;
        self.commit_effects(effects).await?;

        let mut queued = host
            .state
            .borrow()
            .outbox
            .iter()
            .filter(|(_, row)| row.state.is_pending() && row.event.is_some())
            .map(|(key, row)| {
                (
                    row.order,
                    key.clone(),
                    row.group.clone(),
                    row.event.clone().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        queued.sort_unstable_by_key(|(order, ..)| *order);
        for (_, key, room, event) in queued {
            let group = group_id(&room)?;
            let fanouts = self
                .runtime
                .outbound_fanouts_for_group(&group)
                .map_err(session_error)?;
            if fanouts.iter().any(|fanout| {
                fanout
                    .application_message()
                    .is_some_and(|msg| msg.app_event_id == event.id)
            }) || self
                .runtime
                .has_queued_outbound_intents(&group)
                .map_err(account_error)?
                || self
                    .runtime
                    .queued_outbound_intents_blocked_by_fanouts(&group)
                    .map_err(account_error)?
            {
                continue;
            }
            if self.runtime.epoch_pin(&group).is_err() {
                continue;
            }
            let effects = {
                // Foreground sends may settle native ingress before staging
                // their output. The saved projection has to precede I/O.
                let _barrier = NetworkBarrier::new(host.clone());
                self.runtime
                    .send(SendIntent::AppMessage {
                        group_id: group.clone(),
                        payload: event.encode().map_err(|_| "text")?,
                        // Ordinary wire messages may wait for the selected branch.
                        expected_epoch: None,
                    })
                    .await
                    .map_err(account_error)?
            };
            if let Some(row) = host.state.borrow_mut().outbox.get_mut(&key) {
                row.state = OutboundState::Pending;
            }
            self.commit_effects(effects).await?;
            self.wake_fanouts(false)?;
            let effects = self
                .runtime
                .resume_outbound_fanouts()
                .await
                .map_err(account_error)?;
            self.commit_effects(effects).await?;
        }

        let key_package_enabled = self.host.0.key_package_enabled()?;
        if key_package_enabled || self.has_owed_post_join_rotation()? {
            let effects = {
                let _barrier = NetworkBarrier::new(host.clone());
                self.runtime
                    .run_due_maintenance()
                    .await
                    .map_err(account_error)?
            };
            self.commit_effects(effects).await?;
            // Maintenance can stage a required commit under NetworkBarrier.
            // Retry that saved event before returning to the periodic wake.
            if self.wake_fanouts(false)? {
                let effects = self
                    .runtime
                    .resume_outbound_fanouts()
                    .await
                    .map_err(account_error)?;
                self.commit_effects(effects).await?;
            }
        }
        if key_package_enabled
            && self
                .runtime
                .key_package_network_maintenance_due()
                .map_err(account_error)?
        {
            let _ = self.runtime.publish_fresh_key_package().await;
            self.persist().await?;
        }
        self.sync_groups().await?;
        // Read MDK's final deadlines after the drain, even if this pass did
        // not write an image. An already-due blocked target must not busy-loop.
        for group in self
            .runtime
            .outbound_fanout_group_ids()
            .map_err(session_error)?
        {
            if let Some(delay) = self
                .runtime
                .outbound_fanout_retry_delay_ms(&group)
                .map_err(account_error)?
                && delay > 0
            {
                let cutoff = Instant::now() + Duration::from_millis(delay);
                self.queued_send_cutoff = Some(
                    self.queued_send_cutoff
                        .map_or(cutoff, |prior| prior.min(cutoff)),
                );
            }
        }
        self.response_with_reference()
    }

    fn groups(&self) -> BridgeResult<Value> {
        self.groups_at(self.history_now_ms())
    }

    fn groups_at(&self, now_ms: u64) -> BridgeResult<Value> {
        let host = self.host.0.host()?;
        let state = host.state.borrow();
        let me = self.runtime.self_id();
        let quarantined = self
            .runtime
            .quarantined_groups()
            .into_iter()
            .map(|(group, _)| group)
            .collect::<Vec<_>>();
        let mut rooms = Vec::new();
        for group in host
            .store
            .storage
            .list_groups()
            .map_err(|_| "storage_unavailable")?
        {
            let id = hex::encode(group.as_slice());
            if quarantined.contains(&group) {
                rooms.push(json!({
                    "id": id, "peer": null, "health": "unreadable",
                    "hydration_quarantined": true, "joined": false, "relays": [],
                }));
                continue;
            }
            let stored = self.runtime.group_record(&group).map_err(account_error)?;
            let route = self.group_route(&group).ok();
            let peer = stored
                .members
                .iter()
                .find(|member| member.id != me)
                .map(|member| hex::encode(member.id.as_slice()));
            let mut publication_stuck_at_ms = None;
            let health = if stored.is_terminal() {
                "removed"
            } else if stored.unrecoverable || route.is_none() {
                "unreadable"
            } else if route.as_ref().is_some_and(|route| {
                state.history.get(&id).is_some_and(|history| {
                    route.relays.iter().any(|relay| history.relay_stuck(relay))
                })
            }) {
                "stuck"
            } else {
                let fanouts = self
                    .runtime
                    .outbound_fanouts_for_group(&group)
                    .map_err(session_error)?;
                let oldest = fanouts
                    .iter()
                    .filter(|fanout| awaiting_first_group_ack(fanout))
                    .map(OutboundFanout::created_at_ms)
                    .min();
                let queued = state
                    .outbox
                    .values()
                    .any(|row| row.group == id && row.state.is_pending());
                match oldest {
                    Some(created) if now_ms.saturating_sub(created) >= FIRST_ACK_STUCK_AFTER_MS => {
                        publication_stuck_at_ms =
                            Some(created.saturating_add(FIRST_ACK_STUCK_AFTER_MS));
                        "stuck"
                    }
                    Some(_) => "sending",
                    None if queued => "sending",
                    None => "ok",
                }
            };
            let joined =
                state.joined.values().any(|accepted| *accepted == id) || stored.epoch.0 > 1;
            rooms.push(json!({
                "id": id, "peer": peer, "health": health,
                // Keep the health value for existing clients and expose whether the
                // same room can recover by retrying publication.
                "publication_stuck": publication_stuck_at_ms.is_some(),
                "publication_stuck_at_ms": publication_stuck_at_ms,
                "joined": joined, "relays": route.map(|route| route.relays).unwrap_or_default(),
            }));
        }
        Ok(json!(rooms))
    }

    #[cfg(feature = "conformance")]
    fn conformance_runtime_epoch(&self, group: &GroupId) -> Option<cgka_traits::EpochState> {
        self.runtime.epoch_state(group)
    }

    #[cfg(feature = "conformance")]
    fn conformance_has_pending_convergence(&self, group: &GroupId) -> BridgeResult<bool> {
        self.runtime
            .has_pending_convergence_inputs(group)
            .map_err(account_error)
    }

    #[cfg(feature = "conformance")]
    async fn diff_create(&mut self) -> BridgeResult<Value> {
        let route = NostrRoutingV1::new(
            rand::random(),
            self.origin_relays
                .iter()
                .map(|relay| relay.0.clone())
                .collect(),
        )
        .map_err(|_| "route")?;
        let (group_id, _) = self
            .runtime
            .create_group(CreateGroupRequest {
                name: "comparison".into(),
                description: String::new(),
                members: Vec::new(),
                required_features: Vec::new(),
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: encode_nostr_routing_v1(&route).map_err(|_| "route")?,
                }],
                initial_admins: Vec::new(),
            })
            .await
            .map_err(account_error)?;
        self.refresh_routes()?;
        self.persist().await?;
        let epoch = self
            .runtime
            .group_record(&group_id)
            .map_err(account_error)?
            .epoch
            .0;
        Ok(json!({"group": hex::encode(group_id.as_slice()), "epoch": epoch}))
    }

    #[cfg(feature = "conformance")]
    async fn diff_commit(&mut self, group_id: GroupId, resume: bool) -> BridgeResult<Value> {
        let effects = if resume {
            self.runtime.resume_outbound_fanouts().await
        } else {
            self.runtime
                .send(SendIntent::SelfUpdate {
                    group_id: group_id.clone(),
                })
                .await
        }
        .map_err(account_error)?;
        let confirmed = effects
            .pending
            .iter()
            .any(|result| matches!(result, marmot_session::PendingResolution::Confirmed { .. }));
        let rolled_back = effects
            .pending
            .iter()
            .any(|result| matches!(result, marmot_session::PendingResolution::RolledBack { .. }));
        let epoch = self
            .runtime
            .group_record(&group_id)
            .map_err(account_error)?
            .epoch
            .0;
        self.commit_effects(effects).await?;
        Ok(json!({"confirmed": confirmed, "rolled_back": rolled_back, "epoch": epoch}))
    }

    #[cfg(feature = "conformance")]
    async fn diff_invite(&mut self, input: &Value) -> BridgeResult<Value> {
        let group = group_id(required(input, "group")?)?;
        let peer = required(input, "peer")?;
        let requirements = self
            .runtime
            .invite_key_package_requirements(&group)
            .map_err(|error| error.privacy_safe_kind())?;
        let package = seam::check_key_package(
            &input["package"],
            peer,
            js_sys::Date::now() as u64,
            &requirements,
        )
        .map_err(|_| "peer_invite_ref_invalid")?
        .into_package()
        .ok_or("peer_invite_ref_invalid")?;
        let host = self.host.0.host()?;
        host.state
            .borrow_mut()
            .routes
            .insert(peer.to_owned(), self.origin_relays.clone());
        self.refresh_routes()?;
        let effects = self
            .runtime
            .send(SendIntent::Invite {
                group_id: group,
                key_packages: vec![package],
                initial_admins: Vec::new(),
            })
            .await
            .map_err(account_error)?;
        self.commit_effects(effects).await?;
        Ok(Value::Null)
    }

    async fn publish_key_package_reference(
        &mut self,
        replace_missing: bool,
    ) -> BridgeResult<Value> {
        let host = self.host.0.host()?;
        host.state.borrow_mut().key_package_enabled = true;
        self.persist().await?;
        if replace_missing
            || self
                .runtime
                .key_package_network_maintenance_due()
                .map_err(account_error)?
        {
            self.runtime
                .publish_fresh_key_package()
                .await
                .map_err(account_error)?;
        } else {
            self.runtime
                .republish_key_package()
                .await
                .map_err(account_error)?;
        }
        self.persist().await?;
        self.response_with_reference()
    }

    async fn dispatch(&mut self, name: &str, input: Value) -> BridgeResult<Value> {
        #[cfg(feature = "conformance")]
        let name = match name {
            "conformance_update" => "diff_update",
            "conformance_create_group" => "diff_create",
            "conformance_invite" => "diff_invite",
            "conformance_accept" => "accept",
            "conformance_welcome_owed" => "diff_welcome_owed",
            "conformance_key_package" => "key_package",
            "conformance_retry_delay" => "diff_retry_delay",
            "conformance_app_send" => "send",
            "conformance_app_recall" => "recall",
            "conformance_forget" => "forget",
            "conformance_resume" => "resume",
            "conformance_ingest" => "ingest",
            _ => name,
        };
        if self.needs_flush {
            self.persist().await?;
        }
        // Only commands saving a new image contribute timing metadata.
        // In particular a nullable lookup must keep its scalar result.
        self.queued_send_cutoff = None;
        let host = self.host.0.host()?;
        match name {
            "start" => {
                let peers = string_set(&input, "recall_peers")?;
                let mut rooms = string_set(&input, "recall_rooms")?;
                for room in self.groups()?.as_array().ok_or("storage_corrupt")? {
                    if room["peer"]
                        .as_str()
                        .is_some_and(|peer| peers.contains(peer))
                    {
                        rooms.insert(required(room, "id")?.to_owned());
                    }
                }
                for room in rooms {
                    self.recall(&room, &BTreeSet::new(), true)?;
                }
                host.state.borrow_mut().prune_inbox_acks(now().0);
                self.refresh_routes()?;
                self.persist().await?;
                self.drain_raw_ingress().await?;
                if self.arm_history_refetch()? {
                    self.persist().await?;
                }
                self.runtime
                    .activate_transport(None)
                    .await
                    .map_err(account_error)?;
                self.started = true;
                self.announced_history = self.history_plan()?;
                return self.response_with_reference();
            }
            "stop" => {
                self.started = false;
                BrowserTransport(self.host.0)
                    .deactivate_account(&self.runtime.self_id())
                    .await
                    .map_err(|_| "offline")?;
                self.persist().await?;
                return Ok(Value::Null);
            }
            #[cfg(feature = "conformance")]
            "conformance_pending_ingress" => {
                return Ok(json!(
                    host.state.borrow().raw_ingress.keys().collect::<Vec<_>>()
                ));
            }
            "groups" => return self.groups(),
            "lookup" => {
                let key = required(&input, "key")?;
                return Ok(json!(host.state.borrow().has_outgoing(key).then_some(key)));
            }
            "pending" => {
                let group = required(&input, "group")?;
                return Ok(json!(
                    host.state
                        .borrow()
                        .outbox
                        .iter()
                        .filter_map(|(key, row)| (row.group == group && row.state.is_pending())
                            .then_some(key))
                        .collect::<Vec<_>>()
                ));
            }
            "peek_invite" => {
                let id = required(&input, "id")?;
                return Ok(json!(
                    host.state.borrow().invites.get(id).map(|row| &row.tag)
                ));
            }
            _ if !self.started && name != "forget" => return Err("offline"),
            _ => {}
        }

        match name {
            #[cfg(feature = "conformance")]
            name if name.starts_with("conformance_keys_") => {
                self.key_conformance(name, &input).await
            }
            "key_package" => {
                let replace_missing = input["replace_missing"].as_bool().unwrap_or_default();
                self.publish_key_package_reference(replace_missing).await
            }
            #[cfg(feature = "conformance")]
            "diff02" => {
                let room = self.diff_create().await?;
                self.diff_commit(group_id(required(&room, "group")?)?, false)
                    .await
            }
            #[cfg(feature = "conformance")]
            "diff_create" => self.diff_create().await,
            #[cfg(feature = "conformance")]
            "diff_update" | "diff_resume" => {
                let group = group_id(required(&input, "group")?)?;
                self.diff_commit(group, name == "diff_resume").await
            }
            #[cfg(feature = "conformance")]
            "diff_invite" => self.diff_invite(&input).await,
            #[cfg(feature = "conformance")]
            "diff_welcome_owed" => Ok(json!(
                self.runtime
                    .outstanding_welcome_deliveries()
                    .map_err(account_error)?
                    .len()
            )),
            #[cfg(feature = "conformance")]
            "diff_convergence_delay" | "diff_peel_delay" => {
                let group = group_id(required(&input, "group")?)?;
                let cutoff = if name == "diff_convergence_delay" {
                    self.runtime.prepare_convergence_cutoff_delay_ms(&group)
                } else {
                    self.runtime.deferred_peel_cutoff_delay_ms(&group)
                }
                .map_err(account_error)?;
                Ok(json!(cutoff))
            }
            #[cfg(feature = "conformance")]
            "diff_retry_delay" => {
                let group = group_id(required(&input, "group")?)?;
                Ok(json!(
                    self.runtime
                        .outbound_fanout_retry_delay_ms(&group)
                        .map_err(account_error)?
                ))
            }
            #[cfg(feature = "conformance")]
            "diff_epoch" => {
                let group = group_id(required(&input, "group")?)?;
                Ok(json!(
                    self.runtime
                        .group_record(&group)
                        .map_err(account_error)?
                        .epoch
                        .0
                ))
            }
            #[cfg(feature = "conformance")]
            "diff_epoch_pin" => {
                let group = group_id(required(&input, "group")?)?;
                let pin = self.runtime.epoch_pin(&group).map_err(account_error)?;
                Ok(json!({"epoch": pin.epoch.0, "identity": hex::encode(pin.identity)}))
            }
            #[cfg(feature = "conformance")]
            "conformance_snapshot" => self.conformance_snapshot(&input),
            #[cfg(feature = "conformance")]
            "conformance_observe" => self.conformance_observe(&input),
            #[cfg(feature = "conformance")]
            "conformance_arm" => self.host.0.arm_checkpoint(&input),
            #[cfg(feature = "conformance")]
            "conformance_pending_invites" => {
                let state = host.state.borrow();
                Ok(json!(
                    state
                        .invites
                        .iter()
                        .map(|(id, invite)| { json!({"id": id, "peer": invite.inviter}) })
                        .collect::<Vec<_>>()
                ))
            }
            "create" => {
                self.create(serde_json::from_value(input).map_err(|_| "input")?)
                    .await
            }
            "ingest" => self.ingest(&input, false).await,
            "accept" => self.accept(required(&input, "id")?).await,
            "ignore" => {
                let id = required(&input, "id")?;
                if host.state.borrow_mut().invites.remove(id).is_some() {
                    host.state.borrow_mut().ignored.insert(id.to_owned());
                    self.persist().await?;
                }
                self.response(json!({}))
            }
            "send" => {
                self.stage_send(serde_json::from_value(input).map_err(|_| "input")?)
                    .await
            }
            "resume" => self.resume(input["wake"].as_bool().unwrap_or(false)).await,
            "republish_same_bytes" => self.republish_same_bytes(&input).await,
            "peer_progress_seen" => self.peer_progress_seen(&input).await,
            "history_begin" => {
                self.history_begin(required(&input, "group")?, required(&input, "relay")?)
                    .await
            }
            "history_finish" | "history_stuck" => {
                self.history_complete(&input, name == "history_stuck").await
            }
            "eose" => {
                let group = group_id(required(&input, "group")?)?;
                self.runtime
                    .mark_post_join_eose(&group)
                    .map_err(account_error)?;
                self.persist().await?;
                self.response(json!({}))
            }
            "retry_parked" => {
                let group = group_id(required(&input, "group")?)?;
                let _ = self
                    .runtime
                    .retry_failed_convergence_pass(&group)
                    .map_err(account_error)?;
                self.resume(true).await
            }
            "recall" => {
                let recalled = self.recall(
                    required(&input, "group")?,
                    &string_set(&input, "keys")?,
                    input["all_non_hello"].as_bool().unwrap_or(false),
                )?;
                self.persist().await?;
                Ok(json!(recalled))
            }
            "drop_resend" => {
                let receipt = required(&input, "receipt")?;
                host.state.borrow_mut().retire_resend(receipt);
                self.persist().await?;
                self.response(json!({}))
            }
            "ack" => {
                let id = required(&input, "id")?;
                if host.state.borrow().inbox.iter().any(|row| row.id == id) {
                    // The consumer has committed its records and dedup marker.
                    // Only the image containing both deletions becomes durable.
                    if let Some(ids) = self.pending_inbox.deletable.get(id) {
                        delete_applied_messages(
                            &host.store,
                            &ids.iter().cloned().collect::<Vec<_>>(),
                        )?;
                        self.pending_inbox.deletable.remove(id);
                    }
                    host.state.borrow_mut().acknowledge_inbox(id, now().0);
                    self.persist().await?;
                }
                Ok(Value::Null)
            }
            "forget" => {
                let room = required(&input, "group")?;
                self.runtime
                    .forget_group_local(&group_id(room)?)
                    .map_err(account_error)?;
                {
                    let mut state = host.state.borrow_mut();
                    state.opened.retain(|_, group| group != room);
                    state.history.remove(room);
                    state.retained_commits.forget(room);
                    state.raw_ingress.retain(|_, input| input.group != room);
                    state.inbox.retain(|message| message.group != room);
                    let prefix = format!("{room}:");
                    state.acked_inbox.retain(|id, _| !id.starts_with(&prefix));
                    state
                        .outbox
                        .retain(|_, row| row.group != room || !row.state.is_pending());
                }
                self.persist().await?;
                self.sync_groups().await?;
                self.response(json!({}))
            }
            _ => Err("operation"),
        }
    }
}

fn processed_commit_at(host: &BrowserHost, group: &GroupId, parent: EpochId) -> Option<u64> {
    let payload = processed_commit_payload(host, group, parent)?;
    payload
        .as_exact_transport()
        .or_else(|| payload.as_openmls_wire())
        .map(|message| message.timestamp.0)
}

fn processed_commit_payload(
    host: &BrowserHost,
    group: &GroupId,
    parent: EpochId,
) -> Option<StoredMessagePayload> {
    // The canonical MDK chain has at most one Processed commit per source
    // epoch. Candidate branches and unconfirmed sends have other states.
    let records = host
        .store
        .storage
        .list_openmls_messages_in_states(
            group,
            &[MessageState::Processed],
            parent,
            OpenMlsContentFilter::Commits,
        )
        .ok()?;
    let mut records = records.into_iter().filter(|record| record.epoch == parent);
    let record = records.next()?;
    if records.next().is_some() {
        return None;
    }
    StoredMessagePayload::decode(&record.payload).ok()
}

fn group_id(value: &str) -> BridgeResult<GroupId> {
    seam::gid(value).map_err(|_| "id")
}

fn required<'a>(input: &'a Value, field: &str) -> BridgeResult<&'a str> {
    input[field].as_str().ok_or("input")
}

fn string_set(input: &Value, field: &str) -> BridgeResult<BTreeSet<String>> {
    if input[field].is_null() {
        return Ok(BTreeSet::new());
    }
    serde_json::from_value(input[field].clone()).map_err(|_| "input")
}

fn delivery(
    account_id: MemberId,
    hint: Option<GroupId>,
    message: TransportMessage,
    relay: Option<String>,
) -> TransportDelivery {
    let plane = if hint.is_some() {
        TransportDeliveryPlane::Group
    } else {
        TransportDeliveryPlane::AccountInbox
    };
    TransportDelivery {
        account_id,
        group_id_hint: hint,
        message,
        received_at: now(),
        source: TransportDeliverySource {
            transport: TransportSource("nostr".into()),
            plane,
            endpoint: relay.map(TransportEndpoint),
            subscription_id: None,
            wire: None,
        },
    }
}
