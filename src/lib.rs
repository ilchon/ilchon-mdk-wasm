mod boundary;
mod fanout;
mod key_packages;
mod retained_commit;
mod runtime;
mod scheduling;
mod seam;
#[cfg(all(target_arch = "wasm32", feature = "browser-session"))]
mod session_browser;
#[cfg(any(test, all(target_arch = "wasm32", feature = "browser-session")))]
mod session_browser_park;

use boundary::{BoundaryError as Error, MDK_COMMIT, OpenInput, Result, hex_bytes};
pub use boundary::{
    Effect, Event, FACADE_API, ObligationView, RoomView, SignRequest, TargetOutcome, TargetView,
    UnsignedEvent,
};
use cgka_traits::engine::CgkaEngine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Serialize, Deserialize)]
struct Pending {
    request: SignRequest,
    targets: Vec<String>,
    kind: String,
    #[serde(default)]
    room_id: Option<String>,
    #[serde(default)]
    commit_id: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
struct KeyRecord {
    event_id: String,
    #[serde(rename = "ref")]
    key_ref: String,
    slot_d: String,
    not_after: u64,
    state: String,
    created_at: u64,
    accepted_ms: Option<u64>,
    retired_ms: Option<u64>,
    key: cgka_traits::engine::KeyPackage,
}
#[derive(Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    kps: Vec<KeyRecord>,
    #[serde(default)]
    refusals: std::collections::BTreeMap<String, Value>,
    #[serde(
        default,
        skip_serializing_if = "retained_commit::RetainedCommits::is_empty"
    )]
    retained_commits: retained_commit::RetainedCommits,
    identity: String,
    revision: u64,
    pending: Vec<Pending>,
    completed_proof: Option<String>,
    obligations: Vec<boundary::ObligationView>,
    #[serde(skip)]
    fanouts: Vec<cgka_traits::OutboundFanout>,
    #[serde(default)]
    commits: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    joined: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    target_last_ms: std::collections::BTreeMap<String, u64>,
    #[serde(default)]
    target_due_ms: std::collections::BTreeMap<String, u64>,
    #[serde(default)]
    message_ids: std::collections::BTreeMap<String, (String, bool)>,
    #[serde(default)]
    invite_targets:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, Vec<String>>>,
    #[serde(default)]
    replay_effects: Vec<Value>,
    #[serde(default)]
    welcome_origins: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    queued_by_obligation: std::collections::BTreeMap<String, (String, String)>,
    #[serde(default)]
    held_welcomes: Vec<(String, boundary::ObligationView)>,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
#[derive(Default)]
pub struct Facade {
    handle: Option<seam::EngineHandle>,
    state: State,
    closed: bool,
    now_ms: u64,
    clock_set: bool,
    hydration_rollbacks: Vec<String>,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
impl Facade {
    #[cfg_attr(
        target_arch = "wasm32",
        wasm_bindgen::prelude::wasm_bindgen(constructor)
    )]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn call(&mut self, function: &str, input: &str) -> String {
        let before_revision = self.state.revision;
        let result = (|| {
            let input: Value = serde_json::from_str(input).map_err(|_| Error::bad())?;
            if !input.is_object() {
                return Err(Error::bad());
            }
            let proof_time = if function == "sign_complete" {
                self.state
                    .pending
                    .iter()
                    .find(|p| p.kind == "proof")
                    .map(|p| p.request.unsigned.created_at * 1000)
            } else {
                None
            };
            let ms = proof_time
                .or_else(|| input["now_ms"].as_u64())
                .unwrap_or_else(|| {
                    if cfg!(feature = "conformance") {
                        self.now_ms
                    } else {
                        web_time::SystemTime::now()
                            .duration_since(web_time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64
                    }
                });
            let _clock = seam::pin_clock(ms)?;
            if let Some(now) = input["now_ms"].as_u64() {
                if cfg!(feature = "conformance") && self.clock_set && now != self.now_ms {
                    return Err(Error::bad());
                }
                self.now_ms = now;
            } else if cfg!(target_arch = "wasm32") && !cfg!(feature = "conformance") {
                self.now_ms = ms;
            }
            if let Some(handle) = self.handle.as_ref() {
                handle.set_time(self.now_ms);
            }
            self.dispatch(function, input)
        })();
        match result {
            Ok(value) => {
                let mut envelope = json!({"ok":true,"value":value});
                if self.state.revision != before_revision {
                    envelope["dirty"] = json!(true);
                    envelope["revision"] = json!(self.state.revision);
                }
                envelope
            }
            Err(e) => e.envelope(),
        }
        .to_string()
    }
}

impl Facade {
    fn dispatch(&mut self, name: &str, input: Value) -> Result<Value> {
        if name == "close" {
            self.handle = None;
            self.closed = true;
            return Ok(Value::Null);
        }
        if self.closed {
            return Err(Error::named("closed"));
        }
        if name == "info" {
            return Ok(
                json!({"facade_api":FACADE_API,"facade_build":env!("CARGO_PKG_VERSION"),"mdk_tag":"v0.17.0","mdk_commit":MDK_COMMIT,"openmls_commit":"6100df3fb1d8c3eeab53e349fcbd621f98c44fe2","state_format":1,"features":if cfg!(feature="conformance"){vec!["conformance"]}else{vec![]}}),
            );
        }
        if name == "open" {
            return self.do_open(input);
        }
        if self.handle.is_none() {
            return Err(Error::named("not_ready"));
        }
        if name == "export_state" {
            return self.export();
        }
        if name == "sign_complete" {
            return self.do_sign_complete(input);
        }
        #[cfg(feature = "conformance")]
        if name == "set_clock_ms" {
            self.now_ms = input["ms"].as_u64().ok_or_else(Error::bad)?;
            self.clock_set = true;
            self.h()?.set_time(self.now_ms);
            return Ok(Value::Null);
        }
        if self
            .handle
            .as_ref()
            .and_then(|h| h.engine.as_ref())
            .is_none()
        {
            return Err(Error::named("not_ready"));
        }
        match name {
            "state_revision" => Ok(json!(self.state.revision)),
            "rooms" => Ok(json!(self.h()?.room_views()?)),
            "room" => Ok(json!(self.h()?.room_view(&seam::gid(
                input["room_id"].as_str().ok_or_else(Error::bad)?
            )?)?)),
            "room_create" => self.do_room_create(input),
            "app_send" => self.do_app_send(input),
            "room_invite" | "room_self_update" => self.room_mutate(name, input),
            "welcome_join" | "welcome_preview" => self.welcome(name, input),
            "ingest" => self.do_ingest(input),
            "obligations" => Ok(json!(self.all_obligations()?)),
            "retained_commits" => Ok(json!(
                self.state
                    .retained_commits
                    .view(self.now_ms)
                    .collect::<Vec<_>>()
            )),
            "republish_same_bytes" => self.do_republish_same_bytes(input),
            "peer_progress_seen" => self.do_peer_progress_seen(input),
            "relay_lists_prepare" => self.relay_lists(input),
            "key_package_publish" => self.do_key_package_publish(input),
            "key_package_retire" => self.key_retire(input),
            "key_package_sweep" => self.key_sweep(),
            "key_packages" => Ok(self.key_views()),
            "key_package_check" => self.h()?.key_package_report(
                &input["event"],
                input["expected_pubkey"].as_str().ok_or_else(Error::bad)?,
                self.now_ms,
            ),
            "attempts_begin" => self.do_attempts_begin(input),
            "attempt_report" => self.do_attempt_report(input),
            "connectivity_restored" => self.do_connectivity_restored(),
            "app_published_ack" => self.app_ack(input),
            "recall" => self.do_recall(input),
            "wake_plan" => self.do_wake_plan(),
            "advance" => self.do_advance(input),
            "room_retry_parked" => {
                let mut input = input;
                input["retry_parked"] = json!(true);
                self.do_advance(input)
            }
            "room_forget" => self.do_room_forget(input),
            "commit_refusals_ack" => self.refusals_ack(input),
            #[cfg(feature = "conformance")]
            "conformance_snapshot" => self.h()?.snapshot(&seam::gid(
                input["room_id"].as_str().ok_or_else(Error::bad)?,
            )?),
            _ => Err(Error::bad()),
        }
    }
    fn do_open(&mut self, input: Value) -> Result<Value> {
        let o: OpenInput = serde_json::from_value(input).map_err(|_| Error::bad())?;
        hex_bytes(&o.identity_pubkey, Some(32))?;
        let bytes = if let Some(state) = o.state.as_ref() {
            if state.len() < 26 || &state[..4] != b"IMDK" {
                return Err(Error::state());
            }
            if u16::from_be_bytes([state[4], state[5]]) > 1 {
                return Err(Error::named("state_format"));
            }
            if state[4..6] != [0, 1] || hex::encode(&state[6..26]) != MDK_COMMIT {
                return Err(Error::state());
            }
            Some(&state[26..])
        } else {
            None
        };
        let mut handle = seam::EngineHandle::new(&o.identity_pubkey, bytes)?;
        handle.set_time(o.now_ms);
        let mut state = if let Some(value) = handle.store.load()? {
            serde_json::from_value::<State>(value).map_err(|_| Error::state())?
        } else {
            State {
                identity: o.identity_pubkey.clone(),
                ..Default::default()
            }
        };
        if state.identity != o.identity_pubkey {
            return Err(Error::state());
        }
        if !state.pending.iter().any(|p| p.kind == "proof") {
            if let Some(request) = handle.build()? {
                state.pending.push(Pending {
                    request,
                    targets: vec![],
                    kind: "proof".into(),
                    room_id: None,
                    commit_id: None,
                });
            }
        }
        if handle.engine.is_some() {
            state.fanouts = handle.restore_fanouts()?;
        }
        state.revision += 1;
        self.handle = Some(handle);
        self.state = state;
        self.now_ms = o.now_ms;
        self.hydration_rollbacks.clear();
        if self.h()?.engine.is_some() {
            self.drain_effects()?;
        }
        self.persist()?;
        self.open_view()
    }
    fn persist(&self) -> Result<()> {
        self.handle
            .as_ref()
            .ok_or_else(|| Error::named("not_ready"))?
            .store
            .save(&json!(self.state))
    }
    fn dirty(&mut self, mut value: Value) -> Result<Value> {
        self.state.retained_commits.sweep(self.now_ms);
        self.state.revision += 1;
        self.persist()?;
        if let Some(object) = value.as_object_mut() {
            object.insert("dirty".into(), json!(true));
            object.insert("revision".into(), json!(self.state.revision));
        }
        Ok(value)
    }
    fn open_view(&self) -> Result<Value> {
        let mut effects = self.state.replay_effects.clone();
        for f in &self.state.fanouts {
            if f.outcome().accepted_targets > 0 {
                if let Some(app) = f.application_message() {
                    let effect = json!({"id":format!("own_published:{}",app.app_event_id),"type":"own_published","room_id":hex::encode(app.group_id.as_slice()),"app_event_id":app.app_event_id});
                    if !effects.iter().any(|e| e["id"] == effect["id"]) {
                        effects.push(effect);
                    }
                }
            }
        }
        Ok(
            json!({"status":if self.handle.as_ref().and_then(|h|h.engine.as_ref()).is_some(){"ready"}else{"needs_signature"},"rooms":if self.handle.as_ref().and_then(|h|h.engine.as_ref()).is_some(){json!(self.h()?.room_views()?)}else{json!([])},"obligations":self.all_obligations()?,"sign_requests":self.state.pending.iter().map(|p|&p.request).collect::<Vec<_>>(),"quarantined":self.h()?.quarantines(),"hydration_rollbacks":self.hydration_rollbacks,"effects":effects,"dirty":true,"revision":self.state.revision}),
        )
    }
    fn export(&self) -> Result<Value> {
        let h = self
            .handle
            .as_ref()
            .ok_or_else(|| Error::named("not_ready"))?;
        let mut out = b"IMDK".to_vec();
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&hex::decode(MDK_COMMIT).map_err(|_| Error::internal())?);
        out.extend_from_slice(&h.store.image()?);
        Ok(json!(out))
    }
    fn do_sign_complete(&mut self, input: Value) -> Result<Value> {
        let results = input["results"].as_array().ok_or_else(Error::bad)?;
        let mut validated = Vec::new();
        let mut ids = std::collections::BTreeSet::new();
        for result in results {
            let id = result["request_id"].as_str().ok_or_else(Error::bad)?;
            if !ids.insert(id) {
                return Err(Error::bad());
            }
            let Some(p) = self
                .state
                .pending
                .iter()
                .find(|p| p.request.request_id == id)
            else {
                if self.state.completed_proof.as_deref() == Some(id) {
                    continue;
                }
                return Err(Error::bad());
            };
            let event = if p.request.purpose == boundary::SignPurpose::WelcomeWrap {
                let wrap: Event =
                    serde_json::from_value(result["wrap"].clone()).map_err(|_| Error::bad())?;
                seam::verify_signature(&wrap.unsigned, &wrap.sig)?;
                let recipients = wrap
                    .unsigned
                    .tags
                    .iter()
                    .filter(|t| t.first().map(String::as_str) == Some("p"))
                    .collect::<Vec<_>>();
                if wrap.unsigned.kind != 1059
                    || recipients.len() != 1
                    || recipients[0].len() != 2
                    || Some(&recipients[0][1]) != p.request.recipient.as_ref()
                {
                    return Err(Error::bad());
                }
                wrap
            } else {
                let sig = result["sig"].as_str().ok_or_else(Error::bad)?;
                seam::verify_signature(&p.request.unsigned, sig)?;
                Event {
                    unsigned: p.request.unsigned.clone(),
                    sig: sig.into(),
                }
            };
            validated.push((p.clone(), event));
        }
        if validated.is_empty() {
            return Ok(
                json!({"obligations":self.all_obligations()?,"effects":[],"sign_requests":self.state.pending.iter().map(|p|&p.request).collect::<Vec<_>>(),"dirty":false,"revision":self.state.revision}),
            );
        }
        for (pending, event) in validated {
            if pending.kind == "proof" {
                self.handle
                    .as_mut()
                    .ok_or_else(Error::internal)?
                    .complete_proof(&pending.request, &event.sig)?;
                self.state.fanouts = self.h()?.restore_fanouts()?;
                self.state.completed_proof = Some(pending.request.request_id.clone());
            } else {
                if pending.kind == "welcome" {
                    self.state.welcome_origins.insert(
                        event.unsigned.id.clone(),
                        pending.request.unsigned.id.clone(),
                    );
                }
                let obligation = boundary::ObligationView {
                    id: event.unsigned.id.clone(),
                    kind: pending.kind.clone(),
                    room_id: pending.room_id.clone(),
                    event,
                    ack_goal: 1,
                    mls: "not_applicable".into(),
                    app_event_id: None,
                    created_ms: self.now_ms,
                    targets: pending
                        .targets
                        .iter()
                        .map(|r| boundary::TargetView {
                            relay: r.clone(),
                            status: "not_attempted".into(),
                            attempts: 0,
                            due_in_ms: Some(0),
                        })
                        .collect(),
                    complete: false,
                    possible_exposure: false,
                };
                if let Some(commit) = pending.commit_id.as_ref() {
                    match self.state.commits.get(commit).map(String::as_str) {
                        Some("confirmed") => self.state.obligations.push(obligation),
                        Some("rolled_back") => (),
                        _ => self.state.held_welcomes.push((commit.clone(), obligation)),
                    }
                } else {
                    self.state.obligations.push(obligation);
                }
            }
            self.state
                .pending
                .retain(|p| p.request.request_id != pending.request.request_id);
        }
        self.dirty(json!({"obligations":self.all_obligations()?,"effects":[],"sign_requests":self.state.pending.iter().map(|p|&p.request).collect::<Vec<_>>()}))
    }
    fn do_key_package_publish(&mut self, input: Value) -> Result<Value> {
        let slot = input["slot_d"].as_str().ok_or_else(Error::bad)?;
        hex_bytes(slot, Some(32))?;
        let targets = runtime::relay_array(&input["targets"])?;
        let lower = input["created_at"].as_u64().ok_or_else(Error::bad)?;
        let created_at = self
            .state
            .kps
            .iter()
            .filter(|r| r.slot_d == slot)
            .map(|r| r.created_at.saturating_add(1))
            .max()
            .unwrap_or(0)
            .max(lower);
        if created_at > self.now_ms / 1000 + 300 {
            return Err(Error::named("clock_skew"));
        }
        let h = self.handle.as_mut().ok_or_else(Error::internal)?;
        let engine = h.engine.as_mut().ok_or_else(Error::internal)?;
        let kp =
            futures::executor::block_on(engine.fresh_key_package()).map_err(seam::engine_error)?;
        let expiry = seam::kp_expiry(&kp)?;
        let (content, key_ref, tags) = seam::key_package_parts(&kp, slot)?;
        let unsigned = seam::unsigned(&self.state.identity, 30443, created_at, tags, content)?;
        let request = SignRequest {
            request_id: unsigned.id.clone(),
            purpose: boundary::SignPurpose::Event,
            unsigned,
            recipient: None,
        };
        self.state.kps.push(KeyRecord {
            event_id: request.unsigned.id.clone(),
            key_ref: key_ref.clone(),
            slot_d: slot.into(),
            not_after: expiry,
            state: "pending".into(),
            created_at,
            accepted_ms: None,
            retired_ms: None,
            key: kp,
        });
        self.state.pending.push(Pending {
            request: request.clone(),
            targets,
            kind: "key_package".into(),
            room_id: None,
            commit_id: None,
        });
        self.dirty(
            json!({"sign_requests":[request],"key_package_ref":key_ref,"created_at":created_at}),
        )
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
impl Facade {
    pub fn info(&mut self, input: &str) -> String {
        self.call("info", input)
    }
    pub fn open(&mut self, input: &str) -> String {
        self.call("open", input)
    }
    pub fn export_state(&mut self, input: &str) -> String {
        self.call("export_state", input)
    }
    pub fn state_revision(&mut self, input: &str) -> String {
        self.call("state_revision", input)
    }
    pub fn close(&mut self, input: &str) -> String {
        self.call("close", input)
    }
    pub fn relay_lists_prepare(&mut self, input: &str) -> String {
        self.call("relay_lists_prepare", input)
    }
    pub fn key_package_publish(&mut self, input: &str) -> String {
        self.call("key_package_publish", input)
    }
    pub fn key_package_retire(&mut self, input: &str) -> String {
        self.call("key_package_retire", input)
    }
    pub fn key_package_sweep(&mut self, input: &str) -> String {
        self.call("key_package_sweep", input)
    }
    pub fn key_package_check(&mut self, input: &str) -> String {
        self.call("key_package_check", input)
    }
    pub fn key_packages(&mut self, input: &str) -> String {
        self.call("key_packages", input)
    }
    pub fn room_create(&mut self, input: &str) -> String {
        self.call("room_create", input)
    }
    pub fn room_invite(&mut self, input: &str) -> String {
        self.call("room_invite", input)
    }
    pub fn room_self_update(&mut self, input: &str) -> String {
        self.call("room_self_update", input)
    }
    pub fn room_forget(&mut self, input: &str) -> String {
        self.call("room_forget", input)
    }
    pub fn room_retry_parked(&mut self, input: &str) -> String {
        self.call("room_retry_parked", input)
    }
    pub fn rooms(&mut self, input: &str) -> String {
        self.call("rooms", input)
    }
    pub fn room(&mut self, input: &str) -> String {
        self.call("room", input)
    }
    pub fn app_send(&mut self, input: &str) -> String {
        self.call("app_send", input)
    }
    pub fn welcome_preview(&mut self, input: &str) -> String {
        self.call("welcome_preview", input)
    }
    pub fn welcome_join(&mut self, input: &str) -> String {
        self.call("welcome_join", input)
    }
    pub fn ingest(&mut self, input: &str) -> String {
        self.call("ingest", input)
    }
    pub fn obligations(&mut self, input: &str) -> String {
        self.call("obligations", input)
    }
    pub fn attempts_begin(&mut self, input: &str) -> String {
        self.call("attempts_begin", input)
    }
    pub fn attempt_report(&mut self, input: &str) -> String {
        self.call("attempt_report", input)
    }
    pub fn wake_plan(&mut self, input: &str) -> String {
        self.call("wake_plan", input)
    }
    pub fn advance(&mut self, input: &str) -> String {
        self.call("advance", input)
    }
    pub fn connectivity_restored(&mut self, input: &str) -> String {
        self.call("connectivity_restored", input)
    }
    pub fn app_published_ack(&mut self, input: &str) -> String {
        self.call("app_published_ack", input)
    }
    pub fn commit_refusals_ack(&mut self, input: &str) -> String {
        self.call("commit_refusals_ack", input)
    }
    pub fn republish_same_bytes(&mut self, input: &str) -> String {
        self.call("republish_same_bytes", input)
    }
    pub fn peer_progress_seen(&mut self, input: &str) -> String {
        self.call("peer_progress_seen", input)
    }
    pub fn sign_complete(&mut self, input: &str) -> String {
        self.call("sign_complete", input)
    }
    pub fn recall(&mut self, input: &str) -> String {
        self.call("recall", input)
    }
    #[cfg(feature = "conformance")]
    pub fn conformance_snapshot(&mut self, input: &str) -> String {
        self.call("conformance_snapshot", input)
    }
    #[cfg(feature = "conformance")]
    pub fn set_clock_ms(&mut self, input: &str) -> String {
        self.call("set_clock_ms", input)
    }
}
