use crate::*;
use boundary::{ObligationView, TargetView};
use cgka_traits::app_event::MarmotAppEvent;
use cgka_traits::engine::{GroupEvent, SendIntent, SendResult};
use cgka_traits::message::{MessageState, StoredMessagePayload};
use cgka_traits::storage::{MessageStorage, OpenMlsContentFilter};
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::transport_adapter::{
    FanoutMlsState, FanoutTargetStatus, TransportEndpoint, TransportPublishRequest,
    TransportPublishTarget,
};
use cgka_traits::types::{EpochId, GroupId, MemberId};
use cgka_traits::{OutboundApplicationMessage, OutboundFanout};
use sha2::{Digest, Sha256};

impl Facade {
    pub(crate) fn h(&self) -> Result<&seam::EngineHandle> {
        self.handle
            .as_ref()
            .ok_or_else(|| Error::named("not_ready"))
    }
    pub(crate) fn hm(&mut self) -> Result<&mut seam::EngineHandle> {
        self.handle
            .as_mut()
            .ok_or_else(|| Error::named("not_ready"))
    }
    pub(crate) fn do_room_create(&mut self, input: Value) -> Result<Value> {
        let name = input["name"].as_str().ok_or_else(Error::bad)?.to_string();
        let description = input["description"]
            .as_str()
            .ok_or_else(Error::bad)?
            .to_string();
        let relays = relay_array(&input["relays"])?;
        let events = input["members_kp_events"]
            .as_array()
            .ok_or_else(Error::bad)?;
        let members = events
            .iter()
            .map(seam::key_from_event)
            .collect::<Result<Vec<_>>>()?;
        let inbox = targets_map(&input["inbox_targets"])?;
        for e in events {
            if !inbox.contains_key(e["pubkey"].as_str().ok_or_else(Error::bad)?) {
                return Err(Error::bad());
            }
        }
        let (group, result) = self.hm()?.create(name, description, members, relays)?;
        let mut value = self.stage_result(result, &group, &inbox)?;
        if !inbox.is_empty() {
            self.state
                .invite_targets
                .insert(hex::encode(group.as_slice()), inbox.clone());
        }
        value["room_id"] = json!(hex::encode(group.as_slice()));
        value["effects"] = self.drain_effects()?;
        self.dirty(value)
    }
    pub(crate) fn do_app_send(&mut self, input: Value) -> Result<Value> {
        let room = seam::gid(input["room_id"].as_str().ok_or_else(Error::bad)?)?;
        let kind = input["kind"].as_u64().ok_or_else(Error::bad)?;
        let content = input["content"].as_str().ok_or_else(Error::bad)?;
        let tags: Vec<Vec<String>> =
            serde_json::from_value(input["tags"].clone()).map_err(|_| Error::bad())?;
        let at = input["created_at"].as_u64().ok_or_else(Error::bad)?;
        let event = MarmotAppEvent::new(&self.state.identity, at, kind, tags, content);
        let app_event_id = event.id.clone();
        let result = futures::executor::block_on(self.hm()?.em()?.send(SendIntent::AppMessage {
            group_id: room.clone(),
            payload: event.encode().map_err(|_| Error::bad())?,
            expected_epoch: None,
        }))
        .map_err(seam::engine_error)?;
        let mut value = self.stage_result(result, &room, &Default::default())?;
        value["app_event_id"] = json!(app_event_id);
        value["effects"] = self.drain_effects()?;
        self.dirty(value)
    }
    pub(crate) fn room_mutate(&mut self, name: &str, input: Value) -> Result<Value> {
        let group = seam::gid(input["room_id"].as_str().ok_or_else(Error::bad)?)?;
        let inbox = if name == "room_invite" {
            targets_map(&input["inbox_targets"])?
        } else {
            Default::default()
        };
        if name == "room_self_update"
            && self
                .delivery_hold(input["room_id"].as_str().ok_or_else(Error::bad)?)
                .is_some()
        {
            return Err(Error {
                code: "room_busy",
                retry: true,
                detail: "commit_delivery_hold",
            });
        }
        if name == "room_invite" {
            let events = input["kp_events"].as_array().ok_or_else(Error::bad)?;
            if events.is_empty() {
                return Err(Error::bad());
            }
            for event in events {
                let identity = event["pubkey"].as_str().ok_or_else(Error::bad)?;
                if !inbox.contains_key(identity) {
                    return Err(Error::bad());
                }
            }
        }
        let intent = if name == "room_invite" {
            let key_packages = input["kp_events"]
                .as_array()
                .ok_or_else(Error::bad)?
                .iter()
                .map(seam::key_from_event)
                .collect::<Result<Vec<_>>>()?;
            SendIntent::Invite {
                group_id: group.clone(),
                key_packages,
                initial_admins: vec![],
            }
        } else {
            SendIntent::SelfUpdate {
                group_id: group.clone(),
            }
        };
        let result = futures::executor::block_on(self.hm()?.em()?.send(intent))
            .map_err(seam::engine_error)?;
        let mut value = self.stage_result(result, &group, &inbox)?;
        value["effects"] = self.drain_effects()?;
        self.dirty(value)
    }
    pub(crate) fn stage_result(
        &mut self,
        result: SendResult,
        room: &GroupId,
        inbox: &std::collections::BTreeMap<String, Vec<String>>,
    ) -> Result<Value> {
        let mut added = vec![];
        let mut requests = vec![];
        let mut queued = false;
        match result {
            SendResult::FoundingGroupCreated { welcomes } => {
                requests = self.welcome_requests(welcomes, room, inbox, None)?;
            }
            SendResult::GroupCreated { welcomes, pending } => {
                futures::executor::block_on(self.hm()?.em()?.confirm_published(pending))
                    .map_err(seam::engine_error)?;
                requests = self.welcome_requests(welcomes, room, inbox, None)?;
            }
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => {
                let commit = hex::encode(msg.id.as_slice());
                let fanout = self.stage_group(msg, room, Some(pending), welcomes.clone(), None)?;
                self.state.commits.insert(commit.clone(), "pending".into());
                requests = self.welcome_requests(welcomes, room, inbox, Some(commit))?;
                added.push(fanout);
            }
            SendResult::ApplicationMessage {
                msg,
                group_id,
                app_event_id,
                source_epoch,
                retention,
                authority,
            } => {
                let app = OutboundApplicationMessage {
                    group_id,
                    app_event_id,
                    source_epoch,
                    retention,
                    authority,
                };
                added.push(self.stage_group(msg, room, None, vec![], Some(app))?);
            }
            SendResult::Proposal { msg } => {
                added.push(self.stage_group(msg, room, None, vec![], None)?);
            }
            SendResult::Queued { .. } => queued = true,
            SendResult::NoChange { .. } => (),
            _ => return Err(Error::named("not_supported")),
        }
        Ok(json!({"obligations":added,"sign_requests":requests,"queued":queued,"effects":[]}))
    }
    fn welcome_requests(
        &mut self,
        messages: Vec<TransportMessage>,
        room: &GroupId,
        inbox: &std::collections::BTreeMap<String, Vec<String>>,
        commit: Option<String>,
    ) -> Result<Vec<SignRequest>> {
        let mut requests = vec![];
        for m in messages {
            let TransportEnvelope::Welcome { recipient } = m.envelope else {
                return Err(Error::internal());
            };
            let recipient = hex::encode(recipient.as_slice());
            let targets = inbox
                .get(&recipient)
                .or_else(|| {
                    self.state
                        .invite_targets
                        .get(&hex::encode(room.as_slice()))
                        .and_then(|routes| routes.get(&recipient))
                })
                .ok_or_else(Error::bad)?
                .clone();
            let unsigned: UnsignedEvent =
                serde_json::from_slice(&m.payload).map_err(|_| Error::internal())?;
            let request = SignRequest {
                request_id: unsigned.id.clone(),
                purpose: boundary::SignPurpose::WelcomeWrap,
                unsigned,
                recipient: Some(recipient),
            };
            self.state.pending.push(Pending {
                request: request.clone(),
                targets,
                kind: "welcome".into(),
                room_id: Some(hex::encode(room.as_slice())),
                commit_id: commit.clone(),
            });
            requests.push(request);
        }
        Ok(requests)
    }
    pub(crate) fn stage_group(
        &mut self,
        msg: TransportMessage,
        room: &GroupId,
        pending: Option<cgka_traits::engine_state::PendingStateRef>,
        welcomes: Vec<TransportMessage>,
        app: Option<OutboundApplicationMessage>,
    ) -> Result<ObligationView> {
        let view = self.h()?.room_view(room)?;
        let target = TransportPublishTarget::Group {
            group_id: room.clone(),
            transport_group_id: hex_bytes(&view.nostr_group_id, Some(32))?,
            endpoints: view
                .relays
                .iter()
                .map(|r| TransportEndpoint(r.clone()))
                .collect(),
        };
        let origin = pending.map(|_| msg.id.clone());
        let kind = pending.map(|_| cgka_traits::FanoutPendingKind::GroupEvolution);
        let request = TransportPublishRequest {
            account_id: self.h()?.e()?.self_id(),
            message: msg,
            target,
            required_acks: 1,
        };
        let mut f = OutboundFanout::stage_with_post_confirmation_welcomes(
            request,
            pending,
            Some(room.clone()),
            self.now_ms,
            origin,
            kind,
            welcomes,
        )
        .map_err(|_| Error::internal())?;
        if let Some(app) = app {
            f.set_application_message(app)
                .map_err(|_| Error::internal())?;
        }
        self.h()?.persist_fanout(&f)?;
        if let Some((group, intent)) = self.h()?.queue_ref(f.message_id()) {
            self.state.queued_by_obligation.insert(
                hex::encode(f.message_id().as_slice()),
                (
                    hex::encode(group.as_slice()),
                    hex::encode(intent.as_slice()),
                ),
            );
        }
        if let Some(app) = f.application_message() {
            self.state.message_ids.insert(
                hex::encode(f.message_id().as_slice()),
                (app.app_event_id.clone(), true),
            );
        }
        let view = fanout_view(&f, self.now_ms)?;
        self.state.fanouts.push(f);
        Ok(view)
    }
    pub(crate) fn all_obligations(&self) -> Result<Vec<ObligationView>> {
        let mut values = vec![];
        for o in &self.state.obligations {
            if o.kind == "welcome" {
                let Some(origin) = self.state.welcome_origins.get(&o.id) else {
                    continue;
                };
                if self.h()?.welcome_state(origin, self.now_ms)? != "owed" {
                    continue;
                }
            }
            let mut view = o.clone();
            for (index, target) in view.targets.iter_mut().enumerate() {
                if let Some(due) = self
                    .state
                    .target_due_ms
                    .get(&format!("{}:{index}", view.id))
                {
                    target.due_in_ms = Some(due.saturating_sub(self.now_ms));
                }
            }
            values.push(view);
        }
        let mut blocked = std::collections::BTreeSet::new();
        for f in &self.state.fanouts {
            let mut view = fanout_view(f, self.now_ms)?;
            if view
                .room_id
                .as_ref()
                .is_some_and(|room| blocked.contains(room))
            {
                for target in &mut view.targets {
                    target.due_in_ms = None;
                }
            }
            if f.outcome().accepted_targets < 1 && f.outcome().outstanding_targets > 0 {
                if let Some(room) = view.room_id.as_ref() {
                    blocked.insert(room.clone());
                }
            }
            values.push(view);
        }
        Ok(values)
    }
    pub(crate) fn welcome(&mut self, name: &str, input: Value) -> Result<Value> {
        let r: UnsignedEvent =
            serde_json::from_value(input["rumor"].clone()).map_err(|_| Error::bad())?;
        let wrap = input["wrap_id"].as_str().ok_or_else(Error::bad)?;
        let seal = input["seal_pubkey"].as_str().ok_or_else(Error::bad)?;
        if r.kind != 444 || r.pubkey != seal {
            return Err(Error::bad());
        }
        seam::check_unsigned(&r)?;
        let message = seam::rumor_message(&r, wrap, &self.h()?.e()?.self_id())?;
        if name == "welcome_preview" {
            let mut view = self.h()?.preview(message)?;
            view["inviter"] = json!(seal);
            view["key_package_event"] = r
                .tags
                .iter()
                .find(|t| t.first().map(String::as_str) == Some("e"))
                .and_then(|t| t.get(1))
                .map(|s| json!(s))
                .unwrap_or(Value::Null);
            return Ok(view);
        }
        if self.state.joined.contains_key(wrap) {
            return Err(Error::named("duplicate"));
        }
        let id = futures::executor::block_on(self.hm()?.em()?.join_welcome(message))
            .map_err(seam::engine_error)?;
        self.state
            .joined
            .insert(wrap.to_string(), hex::encode(id.as_slice()));
        self.drain_auto()?;
        let effects = self.drain_effects()?;
        self.dirty(json!({"room_id":hex::encode(id.as_slice()),"obligations":[],"effects":effects}))
    }
    pub(crate) fn do_ingest(&mut self, input: Value) -> Result<Value> {
        let message = seam::verified_message(&input["event"])?;
        if input["event"]["kind"] != 445 {
            return Err(Error::bad());
        }
        let outcome = futures::executor::block_on(self.hm()?.em()?.ingest(message))
            .map_err(seam::engine_error)?;
        let (disposition, lineage) = seam::disposition(outcome);
        self.drain_auto()?;
        let effects = self.drain_effects()?;
        self.dirty(json!({"disposition":disposition,"lineage":lineage,"obligations":self.all_obligations()?,"effects":effects}))
    }
    pub(crate) fn drain_effects(&mut self) -> Result<Value> {
        let events = self.hm()?.em()?.drain_events();
        let me = self.h()?.e()?.self_id();
        let mut effects = vec![];
        for e in events {
            let progress = match &e {
                GroupEvent::MessageReceived {
                    group_id,
                    sender,
                    epoch,
                    ..
                } if *sender != me => Some((group_id, epoch.0)),
                GroupEvent::GroupStateChanged {
                    group_id,
                    actor: Some(sender),
                    epoch,
                    ..
                } if *sender != me => Some((group_id, epoch.0.saturating_sub(1))),
                GroupEvent::EpochChanged { group_id, to, .. } => {
                    let handle = self.h()?;
                    to.0.checked_sub(1)
                        .filter(|parent| {
                            selected_peer_commit(handle, group_id, EpochId(*parent), &me)
                        })
                        .map(|parent| (group_id, parent))
                }
                _ => None,
            };
            if let Some((room, epoch)) = progress {
                self.state.retained_commits.peer_progress(room, epoch);
            }
            match e {
                GroupEvent::MessageReceived {
                    group_id,
                    message_id,
                    sender,
                    epoch,
                    payload,
                    ..
                } => {
                    let event = MarmotAppEvent::decode(&payload).map_err(|_| Error::internal())?;
                    let mid = hex::encode(message_id.as_slice());
                    self.state.message_ids.insert(
                        mid.clone(),
                        (
                            event.id.clone(),
                            hex::encode(sender.as_slice()) == self.state.identity,
                        ),
                    );
                    effects.push(json!({"id":format!("delivered:{mid}"),"type":"delivered","room_id":hex::encode(group_id.as_slice()),"sender":hex::encode(sender.as_slice()),"message_id":mid,"app_event_id":event.id,"kind":event.kind,"content":event.content,"tags":event.tags,"created_at":event.created_at,"epoch":epoch.0}));
                }
                GroupEvent::AppMessageInvalidated {
                    group_id,
                    message_id,
                    reason,
                    ..
                } => {
                    let id = hex::encode(message_id.as_slice());
                    let reason=match reason {cgka_traits::engine::AppMessageInvalidationReason::LosingBranch=>"losing_branch",cgka_traits::engine::AppMessageInvalidationReason::BeyondAnchor=>"beyond_anchor",cgka_traits::engine::AppMessageInvalidationReason::BeyondAppRetention=>"beyond_retention",cgka_traits::engine::AppMessageInvalidationReason::UndecryptableInCanonicalState=>"undecryptable"};
                    let (app_id, own) = self
                        .state
                        .message_ids
                        .get(&id)
                        .cloned()
                        .ok_or_else(Error::internal)?;
                    effects.push(json!({"id":format!("withdrawn:{id}"),"type":"withdrawn","room_id":hex::encode(group_id.as_slice()),"message_id":id,"app_event_id":app_id,"own":own,"reason":reason}));
                }
                GroupEvent::PendingCommitRecovered { group_id, .. } => {
                    self.hydration_rollbacks
                        .push(hex::encode(group_id.as_slice()));
                }
                GroupEvent::GroupStateChanged {
                    group_id, epoch, ..
                } => {
                    let members = self
                        .h()?
                        .e()?
                        .members(&group_id)
                        .map_err(seam::engine_error)?
                        .iter()
                        .map(|m| hex::encode(m.id.as_slice()))
                        .collect::<Vec<_>>();
                    let id = hex::encode(group_id.as_slice());
                    effects.push(json!({"id":format!("room_changed:{id}:{}",epoch.0),"type":"room_changed","room_id":id,"epoch":epoch.0,"members":members}));
                }
                other => {
                    let value = serde_json::to_value(other).map_err(|_| Error::internal())?;
                    let bytes = value.to_string();
                    let code = value
                        .as_object()
                        .and_then(|o| o.keys().next())
                        .map(String::as_str)
                        .unwrap_or("GroupEvent");
                    effects.push(json!({"id":format!("other:{}",&hex::encode(Sha256::digest(bytes.as_bytes()))[..16]),"type":"other","code":code}));
                }
            }
        }
        let reports = self.hm()?.superseded_reports()?;
        for report in &reports {
            if let Some(id) = report["obligation_id"].as_str() {
                self.state.commits.insert(id.into(), "superseded".into());
                self.state.held_welcomes.retain(|(c, _)| c != id);
                self.state
                    .pending
                    .retain(|p| p.commit_id.as_deref() != Some(id));
            }
        }
        effects.extend(reports);
        if !effects.is_empty() {
            self.state.replay_effects = effects.clone();
        }
        Ok(json!(effects))
    }
}

fn selected_peer_commit(
    handle: &seam::EngineHandle,
    group: &GroupId,
    parent: EpochId,
    me: &MemberId,
) -> bool {
    let Ok(records) = handle.store.storage.list_openmls_messages_in_states(
        group,
        &[MessageState::Processed],
        parent,
        OpenMlsContentFilter::Commits,
    ) else {
        return false;
    };
    let mut records = records.into_iter().filter(|record| record.epoch == parent);
    let (Some(record), None) = (records.next(), records.next()) else {
        return false;
    };
    let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
        return false;
    };
    // A pure self-update has no actor effect. Only infer a peer from a canonical
    // inbound commit with no local-send provenance and exactly one local leaf.
    payload.as_openmls_wire().is_some()
        && payload.own_commit_stamp().is_none()
        && payload.as_exact_transport().is_none()
        && handle.e().is_ok_and(|engine| {
            engine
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
        })
}

pub(crate) fn fanout_view(f: &OutboundFanout, now: u64) -> Result<ObligationView> {
    let event: Event = serde_json::from_value(seam::event_value(&f.request().message)?)
        .map_err(|_| Error::internal())?;
    let pending = f.pending_ref().is_some();
    let targets = f
        .request()
        .target
        .endpoints()
        .iter()
        .enumerate()
        .map(|(index, r)| {
            let status = f.target_status(index).unwrap_or(FanoutTargetStatus::Failed);
            let attempts = f.target_attempt_count(index);
            let retry = match f.target_failure(index).map(|e| e.kind) {
                Some(cgka_traits::TransportEndpointFailureKind::RetryableUnavailable) => 5000,
                _ => (30000u64.saturating_mul(1u64 << attempts.saturating_sub(1).min(7)))
                    .min(3600000),
            };
            let due = if !status.is_outstanding() {
                None
            } else if matches!(
                status,
                FanoutTargetStatus::NotAttempted | FanoutTargetStatus::Attempting
            ) {
                Some(0)
            } else {
                Some(
                    f.target_last_attempt_at_ms(index)
                        .map(|last| last.saturating_add(retry).saturating_sub(now))
                        .unwrap_or(0),
                )
            };
            TargetView {
                relay: r.0.clone(),
                status: serde_json::to_value(status)
                    .unwrap_or(Value::Null)
                    .as_str()
                    .unwrap_or("failed")
                    .into(),
                attempts,
                due_in_ms: due,
            }
        })
        .collect();
    Ok(ObligationView {
        id: event.unsigned.id.clone(),
        kind: if f.application_message().is_some() {
            "app"
        } else if pending
            || matches!(
                f.mls_state(),
                FanoutMlsState::Confirmed | FanoutMlsState::RolledBack
            )
        {
            "commit"
        } else {
            "proposal"
        }
        .into(),
        room_id: f.group_id().map(|id| hex::encode(id.as_slice())),
        event,
        ack_goal: 1,
        mls: match f.mls_state() {
            FanoutMlsState::Pending(_) => "pending",
            FanoutMlsState::Confirmed => "confirmed",
            FanoutMlsState::RolledBack => "rolled_back",
            FanoutMlsState::NotApplicable => "not_applicable",
        }
        .into(),
        app_event_id: f.application_message().map(|a| a.app_event_id.clone()),
        created_ms: f.created_at_ms(),
        targets,
        complete: f.outcome().fanout_complete,
        possible_exposure: f.possible_exposure(),
    })
}
pub(crate) fn relay_array(value: &Value) -> Result<Vec<String>> {
    let values: Vec<String> = serde_json::from_value(value.clone()).map_err(|_| Error::bad())?;
    for r in &values {
        nostr::prelude::RelayUrl::parse(r).map_err(|_| Error::bad())?;
    }
    if values.is_empty() {
        return Err(Error::bad());
    }
    Ok(values)
}
fn targets_map(value: &Value) -> Result<std::collections::BTreeMap<String, Vec<String>>> {
    let object = value.as_object().ok_or_else(Error::bad)?;
    let mut out = std::collections::BTreeMap::new();
    for (key, value) in object {
        hex_bytes(key, Some(32))?;
        out.insert(key.clone(), relay_array(value)?);
    }
    Ok(out)
}
