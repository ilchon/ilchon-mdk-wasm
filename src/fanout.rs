use crate::*;
use cgka_traits::storage::MessageStorage;
use cgka_traits::transport_adapter::{
    EventSizeClass, TransportEndpointFailure, TransportEndpointFailureKind,
    TransportEndpointRejectionCategory,
};
use cgka_traits::{FanoutMlsState, FanoutTargetStatus, OutboundFanout};

impl Facade {
    pub(crate) fn do_republish_same_bytes(&mut self, input: Value) -> Result<Value> {
        let id = input["event_id"].as_str().ok_or_else(Error::bad)?;
        hex_bytes(id, Some(32))?;
        let expired = self.state.retained_commits.sweep(self.now_ms);
        let exists = self
            .state
            .fanouts
            .iter()
            .any(|row| hex::encode(row.message_id().as_slice()) == id);
        if !exists {
            let targets = (!input["targets"].is_null())
                .then(|| crate::runtime::relay_array(&input["targets"]))
                .transpose()?
                .map(|relays| {
                    relays
                        .into_iter()
                        .map(cgka_traits::TransportEndpoint)
                        .collect()
                });
            if let Some(fanout) = self
                .state
                .retained_commits
                .stage(id, targets, self.now_ms)
                .map_err(|_| Error::bad())?
            {
                self.h()?.persist_fanout(&fanout)?;
                let obligation = crate::runtime::fanout_view(&fanout, self.now_ms)?;
                self.state.fanouts.push(fanout);
                return self.dirty(json!({"staged": true, "obligations":[obligation]}));
            }
        }
        if expired {
            return self.dirty(json!({"staged": false}));
        }
        Ok(json!({"staged": false}))
    }

    pub(crate) fn do_peer_progress_seen(&mut self, input: Value) -> Result<Value> {
        let room = seam::gid(input["room_id"].as_str().ok_or_else(Error::bad)?)?;
        let epoch = input["epoch"].as_u64().ok_or_else(Error::bad)?;
        if self.state.retained_commits.peer_progress(&room, epoch) {
            return self.dirty(Value::Null);
        }
        Ok(Value::Null)
    }

    pub(crate) fn do_attempts_begin(&mut self, input: Value) -> Result<Value> {
        let id = input["obligation_id"].as_str().ok_or_else(Error::bad)?;
        if let Some(origin) = self.state.welcome_origins.get(id) {
            if self.h()?.welcome_state(origin, self.now_ms)? != "owed" {
                return Err(Error::bad());
            }
        }
        let indexes: Vec<usize> =
            serde_json::from_value(input["target_indexes"].clone()).map_err(|_| Error::bad())?;
        if let Some(position) = self
            .state
            .fanouts
            .iter()
            .position(|f| hex::encode(f.message_id().as_slice()) == id)
        {
            let group = self.state.fanouts[position].group_id();
            let blocked = self.state.fanouts[..position].iter().any(|f| {
                f.group_id() == group
                    && f.outcome().accepted_targets < 1
                    && f.outcome().outstanding_targets > 0
            });
            if blocked {
                let f = &self.state.fanouts[position];
                let targets=indexes.iter().map(|index|f.target_status(*index).map(|status|json!({"index":index,"status":status,"refused":false,"held":true})).ok_or_else(Error::bad)).collect::<Result<Vec<_>>>()?;
                return Ok(
                    json!({"persist_required":false,"targets":targets,"dirty":false,"revision":self.state.revision}),
                );
            }
            let mut f = self.state.fanouts.remove(position);
            let mut targets = vec![];
            let mut persist = false;
            let result = (|| {
                for index in &indexes {
                    if f.target_status(*index).is_none() {
                        return Err(Error::bad());
                    }
                }
                for index in indexes {
                    let status = f.target_status(index).ok_or_else(Error::bad)?;
                    let mut refused = false;
                    let mut held = false;
                    if status.is_outstanding() {
                        if f.pending_ref().is_some() {
                            if let Some(limit) = input["limits"].as_array().and_then(|a| {
                                a.iter().find(|l| l["index"].as_u64() == Some(index as u64))
                            }) {
                                let bytes = f.request().message.payload.len();
                                let refuse = match limit["max_event_bytes"].as_u64() {
                                    Some(max) => bytes as u64 > max,
                                    None => bytes > 65536 && limit["reachable"] == true,
                                };
                                held = limit["max_event_bytes"].is_null()
                                    && bytes > 65536
                                    && limit["reachable"] != true;
                                if refuse {
                                    let failure = TransportEndpointFailure {
                                        endpoint: f.request().target.endpoints()[index].clone(),
                                        reason: "event_too_large".into(),
                                        kind: TransportEndpointFailureKind::NotExposed,
                                        rejection_category: Some(
                                            TransportEndpointRejectionCategory::TooLarge,
                                        ),
                                        size_class: Some(EventSizeClass::of_bytes(bytes)),
                                        pre_send: true,
                                    };
                                    f.record_refusal_before_attempt(index, failure, self.now_ms)
                                        .map_err(|_| Error::bad())?;
                                    refused = true;
                                }
                                if held {
                                    let failure = TransportEndpointFailure {
                                        endpoint: f.request().target.endpoints()[index].clone(),
                                        reason: "commit_size_hold".into(),
                                        kind: TransportEndpointFailureKind::RetryableUnavailable,
                                        rejection_category: None,
                                        size_class: None,
                                        pre_send: true,
                                    };
                                    f.record_refusal_before_attempt(index, failure, self.now_ms)
                                        .map_err(|_| Error::bad())?;
                                }
                            }
                        }
                        if !refused && !held {
                            let unexposed = matches!(
                                status,
                                FanoutTargetStatus::NotAttempted
                                    | FanoutTargetStatus::RetryableUnavailable
                            );
                            let changed = f
                                .mark_attempt_started_at(index, self.now_ms)
                                .map_err(|_| Error::bad())?;
                            persist |= changed && unexposed;
                        }
                    }
                    targets.push(json!({"index":index,"status":if held{json!("retryable_unavailable")}else{json!(f.target_status(index).ok_or_else(Error::bad)?)},"refused":refused,"held":held}));
                }
                self.h()?.persist_fanout(&f)?;
                let effects = self.resolve(&mut f)?;
                Ok((targets, persist, effects))
            })();
            let retain = retain_fanout(&f);
            if retain {
                self.state.fanouts.insert(position, f);
            } else {
                self.h()?.remove_fanout(f.message_id())?;
            }
            let (targets, persist, effects) = result?;
            return self
                .dirty(json!({"persist_required":persist,"targets":targets,"effects":effects}));
        }
        let o = self
            .state
            .obligations
            .iter_mut()
            .find(|o| o.id == id)
            .ok_or_else(Error::bad)?;
        for i in &indexes {
            if *i >= o.targets.len() {
                return Err(Error::bad());
            }
        }
        let mut targets = vec![];
        for i in indexes {
            let t = &mut o.targets[i];
            if t.status != "accepted" && t.status != "policy_prohibited" {
                t.attempts += 1;
                t.status = "attempting".into();
                t.due_in_ms = Some(12000);
                self.state
                    .target_last_ms
                    .insert(format!("{id}:{i}"), self.now_ms);
                self.state
                    .target_due_ms
                    .insert(format!("{id}:{i}"), self.now_ms.saturating_add(12000));
            }
            targets.push(json!({"index":i,"status":t.status,"refused":false,"held":false}));
        }
        self.dirty(json!({"persist_required":false,"targets":targets}))
    }
    pub(crate) fn do_attempt_report(&mut self, input: Value) -> Result<Value> {
        let id = input["obligation_id"]
            .as_str()
            .ok_or_else(Error::bad)?
            .to_string();
        let index = input["target_index"].as_u64().ok_or_else(Error::bad)? as usize;
        if let Some(position) = self
            .state
            .fanouts
            .iter()
            .position(|f| hex::encode(f.message_id().as_slice()) == id)
        {
            let mut f = self.state.fanouts.remove(position);
            let result = (|| {
                if f.target_status(index).is_none() {
                    return Err(Error::bad());
                }
                if f.target_status(index).is_some_and(|s| s.is_outstanding()) {
                    match input["outcome"]["result"].as_str().ok_or_else(Error::bad)? {
                        "accepted" | "accepted_duplicate" | "accepted_readback" => {
                            f.mark_target_accepted(index).map_err(|_| Error::bad())?;
                        }
                        _ => {
                            let failure = outcome_failure(&f, index, &input["outcome"])?;
                            f.record_target_failure(index, failure)
                                .map_err(|_| Error::bad())?;
                        }
                    }
                }
                self.h()?.persist_fanout(&f)?;
                self.resolve(&mut f)
            })();
            let retain = retain_fanout(&f);
            if retain {
                self.state.fanouts.insert(position, f);
            } else {
                self.h()?.remove_fanout(f.message_id())?;
            }
            let mut effects = result?;
            effects.extend(
                self.drain_effects()?
                    .as_array()
                    .cloned()
                    .unwrap_or_default(),
            );
            return self.dirty(json!({"obligations":self.all_obligations()?,"effects":effects}));
        }
        let o = self
            .state
            .obligations
            .iter_mut()
            .find(|o| o.id == id)
            .ok_or_else(Error::bad)?;
        let target = o.targets.get_mut(index).ok_or_else(Error::bad)?;
        if target.status != "accepted" && target.status != "policy_prohibited" {
            match input["outcome"]["result"].as_str().ok_or_else(Error::bad)? {
                "accepted" | "accepted_duplicate" | "accepted_readback" => {
                    target.status = "accepted".into();
                    target.due_in_ms = None;
                }
                "not_sent" | "unknown" | "rejected" => {
                    target.status = "attempted_failed".into();
                    target.due_in_ms = Some(
                        (30000u64.saturating_mul(1 << target.attempts.saturating_sub(1).min(7)))
                            .min(3600000),
                    );
                }
                _ => return Err(Error::bad()),
            }
        }
        let due_key = format!("{id}:{index}");
        if let Some(delay) = target.due_in_ms {
            let last = self
                .state
                .target_last_ms
                .get(&due_key)
                .copied()
                .unwrap_or(self.now_ms);
            self.state
                .target_due_ms
                .insert(due_key, last.saturating_add(delay));
        } else {
            self.state.target_due_ms.remove(&due_key);
        }
        o.complete = o
            .targets
            .iter()
            .all(|t| t.status == "accepted" || t.status == "policy_prohibited");
        if o.kind == "key_package" && o.targets.iter().any(|t| t.status == "accepted") {
            if let Some(position) = self.state.kps.iter().position(|r| r.event_id == id) {
                if self.state.kps[position].accepted_ms.is_none() {
                    self.state.kps[position].accepted_ms = Some(self.now_ms);
                }
                let slot = self.state.kps[position].slot_d.clone();
                if !self
                    .state
                    .kps
                    .iter()
                    .any(|r| r.slot_d == slot && r.state == "current")
                {
                    self.state.kps[position].state = "current".into();
                }
            }
        }
        let complete = o.complete;
        let welcome = o.kind == "welcome";
        if complete {
            if welcome {
                if let Some(origin) = self.state.welcome_origins.get(&id).cloned() {
                    self.h()?.complete_welcome(&origin)?;
                }
            }
            self.state.obligations.retain(|o| o.id != id);
            self.state
                .target_due_ms
                .retain(|key, _| !key.starts_with(&format!("{id}:")));
            self.state
                .target_last_ms
                .retain(|key, _| !key.starts_with(&format!("{id}:")));
        }
        self.dirty(json!({"obligations":self.all_obligations()?,"effects":[]}))
    }
    fn resolve(&mut self, f: &mut OutboundFanout) -> Result<Vec<Value>> {
        let mut effects = vec![];
        let outcome = f.outcome();
        let id = hex::encode(f.message_id().as_slice());
        let room = f.group_id().map(|g| hex::encode(g.as_slice()));
        if matches!(f.mls_state(), FanoutMlsState::Pending(_))
            && (outcome.accepted_targets > 0 || (outcome.fanout_complete && !f.possible_exposure()))
        {
            let accepted = outcome.accepted_targets > 0;
            self.hm()?.resolve_fanout(f, accepted)?;
            let state = if accepted { "confirmed" } else { "rolled_back" };
            self.state.commits.insert(id.clone(), state.into());
            effects.push(json!({"id":format!("pending_resolved:{id}"),"type":"pending_resolved","room_id":room,"obligation_id":id,"result":state,"intent":null}));
            let mut held = vec![];
            for (commit, welcome) in std::mem::take(&mut self.state.held_welcomes) {
                if commit == id {
                    if accepted {
                        self.state.obligations.push(welcome);
                    }
                } else {
                    held.push((commit, welcome));
                }
            }
            self.state.held_welcomes = held;
        }
        if outcome.accepted_targets > 0 {
            if let Some(app) = f.application_message() {
                effects.push(json!({"id":format!("own_published:{}",app.app_event_id),"type":"own_published","room_id":room,"app_event_id":app.app_event_id}));
            }
        }
        if outcome.accepted_targets == 0 && outcome.fanout_complete && !f.possible_exposure() {
            if let Some(app) = f.application_message() {
                effects.push(json!({"id":format!("own_failed:{}",app.app_event_id),"type":"own_failed","room_id":room,"app_event_id":app.app_event_id}));
            }
        }
        if f.mls_state() == FanoutMlsState::Confirmed
            && let Some(origin) = retained_commit::original_commit(f)
        {
            let record = self
                .h()?
                .store
                .storage
                .get_message(origin)
                .map_err(|_| Error::internal())?;
            self.state.retained_commits.track_original(
                f,
                record.epoch.0,
                [],
                self.now_ms,
                outcome.fanout_complete,
            );
        } else if f.mls_state() == FanoutMlsState::NotApplicable {
            let accepted = f
                .request()
                .target
                .endpoints()
                .iter()
                .zip(f.target_statuses())
                .filter(|(_, status)| **status == FanoutTargetStatus::Accepted)
                .map(|(relay, _)| relay.clone());
            self.state
                .retained_commits
                .observe_replication(f.message_id(), accepted);
        }
        if f.mls_state() == FanoutMlsState::Confirmed {
            for refusal in f.refused_targets() {
                self.state.refusals.insert(
                    format!("{id}:{}", refusal.endpoint.0),
                    json!({"room_id":room,"since":crate::scheduling::commit_since_ms(f),"relay":refusal.endpoint.0}),
                );
            }
        }
        // A pending attempt still owns its queued intent, including across retries.
        let terminal =
            outcome.accepted_targets > 0 || (outcome.fanout_complete && !f.possible_exposure());
        if terminal && let Some((group, intent)) = self.state.queued_by_obligation.remove(&id) {
            self.hm()?.finish_queue(
                &seam::gid(&group)?,
                &cgka_traits::MessageId::new(hex_bytes(&intent, None)?),
            )?;
        }
        Ok(effects)
    }
    pub(crate) fn do_connectivity_restored(&mut self) -> Result<Value> {
        let mut woken = 0;
        for f in &mut self.state.fanouts {
            if f.outcome().accepted_targets == 0
                || matches!(f.mls_state(), FanoutMlsState::Pending(_))
            {
                woken += f.wake_targets_for_restored_connectivity();
            }
        }
        for f in &self.state.fanouts {
            self.h()?.persist_fanout(f)?;
        }
        self.dirty(json!({"woken":woken}))
    }
    pub(crate) fn app_ack(&mut self, input: Value) -> Result<Value> {
        let ids: Vec<String> =
            serde_json::from_value(input["event_ids"].clone()).map_err(|_| Error::bad())?;
        let mut keep = vec![];
        for f in std::mem::take(&mut self.state.fanouts) {
            if f.application_message().is_some()
                && f.outcome().accepted_targets > 0
                && f.outcome().fanout_complete
                && ids.contains(&hex::encode(f.message_id().as_slice()))
            {
                self.h()?.remove_fanout(f.message_id())?;
            } else {
                keep.push(f);
            }
        }
        self.state.fanouts = keep;
        self.dirty(Value::Null)
    }
    pub(crate) fn do_recall(&mut self, input: Value) -> Result<Value> {
        let room = input["room_id"].as_str().ok_or_else(Error::bad)?;
        let keys: Vec<String> =
            serde_json::from_value(input["keys"].clone()).map_err(|_| Error::bad())?;
        let mut dropped = vec![];
        let mut keep = vec![];
        for f in std::mem::take(&mut self.state.fanouts) {
            let app = f.application_message();
            if f.group_id()
                .is_some_and(|id| hex::encode(id.as_slice()) == room)
                && app.is_some_and(|a| keys.contains(&a.app_event_id))
                && f.target_statuses()
                    .iter()
                    .all(|s| *s == FanoutTargetStatus::NotAttempted)
            {
                dropped.push(app.ok_or_else(Error::internal)?.app_event_id.clone());
                self.h()?.remove_fanout(f.message_id())?;
                self.h()?.erase_app(f.message_id())?;
                self.state
                    .message_ids
                    .remove(&hex::encode(f.message_id().as_slice()));
            } else {
                keep.push(f);
            }
        }
        self.state.fanouts = keep;
        dropped.extend(self.hm()?.recall_queued(&seam::gid(room)?, &keys)?);
        self.state.replay_effects.retain(|e| {
            e["app_event_id"]
                .as_str()
                .is_none_or(|id| !dropped.iter().any(|d| d == id))
        });
        self.dirty(json!({"dropped":dropped}))
    }
}
fn outcome_failure(
    f: &OutboundFanout,
    index: usize,
    o: &Value,
) -> Result<TransportEndpointFailure> {
    let mut pre_send = false;
    let mut category = None;
    let kind = match o["result"].as_str().ok_or_else(Error::bad)? {
        "not_sent" => {
            pre_send = true;
            TransportEndpointFailureKind::RetryableUnavailable
        }
        "unknown" => TransportEndpointFailureKind::PossiblyExposed,
        "rejected" => {
            use TransportEndpointRejectionCategory as C;
            let (c, k) = match o["prefix"].as_str().ok_or_else(Error::bad)? {
                "blocked" => (
                    Some(C::Blocked),
                    TransportEndpointFailureKind::TerminalRejected,
                ),
                "invalid" => (
                    Some(C::Invalid),
                    TransportEndpointFailureKind::TerminalRejected,
                ),
                "pow" => (Some(C::Pow), TransportEndpointFailureKind::TerminalRejected),
                "restricted" => (
                    Some(C::Restricted),
                    TransportEndpointFailureKind::TerminalRejected,
                ),
                "unsupported" => (
                    Some(C::Unsupported),
                    TransportEndpointFailureKind::TerminalRejected,
                ),
                "rate_limited" => (
                    Some(C::RateLimited),
                    TransportEndpointFailureKind::RetryableUnavailable,
                ),
                "auth_required" => (
                    Some(C::AuthRequired),
                    TransportEndpointFailureKind::RetryableUnavailable,
                ),
                _ => (
                    Some(C::Error),
                    TransportEndpointFailureKind::PossiblyExposed,
                ),
            };
            category = c;
            k
        }
        _ => return Err(Error::bad()),
    };
    Ok(TransportEndpointFailure {
        endpoint: f
            .request()
            .target
            .endpoints()
            .get(index)
            .ok_or_else(Error::bad)?
            .clone(),
        reason: "publish_outcome".into(),
        kind,
        rejection_category: category,
        size_class: None,
        pre_send,
    })
}

fn retain_fanout(f: &OutboundFanout) -> bool {
    let outcome = f.outcome();
    !outcome.fanout_complete
        || matches!(f.mls_state(), FanoutMlsState::Pending(_))
        || (outcome.accepted_targets > 0 && f.application_message().is_some())
}
