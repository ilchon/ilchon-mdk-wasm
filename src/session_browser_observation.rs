use super::*;
use cgka_traits::maintenance::MaintenancePhase;
use cgka_traits::message::{MessageState, StoredMessagePayload};
use cgka_traits::storage::MessageStorage;
use cgka_traits::{EpochId, EpochState, FanoutMlsState};

pub(super) fn payload_hash(content: &str) -> String {
    hex::encode(Sha256::digest(content.as_bytes()))
}

fn hash_hex_entry(value: &mut Value, name: &str, hash_name: &str) -> BridgeResult<()> {
    let object = value.as_object_mut().ok_or("snapshot")?;
    let field = object.remove(name).ok_or("snapshot")?;
    let bytes = hex::decode(field.as_str().ok_or("snapshot")?).map_err(|_| "snapshot")?;
    object.insert(
        hash_name.to_owned(),
        json!(hex::encode(Sha256::digest(bytes))),
    );
    Ok(())
}

fn checked_group(input: &Value) -> BridgeResult<&str> {
    input["group"]
        .as_str()
        .or_else(|| input["room_id"].as_str())
        .ok_or("input")
}

fn lifecycle(record: &cgka_traits::group::Group, state: Option<EpochState>) -> &'static str {
    if record.disbanded.is_some() {
        return "disbanded";
    }
    if record.removed {
        return "removed";
    }
    if record.unrecoverable {
        return "unrecoverable";
    }
    match state {
        Some(EpochState::Stable { .. }) => "stable",
        Some(EpochState::PendingPublish(_)) => "pending_publish",
        Some(EpochState::Merging(_)) => "merging",
        Some(EpochState::Recovering(_)) => "recovering",
        Some(EpochState::Unrecoverable(_)) => "unrecoverable",
        Some(EpochState::Disbanded(_)) => "disbanded",
        None => "unavailable",
    }
}

fn message_status(state: MessageState) -> &'static str {
    match state {
        MessageState::Sent => "sent",
        MessageState::Created => "created",
        MessageState::Processed => "processed",
        MessageState::Failed => "failed",
        MessageState::Retryable => "retryable",
        MessageState::ConvergenceDeferred => "convergence_deferred",
        MessageState::PeelDeferred => "peel_deferred",
        MessageState::EpochInvalidated => "epoch_invalidated",
    }
}

fn fanout_view(fanout: &OutboundFanout) -> Value {
    let outcome = fanout.outcome();
    let app = fanout.application_message();
    let mls = match fanout.mls_state() {
        FanoutMlsState::NotApplicable => "not_applicable",
        FanoutMlsState::Pending(_) => "pending",
        FanoutMlsState::Confirmed => "confirmed",
        FanoutMlsState::RolledBack => "rolled_back",
    };
    let endpoints = fanout.request().target.endpoints();
    let targets = endpoints.iter().zip(fanout.target_statuses()).enumerate()
        .map(|(index, (endpoint, status))| {
            json!({
                "relay": endpoint.0,
                "status": status,
                "attempts": fanout.target_attempt_count(index),
                "last_attempt_at_ms": fanout.target_last_attempt_at_ms(index),
                "outstanding": status.is_outstanding(),
                "failure_kind": fanout.target_failure(index).map(|failure| failure.kind),
                "rejection_category": fanout.target_failure(index).and_then(|failure| failure.rejection_category),
            })
        })
        .collect::<Vec<_>>();
    let pending = endpoints
        .iter()
        .zip(fanout.target_statuses())
        .filter_map(|(endpoint, status)| status.is_outstanding().then_some(&endpoint.0))
        .collect::<Vec<_>>();
    json!({
        "id": hex::encode(fanout.message_id().as_slice()),
        "frame_id": fanout.published_message_id().map(|id| hex::encode(id.as_slice())),
        "created_at_ms": fanout.created_at_ms(),
        "app_event_id": app.map(|app| &app.app_event_id),
        "group": fanout.group_id().map(|group| hex::encode(group.as_slice())),
        "mls": mls,
        "ack_goal": fanout.request().required_acks,
        "accepted_count": outcome.accepted_targets,
        "pending_targets": pending,
        "is_app": app.is_some(),
        "all_targets_terminal": outcome.fanout_complete,
        "possible_exposure": fanout.possible_exposure(),
        "targets": targets,
    })
}

impl HostId {
    pub(super) fn confirmed_invite_welcome(self, message_id: &MessageId) -> bool {
        self.host().is_ok_and(|host| {
            host.store.storage.get_message(message_id).is_ok_and(|row| {
                matches!(
                    StoredMessagePayload::decode(&row.payload),
                    Ok(StoredMessagePayload::OutboundWelcome {
                        origin_commit_id: Some(_),
                        ..
                    })
                )
            })
        })
    }

    pub(super) fn arm_checkpoint(self, input: &Value) -> BridgeResult<Value> {
        const POINTS: &[&str] = &[
            "CP-01", "CP-03", "CP-05", "CP-06", "CP-07", "CP-09", "CP-10", "CP-11", "CP-13",
            "CP-14", "CP-15", "CP-17", "CP-18", "CP-19",
        ];
        let requested = required(input, "point")?;
        let selected = POINTS
            .iter()
            .copied()
            .find(|point| *point == requested)
            .ok_or("input")?;
        self.host()?.conformance_point.set(Some(selected));
        Ok(json!({"point": selected}))
    }

    pub(super) async fn checkpoint(self, point: &'static str) {
        let Ok(host) = self.host() else {
            return;
        };
        if host.conformance_point.get() == Some(point) {
            host.conformance_point.set(None);
            let _ = self
                .call("conformance_point", json!({"point": point}))
                .await;
        }
    }
}

impl BrowserSession {
    pub(super) fn conformance_snapshot(&self, input: &Value) -> BridgeResult<Value> {
        let group = group_id(checked_group(input)?)?;
        let host = self.host.0.host()?;
        let image = host.store.image().map_err(|_| "storage_unavailable")?;
        let now_ms = js_sys::Date::now() as u64;
        let _clock = seam::pin_clock(now_ms).map_err(|_| "clock")?;
        // Hydrate a detached image because the snapshot path takes an engine
        // view. Its hydration must not modify the live account storage.
        let identity = hex::encode(self.runtime.self_id().as_slice());
        let mut observer =
            seam::EngineHandle::new(&identity, Some(&image)).map_err(|error| error.code)?;
        observer.set_time(now_ms);
        if observer.build().map_err(|error| error.code)?.is_some() {
            return Err("snapshot_identity_proof_missing");
        }
        let mut snapshot = observer.snapshot(&group).map_err(|error| error.code)?;
        let object = snapshot.as_object_mut().ok_or("snapshot")?;
        object.remove("group_name");
        object.remove("group_description");
        for component in snapshot["app_components"]
            .as_array_mut()
            .ok_or("snapshot")?
        {
            hash_hex_entry(component, "data_hex", "data_sha256")?;
        }
        for leaf in snapshot["leaves"].as_array_mut().ok_or("snapshot")? {
            hash_hex_entry(
                leaf,
                "signature_public_key_hex",
                "signature_public_key_sha256",
            )?;
        }
        Ok(snapshot)
    }

    pub(super) fn conformance_observe(&self, input: &Value) -> BridgeResult<Value> {
        let host = self.host.0.host()?;
        let filter = input
            .get("group")
            .or_else(|| input.get("room_id"))
            .filter(|value| !value.is_null())
            .map(|_| checked_group(input).and_then(group_id))
            .transpose()?;
        let filter_text = filter.as_ref().map(|id| hex::encode(id.as_slice()));
        let selected = |group: &str| filter_text.as_deref().is_none_or(|id| id == group);
        let views = self.groups()?;
        let state = host.state.borrow();
        let storage = &host.store.storage;
        let fanouts = storage
            .list_outbound_fanouts()
            .map_err(|_| "storage_unavailable")?;
        let fanouts = fanouts
            .iter()
            .filter(|fanout| {
                filter
                    .as_ref()
                    .is_none_or(|group| fanout.group_id() == Some(group))
            })
            .collect::<Vec<_>>();
        let obligations = fanouts
            .iter()
            .map(|fanout| fanout_view(fanout))
            .collect::<Vec<_>>();
        let group_ids = storage.list_groups().map_err(|_| "storage_unavailable")?;
        let mut queued_ids = HashSet::new();
        let mut rooms = Vec::new();
        let mut inputs = Vec::new();
        let raw_ingress_ids = state
            .raw_ingress
            .iter()
            .filter(|(_, row)| selected(&row.group))
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        let unassigned_park_rows = state.unassigned.parked_count();
        let mut in_rows = raw_ingress_ids.len();
        let mut deferred_graph_rows = 0;
        let mut pending_convergence_groups = 0;
        let mut park_rows = unassigned_park_rows;
        let mut refetch_rows = 0;
        let mut history_gap_rows = 0;
        let mut unclassified_gap_rows = 0;
        let mut stall_rows = 0;
        let mut self_update_owed_rows = 0;
        for group in group_ids
            .iter()
            .filter(|group| filter.as_ref().is_none_or(|id| id == *group))
        {
            let id = hex::encode(group.as_slice());
            let view = views
                .as_array()
                .into_iter()
                .flatten()
                .find(|room| room["id"].as_str() == Some(&id));
            let health = view.and_then(|room| room["health"].as_str());
            if view.is_some_and(|room| room["hydration_quarantined"] == true) {
                rooms.push(json!({
                    "id": id, "health": health, "hydration_quarantined": true,
                }));
                continue;
            }
            let record = self.runtime.group_record(group).map_err(account_error)?;
            let parked = self
                .runtime
                .convergence_pass_parked(group)
                .map_err(account_error)?;
            let queued = storage
                .list_queued_outbound_intents(group)
                .map_err(|_| "storage_unavailable")?;
            park_rows += usize::from(parked);
            let maintenance = self
                .runtime
                .maintenance_obligations_for_group(group)
                .map_err(session_error)?;
            self_update_owed_rows += maintenance
                .iter()
                .filter(|obligation| {
                    !matches!(
                        obligation.phase,
                        MaintenancePhase::Complete | MaintenancePhase::Failed
                    )
                })
                .count();
            let post_join = maintenance
                .iter()
                .filter(|row| row.trigger == MaintenanceTrigger::PostJoin)
                .max_by_key(|row| row.created_at)
                .map(|row| {
                    json!({
                        "phase": row.phase.as_str(),
                        "eose_deadline_at": row.eose_deadline_at,
                        "grace_until": row.grace_until,
                        "quiet_since": row.quiet_since,
                        "not_before": row.not_before,
                        "jitter_ms": row.sampled_jitter_ms,
                        "key_package_enabled": state.key_package_enabled,
                    })
                });
            let mut members = record
                .members
                .iter()
                .map(|member| hex::encode(member.id.as_slice()))
                .collect::<Vec<_>>();
            members.sort_unstable();
            let history = state
                .history
                .get(&id)
                .map(super::history::RoomHistory::conformance_observe);
            if let Some(history) = &history {
                refetch_rows += history.refetch_rows;
                history_gap_rows += history.history_gap_rows;
                unclassified_gap_rows += history.unclassified_gap_rows;
                stall_rows += history.stall_rows;
            }
            rooms.push(json!({
                "id": id, "epoch": record.epoch.0, "members": members,
                "lifecycle": lifecycle(&record, self.conformance_runtime_epoch(group)),
                "health": health, "parked": parked, "queued": queued.len(), "history": history,
                "post_join": post_join,
            }));
            for queued in queued {
                if let SendIntent::AppMessage { payload, .. } = queued.intent {
                    if let Ok(event) = MarmotAppEvent::decode(&payload) {
                        queued_ids.insert((id.clone(), event.id));
                    }
                }
            }
            if self.conformance_has_pending_convergence(group)? {
                pending_convergence_groups += 1;
            }
            for input in storage
                .list_messages(group, EpochId(0))
                .map_err(|_| "storage_unavailable")?
            {
                match input.state {
                    MessageState::Created
                    | MessageState::Retryable
                    | MessageState::PeelDeferred => {
                        in_rows += 1;
                    }
                    // The engine retains candidates after a pass for future graph evaluation.
                    MessageState::ConvergenceDeferred => deferred_graph_rows += 1,
                    MessageState::Sent
                    | MessageState::Processed
                    | MessageState::Failed
                    | MessageState::EpochInvalidated => {}
                }
                inputs.push(json!({
                    "message_id": hex::encode(input.id.as_slice()), "group": id,
                    "epoch": input.epoch.0, "status": message_status(input.state),
                }));
            }
        }
        let outgoing = |key: &String, row: &Outbound| {
            let retired = row.state == OutboundState::Resolved;
            let obligation = fanouts.iter().find(|fanout| {
                !retired && {
                    fanout.application_message().is_some_and(|app| {
                        app.app_event_id == row.app_id
                            && hex::encode(app.group_id.as_slice()) == row.group
                    })
                }
            });
            json!({
                "group": row.group, "app_event_id": row.app_id, "outbox_key": key,
                "status": row.state,
                "sender": hex::encode(self.runtime.self_id().as_slice()),
                "payload_hash": row.payload_hash.clone().or_else(|| row.event.as_ref().map(|event| payload_hash(&event.content))),
                "resend_owed": row.state == OutboundState::ResendOwed,
                "obligation_id": obligation.map(|fanout| hex::encode(fanout.message_id().as_slice())),
                "queued_intent": !retired && queued_ids.contains(&(row.group.clone(), row.app_id.clone())),
            })
        };
        let own = state
            .outbox
            .iter()
            .filter(|(_, row)| selected(&row.group))
            .map(|(key, row)| outgoing(key, row))
            .collect::<Vec<_>>();
        let retired_own = state
            .retired_outbox
            .iter()
            .filter(|(_, row)| selected(&row.group))
            .map(|(key, row)| outgoing(key, row))
            .collect::<Vec<_>>();
        let inbox = state
            .inbox
            .iter()
            .filter(|row| selected(&row.group))
            .collect::<Vec<_>>();
        let mut effects = state
            .conformance_delivered
            .iter()
            .filter(|(_, row)| row["group"].as_str().is_some_and(selected))
            .map(|(id, row)| (id.clone(), row.clone()))
            .collect::<std::collections::BTreeMap<_, _>>();
        for row in &inbox {
            effects.entry(row.id.clone()).or_insert_with(|| json!({
                "id": row.id, "group": row.group, "app_event_id": row.message_id, "sender": row.sender,
                "payload_hash": payload_hash(&row.content),
            }));
        }
        let effects = effects.into_values().collect::<Vec<_>>();
        let mut commit_refusals = Vec::new();
        for refusal in storage
            .commit_refusals()
            .map_err(|_| "storage_unavailable")?
        {
            if filter
                .as_ref()
                .is_none_or(|group| *group == refusal.group_id)
            {
                let commit_id = hex::encode(refusal.commit_id.as_slice());
                for target in refusal.refused {
                    commit_refusals
                        .push(json!({"commit_id": commit_id, "relay": target.endpoint.0}));
                }
            }
        }
        let snapshot_bytes = host.store.image().map_err(|_| "storage_unavailable")?.len();
        Ok(json!({
            "observed_at_ms": self.history_now_ms(),
            "group": if rooms.len() == 1 { rooms.first() } else { None },
            "groups": rooms, "own": own, "retired_own": retired_own, "effects": effects, "obligations": obligations,
            "inputs": inputs, "in_rows": in_rows, "park_rows": park_rows,
            "deferred_graph_rows": deferred_graph_rows, "pending_convergence_groups": pending_convergence_groups,
            "raw_ingress_ids": raw_ingress_ids, "unassigned_park_rows": unassigned_park_rows,
            "refetch_rows": refetch_rows, "stall_rows": stall_rows,
            "history_gap_rows": history_gap_rows, "unclassified_gap_rows": unclassified_gap_rows,
            "effects_rows": inbox.len(), "self_update_owed_rows": self_update_owed_rows,
            "pending_effect_ids": inbox.iter().map(|row| &row.id).collect::<Vec<_>>(),
            "snapshot_bytes": snapshot_bytes,
            "startup_hydration_quarantines": self.startup_hydration_quarantines,
            "snapshot_bytes": snapshot_bytes, "commit_refusals": commit_refusals,
        }))
    }
}
