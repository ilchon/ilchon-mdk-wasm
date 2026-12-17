use std::collections::{BTreeMap, HashSet};

use cgka_traits::{
    FanoutPendingKind, FanoutTargetStatus, GroupId, MessageId, OutboundFanout,
    TransportAdapterError, TransportEndpoint, TransportPublishRequest, TransportPublishTarget,
};
use serde::{Deserialize, Serialize};

const CHECK_AFTER_MS: u64 = 24 * 60 * 60 * 1_000;
const EXPIRE_AFTER_MS: u64 = 7 * CHECK_AFTER_MS;

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct RetainedCommits {
    rows: BTreeMap<String, RetainedCommit>,
    peer_epochs: BTreeMap<String, u64>,
}

#[derive(Deserialize, Serialize)]
struct RetainedCommit {
    request: TransportPublishRequest,
    origin: MessageId,
    room: String,
    source_epoch: u64,
    acknowledged_relay: TransportEndpoint,
    confirmed_ms: u64,
    retired: bool,
}

#[derive(Serialize)]
pub(crate) struct RetainedCommitView<'a> {
    event_id: &'a str,
    room_id: &'a str,
    acknowledged_relay: &'a str,
    check_at_ms: u64,
}

impl RetainedCommits {
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty() && self.peer_epochs.is_empty()
    }

    #[cfg(all(target_arch = "wasm32", feature = "browser-session"))]
    pub fn is_retired(&self, id: &MessageId) -> bool {
        self.rows
            .get(&hex::encode(id.as_slice()))
            .is_some_and(|row| row.retired)
    }

    pub fn track_original(
        &mut self,
        fanout: &OutboundFanout,
        source_epoch: u64,
        extra_accepts: impl IntoIterator<Item = TransportEndpoint>,
        now_ms: u64,
        retire: bool,
    ) {
        let Some(origin) = original_commit(fanout) else {
            return;
        };
        let TransportPublishTarget::Group {
            group_id,
            endpoints,
            ..
        } = &fanout.request().target
        else {
            return;
        };
        let id = hex::encode(fanout.message_id().as_slice());
        let room = hex::encode(group_id.as_slice());
        let accepted = endpoints
            .iter()
            .zip(fanout.target_statuses())
            .filter(|(_, status)| **status == FanoutTargetStatus::Accepted)
            .map(|(endpoint, _)| endpoint.clone())
            .chain(extra_accepts)
            .chain(self.rows.get(&id).map(|row| row.acknowledged_relay.clone()))
            .collect::<HashSet<_>>();
        if accepted.len() > 1
            || self
                .peer_epochs
                .get(&room)
                .is_some_and(|epoch| *epoch > source_epoch)
        {
            self.rows.remove(&id);
            return;
        }
        let Some(acknowledged_relay) = accepted.into_iter().next() else {
            return;
        };
        let acknowledged_ms = fanout
            .first_acceptance_observation()
            .map(|observation| observation.at_ms)
            .or_else(|| {
                endpoints
                    .iter()
                    .position(|endpoint| *endpoint == acknowledged_relay)
                    .filter(|index| {
                        fanout.target_status(*index) == Some(FanoutTargetStatus::Accepted)
                    })
                    .and_then(|index| fanout.target_last_attempt_at_ms(index))
            })
            .unwrap_or(now_ms);
        let row = self.rows.entry(id).or_insert_with(|| RetainedCommit {
            request: fanout.request().clone(),
            origin: origin.clone(),
            room,
            source_epoch,
            acknowledged_relay,
            confirmed_ms: acknowledged_ms,
            retired: false,
        });
        row.retired |= retire;
    }

    pub fn observe_replication(
        &mut self,
        id: &MessageId,
        accepted: impl IntoIterator<Item = TransportEndpoint>,
    ) {
        let key = hex::encode(id.as_slice());
        if self.rows.get(&key).is_some_and(|row| {
            row.retired
                && accepted
                    .into_iter()
                    .any(|endpoint| endpoint != row.acknowledged_relay)
        }) {
            self.rows.remove(&key);
        }
    }

    #[cfg(all(target_arch = "wasm32", feature = "browser-session"))]
    pub fn reconcile_retirements(
        &mut self,
        mut disposition: impl FnMut(&MessageId, &MessageId) -> Result<Option<bool>, &'static str>,
    ) -> Result<(), &'static str> {
        let mut discard = Vec::new();
        for (id, row) in &mut self.rows {
            if !row.retired {
                match disposition(&row.request.message.id, &row.origin)? {
                    Some(true) => row.retired = true,
                    Some(false) => discard.push(id.clone()),
                    None => {}
                }
            }
        }
        for id in discard {
            self.rows.remove(&id);
        }
        Ok(())
    }

    pub fn view(&self, now_ms: u64) -> impl Iterator<Item = RetainedCommitView<'_>> {
        self.rows.iter().filter_map(move |(id, row)| {
            (row.retired && !row.expired(now_ms)).then(|| RetainedCommitView {
                event_id: id,
                room_id: &row.room,
                acknowledged_relay: &row.acknowledged_relay.0,
                check_at_ms: row.confirmed_ms.saturating_add(CHECK_AFTER_MS),
            })
        })
    }

    pub fn stage(
        &self,
        id: &str,
        requested_targets: Option<Vec<TransportEndpoint>>,
        now_ms: u64,
    ) -> Result<Option<OutboundFanout>, TransportAdapterError> {
        let Some(row) = self.rows.get(id).filter(|row| {
            row.retired
                && !row.expired(now_ms)
                && now_ms >= row.confirmed_ms.saturating_add(CHECK_AFTER_MS)
        }) else {
            return Ok(None);
        };
        let targets = row.request.target.endpoints();
        if requested_targets.is_some_and(|requested| requested != targets) {
            return Err(TransportAdapterError::InvalidInboundEncoding);
        }
        let TransportPublishTarget::Group { group_id, .. } = &row.request.target else {
            return Err(TransportAdapterError::InvalidInboundEncoding);
        };
        let fanout =
            OutboundFanout::stage(row.request.clone(), None, Some(group_id.clone()), now_ms)?;
        Ok(Some(fanout))
    }

    pub fn peer_progress(&mut self, group: &GroupId, epoch: u64) -> bool {
        let room = hex::encode(group.as_slice());
        let newest = self.peer_epochs.entry(room.clone()).or_default();
        if epoch <= *newest {
            return false;
        }
        *newest = epoch;
        // Retain this high-water mark even before the first relay acknowledgement
        // reaches this client, so a delayed acknowledgement cannot revive it.
        self.rows
            .retain(|_, row| row.room != room || row.source_epoch >= epoch);
        true
    }

    pub fn forget(&mut self, room: &str) {
        self.peer_epochs.remove(room);
        self.rows.retain(|_, row| row.room != room);
    }

    pub fn sweep(&mut self, now_ms: u64) -> bool {
        let before = self.rows.len();
        self.rows.retain(|_, row| !row.expired(now_ms));
        self.rows.len() != before
    }
}

impl RetainedCommit {
    fn expired(&self, now_ms: u64) -> bool {
        now_ms >= self.confirmed_ms.saturating_add(EXPIRE_AFTER_MS)
    }
}

pub(crate) fn original_commit(fanout: &OutboundFanout) -> Option<&MessageId> {
    matches!(
        fanout.pending_kind(),
        Some(FanoutPendingKind::GroupEvolution | FanoutPendingKind::Disband)
    )
    .then(|| fanout.pending_origin_message_id())
    .flatten()
}
