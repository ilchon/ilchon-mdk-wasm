//! App-facing projection stored in the same SQLite image as the account runtime.

use std::collections::{BTreeMap, BTreeSet};

use cgka_traits::TransportEndpoint;
use cgka_traits::app_event::MarmotAppEvent;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::session_browser_park::UnassignedInputs;

use super::history::RoomHistory;
use crate::retained_commit::RetainedCommits;

const INBOX_ACK_RETENTION_S: u64 = 9 * 24 * 3_600;

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct BrowserState {
    #[serde(skip_serializing_if = "UnassignedInputs::is_empty")]
    pub unassigned: UnassignedInputs,
    pub key_package_enabled: bool,
    pub send_order: u64,
    pub dropped_updates: BTreeSet<String>,
    pub routes: BTreeMap<String, Vec<TransportEndpoint>>,
    pub invites: BTreeMap<String, Invite>,
    pub joined: BTreeMap<String, String>,
    pub ignored: BTreeSet<String>,
    pub opened: BTreeMap<String, String>,
    pub inbox: Vec<Inbox>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub acked_inbox: BTreeMap<String, u64>,
    pub outbox: BTreeMap<String, Outbound>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub retired_outbox: BTreeMap<String, Outbound>,
    #[cfg(feature = "conformance")]
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub conformance_delivered: BTreeMap<String, Value>,
    pub history: BTreeMap<String, RoomHistory>,
    pub history_generation: u64,
    #[serde(skip_serializing_if = "RetainedCommits::is_empty")]
    pub retained_commits: RetainedCommits,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub raw_ingress: BTreeMap<String, RawIngress>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct RawIngress {
    pub group: String,
    pub event: Value,
    pub relay: Option<String>,
    pub first_ms: u64,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Invite {
    pub inviter: String,
    pub received_at: u64,
    pub group: String,
    pub tag: String,
    pub event: Value,
    pub relay: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Inbox {
    pub id: String,
    pub group: String,
    pub sender: String,
    pub message_id: String,
    pub content: String,
    pub created_at: u64,
    pub seq: u64,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Outbound {
    pub group: String,
    pub event: Option<MarmotAppEvent>,
    pub app_id: String,
    #[cfg(feature = "conformance")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub order: u64,
    #[serde(default)]
    pub wire_type: Option<String>,
    pub state: OutboundState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum OutboundState {
    Queued,
    Pending,
    Stuck,
    Published,
    ResendOwed,
    Resolved,
    Failed,
    Recalled,
}

impl OutboundState {
    fn update_name(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Failed => "failed",
            Self::Stuck => "stuck",
            Self::ResendOwed => "resend_needed",
            _ => unreachable!("only public updates have a name"),
        }
    }

    pub fn is_pending(self) -> bool {
        matches!(self, Self::Queued | Self::Pending | Self::Stuck)
    }
}

impl BrowserState {
    pub fn has_outgoing(&self, key: &str) -> bool {
        self.retired_outbox.contains_key(key)
            || self
                .outbox
                .get(key)
                .is_some_and(|row| row.state != OutboundState::Recalled)
    }

    pub fn migrate_resolved_outgoing(&mut self) {
        self.retired_outbox.extend(
            self.outbox
                .extract_if(.., |_, row| row.state == OutboundState::Resolved),
        );
    }

    pub fn retire_resend(&mut self, key: &str) {
        if self
            .outbox
            .get(key)
            .is_some_and(|row| row.state == OutboundState::ResendOwed)
        {
            let mut row = self.outbox.remove(key).expect("found resend debt");
            row.state = OutboundState::Resolved;
            self.retired_outbox.insert(key.to_owned(), row);
        }
    }

    pub fn acknowledge_inbox(&mut self, id: &str, now: u64) -> bool {
        let Some(index) = self.inbox.iter().position(|item| item.id == id) else {
            return false;
        };
        self.inbox.remove(index);
        self.acked_inbox.insert(id.to_owned(), now);
        self.prune_inbox_acks(now);
        true
    }

    pub fn prune_inbox_acks(&mut self, now: u64) {
        let cutoff = now.saturating_sub(INBOX_ACK_RETENTION_S);
        self.acked_inbox
            .retain(|_, confirmed_at| *confirmed_at >= cutoff);
    }

    pub fn events(&self) -> Vec<Value> {
        let mut events = Vec::new();
        for (id, invite) in &self.invites {
            events.push(json!({
                "type": "invite", "id": id,
                "inviter": invite.inviter, "received_at": invite.received_at,
            }));
        }
        for inbox in &self.inbox {
            events.push(json!({
                "type": "inbox", "id": inbox.id, "group": inbox.group,
                "sender": inbox.sender, "content": inbox.content, "message_id": inbox.message_id,
                "created_at": inbox.created_at, "seq": inbox.seq,
            }));
        }
        for (key, outgoing) in &self.outbox {
            if !self.dropped_updates.contains(key)
                && matches!(
                    outgoing.state,
                    OutboundState::Published
                        | OutboundState::Failed
                        | OutboundState::Stuck
                        | OutboundState::ResendOwed,
                )
            {
                events.push(json!({
                    "type": "send", "id": format!("{key}:{}", outgoing.state.update_name()),
                    "receipt": key, "state": outgoing.state.update_name(), "key": key,
                }));
            }
        }
        events
    }

    // Bind the engine message ID while its frozen fanout still carries the app ID.
    // A previously bound ID takes priority over the same app event in a newer handoff.
    pub fn bind_outgoing(
        &mut self,
        group: &str,
        app_id: &str,
        message_id: &str,
    ) -> Option<&mut Outbound> {
        let key = self
            .outbox
            .iter()
            .filter(|(_, row)| row.group == group && row.app_id == app_id)
            .filter(|(_, row)| {
                row.message_id.as_deref() == Some(message_id)
                    || (row.message_id.is_none()
                        && (row.state.is_pending() || row.state == OutboundState::Published))
            })
            .min_by_key(|(_, row)| (row.message_id.is_none(), row.order))
            .map(|(key, _)| key.clone())?;
        let row = self.outbox.get_mut(&key)?;
        if row.message_id.is_none() {
            row.message_id = Some(message_id.to_owned());
        }
        Some(row)
    }

    pub fn owe_resend(&mut self, group: &str, message_id: &str) -> bool {
        let Some((key, row)) = self
            .outbox
            .iter_mut()
            .find(|(_, row)| row.group == group && row.message_id.as_deref() == Some(message_id))
        else {
            return false;
        };
        if !row.state.is_pending() && row.state != OutboundState::Published {
            return false;
        }
        row.event = None;
        row.state = OutboundState::ResendOwed;
        self.dropped_updates.remove(key);
        true
    }
}
