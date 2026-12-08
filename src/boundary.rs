use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const FACADE_API: &str = "1.1";
pub const MDK_COMMIT: &str = "4df811aea99269b437a6023be9446a5141e93cbe";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnsignedEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    #[serde(flatten)]
    pub unsigned: UnsignedEvent,
    pub sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignPurpose {
    Event,
    WelcomeWrap,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignRequest {
    pub request_id: String,
    pub purpose: SignPurpose,
    pub unsigned: UnsignedEvent,
    pub recipient: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenInput {
    pub state: Option<Vec<u8>>,
    pub now_ms: u64,
    pub identity_pubkey: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TargetView {
    pub relay: String,
    pub status: String,
    pub attempts: u32,
    pub due_in_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObligationView {
    pub id: String,
    pub kind: String,
    pub room_id: Option<String>,
    pub event: Event,
    pub ack_goal: u32,
    pub mls: String,
    pub app_event_id: Option<String>,
    pub created_ms: u64,
    pub targets: Vec<TargetView>,
    pub complete: bool,
    pub possible_exposure: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoomView {
    pub room_id: String,
    pub nostr_group_id: String,
    pub epoch: u64,
    pub members: Vec<String>,
    pub admins: Vec<String>,
    pub lifecycle: String,
    pub queued_intents: bool,
    pub name: String,
    pub description: String,
    pub relays: Vec<String>,
}

#[derive(Debug)]
pub struct BoundaryError {
    pub code: &'static str,
    pub retry: bool,
    pub detail: &'static str,
}

pub type Result<T> = std::result::Result<T, BoundaryError>;

impl BoundaryError {
    pub fn bad() -> Self {
        Self {
            code: "bad_input",
            retry: false,
            detail: "invalid_argument",
        }
    }
    pub fn internal() -> Self {
        Self {
            code: "internal",
            retry: false,
            detail: "engine_failure",
        }
    }
    pub fn state() -> Self {
        Self {
            code: "state_corrupt",
            retry: false,
            detail: "invalid_state",
        }
    }
    pub fn named(code: &'static str) -> Self {
        Self {
            code,
            retry: false,
            detail: code,
        }
    }
    pub fn envelope(&self) -> Value {
        serde_json::json!({"ok":false,"code":self.code,"retry":self.retry,"detail":self.detail})
    }
}

pub fn hex_bytes(s: &str, length: Option<usize>) -> Result<Vec<u8>> {
    if s.is_empty()
        || s.len() % 2 != 0
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(BoundaryError::bad());
    }
    let bytes = hex::decode(s).map_err(|_| BoundaryError::bad())?;
    if length.is_some_and(|n| bytes.len() != n) {
        return Err(BoundaryError::bad());
    }
    Ok(bytes)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum TargetOutcome {
    Accepted,
    AcceptedDuplicate,
    AcceptedReadback,
    Rejected { prefix: String },
    NotSent,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Effect {
    #[serde(rename = "delivered")]
    Delivered {
        id: String,
        room_id: String,
        sender: String,
        app_event_id: String,
        message_id: String,
        kind: u64,
        content: String,
        tags: Vec<Vec<String>>,
        created_at: u64,
        epoch: u64,
    },
    #[serde(rename = "withdrawn")]
    Withdrawn {
        id: String,
        room_id: String,
        app_event_id: String,
        message_id: String,
        own: bool,
        reason: String,
    },
    #[serde(rename = "room_changed")]
    RoomChanged {
        id: String,
        room_id: String,
        epoch: u64,
        members: Vec<String>,
    },
    #[serde(rename = "pending_resolved")]
    PendingResolved {
        id: String,
        room_id: String,
        obligation_id: String,
        result: String,
        intent: Option<String>,
    },
    #[serde(rename = "own_published")]
    OwnPublished {
        id: String,
        room_id: String,
        app_event_id: String,
    },
    #[serde(rename = "own_failed")]
    OwnFailed {
        id: String,
        room_id: String,
        app_event_id: String,
    },
    #[serde(rename = "room_removed")]
    RoomRemoved {
        id: String,
        room_id: String,
        reason: String,
    },
    #[serde(rename = "other")]
    Other { id: String, code: String },
    #[serde(rename = "resendNeeded")]
    ResendNeeded { id: String, receipt: String },
}
