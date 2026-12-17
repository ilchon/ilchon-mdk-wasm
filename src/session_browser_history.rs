use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub(super) const HISTORY_OVERLAP_S: u64 = 3_600;
pub(super) const WELCOME_HISTORY_S: u64 = 8 * 24 * 3_600;
const STALL_EVENTS: u8 = 8;
const STALL_WAIT_MS: u64 = 60_000;
const STALL_RETRY_MS: u64 = 3_600_000;
const STALL_REFETCH_LIMIT: u8 = 3;

#[derive(Default, Serialize, Deserialize)]
pub(super) struct RoomHistory {
    epoch_since: u64,
    processed: Option<u64>,
    sub_since: Option<u64>,
    revision: u64,
    stall: Option<Stall>,
    relays: BTreeMap<String, RelayHistory>,
}

#[derive(Default, Serialize, Deserialize)]
struct RelayHistory {
    gap: Option<Gap>,
}

#[derive(Serialize, Deserialize)]
struct Gap {
    since: u64,
    generation: u64,
    candidate: Option<u64>,
    stuck: bool,
    #[cfg(feature = "conformance")]
    #[serde(default)]
    provenance: GapProvenance,
}

#[cfg(feature = "conformance")]
#[derive(Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GapProvenance {
    #[default]
    Legacy,
    Subscription,
    Refetch,
}

#[derive(Default, Serialize, Deserialize)]
struct Stall {
    epoch: u64,
    count: u8,
    first_ms: u64,
    refetches: u8,
    last_refetch_ms: Option<u64>,
}

impl RoomHistory {
    pub fn at_epoch(epoch_since: u64) -> Self {
        Self {
            epoch_since,
            ..Self::default()
        }
    }

    pub fn set_epoch_since(&mut self, epoch_since: u64) {
        self.epoch_since = epoch_since;
    }

    pub fn revision(&self) -> String {
        self.revision.to_string()
    }

    fn initial_since(&self) -> u64 {
        self.epoch_since.saturating_sub(HISTORY_OVERLAP_S)
    }

    fn base_since(&self) -> u64 {
        let checkpoint = self.sub_since.unwrap_or_else(|| self.initial_since());
        self.processed.map_or(checkpoint, |stamp| {
            checkpoint.min(stamp.saturating_sub(HISTORY_OVERLAP_S))
        })
    }

    pub fn seed_relay(&mut self, relay: &str) {
        self.relay(relay);
    }

    pub fn covers(&self, relays: &[String]) -> bool {
        !relays.is_empty()
            && relays
                .iter()
                .all(|relay| self.relays.get(relay).is_some_and(|row| row.gap.is_none()))
    }

    fn relay(&mut self, relay: &str) -> &mut RelayHistory {
        let since = self.initial_since();
        self.relays.entry(relay.to_owned()).or_insert(RelayHistory {
            gap: Some(Gap {
                since,
                generation: 0,
                candidate: None,
                stuck: false,
                #[cfg(feature = "conformance")]
                provenance: GapProvenance::Subscription,
            }),
        })
    }

    pub fn begin(&mut self, relay: &str, generation: u64) -> u64 {
        let base = self.base_since();
        let relay = self.relay(relay);
        let gap = relay.gap.get_or_insert(Gap {
            since: base,
            generation,
            candidate: None,
            stuck: false,
            #[cfg(feature = "conformance")]
            provenance: GapProvenance::Subscription,
        });
        gap.since = gap.since.min(base);
        gap.generation = generation;
        gap.since
    }

    pub fn observe_processed(&mut self, relay: &str, stamped: u64) {
        let Some(relay) = self.relays.get_mut(relay) else {
            return;
        };
        if let Some(gap) = &mut relay.gap {
            gap.candidate = gap.candidate.max(Some(stamped));
        } else {
            self.processed = self.processed.max(Some(stamped));
        }
    }

    pub fn checkpoint_live(&mut self, relay: &str) {
        if self
            .relays
            .get(relay)
            .is_some_and(|relay| relay.gap.is_none())
        {
            self.advance(None);
        }
    }

    fn advance(&mut self, candidate: Option<u64>) {
        self.processed = self.processed.max(candidate);
        self.sub_since = Some(self.processed.map_or_else(
            || self.initial_since(),
            |stamp| stamp.saturating_sub(HISTORY_OVERLAP_S),
        ));
    }

    pub fn complete(&mut self, relay: &str, generation: u64, stuck: bool) -> bool {
        let Some(relay) = self.relays.get_mut(relay) else {
            return false;
        };
        let Some(gap) = &mut relay.gap else {
            return false;
        };
        if gap.generation != generation {
            return false;
        }
        if stuck {
            gap.stuck = true;
            gap.generation = 0;
        } else {
            let candidate = gap.candidate;
            relay.gap = None;
            self.advance(candidate);
        }
        true
    }

    pub fn preserve_gap(&mut self, relay: &str, since: u64) {
        let relay = self.relay(relay);
        let gap = relay.gap.get_or_insert(Gap {
            since,
            generation: 0,
            candidate: None,
            stuck: false,
            #[cfg(feature = "conformance")]
            provenance: GapProvenance::Refetch,
        });
        gap.since = gap.since.min(since);
        gap.generation = 0;
        #[cfg(feature = "conformance")]
        {
            gap.provenance = GapProvenance::Refetch;
        }
    }

    pub fn relay_stuck(&self, relay: &str) -> bool {
        self.relays
            .get(relay)
            .and_then(|relay| relay.gap.as_ref())
            .is_some_and(|gap| gap.stuck)
    }

    pub fn clear_recovered_stall(&mut self, epoch: u64) {
        if self.stall.as_ref().is_some_and(|stall| epoch > stall.epoch)
            && self.relays.values().all(|relay| relay.gap.is_none())
        {
            self.stall = None;
        }
    }

    pub fn observe_deferred(&mut self, epoch: u64, now_ms: u64) {
        let stall = self.stall.get_or_insert_with(Stall::default);
        if stall.count == 0 || stall.epoch != epoch {
            *stall = Stall {
                epoch,
                first_ms: now_ms,
                ..Stall::default()
            };
        }
        stall.count = stall.count.saturating_add(1);
    }

    pub fn refetch_due(&mut self, epoch: u64, now_ms: u64, relays: &[String]) -> bool {
        let since = self.initial_since().min(self.base_since());
        let Some(stall) = &mut self.stall else {
            return false;
        };
        if stall.epoch != epoch || relays.is_empty() {
            return false;
        }
        if stall.refetches >= STALL_REFETCH_LIMIT
            || (stall.count < STALL_EVENTS && now_ms.saturating_sub(stall.first_ms) < STALL_WAIT_MS)
            || stall
                .last_refetch_ms
                .is_some_and(|last| now_ms.saturating_sub(last) < STALL_RETRY_MS)
        {
            return false;
        }
        stall.refetches += 1;
        stall.last_refetch_ms = Some(now_ms);
        self.refetch(since, relays);
        true
    }

    pub fn refetch(&mut self, since: u64, relays: &[String]) {
        self.revision = self.revision.saturating_add(1);
        for relay in relays {
            // A completion belonging to the superseded, narrower query is stale.
            self.preserve_gap(relay, since);
        }
    }
}

#[cfg(feature = "conformance")]
#[derive(Serialize)]
pub(super) struct ConformanceHistory {
    pub refetch_rows: usize,
    pub history_gap_rows: usize,
    pub unclassified_gap_rows: usize,
    pub stall_rows: usize,
    epoch_since: u64,
    catchup: Option<u64>,
    sub_since: Option<u64>,
    revision: u64,
    stall_epoch: Option<u64>,
    stall_refetches: Option<u8>,
}

#[cfg(feature = "conformance")]
impl RoomHistory {
    pub fn conformance_observe(&self) -> ConformanceHistory {
        let gaps = self
            .relays
            .values()
            .filter_map(|relay| relay.gap.as_ref())
            .collect::<Vec<_>>();
        ConformanceHistory {
            // Legacy snapshots did not track why a gap was opened.
            // Count them conservatively until the relay finishes the query.
            refetch_rows: gaps
                .iter()
                .filter(|gap| gap.provenance != GapProvenance::Subscription)
                .count(),
            history_gap_rows: gaps.len(),
            unclassified_gap_rows: gaps
                .iter()
                .filter(|gap| gap.provenance == GapProvenance::Legacy)
                .count(),
            stall_rows: usize::from(self.stall.is_some()),
            epoch_since: self.epoch_since,
            catchup: self.processed,
            sub_since: self.sub_since,
            revision: self.revision,
            stall_epoch: self.stall.as_ref().map(|stall| stall.epoch),
            stall_refetches: self.stall.as_ref().map(|stall| stall.refetches),
        }
    }
}
