use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

const WAIT_MS: u64 = 10 * 60 * 1000;
const PARK_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const MAX_WAIT_TRIES: u8 = 20;
const MAX_WAITING: usize = 2048;
const MAX_WAITING_PER_GROUP: usize = 512;
const MAX_PARKED: usize = 256;
const MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
struct UnassignedRow {
    group: Vec<u8>,
    event: Value,
    relay: Option<String>,
    bytes: usize,
    first_ms: u64,
    tries: u8,
    parked_ms: Option<u64>,
}

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct UnassignedInputs(BTreeMap<String, UnassignedRow>);

pub(crate) enum Admission {
    Waiting,
    Unchanged,
    Refused,
}

impl UnassignedInputs {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[cfg(feature = "conformance")]
    pub(crate) fn parked_count(&self) -> usize {
        self.0
            .values()
            .filter(|row| row.parked_ms.is_some())
            .count()
    }

    pub(crate) fn observe(
        &mut self,
        id: String,
        group: &[u8],
        event: &Value,
        relay: Option<String>,
        now: u64,
    ) -> Admission {
        if let Some(row) = self.0.get_mut(&id) {
            if row.parked_ms.is_some() {
                return Admission::Unchanged;
            }
            row.tries += 1;
            if row.tries >= MAX_WAIT_TRIES {
                row.parked_ms = Some(now);
            }
            return Admission::Waiting;
        }

        let bytes = event.to_string().len();
        let mut used = bytes;
        let mut waiting = 0;
        let mut in_group = 0;
        for row in self.0.values() {
            used += row.bytes;
            if row.parked_ms.is_none() {
                waiting += 1;
                if row.group == group {
                    in_group += 1;
                }
            }
        }
        if waiting >= MAX_WAITING || in_group >= MAX_WAITING_PER_GROUP || used > MAX_BYTES {
            return Admission::Refused;
        }
        self.0.insert(
            id,
            UnassignedRow {
                group: group.to_vec(),
                event: event.clone(),
                relay,
                bytes,
                first_ms: now,
                tries: 1,
                parked_ms: None,
            },
        );
        Admission::Waiting
    }

    pub(crate) fn maintain(&mut self, now: u64, known: &BTreeSet<Vec<u8>>) -> (bool, bool) {
        let mut changed = false;
        let mut parked = Vec::new();
        let mut dropped = BTreeSet::new();
        for (id, row) in &mut self.0 {
            let due = row.first_ms.saturating_add(WAIT_MS);
            if row.parked_ms.is_none() && now >= due && !known.contains(&row.group) {
                row.parked_ms = Some(due);
                changed = true;
            }
            if let Some(since) = row.parked_ms {
                if now.saturating_sub(since) >= PARK_MS {
                    dropped.insert(id.clone());
                } else {
                    parked.push((since, id.clone()));
                }
            }
        }

        let excess = parked.len().saturating_sub(MAX_PARKED);
        if excess > 0 {
            parked.sort_unstable();
            dropped.extend(parked.into_iter().take(excess).map(|(_, id)| id));
        }
        for id in &dropped {
            self.0.remove(id);
        }
        (changed || !dropped.is_empty(), !dropped.is_empty())
    }

    pub(crate) fn ready(&self, known: &BTreeSet<Vec<u8>>) -> Vec<(String, Value)> {
        self.0
            .iter()
            .filter(|(_, row)| known.contains(&row.group))
            .take(64)
            .map(|(id, row)| {
                (
                    id.clone(),
                    serde_json::json!({"event": row.event, "relay": row.relay}),
                )
            })
            .collect()
    }

    pub(crate) fn remove(&mut self, id: &str) {
        self.0.remove(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newly_known_input_can_be_replayed_without_being_dropped() {
        let mut rows = UnassignedInputs::default();
        let event = serde_json::json!({"kind": 445});
        assert!(matches!(
            rows.observe("queued".into(), &[1], &event, None, 0),
            Admission::Waiting
        ));
        assert_eq!(rows.maintain(WAIT_MS, &BTreeSet::new()), (true, false));

        let known = [[1].to_vec()].into();
        assert_eq!(rows.maintain(WAIT_MS + PARK_MS - 1, &known), (false, false));
        assert_eq!(rows.ready(&known)[0].1["event"], event);
        rows.remove("queued");
        assert!(rows.is_empty());
    }

    #[test]
    fn unknown_parked_input_expires_after_seven_days() {
        let mut rows = UnassignedInputs::default();
        rows.observe("queued".into(), &[1], &Value::Null, None, 0);
        let mut reopened: UnassignedInputs =
            serde_json::from_value(serde_json::to_value(&rows).unwrap()).unwrap();

        let known = BTreeSet::new();
        assert_eq!(reopened.maintain(WAIT_MS, &known), (true, false));
        assert_eq!(
            reopened.maintain(WAIT_MS + PARK_MS - 1, &known),
            (false, false)
        );
        assert_eq!(reopened.maintain(WAIT_MS + PARK_MS, &known), (true, true));
        assert!(reopened.is_empty());
        assert_eq!(reopened.maintain(WAIT_MS + PARK_MS, &known), (false, false));
    }

    #[test]
    fn keeping_the_newest_parked_rows_drops_only_the_excess() {
        let mut rows = UnassignedInputs::default();
        for index in 0..=MAX_PARKED {
            rows.observe(
                format!("row{index}"),
                &[1],
                &Value::Null,
                None,
                index as u64,
            );
        }

        assert_eq!(
            rows.maintain(WAIT_MS + MAX_PARKED as u64, &BTreeSet::new()),
            (true, true)
        );
        assert_eq!(rows.0.len(), MAX_PARKED);
        assert!(!rows.0.contains_key("row0"));
        assert!(rows.0.contains_key(&format!("row{MAX_PARKED}")));
    }
}
