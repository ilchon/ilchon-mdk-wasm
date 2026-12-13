use crate::*;
use cgka_traits::FanoutMlsState;

impl Facade {
    pub(crate) fn delivery_hold(&self, room: &str) -> Option<u64> {
        let live = self
            .state
            .fanouts
            .iter()
            .filter(|f| {
                f.group_id()
                    .is_some_and(|g| hex::encode(g.as_slice()) == room)
                    && f.mls_state() == FanoutMlsState::Confirmed
                    && f.request()
                        .target
                        .endpoints()
                        .iter()
                        .enumerate()
                        .any(|(i, _)| {
                            f.target_status(i) != Some(cgka_traits::FanoutTargetStatus::Accepted)
                        })
            })
            .map(|f| commit_since_ms(f).saturating_add(3600000));
        let refused = self
            .state
            .refusals
            .values()
            .filter(|r| r["room_id"].as_str() == Some(room))
            .filter_map(|r| r["since"].as_u64().map(|at| at.saturating_add(3600000)));
        live.chain(refused)
            .filter(|until| *until > self.now_ms)
            .min()
    }
    pub(crate) fn do_wake_plan(&mut self) -> Result<Value> {
        let mut plan = std::collections::BTreeMap::<Option<String>, (u64, &str)>::new();
        let rooms = self.h()?.room_views()?;
        for room in rooms {
            let id = seam::gid(&room.room_id)?;
            if let Some(due) = self.hm()?.due(&id)? {
                plan.insert(Some(room.room_id.clone()), (due, "convergence"));
            }
            if self.h()?.queued(&id)? {
                insert_earliest(&mut plan, Some(room.room_id.clone()), 400, "queued");
            }
            if let Some(until) = self.delivery_hold(&room.room_id) {
                insert_earliest(
                    &mut plan,
                    Some(room.room_id),
                    until.saturating_sub(self.now_ms),
                    "retry",
                );
            }
        }
        for o in self.all_obligations()? {
            if let Some(due) = o.targets.iter().filter_map(|t| t.due_in_ms).min() {
                insert_earliest(&mut plan, o.room_id, due, "retry");
            }
        }
        self.state.revision += 1;
        self.persist()?;
        Ok(json!(plan.into_iter().map(|(room,(due,why))|json!({"room_id":room,"due_in_ms":due,"why":why,"dirty":true,"revision":self.state.revision})).collect::<Vec<_>>()))
    }
    pub(crate) fn do_advance(&mut self, input: Value) -> Result<Value> {
        let group = seam::gid(input["room_id"].as_str().ok_or_else(Error::bad)?)?;
        if input["retry_parked"] == true {
            self.hm()?.rearm(&group)?;
        }
        let barrier = self
            .state
            .fanouts
            .iter()
            .any(|f| f.group_id() == Some(&group) && f.outcome().accepted_targets < 1);
        let results = if barrier {
            self.hm()?.inputs_only(&group)?;
            vec![]
        } else {
            futures::executor::block_on(self.hm()?.em()?.advance_convergence(&group))
                .map_err(seam::engine_error)?
        };
        let mut obligations = vec![];
        let mut requests = vec![];
        for result in results {
            let value = self.stage_result(result, &group, &Default::default())?;
            obligations.extend(value["obligations"].as_array().cloned().unwrap_or_default());
            requests.extend(
                value["sign_requests"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default(),
            );
        }
        self.drain_auto()?;
        let effects = self.drain_effects()?;
        self.dirty(json!({"obligations":obligations,"sign_requests":requests,"effects":effects}))
    }
    pub(crate) fn drain_auto(&mut self) -> Result<()> {
        let auto = self.hm()?.em()?.drain_auto_publish();
        for output in auto {
            let group = self.h()?.pending_room(output.pending)?;
            self.stage_group(
                output.msg,
                &group,
                Some(output.pending),
                output.welcomes,
                None,
            )?;
        }
        let proposals = self.hm()?.em()?.drain_auto_proposals();
        for msg in proposals {
            let group = self.h()?.room_for_message(&msg)?;
            self.stage_group(msg, &group, None, vec![], None)?;
        }
        Ok(())
    }
    pub(crate) fn do_room_forget(&mut self, input: Value) -> Result<Value> {
        let room = input["room_id"].as_str().ok_or_else(Error::bad)?;
        let group = seam::gid(room)?;
        self.hm()?.forget(&group)?;
        self.state.retained_commits.forget(room);
        self.state.fanouts.retain(|f| f.group_id() != Some(&group));
        self.state
            .obligations
            .retain(|o| o.room_id.as_deref() != Some(room));
        self.state
            .pending
            .retain(|p| p.room_id.as_deref() != Some(room));
        self.state
            .held_welcomes
            .retain(|(_, o)| o.room_id.as_deref() != Some(room));
        self.dirty(Value::Null)
    }
    pub(crate) fn refusals_ack(&mut self, input: Value) -> Result<Value> {
        let room = input["room_id"].as_str().ok_or_else(Error::bad)?;
        self.state
            .refusals
            .retain(|_, r| r["room_id"].as_str() != Some(room));
        self.dirty(Value::Null)
    }
}
fn insert_earliest<'a>(
    map: &mut std::collections::BTreeMap<Option<String>, (u64, &'a str)>,
    room: Option<String>,
    due: u64,
    why: &'a str,
) {
    if map.get(&room).is_none_or(|(at, _)| due < *at) {
        map.insert(room, (due, why));
    }
}

pub(crate) fn commit_since_ms(f: &cgka_traits::OutboundFanout) -> u64 {
    let first = (0..f.target_statuses().len())
        .filter(|i| f.target_status(*i) == Some(cgka_traits::FanoutTargetStatus::Accepted))
        .filter_map(|i| f.target_last_attempt_at_ms(i))
        .min()
        .unwrap_or_else(|| f.created_at_ms());
    (first / 1000) * 1000
}
