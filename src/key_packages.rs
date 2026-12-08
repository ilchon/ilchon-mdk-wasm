use crate::*;
impl Facade {
    pub(crate) fn relay_lists(&mut self, input: Value) -> Result<Value> {
        let write = runtime::relay_array(&input["write_relays"])?;
        let inbox = runtime::relay_array(&input["inbox_relays"])?;
        let targets = runtime::relay_array(&input["targets"])?;
        let at = input["created_at"].as_u64().ok_or_else(Error::bad)?;
        let mut requests = vec![];
        for (kind, relays) in [(10002, write), (10050, inbox)] {
            let tags = relays
                .into_iter()
                .map(|r| {
                    if kind == 10002 {
                        vec!["r".into(), r, "write".into()]
                    } else {
                        vec!["relay".into(), r]
                    }
                })
                .collect();
            let u = seam::unsigned(&self.state.identity, kind, at, tags, String::new())?;
            let request = SignRequest {
                request_id: u.id.clone(),
                purpose: boundary::SignPurpose::Event,
                unsigned: u,
                recipient: None,
            };
            self.state.pending.push(Pending {
                request: request.clone(),
                targets: targets.clone(),
                kind: "relay_list".into(),
                room_id: None,
                commit_id: None,
            });
            requests.push(request);
        }
        self.dirty(json!({"sign_requests":requests}))
    }
    pub(crate) fn key_retire(&mut self, input: Value) -> Result<Value> {
        let id = input["event_id"].as_str().ok_or_else(Error::bad)?;
        let old = self
            .state
            .kps
            .iter()
            .position(|r| r.event_id == id)
            .ok_or_else(Error::bad)?;
        if self.state.kps[old].state == "retired" {
            return Ok(Value::Null);
        }
        let slot = self.state.kps[old].slot_d.clone();
        let next = self
            .state
            .kps
            .iter()
            .position(|r| r.slot_d == slot && r.state == "pending" && r.accepted_ms.is_some())
            .ok_or_else(Error::bad)?;
        self.state.kps[old].state = "retired".into();
        self.state.kps[old].retired_ms = self.state.kps[next].accepted_ms;
        self.state.kps[next].state = "current".into();
        self.state.obligations.retain(|o| o.id != id);
        self.dirty(Value::Null)
    }
    pub(crate) fn key_sweep(&mut self) -> Result<Value> {
        let mut kept = vec![];
        let mut deleted = 0;
        for r in std::mem::take(&mut self.state.kps) {
            if r.not_after.saturating_mul(1000) < self.now_ms
                || r.retired_ms
                    .is_some_and(|at| at.saturating_add(86400000) <= self.now_ms)
            {
                futures::executor::block_on(self.hm()?.em()?.delete_key_package(&r.key))
                    .map_err(seam::engine_error)?;
                self.state.obligations.retain(|o| o.id != r.event_id);
                deleted += 1;
            } else {
                kept.push(r);
            }
        }
        self.state.kps = kept;
        self.dirty(json!({"deleted":deleted}))
    }
    pub(crate) fn key_views(&self) -> Value {
        json!(self.state.kps.iter().map(|r|json!({"event_id":r.event_id,"ref":r.key_ref,"slot_d":r.slot_d,"not_after":r.not_after,"state":r.state})).collect::<Vec<_>>())
    }
}
