//! Local conformance operations for KeyPackage and Welcome scenarios.

use cgka_traits::storage::MessageStorage;

use super::*;

impl BrowserSession {
    pub(super) async fn key_conformance(
        &mut self,
        name: &str,
        input: &Value,
    ) -> BridgeResult<Value> {
        let host = self.host.0.host()?;
        match name {
            "conformance_keys_status" => {
                let lifecycle = self
                    .runtime
                    .key_package_maintenance_status()
                    .map_err(account_error)?;
                let id = |id: &MessageId| hex::encode(id.as_slice());
                Ok(match lifecycle {
                    Some(row) => json!({
                        "account": hex::encode(self.runtime.self_id().as_slice()),
                        "current": row.authored_event_id.as_ref().map(id),
                        "pending": row.pending_replacement.as_ref()
                            .and_then(|pending| pending.signed_event.as_ref())
                            .map(|artifact| id(&artifact.id)),
                        "retained": row.retained_private_material.iter().filter_map(|old|
                            old.authored_event_id.as_ref().map(|event| json!({
                                "id": id(event),
                                "replacement_sec": old.replaced_at.0,
                            }))
                        ).collect::<Vec<_>>(),
                    }),
                    None => json!({ "current": null, "pending": null, "retained": [] }),
                })
            }
            "conformance_keys_rotate" => {
                let result = self.runtime.publish_fresh_key_package().await;
                self.persist().await?;
                result.map_err(account_error)?;
                self.response_with_reference()
            }
            "conformance_keys_sweep" => {
                let count = self
                    .runtime
                    .sweep_expired_key_package_private_material()
                    .map_err(account_error)?;
                self.persist().await?;
                Ok(json!(count))
            }
            "conformance_keys_digest" => {
                let image = host.store.image().map_err(|_| "storage_unavailable")?;
                let state =
                    serde_json::to_vec(&*host.state.borrow()).map_err(|_| "storage_unavailable")?;
                Ok(json!({
                    "image": hex::encode(Sha256::digest(image)),
                    "projection": hex::encode(Sha256::digest(state)),
                    "saved_image": host.saved_image.get().map(hex::encode),
                }))
            }
            "conformance_keys_preview" => {
                let account = self.runtime.self_id();
                let message = seam::verified_message(&input["event"]).map_err(|_| "event")?;
                let rumor = self.host.0.unwrap(&message).await?;
                let id = hex::encode(message.id.as_slice());
                let prepared = seam::rumor_message(&rumor, &id, &account).map_err(|_| "event")?;
                let (view, _) = host
                    .store
                    .preview_welcome(account.as_slice(), prepared)
                    .map_err(invite_preview_error)?;
                Ok(json!({
                    "group": view["room_id"],
                    "members": view["members"].as_array().map(Vec::len),
                }))
            }
            "conformance_keys_check" => {
                let expected = required(input, "expected_pubkey")?;
                let request = seam::direct_room_request(String::new(), vec![]);
                Ok(self
                    .check_direct_key_package(&input["event"], expected, &request)?
                    .report())
            }
            "conformance_keys_mismatch" => {
                let original: Event =
                    serde_json::from_value(input["event"].clone()).map_err(|_| "event")?;
                let old = original.unsigned;
                if old.kind != 30443 || old.pubkey != hex::encode(self.runtime.self_id().as_slice())
                {
                    return Err("event");
                }
                let mut tags = old.tags;
                let slot = tags
                    .iter_mut()
                    .find(|tag| tag.first().is_some_and(|name| name == "d"))
                    .and_then(|tag| tag.get_mut(1))
                    .ok_or("event")?;
                // Use a separate slot so a synthetic relay can keep both events.
                *slot = "conformance-mismatched-reference".to_owned();
                let reference = tags
                    .iter_mut()
                    .find(|tag| tag.first().is_some_and(|name| name == "i"))
                    .filter(|tag| tag.len() == 2)
                    .ok_or("event")?;
                reference[1] = if reference[1] == "0".repeat(64) {
                    "1"
                } else {
                    "0"
                }
                .repeat(64);
                let unsigned =
                    seam::unsigned(&old.pubkey, old.kind, old.created_at, tags, old.content)
                        .map_err(|_| "event")?;
                let sig = self.host.0.sign(&unsigned).await?;
                Ok(json!(Event { unsigned, sig }))
            }
            "conformance_keys_incompatible" => {
                let member = self.runtime.self_id();
                let account = hex::encode(member.as_slice());
                let package = seam::incompatible_key_package_fixture(&host.store, &member)
                    .await
                    .map_err(|error| error.code)?;
                let (content, _, tags) = seam::key_package_parts(&package, "incompatible")
                    .map_err(|error| error.code)?;
                let unsigned = seam::unsigned(
                    &account,
                    30443,
                    js_sys::Date::now() as u64 / 1000,
                    tags,
                    content,
                )
                .map_err(|error| error.code)?;
                let sig = self.host.0.sign(&unsigned).await?;
                Ok(json!(Event { unsigned, sig }))
            }
            "conformance_keys_has_processed" => Ok(json!(
                host.store
                    .storage
                    .has_processed_transport_id(&parse_id(required(input, "id")?)?)
                    .map_err(|_| "storage_unavailable")?
            )),
            "conformance_keys_create" => self.diff_create().await,
            "conformance_keys_invite" => self.diff_invite(input).await,
            "conformance_keys_open" => Ok(fixture_response(
                self.create(serde_json::from_value(input.clone()).map_err(|_| "input")?)
                    .await,
            )),
            "conformance_keys_ingest" => Ok(fixture_response(self.ingest(input, true).await)),
            "conformance_keys_accept" => {
                Ok(fixture_response(self.accept(required(input, "id")?).await))
            }
            "conformance_keys_send" => Ok(fixture_response(
                self.stage_send(serde_json::from_value(input.clone()).map_err(|_| "input")?)
                    .await,
            )),
            "conformance_keys_resume" => Ok(fixture_response(self.resume(false).await)),
            _ => Err("operation"),
        }
    }
}

// The fixture consumes these effects itself. The Flutter core would apply its
// normal two-party contact policy to invitations generated by the matrix.
fn fixture_response(result: BridgeResult<Value>) -> Value {
    match result {
        Ok(mut value) => {
            if let Some(object) = value.as_object_mut() {
                if let Some(events) = object.remove("events") {
                    object.insert("observed_events".to_owned(), events);
                }
            }
            value
        }
        Err(error) => json!({ "outcome": error }),
    }
}
