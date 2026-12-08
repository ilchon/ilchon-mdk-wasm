use crate::boundary::{
    BoundaryError as Error, Result, SignPurpose, SignRequest, UnsignedEvent, hex_bytes,
};
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner,
};
use cgka_engine::{Engine, EngineBuilder};
use cgka_traits::engine::CgkaEngine;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::storage::{AccountDeviceSignerStorage, StorageProvider};
use nostr::prelude::{PublicKey, Signature};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};
use transport_nostr_peeler::NostrMlsPeeler;

#[cfg(target_arch = "wasm32")]
struct BrowserTime;
#[cfg(target_arch = "wasm32")]
impl universal_time::WallClock for BrowserTime {
    fn system_time(&self) -> universal_time::SystemTime {
        universal_time::SystemTime::from_unix_duration(core::time::Duration::from_millis(
            js_sys::Date::now() as u64,
        ))
    }
}
#[cfg(target_arch = "wasm32")]
impl universal_time::MonotonicClock for BrowserTime {
    fn instant(&self) -> universal_time::Instant {
        universal_time::Instant::from_ticks(core::time::Duration::from_millis(
            js_sys::Date::now() as u64
        ))
    }
}
#[cfg(target_arch = "wasm32")]
universal_time::define_time_provider!(BrowserTime);

pub fn engine_error(e: cgka_traits::error::EngineError) -> Error {
    use cgka_traits::error::EngineError as E;
    if e.is_transient() {
        return Error {
            code: "transient",
            retry: true,
            detail: "backend_busy",
        };
    }
    match e {
        E::UnknownGroup(_) => Error::named("unknown_room"),
        E::MissingWelcomeKeyPackage => Error::named("kp_gone"),
        E::WelcomeAlreadyProcessed => Error::named("duplicate"),
        E::InvalidKeyPackageLifetime { .. } => Error::named("kp_expired"),
        E::MissingRequiredCapabilities { .. }
        | E::InvalidKeyPackageCapabilities { .. }
        | E::UnsupportedCiphersuite { .. } => Error::named("kp_incompatible"),
        E::UnexpectedDeviceGroupWelcome | E::SiblingWelcomeHeld { .. } => {
            Error::named("not_supported")
        }
        E::GroupNotHydrated(_)
        | E::GroupUnrecoverableRepairRequired { .. }
        | E::ForkedEpoch { .. }
        | E::QueuedOutboundAtCapacity { .. } => Error {
            code: "room_busy",
            retry: true,
            detail: "group_not_ready",
        },
        E::InvalidTransition(t)
            if matches!(t.from, "Recovering" | "PendingPublish" | "Merging") =>
        {
            Error {
                code: "room_busy",
                retry: true,
                detail: "group_not_ready",
            }
        }
        E::NotGroupAdmin { .. }
        | E::NotAMember { .. }
        | E::UnknownMember { .. }
        | E::InvalidWelcome
        | E::InvalidAppMessagePayload(_)
        | E::InvalidCredentialIdentity(_)
        | E::Peeler(_)
        | E::Serialize(_) => Error::bad(),
        _ => Error {
            code: "internal",
            retry: false,
            detail: e.privacy_safe_kind(),
        },
    }
}

#[derive(Default)]
struct ProofState {
    request: Option<SignRequest>,
    signature: Option<(String, [u8; 64])>,
}

struct ProofSigner(Arc<Mutex<ProofState>>);
impl AccountIdentityProofSigner for ProofSigner {
    fn sign_account_identity_proof(
        &self,
        r: &AccountIdentityProofRequest,
    ) -> std::result::Result<[u8; 64], String> {
        let unsigned: UnsignedEvent =
            serde_json::from_str(&r.proof_event_json()?).map_err(|_| "invalid_proof")?;
        let mut state = self.0.lock().map_err(|_| "proof_lock")?;
        if let Some((id, sig)) = &state.signature {
            if id == &unsigned.id {
                return Ok(*sig);
            }
        }
        state.request = Some(SignRequest {
            request_id: unsigned.id.clone(),
            purpose: SignPurpose::Event,
            unsigned,
            recipient: None,
        });
        Err("sign-pending".into())
    }
}

pub struct Store {
    pub storage: SqliteAccountStorage,
    pub db: rusqlite::Connection,
    #[cfg(not(target_arch = "wasm32"))]
    directory: std::path::PathBuf,
    #[cfg(target_arch = "wasm32")]
    path: String,
}

impl Store {
    pub fn new(bytes: Option<&[u8]>) -> Result<Self> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use rand::RngCore;
            use std::os::unix::fs::DirBuilderExt;
            let mut random = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut random);
            let directory =
                std::env::temp_dir().join(format!("mdk-facade-{}", hex::encode(&random[..16])));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .map_err(|_| Error::internal())?;
            let path = directory.join("account.db");
            let key = SqlCipherKey::raw(random);
            if let Some(bytes) = bytes {
                let mut plain =
                    rusqlite::Connection::open_in_memory().map_err(|_| Error::internal())?;
                load_image(&mut plain, bytes)?;
                plain
                    .execute(
                        "ATTACH DATABASE ?1 AS restored KEY ?2",
                        rusqlite::params![
                            path.to_str().ok_or_else(Error::internal)?,
                            key.as_secret_str()
                        ],
                    )
                    .map_err(|_| Error::state())?;
                plain
                    .query_row("SELECT sqlcipher_export('restored')", [], |_| Ok(()))
                    .map_err(|_| Error::state())?;
                plain
                    .execute_batch("DETACH DATABASE restored")
                    .map_err(|_| Error::state())?;
            }
            let options = storage_sqlite::SqliteStorageOptions {
                cipher_memory_security: false,
                ..Default::default()
            };
            let storage = SqliteAccountStorage::open_encrypted_with_options(&path, &key, options)
                .map_err(|_| Error::state())?;
            let db = rusqlite::Connection::open(&path).map_err(|_| Error::state())?;
            db.pragma_update(None, "key", key.as_secret_str())
                .map_err(|_| Error::state())?;
            Self::finish(storage, db, directory)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let path = format!("/facade-{:016x}.db", rand::random::<u64>());
            if let Some(bytes) = bytes {
                let mut source =
                    rusqlite::Connection::open_in_memory().map_err(|_| Error::state())?;
                load_image(&mut source, bytes)?;
                source
                    .backup("main", &path, None)
                    .map_err(|_| Error::state())?;
            }
            let db = rusqlite::Connection::open(&path).map_err(|_| Error::state())?;
            let storage = SqliteAccountStorage::open_wasm_vfs(&path, None, Default::default())
                .map_err(|_| Error::state())?;
            Self::finish(storage, db, path)
        }
    }

    fn finish(
        storage: SqliteAccountStorage,
        db: rusqlite::Connection,
        #[cfg(not(target_arch = "wasm32"))] directory: std::path::PathBuf,
        #[cfg(target_arch = "wasm32")] path: String,
    ) -> Result<Self> {
        db.execute_batch("CREATE TABLE IF NOT EXISTS facade_state (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)").map_err(|_|Error::state())?;
        Ok(Self {
            storage,
            db,
            #[cfg(not(target_arch = "wasm32"))]
            directory,
            #[cfg(target_arch = "wasm32")]
            path,
        })
    }

    pub fn save(&self, value: &Value) -> Result<()> {
        self.db.execute("INSERT INTO facade_state VALUES (1,?1) ON CONFLICT(id) DO UPDATE SET value=excluded.value",[value.to_string()]).map_err(|_|Error::internal())?;
        Ok(())
    }
    pub fn load(&self) -> Result<Option<Value>> {
        use rusqlite::OptionalExtension;
        let s: Option<String> = self
            .db
            .query_row("SELECT value FROM facade_state WHERE id=1", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|_| Error::state())?;
        s.map(|s| serde_json::from_str(&s).map_err(|_| Error::state()))
            .transpose()
    }
    pub fn image(&self) -> Result<Vec<u8>> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.db
                .execute_batch("ATTACH DATABASE ':memory:' AS facade_export KEY ''")
                .map_err(|_| Error::internal())?;
            let result = (|| {
                self.db
                    .query_row("SELECT sqlcipher_export('facade_export')", [], |_| Ok(()))
                    .map_err(|_| Error::internal())?;
                self.db
                    .serialize("facade_export")
                    .map(|b| b.to_vec())
                    .map_err(|_| Error::internal())
            })();
            let detach = self.db.execute_batch("DETACH DATABASE facade_export");
            if detach.is_err() {
                return Err(Error::internal());
            }
            result
        }
        #[cfg(target_arch = "wasm32")]
        self.db
            .serialize("main")
            .map(|b| b.to_vec())
            .map_err(|_| Error::internal())
    }
}

fn load_image(db: &mut rusqlite::Connection, bytes: &[u8]) -> Result<()> {
    if !bytes.starts_with(b"SQLite format 3\0") {
        return Err(Error::state());
    }
    db.deserialize_read_exact("main", std::io::Cursor::new(bytes), bytes.len(), false)
        .map_err(|_| Error::state())?;
    db.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
        .map_err(|_| Error::state())
        .and_then(|s| {
            if s == "ok" {
                Ok(())
            } else {
                Err(Error::state())
            }
        })
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = self.storage.close();
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }
}

pub struct EngineHandle {
    pub engine: Option<Engine<SqliteAccountStorage>>,
    pub store: Store,
    proof: Arc<Mutex<ProofState>>,
    identity: Vec<u8>,
    clock: Arc<CallClock>,
}

impl EngineHandle {
    pub fn new(identity: &str, bytes: Option<&[u8]>) -> Result<Self> {
        let identity = hex_bytes(identity, Some(32))?;
        PublicKey::from_slice(&identity).map_err(|_| Error::bad())?;
        Ok(Self {
            engine: None,
            store: Store::new(bytes)?,
            proof: Arc::default(),
            identity,
            clock: Arc::default(),
        })
    }
    pub fn build(&mut self) -> Result<Option<SignRequest>> {
        let result = EngineBuilder::new(self.store.storage.clone())
            .identity(self.identity.clone())
            .maintenance_sources(self.clock.clone(), Arc::new(CallRandom))
            .convergence_clock(self.clock.clone())
            .account_identity_proof_signer(Arc::new(ProofSigner(self.proof.clone())))
            .protocol_profile(ProtocolProfile::Current)
            .supported_app_components({
                let mut c = cgka_traits::app_components::default_group_components();
                c.insert(NOSTR_ROUTING_COMPONENT_ID);
                c
            })
            .peeler(Box::new(BoundaryPeeler {
                inner: NostrMlsPeeler::new(),
                identity: hex::encode(&self.identity),
            }))
            .build();
        match result {
            Ok(mut engine) => {
                engine.hydrate_all_stored_groups().map_err(engine_error)?;
                self.engine = Some(engine);
                Ok(None)
            }
            Err(e) => {
                if let Some(r) = self
                    .proof
                    .lock()
                    .map_err(|_| Error::internal())?
                    .request
                    .clone()
                {
                    Ok(Some(r))
                } else {
                    Err(engine_error(e))
                }
            }
        }
    }
    pub fn complete_proof(&mut self, r: &SignRequest, sig: &str) -> Result<()> {
        let signature: [u8; 64] = hex_bytes(sig, Some(64))?
            .try_into()
            .map_err(|_| Error::bad())?;
        verify_signature(&r.unsigned, sig)?;
        self.proof.lock().map_err(|_| Error::internal())?.signature =
            Some((r.unsigned.id.clone(), signature));
        #[cfg(not(target_arch = "wasm32"))]
        {
            use cgka_traits::types::MemberId;
            let mut binding = self
                .store
                .storage
                .account_device_signer(&MemberId::new(self.identity.clone()))
                .map_err(|_| Error::internal())?
                .ok_or_else(Error::state)?;
            let mut proof = self.identity.clone();
            proof.extend_from_slice(&r.unsigned.created_at.to_be_bytes());
            proof.extend_from_slice(&signature);
            binding.account_identity_proof = Some(proof);
            self.store
                .storage
                .put_account_device_signer(&binding)
                .map_err(|_| Error::internal())?;
        }
        if self.build()?.is_some() {
            return Err(Error::internal());
        }
        *self.proof.lock().map_err(|_| Error::internal())? = ProofState::default();
        Ok(())
    }
}

pub fn verify_signature(unsigned: &UnsignedEvent, sig: &str) -> Result<()> {
    let event: nostr::prelude::UnsignedEvent =
        serde_json::from_value(serde_json::to_value(unsigned).map_err(|_| Error::internal())?)
            .map_err(|_| Error::bad())?;
    let signature = Signature::from_slice(&hex_bytes(sig, Some(64))?).map_err(|_| Error::bad())?;
    event
        .add_signature(signature)
        .map_err(|_| Error::bad())?
        .verify()
        .map_err(|_| Error::bad())
}

pub fn unsigned(
    identity: &str,
    kind: u16,
    created_at: u64,
    tags: Vec<Vec<String>>,
    content: String,
) -> Result<UnsignedEvent> {
    use nostr::prelude::{EventBuilder, FinalizeUnsignedEvent, Kind, Tag, Timestamp};
    let tags = tags
        .into_iter()
        .map(|t| Tag::parse(t).map_err(|_| Error::bad()))
        .collect::<Result<Vec<_>>>()?;
    let mut event = EventBuilder::new(Kind::Custom(kind), content)
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(created_at))
        .finalize_unsigned(PublicKey::from_hex(identity).map_err(|_| Error::bad())?);
    event.ensure_id();
    serde_json::from_str(&event.as_json()).map_err(|_| Error::internal())
}

pub fn key_package_parts(
    kp: &cgka_traits::engine::KeyPackage,
    slot: &str,
) -> Result<(String, String, Vec<Vec<String>>)> {
    use base64::Engine as _;
    let meta = cgka_engine::key_package::key_package_metadata(kp).map_err(engine_error)?;
    let mut tags = vec![
        vec!["d".into(), slot.into()],
        vec!["i".into(), meta.key_package_ref_hex.clone()],
        vec!["mls_protocol_version".into(), "1.0".into()],
        vec![
            "mls_ciphersuite".into(),
            format!("0x{:04x}", meta.ciphersuite),
        ],
    ];
    for (name, values) in [
        ("mls_extensions", meta.mls_extensions),
        ("mls_proposals", meta.mls_proposals),
        ("app_components", meta.app_components),
    ] {
        let mut tag = vec![name.to_string()];
        tag.extend(values.iter().map(|v| format!("0x{v:04x}")));
        tags.push(tag);
    }
    Ok((
        base64::engine::general_purpose::STANDARD.encode(&kp.bytes),
        meta.key_package_ref_hex,
        tags,
    ))
}

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use cgka_traits::app_components::{
    AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, decode_nostr_routing_v1,
    encode_nostr_routing_v1,
};
use cgka_traits::engine::{CreateGroupRequest, KeyPackage, SendResult, WelcomeMetadata};
use cgka_traits::error::PeelerError;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::peeler::{GroupMessageMetadata, PreparedGroupMessage, TransportPeeler};
use cgka_traits::storage::GroupStorage;
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{GroupId, MemberId, MessageId};

struct BoundaryPeeler {
    inner: NostrMlsPeeler,
    identity: String,
}
fn malformed() -> PeelerError {
    PeelerError::Malformed("invalid_welcome".into())
}
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch="wasm32",async_trait::async_trait(?Send))]
impl TransportPeeler for BoundaryPeeler {
    fn prepare_group_message<'a>(
        &self,
        m: &'a TransportMessage,
    ) -> std::result::Result<PreparedGroupMessage<'a>, PeelerError> {
        self.inner.prepare_group_message(m)
    }
    async fn peel_group_message(
        &self,
        m: &PreparedGroupMessage<'_>,
        c: &GroupContextSnapshot,
    ) -> std::result::Result<PeeledMessage, PeelerError> {
        self.inner.peel_group_message(m, c).await
    }
    async fn peel_welcome(
        &self,
        m: &TransportMessage,
    ) -> std::result::Result<PeeledMessage, PeelerError> {
        let r: UnsignedEvent = serde_json::from_slice(&m.payload).map_err(|_| malformed())?;
        let e = r
            .tags
            .iter()
            .filter(|t| t.first().map(|s| s.as_str()) == Some("e"))
            .collect::<Vec<_>>();
        if r.kind != 444 || e.len() != 1 || e[0].len() != 2 {
            return Err(malformed());
        }
        Ok(PeeledMessage {
            id: m.id.clone(),
            group_id: None,
            sender: Some(MemberId::new(
                hex_bytes(&r.pubkey, Some(32)).map_err(|_| malformed())?,
            )),
            content: PeeledContent::Welcome {
                created_at: Some(Timestamp(r.created_at)),
                bytes: B64.decode(&r.content).map_err(|_| malformed())?,
                key_package_event_id: Some(MessageId::new(
                    hex_bytes(&e[0][1], Some(32)).map_err(|_| malformed())?,
                )),
            },
            origin: m.clone(),
        })
    }
    async fn wrap_group_recovery(
        &self,
        _: &cgka_traits::group_recovery::GroupRecoveryMessage,
        _: &MemberId,
    ) -> std::result::Result<TransportMessage, PeelerError> {
        Err(malformed())
    }
    async fn wrap_group_message(
        &self,
        p: &EncryptedPayload,
        c: &GroupContextSnapshot,
    ) -> std::result::Result<TransportMessage, PeelerError> {
        self.inner.wrap_group_message(p, c).await
    }
    async fn wrap_group_message_with_metadata(
        &self,
        p: &EncryptedPayload,
        c: &GroupContextSnapshot,
        d: &GroupMessageMetadata,
    ) -> std::result::Result<TransportMessage, PeelerError> {
        self.inner.wrap_group_message_with_metadata(p, c, d).await
    }
    async fn wrap_welcome(
        &self,
        _: &EncryptedPayload,
        _: &MemberId,
    ) -> std::result::Result<TransportMessage, PeelerError> {
        Err(malformed())
    }
    async fn wrap_welcome_with_metadata(
        &self,
        p: &EncryptedPayload,
        r: &MemberId,
        d: &WelcomeMetadata,
    ) -> std::result::Result<TransportMessage, PeelerError> {
        let now = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut relays = vec!["relays".to_string()];
        relays.extend(d.relays.iter().map(|r| r.0.clone()));
        let u = unsigned(
            &self.identity,
            444,
            now,
            vec![
                vec!["e".into(), hex::encode(d.key_package_event_id.as_slice())],
                relays,
            ],
            B64.encode(&p.ciphertext),
        )
        .map_err(|_| malformed())?;
        rumor_message(&u, &u.id, r).map_err(|_| malformed())
    }
}

pub fn rumor_message(
    r: &UnsignedEvent,
    id: &str,
    recipient: &MemberId,
) -> Result<TransportMessage> {
    Ok(TransportMessage {
        id: MessageId::new(hex_bytes(id, Some(32))?),
        payload: serde_json::to_vec(r).map_err(|_| Error::bad())?,
        timestamp: Timestamp(r.created_at),
        causal_deps: vec![],
        source: TransportSource("nostr".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: recipient.clone(),
        },
    })
}
pub fn verified_message(event: &Value) -> Result<TransportMessage> {
    let event: transport_nostr_peeler::NostrTransportEvent =
        serde_json::from_value(event.clone()).map_err(|_| Error::bad())?;
    event.to_verified_nostr_event().map_err(|_| Error::bad())?;
    event.to_transport_message().map_err(|_| Error::bad())
}
pub fn event_value(m: &TransportMessage) -> Result<Value> {
    serde_json::from_slice(&m.payload).map_err(|_| Error::internal())
}
pub fn gid(s: &str) -> Result<GroupId> {
    Ok(GroupId::new(hex_bytes(s, None)?))
}

impl EngineHandle {
    pub fn e(&self) -> Result<&Engine<SqliteAccountStorage>> {
        self.engine
            .as_ref()
            .ok_or_else(|| Error::named("not_ready"))
    }
    pub fn em(&mut self) -> Result<&mut Engine<SqliteAccountStorage>> {
        self.engine
            .as_mut()
            .ok_or_else(|| Error::named("not_ready"))
    }
    pub fn room_views(&self) -> Result<Vec<crate::boundary::RoomView>> {
        self.store
            .storage
            .list_groups()
            .map_err(|_| Error::internal())?
            .iter()
            .map(|id| self.room_view(id))
            .collect()
    }
    pub fn room_view(&self, id: &GroupId) -> Result<crate::boundary::RoomView> {
        let engine = self.e()?;
        let group = self
            .store
            .storage
            .get_group(id)
            .map_err(|_| Error::named("unknown_room"))?;
        let routing = engine
            .app_component(id, NOSTR_ROUTING_COMPONENT_ID)
            .map_err(engine_error)?
            .ok_or_else(Error::internal)?;
        let routing = decode_nostr_routing_v1(&routing).map_err(|_| Error::internal())?;
        let lifecycle = if group.disbanded.is_some() {
            "disbanded"
        } else if group.removed {
            "removed"
        } else if group.unrecoverable {
            "unrecoverable"
        } else {
            match engine.epoch_state(id) {
                Some(cgka_traits::EpochState::Stable { .. }) => "stable",
                Some(cgka_traits::EpochState::PendingPublish { .. }) => "pending_publish",
                _ => "converging",
            }
        };
        Ok(crate::boundary::RoomView {
            room_id: hex::encode(id.as_slice()),
            nostr_group_id: hex::encode(routing.nostr_group_id),
            epoch: engine.epoch(id).map_err(engine_error)?.0,
            members: engine
                .members(id)
                .map_err(engine_error)?
                .iter()
                .map(|m| hex::encode(m.id.as_slice()))
                .collect(),
            admins: engine
                .admin_pubkeys(id)
                .map_err(engine_error)?
                .iter()
                .map(hex::encode)
                .collect(),
            lifecycle: lifecycle.into(),
            queued_intents: engine
                .has_queued_outbound_intents(id)
                .map_err(engine_error)?,
            name: group.name,
            description: group.description,
            relays: routing.relays,
        })
    }
    pub fn create(
        &mut self,
        name: String,
        description: String,
        members: Vec<KeyPackage>,
        relays: Vec<String>,
    ) -> Result<(GroupId, SendResult)> {
        let routing = NostrRoutingV1::new(rand::random(), relays).map_err(|_| Error::bad())?;
        let request = CreateGroupRequest {
            name,
            description,
            members,
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: encode_nostr_routing_v1(&routing).map_err(|_| Error::bad())?,
            }],
            initial_admins: vec![],
        };
        futures::executor::block_on(self.em()?.create_group(request)).map_err(engine_error)
    }
    pub fn forget(&mut self, id: &GroupId) -> Result<()> {
        self.em()?.forget_group_local(id).map_err(engine_error)?;
        Ok(())
    }
    pub fn persist_fanout(&self, f: &cgka_traits::OutboundFanout) -> Result<()> {
        self.e()?.put_outbound_fanout(f).map_err(engine_error)
    }
    pub fn remove_fanout(&self, id: &MessageId) -> Result<()> {
        self.e()?.delete_outbound_fanout(id).map_err(engine_error)
    }
    pub fn resolve_fanout(
        &mut self,
        f: &mut cgka_traits::OutboundFanout,
        accepted: bool,
    ) -> Result<()> {
        if accepted {
            for attempt in 0..4 {
                match futures::executor::block_on(
                    self.em()?
                        .confirm_published_fanout(f.pending_ref().ok_or_else(Error::internal)?, f),
                ) {
                    Ok(_) => return Ok(()),
                    Err(e) if e.is_transient() && attempt < 3 => (),
                    Err(e) => return Err(engine_error(e)),
                }
            }
        } else {
            futures::executor::block_on(
                self.em()?
                    .publish_failed_fanout(f.pending_ref().ok_or_else(Error::internal)?, f),
            )
            .map_err(engine_error)?;
        }
        Ok(())
    }
    pub fn preview(&self, message: TransportMessage) -> Result<Value> {
        enum Probe {
            Value(Value),
            Error(Error),
        }
        impl From<cgka_traits::storage::StorageError> for Probe {
            fn from(_: cgka_traits::storage::StorageError) -> Self {
                Self::Error(Error::internal())
            }
        }
        let result:std::result::Result<(),Probe>=self.store.storage.with_transaction(|_|{
   let mut probe=EngineBuilder::new(self.store.storage.clone()).identity(self.identity.clone()).supported_app_components({let mut c=cgka_traits::app_components::default_group_components();c.insert(NOSTR_ROUTING_COMPONENT_ID);c}).account_identity_proof_signer(Arc::new(ProofSigner(Arc::default()))).peeler(Box::new(BoundaryPeeler {inner:NostrMlsPeeler::new(),identity:hex::encode(&self.identity)})).build().map_err(|e|Probe::Error(engine_error(e)))?;
   let id=futures::executor::block_on(probe.join_welcome(message)).map_err(|e|Probe::Error(engine_error(e)))?;
   let group=self.store.storage.get_group(&id).map_err(Probe::from)?;
   let routing=probe.app_component(&id,NOSTR_ROUTING_COMPONENT_ID).map_err(|e|Probe::Error(engine_error(e)))?.ok_or_else(||Probe::Error(Error::bad()))?;
   let routing=decode_nostr_routing_v1(&routing).map_err(|_|Probe::Error(Error::bad()))?;
   Err(Probe::Value(serde_json::json!({"room_id":hex::encode(id.as_slice()),"epoch":probe.epoch(&id).map_err(|e|Probe::Error(engine_error(e)))?.0,"name":group.name,"description":group.description,"members":group.members.iter().map(|m|hex::encode(m.id.as_slice())).collect::<Vec<_>>(),"admins":probe.admin_pubkeys(&id).map_err(|e|Probe::Error(engine_error(e)))?.iter().map(hex::encode).collect::<Vec<_>>(),"relays":routing.relays,"components":group.required_capabilities.app_components})))
  });
        match result {
            Err(Probe::Value(v)) => Ok(v),
            Err(Probe::Error(e)) => Err(e),
            Ok(()) => Err(Error::internal()),
        }
    }
}

pub fn key_from_event(event: &Value) -> Result<KeyPackage> {
    let event: crate::Event = serde_json::from_value(event.clone()).map_err(|_| Error::bad())?;
    verify_signature(&event.unsigned, &event.sig)?;
    if event.unsigned.kind != 30443 {
        return Err(Error::bad());
    }
    let mut kp = KeyPackage::with_source_event_id(
        B64.decode(&event.unsigned.content)
            .map_err(|_| Error::bad())?,
        MessageId::new(hex_bytes(&event.unsigned.id, Some(32))?),
    )
    .with_protocol_profile(ProtocolProfile::Current);
    let meta = cgka_engine::key_package::key_package_metadata(&kp).map_err(engine_error)?;
    if meta.credential_identity_hex != event.unsigned.pubkey {
        return Err(Error::named("kp_incompatible"));
    }
    kp.protocol_profile = meta.protocol_profile;
    Ok(kp)
}

pub fn check_unsigned(r: &UnsignedEvent) -> Result<()> {
    let event: nostr::prelude::UnsignedEvent =
        serde_json::from_value(serde_json::json!(r)).map_err(|_| Error::bad())?;
    if event.compute_id().to_hex() != r.id {
        return Err(Error::bad());
    }
    Ok(())
}
pub fn disposition(outcome: cgka_traits::ingest::IngestOutcome) -> (String, Value) {
    use cgka_traits::ingest::IngestOutcome as I;
    fn label<T: serde::Serialize>(v: T) -> String {
        serde_json::to_value(v)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "unknown".into())
    }
    let value = match outcome {
        I::Processed => "processed".into(),
        I::GroupRecovery { .. } => "unsupported:group_recovery".into(),
        I::Buffered { .. } => "buffered".into(),
        I::Ignored { category } => {
            let name = label(category);
            if name == "duplicate" || name == "own_echo" {
                "duplicate".into()
            } else {
                format!("ignored:{name}")
            }
        }
        I::TransportDeferred { lineage, .. } => {
            return ("deferred".into(), serde_json::json!(lineage));
        }
        I::ResourceRefused { resource, .. } => format!("resource_refused:{}", label(resource)),
        I::LocalState { state } => format!("local:{}", label(state)),
        I::Stale { reason } => format!("stale:{}", label(reason)),
        I::Rejected { category } => format!("rejected:{}", label(category)),
    };
    (value, Value::Null)
}

pub struct ClockGuard {
    #[cfg(target_arch = "wasm32")]
    date: wasm_bindgen::JsValue,
    #[cfg(target_arch = "wasm32")]
    previous: wasm_bindgen::JsValue,
    #[cfg(target_arch = "wasm32")]
    _replacement: wasm_bindgen::closure::Closure<dyn FnMut() -> f64>,
}
pub fn pin_clock(ms: u64) -> Result<ClockGuard> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = ms;
        Ok(ClockGuard {})
    }
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::{JsValue, closure::Closure};
        let date = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("Date"))
            .map_err(|_| Error::internal())?;
        let previous = js_sys::Reflect::get(&date, &JsValue::from_str("now"))
            .map_err(|_| Error::internal())?;
        let replacement = Closure::wrap(Box::new(move || ms as f64) as Box<dyn FnMut() -> f64>);
        if !js_sys::Reflect::set(&date, &JsValue::from_str("now"), replacement.as_ref())
            .map_err(|_| Error::internal())?
        {
            return Err(Error::internal());
        }
        Ok(ClockGuard {
            date,
            previous,
            _replacement: replacement,
        })
    }
}
impl Drop for ClockGuard {
    fn drop(&mut self) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = js_sys::Reflect::set(
                &self.date,
                &wasm_bindgen::JsValue::from_str("now"),
                &self.previous,
            );
        }
    }
}

impl EngineHandle {
    pub fn recall_queued(&mut self, room: &GroupId, keys: &[String]) -> Result<Vec<String>> {
        use cgka_traits::storage::OutboundIntentStorage;
        let mut dropped = vec![];
        for row in self
            .store
            .storage
            .list_queued_outbound_intents(room)
            .map_err(|_| Error::internal())?
        {
            if let cgka_traits::engine::SendIntent::AppMessage { payload, .. } = row.intent {
                if let Ok(event) = cgka_traits::app_event::MarmotAppEvent::decode(&payload) {
                    if keys.contains(&event.id) {
                        self.store
                            .storage
                            .delete_queued_outbound_intent(&row.id)
                            .map_err(|_| Error::internal())?;
                        dropped.push(event.id);
                    }
                }
            }
        }
        Ok(dropped)
    }
}
pub fn kp_report(event: &Value, expected: &str, now_ms: u64) -> Result<Value> {
    let kp = match key_from_event(event) {
        Ok(kp) => kp,
        Err(e) if matches!(e.code, "kp_expired" | "kp_incompatible") => {
            return Ok(
                serde_json::json!({"ok":false,"reasons":[e.code],"key_package_ref":null,"not_after":null,"last_resort":false,"components":[]}),
            );
        }
        Err(e) => return Err(e),
    };
    let m = cgka_engine::key_package::key_package_metadata(&kp).map_err(engine_error)?;
    let expired = m.not_after < now_ms / 1000 || m.not_before > now_ms / 1000;
    let valid = m.credential_identity_hex == expected && !expired;
    Ok(
        serde_json::json!({"ok":valid,"reasons":if valid{vec![]}else if expired{vec!["kp_expired"]}else{vec!["kp_incompatible"]},"key_package_ref":m.key_package_ref_hex,"not_after":m.not_after,"last_resort":m.last_resort,"components":m.app_components}),
    )
}
pub fn kp_expiry(kp: &KeyPackage) -> Result<u64> {
    Ok(cgka_engine::key_package::key_package_metadata(kp)
        .map_err(engine_error)?
        .not_after)
}

#[derive(Default)]
struct CallClock(std::sync::atomic::AtomicU64);
impl cgka_traits::maintenance::WallClock for CallClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.load(std::sync::atomic::Ordering::Relaxed) / 1000)
    }
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}
impl cgka_engine::convergence_clock::ConvergenceClock for CallClock {
    fn now(&self) -> cgka_engine::convergence_clock::ConvergenceTime {
        let ms = self.0.load(std::sync::atomic::Ordering::Relaxed);
        cgka_engine::convergence_clock::ConvergenceTime {
            wall_ms: ms,
            monotonic_ms: ms,
        }
    }
}
struct CallRandom;
impl cgka_traits::maintenance::MaintenanceRandom for CallRandom {
    fn next_u64(&self) -> u64 {
        rand::random()
    }
}
impl EngineHandle {
    pub fn set_time(&self, ms: u64) {
        self.clock.0.store(ms, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn due(&mut self, id: &GroupId) -> Result<Option<u64>> {
        CgkaEngine::prepare_convergence_cutoff_delay_ms(self.em()?, id).map_err(engine_error)
    }
    pub fn queued(&self, id: &GroupId) -> Result<bool> {
        self.e()?
            .has_queued_outbound_intents(id)
            .map_err(engine_error)
    }
    pub fn inputs_only(&mut self, id: &GroupId) -> Result<bool> {
        futures::executor::block_on(self.em()?.advance_convergence_inputs(id)).map_err(engine_error)
    }
    #[cfg(feature = "conformance")]
    pub fn snapshot(&self, id: &GroupId) -> Result<Value> {
        serde_json::to_value(
            self.e()?
                .conformance_group_snapshot(id)
                .map_err(engine_error)?,
        )
        .map_err(|_| Error::internal())
    }
}

impl EngineHandle {
    pub fn pending_room(
        &self,
        pending: cgka_traits::engine_state::PendingStateRef,
    ) -> Result<GroupId> {
        self.e()?.pending_group_id(pending).map_err(engine_error)
    }
    pub fn room_for_message(&self, message: &TransportMessage) -> Result<GroupId> {
        let TransportEnvelope::GroupMessage { transport_group_id } = &message.envelope else {
            return Err(Error::bad());
        };
        self.room_views()?
            .into_iter()
            .find(|v| {
                hex_bytes(&v.nostr_group_id, Some(32)).ok().as_ref() == Some(transport_group_id)
            })
            .map(|v| gid(&v.room_id))
            .ok_or_else(|| Error::named("unknown_room"))?
    }
}

#[cfg(test)]
mod conflict_tests {
    use super::*;
    use crate::Facade;
    use serde_json::json;
    fn ok(f: &mut Facade, n: &str, v: Value) -> Value {
        let r: Value = serde_json::from_str(&f.call(n, &v.to_string())).unwrap();
        assert_eq!(r["ok"], true, "{n}: {r}");
        r["value"].clone()
    }
    fn sign(f: &mut Facade, k: &nostr::prelude::Keys, r: &Value) -> Value {
        use nostr::prelude::*;
        let u: nostr::prelude::UnsignedEvent =
            serde_json::from_value(r["unsigned"].clone()).unwrap();
        let result = if r["purpose"] == "welcome_wrap" {
            let p = PublicKey::from_hex(r["recipient"].as_str().unwrap()).unwrap();
            json!({"request_id":r["request_id"],"wrap":nostr::nips::nip59::GiftWrapBuilder::new(p,u).finalize(k).unwrap()})
        } else {
            json!({"request_id":r["request_id"],"sig":u.finalize(k).unwrap().sig.to_string()})
        };
        ok(f, "sign_complete", json!({"results":[result]}))
    }
    fn ready() -> (Facade, nostr::prelude::Keys) {
        let k = nostr::prelude::Keys::generate();
        let mut f = Facade::new();
        let now = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let v = ok(
            &mut f,
            "open",
            json!({"state":null,"now_ms":now,"identity_pubkey":k.public_key().to_hex()}),
        );
        sign(&mut f, &k, &v["sign_requests"][0]);
        (f, k)
    }
    fn kp(f: &mut Facade, k: &nostr::prelude::Keys) -> Value {
        let at = f.now_ms / 1000;
        let v = ok(
            f,
            "key_package_publish",
            json!({"slot_d":"ab".repeat(32),"targets":["wss://relay.example"],"created_at":at}),
        );
        sign(f, k, &v["sign_requests"][0])["obligations"][0]["event"].clone()
    }
    #[test]
    fn oversized_unreachable_commit_is_delayed_without_exposure() {
        use nostr::prelude::*;
        let (mut f, _) = ready();
        let at = f.now_ms;
        let room=ok(&mut f,"room_create",serde_json::json!({"members_kp_events":[],"name":"size hold","description":"","relays":["wss://relay.example"],"inbox_targets":{},"created_at":at/1000}))["room_id"].clone();
        ok(
            &mut f,
            "room_self_update",
            serde_json::json!({"room_id":room}),
        );
        let original = f.state.fanouts.remove(0);
        f.h().unwrap().remove_fanout(original.message_id()).unwrap();
        let group = gid(room.as_str().unwrap()).unwrap();
        let route = f.h().unwrap().room_view(&group).unwrap().nostr_group_id;
        let frame = EventBuilder::new(Kind::Custom(445), B64.encode(vec![0u8; 70000]))
            .tags([Tag::custom("h", [route])])
            .finalize(&Keys::generate())
            .unwrap();
        let message = verified_message(&serde_json::json!(frame)).unwrap();
        let large = f
            .stage_group(message, &group, original.pending_ref(), vec![], None)
            .unwrap();
        let held = ok(
            &mut f,
            "attempts_begin",
            serde_json::json!({"obligation_id":large.id,"target_indexes":[0],"limits":[{"index":0,"max_event_bytes":null,"reachable":false}],"now_ms":at}),
        );
        assert_eq!(held["persist_required"], false);
        assert_eq!(held["targets"][0]["held"], true);
        let obligations = ok(&mut f, "obligations", serde_json::json!({}));
        assert_eq!(
            obligations[0]["targets"][0]["status"],
            "retryable_unavailable"
        );
        assert_eq!(obligations[0]["targets"][0]["due_in_ms"], 5000);
        assert_eq!(obligations[0]["possible_exposure"], false);
    }
    #[test]
    fn fi_14_superseded_intent_outcome() {
        let (mut a, mut ka) = ready();
        let (mut b, mut kb) = ready();
        if ka.public_key().to_hex() < kb.public_key().to_hex() {
            std::mem::swap(&mut a, &mut b);
            std::mem::swap(&mut ka, &mut kb);
        }
        let bkp = key_from_event(&kp(&mut b, &kb)).unwrap();
        let routing =
            NostrRoutingV1::new(rand::random(), vec!["wss://relay.example".into()]).unwrap();
        let (group, result) =
            futures::executor::block_on(a.hm().unwrap().em().unwrap().create_group(
                CreateGroupRequest {
                    name: "conflict".into(),
                    description: String::new(),
                    members: vec![bkp],
                    required_features: vec![],
                    app_components: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: encode_nostr_routing_v1(&routing).unwrap(),
                    }],
                    initial_admins: vec![MemberId::new(kb.public_key().to_bytes().to_vec())],
                },
            ))
            .unwrap();
        let inbox = std::collections::BTreeMap::from([(
            kb.public_key().to_hex(),
            vec!["wss://relay.example".into()],
        )]);
        let v = a.stage_result(result, &group, &inbox).unwrap();
        let signed = sign(&mut a, &ka, &v["sign_requests"][0]);
        ok(
            &mut b,
            "welcome_join",
            json!({"wrap_id":signed["obligations"][0]["event"]["id"],"rumor":v["sign_requests"][0]["unsigned"],"seal_pubkey":ka.public_key().to_hex()}),
        );
        let (mut c, kc) = ready();
        let (mut d, kd) = ready();
        let ckp = kp(&mut c, &kc);
        let dkp = kp(&mut d, &kd);
        let room = hex::encode(group.as_slice());
        let va = ok(
            &mut a,
            "room_invite",
            json!({"room_id":room,"kp_events":[ckp],"inbox_targets":{kc.public_key().to_hex():["wss://relay.example"]}}),
        );
        let vb = ok(
            &mut b,
            "room_invite",
            json!({"room_id":room,"kp_events":[dkp],"inbox_targets":{kd.public_key().to_hex():["wss://relay.example"]}}),
        );
        let wa = sign(&mut a, &ka, &va["sign_requests"][0]);
        sign(&mut b, &kb, &vb["sign_requests"][0]);
        assert_eq!(
            wa["obligations"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|o| o["kind"] == "welcome")
                .count(),
            1
        );
        let at = a.now_ms.max(b.now_ms);
        for (f, v) in [(&mut a, &va), (&mut b, &vb)] {
            let id = &v["obligations"][0]["id"];
            ok(
                f,
                "attempts_begin",
                json!({"obligation_id":id,"target_indexes":[0],"now_ms":at}),
            );
            ok(
                f,
                "attempt_report",
                json!({"obligation_id":id,"target_index":0,"outcome":{"result":"accepted"},"now_ms":at}),
            );
        }
        ok(
            &mut a,
            "ingest",
            json!({"event":vb["obligations"][0]["event"]}),
        );
        ok(
            &mut b,
            "ingest",
            json!({"event":va["obligations"][0]["event"]}),
        );
        let fork_state = ok(&mut a, "export_state", json!({}));
        let mut found = false;
        for step in 1..=8 {
            let v = ok(
                &mut a,
                "advance",
                json!({"room_id":room,"now_ms":at+step*10000}),
            );
            found |= v["effects"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["result"] == "superseded" && e["intent"] == "reinvite_required");
            ok(
                &mut b,
                "advance",
                json!({"room_id":room,"now_ms":at+step*10000}),
            );
        }
        assert!(
            found,
            "losing invite must carry MDK's reinvite_required outcome"
        );
        let raw_origin = va["sign_requests"][0]["request_id"].as_str().unwrap();
        let wrap_id = a
            .state
            .welcome_origins
            .iter()
            .find(|(_, origin)| origin.as_str() == raw_origin)
            .unwrap()
            .0
            .clone();
        assert!(
            ok(&mut a, "obligations", json!({}))
                .as_array()
                .unwrap()
                .iter()
                .all(|o| o["id"] != wrap_id)
        );
        let rejected: Value = serde_json::from_str(&a.call(
            "attempts_begin",
            &json!({"obligation_id":wrap_id,"target_indexes":[0],"now_ms":at+90000}).to_string(),
        ))
        .unwrap();
        assert_eq!(rejected["code"], "bad_input");
        let mut interrupted = Facade::new();
        ok(
            &mut interrupted,
            "open",
            json!({"state":fork_state,"now_ms":at,"identity_pubkey":ka.public_key().to_hex()}),
        );
        for step in 1..=8 {
            interrupted.now_ms = at + step * 10000;
            interrupted.h().unwrap().set_time(interrupted.now_ms);
            futures::executor::block_on(
                interrupted
                    .hm()
                    .unwrap()
                    .em()
                    .unwrap()
                    .advance_convergence(&group),
            )
            .unwrap();
        }
        let state = ok(&mut interrupted, "export_state", json!({}));
        drop(interrupted);
        let mut recovered = Facade::new();
        let opened = ok(
            &mut recovered,
            "open",
            json!({"state":state,"now_ms":at+90000,"identity_pubkey":ka.public_key().to_hex()}),
        );
        assert!(
            opened["effects"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["result"] == "superseded" && e["intent"] == "reinvite_required")
        );
    }
}

impl EngineHandle {
    pub fn superseded_reports(&mut self) -> Result<Vec<Value>> {
        self.em()?.reissue_superseded_own_commits_from_state().map_err(engine_error)?.into_iter().map(|r|Ok(serde_json::json!({"id":format!("pending_resolved:{}",hex::encode(r.commit_id.as_slice())),"type":"pending_resolved","room_id":hex::encode(r.group_id.as_slice()),"obligation_id":hex::encode(r.commit_id.as_slice()),"result":"superseded","intent":r.outcome.as_str()}))).collect()
    }
    pub fn welcome_state(&self, id: &str, now_ms: u64) -> Result<&'static str> {
        use cgka_engine::engine::OutboundWelcomeStatus;
        Ok(
            match self
                .e()?
                .outbound_welcome_status(
                    &MessageId::new(hex_bytes(id, Some(32))?),
                    Timestamp(now_ms / 1000),
                )
                .map_err(engine_error)?
            {
                OutboundWelcomeStatus::Owed { .. } => "owed",
                OutboundWelcomeStatus::Waiting => "waiting",
                OutboundWelcomeStatus::Settled => "settled",
            },
        )
    }
    pub fn quarantines(&self) -> Vec<String> {
        self.engine
            .as_ref()
            .map(|e| {
                e.quarantined_groups()
                    .iter()
                    .map(|(g, _)| hex::encode(g.as_slice()))
                    .collect()
            })
            .unwrap_or_default()
    }
    pub fn rearm(&mut self, id: &GroupId) -> Result<()> {
        self.em()?
            .retry_failed_convergence_pass(id)
            .map_err(|_| Error::internal())?;
        Ok(())
    }
    pub fn queue_ref(&self, id: &MessageId) -> Option<(GroupId, MessageId)> {
        self.engine
            .as_ref()?
            .regenerated_queued_intent_for_message(id)
    }
    pub fn finish_queue(
        &mut self,
        group: &GroupId,
        intent: &MessageId,
        terminal: bool,
    ) -> Result<()> {
        if !terminal || self.em()?.confirm_queued_outbound_intent(intent).is_err() {
            self.em()?.retry_queued_outbound_intent(group, intent);
        }
        Ok(())
    }
}

impl EngineHandle {
    pub fn erase_app(&self, id: &MessageId) -> Result<()> {
        use cgka_traits::storage::MessageStorage;
        self.store
            .storage
            .delete_message(id)
            .map_err(|_| Error::internal())
    }
}

impl EngineHandle {
    pub fn complete_welcome(&self, id: &str) -> Result<()> {
        self.e()?
            .mark_sent_welcome_delivered(&MessageId::new(hex_bytes(id, Some(32))?))
            .map_err(engine_error)
    }
}

impl EngineHandle {
    pub fn restore_fanouts(&self) -> Result<Vec<cgka_traits::OutboundFanout>> {
        self.e()?.outbound_fanouts().map_err(engine_error)
    }
}
