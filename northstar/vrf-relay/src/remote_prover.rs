//! Relay-only proof acquisition. This configuration cannot name a local VRF credential.
use {
    crate::{
        accounts::Request,
        credentials, crypto,
        journal::Record,
        portal,
        request_signer::{
            L1_SIGNING_COMMITMENT, L1SignRequest, L1SignResponse, SignResponse, loopback_url,
        },
        rpc::Account,
        service::{ProvedRequest, RequestProver},
        settings::{Network, Settings},
    },
    anyhow::{Context, Result, ensure},
    base64::{Engine, engine::general_purpose::STANDARD},
    northstar_vrf_protocol::{RequestWitness, hash},
    reqwest::{
        blocking::Client,
        header::{AUTHORIZATION, HeaderMap, HeaderValue},
    },
    serde::{Deserialize, Deserializer, Serialize, Serializer},
    solana_pubkey::Pubkey,
    std::{
        collections::BTreeMap,
        io::Read,
        path::{Path, PathBuf},
        sync::Arc,
        time::{Duration, Instant},
    },
    zeroize::Zeroizing,
};
pub trait CommitmentSource: Send + Sync {
    fn candidates(&self) -> Result<Vec<Pubkey>> {
        Ok(Vec::new())
    }
    fn witness(&self, address: &Pubkey) -> Result<Option<RequestWitness>>;
}
#[derive(Clone)]
pub struct RelayWorkerSettings(Settings);
impl<'de> Deserialize<'de> for RelayWorkerSettings {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let mut fields = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
        if fields.contains_key("vrf_key_file") {
            return Err(serde::de::Error::custom(
                "relay configuration cannot contain a VRF credential",
            ));
        }
        fields.insert(
            "vrf_key_file".into(),
            serde_json::Value::String(String::new()),
        );
        let settings = serde_json::from_value(serde_json::Value::Object(fields))
            .map_err(serde::de::Error::custom)?;
        Ok(Self(settings))
    }
}
impl Serialize for RelayWorkerSettings {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut fields = serde_json::to_value(&self.0).map_err(serde::ser::Error::custom)?;
        fields
            .as_object_mut()
            .ok_or_else(|| serde::ser::Error::custom("invalid worker schema"))?
            .remove("vrf_key_file");
        fields.serialize(serializer)
    }
}
pub const MAX_HISTORICAL_POLICIES: usize = 16;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteSignerConfig {
    pub url: String,
    pub bearer_token_file: PathBuf,
    pub policy_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_policy: Option<RetainedPolicyBinding>,
    /// Only already-journaled receipts may use these policies, never fresh signing responses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub historical_policy_sha256: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedPolicyBinding {
    pub policy_sha256: String,
    pub coordinator_programdata_sha256: String,
}
impl RemoteSignerConfig {
    fn accepts_policy(&self, policy: &str, historical: bool) -> bool {
        policy == self.policy_sha256
            || historical
                && (self
                    .retained_policy
                    .as_ref()
                    .is_some_and(|retained| policy == retained.policy_sha256)
                    || self
                        .historical_policy_sha256
                        .iter()
                        .any(|value| policy == value))
    }
    pub fn validate(&self) -> Result<()> {
        let url = reqwest::Url::parse(&self.url)
            .map_err(|_| anyhow::anyhow!("invalid remote signer URL"))?;
        ensure!(
            (url.scheme() == "https" || (url.scheme() == "http" && loopback_url(&url)))
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == "/",
            "remote signer requires HTTPS or literal loopback HTTP without URL credentials"
        );
        let mut digests = vec![&self.policy_sha256];
        if let Some(retained) = &self.retained_policy {
            ensure!(
                retained.policy_sha256 != self.policy_sha256,
                "retained signer policy must differ"
            );
            digests.extend([
                &retained.policy_sha256,
                &retained.coordinator_programdata_sha256,
            ]);
        }
        ensure!(
            self.historical_policy_sha256.len() <= MAX_HISTORICAL_POLICIES
                && (self.historical_policy_sha256.is_empty() || self.retained_policy.is_some())
                && self
                    .historical_policy_sha256
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == self.historical_policy_sha256.len()
                && self
                    .historical_policy_sha256
                    .iter()
                    .all(|value| value != &self.policy_sha256
                        && self
                            .retained_policy
                            .as_ref()
                            .is_none_or(|retained| value != &retained.policy_sha256)),
            "historical signer policy scope is invalid"
        );
        digests.extend(self.historical_policy_sha256.iter());
        for digest in digests {
            ensure!(
                digest.len() == 64
                    && hex::decode(digest)
                        .is_ok_and(|bytes| bytes != [0; 32] && hex::encode(bytes) == *digest),
                "remote signer policy digest is invalid"
            );
        }
        Ok(())
    }
}
/// Where an embedded relay discovers requests and what its remote signer authenticates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayMode {
    /// Requests live in ER state; the signer requires finalized Portal checkpoint membership.
    #[default]
    Checkpoint,
    /// Requests and callbacks live on L1; the signer reads each request from L1 itself.
    L1,
}
impl RelayMode {
    fn is_checkpoint(&self) -> bool {
        *self == Self::Checkpoint
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaySettings {
    pub version: u8,
    /// Absent in existing checkpoint configurations, so their serialized form is unchanged.
    #[serde(default, skip_serializing_if = "RelayMode::is_checkpoint")]
    pub mode: RelayMode,
    pub worker: RelayWorkerSettings,
    pub signer: RemoteSignerConfig,
}
impl RelaySettings {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = credentials::read_regular(path, 64 * 1024, false)?;
        let mut settings: Self =
            serde_json::from_slice(&bytes).context("invalid relay configuration")?;
        let parent = path.parent().unwrap_or(Path::new("."));
        for value in [
            &mut settings.worker.0.signer_file,
            &mut settings.worker.0.state_dir,
            &mut settings.signer.bearer_token_file,
        ] {
            if value.is_relative() {
                *value = parent.join(&*value);
            }
        }
        settings.validate()?;
        Ok(settings)
    }
    pub fn worker_settings(&self) -> &Settings {
        &self.worker.0
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "unsupported relay configuration version");
        if self.mode == RelayMode::L1 {
            return self.validate_l1();
        }
        ensure!(
            !matches!(self.worker.0.network, Network::DevnetL1) && self.worker.0.ws_url.is_none(),
            "native ER relay cannot adopt the standalone L1 discovery profile"
        );
        ensure!(
            self.worker.0.er_session.is_some() && self.worker.0.er_session_context.is_some(),
            "native ER relay requires a pinned continuity session"
        );
        ensure!(
            self.worker.0.request_addresses.is_empty(),
            "native ER relay discovers only from its accepted lineage"
        );
        ensure!(
            self.worker.0.fulfiller != self.worker.0.vrf_public_key,
            "relay transaction wallet must be distinct from the VRF key"
        );
        self.worker.0.validate()?;
        if let Some(retained) = &self.signer.retained_policy {
            ensure!(
                retained.coordinator_programdata_sha256
                    != self.worker.0.coordinator_programdata_sha256,
                "retained relay policy requires a Coordinator code transition"
            );
        }
        self.signer.validate()
    }
    fn validate_l1(&self) -> Result<()> {
        let worker = &self.worker.0;
        ensure!(
            matches!(worker.network, Network::Local | Network::DevnetL1)
                && worker.ws_url.is_some()
                && worker.er_session.is_none()
                && worker.er_session_context.is_none()
                && worker.l1_rpc_url.is_none(),
            "L1 relay requires own-node L1 subscriptions and no ER session"
        );
        ensure!(
            worker.commitment == L1_SIGNING_COMMITMENT,
            "L1 relay discovers and submits at confirmed commitment"
        );
        ensure!(
            worker.fulfiller != worker.vrf_public_key,
            "relay transaction wallet must be distinct from the VRF key"
        );
        ensure!(
            self.signer.retained_policy.is_none()
                && self.signer.historical_policy_sha256.is_empty(),
            "L1 relay has no retained signer policy handoff"
        );
        worker.validate()?;
        self.signer.validate()
    }
    pub(crate) fn into_parts(self) -> (Settings, RemoteSignerConfig) {
        (self.worker.0, self.signer)
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningReceipt {
    pub witness: RequestWitness,
    pub response: SignResponse,
}
fn signer_client(config: &RemoteSignerConfig) -> Result<Client> {
    let token = credentials::bearer(&config.bearer_token_file)?;
    let mut authorization = Zeroizing::new(b"Bearer ".to_vec());
    authorization.extend_from_slice(&token);
    let mut value = HeaderValue::from_bytes(&authorization)?;
    value.set_sensitive(true);
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, value);
    Ok(Client::builder()
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(25))
        .build()?)
}
pub(crate) struct RemoteProver {
    client: Client,
    config: RemoteSignerConfig,
    public_key: [u8; 32],
    session_context: [u8; 32],
    coordinator: Pubkey,
    source: Arc<dyn CommitmentSource>,
    backpressure_until: Option<Instant>,
    discovery_after: Option<Pubkey>,
    rejected: BTreeMap<[u8; 32], Instant>,
    completed: BTreeMap<[u8; 32], (SigningReceipt, Instant)>,
}
impl RemoteProver {
    pub fn open(
        settings: &Settings,
        config: RemoteSignerConfig,
        source: Arc<dyn CommitmentSource>,
    ) -> Result<Self> {
        config.validate()?;
        let client = signer_client(&config)?;
        Ok(Self {
            client,
            config,
            public_key: settings.vrf_public_key.to_bytes(),
            session_context: portal::parse_context(
                settings
                    .er_session_context
                    .as_deref()
                    .context("relay session context missing")?,
            )?,
            coordinator: settings.coordinator,
            source,
            backpressure_until: None,
            discovery_after: None,
            rejected: BTreeMap::new(),
            completed: BTreeMap::new(),
        })
    }
    fn validate(
        &self,
        receipt: &SigningReceipt,
        address: &Pubkey,
        data: &[u8],
        request: &Request,
        historical: bool,
    ) -> Result<crypto::VrfResult> {
        let witness = &receipt.witness;
        let response = &receipt.response;
        let root = witness
            .opening
            .commitment()
            .context("invalid remote state opening")?;
        ensure!(
            witness.account.address == address.to_bytes()
                && witness.account.owner == self.coordinator.to_bytes()
                && witness.data == data
                && witness.verify(&self.session_context, &root),
            "remote proof witness differs from the observed request"
        );
        ensure!(
            response.version == 1
                && self
                    .config
                    .accepts_policy(&response.policy_sha256, historical)
                && response.public_key == Pubkey::new_from_array(self.public_key).to_string()
                && response.alpha_hex == hex::encode(request.alpha)
                && response.checkpoint_er_slot == witness.er_slot
                && response.state_root_hex == hex::encode(root)
                && response.finalized_l1_slot > 0
                && response
                    .checkpoint
                    .parse::<Pubkey>()
                    .is_ok_and(|key| key != Pubkey::default())
                && response.request_id.len() == 64
                && hex::decode(&response.request_id)
                    .is_ok_and(|bytes| hex::encode(bytes) == response.request_id)
                && witness.er_slot >= request.request_slot
                && witness.er_slot < request.deadline_slot,
            "remote signing receipt binding differs"
        );
        let result = response.result()?;
        crypto::verify_output(&self.public_key, &request.alpha, &result)?;
        Ok(result)
    }
}
impl RequestProver for RemoteProver {
    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
    fn journal_binding(&self, settings: &Settings) -> Result<String> {
        use sha2::{Digest, Sha256};
        let mut bound = settings.clone();
        let policy = if let Some(retained) = &self.config.retained_policy {
            bound.coordinator_programdata_sha256 = retained.coordinator_programdata_sha256.clone();
            &retained.policy_sha256
        } else {
            &self.config.policy_sha256
        };
        let base = bound.binding()?;
        let endpoint = &self.config.url;
        Ok(hex::encode(Sha256::digest(format!(
            "northstar-vrf-relay-journal-v1:{base}:{policy}:{endpoint}"
        ))))
    }
    fn requires_retained_journal(&self) -> bool {
        self.config.retained_policy.is_some()
    }
    fn candidates(&self) -> Option<Result<Vec<Pubkey>>> {
        Some(self.source.candidates().and_then(|mut candidates| {
            ensure!(
                candidates.len() <= northstar_vrf_protocol::MAX_STATE_ACCOUNTS,
                "native candidate list exceeds bounds"
            );
            candidates.sort_unstable();
            if let Some(after) = self.discovery_after {
                let next = candidates
                    .iter()
                    .position(|address| *address > after)
                    .unwrap_or(0);
                candidates.rotate_left(next);
            }
            Ok(candidates)
        }))
    }
    fn validate_receipt(&self, record: &Record) -> Result<()> {
        ensure!(
            record.l1_signing_receipt.is_none(),
            "checkpoint relay cannot adopt a direct-L1 signing receipt"
        );
        let receipt = record
            .signing_receipt
            .as_ref()
            .context("remote journal is missing its commitment receipt")?;
        let data = STANDARD.decode(&record.request_base64)?;
        let request =
            Request::decode(&self.coordinator, &record.address, &self.coordinator, &data)?;
        let result = self.validate(receipt, &record.address, &data, &request, true)?;
        ensure!(
            hex::encode(result.proof) == record.proof_hex
                && hex::encode(result.output) == record.output_hex,
            "remote journal proof differs from its signing receipt"
        );
        Ok(())
    }
    fn prove(
        &mut self,
        address: &Pubkey,
        account: &Account,
        request: &Request,
    ) -> Result<Option<ProvedRequest>> {
        let Some(witness) = self.source.witness(address)? else {
            return Ok(None);
        };
        ensure!(
            witness.account.address == address.to_bytes()
                && witness.account.owner == account.owner.to_bytes()
                && witness.data == account.data
                && !account.executable,
            "checkpoint witness differs from current request"
        );
        let root = witness
            .opening
            .commitment()
            .context("invalid request opening")?;
        ensure!(
            witness.verify(&self.session_context, &root),
            "current request witness membership differs"
        );
        if witness.er_slot < request.request_slot || witness.er_slot >= request.deadline_slot {
            return Ok(None);
        }
        let input = hash(&[
            b"relay-completed-proof-cache-v1",
            address.as_ref(),
            &account.data,
        ]);
        if let Some((receipt, used)) = self.completed.get_mut(&input) {
            *used = Instant::now();
            let receipt = receipt.clone();
            let result = self.validate(&receipt, address, &account.data, request, false)?;
            return Ok(Some(ProvedRequest {
                result,
                receipt: Some(receipt),
                l1_receipt: None,
            }));
        }
        if self
            .backpressure_until
            .is_some_and(|until| Instant::now() < until)
        {
            return Ok(None);
        }
        let fingerprint = hash(&[
            address.as_ref(),
            &account.data,
            &witness.er_slot.to_le_bytes(),
            &root,
        ]);
        let now = Instant::now();
        self.rejected
            .retain(|_, rejected| now.duration_since(*rejected) < Duration::from_secs(60));
        if self.rejected.contains_key(&fingerprint) {
            return Ok(None);
        }
        let response = match self
            .client
            .post(format!("{}/v1/sign", self.config.url.trim_end_matches('/')))
            .json(&witness)
            .send()
        {
            Ok(response) => response,
            Err(_) => {
                self.backpressure_until = Some(Instant::now() + Duration::from_secs(1));
                return Ok(None);
            }
        };
        if matches!(response.status().as_u16(), 409 | 429 | 503) {
            let seconds = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(1)
                .clamp(1, 30);
            self.backpressure_until = Some(Instant::now() + Duration::from_secs(seconds));
            return Ok(None);
        }
        if response.status() == reqwest::StatusCode::UNPROCESSABLE_ENTITY {
            self.discovery_after = Some(*address);
            if self.rejected.len() >= 1024
                && let Some(oldest) = self
                    .rejected
                    .iter()
                    .min_by_key(|(_, instant)| **instant)
                    .map(|(key, _)| *key)
            {
                self.rejected.remove(&oldest);
            }
            self.rejected.insert(fingerprint, Instant::now());
            eprintln!(
                "{}",
                serde_json::json!({ "event" : "remote_request_rejected", "request"
                : address.to_string() })
            );
            return Ok(None);
        }
        ensure!(
            response.status().is_success(),
            "remote signing request was not qualified"
        );
        let mut bytes = Vec::new();
        response.take(32 * 1024 + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= 32 * 1024,
            "remote signing response exceeds bounds"
        );
        let response: SignResponse =
            serde_json::from_slice(&bytes).context("invalid remote signing response")?;
        let receipt = SigningReceipt { witness, response };
        let result = self.validate(&receipt, address, &account.data, request, false)?;
        self.discovery_after = Some(*address);
        if self.completed.len() >= northstar_vrf_protocol::MAX_STATE_ACCOUNTS
            && let Some(oldest) = self
                .completed
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| *key)
        {
            self.completed.remove(&oldest);
        }
        self.completed
            .insert(input, (receipt.clone(), Instant::now()));
        Ok(Some(ProvedRequest {
            result,
            receipt: Some(receipt),
            l1_receipt: None,
        }))
    }
}
/// Relay-side client of the direct-L1 signer. Requests come from the worker's own-node L1
/// subscriptions; the signer independently rereads each one before proving.
pub(crate) struct RemoteL1Prover {
    client: Client,
    config: RemoteSignerConfig,
    public_key: [u8; 32],
    coordinator: Pubkey,
    backpressure_until: Option<Instant>,
    rejected: BTreeMap<[u8; 32], Instant>,
    completed: BTreeMap<[u8; 32], (L1SignResponse, Instant)>,
}
impl RemoteL1Prover {
    pub fn open(settings: &Settings, config: RemoteSignerConfig) -> Result<Self> {
        config.validate()?;
        ensure!(
            config.retained_policy.is_none() && config.historical_policy_sha256.is_empty(),
            "L1 relay has no retained signer policy handoff"
        );
        Ok(Self {
            client: signer_client(&config)?,
            config,
            public_key: settings.vrf_public_key.to_bytes(),
            coordinator: settings.coordinator,
            backpressure_until: None,
            rejected: BTreeMap::new(),
            completed: BTreeMap::new(),
        })
    }
    fn validate(
        &self,
        response: &L1SignResponse,
        address: &Pubkey,
        request: &Request,
    ) -> Result<crypto::VrfResult> {
        ensure!(
            response.version == 2
                && response.policy_sha256 == self.config.policy_sha256
                && response.public_key == Pubkey::new_from_array(self.public_key).to_string()
                && response.request == address.to_string()
                && response.alpha_hex == hex::encode(request.alpha)
                && response.commitment == L1_SIGNING_COMMITMENT
                && response.observed_l1_slot > request.request_slot
                && response.observed_l1_slot <= request.deadline_slot
                && response.request_id.len() == 64
                && hex::decode(&response.request_id)
                    .is_ok_and(|bytes| hex::encode(bytes) == response.request_id),
            "direct-L1 signing receipt binding differs"
        );
        let result = response.result()?;
        crypto::verify_output(&self.public_key, &request.alpha, &result)?;
        Ok(result)
    }
}
impl RequestProver for RemoteL1Prover {
    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
    fn journal_binding(&self, settings: &Settings) -> Result<String> {
        use sha2::{Digest, Sha256};
        let base = settings.binding()?;
        let policy = &self.config.policy_sha256;
        let endpoint = &self.config.url;
        Ok(hex::encode(Sha256::digest(format!(
            "northstar-vrf-relay-l1-journal-v1:{base}:{policy}:{endpoint}"
        ))))
    }
    fn validate_receipt(&self, record: &Record) -> Result<()> {
        ensure!(
            record.signing_receipt.is_none(),
            "direct-L1 relay cannot adopt a checkpoint signing receipt"
        );
        let response = record
            .l1_signing_receipt
            .as_ref()
            .context("direct-L1 journal is missing its signing receipt")?;
        let data = STANDARD.decode(&record.request_base64)?;
        let request =
            Request::decode(&self.coordinator, &record.address, &self.coordinator, &data)?;
        let result = self.validate(response, &record.address, &request)?;
        ensure!(
            hex::encode(result.proof) == record.proof_hex
                && hex::encode(result.output) == record.output_hex,
            "direct-L1 journal proof differs from its signing receipt"
        );
        Ok(())
    }
    fn prove(
        &mut self,
        address: &Pubkey,
        account: &Account,
        request: &Request,
    ) -> Result<Option<ProvedRequest>> {
        ensure!(
            !account.executable && account.owner == self.coordinator,
            "direct-L1 request account differs"
        );
        let input = hash(&[
            b"relay-l1-completed-proof-cache-v1",
            address.as_ref(),
            &account.data,
        ]);
        let now = Instant::now();
        if let Some((response, used)) = self.completed.get_mut(&input) {
            *used = now;
            let response = response.clone();
            let result = self.validate(&response, address, request)?;
            return Ok(Some(ProvedRequest {
                result,
                receipt: None,
                l1_receipt: Some(response),
            }));
        }
        if self.backpressure_until.is_some_and(|until| now < until) {
            return Ok(None);
        }
        self.rejected
            .retain(|_, rejected| now.duration_since(*rejected) < Duration::from_secs(60));
        if self.rejected.contains_key(&input) {
            return Ok(None);
        }
        let body = L1SignRequest {
            version: 1,
            request: *address,
            min_context_slot: request.request_slot.saturating_add(1),
        };
        let response = match self
            .client
            .post(format!(
                "{}/v1/sign-l1",
                self.config.url.trim_end_matches('/')
            ))
            .json(&body)
            .send()
        {
            Ok(response) => response,
            Err(_) => {
                self.backpressure_until = Some(Instant::now() + Duration::from_secs(1));
                return Ok(None);
            }
        };
        if matches!(response.status().as_u16(), 409 | 429 | 503) {
            let seconds = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(1)
                .clamp(1, 30);
            self.backpressure_until = Some(Instant::now() + Duration::from_secs(seconds));
            return Ok(None);
        }
        if response.status() == reqwest::StatusCode::UNPROCESSABLE_ENTITY {
            if self.rejected.len() >= 1024
                && let Some(oldest) = self
                    .rejected
                    .iter()
                    .min_by_key(|(_, instant)| **instant)
                    .map(|(key, _)| *key)
            {
                self.rejected.remove(&oldest);
            }
            self.rejected.insert(input, Instant::now());
            eprintln!(
                "{}",
                serde_json::json!({ "event" : "remote_l1_request_rejected",
                "request" : address.to_string() })
            );
            return Ok(None);
        }
        ensure!(
            response.status().is_success(),
            "direct-L1 signing request was not qualified"
        );
        let mut bytes = Vec::new();
        response.take(32 * 1024 + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= 32 * 1024,
            "direct-L1 signing response exceeds bounds"
        );
        let response: L1SignResponse =
            serde_json::from_slice(&bytes).context("invalid direct-L1 signing response")?;
        let result = self.validate(&response, address, request)?;
        if self.completed.len() >= northstar_vrf_protocol::MAX_STATE_ACCOUNTS
            && let Some(oldest) = self
                .completed
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| *key)
        {
            self.completed.remove(&oldest);
        }
        self.completed
            .insert(input, (response.clone(), Instant::now()));
        Ok(Some(ProvedRequest {
            result,
            receipt: None,
            l1_receipt: Some(response),
        }))
    }
}
#[cfg(test)]
mod policy_history_tests {
    use super::*;
    #[test]
    fn historical_receipt_policies_never_admit_a_fresh_signing_response() {
        let current = "11".repeat(32);
        let origin = "22".repeat(32);
        let previous = "44".repeat(32);
        let config: RemoteSignerConfig = serde_json::from_value(serde_json::json!(
            { "url" : "http://127.0.0.1:9030", "bearer_token_file" :
            "unused-test-credential", "policy_sha256" : current,
            "retained_policy" : { "policy_sha256" : origin,
            "coordinator_programdata_sha256" : "33".repeat(32) },
            "historical_policy_sha256" : [previous] }
        ))
        .unwrap();
        config.validate().unwrap();
        for historical in [false, true] {
            assert!(config.accepts_policy(&current, historical));
        }
        for policy in [&origin, &previous] {
            assert!(config.accepts_policy(policy, true));
            assert!(!config.accepts_policy(policy, false));
        }
        assert!(!config.accepts_policy(&"55".repeat(32), true));
    }
}
