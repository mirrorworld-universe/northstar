//! Strict signing of independently committed ER requests; no arbitrary-alpha endpoint.
use {
    crate::crypto::VrfResult,
    anyhow::{Context, Result, ensure},
    northstar_vrf_protocol::{Hash32, hash},
    serde::{Deserialize, Serialize},
    solana_pubkey::Pubkey,
};
pub fn request_identity(
    genesis: &Hash32,
    context: &Hash32,
    coordinator: &Hash32,
    request: &Hash32,
) -> String {
    hex::encode(hash(&[
        b"northstar-vrf-signing-admission-v1",
        genesis,
        context,
        coordinator,
        request,
    ]))
}
/// Admission identity for a request read directly from L1. Unlike the ER identity, it
/// includes alpha: a reused request PDA is a new generation with a new slot-hash-bound alpha.
pub fn l1_request_identity(
    genesis: &Hash32,
    coordinator: &Hash32,
    request: &Hash32,
    alpha: &Hash32,
) -> String {
    hex::encode(hash(&[
        b"northstar-vrf-l1-signing-admission-v1",
        genesis,
        coordinator,
        request,
        alpha,
    ]))
}
/// The commitment at which the L1 signer reads request accounts.
pub const L1_SIGNING_COMMITMENT: &str = "confirmed";
/// `POST /v1/sign-l1` body: a request address, never caller-supplied alpha or account data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L1SignRequest {
    pub version: u8,
    #[serde(with = "crate::serde_keys::single")]
    pub request: Pubkey,
    /// The signer's L1 view must include this slot before it reads the request.
    pub min_context_slot: u64,
}
pub(crate) fn loopback_url(url: &reqwest::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignResponse {
    pub version: u8,
    pub policy_sha256: String,
    pub request_id: String,
    pub public_key: String,
    pub alpha_hex: String,
    pub proof_hex: String,
    pub output_hex: String,
    pub checkpoint: String,
    pub checkpoint_er_slot: u64,
    pub state_root_hex: String,
    pub finalized_l1_slot: u64,
}
fn decode_result(proof_hex: &str, output_hex: &str) -> Result<VrfResult> {
    let proof = hex::decode(proof_hex)?
        .try_into()
        .ok()
        .context("invalid remote proof length")?;
    let output = hex::decode(output_hex)?
        .try_into()
        .ok()
        .context("invalid remote output length")?;
    ensure!(
        hex::encode(proof) == proof_hex && hex::encode(output) == output_hex,
        "noncanonical remote proof encoding"
    );
    Ok(VrfResult { proof, output })
}
impl SignResponse {
    pub fn result(&self) -> Result<VrfResult> {
        decode_result(&self.proof_hex, &self.output_hex)
    }
}
/// Version-2 response for a request the signer read directly from L1.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L1SignResponse {
    pub version: u8,
    pub policy_sha256: String,
    pub request_id: String,
    pub public_key: String,
    pub request: String,
    pub alpha_hex: String,
    pub proof_hex: String,
    pub output_hex: String,
    pub observed_l1_slot: u64,
    pub commitment: String,
}
impl L1SignResponse {
    pub fn result(&self) -> Result<VrfResult> {
        decode_result(&self.proof_hex, &self.output_hex)
    }
}
