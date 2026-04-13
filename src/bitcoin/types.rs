//! Canonical trace-rich signature record types for Bitcoin scanning.

use crate::signature::SignatureInput;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureRecord {
    pub r: String,
    pub s: String,
    pub z: String,
    #[serde(default)]
    pub pubkey: Option<String>,
    #[serde(default)]
    pub timestamp: Option<u64>,
    #[serde(default)]
    pub kp: Option<String>,
    #[serde(default)]
    pub txid: Option<String>,
    #[serde(default)]
    pub vin: Option<usize>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub script_type: Option<String>,
    #[serde(default)]
    pub sighash_type: Option<u32>,
    #[serde(default)]
    pub confirmed: Option<bool>,
    #[serde(default)]
    pub block_height: Option<u64>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub source_index: Option<usize>,
    #[serde(default)]
    pub provider: Option<String>,
}

impl From<SignatureRecord> for SignatureInput {
    fn from(value: SignatureRecord) -> Self {
        SignatureInput {
            r: value.r,
            s: value.s,
            z: value.z,
            pubkey: value.pubkey,
            timestamp: value.timestamp,
            kp: value.kp,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanSummary {
    pub target: String,
    pub records_total: usize,
    pub provider_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrevoutMetadata {
    #[serde(default)]
    pub scriptpubkey: Option<String>,
    #[serde(default)]
    pub value: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawTxScanRequest {
    pub rawtx: String,
    #[serde(default)]
    pub txid: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub timestamp: Option<u64>,
    #[serde(default)]
    pub block_height: Option<u64>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub prevouts: Vec<PrevoutMetadata>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_record_converts_to_signature_input() {
        let record = SignatureRecord {
            r: "123".to_string(),
            s: "456".to_string(),
            z: "789".to_string(),
            pubkey: Some("02abcdef".to_string()),
            timestamp: Some(1_712_345_678),
            kp: None,
            txid: Some("abcd".to_string()),
            vin: Some(0),
            address: Some("1BridgeExample1111111111111111111114oLvT2".to_string()),
            script_type: Some("p2pkh".to_string()),
            sighash_type: Some(1),
            confirmed: Some(true),
            block_height: Some(840_000),
            mode: Some("legacy".to_string()),
            source_index: Some(1),
            provider: Some("json-file".to_string()),
        };

        let input = SignatureInput::from(record);
        assert_eq!(input.r, "123");
        assert_eq!(input.s, "456");
        assert_eq!(input.z, "789");
        assert_eq!(input.pubkey.as_deref(), Some("02abcdef"));
        assert_eq!(input.timestamp, Some(1_712_345_678));
        assert!(input.kp.is_none());
    }
}
