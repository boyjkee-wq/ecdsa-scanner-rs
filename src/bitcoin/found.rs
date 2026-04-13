//! Persistence for recovered-key findings.

use crate::attack::{RecoveredKey, Vulnerability};
use crate::bitcoin::address::{derive_address_variants, AddressVariants};
use crate::math::scalar_to_decimal_string;
use anyhow::Result;
use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write;

#[derive(Debug, Clone, Serialize)]
pub struct FoundJsonRecord {
    pub target: String,
    pub attack: String,
    pub private_key_decimal: String,
    pub private_key_hex: String,
    pub compressed: String,
    pub uncompressed: String,
    pub nested: String,
    pub bech32: String,
    pub pubkey: Option<String>,
    pub signatures_count: usize,
    pub r_value: String,
}

pub fn append_found_outputs(
    target: &str,
    vuln: &Vulnerability,
    recovered: &RecoveredKey,
) -> Result<AddressVariants> {
    let addresses = derive_address_variants(&recovered.private_key)?;
    append_found_txt(target, recovered, &addresses)?;
    append_found_jsonl(target, vuln, recovered, &addresses)?;
    Ok(addresses)
}

fn append_found_txt(
    target: &str,
    recovered: &RecoveredKey,
    addresses: &AddressVariants,
) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("found.txt")?;
    writeln!(
        file,
        "======================================================================"
    )?;
    writeln!(file, "Address : {}", target)?;
    writeln!(file, "PrivKey : {}", recovered.private_key_hex)?;
    writeln!(file, "Compr.  : {}", addresses.compressed)?;
    writeln!(file, "Uncompr.: {}", addresses.uncompressed)?;
    writeln!(file, "Nested  : {}", addresses.nested)?;
    writeln!(file, "Bech32  : {}", addresses.bech32)?;
    writeln!(
        file,
        "======================================================================"
    )?;
    writeln!(file)?;
    Ok(())
}

fn append_found_jsonl(
    target: &str,
    vuln: &Vulnerability,
    recovered: &RecoveredKey,
    addresses: &AddressVariants,
) -> Result<()> {
    let record = FoundJsonRecord {
        target: target.to_string(),
        attack: vuln.attack_type.clone(),
        private_key_decimal: recovered.private_key_decimal.clone(),
        private_key_hex: recovered.private_key_hex.clone(),
        compressed: addresses.compressed.clone(),
        uncompressed: addresses.uncompressed.clone(),
        nested: addresses.nested.clone(),
        bech32: addresses.bech32.clone(),
        pubkey: recovered
            .pubkey
            .clone()
            .or_else(|| vuln.group.pubkey.clone()),
        signatures_count: vuln.group.signatures.len(),
        r_value: scalar_to_decimal_string(&vuln.group.r),
    };

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("found.jsonl")?;
    serde_json::to_writer(&mut file, &record)?;
    writeln!(file)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attack::RecoveredKey;
    use crate::signature::{Signature, SignatureGroup, SignatureInput};
    use k256::FieldBytes;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scalar_from_u64(value: u64) -> k256::Scalar {
        let mut bytes = FieldBytes::default();
        bytes[24..32].copy_from_slice(&value.to_be_bytes());
        <k256::Scalar as k256::elliptic_curve::ops::Reduce<k256::U256>>::reduce_bytes(&bytes)
    }

    fn make_signature() -> Signature {
        Signature::try_from(SignatureInput {
            r: "7".to_string(),
            s: "9".to_string(),
            z: "11".to_string(),
            pubkey: Some(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_string(),
            ),
            timestamp: None,
            kp: None,
        })
        .unwrap()
    }

    #[test]
    fn test_append_found_outputs_writes_legacy_and_jsonl() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ecdsa-scan-found-{unique}"));
        fs::create_dir_all(&dir).unwrap();
        let old_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();

        let recovered = RecoveredKey {
            private_key: scalar_from_u64(1),
            private_key_decimal: "1".to_string(),
            private_key_hex: "0000000000000000000000000000000000000000000000000000000000000001"
                .to_string(),
            pubkey: Some(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_string(),
            ),
        };
        let vuln = Vulnerability {
            attack_type: "nonce-reuse".to_string(),
            group: SignatureGroup {
                r: scalar_from_u64(7),
                signatures: vec![make_signature(), make_signature()],
                pubkey: recovered.pubkey.clone(),
                confidence: 1.0,
            },
        };

        let _ = append_found_outputs("1TargetAddress", &vuln, &recovered).unwrap();

        let txt = fs::read_to_string(dir.join("found.txt")).unwrap();
        assert!(txt.contains("Address : 1TargetAddress"));
        assert!(txt.contains(
            "PrivKey : 0000000000000000000000000000000000000000000000000000000000000001"
        ));
        assert!(txt.contains("Compr.  : 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"));

        let jsonl = fs::read_to_string(dir.join("found.jsonl")).unwrap();
        assert!(jsonl.contains("\"attack\":\"nonce-reuse\""));
        assert!(jsonl.contains("\"target\":\"1TargetAddress\""));
        assert!(jsonl.contains("\"bech32\":\"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\""));

        std::env::set_current_dir(old_dir).unwrap();
        let _ = fs::remove_dir_all(dir);
    }
}
