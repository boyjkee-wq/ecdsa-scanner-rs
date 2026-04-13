//! Bitcoin raw transaction parsing and adaptation into the analysis core.

use crate::bitcoin::types::{PrevoutMetadata, RawTxScanRequest, SignatureRecord};
use crate::signature::{Signature, SignatureInput};
use anyhow::{bail, Result};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

const SIGHASH_ALL: u32 = 1;
const SIGHASH_NONE: u32 = 2;
const SIGHASH_SINGLE: u32 = 3;
const SIGHASH_ANYONECANPAY: u32 = 0x80;

#[derive(Debug, Clone)]
struct ParsedInput {
    outpoint: Vec<u8>,
    script_sig: Vec<u8>,
    sequence: Vec<u8>,
    witness: Vec<Vec<u8>>,
    redeem_script: Option<String>,
    r_hex: Option<String>,
    s_hex: Option<String>,
    pub_hex: Option<String>,
    sighash_type: Option<u32>,
    sig_source: Option<&'static str>,
}

#[derive(Debug, Clone)]
struct ParsedOutput {
    serialized: Vec<u8>,
}

#[derive(Debug, Clone)]
struct ParsedTransaction {
    version: Vec<u8>,
    locktime: Vec<u8>,
    inputs: Vec<ParsedInput>,
    outputs: Vec<ParsedOutput>,
}

pub fn records_to_signatures(records: Vec<SignatureRecord>) -> Result<Vec<Signature>> {
    records
        .into_iter()
        .map(|record| Signature::try_from(SignatureInput::from(record)))
        .collect()
}

pub fn rawtx_requests_to_signature_records(
    requests: Vec<RawTxScanRequest>,
) -> Result<Vec<SignatureRecord>> {
    let mut out = Vec::new();
    for (request_index, request) in requests.into_iter().enumerate() {
        let parsed = parse_raw_transaction(&request.rawtx)?;
        let txid = request
            .txid
            .clone()
            .unwrap_or_else(|| format!("rawtx-{}", request_index + 1));

        for (input_index, input) in parsed.inputs.iter().enumerate() {
            let (r_hex, s_hex, pub_hex, sighash_type) = match (
                input.r_hex.as_ref(),
                input.s_hex.as_ref(),
                input.pub_hex.as_ref(),
                input.sighash_type,
            ) {
                (Some(r), Some(s), Some(pubkey), Some(sighash_type)) => {
                    (r.clone(), s.clone(), pubkey.clone(), sighash_type)
                }
                _ => continue,
            };

            let prevout = request.prevouts.get(input_index);
            let script_type = classify_script_type(prevout, input);
            let (z_hex, mode) = match script_type {
                "p2pkh" => {
                    let script_code = p2pkh_script_code(&pub_hex)?;
                    let z_hex =
                        match legacy_sighash(&parsed, input_index, &script_code, sighash_type) {
                            Ok(value) => value,
                            Err(_) => continue,
                        };
                    (z_hex, "legacy")
                }
                "p2wpkh" | "p2sh-p2wpkh" => {
                    let prevout_value = match prevout.and_then(|item| item.value) {
                        Some(value) => value,
                        None => continue,
                    };
                    let script_code = p2pkh_script_code(&pub_hex)?;
                    let z_hex = match segwit_v0_sighash(
                        &parsed,
                        input_index,
                        &script_code,
                        prevout_value,
                        sighash_type,
                    ) {
                        Ok(value) => value,
                        Err(_) => continue,
                    };
                    (z_hex, "segwit")
                }
                _ => continue,
            };

            out.push(SignatureRecord {
                r: hex_to_decimal_string(&r_hex)?,
                s: hex_to_decimal_string(&s_hex)?,
                z: hex_to_decimal_string(&z_hex)?,
                pubkey: Some(pub_hex),
                timestamp: request.timestamp,
                kp: None,
                txid: Some(txid.clone()),
                vin: Some(input_index),
                address: request.address.clone(),
                script_type: Some(script_type.to_string()),
                sighash_type: Some(sighash_type),
                confirmed: Some(true),
                block_height: request.block_height,
                mode: Some(mode.to_string()),
                source_index: Some(input_index + 1),
                provider: request
                    .provider
                    .clone()
                    .or_else(|| Some("rawtx-json".to_string())),
            });
        }
    }
    Ok(out)
}

fn classify_script_type(prevout: Option<&PrevoutMetadata>, input: &ParsedInput) -> &'static str {
    let script = prevout
        .and_then(|item| item.scriptpubkey.as_ref())
        .map(|value| value.trim().to_lowercase());
    if let Some(script) = script {
        if script.starts_with("76a914") && script.ends_with("88ac") {
            return "p2pkh";
        }
        if script.starts_with("a914") && script.ends_with("87") {
            if matches!(input.redeem_script.as_deref(), Some(redeem) if redeem.starts_with("0014") && redeem.len() == 44)
            {
                return "p2sh-p2wpkh";
            }
            return "p2sh";
        }
        if script.starts_with("0014") && script.len() == 44 {
            return "p2wpkh";
        }
    }
    if input.pub_hex.is_some() && input.sig_source == Some("scriptSig") {
        "p2pkh"
    } else {
        "unknown"
    }
}

fn p2pkh_script_code(pubkey_hex: &str) -> Result<Vec<u8>> {
    let pubkey = hex::decode(pubkey_hex)?;
    let sha = Sha256::digest(pubkey);
    let ripe = Ripemd160::digest(sha);
    let mut out = Vec::with_capacity(25);
    out.extend_from_slice(&[0x76, 0xa9, 0x14]);
    out.extend_from_slice(&ripe);
    out.extend_from_slice(&[0x88, 0xac]);
    Ok(out)
}

fn segwit_v0_sighash(
    parsed: &ParsedTransaction,
    input_index: usize,
    script_code: &[u8],
    amount: u64,
    sighash_type: u32,
) -> Result<String> {
    let base_type = sighash_type & 0x1f;
    let anyone_can_pay = (sighash_type & SIGHASH_ANYONECANPAY) != 0;
    if !matches!(base_type, SIGHASH_ALL | SIGHASH_NONE | SIGHASH_SINGLE) {
        bail!("unsupported sighash type");
    }
    if base_type == SIGHASH_SINGLE && input_index >= parsed.outputs.len() {
        bail!("sighash single without matching output");
    }

    let hash_prevouts = if anyone_can_pay {
        vec![0u8; 32]
    } else {
        hash256(
            &parsed
                .inputs
                .iter()
                .flat_map(|input| input.outpoint.iter().copied())
                .collect::<Vec<u8>>(),
        )
    };

    let hash_sequence = if anyone_can_pay || matches!(base_type, SIGHASH_NONE | SIGHASH_SINGLE) {
        vec![0u8; 32]
    } else {
        hash256(
            &parsed
                .inputs
                .iter()
                .flat_map(|input| input.sequence.iter().copied())
                .collect::<Vec<u8>>(),
        )
    };

    let hash_outputs = match base_type {
        SIGHASH_ALL => hash256(
            &parsed
                .outputs
                .iter()
                .flat_map(|output| output.serialized.iter().copied())
                .collect::<Vec<u8>>(),
        ),
        SIGHASH_SINGLE => hash256(&parsed.outputs[input_index].serialized),
        _ => vec![0u8; 32],
    };

    let tx_input = &parsed.inputs[input_index];
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&parsed.version);
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&tx_input.outpoint);
    preimage.extend(encode_varint(script_code.len() as u64));
    preimage.extend_from_slice(script_code);
    preimage.extend_from_slice(&amount.to_le_bytes());
    preimage.extend_from_slice(&tx_input.sequence);
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&parsed.locktime);
    preimage.extend_from_slice(&sighash_type.to_le_bytes());
    Ok(hex::encode(hash256(&preimage)))
}

fn legacy_sighash(
    parsed: &ParsedTransaction,
    input_index: usize,
    script_code: &[u8],
    sighash_type: u32,
) -> Result<String> {
    let base_type = sighash_type & 0x1f;
    let anyone_can_pay = (sighash_type & SIGHASH_ANYONECANPAY) != 0;
    if !matches!(base_type, SIGHASH_ALL | SIGHASH_NONE | SIGHASH_SINGLE) {
        bail!("unsupported sighash type");
    }
    if base_type == SIGHASH_SINGLE && input_index >= parsed.outputs.len() {
        bail!("sighash single without matching output");
    }

    let mut ser = Vec::new();
    ser.extend_from_slice(&parsed.version);

    if anyone_can_pay {
        ser.extend(encode_varint(1));
        let input = &parsed.inputs[input_index];
        ser.extend_from_slice(&input.outpoint);
        ser.extend(encode_varint(script_code.len() as u64));
        ser.extend_from_slice(script_code);
        ser.extend_from_slice(&input.sequence);
    } else {
        ser.extend(encode_varint(parsed.inputs.len() as u64));
        for (idx, input) in parsed.inputs.iter().enumerate() {
            ser.extend_from_slice(&input.outpoint);
            if idx == input_index {
                ser.extend(encode_varint(script_code.len() as u64));
                ser.extend_from_slice(script_code);
            } else {
                ser.push(0);
            }
            if idx != input_index && matches!(base_type, SIGHASH_NONE | SIGHASH_SINGLE) {
                ser.extend_from_slice(&[0u8; 4]);
            } else {
                ser.extend_from_slice(&input.sequence);
            }
        }
    }

    match base_type {
        SIGHASH_ALL => {
            ser.extend(encode_varint(parsed.outputs.len() as u64));
            for output in &parsed.outputs {
                ser.extend_from_slice(&output.serialized);
            }
        }
        SIGHASH_NONE => ser.push(0),
        SIGHASH_SINGLE => {
            ser.extend(encode_varint((input_index + 1) as u64));
            let null_output = {
                let mut bytes = vec![0xff; 8];
                bytes.push(0);
                bytes
            };
            for _ in 0..input_index {
                ser.extend_from_slice(&null_output);
            }
            ser.extend_from_slice(&parsed.outputs[input_index].serialized);
        }
        _ => unreachable!(),
    }

    ser.extend_from_slice(&parsed.locktime);
    ser.extend_from_slice(&sighash_type.to_le_bytes());
    Ok(hex::encode(hash256(&ser)))
}

fn parse_raw_transaction(rawtx: &str) -> Result<ParsedTransaction> {
    let normalized: String = rawtx.split_whitespace().collect::<String>().to_lowercase();
    if normalized.len() < 20 || !normalized.len().is_multiple_of(2) {
        bail!("invalid rawtx hex");
    }
    let data = hex::decode(normalized)?;
    let mut offset = 0usize;

    let version = data
        .get(offset..offset + 4)
        .ok_or_else(|| anyhow::anyhow!("missing version"))?
        .to_vec();
    offset += 4;

    let segwit = data.get(offset) == Some(&0) && data.get(offset + 1).copied().unwrap_or(0) != 0;
    if segwit {
        offset += 2;
    }

    let (input_count, next_offset) = read_varint(&data, offset)?;
    offset = next_offset;
    let mut inputs = Vec::new();
    for _ in 0..input_count {
        let outpoint = data
            .get(offset..offset + 36)
            .ok_or_else(|| anyhow::anyhow!("truncated input outpoint"))?
            .to_vec();
        offset += 36;

        let (script_len, next_offset) = read_varint(&data, offset)?;
        offset = next_offset;
        let script_sig = data
            .get(offset..offset + script_len as usize)
            .ok_or_else(|| anyhow::anyhow!("truncated scriptSig"))?
            .to_vec();
        offset += script_len as usize;

        let sequence = data
            .get(offset..offset + 4)
            .ok_or_else(|| anyhow::anyhow!("truncated sequence"))?
            .to_vec();
        offset += 4;

        let (r_hex, s_hex, pub_hex, sighash_type, sig_source, redeem_script) =
            parse_input_fields(&script_sig, &[])?;
        inputs.push(ParsedInput {
            outpoint,
            script_sig,
            sequence,
            witness: Vec::new(),
            redeem_script,
            r_hex,
            s_hex,
            pub_hex,
            sighash_type,
            sig_source,
        });
    }

    let (output_count, next_offset) = read_varint(&data, offset)?;
    offset = next_offset;
    let mut outputs = Vec::new();
    for _ in 0..output_count {
        let value_bytes = data
            .get(offset..offset + 8)
            .ok_or_else(|| anyhow::anyhow!("truncated output value"))?
            .to_vec();
        offset += 8;
        let (script_len, next_offset) = read_varint(&data, offset)?;
        offset = next_offset;
        let script_pubkey = data
            .get(offset..offset + script_len as usize)
            .ok_or_else(|| anyhow::anyhow!("truncated output script"))?
            .to_vec();
        offset += script_len as usize;

        let mut serialized = value_bytes;
        serialized.extend(encode_varint(script_pubkey.len() as u64));
        serialized.extend(script_pubkey);
        outputs.push(ParsedOutput { serialized });
    }

    if segwit {
        for input in &mut inputs {
            let (item_count, next_offset) = read_varint(&data, offset)?;
            offset = next_offset;
            let mut witness = Vec::new();
            for _ in 0..item_count {
                let (item_len, next_offset) = read_varint(&data, offset)?;
                offset = next_offset;
                let item = data
                    .get(offset..offset + item_len as usize)
                    .ok_or_else(|| anyhow::anyhow!("truncated witness item"))?
                    .to_vec();
                offset += item_len as usize;
                witness.push(item);
            }
            let (r_hex, s_hex, pub_hex, sighash_type, sig_source, redeem_script) =
                parse_input_fields(&input.script_sig, &witness)?;
            input.witness = witness;
            input.redeem_script = redeem_script;
            input.r_hex = r_hex;
            input.s_hex = s_hex;
            input.pub_hex = pub_hex;
            input.sighash_type = sighash_type;
            input.sig_source = sig_source;
        }
    }

    let locktime = data
        .get(offset..offset + 4)
        .ok_or_else(|| anyhow::anyhow!("missing locktime"))?
        .to_vec();
    offset += 4;
    if offset != data.len() {
        bail!("unexpected trailing bytes");
    }

    Ok(ParsedTransaction {
        version,
        locktime,
        inputs,
        outputs,
    })
}

type ParsedInputFields = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<u32>,
    Option<&'static str>,
    Option<String>,
);

fn parse_input_fields(script_sig: &[u8], witness_items: &[Vec<u8>]) -> Result<ParsedInputFields> {
    let mut r_hex = None;
    let mut s_hex = None;
    let mut pub_hex = None;
    let mut sighash_type = None;
    let mut sig_source = None;
    let mut redeem_script = None;

    for item in parse_pushes(script_sig)? {
        if r_hex.is_none() {
            if let Some((r, s, sighash)) = parse_der_signature(&item)? {
                r_hex = Some(r);
                s_hex = Some(s);
                sighash_type = Some(sighash);
                sig_source = Some("scriptSig");
                continue;
            }
        }
        if is_pubkey_candidate(&item) {
            pub_hex = Some(hex::encode(item));
            continue;
        }
        if redeem_script.is_none() && is_witness_program_candidate(&item) {
            redeem_script = Some(hex::encode(item));
        }
    }

    for item in witness_items {
        if r_hex.is_none() {
            if let Some((r, s, sighash)) = parse_der_signature(item)? {
                r_hex = Some(r);
                s_hex = Some(s);
                sighash_type = Some(sighash);
                sig_source = Some("witness");
                continue;
            }
        }
        if is_pubkey_candidate(item) {
            pub_hex = Some(hex::encode(item));
        }
    }

    Ok((
        r_hex,
        s_hex,
        pub_hex,
        sighash_type,
        sig_source,
        redeem_script,
    ))
}

fn parse_der_signature(item: &[u8]) -> Result<Option<(String, String, u32)>> {
    if item.len() < 9 {
        return Ok(None);
    }
    let sighash_type = *item.last().unwrap() as u32;
    let der = &item[..item.len() - 1];
    if der.len() < 8 || der[0] != 0x30 {
        return Ok(None);
    }
    let total_len = der[1] as usize;
    if total_len + 2 != der.len() || der.get(2) != Some(&0x02) {
        return Ok(None);
    }
    let r_len = *der
        .get(3)
        .ok_or_else(|| anyhow::anyhow!("missing r length"))? as usize;
    let r_start = 4usize;
    let r_end = r_start + r_len;
    if der.get(r_end) != Some(&0x02) {
        return Ok(None);
    }
    let s_len = *der
        .get(r_end + 1)
        .ok_or_else(|| anyhow::anyhow!("missing s length"))? as usize;
    let s_start = r_end + 2;
    let s_end = s_start + s_len;
    if s_end != der.len() {
        return Ok(None);
    }
    let r = trim_int_bytes(&der[r_start..r_end]);
    let s = trim_int_bytes(&der[s_start..s_end]);
    Ok(Some((hex::encode(r), hex::encode(s), sighash_type)))
}

fn trim_int_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    while out.len() > 1 && out[0] == 0 {
        out.remove(0);
    }
    out
}

fn is_pubkey_candidate(item: &[u8]) -> bool {
    matches!(item.len(), 33 | 65) && matches!(item.first(), Some(0x02..=0x04))
}

fn is_witness_program_candidate(item: &[u8]) -> bool {
    matches!(item.len(), 22 | 34)
        && item.first() == Some(&0x00)
        && matches!(item.get(1), Some(0x14 | 0x20))
        && item.get(1).copied().unwrap_or_default() as usize == item.len() - 2
}

fn parse_pushes(script: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut pushes = Vec::new();
    let mut offset = 0usize;
    while offset < script.len() {
        let opcode = script[offset];
        offset += 1;
        if opcode == 0 {
            pushes.push(Vec::new());
            continue;
        }
        let length = match opcode {
            1..=75 => opcode as usize,
            76 => {
                let value = *script
                    .get(offset)
                    .ok_or_else(|| anyhow::anyhow!("truncated pushdata1"))?
                    as usize;
                offset += 1;
                value
            }
            77 => {
                let bytes = script
                    .get(offset..offset + 2)
                    .ok_or_else(|| anyhow::anyhow!("truncated pushdata2"))?;
                offset += 2;
                u16::from_le_bytes([bytes[0], bytes[1]]) as usize
            }
            78 => {
                let bytes = script
                    .get(offset..offset + 4)
                    .ok_or_else(|| anyhow::anyhow!("truncated pushdata4"))?;
                offset += 4;
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize
            }
            _ => continue,
        };
        let item = script
            .get(offset..offset + length)
            .ok_or_else(|| anyhow::anyhow!("truncated pushed item"))?;
        offset += length;
        pushes.push(item.to_vec());
    }
    Ok(pushes)
}

fn read_varint(data: &[u8], offset: usize) -> Result<(u64, usize)> {
    let prefix = *data
        .get(offset)
        .ok_or_else(|| anyhow::anyhow!("missing varint prefix"))?;
    let offset = offset + 1;
    let read = |len: usize| -> Result<&[u8]> {
        data.get(offset..offset + len)
            .ok_or_else(|| anyhow::anyhow!("truncated varint"))
    };
    match prefix {
        n if n < 0xfd => Ok((n as u64, offset)),
        0xfd => {
            let bytes = read(2)?;
            Ok((u16::from_le_bytes([bytes[0], bytes[1]]) as u64, offset + 2))
        }
        0xfe => {
            let bytes = read(4)?;
            Ok((
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64,
                offset + 4,
            ))
        }
        _ => {
            let bytes = read(8)?;
            Ok((
                u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]),
                offset + 8,
            ))
        }
    }
}

fn encode_varint(value: u64) -> Vec<u8> {
    match value {
        0..=0xfc => vec![value as u8],
        0xfd..=0xffff => {
            let mut out = vec![0xfd];
            out.extend_from_slice(&(value as u16).to_le_bytes());
            out
        }
        0x1_0000..=0xffff_ffff => {
            let mut out = vec![0xfe];
            out.extend_from_slice(&(value as u32).to_le_bytes());
            out
        }
        _ => {
            let mut out = vec![0xff];
            out.extend_from_slice(&value.to_le_bytes());
            out
        }
    }
}

fn hash256(bytes: &[u8]) -> Vec<u8> {
    let first = Sha256::digest(bytes);
    Sha256::digest(first).to_vec()
}

fn hex_to_decimal_string(value_hex: &str) -> Result<String> {
    let bytes = hex::decode(value_hex)?;
    let value = num_bigint::BigUint::from_bytes_be(&bytes);
    Ok(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY_RAWTX: &str = "01000000028370ef64eb83519fd14f9d74826059b4ce00eae33b5473629486076c5b3bf215000000008c4930460221009bf436ce1f12979ff47b4671f16b06a71e74269005c19178384e9d267e50bbe9022100c7eabd8cf796a78d8a7032f99105cdcb1ae75cd8b518ed4efe14247fb00c9622014104e3896e6cabfa05a332368443877d826efc7ace23019bd5c2bc7497f3711f009e873b1fcc03222f118a6ff696efa9ec9bb3678447aae159491c75468dcc245a6cffffffffb0385cd9a933545628469aa1b7c151b85cc4a087760a300e855af079eacd25c5000000008b48304502210094b12a2dd0f59b3b4b84e6db0eb4ba4460696a4f3abf5cc6e241bbdb08163b45022007eaf632f320b5d9d58f1e8d186ccebabea93bad4a6a282a3c472393fe756bfb014104e3896e6cabfa05a332368443877d826efc7ace23019bd5c2bc7497f3711f009e873b1fcc03222f118a6ff696efa9ec9bb3678447aae159491c75468dcc245a6cffffffff01404b4c00000000001976a91402d8103ac969fe0b92ba04ca8007e729684031b088ac00000000";
    const SEGWIT_RAWTX: &str = "0200000000010211111111111111111111111111111111111111111111111111111111111111110000000000ffffffff22222222222222222222222222222222222222222222222222222222222222220100000017160014ccccccccccccccccccccccccccccccccccccccccffffffff0100e1f505000000001976a914333333333333333333333333333333333333333388ac0247304402201111111111111111111111111111111111111111111111111111111111111111022022222222222222222222222222222222222222222222222222222222222222220121023333333333333333333333333333333333333333333333333333333333333333024730440220555555555555555555555555555555555555555555555555555555555555555502206666666666666666666666666666666666666666666666666666666666666666012102222222222222222222222222222222222222222222222222222222222222222200000000";

    #[test]
    fn test_parse_legacy_rawtx_to_signature_records() {
        let requests = vec![RawTxScanRequest {
            rawtx: LEGACY_RAWTX.to_string(),
            txid: Some("demo-tx".to_string()),
            address: Some("1LegacyDemo".to_string()),
            timestamp: Some(1_712_345_678),
            block_height: Some(840_000),
            provider: Some("rawtx-json".to_string()),
            prevouts: Vec::new(),
        }];

        let records = rawtx_requests_to_signature_records(requests).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(
            records[0].r,
            "70539980465536285561691635854369070363844650963369058803680292961389647018985"
        );
        assert_eq!(
            records[0].z,
            "72039680699044294447380845478179772609838473619539614099362159688677041947476"
        );
        assert_eq!(records[0].script_type.as_deref(), Some("p2pkh"));
        assert_eq!(records[0].sighash_type, Some(1));
        assert_eq!(records[0].txid.as_deref(), Some("demo-tx"));
        assert_eq!(records[1].vin, Some(1));
    }

    #[test]
    fn test_parse_segwit_rawtx_to_signature_records() {
        let requests = vec![RawTxScanRequest {
            rawtx: SEGWIT_RAWTX.to_string(),
            txid: Some("segwit-demo".to_string()),
            address: Some("bc1qrustsegwitdemo".to_string()),
            timestamp: Some(1_712_445_678),
            block_height: Some(840_123),
            provider: Some("rawtx-json".to_string()),
            prevouts: vec![
                PrevoutMetadata {
                    scriptpubkey: Some("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                    value: Some(150_000),
                },
                PrevoutMetadata {
                    scriptpubkey: Some(
                        "a914bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb87".to_string(),
                    ),
                    value: Some(250_000),
                },
            ],
        }];

        let records = rawtx_requests_to_signature_records(requests).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].script_type.as_deref(), Some("p2wpkh"));
        assert_eq!(records[0].mode.as_deref(), Some("segwit"));
        assert_eq!(records[0].sighash_type, Some(1));
        assert!(!records[0].z.is_empty());
        assert_eq!(records[1].script_type.as_deref(), Some("p2sh-p2wpkh"));
        assert_eq!(records[1].mode.as_deref(), Some("segwit"));
        assert_eq!(records[1].vin, Some(1));
        assert!(!records[1].z.is_empty());
    }
}
