//! Bitcoin address derivation helpers for recovered private keys.

use anyhow::{bail, Result};
use k256::elliptic_curve::sec1::ToEncodedPoint;
#[cfg(test)]
use k256::FieldBytes;
use k256::{ProjectivePoint, Scalar};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressVariants {
    pub compressed: String,
    pub uncompressed: String,
    pub nested: String,
    pub bech32: String,
}

pub fn derive_address_variants(private_key: &Scalar) -> Result<AddressVariants> {
    let compressed_pubkey = public_key_bytes(private_key, true);
    let uncompressed_pubkey = public_key_bytes(private_key, false);

    let compressed_h160 = hash160(&compressed_pubkey);
    let uncompressed_h160 = hash160(&uncompressed_pubkey);

    let nested_redeem_script = {
        let mut script = Vec::with_capacity(22);
        script.extend_from_slice(&[0x00, 0x14]);
        script.extend_from_slice(&compressed_h160);
        script
    };
    let nested_h160 = hash160(&nested_redeem_script);

    Ok(AddressVariants {
        compressed: base58check_address(0x00, &compressed_h160),
        uncompressed: base58check_address(0x00, &uncompressed_h160),
        nested: base58check_address(0x05, &nested_h160),
        bech32: bech32_p2wpkh("bc", &compressed_h160)?,
    })
}

fn public_key_bytes(private_key: &Scalar, compressed: bool) -> Vec<u8> {
    let public = (ProjectivePoint::GENERATOR * private_key).to_affine();
    public.to_encoded_point(compressed).as_bytes().to_vec()
}

fn hash160(bytes: &[u8]) -> Vec<u8> {
    let sha = Sha256::digest(bytes);
    Ripemd160::digest(sha).to_vec()
}

fn base58check_address(prefix: u8, payload: &[u8]) -> String {
    let mut data = Vec::with_capacity(1 + payload.len() + 4);
    data.push(prefix);
    data.extend_from_slice(payload);
    let checksum = checksum(&data);
    data.extend_from_slice(&checksum[..4]);
    base58_encode(&data)
}

fn checksum(data: &[u8]) -> Vec<u8> {
    let first = Sha256::digest(data);
    Sha256::digest(first).to_vec()
}

fn base58_encode(data: &[u8]) -> String {
    let mut digits = vec![0u8];
    for &byte in data {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }

    let mut out = String::new();
    for byte in data {
        if *byte == 0 {
            out.push('1');
        } else {
            break;
        }
    }
    for digit in digits.iter().rev() {
        out.push(BASE58_ALPHABET[*digit as usize] as char);
    }
    out
}

fn bech32_p2wpkh(hrp: &str, program: &[u8]) -> Result<String> {
    if program.len() != 20 {
        bail!("p2wpkh witness program must be 20 bytes");
    }
    let mut data = Vec::with_capacity(1 + program.len());
    data.push(0);
    data.extend(convert_bits(program, 8, 5, true)?);
    bech32_encode(hrp, &data)
}

fn bech32_encode(hrp: &str, data: &[u8]) -> Result<String> {
    if hrp.is_empty() {
        bail!("bech32 hrp must not be empty");
    }
    if data.iter().any(|value| *value >= 32) {
        bail!("bech32 data values must be < 32");
    }
    let mut combined = data.to_vec();
    combined.extend(bech32_create_checksum(hrp, data));

    let mut out = String::with_capacity(hrp.len() + 1 + combined.len());
    out.push_str(hrp);
    out.push('1');
    for value in combined {
        out.push(BECH32_CHARSET[value as usize] as char);
    }
    Ok(out)
}

fn bech32_create_checksum(hrp: &str, data: &[u8]) -> Vec<u8> {
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let polymod = bech32_polymod(&values) ^ 1;
    (0..6)
        .map(|idx| ((polymod >> (5 * (5 - idx))) & 0x1f) as u8)
        .collect()
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    out.extend(hrp.bytes().map(|byte| byte >> 5));
    out.push(0);
    out.extend(hrp.bytes().map(|byte| byte & 0x1f));
    out
}

fn bech32_polymod(values: &[u8]) -> u32 {
    let generators = [
        0x3b6a57b2u32,
        0x26508e6du32,
        0x1ea119fau32,
        0x3d4233ddu32,
        0x2a1462b3u32,
    ];
    let mut chk = 1u32;
    for value in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ u32::from(*value);
        for (idx, generator) in generators.iter().enumerate() {
            if ((top >> idx) & 1) != 0 {
                chk ^= generator;
            }
        }
    }
    chk
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>> {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let maxv = (1u32 << to) - 1;
    let max_acc = (1u32 << (from + to - 1)) - 1;
    let mut out = Vec::new();

    for value in data {
        let value = u32::from(*value);
        if (value >> from) != 0 {
            bail!("input value exceeds source bit width");
        }
        acc = ((acc << from) | value) & max_acc;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }

    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        bail!("invalid padding in convert_bits");
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar_from_u64(value: u64) -> Scalar {
        let mut bytes = FieldBytes::default();
        bytes[24..32].copy_from_slice(&value.to_be_bytes());
        <Scalar as k256::elliptic_curve::ops::Reduce<k256::U256>>::reduce_bytes(&bytes)
    }

    #[test]
    fn test_derive_address_variants_for_private_key_one() {
        let variants = derive_address_variants(&scalar_from_u64(1)).unwrap();
        assert_eq!(variants.compressed, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
        assert_eq!(variants.uncompressed, "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm");
        assert_eq!(variants.nested, "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN");
        assert_eq!(
            variants.bech32,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        );
    }

    #[test]
    fn test_base58check_preserves_leading_zeroes() {
        assert_eq!(
            base58check_address(0x00, &[0u8; 20]).chars().next(),
            Some('1')
        );
    }
}
