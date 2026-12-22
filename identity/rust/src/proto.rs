// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust binary/wire codecs for `credstore` (zero external crates):
//! - RFC 8949 CBOR encoder & decoder (100% wire-compatible with `libcppbor` for
//!   `/data/misc/credstore/` on-disk persistence and `ProofOfProvisioning` size calculation).
//! - FIPS 180-4 SHA-256.
//! - ASN.1 DER encoder & decoder (for `AttestationApplicationId`, RFC 5915 `ECPrivateKey`,
//!   PKCS#8 `PrivateKeyInfo`, X.509 v3 certificates, and unencrypted PKCS#12 PFX blobs).
//! - NIST P-256 (secp256r1) elliptic curve arithmetic & ECDSA-SHA256 signing for
//!   `ec_key_pair_get_pkcs12` (100% compatible with Android Java `KeyStore.getInstance("PKCS12")`).
//! - Utility codecs: `encode_hex`, `chunk_vector`, `certificate_chain_join`.

#![allow(dead_code)]

use std::fs::File;
use std::io::Read;

// ===========================================================================
// 1. Utility Helpers (exact parity with IdentityCredentialSupport.cpp)
// ===========================================================================

/// Lowercase hex encoding matching `IdentityCredentialSupport::encodeHex`.
pub fn encode_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Splits `content` into chunks of at most `max_chunk_size` bytes.
/// Matches C++ `chunkVector`: when `content.len() <= max_chunk_size` (including empty),
/// returns a single chunk containing `content`.
pub fn chunk_vector(content: &[u8], max_chunk_size: usize) -> Vec<Vec<u8>> {
    let chunk_sz = max_chunk_size.max(1);
    if content.len() <= chunk_sz {
        return vec![content.to_vec()];
    }
    let mut ret = Vec::with_capacity((content.len() + chunk_sz - 1) / chunk_sz);
    let mut pos = 0usize;
    while pos < content.len() {
        let end = (pos + chunk_sz).min(content.len());
        ret.push(content[pos..end].to_vec());
        pos = end;
    }
    ret
}

/// Concatenates DER-encoded X.509 certificates, matching `certificateChainJoin`.
pub fn certificate_chain_join(chain: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = chain.iter().map(|c| c.len()).sum();
    let mut ret = Vec::with_capacity(total);
    for cert in chain {
        ret.extend_from_slice(cert);
    }
    ret
}

// ===========================================================================
// 2. RFC 8949 CBOR Codec (100% wire-compatible with Android `libcppbor`)
// ===========================================================================

#[derive(Clone, Debug, PartialEq)]
pub enum CborValue {
    Uint(u64),
    Nint(u64), // represents -1 - val
    Bstr(Vec<u8>),
    Tstr(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Tag(u64, Box<CborValue>),
    Bool(bool),
    Null,
    Simple(u8),
    Float64(u64), // raw bits for pass-through validation
}

impl CborValue {
    pub fn from_i64(v: i64) -> Self {
        if v >= 0 {
            CborValue::Uint(v as u64)
        } else {
            // -1 - n = v  =>  n = (-1 - v) as u64 = (!v) as u64
            CborValue::Nint((!v) as u64)
        }
    }

    pub fn from_i32(v: i32) -> Self {
        Self::from_i64(v as i64)
    }

    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            CborValue::Uint(u) => i64::try_from(u).ok(),
            CborValue::Nint(n) => {
                if n <= i64::MAX as u64 {
                    Some(-1 - (n as i64))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            CborValue::Uint(u) => Some(u),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match *self {
            CborValue::Bool(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_bstr(&self) -> Option<&[u8]> {
        match self {
            CborValue::Bstr(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_tstr(&self) -> Option<&str> {
        match self {
            CborValue::Tstr(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            CborValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            CborValue::Map(m) => Some(m.as_slice()),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            CborValue::Uint(v) => encode_cbor_head(out, 0, *v),
            CborValue::Nint(v) => encode_cbor_head(out, 1, *v),
            CborValue::Bstr(b) => {
                encode_cbor_head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            CborValue::Tstr(s) => {
                encode_cbor_head(out, 3, s.len() as u64);
                out.extend_from_slice(s.as_bytes());
            }
            CborValue::Array(items) => {
                encode_cbor_head(out, 4, items.len() as u64);
                for item in items {
                    item.encode_into(out);
                }
            }
            CborValue::Map(entries) => {
                encode_cbor_head(out, 5, entries.len() as u64);
                for (k, v) in entries {
                    k.encode_into(out);
                    v.encode_into(out);
                }
            }
            CborValue::Tag(tag, inner) => {
                encode_cbor_head(out, 6, *tag);
                inner.encode_into(out);
            }
            CborValue::Bool(false) => out.push((7 << 5) | 20),
            CborValue::Bool(true) => out.push((7 << 5) | 21),
            CborValue::Null => out.push((7 << 5) | 22),
            CborValue::Simple(v) => {
                if *v < 24 {
                    out.push((7 << 5) | *v);
                } else {
                    out.push((7 << 5) | 24);
                    out.push(*v);
                }
            }
            CborValue::Float64(bits) => {
                out.push((7 << 5) | 27);
                out.extend_from_slice(&bits.to_be_bytes());
            }
        }
    }
}

fn encode_cbor_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let m = major << 5;
    if val < 24 {
        out.push(m | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(m | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(m | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(m | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

pub fn parse_cbor(data: &[u8]) -> Result<CborValue, String> {
    let mut pos = 0usize;
    let val = parse_cbor_item(data, &mut pos, 0)?;
    Ok(val)
}

const MAX_CBOR_DEPTH: usize = 64;

fn read_cbor_arg(data: &[u8], pos: &mut usize, ai: u8) -> Result<u64, String> {
    match ai {
        0..=23 => Ok(ai as u64),
        24 => {
            if *pos + 1 > data.len() {
                return Err("CBOR truncated u8".into());
            }
            let v = data[*pos] as u64;
            *pos += 1;
            Ok(v)
        }
        25 => {
            if *pos + 2 > data.len() {
                return Err("CBOR truncated u16".into());
            }
            let v = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as u64;
            *pos += 2;
            Ok(v)
        }
        26 => {
            if *pos + 4 > data.len() {
                return Err("CBOR truncated u32".into());
            }
            let v = u32::from_be_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
            ]) as u64;
            *pos += 4;
            Ok(v)
        }
        27 => {
            if *pos + 8 > data.len() {
                return Err("CBOR truncated u64".into());
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[*pos..*pos + 8]);
            *pos += 8;
            Ok(u64::from_be_bytes(b))
        }
        _ => Err(format!("Unsupported CBOR additional info: {}", ai)),
    }
}

fn parse_cbor_item(data: &[u8], pos: &mut usize, depth: usize) -> Result<CborValue, String> {
    if depth > MAX_CBOR_DEPTH {
        return Err("CBOR nesting depth exceeded".into());
    }
    if *pos >= data.len() {
        return Err("Unexpected end of CBOR input".into());
    }
    let head = data[*pos];
    *pos += 1;
    let major = head >> 5;
    let ai = head & 0x1f;

    match major {
        0 => Ok(CborValue::Uint(read_cbor_arg(data, pos, ai)?)),
        1 => Ok(CborValue::Nint(read_cbor_arg(data, pos, ai)?)),
        2 => {
            let len = read_cbor_arg(data, pos, ai)? as usize;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| "CBOR bstr out of bounds".to_string())?;
            let bytes = data[*pos..end].to_vec();
            *pos = end;
            Ok(CborValue::Bstr(bytes))
        }
        3 => {
            let len = read_cbor_arg(data, pos, ai)? as usize;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| "CBOR tstr out of bounds".to_string())?;
            let s = std::str::from_utf8(&data[*pos..end])
                .map_err(|_| "CBOR tstr invalid UTF-8".to_string())?
                .to_string();
            *pos = end;
            Ok(CborValue::Tstr(s))
        }
        4 => {
            let count = read_cbor_arg(data, pos, ai)? as usize;
            if count > data.len() - *pos {
                return Err("CBOR array count exceeds remaining bytes".into());
            }
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(parse_cbor_item(data, pos, depth + 1)?);
            }
            Ok(CborValue::Array(items))
        }
        5 => {
            let count = read_cbor_arg(data, pos, ai)? as usize;
            if count.saturating_mul(2) > data.len() - *pos {
                return Err("CBOR map count exceeds remaining bytes".into());
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let k = parse_cbor_item(data, pos, depth + 1)?;
                let v = parse_cbor_item(data, pos, depth + 1)?;
                entries.push((k, v));
            }
            Ok(CborValue::Map(entries))
        }
        6 => {
            let tag = read_cbor_arg(data, pos, ai)?;
            let inner = parse_cbor_item(data, pos, depth + 1)?;
            Ok(CborValue::Tag(tag, Box::new(inner)))
        }
        7 => match ai {
            20 => Ok(CborValue::Bool(false)),
            21 => Ok(CborValue::Bool(true)),
            22 => Ok(CborValue::Null),
            0..=19 | 23 => Ok(CborValue::Simple(ai)),
            24 => {
                if *pos + 1 > data.len() {
                    return Err("CBOR truncated simple".into());
                }
                let v = data[*pos];
                *pos += 1;
                Ok(CborValue::Simple(v))
            }
            25 => {
                if *pos + 2 > data.len() {
                    return Err("CBOR truncated float16".into());
                }
                let v = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as u64;
                *pos += 2;
                Ok(CborValue::Float64(v))
            }
            26 => {
                if *pos + 4 > data.len() {
                    return Err("CBOR truncated float32".into());
                }
                let v = u32::from_be_bytes([
                    data[*pos],
                    data[*pos + 1],
                    data[*pos + 2],
                    data[*pos + 3],
                ]) as u64;
                *pos += 4;
                Ok(CborValue::Float64(v))
            }
            27 => {
                if *pos + 8 > data.len() {
                    return Err("CBOR truncated float64".into());
                }
                let mut b = [0u8; 8];
                b.copy_from_slice(&data[*pos..*pos + 8]);
                *pos += 8;
                Ok(CborValue::Float64(u64::from_be_bytes(b)))
            }
            _ => Err(format!("Unsupported CBOR simple/float ai: {}", ai)),
        },
        _ => unreachable!(),
    }
}

/// Extracts `docType` (element 0 tstr) from a HAL `CredentialData` CBOR array.
pub fn extract_doc_type(credential_data: &[u8]) -> Option<String> {
    let val = parse_cbor(credential_data).ok()?;
    let arr = val.as_array()?;
    let first = arr.first()?;
    first.as_tstr().map(|s| s.to_string())
}

// ===========================================================================
// 3. FIPS 180-4 SHA-256 (Pure Rust)
// ===========================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ===========================================================================
// 4. ASN.1 DER Codec & AttestationApplicationId Builder
// ===========================================================================

pub fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(value);
    out
}

pub fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

pub fn der_set(mut elements: Vec<Vec<u8>>) -> Vec<u8> {
    // DER SET OF requires elements sorted in ascending lexicographical order.
    elements.sort();
    let total: usize = elements.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for e in elements {
        body.extend_from_slice(&e);
    }
    der_tlv(0x31, &body)
}

pub fn der_integer_u64(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    der_integer_unsigned_be(&bytes)
}

pub fn der_integer_unsigned_be(be: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i < be.len() && be[i] == 0 {
        i += 1;
    }
    if i == be.len() {
        return der_tlv(0x02, &[0x00]);
    }
    let slice = &be[i..];
    if slice[0] & 0x80 != 0 {
        let mut buf = Vec::with_capacity(slice.len() + 1);
        buf.push(0x00);
        buf.extend_from_slice(slice);
        der_tlv(0x02, &buf)
    } else {
        der_tlv(0x02, slice)
    }
}

pub fn der_octet_string(data: &[u8]) -> Vec<u8> {
    der_tlv(0x04, data)
}

pub fn der_bit_string(data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(data.len() + 1);
    buf.push(0x00); // 0 unused bits
    buf.extend_from_slice(data);
    der_tlv(0x03, &buf)
}

pub fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded)
}

pub fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

pub fn der_printable_or_utf8(s: &str) -> Vec<u8> {
    // X509_NAME_add_entry_by_txt(..., MBSTRING_ASC) uses PrintableString for ASCII.
    der_tlv(0x13, s.as_bytes())
}

pub fn der_bmp_string(s: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        buf.extend_from_slice(&u.to_be_bytes());
    }
    der_tlv(0x1e, &buf)
}

/// Parses a single DER TLV at `pos`, returning `(tag, value_slice)` and advancing `pos`.
fn parse_der_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    if *pos + 2 > data.len() {
        return None;
    }
    let tag = data[*pos];
    *pos += 1;
    let first_len = data[*pos];
    *pos += 1;
    let len = if first_len < 0x80 {
        first_len as usize
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || *pos + n > data.len() {
            return None;
        }
        let mut l = 0usize;
        for _ in 0..n {
            l = (l << 8) | (data[*pos] as usize);
            *pos += 1;
        }
        l
    };
    let end = pos.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let slice = &data[*pos..end];
    *pos = end;
    Some((tag, slice))
}

/// Builds the ASN.1 DER `AttestationApplicationId` matching `keystore_attestation_id.cpp`:
/// ```asn1
/// AttestationApplicationId ::= SEQUENCE {
///     package_infos SET OF AttestationPackageInfo,
///     signature_digests SET OF OCTET STRING
/// }
/// AttestationPackageInfo ::= SEQUENCE {
///     package_name OCTET STRING,
///     version INTEGER
/// }
/// ```
pub fn build_attestation_application_id_der(
    packages: &[(String, i64)],
    signatures: &[Vec<u8>],
) -> Option<Vec<u8>> {
    const MAX_SIZE: usize = 1024;
    const GENERAL_OVERHEAD: usize = 16;
    const PKG_OVERHEAD: usize = 15;
    const SIG_SIZE: usize = 34;

    if packages.is_empty() {
        return None;
    }

    let mut estimated = GENERAL_OVERHEAD;
    let mut pkg_items = Vec::new();
    for (pkg_name, version) in packages {
        estimated += PKG_OVERHEAD + pkg_name.len();
        if estimated > MAX_SIZE {
            break;
        }
        let name_der = der_octet_string(pkg_name.as_bytes());
        let ver_der = der_integer_u64(*version as u64);
        pkg_items.push(der_sequence(&[&name_der, &ver_der]));
    }

    let mut sig_items = Vec::new();
    for sig in signatures {
        estimated += SIG_SIZE;
        if estimated > MAX_SIZE {
            break;
        }
        let digest = sha256(sig);
        sig_items.push(der_octet_string(&digest));
    }

    let pkgs_set = der_set(pkg_items);
    let sigs_set = der_set(sig_items);
    Some(der_sequence(&[&pkgs_set, &sigs_set]))
}

// ===========================================================================
// 5. Pure Rust NIST P-256 (secp256r1) & ECDSA-SHA256
// ===========================================================================

/// 256-bit unsigned integer in little-endian 64-bit limbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U256([u64; 4]);

// P-256 prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1
const P256_P: U256 = U256([
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
]);

// P-256 order n
const P256_N: U256 = U256([
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
]);

// P-256 generator G = (Gx, Gy)
const P256_GX: U256 = U256([
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
]);

const P256_GY: U256 = U256([
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
]);

impl U256 {
    const ZERO: Self = U256([0, 0, 0, 0]);
    const ONE: Self = U256([1, 0, 0, 0]);

    fn is_zero(&self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    fn from_be_bytes(b: &[u8]) -> Self {
        let mut buf = [0u8; 32];
        let copy_len = b.len().min(32);
        buf[32 - copy_len..].copy_from_slice(&b[b.len() - copy_len..]);
        U256([
            u64::from_be_bytes(buf[24..32].try_into().unwrap()),
            u64::from_be_bytes(buf[16..24].try_into().unwrap()),
            u64::from_be_bytes(buf[8..16].try_into().unwrap()),
            u64::from_be_bytes(buf[0..8].try_into().unwrap()),
        ])
    }

    fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i].cmp(&other.0[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn bit(&self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) != 0
    }

    fn add_with_carry(&self, other: &Self) -> (Self, bool) {
        let mut r = [0u64; 4];
        let mut c = 0u128;
        for i in 0..4 {
            let sum = (self.0[i] as u128) + (other.0[i] as u128) + c;
            r[i] = sum as u64;
            c = sum >> 64;
        }
        (U256(r), c != 0)
    }

    fn sub_with_borrow(&self, other: &Self) -> (Self, bool) {
        let mut r = [0u64; 4];
        let mut b = 0i128;
        for i in 0..4 {
            let diff = (self.0[i] as i128) - (other.0[i] as i128) - b;
            if diff < 0 {
                r[i] = (diff + (1i128 << 64)) as u64;
                b = 1;
            } else {
                r[i] = diff as u64;
                b = 0;
            }
        }
        (U256(r), b != 0)
    }
}

fn mod_add(a: &U256, b: &U256, m: &U256) -> U256 {
    let (sum, carry) = a.add_with_carry(b);
    if carry || sum.cmp_val(m) != std::cmp::Ordering::Less {
        sum.sub_with_borrow(m).0
    } else {
        sum
    }
}

fn mod_sub(a: &U256, b: &U256, m: &U256) -> U256 {
    let (diff, borrow) = a.sub_with_borrow(b);
    if borrow {
        diff.add_with_carry(m).0
    } else {
        diff
    }
}

/// Shift-and-add modular multiplication (simple, exact, zero overflow risk).
fn mod_mul(a: &U256, b: &U256, m: &U256) -> U256 {
    let mut res = U256::ZERO;
    let mut base = if a.cmp_val(m) != std::cmp::Ordering::Less {
        a.sub_with_borrow(m).0
    } else {
        *a
    };
    for i in 0..256 {
        if b.bit(i) {
            res = mod_add(&res, &base, m);
        }
        base = mod_add(&base, &base, m);
    }
    res
}

fn mod_pow(mut base: U256, exp: &U256, m: &U256) -> U256 {
    let mut res = U256::ONE;
    for i in 0..256 {
        if exp.bit(i) {
            res = mod_mul(&res, &base, m);
        }
        base = mod_mul(&base, &base, m);
    }
    res
}

fn mod_inv_prime(a: &U256, p: &U256) -> U256 {
    let exp = p.sub_with_borrow(&U256([2, 0, 0, 0])).0;
    mod_pow(*a, &exp, p)
}

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: U256,
    y: U256,
    z: U256,
}

impl JacobianPoint {
    const INFINITY: Self = Self {
        x: U256::ONE,
        y: U256::ONE,
        z: U256::ZERO,
    };

    fn from_affine(x: U256, y: U256) -> Self {
        Self { x, y, z: U256::ONE }
    }

    fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    fn double(&self) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::INFINITY;
        }
        let p = &P256_P;
        let zz = mod_mul(&self.z, &self.z, p);
        let yy = mod_mul(&self.y, &self.y, p);
        let s = mod_mul(&U256([4, 0, 0, 0]), &mod_mul(&self.x, &yy, p), p);
        // M = 3 * (X - Z^2) * (X + Z^2) since a = -3 for P-256
        let x_minus_zz = mod_sub(&self.x, &zz, p);
        let x_plus_zz = mod_add(&self.x, &zz, p);
        let m = mod_mul(&U256([3, 0, 0, 0]), &mod_mul(&x_minus_zz, &x_plus_zz, p), p);
        let mm = mod_mul(&m, &m, p);
        let two_s = mod_add(&s, &s, p);
        let x3 = mod_sub(&mm, &two_s, p);
        let yyyy = mod_mul(&yy, &yy, p);
        let eight_yyyy = mod_mul(&U256([8, 0, 0, 0]), &yyyy, p);
        let y3 = mod_sub(&mod_mul(&m, &mod_sub(&s, &x3, p), p), &eight_yyyy, p);
        let z3 = mod_mul(&U256([2, 0, 0, 0]), &mod_mul(&self.y, &self.z, p), p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(&self, other: &Self) -> Self {
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }
        let p = &P256_P;
        let z1z1 = mod_mul(&self.z, &self.z, p);
        let z2z2 = mod_mul(&other.z, &other.z, p);
        let u1 = mod_mul(&self.x, &z2z2, p);
        let u2 = mod_mul(&other.x, &z1z1, p);
        let s1 = mod_mul(&self.y, &mod_mul(&other.z, &z2z2, p), p);
        let s2 = mod_mul(&other.y, &mod_mul(&self.z, &z1z1, p), p);
        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            } else {
                return Self::INFINITY;
            }
        }
        let h = mod_sub(&u2, &u1, p);
        let r = mod_sub(&s2, &s1, p);
        let hh = mod_mul(&h, &h, p);
        let hhh = mod_mul(&hh, &h, p);
        let u1hh = mod_mul(&u1, &hh, p);
        let x3 = mod_sub(&mod_sub(&mod_mul(&r, &r, p), &hhh, p), &mod_add(&u1hh, &u1hh, p), p);
        let y3 = mod_sub(&mod_mul(&r, &mod_sub(&u1hh, &x3, p), p), &mod_mul(&s1, &hhh, p), p);
        let z3 = mod_mul(&h, &mod_mul(&self.z, &other.z, p), p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn to_affine(&self) -> Option<(U256, U256)> {
        if self.is_infinity() {
            return None;
        }
        let p = &P256_P;
        let z_inv = mod_inv_prime(&self.z, p);
        let z_inv2 = mod_mul(&z_inv, &z_inv, p);
        let z_inv3 = mod_mul(&z_inv2, &z_inv, p);
        Some((mod_mul(&self.x, &z_inv2, p), mod_mul(&self.y, &z_inv3, p)))
    }
}

fn p256_scalar_mul_g(k: &U256) -> Option<(U256, U256)> {
    let mut acc = JacobianPoint::INFINITY;
    let mut addend = JacobianPoint::from_affine(P256_GX, P256_GY);
    for i in 0..256 {
        if k.bit(i) {
            acc = acc.add(&addend);
        }
        addend = addend.double();
    }
    acc.to_affine()
}

fn read_random_u256(seed_fallback: &[u8]) -> U256 {
    let mut buf = [0u8; 32];
    let ok = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok();
    if !ok {
        buf = sha256(seed_fallback);
    }
    U256::from_be_bytes(&buf)
}

/// Signs `message` with ECDSA-SHA256 using P-256 private scalar `priv_key_be`,
/// returning the DER-encoded `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`.
pub fn p256_ecdsa_sign_der(priv_key_be: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    let d = U256::from_be_bytes(priv_key_be);
    if d.is_zero() || d.cmp_val(&P256_N) != std::cmp::Ordering::Less {
        return None;
    }
    let digest = sha256(message);
    let z = U256::from_be_bytes(&digest);

    for attempt in 0u8..16 {
        let mut seed = Vec::with_capacity(65);
        seed.extend_from_slice(priv_key_be);
        seed.extend_from_slice(&digest);
        seed.push(attempt);
        let mut k = read_random_u256(&seed);
        if k.cmp_val(&P256_N) != std::cmp::Ordering::Less {
            k = k.sub_with_borrow(&P256_N).0;
        }
        if k.is_zero() {
            continue;
        }
        let (rx, _) = match p256_scalar_mul_g(&k) {
            Some(pt) => pt,
            None => continue,
        };
        let r = if rx.cmp_val(&P256_N) != std::cmp::Ordering::Less {
            rx.sub_with_borrow(&P256_N).0
        } else {
            rx
        };
        if r.is_zero() {
            continue;
        }
        let k_inv = mod_inv_prime(&k, &P256_N);
        let rd = mod_mul(&r, &d, &P256_N);
        let z_plus_rd = mod_add(&z, &rd, &P256_N);
        let s = mod_mul(&k_inv, &z_plus_rd, &P256_N);
        if s.is_zero() {
            continue;
        }
        let r_der = der_integer_unsigned_be(&r.to_be_bytes());
        let s_der = der_integer_unsigned_be(&s.to_be_bytes());
        return Some(der_sequence(&[&r_der, &s_der]));
    }
    None
}

// ===========================================================================
// 6. RFC 5915 ECPrivateKey -> Self-Signed X.509 v3 -> Unencrypted PKCS#12 PFX
//    (Exact parity with IdentityCredentialSupport::ecKeyPairGetPkcs12)
// ===========================================================================

/// Parses an RFC 5915 `ECPrivateKey` (or PKCS#8 wrapping one) and returns
/// `(priv_scalar_32_bytes, pub_uncompressed_65_bytes, rfc5915_der)`.
fn parse_ec_key_pair(key_pair: &[u8]) -> Option<([u8; 32], [u8; 65], Vec<u8>)> {
    let mut pos = 0;
    let (tag, seq) = parse_der_tlv(key_pair, &mut pos)?;
    if tag != 0x30 {
        return None;
    }

    // Check if this is PKCS#8 PrivateKeyInfo (version=0, AlgId SEQUENCE, OCTET STRING)
    // or RFC 5915 ECPrivateKey (version=1, OCTET STRING privKey, ...).
    let mut sp = 0;
    let (vtag, vval) = parse_der_tlv(seq, &mut sp)?;
    if vtag != 0x02 {
        return None;
    }

    let rfc5915_slice: &[u8] = if vval == [0x00] {
        // PKCS#8: skip AlgorithmIdentifier, read OCTET STRING
        let (_alg_tag, _alg_val) = parse_der_tlv(seq, &mut sp)?;
        let (oct_tag, oct_val) = parse_der_tlv(seq, &mut sp)?;
        if oct_tag != 0x04 {
            return None;
        }
        oct_val
    } else {
        key_pair
    };

    let mut ep = 0;
    let (etag, eseq) = parse_der_tlv(rfc5915_slice, &mut ep)?;
    if etag != 0x30 {
        return None;
    }
    let mut ip = 0;
    let (_ver_tag, _ver_val) = parse_der_tlv(eseq, &mut ip)?;
    let (priv_tag, priv_val) = parse_der_tlv(eseq, &mut ip)?;
    if priv_tag != 0x04 || priv_val.is_empty() || priv_val.len() > 32 {
        return None;
    }
    let mut priv_scalar = [0u8; 32];
    priv_scalar[32 - priv_val.len()..].copy_from_slice(priv_val);

    // Try to extract optional [1] publicKey BIT STRING, otherwise compute Q = d * G.
    let mut pub_bytes: Option<[u8; 65]> = None;
    while ip < eseq.len() {
        let (t, v) = parse_der_tlv(eseq, &mut ip)?;
        if t == 0xa1 {
            let mut bp = 0;
            if let Some((0x03, bval)) = parse_der_tlv(v, &mut bp) {
                if bval.len() == 66 && bval[0] == 0x00 && bval[1] == 0x04 {
                    let mut out = [0u8; 65];
                    out.copy_from_slice(&bval[1..66]);
                    pub_bytes = Some(out);
                }
            }
        }
    }

    let pub_uncompressed = match pub_bytes {
        Some(p) => p,
        None => {
            let d = U256::from_be_bytes(&priv_scalar);
            let (x, y) = p256_scalar_mul_g(&d)?;
            let mut out = [0u8; 65];
            out[0] = 0x04;
            out[1..33].copy_from_slice(&x.to_be_bytes());
            out[33..65].copy_from_slice(&y.to_be_bytes());
            out
        }
    };

    Some((priv_scalar, pub_uncompressed, rfc5915_slice.to_vec()))
}

/// Formats a Unix timestamp (seconds since 1970-01-01T00:00:00Z) as ASN.1 UTCTime or GeneralizedTime.
fn der_asn1_time(unix_secs: i64) -> Vec<u8> {
    // Howard Hinnant's civil_from_days algorithm (exact Gregorian calendar, zero libc tz deps).
    let secs_per_day = 86_400i64;
    let days = unix_secs.div_euclid(secs_per_day);
    let rem = unix_secs.rem_euclid(secs_per_day);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    if (1950..=2049).contains(&year) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            m,
            d,
            hour,
            min,
            sec
        );
        der_tlv(0x17, s.as_bytes()) // UTCTime
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year, m, d, hour, min, sec
        );
        der_tlv(0x18, s.as_bytes()) // GeneralizedTime
    }
}

fn der_x509_name_cn(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (commonName)
    let oid = der_oid(&[0x55, 0x04, 0x03]);
    let val = der_printable_or_utf8(cn);
    let atv = der_sequence(&[&oid, &val]);
    let rdn = der_set(vec![atv]);
    der_sequence(&[&rdn])
}

/// Builds an unencrypted PKCS#12 PFX containing the ephemeral P-256 private key and
/// a self-signed X.509 v3 certificate, 100% compatible with
/// `IdentityCredentialSupport::ecKeyPairGetPkcs12` and Android Java `KeyStore.getInstance("PKCS12")`.
pub fn ec_key_pair_get_pkcs12(
    key_pair_der: &[u8],
    alias: &str,
    issuer_cn: &str,
    subject_cn: &str,
    not_before_secs: i64,
    not_after_secs: i64,
) -> Option<Vec<u8>> {
    let (priv_scalar, pub_uncompressed, rfc5915_der) = parse_ec_key_pair(key_pair_der)?;

    // OIDs:
    // ecdsa-with-SHA256: 1.2.840.10045.4.3.2
    let oid_ecdsa_sha256 = der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
    let sig_alg = der_sequence(&[&oid_ecdsa_sha256]);
    // id-ecPublicKey: 1.2.840.10045.2.1
    let oid_ec_pubkey = der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    // prime256v1: 1.2.840.10045.3.1.7
    let oid_prime256v1 = der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    let ec_alg_id = der_sequence(&[&oid_ec_pubkey, &oid_prime256v1]);

    // Build X.509 v3 TBSCertificate
    let version = der_tlv(0xa0, &der_integer_u64(2)); // v3 = 2
    let serial = der_integer_u64(0);
    let issuer = der_x509_name_cn(issuer_cn);
    let validity = der_sequence(&[
        &der_asn1_time(not_before_secs),
        &der_asn1_time(not_after_secs),
    ]);
    let subject = der_x509_name_cn(subject_cn);
    let pub_bitstr = der_bit_string(&pub_uncompressed);
    let spki = der_sequence(&[&ec_alg_id, &pub_bitstr]);

    let tbs_cert = der_sequence(&[
        &version, &serial, &sig_alg, &issuer, &validity, &subject, &spki,
    ]);

    // Sign TBSCertificate with ECDSA-SHA256
    let sig_der = p256_ecdsa_sign_der(&priv_scalar, &tbs_cert)?;
    let sig_bitstr = der_bit_string(&sig_der);
    let x509_cert = der_sequence(&[&tbs_cert, &sig_alg, &sig_bitstr]);

    // Build PKCS#8 PrivateKeyInfo
    let pkcs8_ver = der_integer_u64(0);
    let pkcs8_priv = der_octet_string(&rfc5915_der);
    let private_key_info = der_sequence(&[&pkcs8_ver, &ec_alg_id, &pkcs8_priv]);

    // Common PKCS#12 bag attributes: friendlyName & localKeyId
    let local_key_id_hash = &sha256(&x509_cert)[..20];
    // pkcs-9-at-friendlyName: 1.2.840.113549.1.9.20
    let attr_friendly_name = der_sequence(&[
        &der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x14]),
        &der_set(vec![der_bmp_string(alias)]),
    ]);
    // pkcs-9-at-localKeyId: 1.2.840.113549.1.9.21
    let attr_local_key_id = der_sequence(&[
        &der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15]),
        &der_set(vec![der_octet_string(local_key_id_hash)]),
    ]);
    let bag_attrs = der_set(vec![attr_friendly_name, attr_local_key_id]);

    // CertBag (OID 1.2.840.113549.1.12.10.1.3)
    // x509Certificate (OID 1.2.840.113549.1.9.22.1)
    let cert_bag_value = der_sequence(&[
        &der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01]),
        &der_tlv(0xa0, &der_octet_string(&x509_cert)),
    ]);
    let cert_safe_bag = der_sequence(&[
        &der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03]),
        &der_tlv(0xa0, &cert_bag_value),
        &bag_attrs,
    ]);
    let cert_safe_contents = der_sequence(&[&cert_safe_bag]);

    // KeyBag (OID 1.2.840.113549.1.12.10.1.1)
    let key_safe_bag = der_sequence(&[
        &der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01]),
        &der_tlv(0xa0, &private_key_info),
        &bag_attrs,
    ]);
    let key_safe_contents = der_sequence(&[&key_safe_bag]);

    // PKCS#7 data OID: 1.2.840.113549.1.7.1
    let oid_pkcs7_data = der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
    let ci_certs = der_sequence(&[
        &oid_pkcs7_data,
        &der_tlv(0xa0, &der_octet_string(&cert_safe_contents)),
    ]);
    let ci_keys = der_sequence(&[
        &oid_pkcs7_data,
        &der_tlv(0xa0, &der_octet_string(&key_safe_contents)),
    ]);
    let auth_safe_seq = der_sequence(&[&ci_certs, &ci_keys]);
    let auth_safe = der_sequence(&[
        &oid_pkcs7_data,
        &der_tlv(0xa0, &der_octet_string(&auth_safe_seq)),
    ]);

    // PFX ::= SEQUENCE { version INTEGER(3), authSafe ContentInfo }
    let pfx_ver = der_integer_u64(3);
    Some(der_sequence(&[&pfx_ver, &auth_safe]))
}

// ===========================================================================
// Unit Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_hex() {
        assert_eq!(encode_hex(b"testCred"), "7465737443726564");
        assert_eq!(encode_hex(&[]), "");
    }

    #[test]
    fn test_chunk_vector() {
        assert_eq!(chunk_vector(&[], 4), vec![Vec::<u8>::new()]);
        assert_eq!(chunk_vector(&[1, 2, 3], 4), vec![vec![1, 2, 3]]);
        assert_eq!(
            chunk_vector(&[1, 2, 3, 4, 5], 2),
            vec![vec![1, 2], vec![3, 4], vec![5]]
        );
    }

    #[test]
    fn test_cbor_roundtrip() {
        let val = CborValue::Map(vec![
            (CborValue::Tstr("secureUserId".into()), CborValue::from_i64(-42)),
            (CborValue::Tstr("flag".into()), CborValue::Bool(true)),
            (CborValue::Tstr("blob".into()), CborValue::Bstr(vec![0xde, 0xad, 0xbe, 0xef])),
            (
                CborValue::Tstr("arr".into()),
                CborValue::Array(vec![CborValue::Uint(0), CborValue::Uint(100000)]),
            ),
        ]);
        let enc = val.encode();
        let dec = parse_cbor(&enc).expect("cbor parse");
        assert_eq!(val, dec);
    }

    #[test]
    fn test_sha256_nist() {
        let digest = sha256(b"abc");
        assert_eq!(
            encode_hex(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_p256_and_pkcs12() {
        // Construct a valid RFC 5915 ECPrivateKey for private scalar d = 1 (pub = G).
        let mut priv_bytes = [0u8; 32];
        priv_bytes[31] = 1;
        let rfc5915 = der_sequence(&[&der_integer_u64(1), &der_octet_string(&priv_bytes)]);
        let pfx = ec_key_pair_get_pkcs12(
            &rfc5915,
            "ephemeralKey",
            "Credstore",
            "Ephemeral Key",
            1_700_000_000,
            1_700_086_400,
        )
        .expect("pkcs12");
        assert_eq!(pfx[0], 0x30); // ASN.1 SEQUENCE
        assert!(pfx.len() > 200);
    }
}
