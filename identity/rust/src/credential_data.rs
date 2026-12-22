// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! On-disk CBOR credential persistence (`/data/misc/credstore/<uid>-<hex(name)>`),
//! 100% backward-compatible with AOSP C++ `CredentialData.cpp`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::hal_client::{HalIdentityCredential, SecureAccessControlProfile};
use crate::proto::{encode_hex, parse_cbor, CborValue};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EntryData {
    pub size: u64,
    pub access_control_profile_ids: Vec<i32>,
    pub encrypted_chunks: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AuthKeyData {
    pub certificate: Vec<u8>,
    pub key_blob: Vec<u8>,
    pub expiration_date_millis_since_epoch: i64,
    pub static_authentication_data: Vec<u8>,
    pub pending_certificate: Vec<u8>,
    pub pending_key_blob: Vec<u8>,
    pub use_count: i32,
}

#[derive(Clone, Debug)]
pub struct CredentialData {
    data_path: String,
    owner_uid: u32,
    name: String,
    file_name: String,

    secure_user_id: i64,
    credential_data: Vec<u8>,
    attestation_certificate: Vec<u8>,
    secure_access_control_profiles: Vec<SecureAccessControlProfile>,
    id_to_encrypted_chunks: BTreeMap<String, EntryData>,

    key_count: i32,
    max_uses_per_key: i32,
    min_valid_time_millis: i64,
    auth_key_datas: Vec<AuthKeyData>,
}

fn now_millis_since_epoch() -> Option<i64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs();
    let secs_i64 = i64::try_from(secs).ok()?;
    secs_i64.checked_mul(1000)
}

/// Atomically writes `data` to `path` via a unique sibling temp file, `fsync`, and `rename`.
/// Matches `Util.cpp::fileSetContents`.
pub fn file_set_contents(path: &str, data: &[u8]) -> bool {
    if path.len() + 24 >= 4096 {
        eprintln!("credstore: Path name too long");
        return false;
    }
    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = format!("{}.{:x}.{:x}.tmp", path, pid, seq);

    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("credstore: Error creating temp file for '{}': {}", path, e);
            return false;
        }
    };

    if let Err(e) = file.write_all(data) {
        eprintln!("credstore: Failed writing temp file for '{}': {}", path, e);
        let _ = fs::remove_file(&temp_path);
        return false;
    }

    if let Err(e) = file.sync_all() {
        eprintln!("credstore: Failed fsyncing temp file for '{}': {}", path, e);
        let _ = fs::remove_file(&temp_path);
        return false;
    }
    drop(file);

    if let Err(e) = fs::rename(&temp_path, path) {
        eprintln!("credstore: Error renaming temp file for '{}': {}", path, e);
        let _ = fs::remove_file(&temp_path);
        return false;
    }

    true
}

/// Reads all bytes from `path`, matching `Util.cpp::fileGetContents`.
pub fn file_get_contents(path: &str) -> Option<Vec<u8>> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("credstore: Error opening {}: {}", path, e);
            return None;
        }
    };
    let mut data = Vec::new();
    if let Err(e) = file.read_to_end(&mut data) {
        eprintln!("credstore: Failed reading from '{}': {}", path, e);
        return None;
    }
    Some(data)
}

impl CredentialData {
    /// Exact on-disk naming format: `<dataPath>/<ownerUid>-<lowercase_hex(name)>`.
    pub fn calculate_credential_file_name(data_path: &str, owner_uid: u32, name: &str) -> String {
        format!("{}/{}-{}", data_path, owner_uid as i32, encode_hex(name.as_bytes()))
    }

    pub fn new(data_path: &str, owner_uid: u32, name: &str) -> Self {
        let file_name = Self::calculate_credential_file_name(data_path, owner_uid, name);
        Self {
            data_path: data_path.to_string(),
            owner_uid,
            name: name.to_string(),
            file_name,
            secure_user_id: 0,
            credential_data: Vec::new(),
            attestation_certificate: Vec::new(),
            secure_access_control_profiles: Vec::new(),
            id_to_encrypted_chunks: BTreeMap::new(),
            key_count: 0,
            max_uses_per_key: 1,
            min_valid_time_millis: 0,
            auth_key_datas: Vec::new(),
        }
    }

    /// Returns `Some(true)` if exists, `Some(false)` if ENOENT, `None` on I/O error.
    pub fn credential_exists(data_path: &str, owner_uid: u32, name: &str) -> Option<bool> {
        let filename = Self::calculate_credential_file_name(data_path, owner_uid, name);
        match fs::metadata(&filename) {
            Ok(_) => Some(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(false),
            Err(e) => {
                eprintln!(
                    "credstore: Error getting information about {}: {}",
                    filename, e
                );
                None
            }
        }
    }

    /// Lists all credential names persisted on disk for a given `owner_uid`.
    pub fn list_credentials_for_uid(data_path: &str, owner_uid: u32) -> Vec<String> {
        let prefix = format!("{}-", owner_uid as i32);
        let mut names = Vec::new();
        let entries = match fs::read_dir(Path::new(data_path)) {
            Ok(rd) => rd,
            Err(_) => return names,
        };
        for entry in entries.flatten() {
            if let Ok(fname) = entry.file_name().into_string() {
                if let Some(hex_part) = fname.strip_prefix(&prefix) {
                    if let Some(decoded) = decode_hex_string(hex_part) {
                        names.push(decoded);
                    }
                }
            }
        }
        names
    }

    pub fn set_secure_user_id(&mut self, secure_user_id: i64) {
        self.secure_user_id = secure_user_id;
    }

    pub fn set_credential_data(&mut self, credential_data: Vec<u8>) {
        self.credential_data = credential_data;
    }

    pub fn set_attestation_certificate(&mut self, attestation_certificate: Vec<u8>) {
        self.attestation_certificate = attestation_certificate;
    }

    pub fn add_secure_access_control_profile(&mut self, sacp: SecureAccessControlProfile) {
        self.secure_access_control_profiles.push(sacp);
    }

    pub fn add_entry_data(&mut self, namespace_name: &str, entry_name: &str, data: EntryData) {
        let key = format!("{}:{}", namespace_name, entry_name);
        self.id_to_encrypted_chunks.insert(key, data);
    }

    pub fn get_secure_user_id(&self) -> i64 {
        self.secure_user_id
    }

    pub fn get_credential_data(&self) -> &[u8] {
        &self.credential_data
    }

    pub fn get_attestation_certificate(&self) -> &[u8] {
        &self.attestation_certificate
    }

    pub fn get_secure_access_control_profiles(&self) -> &[SecureAccessControlProfile] {
        &self.secure_access_control_profiles
    }

    pub fn has_entry_data(&self, namespace_name: &str, entry_name: &str) -> bool {
        let key = format!("{}:{}", namespace_name, entry_name);
        self.id_to_encrypted_chunks.contains_key(&key)
    }

    pub fn get_entry_data(&self, namespace_name: &str, entry_name: &str) -> Option<&EntryData> {
        let key = format!("{}:{}", namespace_name, entry_name);
        self.id_to_encrypted_chunks.get(&key)
    }

    pub fn get_auth_key_datas(&self) -> &[AuthKeyData] {
        &self.auth_key_datas
    }

    pub fn get_available_authentication_keys(&self) -> (i32, i32, i64) {
        (
            self.key_count,
            self.max_uses_per_key,
            self.min_valid_time_millis,
        )
    }

    pub fn set_available_authentication_keys(
        &mut self,
        key_count: i32,
        max_uses_per_key: i32,
        min_valid_time_millis: i64,
    ) {
        self.key_count = key_count.max(0);
        self.max_uses_per_key = max_uses_per_key;
        self.min_valid_time_millis = min_valid_time_millis;
        self.auth_key_datas
            .resize(self.key_count as usize, AuthKeyData::default());
    }

    /// Serializes to exact `cppbor::Map` layout used by AOSP `CredentialData::saveToDisk()`.
    pub fn encode_cbor(&self) -> Vec<u8> {
        let mut sacp_array = Vec::with_capacity(self.secure_access_control_profiles.len());
        for sacp in &self.secure_access_control_profiles {
            sacp_array.push(CborValue::Array(vec![
                CborValue::from_i32(sacp.id),
                CborValue::Bstr(sacp.reader_certificate.clone()),
                CborValue::Bool(sacp.user_authentication_required),
                CborValue::from_i64(sacp.timeout_millis),
                CborValue::from_i64(sacp.secure_user_id),
                CborValue::Bstr(sacp.mac.clone()),
            ]));
        }

        let mut encrypted_blobs_map = Vec::with_capacity(self.id_to_encrypted_chunks.len());
        for (ns_and_name, entry_data) in &self.id_to_encrypted_chunks {
            let chunks_array: Vec<CborValue> = entry_data
                .encrypted_chunks
                .iter()
                .map(|c| CborValue::Bstr(c.clone()))
                .collect();
            let ids_array: Vec<CborValue> = entry_data
                .access_control_profile_ids
                .iter()
                .map(|&id| CborValue::from_i32(id))
                .collect();
            let entry_data_array = CborValue::Array(vec![
                CborValue::Uint(entry_data.size),
                CborValue::Array(ids_array),
                CborValue::Array(chunks_array),
            ]);
            encrypted_blobs_map.push((CborValue::Tstr(ns_and_name.clone()), entry_data_array));
        }

        let mut auth_key_datas_array = Vec::with_capacity(self.auth_key_datas.len());
        for data in &self.auth_key_datas {
            auth_key_datas_array.push(CborValue::Array(vec![
                CborValue::Bstr(data.certificate.clone()),
                CborValue::Bstr(data.key_blob.clone()),
                CborValue::Bstr(data.static_authentication_data.clone()),
                CborValue::Bstr(data.pending_certificate.clone()),
                CborValue::Bstr(data.pending_key_blob.clone()),
                CborValue::from_i32(data.use_count),
                CborValue::from_i64(data.expiration_date_millis_since_epoch),
            ]));
        }

        let top_map = CborValue::Map(vec![
            (
                CborValue::Tstr("secureUserId".into()),
                CborValue::from_i64(self.secure_user_id),
            ),
            (
                CborValue::Tstr("credentialData".into()),
                CborValue::Bstr(self.credential_data.clone()),
            ),
            (
                CborValue::Tstr("attestationCertificate".into()),
                CborValue::Bstr(self.attestation_certificate.clone()),
            ),
            (
                CborValue::Tstr("secureAccessControlProfiles".into()),
                CborValue::Array(sacp_array),
            ),
            (
                CborValue::Tstr("entryData".into()),
                CborValue::Map(encrypted_blobs_map),
            ),
            (
                CborValue::Tstr("authKeyCount".into()),
                CborValue::from_i32(self.key_count),
            ),
            (
                CborValue::Tstr("maxUsesPerAuthKey".into()),
                CborValue::from_i32(self.max_uses_per_key),
            ),
            (
                CborValue::Tstr("minValidTimeMillis".into()),
                CborValue::from_i64(self.min_valid_time_millis),
            ),
            (
                CborValue::Tstr("authKeyData".into()),
                CborValue::Array(auth_key_datas_array),
            ),
        ]);

        top_map.encode()
    }

    pub fn save_to_disk(&self) -> bool {
        let encoded = self.encode_cbor();
        file_set_contents(&self.file_name, &encoded)
    }

    /// Loads from exact `cppbor::Map` format on disk (including Android 11 6-element
    /// `AuthKeyData` backward compatibility where `expirationDateMillisSinceEpoch` defaults
    /// to `i64::MAX`).
    pub fn load_from_disk(&mut self) -> bool {
        self.credential_data.clear();
        self.attestation_certificate.clear();
        self.secure_access_control_profiles.clear();
        self.id_to_encrypted_chunks.clear();
        self.auth_key_datas.clear();
        self.key_count = 0;
        self.max_uses_per_key = 1;
        self.min_valid_time_millis = 0;

        let raw = match file_get_contents(&self.file_name) {
            Some(d) => d,
            None => {
                eprintln!("credstore: Error loading data");
                return false;
            }
        };

        self.decode_cbor(&raw)
    }

    pub fn decode_cbor(&mut self, raw: &[u8]) -> bool {
        let root = match parse_cbor(raw) {
            Ok(v) => v,
            Err(msg) => {
                eprintln!(
                    "credstore: Data loaded from {} is not valid CBOR: {}",
                    self.file_name, msg
                );
                return false;
            }
        };

        let map = match root.as_map() {
            Some(m) => m,
            None => {
                eprintln!("credstore: Top-level item is not a map");
                return false;
            }
        };

        for (key_item, value_item) in map {
            let key = match key_item.as_tstr() {
                Some(s) => s,
                None => {
                    eprintln!("credstore: Key item in top-level map is not a tstr");
                    return false;
                }
            };

            match key {
                "secureUserId" => {
                    let Some(n) = value_item.as_i64() else {
                        eprintln!("credstore: Value for secureUserId is not a number");
                        return false;
                    };
                    self.secure_user_id = n;
                }
                "credentialData" => {
                    let Some(b) = value_item.as_bstr() else {
                        eprintln!("credstore: Value for credentialData is not a bstr");
                        return false;
                    };
                    self.credential_data = b.to_vec();
                }
                "attestationCertificate" => {
                    let Some(b) = value_item.as_bstr() else {
                        eprintln!("credstore: Value for attestationCertificate is not a bstr");
                        return false;
                    };
                    self.attestation_certificate = b.to_vec();
                }
                "secureAccessControlProfiles" => {
                    let Some(arr) = value_item.as_array() else {
                        eprintln!("credstore: Value for secureAccessControlProfiles is not an array");
                        return false;
                    };
                    for item in arr {
                        match parse_sacp(item) {
                            Some(sacp) => self.secure_access_control_profiles.push(sacp),
                            None => {
                                eprintln!("credstore: Error parsing SecureAccessControlProfile");
                                return false;
                            }
                        }
                    }
                }
                "entryData" => {
                    let Some(emap) = value_item.as_map() else {
                        eprintln!("credstore: Value for entryData is not a map");
                        return false;
                    };
                    for (ek, ev) in emap {
                        let Some(ec_id) = ek.as_tstr() else {
                            eprintln!("credstore: Key item in entryData map is not a tstr");
                            return false;
                        };
                        let Some(earr) = ev.as_array() else {
                            eprintln!("credstore: Value item in entryData map is not an array");
                            return false;
                        };
                        if earr.len() < 3 {
                            eprintln!("credstore: EntryData array has fewer than 3 elements");
                            return false;
                        }
                        let Some(entry_size) = earr[0].as_i64().map(|v| v as u64).or_else(|| earr[0].as_u64()) else {
                            eprintln!("credstore: Entry size not a number");
                            return false;
                        };
                        let Some(acp_ids) = parse_acp_ids(&earr[1]) else {
                            eprintln!("credstore: Error parsing access control profile ids");
                            return false;
                        };
                        let Some(chunks) = parse_encrypted_chunks(&earr[2]) else {
                            eprintln!("credstore: Error parsing encrypted chunks");
                            return false;
                        };
                        self.id_to_encrypted_chunks.insert(
                            ec_id.to_string(),
                            EntryData {
                                size: entry_size,
                                access_control_profile_ids: acp_ids,
                                encrypted_chunks: chunks,
                            },
                        );
                    }
                }
                "authKeyData" => {
                    let Some(arr) = value_item.as_array() else {
                        eprintln!("credstore: Value for authKeyData is not an array");
                        return false;
                    };
                    for item in arr {
                        match parse_auth_key_data(item) {
                            Some(akd) => self.auth_key_datas.push(akd),
                            None => {
                                eprintln!("credstore: Error parsing AuthKeyData");
                                return false;
                            }
                        }
                    }
                }
                "authKeyCount" => {
                    let Some(n) = value_item.as_i64() else {
                        eprintln!("credstore: Value for authKeyCount is not a number");
                        return false;
                    };
                    self.key_count = n as i32;
                }
                "maxUsesPerAuthKey" => {
                    let Some(n) = value_item.as_i64() else {
                        eprintln!("credstore: Value for maxUsesPerAuthKey is not a number");
                        return false;
                    };
                    self.max_uses_per_key = n as i32;
                }
                "minValidTimeMillis" => {
                    let Some(n) = value_item.as_i64() else {
                        eprintln!("credstore: Value for minValidTimeMillis is not a number");
                        return false;
                    };
                    self.min_valid_time_millis = n;
                }
                _ => {}
            }
        }

        if self.credential_data.is_empty() {
            eprintln!("credstore: Missing credentialData");
            return false;
        }
        if self.attestation_certificate.is_empty() {
            eprintln!("credstore: Missing attestationCertificate");
            return false;
        }
        if self.key_count < 0 || (self.key_count as usize) != self.auth_key_datas.len() {
            eprintln!(
                "credstore: keyCount={} != authKeyDatas.len()={}",
                self.key_count,
                self.auth_key_datas.len()
            );
            return false;
        }

        true
    }

    pub fn delete_credential(&self) -> bool {
        if let Err(e) = fs::remove_file(&self.file_name) {
            eprintln!("credstore: Error deleting {}: {}", self.file_name, e);
            return false;
        }
        true
    }

    fn find_auth_key_index(
        &self,
        allow_using_exhausted_keys: bool,
        allow_using_expired_keys: bool,
    ) -> Option<usize> {
        let now_millis = now_millis_since_epoch()?;
        let mut candidate: Option<usize> = None;

        for (idx, data) in self.auth_key_datas.iter().enumerate() {
            if now_millis > data.expiration_date_millis_since_epoch && !allow_using_expired_keys {
                continue;
            }
            if !data.certificate.is_empty() {
                match candidate {
                    None => candidate = Some(idx),
                    Some(cidx) if data.use_count < self.auth_key_datas[cidx].use_count => {
                        candidate = Some(idx);
                    }
                    _ => {}
                }
            }
        }

        let cidx = candidate?;
        if self.auth_key_datas[cidx].use_count >= self.max_uses_per_key
            && !allow_using_exhausted_keys
        {
            return None;
        }
        Some(cidx)
    }

    pub fn select_auth_key(
        &mut self,
        allow_using_exhausted_keys: bool,
        allow_using_expired_keys: bool,
        increment_usage_count: bool,
    ) -> Option<&AuthKeyData> {
        let idx = match self.find_auth_key_index(allow_using_exhausted_keys, false) {
            Some(i) => i,
            None => {
                if !allow_using_expired_keys {
                    return None;
                }
                self.find_auth_key_index(allow_using_exhausted_keys, true)?
            }
        };

        if increment_usage_count {
            self.auth_key_datas[idx].use_count += 1;
        }
        Some(&self.auth_key_datas[idx])
    }

    pub fn get_auth_keys_needing_certification(
        &mut self,
        hal_binder: &HalIdentityCredential,
    ) -> Option<Vec<Vec<u8>>> {
        let now_millis = now_millis_since_epoch()?;
        let mut keys_needing_cert = Vec::new();

        for data in &mut self.auth_key_datas {
            let key_exceed_use_count = data.use_count >= self.max_uses_per_key;
            let expiration_date_adjusted = data
                .expiration_date_millis_since_epoch
                .saturating_sub(self.min_valid_time_millis);
            let key_beyond_adjusted_expiration = now_millis > expiration_date_adjusted;
            let new_key_needed = data.certificate.is_empty()
                || key_exceed_use_count
                || key_beyond_adjusted_expiration;
            let mut certification_pending = !data.pending_certificate.is_empty();

            if new_key_needed && !certification_pending {
                match hal_binder.generate_signing_key_pair() {
                    Ok((signing_key_blob, signing_key_cert)) => {
                        data.pending_certificate = signing_key_cert;
                        data.pending_key_blob = signing_key_blob;
                        certification_pending = true;
                    }
                    Err(e) => {
                        eprintln!(
                            "credstore: Error generating signing key-pair: {}",
                            e.message()
                        );
                        return None;
                    }
                }
            }

            if certification_pending {
                keys_needing_cert.push(data.pending_certificate.clone());
            }
        }

        Some(keys_needing_cert)
    }

    pub fn store_static_authentication_data(
        &mut self,
        authentication_key: &[u8],
        expiration_date_millis_since_epoch: i64,
        static_auth_data: &[u8],
    ) -> bool {
        for data in &mut self.auth_key_datas {
            if data.pending_certificate == authentication_key {
                data.certificate = std::mem::take(&mut data.pending_certificate);
                data.key_blob = std::mem::take(&mut data.pending_key_blob);
                data.expiration_date_millis_since_epoch = expiration_date_millis_since_epoch;
                data.static_authentication_data = static_auth_data.to_vec();
                data.use_count = 0;
                return true;
            }
        }
        false
    }
}

fn parse_sacp(item: &CborValue) -> Option<SecureAccessControlProfile> {
    let arr = item.as_array()?;
    if arr.len() < 6 {
        return None;
    }
    Some(SecureAccessControlProfile {
        id: arr[0].as_i64()? as i32,
        reader_certificate: arr[1].as_bstr()?.to_vec(),
        user_authentication_required: arr[2].as_bool()?,
        timeout_millis: arr[3].as_i64()?,
        secure_user_id: arr[4].as_i64()?,
        mac: arr[5].as_bstr()?.to_vec(),
    })
}

fn parse_auth_key_data(item: &CborValue) -> Option<AuthKeyData> {
    let arr = item.as_array()?;
    if arr.len() < 6 {
        return None;
    }
    let expiration = if arr.len() >= 7 {
        arr[6].as_i64()?
    } else {
        i64::MAX
    };
    Some(AuthKeyData {
        certificate: arr[0].as_bstr()?.to_vec(),
        key_blob: arr[1].as_bstr()?.to_vec(),
        static_authentication_data: arr[2].as_bstr()?.to_vec(),
        pending_certificate: arr[3].as_bstr()?.to_vec(),
        pending_key_blob: arr[4].as_bstr()?.to_vec(),
        use_count: arr[5].as_i64()? as i32,
        expiration_date_millis_since_epoch: expiration,
    })
}

fn parse_acp_ids(item: &CborValue) -> Option<Vec<i32>> {
    let arr = item.as_array()?;
    let mut ids = Vec::with_capacity(arr.len());
    for elem in arr {
        ids.push(elem.as_i64()? as i32);
    }
    Some(ids)
}

fn parse_encrypted_chunks(item: &CborValue) -> Option<Vec<Vec<u8>>> {
    let arr = item.as_array()?;
    let mut chunks = Vec::with_capacity(arr.len());
    for elem in arr {
        chunks.push(elem.as_bstr()?.to_vec());
    }
    Some(chunks)
}

fn decode_hex_string(hex: &str) -> Option<String> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credential_data_cbor_roundtrip() {
        let mut cd = CredentialData::new("/tmp", 10123, "my_mdl");
        assert_eq!(
            CredentialData::calculate_credential_file_name("/tmp", 10123, "my_mdl"),
            "/tmp/10123-6d795f6d646c"
        );
        cd.set_secure_user_id(9988776655);
        cd.set_credential_data(vec![1, 2, 3, 4]);
        cd.set_attestation_certificate(vec![0x30, 0x82, 0x01]);
        cd.add_secure_access_control_profile(SecureAccessControlProfile {
            id: 0,
            reader_certificate: vec![0xaa],
            user_authentication_required: true,
            timeout_millis: 30_000,
            secure_user_id: 9988776655,
            mac: vec![0xbb; 16],
        });
        cd.add_entry_data(
            "org.iso.18013.5.1",
            "family_name",
            EntryData {
                size: 12,
                access_control_profile_ids: vec![0],
                encrypted_chunks: vec![vec![0x11, 0x22, 0x33]],
            },
        );
        cd.set_available_authentication_keys(1, 5, 1000);
        let bytes = cd.encode_cbor();

        let mut loaded = CredentialData::new("/tmp", 10123, "my_mdl");
        assert!(loaded.decode_cbor(&bytes));
        assert_eq!(loaded.get_secure_user_id(), 9988776655);
        assert_eq!(loaded.get_credential_data(), &[1, 2, 3, 4]);
        assert_eq!(loaded.get_attestation_certificate(), &[0x30, 0x82, 0x01]);
        assert_eq!(loaded.get_secure_access_control_profiles().len(), 1);
        assert!(loaded.has_entry_data("org.iso.18013.5.1", "family_name"));
        assert_eq!(loaded.get_available_authentication_keys(), (1, 5, 1000));
    }
}
