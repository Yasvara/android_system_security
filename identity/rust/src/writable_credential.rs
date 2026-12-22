// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `android.security.identity.IWritableCredential` Binder server implementation
//! (100% parity with `WritableCredential.cpp`).

#![allow(dead_code)]

use std::ffi::{c_void, CString};
use std::sync::{Arc, Mutex, OnceLock};

use crate::binder_ffi::{
    binder_status_t, calling_uid, read_bool, read_byte_vec, read_i32, read_i32_vec, read_i64,
    read_parcelable_vec, read_string, write_byte_vec, write_service_error, write_status_ok,
    AIBinder, AIBinder_Class, AIBinder_Class_define, AIBinder_getUserData, AIBinder_new, AParcel,
    AParcel_getDataPosition, BinderRef, ServiceError, ServiceResult, SyncBinderClass,
    FIRST_CALL_TRANSACTION, STATUS_BAD_VALUE, STATUS_OK, STATUS_UNKNOWN_TRANSACTION,
};
use crate::credential::Credential;
use crate::credential_data::{CredentialData, EntryData};
use crate::credential_store::ERROR_GENERIC;
use crate::hal_client::{
    gather_attestation_application_id, HalWritableIdentityCredential, HardwareInformation,
};
use crate::proto::{certificate_chain_join, chunk_vector, parse_cbor, CborValue};

pub const DESC_WRITABLE_CREDENTIAL: &str = "android.security.identity.IWritableCredential";

const TX_GET_CREDENTIAL_KEY_CERTIFICATE_CHAIN: u32 = FIRST_CALL_TRANSACTION;
const TX_PERSONALIZE: u32 = FIRST_CALL_TRANSACTION + 1;

#[derive(Clone, Debug, Default)]
pub struct AccessControlProfileParcel {
    pub id: i32,
    pub reader_certificate: Vec<u8>,
    pub user_authentication_required: bool,
    pub user_authentication_timeout_millis: i64,
}

#[derive(Clone, Debug, Default)]
pub struct EntryParcel {
    pub name: String,
    pub value: Vec<u8>,
    pub access_control_profile_ids: Vec<i32>,
}

#[derive(Clone, Debug, Default)]
pub struct EntryNamespaceParcel {
    pub namespace_name: String,
    pub entries: Vec<EntryParcel>,
}

struct WritableState {
    attestation_certificate: Vec<u8>,
    key_count: i32,
    max_uses_per_key: i32,
    min_valid_time_millis: i64,
    credential_to_reload: Option<Arc<Credential>>,
}

pub struct WritableCredential {
    data_path: String,
    credential_name: String,
    doc_type: String,
    is_update: bool,
    hw_info: HardwareInformation,
    hal_binder: HalWritableIdentityCredential,
    state: Mutex<WritableState>,
}

impl WritableCredential {
    pub fn new(
        data_path: String,
        credential_name: String,
        doc_type: String,
        is_update: bool,
        hw_info: HardwareInformation,
        hal_binder: HalWritableIdentityCredential,
    ) -> Arc<Self> {
        Arc::new(Self {
            data_path,
            credential_name,
            doc_type,
            is_update,
            hw_info,
            hal_binder,
            state: Mutex::new(WritableState {
                attestation_certificate: Vec::new(),
                key_count: 0,
                max_uses_per_key: 1,
                min_valid_time_millis: 0,
                credential_to_reload: None,
            }),
        })
    }

    pub fn set_attestation_certificate(&self, cert: Vec<u8>) {
        self.state.lock().unwrap().attestation_certificate = cert;
    }

    pub fn set_available_authentication_keys(
        &self,
        key_count: i32,
        max_uses_per_key: i32,
        min_valid_time_millis: i64,
    ) {
        let mut st = self.state.lock().unwrap();
        st.key_count = key_count;
        st.max_uses_per_key = max_uses_per_key;
        st.min_valid_time_millis = min_valid_time_millis;
    }

    pub fn set_credential_to_reload_when_updated(&self, cred: Arc<Credential>) {
        self.state.lock().unwrap().credential_to_reload = Some(cred);
    }

    fn ensure_attestation_certificate_exists(&self, challenge: &[u8]) -> ServiceResult<Vec<u8>> {
        {
            let st = self.state.lock().unwrap();
            if !st.attestation_certificate.is_empty() {
                return Ok(st.attestation_certificate.clone());
            }
        }

        let uid = calling_uid();
        let asn1_aaid = gather_attestation_application_id(uid).ok_or_else(|| {
            eprintln!("credstore: Failed gathering AttestationApplicationId");
            ServiceError::service_specific(
                ERROR_GENERIC,
                "Failed gathering AttestionApplicationId",
            )
        })?;

        let cert_chain = self
            .hal_binder
            .get_attestation_certificate(&asn1_aaid, challenge)
            .map_err(|e| {
                eprintln!("credstore: Error calling getAttestationCertificate()");
                e.to_generic_error()
            })?;

        let joined = certificate_chain_join(&cert_chain);
        self.state.lock().unwrap().attestation_certificate = joined.clone();
        Ok(joined)
    }

    pub fn get_credential_key_certificate_chain(
        &self,
        challenge: &[u8],
    ) -> ServiceResult<Vec<u8>> {
        if self.is_update {
            return Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Cannot be called for an update",
            ));
        }
        self.ensure_attestation_certificate_exists(challenge)
    }

    fn calc_expected_proof_of_provisioning_size(
        &self,
        access_control_profiles: &[AccessControlProfileParcel],
        entry_namespaces: &[EntryNamespaceParcel],
    ) -> Option<usize> {
        let mut acp_array = Vec::with_capacity(access_control_profiles.len());
        for profile in access_control_profiles {
            let mut map = Vec::new();
            map.push((
                CborValue::Tstr("id".into()),
                CborValue::from_i32(profile.id),
            ));
            if !profile.reader_certificate.is_empty() {
                map.push((
                    CborValue::Tstr("readerCertificate".into()),
                    CborValue::Bstr(profile.reader_certificate.clone()),
                ));
            }
            if profile.user_authentication_required {
                map.push((
                    CborValue::Tstr("userAuthenticationRequired".into()),
                    CborValue::Bool(profile.user_authentication_required),
                ));
                map.push((
                    CborValue::Tstr("timeoutMillis".into()),
                    CborValue::from_i64(profile.user_authentication_timeout_millis),
                ));
            }
            acp_array.push(CborValue::Map(map));
        }

        let mut data_map = Vec::with_capacity(entry_namespaces.len());
        for ens in entry_namespaces {
            let mut entries_array = Vec::with_capacity(ens.entries.len());
            for entry in &ens.entries {
                let item_for_value = parse_cbor(&entry.value).ok()?;
                let acp_ids: Vec<CborValue> = entry
                    .access_control_profile_ids
                    .iter()
                    .map(|&id| CborValue::from_i32(id))
                    .collect();
                let entry_map = CborValue::Map(vec![
                    (
                        CborValue::Tstr("name".into()),
                        CborValue::Tstr(entry.name.clone()),
                    ),
                    (CborValue::Tstr("value".into()), item_for_value),
                    (
                        CborValue::Tstr("accessControlProfiles".into()),
                        CborValue::Array(acp_ids),
                    ),
                ]);
                entries_array.push(entry_map);
            }
            data_map.push((
                CborValue::Tstr(ens.namespace_name.clone()),
                CborValue::Array(entries_array),
            ));
        }

        let pop_array = CborValue::Array(vec![
            CborValue::Tstr("ProofOfProvisioning".into()),
            CborValue::Tstr(self.doc_type.clone()),
            CborValue::Array(acp_array),
            CborValue::Map(data_map),
            CborValue::Bool(false), // testCredential
        ]);
        Some(pop_array.encode().len())
    }

    pub fn personalize(
        &self,
        access_control_profiles: &[AccessControlProfileParcel],
        entry_namespaces: &[EntryNamespaceParcel],
        secure_user_id: i64,
    ) -> ServiceResult<Vec<u8>> {
        if !self.is_update {
            // Challenge cannot be empty.
            self.ensure_attestation_certificate_exists(&[0x00])?;
        }

        let uid = calling_uid();
        let mut data = CredentialData::new(&self.data_path, uid, &self.credential_name);
        data.set_secure_user_id(secure_user_id);

        let (attestation_cert, key_count, max_uses_per_key, min_valid_time_millis) = {
            let st = self.state.lock().unwrap();
            (
                st.attestation_certificate.clone(),
                st.key_count,
                st.max_uses_per_key,
                st.min_valid_time_millis,
            )
        };
        data.set_attestation_certificate(attestation_cert);

        let entry_counts: Vec<i32> = entry_namespaces
            .iter()
            .map(|ens| ens.entries.len() as i32)
            .collect();

        let expected_pop_size = self
            .calc_expected_proof_of_provisioning_size(access_control_profiles, entry_namespaces)
            .ok_or_else(|| {
                ServiceError::service_specific(ERROR_GENERIC, "Data is not valid CBOR")
            })?;

        // Non-fatal on V1 HAL.
        if self
            .hal_binder
            .set_expected_proof_of_provisioning_size(expected_pop_size as i32)
            .is_err()
        {
            eprintln!(
                "credstore: Failed setting expected ProofOfProvisioning size, assuming V1 HAL and continuing"
            );
        }

        self.hal_binder
            .start_personalization(access_control_profiles.len() as i32, &entry_counts)
            .map_err(|e| e.to_generic_error())?;

        for acp in access_control_profiles {
            let profile = self
                .hal_binder
                .add_access_control_profile(
                    acp.id,
                    &acp.reader_certificate,
                    acp.user_authentication_required,
                    acp.user_authentication_timeout_millis,
                    secure_user_id,
                )
                .map_err(|e| e.to_generic_error())?;
            data.add_secure_access_control_profile(profile);
        }

        let chunk_size = self.hw_info.data_chunk_size.max(1) as usize;
        for ens in entry_namespaces {
            for entry in &ens.entries {
                let chunks = chunk_vector(&entry.value, chunk_size);
                self.hal_binder
                    .begin_add_entry(
                        &entry.access_control_profile_ids,
                        &ens.namespace_name,
                        &entry.name,
                        entry.value.len() as i32,
                    )
                    .map_err(|e| e.to_generic_error())?;

                let mut encrypted_chunks = Vec::with_capacity(chunks.len());
                for chunk in &chunks {
                    let enc = self
                        .hal_binder
                        .add_entry_value(chunk)
                        .map_err(|e| e.to_generic_error())?;
                    encrypted_chunks.push(enc);
                }

                data.add_entry_data(
                    &ens.namespace_name,
                    &entry.name,
                    EntryData {
                        size: entry.value.len() as u64,
                        access_control_profile_ids: entry.access_control_profile_ids.clone(),
                        encrypted_chunks,
                    },
                );
            }
        }

        let (credential_data, proof_of_provisioning_sig) = self
            .hal_binder
            .finish_adding_entries()
            .map_err(|e| e.to_generic_error())?;

        data.set_credential_data(credential_data);
        data.set_available_authentication_keys(key_count, max_uses_per_key, min_valid_time_millis);

        if !data.save_to_disk() {
            return Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Error saving credential data to disk",
            ));
        }

        let to_reload = self.state.lock().unwrap().credential_to_reload.take();
        if let Some(cred) = to_reload {
            cred.writable_credential_personalized();
        }

        Ok(proof_of_provisioning_sig)
    }

    pub fn into_binder(self: Arc<Self>) -> Option<BinderRef> {
        let raw_ptr = Arc::into_raw(self) as *mut c_void;
        unsafe { BinderRef::from_raw(AIBinder_new(writable_credential_class(), raw_ptr)) }
    }
}

// ---------------------------------------------------------------------------
// Parcelable Deserializers
// ---------------------------------------------------------------------------

unsafe fn read_acp_parcel(
    p: *const AParcel,
    end_pos: i32,
) -> Result<AccessControlProfileParcel, binder_status_t> {
    let mut acp = AccessControlProfileParcel::default();
    if AParcel_getDataPosition(p) < end_pos {
        acp.id = read_i32(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        acp.reader_certificate = read_byte_vec(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        acp.user_authentication_required = read_bool(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        acp.user_authentication_timeout_millis = read_i64(p)?;
    }
    Ok(acp)
}

unsafe fn read_entry_parcel(p: *const AParcel, end_pos: i32) -> Result<EntryParcel, binder_status_t> {
    let mut ep = EntryParcel::default();
    if AParcel_getDataPosition(p) < end_pos {
        ep.name = read_string(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        ep.value = read_byte_vec(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        ep.access_control_profile_ids = read_i32_vec(p)?;
    }
    Ok(ep)
}

unsafe fn read_entry_namespace_parcel(
    p: *const AParcel,
    end_pos: i32,
) -> Result<EntryNamespaceParcel, binder_status_t> {
    let mut ens = EntryNamespaceParcel::default();
    if AParcel_getDataPosition(p) < end_pos {
        ens.namespace_name = read_string(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        ens.entries = read_parcelable_vec(p, |p, e| unsafe { read_entry_parcel(p, e) })?;
    }
    Ok(ens)
}

// ---------------------------------------------------------------------------
// AIBinder_Class Callbacks
// ---------------------------------------------------------------------------

unsafe extern "C" fn on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Arc::from_raw(user_data as *const WritableCredential));
    }
}

unsafe extern "C" fn on_transact(
    binder: *mut AIBinder,
    code: u32,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> binder_status_t {
    let ud = AIBinder_getUserData(binder);
    if ud.is_null() {
        return STATUS_BAD_VALUE;
    }
    let obj = &*(ud as *const WritableCredential);

    match code {
        TX_GET_CREDENTIAL_KEY_CERTIFICATE_CHAIN => {
            let challenge = match read_byte_vec(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match obj.get_credential_key_certificate_chain(&challenge) {
                Ok(cert) => {
                    let rc = write_status_ok(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    write_byte_vec(out_parcel, &cert)
                }
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        TX_PERSONALIZE => {
            let acps = match read_parcelable_vec(in_parcel, |p, e| unsafe { read_acp_parcel(p, e) }) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let namespaces = match read_parcelable_vec(in_parcel, |p, e| unsafe { read_entry_namespace_parcel(p, e) }) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let secure_user_id = match read_i64(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match obj.personalize(&acps, &namespaces, secure_user_id) {
                Ok(sig) => {
                    let rc = write_status_ok(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    write_byte_vec(out_parcel, &sig)
                }
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

fn writable_credential_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| {
        let cdesc = CString::new(DESC_WRITABLE_CREDENTIAL).unwrap();
        let clazz = unsafe {
            AIBinder_Class_define(
                cdesc.as_ptr(),
                Some(on_create),
                Some(on_destroy),
                Some(on_transact),
            )
        };
        SyncBinderClass::new(clazz)
    })
    .as_ptr()
}
