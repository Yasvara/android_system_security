// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `android.security.identity.ICredential` Binder server implementation
//! (100% parity with `Credential.cpp`).

#![allow(dead_code)]

use std::ffi::{c_void, CString};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::binder_ffi::{
    binder_status_t, read_bool, read_byte_vec, read_i32, read_i64, read_parcelable_required,
    read_parcelable_vec, read_string, write_byte_vec, write_i32, write_i32_vec, write_i64,
    write_i64_vec, write_parcelable, write_parcelable_vec, write_service_error, write_status_ok,
    write_string, write_strong_binder, AIBinder, AIBinder_Class, AIBinder_Class_define,
    AIBinder_getUserData, AIBinder_new, AParcel, AParcel_getDataPosition, BinderRef, ServiceError,
    ServiceResult, SyncBinderClass, EX_SERVICE_SPECIFIC, FIRST_CALL_TRANSACTION, STATUS_BAD_VALUE,
    STATUS_OK, STATUS_UNKNOWN_TRANSACTION,
};
use crate::credential_data::CredentialData;
use crate::credential_store::{
    ERROR_AUTHENTICATION_KEY_NOT_FOUND, ERROR_CIPHER_SUITE_NOT_SUPPORTED,
    ERROR_EPHEMERAL_PUBLIC_KEY_NOT_FOUND, ERROR_GENERIC, ERROR_INVALID_ITEMS_REQUEST_MESSAGE,
    ERROR_INVALID_READER_SIGNATURE, ERROR_NOT_SUPPORTED, ERROR_NO_AUTHENTICATION_KEY_AVAILABLE,
    ERROR_SESSION_TRANSCRIPT_MISMATCH,
};
use crate::hal_client::{
    get_tokens_from_keystore2, HalIdentityCredential, HalIdentityCredentialStore,
    HalPresentationSession, HardwareAuthToken, HardwareInformation, RequestDataItem,
    RequestNamespace, VerificationToken, HAL_STATUS_CIPHER_SUITE_NOT_SUPPORTED,
    HAL_STATUS_EPHEMERAL_PUBLIC_KEY_NOT_FOUND, HAL_STATUS_INVALID_ITEMS_REQUEST_MESSAGE,
    HAL_STATUS_NOT_IN_REQUEST_MESSAGE, HAL_STATUS_NO_ACCESS_CONTROL_PROFILES,
    HAL_STATUS_READER_AUTHENTICATION_FAILED, HAL_STATUS_READER_SIGNATURE_CHECK_FAILED,
    HAL_STATUS_SESSION_TRANSCRIPT_MISMATCH, HAL_STATUS_USER_AUTHENTICATION_FAILED,
    SECURITY_LEVEL_SOFTWARE,
};
use crate::proto::{ec_key_pair_get_pkcs12, extract_doc_type};
use crate::writable_credential::WritableCredential;

pub const DESC_CREDENTIAL: &str = "android.security.identity.ICredential";

// ResultEntryParcel status constants (ICredential.aidl)
pub const RESULT_STATUS_OK: i32 = 0;
pub const RESULT_STATUS_NO_SUCH_ENTRY: i32 = 1;
pub const RESULT_STATUS_NOT_REQUESTED: i32 = 2;
pub const RESULT_STATUS_NOT_IN_REQUEST_MESSAGE: i32 = 3;
pub const RESULT_STATUS_USER_AUTHENTICATION_FAILED: i32 = 4;
pub const RESULT_STATUS_READER_AUTHENTICATION_FAILED: i32 = 5;
pub const RESULT_STATUS_NO_ACCESS_CONTROL_PROFILES: i32 = 6;

// ICredential.aidl transaction codes (1..=15)
const TX_CREATE_EPHEMERAL_KEY_PAIR: u32 = FIRST_CALL_TRANSACTION;
const TX_SET_READER_EPHEMERAL_PUBLIC_KEY: u32 = FIRST_CALL_TRANSACTION + 1;
const TX_DELETE_CREDENTIAL: u32 = FIRST_CALL_TRANSACTION + 2;
const TX_DELETE_WITH_CHALLENGE: u32 = FIRST_CALL_TRANSACTION + 3;
const TX_PROVE_OWNERSHIP: u32 = FIRST_CALL_TRANSACTION + 4;
const TX_GET_CREDENTIAL_KEY_CERTIFICATE_CHAIN: u32 = FIRST_CALL_TRANSACTION + 5;
const TX_SELECT_AUTH_KEY: u32 = FIRST_CALL_TRANSACTION + 6;
const TX_GET_ENTRIES: u32 = FIRST_CALL_TRANSACTION + 7;
const TX_SET_AVAILABLE_AUTHENTICATION_KEYS: u32 = FIRST_CALL_TRANSACTION + 8;
const TX_GET_AUTH_KEYS_NEEDING_CERTIFICATION: u32 = FIRST_CALL_TRANSACTION + 9;
const TX_STORE_STATIC_AUTHENTICATION_DATA: u32 = FIRST_CALL_TRANSACTION + 10;
const TX_STORE_STATIC_AUTHENTICATION_DATA_WITH_EXPIRATION: u32 = FIRST_CALL_TRANSACTION + 11;
const TX_GET_AUTHENTICATION_DATA_USAGE_COUNT: u32 = FIRST_CALL_TRANSACTION + 12;
const TX_GET_AUTHENTICATION_DATA_EXPIRATIONS: u32 = FIRST_CALL_TRANSACTION + 13;
const TX_UPDATE: u32 = FIRST_CALL_TRANSACTION + 14;

#[derive(Clone, Debug, Default)]
pub struct RequestNamespaceParcel {
    pub namespace_name: String,
    pub entries: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ResultEntryParcel {
    pub status: i32,
    pub name: String,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct ResultNamespaceParcel {
    pub namespace_name: String,
    pub entries: Vec<ResultEntryParcel>,
}

#[derive(Clone, Debug, Default)]
pub struct GetEntriesResultParcel {
    pub result_namespaces: Vec<ResultNamespaceParcel>,
    pub device_name_spaces: Vec<u8>,
    pub mac: Vec<u8>,
    pub static_authentication_data: Vec<u8>,
    pub signature: Vec<u8>,
}

struct CredentialState {
    selected_challenge: i64,
    hal_binder: Option<HalIdentityCredential>,
    selected_auth_key: bool,
    selected_auth_key_signing_key_blob: Vec<u8>,
    selected_auth_key_static_auth_data: Vec<u8>,
}

pub struct Credential {
    cipher_suite: i32,
    data_path: String,
    credential_name: String,
    calling_uid: u32,
    hw_info: HardwareInformation,
    hal_store_binder: HalIdentityCredentialStore,
    hal_session_binder: Option<HalPresentationSession>,
    hal_api_version: i32,
    state: Mutex<CredentialState>,
}

impl Credential {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cipher_suite: i32,
        data_path: String,
        credential_name: String,
        calling_uid: u32,
        hw_info: HardwareInformation,
        hal_store_binder: HalIdentityCredentialStore,
        hal_session_binder: Option<HalPresentationSession>,
        hal_api_version: i32,
    ) -> Arc<Self> {
        Arc::new(Self {
            cipher_suite,
            data_path,
            credential_name,
            calling_uid,
            hw_info,
            hal_store_binder,
            hal_session_binder,
            hal_api_version,
            state: Mutex::new(CredentialState {
                selected_challenge: 0,
                hal_binder: None,
                selected_auth_key: false,
                selected_auth_key_signing_key_blob: Vec::new(),
                selected_auth_key_static_auth_data: Vec::new(),
            }),
        })
    }

    pub fn ensure_or_replace_hal_binder(&self) -> ServiceResult<()> {
        let mut data = CredentialData::new(&self.data_path, self.calling_uid, &self.credential_name);
        if !data.load_from_disk() {
            eprintln!("credstore: Error loading data for credential");
            return Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Error loading data for credential",
            ));
        }

        if self.hal_session_binder.is_none() {
            match self
                .hal_store_binder
                .get_credential(self.cipher_suite, data.get_credential_data())
            {
                Ok(hal) => {
                    self.state.lock().unwrap().hal_binder = Some(hal);
                }
                Err(e) => {
                    if e.exception_code() == EX_SERVICE_SPECIFIC
                        && e.service_specific_code() == Some(HAL_STATUS_CIPHER_SUITE_NOT_SUPPORTED)
                    {
                        return Err(e.to_credstore_error(ERROR_CIPHER_SUITE_NOT_SUPPORTED));
                    }
                    eprintln!("credstore: Error getting HAL binder: {}", e.message());
                    return Err(ServiceError::service_specific(ERROR_GENERIC, ""));
                }
            }
        }
        Ok(())
    }

    pub fn writable_credential_personalized(&self) {
        if let Err(e) = self.ensure_or_replace_hal_binder() {
            eprintln!("credstore: Error reloading credential: {}", e.message());
        }
    }

    fn require_non_session(&self) -> ServiceResult<()> {
        if self.hal_session_binder.is_some() {
            Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Cannot be used with session",
            ))
        } else {
            Ok(())
        }
    }

    fn load_data(&self) -> ServiceResult<CredentialData> {
        let mut data = CredentialData::new(&self.data_path, self.calling_uid, &self.credential_name);
        if !data.load_from_disk() {
            eprintln!("credstore: Error loading data for credential");
            return Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Error loading data for credential",
            ));
        }
        Ok(data)
    }

    fn get_hal_binder(&self) -> ServiceResult<HalIdentityCredential> {
        self.state
            .lock()
            .unwrap()
            .hal_binder
            .clone()
            .ok_or_else(|| ServiceError::service_specific(ERROR_GENERIC, "Missing HAL binder"))
    }

    fn ensure_challenge(&self) -> Result<i64, ()> {
        {
            let st = self.state.lock().unwrap();
            if st.selected_challenge != 0 {
                return Ok(st.selected_challenge);
            }
        }

        let challenge = if let Some(ref session) = self.hal_session_binder {
            session.get_auth_challenge().map_err(|e| {
                eprintln!(
                    "credstore: Error getting challenge from session: {}",
                    e.message()
                );
            })?
        } else {
            let hal = self.get_hal_binder().map_err(|_| ())?;
            hal.create_auth_challenge().map_err(|e| {
                eprintln!("credstore: Error getting challenge: {}", e.message());
            })?
        };

        if challenge == 0 {
            eprintln!("credstore: Returned challenge is 0 (bug in HAL or TA)");
            return Err(());
        }

        self.state.lock().unwrap().selected_challenge = challenge;
        Ok(challenge)
    }

    pub fn create_ephemeral_key_pair(&self) -> ServiceResult<Vec<u8>> {
        self.require_non_session()?;
        let hal = self.get_hal_binder()?;
        let key_pair = hal
            .create_ephemeral_key_pair()
            .map_err(|e| e.to_generic_error())?;

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        ec_key_pair_get_pkcs12(
            &key_pair,
            "ephemeralKey",
            "Credstore",
            "Ephemeral Key",
            now_secs,
            now_secs + 24 * 60 * 60,
        )
        .ok_or_else(|| {
            ServiceError::service_specific(
                ERROR_GENERIC,
                "Error creating PKCS#12 structure for key pair",
            )
        })
    }

    pub fn set_reader_ephemeral_public_key(&self, public_key: &[u8]) -> ServiceResult<()> {
        self.require_non_session()?;
        let hal = self.get_hal_binder()?;
        hal.set_reader_ephemeral_public_key(public_key)
            .map_err(|e| e.to_generic_error())
    }

    pub fn delete_credential(&self) -> ServiceResult<Vec<u8>> {
        self.require_non_session()?;
        let data = self.load_data()?;
        let hal = self.get_hal_binder()?;
        let sig = hal.delete_credential().map_err(|e| e.to_generic_error())?;
        if !data.delete_credential() {
            return Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Error deleting credential data on disk",
            ));
        }
        Ok(sig)
    }

    pub fn delete_with_challenge(&self, challenge: &[u8]) -> ServiceResult<Vec<u8>> {
        if self.hal_api_version < 3 {
            return Err(ServiceError::service_specific(
                ERROR_NOT_SUPPORTED,
                "Not implemented by HAL",
            ));
        }
        self.require_non_session()?;
        let data = self.load_data()?;
        let hal = self.get_hal_binder()?;
        let sig = hal
            .delete_credential_with_challenge(challenge)
            .map_err(|e| e.to_generic_error())?;
        if !data.delete_credential() {
            return Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Error deleting credential data on disk",
            ));
        }
        Ok(sig)
    }

    pub fn prove_ownership(&self, challenge: &[u8]) -> ServiceResult<Vec<u8>> {
        if self.hal_api_version < 3 {
            return Err(ServiceError::service_specific(
                ERROR_NOT_SUPPORTED,
                "Not implemented by HAL",
            ));
        }
        self.require_non_session()?;
        let hal = self.get_hal_binder()?;
        hal.prove_ownership(challenge)
            .map_err(|e| e.to_generic_error())
    }

    pub fn get_credential_key_certificate_chain(&self) -> ServiceResult<Vec<u8>> {
        self.require_non_session()?;
        let data = self.load_data()?;
        Ok(data.get_attestation_certificate().to_vec())
    }

    pub fn select_auth_key(
        &self,
        allow_using_exhausted_keys: bool,
        allow_using_expired_keys: bool,
        increment_usage_count: bool,
    ) -> ServiceResult<i64> {
        self.require_non_session()?;
        let mut data = self.load_data()?;
        if data
            .select_auth_key(
                allow_using_exhausted_keys,
                allow_using_expired_keys,
                increment_usage_count,
            )
            .is_none()
        {
            return Err(ServiceError::service_specific(
                ERROR_NO_AUTHENTICATION_KEY_AVAILABLE,
                "No suitable authentication key available",
            ));
        }
        self.ensure_challenge().map_err(|_| {
            ServiceError::service_specific(
                ERROR_GENERIC,
                "Error getting challenge (bug in HAL or TA)",
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn get_entries(
        &self,
        request_message: &[u8],
        request_namespaces: &[RequestNamespaceParcel],
        session_transcript: &[u8],
        reader_signature: &[u8],
        allow_using_exhausted_keys: bool,
        allow_using_expired_keys: bool,
        increment_usage_count: bool,
    ) -> ServiceResult<GetEntriesResultParcel> {
        let mut data = self.load_data()?;

        let hal_binder = if let Some(ref session) = self.hal_session_binder {
            if self.state.lock().unwrap().hal_binder.is_some() {
                return Err(ServiceError::service_specific(
                    ERROR_GENERIC,
                    "Unexpected HAL binder for session",
                ));
            }
            match session.get_credential(data.get_credential_data()) {
                Ok(h) => h,
                Err(e) => {
                    if e.exception_code() == EX_SERVICE_SPECIFIC
                        && e.service_specific_code() == Some(HAL_STATUS_CIPHER_SUITE_NOT_SUPPORTED)
                    {
                        return Err(e.to_credstore_error(ERROR_CIPHER_SUITE_NOT_SUPPORTED));
                    }
                    eprintln!("credstore: Error getting HAL binder from session");
                    return Err(ServiceError::service_specific(ERROR_GENERIC, ""));
                }
            }
        } else {
            self.get_hal_binder()?
        };

        let all_profiles = data.get_secure_access_control_profiles().to_vec();
        for profile in &all_profiles {
            if profile.id < 0 || profile.id >= 32 {
                return Err(ServiceError::service_specific(
                    ERROR_GENERIC,
                    "Invalid accessProfileId in profile (must be between 0 and 31)",
                ));
            }
        }

        let mut include_profile = [false; 32];
        let mut request_counts = Vec::with_capacity(request_namespaces.len());
        for rns in request_namespaces {
            let mut num_entries_in_ns = 0i32;
            for entry_name in &rns.entries {
                if data.has_entry_data(&rns.namespace_name, entry_name) {
                    num_entries_in_ns += 1;
                }
                if let Some(edata) = data.get_entry_data(&rns.namespace_name, entry_name) {
                    for &id in &edata.access_control_profile_ids {
                        if !(0..32).contains(&id) {
                            return Err(ServiceError::service_specific(
                                ERROR_GENERIC,
                                "Invalid accessProfileId in entry (must be between 0 and 31)",
                            ));
                        }
                        include_profile[id as usize] = true;
                    }
                }
            }
            request_counts.push(num_entries_in_ns);
        }

        let selected_profiles: Vec<_> = all_profiles
            .into_iter()
            .filter(|p| include_profile[p.id as usize])
            .collect();

        let mut user_auth_needed = false;
        let mut auth_token_max_age_millis = 0i64;
        for profile in &selected_profiles {
            if profile.user_authentication_required {
                user_auth_needed = true;
                if profile.timeout_millis > auth_token_max_age_millis {
                    auth_token_max_age_millis = profile.timeout_millis;
                }
            }
        }

        let mut auth_token = HardwareAuthToken::default();
        let mut verification_token = VerificationToken {
            security_level: SECURITY_LEVEL_SOFTWARE,
            ..Default::default()
        };

        if user_auth_needed {
            let challenge = self.ensure_challenge().map_err(|_| {
                ServiceError::service_specific(
                    ERROR_GENERIC,
                    "Error getting challenge (bug in HAL or TA)",
                )
            })?;
            if get_tokens_from_keystore2(
                challenge,
                data.get_secure_user_id(),
                auth_token_max_age_millis,
                &mut auth_token,
                &mut verification_token,
            )
            .is_err()
            {
                return Err(ServiceError::service_specific(
                    ERROR_GENERIC,
                    "Error getting tokens from keystore2",
                ));
            }
        }

        let mut update_use_count_on_disk = false;
        let (signing_key_blob, static_auth_data) = {
            let mut st = self.state.lock().unwrap();
            if !st.selected_auth_key {
                match data.select_auth_key(
                    allow_using_exhausted_keys,
                    allow_using_expired_keys,
                    increment_usage_count,
                ) {
                    None => {
                        if !session_transcript.is_empty() {
                            return Err(ServiceError::service_specific(
                                ERROR_NO_AUTHENTICATION_KEY_AVAILABLE,
                                "No suitable authentication key available and one is needed",
                            ));
                        }
                    }
                    Some(ak) => {
                        update_use_count_on_disk = true;
                        st.selected_auth_key_signing_key_blob = ak.key_blob.clone();
                        st.selected_auth_key_static_auth_data =
                            ak.static_authentication_data.clone();
                    }
                }
                st.selected_auth_key = true;
            }
            (
                st.selected_auth_key_signing_key_blob.clone(),
                st.selected_auth_key_static_auth_data.clone(),
            )
        };

        let mut hal_request_namespaces = Vec::new();
        for rns in request_namespaces {
            let mut items = Vec::new();
            for entry_name in &rns.entries {
                if let Some(edata) = data.get_entry_data(&rns.namespace_name, entry_name) {
                    items.push(RequestDataItem {
                        name: entry_name.clone(),
                        size: edata.size as i64,
                        access_control_profile_ids: edata.access_control_profile_ids.clone(),
                    });
                }
            }
            if !items.is_empty() {
                hal_request_namespaces.push(RequestNamespace {
                    namespace_name: rns.namespace_name.clone(),
                    items,
                });
            }
        }

        // Non-fatal on V1 HAL.
        let _ = hal_binder.set_requested_namespaces(&hal_request_namespaces);
        let _ = hal_binder.set_verification_token(&verification_token);

        if let Err(e) = hal_binder.start_retrieval(
            &selected_profiles,
            &auth_token,
            request_message,
            &signing_key_blob,
            session_transcript,
            reader_signature,
            &request_counts,
        ) {
            if e.exception_code() == EX_SERVICE_SPECIFIC {
                match e.service_specific_code() {
                    Some(HAL_STATUS_EPHEMERAL_PUBLIC_KEY_NOT_FOUND) => {
                        return Err(e.to_credstore_error(ERROR_EPHEMERAL_PUBLIC_KEY_NOT_FOUND));
                    }
                    Some(HAL_STATUS_READER_SIGNATURE_CHECK_FAILED) => {
                        return Err(e.to_credstore_error(ERROR_INVALID_READER_SIGNATURE));
                    }
                    Some(HAL_STATUS_INVALID_ITEMS_REQUEST_MESSAGE) => {
                        return Err(e.to_credstore_error(ERROR_INVALID_ITEMS_REQUEST_MESSAGE));
                    }
                    Some(HAL_STATUS_SESSION_TRANSCRIPT_MISMATCH) => {
                        return Err(e.to_credstore_error(ERROR_SESSION_TRANSCRIPT_MISMATCH));
                    }
                    _ => {}
                }
            }
            return Err(e.to_generic_error());
        }

        let mut ret = GetEntriesResultParcel::default();
        for rns in request_namespaces {
            let mut res_ns = ResultNamespaceParcel {
                namespace_name: rns.namespace_name.clone(),
                entries: Vec::with_capacity(rns.entries.len()),
            };

            for entry_name in &rns.entries {
                let edata = match data.get_entry_data(&rns.namespace_name, entry_name) {
                    Some(d) => d.clone(),
                    None => {
                        res_ns.entries.push(ResultEntryParcel {
                            status: RESULT_STATUS_NO_SUCH_ENTRY,
                            name: entry_name.clone(),
                            value: Vec::new(),
                        });
                        continue;
                    }
                };

                if let Err(e) = hal_binder.start_retrieve_entry_value(
                    &rns.namespace_name,
                    entry_name,
                    edata.size as i32,
                    &edata.access_control_profile_ids,
                ) {
                    if e.exception_code() == EX_SERVICE_SPECIFIC {
                        let mapped = match e.service_specific_code() {
                            Some(HAL_STATUS_USER_AUTHENTICATION_FAILED) => {
                                Some(RESULT_STATUS_USER_AUTHENTICATION_FAILED)
                            }
                            Some(HAL_STATUS_READER_AUTHENTICATION_FAILED) => {
                                Some(RESULT_STATUS_READER_AUTHENTICATION_FAILED)
                            }
                            Some(HAL_STATUS_NOT_IN_REQUEST_MESSAGE) => {
                                Some(RESULT_STATUS_NOT_IN_REQUEST_MESSAGE)
                            }
                            Some(HAL_STATUS_NO_ACCESS_CONTROL_PROFILES) => {
                                Some(RESULT_STATUS_NO_ACCESS_CONTROL_PROFILES)
                            }
                            _ => None,
                        };
                        if let Some(st_code) = mapped {
                            res_ns.entries.push(ResultEntryParcel {
                                status: st_code,
                                name: entry_name.clone(),
                                value: Vec::new(),
                            });
                            continue;
                        }
                    }
                    return Err(e.to_generic_error());
                }

                let mut value = Vec::with_capacity(edata.size as usize);
                for enc_chunk in &edata.encrypted_chunks {
                    let chunk = hal_binder
                        .retrieve_entry_value(enc_chunk)
                        .map_err(|e| e.to_generic_error())?;
                    value.extend_from_slice(&chunk);
                }

                res_ns.entries.push(ResultEntryParcel {
                    status: RESULT_STATUS_OK,
                    name: entry_name.clone(),
                    value,
                });
            }
            ret.result_namespaces.push(res_ns);
        }

        if self.hal_api_version >= 5 {
            let (mac, device_ns, sig) = hal_binder
                .finish_retrieval_with_signature()
                .map_err(|e| e.to_generic_error())?;
            ret.mac = mac;
            ret.device_name_spaces = device_ns;
            ret.signature = sig;
        } else {
            let (mac, device_ns) = hal_binder
                .finish_retrieval()
                .map_err(|e| e.to_generic_error())?;
            ret.mac = mac;
            ret.device_name_spaces = device_ns;
        }
        ret.static_authentication_data = static_auth_data;

        if update_use_count_on_disk && !data.save_to_disk() {
            return Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Error saving data",
            ));
        }

        Ok(ret)
    }

    pub fn set_available_authentication_keys(
        &self,
        key_count: i32,
        max_uses_per_key: i32,
        min_valid_time_millis: i64,
    ) -> ServiceResult<()> {
        self.require_non_session()?;
        let mut data = self.load_data()?;
        data.set_available_authentication_keys(key_count, max_uses_per_key, min_valid_time_millis);
        if !data.save_to_disk() {
            return Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Error saving data",
            ));
        }
        Ok(())
    }

    pub fn get_auth_keys_needing_certification(&self) -> ServiceResult<Vec<Vec<u8>>> {
        self.require_non_session()?;
        let mut data = self.load_data()?;
        let hal = self.get_hal_binder()?;
        let keys = data
            .get_auth_keys_needing_certification(&hal)
            .ok_or_else(|| {
                ServiceError::service_specific(
                    ERROR_GENERIC,
                    "Error getting auth keys neededing certification",
                )
            })?;
        if !data.save_to_disk() {
            return Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Error saving data",
            ));
        }
        Ok(keys)
    }

    pub fn store_static_authentication_data_with_expiration(
        &self,
        x509cert: &[u8],
        expiration_date_millis: i64,
        static_auth_data: &[u8],
    ) -> ServiceResult<()> {
        self.require_non_session()?;
        let mut data = self.load_data()?;
        if !data.store_static_authentication_data(x509cert, expiration_date_millis, static_auth_data)
        {
            return Err(ServiceError::service_specific(
                ERROR_AUTHENTICATION_KEY_NOT_FOUND,
                "Error finding authentication key to store static authentication data for",
            ));
        }
        if !data.save_to_disk() {
            return Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Error saving data",
            ));
        }
        Ok(())
    }

    pub fn get_authentication_data_usage_count(&self) -> ServiceResult<Vec<i32>> {
        self.require_non_session()?;
        let data = self.load_data()?;
        Ok(data
            .get_auth_key_datas()
            .iter()
            .map(|ak| ak.use_count)
            .collect())
    }

    pub fn get_authentication_data_expirations(&self) -> ServiceResult<Vec<i64>> {
        self.require_non_session()?;
        let data = self.load_data()?;
        Ok(data
            .get_auth_key_datas()
            .iter()
            .map(|ak| ak.expiration_date_millis_since_epoch)
            .collect())
    }

    pub fn update(self: &Arc<Self>) -> ServiceResult<BinderRef> {
        if self.hal_api_version < 3 {
            return Err(ServiceError::service_specific(
                ERROR_NOT_SUPPORTED,
                "Not implemented by HAL",
            ));
        }
        self.require_non_session()?;
        let data = self.load_data()?;
        let hal = self.get_hal_binder()?;
        let hal_writable = hal.update_credential().map_err(|e| e.to_generic_error())?;

        let doc_type = extract_doc_type(data.get_credential_data()).ok_or_else(|| {
            ServiceError::service_specific(
                ERROR_GENERIC,
                "Unable to extract DocType from CredentialData",
            )
        })?;

        let writable = WritableCredential::new(
            self.data_path.clone(),
            self.credential_name.clone(),
            doc_type,
            true,
            self.hw_info.clone(),
            hal_writable,
        );
        writable.set_attestation_certificate(data.get_attestation_certificate().to_vec());
        let (kc, mupk, mvtm) = data.get_available_authentication_keys();
        writable.set_available_authentication_keys(kc, mupk, mvtm);
        writable.set_credential_to_reload_when_updated(Arc::clone(self));

        writable.into_binder().ok_or_else(|| {
            ServiceError::service_specific(ERROR_GENERIC, "Failed creating IWritableCredential")
        })
    }

    pub fn into_binder(self: Arc<Self>) -> Option<BinderRef> {
        let raw_ptr = Arc::into_raw(self) as *mut c_void;
        unsafe { BinderRef::from_raw(AIBinder_new(credential_class(), raw_ptr)) }
    }
}

// ---------------------------------------------------------------------------
// Parcelable Serializers / Deserializers
// ---------------------------------------------------------------------------

unsafe fn read_request_entry(p: *const AParcel, end_pos: i32) -> Result<String, binder_status_t> {
    if AParcel_getDataPosition(p) < end_pos {
        read_string(p)
    } else {
        Ok(String::new())
    }
}

unsafe fn read_request_namespace(
    p: *const AParcel,
    end_pos: i32,
) -> Result<RequestNamespaceParcel, binder_status_t> {
    let mut rns = RequestNamespaceParcel::default();
    if AParcel_getDataPosition(p) < end_pos {
        rns.namespace_name = read_string(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        rns.entries = read_parcelable_vec(p, |p, e| unsafe { read_request_entry(p, e) })?;
    }
    Ok(rns)
}

unsafe fn read_auth_key_parcel(p: *const AParcel, end_pos: i32) -> Result<Vec<u8>, binder_status_t> {
    if AParcel_getDataPosition(p) < end_pos {
        read_byte_vec(p)
    } else {
        Ok(Vec::new())
    }
}

unsafe fn write_auth_key_parcel(p: *mut AParcel, cert: &Vec<u8>) -> binder_status_t {
    write_byte_vec(p, cert)
}

unsafe fn write_result_entry(p: *mut AParcel, entry: &ResultEntryParcel) -> binder_status_t {
    let rc = write_i32(p, entry.status);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_string(p, &entry.name);
    if rc != STATUS_OK {
        return rc;
    }
    write_byte_vec(p, &entry.value)
}

unsafe fn write_result_namespace(p: *mut AParcel, ns: &ResultNamespaceParcel) -> binder_status_t {
    let rc = write_string(p, &ns.namespace_name);
    if rc != STATUS_OK {
        return rc;
    }
    write_parcelable_vec(p, &ns.entries, |p, x| unsafe { write_result_entry(p, x) })
}

unsafe fn write_get_entries_result(
    p: *mut AParcel,
    res: &GetEntriesResultParcel,
) -> binder_status_t {
    let rc = write_parcelable_vec(p, &res.result_namespaces, |p, x| unsafe { write_result_namespace(p, x) });
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_byte_vec(p, &res.device_name_spaces);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_byte_vec(p, &res.mac);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_byte_vec(p, &res.static_authentication_data);
    if rc != STATUS_OK {
        return rc;
    }
    write_byte_vec(p, &res.signature)
}

// ---------------------------------------------------------------------------
// AIBinder_Class Callbacks
// ---------------------------------------------------------------------------

unsafe extern "C" fn on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Arc::from_raw(user_data as *const Credential));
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
    // Borrow Arc without decrementing refcount on drop.
    let ptr = ud as *const Credential;
    let obj = &*ptr;

    match code {
        TX_CREATE_EPHEMERAL_KEY_PAIR => match obj.create_ephemeral_key_pair() {
            Ok(bytes) => {
                let rc = write_status_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                write_byte_vec(out_parcel, &bytes)
            }
            Err(e) => write_service_error(out_parcel, &e),
        },
        TX_SET_READER_EPHEMERAL_PUBLIC_KEY => {
            let pub_key = match read_byte_vec(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match obj.set_reader_ephemeral_public_key(&pub_key) {
                Ok(()) => write_status_ok(out_parcel),
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        TX_DELETE_CREDENTIAL => match obj.delete_credential() {
            Ok(sig) => {
                let rc = write_status_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                write_byte_vec(out_parcel, &sig)
            }
            Err(e) => write_service_error(out_parcel, &e),
        },
        TX_DELETE_WITH_CHALLENGE => {
            let challenge = match read_byte_vec(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match obj.delete_with_challenge(&challenge) {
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
        TX_PROVE_OWNERSHIP => {
            let challenge = match read_byte_vec(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match obj.prove_ownership(&challenge) {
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
        TX_GET_CREDENTIAL_KEY_CERTIFICATE_CHAIN => match obj.get_credential_key_certificate_chain()
        {
            Ok(cert) => {
                let rc = write_status_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                write_byte_vec(out_parcel, &cert)
            }
            Err(e) => write_service_error(out_parcel, &e),
        },
        TX_SELECT_AUTH_KEY => {
            let allow_exhausted = match read_bool(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let allow_expired = match read_bool(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let inc_usage = match read_bool(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match obj.select_auth_key(allow_exhausted, allow_expired, inc_usage) {
                Ok(challenge) => {
                    let rc = write_status_ok(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    write_i64(out_parcel, challenge)
                }
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        TX_GET_ENTRIES => {
            let req_msg = match read_byte_vec(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let req_ns = match read_parcelable_vec(in_parcel, |p, e| unsafe { read_request_namespace(p, e) }) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let transcript = match read_byte_vec(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let reader_sig = match read_byte_vec(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let allow_exhausted = match read_bool(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let allow_expired = match read_bool(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let inc_usage = match read_bool(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match obj.get_entries(
                &req_msg,
                &req_ns,
                &transcript,
                &reader_sig,
                allow_exhausted,
                allow_expired,
                inc_usage,
            ) {
                Ok(res) => {
                    let rc = write_status_ok(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    write_parcelable(out_parcel, |p| write_get_entries_result(p, &res))
                }
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        TX_SET_AVAILABLE_AUTHENTICATION_KEYS => {
            let key_count = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let max_uses = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let min_valid_ms = match read_i64(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match obj.set_available_authentication_keys(key_count, max_uses, min_valid_ms) {
                Ok(()) => write_status_ok(out_parcel),
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        TX_GET_AUTH_KEYS_NEEDING_CERTIFICATION => match obj.get_auth_keys_needing_certification() {
            Ok(keys) => {
                let rc = write_status_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                write_parcelable_vec(out_parcel, &keys, |p, x| unsafe { write_auth_key_parcel(p, x) })
            }
            Err(e) => write_service_error(out_parcel, &e),
        },
        TX_STORE_STATIC_AUTHENTICATION_DATA => {
            let x509cert = match read_parcelable_required(in_parcel, |p, e| unsafe {
                read_auth_key_parcel(p, e)
            }) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let static_data = match read_byte_vec(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match obj.store_static_authentication_data_with_expiration(
                &x509cert,
                i64::MAX,
                &static_data,
            ) {
                Ok(()) => write_status_ok(out_parcel),
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        TX_STORE_STATIC_AUTHENTICATION_DATA_WITH_EXPIRATION => {
            let x509cert = match read_parcelable_required(in_parcel, |p, e| unsafe {
                read_auth_key_parcel(p, e)
            }) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let exp_ms = match read_i64(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let static_data = match read_byte_vec(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match obj.store_static_authentication_data_with_expiration(
                &x509cert,
                exp_ms,
                &static_data,
            ) {
                Ok(()) => write_status_ok(out_parcel),
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        TX_GET_AUTHENTICATION_DATA_USAGE_COUNT => match obj.get_authentication_data_usage_count() {
            Ok(counts) => {
                let rc = write_status_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                write_i32_vec(out_parcel, &counts)
            }
            Err(e) => write_service_error(out_parcel, &e),
        },
        TX_GET_AUTHENTICATION_DATA_EXPIRATIONS => match obj.get_authentication_data_expirations() {
            Ok(exps) => {
                let rc = write_status_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                write_i64_vec(out_parcel, &exps)
            }
            Err(e) => write_service_error(out_parcel, &e),
        },
        TX_UPDATE => {
            // Safely clone the Arc owning this Credential so WritableCredential can reload it.
            Arc::increment_strong_count(ptr);
            let arc_self = Arc::from_raw(ptr);
            match arc_self.update() {
                Ok(writable_binder) => {
                    let rc = write_status_ok(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    write_strong_binder(out_parcel, Some(&writable_binder))
                }
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

fn credential_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| {
        let cdesc = CString::new(DESC_CREDENTIAL).unwrap();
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
