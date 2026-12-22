// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `android.security.identity.ICredentialStore` Binder server implementation
//! (100% parity with `CredentialStore.cpp`).

#![allow(dead_code)]

use std::ffi::{c_void, CString};
use std::sync::{Arc, OnceLock};

use crate::binder_ffi::{
    binder_status_t, calling_uid, read_i32, read_string, write_bool, write_parcelable,
    write_service_error, write_status_ok, write_string_vec, write_strong_binder, AIBinder,
    AIBinder_Class, AIBinder_Class_define, AIBinder_getUserData, AIBinder_new, AParcel, BinderRef,
    ServiceError, ServiceResult, SyncBinderClass, FIRST_CALL_TRANSACTION, STATUS_BAD_VALUE,
    STATUS_OK, STATUS_UNKNOWN_TRANSACTION,
};
use crate::credential::Credential;
use crate::credential_data::CredentialData;
use crate::hal_client::{
    get_rpc_key, HalIdentityCredentialStore, HalPresentationSession, HalWritableIdentityCredential,
    HardwareInformation,
};
use crate::session::Session;
use crate::writable_credential::WritableCredential;

pub const DESC_CREDENTIAL_STORE: &str = "android.security.identity.ICredentialStore";

// ICredentialStore.aidl error constants (0..=12)
pub const ERROR_NONE: i32 = 0;
pub const ERROR_GENERIC: i32 = 1;
pub const ERROR_ALREADY_PERSONALIZED: i32 = 2;
pub const ERROR_NO_SUCH_CREDENTIAL: i32 = 3;
pub const ERROR_CIPHER_SUITE_NOT_SUPPORTED: i32 = 4;
pub const ERROR_EPHEMERAL_PUBLIC_KEY_NOT_FOUND: i32 = 5;
pub const ERROR_NO_AUTHENTICATION_KEY_AVAILABLE: i32 = 6;
pub const ERROR_INVALID_READER_SIGNATURE: i32 = 7;
pub const ERROR_DOCUMENT_TYPE_NOT_SUPPORTED: i32 = 8;
pub const ERROR_AUTHENTICATION_KEY_NOT_FOUND: i32 = 9;
pub const ERROR_INVALID_ITEMS_REQUEST_MESSAGE: i32 = 10;
pub const ERROR_SESSION_TRANSCRIPT_MISMATCH: i32 = 11;
pub const ERROR_NOT_SUPPORTED: i32 = 12;

// ICredentialStore.aidl transaction codes (1..=4)
const TX_GET_SECURITY_HARDWARE_INFO: u32 = FIRST_CALL_TRANSACTION;
const TX_CREATE_CREDENTIAL: u32 = FIRST_CALL_TRANSACTION + 1;
const TX_GET_CREDENTIAL_BY_NAME: u32 = FIRST_CALL_TRANSACTION + 2;
const TX_CREATE_PRESENTATION_SESSION: u32 = FIRST_CALL_TRANSACTION + 3;

#[derive(Clone, Debug, Default)]
pub struct SecurityHardwareInfoParcel {
    pub direct_access: bool,
    pub supported_doc_types: Vec<String>,
}

unsafe fn write_security_hardware_info_body(
    p: *mut AParcel,
    info: &SecurityHardwareInfoParcel,
) -> binder_status_t {
    let rc = write_bool(p, info.direct_access);
    if rc != STATUS_OK {
        return rc;
    }
    write_string_vec(p, &info.supported_doc_types)
}

pub struct CredentialStore {
    data_path: String,
    hal: HalIdentityCredentialStore,
    hw_info: HardwareInformation,
    hal_api_version: i32,
    rpc: Option<BinderRef>,
}

impl CredentialStore {
    /// Initializes a `CredentialStore` against `hal`, querying hardware info,
    /// HAL API version, and (if RKP is supported) the `IRemotelyProvisionedComponent`.
    pub fn init_new(data_path: String, hal: HalIdentityCredentialStore) -> Option<Arc<Self>> {
        let hw_info = match hal.get_hardware_information() {
            Ok(info) => info,
            Err(e) => {
                eprintln!(
                    "credstore: Error getting hardware information: {}",
                    e.message()
                );
                return None;
            }
        };

        let hal_api_version = hal.get_interface_version();

        let rpc = if hw_info.is_remote_key_provisioning_supported {
            match hal.get_remotely_provisioned_component() {
                Ok(comp) => Some(comp),
                Err(e) => {
                    eprintln!(
                        "credstore: Error getting remotely provisioned component: {}",
                        e.message()
                    );
                    return None;
                }
            }
        } else {
            None
        };

        eprintln!(
            "credstore: Connected to Identity Credential HAL with API version {} and name '{}' \
             authored by '{}' with chunk size {} directAccess set to {} and remote key \
             provisioning support {}",
            hal_api_version,
            hw_info.credential_store_name,
            hw_info.credential_store_author_name,
            hw_info.data_chunk_size,
            hw_info.is_direct_access,
            if hw_info.is_remote_key_provisioning_supported {
                "enabled"
            } else {
                "disabled"
            }
        );

        Some(Arc::new(Self {
            data_path,
            hal,
            hw_info,
            hal_api_version,
            rpc,
        }))
    }

    pub fn get_security_hardware_info(&self) -> ServiceResult<SecurityHardwareInfoParcel> {
        Ok(SecurityHardwareInfoParcel {
            direct_access: self.hw_info.is_direct_access,
            supported_doc_types: self.hw_info.supported_doc_types.clone(),
        })
    }

    pub fn create_credential(
        &self,
        credential_name: &str,
        doc_type: &str,
    ) -> ServiceResult<BinderRef> {
        let uid = calling_uid();
        let exists = CredentialData::credential_exists(&self.data_path, uid, credential_name)
            .ok_or_else(|| {
                ServiceError::service_specific(
                    ERROR_GENERIC,
                    "Error determining if credential with given name exists",
                )
            })?;
        if exists {
            return Err(ServiceError::service_specific(
                ERROR_ALREADY_PERSONALIZED,
                "Credential with given name already exists",
            ));
        }

        if !self.hw_info.supported_doc_types.is_empty()
            && !self
                .hw_info
                .supported_doc_types
                .iter()
                .any(|d| d == doc_type)
        {
            return Err(ServiceError::service_specific(
                ERROR_DOCUMENT_TYPE_NOT_SUPPORTED,
                "No support for given document type",
            ));
        }

        let hal_writable = self
            .hal
            .create_credential(doc_type, false)
            .map_err(|e| e.to_generic_error())?;

        if self.hw_info.is_remote_key_provisioning_supported {
            if let Err(e) = self.set_remotely_provisioned_attestation_key(&hal_writable) {
                eprintln!(
                    "credstore: {}\nUnable to fetch remotely provisioned attestation key, \
                     falling back to the factory-provisioned attestation key.",
                    e.message()
                );
            }
        }

        let writable = WritableCredential::new(
            self.data_path.clone(),
            credential_name.to_string(),
            doc_type.to_string(),
            false,
            self.hw_info.clone(),
            hal_writable,
        );
        writable.into_binder().ok_or_else(|| {
            ServiceError::service_specific(ERROR_GENERIC, "Failed to create WritableCredential binder")
        })
    }

    pub fn get_credential_common(
        &self,
        credential_name: &str,
        cipher_suite: i32,
        hal_session_binder: Option<HalPresentationSession>,
    ) -> ServiceResult<BinderRef> {
        let uid = calling_uid();
        let exists = CredentialData::credential_exists(&self.data_path, uid, credential_name)
            .ok_or_else(|| {
                ServiceError::service_specific(
                    ERROR_GENERIC,
                    "Error determining if credential with given name exists",
                )
            })?;
        if !exists {
            return Err(ServiceError::service_specific(
                ERROR_NO_SUCH_CREDENTIAL,
                "Credential with given name doesn't exist",
            ));
        }

        let credential = Credential::new(
            cipher_suite,
            self.data_path.clone(),
            credential_name.to_string(),
            uid,
            self.hw_info.clone(),
            self.hal.clone(),
            hal_session_binder,
            self.hal_api_version,
        );

        credential.ensure_or_replace_hal_binder().map_err(|e| {
            eprintln!("credstore: Error loading credential: {}", e.message());
            e
        })?;

        credential.into_binder().ok_or_else(|| {
            ServiceError::service_specific(ERROR_GENERIC, "Failed to create Credential binder")
        })
    }

    pub fn get_credential_by_name(
        &self,
        credential_name: &str,
        cipher_suite: i32,
    ) -> ServiceResult<BinderRef> {
        self.get_credential_common(credential_name, cipher_suite, None)
    }

    pub fn create_presentation_session(
        self: &Arc<Self>,
        cipher_suite: i32,
    ) -> ServiceResult<BinderRef> {
        let hal_session = self
            .hal
            .create_presentation_session(cipher_suite)
            .map_err(|e| e.to_generic_error())?;
        let session = Session::new(cipher_suite, hal_session, Arc::clone(self));
        session.into_binder().ok_or_else(|| {
            ServiceError::service_specific(ERROR_GENERIC, "Failed to create Session binder")
        })
    }

    fn set_remotely_provisioned_attestation_key(
        &self,
        hal_writable: &HalWritableIdentityCredential,
    ) -> ServiceResult<()> {
        let rpc = self.rpc.as_ref().ok_or_else(|| {
            ServiceError::service_specific(
                ERROR_GENERIC,
                "Remotely provisioned component not initialized",
            )
        })?;

        eprintln!("credstore: Fetching attestation key from RKPD");
        let uid = calling_uid() as i32;
        let key = get_rpc_key(rpc, uid, 30).ok_or_else(|| {
            ServiceError::service_specific(
                ERROR_GENERIC,
                "Failed to get remotely provisioned attestation key",
            )
        })?;

        if key.key_blob.is_empty() {
            return Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Remotely provisioned attestation key blob is empty",
            ));
        }

        hal_writable
            .set_remotely_provisioned_attestation_key(&key.key_blob, &key.encoded_cert_chain)
            .map_err(|e| {
                eprintln!(
                    "credstore: Error setting remotely provisioned attestation key on credential: {}",
                    e.message()
                );
                e
            })
    }

    pub fn into_binder(self: Arc<Self>) -> Option<BinderRef> {
        let raw_ptr = Arc::into_raw(self) as *mut c_void;
        unsafe { BinderRef::from_raw(AIBinder_new(credential_store_class(), raw_ptr)) }
    }
}

unsafe extern "C" fn on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Arc::from_raw(user_data as *const CredentialStore));
    }
}

unsafe extern "C" fn on_transact(
    binder: *mut AIBinder,
    code: u32,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> binder_status_t {
    let raw = AIBinder_getUserData(binder) as *const CredentialStore;
    if raw.is_null() {
        return STATUS_BAD_VALUE;
    }
    Arc::increment_strong_count(raw);
    let store = Arc::from_raw(raw);

    match code {
        TX_GET_SECURITY_HARDWARE_INFO => match store.get_security_hardware_info() {
            Ok(info) => {
                let rc = write_status_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                write_parcelable(out_parcel, |p| write_security_hardware_info_body(p, &info))
            }
            Err(e) => write_service_error(out_parcel, &e),
        },
        TX_CREATE_CREDENTIAL => {
            let credential_name = match read_string(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let doc_type = match read_string(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match store.create_credential(&credential_name, &doc_type) {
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
        TX_GET_CREDENTIAL_BY_NAME => {
            let credential_name = match read_string(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let cipher_suite = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match store.get_credential_by_name(&credential_name, cipher_suite) {
                Ok(cred_binder) => {
                    let rc = write_status_ok(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    write_strong_binder(out_parcel, Some(&cred_binder))
                }
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        TX_CREATE_PRESENTATION_SESSION => {
            let cipher_suite = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match store.create_presentation_session(cipher_suite) {
                Ok(session_binder) => {
                    let rc = write_status_ok(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    write_strong_binder(out_parcel, Some(&session_binder))
                }
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

fn credential_store_class() -> *const AIBinder_Class {
    static CLASS: OnceLock<SyncBinderClass> = OnceLock::new();
    CLASS
        .get_or_init(|| {
            let cdesc = CString::new(DESC_CREDENTIAL_STORE).unwrap();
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
