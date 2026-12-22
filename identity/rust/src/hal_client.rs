// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Raw `libbinder_ndk` HAL and system service client proxies for `credstore`:
//! - `android.hardware.identity.IIdentityCredentialStore` (`/default`, `/directAccess`)
//! - `android.hardware.identity.IWritableIdentityCredential`
//! - `android.hardware.identity.IPresentationSession`
//! - `android.hardware.identity.IIdentityCredential`
//! - `android.security.authorization.IKeystoreAuthorization` (Keystore2 AuthToken / TimestampToken)
//! - `android.security.keystore.IKeyAttestationApplicationIdProvider` (AAID DER gathering)
//! - `android.security.rkp.IRemoteProvisioning` + `IRemotelyProvisionedComponent` (RKPD key fetch)

#![allow(dead_code)]

use std::ffi::{c_void, CString};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use crate::binder_ffi::{
    binder_status_t, check_service, define_proxy_class, get_declared_instances, read_bool,
    read_byte_vec, read_i32, read_i64, read_nullable_string, read_parcelable,
    read_parcelable_required, read_parcelable_vec, read_string, read_string_vec,
    read_strong_binder, transact_oneway, transact_sync, wait_for_declared_service,
    wait_for_service, write_bool, write_byte_vec, write_i32, write_i32_vec, write_i64,
    write_parcelable, write_parcelable_vec, write_string, write_strong_binder, AIBinder,
    AIBinder_Class, AIBinder_Class_define, AIBinder_getUserData, AIBinder_new, AParcel,
    AParcel_getDataPosition, BinderRef, ServiceError, ServiceResult, SyncBinderClass,
    FIRST_CALL_TRANSACTION, INTERFACE_VERSION_TRANSACTION, STATUS_BAD_VALUE, STATUS_OK,
    STATUS_UNKNOWN_TRANSACTION,
};
use crate::proto::build_attestation_application_id_der;

// ---------------------------------------------------------------------------
// HAL Status Constants (IIdentityCredentialStore.aidl)
// ---------------------------------------------------------------------------

pub const HAL_STATUS_OK: i32 = 0;
pub const HAL_STATUS_FAILED: i32 = 1;
pub const HAL_STATUS_CIPHER_SUITE_NOT_SUPPORTED: i32 = 2;
pub const HAL_STATUS_INVALID_DATA: i32 = 3;
pub const HAL_STATUS_INVALID_AUTH_TOKEN: i32 = 4;
pub const HAL_STATUS_INVALID_ITEMS_REQUEST_MESSAGE: i32 = 5;
pub const HAL_STATUS_READER_SIGNATURE_CHECK_FAILED: i32 = 6;
pub const HAL_STATUS_EPHEMERAL_PUBLIC_KEY_NOT_FOUND: i32 = 7;
pub const HAL_STATUS_USER_AUTHENTICATION_FAILED: i32 = 8;
pub const HAL_STATUS_READER_AUTHENTICATION_FAILED: i32 = 9;
pub const HAL_STATUS_NO_ACCESS_CONTROL_PROFILES: i32 = 10;
pub const HAL_STATUS_NOT_IN_REQUEST_MESSAGE: i32 = 11;
pub const HAL_STATUS_SESSION_TRANSCRIPT_MISMATCH: i32 = 12;

// Keymaster SecurityLevel constants
pub const SECURITY_LEVEL_SOFTWARE: i32 = 0;
pub const SECURITY_LEVEL_TRUSTED_ENVIRONMENT: i32 = 1;

// Interface descriptors
pub const DESC_HAL_STORE: &str = "android.hardware.identity.IIdentityCredentialStore";
pub const DESC_HAL_WRITABLE: &str = "android.hardware.identity.IWritableIdentityCredential";
pub const DESC_HAL_SESSION: &str = "android.hardware.identity.IPresentationSession";
pub const DESC_HAL_CREDENTIAL: &str = "android.hardware.identity.IIdentityCredential";
pub const DESC_IRPC: &str = "android.hardware.security.keymint.IRemotelyProvisionedComponent";
pub const DESC_KEYSTORE_AUTHZ: &str = "android.security.authorization.IKeystoreAuthorization";
pub const DESC_AAID_PROVIDER: &str =
    "android.security.keystore.IKeyAttestationApplicationIdProvider";
pub const DESC_RKP_PROV: &str = "android.security.rkp.IRemoteProvisioning";
pub const DESC_RKP_REG: &str = "android.security.rkp.IRegistration";
pub const DESC_RKP_REG_CB: &str = "android.security.rkp.IGetRegistrationCallback";
pub const DESC_RKP_KEY_CB: &str = "android.security.rkp.IGetKeyCallback";

fn hal_store_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| define_proxy_class(DESC_HAL_STORE)).as_ptr()
}

fn hal_writable_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| define_proxy_class(DESC_HAL_WRITABLE))
        .as_ptr()
}

fn hal_session_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| define_proxy_class(DESC_HAL_SESSION))
        .as_ptr()
}

fn hal_credential_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| define_proxy_class(DESC_HAL_CREDENTIAL))
        .as_ptr()
}

fn irpc_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| define_proxy_class(DESC_IRPC)).as_ptr()
}

fn keystore_authz_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| define_proxy_class(DESC_KEYSTORE_AUTHZ))
        .as_ptr()
}

fn aaid_provider_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| define_proxy_class(DESC_AAID_PROVIDER))
        .as_ptr()
}

fn rkp_prov_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| define_proxy_class(DESC_RKP_PROV)).as_ptr()
}

fn rkp_reg_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| define_proxy_class(DESC_RKP_REG)).as_ptr()
}

// ---------------------------------------------------------------------------
// HAL Parcelable Data Structures
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct HardwareInformation {
    pub credential_store_name: String,
    pub credential_store_author_name: String,
    pub data_chunk_size: i32,
    pub is_direct_access: bool,
    pub supported_doc_types: Vec<String>,
    pub is_remote_key_provisioning_supported: bool,
}

#[derive(Clone, Debug, Default)]
pub struct SecureAccessControlProfile {
    pub id: i32,
    pub reader_certificate: Vec<u8>,
    pub user_authentication_required: bool,
    pub timeout_millis: i64,
    pub secure_user_id: i64,
    pub mac: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct RequestDataItem {
    pub name: String,
    pub size: i64,
    pub access_control_profile_ids: Vec<i32>,
}

#[derive(Clone, Debug, Default)]
pub struct RequestNamespace {
    pub namespace_name: String,
    pub items: Vec<RequestDataItem>,
}

#[derive(Clone, Debug, Default)]
pub struct HardwareAuthToken {
    pub challenge: i64,
    pub user_id: i64,
    pub authenticator_id: i64,
    pub authenticator_type: i32,
    pub timestamp_millis: i64,
    pub mac: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct VerificationToken {
    pub challenge: i64,
    pub timestamp_millis: i64,
    pub security_level: i32,
    pub mac: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct RemotelyProvisionedKey {
    pub key_blob: Vec<u8>,
    pub encoded_cert_chain: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Parcelable Serialization Helpers
// ---------------------------------------------------------------------------

unsafe fn read_certificate_body(p: *const AParcel, _end: i32) -> Result<Vec<u8>, binder_status_t> {
    read_byte_vec(p)
}

unsafe fn write_certificate_body(p: *mut AParcel, cert: &[u8]) -> binder_status_t {
    write_byte_vec(p, cert)
}

unsafe fn read_hardware_info_body(
    p: *const AParcel,
    end_pos: i32,
) -> Result<HardwareInformation, binder_status_t> {
    let mut info = HardwareInformation::default();
    if AParcel_getDataPosition(p) < end_pos {
        info.credential_store_name = read_string(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        info.credential_store_author_name = read_string(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        info.data_chunk_size = read_i32(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        info.is_direct_access = read_bool(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        info.supported_doc_types = read_string_vec(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        info.is_remote_key_provisioning_supported = read_bool(p)?;
    }
    Ok(info)
}

unsafe fn read_sacp_body(
    p: *const AParcel,
    end_pos: i32,
) -> Result<SecureAccessControlProfile, binder_status_t> {
    let mut sacp = SecureAccessControlProfile::default();
    if AParcel_getDataPosition(p) < end_pos {
        sacp.id = read_i32(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        sacp.reader_certificate =
            read_parcelable(p, |p, e| unsafe { read_certificate_body(p, e) })?.unwrap_or_default();
    }
    if AParcel_getDataPosition(p) < end_pos {
        sacp.user_authentication_required = read_bool(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        sacp.timeout_millis = read_i64(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        sacp.secure_user_id = read_i64(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        sacp.mac = read_byte_vec(p)?;
    }
    Ok(sacp)
}

unsafe fn write_sacp_body(p: *mut AParcel, sacp: &SecureAccessControlProfile) -> binder_status_t {
    let rc = write_i32(p, sacp.id);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_parcelable(p, |parcel| {
        write_certificate_body(parcel, &sacp.reader_certificate)
    });
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_bool(p, sacp.user_authentication_required);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_i64(p, sacp.timeout_millis);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_i64(p, sacp.secure_user_id);
    if rc != STATUS_OK {
        return rc;
    }
    write_byte_vec(p, &sacp.mac)
}

unsafe fn write_request_data_item_body(p: *mut AParcel, di: &RequestDataItem) -> binder_status_t {
    let rc = write_string(p, &di.name);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_i64(p, di.size);
    if rc != STATUS_OK {
        return rc;
    }
    write_i32_vec(p, &di.access_control_profile_ids)
}

unsafe fn write_request_namespace_body(p: *mut AParcel, ns: &RequestNamespace) -> binder_status_t {
    let rc = write_string(p, &ns.namespace_name);
    if rc != STATUS_OK {
        return rc;
    }
    write_parcelable_vec(p, &ns.items, |p, x| unsafe { write_request_data_item_body(p, x) })
}

unsafe fn write_timestamp_body(p: *mut AParcel, millis: i64) -> binder_status_t {
    write_i64(p, millis)
}

unsafe fn read_timestamp_body(p: *const AParcel, end_pos: i32) -> Result<i64, binder_status_t> {
    if AParcel_getDataPosition(p) < end_pos {
        read_i64(p)
    } else {
        Ok(0)
    }
}

unsafe fn write_hardware_auth_token_body(
    p: *mut AParcel,
    tok: &HardwareAuthToken,
) -> binder_status_t {
    let rc = write_i64(p, tok.challenge);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_i64(p, tok.user_id);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_i64(p, tok.authenticator_id);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_i32(p, tok.authenticator_type);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_parcelable(p, |parcel| write_timestamp_body(parcel, tok.timestamp_millis));
    if rc != STATUS_OK {
        return rc;
    }
    write_byte_vec(p, &tok.mac)
}

unsafe fn read_hardware_auth_token_body(
    p: *const AParcel,
    end_pos: i32,
) -> Result<HardwareAuthToken, binder_status_t> {
    let mut tok = HardwareAuthToken::default();
    if AParcel_getDataPosition(p) < end_pos {
        tok.challenge = read_i64(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        tok.user_id = read_i64(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        tok.authenticator_id = read_i64(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        tok.authenticator_type = read_i32(p)?;
    }
    if AParcel_getDataPosition(p) < end_pos {
        tok.timestamp_millis = read_parcelable(p, |p, e| unsafe { read_timestamp_body(p, e) })?.unwrap_or(0);
    }
    if AParcel_getDataPosition(p) < end_pos {
        tok.mac = read_byte_vec(p)?;
    }
    Ok(tok)
}

unsafe fn write_verification_token_body(
    p: *mut AParcel,
    tok: &VerificationToken,
) -> binder_status_t {
    let rc = write_i64(p, tok.challenge);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_parcelable(p, |parcel| write_timestamp_body(parcel, tok.timestamp_millis));
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_i32(p, tok.security_level);
    if rc != STATUS_OK {
        return rc;
    }
    write_byte_vec(p, &tok.mac)
}

// ---------------------------------------------------------------------------
// 1. HalIdentityCredentialStore Proxy
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct HalIdentityCredentialStore {
    binder: BinderRef,
}

impl HalIdentityCredentialStore {
    pub fn connect(instance_name: &str) -> Option<Self> {
        let full_name = format!("{}/{}", DESC_HAL_STORE, instance_name);
        let binder = wait_for_declared_service(&full_name)?;
        binder.associate_class(hal_store_class());
        Some(Self { binder })
    }

    pub fn get_interface_version(&self) -> i32 {
        transact_sync(
            &self.binder,
            INTERFACE_VERSION_TRANSACTION,
            |_| STATUS_OK,
            |reply| unsafe { read_i32(reply) },
        )
        .unwrap_or(1)
    }

    pub fn get_hardware_information(&self) -> ServiceResult<HardwareInformation> {
        const TX: u32 = FIRST_CALL_TRANSACTION;
        transact_sync(
            &self.binder,
            TX,
            |_| STATUS_OK,
            |reply| unsafe { read_parcelable_required(reply, |p, e| read_hardware_info_body(p, e)) },
        )
    }

    pub fn create_credential(
        &self,
        doc_type: &str,
        test_credential: bool,
    ) -> ServiceResult<HalWritableIdentityCredential> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 1;
        let binder = transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                let rc = write_string(req, doc_type);
                if rc != STATUS_OK {
                    return rc;
                }
                write_bool(req, test_credential)
            },
            |reply| unsafe { read_strong_binder(reply) },
        )?;
        let b = binder.ok_or_else(|| {
            ServiceError::service_specific(1, "HAL createCredential returned null binder")
        })?;
        b.associate_class(hal_writable_class());
        Ok(HalWritableIdentityCredential { binder: b })
    }

    pub fn get_credential(
        &self,
        cipher_suite: i32,
        credential_data: &[u8],
    ) -> ServiceResult<HalIdentityCredential> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 2;
        let binder = transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                let rc = write_i32(req, cipher_suite);
                if rc != STATUS_OK {
                    return rc;
                }
                write_byte_vec(req, credential_data)
            },
            |reply| unsafe { read_strong_binder(reply) },
        )?;
        let b = binder.ok_or_else(|| {
            ServiceError::service_specific(1, "HAL getCredential returned null binder")
        })?;
        b.associate_class(hal_credential_class());
        Ok(HalIdentityCredential { binder: b })
    }

    pub fn create_presentation_session(
        &self,
        cipher_suite: i32,
    ) -> ServiceResult<HalPresentationSession> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 3;
        let binder = transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_i32(req, cipher_suite) },
            |reply| unsafe { read_strong_binder(reply) },
        )?;
        let b = binder.ok_or_else(|| {
            ServiceError::service_specific(
                1,
                "HAL createPresentationSession returned null binder",
            )
        })?;
        b.associate_class(hal_session_class());
        Ok(HalPresentationSession { binder: b })
    }

    pub fn get_remotely_provisioned_component(&self) -> ServiceResult<BinderRef> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 4;
        let binder = transact_sync(
            &self.binder,
            TX,
            |_| STATUS_OK,
            |reply| unsafe { read_strong_binder(reply) },
        )?;
        let b = binder.ok_or_else(|| {
            ServiceError::service_specific(
                1,
                "HAL getRemotelyProvisionedComponent returned null binder",
            )
        })?;
        b.associate_class(irpc_class());
        Ok(b)
    }
}

// ---------------------------------------------------------------------------
// 2. HalWritableIdentityCredential Proxy
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct HalWritableIdentityCredential {
    binder: BinderRef,
}

impl HalWritableIdentityCredential {
    pub fn get_attestation_certificate(
        &self,
        attestation_application_id: &[u8],
        attestation_challenge: &[u8],
    ) -> ServiceResult<Vec<Vec<u8>>> {
        const TX: u32 = FIRST_CALL_TRANSACTION;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                let rc = write_byte_vec(req, attestation_application_id);
                if rc != STATUS_OK {
                    return rc;
                }
                write_byte_vec(req, attestation_challenge)
            },
            |reply| unsafe { read_parcelable_vec(reply, |p, e| read_certificate_body(p, e)) },
        )
    }

    pub fn start_personalization(
        &self,
        access_control_profile_count: i32,
        entry_counts: &[i32],
    ) -> ServiceResult<()> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 1;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                let rc = write_i32(req, access_control_profile_count);
                if rc != STATUS_OK {
                    return rc;
                }
                write_i32_vec(req, entry_counts)
            },
            |_| Ok(()),
        )
    }

    pub fn add_access_control_profile(
        &self,
        id: i32,
        reader_certificate: &[u8],
        user_auth_required: bool,
        timeout_millis: i64,
        secure_user_id: i64,
    ) -> ServiceResult<SecureAccessControlProfile> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 2;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                let rc = write_i32(req, id);
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_parcelable(req, |p| write_certificate_body(p, reader_certificate));
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_bool(req, user_auth_required);
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_i64(req, timeout_millis);
                if rc != STATUS_OK {
                    return rc;
                }
                write_i64(req, secure_user_id)
            },
            |reply| unsafe { read_parcelable_required(reply, |p, e| read_sacp_body(p, e)) },
        )
    }

    pub fn begin_add_entry(
        &self,
        access_control_profile_ids: &[i32],
        namespace_name: &str,
        entry_name: &str,
        entry_size: i32,
    ) -> ServiceResult<()> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 3;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                let rc = write_i32_vec(req, access_control_profile_ids);
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_string(req, namespace_name);
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_string(req, entry_name);
                if rc != STATUS_OK {
                    return rc;
                }
                write_i32(req, entry_size)
            },
            |_| Ok(()),
        )
    }

    pub fn add_entry_value(&self, content: &[u8]) -> ServiceResult<Vec<u8>> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 4;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_byte_vec(req, content) },
            |reply| unsafe { read_byte_vec(reply) },
        )
    }

    pub fn finish_adding_entries(&self) -> ServiceResult<(Vec<u8>, Vec<u8>)> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 5;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                // Two `out byte[]` parameters: write -1 length placeholders in request.
                let rc = write_i32(req, -1);
                if rc != STATUS_OK {
                    return rc;
                }
                write_i32(req, -1)
            },
            |reply| unsafe {
                let cred_data = read_byte_vec(reply)?;
                let pop_sig = read_byte_vec(reply)?;
                Ok((cred_data, pop_sig))
            },
        )
    }

    pub fn set_expected_proof_of_provisioning_size(&self, size: i32) -> ServiceResult<()> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 6;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_i32(req, size) },
            |_| Ok(()),
        )
    }

    pub fn set_remotely_provisioned_attestation_key(
        &self,
        key_blob: &[u8],
        encoded_cert_chain: &[u8],
    ) -> ServiceResult<()> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 7;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                let rc = write_byte_vec(req, key_blob);
                if rc != STATUS_OK {
                    return rc;
                }
                write_byte_vec(req, encoded_cert_chain)
            },
            |_| Ok(()),
        )
    }
}

// ---------------------------------------------------------------------------
// 3. HalPresentationSession Proxy
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct HalPresentationSession {
    binder: BinderRef,
}

impl HalPresentationSession {
    pub fn get_ephemeral_key_pair(&self) -> ServiceResult<Vec<u8>> {
        const TX: u32 = FIRST_CALL_TRANSACTION;
        transact_sync(
            &self.binder,
            TX,
            |_| STATUS_OK,
            |reply| unsafe { read_byte_vec(reply) },
        )
    }

    pub fn get_auth_challenge(&self) -> ServiceResult<i64> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 1;
        transact_sync(
            &self.binder,
            TX,
            |_| STATUS_OK,
            |reply| unsafe { read_i64(reply) },
        )
    }

    pub fn set_reader_ephemeral_public_key(&self, public_key: &[u8]) -> ServiceResult<()> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 2;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_byte_vec(req, public_key) },
            |_| Ok(()),
        )
    }

    pub fn set_session_transcript(&self, session_transcript: &[u8]) -> ServiceResult<()> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 3;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_byte_vec(req, session_transcript) },
            |_| Ok(()),
        )
    }

    pub fn get_credential(&self, credential_data: &[u8]) -> ServiceResult<HalIdentityCredential> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 4;
        let binder = transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_byte_vec(req, credential_data) },
            |reply| unsafe { read_strong_binder(reply) },
        )?;
        let b = binder.ok_or_else(|| {
            ServiceError::service_specific(1, "HAL session getCredential returned null binder")
        })?;
        b.associate_class(hal_credential_class());
        Ok(HalIdentityCredential { binder: b })
    }
}

// ---------------------------------------------------------------------------
// 4. HalIdentityCredential Proxy
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct HalIdentityCredential {
    binder: BinderRef,
}

impl HalIdentityCredential {
    pub fn delete_credential(&self) -> ServiceResult<Vec<u8>> {
        const TX: u32 = FIRST_CALL_TRANSACTION;
        transact_sync(
            &self.binder,
            TX,
            |_| STATUS_OK,
            |reply| unsafe { read_byte_vec(reply) },
        )
    }

    pub fn create_ephemeral_key_pair(&self) -> ServiceResult<Vec<u8>> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 1;
        transact_sync(
            &self.binder,
            TX,
            |_| STATUS_OK,
            |reply| unsafe { read_byte_vec(reply) },
        )
    }

    pub fn set_reader_ephemeral_public_key(&self, public_key: &[u8]) -> ServiceResult<()> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 2;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_byte_vec(req, public_key) },
            |_| Ok(()),
        )
    }

    pub fn create_auth_challenge(&self) -> ServiceResult<i64> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 3;
        transact_sync(
            &self.binder,
            TX,
            |_| STATUS_OK,
            |reply| unsafe { read_i64(reply) },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_retrieval(
        &self,
        access_control_profiles: &[SecureAccessControlProfile],
        auth_token: &HardwareAuthToken,
        items_request: &[u8],
        signing_key_blob: &[u8],
        session_transcript: &[u8],
        reader_signature: &[u8],
        request_counts: &[i32],
    ) -> ServiceResult<()> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 4;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                let rc = write_parcelable_vec(req, access_control_profiles, |p, x| write_sacp_body(p, x));
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_parcelable(req, |p| write_hardware_auth_token_body(p, auth_token));
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_byte_vec(req, items_request);
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_byte_vec(req, signing_key_blob);
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_byte_vec(req, session_transcript);
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_byte_vec(req, reader_signature);
                if rc != STATUS_OK {
                    return rc;
                }
                write_i32_vec(req, request_counts)
            },
            |_| Ok(()),
        )
    }

    pub fn start_retrieve_entry_value(
        &self,
        namespace_name: &str,
        entry_name: &str,
        entry_size: i32,
        access_control_profile_ids: &[i32],
    ) -> ServiceResult<()> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 5;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                let rc = write_string(req, namespace_name);
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_string(req, entry_name);
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_i32(req, entry_size);
                if rc != STATUS_OK {
                    return rc;
                }
                write_i32_vec(req, access_control_profile_ids)
            },
            |_| Ok(()),
        )
    }

    pub fn retrieve_entry_value(&self, encrypted_content: &[u8]) -> ServiceResult<Vec<u8>> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 6;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_byte_vec(req, encrypted_content) },
            |reply| unsafe { read_byte_vec(reply) },
        )
    }

    pub fn finish_retrieval(&self) -> ServiceResult<(Vec<u8>, Vec<u8>)> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 7;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                let rc = write_i32(req, -1);
                if rc != STATUS_OK {
                    return rc;
                }
                write_i32(req, -1)
            },
            |reply| unsafe {
                let mac = read_byte_vec(reply)?;
                let device_ns = read_byte_vec(reply)?;
                Ok((mac, device_ns))
            },
        )
    }

    /// Returns `(signing_key_blob, encoded_certificate)`.
    /// Note AIDL reply ordering: return value (`Certificate`) first, then `out byte[] signingKeyBlob`.
    pub fn generate_signing_key_pair(&self) -> ServiceResult<(Vec<u8>, Vec<u8>)> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 8;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_i32(req, -1) },
            |reply| unsafe {
                let cert = read_parcelable_required(reply, |p, e| read_certificate_body(p, e))?;
                let key_blob = read_byte_vec(reply)?;
                Ok((key_blob, cert))
            },
        )
    }

    pub fn set_requested_namespaces(
        &self,
        request_namespaces: &[RequestNamespace],
    ) -> ServiceResult<()> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 9;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                write_parcelable_vec(req, request_namespaces, |p, x| write_request_namespace_body(p, x))
            },
            |_| Ok(()),
        )
    }

    pub fn set_verification_token(&self, token: &VerificationToken) -> ServiceResult<()> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 10;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_parcelable(req, |p| write_verification_token_body(p, token)) },
            |_| Ok(()),
        )
    }

    pub fn delete_credential_with_challenge(&self, challenge: &[u8]) -> ServiceResult<Vec<u8>> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 11;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_byte_vec(req, challenge) },
            |reply| unsafe { read_byte_vec(reply) },
        )
    }

    pub fn prove_ownership(&self, challenge: &[u8]) -> ServiceResult<Vec<u8>> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 12;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe { write_byte_vec(req, challenge) },
            |reply| unsafe { read_byte_vec(reply) },
        )
    }

    pub fn update_credential(&self) -> ServiceResult<HalWritableIdentityCredential> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 13;
        let binder = transact_sync(
            &self.binder,
            TX,
            |_| STATUS_OK,
            |reply| unsafe { read_strong_binder(reply) },
        )?;
        let b = binder.ok_or_else(|| {
            ServiceError::service_specific(1, "HAL updateCredential returned null binder")
        })?;
        b.associate_class(hal_writable_class());
        Ok(HalWritableIdentityCredential { binder: b })
    }

    pub fn finish_retrieval_with_signature(&self) -> ServiceResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        const TX: u32 = FIRST_CALL_TRANSACTION + 14;
        transact_sync(
            &self.binder,
            TX,
            |req| unsafe {
                let rc = write_i32(req, -1);
                if rc != STATUS_OK {
                    return rc;
                }
                let rc = write_i32(req, -1);
                if rc != STATUS_OK {
                    return rc;
                }
                write_i32(req, -1)
            },
            |reply| unsafe {
                let mac = read_byte_vec(reply)?;
                let device_ns = read_byte_vec(reply)?;
                let sig = read_byte_vec(reply)?;
                Ok((mac, device_ns, sig))
            },
        )
    }
}

// ---------------------------------------------------------------------------
// 5. Keystore2 IKeystoreAuthorization Client (exact parity with Credential.cpp)
// ---------------------------------------------------------------------------

/// Fetches `HardwareAuthToken` and `VerificationToken` from `android.security.authorization`.
/// Returns `Ok(true)` if communication succeeded (tokens may remain empty if Keystore2
/// returned a service-specific error such as `NO_AUTH_TOKEN_FOUND`, matching C++ behavior).
/// Returns `Err(())` only on binder communication failure.
pub fn get_tokens_from_keystore2(
    challenge: i64,
    secure_user_id: i64,
    auth_token_max_age_millis: i64,
    auth_token: &mut HardwareAuthToken,
    verification_token: &mut VerificationToken,
) -> Result<(), ()> {
    let binder = match check_service("android.security.authorization") {
        Some(b) => b,
        None => {
            eprintln!("credstore: Error connecting to IKeystoreAuthorization service");
            return Err(());
        }
    };
    binder.associate_class(keystore_authz_class());

    // IKeystoreAuthorization::getAuthTokensForCredStore is method #7 (index 6).
    const TX_GET_AUTH_TOKENS_FOR_CREDSTORE: u32 = FIRST_CALL_TRANSACTION + 6;
    let res = transact_sync(
        &binder,
        TX_GET_AUTH_TOKENS_FOR_CREDSTORE,
        |req| unsafe {
            let rc = write_i64(req, challenge);
            if rc != STATUS_OK {
                return rc;
            }
            let rc = write_i64(req, secure_user_id);
            if rc != STATUS_OK {
                return rc;
            }
            write_i64(req, auth_token_max_age_millis)
        },
        |reply| unsafe {
            read_parcelable_required(reply, |p, end_pos| {
                let mut at = HardwareAuthToken::default();
                let mut ts_challenge = 0i64;
                let mut ts_millis = 0i64;
                let mut ts_mac = Vec::new();
                if AParcel_getDataPosition(p) < end_pos {
                    at = read_parcelable(p, |p, e| read_hardware_auth_token_body(p, e))?.unwrap_or_default();
                }
                if AParcel_getDataPosition(p) < end_pos {
                    if let Some((c, m, mac)) = read_parcelable(p, |tp, tend| {
                        let mut c = 0i64;
                        let mut m = 0i64;
                        let mut mac = Vec::new();
                        if AParcel_getDataPosition(tp) < tend {
                            c = read_i64(tp)?;
                        }
                        if AParcel_getDataPosition(tp) < tend {
                            m = read_parcelable(tp, |p, e| read_timestamp_body(p, e))?.unwrap_or(0);
                        }
                        if AParcel_getDataPosition(tp) < tend {
                            mac = read_byte_vec(tp)?;
                        }
                        Ok((c, m, mac))
                    })? {
                        ts_challenge = c;
                        ts_millis = m;
                        ts_mac = mac;
                    }
                }
                Ok((at, ts_challenge, ts_millis, ts_mac))
            })
        },
    );

    match res {
        Ok((at, ts_challenge, ts_millis, ts_mac)) => {
            *auth_token = at;
            verification_token.challenge = ts_challenge;
            verification_token.timestamp_millis = ts_millis;
            verification_token.security_level = SECURITY_LEVEL_TRUSTED_ENVIRONMENT;
            verification_token.mac = ts_mac;
            Ok(())
        }
        Err(e) => {
            if e.service_specific_code().unwrap_or(0) == 0 {
                eprintln!(
                    "credstore: Error getting tokens from keystore2: {}",
                    e.message()
                );
                Err(())
            } else {
                eprintln!(
                    "credstore: Auth tokens were not received due to: {}",
                    e.message()
                );
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 6. AttestationApplicationId Gathering (exact parity with keystore_attestation_id.cpp)
// ---------------------------------------------------------------------------

const AID_ROOT: u32 = 0;
const AID_SYSTEM: u32 = 1000;

pub fn gather_attestation_application_id(uid: u32) -> Option<Vec<u8>> {
    if uid == AID_SYSTEM || uid == AID_ROOT {
        return build_attestation_application_id_der(&[("AndroidSystem".to_string(), 1)], &[]);
    }

    const MAX_ATTEMPTS: usize = 3;
    const TX_GET_AAID: u32 = FIRST_CALL_TRANSACTION;

    for attempt in 0..MAX_ATTEMPTS {
        if let Some(binder) = wait_for_service("sec_key_att_app_id_provider") {
            binder.associate_class(aaid_provider_class());
            let res = transact_sync(
                &binder,
                TX_GET_AAID,
                |req| unsafe { write_i32(req, uid as i32) },
                |reply| unsafe {
                    read_parcelable_required(reply, |p, end_pos| {
                        let mut packages = Vec::new();
                        let mut first_sigs = Vec::new();
                        if AParcel_getDataPosition(p) < end_pos {
                            let pkg_infos = read_parcelable_vec(p, |pp, pend| {
                                let mut pkg_name = String::new();
                                let mut version_code = 0i64;
                                let mut sigs = Vec::new();
                                if AParcel_getDataPosition(pp) < pend {
                                    pkg_name = read_string(pp)?;
                                }
                                if AParcel_getDataPosition(pp) < pend {
                                    version_code = read_i64(pp)?;
                                }
                                if AParcel_getDataPosition(pp) < pend {
                                    sigs = read_parcelable_vec(pp, |sp, send| {
                                        if AParcel_getDataPosition(sp) < send {
                                            read_byte_vec(sp)
                                        } else {
                                            Ok(Vec::new())
                                        }
                                    })?;
                                }
                                Ok((pkg_name, version_code, sigs))
                            })?;
                            for (idx, (name, ver, sigs)) in pkg_infos.into_iter().enumerate() {
                                if idx == 0 {
                                    first_sigs = sigs;
                                }
                                packages.push((name, ver));
                            }
                        }
                        Ok((packages, first_sigs))
                    })
                },
            );
            match res {
                Ok((packages, sigs)) => {
                    return build_attestation_application_id_der(&packages, &sigs);
                }
                Err(e) => {
                    eprintln!(
                        "credstore: Retry {} get attestation ID for {} failed: {}",
                        attempt,
                        uid,
                        e.message()
                    );
                }
            }
        }
        if attempt + 1 < MAX_ATTEMPTS {
            thread::sleep(Duration::from_millis(500));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 7. RKPD Client (exact parity with rkpd_client.cpp)
// ---------------------------------------------------------------------------

struct RkpPromiseState {
    done: bool,
    result: Option<RemotelyProvisionedKey>,
}

type RkpPromise = Arc<(Mutex<RkpPromiseState>, Condvar)>;

struct RkpKeyCbData {
    promise: RkpPromise,
}

struct RkpRegCbData {
    promise: RkpPromise,
    key_id: i32,
}

unsafe extern "C" fn rkp_key_cb_on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn rkp_key_cb_on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Box::from_raw(user_data as *mut RkpKeyCbData));
    }
}

unsafe extern "C" fn rkp_key_cb_on_transact(
    binder: *mut AIBinder,
    code: u32,
    in_parcel: *const AParcel,
    _out_parcel: *mut AParcel,
) -> binder_status_t {
    let ud = AIBinder_getUserData(binder);
    if ud.is_null() {
        return STATUS_BAD_VALUE;
    }
    let data = &*(ud as *const RkpKeyCbData);
    let (lock, cvar) = &*data.promise;
    match code {
        // onSuccess(in RemotelyProvisionedKey key)
        FIRST_CALL_TRANSACTION => {
            let key = read_parcelable(in_parcel, |p, end_pos| {
                let mut k = RemotelyProvisionedKey::default();
                if AParcel_getDataPosition(p) < end_pos {
                    k.key_blob = read_byte_vec(p)?;
                }
                if AParcel_getDataPosition(p) < end_pos {
                    k.encoded_cert_chain = read_byte_vec(p)?;
                }
                Ok(k)
            })
            .ok()
            .flatten();
            let mut st = lock.lock().unwrap();
            if !st.done {
                st.done = true;
                st.result = key;
                cvar.notify_all();
            }
            STATUS_OK
        }
        // onCancel() or onError(ErrorCode, String)
        x if x == FIRST_CALL_TRANSACTION + 1 || x == FIRST_CALL_TRANSACTION + 2 => {
            let mut st = lock.lock().unwrap();
            if !st.done {
                st.done = true;
                st.result = None;
                cvar.notify_all();
            }
            STATUS_OK
        }
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

fn rkp_key_cb_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| {
        let cdesc = CString::new(DESC_RKP_KEY_CB).unwrap();
        let clazz = unsafe {
            AIBinder_Class_define(
                cdesc.as_ptr(),
                Some(rkp_key_cb_on_create),
                Some(rkp_key_cb_on_destroy),
                Some(rkp_key_cb_on_transact),
            )
        };
        SyncBinderClass::new(clazz)
    })
    .as_ptr()
}

unsafe extern "C" fn rkp_reg_cb_on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn rkp_reg_cb_on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Box::from_raw(user_data as *mut RkpRegCbData));
    }
}

unsafe extern "C" fn rkp_reg_cb_on_transact(
    binder: *mut AIBinder,
    code: u32,
    in_parcel: *const AParcel,
    _out_parcel: *mut AParcel,
) -> binder_status_t {
    let ud = AIBinder_getUserData(binder);
    if ud.is_null() {
        return STATUS_BAD_VALUE;
    }
    let data = &*(ud as *const RkpRegCbData);
    match code {
        // onSuccess(in IRegistration registration)
        FIRST_CALL_TRANSACTION => {
            let reg_opt = read_strong_binder(in_parcel).ok().flatten();
            if let Some(reg) = reg_opt {
                reg.associate_class(rkp_reg_class());
                let key_cb_data = Box::into_raw(Box::new(RkpKeyCbData {
                    promise: Arc::clone(&data.promise),
                })) as *mut c_void;
                let key_cb_raw = AIBinder_new(rkp_key_cb_class(), key_cb_data);
                if let Some(key_cb) = BinderRef::from_raw(key_cb_raw) {
                    let res = transact_oneway(&reg, FIRST_CALL_TRANSACTION, |req| {
                        let rc = write_i32(req, data.key_id);
                        if rc != STATUS_OK {
                            return rc;
                        }
                        write_strong_binder(req, Some(&key_cb))
                    });
                    if res.is_ok() {
                        return STATUS_OK;
                    }
                }
            }
            let (lock, cvar) = &*data.promise;
            let mut st = lock.lock().unwrap();
            if !st.done {
                st.done = true;
                st.result = None;
                cvar.notify_all();
            }
            STATUS_OK
        }
        // onCancel() or onError(String)
        x if x == FIRST_CALL_TRANSACTION + 1 || x == FIRST_CALL_TRANSACTION + 2 => {
            let (lock, cvar) = &*data.promise;
            let mut st = lock.lock().unwrap();
            if !st.done {
                st.done = true;
                st.result = None;
                cvar.notify_all();
            }
            STATUS_OK
        }
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

fn rkp_reg_cb_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| {
        let cdesc = CString::new(DESC_RKP_REG_CB).unwrap();
        let clazz = unsafe {
            AIBinder_Class_define(
                cdesc.as_ptr(),
                Some(rkp_reg_cb_on_create),
                Some(rkp_reg_cb_on_destroy),
                Some(rkp_reg_cb_on_transact),
            )
        };
        SyncBinderClass::new(clazz)
    })
    .as_ptr()
}

fn get_rpc_unique_id(rpc: &BinderRef) -> Option<String> {
    const TX_GET_HW_INFO: u32 = FIRST_CALL_TRANSACTION;
    transact_sync(
        rpc,
        TX_GET_HW_INFO,
        |_| STATUS_OK,
        |reply| unsafe {
            read_parcelable_required(reply, |p, end_pos| {
                // RpcHardwareInfo: versionNumber (i32), rpcAuthorName (String),
                // supportedEekCurve (i32), uniqueId (@nullable String), ...
                if AParcel_getDataPosition(p) < end_pos {
                    let _ = read_i32(p)?;
                }
                if AParcel_getDataPosition(p) < end_pos {
                    let _ = read_string(p)?;
                }
                if AParcel_getDataPosition(p) < end_pos {
                    let _ = read_i32(p)?;
                }
                if AParcel_getDataPosition(p) < end_pos {
                    return read_nullable_string(p);
                }
                Ok(None)
            })
        },
    )
    .ok()
    .flatten()
}

fn find_rpc_service_name(rpc: &BinderRef) -> Option<String> {
    let target_id = get_rpc_unique_id(rpc)?;
    for instance in get_declared_instances(DESC_IRPC) {
        let full_name = format!("{}/{}", DESC_IRPC, instance);
        if let Some(candidate) = wait_for_service(&full_name) {
            candidate.associate_class(irpc_class());
            if get_rpc_unique_id(&candidate).as_deref() == Some(target_id.as_str()) {
                return Some(full_name);
            }
        }
    }
    None
}

/// Fetches a remotely provisioned attestation key from RKPD (`remote_provisioning`),
/// matching `android::security::rkp::support::getRpcKey(rpc, callingUid, 30)`.
pub fn get_rpc_key(
    rpc: &BinderRef,
    key_id: i32,
    timeout_secs: u64,
) -> Option<RemotelyProvisionedKey> {
    let rpc_name = find_rpc_service_name(rpc)?;
    let rkp_service = wait_for_service("remote_provisioning")?;
    rkp_service.associate_class(rkp_prov_class());

    let promise: RkpPromise = Arc::new((
        Mutex::new(RkpPromiseState {
            done: false,
            result: None,
        }),
        Condvar::new(),
    ));

    let reg_cb_data = Box::into_raw(Box::new(RkpRegCbData {
        promise: Arc::clone(&promise),
        key_id,
    })) as *mut c_void;
    let reg_cb = unsafe { BinderRef::from_raw(AIBinder_new(rkp_reg_cb_class(), reg_cb_data)) }?;

    transact_oneway(&rkp_service, FIRST_CALL_TRANSACTION, |req| unsafe {
        let rc = write_string(req, &rpc_name);
        if rc != STATUS_OK {
            return rc;
        }
        write_strong_binder(req, Some(&reg_cb))
    })
    .ok()?;

    let (lock, cvar) = &*promise;
    let guard = lock.lock().unwrap();
    let (mut guard, _) = cvar
        .wait_timeout_while(guard, Duration::from_secs(timeout_secs), |st| !st.done)
        .unwrap();
    guard.result.take()
}
