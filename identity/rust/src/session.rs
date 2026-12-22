// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `android.security.identity.ISession` Binder server implementation
//! (100% parity with `Session.cpp`).

#![allow(dead_code)]

use std::ffi::{c_void, CString};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::binder_ffi::{
    binder_status_t, read_byte_vec, read_string, write_byte_vec, write_i64, write_service_error,
    write_status_ok, write_strong_binder, AIBinder, AIBinder_Class, AIBinder_Class_define,
    AIBinder_getUserData, AIBinder_new, AParcel, BinderRef, ServiceError, ServiceResult,
    SyncBinderClass, FIRST_CALL_TRANSACTION, STATUS_BAD_VALUE, STATUS_OK,
    STATUS_UNKNOWN_TRANSACTION,
};
use crate::credential_store::{CredentialStore, ERROR_GENERIC};
use crate::hal_client::HalPresentationSession;
use crate::proto::ec_key_pair_get_pkcs12;

pub const DESC_SESSION: &str = "android.security.identity.ISession";

// ISession.aidl transaction codes (1..=5)
const TX_GET_EPHEMERAL_KEY_PAIR: u32 = FIRST_CALL_TRANSACTION;
const TX_GET_AUTH_CHALLENGE: u32 = FIRST_CALL_TRANSACTION + 1;
const TX_SET_READER_EPHEMERAL_PUBLIC_KEY: u32 = FIRST_CALL_TRANSACTION + 2;
const TX_SET_SESSION_TRANSCRIPT: u32 = FIRST_CALL_TRANSACTION + 3;
const TX_GET_CREDENTIAL_FOR_PRESENTATION: u32 = FIRST_CALL_TRANSACTION + 4;

pub struct Session {
    cipher_suite: i32,
    hal_binder: HalPresentationSession,
    store: Arc<CredentialStore>,
}

impl Session {
    pub fn new(
        cipher_suite: i32,
        hal_binder: HalPresentationSession,
        store: Arc<CredentialStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            cipher_suite,
            hal_binder,
            store,
        })
    }

    pub fn get_ephemeral_key_pair(&self) -> ServiceResult<Vec<u8>> {
        let key_pair = self
            .hal_binder
            .get_ephemeral_key_pair()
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

    pub fn get_auth_challenge(&self) -> ServiceResult<i64> {
        self.hal_binder
            .get_auth_challenge()
            .map_err(|e| e.to_generic_error())
    }

    pub fn set_reader_ephemeral_public_key(&self, public_key: &[u8]) -> ServiceResult<()> {
        self.hal_binder
            .set_reader_ephemeral_public_key(public_key)
            .map_err(|e| e.to_generic_error())
    }

    pub fn set_session_transcript(&self, session_transcript: &[u8]) -> ServiceResult<()> {
        self.hal_binder
            .set_session_transcript(session_transcript)
            .map_err(|e| e.to_generic_error())
    }

    pub fn get_credential_for_presentation(&self, credential_name: &str) -> ServiceResult<BinderRef> {
        self.store.get_credential_common(
            credential_name,
            self.cipher_suite,
            Some(self.hal_binder.clone()),
        )
    }

    pub fn into_binder(self: Arc<Self>) -> Option<BinderRef> {
        let raw_ptr = Arc::into_raw(self) as *mut c_void;
        unsafe { BinderRef::from_raw(AIBinder_new(session_class(), raw_ptr)) }
    }
}

unsafe extern "C" fn on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Arc::from_raw(user_data as *const Session));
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
    let obj = &*(ud as *const Session);

    match code {
        TX_GET_EPHEMERAL_KEY_PAIR => match obj.get_ephemeral_key_pair() {
            Ok(bytes) => {
                let rc = write_status_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                write_byte_vec(out_parcel, &bytes)
            }
            Err(e) => write_service_error(out_parcel, &e),
        },
        TX_GET_AUTH_CHALLENGE => match obj.get_auth_challenge() {
            Ok(challenge) => {
                let rc = write_status_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                write_i64(out_parcel, challenge)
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
        TX_SET_SESSION_TRANSCRIPT => {
            let transcript = match read_byte_vec(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match obj.set_session_transcript(&transcript) {
                Ok(()) => write_status_ok(out_parcel),
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        TX_GET_CREDENTIAL_FOR_PRESENTATION => {
            let name = match read_string(in_parcel) {
                Ok(s) => s,
                Err(rc) => return rc,
            };
            match obj.get_credential_for_presentation(&name) {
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
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

fn session_class() -> *const AIBinder_Class {
    static C: OnceLock<SyncBinderClass> = OnceLock::new();
    C.get_or_init(|| {
        let cdesc = CString::new(DESC_SESSION).unwrap();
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
