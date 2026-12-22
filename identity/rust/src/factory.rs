// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `android.security.identity.ICredentialStoreFactory` Binder server implementation
//! (100% parity with `CredentialStoreFactory.cpp`).

#![allow(dead_code)]

use std::ffi::{c_void, CString};
use std::sync::{Arc, Mutex, OnceLock};

use crate::binder_ffi::{
    binder_status_t, read_i32, write_service_error, write_status_ok, write_strong_binder, AIBinder,
    AIBinder_Class, AIBinder_Class_define, AIBinder_getUserData, AIBinder_new, AParcel, BinderRef,
    ServiceError, ServiceResult, SyncBinderClass, FIRST_CALL_TRANSACTION, STATUS_BAD_VALUE,
    STATUS_OK, STATUS_UNKNOWN_TRANSACTION,
};
use crate::credential_store::{CredentialStore, ERROR_GENERIC};
use crate::hal_client::{HalIdentityCredentialStore, DESC_HAL_STORE};

pub const DESC_CREDENTIAL_STORE_FACTORY: &str =
    "android.security.identity.ICredentialStoreFactory";

pub const CREDENTIAL_STORE_TYPE_DEFAULT: i32 = 0;
pub const CREDENTIAL_STORE_TYPE_DIRECT_ACCESS: i32 = 1;

// ICredentialStoreFactory.aidl transaction code (1)
const TX_GET_CREDENTIAL_STORE: u32 = FIRST_CALL_TRANSACTION;

struct StoreCache {
    default_store: Option<BinderRef>,
    direct_access_store: Option<BinderRef>,
}

pub struct CredentialStoreFactory {
    data_path: String,
    cache: Mutex<StoreCache>,
}

impl CredentialStoreFactory {
    pub fn new(data_path: String) -> Arc<Self> {
        Arc::new(Self {
            data_path,
            cache: Mutex::new(StoreCache {
                default_store: None,
                direct_access_store: None,
            }),
        })
    }

    fn create_credential_store(&self, instance_name: &str) -> Option<BinderRef> {
        let hal = match HalIdentityCredentialStore::connect(instance_name) {
            Some(h) => h,
            None => {
                eprintln!(
                    "credstore: Error getting HAL for IdentityCredentialStore with service name '{}/{}'",
                    DESC_HAL_STORE, instance_name
                );
                return None;
            }
        };

        let store = match CredentialStore::init_new(self.data_path.clone(), hal) {
            Some(s) => s,
            None => {
                eprintln!(
                    "credstore: Error initializing CredentialStore with service name '{}/{}'",
                    DESC_HAL_STORE, instance_name
                );
                return None;
            }
        };

        store.into_binder()
    }

    pub fn get_credential_store(&self, credential_store_type: i32) -> ServiceResult<BinderRef> {
        let mut cache = self.cache.lock().unwrap();
        match credential_store_type {
            CREDENTIAL_STORE_TYPE_DEFAULT => {
                if cache.default_store.is_none() {
                    cache.default_store = self.create_credential_store("default");
                }
                cache.default_store.clone().ok_or_else(|| {
                    ServiceError::service_specific(ERROR_GENERIC, "Error creating default store")
                })
            }
            CREDENTIAL_STORE_TYPE_DIRECT_ACCESS => {
                if cache.direct_access_store.is_none() {
                    cache.direct_access_store = self.create_credential_store("directAccess");
                }
                cache.direct_access_store.clone().ok_or_else(|| {
                    ServiceError::service_specific(
                        ERROR_GENERIC,
                        "Error creating direct access store",
                    )
                })
            }
            _ => Err(ServiceError::service_specific(
                ERROR_GENERIC,
                "Unknown credential store type",
            )),
        }
    }

    pub fn into_binder(self: Arc<Self>) -> Option<BinderRef> {
        let raw_ptr = Arc::into_raw(self) as *mut c_void;
        unsafe { BinderRef::from_raw(AIBinder_new(factory_class(), raw_ptr)) }
    }
}

unsafe extern "C" fn on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Arc::from_raw(user_data as *const CredentialStoreFactory));
    }
}

unsafe extern "C" fn on_transact(
    binder: *mut AIBinder,
    code: u32,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> binder_status_t {
    let raw = AIBinder_getUserData(binder) as *const CredentialStoreFactory;
    if raw.is_null() {
        return STATUS_BAD_VALUE;
    }
    let factory = &*raw;

    match code {
        TX_GET_CREDENTIAL_STORE => {
            let store_type = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match factory.get_credential_store(store_type) {
                Ok(store_binder) => {
                    let rc = write_status_ok(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    write_strong_binder(out_parcel, Some(&store_binder))
                }
                Err(e) => write_service_error(out_parcel, &e),
            }
        }
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

fn factory_class() -> *const AIBinder_Class {
    static CLASS: OnceLock<SyncBinderClass> = OnceLock::new();
    CLASS
        .get_or_init(|| {
            let cdesc = CString::new(DESC_CREDENTIAL_STORE_FACTORY).unwrap();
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
