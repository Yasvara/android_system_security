// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust `credstore` daemon (Android 17, zero external crates).
//!
//! Publishes `android.security.identity` (`ICredentialStoreFactory`) via
//! `libbinder_ndk.so`, connects to `android.hardware.identity.IIdentityCredentialStore`
//! (`/default` and `/directAccess`), and persists credentials in `/data/misc/credstore/`
//! using the exact AOSP CBOR on-disk format.

mod binder_ffi;
mod credential;
mod credential_data;
mod credential_store;
mod factory;
mod hal_client;
mod proto;
mod session;
mod writable_credential;

use std::ffi::CString;
use std::process;

use binder_ffi::{
    ABinderProcess_joinThreadPool, ABinderProcess_setThreadPoolMaxThreadCount,
    ABinderProcess_startThreadPool, AServiceManager_addService, STATUS_OK,
};
use factory::CredentialStoreFactory;

const SERVICE_NAME: &str = "android.security.identity";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("credstore: A directory must be specified");
        process::exit(1);
    }

    let data_dir = &args[1];
    if let Err(e) = std::env::set_current_dir(data_dir) {
        eprintln!("credstore: chdir: {}: {}", data_dir, e);
        process::exit(1);
    }

    let factory = CredentialStoreFactory::new(data_dir.clone());
    let factory_binder = match factory.into_binder() {
        Some(b) => b,
        None => {
            eprintln!("credstore: Failed to instantiate CredentialStoreFactory binder");
            process::exit(1);
        }
    };

    let service_cname = CString::new(SERVICE_NAME).expect("valid service name");
    let rc = unsafe { AServiceManager_addService(factory_binder.as_ptr(), service_cname.as_ptr()) };
    if rc != STATUS_OK {
        eprintln!(
            "credstore: Failed to register service '{}': {}",
            SERVICE_NAME, rc
        );
        process::exit(1);
    }

    eprintln!(
        "credstore: Registered '{}' (data_dir='{}')",
        SERVICE_NAME, data_dir
    );

    unsafe {
        // Match C++ main.cpp: max 2 binder threads (required for nested RKPD/Keystore2 callbacks).
        ABinderProcess_setThreadPoolMaxThreadCount(2);
        ABinderProcess_startThreadPool();
        ABinderProcess_joinThreadPool();
    }
}
