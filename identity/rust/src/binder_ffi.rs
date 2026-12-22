// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Raw `extern "C"` FFI bindings to `libbinder_ndk.so` and safe Rust parcel,
//! status, and binder proxy/server wrappers with 100% AIDL C++/NDK/Java wire
//! compatibility.
//!
//! Zero external crates (`std` + raw `extern "C"` `libbinder_ndk` only).

#![allow(non_camel_case_types, dead_code)]

use std::ffi::{c_char, c_void, CStr, CString};
use std::ptr;

// ---------------------------------------------------------------------------
// Opaque libbinder_ndk handles
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct AIBinder {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AIBinder_Class {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AParcel {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AStatus {
    _private: [u8; 0],
}

// ---------------------------------------------------------------------------
// Primitive typedefs & constants (android/binder_status.h & binder_ibinder.h)
// ---------------------------------------------------------------------------

pub type binder_status_t = i32;
pub type binder_exception_t = i32;
pub type transaction_code_t = u32;
pub type binder_flags_t = u32;
pub type uid_t = u32;
pub type pid_t = i32;

pub const FIRST_CALL_TRANSACTION: transaction_code_t = 0x0000_0001;
pub const LAST_CALL_TRANSACTION: transaction_code_t = 0x00ff_ffff;
pub const INTERFACE_VERSION_TRANSACTION: transaction_code_t = FIRST_CALL_TRANSACTION + 16_777_214;

pub const FLAG_ONEWAY: binder_flags_t = 0x0000_0001;

pub const STATUS_OK: binder_status_t = 0;
pub const STATUS_UNKNOWN_ERROR: binder_status_t = i32::MIN;
pub const STATUS_NO_MEMORY: binder_status_t = -12;
pub const STATUS_INVALID_OPERATION: binder_status_t = -38;
pub const STATUS_BAD_VALUE: binder_status_t = -22;
pub const STATUS_BAD_TYPE: binder_status_t = STATUS_UNKNOWN_ERROR + 1;
pub const STATUS_NAME_NOT_FOUND: binder_status_t = -2;
pub const STATUS_PERMISSION_DENIED: binder_status_t = -1;
pub const STATUS_NO_INIT: binder_status_t = -19;
pub const STATUS_ALREADY_EXISTS: binder_status_t = -17;
pub const STATUS_DEAD_OBJECT: binder_status_t = -32;
pub const STATUS_FAILED_TRANSACTION: binder_status_t = STATUS_UNKNOWN_ERROR + 2;
pub const STATUS_BAD_INDEX: binder_status_t = -75;
pub const STATUS_NOT_ENOUGH_DATA: binder_status_t = -61;
pub const STATUS_WOULD_BLOCK: binder_status_t = -11;
pub const STATUS_TIMED_OUT: binder_status_t = -110;
pub const STATUS_UNKNOWN_TRANSACTION: binder_status_t = -74;
pub const STATUS_UNEXPECTED_NULL: binder_status_t = STATUS_UNKNOWN_ERROR + 8;

pub const EX_NONE: binder_exception_t = 0;
pub const EX_SECURITY: binder_exception_t = -1;
pub const EX_BAD_PARCELABLE: binder_exception_t = -2;
pub const EX_ILLEGAL_ARGUMENT: binder_exception_t = -3;
pub const EX_NULL_POINTER: binder_exception_t = -4;
pub const EX_ILLEGAL_STATE: binder_exception_t = -5;
pub const EX_NETWORK_MAIN_THREAD: binder_exception_t = -6;
pub const EX_UNSUPPORTED_OPERATION: binder_exception_t = -7;
pub const EX_SERVICE_SPECIFIC: binder_exception_t = -8;
pub const EX_PARCELABLE: binder_exception_t = -9;
pub const EX_TRANSACTION_FAILED: binder_exception_t = -129;

pub const NON_NULL_PARCELABLE_FLAG: i32 = 1;
pub const NULL_PARCELABLE_FLAG: i32 = 0;

/// Guard against adversarial IPC array lengths.
pub const MAX_PARCEL_ARRAY_LEN: usize = 65_536;
/// Guard against oversized byte arrays (16 MiB).
pub const MAX_PARCEL_BYTE_LEN: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Callback function pointer typedefs
// ---------------------------------------------------------------------------

pub type AIBinder_Class_onCreate = Option<unsafe extern "C" fn(args: *mut c_void) -> *mut c_void>;
pub type AIBinder_Class_onDestroy = Option<unsafe extern "C" fn(user_data: *mut c_void)>;
pub type AIBinder_Class_onTransact = Option<
    unsafe extern "C" fn(
        binder: *mut AIBinder,
        code: transaction_code_t,
        in_parcel: *const AParcel,
        out_parcel: *mut AParcel,
    ) -> binder_status_t,
>;

pub type AParcel_stringAllocator = Option<
    unsafe extern "C" fn(
        string_data: *mut c_void,
        length: i32,
        buffer: *mut *mut c_char,
    ) -> bool,
>;

pub type AParcel_byteArrayAllocator = Option<
    unsafe extern "C" fn(
        array_data: *mut c_void,
        length: i32,
        out_buffer: *mut *mut i8,
    ) -> bool,
>;

pub type AParcel_int32ArrayAllocator = Option<
    unsafe extern "C" fn(
        array_data: *mut c_void,
        length: i32,
        out_buffer: *mut *mut i32,
    ) -> bool,
>;

pub type AParcel_int64ArrayAllocator = Option<
    unsafe extern "C" fn(
        array_data: *mut c_void,
        length: i32,
        out_buffer: *mut *mut i64,
    ) -> bool,
>;

pub type AServiceManager_forEachDeclaredInstanceCallback =
    Option<unsafe extern "C" fn(instance: *const c_char, context: *mut c_void)>;

// ---------------------------------------------------------------------------
// Raw `libbinder_ndk.so` FFI declarations (Android target)
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
extern "C" {
    pub fn AIBinder_Class_define(
        interface_descriptor: *const c_char,
        on_create: AIBinder_Class_onCreate,
        on_destroy: AIBinder_Class_onDestroy,
        on_transact: AIBinder_Class_onTransact,
    ) -> *mut AIBinder_Class;

    pub fn AIBinder_new(clazz: *const AIBinder_Class, args: *mut c_void) -> *mut AIBinder;
    pub fn AIBinder_incStrong(binder: *mut AIBinder);
    pub fn AIBinder_decStrong(binder: *mut AIBinder);
    pub fn AIBinder_getUserData(binder: *mut AIBinder) -> *mut c_void;
    pub fn AIBinder_getCallingUid() -> uid_t;
    pub fn AIBinder_getCallingPid() -> pid_t;
    pub fn AIBinder_associateClass(binder: *mut AIBinder, clazz: *const AIBinder_Class) -> bool;
    pub fn AIBinder_prepareTransaction(
        binder: *mut AIBinder,
        in_parcel: *mut *mut AParcel,
    ) -> binder_status_t;
    pub fn AIBinder_transact(
        binder: *mut AIBinder,
        code: transaction_code_t,
        in_parcel: *mut *mut AParcel,
        out_parcel: *mut *mut AParcel,
        flags: binder_flags_t,
    ) -> binder_status_t;

    pub fn AServiceManager_addService(
        binder: *mut AIBinder,
        instance: *const c_char,
    ) -> binder_exception_t;
    pub fn AServiceManager_checkService(instance: *const c_char) -> *mut AIBinder;
    pub fn AServiceManager_waitForService(instance: *const c_char) -> *mut AIBinder;
    pub fn AServiceManager_isDeclared(instance: *const c_char) -> bool;
    pub fn AServiceManager_forEachDeclaredInstance(
        interface: *const c_char,
        context: *mut c_void,
        callback: AServiceManager_forEachDeclaredInstanceCallback,
    );

    pub fn ABinderProcess_setThreadPoolMaxThreadCount(num_threads: u32) -> bool;
    pub fn ABinderProcess_startThreadPool();
    pub fn ABinderProcess_joinThreadPool();

    pub fn AParcel_delete(parcel: *mut AParcel);
    pub fn AParcel_getDataPosition(parcel: *const AParcel) -> i32;
    pub fn AParcel_setDataPosition(parcel: *const AParcel, position: i32) -> binder_status_t;

    pub fn AParcel_readInt32(parcel: *const AParcel, value: *mut i32) -> binder_status_t;
    pub fn AParcel_writeInt32(parcel: *mut AParcel, value: i32) -> binder_status_t;

    pub fn AParcel_readInt64(parcel: *const AParcel, value: *mut i64) -> binder_status_t;
    pub fn AParcel_writeInt64(parcel: *mut AParcel, value: i64) -> binder_status_t;

    pub fn AParcel_readBool(parcel: *const AParcel, value: *mut bool) -> binder_status_t;
    pub fn AParcel_writeBool(parcel: *mut AParcel, value: bool) -> binder_status_t;

    pub fn AParcel_readString(
        parcel: *const AParcel,
        string_data: *mut c_void,
        allocator: AParcel_stringAllocator,
    ) -> binder_status_t;
    pub fn AParcel_writeString(
        parcel: *mut AParcel,
        string: *const c_char,
        length: i32,
    ) -> binder_status_t;

    pub fn AParcel_readByteArray(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcel_byteArrayAllocator,
    ) -> binder_status_t;
    pub fn AParcel_writeByteArray(
        parcel: *mut AParcel,
        array_data: *const i8,
        length: i32,
    ) -> binder_status_t;

    pub fn AParcel_readInt32Array(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcel_int32ArrayAllocator,
    ) -> binder_status_t;
    pub fn AParcel_writeInt32Array(
        parcel: *mut AParcel,
        array_data: *const i32,
        length: i32,
    ) -> binder_status_t;

    pub fn AParcel_readInt64Array(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcel_int64ArrayAllocator,
    ) -> binder_status_t;
    pub fn AParcel_writeInt64Array(
        parcel: *mut AParcel,
        array_data: *const i64,
        length: i32,
    ) -> binder_status_t;

    pub fn AParcel_readStrongBinder(
        parcel: *const AParcel,
        binder: *mut *mut AIBinder,
    ) -> binder_status_t;
    pub fn AParcel_writeStrongBinder(
        parcel: *mut AParcel,
        binder: *mut AIBinder,
    ) -> binder_status_t;

    pub fn AParcel_readStatusHeader(
        parcel: *const AParcel,
        status: *mut *mut AStatus,
    ) -> binder_status_t;
    pub fn AParcel_writeStatusHeader(
        parcel: *mut AParcel,
        status: *const AStatus,
    ) -> binder_status_t;

    pub fn AStatus_newOk() -> *mut AStatus;
    pub fn AStatus_fromExceptionCode(exception: binder_exception_t) -> *mut AStatus;
    pub fn AStatus_fromExceptionCodeWithMessage(
        exception: binder_exception_t,
        message: *const c_char,
    ) -> *mut AStatus;
    pub fn AStatus_fromServiceSpecificError(service_specific: i32) -> *mut AStatus;
    pub fn AStatus_fromServiceSpecificErrorWithMessage(
        service_specific: i32,
        message: *const c_char,
    ) -> *mut AStatus;
    pub fn AStatus_fromStatus(status: binder_status_t) -> *mut AStatus;
    pub fn AStatus_isOk(status: *const AStatus) -> bool;
    pub fn AStatus_getExceptionCode(status: *const AStatus) -> binder_exception_t;
    pub fn AStatus_getServiceSpecificError(status: *const AStatus) -> i32;
    pub fn AStatus_getMessage(status: *const AStatus) -> *const c_char;
    pub fn AStatus_delete(status: *mut AStatus);
}

// ---------------------------------------------------------------------------
// Host-only mock implementation for `cargo test` / `rust_test_host`
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "android"))]
#[allow(non_snake_case)]
mod host_mock {
    use super::*;
    use std::cell::Cell;

    pub struct MockParcel {
        pub buf: Vec<u8>,
        pub pos: Cell<usize>,
    }

    impl MockParcel {
        pub fn new() -> Self {
            Self {
                buf: Vec::new(),
                pos: Cell::new(0),
            }
        }

        fn align4(n: usize) -> usize {
            (n + 3) & !3
        }

        fn write_bytes(&mut self, bytes: &[u8]) {
            let p = self.pos.get();
            let end = p + bytes.len();
            if end > self.buf.len() {
                self.buf.resize(end, 0);
            }
            self.buf[p..end].copy_from_slice(bytes);
            self.pos.set(end);
        }

        fn read_bytes(&self, out: &mut [u8]) -> binder_status_t {
            let p = self.pos.get();
            let end = match p.checked_add(out.len()) {
                Some(e) if e <= self.buf.len() => e,
                _ => return STATUS_NOT_ENOUGH_DATA,
            };
            out.copy_from_slice(&self.buf[p..end]);
            self.pos.set(end);
            STATUS_OK
        }
    }

    pub struct MockStatus {
        pub exception: binder_exception_t,
        pub service_specific: i32,
        pub message: CString,
    }

    pub struct MockBinder {
        pub user_data: *mut c_void,
        pub refs: Cell<usize>,
    }

    pub unsafe extern "C" fn AIBinder_Class_define(
        _interface_descriptor: *const c_char,
        _on_create: AIBinder_Class_onCreate,
        _on_destroy: AIBinder_Class_onDestroy,
        _on_transact: AIBinder_Class_onTransact,
    ) -> *mut AIBinder_Class {
        Box::into_raw(Box::new(0u8)) as *mut AIBinder_Class
    }

    pub unsafe extern "C" fn AIBinder_new(
        _clazz: *const AIBinder_Class,
        args: *mut c_void,
    ) -> *mut AIBinder {
        Box::into_raw(Box::new(MockBinder {
            user_data: args,
            refs: Cell::new(1),
        })) as *mut AIBinder
    }

    pub unsafe extern "C" fn AIBinder_incStrong(binder: *mut AIBinder) {
        if !binder.is_null() {
            let b = &*(binder as *const MockBinder);
            b.refs.set(b.refs.get() + 1);
        }
    }

    pub unsafe extern "C" fn AIBinder_decStrong(binder: *mut AIBinder) {
        if !binder.is_null() {
            let b = &*(binder as *const MockBinder);
            let r = b.refs.get();
            if r <= 1 {
                drop(Box::from_raw(binder as *mut MockBinder));
            } else {
                b.refs.set(r - 1);
            }
        }
    }

    pub unsafe extern "C" fn AIBinder_getUserData(binder: *mut AIBinder) -> *mut c_void {
        if binder.is_null() {
            ptr::null_mut()
        } else {
            (*(binder as *const MockBinder)).user_data
        }
    }

    pub unsafe extern "C" fn AIBinder_getCallingUid() -> uid_t {
        10000
    }

    pub unsafe extern "C" fn AIBinder_getCallingPid() -> pid_t {
        1
    }

    pub unsafe extern "C" fn AIBinder_associateClass(
        _binder: *mut AIBinder,
        _clazz: *const AIBinder_Class,
    ) -> bool {
        true
    }

    pub unsafe extern "C" fn AIBinder_prepareTransaction(
        _binder: *mut AIBinder,
        in_parcel: *mut *mut AParcel,
    ) -> binder_status_t {
        *in_parcel = Box::into_raw(Box::new(MockParcel::new())) as *mut AParcel;
        STATUS_OK
    }

    pub unsafe extern "C" fn AIBinder_transact(
        _binder: *mut AIBinder,
        _code: transaction_code_t,
        in_parcel: *mut *mut AParcel,
        out_parcel: *mut *mut AParcel,
        _flags: binder_flags_t,
    ) -> binder_status_t {
        if !in_parcel.is_null() && !(*in_parcel).is_null() {
            AParcel_delete(*in_parcel);
            *in_parcel = ptr::null_mut();
        }
        if !out_parcel.is_null() {
            *out_parcel = ptr::null_mut();
        }
        STATUS_DEAD_OBJECT
    }

    pub unsafe extern "C" fn AServiceManager_addService(
        _binder: *mut AIBinder,
        _instance: *const c_char,
    ) -> binder_exception_t {
        EX_NONE
    }

    pub unsafe extern "C" fn AServiceManager_checkService(
        _instance: *const c_char,
    ) -> *mut AIBinder {
        ptr::null_mut()
    }

    pub unsafe extern "C" fn AServiceManager_waitForService(
        _instance: *const c_char,
    ) -> *mut AIBinder {
        ptr::null_mut()
    }

    pub unsafe extern "C" fn AServiceManager_isDeclared(_instance: *const c_char) -> bool {
        false
    }

    pub unsafe extern "C" fn AServiceManager_forEachDeclaredInstance(
        _interface: *const c_char,
        _context: *mut c_void,
        _callback: AServiceManager_forEachDeclaredInstanceCallback,
    ) {
    }

    pub unsafe extern "C" fn ABinderProcess_setThreadPoolMaxThreadCount(_num_threads: u32) -> bool {
        true
    }
    pub unsafe extern "C" fn ABinderProcess_startThreadPool() {}
    pub unsafe extern "C" fn ABinderProcess_joinThreadPool() {}

    pub unsafe extern "C" fn AParcel_delete(parcel: *mut AParcel) {
        if !parcel.is_null() {
            drop(Box::from_raw(parcel as *mut MockParcel));
        }
    }

    pub unsafe extern "C" fn AParcel_getDataPosition(parcel: *const AParcel) -> i32 {
        (*(parcel as *const MockParcel)).pos.get() as i32
    }

    pub unsafe extern "C" fn AParcel_setDataPosition(
        parcel: *const AParcel,
        position: i32,
    ) -> binder_status_t {
        if position < 0 {
            return STATUS_BAD_VALUE;
        }
        (*(parcel as *const MockParcel)).pos.set(position as usize);
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readInt32(
        parcel: *const AParcel,
        value: *mut i32,
    ) -> binder_status_t {
        let mut b = [0u8; 4];
        let rc = (*(parcel as *const MockParcel)).read_bytes(&mut b);
        if rc == STATUS_OK {
            *value = i32::from_ne_bytes(b);
        }
        rc
    }

    pub unsafe extern "C" fn AParcel_writeInt32(
        parcel: *mut AParcel,
        value: i32,
    ) -> binder_status_t {
        (*(parcel as *mut MockParcel)).write_bytes(&value.to_ne_bytes());
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readInt64(
        parcel: *const AParcel,
        value: *mut i64,
    ) -> binder_status_t {
        let mut b = [0u8; 8];
        let rc = (*(parcel as *const MockParcel)).read_bytes(&mut b);
        if rc == STATUS_OK {
            *value = i64::from_ne_bytes(b);
        }
        rc
    }

    pub unsafe extern "C" fn AParcel_writeInt64(
        parcel: *mut AParcel,
        value: i64,
    ) -> binder_status_t {
        (*(parcel as *mut MockParcel)).write_bytes(&value.to_ne_bytes());
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readBool(
        parcel: *const AParcel,
        value: *mut bool,
    ) -> binder_status_t {
        let mut v = 0i32;
        let rc = AParcel_readInt32(parcel, &mut v);
        if rc == STATUS_OK {
            *value = v != 0;
        }
        rc
    }

    pub unsafe extern "C" fn AParcel_writeBool(
        parcel: *mut AParcel,
        value: bool,
    ) -> binder_status_t {
        AParcel_writeInt32(parcel, if value { 1 } else { 0 })
    }

    pub unsafe extern "C" fn AParcel_readString(
        parcel: *const AParcel,
        string_data: *mut c_void,
        allocator: AParcel_stringAllocator,
    ) -> binder_status_t {
        let mut len = 0i32;
        let rc = AParcel_readInt32(parcel, &mut len);
        if rc != STATUS_OK {
            return rc;
        }
        let alloc = match allocator {
            Some(f) => f,
            None => return STATUS_BAD_VALUE,
        };
        if len < 0 {
            let mut out: *mut c_char = ptr::null_mut();
            let _ = alloc(string_data, -1, &mut out);
            return STATUS_OK;
        }
        let ulen = len as usize;
        let mut raw = vec![0u8; MockParcel::align4(ulen)];
        let rc = (*(parcel as *const MockParcel)).read_bytes(&mut raw);
        if rc != STATUS_OK {
            return rc;
        }
        let mut out: *mut c_char = ptr::null_mut();
        if !alloc(string_data, len + 1, &mut out) {
            return STATUS_NO_MEMORY;
        }
        if !out.is_null() {
            ptr::copy_nonoverlapping(raw.as_ptr(), out as *mut u8, ulen);
            *(out.add(ulen)) = 0;
        }
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_writeString(
        parcel: *mut AParcel,
        string: *const c_char,
        length: i32,
    ) -> binder_status_t {
        if string.is_null() || length < 0 {
            return AParcel_writeInt32(parcel, -1);
        }
        let ulen = length as usize;
        AParcel_writeInt32(parcel, length);
        let slice = std::slice::from_raw_parts(string as *const u8, ulen);
        let padded_len = MockParcel::align4(ulen);
        let mut buf = vec![0u8; padded_len];
        buf[..ulen].copy_from_slice(slice);
        (*(parcel as *mut MockParcel)).write_bytes(&buf);
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readByteArray(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcel_byteArrayAllocator,
    ) -> binder_status_t {
        let mut len = 0i32;
        let rc = AParcel_readInt32(parcel, &mut len);
        if rc != STATUS_OK {
            return rc;
        }
        let alloc = match allocator {
            Some(f) => f,
            None => return STATUS_BAD_VALUE,
        };
        if len < 0 {
            let mut out: *mut i8 = ptr::null_mut();
            let _ = alloc(array_data, -1, &mut out);
            return STATUS_OK;
        }
        let ulen = len as usize;
        let mut raw = vec![0u8; MockParcel::align4(ulen)];
        let rc = (*(parcel as *const MockParcel)).read_bytes(&mut raw);
        if rc != STATUS_OK {
            return rc;
        }
        let mut out: *mut i8 = ptr::null_mut();
        if !alloc(array_data, len, &mut out) {
            return STATUS_NO_MEMORY;
        }
        if ulen > 0 && !out.is_null() {
            ptr::copy_nonoverlapping(raw.as_ptr(), out as *mut u8, ulen);
        }
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_writeByteArray(
        parcel: *mut AParcel,
        array_data: *const i8,
        length: i32,
    ) -> binder_status_t {
        if array_data.is_null() || length < 0 {
            return AParcel_writeInt32(parcel, -1);
        }
        let ulen = length as usize;
        AParcel_writeInt32(parcel, length);
        let padded_len = MockParcel::align4(ulen);
        let mut buf = vec![0u8; padded_len];
        if ulen > 0 {
            let slice = std::slice::from_raw_parts(array_data as *const u8, ulen);
            buf[..ulen].copy_from_slice(slice);
        }
        (*(parcel as *mut MockParcel)).write_bytes(&buf);
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readInt32Array(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcel_int32ArrayAllocator,
    ) -> binder_status_t {
        let mut len = 0i32;
        let rc = AParcel_readInt32(parcel, &mut len);
        if rc != STATUS_OK {
            return rc;
        }
        let alloc = match allocator {
            Some(f) => f,
            None => return STATUS_BAD_VALUE,
        };
        if len < 0 {
            let mut out: *mut i32 = ptr::null_mut();
            let _ = alloc(array_data, -1, &mut out);
            return STATUS_OK;
        }
        let ulen = len as usize;
        let mut out: *mut i32 = ptr::null_mut();
        if !alloc(array_data, len, &mut out) {
            return STATUS_NO_MEMORY;
        }
        for i in 0..ulen {
            let mut v = 0i32;
            let rc = AParcel_readInt32(parcel, &mut v);
            if rc != STATUS_OK {
                return rc;
            }
            if !out.is_null() {
                *out.add(i) = v;
            }
        }
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_writeInt32Array(
        parcel: *mut AParcel,
        array_data: *const i32,
        length: i32,
    ) -> binder_status_t {
        if array_data.is_null() || length < 0 {
            return AParcel_writeInt32(parcel, -1);
        }
        AParcel_writeInt32(parcel, length);
        for i in 0..(length as usize) {
            AParcel_writeInt32(parcel, *array_data.add(i));
        }
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readInt64Array(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcel_int64ArrayAllocator,
    ) -> binder_status_t {
        let mut len = 0i32;
        let rc = AParcel_readInt32(parcel, &mut len);
        if rc != STATUS_OK {
            return rc;
        }
        let alloc = match allocator {
            Some(f) => f,
            None => return STATUS_BAD_VALUE,
        };
        if len < 0 {
            let mut out: *mut i64 = ptr::null_mut();
            let _ = alloc(array_data, -1, &mut out);
            return STATUS_OK;
        }
        let ulen = len as usize;
        let mut out: *mut i64 = ptr::null_mut();
        if !alloc(array_data, len, &mut out) {
            return STATUS_NO_MEMORY;
        }
        for i in 0..ulen {
            let mut v = 0i64;
            let rc = AParcel_readInt64(parcel, &mut v);
            if rc != STATUS_OK {
                return rc;
            }
            if !out.is_null() {
                *out.add(i) = v;
            }
        }
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_writeInt64Array(
        parcel: *mut AParcel,
        array_data: *const i64,
        length: i32,
    ) -> binder_status_t {
        if array_data.is_null() || length < 0 {
            return AParcel_writeInt32(parcel, -1);
        }
        AParcel_writeInt32(parcel, length);
        for i in 0..(length as usize) {
            AParcel_writeInt64(parcel, *array_data.add(i));
        }
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readStrongBinder(
        _parcel: *const AParcel,
        binder: *mut *mut AIBinder,
    ) -> binder_status_t {
        *binder = ptr::null_mut();
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_writeStrongBinder(
        _parcel: *mut AParcel,
        _binder: *mut AIBinder,
    ) -> binder_status_t {
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readStatusHeader(
        parcel: *const AParcel,
        status: *mut *mut AStatus,
    ) -> binder_status_t {
        let mut ex = 0i32;
        let rc = AParcel_readInt32(parcel, &mut ex);
        if rc != STATUS_OK {
            return rc;
        }
        if ex == EX_NONE {
            *status = AStatus_newOk();
            return STATUS_OK;
        }
        let mut ss = 0i32;
        if ex == EX_SERVICE_SPECIFIC {
            let _ = AParcel_readInt32(parcel, &mut ss);
        }
        *status = Box::into_raw(Box::new(MockStatus {
            exception: ex,
            service_specific: ss,
            message: CString::new("").unwrap(),
        })) as *mut AStatus;
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_writeStatusHeader(
        parcel: *mut AParcel,
        status: *const AStatus,
    ) -> binder_status_t {
        let st = &*(status as *const MockStatus);
        AParcel_writeInt32(parcel, st.exception);
        if st.exception == EX_SERVICE_SPECIFIC {
            AParcel_writeInt32(parcel, st.service_specific);
        }
        STATUS_OK
    }

    pub unsafe extern "C" fn AStatus_newOk() -> *mut AStatus {
        Box::into_raw(Box::new(MockStatus {
            exception: EX_NONE,
            service_specific: 0,
            message: CString::new("").unwrap(),
        })) as *mut AStatus
    }

    pub unsafe extern "C" fn AStatus_fromExceptionCode(exception: binder_exception_t) -> *mut AStatus {
        Box::into_raw(Box::new(MockStatus {
            exception,
            service_specific: 0,
            message: CString::new("").unwrap(),
        })) as *mut AStatus
    }

    pub unsafe extern "C" fn AStatus_fromExceptionCodeWithMessage(
        exception: binder_exception_t,
        message: *const c_char,
    ) -> *mut AStatus {
        let msg = if message.is_null() {
            CString::new("").unwrap()
        } else {
            CStr::from_ptr(message).to_owned()
        };
        Box::into_raw(Box::new(MockStatus {
            exception,
            service_specific: 0,
            message: msg,
        })) as *mut AStatus
    }

    pub unsafe extern "C" fn AStatus_fromServiceSpecificError(service_specific: i32) -> *mut AStatus {
        Box::into_raw(Box::new(MockStatus {
            exception: EX_SERVICE_SPECIFIC,
            service_specific,
            message: CString::new("").unwrap(),
        })) as *mut AStatus
    }

    pub unsafe extern "C" fn AStatus_fromServiceSpecificErrorWithMessage(
        service_specific: i32,
        message: *const c_char,
    ) -> *mut AStatus {
        let msg = if message.is_null() {
            CString::new("").unwrap()
        } else {
            CStr::from_ptr(message).to_owned()
        };
        Box::into_raw(Box::new(MockStatus {
            exception: EX_SERVICE_SPECIFIC,
            service_specific,
            message: msg,
        })) as *mut AStatus
    }

    pub unsafe extern "C" fn AStatus_fromStatus(status: binder_status_t) -> *mut AStatus {
        Box::into_raw(Box::new(MockStatus {
            exception: if status == STATUS_OK {
                EX_NONE
            } else {
                EX_TRANSACTION_FAILED
            },
            service_specific: 0,
            message: CString::new("").unwrap(),
        })) as *mut AStatus
    }

    pub unsafe extern "C" fn AStatus_isOk(status: *const AStatus) -> bool {
        (*(status as *const MockStatus)).exception == EX_NONE
    }

    pub unsafe extern "C" fn AStatus_getExceptionCode(status: *const AStatus) -> binder_exception_t {
        (*(status as *const MockStatus)).exception
    }

    pub unsafe extern "C" fn AStatus_getServiceSpecificError(status: *const AStatus) -> i32 {
        (*(status as *const MockStatus)).service_specific
    }

    pub unsafe extern "C" fn AStatus_getMessage(status: *const AStatus) -> *const c_char {
        (*(status as *const MockStatus)).message.as_ptr()
    }

    pub unsafe extern "C" fn AStatus_delete(status: *mut AStatus) {
        if !status.is_null() {
            drop(Box::from_raw(status as *mut MockStatus));
        }
    }
}

#[cfg(not(target_os = "android"))]
pub use host_mock::*;

// ---------------------------------------------------------------------------
// Safe Rust RAII Wrappers & Sync Helpers
// ---------------------------------------------------------------------------

/// Thread-safe wrapper around an immutable `*const AIBinder_Class`.
pub struct SyncBinderClass(*const AIBinder_Class);
unsafe impl Send for SyncBinderClass {}
unsafe impl Sync for SyncBinderClass {}

impl SyncBinderClass {
    pub fn new(ptr: *const AIBinder_Class) -> Self {
        Self(ptr)
    }

    pub fn as_ptr(&self) -> *const AIBinder_Class {
        self.0
    }
}

/// Owned strong reference to an `AIBinder`.
pub struct BinderRef {
    ptr: *mut AIBinder,
}

unsafe impl Send for BinderRef {}
unsafe impl Sync for BinderRef {}

impl BinderRef {
    /// Takes ownership of an existing strong reference (does NOT increment refcount).
    pub unsafe fn from_raw(ptr: *mut AIBinder) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }

    pub fn as_ptr(&self) -> *mut AIBinder {
        self.ptr
    }

    /// Associates a proxy `AIBinder_Class` so `AIBinder_prepareTransaction` writes
    /// the correct interface descriptor token.
    pub fn associate_class(&self, clazz: *const AIBinder_Class) -> bool {
        if clazz.is_null() {
            return false;
        }
        unsafe { AIBinder_associateClass(self.ptr, clazz) }
    }
}

impl Clone for BinderRef {
    fn clone(&self) -> Self {
        unsafe { AIBinder_incStrong(self.ptr) };
        Self { ptr: self.ptr }
    }
}

impl Drop for BinderRef {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { AIBinder_decStrong(self.ptr) };
        }
    }
}

/// RAII guard for an owned `*mut AParcel`.
pub struct ParcelGuard(*mut AParcel);

impl ParcelGuard {
    pub fn new(ptr: *mut AParcel) -> Self {
        Self(ptr)
    }

    pub fn as_ptr(&self) -> *mut AParcel {
        self.0
    }

    pub fn as_const_ptr(&self) -> *const AParcel {
        self.0 as *const AParcel
    }
}

impl Drop for ParcelGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { AParcel_delete(self.0) };
        }
    }
}

/// Proxy-only `AIBinder_Class` callbacks (for calling remote services).
pub unsafe extern "C" fn proxy_on_create(_args: *mut c_void) -> *mut c_void {
    ptr::null_mut()
}
pub unsafe extern "C" fn proxy_on_destroy(_user_data: *mut c_void) {}
pub unsafe extern "C" fn proxy_on_transact(
    _binder: *mut AIBinder,
    _code: transaction_code_t,
    _in_p: *const AParcel,
    _out_p: *mut AParcel,
) -> binder_status_t {
    STATUS_INVALID_OPERATION
}

pub fn define_proxy_class(descriptor: &str) -> SyncBinderClass {
    let cdesc = CString::new(descriptor).expect("descriptor contains NUL");
    let clazz = unsafe {
        AIBinder_Class_define(
            cdesc.as_ptr(),
            Some(proxy_on_create),
            Some(proxy_on_destroy),
            Some(proxy_on_transact),
        )
    };
    SyncBinderClass::new(clazz)
}

// ---------------------------------------------------------------------------
// Service Status / Error Types (matching android::binder::Status)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum ServiceError {
    ServiceSpecific(i32, String),
    Exception(binder_exception_t, String),
    TransactionFailed(binder_status_t, String),
}

pub type ServiceResult<T> = Result<T, ServiceError>;

impl ServiceError {
    pub fn service_specific(code: i32, msg: impl Into<String>) -> Self {
        Self::ServiceSpecific(code, msg.into())
    }

    pub fn exception_code(&self) -> binder_exception_t {
        match self {
            Self::ServiceSpecific(_, _) => EX_SERVICE_SPECIFIC,
            Self::Exception(code, _) => *code,
            Self::TransactionFailed(_, _) => EX_TRANSACTION_FAILED,
        }
    }

    pub fn service_specific_code(&self) -> Option<i32> {
        match self {
            Self::ServiceSpecific(code, _) => Some(*code),
            _ => None,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::ServiceSpecific(_, m)
            | Self::Exception(_, m)
            | Self::TransactionFailed(_, m) => m,
        }
    }

    /// Converts a HAL error to a credstore service-specific error with a given
    /// `ICredentialStore::ERROR_*` code, matching `Util.cpp::halStatusToError`.
    pub fn to_credstore_error(&self, credstore_error: i32) -> Self {
        let ex = self.exception_code();
        let ss = self.service_specific_code().unwrap_or(0);
        let msg = format!(
            "HAL failed with exception code {} ({}), service-specific error code {}, message '{}'",
            ex,
            exception_name(ex),
            ss,
            self.message()
        );
        Self::ServiceSpecific(credstore_error, msg)
    }

    /// Converts a HAL error to `ICredentialStore::ERROR_GENERIC` (1).
    pub fn to_generic_error(&self) -> Self {
        self.to_credstore_error(1)
    }
}

pub fn exception_name(ex: binder_exception_t) -> &'static str {
    match ex {
        EX_NONE => "EX_NONE",
        EX_SECURITY => "EX_SECURITY",
        EX_BAD_PARCELABLE => "EX_BAD_PARCELABLE",
        EX_ILLEGAL_ARGUMENT => "EX_ILLEGAL_ARGUMENT",
        EX_NULL_POINTER => "EX_NULL_POINTER",
        EX_ILLEGAL_STATE => "EX_ILLEGAL_STATE",
        EX_NETWORK_MAIN_THREAD => "EX_NETWORK_MAIN_THREAD",
        EX_UNSUPPORTED_OPERATION => "EX_UNSUPPORTED_OPERATION",
        EX_SERVICE_SPECIFIC => "EX_SERVICE_SPECIFIC",
        EX_PARCELABLE => "EX_PARCELABLE",
        EX_TRANSACTION_FAILED => "EX_TRANSACTION_FAILED",
        _ => "EX_UNKNOWN",
    }
}

// ---------------------------------------------------------------------------
// Parcel Read / Write Helpers
// ---------------------------------------------------------------------------

pub unsafe fn write_status_ok(out: *mut AParcel) -> binder_status_t {
    let st = AStatus_newOk();
    let rc = AParcel_writeStatusHeader(out, st);
    AStatus_delete(st);
    rc
}

pub unsafe fn write_service_error(out: *mut AParcel, err: &ServiceError) -> binder_status_t {
    let cmsg = CString::new(err.message().replace('\0', " ")).unwrap_or_default();
    let st = match err {
        ServiceError::ServiceSpecific(code, _) => {
            AStatus_fromServiceSpecificErrorWithMessage(*code, cmsg.as_ptr())
        }
        ServiceError::Exception(code, _) => {
            AStatus_fromExceptionCodeWithMessage(*code, cmsg.as_ptr())
        }
        ServiceError::TransactionFailed(code, _) => AStatus_fromStatus(*code),
    };
    let rc = AParcel_writeStatusHeader(out, st);
    AStatus_delete(st);
    rc
}

pub unsafe fn read_reply_status(reply: *const AParcel) -> ServiceResult<()> {
    let mut st: *mut AStatus = ptr::null_mut();
    let rc = AParcel_readStatusHeader(reply, &mut st);
    if rc != STATUS_OK {
        return Err(ServiceError::TransactionFailed(
            rc,
            format!("AParcel_readStatusHeader failed: {}", rc),
        ));
    }
    if st.is_null() {
        return Err(ServiceError::TransactionFailed(
            STATUS_UNEXPECTED_NULL,
            "Null AStatus from reply parcel".to_string(),
        ));
    }
    let ok = AStatus_isOk(st);
    if ok {
        AStatus_delete(st);
        return Ok(());
    }
    let ex = AStatus_getExceptionCode(st);
    let ss = AStatus_getServiceSpecificError(st);
    let msg_ptr = AStatus_getMessage(st);
    let msg = if msg_ptr.is_null() {
        String::new()
    } else {
        CStr::from_ptr(msg_ptr).to_string_lossy().into_owned()
    };
    AStatus_delete(st);

    if ex == EX_SERVICE_SPECIFIC {
        Err(ServiceError::ServiceSpecific(ss, msg))
    } else {
        Err(ServiceError::Exception(ex, msg))
    }
}

pub unsafe fn read_i32(p: *const AParcel) -> Result<i32, binder_status_t> {
    let mut v = 0i32;
    let rc = AParcel_readInt32(p, &mut v);
    if rc == STATUS_OK {
        Ok(v)
    } else {
        Err(rc)
    }
}

pub unsafe fn write_i32(p: *mut AParcel, v: i32) -> binder_status_t {
    AParcel_writeInt32(p, v)
}

pub unsafe fn read_i64(p: *const AParcel) -> Result<i64, binder_status_t> {
    let mut v = 0i64;
    let rc = AParcel_readInt64(p, &mut v);
    if rc == STATUS_OK {
        Ok(v)
    } else {
        Err(rc)
    }
}

pub unsafe fn write_i64(p: *mut AParcel, v: i64) -> binder_status_t {
    AParcel_writeInt64(p, v)
}

pub unsafe fn read_bool(p: *const AParcel) -> Result<bool, binder_status_t> {
    let mut v = false;
    let rc = AParcel_readBool(p, &mut v);
    if rc == STATUS_OK {
        Ok(v)
    } else {
        Err(rc)
    }
}

pub unsafe fn write_bool(p: *mut AParcel, v: bool) -> binder_status_t {
    AParcel_writeBool(p, v)
}

unsafe extern "C" fn rust_string_allocator(
    string_data: *mut c_void,
    length: i32,
    buffer: *mut *mut c_char,
) -> bool {
    let out = &mut *(string_data as *mut Option<Vec<u8>>);
    if length < 0 {
        *out = None;
        *buffer = ptr::null_mut();
        return true;
    }
    let ulen = length as usize;
    if ulen > MAX_PARCEL_BYTE_LEN {
        return false;
    }
    let mut v = vec![0u8; ulen];
    *buffer = v.as_mut_ptr() as *mut c_char;
    *out = Some(v);
    true
}

pub unsafe fn read_nullable_string(p: *const AParcel) -> Result<Option<String>, binder_status_t> {
    let mut slot: Option<Vec<u8>> = None;
    let rc = AParcel_readString(
        p,
        &mut slot as *mut Option<Vec<u8>> as *mut c_void,
        Some(rust_string_allocator),
    );
    if rc != STATUS_OK {
        return Err(rc);
    }
    Ok(slot.map(|mut v| {
        if v.last() == Some(&0) {
            v.pop();
        }
        String::from_utf8_lossy(&v).into_owned()
    }))
}

pub unsafe fn read_string(p: *const AParcel) -> Result<String, binder_status_t> {
    Ok(read_nullable_string(p)?.unwrap_or_default())
}

pub unsafe fn write_string(p: *mut AParcel, s: &str) -> binder_status_t {
    if s.is_empty() {
        let empty = b"\0";
        return AParcel_writeString(p, empty.as_ptr() as *const c_char, 0);
    }
    AParcel_writeString(p, s.as_ptr() as *const c_char, s.len() as i32)
}

unsafe extern "C" fn rust_byte_array_allocator(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i8,
) -> bool {
    let out = &mut *(array_data as *mut Option<Vec<u8>>);
    if length < 0 {
        *out = None;
        *out_buffer = ptr::null_mut();
        return true;
    }
    let ulen = length as usize;
    if ulen > MAX_PARCEL_BYTE_LEN {
        return false;
    }
    let mut v = vec![0u8; ulen];
    *out_buffer = if ulen == 0 {
        ptr::null_mut()
    } else {
        v.as_mut_ptr() as *mut i8
    };
    *out = Some(v);
    true
}

pub unsafe fn read_byte_vec(p: *const AParcel) -> Result<Vec<u8>, binder_status_t> {
    let mut slot: Option<Vec<u8>> = None;
    let rc = AParcel_readByteArray(
        p,
        &mut slot as *mut Option<Vec<u8>> as *mut c_void,
        Some(rust_byte_array_allocator),
    );
    if rc != STATUS_OK {
        return Err(rc);
    }
    Ok(slot.unwrap_or_default())
}

pub unsafe fn write_byte_vec(p: *mut AParcel, data: &[u8]) -> binder_status_t {
    // Non-null empty slice must pass a valid non-null pointer so libbinder_ndk
    // writes length 0 (not -1 / null).
    let ptr = if data.is_empty() {
        b"".as_ptr() as *const i8
    } else {
        data.as_ptr() as *const i8
    };
    AParcel_writeByteArray(p, ptr, data.len() as i32)
}

unsafe extern "C" fn rust_i32_array_allocator(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i32,
) -> bool {
    let out = &mut *(array_data as *mut Option<Vec<i32>>);
    if length < 0 {
        *out = None;
        *out_buffer = ptr::null_mut();
        return true;
    }
    let ulen = length as usize;
    if ulen > MAX_PARCEL_ARRAY_LEN {
        return false;
    }
    let mut v = vec![0i32; ulen];
    *out_buffer = if ulen == 0 {
        ptr::null_mut()
    } else {
        v.as_mut_ptr()
    };
    *out = Some(v);
    true
}

pub unsafe fn read_i32_vec(p: *const AParcel) -> Result<Vec<i32>, binder_status_t> {
    let mut slot: Option<Vec<i32>> = None;
    let rc = AParcel_readInt32Array(
        p,
        &mut slot as *mut Option<Vec<i32>> as *mut c_void,
        Some(rust_i32_array_allocator),
    );
    if rc != STATUS_OK {
        return Err(rc);
    }
    Ok(slot.unwrap_or_default())
}

pub unsafe fn write_i32_vec(p: *mut AParcel, data: &[i32]) -> binder_status_t {
    static EMPTY: [i32; 1] = [0];
    let ptr = if data.is_empty() {
        EMPTY.as_ptr()
    } else {
        data.as_ptr()
    };
    AParcel_writeInt32Array(p, ptr, data.len() as i32)
}

unsafe extern "C" fn rust_i64_array_allocator(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i64,
) -> bool {
    let out = &mut *(array_data as *mut Option<Vec<i64>>);
    if length < 0 {
        *out = None;
        *out_buffer = ptr::null_mut();
        return true;
    }
    let ulen = length as usize;
    if ulen > MAX_PARCEL_ARRAY_LEN {
        return false;
    }
    let mut v = vec![0i64; ulen];
    *out_buffer = if ulen == 0 {
        ptr::null_mut()
    } else {
        v.as_mut_ptr()
    };
    *out = Some(v);
    true
}

pub unsafe fn read_i64_vec(p: *const AParcel) -> Result<Vec<i64>, binder_status_t> {
    let mut slot: Option<Vec<i64>> = None;
    let rc = AParcel_readInt64Array(
        p,
        &mut slot as *mut Option<Vec<i64>> as *mut c_void,
        Some(rust_i64_array_allocator),
    );
    if rc != STATUS_OK {
        return Err(rc);
    }
    Ok(slot.unwrap_or_default())
}

pub unsafe fn write_i64_vec(p: *mut AParcel, data: &[i64]) -> binder_status_t {
    static EMPTY: [i64; 1] = [0];
    let ptr = if data.is_empty() {
        EMPTY.as_ptr()
    } else {
        data.as_ptr()
    };
    AParcel_writeInt64Array(p, ptr, data.len() as i32)
}

pub unsafe fn read_string_vec(p: *const AParcel) -> Result<Vec<String>, binder_status_t> {
    let count = read_i32(p)?;
    if count <= 0 {
        return Ok(Vec::new());
    }
    let ucount = count as usize;
    if ucount > MAX_PARCEL_ARRAY_LEN {
        return Err(STATUS_BAD_VALUE);
    }
    let mut out = Vec::with_capacity(ucount);
    for _ in 0..ucount {
        out.push(read_string(p)?);
    }
    Ok(out)
}

pub unsafe fn write_string_vec(p: *mut AParcel, items: &[String]) -> binder_status_t {
    let rc = write_i32(p, items.len() as i32);
    if rc != STATUS_OK {
        return rc;
    }
    for s in items {
        let rc = write_string(p, s);
        if rc != STATUS_OK {
            return rc;
        }
    }
    STATUS_OK
}

pub unsafe fn read_strong_binder(p: *const AParcel) -> Result<Option<BinderRef>, binder_status_t> {
    let mut raw: *mut AIBinder = ptr::null_mut();
    let rc = AParcel_readStrongBinder(p, &mut raw);
    if rc != STATUS_OK {
        return Err(rc);
    }
    Ok(BinderRef::from_raw(raw))
}

pub unsafe fn write_strong_binder(p: *mut AParcel, b: Option<&BinderRef>) -> binder_status_t {
    let raw = match b {
        Some(r) => r.as_ptr(),
        None => ptr::null_mut(),
    };
    AParcel_writeStrongBinder(p, raw)
}

// ---------------------------------------------------------------------------
// Structured AIDL Parcelable Framing Helpers
// Wire format: [non_null_flag: i32][parcelable_size: i32][fields...]
// where parcelable_size = end_pos - start_pos (includes the 4-byte size word).
// ---------------------------------------------------------------------------

/// Reads a structured parcelable prefixed by `non_null_flag` and `size`.
/// If `non_null_flag == 0`, returns `Ok(None)`.
/// Otherwise calls `f(parcel, end_pos)` and seeks to `end_pos` after `f` returns
/// so forward-compatible trailing fields are safely skipped.
pub unsafe fn read_parcelable<T, F>(
    p: *const AParcel,
    f: F,
) -> Result<Option<T>, binder_status_t>
where
    F: FnOnce(*const AParcel, i32) -> Result<T, binder_status_t>,
{
    let non_null = read_i32(p)?;
    if non_null == NULL_PARCELABLE_FLAG {
        return Ok(None);
    }
    let start_pos = AParcel_getDataPosition(p);
    let size = read_i32(p)?;
    if size < 4 {
        return Err(STATUS_BAD_VALUE);
    }
    let end_pos = start_pos.checked_add(size).ok_or(STATUS_BAD_VALUE)?;
    let val = f(p, end_pos)?;
    let rc = AParcel_setDataPosition(p, end_pos);
    if rc != STATUS_OK {
        return Err(rc);
    }
    Ok(Some(val))
}

/// Reads a non-null structured parcelable (errors on null flag).
pub unsafe fn read_parcelable_required<T, F>(
    p: *const AParcel,
    f: F,
) -> Result<T, binder_status_t>
where
    F: FnOnce(*const AParcel, i32) -> Result<T, binder_status_t>,
{
    read_parcelable(p, f)?.ok_or(STATUS_UNEXPECTED_NULL)
}

/// Writes a non-null structured parcelable:
/// `[1i32][size: i32][body written by f]`.
pub unsafe fn write_parcelable<F>(p: *mut AParcel, f: F) -> binder_status_t
where
    F: FnOnce(*mut AParcel) -> binder_status_t,
{
    let rc = write_i32(p, NON_NULL_PARCELABLE_FLAG);
    if rc != STATUS_OK {
        return rc;
    }
    let start_pos = AParcel_getDataPosition(p);
    let rc = write_i32(p, 0); // placeholder for size
    if rc != STATUS_OK {
        return rc;
    }
    let rc = f(p);
    if rc != STATUS_OK {
        return rc;
    }
    let end_pos = AParcel_getDataPosition(p);
    let rc = AParcel_setDataPosition(p, start_pos);
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_i32(p, end_pos - start_pos);
    if rc != STATUS_OK {
        return rc;
    }
    AParcel_setDataPosition(p, end_pos)
}

/// Reads a vector of structured parcelables: `[count: i32][parcelable_0]...[parcelable_n-1]`.
pub unsafe fn read_parcelable_vec<T, F>(
    p: *const AParcel,
    mut f: F,
) -> Result<Vec<T>, binder_status_t>
where
    F: FnMut(*const AParcel, i32) -> Result<T, binder_status_t>,
{
    let count = read_i32(p)?;
    if count <= 0 {
        return Ok(Vec::new());
    }
    let ucount = count as usize;
    if ucount > MAX_PARCEL_ARRAY_LEN {
        return Err(STATUS_BAD_VALUE);
    }
    let mut out = Vec::with_capacity(ucount);
    for _ in 0..ucount {
        let item = read_parcelable_required(p, &mut f)?;
        out.push(item);
    }
    Ok(out)
}

/// Writes a vector of structured parcelables: `[count: i32][parcelable_0]...[parcelable_n-1]`.
pub unsafe fn write_parcelable_vec<T, F>(
    p: *mut AParcel,
    items: &[T],
    mut f: F,
) -> binder_status_t
where
    F: FnMut(*mut AParcel, &T) -> binder_status_t,
{
    let rc = write_i32(p, items.len() as i32);
    if rc != STATUS_OK {
        return rc;
    }
    for item in items {
        let rc = write_parcelable(p, |parcel| f(parcel, item));
        if rc != STATUS_OK {
            return rc;
        }
    }
    STATUS_OK
}

// ---------------------------------------------------------------------------
// High-level Client Transaction Helper
// ---------------------------------------------------------------------------

/// Executes a synchronous binder transaction on `binder`, writing request fields
/// via `write_req`, checking the reply status header, and reading reply fields
/// via `read_reply`.
pub fn transact_sync<T, W, R>(
    binder: &BinderRef,
    code: transaction_code_t,
    write_req: W,
    read_reply: R,
) -> ServiceResult<T>
where
    W: FnOnce(*mut AParcel) -> binder_status_t,
    R: FnOnce(*const AParcel) -> Result<T, binder_status_t>,
{
    unsafe {
        let mut in_parcel: *mut AParcel = ptr::null_mut();
        let rc = AIBinder_prepareTransaction(binder.as_ptr(), &mut in_parcel);
        if rc != STATUS_OK || in_parcel.is_null() {
            return Err(ServiceError::TransactionFailed(
                rc,
                format!("AIBinder_prepareTransaction failed: {}", rc),
            ));
        }

        let wrc = write_req(in_parcel);
        if wrc != STATUS_OK {
            AParcel_delete(in_parcel);
            return Err(ServiceError::TransactionFailed(
                wrc,
                format!("Failed writing request parcel: {}", wrc),
            ));
        }

        let mut out_parcel: *mut AParcel = ptr::null_mut();
        let trc = AIBinder_transact(binder.as_ptr(), code, &mut in_parcel, &mut out_parcel, 0);
        // `AIBinder_transact` consumes `in_parcel` (sets it to null); delete if still non-null.
        if !in_parcel.is_null() {
            AParcel_delete(in_parcel);
        }
        let out_guard = ParcelGuard::new(out_parcel);
        if trc != STATUS_OK {
            return Err(ServiceError::TransactionFailed(
                trc,
                format!("AIBinder_transact(code={}) failed: {}", code, trc),
            ));
        }
        if out_guard.as_ptr().is_null() {
            return Err(ServiceError::TransactionFailed(
                STATUS_UNEXPECTED_NULL,
                "Null reply parcel".to_string(),
            ));
        }

        read_reply_status(out_guard.as_const_ptr())?;
        read_reply(out_guard.as_const_ptr()).map_err(|rc| {
            ServiceError::TransactionFailed(
                rc,
                format!("Failed reading reply parcel (code={}): {}", code, rc),
            )
        })
    }
}

/// Executes a oneway binder transaction (`FLAG_ONEWAY`).
pub fn transact_oneway<W>(
    binder: &BinderRef,
    code: transaction_code_t,
    write_req: W,
) -> ServiceResult<()>
where
    W: FnOnce(*mut AParcel) -> binder_status_t,
{
    unsafe {
        let mut in_parcel: *mut AParcel = ptr::null_mut();
        let rc = AIBinder_prepareTransaction(binder.as_ptr(), &mut in_parcel);
        if rc != STATUS_OK || in_parcel.is_null() {
            return Err(ServiceError::TransactionFailed(
                rc,
                format!("AIBinder_prepareTransaction(oneway) failed: {}", rc),
            ));
        }

        let wrc = write_req(in_parcel);
        if wrc != STATUS_OK {
            AParcel_delete(in_parcel);
            return Err(ServiceError::TransactionFailed(
                wrc,
                format!("Failed writing oneway request parcel: {}", wrc),
            ));
        }

        let mut out_parcel: *mut AParcel = ptr::null_mut();
        let trc = AIBinder_transact(
            binder.as_ptr(),
            code,
            &mut in_parcel,
            &mut out_parcel,
            FLAG_ONEWAY,
        );
        if !in_parcel.is_null() {
            AParcel_delete(in_parcel);
        }
        if !out_parcel.is_null() {
            AParcel_delete(out_parcel);
        }
        if trc != STATUS_OK {
            return Err(ServiceError::TransactionFailed(
                trc,
                format!("AIBinder_transact(oneway, code={}) failed: {}", code, trc),
            ));
        }
        Ok(())
    }
}

/// Waits for a VINTF-declared service, returning `None` immediately if not declared
/// (exact parity with `android::waitForDeclaredService`).
pub fn wait_for_declared_service(instance: &str) -> Option<BinderRef> {
    let cinst = CString::new(instance).ok()?;
    unsafe {
        if !AServiceManager_isDeclared(cinst.as_ptr()) {
            return None;
        }
        BinderRef::from_raw(AServiceManager_waitForService(cinst.as_ptr()))
    }
}

pub fn check_service(instance: &str) -> Option<BinderRef> {
    let cinst = CString::new(instance).ok()?;
    unsafe { BinderRef::from_raw(AServiceManager_checkService(cinst.as_ptr())) }
}

pub fn wait_for_service(instance: &str) -> Option<BinderRef> {
    let cinst = CString::new(instance).ok()?;
    unsafe { BinderRef::from_raw(AServiceManager_waitForService(cinst.as_ptr())) }
}

pub fn get_declared_instances(interface: &str) -> Vec<String> {
    unsafe extern "C" fn collect(instance: *const c_char, context: *mut c_void) {
        if instance.is_null() || context.is_null() {
            return;
        }
        let list = &mut *(context as *mut Vec<String>);
        let s = CStr::from_ptr(instance).to_string_lossy().into_owned();
        list.push(s);
    }

    let mut out = Vec::new();
    if let Ok(ciface) = CString::new(interface) {
        unsafe {
            AServiceManager_forEachDeclaredInstance(
                ciface.as_ptr(),
                &mut out as *mut Vec<String> as *mut c_void,
                Some(collect),
            );
        }
    }
    out
}

pub fn calling_uid() -> u32 {
    unsafe { AIBinder_getCallingUid() }
}
