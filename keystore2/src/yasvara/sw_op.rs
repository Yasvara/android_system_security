/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

//! In-process `IKeyMintOperation` implementation for software-backed broken-TEE keys.
//!
//! Only instantiated when `create_operation` encounters a `YVSWKEY1`-prefixed key blob.
//! Healthy hardware TEE keys never touch this module.

use std::sync::Mutex;

use android_hardware_security_keymint::aidl::android::hardware::security::keymint::{
    BeginResult::BeginResult, Digest::Digest, ErrorCode::ErrorCode,
    HardwareAuthToken::HardwareAuthToken, IKeyMintOperation::BnKeyMintOperation,
    IKeyMintOperation::IKeyMintOperation, KeyParameter::KeyParameter,
    KeyParameterValue::KeyParameterValue, KeyPurpose::KeyPurpose, PaddingMode::PaddingMode,
    Tag::Tag,
};
use android_hardware_security_secureclock::aidl::android::hardware::security::secureclock::TimeStampToken::TimeStampToken;
use android_hardware_security_keymint::binder::{self, BinderFeatures, Status};
use yasvara_integrity_attest::sw_tee::{
    decode_software_key_blob, sw_rsa_crypt, sw_sign, sw_verify, SwDigest, SwPadding,
};

const MAX_SW_OP_BYTES: usize = 1024 * 1024;

struct SwOpState {
    pkcs8: Vec<u8>,
    purpose: KeyPurpose,
    digest: SwDigest,
    padding: SwPadding,
    mgf1_digest: SwDigest,
    buf: Vec<u8>,
    finished: bool,
}

impl Drop for SwOpState {
    fn drop(&mut self) {
        self.pkcs8.fill(0);
        self.buf.fill(0);
    }
}

struct SwKeyMintOperation {
    state: Mutex<SwOpState>,
}

impl binder::Interface for SwKeyMintOperation {}

fn km_err(code: ErrorCode) -> Status {
    Status::new_service_specific_error(code.0, None)
}

impl IKeyMintOperation for SwKeyMintOperation {
    fn updateAad(
        &self,
        _input: &[u8],
        _auth_token: Option<&HardwareAuthToken>,
        _time_stamp_token: Option<&TimeStampToken>,
    ) -> binder::Result<()> {
        Ok(())
    }

    fn update(
        &self,
        input: &[u8],
        _auth_token: Option<&HardwareAuthToken>,
        _time_stamp_token: Option<&TimeStampToken>,
    ) -> binder::Result<Vec<u8>> {
        let mut st = self.state.lock().unwrap();
        if st.finished {
            return Err(km_err(ErrorCode::INVALID_OPERATION_HANDLE));
        }
        if st.buf.len().saturating_add(input.len()) > MAX_SW_OP_BYTES {
            return Err(km_err(ErrorCode::INVALID_INPUT_LENGTH));
        }
        st.buf.extend_from_slice(input);
        Ok(Vec::new())
    }

    fn finish(
        &self,
        input: Option<&[u8]>,
        signature: Option<&[u8]>,
        _auth_token: Option<&HardwareAuthToken>,
        _time_stamp_token: Option<&TimeStampToken>,
        _confirmation_token: Option<&[u8]>,
    ) -> binder::Result<Vec<u8>> {
        let mut st = self.state.lock().unwrap();
        if st.finished {
            return Err(km_err(ErrorCode::INVALID_OPERATION_HANDLE));
        }
        if let Some(extra) = input {
            if st.buf.len().saturating_add(extra.len()) > MAX_SW_OP_BYTES {
                st.finished = true;
                return Err(km_err(ErrorCode::INVALID_INPUT_LENGTH));
            }
            st.buf.extend_from_slice(extra);
        }
        st.finished = true;

        let result = match st.purpose {
            KeyPurpose::SIGN => sw_sign(&st.pkcs8, st.digest, st.padding, &st.buf)
                .ok_or_else(|| km_err(ErrorCode::UNKNOWN_ERROR)),
            KeyPurpose::VERIFY => {
                let sig = signature.ok_or_else(|| km_err(ErrorCode::INVALID_ARGUMENT))?;
                if sw_verify(&st.pkcs8, st.digest, st.padding, &st.buf, sig) {
                    Ok(Vec::new())
                } else {
                    Err(km_err(ErrorCode::VERIFICATION_FAILED))
                }
            }
            KeyPurpose::ENCRYPT => sw_rsa_crypt(
                &st.pkcs8,
                true,
                st.padding,
                st.digest,
                st.mgf1_digest,
                &st.buf,
            )
            .ok_or_else(|| km_err(ErrorCode::UNKNOWN_ERROR)),
            KeyPurpose::DECRYPT => sw_rsa_crypt(
                &st.pkcs8,
                false,
                st.padding,
                st.digest,
                st.mgf1_digest,
                &st.buf,
            )
            .ok_or_else(|| km_err(ErrorCode::UNKNOWN_ERROR)),
            _ => Err(km_err(ErrorCode::UNSUPPORTED_PURPOSE)),
        };

        st.pkcs8.fill(0);
        st.buf.clear();
        result
    }

    fn abort(&self) -> binder::Result<()> {
        let mut st = self.state.lock().unwrap();
        st.finished = true;
        st.pkcs8.fill(0);
        st.buf.clear();
        Ok(())
    }
}

fn map_digest(d: Digest) -> Option<SwDigest> {
    match d {
        Digest::NONE => Some(SwDigest::None),
        Digest::SHA1 => Some(SwDigest::Sha1),
        Digest::SHA_2_224 => Some(SwDigest::Sha224),
        Digest::SHA_2_256 => Some(SwDigest::Sha256),
        Digest::SHA_2_384 => Some(SwDigest::Sha384),
        Digest::SHA_2_512 => Some(SwDigest::Sha512),
        _ => None,
    }
}

fn map_padding(p: PaddingMode) -> Option<SwPadding> {
    match p {
        PaddingMode::NONE => Some(SwPadding::None),
        PaddingMode::RSA_PKCS1_1_5_SIGN => Some(SwPadding::RsaPkcs1Sign),
        PaddingMode::RSA_PSS => Some(SwPadding::RsaPss),
        PaddingMode::RSA_PKCS1_1_5_ENCRYPT => Some(SwPadding::RsaPkcs1Encrypt),
        PaddingMode::RSA_OAEP => Some(SwPadding::RsaOaep),
        _ => None,
    }
}

/// Starts an in-process operation for a software-backed (`YVSWKEY1`) key blob.
///
/// No hardware TEE is involved: the PKCS#8 key travels in the blob and every
/// cryptographic step runs in `yasvara_integrity_attest::sw_tee`.
pub fn begin_software_operation(
    purpose: KeyPurpose,
    key_blob: &[u8],
    params: &[KeyParameter],
) -> Result<BeginResult, ErrorCode> {
    let pkcs8 = decode_software_key_blob(key_blob).ok_or(ErrorCode::INVALID_KEY_BLOB)?;
    if !matches!(
        purpose,
        KeyPurpose::SIGN | KeyPurpose::VERIFY | KeyPurpose::ENCRYPT | KeyPurpose::DECRYPT
    ) {
        return Err(ErrorCode::UNSUPPORTED_PURPOSE);
    }

    let mut digest = SwDigest::None;
    let mut padding = SwPadding::None;
    let mut mgf1_digest: Option<SwDigest> = None;

    for kp in params {
        match (&kp.tag, &kp.value) {
            (&Tag::DIGEST, KeyParameterValue::Digest(d)) => {
                digest = map_digest(*d).ok_or(ErrorCode::UNSUPPORTED_DIGEST)?;
            }
            (&Tag::PADDING, KeyParameterValue::PaddingMode(p)) => {
                padding = map_padding(*p).ok_or(ErrorCode::UNSUPPORTED_PADDING_MODE)?;
            }
            (&Tag::RSA_OAEP_MGF_DIGEST, KeyParameterValue::Digest(d)) => {
                mgf1_digest = Some(map_digest(*d).ok_or(ErrorCode::UNSUPPORTED_DIGEST)?);
            }
            _ => {}
        }
    }

    let op = SwKeyMintOperation {
        state: Mutex::new(SwOpState {
            pkcs8: pkcs8.to_vec(),
            purpose,
            digest,
            padding,
            mgf1_digest: mgf1_digest.unwrap_or(SwDigest::Sha1),
            buf: Vec::new(),
            finished: false,
        }),
    };
    let binder = BnKeyMintOperation::new_binder(op, BinderFeatures::default());
    Ok(BeginResult { challenge: 0, params: Vec::new(), operation: Some(binder) })
}
