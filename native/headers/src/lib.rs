//! C ABI for Cardano header checks. The contract is in `../marrow_headers.h`.
//!
//! Ed25519, draft-03 VRF and BLAKE2b come from the pinned Cardano libsodium.
//! Sum6KES comes from the pinned IOG `kes-summed-ed25519` crate.
//!
//! No function retains a caller pointer after it returns.

use std::ffi::{c_int, c_ulonglong};
use std::slice;
use std::sync::LazyLock;

use kes_summed_ed25519::kes::Sum6KesSig;
use kes_summed_ed25519::traits::KesSig;
use kes_summed_ed25519::PublicKey;

const VALID: i32 = 1;
const INVALID: i32 = 0;
const ERROR: i32 = -1;

const ED25519_KEY: usize = 32;
const ED25519_SIGNATURE: usize = 64;
const VRF_KEY: usize = 32;
const VRF_PROOF: usize = 80;
const VRF_OUTPUT: usize = 64;
const KES_KEY: usize = 32;
const KES_SIGNATURE: usize = Sum6KesSig::SIZE;
const KES_PERIODS: u64 = 1 << 6;
// libsodium's documented digest range for BLAKE2b.
const BLAKE2B_OUT_MIN: usize = 16;
const BLAKE2B_OUT_MAX: usize = 64;

extern "C" {
    fn sodium_init() -> c_int;
    fn crypto_sign_ed25519_verify_detached(
        sig: *const u8,
        m: *const u8,
        mlen: c_ulonglong,
        pk: *const u8,
    ) -> c_int;
    fn crypto_vrf_ietfdraft03_verify(
        output: *mut u8,
        pk: *const u8,
        proof: *const u8,
        m: *const u8,
        mlen: c_ulonglong,
    ) -> c_int;
    fn crypto_generichash_blake2b(
        out: *mut u8,
        outlen: usize,
        input: *const u8,
        inlen: c_ulonglong,
        key: *const u8,
        keylen: usize,
    ) -> c_int;
}

/// `sodium_init` must succeed before any other libsodium call.
static SODIUM_READY: LazyLock<bool> = LazyLock::new(|| {
    // SAFETY: sodium_init has no preconditions and may be called again.
    unsafe { sodium_init() >= 0 }
});

/// Borrows a caller buffer. A null pointer is valid only for length 0. The
/// empty slice still has a non-null pointer, which libsodium requires.
///
/// # Safety
/// `data` must be readable for `len` bytes for the lifetime `'a`.
unsafe fn bytes<'a>(data: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if data.is_null() || len > isize::MAX as usize {
        None
    } else {
        Some(slice::from_raw_parts(data, len))
    }
}

/// Borrows a caller buffer that must have exactly `N` bytes.
///
/// # Safety
/// As for [`bytes`].
unsafe fn exact<'a, const N: usize>(data: *const u8, len: usize) -> Option<&'a [u8; N]> {
    bytes(data, len)?.try_into().ok()
}

/// # Safety
/// Each pointer must be readable for its length.
#[no_mangle]
pub unsafe extern "C" fn marrow_vrf_verify(
    key: *const u8,
    key_len: usize,
    proof: *const u8,
    proof_len: usize,
    message: *const u8,
    message_len: usize,
    expected_output: *const u8,
    expected_output_len: usize,
) -> i32 {
    let (Some(key), Some(proof), Some(message), Some(expected_output)) = (
        exact::<VRF_KEY>(key, key_len),
        exact::<VRF_PROOF>(proof, proof_len),
        bytes(message, message_len),
        exact::<VRF_OUTPUT>(expected_output, expected_output_len),
    ) else {
        return ERROR;
    };
    if !*SODIUM_READY {
        return ERROR;
    }
    let mut output = [0u8; VRF_OUTPUT];
    let status = crypto_vrf_ietfdraft03_verify(
        output.as_mut_ptr(),
        key.as_ptr(),
        proof.as_ptr(),
        message.as_ptr(),
        message.len() as c_ulonglong,
    );
    if status == 0 && output == *expected_output {
        VALID
    } else {
        INVALID
    }
}

/// # Safety
/// Each pointer must be readable for its length.
#[no_mangle]
pub unsafe extern "C" fn marrow_kes_verify(
    key: *const u8,
    key_len: usize,
    period: u64,
    signature: *const u8,
    signature_len: usize,
    message: *const u8,
    message_len: usize,
) -> i32 {
    let (Some(key), Some(signature), Some(message)) = (
        exact::<KES_KEY>(key, key_len),
        exact::<KES_SIGNATURE>(signature, signature_len),
        bytes(message, message_len),
    ) else {
        return ERROR;
    };
    if period >= KES_PERIODS {
        return ERROR;
    }
    let (Ok(key), Ok(signature)) = (PublicKey::from_bytes(key), Sum6KesSig::from_bytes(signature))
    else {
        return ERROR;
    };
    match signature.verify(period as u32, &key, message) {
        Ok(()) => VALID,
        Err(_) => INVALID,
    }
}

/// # Safety
/// Each pointer must be readable for its length.
#[no_mangle]
pub unsafe extern "C" fn marrow_ed25519_verify(
    key: *const u8,
    key_len: usize,
    signature: *const u8,
    signature_len: usize,
    message: *const u8,
    message_len: usize,
) -> i32 {
    let (Some(key), Some(signature), Some(message)) = (
        exact::<ED25519_KEY>(key, key_len),
        exact::<ED25519_SIGNATURE>(signature, signature_len),
        bytes(message, message_len),
    ) else {
        return ERROR;
    };
    if !*SODIUM_READY {
        return ERROR;
    }
    let status = crypto_sign_ed25519_verify_detached(
        signature.as_ptr(),
        message.as_ptr(),
        message.len() as c_ulonglong,
        key.as_ptr(),
    );
    if status == 0 { VALID } else { INVALID }
}

/// # Safety
/// `message` must be readable and `out` writable for their lengths. The two
/// buffers must not overlap.
#[no_mangle]
pub unsafe extern "C" fn marrow_blake2b(
    message: *const u8,
    message_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let Some(message) = bytes(message, message_len) else {
        return ERROR;
    };
    if out.is_null()
        || !(BLAKE2B_OUT_MIN..=BLAKE2B_OUT_MAX).contains(&out_len)
        || !*SODIUM_READY
    {
        return ERROR;
    }
    let status = crypto_generichash_blake2b(
        out,
        out_len,
        message.as_ptr(),
        message.len() as c_ulonglong,
        std::ptr::null(),
        0,
    );
    if status == 0 { VALID } else { ERROR }
}

/// FIPS 202 SHA3-256. Byron uses this before BLAKE2b-224 for an address root.
///
/// # Safety
/// The message must be readable and the output writable for their lengths.
#[no_mangle]
pub unsafe extern "C" fn marrow_sha3_256(
    message: *const u8,
    message_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    use sha3::{Digest, Sha3_256};
    let Some(message) = bytes(message, message_len) else {
        return ERROR;
    };
    if out.is_null() || out_len != 32 {
        return ERROR;
    }
    let digest = Sha3_256::digest(message);
    std::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len());
    VALID
}
