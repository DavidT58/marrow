//! C ABI of the block signer: the VRF draft-03 proof of the pinned Cardano libsodium, the Sum6KES
//! evolution and signature of the pinned `kes-summed-ed25519`, and the wiping of key buffers. The
//! contract is in `../marrow_signer.h`. Only `marrow-signer` links this library.
//!
//! The caller owns and wipes each key buffer. No function keeps a caller pointer after it returns.

use std::ffi::{c_int, c_ulong, c_ulonglong};
use std::mem::ManuallyDrop;
use std::slice;
use std::sync::LazyLock;

use kes_summed_ed25519::kes::{Sum6Kes, Sum6KesSig};
use kes_summed_ed25519::traits::{KesSig, KesSk};

const OK: i32 = 1;
const REFUSED: i32 = 0;
const ERROR: i32 = -1;

const VRF_SEED: usize = 32;
const VRF_PUBLIC: usize = 32;
/// The seed, then the public key.
const VRF_SECRET: usize = VRF_SEED + VRF_PUBLIC;
const VRF_PROOF: usize = 80;
const VRF_OUTPUT: usize = 64;
/// The 608 bytes of a cardano-cli Sum6KES signing key, then its evolution (u32, big-endian), which
/// the crate keeps and the key file does not store.
const KES_STATE: usize = <Sum6Kes<'static> as KesSk<'static>>::SIZE + 4;
const KES_PUBLIC: usize = 32;
const KES_SIGNATURE: usize = Sum6KesSig::SIZE;
const KES_PERIODS: u32 = 1 << 6;
/// What [`marrow_signer_kes_public_key`] signs to test the key. The signature never leaves it.
const PROBE: &[u8] = b"marrow-signer key check";

extern "C" {
    fn sodium_init() -> c_int;
    fn sodium_memzero(data: *mut u8, len: usize);
    fn crypto_vrf_ietfdraft03_keypair_from_seed(pk: *mut u8, sk: *mut u8, seed: *const u8)
        -> c_int;
    fn crypto_vrf_ietfdraft03_prove(
        proof: *mut u8,
        sk: *const u8,
        m: *const u8,
        mlen: c_ulonglong,
    ) -> c_int;
    fn crypto_vrf_ietfdraft03_proof_to_hash(hash: *mut u8, proof: *const u8) -> c_int;
    fn prctl(option: c_int, ...) -> c_int;
}

/// `sodium_init` must succeed before any other libsodium call.
static SODIUM_READY: LazyLock<bool> = LazyLock::new(|| {
    // SAFETY: sodium_init has no preconditions and may be called again.
    unsafe { sodium_init() >= 0 }
});

/// Borrows a caller buffer. A null pointer is valid only for length 0.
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
/// `data` must be null or readable for `len` bytes for the lifetime `'a`.
unsafe fn exact<'a, const N: usize>(data: *const u8, len: usize) -> Option<&'a [u8; N]> {
    if data.is_null() || len != N {
        None
    } else {
        Some(&*data.cast::<[u8; N]>())
    }
}

/// Borrows a caller buffer that must have exactly `N` bytes, for writing.
///
/// # Safety
/// `data` must be null or writable for `len` bytes, with no other borrow, for the lifetime `'a`.
unsafe fn exact_mut<'a, const N: usize>(data: *mut u8, len: usize) -> Option<&'a mut [u8; N]> {
    if data.is_null() || len != N {
        None
    } else {
        Some(&mut *data.cast::<[u8; N]>())
    }
}

/// The crate's view of a key state. The crate wipes the buffer when its key drops, but the caller
/// owns the buffer and keeps it, so this key must never drop.
///
/// # Safety
/// As for [`exact_mut`].
unsafe fn kes_key<'a>(state: *mut u8, len: usize) -> Option<ManuallyDrop<Sum6Kes<'a>>> {
    let state = exact_mut::<KES_STATE>(state, len)?;
    let evolution = u32::from_be_bytes(state[KES_STATE - 4..].try_into().ok()?);
    if evolution >= KES_PERIODS {
        return None;
    }
    Sum6Kes::from_bytes(state).ok().map(ManuallyDrop::new)
}

/// # Safety
/// Each pointer must be readable or writable for its length, without overlap.
#[no_mangle]
pub unsafe extern "C" fn marrow_signer_vrf_public_key(
    key: *const u8,
    key_len: usize,
    public: *mut u8,
    public_len: usize,
) -> i32 {
    let (Some(key), Some(public)) = (
        exact::<VRF_SECRET>(key, key_len),
        exact_mut::<VRF_PUBLIC>(public, public_len),
    ) else {
        return ERROR;
    };
    if !*SODIUM_READY {
        return ERROR;
    }
    let mut derived = [0u8; VRF_SECRET];
    let status = crypto_vrf_ietfdraft03_keypair_from_seed(
        public.as_mut_ptr(),
        derived.as_mut_ptr(),
        key.as_ptr(),
    );
    let fits = derived == *key;
    sodium_memzero(derived.as_mut_ptr(), derived.len());
    match status {
        0 if fits => OK,
        0 => REFUSED,
        _ => ERROR,
    }
}

/// # Safety
/// Each pointer must be readable or writable for its length, without overlap.
#[no_mangle]
pub unsafe extern "C" fn marrow_signer_vrf_prove(
    key: *const u8,
    key_len: usize,
    message: *const u8,
    message_len: usize,
    proof: *mut u8,
    proof_len: usize,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    let (Some(key), Some(message), Some(proof), Some(output)) = (
        exact::<VRF_SECRET>(key, key_len),
        bytes(message, message_len),
        exact_mut::<VRF_PROOF>(proof, proof_len),
        exact_mut::<VRF_OUTPUT>(output, output_len),
    ) else {
        return ERROR;
    };
    if !*SODIUM_READY
        || crypto_vrf_ietfdraft03_prove(
            proof.as_mut_ptr(),
            key.as_ptr(),
            message.as_ptr(),
            message.len() as c_ulonglong,
        ) != 0
        || crypto_vrf_ietfdraft03_proof_to_hash(output.as_mut_ptr(), proof.as_ptr()) != 0
    {
        return ERROR;
    }
    OK
}

/// # Safety
/// Each pointer must be readable or writable for its length, without overlap.
#[no_mangle]
pub unsafe extern "C" fn marrow_signer_kes_public_key(
    state: *mut u8,
    state_len: usize,
    public: *mut u8,
    public_len: usize,
) -> i32 {
    let (Some(key), Some(public)) = (
        kes_key(state, state_len),
        exact_mut::<KES_PUBLIC>(public, public_len),
    ) else {
        return ERROR;
    };
    let root = key.to_pk();
    if key.sign(PROBE).verify(key.get_period(), &root, PROBE).is_err() {
        return REFUSED;
    }
    public.copy_from_slice(root.as_bytes());
    OK
}

/// # Safety
/// `state` must be writable for its length.
#[no_mangle]
pub unsafe extern "C" fn marrow_signer_kes_update(state: *mut u8, state_len: usize) -> i32 {
    let Some(mut key) = kes_key(state, state_len) else {
        return ERROR;
    };
    // The only failure of the crate: the key is at its last evolution.
    match key.update() {
        Ok(()) => OK,
        Err(_) => REFUSED,
    }
}

/// # Safety
/// Each pointer must be readable or writable for its length, without overlap.
#[no_mangle]
pub unsafe extern "C" fn marrow_signer_kes_sign(
    state: *mut u8,
    state_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *mut u8,
    signature_len: usize,
) -> i32 {
    let (Some(key), Some(message), Some(signature)) = (
        kes_key(state, state_len),
        bytes(message, message_len),
        exact_mut::<KES_SIGNATURE>(signature, signature_len),
    ) else {
        return ERROR;
    };
    signature.copy_from_slice(&key.sign(message).to_bytes());
    OK
}

/// # Safety
/// `data` must be writable for `len` bytes, or null with length 0.
#[no_mangle]
pub unsafe extern "C" fn marrow_signer_wipe(data: *mut u8, len: usize) -> i32 {
    if len == 0 {
        return OK;
    }
    if data.is_null() {
        return ERROR;
    }
    sodium_memzero(data, len);
    OK
}

/// # Safety
/// No preconditions.
#[no_mangle]
pub unsafe extern "C" fn marrow_signer_seal_process() -> i32 {
    const PR_SET_DUMPABLE: c_int = 4;
    if prctl(PR_SET_DUMPABLE, 0 as c_ulong) == 0 {
        OK
    } else {
        ERROR
    }
}
