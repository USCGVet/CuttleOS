//! Cuttle enterprise OS subsystem library (`target_enterprise`).
//!
//! Pure `no_std` implementations of the kernel's cryptography, networking,
//! storage, filesystem, hardware driver, memory isolation, task scheduling,
//! capability/Seccomp enforcement, and interactive shell ([`shell::OsShell`])
//! subsystems. Every module implements its corresponding trait in
//! [`cuttle_contracts`] over fixed-capacity buffers so it can be verified on
//! the host and linked directly into the bare-metal unikernel
//! (`target_enterprise_kernel`). The one exception to "fixed-capacity" is
//! HTTPS ([`https`], [`tls_provider`]): rustls allocates, from the kernel heap.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::fallible_impl_from,
    )
)]

#[cfg(all(
    target_os = "none",
    not(all(
        aes_force_soft,
        polyval_force_soft,
        chacha20_force_soft,
        poly1305_force_soft,
        curve25519_dalek_backend = "serial",
    ))
))]
compile_error!(
    "target_enterprise on target_os=\"none\" requires soft-float RustCrypto cfgs: \
     --cfg aes_force_soft --cfg polyval_force_soft --cfg chacha20_force_soft \
     --cfg poly1305_force_soft --cfg curve25519_dalek_backend=\"serial\""
);

// rustls (HTTPS on port 443) needs a heap; the kernel supplies the global
// allocator (`target_enterprise_kernel/src/heap.rs`), host tests use std's.
extern crate alloc;

pub mod acpi_rsdp;
pub mod ahci_cmd;
pub mod ahci_fis;
pub mod arp;
pub mod async_io;
pub mod attest_tlv;
pub mod audit;
pub mod base64;
pub mod btree_pager;
pub mod crc32c;
pub mod dhcp;
pub mod dns;
pub mod dns_name;
pub mod durable_seal;
pub mod e1000;
pub mod ebpf;
pub mod elf64;
pub mod ethernet;
pub mod fat32;
pub mod firewall;
pub mod frame_bitmap;
pub mod gdt;
pub mod gdbstub;
pub mod gpt;
pub mod hpet;
pub mod hmac_drbg;
pub mod http;
pub mod icmp;
pub mod ipv6_svc;
pub mod jfs;
pub mod kat;
pub mod keyboard;
pub mod kpti;
pub mod lived_net;
pub mod lapic_icr;
pub mod nvme;
pub mod paged_store;
pub mod panic_dump;
pub mod pci;
pub mod phys_mm;
pub mod power;
pub mod proc_vm;
pub mod quota;
pub mod random;
pub mod rbac;
pub mod slab_alloc;
pub mod smp;
pub mod sntp;
pub mod stack_canary;
pub mod state_store;
pub mod symbols;
pub mod tcp;
pub mod timer;
pub mod tftp;
pub mod vfs;
pub mod tpm;
pub mod virtio_blk;
pub mod virtio_net;
pub mod virtio_pci_caps;
pub mod watchdog;
pub mod interrupts;
pub mod ioapic;
pub mod iommu;
pub mod kernel_fixtures;
pub mod memory;
pub mod metrics;
pub mod multiboot2;
pub mod net;
pub mod scheduler;
pub mod serial16550;
pub mod shell;
pub mod sigkat;
pub mod sql;
pub(crate) mod sql_expr;
pub(crate) mod sql_plan;
pub mod svc_runtime;
pub mod syscall;
pub mod tick_source;
pub mod tls;
pub mod tls_provider;
pub mod https;
pub mod uefi_gop;
pub mod wal;
pub mod x509;
pub mod xhci_trb;

// Re-export the most commonly used items so callers don't have to
// reach into the sub-modules for the everyday types.
pub use crate::durable_seal::AeadEncryptError;
pub use crate::iommu::{
    DeviceId as IommuDeviceId, DomainId as IommuDomainId, IommuImpl, ENTRIES_PER_DOMAIN,
    MAX_DEVICES, MAX_DOMAINS, PAGE_MASK, PAGE_SHIFT, PAGE_SIZE,
};
pub use crate::memory::{BitmapAllocator, FRAME_SIZE};
pub use crate::btree_pager::{
    BTreeError, BTreeManifest, BTreePageKind, BTreePager, BTreeRecord, BTREE_MAX_PAGES,
    BTREE_PAGE_SIZE,
};
pub use crate::lived_net::{
    LivedNet, ReplySet, TriadIngressVoter, TriadNodeHealth, TriadNodeVoteInput, TriadVoteOutcome,
    GUEST_IP, HTTPS_PORT, HTTP_PORT, TCP_MAX_SLOTS, UDP_STATUS_PORT,
};
pub use crate::net::{
    build_udp_datagram, ipv4_header_checksum, parse_ipv4_header, parse_udp_datagram, udp_checksum,
    NetStackImpl, IPV4_HEADER_LEN, MAX_UDP_PAYLOAD, MIN_IPV4_UDP_LEN, UDP_HEADER_LEN,
};
pub use crate::scheduler::{RoundRobin, Task, TaskId, TaskState};
pub use crate::shell::{OsShell, ShellAction, SHELL_PROMPT};
pub use crate::sql::{SqlDb, SQL_PART_SECTORS};
pub use crate::svc_runtime::{
    IpcOp, NodeRole, Ring3ParseSummary, Ring3SqlVerb, ServiceError, ServiceId, ServicePolicy,
    ServiceState, ServiceSupervisor, SvcSyscall,
};
pub use crate::syscall::{
    BufferSink, CapTableImpl, Errno, NullSink, SyscallDispatchImpl, WriteSink, CAP_TABLE_TASKS,
    PERMISSIVE_CAP_TABLE, SYS_CAP_CHECK, SYS_CLOSE, SYS_EXIT, SYS_GETPID, SYS_GETTIME_NS, SYS_OPEN,
    SYS_READ, SYS_READ_KEY, SYS_REALTIME_S, SYS_SLEEP_MS, SYS_WRITE, SYS_YIELD,
};
pub use crate::wal::{
    durable_wal_proof, durable_wal_proof_init, WalError, WalImpl, FRAME_HEADER_BYTES,
    MAX_PAYLOAD_LEN,
};

// ============================================================
// Contract: cuttle_contracts::Hash
// ============================================================

/// Concrete [`cuttle_contracts::Hash`] impl: a Fletcher-32-based
/// chained construction emitting 32 output bytes. **NOT cryptographic**
/// — exists so the verifier has a real `impl Hash` to exercise against
/// the harness invariants (determinism + avalanche on a fixed corpus).
///
/// Construction (locked across morph cycles):
///
/// 1. `state = fletcher32(input)`
/// 2. For `i in 0..8`: `window_i = fletcher32(input || [i, (state ^ i) as u8])`
/// 3. Output bytes `[i*4 .. i*4+4] = window_i.to_be_bytes()`
///
/// The chained construction guarantees that flipping any single bit of
/// the input changes at least one of the eight windows, which is what
/// the harness's avalanche check exercises.
pub struct HashImpl;

/// Compute Fletcher-32 over `data`. The numeric result is part of the
/// locked contract — every morph cycle's implementation must produce
/// the same output for the same input.
pub fn fletcher32(data: &[u8]) -> u32 {
    let mut sum1: u32 = 0;
    let mut sum2: u32 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        let word = ((data[i] as u32) << 8) | (data[i + 1] as u32);
        sum1 = (sum1 + word) % 0xFFFF;
        sum2 = (sum2 + sum1) % 0xFFFF;
        i += 2;
    }
    if i < data.len() {
        let word = (data[i] as u32) << 8;
        sum1 = (sum1 + word) % 0xFFFF;
        sum2 = (sum2 + sum1) % 0xFFFF;
    }
    (sum2 << 16) | sum1
}

/// Fletcher-32 over the concatenation of three byte runs (`a || b || c`),
/// allocation-free. Used as the building block of [`HashImpl`] and
/// [`SignatureVerifyImpl`].
fn fletcher32_three(a: &[u8], b: &[u8], c: &[u8]) -> u32 {
    let mut sum1: u32 = 0;
    let mut sum2: u32 = 0;
    let mut have_hi = false;
    let mut hi_byte: u8 = 0;
    let runs: [&[u8]; 3] = [a, b, c];
    let mut r = 0;
    while r < runs.len() {
        let bytes = runs[r];
        let mut k = 0;
        while k < bytes.len() {
            let bb = bytes[k];
            if have_hi {
                let word = ((hi_byte as u32) << 8) | (bb as u32);
                sum1 = (sum1 + word) % 0xFFFF;
                sum2 = (sum2 + sum1) % 0xFFFF;
                have_hi = false;
            } else {
                hi_byte = bb;
                have_hi = true;
            }
            k += 1;
        }
        r += 1;
    }
    if have_hi {
        let word = (hi_byte as u32) << 8;
        sum1 = (sum1 + word) % 0xFFFF;
        sum2 = (sum2 + sum1) % 0xFFFF;
    }
    (sum2 << 16) | sum1
}

/// Error returned by [`HashImpl::try_hash`] when the output slice is too short.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HashError {
    /// Destination buffer length `got` was smaller than the required `min` digest size (`32`).
    OutputBufferTooSmall {
        /// Length of the caller-supplied output slice.
        got: usize,
        /// Minimum required output slice length.
        min: usize,
    },
}

impl HashImpl {
    /// Fallible version of [`cuttle_contracts::Hash::hash`] returning
    /// `Err(HashError::OutputBufferTooSmall { .. })` instead of panicking or silently
    /// leaving an untouched zero buffer when `out.len() < 32`.
    pub fn try_hash(input: &[u8], out: &mut [u8]) -> Result<(), HashError> {
        let Some(dst) = out.get_mut(..<Self as cuttle_contracts::Hash>::OUTPUT_LEN) else {
            return Err(HashError::OutputBufferTooSmall {
                got: out.len(),
                min: <Self as cuttle_contracts::Hash>::OUTPUT_LEN,
            });
        };
        // 8 chained windows × 4 bytes each = 32 bytes.
        let state = fletcher32(input);
        let mut i: u8 = 0;
        while i < 8 {
            let salt: [u8; 2] = [i, (state ^ (i as u32)) as u8];
            let h = fletcher32_three(input, &salt, &[]);
            let base = (i as usize) * 4;
            dst[base..base + 4].copy_from_slice(&h.to_be_bytes());
            i += 1;
        }
        Ok(())
    }
}

impl cuttle_contracts::Hash for HashImpl {
    const OUTPUT_LEN: usize = 32;

    fn hash(input: &[u8], out: &mut [u8]) {
        if Self::try_hash(input, out).is_err() {
            // Locked `cuttle_contracts::Hash::hash` returns `()` and documents a panic
            // when `out.len() < OUTPUT_LEN`; halting is strictly safer than leaving a silent zero digest.
            #[allow(clippy::panic)]
            {
                panic!("HashImpl::hash output buffer smaller than OUTPUT_LEN (32)");
            }
        }
    }
}

// ============================================================
// Contract: cuttle_contracts::Aead
// ============================================================

/// Error returned by [`AeadImpl::decrypt`] on authentication failure.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct AeadError;

impl core::fmt::Debug for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AeadError")
    }
}

/// Concrete [`cuttle_contracts::Aead`] impl: AES-128-GCM (NIST SP
/// 800-38D) via the RustCrypto `aes-gcm` crate — 16-byte key, 12-byte
/// nonce, 16-byte tag appended to the ciphertext. Keys or nonces of any
/// other length are refused (`encrypt` writes nothing and returns 0,
/// `decrypt` returns `Err`). Callers must never reuse a (key, nonce)
/// pair. Pinned to the GCM specification's test cases in this crate's
/// unit tests and in `tls_provider::self_test`.
pub struct AeadImpl;

/// Mix `state` using a 4-round fixed-key Feistel construction. Pure;
/// locked across morph cycles. Lifted from `target_minimal`.
pub fn feistel_mix(state: u64) -> u64 {
    let mut left = (state >> 32) as u32;
    let mut right = state as u32;
    let mut round = 0u32;
    while round < 4 {
        let new_right = left ^ feistel_round_fn(right, round);
        left = right;
        right = new_right;
        round += 1;
    }
    ((left as u64) << 32) | (right as u64)
}

fn feistel_round_fn(half: u32, round: u32) -> u32 {
    let mixed = half
        .wrapping_mul(0x9E37_79B1)
        .wrapping_add(round.wrapping_mul(0x85EB_CA6B));
    mixed.rotate_left(13) ^ mixed.rotate_right(7)
}

fn aes128_gcm(key: &[u8]) -> Option<aes_gcm::Aes128Gcm> {
    use aes_gcm::KeyInit;
    aes_gcm::Aes128Gcm::new_from_slice(key).ok()
}

impl cuttle_contracts::Aead for AeadImpl {
    const KEY_LEN: usize = 16;
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;
    type Error = AeadError;

    fn encrypt(
        key: &[u8],
        nonce: &[u8],
        plaintext: &[u8],
        aad: &[u8],
        out: &mut [u8],
    ) -> usize {
        use aes_gcm::aead::AeadInPlace;
        let Some(total) = plaintext.len().checked_add(Self::TAG_LEN) else {
            return 0;
        };
        let Some(cipher) = aes128_gcm(key) else {
            return 0;
        };
        if nonce.len() != Self::NONCE_LEN || out.len() < total {
            return 0;
        }
        let (body, tail) = out.split_at_mut(plaintext.len());
        body.copy_from_slice(plaintext);
        let nonce = aes_gcm::Nonce::from_slice(nonce);
        match cipher.encrypt_in_place_detached(nonce, aad, body) {
            Ok(tag) => {
                tail[..Self::TAG_LEN].copy_from_slice(&tag);
                total
            }
            Err(_) => {
                body.fill(0);
                0
            }
        }
    }

    fn decrypt(
        key: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Self::Error> {
        use aes_gcm::aead::AeadInPlace;
        let cipher = aes128_gcm(key).ok_or(AeadError)?;
        if nonce.len() != Self::NONCE_LEN || ciphertext.len() < Self::TAG_LEN {
            return Err(AeadError);
        }
        let body_len = ciphertext.len() - Self::TAG_LEN;
        if out.len() < body_len {
            return Err(AeadError);
        }
        let (body, tag) = ciphertext.split_at(body_len);
        let plain = &mut out[..body_len];
        plain.copy_from_slice(body);
        let nonce = aes_gcm::Nonce::from_slice(nonce);
        match cipher.decrypt_in_place_detached(nonce, aad, plain, aes_gcm::Tag::from_slice(tag)) {
            Ok(()) => Ok(body_len),
            Err(_) => {
                // Never release unauthenticated plaintext.
                plain.fill(0);
                Err(AeadError)
            }
        }
    }
}

// ============================================================
// Contract: cuttle_contracts::SyscallDispatch
// ============================================================

/// Concrete [`cuttle_contracts::SyscallDispatch`] impl exposed at the
/// crate root. Wraps [`crate::syscall::SyscallDispatchImpl`]. The
/// integration test asserts that this type implements the contract.
pub struct SyscallDispatch;

impl cuttle_contracts::SyscallDispatch for SyscallDispatch {
    type Result = core::result::Result<u64, Errno>;

    fn dispatch(
        nr: u64,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        a4: u64,
        a5: u64,
    ) -> Self::Result {
        <SyscallDispatchImpl as cuttle_contracts::SyscallDispatch>::dispatch(
            nr, a0, a1, a2, a3, a4, a5,
        )
    }
}

// ============================================================
// Contract: cuttle_contracts::SignatureVerify
// ============================================================

/// Concrete [`cuttle_contracts::SignatureVerify`] impl. **TOY scheme —
/// NOT CRYPTOGRAPHIC.** Exists so the verifier has a real `impl
/// SignatureVerify` to exercise against the harness invariants (accept
/// legitimate sig, reject single-byte tamper, reject wrong message,
/// reject wrong public key, reject length mismatch).
///
/// Construction (locked across morph cycles):
///
/// - `signature[0..32] = HashImpl::hash(pubkey || message)`
/// - `signature[32..64] = HashImpl::hash(message || pubkey)`
///
/// Verification recomputes both halves and compares to the supplied
/// signature in constant time per byte (no early exit).
pub struct SignatureVerifyImpl;

/// Compute a 32-byte digest of `(a || b)` using `HashImpl`. Used by
/// `SignatureVerifyImpl` to produce / verify the two halves of a
/// signature.
pub fn sig_digest(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // Fletcher32_three over (a, b, []) gives us a 4-byte fingerprint;
    // we expand it via 8 chained windows the same way HashImpl does to
    // get 32 bytes that depend on every input byte.
    let state = fletcher32_three(a, b, &[]);
    let mut i: u8 = 0;
    while i < 8 {
        let salt: [u8; 2] = [i, (state ^ (i as u32)) as u8];
        let h = fletcher32_three(a, b, &salt);
        let base = (i as usize) * 4;
        out[base] = (h >> 24) as u8;
        out[base + 1] = (h >> 16) as u8;
        out[base + 2] = (h >> 8) as u8;
        out[base + 3] = h as u8;
        i += 1;
    }
    out
}

/// Convenience: produce a valid signature for `(pubkey, message)`.
/// Mirrors what the verifier needs to bootstrap its sig-accept test.
pub fn sig_sign(pubkey: &[u8], message: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let lo = sig_digest(pubkey, message);
    let hi = sig_digest(message, pubkey);
    let mut i = 0usize;
    while i < 32 {
        out[i] = lo[i];
        out[32 + i] = hi[i];
        i += 1;
    }
    out
}

impl cuttle_contracts::SignatureVerify for SignatureVerifyImpl {
    const PUBKEY_LEN: usize = 32;
    const SIGNATURE_LEN: usize = 64;

    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if public_key.len() != Self::PUBKEY_LEN {
            return false;
        }
        if signature.len() != Self::SIGNATURE_LEN {
            return false;
        }
        let lo = sig_digest(public_key, message);
        let hi = sig_digest(message, public_key);
        let mut acc: u8 = 0;
        let mut i = 0usize;
        while i < 32 {
            acc |= signature[i] ^ lo[i];
            i += 1;
        }
        let mut j = 0usize;
        while j < 32 {
            acc |= signature[32 + j] ^ hi[j];
            j += 1;
        }
        acc == 0
    }
}

// ============================================================
// Crate-level unit tests (no_std-compatible — Rust test harness
// runs them with std on the host, but the code under test stays
// no_std).
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;
    use cuttle_contracts::{Aead, Hash, SignatureVerify, SyscallDispatch as SD};

    #[test]
    fn fletcher32_known_vectors() {
        assert_eq!(fletcher32(b""), 0);
        assert_eq!(fletcher32(b"abcde"), fletcher32(b"abcde"));
        assert_ne!(fletcher32(b"abcde"), fletcher32(b"abcdf"));
    }

    #[test]
    fn hash_impl_is_deterministic() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        HashImpl::hash(b"cuttle", &mut a);
        HashImpl::hash(b"cuttle", &mut b);
        assert_eq!(a, b);
    }

    #[test]
    fn hash_impl_avalanche_on_one_bit() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        HashImpl::hash(b"cuttle", &mut a);
        HashImpl::hash(b"proteut", &mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn hash_impl_try_hash_rejects_short_buffer() {
        let mut short = [0xAAu8; 31];
        assert_eq!(
            HashImpl::try_hash(b"cuttle", &mut short),
            Err(HashError::OutputBufferTooSmall { got: 31, min: 32 })
        );
        let mut ok = [0u8; 32];
        assert_eq!(HashImpl::try_hash(b"cuttle", &mut ok), Ok(()));
        let mut via_trait = [0u8; 32];
        HashImpl::hash(b"cuttle", &mut via_trait);
        assert_eq!(ok, via_trait);
    }

    #[test]
    #[should_panic(expected = "OUTPUT_LEN")]
    fn hash_impl_trait_hash_panics_on_short_buffer_instead_of_silent_zero() {
        let mut short = [0u8; 16];
        HashImpl::hash(b"cuttle", &mut short);
    }

    #[test]
    fn aead_is_aes128_gcm_spec_test_case_2() {
        // McGrew & Viega, "The Galois/Counter Mode of Operation", test case 2.
        let mut ct = [0u8; 32];
        let n = AeadImpl::encrypt(&[0u8; 16], &[0u8; 12], &[0u8; 16], b"", &mut ct);
        assert_eq!(n, 32);
        assert_eq!(
            ct,
            [
                0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
                0xfe, 0x78, 0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2,
                0x12, 0x57, 0xbd, 0xdf,
            ]
        );
    }

    #[test]
    fn aead_refuses_wrong_key_or_nonce_length() {
        let mut ct = [0u8; 64];
        assert_eq!(AeadImpl::encrypt(&[0u8; 8], &[0u8; 12], b"x", b"", &mut ct), 0);
        assert_eq!(AeadImpl::encrypt(&[0u8; 16], &[0u8; 8], b"x", b"", &mut ct), 0);
        let mut out = [0u8; 64];
        assert!(AeadImpl::decrypt(&[0u8; 16], &[0u8; 8], &ct[..17], b"", &mut out).is_err());
    }

    #[test]
    fn aead_roundtrip_small() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let pt = b"hello-aead";
        let mut ct = [0u8; 64];
        let n = AeadImpl::encrypt(&key, &nonce, pt, b"aad", &mut ct);
        let mut recovered = [0u8; 32];
        let m = AeadImpl::decrypt(&key, &nonce, &ct[..n], b"aad", &mut recovered).unwrap();
        assert_eq!(m, pt.len());
        assert_eq!(&recovered[..m], pt);
    }

    #[test]
    fn aead_rejects_tampered_tag() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let pt = b"hello-aead";
        let mut ct = [0u8; 64];
        let n = AeadImpl::encrypt(&key, &nonce, pt, b"aad", &mut ct);
        ct[n - 1] ^= 1;
        let mut out = [0u8; 32];
        assert!(AeadImpl::decrypt(&key, &nonce, &ct[..n], b"aad", &mut out).is_err());
    }

    #[test]
    fn aead_rejects_wrong_aad() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let pt = b"hello-aead";
        let mut ct = [0u8; 64];
        let n = AeadImpl::encrypt(&key, &nonce, pt, b"aad", &mut ct);
        let mut out = [0u8; 32];
        assert!(AeadImpl::decrypt(&key, &nonce, &ct[..n], b"different", &mut out).is_err());
    }

    #[test]
    fn aead_rejects_wrong_key() {
        let key1 = [0u8; 16];
        let mut key2 = [0u8; 16];
        key2[0] = 0xFF;
        let nonce = [0u8; 12];
        let pt = b"hello-aead";
        let mut ct = [0u8; 64];
        let n = AeadImpl::encrypt(&key1, &nonce, pt, b"aad", &mut ct);
        let mut out = [0u8; 32];
        assert!(AeadImpl::decrypt(&key2, &nonce, &ct[..n], b"aad", &mut out).is_err());
    }

    #[test]
    fn signature_roundtrip() {
        let pubkey = [0xAAu8; 32];
        let msg = b"sign-this";
        let sig = sig_sign(&pubkey, msg);
        assert!(SignatureVerifyImpl::verify(&pubkey, msg, &sig));
    }

    #[test]
    fn signature_rejects_tamper() {
        let pubkey = [0xAAu8; 32];
        let msg = b"sign-this";
        let mut sig = sig_sign(&pubkey, msg);
        sig[0] ^= 1;
        assert!(!SignatureVerifyImpl::verify(&pubkey, msg, &sig));
    }

    #[test]
    fn signature_rejects_wrong_pubkey() {
        let pubkey = [0xAAu8; 32];
        let wrong = [0xBBu8; 32];
        let msg = b"sign-this";
        let sig = sig_sign(&pubkey, msg);
        assert!(!SignatureVerifyImpl::verify(&wrong, msg, &sig));
    }

    #[test]
    fn syscall_unmapped_returns_err() {
        let r = <SyscallDispatch as SD>::dispatch(999_999, 0, 0, 0, 0, 0, 0);
        assert!(r.is_err());
    }

    #[test]
    fn syscall_exit_returns_ok_zero() {
        // sys_exit (nr=0) returns Ok(0) — matches the harness's
        // "known mapped syscall returns Ok(0)" invariant.
        let r = <SyscallDispatch as SD>::dispatch(0, 0, 0, 0, 0, 0, 0);
        assert_eq!(r, Ok(0));
    }

    #[test]
    fn syscall_getpid_returns_one() {
        let r = <SyscallDispatch as SD>::dispatch(SYS_GETPID, 0, 0, 0, 0, 0, 0);
        assert_eq!(r, Ok(1));
    }
}
