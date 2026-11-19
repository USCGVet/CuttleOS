//! Out-of-band device secret provisioning and per-device key derivation.
//!
//! Security model:
//! - Neither the network control-plane `HMAC-SHA256` key nor the durable WAL
//!   `HMAC-SHA256` seal key may be derived from public constants in the
//!   source tree or from build seeds embedded in the kernel binary.
//! - On provisioned guests, the host/hypervisor supplies a 32-byte OS-CSPRNG
//!   secret (`device_secret_key.bin`, ignored by `.gitignore`) via the QEMU
//!   `fw_cfg` channel (`opt/cuttle_device_key`). This secret resides outside
//!   both the kernel ELF image and the guest AHCI disk image.
//! - On unprovisioned boots (where `opt/cuttle_device_key` is absent from
//!   `fw_cfg`), the kernel harvests 256 bits of hardware entropy directly
//!   from the CPU (`RDRAND` when supported by CPUID.01H:ECX[30], mixed with
//!   `RDTSC` jitter and CMOS RTC counter bytes through `HMAC-SHA256`) and
//!   caches that ephemeral master key in `PROVISIONED_MASTER_KEY` for the
//!   lifetime of the boot.

pub(crate) use crate::*;

/// QEMU `fw_cfg` selector path carrying the 32-byte CSPRNG device master key.
pub(crate) const FW_CFG_DEVICE_KEY_PATH: &str = "opt/cuttle_device_key";

/// QEMU `fw_cfg` selector path carrying an optional 48-byte one-time operator TPM re-anchor token.
pub(crate) const FW_CFG_TPM_REANCHOR_PATH: &str = "opt/cuttle_tpm_reanchor";

/// Cached `(master_key, is_fw_cfg_provisioned)` resolved once on first use during boot
/// and scrubbed from `.bss` via [`scrub_cached_master_key`] before entering the live network loop.
static PROVISIONED_MASTER_KEY: spin::Mutex<Option<([u8; 32], bool)>> = spin::Mutex::new(None);

/// Sticky provisioning status (`0 = Uninit`, `1 = Unprovisioned`, `2 = Provisioned`)
/// retained across [`scrub_cached_master_key`] so runtime paths know whether an
/// out-of-band device secret was supplied after the root master key is wiped.
static PROVISIONING_STATE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Domain-separated runtime subkeys derived from the master key during boot so durable AHCI
/// persistence, crash-dump encryption, and remote attestation continue working after the
/// root master key is zeroized.
#[derive(Clone, Copy)]
struct DerivedRuntimeSubkeys {
    seal_key: [u8; 32],
    legacy_seal_key: [u8; 32],
    attest_key: [u8; 32],
    dump_aead_key: [u8; 32],
}

static CACHED_SUBKEYS: spin::Mutex<Option<DerivedRuntimeSubkeys>> = spin::Mutex::new(None);

/// Attempt to read a 32-byte out-of-band device secret key from QEMU `fw_cfg`
/// (`opt/cuttle_device_key`), distinguishing an absent entry from a malformed
/// (wrong length or all-zero) entry.
fn read_fw_cfg_device_key_status() -> target_enterprise::tls_provider::FwCfgKeyStatus {
    use target_enterprise::tls_provider::{classify_fw_cfg_device_key, FwCfgKeyStatus};
    let Some((sel, size)) = fw_cfg_select(FW_CFG_DEVICE_KEY_PATH) else {
        return FwCfgKeyStatus::Absent;
    };
    if size != 32 {
        return FwCfgKeyStatus::Invalid { size };
    }
    // SAFETY: Running at CPL=0 (ring 0); `FW_CFG_CTL` (0x510) is the standard
    // QEMU `fw_cfg` selector register and writing `sel` only latches the
    // active directory stream offset without touching memory or CPU flags.
    unsafe { outw(FW_CFG_CTL, sel) };

    let mut raw = [0u8; 32];
    let mut i = 0usize;
    while i < 32 {
        // SAFETY: Running at CPL=0 after latching `sel` on port 0x510; reading
        // `FW_CFG_DATA` (0x511) sequentially streams the next byte of the
        // selected `fw_cfg` blob without aliasing any Rust memory.
        raw[i] = unsafe { inb(FW_CFG_DATA) };
        i += 1;
    }
    let status = classify_fw_cfg_device_key(Some((size, &raw)));
    target_enterprise::durable_seal::zeroize_secret_bytes(&mut raw);
    status
}

/// Read CMOS RTC registers (seconds, minutes, hours, day, month, year) via
/// ports `0x70`/`0x71` and the 8254 PIT channel-0 counter via ports `0x43`/`0x40`.
fn read_cmos_and_pit_word(round: u64) -> u64 {
    const CMOS_REGS: [u8; 6] = [0x00, 0x02, 0x04, 0x07, 0x08, 0x09];
    let mut acc: u64 = 0;
    let mut i = 0usize;
    while i < CMOS_REGS.len() {
        let reg = CMOS_REGS[(i + (round as usize)) % CMOS_REGS.len()];
        // SAFETY: Running at CPL=0; port 0x70 is the standard MC146818 CMOS
        // index register (bit 7 = 0 keeps NMIs enabled, which is safe because
        // the kernel IDT is already installed) and port 0x71 is the read-only
        // RTC data port. Neither aliases memory.
        let val = unsafe {
            outb(0x70, reg & 0x7F);
            inb(0x71)
        };
        acc = (acc << 8) | (val as u64);
        i += 1;
    }
    // SAFETY: Running at CPL=0; writing 0x00 to PIT command port 0x43 latches
    // channel 0's current 16-bit down-counter without altering its mode, and
    // two sequential reads from port 0x40 read low/high counter bytes.
    let pit: u16 = unsafe {
        outb(0x43, 0x00);
        let lo = inb(0x40) as u16;
        let hi = inb(0x40) as u16;
        (hi << 8) | lo
    };
    (acc << 16) ^ (pit as u64)
}

/// Read a 64-bit hardware random word via `rdrand` if CPUID.01H:ECX[30]
/// advertises `RDRAND` support and the instruction succeeds within 16 retries.
fn read_rdrand_u64() -> Option<u64> {
    let has_rdrand: bool = {
        let ecx: u32;
        // SAFETY: `cpuid` with leaf EAX=1 is unconditionally supported on all
        // x86_64 processors; `rbx` is preserved by push/pop inside the block,
        // and `nomem` holds because only general-purpose registers are mutated.
        unsafe {
            core::arch::asm!(
                "push rbx",
                "mov eax, 1",
                "cpuid",
                "pop rbx",
                out("eax") _,
                out("ecx") ecx,
                out("edx") _,
                options(nomem, preserves_flags),
            );
        }
        (ecx & (1 << 30)) != 0
    };

    if has_rdrand {
        let mut tries = 0u32;
        while tries < 16 {
            let val: u64;
            let ok: u8;
            // SAFETY: CPUID.01H:ECX[30] confirmed `rdrand` instruction support;
            // `rdrand` writes a hardware-generated 64-bit random value into
            // `val` and sets CF=1 on success without touching memory or stack.
            unsafe {
                core::arch::asm!(
                    "rdrand {val}",
                    "setc {ok}",
                    val = out(reg) val,
                    ok = out(reg_byte) ok,
                    options(nomem, nostack),
                );
            }
            if ok != 0 && val != 0 && val != u64::MAX {
                return Some(val);
            }
            tries += 1;
        }
    }
    None
}

/// Read a 64-bit physical TRNG seed via `rdseed` if CPUID.(EAX=7, ECX=0):EBX[18]
/// advertises `RDSEED` support and the hardware conditioner succeeds within 16 retries.
fn read_rdseed_u64() -> Option<u64> {
    let has_rdseed: bool = {
        let max_leaf: u32;
        // SAFETY: CPUID leaf 0 is supported on all x86-64 processors; `rbx` is preserved.
        unsafe {
            core::arch::asm!(
                "push rbx",
                "xor eax, eax",
                "cpuid",
                "pop rbx",
                out("eax") max_leaf,
                out("ecx") _,
                out("edx") _,
                options(nomem, preserves_flags),
            );
        }
        if max_leaf >= 7 {
            let ebx_7: u32;
            // SAFETY: `max_leaf >= 7` verified leaf 7 support; `rbx` is saved in `r9` and restored.
            unsafe {
                core::arch::asm!(
                    "mov r9, rbx",
                    "mov eax, 7",
                    "xor ecx, ecx",
                    "cpuid",
                    "mov {out_ebx:e}, ebx",
                    "mov rbx, r9",
                    out_ebx = out(reg) ebx_7,
                    out("eax") _,
                    out("ecx") _,
                    out("edx") _,
                    out("r9") _,
                    options(nomem, preserves_flags),
                );
            }
            (ebx_7 & (1 << 18)) != 0
        } else {
            false
        }
    };

    if has_rdseed {
        let mut tries = 0u32;
        while tries < 16 {
            let val: u64;
            let ok: u8;
            // SAFETY: CPUID.07H:EBX[18] confirmed `rdseed` instruction support; `rdseed`
            // writes a 64-bit physical entropy word into `val` and sets CF=1 on success.
            unsafe {
                core::arch::asm!(
                    "rdseed {val}",
                    "setc {ok}",
                    val = out(reg) val,
                    ok = out(reg_byte) ok,
                    options(nomem, nostack),
                );
            }
            if ok != 0 && val != 0 && val != u64::MAX {
                return Some(val);
            }
            tries += 1;
        }
    }
    None
}

/// Read a 64-bit hardware random word mixing `rdseed` (when available) + `rdrand`
/// if CPUID.01H:ECX[30] advertises `RDRAND` support, falling back to `rdtsc` mixed
/// with CMOS RTC registers and the 8254 PIT counter if `rdrand` is unavailable.
fn read_hw_entropy_u64(round: u64) -> u64 {
    let seed_opt = read_rdseed_u64();
    if let Some(val) = read_rdrand_u64() {
        return match seed_opt {
            Some(s) => val ^ s.rotate_left(17),
            None => val,
        };
    }
    if let Some(s) = seed_opt {
        return s;
    }

    let cmos_pit = read_cmos_and_pit_word(round);
    let tsc_lo: u32;
    let tsc_hi: u32;
    // SAFETY: `rdtsc` is always permitted in ring 0 (CR4.TSD is irrelevant at
    // CPL=0) and reads the 64-bit time-stamp counter into EDX:EAX without
    // touching memory or stack.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") tsc_lo,
            out("edx") tsc_hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    let tsc = ((tsc_hi as u64) << 32) | (tsc_lo as u64);
    tsc.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ cmos_pit.wrapping_mul(0xD6E8_FEB8_6659_FD93)
        ^ round.wrapping_mul(0xBF58_476D_1CE4_E5B9)
}

/// Physical MMIO register bus for TCG PC Client PTP TPM 2.0 TIS Locality 0 (`0xFED4_0000`).
pub(crate) struct HwTpmTisBus {
    pub(crate) base_phys: u64,
}

impl target_enterprise::tpm::TpmTisBus for HwTpmTisBus {
    fn read_u8(&mut self, offset: usize) -> u8 {
        // SAFETY: Running at CPL=0; `self.base_phys + offset` lies within the 4 KiB
        // TCG PC Client PTP TPM 2.0 TIS Locality 0 MMIO aperture (`0xFED4_0000..0xFED4_0FFF`).
        unsafe { mmio_read8(self.base_phys + (offset as u64)) }
    }

    fn write_u8(&mut self, offset: usize, val: u8) {
        // SAFETY: Running at CPL=0; `self.base_phys + offset` lies within the 4 KiB
        // TCG PC Client PTP TPM 2.0 TIS Locality 0 MMIO aperture (`0xFED4_0000..0xFED4_0FFF`).
        unsafe { mmio_write8(self.base_phys + (offset as u64), val) }
    }

    fn read_u32(&mut self, offset: usize) -> u32 {
        // SAFETY: Running at CPL=0; 32-bit TIS registers (`TPM_STS_0 = 0x18`, `TPM_DID_VID_0 = 0xF00`)
        // are 4-byte aligned within the `0xFED4_0000` MMIO page.
        unsafe { mmio_read32(self.base_phys + (offset as u64)) }
    }

    fn delay_us(&mut self, us: u32) {
        if us == 0 {
            return;
        }
        // Calibrate RDTSC once against 8254 PIT Channel 2 (`ensure_tsc_calibrated`) and wait
        // using a wrap-safe `TscDeadline` so hardware TPM transient `TPM_RC_RETRY` /
        // `TPM_RC_NV_RATE` backoffs wait real calibrated microseconds rather than uncalibrated I/O spins.
        let tsc_hz = crate::smp_hw::ensure_tsc_calibrated();
        let cycles = (((tsc_hz as u128).saturating_mul(us as u128)) / 1_000_000).max(1);
        let delta = if cycles > u64::MAX as u128 {
            u64::MAX
        } else {
            cycles as u64
        };
        let deadline = target_enterprise::async_io::TscDeadline::from_ticks(
            crate::smp_hw::read_tsc(),
            delta,
        );
        let mut spins = 0u32;
        while !deadline.is_expired(crate::smp_hw::read_tsc()) {
            if us >= 100 && (spins & 0xFF) == 0 {
                crate::serial_rx_pump();
            }
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
        }
    }
}

/// Probe physical TPM 2.0 TIS Locality 0 (`0xFED4_0000`) and harvest 16 random
/// bytes via `TPM2_GetRandom` when a hardware or QEMU `swtpm` TIS device is attached.
pub(crate) fn probe_hw_tpm_random_16() -> Option<(u32, [u8; 16])> {
    use target_enterprise::tpm::{TpmTisDriver, TPM_TIS_BASE_PHYS};
    let mut drv = TpmTisDriver::new(HwTpmTisBus {
        base_phys: TPM_TIS_BASE_PHYS,
    });
    let did_vid = drv.probe_did_vid()?;
    let _ = drv.ensure_started();
    let mut rnd = [0u8; 16];
    drv.get_random(&mut rnd).ok()?;
    drv.relinquish_locality_0();
    Some((did_vid, rnd))
}

/// Generate a 256-bit boot-ephemeral master key from hardware entropy when no
/// out-of-band `fw_cfg` key was provisioned by the host.
fn generate_hw_entropy_master_key() -> [u8; 32] {
    let mut raw = [0u8; 64];
    let mut r = 0usize;
    while r < 8 {
        let w = read_hw_entropy_u64(r as u64);
        let bytes = w.to_le_bytes();
        let mut j = 0usize;
        while j < 8 {
            raw[r * 8 + j] = bytes[j];
            j += 1;
        }
        r += 1;
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&raw[0..32]);
    if let Some((did_vid, mut tpm_rnd)) = probe_hw_tpm_random_16() {
        let dv = did_vid.to_le_bytes();
        let mut i = 0usize;
        while i < 16 {
            salt[i] ^= tpm_rnd[i];
            salt[16 + i] ^= tpm_rnd[i] ^ dv[i & 3];
            i += 1;
        }
        target_enterprise::durable_seal::zeroize_secret_bytes(&mut tpm_rnd);
    }
    let mut out = [0u8; 32];
    target_enterprise::tls::hmac_sha256(&salt, &raw[32..64], &mut out);
    target_enterprise::durable_seal::zeroize_secret_bytes(&mut raw);
    target_enterprise::durable_seal::zeroize_secret_bytes(&mut salt);
    out
}

/// Probe physical TPM 2.0 TIS Locality 0 (`0xFED4_0000`) for a PCR `{0, 4, 7, 11}`
/// policy-gated, AEAD-sealed (`CTK2`, with legacy `CTK1` PCR 0+7 fallback) 32-byte
/// device master key stored in NV index `0x0150_0011` (`TPM_NV_INDEX_DEVICE_KEY`).
///
/// [`probe_and_unseal_tpm_nv_device_key`] asserts `NV_ReadLock` for the remainder of
/// the boot AND unconditionally extends PCR 11 with the post-unseal latch digest so
/// any post-boot caller cannot satisfy the PCR 11 = 0 policy even without read-lock.
/// Full confidentiality of the NV key against offline disk/bus attacks additionally
/// requires platform UEFI Secure Boot measuring firmware + kernel into PCRs 0/4/7.
fn probe_hw_tpm_nv_device_key() -> Option<[u8; 32]> {
    use target_enterprise::tls_provider::{classify_fw_cfg_device_key, FwCfgKeyStatus};
    use target_enterprise::tpm::{
        probe_and_unseal_tpm_nv_device_key, TpmTisDriver, TPM_TIS_BASE_PHYS,
    };
    let mut drv = TpmTisDriver::new(HwTpmTisBus {
        base_phys: TPM_TIS_BASE_PHYS,
    });
    let mut raw = match probe_and_unseal_tpm_nv_device_key(&mut drv) {
        Some(k) => k,
        None => {
            drv.relinquish_locality_0();
            return None;
        }
    };
    drv.relinquish_locality_0();
    let out = match classify_fw_cfg_device_key(Some((32, &raw))) {
        FwCfgKeyStatus::Valid(valid) => Some(valid),
        _ => None,
    };
    target_enterprise::durable_seal::zeroize_secret_bytes(&mut raw);
    out
}

/// Read an optional 48-byte operator TPM re-anchor token (`CTTLRA01`) from QEMU `fw_cfg`
/// (`opt/cuttle_tpm_reanchor`), returning `Err(())` if the entry is present with a bad length.
pub(crate) fn read_fw_cfg_tpm_reanchor_token(
) -> Result<Option<[u8; target_enterprise::state_store::TPM_REANCHOR_TOKEN_LEN]>, ()> {
    use target_enterprise::state_store::TPM_REANCHOR_TOKEN_LEN;
    let Some((sel, size)) = fw_cfg_select(FW_CFG_TPM_REANCHOR_PATH) else {
        return Ok(None);
    };
    if size as usize != TPM_REANCHOR_TOKEN_LEN {
        return Err(());
    }
    // SAFETY: Running at CPL=0; `FW_CFG_CTL` (0x510) latches the active `fw_cfg` directory stream.
    unsafe { outw(FW_CFG_CTL, sel) };
    let mut out = [0u8; TPM_REANCHOR_TOKEN_LEN];
    let mut i = 0usize;
    while i < TPM_REANCHOR_TOKEN_LEN {
        // SAFETY: Running at CPL=0 after latching `sel`; `FW_CFG_DATA` (0x511) streams the blob bytes.
        out[i] = unsafe { inb(FW_CFG_DATA) };
        i += 1;
    }
    Ok(Some(out))
}

/// Resolve and return `(master_key, is_fw_cfg_provisioned)`.
fn device_master_key_state() -> ([u8; 32], bool) {
    use target_enterprise::tls_provider::FwCfgKeyStatus;
    let mut guard = PROVISIONED_MASTER_KEY.lock();
    if let Some(state) = *guard {
        return state;
    }
    let state = match read_fw_cfg_device_key_status() {
        FwCfgKeyStatus::Valid(provisioned) => (provisioned, true),
        FwCfgKeyStatus::Absent => {
            if let Some(tpm_key) = probe_hw_tpm_nv_device_key() {
                serial_write_str(
                    "PROVISIONING OK: device master key loaded from TPM 2.0 NV 0x01500011\n",
                );
                (tpm_key, true)
            } else {
                serial_write_str(
                    "PROVISIONING WARNING: fw_cfg opt/cuttle_device_key absent; durable writes refused (ephemeral mode)\n",
                );
                (generate_hw_entropy_master_key(), false)
            }
        }
        FwCfgKeyStatus::Invalid { size } => {
            let mut line = [0u8; 112];
            let prefix = b"PROVISIONING ERROR: fw_cfg opt/cuttle_device_key invalid (size=";
            line[..prefix.len()].copy_from_slice(prefix);
            let mut pos = prefix.len();
            pos += dec_u64(size as u64, &mut line[pos..]);
            let suffix = b"); refusing provisioned services\n";
            line[pos..pos + suffix.len()].copy_from_slice(suffix);
            pos += suffix.len();
            serial_write_bytes(&line[..pos]);
            (generate_hw_entropy_master_key(), false)
        }
    };
    PROVISIONING_STATE.store(
        if state.1 { 2 } else { 1 },
        core::sync::atomic::Ordering::Release,
    );
    *guard = Some(state);
    drop(guard);
    ensure_derived_subkeys(&state.0);
    state
}

/// Returns `true` iff a valid 32-byte out-of-band `fw_cfg` `opt/cuttle_device_key`
/// was supplied on this boot (remains valid after [`scrub_cached_master_key`]).
pub(crate) fn is_device_key_provisioned() -> bool {
    use core::sync::atomic::Ordering;
    let cur = PROVISIONING_STATE.load(Ordering::Acquire);
    if cur != 0 {
        return cur == 2;
    }
    let (mut master, prov) = device_master_key_state();
    target_enterprise::durable_seal::zeroize_secret_bytes(&mut master);
    prov
}

fn ensure_derived_subkeys(master: &[u8; 32]) {
    let mut sub = CACHED_SUBKEYS.lock();
    if sub.is_none() {
        let seal_key = target_enterprise::durable_seal::derive_seal_key(
            master,
            b"cuttle-ahci-wal-seal-v1",
        );
        let dump_aead_key = target_enterprise::durable_seal::derive_crash_dump_aead_key(&seal_key);
        *sub = Some(DerivedRuntimeSubkeys {
            seal_key,
            legacy_seal_key: target_enterprise::durable_seal::derive_legacy_seal_key(
                master,
                b"proteus-ahci-wal-seal-v1",
            ),
            attest_key: target_enterprise::durable_seal::derive_attest_key(
                master,
                b"cuttle-quote-v1",
            ),
            dump_aead_key,
        });
    }
}

/// Volatile-zeroize and clear the root `PROVISIONED_MASTER_KEY` in `.bss` once boot-time
/// network and TLS identity keys have been derived, while retaining only domain-separated
/// durable seal and attestation subkeys in `CACHED_SUBKEYS`.
pub(crate) fn scrub_cached_master_key() {
    let existing = {
        let guard = PROVISIONED_MASTER_KEY.lock();
        *guard
    };
    if let Some((mut master, _)) = existing {
        ensure_derived_subkeys(&master);
        target_enterprise::durable_seal::zeroize_secret_bytes(&mut master);
    }
    let mut guard = PROVISIONED_MASTER_KEY.lock();
    if let Some((ref mut master, ref mut prov)) = *guard {
        target_enterprise::durable_seal::zeroize_secret_bytes(master);
        *prov = false;
    }
    *guard = None;
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Derive the 256-bit `HMAC-SHA256` network control-plane key for `mac` from
/// the out-of-band provisioned `fw_cfg` device master key. Returns `None` when
/// no key was provisioned via `fw_cfg` so the network service refuses
/// authenticated commands entirely on unprovisioned boots.
pub(crate) fn derive_runtime_net_auth_key(mac: [u8; 6]) -> Option<[u8; 32]> {
    let (mut master, provisioned) = device_master_key_state();
    let out = if provisioned {
        Some(target_enterprise::lived_net::LivedNet::derive_node_key(&master, mac))
    } else {
        None
    };
    target_enterprise::durable_seal::zeroize_secret_bytes(&mut master);
    out
}

/// Derive the 32-byte secret behind this node's TLS identity (P-256 key and
/// self-signed certificate, see `target_enterprise::https::ServerIdentity`)
/// and whether the identity is backed by a provisioned `fw_cfg` device key.
/// On an unprovisioned boot, draws directly from `SYSTEM_RNG` rather than the
/// unprovisioned master-key fallback.
pub(crate) fn derive_runtime_tls_identity_secret(
    mac: [u8; 6],
) -> Result<([u8; 32], bool), &'static str> {
    let (mut master, provisioned) = device_master_key_state();
    let res = target_enterprise::https::derive_tls_identity_secret(
        if provisioned { Some(&master) } else { None },
        mac,
        &target_enterprise::tls_provider::SYSTEM_RNG,
    )
    .map_err(|_| "SYSTEM_RNG not seeded");
    target_enterprise::durable_seal::zeroize_secret_bytes(&mut master);
    res
}

/// Harvest hardware entropy (`RDRAND` and/or TPM 2.0 `GetRandom`) plus
/// per-node context (`master_key`, `mac`, `boot_count`) to seed `SYSTEM_RNG`.
/// Returns `None` when neither `RDRAND` nor a TPM is present so HTTPS can be
/// refused rather than running with predictable timer/RTC fallback entropy.
pub(crate) fn tls_rng_seed(mac: [u8; 6], boot_count: u64) -> Option<([u8; 32], &'static str)> {
    let mut hw_words = [0u64; 16];
    let mut has_rdrand = true;
    let mut r = 0usize;
    while r < 16 {
        let seed_mix = read_rdseed_u64().unwrap_or(0);
        match read_rdrand_u64() {
            Some(w) => hw_words[r] = w ^ seed_mix.rotate_left(13),
            None => {
                if seed_mix != 0 {
                    hw_words[r] = seed_mix;
                } else {
                    has_rdrand = false;
                    hw_words[r] = read_hw_entropy_u64(0x544c_5300 + r as u64);
                }
            }
        }
        r += 1;
    }
    let tpm_random = probe_hw_tpm_random_16().map(|(_, rnd)| rnd);
    let (mut master, _) = device_master_key_state();
    let res = target_enterprise::tls_provider::derive_tls_rng_seed(
        &hw_words,
        has_rdrand,
        tpm_random,
        &master,
        mac,
        boot_count,
    );
    target_enterprise::durable_seal::zeroize_secret_bytes(&mut master);
    let mut i = 0usize;
    while i < hw_words.len() {
        // SAFETY: `hw_words[i]` is a valid stack slot; `write_volatile`
        // prevents dead-store elimination from eliding the zeroization.
        unsafe { core::ptr::write_volatile(&mut hw_words[i], 0) };
        i += 1;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    res
}

/// Derive the 256-bit `HMAC-SHA256` durable-state seal key from the
/// out-of-band provisioned device master key (or the boot-ephemeral hardware
/// key on unprovisioned boots).
pub(crate) fn derive_runtime_seal_key() -> [u8; 32] {
    if let Some(sub) = *CACHED_SUBKEYS.lock() {
        return sub.seal_key;
    }
    let (mut master, _) = device_master_key_state();
    let out = target_enterprise::durable_seal::derive_seal_key(&master, b"cuttle-ahci-wal-seal-v1");
    target_enterprise::durable_seal::zeroize_secret_bytes(&mut master);
    out
}

/// Derive the legacy pre-rebrand (`Proteus`) 256-bit `HMAC-SHA256` durable-state
/// seal key (`proteus-durable-seal-v1:proteus-ahci-wal-seal-v1`) from the device
/// master key so pre-rebrand `PRTS*` disks can be verified and migrated to `CTTL*`.
pub(crate) fn derive_runtime_legacy_seal_key() -> [u8; 32] {
    if let Some(sub) = *CACHED_SUBKEYS.lock() {
        return sub.legacy_seal_key;
    }
    let (mut master, _) = device_master_key_state();
    let out = target_enterprise::durable_seal::derive_legacy_seal_key(
        &master,
        b"proteus-ahci-wal-seal-v1",
    );
    target_enterprise::durable_seal::zeroize_secret_bytes(&mut master);
    out
}

/// Derive the 256-bit `HMAC-SHA256` remote attestation quote key from the
/// out-of-band provisioned device master key (or boot-ephemeral hardware key).
pub(crate) fn derive_runtime_attest_key() -> [u8; 32] {
    if let Some(sub) = *CACHED_SUBKEYS.lock() {
        return sub.attest_key;
    }
    let (mut master, _) = device_master_key_state();
    let out = target_enterprise::durable_seal::derive_attest_key(&master, b"cuttle-quote-v1");
    target_enterprise::durable_seal::zeroize_secret_bytes(&mut master);
    out
}

/// Non-blocking (`try_lock`) emergency zeroization of all cached master and derived
/// runtime keys in `.bss`, returning the one-shot crash-dump `ChaCha20-Poly1305`
/// subkey (if initialized and provisioned) so the panic/fault handler can encrypt the
/// `CTTLPENC` crash dump before zeroizing its local stack copy.
pub(crate) fn take_emergency_dump_aead_key_and_scrub() -> Option<[u8; 32]> {
    let provisioned = PROVISIONING_STATE.load(core::sync::atomic::Ordering::Acquire) == 2;
    let mut dump_key: Option<[u8; 32]> = None;
    if let Some(mut guard) = PROVISIONED_MASTER_KEY.try_lock() {
        if let Some((ref mut master, ref mut prov)) = *guard {
            target_enterprise::durable_seal::zeroize_secret_bytes(master);
            *prov = false;
        }
        *guard = None;
    }
    if let Some(mut sub_guard) = CACHED_SUBKEYS.try_lock() {
        if let Some(ref mut sub) = *sub_guard {
            if provisioned && target_enterprise::durable_seal::is_seal_key_set(&sub.dump_aead_key) {
                dump_key = Some(sub.dump_aead_key);
            }
            target_enterprise::durable_seal::zeroize_secret_bytes(&mut sub.seal_key);
            target_enterprise::durable_seal::zeroize_secret_bytes(&mut sub.legacy_seal_key);
            target_enterprise::durable_seal::zeroize_secret_bytes(&mut sub.attest_key);
            target_enterprise::durable_seal::zeroize_secret_bytes(&mut sub.dump_aead_key);
        }
        *sub_guard = None;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    dump_key
}
