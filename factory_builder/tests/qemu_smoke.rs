//! End-to-end smoke test: build the kernel ELF, package it as a BIOS
//! image via `factory_builder`, boot it under QEMU (TCG), and assert
//! the kernel's serial banners appear on the serial log within 45s.
//!
//! `#[ignore]`-gated — invocation:
//!
//!   cargo test -p factory_builder --test qemu_smoke -- --ignored
//!
//! Skips (rather than fails) when:
//!   - QEMU isn't on PATH and isn't at the canonical Windows install
//!     location (`C:/Program Files/qemu/qemu-system-x86_64.exe`).
//!   - The out-of-workspace `target_enterprise_kernel/` or
//!     `factory_builder_pkg/` crate is missing.
//!
//! Mirrors the skip-pattern used by Iteration 2's
//! `anthropic_live_round_trip` test.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR for this crate is `<root>/factory_builder/`.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("CARGO_MANIFEST_DIR has no parent")
        .to_path_buf()
}

fn find_qemu_in_path_var(path_var: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let path_var = path_var?;
    for dir in std::env::split_paths(path_var) {
        for exe_name in ["qemu-system-x86_64", "qemu-system-x86_64.exe"] {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn find_qemu() -> Option<PathBuf> {
    if let Some(p) = find_qemu_in_path_var(std::env::var_os("PATH").as_deref()) {
        return Some(p);
    }
    for fallback in [
        "/usr/bin/qemu-system-x86_64",
        "/usr/local/bin/qemu-system-x86_64",
        "C:/Program Files/qemu/qemu-system-x86_64.exe",
    ] {
        let p = PathBuf::from(fallback);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Pinned QEMU CPU model (`R9`): named `qemu64` baseline with explicit
/// `rdrand`, `fsgsbase`, `smap`, and `smep` capabilities instead of `-cpu max`.
const PINNED_QEMU_CPU_MODEL: &str = "qemu64,+rdrand,+fsgsbase,+smap,+smep";

/// QEMU accelerator arguments for the smoke boots. Default TCG: slower but deterministic,
/// and on some Windows hosts WHPX accepts the guest but never advances the BIOS past reset
/// (serial stays empty and the banner sweep fails). `CUTTLE_QEMU_ACCEL=whpx` runs the same
/// assertions under Hyper-V hardware virtualization; `auto` tries WHPX, then QEMU falls
/// back to TCG if WHPX cannot initialize.
fn smoke_accel_args() -> Vec<&'static str> {
    match std::env::var("CUTTLE_QEMU_ACCEL").as_deref() {
        Err(_) | Ok("") | Ok("tcg") => vec!["-accel", "tcg"],
        Ok("whpx") => vec!["-accel", "whpx"],
        Ok("auto") => vec!["-accel", "whpx", "-accel", "tcg"],
        Ok(other) => panic!("CUTTLE_QEMU_ACCEL must be tcg, whpx or auto, got {other:?}"),
    }
}

fn factory_builder_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_factory_builder"))
}

static QEMU_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
#[ignore]
fn boots_under_qemu_and_emits_banner() {
    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = workspace_root();
    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = root.join("factory_builder_pkg");

    let require_qemu = std::env::var("CUTTLE_REQUIRE_QEMU").as_deref() == Ok("1");
    if !kernel_crate.join("Cargo.toml").exists() {
        if require_qemu {
            panic!(
                "CUTTLE_REQUIRE_QEMU=1: target_enterprise_kernel/ not present at {}",
                kernel_crate.display()
            );
        }
        eprintln!(
            "SKIP: target_enterprise_kernel/ not present at {} — out-of-workspace kernel crate missing",
            kernel_crate.display()
        );
        return;
    }
    if !pkg_crate.join("Cargo.toml").exists() {
        if require_qemu {
            panic!(
                "CUTTLE_REQUIRE_QEMU=1: factory_builder_pkg/ not present at {}",
                pkg_crate.display()
            );
        }
        eprintln!(
            "SKIP: factory_builder_pkg/ not present at {} — out-of-workspace packager missing",
            pkg_crate.display()
        );
        return;
    }
    let qemu = match find_qemu() {
        Some(p) => p,
        None => {
            if require_qemu {
                panic!(
                    "CUTTLE_REQUIRE_QEMU=1: qemu-system-x86_64 not found on PATH or standard install locations"
                );
            }
            eprintln!(
                "SKIP: qemu-system-x86_64 not found on PATH or standard install locations"
            );
            return;
        }
    };

    // 1) Build the kernel ELF via `factory_builder build-kernel`.
    eprintln!("smoke: building kernel ELF...");
    let bk = Command::new(factory_builder_bin())
        .arg("build-kernel")
        .arg("--kernel-crate")
        .arg(&kernel_crate)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .expect("spawn factory_builder build-kernel");
    if !bk.status.success() {
        if require_qemu {
            panic!(
                "CUTTLE_REQUIRE_QEMU=1: kernel build failed. exit={:?}",
                bk.status.code()
            );
        }
        eprintln!(
            "SKIP: kernel build failed (likely missing nightly + rust-src). exit={:?}",
            bk.status.code()
        );
        return;
    }
    let elf = PathBuf::from(
        String::from_utf8_lossy(&bk.stdout)
            .lines()
            .next()
            .expect("no stdout from build-kernel")
            .trim(),
    );
    assert!(elf.exists(), "kernel ELF reported missing: {}", elf.display());
    eprintln!("smoke: built kernel ELF: {}", elf.display());

    // 2) Package as BIOS image via `factory_builder` (package mode).
    let images_dir = root.join("target").join("cuttle_images");
    std::fs::create_dir_all(&images_dir).ok();
    let bios = images_dir.join("qemu_smoke_bios.img");
    let pkg_out = Command::new(factory_builder_bin())
        .arg("--candidate")
        .arg(&elf)
        .arg("--out")
        .arg(&bios)
        .output()
        .expect("spawn factory_builder package");
    if !pkg_out.status.success() {
        if require_qemu {
            panic!(
                "CUTTLE_REQUIRE_QEMU=1: factory_builder_pkg packaging failed.\nstderr:\n{}",
                String::from_utf8_lossy(&pkg_out.stderr)
            );
        }
        eprintln!(
            "SKIP: factory_builder_pkg packaging failed (likely missing nightly toolchain).\n\
             stderr:\n{}",
            String::from_utf8_lossy(&pkg_out.stderr)
        );
        return;
    }
    assert!(bios.exists(), "BIOS image missing: {}", bios.display());
    let bios_size = std::fs::metadata(&bios).unwrap().len();
    assert!(
        bios_size > 1024 * 1024,
        "BIOS image suspiciously small ({} bytes)",
        bios_size
    );
    eprintln!("smoke: BIOS image OK ({} bytes)", bios_size);

    let stdout = String::from_utf8_lossy(&pkg_out.stdout);
    assert!(
        stdout.lines().any(|l| l.starts_with("bios ")),
        "factory_builder stdout missing 'bios ' line: {}",
        stdout
    );

    // 3) Boot in QEMU with a serial-file log, watch for the banner.
    let serial_log = images_dir.join("qemu_smoke_serial.log");
    // TASK-104: real virtio-blk-pci disk (not MemBus). Kernel
    // `banner_virtio_hw` probes it via 0xCF8/0xCFC config I/O.
    let virtio_disk = images_dir.join("virtio_hw.img");
    if !virtio_disk.exists() || std::fs::metadata(&virtio_disk).map(|m| m.len()).unwrap_or(0) < 1024 * 1024
    {
        // 1 MiB zero image — capacity only; we do not read sectors yet.
        std::fs::write(&virtio_disk, vec![0u8; 1024 * 1024]).expect("create virtio_hw.img");
    }
    // TASK-113: 1 MiB disk on a real AHCI HBA (IDENTIFY → 2048 sectors).
    // Always start with a clean 1 MiB image so Boot 1 (provision) and Boot 2 (resume) are deterministic.
    let ahci_disk = images_dir.join("ahci_hw.img");
    std::fs::write(&ahci_disk, vec![0u8; 1024 * 1024]).expect("create ahci_hw.img");
    // TASK-119: 1 MiB NVMe namespace for real admin identify.
    let nvme_disk = images_dir.join("nvme_hw.img");
    if !nvme_disk.exists() || std::fs::metadata(&nvme_disk).map(|m| m.len()).unwrap_or(0) < 1024 * 1024
    {
        std::fs::write(&nvme_disk, vec![0u8; 1024 * 1024]).expect("create nvme_hw.img");
    }
    // Provision a 32-byte OS-CSPRNG device secret key outside the kernel
    // image and outside the AHCI disk, delivered via QEMU fw_cfg.
    let device_key_path = root.join(factory_builder::DEVICE_SECRET_KEY_FILENAME);
    factory_builder::ensure_device_secret_key(&device_key_path)
        .expect("provision 32-byte CSPRNG device_secret_key.bin");

    let vm = SmokeVm {
        qemu: &qemu,
        bios: &bios,
        virtio_disk: &virtio_disk,
        ahci_disk: &ahci_disk,
        nvme_disk: &nvme_disk,
        device_key: &device_key_path,
    };

    // TASK-023: the kernel now exercises every morphed surface
    // (TLS hkdf, TLS KAT + cert, WAL replay, IOMMU translate,
    // HashImpl digest) BEFORE emitting `CUTTLE-TE HALT`. Waiting for
    // the HALT line is the gate: if it appears, every preceding
    // banner is also present because the kernel panics on any drift
    // and the HALT line is suppressed.
    let required_banners: &[&str] = REQUIRED_BANNERS;
    eprintln!(
        "smoke: launching QEMU {:?} (+4x SMP +virtio-blk +2x net hub +ahci +nvme +fw_cfg device key)...",
        smoke_accel_args()
    );
    let (log_contents, all_seen) =
        vm.boot(&serial_log, |s| required_banners.iter().all(|b| s.contains(b)));
    if !all_seen {
        // Report which banners are present vs missing so the failure is
        // actionable.
        let missing: Vec<&&str> = required_banners
            .iter()
            .filter(|b| !log_contents.contains(**b))
            .collect();
        panic!(
            "QEMU smoke: required banner(s) missing within 45s: {:?}\n\
             Required: {:?}\n\
             Serial log:\n{}",
            missing, required_banners, log_contents
        );
    }
    // Banners must appear in order — proof the proof sequence ran
    // top-to-bottom rather than e.g. a partial boot loop.
    let mut cursor = 0usize;
    for b in required_banners {
        match log_contents[cursor..].find(b) {
            Some(rel) => cursor += rel + b.len(),
            None => panic!(
                "QEMU smoke: banner {:?} not found at-or-after offset {} (out-of-order or missing).\nSerial log:\n{}",
                b, cursor, log_contents
            ),
        }
    }
    if log_contents.contains("SHELL resume REJECTED") {
        panic!(
            "QEMU smoke: unexpected SHELL resume REJECTED on clean disk!\nSerial log:\n{}",
            log_contents
        );
    }
    assert!(
        log_contents.contains("tlb_ipi=3 vtd_slpt=ok ap_crypto=3 ioapic=1 vtd_drhd=ok"),
        "QEMU smoke: expected OS_ARMOR tlb_ipi=3 vtd_slpt=ok ap_crypto=3 ioapic=1 vtd_drhd=ok!\nSerial log:\n{}",
        log_contents
    );
    assert!(
        log_contents.contains("nt_fmask=1 simd_fsgs=2 timeout_reap=1 ist23=1"),
        "QEMU smoke: expected RING3_ELF_MP nt_fmask=1 simd_fsgs=2 timeout_reap=1 ist23=1!\nSerial log:\n{}",
        log_contents
    );
    {
        let ahci_bytes = std::fs::read(&ahci_disk).expect("read ahci_hw.img after boot 1");
        let commit_off = 1149 * 512;
        assert_eq!(
            &ahci_bytes[commit_off..commit_off + 8],
            b"CTTLAB01",
            "QEMU smoke: expected CTTLAB01 atomic journal commit sector at LBA 1149"
        );
        assert_eq!(
            ahci_bytes[commit_off + 8],
            0x02,
            "QEMU smoke: expected AB_STATE_QUIESCENT (0x02) at LBA 1149 after clean commit"
        );
        assert_eq!(
            ahci_bytes[commit_off + 9],
            0x03,
            "QEMU smoke: expected AB_FORMAT_V3 (0x03) at LBA 1149 after clean AEAD commit"
        );
    }
    if log_contents.contains("CONTINUITY resume OK") {
        assert!(
            log_contents.contains("SHELL resume OK"),
            "QEMU smoke: expected SHELL resume OK on boot > 1 (CONTINUITY resume OK present), but it was missing!\nSerial log:\n{}",
            log_contents
        );
    } else if log_contents.contains("CONTINUITY genesis") {
        // First boot on a freshly initialized ahci_hw.img: boot a second time to
        // prove cross-boot SHELL resume OK works with the provisioned fw_cfg key.
        let resume_log_path = images_dir.join("qemu_smoke_resume_serial.log");
        let (resume_log, _) = vm.boot(&resume_log_path, halted);
        assert!(
            !resume_log.contains("SHELL resume REJECTED"),
            "QEMU smoke (boot 2): unexpected SHELL resume REJECTED!\nSerial log:\n{}",
            resume_log
        );
        assert!(
            resume_log.contains("CONTINUITY resume OK") && resume_log.contains("SHELL resume OK"),
            "QEMU smoke (boot 2): expected CONTINUITY resume OK + SHELL resume OK!\nSerial log:\n{}",
            resume_log
        );
    }
    eprintln!(
        "smoke: all {} required banners + SHELL resume OK verified in order; QEMU smoke test PASSED",
        required_banners.len()
    );
}

const REQUIRED_BANNERS: &[&str] = &[
    "CUTTLE-TE OK",
    "TLS hkdf OK prk_sha=",
    "TLS kat OK aead=2 kx=2 sig=1",
    "TLS cert OK alg=ecdsa-p256 sha=c1a5d92d1e129087",
    "WAL replay OK frames=",
    "IOMMU translate OK pa=",
    "HASH OK digest_sha=",
    "NET build OK len=37 ip_cksum=63c8 udp_cksum=50c2",
    "KPTI build_user_view OK secrets=4",
    "KPTI validate_user_view OK violations=0",
    "DMA_MAP test OK",
    "DMA_UNMAP test OK",
    "RING3 transition OK cpl=3->0 vec=0x80 ist1=ok rsp0=ok syscall=43",
    "NVMe init OK ctrl=CUTTLE-NVME-EMU",
    "NVMe read_lba(7) OK first_byte=a5",
    "TCP handshake OK state=ESTABLISHED seq=",
    "TCP teardown OK state=CLOSED snd_nxt=",
    "TCP_IPV6_TRIAD OK cwnd=grow fast_retx=1 ooo=8 ipv6=echo+ndp rpc=hmac",
    "HTTP parse OK method=GET path=/healthz",
    "HTTP build OK status=200 bytes=",
    "DNS query OK id=c0de qname=cuttle.local",
    "DNS response OK id=c0de ans=10.0.0.42 bytes=",
    "ICMP echo_req OK id=4242 seq=7 cksum=",
    "ICMP echo_rep OK id=4242 seq=7",
    "ETH build OK len=51 ethertype=0800",
    "ETH parse OK src=00aabbccddee dst=123456789abc",
    "ETH vlan OK tci=6064 vid=100 pcp=3",
    "ARP request OK target_ip=10.0.0.42 op=1",
    "ARP cache OK entries=1",
    "DHCP discover OK xid=deadbeef",
    "DHCP bound OK yiaddr=10.0.0.42 lease=86400",
    "VIRTIO_NET init OK mac=525400123456",
    "VIRTIO_NET roundtrip OK tx=1 rx=1",
    "VIRTIO_BLK init OK capacity=32 blk_size=512",
    "VIRTIO_BLK roundtrip OK reqs=2 sector=3 first_byte=a5",
    "E1000 init OK mac=525400123456 link=up_1000",
    "E1000 frame OK tx_bytes=64 rx_bytes=64",
    "FW eval OK rules=3 verdicts=accept,accept,drop",
    "FW default OK action=Drop",
    "TPM startup OK len=12 tag=8001",
    "TPM getrandom OK len=12 cc=0000017b",
    "TPM parse OK rc=00000000 random_len=16",
    "TPM2_TIS driver OK did_vid=000115d1 locality=0 pcr10=extended",
    "TPM_NV_ROLLBACK OK idx=0x01500010 monotonic=verified",
    "AUDIT append OK events=3",
    "AUDIT snapshot OK bytes=308",
    "SNTP request OK mode=3 vn=4 xmt=429496729600",
    "SNTP reply OK offset_ns=0 delay_ns=1000000000",
    "VFS mount OK fs=ramfs root=/",
    "VFS read OK path=/etc/hostname bytes=10",
    "EBPF program OK insns=6 verdicts=1,0,1",
    "EBPF stack OK bytes=512",
    "SMP discover OK bsp=0 aps=3",
    "SMP wake OK ipis=9 vec=0x08",
    "TFTP rrq OK len=25 mode=octet",
    "TFTP data OK block=2 bytes=10",
    "PCI scan OK devices=2 e1000=found nvme=found",
    "PCI bar OK e1000_io=0xc020",
    "X509 parse OK len=255 serial=42",
    "X509 cn OK cn=cuttle-te-x509-kernel-fixture",
    "PIT program OK hz=1000 div=1193",
    "RTC read OK unix=1773578096 date=2026-03-15",
    "KAT all OK vectors=9",
    "JFS mount OK root_ino=1 inodes=3",
    "JFS read OK path=/hello.txt bytes=15 sha=7e76bd63",
    "GDBSTUB parse OK cmd=g cksum=67",
    "QUOTA scan OK records=3",
    "QUOTA reject OK uid=1001 reason=block_limit",
    "HPET program OK period_fs=69841279 cmp=14318",
    "CANARY mint OK tok=",
    "CANARY fail OK reason=mismatch",
    "KBD decode OK keys=2 last=b",
    "FAT mount OK fats=2 root_clus=2",
    "FAT read OK name=HELLO.TXT bytes=13",
    "WATCHDOG pet OK deadline=5",
    "WATCHDOG fire OK reason=timeout",
    "RNG kat OK seed=0102 out=",
    "POWER s5 OK slp_typ=5",
    "ELF parse OK phnum=1 entry=4198400",
    "SERIAL init OK port=0x3f8",
    "TICK source OK kind=hpet",
    "VIRTIO caps OK common=found",
    "SIGKAT all OK vectors=2",
    "MB2 parse OK tags=1",
    "CRC32C kat OK",
    "RSDP parse OK oem=BOCHS",
    "FRAME alloc OK free=4094",
    "IOAPIC entry OK vec=0x30",
    "LAPIC icr OK delivery=init",
    "GPT parse OK parts=1",
    "DNS name OK labels=2",
    "DRBG kat OK",
    "AHCI fis OK cmd=identify",
    "XHCI trb OK type=noop",
    "GOP mode OK 1280x720",
    "TLV parse OK tags=3",
    "B64 roundtrip OK",
    "AHCI cmd OK prdtl=1",
    "TIMEBASE compose OK pit_div=1193 pet_rem=5 fire=timeout",
    "VFS+QUOTA compose OK allow=1000 reject=1001 bytes=7",
    "AHCI storage compose OK fis=ec prdtl=1 bytes=512",
    "NET path compose OK method=GET status=200",
    "BLOCK path compose OK sector=512 nvme=a5 virtio=a5",
    "VIRTIO_HW probe OK blk=found slot=",
    "VIRTIO_HW io OK capacity=2048",
    "VIRTIO_HW sector OK first_byte=a5",
    "VIRTIO_NET_HW probe OK slot=",
    "VIRTIO_NET_HW tx OK bytes=76",
    "VIRTIO_NET_HW rx OK bytes=",
    "AHCI_HW probe OK slot=",
    "AHCI_HW identify OK sectors=2048",
    "AHCI_HW sector OK first_byte=5a",
    "NET SVC UP ip=10.0.2.15 udp=8080 tcp=80 icmp=echo",
    "HTTPS UP port=443 tls13=rustls entropy=rdrand provisioned=1 cert_sha256=",
    "E1000_HW probe OK slot=",
    "E1000_HW tx OK bytes=64",
    "E1000_HW rx OK bytes=",
    "NVME_HW probe OK slot=",
    "NVME_HW identify OK sn=",
    "NVME_HW sector OK first_byte=5a",
    "DURABLE seal OK dig=",
    "CRASH_DUMP wrote 16384 bytes to lba=1024 crc=659ece68",
    "SYMBOL resolve OK kernel_main+0x42 (5 frames)",
    "WEB+SQL+SESSION compose OK tables=2 rows=6 magic=CTTLSQL1",
    "SECCOMP: OK engine=ebpf filter=enforced",
    "ATTEST: OK seed=",
    "FS partition OK lba=1045..1076 sectors=32 files=1 magic=CTTLFS01",
    "HTTPS compose OK slots=64 port=443 tls13=rustls bytes=882 sha=83e47624",
    "SVC_RUNTIME: OK role=full->wfe->full svcs=3 kpti=isolated seccomp=deny-default rot=1",
    "SHELL compose OK tasks=5 files=5 audit=5",
    "SMP_HW init OK cpus=4 threads=4 ctx_sw=4",
    "OS_ARMOR OK mmio_nx=1 guarded_stacks=16 tss_ltr=4",
    "PHYS_MM_SLAB OK pt_burst=128 scrub=zero leak=0 usable_frames=",
    "RING3_ELF_MP OK procs=11 preempts=",
    "faults_isolated=4 respawn=1 leak=0",
    "RING3_ENTERPRISE OK spawn=1 pipe=1 mmap_wx=1 cap_drop=1 waitpid=1 leak=0",
    "ASYNC_DMA_IRQ OK blk_irqs=",
    "PAGED_STORE OK lsn=2 dirty=1 merkle=ok",
    "CUTTLE-TE HALT",
];

/// Host-side files attached to QEMU for one smoke boot. The smoke test and
/// the tamper test each point this at their own boot image and disks, so
/// the two can run in parallel without sharing a file.
struct SmokeVm<'a> {
    qemu: &'a Path,
    bios: &'a Path,
    virtio_disk: &'a Path,
    ahci_disk: &'a Path,
    nvme_disk: &'a Path,
    device_key: &'a Path,
}

impl SmokeVm<'_> {
    /// Boot once with serial output in `serial_log`, polling until
    /// `done(log)` holds or 45s pass, then kill QEMU. Returns the final
    /// log and whether `done` was reached.
    fn boot(&self, serial_log: &Path, done: impl Fn(&str) -> bool) -> (String, bool) {
        let _ = std::fs::remove_file(serial_log);
        // Accelerator: TCG unless CUTTLE_QEMU_ACCEL says otherwise (see `smoke_accel_args`).
        // Boot image on IDE so virtio-blk-pci is a *second* disk the
        // kernel can discover without fighting the bootloader drive.
        let mut qproc = Command::new(self.qemu)
            .args(smoke_accel_args())
            .arg("-cpu")
            .arg(PINNED_QEMU_CPU_MODEL)
            .arg("-smp")
            .arg("4")
            .arg("-fw_cfg")
            .arg(format!(
                "name={},file={}",
                factory_builder::FW_CFG_DEVICE_KEY_NAME,
                self.device_key.display()
            ))
            .arg("-drive")
            .arg(format!("format=raw,file={},if=ide", self.bios.display()))
            .arg("-drive")
            .arg(format!(
                "if=none,id=vd0,format=raw,file={}",
                self.virtio_disk.display()
            ))
            .arg("-device")
            // Force legacy virtio-pci (QUEUE_PFN + I/O BAR) so the kernel
            // hardware path can drive a real virtqueue without modern caps.
            .arg("virtio-blk-pci,drive=vd0,disable-legacy=off,disable-modern=on")
            // TASK-111: two hubport NICs so guest TX on peer B is delivered
            // as RX on peer A (in-guest loopback; no host inject race).
            .arg("-netdev")
            .arg("hubport,id=n0,hubid=1")
            .arg("-device")
            .arg("virtio-net-pci,netdev=n0,disable-legacy=off,disable-modern=on")
            .arg("-netdev")
            .arg("hubport,id=n1,hubid=1")
            .arg("-device")
            .arg("virtio-net-pci,netdev=n1,disable-legacy=off,disable-modern=on")
            // TASK-113: real AHCI HBA + ide-hd for ATA IDENTIFY / sector DMA.
            .arg("-drive")
            .arg(format!(
                "if=none,id=ahd0,format=raw,file={}",
                self.ahci_disk.display()
            ))
            .arg("-device")
            .arg("ahci,id=ahci0")
            .arg("-device")
            .arg("ide-hd,drive=ahd0,bus=ahci0.0")
            // TASK-116/120/132: dual e1000 on hub for TX + RX hardware-truth.
            .arg("-netdev")
            .arg("hubport,id=e0,hubid=2")
            .arg("-device")
            .arg("e1000,netdev=e0")
            .arg("-netdev")
            .arg("hubport,id=e1,hubid=2")
            .arg("-device")
            .arg("e1000,netdev=e1")
            // TASK-119: real NVMe controller + namespace for admin identify.
            .arg("-drive")
            .arg(format!(
                "if=none,id=nvme0,format=raw,file={}",
                self.nvme_disk.display()
            ))
            .arg("-device")
            .arg("nvme,drive=nvme0,serial=CUTTLE-NVME-HW")
            .arg("-serial")
            .arg(format!("file:{}", serial_log.display()))
            .arg("-display")
            .arg("none")
            .arg("-no-reboot")
            .arg("-m")
            .arg("256M")
            .arg("-d")
            .arg("cpu_reset")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn qemu");

        // TCG needs more wall-clock than WHPX; 45s covers a full banner
        // sweep on a cold cache. Exit early as soon as `done` holds.
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut reached = false;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(250));
            if let Ok(s) = std::fs::read_to_string(serial_log) {
                if done(&s) {
                    reached = true;
                    break;
                }
            }
        }
        // Kill QEMU regardless of outcome.
        let _ = qproc.kill();
        let _ = qproc.wait();
        (std::fs::read_to_string(serial_log).unwrap_or_default(), reached)
    }

    /// Boot with piped `-serial stdio`, wait until `interactive shell ready.` appears,
    /// feed `commands` line-by-line (pausing briefly between lines), wait until `done(log)`
    /// holds or 45s pass, then kill QEMU and return `(log, reached)`.
    fn boot_interactive(
        &self,
        commands: &[&str],
        done: impl Fn(&str) -> bool,
    ) -> (String, bool) {
        self.boot_interactive_opts(true, commands, done)
    }

    fn boot_interactive_opts(
        &self,
        provisioned: bool,
        commands: &[&str],
        done: impl Fn(&str) -> bool,
    ) -> (String, bool) {
        use std::io::{Read, Write};
        use std::sync::{Arc, Mutex};

        let mut cmd = Command::new(self.qemu);
        cmd.args(smoke_accel_args())
            .arg("-cpu")
            .arg(PINNED_QEMU_CPU_MODEL)
            .arg("-smp")
            .arg("4");
        if provisioned {
            cmd.arg("-fw_cfg").arg(format!(
                "name={},file={}",
                factory_builder::FW_CFG_DEVICE_KEY_NAME,
                self.device_key.display()
            ));
        }
        let mut qproc = cmd
            .arg("-drive")
            .arg(format!("format=raw,file={},if=ide", self.bios.display()))
            .arg("-drive")
            .arg(format!(
                "if=none,id=vd0,format=raw,file={}",
                self.virtio_disk.display()
            ))
            .arg("-device")
            .arg("virtio-blk-pci,drive=vd0,disable-legacy=off,disable-modern=on")
            .arg("-netdev")
            .arg("hubport,id=n0,hubid=1")
            .arg("-device")
            .arg("virtio-net-pci,netdev=n0,disable-legacy=off,disable-modern=on")
            .arg("-netdev")
            .arg("hubport,id=n1,hubid=1")
            .arg("-device")
            .arg("virtio-net-pci,netdev=n1,disable-legacy=off,disable-modern=on")
            .arg("-drive")
            .arg(format!(
                "if=none,id=ahd0,format=raw,file={}",
                self.ahci_disk.display()
            ))
            .arg("-device")
            .arg("ahci,id=ahci0")
            .arg("-device")
            .arg("ide-hd,drive=ahd0,bus=ahci0.0")
            .arg("-netdev")
            .arg("hubport,id=e0,hubid=2")
            .arg("-device")
            .arg("e1000,netdev=e0")
            .arg("-netdev")
            .arg("hubport,id=e1,hubid=2")
            .arg("-device")
            .arg("e1000,netdev=e1")
            .arg("-drive")
            .arg(format!(
                "if=none,id=nvme0,format=raw,file={}",
                self.nvme_disk.display()
            ))
            .arg("-device")
            .arg("nvme,drive=nvme0,serial=CUTTLE-NVME-HW")
            .arg("-serial")
            .arg("stdio")
            .arg("-display")
            .arg("none")
            .arg("-no-reboot")
            .arg("-m")
            .arg("256M")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn interactive qemu");

        let mut stdout = qproc.stdout.take().expect("qemu stdout");
        let mut stdin = qproc.stdin.take().expect("qemu stdin");
        let buf = Arc::new(Mutex::new(String::new()));
        let buf_reader = Arc::clone(&buf);
        let reader_handle = std::thread::spawn(move || {
            let mut chunk = [0u8; 512];
            while let Ok(n) = stdout.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                let text = String::from_utf8_lossy(&chunk[..n]);
                if let Ok(mut g) = buf_reader.lock() {
                    g.push_str(&text);
                }
            }
        });

        let deadline = Instant::now() + Duration::from_secs(60);
        let mut commands_sent = false;
        let mut reached = false;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(120));
            let snapshot = buf.lock().map(|g| g.clone()).unwrap_or_default();
            if !commands_sent && snapshot.contains("cuttle> ") {
                std::thread::sleep(Duration::from_millis(60));
                for cmd in commands {
                    let prompts_before = buf
                        .lock()
                        .map(|g| g.matches("cuttle> ").count())
                        .unwrap_or(0);
                    let payload = format!("{cmd}\n");
                    for chunk in payload.as_bytes().chunks(6) {
                        let _ = stdin.write_all(chunk);
                        let _ = stdin.flush();
                        std::thread::sleep(Duration::from_millis(30));
                    }
                    let is_terminal = matches!(*cmd, "halt" | "reboot" | "poweroff")
                        || cmd.starts_with("__selftest_");
                    if !is_terminal {
                        let cmd_wait = Instant::now() + Duration::from_secs(12);
                        while Instant::now() < cmd_wait {
                            let cur = buf
                                .lock()
                                .map(|g| g.matches("cuttle> ").count())
                                .unwrap_or(0);
                            if cur > prompts_before {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(35));
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
                commands_sent = true;
            }
            if commands_sent && done(&snapshot) {
                reached = true;
                break;
            }
        }
        drop(stdin);
        let _ = qproc.kill();
        let _ = qproc.wait();
        let _ = reader_handle.join();
        let final_log = buf.lock().map(|g| g.clone()).unwrap_or_default();
        (final_log, reached)
    }
}

fn halted(log: &str) -> bool {
    log.contains("CUTTLE-TE HALT")
}

#[test]
#[ignore = "requires nightly rust-src + factory_builder_pkg + qemu-system-x86_64"]
fn tampered_ahci_seal_is_rejected_under_qemu() {
    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(qemu) = find_qemu() else {
        panic!("qemu-system-x86_64 not found");
    };
    let root = workspace_root();
    let images_dir = root.join("target").join("cuttle_images");
    std::fs::create_dir_all(&images_dir).expect("create images_dir");
    // Build a dedicated boot image from the current source on every run.
    // Reusing qemu_smoke_bios.img would boot whatever kernel the last smoke
    // run left behind, and race the smoke test rewriting it in parallel.
    let bios = images_dir.join("qemu_tamper_bios.img");
    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = factory_builder::locate_pkg_crate().expect("locate_pkg_crate");
    let elf = factory_builder::build_kernel(&kernel_crate).expect("build_kernel");
    let morphed_elf = images_dir.join("qemu_tamper_morphed.elf");
    let bm = Command::new("cargo")
        .current_dir(&root)
        .args(["run", "--release", "-p", "cuttle-binmorph", "--", "--in"])
        .arg(&elf)
        .arg("--out")
        .arg(&morphed_elf)
        .args(["--seed", "42"])
        .output()
        .expect("run cuttle-binmorph");
    assert!(
        bm.status.success(),
        "cuttle-binmorph failed: {}",
        String::from_utf8_lossy(&bm.stderr)
    );
    factory_builder::package_kernel_via_pkg(&pkg_crate, &morphed_elf, &bios, None)
        .expect("package_kernel_via_pkg");

    // Fresh scratch disks for this test only, so it never shares a disk with
    // the smoke test or touches its persistent *_hw.img images.
    let virtio_disk = images_dir.join("virtio_tamper_test.img");
    let tampered_disk = images_dir.join("ahci_tamper_test.img");
    let nvme_disk = images_dir.join("nvme_tamper_test.img");
    let scratch_disks = [&virtio_disk, &tampered_disk, &nvme_disk];
    for disk in scratch_disks {
        std::fs::write(disk, vec![0u8; 1024 * 1024]).expect("init tamper-test scratch disk");
    }
    let device_key_path = root.join(factory_builder::DEVICE_SECRET_KEY_FILENAME);
    factory_builder::ensure_device_secret_key(&device_key_path)
        .expect("provision 32-byte CSPRNG device_secret_key.bin");

    let vm = SmokeVm {
        qemu: &qemu,
        bios: &bios,
        virtio_disk: &virtio_disk,
        ahci_disk: &tampered_disk,
        nvme_disk: &nvme_disk,
        device_key: &device_key_path,
    };
    let tamper_log = images_dir.join("qemu_tamper_serial.log");

    // Boot 1 (7-pass binmorphed kernel): verify all required banners and write valid sealed state.
    let (log1, reached1) = vm.boot(&tamper_log, halted);
    assert!(
        reached1,
        "binmorphed kernel boot 1 did not reach CUTTLE-TE HALT within 45s!\nSerial log:\n{}",
        log1
    );
    for &expected in REQUIRED_BANNERS {
        assert!(
            log1.contains(expected),
            "binmorphed kernel boot 1 missing '{}'!\nSerial log:\n{}",
            expected,
            log1
        );
    }

    // The store keeps two copies of the state (primary slot LBA 1040..=1092,
    // shadow slot LBA 1096..=1148) under one HMAC-sealed commit record at LBA 1149.
    //
    // Case 1: damage one copy. Flip a byte of the sealed journal sector in the
    // primary slot (LBA 1041, offset 8). The tampered bytes must never be
    // used, and one damaged copy must not cost the node its state: boot 2
    // has to restore from the intact shadow copy and say that it did.
    let mut disk_bytes = std::fs::read(&tampered_disk).expect("read ahci_tamper_test.img");
    let primary_wal = 1041 * 512 + 8;
    disk_bytes[primary_wal] ^= 0xFF;
    std::fs::write(&tampered_disk, &disk_bytes).expect("write tampered ahci_tamper_test.img");

    let (log2, reached2) = vm.boot(&tamper_log, halted);
    assert!(
        reached2,
        "tamper test boot 2 did not reach CUTTLE-TE HALT within 45s!\nSerial log:\n{}",
        log2
    );
    assert!(
        log2.contains("SHELL resume REPAIRED: primary slot failed verification; state restored from shadow slot"),
        "tamper test boot 2 did not report the repair of the tampered primary slot!\nSerial log:\n{}",
        log2
    );
    assert!(
        log2.contains("SHELL resume OK") && !log2.contains("SHELL resume REJECTED"),
        "tamper test boot 2 must resume from the intact shadow copy!\nSerial log:\n{}",
        log2
    );
    let healed = std::fs::read(&tampered_disk).expect("read ahci_tamper_test.img after boot 2");
    assert_eq!(
        &healed[1040 * 512..1040 * 512 + 8],
        b"CTTLAE03",
        "boot 2 did not leave an AEAD-encrypted CTTLAE03 primary slot behind"
    );
    assert_eq!(
        &healed[1040 * 512..1093 * 512],
        &healed[1096 * 512..1149 * 512],
        "after the repair both slots must hold the same image"
    );

    // Case 2: damage both copies (the same journal sector in each slot).
    // Nothing on the disk can be authenticated any more, so boot 3 must
    // reject it and must NOT resume, exactly as before. What changes is
    // that the rejected sectors are set aside instead of being overwritten.
    let mut disk_bytes = healed;
    let shadow_wal = 1097 * 512 + 8;
    disk_bytes[primary_wal] ^= 0xFF;
    disk_bytes[shadow_wal] ^= 0xFF;
    let rejected_primary = disk_bytes[1040 * 512..1093 * 512].to_vec();
    let rejected_shadow = disk_bytes[1096 * 512..1149 * 512].to_vec();
    std::fs::write(&tampered_disk, &disk_bytes).expect("write doubly tampered ahci_tamper_test.img");

    let (log3, reached3) = vm.boot(&tamper_log, halted);
    let after3 = std::fs::read(&tampered_disk).expect("read ahci_tamper_test.img after boot 3");

    // Case 3: unprovisioned keyless boot (`opt/cuttle_device_key` omitted).
    // Must warn explicitly, enter ephemeral mode, refuse durable mutations with EROFS,
    // and leave the AHCI state + quarantine regions (`LBA 1040..1324`) completely untouched.
    let (log4, reached4) = vm.boot_interactive_opts(
        false,
        &["write /var/ephemeral.txt denied", "halt"],
        |s| s.contains("system halting..."),
    );
    let after4 = std::fs::read(&tampered_disk).expect("read ahci_tamper_test.img after keyless boot");

    // Case 4: Ring-0 hardware CPU exception (`ud2` = `#UD` vector 6) on a provisioned boot.
    // Must trap through `ISR_CPU_EXC_STUBS` -> `kernel_cpu_exception_handler` (never `iretq`-looping),
    // emit `CUTTLE-TE PANIC: CPU FAULT: vec=6` on COM1, and persist an AEAD-encrypted `CTTLPENC`
    // crash dump via isolated AHCI Slot 1 (`LBA 1536..1568`) with zero plaintext leakage on disk.
    std::fs::write(&tampered_disk, vec![0u8; 1024 * 1024]).expect("reset disk for CPU fault test");
    let (log5, reached5) = vm.boot_interactive_opts(
        true,
        &["__selftest_ud2_fault"],
        |s| {
            s.contains("CUTTLE-TE PANIC: CPU FAULT: vec=6")
                && s.contains("CRASH_DUMP emergency slot=1 lba=1536..1568")
        },
    );
    let after5 = std::fs::read(&tampered_disk).expect("read ahci_tamper_test.img after CPU fault");

    for disk in scratch_disks {
        let _ = std::fs::remove_file(disk);
    }
    let _ = std::fs::remove_file(&bios);
    let _ = std::fs::remove_file(&morphed_elf);
    assert!(
        reached3,
        "tamper test boot 3 did not reach CUTTLE-TE HALT within 45s!\nSerial log:\n{}",
        log3
    );
    assert!(
        log3.contains("SHELL resume REJECTED: HMAC-SHA256 seal verification failed (tampered disk)"),
        "tamper test boot 3 did not emit SHELL resume REJECTED!\nSerial log:\n{}",
        log3
    );
    assert!(
        !log3.contains("SHELL resume OK"),
        "tamper test boot 3 unexpectedly emitted SHELL resume OK on a tampered disk!\nSerial log:\n{}",
        log3
    );
    assert!(
        log3.contains("SHELL resume NOTICE: unverifiable state preserved in quarantine (LBA 1216..1323)"),
        "tamper test boot 3 did not report preserving the rejected state!\nSerial log:\n{}",
        log3
    );
    // Quarantine area: primary copy at LBA 1216..1269, shadow copy at 1269..1322, marker at 1323.
    assert_eq!(
        &after3[1323 * 512..1323 * 512 + 8],
        b"CTTLQUA1",
        "quarantine marker missing at LBA 1323"
    );
    assert!(
        after3[1216 * 512..1269 * 512] == rejected_primary[..]
            && after3[1269 * 512..1322 * 512] == rejected_shadow[..],
        "the quarantine area does not hold the rejected slots byte for byte"
    );
    assert!(
        reached4,
        "unprovisioned keyless boot did not respond to interactive halt!\nSerial log:\n{}",
        log4
    );
    assert!(
        log4.contains("PROVISIONING WARNING: fw_cfg opt/cuttle_device_key absent; durable writes refused (ephemeral mode)")
            && log4.contains("SHELL resume EPHEMERAL: device key not provisioned; durable writes refused (EROFS)"),
        "unprovisioned keyless boot did not emit expected warning + ephemeral banner!\nSerial log:\n{}",
        log4
    );
    assert!(
        log4.contains("EROFS (device key not provisioned; durable writes refused)"),
        "unprovisioned keyless boot did not refuse `write` with EROFS!\nSerial log:\n{}",
        log4
    );
    assert_eq!(
        &after4[1024 * 512..1324 * 512],
        &after3[1024 * 512..1324 * 512],
        "unprovisioned keyless boot modified AHCI continuity, state, or quarantine sectors!"
    );
    assert!(
        reached5 && log5.contains("CUTTLE-TE PANIC: CPU FAULT: vec=6"),
        "Ring-0 `#UD` fault did not report `CUTTLE-TE PANIC: CPU FAULT: vec=6`!\nSerial log:\n{}",
        log5
    );
    let mut dump_slice = after5[1536 * 512..1568 * 512].to_vec();
    assert_eq!(
        &dump_slice[..8],
        b"CTTLPENC",
        "Ring-0 CPU fault did not persist encrypted CTTLPENC crash dump at AHCI LBA 1536"
    );
    assert!(
        !dump_slice.windows(9).any(|w| w == b"CPU FAULT"),
        "raw AHCI crash dump leaked plaintext CPU FAULT string!"
    );
    {
        use target_enterprise::durable_seal::{derive_crash_dump_aead_key, derive_seal_key};
        use target_enterprise::panic_dump::{CrashDump, PanicDumpImpl};
        let master_key: [u8; 32] = std::fs::read(&device_key_path)
            .expect("read device_secret_key.bin")
            .try_into()
            .expect("32-byte device_secret_key.bin");
        let seal_key = derive_seal_key(&master_key, b"cuttle-ahci-wal-seal-v1");
        let crash_key = derive_crash_dump_aead_key(&seal_key);
        PanicDumpImpl::decrypt_dump_in_place(&crash_key, &mut dump_slice)
            .expect("decrypt CTTLPENC crash dump written by Ring-0 CPU exception handler");
        PanicDumpImpl::verify_crc(&dump_slice).expect("verify decrypted crash dump CRC32-C");
        let hdr = PanicDumpImpl::parse_header(&dump_slice).expect("parse decrypted crash dump header");
        assert!(
            hdr.message.as_bytes().starts_with(b"CPU FAULT: vec=6"),
            "decrypted crash dump message did not record CPU FAULT: vec=6: {:?}",
            hdr.message
        );
    }
    eprintln!("smoke: one tampered copy was repaired, two were rejected and preserved, keyless EROFS & Ring-0 CPU fault dump verified; TAMPER TEST PASSED");
}

#[test]
#[ignore = "requires nightly rust-src + factory_builder_pkg + qemu-system-x86_64"]
fn morphed_kernel_boots_and_persists_state_across_multiple_seeds_under_qemu() {
    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use sha2::{Digest, Sha256};
    use std::collections::HashSet;

    let Some(qemu) = find_qemu() else {
        panic!("qemu-system-x86_64 not found");
    };
    let root = workspace_root();
    let images_dir = root.join("target").join("cuttle_images");
    std::fs::create_dir_all(&images_dir).expect("create images_dir");

    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = factory_builder::locate_pkg_crate().expect("locate_pkg_crate");
    let base_elf = factory_builder::build_kernel(&kernel_crate).expect("build_kernel");
    let base_elf_bytes = std::fs::read(&base_elf).expect("read base kernel ELF");

    // 1. Run `cuttle-binmorph` across 10 distinct seeds and prove all 10 morphed kernel ELFs
    //    have mutually distinct SHA-256 digests and identical byte size.
    let all_seeds: [u64; 10] = [101, 202, 303, 404, 505, 606, 707, 808, 909, 1010];
    let mut seen_digests: HashSet<[u8; 32]> = HashSet::new();
    let mut boot_elf_bytes: Vec<(u64, Vec<u8>)> = Vec::new();

    for &seed in &all_seeds {
        let out_elf = images_dir.join(format!("qemu_multiseed_{seed}.elf"));
        let bm = Command::new("cargo")
            .current_dir(&root)
            .args(["run", "--release", "-p", "cuttle-binmorph", "--", "--in"])
            .arg(&base_elf)
            .arg("--out")
            .arg(&out_elf)
            .arg("--seed")
            .arg(seed.to_string())
            .output()
            .expect("run cuttle-binmorph for multi-seed test");
        assert!(
            bm.status.success(),
            "cuttle-binmorph failed on seed {seed}: {}",
            String::from_utf8_lossy(&bm.stderr)
        );
        let morphed = std::fs::read(&out_elf).expect("read morphed ELF");
        assert_eq!(
            morphed.len(),
            base_elf_bytes.len(),
            "in-place morphed ELF size changed on seed {seed}"
        );
        let dig: [u8; 32] = Sha256::digest(&morphed).into();
        assert!(
            seen_digests.insert(dig),
            "duplicate SHA-256 digest produced for morphed kernel seed {seed}"
        );
        if seed == 101 || seed == 202 || seed == 303 {
            boot_elf_bytes.push((seed, morphed));
        } else {
            let _ = std::fs::remove_file(&out_elf);
        }
    }
    assert_eq!(seen_digests.len(), all_seeds.len());

    // 2. Package seed 101 into a bootable BIOS image and locate the contiguous kernel ELF slice
    //    so seeds 202 and 303 can be spliced into their own BIOS images (matching Triad hot-swap).
    let elf_101_path = images_dir.join("qemu_multiseed_101.elf");
    let bios_101_path = images_dir.join("qemu_multiseed_bios_101.img");
    factory_builder::package_kernel_via_pkg(&pkg_crate, &elf_101_path, &bios_101_path, None)
        .expect("package_kernel_via_pkg for seed 101");
    let base_bios_bytes = std::fs::read(&bios_101_path).expect("read bios_101");
    let elf_101_bytes = &boot_elf_bytes[0].1;
    let elf_offset = base_bios_bytes
        .windows(elf_101_bytes.len())
        .position(|w| w == elf_101_bytes.as_slice())
        .expect("locate contiguous kernel ELF inside packaged BIOS image");

    // 3. Create fresh persistent scratch disks shared across the 3 consecutive cross-seed boots:
    let virtio_disk = images_dir.join("virtio_multiseed_test.img");
    let ahci_disk = images_dir.join("ahci_multiseed_test.img");
    let nvme_disk = images_dir.join("nvme_multiseed_test.img");
    let scratch_disks = [&virtio_disk, &ahci_disk, &nvme_disk];
    for disk in scratch_disks {
        std::fs::write(disk, vec![0u8; 1024 * 1024]).expect("init multiseed scratch disk");
    }
    let device_key_path = root.join(factory_builder::DEVICE_SECRET_KEY_FILENAME);
    factory_builder::ensure_device_secret_key(&device_key_path)
        .expect("provision 32-byte CSPRNG device_secret_key.bin");

    let mut boot_1_shell_sector: Option<Vec<u8>> = None;
    let mut boot_1_fs_magic: Option<Vec<u8>> = None;
    let mut boot_1_sql_magic: Option<Vec<u8>> = None;

    for (boot_idx, (seed, elf_bytes)) in boot_elf_bytes.iter().enumerate() {
        let boot_num = boot_idx + 1;
        let bios_path = images_dir.join(format!("qemu_multiseed_bios_{seed}.img"));
        if *seed != 101 {
            let mut spliced = base_bios_bytes.clone();
            spliced[elf_offset..elf_offset + elf_bytes.len()].copy_from_slice(elf_bytes);
            std::fs::write(&bios_path, &spliced).expect("write spliced morphed BIOS image");
        }
        let serial_log = images_dir.join(format!("qemu_multiseed_serial_{seed}.log"));
        let vm = SmokeVm {
            qemu: &qemu,
            bios: &bios_path,
            virtio_disk: &virtio_disk,
            ahci_disk: &ahci_disk,
            nvme_disk: &nvme_disk,
            device_key: &device_key_path,
        };
        eprintln!(
            "smoke[multiseed]: booting morphed kernel #{boot_num} (seed={seed}) against persistent disks..."
        );
        let (log, reached) = vm.boot(&serial_log, halted);
        assert!(
            reached,
            "morphed kernel seed={seed} (boot #{boot_num}) did not reach CUTTLE-TE HALT within 45s!\nSerial log:\n{log}"
        );
        // Assert ALL 130 REQUIRED_BANNERS in order on every cross-seed boot (Claude #13).
        let mut cursor = 0usize;
        for &banner in REQUIRED_BANNERS {
            match log[cursor..].find(banner) {
                Some(rel) => cursor += rel + banner.len(),
                None => panic!(
                    "morphed kernel seed={seed} (boot #{boot_num}) missing or out-of-order required banner {banner:?} at-or-after offset {cursor}!\nSerial log:\n{log}"
                ),
            }
        }
        assert!(
            !log.contains("SHELL resume REJECTED"),
            "morphed kernel seed={seed} (boot #{boot_num}) unexpectedly rejected sealed disk state!\nSerial log:\n{log}"
        );
        // Inspect the persistent AHCI disk sectors for AEAD-encrypted `CTTLAE03` envelope (LBA 1040..=1092),
        // prove zero plaintext leakage on raw disk, then authenticate + decrypt with `device_secret_key.bin`
        // and verify CTTLSHL1 header, WAL record, CTTLFS01, and CTTLSQL1 across boots 1 -> 2 -> 3 (Claude #13).
        let ahci_bytes = std::fs::read(&ahci_disk).expect("read persistent ahci_multiseed_test.img");
        let raw_slots = &ahci_bytes[1040 * 512..1149 * 512];
        assert_eq!(
            &raw_slots[..8],
            b"CTTLAE03",
            "boot #{boot_num} (seed={seed}): missing CTTLAE03 AEAD envelope magic at AHCI LBA 1040"
        );
        for forbidden in [
            b"CTTLSHL1".as_slice(),
            b"CTTLFS01".as_slice(),
            b"CTTLSQL1".as_slice(),
            b"/var/boot.ok".as_slice(),
        ] {
            assert!(
                !raw_slots.windows(forbidden.len()).any(|w| w == forbidden),
                "boot #{boot_num} (seed={seed}): plaintext {:?} leaked onto raw AHCI disk!",
                core::str::from_utf8(forbidden).unwrap_or("bytes")
            );
        }
        let master_key: [u8; 32] = std::fs::read(&device_key_path)
            .expect("read device_secret_key.bin")
            .try_into()
            .expect("32-byte device_secret_key.bin");
        let seal_key =
            target_enterprise::durable_seal::derive_seal_key(&master_key, b"cuttle-ahci-wal-seal-v1");
        let mut img = target_enterprise::state_store::StateImage::zeroed();
        for s in 0..5 {
            img.wal[s].copy_from_slice(&ahci_bytes[(1040 + s) * 512..(1041 + s) * 512]);
        }
        for s in 0..32 {
            img.fs[s].copy_from_slice(&ahci_bytes[(1045 + s) * 512..(1046 + s) * 512]);
        }
        for s in 0..16 {
            img.sql[s].copy_from_slice(&ahci_bytes[(1077 + s) * 512..(1078 + s) * 512]);
        }
        assert!(
            img.decrypt_in_place(&seal_key),
            "boot #{boot_num} (seed={seed}): Poly1305 AEAD decryption of primary slot failed"
        );
        let shl_hdr = &img.wal[0][..];
        let shl_wal = &img.wal[1][..];
        let fs_slice = &img.fs[0][..8];
        let sql_slice = &img.sql[0][..8];
        assert_eq!(
            &shl_hdr[..8],
            b"CTTLSHL1",
            "boot #{boot_num} (seed={seed}): missing decrypted CTTLSHL1 magic at wal[0]"
        );
        assert_eq!(
            fs_slice,
            b"CTTLFS01",
            "boot #{boot_num} (seed={seed}): missing decrypted CTTLFS01 magic at fs[0]"
        );
        assert_eq!(
            sql_slice,
            b"CTTLSQL1",
            "boot #{boot_num} (seed={seed}): missing decrypted CTTLSQL1 magic at sql[0]"
        );
        let saved_boots = u64::from_le_bytes(shl_hdr[8..16].try_into().unwrap());
        assert_eq!(
            saved_boots, boot_num as u64,
            "boot #{boot_num} (seed={seed}): expected CTTLSHL1 saved_boots == {boot_num}, got {saved_boots}"
        );
        assert_eq!(
            &shl_wal[8..28],
            b"F\x0c/var/boot.okready\n",
            "boot #{boot_num} (seed={seed}): missing /var/boot.ok WAL record in decrypted wal[1]"
        );
        if boot_num == 1 {
            assert!(
                log.contains("CONTINUITY genesis"),
                "boot #1 (seed={seed}) expected CONTINUITY genesis!\nSerial log:\n{log}"
            );
            boot_1_shell_sector = Some(shl_wal[..28].to_vec());
            boot_1_fs_magic = Some(fs_slice.to_vec());
            boot_1_sql_magic = Some(sql_slice.to_vec());
        } else {
            assert!(
                log.contains("CONTINUITY resume OK") && log.contains("SHELL resume OK"),
                "cross-seed boot #{boot_num} (seed={seed}) failed to resume sealed state written by prior seed!\nSerial log:\n{log}"
            );
            assert_eq!(
                Some(&shl_wal[..28]),
                boot_1_shell_sector.as_deref(),
                "cross-seed boot #{boot_num} (seed={seed}) did not preserve sealed /var/boot.ok WAL record from boot #1"
            );
            assert_eq!(Some(fs_slice), boot_1_fs_magic.as_deref());
            assert_eq!(Some(sql_slice), boot_1_sql_magic.as_deref());
        }
        let _ = std::fs::remove_file(images_dir.join(format!("qemu_multiseed_{seed}.elf")));
    }

    // 4. Interactive cross-morph operator state continuity (Boot #4 seed=202 -> Boot #5 seed=303):
    //    Write a custom VFS file, CIDR firewall rule, and scheduled cron job on seed=202, sync to AHCI,
    //    then boot morphed seed=303 and prove all three survived across the binary variant swap!
    let bios_202 = images_dir.join("qemu_multiseed_bios_202.img");
    let bios_303 = images_dir.join("qemu_multiseed_bios_303.img");
    let vm_202 = SmokeVm {
        qemu: &qemu,
        bios: &bios_202,
        virtio_disk: &virtio_disk,
        ahci_disk: &ahci_disk,
        nvme_disk: &nvme_disk,
        device_key: &device_key_path,
    };
    let (log_202_rw, synced_202) = vm_202.boot_interactive(
        &[
            "write /var/morph.cfg persisted-across-morph",
            "fw block 198.51.100.0/24",
            "cron add 40 status",
            "sync",
            "halt",
        ],
        |s| s.contains("system halting..."),
    );
    assert!(
        synced_202 && log_202_rw.contains("sync: ok "),
        "interactive seed=202 failed to complete sync!\nSerial log:\n{log_202_rw}"
    );

    let vm_303 = SmokeVm {
        qemu: &qemu,
        bios: &bios_303,
        virtio_disk: &virtio_disk,
        ahci_disk: &ahci_disk,
        nvme_disk: &nvme_disk,
        device_key: &device_key_path,
    };
    let (log_303_ro, verified_303) = vm_303.boot_interactive(
        &["cat /var/morph.cfg", "fw", "cron list", "uname", "halt"],
        |s| s.contains("system halting..."),
    );
    for seed_bios in [
        images_dir.join("qemu_multiseed_bios_101.img"),
        bios_202,
        bios_303,
    ] {
        let _ = std::fs::remove_file(seed_bios);
    }
    for disk in scratch_disks {
        let _ = std::fs::remove_file(disk);
    }
    assert!(
        verified_303,
        "interactive seed=303 did not respond to verification commands!\nSerial log:\n{log_303_ro}"
    );
    assert!(
        log_303_ro.contains("persisted-across-morph"),
        "custom VFS file /var/morph.cfg was wiped on morphed kernel reboot (seed 202 -> 303)!\nSerial log:\n{log_303_ro}"
    );
    assert!(
        log_303_ro.contains("198.51.100.0/24"),
        "custom CIDR firewall rule was wiped on morphed kernel reboot (seed 202 -> 303)!\nSerial log:\n{log_303_ro}"
    );
    assert!(
        log_303_ro.contains("every=40") && log_303_ro.contains("cmd=\"status\""),
        "scheduled cron job was wiped on morphed kernel reboot (seed 202 -> 303)!\nSerial log:\n{log_303_ro}"
    );
    eprintln!(
        "smoke[multiseed]: 10 morphed seeds verified distinct & cross-seed QEMU boots preserved VFS, firewall, cron, and SQL state; MULTI-SEED QEMU TEST PASSED"
    );
}

#[test]
#[ignore = "requires nightly rust-src + factory_builder_pkg + qemu-system-x86_64"]
fn nvme_only_persistence_and_network_flood_resilience_under_qemu() {
    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };

    let Some(qemu) = find_qemu() else {
        panic!("qemu-system-x86_64 not found");
    };
    let root = workspace_root();
    let images_dir = root.join("target").join("cuttle_images");
    std::fs::create_dir_all(&images_dir).expect("create images_dir");

    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = factory_builder::locate_pkg_crate().expect("locate_pkg_crate");
    let elf = factory_builder::build_kernel(&kernel_crate).expect("build_kernel");
    let bios = images_dir.join("qemu_nvme_only_bios.img");
    factory_builder::package_kernel_via_pkg(&pkg_crate, &elf, &bios, None)
        .expect("package_kernel_via_pkg for NVMe-only appliance");

    let nvme_disk = images_dir.join("nvme_only_state_test.img");
    std::fs::write(&nvme_disk, vec![0u8; 1024 * 1024]).expect("init 1 MiB nvme_only_state_test.img");
    let device_key_path = root.join(factory_builder::DEVICE_SECRET_KEY_FILENAME);
    factory_builder::ensure_device_secret_key(&device_key_path)
        .expect("provision 32-byte CSPRNG device_secret_key.bin");

    // Reserve ephemeral localhost ports for QEMU user-mode networking (`hostfwd`).
    let udp8080 = {
        let s = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP 8080");
        s.local_addr().unwrap().port()
    };
    let udp8081 = {
        let s = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP 8081");
        s.local_addr().unwrap().port()
    };
    let tcp80 = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral TCP 80");
        l.local_addr().unwrap().port()
    };

    // Start a continuous host UDP flood BEFORE Boot #1 reaches `service_udp_status()`
    // and keep flooding right through `live_os_console_loop()`:
    // - Proves Medium #5: steady traffic + mutating UDP payloads during the boot service
    //   window cannot stall boot (`UDP SVC DOWN window-closed` fires on deadline) and
    //   cannot mutate durable state before boot self-tests finish.
    // - Proves Medium #7: continuous inbound RX traffic suppressing `HLT` neither starves
    //   COM1 interactive console commands nor stalls calibrated TSC ~1 s cron epochs.
    let stop_flood = Arc::new(AtomicBool::new(false));
    let stop_flood_bg = Arc::clone(&stop_flood);
    let flooder = std::thread::spawn(move || {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind host UDP flood socket");
        let _ = sock.set_write_timeout(Some(Duration::from_millis(20)));
        let dst_status = format!("127.0.0.1:{udp8080}");
        let dst_ctrl = format!("127.0.0.1:{udp8081}");
        let mut seq = 0u64;
        while !stop_flood_bg.load(Ordering::Relaxed) {
            let _ = sock.send_to(b"status\n", &dst_status);
            let _ = sock.send_to(b"write /var/boot_hijack.txt pwned\n", &dst_status);
            let _ = sock.send_to(b"CMD write /var/boot_hijack.txt pwned\n", &dst_ctrl);
            seq = seq.wrapping_add(1);
            if (seq & 0x3) == 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    });

    let spawn_nvme_only_qemu = |with_user_net: bool| -> std::process::Child {
        let mut cmd = Command::new(&qemu);
        cmd.args(smoke_accel_args())
            .arg("-cpu")
            .arg(PINNED_QEMU_CPU_MODEL)
            .arg("-smp")
            .arg("4")
            .arg("-fw_cfg")
            .arg(format!(
                "name={},file={}",
                factory_builder::FW_CFG_DEVICE_KEY_NAME,
                device_key_path.display()
            ))
            .arg("-drive")
            .arg(format!("format=raw,file={},if=ide", bios.display()))
            // ZERO AHCI, ZERO VirtIO-blk, ZERO e1000: NVMe is the ONLY persistence disk!
            .arg("-drive")
            .arg(format!(
                "if=none,id=nvme0,format=raw,file={}",
                nvme_disk.display()
            ))
            .arg("-device")
            .arg("nvme,drive=nvme0,serial=CUTTLE-NVME-ONLY");
        if with_user_net {
            cmd.arg("-netdev")
                .arg(format!(
                    "user,id=unet0,hostfwd=udp:127.0.0.1:{udp8080}-:8080,hostfwd=udp:127.0.0.1:{udp8081}-:8081,hostfwd=tcp:127.0.0.1:{tcp80}-:80"
                ))
                .arg("-device")
                .arg("virtio-net-pci,netdev=unet0,disable-legacy=on,disable-modern=off");
        }
        cmd.arg("-serial")
            .arg("stdio")
            .arg("-display")
            .arg("none")
            .arg("-no-reboot")
            .arg("-m")
            .arg("256M")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn NVMe-only QEMU")
    };

    // Boot #1 under continuous UDP flood:
    let mut q1 = spawn_nvme_only_qemu(true);
    let mut out1 = q1.stdout.take().expect("q1 stdout");
    let mut in1 = q1.stdin.take().expect("q1 stdin");
    let buf1 = Arc::new(Mutex::new(String::new()));
    let buf1_bg = Arc::clone(&buf1);
    let r1 = std::thread::spawn(move || {
        let mut chunk = [0u8; 512];
        while let Ok(n) = out1.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if let Ok(mut g) = buf1_bg.lock() {
                g.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        }
    });

    let send_console_line = |stdin: &mut std::process::ChildStdin,
                             log_buf: &Arc<Mutex<String>>,
                             line: &str| {
        let prompts_before = log_buf
            .lock()
            .map(|g| g.matches("cuttle> ").count())
            .unwrap_or(0);
        let payload = format!("{line}\n");
        for chunk in payload.as_bytes().chunks(6) {
            let _ = stdin.write_all(chunk);
            let _ = stdin.flush();
            std::thread::sleep(Duration::from_millis(30));
        }
        let is_terminal =
            matches!(line, "halt" | "reboot" | "poweroff") || line.starts_with("__selftest_");
        if !is_terminal {
            let cmd_wait = Instant::now() + Duration::from_secs(12);
            while Instant::now() < cmd_wait {
                let cur = log_buf
                    .lock()
                    .map(|g| g.matches("cuttle> ").count())
                    .unwrap_or(0);
                if cur > prompts_before {
                    break;
                }
                std::thread::sleep(Duration::from_millis(35));
            }
        } else {
            std::thread::sleep(Duration::from_millis(250));
        }
    };

    let deadline1 = Instant::now() + Duration::from_secs(65);
    let mut phase = 0u8;
    let mut cron_armed_at = Instant::now();
    let mut boot1_done = false;
    while Instant::now() < deadline1 {
        std::thread::sleep(Duration::from_millis(120));
        let snap = buf1.lock().map(|g| g.clone()).unwrap_or_default();
        if phase == 0 && snap.contains("cuttle> ") {
            std::thread::sleep(Duration::from_millis(60));
            // Arm a 1-epoch (~1 s) cron job while the UDP packet flood is continuously active!
            send_console_line(&mut in1, &buf1, "cron add 1 status");
            cron_armed_at = Instant::now();
            phase = 1;
        } else if phase == 1 && cron_armed_at.elapsed() >= Duration::from_millis(2400) {
            for cmd in [
                "cron list",
                "cat /var/boot_hijack.txt",
                "write /var/nvme.ok nvme-durable-v1",
                "sql CREATE TABLE nv (id INT, v TEXT)",
                "sql INSERT INTO nv VALUES (7, 'nvme-persisted')",
                "sync",
                "status",
                "halt",
            ] {
                send_console_line(&mut in1, &buf1, cmd);
            }
            phase = 2;
        } else if phase == 2 && snap.contains("system halting...") {
            boot1_done = true;
            break;
        }
    }

    stop_flood.store(true, Ordering::Relaxed);
    let _ = flooder.join();
    drop(in1);
    let _ = q1.kill();
    let _ = q1.wait();
    let _ = r1.join();
    let log1 = buf1
        .lock()
        .map(|g| g.replace("\r\n", "\n"))
        .unwrap_or_default();

    assert!(
        boot1_done,
        "NVMe-only Boot #1 under continuous UDP flood did not reach `system halting...` within 55s!\nSerial log:\n{log1}"
    );
    assert!(
        log1.contains("AHCI_HW skipped (no AHCI HBA attached)")
            && log1.contains("VIRTIO_HW skipped (no virtio-blk attached)")
            && log1.contains("E1000_HW skipped (no e1000 attached)"),
        "NVMe-only Boot #1 did not skip absent AHCI/VirtIO-blk/e1000 cleanly!\nSerial log:\n{log1}"
    );
    assert!(
        log1.contains("UDP SVC DOWN window-closed"),
        "Medium #5 regression: boot service window did not close under steady UDP flood!\nSerial log:\n{log1}"
    );
    assert!(
        log1.contains("error: file not found"),
        "Medium #5 regression: UDP payload mutated state during boot window or unauthenticated flood!\nSerial log:\n{log1}"
    );
    // Verify PCI MSI-X interrupts fired for BOTH NVMe (`blk_irqs > 0`) and modern VirtIO-net (`net_irqs > 0`).
    {
        let irq_line = log1
            .lines()
            .find(|l| l.starts_with("ASYNC_DMA_IRQ OK "))
            .unwrap_or_else(|| panic!("missing ASYNC_DMA_IRQ OK line!\nSerial log:\n{log1}"));
        let parse_kv = |key: &str| -> u64 {
            irq_line
                .split_whitespace()
                .find_map(|tok| tok.strip_prefix(key))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("malformed {key} in {irq_line:?}"))
        };
        let blk_irqs = parse_kv("blk_irqs=");
        let net_irqs = parse_kv("net_irqs=");
        let ring_done = parse_kv("ring_done=");
        assert!(
            blk_irqs > 0 && net_irqs > 0 && ring_done > 0,
            "expected nonzero NVMe MSI-X blk_irqs ({blk_irqs}) and VirtIO-net MSI-X net_irqs ({net_irqs})!\nLine: {irq_line}"
        );
    }
    // Verify Medium #7: under continuous UDP flood, calibrated TSC epochs advanced cron (`runs=` >= 1)
    // and multi-character console commands + `sync` completed without starvation or dropped bytes.
    {
        let cron_ran = log1.lines().any(|l| {
            l.contains("every=1")
                && l.contains("cmd=\"status\"")
                && l.split_whitespace()
                    .find_map(|t| t.strip_prefix("runs="))
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
                    >= 1
        });
        assert!(
            cron_ran,
            "Medium #7 regression: cron job did not advance (`runs >= 1`) under continuous UDP packet flood!\nSerial log:\n{log1}"
        );
        assert!(
            log1.contains("sync: ok "),
            "Medium #7 / NVMe persistence regression: `sync` did not complete on NVMe under UDP flood!\nSerial log:\n{log1}"
        );
    }

    // Host audit of raw `nvme_only_state_test.img`: verify `AB_FORMAT_V3` (`CTTLAE03` + `CTTLAB01`)
    // and zero plaintext leakage on the NVMe namespace!
    let nvme_bytes_1 = std::fs::read(&nvme_disk).expect("read nvme_only_state_test.img after Boot #1");
    assert_eq!(
        &nvme_bytes_1[1149 * 512..1149 * 512 + 8],
        b"CTTLAB01",
        "NVMe-only Boot #1 did not write CTTLAB01 atomic commit sector at LBA 1149"
    );
    assert_eq!(nvme_bytes_1[1149 * 512 + 8], 0x02);
    assert_eq!(nvme_bytes_1[1149 * 512 + 9], 0x03);
    assert_eq!(
        &nvme_bytes_1[1040 * 512..1040 * 512 + 8],
        b"CTTLAE03",
        "NVMe-only Boot #1 did not write AEAD-encrypted CTTLAE03 primary slot at LBA 1040"
    );
    assert!(
        !nvme_bytes_1[1040 * 512..1149 * 512]
            .windows(b"nvme-persisted".len())
            .any(|w| w == b"nvme-persisted"),
        "raw NVMe disk leaked plaintext SQL value!"
    );

    // Boot #2 on the SAME `nvme_only_state_test.img` (still zero AHCI!):
    // Verify `CONTINUITY resume OK`, `SHELL resume OK`, VFS + SQL state survival, AND
    // lock-free emergency NVMe crash dump (`__selftest_ud2_fault` -> `CTTLPENC` at LBA 1536).
    let mut q2 = spawn_nvme_only_qemu(false);
    let mut out2 = q2.stdout.take().expect("q2 stdout");
    let mut in2 = q2.stdin.take().expect("q2 stdin");
    let buf2 = Arc::new(Mutex::new(String::new()));
    let buf2_bg = Arc::clone(&buf2);
    let r2 = std::thread::spawn(move || {
        let mut chunk = [0u8; 512];
        while let Ok(n) = out2.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if let Ok(mut g) = buf2_bg.lock() {
                g.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        }
    });

    let deadline2 = Instant::now() + Duration::from_secs(55);
    let mut sent2 = false;
    let mut boot2_done = false;
    while Instant::now() < deadline2 {
        std::thread::sleep(Duration::from_millis(120));
        let snap = buf2.lock().map(|g| g.clone()).unwrap_or_default();
        if !sent2 && snap.contains("cuttle> ") {
            std::thread::sleep(Duration::from_millis(60));
            for cmd in [
                "cat /var/nvme.ok",
                "sql SELECT id, v FROM nv",
                "__selftest_ud2_fault",
            ] {
                send_console_line(&mut in2, &buf2, cmd);
            }
            sent2 = true;
        }
        if sent2
            && snap.contains("CUTTLE-TE PANIC: CPU FAULT: vec=6")
            && snap.contains("CRASH_DUMP emergency slot=1 lba=1536..1568")
        {
            boot2_done = true;
            break;
        }
    }

    drop(in2);
    let _ = q2.kill();
    let _ = q2.wait();
    let _ = r2.join();
    let log2 = buf2.lock().map(|g| g.clone()).unwrap_or_default();
    let nvme_bytes_2 = std::fs::read(&nvme_disk).expect("read nvme_only_state_test.img after Boot #2");

    let _ = std::fs::remove_file(&nvme_disk);
    let _ = std::fs::remove_file(&bios);

    assert!(
        boot2_done,
        "NVMe-only Boot #2 did not complete verification + emergency crash dump within 45s!\nSerial log:\n{log2}"
    );
    assert!(
        log2.contains("AHCI_HW skipped (no AHCI HBA attached)")
            && log2.contains("CONTINUITY resume OK")
            && log2.contains("SHELL resume OK"),
        "NVMe-only Boot #2 did not resume sealed state cleanly without AHCI!\nSerial log:\n{log2}"
    );
    assert!(
        log2.contains("nvme-durable-v1"),
        "NVMe-only Boot #2 lost /var/nvme.ok across reboot!\nSerial log:\n{log2}"
    );
    assert!(
        log2.contains("7|nvme-persisted"),
        "NVMe-only Boot #2 lost SQL row (7, 'nvme-persisted') across reboot!\nSerial log:\n{log2}"
    );
    assert_eq!(
        &nvme_bytes_2[1536 * 512..1536 * 512 + 8],
        b"CTTLPENC",
        "NVMe-only emergency crash dump did not persist encrypted CTTLPENC header at LBA 1536"
    );
    eprintln!(
        "smoke[nvme+flood]: AHCI-less NVMe persistence, MSI-X blk+net IRQs, emergency NVMe crash dump, and Medium #5/#7 UDP flood resilience PASSED"
    );
}

#[test]
#[ignore = "requires nightly rust-src + factory_builder_pkg + qemu-system-x86_64"]
fn enterprise_paged_store_4mib_sql_and_vfs_scale_persists_across_qemu_reboot() {
    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    let Some(qemu) = find_qemu() else {
        panic!("qemu-system-x86_64 not found");
    };
    let root = workspace_root();
    let images_dir = root.join("target").join("cuttle_images");
    std::fs::create_dir_all(&images_dir).expect("create images_dir");

    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = factory_builder::locate_pkg_crate().expect("locate_pkg_crate");
    let elf = factory_builder::build_kernel(&kernel_crate).expect("build_kernel");
    let bios = images_dir.join("qemu_paged_4mib_bios.img");
    factory_builder::package_kernel_via_pkg(&pkg_crate, &elf, &bios, None)
        .expect("package_kernel_via_pkg for 4 MiB paged store test");

    // 4 MiB (8192-sector) AHCI disk activates `PagedBlockStore` (`LBA 2048..`) automatically!
    let ahci_disk = images_dir.join("paged_4mib_ahci_test.img");
    std::fs::write(&ahci_disk, vec![0u8; 4 * 1024 * 1024]).expect("init 4 MiB paged_4mib_ahci_test.img");
    let virtio_disk = images_dir.join("paged_4mib_virtio_test.img");
    std::fs::write(&virtio_disk, vec![0u8; 1024 * 1024]).expect("init 1 MiB paged_4mib_virtio_test.img");
    let nvme_disk = images_dir.join("paged_4mib_nvme_test.img");
    std::fs::write(&nvme_disk, vec![0u8; 1024 * 1024]).expect("init 1 MiB paged_4mib_nvme_test.img");

    let device_key_path = root.join(factory_builder::DEVICE_SECRET_KEY_FILENAME);
    factory_builder::ensure_device_secret_key(&device_key_path)
        .expect("provision 32-byte CSPRNG device_secret_key.bin");

    let spawn_paged_qemu = || -> std::process::Child {
        Command::new(&qemu)
            .args(smoke_accel_args())
            .arg("-cpu")
            .arg(PINNED_QEMU_CPU_MODEL)
            .arg("-smp")
            .arg("4")
            .arg("-fw_cfg")
            .arg(format!(
                "name={},file={}",
                factory_builder::FW_CFG_DEVICE_KEY_NAME,
                device_key_path.display()
            ))
            .arg("-drive")
            .arg(format!("format=raw,file={},if=ide", bios.display()))
            .arg("-drive")
            .arg(format!("if=none,id=vd0,format=raw,file={}", virtio_disk.display()))
            .arg("-device")
            .arg("virtio-blk-pci,drive=vd0,disable-legacy=off,disable-modern=on")
            .arg("-netdev")
            .arg("hubport,id=n0,hubid=1")
            .arg("-device")
            .arg("virtio-net-pci,netdev=n0,disable-legacy=off,disable-modern=on")
            .arg("-netdev")
            .arg("hubport,id=n1,hubid=1")
            .arg("-device")
            .arg("virtio-net-pci,netdev=n1,disable-legacy=off,disable-modern=on")
            .arg("-drive")
            .arg(format!("if=none,id=ahd0,format=raw,file={}", ahci_disk.display()))
            .arg("-device")
            .arg("ahci,id=ahci0")
            .arg("-device")
            .arg("ide-hd,drive=ahd0,bus=ahci0.0")
            .arg("-drive")
            .arg(format!("if=none,id=nvme0,format=raw,file={}", nvme_disk.display()))
            .arg("-device")
            .arg("nvme,drive=nvme0,serial=CUTTLE-NVME-HW")
            .arg("-serial")
            .arg("stdio")
            .arg("-display")
            .arg("none")
            .arg("-no-reboot")
            .arg("-m")
            .arg("256M")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn 4 MiB paged-store QEMU")
    };

    let send_fast_line = |stdin: &mut std::process::ChildStdin,
                          log_buf: &Arc<Mutex<String>>,
                          line: &str| {
        assert!(
            line.len() < 256,
            "interactive console command exceeds SHELL_LINE_MAX (256): len={}",
            line.len()
        );
        let prompts_before = log_buf
            .lock()
            .map(|g| g.matches("cuttle> ").count())
            .unwrap_or(0);
        let payload = format!("{line}\n");
        for chunk in payload.as_bytes().chunks(10) {
            let _ = stdin.write_all(chunk);
            let _ = stdin.flush();
            std::thread::sleep(Duration::from_millis(6));
        }
        let is_terminal = matches!(line, "halt" | "reboot" | "poweroff");
        if !is_terminal {
            let cmd_wait = Instant::now() + Duration::from_secs(15);
            while Instant::now() < cmd_wait {
                let cur = log_buf
                    .lock()
                    .map(|g| g.matches("cuttle> ").count())
                    .unwrap_or(0);
                if cur > prompts_before {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        } else {
            std::thread::sleep(Duration::from_millis(250));
        }
    };

    // Boot #1 on 4 MiB AHCI disk:
    // - Exceed legacy 4-table cap (6 tables total: kv, audit, e, t3, t4, t5)
    // - Exceed legacy 64-row cap by >16x (1,060 rows in `e` + B+Tree INT index)
    // - Exceed legacy 24-inode cap (`5` boot/system + `30` user files = `35/96` inodes) using `write`, `append`, and `cp`
    let mut q1 = spawn_paged_qemu();
    let mut out1 = q1.stdout.take().expect("q1 stdout");
    let mut in1 = q1.stdin.take().expect("q1 stdin");
    let buf1 = Arc::new(Mutex::new(String::new()));
    let buf1_bg = Arc::clone(&buf1);
    let r1 = std::thread::spawn(move || {
        let mut chunk = [0u8; 512];
        while let Ok(n) = out1.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if let Ok(mut g) = buf1_bg.lock() {
                g.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        }
    });

    let deadline1 = Instant::now() + Duration::from_secs(120);
    let mut sent1 = false;
    let mut boot1_done = false;
    while Instant::now() < deadline1 {
        std::thread::sleep(Duration::from_millis(100));
        let snap = buf1.lock().map(|g| g.clone()).unwrap_or_default();
        if !sent1 && snap.contains("cuttle> ") {
            std::thread::sleep(Duration::from_millis(50));
            send_fast_line(&mut in1, &buf1, "df");
            send_fast_line(&mut in1, &buf1, "sql CREATE TABLE e (id INT, v TEXT)");
            send_fast_line(&mut in1, &buf1, "sql CREATE INDEX idx_e ON e (id)");
            send_fast_line(&mut in1, &buf1, "sql CREATE TABLE t3 (k INT)");
            send_fast_line(&mut in1, &buf1, "sql CREATE TABLE t4 (k INT)");
            send_fast_line(&mut in1, &buf1, "sql CREATE TABLE t5 (k INT)");
            send_fast_line(&mut in1, &buf1, "sql INSERT INTO t5 VALUES (99)");

            // Insert 1,060 rows via 53 atomic multi-tuple INSERT batches of 20 tuples each (`<= 245` bytes/line).
            for batch in 0..53usize {
                let base = batch * 20;
                let mut cmd = String::from("sql INSERT INTO e VALUES ");
                for off in 0..20usize {
                    let id = base + off;
                    if off > 0 {
                        cmd.push(',');
                    }
                    cmd.push_str(&format!("({id},'x')"));
                }
                send_fast_line(&mut in1, &buf1, &cmd);
            }
            send_fast_line(
                &mut in1,
                &buf1,
                "sql UPDATE e SET v = 'tail-1059' WHERE id = 1059",
            );

            // Create 30 additional user files (`f00..f28` + `copied.txt`; total user files = 31 including `/var/boot.ok`, total inodes = 35/96).
            for f in 0..29usize {
                send_fast_line(
                    &mut in1,
                    &buf1,
                    &format!("write /var/f{f:02}.txt vfs-val-{f:02}"),
                );
            }
            send_fast_line(&mut in1, &buf1, "append /var/f28.txt appended-line");
            send_fast_line(&mut in1, &buf1, "cp /var/f28.txt /var/copied.txt");
            send_fast_line(&mut in1, &buf1, "sql SELECT COUNT(*) FROM e");
            send_fast_line(&mut in1, &buf1, "df");
            send_fast_line(&mut in1, &buf1, "sync");
            send_fast_line(&mut in1, &buf1, "halt");
            sent1 = true;
        }
        if sent1 && snap.contains("system halting...") {
            boot1_done = true;
            break;
        }
    }

    drop(in1);
    let _ = q1.kill();
    let _ = q1.wait();
    let _ = r1.join();
    let log1 = buf1
        .lock()
        .map(|g| g.replace("\r\n", "\n"))
        .unwrap_or_default();

    assert!(
        boot1_done,
        "4 MiB paged-store Boot #1 did not complete within 120s!\nSerial log tail:\n{}",
        &log1[log1.len().saturating_sub(2000)..]
    );
    assert!(
        log1.contains("AHCI_HW identify OK sectors=8192")
            && log1.contains("fs: magic=CTTLPGS1 inodes=37/96 ")
            && log1.contains("count\n1060"),
        "4 MiB Boot #1 did not reach 8192 sectors, 37/96 inodes, and 1060 SQL rows!\nSerial log tail:\n{}",
        &log1[log1.len().saturating_sub(2000)..]
    );

    // Host inspection of raw 4 MiB AHCI disk: verify `CTTLPGS1` superblock at LBA 2048 or 2049
    // and zero plaintext leakage of `'tail-1059'` or `'appended-line'` in the encrypted page pool (`LBA 2080..`).
    let ahci_bytes_1 = std::fs::read(&ahci_disk).expect("read 4 MiB ahci_disk after Boot #1");
    let sb_a_ok = &ahci_bytes_1[2048 * 512..2048 * 512 + 8] == b"CTTLPGS1";
    let sb_b_ok = &ahci_bytes_1[2049 * 512..2049 * 512 + 8] == b"CTTLPGS1";
    assert!(
        sb_a_ok || sb_b_ok,
        "4 MiB AHCI disk missing CTTLPGS1 superblock at LBA 2048/2049"
    );
    for secret in [&b"tail-1059"[..], &b"appended-line"[..]] {
        assert!(
            !ahci_bytes_1[2080 * 512..]
                .windows(secret.len())
                .any(|w| w == secret),
            "raw 4 MiB AHCI page pool leaked plaintext {:?}",
            core::str::from_utf8(secret)
        );
    }

    // Boot #2 on the SAME 4 MiB AHCI disk: verify 100% persistence across physical VM reboot!
    let mut q2 = spawn_paged_qemu();
    let mut out2 = q2.stdout.take().expect("q2 stdout");
    let mut in2 = q2.stdin.take().expect("q2 stdin");
    let buf2 = Arc::new(Mutex::new(String::new()));
    let buf2_bg = Arc::clone(&buf2);
    let r2 = std::thread::spawn(move || {
        let mut chunk = [0u8; 512];
        while let Ok(n) = out2.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if let Ok(mut g) = buf2_bg.lock() {
                g.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        }
    });

    let deadline2 = Instant::now() + Duration::from_secs(60);
    let mut sent2 = false;
    let mut boot2_done = false;
    while Instant::now() < deadline2 {
        std::thread::sleep(Duration::from_millis(100));
        let snap = buf2.lock().map(|g| g.clone()).unwrap_or_default();
        if !sent2 && snap.contains("cuttle> ") {
            std::thread::sleep(Duration::from_millis(50));
            for cmd in [
                "df",
                "sql SELECT COUNT(*) FROM e",
                "sql SELECT v FROM e WHERE id >= 1059",
                "sql SELECT k FROM t5",
                "cat /var/copied.txt",
                "halt",
            ] {
                send_fast_line(&mut in2, &buf2, cmd);
            }
            sent2 = true;
        }
        if sent2 && snap.contains("system halting...") {
            boot2_done = true;
            break;
        }
    }

    drop(in2);
    let _ = q2.kill();
    let _ = q2.wait();
    let _ = r2.join();
    let log2 = buf2
        .lock()
        .map(|g| g.replace("\r\n", "\n"))
        .unwrap_or_default();

    for f in [&ahci_disk, &virtio_disk, &nvme_disk, &bios] {
        let _ = std::fs::remove_file(f);
    }

    assert!(
        boot2_done,
        "4 MiB paged-store Boot #2 did not complete within 60s!\nSerial log:\n{log2}"
    );
    assert!(
        log2.contains("CONTINUITY resume OK") && log2.contains("SHELL resume OK"),
        "4 MiB Boot #2 did not resume sealed paged state cleanly!\nSerial log:\n{log2}"
    );
    assert!(
        log2.contains("fs: magic=CTTLPGS1 inodes=35/96 pool_bytes=812/262144 tx_lsn=92")
            && log2.contains("count\n1060")
            && log2.contains("tail-1059")
            && log2.contains("99")
            && log2.contains("vfs-val-28\nappended-line"),
        "4 MiB Boot #2 did not preserve 1060 SQL rows, 6 tables, and 31 user VFS files (35/96 inodes) across reboot!\nSerial log:\n{log2}"
    );
    eprintln!(
        "smoke[paged_4mib]: 4 MiB PagedBlockStore (6 SQL tables, 1060 rows, B+Tree range query, 37/96 VFS inodes, append+cp) persisted across QEMU reboot PASSED"
    );
}

fn find_ovmf_firmware(qemu_bin: &Path) -> Option<(PathBuf, Option<PathBuf>)> {
    let mut dirs = Vec::new();
    if let Some(parent) = qemu_bin.parent() {
        dirs.push(parent.join("share"));
        if let Some(grand) = parent.parent() {
            dirs.push(grand.join("share"));
            dirs.push(grand.join("share").join("qemu"));
        }
    }
    for d in [
        "C:/Program Files/qemu/share",
        "/usr/share/OVMF",
        "/usr/share/edk2/ovmf",
        "/usr/share/qemu",
        "/usr/local/share/qemu",
    ] {
        dirs.push(PathBuf::from(d));
    }
    for dir in dirs {
        for (code_name, vars_name) in [
            ("edk2-x86_64-code.fd", "edk2-i386-vars.fd"),
            ("OVMF_CODE_4M.fd", "OVMF_VARS_4M.fd"),
            ("OVMF_CODE.fd", "OVMF_VARS.fd"),
        ] {
            let code_p = dir.join(code_name);
            if code_p.is_file() {
                let vars_p = dir.join(vars_name);
                return Some((code_p, vars_p.is_file().then_some(vars_p)));
            }
        }
    }
    None
}

#[test]
#[ignore]
fn boots_uefi_ovmf_under_qemu_and_emits_banners() {
    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = workspace_root();
    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = root.join("factory_builder_pkg");
    let require_qemu = std::env::var("CUTTLE_REQUIRE_QEMU").as_deref() == Ok("1");

    if !kernel_crate.join("Cargo.toml").exists() || !pkg_crate.join("Cargo.toml").exists() {
        if require_qemu {
            panic!("CUTTLE_REQUIRE_QEMU=1: kernel or pkg crate missing for UEFI smoke test");
        }
        eprintln!("SKIP[uefi]: out-of-workspace kernel or packager crate missing");
        return;
    }
    let Some(qemu) = find_qemu() else {
        if require_qemu {
            panic!("CUTTLE_REQUIRE_QEMU=1: qemu-system-x86_64 not found");
        }
        eprintln!("SKIP[uefi]: qemu-system-x86_64 not found");
        return;
    };
    let Some((ovmf_code, ovmf_vars_tpl)) = find_ovmf_firmware(&qemu) else {
        if require_qemu {
            panic!("CUTTLE_REQUIRE_QEMU=1: OVMF / edk2-x86_64-code.fd UEFI firmware not found");
        }
        eprintln!("SKIP[uefi]: OVMF / edk2-x86_64-code.fd UEFI firmware not found");
        return;
    };

    let bk = Command::new(factory_builder_bin())
        .arg("build-kernel")
        .arg("--kernel-crate")
        .arg(&kernel_crate)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .expect("spawn factory_builder build-kernel for UEFI");
    assert!(
        bk.status.success(),
        "UEFI smoke: build-kernel failed (exit={:?})",
        bk.status.code()
    );
    let elf = PathBuf::from(
        String::from_utf8_lossy(&bk.stdout)
            .lines()
            .next()
            .expect("stdout from build-kernel")
            .trim(),
    );

    let images_dir = root.join("target").join("cuttle_images");
    std::fs::create_dir_all(&images_dir).ok();
    let bios_out = images_dir.join("qemu_smoke_uefi_companion_bios.img");
    let uefi_img = images_dir.join("qemu_smoke_uefi.img");
    let pkg_out = Command::new(factory_builder_bin())
        .arg("--candidate")
        .arg(&elf)
        .arg("--out")
        .arg(&bios_out)
        .arg("--uefi")
        .arg(&uefi_img)
        .output()
        .expect("spawn factory_builder --uefi package");
    assert!(
        pkg_out.status.success(),
        "UEFI smoke: packaging `--uefi` failed:\n{}",
        String::from_utf8_lossy(&pkg_out.stderr)
    );
    let pkg_stdout = String::from_utf8_lossy(&pkg_out.stdout);
    assert!(
        pkg_stdout.lines().any(|l| l.starts_with("uefi ")),
        "factory_builder stdout missing 'uefi ' image digest line: {pkg_stdout}"
    );
    let uefi_len = std::fs::metadata(&uefi_img).expect("stat uefi.img").len();
    assert!(
        uefi_len > 1024 * 1024,
        "UEFI GPT/FAT32 disk image suspiciously small: {uefi_len} bytes"
    );

    let uefi_vars = images_dir.join("qemu_smoke_uefi_vars.fd");
    if let Some(ref tpl) = ovmf_vars_tpl {
        std::fs::copy(tpl, &uefi_vars).expect("copy OVMF NVRAM template");
    }

    let virtio_disk = images_dir.join("uefi_virtio_hw.img");
    let ahci_disk = images_dir.join("uefi_ahci_hw.img");
    let nvme_disk = images_dir.join("uefi_nvme_hw.img");
    std::fs::write(&virtio_disk, vec![0u8; 1024 * 1024]).expect("create uefi_virtio_hw.img");
    std::fs::write(&ahci_disk, vec![0u8; 4 * 1024 * 1024]).expect("create 4 MiB uefi_ahci_hw.img");
    std::fs::write(&nvme_disk, vec![0u8; 1024 * 1024]).expect("create uefi_nvme_hw.img");

    let device_key_path = root.join(factory_builder::DEVICE_SECRET_KEY_FILENAME);
    factory_builder::ensure_device_secret_key(&device_key_path)
        .expect("provision 32-byte CSPRNG device_secret_key.bin");

    let boot_uefi_once = |serial_log: &Path, done: &dyn Fn(&str) -> bool| -> (String, bool) {
        let _ = std::fs::remove_file(serial_log);
        let mut cmd = Command::new(&qemu);
        cmd.args(smoke_accel_args())
            .arg("-cpu")
            .arg(PINNED_QEMU_CPU_MODEL)
            .arg("-smp")
            .arg("4")
            .arg("-drive")
            .arg(format!(
                "if=pflash,format=raw,unit=0,readonly=on,file={}",
                ovmf_code.display()
            ));
        if ovmf_vars_tpl.is_some() {
            cmd.arg("-drive").arg(format!(
                "if=pflash,format=raw,unit=1,file={}",
                uefi_vars.display()
            ));
        }
        let mut qproc = cmd
            .arg("-fw_cfg")
            .arg(format!(
                "name={},file={}",
                factory_builder::FW_CFG_DEVICE_KEY_NAME,
                device_key_path.display()
            ))
            .arg("-drive")
            .arg(format!("format=raw,file={},if=ide", uefi_img.display()))
            .arg("-drive")
            .arg(format!(
                "if=none,id=vd0,format=raw,file={}",
                virtio_disk.display()
            ))
            .arg("-device")
            .arg("virtio-blk-pci,drive=vd0,disable-legacy=off,disable-modern=on")
            .arg("-netdev")
            .arg("hubport,id=n0,hubid=1")
            .arg("-device")
            .arg("virtio-net-pci,netdev=n0,disable-legacy=off,disable-modern=on")
            .arg("-netdev")
            .arg("hubport,id=n1,hubid=1")
            .arg("-device")
            .arg("virtio-net-pci,netdev=n1,disable-legacy=off,disable-modern=on")
            .arg("-drive")
            .arg(format!(
                "if=none,id=ahd0,format=raw,file={}",
                ahci_disk.display()
            ))
            .arg("-device")
            .arg("ahci,id=ahci0")
            .arg("-device")
            .arg("ide-hd,drive=ahd0,bus=ahci0.0")
            .arg("-netdev")
            .arg("hubport,id=e0,hubid=2")
            .arg("-device")
            .arg("e1000,netdev=e0")
            .arg("-netdev")
            .arg("hubport,id=e1,hubid=2")
            .arg("-device")
            .arg("e1000,netdev=e1")
            .arg("-drive")
            .arg(format!(
                "if=none,id=nvme0,format=raw,file={}",
                nvme_disk.display()
            ))
            .arg("-device")
            .arg("nvme,drive=nvme0,serial=CUTTLE-NVME-HW")
            .arg("-serial")
            .arg(format!("file:{}", serial_log.display()))
            .arg("-display")
            .arg("none")
            .arg("-no-reboot")
            .arg("-m")
            .arg("256M")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn UEFI QEMU");

        let deadline = Instant::now() + Duration::from_secs(90);
        let mut reached = false;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(250));
            if let Ok(s) = std::fs::read_to_string(serial_log) {
                if done(&s) {
                    reached = true;
                    break;
                }
            }
        }
        let _ = qproc.kill();
        let _ = qproc.wait();
        (std::fs::read_to_string(serial_log).unwrap_or_default(), reached)
    };

    eprintln!(
        "smoke[uefi]: booting UEFI image under OVMF ({})...",
        ovmf_code.display()
    );
    let uefi_expected_banners: Vec<&str> = REQUIRED_BANNERS
        .iter()
        .map(|&b| {
            if b == "AHCI_HW identify OK sectors=2048" {
                "AHCI_HW identify OK sectors=8192"
            } else {
                b
            }
        })
        .collect();
    let log1_path = images_dir.join("qemu_smoke_uefi_boot1.log");
    let (log1, halted1) = boot_uefi_once(&log1_path, &|s| s.contains("CUTTLE-TE HALT"));
    let missing: Vec<&&str> = uefi_expected_banners
        .iter()
        .filter(|b| !log1.contains(**b))
        .collect();
    if !halted1 || !missing.is_empty() {
        panic!(
            "UEFI OVMF Boot #1 missing required banners (halted={}): {:?}\nSerial log:\n{}",
            halted1, missing, log1
        );
    }
    assert!(
        log1.contains("UEFI bootloader started"),
        "UEFI OVMF Boot #1 must boot via OVMF UEFI BOOTX64.EFI:\n{}",
        log1
    );
    let mut cursor = 0usize;
    for b in &uefi_expected_banners {
        match log1[cursor..].find(b) {
            Some(rel) => cursor += rel + b.len(),
            None => panic!(
                "UEFI OVMF Boot #1 banner {:?} out-of-order after offset {}:\n{}",
                b, cursor, log1
            ),
        }
    }
    assert!(
        log1.contains("CONTINUITY genesis") && !log1.contains("SHELL resume REJECTED"),
        "UEFI OVMF Boot #1 expected clean CONTINUITY genesis:\n{}",
        log1
    );

    let log2_path = images_dir.join("qemu_smoke_uefi_boot2.log");
    let (log2, ok2) = boot_uefi_once(&log2_path, &|s| s.contains("CUTTLE-TE HALT"));
    for f in [
        &bios_out,
        &uefi_img,
        &uefi_vars,
        &virtio_disk,
        &ahci_disk,
        &nvme_disk,
        &log1_path,
        &log2_path,
    ] {
        let _ = std::fs::remove_file(f);
    }
    assert!(
        ok2 && log2.contains("CONTINUITY resume OK") && log2.contains("SHELL resume OK"),
        "UEFI OVMF Boot #2 failed to resume sealed 4 MiB state cleanly!\nSerial log:\n{}",
        log2
    );
    eprintln!(
        "smoke[uefi]: UEFI (OVMF) GetMemoryMap + ACPI RSDP + GOP + 4x SMP + 4 MiB PagedBlockStore resume PASSED"
    );
}

fn find_swtpm_and_check_qemu_tpmdev(qemu: &Path) -> Option<PathBuf> {
    let help = Command::new(qemu).args(["-tpmdev", "help"]).output().ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&help.stdout),
        String::from_utf8_lossy(&help.stderr)
    );
    if !help.status.success() || !combined.contains("emulator") {
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for cand in ["swtpm", "swtpm.exe"] {
            let p = dir.join(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

#[test]
#[ignore = "requires nightly rust-src + factory_builder_pkg + qemu-system-x86_64 (+ swtpm/-tpmdev when supported by host QEMU)"]
fn swtpm_tis_rollback_and_reanchor_under_qemu_when_supported() {
    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(qemu) = find_qemu() else {
        panic!("qemu-system-x86_64 not found");
    };
    let Some(swtpm) = find_swtpm_and_check_qemu_tpmdev(&qemu) else {
        if std::env::var("CUTTLE_REQUIRE_SWTPM").ok().as_deref() == Some("1") {
            panic!(
                "smoke[swtpm]: CUTTLE_REQUIRE_SWTPM=1 is set, but QEMU binary {} lacks `-tpmdev emulator` or `swtpm` is not installed",
                qemu.display()
            );
        }
        eprintln!(
            "smoke[swtpm]: SKIPPED (unverified on this host: QEMU binary {} lacks `-tpmdev emulator` or `swtpm` is not installed)",
            qemu.display()
        );
        return;
    };

    let root = workspace_root();
    let images_dir = root.join("target").join("cuttle_images");
    std::fs::create_dir_all(&images_dir).expect("create images_dir");
    let bios = images_dir.join("qemu_swtpm_bios.img");
    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = factory_builder::locate_pkg_crate().expect("locate_pkg_crate");
    let elf = factory_builder::build_kernel(&kernel_crate).expect("build_kernel");
    factory_builder::package_kernel_via_pkg(&pkg_crate, &elf, &bios, None)
        .expect("package_kernel_via_pkg");

    let swtpm_dir = images_dir.join("swtpm_state");
    let _ = std::fs::remove_dir_all(&swtpm_dir);
    std::fs::create_dir_all(&swtpm_dir).expect("create swtpm_dir");
    let swtpm_sock = swtpm_dir.join("swtpm.sock");

    let ahci_disk = images_dir.join("ahci_swtpm_test.img");
    std::fs::write(&ahci_disk, vec![0u8; 4 * 1024 * 1024]).expect("init 4 MiB ahci_swtpm_test.img");
    let key_path = swtpm_dir.join("device_secret_key.bin");
    factory_builder::ensure_device_secret_key(&key_path).expect("ensure_device_secret_key");

    let boot_with_swtpm = |attach_tpm: bool, reanchor_tok: Option<&Path>| -> String {
        let mut swtpm_proc = if attach_tpm {
            let _ = std::fs::remove_file(&swtpm_sock);
            let child = Command::new(&swtpm)
                .args(["socket", "--tpm2", "--tpmstate"])
                .arg(format!("dir={}", swtpm_dir.display()))
                .arg("--ctrl")
                .arg(format!("type=unixio,path={}", swtpm_sock.display()))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn swtpm");
            let sock_deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < sock_deadline && !swtpm_sock.exists() {
                std::thread::sleep(Duration::from_millis(25));
            }
            Some(child)
        } else {
            None
        };

        let log_path = swtpm_dir.join("serial.log");
        let _ = std::fs::remove_file(&log_path);
        let mut cmd = Command::new(&qemu);
        cmd.args(["-cpu", "qemu64,+rdrand,+smap,+smep", "-smp", "4"])
            .arg("-fw_cfg")
            .arg(format!(
                "name={},file={}",
                factory_builder::FW_CFG_DEVICE_KEY_NAME,
                key_path.display()
            ))
            .arg("-drive")
            .arg(format!("format=raw,file={},if=ide", bios.display()))
            .arg("-drive")
            .arg(format!(
                "if=none,id=ahd0,format=raw,file={}",
                ahci_disk.display()
            ))
            .args(["-device", "ahci,id=ahci0", "-device", "ide-hd,drive=ahd0,bus=ahci0.0"])
            .arg("-serial")
            .arg(format!("file:{}", log_path.display()))
            .args(["-display", "none", "-no-reboot", "-m", "256M"]);
        if attach_tpm {
            cmd.arg("-chardev")
                .arg(format!("socket,id=chrtpm,path={}", swtpm_sock.display()))
                .args(["-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-tis,tpmdev=tpm0"]);
        }
        if let Some(tok) = reanchor_tok {
            cmd.arg("-fw_cfg").arg(format!(
                "name={},file={}",
                factory_builder::FW_CFG_TPM_REANCHOR_NAME,
                tok.display()
            ));
        }
        let mut qproc = cmd.spawn().expect("spawn qemu with swtpm");
        let deadline = Instant::now() + Duration::from_secs(45);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(120));
            let s = std::fs::read_to_string(&log_path).unwrap_or_default();
            if s.contains("CUTTLE-TE HALT") || s.contains("CUTTLE-TE PANIC") {
                break;
            }
            if qproc.try_wait().ok().flatten().is_some() {
                break;
            }
        }
        let _ = qproc.kill();
        let _ = qproc.wait();
        if let Some(mut sp) = swtpm_proc.take() {
            let _ = sp.kill();
            let _ = sp.wait();
        }
        std::fs::read_to_string(&log_path).unwrap_or_default()
    };

    let read_commit_tpm_ctr = |img: &[u8]| -> u64 {
        let p_off = 1149 * 512;
        let m_off = 1150 * 512;
        assert_eq!(
            &img[p_off..p_off + 512],
            &img[m_off..m_off + 512],
            "primary (LBA 1149) and mirror (LBA 1150) commit sectors must match"
        );
        assert!(
            img[p_off + 10] >= 1,
            "commit sector must carry hardware TPM anchor flag"
        );
        u64::from_le_bytes(img[p_off + 220..p_off + 228].try_into().unwrap())
    };

    // Boot #1 (commits during boot -> c1 >= 1), snapshot!
    let log1 = boot_with_swtpm(true, None);
    assert!(log1.contains("CUTTLE-TE HALT"), "swtpm boot #1 failed:\n{log1}");
    let snap1 = std::fs::read(&ahci_disk).unwrap();
    let ctr1 = read_commit_tpm_ctr(&snap1);

    // Boot #2 advances TPM NV counter (`ctr2 > ctr1`); snapshot `snap2` to prove zero-slack 1-commit-old refusal!
    let log2 = boot_with_swtpm(true, None);
    assert!(log2.contains("CUTTLE-TE HALT") && log2.contains("SHELL resume OK"), "swtpm boot #2 failed:\n{log2}");
    let snap2 = std::fs::read(&ahci_disk).unwrap();
    let ctr2 = read_commit_tpm_ctr(&snap2);
    assert!(ctr2 > ctr1, "expected ctr2 ({ctr2}) > ctr1 ({ctr1})");

    // Boot #3 advances TPM NV counter (`ctr3 > ctr2`):
    let log3 = boot_with_swtpm(true, None);
    assert!(log3.contains("CUTTLE-TE HALT") && log3.contains("SHELL resume OK"), "swtpm boot #3 failed:\n{log3}");
    let snap3 = std::fs::read(&ahci_disk).unwrap();
    let ctr3 = read_commit_tpm_ctr(&snap3);
    assert!(ctr3 > ctr2, "expected ctr3 ({ctr3}) > ctr2 ({ctr2})");

    // Missing TPM on anchored disk MUST fail closed:
    let log_no_tpm = boot_with_swtpm(false, None);
    assert!(
        log_no_tpm.contains("STORAGE FAULT: TPM-anchored disk requires TPM 2.0 at 0xFED40000"),
        "anchored disk booted without TPM!\n{log_no_tpm}"
    );

    // Claude High 1 zero-slack: replaying 1-commit-old `snap2` (as well as `snap1`) MUST fail closed immediately!
    std::fs::write(&ahci_disk, &snap2).unwrap();
    let log_rb2 = boot_with_swtpm(true, None);
    assert!(
        log_rb2.contains("STORAGE FAULT: whole-disk rollback detected"),
        "swtpm 1-commit-old snapshot (snap2) rollback was not immediately rejected!\n{log_rb2}"
    );
    std::fs::write(&ahci_disk, &snap1).unwrap();
    let log_rb1 = boot_with_swtpm(true, None);
    assert!(
        log_rb1.contains("STORAGE FAULT: whole-disk rollback detected"),
        "swtpm snapshot (snap1) rollback was not rejected!\n{log_rb1}"
    );

    // Claude Medium 4: corrupting ONLY primary commit sector (LBA 1149) on TPM node MUST self-heal from LBA 1150!
    let mut damaged_commit = snap3.clone();
    damaged_commit[1149 * 512 + 40] ^= 0xFF;
    std::fs::write(&ahci_disk, &damaged_commit).unwrap();
    let log_heal = boot_with_swtpm(true, None);
    assert!(
        log_heal.contains("CUTTLE-TE HALT") && log_heal.contains("SHELL resume OK"),
        "TPM node failed to self-heal corrupted primary commit sector from mirror:\n{log_heal}"
    );
    let snap_healed = std::fs::read(&ahci_disk).unwrap();
    let ctr_healed = read_commit_tpm_ctr(&snap_healed);
    assert!(ctr_healed > ctr3, "expected ctr_healed ({ctr_healed}) > ctr3 ({ctr3})");

    // Re-anchor phase: replace disk with fresh blank image while swtpm counter stays at `ctr_healed`:
    std::fs::write(&ahci_disk, vec![0u8; 4 * 1024 * 1024]).expect("wipe ahci_disk for re-anchor");
    // 1. Blank replacement disk without re-anchor token MUST fail closed:
    let log_wiped_no_tok = boot_with_swtpm(true, None);
    assert!(
        log_wiped_no_tok.contains("TPM 2.0 anti-rollback counter mismatch"),
        "blank replacement disk booted without re-anchor token!\n{log_wiped_no_tok}"
    );
    // 2. Wrong-counter re-anchor token MUST be rejected:
    let bad_tok_path = swtpm_dir.join("reanchor_bad.bin");
    factory_builder::mint_tpm_reanchor_token_file(&key_path, ctr_healed.saturating_sub(1), &bad_tok_path)
        .expect("mint wrong-counter re-anchor token");
    let log_bad_tok = boot_with_swtpm(true, Some(&bad_tok_path));
    assert!(
        log_bad_tok.contains("TPM re-anchor token rejected"),
        "wrong-counter re-anchor token was not rejected!\n{log_bad_tok}"
    );
    // 3. Valid operator re-anchor token for `ctr_healed` MUST re-anchor and boot cleanly:
    let good_tok_path = swtpm_dir.join("reanchor_good.bin");
    factory_builder::mint_tpm_reanchor_token_file(&key_path, ctr_healed, &good_tok_path)
        .expect("mint valid re-anchor token");
    let log_reanchor = boot_with_swtpm(true, Some(&good_tok_path));
    assert!(
        log_reanchor.contains("CUTTLE-TE HALT"),
        "valid operator TPM re-anchor boot failed:\n{log_reanchor}"
    );
    // 4. Subsequent normal boot without token MUST resume cleanly from the re-anchored disk:
    let log_post_reanchor = boot_with_swtpm(true, None);
    assert!(
        log_post_reanchor.contains("CUTTLE-TE HALT") && log_post_reanchor.contains("SHELL resume OK"),
        "post-reanchor normal boot failed:\n{log_post_reanchor}"
    );
}

#[test]
#[ignore = "requires nightly rust-src + factory_builder_pkg + qemu-system-x86_64"]
fn virtio_only_and_pinned_multi_disk_storage_selection_under_qemu() {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(qemu) = find_qemu() else {
        panic!("qemu-system-x86_64 not found");
    };
    let root = workspace_root();
    let images_dir = root.join("target").join("cuttle_images").join("storage_sel_test");
    let _ = std::fs::remove_dir_all(&images_dir);
    std::fs::create_dir_all(&images_dir).expect("create storage_sel_test dir");

    let bios = images_dir.join("bios.img");
    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = factory_builder::locate_pkg_crate().expect("locate_pkg_crate");
    let elf = factory_builder::build_kernel(&kernel_crate).expect("build_kernel");
    factory_builder::package_kernel_via_pkg(&pkg_crate, &elf, &bios, None)
        .expect("package_kernel_via_pkg");

    let key_path = images_dir.join("device_secret_key.bin");
    factory_builder::ensure_device_secret_key(&key_path).expect("ensure_device_secret_key");

    let virtio_disk = images_dir.join("virtio.img");
    let ahci_disk = images_dir.join("ahci.img");
    let nvme_disk = images_dir.join("nvme.img");
    let disk_bytes_len = 4 * 1024 * 1024usize; // 4 MiB = 8192 sectors

    let run_guest = |ahci: Option<&Path>,
                     nvme: Option<&Path>,
                     nvme_meta8: bool,
                     virtio: Option<&Path>,
                     pin: Option<&[u8]>,
                     commands: &[&str],
                     done: &dyn Fn(&str) -> bool|
     -> (String, bool) {
        let pin_path = images_dir.join("backend_pin.txt");
        let mut cmd = Command::new(&qemu);
        cmd.args(smoke_accel_args())
            .arg("-cpu")
            .arg(PINNED_QEMU_CPU_MODEL)
            .args(["-smp", "4"])
            .arg("-fw_cfg")
            .arg(format!(
                "name={},file={}",
                factory_builder::FW_CFG_DEVICE_KEY_NAME,
                key_path.display()
            ));
        if let Some(pin_raw) = pin {
            std::fs::write(&pin_path, pin_raw).expect("write backend_pin.txt");
            cmd.arg("-fw_cfg").arg(format!(
                "name=opt/cuttle_storage_backend,file={}",
                pin_path.display()
            ));
        }
        cmd.arg("-drive")
            .arg(format!("format=raw,file={},if=ide", bios.display()))
            .args(["-netdev", "hubport,id=n0,hubid=1"])
            .args([
                "-device",
                "virtio-net-pci,netdev=n0,disable-legacy=off,disable-modern=on",
            ])
            .args(["-netdev", "hubport,id=n1,hubid=1"])
            .args([
                "-device",
                "virtio-net-pci,netdev=n1,disable-legacy=off,disable-modern=on",
            ])
            .args(["-netdev", "hubport,id=e0,hubid=2"])
            .args(["-device", "e1000,netdev=e0"])
            .args(["-netdev", "hubport,id=e1,hubid=2"])
            .args(["-device", "e1000,netdev=e1"]);
        if let Some(v) = virtio {
            cmd.arg("-drive")
                .arg(format!("if=none,id=vd0,format=raw,file={}", v.display()))
                .args([
                    "-device",
                    "virtio-blk-pci,drive=vd0,disable-legacy=off,disable-modern=on",
                ]);
        }
        if let Some(a) = ahci {
            cmd.arg("-drive")
                .arg(format!("if=none,id=ahd0,format=raw,file={}", a.display()))
                .args(["-device", "ahci,id=ahci0"])
                .args(["-device", "ide-hd,drive=ahd0,bus=ahci0.0"]);
        }
        if let Some(n) = nvme {
            cmd.arg("-drive")
                .arg(format!("if=none,id=nvme0,format=raw,file={}", n.display()));
            if nvme_meta8 {
                cmd.args([
                    "-device",
                    "nvme,id=nvme_ctl,serial=CUTTLE-NVME-HW",
                    "-device",
                    "nvme-ns,drive=nvme0,bus=nvme_ctl,nsid=1,logical_block_size=512,ms=8",
                ]);
            } else {
                cmd.args(["-device", "nvme,drive=nvme0,serial=CUTTLE-NVME-HW"]);
            }
        }
        let mut qproc = cmd
            .args(["-serial", "stdio", "-display", "none", "-no-reboot", "-m", "256M"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn storage-selection qemu");

        let mut stdout = qproc.stdout.take().expect("qemu stdout");
        let mut stdin = qproc.stdin.take().expect("qemu stdin");
        let buf = Arc::new(Mutex::new(String::new()));
        let buf_reader = Arc::clone(&buf);
        let reader_handle = std::thread::spawn(move || {
            let mut chunk = [0u8; 512];
            while let Ok(n) = stdout.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                let text = String::from_utf8_lossy(&chunk[..n]);
                if let Ok(mut g) = buf_reader.lock() {
                    g.push_str(&text);
                }
            }
        });

        let deadline = Instant::now() + Duration::from_secs(60);
        let mut commands_sent = commands.is_empty();
        let mut reached = false;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(120));
            let snapshot = buf.lock().map(|g| g.clone()).unwrap_or_default();
            if !commands_sent && snapshot.contains("cuttle> ") {
                std::thread::sleep(Duration::from_millis(60));
                for c in commands {
                    let prompts_before = buf
                        .lock()
                        .map(|g| g.matches("cuttle> ").count())
                        .unwrap_or(0);
                    let payload = format!("{c}\n");
                    for ch in payload.as_bytes().chunks(6) {
                        let _ = stdin.write_all(ch);
                        let _ = stdin.flush();
                        std::thread::sleep(Duration::from_millis(30));
                    }
                    let is_terminal = matches!(*c, "halt" | "reboot" | "poweroff");
                    if !is_terminal {
                        let cmd_wait = Instant::now() + Duration::from_secs(12);
                        while Instant::now() < cmd_wait {
                            let cur = buf
                                .lock()
                                .map(|g| g.matches("cuttle> ").count())
                                .unwrap_or(0);
                            if cur > prompts_before {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(35));
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
                commands_sent = true;
            }
            if commands_sent && done(&snapshot) {
                reached = true;
                break;
            }
            if snapshot.contains("CUTTLE-TE PANIC") && done(&snapshot) {
                reached = true;
                break;
            }
        }
        drop(stdin);
        let _ = qproc.kill();
        let _ = qproc.wait();
        let _ = reader_handle.join();
        let final_log = buf.lock().map(|g| g.clone()).unwrap_or_default();
        (final_log, reached)
    };

    // 1) VirtIO-only 2-boot persistence (no AHCI, no NVMe attached).
    std::fs::write(&virtio_disk, vec![0u8; disk_bytes_len]).expect("init virtio.img");
    let (v_log1, v_ok1) = run_guest(
        None,
        None,
        false,
        Some(&virtio_disk),
        None,
        &["write /var/virtio_only.txt persisted-on-virtio", "halt"],
        &|s| s.contains("system halting..."),
    );
    assert!(
        v_ok1
            && v_log1.contains("STORAGE_BACKEND OK kind=virtio sectors=8192")
            && v_log1.contains("wrote 20 bytes to /var/virtio_only.txt"),
        "VirtIO-only Boot #1 failed!\nSerial log:\n{v_log1}"
    );
    let (v_log2, v_ok2) = run_guest(
        None,
        None,
        false,
        Some(&virtio_disk),
        None,
        &["cat /var/virtio_only.txt", "halt"],
        &|s| s.contains("system halting..."),
    );
    assert!(
        v_ok2
            && v_log2.contains("STORAGE_BACKEND OK kind=virtio sectors=8192")
            && v_log2.contains("SHELL resume OK")
            && v_log2.contains("persisted-on-virtio"),
        "VirtIO-only Boot #2 failed to resume durable state!\nSerial log:\n{v_log2}"
    );

    // 2) 3-disk configuration pinned via `opt/cuttle_storage_backend=virtio`.
    std::fs::write(&ahci_disk, vec![0u8; disk_bytes_len]).expect("init ahci.img");
    std::fs::write(&nvme_disk, vec![0u8; disk_bytes_len]).expect("init nvme.img");
    let (p_log, p_ok) = run_guest(
        Some(&ahci_disk),
        Some(&nvme_disk),
        false,
        Some(&virtio_disk),
        Some(b"virtio\n"),
        &["cat /var/virtio_only.txt", "halt"],
        &|s| s.contains("system halting..."),
    );
    assert!(
        p_ok
            && p_log.contains("STORAGE_BACKEND OK kind=virtio sectors=8192")
            && p_log.contains("SHELL resume OK")
            && p_log.contains("persisted-on-virtio"),
        "Pinned VirtIO 3-disk boot failed!\nSerial log:\n{p_log}"
    );

    // 3) 3-disk `auto` mode with authenticated state on NVMe + blank AHCI + blank VirtIO
    //    MUST select NVMe and restore `nvme-auto-selected` instead of starting `Fresh` on AHCI!
    std::fs::write(&nvme_disk, vec![0u8; disk_bytes_len]).expect("reset nvme.img");
    let (n_seed_log, n_seed_ok) = run_guest(
        None,
        Some(&nvme_disk),
        false,
        None,
        Some(b"nvme\n"),
        &["write /var/nvme_auto.txt nvme-auto-selected", "halt"],
        &|s| s.contains("system halting..."),
    );
    assert!(
        n_seed_ok
            && n_seed_log.contains("STORAGE_BACKEND OK kind=nvme sectors=8192")
            && n_seed_log.contains("wrote 19 bytes to /var/nvme_auto.txt"),
        "NVMe seed boot failed!\nSerial log:\n{n_seed_log}"
    );
    std::fs::write(&ahci_disk, vec![0u8; disk_bytes_len]).expect("blank ahci.img");
    std::fs::write(&virtio_disk, vec![0u8; disk_bytes_len]).expect("blank virtio.img");
    let (auto_log, auto_ok) = run_guest(
        Some(&ahci_disk),
        Some(&nvme_disk),
        false,
        Some(&virtio_disk),
        None,
        &["cat /var/nvme_auto.txt", "halt"],
        &|s| s.contains("system halting..."),
    );
    assert!(
        auto_ok
            && auto_log.contains("STORAGE_BACKEND OK kind=nvme sectors=8192")
            && auto_log.contains("SHELL resume OK")
            && auto_log.contains("nvme-auto-selected"),
        "3-disk auto selection failed to choose authenticated NVMe over blank AHCI!\nSerial log:\n{auto_log}"
    );

    // 4) Mistyped `opt/cuttle_storage_backend=bogus` refuses with `STORAGE REFUSED:` + `STORAGE FAULT:`.
    let (bad_log, bad_ok) = run_guest(
        Some(&ahci_disk),
        Some(&nvme_disk),
        false,
        Some(&virtio_disk),
        Some(b"bogus\n"),
        &[],
        &|s| s.contains("STORAGE FAULT: state disk unusable at boot"),
    );
    assert!(
        bad_ok
            && bad_log.contains(
                "STORAGE REFUSED: opt/cuttle_storage_backend is not one of ahci, nvme, virtio, auto"
            )
            && bad_log.contains("STORAGE FAULT: state disk unusable at boot"),
        "Mistyped storage backend pin did not fail closed with STORAGE REFUSED + STORAGE FAULT!\nSerial log:\n{bad_log}"
    );

    // 5) Unsupported NVMe namespace format (non-zero per-block metadata `ms=8`) alongside blank
    //    AHCI under `auto` MUST refuse NVMe (`NVME_HW REFUSED: ...`) and fail closed
    //    (`STORAGE REFUSED: present storage controller failed initialization or sector probe`)
    //    rather than silently falling back to AHCI! (Plain 512B and 4Kn 4096B are supported.)
    std::fs::write(&ahci_disk, vec![0u8; disk_bytes_len]).expect("blank ahci for meta8 test");
    // QEMU `nvme-ns` with `logical_block_size=512,ms=8` requires backing size = blocks * (512 + 8).
    std::fs::write(&nvme_disk, vec![0u8; 8192 * (512 + 8)]).expect("blank nvme for meta8 test");
    let (nvme_meta_log, nvme_meta_ok) = run_guest(
        Some(&ahci_disk),
        Some(&nvme_disk),
        true,
        None,
        None,
        &[],
        &|s| s.contains("STORAGE FAULT: state disk unusable at boot"),
    );
    let _ = std::fs::remove_dir_all(&images_dir);
    assert!(
        nvme_meta_ok
            && nvme_meta_log.contains(
                "NVME_HW REFUSED: namespace is not formatted with plain 512-byte or 4096-byte blocks"
            )
            && nvme_meta_log.contains(
                "STORAGE REFUSED: present storage controller failed initialization or sector probe"
            )
            && nvme_meta_log.contains("STORAGE FAULT: state disk unusable at boot"),
        "Unsupported NVMe metadata namespace (ms=8) + blank AHCI under auto did not fail closed!\nSerial log:\n{nvme_meta_log}"
    );
    eprintln!(
        "smoke[storage-sel]: VirtIO-only 2-boot resume + 3-disk VirtIO pin + 3-disk NVMe auto discovery + invalid-pin refusal + NVMe ms=8 refusal PASSED"
    );
}

#[test]
#[ignore = "requires nightly rust-src + factory_builder_pkg + qemu-system-x86_64"]
fn blkdebug_sector_io_faults_heal_from_shadow_and_fail_closed_on_double_slot_eio() {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(qemu) = find_qemu() else {
        panic!("qemu-system-x86_64 not found");
    };
    let root = workspace_root();
    let rel_dir = "target/cuttle_images/blkdebug_test";
    let images_dir = root.join("target").join("cuttle_images").join("blkdebug_test");
    let _ = std::fs::remove_dir_all(&images_dir);
    std::fs::create_dir_all(&images_dir).expect("create blkdebug_test dir");

    let bios = images_dir.join("bios.img");
    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = factory_builder::locate_pkg_crate().expect("locate_pkg_crate");
    let elf = factory_builder::build_kernel(&kernel_crate).expect("build_kernel");
    factory_builder::package_kernel_via_pkg(&pkg_crate, &elf, &bios, None)
        .expect("package_kernel_via_pkg for blkdebug test");

    let key_path = images_dir.join("device_secret_key.bin");
    factory_builder::ensure_device_secret_key(&key_path).expect("ensure_device_secret_key");
    // No `opt/cuttle_storage_backend` pin: this runs the default configuration,
    // where the state disk is chosen automatically. A pinned backend skips the
    // selection step, and that step once refused a disk with one unreadable
    // sector before boot could repair it.

    let ahci_disk = images_dir.join("ahci.img");
    std::fs::write(&ahci_disk, vec![0u8; 4 * 1024 * 1024]).expect("init 4 MiB ahci.img");
    let cfg_path = images_dir.join("blkdebug.cfg");

    let run_guest = |blkdebug_cfg: Option<&str>,
                     commands: &[&str],
                     done: &dyn Fn(&str) -> bool|
     -> (String, bool) {
        let drive_spec = if let Some(cfg_body) = blkdebug_cfg {
            std::fs::write(&cfg_path, cfg_body).expect("write blkdebug.cfg");
            // Use workspace-relative forward-slash paths so Windows drive-letter colons
            // (`D:\...`) never collide with QEMU's `blkdebug:<cfg>:<image>` delimiter.
            format!(
                "if=none,id=ahd0,format=raw,file=blkdebug:{rel_dir}/blkdebug.cfg:{rel_dir}/ahci.img"
            )
        } else {
            format!("if=none,id=ahd0,format=raw,file={rel_dir}/ahci.img")
        };

        let mut qproc = Command::new(&qemu)
            .current_dir(&root)
            .args(smoke_accel_args())
            .arg("-cpu")
            .arg(PINNED_QEMU_CPU_MODEL)
            .args(["-smp", "4"])
            .arg("-fw_cfg")
            .arg(format!(
                "name={},file={rel_dir}/device_secret_key.bin",
                factory_builder::FW_CFG_DEVICE_KEY_NAME,
            ))
            .arg("-drive")
            .arg(format!("format=raw,file={rel_dir}/bios.img,if=ide"))
            .arg("-drive")
            .arg(drive_spec)
            .args(["-device", "ahci,id=ahci0", "-device", "ide-hd,drive=ahd0,bus=ahci0.0"])
            .args([
                "-serial",
                "stdio",
                "-display",
                "none",
                "-no-reboot",
                "-m",
                "256M",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn blkdebug QEMU");

        let mut qout = qproc.stdout.take().expect("qproc stdout");
        let mut qerr = qproc.stderr.take().expect("qproc stderr");
        let mut qin = qproc.stdin.take().expect("qproc stdin");
        let buf = Arc::new(Mutex::new(String::new()));
        let buf_bg = Arc::clone(&buf);
        let reader = std::thread::spawn(move || {
            let mut chunk = [0u8; 512];
            while let Ok(n) = qout.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if let Ok(mut g) = buf_bg.lock() {
                    g.push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
            }
        });
        let err_buf = Arc::new(Mutex::new(String::new()));
        let err_bg = Arc::clone(&err_buf);
        let err_reader = std::thread::spawn(move || {
            let mut chunk = [0u8; 512];
            while let Ok(n) = qerr.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if let Ok(mut g) = err_bg.lock() {
                    g.push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
            }
        });

        let send_line = |stdin: &mut std::process::ChildStdin,
                         log_buf: &Arc<Mutex<String>>,
                         line: &str| {
            let prompts_before = log_buf
                .lock()
                .map(|g| g.matches("cuttle> ").count())
                .unwrap_or(0);
            let payload = format!("{line}\n");
            for chunk in payload.as_bytes().chunks(10) {
                let _ = stdin.write_all(chunk);
                let _ = stdin.flush();
                std::thread::sleep(Duration::from_millis(6));
            }
            if !matches!(line, "halt" | "reboot" | "poweroff") {
                let wait_until = Instant::now() + Duration::from_secs(15);
                while Instant::now() < wait_until {
                    let cur = log_buf
                        .lock()
                        .map(|g| g.matches("cuttle> ").count())
                        .unwrap_or(0);
                    if cur > prompts_before {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            } else {
                std::thread::sleep(Duration::from_millis(250));
            }
        };

        let deadline = Instant::now() + Duration::from_secs(60);
        let mut sent = commands.is_empty();
        let mut ok = false;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(80));
            let snap = buf.lock().map(|g| g.clone()).unwrap_or_default();
            if !sent && snap.contains("cuttle> ") {
                std::thread::sleep(Duration::from_millis(50));
                for &c in commands {
                    send_line(&mut qin, &buf, c);
                }
                sent = true;
            }
            if sent && done(&snap) {
                ok = true;
                break;
            }
            if qproc.try_wait().ok().flatten().is_some() {
                let final_snap = buf.lock().map(|g| g.clone()).unwrap_or_default();
                ok = sent && done(&final_snap);
                break;
            }
        }
        drop(qin);
        let _ = qproc.kill();
        let _ = qproc.wait();
        let _ = reader.join();
        let _ = err_reader.join();
        let mut out = buf
            .lock()
            .map(|g| g.replace("\r\n", "\n"))
            .unwrap_or_default();
        let stderr_str = err_buf.lock().map(|g| g.clone()).unwrap_or_default();
        if !stderr_str.trim().is_empty() {
            out.push_str("\n[qemu-stderr]\n");
            out.push_str(&stderr_str);
        }
        (out, ok)
    };

    // 1) Seed durable SQL + VFS state across both primary (LBA 1040..1092) and shadow (LBA 1096..1148).
    let (log1, ok1) = run_guest(
        None,
        &[
            "sql CREATE TABLE io_t (id INT, v TEXT)",
            "sql INSERT INTO io_t VALUES (42, 'survived-eio')",
            "write /var/io.ok intact-after-eio",
            "sync",
            "halt",
        ],
        &|s| s.contains("system halting..."),
    );
    assert!(
        ok1 && log1.contains("sync: ok "),
        "blkdebug Boot #1 seed failed!\n{log1}"
    );

    // 2) Inject `EIO` (`errno = 5`) on `LBA 1024` (continuity header): boot must log the
    //    unreadable continuity notice, advance boot generation from sealed state, and preserve SQL + VFS.
    let cfg_lba_1024 = "\
[inject-error]
event = \"read_aio\"
errno = \"5\"
sector = \"1024\"
once = \"on\"
immediately = \"off\"
";
    let (log2, ok2) = run_guest(
        Some(cfg_lba_1024),
        &["sql SELECT * FROM io_t", "cat /var/io.ok", "sync", "halt"],
        &|s| s.contains("system halting..."),
    );
    assert!(
        ok2
            && log2.contains(
                "CONTINUITY resume NOTICE: continuity region unreadable; starting it over (sealed state decides the boot generation)"
            )
            && log2.contains("SHELL resume NOTICE: boot counter advanced to follow sealed state")
            && log2.contains("SHELL resume OK")
            && log2.contains("42|survived-eio")
            && log2.contains("intact-after-eio"),
        "blkdebug Boot #2 (LBA 1024 continuity EIO) failed!\n{log2}"
    );

    // 3) Inject `EIO` (`errno = 5`) across both pre-repair reads of `LBA 1040` (`ShellStore::boot`
    //    `primary_blank` probe + `recover` `primary_read`), allowing `repair_slot`'s post-rewrite
    //    verification read to succeed: `ShellStore` must heal primary from shadow (`LBA 1096..1148`),
    //    log `SHELL resume REPAIRED`, and preserve SQL + VFS intact.
    let cfg_lba_1040 = "\
[inject-error]
event = \"read_aio\"
errno = \"5\"
sector = \"1040\"
once = \"on\"
immediately = \"off\"

[inject-error]
event = \"read_aio\"
errno = \"5\"
sector = \"1040\"
once = \"on\"
immediately = \"off\"
";
    let (log3, ok3) = run_guest(
        Some(cfg_lba_1040),
        &["sql SELECT * FROM io_t", "cat /var/io.ok", "sync", "halt"],
        &|s| s.contains("system halting..."),
    );
    assert!(
        ok3
            && log3.contains(
                "SHELL resume REPAIRED: primary slot failed verification; state restored from shadow slot"
            )
            && log3.contains("SHELL resume OK")
            && log3.contains("42|survived-eio")
            && log3.contains("intact-after-eio"),
        "blkdebug Boot #3 (LBA 1040 primary EIO -> shadow heal) failed!\n{log3}"
    );

    // 4) Inject simultaneous `EIO` (`errno = 5`) on both primary (`LBA 1040`) and shadow (`LBA 1096`):
    //    guest MUST halt fail-closed with `STORAGE FAULT: state disk unusable at boot` and NEVER reach `SHELL resume OK`.
    let cfg_double_slot = "\
[inject-error]
event = \"read_aio\"
errno = \"5\"
sector = \"1040\"
once = \"off\"
immediately = \"off\"

[inject-error]
event = \"read_aio\"
errno = \"5\"
sector = \"1096\"
once = \"off\"
immediately = \"off\"
";
    let (log4, ok4) = run_guest(
        Some(cfg_double_slot),
        &[],
        &|s| s.contains("STORAGE FAULT: state disk unusable at boot"),
    );
    let _ = std::fs::remove_dir_all(&images_dir);
    assert!(
        ok4
            && log4.contains("STORAGE FAULT: state disk unusable at boot")
            && !log4.contains("SHELL resume OK")
            && !log4.contains("cuttle> "),
        "blkdebug Boot #4 (double-slot EIO at LBA 1040 + 1096) did not fail closed!\n{log4}"
    );
    eprintln!(
        "smoke[blkdebug]: LBA 1024 continuity EIO recovery + LBA 1040 primary->shadow heal + LBA 1040/1096 double-slot fail-closed STORAGE FAULT PASSED"
    );
}

#[test]
#[ignore = "requires nightly rust-src + factory_builder_pkg + qemu-system-x86_64 + python"]
fn enterprise_12mib_paged_v2_and_sustained_tls13_burnin_zero_alloc_failures() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(qemu) = find_qemu() else {
        panic!("qemu-system-x86_64 not found");
    };
    let root = workspace_root();
    let images_dir = root.join("target").join("cuttle_images").join("tls_burnin_12mib");
    let _ = std::fs::remove_dir_all(&images_dir);
    std::fs::create_dir_all(&images_dir).expect("create tls_burnin_12mib dir");

    let bios = images_dir.join("bios.img");
    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = factory_builder::locate_pkg_crate().expect("locate_pkg_crate");
    let elf = factory_builder::build_kernel(&kernel_crate).expect("build_kernel");
    factory_builder::package_kernel_via_pkg(&pkg_crate, &elf, &bios, None)
        .expect("package_kernel_via_pkg for 12 MiB TLS burn-in test");

    let key_path = images_dir.join("device_secret_key.bin");
    factory_builder::ensure_device_secret_key(&key_path).expect("ensure_device_secret_key");
    let key_bytes = std::fs::read(&key_path).expect("read device_secret_key.bin");
    let key_hex: String = key_bytes.iter().map(|b| format!("{b:02x}")).collect();

    // 12 MiB (24,576 sectors) exercises the full `PAGED_MAX_LOGICAL_PAGES_V2 = 1024` (4 MiB) capacity.
    // Single-disk auto-selection exercises default AHCI discovery without a redundant backend pin (Claude Low 3).
    let ahci_disk = images_dir.join("ahci_12mib.img");
    std::fs::write(&ahci_disk, vec![0u8; 12 * 1024 * 1024]).expect("init 12 MiB ahci_12mib.img");

    let tcp80 = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral TCP 80");
        l.local_addr().unwrap().port()
    };
    let tcp443 = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral TCP 443");
        l.local_addr().unwrap().port()
    };

    let spawn_12mib_qemu = |with_net: bool| -> std::process::Child {
        let mut cmd = Command::new(&qemu);
        cmd.args(smoke_accel_args())
            .arg("-cpu")
            .arg(PINNED_QEMU_CPU_MODEL)
            .args(["-smp", "4"])
            .arg("-fw_cfg")
            .arg(format!(
                "name={},file={}",
                factory_builder::FW_CFG_DEVICE_KEY_NAME,
                key_path.display()
            ))
            .arg("-drive")
            .arg(format!("format=raw,file={},if=ide", bios.display()))
            .arg("-drive")
            .arg(format!(
                "if=none,id=ahd0,format=raw,file={}",
                ahci_disk.display()
            ))
            .args(["-device", "ahci,id=ahci0", "-device", "ide-hd,drive=ahd0,bus=ahci0.0"]);
        if with_net {
            cmd.arg("-netdev")
                .arg(format!(
                    "user,id=unet0,hostfwd=tcp:127.0.0.1:{tcp80}-:80,hostfwd=tcp:127.0.0.1:{tcp443}-:443"
                ))
                .args([
                    "-device",
                    "virtio-net-pci,netdev=unet0,mac=52:54:00:12:34:56,disable-legacy=on,disable-modern=off",
                ]);
        }
        cmd.args([
            "-serial",
            "stdio",
            "-display",
            "none",
            "-no-reboot",
            "-m",
            "256M",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn 12 MiB TLS burn-in QEMU")
    };

    let send_line = |stdin: &mut std::process::ChildStdin,
                     log_buf: &Arc<Mutex<String>>,
                     line: &str| {
        let prompts_before = log_buf
            .lock()
            .map(|g| g.matches("cuttle> ").count())
            .unwrap_or(0);
        let payload = format!("{line}\n");
        for chunk in payload.as_bytes().chunks(10) {
            let _ = stdin.write_all(chunk);
            let _ = stdin.flush();
            std::thread::sleep(Duration::from_millis(6));
        }
        if !matches!(line, "halt" | "reboot" | "poweroff") {
            let wait_until = Instant::now() + Duration::from_secs(15);
            while Instant::now() < wait_until {
                let cur = log_buf
                    .lock()
                    .map(|g| g.matches("cuttle> ").count())
                    .unwrap_or(0);
                if cur > prompts_before {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        } else {
            std::thread::sleep(Duration::from_millis(250));
        }
    };

    let mut q1 = spawn_12mib_qemu(true);
    let mut out1 = q1.stdout.take().expect("q1 stdout");
    let mut in1 = q1.stdin.take().expect("q1 stdin");
    let buf1 = Arc::new(Mutex::new(String::new()));
    let buf1_bg = Arc::clone(&buf1);
    let r1 = std::thread::spawn(move || {
        let mut chunk = [0u8; 512];
        while let Ok(n) = out1.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if let Ok(mut g) = buf1_bg.lock() {
                g.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        }
    });

    let boot_deadline = Instant::now() + Duration::from_secs(60);
    let mut cert_sha256 = String::new();
    while Instant::now() < boot_deadline {
        std::thread::sleep(Duration::from_millis(80));
        let snap = buf1.lock().map(|g| g.clone()).unwrap_or_default();
        if snap.contains("cuttle> ") {
            for line in snap.replace("\r\n", "\n").lines() {
                if let Some(idx) = line.find("HTTPS UP port=443") {
                    if let Some(cidx) = line[idx..].find("cert_sha256=") {
                        let hex_part = line[idx + cidx + "cert_sha256=".len()..].trim();
                        cert_sha256 = hex_part.chars().take(64).collect();
                    }
                }
            }
            break;
        }
    }
    let boot1_snap = buf1.lock().map(|g| g.replace("\r\n", "\n")).unwrap_or_default();
    assert!(
        cert_sha256.len() == 64 && boot1_snap.contains("AHCI_HW identify OK sectors=24576"),
        "12 MiB Boot #1 did not emit 24,576-sector AHCI banner + HTTPS UP cert_sha256!\n{boot1_snap}"
    );

    let py_script = r#"
import hashlib, hmac, pathlib, socket, ssl, sys, tempfile, time

port = int(sys.argv[1])
expect_sha = sys.argv[2].lower()
master_key = bytes.fromhex(sys.argv[3])
mac = bytes.fromhex("525400123456")
auth_key = hmac.new(master_key, b"cuttle-net-auth-v1:" + mac, hashlib.sha256).digest()

pem = ssl.get_server_certificate(("127.0.0.1", port), timeout=10)
got_sha = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
assert got_sha == expect_sha, f"cert pin mismatch: {got_sha} != {expect_sha}"

tmp = pathlib.Path(tempfile.mkdtemp(prefix="cuttle_tls_burnin_"))
cafile = tmp / "pinned.pem"
cafile.write_text(pem, encoding="ascii")

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.load_verify_locations(cafile=str(cafile))

def https_req(method: str, path: str, body: bytes = b"", cookie: str = "") -> tuple[int, dict[str, str], str]:
    hdrs = [
        f"{method} {path} HTTP/1.1",
        "Host: localhost",
        "Connection: close",
    ]
    if body:
        hdrs.append(f"Content-Length: {len(body)}")
    if cookie:
        hdrs.append(f"Cookie: {cookie}")
    raw_req = ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + body
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            assert tls.version() == "TLSv1.3", f"expected TLSv1.3, got {tls.version()}"
            tls.sendall(raw_req)
            resp = b""
            while True:
                try:
                    ch = tls.recv(4096)
                except (ssl.SSLEOFError, ConnectionResetError):
                    break
                if not ch:
                    break
                resp += ch
    head, _, rbody = resp.partition(b"\r\n\r\n")
    lines = head.decode("ascii", errors="replace").split("\r\n")
    status = int(lines[0].split()[1])
    hmap = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hmap[k.strip().lower()] = v.strip()
    return status, hmap, rbody.decode("utf-8", errors="replace")

# 1) Unauthenticated GET /mem over TLS 1.3 MUST be refused with 401.
st_unauth, _, body_unauth = https_req("GET", "/mem")
assert st_unauth == 401, f"expected 401 on unauthenticated GET /mem, got {st_unauth}: {body_unauth}"

# 2) Inject 4 malformed/truncated TLS records on :443 and verify slot recovery.
for junk in (
    b"\x16\x03\x03\x00\x05bogus",
    b"\x17\x03\x03\x00\x20" + b"X" * 32,
    b"\x16\x03\x01\x00\x40truncated",
    b"\xff\x00\xfe\x01\x02\x03",
):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as bad_sock:
        try:
            bad_sock.sendall(junk)
            bad_sock.settimeout(0.3)
            bad_sock.recv(256)
        except OSError:
            pass
time.sleep(0.1)

# 3) Authenticate via POST /session/login over TLS 1.3.
login_tag = hmac.new(auth_key, b"cuttle-http-login-v1:1:admin", hashlib.sha256).hexdigest()
st_login, h_login, b_login = https_req("POST", "/session/login", f"1 {login_tag} admin".encode("ascii"))
assert st_login == 200 and "sid=" in b_login, f"TLS login failed: {st_login} {b_login}"
sid_cookie = h_login.get("set-cookie", "").split(";", 1)[0].strip()
assert sid_cookie.startswith("sid=") and len(sid_cookie) == 36, f"bad sid cookie: {sid_cookie!r}"

# 4) Execute DDL + 24 sequential TLS 1.3 connections (> MAX_HTTPS_SESSIONS=16) + VFS PUT + GET /mem.
st_ddl, _, b_ddl = https_req("POST", "/sql", b"CREATE TABLE tls_burn (id INT, tag TEXT)", sid_cookie)
assert st_ddl == 200, f"CREATE TABLE failed: {st_ddl} {b_ddl}"

for i in range(24):
    q = f"INSERT INTO tls_burn VALUES ({i}, 'tls13-row-{i:02d}')".encode("ascii")
    st_ins, _, b_ins = https_req("POST", "/sql", q, sid_cookie)
    assert st_ins == 200 and "INSERT 1" in b_ins, f"iter {i} INSERT failed: {st_ins} {b_ins}"

st_put, _, b_put = https_req("PUT", "/fs/var/tls_burn.txt", b"tls13-verified-payload-24-conns", sid_cookie)
assert st_put in (200, 201), f"PUT /fs/var/tls_burn.txt failed: {st_put} {b_put}"
st_get_fs, _, b_get_fs = https_req("GET", "/fs/var/tls_burn.txt", b"", sid_cookie)
assert st_get_fs == 200 and b_get_fs == "tls13-verified-payload-24-conns", f"GET /fs/var/tls_burn.txt mismatch: {st_get_fs} {b_get_fs!r}"

st_cnt, _, b_cnt = https_req("GET", "/sql?SELECT+COUNT(*)+FROM+tls_burn", b"", sid_cookie)
assert st_cnt == 200 and "24" in b_cnt, f"SELECT COUNT(*) mismatch: {st_cnt} {b_cnt}"

st_mem, _, b_mem = https_req("GET", "/mem", b"", sid_cookie)
assert st_mem == 200 and "alloc_failures=0" in b_mem and "phys_free=" in b_mem and "phys_total=" in b_mem, f"GET /mem failed: {st_mem} {b_mem}"
kv_mem = dict(tok.split("=", 1) for tok in b_mem.strip().split() if "=" in tok)
assert int(kv_mem["phys_free"]) > 0 and int(kv_mem["phys_total"]) >= int(kv_mem["phys_free"]), f"unexpected /mem stats: {b_mem}"

cafile.unlink(missing_ok=True)
tmp.rmdir()
print("TLS_BURNIN_OK " + b_mem.strip())
"#;

    let py_out = Command::new("python")
        .args(["-c", py_script, &tcp443.to_string(), &cert_sha256, &key_hex])
        .output()
        .expect("invoke python OpenSSL TLS 1.3 burn-in client");
    let py_stdout = String::from_utf8_lossy(&py_out.stdout);
    let py_stderr = String::from_utf8_lossy(&py_out.stderr);

    // Also verify `df`, `mem`, `sync`, and clean `halt` over serial on Boot #1:
    for cmd in ["df", "mem", "sync", "halt"] {
        send_line(&mut in1, &buf1, cmd);
    }
    let halt_wait = Instant::now() + Duration::from_secs(15);
    while Instant::now() < halt_wait {
        let snap = buf1.lock().map(|g| g.clone()).unwrap_or_default();
        if snap.contains("system halting...") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(in1);
    let _ = q1.kill();
    let _ = q1.wait();
    let _ = r1.join();
    let log1 = buf1
        .lock()
        .map(|g| g.replace("\r\n", "\n"))
        .unwrap_or_default();

    assert!(
        py_out.status.success() && py_stdout.contains("TLS_BURNIN_OK"),
        "OpenSSL TLS 1.3 burn-in client failed!\nstdout:\n{py_stdout}\nstderr:\n{py_stderr}\nserial:\n{log1}"
    );
    assert!(
        log1.contains("alloc_failures=0") && log1.contains("sync: ok "),
        "12 MiB Boot #1 serial `mem` / `sync` check failed!\n{log1}"
    );

    // Inspect raw `LBA 2048` / `LBA 2049` on `ahci_disk` to verify on-disk `CTTLPGS1` format v2
    // (`ver == 2`, `dir_sectors == 32` for 1,024 logical pages, `merkle_depth == 10`).
    let disk_raw = std::fs::read(&ahci_disk).expect("read 12 MiB ahci_disk after Boot #1");
    assert_eq!(disk_raw.len(), 24_576 * 512);
    let found_v2_sb = [2048usize, 2049usize].into_iter().any(|lba| {
        let off = lba * 512;
        let sec = &disk_raw[off..off + 512];
        let ver = u16::from_le_bytes([sec[8], sec[9]]);
        let dir_secs = u16::from_le_bytes([sec[52], sec[53]]);
        let depth = sec[54];
        &sec[0..8] == b"CTTLPGS1" && ver == 2 && dir_secs == 32 && depth == 10
    });
    assert!(
        found_v2_sb,
        "12 MiB ahci_disk did not commit a CTTLPGS1 format v2 superblock (ver=2, dir_sectors=32, merkle_depth=10)!"
    );

    // Boot #2 on the SAME 12 MiB AHCI disk: verify 24,576-sector PagedBlockStore v2 resume + all TLS mutations!
    let mut q2 = spawn_12mib_qemu(false);
    let mut out2 = q2.stdout.take().expect("q2 stdout");
    let mut in2 = q2.stdin.take().expect("q2 stdin");
    let buf2 = Arc::new(Mutex::new(String::new()));
    let buf2_bg = Arc::clone(&buf2);
    let r2 = std::thread::spawn(move || {
        let mut chunk = [0u8; 512];
        while let Ok(n) = out2.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if let Ok(mut g) = buf2_bg.lock() {
                g.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        }
    });

    let deadline2 = Instant::now() + Duration::from_secs(60);
    let mut sent2 = false;
    let mut boot2_done = false;
    while Instant::now() < deadline2 {
        std::thread::sleep(Duration::from_millis(80));
        let snap = buf2.lock().map(|g| g.clone()).unwrap_or_default();
        if !sent2 && snap.contains("cuttle> ") {
            std::thread::sleep(Duration::from_millis(50));
            for cmd in [
                "df",
                "mem",
                "sql SELECT COUNT(*) FROM tls_burn",
                "sql SELECT tag FROM tls_burn WHERE id = 23",
                "cat /var/tls_burn.txt",
                "halt",
            ] {
                send_line(&mut in2, &buf2, cmd);
            }
            sent2 = true;
        }
        if sent2 && snap.contains("system halting...") {
            boot2_done = true;
            break;
        }
    }
    drop(in2);
    let _ = q2.kill();
    let _ = q2.wait();
    let _ = r2.join();
    let log2 = buf2
        .lock()
        .map(|g| g.replace("\r\n", "\n"))
        .unwrap_or_default();
    let _ = std::fs::remove_dir_all(&images_dir);

    assert!(
        boot2_done
            && log2.contains("AHCI_HW identify OK sectors=24576")
            && log2.contains("CONTINUITY resume OK")
            && log2.contains("SHELL resume OK")
            && log2.contains("fs: magic=CTTLPGS1")
            && log2.contains("pool_bytes=")
            && log2.contains("/262144 ")
            && log2.contains("alloc_failures=0")
            && log2.contains("count\n24")
            && log2.contains("tls13-row-23")
            && log2.contains("tls13-verified-payload-24-conns"),
        "12 MiB Boot #2 failed to persist TLS-committed SQL + VFS state on 24,576-sector PagedBlockStore v2!\n{log2}"
    );
    eprintln!(
        "smoke[tls13+12mib]: 12 MiB (24,576-sector, CTTLPGS1 v2 1024-page / depth-10 Merkle) PagedBlockStore + 24+ OpenSSL TLS 1.3 sessions + malformed-record recovery + alloc_failures=0 PASSED"
    );
}

#[test]
#[ignore = "requires nightly rust-src + factory_builder_pkg + qemu-system-x86_64"]
fn nvme_4kn_persistence_across_reboot_under_qemu() {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(qemu) = find_qemu() else {
        panic!("qemu-system-x86_64 not found");
    };
    let root = workspace_root();
    let images_dir = root.join("target").join("cuttle_images").join("nvme_4kn_test");
    let _ = std::fs::remove_dir_all(&images_dir);
    std::fs::create_dir_all(&images_dir).expect("create nvme_4kn_test dir");

    let bios = images_dir.join("bios.img");
    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = factory_builder::locate_pkg_crate().expect("locate_pkg_crate");
    let elf = factory_builder::build_kernel(&kernel_crate).expect("build_kernel");
    factory_builder::package_kernel_via_pkg(&pkg_crate, &elf, &bios, None)
        .expect("package_kernel_via_pkg for 4Kn NVMe test");

    let key_path = images_dir.join("device_secret_key.bin");
    factory_builder::ensure_device_secret_key(&key_path).expect("ensure_device_secret_key");

    // 4 MiB = 1,024 native 4 KiB blocks = 8,192 512-byte sectors.
    let nvme_disk = images_dir.join("nvme_4kn.img");
    std::fs::write(&nvme_disk, vec![0u8; 4 * 1024 * 1024]).expect("init 4 MiB nvme_4kn.img");

    let run_4kn_boot = |commands: &[&str]| -> (String, bool) {
        let mut qproc = Command::new(&qemu)
            .args(smoke_accel_args())
            .arg("-cpu")
            .arg(PINNED_QEMU_CPU_MODEL)
            .args(["-smp", "4"])
            .arg("-fw_cfg")
            .arg(format!(
                "name={},file={}",
                factory_builder::FW_CFG_DEVICE_KEY_NAME,
                key_path.display()
            ))
            .arg("-drive")
            .arg(format!("format=raw,file={},if=ide", bios.display()))
            .arg("-drive")
            .arg(format!(
                "if=none,id=nvme0,format=raw,file={}",
                nvme_disk.display()
            ))
            .args([
                "-device",
                "nvme,drive=nvme0,serial=CUTTLE-NVME-4KN,logical_block_size=4096,physical_block_size=4096",
            ])
            .args([
                "-serial",
                "stdio",
                "-display",
                "none",
                "-no-reboot",
                "-m",
                "256M",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn 4Kn NVMe QEMU");

        let mut stdout = qproc.stdout.take().expect("4Kn qemu stdout");
        let mut stdin = qproc.stdin.take().expect("4Kn qemu stdin");
        let buf = Arc::new(Mutex::new(String::new()));
        let buf_bg = Arc::clone(&buf);
        let reader = std::thread::spawn(move || {
            let mut chunk = [0u8; 512];
            while let Ok(n) = stdout.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if let Ok(mut g) = buf_bg.lock() {
                    g.push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
            }
        });

        let deadline = Instant::now() + Duration::from_secs(75);
        let mut sent = false;
        let mut reached = false;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(80));
            let snap = buf.lock().map(|g| g.clone()).unwrap_or_default();
            if snap.contains("CUTTLE-TE PANIC") {
                break;
            }
            if !sent && snap.contains("cuttle> ") {
                std::thread::sleep(Duration::from_millis(50));
                for c in commands {
                    let prompts_before = buf
                        .lock()
                        .map(|g| g.matches("cuttle> ").count())
                        .unwrap_or(0);
                    let payload = format!("{c}\n");
                    for ch in payload.as_bytes().chunks(8) {
                        let _ = stdin.write_all(ch);
                        let _ = stdin.flush();
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    if !matches!(*c, "halt" | "reboot" | "poweroff") {
                        let wait_until = Instant::now() + Duration::from_secs(15);
                        while Instant::now() < wait_until {
                            let cur = buf
                                .lock()
                                .map(|g| g.matches("cuttle> ").count())
                                .unwrap_or(0);
                            if cur > prompts_before {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
                sent = true;
            }
            if sent && snap.contains("system halting...") {
                reached = true;
                break;
            }
        }
        drop(stdin);
        let _ = qproc.kill();
        let _ = qproc.wait();
        let _ = reader.join();
        let log = buf
            .lock()
            .map(|g| g.replace("\r\n", "\n"))
            .unwrap_or_default();
        (log, reached)
    };

    let (log1, ok1) = run_4kn_boot(&[
        "sql CREATE TABLE nvme4k (id INT, note TEXT)",
        "sql INSERT INTO nvme4k VALUES (7, 'four-k-native')",
        "write /var/nvme4k.txt persisted-on-4kn-nvme",
        "sync",
        "halt",
    ]);
    assert!(
        ok1
            && log1.contains("STORAGE_BACKEND OK kind=nvme sectors=8192")
            && log1.contains("NVME_HW identify OK sn=CUTTLE-NVME-4KN")
            && log1.contains("NVME_HW sector OK first_byte=5a")
            && log1.contains("INSERT 1")
            && log1.contains("wrote 22 bytes to /var/nvme4k.txt")
            && log1.contains("sync: ok ")
            && !log1.contains("CUTTLE-TE PANIC"),
        "4Kn NVMe Boot #1 failed!\n{log1}"
    );

    let (log2, ok2) = run_4kn_boot(&[
        "sql SELECT * FROM nvme4k",
        "cat /var/nvme4k.txt",
        "halt",
    ]);
    let _ = std::fs::remove_dir_all(&images_dir);
    assert!(
        ok2
            && log2.contains("STORAGE_BACKEND OK kind=nvme sectors=8192")
            && log2.contains("CONTINUITY resume OK")
            && log2.contains("SHELL resume OK")
            && log2.contains("7|four-k-native")
            && log2.contains("persisted-on-4kn-nvme")
            && !log2.contains("CUTTLE-TE PANIC"),
        "4Kn NVMe Boot #2 failed to persist SQL + VFS across reboot!\n{log2}"
    );
    eprintln!(
        "smoke[nvme-4kn]: 4096-byte native (4Kn) NVMe 2-boot SQL + VFS persistence PASSED"
    );
}

#[test]
#[ignore = "requires nightly rust-src + factory_builder_pkg + qemu-system-x86_64"]
fn smp_16_vcpu_x2apic_boot_and_ring3_enterprise_under_qemu() {
    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(qemu) = find_qemu() else {
        panic!("qemu-system-x86_64 not found");
    };
    let root = workspace_root();
    let images_dir = root.join("target").join("cuttle_images").join("smp16_x2apic");
    let _ = std::fs::remove_dir_all(&images_dir);
    std::fs::create_dir_all(&images_dir).expect("create smp16_x2apic dir");

    let bios = images_dir.join("bios.img");
    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = factory_builder::locate_pkg_crate().expect("locate_pkg_crate");
    let elf = factory_builder::build_kernel(&kernel_crate).expect("build_kernel");
    factory_builder::package_kernel_via_pkg(&pkg_crate, &elf, &bios, None)
        .expect("package_kernel_via_pkg for 16-vCPU x2APIC test");

    let key_path = images_dir.join("device_secret_key.bin");
    factory_builder::ensure_device_secret_key(&key_path).expect("ensure_device_secret_key");
    let ahci_disk = images_dir.join("ahci_smp16.img");
    std::fs::write(&ahci_disk, vec![0u8; 4 * 1024 * 1024]).expect("init 4 MiB ahci_smp16.img");
    let serial_log = images_dir.join("serial.log");

    let mut qproc = Command::new(&qemu)
        .args(smoke_accel_args())
        .args([
            "-machine",
            "pc",
            "-cpu",
            "qemu64,+x2apic,+rdrand,+fsgsbase,+smap,+smep",
            "-smp",
            "16",
        ])
        .arg("-fw_cfg")
        .arg(format!(
            "name={},file={}",
            factory_builder::FW_CFG_DEVICE_KEY_NAME,
            key_path.display()
        ))
        .arg("-drive")
        .arg(format!("format=raw,file={},if=ide", bios.display()))
        .arg("-drive")
        .arg(format!(
            "if=none,id=ahd0,format=raw,file={}",
            ahci_disk.display()
        ))
        .args(["-device", "ahci,id=ahci0", "-device", "ide-hd,drive=ahd0,bus=ahci0.0"])
        .arg("-serial")
        .arg(format!("file:{}", serial_log.display()))
        .args(["-display", "none", "-no-reboot", "-m", "256M"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn 16-vCPU x2APIC QEMU");

    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(150));
        let snap = std::fs::read_to_string(&serial_log).unwrap_or_default();
        if snap.contains("CUTTLE-TE HALT") || snap.contains("CUTTLE-TE PANIC") {
            break;
        }
        if qproc.try_wait().ok().flatten().is_some() {
            break;
        }
    }
    let _ = qproc.kill();
    let _ = qproc.wait();
    let log = std::fs::read_to_string(&serial_log)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    let _ = std::fs::remove_dir_all(&images_dir);

    assert!(
        log.contains("SMP_HW init OK cpus=16 threads=4 ctx_sw=4")
            && log.contains("OS_ARMOR OK mmio_nx=1 guarded_stacks=52 tss_ltr=16")
            && log.contains("tlb_ipi=15")
            && log.contains("RING3_ELF_MP OK ")
            && log.contains("smp_cpus=16")
            && log.contains("faults_isolated=4 respawn=1 leak=0")
            && log.contains(
                "RING3_ENTERPRISE OK spawn=1 pipe=1 mmap_wx=1 cap_drop=1 waitpid=1 leak=0"
            )
            && log.contains(
                "HTTPS compose OK slots=64 port=443 tls13=rustls bytes=882 sha=83e47624"
            )
            && log.contains("CUTTLE-TE HALT")
            && !log.contains("CUTTLE-TE PANIC"),
        "16-vCPU x2APIC QEMU smoke failed!\n{log}"
    );
    eprintln!(
        "smoke[smp16-x2apic]: 16-vCPU x2APIC SMP (cpus=16, guarded_stacks=52, tss_ltr=16, tlb_ipi=15) + RING3_ELF_MP + RING3_ENTERPRISE PASSED"
    );
}

#[test]
#[ignore = "requires nightly rust-src + factory_builder_pkg + qemu-system-x86_64"]
fn paged_store_disk_growth_v1_to_12mib_read_first_persistence_under_qemu() {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    let _guard = QEMU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(qemu) = find_qemu() else {
        panic!("qemu-system-x86_64 not found");
    };
    let root = workspace_root();
    let images_dir = root.join("target").join("cuttle_images").join("disk_grow_v1_12mib");
    let _ = std::fs::remove_dir_all(&images_dir);
    std::fs::create_dir_all(&images_dir).expect("create disk_grow_v1_12mib dir");

    let bios = images_dir.join("bios.img");
    let kernel_crate = root.join("target_enterprise_kernel");
    let pkg_crate = factory_builder::locate_pkg_crate().expect("locate_pkg_crate");
    let elf = factory_builder::build_kernel(&kernel_crate).expect("build_kernel");
    factory_builder::package_kernel_via_pkg(&pkg_crate, &elf, &bios, None)
        .expect("package_kernel_via_pkg for disk-growth test");

    let key_path = images_dir.join("device_secret_key.bin");
    factory_builder::ensure_device_secret_key(&key_path).expect("ensure_device_secret_key");

    // Start with a 4 MiB (8,192-sector) AHCI disk -> formats CTTLPGS1 v1.
    let ahci_disk = images_dir.join("ahci_grow.img");
    std::fs::write(&ahci_disk, vec![0u8; 4 * 1024 * 1024]).expect("init 4 MiB ahci_grow.img");

    let run_ahci_boot = |commands: &[&str]| -> (String, bool) {
        let mut qproc = Command::new(&qemu)
            .args(smoke_accel_args())
            .arg("-cpu")
            .arg(PINNED_QEMU_CPU_MODEL)
            .args(["-smp", "4"])
            .arg("-fw_cfg")
            .arg(format!(
                "name={},file={}",
                factory_builder::FW_CFG_DEVICE_KEY_NAME,
                key_path.display()
            ))
            .arg("-drive")
            .arg(format!("format=raw,file={},if=ide", bios.display()))
            .arg("-drive")
            .arg(format!(
                "if=none,id=ahd0,format=raw,file={}",
                ahci_disk.display()
            ))
            .args(["-device", "ahci,id=ahci0", "-device", "ide-hd,drive=ahd0,bus=ahci0.0"])
            .args([
                "-serial",
                "stdio",
                "-display",
                "none",
                "-no-reboot",
                "-m",
                "256M",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn disk-growth QEMU");

        let mut stdout = qproc.stdout.take().expect("disk-growth qemu stdout");
        let mut stdin = qproc.stdin.take().expect("disk-growth qemu stdin");
        let buf = Arc::new(Mutex::new(String::new()));
        let buf_bg = Arc::clone(&buf);
        let reader = std::thread::spawn(move || {
            let mut chunk = [0u8; 512];
            while let Ok(n) = stdout.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if let Ok(mut g) = buf_bg.lock() {
                    g.push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
            }
        });

        let deadline = Instant::now() + Duration::from_secs(75);
        let mut sent = false;
        let mut reached = false;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(80));
            let snap = buf.lock().map(|g| g.clone()).unwrap_or_default();
            if snap.contains("CUTTLE-TE PANIC") {
                break;
            }
            if !sent && snap.contains("cuttle> ") {
                std::thread::sleep(Duration::from_millis(50));
                for c in commands {
                    let prompts_before = buf
                        .lock()
                        .map(|g| g.matches("cuttle> ").count())
                        .unwrap_or(0);
                    let payload = format!("{c}\n");
                    for ch in payload.as_bytes().chunks(8) {
                        let _ = stdin.write_all(ch);
                        let _ = stdin.flush();
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    if !matches!(*c, "halt" | "reboot" | "poweroff") {
                        let wait_until = Instant::now() + Duration::from_secs(15);
                        while Instant::now() < wait_until {
                            let cur = buf
                                .lock()
                                .map(|g| g.matches("cuttle> ").count())
                                .unwrap_or(0);
                            if cur > prompts_before {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
                sent = true;
            }
            if sent && snap.contains("system halting...") {
                reached = true;
                break;
            }
        }
        drop(stdin);
        let _ = qproc.kill();
        let _ = qproc.wait();
        let _ = reader.join();
        let log = buf
            .lock()
            .map(|g| g.replace("\r\n", "\n"))
            .unwrap_or_default();
        (log, reached)
    };

    // Boot #1 on 4 MiB disk: write SQL + VFS state on CTTLPGS1 v1.
    let (log1, ok1) = run_ahci_boot(&[
        "sql CREATE TABLE grow_t (id INT, note TEXT)",
        "sql INSERT INTO grow_t VALUES (1, 'written-on-4mib-v1')",
        "write /var/grow_v1.txt v1-4mib-payload",
        "sync",
        "halt",
    ]);
    assert!(
        ok1
            && log1.contains("AHCI_HW identify OK sectors=8192")
            && log1.contains("INSERT 1")
            && log1.contains("wrote 16 bytes to /var/grow_v1.txt")
            && log1.contains("sync: ok ")
            && !log1.contains("STORAGE FAULT")
            && !log1.contains("CUTTLE-TE PANIC"),
        "Disk-growth Boot #1 (4 MiB v1) failed!\n{log1}"
    );

    // Confirm raw on-disk superblock at LBA 2048/2049 is CTTLPGS1 v1 (`ver == 1`, reserved `sec[52..56] == [0; 4]`).
    let raw_v1 = std::fs::read(&ahci_disk).expect("read 4 MiB ahci_grow.img");
    assert_eq!(raw_v1.len(), 4 * 1024 * 1024);
    let found_v1_sb = [2048usize, 2049usize].into_iter().any(|lba| {
        let off = lba * 512;
        let sec = &raw_v1[off..off + 512];
        let ver = u16::from_le_bytes([sec[8], sec[9]]);
        &sec[0..8] == b"CTTLPGS1" && ver == 1 && sec[52..56] == [0u8; 4]
    });
    assert!(
        found_v1_sb,
        "4 MiB disk did not commit a CTTLPGS1 format v1 superblock (ver=1, reserved bytes [52..56]=0)!"
    );

    // Grow the backing disk image past the 8 MiB v1->v2 boundary (4 MiB -> 12 MiB).
    let grow_file = std::fs::OpenOptions::new()
        .write(true)
        .open(&ahci_disk)
        .expect("open ahci_grow.img for growth");
    grow_file
        .set_len(12 * 1024 * 1024)
        .expect("grow ahci_grow.img to 12 MiB");
    drop(grow_file);

    // Boot #2 on grown 12 MiB disk: read-first superblock recovery MUST restore all v1 SQL/VFS
    // intact without STORAGE FAULT, and allow subsequent durable commits on the resized disk.
    let (log2, ok2) = run_ahci_boot(&[
        "sql SELECT * FROM grow_t",
        "cat /var/grow_v1.txt",
        "sql INSERT INTO grow_t VALUES (2, 'after-12mib-grow')",
        "write /var/grow_v2.txt post-growth-payload",
        "sync",
        "halt",
    ]);
    assert!(
        ok2
            && log2.contains("AHCI_HW identify OK sectors=24576")
            && log2.contains("CONTINUITY resume OK")
            && log2.contains("SHELL resume OK")
            && log2.contains("1|written-on-4mib-v1")
            && log2.contains("v1-4mib-payload")
            && log2.contains("INSERT 1")
            && log2.contains("wrote 20 bytes to /var/grow_v2.txt")
            && log2.contains("sync: ok ")
            && !log2.contains("STORAGE FAULT")
            && !log2.contains("CUTTLE-TE PANIC"),
        "Disk-growth Boot #2 (4 MiB -> 12 MiB read-first recovery) failed!\n{log2}"
    );

    // Boot #3 on grown 12 MiB disk: verify BOTH pre-growth v1 and post-growth writes persist.
    let (log3, ok3) = run_ahci_boot(&[
        "sql SELECT * FROM grow_t",
        "cat /var/grow_v1.txt",
        "cat /var/grow_v2.txt",
        "halt",
    ]);
    let _ = std::fs::remove_dir_all(&images_dir);
    assert!(
        ok3
            && log3.contains("AHCI_HW identify OK sectors=24576")
            && log3.contains("CONTINUITY resume OK")
            && log3.contains("SHELL resume OK")
            && log3.contains("1|written-on-4mib-v1")
            && log3.contains("2|after-12mib-grow")
            && log3.contains("v1-4mib-payload")
            && log3.contains("post-growth-payload")
            && !log3.contains("STORAGE FAULT")
            && !log3.contains("CUTTLE-TE PANIC"),
        "Disk-growth Boot #3 (post-growth persistence) failed!\n{log3}"
    );
    eprintln!(
        "smoke[disk-growth]: 4 MiB CTTLPGS1 v1 -> 12 MiB live disk resize read-first recovery + 3-boot persistence PASSED"
    );
}

#[test]
fn workspace_root_has_kernel_and_pkg_dirs() {
    // Cheap non-ignored test: at least confirm the directory layout is
    // intact. Useful so we catch a missing kernel crate even when
    // QEMU itself is unavailable.
    let root = workspace_root();
    let _ = Path::new(&root);
    for name in ["target_enterprise_kernel", "factory_builder_pkg"] {
        let p = root.join(name);
        if !p.exists() {
            // Don't fail — these are deliberately optional / on-disk
            // artifacts that may be cleaned. But emit a hint so
            // operators investigating the smoke skip know why.
            eprintln!("note: {} missing at {}", name, p.display());
        }
    }
}

#[test]
fn required_banners_include_https_up_with_rdrand_and_provisioned() {
    assert!(REQUIRED_BANNERS.contains(
        &"HTTPS UP port=443 tls13=rustls entropy=rdrand provisioned=1 cert_sha256="
    ));
    assert!(REQUIRED_BANNERS.contains(
        &"HTTPS compose OK slots=64 port=443 tls13=rustls bytes=882 sha=83e47624"
    ));
    assert!(REQUIRED_BANNERS.contains(
        &"RING3_ENTERPRISE OK spawn=1 pipe=1 mmap_wx=1 cap_drop=1 waitpid=1 leak=0"
    ));
}

#[test]
fn find_qemu_searches_path_portably() {
    let dir = std::env::temp_dir().join(format!(
        "cuttle_find_qemu_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Create a portable Unix-style `qemu-system-x86_64` (no `.exe` extension)
    // and verify `find_qemu_in_path_var` locates it via `std::env::split_paths`.
    let fake_qemu = dir.join("qemu-system-x86_64");
    std::fs::write(&fake_qemu, b"#!/bin/sh\n").unwrap();
    let path_joined = std::env::join_paths([&dir]).unwrap();
    let found = find_qemu_in_path_var(Some(&path_joined))
        .expect("find_qemu_in_path_var must locate qemu-system-x86_64 on PATH without `where`");
    assert_eq!(found, fake_qemu);
    let _ = std::fs::remove_dir_all(&dir);
}
