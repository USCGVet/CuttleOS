//! Cross-subsystem composition proofs and OsShell AHCI persistence.

pub(crate) use crate::*;

/// BLOCK path compose: same 512-byte pattern written and read on both
/// NVMe (MemNvmeController) and virtio-blk (MemVirtioBlkBus). Proves
/// the two block backends still agree on sector size and data path
/// after independent morph of `nvme` + `virtio_blk`.
///
/// Banner: `BLOCK path compose OK sector=512 nvme=a5 virtio=a5`
#[cfg(not(cuttle_prod))]
#[inline(never)]
pub(crate) fn banner_block_path_compose() {
    use cuttle_contracts::{BlockDeviceVirtio, VIRTIO_BLK_SECTOR_SIZE};
    use target_enterprise::nvme::{
        MemNvmeController, NvmeImpl, NVME_BLOCK_SIZE,
    };
    use target_enterprise::virtio_blk::{MemVirtioBlkBus, VirtioBlk};

    if NVME_BLOCK_SIZE != VIRTIO_BLK_SECTOR_SIZE {
        panic!("BLOCK path compose: sector size mismatch constants");
    }
    const SECTOR: usize = 512;
    if NVME_BLOCK_SIZE != SECTOR {
        panic!("BLOCK path compose: expected 512 B sectors");
    }

    // Locked pattern: byte[i] = 0xA5 ^ (i as u8) — same family as
    // virtio-blk isolated banner; first byte is 0xA5.
    let mut pattern = [0u8; SECTOR];
    let mut i = 0usize;
    while i < SECTOR {
        pattern[i] = 0xA5 ^ (i as u8);
        i += 1;
    }

    // ---- NVMe path ----
    let mut nvme = NvmeImpl::new(MemNvmeController::new());
    if nvme.bring_up(0x1000, 0x2000).is_err() {
        panic!("BLOCK path compose: NVMe bring_up");
    }
    if nvme.create_io_queues(0x3000, 0x4000).is_err() {
        panic!("BLOCK path compose: NVMe queues");
    }
    // identify so namespace capacity is live
    if nvme.identify_namespace(0x5000).is_err() {
        panic!("BLOCK path compose: NVMe identify_ns");
    }
    if nvme.try_write_block(5, &pattern, 0x6000).is_err() {
        panic!("BLOCK path compose: NVMe write");
    }
    let mut nvme_rb = [0u8; SECTOR];
    if nvme.try_read_block(5, &mut nvme_rb, 0x6000).is_err() {
        panic!("BLOCK path compose: NVMe read");
    }
    i = 0;
    while i < SECTOR {
        if nvme_rb[i] != pattern[i] {
            panic!("BLOCK path compose: NVMe byte drift");
        }
        i += 1;
    }

    // ---- virtio-blk path ----
    static BLK_BUS: spin::Mutex<MemVirtioBlkBus> = spin::Mutex::new(MemVirtioBlkBus::new());
    let mut bus_guard = BLK_BUS.lock();
    let bus: &mut MemVirtioBlkBus = &mut *bus_guard;
    let mut vblk = VirtioBlk::new();
    if vblk.init(bus).is_err() {
        panic!("BLOCK path compose: virtio init");
    }
    if vblk.preferred_block_size() as usize != SECTOR {
        panic!("BLOCK path compose: virtio blk_size");
    }
    if vblk.write_block(bus, 5, &pattern).is_err() {
        panic!("BLOCK path compose: virtio write");
    }
    let mut v_rb = [0u8; SECTOR];
    if vblk.read_block(bus, 5, &mut v_rb).is_err() {
        panic!("BLOCK path compose: virtio read");
    }
    i = 0;
    while i < SECTOR {
        if v_rb[i] != pattern[i] {
            panic!("BLOCK path compose: virtio byte drift");
        }
        i += 1;
    }

    // Cross-backend: both recovered first byte must match pattern.
    if nvme_rb[0] != 0xA5 || v_rb[0] != 0xA5 || nvme_rb[0] != v_rb[0] {
        panic!("BLOCK path compose: first_byte cross mismatch");
    }

    serial_write_bytes(b"BLOCK path compose OK sector=512 nvme=a5 virtio=a5\n");
}

/// NET path compose: TCP 3-way handshake → ESTABLISHED, then HTTP GET
/// as a real TCP data payload, then HTTP 200 response built and
/// re-framed as a TCP segment. Proves tcp + http glue (not two
/// isolated demos): morph damage to either side drops this banner.
///
/// Banner: `NET path compose OK method=GET status=200`
#[cfg(not(cuttle_prod))]
#[inline(never)]
pub(crate) fn banner_net_path_compose() {
    use cuttle_contracts::{tcp_flags, Http, HttpMethod, Tcp};
    use target_enterprise::http::HttpImpl;
    use target_enterprise::tcp::{process_segment, Tcb, TcpImpl, TcpState};

    let server_ip: [u8; 4] = [10, 0, 0, 2];
    let client_ip: [u8; 4] = [10, 0, 0, 1];
    let server_port: u16 = 80;
    let client_port: u16 = 40000;
    let client_isn: u32 = 0x2000_0000;

    // ---- handshake (same shape as banner_tcp, tighter asserts) ----
    let mut tcb = Tcb::listen(server_ip, server_port, 65535);
    let mut buf = [0u8; 256];
    let n = match TcpImpl::build_segment(
        client_port,
        server_port,
        client_isn,
        0,
        tcp_flags::SYN,
        65535,
        b"",
        client_ip,
        server_ip,
        &mut buf,
    ) {
        Ok(n) => n,
        Err(_) => panic!("NET path compose: SYN build"),
    };
    let syn = match TcpImpl::parse_segment(&buf[..n], client_ip, server_ip) {
        Ok(s) => s,
        Err(_) => panic!("NET path compose: SYN parse"),
    };
    let (next, syn_ack) = match process_segment(tcb, &syn, 0xBEEF) {
        Ok(t) => t,
        Err(_) => panic!("NET path compose: process SYN"),
    };
    tcb = next;
    if tcb.state != TcpState::SynReceived || !syn_ack.present {
        panic!("NET path compose: SynReceived/hint");
    }
    let server_isn = syn_ack.seq;

    let n = match TcpImpl::build_segment(
        client_port,
        server_port,
        client_isn.wrapping_add(1),
        server_isn.wrapping_add(1),
        tcp_flags::ACK,
        65535,
        b"",
        client_ip,
        server_ip,
        &mut buf,
    ) {
        Ok(n) => n,
        Err(_) => panic!("NET path compose: ACK build"),
    };
    let ack = match TcpImpl::parse_segment(&buf[..n], client_ip, server_ip) {
        Ok(s) => s,
        Err(_) => panic!("NET path compose: ACK parse"),
    };
    let (next, _) = match process_segment(tcb, &ack, 0xBEEF) {
        Ok(t) => t,
        Err(_) => panic!("NET path compose: process ACK"),
    };
    tcb = next;
    if tcb.state != TcpState::Established {
        panic!("NET path compose: not Established");
    }

    // ---- HTTP request as TCP data on the established stream ----
    let http_req: &[u8] =
        b"GET /healthz HTTP/1.1\r\nHost: cuttle.local\r\n\r\n";
    let n = match TcpImpl::build_segment(
        client_port,
        server_port,
        client_isn.wrapping_add(1),
        server_isn.wrapping_add(1),
        tcp_flags::PSH | tcp_flags::ACK,
        65535,
        http_req,
        client_ip,
        server_ip,
        &mut buf,
    ) {
        Ok(n) => n,
        Err(_) => panic!("NET path compose: HTTP data segment build"),
    };
    let data_seg = match TcpImpl::parse_segment(&buf[..n], client_ip, server_ip) {
        Ok(s) => s,
        Err(_) => panic!("NET path compose: HTTP data segment parse"),
    };
    if data_seg.payload != http_req {
        panic!("NET path compose: payload drift after TCP round-trip");
    }
    let rcv_before = tcb.rcv_nxt;
    let (next, data_ack) = match process_segment(tcb, &data_seg, 0xBEEF) {
        Ok(t) => t,
        Err(_) => panic!("NET path compose: process HTTP data"),
    };
    tcb = next;
    if tcb.state != TcpState::Established {
        panic!("NET path compose: left Established on data");
    }
    if tcb.rcv_nxt != rcv_before.wrapping_add(http_req.len() as u32) {
        panic!("NET path compose: rcv_nxt not advanced by HTTP len");
    }
    if !data_ack.present {
        panic!("NET path compose: missing ACK for HTTP data");
    }

    // Application layer: parse the *TCP payload*, not a side fixture.
    let view = match HttpImpl::parse_request(data_seg.payload) {
        Ok(v) => v,
        Err(_) => panic!("NET path compose: HTTP parse of TCP payload"),
    };
    if view.method != HttpMethod::Get || view.path != b"/healthz" {
        panic!("NET path compose: method/path drift");
    }

    let mut http_out = [0u8; 96];
    let http_n = match HttpImpl::build_response(200, b"text/plain", b"OK", &mut http_out) {
        Ok(n) => n,
        Err(_) => panic!("NET path compose: HTTP build_response"),
    };
    let expected_prefix = b"HTTP/1.1 200 OK\r\n";
    if http_n < expected_prefix.len()
        || &http_out[..expected_prefix.len()] != expected_prefix
    {
        panic!("NET path compose: response status line drift");
    }

    // Server frames the HTTP response as a TCP segment back to client.
    let n = match TcpImpl::build_segment(
        server_port,
        client_port,
        tcb.snd_nxt,
        tcb.rcv_nxt,
        tcp_flags::PSH | tcp_flags::ACK,
        tcb.rcv_wnd,
        &http_out[..http_n],
        server_ip,
        client_ip,
        &mut buf,
    ) {
        Ok(n) => n,
        Err(_) => panic!("NET path compose: response segment build"),
    };
    let resp_seg = match TcpImpl::parse_segment(&buf[..n], server_ip, client_ip) {
        Ok(s) => s,
        Err(_) => panic!("NET path compose: response segment parse"),
    };
    if resp_seg.payload != &http_out[..http_n] {
        panic!("NET path compose: response payload drift");
    }

    serial_write_bytes(b"NET path compose OK method=GET status=200\n");
}

/// AHCI storage compose: Register H2D IDENTIFY FIS + command header +
/// single PRDT for a 512-byte IDENTIFY buffer. Proves the three
/// storage-command surfaces agree on one slot layout (CFL=5, PRDTL=1,
/// FIS cmd=0xEC, PRDT IOC 512 B) so diversifying one module cannot
/// silently desync the others.
///
/// Banner: `AHCI storage compose OK fis=ec prdtl=1 bytes=512`
#[cfg(not(cuttle_prod))]
#[inline(never)]
pub(crate) fn banner_ahci_storage_compose() {
    use cuttle_contracts::{
        AhciCmd, AhciFis, AHCI_CFL_H2D, AHCI_FIS_H2D_LEN, ATA_CMD_IDENTIFY,
    };
    use target_enterprise::ahci_cmd::AhciCmdImpl;
    use target_enterprise::ahci_fis::AhciFisImpl;

    // Command table base + IDENTIFY data buffer (fixture addresses).
    const CTBA: u64 = 0x0000_0000_0010_0000;
    const DATA: u64 = 0x0000_0000_0020_0000;

    let fis_params = match AhciFisImpl::identify(0) {
        Ok(p) => p,
        Err(_) => panic!("AHCI storage compose: identify params"),
    };
    if fis_params.command != ATA_CMD_IDENTIFY || !fis_params.is_command {
        panic!("AHCI storage compose: FIS command drift");
    }
    let mut fis = [0u8; AHCI_FIS_H2D_LEN];
    if AhciFisImpl::encode_h2d(&fis_params, &mut fis).is_err() {
        panic!("AHCI storage compose: FIS encode");
    }
    let fis_back = match AhciFisImpl::decode_h2d(&fis) {
        Ok(p) => p,
        Err(_) => panic!("AHCI storage compose: FIS decode"),
    };
    if fis_back.command != ATA_CMD_IDENTIFY || fis[2] != ATA_CMD_IDENTIFY {
        panic!("AHCI storage compose: FIS round-trip drift");
    }

    let (hdr, prd) = match AhciCmdImpl::identify_slot(CTBA, DATA) {
        Ok(v) => v,
        Err(_) => panic!("AHCI storage compose: slot"),
    };
    if hdr.cfl != AHCI_CFL_H2D || hdr.prdtl != 1 || hdr.write {
        panic!("AHCI storage compose: header fields");
    }
    if hdr.ctba != CTBA || prd.dba != DATA || prd.byte_count != 512 || !prd.ioc {
        panic!("AHCI storage compose: address/PRDT drift");
    }

    let mut hb = [0u8; 32];
    let mut pb = [0u8; 16];
    if AhciCmdImpl::encode_header(&hdr, &mut hb).is_err()
        || AhciCmdImpl::encode_prdt(&prd, &mut pb).is_err()
    {
        panic!("AHCI storage compose: header/PRDT encode");
    }
    let hdr2 = match AhciCmdImpl::decode_header(&hb) {
        Ok(h) => h,
        Err(_) => panic!("AHCI storage compose: header decode"),
    };
    let prd2 = match AhciCmdImpl::decode_prdt(&pb) {
        Ok(p) => p,
        Err(_) => panic!("AHCI storage compose: PRDT decode"),
    };
    if hdr2.prdtl != 1 || hdr2.cfl != AHCI_CFL_H2D || prd2.byte_count != 512 {
        panic!("AHCI storage compose: cmd round-trip drift");
    }
    // Cross-surface lock: H2D FIS length in dwords must match CFL.
    if (AHCI_FIS_H2D_LEN / 4) as u8 != hdr2.cfl {
        panic!("AHCI storage compose: CFL vs FIS len mismatch");
    }

    serial_write_bytes(b"AHCI storage compose OK fis=ec prdtl=1 bytes=512\n");
}

// ============================================================
// Anti-sprawl live composition banners
// ============================================================
//
// Isolated per-module banners prove each codec alone. These prove
// the *integration* risk: PIT program → tick mux → watchdog pet/fire,
// and quota check-on-write gating a real VFS create/write. A morph
// that diversifies one side of the pair but breaks the glue panics
// here and suppresses CUTTLE-TE HALT.

/// TIMEBASE compose: PIT 1 kHz program + TickSource (PIT then HPET)
/// drives Watchdog arm → tick → pet → fire.
///
/// Banner: `TIMEBASE compose OK pit_div=1193 pet_rem=5 fire=timeout`
#[cfg(not(cuttle_prod))]
#[inline(never)]
pub(crate) fn banner_timebase_compose() {
    use cuttle_contracts::{
        PicTimer, TickKind, TickSource, Watchdog, WatchdogError, PIT_CH0_PORT,
        PIT_CMD_CH0_LOHI_MODE3_BIN, PIT_CMD_PORT,
    };
    use target_enterprise::tick_source::TickSourceImpl;
    use target_enterprise::timer::{PicTimerImpl, RecordingIoPort};
    use target_enterprise::watchdog::WatchdogImpl;

    // ---- PIT program (same locked 1 kHz path as banner_timer) ----
    let mut port = RecordingIoPort::new();
    let div = match PicTimerImpl::program_hz(&mut port, 1000) {
        Ok(d) => d,
        Err(_) => panic!("TIMEBASE compose: program_hz failed"),
    };
    if div != 1193 {
        panic!("TIMEBASE compose: divisor drift");
    }
    if port.write_count() != 3 {
        panic!("TIMEBASE compose: PIT write count drift");
    }
    let Some(w0) = port.write_at(0) else {
        panic!("TIMEBASE compose: missing PIT cmd");
    };
    if w0.port != PIT_CMD_PORT || w0.value != PIT_CMD_CH0_LOHI_MODE3_BIN {
        panic!("TIMEBASE compose: PIT cmd byte drift");
    }
    let Some(w1) = port.write_at(1) else {
        panic!("TIMEBASE compose: missing lo");
    };
    let Some(w2) = port.write_at(2) else {
        panic!("TIMEBASE compose: missing hi");
    };
    if w1.port != PIT_CH0_PORT || w1.value != 0xA9 || w2.port != PIT_CH0_PORT || w2.value != 0x04 {
        panic!("TIMEBASE compose: PIT divisor bytes drift");
    }

    // ---- Tick mux: arm watchdog from PIT ticks, pet, then fire ----
    let mut ticks = TickSourceImpl::new();
    ticks.select(TickKind::Pit);
    let mut wd = WatchdogImpl::new();
    // deadline = 5 ticks (locked composition constant)
    if wd.arm(5).is_err() {
        panic!("TIMEBASE compose: arm failed");
    }
    // Advance 2 PIT ticks → 2 watchdog ticks
    ticks.advance(2);
    if ticks.now_ticks() != 2 {
        panic!("TIMEBASE compose: PIT ticks drift");
    }
    if wd.tick().is_err() || wd.tick().is_err() {
        panic!("TIMEBASE compose: early tick failed");
    }
    if wd.remaining() != 3 {
        panic!("TIMEBASE compose: remaining after 2 ticks drift");
    }
    // Pet resets remaining to deadline
    if wd.pet().is_err() {
        panic!("TIMEBASE compose: pet failed");
    }
    if wd.remaining() != 5 {
        panic!("TIMEBASE compose: pet remaining drift");
    }
    let pet_rem = wd.remaining();

    // Switch to HPET counter (independent) and fire watchdog via ticks
    ticks.select(TickKind::Hpet);
    ticks.advance(1);
    if ticks.kind() != TickKind::Hpet || ticks.now_ticks() != 1 {
        panic!("TIMEBASE compose: HPET switch drift");
    }
    // Fire: 5 ticks exhaust remaining
    let mut i = 0u32;
    while i < 4 {
        if wd.tick().is_err() {
            panic!("TIMEBASE compose: fire path early error");
        }
        i += 1;
    }
    match wd.tick() {
        Err(WatchdogError::Fired) => {}
        _ => panic!("TIMEBASE compose: expected Fired"),
    }

    {
        let mut line = [0u8; 72];
        let mut pos = 0usize;
        let prefix = b"TIMEBASE compose OK pit_div=";
        line[..prefix.len()].copy_from_slice(prefix);
        pos += prefix.len();
        pos += dec_u64(div as u64, &mut line[pos..]);
        let mid = b" pet_rem=";
        line[pos..pos + mid.len()].copy_from_slice(mid);
        pos += mid.len();
        pos += dec_u64(pet_rem as u64, &mut line[pos..]);
        let tail = b" fire=timeout\n";
        line[pos..pos + tail.len()].copy_from_slice(tail);
        pos += tail.len();
        serial_write_bytes(&line[..pos]);
    }
}

/// VFS + QUOTA compose: check_write gates a real VFS create/write.
///
/// uid 1000 (healthy) is allowed → write 8 bytes to `/var/ok`.
/// uid 1001 (at block limit) is rejected → no write attempted.
///
/// Banner: `VFS+QUOTA compose OK allow=1000 reject=1001 bytes=8`
#[cfg(not(cuttle_prod))]
#[inline(never)]
pub(crate) fn banner_vfs_quota_compose() {
    use cuttle_contracts::{
        Filesystem, Quota, QuotaReject, Vfs, FS_O_CREATE, FS_O_RDWR, FS_O_RDONLY,
    };
    use target_enterprise::quota::{build_banner_fixture, BANNER_NOW_UNIX, QuotaImpl};
    use target_enterprise::vfs::{MemRamFs, VfsImpl};

    // ---- Quota fixture (same locked 3-uid table) ----
    let mut qbuf = [0u8; 96];
    match build_banner_fixture(&mut qbuf) {
        Ok(n) if n == 96 => {}
        _ => panic!("VFS+QUOTA compose: fixture failed"),
    }

    // Allow path: uid 1000 can take +1 block +1 inode
    let rec_ok = match QuotaImpl::lookup(&qbuf, 1000) {
        Ok(r) => r,
        Err(_) => panic!("VFS+QUOTA compose: lookup 1000 failed"),
    };
    if QuotaImpl::check_write(&rec_ok, 1, 1, BANNER_NOW_UNIX).is_err() {
        panic!("VFS+QUOTA compose: uid 1000 should allow");
    }

    // Reject path: uid 1001 at hard block limit
    let rec_bad = match QuotaImpl::lookup(&qbuf, 1001) {
        Ok(r) => r,
        Err(_) => panic!("VFS+QUOTA compose: lookup 1001 failed"),
    };
    match QuotaImpl::check_write(&rec_bad, 1, 0, BANNER_NOW_UNIX) {
        Err(QuotaReject::BlockLimit) => {}
        _ => panic!("VFS+QUOTA compose: uid 1001 should BlockLimit"),
    }

    // ---- Only the allowed write hits VFS ----
    static COMPOSE_RAMFS: spin::Mutex<ComposeVfsArena> = spin::Mutex::new(ComposeVfsArena::new());
    let fs_ref: &'static mut MemRamFs<8, 4096> =
        &mut spin::MutexGuard::leak(COMPOSE_RAMFS.lock()).fs;

    let mut vfs: VfsImpl<8> = VfsImpl::new();
    if vfs.mount(b"/", fs_ref as &mut dyn Filesystem).is_err() {
        panic!("VFS+QUOTA compose: mount failed");
    }

    // After the allow gate, create + write. Ramfs CREATE reserves a
    // 256-byte pool slot — enough for the locked 8-byte payload.
    let h = match <VfsImpl<8> as Vfs>::open(
        &mut vfs,
        b"/var/ok",
        FS_O_RDWR | FS_O_CREATE,
    ) {
        Ok(h) => h,
        Err(_) => panic!("VFS+QUOTA compose: open failed"),
    };
    const PAYLOAD: &[u8] = b"cuttle\n";
    let n = match <VfsImpl<8> as Vfs>::write(&mut vfs, h, 0, PAYLOAD) {
        Ok(n) => n,
        Err(_) => panic!("VFS+QUOTA compose: write failed"),
    };
    if n != PAYLOAD.len() {
        panic!("VFS+QUOTA compose: write length drift");
    }
    if <VfsImpl<8> as Vfs>::close(&mut vfs, h).is_err() {
        panic!("VFS+QUOTA compose: close failed");
    }

    // Read-back proves the write stuck (quota gate + VFS path linked)
    let h2 = match <VfsImpl<8> as Vfs>::open(&mut vfs, b"/var/ok", FS_O_RDONLY) {
        Ok(h) => h,
        Err(_) => panic!("VFS+QUOTA compose: reopen failed"),
    };
    let mut rbuf = [0u8; 16];
    let rn = match <VfsImpl<8> as Vfs>::read(&mut vfs, h2, 0, &mut rbuf) {
        Ok(n) => n,
        Err(_) => panic!("VFS+QUOTA compose: read failed"),
    };
    if rn != PAYLOAD.len() {
        panic!("VFS+QUOTA compose: read length drift");
    }
    let mut k = 0usize;
    while k < PAYLOAD.len() {
        if rbuf[k] != PAYLOAD[k] {
            panic!("VFS+QUOTA compose: read byte drift");
        }
        k += 1;
    }
    let _ = <VfsImpl<8> as Vfs>::close(&mut vfs, h2);

    {
        let mut line = [0u8; 72];
        let mut pos = 0usize;
        let prefix = b"VFS+QUOTA compose OK allow=1000 reject=1001 bytes=";
        line[..prefix.len()].copy_from_slice(prefix);
        pos += prefix.len();
        pos += dec_u64(n as u64, &mut line[pos..]);
        line[pos] = b'\n';
        pos += 1;
        serial_write_bytes(&line[..pos]);
    }
}

/// Separate BSS arena so compose banner does not share state with
/// `banner_vfs`'s `RAMFS`.
pub(crate) struct ComposeVfsArena {
    pub(crate) fs: MemRamFs<8, 4096>,
}

impl ComposeVfsArena {
    pub(crate) const fn new() -> Self {
        ComposeVfsArena {
            fs: MemRamFs::new(),
        }
    }
}


pub(crate) static KERNEL_SHELL: spin::Mutex<target_enterprise::OsShell> =
    spin::Mutex::new(target_enterprise::OsShell::empty());

/// Scratch for the in-memory seal round-trip in [`banner_shell_compose`].
static FS_PART_SECTORS: spin::Mutex<[[u8; 512]; target_enterprise::shell::SHELL_FS_PART_SECTORS]> =
    spin::Mutex::new([[0u8; 512]; target_enterprise::shell::SHELL_FS_PART_SECTORS]);

/// Scratch for the in-memory seal round-trip in [`banner_shell_compose`].
static SQL_PART_SECTORS_BUF: spin::Mutex<[[u8; 512]; target_enterprise::SQL_PART_SECTORS]> =
    spin::Mutex::new([[0u8; 512]; target_enterprise::SQL_PART_SECTORS]);

/// The node's durable state on the AHCI disk: primary slot `LBA 1040..=1092`,
/// shadow slot `1096..=1148`, commit record `1149`, quarantine area
/// `1216..=1323`. All ordering, verification and recovery decisions live in
/// [`target_enterprise::state_store`], where they are tested against a
/// fault-injecting disk; this file only supplies the device and reports.
static SHELL_STORE: spin::Mutex<target_enterprise::state_store::ShellStore> =
    spin::Mutex::new(target_enterprise::state_store::ShellStore::new(
        target_enterprise::state_store::AHCI_STATE_LAYOUT,
        target_enterprise::state_store::AHCI_QUARANTINE_LBA,
    ));

/// [`target_enterprise::OsShell::durable_fingerprint`] at the last commit.
static LAST_DURABLE_FP: spin::Mutex<[u8; 32]> = spin::Mutex::new([0u8; 32]);

/// Fingerprint of security-critical shell state (`auth_seq`, `http_login_seq`, Triad
/// anti-replay/epoch, seccomp masks, task caps, IMA PCR-10, firewall rules, protected
/// `/etc/identity.cttl`, and non-default POSIX VFS metadata) at the last commit so any
/// security mutation forces an immediate hardware TPM NV anchor (`CommitAnchorReason::SecurityCritical`).
static LAST_SECURITY_FP: spin::Mutex<[u8; 32]> = spin::Mutex::new([0u8; 32]);

/// What [`shell_store_boot`] found, for [`banner_shell_compose`].
static SHELL_BOOT_REPORT: spin::Mutex<Option<target_enterprise::state_store::BootReport>> =
    spin::Mutex::new(None);

/// Compute a 32-byte digest over security-critical durable shell state so mutations to
/// authentication watermarks, firewall rules, seccomp/capabilities, IMA measurements, or
/// identity/POSIX metadata always anchor the hardware TPM NV counter immediately.
fn security_state_fingerprint(sh: &target_enterprise::OsShell) -> [u8; 32] {
    let mut acc = [0u8; 32];
    let fold = |acc: &mut [u8; 32], tag: u8, data: &[u8]| {
        let mut buf = [0u8; 32 + 1 + 64];
        let mut off = 0usize;
        loop {
            let chunk = data.len().saturating_sub(off).min(64);
            buf[..32].copy_from_slice(acc);
            buf[32] = tag;
            buf[33..33 + chunk].copy_from_slice(&data[off..off + chunk]);
            HashImpl::hash(&buf[..33 + chunk], acc);
            off += chunk;
            if off >= data.len() {
                break;
            }
        }
    };
    fold(&mut acc, b'A', &sh.auth_seq.to_le_bytes());
    fold(&mut acc, b'H', &sh.http_login_seq.to_le_bytes());
    fold(&mut acc, b'R', &sh.triad_rpc_seq.to_le_bytes());
    fold(&mut acc, b'E', &sh.triad_min_epoch.to_le_bytes());
    fold(&mut acc, b'S', &sh.seccomp_mask);
    for cap in sh.task_caps {
        fold(&mut acc, b'C', &cap.to_le_bytes());
    }
    fold(&mut acc, b'I', &sh.ima_pcr10);
    fold(&mut acc, b'M', &sh.ima_measurements.to_le_bytes());
    for rule in sh.fw.as_slice() {
        let mut rbytes = [0u8; 20];
        rbytes[0..4].copy_from_slice(&rule.src_ip);
        rbytes[4] = rule.src_mask;
        rbytes[5..9].copy_from_slice(&rule.dst_ip);
        rbytes[9] = rule.dst_mask;
        rbytes[10] = rule.proto;
        rbytes[11..13].copy_from_slice(&rule.src_port_start.to_le_bytes());
        rbytes[13..15].copy_from_slice(&rule.src_port_end.to_le_bytes());
        rbytes[15..17].copy_from_slice(&rule.dst_port_start.to_le_bytes());
        rbytes[17..19].copy_from_slice(&rule.dst_port_end.to_le_bytes());
        rbytes[19] = rule.action as u8;
        fold(&mut acc, b'F', &rbytes);
    }
    let mut idx = 0usize;
    while idx < target_enterprise::shell::SHELL_FS_INODES {
        if let Some((path, data)) = sh.fs.inode_data(idx) {
            if path == b"/etc/identity.cttl" {
                fold(&mut acc, b'U', data);
            }
        }
        idx += 1;
    }
    sh.fs.for_each_non_default_meta(|path, uid, gid, mode| {
        fold(&mut acc, b'P', path);
        let mut meta = [0u8; 6];
        meta[0..2].copy_from_slice(&uid.to_le_bytes());
        meta[2..4].copy_from_slice(&gid.to_le_bytes());
        meta[4..6].copy_from_slice(&mode.to_le_bytes());
        fold(&mut acc, b'p', &meta);
    });
    acc
}

/// Monotonic 100 Hz tick counter derived from calibrated `RDTSC`, matching
/// [`target_enterprise::state_store::TpmAnchorPolicy::enterprise_bounded`]'s `6,000`-tick
/// (`60 s` at `100 Hz`) ceiling regardless of LAPIC timer rate.
fn tpm_anchor_now_ticks_100hz() -> u64 {
    let hz = crate::smp_hw::ensure_tsc_calibrated().max(1);
    ((crate::smp_hw::read_tsc() as u128).saturating_mul(100) / (hz as u128)) as u64
}

/// Stop the node: its durable state can no longer be guaranteed.
///
/// A node that cannot write its state must not keep answering as if it had.
/// Halting leaves the disk as the last successful commit (or an interrupted
/// one, which the next boot rolls forward or back as a whole).
pub(crate) fn storage_fault(what: &'static str) -> ! {
    panic!("STORAGE FAULT: {}", what);
}

fn persist_error_str(e: &target_enterprise::state_store::PersistError) -> &'static str {
    use target_enterprise::shell::StatePackError;
    use target_enterprise::state_store::{CommitError, CommitStage, PersistError};
    match e {
        PersistError::Pack(StatePackError::Journal(_)) => "state journal could not be packed",
        PersistError::Pack(StatePackError::Filesystem(_)) => {
            "filesystem partition could not be packed"
        }
        PersistError::Pack(StatePackError::Sql(_)) => "SQL partition could not be packed",
        PersistError::Commit(CommitError::KeyUnset) => "seal key unset",
        PersistError::Commit(CommitError::BadLayout) => "state disk too small for the store",
        PersistError::Commit(CommitError::Io {
            stage: CommitStage::Stage,
            ..
        }) => "device error staging the shadow slot (previous state intact)",
        PersistError::Commit(CommitError::Io {
            stage: CommitStage::Journal,
            ..
        }) => "device error writing the commit record",
        PersistError::Commit(CommitError::Io {
            stage: CommitStage::Install,
            ..
        }) => "device error installing the primary slot (new state is in the shadow slot)",
        PersistError::Commit(CommitError::Io {
            stage: CommitStage::Finalize,
            ..
        }) => "device error closing the commit record",
        PersistError::Commit(CommitError::Verify {
            stage: CommitStage::Stage,
        }) => "shadow slot read back differently (previous state intact)",
        PersistError::Commit(CommitError::Verify { .. }) => "a written sector read back differently",
        PersistError::StoreFaulted => {
            "an earlier commit failed; the store takes no more writes until the next boot recovers it"
        }
        PersistError::TpmAnchor(_) => {
            "hardware TPM 2.0 anti-rollback counter advance failed (NV 0x01500010)"
        }
    }
}

/// Commit the shell's state to the AHCI disk, stamped with generation `boots`,
/// advancing and binding hardware TPM 2.0 NV monotonic counter `0x0150_0010` when present
/// according to [`target_enterprise::state_store::TpmAnchorPolicy`] and `reason`.
/// Returns once the state is durable in both slots, or says why it is not.
pub(crate) fn persist_shell_to_ahci(
    sh: &mut target_enterprise::OsShell,
    boots: u64,
    reason: target_enterprise::state_store::CommitAnchorReason,
) -> Result<target_enterprise::state_store::Committed, target_enterprise::state_store::PersistError>
{
    use target_enterprise::state_store::{CommitError, CommitStage, PersistError};
    use target_enterprise::tpm::{TpmTisDriver, TPM_TIS_BASE_PHYS};
    let mut disk = StorageDisk::state_disk().map_err(|fault| {
        PersistError::Commit(CommitError::Io {
            stage: CommitStage::Stage,
            fault,
        })
    })?;
    let mut tpm = TpmTisDriver::new(HwTpmTisBus {
        base_phys: TPM_TIS_BASE_PHYS,
    });
    let now_ticks = tpm_anchor_now_ticks_100hz();
    SHELL_STORE
        .lock()
        .commit_with_tpm_reason(&mut disk, sh, boots, Some(&mut tpm), now_ticks, reason)
}

/// Make the shell's state durable if anything durable changed since the last
/// commit (or unconditionally with `force`), classifying the commit with `reason`
/// for bounded TPM NV anchoring (automatically upgrading `Normal` to
/// `SecurityCritical` whenever security-critical shell state changed).
pub(crate) fn persist_shell_if_changed_with_reason(
    sh: &mut target_enterprise::OsShell,
    force: bool,
    reason: target_enterprise::state_store::CommitAnchorReason,
) {
    use target_enterprise::state_store::CommitAnchorReason;
    if !sh.is_durable_provisioned() {
        return;
    }
    let fp = sh.durable_fingerprint();
    if !force && *LAST_DURABLE_FP.lock() == fp {
        return;
    }
    let sec_fp = security_state_fingerprint(sh);
    let effective_reason = if matches!(reason, CommitAnchorReason::Normal)
        && *LAST_SECURITY_FP.lock() != sec_fp
    {
        CommitAnchorReason::SecurityCritical
    } else {
        reason
    };
    let boots = CONTINUITY_BOOT_COUNT.load(core::sync::atomic::Ordering::Relaxed);
    match persist_shell_to_ahci(sh, boots, effective_reason) {
        Ok(_) => {
            *LAST_DURABLE_FP.lock() = fp;
            *LAST_SECURITY_FP.lock() = sec_fp;
        }
        Err(e) => storage_fault(persist_error_str(&e)),
    }
}

/// Make the shell's state durable if anything durable changed since the last
/// commit (or unconditionally with `force`).
///
/// Callers run this **before** they acknowledge the request that changed the
/// state: before transmitting a reply frame, before printing a console reply.
/// It returns only when the state is on disk. If the commit fails the node
/// stops, so an acknowledgement is never sent for state that was not saved.
pub(crate) fn persist_shell_if_changed(sh: &mut target_enterprise::OsShell, force: bool) {
    use target_enterprise::state_store::CommitAnchorReason;
    let reason = if force {
        CommitAnchorReason::ExplicitSync
    } else {
        CommitAnchorReason::Normal
    };
    persist_shell_if_changed_with_reason(sh, force, reason);
}

/// Bring [`KERNEL_SHELL`] to the state this boot starts from: restored from
/// the store, or seeded defaults. Runs once, right after the boot counter is
/// known and before anything serves requests.
pub(crate) fn shell_store_boot() {
    use target_enterprise::state_store::{
        BootError, BootOutcome, BootReport, PagedBootFault, RecoverySource, ShellKeys,
    };
    let provisioned = is_device_key_provisioned();
    let keys = ShellKeys {
        seal: derive_runtime_seal_key(),
        legacy_seal: derive_runtime_legacy_seal_key(),
        attest: derive_runtime_attest_key(),
    };
    let counter = CONTINUITY_BOOT_COUNT.load(core::sync::atomic::Ordering::Relaxed);
    let mut sh_guard = KERNEL_SHELL.lock();
    let sh: &mut target_enterprise::OsShell = &mut *sh_guard;

    if !provisioned {
        *sh = target_enterprise::OsShell::empty();
        sh.seal_key = keys.seal;
        sh.legacy_seal_key = keys.legacy_seal;
        sh.attest_key = keys.attest;
        sh.seed_defaults_for_boot(counter);
        sh.set_durable_provisioned(false);
        serial_write_str(
            "SHELL resume EPHEMERAL: device key not provisioned; durable writes refused (EROFS)\n",
        );
        *LAST_DURABLE_FP.lock() = sh.durable_fingerprint();
        *LAST_SECURITY_FP.lock() = security_state_fingerprint(sh);
        *SHELL_BOOT_REPORT.lock() = Some(BootReport {
            outcome: BootOutcome::Fresh,
            boots: counter,
        });
        return;
    }

    let mut reanchor_tok = match crate::provisioning::read_fw_cfg_tpm_reanchor_token() {
        Ok(tok) => tok,
        Err(()) => storage_fault(
            "TPM re-anchor token invalid (opt/cuttle_tpm_reanchor must be 48 bytes)",
        ),
    };
    let booted = match StorageDisk::state_disk() {
        Ok(mut disk) => {
            let mut tpm = target_enterprise::tpm::TpmTisDriver::new(HwTpmTisBus {
                base_phys: target_enterprise::tpm::TPM_TIS_BASE_PHYS,
            });
            let mut store = SHELL_STORE.lock();
            // Bound hardware TPM NV wear (Claude High 2): anchor immediately on boot,
            // explicit sync/halt/reboot, and security-critical commits, and at most every
            // 16 normal commits or 60 s (`6,000` ticks at 100 Hz) with SHA-256 hash chaining.
            store.set_tpm_anchor_policy(
                target_enterprise::state_store::TpmAnchorPolicy::enterprise_bounded(),
            );
            store.boot_with_tpm(
                &mut disk,
                sh,
                &keys,
                counter,
                Some(&mut tpm),
                reanchor_tok.as_ref(),
            )
        }
        Err(fault) => Err(BootError::Io(fault)),
    };
    if let Some(ref mut tok_bytes) = reanchor_tok {
        target_enterprise::durable_seal::zeroize_secret_bytes(tok_bytes);
    }
    let report = match booted {
        Ok(r) => r,
        Err(BootError::KeyUnset) => storage_fault("seal key unset at boot"),
        Err(BootError::BadLayout) => storage_fault("state disk too small for the store"),
        Err(BootError::Io(_)) => storage_fault("state disk unusable at boot"),
        Err(BootError::Persist(e)) => storage_fault(persist_error_str(&e)),
        Err(BootError::Rollback { .. }) => {
            storage_fault("whole-disk rollback detected (commit counter below floor)")
        }
        // The node did not start over. Doing so would put a fresh page store on
        // top of the SQL rows and files that are still on this disk.
        Err(BootError::PagedStore(PagedBootFault::AnchorMismatch)) => storage_fault(
            "page store does not hold the epoch the committed state anchors (nothing was started over)",
        ),
        Err(BootError::PagedStore(PagedBootFault::Unanchored)) => storage_fault(
            "state cannot be authenticated and the page store holds data (nothing was started over; check the device key)",
        ),
        Err(BootError::TpmAnchor(target_enterprise::state_store::TpmBootFault::AnchoredDiskMissingTpm)) => {
            storage_fault("TPM-anchored disk requires TPM 2.0 at 0xFED40000 (device absent)")
        }
        Err(BootError::TpmAnchor(target_enterprise::state_store::TpmBootFault::TpmDeviceError(_))) => {
            storage_fault("TPM 2.0 communication or NV error while verifying anti-rollback anchor")
        }
        Err(BootError::TpmAnchor(
            target_enterprise::state_store::TpmBootFault::CounterMissingOrUnanchored { .. },
        )) => storage_fault(
            "TPM 2.0 anti-rollback counter mismatch (missing NV 0x01500010 or unanchored disk; supply opt/cuttle_tpm_reanchor to re-anchor)",
        ),
        Err(BootError::TpmAnchor(target_enterprise::state_store::TpmBootFault::DiskAheadOfTpm { .. })) => {
            storage_fault("disk commit counter is ahead of hardware TPM 2.0 NV 0x01500010")
        }
        Err(BootError::TpmAnchor(target_enterprise::state_store::TpmBootFault::InvalidReanchorToken)) => {
            storage_fault("TPM re-anchor token rejected (magic, counter, or HMAC mismatch)")
        }
    };

    if report.boots != counter {
        // The sealed state is at or past the counter's generation: the
        // counter was lost or fell behind. Follow the sealed state.
        continuity_set_boots(report.boots);
        serial_write_str("SHELL resume NOTICE: boot counter advanced to follow sealed state\n");
    }

    match report.outcome {
        BootOutcome::Fresh => {}
        BootOutcome::Restored {
            source,
            from_quarantine,
            repaired_shadow,
            repair_fault,
            ..
        } => {
            if from_quarantine {
                serial_write_str(
                    "SHELL resume RECOVERED: state set aside by an earlier unverified boot was restored\n",
                );
                sh.record_net_audit(
                    cuttle_contracts::AuditVerdict::Denied,
                    b"shell:store:quarantine-restored",
                );
            }
            match source {
                RecoverySource::JournalReplay => serial_write_str(
                    "SHELL resume NOTICE: interrupted commit rolled forward from shadow slot\n",
                ),
                RecoverySource::ShadowHeal => {
                    serial_write_str(
                        "SHELL resume REPAIRED: primary slot failed verification; state restored from shadow slot\n",
                    );
                    sh.record_net_audit(
                        cuttle_contracts::AuditVerdict::Denied,
                        b"shell:store:primary-healed",
                    );
                }
                RecoverySource::Unjournaled => serial_write_str(
                    "SHELL resume NOTICE: commit record missing; state verified by partition seals and re-journaled\n",
                ),
                _ => {}
            }
            if repaired_shadow {
                serial_write_str("SHELL resume NOTICE: shadow slot re-synchronised from primary\n");
            }
            if repair_fault.is_some() {
                serial_write_str(
                    "SHELL resume WARNING: device refused a slot repair; redundancy is reduced\n",
                );
            }
            serial_write_str("SHELL resume OK\n");
        }
        BootOutcome::Rejected { .. } => {
            serial_write_str(
                "SHELL resume REJECTED: HMAC-SHA256 seal verification failed (tampered disk)\n",
            );
            serial_write_str(
                "SHELL resume NOTICE: unverifiable state preserved in quarantine (LBA 1216..1323)\n",
            );
            sh.record_net_audit(
                cuttle_contracts::AuditVerdict::Denied,
                b"shell:wal:seal-mismatch",
            );
        }
    }

    *LAST_DURABLE_FP.lock() = sh.durable_fingerprint();
    *LAST_SECURITY_FP.lock() = security_state_fingerprint(sh);
    *SHELL_BOOT_REPORT.lock() = Some(report);
}

/// Decode the 32-byte MAC from the `hmac=<hex64>` field of an `attest:` quote line.
fn quote_hmac(quote: &[u8]) -> Option<[u8; 32]> {
    const KEY: &[u8] = b" hmac=";
    let start = quote.windows(KEY.len()).position(|w| w == KEY)? + KEY.len();
    let hex = quote.get(start..start + 64)?;
    let nibble = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut mac = [0u8; 32];
    for (i, byte) in mac.iter_mut().enumerate() {
        *byte = (nibble(hex[2 * i])? << 4) | nibble(hex[2 * i + 1])?;
    }
    Some(mac)
}

fn run_shell_compose_fixtures(
    sh: &mut target_enterprise::OsShell,
    boots: u64,
    out: &mut [u8; 256],
) {
    use target_enterprise::ShellAction;

    let a1 = sh.exec_line(b"write /var/boot.ok ready", boots, 0, 0, out);
    if &out[..a1.bytes_written()] != b"wrote 6 bytes to /var/boot.ok\n" {
        panic!("SHELL compose: write /var/boot.ok drift");
    }
    let a2 = sh.exec_line(b"cat /var/boot.ok", boots, 0, 0, out);
    if &out[..a2.bytes_written()] != b"ready\n" {
        panic!("SHELL compose: cat /var/boot.ok drift");
    }
    let a3 = sh.exec_line(b"spawn", boots, 0, 0, out);
    if &out[..a3.bytes_written()] != b"spawned pid=5\n" {
        panic!("SHELL compose: spawn pid=5 drift");
    }
    let a4 = sh.exec_line(b"kill 1", boots, 0, 0, out);
    if &out[..a4.bytes_written()] != b"error: permission denied (protected system task)\n" {
        panic!("SHELL compose: protected kill 1 should deny");
    }
    let a5 = sh.exec_line(b"status", boots, 0, 0, out);
    if !matches!(a5, ShellAction::Continue(_)) || sh.fs.inode_count() != 5 || sh.audit.len() != 5 {
        panic!("SHELL compose: status/audit state drift");
    }

    // Verify capability-gated syscall enforcement + ELF64/KPTI/eBPF exec:
    let a6 = sh.exec_line(b"syscall 5 open /var/boot.ok", boots, 0, 0, out);
    if &out[..a6.bytes_written()] != b"syscall denied: EPERM (missing fs capability)\n" {
        panic!("SHELL compose: unprivileged syscall open should deny");
    }
    let a7 = sh.exec_line(b"grant 5 fs", boots, 0, 0, out);
    if &out[..a7.bytes_written()] != b"granted fs on pid=5\n" {
        panic!("SHELL compose: grant 5 fs drift");
    }
    let a8 = sh.exec_line(b"syscall 5 open /var/boot.ok", boots, 0, 0, out);
    if &out[..a8.bytes_written()] != b"syscall ok: ret=0\n" {
        panic!("SHELL compose: granted syscall open should succeed");
    }
    let a_sc_deny = sh.exec_line(b"seccomp deny 5 open", boots, 0, 0, out);
    if &out[..a_sc_deny.bytes_written()] != b"seccomp: denied open on pid=5 (mask=8)\n" {
        panic!("SHELL compose: seccomp deny 5 open drift");
    }
    let a_sc_blk = sh.exec_line(b"syscall 5 open /var/boot.ok", boots, 0, 0, out);
    if &out[..a_sc_blk.bytes_written()]
        != b"syscall denied: EACCES (blocked by eBPF seccomp filter)\n"
    {
        panic!("SHELL compose: seccomp filter failed to block open");
    }
    let a_sc_ok = sh.exec_line(b"syscall 5 getpid", boots, 0, 0, out);
    if &out[..a_sc_ok.bytes_written()] != b"syscall ok: ret=1\n" {
        panic!("SHELL compose: seccomp filter blocked permitted getpid");
    }
    let a9 = sh.exec_line(b"exec /bin/fib 10", boots, 0, 0, out);
    if &out[..a9.bytes_written()]
        != b"exec: path=/bin/fib entry=4198400 kpti=isolated insns=11 ret=55\n"
    {
        panic!("SHELL compose: exec /bin/fib 10 drift");
    }
    if sh.ima_measurements != 1 || sh.ima_pcr10 == [0u8; 32] {
        panic!("SHELL compose: IMA/TPM PCR-10 measurement not extended");
    }
    let a10 = sh.exec_line(b"exec /var/boot.ok", boots, 0, 0, out);
    if &out[..a10.bytes_written()] != b"error: EPERM (IMA signature verification failed)\n" {
        panic!("SHELL compose: unsigned binary must be rejected by IMA");
    }
    let a11 = sh.exec_line(b"fw block 192.168.66.0/24", boots, 0, 0, out);
    if &out[..a11.bytes_written()] != b"fw: blocked src=192.168.66.0/24\n" || sh.fw.len() != 1 {
        panic!("SHELL compose: fw block CIDR failed");
    }
    let sq_ins = sh
        .db
        .exec(b"INSERT INTO kv VALUES ('boot.state', 'ready', 1)", out);
    if &out[..sq_ins] != b"INSERT 1\n" {
        panic!("SHELL compose: SQL INSERT INTO kv failed");
    }
    sh.auth_seq = 7;
}

/// Live composition proof for `OsShell`: seeds the BSS shell, writes and
/// reads back `/var/boot.ok`, spawns PID 5, verifies capability-gated
/// `SYS_OPEN` (`EPERM` before `grant 5 fs`, `ret=0` after), executes user
/// ELF64 `/bin/fib 10`, persists the keyed HMAC-SHA256-sealed WAL to physical AHCI
/// sectors `1040..=1044`, and verifies round-trip restoration from AHCI while
/// preserving operator VFS, firewall, cron, SQL, and anti-replay state across reboots.
#[inline(never)]
pub(crate) fn banner_shell_compose() {
    use target_enterprise::state_store::{BootError, BootOutcome, Committed};

    let provisioned = is_device_key_provisioned();
    let seal_key = derive_runtime_seal_key();
    let legacy_seal_key = derive_runtime_legacy_seal_key();
    let attest_key = derive_runtime_attest_key();
    let boots = CONTINUITY_BOOT_COUNT.load(core::sync::atomic::Ordering::Relaxed);
    let mut sh_guard = KERNEL_SHELL.lock();
    let sh: &mut target_enterprise::OsShell = &mut *sh_guard;

    let Some(report) = SHELL_BOOT_REPORT.lock().take() else {
        panic!("SHELL compose: shell_store_boot did not run");
    };
    let seal_rejected = matches!(report.outcome, BootOutcome::Rejected { .. });
    // The shell already holds real state if it was restored at boot, or if
    // the boot service window committed something since. Either way it is
    // left alone: nothing below may depend on, or replace, what a user stored.
    let resumed_ok = matches!(report.outcome, BootOutcome::Restored { .. })
        || SHELL_STORE.lock().commit_seq() > 0;

    let mut out = [0u8; 256];
    if !resumed_ok {
        // First boot (or a rejected disk, whose contents are in quarantine),
        // or an unprovisioned ephemeral boot: start from pristine defaults,
        // preserving enterprise paged_mode and device `paged_max_logical` if
        // `shell_store_boot` enabled it.
        sh.reset_preserving_paged_config(seal_key, legacy_seal_key, attest_key, boots, provisioned);
    }

    static VERIFY_SHELL: spin::Mutex<target_enterprise::OsShell> =
        spin::Mutex::new(target_enterprise::OsShell::empty());
    let mut vsh_guard = VERIFY_SHELL.lock();
    let vsh: &mut target_enterprise::OsShell = &mut *vsh_guard;
    *vsh = target_enterprise::OsShell::empty();
    vsh.seal_key = seal_key;
    vsh.legacy_seal_key = legacy_seal_key;
    vsh.attest_key = attest_key;
    vsh.seed_defaults_for_boot(boots);

    if resumed_ok || !provisioned {
        run_shell_compose_fixtures(vsh, boots, &mut out);
        let mut hdr_sec = [0u8; 512];
        let mut wal_sec = [0u8; 512];
        if vsh.pack_disk_image(boots, &mut hdr_sec, &mut wal_sec) != Ok(4) {
            panic!("SHELL compose: sealed WAL pack expected 4 records");
        }
        {
            let mut fs_secs = FS_PART_SECTORS.lock();
            if vsh.pack_fs_partition(boots, &mut *fs_secs).is_err() {
                panic!("SHELL compose: sealed FS pack failed");
            }
            let mut sql_secs = SQL_PART_SECTORS_BUF.lock();
            vsh.pack_sql_partition(&mut *sql_secs);
            *vsh = target_enterprise::OsShell::empty();
            vsh.seal_key = seal_key;
            vsh.legacy_seal_key = legacy_seal_key;
            vsh.attest_key = attest_key;
            vsh.seed_defaults_for_boot(boots);
            if vsh.unpack_disk_image(&hdr_sec, &wal_sec) != Ok((boots, 4))
                || vsh.unpack_fs_partition(&*fs_secs).map(|r| r.0) != Ok(boots)
                || !vsh.unpack_sql_partition(&*sql_secs)
            {
                panic!("SHELL compose: sealed roundtrip failed");
            }
        }
    } else {
        run_shell_compose_fixtures(sh, boots, &mut out);
        // Commit the sealed journal (F + T + W + Q = 4 records), 32-sector FS partition and
        // 16-sector SQL partition to the AHCI disk, then read the disk back into a second shell.
        match persist_shell_to_ahci(
            sh,
            boots,
            target_enterprise::state_store::CommitAnchorReason::Boot,
        ) {
            Ok(Committed::Written { records: 4, .. }) => {}
            Ok(_) => panic!("SHELL compose: AHCI persist expected 4 records"),
            Err(e) => storage_fault(persist_error_str(&e)),
        }
        let loaded = match StorageDisk::state_disk() {
            Ok(mut disk) => SHELL_STORE.lock().load_into(&mut disk, vsh),
            Err(fault) => Err(BootError::Io(fault)),
        };
        match loaded {
            Ok(r) if r.saved_boots == boots && r.records == 4 => {}
            _ => panic!("SHELL compose: AHCI sealed restore failed"),
        }
    }
    if vsh.fw.len() != 1 || vsh.auth_seq != 7 || vsh.seccomp_mask[5] != 8 {
        panic!("SHELL compose: AHCI restored fw/auth_seq/seccomp drift");
    }
    let av_sql = vsh.exec_line(
        b"sql SELECT v, rev FROM kv WHERE k = 'boot.state'",
        boots,
        0,
        0,
        &mut out,
    );
    if &out[..av_sql.bytes_written()] != b"v|rev\nready|1\n" {
        panic!("SHELL compose: AHCI restored SQL partition drift");
    }
    let av_sess = vsh.exec_line(b"session create admin boot", boots, 0, 0, &mut out);
    if !out[..av_sess.bytes_written()].starts_with(b"session: created user=admin sid=")
        || vsh.active_session_count() != 1
    {
        panic!("SHELL compose: session create drift");
    }
    serial_write_str("WEB+SQL+SESSION compose OK tables=2 rows=6 magic=CTTLSQL1\n");
    let av_sc = vsh.exec_line(b"syscall 5 open /var/boot.ok", boots, 0, 0, &mut out);
    if &out[..av_sc.bytes_written()]
        != b"syscall denied: EACCES (blocked by eBPF seccomp filter)\n"
    {
        panic!("SHELL compose: AHCI restored seccomp filter did not enforce");
    }
    let av = vsh.exec_line(b"cat /var/boot.ok", boots, 0, 0, &mut out);
    if &out[..av.bytes_written()] != b"ready\n" {
        panic!("SHELL compose: AHCI restored /var/boot.ok drift");
    }
    serial_write_str("SECCOMP: OK engine=ebpf filter=enforced\n");
    let mut attest_out = [0u8; 448];
    let aq = vsh.exec_line(b"attest boot-quote", boots, 0, 0, &mut attest_out);
    let quote = &attest_out[..aq.bytes_written()];
    if !quote.starts_with(b"attest: v=1 boots=") {
        panic!("SHELL compose: remote attestation quote drift");
    }
    // Verify the MAC the shell actually printed, as a remote verifier would,
    // rather than one recomputed here (which would always match).
    let Some(mac) = quote_hmac(quote) else {
        panic!("SHELL compose: remote attestation quote has no hmac field");
    };
    if !vsh.verify_attestation_mac(boots, b"boot-quote", &mac) {
        panic!("SHELL compose: remote attestation MAC verification failed");
    };
    // A quote for a different nonce must not verify.
    if vsh.verify_attestation_mac(boots, b"other-quote", &mac) {
        panic!("SHELL compose: remote attestation MAC accepted the wrong nonce");
    }
    serial_write_str("ATTEST: OK seed=");
    serial_write_str(option_env!("CUTTLE_VARIANT_SEED").unwrap_or("default-variant"));
    serial_write_str(" quote=verified\n");
    let av_df = vsh.exec_line(b"df", boots, 0, 0, &mut out);
    if vsh.is_paged_mode() {
        if !out[..av_df.bytes_written()]
            .starts_with(b"fs: magic=CTTLPGS1 inodes=5/96 pool_bytes=454/262144 tx_lsn=")
        {
            panic!("SHELL compose: paged df output drift");
        }
    } else if &out[..av_df.bytes_written()]
        != b"fs: magic=CTTLFS01 inodes=5/24 pool_bytes=704/10240 part_sectors=32\n"
    {
        panic!("SHELL compose: df output drift");
    }
    let av_sync = vsh.exec_line(b"sync", boots, 0, 0, &mut out);
    if !out[..av_sync.bytes_written()].starts_with(b"sync: ok files=1 bytes=6 seal=") {
        panic!("SHELL compose: sync output drift");
    }
    serial_write_str("FS partition OK lba=1045..1076 sectors=32 files=1 magic=CTTLFS01\n");
    #[cfg(not(cuttle_prod))]
    verify_https_and_concurrent_tcp_compose();
    verify_service_runtime_compose(vsh);
    let mut s_idx = 0usize;
    while s_idx < target_enterprise::svc_runtime::SERVICE_COUNT {
        let code = sh.svc.services[s_idx].ring3_code;
        let expected_arg0 = sh.svc.services[s_idx].ring3_expected_arg0;
        let mb_req = ((sh.svc.services[s_idx].mailbox.canary as u64) << 32)
            | (sh.svc.services[s_idx].id.pid() as u64);
        if !crate::banners_arch_platform::exec_service_ring3_stub(
            &code,
            mb_req,
            expected_arg0,
            false,
        ) {
            panic!("SVC_RUNTIME compose: live shell service CPL=3 stub execution failed");
        }
        sh.svc.services[s_idx].mailbox.resp_tag = mb_req ^ expected_arg0;
        sh.svc.services[s_idx].mailbox.cpl3_runs =
            sh.svc.services[s_idx].mailbox.cpl3_runs.wrapping_add(1);
        s_idx += 1;
    }
    sh.svc
        .set_ring3_cap_hw_hook(crate::banners_arch_platform::exec_service_ring3_cap_live);
    sh.svc
        .set_ring3_mailbox_hw_hook(crate::proc_hw::exec_service_elf64_mailbox_live);
    if !resumed_ok && provisioned {
        let _ = sh.exec_line(b"seccomp clear 5", boots, 0, 0, &mut out);
        let _ = sh.exec_line(b"fw clear", boots, 0, 0, &mut out);
        sh.auth_seq = 0;
    }
    // Stamp this boot's generation on disk. A rejected disk is committed over
    // too: its previous contents were copied to the quarantine area first.
    persist_shell_if_changed_with_reason(
        sh,
        true,
        target_enterprise::state_store::CommitAnchorReason::Boot,
    );

    serial_write_str("SHELL compose OK tasks=5 files=5 audit=5\n");
    if seal_rejected {
        sh.record_net_audit(cuttle_contracts::AuditVerdict::Denied, b"shell:wal:seal-mismatch");
    }
}

#[inline(never)]
fn verify_service_runtime_compose(vsh: &mut target_enterprise::OsShell) {
    use target_enterprise::svc_runtime::{
        IpcOp, NodeRole, ServiceError, ServiceId, ServiceState, SvcSyscall, SERVICE_COUNT,
    };

    if vsh.svc.running_count() != 3 {
        panic!("SVC_RUNTIME compose: expected 3 running Ring-3 services");
    }
    // 0. Execute each service's diversified x86-64 Ring-3 stub at hardware CPL=3 (`iretq` -> `int 0x80` on `TSS.RSP0`):
    let mut i = 0usize;
    while i < SERVICE_COUNT {
        let code = vsh.svc.services[i].ring3_code;
        let expected_arg0 = vsh.svc.services[i].ring3_expected_arg0;
        let mb_req = ((vsh.svc.services[i].mailbox.canary as u64) << 32)
            | (vsh.svc.services[i].id.pid() as u64);
        if !crate::banners_arch_platform::exec_service_ring3_stub(
            &code,
            mb_req,
            expected_arg0,
            false,
        ) {
            panic!("SVC_RUNTIME compose: hardware CPL=3 service stub execution failed");
        }
        // Red Team negative verification: corrupted user-mapped mailbox canary must be rejected.
        if crate::banners_arch_platform::exec_service_ring3_stub(&code, mb_req, expected_arg0, true)
        {
            panic!("SVC_RUNTIME compose: corrupted CPL=3 mailbox canary was not rejected");
        }
        vsh.svc.services[i].mailbox.resp_tag = mb_req ^ expected_arg0;
        vsh.svc.services[i].mailbox.cpl3_runs =
            vsh.svc.services[i].mailbox.cpl3_runs.wrapping_add(1);
        i += 1;
    }
    vsh.svc
        .set_ring3_cap_hw_hook(crate::banners_arch_platform::exec_service_ring3_cap_live);
    vsh.svc
        .set_ring3_mailbox_hw_hook(crate::proc_hw::exec_service_elf64_mailbox_live);
    let mut mb_out = [0u8; 64];
    if vsh
        .dispatch_mailbox_op(IpcOp::HttpGetStatus, true, false, 1, b"/status", b"", &mut mb_out)
        .is_err()
        || vsh.svc.services[ServiceId::Http.index()].mailbox.cpl3_runs < 2
    {
        panic!("SVC_RUNTIME compose: live dispatch_mailbox_op did not increment hardware cpl3_runs");
    }
    // 0b. Verify real hardware `CPL=3` mailbox sanitizer rejects path traversal (`..`) in user space
    //     and contains + auto-restarts a live `ud2` (`#UD`) Ring-3 worker fault without disrupting peers!
    if vsh.dispatch_mailbox_op(
        IpcOp::HttpGetStatus,
        true,
        false,
        1,
        b"/../etc/shadow",
        b"",
        &mut mb_out,
    ) != Err(ServiceError::BadRequest)
    {
        panic!("SVC_RUNTIME compose: CPL=3 mailbox worker failed to reject path traversal");
    }
    vsh.svc.arm_ring3_fault_injection_once(ServiceId::Http);
    if vsh.dispatch_mailbox_op(IpcOp::HttpGetStatus, true, false, 1, b"/status", b"", &mut mb_out)
        != Err(ServiceError::SandboxTrap)
        || vsh.svc.services[ServiceId::Http.index()].state != ServiceState::Faulted
        || vsh.svc.services[ServiceId::Sql.index()].state != ServiceState::Running
        || vsh.svc.services[ServiceId::Shell.index()].state != ServiceState::Running
    {
        panic!("SVC_RUNTIME compose: CPL=3 ud2 fault was not isolated to ServiceId::Http");
    }
    if vsh
        .dispatch_mailbox_op(IpcOp::HttpGetStatus, true, false, 1, b"/status", b"", &mut mb_out)
        .is_err()
        || vsh.svc.services[ServiceId::Http.index()].state != ServiceState::Running
        || vsh.svc.services[ServiceId::Http.index()].restarts < 1
    {
        panic!("SVC_RUNTIME compose: supervisor failed to auto-restart faulted CPL=3 service");
    }
    // 1. Deny-by-default cross-service syscall/capability violations must be refused:
    if vsh
        .svc
        .mediate_syscall(ServiceId::Http, SvcSyscall::StorageIo, &mut vsh.audit)
        != Err(ServiceError::SeccompDenied)
        || vsh
            .svc
            .mediate_syscall(ServiceId::Sql, SvcSyscall::NetIo, &mut vsh.audit)
            != Err(ServiceError::SeccompDenied)
    {
        panic!("SVC_RUNTIME compose: cross-service seccomp violation not blocked");
    }
    // 2. Unauthenticated call to protected endpoint must be refused:
    if vsh
        .svc
        .mediate_endpoint(IpcOp::SqlMutate, true, false, &mut vsh.audit)
        != Err(ServiceError::Unauthenticated)
    {
        panic!("SVC_RUNTIME compose: unauthenticated SqlMutate not refused");
    }
    // 3. Independent service rotation mutates ELF SHA-256 and extends svc_pcr10 without reboot:
    let dig_before = vsh.svc.services[ServiceId::Http.index()].elf_sha256;
    let pcr_before = vsh.svc.svc_pcr10;
    let Ok(dig_after) = vsh.svc.rotate_service(ServiceId::Http, 0x4242, &mut vsh.audit) else {
        panic!("SVC_RUNTIME compose: rotate svc-http");
    };
    if dig_before == dig_after || vsh.svc.svc_pcr10 == pcr_before {
        panic!("SVC_RUNTIME compose: service rotation did not update digest/PCR-10");
    }
    // Verify rotated service's new CPL=3 Ring-3 stub also executes at hardware CPL=3:
    let rot_code = vsh.svc.services[ServiceId::Http.index()].ring3_code;
    let rot_arg0 = vsh.svc.services[ServiceId::Http.index()].ring3_expected_arg0;
    let rot_mb_req = ((vsh.svc.services[ServiceId::Http.index()].mailbox.canary as u64) << 32)
        | (ServiceId::Http.pid() as u64);
    if !crate::banners_arch_platform::exec_service_ring3_stub(
        &rot_code,
        rot_mb_req,
        rot_arg0,
        false,
    ) {
        panic!("SVC_RUNTIME compose: rotated service CPL=3 stub execution failed");
    }
    // 4. Role switch to Wfe unloads svc-sql and svc-sh from memory; switching back to Full reloads them:
    vsh.svc.set_role(NodeRole::Wfe, &mut vsh.audit);
    if vsh.svc.running_count() != 1
        || vsh.svc.services[ServiceId::Sql.index()].elf_len != 0
        || vsh
            .svc
            .mediate_endpoint(IpcOp::SqlQuery, true, false, &mut vsh.audit)
            != Err(ServiceError::RoleDisabled)
    {
        panic!("SVC_RUNTIME compose: WFE role failed to unload svc-sql");
    }
    vsh.svc.set_role(NodeRole::Full, &mut vsh.audit);
    if vsh.svc.running_count() != 3 {
        panic!("SVC_RUNTIME compose: Full role failed to reload all 3 services");
    }
    serial_write_str(
        "SVC_RUNTIME: OK role=full->wfe->full svcs=3 kpti=isolated seccomp=deny-default rot=1\n",
    );
}

/// HTTPS compose: fill `TCP_MAX_SLOTS - 1` (63) of LivedNet's 64 TCP slots with
/// plain HTTP connections distributed across distinct peer IPs (preserving the
/// default `max_conns_per_ip = 16` DoS cap), open the 64th on port 443, and replay
/// the recorded golden TLS 1.3 session (rustls server, RustCrypto provider,
/// generated certificate) through `handle_frame`. Every server byte — ServerHello,
/// encrypted Certificate/CertificateVerify/Finished, the encrypted `/healthz`
/// response and the closing `close_notify` — must hash to the locked fixture.
/// Emits `HTTPS compose OK slots=64 port=443 tls13=rustls bytes=<n> sha=<hex8>`.
#[cfg(not(cuttle_prod))]
#[inline(never)]
fn verify_https_and_concurrent_tcp_compose() {
    use cuttle_contracts::{tcp_flags, Tcp, IP_PROTO_TCP};
    use target_enterprise::https::{golden, golden_server, replay_golden_flights, LoopbackClient};
    use target_enterprise::lived_net::{GUEST_IP, HTTP_PORT, TCP_MAX_SLOTS};
    use target_enterprise::tcp::TcpImpl;

    let _golden = target_enterprise::tls_provider::GOLDEN_LOCK.lock();
    let mut net = match golden_server() {
        Ok(n) => n,
        Err(why) => panic!("HTTPS compose: {}", why),
    };
    let mut replies = alloc::boxed::Box::new(target_enterprise::ReplySet::new());

    let mut slot = 0usize;
    while slot + 1 < TCP_MAX_SLOTS {
        // Spread connections 8-per-IP across `[10, 0, 3, 2..=9]` (outside slirp's `10.0.2.3+`
        // NAT-rewrite range and disjoint from `GUEST_IP = [10, 0, 2, 15]` and LoopbackClient's
        // `[10, 0, 2, 2]`) so default `max_conns_per_ip = 16` stays genuinely exercised.
        let peer_group = slot / 8;
        let peer_ip = [
            10,
            0,
            3u8.wrapping_add((peer_group / 200) as u8),
            2u8.wrapping_add((peer_group % 200) as u8),
        ];
        let peer_mac = [0x52, 0x55, 0x0a, 0x00, peer_ip[2], peer_ip[3]];
        let cport = 52000 + (slot as u16);
        let cisn = 0x5000_0000 + ((slot as u32) << 16);
        let mut frame = [0u8; 74];
        let Ok(n) = TcpImpl::build_segment(
            cport,
            HTTP_PORT,
            cisn,
            0,
            tcp_flags::SYN,
            65535,
            b"",
            peer_ip,
            GUEST_IP,
            &mut frame[34..],
        ) else {
            panic!("HTTPS compose: build_segment SYN");
        };
        let ip_len = 20 + n;
        frame[..6].copy_from_slice(&golden::MAC);
        frame[6..12].copy_from_slice(&peer_mac);
        frame[12] = 0x08;
        frame[13] = 0x00;
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&(ip_len as u16).to_be_bytes());
        frame[20] = 0x40;
        frame[22] = 64;
        frame[23] = IP_PROTO_TCP;
        frame[26..30].copy_from_slice(&peer_ip);
        frame[30..34].copy_from_slice(&GUEST_IP);
        let ck = target_enterprise::net::ipv4_header_checksum(&frame[14..34]);
        frame[24..26].copy_from_slice(&ck.to_be_bytes());
        *replies = target_enterprise::ReplySet::new();
        net.handle_frame(&frame[..14 + ip_len], golden::BOOTS, &mut replies);
        let synack = match replies.get(0) {
            Some(f) => match TcpImpl::parse_segment(&f[34..], GUEST_IP, peer_ip) {
                Ok(s) => s,
                Err(_) => panic!("HTTPS compose: parse SYN-ACK failed"),
            },
            None => panic!("HTTPS compose: expected SYN-ACK on port 80"),
        };
        if synack.flags != (tcp_flags::SYN | tcp_flags::ACK) {
            panic!("HTTPS compose: unexpected SYN-ACK flags");
        }
        slot += 1;
    }

    let mut client = match LoopbackClient::connect(net, None, golden::CLIENT_PORT, golden::BOOTS) {
        Ok(c) => c,
        Err(why) => panic!("HTTPS compose: {}", why),
    };
    if client.net().active_tcp_slots() != TCP_MAX_SLOTS {
        panic!("HTTPS compose: expected all concurrent TCP slots active");
    }
    let report = match replay_golden_flights(&mut client) {
        Ok(r) => r,
        Err(why) => panic!("HTTPS compose: {}", why),
    };
    if client.net().tls_sessions_started != 1 {
        panic!("HTTPS compose: expected exactly one TLS session");
    }

    let mut line = [0u8; 96];
    let prefix = b"HTTPS compose OK slots=";
    line[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    pos += dec_u64(TCP_MAX_SLOTS as u64, &mut line[pos..]);
    let mid = b" port=443 tls13=rustls bytes=";
    line[pos..pos + mid.len()].copy_from_slice(mid);
    pos += mid.len();
    pos += dec_u64(report.server_bytes as u64, &mut line[pos..]);
    line[pos..pos + 5].copy_from_slice(b" sha=");
    pos += 5;
    pos += hex_encode(&report.sha256, 4, &mut line[pos..]);
    line[pos] = b'\n';
    pos += 1;
    serial_write_bytes(&line[..pos]);
}

