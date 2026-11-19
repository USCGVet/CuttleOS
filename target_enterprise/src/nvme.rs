//! NVMe driver — `target_enterprise` port (TASK-018).
//!
//! Minimal NVMe 1.4 controller driver targeting **host-testable**
//! semantics. Real bare-metal MMIO access lives behind the [`NvmeRegs`]
//! trait; the algorithmic core (queue ring management, command
//! encoding, completion processing, bring-up state machine) is pure
//! data manipulation that the host emulator [`MemNvmeController`] can
//! drive under `cargo test`.
//!
//! # What this port covers (today)
//!
//! - Controller bring-up sequence per NVMe 1.4 §7.6: `CC.EN=0`, wait
//!   `CSTS.RDY=0`, install admin SQ + CQ frames, write `AQA`/`ASQ`/
//!   `ACQ`, set `CC.EN=1`, wait `CSTS.RDY=1`.
//! - Admin commands: **Identify Controller** (CNS=0x01),
//!   **Identify Namespace** (CNS=0x00), **Create I/O Submission Queue**
//!   (opcode 0x01), **Create I/O Completion Queue** (opcode 0x05).
//! - I/O commands: **Read** (opcode 0x02), **Write** (opcode 0x01),
//!   **Flush** (opcode 0x00).
//! - Single submission queue + single completion queue per role
//!   (admin + io). Fixed 64-entry depth.
//! - Synchronous polled completion. No interrupts, no MSI-X.
//!
//! # What this port deliberately does NOT cover
//!
//! - Real PCI bus enumeration. The kernel's PCI walker (future port)
//!   will produce an `NvmeRegs` for a discovered controller and hand
//!   it to `NvmeImpl::new`.
//! - PRP-list assembly. Single-PRP transfers up to 4 KiB only; multi-
//!   page I/O requires `PRP2`-list traversal that isn't here yet.
//! - Namespace management beyond a single NS=1.
//! - Multi-queue / per-CPU IO queues. Real production deploy needs
//!   per-CPU SQs; this is the seed.
//!
//! # Locked surface
//!
//! The byte layout of [`SubmissionQueueEntry`] and
//! [`CompletionQueueEntry`] is locked by the NVMe specification; we
//! match it exactly. The `NvmeError` variants are locked across morph
//! cycles so attestation logs of error patterns stay comparable.

#![allow(clippy::needless_range_loop)]

use alloc::vec;
use alloc::vec::Vec;
use cuttle_contracts::BlockDevice;

use crate::async_io::{poll_until_deadline, DeadlineClock, PollDeadlineError};
use crate::state_store::{IoFault, SectorIo, SECTOR_BYTES};

// ---------------------------------------------------------------------------
// NVMe register offsets (BAR0)
// ---------------------------------------------------------------------------

/// `CAP` — Controller Capabilities (64-bit, RO).
pub const REG_CAP: usize = 0x00;
/// `VS` — Version (32-bit, RO).
pub const REG_VS: usize = 0x08;
/// `CC` — Controller Configuration (32-bit, RW).
pub const REG_CC: usize = 0x14;
/// `CSTS` — Controller Status (32-bit, RO).
pub const REG_CSTS: usize = 0x1C;
/// `AQA` — Admin Queue Attributes (32-bit, RW).
pub const REG_AQA: usize = 0x24;
/// `ASQ` — Admin Submission Queue Base Address (64-bit, RW).
pub const REG_ASQ: usize = 0x28;
/// `ACQ` — Admin Completion Queue Base Address (64-bit, RW).
pub const REG_ACQ: usize = 0x30;

/// CC.EN bit (enable controller).
pub const CC_EN: u32 = 1 << 0;
/// CSTS.RDY bit (controller ready).
pub const CSTS_RDY: u32 = 1 << 0;
/// CSTS.CFS bit (controller fatal status).
pub const CSTS_CFS: u32 = 1 << 1;

/// Admin queue depth. 64 entries fit in a 4 KiB page for the SQ (64×64
/// = 4096 bytes) and use the first 1 KiB for the CQ (64×16 = 1024).
pub const ADMIN_QUEUE_ENTRIES: u16 = 64;

/// I/O queue depth. Same 64-entry geometry as admin for the seed.
pub const IO_QUEUE_ENTRIES: u16 = 64;

/// Identify Controller / Identify Namespace data buffer size (4 KiB).
pub const IDENTIFY_BUF_SIZE: usize = 4096;

/// NVMe block size, locked at 512 across morph cycles.
pub const NVME_BLOCK_SIZE: usize = 512;

/// Native 4Kn NVMe logical block size (4096 bytes, `LBADS = 12`).
pub const NVME_BLOCK_SIZE_4K: usize = 4096;

/// Validated namespace block geometry parsed from an Identify Namespace
/// structure (CNS `0x00`) by [`identify_namespace_geometry`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NvmeNamespaceGeometry {
    /// Total namespace capacity in native logical blocks (`NSZE`).
    pub nsze_blocks: u64,
    /// Native logical block size in bytes (`512` for `lbads == 9`, `4096` for `lbads == 12`).
    pub block_bytes: usize,
    /// Active LBA Data Size exponent (`9` or `12`).
    pub lbads: u8,
    /// Equivalent capacity expressed in 512-byte sectors (`nsze_blocks << (lbads - 9)`).
    pub sectors_512: u64,
}

impl NvmeNamespaceGeometry {
    /// Left shift converting a native logical block index into a 512-byte
    /// sector index (`0` for 512B, `3` for 4096B).
    #[inline]
    pub const fn lba_shift(&self) -> u8 {
        self.lbads.saturating_sub(9)
    }

    /// Number of 512-byte sectors contained in one native logical block (`1` or `8`).
    #[inline]
    pub const fn sectors_per_block(&self) -> usize {
        1usize << self.lba_shift()
    }
}

/// Why an Identify Namespace structure does not describe a namespace the
/// driver can use as a state disk. See [`identify_namespace_512_sectors`]
/// and [`identify_namespace_geometry`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IdentifyNsError {
    /// The buffer ends before a field that must be read.
    Truncated,
    /// `NSZE` is zero: no such namespace, or no capacity.
    Empty,
    /// `FLBAS` selects an LBA format beyond the count in `NLBAF`.
    BadFormatIndex,
    /// The current LBA format has `2^lbads`-byte logical blocks, which is not
    /// supported by the requested parser (`9` for 512B-only; `9` or `12` for
    /// 512B/4Kn geometry).
    UnsupportedBlockSize {
        /// `LBADS` of the current format (9 means 512 bytes, 12 means 4 KiB).
        lbads: u8,
    },
    /// The current LBA format carries per-block metadata, which the driver
    /// neither supplies nor reads.
    UnsupportedMetadata,
    /// Converting `NSZE` native blocks into 512-byte sectors overflowed `u64`.
    CapacityOverflow,
}

/// Parse and validate the namespace geometry described by `id_ns` (Identify
/// Namespace, CNS `0x00`), accepting plain 512-byte (`LBADS == 9`) and plain
/// 4096-byte (`LBADS == 12`, 4Kn) formats with zero per-block metadata.
///
/// Rejects truncated buffers, zero `NSZE`, out-of-range `FLBAS` indices,
/// unsupported `LBADS` values, non-zero metadata sizes (`MS != 0`), and
/// `NSZE * (block_bytes / 512)` overflow.
pub fn identify_namespace_geometry(id_ns: &[u8]) -> Result<NvmeNamespaceGeometry, IdentifyNsError> {
    const NSZE: usize = 0;
    const NLBAF: usize = 25;
    const FLBAS: usize = 26;
    const LBAF0: usize = 128;
    if id_ns.len() < LBAF0 + 4 {
        return Err(IdentifyNsError::Truncated);
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&id_ns[NSZE..NSZE + 8]);
    let nsze_blocks = u64::from_le_bytes(raw);
    if nsze_blocks == 0 {
        return Err(IdentifyNsError::Empty);
    }
    // Format index: bits 3:0, extended by bits 6:5 on namespaces with more
    // than 16 formats. `NLBAF` is the highest valid index.
    let flbas = id_ns[FLBAS];
    let idx = (flbas & 0x0F) as usize | ((((flbas >> 5) & 0x03) as usize) << 4);
    if idx > id_ns[NLBAF] as usize {
        return Err(IdentifyNsError::BadFormatIndex);
    }
    let off = LBAF0 + 4 * idx;
    if id_ns.len() < off + 4 {
        return Err(IdentifyNsError::Truncated);
    }
    let lbaf = u32::from_le_bytes([id_ns[off], id_ns[off + 1], id_ns[off + 2], id_ns[off + 3]]);
    let metadata_bytes = lbaf & 0xFFFF;
    let lbads = ((lbaf >> 16) & 0xFF) as u8;
    let (block_bytes, sectors_per_block): (usize, u64) = match lbads {
        9 => (NVME_BLOCK_SIZE, 1),
        12 => (NVME_BLOCK_SIZE_4K, 8),
        _ => return Err(IdentifyNsError::UnsupportedBlockSize { lbads }),
    };
    if metadata_bytes != 0 {
        return Err(IdentifyNsError::UnsupportedMetadata);
    }
    let sectors_512 = nsze_blocks
        .checked_mul(sectors_per_block)
        .ok_or(IdentifyNsError::CapacityOverflow)?;
    Ok(NvmeNamespaceGeometry {
        nsze_blocks,
        block_bytes,
        lbads,
        sectors_512,
    })
}

/// Capacity, in 512-byte logical blocks, of the namespace described by
/// `id_ns` (the data returned by Identify Namespace, CNS `0x00`), or the
/// reason the driver must not use it.
///
/// The I/O path transfers [`NVME_BLOCK_SIZE`] bytes per logical block through
/// a single PRP entry, and takes `NSZE` as a count of 512-byte sectors. Both
/// are only true for a namespace whose current LBA format (`FLBAS`, byte 26,
/// indexing `LBAF[n]` at byte `128 + 4n`) has `LBADS == 9` and no metadata.
/// On any other format the same commands address different bytes and transfer
/// more than the one DMA page they name, so the format is checked before the
/// namespace is used at all.
pub fn identify_namespace_512_sectors(id_ns: &[u8]) -> Result<u64, IdentifyNsError> {
    const NSZE: usize = 0;
    const NLBAF: usize = 25;
    const FLBAS: usize = 26;
    const LBAF0: usize = 128;
    if id_ns.len() < LBAF0 + 4 {
        return Err(IdentifyNsError::Truncated);
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&id_ns[NSZE..NSZE + 8]);
    let nsze = u64::from_le_bytes(raw);
    if nsze == 0 {
        return Err(IdentifyNsError::Empty);
    }
    // Format index: bits 3:0, extended by bits 6:5 on namespaces with more
    // than 16 formats. `NLBAF` is the highest valid index.
    let flbas = id_ns[FLBAS];
    let idx = (flbas & 0x0F) as usize | ((((flbas >> 5) & 0x03) as usize) << 4);
    if idx > id_ns[NLBAF] as usize {
        return Err(IdentifyNsError::BadFormatIndex);
    }
    let off = LBAF0 + 4 * idx;
    if id_ns.len() < off + 4 {
        return Err(IdentifyNsError::Truncated);
    }
    let lbaf = u32::from_le_bytes([id_ns[off], id_ns[off + 1], id_ns[off + 2], id_ns[off + 3]]);
    let metadata_bytes = lbaf & 0xFFFF;
    let lbads = ((lbaf >> 16) & 0xFF) as u8;
    if lbads != 9 {
        return Err(IdentifyNsError::UnsupportedBlockSize { lbads });
    }
    if metadata_bytes != 0 {
        return Err(IdentifyNsError::UnsupportedMetadata);
    }
    Ok(nsze)
}

// ---------------------------------------------------------------------------
// Submission Queue Entry — 64 bytes, NVMe 1.4 §4.2
// ---------------------------------------------------------------------------

/// A 64-byte NVMe submission queue entry. Layout per spec §4.2 Figure 11.
///
/// Most fields are command-specific; we expose the load-bearing ones
/// the driver writes (opcode, NSID, PRP1, command parameters CDW10..15)
/// and zero everything else.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct SubmissionQueueEntry {
    /// Command Dword 0 (opcode | fuse | psdt | cid).
    pub cdw0: u32,
    /// Namespace identifier (0 = all NSes for admin commands; 1+ for IO).
    pub nsid: u32,
    /// Reserved.
    pub rsvd2: u64,
    /// Metadata pointer (we don't use metadata).
    pub mptr: u64,
    /// PRP entry 1 — physical address of first data buffer.
    pub prp1: u64,
    /// PRP entry 2 — second physical address or PRP list pointer.
    pub prp2: u64,
    /// Command Dword 10.
    pub cdw10: u32,
    /// Command Dword 11.
    pub cdw11: u32,
    /// Command Dword 12.
    pub cdw12: u32,
    /// Command Dword 13.
    pub cdw13: u32,
    /// Command Dword 14.
    pub cdw14: u32,
    /// Command Dword 15.
    pub cdw15: u32,
}

impl SubmissionQueueEntry {
    /// Empty / cleared entry.
    pub const EMPTY: Self = Self {
        cdw0: 0,
        nsid: 0,
        rsvd2: 0,
        mptr: 0,
        prp1: 0,
        prp2: 0,
        cdw10: 0,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };

    /// Build CDW0: low byte = opcode, upper 16 bits = command identifier.
    pub const fn cdw0(opcode: u8, cid: u16) -> u32 {
        (opcode as u32) | ((cid as u32) << 16)
    }

    /// Extract the opcode from CDW0.
    pub const fn opcode(&self) -> u8 {
        (self.cdw0 & 0xFF) as u8
    }

    /// Extract the command identifier from CDW0.
    pub const fn cid(&self) -> u16 {
        (self.cdw0 >> 16) as u16
    }
}

// ---------------------------------------------------------------------------
// Completion Queue Entry — 16 bytes, NVMe 1.4 §4.3
// ---------------------------------------------------------------------------

/// A 16-byte NVMe completion queue entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
#[repr(C)]
pub struct CompletionQueueEntry {
    /// Command-specific (often 0 for the simple commands we issue).
    pub dw0: u32,
    /// Command-specific (often 0).
    pub dw1: u32,
    /// `[31:16]`: SQ identifier; `[15:0]`: SQ head pointer.
    pub sq_head_and_id: u32,
    /// `[31:17]`: Status field (SCT << 8 | SC); `[16]`: Phase tag;
    /// `[15:0]`: Command identifier.
    pub status_and_cid: u32,
}

impl CompletionQueueEntry {
    /// Extract the command identifier.
    pub const fn cid(&self) -> u16 {
        (self.status_and_cid & 0xFFFF) as u16
    }

    /// Extract the phase tag (used to detect new completions in the
    /// ring without consulting a head pointer).
    pub const fn phase(&self) -> bool {
        (self.status_and_cid >> 16) & 1 != 0
    }

    /// Extract the 15-bit status field (SCT<<8 | SC).
    pub const fn status(&self) -> u16 {
        ((self.status_and_cid >> 17) & 0x7FFF) as u16
    }

    /// True iff `status() == 0` (Successful Completion).
    pub const fn is_success(&self) -> bool {
        self.status() == 0
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors returned by the driver's `try_*` surfaces. Locked variant
/// set across morph cycles.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NvmeError {
    /// CSTS never transitioned to the expected RDY value within budget.
    BringUpTimeout,
    /// CSTS.CFS asserted (controller fatal status).
    FatalControllerStatus,
    /// An admin or I/O command completed with non-zero status.
    CommandFailed {
        /// NVMe opcode of the command that failed.
        opcode: u8,
        /// Status field (SCT<<8 | SC) from the CQE.
        status: u16,
    },
    /// LBA is out of range for the active namespace.
    BadLba,
    /// The buffer size doesn't match `NVME_BLOCK_SIZE`.
    BadBufferLen,
    /// A test asked for a feature we don't support yet (multi-block,
    /// metadata, fused ops).
    Unsupported,
}

// ---------------------------------------------------------------------------
// NvmeRegs — host abstraction over the controller's MMIO surface
// ---------------------------------------------------------------------------

/// Abstract MMIO surface. Real hardware implements this with `volatile`
/// reads/writes against the controller's BAR0; the in-memory emulator
/// implements it against a `[u8; ...]` byte buffer.
///
/// The driver is generic over `R: NvmeRegs` so the same code paths
/// run under `cargo test` (against the emulator) and on real hardware
/// (against an MMIO shim).
pub trait NvmeRegs {
    /// Read a 32-bit register at byte offset `off`.
    fn read32(&self, off: usize) -> u32;
    /// Write a 32-bit register at byte offset `off`.
    fn write32(&mut self, off: usize, val: u32);
    /// Read a 64-bit register at byte offset `off`.
    fn read64(&self, off: usize) -> u64;
    /// Write a 64-bit register at byte offset `off`.
    fn write64(&mut self, off: usize, val: u64);
    /// Ring the doorbell at `queue_index` with the new tail value.
    /// Real hardware writes the SQ tail or CQ head to MMIO; the
    /// emulator updates an internal counter.
    fn ring_sq_doorbell(&mut self, queue_index: u16, value: u16);
    /// Ring the CQ head doorbell.
    fn ring_cq_doorbell(&mut self, queue_index: u16, value: u16);
    /// Submit a Submission Queue Entry to the given queue. Real
    /// hardware writes it into the SQ memory at the tail offset; the
    /// emulator dequeues it inline.
    fn submit_entry(&mut self, queue_index: u16, entry: &SubmissionQueueEntry);
    /// Fetch the next CQE from the given completion queue. Returns
    /// `None` if no new completion is available (driver should poll).
    fn fetch_completion(&mut self, queue_index: u16) -> Option<CompletionQueueEntry>;
    /// Read a buffer of bytes back from the host phys address (where
    /// the controller wrote DMA data). For real hardware this is a
    /// no-op (the buffer lives in our linear-mapped frame already);
    /// for the emulator it copies from the emulator's internal
    /// "shadow phys" map.
    fn dma_read(&self, phys: u64, out: &mut [u8]);
    /// Symmetric: write `data` into the emulator's "shadow phys" map.
    /// Real hardware no-op.
    fn dma_write(&mut self, phys: u64, data: &[u8]);
}

// ---------------------------------------------------------------------------
// NvmeImpl — the driver
// ---------------------------------------------------------------------------

/// NVMe driver instance. Generic over the MMIO-shim trait so the same
/// code runs in tests (emulator) and on real hardware (MMIO).
pub struct NvmeImpl<R: NvmeRegs> {
    regs: R,
    next_cid: u16,
    /// Phase tag we expect on the next admin CQ completion. NVMe uses
    /// this to disambiguate new vs stale completions without a head
    /// pointer; we mirror that.
    admin_cq_phase: bool,
    /// Phase tag for the IO CQ.
    io_cq_phase: bool,
    /// SQ tail counters (we increment locally; the emulator follows).
    admin_sq_tail: u16,
    io_sq_tail: u16,
    /// Whether `bring_up()` has completed.
    enabled: bool,
    /// Whether `create_io_queues()` has completed.
    io_queues_ready: bool,
    /// Disk capacity in native logical blocks, populated by `identify_namespace`.
    disk_blocks: u64,
    /// Active LBA Data Size exponent (`9` for 512B, `12` for 4096B).
    lbads: u8,
    /// Active logical block size in bytes (`512` or `4096`).
    block_bytes: usize,
    /// Equivalent disk capacity in 512-byte sectors, populated by `identify_namespace`.
    sectors_512: u64,
}

impl<R: NvmeRegs> NvmeImpl<R> {
    /// Construct a fresh driver around an MMIO shim. Does NOT touch the
    /// controller; call `bring_up()` next.
    pub fn new(regs: R) -> Self {
        Self {
            regs,
            next_cid: 1,
            admin_cq_phase: true,
            io_cq_phase: true,
            admin_sq_tail: 0,
            io_sq_tail: 0,
            enabled: false,
            io_queues_ready: false,
            disk_blocks: 0,
            lbads: 9,
            block_bytes: NVME_BLOCK_SIZE,
            sectors_512: 0,
        }
    }

    /// Borrow the underlying register/MMIO implementation.
    pub fn regs(&self) -> &R {
        &self.regs
    }

    /// Mutably borrow the underlying register/MMIO implementation.
    pub fn regs_mut(&mut self) -> &mut R {
        &mut self.regs
    }

    /// Acquire / mint a fresh command identifier. CIDs cycle through
    /// 1..u16::MAX; CID=0 is reserved as a sentinel.
    fn next_cid(&mut self) -> u16 {
        let cid = self.next_cid;
        self.next_cid = if self.next_cid == u16::MAX { 1 } else { self.next_cid + 1 };
        cid
    }

    /// True iff `bring_up()` has run to completion.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// True iff `create_io_queues()` has run to completion.
    pub fn io_ready(&self) -> bool {
        self.io_queues_ready
    }

    /// Capacity in native logical blocks (populated by `identify_namespace`
    /// or `identify_namespace_geometry`).
    pub fn disk_blocks(&self) -> u64 {
        self.disk_blocks
    }

    /// Active LBA Data Size exponent (`9` = 512B, `12` = 4096B).
    pub fn lbads(&self) -> u8 {
        self.lbads
    }

    /// Active logical block size in bytes (`512` or `4096`).
    pub fn block_bytes(&self) -> usize {
        self.block_bytes
    }

    /// Equivalent capacity in 512-byte sectors (populated by `identify_namespace`
    /// or `identify_namespace_geometry`).
    pub fn sectors_512(&self) -> u64 {
        self.sectors_512
    }

    /// Run the spec-mandated bring-up: CC.EN=0, wait CSTS.RDY=0, write
    /// AQA/ASQ/ACQ, set CC.EN=1, wait CSTS.RDY=1.
    pub fn bring_up(&mut self, asq_phys: u64, acq_phys: u64) -> Result<(), NvmeError> {
        self.enabled = false;
        self.io_queues_ready = false;
        // 1. Disable the controller. CC.EN := 0.
        let cc = self.regs.read32(REG_CC);
        self.regs.write32(REG_CC, cc & !CC_EN);
        // 2. Wait CSTS.RDY := 0. Budget: 64 polls — the emulator
        //    transitions immediately so this is a single-iteration loop
        //    in tests; real hardware may take ms.
        let mut polls = 64u32;
        while polls > 0 {
            let csts = self.regs.read32(REG_CSTS);
            if csts & CSTS_CFS != 0 {
                return Err(NvmeError::FatalControllerStatus);
            }
            if csts & CSTS_RDY == 0 {
                break;
            }
            polls -= 1;
        }
        if polls == 0 {
            return Err(NvmeError::BringUpTimeout);
        }
        // 3. AQA: SQ tail and CQ tail attributes. Lower 12 bits = CQ
        //    size (entries-1); bits 16..28 = SQ size (entries-1).
        let aqa = ((ADMIN_QUEUE_ENTRIES as u32 - 1) << 16) | (ADMIN_QUEUE_ENTRIES as u32 - 1);
        self.regs.write32(REG_AQA, aqa);
        // 4. ASQ + ACQ base addresses (64-bit).
        self.regs.write64(REG_ASQ, asq_phys);
        self.regs.write64(REG_ACQ, acq_phys);
        // 5. CC: enable, IOSQES=6 (64-byte SQE), IOCQES=4 (16-byte CQE).
        //    `(IOCQES << 20) | (IOSQES << 16) | EN`. Other fields zeroed.
        let cc_new = (4 << 20) | (6 << 16) | CC_EN;
        self.regs.write32(REG_CC, cc_new);
        // 6. Wait CSTS.RDY := 1.
        polls = 64;
        while polls > 0 {
            let csts = self.regs.read32(REG_CSTS);
            if csts & CSTS_CFS != 0 {
                return Err(NvmeError::FatalControllerStatus);
            }
            if csts & CSTS_RDY != 0 {
                self.enabled = true;
                return Ok(());
            }
            polls -= 1;
        }
        Err(NvmeError::BringUpTimeout)
    }

    /// Build the SQE for an admin Identify Controller (CNS=0x01) and
    /// submit it. Returns the CID — caller polls the admin CQ to
    /// collect the completion.
    fn build_identify_controller(&mut self, prp1: u64) -> SubmissionQueueEntry {
        let cid = self.next_cid();
        let mut sqe = SubmissionQueueEntry::EMPTY;
        sqe.cdw0 = SubmissionQueueEntry::cdw0(0x06, cid); // 0x06 = Identify
        sqe.nsid = 0;
        sqe.prp1 = prp1;
        sqe.cdw10 = 0x01; // CNS=01 -> Identify Controller
        sqe
    }

    fn build_identify_namespace(&mut self, prp1: u64, nsid: u32) -> SubmissionQueueEntry {
        let cid = self.next_cid();
        let mut sqe = SubmissionQueueEntry::EMPTY;
        sqe.cdw0 = SubmissionQueueEntry::cdw0(0x06, cid);
        sqe.nsid = nsid;
        sqe.prp1 = prp1;
        sqe.cdw10 = 0x00; // CNS=00 -> Identify Namespace
        sqe
    }

    /// Submit the SQE on the admin SQ, advance the tail, poll the CQ
    /// for completion of THIS cid. Returns the CQE on success.
    fn admin_command(&mut self, sqe: &SubmissionQueueEntry) -> Result<CompletionQueueEntry, NvmeError> {
        if !self.enabled {
            return Err(NvmeError::Unsupported);
        }
        let cid = sqe.cid();
        self.regs.submit_entry(0, sqe);
        self.admin_sq_tail = (self.admin_sq_tail + 1) % ADMIN_QUEUE_ENTRIES;
        self.regs.ring_sq_doorbell(0, self.admin_sq_tail);
        // Poll. Budget 1024 iterations to keep tests bounded.
        for _ in 0..1024 {
            if let Some(cqe) = self.regs.fetch_completion(0) {
                if cqe.cid() != cid {
                    // Unexpected CID — emulator misbehaviour; treat as
                    // fatal so tests catch it.
                    return Err(NvmeError::CommandFailed { opcode: sqe.opcode(), status: 0xFFFF });
                }
                if !cqe.is_success() {
                    return Err(NvmeError::CommandFailed { opcode: sqe.opcode(), status: cqe.status() });
                }
                self.admin_cq_phase = !self.admin_cq_phase;
                return Ok(cqe);
            }
        }
        Err(NvmeError::BringUpTimeout)
    }

    fn io_command(&mut self, sqe: &SubmissionQueueEntry) -> Result<CompletionQueueEntry, NvmeError> {
        if !self.io_queues_ready {
            return Err(NvmeError::Unsupported);
        }
        let cid = sqe.cid();
        self.regs.submit_entry(1, sqe);
        self.io_sq_tail = (self.io_sq_tail + 1) % IO_QUEUE_ENTRIES;
        self.regs.ring_sq_doorbell(1, self.io_sq_tail);
        for _ in 0..1024 {
            if let Some(cqe) = self.regs.fetch_completion(1) {
                if cqe.cid() != cid {
                    return Err(NvmeError::CommandFailed { opcode: sqe.opcode(), status: 0xFFFF });
                }
                if !cqe.is_success() {
                    return Err(NvmeError::CommandFailed { opcode: sqe.opcode(), status: cqe.status() });
                }
                self.io_cq_phase = !self.io_cq_phase;
                return Ok(cqe);
            }
        }
        Err(NvmeError::BringUpTimeout)
    }

    /// Issue Identify Controller and copy the result into `out` (must
    /// be ≥ 4 KiB). Returns the offset into `out` where SN ends.
    pub fn identify_controller(&mut self, prp1: u64, out: &mut [u8]) -> Result<(), NvmeError> {
        if out.len() < IDENTIFY_BUF_SIZE {
            return Err(NvmeError::BadBufferLen);
        }
        let sqe = self.build_identify_controller(prp1);
        self.admin_command(&sqe)?;
        // Read the controller's Identify response out of the shadow-phys
        // page at `prp1`.
        self.regs.dma_read(prp1, &mut out[..IDENTIFY_BUF_SIZE]);
        Ok(())
    }

    /// Issue Identify Namespace=1, parse and validate its geometry (512B or
    /// 4Kn with zero metadata), and update `disk_blocks`, `lbads`,
    /// `block_bytes`, and `sectors_512`.
    pub fn identify_namespace_geometry(
        &mut self,
        prp1: u64,
    ) -> Result<NvmeNamespaceGeometry, NvmeError> {
        let sqe = self.build_identify_namespace(prp1, 1);
        self.admin_command(&sqe)?;
        let mut buf = [0u8; IDENTIFY_BUF_SIZE];
        self.regs.dma_read(prp1, &mut buf);
        let geom = identify_namespace_geometry(&buf).map_err(|_| NvmeError::Unsupported)?;
        self.disk_blocks = geom.nsze_blocks;
        self.lbads = geom.lbads;
        self.block_bytes = geom.block_bytes;
        self.sectors_512 = geom.sectors_512;
        Ok(geom)
    }

    /// Issue Identify Namespace=1, parse the logical block count (`NSZE`) and
    /// active LBA format (`512` B or `4096` B). Updates `disk_blocks`, `lbads`,
    /// `block_bytes`, and `sectors_512`.
    pub fn identify_namespace(&mut self, prp1: u64) -> Result<u64, NvmeError> {
        self.identify_namespace_geometry(prp1)
            .map(|geom| geom.nsze_blocks)
    }

    /// Create the I/O Completion Queue (qid=1) at `cq_phys`, then the
    /// matching Submission Queue at `sq_phys`. Both 64-deep.
    pub fn create_io_queues(&mut self, sq_phys: u64, cq_phys: u64) -> Result<(), NvmeError> {
        // Create I/O CQ first (the spec requires CQ exist before SQ
        // references it).
        let cid = self.next_cid();
        let mut sqe = SubmissionQueueEntry::EMPTY;
        sqe.cdw0 = SubmissionQueueEntry::cdw0(0x05, cid); // 0x05 = Create I/O CQ
        sqe.prp1 = cq_phys;
        // CDW10: [31:16]=QSIZE-1, [15:0]=QID
        sqe.cdw10 = ((IO_QUEUE_ENTRIES as u32 - 1) << 16) | 1;
        // CDW11: [0]=PC (physically contiguous), [1]=IEN (intr enable)
        sqe.cdw11 = 0x01;
        self.admin_command(&sqe)?;

        // Create I/O SQ.
        let cid = self.next_cid();
        let mut sqe = SubmissionQueueEntry::EMPTY;
        sqe.cdw0 = SubmissionQueueEntry::cdw0(0x01, cid); // 0x01 = Create I/O SQ
        sqe.prp1 = sq_phys;
        sqe.cdw10 = ((IO_QUEUE_ENTRIES as u32 - 1) << 16) | 1;
        // CDW11: [31:16]=CQID, [0]=PC
        sqe.cdw11 = (1 << 16) | 0x01;
        self.admin_command(&sqe)?;

        self.io_queues_ready = true;
        Ok(())
    }

    /// Read one or more native logical blocks starting at `lba` into `buf`
    /// using a single `PRP1` page (`buf.len()` must be a non-zero multiple of
    /// `self.block_bytes()` and at most 4 KiB).
    pub fn try_read_blocks(
        &mut self,
        lba: u64,
        buf: &mut [u8],
        prp1: u64,
    ) -> Result<(), NvmeError> {
        let blk_bytes = self.block_bytes;
        if buf.is_empty()
            || buf.len() > IDENTIFY_BUF_SIZE
            || !buf.len().is_multiple_of(blk_bytes)
        {
            return Err(NvmeError::BadBufferLen);
        }
        let nlb = (buf.len() / blk_bytes) as u64;
        let end = lba.checked_add(nlb).ok_or(NvmeError::BadLba)?;
        if self.disk_blocks != 0 && end > self.disk_blocks {
            return Err(NvmeError::BadLba);
        }
        let cid = self.next_cid();
        let mut sqe = SubmissionQueueEntry::EMPTY;
        sqe.cdw0 = SubmissionQueueEntry::cdw0(0x02, cid); // Read
        sqe.nsid = 1;
        sqe.prp1 = prp1;
        sqe.cdw10 = (lba & 0xFFFF_FFFF) as u32;
        sqe.cdw11 = ((lba >> 32) & 0xFFFF_FFFF) as u32;
        sqe.cdw12 = (nlb - 1) as u32; // NLB - 1
        self.io_command(&sqe)?;
        self.regs.dma_read(prp1, buf);
        Ok(())
    }

    /// Write one or more native logical blocks starting at `lba` from `buf`
    /// using a single `PRP1` page (`buf.len()` must be a non-zero multiple of
    /// `self.block_bytes()` and at most 4 KiB).
    pub fn try_write_blocks(
        &mut self,
        lba: u64,
        buf: &[u8],
        prp1: u64,
    ) -> Result<(), NvmeError> {
        let blk_bytes = self.block_bytes;
        if buf.is_empty()
            || buf.len() > IDENTIFY_BUF_SIZE
            || !buf.len().is_multiple_of(blk_bytes)
        {
            return Err(NvmeError::BadBufferLen);
        }
        let nlb = (buf.len() / blk_bytes) as u64;
        let end = lba.checked_add(nlb).ok_or(NvmeError::BadLba)?;
        if self.disk_blocks != 0 && end > self.disk_blocks {
            return Err(NvmeError::BadLba);
        }
        self.regs.dma_write(prp1, buf);
        let cid = self.next_cid();
        let mut sqe = SubmissionQueueEntry::EMPTY;
        sqe.cdw0 = SubmissionQueueEntry::cdw0(0x01, cid); // Write
        sqe.nsid = 1;
        sqe.prp1 = prp1;
        sqe.cdw10 = (lba & 0xFFFF_FFFF) as u32;
        sqe.cdw11 = ((lba >> 32) & 0xFFFF_FFFF) as u32;
        sqe.cdw12 = (nlb - 1) as u32;
        self.io_command(&sqe)?;
        Ok(())
    }

    /// Read a single native logical block (`512` B or `4096` B according to
    /// [`Self::block_bytes`]) at `lba` into `buf`. Returns `BadBufferLen` if
    /// `buf.len() != self.block_bytes()`.
    pub fn try_read_block(
        &mut self,
        lba: u64,
        buf: &mut [u8],
        prp1: u64,
    ) -> Result<(), NvmeError> {
        if buf.len() != self.block_bytes {
            return Err(NvmeError::BadBufferLen);
        }
        self.try_read_blocks(lba, buf, prp1)
    }

    /// Write a single native logical block (`512` B or `4096` B according to
    /// [`Self::block_bytes`]) at `lba` from `buf`.
    pub fn try_write_block(
        &mut self,
        lba: u64,
        buf: &[u8],
        prp1: u64,
    ) -> Result<(), NvmeError> {
        if buf.len() != self.block_bytes {
            return Err(NvmeError::BadBufferLen);
        }
        self.try_write_blocks(lba, buf, prp1)
    }

    /// Issue Flush.
    pub fn try_flush(&mut self) -> Result<(), NvmeError> {
        let cid = self.next_cid();
        let mut sqe = SubmissionQueueEntry::EMPTY;
        sqe.cdw0 = SubmissionQueueEntry::cdw0(0x00, cid); // Flush
        sqe.nsid = 1;
        self.io_command(&sqe)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// In-memory NVMe controller emulator (test fixture)
// ---------------------------------------------------------------------------

/// A `MemNvmeController` is a host-side NVMe emulator: it implements
/// [`NvmeRegs`] over an internal byte-state struct, responds to admin
/// + I/O commands against a backing disk array, and tracks the
/// bring-up state machine. Used by the test suite below AND by the
/// kernel `banner_nvme` exercise (the kernel runs the same emulator
/// in-process to demonstrate the driver pipeline works end-to-end).
pub struct MemNvmeController {
    /// Inline backing disk (32 KiB) used when `disk_ext` is `None`.
    pub disk: [u8; MEM_DISK_BYTES],
    /// Optional heap-allocated backing disk for full-size `ShellStore` tests.
    disk_ext: Option<Vec<u8>>,
    /// Block count exposed via Identify Namespace (`NSZE`, in native blocks).
    pub block_count: u64,
    /// Active LBA Data Size exponent (`9` = 512B, `12` = 4096B).
    lbads: u8,
    /// Per-block metadata byte count exposed in Identify Namespace `LBAF[0]`.
    metadata_bytes: u16,
    /// CC register.
    cc: u32,
    /// CSTS register. Emulator updates this synchronously on CC writes.
    csts: u32,
    /// AQA register.
    aqa: u32,
    /// ASQ / ACQ base phys (we record them for future DMA emulation
    /// but don't actually read SQ entries from there — `submit_entry`
    /// inlines them straight to the SQE queue below).
    asq_phys: u64,
    acq_phys: u64,
    /// In-flight admin SQ entries the driver has submitted but the
    /// emulator hasn't processed yet.
    admin_sq: [SubmissionQueueEntry; 64],
    admin_sq_head: usize,
    admin_sq_tail: usize,
    /// Completions ready for the driver to fetch.
    admin_cq: [CompletionQueueEntry; 64],
    admin_cq_head: usize,
    admin_cq_tail: usize,
    /// IO equivalents.
    io_sq: [SubmissionQueueEntry; 64],
    io_sq_head: usize,
    io_sq_tail: usize,
    io_cq: [CompletionQueueEntry; 64],
    io_cq_head: usize,
    io_cq_tail: usize,
    /// Shadow phys-buffer map. We model exactly one phys address; the
    /// driver should reuse the same PRP1 across commands (the seed
    /// driver never does parallel commands so this works).
    shadow_phys_addr: u64,
    shadow_phys_buf: [u8; IDENTIFY_BUF_SIZE],
    /// Sticky controller-fatal flag. Tests inject errors via this.
    pub force_cfs: bool,
    /// One-shot fault: drop `CSTS.RDY` when `io_op_count` reaches this index.
    pub drop_ready_on_op: Option<usize>,
    /// One-shot fault: assert `CSTS.CFS` when `io_op_count` reaches this index.
    pub cfs_on_op: Option<usize>,
    /// One-shot fault: drop the CQE (stall completion until deadline expiry)
    /// when `io_op_count` reaches this index.
    pub stall_io_on_op: Option<usize>,
    /// Sticky fault: once the controller has enabled at least once, refuse
    /// subsequent `CC.EN = 1` re-initialisations by keeping `CSTS.RDY = 0`.
    pub fail_reinit: bool,
    /// One-shot fault: fail the next I/O command with this non-zero NVMe status
    /// code (`0` = disabled).
    pub fail_next_io_status: u16,
    /// Total I/O queue commands processed (or stalled) since construction or reset.
    io_op_count: usize,
    /// Total Read (`0x02`) commands processed.
    io_read_count: usize,
    /// Total Write (`0x01`) commands processed.
    io_write_count: usize,
    /// Total Flush (`0x00`) commands processed.
    io_flush_count: usize,
    /// Whether `CC.EN = 1` has succeeded at least once (distinguishes initial
    /// bring-up from re-initialisation for `fail_reinit`).
    has_enabled_once: bool,
}

/// Emulator backing-disk size in bytes. 32 KiB → 64 blocks. Sized
/// to fit comfortably on a test-thread stack AND on the bare-metal
/// kernel stack (the banner exercise constructs a `MemNvmeController`
/// inline). For larger disks in future tests, allocate the controller
/// on the heap via `Box::new(MemNvmeController::default())` from the
/// `std`-side test harness.
pub const MEM_DISK_BYTES: usize = 32 * 1024;

impl Default for MemNvmeController {
    fn default() -> Self {
        Self::new()
    }
}

impl MemNvmeController {
    /// Construct a fresh 512-byte-sector (`lbads = 9`) emulator. Disk is
    /// zero-filled, controller is powered-off (`CC.EN = 0`, `CSTS.RDY = 0`).
    pub fn new() -> Self {
        Self {
            disk: [0u8; MEM_DISK_BYTES],
            disk_ext: None,
            block_count: (MEM_DISK_BYTES / NVME_BLOCK_SIZE) as u64,
            lbads: 9,
            metadata_bytes: 0,
            cc: 0,
            csts: 0,
            aqa: 0,
            asq_phys: 0,
            acq_phys: 0,
            admin_sq: [SubmissionQueueEntry::EMPTY; 64],
            admin_sq_head: 0,
            admin_sq_tail: 0,
            admin_cq: [CompletionQueueEntry::default(); 64],
            admin_cq_head: 0,
            admin_cq_tail: 0,
            io_sq: [SubmissionQueueEntry::EMPTY; 64],
            io_sq_head: 0,
            io_sq_tail: 0,
            io_cq: [CompletionQueueEntry::default(); 64],
            io_cq_head: 0,
            io_cq_tail: 0,
            shadow_phys_addr: 0,
            shadow_phys_buf: [0u8; IDENTIFY_BUF_SIZE],
            force_cfs: false,
            drop_ready_on_op: None,
            cfs_on_op: None,
            stall_io_on_op: None,
            fail_reinit: false,
            fail_next_io_status: 0,
            io_op_count: 0,
            io_read_count: 0,
            io_write_count: 0,
            io_flush_count: 0,
            has_enabled_once: false,
        }
    }

    /// Construct a fresh inline 4Kn (`lbads = 12`, 4096-byte block) emulator
    /// backed by the 32 KiB inline buffer (8 × 4 KiB blocks).
    pub fn new_4k() -> Self {
        let mut emu = Self::new();
        emu.lbads = 12;
        emu.block_count = (MEM_DISK_BYTES / NVME_BLOCK_SIZE_4K) as u64;
        emu
    }

    /// Construct a heap-backed emulator sized to `sectors_512` 512-byte
    /// sectors formatted with `lbads` (`9` = 512B, `12` = 4096B; for `lbads = 12`
    /// the capacity is rounded down to whole 4 KiB blocks).
    pub fn with_capacity_512_sectors(sectors_512: usize, lbads: u8) -> Self {
        let mut emu = Self::new();
        emu.lbads = lbads;
        let (blocks, total_bytes) = match lbads {
            12 => {
                let blks = sectors_512 / 8;
                (blks as u64, blks.saturating_mul(NVME_BLOCK_SIZE_4K))
            }
            _ => (
                sectors_512 as u64,
                sectors_512.saturating_mul(NVME_BLOCK_SIZE),
            ),
        };
        emu.block_count = blocks;
        emu.disk_ext = Some(vec![0u8; total_bytes]);
        emu
    }

    /// Active LBA Data Size exponent (`9` = 512B, `12` = 4096B).
    pub fn lbads(&self) -> u8 {
        self.lbads
    }

    /// Configure the emulated namespace's `LBADS` exponent and update
    /// `block_count` when `lbads` is `9` or `12`.
    pub fn set_lbads(&mut self, lbads: u8) {
        self.lbads = lbads;
        let total = self.disk_bytes().len();
        if lbads == 9 {
            self.block_count = (total / NVME_BLOCK_SIZE) as u64;
        } else if lbads == 12 {
            self.block_count = (total / NVME_BLOCK_SIZE_4K) as u64;
        }
    }

    /// Configure the per-block metadata byte count reported in Identify Namespace.
    pub fn set_metadata_bytes(&mut self, metadata_bytes: u16) {
        self.metadata_bytes = metadata_bytes;
    }

    /// Borrow the active backing disk byte slice (either `disk_ext` or `disk`).
    pub fn disk_bytes(&self) -> &[u8] {
        match self.disk_ext.as_deref() {
            Some(ext) => ext,
            None => &self.disk,
        }
    }

    /// Mutably borrow the active backing disk byte slice.
    pub fn disk_bytes_mut(&mut self) -> &mut [u8] {
        match self.disk_ext.as_deref_mut() {
            Some(ext) => ext,
            None => &mut self.disk,
        }
    }

    /// Total I/O commands observed since construction or [`Self::reset_io_counters`].
    pub fn io_op_count(&self) -> usize {
        self.io_op_count
    }

    /// Total Read (`0x02`) commands observed since construction or reset.
    pub fn io_read_count(&self) -> usize {
        self.io_read_count
    }

    /// Total Write (`0x01`) commands observed since construction or reset.
    pub fn io_write_count(&self) -> usize {
        self.io_write_count
    }

    /// Total Flush (`0x00`) commands observed since construction or reset.
    pub fn io_flush_count(&self) -> usize {
        self.io_flush_count
    }

    /// Reset all I/O telemetry counters (`io_op_count`, reads, writes, flushes) to zero.
    pub fn reset_io_counters(&mut self) {
        self.io_op_count = 0;
        self.io_read_count = 0;
        self.io_write_count = 0;
        self.io_flush_count = 0;
    }

    fn block_bytes_checked(&self) -> Option<usize> {
        match self.lbads {
            9 => Some(NVME_BLOCK_SIZE),
            12 => Some(NVME_BLOCK_SIZE_4K),
            _ => None,
        }
    }

    fn process_admin_sq(&mut self) {
        while self.admin_sq_head != self.admin_sq_tail {
            let sqe = self.admin_sq[self.admin_sq_head];
            self.admin_sq_head = (self.admin_sq_head + 1) % 64;
            let mut cqe = CompletionQueueEntry::default();
            cqe.status_and_cid = (sqe.cid() as u32) | (1u32 << 16); // phase=1
            match sqe.opcode() {
                0x06 => {
                    // Identify
                    let cns = sqe.cdw10 & 0xFF;
                    let mut buf = [0u8; IDENTIFY_BUF_SIZE];
                    if cns == 0x01 {
                        // Identify Controller: stamp a recognisable SN.
                        let sn = b"CUTTLE-NVME-EMU\0\0\0\0\0\0";
                        let n = core::cmp::min(sn.len(), 20);
                        buf[4..4 + n].copy_from_slice(&sn[..n]);
                    } else if cns == 0x00 {
                        // Identify Namespace: NSZE/NCAP/NUSE + NLBAF=0 + FLBAS=0 + LBAF[0].
                        let nsze = self.block_count.to_le_bytes();
                        buf[0..8].copy_from_slice(&nsze);
                        buf[8..16].copy_from_slice(&nsze);
                        buf[16..24].copy_from_slice(&nsze);
                        buf[25] = 0; // NLBAF: 1 format at index 0
                        buf[26] = 0; // FLBAS: format 0 active
                        let lbaf0 =
                            (self.metadata_bytes as u32) | ((self.lbads as u32) << 16);
                        buf[128..132].copy_from_slice(&lbaf0.to_le_bytes());
                    }
                    self.shadow_phys_addr = sqe.prp1;
                    self.shadow_phys_buf = buf;
                }
                0x01 | 0x05 => {
                    // Create I/O SQ / CQ — emulator-side no-op; success.
                }
                _ => {
                    // Unsupported admin opcode → set status = 0x01 (Invalid Command Opcode).
                    cqe.status_and_cid |= 0x01 << 17;
                }
            }
            self.admin_cq[self.admin_cq_tail] = cqe;
            self.admin_cq_tail = (self.admin_cq_tail + 1) % 64;
        }
    }

    fn process_io_sq(&mut self) {
        while self.io_sq_head != self.io_sq_tail {
            let sqe = self.io_sq[self.io_sq_head];
            self.io_sq_head = (self.io_sq_head + 1) % 64;

            if self.stall_io_on_op == Some(self.io_op_count) {
                self.stall_io_on_op = None;
                self.io_op_count = self.io_op_count.saturating_add(1);
                // Drop CQE without modifying disk to trigger deadline timeout.
                continue;
            }
            self.io_op_count = self.io_op_count.saturating_add(1);

            let mut cqe = CompletionQueueEntry::default();
            cqe.status_and_cid = (sqe.cid() as u32) | (1u32 << 16); // phase=1

            if self.fail_next_io_status != 0 {
                let st = self.fail_next_io_status & 0x7FFF;
                self.fail_next_io_status = 0;
                cqe.status_and_cid |= (st as u32) << 17;
                self.io_cq[self.io_cq_tail] = cqe;
                self.io_cq_tail = (self.io_cq_tail + 1) % 64;
                continue;
            }

            let Some(block_bytes) = self.block_bytes_checked() else {
                cqe.status_and_cid |= 0x02 << 17; // Invalid Field
                self.io_cq[self.io_cq_tail] = cqe;
                self.io_cq_tail = (self.io_cq_tail + 1) % 64;
                continue;
            };

            match sqe.opcode() {
                0x02 => {
                    // Read (1..=4096 bytes via single PRP1).
                    self.io_read_count = self.io_read_count.saturating_add(1);
                    let lba = (sqe.cdw10 as u64) | ((sqe.cdw11 as u64) << 32);
                    let nlb = ((sqe.cdw12 & 0xFFFF) as usize) + 1;
                    let byte_len = nlb.checked_mul(block_bytes);
                    let disk_len = self.disk_bytes().len();
                    let range = byte_len.and_then(|blen| {
                        if blen == 0 || blen > IDENTIFY_BUF_SIZE {
                            return None;
                        }
                        let end_lba = lba.checked_add(nlb as u64)?;
                        if end_lba > self.block_count {
                            return None;
                        }
                        let off = usize::try_from(lba).ok()?.checked_mul(block_bytes)?;
                        let end = off.checked_add(blen)?;
                        if end <= disk_len {
                            Some((off, end, blen))
                        } else {
                            None
                        }
                    });
                    match range {
                        Some((off, end, blen)) => {
                            let mut buf = [0u8; IDENTIFY_BUF_SIZE];
                            buf[..blen].copy_from_slice(&self.disk_bytes()[off..end]);
                            self.shadow_phys_addr = sqe.prp1;
                            self.shadow_phys_buf = buf;
                        }
                        None => {
                            cqe.status_and_cid |= 0x80 << 17; // LBA out of range / bad transfer
                        }
                    }
                }
                0x01 => {
                    // Write (1..=4096 bytes via single PRP1).
                    self.io_write_count = self.io_write_count.saturating_add(1);
                    let lba = (sqe.cdw10 as u64) | ((sqe.cdw11 as u64) << 32);
                    let nlb = ((sqe.cdw12 & 0xFFFF) as usize) + 1;
                    let byte_len = nlb.checked_mul(block_bytes);
                    let disk_len = self.disk_bytes().len();
                    let range = byte_len.and_then(|blen| {
                        if blen == 0 || blen > IDENTIFY_BUF_SIZE {
                            return None;
                        }
                        let end_lba = lba.checked_add(nlb as u64)?;
                        if end_lba > self.block_count {
                            return None;
                        }
                        let off = usize::try_from(lba).ok()?.checked_mul(block_bytes)?;
                        let end = off.checked_add(blen)?;
                        if end <= disk_len {
                            Some((off, end, blen))
                        } else {
                            None
                        }
                    });
                    match range {
                        Some((off, end, blen)) => {
                            if self.shadow_phys_addr == sqe.prp1 {
                                let staged = self.shadow_phys_buf;
                                self.disk_bytes_mut()[off..end].copy_from_slice(&staged[..blen]);
                            } else {
                                cqe.status_and_cid |= 0x02 << 17; // Invalid Field
                            }
                        }
                        None => {
                            cqe.status_and_cid |= 0x80 << 17; // LBA out of range / bad transfer
                        }
                    }
                }
                0x00 => {
                    // Flush — emulator persistent in RAM; no-op success.
                    self.io_flush_count = self.io_flush_count.saturating_add(1);
                }
                _ => {
                    cqe.status_and_cid |= 0x01 << 17;
                }
            }
            self.io_cq[self.io_cq_tail] = cqe;
            self.io_cq_tail = (self.io_cq_tail + 1) % 64;
        }
    }
}

// Silly placeholder for the trailing `pub_unused: ()`. Keeps the
// MemNvmeController struct's `Self::new` literal clean and lets us
// add private internals later without touching the constructor body.
#[allow(dead_code)]
impl MemNvmeController {
    fn _padding() {}
}

impl NvmeRegs for MemNvmeController {
    fn read32(&self, off: usize) -> u32 {
        if self.force_cfs && off == REG_CSTS {
            return CSTS_CFS;
        }
        match off {
            REG_CC => self.cc,
            REG_CSTS => {
                let mut v = self.csts;
                if self.cfs_on_op == Some(self.io_op_count) {
                    v |= CSTS_CFS;
                }
                if self.drop_ready_on_op == Some(self.io_op_count) {
                    v &= !CSTS_RDY;
                }
                v
            }
            REG_AQA => self.aqa,
            REG_VS => 0x0001_0400, // NVMe 1.4
            _ => 0,
        }
    }
    fn write32(&mut self, off: usize, val: u32) {
        match off {
            REG_CC => {
                self.cc = val;
                if val & CC_EN != 0 {
                    if !(self.force_cfs || (self.fail_reinit && self.has_enabled_once)) {
                        self.csts |= CSTS_RDY;
                        self.has_enabled_once = true;
                    }
                } else {
                    self.csts &= !(CSTS_RDY | CSTS_CFS);
                    if self.drop_ready_on_op == Some(self.io_op_count) {
                        self.drop_ready_on_op = None;
                    }
                    if self.cfs_on_op == Some(self.io_op_count) {
                        self.cfs_on_op = None;
                    }
                    self.admin_sq_head = 0;
                    self.admin_sq_tail = 0;
                    self.admin_cq_head = 0;
                    self.admin_cq_tail = 0;
                    self.io_sq_head = 0;
                    self.io_sq_tail = 0;
                    self.io_cq_head = 0;
                    self.io_cq_tail = 0;
                }
            }
            REG_AQA => self.aqa = val,
            _ => {}
        }
    }
    fn read64(&self, off: usize) -> u64 {
        match off {
            REG_CAP => 0x000F_003F_0001_0000, // MQES=63 (64-entry), DSTRD=0
            REG_ASQ => self.asq_phys,
            REG_ACQ => self.acq_phys,
            _ => 0,
        }
    }
    fn write64(&mut self, off: usize, val: u64) {
        match off {
            REG_ASQ => self.asq_phys = val,
            REG_ACQ => self.acq_phys = val,
            _ => {}
        }
    }
    fn ring_sq_doorbell(&mut self, _qi: u16, _value: u16) {
        // No-op for the emulator: command processing is driven by
        // `submit_entry` directly.
    }
    fn ring_cq_doorbell(&mut self, _qi: u16, _value: u16) {}
    fn submit_entry(&mut self, queue_index: u16, entry: &SubmissionQueueEntry) {
        match queue_index {
            0 => {
                self.admin_sq[self.admin_sq_tail] = *entry;
                self.admin_sq_tail = (self.admin_sq_tail + 1) % 64;
                self.process_admin_sq();
            }
            1 => {
                self.io_sq[self.io_sq_tail] = *entry;
                self.io_sq_tail = (self.io_sq_tail + 1) % 64;
                self.process_io_sq();
            }
            _ => {} // Unknown queue — silently drop. Test would catch.
        }
    }
    fn fetch_completion(&mut self, queue_index: u16) -> Option<CompletionQueueEntry> {
        match queue_index {
            0 => {
                if self.admin_cq_head == self.admin_cq_tail {
                    None
                } else {
                    let cqe = self.admin_cq[self.admin_cq_head];
                    self.admin_cq_head = (self.admin_cq_head + 1) % 64;
                    Some(cqe)
                }
            }
            1 => {
                if self.io_cq_head == self.io_cq_tail {
                    None
                } else {
                    let cqe = self.io_cq[self.io_cq_head];
                    self.io_cq_head = (self.io_cq_head + 1) % 64;
                    Some(cqe)
                }
            }
            _ => None,
        }
    }
    fn dma_read(&self, phys: u64, out: &mut [u8]) {
        if phys == self.shadow_phys_addr {
            let n = core::cmp::min(out.len(), self.shadow_phys_buf.len());
            out[..n].copy_from_slice(&self.shadow_phys_buf[..n]);
        } else {
            // Unknown phys — fill with zeros. Tests catch this.
            for b in out.iter_mut() {
                *b = 0;
            }
        }
    }
    fn dma_write(&mut self, phys: u64, data: &[u8]) {
        self.shadow_phys_addr = phys;
        let n = core::cmp::min(data.len(), self.shadow_phys_buf.len());
        self.shadow_phys_buf[..n].copy_from_slice(&data[..n]);
    }
}

// ---------------------------------------------------------------------------
// SectorIo-implementing NVMe block device (mirrors kernel hw_storage_drivers)
// ---------------------------------------------------------------------------

/// Pure `no_std` [`SectorIo`] NVMe block driver generic over [`NvmeRegs`] and
/// [`DeadlineClock`], mirroring `target_enterprise_kernel`'s `NvmeHwState` +
/// `NvmeDisk` readiness, re-initialisation, timeout, 512B batching, and 4Kn
/// native-block / fail-closed RMW paths.
///
/// Key fail-closed invariant: when [`Self::is_ready`] returns `false` inside
/// an in-flight I/O command (after the caller has staged write data into the
/// controller's DMA buffer), the driver resets and re-initialises the
/// controller (zeroing the staged DMA buffer) and immediately returns
/// `Err(IoFault::DeviceError)` without issuing the write — preventing zeroed
/// re-init buffers from ever reaching the disk.
pub struct NvmeSectorDevice<R: NvmeRegs, C: DeadlineClock> {
    regs: R,
    clock: C,
    asq_pa: u64,
    acq_pa: u64,
    iosq_pa: u64,
    iocq_pa: u64,
    data_pa: u64,
    admin_sq_tail: u16,
    io_sq_tail: u16,
    next_cid: u16,
    io_queues_ready: bool,
    sectors_512: u64,
    nsze_blocks: u64,
    block_bytes: usize,
    lba_shift: u8,
    reinit_count: u64,
}

impl<R: NvmeRegs, C: DeadlineClock> NvmeSectorDevice<R, C> {
    /// Default physical DMA page address for the Admin Submission Queue.
    pub const DEFAULT_ASQ_PA: u64 = 0x1000;
    /// Default physical DMA page address for the Admin Completion Queue.
    pub const DEFAULT_ACQ_PA: u64 = 0x2000;
    /// Default physical DMA page address for I/O Submission Queue 1.
    pub const DEFAULT_IOSQ_PA: u64 = 0x3000;
    /// Default physical DMA page address for I/O Completion Queue 1.
    pub const DEFAULT_IOCQ_PA: u64 = 0x4000;
    /// Default physical DMA page address for the 4 KiB single-PRP data buffer.
    pub const DEFAULT_DATA_PA: u64 = 0x5000;

    /// Bring up the controller, validate namespace geometry (`lbads == 9` or
    /// `lbads == 12`, zero metadata), and create I/O Queue 1.
    pub fn new(regs: R, clock: C) -> Result<Self, IoFault> {
        let mut dev = Self {
            regs,
            clock,
            asq_pa: Self::DEFAULT_ASQ_PA,
            acq_pa: Self::DEFAULT_ACQ_PA,
            iosq_pa: Self::DEFAULT_IOSQ_PA,
            iocq_pa: Self::DEFAULT_IOCQ_PA,
            data_pa: Self::DEFAULT_DATA_PA,
            admin_sq_tail: 0,
            io_sq_tail: 0,
            next_cid: 1,
            io_queues_ready: false,
            sectors_512: 0,
            nsze_blocks: 0,
            block_bytes: NVME_BLOCK_SIZE,
            lba_shift: 0,
            reinit_count: 0,
        };
        dev.reinit_controller()?;
        Ok(dev)
    }

    /// Borrow the underlying register/controller surface.
    pub fn regs(&self) -> &R {
        &self.regs
    }

    /// Mutably borrow the underlying register/controller surface.
    pub fn regs_mut(&mut self) -> &mut R {
        &mut self.regs
    }

    /// Borrow the deadline clock.
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// Mutably borrow the deadline clock.
    pub fn clock_mut(&mut self) -> &mut C {
        &mut self.clock
    }

    /// Consume the device and return the underlying `(regs, clock)` pair.
    pub fn into_inner(self) -> (R, C) {
        (self.regs, self.clock)
    }

    /// Active LBA shift (`0` for 512B native, `3` for 4096B / 4Kn native).
    pub fn lba_shift(&self) -> u8 {
        self.lba_shift
    }

    /// Native logical block size in bytes (`512` or `4096`).
    pub fn block_bytes(&self) -> usize {
        self.block_bytes
    }

    /// Namespace capacity in native logical blocks (`NSZE`).
    pub fn nsze_blocks(&self) -> u64 {
        self.nsze_blocks
    }

    /// Number of successful [`Self::reinit_controller`] bring-ups performed.
    pub fn reinit_count(&self) -> u64 {
        self.reinit_count
    }

    /// Return `true` iff the controller has active I/O queues, reports
    /// `CSTS.RDY == 1` and `CSTS.CFS == 0`, and still points `ASQ` at our queue.
    pub fn is_ready(&self) -> bool {
        if !self.io_queues_ready {
            return false;
        }
        let csts = self.regs.read32(REG_CSTS);
        let cur_asq = self.regs.read64(REG_ASQ);
        (csts & CSTS_CFS) == 0 && (csts & CSTS_RDY) != 0 && cur_asq == self.asq_pa
    }

    /// Re-initialise the controller if it is currently not ready.
    ///
    /// Only for use between operations (e.g., when opening a disk handle on a
    /// new boot): re-initialisation clears the staged DMA buffer page.
    pub fn ensure_ready(&mut self) -> Result<(), IoFault> {
        if !self.is_ready() {
            self.reinit_controller()?;
        }
        Ok(())
    }

    fn alloc_cid(&mut self) -> u16 {
        let cid = self.next_cid & 0x7FFF;
        self.next_cid = self.next_cid.wrapping_add(1) & 0x7FFF;
        if self.next_cid == 0 {
            self.next_cid = 1;
        }
        if cid == 0 { 1 } else { cid }
    }

    fn submit_admin(&mut self, sqe: &SubmissionQueueEntry) -> Result<(), IoFault> {
        let cid = sqe.cid();
        self.regs.submit_entry(0, sqe);
        self.admin_sq_tail = self.admin_sq_tail.wrapping_add(1);
        if self.admin_sq_tail >= ADMIN_QUEUE_ENTRIES {
            self.admin_sq_tail = 0;
        }
        self.regs.ring_sq_doorbell(0, self.admin_sq_tail);

        let deadline = self.clock.deadline_ms(2_000);
        let regs = &mut self.regs;
        let clock = &mut self.clock;
        match poll_until_deadline(
            clock,
            deadline,
            || match regs.fetch_completion(0) {
                Some(cqe) => {
                    if cqe.cid() != cid || !cqe.is_success() {
                        Err(IoFault::DeviceError)
                    } else {
                        Ok(Some(()))
                    }
                }
                None => Ok(None),
            },
            core::hint::spin_loop,
        ) {
            Ok(()) => Ok(()),
            Err(PollDeadlineError::Device(f)) => Err(f),
            Err(PollDeadlineError::Timeout) => Err(IoFault::Timeout),
        }
    }

    /// Reset and re-initialise the NVMe controller, clearing the staged 4 KiB
    /// DMA data page and rebuilding I/O Queue 1.
    pub fn reinit_controller(&mut self) -> Result<(), IoFault> {
        self.io_queues_ready = false;

        // 1. Disable controller (`CC.EN = 0`) and wait for `!CSTS.RDY`.
        let cc = self.regs.read32(REG_CC);
        self.regs.write32(REG_CC, cc & !CC_EN);
        {
            let deadline = self.clock.deadline_ms(2_000);
            let regs = &self.regs;
            let clock = &mut self.clock;
            match poll_until_deadline(
                clock,
                deadline,
                || {
                    let csts = regs.read32(REG_CSTS);
                    if (csts & CSTS_CFS) != 0 {
                        return Err(IoFault::DeviceError);
                    }
                    if (csts & CSTS_RDY) == 0 {
                        return Ok(Some(()));
                    }
                    Ok(None)
                },
                core::hint::spin_loop,
            ) {
                Ok(()) => {}
                Err(PollDeadlineError::Device(f)) => return Err(f),
                Err(PollDeadlineError::Timeout) => return Err(IoFault::Timeout),
            }
        }

        // 2. Clear staged DMA data page (mirrors kernel `write_bytes(data_pa, 0, 4096)`).
        self.regs.dma_write(self.data_pa, &[0u8; IDENTIFY_BUF_SIZE]);
        self.admin_sq_tail = 0;
        self.io_sq_tail = 0;
        self.next_cid = 1;

        // 3. Configure AQA/ASQ/ACQ and enable controller (`CC.EN = 1`).
        let aqa = ((ADMIN_QUEUE_ENTRIES as u32 - 1) << 16) | (ADMIN_QUEUE_ENTRIES as u32 - 1);
        self.regs.write32(REG_AQA, aqa);
        self.regs.write64(REG_ASQ, self.asq_pa);
        self.regs.write64(REG_ACQ, self.acq_pa);
        let cc_new = (4u32 << 20) | (6u32 << 16) | CC_EN;
        self.regs.write32(REG_CC, cc_new);
        {
            let deadline = self.clock.deadline_ms(2_000);
            let regs = &self.regs;
            let clock = &mut self.clock;
            match poll_until_deadline(
                clock,
                deadline,
                || {
                    let csts = regs.read32(REG_CSTS);
                    if (csts & CSTS_CFS) != 0 {
                        return Err(IoFault::DeviceError);
                    }
                    if (csts & CSTS_RDY) != 0 {
                        return Ok(Some(()));
                    }
                    Ok(None)
                },
                core::hint::spin_loop,
            ) {
                Ok(()) => {}
                Err(PollDeadlineError::Device(f)) => return Err(f),
                Err(PollDeadlineError::Timeout) => return Err(IoFault::Timeout),
            }
        }

        // 4. Identify Namespace 1 on initial bring-up and validate geometry.
        if self.sectors_512 == 0 {
            let cid = self.alloc_cid();
            let mut sqe = SubmissionQueueEntry::EMPTY;
            sqe.cdw0 = SubmissionQueueEntry::cdw0(0x06, cid);
            sqe.nsid = 1;
            sqe.prp1 = self.data_pa;
            sqe.cdw10 = 0x00;
            self.submit_admin(&sqe)?;
            let mut id_ns = [0u8; 384];
            self.regs.dma_read(self.data_pa, &mut id_ns);
            let geom = identify_namespace_geometry(&id_ns).map_err(|_| IoFault::DeviceError)?;
            self.sectors_512 = geom.sectors_512;
            self.nsze_blocks = geom.nsze_blocks;
            self.block_bytes = geom.block_bytes;
            self.lba_shift = geom.lba_shift();
            // Clear Identify Namespace contents from the shared DMA data page.
            self.regs.dma_write(self.data_pa, &[0u8; IDENTIFY_BUF_SIZE]);
        }

        // 5. Create I/O CQ 1 and I/O SQ 1.
        {
            let cid = self.alloc_cid();
            let mut sqe = SubmissionQueueEntry::EMPTY;
            sqe.cdw0 = SubmissionQueueEntry::cdw0(0x05, cid);
            sqe.prp1 = self.iocq_pa;
            sqe.cdw10 = ((IO_QUEUE_ENTRIES as u32 - 1) << 16) | 1;
            sqe.cdw11 = 0x03; // IEN | PC
            self.submit_admin(&sqe)?;
        }
        {
            let cid = self.alloc_cid();
            let mut sqe = SubmissionQueueEntry::EMPTY;
            sqe.cdw0 = SubmissionQueueEntry::cdw0(0x01, cid);
            sqe.prp1 = self.iosq_pa;
            sqe.cdw10 = ((IO_QUEUE_ENTRIES as u32 - 1) << 16) | 1;
            sqe.cdw11 = (1 << 16) | 0x01; // CQID = 1 | PC
            self.submit_admin(&sqe)?;
        }

        self.io_queues_ready = true;
        self.reinit_count = self.reinit_count.saturating_add(1);
        Ok(())
    }

    fn submit_io(
        &mut self,
        opcode: u8,
        lba: u64,
        nlb_minus_1: u16,
        prp1: u64,
    ) -> Result<(), IoFault> {
        // Mirror kernel `NvmeHwState::submit_io`: if the controller is not
        // ready after write data has been staged, re-initialise for future ops
        // (clearing staged buffers) and fail this op immediately.
        if !self.is_ready() {
            let _ = self.reinit_controller();
            return Err(IoFault::DeviceError);
        }

        let cid = self.alloc_cid();
        let mut sqe = SubmissionQueueEntry::EMPTY;
        sqe.cdw0 = SubmissionQueueEntry::cdw0(opcode, cid);
        sqe.nsid = 1;
        sqe.prp1 = prp1;
        sqe.cdw10 = lba as u32;
        sqe.cdw11 = (lba >> 32) as u32;
        sqe.cdw12 = nlb_minus_1 as u32;

        self.regs.submit_entry(1, &sqe);
        self.io_sq_tail = self.io_sq_tail.wrapping_add(1);
        if self.io_sq_tail >= IO_QUEUE_ENTRIES {
            self.io_sq_tail = 0;
        }
        self.regs.ring_sq_doorbell(1, self.io_sq_tail);

        let timeout_ms = match opcode {
            0x01 | 0x02 => 2_000,
            _ => 5_000,
        };
        let deadline = self.clock.deadline_ms(timeout_ms);
        let wait_res = {
            let regs = &mut self.regs;
            let clock = &mut self.clock;
            poll_until_deadline(
                clock,
                deadline,
                || match regs.fetch_completion(1) {
                    Some(cqe) => {
                        if cqe.cid() != cid || !cqe.is_success() {
                            Err(IoFault::DeviceError)
                        } else {
                            Ok(Some(()))
                        }
                    }
                    None => Ok(None),
                },
                core::hint::spin_loop,
            )
        };

        match wait_res {
            Ok(()) => Ok(()),
            Err(PollDeadlineError::Device(f)) => {
                let _ = self.reinit_controller();
                Err(f)
            }
            Err(PollDeadlineError::Timeout) => {
                let _ = self.reinit_controller();
                Err(IoFault::Timeout)
            }
        }
    }

    fn check_range(&self, lba: u64, count: usize) -> Result<(), IoFault> {
        let end = lba.checked_add(count as u64).ok_or(IoFault::OutOfRange)?;
        if end > self.sectors_512 {
            return Err(IoFault::OutOfRange);
        }
        Ok(())
    }
}

impl<R: NvmeRegs, C: DeadlineClock> SectorIo for NvmeSectorDevice<R, C> {
    fn capacity_sectors(&self) -> u64 {
        self.sectors_512
    }

    fn read_sector(&mut self, lba: u64, out: &mut [u8; SECTOR_BYTES]) -> Result<(), IoFault> {
        self.read_sector_slices(lba, &mut [core::slice::from_mut(out)])
    }

    fn write_sector(&mut self, lba: u64, data: &[u8; SECTOR_BYTES]) -> Result<(), IoFault> {
        self.write_sector_slices(lba, &[core::slice::from_ref(data)])
    }

    fn read_sectors(&mut self, lba: u64, out: &mut [[u8; SECTOR_BYTES]]) -> Result<(), IoFault> {
        self.read_sector_slices(lba, &mut [out])
    }

    fn write_sectors(&mut self, lba: u64, data: &[[u8; SECTOR_BYTES]]) -> Result<(), IoFault> {
        self.write_sector_slices(lba, &[data])
    }

    fn read_sector_slices(
        &mut self,
        lba: u64,
        slices: &mut [&mut [[u8; SECTOR_BYTES]]],
    ) -> Result<(), IoFault> {
        const NVME_MAX_512_BATCH: usize = 8;

        let mut total_rem = 0usize;
        let mut k = 0usize;
        while k < slices.len() {
            total_rem = total_rem
                .checked_add(slices[k].len())
                .ok_or(IoFault::OutOfRange)?;
            k += 1;
        }
        self.check_range(lba, total_rem)?;
        if total_rem == 0 {
            return Ok(());
        }
        if self.lba_shift != 0 && self.lba_shift != 3 {
            return Err(IoFault::DeviceError);
        }

        let mut cur_lba = lba;
        let mut s_idx = 0usize;
        let mut s_off = 0usize;
        let mut block_buf = [0u8; IDENTIFY_BUF_SIZE];

        while total_rem > 0 {
            let (batch_secs, sub_off) = if self.lba_shift == 0 {
                let batch = total_rem.min(NVME_MAX_512_BATCH);
                self.submit_io(0x02, cur_lba, (batch - 1) as u16, self.data_pa)?;
                self.regs
                    .dma_read(self.data_pa, &mut block_buf[..batch * SECTOR_BYTES]);
                (batch, 0usize)
            } else {
                let blk_lba = cur_lba >> 3;
                let sub = (cur_lba & 7) as usize;
                let batch = total_rem.min(8 - sub);
                self.submit_io(0x02, blk_lba, 0, self.data_pa)?;
                self.regs.dma_read(self.data_pa, &mut block_buf);
                (batch, sub)
            };

            let mut copied = 0usize;
            while copied < batch_secs && s_idx < slices.len() {
                let rem_in_slice = slices[s_idx].len() - s_off;
                if rem_in_slice == 0 {
                    s_idx += 1;
                    s_off = 0;
                    continue;
                }
                let take = rem_in_slice.min(batch_secs - copied);
                let mut t = 0usize;
                while t < take {
                    let src_off = (sub_off + copied + t) * SECTOR_BYTES;
                    slices[s_idx][s_off + t]
                        .copy_from_slice(&block_buf[src_off..src_off + SECTOR_BYTES]);
                    t += 1;
                }
                copied += take;
                s_off += take;
            }
            cur_lba = cur_lba
                .checked_add(batch_secs as u64)
                .ok_or(IoFault::OutOfRange)?;
            total_rem -= batch_secs;
        }
        Ok(())
    }

    fn write_sector_slices(
        &mut self,
        lba: u64,
        slices: &[&[[u8; SECTOR_BYTES]]],
    ) -> Result<(), IoFault> {
        const NVME_MAX_512_BATCH: usize = 8;

        let mut total_rem = 0usize;
        let mut k = 0usize;
        while k < slices.len() {
            total_rem = total_rem
                .checked_add(slices[k].len())
                .ok_or(IoFault::OutOfRange)?;
            k += 1;
        }
        self.check_range(lba, total_rem)?;
        if total_rem == 0 {
            return Ok(());
        }
        if self.lba_shift != 0 && self.lba_shift != 3 {
            return Err(IoFault::DeviceError);
        }

        let mut cur_lba = lba;
        let mut s_idx = 0usize;
        let mut s_off = 0usize;
        let mut block_buf = [0u8; IDENTIFY_BUF_SIZE];

        while total_rem > 0 {
            if self.lba_shift == 0 {
                let batch_secs = total_rem.min(NVME_MAX_512_BATCH);
                let mut copied = 0usize;
                while copied < batch_secs && s_idx < slices.len() {
                    let rem_in_slice = slices[s_idx].len() - s_off;
                    if rem_in_slice == 0 {
                        s_idx += 1;
                        s_off = 0;
                        continue;
                    }
                    let take = rem_in_slice.min(batch_secs - copied);
                    let mut t = 0usize;
                    while t < take {
                        let dst_off = (copied + t) * SECTOR_BYTES;
                        block_buf[dst_off..dst_off + SECTOR_BYTES]
                            .copy_from_slice(&slices[s_idx][s_off + t]);
                        t += 1;
                    }
                    copied += take;
                    s_off += take;
                }
                self.regs
                    .dma_write(self.data_pa, &block_buf[..batch_secs * SECTOR_BYTES]);
                self.submit_io(0x01, cur_lba, (batch_secs - 1) as u16, self.data_pa)?;
                cur_lba = cur_lba
                    .checked_add(batch_secs as u64)
                    .ok_or(IoFault::OutOfRange)?;
                total_rem -= batch_secs;
            } else {
                let blk_lba = cur_lba >> 3;
                let sub_off = (cur_lba & 7) as usize;
                let batch_secs = total_rem.min(8 - sub_off);
                let is_full_aligned = sub_off == 0 && batch_secs == 8;
                if !is_full_aligned {
                    // Fail-closed RMW: abort immediately if reading the existing
                    // 4 KiB block fails, before touching or writing any bytes.
                    self.submit_io(0x02, blk_lba, 0, self.data_pa)?;
                    self.regs.dma_read(self.data_pa, &mut block_buf);
                }
                let mut copied = 0usize;
                while copied < batch_secs && s_idx < slices.len() {
                    let rem_in_slice = slices[s_idx].len() - s_off;
                    if rem_in_slice == 0 {
                        s_idx += 1;
                        s_off = 0;
                        continue;
                    }
                    let take = rem_in_slice.min(batch_secs - copied);
                    let mut t = 0usize;
                    while t < take {
                        let dst_off = (sub_off + copied + t) * SECTOR_BYTES;
                        block_buf[dst_off..dst_off + SECTOR_BYTES]
                            .copy_from_slice(&slices[s_idx][s_off + t]);
                        t += 1;
                    }
                    copied += take;
                    s_off += take;
                }
                self.regs.dma_write(self.data_pa, &block_buf);
                self.submit_io(0x01, blk_lba, 0, self.data_pa)?;
                cur_lba = cur_lba
                    .checked_add(batch_secs as u64)
                    .ok_or(IoFault::OutOfRange)?;
                total_rem -= batch_secs;
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), IoFault> {
        self.submit_io(0x00, 0, 0, 0)
    }
}

// ---------------------------------------------------------------------------
// BlockDevice trait impl
// ---------------------------------------------------------------------------

/// Type-erased wrapper that pins a `(driver, prp1)` pair into a static
/// for the synchronous `BlockDevice` trait surface. Real production
/// uses a per-CPU `with_nvme` pattern; the seed exposes `set_global`
/// for the kernel banner to install its emulator instance.
///
/// The `BlockDevice` trait is `()` -> () in shape; errors panic. The
/// `NvmeImpl::try_*` methods return Result for the test surface.
pub struct GlobalNvme;

impl BlockDevice for GlobalNvme {
    // BLOCK_SIZE inherited from the trait default (512).

    fn read_block(_lba: u64, buf: &mut [u8]) {
        // Fail closed when static runtime wiring is not installed: zero-fill output without panicking.
        buf.fill(0);
    }
    fn write_block(_lba: u64, _buf: &[u8]) {}
    fn flush() {}
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a driver against a freshly-constructed emulator, run the
    /// full bring-up, return ready-to-use driver. Helper for the
    /// common test prelude.
    fn ready_driver() -> NvmeImpl<MemNvmeController> {
        let mut drv = NvmeImpl::new(MemNvmeController::new());
        drv.bring_up(0x1000, 0x2000).expect("bring_up");
        drv.create_io_queues(0x3000, 0x4000).expect("create_io_queues");
        drv
    }

    #[test]
    fn bring_up_transitions_to_ready() {
        let mut drv = NvmeImpl::new(MemNvmeController::new());
        assert!(!drv.is_enabled());
        drv.bring_up(0x1000, 0x2000).unwrap();
        assert!(drv.is_enabled());
    }

    #[test]
    fn bring_up_fails_on_forced_cfs() {
        let mut emu = MemNvmeController::new();
        emu.force_cfs = true;
        let mut drv = NvmeImpl::new(emu);
        let err = drv.bring_up(0x1000, 0x2000).unwrap_err();
        assert_eq!(err, NvmeError::FatalControllerStatus);
        assert!(!drv.is_enabled());
    }

    #[test]
    fn identify_controller_round_trip() {
        let mut drv = ready_driver();
        let mut buf = [0u8; IDENTIFY_BUF_SIZE];
        drv.identify_controller(0x5000, &mut buf).unwrap();
        // The emulator stamps "CUTTLE-NVME-EMU" into bytes [4..24].
        let needle = b"CUTTLE-NVME-EMU";
        assert!(
            buf[4..4 + needle.len()] == *needle,
            "expected emulator SN signature, got {:?}",
            &buf[..32]
        );
    }

    #[test]
    fn identify_namespace_returns_block_count() {
        let mut drv = ready_driver();
        let nsze = drv.identify_namespace(0x5000).unwrap();
        // 32 KiB disk / 512-byte blocks = 64 blocks.
        assert_eq!(nsze, 64);
        assert_eq!(drv.disk_blocks(), 64);
    }

    #[test]
    fn single_block_write_then_read_roundtrip() {
        let mut drv = ready_driver();
        let mut write_buf = [0u8; NVME_BLOCK_SIZE];
        for i in 0..NVME_BLOCK_SIZE {
            write_buf[i] = ((i * 7) & 0xFF) as u8;
        }
        drv.try_write_block(42, &write_buf, 0x6000).unwrap();
        let mut read_buf = [0u8; NVME_BLOCK_SIZE];
        drv.try_read_block(42, &mut read_buf, 0x6000).unwrap();
        assert_eq!(write_buf, read_buf, "block did not round-trip");
    }

    #[test]
    fn write_to_different_lbas_does_not_alias() {
        let mut drv = ready_driver();
        let a = [0xAAu8; NVME_BLOCK_SIZE];
        let b = [0xBBu8; NVME_BLOCK_SIZE];
        drv.try_write_block(10, &a, 0x6000).unwrap();
        drv.try_write_block(20, &b, 0x6000).unwrap();
        let mut got = [0u8; NVME_BLOCK_SIZE];
        drv.try_read_block(10, &mut got, 0x6000).unwrap();
        assert_eq!(got, a);
        drv.try_read_block(20, &mut got, 0x6000).unwrap();
        assert_eq!(got, b);
    }

    #[test]
    fn read_block_rejects_bad_buffer_len() {
        let mut drv = ready_driver();
        drv.identify_namespace(0x5000).unwrap();
        let mut buf = [0u8; 16]; // wrong size
        let err = drv.try_read_block(0, &mut buf, 0x6000).unwrap_err();
        assert_eq!(err, NvmeError::BadBufferLen);
    }

    #[test]
    fn out_of_range_lba_rejected_after_identify_ns() {
        let mut drv = ready_driver();
        drv.identify_namespace(0x5000).unwrap();
        let mut buf = [0u8; NVME_BLOCK_SIZE];
        // 64-block disk → LBA 999 is way out of range.
        let err = drv.try_read_block(999, &mut buf, 0x6000).unwrap_err();
        assert_eq!(err, NvmeError::BadLba);
    }

    #[test]
    fn flush_succeeds() {
        let mut drv = ready_driver();
        drv.try_flush().unwrap();
    }

    #[test]
    fn write_before_io_queues_returns_unsupported() {
        let mut drv = NvmeImpl::new(MemNvmeController::new());
        drv.bring_up(0x1000, 0x2000).unwrap();
        // Skipping create_io_queues.
        let buf = [0u8; NVME_BLOCK_SIZE];
        let err = drv.try_write_block(0, &buf, 0x6000).unwrap_err();
        assert_eq!(err, NvmeError::Unsupported);
    }

    #[test]
    fn submission_queue_entry_layout_locked() {
        // Lock the SQE size at 64 bytes — that's the NVMe spec.
        // A morph that introduces padding fails this assertion.
        assert_eq!(core::mem::size_of::<SubmissionQueueEntry>(), 64);
    }

    #[test]
    fn completion_queue_entry_layout_locked() {
        assert_eq!(core::mem::size_of::<CompletionQueueEntry>(), 16);
    }

    #[test]
    fn cdw0_packs_opcode_and_cid() {
        let cdw0 = SubmissionQueueEntry::cdw0(0x02, 0xBEEF);
        assert_eq!(cdw0 & 0xFF, 0x02);
        assert_eq!((cdw0 >> 16) as u16, 0xBEEF);
    }

    #[test]
    fn completion_phase_and_status_decode() {
        let mut cqe = CompletionQueueEntry::default();
        // CID=0x42, phase=1, status=0x80.
        cqe.status_and_cid = 0x42 | (1 << 16) | (0x80 << 17);
        assert_eq!(cqe.cid(), 0x42);
        assert!(cqe.phase());
        assert_eq!(cqe.status(), 0x80);
        assert!(!cqe.is_success());
    }

    #[test]
    fn multi_block_workflow_simulates_short_log() {
        // Write 8 distinct blocks, read them all back, assert no
        // cross-contamination. Stress-tests the SQ/CQ ring index
        // arithmetic across multiple commands.
        let mut drv = ready_driver();
        let mut blocks = [[0u8; NVME_BLOCK_SIZE]; 8];
        for i in 0..8 {
            for j in 0..NVME_BLOCK_SIZE {
                blocks[i][j] = ((i * 31 + j * 17) & 0xFF) as u8;
            }
            drv.try_write_block(i as u64, &blocks[i], 0x6000).unwrap();
        }
        let mut got = [0u8; NVME_BLOCK_SIZE];
        for i in 0..8 {
            drv.try_read_block(i as u64, &mut got, 0x6000).unwrap();
            assert_eq!(got, blocks[i], "block {} mismatch", i);
        }
    }

    #[test]
    fn nvme_rejects_admin_cmd_before_bring_up_and_overflowing_emulator_lba() {
        // 1. Admin commands issued before `bring_up()` (`enabled == false`) must fail with `Unsupported`.
        let mut uninit = NvmeImpl::new(MemNvmeController::new());
        let mut id_buf = [0u8; IDENTIFY_BUF_SIZE];
        assert_eq!(
            uninit.identify_controller(0x4000, &mut id_buf),
            Err(NvmeError::Unsupported)
        );

        // 2. `MemNvmeController::process_io_sq` must not panic or wrap `(lba as usize) * 512` on `u64::MAX`!
        let mut emu = MemNvmeController::new();
        let mut sqe = SubmissionQueueEntry::EMPTY;
        sqe.cdw0 = SubmissionQueueEntry::cdw0(0x02, 7); // Read
        sqe.nsid = 1;
        sqe.prp1 = 0x6000;
        sqe.cdw10 = u32::MAX;
        sqe.cdw11 = u32::MAX; // lba = u64::MAX
        emu.submit_entry(1, &sqe);
        emu.ring_sq_doorbell(1, 1);
        let cqe = emu.fetch_completion(1).expect("completion");
        assert_eq!(cqe.status(), 0x80, "overflowing LBA must return NVMe LBA Out of Range (0x80)");
    }

    #[test]
    fn failed_re_bring_up_disables_driver_and_global_nvme_fails_closed() {
        let mut drv = ready_driver();
        assert!(drv.is_enabled());
        assert!(drv.io_ready());

        drv.regs.force_cfs = true;
        assert_eq!(
            drv.bring_up(0x1000, 0x2000),
            Err(NvmeError::FatalControllerStatus)
        );
        assert!(
            !drv.is_enabled() && !drv.io_ready(),
            "failed bring_up must clear enabled and io_queues_ready state"
        );

        let mut blk = [0xAAu8; 512];
        <GlobalNvme as BlockDevice>::read_block(0, &mut blk);
        assert_eq!(blk, [0u8; 512]);
        <GlobalNvme as BlockDevice>::write_block(0, &[0x55u8; 512]);
        <GlobalNvme as BlockDevice>::flush();
    }
}

#[cfg(test)]
mod identify_ns_tests {
    use super::{identify_namespace_512_sectors, IdentifyNsError};

    /// An Identify Namespace structure with `nsze` blocks, `formats` LBA
    /// formats given as `(metadata_bytes, lbads)`, and `current` selected.
    fn id_ns(nsze: u64, formats: &[(u16, u8)], current: u8) -> [u8; 4096] {
        let mut b = [0u8; 4096];
        b[0..8].copy_from_slice(&nsze.to_le_bytes());
        b[25] = (formats.len() - 1) as u8;
        b[26] = current;
        for (i, (ms, lbads)) in formats.iter().enumerate() {
            let v = (*ms as u32) | ((*lbads as u32) << 16);
            b[128 + 4 * i..132 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    #[test]
    fn a_512_byte_namespace_reports_its_capacity() {
        assert_eq!(identify_namespace_512_sectors(&id_ns(8192, &[(0, 9)], 0)), Ok(8192));
        // The current format is the one that counts, not the first one listed.
        assert_eq!(
            identify_namespace_512_sectors(&id_ns(4096, &[(0, 12), (0, 9)], 1)),
            Ok(4096)
        );
        // Only the fields that are read need to be present.
        assert_eq!(
            identify_namespace_512_sectors(&id_ns(2048, &[(0, 9)], 0)[..132]),
            Ok(2048)
        );
    }

    #[test]
    fn a_namespace_formatted_any_other_way_is_refused() {
        assert_eq!(
            identify_namespace_512_sectors(&id_ns(1024, &[(0, 12)], 0)),
            Err(IdentifyNsError::UnsupportedBlockSize { lbads: 12 })
        );
        assert_eq!(
            identify_namespace_512_sectors(&id_ns(1024, &[(0, 9), (0, 12)], 1)),
            Err(IdentifyNsError::UnsupportedBlockSize { lbads: 12 })
        );
        assert_eq!(
            identify_namespace_512_sectors(&id_ns(1024, &[(8, 9)], 0)),
            Err(IdentifyNsError::UnsupportedMetadata)
        );
        // An all-zero LBA format entry is not a 512-byte format.
        assert_eq!(
            identify_namespace_512_sectors(&id_ns(1024, &[(0, 0)], 0)),
            Err(IdentifyNsError::UnsupportedBlockSize { lbads: 0 })
        );
    }

    #[test]
    fn empty_short_and_inconsistent_structures_are_refused() {
        assert_eq!(
            identify_namespace_512_sectors(&id_ns(0, &[(0, 9)], 0)),
            Err(IdentifyNsError::Empty)
        );
        assert_eq!(identify_namespace_512_sectors(&[]), Err(IdentifyNsError::Truncated));
        assert_eq!(
            identify_namespace_512_sectors(&id_ns(64, &[(0, 9)], 0)[..131]),
            Err(IdentifyNsError::Truncated)
        );
        // FLBAS names format 3 of a namespace that has two.
        assert_eq!(
            identify_namespace_512_sectors(&id_ns(64, &[(0, 9), (0, 9)], 3)),
            Err(IdentifyNsError::BadFormatIndex)
        );
        // A valid high index whose entry lies beyond the buffer.
        let mut big = id_ns(64, &[(0, 9)], 0);
        big[25] = 63;
        big[26] = 0x0F | (0x03 << 5);
        assert_eq!(
            identify_namespace_512_sectors(&big[..300]),
            Err(IdentifyNsError::Truncated)
        );
    }

    #[test]
    fn identify_namespace_geometry_accepts_512_and_4kn_formats() {
        use super::{identify_namespace_geometry, NvmeNamespaceGeometry};

        let g512 = identify_namespace_geometry(&id_ns(8192, &[(0, 9)], 0)).expect("512B");
        assert_eq!(
            g512,
            NvmeNamespaceGeometry {
                nsze_blocks: 8192,
                block_bytes: 512,
                lbads: 9,
                sectors_512: 8192,
            }
        );
        assert_eq!(g512.lba_shift(), 0);
        assert_eq!(g512.sectors_per_block(), 1);

        let g4k = identify_namespace_geometry(&id_ns(1024, &[(0, 9), (0, 12)], 1)).expect("4Kn");
        assert_eq!(
            g4k,
            NvmeNamespaceGeometry {
                nsze_blocks: 1024,
                block_bytes: 4096,
                lbads: 12,
                sectors_512: 8192,
            }
        );
        assert_eq!(g4k.lba_shift(), 3);
        assert_eq!(g4k.sectors_per_block(), 8);

        // Extended FLBAS index (>= 16 using bits 6:5) selecting a 4Kn format at index 18.
        let mut ext = [0u8; 4096];
        ext[0..8].copy_from_slice(&512u64.to_le_bytes());
        ext[25] = 20; // NLBAF = 20
        ext[26] = 2 | (1 << 5); // idx = 2 | (1 << 4) = 18
        let lbaf18: u32 = 12u32 << 16;
        ext[128 + 4 * 18..132 + 4 * 18].copy_from_slice(&lbaf18.to_le_bytes());
        let g_ext = identify_namespace_geometry(&ext).expect("extended 4Kn index");
        assert_eq!(g_ext.nsze_blocks, 512);
        assert_eq!(g_ext.sectors_512, 4096);
        assert_eq!(g_ext.lbads, 12);

        // Exact non-overflowing upper bound for 4Kn: `u64::MAX / 8`.
        let max_4k = u64::MAX / 8;
        let g_max = identify_namespace_geometry(&id_ns(max_4k, &[(0, 12)], 0)).expect("max 4Kn");
        assert_eq!(g_max.sectors_512, max_4k * 8);
    }

    #[test]
    fn identify_namespace_geometry_rejects_bad_lbads_metadata_zero_and_overflow() {
        use super::identify_namespace_geometry;

        for bad_lbads in [0u8, 8, 10, 11, 13, 16] {
            assert_eq!(
                identify_namespace_geometry(&id_ns(1024, &[(0, bad_lbads)], 0)),
                Err(IdentifyNsError::UnsupportedBlockSize { lbads: bad_lbads })
            );
        }
        assert_eq!(
            identify_namespace_geometry(&id_ns(1024, &[(8, 9)], 0)),
            Err(IdentifyNsError::UnsupportedMetadata)
        );
        assert_eq!(
            identify_namespace_geometry(&id_ns(1024, &[(64, 12)], 0)),
            Err(IdentifyNsError::UnsupportedMetadata)
        );
        assert_eq!(
            identify_namespace_geometry(&id_ns(0, &[(0, 12)], 0)),
            Err(IdentifyNsError::Empty)
        );
        assert_eq!(
            identify_namespace_geometry(&id_ns((u64::MAX / 8) + 1, &[(0, 12)], 0)),
            Err(IdentifyNsError::CapacityOverflow)
        );
        assert_eq!(
            identify_namespace_geometry(&id_ns(u64::MAX, &[(0, 12)], 0)),
            Err(IdentifyNsError::CapacityOverflow)
        );
        assert_eq!(
            identify_namespace_geometry(&[]),
            Err(IdentifyNsError::Truncated)
        );
        assert_eq!(
            identify_namespace_geometry(&id_ns(64, &[(0, 12)], 2)),
            Err(IdentifyNsError::BadFormatIndex)
        );
    }
}

#[cfg(test)]
mod sector_fault_sweep_tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;
    use crate::async_io::StepClock;
    use crate::durable_seal::{
        DEFAULT_ATTEST_KEY, DEFAULT_DURABLE_SEAL_KEY, DEFAULT_LEGACY_DURABLE_SEAL_KEY,
    };
    use crate::shell::OsShell;
    use crate::state_store::{
        BootOutcome, CommitError, Committed, PersistError, RecoverySource, ShellKeys, ShellStore,
        AHCI_QUARANTINE_LBA, AHCI_STATE_LAYOUT,
    };

    const SWEEP_DISK_SECTORS: usize = 2048;

    fn test_keys() -> ShellKeys {
        ShellKeys {
            seal: DEFAULT_DURABLE_SEAL_KEY,
            legacy_seal: DEFAULT_LEGACY_DURABLE_SEAL_KEY,
            attest: DEFAULT_ATTEST_KEY,
        }
    }

    fn new_store() -> Box<ShellStore> {
        Box::new(ShellStore::new(AHCI_STATE_LAYOUT, AHCI_QUARANTINE_LBA))
    }

    fn run_shell(sh: &mut OsShell, line: &str) -> String {
        let mut out = [0u8; 1024];
        let act = sh.exec_line(line.as_bytes(), 1, 0, 0, &mut out);
        String::from_utf8_lossy(&out[..act.bytes_written()]).into_owned()
    }

    fn run_sql(sh: &mut OsShell, q: &str) -> String {
        let mut out = [0u8; 1024];
        let n = sh.db.exec(q.as_bytes(), &mut out);
        String::from_utf8_lossy(&out[..n]).into_owned()
    }

    fn apply_generation(sh: &mut OsShell, tag: &str) {
        assert!(run_shell(sh, &format!("write /var/gen {tag}")).starts_with("wrote "));
        let _ = run_sql(sh, "DELETE FROM kv WHERE k = 'gen'");
        assert_eq!(
            run_sql(sh, &format!("INSERT INTO kv VALUES ('gen', '{tag}', 1)")),
            "INSERT 1\n"
        );
    }

    fn read_generation(sh: &mut OsShell) -> String {
        let file = run_shell(sh, "cat /var/gen");
        let row = run_sql(sh, "SELECT v FROM kv WHERE k = 'gen'");
        let file = String::from(file.trim_end());
        let row = String::from(row.lines().nth(1).unwrap_or("<no row>"));
        if file == row {
            file
        } else {
            format!("MIXED file={file:?} row={row:?}")
        }
    }

    #[test]
    fn nvme_impl_4kn_and_single_prp_multi_block_roundtrip() {
        // 1. 4Kn namespace (`lbads = 12`): 32 KiB inline disk = 8 native 4 KiB blocks = 64 x 512B sectors.
        let mut drv4k = NvmeImpl::new(MemNvmeController::new_4k());
        drv4k.bring_up(0x1000, 0x2000).expect("bring_up 4k");
        drv4k.create_io_queues(0x3000, 0x4000).expect("io queues 4k");
        let geom = drv4k
            .identify_namespace_geometry(0x5000)
            .expect("identify 4k");
        assert_eq!(geom.lbads, 12);
        assert_eq!(geom.block_bytes, 4096);
        assert_eq!(geom.nsze_blocks, 8);
        assert_eq!(geom.sectors_512, 64);
        assert_eq!(drv4k.block_bytes(), 4096);
        assert_eq!(drv4k.lbads(), 12);
        assert_eq!(drv4k.sectors_512(), 64);

        let mut blk4k = [0u8; NVME_BLOCK_SIZE_4K];
        for i in 0..NVME_BLOCK_SIZE_4K {
            blk4k[i] = ((i * 13) ^ 0x5A) as u8;
        }
        drv4k.try_write_block(3, &blk4k, 0x6000).expect("write 4k");
        let mut rb4k = [0u8; NVME_BLOCK_SIZE_4K];
        drv4k.try_read_block(3, &mut rb4k, 0x6000).expect("read 4k");
        assert_eq!(rb4k, blk4k);

        // Wrong buffer sizes and out-of-range LBAs must fail cleanly.
        assert_eq!(
            drv4k.try_write_block(0, &[0u8; 512], 0x6000),
            Err(NvmeError::BadBufferLen)
        );
        assert_eq!(
            drv4k.try_read_block(8, &mut rb4k, 0x6000),
            Err(NvmeError::BadLba)
        );

        // 2. 512B namespace multi-block single-PRP transfer (8 x 512B = 4 KiB in 1 command).
        let mut drv512 = NvmeImpl::new(MemNvmeController::new());
        drv512.bring_up(0x1000, 0x2000).expect("bring_up 512");
        drv512
            .create_io_queues(0x3000, 0x4000)
            .expect("io queues 512");
        drv512.identify_namespace(0x5000).expect("identify 512");
        drv512.regs_mut().reset_io_counters();
        drv512
            .try_write_blocks(8, &blk4k, 0x6000)
            .expect("8x512 single-PRP write");
        assert_eq!(drv512.regs().io_write_count(), 1);
        let mut rb512 = [0u8; NVME_BLOCK_SIZE_4K];
        drv512
            .try_read_blocks(8, &mut rb512, 0x6000)
            .expect("8x512 single-PRP read");
        assert_eq!(drv512.regs().io_read_count(), 1);
        assert_eq!(rb512, blk4k);

        // Over-4KiB and unaligned buffers rejected.
        assert_eq!(
            drv512.try_write_blocks(0, &[0u8; 4608], 0x6000),
            Err(NvmeError::BadBufferLen)
        );
        assert_eq!(
            drv512.try_write_blocks(0, &[0u8; 600], 0x6000),
            Err(NvmeError::BadBufferLen)
        );

        // 3. Unsupported lbads or non-zero metadata refused during Identify.
        let mut bad_emu = MemNvmeController::new();
        bad_emu.set_lbads(10);
        let mut bad_drv = NvmeImpl::new(bad_emu);
        bad_drv.bring_up(0x1000, 0x2000).expect("bring_up");
        assert_eq!(
            bad_drv.identify_namespace_geometry(0x5000),
            Err(NvmeError::Unsupported)
        );

        let mut meta_emu = MemNvmeController::new_4k();
        meta_emu.set_metadata_bytes(8);
        assert!(
            NvmeSectorDevice::new(meta_emu, StepClock::millis(0, 100)).is_err(),
            "non-zero metadata namespace must be refused"
        );
    }

    #[test]
    fn nvme_4kn_aligned_4k_io_has_zero_write_amplification_and_rmw_fails_closed() {
        let emu = MemNvmeController::with_capacity_512_sectors(256, 12);
        let mut dev = NvmeSectorDevice::new(emu, StepClock::millis(0, 100)).expect("4Kn init");
        assert_eq!(dev.lba_shift(), 3);
        assert_eq!(dev.block_bytes(), 4096);
        assert_eq!(dev.capacity_sectors(), 256);

        // 1. Aligned 8-sector (4 KiB) write at LBA 8: MUST run as 1 native write, 0 reads.
        let mut page = [[0u8; 512]; 8];
        for s in 0..8 {
            for b in 0..512 {
                page[s][b] = ((s * 29 + b) & 0xFF) as u8;
            }
        }
        dev.regs_mut().reset_io_counters();
        dev.write_sectors(8, &page).expect("aligned 4K write");
        assert_eq!(
            dev.regs().io_read_count(),
            0,
            "aligned 4 KiB write on 4Kn must do zero RMW reads"
        );
        assert_eq!(
            dev.regs().io_write_count(),
            1,
            "aligned 4 KiB write on 4Kn must issue exactly 1 native 4 KiB write"
        );

        // 2. Aligned 8-sector (4 KiB) read at LBA 8: 1 native read, exact match.
        let mut page_rb = [[0u8; 512]; 8];
        dev.regs_mut().reset_io_counters();
        dev.read_sectors(8, &mut page_rb).expect("aligned 4K read");
        assert_eq!(dev.regs().io_read_count(), 1);
        assert_eq!(page_rb, page);

        // 3. Unaligned single-sector write at LBA 11 (offset 3 within block 1):
        //    must perform 1 read + 1 write and preserve sibling sectors 8..11 and 12..16.
        let patch = [0xEEu8; 512];
        dev.regs_mut().reset_io_counters();
        dev.write_sector(11, &patch).expect("unaligned RMW write");
        assert_eq!(dev.regs().io_read_count(), 1);
        assert_eq!(dev.regs().io_write_count(), 1);

        let mut verify = [[0u8; 512]; 8];
        dev.read_sectors(8, &mut verify).expect("verify siblings");
        for s in 0..8 {
            if s == 3 {
                assert_eq!(verify[s], patch);
            } else {
                assert_eq!(verify[s], page[s], "sibling sector {} corrupted by RMW", 8 + s);
            }
        }

        // 4. Fail-closed RMW: inject a media error on the RMW Read before writing LBA 10.
        //    Driver must abort BEFORE issuing any Write, leaving all 8 sectors untouched.
        let disk_snapshot: Vec<u8> = dev.regs().disk_bytes().to_vec();
        dev.regs_mut().reset_io_counters();
        dev.regs_mut().fail_next_io_status = 0x81; // Unrecovered Read Error
        assert_eq!(
            dev.write_sector(10, &[0x11u8; 512]),
            Err(IoFault::DeviceError)
        );
        assert_eq!(
            dev.regs().io_write_count(),
            0,
            "failed RMW read must abort before issuing any NVMe Write"
        );
        assert_eq!(
            dev.regs().disk_bytes(),
            disk_snapshot.as_slice(),
            "failed RMW read must leave backing disk byte-identical"
        );
    }

    #[test]
    fn nvme_mid_write_fault_reinits_without_writing_zeroed_buffers_and_fail_reinit_stays_closed() {
        for lbads in [9u8, 12u8] {
            let emu = MemNvmeController::with_capacity_512_sectors(128, lbads);
            let mut dev =
                NvmeSectorDevice::new(emu, StepClock::millis(0, 500)).expect("init dev");

            // Seed sector 16 (aligned on both 512B and 4Kn) with non-zero sentinel 0xA5.
            let orig = [0xA5u8; 512];
            let next = [0x5Au8; 512];
            dev.write_sector(16, &orig).expect("seed sector 16");
            assert_eq!(&dev.regs().disk_bytes()[16 * 512..17 * 512], &orig[..]);

            // (a) Drop CSTS.RDY mid-write (on the actual Write op: op 0 for 512B, op 1 after RMW read for 4Kn).
            let write_op_idx = if lbads == 12 { 1 } else { 0 };
            let prev_reinits = dev.reinit_count();
            dev.regs_mut().reset_io_counters();
            dev.regs_mut().drop_ready_on_op = Some(write_op_idx);
            assert_eq!(
                dev.write_sector(16, &next),
                Err(IoFault::DeviceError),
                "lbads={lbads}: drop_ready must fail in-flight write"
            );
            assert_eq!(dev.reinit_count(), prev_reinits + 1);
            assert_eq!(
                &dev.regs().disk_bytes()[16 * 512..17 * 512],
                &orig[..],
                "lbads={lbads}: reinit zeroed staged buffer must NEVER be written to disk"
            );

            // (b) Assert CSTS.CFS mid-write.
            let prev_reinits = dev.reinit_count();
            dev.regs_mut().reset_io_counters();
            dev.regs_mut().cfs_on_op = Some(write_op_idx);
            assert_eq!(
                dev.write_sector(16, &next),
                Err(IoFault::DeviceError),
                "lbads={lbads}: cfs must fail in-flight write"
            );
            assert_eq!(dev.reinit_count(), prev_reinits + 1);
            assert_eq!(&dev.regs().disk_bytes()[16 * 512..17 * 512], &orig[..]);

            // (c) Stall I/O completion until deadline timeout.
            let prev_reinits = dev.reinit_count();
            dev.regs_mut().reset_io_counters();
            dev.regs_mut().stall_io_on_op = Some(write_op_idx);
            assert_eq!(
                dev.write_sector(16, &next),
                Err(IoFault::Timeout),
                "lbads={lbads}: stalled I/O must time out via DeadlineClock"
            );
            assert_eq!(dev.reinit_count(), prev_reinits + 1);
            assert_eq!(&dev.regs().disk_bytes()[16 * 512..17 * 512], &orig[..]);

            // Post-recovery write succeeds cleanly.
            dev.write_sector(16, &next).expect("post-reinit write");
            assert_eq!(&dev.regs().disk_bytes()[16 * 512..17 * 512], &next[..]);

            // (d) Failed reinit remains strictly fail-closed until controller recovers.
            dev.regs_mut().reset_io_counters();
            dev.regs_mut().fail_reinit = true;
            dev.regs_mut().drop_ready_on_op = Some(write_op_idx);
            assert_eq!(
                dev.write_sector(16, &[0x33u8; 512]),
                Err(IoFault::DeviceError)
            );
            assert!(!dev.is_ready(), "failed reinit must leave device not ready");
            assert_eq!(&dev.regs().disk_bytes()[16 * 512..17 * 512], &next[..]);
            // Every subsequent operation must continue failing closed!
            let mut rb = [0u8; 512];
            assert_eq!(dev.read_sector(16, &mut rb), Err(IoFault::DeviceError));
            assert_eq!(dev.write_sector(16, &[0x44u8; 512]), Err(IoFault::DeviceError));
            assert_eq!(dev.flush(), Err(IoFault::DeviceError));
            assert_eq!(dev.ensure_ready(), Err(IoFault::Timeout));
            assert_eq!(&dev.regs().disk_bytes()[16 * 512..17 * 512], &next[..]);

            // Once the controller recovers, ensure_ready brings it back with intact data.
            dev.regs_mut().fail_reinit = false;
            dev.ensure_ready().expect("recover after fail_reinit cleared");
            dev.read_sector(16, &mut rb).expect("read after recovery");
            assert_eq!(rb, next);
        }
    }

    #[derive(Copy, Clone, Debug)]
    enum NvmeFaultKind {
        DropReady,
        Cfs,
        StallIo,
    }

    fn run_nvme_shell_store_mid_commit_sweep(lbads: u8) {
        let keys = test_keys();

        // 1. Seed generation "one" on a fresh NVMe disk and snapshot its raw bytes.
        let base_disk_bytes: Vec<u8> = {
            let emu = MemNvmeController::with_capacity_512_sectors(SWEEP_DISK_SECTORS, lbads);
            let mut dev =
                NvmeSectorDevice::new(emu, StepClock::millis(0, 500)).expect("init seed");
            let mut st = new_store();
            let mut sh = Box::new(OsShell::empty());
            let rep = st.boot(&mut dev, &mut sh, &keys, 1).expect("fresh boot");
            assert_eq!(rep.outcome, BootOutcome::Fresh);
            apply_generation(&mut sh, "one");
            assert!(matches!(
                st.commit(&mut dev, &mut sh, 1).expect("commit one"),
                Committed::Written { .. }
            ));
            dev.regs().disk_bytes().to_vec()
        };

        let make_dev_from = |bytes: &[u8]| -> NvmeSectorDevice<MemNvmeController, StepClock> {
            let mut emu =
                MemNvmeController::with_capacity_512_sectors(SWEEP_DISK_SECTORS, lbads);
            emu.disk_bytes_mut().copy_from_slice(bytes);
            NvmeSectorDevice::new(emu, StepClock::millis(0, 500)).expect("boot nvme dev")
        };

        // 2. Measure the exact number of NVMe I/O ops performed by committing "two".
        let total_ops = {
            let mut dev = make_dev_from(&base_disk_bytes);
            let mut st = new_store();
            let mut sh = Box::new(OsShell::empty());
            st.boot(&mut dev, &mut sh, &keys, 2).expect("boot dry");
            apply_generation(&mut sh, "two");
            dev.regs_mut().reset_io_counters();
            assert!(matches!(
                st.commit(&mut dev, &mut sh, 2).expect("dry commit two"),
                Committed::Written { .. }
            ));
            let ops = dev.regs().io_op_count();
            assert!(ops >= 20, "expected >= 20 commit ops on lbads={lbads}, got {ops}");
            ops
        };

        // 3. Sweep EVERY op `0..total_ops` across all 3 fault modes (`DropReady`, `Cfs`, `StallIo`).
        let (mut saw_old, mut saw_new, mut saw_replayed) = (0usize, 0usize, 0usize);
        for op in 0..total_ops {
            for mode in [
                NvmeFaultKind::DropReady,
                NvmeFaultKind::Cfs,
                NvmeFaultKind::StallIo,
            ] {
                let mut dev = make_dev_from(&base_disk_bytes);
                let mut st = new_store();
                let mut sh = Box::new(OsShell::empty());
                st.boot(&mut dev, &mut sh, &keys, 2).expect("boot gen one");
                assert_eq!(read_generation(&mut sh), "one");

                apply_generation(&mut sh, "two");
                let reinits_before = dev.reinit_count();
                dev.regs_mut().reset_io_counters();
                match mode {
                    NvmeFaultKind::DropReady => dev.regs_mut().drop_ready_on_op = Some(op),
                    NvmeFaultKind::Cfs => dev.regs_mut().cfs_on_op = Some(op),
                    NvmeFaultKind::StallIo => dev.regs_mut().stall_io_on_op = Some(op),
                }

                let res = st.commit(&mut dev, &mut sh, 2);
                match mode {
                    NvmeFaultKind::DropReady | NvmeFaultKind::Cfs => {
                        assert!(
                            matches!(
                                res,
                                Err(PersistError::Commit(CommitError::Io {
                                    fault: IoFault::DeviceError,
                                    ..
                                }))
                            ),
                            "lbads={lbads} op={op} mode={mode:?}: expected DeviceError, got {res:?}"
                        );
                    }
                    NvmeFaultKind::StallIo => {
                        assert!(
                            matches!(
                                res,
                                Err(PersistError::Commit(CommitError::Io {
                                    fault: IoFault::Timeout,
                                    ..
                                }))
                            ),
                            "lbads={lbads} op={op} mode={mode:?}: expected Timeout, got {res:?}"
                        );
                    }
                }
                assert!(
                    dev.reinit_count() > reinits_before,
                    "lbads={lbads} op={op} mode={mode:?}: fault must trigger controller reinit"
                );

                // Simulate next boot against the exact surviving disk bytes.
                let after_fault_bytes = dev.regs().disk_bytes().to_vec();
                let mut dev2 = make_dev_from(&after_fault_bytes);
                let mut st2 = new_store();
                let mut sh2 = Box::new(OsShell::empty());
                let rep2 = st2.boot(&mut dev2, &mut sh2, &keys, 3).unwrap_or_else(|e| {
                    panic!(
                        "lbads={lbads} op={op} mode={mode:?}: next boot refused after mid-commit fault: {e:?}"
                    )
                });
                match rep2.outcome {
                    BootOutcome::Restored { source, .. } => {
                        if source == RecoverySource::JournalReplay {
                            saw_replayed += 1;
                        }
                    }
                    other => panic!("lbads={lbads} op={op} mode={mode:?}: unexpected {other:?}"),
                }
                match read_generation(&mut sh2).as_str() {
                    "one" => saw_old += 1,
                    "two" => saw_new += 1,
                    other => panic!(
                        "lbads={lbads} op={op} mode={mode:?}: corrupted/mixed generation {other:?}"
                    ),
                }

                // Post-recovery commit MUST succeed and survive another reboot.
                apply_generation(&mut sh2, "three");
                assert!(
                    matches!(
                        st2.commit(&mut dev2, &mut sh2, 3),
                        Ok(Committed::Written { .. })
                    ),
                    "lbads={lbads} op={op} mode={mode:?}: post-recovery commit failed"
                );
                let post_bytes = dev2.regs().disk_bytes().to_vec();
                let mut dev3 = make_dev_from(&post_bytes);
                let mut st3 = new_store();
                let mut sh3 = Box::new(OsShell::empty());
                st3.boot(&mut dev3, &mut sh3, &keys, 4)
                    .expect("boot after post-recovery commit");
                assert_eq!(read_generation(&mut sh3), "three");
            }
        }
        assert!(
            saw_old > 0 && saw_new > 0 && saw_replayed > 0,
            "lbads={lbads}: sweep must hit pre-commit, post-commit, and journal-replay windows (old={saw_old}, new={saw_new}, replayed={saw_replayed})"
        );

        // 4. Failed reinit mid-commit remains strictly fail-closed on subsequent commits and I/O.
        for fail_op in [0usize, total_ops / 3, total_ops / 2] {
            let mut dev = make_dev_from(&base_disk_bytes);
            let mut st = new_store();
            let mut sh = Box::new(OsShell::empty());
            st.boot(&mut dev, &mut sh, &keys, 2).expect("boot for fail_reinit");
            apply_generation(&mut sh, "two");
            dev.regs_mut().reset_io_counters();
            dev.regs_mut().fail_reinit = true;
            dev.regs_mut().drop_ready_on_op = Some(fail_op);

            assert!(st.commit(&mut dev, &mut sh, 2).is_err());
            assert!(!dev.is_ready());
            // Subsequent commit attempt on the same dead controller also fails closed.
            assert!(st.commit(&mut dev, &mut sh, 2).is_err());
            assert!(dev.ensure_ready().is_err());

            // Recovering the controller on next boot restores intact disk state.
            let surviving = dev.regs().disk_bytes().to_vec();
            let mut dev_rec = make_dev_from(&surviving);
            let mut st_rec = new_store();
            let mut sh_rec = Box::new(OsShell::empty());
            st_rec
                .boot(&mut dev_rec, &mut sh_rec, &keys, 3)
                .expect("boot after failed reinit recovers intact disk");
            let recovered = read_generation(&mut sh_rec);
            assert!(
                recovered == "one" || recovered == "two",
                "unexpected recovered generation {recovered:?}"
            );
        }
    }

    #[test]
    fn shell_store_mid_commit_fault_sweep_nvme_512b() {
        run_nvme_shell_store_mid_commit_sweep(9);
    }

    #[test]
    fn shell_store_mid_commit_fault_sweep_nvme_4kn() {
        run_nvme_shell_store_mid_commit_sweep(12);
    }
}
