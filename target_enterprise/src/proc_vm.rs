//! Multi-process Ring-3 (`CPL=3`) ELF64 virtual memory layout, `UserTrapFrame` context,
//! stateless explicit-capability syscall dispatch, pipes/FDs, anonymous `W^X` `mmap`,
//! IPC mailboxes, and preemptive SMP process table (`proc_vm`).
//!
//! # Per-process 14 MiB multi-PD virtual layout (`proc_base_va = ((96 + slot) as u64) << 39`)
//! Every active process owns a dedicated lower-half 512 GiB PML4 slot (`96 .. 96 + MAX_PROCS`,
//! `MAX_PROCS = 64`) whose isolated `user_pml4` maps **zero** higher-half kernel PML4 entries
//! (`256..512`) and **zero** peer-process slots:
//!
//! - `PD[0]` (`0 .. 2 MiB`, `pt_pa`, always allocated):
//!   - `PT[0 .. 256)` (`1 MiB`): Small/standard ELF64 `PT_LOAD` segments (`PF_X -> User RX`,
//!     `PF_W -> User RW+NX`, `PF_R -> User RO+NX`). For `<= 256 KiB` ELFs, `PT[64]` remains `0`.
//!   - `PT[256]`: Unmapped ELF trailing guard page.
//!   - `PT[257]`: Unmapped bottom stack guard page (`PROC_STACK_GUARD_LO_PT`).
//!   - `PT[258 .. 262)` (`16 KiB` = 4 pages): User stack (`User RW+NX`).
//!   - `PT[262]`: Unmapped top stack guard page (`PROC_STACK_GUARD_HI_PT`).
//!   - `PT[263]` (`4 KiB`): Per-process structured Ring-3 IPC / service mailbox page (`User RW+NX`).
//!   - `PT[264]`: Unmapped guard page.
//!   - `PT[265]`: KPTI Supervisor `RX` trampoline (`PTE_USER = 0`, `PROC_TRAMP_PT`).
//!   - `PT[266]`: KPTI Supervisor `RW+NX` (`PTE_USER = 0`, `PROC_SUP_RW_PT == PROC_TRAMP_PT + 1`
//!     so `state_va == tramp_va + 0x1200`).
//!   - `PT[267]`: KPTI Supervisor `RO+NX` (`PTE_USER = 0`, `PROC_SUP_IDT_PT`) 256-entry IDT.
//!   - `PT[268 .. 272)`: Unmapped 4-page guard moat isolating KPTI from the user heap.
//!   - `PT[272 .. 512)` (`960 KiB`): First `240` pages of the contiguous `PROC_SYS_BRK` heap.
//! - `PD[1 .. 3)` (`2 .. 6 MiB`, demand-allocated): Contiguous `PROC_SYS_BRK` heap extension
//!   bringing total `brk` capacity to `1024` pages (`4 MiB`).
//! - `PD[3 .. 5)` (`6 .. 10 MiB`, demand-allocated): Large ELF64 `PT_LOAD` window (`4 MiB`,
//!   `1024` contiguous pages) used automatically when an ELF image exceeds `1 MiB`.
//! - `PD[5 .. 7)` (`10 .. 14 MiB`, demand-allocated): Anonymous `PROC_SYS_MMAP`/`PROC_SYS_MUNMAP`
//!   arena (`4 MiB`, `1024` pages) enforcing strict `W^X` (`PROT_WRITE | PROT_EXEC` refused).

use alloc::boxed::Box;
use alloc::vec::Vec;

use cuttle_contracts::{
    Elf64, ElfError, ElfPhdr, ELF_CLASS64, ELF_DATA_LE, ELF_EHDR_LEN, ELF_EM_X86_64, ELF_ET_DYN,
    ELF_MAGIC, ELF_MAX_PHDRS, ELF_PHDR_LEN, ELF_PT_LOAD,
};

use crate::elf64::Elf64Impl;
use crate::kpti::{PTE_NX, PTE_PRESENT, PTE_USER, PTE_WRITABLE};
use crate::phys_mm::{scrub_frame_bytes, PageFrameSource};
use crate::svc_runtime::{ServiceId, SVC_CAP_EXEC, SVC_CAP_IPC};
use crate::syscall::{
    dispatch_syscall_with_explicit_cap, Errno, SYS_CLOSE, SYS_EXIT, SYS_GETPID, SYS_MAX, SYS_READ,
    SYS_SLEEP_MS, SYS_WRITE, SYS_YIELD,
};

/// Maximum concurrent Ring-3 processes tracked in [`ProcessTable`].
pub const MAX_PROCS: usize = 64;

/// First lower-half PML4 index reserved for per-process isolated address spaces (`96..160`),
/// strictly disjoint from transient `exec_service_ring3_core` slot `64` and higher-half kernel `256..512`.
pub const PROC_PML4_BASE_SLOT: usize = 96;

/// Maximum 4 KiB pages mapped in the low `PD[0]` ELF64 window (`PT[0..256)` = `1 MiB`).
pub const PROC_MAX_ELF_LOW_PAGES: usize = 256;

/// Maximum 4 KiB pages mapped by ELF64 `PT_LOAD` segments (`1024` pages = `4 MiB`).
///
/// Images fitting within `<= 256` pages (`1 MiB`) map at `PD[0] PT[0..256)` with zero extra PT
/// frames; larger images (`257..=1024` pages, up to `4 MiB`) automatically map contiguously into
/// `PD[3..5)` (`base_va + 0x0060_0000 .. +0x00A0_0000`).
pub const PROC_MAX_ELF_PAGES: usize = 1024;

/// Unmapped bottom stack guard PT index (`PT[257]`).
pub const PROC_STACK_GUARD_LO_PT: usize = 257;

/// First L1 PT index of the 4-page (`16 KiB`) Ring-3 stack (`PT[258..262)`).
pub const PROC_STACK_FIRST_PT: usize = 258;

/// Number of 4 KiB pages in each process's Ring-3 stack (`4` pages = `16 KiB`).
pub const PROC_STACK_PAGES: usize = 4;

/// Unmapped top stack guard PT index (`PT[262]`).
pub const PROC_STACK_GUARD_HI_PT: usize = 262;

/// L1 PT index of the 4 KiB structured IPC / service mailbox page (`PT[263]`).
pub const PROC_IPC_PAGE_PT: usize = 263;

/// L1 PT index of the KPTI Supervisor `RX` trampoline page (`PT[265]`).
pub const PROC_TRAMP_PT: usize = 265;

/// L1 PT index of the KPTI Supervisor `RW+NX` GDT/TSS/bridge/stacks page (`PT[266]`,
/// immediately adjacent to `PROC_TRAMP_PT` so `state_va == tramp_va + 0x1200`).
pub const PROC_SUP_RW_PT: usize = 266;

/// L1 PT index of the KPTI Supervisor `RO+NX` 256-entry IDT page (`PT[267]`).
pub const PROC_SUP_IDT_PT: usize = 267;

/// First L1 PT index in `PD[0]` of the contiguous dynamic `PROC_SYS_BRK` heap (`PT[272]`,
/// separated from KPTI `PT[265..268)` by a 4-page unmapped guard moat `PT[268..272)`).
pub const PROC_HEAP_FIRST_PT: usize = 272;

/// Number of `PROC_SYS_BRK` heap pages stored directly in `PD[0]` (`PT[272..512)` = `240` pages = `960 KiB`)
/// before demand-allocating `PD[1]` and `PD[2]`.
pub const PROC_HEAP_PD0_PAGES: usize = 512 - PROC_HEAP_FIRST_PT;

/// Maximum 4 KiB pages in the contiguous dynamic `PROC_SYS_BRK` heap (`1024` pages = `4 MiB`,
/// spanning `PD[0] PT[272..512)` + `PD[1]` + `PD[2]`).
pub const PROC_MAX_HEAP_PAGES: usize = 1024;

/// First L2 PD index (`PD[3]`, `base_va + 0x0060_0000`) for large (`> 1 MiB`, up to `4 MiB`) ELF64 images.
pub const PROC_ELF_EXT_FIRST_PD: usize = 3;

/// First L2 PD index (`PD[5]`, `base_va + 0x00A0_0000`) for the anonymous `PROC_SYS_MMAP` arena.
pub const PROC_MMAP_FIRST_PD: usize = 5;

/// Maximum 4 KiB pages in the per-process anonymous `PROC_SYS_MMAP` arena (`1024` pages = `4 MiB`,
/// spanning `PD[5]` and `PD[6]`).
pub const PROC_MAX_MMAP_PAGES: usize = 1024;

/// Minimum physical 4 KiB frames (`256` frames = `1 MiB`) always reserved exclusively for Ring-0
/// kernel subsystems, slabs, and DMA whenever the [`PageFrameSource`] reports `free_frames_hint()`.
pub const MIN_KERNEL_FREE_FRAMES: usize = 256;

/// Default per-process physical 4 KiB frame quota (`1152` frames = `4.5 MiB`), allowing up to a
/// full `4 MiB` ELF, heap, or `mmap` arena while bounding runaway processes.
pub const PROC_DEFAULT_FRAME_QUOTA: usize = 1152;

/// Maximum configurable per-process physical 4 KiB frame quota (`2048` frames = `8 MiB`).
pub const PROC_MAX_FRAME_QUOTA: usize = 2048;

/// Maximum ELF64 image byte length accepted by `PROC_SYS_SPAWN` (`4 MiB`).
pub const PROC_MAX_SPAWN_ELF_BYTES: usize = PROC_MAX_ELF_PAGES * 4096;

/// Maximum open file descriptors per process (`0=stdin, 1=stdout, 2=stderr, 3..16=pipes/dups`).
pub const MAX_PROC_FDS: usize = 16;

/// Maximum simultaneous kernel pipes tracked inside [`ProcessTable`].
pub const MAX_PIPES: usize = 32;

/// Ring-buffer byte capacity of each kernel pipe (`4096` bytes).
pub const PIPE_BUF_BYTES: usize = 4096;

/// Extended Ring-3 syscall: query (`a0 == 0`) or set (`a0 = new_brk`) dynamic user heap break.
pub const PROC_SYS_BRK: u64 = 64;

/// Extended Ring-3 syscall: send bounded IPC message `(dst_pid, tag, user_va, len)`.
pub const PROC_SYS_IPC_SEND: u64 = 65;

/// Extended Ring-3 syscall: non-blocking receive IPC message `(user_va, max_len, tag_out_va)`.
pub const PROC_SYS_IPC_RECV: u64 = 66;

/// Extended Ring-3 syscall: return hardware SMP CPU core index (`0..31`) executing this quantum.
pub const PROC_SYS_GETCPU: u64 = 67;

/// Extended Ring-3 syscall: set canonical user `FS_BASE` (`IA32_FS_BASE`, TLS pointer) for this process.
pub const PROC_SYS_SET_FS_BASE: u64 = 68;

/// Extended Ring-3 syscall: set canonical user `GS_BASE` (`IA32_GS_BASE`) for this process.
pub const PROC_SYS_SET_GS_BASE: u64 = 69;

/// Extended Ring-3 syscall: spawn child ELF64 process `(elf_ptr, elf_len, child_cap_mask, flags)`.
pub const PROC_SYS_SPAWN: u64 = 70;

/// Extended Ring-3 syscall: wait for and reap child process `(pid_or_neg1, status_out_va, flags)`.
pub const PROC_SYS_WAITPID: u64 = 71;

/// Extended Ring-3 syscall: create a unidirectional kernel pipe `(fds_out_va)` writing `[read_fd, write_fd]`.
pub const PROC_SYS_PIPE: u64 = 72;

/// Extended Ring-3 syscall: map anonymous private memory `(hint_va, len, prot, flags)` enforcing strict `W^X`.
pub const PROC_SYS_MMAP: u64 = 73;

/// Extended Ring-3 syscall: unmap anonymous memory `(va, len)` strictly within the `mmap` arena.
pub const PROC_SYS_MUNMAP: u64 = 74;

/// Extended Ring-3 syscall: irreversibly attenuate the caller's capability mask `(keep_mask)`.
pub const PROC_SYS_CAP_DROP: u64 = 75;

/// Extended Ring-3 syscall: query the caller's current capability bitmask.
pub const PROC_SYS_CAP_GET: u64 = 76;

/// Extended Ring-3 syscall: duplicate file descriptor `(old_fd, new_fd) -> new_fd`.
pub const PROC_SYS_DUP2: u64 = 77;

/// `PROC_SYS_WAITPID` flag: return `0` immediately if matching child is still running.
pub const WNOHANG: u64 = 1;

/// `PROC_SYS_SPAWN` flag: inherit the caller's open file descriptor table (with bumped pipe refcounts).
pub const SPAWN_INHERIT_FDS: u64 = 1;

/// `PROC_SYS_MMAP` protection flag: no access (rejected as invalid for anonymous mappings).
pub const PROT_NONE: u64 = 0;
/// `PROC_SYS_MMAP` protection flag: readable pages.
pub const PROT_READ: u64 = 1;
/// `PROC_SYS_MMAP` protection flag: writable pages (mutually exclusive with `PROT_EXEC` under `W^X`).
pub const PROT_WRITE: u64 = 2;
/// `PROC_SYS_MMAP` protection flag: executable pages (mutually exclusive with `PROT_WRITE` under `W^X`).
pub const PROT_EXEC: u64 = 4;

/// `PROC_SYS_MMAP` mapping flag: private copy-on-write / unshared mapping.
pub const MAP_PRIVATE: u64 = 0x02;
/// `PROC_SYS_MMAP` mapping flag: map exactly at page-aligned `hint_va` inside the `mmap` arena.
pub const MAP_FIXED: u64 = 0x10;
/// `PROC_SYS_MMAP` mapping flag: anonymous zero-filled pages (required).
pub const MAP_ANONYMOUS: u64 = 0x20;

/// 16-byte-aligned 512-byte architectural `FXSAVE64` / `FXRSTOR64` x87 + SSE/XMM save area.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FxSaveArea {
    /// Raw 512-byte `FXSAVE64` image (`FCW` at `0..2`, `MXCSR` at `24..28`, `XMM0..XMM15` at `160..416`).
    pub bytes: [u8; 512],
}

impl FxSaveArea {
    /// Clean architectural user-mode x87/SSE state (`FCW = 0x037F`, `MXCSR = 0x1F80`, zeroed `ST`/`XMM` registers).
    pub const fn clean_user_default() -> Self {
        let mut bytes = [0u8; 512];
        bytes[0] = 0x7F;
        bytes[1] = 0x03;
        bytes[24] = 0x80;
        bytes[25] = 0x1F;
        Self { bytes }
    }
}

/// Return `true` iff `va` is a canonical 48-bit lower-half user virtual address (`< 0x0000_8000_0000_0000`).
#[inline]
pub const fn is_canonical_user_tls_base(va: u64) -> bool {
    va < 0x0000_8000_0000_0000
}

/// POSIX `E2BIG` (`7`) returned negatively (`-7`) when an ELF image exceeds `PROC_MAX_SPAWN_ELF_BYTES`.
pub const PROC_E2BIG: i64 = 7;

/// POSIX `ECHILD` (`10`) returned negatively (`-10`) when `PROC_SYS_WAITPID` finds no matching child.
pub const PROC_ECHILD: i64 = 10;

/// POSIX `ENOMEM` (`12`) returned negatively (`-12`) when memory growth exceeds quota, window, or physical RAM.
pub const PROC_ENOMEM: i64 = 12;

/// POSIX `EMFILE` (`24`) returned negatively (`-24`) when per-process FDs or global kernel pipes are exhausted.
pub const PROC_EMFILE: i64 = 24;

/// POSIX `EPIPE` (`32`) returned negatively (`-32`) when writing to a pipe with zero remaining readers.
pub const PROC_EPIPE: i64 = 32;

/// Maximum bytes retained in a process's captured `stdout`/`stderr` ring.
pub const PROC_STDOUT_CAP: usize = 256;

/// Maximum queued IPC messages per process inbox.
pub const PROC_IPC_INBOX_CAP: usize = 4;

/// Maximum payload bytes per IPC message.
pub const PROC_IPC_MSG_MAX: usize = 128;

/// Full 18-register x86-64 architectural Ring-3 execution state (`144` bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserTrapFrame {
    /// General-purpose register `rax` (syscall number on entry, return value on resume).
    pub rax: u64,
    /// General-purpose register `rbx`.
    pub rbx: u64,
    /// General-purpose register `rcx` (clobbered with next `RIP` by hardware `SYSCALL`).
    pub rcx: u64,
    /// General-purpose register `rdx` (syscall `arg2`).
    pub rdx: u64,
    /// General-purpose register `rsi` (syscall `arg1`).
    pub rsi: u64,
    /// General-purpose register `rdi` (syscall `arg0`).
    pub rdi: u64,
    /// Frame pointer `rbp`.
    pub rbp: u64,
    /// General-purpose register `r8` (syscall `arg4`).
    pub r8: u64,
    /// General-purpose register `r9` (syscall `arg5`).
    pub r9: u64,
    /// General-purpose register `r10` (syscall `arg3`).
    pub r10: u64,
    /// General-purpose register `r11` (clobbered with `RFLAGS` by hardware `SYSCALL`).
    pub r11: u64,
    /// General-purpose register `r12`.
    pub r12: u64,
    /// General-purpose register `r13`.
    pub r13: u64,
    /// General-purpose register `r14`.
    pub r14: u64,
    /// General-purpose register `r15`.
    pub r15: u64,
    /// User instruction pointer `rip`.
    pub rip: u64,
    /// User stack pointer `rsp`.
    pub rsp: u64,
    /// User flags register `rflags` (`0x202` with `IF = 1` for preemptible execution).
    pub rflags: u64,
}

/// The `RFLAGS` bits a ring-3 process owns: the arithmetic status flags
/// (`CF`, `PF`, `AF`, `ZF`, `SF`, `OF`) and `DF`.
pub const USER_RFLAGS_OWNED: u64 = 0x0000_0CD5;

/// The `RFLAGS` value to resume a ring-3 process with, given the value saved
/// when it left ring 3.
///
/// A saved value comes from user mode and can carry bits user code is able to
/// set but must not bring back through the kernel: `NT` (a kernel `iretq`
/// executed with it set faults), `TF`, `AC`, `ID`. `IOPL`, `RF`, `VM`, `VIF`
/// and `VIP` are never the process's to choose. So everything outside
/// [`USER_RFLAGS_OWNED`] is dropped, and `IF` (with the always-one bit 1) is
/// forced on so the preemption timer keeps firing.
pub const fn sanitize_user_rflags(saved: u64) -> u64 {
    (saved & USER_RFLAGS_OWNED) | 0x202
}

/// Lifecycle state of an entry in [`ProcessTable`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProcState {
    /// Slot is free.
    Unused,
    /// Runnable and eligible to be claimed by any SMP core (`CPU 0..3`).
    Ready,
    /// Currently executing a hardware Ring-3 quantum on `running_cpu`.
    Running,
    /// Cleanly terminated via `SYS_EXIT(exit_code)`; frames reclaimed.
    Exited,
    /// Terminated due to an isolated `CPL=3` hardware CPU fault (`#UD`, `#PF`, `#GP`, etc.); frames reclaimed.
    Faulted,
}

/// Hardware CPU fault details recorded when a `CPL=3` process faults without affecting Ring-0.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcFaultInfo {
    /// x86 exception vector (`6 = #UD`, `13 = #GP`, `14 = #PF`, etc.).
    pub vector: u8,
    /// Hardware error code pushed by CPU (or `0` for error-code-free vectors).
    pub error_code: u64,
    /// Faulting linear address from `CR2` (for `#PF`).
    pub cr2: u64,
    /// Faulting user `RIP`.
    pub rip: u64,
    /// Code selector (`0x23` confirming `CPL=3` origin).
    pub cs: u16,
}

/// Bounded inter-process message stored in a recipient PID's inbox.
#[derive(Copy, Clone, Debug)]
pub struct ProcIpcMsg {
    /// Sender PID.
    pub sender_pid: u32,
    /// Application-defined 32-bit message tag.
    pub tag: u32,
    /// Valid byte count in `data` (`0..=PROC_IPC_MSG_MAX`).
    pub len: usize,
    /// Message payload bytes.
    pub data: [u8; PROC_IPC_MSG_MAX],
}

impl ProcIpcMsg {
    const fn empty() -> Self {
        Self {
            sender_pid: 0,
            tag: 0,
            len: 0,
            data: [0u8; PROC_IPC_MSG_MAX],
        }
    }
}

/// Errors returned by ELF64 process loading, memory mapping, or IPC operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProcError {
    /// Process table has no free slots.
    ProcessTableFull,
    /// Invalid or `W^X`-violating ELF64 binary.
    ElfInvalid(ElfError),
    /// ELF64 segment virtual range exceeds the per-process `PT[0..64)` window or overlaps a guard page.
    SegmentOutOfBounds,
    /// Entry point does not fall inside an executable (`PF_X`) `PT_LOAD` page.
    EntryNotExecutable,
    /// Physical frame allocator ran out of 4 KiB frames.
    OutOfPhysicalMemory,
    /// Invalid or non-existent PID.
    InvalidPid,
    /// User pointer `[va .. va + len)` crosses an unmapped, supervisor-only, or non-writable page.
    BadUserPointer,
    /// Target IPC inbox is full (`EAGAIN`).
    IpcQueueFull,
    /// Caller lacks required capability bit (`EPERM`).
    CapabilityDenied,
}

/// Per-page permission class in `PT[0..64)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UserPagePerm {
    /// Unmapped guard / unused slot (`0`).
    Unmapped,
    /// User Read + Execute (`PTE_PRESENT | PTE_USER`).
    ReadExec,
    /// User Read-Only + No-Execute (`PTE_PRESENT | PTE_USER | PTE_NX`).
    ReadOnly,
    /// User Read-Write + No-Execute (`PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX`).
    ReadWrite,
}

impl UserPagePerm {
    /// Convert to architectural x86-64 leaf PTE flags (excluding physical address).
    pub const fn pte_flags(self) -> u64 {
        match self {
            UserPagePerm::Unmapped => 0,
            UserPagePerm::ReadExec => PTE_PRESENT | PTE_USER,
            UserPagePerm::ReadOnly => PTE_PRESENT | PTE_USER | PTE_NX,
            UserPagePerm::ReadWrite => PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX,
        }
    }
}

/// Compact 72-byte `Copy` handle extracted from [`ProcAddressSpace`] when entering a
/// hardware Ring-3 quantum on a 16 KiB guarded AP stack, avoiding any by-value copy of
/// [`ProcAddressSpace`] or [`ProcessEntry`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct QuantumVmHandles {
    /// Lower-half PML4 index (`PROC_PML4_BASE_SLOT + slot_idx`).
    pub pml4_slot: usize,
    /// Isolated user `CR3` PML4 physical frame.
    pub user_pml4_pa: u64,
    /// L3 PDPT physical frame.
    pub pdpt_pa: u64,
    /// Physical frame backing `PROC_TRAMP_PT`.
    pub tramp_pa: u64,
    /// Physical frame backing `PROC_SUP_RW_PT`.
    pub sup_rw_pa: u64,
    /// Physical frame backing `PROC_SUP_IDT_PT`.
    pub sup_idt_pa: u64,
    /// Virtual address of `PROC_TRAMP_PT`.
    pub tramp_va: u64,
    /// Virtual address of `PROC_SUP_RW_PT`.
    pub sup_rw_va: u64,
    /// Virtual address of `PROC_SUP_IDT_PT`.
    pub sup_idt_va: u64,
}

/// Sparse heap-allocated per-process page-frame metadata (`0` bytes in `.bss` for idle slots).
#[derive(Clone, Debug, Default)]
pub struct ProcVmBacking {
    /// Mapped ELF64 `PT_LOAD` physical frames and `W^X` permissions (up to `PROC_MAX_ELF_PAGES`).
    pub elf_pages: Vec<(u64, UserPagePerm)>,
    /// Mapped `PROC_SYS_BRK` heap physical frames (up to `PROC_MAX_HEAP_PAGES`).
    pub heap_pages: Vec<u64>,
    /// Mapped anonymous `PROC_SYS_MMAP` physical frames and strict `W^X` permissions (up to `PROC_MAX_MMAP_PAGES`).
    pub mmap_pages: Vec<(u64, UserPagePerm)>,
}

impl ProcVmBacking {
    fn ensure_elf_len(&mut self, needed: usize) -> Result<(), ProcError> {
        if needed > PROC_MAX_ELF_PAGES {
            return Err(ProcError::SegmentOutOfBounds);
        }
        if self.elf_pages.len() < needed {
            self.elf_pages
                .try_reserve_exact(needed - self.elf_pages.len())
                .map_err(|_| ProcError::OutOfPhysicalMemory)?;
            self.elf_pages.resize(needed, (0u64, UserPagePerm::Unmapped));
        }
        Ok(())
    }

    fn ensure_heap_len(&mut self, needed: usize) -> Result<(), ProcError> {
        if needed > PROC_MAX_HEAP_PAGES {
            return Err(ProcError::OutOfPhysicalMemory);
        }
        if self.heap_pages.len() < needed {
            self.heap_pages
                .try_reserve_exact(needed - self.heap_pages.len())
                .map_err(|_| ProcError::OutOfPhysicalMemory)?;
            self.heap_pages.resize(needed, 0u64);
        }
        Ok(())
    }

    fn ensure_mmap_len(&mut self, needed: usize) -> Result<(), ProcError> {
        if needed > PROC_MAX_MMAP_PAGES {
            return Err(ProcError::OutOfPhysicalMemory);
        }
        if self.mmap_pages.len() < needed {
            self.mmap_pages
                .try_reserve_exact(needed - self.mmap_pages.len())
                .map_err(|_| ProcError::OutOfPhysicalMemory)?;
            self.mmap_pages
                .resize(needed, (0u64, UserPagePerm::Unmapped));
        }
        Ok(())
    }
}

/// Complete physical-frame ownership record for one isolated Ring-3 process across `PD[0..7]`.
#[derive(Clone)]
pub struct ProcAddressSpace {
    /// Slot index `0..MAX_PROCS` (`pml4_slot = PROC_PML4_BASE_SLOT + slot`).
    pub slot_idx: usize,
    /// Base user virtual address (`((PROC_PML4_BASE_SLOT + slot_idx) as u64) << 39`).
    pub base_va: u64,
    /// Base virtual address of loaded ELF64 image (`base_va` for `<= 1 MiB` ELFs, or `elf_ext_base_va()` for `1..4 MiB` ELFs).
    pub elf_base_va: u64,
    /// Isolated user `CR3` PML4 physical frame (`0` when reclaimed).
    pub user_pml4_pa: u64,
    /// L3 PDPT physical frame.
    pub pdpt_pa: u64,
    /// L2 PD physical frame.
    pub pd_pa: u64,
    /// Primary L1 PT physical frame (`PD[0]`).
    pub pt_pa: u64,
    /// Demand-allocated L1 PT frames extending `PROC_SYS_BRK` heap across `PD[1]` and `PD[2]` (`4 MiB` total).
    pub pt_heap_ext_pa: [u64; 2],
    /// Demand-allocated L1 PT frames backing large (`> 1 MiB`, up to `4 MiB`) ELF images across `PD[3]` and `PD[4]`.
    pub pt_elf_ext_pa: [u64; 2],
    /// Demand-allocated L1 PT frames backing anonymous `PROC_SYS_MMAP` across `PD[5]` and `PD[6]` (`4 MiB` total).
    pub pt_mmap_pa: [u64; 2],
    /// Number of currently mapped `PROC_SYS_BRK` heap pages (`0..=PROC_MAX_HEAP_PAGES`).
    pub heap_pages_mapped: usize,
    /// Current user heap break virtual address (`[heap_base_va .. heap_max_va]`).
    pub brk_va: u64,
    /// Number of currently mapped anonymous `PROC_SYS_MMAP` pages (`0..=PROC_MAX_MMAP_PAGES`).
    pub mmap_pages_mapped: usize,
    /// Physical frames backing `PT[PROC_STACK_FIRST_PT..]` 16 KiB user stack.
    pub stack_page_pa: [u64; PROC_STACK_PAGES],
    /// Physical frame backing `PT[PROC_IPC_PAGE_PT]` 4 KiB IPC mailbox page.
    pub ipc_page_pa: u64,
    /// Physical frame backing `PT[PROC_TRAMP_PT]` KPTI Supervisor `RX` trampoline page.
    pub tramp_pa: u64,
    /// Physical frame backing `PT[PROC_SUP_RW_PT]` KPTI Supervisor `RW+NX` GDT/TSS/state/stacks page.
    pub sup_rw_pa: u64,
    /// Physical frame backing `PT[PROC_SUP_IDT_PT]` KPTI Supervisor `RO+NX` IDT page.
    pub sup_idt_pa: u64,
    /// Sparse heap-allocated per-page ELF/heap/mmap metadata (`None` when unused).
    pub backing: Option<Box<ProcVmBacking>>,
}

impl ProcAddressSpace {
    /// Construct an empty unallocated address-space record (`const fn`, zero heap allocation).
    pub const fn empty() -> Self {
        Self {
            slot_idx: 0,
            base_va: 0,
            elf_base_va: 0,
            user_pml4_pa: 0,
            pdpt_pa: 0,
            pd_pa: 0,
            pt_pa: 0,
            pt_heap_ext_pa: [0u64; 2],
            pt_elf_ext_pa: [0u64; 2],
            pt_mmap_pa: [0u64; 2],
            heap_pages_mapped: 0,
            brk_va: 0,
            mmap_pages_mapped: 0,
            stack_page_pa: [0u64; PROC_STACK_PAGES],
            ipc_page_pa: 0,
            tramp_pa: 0,
            sup_rw_pa: 0,
            sup_idt_pa: 0,
            backing: None,
        }
    }

    /// Extract compact 72-byte `Copy` handles required for hardware Ring-3 quantum entry/exit.
    #[inline]
    pub const fn quantum_handles(&self) -> QuantumVmHandles {
        QuantumVmHandles {
            pml4_slot: self.pml4_slot(),
            user_pml4_pa: self.user_pml4_pa,
            pdpt_pa: self.pdpt_pa,
            tramp_pa: self.tramp_pa,
            sup_rw_pa: self.sup_rw_pa,
            sup_idt_pa: self.sup_idt_pa,
            tramp_va: self.tramp_va(),
            sup_rw_va: self.sup_rw_va(),
            sup_idt_va: self.sup_idt_va(),
        }
    }

    /// Lower-half PML4 index (`PROC_PML4_BASE_SLOT + slot_idx`).
    #[inline]
    pub const fn pml4_slot(&self) -> usize {
        PROC_PML4_BASE_SLOT + self.slot_idx
    }

    /// Base virtual address of the large (`> 1 MiB`, up to `4 MiB`) ELF64 window (`PD[3..5)`).
    #[inline]
    pub const fn elf_ext_base_va(&self) -> u64 {
        self.base_va + (PROC_ELF_EXT_FIRST_PD as u64) * 0x0020_0000
    }

    /// Start virtual address of the contiguous `PROC_SYS_BRK` heap (`PD[0] PT[PROC_HEAP_FIRST_PT]`).
    #[inline]
    pub const fn heap_base_va(&self) -> u64 {
        self.base_va + (PROC_HEAP_FIRST_PT as u64) * 4096
    }

    /// Maximum virtual address of the contiguous `PROC_SYS_BRK` heap (`heap_base_va + 4 MiB`).
    #[inline]
    pub const fn heap_max_va(&self) -> u64 {
        self.heap_base_va() + (PROC_MAX_HEAP_PAGES as u64) * 4096
    }

    /// Start virtual address of the anonymous `PROC_SYS_MMAP` arena (`PD[5..7)`).
    #[inline]
    pub const fn mmap_base_va(&self) -> u64 {
        self.base_va + (PROC_MMAP_FIRST_PD as u64) * 0x0020_0000
    }

    /// Exclusive end virtual address of the anonymous `PROC_SYS_MMAP` arena (`mmap_base_va + 4 MiB`).
    #[inline]
    pub const fn mmap_max_va(&self) -> u64 {
        self.mmap_base_va() + (PROC_MAX_MMAP_PAGES as u64) * 4096
    }

    /// Initial 16-byte-aligned top-of-stack virtual address inside the 16 KiB user stack.
    #[inline]
    pub const fn initial_stack_rsp(&self) -> u64 {
        self.base_va + ((PROC_STACK_FIRST_PT + PROC_STACK_PAGES) as u64) * 4096 - 16
    }

    /// Virtual address of the 4 KiB user IPC mailbox page (`PT[PROC_IPC_PAGE_PT]`).
    #[inline]
    pub const fn ipc_page_va(&self) -> u64 {
        self.base_va + (PROC_IPC_PAGE_PT as u64) * 4096
    }

    /// Virtual address of KPTI Supervisor `RX` trampoline page (`PT[PROC_TRAMP_PT]`).
    #[inline]
    pub const fn tramp_va(&self) -> u64 {
        self.base_va + (PROC_TRAMP_PT as u64) * 4096
    }

    /// Virtual address of KPTI Supervisor `RW+NX` GDT/TSS/state/stacks page (`PT[PROC_SUP_RW_PT]`).
    #[inline]
    pub const fn sup_rw_va(&self) -> u64 {
        self.base_va + (PROC_SUP_RW_PT as u64) * 4096
    }

    /// Virtual address of KPTI Supervisor `RO+NX` IDT page (`PT[PROC_SUP_IDT_PT]`).
    #[inline]
    pub const fn sup_idt_va(&self) -> u64 {
        self.base_va + (PROC_SUP_IDT_PT as u64) * 4096
    }

    /// Look up ELF page physical address at `idx` (`0` if unmapped).
    pub fn elf_page_pa(&self, idx: usize) -> u64 {
        self.backing
            .as_ref()
            .and_then(|b| b.elf_pages.get(idx))
            .map_or(0, |e| e.0)
    }

    /// Look up ELF page permission at `idx` (`Unmapped` if absent).
    pub fn elf_page_perm(&self, idx: usize) -> UserPagePerm {
        self.backing
            .as_ref()
            .and_then(|b| b.elf_pages.get(idx))
            .map_or(UserPagePerm::Unmapped, |e| e.1)
    }

    /// Look up `PROC_SYS_BRK` heap page physical address at `idx` (`0` if unmapped).
    pub fn heap_page_pa(&self, idx: usize) -> u64 {
        self.backing
            .as_ref()
            .and_then(|b| b.heap_pages.get(idx))
            .copied()
            .unwrap_or(0)
    }

    /// Look up anonymous `PROC_SYS_MMAP` page physical address at `idx` (`0` if unmapped).
    pub fn mmap_page_pa(&self, idx: usize) -> u64 {
        self.backing
            .as_ref()
            .and_then(|b| b.mmap_pages.get(idx))
            .map_or(0, |e| e.0)
    }

    /// Look up anonymous `PROC_SYS_MMAP` page permission at `idx` (`Unmapped` if absent).
    pub fn mmap_page_perm(&self, idx: usize) -> UserPagePerm {
        self.backing
            .as_ref()
            .and_then(|b| b.mmap_pages.get(idx))
            .map_or(UserPagePerm::Unmapped, |e| e.1)
    }

    fn ensure_backing(&mut self) -> Result<&mut ProcVmBacking, ProcError> {
        if self.backing.is_none() {
            self.backing = Some(Box::new(ProcVmBacking::default()));
        }
        self.backing.as_deref_mut().ok_or(ProcError::OutOfPhysicalMemory)
    }

    /// Resolve `(pt_frame_pa, pt_index)` for heap page `h_idx` (`0..PROC_MAX_HEAP_PAGES`).
    fn heap_pt_loc(&self, h_idx: usize) -> Option<(u64, usize)> {
        if h_idx >= PROC_MAX_HEAP_PAGES {
            return None;
        }
        if h_idx < PROC_HEAP_PD0_PAGES {
            if self.pt_pa != 0 {
                Some((self.pt_pa, PROC_HEAP_FIRST_PT + h_idx))
            } else {
                None
            }
        } else {
            let ext = h_idx - PROC_HEAP_PD0_PAGES;
            let pd_off = ext / 512;
            let pt_off = ext % 512;
            if pd_off < 2 && self.pt_heap_ext_pa[pd_off] != 0 {
                Some((self.pt_heap_ext_pa[pd_off], pt_off))
            } else {
                None
            }
        }
    }

    /// Resolve `(pt_frame_pa, pt_index)` for anonymous `mmap` page `m_idx` (`0..PROC_MAX_MMAP_PAGES`).
    fn mmap_pt_loc(&self, m_idx: usize) -> Option<(u64, usize)> {
        if m_idx >= PROC_MAX_MMAP_PAGES {
            return None;
        }
        let pd_off = m_idx / 512;
        let pt_off = m_idx % 512;
        if pd_off < 2 && self.pt_mmap_pa[pd_off] != 0 {
            Some((self.pt_mmap_pa[pd_off], pt_off))
        } else {
            None
        }
    }

    /// Count all non-zero physical 4 KiB frames currently owned by this process.
    pub fn owned_frame_count(&self) -> usize {
        let mut n = 0usize;
        for pa in [
            self.user_pml4_pa,
            self.pdpt_pa,
            self.pd_pa,
            self.pt_pa,
            self.pt_heap_ext_pa[0],
            self.pt_heap_ext_pa[1],
            self.pt_elf_ext_pa[0],
            self.pt_elf_ext_pa[1],
            self.pt_mmap_pa[0],
            self.pt_mmap_pa[1],
            self.ipc_page_pa,
            self.tramp_pa,
            self.sup_rw_pa,
            self.sup_idt_pa,
        ] {
            if pa != 0 {
                n += 1;
            }
        }
        let mut s = 0usize;
        while s < PROC_STACK_PAGES {
            if self.stack_page_pa[s] != 0 {
                n += 1;
            }
            s += 1;
        }
        if let Some(ref b) = self.backing {
            for &(pa, _) in &b.elf_pages {
                if pa != 0 {
                    n += 1;
                }
            }
            for &pa in &b.heap_pages {
                if pa != 0 {
                    n += 1;
                }
            }
            for &(pa, _) in &b.mmap_pages {
                if pa != 0 {
                    n += 1;
                }
            }
        }
        n
    }

    /// Translate a user virtual address `va` within `self` to `(phys_addr, page_offset, writable)`,
    /// rejecting unmapped pages, guard pages, and supervisor KPTI pages.
    pub fn translate_user_va(&self, va: u64) -> Option<(u64, usize, bool)> {
        if self.user_pml4_pa == 0 || va < self.base_va {
            return None;
        }
        let page_off = (va & 0xFFF) as usize;

        // 1. Loaded ELF64 region (`[elf_base_va .. elf_base_va + 4 MiB)`).
        let elf_limit = if self.elf_base_va == self.base_va {
            PROC_MAX_ELF_LOW_PAGES
        } else {
            PROC_MAX_ELF_PAGES
        };
        if va >= self.elf_base_va {
            let elf_rel = va - self.elf_base_va;
            let elf_idx = (elf_rel / 4096) as usize;
            if elf_idx < elf_limit {
                let pa = self.elf_page_pa(elf_idx);
                if pa != 0 {
                    let writable = self.elf_page_perm(elf_idx) == UserPagePerm::ReadWrite;
                    return Some((pa, page_off, writable));
                }
            }
        }

        // 2. Contiguous `PROC_SYS_BRK` heap (`[heap_base_va .. heap_base_va + heap_pages_mapped * 4096)`).
        let heap_base = self.heap_base_va();
        if va >= heap_base {
            let h_idx = ((va - heap_base) / 4096) as usize;
            if h_idx < self.heap_pages_mapped {
                let pa = self.heap_page_pa(h_idx);
                if pa != 0 {
                    return Some((pa, page_off, true));
                }
            }
        }

        // 3. Anonymous `PROC_SYS_MMAP` arena (`[mmap_base_va .. mmap_max_va)`).
        let mmap_base = self.mmap_base_va();
        if va >= mmap_base && va < self.mmap_max_va() {
            let m_idx = ((va - mmap_base) / 4096) as usize;
            let pa = self.mmap_page_pa(m_idx);
            if pa != 0 {
                let writable = self.mmap_page_perm(m_idx) == UserPagePerm::ReadWrite;
                return Some((pa, page_off, writable));
            }
        }

        // 4. `PD[0]` Ring-3 stack (`PROC_STACK_FIRST_PT..`) & IPC mailbox page (`PROC_IPC_PAGE_PT`).
        let rel = va - self.base_va;
        let pt_idx = (rel / 4096) as usize;
        if (PROC_STACK_FIRST_PT..PROC_STACK_FIRST_PT + PROC_STACK_PAGES).contains(&pt_idx) {
            let s_idx = pt_idx - PROC_STACK_FIRST_PT;
            let pa = self.stack_page_pa[s_idx];
            if pa != 0 {
                return Some((pa, page_off, true));
            }
        }
        if pt_idx == PROC_IPC_PAGE_PT && self.ipc_page_pa != 0 {
            return Some((self.ipc_page_pa, page_off, true));
        }
        None
    }

    /// Serialize the 512-entry `user_pml4`, `pdpt`, `pd`, and primary `PD[0]` `pt` tables for this
    /// process, enforcing KPTI higher-half exclusion (`PML4[256..512] == 0`), unmapped stack/heap
    /// guard pages, and strict `W^X` across all 512 L1 PTEs.
    pub fn serialize_4level_tables(
        &self,
        pml4_out: &mut [u64; 512],
        pdpt_out: &mut [u64; 512],
        pd_out: &mut [u64; 512],
        pt_out: &mut [u64; 512],
    ) {
        pml4_out.fill(0);
        pdpt_out.fill(0);
        pd_out.fill(0);
        pt_out.fill(0);

        let pml4_idx = self.pml4_slot();
        if pml4_idx >= 256 {
            return;
        }
        pml4_out[pml4_idx] = self.pdpt_pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        pdpt_out[0] = self.pd_pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        pd_out[0] = self.pt_pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        for (k, &pt_ext) in self.pt_heap_ext_pa.iter().enumerate() {
            if pt_ext != 0 {
                pd_out[1 + k] = pt_ext | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
            }
        }
        for (k, &pt_ext) in self.pt_elf_ext_pa.iter().enumerate() {
            if pt_ext != 0 {
                pd_out[PROC_ELF_EXT_FIRST_PD + k] = pt_ext | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
            }
        }
        for (k, &pt_ext) in self.pt_mmap_pa.iter().enumerate() {
            if pt_ext != 0 {
                pd_out[PROC_MMAP_FIRST_PD + k] = pt_ext | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
            }
        }

        if self.elf_base_va == self.base_va
            && let Some(ref b) = self.backing
        {
            let lim = b.elf_pages.len().min(PROC_MAX_ELF_LOW_PAGES);
            let mut i = 0usize;
            while i < lim {
                let (pa, perm) = b.elf_pages[i];
                if pa != 0 {
                    pt_out[i] = pa | perm.pte_flags();
                }
                i += 1;
            }
        }
        let mut h = 0usize;
        let pd0_heap = self.heap_pages_mapped.min(PROC_HEAP_PD0_PAGES);
        while h < pd0_heap {
            let pa = self.heap_page_pa(h);
            if pa != 0 {
                pt_out[PROC_HEAP_FIRST_PT + h] =
                    pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX;
            }
            h += 1;
        }
        let mut s = 0usize;
        while s < PROC_STACK_PAGES {
            pt_out[PROC_STACK_FIRST_PT + s] =
                self.stack_page_pa[s] | PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX;
            s += 1;
        }
        pt_out[PROC_IPC_PAGE_PT] =
            self.ipc_page_pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX;

        // KPTI Supervisor-only entry/exit trampolines (`PTE_USER = 0`!).
        pt_out[PROC_TRAMP_PT] = self.tramp_pa | PTE_PRESENT;
        pt_out[PROC_SUP_RW_PT] = self.sup_rw_pa | PTE_PRESENT | PTE_WRITABLE | PTE_NX;
        pt_out[PROC_SUP_IDT_PT] = self.sup_idt_pa | PTE_PRESENT | PTE_NX;
    }

    /// Write the multi-PD 4-level KPTI isolated page tables directly into physical frames via
    /// `source` without allocating `[u64; 512]` (`4 KiB`) arrays on the kernel stack.
    pub fn write_4level_tables_to_source<S: PageFrameSource>(&self, source: &mut S) {
        let zero64 = [0u8; 64];
        for pa in [
            self.user_pml4_pa,
            self.pdpt_pa,
            self.pd_pa,
            self.pt_pa,
            self.pt_heap_ext_pa[0],
            self.pt_heap_ext_pa[1],
            self.pt_elf_ext_pa[0],
            self.pt_elf_ext_pa[1],
            self.pt_mmap_pa[0],
            self.pt_mmap_pa[1],
        ] {
            if pa == 0 {
                continue;
            }
            let mut off = 0usize;
            while off < 4096 {
                source.write_frame_bytes(pa, off, &zero64);
                off += 64;
            }
        }

        let pml4_idx = self.pml4_slot();
        if pml4_idx >= 256 {
            return;
        }
        source.write_frame_u64_at(
            self.user_pml4_pa,
            pml4_idx,
            self.pdpt_pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER,
        );
        source.write_frame_u64_at(
            self.pdpt_pa,
            0,
            self.pd_pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER,
        );
        source.write_frame_u64_at(
            self.pd_pa,
            0,
            self.pt_pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER,
        );
        for (k, &pt_ext) in self.pt_heap_ext_pa.iter().enumerate() {
            if pt_ext != 0 {
                source.write_frame_u64_at(
                    self.pd_pa,
                    1 + k,
                    pt_ext | PTE_PRESENT | PTE_WRITABLE | PTE_USER,
                );
            }
        }
        for (k, &pt_ext) in self.pt_elf_ext_pa.iter().enumerate() {
            if pt_ext != 0 {
                source.write_frame_u64_at(
                    self.pd_pa,
                    PROC_ELF_EXT_FIRST_PD + k,
                    pt_ext | PTE_PRESENT | PTE_WRITABLE | PTE_USER,
                );
            }
        }
        for (k, &pt_ext) in self.pt_mmap_pa.iter().enumerate() {
            if pt_ext != 0 {
                source.write_frame_u64_at(
                    self.pd_pa,
                    PROC_MMAP_FIRST_PD + k,
                    pt_ext | PTE_PRESENT | PTE_WRITABLE | PTE_USER,
                );
            }
        }

        if let Some(ref b) = self.backing {
            if self.elf_base_va == self.base_va {
                let lim = b.elf_pages.len().min(PROC_MAX_ELF_LOW_PAGES);
                let mut i = 0usize;
                while i < lim {
                    let (pa, perm) = b.elf_pages[i];
                    if pa != 0 {
                        source.write_frame_u64_at(self.pt_pa, i, pa | perm.pte_flags());
                    }
                    i += 1;
                }
            } else {
                let lim = b.elf_pages.len().min(PROC_MAX_ELF_PAGES);
                let mut i = 0usize;
                while i < lim {
                    let (pa, perm) = b.elf_pages[i];
                    if pa != 0 {
                        let pd_off = i / 512;
                        let pt_off = i % 512;
                        if pd_off < 2 && self.pt_elf_ext_pa[pd_off] != 0 {
                            source.write_frame_u64_at(
                                self.pt_elf_ext_pa[pd_off],
                                pt_off,
                                pa | perm.pte_flags(),
                            );
                        }
                    }
                    i += 1;
                }
            }
            let mut h = 0usize;
            while h < self.heap_pages_mapped && h < b.heap_pages.len() {
                let pa = b.heap_pages[h];
                if pa != 0
                    && let Some((pt_frame, pt_idx)) = self.heap_pt_loc(h)
                {
                    source.write_frame_u64_at(
                        pt_frame,
                        pt_idx,
                        pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX,
                    );
                }
                h += 1;
            }
            let mut m = 0usize;
            while m < b.mmap_pages.len() {
                let (pa, perm) = b.mmap_pages[m];
                if pa != 0
                    && let Some((pt_frame, pt_idx)) = self.mmap_pt_loc(m)
                {
                    source.write_frame_u64_at(pt_frame, pt_idx, pa | perm.pte_flags());
                }
                m += 1;
            }
        }

        let mut s = 0usize;
        while s < PROC_STACK_PAGES {
            source.write_frame_u64_at(
                self.pt_pa,
                PROC_STACK_FIRST_PT + s,
                self.stack_page_pa[s] | PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX,
            );
            s += 1;
        }
        source.write_frame_u64_at(
            self.pt_pa,
            PROC_IPC_PAGE_PT,
            self.ipc_page_pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX,
        );
        source.write_frame_u64_at(self.pt_pa, PROC_TRAMP_PT, self.tramp_pa | PTE_PRESENT);
        source.write_frame_u64_at(
            self.pt_pa,
            PROC_SUP_RW_PT,
            self.sup_rw_pa | PTE_PRESENT | PTE_WRITABLE | PTE_NX,
        );
        source.write_frame_u64_at(
            self.pt_pa,
            PROC_SUP_IDT_PT,
            self.sup_idt_pa | PTE_PRESENT | PTE_NX,
        );
    }

    /// Reset all fields of `self` in place without constructing a stack temporary.
    pub fn reset_in_place(&mut self, slot_idx: usize) {
        self.slot_idx = slot_idx;
        let base = ((PROC_PML4_BASE_SLOT + slot_idx) as u64) << 39;
        self.base_va = base;
        self.elf_base_va = base;
        self.user_pml4_pa = 0;
        self.pdpt_pa = 0;
        self.pd_pa = 0;
        self.pt_pa = 0;
        self.pt_heap_ext_pa = [0u64; 2];
        self.pt_elf_ext_pa = [0u64; 2];
        self.pt_mmap_pa = [0u64; 2];
        self.heap_pages_mapped = 0;
        self.brk_va = 0;
        self.mmap_pages_mapped = 0;
        self.stack_page_pa.fill(0);
        self.ipc_page_pa = 0;
        self.tramp_pa = 0;
        self.sup_rw_pa = 0;
        self.sup_idt_pa = 0;
        self.backing = None;
    }

    /// Release every owned physical frame via `source` and drop heap page metadata.
    pub fn release_all_frames<S: PageFrameSource>(&mut self, source: &mut S) -> usize {
        let mut freed = 0usize;
        if let Some(mut b) = self.backing.take() {
            for (pa, perm) in b.elf_pages.iter_mut() {
                if *pa != 0 {
                    source.free_zeroed_frame(*pa);
                    *pa = 0;
                    *perm = UserPagePerm::Unmapped;
                    freed += 1;
                }
            }
            for pa in b.heap_pages.iter_mut() {
                if *pa != 0 {
                    source.free_zeroed_frame(*pa);
                    *pa = 0;
                    freed += 1;
                }
            }
            for (pa, perm) in b.mmap_pages.iter_mut() {
                if *pa != 0 {
                    source.free_zeroed_frame(*pa);
                    *pa = 0;
                    *perm = UserPagePerm::Unmapped;
                    freed += 1;
                }
            }
        }
        self.heap_pages_mapped = 0;
        self.mmap_pages_mapped = 0;
        let mut s = 0usize;
        while s < PROC_STACK_PAGES {
            if self.stack_page_pa[s] != 0 {
                source.free_zeroed_frame(self.stack_page_pa[s]);
                self.stack_page_pa[s] = 0;
                freed += 1;
            }
            s += 1;
        }
        for arr in [
            &mut self.pt_heap_ext_pa,
            &mut self.pt_elf_ext_pa,
            &mut self.pt_mmap_pa,
        ] {
            for pa_slot in arr.iter_mut() {
                if *pa_slot != 0 {
                    source.free_zeroed_frame(*pa_slot);
                    *pa_slot = 0;
                    freed += 1;
                }
            }
        }
        for pa_slot in [
            &mut self.ipc_page_pa,
            &mut self.tramp_pa,
            &mut self.sup_rw_pa,
            &mut self.sup_idt_pa,
            &mut self.pt_pa,
            &mut self.pd_pa,
            &mut self.pdpt_pa,
            &mut self.user_pml4_pa,
        ] {
            if *pa_slot != 0 {
                source.free_zeroed_frame(*pa_slot);
                *pa_slot = 0;
                freed += 1;
            }
        }
        freed
    }
}

/// Per-process open file descriptor table entry (`0..MAX_PROC_FDS`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FdEntry {
    /// Closed file descriptor slot.
    Closed,
    /// Standard input (backed by IPC inbox for legacy `SYS_READ(0)` compatibility).
    Stdin,
    /// Standard output / error capture ring (`stdout_buf`).
    Stdout,
    /// Read end of kernel pipe `pipe_idx` (`0..MAX_PIPES`).
    PipeRead(u16),
    /// Write end of kernel pipe `pipe_idx` (`0..MAX_PIPES`).
    PipeWrite(u16),
}

/// Default initial file descriptor table (`0=Stdin, 1=Stdout, 2=Stdout, 3..=Closed`).
const fn default_fd_table() -> [FdEntry; MAX_PROC_FDS] {
    let mut fds = [FdEntry::Closed; MAX_PROC_FDS];
    fds[0] = FdEntry::Stdin;
    fds[1] = FdEntry::Stdout;
    fds[2] = FdEntry::Stdout;
    fds
}

/// Reference-counted kernel pipe ring buffer (`PIPE_BUF_BYTES = 4096`), heap-allocated only
/// while open and zero-scrubbed before release when both `readers` and `writers` hit `0`.
struct KernelPipe {
    in_use: bool,
    readers: u16,
    writers: u16,
    read_pos: usize,
    len: usize,
    buf: Vec<u8>,
}

impl KernelPipe {
    const fn empty() -> Self {
        Self {
            in_use: false,
            readers: 0,
            writers: 0,
            read_pos: 0,
            len: 0,
            buf: Vec::new(),
        }
    }

    fn alloc(&mut self) -> Result<(), i64> {
        let mut v = Vec::new();
        v.try_reserve_exact(PIPE_BUF_BYTES)
            .map_err(|_| PROC_ENOMEM)?;
        v.resize(PIPE_BUF_BYTES, 0u8);
        self.buf = v;
        self.in_use = true;
        self.readers = 1;
        self.writers = 1;
        self.read_pos = 0;
        self.len = 0;
        Ok(())
    }

    fn scrub_and_release(&mut self) {
        if self.buf.len() == PIPE_BUF_BYTES {
            if let Ok(arr) = <&mut [u8; 4096]>::try_from(self.buf.as_mut_slice()) {
                scrub_frame_bytes(arr);
            }
        } else {
            self.buf.fill(0);
        }
        self.buf = Vec::new();
        self.in_use = false;
        self.readers = 0;
        self.writers = 0;
        self.read_pos = 0;
        self.len = 0;
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<usize, i64> {
        if !self.in_use || self.readers == 0 {
            return Err(PROC_EPIPE);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let free = PIPE_BUF_BYTES.saturating_sub(self.len);
        if free == 0 {
            return Err(Errno::EAGAIN as i64);
        }
        let take = data.len().min(free);
        let mut i = 0usize;
        while i < take {
            let idx = (self.read_pos + self.len + i) % PIPE_BUF_BYTES;
            if idx < self.buf.len() {
                self.buf[idx] = data[i];
            }
            i += 1;
        }
        self.len += take;
        Ok(take)
    }

    fn peek_bytes(&self, out: &mut [u8]) -> Result<usize, i64> {
        if !self.in_use {
            return Err(Errno::EBADF as i64);
        }
        if out.is_empty() {
            return Ok(0);
        }
        if self.len == 0 {
            if self.writers == 0 {
                return Ok(0); // EOF
            }
            return Err(Errno::EAGAIN as i64);
        }
        let take = out.len().min(self.len);
        let mut i = 0usize;
        while i < take {
            let idx = (self.read_pos + i) % PIPE_BUF_BYTES;
            out[i] = if idx < self.buf.len() { self.buf[idx] } else { 0 };
            i += 1;
        }
        Ok(take)
    }

    fn consume(&mut self, n: usize) {
        let take = n.min(self.len);
        self.read_pos = (self.read_pos + take) % PIPE_BUF_BYTES;
        self.len -= take;
    }
}

/// Process Control Block (`PCB`) stored inside [`ProcessTable`].
#[derive(Clone)]
pub struct ProcessEntry {
    /// Monotonically assigned non-zero process ID (`>= 100`).
    pub pid: u32,
    /// Parent process ID (`0` for kernel-spawned / orphaned processes).
    pub parent_pid: u32,
    /// Lifecycle state.
    pub state: ProcState,
    /// Optional supervised appliance service role (`svc-http`, `svc-sql`, `svc-sh`).
    pub service_id: Option<ServiceId>,
    /// Binary diversification seed active for this process instance.
    pub variant_seed: u64,
    /// Per-process capability bitmask enforced on every syscall.
    pub cap_mask: u64,
    /// Per-process physical 4 KiB frame quota (`PROC_DEFAULT_FRAME_QUOTA..=PROC_MAX_FRAME_QUOTA`).
    pub frame_quota: usize,
    /// Saved 18-register Ring-3 context.
    pub trap_frame: UserTrapFrame,
    /// Per-process isolated KPTI multi-PD 4-level address space and owned physical frames.
    pub vm: ProcAddressSpace,
    /// Per-process open file descriptors (`0..MAX_PROC_FDS`).
    pub fd_table: [FdEntry; MAX_PROC_FDS],
    /// Exit status passed to `SYS_EXIT` (when `state == ProcState::Exited`).
    pub exit_code: i32,
    /// Recorded CPU exception telemetry (when `state == ProcState::Faulted`).
    pub last_fault: ProcFaultInfo,
    /// Hardware SMP core (`0..31`) currently or most recently executing this PID.
    pub last_cpu: u8,
    /// Allowed SMP core bitmask (`u32::MAX` = any core `0..32`; `1u32 << cpu` = pinned to `cpu`).
    pub cpu_affinity_mask: u32,
    /// Bitmask of SMP cores (`1u32 << cpu`) that have executed at least one quantum of this PID.
    pub cpu_mask_seen: u32,
    /// Number of hardware timer (`0x50`) or `SYS_YIELD` preemptions survived by this PID.
    pub preemptions: u64,
    /// Number of Ring-3 syscalls (`int 0x80` + `SYSCALL`) executed by this PID.
    pub syscalls: u64,
    /// Captured `SYS_WRITE(1/2, ...)` output bytes.
    pub stdout_buf: [u8; PROC_STDOUT_CAP],
    /// Valid byte count in `stdout_buf`.
    pub stdout_len: usize,
    /// Bounded IPC message inbox.
    pub inbox: [ProcIpcMsg; PROC_IPC_INBOX_CAP],
    /// Number of messages waiting in `inbox`.
    pub inbox_len: usize,
    /// Snapshot of `PT[PROC_IPC_PAGE_PT] + 0x270` (`verdict_out`) captured immediately before `SYS_EXIT` scrubs `ipc_page_pa`.
    pub last_ipc_status: u32,
    /// Snapshot of `PT[PROC_IPC_PAGE_PT] + 0x268` (`fnv_out`) captured immediately before `SYS_EXIT` scrubs `ipc_page_pa`.
    pub last_ipc_fnv: u64,
    /// Per-process 512-byte `FXSAVE64` / `FXRSTOR64` x87 + SSE/SIMD register state.
    pub fxsave: FxSaveArea,
    /// Per-process canonical user `IA32_FS_BASE` (`TLS` pointer).
    pub user_fs_base: u64,
    /// Per-process canonical user `IA32_GS_BASE`.
    pub user_gs_base: u64,
}

impl ProcessEntry {
    const fn empty(slot_idx: usize) -> Self {
        let mut vm = ProcAddressSpace::empty();
        vm.slot_idx = slot_idx;
        let base = ((PROC_PML4_BASE_SLOT + slot_idx) as u64) << 39;
        vm.base_va = base;
        vm.elf_base_va = base;
        Self {
            pid: 0,
            parent_pid: 0,
            state: ProcState::Unused,
            service_id: None,
            variant_seed: 0,
            cap_mask: 0,
            frame_quota: PROC_DEFAULT_FRAME_QUOTA,
            trap_frame: UserTrapFrame {
                rax: 0,
                rbx: 0,
                rcx: 0,
                rdx: 0,
                rsi: 0,
                rdi: 0,
                rbp: 0,
                r8: 0,
                r9: 0,
                r10: 0,
                r11: 0,
                r12: 0,
                r13: 0,
                r14: 0,
                r15: 0,
                rip: 0,
                rsp: 0,
                rflags: 0x202,
            },
            vm,
            fd_table: default_fd_table(),
            exit_code: 0,
            last_fault: ProcFaultInfo {
                vector: 0,
                error_code: 0,
                cr2: 0,
                rip: 0,
                cs: 0,
            },
            last_cpu: 0,
            cpu_affinity_mask: u32::MAX,
            cpu_mask_seen: 0,
            preemptions: 0,
            syscalls: 0,
            stdout_buf: [0u8; PROC_STDOUT_CAP],
            stdout_len: 0,
            inbox: [ProcIpcMsg::empty(); PROC_IPC_INBOX_CAP],
            inbox_len: 0,
            last_ipc_status: 0,
            last_ipc_fnv: 0,
            fxsave: FxSaveArea::clean_user_default(),
            user_fs_base: 0,
            user_gs_base: 0,
        }
    }

    /// Reset all PCB fields in place so kernel callers on 16 KiB guarded stacks never materialize
    /// a multi-kilobyte `ProcessEntry` by value on the stack.
    pub fn reset_in_place(&mut self, slot_idx: usize) {
        self.pid = 0;
        self.parent_pid = 0;
        self.state = ProcState::Unused;
        self.service_id = None;
        self.variant_seed = 0;
        self.cap_mask = 0;
        self.frame_quota = PROC_DEFAULT_FRAME_QUOTA;
        self.trap_frame = UserTrapFrame {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: 0,
            rsp: 0,
            rflags: 0x202,
        };
        self.vm.reset_in_place(slot_idx);
        self.fd_table = default_fd_table();
        self.exit_code = 0;
        self.last_fault = ProcFaultInfo {
            vector: 0,
            error_code: 0,
            cr2: 0,
            rip: 0,
            cs: 0,
        };
        self.last_cpu = 0;
        self.cpu_affinity_mask = u32::MAX;
        self.cpu_mask_seen = 0;
        self.preemptions = 0;
        self.syscalls = 0;
        self.stdout_buf.fill(0);
        self.stdout_len = 0;
        let mut m = 0usize;
        while m < PROC_IPC_INBOX_CAP {
            self.inbox[m].sender_pid = 0;
            self.inbox[m].tag = 0;
            self.inbox[m].len = 0;
            self.inbox[m].data.fill(0);
            m += 1;
        }
        self.inbox_len = 0;
        self.last_ipc_status = 0;
        self.last_ipc_fnv = 0;
        self.fxsave.bytes.fill(0);
        self.fxsave.bytes[0] = 0x7F;
        self.fxsave.bytes[1] = 0x03;
        self.fxsave.bytes[24] = 0x80;
        self.fxsave.bytes[25] = 0x1F;
        self.user_fs_base = 0;
        self.user_gs_base = 0;
    }
}

/// Outcome of handling a single Ring-3 syscall in [`ProcessTable::handle_syscall`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SyscallStepOutcome {
    /// Syscall completed; resume Ring-3 process (with `tf.rax` updated).
    Continue,
    /// Process voluntarily yielded (`SYS_YIELD` / `SYS_SLEEP_MS`); marked `Ready` for round-robin switch.
    Yielded,
    /// Process called `SYS_EXIT(code)`; frames freed and state moved to `Exited`.
    Exited(i32),
}

/// Multi-core SMP-safe Ring-3 process table, pipe table, and round-robin run-queue.
pub struct ProcessTable {
    /// Fixed process slot array (`0..MAX_PROCS`).
    pub procs: [ProcessEntry; MAX_PROCS],
    pipes: [KernelPipe; MAX_PIPES],
    next_pid: u32,
    rr_cursor: usize,
    min_kernel_free_frames: usize,
    /// Lifetime count of spawned ELF64 processes.
    pub total_spawned: u64,
    /// Lifetime count of cleanly exited ELF64 processes.
    pub total_exited: u64,
    /// Lifetime count of isolated `CPL=3` faulting processes reaped without Ring-0 panic.
    pub total_faulted_reaped: u64,
    /// Lifetime count of supervised service auto-respawns with fresh `variant_seed`s.
    pub total_service_respawns: u64,
}

impl Default for ProcessTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTable {
    /// Snapshot per-process x87/SIMD (`FXSAVE64`) and canonical `FS_BASE`/`GS_BASE` registers upon leaving Ring-3.
    pub fn save_arch_ext_state(
        &mut self,
        slot: usize,
        fx: &FxSaveArea,
        fs_base: u64,
        gs_base: u64,
    ) {
        if slot >= MAX_PROCS {
            return;
        }
        self.procs[slot].fxsave.bytes.copy_from_slice(&fx.bytes);
        // Mask reserved `MXCSR` bits (`bytes[24..28]`, baseline `MXCSR_MASK = 0x0000_FFBF`) so
        // `FXRSTOR64` in Ring-0 can never `#GP(0)` on corrupted flags.
        let mxcsr = u32::from_le_bytes([
            fx.bytes[24],
            fx.bytes[25],
            fx.bytes[26],
            fx.bytes[27],
        ]) & 0x0000_FFBF;
        self.procs[slot].fxsave.bytes[24..28].copy_from_slice(&mxcsr.to_le_bytes());
        self.procs[slot].user_fs_base = if is_canonical_user_tls_base(fs_base) {
            fs_base
        } else {
            0
        };
        self.procs[slot].user_gs_base = if is_canonical_user_tls_base(gs_base) {
            gs_base
        } else {
            0
        };
    }

    /// Copy `slot`'s `FXSAVE64` image into `fx_out` in place and return its `(user_fs_base, user_gs_base)`.
    pub fn load_arch_ext_state_into(&self, slot: usize, fx_out: &mut FxSaveArea) -> (u64, u64) {
        if slot >= MAX_PROCS {
            *fx_out = FxSaveArea::clean_user_default();
            return (0, 0);
        }
        fx_out.bytes.copy_from_slice(&self.procs[slot].fxsave.bytes);
        let fs = if is_canonical_user_tls_base(self.procs[slot].user_fs_base) {
            self.procs[slot].user_fs_base
        } else {
            0
        };
        let gs = if is_canonical_user_tls_base(self.procs[slot].user_gs_base) {
            self.procs[slot].user_gs_base
        } else {
            0
        };
        (fs, gs)
    }

    /// Load per-process x87/SIMD (`FXRSTOR64`) and canonical `FS_BASE`/`GS_BASE` registers before entering Ring-3.
    pub fn load_arch_ext_state(&self, slot: usize) -> (FxSaveArea, u64, u64) {
        let mut fx = FxSaveArea::clean_user_default();
        let (fs, gs) = self.load_arch_ext_state_into(slot, &mut fx);
        (fx, fs, gs)
    }

    /// Construct an empty `.bss`-friendly process table (`const fn`, zero heap allocations).
    pub const fn new() -> Self {
        let mut procs = [const { ProcessEntry::empty(0) }; MAX_PROCS];
        let mut i = 0usize;
        while i < MAX_PROCS {
            procs[i].vm.slot_idx = i;
            let base = ((PROC_PML4_BASE_SLOT + i) as u64) << 39;
            procs[i].vm.base_va = base;
            procs[i].vm.elf_base_va = base;
            i += 1;
        }
        Self {
            procs,
            pipes: [const { KernelPipe::empty() }; MAX_PIPES],
            next_pid: 100,
            rr_cursor: 0,
            min_kernel_free_frames: MIN_KERNEL_FREE_FRAMES,
            total_spawned: 0,
            total_exited: 0,
            total_faulted_reaped: 0,
            total_service_respawns: 0,
        }
    }

    /// Configure the per-process physical 4 KiB frame quota (`16..=PROC_MAX_FRAME_QUOTA`).
    pub fn set_frame_quota(&mut self, slot: usize, quota: usize) {
        if slot < MAX_PROCS {
            self.procs[slot].frame_quota = quota.clamp(16, PROC_MAX_FRAME_QUOTA);
        }
    }

    /// Configure the global Ring-0 free-frame reservation floor (`MIN_KERNEL_FREE_FRAMES` default).
    pub fn set_min_kernel_free_frames(&mut self, min_free: usize) {
        self.min_kernel_free_frames = min_free;
    }

    /// Count currently open kernel pipes (diagnostic / leak-check helper).
    pub fn open_pipe_count(&self) -> usize {
        let mut n = 0usize;
        let mut i = 0usize;
        while i < MAX_PIPES {
            if self.pipes[i].in_use {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Look up process slot index by `pid`.
    pub fn slot_by_pid(&self, pid: u32) -> Option<usize> {
        if pid == 0 {
            return None;
        }
        let mut i = 0usize;
        while i < MAX_PROCS {
            if self.procs[i].state != ProcState::Unused && self.procs[i].pid == pid {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Look up active supervised service process slot (`Ready` or `Running`) for `svc`.
    pub fn active_service_slot(&self, svc: ServiceId) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_PROCS {
            if self.procs[i].service_id == Some(svc)
                && matches!(self.procs[i].state, ProcState::Ready | ProcState::Running)
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Reclaim a finished (`Exited` or `Faulted`) slot so `MAX_PROCS` slots recycle cleanly.
    pub fn free_reaped_slot(&mut self, slot: usize) {
        if slot < MAX_PROCS && matches!(self.procs[slot].state, ProcState::Exited | ProcState::Faulted)
        {
            self.close_all_fds(slot);
            self.procs[slot].reset_in_place(slot);
        }
    }

    /// Close a single file descriptor `fd` on `slot`, updating kernel pipe refcounts and
    /// zero-scrubbing / releasing the pipe buffer when both readers and writers hit `0`.
    fn close_fd_inner(&mut self, slot: usize, fd: usize) -> Result<(), i64> {
        if slot >= MAX_PROCS || fd >= MAX_PROC_FDS {
            return Err(Errno::EBADF as i64);
        }
        let entry = self.procs[slot].fd_table[fd];
        if entry == FdEntry::Closed {
            return Err(Errno::EBADF as i64);
        }
        self.procs[slot].fd_table[fd] = FdEntry::Closed;
        match entry {
            FdEntry::PipeRead(pidx) => {
                let idx = pidx as usize;
                if idx < MAX_PIPES && self.pipes[idx].in_use {
                    self.pipes[idx].readers = self.pipes[idx].readers.saturating_sub(1);
                    if self.pipes[idx].readers == 0 && self.pipes[idx].writers == 0 {
                        self.pipes[idx].scrub_and_release();
                    }
                }
            }
            FdEntry::PipeWrite(pidx) => {
                let idx = pidx as usize;
                if idx < MAX_PIPES && self.pipes[idx].in_use {
                    self.pipes[idx].writers = self.pipes[idx].writers.saturating_sub(1);
                    if self.pipes[idx].readers == 0 && self.pipes[idx].writers == 0 {
                        self.pipes[idx].scrub_and_release();
                    }
                }
            }
            FdEntry::Stdin | FdEntry::Stdout | FdEntry::Closed => {}
        }
        Ok(())
    }

    /// Close every open file descriptor on `slot` (invoked automatically on `SYS_EXIT`,
    /// `on_user_fault`, and slot reclamation so pipes deliver EOF/`-EPIPE` and never leak).
    fn close_all_fds(&mut self, slot: usize) {
        if slot >= MAX_PROCS {
            return;
        }
        let mut fd = 0usize;
        while fd < MAX_PROC_FDS {
            if self.procs[slot].fd_table[fd] != FdEntry::Closed {
                let _ = self.close_fd_inner(slot, fd);
            }
            fd += 1;
        }
    }

    /// Reparent live or zombie children of terminating `exiting_pid` to `parent_pid = 0` so
    /// orphaned zombies can always be recycled cleanly.
    fn orphan_children_of(&mut self, exiting_pid: u32) {
        if exiting_pid == 0 {
            return;
        }
        let mut i = 0usize;
        while i < MAX_PROCS {
            if self.procs[i].state != ProcState::Unused && self.procs[i].parent_pid == exiting_pid {
                self.procs[i].parent_pid = 0;
            }
            i += 1;
        }
    }

    /// Reclaim detached (`parent_pid == 0`) finished slots and invoke `source.try_reclaim_on_oom()`.
    fn reclaim_on_oom<S: PageFrameSource>(&mut self, skip_slot: usize, source: &mut S) -> usize {
        let mut reclaimed = 0usize;
        let mut i = 0usize;
        while i < MAX_PROCS {
            if i != skip_slot
                && self.procs[i].parent_pid == 0
                && matches!(self.procs[i].state, ProcState::Exited | ProcState::Faulted)
            {
                self.close_all_fds(i);
                reclaimed += self.procs[i].vm.release_all_frames(source);
                self.procs[i].reset_in_place(i);
            }
            i += 1;
        }
        reclaimed += source.try_reclaim_on_oom();
        reclaimed
    }

    /// Allocate one zeroed physical 4 KiB frame for `slot` enforcing both per-process
    /// `frame_quota` and the global `min_kernel_free_frames` Ring-0 reservation floor,
    /// attempting OOM reclamation before failing closed.
    fn alloc_frame_for_slot<S: PageFrameSource>(
        &mut self,
        slot: usize,
        source: &mut S,
    ) -> Option<u64> {
        if slot >= MAX_PROCS {
            return None;
        }
        if self.procs[slot].vm.owned_frame_count() >= self.procs[slot].frame_quota {
            return None;
        }
        if let Some(free) = source.free_frames_hint()
            && free <= self.min_kernel_free_frames
        {
            let _ = self.reclaim_on_oom(slot, source);
            if source
                .free_frames_hint()
                .is_some_and(|f| f <= self.min_kernel_free_frames)
            {
                return None;
            }
        }
        if let Some(pa) = source.alloc_zeroed_frame() {
            return Some(pa);
        }
        let _ = self.reclaim_on_oom(slot, source);
        if source
            .free_frames_hint()
            .is_some_and(|f| f <= self.min_kernel_free_frames)
        {
            return None;
        }
        source.alloc_zeroed_frame()
    }

    /// Spawn a new isolated Ring-3 ELF64 process from `elf_image`, allocating its KPTI 4-level
    /// page tables, multi-page `W^X` `PT_LOAD` segments (up to `4 MiB`), 16 KiB guarded user stack,
    /// and 4 KiB IPC page.
    pub fn spawn_elf64<S: PageFrameSource>(
        &mut self,
        elf_image: &[u8],
        cap_mask: u64,
        variant_seed: u64,
        service_id: Option<ServiceId>,
        source: &mut S,
    ) -> Result<(u32, usize), ProcError> {
        self.spawn_elf64_with_parent(
            elf_image,
            cap_mask,
            variant_seed,
            service_id,
            0,
            None,
            source,
        )
    }

    // Internal process-creation helper threading capability mask, morph seed, service tag,
    // parent PID, optional FD-inheritance source slot, and physical frame allocator.
    #[allow(clippy::too_many_arguments)]
    fn spawn_elf64_with_parent<S: PageFrameSource>(
        &mut self,
        elf_image: &[u8],
        cap_mask: u64,
        variant_seed: u64,
        service_id: Option<ServiceId>,
        parent_pid: u32,
        inherit_from_slot: Option<usize>,
        source: &mut S,
    ) -> Result<(u32, usize), ProcError> {
        // Find an `Unused` slot; if full, recycle a detached (`parent_pid == 0`) finished slot
        // first so live parents never lose waitable child exit codes.
        let mut target_slot: Option<usize> = None;
        let mut i = 0usize;
        while i < MAX_PROCS {
            if self.procs[i].state == ProcState::Unused {
                target_slot = Some(i);
                break;
            }
            i += 1;
        }
        if target_slot.is_none() {
            let mut j = 0usize;
            while j < MAX_PROCS {
                if self.procs[j].parent_pid == 0
                    && matches!(self.procs[j].state, ProcState::Exited | ProcState::Faulted)
                {
                    self.close_all_fds(j);
                    self.procs[j].vm.release_all_frames(source);
                    self.procs[j].reset_in_place(j);
                    target_slot = Some(j);
                    break;
                }
                j += 1;
            }
        }
        if target_slot.is_none() {
            let mut j = 0usize;
            while j < MAX_PROCS {
                if matches!(self.procs[j].state, ProcState::Exited | ProcState::Faulted) {
                    self.close_all_fds(j);
                    self.procs[j].vm.release_all_frames(source);
                    self.procs[j].reset_in_place(j);
                    target_slot = Some(j);
                    break;
                }
                j += 1;
            }
        }
        let slot = target_slot.ok_or(ProcError::ProcessTableFull)?;

        // Parse ELF64 header and `PT_LOAD` program headers (`Elf64Impl` already rejects `PF_W | PF_X`).
        let hdr = Elf64Impl::parse_header(elf_image).map_err(ProcError::ElfInvalid)?;
        let mut phdrs = [ElfPhdr {
            ptype: 0,
            flags: 0,
            offset: 0,
            vaddr: 0,
            filesz: 0,
            memsz: 0,
            align: 0,
        }; ELF_MAX_PHDRS];
        let n_loads =
            Elf64Impl::load_phdrs(elf_image, &hdr, &mut phdrs).map_err(ProcError::ElfInvalid)?;
        if n_loads == 0 {
            return Err(ProcError::ElfInvalid(ElfError::BadPhdrs));
        }

        let slot_base_va = ((PROC_PML4_BASE_SLOT + slot) as u64) << 39;
        let slot_elf_ext_va = slot_base_va + (PROC_ELF_EXT_FIRST_PD as u64) * 0x0020_0000;
        let max_elf_bytes = (PROC_MAX_ELF_PAGES as u64) * 4096;

        // Determine canonical rebase offset:
        // - `ET_DYN` (PIE) rebases onto `vm.elf_base_va`.
        // - `ET_EXEC` linked at `[slot_base_va .. +4 MiB)`, `[slot_elf_ext_va .. +4 MiB)`, or
        //   `[0x40_0000 .. +4 MiB)` maps relative to its base.
        let load_bias: u64 = if hdr.etype == ELF_ET_DYN {
            0
        } else if hdr.entry >= slot_base_va && hdr.entry < slot_base_va + max_elf_bytes {
            slot_base_va
        } else if hdr.entry >= slot_elf_ext_va && hdr.entry < slot_elf_ext_va + max_elf_bytes {
            slot_elf_ext_va
        } else if hdr.entry >= 0x0040_0000 && hdr.entry < 0x0040_0000 + max_elf_bytes {
            0x0040_0000
        } else {
            return Err(ProcError::SegmentOutOfBounds);
        };

        // Pre-validate all segment bounds and determine whether ELF fits in `PD[0]` (`<= 1 MiB`)
        // or requires the `PD[3..5)` extended `4 MiB` window before allocating any frames.
        let mut max_rel_end = 0u64;
        let mut scan = 0usize;
        while scan < n_loads {
            let ph = phdrs[scan];
            if ph.memsz != 0 {
                if ph.vaddr < load_bias {
                    return Err(ProcError::SegmentOutOfBounds);
                }
                let rel_start = ph.vaddr - load_bias;
                let rel_end = match rel_start.checked_add(ph.memsz) {
                    Some(v) if v <= max_elf_bytes => v,
                    _ => return Err(ProcError::SegmentOutOfBounds),
                };
                let file_off = ph.offset as usize;
                let file_len = ph.filesz as usize;
                if file_off
                    .checked_add(file_len)
                    .is_none_or(|end| end > elf_image.len())
                {
                    return Err(ProcError::ElfInvalid(ElfError::Truncated));
                }
                if rel_end > max_rel_end {
                    max_rel_end = rel_end;
                }
            }
            scan += 1;
        }
        if hdr.entry < load_bias {
            return Err(ProcError::EntryNotExecutable);
        }
        let low_limit = (PROC_MAX_ELF_LOW_PAGES as u64) * 4096;
        if hdr.etype != ELF_ET_DYN && load_bias == slot_base_va && max_rel_end > low_limit {
            return Err(ProcError::SegmentOutOfBounds);
        }
        let use_ext_elf = load_bias == slot_elf_ext_va || max_rel_end > low_limit;
        let total_elf_pages = max_rel_end.div_ceil(4096) as usize;

        // Initialize the PCB and `ProcAddressSpace` directly in place (`self.procs[slot]`).
        self.procs[slot].reset_in_place(slot);
        self.procs[slot].vm.elf_base_va = if use_ext_elf {
            slot_elf_ext_va
        } else {
            slot_base_va
        };
        self.procs[slot].vm.brk_va = self.procs[slot].vm.heap_base_va();

        // Pre-reserve sparse backing metadata cleanly before frame allocation.
        if let Err(e) = self.procs[slot]
            .vm
            .ensure_backing()
            .and_then(|b| b.ensure_elf_len(total_elf_pages))
        {
            self.procs[slot].reset_in_place(slot);
            return Err(e);
        }

        // Allocate core page tables + stack + IPC + KPTI trampoline frames (+ extended ELF PTs if > 1 MiB);
        // on any OOM or quota/reserve refusal, roll back cleanly with zero leaked frames.
        let alloc_core_res: Result<(), ProcError> = (|| {
            self.procs[slot].vm.user_pml4_pa = self
                .alloc_frame_for_slot(slot, source)
                .ok_or(ProcError::OutOfPhysicalMemory)?;
            self.procs[slot].vm.pdpt_pa = self
                .alloc_frame_for_slot(slot, source)
                .ok_or(ProcError::OutOfPhysicalMemory)?;
            self.procs[slot].vm.pd_pa = self
                .alloc_frame_for_slot(slot, source)
                .ok_or(ProcError::OutOfPhysicalMemory)?;
            self.procs[slot].vm.pt_pa = self
                .alloc_frame_for_slot(slot, source)
                .ok_or(ProcError::OutOfPhysicalMemory)?;
            if use_ext_elf {
                self.procs[slot].vm.pt_elf_ext_pa[0] = self
                    .alloc_frame_for_slot(slot, source)
                    .ok_or(ProcError::OutOfPhysicalMemory)?;
                if total_elf_pages > 512 {
                    self.procs[slot].vm.pt_elf_ext_pa[1] = self
                        .alloc_frame_for_slot(slot, source)
                        .ok_or(ProcError::OutOfPhysicalMemory)?;
                }
            }
            let mut s = 0usize;
            while s < PROC_STACK_PAGES {
                self.procs[slot].vm.stack_page_pa[s] = self
                    .alloc_frame_for_slot(slot, source)
                    .ok_or(ProcError::OutOfPhysicalMemory)?;
                s += 1;
            }
            self.procs[slot].vm.ipc_page_pa = self
                .alloc_frame_for_slot(slot, source)
                .ok_or(ProcError::OutOfPhysicalMemory)?;
            self.procs[slot].vm.tramp_pa = self
                .alloc_frame_for_slot(slot, source)
                .ok_or(ProcError::OutOfPhysicalMemory)?;
            self.procs[slot].vm.sup_rw_pa = self
                .alloc_frame_for_slot(slot, source)
                .ok_or(ProcError::OutOfPhysicalMemory)?;
            self.procs[slot].vm.sup_idt_pa = self
                .alloc_frame_for_slot(slot, source)
                .ok_or(ProcError::OutOfPhysicalMemory)?;
            Ok(())
        })();
        if let Err(e) = alloc_core_res {
            self.procs[slot].vm.release_all_frames(source);
            self.procs[slot].reset_in_place(slot);
            return Err(e);
        }

        // Map and copy every `PT_LOAD` segment enforcing page-level `W^X` (no two segments with
        // conflicting permissions may share a 4 KiB page!).
        let mut p_idx = 0usize;
        while p_idx < n_loads {
            let ph = phdrs[p_idx];
            if ph.memsz == 0 {
                p_idx += 1;
                continue;
            }
            let rel_start = ph.vaddr - load_bias;
            let rel_end = rel_start + ph.memsz;
            let file_off = ph.offset as usize;
            let file_len = ph.filesz as usize;

            let perm = if (ph.flags & 0x1) != 0 {
                UserPagePerm::ReadExec
            } else if (ph.flags & 0x2) != 0 {
                UserPagePerm::ReadWrite
            } else {
                UserPagePerm::ReadOnly
            };

            let first_pt = (rel_start / 4096) as usize;
            let last_pt = rel_end.div_ceil(4096) as usize;
            let mut pt_i = first_pt;
            while pt_i < last_pt {
                let cur_pa = self.procs[slot].vm.elf_page_pa(pt_i);
                if cur_pa == 0 {
                    let Some(pa) = self.alloc_frame_for_slot(slot, source) else {
                        self.procs[slot].vm.release_all_frames(source);
                        self.procs[slot].reset_in_place(slot);
                        return Err(ProcError::OutOfPhysicalMemory);
                    };
                    if let Some(ref mut b) = self.procs[slot].vm.backing
                        && pt_i < b.elf_pages.len()
                    {
                        b.elf_pages[pt_i] = (pa, perm);
                    }
                } else if self.procs[slot].vm.elf_page_perm(pt_i) != perm {
                    // Refuse mixing e.g. `RX` and `RW` on the same 4 KiB page (`W^X`).
                    self.procs[slot].vm.release_all_frames(source);
                    self.procs[slot].reset_in_place(slot);
                    return Err(ProcError::ElfInvalid(ElfError::BadPhdrs));
                }
                pt_i += 1;
            }

            // Copy `filesz` initialized bytes into the allocated physical frames (remaining
            // `.bss` bytes are already zeroed by `alloc_zeroed_frame`!).
            let mut copied = 0usize;
            while copied < file_len {
                let cur_rel = (rel_start as usize) + copied;
                let pt_slot = cur_rel / 4096;
                let page_off = cur_rel & 0xFFF;
                let chunk = (4096 - page_off).min(file_len - copied);
                let dst_pa = self.procs[slot].vm.elf_page_pa(pt_slot);
                source.write_frame_bytes(
                    dst_pa,
                    page_off,
                    &elf_image[file_off + copied..file_off + copied + chunk],
                );
                copied += chunk;
            }
            p_idx += 1;
        }

        // Validate that `hdr.entry` lands inside a mapped `ReadExec` page!
        let entry_rel = hdr.entry - load_bias;
        let entry_pt = (entry_rel / 4096) as usize;
        if entry_pt >= PROC_MAX_ELF_PAGES
            || self.procs[slot].vm.elf_page_perm(entry_pt) != UserPagePerm::ReadExec
        {
            self.procs[slot].vm.release_all_frames(source);
            self.procs[slot].reset_in_place(slot);
            return Err(ProcError::EntryNotExecutable);
        }
        let user_entry_va = self.procs[slot].vm.elf_base_va + entry_rel;

        // Optionally inherit parent's file descriptors (bumping pipe refcounts atomically).
        if let Some(parent_slot) = inherit_from_slot
            && parent_slot < MAX_PROCS
        {
            let parent_fds = self.procs[parent_slot].fd_table;
            let mut fd = 0usize;
            let mut ok = true;
            while fd < MAX_PROC_FDS {
                self.procs[slot].fd_table[fd] = parent_fds[fd];
                match parent_fds[fd] {
                    FdEntry::PipeRead(pidx) => {
                        let idx = pidx as usize;
                        if idx < MAX_PIPES && self.pipes[idx].in_use {
                            if let Some(nr) = self.pipes[idx].readers.checked_add(1) {
                                self.pipes[idx].readers = nr;
                            } else {
                                self.procs[slot].fd_table[fd] = FdEntry::Closed;
                                ok = false;
                                break;
                            }
                        }
                    }
                    FdEntry::PipeWrite(pidx) => {
                        let idx = pidx as usize;
                        if idx < MAX_PIPES && self.pipes[idx].in_use {
                            if let Some(nw) = self.pipes[idx].writers.checked_add(1) {
                                self.pipes[idx].writers = nw;
                            } else {
                                self.procs[slot].fd_table[fd] = FdEntry::Closed;
                                ok = false;
                                break;
                            }
                        }
                    }
                    _ => {}
                }
                fd += 1;
            }
            if !ok {
                // Roll back refcounts on any FDs we already bumped.
                let mut rb = 0usize;
                while rb < fd {
                    let _ = self.close_fd_inner(slot, rb);
                    rb += 1;
                }
                self.procs[slot].vm.release_all_frames(source);
                self.procs[slot].reset_in_place(slot);
                return Err(ProcError::OutOfPhysicalMemory);
            }
        }

        // Materialize the multi-PD 4-level KPTI isolated page tables directly into physical frames.
        self.procs[slot].vm.write_4level_tables_to_source(source);

        let pid = self.next_pid;
        self.next_pid = self.next_pid.wrapping_add(1).max(100);
        self.total_spawned = self.total_spawned.wrapping_add(1);

        let init_rsp = self.procs[slot].vm.initial_stack_rsp();
        let ipc_va = self.procs[slot].vm.ipc_page_va();
        let entry = &mut self.procs[slot];
        entry.pid = pid;
        entry.parent_pid = parent_pid;
        entry.state = ProcState::Ready;
        entry.service_id = service_id;
        entry.variant_seed = variant_seed;
        entry.cap_mask = cap_mask;
        entry.trap_frame.rip = user_entry_va;
        entry.trap_frame.rsp = init_rsp;
        entry.trap_frame.rflags = 0x202; // Interrupts enabled (`IF = 1`) for hardware preemption!
        entry.trap_frame.rdi = ipc_va; // Pass IPC mailbox VA in `rdi` (`argc/aux` convention)!
        entry.trap_frame.rsi = variant_seed;

        Ok((pid, slot))
    }

    /// Claim the next `Ready` process eligible for `cpu_id` (`0..32`, `cpu_affinity_mask`)
    /// in round-robin order, transitioning it to `Running`.
    pub fn claim_next_ready(&mut self, cpu_id: u8) -> Option<usize> {
        if (cpu_id as usize) >= 32 {
            return None;
        }
        let cpu_bit = 1u32 << (cpu_id as u32);
        let mut scanned = 0usize;
        while scanned < MAX_PROCS {
            let idx = (self.rr_cursor + scanned) % MAX_PROCS;
            if self.procs[idx].state == ProcState::Ready
                && (self.procs[idx].cpu_affinity_mask & cpu_bit) != 0
            {
                self.procs[idx].state = ProcState::Running;
                self.procs[idx].last_cpu = cpu_id;
                self.procs[idx].cpu_mask_seen |= cpu_bit;
                self.rr_cursor = (idx + 1) % MAX_PROCS;
                return Some(idx);
            }
            scanned += 1;
        }
        None
    }

    /// Record a hardware timer preemption (`0x50`) for `slot`, saving `tf` and returning
    /// the process to `Ready` so other runnable processes get fair CPU quanta.
    pub fn on_timer_preempt(&mut self, slot: usize, tf: UserTrapFrame) {
        if slot < MAX_PROCS && self.procs[slot].state == ProcState::Running {
            self.procs[slot].trap_frame = tf;
            self.procs[slot].trap_frame.rflags = sanitize_user_rflags(tf.rflags);
            self.procs[slot].preemptions = self.procs[slot].preemptions.wrapping_add(1);
            self.procs[slot].state = ProcState::Ready;
        }
    }

    /// Isolate and reap a faulting `CPL=3` process: records `fault`, closes all open FDs/pipes,
    /// releases **100%** of its physical 4 KiB frames via `source`, transitions ONLY this process
    /// to `Faulted`, and returns `(reclaimed_frames, respawn_metadata)`.
    pub fn on_user_fault<S: PageFrameSource>(
        &mut self,
        slot: usize,
        fault: ProcFaultInfo,
        source: &mut S,
    ) -> (usize, Option<(ServiceId, u64, u64, u32)>) {
        if slot >= MAX_PROCS || self.procs[slot].state == ProcState::Unused {
            return (0, None);
        }
        let faulted_pid = self.procs[slot].pid;
        let svc_respawn = self.procs[slot].service_id.map(|svc| {
            let next_seed = self.procs[slot]
                .variant_seed
                .wrapping_add(0x9E37_79B9_7F4A_7C15)
                ^ (fault.vector as u64);
            (
                svc,
                self.procs[slot].cap_mask,
                next_seed,
                self.procs[slot].cpu_affinity_mask,
            )
        });
        self.close_all_fds(slot);
        self.orphan_children_of(faulted_pid);
        let freed = self.procs[slot].vm.release_all_frames(source);
        self.procs[slot].last_fault = fault;
        self.procs[slot].state = ProcState::Faulted;
        self.total_faulted_reaped = self.total_faulted_reaped.wrapping_add(1);
        (freed, svc_respawn)
    }

    /// Read validated user memory `[user_va .. user_va + out.len())` across page boundaries.
    pub fn read_user_bytes<S: PageFrameSource>(
        &self,
        slot: usize,
        user_va: u64,
        out: &mut [u8],
        source: &S,
    ) -> Result<(), ProcError> {
        if slot >= MAX_PROCS {
            return Err(ProcError::InvalidPid);
        }
        let vm = &self.procs[slot].vm;
        let mut done = 0usize;
        while done < out.len() {
            let cur_va = user_va
                .checked_add(done as u64)
                .ok_or(ProcError::BadUserPointer)?;
            let (pa, page_off, _writable) =
                vm.translate_user_va(cur_va).ok_or(ProcError::BadUserPointer)?;
            let chunk = (4096 - page_off).min(out.len() - done);
            source.read_frame_bytes(pa, page_off, &mut out[done..done + chunk]);
            done += chunk;
        }
        Ok(())
    }

    fn validate_user_readable(&self, slot: usize, user_va: u64, len: usize) -> Result<(), ProcError> {
        if slot >= MAX_PROCS {
            return Err(ProcError::InvalidPid);
        }
        let vm = &self.procs[slot].vm;
        let mut chk = 0usize;
        while chk < len {
            let cur_va = user_va
                .checked_add(chk as u64)
                .ok_or(ProcError::BadUserPointer)?;
            let (_pa, page_off, _writable) =
                vm.translate_user_va(cur_va).ok_or(ProcError::BadUserPointer)?;
            chk += (4096 - page_off).min(len - chk);
        }
        Ok(())
    }

    fn validate_user_writable(&self, slot: usize, user_va: u64, len: usize) -> Result<(), ProcError> {
        if slot >= MAX_PROCS {
            return Err(ProcError::InvalidPid);
        }
        let vm = &self.procs[slot].vm;
        let mut chk = 0usize;
        while chk < len {
            let cur_va = user_va
                .checked_add(chk as u64)
                .ok_or(ProcError::BadUserPointer)?;
            let (_pa, page_off, writable) =
                vm.translate_user_va(cur_va).ok_or(ProcError::BadUserPointer)?;
            if !writable {
                return Err(ProcError::BadUserPointer);
            }
            chk += (4096 - page_off).min(len - chk);
        }
        Ok(())
    }

    /// Write validated writable user memory `[user_va .. user_va + data.len())` across page boundaries.
    pub fn write_user_bytes<S: PageFrameSource>(
        &self,
        slot: usize,
        user_va: u64,
        data: &[u8],
        source: &mut S,
    ) -> Result<(), ProcError> {
        self.validate_user_writable(slot, user_va, data.len())?;
        let vm = &self.procs[slot].vm;
        let mut done = 0usize;
        while done < data.len() {
            let cur_va = user_va
                .checked_add(done as u64)
                .ok_or(ProcError::BadUserPointer)?;
            let (pa, page_off, _) =
                vm.translate_user_va(cur_va).ok_or(ProcError::BadUserPointer)?;
            let chunk = (4096 - page_off).min(data.len() - done);
            source.write_frame_bytes(pa, page_off, &data[done..done + chunk]);
            done += chunk;
        }
        Ok(())
    }

    fn handle_brk<S: PageFrameSource>(&mut self, slot: usize, new_brk: u64, source: &mut S) -> u64 {
        let heap_base = self.procs[slot].vm.heap_base_va();
        let heap_max = self.procs[slot].vm.heap_max_va();
        if new_brk == 0 {
            return self.procs[slot].vm.brk_va;
        }
        if new_brk < heap_base || new_brk > heap_max {
            return (-PROC_ENOMEM) as u64;
        }
        let needed_pages = (new_brk - heap_base).div_ceil(4096) as usize;
        let cur_pages = self.procs[slot].vm.heap_pages_mapped;

        if needed_pages > cur_pages {
            if self.procs[slot]
                .vm
                .ensure_backing()
                .and_then(|b| b.ensure_heap_len(needed_pages))
                .is_err()
            {
                return (-PROC_ENOMEM) as u64;
            }
            let mut created_ext_pt = [false; 2];
            let mut oom = false;
            let mut p = cur_pages;
            while p < needed_pages {
                if p >= PROC_HEAP_PD0_PAGES {
                    let ext_idx = (p - PROC_HEAP_PD0_PAGES) / 512;
                    if ext_idx < 2 && self.procs[slot].vm.pt_heap_ext_pa[ext_idx] == 0 {
                        if let Some(pt_pa) = self.alloc_frame_for_slot(slot, source) {
                            self.procs[slot].vm.pt_heap_ext_pa[ext_idx] = pt_pa;
                            created_ext_pt[ext_idx] = true;
                            source.write_frame_u64_at(
                                self.procs[slot].vm.pd_pa,
                                1 + ext_idx,
                                pt_pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER,
                            );
                        } else {
                            oom = true;
                            break;
                        }
                    }
                }
                if let Some(pa) = self.alloc_frame_for_slot(slot, source) {
                    if let Some(ref mut b) = self.procs[slot].vm.backing
                        && p < b.heap_pages.len()
                    {
                        b.heap_pages[p] = pa;
                    }
                    let pte = pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX;
                    if let Some((pt_frame, pt_idx)) = self.procs[slot].vm.heap_pt_loc(p) {
                        source.write_frame_u64_at(pt_frame, pt_idx, pte);
                    }
                    self.procs[slot].vm.heap_pages_mapped = p + 1;
                } else {
                    oom = true;
                    break;
                }
                p += 1;
            }
            if oom {
                // Roll back every page & ext PT allocated during this failed `PROC_SYS_BRK`!
                let mut r = cur_pages;
                while r < p {
                    let r_pa = self.procs[slot].vm.heap_page_pa(r);
                    if let Some(ref mut b) = self.procs[slot].vm.backing
                        && r < b.heap_pages.len()
                    {
                        b.heap_pages[r] = 0;
                    }
                    if let Some((pt_frame, pt_idx)) = self.procs[slot].vm.heap_pt_loc(r) {
                        source.write_frame_u64_at(pt_frame, pt_idx, 0);
                    }
                    if r_pa != 0 {
                        source.free_zeroed_frame(r_pa);
                    }
                    r += 1;
                }
                for (ext_idx, &created) in created_ext_pt.iter().enumerate() {
                    if created {
                        let pt_pa = self.procs[slot].vm.pt_heap_ext_pa[ext_idx];
                        self.procs[slot].vm.pt_heap_ext_pa[ext_idx] = 0;
                        source.write_frame_u64_at(self.procs[slot].vm.pd_pa, 1 + ext_idx, 0);
                        if pt_pa != 0 {
                            source.free_zeroed_frame(pt_pa);
                        }
                    }
                }
                self.procs[slot].vm.heap_pages_mapped = cur_pages;
                return (-PROC_ENOMEM) as u64;
            }
        } else if needed_pages < cur_pages {
            let mut p = needed_pages;
            while p < cur_pages {
                let old_pa = self.procs[slot].vm.heap_page_pa(p);
                if let Some(ref mut b) = self.procs[slot].vm.backing
                    && p < b.heap_pages.len()
                {
                    b.heap_pages[p] = 0;
                }
                if let Some((pt_frame, pt_idx)) = self.procs[slot].vm.heap_pt_loc(p) {
                    source.write_frame_u64_at(pt_frame, pt_idx, 0);
                }
                if old_pa != 0 {
                    source.free_zeroed_frame(old_pa);
                }
                p += 1;
            }
            self.procs[slot].vm.heap_pages_mapped = needed_pages;
            // Reclaim now-empty extended heap PTs so shrink leaks zero page-table frames.
            if needed_pages <= PROC_HEAP_PD0_PAGES + 512 && self.procs[slot].vm.pt_heap_ext_pa[1] != 0
            {
                let pt_pa = self.procs[slot].vm.pt_heap_ext_pa[1];
                self.procs[slot].vm.pt_heap_ext_pa[1] = 0;
                source.write_frame_u64_at(self.procs[slot].vm.pd_pa, 2, 0);
                source.free_zeroed_frame(pt_pa);
            }
            if needed_pages <= PROC_HEAP_PD0_PAGES && self.procs[slot].vm.pt_heap_ext_pa[0] != 0 {
                let pt_pa = self.procs[slot].vm.pt_heap_ext_pa[0];
                self.procs[slot].vm.pt_heap_ext_pa[0] = 0;
                source.write_frame_u64_at(self.procs[slot].vm.pd_pa, 1, 0);
                source.free_zeroed_frame(pt_pa);
            }
        }
        self.procs[slot].vm.brk_va = new_brk;
        new_brk
    }

    fn handle_mmap<S: PageFrameSource>(
        &mut self,
        slot: usize,
        hint_va: u64,
        len: u64,
        prot: u64,
        flags: u64,
        source: &mut S,
    ) -> u64 {
        let valid_flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
        let valid_prot = PROT_READ | PROT_WRITE | PROT_EXEC;
        if len == 0
            || (flags & !valid_flags) != 0
            || (flags & (MAP_PRIVATE | MAP_ANONYMOUS)) != (MAP_PRIVATE | MAP_ANONYMOUS)
            || (prot & !valid_prot) != 0
            || prot == PROT_NONE
        {
            return (-(Errno::EINVAL as i64)) as u64;
        }
        // Strict hardware W^X enforcement: never allow writable + executable anonymous mappings.
        if (prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) {
            return (-(Errno::EPERM as i64)) as u64;
        }
        let perm = if (prot & PROT_EXEC) != 0 {
            UserPagePerm::ReadExec
        } else if (prot & PROT_WRITE) != 0 {
            UserPagePerm::ReadWrite
        } else {
            UserPagePerm::ReadOnly
        };

        let Some(aligned_len) = len.checked_add(4095).map(|v| v & !4095u64) else {
            return (-PROC_ENOMEM) as u64;
        };
        let num_pages = (aligned_len / 4096) as usize;
        if num_pages == 0 || num_pages > PROC_MAX_MMAP_PAGES {
            return (-PROC_ENOMEM) as u64;
        }

        let mmap_base = self.procs[slot].vm.mmap_base_va();
        let mmap_max = self.procs[slot].vm.mmap_max_va();
        let mut chosen_start: Option<usize> = None;

        if hint_va != 0 {
            if (hint_va & 0xFFF) != 0 || hint_va < mmap_base || hint_va >= mmap_max {
                if (flags & MAP_FIXED) != 0 {
                    return (-(Errno::EINVAL as i64)) as u64;
                }
            } else {
                let start_idx = ((hint_va - mmap_base) / 4096) as usize;
                if start_idx + num_pages <= PROC_MAX_MMAP_PAGES {
                    let mut free_run = true;
                    let mut k = 0usize;
                    while k < num_pages {
                        if self.procs[slot].vm.mmap_page_pa(start_idx + k) != 0 {
                            free_run = false;
                            break;
                        }
                        k += 1;
                    }
                    if free_run {
                        chosen_start = Some(start_idx);
                    } else if (flags & MAP_FIXED) != 0 {
                        return (-PROC_ENOMEM) as u64;
                    }
                } else if (flags & MAP_FIXED) != 0 {
                    return (-PROC_ENOMEM) as u64;
                }
            }
        } else if (flags & MAP_FIXED) != 0 {
            return (-(Errno::EINVAL as i64)) as u64;
        }

        if chosen_start.is_none() {
            let mut run = 0usize;
            let mut idx = 0usize;
            while idx < PROC_MAX_MMAP_PAGES {
                if self.procs[slot].vm.mmap_page_pa(idx) == 0 {
                    run += 1;
                    if run == num_pages {
                        chosen_start = Some(idx + 1 - num_pages);
                        break;
                    }
                } else {
                    run = 0;
                }
                idx += 1;
            }
        }
        let Some(start_page) = chosen_start else {
            return (-PROC_ENOMEM) as u64;
        };
        let end_page = start_page + num_pages;

        if self.procs[slot]
            .vm
            .ensure_backing()
            .and_then(|b| b.ensure_mmap_len(end_page))
            .is_err()
        {
            return (-PROC_ENOMEM) as u64;
        }

        let mut created_pt = [false; 2];
        let mut oom = false;
        let mut mapped = 0usize;
        while mapped < num_pages {
            let m_idx = start_page + mapped;
            let pd_off = m_idx / 512;
            if pd_off < 2 && self.procs[slot].vm.pt_mmap_pa[pd_off] == 0 {
                if let Some(pt_pa) = self.alloc_frame_for_slot(slot, source) {
                    self.procs[slot].vm.pt_mmap_pa[pd_off] = pt_pa;
                    created_pt[pd_off] = true;
                    source.write_frame_u64_at(
                        self.procs[slot].vm.pd_pa,
                        PROC_MMAP_FIRST_PD + pd_off,
                        pt_pa | PTE_PRESENT | PTE_WRITABLE | PTE_USER,
                    );
                } else {
                    oom = true;
                    break;
                }
            }
            if let Some(pa) = self.alloc_frame_for_slot(slot, source) {
                if let Some(ref mut b) = self.procs[slot].vm.backing
                    && m_idx < b.mmap_pages.len()
                {
                    b.mmap_pages[m_idx] = (pa, perm);
                }
                if let Some((pt_frame, pt_idx)) = self.procs[slot].vm.mmap_pt_loc(m_idx) {
                    source.write_frame_u64_at(pt_frame, pt_idx, pa | perm.pte_flags());
                }
                self.procs[slot].vm.mmap_pages_mapped += 1;
            } else {
                oom = true;
                break;
            }
            mapped += 1;
        }

        if oom {
            let mut r = 0usize;
            while r < mapped {
                let m_idx = start_page + r;
                let pa = self.procs[slot].vm.mmap_page_pa(m_idx);
                if let Some(ref mut b) = self.procs[slot].vm.backing
                    && m_idx < b.mmap_pages.len()
                {
                    b.mmap_pages[m_idx] = (0, UserPagePerm::Unmapped);
                }
                if let Some((pt_frame, pt_idx)) = self.procs[slot].vm.mmap_pt_loc(m_idx) {
                    source.write_frame_u64_at(pt_frame, pt_idx, 0);
                }
                if pa != 0 {
                    source.free_zeroed_frame(pa);
                    self.procs[slot].vm.mmap_pages_mapped =
                        self.procs[slot].vm.mmap_pages_mapped.saturating_sub(1);
                }
                r += 1;
            }
            for (pd_off, &created) in created_pt.iter().enumerate() {
                if created {
                    let pt_pa = self.procs[slot].vm.pt_mmap_pa[pd_off];
                    self.procs[slot].vm.pt_mmap_pa[pd_off] = 0;
                    source.write_frame_u64_at(
                        self.procs[slot].vm.pd_pa,
                        PROC_MMAP_FIRST_PD + pd_off,
                        0,
                    );
                    if pt_pa != 0 {
                        source.free_zeroed_frame(pt_pa);
                    }
                }
            }
            return (-PROC_ENOMEM) as u64;
        }

        mmap_base + (start_page as u64) * 4096
    }

    fn handle_munmap<S: PageFrameSource>(
        &mut self,
        slot: usize,
        va: u64,
        len: u64,
        source: &mut S,
    ) -> u64 {
        if len == 0 || (va & 0xFFF) != 0 {
            return (-(Errno::EINVAL as i64)) as u64;
        }
        let Some(aligned_len) = len.checked_add(4095).map(|v| v & !4095u64) else {
            return (-(Errno::EINVAL as i64)) as u64;
        };
        let mmap_base = self.procs[slot].vm.mmap_base_va();
        let mmap_max = self.procs[slot].vm.mmap_max_va();
        let Some(end_va) = va.checked_add(aligned_len) else {
            return (-(Errno::EINVAL as i64)) as u64;
        };
        if va < mmap_base || end_va > mmap_max {
            // Strictly forbid unmapping ELF, heap, stack, IPC, or KPTI pages!
            return (-(Errno::EINVAL as i64)) as u64;
        }
        let start_page = ((va - mmap_base) / 4096) as usize;
        let end_page = ((end_va - mmap_base) / 4096) as usize;

        let mut m_idx = start_page;
        while m_idx < end_page {
            let pa = self.procs[slot].vm.mmap_page_pa(m_idx);
            if pa != 0 {
                if let Some(ref mut b) = self.procs[slot].vm.backing
                    && m_idx < b.mmap_pages.len()
                {
                    b.mmap_pages[m_idx] = (0, UserPagePerm::Unmapped);
                }
                if let Some((pt_frame, pt_idx)) = self.procs[slot].vm.mmap_pt_loc(m_idx) {
                    source.write_frame_u64_at(pt_frame, pt_idx, 0);
                }
                source.free_zeroed_frame(pa);
                self.procs[slot].vm.mmap_pages_mapped =
                    self.procs[slot].vm.mmap_pages_mapped.saturating_sub(1);
            }
            m_idx += 1;
        }

        // Reclaim any completely empty `pt_mmap_pa[0..2]` page-table frame.
        for pd_off in 0..2 {
            if self.procs[slot].vm.pt_mmap_pa[pd_off] != 0 {
                let base_i = pd_off * 512;
                let mut any = false;
                let mut j = 0usize;
                while j < 512 {
                    if self.procs[slot].vm.mmap_page_pa(base_i + j) != 0 {
                        any = true;
                        break;
                    }
                    j += 1;
                }
                if !any {
                    let pt_pa = self.procs[slot].vm.pt_mmap_pa[pd_off];
                    self.procs[slot].vm.pt_mmap_pa[pd_off] = 0;
                    source.write_frame_u64_at(
                        self.procs[slot].vm.pd_pa,
                        PROC_MMAP_FIRST_PD + pd_off,
                        0,
                    );
                    source.free_zeroed_frame(pt_pa);
                }
            }
        }
        0
    }

    fn handle_pipe<S: PageFrameSource>(
        &mut self,
        slot: usize,
        fds_out_va: u64,
        source: &mut S,
    ) -> u64 {
        if self.validate_user_writable(slot, fds_out_va, 8).is_err() {
            return (-(Errno::EFAULT as i64)) as u64;
        }
        // Find two free FD slots in `slot`.
        let mut rd_fd: Option<usize> = None;
        let mut wr_fd: Option<usize> = None;
        let mut fd = 0usize;
        while fd < MAX_PROC_FDS {
            if self.procs[slot].fd_table[fd] == FdEntry::Closed {
                if rd_fd.is_none() {
                    rd_fd = Some(fd);
                } else {
                    wr_fd = Some(fd);
                    break;
                }
            }
            fd += 1;
        }
        let (Some(rfd), Some(wfd)) = (rd_fd, wr_fd) else {
            return (-PROC_EMFILE) as u64;
        };
        let mut pipe_slot: Option<usize> = None;
        let mut p = 0usize;
        while p < MAX_PIPES {
            if !self.pipes[p].in_use {
                pipe_slot = Some(p);
                break;
            }
            p += 1;
        }
        let Some(pidx) = pipe_slot else {
            return (-PROC_EMFILE) as u64;
        };
        if let Err(err) = self.pipes[pidx].alloc() {
            return (-err) as u64;
        }
        let mut out_bytes = [0u8; 8];
        out_bytes[0..4].copy_from_slice(&(rfd as i32).to_le_bytes());
        out_bytes[4..8].copy_from_slice(&(wfd as i32).to_le_bytes());
        if self.write_user_bytes(slot, fds_out_va, &out_bytes, source).is_err() {
            self.pipes[pidx].scrub_and_release();
            return (-(Errno::EFAULT as i64)) as u64;
        }
        self.procs[slot].fd_table[rfd] = FdEntry::PipeRead(pidx as u16);
        self.procs[slot].fd_table[wfd] = FdEntry::PipeWrite(pidx as u16);
        0
    }

    fn handle_dup2(&mut self, slot: usize, old_fd_u64: u64, new_fd_u64: u64) -> u64 {
        let Ok(old_fd) = usize::try_from(old_fd_u64) else {
            return (-(Errno::EBADF as i64)) as u64;
        };
        let Ok(new_fd) = usize::try_from(new_fd_u64) else {
            return (-(Errno::EBADF as i64)) as u64;
        };
        if old_fd >= MAX_PROC_FDS || new_fd >= MAX_PROC_FDS {
            return (-(Errno::EBADF as i64)) as u64;
        }
        let src_entry = self.procs[slot].fd_table[old_fd];
        if src_entry == FdEntry::Closed {
            return (-(Errno::EBADF as i64)) as u64;
        }
        if old_fd == new_fd {
            return new_fd as u64;
        }
        // Increment pipe refcount BEFORE closing `new_fd` so `dup2` onto the sole other copy
        // of the same pipe never drops refcount to 0 prematurely!
        match src_entry {
            FdEntry::PipeRead(pidx) => {
                let idx = pidx as usize;
                if idx >= MAX_PIPES || !self.pipes[idx].in_use {
                    return (-(Errno::EBADF as i64)) as u64;
                }
                let Some(nr) = self.pipes[idx].readers.checked_add(1) else {
                    return (-PROC_EMFILE) as u64;
                };
                self.pipes[idx].readers = nr;
            }
            FdEntry::PipeWrite(pidx) => {
                let idx = pidx as usize;
                if idx >= MAX_PIPES || !self.pipes[idx].in_use {
                    return (-(Errno::EBADF as i64)) as u64;
                }
                let Some(nw) = self.pipes[idx].writers.checked_add(1) else {
                    return (-PROC_EMFILE) as u64;
                };
                self.pipes[idx].writers = nw;
            }
            FdEntry::Stdin | FdEntry::Stdout | FdEntry::Closed => {}
        }
        if self.procs[slot].fd_table[new_fd] != FdEntry::Closed {
            let _ = self.close_fd_inner(slot, new_fd);
        }
        self.procs[slot].fd_table[new_fd] = src_entry;
        new_fd as u64
    }

    // Private syscall handler forwarding ABI arguments plus caller slot, PID, cap mask, and frame source.
    #[allow(clippy::too_many_arguments)]
    fn handle_spawn<S: PageFrameSource>(
        &mut self,
        slot: usize,
        pid: u32,
        cap_mask: u64,
        elf_ptr: u64,
        elf_len_u64: u64,
        child_cap_mask: u64,
        flags: u64,
        source: &mut S,
    ) -> u64 {
        if (cap_mask & SVC_CAP_EXEC) == 0 {
            return (-(Errno::EPERM as i64)) as u64;
        }
        // Strict monotonic capability attenuation: child may NEVER receive bits caller lacks!
        if (child_cap_mask & !cap_mask) != 0 {
            return (-(Errno::EPERM as i64)) as u64;
        }
        if (flags & !SPAWN_INHERIT_FDS) != 0 {
            return (-(Errno::EINVAL as i64)) as u64;
        }
        if elf_len_u64 == 0 {
            return (-(Errno::EINVAL as i64)) as u64;
        }
        if elf_len_u64 > PROC_MAX_SPAWN_ELF_BYTES as u64 {
            return (-PROC_E2BIG) as u64;
        }
        let elf_len = elf_len_u64 as usize;
        // Validate every mapped user page BEFORE reserving up to 4 MiB of kernel heap.
        if self.validate_user_readable(slot, elf_ptr, elf_len).is_err() {
            return (-(Errno::EFAULT as i64)) as u64;
        }
        let mut elf_buf = Vec::new();
        if elf_buf.try_reserve_exact(elf_len).is_err() {
            return (-PROC_ENOMEM) as u64;
        }
        elf_buf.resize_with(elf_len, || 0u8);
        if self.read_user_bytes(slot, elf_ptr, &mut elf_buf, source).is_err() {
            return (-(Errno::EFAULT as i64)) as u64;
        }
        let child_seed = self.procs[slot]
            .variant_seed
            .wrapping_add(0x9E37_79B9_7F4A_7C15)
            ^ (self.total_spawned.wrapping_add(1));
        let inherit = if (flags & SPAWN_INHERIT_FDS) != 0 {
            Some(slot)
        } else {
            None
        };
        match self.spawn_elf64_with_parent(
            &elf_buf,
            child_cap_mask,
            child_seed,
            None,
            pid,
            inherit,
            source,
        ) {
            Ok((child_pid, child_slot)) => {
                // Inherit caller's CPU affinity mask so pinned tests stay deterministic.
                self.procs[child_slot].cpu_affinity_mask = self.procs[slot].cpu_affinity_mask;
                child_pid as u64
            }
            Err(ProcError::OutOfPhysicalMemory | ProcError::ProcessTableFull) => {
                (-PROC_ENOMEM) as u64
            }
            Err(ProcError::SegmentOutOfBounds) => (-PROC_E2BIG) as u64,
            Err(ProcError::CapabilityDenied) => (-(Errno::EPERM as i64)) as u64,
            Err(_) => (-(Errno::EINVAL as i64)) as u64,
        }
    }

    // Private syscall handler forwarding ABI arguments plus caller slot, PID, trap frame, and frame source.
    #[allow(clippy::too_many_arguments)]
    fn handle_waitpid<S: PageFrameSource>(
        &mut self,
        slot: usize,
        caller_pid: u32,
        mut tf: UserTrapFrame,
        target_arg: u64,
        status_out_va: u64,
        flags: u64,
        source: &mut S,
    ) -> SyscallStepOutcome {
        if (flags & !WNOHANG) != 0 {
            tf.rax = (-(Errno::EINVAL as i64)) as u64;
            self.procs[slot].trap_frame = tf;
            return SyscallStepOutcome::Continue;
        }
        let target_i64 = target_arg as i64;
        if target_i64 < -1 {
            tf.rax = (-(Errno::EINVAL as i64)) as u64;
            self.procs[slot].trap_frame = tf;
            return SyscallStepOutcome::Continue;
        }
        if status_out_va != 0 && self.validate_user_writable(slot, status_out_va, 4).is_err() {
            tf.rax = (-(Errno::EFAULT as i64)) as u64;
            self.procs[slot].trap_frame = tf;
            return SyscallStepOutcome::Continue;
        }
        let want_pid: Option<u32> = if target_i64 <= 0 {
            None
        } else {
            match u32::try_from(target_i64) {
                Ok(wp) => Some(wp),
                Err(_) => {
                    tf.rax = (-PROC_ECHILD) as u64;
                    self.procs[slot].trap_frame = tf;
                    return SyscallStepOutcome::Continue;
                }
            }
        };

        let mut found_matching = false;
        let mut reapable: Option<usize> = None;
        let mut i = 0usize;
        while i < MAX_PROCS {
            if self.procs[i].state != ProcState::Unused && self.procs[i].parent_pid == caller_pid {
                let matches_pid = match want_pid {
                    Some(wp) => self.procs[i].pid == wp,
                    None => true,
                };
                if matches_pid {
                    found_matching = true;
                    if matches!(self.procs[i].state, ProcState::Exited | ProcState::Faulted) {
                        reapable = Some(i);
                        break;
                    }
                }
            }
            i += 1;
        }

        if let Some(cslot) = reapable {
            let child_pid = self.procs[cslot].pid;
            let status: i32 = match self.procs[cslot].state {
                ProcState::Exited => (self.procs[cslot].exit_code & 0xFF) << 8,
                ProcState::Faulted => ((self.procs[cslot].last_fault.vector as i32) & 0x7F).max(1),
                _ => 0,
            };
            if status_out_va != 0
                && self
                    .write_user_bytes(slot, status_out_va, &status.to_le_bytes(), source)
                    .is_err()
            {
                tf.rax = (-(Errno::EFAULT as i64)) as u64;
                self.procs[slot].trap_frame = tf;
                return SyscallStepOutcome::Continue;
            }
            self.free_reaped_slot(cslot);
            tf.rax = child_pid as u64;
            self.procs[slot].trap_frame = tf;
            return SyscallStepOutcome::Continue;
        }

        if !found_matching {
            tf.rax = (-PROC_ECHILD) as u64;
            self.procs[slot].trap_frame = tf;
            return SyscallStepOutcome::Continue;
        }

        if (flags & WNOHANG) != 0 {
            tf.rax = 0;
            self.procs[slot].trap_frame = tf;
            return SyscallStepOutcome::Continue;
        }

        // Blocking wait while matching child is still alive: if the 2 bytes before `tf.rip` are
        // hardware `SYSCALL` (`0F 05`) or `int 0x80` (`CD 80`), rewind `tf.rip -= 2` and yield so
        // the process cleanly retries `waitpid` on its next quantum until the child terminates!
        let mut insn = [0u8; 2];
        if tf.rip >= 2
            && self.read_user_bytes(slot, tf.rip - 2, &mut insn, source).is_ok()
            && (insn == [0x0F, 0x05] || insn == [0xCD, 0x80])
        {
            tf.rip -= 2;
            tf.rax = PROC_SYS_WAITPID;
        } else {
            tf.rax = (-(Errno::EAGAIN as i64)) as u64;
        }
        self.procs[slot].trap_frame = tf;
        self.procs[slot].preemptions = self.procs[slot].preemptions.wrapping_add(1);
        self.procs[slot].state = ProcState::Ready;
        SyscallStepOutcome::Yielded
    }

    /// Dispatch a Ring-3 syscall (`int 0x80` or `SYSCALL` `0F 05`) for `slot` with stateless
    /// explicit-capability checking (zero reads/writes to shared `RUNTIME_CAP_TABLE`),
    /// FD-backed `SYS_READ`/`SYS_WRITE`/`SYS_CLOSE`, `PROC_SYS_BRK` multi-PD demand paging,
    /// `PROC_SYS_SPAWN`/`WAITPID`, `PROC_SYS_PIPE`/`DUP2`, `W^X` `PROC_SYS_MMAP`/`MUNMAP`,
    /// `PROC_SYS_CAP_DROP`/`GET`, and `PROC_SYS_IPC_SEND`/`RECV`.
    pub fn handle_syscall<S: PageFrameSource>(
        &mut self,
        slot: usize,
        mut tf: UserTrapFrame,
        cpu_id: u8,
        monotonic_ns: u64,
        source: &mut S,
    ) -> SyscallStepOutcome {
        if slot >= MAX_PROCS || self.procs[slot].state == ProcState::Unused {
            return SyscallStepOutcome::Continue;
        }
        let nr = tf.rax;
        let a0 = tf.rdi;
        let a1 = tf.rsi;
        let a2 = tf.rdx;
        let a3 = tf.r10;
        let a4 = tf.r8;
        let a5 = tf.r9;
        tf.rflags = sanitize_user_rflags(tf.rflags);

        self.procs[slot].syscalls = self.procs[slot].syscalls.wrapping_add(1);
        let pid = self.procs[slot].pid;
        let cap_mask = self.procs[slot].cap_mask;

        // 1. Standard Cuttle contract syscalls (`0..SYS_MAX`), gated via stateless `ExplicitCapTable`
        //    (`dispatch_syscall_with_explicit_cap`) — ZERO reads or writes to `RUNTIME_CAP_TABLE`!
        if nr < SYS_MAX {
            return self.handle_std_syscall(
                slot,
                nr,
                a0,
                a1,
                a2,
                a3,
                a4,
                a5,
                tf,
                pid,
                cap_mask,
                monotonic_ns,
                source,
            );
        }

        // 2. Process-runtime extended syscalls (`64..=77`).
        match nr {
            PROC_SYS_BRK => {
                tf.rax = self.handle_brk(slot, a0, source);
            }
            PROC_SYS_IPC_SEND => {
                if (cap_mask & SVC_CAP_IPC) == 0 {
                    tf.rax = (-(Errno::EPERM as i64)) as u64;
                } else {
                    let dst_pid = a0 as u32;
                    let tag = a1 as u32;
                    let ptr_va = a2;
                    let len = a3 as usize;
                    if len > PROC_IPC_MSG_MAX {
                        tf.rax = (-(Errno::EINVAL as i64)) as u64;
                    } else if let Some(dst_slot) = self.slot_by_pid(dst_pid) {
                        if self.procs[dst_slot].inbox_len >= PROC_IPC_INBOX_CAP {
                            tf.rax = (-11i64) as u64; // -EAGAIN
                        } else {
                            let mut payload = [0u8; PROC_IPC_MSG_MAX];
                            if self
                                .read_user_bytes(slot, ptr_va, &mut payload[..len], source)
                                .is_ok()
                            {
                                let q_idx = self.procs[dst_slot].inbox_len;
                                self.procs[dst_slot].inbox[q_idx] = ProcIpcMsg {
                                    sender_pid: pid,
                                    tag,
                                    len,
                                    data: payload,
                                };
                                self.procs[dst_slot].inbox_len += 1;
                                tf.rax = len as u64;
                            } else {
                                tf.rax = (-14i64) as u64; // -EFAULT
                            }
                        }
                    } else {
                        tf.rax = (-(Errno::ENOENT as i64)) as u64;
                    }
                }
            }
            PROC_SYS_IPC_RECV => {
                if (cap_mask & SVC_CAP_IPC) == 0 {
                    tf.rax = (-(Errno::EPERM as i64)) as u64;
                } else if self.procs[slot].inbox_len == 0 {
                    tf.rax = (-11i64) as u64; // -EAGAIN
                } else {
                    let ptr_va = a0;
                    let max_len = a1 as usize;
                    let tag_out_va = a2;
                    let msg = self.procs[slot].inbox[0];
                    if max_len < msg.len {
                        tf.rax = (-90i64) as u64; // -EMSGSIZE (leave inbox[0] intact!)
                    } else {
                        // Validate BOTH `ptr_va` and `tag_out_va` writable BEFORE writing either!
                        let body_valid = self.validate_user_writable(slot, ptr_va, msg.len).is_ok();
                        let tag_valid = if tag_out_va == 0 {
                            true
                        } else {
                            self.validate_user_writable(slot, tag_out_va, 8).is_ok()
                        };
                        if body_valid && tag_valid {
                            let body_ok = self
                                .write_user_bytes(slot, ptr_va, &msg.data[..msg.len], source)
                                .is_ok();
                            let tag_meta =
                                ((msg.sender_pid as u64) << 32) | (msg.tag as u64);
                            let tag_ok = if tag_out_va == 0 {
                                true
                            } else {
                                self.write_user_bytes(
                                    slot,
                                    tag_out_va,
                                    &tag_meta.to_le_bytes(),
                                    source,
                                )
                                .is_ok()
                            };
                            if body_ok && tag_ok {
                                let rem = self.procs[slot].inbox_len - 1;
                                let mut m = 0usize;
                                while m < rem {
                                    self.procs[slot].inbox[m] = self.procs[slot].inbox[m + 1];
                                    m += 1;
                                }
                                self.procs[slot].inbox[rem] = ProcIpcMsg::empty();
                                self.procs[slot].inbox_len = rem;
                                tf.rax = msg.len as u64;
                            } else {
                                tf.rax = (-14i64) as u64; // -EFAULT
                            }
                        } else {
                            tf.rax = (-14i64) as u64; // -EFAULT
                        }
                    }
                }
            }
            PROC_SYS_GETCPU => {
                tf.rax = cpu_id as u64;
            }
            PROC_SYS_SET_FS_BASE => {
                if is_canonical_user_tls_base(a0) {
                    self.procs[slot].user_fs_base = a0;
                    tf.rax = 0;
                } else {
                    tf.rax = (-(Errno::EINVAL as i64)) as u64;
                }
            }
            PROC_SYS_SET_GS_BASE => {
                if is_canonical_user_tls_base(a0) {
                    self.procs[slot].user_gs_base = a0;
                    tf.rax = 0;
                } else {
                    tf.rax = (-(Errno::EINVAL as i64)) as u64;
                }
            }
            PROC_SYS_SPAWN => {
                tf.rax = self.handle_spawn(slot, pid, cap_mask, a0, a1, a2, a3, source);
            }
            PROC_SYS_WAITPID => {
                return self.handle_waitpid(slot, pid, tf, a0, a1, a2, source);
            }
            PROC_SYS_PIPE => {
                tf.rax = self.handle_pipe(slot, a0, source);
            }
            PROC_SYS_MMAP => {
                tf.rax = self.handle_mmap(slot, a0, a1, a2, a3, source);
            }
            PROC_SYS_MUNMAP => {
                tf.rax = self.handle_munmap(slot, a0, a1, source);
            }
            PROC_SYS_CAP_DROP => {
                // Fail closed if caller attempts to add any bit it does not currently hold.
                if (a0 & !self.procs[slot].cap_mask) != 0 {
                    tf.rax = (-(Errno::EPERM as i64)) as u64;
                } else {
                    self.procs[slot].cap_mask = a0;
                    tf.rax = 0;
                }
            }
            PROC_SYS_CAP_GET => {
                tf.rax = self.procs[slot].cap_mask;
            }
            PROC_SYS_DUP2 => {
                tf.rax = self.handle_dup2(slot, a0, a1);
            }
            _ => {
                tf.rax = (-(Errno::ENOSYS as i64)) as u64;
            }
        }
        self.procs[slot].trap_frame = tf;
        SyscallStepOutcome::Continue
    }

    // Private syscall dispatcher forwarding 6 architectural ABI registers plus slot, trap frame,
    // PID, explicit capability mask, monotonic clock, and physical frame allocator.
    #[allow(clippy::too_many_arguments)]
    fn handle_std_syscall<S: PageFrameSource>(
        &mut self,
        slot: usize,
        nr: u64,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        a4: u64,
        a5: u64,
        mut tf: UserTrapFrame,
        pid: u32,
        cap_mask: u64,
        monotonic_ns: u64,
        source: &mut S,
    ) -> SyscallStepOutcome {
        if nr == SYS_EXIT {
            let code = a0 as i32;
            let ipc_pa = self.procs[slot].vm.ipc_page_pa;
            if ipc_pa != 0 {
                let mut ipc_snap = [0u8; 16];
                source.read_frame_bytes(ipc_pa, 0x268, &mut ipc_snap);
                self.procs[slot].last_ipc_fnv = u64::from_le_bytes([
                    ipc_snap[0],
                    ipc_snap[1],
                    ipc_snap[2],
                    ipc_snap[3],
                    ipc_snap[4],
                    ipc_snap[5],
                    ipc_snap[6],
                    ipc_snap[7],
                ]);
                self.procs[slot].last_ipc_status =
                    u32::from_le_bytes([ipc_snap[8], ipc_snap[9], ipc_snap[10], ipc_snap[11]]);
            }
            self.close_all_fds(slot);
            self.orphan_children_of(pid);
            self.procs[slot].vm.release_all_frames(source);
            self.procs[slot].exit_code = code;
            self.procs[slot].state = ProcState::Exited;
            self.total_exited = self.total_exited.wrapping_add(1);
            return SyscallStepOutcome::Exited(code);
        }
        if nr == SYS_GETPID {
            tf.rax = pid as u64;
            self.procs[slot].trap_frame = tf;
            return SyscallStepOutcome::Continue;
        }
        if nr == crate::syscall::SYS_GETTIME_NS {
            tf.rax = monotonic_ns;
            self.procs[slot].trap_frame = tf;
            return SyscallStepOutcome::Continue;
        }
        if nr == SYS_YIELD || nr == SYS_SLEEP_MS {
            tf.rax = 0;
            self.procs[slot].trap_frame = tf;
            self.procs[slot].preemptions = self.procs[slot].preemptions.wrapping_add(1);
            self.procs[slot].state = ProcState::Ready;
            return SyscallStepOutcome::Yielded;
        }
        if nr == SYS_CLOSE {
            match crate::syscall::check_explicit_cap(SYS_CLOSE, cap_mask) {
                Ok(proof) => {
                    proof.consume();
                    crate::syscall::SYSCALL_COUNT
                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    let res = usize::try_from(a0)
                        .map_err(|_| Errno::EBADF as i64)
                        .and_then(|fd| self.close_fd_inner(slot, fd));
                    tf.rax = match res {
                        Ok(()) => 0,
                        Err(e) => (-e) as u64,
                    };
                }
                Err(e) => tf.rax = (-(e as i64)) as u64,
            }
            self.procs[slot].trap_frame = tf;
            return SyscallStepOutcome::Continue;
        }
        if nr == SYS_WRITE {
            match crate::syscall::check_explicit_cap(SYS_WRITE, cap_mask) {
                Ok(proof) => {
                    proof.consume();
                    crate::syscall::SYSCALL_COUNT
                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    crate::syscall::SYS_WRITE_COUNT
                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    let fd_opt = usize::try_from(a0).ok().filter(|&f| f < MAX_PROC_FDS);
                    match fd_opt.map(|f| self.procs[slot].fd_table[f]) {
                        Some(FdEntry::Stdout) => {
                            if a2 <= 4096 {
                                let req_len = a2 as usize;
                                let mut first_chunk = [0u8; PROC_STDOUT_CAP];
                                let mut ptr_ok = true;
                                let mut off = 0usize;
                                let mut chk = [0u8; PROC_STDOUT_CAP];
                                while off < req_len {
                                    let step = (req_len - off).min(PROC_STDOUT_CAP);
                                    let Some(va) = a1.checked_add(off as u64) else {
                                        ptr_ok = false;
                                        break;
                                    };
                                    if self
                                        .read_user_bytes(slot, va, &mut chk[..step], source)
                                        .is_err()
                                    {
                                        ptr_ok = false;
                                        break;
                                    }
                                    if off == 0 {
                                        first_chunk[..step].copy_from_slice(&chk[..step]);
                                    }
                                    off += step;
                                }
                                if !ptr_ok {
                                    tf.rax = (-14i64) as u64; // -EFAULT
                                } else if req_len == 0 {
                                    tf.rax = 0;
                                } else {
                                    let avail = PROC_STDOUT_CAP
                                        .saturating_sub(self.procs[slot].stdout_len);
                                    if avail == 0 {
                                        tf.rax = (-28i64) as u64; // -ENOSPC (never silently discard!)
                                    } else {
                                        let copy_n = req_len.min(avail);
                                        let cur = self.procs[slot].stdout_len;
                                        self.procs[slot].stdout_buf[cur..cur + copy_n]
                                            .copy_from_slice(&first_chunk[..copy_n]);
                                        self.procs[slot].stdout_len += copy_n;
                                        tf.rax = copy_n as u64;
                                    }
                                }
                            } else {
                                tf.rax = (-(Errno::EINVAL as i64)) as u64;
                            }
                        }
                        Some(FdEntry::PipeWrite(pidx)) => {
                            let idx = pidx as usize;
                            if a2 > PIPE_BUF_BYTES as u64 {
                                tf.rax = (-(Errno::EINVAL as i64)) as u64;
                            } else if idx >= MAX_PIPES || !self.pipes[idx].in_use {
                                tf.rax = (-(Errno::EBADF as i64)) as u64;
                            } else {
                                let req_len = a2 as usize;
                                // Validate full user read range first without allocating a 4 KiB stack array.
                                let mut tmp = Vec::new();
                                if tmp.try_reserve_exact(req_len).is_err() {
                                    tf.rax = (-PROC_ENOMEM) as u64;
                                } else {
                                    tmp.resize(req_len, 0u8);
                                    if self.read_user_bytes(slot, a1, &mut tmp, source).is_err() {
                                        tf.rax = (-(Errno::EFAULT as i64)) as u64;
                                    } else {
                                        match self.pipes[idx].write_bytes(&tmp) {
                                            Ok(n) => tf.rax = n as u64,
                                            Err(e) => tf.rax = (-e) as u64,
                                        }
                                    }
                                }
                            }
                        }
                        _ => {
                            tf.rax = (-(Errno::EBADF as i64)) as u64;
                        }
                    }
                }
                Err(e) => {
                    tf.rax = (-(e as i64)) as u64;
                }
            }
            self.procs[slot].trap_frame = tf;
            return SyscallStepOutcome::Continue;
        }
        if nr == SYS_READ {
            match crate::syscall::check_explicit_cap(SYS_READ, cap_mask) {
                Ok(proof) => {
                    proof.consume();
                    crate::syscall::SYSCALL_COUNT
                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    let fd_opt = usize::try_from(a0).ok().filter(|&f| f < MAX_PROC_FDS);
                    match fd_opt.map(|f| self.procs[slot].fd_table[f]) {
                        Some(FdEntry::Stdin) => {
                            if self.procs[slot].inbox_len > 0 {
                                let msg = self.procs[slot].inbox[0];
                                if (a2 as usize) < msg.len {
                                    tf.rax = (-90i64) as u64; // -EMSGSIZE (never silently truncate!)
                                } else if self
                                    .write_user_bytes(slot, a1, &msg.data[..msg.len], source)
                                    .is_ok()
                                {
                                    let rem = self.procs[slot].inbox_len - 1;
                                    let mut m = 0usize;
                                    while m < rem {
                                        self.procs[slot].inbox[m] = self.procs[slot].inbox[m + 1];
                                        m += 1;
                                    }
                                    self.procs[slot].inbox[rem] = ProcIpcMsg::empty();
                                    self.procs[slot].inbox_len = rem;
                                    tf.rax = msg.len as u64;
                                } else {
                                    tf.rax = (-14i64) as u64; // -EFAULT
                                }
                            } else {
                                tf.rax = 0;
                            }
                        }
                        Some(FdEntry::PipeRead(pidx)) => {
                            let idx = pidx as usize;
                            if idx >= MAX_PIPES || !self.pipes[idx].in_use {
                                tf.rax = (-(Errno::EBADF as i64)) as u64;
                            } else {
                                let req_len = (a2 as usize).min(PIPE_BUF_BYTES);
                                let mut tmp = Vec::new();
                                if tmp.try_reserve_exact(req_len).is_err() {
                                    tf.rax = (-PROC_ENOMEM) as u64;
                                } else {
                                    tmp.resize(req_len, 0u8);
                                    match self.pipes[idx].peek_bytes(&mut tmp) {
                                        Ok(0) => tf.rax = 0, // EOF or 0-byte read
                                        Ok(n) => {
                                            if self
                                                .write_user_bytes(slot, a1, &tmp[..n], source)
                                                .is_ok()
                                            {
                                                self.pipes[idx].consume(n);
                                                tf.rax = n as u64;
                                            } else {
                                                // Leave pipe bytes unconsumed on `-EFAULT`!
                                                tf.rax = (-(Errno::EFAULT as i64)) as u64;
                                            }
                                        }
                                        Err(e) => tf.rax = (-e) as u64,
                                    }
                                }
                            }
                        }
                        _ => {
                            tf.rax = (-(Errno::EBADF as i64)) as u64;
                        }
                    }
                }
                Err(e) => {
                    tf.rax = (-(e as i64)) as u64;
                }
            }
            self.procs[slot].trap_frame = tf;
            return SyscallStepOutcome::Continue;
        }

        match dispatch_syscall_with_explicit_cap(cap_mask, nr, a0, a1, a2, a3, a4, a5) {
            Ok(v) => tf.rax = v,
            Err(e) => tf.rax = (-(e as i64)) as u64,
        }
        self.procs[slot].trap_frame = tf;
        SyscallStepOutcome::Continue
    }
}

/// Built-in Ring-3 x86-64 ELF64 multi-segment program templates (`ET_DYN` with `.text` `RX`,
/// `.rodata` `RO+NX`, and `.data`/`.bss` `RW+NX`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ElfProgramKind {
    /// CPU-bound checksum + `PROC_SYS_BRK` heap + `SYSCALL`/`int 0x80` worker running `iterations` loops
    /// without yielding (exercises hardware `0x50` timer preemption and multi-core SMP execution!).
    CpuBoundWorker {
        /// Loop iterations executed in Ring-3 before `SYS_EXIT`.
        iterations: u32,
    },
    /// IPC ping-pong sender/receiver exchanging messages with `peer_pid` via `PROC_SYS_IPC_SEND`/`RECV`.
    IpcPeer {
        /// Target peer PID (`0` = wait to receive first, then reply to sender!).
        target_pid: u32,
    },
    /// Real multi-segment Ring-3 service worker (`svc-http`, `svc-sql`, `svc-sh`) validating its
    /// `PT[103]` IPC mailbox request against `.rodata` rules, updating `.bss` counters, and signing FNV-1a.
    ServiceSanitizer(ServiceId),
    /// Deliberate Ring-3 `ud2` (`#UD`, vector `6`) fault test.
    FaultUd2,
    /// Deliberate Ring-3 higher-half kernel address read (`0xFFFF_8000_0000_0000`, `#PF` KPTI test).
    FaultKernelRead,
    /// Deliberate Ring-3 bottom stack guard page touch (`#PF` stack-overflow guard test).
    FaultStackGuard,
    /// Deliberate Ring-3 privileged `cli` (`0xFA`, `#GP` vector `13` test).
    FaultPrivCli,
    /// Hostile `RFLAGS.NT = 1` + `0F 05` `SYSCALL` (`SYS_YIELD`) + per-process `XMM0` & `FS_BASE`
    /// isolation test (`SYS_EXIT(55)` on exact match, `SYS_EXIT(91)` on any cross-process leak or `NT` leak).
    HostileSyscallNtAndSimd {
        /// Unique 64-bit canary loaded into `XMM0` and `[fs:0]` (`.data` TLS slot) before yielding.
        token: u64,
    },
    /// Ring-3 child worker spawned by [`ElfProgramKind::EnterpriseParentSuite`]: reads `"CTTL"`
    /// from inherited pipe `fd 0`, writes `"OK64"` to inherited pipe `fd 1`, verifies
    /// `PROC_SYS_CAP_GET == 0`, and exits with code `37`.
    EnterpriseChildWorker,
    /// Ring-3 enterprise syscall integration test exercising `PROC_SYS_MMAP` (`W^X` refusal + RW
    /// map/read/write + `PROC_SYS_MUNMAP`), `PROC_SYS_PIPE` + `PROC_SYS_DUP2` + `PROC_SYS_SPAWN`
    /// (with attenuated caps and `SPAWN_INHERIT_FDS`), blocking `PROC_SYS_WAITPID`, pipe EOF after
    /// child exit, `PROC_SYS_CAP_DROP`/`GET` + escalation refusal, exiting with code `88`.
    EnterpriseParentSuite,
}

/// Synthesize a valid 64-bit x86-64 multi-segment `ET_DYN` ELF64 image (`<= 2048` file bytes,
/// mapping 3 `PT_LOAD` segments across `vaddr 0x1000`, `0x2000`, and `0x3000` with `.bss` expansion)
/// diversified deterministically by `variant_seed`.
pub fn build_elf64_program(
    kind: ElfProgramKind,
    variant_seed: u64,
    out: &mut [u8; 2048],
) -> usize {
    init_elf64_three_segment_skeleton(variant_seed, out);
    let text = &mut out[0x200..0x500];
    let mut c = emit_seed_nop_sled(variant_seed, text);

    match kind {
        ElfProgramKind::CpuBoundWorker { iterations } => {
            // 1. Query `PROC_SYS_BRK(0)` via hardware `syscall` (`0F 05`), then expand heap by `4096` bytes!
            //    `mov eax, 64; xor edi, edi; syscall` -> `rax = brk_base`
            text[c..c + 9].copy_from_slice(&[
                0xB8, 0x40, 0x00, 0x00, 0x00, // mov eax, 64 (PROC_SYS_BRK)
                0x31, 0xFF,                   // xor edi, edi
                0x0F, 0x05,                   // syscall (LSTAR!)
            ]);
            c += 9;
            // `mov r12, rax; lea rdi, [rax + 0x1000]; mov eax, 64; syscall`
            text[c..c + 17].copy_from_slice(&[
                0x49, 0x89, 0xC4,                               // mov r12, rax
                0x48, 0x8D, 0xB8, 0x00, 0x10, 0x00, 0x00,       // lea rdi, [rax + 0x1000]
                0xB8, 0x40, 0x00, 0x00, 0x00,                   // mov eax, 64
                0x0F, 0x05,                                     // syscall
            ]);
            c += 17;
            // Write `.rodata` magic (`[rip + disp -> 0x2000]`) into newly demand-allocated heap `[r12]`
            // AND into `.bss` second page (`0x4000`, proving `.bss` `memsz > filesz` zero-fill + RW!).
            let disp_ro = (0x1000i32 - ((c + 7) as i32)).to_le_bytes();
            text[c..c + 7].copy_from_slice(&[0x48, 0x8B, 0x1D, disp_ro[0], disp_ro[1], disp_ro[2], disp_ro[3]]); // mov rbx, [rip -> 0x2000]
            c += 7;
            text[c..c + 4].copy_from_slice(&[0x49, 0x89, 0x1C, 0x24]); // mov [r12], rbx
            c += 4;
            let disp_bss = (0x3000i32 - ((c + 7) as i32)).to_le_bytes();
            text[c..c + 7].copy_from_slice(&[0x48, 0x89, 0x1D, disp_bss[0], disp_bss[1], disp_bss[2], disp_bss[3]]); // mov [rip -> 0x4000], rbx
            c += 7;

            // 2. Write `"R3-OK\n"` (`0x2010`, 6 bytes) to `stdout` (`SYS_WRITE`, `fd = 1`) via `syscall`!
            let disp_msg = (0x1010i32 - ((c + 7) as i32)).to_le_bytes();
            text[c..c + 7].copy_from_slice(&[0x48, 0x8D, 0x35, disp_msg[0], disp_msg[1], disp_msg[2], disp_msg[3]]); // lea rsi, [rip -> 0x2010]
            c += 7;
            let wr_nr = (SYS_WRITE as u32).to_le_bytes();
            let ex_nr = (SYS_EXIT as u32).to_le_bytes();
            text[c..c + 17].copy_from_slice(&[
                0xBF, 0x01, 0x00, 0x00, 0x00,                   // mov edi, 1
                0xBA, 0x06, 0x00, 0x00, 0x00,                   // mov edx, 6
                0xB8, wr_nr[0], wr_nr[1], wr_nr[2], wr_nr[3],   // mov eax, SYS_WRITE
                0x0F, 0x05,                                     // syscall
            ]);
            c += 17;

            // 3. Query `PROC_SYS_GETCPU (67)` via `int 0x80` (`r13 = cpu_id`)!
            text[c..c + 10].copy_from_slice(&[
                0xB8, 0x43, 0x00, 0x00, 0x00, // mov eax, 67 (PROC_SYS_GETCPU)
                0xCD, 0x80,                   // int 0x80
                0x49, 0x89, 0xC5,             // mov r13, rax
            ]);
            c += 10;

            // 4. CPU-bound arithmetic loop (`iterations` rounds, preemptible by Local APIC `0x50`!):
            //    `mov ecx, iterations; xor edx, edx`
            //    `loop_top: imul rdx, rdx, 1103545157; add rdx, rcx; dec ecx; jnz loop_top`
            let it_b = iterations.max(1).to_le_bytes();
            text[c..c + 7].copy_from_slice(&[0xB9, it_b[0], it_b[1], it_b[2], it_b[3], 0x31, 0xD2]);
            c += 7;
            let loop_top = c;
            text[c..c + 14].copy_from_slice(&[
                0x48, 0x69, 0xD2, 0x45, 0xC3, 0xC6, 0x41, // imul rdx, rdx, 0x41C6C345
                0x48, 0x01, 0xCA,                         // add rdx, rcx
                0xFF, 0xC9,                               // dec ecx
                0x75, 0xF2,                               // jnz loop_top (-14)
            ]);
            debug_assert_eq!((c + 14) as isize - 14, loop_top as isize);
            c += 14;

            // 5. Combine `rdx` checksum (`low 16 bits`, non-zero) with `[r12]` verification and `SYS_EXIT(code)`!
            text[c..c + 19].copy_from_slice(&[
                0x49, 0x3B, 0x1C, 0x24,       // cmp rbx, [r12]
                0x75, 0x0D,                   // jne fail_exit (+13)
                0x89, 0xD7,                   // mov edi, edx
                0x81, 0xE7, 0xFF, 0x7F, 0x00, 0x00, // and edi, 0x7FFF
                0x83, 0xCF, 0x40,             // or edi, 0x40 (guaranteed positive non-zero exit code!)
                0xEB, 0x05,                   // jmp do_exit (+5)
            ]);
            c += 19;
            // fail_exit: mov edi, 99
            text[c..c + 5].copy_from_slice(&[0xBF, 0x63, 0x00, 0x00, 0x00]);
            c += 5;
            // do_exit: mov eax, SYS_EXIT; int 0x80
            text[c..c + 7].copy_from_slice(&[0xB8, ex_nr[0], ex_nr[1], ex_nr[2], ex_nr[3], 0xCD, 0x80]);
        }
        ElfProgramKind::IpcPeer { target_pid } => {
            let ex_nr = (SYS_EXIT as u32).to_le_bytes();
            let yld_nr = (SYS_YIELD as u32).to_le_bytes();
            if target_pid != 0 {
                // Sender: `PROC_SYS_IPC_SEND(target_pid, tag=0x42, ptr=0x2010 "R3-OK\n", len=6)` -> `SYS_EXIT(rax)`
                let disp_msg = (0x1010i32 - ((c + 7) as i32)).to_le_bytes();
                text[c..c + 7].copy_from_slice(&[0x48, 0x8D, 0x15, disp_msg[0], disp_msg[1], disp_msg[2], disp_msg[3]]); // lea rdx, [rip -> 0x2010]
                c += 7;
                let pid_b = target_pid.to_le_bytes();
                text[c..c + 26].copy_from_slice(&[
                    0xBF, pid_b[0], pid_b[1], pid_b[2], pid_b[3], // mov edi, target_pid
                    0xBE, 0x42, 0x00, 0x00, 0x00,                 // mov esi, 0x42
                    0x41, 0xBA, 0x06, 0x00, 0x00, 0x00,           // mov r10d, 6
                    0xB8, 0x41, 0x00, 0x00, 0x00,                 // mov eax, 65 (PROC_SYS_IPC_SEND)
                    0x0F, 0x05,                                   // syscall
                    0x89, 0xC7,                                   // mov edi, eax
                    0x90,
                ]);
                c += 26;
                text[c..c + 7].copy_from_slice(&[0xB8, ex_nr[0], ex_nr[1], ex_nr[2], ex_nr[3], 0xCD, 0x80]);
            } else {
                // Receiver: spin-yield until `PROC_SYS_IPC_RECV(buf=0x3020, max_len=16, tag_out=0)` >= 0,
                // verify first 4 bytes == `"R3-O"`, and `SYS_EXIT(77)`!
                let poll_top = c;
                let disp_buf = (0x2020i32 - ((c + 7) as i32)).to_le_bytes();
                text[c..c + 7].copy_from_slice(&[0x48, 0x8D, 0x3D, disp_buf[0], disp_buf[1], disp_buf[2], disp_buf[3]]); // lea rdi, [rip -> 0x3020]
                c += 7;
                text[c..c + 19].copy_from_slice(&[
                    0xBE, 0x10, 0x00, 0x00, 0x00, // mov esi, 16
                    0x31, 0xD2,                   // xor edx, edx
                    0xB8, 0x42, 0x00, 0x00, 0x00, // mov eax, 66 (PROC_SYS_IPC_RECV)
                    0x0F, 0x05,                   // syscall
                    0x48, 0x85, 0xC0,             // test rax, rax
                    0x79, 0x09,                   // jns got_msg (+9)
                ]);
                c += 19;
                // Yield (`SYS_YIELD`) and retry!
                let rel_back = (poll_top as isize - (c + 9) as isize) as i8;
                text[c..c + 9].copy_from_slice(&[
                    0xB8, yld_nr[0], yld_nr[1], yld_nr[2], yld_nr[3], // mov eax, SYS_YIELD
                    0x0F, 0x05,                                       // syscall
                    0xEB, rel_back as u8,                             // jmp poll_top
                ]);
                c += 9;
                // got_msg: verify `[0x3020]` starts with `"R3-O"` (`0x4F2D3352`), exit `77` if match else `98`!
                let disp_chk = (0x2020i32 - ((c + 6) as i32)).to_le_bytes();
                text[c..c + 6].copy_from_slice(&[0x8B, 0x05, disp_chk[0], disp_chk[1], disp_chk[2], disp_chk[3]]); // mov eax, [rip -> 0x3020]
                c += 6;
                text[c..c + 18].copy_from_slice(&[
                    0x3D, 0x52, 0x33, 0x2D, 0x4F, // cmp eax, 0x4F2D3352 ("R3-O")
                    0xB8, 0x62, 0x00, 0x00, 0x00, // mov eax, 98
                    0xBF, 0x4D, 0x00, 0x00, 0x00, // mov edi, 77
                    0x0F, 0x45, 0xF8,             // cmovne edi, eax
                ]);
                c += 18;
                text[c..c + 7].copy_from_slice(&[0xB8, ex_nr[0], ex_nr[1], ex_nr[2], ex_nr[3], 0xCD, 0x80]);
            }
        }
        ElfProgramKind::ServiceSanitizer(svc) => {
            let mut raw = [0u8; crate::svc_runtime::SVC_RING3_WORKER_CAP];
            let raw_len =
                crate::svc_runtime::build_ring3_mailbox_worker_code(svc, variant_seed, &mut raw);
            let disp_bss_cnt = (0x2800i32 - ((c + 7) as i32)).to_le_bytes();
            text[c..c + 7].copy_from_slice(&[
                0x48, 0xFF, 0x05, disp_bss_cnt[0], disp_bss_cnt[1], disp_bss_cnt[2], disp_bss_cnt[3],
            ]); // inc qword ptr [rip -> 0x3800]
            c += 7;
            adapt_mailbox_worker_for_elf64(&raw[..raw_len], &mut text[c..]);
        }
        ElfProgramKind::FaultUd2 => {
            text[c..c + 2].copy_from_slice(&[0x0F, 0x0B]); // ud2 -> #UD (vec 6)
        }
        ElfProgramKind::FaultKernelRead => {
            // `mov rax, 0xFFFF800000000000; mov rax, [rax]` -> #PF (vec 14) on KPTI unmapped kernel VA!
            text[c..c + 13].copy_from_slice(&[
                0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xFF, 0xFF,
                0x48, 0x8B, 0x00,
            ]);
        }
        ElfProgramKind::FaultStackGuard => {
            // Touch bottom stack guard page `rsp - 0x4000` (`PT[97]`, `PTE_P = 0`) -> #PF (vec 14)!
            text[c..c + 8].copy_from_slice(&[
                0x48, 0x8B, 0x84, 0x24, 0x00, 0xC0, 0xFF, 0xFF, // mov rax, [rsp - 0x4000]
            ]);
        }
        ElfProgramKind::FaultPrivCli => {
            text[c] = 0xFA; // cli at CPL=3 -> #GP (vec 13)
        }
        ElfProgramKind::HostileSyscallNtAndSimd { token } => {
            // 1. `lea r12, [rip -> 0x3000]` (`.data` TLS slot); `movabs r13, token`; `mov [r12], r13`.
            let disp_data = (0x2000i32 - ((c + 7) as i32)).to_le_bytes();
            text[c..c + 7].copy_from_slice(&[
                0x4C,
                0x8D,
                0x25,
                disp_data[0],
                disp_data[1],
                disp_data[2],
                disp_data[3],
            ]);
            c += 7;
            let tok_b = token.to_le_bytes();
            text[c..c + 10].copy_from_slice(&[
                0x49, 0xBD, tok_b[0], tok_b[1], tok_b[2], tok_b[3], tok_b[4], tok_b[5], tok_b[6],
                tok_b[7],
            ]);
            c += 10;
            text[c..c + 4].copy_from_slice(&[0x4D, 0x89, 0x2C, 0x24]); // mov [r12], r13
            c += 4;

            // 2. `PROC_SYS_SET_FS_BASE (68)` with `rdi = r12` via `0F 05` `SYSCALL`.
            text[c..c + 13].copy_from_slice(&[
                0x4C, 0x89, 0xE7, // mov rdi, r12
                0xB8, 0x44, 0x00, 0x00, 0x00, // mov eax, 68 (PROC_SYS_SET_FS_BASE)
                0x0F, 0x05, // syscall
                0x48, 0x85, 0xC0, // test rax, rax
            ]);
            c += 13;
            let jnz1 = c;
            text[c..c + 2].copy_from_slice(&[0x75, 0x00]); // jnz fail
            c += 2;

            // 3. Load `xmm0 = r13` (`mov rax, r13; movq xmm0, rax`).
            text[c..c + 8].copy_from_slice(&[
                0x4C, 0x89, 0xE8, // mov rax, r13
                0x66, 0x48, 0x0F, 0x6E, 0xC0, // movq xmm0, rax
            ]);
            c += 8;

            // 4. Set hostile `RFLAGS.NT (0x4000)` in Ring-3 and execute `SYSCALL` (`SYS_YIELD = 10`)!
            text[c..c + 17].copy_from_slice(&[
                0x9C, // pushfq
                0x48, 0x81, 0x0C, 0x24, 0x00, 0x40, 0x00, 0x00, // or qword ptr [rsp], 0x4000
                0x9D, // popfq
                0xB8, 0x0A, 0x00, 0x00, 0x00, // mov eax, 10 (SYS_YIELD)
                0x0F, 0x05, // syscall
            ]);
            c += 17;

            // 5. After resuming across another process's quantum:
            //    (a) `RFLAGS.NT` must have been cleared by `sanitize_user_rflags`.
            text[c..c + 7].copy_from_slice(&[
                0x9C, // pushfq
                0x58, // pop rax
                0xA9, 0x00, 0x40, 0x00, 0x00, // test eax, 0x4000
            ]);
            c += 7;
            let jnz2 = c;
            text[c..c + 2].copy_from_slice(&[0x75, 0x00]); // jnz fail
            c += 2;

            //    (b) `xmm0` must still equal `r13`!
            text[c..c + 8].copy_from_slice(&[
                0x66, 0x48, 0x0F, 0x7E, 0xC0, // movq rax, xmm0
                0x4C, 0x39, 0xE8, // cmp rax, r13
            ]);
            c += 8;
            let jne3 = c;
            text[c..c + 2].copy_from_slice(&[0x75, 0x00]); // jne fail
            c += 2;

            //    (c) `qword ptr fs:[0]` (`fs:[rbx]` with `rbx = 0`) must still equal `r13`!
            text[c..c + 9].copy_from_slice(&[
                0x31, 0xDB, // xor ebx, ebx
                0x64, 0x48, 0x8B, 0x03, // mov rax, qword ptr fs:[rbx]
                0x4C, 0x39, 0xE8, // cmp rax, r13
            ]);
            c += 9;
            let jne4 = c;
            text[c..c + 2].copy_from_slice(&[0x75, 0x00]); // jne fail
            c += 2;

            //    (d) `SYS_EXIT(55)` on full success; `SYS_EXIT(91)` on any failure!
            text[c..c + 7].copy_from_slice(&[
                0xBF, 0x37, 0x00, 0x00, 0x00, // mov edi, 55
                0xEB, 0x05, // jmp do_exit (+5)
            ]);
            c += 7;
            let fail_pos = c;
            text[c..c + 5].copy_from_slice(&[0xBF, 0x5B, 0x00, 0x00, 0x00]); // mov edi, 91
            c += 5;
            text[c..c + 4].copy_from_slice(&[0x31, 0xC0, 0x0F, 0x05]); // xor eax, eax; syscall

            for br in [jnz1, jnz2, jne3, jne4] {
                text[br + 1] = ((fail_pos as isize) - ((br + 2) as isize)) as i8 as u8;
            }
        }
        ElfProgramKind::EnterpriseChildWorker => {
            // 1. `r12 = 0x3020` (`.data` scratch buffer).
            let disp_buf = (0x2020i32 - ((c + 7) as i32)).to_le_bytes();
            text[c..c + 7].copy_from_slice(&[
                0x4C, 0x8D, 0x25, disp_buf[0], disp_buf[1], disp_buf[2], disp_buf[3],
            ]);
            c += 7;

            let mut fail_jmps = [0usize; 4];
            let mut n_fails = 0usize;

            // 2. Read 4 bytes from inherited pipe `fd 0` (`SYS_READ = 6`), yielding on `-EAGAIN (-11)`.
            let retry_pos = c;
            text[c..c + 20].copy_from_slice(&[
                0x31, 0xFF,                   // xor edi, edi (fd 0)
                0x4C, 0x89, 0xE6,             // mov rsi, r12
                0xBA, 0x04, 0x00, 0x00, 0x00, // mov edx, 4
                0xB8, 0x06, 0x00, 0x00, 0x00, // mov eax, 6 (SYS_READ)
                0x0F, 0x05,                   // syscall
                0x48, 0x83, 0xF8,             // cmp rax, -11 (imm8 follows)
            ]);
            c += 20;
            text[c] = 0xF5; // -11i8
            c += 1;
            let rel_back = (retry_pos as isize - (c + 11) as isize) as i8;
            text[c..c + 11].copy_from_slice(&[
                0x75, 0x09,                   // jne +9 (check_read)
                0xB8, 0x0A, 0x00, 0x00, 0x00, // mov eax, 10 (SYS_YIELD)
                0x0F, 0x05,                   // syscall
                0xEB, rel_back as u8,         // jmp retry_pos
            ]);
            c += 11;

            // 3. Verify `rax == 4` and `[r12] == "CTTL"`.
            text[c..c + 16].copy_from_slice(&[
                0x48, 0x83, 0xF8, 0x04, // cmp rax, 4
                0x74, 0x0A,             // je +10
                0xBF, 121, 0, 0, 0,     // mov edi, 121
                0xE9, 0, 0, 0, 0,       // jmp fail_exit (patched)
            ]);
            fail_jmps[n_fails] = c + 12;
            n_fails += 1;
            c += 16;

            text[c..c + 20].copy_from_slice(&[
                0x41, 0x81, 0x3C, 0x24, b'C', b'T', b'T', b'L', // cmp dword ptr [r12], "CTTL"
                0x74, 0x0A,                                     // je +10
                0xBF, 122, 0, 0, 0,                             // mov edi, 122
                0xE9, 0, 0, 0, 0,                               // jmp fail_exit
            ]);
            fail_jmps[n_fails] = c + 16;
            n_fails += 1;
            c += 20;

            // 4. Write `"OK64"` to inherited pipe `fd 1` (`SYS_WRITE = 1`).
            text[c..c + 31].copy_from_slice(&[
                0x41, 0xC7, 0x44, 0x24, 0x04, b'O', b'K', b'6', b'4', // mov dword [r12+4], "OK64"
                0xBF, 0x01, 0x00, 0x00, 0x00,                         // mov edi, 1 (fd 1)
                0x49, 0x8D, 0x74, 0x24, 0x04,                         // lea rsi, [r12+4]
                0xBA, 0x04, 0x00, 0x00, 0x00,                         // mov edx, 4
                0xB8, 0x01, 0x00, 0x00, 0x00,                         // mov eax, 1 (SYS_WRITE)
                0x0F, 0x05,                                           // syscall
            ]);
            c += 31;
            text[c..c + 16].copy_from_slice(&[
                0x48, 0x83, 0xF8, 0x04, // cmp rax, 4
                0x74, 0x0A,             // je +10
                0xBF, 123, 0, 0, 0,     // mov edi, 123
                0xE9, 0, 0, 0, 0,       // jmp fail_exit
            ]);
            fail_jmps[n_fails] = c + 12;
            n_fails += 1;
            c += 16;

            // 5. Verify attenuated `PROC_SYS_CAP_GET (76) == 0`.
            text[c..c + 22].copy_from_slice(&[
                0xB8, 76, 0, 0, 0,  // mov eax, 76 (PROC_SYS_CAP_GET)
                0x0F, 0x05,         // syscall
                0x48, 0x85, 0xC0,   // test rax, rax
                0x74, 0x0A,         // je +10
                0xBF, 124, 0, 0, 0, // mov edi, 124
                0xE9, 0, 0, 0, 0,   // jmp fail_exit
            ]);
            fail_jmps[n_fails] = c + 18;
            n_fails += 1;
            c += 22;

            // 6. Success: `SYS_EXIT(37)`.
            text[c..c + 5].copy_from_slice(&[0xBF, 37, 0, 0, 0]);
            c += 5;
            let fail_exit = c;
            text[c..c + 4].copy_from_slice(&[0x31, 0xC0, 0x0F, 0x05]); // xor eax, eax; syscall

            let mut k = 0usize;
            while k < n_fails {
                let p = fail_jmps[k];
                let disp = ((fail_exit as isize) - ((p + 4) as isize)) as i32;
                text[p..p + 4].copy_from_slice(&disp.to_le_bytes());
                k += 1;
            }
        }
        ElfProgramKind::EnterpriseParentSuite => {
            let mut fail_jmps = [0usize; 24];
            let mut n_fails = 0usize;
            let emit = |buf: &mut [u8], pos: &mut usize, bytes: &[u8]| {
                if *pos + bytes.len() <= buf.len() {
                    buf[*pos..*pos + bytes.len()].copy_from_slice(bytes);
                    *pos += bytes.len();
                }
            };
            let mut emit_fail_unless =
                |buf: &mut [u8], pos: &mut usize, ok_jcc: u8, code: u8| {
                    if *pos + 12 <= buf.len() && n_fails < fail_jmps.len() {
                        buf[*pos] = ok_jcc;
                        buf[*pos + 1] = 0x0A; // skip mov edi (5B) + jmp rel32 (5B)
                        buf[*pos + 2..*pos + 7].copy_from_slice(&[0xBF, code, 0, 0, 0]);
                        buf[*pos + 7..*pos + 12].copy_from_slice(&[0xE9, 0, 0, 0, 0]);
                        fail_jmps[n_fails] = *pos + 8;
                        n_fails += 1;
                        *pos += 12;
                    }
                };

            // Prologue: `r12 = rdi` (child ELF at `ipc_page_va`), `rbx = 0x3020` (`.data` scratch).
            emit(text, &mut c, &[0x49, 0x89, 0xFC]); // mov r12, rdi
            let disp_scratch = (0x2020i32 - ((c + 7) as i32)).to_le_bytes();
            emit(
                text,
                &mut c,
                &[0x48, 0x8D, 0x1D, disp_scratch[0], disp_scratch[1], disp_scratch[2], disp_scratch[3]],
            ); // lea rbx, [rip -> 0x3020]

            // Step 1: `mmap(0, 4096, PROT_READ|PROT_WRITE|PROT_EXEC=7, MAP_PRIVATE|MAP_ANONYMOUS=0x22)` -> `-EPERM (-1)`.
            emit(
                text,
                &mut c,
                &[
                    0x31, 0xFF,                         // xor edi, edi
                    0xBE, 0x00, 0x10, 0x00, 0x00,       // mov esi, 4096
                    0xBA, 0x07, 0x00, 0x00, 0x00,       // mov edx, 7 (R|W|X)
                    0x41, 0xBA, 0x22, 0x00, 0x00, 0x00, // mov r10d, 0x22 (PRIVATE|ANON)
                    0xB8, 73, 0, 0, 0,                  // mov eax, 73 (PROC_SYS_MMAP)
                    0x0F, 0x05,                         // syscall
                    0x48, 0x83, 0xF8, 0xFF,             // cmp rax, -1
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 101); // je ok

            // Step 2: `mmap(0, 8192, PROT_READ|PROT_WRITE=3, 0x22)` -> valid VA; write+read both pages; `munmap`.
            emit(
                text,
                &mut c,
                &[
                    0x31, 0xFF,                         // xor edi, edi
                    0xBE, 0x00, 0x20, 0x00, 0x00,       // mov esi, 8192
                    0xBA, 0x03, 0x00, 0x00, 0x00,       // mov edx, 3 (R|W)
                    0x41, 0xBA, 0x22, 0x00, 0x00, 0x00, // mov r10d, 0x22
                    0xB8, 73, 0, 0, 0,                  // mov eax, 73
                    0x0F, 0x05,                         // syscall
                    0x48, 0x85, 0xC0,                   // test rax, rax
                ],
            );
            emit_fail_unless(text, &mut c, 0x7F, 102); // jg ok (> 0)
            emit(
                text,
                &mut c,
                &[
                    0x49, 0x89, 0xC5,                                                 // mov r13, rax
                    0x48, 0xB8, 0x78, 0x56, 0x34, 0x12, 0xEF, 0xBE, 0xFE, 0xCA,       // movabs rax, 0xCAFE_BEEF_1234_5678
                    0x49, 0x89, 0x45, 0x00,                                           // mov [r13+0], rax
                    0x49, 0x89, 0x85, 0x00, 0x10, 0x00, 0x00,                         // mov [r13+0x1000], rax
                    0x49, 0x39, 0x45, 0x00,                                           // cmp [r13+0], rax
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 103); // je ok
            emit(text, &mut c, &[0x49, 0x39, 0x85, 0x00, 0x10, 0x00, 0x00]); // cmp [r13+0x1000], rax
            emit_fail_unless(text, &mut c, 0x74, 103); // je ok
            emit(
                text,
                &mut c,
                &[
                    0x4C, 0x89, 0xEF,                   // mov rdi, r13
                    0xBE, 0x00, 0x20, 0x00, 0x00,       // mov esi, 8192
                    0xB8, 74, 0, 0, 0,                  // mov eax, 74 (PROC_SYS_MUNMAP)
                    0x0F, 0x05,                         // syscall
                    0x48, 0x85, 0xC0,                   // test rax, rax
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 104); // je ok

            // Step 3: `pipe(rbx)` (pipe A) + `pipe(rbx+8)` (pipe B) + `dup2` + write `"CTTL"` + `spawn`.
            emit(
                text,
                &mut c,
                &[
                    0x48, 0x89, 0xDF,       // mov rdi, rbx
                    0xB8, 72, 0, 0, 0,      // mov eax, 72 (PROC_SYS_PIPE)
                    0x0F, 0x05,             // syscall
                    0x48, 0x85, 0xC0,       // test rax, rax
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 105);
            emit(
                text,
                &mut c,
                &[
                    0x44, 0x8B, 0x2B,             // mov r13d, [rbx]   (rdA)
                    0x44, 0x8B, 0x73, 0x04,       // mov r14d, [rbx+4] (wrA)
                    0x48, 0x8D, 0x7B, 0x08,       // lea rdi, [rbx+8]
                    0xB8, 72, 0, 0, 0,            // mov eax, 72 (PROC_SYS_PIPE)
                    0x0F, 0x05,                   // syscall
                    0x48, 0x85, 0xC0,             // test rax, rax
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 106);
            emit(
                text,
                &mut c,
                &[
                    0x44, 0x8B, 0x7B, 0x08,       // mov r15d, [rbx+8] (rdB; wrB stays at [rbx+0x0C])
                    0x44, 0x89, 0xEF,             // mov edi, r13d (rdA)
                    0x31, 0xF6,                   // xor esi, esi  (fd 0)
                    0xB8, 77, 0, 0, 0,            // mov eax, 77 (PROC_SYS_DUP2)
                    0x0F, 0x05,                   // syscall
                    0x48, 0x85, 0xC0,             // test rax, rax
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 107);
            emit(
                text,
                &mut c,
                &[
                    0x8B, 0x7B, 0x0C,             // mov edi, [rbx+0x0C] (wrB)
                    0xBE, 0x01, 0x00, 0x00, 0x00, // mov esi, 1          (fd 1)
                    0xB8, 77, 0, 0, 0,            // mov eax, 77 (PROC_SYS_DUP2)
                    0x0F, 0x05,                   // syscall
                    0x48, 0x83, 0xF8, 0x01,       // cmp rax, 1
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 108);
            emit(
                text,
                &mut c,
                &[
                    0xC7, 0x43, 0x14, b'C', b'T', b'T', b'L', // mov dword [rbx+0x14], "CTTL"
                    0x44, 0x89, 0xF7,                         // mov edi, r14d (wrA)
                    0x48, 0x8D, 0x73, 0x14,                   // lea rsi, [rbx+0x14]
                    0xBA, 0x04, 0x00, 0x00, 0x00,             // mov edx, 4
                    0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax, 1 (SYS_WRITE)
                    0x0F, 0x05,                               // syscall
                    0x48, 0x83, 0xF8, 0x04,                   // cmp rax, 4
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 109);

            // `PROC_SYS_SPAWN(r12, 0x680, 0, SPAWN_INHERIT_FDS=1)` -> `child_pid >= 100`.
            emit(
                text,
                &mut c,
                &[
                    0x4C, 0x89, 0xE7,                   // mov rdi, r12
                    0xBE, 0x80, 0x06, 0x00, 0x00,       // mov esi, 0x680
                    0x31, 0xD2,                         // xor edx, edx (attenuated child caps = 0!)
                    0x41, 0xBA, 0x01, 0x00, 0x00, 0x00, // mov r10d, 1 (SPAWN_INHERIT_FDS)
                    0xB8, 70, 0, 0, 0,                  // mov eax, 70 (PROC_SYS_SPAWN)
                    0x0F, 0x05,                         // syscall
                    0x48, 0x83, 0xF8, 100,              // cmp rax, 100
                ],
            );
            emit_fail_unless(text, &mut c, 0x7D, 110); // jge ok (signed!)
            emit(text, &mut c, &[0x48, 0x89, 0xC5]); // mov rbp, rax (child_pid)

            // Close parent's pipe ends except `r15d` (`rdB`): wrA, wrB, fd1, rdA, fd0.
            emit(
                text,
                &mut c,
                &[
                    0x44, 0x89, 0xF7, 0xB8, 7, 0, 0, 0, 0x0F, 0x05, // close(r14d)
                    0x8B, 0x7B, 0x0C, 0xB8, 7, 0, 0, 0, 0x0F, 0x05, // close([rbx+0x0C])
                    0xBF, 1, 0, 0, 0, 0xB8, 7, 0, 0, 0, 0x0F, 0x05, // close(1)
                    0x44, 0x89, 0xEF, 0xB8, 7, 0, 0, 0, 0x0F, 0x05, // close(r13d)
                    0x31, 0xFF, 0xB8, 7, 0, 0, 0, 0x0F, 0x05,       // close(0)
                ],
            );

            // Step 4: blocking `PROC_SYS_WAITPID(rbp, rbx+0x10, 0)` -> reaps child & verifies exit 37 (`0x2500`).
            emit(
                text,
                &mut c,
                &[
                    0x48, 0x89, 0xEF,       // mov rdi, rbp
                    0x48, 0x8D, 0x73, 0x10, // lea rsi, [rbx+0x10]
                    0x31, 0xD2,             // xor edx, edx (blocking wait!)
                    0xB8, 71, 0, 0, 0,      // mov eax, 71 (PROC_SYS_WAITPID)
                    0x0F, 0x05,             // syscall
                    0x48, 0x39, 0xE8,       // cmp rax, rbp
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 111);
            emit(text, &mut c, &[0x81, 0x7B, 0x10, 0x00, 0x25, 0x00, 0x00]); // cmp dword [rbx+0x10], 37<<8
            emit_fail_unless(text, &mut c, 0x74, 112);

            // Step 5: read `"OK64"` from `rdB`, verify EOF (`0`), and close `rdB`.
            emit(
                text,
                &mut c,
                &[
                    0x44, 0x89, 0xFF,             // mov edi, r15d (rdB)
                    0x48, 0x8D, 0x73, 0x18,       // lea rsi, [rbx+0x18]
                    0xBA, 0x04, 0x00, 0x00, 0x00, // mov edx, 4
                    0xB8, 0x06, 0x00, 0x00, 0x00, // mov eax, 6 (SYS_READ)
                    0x0F, 0x05,                   // syscall
                    0x48, 0x83, 0xF8, 0x04,       // cmp rax, 4
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 113);
            emit(text, &mut c, &[0x81, 0x7B, 0x18, b'O', b'K', b'6', b'4']); // cmp dword [rbx+0x18], "OK64"
            emit_fail_unless(text, &mut c, 0x74, 114);
            emit(
                text,
                &mut c,
                &[
                    0x44, 0x89, 0xFF,             // mov edi, r15d
                    0x48, 0x8D, 0x73, 0x18,       // lea rsi, [rbx+0x18]
                    0xBA, 0x04, 0x00, 0x00, 0x00, // mov edx, 4
                    0xB8, 0x06, 0x00, 0x00, 0x00, // mov eax, 6 (SYS_READ -> EOF)
                    0x0F, 0x05,                   // syscall
                    0x48, 0x85, 0xC0,             // test rax, rax
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 115);
            emit(
                text,
                &mut c,
                &[
                    0x44, 0x89, 0xFF,  // mov edi, r15d
                    0xB8, 7, 0, 0, 0,  // mov eax, 7 (SYS_CLOSE)
                    0x0F, 0x05,        // syscall
                    0x48, 0x85, 0xC0,  // test rax, rax
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 116);

            // Step 6: `cap_drop(0)` -> `cap_get() == 0` -> escalation `cap_drop(SVC_CAP_EXEC)` `-EPERM` -> post-drop `spawn` `-EPERM`.
            emit(
                text,
                &mut c,
                &[
                    0x31, 0xFF,         // xor edi, edi
                    0xB8, 75, 0, 0, 0,  // mov eax, 75 (PROC_SYS_CAP_DROP)
                    0x0F, 0x05,         // syscall
                    0x48, 0x85, 0xC0,   // test rax, rax
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 117);
            emit(
                text,
                &mut c,
                &[
                    0xB8, 76, 0, 0, 0, // mov eax, 76 (PROC_SYS_CAP_GET)
                    0x0F, 0x05,        // syscall
                    0x48, 0x85, 0xC0,  // test rax, rax
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 118);
            emit(
                text,
                &mut c,
                &[
                    0xBF, 0x00, 0x02, 0x00, 0x00, // mov edi, 0x200 (SVC_CAP_EXEC)
                    0xB8, 75, 0, 0, 0,            // mov eax, 75 (PROC_SYS_CAP_DROP escalation)
                    0x0F, 0x05,                   // syscall
                    0x48, 0x83, 0xF8, 0xFF,       // cmp rax, -1 (-EPERM)
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 119);
            emit(
                text,
                &mut c,
                &[
                    0x4C, 0x89, 0xE7,             // mov rdi, r12
                    0xBE, 0x80, 0x06, 0x00, 0x00, // mov esi, 0x680
                    0x31, 0xD2,                   // xor edx, edx
                    0x45, 0x31, 0xD2,             // xor r10d, r10d
                    0xB8, 70, 0, 0, 0,            // mov eax, 70 (PROC_SYS_SPAWN after drop!)
                    0x0F, 0x05,                   // syscall
                    0x48, 0x83, 0xF8, 0xFF,       // cmp rax, -1 (-EPERM)
                ],
            );
            emit_fail_unless(text, &mut c, 0x74, 120);

            // Step 7: Success -> `SYS_EXIT(88)`.
            emit(text, &mut c, &[0xBF, 88, 0, 0, 0]);
            let fail_exit = c;
            emit(text, &mut c, &[0x31, 0xC0, 0x0F, 0x05]); // xor eax, eax; syscall

            let mut k = 0usize;
            while k < n_fails {
                let p = fail_jmps[k];
                let disp = ((fail_exit as isize) - ((p + 4) as isize)) as i32;
                text[p..p + 4].copy_from_slice(&disp.to_le_bytes());
                k += 1;
            }
        }
    }

    0x680
}

/// Package a polymorphic x86-64 `worker_code` slice synthesized by
/// [`crate::svc_runtime::build_ring3_mailbox_worker_code`] directly into a 3-segment `ET_DYN`
/// ELF64 process image (`.text` `RX`, `.rodata` `RO+NX`, `.data+.bss` `RW+NX`) executing over
/// the process's `PT[103]` IPC mailbox (`rdi = ipc_page_va`) and exiting via `SYSCALL` (`0F 05`).
pub fn build_elf64_from_mailbox_worker(
    worker_code: &[u8],
    variant_seed: u64,
    out: &mut [u8; 2048],
) -> usize {
    init_elf64_three_segment_skeleton(variant_seed, out);
    let text = &mut out[0x200..0x500];
    let mut c = emit_seed_nop_sled(variant_seed, text);
    if worker_code.len() >= 2 && worker_code[0] == 0x0F && worker_code[1] == 0x0B {
        // Preserve intentional `ud2` (`0F 0B`) fault-injection trap immediately after prologue sled.
        text[c..c + 2].copy_from_slice(&[0x0F, 0x0B]);
    } else {
        let disp_bss_cnt = (0x2800i32 - ((c + 7) as i32)).to_le_bytes();
        text[c..c + 7].copy_from_slice(&[
            0x48, 0xFF, 0x05, disp_bss_cnt[0], disp_bss_cnt[1], disp_bss_cnt[2], disp_bss_cnt[3],
        ]); // inc qword ptr [rip -> 0x3800]
        c += 7;
        adapt_mailbox_worker_for_elf64(worker_code, &mut text[c..]);
    }
    0x680
}

fn init_elf64_three_segment_skeleton(variant_seed: u64, out: &mut [u8; 2048]) {
    out.fill(0);
    // File layout (`0x680 = 1,664` bytes):
    //   `0x000 .. 0x040`: 64-byte ELF64 Header (`e_type = ET_DYN`, `e_phnum = 3`, `e_entry = 0x1000`)
    //   `0x040 .. 0x0E8`: 3 x 56-byte `PT_LOAD` Program Headers:
    //      - `PT_LOAD[0]`: `.text`   file `[0x200..0x500)` -> vaddr `0x1000`, `filesz = 0x300`, `memsz = 0x300`, `PF_R | PF_X` (`5`)
    //      - `PT_LOAD[1]`: `.rodata` file `[0x500..0x600)` -> vaddr `0x2000`, `filesz = 0x100`, `memsz = 0x100`, `PF_R` (`4`)
    //      - `PT_LOAD[2]`: `.data`   file `[0x600..0x680)` -> vaddr `0x3000`, `filesz = 0x080`, `memsz = 0x1800` (2 pages `.bss`!), `PF_R | PF_W` (`6`)
    out[0..4].copy_from_slice(&ELF_MAGIC);
    out[4] = ELF_CLASS64;
    out[5] = ELF_DATA_LE;
    out[6] = 1;
    out[16..18].copy_from_slice(&ELF_ET_DYN.to_le_bytes());
    out[18..20].copy_from_slice(&ELF_EM_X86_64.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
    out[32..40].copy_from_slice(&(ELF_EHDR_LEN as u64).to_le_bytes());
    out[52..54].copy_from_slice(&(ELF_EHDR_LEN as u16).to_le_bytes());
    out[54..56].copy_from_slice(&(ELF_PHDR_LEN as u16).to_le_bytes());
    out[56..58].copy_from_slice(&3u16.to_le_bytes());

    let write_phdr =
        |buf: &mut [u8], idx: usize, flags: u32, off: u64, va: u64, fsz: u64, msz: u64| {
            let p = &mut buf[ELF_EHDR_LEN + idx * ELF_PHDR_LEN..ELF_EHDR_LEN + (idx + 1) * ELF_PHDR_LEN];
            p[0..4].copy_from_slice(&ELF_PT_LOAD.to_le_bytes());
            p[4..8].copy_from_slice(&flags.to_le_bytes());
            p[8..16].copy_from_slice(&off.to_le_bytes());
            p[16..24].copy_from_slice(&va.to_le_bytes());
            p[24..32].copy_from_slice(&va.to_le_bytes());
            p[32..40].copy_from_slice(&fsz.to_le_bytes());
            p[40..48].copy_from_slice(&msz.to_le_bytes());
            p[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
    write_phdr(out, 0, 5, 0x200, 0x1000, 0x300, 0x300);
    write_phdr(out, 1, 4, 0x500, 0x2000, 0x100, 0x100);
    write_phdr(out, 2, 6, 0x600, 0x3000, 0x080, 0x1800);

    out[0x500..0x508].copy_from_slice(&0x4354_544C_5233_4F4Bu64.to_le_bytes()); // "CTTLR3OK"
    out[0x508..0x510].copy_from_slice(&variant_seed.to_le_bytes());
    out[0x510..0x516].copy_from_slice(b"R3-OK\n");
    out[0x600..0x608].copy_from_slice(&0x1234_5678_9ABC_DEF0u64.to_le_bytes());
}

fn emit_seed_nop_sled(variant_seed: u64, text: &mut [u8]) -> usize {
    let mut c = 0usize;
    let pad_n = (variant_seed as usize) & 3;
    let mut p = 0usize;
    while p < pad_n {
        text[c..c + 4].copy_from_slice(&[0x0F, 0x1F, 0x40, 0x00]);
        c += 4;
        p += 1;
    }
    c
}

/// Adapt `build_ring3_mailbox_worker_code` in-place (preserving 100% of internal relative branch
/// displacements!) so `rsi` loads `PT[103]` (`ipc_page_va` passed in `rdi`) instead of `rsp & -4096`
/// and exits via hardware `SYSCALL` (`0F 05`, `SYS_EXIT = 0`).
fn adapt_mailbox_worker_for_elf64(worker_code: &[u8], out: &mut [u8]) -> usize {
    let len = worker_code.len().min(out.len());
    out[..len].copy_from_slice(&worker_code[..len]);
    const OLD_PROLOGUE: [u8; 10] = [0x48, 0x89, 0xE6, 0x48, 0x81, 0xE6, 0x00, 0xF0, 0xFF, 0xFF];
    const NEW_PROLOGUE: [u8; 10] = [0x48, 0x89, 0xFE, 0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00];
    if len >= 10 {
        let max_scan = (len - 10).min(8);
        let mut s = 0usize;
        while s <= max_scan {
            if out[s..s + 10] == OLD_PROLOGUE {
                out[s..s + 10].copy_from_slice(&NEW_PROLOGUE);
                break;
            }
            s += 1;
        }
    }
    const OLD_EPILOGUE: [u8; 7] = [0xBF, 0x52, 0x00, 0x00, 0x00, 0xCD, 0x80];
    if len >= 7 && out[len - 7..len] == OLD_EPILOGUE {
        let ex_nr = (SYS_EXIT as u32).to_le_bytes();
        if SYS_EXIT == 0 {
            // `xor edi, edi` (2B) + `xor eax, eax` (2B) + `syscall` (2B) + `nop` (1B) = 7B
            out[len - 7..len].copy_from_slice(&[0x31, 0xFF, 0x31, 0xC0, 0x0F, 0x05, 0x90]);
        } else {
            out[len - 7..len]
                .copy_from_slice(&[0xB8, ex_nr[0], ex_nr[1], ex_nr[2], ex_nr[3], 0x0F, 0x05]);
        }
    }
    len
}

/// Compute the deterministic Ring-3 `SYS_EXIT` checksum emitted by [`ElfProgramKind::CpuBoundWorker`].
pub const fn expected_cpu_worker_exit_code(iterations: u32) -> i32 {
    let mut rcx = if iterations == 0 { 1u64 } else { iterations as u64 };
    let mut rdx = 0u64;
    while rcx > 0 {
        rdx = rdx.wrapping_mul(0x41C6_C345).wrapping_add(rcx);
        rcx -= 1;
    }
    (((rdx as u32) & 0x7FFF) | 0x40) as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phys_mm::{scrub_frame_bytes, PhysFrameManager, PhysRegionDesc};
    use alloc::collections::BTreeMap;

    const CAP_ALL: u64 = u64::MAX;
    const CAP_NO_IPC: u64 = !SVC_CAP_IPC;

    /// Host-backed `PageFrameSource` wrapping `PhysFrameManager` + 4 KiB frame byte map.
    struct HostFrameArena {
        pmm: PhysFrameManager<64>,
        mem: BTreeMap<u64, [u8; 4096]>,
        track_reserve: bool,
        reclaim_calls: usize,
    }

    impl HostFrameArena {
        fn new(frames: usize) -> Self {
            let mut pmm = PhysFrameManager::empty();
            let base = 0x0020_0000u64;
            pmm.init_from_regions(
                &[PhysRegionDesc {
                    start: base,
                    end: base + (frames as u64) * 4096,
                    usable: true,
                }],
                &[],
            );
            Self {
                pmm,
                mem: BTreeMap::new(),
                track_reserve: false,
                reclaim_calls: 0,
            }
        }

        fn new_with_reserve(frames: usize) -> Self {
            let mut a = Self::new(frames);
            a.track_reserve = true;
            a
        }

        fn allocated_count(&self) -> usize {
            self.pmm.stats().allocated_frames
        }
    }

    impl PageFrameSource for HostFrameArena {
        fn alloc_zeroed_frame(&mut self) -> Option<u64> {
            let pa = self.pmm.alloc_frame()?;
            self.mem.insert(pa, [0u8; 4096]);
            Some(pa)
        }

        fn free_zeroed_frame(&mut self, pa: u64) {
            if let Some(buf) = self.mem.get_mut(&pa) {
                scrub_frame_bytes(buf);
            }
            self.mem.remove(&pa);
            self.pmm
                .free_frame(pa)
                .expect("process frame release must never double-free or invalid-free");
        }

        fn read_frame_bytes(&self, pa: u64, offset: usize, out: &mut [u8]) {
            let page = self.mem.get(&pa).expect("read from unallocated frame");
            out.copy_from_slice(&page[offset..offset + out.len()]);
        }

        fn write_frame_bytes(&mut self, pa: u64, offset: usize, data: &[u8]) {
            let page = self.mem.get_mut(&pa).expect("write to unallocated frame");
            page[offset..offset + data.len()].copy_from_slice(data);
        }

        fn free_frames_hint(&self) -> Option<usize> {
            if self.track_reserve {
                Some(self.pmm.stats().free_frames)
            } else {
                None
            }
        }

        fn try_reclaim_on_oom(&mut self) -> usize {
            self.reclaim_calls += 1;
            0
        }
    }

    #[test]
    fn multi_segment_elf64_loader_enforces_wx_kpti_guards_and_bss_zero_fill() {
        let mut arena = HostFrameArena::new(256);
        let mut table = ProcessTable::new();
        let mut elf = [0u8; 2048];
        let elf_len = build_elf64_program(
            ElfProgramKind::CpuBoundWorker { iterations: 100 },
            0xCAFE_BABE_1234_5678,
            &mut elf,
        );

        let (pid, slot) = table
            .spawn_elf64(&elf[..elf_len], CAP_ALL, 0xCAFE_BABE_1234_5678, None, &mut arena)
            .expect("valid multi-segment ELF64 must spawn");
        assert!(pid >= 100);
        assert_eq!(slot, 0);

        let vm = &table.procs[slot].vm;
        // 4 PT + 4 stack + 1 IPC + 3 KPTI + 1 (.text) + 1 (.rodata) + 2 (.data+.bss) = 16 frames.
        assert_eq!(vm.owned_frame_count(), 16);
        assert_eq!(arena.allocated_count(), 16);

        // Verify KPTI higher-half PML4[256..512] == 0 and disjoint per-process PML4[64] mapping.
        for idx in 0..512 {
            let pml4e = arena.read_frame_u64_at(vm.user_pml4_pa, idx);
            if idx == PROC_PML4_BASE_SLOT {
                assert_ne!(pml4e & PTE_PRESENT, 0);
                assert_ne!(pml4e & PTE_USER, 0);
            } else {
                assert_eq!(pml4e, 0, "user PML4[{idx}] must be unmapped under KPTI");
            }
        }

        // Verify L1 PT W^X permissions and guard pages.
        let pte_text = arena.read_frame_u64_at(vm.pt_pa, 1); // vaddr 0x1000 (.text)
        assert_eq!(pte_text & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX), PTE_PRESENT | PTE_USER);
        let pte_ro = arena.read_frame_u64_at(vm.pt_pa, 2); // vaddr 0x2000 (.rodata)
        assert_eq!(pte_ro & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX), PTE_PRESENT | PTE_USER | PTE_NX);
        let pte_data = arena.read_frame_u64_at(vm.pt_pa, 3); // vaddr 0x3000 (.data)
        let pte_bss = arena.read_frame_u64_at(vm.pt_pa, 4); // vaddr 0x4000 (.bss second page)
        assert_eq!(
            pte_data & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX),
            PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX
        );
        assert_eq!(
            pte_bss & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX),
            PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX
        );
        // Guard pages must have PTE_PRESENT == 0.
        for guard_pt in [64usize, PROC_STACK_GUARD_LO_PT, PROC_STACK_GUARD_HI_PT, 511] {
            assert_eq!(arena.read_frame_u64_at(vm.pt_pa, guard_pt), 0);
        }
        // KPTI supervisor pages must have PTE_USER == 0.
        for sup_pt in [PROC_TRAMP_PT, PROC_SUP_RW_PT, PROC_SUP_IDT_PT] {
            let pte = arena.read_frame_u64_at(vm.pt_pa, sup_pt);
            assert_ne!(pte & PTE_PRESENT, 0);
            assert_eq!(pte & PTE_USER, 0, "KPTI supervisor page PT[{sup_pt}] leaked PTE_USER");
        }

        // Verify `.bss` beyond `filesz` is zero-filled while `.data` carries initialized seed.
        let mut init_qword = [0u8; 8];
        table
            .read_user_bytes(slot, vm.base_va + 0x3000, &mut init_qword, &arena)
            .unwrap();
        assert_eq!(u64::from_le_bytes(init_qword), 0x1234_5678_9ABC_DEF0);
        let mut bss_check = [0xFFu8; 64];
        table
            .read_user_bytes(slot, vm.base_va + 0x4000, &mut bss_check, &arena)
            .unwrap();
        assert!(bss_check.iter().all(|&b| b == 0));

        // Reject kernel writes to `.rodata` (`RO+NX`), `.text` (`RX`), guard pages, and KPTI pages.
        assert_eq!(
            table.write_user_bytes(slot, vm.base_va + 0x2000, b"nope", &mut arena),
            Err(ProcError::BadUserPointer)
        );
        assert_eq!(
            table.write_user_bytes(slot, vm.base_va + 0x1000, b"nope", &mut arena),
            Err(ProcError::BadUserPointer)
        );
        assert_eq!(
            table.write_user_bytes(slot, vm.sup_rw_va(), b"nope", &mut arena),
            Err(ProcError::BadUserPointer)
        );
    }

    #[test]
    fn elf64_loader_rejects_empty_malformed_oversized_and_wx_conflicting_inputs_without_leaking_frames() {
        let mut arena = HostFrameArena::new(128);
        let mut table = ProcessTable::new();

        // 1. Empty input.
        assert!(matches!(
            table.spawn_elf64(&[], CAP_ALL, 1, None, &mut arena),
            Err(ProcError::ElfInvalid(_))
        ));
        assert_eq!(arena.allocated_count(), 0);

        // 2. Malformed magic.
        assert!(matches!(
            table.spawn_elf64(&[0xDE, 0xAD, 0xBE, 0xEF], CAP_ALL, 1, None, &mut arena),
            Err(ProcError::ElfInvalid(_))
        ));
        assert_eq!(arena.allocated_count(), 0);

        // 3. Oversized segment (`memsz > 256 KiB` per-process ELF window).
        let mut oversized = [0u8; 2048];
        let n = build_elf64_program(ElfProgramKind::FaultUd2, 0, &mut oversized);
        let big_memsz = ((PROC_MAX_ELF_PAGES as u64) * 4096 + 4096).to_le_bytes();
        let ph2_memsz_off = ELF_EHDR_LEN + 2 * ELF_PHDR_LEN + 40;
        oversized[ph2_memsz_off..ph2_memsz_off + 8].copy_from_slice(&big_memsz);
        assert_eq!(
            table.spawn_elf64(&oversized[..n], CAP_ALL, 1, None, &mut arena),
            Err(ProcError::SegmentOutOfBounds)
        );
        assert_eq!(arena.allocated_count(), 0, "rejected oversized ELF must leak 0 frames");

        // 4. Two segments sharing page `0x1000` with conflicting permissions (`RX` + `RW`).
        let mut wx_conflict = [0u8; 2048];
        let n2 = build_elf64_program(ElfProgramKind::FaultUd2, 0, &mut wx_conflict);
        let ph2_vaddr_off = ELF_EHDR_LEN + 2 * ELF_PHDR_LEN + 16;
        wx_conflict[ph2_vaddr_off..ph2_vaddr_off + 8].copy_from_slice(&0x1800u64.to_le_bytes());
        assert_eq!(
            table.spawn_elf64(&wx_conflict[..n2], CAP_ALL, 1, None, &mut arena),
            Err(ProcError::ElfInvalid(ElfError::BadPhdrs))
        );
        assert_eq!(arena.allocated_count(), 0, "W^X page conflict must leak 0 frames");

        // 5. Entry point targeting `.rodata` (`PF_X == 0`) must be rejected.
        let mut nx_entry = [0u8; 2048];
        let n3 = build_elf64_program(ElfProgramKind::FaultUd2, 0, &mut nx_entry);
        nx_entry[24..32].copy_from_slice(&0x2000u64.to_le_bytes());
        assert_eq!(
            table.spawn_elf64(&nx_entry[..n3], CAP_ALL, 1, None, &mut arena),
            Err(ProcError::EntryNotExecutable)
        );
        assert_eq!(arena.allocated_count(), 0);
    }

    #[test]
    fn brk_heap_ipc_capabilities_preemption_and_fault_reclamation_preserve_frame_accounting() {
        let mut arena = HostFrameArena::new(256);
        let mut table = ProcessTable::new();
        let mut elf = [0u8; 2048];
        let n = build_elf64_program(ElfProgramKind::CpuBoundWorker { iterations: 16 }, 7, &mut elf);

        // Spawn process A (full caps + IPC) and process B (no IPC cap).
        let (pid_a, slot_a) = table
            .spawn_elf64(
                &elf[..n],
                CAP_ALL | SVC_CAP_IPC,
                0x1111,
                Some(ServiceId::Http),
                &mut arena,
            )
            .unwrap();
        let (pid_b, slot_b) = table
            .spawn_elf64(&elf[..n], CAP_NO_IPC, 0x2222, None, &mut arena)
            .unwrap();
        let base_frames = arena.allocated_count();
        assert_eq!(base_frames, 32);

        // 1. Claim A on CPU 0, grow heap via `PROC_SYS_BRK` by 3 pages (`12 KiB`), then shrink to 1 page.
        assert_eq!(table.claim_next_ready(0), Some(slot_a));
        let heap_base = table.procs[slot_a].vm.heap_base_va();
        let mut tf = table.procs[slot_a].trap_frame;
        tf.rax = PROC_SYS_BRK;
        tf.rdi = heap_base + 3 * 4096;
        assert_eq!(
            table.handle_syscall(slot_a, tf, 0, 1_000, &mut arena),
            SyscallStepOutcome::Continue
        );
        assert_eq!(table.procs[slot_a].trap_frame.rax, heap_base + 3 * 4096);
        assert_eq!(arena.allocated_count(), base_frames + 3);

        tf = table.procs[slot_a].trap_frame;
        tf.rax = PROC_SYS_BRK;
        tf.rdi = heap_base + 4096;
        table.handle_syscall(slot_a, tf, 0, 2_000, &mut arena);
        assert_eq!(arena.allocated_count(), base_frames + 1);

        // 2. IPC send from A -> B succeeds; IPC send from B (missing `SVC_CAP_IPC`) fails with `-EPERM`!
        let msg_va = heap_base;
        table
            .write_user_bytes(slot_a, msg_va, b"PING-IPC", &mut arena)
            .unwrap();
        tf = table.procs[slot_a].trap_frame;
        tf.rax = PROC_SYS_IPC_SEND;
        tf.rdi = pid_b as u64;
        tf.rsi = 0x99;
        tf.rdx = msg_va;
        tf.r10 = 8;
        table.handle_syscall(slot_a, tf, 0, 3_000, &mut arena);
        assert_eq!(table.procs[slot_a].trap_frame.rax, 8);
        assert_eq!(table.procs[slot_b].inbox_len, 1);

        assert_eq!(table.claim_next_ready(2), Some(slot_b));
        let mut tf_b = table.procs[slot_b].trap_frame;
        tf_b.rax = PROC_SYS_IPC_SEND;
        tf_b.rdi = pid_a as u64;
        tf_b.rsi = 1;
        tf_b.rdx = table.procs[slot_b].vm.base_va + 0x2000;
        tf_b.r10 = 4;
        table.handle_syscall(slot_b, tf_b, 2, 3_500, &mut arena);
        assert_eq!(
            table.procs[slot_b].trap_frame.rax,
            (-(Errno::EPERM as i64)) as u64,
            "missing SVC_CAP_IPC must be refused with -EPERM"
        );

        // 3. Timer preemption (`0x50`) saves 18-register context and rotates across SMP cores.
        tf.r15 = 0xDEAD_BEEF_CAFE_0001;
        table.on_timer_preempt(slot_a, tf);
        assert_eq!(table.procs[slot_a].state, ProcState::Ready);
        assert_eq!(table.procs[slot_a].preemptions, 1);
        assert_eq!(table.claim_next_ready(3), Some(slot_a));
        assert_eq!(table.procs[slot_a].cpu_mask_seen, (1 << 0) | (1 << 3));
        assert_eq!(table.procs[slot_a].trap_frame.r15, 0xDEAD_BEEF_CAFE_0001);

        // 4. Fault process A (`#PF` vector 14): must free 100% of A's frames (including dynamic heap!)
        //    and return morphed respawn metadata for `ServiceId::Http`.
        let (freed_a, respawn) = table.on_user_fault(
            slot_a,
            ProcFaultInfo {
                vector: 14,
                error_code: 0x4,
                cr2: 0xFFFF_8000_0000_0000,
                rip: table.procs[slot_a].trap_frame.rip,
                cs: 0x23,
            },
            &mut arena,
        );
        assert_eq!(freed_a, 17);
        assert_eq!(arena.allocated_count(), 16, "only process B's 16 frames may remain");
        let (svc, caps, next_seed, aff) =
            respawn.expect("supervised Http service must trigger respawn");
        assert_eq!(svc, ServiceId::Http);
        assert_eq!(caps, CAP_ALL | SVC_CAP_IPC);
        assert_ne!(next_seed, 0x1111);
        assert_eq!(aff, u32::MAX);

        // 5. Clean `SYS_EXIT(42)` on process B reclaims remaining 16 frames -> 0 leaked frames!
        tf_b = table.procs[slot_b].trap_frame;
        tf_b.rax = SYS_EXIT;
        tf_b.rdi = 42;
        assert_eq!(
            table.handle_syscall(slot_b, tf_b, 2, 5_000, &mut arena),
            SyscallStepOutcome::Exited(42)
        );
        assert_eq!(arena.allocated_count(), 0);
    }

    #[test]
    fn mailbox_worker_elf64_adapter_cpu_affinity_and_ipc_snapshot_roundtrip() {
        let mut arena = HostFrameArena::new(128);
        let mut table = ProcessTable::new();
        let mut raw_worker = [0u8; crate::svc_runtime::SVC_RING3_WORKER_CAP];
        let raw_len = crate::svc_runtime::build_ring3_mailbox_worker_code(
            ServiceId::Sql,
            0xABCD_EF01_2345_6789,
            &mut raw_worker,
        );
        let mut elf = [0u8; 2048];
        let elf_len = build_elf64_from_mailbox_worker(
            &raw_worker[..raw_len],
            0xABCD_EF01_2345_6789,
            &mut elf,
        );

        let (_pid, slot) = table
            .spawn_elf64(&elf[..elf_len], CAP_ALL, 1, Some(ServiceId::Sql), &mut arena)
            .unwrap();
        table.procs[slot].cpu_affinity_mask = 0x01; // Pin to CPU 0
        assert_eq!(table.claim_next_ready(1), None, "CPU 1 must respect cpu_affinity_mask");
        assert_eq!(table.claim_next_ready(0), Some(slot));

        // Write simulated verdict + FNV-1a at `[ipc_va + 0x268..0x274]` and verify `SYS_EXIT` snapshots both!
        let ipc_va = table.procs[slot].vm.ipc_page_va();
        let expected_fnv = 0x9988_7766_5544_3322u64;
        table
            .write_user_bytes(slot, ipc_va + 0x268, &expected_fnv.to_le_bytes(), &mut arena)
            .unwrap();
        table
            .write_user_bytes(slot, ipc_va + 0x270, &1u32.to_le_bytes(), &mut arena)
            .unwrap();
        let mut tf = table.procs[slot].trap_frame;
        tf.rax = SYS_EXIT;
        tf.rdi = 0;
        assert_eq!(
            table.handle_syscall(slot, tf, 0, 9_000, &mut arena),
            SyscallStepOutcome::Exited(0)
        );
        assert_eq!(table.procs[slot].last_ipc_fnv, expected_fnv);
        assert_eq!(table.procs[slot].last_ipc_status, 1);
        assert_eq!(arena.allocated_count(), 0);
    }

    #[test]
    fn per_process_fxsave_and_fs_gs_base_isolate_simd_and_tls_registers() {
        let mut arena = HostFrameArena::new(128);
        let mut table = ProcessTable::new();
        let mut elf = [0u8; 2048];
        let n = build_elf64_program(
            ElfProgramKind::CpuBoundWorker { iterations: 4 },
            1,
            &mut elf,
        );
        let (_pid_a, slot_a) = table
            .spawn_elf64(&elf[..n], CAP_ALL, 1, None, &mut arena)
            .unwrap();
        let (_pid_b, slot_b) = table
            .spawn_elf64(&elf[..n], CAP_ALL, 2, None, &mut arena)
            .unwrap();

        // Newly spawned processes start with clean FCW=0x037F, MXCSR=0x1F80, zeroed XMM, and FS/GS=0.
        let (init_fx_a, init_fs_a, init_gs_a) = table.load_arch_ext_state(slot_a);
        assert_eq!(init_fx_a, FxSaveArea::clean_user_default());
        assert_eq!((init_fs_a, init_gs_a), (0, 0));

        // Non-canonical or higher-half kernel addresses are rejected with -EINVAL (-22) on PROC_SYS_SET_FS_BASE/GS_BASE.
        let mut tf_bad = table.procs[slot_a].trap_frame;
        tf_bad.rax = PROC_SYS_SET_FS_BASE;
        tf_bad.rdi = 0xFFFF_8000_0000_0000;
        let _ = table.handle_syscall(slot_a, tf_bad, 0, 100, &mut arena);
        assert_eq!(table.procs[slot_a].trap_frame.rax, (-22i64) as u64);

        // Valid canonical TLS base set via PROC_SYS_SET_FS_BASE / PROC_SYS_SET_GS_BASE succeeds for A and B independently.
        let tls_a = table.procs[slot_a].vm.base_va + 0x3000;
        let gs_a = table.procs[slot_a].vm.base_va + 0x3040;
        let mut tf_a = table.procs[slot_a].trap_frame;
        tf_a.rax = PROC_SYS_SET_FS_BASE;
        tf_a.rdi = tls_a;
        let _ = table.handle_syscall(slot_a, tf_a, 0, 101, &mut arena);
        assert_eq!(table.procs[slot_a].trap_frame.rax, 0);
        tf_a = table.procs[slot_a].trap_frame;
        tf_a.rax = PROC_SYS_SET_GS_BASE;
        tf_a.rdi = gs_a;
        let _ = table.handle_syscall(slot_a, tf_a, 0, 102, &mut arena);
        assert_eq!(table.procs[slot_a].trap_frame.rax, 0);

        // Save distinct XMM0 payloads (`bytes[160..176]`) for A and B, verify B never clobbers A!
        let (_, fs_a_now, gs_a_now) = table.load_arch_ext_state(slot_a);
        let mut fx_a = FxSaveArea::clean_user_default();
        fx_a.bytes[160..168].copy_from_slice(&0xA111_2222_3333_4444u64.to_le_bytes());
        table.save_arch_ext_state(slot_a, &fx_a, fs_a_now, gs_a_now);

        let tls_b = table.procs[slot_b].vm.base_va + 0x3008;
        let mut fx_b = FxSaveArea::clean_user_default();
        fx_b.bytes[160..168].copy_from_slice(&0xB555_6666_7777_8888u64.to_le_bytes());
        table.save_arch_ext_state(slot_b, &fx_b, tls_b, 0);

        let (got_fx_a, got_fs_a, got_gs_a) = table.load_arch_ext_state(slot_a);
        let (got_fx_b, got_fs_b, got_gs_b) = table.load_arch_ext_state(slot_b);
        assert_eq!(&got_fx_a.bytes[160..168], &0xA111_2222_3333_4444u64.to_le_bytes());
        assert_eq!((got_fs_a, got_gs_a), (tls_a, gs_a));
        assert_eq!(&got_fx_b.bytes[160..168], &0xB555_6666_7777_8888u64.to_le_bytes());
        assert_eq!((got_fs_b, got_gs_b), (tls_b, 0));
    }

    #[test]
    fn sys_write_and_ipc_recv_never_silently_truncate_and_restore_shared_cap_slot() {
        let mut arena = HostFrameArena::new(128);
        let mut table = ProcessTable::new();
        let mut elf = [0u8; 2048];
        let n = build_elf64_program(
            ElfProgramKind::CpuBoundWorker { iterations: 2 },
            3,
            &mut elf,
        );
        let (pid_a, slot_a) = table
            .spawn_elf64(&elf[..n], SVC_CAP_IPC, 3, None, &mut arena)
            .unwrap();
        let (pid_b, slot_b) = table
            .spawn_elf64(&elf[..n], SVC_CAP_IPC, 4, None, &mut arena)
            .unwrap();
        let _ = pid_a;

        // 1. Pre-populate shared `RUNTIME_CAP_TABLE[slot_a]` with a sentinel mask (`0xDEAD_BEEF`)
        //    and verify `handle_syscall` restores it on exit!
        let cap_slot = (slot_a % crate::syscall::CAP_TABLE_TASKS) as u64;
        crate::syscall::set_task_cap_mask(cap_slot, 0xDEAD_BEEF).unwrap();
        let mut tf = table.procs[slot_a].trap_frame;
        tf.rax = SYS_GETPID;
        let _ = table.handle_syscall(slot_a, tf, 0, 1_000, &mut arena);
        assert_eq!(
            crate::syscall::get_task_cap_mask(cap_slot).unwrap(),
            0xDEAD_BEEF,
            "handle_syscall must restore RUNTIME_CAP_TABLE[cap_task_slot] before returning"
        );

        // 2. `SYS_WRITE`: write 250 bytes first, then attempt 20 more bytes into 256-byte stdout_buf:
        //    must return actual captured length (`6`, never `20`!) and `-ENOSPC` (`-28`) once full!
        let data_va_a = table.procs[slot_a].vm.base_va + 0x3000;
        table
            .write_user_bytes(slot_a, data_va_a, &[b'X'; 260], &mut arena)
            .unwrap();
        tf = table.procs[slot_a].trap_frame;
        tf.rax = SYS_WRITE;
        tf.rdi = 1;
        tf.rsi = data_va_a;
        tf.rdx = 250;
        let _ = table.handle_syscall(slot_a, tf, 0, 1_001, &mut arena);
        assert_eq!(table.procs[slot_a].trap_frame.rax, 250);

        tf = table.procs[slot_a].trap_frame;
        tf.rax = SYS_WRITE;
        tf.rdi = 1;
        tf.rsi = data_va_a;
        tf.rdx = 20;
        let _ = table.handle_syscall(slot_a, tf, 0, 1_002, &mut arena);
        assert_eq!(
            table.procs[slot_a].trap_frame.rax, 6,
            "SYS_WRITE must report actual bytes captured (6), never claim 20 on partial capture"
        );

        tf = table.procs[slot_a].trap_frame;
        tf.rax = SYS_WRITE;
        tf.rdi = 1;
        tf.rsi = data_va_a;
        tf.rdx = 8;
        let _ = table.handle_syscall(slot_a, tf, 0, 1_003, &mut arena);
        assert_eq!(
            table.procs[slot_a].trap_frame.rax,
            (-28i64) as u64,
            "SYS_WRITE on full stdout_buf must refuse with -ENOSPC (-28), never silently drop bytes"
        );

        // 3. `PROC_SYS_IPC_RECV` & `SYS_READ`: receiving a 32-byte message into an 8-byte buffer
        //    must return `-EMSGSIZE` (`-90`) WITHOUT dequeuing `inbox[0]`!
        let msg32 = [b'M'; 32];
        table
            .write_user_bytes(slot_a, data_va_a, &msg32, &mut arena)
            .unwrap();
        tf = table.procs[slot_a].trap_frame;
        tf.rax = PROC_SYS_IPC_SEND;
        tf.rdi = pid_b as u64;
        tf.rsi = 0x77;
        tf.rdx = data_va_a;
        tf.r10 = 32;
        let _ = table.handle_syscall(slot_a, tf, 0, 1_004, &mut arena);
        assert_eq!(table.procs[slot_a].trap_frame.rax, 32);

        let rx_va_b = table.procs[slot_b].vm.base_va + 0x3040;
        let mut tf_b = table.procs[slot_b].trap_frame;
        tf_b.rax = PROC_SYS_IPC_RECV;
        tf_b.rdi = rx_va_b;
        tf_b.rsi = 8; // too small for 32-byte message!
        tf_b.rdx = 0;
        let _ = table.handle_syscall(slot_b, tf_b, 0, 1_005, &mut arena);
        assert_eq!(
            table.procs[slot_b].trap_frame.rax,
            (-90i64) as u64,
            "PROC_SYS_IPC_RECV with undersized buffer must fail with -EMSGSIZE (-90)"
        );
        assert_eq!(
            table.procs[slot_b].inbox_len, 1,
            "undersized PROC_SYS_IPC_RECV must leave message intact in inbox"
        );

        tf_b = table.procs[slot_b].trap_frame;
        tf_b.rax = SYS_READ;
        tf_b.rdi = 0;
        tf_b.rsi = rx_va_b;
        tf_b.rdx = 8; // also too small on SYS_READ(0)!
        let _ = table.handle_syscall(slot_b, tf_b, 0, 1_006, &mut arena);
        assert_eq!(
            table.procs[slot_b].trap_frame.rax,
            (-90i64) as u64,
            "SYS_READ(0) with undersized buffer must fail with -EMSGSIZE (-90)"
        );
        assert_eq!(table.procs[slot_b].inbox_len, 1);

        // Full 32-byte receive succeeds with zero lost bytes!
        tf_b = table.procs[slot_b].trap_frame;
        tf_b.rax = PROC_SYS_IPC_RECV;
        tf_b.rdi = rx_va_b;
        tf_b.rsi = 32;
        tf_b.rdx = 0;
        let _ = table.handle_syscall(slot_b, tf_b, 0, 1_007, &mut arena);
        assert_eq!(table.procs[slot_b].trap_frame.rax, 32);
        assert_eq!(table.procs[slot_b].inbox_len, 0);
        let mut got = [0u8; 32];
        table
            .read_user_bytes(slot_b, rx_va_b, &mut got, &mut arena)
            .unwrap();
        assert_eq!(got, msg32);
    }

    #[test]
    fn brk_oom_rolls_back_partial_frames_and_ipc_recv_bad_tag_leaves_body_untouched() {
        let mut arena = HostFrameArena::new(64);
        let mut table = ProcessTable::new();
        let mut elf = [0u8; 2048];
        let n = build_elf64_program(
            ElfProgramKind::CpuBoundWorker { iterations: 2 },
            3,
            &mut elf,
        );
        let (_pid_a, slot_a) = table
            .spawn_elf64(&elf[..n], SVC_CAP_IPC, 3, None, &mut arena)
            .unwrap();
        let (pid_b, slot_b) = table
            .spawn_elf64(&elf[..n], SVC_CAP_IPC, 4, None, &mut arena)
            .unwrap();

        // 1. Leave only 2 free frames in `arena`, then request a 3-page `PROC_SYS_BRK` growth:
        //    must return `-PROC_ENOMEM` and roll back the 2 partially allocated frames!
        let mut parked = alloc::vec::Vec::new();
        while arena.allocated_count() + 2 < 64 {
            parked.push(arena.alloc_zeroed_frame().unwrap());
        }
        let used_before_brk = arena.allocated_count();
        let heap_base = table.procs[slot_a].vm.heap_base_va();
        let mut tf_brk = table.procs[slot_a].trap_frame;
        tf_brk.rax = PROC_SYS_BRK;
        tf_brk.rdi = heap_base + 3 * 4096;
        let _ = table.handle_syscall(slot_a, tf_brk, 0, 2_000, &mut arena);
        assert_eq!(table.procs[slot_a].trap_frame.rax, (-PROC_ENOMEM) as u64);
        assert_eq!(
            table.procs[slot_a].vm.heap_pages_mapped, 0,
            "failed PROC_SYS_BRK left partial heap_pages_mapped > 0"
        );
        assert_eq!(
            arena.allocated_count(),
            used_before_brk,
            "failed PROC_SYS_BRK leaked physical frames"
        );
        assert_eq!(table.procs[slot_a].vm.heap_page_pa(0), 0);
        assert_eq!(
            arena.read_frame_u64_at(table.procs[slot_a].vm.pt_pa, PROC_HEAP_FIRST_PT),
            0,
            "failed PROC_SYS_BRK left dangling user PTE"
        );
        for pa in parked {
            arena.free_zeroed_frame(pa);
        }

        // 2. `PROC_SYS_IPC_RECV` with valid `ptr_va` and invalid `tag_out_va` must return `-EFAULT`
        //    WITHOUT overwriting the user buffer at `ptr_va`!
        let tx_va_a = table.procs[slot_a].vm.base_va + 0x3000;
        let rx_va_b = table.procs[slot_b].vm.base_va + 0x3040;
        table
            .write_user_bytes(slot_a, tx_va_a, &[0x7Au8; 16], &mut arena)
            .unwrap();
        table
            .write_user_bytes(slot_b, rx_va_b, &[0xC3u8; 16], &mut arena)
            .unwrap();

        let mut tf_send = table.procs[slot_a].trap_frame;
        tf_send.rax = PROC_SYS_IPC_SEND;
        tf_send.rdi = pid_b as u64;
        tf_send.rsi = 0x55;
        tf_send.rdx = tx_va_a;
        tf_send.r10 = 16;
        let _ = table.handle_syscall(slot_a, tf_send, 0, 2_001, &mut arena);
        assert_eq!(table.procs[slot_a].trap_frame.rax, 16);

        let mut tf_recv = table.procs[slot_b].trap_frame;
        tf_recv.rax = PROC_SYS_IPC_RECV;
        tf_recv.rdi = rx_va_b;
        tf_recv.rsi = 16;
        tf_recv.rdx = 0xDEAD_0000_0000; // unmapped `tag_out_va`!
        let _ = table.handle_syscall(slot_b, tf_recv, 0, 2_002, &mut arena);
        assert_eq!(table.procs[slot_b].trap_frame.rax, (-14i64) as u64);
        assert_eq!(table.procs[slot_b].inbox_len, 1);
        let mut rx_after = [0u8; 16];
        table
            .read_user_bytes(slot_b, rx_va_b, &mut rx_after, &mut arena)
            .unwrap();
        assert_eq!(
            rx_after,
            [0xC3u8; 16],
            "PROC_SYS_IPC_RECV overwrote ptr_va before validating tag_out_va"
        );

        // 3. Out-of-bounds `slot` passed to `handle_syscall` must not panic.
        let _ = table.handle_syscall(999, tf_recv, 0, 2_003, &mut arena);
    }

    #[test]
    fn low2_handle_syscall_ignores_poisoned_runtime_cap_table_across_colliding_64_proc_slots() {
        extern crate std;
        use crate::syscall::{get_task_cap_mask, set_task_cap_mask, SYS_OPEN};

        // Dedicated slot 31 (`31 % 32 == 31` and `63 % 32 == 31` collide in the old 32-slot table!).
        let cap_slot = 31u64;
        struct Restore(u64);
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = set_task_cap_mask(self.0, u64::MAX);
            }
        }
        let _restore = Restore(cap_slot);

        let mut arena = HostFrameArena::new(2048);
        let mut table = ProcessTable::new();
        let mut elf = [0u8; 2048];
        let n = build_elf64_program(ElfProgramKind::CpuBoundWorker { iterations: 2 }, 1, &mut elf);

        // Fill all 64 slots so slot 31 gets `FS_BYPASS` and colliding slot 63 gets `0`!
        for s in 0..MAX_PROCS {
            let caps = if s == 31 {
                cuttle_contracts::caps::FS_BYPASS
            } else {
                0
            };
            let (_pid, got_slot) = table
                .spawn_elf64(&elf[..n], caps, s as u64, None, &mut arena)
                .expect("spawn 64 procs");
            assert_eq!(got_slot, s);
        }

        // Poison RUNTIME_CAP_TABLE[31] = 0: slot 31 (with FS_BYPASS) MUST still pass cap gate -> ENOENT!
        set_task_cap_mask(cap_slot, 0).unwrap();
        let mut tf31 = table.procs[31].trap_frame;
        tf31.rax = SYS_OPEN;
        tf31.rdi = 0x1000;
        tf31.rsi = 4;
        let _ = table.handle_syscall(31, tf31, 0, 100, &mut arena);
        assert_eq!(
            table.procs[31].trap_frame.rax,
            (-(Errno::ENOENT as i64)) as u64,
            "slot 31 with FS_BYPASS must not be blocked by RUNTIME_CAP_TABLE[31] == 0"
        );
        assert_eq!(get_task_cap_mask(cap_slot), Ok(0));

        // Poison RUNTIME_CAP_TABLE[31] = u64::MAX: colliding slot 63 (with cap=0) MUST fail with -EPERM!
        set_task_cap_mask(cap_slot, u64::MAX).unwrap();
        let mut tf63 = table.procs[63].trap_frame;
        tf63.rax = SYS_OPEN;
        tf63.rdi = 0x1000;
        tf63.rsi = 4;
        let _ = table.handle_syscall(63, tf63, 15, 101, &mut arena);
        assert_eq!(
            table.procs[63].trap_frame.rax,
            (-(Errno::EPERM as i64)) as u64,
            "colliding slot 63 with cap=0 must be refused even when RUNTIME_CAP_TABLE[31] == u64::MAX"
        );
        assert_eq!(get_task_cap_mask(cap_slot), Ok(u64::MAX));

        // Multi-threaded cross-CPU stress on colliding slots 0 & 32 across independent ProcessTables:
        set_task_cap_mask(cap_slot, 0x1357_9BDF_2468_ACE0).unwrap();
        let mut handles = std::vec::Vec::new();
        for t in 0..4usize {
            let elf_copy = elf;
            handles.push(std::thread::spawn(move || {
                let mut local_arena = HostFrameArena::new(128);
                let mut local_table = ProcessTable::new();
                let caps = if (t % 2) == 0 {
                    cuttle_contracts::caps::FS_BYPASS
                } else {
                    0
                };
                let (_pid, slot) = local_table
                    .spawn_elf64(&elf_copy[..n], caps, t as u64, None, &mut local_arena)
                    .unwrap();
                for iter in 0..500u64 {
                    let mut tf = local_table.procs[slot].trap_frame;
                    tf.rax = SYS_OPEN;
                    tf.rdi = 0x1000;
                    tf.rsi = 4;
                    let _ = local_table.handle_syscall(slot, tf, (t as u8) + 8, iter, &mut local_arena);
                    let expected = if (t % 2) == 0 {
                        (-(Errno::ENOENT as i64)) as u64
                    } else {
                        (-(Errno::EPERM as i64)) as u64
                    };
                    assert_eq!(local_table.procs[slot].trap_frame.rax, expected);
                }
            }));
        }
        for h in handles {
            h.join().expect("thread panicked");
        }
        assert_eq!(
            get_task_cap_mask(cap_slot),
            Ok(0x1357_9BDF_2468_ACE0),
            "concurrent handle_syscall calls must never touch RUNTIME_CAP_TABLE"
        );
    }

    #[test]
    fn scale_64_concurrent_processes_and_32_cpu_affinity_masks() {
        let mut arena = HostFrameArena::new(2048);
        let mut table = ProcessTable::new();
        let mut elf = [0u8; 2048];
        let n = build_elf64_program(ElfProgramKind::CpuBoundWorker { iterations: 2 }, 5, &mut elf);

        // Spawn all 64 simultaneous Ring-3 processes (PML4 slots 96..160).
        let mut slots = alloc::vec::Vec::new();
        for i in 0..MAX_PROCS {
            let (_pid, slot) = table
                .spawn_elf64(&elf[..n], CAP_ALL, i as u64, None, &mut arena)
                .expect("64 concurrent processes must spawn");
            assert_eq!(table.procs[slot].vm.pml4_slot(), PROC_PML4_BASE_SLOT + i);
            assert!(table.procs[slot].vm.pml4_slot() < 256);
            slots.push(slot);
        }
        assert_eq!(
            table.spawn_elf64(&elf[..n], CAP_ALL, 99, None, &mut arena),
            Err(ProcError::ProcessTableFull)
        );

        // Verify 32-CPU affinity masks (CPU 0, CPU 15, CPU 31) and reject cpu_id >= 32!
        table.procs[slots[0]].cpu_affinity_mask = 1u32 << 31;
        table.procs[slots[1]].cpu_affinity_mask = 1u32 << 15;
        for &s in &slots[2..] {
            table.procs[s].cpu_affinity_mask = 1u32 << 0;
        }
        assert_eq!(table.claim_next_ready(32), None, "cpu_id >= 32 must fail closed");
        assert_eq!(table.claim_next_ready(31), Some(slots[0]));
        assert_eq!(table.procs[slots[0]].cpu_mask_seen, 1u32 << 31);
        assert_eq!(table.claim_next_ready(15), Some(slots[1]));
        assert_eq!(table.procs[slots[1]].cpu_mask_seen, 1u32 << 15);
        assert_eq!(table.claim_next_ready(31), None);

        // Clean exit of all 64 processes frees 100% of frames.
        for &s in &slots {
            let mut tf = table.procs[s].trap_frame;
            tf.rax = SYS_EXIT;
            tf.rdi = 0;
            assert_eq!(
                table.handle_syscall(s, tf, 0, 10, &mut arena),
                SyscallStepOutcome::Exited(0)
            );
        }
        assert_eq!(arena.allocated_count(), 0);
    }

    #[test]
    fn large_2mib_elf_4mib_brk_heap_quota_and_kernel_reserve_oom_rollback() {
        // 1. Synthesize a valid 2 MiB multi-segment ELF64 image (> 1 MiB -> uses `PD[3..5)` extended window!).
        let mut big_elf = alloc::vec![0u8; 0x1000];
        let mut small = [0u8; 2048];
        let _ = build_elf64_program(ElfProgramKind::CpuBoundWorker { iterations: 2 }, 1, &mut small);
        big_elf[..2048].copy_from_slice(&small);
        // Stretch PT_LOAD[2] (`.data/.bss` at vaddr `0x3000`) to `memsz = 0x20_0000` (2 MiB -> total rel_end = 0x20_3000 > 1 MiB!).
        let ph2_memsz_off = ELF_EHDR_LEN + 2 * ELF_PHDR_LEN + 40;
        big_elf[ph2_memsz_off..ph2_memsz_off + 8].copy_from_slice(&(0x0020_0000u64).to_le_bytes());

        let mut arena = HostFrameArena::new(4096);
        let mut table = ProcessTable::new();
        let (_pid, slot) = table
            .spawn_elf64(&big_elf, CAP_ALL, 1, None, &mut arena)
            .expect("2 MiB ELF64 image must load via PD[3..5) extended ELF window");
        assert_eq!(table.procs[slot].vm.elf_base_va, table.procs[slot].vm.elf_ext_base_va());
        assert_ne!(table.procs[slot].vm.pt_elf_ext_pa[0], 0);
        assert_ne!(table.procs[slot].vm.pt_elf_ext_pa[1], 0);

        // Read/write near the top of the 2 MiB `.bss` segment!
        let high_bss_va = table.procs[slot].vm.elf_base_va + 0x20_2000;
        table
            .write_user_bytes(slot, high_bss_va, b"2MIB-ELF", &mut arena)
            .expect("write near top of 2 MiB ELF .bss");
        let mut rb = [0u8; 8];
        table
            .read_user_bytes(slot, high_bss_va, &mut rb, &arena)
            .unwrap();
        assert_eq!(&rb, b"2MIB-ELF");

        // Clean exit frees 100% of frames (including `pt_elf_ext_pa[0..2]`).
        let mut tf = table.procs[slot].trap_frame;
        tf.rax = SYS_EXIT;
        tf.rdi = 0;
        assert_eq!(
            table.handle_syscall(slot, tf, 0, 1, &mut arena),
            SyscallStepOutcome::Exited(0)
        );
        assert_eq!(arena.allocated_count(), 0);

        // 2. Grow `PROC_SYS_BRK` across `PD[0]` (240 pages) -> `PD[1]` (512) -> `PD[2]` (272) = full 4 MiB heap!
        let mut elf = [0u8; 2048];
        let n = build_elf64_program(ElfProgramKind::CpuBoundWorker { iterations: 2 }, 2, &mut elf);
        let (_pid_h, hslot) = table
            .spawn_elf64(&elf[..n], CAP_ALL, 2, None, &mut arena)
            .unwrap();
        let heap_base = table.procs[hslot].vm.heap_base_va();
        let full_4mib = heap_base + (PROC_MAX_HEAP_PAGES as u64) * 4096;
        let mut tf_h = table.procs[hslot].trap_frame;
        tf_h.rax = PROC_SYS_BRK;
        tf_h.rdi = full_4mib;
        let _ = table.handle_syscall(hslot, tf_h, 0, 2, &mut arena);
        assert_eq!(table.procs[hslot].trap_frame.rax, full_4mib);
        assert_eq!(table.procs[hslot].vm.heap_pages_mapped, PROC_MAX_HEAP_PAGES);
        assert_ne!(table.procs[hslot].vm.pt_heap_ext_pa[0], 0);
        assert_ne!(table.procs[hslot].vm.pt_heap_ext_pa[1], 0);

        // Write & read across PD[0], PD[1], and PD[2] heap boundaries!
        for &pg in &[0usize, PROC_HEAP_PD0_PAGES, PROC_HEAP_PD0_PAGES + 512, PROC_MAX_HEAP_PAGES - 1] {
            let va = heap_base + (pg as u64) * 4096;
            let tag = (pg as u64).to_le_bytes();
            table.write_user_bytes(hslot, va, &tag, &mut arena).unwrap();
            let mut got = [0u8; 8];
            table.read_user_bytes(hslot, va, &mut got, &arena).unwrap();
            assert_eq!(got, tag);
        }

        // Shrink back to `heap_base` -> reclaims both `pt_heap_ext_pa[0..2]` cleanly!
        tf_h = table.procs[hslot].trap_frame;
        tf_h.rax = PROC_SYS_BRK;
        tf_h.rdi = heap_base;
        let _ = table.handle_syscall(hslot, tf_h, 0, 3, &mut arena);
        assert_eq!(table.procs[hslot].vm.heap_pages_mapped, 0);
        assert_eq!(table.procs[hslot].vm.pt_heap_ext_pa, [0, 0]);
        assert_eq!(arena.allocated_count(), 16);

        // 3. Enforce per-process `frame_quota` strictly with 0 leaked frames on rollback!
        table.set_frame_quota(hslot, 20); // 16 core + max 4 extra frames!
        tf_h = table.procs[hslot].trap_frame;
        tf_h.rax = PROC_SYS_BRK;
        tf_h.rdi = heap_base + 5 * 4096; // needs 5 > 4 remaining quota!
        let _ = table.handle_syscall(hslot, tf_h, 0, 4, &mut arena);
        assert_eq!(table.procs[hslot].trap_frame.rax, (-PROC_ENOMEM) as u64);
        assert_eq!(arena.allocated_count(), 16, "quota OOM must roll back all partial frames");

        // 4. Enforce global `MIN_KERNEL_FREE_FRAMES` Ring-0 reservation floor + `try_reclaim_on_oom()`!
        let mut res_arena = HostFrameArena::new_with_reserve(MIN_KERNEL_FREE_FRAMES + 24);
        let mut res_table = ProcessTable::new();
        let (_rp, rslot) = res_table
            .spawn_elf64(&elf[..n], CAP_ALL, 3, None, &mut res_arena)
            .expect("spawn leaving 8 frames above reserve must succeed");
        let rheap = res_table.procs[rslot].vm.heap_base_va();
        let mut tf_r = res_table.procs[rslot].trap_frame;
        tf_r.rax = PROC_SYS_BRK;
        tf_r.rdi = rheap + 12 * 4096; // would dip below MIN_KERNEL_FREE_FRAMES!
        let _ = res_table.handle_syscall(rslot, tf_r, 0, 5, &mut res_arena);
        assert_eq!(res_table.procs[rslot].trap_frame.rax, (-PROC_ENOMEM) as u64);
        assert!(
            res_arena.pmm.stats().free_frames >= MIN_KERNEL_FREE_FRAMES,
            "Ring-3 growth must never breach MIN_KERNEL_FREE_FRAMES reserve"
        );
        assert!(res_arena.reclaim_calls > 0, "OOM path must invoke try_reclaim_on_oom()");
    }

    #[test]
    fn enterprise_syscalls_spawn_waitpid_pipe_dup2_mmap_wx_and_cap_drop() {
        let mut arena = HostFrameArena::new(2048);
        let mut table = ProcessTable::new();
        let mut parent_elf = [0u8; 2048];
        let mut child_elf = [0u8; 2048];
        let p_len = build_elf64_program(ElfProgramKind::EnterpriseParentSuite, 11, &mut parent_elf);
        let c_len = build_elf64_program(ElfProgramKind::EnterpriseChildWorker, 12, &mut child_elf);

        let (parent_pid, pslot) = table
            .spawn_elf64(
                &parent_elf[..p_len],
                SVC_CAP_EXEC | SVC_CAP_IPC,
                11,
                None,
                &mut arena,
            )
            .expect("EnterpriseParentSuite ELF must validate & spawn");
        let ipc_va = table.procs[pslot].vm.ipc_page_va();
        table
            .write_user_bytes(pslot, ipc_va, &child_elf[..c_len], &mut arena)
            .unwrap();

        // 1. `PROC_SYS_MMAP` strict `W^X` refusal (`PROT_WRITE | PROT_EXEC -> -EPERM`), RW map, read/write, `munmap`!
        let mut tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_MMAP;
        tf.rdi = 0;
        tf.rsi = 4096;
        tf.rdx = PROT_READ | PROT_WRITE | PROT_EXEC;
        tf.r10 = MAP_PRIVATE | MAP_ANONYMOUS;
        let _ = table.handle_syscall(pslot, tf, 0, 1, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, (-(Errno::EPERM as i64)) as u64);

        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_MMAP;
        tf.rdi = 0;
        tf.rsi = 8192;
        tf.rdx = PROT_READ | PROT_WRITE;
        tf.r10 = MAP_PRIVATE | MAP_ANONYMOUS;
        let _ = table.handle_syscall(pslot, tf, 0, 2, &mut arena);
        let map_va = table.procs[pslot].trap_frame.rax;
        assert_eq!(map_va, table.procs[pslot].vm.mmap_base_va());
        table
            .write_user_bytes(pslot, map_va + 4096, b"MMAP-OK!", &mut arena)
            .unwrap();
        let mut mb = [0u8; 8];
        table.read_user_bytes(pslot, map_va + 4096, &mut mb, &arena).unwrap();
        assert_eq!(&mb, b"MMAP-OK!");

        // `munmap` targeting ELF/stack/KPTI outside `PD[5..7)` MUST fail with `-EINVAL`!
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_MUNMAP;
        tf.rdi = table.procs[pslot].vm.base_va + 0x1000;
        tf.rsi = 4096;
        let _ = table.handle_syscall(pslot, tf, 0, 3, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, (-(Errno::EINVAL as i64)) as u64);

        // Valid `munmap` frees frames AND empty `pt_mmap_pa[0]`!
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_MUNMAP;
        tf.rdi = map_va;
        tf.rsi = 8192;
        let _ = table.handle_syscall(pslot, tf, 0, 4, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, 0);
        assert_eq!(table.procs[pslot].vm.pt_mmap_pa, [0, 0]);
        assert_eq!(table.procs[pslot].vm.mmap_pages_mapped, 0);
        assert_eq!(arena.allocated_count(), 16);

        // 2. `PROC_SYS_PIPE` + `PROC_SYS_DUP2` + `SYS_WRITE`/`SYS_READ` + `-EAGAIN`/`-EPIPE`/EOF!
        let scratch = table.procs[pslot].vm.base_va + 0x3020;
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_PIPE;
        tf.rdi = scratch;
        let _ = table.handle_syscall(pslot, tf, 0, 5, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, 0);
        assert_eq!(table.open_pipe_count(), 1);
        let mut fds_b = [0u8; 8];
        table.read_user_bytes(pslot, scratch, &mut fds_b, &arena).unwrap();
        let rd_fd = i32::from_le_bytes([fds_b[0], fds_b[1], fds_b[2], fds_b[3]]) as u64;
        let wr_fd = i32::from_le_bytes([fds_b[4], fds_b[5], fds_b[6], fds_b[7]]) as u64;

        // Reading empty open pipe returns `-EAGAIN (-11)`.
        tf = table.procs[pslot].trap_frame;
        tf.rax = SYS_READ;
        tf.rdi = rd_fd;
        tf.rsi = scratch + 16;
        tf.rdx = 4;
        let _ = table.handle_syscall(pslot, tf, 0, 6, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, (-(Errno::EAGAIN as i64)) as u64);

        // `dup2(rd_fd, 0)` + write `"CTTL"` -> child inherits pipe via `SPAWN_INHERIT_FDS`!
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_DUP2;
        tf.rdi = rd_fd;
        tf.rsi = 0;
        let _ = table.handle_syscall(pslot, tf, 0, 7, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, 0);

        table.write_user_bytes(pslot, scratch + 16, b"CTTL", &mut arena).unwrap();
        tf = table.procs[pslot].trap_frame;
        tf.rax = SYS_WRITE;
        tf.rdi = wr_fd;
        tf.rsi = scratch + 16;
        tf.rdx = 4;
        let _ = table.handle_syscall(pslot, tf, 0, 8, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, 4);

        // 3. `PROC_SYS_SPAWN`: reject escalation (`CAP_ALL` > parent caps) -> `-EPERM`, oversized -> `-E2BIG`!
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_SPAWN;
        tf.rdi = ipc_va;
        tf.rsi = c_len as u64;
        tf.rdx = u64::MAX; // escalation attempt!
        tf.r10 = 0;
        let _ = table.handle_syscall(pslot, tf, 0, 9, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, (-(Errno::EPERM as i64)) as u64);

        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_SPAWN;
        tf.rdi = ipc_va;
        tf.rsi = (PROC_MAX_SPAWN_ELF_BYTES as u64) + 1; // oversized!
        tf.rdx = 0;
        tf.r10 = 0;
        let _ = table.handle_syscall(pslot, tf, 0, 10, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, (-PROC_E2BIG) as u64);

        // Valid attenuated `PROC_SYS_SPAWN` with `child_cap_mask = 0` and `SPAWN_INHERIT_FDS`!
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_SPAWN;
        tf.rdi = ipc_va;
        tf.rsi = c_len as u64;
        tf.rdx = 0;
        tf.r10 = SPAWN_INHERIT_FDS;
        let _ = table.handle_syscall(pslot, tf, 0, 11, &mut arena);
        let child_pid = table.procs[pslot].trap_frame.rax as u32;
        assert!(child_pid >= 100 && child_pid != parent_pid);
        let cslot = table.slot_by_pid(child_pid).expect("child must exist");
        assert_eq!(table.procs[cslot].parent_pid, parent_pid);
        assert_eq!(table.procs[cslot].cap_mask, 0);

        // 4. `PROC_SYS_WAITPID(WNOHANG)` returns `0` while child alive; child reads pipe `"CTTL"` & exits `37`!
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_WAITPID;
        tf.rdi = child_pid as u64;
        tf.rsi = scratch + 24;
        tf.rdx = WNOHANG;
        let _ = table.handle_syscall(pslot, tf, 0, 12, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, 0);

        let c_scratch = table.procs[cslot].vm.base_va + 0x3020;
        let mut ctf = table.procs[cslot].trap_frame;
        ctf.rax = SYS_READ;
        ctf.rdi = 0;
        ctf.rsi = c_scratch;
        ctf.rdx = 4;
        let _ = table.handle_syscall(cslot, ctf, 1, 13, &mut arena);
        assert_eq!(table.procs[cslot].trap_frame.rax, 4);
        let mut cgot = [0u8; 4];
        table.read_user_bytes(cslot, c_scratch, &mut cgot, &arena).unwrap();
        assert_eq!(&cgot, b"CTTL");

        ctf = table.procs[cslot].trap_frame;
        ctf.rax = SYS_EXIT;
        ctf.rdi = 37;
        assert_eq!(
            table.handle_syscall(cslot, ctf, 1, 14, &mut arena),
            SyscallStepOutcome::Exited(37)
        );

        // Bad `status_out_va` on `waitpid` must fail `-EFAULT` WITHOUT losing the zombie child!
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_WAITPID;
        tf.rdi = child_pid as u64;
        tf.rsi = 0xDEAD_0000_0000;
        tf.rdx = 0;
        let _ = table.handle_syscall(pslot, tf, 0, 15, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, (-(Errno::EFAULT as i64)) as u64);
        assert!(table.slot_by_pid(child_pid).is_some());

        // Valid `waitpid` reaps child & delivers `(37 << 8)`!
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_WAITPID;
        tf.rdi = child_pid as u64;
        tf.rsi = scratch + 24;
        tf.rdx = 0;
        let _ = table.handle_syscall(pslot, tf, 0, 16, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, child_pid as u64);
        let mut st_b = [0u8; 4];
        table.read_user_bytes(pslot, scratch + 24, &mut st_b, &arena).unwrap();
        assert_eq!(i32::from_le_bytes(st_b), 37 << 8);
        assert!(table.slot_by_pid(child_pid).is_none());

        // Second `waitpid` returns `-ECHILD (-10)`.
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_WAITPID;
        tf.rdi = (-1i64) as u64;
        tf.rsi = scratch + 24;
        tf.rdx = 0;
        let _ = table.handle_syscall(pslot, tf, 0, 17, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, (-PROC_ECHILD) as u64);

        // Close both reader FDs (`0` and `rd_fd`), then writing to `wr_fd` returns `-EPIPE (-32)`!
        for fd in [0u64, rd_fd] {
            tf = table.procs[pslot].trap_frame;
            tf.rax = SYS_CLOSE;
            tf.rdi = fd;
            let _ = table.handle_syscall(pslot, tf, 0, 18, &mut arena);
            assert_eq!(table.procs[pslot].trap_frame.rax, 0);
        }
        tf = table.procs[pslot].trap_frame;
        tf.rax = SYS_WRITE;
        tf.rdi = wr_fd;
        tf.rsi = scratch + 16;
        tf.rdx = 4;
        let _ = table.handle_syscall(pslot, tf, 0, 19, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, (-PROC_EPIPE) as u64);

        // 5. `PROC_SYS_CAP_DROP` monotonic attenuation & escalation refusal!
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_CAP_DROP;
        tf.rdi = SVC_CAP_IPC; // drop SVC_CAP_EXEC, keep SVC_CAP_IPC
        let _ = table.handle_syscall(pslot, tf, 0, 20, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, 0);

        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_CAP_GET;
        let _ = table.handle_syscall(pslot, tf, 0, 21, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, SVC_CAP_IPC);

        // Re-adding dropped `SVC_CAP_EXEC` fails `-EPERM`, and `PROC_SYS_SPAWN` fails `-EPERM`!
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_CAP_DROP;
        tf.rdi = SVC_CAP_IPC | SVC_CAP_EXEC;
        let _ = table.handle_syscall(pslot, tf, 0, 22, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, (-(Errno::EPERM as i64)) as u64);

        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_SPAWN;
        tf.rdi = ipc_va;
        tf.rsi = c_len as u64;
        tf.rdx = 0;
        tf.r10 = 0;
        let _ = table.handle_syscall(pslot, tf, 0, 23, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, (-(Errno::EPERM as i64)) as u64);

        // Parent exit auto-closes `wr_fd` -> 0 open pipes & 0 leaked frames!
        tf = table.procs[pslot].trap_frame;
        tf.rax = SYS_EXIT;
        tf.rdi = 88;
        assert_eq!(
            table.handle_syscall(pslot, tf, 0, 24, &mut arena),
            SyscallStepOutcome::Exited(88)
        );
        assert_eq!(table.open_pipe_count(), 0, "exit must auto-close all pipe FDs");
        assert_eq!(arena.allocated_count(), 0, "exit must reclaim 100% of frames");
    }

    #[test]
    fn verifier2_regressions_waitpid_u64_spawn_efault_and_et_exec_load_bias() {
        let mut arena = HostFrameArena::new(2048);
        let mut table = ProcessTable::new();
        let mut parent_elf = [0u8; 2048];
        let mut child_elf = [0u8; 2048];
        let p_len = build_elf64_program(ElfProgramKind::EnterpriseParentSuite, 21, &mut parent_elf);
        let c_len = build_elf64_program(ElfProgramKind::EnterpriseChildWorker, 22, &mut child_elf);

        let (_parent_pid, pslot) = table
            .spawn_elf64(
                &parent_elf[..p_len],
                SVC_CAP_EXEC | SVC_CAP_IPC,
                21,
                None,
                &mut arena,
            )
            .expect("parent must spawn");
        let ipc_va = table.procs[pslot].vm.ipc_page_va();
        table
            .write_user_bytes(pslot, ipc_va, &child_elf[..c_len], &mut arena)
            .unwrap();

        // Regression 2: `PROC_SYS_SPAWN` with unmapped `elf_ptr` and `4 MiB` length MUST reject
        // with `-EFAULT` BEFORE allocating any kernel heap buffer and without leaking frames.
        let frames_before_spawn = arena.allocated_count();
        let mut tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_SPAWN;
        tf.rdi = 0x0000_0000_DEAD_0000;
        tf.rsi = PROC_MAX_SPAWN_ELF_BYTES as u64;
        tf.rdx = 0;
        tf.r10 = 0;
        let _ = table.handle_syscall(pslot, tf, 0, 1, &mut arena);
        assert_eq!(
            table.procs[pslot].trap_frame.rax,
            (-(Errno::EFAULT as i64)) as u64,
            "unmapped 4 MiB spawn pointer must fail closed with -EFAULT"
        );
        assert_eq!(arena.allocated_count(), frames_before_spawn);

        // Regression 1: `PROC_SYS_WAITPID` with `target_arg > u32::MAX` (`1 << 32`, `u32::MAX + 1`)
        // MUST fail closed with `-PROC_ECHILD` and MUST NOT match or reap an exited child!
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_SPAWN;
        tf.rdi = ipc_va;
        tf.rsi = c_len as u64;
        tf.rdx = 0;
        tf.r10 = 0;
        let _ = table.handle_syscall(pslot, tf, 0, 2, &mut arena);
        let child_pid = table.procs[pslot].trap_frame.rax as u32;
        let cslot = table.slot_by_pid(child_pid).expect("child slot must exist");

        let mut ctf = table.procs[cslot].trap_frame;
        ctf.rax = SYS_EXIT;
        ctf.rdi = 42;
        assert_eq!(
            table.handle_syscall(cslot, ctf, 0, 3, &mut arena),
            SyscallStepOutcome::Exited(42)
        );
        assert_eq!(table.procs[cslot].state, ProcState::Exited);

        let status_va = table.procs[pslot].vm.base_va + 0x3020;
        for bad_pid in [1u64 << 32, (u32::MAX as u64) + 1, i64::MAX as u64] {
            tf = table.procs[pslot].trap_frame;
            tf.rax = PROC_SYS_WAITPID;
            tf.rdi = bad_pid;
            tf.rsi = status_va;
            tf.rdx = 0;
            let _ = table.handle_syscall(pslot, tf, 0, 4, &mut arena);
            assert_eq!(
                table.procs[pslot].trap_frame.rax,
                (-PROC_ECHILD) as u64,
                "waitpid({bad_pid:#x}) must reject PID > u32::MAX with -ECHILD"
            );
            assert_eq!(
                table.procs[cslot].state,
                ProcState::Exited,
                "waitpid({bad_pid:#x}) must NOT reap unrelated exited child"
            );
        }

        // Exact child PID still reaps cleanly afterwards.
        tf = table.procs[pslot].trap_frame;
        tf.rax = PROC_SYS_WAITPID;
        tf.rdi = child_pid as u64;
        tf.rsi = status_va;
        tf.rdx = 0;
        let _ = table.handle_syscall(pslot, tf, 0, 5, &mut arena);
        assert_eq!(table.procs[pslot].trap_frame.rax, child_pid as u64);
        assert_eq!(table.procs[cslot].state, ProcState::Unused);

        // Exit parent so slot 0 is free for deterministic `ET_EXEC` address checks.
        tf = table.procs[pslot].trap_frame;
        tf.rax = SYS_EXIT;
        tf.rdi = 0;
        assert_eq!(
            table.handle_syscall(pslot, tf, 0, 6, &mut arena),
            SyscallStepOutcome::Exited(0)
        );
        table.free_reaped_slot(pslot);
        assert_eq!(arena.allocated_count(), 0);

        // Regression 3a: `ET_EXEC` (`<= 1 MiB`) linked at `slot_elf_ext_va` MUST map at
        // `slot_elf_ext_va` (NOT relocated down to `slot_base_va`).
        let slot0_base_va = (PROC_PML4_BASE_SLOT as u64) << 39;
        let slot0_ext_va = slot0_base_va + (PROC_ELF_EXT_FIRST_PD as u64) * 0x0020_0000;
        let make_et_exec = |base: u64, data_memsz: u64| -> Vec<u8> {
            let mut img = alloc::vec![0u8; 4096];
            img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
            img[4] = 2; // ELF64
            img[5] = 1; // LE
            img[6] = 1; // version
            img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
            img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
            img[20..24].copy_from_slice(&1u32.to_le_bytes());
            img[24..32].copy_from_slice(&(base + 0x1000).to_le_bytes()); // e_entry
            img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
            img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
            img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
            img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2
            // PT_LOAD[0]: .text RX at `base + 0x1000`
            let ph0 = 64usize;
            img[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes());
            img[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
            img[ph0 + 8..ph0 + 16].copy_from_slice(&0x200u64.to_le_bytes());
            img[ph0 + 16..ph0 + 24].copy_from_slice(&(base + 0x1000).to_le_bytes());
            img[ph0 + 24..ph0 + 32].copy_from_slice(&(base + 0x1000).to_le_bytes());
            img[ph0 + 32..ph0 + 40].copy_from_slice(&8u64.to_le_bytes());
            img[ph0 + 40..ph0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());
            img[ph0 + 48..ph0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());
            img[0x200..0x208].copy_from_slice(&[0xB8, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x90]);
            // PT_LOAD[1]: .bss RW at `base + 0x2000`
            let ph1 = 64 + 56;
            img[ph1..ph1 + 4].copy_from_slice(&1u32.to_le_bytes());
            img[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
            img[ph1 + 8..ph1 + 16].copy_from_slice(&0x300u64.to_le_bytes());
            img[ph1 + 16..ph1 + 24].copy_from_slice(&(base + 0x2000).to_le_bytes());
            img[ph1 + 24..ph1 + 32].copy_from_slice(&(base + 0x2000).to_le_bytes());
            img[ph1 + 32..ph1 + 40].copy_from_slice(&0u64.to_le_bytes());
            img[ph1 + 40..ph1 + 48].copy_from_slice(&data_memsz.to_le_bytes());
            img[ph1 + 48..ph1 + 56].copy_from_slice(&0x1000u64.to_le_bytes());
            img
        };

        let small_ext_exec = make_et_exec(slot0_ext_va, 0x1000);
        let (_ext_pid, ext_slot) = table
            .spawn_elf64(&small_ext_exec, 0, 30, None, &mut arena)
            .expect("<= 1 MiB ET_EXEC linked at slot_elf_ext_va must spawn");
        assert_eq!(ext_slot, 0);
        assert_eq!(
            table.procs[ext_slot].vm.elf_base_va, slot0_ext_va,
            "ET_EXEC linked at slot_elf_ext_va must stay mapped at slot_elf_ext_va"
        );
        assert_eq!(table.procs[ext_slot].trap_frame.rip, slot0_ext_va + 0x1000);
        assert_ne!(table.procs[ext_slot].vm.pt_elf_ext_pa[0], 0);
        let mut insn = [0u8; 8];
        table
            .read_user_bytes(ext_slot, slot0_ext_va + 0x1000, &mut insn, &arena)
            .expect("ET_EXEC code must be readable at linked slot_elf_ext_va");
        assert_eq!(&insn, &[0xB8, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x90]);
        assert!(
            table
                .read_user_bytes(ext_slot, slot0_base_va + 0x1000, &mut insn, &arena)
                .is_err(),
            "ET_EXEC linked at slot_elf_ext_va must NOT be mapped at slot_base_va"
        );
        table.procs[ext_slot].vm.release_all_frames(&mut arena);
        table.procs[ext_slot].state = ProcState::Exited;
        table.free_reaped_slot(ext_slot);
        assert_eq!(arena.allocated_count(), 0);

        // Regression 3b: `ET_EXEC` (`> 1 MiB`) linked at `slot_base_va` MUST fail closed with
        // `SegmentOutOfBounds` (never silently relocated up to `slot_elf_ext_va`) and leak 0 frames!
        let oversized_low_exec = make_et_exec(slot0_base_va, 0x0018_0000); // ends at 1.5 MiB > 1 MiB
        assert_eq!(
            table.spawn_elf64(&oversized_low_exec, 0, 31, None, &mut arena),
            Err(ProcError::SegmentOutOfBounds),
            "ET_EXEC > 1 MiB linked at slot_base_va must reject rather than silently relocate"
        );
        assert_eq!(arena.allocated_count(), 0);
    }
}

#[cfg(test)]
mod rflags_tests {
    use super::{sanitize_user_rflags, USER_RFLAGS_OWNED};

    #[test]
    fn a_resumed_process_keeps_its_status_flags_and_nothing_else() {
        const NT: u64 = 1 << 14;
        const IOPL: u64 = 3 << 12;
        const TF: u64 = 1 << 8;
        const IF: u64 = 1 << 9;
        const AC: u64 = 1 << 18;
        const RF: u64 = 1 << 16;
        const VM: u64 = 1 << 17;
        const ID: u64 = 1 << 21;

        // A fresh frame is unchanged.
        assert_eq!(sanitize_user_rflags(0x202), 0x202);
        // Interrupts cannot be left off, and bit 1 is always set.
        assert_eq!(sanitize_user_rflags(0), 0x202);
        // Every status flag and DF survive.
        assert_eq!(sanitize_user_rflags(USER_RFLAGS_OWNED), USER_RFLAGS_OWNED | 0x202);
        // Nothing a process could use against the kernel or its neighbours does.
        for hostile in [NT, IOPL, TF, AC, RF, VM, ID, u64::MAX] {
            let out = sanitize_user_rflags(hostile | 0x0C5);
            assert_eq!(
                out & (NT | IOPL | TF | AC | RF | VM | ID),
                0,
                "flag bits {hostile:#x} reached ring 3 as {out:#x}"
            );
            assert_eq!(out & IF, IF);
            assert_eq!(out & 0x0C5, 0x0C5);
            assert_eq!(out >> 22, 0);
        }
    }
}
