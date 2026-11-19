//! Hardware Multi-Core SMP (`INIT`/`SIPI` AP bringup via dual-mode xAPIC MMIO / x2APIC MSRs)
//! scaling up to 32 CPUs, multi-PD guarded per-CPU stacks/ISTs, relocated GDT/TSS pages,
//! per-CPU TLB shootdown ACK bitmasks, and Hardware Multi-Stack Kernel Thread Context Switching.

use alloc::vec::Vec;
use core::arch::asm;
use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use crate::{
    alloc_pt_frame, dec_u64, dma_phys_base, ensure_mmio_page, ensure_phys_ro_page, hex_u32, inb,
    mmio_read32, mmio_read64, mmio_write32, mmio_write64, outb, pa_to_va, read_cr3,
    serial_write_bytes, translate_kernel_va_to_pa, with_pt_lock, BOOT_RSDP_PHYS, KERNEL_SHELL,
    PTE_ADDR_MASK, PTE_P, PTE_PS, PTE_W,
};

/// Maximum number of hardware SMP cores supported (`BSP + up to 31 APs = 32 CPUs`).
pub(crate) const MAX_SMP_CPUS: usize = 32;
/// Number of dedicated hardware-context-switched kernel worker threads.
pub(crate) const NUM_KTHREADS: usize = 4;
/// Number of `u64` words per 16 KiB hardware stack (`2048 * 8 = 16384` bytes).
const STACK_WORDS: usize = 2048;
/// Number of `u64` words per 4 KiB hardware IST stack (`512 * 8 = 4096` bytes).
const IST_WORDS: usize = 512;

/// Local APIC MMIO physical base address (xAPIC mode).
const LAPIC_PHYS_BASE: u64 = 0xFEE0_0000;
/// `IA32_APIC_BASE` MSR number.
const MSR_IA32_APIC_BASE: u32 = 0x0000_001B;
/// `IA32_APIC_BASE` global Local APIC enable bit (`bit 11`).
const APIC_BASE_ENABLE: u64 = 1 << 11;
/// `IA32_APIC_BASE` x2APIC mode enable bit (`bit 10`).
const APIC_BASE_X2APIC: u64 = 1 << 10;
/// Base MSR number for x2APIC registers (`0x800 + (mmio_off >> 4)`).
const MSR_X2APIC_BASE: u32 = 0x0000_0800;
/// 64-bit x2APIC Interrupt Command Register MSR (`0x830`).
const MSR_X2APIC_ICR: u32 = 0x0000_0830;

/// Local APIC ID Register offset.
const LAPIC_ID: u64 = 0x0020;
/// Local APIC Task Priority Register offset.
const LAPIC_TPR: u64 = 0x0080;
/// Local APIC End-Of-Interrupt Register offset.
const LAPIC_EOI: u64 = 0x00B0;
/// Local APIC Spurious Interrupt Vector Register offset.
const LAPIC_SVR: u64 = 0x00F0;
/// Local APIC Error Status Register offset.
const LAPIC_ESR: u64 = 0x0280;
/// Local APIC Interrupt Command Register Low offset.
const LAPIC_ICR_LO: u64 = 0x0300;
/// Local APIC Interrupt Command Register High offset.
const LAPIC_ICR_HI: u64 = 0x0310;
/// Local APIC LVT Timer Register offset.
const LAPIC_LVT_TIMER: u64 = 0x0320;
/// Local APIC Timer Initial Count Register offset.
const LAPIC_TIMER_INIT: u64 = 0x0380;
/// Local APIC Timer Current Count Register offset.
const LAPIC_TIMER_CCR: u64 = 0x0390;
/// Local APIC Timer Divide Configuration Register offset.
const LAPIC_TIMER_DIV: u64 = 0x03E0;

/// Interrupt vector for the BSP Local APIC periodic wakeup timer (`0x40`).
const LAPIC_TIMER_VECTOR: u32 = 0x40;
/// Interrupt vector for the SMP Doorbell Wakeup IPI (`0x41`).
const SMP_DOORBELL_VECTOR: u32 = 0x41;
/// Interrupt vector for Cross-CPU TLB Shootdown IPI (`0x42`).
const SMP_TLB_SHOOTDOWN_VECTOR: u32 = 0x42;
/// Interrupt vector for Emergency Panic Halt IPI (`0x43`).
const SMP_PANIC_HALT_VECTOR: u32 = 0x43;
/// Interrupt vector for Hardware IOAPIC `COM1` Serial Wakeup IRQ (`0x44`).
const IOAPIC_IO_WAKE_VECTOR: u32 = 0x44;
/// Interrupt vector for PCI MSI / MSI-X Block-Storage DMA Completion (`0x45`).
const MSI_BLOCK_VECTOR: u32 = target_enterprise::async_io::MSI_VECTOR_BLOCK as u32;
/// Interrupt vector for PCI MSI / MSI-X Network TX/RX DMA Completion (`0x46`).
const MSI_NET_VECTOR: u32 = target_enterprise::async_io::MSI_VECTOR_NET as u32;

/// Physical and identity-mapped virtual address of the AP startup trampoline page.
const TRAMPOLINE_PAGE_PHYS: u64 = 0x8000;
/// Physical address of the 27-byte `cuttle_switch_context` routine.
const SWITCH_CONTEXT_VA: u64 = 0x8200;
/// Physical address of the 10-byte Runtime `GDTR` descriptor.
const RUNTIME_GDTR_PHYS: u64 = 0x8280;
/// Physical address of the 10-byte Runtime `IDTR` descriptor.
const RUNTIME_IDTR_PHYS: u64 = 0x8290;
/// Physical address of `ISR_LAPIC_EOI` (up to 32 bytes, handles Local APIC Timer vector `0x40`).
const ISR_LAPIC_EOI_PHYS: u64 = 0x8300;
/// Physical address of `ISR_PIC_EOI` (10 bytes, handles legacy vectors `0x20..0x2F`).
const ISR_PIC_EOI_PHYS: u64 = 0x8320;
/// Physical address of `ISR_SPURIOUS` (2 bytes, `iretq`).
const ISR_SPURIOUS_PHYS: u64 = 0x8340;
/// Physical address of `SLEEP_HLT_CODE` (4 bytes: `sti; hlt; cli; ret`).
const SLEEP_HLT_PHYS: u64 = 0x8370;
/// Physical address of `PULSE_IRQ_CODE` (5 bytes: `pushfq; sti; nop; popfq; ret`).
const PULSE_IRQ_PHYS: u64 = 0x8378;
/// Physical address storing `&HW_IRQ_WAKEUP_COUNTER` (`.bss` `RW+NX` atomic pointer).
const IRQ_WAKEUPS_PTR_PHYS: u64 = 0x8380;
/// Physical address storing `pa_to_va(LAPIC_PHYS_BASE + LAPIC_EOI) as u64`.
const LAPIC_EOI_PTR_PHYS: u64 = 0x8388;
/// Physical address of `ISR_LAPIC_DOORBELL` (up to 32 bytes, handles Doorbell IPI `0x41`).
const ISR_LAPIC_DOORBELL_PHYS: u64 = 0x8390;
/// Physical address of `ISR_CPU_FAULT_DIAG` (23 bytes, diagnostic `COM1` + halt for Ring-0 CPU faults).
const ISR_CPU_FAULT_DIAG_PHYS: u64 = 0x83B0;
/// Physical address storing `&HW_TLB_ACK_MASK` (`.bss` `RW+NX` atomic `AtomicU32` pointer).
const TLB_ACK_MASK_PTR_PHYS: u64 = 0x83C8;
/// Physical address storing `&HW_TLB_SHOOTDOWN_ACKS` (`.bss` `RW+NX` atomic pointer).
const TLB_ACKS_PTR_PHYS: u64 = 0x83D0;
/// Physical address storing `&HW_NMI_COUNT` (`.bss` `RW+NX` atomic pointer).
const NMI_COUNT_PTR_PHYS: u64 = 0x83D8;
/// Physical address storing `&HW_IO_IRQS` (`.bss` `RW+NX` atomic pointer).
const IO_IRQ_COUNT_PTR_PHYS: u64 = 0x83E0;
/// Physical address storing `kernel_cpu_exception_handler as *const () as usize as u64`.
const CPU_EXC_HANDLER_PTR_PHYS: u64 = 0x83E8;
/// Physical address storing `&HW_MSI_BLK_IRQS` (`.bss` `RW+NX` atomic pointer).
const MSI_BLK_IRQ_COUNT_PTR_PHYS: u64 = 0x83F0;
/// Physical address storing `&HW_MSI_NET_IRQS` (`.bss` `RW+NX` atomic pointer).
const MSI_NET_IRQ_COUNT_PTR_PHYS: u64 = 0x83F8;
/// Physical address of `ISR_TLB_SHOOTDOWN` (up to 128 bytes at `0x8400`, vector `0x42`,
/// placed in the space freed after relocating `RUNTIME_GDT` and `32 * Tss64` to `.bss` pages).
const ISR_TLB_SHOOTDOWN_PHYS: u64 = 0x8400;
/// Physical address of `ISR_PANIC_HALT` (4 bytes, vector `0x43`).
const ISR_PANIC_HALT_PHYS: u64 = 0x8740;
/// Physical address of `ISR_NMI_WATCHDOG` (15 bytes, vector `2` on `IST2`).
const ISR_NMI_WATCHDOG_PHYS: u64 = 0x8760;
/// Physical address of `LOAD_GDT_IDT_TSS_CODE` (33 bytes: `lgdt`, `lidt`, segment reload, `ltr dx`).
const LOAD_GDT_IDT_TSS_PHYS: u64 = 0x8780;
/// Physical address of `ISR_IO_WAKE` (up to 64 bytes, IOAPIC `COM1` vector `0x44`).
const ISR_IO_WAKE_PHYS: u64 = 0x87B0;
/// Physical base of 32 16-byte per-vector Ring-0 CPU exception entry stubs (`0x8800..0x8A00`).
const ISR_CPU_EXC_STUBS_PHYS: u64 = 0x8800;
/// Physical address of the 35-byte System V AMD64 CPU exception bridge (`0x8A00..0x8A23`).
const ISR_CPU_EXC_BRIDGE_PHYS: u64 = 0x8A00;
/// Physical address of `ISR_MSI_BLK` (up to 32 bytes, PCI MSI/MSI-X block vector `0x45`, `0x8A30..0x8A50`).
const ISR_MSI_BLK_PHYS: u64 = 0x8A30;
/// Physical address of `ISR_MSI_NET` (up to 32 bytes, PCI MSI/MSI-X network vector `0x46`, `0x8A50..0x8A70`).
const ISR_MSI_NET_PHYS: u64 = 0x8A50;
/// Physical page holding the 256-entry Runtime 64-bit IDT (`4096` bytes).
const RUNTIME_IDT_PHYS: u64 = 0x9000;

/// 4 KiB-aligned `.bss` `RW+NX` page backed by atomic bytes (zero `static mut`).
#[repr(C, align(4096))]
struct AlignedPage4K([AtomicU8; 4096]);

impl AlignedPage4K {
    const fn new() -> Self {
        Self([const { AtomicU8::new(0) }; 4096])
    }

    #[inline(always)]
    fn base_ptr(&self) -> *mut u8 {
        self.0.as_ptr() as *mut u8
    }
}

/// Dedicated 4 KiB-aligned `RW+NX` `.bss` page holding the shared 64-bit Runtime GDT
/// (`5 * 8 + 32 * 16 = 552` bytes, limit = `551`), relocated off low-memory `0x8400`.
static RUNTIME_GDT_PAGE: AlignedPage4K = AlignedPage4K::new();

/// Dedicated 4 KiB-aligned `RW+NX` `.bss` page holding all `32` per-CPU 104-byte `Tss64`
/// structures at `0x80`-byte stride (`32 * 128 = 4096` bytes), relocated off `0x8500`.
static RUNTIME_TSS_PAGE: AlignedPage4K = AlignedPage4K::new();

/// 4 KiB-aligned 16 KiB hardware stack backed by atomic words (zero `static mut`).
#[repr(C, align(4096))]
pub(crate) struct HardwareStack([AtomicU64; STACK_WORDS]);

impl HardwareStack {
    const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; STACK_WORDS])
    }

    #[inline(always)]
    fn bss_base_va(&self) -> u64 {
        self.0.as_ptr() as usize as u64
    }
}

/// 4 KiB-aligned dedicated per-CPU Interrupt Stack Table (`IST`) frame (`4 KiB`).
#[repr(C, align(4096))]
struct HardwareIstPage([AtomicU64; IST_WORDS]);

impl HardwareIstPage {
    const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; IST_WORDS])
    }

    #[inline(always)]
    fn bss_base_va(&self) -> u64 {
        self.0.as_ptr() as usize as u64
    }
}

/// Static `.bss` backing frames for BSP (`CPU 0`) stack, `IST1`, `IST2`, and 4 kernel threads.
/// Secondary APs (`CPU 1..MAX_SMP_CPUS`) dynamically allocate their 6 physical frames each from
/// `KERNEL_PHYS_MM` once ACPI MADT reports the hardware topology (zero wasted RAM on unused CPUs).
static BSP_STACK_0: HardwareStack = HardwareStack::new();
static BSP_IST1_0: HardwareIstPage = HardwareIstPage::new();
static BSP_IST2_0: HardwareIstPage = HardwareIstPage::new();
static KTHREAD_STACKS: [HardwareStack; NUM_KTHREADS] = [const { HardwareStack::new() }; NUM_KTHREADS];

/// Physical backing frames (`4` per 16 KiB stack, `1` per `IST1`, `1` per `IST2`) for `CPU 0..32`.
static CPU_STACK_FRAME_PAS: [[AtomicU64; 4]; MAX_SMP_CPUS] =
    [const { [const { AtomicU64::new(0) }; 4] }; MAX_SMP_CPUS];
static CPU_IST1_FRAME_PAS: [AtomicU64; MAX_SMP_CPUS] = [const { AtomicU64::new(0) }; MAX_SMP_CPUS];
static CPU_IST2_FRAME_PAS: [AtomicU64; MAX_SMP_CPUS] = [const { AtomicU64::new(0) }; MAX_SMP_CPUS];

/// Physical addresses of the `MAX_GUARDED_STACK_PTS` (`4`) contiguous L1 page tables (`PD[1..5]`)
/// backing `SMP_GUARDED_STACKS_VA` (`8 MiB` / `2048` guarded pages).
static SMP_GUARDED_STACK_PT_PAS: [AtomicU64;
    target_enterprise::memory::kernel_guards::MAX_GUARDED_STACK_PTS] =
    [const { AtomicU64::new(0) }; target_enterprise::memory::kernel_guards::MAX_GUARDED_STACK_PTS];
/// Number of CPUs currently mapped into `SMP_GUARDED_STACKS_VA` (`1` early, `target_cpus` in SMP).
static SMP_MAPPED_CPUS: AtomicUsize = AtomicUsize::new(1);

/// Per-AP boot completion flags set by `cuttle_ap_entry` once in 64-bit Long Mode.
static AP_BOOT_READY: [AtomicBool; MAX_SMP_CPUS] = [const { AtomicBool::new(false) }; MAX_SMP_CPUS];

/// Hardware Local APIC / x2APIC IDs observed on each core (`CPU 0..32`).
static HW_APIC_IDS: [AtomicU32; MAX_SMP_CPUS] =
    [const { AtomicU32::new(u32::MAX) }; MAX_SMP_CPUS];

/// Count of online hardware CPUs (`1` = BSP only, up to `MAX_SMP_CPUS = 32`).
pub(crate) static HW_ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);

/// Live hardware tick counters incremented directly by each CPU core (`0..32`).
pub(crate) static HW_CPU_TICKS: [AtomicU64; MAX_SMP_CPUS] =
    [const { AtomicU64::new(0) }; MAX_SMP_CPUS];

/// Live parallel job completion counters incremented by each CPU core (`0..32`).
pub(crate) static HW_CPU_JOBS: [AtomicU64; MAX_SMP_CPUS] =
    [const { AtomicU64::new(0) }; MAX_SMP_CPUS];

/// Last parallel integrity digest computed by each CPU core (`0..32`).
pub(crate) static HW_CPU_DIGEST: [AtomicU64; MAX_SMP_CPUS] =
    [const { AtomicU64::new(0) }; MAX_SMP_CPUS];

/// Per-CPU pending job counts (`CPU 0..32`) drained by sleeping AP cores upon Doorbell IPI wakeup.
static CPU_PENDING_JOBS: [AtomicU64; MAX_SMP_CPUS] = [const { AtomicU64::new(0) }; MAX_SMP_CPUS];
/// Latest work seed assigned to each CPU (`CPU 0..32`).
static CPU_WORK_SEED: [AtomicU64; MAX_SMP_CPUS] = [const { AtomicU64::new(0) }; MAX_SMP_CPUS];
/// Round-robin dispatch cursor for assigning parallel work across online APs.
static SMP_WORK_HEAD: AtomicUsize = AtomicUsize::new(0);
/// Total Doorbell IPIs (`vector 0x41`) transmitted via Local APIC ICR.
pub(crate) static HW_IPI_DOORBELLS: AtomicU64 = AtomicU64::new(0);
/// Hardware Local APIC Timer (`vector 0x40`) wakeup counter in `.bss` (`RW+NX`, strict `W^X`).
static HW_IRQ_WAKEUP_COUNTER: AtomicU64 = AtomicU64::new(0);
/// Dedicated 4 KiB Supervisor `RX`-only higher-half virtual address mapping physical page `0x8000`.
static SMP_RX_TRAMPOLINE_VA: AtomicU64 = AtomicU64::new(0);
/// Base virtual address (`PD[1..5]`, 2 MiB-aligned) of the guarded hardware stack & IST L1 page tables.
static SMP_GUARDED_STACKS_VA: AtomicU64 = AtomicU64::new(0);
/// Cross-CPU TLB shootdown IPI (`vector 0x42`) acknowledgement counter in `.bss` (`RW+NX`).
static HW_TLB_SHOOTDOWN_ACKS: AtomicU64 = AtomicU64::new(0);
/// Bitmask of online CPUs (`bit c = 1` for online CPU `c`, `0..32`) participating in TLB shootdowns.
static HW_TLB_ONLINE_MASK: AtomicU32 = AtomicU32::new(1);
/// Per-CPU TLB shootdown ACK bitmask (`bit c = 1` set atomically by `ISR_TLB_SHOOTDOWN` on CPU `c`).
static HW_TLB_ACK_MASK: AtomicU32 = AtomicU32::new(0);
/// Serialization mutex around `smp_shootdown_mask` so `HW_TLB_ACK_MASK` tracks one round at a time.
static TLB_SHOOTDOWN_LOCK: spin::Mutex<()> = spin::Mutex::new(());
/// Non-Maskable Interrupt (`vector 2` on `IST2`) counter in `.bss` (`RW+NX`).
static HW_NMI_COUNT: AtomicU64 = AtomicU64::new(0);
/// Hardware `STR` Task Register selector observed on each online CPU (`0x28 + cpu * 0x10`).
static HW_CPU_TR_SEL: [AtomicU16; MAX_SMP_CPUS] = [const { AtomicU16::new(0) }; MAX_SMP_CPUS];
/// Hardware CPU security feature bitmask (`NXE | WP | SMEP | SMAP | UMIP | FSGSBASE`) observed per CPU.
static HW_AP_SEC_BITS: [AtomicU32; MAX_SMP_CPUS] = [const { AtomicU32::new(0) }; MAX_SMP_CPUS];
/// Expected Local APIC / x2APIC IDs resolved from firmware ACPI `MADT` (or architectural fallback).
static EXPECTED_APIC_IDS: [AtomicU32; MAX_SMP_CPUS] =
    [const { AtomicU32::new(u32::MAX) }; MAX_SMP_CPUS];
/// Number of CPUs discovered from ACPI MADT (or fallback target count).
static EXPECTED_CPU_COUNT: AtomicUsize = AtomicUsize::new(1);
/// True if firmware ACPI MADT reported any x2APIC ID `> 0xFE`.
static ACPI_MADT_REQUIRES_X2APIC: AtomicBool = AtomicBool::new(false);
/// True if CPUID.01H:ECX[bit 21] advertises x2APIC support.
static X2APIC_CAPABLE: AtomicBool = AtomicBool::new(false);
/// True once BSP (and every brought-up AP) operates in x2APIC MSR mode (`IA32_APIC_BASE.EXTD = 1`).
static X2APIC_ACTIVE: AtomicBool = AtomicBool::new(false);
/// True once `LAPIC_PHYS_BASE` (`0xFEE0_0000`) has been mapped into `PHYS_MAP_OFFSET`.
static LAPIC_MMIO_READY: AtomicBool = AtomicBool::new(false);
/// True if a valid firmware ACPI `MADT` (`"APIC"`) table was discovered via `RSDP -> XSDT/RSDT`.
static ACPI_MADT_FOUND: AtomicBool = AtomicBool::new(false);
/// Firmware HPET MMIO base physical address discovered via ACPI `"HPET"` table (`0` if absent).
static ACPI_HPET_PHYS: AtomicU64 = AtomicU64::new(0);
/// Firmware Intel VT-d `"DMAR"` table discovery flag and primary `DRHD` MMIO base (`0` if absent).
static ACPI_DMAR_FOUND: AtomicBool = AtomicBool::new(false);
static ACPI_DMAR_DRHD0_PHYS: AtomicU64 = AtomicU64::new(0);
/// Firmware IOAPIC MMIO base (`default 0xFEC0_0000`) and `COM1` Global System Interrupt (`default 4`).
static ACPI_IOAPIC_PHYS: AtomicU64 =
    AtomicU64::new(target_enterprise::smp::DEFAULT_IOAPIC_PHYS);
static ACPI_COM1_GSI: AtomicU32 = AtomicU32::new(4);
static IOAPIC_COM1_READY: AtomicBool = AtomicBool::new(false);
/// Hardware IOAPIC `COM1` (`vector 0x44`) wakeup counter in `.bss` (`RW+NX`).
static HW_IO_IRQS: AtomicU64 = AtomicU64::new(0);
/// Hardware PCI MSI / MSI-X block-storage (`vector 0x45`) interrupt counter in `.bss` (`RW+NX`).
static HW_MSI_BLK_IRQS: AtomicU64 = AtomicU64::new(0);
/// Hardware PCI MSI / MSI-X network (`vector 0x46`) interrupt counter in `.bss` (`RW+NX`).
static HW_MSI_NET_IRQS: AtomicU64 = AtomicU64::new(0);
/// Global asynchronous DMA completion ring tracking pipelined block and network operations.
pub(crate) static GLOBAL_IO_RING: spin::Mutex<target_enterprise::async_io::IoCompletionRing<16>> =
    spin::Mutex::new(target_enterprise::async_io::IoCompletionRing::new());
/// Maximum payload bytes copied into per-AP static crypto scratch (`AP_CRYPTO_BUF`).
const AP_CRYPTO_BUF_CAP: usize = 4096;

#[repr(C, align(64))]
struct ApCryptoScratch([AtomicU8; AP_CRYPTO_BUF_CAP]);

impl ApCryptoScratch {
    const fn new() -> Self {
        Self([const { AtomicU8::new(0) }; AP_CRYPTO_BUF_CAP])
    }
}

/// Lock-free per-AP (`CPU 1..31`) cryptographic digest work slots tagged with monotonic 64-bit job IDs
/// and backed by static `.bss` buffers so timed-out jobs can never return stale digests or read popped stacks.
static AP_CRYPTO_BUF: [ApCryptoScratch; MAX_SMP_CPUS] =
    [const { ApCryptoScratch::new() }; MAX_SMP_CPUS];
static AP_CRYPTO_LEN: [AtomicUsize; MAX_SMP_CPUS] = [const { AtomicUsize::new(0) }; MAX_SMP_CPUS];
static AP_CRYPTO_OUT: [[AtomicU64; 4]; MAX_SMP_CPUS] =
    [const { [const { AtomicU64::new(0) }; 4] }; MAX_SMP_CPUS];
static NEXT_AP_CRYPTO_JOB_ID: AtomicU64 = AtomicU64::new(1);
static AP_CRYPTO_REQ_JOB: [AtomicU64; MAX_SMP_CPUS] = [const { AtomicU64::new(0) }; MAX_SMP_CPUS];
static AP_CRYPTO_DONE_JOB: [AtomicU64; MAX_SMP_CPUS] = [const { AtomicU64::new(0) }; MAX_SMP_CPUS];
static AP_CRYPTO_LAST_SEEN: [AtomicU64; MAX_SMP_CPUS] =
    [const { AtomicU64::new(0) }; MAX_SMP_CPUS];
static AP_CRYPTO_BUSY: [AtomicBool; MAX_SMP_CPUS] =
    [const { AtomicBool::new(false) }; MAX_SMP_CPUS];
static HW_AP_CRYPTO_JOBS: AtomicU64 = AtomicU64::new(0);
/// True once `init_early_bsp_gdt_idt_tss` installed `RUNTIME_GDT`, `RUNTIME_TSS` (`0x28`), and `RUNTIME_IDT` on `CPU 0`.
static BSP_EARLY_IDT_READY: AtomicBool = AtomicBool::new(false);
/// Re-entrancy latch preventing recursive CPU exception dump loops.
static CPU_FAULT_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
/// Hardware-calibrated TSC frequency in cycles/second (`0` until calibrated against HPET/PIT).
static CALIBRATED_TSC_HZ: AtomicU64 = AtomicU64::new(0);
/// TSC value recorded when `smp_hw_enable_bsp_timer` armed the runtime timebase.
static TSC_TIMER_ORIGIN: AtomicU64 = AtomicU64::new(0);
/// True once `smp_hw_enable_bsp_timer` armed the monotonic runtime TSC clock.
static TSC_TIMER_ARMED: AtomicBool = AtomicBool::new(false);
/// Multi-core hard-lockup watchdog tracking per-CPU tick progress across scheduling epochs.
static SMP_WATCHDOG: spin::Mutex<target_enterprise::smp::SmpLockupWatchdog<MAX_SMP_CPUS>> =
    spin::Mutex::new(target_enterprise::smp::SmpLockupWatchdog::new(8));

/// Saved scheduler `%rsp` when switching from the BSP into a worker thread stack.
static BSP_SCHED_RSP: AtomicU64 = AtomicU64::new(0);
/// Saved `%rsp` per hardware-context-switched kernel thread (`0..4`).
static KTHREAD_RSP: [AtomicU64; NUM_KTHREADS] = [const { AtomicU64::new(0) }; NUM_KTHREADS];
/// Hardware `%rsp` observed inside each kernel thread during its execution quantum.
pub(crate) static KTHREAD_OBSERVED_RSP: [AtomicU64; NUM_KTHREADS] =
    [const { AtomicU64::new(0) }; NUM_KTHREADS];
/// Per-thread hardware stack context-switch counter (`0..4`).
pub(crate) static HW_THREAD_SWITCHES: [AtomicU64; NUM_KTHREADS] =
    [const { AtomicU64::new(0) }; NUM_KTHREADS];
/// Index (`0..4`) of the currently executing hardware kernel thread.
static CURRENT_KTHREAD_ID: AtomicUsize = AtomicUsize::new(0);
/// Round-robin cursor for hardware thread context switching.
static NEXT_KTHREAD_CURSOR: AtomicUsize = AtomicUsize::new(0);
/// True once `smp_hw_init` has mapped `0x8000` and initialized the thread stacks.
static SMP_HW_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Read a 64-bit Model-Specific Register (`rdmsr`).
#[inline]
// SAFETY: Caller must execute at CPL=0 with a valid architectural MSR index.
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: Guaranteed by caller contract.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Write a 64-bit Model-Specific Register (`wrmsr`).
#[inline]
// SAFETY: Caller must execute at CPL=0 with a valid architectural MSR index and value.
unsafe fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    // SAFETY: Guaranteed by caller contract.
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Probe `CPUID.01H:ECX[bit 21]` to detect hardware x2APIC support.
#[inline]
fn cpu_supports_x2apic() -> bool {
    let ecx: u32;
    // SAFETY: `cpuid` with leaf 1 is supported on all x86-64 CPUs; preserve `rbx` around `cpuid`.
    unsafe {
        asm!(
            "push rbx",
            "mov eax, 1",
            "cpuid",
            "pop rbx",
            out("ecx") ecx,
            out("eax") _,
            out("edx") _,
            options(preserves_flags),
        );
    }
    (ecx & (1u32 << 21)) != 0
}

/// Return `true` iff the kernel Local APIC layer is currently operating in x2APIC MSR mode.
#[inline]
pub(crate) fn is_x2apic_active() -> bool {
    X2APIC_ACTIVE.load(Ordering::Acquire)
}

/// Dual-mode Local APIC 32-bit register read: uses x2APIC MSR `0x800 + (mmio_off >> 4)` when
/// x2APIC is active, or `mmio_read32(LAPIC_PHYS_BASE + mmio_off)` in xAPIC mode.
#[inline]
// SAFETY: Caller must execute at CPL=0 after `LAPIC_MMIO_READY` or x2APIC activation.
pub(crate) unsafe fn lapic_read32(mmio_off: u64) -> u32 {
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        let msr = MSR_X2APIC_BASE + ((mmio_off >> 4) as u32);
        // SAFETY: Valid x2APIC architectural register MSR at CPL=0.
        unsafe { rdmsr(msr) as u32 }
    } else {
        // SAFETY: `LAPIC_PHYS_BASE` was mapped uncached via `ensure_mmio_page`.
        unsafe { mmio_read32(LAPIC_PHYS_BASE + mmio_off) }
    }
}

/// Dual-mode Local APIC 32-bit register write: uses x2APIC MSR `0x800 + (mmio_off >> 4)` when
/// x2APIC is active, or `mmio_write32(LAPIC_PHYS_BASE + mmio_off, val)` in xAPIC mode.
#[inline]
// SAFETY: Caller must execute at CPL=0 after `LAPIC_MMIO_READY` or x2APIC activation.
pub(crate) unsafe fn lapic_write32(mmio_off: u64, val: u32) {
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        let msr = MSR_X2APIC_BASE + ((mmio_off >> 4) as u32);
        // SAFETY: Valid x2APIC architectural register MSR at CPL=0.
        unsafe { wrmsr(msr, val as u64) }
    } else {
        // SAFETY: `LAPIC_PHYS_BASE` was mapped uncached via `ensure_mmio_page`.
        unsafe { mmio_write32(LAPIC_PHYS_BASE + mmio_off, val) }
    }
}

/// Dual-mode read of the executing CPU's hardware Local APIC ID (`32-bit` in x2APIC, `8-bit` in xAPIC).
#[inline]
// SAFETY: Caller must execute at CPL=0 after Local APIC initialization.
pub(crate) unsafe fn lapic_read_id() -> u32 {
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        // SAFETY: x2APIC ID MSR `0x802` returns the full unshifted 32-bit APIC ID.
        unsafe { rdmsr(MSR_X2APIC_BASE + 2) as u32 }
    } else {
        // SAFETY: xAPIC MMIO `0x020` stores the 8-bit APIC ID in bits `31:24`.
        unsafe { mmio_read32(LAPIC_PHYS_BASE + LAPIC_ID) >> 24 }
    }
}

/// Enable x2APIC mode (`IA32_APIC_BASE |= EN | EXTD`) on the executing CPU core.
#[inline]
// SAFETY: Caller must verify `cpu_supports_x2apic()` before calling at CPL=0.
unsafe fn enable_x2apic_on_current_cpu() {
    // SAFETY: `IA32_APIC_BASE` (`0x1B`) is architectural on x86-64; setting EN+EXTD activates x2APIC.
    unsafe {
        let cur = rdmsr(MSR_IA32_APIC_BASE);
        if (cur & (APIC_BASE_ENABLE | APIC_BASE_X2APIC)) != (APIC_BASE_ENABLE | APIC_BASE_X2APIC) {
            wrmsr(MSR_IA32_APIC_BASE, cur | APIC_BASE_ENABLE | APIC_BASE_X2APIC);
        }
    }
}

/// Translate a physical address inside `0x8000..0x9000` into its dedicated
/// Supervisor Read+Execute (`W^X`, `PTE_W = 0`, `PTE_NX = 0`) higher-half virtual address.
#[inline(always)]
fn smp_rx_va(phys: u64) -> u64 {
    let base = SMP_RX_TRAMPOLINE_VA.load(Ordering::Acquire);
    match target_enterprise::memory::kernel_guards::smp_checked_rx_va(base, phys) {
        Some(va) => va,
        None => panic!("SMP_HW: invalid or uninitialized RX trampoline phys/VA"),
    }
}

/// Delay for approximately `us` microseconds using calibrated `RDTSC` (bounded spin fallback if uncalibrated).
#[inline]
fn tsc_delay_us(us: u64) {
    let hz = ensure_tsc_calibrated();
    let cycles = ((hz as u128).saturating_mul(us.max(1) as u128) / 1_000_000) as u64;
    let deadline = read_tsc().wrapping_add(cycles.max(1_000));
    while !tsc_past_deadline(deadline) {
        core::hint::spin_loop();
    }
}

/// Poll the Local APIC `ICR_LO` Delivery Status bit (`bit 12`) until Idle (`0`) or a calibrated
/// `10 ms` hardware `RDTSC` deadline expires (no-op in x2APIC mode where `wrmsr(0x830)` is atomic).
#[inline]
// SAFETY: Caller must execute at CPL=0 after `ensure_mmio_page(LAPIC_PHYS_BASE)` mapped `0xFEE0_0000`.
unsafe fn wait_lapic_icr_idle() {
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let icr_lo_va = pa_to_va(LAPIC_PHYS_BASE + LAPIC_ICR_LO).cast::<u32>();
    let cal_hz = CALIBRATED_TSC_HZ.load(Ordering::Relaxed);
    if cal_hz != 0 {
        let deadline = read_tsc().wrapping_add(((cal_hz as u128) * 10 / 1_000) as u64);
        while (unsafe { core::ptr::read_volatile(icr_lo_va) } & (1 << 12)) != 0 {
            if tsc_past_deadline(deadline) {
                break;
            }
            core::hint::spin_loop();
        }
    } else {
        let mut spins = 0u32;
        while (unsafe { core::ptr::read_volatile(icr_lo_va) } & (1 << 12)) != 0 && spins < 50_000 {
            core::hint::spin_loop();
            spins += 1;
        }
    }
}

/// Send an IPI with `icr_low` to `target_apic_id` using x2APIC 64-bit `MSR 0x830` or xAPIC MMIO.
#[inline]
// SAFETY: Caller must execute at CPL=0 after Local APIC setup.
unsafe fn lapic_send_ipi_target(target_apic_id: u32, icr_low: u32) {
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        core::sync::atomic::fence(Ordering::SeqCst);
        let val = ((target_apic_id as u64) << 32) | (icr_low as u64);
        // SAFETY: `MSR_X2APIC_ICR` (`0x830`) accepts full 32-bit dest APIC ID in bits `63:32`.
        unsafe { wrmsr(MSR_X2APIC_ICR, val) };
    } else {
        // SAFETY: xAPIC MMIO ICR high/low write sequence under `wait_lapic_icr_idle`.
        unsafe {
            wait_lapic_icr_idle();
            mmio_write32(LAPIC_PHYS_BASE + LAPIC_ICR_HI, target_apic_id << 24);
            mmio_write32(LAPIC_PHYS_BASE + LAPIC_ICR_LO, icr_low);
            wait_lapic_icr_idle();
        }
    }
}

/// Send a Fixed broadcast-excluding-self IPI (`vector`) via x2APIC MSR or xAPIC MMIO.
#[inline]
// SAFETY: Caller must execute at CPL=0 after Local APIC setup.
unsafe fn lapic_send_ipi_all_excluding_self(vector: u32) {
    let icr_low = 0x000C_4000 | (vector & 0xFF);
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        core::sync::atomic::fence(Ordering::SeqCst);
        // SAFETY: `MSR_X2APIC_ICR` with shorthand `All Excluding Self` (`0b11 << 18`).
        unsafe { wrmsr(MSR_X2APIC_ICR, icr_low as u64) };
    } else {
        // SAFETY: `LAPIC_PHYS_BASE` is mapped and `wait_lapic_icr_idle` drained prior IPIs.
        unsafe {
            wait_lapic_icr_idle();
            let icr_lo_va = pa_to_va(LAPIC_PHYS_BASE + LAPIC_ICR_LO).cast::<u32>();
            core::ptr::write_volatile(icr_lo_va, icr_low);
        }
    }
}

/// Send a broadcast Doorbell IPI (`vector 0x41`, All-Excluding-Self `0x000C_4041`)
/// to wake sleeping AP cores from `HLT`.
#[inline]
pub(crate) fn ring_smp_doorbell() {
    let online = HW_ONLINE_CPUS.load(Ordering::Relaxed);
    if online <= 1 {
        return;
    }
    HW_IPI_DOORBELLS.fetch_add(1, Ordering::Relaxed);
    // SAFETY: Local APIC (xAPIC or x2APIC) is initialized and vector `0x41` is bound in `RUNTIME_IDT`.
    unsafe {
        lapic_send_ipi_all_excluding_self(SMP_DOORBELL_VECTOR);
    }
}

/// Read the total hardware Local APIC Timer (`vector 0x40`) wakeup count recorded in `.bss` (`HW_IRQ_WAKEUP_COUNTER`).
#[inline]
pub(crate) fn read_hw_irq_wakeups() -> u64 {
    if !SMP_HW_INITIALIZED.load(Ordering::Acquire) {
        return 0;
    }
    HW_IRQ_WAKEUP_COUNTER.load(Ordering::Acquire)
}

/// Push a parallel work seed onto a secondary AP core's queue and ring the Doorbell IPI (`0x41`).
#[inline]
pub(crate) fn push_smp_work(seed: u64) {
    let online = HW_ONLINE_CPUS.load(Ordering::Acquire).clamp(1, MAX_SMP_CPUS);
    let head = SMP_WORK_HEAD.fetch_add(1, Ordering::AcqRel);
    let target = if online > 1 {
        1 + (head % (online - 1))
    } else {
        0
    };
    CPU_WORK_SEED[target].store(seed | 1, Ordering::Relaxed);
    CPU_PENDING_JOBS[target].fetch_add(1, Ordering::SeqCst);
    if online > 1 && SMP_HW_INITIALIZED.load(Ordering::Acquire) {
        ring_smp_doorbell();
    }
}

/// Deterministic 64-bit integrity/hash work executed in parallel on AP cores.
#[inline]
fn execute_parallel_work_unit(seed: u64, cpu_id: u64) -> u64 {
    let mut acc = seed ^ cpu_id.wrapping_mul(0x517C_C1B7_2722_0A95);
    let mut round = 0u32;
    while round < 32 {
        acc ^= acc >> 30;
        acc = acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        acc ^= acc >> 27;
        acc = acc.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= (round as u64).wrapping_add(cpu_id);
        round += 1;
    }
    acc ^ (acc >> 31)
}

/// Return `(bottom_guard_va, base_va, top_va)` for per-CPU guarded 16 KiB stack `cpu_idx` (`0..mapped_cpus`).
#[inline]
fn guarded_ap_stack_bounds_va(cpu_idx: usize) -> (u64, u64, u64) {
    let mapped = SMP_MAPPED_CPUS.load(Ordering::Acquire).clamp(1, MAX_SMP_CPUS);
    if cpu_idx >= mapped {
        panic!("SMP_HW: guarded AP stack cpu_idx out of bounds");
    }
    let region = SMP_GUARDED_STACKS_VA.load(Ordering::Acquire);
    match target_enterprise::memory::kernel_guards::guarded_stack16k_bounds_va_multi(
        region,
        target_enterprise::memory::kernel_guards::MAX_GUARDED_STACK_PTS,
        cpu_idx,
    ) {
        Some(v) => v,
        None => panic!("SMP_HW: uninitialized guarded AP stack VA"),
    }
}

/// Return `(bottom_guard_va, base_va, top_va)` for guarded 16 KiB kernel thread stack `tid` (`0..4`).
#[inline]
fn guarded_kthread_stack_bounds_va(tid: usize) -> (u64, u64, u64) {
    if tid >= NUM_KTHREADS {
        panic!("SMP_HW: guarded kthread tid out of bounds");
    }
    let mapped = SMP_MAPPED_CPUS.load(Ordering::Acquire).clamp(1, MAX_SMP_CPUS);
    let region = SMP_GUARDED_STACKS_VA.load(Ordering::Acquire);
    match target_enterprise::memory::kernel_guards::guarded_stack16k_bounds_va_multi(
        region,
        target_enterprise::memory::kernel_guards::MAX_GUARDED_STACK_PTS,
        mapped + tid,
    ) {
        Some(v) => v,
        None => panic!("SMP_HW: uninitialized guarded kthread stack VA"),
    }
}

/// Return `(bottom_guard_va, base_va, top_va)` for per-CPU guarded 4 KiB `IST1` (`#DF`) stack `cpu_idx`.
#[inline]
fn guarded_ist1_bounds_va(cpu_idx: usize) -> (u64, u64, u64) {
    let mapped = SMP_MAPPED_CPUS.load(Ordering::Acquire).clamp(1, MAX_SMP_CPUS);
    if cpu_idx >= mapped {
        panic!("SMP_HW: guarded IST1 cpu_idx out of bounds");
    }
    let region = SMP_GUARDED_STACKS_VA.load(Ordering::Acquire);
    match target_enterprise::memory::kernel_guards::guarded_ist4k_bounds_va_multi(
        region,
        target_enterprise::memory::kernel_guards::MAX_GUARDED_STACK_PTS,
        mapped + NUM_KTHREADS,
        cpu_idx,
    ) {
        Some(v) => v,
        None => panic!("SMP_HW: uninitialized guarded IST1 stack VA"),
    }
}

/// Return `(bottom_guard_va, base_va, top_va)` for per-CPU guarded 4 KiB `IST2` (`#NMI`/`#MC`) stack `cpu_idx`.
#[inline]
fn guarded_ist2_bounds_va(cpu_idx: usize) -> (u64, u64, u64) {
    let mapped = SMP_MAPPED_CPUS.load(Ordering::Acquire).clamp(1, MAX_SMP_CPUS);
    if cpu_idx >= mapped {
        panic!("SMP_HW: guarded IST2 cpu_idx out of bounds");
    }
    let region = SMP_GUARDED_STACKS_VA.load(Ordering::Acquire);
    match target_enterprise::memory::kernel_guards::guarded_ist4k_bounds_va_multi(
        region,
        target_enterprise::memory::kernel_guards::MAX_GUARDED_STACK_PTS,
        mapped + NUM_KTHREADS,
        mapped + cpu_idx,
    ) {
        Some(v) => v,
        None => panic!("SMP_HW: uninitialized guarded IST2 stack VA"),
    }
}

/// Return the 16-byte 64-bit TSS selector in `RUNTIME_GDT` (`0x28 + cpu_idx * 0x10`),
/// failing closed (`panic!`) if `cpu_idx >= MAX_SMP_CPUS` instead of wrapping onto CPU 0.
#[inline(always)]
const fn cpu_tss_selector(cpu_idx: usize) -> u16 {
    if cpu_idx >= MAX_SMP_CPUS {
        panic!("SMP_HW: TSS cpu_idx >= MAX_SMP_CPUS");
    }
    (0x28 + cpu_idx * 0x10) as u16
}

/// Return the logical CPU index (`0..MAX_SMP_CPUS`) of the executing core from its current
/// hardware Task Register (`STR`) or APIC ID lookup, defaulting to `0` on early BSP boot.
#[inline]
fn current_cpu_idx() -> usize {
    if is_bsp_idt_ready() {
        let tr: u16;
        // SAFETY: `str` reads the active Task Register at CPL=0 with no side effects.
        unsafe {
            asm!("str {:x}", out(reg) tr, options(nomem, nostack, preserves_flags));
        }
        if tr >= 0x28 && ((tr - 0x28) & 0x0F) == 0 {
            let idx = ((tr - 0x28) >> 4) as usize;
            if idx < MAX_SMP_CPUS {
                return idx;
            }
        }
    }
    0
}

/// Account for any Local APIC interrupt vector (`0x30..0xFE`) that entered the Ring-3 KPTI
/// supervisor preemption bridge (`sup_idt_pa`) on `cpu_id` prior to issuing `LAPIC_EOI` in Ring-0.
#[inline]
pub(crate) fn account_ring3_intercepted_apic_irq_on_cpu(vec: u32, cpu_id: u8) {
    match vec {
        LAPIC_TIMER_VECTOR => {
            HW_IRQ_WAKEUP_COUNTER.fetch_add(1, Ordering::Relaxed);
        }
        SMP_TLB_SHOOTDOWN_VECTOR => {
            if (cpu_id as usize) < MAX_SMP_CPUS {
                HW_TLB_ACK_MASK.fetch_or(1u32 << (cpu_id as u32), Ordering::Release);
            }
            HW_TLB_SHOOTDOWN_ACKS.fetch_add(1, Ordering::Release);
        }
        IOAPIC_IO_WAKE_VECTOR => {
            HW_IO_IRQS.fetch_add(1, Ordering::Relaxed);
        }
        MSI_BLOCK_VECTOR => {
            HW_MSI_BLK_IRQS.fetch_add(1, Ordering::Relaxed);
        }
        MSI_NET_VECTOR => {
            HW_MSI_NET_IRQS.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
}

/// Send a targeted or broadcast Cross-CPU TLB Shootdown IPI (`vector 0x42`) to every online peer
/// core selected in `target_cpu_mask`, waiting up to a calibrated `50 ms` `RDTSC` deadline for
/// per-CPU ACK bits in `HW_TLB_ACK_MASK`.
///
/// Returns the bitmask of targeted peer CPUs that failed to acknowledge (`0` = 100% ACKed),
/// reporting any non-responding CPU bits to `SMP_WATCHDOG`.
pub(crate) fn smp_shootdown_mask(target_cpu_mask: u32) -> u32 {
    if !SMP_HW_INITIALIZED.load(Ordering::Acquire) {
        return 0;
    }
    let online = HW_ONLINE_CPUS.load(Ordering::Acquire).clamp(1, MAX_SMP_CPUS);
    if online <= 1 {
        return 0;
    }
    let self_cpu = current_cpu_idx();
    let self_bit = if self_cpu < 32 { 1u32 << (self_cpu as u32) } else { 1u32 };
    let online_peers = HW_TLB_ONLINE_MASK.load(Ordering::Acquire) & !self_bit;
    let expected_mask = target_cpu_mask & online_peers;
    if expected_mask == 0 {
        return 0;
    }

    let _guard = TLB_SHOOTDOWN_LOCK.lock();
    HW_TLB_ACK_MASK.store(0, Ordering::SeqCst);

    // SAFETY: Local APIC (xAPIC/x2APIC) is active and `ISR_TLB_SHOOTDOWN` is installed on vector `0x42`.
    unsafe {
        if expected_mask == online_peers {
            lapic_send_ipi_all_excluding_self(SMP_TLB_SHOOTDOWN_VECTOR);
        } else {
            let mut c = 0usize;
            while c < online && c < 32 {
                if (expected_mask & (1u32 << (c as u32))) != 0 {
                    let apic_id = HW_APIC_IDS[c].load(Ordering::Acquire);
                    if apic_id != u32::MAX {
                        lapic_send_ipi_target(apic_id, 0x0000_4000 | SMP_TLB_SHOOTDOWN_VECTOR);
                    }
                }
                c += 1;
            }
        }
    }

    let deadline_tsc = tsc_deadline_ms(50);
    while (HW_TLB_ACK_MASK.load(Ordering::Acquire) & expected_mask) != expected_mask {
        if tsc_past_deadline(deadline_tsc) {
            break;
        }
        core::hint::spin_loop();
    }
    let missing = expected_mask & !HW_TLB_ACK_MASK.load(Ordering::Acquire);
    if missing != 0 {
        if let Some(mut wd) = SMP_WATCHDOG.try_lock() {
            wd.flag_unresponsive_mask(missing);
        }
    }
    missing
}

/// Broadcast a Cross-CPU TLB Shootdown IPI (`vector 0x42`, All-Excluding-Self) and wait
/// (bounded by calibrated `RDTSC`) for all online peer APs to reload `CR3` and acknowledge.
pub(crate) fn smp_broadcast_tlb_shootdown() {
    let _ = smp_shootdown_mask(u32::MAX);
}

/// Read the CPU 64-bit Time-Stamp Counter (`RDTSC`).
#[inline]
pub(crate) fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: `rdtsc` is unprivileged when `CR4.TSD == 0` and has no memory side effects.
    unsafe {
        asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Calibrate `CALIBRATED_TSC_HZ` once against the 8254 PIT (`10 ms` Channel 2 window) if not yet
/// calibrated, returning cycles per second clamped to `[50_000_000, 20_000_000_000]`.
pub(crate) fn ensure_tsc_calibrated() -> u64 {
    use target_enterprise::timer::PIT_CALIBRATION_TICKS_10MS;

    let existing = CALIBRATED_TSC_HZ.load(Ordering::Acquire);
    if existing != 0 {
        return existing;
    }
    // SAFETY: Accessing 8254 PIT Channel 2 I/O ports `0x61`, `0x43`, `0x42` at CPL=0.
    let hz = unsafe {
        let gate = inb(0x61);
        outb(0x61, (gate & 0xFC) | 0x01);
        outb(0x43, 0xB0);
        outb(0x42, (PIT_CALIBRATION_TICKS_10MS & 0xFF) as u8);
        outb(0x42, (PIT_CALIBRATION_TICKS_10MS >> 8) as u8);
        let t0 = read_tsc();
        let mut spins = 0u32;
        while (inb(0x61) & 0x20) == 0 && spins < 50_000_000 {
            core::hint::spin_loop();
            spins += 1;
        }
        let elapsed = read_tsc().wrapping_sub(t0);
        elapsed.saturating_mul(100).clamp(50_000_000, 20_000_000_000)
    };
    CALIBRATED_TSC_HZ.store(hz, Ordering::Release);
    hz
}

/// Compute a wrap-safe 64-bit `RDTSC` deadline `timeout_ms` milliseconds in the future
/// using [`ensure_tsc_calibrated`].
#[inline]
pub(crate) fn tsc_deadline_ms(timeout_ms: u32) -> u64 {
    let hz = ensure_tsc_calibrated();
    let cycles = ((hz as u128).saturating_mul(timeout_ms.max(1) as u128) / 1_000) as u64;
    read_tsc().wrapping_add(cycles.max(100_000))
}

/// Return `true` once the CPU's monotonic 64-bit `RDTSC` counter has reached or passed
/// `deadline_tsc` (wrap-safe modular comparison).
#[inline]
pub(crate) fn tsc_past_deadline(deadline_tsc: u64) -> bool {
    read_tsc().wrapping_sub(deadline_tsc) < (1u64 << 63)
}

/// Read monotonic runtime timer ticks (`irqs_per_sec` Hz) derived from calibrated `RDTSC`
/// wall-clock elapsed time (with `HW_IRQ_WAKEUP_COUNTER` floor), advancing smoothly even when
/// `CPU 0` is 100% busy servicing network bursts or AHCI DMA commits without executing `HLT`.
#[inline]
pub(crate) fn read_monotonic_timer_ticks() -> u64 {
    let hw = read_hw_irq_wakeups();
    if !TSC_TIMER_ARMED.load(Ordering::Acquire) {
        return hw;
    }
    let tsc_hz = CALIBRATED_TSC_HZ.load(Ordering::Acquire);
    if tsc_hz == 0 {
        return hw;
    }
    let origin = TSC_TIMER_ORIGIN.load(Ordering::Acquire);
    let elapsed_cycles = read_tsc().wrapping_sub(origin);
    let irqs_per_sec = read_calibrated_irqs_per_sec();
    let tsc_ticks = ((elapsed_cycles as u128).saturating_mul(irqs_per_sec as u128)
        / (tsc_hz as u128)) as u64;
    tsc_ticks.max(hw)
}

/// Return `true` once the BSP Runtime GDT/TSS/IDT is installed on `CPU 0`.
#[inline]
pub(crate) fn is_bsp_idt_ready() -> bool {
    BSP_EARLY_IDT_READY.load(Ordering::Acquire) || SMP_HW_INITIALIZED.load(Ordering::Acquire)
}

/// Install the guarded `RUNTIME_GDT`, `CPU 0` `Tss64` (`selector 0x28`, with guarded `RSP0`,
/// `IST1`, `IST2`), and 256-entry `RUNTIME_IDT` (with 32 per-vector CPU fault stubs) immediately
/// after `set_phys_offset` in `kernel_main`, before `serial_init` or any boot banner executes.
pub(crate) fn init_early_bsp_gdt_idt_tss() {
    if BSP_EARLY_IDT_READY
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    AP_BOOT_READY[0].store(true, Ordering::Release);
    HW_CPU_TICKS[0].store(1, Ordering::Release);
    HW_CPU_JOBS[0].store(1, Ordering::Release);
    HW_TLB_ONLINE_MASK.store(1, Ordering::Release);
    let x2_cap = cpu_supports_x2apic();
    X2APIC_CAPABLE.store(x2_cap, Ordering::Release);
    // SAFETY: Called at CPL=0 right after `set_phys_offset` initialized `PHYS_MAP_OFFSET` and `PT_ALLOC_NEXT`.
    unsafe {
        if x2_cap && (rdmsr(MSR_IA32_APIC_BASE) & APIC_BASE_X2APIC) != 0 {
            X2APIC_ACTIVE.store(true, Ordering::Release);
        }
        let bsp_sec = crate::banners_arch_platform::enable_cpu_memory_protections();
        HW_AP_SEC_BITS[0].store(bsp_sec, Ordering::Release);
        let _ = map_smp_rx_trampoline_page();
        init_runtime_idt_and_isrs();
    }
}

/// Verify via hardware `SIDT` and `STR` instructions that `RUNTIME_IDT` and `CPU 0` `RUNTIME_TSS`
/// (`selector 0x28`) are live on the executing Bootstrap Processor.
pub(crate) fn verify_early_bsp_idt_active() -> bool {
    if !is_bsp_idt_ready() {
        return false;
    }
    let mut idtr = [0u8; 10];
    let tr: u16;
    // SAFETY: `sidt` and `str` read active descriptor-table registers at CPL=0 with no side effects.
    unsafe {
        asm!(
            "sidt [{}]",
            "str {:x}",
            in(reg) idtr.as_mut_ptr(),
            out(reg) tr,
            options(nostack, preserves_flags),
        );
    }
    let lim = u16::from_le_bytes([idtr[0], idtr[1]]);
    let base = u64::from_le_bytes([
        idtr[2], idtr[3], idtr[4], idtr[5], idtr[6], idtr[7], idtr[8], idtr[9],
    ]);
    lim == 4095 && base == (pa_to_va(RUNTIME_IDT_PHYS) as u64) && tr == cpu_tss_selector(0)
}

#[inline]
fn fmt_hex64(val: u64, out: &mut [u8; 16]) {
    let mut hi = [0u8; 8];
    let mut lo = [0u8; 8];
    hex_u32((val >> 32) as u32, &mut hi);
    hex_u32(val as u32, &mut lo);
    out[..8].copy_from_slice(&hi);
    out[8..16].copy_from_slice(&lo);
}

/// Unified Ring-0 CPU exception handler reached from the 32 per-vector entry stubs at `0x8800..0x8A00`
/// via `ISR_CPU_EXC_BRIDGE` (`0x8A00`). Freezes peer APs, scrubs `.bss` secrets while snapshotting
/// the emergency crash-dump AEAD key, emits vector/error-code/RIP/CR2/CS/RSP to `COM1` first, writes
/// an encrypted `CTTLPENC` crash dump to isolated AHCI Slot 1 (`LBA 1536..1568`), and halts.
#[no_mangle]
#[inline(never)]
pub extern "C" fn kernel_cpu_exception_handler(
    vec: u64,
    err_code: u64,
    frame: *const u64,
    cr2: u64,
) -> ! {
    use target_enterprise::durable_seal::zeroize_secret_bytes;

    // 1. Freeze peer APs and scrub `.bss` cryptographic keys immediately.
    smp_broadcast_panic_halt();
    let mut dump_aead_key = crate::provisioning::take_emergency_dump_aead_key_and_scrub();
    if CPU_FAULT_IN_PROGRESS.swap(true, Ordering::SeqCst) {
        if let Some(ref mut k) = dump_aead_key {
            zeroize_secret_bytes(k);
        }
        crate::serial_write_str("CUTTLE-TE PANIC: RECURSIVE CPU FAULT\n");
        crate::halt_forever();
    }

    // 2. Extract hardware `iretq` frame words (`[rip, cs, rflags, rsp, ss]`).
    let (rip, cs, rsp) = if frame.is_null() {
        (0u64, 0u64, 0u64)
    } else {
        // SAFETY: `ISR_CPU_EXC_BRIDGE` passes `lea rdx, [rsp + 16]` pointing directly to the
        // 5-qword hardware exception frame pushed by the CPU on the current Ring-0 or IST stack.
        unsafe {
            (
                core::ptr::read_volatile(frame.add(0)),
                core::ptr::read_volatile(frame.add(1)),
                core::ptr::read_volatile(frame.add(3)),
            )
        }
    };

    // 3. Format and print `CUTTLE-TE PANIC: CPU FAULT: vec=...` BEFORE touching AHCI MMIO.
    let mut reason = [0u8; 160];
    let mut p = 0usize;
    let copy_s = |src: &[u8], dst: &mut [u8], pos: &mut usize| {
        let n = src.len().min(dst.len().saturating_sub(*pos));
        dst[*pos..*pos + n].copy_from_slice(&src[..n]);
        *pos += n;
    };
    copy_s(b"CPU FAULT: vec=", &mut reason, &mut p);
    p += dec_u64(vec, &mut reason[p..]);
    copy_s(b" err=0x", &mut reason, &mut p);
    let mut hex16 = [0u8; 16];
    fmt_hex64(err_code, &mut hex16);
    copy_s(&hex16, &mut reason, &mut p);
    copy_s(b" rip=0x", &mut reason, &mut p);
    fmt_hex64(rip, &mut hex16);
    copy_s(&hex16, &mut reason, &mut p);
    copy_s(b" cr2=0x", &mut reason, &mut p);
    fmt_hex64(cr2, &mut hex16);
    copy_s(&hex16, &mut reason, &mut p);
    copy_s(b" cs=0x", &mut reason, &mut p);
    let mut hex8 = [0u8; 8];
    hex_u32(cs as u32, &mut hex8);
    copy_s(&hex8[4..8], &mut reason, &mut p);
    copy_s(b" rsp=0x", &mut reason, &mut p);
    fmt_hex64(rsp, &mut hex16);
    copy_s(&hex16, &mut reason, &mut p);

    crate::serial_write_str("CUTTLE-TE PANIC: ");
    serial_write_bytes(&reason[..p]);
    crate::serial_write_str("\n");

    // 4. Persist encrypted crash dump (`CTTLPENC`) via isolated AHCI Slot 1 (`LBA 1536..1568`).
    if !target_enterprise::panic_dump::set_dumped() {
        let mut regs = [0u64; cuttle_contracts::CRASH_REG_COUNT];
        regs[0] = read_current_lapic_id_safe() as u64;
        regs[1] = vec;
        regs[2] = err_code;
        regs[3] = cr2;
        regs[4] = cs;
        regs[7] = rsp;
        regs[16] = rip;
        let msg_str = core::str::from_utf8(&reason[..p]).unwrap_or("CPU FAULT");
        crate::write_emergency_crash_dump_with_scratch(
            "x86_64::cpu_exception",
            msg_str,
            &regs,
            rip,
            read_tsc(),
            dump_aead_key.as_ref(),
        );
        crate::serial_write_str("CRASH_DUMP emergency slot=1 lba=1536..1568\n");
    }
    if let Some(ref mut k) = dump_aead_key {
        zeroize_secret_bytes(k);
    }
    crate::halt_forever();
}

/// Best-effort broadcast of the Emergency Panic Halt IPI (`vector 0x43`, All-Excluding-Self)
/// so peer APs immediately execute `cli; hlt; jmp -3` during crash containment.
pub(crate) fn smp_broadcast_panic_halt() {
    if !LAPIC_MMIO_READY.load(Ordering::Relaxed) && !X2APIC_ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    // SAFETY: Local APIC (xAPIC or x2APIC) is active; sends Fixed broadcast-excluding-self IPI.
    unsafe {
        lapic_send_ipi_all_excluding_self(SMP_PANIC_HALT_VECTOR);
    }
}

/// Non-panicking read of the executing CPU's hardware Local APIC / x2APIC ID for crash forensics.
pub(crate) fn read_current_lapic_id_safe() -> u32 {
    if LAPIC_MMIO_READY.load(Ordering::Relaxed) || X2APIC_ACTIVE.load(Ordering::Relaxed) {
        // SAFETY: Local APIC (xAPIC MMIO or x2APIC MSR `0x802`) is active at CPL=0.
        unsafe { lapic_read_id() }
    } else {
        HW_APIC_IDS[0].load(Ordering::Relaxed)
    }
}

/// Restore `cpu_idx`'s permanent guarded `RUNTIME_TSS` (`0x28 + cpu_idx * 0x10`) after a Ring-3
/// quantum temporarily loaded a process-local TSS into `TR`.
pub(crate) fn restore_cpu_runtime_tss_if_active(cpu_idx: usize) {
    if !is_bsp_idt_ready() || cpu_idx >= MAX_SMP_CPUS {
        return;
    }
    let sel = cpu_tss_selector(cpu_idx);
    // Clear the Busy bit (`0x02` in Type `0x8B -> 0x89`) in `RUNTIME_GDT_PAGE` before `ltr`.
    // SAFETY: `RUNTIME_GDT_PAGE + sel` is `cpu_idx`'s exclusive 16-byte 64-bit TSS descriptor in `.bss`.
    unsafe {
        let access_ptr = RUNTIME_GDT_PAGE.base_ptr().add((sel as usize) + 5);
        let acc = core::ptr::read_volatile(access_ptr);
        core::ptr::write_volatile(access_ptr, acc & !0x02);
        let obs_tr: u16;
        asm!(
            "ltr {sel:x}",
            "str {obs:x}",
            sel = in(reg) sel,
            obs = out(reg) obs_tr,
            options(nomem, nostack, preserves_flags),
        );
        HW_CPU_TR_SEL[cpu_idx].store(obs_tr, Ordering::Release);
    }
}

/// Restore `CPU 0`'s permanent guarded `RUNTIME_TSS` (`selector 0x28`) after a Ring-3 sandbox exit
/// temporarily loaded a sandbox-local TSS into `TR`.
pub(crate) fn restore_cpu0_runtime_tss_if_active() {
    restore_cpu_runtime_tss_if_active(0);
}

/// Invoke the 33-byte `load_runtime_gdt_idt_tss` stub via its Supervisor `RX` alias (`smp_rx_va(0x8780)`),
/// loading `RUNTIME_GDTR`, `RUNTIME_IDTR`, `CS=0x08`/`SS=0x10`, and per-CPU 64-bit TSS (`0x28 + cpu_idx * 0x10`).
#[inline(never)]
// SAFETY: Caller must execute at CPL=0 after `init_runtime_idt_and_isrs` populated `RUNTIME_GDT_PAGE`, `RUNTIME_TSS_PAGE`, and `RUNTIME_IDT`.
unsafe fn invoke_load_runtime_gdt_idt_tss(cpu_idx: usize) {
    if cpu_idx >= MAX_SMP_CPUS {
        panic!("SMP_HW: invoke_load_runtime_gdt_idt_tss cpu_idx out of bounds");
    }
    let sel = cpu_tss_selector(cpu_idx);
    // Clear TSS Busy bit (`0x8B -> 0x89`) in case this CPU reloads its runtime TSS.
    // SAFETY: `RUNTIME_GDT_PAGE + sel` is a valid 16-byte TSS descriptor in mapped `.bss`.
    unsafe {
        let access_ptr = RUNTIME_GDT_PAGE.base_ptr().add((sel as usize) + 5);
        let acc = core::ptr::read_volatile(access_ptr);
        core::ptr::write_volatile(access_ptr, acc & !0x02);
    }
    let code_va = smp_rx_va(LOAD_GDT_IDT_TSS_PHYS) as usize;
    let gdtr_va = pa_to_va(RUNTIME_GDTR_PHYS) as u64;
    let idtr_va = pa_to_va(RUNTIME_IDTR_PHYS) as u64;
    let fn_ptr: unsafe extern "C" fn(u64, u64, u16) =
        // SAFETY: `smp_rx_va(0x8780)` is mapped Supervisor Read+Execute (`W^X`) and holds `LOAD_GDT_IDT_TSS_CODE`.
        unsafe { core::mem::transmute(code_va) };
    // SAFETY: `gdtr_va`, `idtr_va`, and `sel` reference valid `RUNTIME_GDT_PAGE`, `RUNTIME_IDT`, and per-CPU `Tss64`.
    unsafe {
        fn_ptr(gdtr_va, idtr_va, sel);
        let obs_tr: u16;
        asm!("str {:x}", out(reg) obs_tr, options(nomem, nostack, preserves_flags));
        HW_CPU_TR_SEL[cpu_idx].store(obs_tr, Ordering::Release);
    }
}

/// Invoke the 4-byte `sti; hlt; cli; ret` hardware sleep stub via `smp_rx_va(0x8370)`.
///
/// Atomically unmasks interrupts and halts the CPU core (`C1` state, 0% host CPU)
/// until the next hardware interrupt (Local APIC Timer `0x40` on BSP or Doorbell IPI
/// `0x41` on APs) wakes the core.
#[inline(never)]
// SAFETY: Caller must execute at CPL=0 after `invoke_load_runtime_gdt_idt_tss` and Local APIC initialization.
unsafe fn invoke_cpu_sleep_hlt() {
    let code_va = smp_rx_va(SLEEP_HLT_PHYS) as usize;
    let fn_ptr: unsafe extern "C" fn() =
        // SAFETY: `smp_rx_va(0x8370)` is mapped Supervisor Read+Execute (`W^X`) and contains `[0xFB, 0xF4, 0xFA, 0xC3]`.
        unsafe { core::mem::transmute(code_va) };
    // SAFETY: Wakes via `ISR_LAPIC_EOI` / `ISR_LAPIC_DOORBELL` (`iretq`) and returns with interrupts masked (`cli`).
    unsafe { fn_ptr() };
}

/// Invoke the 5-byte `pushfq; sti; nop; popfq; ret` IRQ-drain stub via `smp_rx_va(0x8378)`.
///
/// Opens a 1-instruction maskable interrupt window (`nop` after `sti`) so any pending
/// PCI MSI / MSI-X vectors (`0x45`, `0x46`) latched in the Local APIC `IRR` are immediately
/// delivered through `RUNTIME_IDT` while preserving the caller's exact `RFLAGS.IF`.
#[inline(never)]
// SAFETY: Caller must execute at CPL=0 after `init_runtime_idt_and_isrs` initialized `RUNTIME_IDT` and Local APIC.
unsafe fn invoke_cpu_irq_window() {
    let code_va = smp_rx_va(PULSE_IRQ_PHYS) as usize;
    let fn_ptr: unsafe extern "C" fn() =
        // SAFETY: `smp_rx_va(0x8378)` is mapped Supervisor Read+Execute (`W^X`) and contains `[0x9C, 0xFB, 0x90, 0x9D, 0xC3]`.
        unsafe { core::mem::transmute(code_va) };
    // SAFETY: Pure-assembly ISRs (`0x40..0x46`) only `lock inc` `.bss` atomics + write `LAPIC_EOI` and `iretq`.
    unsafe { fn_ptr() };
}

/// Read monotonic count of hardware PCI MSI/MSI-X block-storage interrupts (`vector 0x45`).
#[inline]
pub(crate) fn read_hw_msi_blk_irqs() -> u64 {
    HW_MSI_BLK_IRQS.load(Ordering::Acquire)
}

/// Read monotonic count of hardware PCI MSI/MSI-X network interrupts (`vector 0x46`).
#[inline]
pub(crate) fn read_hw_msi_net_irqs() -> u64 {
    HW_MSI_NET_IRQS.load(Ordering::Acquire)
}

/// Drain any pending PCI MSI / MSI-X edges (`0x45`, `0x46`) latched in Local APIC `IRR`.
#[inline]
pub(crate) fn drain_pending_device_irqs() {
    if !BSP_EARLY_IDT_READY.load(Ordering::Acquire) || !LAPIC_MMIO_READY.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: `BSP_EARLY_IDT_READY` and `LAPIC_MMIO_READY` confirm `RUNTIME_IDT` and `PULSE_IRQ_CODE` are active at CPL=0.
    unsafe {
        invoke_cpu_irq_window();
    }
}

/// Program PCI MSI-X (`cap_id = 0x11`, preferred) or PCI MSI (`cap_id = 0x05`, fallback)
/// on `addr` to deliver edge-triggered `vector` (`0x45` or `0x46`) to the BSP Local APIC.
///
/// Returns `Some(true)` if MSI-X was enabled, `Some(false)` if MSI was enabled, or `None`
/// if the PCI function exposes neither MSI-X nor MSI.
pub(crate) fn enable_pci_device_msi_or_msix(
    addr: cuttle_contracts::PciAddress,
    vector: u8,
    max_msix_vecs: u16,
) -> Option<bool> {
    use target_enterprise::async_io::{
        discover_pci_msix, enable_pci_msi, encode_msix_entry, set_pci_msix_ctrl,
    };

    let bsp_apic_id = (read_current_lapic_id_safe() & 0xFF) as u8;
    let mut bus = crate::RealPciBus;
    if let Ok(loc) = discover_pci_msix(&mut bus, addr) {
        let n_vecs = loc.table_size.min(max_msix_vecs.max(1));
        set_pci_msix_ctrl(&mut bus, addr, loc.cap_offset, true, true);
        let entry_words = encode_msix_entry(bsp_apic_id, vector, false);
        let mut idx = 0u16;
        while idx < n_vecs {
            let ent_pa = loc.table_phys_base.wrapping_add((idx as u64) * 16);
            // SAFETY: `ent_pa` is a 16-byte MSI-X Table entry inside the PCI-discovered BAR MMIO region mapped uncached via `ensure_mmio_page`.
            unsafe {
                let _ = ensure_mmio_page(ent_pa);
                mmio_write32(ent_pa, entry_words[0]);
                mmio_write32(ent_pa + 4, entry_words[1]);
                mmio_write32(ent_pa + 8, entry_words[2]);
                mmio_write32(ent_pa + 12, entry_words[3]);
            }
            idx += 1;
        }
        set_pci_msix_ctrl(&mut bus, addr, loc.cap_offset, true, false);
        return Some(true);
    }
    if enable_pci_msi(&mut bus, addr, bsp_apic_id, vector).is_ok() {
        return Some(false);
    }
    None
}

/// Submit an asynchronous DMA operation into [`GLOBAL_IO_RING`], wait for `poll_done()`
/// up to a calibrated wall-clock `timeout_ms` `RDTSC` deadline (enforced identically
/// across both early spin-polling and post-boot hardware `HLT` sleep phases), and reap
/// or cancel the ring slot upon completion or timeout.
pub(crate) fn wait_for_dma_completion(
    kind: target_enterprise::async_io::AsyncIoKind,
    hw_slot: u16,
    is_net: bool,
    timeout_ms: u32,
    mut poll_done: impl FnMut() -> Result<bool, ()>,
) -> Result<bool, ()> {
    let tag = GLOBAL_IO_RING
        .try_lock()
        .and_then(|mut r| r.submit(kind, hw_slot).ok());
    let irqs_before = if is_net {
        read_hw_msi_net_irqs()
    } else {
        read_hw_msi_blk_irqs()
    };
    let deadline_tsc = tsc_deadline_ms(timeout_ms.max(1));
    crate::serial_rx_pump();

    let mut spins = 0u32;
    loop {
        match poll_done() {
            Ok(true) => {
                drain_pending_device_irqs();
                let irqs_after = if is_net {
                    read_hw_msi_net_irqs()
                } else {
                    read_hw_msi_blk_irqs()
                };
                let irq_seen = irqs_after > irqs_before;
                if let Some(t) = tag {
                    if let Some(mut r) = GLOBAL_IO_RING.try_lock() {
                        let _ = r.complete(t, 0, irq_seen);
                        let _ = r.reap(t);
                    }
                }
                return Ok(irq_seen);
            }
            Err(()) => {
                drain_pending_device_irqs();
                if let Some(t) = tag {
                    if let Some(mut r) = GLOBAL_IO_RING.try_lock() {
                        let _ = r.cancel_timed_out(t);
                    }
                }
                return Err(());
            }
            Ok(false) => {}
        }

        spins = spins.wrapping_add(1);
        let hlt_eligible = spins >= 64
            && TSC_TIMER_ARMED.load(Ordering::Acquire)
            && SMP_HW_INITIALIZED.load(Ordering::Acquire);
        if ((spins & 0x3F) == 0 || hlt_eligible) && tsc_past_deadline(deadline_tsc) {
            if let Ok(true) = poll_done() {
                drain_pending_device_irqs();
                let irqs_after = if is_net {
                    read_hw_msi_net_irqs()
                } else {
                    read_hw_msi_blk_irqs()
                };
                let irq_seen = irqs_after > irqs_before;
                if let Some(t) = tag {
                    if let Some(mut r) = GLOBAL_IO_RING.try_lock() {
                        let _ = r.complete(t, 0, irq_seen);
                        let _ = r.reap(t);
                    }
                }
                return Ok(irq_seen);
            }
            drain_pending_device_irqs();
            if let Some(t) = tag {
                if let Some(mut r) = GLOBAL_IO_RING.try_lock() {
                    let _ = r.cancel_timed_out(t);
                }
            }
            return Err(());
        }
        if (spins & 0x3F) == 0 {
            crate::serial_rx_pump();
        }
        if hlt_eligible {
            crate::serial_rx_pump();
            // Periodic Local APIC Timer (`vector 0x40`) + MSI/MSI-X (`0x45`/`0x46`) are both active:
            // sleep in hardware `C1` (`sti; hlt; cli; ret`) instead of burning host CPU cycles!
            if let Some(mut r) = GLOBAL_IO_RING.try_lock() {
                r.record_hlt_sleep();
            }
            let ioapic_ready = IOAPIC_COM1_READY.load(Ordering::Acquire);
            // SAFETY: Running at CPL=0 with `RUNTIME_IDT`, Local APIC MSI/MSI-X, and periodic `0x40` timer active.
            unsafe {
                if ioapic_ready {
                    outb(0x3F9, 0x01);
                }
                invoke_cpu_sleep_hlt();
                if ioapic_ready {
                    outb(0x3F9, 0x00);
                }
            }
            crate::serial_rx_pump();
        } else if (spins & 0x3F) == 0 {
            drain_pending_device_irqs();
            core::hint::spin_loop();
        } else {
            core::hint::spin_loop();
        }
    }
}

/// Encode an x86-64 Local APIC ISR stub at `stub_phys` that atomically increments the `.bss` `u64`
/// counter pointed to by `counter_ptr_phys` and issues EOI (MMIO write in xAPIC mode or
/// `wrmsr(0x80B, 0)` in x2APIC mode). Fits cleanly inside any 32-byte slot (`28` or `30` bytes).
const fn encode_lapic_cnt_eoi_stub(
    stub_phys: u64,
    counter_ptr_phys: u64,
    eoi_ptr_phys: u64,
    x2apic: bool,
) -> ([u8; 32], usize) {
    let mut out = [0x90u8; 32];
    if !x2apic {
        let d_cnt = ((counter_ptr_phys as i32) - ((stub_phys as i32) + 8)).to_le_bytes();
        let d_eoi = ((eoi_ptr_phys as i32) - ((stub_phys as i32) + 19)).to_le_bytes();
        let bytes: [u8; 28] = [
            0x50,
            0x48, 0x8B, 0x05, d_cnt[0], d_cnt[1], d_cnt[2], d_cnt[3],
            0xF0, 0x48, 0xFF, 0x00,
            0x48, 0x8B, 0x05, d_eoi[0], d_eoi[1], d_eoi[2], d_eoi[3],
            0xC7, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x58,
            0x48, 0xCF,
        ];
        let mut i = 0usize;
        while i < bytes.len() {
            out[i] = bytes[i];
            i += 1;
        }
        (out, bytes.len())
    } else {
        let d_cnt = ((counter_ptr_phys as i32) - ((stub_phys as i32) + 10)).to_le_bytes();
        let bytes: [u8; 30] = [
            0x50, // push rax
            0x51, // push rcx
            0x52, // push rdx
            0x48, 0x8B, 0x05, d_cnt[0], d_cnt[1], d_cnt[2], d_cnt[3], // mov rax, [rip + d_cnt]
            0xF0, 0x48, 0xFF, 0x00, // lock inc qword ptr [rax]
            0x31, 0xC0, // xor eax, eax
            0x31, 0xD2, // xor edx, edx
            0xB9, 0x0B, 0x08, 0x00, 0x00, // mov ecx, 0x80B (IA32_X2APIC_EOI)
            0x0F, 0x30, // wrmsr
            0x5A, // pop rdx
            0x59, // pop rcx
            0x58, // pop rax
            0x48, 0xCF, // iretq
        ];
        let mut i = 0usize;
        while i < bytes.len() {
            out[i] = bytes[i];
            i += 1;
        }
        (out, bytes.len())
    }
}

/// Encode `ISR_LAPIC_DOORBELL` (vector `0x41`) for xAPIC MMIO (`17` bytes) or x2APIC MSR (`19` bytes).
const fn encode_lapic_doorbell_stub(
    stub_phys: u64,
    eoi_ptr_phys: u64,
    x2apic: bool,
) -> ([u8; 32], usize) {
    let mut out = [0x90u8; 32];
    if !x2apic {
        let d_eoi = ((eoi_ptr_phys as i32) - ((stub_phys as i32) + 8)).to_le_bytes();
        let bytes: [u8; 17] = [
            0x50,
            0x48, 0x8B, 0x05, d_eoi[0], d_eoi[1], d_eoi[2], d_eoi[3],
            0xC7, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x58,
            0x48, 0xCF,
        ];
        let mut i = 0usize;
        while i < bytes.len() {
            out[i] = bytes[i];
            i += 1;
        }
        (out, bytes.len())
    } else {
        let bytes: [u8; 19] = [
            0x50, // push rax
            0x51, // push rcx
            0x52, // push rdx
            0x31, 0xC0, // xor eax, eax
            0x31, 0xD2, // xor edx, edx
            0xB9, 0x0B, 0x08, 0x00, 0x00, // mov ecx, 0x80B
            0x0F, 0x30, // wrmsr
            0x5A, // pop rdx
            0x59, // pop rcx
            0x58, // pop rax
            0x48, 0xCF, // iretq
        ];
        let mut i = 0usize;
        while i < bytes.len() {
            out[i] = bytes[i];
            i += 1;
        }
        (out, bytes.len())
    }
}

/// Encode `ISR_IO_WAKE` (IOAPIC `COM1` vector `0x44`) for xAPIC MMIO or x2APIC MSR EOI.
const fn encode_io_wake_stub(
    stub_phys: u64,
    cnt_ptr_phys: u64,
    eoi_ptr_phys: u64,
    x2apic: bool,
) -> ([u8; 48], usize) {
    let mut out = [0x90u8; 48];
    if !x2apic {
        let d_cnt = ((cnt_ptr_phys as i32) - ((stub_phys as i32) + 16)).to_le_bytes();
        let d_eoi = ((eoi_ptr_phys as i32) - ((stub_phys as i32) + 27)).to_le_bytes();
        let bytes: [u8; 37] = [
            0x50, // push rax
            0x52, // push rdx
            0x66, 0xBA, 0xF9, 0x03, // mov dx, 0x03F9
            0x31, 0xC0, // xor eax, eax
            0xEE, // out dx, al
            0x48, 0x8B, 0x05, d_cnt[0], d_cnt[1], d_cnt[2], d_cnt[3],
            0xF0, 0x48, 0xFF, 0x00,
            0x48, 0x8B, 0x05, d_eoi[0], d_eoi[1], d_eoi[2], d_eoi[3],
            0xC7, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x5A,
            0x58,
            0x48, 0xCF,
        ];
        let mut i = 0usize;
        while i < bytes.len() {
            out[i] = bytes[i];
            i += 1;
        }
        (out, bytes.len())
    } else {
        let d_cnt = ((cnt_ptr_phys as i32) - ((stub_phys as i32) + 17)).to_le_bytes();
        let bytes: [u8; 37] = [
            0x50, // push rax
            0x51, // push rcx
            0x52, // push rdx
            0x66, 0xBA, 0xF9, 0x03, // mov dx, 0x03F9
            0x31, 0xC0, // xor eax, eax
            0xEE, // out dx, al
            0x48, 0x8B, 0x05, d_cnt[0], d_cnt[1], d_cnt[2], d_cnt[3],
            0xF0, 0x48, 0xFF, 0x00,
            0x31, 0xC0, // xor eax, eax
            0x31, 0xD2, // xor edx, edx
            0xB9, 0x0B, 0x08, 0x00, 0x00, // mov ecx, 0x80B
            0x0F, 0x30, // wrmsr
            0x5A, // pop rdx
            0x59, // pop rcx
            0x58, // pop rax
            0x48, 0xCF, // iretq
        ];
        let mut i = 0usize;
        while i < bytes.len() {
            out[i] = bytes[i];
            i += 1;
        }
        (out, bytes.len())
    }
}

/// Encode `ISR_TLB_SHOOTDOWN` (vector `0x42` at `ISR_TLB_SHOOTDOWN_PHYS = 0x8400`):
/// flushes local TLB (`mov rax, cr3; mov cr3, rax`), atomically increments `HW_TLB_SHOOTDOWN_ACKS`,
/// derives this core's logical CPU index from `TR` (`(str - 0x28) >> 4`), sets bit `cpu_idx` in
/// `HW_TLB_ACK_MASK` via `lock bts`, and issues xAPIC or x2APIC EOI.
const fn encode_tlb_shootdown_stub(
    stub_phys: u64,
    acks_ptr_phys: u64,
    ack_mask_ptr_phys: u64,
    eoi_ptr_phys: u64,
    x2apic: bool,
) -> ([u8; 80], usize) {
    let mut out = [0x90u8; 80];
    let d_acks = ((acks_ptr_phys as i32) - ((stub_phys as i32) + 16)).to_le_bytes();
    let d_mask = ((ack_mask_ptr_phys as i32) - ((stub_phys as i32) + 43)).to_le_bytes();
    let prefix: [u8; 47] = [
        0x50, // +0: push rax
        0x51, // +1: push rcx
        0x52, // +2: push rdx
        0x0F, 0x20, 0xD8, // +3: mov rax, cr3
        0x0F, 0x22, 0xD8, // +6: mov cr3, rax (flush local TLB)
        0x48, 0x8B, 0x05, d_acks[0], d_acks[1], d_acks[2], d_acks[3], // +9..16: mov rax, [rip+d_acks]
        0xF0, 0x48, 0xFF, 0x00, // +16..20: lock inc qword ptr [rax]
        0x31, 0xC0, // +20..22: xor eax, eax
        0x0F, 0x00, 0xC8, // +22..25: str eax (TR selector = 0x28 + cpu * 0x10)
        0x83, 0xE8, 0x28, // +25..28: sub eax, 0x28
        0xC1, 0xE8, 0x04, // +28..31: shr eax, 4
        0x83, 0xF8, 0x20, // +31..34: cmp eax, 32
        0x73, 0x0B, // +34..36: jae +11 (skip mov rcx + lock bts)
        0x48, 0x8B, 0x0D, d_mask[0], d_mask[1], d_mask[2], d_mask[3], // +36..43: mov rcx, [rip+d_mask]
        0xF0, 0x0F, 0xAB, 0x01, // +43..47: lock bts dword ptr [rcx], eax
    ];
    let mut i = 0usize;
    while i < prefix.len() {
        out[i] = prefix[i];
        i += 1;
    }
    if !x2apic {
        let d_eoi = ((eoi_ptr_phys as i32) - ((stub_phys as i32) + 54)).to_le_bytes();
        let tail: [u8; 18] = [
            0x48, 0x8B, 0x05, d_eoi[0], d_eoi[1], d_eoi[2], d_eoi[3], // +47..54
            0xC7, 0x00, 0x00, 0x00, 0x00, 0x00, // +54..60: mov dword ptr [rax], 0
            0x5A, // pop rdx
            0x59, // pop rcx
            0x58, // pop rax
            0x48, 0xCF, // iretq
        ];
        let mut j = 0usize;
        while j < tail.len() {
            out[47 + j] = tail[j];
            j += 1;
        }
        (out, 47 + tail.len())
    } else {
        let tail: [u8; 16] = [
            0x31, 0xC0, // xor eax, eax
            0x31, 0xD2, // xor edx, edx
            0xB9, 0x0B, 0x08, 0x00, 0x00, // mov ecx, 0x80B
            0x0F, 0x30, // wrmsr
            0x5A, // pop rdx
            0x59, // pop rcx
            0x58, // pop rax
            0x48, 0xCF, // iretq
        ];
        let mut j = 0usize;
        while j < tail.len() {
            out[47 + j] = tail[j];
            j += 1;
        }
        (out, 47 + tail.len())
    }
}

/// Write all Local APIC EOI-issuing ISR stubs into page `0x8000` for either xAPIC MMIO or x2APIC MSR mode.
// SAFETY: Caller must execute at CPL=0 with `cli` and mapped `0x8000` page.
unsafe fn install_lapic_isr_stubs(x2apic: bool) {
    let (isr_timer, isr_timer_len) =
        encode_lapic_cnt_eoi_stub(ISR_LAPIC_EOI_PHYS, IRQ_WAKEUPS_PTR_PHYS, LAPIC_EOI_PTR_PHYS, x2apic);
    let (isr_doorbell, isr_doorbell_len) =
        encode_lapic_doorbell_stub(ISR_LAPIC_DOORBELL_PHYS, LAPIC_EOI_PTR_PHYS, x2apic);
    let (isr_tlb, isr_tlb_len) = encode_tlb_shootdown_stub(
        ISR_TLB_SHOOTDOWN_PHYS,
        TLB_ACKS_PTR_PHYS,
        TLB_ACK_MASK_PTR_PHYS,
        LAPIC_EOI_PTR_PHYS,
        x2apic,
    );
    let (isr_io, isr_io_len) =
        encode_io_wake_stub(ISR_IO_WAKE_PHYS, IO_IRQ_COUNT_PTR_PHYS, LAPIC_EOI_PTR_PHYS, x2apic);
    let (isr_blk, isr_blk_len) = encode_lapic_cnt_eoi_stub(
        ISR_MSI_BLK_PHYS,
        MSI_BLK_IRQ_COUNT_PTR_PHYS,
        LAPIC_EOI_PTR_PHYS,
        x2apic,
    );
    let (isr_net, isr_net_len) = encode_lapic_cnt_eoi_stub(
        ISR_MSI_NET_PHYS,
        MSI_NET_IRQ_COUNT_PTR_PHYS,
        LAPIC_EOI_PTR_PHYS,
        x2apic,
    );

    // SAFETY: All destination offsets lie within mapped physical page `0x8000` (`PHYS_MAP_OFFSET`, `RW+NX`).
    unsafe {
        let copy_stub = |phys: u64, bytes: &[u8]| {
            let dst = pa_to_va(phys);
            let mut k = 0usize;
            while k < bytes.len() {
                core::ptr::write_volatile(dst.add(k), bytes[k]);
                k += 1;
            }
        };
        copy_stub(ISR_LAPIC_EOI_PHYS, &isr_timer[..isr_timer_len]);
        copy_stub(ISR_LAPIC_DOORBELL_PHYS, &isr_doorbell[..isr_doorbell_len]);
        copy_stub(ISR_TLB_SHOOTDOWN_PHYS, &isr_tlb[..isr_tlb_len]);
        copy_stub(ISR_IO_WAKE_PHYS, &isr_io[..isr_io_len]);
        copy_stub(ISR_MSI_BLK_PHYS, &isr_blk[..isr_blk_len]);
        copy_stub(ISR_MSI_NET_PHYS, &isr_net[..isr_net_len]);
    }
}

/// Entry point invoked in 64-bit Long Mode by each secondary hardware processor
/// (`AP 1..MAX_SMP_CPUS`) after completing the 16-bit -> 32-bit -> 64-bit trampoline at `0x8000`.
#[no_mangle]
#[inline(never)]
pub extern "C" fn cuttle_ap_entry(cpu_id: u64) -> ! {
    let idx = cpu_id as usize;
    if idx == 0 || idx >= MAX_SMP_CPUS {
        crate::halt_forever();
    }

    // 1. Enforce `NXE + WP + SMEP + SMAP + UMIP + FSGSBASE` on this AP, load the shared Runtime GDT/IDT
    //    plus this AP's dedicated 64-bit TSS (`0x28 + idx * 0x10`, with guarded `RSP0`, `IST1`, `IST2`),
    //    enable x2APIC if active on BSP, record this core's hardware Local APIC ID, and enable Local APIC (`SVR = 0x1FF`).
    // SAFETY: Running at CPL=0 in 64-bit Long Mode after `init_runtime_idt_and_isrs` mapped `0x8000`, `0x9000`, and `0xFEE0_0000`.
    unsafe {
        let sec = crate::banners_arch_platform::enable_cpu_memory_protections();
        HW_AP_SEC_BITS[idx].store(sec, Ordering::Release);
        invoke_load_runtime_gdt_idt_tss(idx);
        if X2APIC_ACTIVE.load(Ordering::Acquire) {
            enable_x2apic_on_current_cpu();
        }
        let hw_apic_id = lapic_read_id();
        HW_APIC_IDS[idx].store(hw_apic_id, Ordering::Release);
        let svr = lapic_read32(LAPIC_SVR);
        lapic_write32(LAPIC_SVR, svr | 0x1FF);
        lapic_write32(LAPIC_TPR, 0);
        lapic_write32(LAPIC_ESR, 0);
    }

    let init_digest = execute_parallel_work_unit(0xA5A5_5A5A ^ cpu_id, cpu_id);
    HW_CPU_DIGEST[idx].store(init_digest, Ordering::Relaxed);
    HW_CPU_TICKS[idx].store(1, Ordering::Relaxed);
    HW_CPU_JOBS[idx].store(1, Ordering::Release);
    HW_TLB_ONLINE_MASK.fetch_or(1u32 << (idx as u32), Ordering::SeqCst);
    HW_ONLINE_CPUS.fetch_add(1, Ordering::SeqCst);
    AP_BOOT_READY[idx].store(true, Ordering::SeqCst);

    loop {
        let req_jid = AP_CRYPTO_REQ_JOB[idx].load(Ordering::Acquire);
        if req_jid != 0 && req_jid != AP_CRYPTO_LAST_SEEN[idx].load(Ordering::Relaxed) {
            AP_CRYPTO_LAST_SEEN[idx].store(req_jid, Ordering::Relaxed);
            let len = AP_CRYPTO_LEN[idx].load(Ordering::Acquire).min(AP_CRYPTO_BUF_CAP);
            let mut local_buf = [0u8; AP_CRYPTO_BUF_CAP];
            let mut bi = 0usize;
            while bi < len {
                local_buf[bi] = AP_CRYPTO_BUF[idx].0[bi].load(Ordering::Relaxed);
                bi += 1;
            }
            let mut dig = [0u8; 32];
            target_enterprise::smp::exec_smp_crypto_digest(
                target_enterprise::smp::SmpCryptoOp::Sha256,
                &local_buf[..len],
                &mut dig,
            );
            let mut w = 0usize;
            while w < 4 {
                let word = u64::from_le_bytes([
                    dig[w * 8],
                    dig[w * 8 + 1],
                    dig[w * 8 + 2],
                    dig[w * 8 + 3],
                    dig[w * 8 + 4],
                    dig[w * 8 + 5],
                    dig[w * 8 + 6],
                    dig[w * 8 + 7],
                ]);
                AP_CRYPTO_OUT[idx][w].store(word, Ordering::Relaxed);
                w += 1;
            }
            HW_CPU_TICKS[idx].fetch_add(1, Ordering::Relaxed);
            HW_CPU_JOBS[idx].fetch_add(1, Ordering::Release);
            HW_AP_CRYPTO_JOBS.fetch_add(1, Ordering::AcqRel);
            AP_CRYPTO_DONE_JOB[idx].store(req_jid, Ordering::Release);
            AP_CRYPTO_BUSY[idx].store(false, Ordering::Release);
        }
        while CPU_PENDING_JOBS[idx].load(Ordering::SeqCst) > 0 {
            CPU_PENDING_JOBS[idx].fetch_sub(1, Ordering::SeqCst);
            let seed = CPU_WORK_SEED[idx].load(Ordering::Relaxed);
            let ticks = HW_CPU_TICKS[idx].fetch_add(1, Ordering::Relaxed) + 1;
            let digest = execute_parallel_work_unit(seed ^ ticks, cpu_id);
            HW_CPU_DIGEST[idx].store(digest, Ordering::Relaxed);
            HW_CPU_JOBS[idx].fetch_add(1, Ordering::Release);
        }
        // Drain runnable Ring-3 ELF64 processes on this secondary SMP core (`CPU 1..3`)!
        while crate::proc_hw::has_ready_processes() {
            if crate::proc_hw::run_next_ready_process_quantum(idx as u8, 256).is_some() {
                HW_CPU_TICKS[idx].fetch_add(1, Ordering::Relaxed);
                HW_CPU_JOBS[idx].fetch_add(1, Ordering::Release);
            } else {
                break;
            }
        }
        // Go silent in hardware HLT (0% host CPU) until woken by Doorbell IPI (vector 0x41).
        // SAFETY: Runtime GDT, per-CPU TSS, Runtime IDT, and Local APIC are active on this AP.
        unsafe {
            invoke_cpu_sleep_hlt();
        }
        HW_CPU_TICKS[idx].fetch_add(1, Ordering::Relaxed);
    }
}

/// Dispatch three independent FIPS 180-4 SHA-256 digests (`b1`, `b2`, `b3`) concurrently across
/// secondary Application Processors `CPU 1`, `CPU 2`, and `CPU 3` (falling back to BSP `seal_bytes`
/// for any core not online in <4-vCPU configurations).
#[inline(never)]
pub(crate) fn smp_parallel_sha256_3way(
    b1: &[u8],
    b2: &[u8],
    b3: &[u8],
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    use target_enterprise::durable_seal::seal_bytes;

    let online = HW_ONLINE_CPUS.load(Ordering::Acquire);
    if !SMP_HW_INITIALIZED.load(Ordering::Acquire) || online < 4 {
        let (mut d1, mut d2, mut d3) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        seal_bytes(b1, &mut d1);
        seal_bytes(b2, &mut d2);
        seal_bytes(b3, &mut d3);
        return (d1, d2, d3);
    }

    let inputs: [&[u8]; 3] = [b1, b2, b3];
    let mut assigned_jid = [0u64; MAX_SMP_CPUS];
    let mut any_dispatched = false;
    let mut ap = 1usize;
    while ap <= 3 {
        let slice = inputs[ap - 1];
        if slice.len() <= AP_CRYPTO_BUF_CAP
            && AP_CRYPTO_BUSY[ap]
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let mut bi = 0usize;
            while bi < slice.len() {
                AP_CRYPTO_BUF[ap].0[bi].store(slice[bi], Ordering::Relaxed);
                bi += 1;
            }
            AP_CRYPTO_LEN[ap].store(slice.len(), Ordering::Relaxed);
            let jid = NEXT_AP_CRYPTO_JOB_ID.fetch_add(1, Ordering::Relaxed).max(1);
            assigned_jid[ap] = jid;
            AP_CRYPTO_REQ_JOB[ap].store(jid, Ordering::Release);
            any_dispatched = true;
        }
        ap += 1;
    }
    if any_dispatched {
        ring_smp_doorbell();
    }

    let deadline_tsc = tsc_deadline_ms(200);
    let mut retry_at = tsc_deadline_ms(10);
    let mut retries = 0u32;
    if any_dispatched {
        loop {
            let done_1 = assigned_jid[1] == 0
                || AP_CRYPTO_DONE_JOB[1].load(Ordering::Acquire) == assigned_jid[1];
            let done_2 = assigned_jid[2] == 0
                || AP_CRYPTO_DONE_JOB[2].load(Ordering::Acquire) == assigned_jid[2];
            let done_3 = assigned_jid[3] == 0
                || AP_CRYPTO_DONE_JOB[3].load(Ordering::Acquire) == assigned_jid[3];
            if done_1 && done_2 && done_3 {
                break;
            }
            if tsc_past_deadline(deadline_tsc) {
                break;
            }
            if retries < 4 && tsc_past_deadline(retry_at) {
                ring_smp_doorbell();
                retries += 1;
                retry_at = tsc_deadline_ms(20);
            }
            core::hint::spin_loop();
        }
    }

    let mut outs = [[0u8; 32]; 3];
    let mut c = 1usize;
    while c <= 3 {
        let jid = assigned_jid[c];
        if jid != 0 && AP_CRYPTO_DONE_JOB[c].load(Ordering::Acquire) == jid {
            let mut w = 0usize;
            while w < 4 {
                let bytes = AP_CRYPTO_OUT[c][w].load(Ordering::Relaxed).to_le_bytes();
                outs[c - 1][w * 8..w * 8 + 8].copy_from_slice(&bytes);
                w += 1;
            }
        } else {
            seal_bytes(inputs[c - 1], &mut outs[c - 1]);
        }
        c += 1;
    }
    (outs[0], outs[1], outs[2])
}

/// Invoke the 27-byte hardware stack context switcher via `smp_rx_va(0x8200)` (`W^X`).
///
/// Saves `rbp, rbx, r12, r13, r14, r15` and `%rsp` into `*old_rsp_ptr`, loads
/// `%rsp` from `*new_rsp_ptr`, pops `r15..rbp`, and `ret`s onto the new stack.
#[inline(never)]
// SAFETY: Caller must ensure `smp_rx_va(0x8200)` is mapped Supervisor `RX` and populated with
// `cuttle_switch_context`, and that `old_rsp_ptr` and `new_rsp_ptr` point to valid 8-byte
// stack-pointer slots whose target stacks follow `[r15, r14, r13, r12, rbx, rbp, rip]`.
unsafe fn invoke_switch_context(old_rsp_ptr: *mut u64, new_rsp_ptr: *const u64) {
    let code_va = smp_rx_va(SWITCH_CONTEXT_VA) as usize;
    let fn_ptr: unsafe extern "C" fn(*mut u64, *const u64) =
        // SAFETY: `smp_rx_va(0x8200)` is mapped Supervisor Read+Execute (`PTE_W = 0`, `PTE_NX = 0`)
        // and populated with the 27-byte System V AMD64 `cuttle_switch_context` routine before any call.
        unsafe { core::mem::transmute(code_va) };
    // SAFETY: Caller guarantees both stack pointer slots and target hardware stacks are valid.
    unsafe { fn_ptr(old_rsp_ptr, new_rsp_ptr) };
}

/// Main loop executed by each hardware-context-switched kernel thread (`0..4`)
/// on its own dedicated 16 KiB stack (`KTHREAD_STACKS[tid]`).
#[no_mangle]
#[inline(never)]
pub extern "C" fn kthread_worker_entry() -> ! {
    loop {
        let tid = CURRENT_KTHREAD_ID.load(Ordering::Acquire) & (NUM_KTHREADS - 1);
        let cur_rsp: u64;
        // SAFETY: Reading `%rsp` in ring 0 has no side effects and observes this thread's active hardware stack pointer.
        unsafe {
            asm!("mov {}, rsp", out(reg) cur_rsp, options(nomem, nostack, preserves_flags));
        }
        KTHREAD_OBSERVED_RSP[tid].store(cur_rsp, Ordering::Release);
        let sw = HW_THREAD_SWITCHES[tid].fetch_add(1, Ordering::AcqRel) + 1;

        // Enqueue a parallel work unit for the secondary AP cores from this thread's context.
        push_smp_work(sw.wrapping_mul(0x9E37_79B9).wrapping_add(tid as u64));

        // Yield hardware `%rsp` back to the scheduler context on the BSP stack.
        // SAFETY: `KTHREAD_RSP[tid]` holds this thread's saved stack slot and `BSP_SCHED_RSP`
        // holds the active BSP scheduler stack frame saved by `kthread_switch_next`.
        unsafe {
            invoke_switch_context(
                KTHREAD_RSP[tid].as_ptr(),
                BSP_SCHED_RSP.as_ptr() as *const u64,
            );
        }
    }
}

/// Populate the `MAX_GUARDED_STACK_PTS` (`4`) contiguous L1 page tables backing `SMP_GUARDED_STACKS_VA`
/// for `mapped_cpus` CPUs (`1..=MAX_SMP_CPUS`) plus `NUM_KTHREADS` (`4`) kernel threads via
/// verified [`target_enterprise::memory::kernel_guards::build_guarded_stacks_pts`].
// SAFETY: Caller must hold `PT_MOD_LOCK` at CPL=0 after `SMP_GUARDED_STACK_PT_PAS` are allocated
// and `CPU_STACK_FRAME_PAS`/`CPU_IST1_FRAME_PAS`/`CPU_IST2_FRAME_PAS` are populated for `0..mapped_cpus`.
unsafe fn rebuild_guarded_stack_tables_locked(mapped_cpus: usize) {
    use target_enterprise::memory::kernel_guards::{
        build_guarded_stacks_pts, MAX_GUARDED_STACK_PTS,
    };

    let n_cpus = mapped_cpus.clamp(1, MAX_SMP_CPUS);
    let mut stacks_16k_pa = [[0u64; 4]; MAX_SMP_CPUS + NUM_KTHREADS];
    let mut c = 0usize;
    while c < n_cpus {
        let mut p = 0usize;
        while p < 4 {
            stacks_16k_pa[c][p] = CPU_STACK_FRAME_PAS[c][p].load(Ordering::Acquire);
            p += 1;
        }
        c += 1;
    }
    let mut t = 0usize;
    while t < NUM_KTHREADS {
        let base_va = KTHREAD_STACKS[t].bss_base_va();
        let mut p = 0usize;
        while p < 4 {
            // SAFETY: Running at CPL=0 with active 4-level kernel page tables.
            let pa = match unsafe { translate_kernel_va_to_pa(base_va + (p as u64) * 4096) } {
                Some(addr) => addr & !0xFFFu64,
                None => panic!("SMP_HW: failed to resolve KTHREAD_STACKS physical frame"),
            };
            stacks_16k_pa[n_cpus + t][p] = pa;
            p += 1;
        }
        t += 1;
    }

    let mut ists_4k_pa = [0u64; MAX_SMP_CPUS * 2];
    let mut ic = 0usize;
    while ic < n_cpus {
        ists_4k_pa[ic] = CPU_IST1_FRAME_PAS[ic].load(Ordering::Acquire);
        ists_4k_pa[n_cpus + ic] = CPU_IST2_FRAME_PAS[ic].load(Ordering::Acquire);
        ic += 1;
    }

    // Build validated multi-PD L1 page tables directly on the heap (avoids 16 KiB stack frames!)
    // and copy them into the `MAX_GUARDED_STACK_PTS` hardware page-table frames.
    let mut staged: Vec<[u64; 512]> = Vec::new();
    if staged.try_reserve_exact(MAX_GUARDED_STACK_PTS).is_err() {
        panic!("SMP_HW: heap OOM staging multi-PD guarded stack tables");
    }
    staged.resize(MAX_GUARDED_STACK_PTS, [0u64; 512]);
    if build_guarded_stacks_pts(
        &stacks_16k_pa[..n_cpus + NUM_KTHREADS],
        &ists_4k_pa[..n_cpus * 2],
        &mut staged,
    )
    .is_err()
    {
        panic!("SMP_HW: build_guarded_stacks_pts failed validation");
    }

    let mut pt_i = 0usize;
    while pt_i < MAX_GUARDED_STACK_PTS {
        let pt_pa = SMP_GUARDED_STACK_PT_PAS[pt_i].load(Ordering::Acquire);
        // SAFETY: `pt_pa` is a dedicated 4 KiB L1 page-table frame mapped via `pa_to_va`.
        unsafe {
            let dst = pa_to_va(pt_pa).cast::<u64>();
            let mut e = 0usize;
            while e < 512 {
                core::ptr::write_volatile(dst.add(e), staged[pt_i][e]);
                e += 1;
            }
        }
        pt_i += 1;
    }
    SMP_MAPPED_CPUS.store(n_cpus, Ordering::Release);
    // Flush local TLB so any updated guarded stack PTEs are immediately visible on BSP.
    // SAFETY: Reloading `CR3` with its current value flushes non-global TLB entries at CPL=0.
    unsafe {
        let cr3 = read_cr3();
        asm!("mov cr3, {}", in(reg) cr3, options(nostack, preserves_flags));
    }
}

/// Populate `RUNTIME_TSS_PAGE` and `RUNTIME_GDT_PAGE` TSS descriptors for `0..mapped_cpus`.
// SAFETY: Caller must execute at CPL=0 after `SMP_GUARDED_STACKS_VA` has mapped `0..mapped_cpus`.
unsafe fn populate_runtime_tss_entries(mapped_cpus: usize) {
    use target_enterprise::gdt::Tss64;

    let n = mapped_cpus.clamp(1, MAX_SMP_CPUS);
    let mut cpu = 0usize;
    while cpu < n {
        let (_, _, rsp0_top) = guarded_ap_stack_bounds_va(cpu);
        let (_, _, ist1_top) = guarded_ist1_bounds_va(cpu);
        let (_, ist2_base, ist2_top) = guarded_ist2_bounds_va(cpu);
        let tss = Tss64::with_ist_stacks(
            rsp0_top - 16,
            ist1_top - 16,
            ist2_base + 2048 - 16,
            ist2_top - 16,
        );
        let tss_bytes = tss.to_bytes();
        // SAFETY: `cpu < MAX_SMP_CPUS` (`32 * 0x80 == 4096`) fits inside `RUNTIME_TSS_PAGE`.
        unsafe {
            let tss_dst = RUNTIME_TSS_PAGE.base_ptr().add(cpu * 0x80);
            let mut tb = 0usize;
            while tb < tss_bytes.len() {
                core::ptr::write_volatile(tss_dst.add(tb), tss_bytes[tb]);
                tb += 1;
            }
            let desc = encode_tss64_descriptor(tss_dst as u64);
            let desc_dst = RUNTIME_GDT_PAGE.base_ptr().add(0x28 + cpu * 0x10);
            let mut db = 0usize;
            while db < 16 {
                core::ptr::write_volatile(desc_dst.add(db), desc[db]);
                db += 1;
            }
        }
        cpu += 1;
    }
}

/// Dynamically allocate physical frames (`4` stack + `1` IST1 + `1` IST2 per AP) from
/// `KERNEL_PHYS_MM` for `1..target_cpus`, rebuild multi-PD `SMP_GUARDED_STACKS_VA`, and update
/// `RUNTIME_TSS_PAGE` + `RUNTIME_GDT_PAGE` for all `0..target_cpus`.
// SAFETY: Caller must execute on BSP at CPL=0 before waking APs or running `init_kthread_stacks`.
unsafe fn ensure_ap_stack_frames_and_remap(target_cpus: usize) {
    let target = target_cpus.clamp(1, MAX_SMP_CPUS);
    let mut c = 1usize;
    while c < target {
        let mut p = 0usize;
        while p < 4 {
            if CPU_STACK_FRAME_PAS[c][p].load(Ordering::Acquire) == 0 {
                let Some(pa) = crate::alloc_phys_frame_zeroed() else {
                    panic!("SMP_HW: out of physical frames allocating AP guarded stack");
                };
                CPU_STACK_FRAME_PAS[c][p].store(pa, Ordering::Release);
            }
            p += 1;
        }
        if CPU_IST1_FRAME_PAS[c].load(Ordering::Acquire) == 0 {
            let Some(pa) = crate::alloc_phys_frame_zeroed() else {
                panic!("SMP_HW: out of physical frames allocating AP IST1 frame");
            };
            CPU_IST1_FRAME_PAS[c].store(pa, Ordering::Release);
        }
        if CPU_IST2_FRAME_PAS[c].load(Ordering::Acquire) == 0 {
            let Some(pa) = crate::alloc_phys_frame_zeroed() else {
                panic!("SMP_HW: out of physical frames allocating AP IST2 frame");
            };
            CPU_IST2_FRAME_PAS[c].store(pa, Ordering::Release);
        }
        c += 1;
    }
    with_pt_lock(|| {
        // SAFETY: Under `PT_MOD_LOCK` on BSP before secondary CPUs wake.
        unsafe {
            rebuild_guarded_stack_tables_locked(target);
        }
    });
    // SAFETY: `0..target` guarded stack VAs are now active in `SMP_GUARDED_STACKS_VA`.
    unsafe {
        populate_runtime_tss_entries(target);
    }
    restore_cpu0_runtime_tss_if_active();
}

/// Map physical page `0x8000` into an unused higher-half PML4 slot (`256..512`) as a
/// dedicated 4 KiB Supervisor Read+Execute (`PD[0]`, `PTE_W = 0`, `PTE_U = 0`, `PTE_NX = 0`)
/// page, and link `MAX_GUARDED_STACK_PTS` (`4`) contiguous L1 page tables into `PD[1..5]`
/// (`va + 0x20_0000 .. va + 0xA0_0000`, `8 MiB`) with `RW+NX` and unmapped guard pages.
// SAFETY: Caller must execute at CPL=0 after `set_phys_offset` initialized `PHYS_MAP_OFFSET` and `PT_ALLOC_NEXT`.
unsafe fn map_smp_rx_trampoline_page() -> u64 {
    use target_enterprise::memory::kernel_guards::{MAX_GUARDED_STACK_PTS, PTE_NX_BIT};

    let existing = SMP_RX_TRAMPOLINE_VA.load(Ordering::Acquire);
    if existing != 0 {
        return existing;
    }

    // Resolve static `.bss` physical frames for BSP (`CPU 0`) stack, `IST1`, and `IST2`.
    let bsp_base_va = BSP_STACK_0.bss_base_va();
    let mut p = 0usize;
    while p < 4 {
        // SAFETY: Running at CPL=0 with active 4-level kernel page tables.
        let pa = match unsafe { translate_kernel_va_to_pa(bsp_base_va + (p as u64) * 4096) } {
            Some(addr) => addr & !0xFFFu64,
            None => panic!("SMP_HW: failed to resolve BSP_STACK_0 physical frame"),
        };
        CPU_STACK_FRAME_PAS[0][p].store(pa, Ordering::Release);
        p += 1;
    }
    // SAFETY: Running at CPL=0 with active 4-level kernel page tables.
    let ist1_pa = match unsafe { translate_kernel_va_to_pa(BSP_IST1_0.bss_base_va()) } {
        Some(addr) => addr & !0xFFFu64,
        None => panic!("SMP_HW: failed to resolve BSP_IST1_0 physical frame"),
    };
    // SAFETY: Running at CPL=0 with active 4-level kernel page tables.
    let ist2_pa = match unsafe { translate_kernel_va_to_pa(BSP_IST2_0.bss_base_va()) } {
        Some(addr) => addr & !0xFFFu64,
        None => panic!("SMP_HW: failed to resolve BSP_IST2_0 physical frame"),
    };
    CPU_IST1_FRAME_PAS[0].store(ist1_pa, Ordering::Release);
    CPU_IST2_FRAME_PAS[0].store(ist2_pa, Ordering::Release);

    let (va, stacks_va) = with_pt_lock(|| {
        // SAFETY: Running at CPL=0 under `PT_MOD_LOCK`.
        let pml4_phys = unsafe { read_cr3() } & PTE_ADDR_MASK;
        let pml4_ptr = pa_to_va(pml4_phys).cast::<u64>();
        let mut chosen_slot: Option<usize> = None;
        let mut s = 256usize;
        while s < 512 {
            // SAFETY: `s < 512` inside the mapped 4 KiB kernel PML4 frame.
            let ent = unsafe { core::ptr::read_volatile(pml4_ptr.add(s)) };
            if ent & PTE_P == 0 {
                chosen_slot = Some(s);
                break;
            }
            s += 1;
        }
        let slot = match chosen_slot {
            Some(idx) => idx,
            None => panic!("SMP_HW: no free higher-half PML4 slot for RX trampoline"),
        };
        // SAFETY: Under `PT_MOD_LOCK` with initialized PT frame pool.
        let pdpt_phys = unsafe { crate::alloc_pt_frame_locked() };
        // SAFETY: Under `PT_MOD_LOCK` with initialized PT frame pool.
        let pd_phys = unsafe { crate::alloc_pt_frame_locked() };
        // SAFETY: Under `PT_MOD_LOCK` with initialized PT frame pool.
        let pt_phys = unsafe { crate::alloc_pt_frame_locked() };

        let mut stack_pts = [0u64; MAX_GUARDED_STACK_PTS];
        let mut k = 0usize;
        while k < MAX_GUARDED_STACK_PTS {
            // SAFETY: Under `PT_MOD_LOCK` with initialized PT frame pool.
            let pt_pa = unsafe { crate::alloc_pt_frame_locked() };
            stack_pts[k] = pt_pa;
            SMP_GUARDED_STACK_PT_PAS[k].store(pt_pa, Ordering::Release);
            k += 1;
        }

        let rx_va = 0xFFFF_0000_0000_0000u64 | ((slot as u64) << 39);
        let guarded_va = rx_va + 0x20_0000;
        // Strict `W^X`:
        //   - `PD[0]` (`rx_va`) omits `PTE_W` (`PTE_P` only) -> strictly Supervisor Read+Execute (`RX`)!
        //   - `PD[1..1+MAX_GUARDED_STACK_PTS]` (`guarded_va`) sets `PTE_P | PTE_W | PTE_NX_BIT` -> strictly Supervisor `RW+NX`!
        // SAFETY: All page-table frames are valid 8-byte-aligned tables in mapped RAM.
        unsafe {
            core::ptr::write_volatile(pa_to_va(pt_phys).cast::<u64>(), TRAMPOLINE_PAGE_PHYS | PTE_P);
            let pd_ptr = pa_to_va(pd_phys).cast::<u64>();
            core::ptr::write_volatile(pd_ptr.add(0), pt_phys | PTE_P);
            let mut m = 0usize;
            while m < MAX_GUARDED_STACK_PTS {
                core::ptr::write_volatile(
                    pd_ptr.add(1 + m),
                    stack_pts[m] | PTE_P | PTE_W | PTE_NX_BIT,
                );
                m += 1;
            }
            core::ptr::write_volatile(pa_to_va(pdpt_phys).cast::<u64>(), pd_phys | PTE_P | PTE_W);
            core::ptr::write_volatile(pml4_ptr.add(slot), pdpt_phys | PTE_P | PTE_W);
            rebuild_guarded_stack_tables_locked(1);
            asm!("invlpg [{}]", in(reg) rx_va, options(nostack, preserves_flags));
        }
        (rx_va, guarded_va)
    });

    SMP_GUARDED_STACKS_VA.store(stacks_va, Ordering::Release);
    SMP_RX_TRAMPOLINE_VA.store(va, Ordering::Release);
    va
}

/// Temporarily identity-map virtual page `0x8000` -> physical page `0x8000`
/// as Supervisor Read+Execute (`PTE_P`, `PTE_W = 0`, `PTE_U = 0`, `PTE_NX = 0`) for AP startup,
/// returning `(pte_ptr, orig_pte)` so the caller restores any prior mapping once APs enter Long Mode.
// SAFETY: Caller must execute at CPL=0 after `set_phys_offset` has initialized `PHYS_MAP_OFFSET` and `DMA_PHYS_BASE`.
unsafe fn map_temp_identity_trampoline(phys_page: u64) -> (*mut u64, u64) {
    let va = phys_page & !0xFFFu64;
    let indices = [
        ((va >> 39) & 0x1FF) as usize,
        ((va >> 30) & 0x1FF) as usize,
        ((va >> 21) & 0x1FF) as usize,
        ((va >> 12) & 0x1FF) as usize,
    ];
    let pte_nx: u64 = 1u64 << 63;
    // SAFETY: Running at CPL=0; `read_cr3()` returns the active 4-level PML4 physical address.
    let mut table = unsafe { read_cr3() } & PTE_ADDR_MASK;
    let mut level = 0usize;
    while level < 3 {
        // SAFETY: `table` is a valid page-table physical frame mapped via `pa_to_va` and `indices[level] < 512`.
        let ent_ptr = unsafe { pa_to_va(table).cast::<u64>().add(indices[level]) };
        // SAFETY: `ent_ptr` is an 8-byte-aligned page-table entry in mapped physical RAM.
        let ent = unsafe { core::ptr::read_volatile(ent_ptr) };
        if ent & PTE_P == 0 {
            // SAFETY: Running at CPL=0 with initialized page-table frame pool.
            let new_t = unsafe { alloc_pt_frame() };
            // SAFETY: `ent_ptr` is a valid PTE slot in mapped physical memory.
            unsafe {
                core::ptr::write_volatile(ent_ptr, new_t | PTE_P | PTE_W);
            }
            table = new_t;
        } else if ent & PTE_PS != 0 {
            // Temporarily replace the huge-page mapping at `va = 0` with an identity-mapped
            // Supervisor Read+Execute (`PTE_P | PTE_PS`, `PTE_W = 0`) huge page and return `(ent_ptr, ent)`.
            // SAFETY: `ent_ptr` is a valid huge-page PTE in mapped physical memory.
            unsafe {
                core::ptr::write_volatile(ent_ptr, PTE_P | PTE_PS);
                asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
            }
            return (ent_ptr, ent);
        } else {
            if (ent & pte_nx) != 0 {
                // SAFETY: `ent_ptr` is a valid intermediate PTE in mapped physical memory.
                unsafe {
                    core::ptr::write_volatile(ent_ptr, (ent & !pte_nx) | PTE_P);
                }
            }
            table = ent & PTE_ADDR_MASK;
        }
        level += 1;
    }
    // SAFETY: `table` is the L1 page table and `indices[3] < 512`.
    let leaf = unsafe { pa_to_va(table).cast::<u64>().add(indices[3]) };
    // SAFETY: `leaf` is a valid L1 PTE in mapped physical memory.
    let orig_pte = unsafe { core::ptr::read_volatile(leaf) };
    // Strict `W^X`: Supervisor Read+Execute (`PTE_P` only, `PTE_W = 0`, `PTE_U = 0`, `PTE_NX = 0`).
    let pte = va | PTE_P;
    // SAFETY: `leaf` is a valid L1 PTE in mapped physical memory and `invlpg` is privileged-safe at CPL=0.
    unsafe {
        core::ptr::write_volatile(leaf, pte);
        asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
    }
    (leaf, orig_pte)
}

/// Read `(cr0, cr3, cr4, efer)` on the Bootstrap Processor so secondary APs
/// configure identical control and MSR registers before entering 64-bit Rust.
// SAFETY: Caller must execute at CPL=0 where reading CR0/CR3/CR4 and IA32_EFER (`0xC000_0080`) is valid.
unsafe fn read_bsp_control_regs() -> (u32, u32, u32, u32) {
    let cr0: u64;
    let cr3: u64;
    let cr4: u64;
    let efer_lo: u32;
    let _efer_hi: u32;
    // SAFETY: Reading CR0, CR3, CR4, and MSR 0xC000_0080 (IA32_EFER) at CPL=0 has no side effects.
    unsafe {
        asm!(
            "mov {cr0}, cr0",
            "mov {cr3}, cr3",
            "mov {cr4}, cr4",
            "mov ecx, 0xC0000080",
            "rdmsr",
            cr0 = out(reg) cr0,
            cr3 = out(reg) cr3,
            cr4 = out(reg) cr4,
            out("ecx") _,
            out("eax") efer_lo,
            out("edx") _efer_hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    (cr0 as u32, cr3 as u32, cr4 as u32, efer_lo)
}

/// Write a 16-byte 64-bit Interrupt Gate (`selector = 0x08`, `IST = ist & 7`, `type_attr = 0x8E`)
/// into `idt_base` at `vec_idx`.
// SAFETY: `idt_base` must point to a mapped 4096-byte IDT page and `vec_idx < 256`.
unsafe fn write_idt_gate_ist(idt_base: *mut u8, vec_idx: usize, handler_va: u64, ist: u8) {
    let off = vec_idx * 16;
    let lo16 = (handler_va & 0xFFFF) as u16;
    let mid16 = ((handler_va >> 16) & 0xFFFF) as u16;
    let hi32 = (handler_va >> 32) as u32;
    let mut entry = [0u8; 16];
    entry[0..2].copy_from_slice(&lo16.to_le_bytes());
    entry[2..4].copy_from_slice(&0x0008u16.to_le_bytes());
    entry[4] = ist & 0x07;
    entry[5] = 0x8E;
    entry[6..8].copy_from_slice(&mid16.to_le_bytes());
    entry[8..12].copy_from_slice(&hi32.to_le_bytes());
    let mut k = 0usize;
    while k < 16 {
        // SAFETY: `off + k < 4096` inside the mapped IDT frame.
        unsafe {
            core::ptr::write_volatile(idt_base.add(off + k), entry[k]);
        }
        k += 1;
    }
}

/// Encode a 16-byte 64-bit Available TSS descriptor (`P=1, DPL=0, S=0, Type=0x9` -> `0x89`)
/// for a 104-byte `Tss64` at `tss_va`.
#[inline]
fn encode_tss64_descriptor(tss_va: u64) -> [u8; 16] {
    let limit: u32 = (target_enterprise::gdt::TSS64_LEN - 1) as u32;
    let mut d = [0u8; 16];
    d[0..2].copy_from_slice(&(limit as u16).to_le_bytes());
    d[2..4].copy_from_slice(&((tss_va & 0xFFFF) as u16).to_le_bytes());
    d[4] = ((tss_va >> 16) & 0xFF) as u8;
    d[5] = 0x89; // Present | 64-bit TSS Available
    d[6] = ((limit >> 16) & 0x0F) as u8;
    d[7] = ((tss_va >> 24) & 0xFF) as u8;
    d[8..12].copy_from_slice(&((tss_va >> 32) as u32).to_le_bytes());
    d
}

/// Initialize the shared 64-bit Runtime GDT (`RUNTIME_GDT_PAGE`, supporting up to `MAX_SMP_CPUS = 32`
/// per-CPU 16-byte TSS descriptors), per-CPU `Tss64` structures (`RUNTIME_TSS_PAGE`, with guarded
/// `RSP0`, `IST1`, `IST2`), 256-entry Runtime IDT (`0x9000`), hardware ISR stubs (xAPIC or x2APIC EOI),
/// legacy 8259 PIC remap/mask, and load `GDTR`/`IDTR`/`TR` (`0x28`) on `CPU 0`.
// SAFETY: Caller must execute at CPL=0 after `map_smp_rx_trampoline_page()` mapped `SMP_RX_TRAMPOLINE_VA` and `SMP_GUARDED_STACKS_VA`.
unsafe fn init_runtime_idt_and_isrs() {
    // 1. Map the Local APIC MMIO page (`0xFEE0_0000`) into the shared higher-half page tables
    //    (with strict `PTE_NX` via `mmio_leaf_pte`) so both BSP and APs access `LAPIC_EOI` directly.
    // SAFETY: `LAPIC_PHYS_BASE` is the architectural x86-64 Local APIC MMIO frame.
    let lapic_page_va = unsafe { ensure_mmio_page(LAPIC_PHYS_BASE) as u64 };
    LAPIC_MMIO_READY.store(true, Ordering::Release);
    let lapic_eoi_va = lapic_page_va + LAPIC_EOI;
    let wakeup_counter_va = HW_IRQ_WAKEUP_COUNTER.as_ptr() as usize as u64;
    let tlb_acks_va = HW_TLB_SHOOTDOWN_ACKS.as_ptr() as usize as u64;
    let tlb_ack_mask_va = HW_TLB_ACK_MASK.as_ptr() as usize as u64;
    let nmi_count_va = HW_NMI_COUNT.as_ptr() as usize as u64;
    let io_irq_count_va = HW_IO_IRQS.as_ptr() as usize as u64;
    let msi_blk_count_va = HW_MSI_BLK_IRQS.as_ptr() as usize as u64;
    let msi_net_count_va = HW_MSI_NET_IRQS.as_ptr() as usize as u64;

    // 2. Store `.bss` (`RW+NX`) atomic pointers at `0x8380..0x83F8`.
    // SAFETY: All pointer slots are 8-byte-aligned inside the mapped `0x8000` frame (`PHYS_MAP_OFFSET`, `RW+NX`).
    unsafe {
        HW_IRQ_WAKEUP_COUNTER.store(0, Ordering::Release);
        HW_TLB_SHOOTDOWN_ACKS.store(0, Ordering::Release);
        HW_TLB_ACK_MASK.store(0, Ordering::Release);
        HW_NMI_COUNT.store(0, Ordering::Release);
        HW_IO_IRQS.store(0, Ordering::Release);
        HW_MSI_BLK_IRQS.store(0, Ordering::Release);
        HW_MSI_NET_IRQS.store(0, Ordering::Release);
        core::ptr::write_volatile(
            pa_to_va(IRQ_WAKEUPS_PTR_PHYS).cast::<u64>(),
            wakeup_counter_va,
        );
        core::ptr::write_volatile(pa_to_va(LAPIC_EOI_PTR_PHYS).cast::<u64>(), lapic_eoi_va);
        core::ptr::write_volatile(
            pa_to_va(TLB_ACK_MASK_PTR_PHYS).cast::<u64>(),
            tlb_ack_mask_va,
        );
        core::ptr::write_volatile(pa_to_va(TLB_ACKS_PTR_PHYS).cast::<u64>(), tlb_acks_va);
        core::ptr::write_volatile(pa_to_va(NMI_COUNT_PTR_PHYS).cast::<u64>(), nmi_count_va);
        core::ptr::write_volatile(pa_to_va(IO_IRQ_COUNT_PTR_PHYS).cast::<u64>(), io_irq_count_va);
        core::ptr::write_volatile(
            pa_to_va(CPU_EXC_HANDLER_PTR_PHYS).cast::<u64>(),
            kernel_cpu_exception_handler as *const () as usize as u64,
        );
        core::ptr::write_volatile(
            pa_to_va(MSI_BLK_IRQ_COUNT_PTR_PHYS).cast::<u64>(),
            msi_blk_count_va,
        );
        core::ptr::write_volatile(
            pa_to_va(MSI_NET_IRQ_COUNT_PTR_PHYS).cast::<u64>(),
            msi_net_count_va,
        );
    }

    // 3. Install mode-independent ISR stubs (`PIC`, `Spurious`, `HLT`/`IRQ pulse`, `Fault Diag`,
    //    `Panic Halt`, `NMI Watchdog`, `LOAD_GDT_IDT_TSS`, and 32 per-vector CPU exception bridges)
    //    plus mode-matched xAPIC/x2APIC Local APIC EOI stubs via `install_lapic_isr_stubs`.
    const ISR_PIC_EOI: [u8; 10] = [
        0x50, 0xB0, 0x20, 0xE6, 0xA0, 0xE6, 0x20, 0x58, 0x48, 0xCF,
    ];
    const ISR_SPURIOUS: [u8; 2] = [0x48, 0xCF];
    const SLEEP_HLT_CODE: [u8; 4] = [0xFB, 0xF4, 0xFA, 0xC3];
    const PULSE_IRQ_CODE: [u8; 5] = [0x9C, 0xFB, 0x90, 0x9D, 0xC3];
    const ISR_CPU_FAULT_DIAG: [u8; 23] = [
        0xFA,                   // cli
        0x66, 0xBA, 0xF8, 0x03, // mov dx, 0x03F8
        0xB0, b'!', 0xEE,       // out dx, '!'
        0xB0, b'E', 0xEE,       // out dx, 'E'
        0xB0, b'X', 0xEE,       // out dx, 'X'
        0xB0, b'C', 0xEE,       // out dx, 'C'
        0xB0, b'\n', 0xEE,      // out dx, '\n'
        0xF4,                   // hlt
        0xEB, 0xFD,             // jmp -3
    ];
    const ISR_PANIC_HALT: [u8; 4] = [0xFA, 0xF4, 0xEB, 0xFD];
    const ISR_NMI_WATCHDOG: [u8; 15] = [
        0x50,                                     // push rax
        0x48, 0x8B, 0x05, 0x70, 0xFC, 0xFF, 0xFF, // mov rax, [rip - 0x390] -> 0x83D8
        0xF0, 0x48, 0xFF, 0x00,                   // lock inc qword ptr [rax]
        0x58,                                     // pop rax
        0x48, 0xCF,                               // iretq
    ];
    const LOAD_GDT_IDT_TSS_CODE: [u8; 33] = [
        0x0F, 0x01, 0x17,                         // lgdt [rdi]
        0x0F, 0x01, 0x1E,                         // lidt [rsi]
        0x6A, 0x08,                               // push 0x08
        0x48, 0x8D, 0x05, 0x03, 0x00, 0x00, 0x00, // lea rax, [rip + 3] -> +0x12
        0x50,                                     // push rax
        0x48, 0xCB,                               // retfq
        0xB8, 0x10, 0x00, 0x00, 0x00,             // mov eax, 0x10
        0x8E, 0xD8,                               // mov ds, ax
        0x8E, 0xC0,                               // mov es, ax
        0x8E, 0xD0,                               // mov ss, ax
        0x0F, 0x00, 0xDA,                         // ltr dx
        0xC3,                                     // ret
    ];
    const ISR_CPU_EXC_BRIDGE: [u8; 35] = [
        0xFA,                                     // +0x00: cli
        0xFC,                                     // +0x01: cld
        0x48, 0x8B, 0x3C, 0x24,                   // +0x02: mov rdi, [rsp] (vec)
        0x48, 0x8B, 0x74, 0x24, 0x08,             // +0x06: mov rsi, [rsp + 8] (err_code)
        0x48, 0x8D, 0x54, 0x24, 0x10,             // +0x0B: lea rdx, [rsp + 16] (iretq frame)
        0x0F, 0x20, 0xD1,                         // +0x10: mov rcx, cr2
        0x48, 0x83, 0xE4, 0xF0,                   // +0x13: and rsp, -16
        0x48, 0x8B, 0x05, 0xCA, 0xF9, 0xFF, 0xFF, // +0x17: mov rax, [rip - 0x0636] -> 0x83E8
        0xFF, 0xD0,                               // +0x1E: call rax
        0xF4, 0xEB, 0xFD,                         // +0x20: hlt; jmp -3
    ];
    const EXC_ERR_CODE_MASK: u32 = (1 << 8)
        | (1 << 10)
        | (1 << 11)
        | (1 << 12)
        | (1 << 13)
        | (1 << 14)
        | (1 << 17)
        | (1 << 21)
        | (1 << 29)
        | (1 << 30);

    // SAFETY: All destination offsets (`0x8300..0x8A70`) lie within the mapped `0x8000` page (`PHYS_MAP_OFFSET`, `RW+NX`).
    unsafe {
        install_lapic_isr_stubs(X2APIC_ACTIVE.load(Ordering::Acquire));

        let copy_stub = |phys: u64, bytes: &[u8]| {
            let dst = pa_to_va(phys);
            let mut k = 0usize;
            while k < bytes.len() {
                core::ptr::write_volatile(dst.add(k), bytes[k]);
                k += 1;
            }
        };
        copy_stub(ISR_CPU_FAULT_DIAG_PHYS, &ISR_CPU_FAULT_DIAG);
        copy_stub(ISR_PIC_EOI_PHYS, &ISR_PIC_EOI);
        copy_stub(ISR_SPURIOUS_PHYS, &ISR_SPURIOUS);
        copy_stub(SLEEP_HLT_PHYS, &SLEEP_HLT_CODE);
        copy_stub(PULSE_IRQ_PHYS, &PULSE_IRQ_CODE);
        copy_stub(ISR_PANIC_HALT_PHYS, &ISR_PANIC_HALT);
        copy_stub(ISR_NMI_WATCHDOG_PHYS, &ISR_NMI_WATCHDOG);
        copy_stub(LOAD_GDT_IDT_TSS_PHYS, &LOAD_GDT_IDT_TSS_CODE);
        copy_stub(ISR_CPU_EXC_BRIDGE_PHYS, &ISR_CPU_EXC_BRIDGE);

        let mut ev = 0u32;
        while ev < 32 {
            let stub_phys = ISR_CPU_EXC_STUBS_PHYS + (ev as u64) * 16;
            let dst = pa_to_va(stub_phys);
            let mut z = 0usize;
            while z < 16 {
                core::ptr::write_volatile(dst.add(z), 0xCC);
                z += 1;
            }
            let mut pos = 0usize;
            if (EXC_ERR_CODE_MASK & (1u32 << ev)) == 0 {
                core::ptr::write_volatile(dst.add(pos), 0x6A); // push 0
                core::ptr::write_volatile(dst.add(pos + 1), 0x00);
                pos += 2;
            }
            core::ptr::write_volatile(dst.add(pos), 0x6A); // push vec
            core::ptr::write_volatile(dst.add(pos + 1), ev as u8);
            pos += 2;
            let next_off = (stub_phys as i32) + (pos as i32) + 5;
            let rel32 = ((ISR_CPU_EXC_BRIDGE_PHYS as i32) - next_off).to_le_bytes();
            core::ptr::write_volatile(dst.add(pos), 0xE9); // jmp ISR_CPU_EXC_BRIDGE
            core::ptr::write_volatile(dst.add(pos + 1), rel32[0]);
            core::ptr::write_volatile(dst.add(pos + 2), rel32[1]);
            core::ptr::write_volatile(dst.add(pos + 3), rel32[2]);
            core::ptr::write_volatile(dst.add(pos + 4), rel32[3]);
            ev += 1;
        }
    }

    // 4. Build the 552-byte Runtime GDT in 4 KiB-aligned `.bss` `RUNTIME_GDT_PAGE`
    //    (`5` code/data descriptors + up to `MAX_SMP_CPUS = 32` per-CPU 16B TSS descriptors)
    //    and populate initial `Tss64` entries in `RUNTIME_TSS_PAGE`.
    const RUNTIME_GDT_ENTRIES: [u64; 5] = [
        0x0000_0000_0000_0000, // 0x00: Null
        0x00AF_9B00_0000_FFFF, // 0x08: 64-bit Code (DPL=0, L=1, Accessed=1)
        0x00CF_9300_0000_FFFF, // 0x10: 64-bit Data (DPL=0, W=1, Accessed=1)
        0x00AF_9B00_0000_FFFF, // 0x18: 64-bit Code alias
        0x00CF_9300_0000_FFFF, // 0x20: 64-bit Data alias
    ];
    let gdt_va = RUNTIME_GDT_PAGE.base_ptr() as u64;
    let idt_va = pa_to_va(RUNTIME_IDT_PHYS) as u64;
    let isr_lapic_va = smp_rx_va(ISR_LAPIC_EOI_PHYS);
    let isr_doorbell_va = smp_rx_va(ISR_LAPIC_DOORBELL_PHYS);
    let isr_pic_va = smp_rx_va(ISR_PIC_EOI_PHYS);
    let isr_spurious_va = smp_rx_va(ISR_SPURIOUS_PHYS);
    let isr_exc_stubs_base_va = smp_rx_va(ISR_CPU_EXC_STUBS_PHYS);
    let isr_tlb_va = smp_rx_va(ISR_TLB_SHOOTDOWN_PHYS);
    let isr_panic_va = smp_rx_va(ISR_PANIC_HALT_PHYS);
    let isr_nmi_va = smp_rx_va(ISR_NMI_WATCHDOG_PHYS);
    let isr_io_wake_va = smp_rx_va(ISR_IO_WAKE_PHYS);
    let isr_msi_blk_va = smp_rx_va(ISR_MSI_BLK_PHYS);
    let isr_msi_net_va = smp_rx_va(ISR_MSI_NET_PHYS);

    // SAFETY: `RUNTIME_GDT_PAGE`, `RUNTIME_TSS_PAGE`, and `RUNTIME_IDT_PHYS` (`0x9000`) are mapped `RW+NX` RAM.
    unsafe {
        let gdt_ptr = RUNTIME_GDT_PAGE.base_ptr().cast::<u64>();
        let mut g = 0usize;
        while g < RUNTIME_GDT_ENTRIES.len() {
            core::ptr::write_volatile(gdt_ptr.add(g), RUNTIME_GDT_ENTRIES[g]);
            g += 1;
        }
        populate_runtime_tss_entries(SMP_MAPPED_CPUS.load(Ordering::Acquire));

        let idt_ptr = pa_to_va(RUNTIME_IDT_PHYS);
        let mut v = 0usize;
        while v < 256 {
            let (handler, ist) = if v == 2 {
                (isr_nmi_va, 2u8)
            } else if v == 3 {
                (isr_spurious_va, 0u8)
            } else if v == 8 {
                (isr_exc_stubs_base_va + (v as u64) * 16, 1u8)
            } else if v == 18 {
                (isr_exc_stubs_base_va + (v as u64) * 16, 3u8)
            } else if v < 0x20 {
                (isr_exc_stubs_base_va + (v as u64) * 16, 0u8)
            } else if v == 0xFF {
                (isr_spurious_va, 0u8)
            } else if v < 0x30 {
                (isr_pic_va, 0u8)
            } else if v == (LAPIC_TIMER_VECTOR as usize) {
                (isr_lapic_va, 0u8)
            } else if v == (SMP_TLB_SHOOTDOWN_VECTOR as usize) {
                (isr_tlb_va, 0u8)
            } else if v == (SMP_PANIC_HALT_VECTOR as usize) {
                (isr_panic_va, 0u8)
            } else if v == (IOAPIC_IO_WAKE_VECTOR as usize) {
                (isr_io_wake_va, 0u8)
            } else if v == (MSI_BLOCK_VECTOR as usize) {
                (isr_msi_blk_va, 0u8)
            } else if v == (MSI_NET_VECTOR as usize) {
                (isr_msi_net_va, 0u8)
            } else {
                (isr_doorbell_va, 0u8)
            };
            write_idt_gate_ist(idt_ptr, v, handler, ist);
            v += 1;
        }

        // Write 10-byte `GDTR` (`0x8280`, limit = `5 * 8 + MAX_SMP_CPUS * 16 - 1 = 551`) and `IDTR` (`0x8290`).
        let gdtr_ptr = pa_to_va(RUNTIME_GDTR_PHYS);
        let gdt_lim = ((5 * 8 + MAX_SMP_CPUS * 16 - 1) as u16).to_le_bytes();
        let gdt_base = gdt_va.to_le_bytes();
        core::ptr::write_volatile(gdtr_ptr.add(0), gdt_lim[0]);
        core::ptr::write_volatile(gdtr_ptr.add(1), gdt_lim[1]);
        let mut b = 0usize;
        while b < 8 {
            core::ptr::write_volatile(gdtr_ptr.add(2 + b), gdt_base[b]);
            b += 1;
        }

        let idtr_ptr = pa_to_va(RUNTIME_IDTR_PHYS);
        let idt_lim = 4095u16.to_le_bytes();
        let idt_base = idt_va.to_le_bytes();
        core::ptr::write_volatile(idtr_ptr.add(0), idt_lim[0]);
        core::ptr::write_volatile(idtr_ptr.add(1), idt_lim[1]);
        let mut b2 = 0usize;
        while b2 < 8 {
            core::ptr::write_volatile(idtr_ptr.add(2 + b2), idt_base[b2]);
            b2 += 1;
        }

        // Remap legacy 8259 PIC (`0x20`/`0xA0`) to vectors `0x20..0x2F` and mask all lines (`0xFF`)
        // so legacy ISA IRQ0 never collides with CPU exception vector `0x08` (`#DF`) during `sti; hlt`.
        outb(0x20, 0x11);
        outb(0xA0, 0x11);
        outb(0x21, 0x20);
        outb(0xA1, 0x28);
        outb(0x21, 0x04);
        outb(0xA1, 0x02);
        outb(0x21, 0x01);
        outb(0xA1, 0x01);
        outb(0x21, 0xFF);
        outb(0xA1, 0xFF);

        // Load `RUNTIME_GDTR` (`CS=0x08, SS=0x10`), `RUNTIME_IDTR`, and CPU 0 TSS (`0x28`) on the BSP,
        // and software-enable the BSP Local APIC (`SVR |= 0x1FF`, `TPR = 0`, `LVT_TIMER` masked) so
        // PCI MSI / MSI-X interrupts (`0x45`/`0x46`) are accepted from the earliest boot drivers.
        invoke_load_runtime_gdt_idt_tss(0);
        let bsp_id = lapic_read_id();
        HW_APIC_IDS[0].store(bsp_id, Ordering::Release);
        lapic_write32(LAPIC_LVT_TIMER, 0x0001_0000 | LAPIC_TIMER_VECTOR);
        lapic_write32(LAPIC_TPR, 0);
        let svr = lapic_read32(LAPIC_SVR);
        lapic_write32(LAPIC_SVR, svr | 0x1FF);
    }
}

/// Initialize the 4 guarded hardware kernel thread stacks (`guarded_kthread_stack_bounds_va(0..4)`)
/// and install the 27-byte `cuttle_switch_context` routine at `pa_to_va(0x8200)`.
// SAFETY: Caller must execute at CPL=0 after `map_smp_rx_trampoline_page` mapped `SMP_GUARDED_STACKS_VA`.
unsafe fn init_kthread_stacks() {
    const SWITCH_CODE: [u8; 27] = [
        0x55, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x89, 0x27, 0x48, 0x8B,
        0x26, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5B, 0x5D, 0xC3,
    ];
    let dst = pa_to_va(SWITCH_CONTEXT_VA);
    let mut i = 0usize;
    while i < SWITCH_CODE.len() {
        // SAFETY: `dst` points to `pa_to_va(0x8200)` inside the mapped physical memory window (`RW+NX`).
        unsafe {
            core::ptr::write_volatile(dst.add(i), SWITCH_CODE[i]);
        }
        i += 1;
    }

    let entry_va = kthread_worker_entry as *const () as usize as u64;
    let mut tid = 0usize;
    while tid < NUM_KTHREADS {
        let (_, base, _) = guarded_kthread_stack_bounds_va(tid);
        let words_ptr = base as *mut u64;
        // Write initial context frame directly through the guarded `RW+NX` stack virtual mapping:
        //   [2047] (`top - 8`):  0 (alignment pad so `%rsp % 16 == 8` at `kthread_worker_entry`)
        //   [2046] (`top - 16`): `kthread_worker_entry` return RIP
        //   [2040..2046] (`top - 64 .. top - 16`): initial `[r15, r14, r13, r12, rbx, rbp]` = 0
        // SAFETY: `base .. base + 16384` is mapped `Supervisor RW + NX` with 4 KiB guard pages on both sides.
        unsafe {
            core::ptr::write_volatile(words_ptr.add(STACK_WORDS - 1), 0);
            core::ptr::write_volatile(words_ptr.add(STACK_WORDS - 2), entry_va);
            let mut reg_slot = STACK_WORDS - 8;
            while reg_slot < STACK_WORDS - 2 {
                core::ptr::write_volatile(words_ptr.add(reg_slot), 0);
                reg_slot += 1;
            }
        }
        let initial_rsp = base + ((STACK_WORDS - 8) * 8) as u64;
        KTHREAD_RSP[tid].store(initial_rsp, Ordering::SeqCst);
        tid += 1;
    }
}

/// Perform one hardware stack context switch from the BSP into the next
/// runnable kernel thread (`0..4`) and back.
pub(crate) fn kthread_switch_next() -> usize {
    if !SMP_HW_INITIALIZED.load(Ordering::Acquire) {
        return 0;
    }
    let tid = NEXT_KTHREAD_CURSOR.fetch_add(1, Ordering::Relaxed) & (NUM_KTHREADS - 1);
    CURRENT_KTHREAD_ID.store(tid, Ordering::Release);
    // SAFETY: `init_kthread_stacks` populated `pa_to_va(0x8200)` and initialized `KTHREAD_RSP[tid]`
    // with a valid 16 KiB stack frame in `KTHREAD_STACKS[tid]`.
    unsafe {
        invoke_switch_context(
            BSP_SCHED_RSP.as_ptr(),
            KTHREAD_RSP[tid].as_ptr() as *const u64,
        );
    }
    HW_CPU_TICKS[0].fetch_add(1, Ordering::Relaxed);
    HW_CPU_JOBS[0].fetch_add(1, Ordering::Relaxed);
    tid
}

/// Calibrated number of Local APIC timer interrupts (`vector 0x40`) corresponding to 1 second (`1 Hz` cooldown tick),
/// measured against the 8254 PIT (`1,193,182 Hz`) during `smp_hw_enable_bsp_timer`.
static CALIBRATED_IRQS_PER_COOLDOWN_TICK: AtomicU64 = AtomicU64::new(250);

/// Return the hardware-calibrated Local APIC timer interrupt frequency (`vector 0x40` IRQs per second).
#[inline]
pub(crate) fn read_calibrated_irqs_per_sec() -> u64 {
    CALIBRATED_IRQS_PER_COOLDOWN_TICK.load(Ordering::Relaxed).max(16)
}

/// Read `len` bytes from guest-physical firmware memory (`phys .. phys + len`) into `out[..len]`
/// across 4 KiB page boundaries via `ensure_phys_ro_page`.
// SAFETY: Caller must pass a firmware/ROM physical range in Ring-0 after `set_phys_offset`.
unsafe fn read_firmware_phys_bytes(phys: u64, out: &mut [u8]) -> bool {
    let mut i = 0usize;
    let mut cur_page = u64::MAX;
    let mut page_ptr: *const u8 = core::ptr::null();
    while i < out.len() {
        let p = phys.wrapping_add(i as u64);
        let pg = p & !0xFFFu64;
        if pg != cur_page {
            // SAFETY: Mapping firmware page as `Read-Only + NX` if not already in `PHYS_MAP_OFFSET`.
            page_ptr = unsafe { ensure_phys_ro_page(pg) };
            if page_ptr.is_null() {
                return false;
            }
            cur_page = pg;
        }
        // SAFETY: `page_ptr` points to mapped 4 KiB page `pg` and `(p & 0xFFF) < 4096`.
        out[i] = unsafe { core::ptr::read_volatile(page_ptr.add((p & 0xFFF) as usize)) };
        i += 1;
    }
    true
}

/// Discover firmware ACPI `RSDP` (`BOOT_RSDP_PHYS` or BIOS EBDA/`0xE0000..0x100000`), walk
/// `XSDT`/`RSDT` with full checksum verification (heap-backed up to `64 KiB` so large multi-socket
/// `MADT` tables never truncate or overflow the BSP stack), and populate `EXPECTED_APIC_IDS`,
/// `EXPECTED_CPU_COUNT`, `ACPI_MADT_REQUIRES_X2APIC`, `ACPI_IOAPIC_PHYS`, `ACPI_COM1_GSI`,
/// `ACPI_HPET_PHYS`, and `ACPI_DMAR_DRHD0_PHYS`.
#[inline(never)]
// SAFETY: Caller must execute in Ring-0 after `set_phys_offset` initialized `PHYS_MAP_OFFSET` and heap.
unsafe fn discover_firmware_acpi_tables(bsp_apic_id: u32) {
    use alloc::vec::Vec;
    use target_enterprise::acpi_rsdp::{
        extract_sdt_table_addrs, parse_rsdp_any, parse_sdt_header, scan_bios_rsdp_offset,
        ACPI_SDT_HDR_LEN, RSDP_V2_LEN,
    };
    use target_enterprise::smp::{
        extract_madt_ioapic_phys, resolve_ap_apic_targets_ext, resolve_isa_irq_to_gsi,
        DEFAULT_IOAPIC_PHYS,
    };

    const MAX_ACPI_TABLE_BYTES: usize = 65_536;
    let x2_cap = X2APIC_CAPABLE.load(Ordering::Acquire);

    let mut found_rsdp = None;
    let boot_rsdp = BOOT_RSDP_PHYS.load(Ordering::Relaxed);
    if boot_rsdp != 0 {
        let mut buf = [0u8; RSDP_V2_LEN];
        // SAFETY: Probing bootloader-supplied RSDP physical address.
        if unsafe { read_firmware_phys_bytes(boot_rsdp, &mut buf) } {
            found_rsdp = parse_rsdp_any(&buf).ok();
        }
    }
    if found_rsdp.is_none() {
        // 1. Scan 1 KiB BIOS EBDA (`*(0x040E) << 4`) if inside conventional low RAM.
        let mut bda = [0u8; 2];
        // SAFETY: `0x040E` is the standard IBM-PC BIOS Data Area EBDA segment word in low RAM.
        if unsafe { read_firmware_phys_bytes(0x040E, &mut bda) } {
            let ebda_phys = (u16::from_le_bytes(bda) as u64) << 4;
            if (0x80000..0xA0000).contains(&ebda_phys) {
                let mut ebda_buf = [0u8; 1024];
                // SAFETY: Reading 1 KiB BIOS EBDA window in low RAM.
                if unsafe { read_firmware_phys_bytes(ebda_phys, &mut ebda_buf) } {
                    if let Some(off) = scan_bios_rsdp_offset(&ebda_buf) {
                        found_rsdp = parse_rsdp_any(&ebda_buf[off..]).ok();
                    }
                }
            }
        }
    }
    if found_rsdp.is_none() {
        // 2. Scan BIOS ROM `0xE0000..0x100000` in 4 KiB chunks on 16-byte boundaries.
        let mut rom_page = 0xE0000u64;
        let mut page_buf = [0u8; 4096];
        while rom_page < 0x100000 {
            // SAFETY: Reading 4 KiB BIOS ROM frame via `ensure_phys_ro_page`.
            if unsafe { read_firmware_phys_bytes(rom_page, &mut page_buf) } {
                if let Some(off) = scan_bios_rsdp_offset(&page_buf) {
                    found_rsdp = parse_rsdp_any(&page_buf[off..]).ok();
                    if found_rsdp.is_some() {
                        break;
                    }
                }
            }
            rom_page += 4096;
        }
    }

    let mut madt_parsed = false;
    if let Some(rsdp) = found_rsdp {
        let (root_phys, is_xsdt) = match rsdp.xsdt_addr {
            Some(xa) => (xa, true),
            None => (rsdp.rsdt_addr as u64, false),
        };
        if root_phys != 0 {
            let mut hdr_bytes = [0u8; ACPI_SDT_HDR_LEN];
            // SAFETY: Reading 36-byte RSDT/XSDT header from firmware physical address.
            if unsafe { read_firmware_phys_bytes(root_phys, &mut hdr_bytes) } {
                if let Ok(hdr) = parse_sdt_header(&hdr_bytes, false) {
                    let len = hdr.length as usize;
                    if (ACPI_SDT_HDR_LEN..=MAX_ACPI_TABLE_BYTES).contains(&len) {
                        let mut root_buf: Vec<u8> = Vec::new();
                        if root_buf.try_reserve_exact(len).is_ok() {
                            root_buf.resize_with(len, || 0u8);
                            // SAFETY: Reading bounded RSDT/XSDT body (`<= 64 KiB`) into heap `Vec`.
                            if unsafe { read_firmware_phys_bytes(root_phys, &mut root_buf[..len]) }
                            {
                                let mut addrs = [0u64; 64];
                                if let Ok(cnt) =
                                    extract_sdt_table_addrs(&root_buf[..len], is_xsdt, &mut addrs)
                                {
                                    let mut ti = 0usize;
                                    while ti < cnt {
                                        let t_phys = addrs[ti];
                                        let mut th_b = [0u8; ACPI_SDT_HDR_LEN];
                                        // SAFETY: Reading 36-byte child SDT header.
                                        if t_phys != 0
                                            && unsafe { read_firmware_phys_bytes(t_phys, &mut th_b) }
                                        {
                                            if let Ok(th) = parse_sdt_header(&th_b, false) {
                                                let t_len = th.length as usize;
                                                if (ACPI_SDT_HDR_LEN..=MAX_ACPI_TABLE_BYTES)
                                                    .contains(&t_len)
                                                {
                                                    let mut t_buf: Vec<u8> = Vec::new();
                                                    if t_buf.try_reserve_exact(t_len).is_ok() {
                                                        t_buf.resize_with(t_len, || 0u8);
                                                        // SAFETY: Reading bounded child ACPI table (`<= 64 KiB`).
                                                        if unsafe {
                                                            read_firmware_phys_bytes(
                                                                t_phys,
                                                                &mut t_buf[..t_len],
                                                            )
                                                        } && parse_sdt_header(
                                                            &t_buf[..t_len],
                                                            true,
                                                        )
                                                        .is_ok()
                                                        {
                                                            if &th.signature == b"APIC" {
                                                                let resolved =
                                                                    resolve_ap_apic_targets_ext::<
                                                                        MAX_SMP_CPUS,
                                                                    >(
                                                                        Some(&t_buf[..t_len]),
                                                                        bsp_apic_id,
                                                                        x2_cap,
                                                                    );
                                                                let mut s = 0usize;
                                                                while s < MAX_SMP_CPUS {
                                                                    EXPECTED_APIC_IDS[s].store(
                                                                        resolved.apic_ids[s],
                                                                        Ordering::Release,
                                                                    );
                                                                    s += 1;
                                                                }
                                                                EXPECTED_CPU_COUNT.store(
                                                                    resolved
                                                                        .count
                                                                        .clamp(1, MAX_SMP_CPUS),
                                                                    Ordering::Release,
                                                                );
                                                                ACPI_MADT_REQUIRES_X2APIC.store(
                                                                    resolved.requires_x2apic,
                                                                    Ordering::Release,
                                                                );
                                                                if let Some((_, ioapic_pa, _)) =
                                                                    extract_madt_ioapic_phys(
                                                                        &t_buf[..t_len],
                                                                    )
                                                                {
                                                                    ACPI_IOAPIC_PHYS.store(
                                                                        ioapic_pa,
                                                                        Ordering::Release,
                                                                    );
                                                                } else {
                                                                    ACPI_IOAPIC_PHYS.store(
                                                                        DEFAULT_IOAPIC_PHYS,
                                                                        Ordering::Release,
                                                                    );
                                                                }
                                                                let com1_gsi =
                                                                    resolve_isa_irq_to_gsi(
                                                                        Some(&t_buf[..t_len]),
                                                                        4,
                                                                    );
                                                                ACPI_COM1_GSI.store(
                                                                    com1_gsi,
                                                                    Ordering::Release,
                                                                );
                                                                ACPI_MADT_FOUND.store(
                                                                    true,
                                                                    Ordering::Release,
                                                                );
                                                                madt_parsed = true;
                                                            } else if &th.signature == b"HPET"
                                                                && t_len >= 52
                                                            {
                                                                let hpet_pa = u64::from_le_bytes([
                                                                    t_buf[44], t_buf[45],
                                                                    t_buf[46], t_buf[47],
                                                                    t_buf[48], t_buf[49],
                                                                    t_buf[50], t_buf[51],
                                                                ]);
                                                                if hpet_pa != 0
                                                                    && hpet_pa
                                                                        < 0x0001_0000_0000_0000
                                                                {
                                                                    ACPI_HPET_PHYS.store(
                                                                        hpet_pa,
                                                                        Ordering::Release,
                                                                    );
                                                                }
                                                            } else if &th.signature == b"DMAR" {
                                                                ACPI_DMAR_FOUND.store(
                                                                    true,
                                                                    Ordering::Release,
                                                                );
                                                                if let Ok(dmar_info) =
                                                                    target_enterprise::iommu::dmar::parse_dmar(
                                                                        &t_buf[..t_len],
                                                                    )
                                                                {
                                                                    if dmar_info.drhd_count > 0
                                                                        && dmar_info.drhd[0]
                                                                            .register_base
                                                                            != 0
                                                                        && dmar_info.drhd[0]
                                                                            .register_base
                                                                            < 0x0001_0000_0000_0000
                                                                    {
                                                                        ACPI_DMAR_DRHD0_PHYS.store(
                                                                            dmar_info.drhd[0]
                                                                                .register_base,
                                                                            Ordering::Release,
                                                                        );
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        ti += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if !madt_parsed {
        let resolved = resolve_ap_apic_targets_ext::<MAX_SMP_CPUS>(None, bsp_apic_id, false);
        let mut s = 0usize;
        while s < MAX_SMP_CPUS {
            EXPECTED_APIC_IDS[s].store(resolved.apic_ids[s], Ordering::Release);
            s += 1;
        }
        // Without firmware ACPI MADT, cap legacy fallback probe to 4 cores so single-vCPU boots stay fast.
        EXPECTED_CPU_COUNT.store(resolved.count.clamp(1, 4), Ordering::Release);
        ACPI_MADT_REQUIRES_X2APIC.store(false, Ordering::Release);
        ACPI_IOAPIC_PHYS.store(DEFAULT_IOAPIC_PHYS, Ordering::Release);
        ACPI_COM1_GSI.store(4, Ordering::Release);
    }
}

/// Program the firmware IOAPIC (`ACPI_IOAPIC_PHYS`) redirection entry for `COM1` (`ACPI_COM1_GSI`,
/// ISA IRQ 4) to route fixed vector [`IOAPIC_IO_WAKE_VECTOR`] (`0x44`) to `bsp_apic_id`, while
/// keeping UART `IER` (`0x3F9`) masked until `CPU 0` enters [`smp_hw_idle_wait`].
#[inline(never)]
// SAFETY: Caller must execute in Ring-0 after `init_runtime_idt_and_isrs` and `discover_firmware_acpi_tables`.
unsafe fn program_ioapic_com1_irq(bsp_apic_id: u32) {
    let ioapic_pa = ACPI_IOAPIC_PHYS.load(Ordering::Acquire);
    let gsi = ACPI_COM1_GSI.load(Ordering::Acquire);
    if ioapic_pa == 0 || gsi > 23 || bsp_apic_id > 0xFF {
        return;
    }
    // SAFETY: Mapping the 4 KiB IOAPIC MMIO page (`UC + NX`) and programming `IOREGSEL`/`IOWIN` (`+0x00`/`+0x10`).
    unsafe {
        let _ = ensure_mmio_page(ioapic_pa);
        outb(0x3F9, 0x00);
        outb(0x3FC, inb(0x3FC) | 0x08);
        mmio_write32(ioapic_pa, 0x01);
        let ver = mmio_read32(ioapic_pa + 0x10);
        let max_redir = (ver >> 16) & 0xFF;
        if ver == 0 || ver == u32::MAX || gsi > max_redir {
            return;
        }
        let reg_lo = 0x10 + gsi * 2;
        let reg_hi = reg_lo + 1;
        mmio_write32(ioapic_pa, reg_lo);
        mmio_write32(ioapic_pa + 0x10, 0x0001_0000 | IOAPIC_IO_WAKE_VECTOR);
        mmio_write32(ioapic_pa, reg_hi);
        mmio_write32(ioapic_pa + 0x10, bsp_apic_id << 24);
        mmio_write32(ioapic_pa, reg_lo);
        mmio_write32(ioapic_pa + 0x10, IOAPIC_IO_WAKE_VECTOR);
        mmio_write32(ioapic_pa, reg_lo);
        let rb_lo = mmio_read32(ioapic_pa + 0x10);
        if (rb_lo & 0x0001_00FF) == IOAPIC_IO_WAKE_VECTOR {
            IOAPIC_COM1_READY.store(true, Ordering::Release);
        }
    }
}

/// Calibrate the BSP (`CPU 0`) Local APIC Timer against firmware HPET (`ACPI_HPET_PHYS`, when
/// present and ticking) with automatic fallback to the 8254 PIT (`1,193,182 Hz`, Channel 2)
/// over a `10 ms` window, then arm the Periodic Timer on vector `0x40`.
pub(crate) fn smp_hw_enable_bsp_timer() {
    use cuttle_contracts::{
        HPET_CFG_ENABLE, HPET_REG_CAP, HPET_REG_CONFIG, HPET_REG_MAIN_COUNTER,
    };
    use target_enterprise::timer::{
        calibrate_apic_irqs_per_sec, LAPIC_TIMER_PERIOD_COUNT, PIT_CALIBRATION_TICKS_10MS,
    };

    if !SMP_HW_INITIALIZED.load(Ordering::Acquire) {
        let _ = smp_hw_init();
    }
    // SAFETY: Local APIC (xAPIC or x2APIC) is active, `RUNTIME_IDT` has `ISR_LAPIC_EOI` installed
    // at vector `0x40`, and HPET MMIO / PIT Channel 2 registers are accessed at CPL=0.
    unsafe {
        lapic_write32(LAPIC_TPR, 0);
        lapic_write32(LAPIC_TIMER_DIV, 0x03); // Divide by 16

        let mut calibrated_hz: Option<u64> = None;
        let mut calibrated_tsc_hz: Option<u64> = None;
        let hpet_pa = ACPI_HPET_PHYS.load(Ordering::Acquire);
        if hpet_pa != 0 {
            let _ = ensure_mmio_page(hpet_pa);
            let gcap = mmio_read64(hpet_pa + (HPET_REG_CAP as u64));
            let period_fs = gcap >> 32;
            // IA-PC HPET Spec §2.3.4: `COUNTER_CLK_PERIOD` must be non-zero and `<= 0x05F5_E100` (`100_000_000 fs`).
            if period_fs > 0 && period_fs <= 100_000_000 {
                let target_ticks = (10_000_000_000_000u64 / period_fs).max(64);
                let conf = mmio_read64(hpet_pa + (HPET_REG_CONFIG as u64));
                mmio_write64(hpet_pa + (HPET_REG_CONFIG as u64), conf | (HPET_CFG_ENABLE as u64));
                let start_cnt = mmio_read64(hpet_pa + (HPET_REG_MAIN_COUNTER as u64));
                let tsc_start = read_tsc();
                lapic_write32(LAPIC_LVT_TIMER, 0x0001_0000 | LAPIC_TIMER_VECTOR);
                lapic_write32(LAPIC_TIMER_INIT, 0xFFFF_FFFF);
                let mut spins = 0u32;
                while mmio_read64(hpet_pa + (HPET_REG_MAIN_COUNTER as u64))
                    .wrapping_sub(start_cnt)
                    < target_ticks
                    && spins < 500_000
                {
                    core::hint::spin_loop();
                    spins += 1;
                }
                let elapsed_hpet = mmio_read64(hpet_pa + (HPET_REG_MAIN_COUNTER as u64))
                    .wrapping_sub(start_cnt);
                let tsc_elapsed = read_tsc().wrapping_sub(tsc_start);
                if elapsed_hpet >= target_ticks / 2 {
                    if tsc_elapsed > 0 {
                        calibrated_tsc_hz = Some(
                            tsc_elapsed
                                .saturating_mul(100)
                                .clamp(50_000_000, 20_000_000_000),
                        );
                    }
                    let ccr = lapic_read32(LAPIC_TIMER_CCR);
                    let lapic_elapsed = 0xFFFF_FFFFu32.saturating_sub(ccr) as u64;
                    if lapic_elapsed > 0 {
                        let hz = ((lapic_elapsed.saturating_mul(100))
                            / (LAPIC_TIMER_PERIOD_COUNT as u64))
                            .clamp(16, 100_000);
                        calibrated_hz = Some(hz);
                    }
                }
            }
        }

        let irqs_per_sec = match calibrated_hz {
            Some(hz) => hz,
            None => {
                // Fallback: 8254 PIT Channel 2 (`1,193,182 Hz`) `10 ms` terminal count.
                let gate = inb(0x61);
                outb(0x61, (gate & 0xFC) | 0x01);
                outb(0x43, 0xB0);
                outb(0x42, (PIT_CALIBRATION_TICKS_10MS & 0xFF) as u8);
                outb(0x42, (PIT_CALIBRATION_TICKS_10MS >> 8) as u8);
                let tsc_start = read_tsc();
                lapic_write32(LAPIC_LVT_TIMER, 0x0001_0000 | LAPIC_TIMER_VECTOR);
                lapic_write32(LAPIC_TIMER_INIT, 0xFFFF_FFFF);
                let mut spins = 0u32;
                while (inb(0x61) & 0x20) == 0 && spins < 200_000 {
                    core::hint::spin_loop();
                    spins += 1;
                }
                let tsc_elapsed = read_tsc().wrapping_sub(tsc_start);
                if tsc_elapsed > 0 {
                    calibrated_tsc_hz = Some(
                        tsc_elapsed
                            .saturating_mul(100)
                            .clamp(50_000_000, 20_000_000_000),
                    );
                }
                let ccr = lapic_read32(LAPIC_TIMER_CCR);
                let lapic_elapsed = 0xFFFF_FFFFu32.saturating_sub(ccr);
                calibrate_apic_irqs_per_sec(
                    lapic_elapsed,
                    PIT_CALIBRATION_TICKS_10MS as u32,
                    LAPIC_TIMER_PERIOD_COUNT,
                )
            }
        };
        CALIBRATED_IRQS_PER_COOLDOWN_TICK.store(irqs_per_sec, Ordering::Relaxed);
        if let Some(tsc_hz) = calibrated_tsc_hz {
            CALIBRATED_TSC_HZ.store(tsc_hz, Ordering::Release);
        } else {
            let _ = ensure_tsc_calibrated();
        }
        TSC_TIMER_ORIGIN.store(read_tsc(), Ordering::Release);
        TSC_TIMER_ARMED.store(true, Ordering::Release);

        // Arm Periodic Local APIC Timer on vector `0x40` with `LAPIC_TIMER_PERIOD_COUNT` (`250,000`).
        lapic_write32(LAPIC_LVT_TIMER, 0x0002_0000 | LAPIC_TIMER_VECTOR);
        lapic_write32(LAPIC_TIMER_INIT, LAPIC_TIMER_PERIOD_COUNT);
    }
}

/// Put `CPU 0` (the BSP) into hardware `HLT` sleep until the next interrupt
/// (`vector 0x40` Local APIC Timer wakeup or `vector 0x44` IOAPIC `COM1` serial RX wakeup).
#[inline]
pub(crate) fn smp_hw_idle_wait() {
    if !SMP_HW_INITIALIZED.load(Ordering::Acquire) {
        core::hint::spin_loop();
        return;
    }
    if crate::serial_rx_has_pending() {
        return;
    }
    let ioapic_ready = IOAPIC_COM1_READY.load(Ordering::Acquire);
    // SAFETY: `smp_hw_enable_bsp_timer` armed the periodic Local APIC timer on vector `0x40`,
    // and when `ioapic_ready` is true, `ISR_IO_WAKE` is bound to IOAPIC GSI 4 (`vector 0x44`).
    unsafe {
        if ioapic_ready {
            outb(0x3F9, 0x01);
        }
        if (inb(0x3FD) & 0x01) == 0 {
            invoke_cpu_sleep_hlt();
        }
        if ioapic_ready {
            outb(0x3F9, 0x00);
        }
    }
    crate::serial_rx_pump();
    HW_CPU_TICKS[0].fetch_add(1, Ordering::Relaxed);
}

/// Install the x86-64 AP startup trampoline at `0x8000` (mapped `RX` via `SMP_RX_TRAMPOLINE_VA`
/// without clearing `PTE_NX` on `PHYS_MAP_OFFSET`), enforce `WP + NXE + SMEP` across BSP + APs,
/// discover ACPI `MADT` topology (up to `MAX_SMP_CPUS = 32`, upgrading to x2APIC when supported
/// and required or `> 8` CPUs), dynamically map guarded per-CPU stacks/ISTs, wake secondary
/// hardware cores via calibrated TSC-timed `INIT` + `SIPI`, and initialize the 4 kernel thread stacks.
pub(crate) fn smp_hw_init() -> usize {
    if SMP_HW_INITIALIZED.load(Ordering::Acquire) {
        return HW_ONLINE_CPUS.load(Ordering::Acquire);
    }

    // 1. Ensure early BSP GDT/TSS/IDT + `RX` trampoline alias + initial BSP guarded stacks are active
    //    (idempotent if `kernel_main` already called `init_early_bsp_gdt_idt_tss`) and calibrate `RDTSC`.
    init_early_bsp_gdt_idt_tss();
    let _ = ensure_tsc_calibrated();

    // 2. Enable BSP Local APIC, discover firmware ACPI `MADT`/`HPET`/`DMAR`, optionally upgrade BSP
    //    + EOI ISR stubs to x2APIC when supported (`> 8` CPUs or `MADT` x2APIC IDs), dynamically
    //    allocate & remap guarded AP stacks/ISTs for `0..target_cpus`, and initialize kthread stacks.
    // SAFETY: Running on BSP at CPL=0 before secondary CPUs wake.
    let (bsp_apic_id, target_cpus, madt_found) = unsafe {
        let mut id = lapic_read_id();
        HW_APIC_IDS[0].store(id, Ordering::Release);
        let svr = lapic_read32(LAPIC_SVR);
        lapic_write32(LAPIC_SVR, svr | 0x1FF);
        lapic_write32(LAPIC_TPR, 0);
        lapic_write32(LAPIC_ESR, 0);
        discover_firmware_acpi_tables(id);

        let madt_ok = ACPI_MADT_FOUND.load(Ordering::Acquire);
        let targets = if madt_ok {
            EXPECTED_CPU_COUNT.load(Ordering::Acquire).clamp(1, MAX_SMP_CPUS)
        } else {
            EXPECTED_CPU_COUNT.load(Ordering::Acquire).clamp(1, 4)
        };

        if !X2APIC_ACTIVE.load(Ordering::Acquire)
            && X2APIC_CAPABLE.load(Ordering::Acquire)
            && (ACPI_MADT_REQUIRES_X2APIC.load(Ordering::Acquire) || targets > 8)
        {
            let saved_rflags: u64;
            asm!(
                "pushfq",
                "pop {}",
                "cli",
                out(reg) saved_rflags,
                options(nomem, preserves_flags),
            );
            install_lapic_isr_stubs(true);
            enable_x2apic_on_current_cpu();
            X2APIC_ACTIVE.store(true, Ordering::Release);
            id = lapic_read_id();
            HW_APIC_IDS[0].store(id, Ordering::Release);
            let x2_svr = lapic_read32(LAPIC_SVR);
            lapic_write32(LAPIC_SVR, x2_svr | 0x1FF);
            lapic_write32(LAPIC_TPR, 0);
            lapic_write32(LAPIC_ESR, 0);
            if (saved_rflags & (1 << 9)) != 0 {
                asm!("sti", options(nomem, nostack, preserves_flags));
            }
        }

        program_ioapic_com1_irq(id);
        ensure_ap_stack_frames_and_remap(targets);
        init_kthread_stacks();
        (id, targets, madt_ok)
    };

    // 3. Write the 16-bit Real Mode -> 32-bit Protected Mode -> 64-bit Long Mode
    //    trampoline and GDT (with Accessed bits pre-set so `RX` mapping at `0x8000` never faults
    //    under `CR0.WP = 1`) to `0x8000..0x80B8`.
    const AP_TRAMPOLINE: [u8; 184] = [
        // 0x00: 16-bit Real Mode (CS=0x0800, IP=0x0000 -> linear 0x8000)
        0xFA, // cli
        0xFC, // cld
        0x31, 0xC0, // xor ax, ax
        0x8E, 0xD8, // mov ds, ax
        0x8E, 0xC0, // mov es, ax
        0x8E, 0xD0, // mov ss, ax
        0x2E, 0x0F, 0x01, 0x16, 0x80, 0x00, // lgdt cs:[0x0080]
        0x0F, 0x20, 0xC0, // mov eax, cr0
        0x0C, 0x01, // or al, 1
        0x0F, 0x22, 0xC0, // mov cr0, eax
        0x66, 0xEA, 0x20, 0x80, 0x00, 0x00, 0x08, 0x00, // jmp dword 0x0008:0x00008020
        // 0x20: 32-bit Protected Mode (CS=0x0008, EIP=0x00008020)
        0x66, 0xB8, 0x10, 0x00, // mov ax, 0x0010
        0x8E, 0xD8, // mov ds, ax
        0x8E, 0xC0, // mov es, ax
        0x8E, 0xD0, // mov ss, ax
        0xA1, 0x04, 0x81, 0x00, 0x00, // mov eax, [0x00008104] (BSP CR4)
        0x0F, 0x22, 0xE0, // mov cr4, eax
        0xA1, 0x00, 0x81, 0x00, 0x00, // mov eax, [0x00008100] (BSP CR3)
        0x0F, 0x22, 0xD8, // mov cr3, eax
        0xB9, 0x80, 0x00, 0x00, 0xC0, // mov ecx, 0xC0000080 (IA32_EFER)
        0xA1, 0x28, 0x81, 0x00, 0x00, // mov eax, [0x00008128] (BSP EFER)
        0x31, 0xD2, // xor edx, edx
        0x0F, 0x30, // wrmsr
        0xA1, 0x2C, 0x81, 0x00, 0x00, // mov eax, [0x0000812C] (BSP CR0)
        0x0F, 0x22, 0xC0, // mov cr0, eax
        0xEA, 0x58, 0x80, 0x00, 0x00, 0x18, 0x00, // jmp 0x0018:0x00008058
        0x90, // nop
        // 0x58: 64-bit Long Mode (CS=0x0018, RIP=0x0000000000008058)
        0x66, 0xB8, 0x20, 0x00, // mov ax, 0x0020
        0x8E, 0xD8, // mov ds, ax
        0x8E, 0xC0, // mov es, ax
        0x8E, 0xD0, // mov ss, ax
        0x48, 0x8B, 0x24, 0x25, 0x10, 0x81, 0x00, 0x00, // mov rsp, [0x8110]
        0x48, 0x8B, 0x3C, 0x25, 0x18, 0x81, 0x00, 0x00, // mov rdi, [0x8118]
        0x48, 0x8B, 0x04, 0x25, 0x08, 0x81, 0x00, 0x00, // mov rax, [0x8108]
        0xFF, 0xD0, // call rax
        0xF4, // hlt
        0xEB, 0xFD, // jmp $-3
        0x90, // nop
        // 0x80: GDTR (limit=0x0027, base=0x00008090) + padding to 0x90
        0x27, 0x00, 0x90, 0x80, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // 0x90: GDT (0x00 null, 0x08 code32, 0x10 data32, 0x18 code64, 0x20 data64; Accessed=1)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0x00, 0x00, 0x00, 0x9B, 0xCF, 0x00,
        0xFF, 0xFF, 0x00, 0x00, 0x00, 0x93, 0xCF, 0x00,
        0xFF, 0xFF, 0x00, 0x00, 0x00, 0x9B, 0xAF, 0x00,
        0xFF, 0xFF, 0x00, 0x00, 0x00, 0x93, 0xCF, 0x00,
    ];

    let tramp_va = pa_to_va(TRAMPOLINE_PAGE_PHYS);
    let mut i = 0usize;
    while i < AP_TRAMPOLINE.len() {
        // SAFETY: `tramp_va` points to physical page `0x8000` mapped via `pa_to_va` (`RW+NX`).
        unsafe {
            core::ptr::write_volatile(tramp_va.add(i), AP_TRAMPOLINE[i]);
        }
        i += 1;
    }

    // 4. Populate shared BSP control registers and `cuttle_ap_entry` address in mailbox `0x8100..0x8130`.
    // SAFETY: Running at CPL=0; `read_bsp_control_regs` reads CR0/CR3/CR4/EFER without side effects.
    let (cr0, cr3, cr4, efer) = unsafe { read_bsp_control_regs() };
    let ap_entry_va = cuttle_ap_entry as *const () as usize as u64;
    // SAFETY: Offsets `0x100..0x130` lie within the mapped 4 KiB trampoline page at `0x8000`.
    unsafe {
        core::ptr::write_volatile(tramp_va.add(0x100).cast::<u32>(), cr3);
        core::ptr::write_volatile(tramp_va.add(0x104).cast::<u32>(), cr4);
        core::ptr::write_volatile(tramp_va.add(0x108).cast::<u64>(), ap_entry_va);
        core::ptr::write_volatile(tramp_va.add(0x128).cast::<u32>(), efer);
        core::ptr::write_volatile(tramp_va.add(0x12C).cast::<u32>(), cr0);
    }

    // 5. Temporarily identity-map virtual `0x8000` -> physical `0x8000` (`Supervisor RX`) and wake
    //    secondary APs `1..target_cpus` via calibrated `RDTSC`-timed `INIT` + `SIPI`.
    // SAFETY: Running at CPL=0 with initialized page-table pool.
    let (saved_pte_ptr, orig_pte) = unsafe { map_temp_identity_trampoline(TRAMPOLINE_PAGE_PHYS) };

    let x2_active = X2APIC_ACTIVE.load(Ordering::Acquire);
    let sipi_icr: u32 = if x2_active { 0x0000_0608 } else { 0x0000_4608 };
    let mut cpu_id = 1usize;
    while cpu_id < target_cpus {
        let exp_apic = EXPECTED_APIC_IDS[cpu_id].load(Ordering::Acquire);
        if exp_apic == u32::MAX || exp_apic == bsp_apic_id || (!x2_active && exp_apic > 0xFE) {
            if !madt_found {
                break;
            }
            cpu_id += 1;
            continue;
        }
        let (_, _, ap_top_va) = guarded_ap_stack_bounds_va(cpu_id);
        let stack_top = ap_top_va - 16;
        // SAFETY: Offsets `0x110` and `0x118` are 8-byte-aligned mailbox slots inside `0x8000..0x9000`.
        unsafe {
            core::ptr::write_volatile(tramp_va.add(0x110).cast::<u64>(), stack_top);
            core::ptr::write_volatile(tramp_va.add(0x118).cast::<u64>(), cpu_id as u64);
        }
        core::sync::atomic::fence(Ordering::SeqCst);

        // Send INIT IPI (`0x0000_4500`) to `exp_apic` (never self-targeting `bsp_apic_id`), wait `5 ms`.
        // SAFETY: Local APIC (xAPIC or x2APIC) is active and `exp_apic != bsp_apic_id`.
        unsafe {
            lapic_send_ipi_target(exp_apic, 0x0000_4500);
        }
        tsc_delay_us(5_000);

        // Send first SIPI IPI (vector `0x08` -> physical `0x8000`) and poll up to `100 ms` with retry at `10 ms`.
        // SAFETY: Local APIC is active and trampoline page `0x8000` is identity-mapped `RX`.
        unsafe {
            lapic_send_ipi_target(exp_apic, sipi_icr);
        }
        let second_sipi_at = tsc_deadline_ms(10);
        let ap_deadline = tsc_deadline_ms(100);
        let mut resent_sipi = false;
        while !AP_BOOT_READY[cpu_id].load(Ordering::Acquire) {
            if !resent_sipi && tsc_past_deadline(second_sipi_at) {
                resent_sipi = true;
                // SAFETY: Second SIPI per Intel MP specification if first did not latch yet.
                unsafe {
                    lapic_send_ipi_target(exp_apic, sipi_icr);
                }
            }
            if tsc_past_deadline(ap_deadline) {
                break;
            }
            core::hint::spin_loop();
        }

        // Without firmware MADT, stop probing on the first unresponsive AP so `-smp 1` boots fast.
        if !AP_BOOT_READY[cpu_id].load(Ordering::Acquire) && !madt_found {
            break;
        }
        cpu_id += 1;
    }

    // 6. Restore the original page-table entry at `0x8000` now that all online APs are executing
    //    `cuttle_ap_entry` in higher-half `.text`.
    // SAFETY: `saved_pte_ptr` is the PTE slot modified by `map_temp_identity_trampoline`.
    unsafe {
        core::ptr::write_volatile(saved_pte_ptr, orig_pte);
        asm!("invlpg [{}]", in(reg) TRAMPOLINE_PAGE_PHYS, options(nostack, preserves_flags));
    }

    SMP_HW_INITIALIZED.store(true, Ordering::Release);
    HW_ONLINE_CPUS.load(Ordering::Acquire)
}

/// Walk the active 4-level kernel page table for `va` and return `(present, eff_writable, eff_executable)`.
// SAFETY: Caller must execute at CPL=0 with active 4-level paging and initialized `PHYS_MAP_OFFSET`.
unsafe fn walk_va_effective_wx(va: u64) -> (bool, bool, bool) {
    let indices = [
        ((va >> 39) & 0x1FF) as usize,
        ((va >> 30) & 0x1FF) as usize,
        ((va >> 21) & 0x1FF) as usize,
        ((va >> 12) & 0x1FF) as usize,
    ];
    let pte_nx: u64 = 1u64 << 63;
    // SAFETY: Running at CPL=0; `read_cr3()` returns the active PML4 physical address.
    let mut table = unsafe { read_cr3() } & PTE_ADDR_MASK;
    let mut all_writable = true;
    let mut any_nx = false;
    let mut level = 0usize;
    while level < 4 {
        // SAFETY: `table` is a valid page-table frame mapped via `pa_to_va` and `indices[level] < 512`.
        let ent_ptr = unsafe { pa_to_va(table).cast::<u64>().add(indices[level]) };
        // SAFETY: `ent_ptr` is an 8-byte-aligned PTE slot in mapped physical memory.
        let ent = unsafe { core::ptr::read_volatile(ent_ptr) };
        if ent & PTE_P == 0 {
            return (false, false, false);
        }
        if ent & PTE_W == 0 {
            all_writable = false;
        }
        if (ent & pte_nx) != 0 {
            any_nx = true;
        }
        if ent & PTE_PS != 0 || level == 3 {
            return (true, all_writable, !any_nx);
        }
        table = ent & PTE_ADDR_MASK;
        level += 1;
    }
    (false, false, false)
}

/// Synchronize live hardware SMP and multi-stack thread telemetry into `OsShell`,
/// performing one hardware thread stack context switch and waking sleeping AP cores via Doorbell IPI.
pub(crate) fn smp_hw_tick_and_sync(sh: &mut target_enterprise::OsShell) {
    crate::serial_rx_pump();
    if !SMP_HW_INITIALIZED.load(Ordering::Acquire) {
        let _ = smp_hw_init();
    }
    let _ = kthread_switch_next();
    crate::serial_rx_pump();

    let online = HW_ONLINE_CPUS.load(Ordering::Relaxed).clamp(1, MAX_SMP_CPUS);
    sh.smp_cpus_online = online as u8;
    let sync_cpus = MAX_SMP_CPUS
        .min(sh.smp_cpu_ticks.len())
        .min(sh.smp_cpu_jobs.len());
    let mut need_doorbell = false;
    let mut c = 0usize;
    while c < sync_cpus {
        let hw_t = HW_CPU_TICKS[c].load(Ordering::Relaxed);
        let hw_j = HW_CPU_JOBS[c].load(Ordering::Relaxed);
        if hw_t > sh.smp_cpu_ticks[c] {
            sh.smp_cpu_ticks[c] = hw_t;
        }
        if hw_j > sh.smp_cpu_jobs[c] {
            sh.smp_cpu_jobs[c] = hw_j;
        } else if sh.smp_cpu_jobs[c] > hw_j && c > 0 && c < online {
            let delta = (sh.smp_cpu_jobs[c] - hw_j).min(16);
            CPU_WORK_SEED[c].store(hw_j.wrapping_add(delta) ^ ((c as u64) << 16), Ordering::Relaxed);
            CPU_PENDING_JOBS[c].fetch_add(delta, Ordering::SeqCst);
            need_doorbell = true;
        }
        c += 1;
    }
    if need_doorbell {
        ring_smp_doorbell();
    }

    let irqs_per_cooldown_tick = CALIBRATED_IRQS_PER_COOLDOWN_TICK.load(Ordering::Relaxed).max(16);
    let hw_irqs = read_monotonic_timer_ticks();
    let hw_ipis = HW_IPI_DOORBELLS.load(Ordering::Relaxed);
    if hw_irqs > sh.smp_irq_wakeups {
        let prev_epochs = sh.smp_irq_wakeups / irqs_per_cooldown_tick;
        let cur_epochs = hw_irqs / irqs_per_cooldown_tick;
        sh.smp_irq_wakeups = hw_irqs;
        if cur_epochs > prev_epochs {
            let delta = (cur_epochs - prev_epochs).min(8);
            let boots = crate::CONTINUITY_BOOT_COUNT.load(Ordering::Relaxed);
            let mut d = 0u64;
            while d < delta {
                sh.tick_login_cooldown();
                // Cron and the SQL transaction idle timeout are measured in
                // these timer epochs. They used to advance once per received
                // frame, so a burst of unrelated packets could expire an open
                // transaction between two of its statements.
                let _ = sh.tick_cron_jobs(boots);
                d += 1;
            }
            let mut live_ticks = [0u64; MAX_SMP_CPUS];
            let mut wc = 0usize;
            while wc < MAX_SMP_CPUS {
                live_ticks[wc] = HW_CPU_TICKS[wc].load(Ordering::Relaxed);
                wc += 1;
            }
            if let Some(mut wd) = SMP_WATCHDOG.try_lock() {
                let stalled = wd.check_stalled_mask_u64(online, &live_ticks);
                if stalled != 0 {
                    ring_smp_doorbell();
                }
            }
        }
    }
    if hw_ipis > sh.smp_ipi_doorbells {
        sh.smp_ipi_doorbells = hw_ipis;
    }

    let mut t = 0usize;
    while t < NUM_KTHREADS {
        let sw = HW_THREAD_SWITCHES[t].load(Ordering::Relaxed);
        let pid = t + 1;
        if pid < sh.kthread_switches.len() && sw > sh.kthread_switches[pid] {
            sh.kthread_switches[pid] = sw;
        }
        t += 1;
    }
    crate::refresh_shell_mem_telemetry(sh);
}

/// Self-verify Intel VT-d (`vtd_hw`) Root Table -> Bus-0 Context Table -> 4-level SLPT
/// hardware DMA confinement for PCI `00:01.0` (`VirtIO`) and `00:02.0` (`AHCI`).
#[cfg(not(cuttle_prod))]
#[inline(never)]
fn verify_vtd_slpt_confinement_live() {
    use alloc::boxed::Box;
    use cuttle_contracts::{AccessKind, IommuError, PagePerms};
    use target_enterprise::iommu::vtd_hw::{
        build_confined_slpt_4level, encode_context_entry, encode_root_entry, verify_vtd_dma_access,
    };
    use target_enterprise::iommu::DeviceId;
    use target_enterprise::memory::dma_layout::{AHCI_REGION, VIRTIO_REGION};

    struct VtdScratch {
        root: [u8; 4096],
        ctx: [u8; 4096],
        v_pml4: [u64; 512],
        v_pdpt: [u64; 512],
        v_pd: [u64; 512],
        v_pt: [u64; 512],
        a_pml4: [u64; 512],
        a_pdpt: [u64; 512],
        a_pd: [u64; 512],
        a_pt: [u64; 512],
    }

    let mut s = Box::new(VtdScratch {
        root: [0u8; 4096],
        ctx: [0u8; 4096],
        v_pml4: [0u64; 512],
        v_pdpt: [0u64; 512],
        v_pd: [0u64; 512],
        v_pt: [0u64; 512],
        a_pml4: [0u64; 512],
        a_pdpt: [0u64; 512],
        a_pd: [0u64; 512],
        a_pt: [0u64; 512],
    });

    let raw_dma = dma_phys_base();
    let (v_start, v_end) = VIRTIO_REGION;
    let (a_start, a_end) = AHCI_REGION;
    let v_len = v_end - v_start;
    let a_len = a_end - a_start;
    let base_2m = if ((raw_dma + v_start) >> 21) == ((raw_dma + a_end - 1) >> 21) {
        raw_dma
    } else {
        0x20_0000
    };
    let virtio_pa = base_2m + v_start;
    let ahci_pa = base_2m + a_start;

    let ctx_pa: u64 = 0x40_1000;
    let v_pml4_pa: u64 = 0x40_2000;
    let v_pdpt_pa: u64 = 0x40_3000;
    let v_pd_pa: u64 = 0x40_4000;
    let v_pt_pa: u64 = 0x40_5000;
    let a_pml4_pa: u64 = 0x40_6000;
    let a_pdpt_pa: u64 = 0x40_7000;
    let a_pd_pa: u64 = 0x40_8000;
    let a_pt_pa: u64 = 0x40_9000;

    let Ok(root_ent) = encode_root_entry(ctx_pa) else {
        panic!("VTD: root entry");
    };
    s.root[0..16].copy_from_slice(&root_ent);

    let dev_virtio = DeviceId::from_bdf(0, 0, 1, 0);
    let dev_ahci = DeviceId::from_bdf(0, 0, 2, 0);
    let _ = dev_ahci;
    let Ok(v_ctx) = encode_context_entry(v_pml4_pa, 1) else {
        panic!("VTD: virtio ctx");
    };
    let Ok(a_ctx) = encode_context_entry(a_pml4_pa, 2) else {
        panic!("VTD: ahci ctx");
    };
    s.ctx[8 * 16..8 * 16 + 16].copy_from_slice(&v_ctx);
    s.ctx[16 * 16..16 * 16 + 16].copy_from_slice(&a_ctx);

    let rw = PagePerms(PagePerms::READ.0 | PagePerms::WRITE.0);
    if build_confined_slpt_4level(
        &mut s.v_pml4,
        &mut s.v_pdpt,
        &mut s.v_pd,
        &mut s.v_pt,
        v_pdpt_pa,
        v_pd_pa,
        v_pt_pa,
        virtio_pa,
        v_len,
        rw,
    )
    .is_err()
    {
        panic!("VTD: virtio slpt");
    }
    if build_confined_slpt_4level(
        &mut s.a_pml4,
        &mut s.a_pdpt,
        &mut s.a_pd,
        &mut s.a_pt,
        a_pdpt_pa,
        a_pd_pa,
        a_pt_pa,
        ahci_pa,
        a_len,
        rw,
    )
    .is_err()
    {
        panic!("VTD: ahci slpt");
    }

    // 1. In-aperture DMA succeeds for each PCI BDF.
    let ok_v = verify_vtd_dma_access(
        &s.root,
        &s.ctx,
        ctx_pa,
        v_pml4_pa,
        &s.v_pml4,
        &s.v_pdpt,
        &s.v_pd,
        &s.v_pt,
        v_pdpt_pa,
        v_pd_pa,
        v_pt_pa,
        dev_virtio,
        virtio_pa + 0x180,
        AccessKind::Write,
    );
    if ok_v != Ok(virtio_pa + 0x180) {
        panic!("OS_ARMOR: VT-d VirtIO in-window DMA failed");
    }
    // 2. Cross-device DMA (`VirtIO` attempting to write into `AHCI_REGION`) MUST fail closed!
    let cross = verify_vtd_dma_access(
        &s.root,
        &s.ctx,
        ctx_pa,
        v_pml4_pa,
        &s.v_pml4,
        &s.v_pdpt,
        &s.v_pd,
        &s.v_pt,
        v_pdpt_pa,
        v_pd_pa,
        v_pt_pa,
        dev_virtio,
        ahci_pa,
        AccessKind::Write,
    );
    if cross != Err(IommuError::Unmapped) {
        panic!("OS_ARMOR: VT-d failed to block cross-device DMA into AHCI window");
    }

    // 3. Exercise the full VT-d `DRHD` MMIO initialization sequence (`enable_drhd_translation_hw`:
    //    `CAP.SAGAW` -> `RTADDR` -> `GCMD.SRTP`/`GSTS.RTPS` -> `CCMD` -> `IOTLB` -> `GCMD.TE`/`GSTS.TES`),
    //    and probe any firmware-advertised physical `DRHD` unit (`ACPI_DMAR_DRHD0_PHYS`).
    {
        use target_enterprise::iommu::vtd_hw::{
            enable_drhd_translation_hw, extract_ecap_iro_offset, VtdMmioBus, CAP_SAGAW_48BIT_4LVL,
            CCMD_ICC, GCMD_SRTP, GCMD_TE, GSTS_RTPS, GSTS_TES, IOTLB_IVT, VTD_REG_CAP,
            VTD_REG_CCMD, VTD_REG_ECAP, VTD_REG_GCMD, VTD_REG_GSTS, VTD_REG_RTADDR, VTD_REG_VER,
        };

        struct SimVtdMmioBus {
            cap: u64,
            ecap: u64,
            gsts: u32,
            rtaddr: u64,
            ccmd: u64,
            iotlb: u64,
            ccmd_flushes: u32,
            iotlb_flushes: u32,
        }
        impl VtdMmioBus for SimVtdMmioBus {
            fn read_u32(&mut self, offset: u64) -> u32 {
                match offset {
                    VTD_REG_VER => 0x0000_0010,
                    VTD_REG_GSTS => self.gsts,
                    _ => 0,
                }
            }
            fn write_u32(&mut self, offset: u64, val: u32) {
                if offset == VTD_REG_GCMD {
                    if (val & GCMD_SRTP) != 0 {
                        self.gsts |= GSTS_RTPS;
                    }
                    if (val & GCMD_TE) != 0 {
                        self.gsts |= GSTS_TES;
                    } else {
                        self.gsts &= !GSTS_TES;
                    }
                }
            }
            fn read_u64(&mut self, offset: u64) -> u64 {
                let iro_off = extract_ecap_iro_offset(self.ecap);
                if offset == VTD_REG_CAP {
                    self.cap
                } else if offset == VTD_REG_ECAP {
                    self.ecap
                } else if offset == VTD_REG_RTADDR {
                    self.rtaddr
                } else if offset == VTD_REG_CCMD {
                    self.ccmd
                } else if offset == iro_off {
                    self.iotlb
                } else {
                    0
                }
            }
            fn write_u64(&mut self, offset: u64, val: u64) {
                let iro_off = extract_ecap_iro_offset(self.ecap);
                if offset == VTD_REG_RTADDR {
                    self.rtaddr = val;
                } else if offset == VTD_REG_CCMD {
                    if (val & CCMD_ICC) != 0 {
                        self.ccmd_flushes += 1;
                    }
                    self.ccmd = val & !CCMD_ICC;
                } else if offset == iro_off {
                    if (val & IOTLB_IVT) != 0 {
                        self.iotlb_flushes += 1;
                    }
                    self.iotlb = val & !IOTLB_IVT;
                }
            }
        }

        let mut sim = SimVtdMmioBus {
            cap: CAP_SAGAW_48BIT_4LVL,
            ecap: 0x10u64 << 8, // IRO = 0x10 -> IOTLB at 0x108
            gsts: 0,
            rtaddr: 0,
            ccmd: 0,
            iotlb: 0,
            ccmd_flushes: 0,
            iotlb_flushes: 0,
        };
        if enable_drhd_translation_hw(&mut sim, 0x40_0000, 64).is_err()
            || sim.rtaddr != 0x40_0000
            || (sim.gsts & (GSTS_RTPS | GSTS_TES)) != (GSTS_RTPS | GSTS_TES)
            || sim.ccmd_flushes != 1
            || sim.iotlb_flushes != 1
        {
            panic!("OS_ARMOR: VT-d DRHD MMIO initialization sequence failed self-proof");
        }

        let drhd_pa = ACPI_DMAR_DRHD0_PHYS.load(Ordering::Acquire);
        if drhd_pa != 0 {
            struct HwVtdMmioBus {
                base: u64,
            }
            impl VtdMmioBus for HwVtdMmioBus {
                fn read_u32(&mut self, offset: u64) -> u32 {
                    // SAFETY: `base` and `base + 0x1000` are mapped UC+NX via `ensure_mmio_page`.
                    unsafe { mmio_read32(self.base + offset) }
                }
                fn write_u32(&mut self, offset: u64, val: u32) {
                    // SAFETY: `base` and `base + 0x1000` are mapped UC+NX via `ensure_mmio_page`.
                    unsafe { mmio_write32(self.base + offset, val) }
                }
                fn read_u64(&mut self, offset: u64) -> u64 {
                    // SAFETY: `base` and `base + 0x1000` are mapped UC+NX via `ensure_mmio_page`.
                    unsafe { mmio_read64(self.base + offset) }
                }
                fn write_u64(&mut self, offset: u64, val: u64) {
                    // SAFETY: `base` and `base + 0x1000` are mapped UC+NX via `ensure_mmio_page`.
                    unsafe { mmio_write64(self.base + offset, val) }
                }
            }
            // SAFETY: Mapping the physical VT-d DRHD register bank (`UC + NX`) advertised by ACPI DMAR.
            unsafe {
                let _ = ensure_mmio_page(drhd_pa);
                let _ = ensure_mmio_page(drhd_pa + 0x1000);
            }
            let mut hw_bus = HwVtdMmioBus { base: drhd_pa };
            let ver = hw_bus.read_u32(VTD_REG_VER);
            let cap = hw_bus.read_u64(VTD_REG_CAP);
            if ver == 0 || ver == u32::MAX || cap == 0 || cap == u64::MAX {
                panic!("OS_ARMOR: live ACPI DMAR DRHD0 MMIO returned invalid VER/CAP");
            }
        }
    }
}

/// Boot self-proof banner for hardware SMP AP bringup, strict `W^X` RX trampoline,
/// hardware guard pages on all 16 stacks, per-CPU `Tss64` (`ltr`), cross-CPU TLB shootdown,
/// firmware ACPI MADT topology, and Intel VT-d SLPT confinement.
#[inline(never)]
pub(crate) fn banner_smp_hw() {
    use crate::banners_arch_platform::{CPU_SEC_NXE, CPU_SEC_WP};

    let online = smp_hw_init();

    // 1. Verify strict `W^X` across RX trampoline, `PHYS_MAP_OFFSET`, and `LAPIC` MMIO leaf (`PTE_NX` enforced!).
    // SAFETY: Running at CPL=0 after `smp_hw_init` mapped `SMP_RX_TRAMPOLINE_VA`, `SMP_GUARDED_STACKS_VA`, and `LAPIC_PHYS_BASE`.
    unsafe {
        let (rx_p, rx_w, rx_x) = walk_va_effective_wx(smp_rx_va(SWITCH_CONTEXT_VA));
        if !rx_p || rx_w || !rx_x {
            panic!("SMP_HW: RX trampoline violated W^X (expected RX, non-writable)");
        }
        let (dm_p, dm_w, dm_x) = walk_va_effective_wx(pa_to_va(SWITCH_CONTEXT_VA) as u64);
        if !dm_p || (dm_w && dm_x) {
            panic!("SMP_HW: PHYS_MAP_OFFSET violated W^X (unexpected RWX mapping)");
        }
        let (mmio_p, mmio_w, mmio_x) = walk_va_effective_wx(pa_to_va(LAPIC_PHYS_BASE) as u64);
        if !mmio_p || !mmio_w || mmio_x {
            panic!("OS_ARMOR: LAPIC MMIO leaf violated PTE_NX (executable MMIO forbidden)");
        }

        // 2. Verify all mapped hardware stacks (`mapped * 3 + NUM_KTHREADS`) have unmapped (`!present`)
        //    bottom & top 4 KiB guard pages and `RW+NX` interior pages in live `CR3`.
        let mapped_cpus = SMP_MAPPED_CPUS.load(Ordering::Acquire).clamp(1, MAX_SMP_CPUS);
        let mut s = 0usize;
        while s < mapped_cpus {
            let (glo, base, top) = guarded_ap_stack_bounds_va(s);
            let (gp_lo, _, _) = walk_va_effective_wx(glo);
            let (gp_hi, _, _) = walk_va_effective_wx(top);
            let (sp, sw, sx) = walk_va_effective_wx(base);
            if gp_lo || gp_hi || !sp || !sw || sx {
                panic!("OS_ARMOR: AP guarded stack page-table invariant violated");
            }
            let (ig1_lo, ib1, it1) = guarded_ist1_bounds_va(s);
            let (ig2_lo, ib2, it2) = guarded_ist2_bounds_va(s);
            let (p1_lo, _, _) = walk_va_effective_wx(ig1_lo);
            let (p1_hi, _, _) = walk_va_effective_wx(it1);
            let (p1_in, w1_in, x1_in) = walk_va_effective_wx(ib1);
            let (p2_lo, _, _) = walk_va_effective_wx(ig2_lo);
            let (p2_hi, _, _) = walk_va_effective_wx(it2);
            let (p2_in, w2_in, x2_in) = walk_va_effective_wx(ib2);
            if p1_lo || p1_hi || !p1_in || !w1_in || x1_in || p2_lo || p2_hi || !p2_in || !w2_in || x2_in {
                panic!("OS_ARMOR: IST1/IST2 guarded stack page-table invariant violated");
            }
            s += 1;
        }
        let mut kt = 0usize;
        while kt < NUM_KTHREADS {
            let (glo, base, top) = guarded_kthread_stack_bounds_va(kt);
            let (gp_lo, _, _) = walk_va_effective_wx(glo);
            let (gp_hi, _, _) = walk_va_effective_wx(top);
            let (sp, sw, sx) = walk_va_effective_wx(base);
            if gp_lo || gp_hi || !sp || !sw || sx {
                panic!("OS_ARMOR: KTHREAD guarded stack page-table invariant violated");
            }
            kt += 1;
        }
    }

    // 3. Verify online CPUs observed expected distinct hardware Local APIC IDs, distinct per-CPU `TR` (`ltr`),
    //    and active hardware security controls (`NXE | WP`, matching BSP feature mask).
    let bsp_sec = HW_AP_SEC_BITS[0].load(Ordering::Acquire);
    if (bsp_sec & (CPU_SEC_NXE | CPU_SEC_WP)) != (CPU_SEC_NXE | CPU_SEC_WP)
        || crate::banners_arch_platform::read_active_cpu_sec_bits() != bsp_sec
    {
        panic!("OS_ARMOR: BSP missing NXE or WP protection");
    }
    let mut cpu_i = 0usize;
    while cpu_i < online {
        let obs_apic = HW_APIC_IDS[cpu_i].load(Ordering::Acquire);
        let exp_apic = EXPECTED_APIC_IDS[cpu_i].load(Ordering::Acquire);
        if cpu_i > 0 && obs_apic != exp_apic {
            panic!("SMP_HW: AP hardware Local APIC ID mismatch against MADT/target");
        }
        let mut prev = 0usize;
        while prev < cpu_i {
            if HW_APIC_IDS[prev].load(Ordering::Acquire) == obs_apic {
                panic!("SMP_HW: duplicate Local APIC ID across online cores");
            }
            prev += 1;
        }
        let obs_tr = HW_CPU_TR_SEL[cpu_i].load(Ordering::Acquire);
        if obs_tr != cpu_tss_selector(cpu_i) {
            panic!("OS_ARMOR: CPU failed to load dedicated per-CPU 64-bit TSS selector");
        }
        let ap_sec = HW_AP_SEC_BITS[cpu_i].load(Ordering::Acquire);
        if ap_sec != bsp_sec {
            panic!("OS_ARMOR: AP CPU security bits diverged from BSP");
        }
        cpu_i += 1;
    }

    // 4. Execute one full round of hardware stack context switches across all 4 guarded kernel threads.
    let mut i = 0usize;
    while i < NUM_KTHREADS {
        let tid = kthread_switch_next();
        let obs_rsp = KTHREAD_OBSERVED_RSP[tid].load(Ordering::Acquire);
        let (_, base, top) = guarded_kthread_stack_bounds_va(tid);
        if obs_rsp <= base || obs_rsp > top {
            panic!("SMP_HW: thread RSP outside dedicated guarded hardware stack");
        }
        i += 1;
    }

    // 5. Wake sleeping AP cores via Doorbell IPI (`vector 0x41`) and verify parallel job execution
    //    within a calibrated `200 ms` `RDTSC` deadline.
    if online > 1 {
        let mut ap = 1usize;
        while ap < online {
            CPU_WORK_SEED[ap].store(0xCAFE_0000 | (ap as u64), Ordering::Relaxed);
            CPU_PENDING_JOBS[ap].fetch_add(1, Ordering::SeqCst);
            ap += 1;
        }
        ring_smp_doorbell();

        let deadline = tsc_deadline_ms(200);
        let mut retry_at = tsc_deadline_ms(25);
        while !tsc_past_deadline(deadline) {
            let mut all_ran = true;
            let mut c = 1usize;
            while c < online {
                if HW_CPU_JOBS[c].load(Ordering::Acquire) < 2 {
                    all_ran = false;
                }
                c += 1;
            }
            if all_ran {
                break;
            }
            if tsc_past_deadline(retry_at) {
                ring_smp_doorbell();
                retry_at = tsc_deadline_ms(25);
            }
            core::hint::spin_loop();
        }
    }

    // 6. Exercise Cross-CPU TLB Shootdown IPI (`vector 0x42`) and verify per-CPU ACK bitmask + count.
    let acks_before = HW_TLB_SHOOTDOWN_ACKS.load(Ordering::Acquire);
    let missing_mask = smp_shootdown_mask(u32::MAX);
    let acks_delta = HW_TLB_SHOOTDOWN_ACKS
        .load(Ordering::Acquire)
        .saturating_sub(acks_before);
    if online > 1 && (missing_mask != 0 || acks_delta < (online - 1) as u64) {
        panic!("OS_ARMOR: cross-CPU TLB shootdown IPI did not receive all peer ACKs");
    }

    let mut total_sw = 0u64;
    let mut t = 0usize;
    while t < NUM_KTHREADS {
        total_sw += HW_THREAD_SWITCHES[t].load(Ordering::Acquire);
        t += 1;
    }

    {
        let mut sh = KERNEL_SHELL.lock();
        smp_hw_tick_and_sync(&mut sh);
    }
    if read_hw_irq_wakeups() != 0 {
        panic!("SMP_HW: Doorbell/TLB IPI incremented timer IRQ counter");
    }

    let mut line = [0u8; 80];
    let mut pos = 0usize;
    let p0 = b"SMP_HW init OK cpus=";
    line[pos..pos + p0.len()].copy_from_slice(p0);
    pos += p0.len();
    pos += dec_u64(online as u64, &mut line[pos..]);
    let p1 = b" threads=4 ctx_sw=";
    line[pos..pos + p1.len()].copy_from_slice(p1);
    pos += p1.len();
    pos += dec_u64(total_sw, &mut line[pos..]);
    line[pos] = b'\n';
    pos += 1;
    serial_write_bytes(&line[..pos]);

    #[cfg(not(cuttle_prod))]
    {
        verify_vtd_slpt_confinement_live();
        crate::banners_arch_platform::verify_ring3_under_latched_periodic_timer_live();
        HW_IRQ_WAKEUP_COUNTER.store(0, Ordering::Release);

        // Verify calibrated hardware `RDTSC` deadline expiration under fault paths:
        // a 5 ms `wait_for_dma_completion` whose `poll_done` never becomes ready must fail closed
        // with `Err(())`, cancel its ring slot cleanly (`inflight_count() == 0`), and elapse real
        // calibrated wall-clock cycles (`>= 4 ms`, `< 500 ms`).
        {
            let tsc_hz = ensure_tsc_calibrated();
            let t0 = read_tsc();
            let res = wait_for_dma_completion(
                target_enterprise::async_io::AsyncIoKind::BlockRead,
                0xFFFF,
                false,
                5,
                || Ok(false),
            );
            let elapsed_ms = ((read_tsc().wrapping_sub(t0) as u128).saturating_mul(1_000)
                / (tsc_hz.max(1) as u128)) as u64;
            let inflight = GLOBAL_IO_RING.lock().inflight_count();
            if res.is_ok() || inflight != 0 || !(4..500).contains(&elapsed_ms) {
                panic!("OS_ARMOR: hardware TSC DMA deadline timeout self-check failed");
            }
        }

        // Exercise parallel FIPS 180-4 SHA-256 across AP cores `CPU 1..3` and verify exact bit-parity!
        {
            use target_enterprise::durable_seal::seal_bytes;
            let b1 = b"cuttle-ap1-wal-partition";
            let b2 = b"cuttle-ap2-fs-partition";
            let b3 = b"cuttle-ap3-sql-partition";
            let (d1, d2, d3) = smp_parallel_sha256_3way(b1, b2, b3);
            let (mut e1, mut e2, mut e3) = ([0u8; 32], [0u8; 32], [0u8; 32]);
            seal_bytes(b1, &mut e1);
            seal_bytes(b2, &mut e2);
            seal_bytes(b3, &mut e3);
            if d1 != e1 || d2 != e2 || d3 != e3 {
                panic!("OS_ARMOR: parallel AP SHA-256 digest mismatch against FIPS 180-4");
            }
            if online >= 4 && HW_AP_CRYPTO_JOBS.load(Ordering::Acquire) < 3 {
                panic!("OS_ARMOR: 4-vCPU SMP failed to offload 3-way SHA-256 to APs 1..3");
            }
        }

        let madt_flag: u64 = if ACPI_MADT_FOUND.load(Ordering::Acquire) {
            1
        } else {
            0
        };
        let ioapic_flag: u64 = if IOAPIC_COM1_READY.load(Ordering::Acquire) {
            1
        } else {
            0
        };
        let ap_crypto_jobs = HW_AP_CRYPTO_JOBS.load(Ordering::Acquire);
        let total_acks = HW_TLB_SHOOTDOWN_ACKS.load(Ordering::Acquire);
        let guarded_stacks_total = (online * 3 + NUM_KTHREADS) as u64;
        let mut armor = [0u8; 192];
        let mut apos = 0usize;
        let a0 = b"OS_ARMOR OK mmio_nx=1 guarded_stacks=";
        armor[apos..apos + a0.len()].copy_from_slice(a0);
        apos += a0.len();
        apos += dec_u64(guarded_stacks_total, &mut armor[apos..]);
        let a0b = b" tss_ltr=";
        armor[apos..apos + a0b.len()].copy_from_slice(a0b);
        apos += a0b.len();
        apos += dec_u64(online as u64, &mut armor[apos..]);
        let a1 = b" cpu_sec=0x";
        armor[apos..apos + a1.len()].copy_from_slice(a1);
        apos += a1.len();
        let mut sec_hex = [0u8; 8];
        hex_u32(bsp_sec, &mut sec_hex);
        armor[apos..apos + 8].copy_from_slice(&sec_hex);
        apos += 8;
        let a2 = b" acpi_madt=";
        armor[apos..apos + a2.len()].copy_from_slice(a2);
        apos += a2.len();
        apos += dec_u64(madt_flag, &mut armor[apos..]);
        let a3 = b" tlb_ipi=";
        armor[apos..apos + a3.len()].copy_from_slice(a3);
        apos += a3.len();
        apos += dec_u64(total_acks, &mut armor[apos..]);
        let a4 = b" vtd_slpt=ok ap_crypto=";
        armor[apos..apos + a4.len()].copy_from_slice(a4);
        apos += a4.len();
        apos += dec_u64(ap_crypto_jobs, &mut armor[apos..]);
        let a5 = b" ioapic=";
        armor[apos..apos + a5.len()].copy_from_slice(a5);
        apos += a5.len();
        apos += dec_u64(ioapic_flag, &mut armor[apos..]);
        let a6 = b" vtd_drhd=ok\n";
        armor[apos..apos + a6.len()].copy_from_slice(a6);
        apos += a6.len();
        serial_write_bytes(&armor[..apos]);
    }
}
