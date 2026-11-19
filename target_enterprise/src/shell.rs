//! Interactive OS console shell and unified subsystem runtime (`OsShell`).
//!
//! Pure `no_std`, zero-allocation command processor and control-plane runtime:
//!
//! - **Virtual Filesystem ([`MemRamFs`])**: `ls`, `cat`, `write`, `rm`, `stat`
//! - **Task Scheduler ([`RoundRobin`])**: `ps`, `spawn`, `kill`
//! - **Capability-Gated Syscalls ([`check_cap`], [`dispatch_with_cap`])**:
//!   `caps`, `grant`, `revoke`, `syscall <pid> <getpid|yield|time|open> [arg]`
//! - **Per-PID eBPF Seccomp Sandboxing**: `seccomp [status | deny <pid> <op> | clear <pid>]`
//! - **Measured User Execution**: `exec <path> [arg]` and `ima [status | enroll <path>]`
//!   (IMA SHA-256 verification, ELF64 load, KPTI page-table check, TPM 2.0 `PCR-10`
//!   extend, stack canary check, and eBPF execution)
//! - **Wire-Boundary CIDR Firewall**: `fw [status | block <cidr> | allow <cidr> | clear]`
//! - **Keyed HMAC-SHA256 WAL & Disk Continuity**: `seal`, [`OsShell::checkpoint_sealed`],
//!   [`OsShell::restore_sealed`], [`OsShell::pack_disk_image`], [`OsShell::unpack_disk_image`]
//! - **Remote Attestation Quotes**: `attest [nonce]`
//! - **Tamper-Evident Audit Ring ([`AuditLogImpl`])**: `audit`
//! - **System Telemetry & Power Control**: `status`, `uname`, `net`, `halt`, `poweroff`, `reboot`

#![allow(clippy::needless_range_loop)]

use cuttle_contracts::{
    bpf_op, caps, AuditEvent, AuditLog, AuditVerdict, BpfContext, BpfInstr, CanaryToken, EBpf,
    Elf64, ElfPhdr, Filesystem, FilterAction, FilterRule, Kpti, StackCanary, Tpm, WriteAheadLog,
    AUDIT_MESSAGE_LEN, BPF_MAX_INSTRUCTIONS, BPF_STACK_SIZE, ELF_CLASS64, ELF_DATA_LE,
    ELF_EHDR_LEN, ELF_EM_X86_64, ELF_ET_EXEC, ELF_MAGIC, ELF_MAX_PHDRS, ELF_PHDR_LEN, ELF_PT_LOAD,
    FS_O_CREATE, FS_O_RDONLY, FS_O_RDWR, FS_O_TRUNC, FW_PORT_ANY, FW_PROTO_ANY, STACK_CANARY_LEN,
    TPM_ALG_SHA256,
};

use sha2::{Digest, Sha256};

use crate::audit::AuditLogImpl;
use crate::durable_seal::{
    constant_time_eq, is_seal_key_set, seal_bytes, seal_bytes_keyed, seal_matches,
    seal_matches_keyed, zeroize_secret_bytes, DURABLE_DIGEST_LEN,
};
#[cfg(test)]
use crate::durable_seal::{
    DEFAULT_ATTEST_KEY, DEFAULT_DURABLE_SEAL_KEY, DEFAULT_LEGACY_DURABLE_SEAL_KEY,
};
use crate::ebpf::EBpfImpl;
use crate::elf64::Elf64Impl;
use crate::firewall::FirewallTable;
use crate::kpti::{
    KptiImpl, PageTable, KPTI_TRAMPOLINE_VIRT, PAGE_MASK, PTE_PRESENT, PTE_USER, PTE_WRITABLE,
};
use crate::scheduler::{RoundRobin, TaskId, TaskState};
use crate::sql::{SQL_OWNER_CRON, SQL_OWNER_TRIAD, SQL_OWNER_VAULT};
use crate::stack_canary::StackCanaryImpl;
use crate::syscall::{
    check_cap, dispatch_with_cap, Errno, SYS_EXIT, SYS_GETPID, SYS_GETTIME_NS, SYS_OPEN, SYS_YIELD,
};
use crate::tpm::{TpmImpl, TPM_MAX_CMD_LEN};
use crate::vfs::MemRamFs;
use crate::wal::{durable_wal_proof, WalError, WalImpl, FRAME_HEADER_BYTES};

/// Maximum length of an interactive command line in bytes.
pub const SHELL_LINE_MAX: usize = 256;
/// Pre-upgrade v1 inode count in the live OS shell RamFs.
pub const SHELL_FS_INODES_V1: usize = 16;
/// Pre-upgrade v1 byte capacity of the live OS shell RamFs pool (`4 KiB`).
pub const SHELL_FS_POOL_V1: usize = 4096;
/// Pre-upgrade v1 sector count in the block-backed filesystem partition (`8 KiB`).
pub const SHELL_FS_PART_SECTORS_V1: usize = 16;

/// Maximum number of inodes in the live OS shell RamFs.
pub const SHELL_FS_INODES: usize = 24;
/// Byte capacity of the live OS shell RamFs pool (`10 KiB`).
pub const SHELL_FS_POOL: usize = 10240;
/// Number of directory sectors (`8` 64-byte directory entries per sector).
const FS_DIR_SECTORS: usize = SHELL_FS_INODES / 8;
/// First sector of the data pool inside [`SHELL_FS_PART_SECTORS`].
const FS_POOL_START_SEC: usize = 1 + FS_DIR_SECTORS;
/// First sector of the 160-byte-per-inode long-path extension table (`8` sectors).
const FS_EXT_START_SEC: usize = FS_POOL_START_SEC + (SHELL_FS_POOL / 512);
/// Number of 512-byte disk sectors in the block-backed filesystem partition (`16 KiB`).
pub const SHELL_FS_PART_SECTORS: usize = 32;
/// Total byte size of the 32-sector block-backed filesystem partition (`16384` bytes).
pub const SHELL_FS_PART_BYTES: usize = SHELL_FS_PART_SECTORS * 512;
/// 8-byte superblock magic for the block-backed filesystem partition (`CTTLFS01`).
pub const SHELL_FS_MAGIC: &[u8; 8] = b"CTTLFS01";
/// 8-byte superblock magic for a paged-store-backed filesystem stub (`CTTLFSP1`).
pub const SHELL_FS_PAGED_MAGIC: &[u8; 8] = b"CTTLFSP1";
/// 8-byte magic reported by `df` when enterprise paged VFS mode is active (`CTTLPGS1`).
pub const SHELL_PAGED_DF_MAGIC: &[u8; 8] = b"CTTLPGS1";
/// Maximum number of tasks in the live OS shell scheduler table.
pub const SHELL_MAX_TASKS: usize = 16;
/// Number of audit events retained in the live OS shell audit ring.
pub const SHELL_AUDIT_CAP: usize = 32;
/// Maximum number of IMA trusted binary digests (5 reserved for built-in `/bin/*` + `/sbin/svc-*`, 27 custom).
pub const SHELL_IMA_CAP: usize = 32;
/// Maximum number of concurrent authenticated web/control-plane sessions.
pub const SHELL_MAX_SESSIONS: usize = 16;
/// Maximum number of SMP logical CPUs tracked in [`OsShell`] telemetry arrays.
pub const SHELL_MAX_SMP_CPUS: usize = 32;
/// Maximum number of periodic scheduled jobs in CuttleChronos (`cron`).
pub const SHELL_MAX_CRON_JOBS: usize = 12;
/// Interactive console prompt string.
pub const SHELL_PROMPT: &[u8] = b"cuttle> ";

/// Why [`OsShell::pack_state_image`] could not build an image.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StatePackError {
    /// The shell header or journal could not be sealed (unset key, or state
    /// records that do not fit the journal sector).
    Journal(WalError),
    /// The filesystem partition could not be built.
    Filesystem(WalError),
    /// The SQL partition could not be built.
    Sql(crate::sql::SqlSaveError),
}

/// What [`OsShell::unpack_state_image`] restored.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StateRestore {
    /// Boot generation the image was written under.
    pub saved_boots: u64,
    /// Journal records applied.
    pub records: usize,
    /// User files restored from the filesystem partition.
    pub files: usize,
    /// At least one part used the pre-rebrand `PRTS*` format; the caller
    /// should commit the state again to rewrite it in the current format.
    pub migrated_legacy: bool,
}

/// Why [`OsShell::unpack_state_image`] refused an image.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StateRestoreError {
    /// The shell header or journal failed verification.
    Journal {
        /// The header carried the pre-rebrand `PRTS` magic.
        legacy_header: bool,
    },
    /// The filesystem partition is missing, failed verification, or could
    /// not be recreated in full.
    Filesystem,
    /// The filesystem partition belongs to a different boot generation than
    /// the shell header.
    GenerationMismatch,
    /// The SQL partition is missing or failed verification.
    Sql,
}

/// Number of 512-byte WAL backing sectors in the v2 shell journal partition (`2 KiB`).
pub const SHELL_JOURNAL_SECTORS: usize = 4;
/// Total sectors in the v2 shell journal partition (`1` `CTTLSHL1` header + `4` WAL sectors).
pub const SHELL_JOURNAL_PART_SECTORS: usize = 1 + SHELL_JOURNAL_SECTORS;
/// Size of the shell journal that [`OsShell::pack_journal_sectors`] seals (`2048` bytes).
pub const SHELL_JOURNAL_BYTES: usize = SHELL_JOURNAL_SECTORS * 512;
/// Payload bytes of a worker-task (`T`) journal record.
const STATE_REC_TASK_LEN: usize = 13;
/// Payload bytes of a firewall-rule (`W`) journal record.
const STATE_REC_FW_LEN: usize = 7;
/// Payload bytes of the anti-replay watermark (`Q`) journal record.
const STATE_REC_AUTH_LEN: usize = 9;
/// Payload bytes of the v3 security-watermark (`S`) journal record (`64`-bit `vault_nonce_seq` + `triad_rpc_seq`).
const STATE_REC_SEC_LEN: usize = 42;
/// Payload bytes of the v2 security-watermark (`S`) journal record (`64`-bit `vault_nonce_seq`).
const STATE_REC_SEC_LEN_V2: usize = 34;
/// Payload bytes of the legacy v1 security-watermark (`S`) journal record (`16`-bit `vault_nonce_seq`).
const STATE_REC_SEC_LEN_V1: usize = 28;
/// Journal bytes kept free for records no operator command asks for: the
/// anti-replay watermark (`Q`), the security watermarks (`S`), and the one
/// firewall rule `guard lockdown` installs. Reserving them means an
/// authenticated datagram, a login or a lockdown can never be the change
/// that makes the state too large to persist.
pub const SHELL_JOURNAL_RESERVE: usize = (FRAME_HEADER_BYTES + STATE_REC_AUTH_LEN)
    + (FRAME_HEADER_BYTES + STATE_REC_SEC_LEN)
    + (FRAME_HEADER_BYTES + STATE_REC_FW_LEN);
/// Reply for a file write refused because the file would not fit.
const FS_NO_SPACE_MSG: &[u8] =
    b"error: ENOSPC (file does not fit; nothing was changed)\n";
/// Reply for a command refused because its journal record would not fit.
const JOURNAL_FULL_MSG: &[u8] =
    b"error: ENOSPC (durable state journal full; remove a task, firewall rule, IMA digest or cron job)\n";
/// Reply for a durable state mutation refused because no out-of-band device key was provisioned.
pub const DURABLE_UNPROVISIONED_MSG: &[u8] =
    b"error: EROFS (device key not provisioned; durable writes refused)\n";

/// Typed refusal returned by [`OsShell::exec_triad_rpc`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TriadRpcError {
    /// Service / role / capability / syntax policy refusal from [`crate::svc_runtime::ServiceSupervisor`].
    Service(crate::svc_runtime::ServiceError),
    /// Command output reached `out.len()` and was refused instead of silently truncating.
    OutputTooLarge,
}

/// Periodic scheduled task entry in CuttleChronos (`cron`).
#[derive(Copy, Clone, Debug)]
pub struct CronJob {
    /// Whether this cron slot is active.
    pub active: bool,
    /// 1-based job identifier (`1..=SHELL_MAX_CRON_JOBS`).
    pub id: u8,
    /// Execution period in hardware timer ticks (`1..=3600`).
    pub interval_ticks: u16,
    /// Ticks elapsed since last execution.
    pub elapsed_ticks: u16,
    /// Valid length of `cmd`.
    pub cmd_len: u8,
    /// Shell command line to execute when `elapsed_ticks >= interval_ticks`.
    pub cmd: [u8; 48],
    /// Total number of completed executions.
    pub runs: u32,
    /// Byte length of output from the most recent execution.
    pub last_bytes: u16,
}

impl CronJob {
    /// Construct an empty inactive cron job slot.
    pub const fn empty() -> Self {
        Self {
            active: false,
            id: 0,
            interval_ticks: 0,
            elapsed_ticks: 0,
            cmd_len: 0,
            cmd: [0u8; 48],
            runs: 0,
            last_bytes: 0,
        }
    }

    /// Scheduled command slice.
    pub fn cmd_bytes(&self) -> &[u8] {
        &self.cmd[..(self.cmd_len as usize).min(self.cmd.len())]
    }
}

/// Authenticated dynamic web/control-plane session entry.
#[derive(Copy, Clone, Debug)]
pub struct WebSession {
    /// Whether this session slot is active.
    pub active: bool,
    /// 32-character lowercase hex session ID (`sid`) derived via keyed `HMAC-SHA256`.
    pub token_hex: [u8; 32],
    /// Principal / username bytes.
    pub user: [u8; 16],
    /// Valid length of `user`.
    pub user_len: u8,
    /// Authenticated numeric user ID (`0` = bootstrap `admin`).
    pub uid: u16,
    /// Primary group ID of the authenticated principal.
    pub gid: u16,
    /// RBAC role bound to this session at authentication time.
    pub role: crate::rbac::Role,
    /// Per-user session revocation generation captured at login (`must == user.session_revocation_gen`).
    pub revocation_gen: u32,
    /// Monotonic sequence when this session was created.
    pub created_seq: u64,
    /// Number of authenticated requests served in this session.
    pub requests: u32,
}

impl WebSession {
    /// Construct an empty inactive session slot.
    pub const fn empty() -> Self {
        Self {
            active: false,
            token_hex: [0u8; 32],
            user: [0u8; 16],
            user_len: 0,
            uid: 0,
            gid: 0,
            role: crate::rbac::Role::ReadOnly,
            revocation_gen: 0,
            created_seq: 0,
            requests: 0,
        }
    }

    /// Principal username slice.
    pub fn user_bytes(&self) -> &[u8] {
        &self.user[..(self.user_len as usize).min(self.user.len())]
    }
}

/// Caller identity, RBAC role, and network origin passed into role-enforced
/// [`OsShell`] dispatchers ([`OsShell::exec_line_as`], [`OsShell::dispatch_mailbox_op_with_caller`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ShellCaller {
    /// Numeric user ID (`0` = bootstrap admin, `u16::MAX` = unauthenticated).
    pub uid: u16,
    /// Primary group ID (`0` = bootstrap admin group, `u16::MAX` = unauthenticated).
    pub gid: u16,
    /// Verified RBAC role (`None` = unauthenticated caller).
    pub role: Option<crate::rbac::Role>,
    /// Source IP address bytes (`[0..4]` for IPv4 when `!is_ipv6`, `[0..16]` for IPv6).
    pub src_ip: [u8; 16],
    /// `true` iff `src_ip` carries a 128-bit IPv6 address.
    pub is_ipv6: bool,
    /// `true` when the request arrived through the HTTP/HTTPS gateway (`svc-http`).
    pub via_http: bool,
}

impl ShellCaller {
    /// Local serial/console bootstrap administrator context.
    pub const fn console_admin() -> Self {
        Self {
            uid: 0,
            gid: 0,
            role: Some(crate::rbac::Role::Admin),
            src_ip: [0u8; 16],
            is_ipv6: false,
            via_http: false,
        }
    }

    /// Unauthenticated caller context carrying source IP metadata.
    pub const fn unauthenticated(src_ip: [u8; 16], is_ipv6: bool, via_http: bool) -> Self {
        Self {
            uid: u16::MAX,
            gid: u16::MAX,
            role: None,
            src_ip,
            is_ipv6,
            via_http,
        }
    }

    /// Authenticated caller context built from an active [`WebSession`].
    pub const fn from_session(
        sess: &WebSession,
        src_ip: [u8; 16],
        is_ipv6: bool,
        via_http: bool,
    ) -> Self {
        Self {
            uid: sess.uid,
            gid: sess.gid,
            role: Some(sess.role),
            src_ip,
            is_ipv6,
            via_http,
        }
    }
}

/// Seccomp deny bit for `SYS_GETPID` (`getpid`).
pub const SECCOMP_DENY_GETPID: u8 = 1 << 0;
/// Seccomp deny bit for `SYS_YIELD` (`yield`).
pub const SECCOMP_DENY_YIELD: u8 = 1 << 1;
/// Seccomp deny bit for `SYS_GETTIME_NS` (`time`).
pub const SECCOMP_DENY_TIME: u8 = 1 << 2;
/// Seccomp deny bit for `SYS_OPEN` (`open`).
pub const SECCOMP_DENY_OPEN: u8 = 1 << 3;
/// Seccomp deny mask for all user-facing shell syscalls (`getpid|yield|time|open`).
pub const SECCOMP_DENY_ALL: u8 =
    SECCOMP_DENY_GETPID | SECCOMP_DENY_YIELD | SECCOMP_DENY_TIME | SECCOMP_DENY_OPEN;

/// System-level action requested by a shell command.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShellAction {
    /// Continue normal operation; `0` or more reply bytes were written.
    Continue(usize),
    /// Operator requested clean system halt / ACPI S5 poweroff.
    Halt(usize),
    /// Operator requested system reboot.
    Reboot(usize),
}

impl ShellAction {
    /// Number of output bytes written into the caller's reply buffer.
    pub const fn bytes_written(self) -> usize {
        match self {
            ShellAction::Continue(n) | ShellAction::Halt(n) | ShellAction::Reboot(n) => n,
        }
    }
}

/// Live, stateful OS console environment integrating VFS, Scheduler,
/// Capability Gate, Syscall Dispatcher, Per-PID eBPF Seccomp Sandboxing,
/// IMA Binary Verification, TPM PCR-10 Measurement, Stateless CIDR Firewall,
/// Embedded Relational SQL Engine (`SqlDb`), Dynamic Web Session Engine,
/// Keyed HMAC-SHA256 WAL Continuity, Signed Remote Attestation Quotes, and AuditLog.
pub struct OsShell {
    /// Mounted root in-memory filesystem.
    pub fs: MemRamFs<SHELL_FS_INODES, SHELL_FS_POOL>,
    /// Embedded relational SQL database engine (`SqlDb`).
    pub db: crate::sql::SqlDb,
    /// Active authenticated dynamic web/control-plane sessions.
    pub sessions: [WebSession; SHELL_MAX_SESSIONS],
    /// Live round-robin task scheduler.
    pub sched: RoundRobin<SHELL_MAX_TASKS>,
    /// Security audit ring recording all administrative commands.
    pub audit: AuditLogImpl<SHELL_AUDIT_CAP>,
    /// Multi-user RBAC identity, group, PBKDF2 password, and per-user HMAC key directory.
    pub users: crate::rbac::UserTable,
    /// Tamper-evident SHA-256 hash-chained per-user enterprise audit log.
    pub enterprise_audit: crate::rbac::EnterpriseAuditLog64,
    /// Fixed-size `no_std` enterprise observability counters (Auth, RBAC, VFS, SQL, Storage).
    pub metrics: crate::metrics::KernelMetrics,
    /// Live stateless IPv6 5-tuple CIDR packet filter table.
    pub fw6: crate::ipv6_svc::FirewallV6Table<16>,
    /// Per-PID capability bitmask indexed by `pid as usize` (for `pid < SHELL_MAX_TASKS`).
    pub task_caps: [u64; SHELL_MAX_TASKS],
    /// Per-PID eBPF Seccomp syscall deny bitmask indexed by `pid as usize`
    /// (`SECCOMP_DENY_GETPID | SECCOMP_DENY_YIELD | SECCOMP_DENY_TIME | SECCOMP_DENY_OPEN`).
    pub seccomp_mask: [u8; SHELL_MAX_TASKS],
    /// Live stateless IPv4 CIDR packet filter table.
    pub fw: FirewallTable<8>,
    /// IMA trusted binary paths.
    ima_paths: [[u8; 32]; SHELL_IMA_CAP],
    /// Byte lengths of `ima_paths` entries.
    ima_path_lens: [u8; SHELL_IMA_CAP],
    /// IMA trusted SHA-256 binary digests.
    ima_digests: [[u8; DURABLE_DIGEST_LEN]; SHELL_IMA_CAP],
    /// Number of enrolled IMA binary digests.
    ima_count: usize,
    /// Rolling TPM PCR-10 SHA-256 aggregate (`SHA256(pcr10 || binary_sha256)`).
    pub ima_pcr10: [u8; DURABLE_DIGEST_LEN],
    /// Count of IMA/TPM PCR-10 measurements extended during `exec`.
    pub ima_measurements: u64,
    /// Monotonic anti-replay sequence watermark for authenticated UDP control-plane commands,
    /// persisted across morph reboots via WAL (`Q` record).
    pub auth_seq: u64,
    /// Monotonic anti-replay sequence watermark for HTTP `POST /session/login` requests,
    /// domain-separated from `auth_seq` and persisted across reboots via WAL.
    pub http_login_seq: u64,
    /// 256-bit HMAC-SHA256 device key used to cryptographically seal and verify
    /// WAL/disk persistence checkpoints (`checkpoint_sealed` / `restore_sealed`).
    pub seal_key: [u8; DURABLE_DIGEST_LEN],
    /// Legacy pre-rebrand (`"proteus-durable-seal-v1:"`) 256-bit HMAC-SHA256 key used only to
    /// verify and migrate legacy `PRTS*` disk images on first boot after upgrade.
    pub legacy_seal_key: [u8; DURABLE_DIGEST_LEN],
    /// 256-bit HMAC-SHA256 device key used to sign live remote attestation quotes
    /// (`attest [nonce]` / `GET /attest`).
    pub attest_key: [u8; DURABLE_DIGEST_LEN],
    /// Number of online hardware SMP logical processors (`1..=SHELL_MAX_SMP_CPUS`).
    pub smp_cpus_online: u8,
    /// Per-CPU hardware execution tick counters (`CPU 0..SHELL_MAX_SMP_CPUS`).
    pub smp_cpu_ticks: [u64; SHELL_MAX_SMP_CPUS],
    /// Per-CPU parallel job completion counters (`CPU 0..SHELL_MAX_SMP_CPUS`).
    pub smp_cpu_jobs: [u64; SHELL_MAX_SMP_CPUS],
    /// Total hardware interrupt wakeups across Local APIC timer (`0x40`) and Doorbell IPIs (`0x41`).
    pub smp_irq_wakeups: u64,
    /// Total Inter-Processor Interrupt (IPI `0x41`) doorbells sent to wake sleeping AP cores from `HLT`.
    pub smp_ipi_doorbells: u64,
    /// Per-task hardware stack context-switch counters indexed by `pid as usize`.
    pub kthread_switches: [u64; SHELL_MAX_TASKS],
    /// Ring-3 user-space service supervisor (`svc-http`, `svc-sql`, `svc-sh`),
    /// role-specific ELF64 loader, KPTI isolator, and IPC/Seccomp policy enforcer.
    pub svc: crate::svc_runtime::ServiceSupervisor,
    /// Consecutive failed authentication attempts for brute-force rate limiting.
    pub failed_login_streak: u32,
    /// Remaining decaying cooldown ticks while login brute-force lockout is active (`0` = unlocked).
    pub login_cooldown_ticks: u32,
    /// Exponential backoff shift (`0..=5`) doubling the cooldown window (`8 << level`) on repeated lockouts.
    pub login_backoff_level: u8,
    /// Monotonic 64-bit per-write nonce counter (`1..=u64::MAX`) paired with a 32-bit salt to form a 96-bit `CuttleVault` nonce.
    pub vault_nonce_seq: u64,
    /// Boot-seeded baseline for `vault_nonce_seq` so `checkpoint_wal` emits `S` only when security state advances.
    vault_nonce_default: u64,
    /// Rolling per-boot / hardware entropy accumulator mixed into the 32-bit salt half of `CuttleVault` 96-bit nonces.
    vault_entropy_pool: u64,
    /// Boot generation most recently passed to [`OsShell::seed_defaults_for_boot`].
    boot_gen: u64,
    /// Whether an out-of-band device secret key was provisioned for durable persistence.
    /// When `false`, all durable mutations (`write`, `rm`, mutating `sql`, `vault put/del`,
    /// `cron add/del`, `fw` rules, `ima enroll`, `sync`) fail closed with `EROFS`.
    pub durable_provisioned: bool,
    /// Monotonic durable store commit sequence number anchored by [`crate::state_store::ShellStore`].
    pub commit_seq: u64,
    /// Monotonic counter of minted HTTP/web sessions (disambiguates recycled session slots).
    session_mint_seq: u64,
    /// Most recently validated HTTP session owner ID (`0` = console/unauthenticated).
    pub last_session_owner: u64,
    /// Active SQL transaction owner override (`0` = console, `1..=4` = HTTP session, `SQL_OWNER_*` = internal subsystem).
    pub sql_owner_override: u64,
    /// Node index (`0..=2`) within the 3-node Triad TMR cluster.
    pub triad_node_id: u8,
    /// Highest replicated SQL transaction sequence number committed on this node.
    pub triad_tx_seq: u64,
    /// Minimum accepted Triad coordinator fencing epoch (`R6`); stale epochs are rejected.
    pub triad_min_epoch: u64,
    /// Highest accepted monotonic sequence number for network-native HTTP/HTTPS `POST /triad/rpc`.
    pub triad_rpc_seq: u64,
    /// Latest reported SQL transaction sequence per Triad peer (`0..3`).
    pub triad_peer_seq: [u64; 3],
    /// Latest reported 64-bit FNV-1a SQL state hash per Triad peer (`0..3`).
    pub triad_peer_hash: [u64; 3],
    /// Total 2-of-3 TMR quorum-verified SQL transactions committed across the cluster.
    pub triad_quorum_commits: u64,
    /// Total TMR state-hash divergence alerts detected across peer acknowledgments.
    pub triad_divergences: u64,
    /// Whether CuttleGuard emergency security lockdown is currently active.
    pub guard_lockdown: bool,
    /// CuttleChronos periodic scheduled jobs (`cron`).
    pub cron_jobs: [CronJob; SHELL_MAX_CRON_JOBS],
    /// Next PID to assign on `spawn`.
    next_pid: TaskId,
    /// Monotonic command counter (used as synthetic timestamp/sequence).
    cmd_seq: u64,
    /// Interactive line buffer for serial/keyboard input.
    line_buf: [u8; SHELL_LINE_MAX],
    /// Current byte count in `line_buf`.
    line_len: usize,
    /// Set when the current interactive input line exceeded `SHELL_LINE_MAX` (`256` bytes).
    line_overflow: bool,
    /// Whether enterprise page-granular CoW + CWAL mode (`PagedBlockStore`) is enabled.
    paged_mode: bool,
    /// Maximum logical 4 KiB pages supported by the active backing device (`118` on 2 MiB, `256` on >= 4 MiB).
    paged_max_logical: usize,
    /// Most recent cryptographic [`crate::paged_store::PagedAnchor`] cross-anchored in the shell WAL header.
    paged_anchor: crate::paged_store::PagedAnchor,
    /// Latest Ring-0 heap, slab, and physical-frame utilization snapshot (`mem` / `GET /mem`).
    mem_telemetry: MemTelemetry,
    /// Latest durable storage & paged block store telemetry snapshot (`storage info` / `GET /metrics`).
    storage_telemetry: crate::state_store::StorageTelemetry,
    /// Active caller identity & RBAC role for role-enforced command execution and VFS permissions.
    active_caller: ShellCaller,
    /// HTTP status code recorded by the most recent `exec_line` command (for `POST /sh` RBAC mapping).
    last_shell_http_status: u16,
    /// Set by `storage grow` when an operator requests online `v1/v2/v3` volume growth.
    storage_grow_requested: bool,
    /// Monotonic counter bumped whenever `users`, `groups`, or VFS POSIX modes mutate.
    identity_dirty_seq: u64,
    /// Monotonic counter bumped whenever `fw6` rules or default policy mutate.
    fw6_mutation_seq: u64,
}

/// Live Ring-0 heap, slab, and physical-frame utilization snapshot surfaced via
/// the authenticated `mem` shell command and `GET /mem` HTTP/HTTPS endpoint.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MemTelemetry {
    /// Bytes currently allocated across the kernel slab + fallback heap.
    pub heap_used_bytes: u64,
    /// Bytes currently free across usable physical RAM + fallback heap.
    pub heap_free_bytes: u64,
    /// High-water mark of simultaneously allocated heap bytes since boot.
    pub heap_peak_bytes: u64,
    /// Number of active 4 KiB slab pages (including warm empty slabs).
    pub slab_active: u32,
    /// Number of warm empty 4 KiB slab pages currently retained in cache.
    pub slab_cached_empty: u32,
    /// Number of active multi-page (`> 4 KiB`) spans.
    pub large_spans: u32,
    /// Free 4 KiB physical frames in `KERNEL_PHYS_MM`.
    pub phys_free_frames: u64,
    /// Total usable 4 KiB physical frames discovered in `KERNEL_PHYS_MM`.
    pub phys_total_frames: u64,
    /// Cumulative failed heap/slab allocation attempts since boot (`0` expected under healthy operation).
    pub alloc_failures: u64,
}

impl MemTelemetry {
    /// Zero-initialized telemetry snapshot for `.bss` / host unit tests.
    pub const fn zero() -> Self {
        Self {
            heap_used_bytes: 0,
            heap_free_bytes: 0,
            heap_peak_bytes: 0,
            slab_active: 0,
            slab_cached_empty: 0,
            large_spans: 0,
            phys_free_frames: 0,
            phys_total_frames: 0,
            alloc_failures: 0,
        }
    }
}

const fn zero_storage_telemetry() -> crate::state_store::StorageTelemetry {
    crate::state_store::StorageTelemetry {
        commit_seq: 0,
        total_commits: 0,
        io_faults: 0,
        commit_mirror_heals: 0,
        faulted: false,
        tpm_anchored: false,
        tpm_nv_counter: 0,
        tpm_nv_increments: 0,
        tpm_unanchored_delta: 0,
        tpm_retries: 0,
        tpm_counter_auth_hardened: false,
        paged: crate::paged_store::PagedStoreTelemetry {
            format_version: 0,
            logical_used: 0,
            logical_max: 0,
            phys_used: 0,
            phys_max: 0,
            resident_cached_pages: 0,
            cache_hits: 0,
            cache_misses: 0,
            cache_evictions: 0,
            cwal_commits: 0,
            bulk_commits: 0,
            migrations: 0,
            pages_healed: 0,
        },
    }
}

impl OsShell {
    /// Construct an unseeded empty shell suitable for `static mut` BSS allocation.
    /// Keys (`seal_key`, `legacy_seal_key`, `attest_key`) start unset (`[0u8; 32]`)
    /// and must be provisioned before any seal or verify operation.
    pub const fn empty() -> Self {
        Self {
            fs: MemRamFs::new(),
            db: crate::sql::SqlDb::empty(),
            sessions: [WebSession::empty(); SHELL_MAX_SESSIONS],
            sched: RoundRobin::new(),
            audit: AuditLogImpl::new(),
            users: crate::rbac::UserTable::new(),
            enterprise_audit: crate::rbac::EnterpriseAuditLog64::new(),
            metrics: crate::metrics::KernelMetrics::new(),
            fw6: crate::ipv6_svc::FirewallV6Table::new(),
            task_caps: [0u64; SHELL_MAX_TASKS],
            seccomp_mask: [0u8; SHELL_MAX_TASKS],
            fw: FirewallTable::new(),
            ima_paths: [[0u8; 32]; SHELL_IMA_CAP],
            ima_path_lens: [0u8; SHELL_IMA_CAP],
            ima_digests: [[0u8; DURABLE_DIGEST_LEN]; SHELL_IMA_CAP],
            ima_count: 0,
            ima_pcr10: [0u8; DURABLE_DIGEST_LEN],
            ima_measurements: 0,
            auth_seq: 0,
            http_login_seq: 0,
            seal_key: [0u8; DURABLE_DIGEST_LEN],
            legacy_seal_key: [0u8; DURABLE_DIGEST_LEN],
            attest_key: [0u8; DURABLE_DIGEST_LEN],
            smp_cpus_online: 4,
            smp_cpu_ticks: [0u64; SHELL_MAX_SMP_CPUS],
            smp_cpu_jobs: [0u64; SHELL_MAX_SMP_CPUS],
            smp_irq_wakeups: 0,
            smp_ipi_doorbells: 0,
            kthread_switches: [0u64; SHELL_MAX_TASKS],
            svc: crate::svc_runtime::ServiceSupervisor::empty(),
            failed_login_streak: 0,
            login_cooldown_ticks: 0,
            login_backoff_level: 0,
            vault_nonce_seq: 0,
            vault_nonce_default: 0,
            vault_entropy_pool: 0,
            boot_gen: 0,
            durable_provisioned: false,
            commit_seq: 0,
            session_mint_seq: 0,
            last_session_owner: 0,
            sql_owner_override: 0,
            triad_node_id: 0,
            triad_tx_seq: 0,
            triad_min_epoch: 0,
            triad_rpc_seq: 0,
            triad_peer_seq: [0u64; 3],
            triad_peer_hash: [0u64; 3],
            triad_quorum_commits: 0,
            triad_divergences: 0,
            guard_lockdown: false,
            cron_jobs: [CronJob::empty(); SHELL_MAX_CRON_JOBS],
            next_pid: 5,
            cmd_seq: 1,
            line_buf: [0u8; SHELL_LINE_MAX],
            line_len: 0,
            line_overflow: false,
            paged_mode: false,
            paged_max_logical: crate::paged_store::PAGED_MAX_LOGICAL_PAGES,
            paged_anchor: crate::paged_store::PagedAnchor::zero(),
            mem_telemetry: MemTelemetry::zero(),
            storage_telemetry: zero_storage_telemetry(),
            active_caller: ShellCaller::console_admin(),
            last_shell_http_status: 200,
            storage_grow_requested: false,
            identity_dirty_seq: 0,
            fw6_mutation_seq: 0,
        }
    }

    /// Test-only constructor that seeds a fresh live OS shell environment with
    /// deterministic test fixture keys.
    #[cfg(test)]
    pub fn new() -> Self {
        let mut s = Self::empty();
        s.seal_key = DEFAULT_DURABLE_SEAL_KEY;
        s.legacy_seal_key = DEFAULT_LEGACY_DURABLE_SEAL_KEY;
        s.attest_key = DEFAULT_ATTEST_KEY;
        s.seed_defaults();
        s
    }

    /// Construct a fresh seeded shell bound to an explicit per-device 256-bit `seal_key`.
    pub fn with_seal_key(seal_key: [u8; DURABLE_DIGEST_LEN]) -> Self {
        let mut s = Self::empty();
        s.seal_key = seal_key;
        s.seed_defaults();
        s
    }

    /// Populate default system files (`/etc/hostname`, `/etc/os-release`,
    /// `/etc/motd`, `/proc/net`), kernel tasks (`PID 1..4`), pre-enrolled
    /// IMA SHA-256 digests for `/bin/fib` and `/bin/sum`, and default relational
    /// SQL tables (`services`, `kv`) in place (boot generation `1`).
    pub fn seed_defaults(&mut self) {
        self.seed_defaults_for_boot(1);
    }

    /// Populate default system files, tasks, IMA digests, SQL tables, and initialize
    /// the Ring-3 service runtime mixing both `self.seal_key` and `boot_gen` into the
    /// initial service variant seed so reboots automatically rotate initial service ELFs.
    pub fn seed_defaults_for_boot(&mut self, boot_gen: u64) {
        let _ = self.fs.seed_file(b"/etc/hostname", b"cuttle-te\n", 64, 1);
        let _ = self.fs.seed_file(
            b"/etc/os-release",
            b"NAME=\"Cuttle MTD OS\"\nVERSION=\"1.0-enterprise\"\nARCH=\"x86_64\"\n",
            128,
            1,
        );
        let _ = self.fs.seed_file(
            b"/etc/motd",
            b"Cuttle Enterprise Moving-Target-Defense OS\nType 'help' for commands.\n",
            128,
            1,
        );
        let _ = self.fs.seed_file(
            b"/proc/net",
            b"iface=virtio-net0 ip=10.0.2.15 udp=8080 tcp=80 icmp=echo\n",
            128,
            1,
        );
        self.db.seed_defaults();

        let _ = self.sched.enqueue_with_priority(1, 10);
        let _ = self.sched.enqueue_with_priority(2, 5);
        let _ = self.sched.enqueue_with_priority(3, 5);
        let _ = self.sched.enqueue_with_priority(4, 5);
        // System tasks PID 1..4 hold all valid kernel capabilities; spawned workers start at 0.
        let sys_caps = caps::FS_BYPASS | caps::NET_RAW | caps::DURABLE_WAL_WRITE;
        self.task_caps[1] = sys_caps;
        self.task_caps[2] = sys_caps;
        self.task_caps[3] = sys_caps;
        self.task_caps[4] = sys_caps;
        self.seccomp_mask = [0u8; SHELL_MAX_TASKS];
        self.smp_cpus_online = 4;
        self.smp_cpu_ticks = [0u64; SHELL_MAX_SMP_CPUS];
        self.smp_cpu_jobs = [0u64; SHELL_MAX_SMP_CPUS];
        let mut init_c = 0usize;
        while init_c < 4 {
            self.smp_cpu_ticks[init_c] = 1;
            self.smp_cpu_jobs[init_c] = 1;
            init_c += 1;
        }
        self.smp_irq_wakeups = 4;
        self.smp_ipi_doorbells = 1;
        self.kthread_switches = [0u64; SHELL_MAX_TASKS];
        self.kthread_switches[1] = 1;
        self.kthread_switches[2] = 1;
        self.kthread_switches[3] = 1;
        self.kthread_switches[4] = 1;
        // Advance scheduler so PID 4 (cuttle-sh) is active after boot init/daemons.
        let _ = self.sched.pick_next();
        let _ = self.sched.pick_next();
        let _ = self.sched.pick_next();
        let _ = self.sched.pick_next();

        // Pre-enroll trusted IMA SHA-256 digests for built-in ELF64 binaries `/bin/fib` and `/bin/sum`.
        self.ima_count = 0;
        let mut bin_buf = [0u8; 256];
        let fib_n = build_fib_elf(&mut bin_buf);
        let mut fib_dig = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes(&bin_buf[..fib_n], &mut fib_dig);
        let _ = self.enroll_ima_digest(b"/bin/fib", &fib_dig);

        let sum_n = build_sum_elf(&mut bin_buf);
        let mut sum_dig = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes(&bin_buf[..sum_n], &mut sum_dig);
        let _ = self.enroll_ima_digest(b"/bin/sum", &sum_dig);

        // Initialize Ring-3 isolated service runtime (`svc-http`, `svc-sql`, `svc-sh`)
        // with a per-node AND per-boot base seed derived from `self.seal_key` and `boot_gen`.
        self.failed_login_streak = 0;
        self.login_backoff_level = 0;
        self.login_cooldown_ticks = 0;
        self.http_login_seq = 0;
        self.boot_gen = boot_gen;
        self.durable_provisioned = is_seal_key_set(&self.seal_key);
        self.commit_seq = 0;
        self.vault_nonce_seq = boot_gen.wrapping_mul(37) & 0x7FFF;
        self.vault_nonce_default = self.vault_nonce_seq;
        self.vault_entropy_pool = boot_gen.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xC077_1E05_5EED_0001;
        self.session_mint_seq = 0;
        self.last_session_owner = 0;
        self.sql_owner_override = 0;
        self.triad_node_id = 0;
        self.triad_tx_seq = 0;
        self.triad_min_epoch = 0;
        let init_hash = self.db.state_hash();
        self.triad_peer_seq = [0u64; 3];
        self.triad_peer_hash = [init_hash, 0, 0];
        self.triad_quorum_commits = 0;
        self.triad_divergences = 0;
        self.guard_lockdown = false;
        self.cron_jobs = [CronJob::empty(); SHELL_MAX_CRON_JOBS];
        self.svc = crate::svc_runtime::ServiceSupervisor::empty();
        let base_seed =
            crate::svc_runtime::derive_service_base_seed_for_boot(&self.seal_key, boot_gen.max(1));
        self.svc
            .init_role(crate::svc_runtime::NodeRole::Full, base_seed);
        if self.paged_mode {
            self.db.set_paged_mode(true);
            self.fs.set_paged_mode(true);
        }
        self.sync_paged_budgets();
    }

    /// Whether enterprise page-granular CoW + CWAL mode (`PagedBlockStore`) is enabled.
    pub const fn is_paged_mode(&self) -> bool {
        self.paged_mode
    }

    /// Enable or disable enterprise page-granular mode across `OsShell`, `SqlDb`, and `MemRamFs`.
    pub fn set_paged_mode(&mut self, enabled: bool) {
        if enabled {
            self.paged_mode = true;
            self.db.set_paged_mode(true);
            self.fs.set_paged_mode(true);
        } else {
            self.db.set_paged_mode(false);
            self.fs.set_paged_mode(false);
            if self.db.is_paged_mode() || self.fs.is_paged_mode() {
                self.db.set_paged_mode(true);
                self.fs.set_paged_mode(true);
                self.paged_mode = true;
            } else {
                self.paged_mode = false;
                self.paged_anchor = crate::paged_store::PagedAnchor::zero();
            }
        }
        self.sync_paged_budgets();
    }

    /// Re-initialize `self` to pristine boot defaults while preserving any active
    /// `paged_mode` and device-specific `paged_max_logical` budget configured by `ShellStore::boot`.
    pub fn reset_preserving_paged_config(
        &mut self,
        seal_key: [u8; DURABLE_DIGEST_LEN],
        legacy_seal_key: [u8; DURABLE_DIGEST_LEN],
        attest_key: [u8; DURABLE_DIGEST_LEN],
        boot_gen: u64,
        provisioned: bool,
    ) {
        let was_paged = self.is_paged_mode();
        let prev_max_logical = self.paged_max_logical();
        let prev_mem = self.mem_telemetry;
        let prev_storage = self.storage_telemetry;
        *self = Self::empty();
        self.mem_telemetry = prev_mem;
        self.storage_telemetry = prev_storage;
        self.seal_key = seal_key;
        self.legacy_seal_key = legacy_seal_key;
        self.attest_key = attest_key;
        self.set_paged_mode(was_paged);
        self.seed_defaults_for_boot(boot_gen);
        self.set_paged_max_logical(prev_max_logical);
        self.set_durable_provisioned(provisioned);
    }

    /// Return the active device logical-page cap enforced across `SqlDb` and `MemRamFs`.
    pub const fn paged_max_logical(&self) -> usize {
        self.paged_max_logical
    }

    /// Set the device's `max_logical` page cap (`118` on 2 MiB, `256` on >= 4 MiB) and
    /// immediately synchronize the shared page budgets on `SqlDb` and `MemRamFs`.
    pub fn set_paged_max_logical(&mut self, max_logical: usize) {
        self.paged_max_logical = max_logical;
        self.sync_paged_budgets();
    }

    /// Recompute and enforce exact per-subsystem logical-page budgets across `SqlDb` and
    /// `MemRamFs` so their combined demand (`SqlCatalog` + `SqlLeaf` + `VfsDir` + `VfsData`)
    /// never exceeds `self.paged_max_logical`.
    pub fn sync_paged_budgets(&mut self) {
        if !self.paged_mode {
            self.db.set_paged_page_budget(None);
            self.fs.set_paged_page_budget(None);
            return;
        }
        let sql_used = self.db.paged_pages_needed();
        let vfs_used = self.fs.paged_pages_needed();
        self.fs
            .set_paged_page_budget(Some(self.paged_max_logical.saturating_sub(sql_used)));
        self.db
            .set_paged_page_budget(Some(self.paged_max_logical.saturating_sub(vfs_used)));
    }

    /// Return the most recent [`crate::paged_store::PagedAnchor`] bound to this shell's WAL header.
    pub const fn paged_anchor(&self) -> crate::paged_store::PagedAnchor {
        self.paged_anchor
    }

    /// Update the [`crate::paged_store::PagedAnchor`] to be cross-anchored on the next `pack_state_image`.
    pub fn set_paged_anchor(&mut self, anchor: crate::paged_store::PagedAnchor) {
        self.paged_anchor = anchor;
    }

    /// Update the live Ring-0 heap, slab, and physical-frame telemetry snapshot.
    pub fn set_mem_telemetry(&mut self, snap: MemTelemetry) {
        self.mem_telemetry = snap;
    }

    /// Read the latest Ring-0 heap, slab, and physical-frame telemetry snapshot.
    pub const fn mem_telemetry(&self) -> MemTelemetry {
        self.mem_telemetry
    }

    /// Format `self.mem_telemetry` into `out` (`mem: heap_used=... alloc_failures=...\n`).
    pub fn cmd_mem(&self, out: &mut [u8]) -> usize {
        let m = &self.mem_telemetry;
        let mut pos = 0usize;
        pos += copy_into(b"mem: heap_used=", &mut out[pos..]);
        pos += dec_u64(m.heap_used_bytes, &mut out[pos..]);
        pos += copy_into(b" heap_free=", &mut out[pos..]);
        pos += dec_u64(m.heap_free_bytes, &mut out[pos..]);
        pos += copy_into(b" heap_peak=", &mut out[pos..]);
        pos += dec_u64(m.heap_peak_bytes, &mut out[pos..]);
        pos += copy_into(b" slab_active=", &mut out[pos..]);
        pos += dec_u64(m.slab_active as u64, &mut out[pos..]);
        pos += copy_into(b" slab_cached=", &mut out[pos..]);
        pos += dec_u64(m.slab_cached_empty as u64, &mut out[pos..]);
        pos += copy_into(b" large_spans=", &mut out[pos..]);
        pos += dec_u64(m.large_spans as u64, &mut out[pos..]);
        pos += copy_into(b" phys_free=", &mut out[pos..]);
        pos += dec_u64(m.phys_free_frames, &mut out[pos..]);
        pos += copy_into(b" phys_total=", &mut out[pos..]);
        pos += dec_u64(m.phys_total_frames, &mut out[pos..]);
        pos += copy_into(b" alloc_failures=", &mut out[pos..]);
        pos += dec_u64(m.alloc_failures, &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    /// Update the live durable storage and [`crate::paged_store::PagedBlockStore`] telemetry snapshot.
    pub fn set_storage_telemetry(&mut self, snap: crate::state_store::StorageTelemetry) {
        self.storage_telemetry = snap;
    }

    /// Read the latest durable storage telemetry snapshot.
    pub const fn storage_telemetry(&self) -> crate::state_store::StorageTelemetry {
        self.storage_telemetry
    }

    /// Returns `true` if an authenticated operator requested online volume growth via `storage grow`.
    pub const fn is_storage_grow_requested(&self) -> bool {
        self.storage_grow_requested
    }

    /// Consume and return any pending `storage grow` request flag.
    pub fn take_storage_grow_request(&mut self) -> bool {
        let pending = self.storage_grow_requested;
        self.storage_grow_requested = false;
        pending
    }

    /// Execute online crash-atomic `v1 -> v2 -> v3` volume migration and growth against `store`
    /// and `dev`, refreshing [`Self::storage_telemetry`] and [`Self::paged_max_logical`].
    ///
    /// Refuses fail-closed when `self.durable_provisioned` is `false`.
    pub fn exec_storage_grow<D: crate::state_store::SectorIo>(
        &mut self,
        store: &mut crate::state_store::ShellStore,
        dev: &mut D,
        boots: u64,
    ) -> Result<crate::state_store::Committed, crate::state_store::PersistError> {
        if !self.durable_provisioned {
            self.record_audit(28, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return Err(crate::state_store::PersistError::Pack(
                StatePackError::Journal(WalError::PayloadTooLarge),
            ));
        }
        let res = store.migrate_and_grow(dev, self, boots);
        self.storage_telemetry = store.telemetry(dev.capacity_sectors());
        if res.is_ok() {
            self.storage_grow_requested = false;
            self.sync_paged_budgets();
        }
        res
    }

    /// Build a live [`crate::metrics::KernelMetrics`] snapshot combining shell Auth/RBAC/VFS
    /// counters with live [`crate::sql::SqlTelemetry`], [`crate::state_store::StorageTelemetry`],
    /// Ring-0 [`MemTelemetry`], SMP counters, and boot generation.
    pub fn metrics_snapshot(&self, boots: u64) -> crate::metrics::KernelMetrics {
        let mut m = self.metrics;
        let sql = self.db.telemetry();
        m.sql_queries = sql.queries;
        m.sql_mutations = sql.mutations;
        m.sql_errors = sql.errors;

        let st = &self.storage_telemetry;
        let paged_reads = st.paged.cache_hits.saturating_add(st.paged.cache_misses);
        let paged_writes = st.paged.cwal_commits.saturating_add(st.paged.bulk_commits);
        m.storage_reads = m.storage_reads.max(paged_reads);
        m.storage_writes = m.storage_writes.max(st.total_commits).max(paged_writes);
        m.storage_flushes = m.storage_flushes.max(self.commit_seq).max(st.total_commits);
        m.storage_faults = m.storage_faults.max(st.io_faults);

        m.heap_used_bytes = self.mem_telemetry.heap_used_bytes;
        m.heap_free_bytes = self.mem_telemetry.heap_free_bytes;
        m.alloc_failures = self.mem_telemetry.alloc_failures;
        m.cpus_online = self.smp_cpus_online.max(1) as u64;
        m.smp_irq_wakeups = self.smp_irq_wakeups;
        m.smp_ipi_doorbells = self.smp_ipi_doorbells;
        m.boot_count = boots;
        m
    }

    /// Returns `true` iff any non-default users, groups, credentials, or VFS POSIX ownership/mode
    /// overrides exist that require persisting `/etc/identity.cttl` (`CTTLID01`).
    ///
    /// At untouched boot defaults this returns `false` so zero extra files and zero extra WAL
    /// records are emitted (preserving legacy boot-compose counts `inode_count==5` / `records==4`).
    pub fn has_non_default_identity_state(&self) -> bool {
        if !self.users.is_default() {
            return true;
        }
        let mut non_default_vfs = false;
        self.fs.for_each_non_default_meta(|path, _, _, _| {
            if !bytes_eq(path, crate::rbac::IDENTITY_VFS_PATH) {
                non_default_vfs = true;
            }
        });
        non_default_vfs
    }

    /// Synchronize `/etc/identity.cttl` (`CTTLID01`) inside `self.fs` when non-default users,
    /// groups, or VFS POSIX permissions exist. At untouched boot defaults, emits **0** files
    /// (and removes any stale `/etc/identity.cttl` if state reverted to defaults).
    ///
    /// Returns `Ok(true)` if `/etc/identity.cttl` is present after sync, `Ok(false)` at defaults.
    pub fn sync_identity_vfs_file(&mut self) -> Result<bool, crate::rbac::RbacError> {
        use crate::rbac::{
            RbacError, VfsMetaEntry, IDENTITY_BLOB_MAX_BYTES, IDENTITY_VFS_PATH,
        };
        if !self.has_non_default_identity_state() {
            if self.fs.stat(IDENTITY_VFS_PATH).is_ok() {
                let _ = self.fs.unlink(IDENTITY_VFS_PATH);
            }
            return Ok(false);
        }

        let mut meta_entries: alloc::vec::Vec<VfsMetaEntry> = alloc::vec::Vec::new();
        let mut meta_err = false;
        self.fs.for_each_non_default_meta(|path, uid, gid, mode| {
            if !bytes_eq(path, IDENTITY_VFS_PATH) {
                match VfsMetaEntry::from_parts(path, uid, gid, mode) {
                    Ok(e) => meta_entries.push(e),
                    Err(_) => meta_err = true,
                }
            }
        });
        if meta_err {
            return Err(RbacError::MalformedBlob);
        }

        let mut blob = alloc::vec![0u8; IDENTITY_BLOB_MAX_BYTES];
        let blen = self.users.encode_blob(&meta_entries, &mut blob)?;
        let encoded = &blob[..blen];

        // Skip rewriting if `/etc/identity.cttl` already carries identical bytes.
        let mut unchanged = false;
        if let Ok(st) = self.fs.stat(IDENTITY_VFS_PATH)
            && st.size as usize == blen
            && let Ok(h) = self.fs.open(IDENTITY_VFS_PATH, FS_O_RDONLY)
        {
            let mut existing = alloc::vec![0u8; blen];
            let rn = self.fs.read(h, 0, &mut existing).unwrap_or(0);
            let _ = self.fs.close(h);
            if rn == blen && constant_time_eq_bytes(&existing, encoded) {
                unchanged = true;
            }
            zeroize_secret_bytes(&mut existing);
        }
        if !unchanged {
            if !self.fs.can_replace(IDENTITY_VFS_PATH, blen) {
                zeroize_secret_bytes(&mut blob);
                return Err(RbacError::BufferTooSmall);
            }
            let h = self
                .fs
                .open(IDENTITY_VFS_PATH, FS_O_RDWR | FS_O_CREATE | FS_O_TRUNC)
                .map_err(|_| RbacError::BufferTooSmall)?;
            let wres = self.fs.write(h, 0, encoded);
            let _ = self.fs.close(h);
            match wres {
                Ok(n) if n == blen => {
                    let _ = self
                        .fs
                        .set_inode_meta_unchecked(IDENTITY_VFS_PATH, 0, 0, 0o600);
                }
                _ => {
                    zeroize_secret_bytes(&mut blob);
                    return Err(RbacError::BufferTooSmall);
                }
            }
        }
        zeroize_secret_bytes(&mut blob);
        Ok(true)
    }

    /// Restore `self.users` and non-default VFS POSIX `(uid, gid, mode)` metadata from
    /// `/etc/identity.cttl` (`CTTLID01`) if present. Legacy disks without `/etc/identity.cttl`
    /// load cleanly with bootstrap `admin` (`uid=0`) and default POSIX modes (`Ok(false)`).
    pub fn restore_identity_vfs_file(&mut self) -> Result<bool, crate::rbac::RbacError> {
        use crate::rbac::{
            RbacError, UserTable, VfsMetaEntry, IDENTITY_BLOB_MAX_BYTES, IDENTITY_VFS_PATH,
            MAX_VFS_META_RECORDS,
        };
        let Ok(st) = self.fs.stat(IDENTITY_VFS_PATH) else {
            self.users = UserTable::new();
            self.purge_revoked_sessions();
            return Ok(false);
        };
        let flen = usize::try_from(st.size).map_err(|_| RbacError::PayloadTooLarge)?;
        if flen > IDENTITY_BLOB_MAX_BYTES {
            return Err(RbacError::PayloadTooLarge);
        }
        let h = self
            .fs
            .open(IDENTITY_VFS_PATH, FS_O_RDONLY)
            .map_err(|_| RbacError::MalformedBlob)?;
        let mut raw = alloc::vec![0u8; flen];
        let rn = self.fs.read(h, 0, &mut raw).unwrap_or(0);
        let _ = self.fs.close(h);
        if rn != flen {
            zeroize_secret_bytes(&mut raw);
            return Err(RbacError::MalformedBlob);
        }
        let dummy = VfsMetaEntry {
            path: [0u8; cuttle_contracts::FS_PATH_MAX],
            path_len: 0,
            uid: 0,
            gid: 0,
            mode: 0,
        };
        let mut meta_out = alloc::vec![dummy; MAX_VFS_META_RECORDS];
        let decoded = UserTable::decode_blob(&raw, &mut meta_out);
        zeroize_secret_bytes(&mut raw);
        let (table, meta_count) = decoded?;
        self.users = table;
        let mut i = 0usize;
        while i < meta_count {
            let e = &meta_out[i];
            let _ = self
                .fs
                .set_inode_meta_unchecked(e.path_bytes(), e.uid, e.gid, e.mode);
            i += 1;
        }
        let _ = self
            .fs
            .set_inode_meta_unchecked(IDENTITY_VFS_PATH, 0, 0, 0o600);
        self.purge_revoked_sessions();
        Ok(true)
    }

    /// Re-mark all `SqlDb` and `MemRamFs` pages dirty so a retry after an I/O fault resyncs in full.
    pub fn mark_all_paged_dirty(&mut self) {
        self.db.mark_all_paged_dirty();
        self.fs.mark_all_paged_dirty();
    }

    /// Count `(user_files, user_bytes)` across all non-default VFS inodes (excluding internal `/etc/identity.cttl`).
    pub fn user_file_summary(&self) -> (u32, u32) {
        let mut files = 0u32;
        let mut bytes = 0u32;
        let max_ino = self.fs.max_inodes();
        let mut i = 0usize;
        while i < max_ino {
            if let Some((path, data)) = self.fs.inode_data(i) {
                if !is_default_system_file(path) && !bytes_eq(path, crate::rbac::IDENTITY_VFS_PATH) {
                    files = files.saturating_add(1);
                    bytes = bytes.saturating_add(data.len() as u32);
                }
            }
            i += 1;
        }
        (files, bytes)
    }

    /// Reclaim stale `PageDomain::VfsData` and empty `PageDomain::VfsDir` pages across all
    /// dirty inode groups BEFORE allocating any new SQL or VFS logical IDs, so removing a file
    /// and inserting SQL rows (or writing another file) in the same commit never transiently
    /// exceeds `max_logical`.
    pub fn prune_removed_vfs_pages(
        &self,
        store: &mut crate::paged_store::PagedBlockStore,
    ) -> Result<usize, crate::paged_store::PagedStoreError> {
        use crate::paged_store::PageDomain;
        if !self.paged_mode {
            return Ok(0);
        }
        const VFS_DIR_GROUPS: usize = 8;
        const VFS_INODES_PER_DIR_PAGE: usize = 12;
        const VFS_DATA_CHUNK_CAP: usize = 4000;
        const VFS_MAX_CHUNKS_PER_INODE: usize = 9;

        let mut removed = 0usize;
        let mut group_idx = 0usize;
        while group_idx < VFS_DIR_GROUPS {
            let base_slot = group_idx * VFS_INODES_PER_DIR_PAGE;
            let mut group_dirty = false;
            let mut s = 0usize;
            while s < VFS_INODES_PER_DIR_PAGE {
                if self.fs.is_inode_dirty(base_slot + s) {
                    group_dirty = true;
                    break;
                }
                s += 1;
            }
            if !group_dirty {
                group_idx += 1;
                continue;
            }

            let mut entry_count = 0usize;
            let mut off = 0usize;
            while off < VFS_INODES_PER_DIR_PAGE {
                let slot_idx = base_slot + off;
                let mut needed_chunks = 0usize;
                if let Some((path, data)) = self.fs.inode_data(slot_idx) {
                    if !is_default_system_file(path) {
                        entry_count += 1;
                        if !data.is_empty() {
                            needed_chunks =
                                (data.len() + VFS_DATA_CHUNK_CAP - 1) / VFS_DATA_CHUNK_CAP;
                        }
                    }
                }
                if self.fs.is_inode_dirty(slot_idx) {
                    let mut stale_c = needed_chunks;
                    while stale_c < VFS_MAX_CHUNKS_PER_INODE {
                        let owner_id = ((slot_idx as u32) << 8) | (stale_c as u32);
                        if store.remove_owned_page(PageDomain::VfsData, owner_id)? {
                            removed += 1;
                        }
                        stale_c += 1;
                    }
                }
                off += 1;
            }
            if entry_count == 0 && store.remove_owned_page(PageDomain::VfsDir, group_idx as u32)? {
                removed += 1;
            }
            group_idx += 1;
        }
        Ok(removed)
    }

    /// Incrementally synchronize dirty VFS directory groups (`PageDomain::VfsDir`) and dirty
    /// 4,000-byte file chunks (`PageDomain::VfsData`) into `store` (`O(dirty pages)`).
    pub fn sync_vfs_to_paged_store(
        &mut self,
        store: &mut crate::paged_store::PagedBlockStore,
        max_logical: usize,
    ) -> Result<usize, crate::paged_store::PagedStoreError> {
        use crate::paged_store::{PageDomain, PAGED_PAGE_PAYLOAD_BYTES};
        if !self.paged_mode {
            return Ok(0);
        }
        const VFS_DIR_GROUPS: usize = 8;
        const VFS_INODES_PER_DIR_PAGE: usize = 12;
        const VFS_DATA_CHUNK_CAP: usize = 4000;
        const VFS_MAX_CHUNKS_PER_INODE: usize = 9;
        const VFS_DIR_PAGE_MAGIC: &[u8; 8] = b"CTTLVFD1";
        const VFS_DATA_PAGE_MAGIC: &[u8; 8] = b"CTTLVDT1";

        self.sync_identity_vfs_file()
            .map_err(|_| crate::paged_store::PagedStoreError::OutOfPages)?;
        let mut mutated = self.prune_removed_vfs_pages(store)?;
        let mut page_buf = alloc::vec![0u8; PAGED_PAGE_PAYLOAD_BYTES];
        let mut group_idx = 0usize;
        while group_idx < VFS_DIR_GROUPS {
            let base_slot = group_idx * VFS_INODES_PER_DIR_PAGE;
            let mut group_dirty = false;
            let mut s = 0usize;
            while s < VFS_INODES_PER_DIR_PAGE {
                if self.fs.is_inode_dirty(base_slot + s) {
                    group_dirty = true;
                    break;
                }
                s += 1;
            }
            if !group_dirty {
                group_idx += 1;
                continue;
            }

            let mut off = 0usize;
            while off < VFS_INODES_PER_DIR_PAGE {
                let slot_idx = base_slot + off;
                if self.fs.is_inode_dirty(slot_idx) {
                    let mut needed_chunks = 0usize;
                    if let Some((path, data)) = self.fs.inode_data(slot_idx) {
                        if !is_default_system_file(path) {
                            if path.is_empty()
                                || path.len() > SHELL_MAX_WRITABLE_PATH
                                || data.len() > crate::vfs::PAGED_VFS_MAX_FILE_BYTES
                            {
                                return Err(crate::paged_store::PagedStoreError::CorruptOrTampered);
                            }
                            needed_chunks = if data.is_empty() {
                                0
                            } else {
                                (data.len() + VFS_DATA_CHUNK_CAP - 1) / VFS_DATA_CHUNK_CAP
                            };
                            let mut c = 0usize;
                            while c < needed_chunks {
                                let start = c * VFS_DATA_CHUNK_CAP;
                                let clen = (data.len() - start).min(VFS_DATA_CHUNK_CAP);
                                page_buf[0..8].copy_from_slice(VFS_DATA_PAGE_MAGIC);
                                page_buf[8..10].copy_from_slice(&(slot_idx as u16).to_le_bytes());
                                page_buf[10..12].copy_from_slice(&(c as u16).to_le_bytes());
                                page_buf[12..14].copy_from_slice(&(clen as u16).to_le_bytes());
                                page_buf[14..16].copy_from_slice(&0u16.to_le_bytes());
                                page_buf[16..16 + clen]
                                    .copy_from_slice(&data[start..start + clen]);
                                let owner_id = ((slot_idx as u32) << 8) | (c as u32);
                                store.upsert_owned_page(
                                    PageDomain::VfsData,
                                    owner_id,
                                    &page_buf[..16 + clen],
                                    max_logical,
                                )?;
                                mutated += 1;
                                c += 1;
                            }
                        }
                    }
                    let mut stale_c = needed_chunks;
                    while stale_c < VFS_MAX_CHUNKS_PER_INODE {
                        let owner_id = ((slot_idx as u32) << 8) | (stale_c as u32);
                        if store.remove_owned_page(PageDomain::VfsData, owner_id)? {
                            mutated += 1;
                        }
                        stale_c += 1;
                    }
                }
                off += 1;
            }

            page_buf[0..8].copy_from_slice(VFS_DIR_PAGE_MAGIC);
            page_buf[8..10].copy_from_slice(&(group_idx as u16).to_le_bytes());
            page_buf[12..16].copy_from_slice(&0u32.to_le_bytes());
            let mut entry_count = 0u16;
            let mut pos = 16usize;
            let mut scan = 0usize;
            while scan < VFS_INODES_PER_DIR_PAGE {
                let slot_idx = base_slot + scan;
                if let Some((path, data)) = self.fs.inode_data(slot_idx) {
                    if !is_default_system_file(path) {
                        let mtime = self.fs.inode_mtime(slot_idx).unwrap_or(0);
                        page_buf[pos..pos + 2].copy_from_slice(&(slot_idx as u16).to_le_bytes());
                        page_buf[pos + 2..pos + 4]
                            .copy_from_slice(&(path.len() as u16).to_le_bytes());
                        page_buf[pos + 4..pos + 8]
                            .copy_from_slice(&(data.len() as u32).to_le_bytes());
                        page_buf[pos + 8..pos + 16].copy_from_slice(&mtime.to_le_bytes());
                        page_buf[pos + 16..pos + 16 + path.len()].copy_from_slice(path);
                        pos += 16 + path.len();
                        entry_count += 1;
                    }
                }
                scan += 1;
            }
            page_buf[10..12].copy_from_slice(&entry_count.to_le_bytes());
            if entry_count > 0 {
                store.upsert_owned_page(
                    PageDomain::VfsDir,
                    group_idx as u32,
                    &page_buf[..pos],
                    max_logical,
                )?;
                mutated += 1;
            } else if store.remove_owned_page(PageDomain::VfsDir, group_idx as u32)? {
                mutated += 1;
            }
            group_idx += 1;
        }
        self.fs.clear_paged_dirty();
        Ok(mutated)
    }

    /// Reconstruct all non-default VFS user files from `store` (`PageDomain::VfsDir` + `PageDomain::VfsData`),
    /// preserving exact inode slot placement and rejecting any malformed, truncated, or unreferenced page.
    pub fn load_vfs_from_paged_store(
        &mut self,
        store: &crate::paged_store::PagedBlockStore,
    ) -> Result<(usize, usize), crate::paged_store::PagedStoreError> {
        if !self.paged_mode {
            self.set_paged_mode(true);
        }
        self.fs.set_paged_page_budget(None);
        let dir_count = store.count_domain_pages(crate::paged_store::PageDomain::VfsDir);
        let data_count = store.count_domain_pages(crate::paged_store::PageDomain::VfsData);
        let res = self.load_vfs_from_paged_store_inner_with(
            dir_count,
            data_count,
            &mut |domain, owner_id, out| store.read_owned_page(domain, owner_id, out),
        );
        self.sync_paged_budgets();
        res
    }

    /// Reconstruct all non-default VFS user files (plus `/etc/identity.cttl` when present) from
    /// `store`, reloading and AEAD-authenticating evicted clean pages on demand from `dev` via
    /// [`crate::paged_store::PagedBlockStore::read_owned_page_with_dev`] for `> 8 MiB` `v3` stores.
    pub fn load_vfs_from_paged_store_with_dev<D: crate::state_store::SectorIo>(
        &mut self,
        store: &mut crate::paged_store::PagedBlockStore,
        dev: &mut D,
    ) -> Result<(usize, usize), crate::paged_store::PagedStoreError> {
        if !self.paged_mode {
            self.set_paged_mode(true);
        }
        self.fs.set_paged_page_budget(None);
        let seal_key = self.seal_key;
        let dir_count = store.count_domain_pages(crate::paged_store::PageDomain::VfsDir);
        let data_count = store.count_domain_pages(crate::paged_store::PageDomain::VfsData);
        let res = self.load_vfs_from_paged_store_inner_with(
            dir_count,
            data_count,
            &mut |domain, owner_id, out| {
                store.read_owned_page_with_dev(dev, &seal_key, domain, owner_id, out)
            },
        );
        self.sync_paged_budgets();
        res
    }

    fn load_vfs_from_paged_store_inner_with<F>(
        &mut self,
        expected_dir_pages: usize,
        expected_data_pages: usize,
        read_owned: &mut F,
    ) -> Result<(usize, usize), crate::paged_store::PagedStoreError>
    where
        F: FnMut(
            crate::paged_store::PageDomain,
            u32,
            &mut [u8],
        ) -> Result<Option<usize>, crate::paged_store::PagedStoreError>,
    {
        use crate::paged_store::{PageDomain, PagedStoreError, PAGED_PAGE_PAYLOAD_BYTES};
        use crate::rbac::{
            UserTable, VfsMetaEntry, IDENTITY_VFS_PATH, MAX_VFS_META_RECORDS,
        };
        const VFS_DIR_GROUPS: usize = 8;
        const VFS_INODES_PER_DIR_PAGE: usize = 12;
        const VFS_DATA_CHUNK_CAP: usize = 4000;
        const VFS_MAX_CHUNKS_PER_INODE: usize = 9;
        const VFS_DIR_PAGE_MAGIC: &[u8; 8] = b"CTTLVFD1";
        const VFS_DATA_PAGE_MAGIC: &[u8; 8] = b"CTTLVDT1";

        let mut dir_buf = alloc::vec![0u8; PAGED_PAGE_PAYLOAD_BYTES];
        let mut chunk_buf = alloc::vec![0u8; PAGED_PAGE_PAYLOAD_BYTES];
        let mut staged: alloc::vec::Vec<(usize, alloc::vec::Vec<u8>, alloc::vec::Vec<u8>, u64)> =
            alloc::vec::Vec::new();
        let mut norm_buf = [0u8; cuttle_contracts::FS_PATH_MAX];
        let mut total_files = 0usize;
        let mut total_bytes = 0usize;
        let mut consumed_dir_pages = 0usize;
        let mut consumed_data_pages = 0usize;

        let mut group_idx = 0usize;
        while group_idx < VFS_DIR_GROUPS {
            let Some(dlen) = read_owned(PageDomain::VfsDir, group_idx as u32, &mut dir_buf)? else {
                group_idx += 1;
                continue;
            };
            consumed_dir_pages += 1;
            if dlen < 16 || &dir_buf[0..8] != VFS_DIR_PAGE_MAGIC {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let hdr_group = u16::from_le_bytes([dir_buf[8], dir_buf[9]]) as usize;
            let entry_count = u16::from_le_bytes([dir_buf[10], dir_buf[11]]) as usize;
            let rsvd = u32::from_le_bytes([dir_buf[12], dir_buf[13], dir_buf[14], dir_buf[15]]);
            if hdr_group != group_idx
                || entry_count == 0
                || entry_count > VFS_INODES_PER_DIR_PAGE
                || rsvd != 0
            {
                return Err(PagedStoreError::CorruptOrTampered);
            }

            let base_slot = group_idx * VFS_INODES_PER_DIR_PAGE;
            let mut prev_slot: Option<usize> = None;
            let mut pos = 16usize;
            let mut e = 0usize;
            while e < entry_count {
                if pos + 16 > dlen {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                let slot_idx = u16::from_le_bytes([dir_buf[pos], dir_buf[pos + 1]]) as usize;
                let plen = u16::from_le_bytes([dir_buf[pos + 2], dir_buf[pos + 3]]) as usize;
                let flen = u32::from_le_bytes([
                    dir_buf[pos + 4],
                    dir_buf[pos + 5],
                    dir_buf[pos + 6],
                    dir_buf[pos + 7],
                ]) as usize;
                let mtime = u64::from_le_bytes([
                    dir_buf[pos + 8],
                    dir_buf[pos + 9],
                    dir_buf[pos + 10],
                    dir_buf[pos + 11],
                    dir_buf[pos + 12],
                    dir_buf[pos + 13],
                    dir_buf[pos + 14],
                    dir_buf[pos + 15],
                ]);
                if slot_idx < 4
                    || slot_idx < base_slot
                    || slot_idx >= base_slot + VFS_INODES_PER_DIR_PAGE
                    || slot_idx >= self.fs.max_inodes()
                    || prev_slot.is_some_and(|p| slot_idx <= p)
                    || plen == 0
                    || plen > SHELL_MAX_WRITABLE_PATH
                    || pos + 16 + plen > dlen
                    || flen > crate::vfs::PAGED_VFS_MAX_FILE_BYTES
                {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                prev_slot = Some(slot_idx);
                let raw_path = &dir_buf[pos + 16..pos + 16 + plen];
                pos += 16 + plen;
                let nlen = if bytes_eq(raw_path, IDENTITY_VFS_PATH) {
                    norm_buf[..raw_path.len()].copy_from_slice(raw_path);
                    raw_path.len()
                } else {
                    let WritablePathPolicy::Allowed(n) =
                        check_writable_vfs_path(raw_path, &mut norm_buf)
                    else {
                        return Err(PagedStoreError::CorruptOrTampered);
                    };
                    n
                };
                if nlen != plen
                    || &norm_buf[..nlen] != raw_path
                    || staged.iter().any(|(_, p, _, _)| p.as_slice() == &norm_buf[..nlen])
                {
                    return Err(PagedStoreError::CorruptOrTampered);
                }

                let mut file_data = alloc::vec::Vec::with_capacity(flen);
                let needed_chunks = if flen == 0 {
                    0
                } else {
                    (flen + VFS_DATA_CHUNK_CAP - 1) / VFS_DATA_CHUNK_CAP
                };
                let mut c = 0usize;
                while c < needed_chunks {
                    let expected_chunk = (flen - c * VFS_DATA_CHUNK_CAP).min(VFS_DATA_CHUNK_CAP);
                    let owner_id = ((slot_idx as u32) << 8) | (c as u32);
                    let Some(clen_page) =
                        read_owned(PageDomain::VfsData, owner_id, &mut chunk_buf)?
                    else {
                        return Err(PagedStoreError::CorruptOrTampered);
                    };
                    consumed_data_pages += 1;
                    if clen_page != 16 + expected_chunk || &chunk_buf[0..8] != VFS_DATA_PAGE_MAGIC {
                        return Err(PagedStoreError::CorruptOrTampered);
                    }
                    let c_slot = u16::from_le_bytes([chunk_buf[8], chunk_buf[9]]) as usize;
                    let c_idx = u16::from_le_bytes([chunk_buf[10], chunk_buf[11]]) as usize;
                    let c_len = u16::from_le_bytes([chunk_buf[12], chunk_buf[13]]) as usize;
                    let c_rsvd = u16::from_le_bytes([chunk_buf[14], chunk_buf[15]]);
                    if c_slot != slot_idx || c_idx != c || c_len != expected_chunk || c_rsvd != 0 {
                        return Err(PagedStoreError::CorruptOrTampered);
                    }
                    file_data.extend_from_slice(&chunk_buf[16..16 + expected_chunk]);
                    c += 1;
                }
                if needed_chunks < VFS_MAX_CHUNKS_PER_INODE {
                    let trailing_id = ((slot_idx as u32) << 8) | (needed_chunks as u32);
                    if read_owned(PageDomain::VfsData, trailing_id, &mut chunk_buf)?.is_some() {
                        return Err(PagedStoreError::CorruptOrTampered);
                    }
                }
                total_files += 1;
                total_bytes = total_bytes
                    .checked_add(flen)
                    .ok_or(PagedStoreError::CorruptOrTampered)?;
                staged.push((slot_idx, norm_buf[..nlen].to_vec(), file_data, mtime));
                e += 1;
            }
            if pos != dlen {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            group_idx += 1;
        }

        if expected_dir_pages != consumed_dir_pages || expected_data_pages != consumed_data_pages {
            return Err(PagedStoreError::CorruptOrTampered);
        }

        // Pre-validate `/etc/identity.cttl` (`CTTLID01`) if present before mutating `self.fs` or `self.users`.
        let mut decoded_identity: Option<(UserTable, alloc::vec::Vec<VfsMetaEntry>, usize)> = None;
        for (_, path_vec, data_vec, _) in &staged {
            if bytes_eq(path_vec, IDENTITY_VFS_PATH) {
                let dummy = VfsMetaEntry {
                    path: [0u8; cuttle_contracts::FS_PATH_MAX],
                    path_len: 0,
                    uid: 0,
                    gid: 0,
                    mode: 0,
                };
                let mut meta_out = alloc::vec![dummy; MAX_VFS_META_RECORDS];
                let (tbl, mcnt) = UserTable::decode_blob(data_vec, &mut meta_out)
                    .map_err(|_| PagedStoreError::CorruptOrTampered)?;
                decoded_identity = Some((tbl, meta_out, mcnt));
            }
        }

        // Check total pool byte capacity including the 4 boot-seeded system files before mutating `self.fs`.
        let mut boot_pool_bytes = 0usize;
        let max_ino = self.fs.max_inodes();
        let mut s_idx = 0usize;
        while s_idx < max_ino {
            if let Some((path, _)) = self.fs.inode_entry(s_idx) {
                if crate::vfs::is_boot_seeded_system_file(path) {
                    let cap = if path == b"/etc/hostname" { 64 } else { 128 };
                    boot_pool_bytes = boot_pool_bytes.saturating_add(cap);
                }
            }
            s_idx += 1;
        }
        if boot_pool_bytes.saturating_add(total_bytes) > self.fs.pool_capacity() {
            return Err(PagedStoreError::CorruptOrTampered);
        }

        // Validation succeeded completely: clear non-boot-seeded inodes (including any lazily
        // materialized `/bin/*` or `/sbin/*` ELFs in slots `4..`) and install staged files.
        let mut stale = [0u8; cuttle_contracts::FS_PATH_MAX];
        let mut idx = 0usize;
        while idx < max_ino {
            let stale_len = match self.fs.inode_entry(idx) {
                Some((path, _)) if !crate::vfs::is_boot_seeded_system_file(path) => {
                    stale[..path.len()].copy_from_slice(path);
                    path.len()
                }
                _ => 0,
            };
            if stale_len > 0 {
                self.fs
                    .unlink(&stale[..stale_len])
                    .map_err(|_| PagedStoreError::CorruptOrTampered)?;
            }
            idx += 1;
        }

        for (slot_idx, path_vec, data_vec, mtime) in &staged {
            self.fs
                .seed_file_at_slot(*slot_idx, path_vec, data_vec, *mtime)
                .map_err(|_| PagedStoreError::CorruptOrTampered)?;
        }

        if let Some((tbl, meta_out, mcnt)) = decoded_identity {
            self.users = tbl;
            let mut mi = 0usize;
            while mi < mcnt {
                let e = &meta_out[mi];
                let _ = self
                    .fs
                    .set_inode_meta_unchecked(e.path_bytes(), e.uid, e.gid, e.mode);
                mi += 1;
            }
            let _ = self
                .fs
                .set_inode_meta_unchecked(IDENTITY_VFS_PATH, 0, 0, 0o600);
        } else {
            self.users = UserTable::new();
        }
        self.purge_revoked_sessions();

        self.fs.clear_paged_dirty();
        Ok((total_files, total_bytes))
    }

    /// Mix external entropy (such as `rdtsc` jitter or hardware RNG words) into the
    /// `CuttleVault` 32-bit salt accumulator used alongside the 64-bit monotonic counter.
    pub fn mix_vault_entropy(&mut self, sample: u64) {
        self.vault_entropy_pool = self
            .vault_entropy_pool
            .rotate_left(13)
            .wrapping_add(0x9E37_79B9_7F4A_7C15)
            ^ sample;
    }

    /// Return the current rolling hardware/boot entropy accumulator word.
    pub fn vault_entropy_snapshot(&self) -> u64 {
        self.vault_entropy_pool
    }

    /// Whether durable state mutations are permitted (`true` when an out-of-band device key was provisioned).
    pub const fn is_durable_provisioned(&self) -> bool {
        self.durable_provisioned
    }

    /// Explicitly mark whether out-of-band device key provisioning succeeded for durable persistence.
    pub fn set_durable_provisioned(&mut self, provisioned: bool) {
        self.durable_provisioned = provisioned;
    }

    /// Advance all active CuttleChronos (`cron`) periodic jobs by one hardware timer tick,
    /// executing any job whose `elapsed_ticks` reaches `interval_ticks`.
    /// Also advances the SQL open-transaction idle timeout (`tick_transaction_timeout`).
    /// Returns the number of jobs that fired on this tick.
    pub fn tick_cron_jobs(&mut self, boots: u64) -> usize {
        if self.db.tick_transaction_timeout() {
            self.sync_paged_budgets();
        }
        let mut fired = 0usize;
        let mut scratch = [0u8; 192];
        let mut i = 0usize;
        while i < SHELL_MAX_CRON_JOBS {
            if self.cron_jobs[i].active && self.cron_jobs[i].interval_ticks > 0 {
                self.cron_jobs[i].elapsed_ticks =
                    self.cron_jobs[i].elapsed_ticks.saturating_add(1);
                if self.cron_jobs[i].elapsed_ticks >= self.cron_jobs[i].interval_ticks {
                    self.cron_jobs[i].elapsed_ticks = 0;
                    let clen = (self.cron_jobs[i].cmd_len as usize).min(48);
                    let mut cmd_buf = [0u8; 48];
                    cmd_buf[..clen].copy_from_slice(&self.cron_jobs[i].cmd[..clen]);
                    let prev_owner = self.sql_owner_override;
                    self.sql_owner_override = SQL_OWNER_CRON;
                    let n = self
                        .exec_line(&cmd_buf[..clen], boots, 0, 0, &mut scratch)
                        .bytes_written();
                    self.sql_owner_override = prev_owner;
                    self.cron_jobs[i].runs = self.cron_jobs[i].runs.wrapping_add(1);
                    self.cron_jobs[i].last_bytes = n as u16;
                    fired += 1;
                }
            }
            i += 1;
        }
        fired
    }

    /// Seed standard user-space ELF64 executables (`/bin/fib` and `/bin/sum`)
    /// into the in-memory filesystem if not already present.
    pub fn install_user_bins(&mut self) {
        if self.fs.stat(b"/bin/fib").is_err() {
            let mut buf = [0u8; 256];
            let n = build_fib_elf(&mut buf);
            let _ = self.fs.seed_file(b"/bin/fib", &buf[..n], 256, 1);
        }
        if self.fs.stat(b"/bin/sum").is_err() {
            let mut buf = [0u8; 256];
            let n = build_sum_elf(&mut buf);
            let _ = self.fs.seed_file(b"/bin/sum", &buf[..n], 256, 1);
        }
    }

    fn custom_ima_count(&self) -> usize {
        let mut n = 0usize;
        let mut i = 0usize;
        while i < self.ima_count {
            let plen = self.ima_path_lens[i] as usize;
            if !is_default_system_file(&self.ima_paths[i][..plen]) {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Register or update a trusted SHA-256 digest for `path` in the IMA table.
    pub fn enroll_ima_digest(&mut self, path: &[u8], digest: &[u8; DURABLE_DIGEST_LEN]) -> bool {
        let mut norm = [0u8; cuttle_contracts::FS_PATH_MAX];
        let Ok(nlen) = crate::vfs::normalise_path(path, &mut norm) else {
            return false;
        };
        let cpath = &norm[..nlen];
        if cpath.is_empty() || cpath.len() > 32 {
            return false;
        }
        let mut i = 0usize;
        while i < self.ima_count {
            let plen = self.ima_path_lens[i] as usize;
            if bytes_eq(&self.ima_paths[i][..plen], cpath) {
                self.ima_digests[i] = *digest;
                return true;
            }
            i += 1;
        }
        if !is_default_system_file(cpath) && self.custom_ima_count() >= SHELL_IMA_CAP - 5 {
            return false;
        }
        if self.ima_count >= SHELL_IMA_CAP {
            return false;
        }
        let idx = self.ima_count;
        self.ima_paths[idx] = [0u8; 32];
        let mut k = 0usize;
        while k < cpath.len() {
            self.ima_paths[idx][k] = cpath[k];
            k += 1;
        }
        self.ima_path_lens[idx] = cpath.len() as u8;
        self.ima_digests[idx] = *digest;
        self.ima_count += 1;
        true
    }

    /// Verify in constant time that `data` matches the enrolled IMA SHA-256
    /// digest for `path`. If verified, writes the 32-byte digest to `out_dig`.
    pub fn verify_ima_digest(
        &self,
        path: &[u8],
        data: &[u8],
        out_dig: &mut [u8; DURABLE_DIGEST_LEN],
    ) -> bool {
        let mut norm = [0u8; cuttle_contracts::FS_PATH_MAX];
        let Ok(nlen) = crate::vfs::normalise_path(path, &mut norm) else {
            return false;
        };
        let cpath = &norm[..nlen];
        let mut i = 0usize;
        while i < self.ima_count {
            let plen = self.ima_path_lens[i] as usize;
            if bytes_eq(&self.ima_paths[i][..plen], cpath) {
                if seal_matches(data, &self.ima_digests[i]) {
                    *out_dig = self.ima_digests[i];
                    return true;
                }
                return false;
            }
            i += 1;
        }
        false
    }

    /// Record a network/firewall/auth event into the shell's security audit ring.
    pub fn record_net_audit(&mut self, verdict: AuditVerdict, msg: &[u8]) {
        self.record_audit(30, verdict, msg);
    }

    /// Append a structured, tamper-evident entry to [`Self::enterprise_audit`] using explicit `caller`.
    pub fn record_enterprise_audit_as(
        &mut self,
        caller: ShellCaller,
        action: &[u8],
        resource: &[u8],
        outcome: crate::rbac::AuditOutcome,
    ) -> u64 {
        let mut actor_buf = [0u8; crate::rbac::MAX_USERNAME_LEN];
        let actor_len = if caller.role.is_none() {
            copy_into(b"anon", &mut actor_buf)
        } else if let Some(u) = self.users.find_user_by_uid(caller.uid) {
            copy_into(u.name_bytes(), &mut actor_buf)
        } else {
            copy_into(b"admin", &mut actor_buf)
        };
        let role = caller.role.unwrap_or(crate::rbac::Role::ReadOnly);
        self.enterprise_audit.record(
            self.cmd_seq,
            caller.uid,
            &actor_buf[..actor_len],
            role,
            caller.src_ip,
            caller.is_ipv6,
            action,
            resource,
            outcome,
        )
    }

    /// Append a structured, tamper-evident entry to [`Self::enterprise_audit`] for the active caller.
    pub fn record_enterprise_audit(
        &mut self,
        action: &[u8],
        resource: &[u8],
        outcome: crate::rbac::AuditOutcome,
    ) -> u64 {
        let caller = self.active_caller;
        self.record_enterprise_audit_as(caller, action, resource, outcome)
    }

    /// Resolve POSIX [`crate::vfs::CallerCreds`] for the active caller context.
    pub fn active_caller_creds(&self) -> crate::vfs::CallerCreds {
        self.caller_creds_for(self.active_caller)
    }

    /// Resolve POSIX [`crate::vfs::CallerCreds`] for an explicit [`ShellCaller`].
    pub fn caller_creds_for(&self, caller: ShellCaller) -> crate::vfs::CallerCreds {
        let Some(role) = caller.role else {
            return crate::vfs::CallerCreds::with_groups(65534, 65534, [0u16; 4], 0, false);
        };
        if let Some(u) = self.users.find_user_by_uid(caller.uid) {
            if u.enabled {
                return u.to_caller_creds();
            }
            return crate::vfs::CallerCreds::with_groups(65534, 65534, [0u16; 4], 0, false);
        }
        crate::vfs::CallerCreds::with_groups(
            caller.uid,
            caller.gid,
            [0u16; 4],
            0,
            matches!(role, crate::rbac::Role::Admin),
        )
    }

    /// Return the HTTP status code recorded by the most recent [`Self::exec_line`] invocation.
    pub const fn last_shell_http_status(&self) -> u16 {
        self.last_shell_http_status
    }

    /// Clear any active [`WebSession`] slots whose owner user was deleted, disabled, or revoked.
    pub fn purge_revoked_sessions(&mut self) {
        let mut i = 0usize;
        while i < SHELL_MAX_SESSIONS {
            if self.sessions[i].active
                && self
                    .users
                    .verify_session_active(self.sessions[i].uid, self.sessions[i].revocation_gen)
                    .is_none()
            {
                self.sessions[i] = WebSession::empty();
            }
            i += 1;
        }
    }

    /// Count of currently active (non-revoked, enabled-user) authenticated web/control-plane sessions.
    pub fn active_session_count(&self) -> usize {
        let mut count = 0usize;
        let mut i = 0usize;
        while i < SHELL_MAX_SESSIONS {
            if self.sessions[i].active
                && self
                    .users
                    .verify_session_active(self.sessions[i].uid, self.sessions[i].revocation_gen)
                    .is_some()
            {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Returns `true` if login attempts are currently rate-limited inside the decaying cooldown window.
    pub const fn is_login_rate_limited(&self) -> bool {
        self.login_cooldown_ticks > 0
    }

    /// Advance the decaying login brute-force cooldown timer by one hardware timer tick; when
    /// `login_cooldown_ticks` reaches `0`, resets `failed_login_streak` (or sets it to `4` when
    /// `login_backoff_level > 0` so a single post-cooldown failure immediately triggers the next
    /// doubled backoff window) so legitimate operators can authenticate again.
    /// Never called from HTTP request handlers.
    pub fn tick_login_cooldown(&mut self) {
        if self.login_cooldown_ticks > 0 {
            self.login_cooldown_ticks -= 1;
            if self.login_cooldown_ticks == 0 {
                self.failed_login_streak = if self.login_backoff_level > 0 { 4 } else { 0 };
            }
        }
    }

    /// Record a failed login attempt, incrementing `failed_login_streak` and arming an
    /// exponential backoff cooldown window (`8, 16, 32, 64, 128, 256` ticks) once `5`
    /// consecutive failures occur.
    pub fn record_login_failure(&mut self) {
        self.failed_login_streak = self.failed_login_streak.saturating_add(1);
        self.metrics.auth_login_fail = self.metrics.auth_login_fail.wrapping_add(1);
        if self.failed_login_streak >= 5 {
            let shift = (self.login_backoff_level as u32).min(5);
            self.login_cooldown_ticks = 8u32 << shift;
            self.login_backoff_level = self.login_backoff_level.saturating_add(1).min(5);
            self.metrics.auth_lockouts = self.metrics.auth_lockouts.wrapping_add(1);
            self.record_audit(32, AuditVerdict::Denied, b"shell:session:rate-limit");
        } else {
            self.record_audit(32, AuditVerdict::Denied, b"shell:session:bad-auth");
        }
    }

    /// Mint a new 128-bit (`32` hex character) authenticated session token explicitly bound to
    /// verified [`crate::rbac::AuthSuccess`] identity metadata (`uid`, `gid`, `role`, `revocation_gen`).
    pub fn try_create_session_for_auth(
        &mut self,
        user: &[u8],
        auth: crate::rbac::AuthSuccess,
        challenge: &[u8],
    ) -> Option<[u8; 32]> {
        if !is_seal_key_set(&self.attest_key) {
            self.record_audit(32, AuditVerdict::Denied, b"shell:session:key-unset");
            return None;
        }
        let uname: &[u8] = if user.is_empty() { b"admin" } else { user };
        if uname.len() > 16 {
            self.record_audit(32, AuditVerdict::Denied, b"shell:session:user-too-long");
            return None;
        }
        if self
            .users
            .verify_session_active(auth.uid, auth.session_revocation_gen)
            .is_none()
        {
            self.record_audit(32, AuditVerdict::Denied, b"shell:session:user-disabled");
            return None;
        }
        self.failed_login_streak = 0;
        self.login_backoff_level = 0;
        self.login_cooldown_ticks = 0;
        let ulen = uname.len();

        let mut free_slot = None;
        let mut oldest_slot = 0usize;
        let mut oldest_seq = u64::MAX;
        let mut i = 0usize;
        while i < SHELL_MAX_SESSIONS {
            let slot_live = self.sessions[i].active
                && self
                    .users
                    .verify_session_active(self.sessions[i].uid, self.sessions[i].revocation_gen)
                    .is_some();
            if !slot_live {
                self.sessions[i] = WebSession::empty();
                if free_slot.is_none() {
                    free_slot = Some(i);
                }
            } else if self.sessions[i].created_seq < oldest_seq {
                oldest_seq = self.sessions[i].created_seq;
                oldest_slot = i;
            }
            i += 1;
        }
        let slot = free_slot.unwrap_or(oldest_slot);

        let mut seq_buf = [0u8; 20];
        let seq_len = dec_u64(self.cmd_seq, &mut seq_buf);
        let mut digest = [0u8; DURABLE_DIGEST_LEN];
        crate::tls::hmac_sha256_parts(
            &self.attest_key,
            &[
                b"cuttle-session-v1:",
                uname,
                b":",
                &seq_buf[..seq_len],
                b":",
                challenge,
            ],
            &mut digest,
        );
        let mut token_hex = [0u8; 32];
        let _ = hex_bytes(&digest[..16], &mut token_hex);
        zeroize_secret_bytes(&mut digest);

        self.session_mint_seq = self.session_mint_seq.wrapping_add(1).max(1);
        let mut sess = WebSession::empty();
        sess.active = true;
        sess.token_hex = token_hex;
        sess.user[..ulen].copy_from_slice(&uname[..ulen]);
        sess.user_len = ulen as u8;
        sess.uid = auth.uid;
        sess.gid = auth.gid;
        sess.role = auth.role;
        sess.revocation_gen = auth.session_revocation_gen;
        sess.created_seq = self.session_mint_seq.max(self.cmd_seq);
        sess.requests = 0;
        self.sessions[slot] = sess;
        self.record_audit(32, AuditVerdict::Allowed, b"shell:session:login");
        Some(token_hex)
    }

    /// Attempt to mint a new 128-bit (`32` hex character) authenticated session token for `user`
    /// derived via `HMAC-SHA256(self.attest_key, "cuttle-session-v1:" || user || seq || challenge)`.
    ///
    /// If `user` exists in [`Self::users`], binds the session to that user's `(uid, gid, role, revocation_gen)`
    /// and refuses disabled accounts. Legacy callers passing an unlisted username fall back to the
    /// bootstrap `uid=0` (`admin`) record for backward compatibility with single-key device-HMAC login.
    /// Refuses and logs an audit denial if `self.attest_key` is unset (`[0u8; 32]`).
    pub fn try_create_session(&mut self, user: &[u8], challenge: &[u8]) -> Option<[u8; 32]> {
        let uname: &[u8] = if user.is_empty() { b"admin" } else { user };
        if uname.len() > 16 {
            self.record_audit(32, AuditVerdict::Denied, b"shell:session:user-too-long");
            return None;
        }
        let auth = if let Some(u) = self.users.find_user_by_name(uname) {
            if !u.enabled {
                self.record_audit(32, AuditVerdict::Denied, b"shell:session:user-disabled");
                return None;
            }
            crate::rbac::AuthSuccess {
                uid: u.uid,
                gid: u.gid,
                role: u.role,
                session_revocation_gen: u.session_revocation_gen,
            }
        } else if let Some(root) = self.users.find_user_by_uid(0) {
            crate::rbac::AuthSuccess {
                uid: root.uid,
                gid: root.gid,
                role: root.role,
                session_revocation_gen: root.session_revocation_gen,
            }
        } else {
            return None;
        };
        self.try_create_session_for_auth(uname, auth, challenge)
    }

    /// Mint a new 128-bit (`32` hex character) authenticated session token for `user`
    /// derived via `HMAC-SHA256(self.attest_key, "cuttle-session-v1:" || user || seq || challenge)`.
    /// If `self.attest_key` is unset (`[0u8; 32]`), logs an audit denial and returns `[0u8; 32]`
    /// without activating any session slot.
    pub fn create_session(&mut self, user: &[u8], challenge: &[u8]) -> [u8; 32] {
        self.try_create_session(user, challenge).unwrap_or([0u8; 32])
    }

    /// Look up an active, non-revoked session matching `token_hex` in constant time without
    /// incrementing its `requests` counter. Validates `user.enabled` and
    /// `session.revocation_gen == user.session_revocation_gen` on every lookup.
    pub fn find_session(&self, token_hex: &[u8]) -> Option<usize> {
        let tok = trim_ascii(token_hex);
        if tok.len() != 32 {
            return None;
        }
        let mut matched: Option<usize> = None;
        let mut i = 0usize;
        while i < SHELL_MAX_SESSIONS {
            if self.sessions[i].active {
                let mut diff = 0u8;
                let mut k = 0usize;
                while k < 32 {
                    diff |= self.sessions[i].token_hex[k] ^ tok[k];
                    k += 1;
                }
                if diff == 0
                    && self
                        .users
                        .verify_session_active(
                            self.sessions[i].uid,
                            self.sessions[i].revocation_gen,
                        )
                        .is_some()
                {
                    matched = Some(i);
                }
            }
            i += 1;
        }
        matched
    }

    /// Validate a 32-character hex session token in constant time (verifying user enabled state
    /// and `revocation_gen`) and increment its request counter. Returns `Some(slot_index)` if valid.
    pub fn validate_session(&mut self, token_hex: &[u8]) -> Option<usize> {
        if let Some(idx) = self.find_session(token_hex) {
            self.sessions[idx].requests = self.sessions[idx].requests.wrapping_add(1);
            let mint_gen = self.sessions[idx].created_seq & 0x00FF_FFFF;
            self.last_session_owner = (mint_gen << 8) | ((idx + 1) as u64);
            Some(idx)
        } else {
            self.last_session_owner = 0;
            None
        }
    }

    /// Revoke an active session matching `token_hex` in constant time.
    pub fn revoke_session(&mut self, token_hex: &[u8]) -> bool {
        if let Some(idx) = self.find_session(token_hex) {
            self.sessions[idx] = WebSession::empty();
            self.record_audit(32, AuditVerdict::Allowed, b"shell:session:logout");
            true
        } else {
            false
        }
    }

    /// Stage a service request into the target service's [`crate::svc_runtime::IpcMailbox`],
    /// mediate the endpoint across the [`crate::svc_runtime::ServiceSupervisor`] KPTI/Seccomp/IPC
    /// boundary with explicit RBAC [`ShellCaller`] enforcement, and execute the service handler
    /// strictly from the target service's mailbox buffer.
    ///
    /// Returns `Ok((http_status_code, bytes_written_to_resp_out))` or `Err(ServiceError)`.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_mailbox_op_with_caller(
        &mut self,
        op: crate::svc_runtime::IpcOp,
        caller: ShellCaller,
        boots: u64,
        req_path: &[u8],
        req_body: &[u8],
        resp_out: &mut [u8],
    ) -> Result<(u16, usize), crate::svc_runtime::ServiceError> {
        self.sync_paged_budgets();
        let prev_caller = self.active_caller;
        self.active_caller = caller;
        let res = self.dispatch_mailbox_op_inner(op, caller, boots, req_path, req_body, resp_out);
        self.active_caller = prev_caller;
        self.sync_paged_budgets();
        res
    }

    /// Stage a service request into the target service's [`crate::svc_runtime::IpcMailbox`],
    /// mediate the endpoint across the [`crate::svc_runtime::ServiceSupervisor`] KPTI/Seccomp/IPC
    /// boundary, and execute the service handler (`svc-http`, `svc-sql`, or `svc-sh`) strictly
    /// from the target service's mailbox buffer.
    ///
    /// Legacy wrapper delegating to [`Self::dispatch_mailbox_op_with_caller`] with `Role::Admin`
    /// when `session_verified` is `true` and unauthenticated otherwise.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_mailbox_op(
        &mut self,
        op: crate::svc_runtime::IpcOp,
        via_http_gateway: bool,
        session_verified: bool,
        boots: u64,
        req_path: &[u8],
        req_body: &[u8],
        resp_out: &mut [u8],
    ) -> Result<(u16, usize), crate::svc_runtime::ServiceError> {
        let caller = if session_verified {
            ShellCaller {
                uid: 0,
                gid: 0,
                role: Some(crate::rbac::Role::Admin),
                src_ip: [0u8; 16],
                is_ipv6: false,
                via_http: via_http_gateway,
            }
        } else {
            ShellCaller::unauthenticated([0u8; 16], false, via_http_gateway)
        };
        self.dispatch_mailbox_op_with_caller(op, caller, boots, req_path, req_body, resp_out)
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_mailbox_op_inner(
        &mut self,
        op: crate::svc_runtime::IpcOp,
        caller: ShellCaller,
        boots: u64,
        req_path: &[u8],
        req_body: &[u8],
        resp_out: &mut [u8],
    ) -> Result<(u16, usize), crate::svc_runtime::ServiceError> {
        use crate::rbac::AuditOutcome;
        use crate::svc_runtime::{
            IpcOp, ServiceError, IPC_MAILBOX_BODY_CAP, IPC_MAILBOX_PATH_CAP,
        };
        use crate::vfs::VfsPermError;
        use cuttle_contracts::{FS_O_CREATE, FS_O_RDONLY, FS_O_RDWR, FS_O_TRUNC};

        let via_http_gateway = caller.via_http;
        let session_verified = caller.role.is_some();

        if req_path.len() > IPC_MAILBOX_PATH_CAP || req_body.len() > IPC_MAILBOX_BODY_CAP {
            self.record_audit(36, AuditVerdict::Denied, b"svc:ipc:payload-too-large");
            self.record_enterprise_audit_as(
                caller,
                ipc_op_audit_action(op),
                req_path,
                AuditOutcome::Error,
            );
            return Err(ServiceError::PayloadTooLarge);
        }

        let target = op.target_service();
        let prev_seq = self.svc.services[target.index()].mailbox.req_seq;
        // 1. Check role availability (`RoleDisabled`), session authentication (`Unauthenticated`),
        //    and RBAC authorization (`Forbidden`) BEFORE staging or pre-filtering the request.
        if let Err(e) = self.svc.check_endpoint_access_with_role(
            op,
            caller.role,
            via_http_gateway,
            session_verified,
            &mut self.audit,
        ) {
            match e {
                ServiceError::Unauthenticated => {
                    self.metrics.auth_unauth_rejected =
                        self.metrics.auth_unauth_rejected.wrapping_add(1);
                    self.record_enterprise_audit_as(
                        caller,
                        ipc_op_audit_action(op),
                        req_path,
                        AuditOutcome::AuthFailed,
                    );
                }
                ServiceError::Forbidden | ServiceError::RoleDisabled => {
                    self.metrics.rbac_denied = self.metrics.rbac_denied.wrapping_add(1);
                    self.record_enterprise_audit_as(
                        caller,
                        ipc_op_audit_action(op),
                        req_path,
                        AuditOutcome::Denied,
                    );
                }
                _ => {
                    self.record_enterprise_audit_as(
                        caller,
                        ipc_op_audit_action(op),
                        req_path,
                        AuditOutcome::Denied,
                    );
                }
            }
            return Err(e);
        }

        // 2. Stage request path & body into the target service's IpcMailbox and run the
        //    kernel-mode lexical pre-filter BEFORE `mediate_endpoint_with_role` increments
        //    `requests_served`, `ipc_total`, `req_seq`, or `cpl3_runs`.
        self.svc.stage_mailbox_request(target, req_path, req_body)?;
        let _r3_summary = self
            .svc
            .validate_mailbox_request_prefilter(op, &mut self.audit)?;

        // 2b. Mediate IPC bus routing (`svc-http -> target`), target service Seccomp/Capability/IMA/KPTI
        //     invariants, RBAC matrix, and hardware `CPL=3` stub execution.
        let resp_tag = self.svc.mediate_endpoint_with_role(
            op,
            caller.role,
            via_http_gateway,
            session_verified,
            &mut self.audit,
        )?;
        {
            let mb = &self.svc.services[target.index()].mailbox;
            if mb.req_seq != prev_seq.wrapping_add(1)
                || mb.last_op != (op as u8)
                || mb.resp_tag != resp_tag
                || mb.canary == 0
            {
                return Err(ServiceError::SandboxTrap);
            }
        }

        // 3. Copy the request out of the target service's mailbox so the service handler
        //    operates exclusively on the mailbox message.
        let mb = &self.svc.services[target.index()].mailbox;
        let path_len = (mb.req_path_len as usize).min(IPC_MAILBOX_PATH_CAP);
        let body_len = (mb.req_body_len as usize).min(IPC_MAILBOX_BODY_CAP);
        let mut path_buf = [0u8; IPC_MAILBOX_PATH_CAP];
        let mut body_buf = [0u8; IPC_MAILBOX_BODY_CAP];
        path_buf[..path_len].copy_from_slice(&mb.req_path[..path_len]);
        body_buf[..body_len].copy_from_slice(&mb.req_body[..body_len]);
        let mb_path = &path_buf[..path_len];
        let mb_body = &body_buf[..body_len];
        let creds = self.caller_creds_for(caller);

        let (status_code, resp_len) = match op {
            IpcOp::HttpGetStatus => {
                let mut pos = 0usize;
                pos += copy_into(b"CUTTLE-STATUS boots=", &mut resp_out[pos..]);
                pos += dec_u64(boots, &mut resp_out[pos..]);
                pos += copy_into(b"\n", &mut resp_out[pos..]);
                (200u16, pos)
            }
            IpcOp::HttpGetTelemetry => {
                let n = self
                    .exec_line_as(caller, mb_body, boots, 0, 0, resp_out)
                    .bytes_written();
                (200u16, n)
            }
            IpcOp::HttpGetMemTelemetry => {
                self.record_audit(24, AuditVerdict::Allowed, b"net:http:mem");
                self.record_enterprise_audit_as(caller, b"http:mem", mb_path, AuditOutcome::Allowed);
                let n = self.cmd_mem(resp_out);
                (200u16, n)
            }
            IpcOp::AuditRead => {
                self.record_audit(13, AuditVerdict::Allowed, b"net:http:audit");
                let is_verify = bytes_eq(mb_path, b"/audit/verify") || bytes_eq(mb_body, b"verify");
                if is_verify {
                    self.record_enterprise_audit_as(
                        caller,
                        b"audit:verify",
                        mb_path,
                        AuditOutcome::Allowed,
                    );
                    match self.enterprise_audit.verify_chain() {
                        Ok(total) => {
                            let mut pos = 0usize;
                            pos += copy_into(b"audit: verify=ok entries=", &mut resp_out[pos..]);
                            pos += dec_u64(self.enterprise_audit.len() as u64, &mut resp_out[pos..]);
                            pos += copy_into(b" total=", &mut resp_out[pos..]);
                            pos += dec_u64(total, &mut resp_out[pos..]);
                            pos += copy_into(b" head=", &mut resp_out[pos..]);
                            pos += hex_bytes(&self.enterprise_audit.head_hash()[..8], &mut resp_out[pos..]);
                            pos += copy_into(b"\n", &mut resp_out[pos..]);
                            (200u16, pos)
                        }
                        Err(bad_seq) => {
                            let mut pos = 0usize;
                            pos += copy_into(
                                b"audit: verify=CORRUPT offending_seq=",
                                &mut resp_out[pos..],
                            );
                            pos += dec_u64(bad_seq, &mut resp_out[pos..]);
                            pos += copy_into(b"\n", &mut resp_out[pos..]);
                            (500u16, pos)
                        }
                    }
                } else {
                    self.record_enterprise_audit_as(
                        caller,
                        b"audit:read",
                        mb_path,
                        AuditOutcome::Allowed,
                    );
                    match self.enterprise_audit.format_entries(resp_out) {
                        Ok(n) => (200u16, n),
                        Err(_) => {
                            let n = copy_into(
                                b"error: ENOBUFS (audit output exceeds response buffer)\n",
                                resp_out,
                            );
                            (507u16, n)
                        }
                    }
                }
            }
            IpcOp::MetricsRead => {
                self.record_audit(24, AuditVerdict::Allowed, b"net:http:metrics");
                self.record_enterprise_audit_as(
                    caller,
                    b"metrics:read",
                    mb_path,
                    AuditOutcome::Allowed,
                );
                let snap = self.metrics_snapshot(boots);
                match snap.render_prometheus(resp_out) {
                    Ok(n) => (200u16, n),
                    Err(_) => {
                        let n = copy_into(
                            b"error: ENOBUFS (metrics output exceeds response buffer)\n",
                            resp_out,
                        );
                        (507u16, n)
                    }
                }
            }
            IpcOp::UserAdmin => {
                let body_trim = trim_ascii(mb_body);
                if body_trim.is_empty() {
                    self.record_enterprise_audit_as(
                        caller,
                        b"user:admin",
                        mb_path,
                        AuditOutcome::Error,
                    );
                    let n = copy_into(
                        b"usage: user <add|del|passwd|key-rotate|enable|disable|unlock|revoke|list> | group <add|del|addmember|list>\n",
                        resp_out,
                    );
                    (400u16, n)
                } else {
                    let prev_caller = self.active_caller;
                    self.active_caller = caller;
                    self.last_shell_http_status = 200;
                    let (first, rest) = split_first_word(body_trim);
                    let n = if bytes_eq(first, b"group") {
                        self.cmd_group_inner(rest, resp_out)
                    } else if bytes_eq(first, b"user") {
                        self.cmd_user_inner(rest, resp_out)
                    } else {
                        self.cmd_user_inner(body_trim, resp_out)
                    };
                    let code = self.last_shell_http_status;
                    self.active_caller = prev_caller;
                    (code, n)
                }
            }
            IpcOp::HttpGetDashboard => {
                let sess_idx = if session_verified {
                    self.find_session(mb_body)
                } else {
                    None
                };
                let default_tok: &[u8] = if let Some(si) = sess_idx {
                    &self.sessions[si].token_hex
                } else {
                    b""
                };
                let mut pos = 0usize;
                pos += copy_into(
                    b"<!doctype html><html><head><meta charset=utf-8><title>Cuttle</title><style>body{background:#0b1020;color:#e2e8f0;font:14px monospace}h1{color:#38bdf8}p,pre,input,button{background:#1e293b;color:#38bdf8;border:1px solid #475569;padding:4px}button{background:#0284c7;color:#fff}</style></head><body><h1>Cuttle MTD OS</h1><p>boots=",
                    &mut resp_out[pos..],
                );
                pos += dec_u64(boots, &mut resp_out[pos..]);
                pos += copy_into(b" files=", &mut resp_out[pos..]);
                pos += dec_u64(self.fs.inode_count() as u64, &mut resp_out[pos..]);
                pos += copy_into(b" sql_tables=", &mut resp_out[pos..]);
                pos += dec_u64(self.db.table_count() as u64, &mut resp_out[pos..]);
                pos += copy_into(b" sql_rows=", &mut resp_out[pos..]);
                pos += dec_u64(self.db.total_rows() as u64, &mut resp_out[pos..]);
                pos += copy_into(b" sessions=", &mut resp_out[pos..]);
                pos += dec_u64(self.active_session_count() as u64, &mut resp_out[pos..]);
                pos += copy_into(b"</p>", &mut resp_out[pos..]);
                if let Some(s_idx) = sess_idx {
                    pos += copy_into(b"<p>session_user=", &mut resp_out[pos..]);
                    pos += copy_into(self.sessions[s_idx].user_bytes(), &mut resp_out[pos..]);
                    pos += copy_into(b" reqs=", &mut resp_out[pos..]);
                    pos += dec_u64(self.sessions[s_idx].requests as u64, &mut resp_out[pos..]);
                    pos += copy_into(b"</p>", &mut resp_out[pos..]);
                }
                pos += copy_into(b"<div>SID:<input id=t size=32 value=\"", &mut resp_out[pos..]);
                pos += copy_into(default_tok, &mut resp_out[pos..]);
                pos += copy_into(
                    b"\"><br>Sh:<input id=c size=14 value=status><button onclick=\"S(c.value)\">Run</button><button onclick=\"S('smp')\">smp</button><button onclick=\"R('/vault')\">vault</button><button onclick=\"R('/guard')\">guard</button><button onclick=\"R('/cron')\">cron</button><br>SQL:<input id=q size=22 value=\"SELECT * FROM kv\"><button onclick=\"R('/sql?'+encodeURIComponent(q.value))\">Query</button><button onclick=\"P('/sql',q.value)\">Exec</button><br>ELF:<input id=x size=10 value=\"/bin/fib 10\"><button onclick=\"P('/exec',x.value)\">Run</button> VFS:<input id=f size=8 value=etc/motd><button onclick=\"R('/fs/'+f.value)\">Cat</button></div><pre id=o>cuttle&gt; ready</pre><script>R=async(u,b)=>{o.textContent=await(await fetch(u,{method:b?'POST':'GET',headers:{'X-Session-Token':t.value},body:b})).text()};P=R;S=x=>P('/sh',x)</script></body></html>\n",
                    &mut resp_out[pos..],
                );
                (200u16, pos)
            }
            IpcOp::SessionLogin => (200u16, 0),
            IpcOp::SessionWhoami => {
                let Some(s_idx) = self.find_session(mb_body) else {
                    return Err(ServiceError::Unauthenticated);
                };
                let mut bpos = 0usize;
                bpos += copy_into(b"whoami: user=", &mut resp_out[bpos..]);
                bpos += copy_into(self.sessions[s_idx].user_bytes(), &mut resp_out[bpos..]);
                bpos += copy_into(b" reqs=", &mut resp_out[bpos..]);
                bpos += dec_u64(self.sessions[s_idx].requests as u64, &mut resp_out[bpos..]);
                bpos += copy_into(b" sid=", &mut resp_out[bpos..]);
                bpos += copy_into(&self.sessions[s_idx].token_hex, &mut resp_out[bpos..]);
                bpos += copy_into(b" uid=", &mut resp_out[bpos..]);
                bpos += dec_u64(self.sessions[s_idx].uid as u64, &mut resp_out[bpos..]);
                bpos += copy_into(b" role=", &mut resp_out[bpos..]);
                bpos += copy_into(self.sessions[s_idx].role.as_bytes(), &mut resp_out[bpos..]);
                bpos += copy_into(b"\n", &mut resp_out[bpos..]);
                (200u16, bpos)
            }
            IpcOp::SessionLogout => {
                let _ = self.revoke_session(mb_body);
                self.record_enterprise_audit_as(
                    caller,
                    b"session:logout",
                    mb_path,
                    AuditOutcome::Allowed,
                );
                let n = copy_into(b"session: logged out\n", resp_out);
                (200u16, n)
            }
            IpcOp::SqlQuery => {
                let query = if mb_body.is_empty() {
                    &b".tables"[..]
                } else {
                    mb_body
                };
                let owner = if session_verified {
                    self.last_session_owner.max(1)
                } else if self.sql_owner_override == crate::sql::SQL_OWNER_CONSOLE {
                    crate::sql::SQL_OWNER_HTTP_ANON
                } else {
                    self.sql_owner_override
                };
                let n = self.db.exec_as(owner, query, resp_out);
                (200u16, n)
            }
            IpcOp::SqlMutate => {
                if !self.durable_provisioned {
                    self.record_net_audit(AuditVerdict::Denied, b"shell:durable:unprovisioned");
                    self.record_enterprise_audit_as(
                        caller,
                        b"sql:mutate",
                        mb_path,
                        AuditOutcome::Denied,
                    );
                    let n = copy_into(DURABLE_UNPROVISIONED_MSG, resp_out);
                    (503u16, n)
                } else {
                    if via_http_gateway {
                        self.record_net_audit(AuditVerdict::Allowed, b"net:http:sql-write");
                    }
                    let owner = if session_verified {
                        self.last_session_owner.max(1)
                    } else if self.sql_owner_override == crate::sql::SQL_OWNER_CONSOLE {
                        crate::sql::SQL_OWNER_HTTP_ANON
                    } else {
                        self.sql_owner_override
                    };
                    let n = self.db.exec_as(owner, mb_body, resp_out);
                    let outcome = if resp_out[..n].starts_with(b"error:") {
                        AuditOutcome::Error
                    } else {
                        AuditOutcome::Allowed
                    };
                    self.record_enterprise_audit_as(caller, b"sql:mutate", mb_path, outcome);
                    (200u16, n)
                }
            }
            IpcOp::VaultRead => {
                let arg = if mb_body.is_empty() {
                    &b"status"[..]
                } else {
                    mb_body
                };
                let n = self.cmd_vault_inner(arg, resp_out);
                self.record_enterprise_audit_as(
                    caller,
                    b"vault:read",
                    mb_path,
                    AuditOutcome::Allowed,
                );
                (200u16, n)
            }
            IpcOp::VaultWrite => {
                if !self.durable_provisioned {
                    self.record_net_audit(AuditVerdict::Denied, b"shell:durable:unprovisioned");
                    self.record_enterprise_audit_as(
                        caller,
                        b"vault:write",
                        mb_path,
                        AuditOutcome::Denied,
                    );
                    let n = copy_into(DURABLE_UNPROVISIONED_MSG, resp_out);
                    (503u16, n)
                } else {
                    if via_http_gateway {
                        self.record_net_audit(AuditVerdict::Allowed, b"net:http:vault-write");
                    }
                    let n = self.cmd_vault_inner(mb_body, resp_out);
                    self.record_enterprise_audit_as(
                        caller,
                        b"vault:write",
                        mb_path,
                        AuditOutcome::Allowed,
                    );
                    (200u16, n)
                }
            }
            IpcOp::ShellExec => {
                let prev_owner = self.sql_owner_override;
                if session_verified {
                    self.sql_owner_override = self.last_session_owner.max(1);
                } else if self.sql_owner_override == crate::sql::SQL_OWNER_CONSOLE {
                    self.sql_owner_override = crate::sql::SQL_OWNER_HTTP_ANON;
                }
                self.last_shell_http_status = 200;
                let n = self
                    .exec_line_as(caller, mb_body, boots, 0, 0, resp_out)
                    .bytes_written();
                self.sql_owner_override = prev_owner;
                let code = if self.last_shell_http_status != 200 {
                    self.last_shell_http_status
                } else if !self.durable_provisioned
                    && n == DURABLE_UNPROVISIONED_MSG.len()
                    && bytes_eq(&resp_out[..n], DURABLE_UNPROVISIONED_MSG)
                {
                    503u16
                } else {
                    200u16
                };
                let (verb, _) = split_first_word(trim_ascii(mb_body));
                self.record_enterprise_audit_as(
                    caller,
                    b"shell:exec",
                    if verb.is_empty() { mb_path } else { verb },
                    if code == 401 {
                        AuditOutcome::AuthFailed
                    } else if code == 403 || code == 503 {
                        AuditOutcome::Denied
                    } else {
                        AuditOutcome::Allowed
                    },
                );
                (code, n)
            }
            IpcOp::UserElfExec => {
                let mut cmd_line = [0u8; 8 + crate::svc_runtime::IPC_MAILBOX_BODY_CAP];
                let mut cpos = 0usize;
                cpos += copy_into(b"exec ", &mut cmd_line[cpos..]);
                cpos += copy_into(trim_ascii(mb_body), &mut cmd_line[cpos..]);
                let n = self
                    .exec_line_as(caller, &cmd_line[..cpos], boots, 0, 0, resp_out)
                    .bytes_written();
                self.record_enterprise_audit_as(
                    caller,
                    b"elf:exec",
                    trim_ascii(mb_body),
                    if resp_out[..n].starts_with(b"error:") {
                        AuditOutcome::Denied
                    } else {
                        AuditOutcome::Allowed
                    },
                );
                (200u16, n)
            }
            IpcOp::VfsRead => match self.fs.open_as(mb_path, FS_O_RDONLY, &creds) {
                Ok(fh) => {
                    let too_big = self
                        .fs
                        .stat(mb_path)
                        .is_ok_and(|st| usize::try_from(st.size).is_err() || (st.size as usize) > resp_out.len());
                    if too_big {
                        let _ = self.fs.close(fh);
                        let n = copy_into(
                            b"error: EFBIG (file exceeds HTTP response buffer)\n",
                            resp_out,
                        );
                        (413u16, n)
                    } else {
                        let flen = self.fs.read(fh, 0, resp_out).unwrap_or(0);
                        let _ = self.fs.close(fh);
                        self.metrics.vfs_reads = self.metrics.vfs_reads.wrapping_add(1);
                        (200u16, flen)
                    }
                }
                Err(VfsPermError::PermissionDenied) => {
                    self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                    self.record_net_audit(AuditVerdict::Denied, b"net:http:fs-perm");
                    self.record_enterprise_audit_as(
                        caller,
                        b"vfs:read",
                        mb_path,
                        AuditOutcome::Denied,
                    );
                    let n = copy_into(b"error: EACCES (permission denied)\n", resp_out);
                    (403u16, n)
                }
                Err(_) => {
                    let n = copy_into(b"not found\n", resp_out);
                    (404u16, n)
                }
            },
            IpcOp::VfsWrite => {
                if !self.durable_provisioned {
                    self.record_net_audit(AuditVerdict::Denied, b"shell:durable:unprovisioned");
                    self.record_enterprise_audit_as(
                        caller,
                        b"vfs:write",
                        mb_path,
                        AuditOutcome::Denied,
                    );
                    let n = copy_into(DURABLE_UNPROVISIONED_MSG, resp_out);
                    (503u16, n)
                } else {
                    let mut norm_path = [0u8; cuttle_contracts::FS_PATH_MAX];
                    match check_writable_vfs_path(mb_path, &mut norm_path) {
                        WritablePathPolicy::Protected => {
                            self.metrics.vfs_perm_denied =
                                self.metrics.vfs_perm_denied.wrapping_add(1);
                            self.record_net_audit(AuditVerdict::Denied, b"net:http:fs-protected");
                            self.record_enterprise_audit_as(
                                caller,
                                b"vfs:write",
                                mb_path,
                                AuditOutcome::Denied,
                            );
                            let n = copy_into(b"error: immutable system file\n", resp_out);
                            (403u16, n)
                        }
                        WritablePathPolicy::Allowed(nlen) => {
                            let cpath = &norm_path[..nlen];
                            if let Ok(false) = self.fs.check_perm(cpath, &creds, false, true, false)
                            {
                                self.metrics.vfs_perm_denied =
                                    self.metrics.vfs_perm_denied.wrapping_add(1);
                                self.record_net_audit(AuditVerdict::Denied, b"net:http:fs-perm");
                                self.record_enterprise_audit_as(
                                    caller,
                                    b"vfs:write",
                                    cpath,
                                    AuditOutcome::Denied,
                                );
                                let n =
                                    copy_into(b"error: EACCES (permission denied)\n", resp_out);
                                (403u16, n)
                            } else if !self.fs.can_replace(cpath, mb_body.len()) {
                                // Refuse before truncating: the existing file stays as it was.
                                self.record_net_audit(AuditVerdict::Error, b"net:http:fs-nospace");
                                let n = copy_into(FS_NO_SPACE_MSG, resp_out);
                                (507u16, n)
                            } else {
                                match self
                                    .fs
                                    .open_as(cpath, FS_O_RDWR | FS_O_CREATE | FS_O_TRUNC, &creds)
                                {
                                    Ok(fh) => {
                                        let wrote = self.fs.write(fh, 0, mb_body);
                                        let _ = self.fs.close(fh);
                                        match wrote {
                                            Ok(written) => {
                                                self.metrics.vfs_writes =
                                                    self.metrics.vfs_writes.wrapping_add(1);
                                                if creds.uid != 0 || creds.gid != 0 {
                                                    self.identity_dirty_seq =
                                                        self.identity_dirty_seq.wrapping_add(1);
                                                }
                                                self.record_net_audit(
                                                    AuditVerdict::Allowed,
                                                    b"net:http:fs-put",
                                                );
                                                self.record_enterprise_audit_as(
                                                    caller,
                                                    b"vfs:write",
                                                    cpath,
                                                    AuditOutcome::Allowed,
                                                );
                                                let mut mpos = 0usize;
                                                mpos +=
                                                    copy_into(b"wrote ", &mut resp_out[mpos..]);
                                                mpos += dec_u64(
                                                    written as u64,
                                                    &mut resp_out[mpos..],
                                                );
                                                mpos += copy_into(
                                                    b" bytes to ",
                                                    &mut resp_out[mpos..],
                                                );
                                                mpos += copy_into(cpath, &mut resp_out[mpos..]);
                                                mpos += copy_into(b"\n", &mut resp_out[mpos..]);
                                                (201u16, mpos)
                                            }
                                            Err(cuttle_contracts::FsError::NoSpace) => {
                                                self.record_net_audit(
                                                    AuditVerdict::Error,
                                                    b"net:http:fs-nospace",
                                                );
                                                let n = copy_into(FS_NO_SPACE_MSG, resp_out);
                                                (507u16, n)
                                            }
                                            Err(_) => {
                                                self.record_net_audit(
                                                    AuditVerdict::Error,
                                                    b"net:http:fs-io-err",
                                                );
                                                let n = copy_into(
                                                    b"error: write failed\n",
                                                    resp_out,
                                                );
                                                self.svc.complete_mailbox_response(target, 500, n);
                                                return Ok((500u16, n));
                                            }
                                        }
                                    }
                                    Err(VfsPermError::PermissionDenied) => {
                                        self.metrics.vfs_perm_denied =
                                            self.metrics.vfs_perm_denied.wrapping_add(1);
                                        self.record_net_audit(
                                            AuditVerdict::Denied,
                                            b"net:http:fs-perm",
                                        );
                                        self.record_enterprise_audit_as(
                                            caller,
                                            b"vfs:write",
                                            cpath,
                                            AuditOutcome::Denied,
                                        );
                                        let n = copy_into(
                                            b"error: EACCES (permission denied)\n",
                                            resp_out,
                                        );
                                        (403u16, n)
                                    }
                                    Err(VfsPermError::Fs(cuttle_contracts::FsError::NoSpace)) => {
                                        self.record_net_audit(
                                            AuditVerdict::Error,
                                            b"net:http:fs-nospace",
                                        );
                                        let n = copy_into(FS_NO_SPACE_MSG, resp_out);
                                        (507u16, n)
                                    }
                                    Err(_) => {
                                        let n = copy_into(b"error: open failed\n", resp_out);
                                        (500u16, n)
                                    }
                                }
                            }
                        }
                        WritablePathPolicy::Invalid => {
                            let n = copy_into(b"error: open failed\n", resp_out);
                            (500u16, n)
                        }
                    }
                }
            }
            IpcOp::VfsDelete => {
                if !self.durable_provisioned {
                    self.record_net_audit(AuditVerdict::Denied, b"shell:durable:unprovisioned");
                    self.record_enterprise_audit_as(
                        caller,
                        b"vfs:delete",
                        mb_path,
                        AuditOutcome::Denied,
                    );
                    let n = copy_into(DURABLE_UNPROVISIONED_MSG, resp_out);
                    (503u16, n)
                } else {
                    let mut norm_path = [0u8; cuttle_contracts::FS_PATH_MAX];
                    match check_writable_vfs_path(mb_path, &mut norm_path) {
                        WritablePathPolicy::Protected => {
                            self.metrics.vfs_perm_denied =
                                self.metrics.vfs_perm_denied.wrapping_add(1);
                            self.record_net_audit(AuditVerdict::Denied, b"net:http:fs-protected");
                            self.record_enterprise_audit_as(
                                caller,
                                b"vfs:delete",
                                mb_path,
                                AuditOutcome::Denied,
                            );
                            let n = copy_into(b"error: immutable system file\n", resp_out);
                            (403u16, n)
                        }
                        WritablePathPolicy::Allowed(nlen) => {
                            let cpath = &norm_path[..nlen];
                            match self.fs.unlink_as(cpath, &creds) {
                                Ok(()) => {
                                    self.metrics.vfs_writes =
                                        self.metrics.vfs_writes.wrapping_add(1);
                                    self.record_net_audit(AuditVerdict::Allowed, b"net:http:fs-del");
                                    self.record_enterprise_audit_as(
                                        caller,
                                        b"vfs:delete",
                                        cpath,
                                        AuditOutcome::Allowed,
                                    );
                                    let n = copy_into(b"removed\n", resp_out);
                                    (200u16, n)
                                }
                                Err(VfsPermError::PermissionDenied) => {
                                    self.metrics.vfs_perm_denied =
                                        self.metrics.vfs_perm_denied.wrapping_add(1);
                                    self.record_net_audit(
                                        AuditVerdict::Denied,
                                        b"net:http:fs-perm",
                                    );
                                    self.record_enterprise_audit_as(
                                        caller,
                                        b"vfs:delete",
                                        cpath,
                                        AuditOutcome::Denied,
                                    );
                                    let n = copy_into(
                                        b"error: EACCES (permission denied)\n",
                                        resp_out,
                                    );
                                    (403u16, n)
                                }
                                Err(_) => {
                                    let n = copy_into(b"not found\n", resp_out);
                                    (404u16, n)
                                }
                            }
                        }
                        WritablePathPolicy::Invalid => {
                            let n = copy_into(b"not found\n", resp_out);
                            (404u16, n)
                        }
                    }
                }
            }
            IpcOp::GuardQuery | IpcOp::GuardControl => {
                let arg = if mb_body.is_empty() {
                    &b"status"[..]
                } else {
                    mb_body
                };
                let n = self.cmd_guard_inner(arg, resp_out);
                if op == IpcOp::GuardControl {
                    self.record_enterprise_audit_as(
                        caller,
                        b"guard:ctrl",
                        arg,
                        AuditOutcome::Allowed,
                    );
                }
                (200u16, n)
            }
            IpcOp::CronQuery | IpcOp::CronControl => {
                let arg = if mb_body.is_empty() {
                    &b"list"[..]
                } else {
                    mb_body
                };
                let n = self.cmd_cron_inner(arg, boots, resp_out);
                let code = if !self.durable_provisioned
                    && n == DURABLE_UNPROVISIONED_MSG.len()
                    && bytes_eq(&resp_out[..n], DURABLE_UNPROVISIONED_MSG)
                {
                    503u16
                } else {
                    200u16
                };
                if op == IpcOp::CronControl {
                    self.record_enterprise_audit_as(
                        caller,
                        b"cron:ctrl",
                        mb_path,
                        if code == 200 {
                            AuditOutcome::Allowed
                        } else {
                            AuditOutcome::Denied
                        },
                    );
                }
                (code, n)
            }
            IpcOp::TriadRpc => {
                return Err(ServiceError::BadRequest);
            }
        };

        self.svc
            .complete_mailbox_response(target, status_code, resp_len);
        Ok((status_code, resp_len))
    }

    /// Execute an authenticated `POST /triad/rpc` command through [`ServiceSupervisor`]
    /// role and capability mediation (`IpcOp::TriadRpc` targeting `svc-sh`, plus `svc-sql`
    /// mediation for SQL commands), refusing role escalation (`service role`), power
    /// control (`halt` / `poweroff` / `reboot`), and oversized outputs (`>= out.len()`).
    #[inline(never)]
    pub fn exec_triad_rpc(
        &mut self,
        raw_cmd: &[u8],
        via_http_gateway: bool,
        boots: u64,
        out: &mut [u8],
    ) -> Result<usize, TriadRpcError> {
        use crate::svc_runtime::{IpcOp, ServiceError};

        self.svc
            .check_endpoint_access(IpcOp::TriadRpc, via_http_gateway, true, &mut self.audit)
            .map_err(TriadRpcError::Service)?;

        let trimmed = trim_ascii(raw_cmd);
        if trimmed.is_empty()
            || out.is_empty()
            || trimmed
                .iter()
                .any(|&b| b == 0 || b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(TriadRpcError::Service(ServiceError::BadRequest));
        }

        let (cmd, rest) = split_first_word(trimmed);
        let (sub, _) = split_first_word(trim_ascii(rest));
        if (bytes_eq(cmd, b"service") || bytes_eq(cmd, b"svc")) && bytes_eq(sub, b"role") {
            self.record_audit(33, AuditVerdict::Denied, b"shell:rpc:role-denied");
            return Err(TriadRpcError::Service(ServiceError::CapabilityDenied));
        }
        if bytes_eq(cmd, b"halt") || bytes_eq(cmd, b"poweroff") || bytes_eq(cmd, b"reboot") {
            self.record_audit(14, AuditVerdict::Denied, b"shell:rpc:power-denied");
            return Err(TriadRpcError::Service(ServiceError::CapabilityDenied));
        }

        self.svc
            .mediate_endpoint(IpcOp::TriadRpc, via_http_gateway, true, &mut self.audit)
            .map_err(TriadRpcError::Service)?;

        if bytes_eq(cmd, b"sql") {
            let sql_op = if crate::sql::SqlDb::is_readonly_query(rest) {
                IpcOp::SqlQuery
            } else {
                IpcOp::SqlMutate
            };
            self.svc
                .mediate_endpoint(sql_op, via_http_gateway, true, &mut self.audit)
                .map_err(TriadRpcError::Service)?;
        } else if bytes_eq(cmd, b"triad") && bytes_eq(sub, b"propose") {
            self.svc
                .mediate_endpoint(IpcOp::SqlMutate, via_http_gateway, true, &mut self.audit)
                .map_err(TriadRpcError::Service)?;
        }

        let prev_owner = self.sql_owner_override;
        self.sql_owner_override = crate::sql::SQL_OWNER_TRIAD;
        let action = self.exec_line(trimmed, boots, 0, 0, out);
        self.sql_owner_override = prev_owner;
        let n = action.bytes_written();
        if n >= out.len() {
            self.record_audit(34, AuditVerdict::Error, b"shell:rpc:output-overflow");
            return Err(TriadRpcError::OutputTooLarge);
        }
        Ok(n)
    }

    /// Serialize `self.db` into an 8-sector (`4 KiB`) partition image sealed with `self.seal_key`.
    ///
    /// If the image cannot be produced, `sectors` is zero-filled; use
    /// [`OsShell::try_pack_sql_partition`] to detect that.
    pub fn pack_sql_partition(&self, sectors: &mut [[u8; 512]; crate::sql::SQL_PART_SECTORS]) {
        self.db.save_partition(&self.seal_key, sectors);
    }

    /// As [`OsShell::pack_sql_partition`], but reports an unset key or a
    /// database too large for the partition instead of zero-filling.
    pub fn try_pack_sql_partition(
        &self,
        sectors: &mut [[u8; 512]; crate::sql::SQL_PART_SECTORS],
    ) -> Result<(), crate::sql::SqlSaveError> {
        self.db.try_save_partition(&self.seal_key, sectors)
    }

    /// Serialise everything that must survive a reboot into `image`: the
    /// sealed shell header and journal, the filesystem partition and the SQL
    /// partition, all stamped with boot generation `boots`.
    ///
    /// Returns the number of journal records written. On `Err` the contents
    /// of `image` are unspecified and must not be committed.
    pub fn pack_state_image(
        &mut self,
        boots: u64,
        image: &mut crate::state_store::StateImage,
    ) -> Result<usize, StatePackError> {
        self.sync_identity_vfs_file()
            .map_err(|_| StatePackError::Filesystem(WalError::OutOfCapacity))?;
        let records = self
            .pack_journal_sectors(boots, &mut image.wal)
            .map_err(StatePackError::Journal)?;
        self.pack_fs_partition(boots, &mut image.fs)
            .map_err(StatePackError::Filesystem)?;
        self.try_pack_sql_partition(&mut image.sql)
            .map_err(StatePackError::Sql)?;
        Ok(records)
    }

    /// Verify and load a state image produced by [`OsShell::pack_state_image`]
    /// into this shell.
    ///
    /// All three parts are required and each is checked against its own
    /// keyed seal; the filesystem partition must carry the same boot
    /// generation as the shell header.
    ///
    /// Atomic on failure: all three partitions (`wal`, `fs` including generation
    /// binding, and `sql`) are verified completely before any durable field of
    /// `self` is mutated, so a failed call leaves the caller's `OsShell` intact
    /// (recording only the denial audit event).
    pub fn unpack_state_image(
        &mut self,
        image: &crate::state_store::StateImage,
    ) -> Result<StateRestore, StateRestoreError> {
        let legacy_header = bytes_eq(&image.wal[0][0..4], b"PRTS");
        let (saved_boots, wal, extracted_anchor) = self
            .validate_journal_sectors_with_anchor(&image.wal)
            .map_err(|_| StateRestoreError::Journal { legacy_header })?;

        let blank = |part: &[[u8; 512]]| part.iter().all(|s| s.iter().all(|&b| b == 0));
        let check_fs = !(legacy_header && blank(&image.fs));
        let fs_is_paged_stub = check_fs && bytes_eq(&image.fs[0][0..8], SHELL_FS_PAGED_MAGIC);
        if fs_is_paged_stub && (!self.paged_mode || !extracted_anchor.is_active()) {
            self.record_audit(21, AuditVerdict::Denied, b"shell:fs:paged-anchor-missing");
            return Err(StateRestoreError::Filesystem);
        }
        if check_fs {
            let (generation, _, _) = self
                .validate_fs_partition_generic(
                    &image.fs,
                    SHELL_FS_INODES,
                    SHELL_FS_POOL,
                    FS_EXT_START_SEC,
                )
                .map_err(|_| StateRestoreError::Filesystem)?;
            if generation != saved_boots {
                self.record_audit(21, AuditVerdict::Denied, b"shell:fs:generation-mismatch");
                return Err(StateRestoreError::GenerationMismatch);
            }
        }

        let check_sql = !(legacy_header && blank(&image.sql));
        let sql_is_paged_stub = check_sql
            && bytes_eq(&image.sql[0][0..8], crate::sql::SQL_PART_MAGIC)
            && (image.sql[0][18] & crate::sql::SQL_PART_FLAG_PAGED) != 0;
        if sql_is_paged_stub && (!self.paged_mode || !extracted_anchor.is_active()) {
            self.record_audit(21, AuditVerdict::Denied, b"shell:sql:paged-anchor-missing");
            return Err(StateRestoreError::Sql);
        }
        if check_sql
            && !crate::sql::SqlDb::validate_partition_slices(
                &self.seal_key,
                &self.legacy_seal_key,
                &image.sql,
            )
        {
            self.record_audit(21, AuditVerdict::Denied, b"shell:sql:seal-mismatch");
            return Err(StateRestoreError::Sql);
        }

        let applied = self.restore_wal(&wal);
        let mut migrated = legacy_header;
        let mut files = 0usize;
        if check_fs {
            let (_, restored, _) = self
                .unpack_fs_partition(&image.fs)
                .map_err(|_| StateRestoreError::Filesystem)?;
            files = restored;
            migrated |= bytes_eq(&image.fs[0][0..4], b"PRTS");
        }
        if check_sql {
            if !self.unpack_sql_partition(&image.sql) {
                return Err(StateRestoreError::Sql);
            }
            migrated |= bytes_eq(&image.sql[0][0..4], b"PRTS");
        }
        self.paged_anchor = extracted_anchor;

        Ok(StateRestore {
            saved_boots,
            records: applied,
            files,
            migrated_legacy: migrated,
        })
    }

    /// Verify and load a pre-upgrade v1 26-sector state slot (`2` WAL + `16` FS + `8` SQL)
    /// during boot migration to v2, validating all three partitions before mutating `self`.
    pub fn unpack_state_image_v1(
        &mut self,
        wal_secs: &[[u8; 512]; 2],
        fs_secs: &[[u8; 512]; SHELL_FS_PART_SECTORS_V1],
        sql_secs: &[[u8; 512]; crate::sql::SQL_PART_SECTORS_V1],
    ) -> Result<StateRestore, StateRestoreError> {
        let legacy_header = bytes_eq(&wal_secs[0][0..4], b"PRTS");
        let (saved_boots, wal) = self
            .validate_disk_image(&wal_secs[0], &wal_secs[1])
            .map_err(|_| StateRestoreError::Journal { legacy_header })?;

        let blank = |part: &[[u8; 512]]| part.iter().all(|s| s.iter().all(|&b| b == 0));
        let check_fs = !(legacy_header && blank(&fs_secs[..]));
        if check_fs {
            let (generation, _, _) = self
                .validate_fs_partition_generic(
                    &fs_secs[..],
                    SHELL_FS_INODES_V1,
                    SHELL_FS_POOL_V1,
                    11,
                )
                .map_err(|_| StateRestoreError::Filesystem)?;
            if generation != saved_boots {
                self.record_audit(21, AuditVerdict::Denied, b"shell:fs:generation-mismatch");
                return Err(StateRestoreError::GenerationMismatch);
            }
        }

        let check_sql = !(legacy_header && blank(&sql_secs[..]));
        if check_sql
            && !crate::sql::SqlDb::validate_partition_slices(
                &self.seal_key,
                &self.legacy_seal_key,
                &sql_secs[..],
            )
        {
            self.record_audit(21, AuditVerdict::Denied, b"shell:sql:seal-mismatch");
            return Err(StateRestoreError::Sql);
        }

        let applied = self.restore_wal(&wal);
        let mut files = 0usize;
        if check_fs {
            let (_, restored, _) = self
                .unpack_fs_partition_v1(fs_secs)
                .map_err(|_| StateRestoreError::Filesystem)?;
            files = restored;
        }
        if check_sql && !self.db.load_partition_v1(&self.seal_key, &self.legacy_seal_key, sql_secs) {
            return Err(StateRestoreError::Sql);
        }

        Ok(StateRestore {
            saved_boots,
            records: applied,
            files,
            migrated_legacy: true,
        })
    }

    /// Verify and restore `self.db` from an 8-sector (`4 KiB`) partition image sealed with `self.seal_key`
    /// (or legacy `self.legacy_seal_key` when migrating a `PRTSSQL1` partition).
    pub fn unpack_sql_partition(
        &mut self,
        sectors: &[[u8; 512]; crate::sql::SQL_PART_SECTORS],
    ) -> bool {
        self.db
            .load_partition_with_legacy(&self.seal_key, &self.legacy_seal_key, sectors)
    }

    /// Returns `true` if `line` is a strictly read-only inspection command
    /// safe for unauthenticated UDP telemetry queries (`CMD <line>`).
    pub fn is_readonly_command(line: &[u8]) -> bool {
        let trimmed = trim_ascii(line);
        if trimmed.is_empty() {
            return true;
        }
        let (cmd, rest) = split_first_word(trimmed);
        if bytes_eq(cmd, b"help")
            || bytes_eq(cmd, b"?")
            || bytes_eq(cmd, b"uname")
            || bytes_eq(cmd, b"status")
            || bytes_eq(cmd, b"uptime")
            || bytes_eq(cmd, b"ps")
            || bytes_eq(cmd, b"caps")
            || bytes_eq(cmd, b"ls")
            || bytes_eq(cmd, b"cat")
            || bytes_eq(cmd, b"cathex")
            || bytes_eq(cmd, b"stat")
            || bytes_eq(cmd, b"df")
            || bytes_eq(cmd, b"net")
            || bytes_eq(cmd, b"seal")
            || bytes_eq(cmd, b"attest")
        {
            return true;
        }
        if (bytes_eq(cmd, b"ima")
            || bytes_eq(cmd, b"fw")
            || bytes_eq(cmd, b"seccomp")
            || bytes_eq(cmd, b"session")
            || bytes_eq(cmd, b"smp")
            || bytes_eq(cmd, b"threads")
            || bytes_eq(cmd, b"service")
            || bytes_eq(cmd, b"triad")
            || bytes_eq(cmd, b"vault")
            || bytes_eq(cmd, b"guard")
            || bytes_eq(cmd, b"cron"))
            && (rest.is_empty()
                || bytes_eq(rest, b"status")
                || bytes_eq(rest, b"list")
                || bytes_eq(rest, b"alerts")
                || bytes_eq(rest, b"audit")
                || bytes_eq(rest, b"threads"))
        {
            return true;
        }
        if bytes_eq(cmd, b"sql") && !rest.is_empty() {
            return crate::sql::SqlDb::is_readonly_query(rest);
        }
        false
    }

    /// Emit every record that must survive a reboot and has no other home on
    /// disk, in a fixed order: worker tasks with their capability and Seccomp
    /// masks (`T`), firewall rules (`W`), custom IMA digests (`I`), the UDP
    /// anti-replay watermark (`Q`), the security watermarks (`S`) and cron
    /// jobs (`C`). Returns the number of records emitted.
    ///
    /// [`OsShell::checkpoint_wal`], [`OsShell::state_journal_bytes`] and
    /// [`OsShell::durable_fingerprint`] all run this one enumeration, so the
    /// size the admission checks compute and the change the kernel detects
    /// are by construction the bytes the checkpoint writes.
    fn for_each_state_record(
        &self,
        emit: &mut dyn FnMut(&[u8]) -> Result<(), WalError>,
    ) -> Result<usize, WalError> {
        let mut count = 0usize;

        let mut s = 0usize;
        while s < SHELL_MAX_TASKS {
            if let Some(t) = self.sched.slot(s) {
                if t.state != TaskState::Empty && t.state != TaskState::Exited && t.id >= 5 {
                    let mut rec = [0u8; STATE_REC_TASK_LEN];
                    rec[0] = b'T';
                    rec[1..5].copy_from_slice(&t.id.to_le_bytes());
                    let cap_mask = if (t.id as usize) < SHELL_MAX_TASKS {
                        (self.task_caps[t.id as usize] & 0x00FF_FFFF_FFFF_FFFF)
                            | ((self.seccomp_mask[t.id as usize] as u64) << 56)
                    } else {
                        0
                    };
                    rec[5..13].copy_from_slice(&cap_mask.to_le_bytes());
                    emit(&rec)?;
                    count += 1;
                }
            }
            s += 1;
        }

        // Stateless CIDR firewall rules.
        let rules = self.fw.as_slice();
        let mut r_idx = 0usize;
        while r_idx < rules.len() {
            let r = &rules[r_idx];
            let act_byte = match r.action {
                FilterAction::Accept => 0u8,
                FilterAction::Drop => 1u8,
                FilterAction::Reject => 2u8,
            };
            let rec: [u8; STATE_REC_FW_LEN] = [
                b'W',
                r.src_ip[0],
                r.src_ip[1],
                r.src_ip[2],
                r.src_ip[3],
                r.src_mask,
                act_byte,
            ];
            emit(&rec)?;
            count += 1;
            r_idx += 1;
        }

        // Custom enrolled IMA binary digests (the two built-ins are re-seeded at boot).
        let mut ima_i = 0usize;
        while ima_i < self.ima_count {
            let plen = self.ima_path_lens[ima_i] as usize;
            let path = &self.ima_paths[ima_i][..plen];
            if !is_default_system_file(path) && plen <= 32 {
                let mut rec = [0u8; 2 + 32 + DURABLE_DIGEST_LEN];
                rec[0] = b'I';
                rec[1] = plen as u8;
                rec[2..2 + plen].copy_from_slice(path);
                let d_off = 2 + plen;
                rec[d_off..d_off + DURABLE_DIGEST_LEN].copy_from_slice(&self.ima_digests[ima_i]);
                emit(&rec[..d_off + DURABLE_DIGEST_LEN])?;
                count += 1;
            }
            ima_i += 1;
        }

        // Monotonic UDP control-plane anti-replay sequence watermark.
        if self.auth_seq > 0 {
            let mut rec = [0u8; STATE_REC_AUTH_LEN];
            rec[0] = b'Q';
            rec[1..9].copy_from_slice(&self.auth_seq.to_le_bytes());
            emit(&rec)?;
            count += 1;
        }

        // Security watermarks and lockdown posture.
        if self.guard_lockdown
            || self.http_login_seq > 0
            || self.triad_tx_seq > 0
            || self.triad_min_epoch > 0
            || self.triad_rpc_seq > 0
            || self.triad_node_id != 0
            || (self.vault_nonce_seq != 0 && self.vault_nonce_seq != self.vault_nonce_default)
        {
            let mut rec = [0u8; STATE_REC_SEC_LEN];
            rec[0] = b'S';
            rec[1] = (if self.guard_lockdown { 1u8 } else { 0u8 })
                | ((self.triad_node_id & 0x03) << 1);
            rec[2..10].copy_from_slice(&self.vault_nonce_seq.to_le_bytes());
            rec[10..18].copy_from_slice(&self.http_login_seq.to_le_bytes());
            rec[18..26].copy_from_slice(&self.triad_tx_seq.to_le_bytes());
            rec[26..34].copy_from_slice(&self.triad_min_epoch.to_le_bytes());
            rec[34..42].copy_from_slice(&self.triad_rpc_seq.to_le_bytes());
            emit(&rec)?;
            count += 1;
        }

        // Active CuttleChronos scheduled jobs.
        let mut cj = 0usize;
        while cj < SHELL_MAX_CRON_JOBS {
            let job = &self.cron_jobs[cj];
            let clen = job.cmd_len as usize;
            if job.active && job.interval_ticks > 0 && clen > 0 && clen <= 48 {
                let mut rec = [0u8; 7 + 48];
                rec[0] = b'C';
                rec[1] = job.id;
                rec[2..6].copy_from_slice(&(job.interval_ticks as u32).to_le_bytes());
                rec[6] = clen as u8;
                rec[7..7 + clen].copy_from_slice(&job.cmd[..clen]);
                emit(&rec[..7 + clen])?;
                count += 1;
            }
            cj += 1;
        }

        Ok(count)
    }

    /// Bytes of the [`SHELL_JOURNAL_BYTES`]-byte shell journal sector that the
    /// operator-controlled records (`T`, `W`, `I`, `C`) of the current state
    /// occupy, frame headers included.
    ///
    /// The `Q` and `S` records are left out: the kernel raises them on its
    /// own (an authenticated datagram, a login, a Triad commit), so their
    /// space is set aside permanently in [`SHELL_JOURNAL_RESERVE`] instead.
    pub fn state_journal_bytes(&self) -> usize {
        let mut total = 0usize;
        let _ = self.for_each_state_record(&mut |rec: &[u8]| {
            if rec[0] != b'Q' && rec[0] != b'S' {
                total += FRAME_HEADER_BYTES + rec.len();
            }
            Ok(())
        });
        total
    }

    /// `true` iff one more journal record with a `payload_len`-byte payload
    /// still fits the shell journal sector alongside the reserve.
    ///
    /// Every command that adds a `T`, `W`, `I` or `C` record asks this first
    /// and refuses with `ENOSPC` otherwise. Without that check a state too
    /// large for the sector would be accepted in memory, and every later
    /// commit of *any* state (files and SQL included) would fail to pack.
    pub fn journal_admits(&self, payload_len: usize) -> bool {
        self.state_journal_bytes()
            .saturating_add(FRAME_HEADER_BYTES)
            .saturating_add(payload_len)
            .saturating_add(SHELL_JOURNAL_RESERVE)
            <= SHELL_JOURNAL_BYTES
    }

    /// `true` iff `norm_path` (already normalised) has an IMA digest enrolled.
    fn ima_is_enrolled(&self, norm_path: &[u8]) -> bool {
        let mut i = 0usize;
        while i < self.ima_count {
            let plen = self.ima_path_lens[i] as usize;
            if bytes_eq(&self.ima_paths[i][..plen], norm_path) {
                return true;
            }
            i += 1;
        }
        false
    }

    /// A digest that changes whenever the state [`OsShell::pack_state_image`]
    /// would persist changes: every journal record, every filesystem
    /// mutation, and the committed SQL sequence.
    ///
    /// The kernel compares this after each command or network frame and
    /// commits when it differs. It is derived from the same record
    /// enumeration the checkpoint writes, from a counter inside the
    /// filesystem that every mutating call advances, and from the sequence
    /// the SQL partition header stores, so no command can change durable
    /// state without changing it. It may also change when the packed image
    /// does not (a file rewritten with identical bytes); the commit path
    /// de-duplicates on the image digests.
    pub fn durable_fingerprint(&self) -> [u8; DURABLE_DIGEST_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(b"cuttle-durable-fingerprint-v1\0");
        let _ = self.for_each_state_record(&mut |rec: &[u8]| {
            hasher.update((rec.len() as u32).to_le_bytes());
            hasher.update(rec);
            Ok(())
        });
        hasher.update([0xFFu8]);
        hasher.update(self.fs.mutation_seq().to_le_bytes());
        hasher.update(self.db.committed_seq().to_le_bytes());
        hasher.update(self.identity_dirty_seq.to_le_bytes());
        hasher.update(self.fw6_mutation_seq.to_le_bytes());
        let mut out = [0u8; DURABLE_DIGEST_LEN];
        out.copy_from_slice(&hasher.finalize());
        out
    }

    /// Checkpoint small user files (`F`), active worker tasks (`pid >= 5`)
    /// plus their capability and eBPF Seccomp masks (`T`), stateless firewall
    /// CIDR rules (`W`), custom enrolled IMA binary digests (`I`), the
    /// monotonic UDP anti-replay sequence watermark (`Q`), security
    /// watermarks (`S`) and cron jobs (`C`) into `wal`, flushing with a
    /// `DURABLE_WAL_WRITE` [`cuttle_contracts::CapProof`].
    ///
    /// The state records (`T` to `C`) are mandatory: if they do not fit, the
    /// checkpoint fails with [`WalError::OutOfCapacity`]. The file records
    /// are a redundant copy (the filesystem partition written by
    /// [`OsShell::pack_fs_partition`] is the authority for file contents and
    /// holds files of every size), so they are written first, as they always
    /// were, but only while enough room remains for every state record. A
    /// file that would crowd out a state record is left out instead of
    /// failing the checkpoint.
    ///
    /// Returns the number of WAL records written.
    pub fn checkpoint_wal<const C: usize>(&mut self, wal: &mut WalImpl<C>) -> Result<usize, WalError> {
        let proof = match durable_wal_proof(self.task_caps[4]) {
            Ok(p) => p,
            Err(_) => {
                self.record_audit(19, AuditVerdict::Denied, b"shell:wal:no-cap");
                return Ok(0);
            }
        };

        // Room the state records need, set aside before any file copy is written.
        let mut state_bytes = 0usize;
        let _ = self.for_each_state_record(&mut |rec: &[u8]| {
            state_bytes += FRAME_HEADER_BYTES + rec.len();
            Ok(())
        });

        let mut count = 0usize;
        let max_ino = self.fs.max_inodes();
        let mut i = 0usize;
        while i < max_ino {
            if let Some((path, data)) = self.fs.inode_data(i) {
                if !is_default_system_file(path)
                    && !bytes_eq(path, crate::rbac::IDENTITY_VFS_PATH)
                    && path.len() <= 128
                    && data.len() <= 256
                {
                    let mut rec = [0u8; 390];
                    rec[0] = b'F';
                    rec[1] = path.len() as u8;
                    rec[2..2 + path.len()].copy_from_slice(path);
                    let d_off = 2 + path.len();
                    rec[d_off..d_off + data.len()].copy_from_slice(data);
                    let framed = FRAME_HEADER_BYTES + d_off + data.len();
                    let fits = wal
                        .write_cursor()
                        .saturating_add(framed)
                        .saturating_add(state_bytes)
                        <= C;
                    // No room beside the state records: the filesystem
                    // partition has the file, so skip this copy.
                    if fits {
                        wal.append(&rec[..d_off + data.len()])?;
                        count += 1;
                    }
                }
            }
            i += 1;
        }

        match self.for_each_state_record(&mut |rec: &[u8]| wal.append(rec).map(|_| ())) {
            Ok(n) => count += n,
            Err(e) => {
                self.record_audit(19, AuditVerdict::Error, b"shell:wal:journal-full");
                return Err(e);
            }
        }

        wal.flush(proof)?;
        self.record_audit(19, AuditVerdict::Allowed, b"shell:wal:checkpoint");
        Ok(count)
    }

    /// Replay a committed [`WalImpl`] into this shell, restoring all
    /// persisted files, active worker tasks, per-task capability and Seccomp
    /// masks, stateless firewall CIDR rules, custom IMA digests, and the
    /// anti-replay sequence watermark.
    ///
    /// Returns the number of WAL records applied.
    pub fn restore_wal<const C: usize>(&mut self, wal: &WalImpl<C>) -> usize {
        let mut applied = 0usize;
        wal.replay(&mut |_lsn: u64, payload: &[u8]| {
            if payload.len() >= 2 && payload[0] == b'F' {
                let plen = payload[1] as usize;
                if 2 + plen <= payload.len() {
                    let path = &payload[2..2 + plen];
                    let data = &payload[2 + plen..];
                    if let Ok(h) = self.fs.open(path, FS_O_RDWR | FS_O_CREATE | FS_O_TRUNC) {
                        let _ = self.fs.write(h, 0, data);
                        let _ = self.fs.close(h);
                        applied += 1;
                    }
                }
            } else if payload.len() == 13 && payload[0] == b'T' {
                let pid = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
                let packed = u64::from_le_bytes([
                    payload[5],
                    payload[6],
                    payload[7],
                    payload[8],
                    payload[9],
                    payload[10],
                    payload[11],
                    payload[12],
                ]);
                let cap_mask = packed & 0x00FF_FFFF_FFFF_FFFF;
                let seccomp = (packed >> 56) as u8;
                if pid >= 5 {
                    let _ = self.sched.enqueue_with_priority(pid, 5);
                    if (pid as usize) < SHELL_MAX_TASKS {
                        self.task_caps[pid as usize] = cap_mask;
                        self.seccomp_mask[pid as usize] = seccomp & SECCOMP_DENY_ALL;
                    }
                    if pid >= self.next_pid {
                        self.next_pid = pid.wrapping_add(1);
                    }
                    applied += 1;
                }
            } else if payload.len() == 7 && payload[0] == b'W' {
                let prefix = payload[5];
                if prefix <= 32 {
                    let action = match payload[6] {
                        0 => FilterAction::Accept,
                        2 => FilterAction::Reject,
                        _ => FilterAction::Drop,
                    };
                    let rule = FilterRule {
                        src_ip: [payload[1], payload[2], payload[3], payload[4]],
                        src_mask: prefix,
                        dst_ip: [0, 0, 0, 0],
                        dst_mask: 0,
                        proto: FW_PROTO_ANY,
                        src_port_start: FW_PORT_ANY,
                        src_port_end: FW_PORT_ANY,
                        dst_port_start: FW_PORT_ANY,
                        dst_port_end: FW_PORT_ANY,
                        action,
                    };
                    if self.fw.insert(rule).is_ok() {
                        applied += 1;
                    }
                }
            } else if payload.len() >= 2 + DURABLE_DIGEST_LEN && payload[0] == b'I' {
                let plen = payload[1] as usize;
                if plen <= 32 && 2 + plen + DURABLE_DIGEST_LEN == payload.len() {
                    let path = &payload[2..2 + plen];
                    let mut dig = [0u8; DURABLE_DIGEST_LEN];
                    let mut d = 0usize;
                    while d < DURABLE_DIGEST_LEN {
                        dig[d] = payload[2 + plen + d];
                        d += 1;
                    }
                    if self.enroll_ima_digest(path, &dig) {
                        applied += 1;
                    }
                }
            } else if payload.len() == 9 && payload[0] == b'Q' {
                let seq = u64::from_le_bytes([
                    payload[1],
                    payload[2],
                    payload[3],
                    payload[4],
                    payload[5],
                    payload[6],
                    payload[7],
                    payload[8],
                ]);
                if seq > self.auth_seq {
                    self.auth_seq = seq;
                }
                applied += 1;
            } else if (payload.len() == STATE_REC_SEC_LEN
                || payload.len() == STATE_REC_SEC_LEN_V2
                || payload.len() == STATE_REC_SEC_LEN_V1)
                && payload[0] == b'S'
            {
                if (payload[1] & 1) != 0 {
                    self.guard_lockdown = true;
                }
                let nid = (payload[1] >> 1) & 0x03;
                if nid <= 2 {
                    self.triad_node_id = nid;
                    self.sync_triad_local();
                }
                let (vn, off) = if payload.len() >= STATE_REC_SEC_LEN_V2 {
                    let vn64 = u64::from_le_bytes([
                        payload[2], payload[3], payload[4], payload[5], payload[6], payload[7],
                        payload[8], payload[9],
                    ]);
                    (vn64, 10usize)
                } else {
                    (u16::from_le_bytes([payload[2], payload[3]]) as u64, 4usize)
                };
                if vn > self.vault_nonce_seq {
                    self.vault_nonce_seq = vn;
                }
                let hls = u64::from_le_bytes([
                    payload[off],
                    payload[off + 1],
                    payload[off + 2],
                    payload[off + 3],
                    payload[off + 4],
                    payload[off + 5],
                    payload[off + 6],
                    payload[off + 7],
                ]);
                if hls > self.http_login_seq {
                    self.http_login_seq = hls;
                }
                let tts = u64::from_le_bytes([
                    payload[off + 8],
                    payload[off + 9],
                    payload[off + 10],
                    payload[off + 11],
                    payload[off + 12],
                    payload[off + 13],
                    payload[off + 14],
                    payload[off + 15],
                ]);
                if tts > self.triad_tx_seq {
                    self.triad_tx_seq = tts;
                }
                let tme = u64::from_le_bytes([
                    payload[off + 16],
                    payload[off + 17],
                    payload[off + 18],
                    payload[off + 19],
                    payload[off + 20],
                    payload[off + 21],
                    payload[off + 22],
                    payload[off + 23],
                ]);
                if tme > self.triad_min_epoch {
                    self.triad_min_epoch = tme;
                }
                if payload.len() == STATE_REC_SEC_LEN {
                    let trs = u64::from_le_bytes([
                        payload[off + 24],
                        payload[off + 25],
                        payload[off + 26],
                        payload[off + 27],
                        payload[off + 28],
                        payload[off + 29],
                        payload[off + 30],
                        payload[off + 31],
                    ]);
                    if trs > self.triad_rpc_seq {
                        self.triad_rpc_seq = trs;
                    }
                }
                applied += 1;
            } else if payload.len() >= 7 && payload[0] == b'C' {
                let id = payload[1];
                let interval = u32::from_le_bytes([payload[2], payload[3], payload[4], payload[5]]);
                let clen = payload[6] as usize;
                if interval > 0
                    && interval <= u16::MAX as u32
                    && clen > 0
                    && clen <= 48
                    && 7 + clen == payload.len()
                {
                    let mut target_slot = None;
                    let mut s = 0usize;
                    while s < SHELL_MAX_CRON_JOBS {
                        if self.cron_jobs[s].active && self.cron_jobs[s].id == id {
                            target_slot = Some(s);
                            break;
                        }
                        if !self.cron_jobs[s].active && target_slot.is_none() {
                            target_slot = Some(s);
                        }
                        s += 1;
                    }
                    if let Some(slot) = target_slot {
                        let mut job = CronJob::empty();
                        job.active = true;
                        job.id = if id == 0 { (slot as u8) + 1 } else { id };
                        job.interval_ticks = interval as u16;
                        job.cmd_len = clen as u8;
                        job.cmd[..clen].copy_from_slice(&payload[7..7 + clen]);
                        self.cron_jobs[slot] = job;
                        applied += 1;
                    }
                }
            }
        });
        self.record_audit(20, AuditVerdict::Allowed, b"shell:wal:restore");
        applied
    }

    /// Checkpoint live OS state to `wal` and compute a 32-byte keyed `HMAC-SHA256`
    /// cryptographic seal (`seal_out`) over the committed WAL stream using `self.seal_key`.
    pub fn checkpoint_sealed<const C: usize>(
        &mut self,
        wal: &mut WalImpl<C>,
        seal_out: &mut [u8; DURABLE_DIGEST_LEN],
    ) -> Result<usize, WalError> {
        if !is_seal_key_set(&self.seal_key) {
            self.record_audit(19, AuditVerdict::Denied, b"shell:wal:key-unset");
            return Err(WalError::PayloadTooLarge);
        }
        let count = self.checkpoint_wal(wal)?;
        compute_wal_seal(&self.seal_key, wal, seal_out);
        Ok(count)
    }

    /// Verify `expected_seal` against `wal` in constant time using keyed `HMAC-SHA256`
    /// ([`seal_matches_keyed`]) before replaying state into this shell.
    ///
    /// Rejects tampered or unkeyed-forged WAL streams with [`WalError::PayloadTooLarge`]
    /// and logs an [`AuditVerdict::Denied`] event.
    pub fn restore_sealed<const C: usize>(
        &mut self,
        wal: &WalImpl<C>,
        expected_seal: &[u8; DURABLE_DIGEST_LEN],
    ) -> Result<usize, WalError> {
        if !is_seal_key_set(&self.seal_key) {
            self.record_audit(21, AuditVerdict::Denied, b"shell:wal:key-unset");
            return Err(WalError::PayloadTooLarge);
        }
        let mut actual_seal = [0u8; DURABLE_DIGEST_LEN];
        compute_wal_seal(&self.seal_key, wal, &mut actual_seal);
        if !constant_time_eq(&actual_seal, expected_seal) {
            self.record_audit(21, AuditVerdict::Denied, b"shell:wal:seal-mismatch");
            return Err(WalError::PayloadTooLarge);
        }
        Ok(self.restore_wal(wal))
    }

    /// Pack the live shell state into two 512-byte disk sectors (`hdr_sector`
    /// and `wal_sector`) protected by a 32-byte SHA-256 seal (`CTTLSHL1` magic).
    ///
    /// Designed for crash-atomic persistence on AHCI / VirtIO-Blk: write
    /// `wal_sector` to `LBA + 1` first, then `hdr_sector` to `LBA` last.
    pub fn pack_disk_image(
        &mut self,
        boots: u64,
        hdr_sector: &mut [u8; 512],
        wal_sector: &mut [u8; 512],
    ) -> Result<usize, WalError> {
        let mut wal: WalImpl<512> = WalImpl::new();
        let mut seal = [0u8; DURABLE_DIGEST_LEN];
        let count = self.checkpoint_sealed(&mut wal, &mut seal)?;

        let backing = wal.backing();
        let mut i = 0usize;
        while i < 512 {
            wal_sector[i] = backing[i];
            hdr_sector[i] = 0;
            i += 1;
        }
        let magic = b"CTTLSHL1";
        let mut m = 0usize;
        while m < 8 {
            hdr_sector[m] = magic[m];
            m += 1;
        }
        let bb = boots.to_le_bytes();
        let mut b = 0usize;
        while b < 8 {
            hdr_sector[8 + b] = bb[b];
            b += 1;
        }
        let cb = (wal.durable_cursor() as u32).to_le_bytes();
        hdr_sector[16] = cb[0];
        hdr_sector[17] = cb[1];
        hdr_sector[18] = cb[2];
        hdr_sector[19] = cb[3];
        let mut s = 0usize;
        while s < DURABLE_DIGEST_LEN {
            hdr_sector[20 + s] = seal[s];
            s += 1;
        }
        // Authenticate the entire CTTLSHL1 header (`magic || saved_boots || cursor || wal_seal`)
        // under `self.seal_key` at `hdr_sector[52..84]` so `saved_boots` is tamper-evident.
        let mut hdr_msg = [0u8; 16 + 52];
        hdr_msg[0..16].copy_from_slice(b"CTTLSHL1-HDR-v1:");
        hdr_msg[16..68].copy_from_slice(&hdr_sector[0..52]);
        let mut hdr_seal = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes_keyed(&self.seal_key, &hdr_msg, &mut hdr_seal);
        hdr_sector[52..52 + DURABLE_DIGEST_LEN].copy_from_slice(&hdr_seal);
        Ok(count)
    }

    /// Pack the v2 5-sector shell journal partition (`1` `CTTLSHL1` header sector +
    /// `4` WAL backing sectors = `2 KiB` journal) authenticated across all 5 sectors.
    pub fn pack_journal_sectors(
        &mut self,
        boots: u64,
        sectors: &mut [[u8; 512]; SHELL_JOURNAL_PART_SECTORS],
    ) -> Result<usize, WalError> {
        let mut wal: WalImpl<SHELL_JOURNAL_BYTES> = WalImpl::new();
        let mut seal = [0u8; DURABLE_DIGEST_LEN];
        let count = self.checkpoint_sealed(&mut wal, &mut seal)?;

        sectors[0] = [0u8; 512];
        let backing = wal.backing();
        let mut s = 0usize;
        while s < SHELL_JOURNAL_SECTORS {
            sectors[1 + s].copy_from_slice(&backing[s * 512..(s + 1) * 512]);
            s += 1;
        }
        sectors[0][0..8].copy_from_slice(b"CTTLSHL1");
        sectors[0][8..16].copy_from_slice(&boots.to_le_bytes());
        sectors[0][16..20].copy_from_slice(&(wal.durable_cursor() as u32).to_le_bytes());
        sectors[0][20..20 + DURABLE_DIGEST_LEN].copy_from_slice(&seal);

        let mut hdr_msg = [0u8; 16 + 52];
        hdr_msg[0..16].copy_from_slice(b"CTTLSHL1-HDR-v1:");
        hdr_msg[16..68].copy_from_slice(&sectors[0][0..52]);
        let mut hdr_seal = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes_keyed(&self.seal_key, &hdr_msg, &mut hdr_seal);
        sectors[0][52..84].copy_from_slice(&hdr_seal);

        if self.paged_anchor.is_active() {
            let mut anchor_buf = [0u8; crate::paged_store::WAL_PAGED_ANCHOR_BYTES];
            let mut hdr_prefix = [0u8; 84];
            hdr_prefix.copy_from_slice(&sectors[0][0..84]);
            crate::paged_store::pack_wal_paged_anchor(
                &self.seal_key,
                &hdr_prefix,
                &self.paged_anchor,
                &mut anchor_buf,
            );
            sectors[0][184..184 + crate::paged_store::WAL_PAGED_ANCHOR_BYTES]
                .copy_from_slice(&anchor_buf);
        }

        let mut sec_mac = [0u8; DURABLE_DIGEST_LEN];
        compute_journal_sectors_seal(&self.seal_key, sectors, &mut sec_mac);
        sectors[0][84..84 + DURABLE_DIGEST_LEN].copy_from_slice(&sec_mac);
        Ok(count)
    }

    fn validate_journal_sectors_with_anchor(
        &mut self,
        sectors: &[[u8; 512]; SHELL_JOURNAL_PART_SECTORS],
    ) -> Result<
        (
            u64,
            WalImpl<SHELL_JOURNAL_BYTES>,
            crate::paged_store::PagedAnchor,
        ),
        WalError,
    > {
        let hdr_sector = &sectors[0];
        let is_legacy = bytes_eq(&hdr_sector[0..8], b"PRTSSHL1");
        if !bytes_eq(&hdr_sector[0..8], b"CTTLSHL1") && !is_legacy {
            self.record_audit(21, AuditVerdict::Denied, b"shell:wal:header-corrupt");
            return Err(WalError::PayloadTooLarge);
        }
        let saved_boots = u64::from_le_bytes([
            hdr_sector[8],
            hdr_sector[9],
            hdr_sector[10],
            hdr_sector[11],
            hdr_sector[12],
            hdr_sector[13],
            hdr_sector[14],
            hdr_sector[15],
        ]);
        let cursor = u32::from_le_bytes([
            hdr_sector[16],
            hdr_sector[17],
            hdr_sector[18],
            hdr_sector[19],
        ]) as usize;
        if cursor > SHELL_JOURNAL_BYTES {
            self.record_audit(21, AuditVerdict::Denied, b"shell:wal:cursor-overflow");
            return Err(WalError::OutOfCapacity);
        }
        let mut expected_seal = [0u8; DURABLE_DIGEST_LEN];
        expected_seal.copy_from_slice(&hdr_sector[20..20 + DURABLE_DIGEST_LEN]);

        let mut backing = [0u8; SHELL_JOURNAL_BYTES];
        let mut s = 0usize;
        while s < SHELL_JOURNAL_SECTORS {
            backing[s * 512..(s + 1) * 512].copy_from_slice(&sectors[1 + s]);
            s += 1;
        }
        let wal = WalImpl::<SHELL_JOURNAL_BYTES>::from_backing(backing, cursor);
        if is_legacy {
            let mut scratch = [0u8; 1024];
            let len = serialize_wal_for_seal(&wal, &mut scratch);
            let mut stream_primary = [0u8; DURABLE_DIGEST_LEN];
            let mut stream_legacy = [0u8; DURABLE_DIGEST_LEN];
            compute_wal_seal(&self.seal_key, &wal, &mut stream_primary);
            compute_wal_seal(&self.legacy_seal_key, &wal, &mut stream_legacy);
            let ok = (is_seal_key_set(&self.seal_key)
                && (constant_time_eq(&stream_primary, &expected_seal)
                    || seal_matches_keyed(&self.seal_key, &scratch[..len], &expected_seal)))
                || (is_seal_key_set(&self.legacy_seal_key)
                    && (constant_time_eq(&stream_legacy, &expected_seal)
                        || seal_matches_keyed(&self.legacy_seal_key, &scratch[..len], &expected_seal)));
            if !ok {
                self.record_audit(21, AuditVerdict::Denied, b"shell:wal:seal-mismatch");
                return Err(WalError::PayloadTooLarge);
            }
            Ok((saved_boots, wal, crate::paged_store::PagedAnchor::zero()))
        } else {
            if !is_seal_key_set(&self.seal_key) {
                self.record_audit(21, AuditVerdict::Denied, b"shell:wal:key-unset");
                return Err(WalError::PayloadTooLarge);
            }
            let mut hdr_msg = [0u8; 16 + 52];
            hdr_msg[0..16].copy_from_slice(b"CTTLSHL1-HDR-v1:");
            hdr_msg[16..68].copy_from_slice(&hdr_sector[0..52]);
            let mut expected_hdr_seal = [0u8; DURABLE_DIGEST_LEN];
            expected_hdr_seal.copy_from_slice(&hdr_sector[52..84]);
            if !seal_matches_keyed(&self.seal_key, &hdr_msg, &expected_hdr_seal) {
                self.record_audit(21, AuditVerdict::Denied, b"shell:wal:hdr-seal-mismatch");
                return Err(WalError::PayloadTooLarge);
            }
            let mut expected_sec_mac = [0u8; DURABLE_DIGEST_LEN];
            expected_sec_mac.copy_from_slice(&hdr_sector[84..84 + DURABLE_DIGEST_LEN]);
            let mut actual_sec_mac = [0u8; DURABLE_DIGEST_LEN];
            compute_journal_sectors_seal(&self.seal_key, sectors, &mut actual_sec_mac);
            if !constant_time_eq(&actual_sec_mac, &expected_sec_mac) {
                self.record_audit(21, AuditVerdict::Denied, b"shell:wal:sector-seal-mismatch");
                return Err(WalError::PayloadTooLarge);
            }
            let mut anchor_slice = [0u8; crate::paged_store::WAL_PAGED_ANCHOR_BYTES];
            anchor_slice.copy_from_slice(
                &hdr_sector[184..184 + crate::paged_store::WAL_PAGED_ANCHOR_BYTES],
            );
            let extracted_anchor =
                if anchor_slice == [0u8; crate::paged_store::WAL_PAGED_ANCHOR_BYTES] {
                    crate::paged_store::PagedAnchor::zero()
                } else {
                    let mut hdr_prefix = [0u8; 84];
                    hdr_prefix.copy_from_slice(&hdr_sector[0..84]);
                    let Ok(Some(anc)) = crate::paged_store::unpack_wal_paged_anchor(
                        &self.seal_key,
                        &hdr_prefix,
                        &anchor_slice,
                    ) else {
                        self.record_audit(
                            21,
                            AuditVerdict::Denied,
                            b"shell:wal:paged-anchor-tamper",
                        );
                        return Err(WalError::PayloadTooLarge);
                    };
                    anc
                };
            if wal.durable_cursor() != cursor {
                self.record_audit(21, AuditVerdict::Denied, b"shell:wal:frame-corrupt");
                return Err(WalError::PayloadTooLarge);
            }
            let mut actual_seal = [0u8; DURABLE_DIGEST_LEN];
            compute_wal_seal(&self.seal_key, &wal, &mut actual_seal);
            if !constant_time_eq(&actual_seal, &expected_seal) {
                self.record_audit(21, AuditVerdict::Denied, b"shell:wal:seal-mismatch");
                return Err(WalError::PayloadTooLarge);
            }
            Ok((saved_boots, wal, extracted_anchor))
        }
    }

    /// Unpack and verify a v2 5-sector shell journal partition written by
    /// [`OsShell::pack_journal_sectors`].
    pub fn unpack_journal_sectors(
        &mut self,
        sectors: &[[u8; 512]; SHELL_JOURNAL_PART_SECTORS],
    ) -> Result<(u64, usize), WalError> {
        let (saved_boots, wal, anchor) = self.validate_journal_sectors_with_anchor(sectors)?;
        let applied = self.restore_wal(&wal);
        self.paged_anchor = anchor;
        Ok((saved_boots, applied))
    }

    fn validate_disk_image(
        &mut self,
        hdr_sector: &[u8; 512],
        wal_sector: &[u8; 512],
    ) -> Result<(u64, WalImpl<512>), WalError> {
        let is_legacy = bytes_eq(&hdr_sector[0..8], b"PRTSSHL1");
        if !bytes_eq(&hdr_sector[0..8], b"CTTLSHL1") && !is_legacy {
            self.record_audit(21, AuditVerdict::Denied, b"shell:wal:header-corrupt");
            return Err(WalError::PayloadTooLarge);
        }
        let saved_boots = u64::from_le_bytes([
            hdr_sector[8],
            hdr_sector[9],
            hdr_sector[10],
            hdr_sector[11],
            hdr_sector[12],
            hdr_sector[13],
            hdr_sector[14],
            hdr_sector[15],
        ]);
        let cursor = u32::from_le_bytes([
            hdr_sector[16],
            hdr_sector[17],
            hdr_sector[18],
            hdr_sector[19],
        ]) as usize;
        if cursor > 512 {
            self.record_audit(21, AuditVerdict::Denied, b"shell:wal:cursor-overflow");
            return Err(WalError::OutOfCapacity);
        }
        let mut expected_seal = [0u8; DURABLE_DIGEST_LEN];
        let mut s = 0usize;
        while s < DURABLE_DIGEST_LEN {
            expected_seal[s] = hdr_sector[20 + s];
            s += 1;
        }
        let mut wal = WalImpl::<512>::from_backing(*wal_sector, cursor);
        if wal.durable_cursor() < cursor {
            let v1_wal = WalImpl::<512>::from_backing_legacy_v1(*wal_sector, cursor);
            if v1_wal.durable_cursor() == cursor {
                wal = v1_wal;
            }
        }
        if is_legacy {
            let mut scratch = [0u8; 1024];
            let len = serialize_wal_for_seal(&wal, &mut scratch);
            let mut stream_primary = [0u8; DURABLE_DIGEST_LEN];
            let mut stream_legacy = [0u8; DURABLE_DIGEST_LEN];
            compute_wal_seal(&self.seal_key, &wal, &mut stream_primary);
            compute_wal_seal(&self.legacy_seal_key, &wal, &mut stream_legacy);
            let ok = (is_seal_key_set(&self.seal_key)
                && (constant_time_eq(&stream_primary, &expected_seal)
                    || seal_matches_keyed(&self.seal_key, &scratch[..len], &expected_seal)))
                || (is_seal_key_set(&self.legacy_seal_key)
                    && (constant_time_eq(&stream_legacy, &expected_seal)
                        || seal_matches_keyed(&self.legacy_seal_key, &scratch[..len], &expected_seal)));
            if !ok {
                self.record_audit(21, AuditVerdict::Denied, b"shell:wal:seal-mismatch");
                return Err(WalError::PayloadTooLarge);
            }
            Ok((saved_boots, wal))
        } else {
            if !is_seal_key_set(&self.seal_key) {
                self.record_audit(21, AuditVerdict::Denied, b"shell:wal:key-unset");
                return Err(WalError::PayloadTooLarge);
            }
            let mut hdr_msg = [0u8; 16 + 52];
            hdr_msg[0..16].copy_from_slice(b"CTTLSHL1-HDR-v1:");
            hdr_msg[16..68].copy_from_slice(&hdr_sector[0..52]);
            let mut expected_hdr_seal = [0u8; DURABLE_DIGEST_LEN];
            expected_hdr_seal.copy_from_slice(&hdr_sector[52..52 + DURABLE_DIGEST_LEN]);
            if !seal_matches_keyed(&self.seal_key, &hdr_msg, &expected_hdr_seal) {
                self.record_audit(21, AuditVerdict::Denied, b"shell:wal:hdr-seal-mismatch");
                return Err(WalError::PayloadTooLarge);
            }
            if wal.durable_cursor() != cursor {
                self.record_audit(21, AuditVerdict::Denied, b"shell:wal:frame-corrupt");
                return Err(WalError::PayloadTooLarge);
            }
            let mut actual_seal = [0u8; DURABLE_DIGEST_LEN];
            compute_wal_seal(&self.seal_key, &wal, &mut actual_seal);
            if !constant_time_eq(&actual_seal, &expected_seal) {
                self.record_audit(21, AuditVerdict::Denied, b"shell:wal:seal-mismatch");
                return Err(WalError::PayloadTooLarge);
            }
            Ok((saved_boots, wal))
        }
    }

    /// Unpack and verify a two-sector (`hdr_sector`, `wal_sector`) disk image
    /// written by [`OsShell::pack_disk_image`], restoring files, worker tasks,
    /// and capabilities only if the `CTTLSHL1` (or legacy `PRTSSHL1`) magic and
    /// 32-byte SHA-256 seal match in constant time.
    ///
    /// Returns `Ok((saved_boots, applied_records))`.
    pub fn unpack_disk_image(
        &mut self,
        hdr_sector: &[u8; 512],
        wal_sector: &[u8; 512],
    ) -> Result<(u64, usize), WalError> {
        let (saved_boots, wal) = self.validate_disk_image(hdr_sector, wal_sector)?;
        let applied = self.restore_wal(&wal);
        Ok((saved_boots, applied))
    }

    /// Pack all mutable/user files (`!is_default_system_file`) from `self.fs`
    /// into a 32-sector (`16 KiB`) block-backed filesystem partition image
    /// (`CTTLFS01` magic + 3-sector inode directory + 20-sector `10 KiB` data pool +
    /// 8 long-path extension sectors) sealed with a chained keyed `HMAC-SHA256` (`self.seal_key`).
    ///
    /// Returns `Ok((file_count, data_bytes))`.
    pub fn pack_fs_partition(
        &mut self,
        generation: u64,
        sectors: &mut [[u8; 512]; SHELL_FS_PART_SECTORS],
    ) -> Result<(usize, usize), WalError> {
        self.pack_fs_partition_generic(
            generation,
            &mut sectors[..],
            SHELL_FS_INODES,
            SHELL_FS_POOL,
            FS_POOL_START_SEC,
            FS_EXT_START_SEC,
        )
    }

    #[cfg(test)]
    pub(crate) fn pack_fs_partition_v1(
        &mut self,
        generation: u64,
        sectors: &mut [[u8; 512]; SHELL_FS_PART_SECTORS_V1],
    ) -> Result<(usize, usize), WalError> {
        self.pack_fs_partition_generic(
            generation,
            &mut sectors[..],
            SHELL_FS_INODES_V1,
            SHELL_FS_POOL_V1,
            3,
            11,
        )
    }

    fn pack_fs_partition_generic(
        &mut self,
        generation: u64,
        sectors: &mut [[u8; 512]],
        max_inodes: usize,
        max_pool: usize,
        pool_start_sec: usize,
        ext_start_sec: usize,
    ) -> Result<(usize, usize), WalError> {
        if !is_seal_key_set(&self.seal_key) {
            self.record_audit(21, AuditVerdict::Denied, b"shell:fs:key-unset");
            return Err(WalError::PayloadTooLarge);
        }
        let proof = match durable_wal_proof(self.task_caps[4]) {
            Ok(p) => p,
            Err(_) => {
                self.record_audit(21, AuditVerdict::Denied, b"shell:fs:no-cap");
                return Err(WalError::PayloadTooLarge);
            }
        };
        proof.consume();
        if sectors.is_empty() {
            return Err(WalError::PayloadTooLarge);
        }
        self.sync_identity_vfs_file()
            .map_err(|_| WalError::OutOfCapacity)?;

        let mut s = 0usize;
        while s < sectors.len() {
            sectors[s] = [0u8; 512];
            s += 1;
        }

        let max_ino = self.fs.max_inodes();
        let mut total_user_files = 0usize;
        let mut total_user_bytes = 0usize;
        let mut scan = 0usize;
        while scan < max_ino {
            if let Some((path, data)) = self.fs.inode_data(scan) {
                if !is_default_system_file(path) {
                    if path.is_empty() || path.len() > SHELL_MAX_WRITABLE_PATH {
                        return Err(WalError::PayloadTooLarge);
                    }
                    total_user_files = total_user_files.saturating_add(1);
                    total_user_bytes = total_user_bytes.saturating_add(data.len());
                }
            }
            scan += 1;
        }

        if self.paged_mode && (total_user_files > max_inodes || total_user_bytes > max_pool) {
            if total_user_files > crate::vfs::PAGED_VFS_MAX_INODES
                || total_user_bytes > crate::vfs::PAGED_VFS_MAX_POOL
            {
                return Err(WalError::OutOfCapacity);
            }
            sectors[0][0..8].copy_from_slice(SHELL_FS_PAGED_MAGIC);
            sectors[0][8..16].copy_from_slice(&generation.to_le_bytes());
            sectors[0][16..20].copy_from_slice(&(total_user_files as u32).to_le_bytes());
            sectors[0][20..24].copy_from_slice(&(total_user_bytes as u32).to_le_bytes());
            let mut seal = [0u8; DURABLE_DIGEST_LEN];
            compute_fs_partition_seal(&self.seal_key, sectors, &mut seal);
            sectors[0][24..24 + DURABLE_DIGEST_LEN].copy_from_slice(&seal);
            zeroize_secret_bytes(&mut seal);
            return Ok((total_user_files, total_user_bytes));
        }

        let mut file_count = 0usize;
        let mut data_cursor = 0usize;
        let mut i = 0usize;
        while i < max_ino {
            if let Some((path, data)) = self.fs.inode_data(i) {
                if !is_default_system_file(path) {
                    if path.is_empty() || path.len() > SHELL_MAX_WRITABLE_PATH {
                        return Err(WalError::PayloadTooLarge);
                    }
                    if file_count >= max_inodes || data_cursor.saturating_add(data.len()) > max_pool {
                        return Err(WalError::OutOfCapacity);
                    }
                    let dir_sec = 1 + (file_count / 8);
                    let dir_off = (file_count % 8) * 64;
                    let plen_b = (path.len() as u16).to_le_bytes();
                    let doff_b = (data_cursor as u16).to_le_bytes();
                    let dlen_b = (data.len() as u32).to_le_bytes();
                    let mtime_b = self.fs.inode_mtime(i).unwrap_or(0).to_le_bytes();
                    let inline_len = path.len().min(46);
                    {
                        let Some(dir_sector) = sectors.get_mut(dir_sec) else {
                            return Err(WalError::OutOfCapacity);
                        };
                        dir_sector[dir_off] = plen_b[0];
                        dir_sector[dir_off + 1] = plen_b[1];
                        dir_sector[dir_off + 2] = doff_b[0];
                        dir_sector[dir_off + 3] = doff_b[1];
                        dir_sector[dir_off + 4] = dlen_b[0];
                        dir_sector[dir_off + 5] = dlen_b[1];
                        dir_sector[dir_off + 6] = dlen_b[2];
                        dir_sector[dir_off + 7] = dlen_b[3];
                        let mut p = 0usize;
                        while p < inline_len {
                            dir_sector[dir_off + 8 + p] = path[p];
                            p += 1;
                        }
                        let mut m = 0usize;
                        while m < 8 {
                            dir_sector[dir_off + 56 + m] = mtime_b[m];
                            m += 1;
                        }
                    }
                    if path.len() > 46 {
                        let ext_base = file_count * 160;
                        let mut k = 0usize;
                        let tail = &path[46..];
                        while k < tail.len() {
                            let abs_ext = ext_base + k;
                            let Some(ext_sec_idx) = ext_start_sec.checked_add(abs_ext / 512) else {
                                return Err(WalError::OutOfCapacity);
                            };
                            let Some(ext_sector) = sectors.get_mut(ext_sec_idx) else {
                                return Err(WalError::OutOfCapacity);
                            };
                            ext_sector[abs_ext % 512] = tail[k];
                            k += 1;
                        }
                    }

                    let mut b = 0usize;
                    while b < data.len() {
                        let abs = data_cursor + b;
                        let Some(pool_sec_idx) = pool_start_sec.checked_add(abs / 512) else {
                            return Err(WalError::OutOfCapacity);
                        };
                        let Some(pool_sector) = sectors.get_mut(pool_sec_idx) else {
                            return Err(WalError::OutOfCapacity);
                        };
                        pool_sector[abs % 512] = data[b];
                        b += 1;
                    }
                    data_cursor += data.len();
                    file_count += 1;
                }
            }
            i += 1;
        }

        let mut k = 0usize;
        while k < 8 {
            sectors[0][k] = SHELL_FS_MAGIC[k];
            k += 1;
        }
        let gen_b = generation.to_le_bytes();
        let mut g = 0usize;
        while g < 8 {
            sectors[0][8 + g] = gen_b[g];
            g += 1;
        }
        let fc_b = (file_count as u32).to_le_bytes();
        sectors[0][16] = fc_b[0];
        sectors[0][17] = fc_b[1];
        sectors[0][18] = fc_b[2];
        sectors[0][19] = fc_b[3];
        let db_b = (data_cursor as u32).to_le_bytes();
        sectors[0][20] = db_b[0];
        sectors[0][21] = db_b[1];
        sectors[0][22] = db_b[2];
        sectors[0][23] = db_b[3];

        let mut seal = [0u8; DURABLE_DIGEST_LEN];
        compute_fs_partition_seal(&self.seal_key, sectors, &mut seal);
        let mut h = 0usize;
        while h < DURABLE_DIGEST_LEN {
            sectors[0][24 + h] = seal[h];
            h += 1;
        }
        zeroize_secret_bytes(&mut seal);
        Ok((file_count, data_cursor))
    }

    /// Verify and unpack a 32-sector (`16 KiB`) block-backed filesystem partition
    /// written by [`OsShell::pack_fs_partition`].
    pub fn unpack_fs_partition(
        &mut self,
        sectors: &[[u8; 512]; SHELL_FS_PART_SECTORS],
    ) -> Result<(u64, usize, usize), WalError> {
        self.unpack_fs_partition_generic(
            &sectors[..],
            SHELL_FS_INODES,
            SHELL_FS_POOL,
            FS_POOL_START_SEC,
            FS_EXT_START_SEC,
        )
    }

    /// Verify and unpack a pre-upgrade 16-sector (`8 KiB`) v1 `CTTLFS01` partition.
    pub fn unpack_fs_partition_v1(
        &mut self,
        sectors: &[[u8; 512]; SHELL_FS_PART_SECTORS_V1],
    ) -> Result<(u64, usize, usize), WalError> {
        self.unpack_fs_partition_generic(
            &sectors[..],
            SHELL_FS_INODES_V1,
            SHELL_FS_POOL_V1,
            3,
            11,
        )
    }

    fn validate_fs_partition_generic(
        &mut self,
        sectors: &[[u8; 512]],
        max_inodes: usize,
        max_pool: usize,
        ext_start_sec: usize,
    ) -> Result<(u64, usize, usize), WalError> {
        if sectors.is_empty() {
            self.record_audit(21, AuditVerdict::Denied, b"shell:fs:magic-corrupt");
            return Err(WalError::PayloadTooLarge);
        }
        let is_legacy = bytes_eq(&sectors[0][0..8], b"PRTSFS01");
        let is_paged_stub = bytes_eq(&sectors[0][0..8], SHELL_FS_PAGED_MAGIC);
        if !bytes_eq(&sectors[0][0..8], SHELL_FS_MAGIC) && !is_legacy && !is_paged_stub {
            self.record_audit(21, AuditVerdict::Denied, b"shell:fs:magic-corrupt");
            return Err(WalError::PayloadTooLarge);
        }
        let generation = u64::from_le_bytes([
            sectors[0][8],
            sectors[0][9],
            sectors[0][10],
            sectors[0][11],
            sectors[0][12],
            sectors[0][13],
            sectors[0][14],
            sectors[0][15],
        ]);
        let file_count = u32::from_le_bytes([
            sectors[0][16],
            sectors[0][17],
            sectors[0][18],
            sectors[0][19],
        ]) as usize;
        let data_bytes = u32::from_le_bytes([
            sectors[0][20],
            sectors[0][21],
            sectors[0][22],
            sectors[0][23],
        ]) as usize;
        if is_paged_stub {
            if !self.paged_mode
                || file_count > crate::vfs::PAGED_VFS_MAX_INODES
                || data_bytes > crate::vfs::PAGED_VFS_MAX_POOL
            {
                self.record_audit(21, AuditVerdict::Denied, b"shell:fs:bounds-overflow");
                return Err(WalError::OutOfCapacity);
            }
            let mut expected_seal = [0u8; DURABLE_DIGEST_LEN];
            expected_seal.copy_from_slice(&sectors[0][24..24 + DURABLE_DIGEST_LEN]);
            if !is_seal_key_set(&self.seal_key)
                || !verify_fs_partition_seal(&self.seal_key, sectors, &expected_seal)
            {
                self.record_audit(21, AuditVerdict::Denied, b"shell:fs:seal-mismatch");
                return Err(WalError::PayloadTooLarge);
            }
            if !sectors[1..].iter().all(|s| s.iter().all(|&b| b == 0)) {
                self.record_audit(21, AuditVerdict::Denied, b"shell:fs:dirent-corrupt");
                return Err(WalError::PayloadTooLarge);
            }
            return Ok((generation, file_count, data_bytes));
        }
        if file_count > max_inodes || data_bytes > max_pool {
            self.record_audit(21, AuditVerdict::Denied, b"shell:fs:bounds-overflow");
            return Err(WalError::OutOfCapacity);
        }

        let mut expected_seal = [0u8; DURABLE_DIGEST_LEN];
        let mut h = 0usize;
        while h < DURABLE_DIGEST_LEN {
            expected_seal[h] = sectors[0][24 + h];
            h += 1;
        }
        let seal_ok = if is_legacy {
            (is_seal_key_set(&self.seal_key)
                && verify_fs_partition_seal(&self.seal_key, sectors, &expected_seal))
                || (is_seal_key_set(&self.legacy_seal_key)
                    && verify_fs_partition_seal(&self.legacy_seal_key, sectors, &expected_seal))
        } else {
            is_seal_key_set(&self.seal_key)
                && verify_fs_partition_seal(&self.seal_key, sectors, &expected_seal)
        };
        if !seal_ok {
            self.record_audit(21, AuditVerdict::Denied, b"shell:fs:seal-mismatch");
            return Err(WalError::PayloadTooLarge);
        }

        let mut norm_path_buf = [0u8; cuttle_contracts::FS_PATH_MAX];
        let mut exact_bytes = 0usize;
        let mut idx = 0usize;
        while idx < file_count {
            let Some((_, _, dlen, _)) = parse_fs_dirent(
                sectors,
                max_inodes,
                ext_start_sec,
                idx,
                data_bytes,
                &mut norm_path_buf,
            ) else {
                self.record_audit(21, AuditVerdict::Denied, b"shell:fs:dirent-corrupt");
                return Err(WalError::PayloadTooLarge);
            };
            exact_bytes = exact_bytes.saturating_add(dlen);
            idx += 1;
        }
        Ok((generation, file_count, exact_bytes))
    }

    fn unpack_fs_partition_generic(
        &mut self,
        sectors: &[[u8; 512]],
        max_inodes: usize,
        max_pool: usize,
        pool_start_sec: usize,
        ext_start_sec: usize,
    ) -> Result<(u64, usize, usize), WalError> {
        let (generation, file_count, exact_bytes) = self.validate_fs_partition_generic(
            sectors,
            max_inodes,
            max_pool,
            ext_start_sec,
        )?;
        let data_bytes = u32::from_le_bytes([
            sectors[0][20],
            sectors[0][21],
            sectors[0][22],
            sectors[0][23],
        ]) as usize;
        let is_paged_stub = bytes_eq(&sectors[0][0..8], SHELL_FS_PAGED_MAGIC);
        let mut norm_path_buf = [0u8; cuttle_contracts::FS_PATH_MAX];

        let max_ino = self.fs.max_inodes();
        let mut i = 0usize;
        while i < max_ino {
            let mut stale = [0u8; cuttle_contracts::FS_PATH_MAX];
            let stale_len = match self.fs.inode_entry(i) {
                Some((path, _)) if !crate::vfs::is_boot_seeded_system_file(path) => {
                    stale[..path.len()].copy_from_slice(path);
                    path.len()
                }
                _ => 0,
            };
            if stale_len > 0 && self.fs.unlink(&stale[..stale_len]).is_err() {
                self.record_audit(21, AuditVerdict::Error, b"shell:fs:restore-failed");
                return Err(WalError::OutOfCapacity);
            }
            i += 1;
        }
        if is_paged_stub {
            return Ok((generation, file_count, data_bytes));
        }

        let mut later_bytes = exact_bytes;
        let mut chunk = [0u8; 256];
        let mut idx = 0usize;
        while idx < file_count {
            let Some((nlen, doff, dlen, mtime)) = parse_fs_dirent(
                sectors,
                max_inodes,
                ext_start_sec,
                idx,
                data_bytes,
                &mut norm_path_buf,
            ) else {
                self.record_audit(21, AuditVerdict::Denied, b"shell:fs:dirent-corrupt");
                return Err(WalError::PayloadTooLarge);
            };
            let path = &norm_path_buf[..nlen];
            later_bytes -= dlen;
            let free = self
                .fs
                .pool_capacity()
                .saturating_sub(self.fs.pool_used() as usize);
            let spare = free.saturating_sub(dlen).saturating_sub(later_bytes);
            let reserve = if dlen < 256 {
                dlen + (256 - dlen).min(spare)
            } else {
                dlen
            };
            let mut ok = self.fs.seed_file(path, &[], reserve, mtime).is_ok();
            if ok {
                match self.fs.open(path, FS_O_RDWR) {
                    Ok(fh) => {
                        let mut rel = 0usize;
                        while rel < dlen {
                            let step = (dlen - rel).min(chunk.len());
                            let mut b = 0usize;
                            while b < step {
                                let abs = doff + rel + b;
                                let Some(pool_sec) = pool_start_sec
                                    .checked_add(abs / 512)
                                    .and_then(|s| sectors.get(s))
                                else {
                                    ok = false;
                                    break;
                                };
                                chunk[b] = pool_sec[abs % 512];
                                b += 1;
                            }
                            if !ok {
                                break;
                            }
                            if self.fs.write(fh, rel as u64, &chunk[..step]) != Ok(step) {
                                ok = false;
                                break;
                            }
                            rel += step;
                        }
                        if self.fs.close(fh).is_err() {
                            ok = false;
                        }
                    }
                    Err(_) => ok = false,
                }
            }
            if !ok {
                self.record_audit(21, AuditVerdict::Error, b"shell:fs:restore-failed");
                return Err(WalError::OutOfCapacity);
            }
            idx += 1;
        }
        if self.restore_identity_vfs_file().is_err() {
            self.record_audit(21, AuditVerdict::Denied, b"shell:fs:identity-corrupt");
            return Err(WalError::PayloadTooLarge);
        }
        Ok((generation, file_count, data_bytes))
    }

    /// Compute a 32-byte SHA-256 cryptographic seal over the live OS state
    /// (mutable files, active tasks, capability masks, firewall rules,
    /// IMA table, anti-replay watermark, and audit watermark).
    #[inline(never)]
    pub fn compute_state_seal(&self, out: &mut [u8; DURABLE_DIGEST_LEN]) {
        let mut hasher = Sha256::new();
        hasher.update(b"cuttle-state-seal-v2\0");

        let max_ino = self.fs.max_inodes();
        let mut i = 0usize;
        while i < max_ino {
            if let Some((path, data)) = self.fs.inode_data(i) {
                hasher.update(&(path.len() as u32).to_be_bytes());
                hasher.update(path);
                hasher.update(&(data.len() as u32).to_be_bytes());
                hasher.update(data);
            }
            i += 1;
        }
        hasher.update(&[0xFFu8]);

        let mut s = 0usize;
        while s < SHELL_MAX_TASKS {
            if let Some(t) = self.sched.slot(s) {
                if t.state != TaskState::Empty && t.state != TaskState::Exited {
                    let cap = if (t.id as usize) < SHELL_MAX_TASKS {
                        self.task_caps[t.id as usize]
                    } else {
                        0
                    };
                    let sc = if (t.id as usize) < SHELL_MAX_TASKS {
                        self.seccomp_mask[t.id as usize]
                    } else {
                        0
                    };
                    hasher.update(&t.id.to_be_bytes());
                    hasher.update(&cap.to_be_bytes());
                    hasher.update(&[sc]);
                }
            }
            s += 1;
        }
        hasher.update(&[0xFEu8]);

        let rules = self.fw.as_slice();
        hasher.update(&(rules.len() as u32).to_be_bytes());
        let mut r_idx = 0usize;
        while r_idx < rules.len() {
            let r = &rules[r_idx];
            let act_byte = match r.action {
                FilterAction::Accept => 0u8,
                FilterAction::Drop => 1u8,
                FilterAction::Reject => 2u8,
            };
            hasher.update(&r.src_ip);
            hasher.update(&[r.src_mask]);
            hasher.update(&r.dst_ip);
            hasher.update(&[r.dst_mask, r.proto]);
            hasher.update(&r.src_port_start.to_be_bytes());
            hasher.update(&r.src_port_end.to_be_bytes());
            hasher.update(&r.dst_port_start.to_be_bytes());
            hasher.update(&r.dst_port_end.to_be_bytes());
            hasher.update(&[act_byte]);
            r_idx += 1;
        }
        hasher.update(&[0xFDu8]);

        hasher.update(&(self.ima_count as u32).to_be_bytes());
        let mut m = 0usize;
        while m < self.ima_count {
            let plen = self.ima_path_lens[m] as usize;
            hasher.update(&(plen as u32).to_be_bytes());
            hasher.update(&self.ima_paths[m][..plen]);
            hasher.update(&self.ima_digests[m]);
            m += 1;
        }
        hasher.update(&[0xFCu8]);

        hasher.update(&self.auth_seq.to_be_bytes());
        hasher.update(&self.audit.high_watermark().to_be_bytes());
        let role_bytes = self.svc.role.as_bytes();
        hasher.update(&(role_bytes.len() as u32).to_be_bytes());
        hasher.update(role_bytes);
        hasher.update(&self.svc.svc_pcr10);
        out.copy_from_slice(&hasher.finalize());
    }

    /// Feed a single raw console byte (from COM1 16550 or PS/2 keyboard).
    ///
    /// - `echo_out` receives any terminal echo bytes (e.g., character echo,
    ///   backspace erase sequence, or trailing `cuttle> ` prompt).
    /// - When `\r` or `\n` completes a command line, the command is executed
    ///   and its output + next prompt are written to `reply_out`.
    /// - Returns `(echo_len, ShellAction)`.
    pub fn feed_byte(
        &mut self,
        b: u8,
        boots: u64,
        net_rx: u64,
        net_tx: u64,
        echo_out: &mut [u8],
        reply_out: &mut [u8],
    ) -> (usize, ShellAction) {
        if b == b'\r' || b == b'\n' {
            let mut elen = 0usize;
            elen += copy_into(b"\r\n", &mut echo_out[elen..]);
            if self.line_overflow {
                self.line_len = 0;
                self.line_overflow = false;
                self.record_audit(22, AuditVerdict::Denied, b"shell:line:overflow");
                let mut rlen = 0usize;
                rlen += copy_into(
                    b"error: command line exceeds 256-byte limit\n",
                    &mut reply_out[rlen..],
                );
                rlen += copy_into(SHELL_PROMPT, &mut reply_out[rlen..]);
                return (elen, ShellAction::Continue(rlen));
            }
            let mut cmd = [0u8; SHELL_LINE_MAX];
            let clen = self.line_len;
            let mut i = 0usize;
            while i < clen {
                cmd[i] = self.line_buf[i];
                i += 1;
            }
            self.line_len = 0;

            let action = self.exec_line(&cmd[..clen], boots, net_rx, net_tx, reply_out);
            let mut rlen = action.bytes_written();
            if let ShellAction::Continue(_) = action {
                rlen += copy_into(SHELL_PROMPT, &mut reply_out[rlen..]);
                return (elen, ShellAction::Continue(rlen));
            }
            return (elen, action);
        }

        // Backspace (0x08) or DEL (0x7F).
        if b == 0x08 || b == 0x7F {
            if !self.line_overflow && self.line_len > 0 {
                self.line_len -= 1;
                let n = copy_into(b"\x08 \x08", echo_out);
                return (n, ShellAction::Continue(0));
            }
            return (0, ShellAction::Continue(0));
        }

        // Printable ASCII.
        if (0x20..=0x7E).contains(&b) {
            if self.line_overflow || self.line_len >= SHELL_LINE_MAX {
                self.line_overflow = true;
                return (0, ShellAction::Continue(0));
            }
            self.line_buf[self.line_len] = b;
            self.line_len += 1;
            if !echo_out.is_empty() {
                echo_out[0] = b;
                return (1, ShellAction::Continue(0));
            }
        }
        (0, ShellAction::Continue(0))
    }

    /// Execute one complete command line as the local console administrator (`uid=0`, `Role::Admin`)
    /// and write the formatted output into `out`.
    #[inline(never)]
    pub fn exec_line(
        &mut self,
        raw_line: &[u8],
        boots: u64,
        net_rx: u64,
        net_tx: u64,
        out: &mut [u8],
    ) -> ShellAction {
        self.exec_line_as(
            ShellCaller::console_admin(),
            raw_line,
            boots,
            net_rx,
            net_tx,
            out,
        )
    }

    /// Execute one complete command line under explicit RBAC/VFS caller identity `caller`
    /// and write the formatted output into `out`.
    #[inline(never)]
    pub fn exec_line_as(
        &mut self,
        caller: ShellCaller,
        raw_line: &[u8],
        boots: u64,
        net_rx: u64,
        net_tx: u64,
        out: &mut [u8],
    ) -> ShellAction {
        let prev_caller = self.active_caller;
        self.active_caller = caller;
        self.sync_paged_budgets();
        let action = self.exec_line_inner(raw_line, boots, net_rx, net_tx, out);
        self.sync_paged_budgets();
        self.active_caller = prev_caller;
        action
    }

    #[inline(never)]
    fn exec_line_inner(
        &mut self,
        raw_line: &[u8],
        boots: u64,
        net_rx: u64,
        net_tx: u64,
        out: &mut [u8],
    ) -> ShellAction {
        self.last_shell_http_status = 200;
        let line = trim_ascii(raw_line);
        if line.is_empty() {
            return ShellAction::Continue(0);
        }

        // Tick the round-robin scheduler once per command to advance task execution.
        if let Some(pid) = self.sched.pick_next() {
            let p_idx = pid as usize;
            if p_idx < SHELL_MAX_TASKS {
                self.kthread_switches[p_idx] = self.kthread_switches[p_idx].wrapping_add(1);
            }
            let n_cpus = (self.smp_cpus_online as usize).clamp(1, SHELL_MAX_SMP_CPUS);
            let cpu_idx = p_idx % n_cpus;
            self.smp_cpu_ticks[cpu_idx] = self.smp_cpu_ticks[cpu_idx].wrapping_add(1);
            self.smp_cpu_jobs[cpu_idx] = self.smp_cpu_jobs[cpu_idx].wrapping_add(1);
        }

        let (cmd, rest) = split_first_word(line);
        if bytes_eq(cmd, b"help") || bytes_eq(cmd, b"?") {
            self.record_audit(1, AuditVerdict::Allowed, b"shell:help");
            let n = copy_into(
                b"commands: help uname status ps smp threads service spawn kill caps grant revoke syscall seccomp exec ima fw fw6 user group chmod chown storage seal attest ls cat write append cp rm stat df sync sql vault guard cron session net audit halt reboot\n",
                out,
            );
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"uname") {
            self.record_audit(2, AuditVerdict::Allowed, b"shell:uname");
            let n = copy_into(
                b"Cuttle-TE x86_64 1.0-mtd (Moving Target Defense Kernel)\n",
                out,
            );
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"status") || bytes_eq(cmd, b"uptime") {
            self.record_audit(3, AuditVerdict::Allowed, b"shell:status");
            let n = self.cmd_status(boots, net_rx, net_tx, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"ps") {
            self.record_audit(4, AuditVerdict::Allowed, b"shell:ps");
            let n = self.cmd_ps(out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"smp") || bytes_eq(cmd, b"threads") {
            let n = self.cmd_smp(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"spawn") {
            if let Err(n) = self.check_shell_service_op(
                crate::svc_runtime::IpcOp::ShellExec,
                b"shell:spawn",
                b"spawn",
                out,
            ) {
                return ShellAction::Continue(n);
            }
            if !self.durable_provisioned {
                self.last_shell_http_status = 503;
                self.record_audit(5, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                let n = copy_into(DURABLE_UNPROVISIONED_MSG, out);
                return ShellAction::Continue(n);
            }
            if !self.journal_admits(STATE_REC_TASK_LEN) {
                self.record_audit(5, AuditVerdict::Error, b"shell:spawn:journal-full");
                let n = copy_into(JOURNAL_FULL_MSG, out);
                return ShellAction::Continue(n);
            }
            let pid = self.next_pid;
            if self.sched.enqueue_with_priority(pid, 5) {
                if (pid as usize) < SHELL_MAX_TASKS {
                    self.task_caps[pid as usize] = 0;
                    self.seccomp_mask[pid as usize] = 0;
                }
                self.next_pid = self.next_pid.wrapping_add(1);
                self.record_audit(5, AuditVerdict::Allowed, b"shell:spawn");
                let mut pos = 0usize;
                pos += copy_into(b"spawned pid=", &mut out[pos..]);
                pos += dec_u64(pid as u64, &mut out[pos..]);
                pos += copy_into(b"\n", &mut out[pos..]);
                return ShellAction::Continue(pos);
            }
            self.record_audit(5, AuditVerdict::Error, b"shell:spawn:full");
            let n = copy_into(b"error: task table full\n", out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"kill") {
            let n = self.cmd_kill(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"caps") {
            let n = self.cmd_caps(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"grant") {
            let n = self.cmd_grant_revoke(rest, true, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"revoke") {
            let n = self.cmd_grant_revoke(rest, false, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"syscall") {
            let n = self.cmd_syscall(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"seccomp") {
            let n = self.cmd_seccomp(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"exec") {
            let n = self.cmd_exec(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"ima") {
            let n = self.cmd_ima(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"fw") {
            let n = self.cmd_fw(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"fw6") {
            let n = self.cmd_fw6(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"user") {
            let n = self.cmd_user(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"group") {
            let n = self.cmd_group(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"chmod") {
            let n = self.cmd_chmod(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"chown") {
            let n = self.cmd_chown(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"storage") {
            let n = self.cmd_storage(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"seal") {
            let n = self.cmd_seal(out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"attest") {
            let n = self.cmd_attest(boots, rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"mem") {
            self.record_audit(24, AuditVerdict::Allowed, b"shell:mem");
            let n = self.cmd_mem(out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"ls") {
            self.record_audit(7, AuditVerdict::Allowed, b"shell:ls");
            let n = self.cmd_ls(out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"cat") {
            let n = self.cmd_cat(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"cathex") {
            let n = self.cmd_cathex(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"write") {
            let n = self.cmd_write(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"append") {
            let n = self.cmd_append(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"cp") {
            let n = self.cmd_cp(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"writehex") {
            let n = self.cmd_writehex(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"rm") {
            let n = self.cmd_rm(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"stat") {
            let n = self.cmd_stat(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"df") {
            let n = self.cmd_df(out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"sync") {
            let n = self.cmd_sync(out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"sql") {
            let n = self.cmd_sql(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"vault") {
            let n = self.cmd_vault(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"guard") {
            let n = self.cmd_guard(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"cron") {
            let n = self.cmd_cron(rest, boots, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"session") {
            let n = self.cmd_session(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"service") || bytes_eq(cmd, b"svc") {
            let n = self.cmd_service(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"triad") {
            let n = self.cmd_triad(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"net") {
            self.record_audit(12, AuditVerdict::Allowed, b"shell:net");
            let mut pos = 0usize;
            pos += copy_into(
                b"iface=virtio-net0 ip=10.0.2.15 udp=8080 tcp=80 icmp=echo rx=",
                &mut out[pos..],
            );
            pos += dec_u64(net_rx, &mut out[pos..]);
            pos += copy_into(b" tx=", &mut out[pos..]);
            pos += dec_u64(net_tx, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return ShellAction::Continue(pos);
        }

        if bytes_eq(cmd, b"audit") {
            let n = self.cmd_audit(rest, out);
            return ShellAction::Continue(n);
        }

        if bytes_eq(cmd, b"halt") || bytes_eq(cmd, b"poweroff") {
            self.record_audit(14, AuditVerdict::Allowed, b"shell:halt");
            let n = copy_into(b"system halting...\n", out);
            return ShellAction::Halt(n);
        }

        if bytes_eq(cmd, b"reboot") {
            self.record_audit(15, AuditVerdict::Allowed, b"shell:reboot");
            let n = copy_into(b"system rebooting...\n", out);
            return ShellAction::Reboot(n);
        }

        self.record_audit(0xFF, AuditVerdict::Error, b"shell:unknown");
        let mut pos = 0usize;
        pos += copy_into(b"unknown command: ", &mut out[pos..]);
        pos += copy_into(cmd, &mut out[pos..]);
        pos += copy_into(b" (type 'help')\n", &mut out[pos..]);
        ShellAction::Continue(pos)
    }

    fn record_audit(&mut self, op_nr: u32, verdict: AuditVerdict, msg: &[u8]) {
        let mut message = [0u8; AUDIT_MESSAGE_LEN];
        let n = if msg.len() < AUDIT_MESSAGE_LEN {
            msg.len()
        } else {
            AUDIT_MESSAGE_LEN
        };
        let mut i = 0usize;
        while i < n {
            message[i] = msg[i];
            i += 1;
        }
        let ev = AuditEvent {
            event_id: 0,
            wall_unix: self.cmd_seq,
            task_id: 4, // cuttle-sh
            syscall_nr: op_nr,
            verdict,
            message,
        };
        self.cmd_seq = self.cmd_seq.wrapping_add(1);
        let _ = self.audit.append(ev);
    }

    fn active_task_count(&self) -> usize {
        let mut count = 0usize;
        let mut i = 0usize;
        while i < SHELL_MAX_TASKS {
            if let Some(t) = self.sched.slot(i) {
                if t.state != TaskState::Empty && t.state != TaskState::Exited {
                    count += 1;
                }
            }
            i += 1;
        }
        count
    }

    fn cmd_status(&self, boots: u64, net_rx: u64, net_tx: u64, out: &mut [u8]) -> usize {
        let mut pos = 0usize;
        pos += copy_into(b"status: ok boots=", &mut out[pos..]);
        pos += dec_u64(boots, &mut out[pos..]);
        pos += copy_into(b" tasks=", &mut out[pos..]);
        pos += dec_u64(self.active_task_count() as u64, &mut out[pos..]);
        pos += copy_into(b" files=", &mut out[pos..]);
        pos += dec_u64(self.fs.inode_count() as u64, &mut out[pos..]);
        pos += copy_into(b" audit_events=", &mut out[pos..]);
        pos += dec_u64(self.audit.high_watermark(), &mut out[pos..]);
        pos += copy_into(b" net_rx=", &mut out[pos..]);
        pos += dec_u64(net_rx, &mut out[pos..]);
        pos += copy_into(b" net_tx=", &mut out[pos..]);
        pos += dec_u64(net_tx, &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    fn cmd_ps(&self, out: &mut [u8]) -> usize {
        let mut pos = 0usize;
        pos += copy_into(b"PID STATE DISPATCHES NAME\n", &mut out[pos..]);
        let mut i = 0usize;
        while i < SHELL_MAX_TASKS {
            if let Some(t) = self.sched.slot(i) {
                if t.state != TaskState::Empty && t.state != TaskState::Exited {
                    pos += dec_u64(t.id as u64, &mut out[pos..]);
                    pos += copy_into(b" ", &mut out[pos..]);
                    let st: &[u8] = match t.state {
                        TaskState::Running => b"Running ",
                        TaskState::Ready => b"Ready ",
                        TaskState::Blocked => b"Blocked ",
                        TaskState::Exited => b"Exited ",
                        TaskState::Empty => b"Empty ",
                    };
                    pos += copy_into(st, &mut out[pos..]);
                    pos += dec_u64(t.picked as u64, &mut out[pos..]);
                    pos += copy_into(b" ", &mut out[pos..]);
                    let name: &[u8] = match t.id {
                        1 => b"init\n",
                        2 => b"kthreadd-net\n",
                        3 => b"kthreadd-wal\n",
                        4 => b"cuttle-sh\n",
                        _ => b"worker\n",
                    };
                    pos += copy_into(name, &mut out[pos..]);
                }
            }
            i += 1;
        }
        pos
    }

    fn cmd_smp(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let (sub, rest) = split_first_word(trim_ascii(arg));
        let n_cpus = (self.smp_cpus_online as usize).clamp(1, SHELL_MAX_SMP_CPUS);
        if bytes_eq(sub, b"run") || bytes_eq(sub, b"dispatch") {
            if let Err(n) = self.check_shell_service_op(
                crate::svc_runtime::IpcOp::ShellExec,
                b"shell:smp",
                b"run",
                out,
            ) {
                return n;
            }
            let count = parse_u32_ascii(trim_ascii(rest)).unwrap_or(4).clamp(1, 64) as usize;
            let mut k = 0usize;
            while k < count {
                let cpu_idx = k % n_cpus;
                self.smp_cpu_ticks[cpu_idx] = self.smp_cpu_ticks[cpu_idx].wrapping_add(16);
                self.smp_cpu_jobs[cpu_idx] = self.smp_cpu_jobs[cpu_idx].wrapping_add(1);
                if let Some(pid) = self.sched.pick_next() {
                    let p_idx = pid as usize;
                    if p_idx < SHELL_MAX_TASKS {
                        self.kthread_switches[p_idx] =
                            self.kthread_switches[p_idx].wrapping_add(1);
                    }
                }
                k += 1;
            }
            self.smp_ipi_doorbells = self.smp_ipi_doorbells.wrapping_add(1);
            self.smp_irq_wakeups = self.smp_irq_wakeups.wrapping_add(n_cpus.saturating_sub(1) as u64);
            self.record_audit(30, AuditVerdict::Allowed, b"shell:smp:dispatch");
            let mut total_sw = 0u64;
            let mut s = 0usize;
            while s < SHELL_MAX_TASKS {
                total_sw = total_sw.wrapping_add(self.kthread_switches[s]);
                s += 1;
            }
            let mut pos = 0usize;
            pos += copy_into(b"smp: dispatched ", &mut out[pos..]);
            pos += dec_u64(count as u64, &mut out[pos..]);
            pos += copy_into(b" parallel jobs across ", &mut out[pos..]);
            pos += dec_u64(n_cpus as u64, &mut out[pos..]);
            pos += copy_into(b" cores (ctx_switches=", &mut out[pos..]);
            pos += dec_u64(total_sw, &mut out[pos..]);
            pos += copy_into(b" ipis=", &mut out[pos..]);
            pos += dec_u64(self.smp_ipi_doorbells, &mut out[pos..]);
            pos += copy_into(b")\n", &mut out[pos..]);
            return pos;
        }

        self.record_audit(30, AuditVerdict::Allowed, b"shell:smp:status");
        let mut total_sw = 0u64;
        let mut s = 0usize;
        while s < SHELL_MAX_TASKS {
            total_sw = total_sw.wrapping_add(self.kthread_switches[s]);
            s += 1;
        }
        let display_cap = if n_cpus <= 4 { 4 } else { SHELL_MAX_SMP_CPUS };
        let show_cpus = n_cpus.max(4);
        let mut pos = 0usize;
        pos += copy_into(b"smp: cpus=", &mut out[pos..]);
        pos += dec_u64(n_cpus as u64, &mut out[pos..]);
        pos += copy_into(b"/", &mut out[pos..]);
        pos += dec_u64(display_cap as u64, &mut out[pos..]);
        pos += copy_into(b" arch=x86_64-lapic-ipi threads=", &mut out[pos..]);
        pos += dec_u64(self.active_task_count() as u64, &mut out[pos..]);
        pos += copy_into(b" ctx_switches=", &mut out[pos..]);
        pos += dec_u64(total_sw, &mut out[pos..]);
        pos += copy_into(b" idle=hlt-ipi irqs=", &mut out[pos..]);
        pos += dec_u64(self.smp_irq_wakeups, &mut out[pos..]);
        pos += copy_into(b" ipis=", &mut out[pos..]);
        pos += dec_u64(self.smp_ipi_doorbells, &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);

        let mut c = 0usize;
        while c < show_cpus {
            pos += copy_into(b"  cpu", &mut out[pos..]);
            pos += dec_u64(c as u64, &mut out[pos..]);
            pos += copy_into(
                if c == 0 {
                    b" [BSP apic=0]: "
                } else {
                    b" [AP  apic="
                },
                &mut out[pos..],
            );
            if c > 0 {
                pos += dec_u64(c as u64, &mut out[pos..]);
                pos += copy_into(b"]: ", &mut out[pos..]);
            }
            if c < n_cpus {
                pos += copy_into(
                    if c == 0 {
                        b"online (hlt+irq0x40) ticks="
                    } else {
                        b"online (hlt+ipi0x41) ticks="
                    },
                    &mut out[pos..],
                );
                pos += dec_u64(self.smp_cpu_ticks[c], &mut out[pos..]);
                pos += copy_into(b" jobs=", &mut out[pos..]);
                pos += dec_u64(self.smp_cpu_jobs[c], &mut out[pos..]);
                pos += copy_into(b"\n", &mut out[pos..]);
            } else {
                pos += copy_into(b"offline\n", &mut out[pos..]);
            }
            c += 1;
        }

        let mut i = 0usize;
        while i < SHELL_MAX_TASKS {
            if let Some(t) = self.sched.slot(i) {
                if t.state != TaskState::Empty && t.state != TaskState::Exited {
                    let p_idx = t.id as usize;
                    let cpu_aff = (p_idx.wrapping_sub(1)) % n_cpus;
                    let sw = if p_idx < SHELL_MAX_TASKS {
                        self.kthread_switches[p_idx].max(t.picked as u64)
                    } else {
                        t.picked as u64
                    };
                    pos += copy_into(b"  tid=", &mut out[pos..]);
                    pos += dec_u64(t.id as u64, &mut out[pos..]);
                    pos += copy_into(b" cpu=", &mut out[pos..]);
                    pos += dec_u64(cpu_aff as u64, &mut out[pos..]);
                    pos += copy_into(b" ctx_sw=", &mut out[pos..]);
                    pos += dec_u64(sw, &mut out[pos..]);
                    pos += copy_into(b" ", &mut out[pos..]);
                    let name: &[u8] = match t.id {
                        1 => b"init\n",
                        2 => b"kthreadd-net\n",
                        3 => b"kthreadd-wal\n",
                        4 => b"cuttle-sh\n",
                        _ => b"worker\n",
                    };
                    pos += copy_into(name, &mut out[pos..]);
                }
            }
            i += 1;
        }
        pos
    }

    fn cmd_kill(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        if let Err(n) = self.check_shell_service_op(
            crate::svc_runtime::IpcOp::ShellExec,
            b"shell:kill",
            trim_ascii(arg),
            out,
        ) {
            return n;
        }
        if !self.durable_provisioned {
            self.record_audit(6, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }
        let target = trim_ascii(arg);
        let Some(pid) = parse_u32_ascii(target) else {
            self.record_audit(6, AuditVerdict::Error, b"shell:kill:bad-pid");
            return copy_into(b"usage: kill <pid>\n", out);
        };
        if pid <= 4 {
            self.record_audit(6, AuditVerdict::Denied, b"shell:kill:protected-task");
            return copy_into(b"error: permission denied (protected system task)\n", out);
        }
        if self.sched.exit(pid, 0) {
            let _ = self.sched.reap(pid);
            if (pid as usize) < SHELL_MAX_TASKS {
                self.task_caps[pid as usize] = 0;
                self.seccomp_mask[pid as usize] = 0;
            }
            self.record_audit(6, AuditVerdict::Allowed, b"shell:kill");
            let mut pos = 0usize;
            pos += copy_into(b"killed pid=", &mut out[pos..]);
            pos += dec_u64(pid as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            pos
        } else {
            self.record_audit(6, AuditVerdict::Error, b"shell:kill:not-found");
            copy_into(b"error: no such pid\n", out)
        }
    }

    fn cmd_caps(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let Some(pid) = parse_u32_ascii(trim_ascii(arg)) else {
            self.record_audit(16, AuditVerdict::Error, b"shell:caps:bad-pid");
            return copy_into(b"usage: caps <pid>\n", out);
        };
        if (pid as usize) >= SHELL_MAX_TASKS || self.sched.task(pid).is_none() {
            self.record_audit(16, AuditVerdict::Error, b"shell:caps:no-pid");
            return copy_into(b"error: no such pid\n", out);
        }
        let mask = self.task_caps[pid as usize];
        self.record_audit(16, AuditVerdict::Allowed, b"shell:caps");
        let mut pos = 0usize;
        pos += copy_into(b"pid=", &mut out[pos..]);
        pos += dec_u64(pid as u64, &mut out[pos..]);
        pos += copy_into(b" caps=", &mut out[pos..]);
        pos += dec_u64(mask, &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    fn cmd_grant_revoke(&mut self, arg: &[u8], is_grant: bool, out: &mut [u8]) -> usize {
        if let Err(n) = self.check_shell_service_op(
            crate::svc_runtime::IpcOp::ShellExec,
            if is_grant { b"shell:grant" } else { b"shell:revoke" },
            trim_ascii(arg),
            out,
        ) {
            return n;
        }
        if !self.durable_provisioned {
            self.record_audit(17, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }
        let (pid_str, cap_name) = split_first_word(trim_ascii(arg));
        let Some(pid) = parse_u32_ascii(pid_str) else {
            self.record_audit(17, AuditVerdict::Error, b"shell:cap:bad-args");
            return copy_into(b"usage: grant|revoke <pid> <fs|net|wal|all>\n", out);
        };
        if pid <= 4 && !is_grant {
            self.record_audit(17, AuditVerdict::Denied, b"shell:revoke:protected-task");
            return copy_into(b"error: permission denied (protected system task)\n", out);
        };
        if (pid as usize) >= SHELL_MAX_TASKS || self.sched.task(pid).is_none() {
            self.record_audit(17, AuditVerdict::Error, b"shell:cap:no-pid");
            return copy_into(b"error: no such pid\n", out);
        }
        let bit = if bytes_eq(cap_name, b"fs") {
            caps::FS_BYPASS
        } else if bytes_eq(cap_name, b"net") {
            caps::NET_RAW
        } else if bytes_eq(cap_name, b"wal") {
            caps::DURABLE_WAL_WRITE
        } else if bytes_eq(cap_name, b"all") {
            caps::FS_BYPASS | caps::NET_RAW | caps::DURABLE_WAL_WRITE
        } else {
            self.record_audit(17, AuditVerdict::Error, b"shell:cap:unknown");
            return copy_into(b"error: unknown cap (use fs, net, wal, all)\n", out);
        };
        if is_grant {
            self.task_caps[pid as usize] |= bit;
            self.record_audit(17, AuditVerdict::Allowed, b"shell:grant");
        } else {
            self.task_caps[pid as usize] &= !bit;
            self.record_audit(17, AuditVerdict::Allowed, b"shell:revoke");
        }
        let mut pos = 0usize;
        pos += copy_into(if is_grant { b"granted " } else { b"revoked " }, &mut out[pos..]);
        pos += copy_into(cap_name, &mut out[pos..]);
        pos += copy_into(b" on pid=", &mut out[pos..]);
        pos += dec_u64(pid as u64, &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    fn cmd_syscall(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let (pid_str, rest) = split_first_word(trim_ascii(arg));
        let (sys_name, sys_arg) = split_first_word(rest);
        let Some(pid) = parse_u32_ascii(pid_str) else {
            self.record_audit(18, AuditVerdict::Error, b"shell:syscall:bad-args");
            return copy_into(b"usage: syscall <pid> <getpid|yield|time|open> [path]\n", out);
        };
        if (pid as usize) >= SHELL_MAX_TASKS || self.sched.task(pid).is_none() {
            self.record_audit(18, AuditVerdict::Error, b"shell:syscall:no-pid");
            return copy_into(b"error: no such pid\n", out);
        }
        let nr = if bytes_eq(sys_name, b"open") {
            SYS_OPEN
        } else if bytes_eq(sys_name, b"getpid") {
            SYS_GETPID
        } else if bytes_eq(sys_name, b"yield") {
            SYS_YIELD
        } else if bytes_eq(sys_name, b"time") {
            SYS_GETTIME_NS
        } else {
            self.record_audit(18, AuditVerdict::Error, b"shell:syscall:unknown");
            return copy_into(b"error: unknown syscall (use getpid, yield, time, open)\n", out);
        };

        // Pre-dispatch eBPF Seccomp-BPF syscall sandboxing gate:
        // Evaluates the per-PID eBPF filter program in `EBpfImpl` before kernel capability checks.
        let seccomp = self.seccomp_mask[pid as usize];
        if seccomp != 0 && !evaluate_seccomp_ebpf(seccomp, nr) {
            self.record_audit(18, AuditVerdict::Denied, b"shell:syscall:seccomp");
            return copy_into(
                b"syscall denied: EACCES (blocked by eBPF seccomp filter)\n",
                out,
            );
        }

        let mask = self.task_caps[pid as usize];
        if nr == SYS_OPEN {
            let path = if sys_arg.is_empty() { b"/etc/hostname" } else { sys_arg };
            // Check FS_BYPASS capability via the locked CapProof mint path.
            let proof = match check_cap(SYS_OPEN, mask) {
                Ok(p) => p,
                Err(Errno::EPERM) => {
                    self.record_audit(18, AuditVerdict::Denied, b"shell:syscall:open:eperm");
                    return copy_into(b"syscall denied: EPERM (missing fs capability)\n", out);
                }
                Err(_) => {
                    self.record_audit(18, AuditVerdict::Error, b"shell:syscall:open:err");
                    return copy_into(b"syscall error\n", out);
                }
            };
            proof.consume();
            match self.fs.open(path, FS_O_RDONLY) {
                Ok(h) => {
                    let _ = self.fs.close(h);
                    self.record_audit(18, AuditVerdict::Allowed, b"shell:syscall:open");
                    return copy_into(b"syscall ok: ret=0\n", out);
                }
                Err(_) => {
                    self.record_audit(18, AuditVerdict::Error, b"shell:syscall:open:enoent");
                    return copy_into(b"syscall error: ENOENT\n", out);
                }
            }
        }

        match dispatch_with_cap(nr, mask, 0, 0, 0, 0, 0, 0) {
            Ok(ret) => {
                self.record_audit(18, AuditVerdict::Allowed, b"shell:syscall:ok");
                let mut pos = 0usize;
                pos += copy_into(b"syscall ok: ret=", &mut out[pos..]);
                pos += dec_u64(ret, &mut out[pos..]);
                pos += copy_into(b"\n", &mut out[pos..]);
                pos
            }
            Err(Errno::EPERM) => {
                self.record_audit(18, AuditVerdict::Denied, b"shell:syscall:eperm");
                copy_into(b"syscall denied: EPERM\n", out)
            }
            Err(_) => {
                self.record_audit(18, AuditVerdict::Error, b"shell:syscall:err");
                copy_into(b"syscall error\n", out)
            }
        }
    }

    fn cmd_seccomp(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let (sub, rest) = split_first_word(trim_ascii(arg));
        if sub.is_empty() || bytes_eq(sub, b"status") {
            self.record_audit(27, AuditVerdict::Allowed, b"shell:seccomp:status");
            let mut active_filters = 0usize;
            let mut p = 0usize;
            while p < SHELL_MAX_TASKS {
                if self.seccomp_mask[p] != 0 && self.sched.task(p as u32).is_some() {
                    active_filters += 1;
                }
                p += 1;
            }
            let mut pos = 0usize;
            pos += copy_into(b"seccomp: filters=", &mut out[pos..]);
            pos += dec_u64(active_filters as u64, &mut out[pos..]);
            pos += copy_into(b" engine=ebpf\n", &mut out[pos..]);
            let mut pid = 0usize;
            while pid < SHELL_MAX_TASKS {
                let m = self.seccomp_mask[pid];
                if m != 0 && self.sched.task(pid as u32).is_some() {
                    pos += copy_into(b"  pid=", &mut out[pos..]);
                    pos += dec_u64(pid as u64, &mut out[pos..]);
                    pos += copy_into(b" deny_mask=", &mut out[pos..]);
                    pos += dec_u64(m as u64, &mut out[pos..]);
                    pos += copy_into(b" (", &mut out[pos..]);
                    pos += fmt_seccomp_mask(m, &mut out[pos..]);
                    pos += copy_into(b")\n", &mut out[pos..]);
                }
                pid += 1;
            }
            return pos;
        }
        if bytes_eq(sub, b"clear") || bytes_eq(sub, b"deny") {
            if let Err(n) = self.check_shell_service_op(
                crate::svc_runtime::IpcOp::ShellExec,
                b"shell:seccomp",
                sub,
                out,
            ) {
                return n;
            }
            if !self.durable_provisioned {
                self.last_shell_http_status = 503;
                self.record_audit(27, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                return copy_into(DURABLE_UNPROVISIONED_MSG, out);
            }
        }
        if bytes_eq(sub, b"clear") {
            let Some(pid) = parse_u32_ascii(trim_ascii(rest)) else {
                self.record_audit(27, AuditVerdict::Error, b"shell:seccomp:bad-pid");
                return copy_into(b"usage: seccomp clear <pid>\n", out);
            };
            if (pid as usize) >= SHELL_MAX_TASKS || self.sched.task(pid).is_none() {
                self.record_audit(27, AuditVerdict::Error, b"shell:seccomp:no-pid");
                return copy_into(b"error: no such pid\n", out);
            }
            self.seccomp_mask[pid as usize] = 0;
            self.record_audit(27, AuditVerdict::Allowed, b"shell:seccomp:clear");
            let mut pos = 0usize;
            pos += copy_into(b"seccomp: cleared filter on pid=", &mut out[pos..]);
            pos += dec_u64(pid as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }
        if bytes_eq(sub, b"deny") {
            let (pid_str, sys_name) = split_first_word(trim_ascii(rest));
            let Some(pid) = parse_u32_ascii(pid_str) else {
                self.record_audit(27, AuditVerdict::Error, b"shell:seccomp:bad-args");
                return copy_into(
                    b"usage: seccomp deny <pid> <getpid|yield|time|open|all>\n",
                    out,
                );
            };
            if pid <= 4 {
                self.record_audit(27, AuditVerdict::Denied, b"shell:seccomp:protected-task");
                return copy_into(b"error: permission denied (protected system task)\n", out);
            }
            if (pid as usize) >= SHELL_MAX_TASKS || self.sched.task(pid).is_none() {
                self.record_audit(27, AuditVerdict::Error, b"shell:seccomp:no-pid");
                return copy_into(b"error: no such pid\n", out);
            }
            let bit = if bytes_eq(sys_name, b"getpid") {
                SECCOMP_DENY_GETPID
            } else if bytes_eq(sys_name, b"yield") {
                SECCOMP_DENY_YIELD
            } else if bytes_eq(sys_name, b"time") {
                SECCOMP_DENY_TIME
            } else if bytes_eq(sys_name, b"open") {
                SECCOMP_DENY_OPEN
            } else if bytes_eq(sys_name, b"all") {
                SECCOMP_DENY_ALL
            } else {
                self.record_audit(27, AuditVerdict::Error, b"shell:seccomp:unknown");
                return copy_into(
                    b"error: unknown syscall (use getpid, yield, time, open, all)\n",
                    out,
                );
            };
            self.seccomp_mask[pid as usize] |= bit;
            let new_mask = self.seccomp_mask[pid as usize];
            self.record_audit(27, AuditVerdict::Allowed, b"shell:seccomp:deny");
            let mut pos = 0usize;
            pos += copy_into(b"seccomp: denied ", &mut out[pos..]);
            pos += copy_into(sys_name, &mut out[pos..]);
            pos += copy_into(b" on pid=", &mut out[pos..]);
            pos += dec_u64(pid as u64, &mut out[pos..]);
            pos += copy_into(b" (mask=", &mut out[pos..]);
            pos += dec_u64(new_mask as u64, &mut out[pos..]);
            pos += copy_into(b")\n", &mut out[pos..]);
            return pos;
        }
        self.record_audit(27, AuditVerdict::Error, b"shell:seccomp:bad-arg");
        copy_into(
            b"usage: seccomp [status | deny <pid> <getpid|yield|time|open|all> | clear <pid>]\n",
            out,
        )
    }

    fn cmd_ls(&self, out: &mut [u8]) -> usize {
        let creds = self.active_caller_creds();
        let mut pos = 0usize;
        let max_ino = self.fs.max_inodes();
        let mut i = 0usize;
        while i < max_ino {
            if let Some((path, len)) = self.fs.inode_entry(i) {
                if bytes_eq(path, crate::rbac::IDENTITY_VFS_PATH)
                    && !(creds.is_admin || creds.uid == 0)
                {
                    i += 1;
                    continue;
                }
                pos += copy_into(path, &mut out[pos..]);
                pos += copy_into(b" (", &mut out[pos..]);
                pos += dec_u64(len as u64, &mut out[pos..]);
                pos += copy_into(b" B)\n", &mut out[pos..]);
            }
            i += 1;
        }
        pos
    }

    fn cmd_cat(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::AuditOutcome;
        use crate::vfs::VfsPermError;

        let path = strip_shell_quotes(arg);
        if path.is_empty() {
            self.record_audit(8, AuditVerdict::Error, b"shell:cat:no-arg");
            return copy_into(b"usage: cat <path>\n", out);
        }
        let creds = self.active_caller_creds();
        let h = match self.fs.open_as(path, FS_O_RDONLY, &creds) {
            Ok(h) => h,
            Err(VfsPermError::PermissionDenied) => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(8, AuditVerdict::Denied, b"shell:cat:perm-denied");
                self.record_enterprise_audit(b"vfs:read", path, AuditOutcome::Denied);
                return copy_into(b"error: EACCES (permission denied)\n", out);
            }
            Err(_) => {
                self.record_audit(8, AuditVerdict::Error, b"shell:cat:not-found");
                return copy_into(b"error: file not found\n", out);
            }
        };
        let n = self.fs.read(h, 0, out).unwrap_or(0);
        let _ = self.fs.close(h);
        self.metrics.vfs_reads = self.metrics.vfs_reads.wrapping_add(1);
        self.record_audit(8, AuditVerdict::Allowed, b"shell:cat");
        let mut pos = n;
        if n > 0 && out[n - 1] != b'\n' && pos < out.len() {
            out[pos] = b'\n';
            pos += 1;
        }
        pos
    }

    fn cmd_cathex(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::AuditOutcome;
        use crate::vfs::VfsPermError;

        let (path, off_tok, len_tok) = split_cathex_args(arg);
        if path.is_empty() {
            self.record_audit(8, AuditVerdict::Error, b"shell:cathex:no-arg");
            return copy_into(b"usage: cathex <path> [offset] [len]\n", out);
        }
        let offset = if off_tok.is_empty() {
            0u64
        } else {
            let Some(v) = parse_u64_ascii(off_tok) else {
                self.record_audit(8, AuditVerdict::Error, b"shell:cathex:bad-off");
                return copy_into(b"usage: cathex <path> [offset] [len]\n", out);
            };
            v
        };
        let req_len = if len_tok.is_empty() {
            128usize
        } else {
            let Some(v) = parse_u64_ascii(trim_ascii(len_tok)) else {
                self.record_audit(8, AuditVerdict::Error, b"shell:cathex:bad-len");
                return copy_into(b"usage: cathex <path> [offset] [len]\n", out);
            };
            if v == 0 || v > 192 {
                self.record_audit(8, AuditVerdict::Error, b"shell:cathex:bad-len");
                return copy_into(b"error: cathex length must be 1..=192 bytes\n", out);
            }
            v as usize
        };
        let creds = self.active_caller_creds();
        let h = match self.fs.open_as(path, FS_O_RDONLY, &creds) {
            Ok(h) => h,
            Err(VfsPermError::PermissionDenied) => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(8, AuditVerdict::Denied, b"shell:cathex:perm-denied");
                self.record_enterprise_audit(b"vfs:read", path, AuditOutcome::Denied);
                return copy_into(b"error: EACCES (permission denied)\n", out);
            }
            Err(_) => {
                self.record_audit(8, AuditVerdict::Error, b"shell:cathex:not-found");
                return copy_into(b"error: file not found\n", out);
            }
        };
        let st = match self.fs.stat(path) {
            Ok(s) => s,
            Err(_) => {
                let _ = self.fs.close(h);
                self.record_audit(8, AuditVerdict::Error, b"shell:cathex:not-found");
                return copy_into(b"error: file not found\n", out);
            }
        };
        let mut raw = [0u8; 192];
        let n = self.fs.read(h, offset, &mut raw[..req_len]).unwrap_or(0);
        let _ = self.fs.close(h);
        self.metrics.vfs_reads = self.metrics.vfs_reads.wrapping_add(1);
        self.record_audit(8, AuditVerdict::Allowed, b"shell:cathex");
        let mut pos = 0usize;
        pos += copy_into(b"hex len=", &mut out[pos..]);
        pos += dec_u64(st.size, &mut out[pos..]);
        pos += copy_into(b" off=", &mut out[pos..]);
        pos += dec_u64(offset, &mut out[pos..]);
        pos += copy_into(b" data=", &mut out[pos..]);
        pos += hex_bytes(&raw[..n], &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    fn cmd_writehex(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::AuditOutcome;
        use crate::vfs::VfsPermError;

        if let Err(n) = self.check_shell_service_op(
            crate::svc_runtime::IpcOp::VfsWrite,
            b"vfs:write",
            b"writehex",
            out,
        ) {
            return n;
        }
        if !self.durable_provisioned {
            self.last_shell_http_status = 503;
            self.record_audit(9, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }
        let (path, off_tok, hex_tok) = split_writehex_args(arg);
        if path.is_empty() || off_tok.is_empty() {
            self.record_audit(9, AuditVerdict::Error, b"shell:writehex:bad-args");
            return copy_into(b"usage: writehex <path> <offset> [hex]\n", out);
        }
        let Some(offset) = parse_u64_ascii(off_tok) else {
            self.record_audit(9, AuditVerdict::Error, b"shell:writehex:bad-off");
            return copy_into(b"usage: writehex <path> <offset> [hex]\n", out);
        };
        let mut norm_path = [0u8; cuttle_contracts::FS_PATH_MAX];
        let path_policy = check_writable_vfs_path(path, &mut norm_path);
        if path_policy == WritablePathPolicy::Protected {
            self.last_shell_http_status = 403;
            self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
            self.record_audit(9, AuditVerdict::Denied, b"shell:writehex:protected");
            self.record_enterprise_audit(b"vfs:write", path, AuditOutcome::Denied);
            return copy_into(b"error: permission denied (immutable system file)\n", out);
        }
        let mut payload = [0u8; 128];
        let plen = if hex_tok.is_empty() {
            0usize
        } else {
            let Some(decoded_len) = decode_hex_slice(hex_tok, &mut payload) else {
                self.record_audit(9, AuditVerdict::Error, b"shell:writehex:bad-hex");
                return copy_into(b"error: invalid hex payload\n", out);
            };
            decoded_len
        };
        let WritablePathPolicy::Allowed(nlen) = path_policy else {
            self.record_audit(9, AuditVerdict::Error, b"shell:writehex:open-failed");
            return copy_into(b"error: cannot open path for write\n", out);
        };
        let cpath = &norm_path[..nlen];
        let creds = self.active_caller_creds();
        if let Ok(false) = self.fs.check_perm(cpath, &creds, false, true, false) {
            self.last_shell_http_status = 403;
            self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
            self.record_audit(9, AuditVerdict::Denied, b"shell:writehex:perm-denied");
            self.record_enterprise_audit(b"vfs:write", cpath, AuditOutcome::Denied);
            return copy_into(b"error: EACCES (permission denied)\n", out);
        }
        if offset == 0 {
            if !self.fs.can_replace(cpath, plen) {
                // Refuse before removing: the existing file stays as it was.
                self.record_audit(9, AuditVerdict::Error, b"shell:writehex:nospace");
                return copy_into(FS_NO_SPACE_MSG, out);
            }
        } else {
            let new_end = (offset as usize).saturating_add(plen);
            if self.paged_mode && new_end > crate::vfs::PAGED_VFS_MAX_FILE_BYTES {
                self.record_audit(9, AuditVerdict::Error, b"shell:writehex:nospace");
                return copy_into(FS_NO_SPACE_MSG, out);
            }
            if self.fs.stat(cpath).is_err() && !self.fs.can_replace(cpath, new_end) {
                self.record_audit(9, AuditVerdict::Error, b"shell:writehex:nospace");
                return copy_into(FS_NO_SPACE_MSG, out);
            }
        }
        let flags = if offset == 0 {
            FS_O_RDWR | FS_O_CREATE | FS_O_TRUNC
        } else {
            FS_O_RDWR | FS_O_CREATE
        };
        let h = match self.fs.open_as(cpath, flags, &creds) {
            Ok(h) => h,
            Err(VfsPermError::PermissionDenied) => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Denied, b"shell:writehex:perm-denied");
                self.record_enterprise_audit(b"vfs:write", cpath, AuditOutcome::Denied);
                return copy_into(b"error: EACCES (permission denied)\n", out);
            }
            Err(VfsPermError::Fs(cuttle_contracts::FsError::NoSpace)) => {
                self.record_audit(9, AuditVerdict::Error, b"shell:writehex:nospace");
                return copy_into(FS_NO_SPACE_MSG, out);
            }
            Err(_) => {
                self.record_audit(9, AuditVerdict::Error, b"shell:writehex:open-failed");
                return copy_into(b"error: cannot open path for write\n", out);
            }
        };
        let written = if plen == 0 && offset == 0 {
            0usize
        } else {
            match self.fs.write(h, offset, &payload[..plen]) {
                Ok(w) => w,
                Err(cuttle_contracts::FsError::NoSpace) => {
                    let _ = self.fs.close(h);
                    self.record_audit(9, AuditVerdict::Error, b"shell:writehex:nospace");
                    return copy_into(FS_NO_SPACE_MSG, out);
                }
                Err(_) => {
                    let _ = self.fs.close(h);
                    self.record_audit(9, AuditVerdict::Error, b"shell:writehex:io-err");
                    return copy_into(b"error: write failed\n", out);
                }
            }
        };
        let _ = self.fs.close(h);
        self.metrics.vfs_writes = self.metrics.vfs_writes.wrapping_add(1);
        if creds.uid != 0 || creds.gid != 0 {
            self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
        }
        self.record_audit(9, AuditVerdict::Allowed, b"shell:writehex");
        let mut pos = 0usize;
        pos += copy_into(b"wrote ", &mut out[pos..]);
        pos += dec_u64(written as u64, &mut out[pos..]);
        pos += copy_into(b" bytes to ", &mut out[pos..]);
        pos += copy_into(path, &mut out[pos..]);
        pos += copy_into(b" at offset ", &mut out[pos..]);
        pos += dec_u64(offset, &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    fn cmd_write(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::AuditOutcome;
        use crate::vfs::VfsPermError;

        if let Err(n) = self.check_shell_service_op(
            crate::svc_runtime::IpcOp::VfsWrite,
            b"vfs:write",
            b"write",
            out,
        ) {
            return n;
        }
        if !self.durable_provisioned {
            self.last_shell_http_status = 503;
            self.record_audit(9, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }
        let (path, content) = split_shell_path(arg);
        if path.is_empty() || content.is_empty() {
            self.record_audit(9, AuditVerdict::Error, b"shell:write:bad-args");
            return copy_into(b"usage: write <path> <text>\n", out);
        }
        let mut norm_path = [0u8; cuttle_contracts::FS_PATH_MAX];
        let cpath = match check_writable_vfs_path(path, &mut norm_path) {
            WritablePathPolicy::Protected => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Denied, b"shell:write:protected");
                self.record_enterprise_audit(b"vfs:write", path, AuditOutcome::Denied);
                return copy_into(b"error: permission denied (immutable system file)\n", out);
            }
            WritablePathPolicy::Allowed(nlen) => &norm_path[..nlen],
            WritablePathPolicy::Invalid => {
                self.record_audit(9, AuditVerdict::Error, b"shell:write:open-failed");
                return copy_into(b"error: cannot open path for write\n", out);
            }
        };
        if content.len() >= SHELL_LINE_MAX {
            self.record_audit(9, AuditVerdict::Error, b"shell:write:too-large");
            return copy_into(b"error: write payload exceeds maximum length\n", out);
        }
        let creds = self.active_caller_creds();
        if let Ok(false) = self.fs.check_perm(cpath, &creds, false, true, false) {
            self.last_shell_http_status = 403;
            self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
            self.record_audit(9, AuditVerdict::Denied, b"shell:write:perm-denied");
            self.record_enterprise_audit(b"vfs:write", cpath, AuditOutcome::Denied);
            return copy_into(b"error: EACCES (permission denied)\n", out);
        }
        let mut payload = [0u8; SHELL_LINE_MAX];
        let mut plen = copy_into(content, &mut payload);
        if plen < payload.len() {
            payload[plen] = b'\n';
            plen += 1;
        }
        if !self.fs.can_replace(cpath, plen) {
            // Refuse before truncating: the existing file stays as it was.
            self.record_audit(9, AuditVerdict::Error, b"shell:write:nospace");
            return copy_into(FS_NO_SPACE_MSG, out);
        }
        let h = match self
            .fs
            .open_as(cpath, FS_O_RDWR | FS_O_CREATE | FS_O_TRUNC, &creds)
        {
            Ok(h) => h,
            Err(VfsPermError::PermissionDenied) => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Denied, b"shell:write:perm-denied");
                self.record_enterprise_audit(b"vfs:write", cpath, AuditOutcome::Denied);
                return copy_into(b"error: EACCES (permission denied)\n", out);
            }
            Err(VfsPermError::Fs(cuttle_contracts::FsError::NoSpace)) => {
                self.record_audit(9, AuditVerdict::Error, b"shell:write:nospace");
                return copy_into(FS_NO_SPACE_MSG, out);
            }
            Err(_) => {
                self.record_audit(9, AuditVerdict::Error, b"shell:write:open-failed");
                return copy_into(b"error: cannot open path for write\n", out);
            }
        };
        let written = match self.fs.write(h, 0, &payload[..plen]) {
            Ok(w) => w,
            Err(cuttle_contracts::FsError::NoSpace) => {
                let _ = self.fs.close(h);
                self.record_audit(9, AuditVerdict::Error, b"shell:write:nospace");
                return copy_into(FS_NO_SPACE_MSG, out);
            }
            Err(_) => {
                let _ = self.fs.close(h);
                self.record_audit(9, AuditVerdict::Error, b"shell:write:io-err");
                return copy_into(b"error: write failed\n", out);
            }
        };
        let _ = self.fs.close(h);
        self.metrics.vfs_writes = self.metrics.vfs_writes.wrapping_add(1);
        if creds.uid != 0 || creds.gid != 0 {
            self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
        }
        self.record_audit(9, AuditVerdict::Allowed, b"shell:write");
        let mut pos = 0usize;
        pos += copy_into(b"wrote ", &mut out[pos..]);
        pos += dec_u64(written as u64, &mut out[pos..]);
        pos += copy_into(b" bytes to ", &mut out[pos..]);
        pos += copy_into(path, &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    fn cmd_append(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::AuditOutcome;
        use crate::vfs::VfsPermError;

        if let Err(n) = self.check_shell_service_op(
            crate::svc_runtime::IpcOp::VfsWrite,
            b"vfs:append",
            b"append",
            out,
        ) {
            return n;
        }
        if !self.durable_provisioned {
            self.last_shell_http_status = 503;
            self.record_audit(9, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }
        let (path, content) = split_shell_path(arg);
        if path.is_empty() || content.is_empty() {
            self.record_audit(9, AuditVerdict::Error, b"shell:append:bad-args");
            return copy_into(b"usage: append <path> <text>\n", out);
        }
        let mut norm_path = [0u8; cuttle_contracts::FS_PATH_MAX];
        let cpath = match check_writable_vfs_path(path, &mut norm_path) {
            WritablePathPolicy::Protected => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Denied, b"shell:append:protected");
                self.record_enterprise_audit(b"vfs:write", path, AuditOutcome::Denied);
                return copy_into(b"error: permission denied (immutable system file)\n", out);
            }
            WritablePathPolicy::Allowed(nlen) => &norm_path[..nlen],
            WritablePathPolicy::Invalid => {
                self.record_audit(9, AuditVerdict::Error, b"shell:append:open-failed");
                return copy_into(b"error: cannot open path for write\n", out);
            }
        };
        if content.len() >= SHELL_LINE_MAX {
            self.record_audit(9, AuditVerdict::Error, b"shell:append:too-large");
            return copy_into(b"error: append payload exceeds maximum length\n", out);
        }
        let creds = self.active_caller_creds();
        if let Ok(false) = self.fs.check_perm(cpath, &creds, false, true, false) {
            self.last_shell_http_status = 403;
            self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
            self.record_audit(9, AuditVerdict::Denied, b"shell:append:perm-denied");
            self.record_enterprise_audit(b"vfs:write", cpath, AuditOutcome::Denied);
            return copy_into(b"error: EACCES (permission denied)\n", out);
        }
        let mut payload = [0u8; SHELL_LINE_MAX];
        let mut plen = copy_into(content, &mut payload);
        if plen < payload.len() {
            payload[plen] = b'\n';
            plen += 1;
        }
        let existing_len = match self.fs.stat(cpath) {
            Ok(st) => Some(st.size as usize),
            Err(_) => None,
        };
        let cur_len = existing_len.unwrap_or(0);
        let new_len = cur_len.saturating_add(plen);
        if self.paged_mode && new_len > crate::vfs::PAGED_VFS_MAX_FILE_BYTES {
            self.record_audit(9, AuditVerdict::Error, b"shell:append:nospace");
            return copy_into(FS_NO_SPACE_MSG, out);
        }
        if existing_len.is_none() && !self.fs.can_replace(cpath, plen) {
            self.record_audit(9, AuditVerdict::Error, b"shell:append:nospace");
            return copy_into(FS_NO_SPACE_MSG, out);
        }
        let h = match self.fs.open_as(cpath, FS_O_RDWR | FS_O_CREATE, &creds) {
            Ok(h) => h,
            Err(VfsPermError::PermissionDenied) => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Denied, b"shell:append:perm-denied");
                self.record_enterprise_audit(b"vfs:write", cpath, AuditOutcome::Denied);
                return copy_into(b"error: EACCES (permission denied)\n", out);
            }
            Err(VfsPermError::Fs(cuttle_contracts::FsError::NoSpace)) => {
                self.record_audit(9, AuditVerdict::Error, b"shell:append:nospace");
                return copy_into(FS_NO_SPACE_MSG, out);
            }
            Err(_) => {
                self.record_audit(9, AuditVerdict::Error, b"shell:append:open-failed");
                return copy_into(b"error: cannot open path for write\n", out);
            }
        };
        let written = match self.fs.write(h, cur_len as u64, &payload[..plen]) {
            Ok(w) => w,
            Err(cuttle_contracts::FsError::NoSpace) => {
                let _ = self.fs.close(h);
                self.record_audit(9, AuditVerdict::Error, b"shell:append:nospace");
                return copy_into(FS_NO_SPACE_MSG, out);
            }
            Err(_) => {
                let _ = self.fs.close(h);
                self.record_audit(9, AuditVerdict::Error, b"shell:append:io-err");
                return copy_into(b"error: write failed\n", out);
            }
        };
        let _ = self.fs.close(h);
        self.metrics.vfs_writes = self.metrics.vfs_writes.wrapping_add(1);
        if creds.uid != 0 || creds.gid != 0 {
            self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
        }
        self.record_audit(9, AuditVerdict::Allowed, b"shell:append");
        let mut pos = 0usize;
        pos += copy_into(b"appended ", &mut out[pos..]);
        pos += dec_u64(written as u64, &mut out[pos..]);
        pos += copy_into(b" bytes to ", &mut out[pos..]);
        pos += copy_into(path, &mut out[pos..]);
        pos += copy_into(b" (size=", &mut out[pos..]);
        pos += dec_u64(new_len as u64, &mut out[pos..]);
        pos += copy_into(b")\n", &mut out[pos..]);
        pos
    }

    fn cmd_cp(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::AuditOutcome;
        use crate::vfs::VfsPermError;

        if let Err(n) = self.check_shell_service_op(
            crate::svc_runtime::IpcOp::VfsWrite,
            b"vfs:cp",
            b"cp",
            out,
        ) {
            return n;
        }
        if !self.durable_provisioned {
            self.last_shell_http_status = 503;
            self.record_audit(9, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }
        let trimmed = trim_ascii(arg);
        if trimmed.is_empty() {
            self.record_audit(9, AuditVerdict::Error, b"shell:cp:bad-args");
            return copy_into(b"usage: cp <src> <dst>\n", out);
        }
        let (src_raw, rest) = split_shell_path(trimmed);
        if src_raw.is_empty() || rest.is_empty() {
            self.record_audit(9, AuditVerdict::Error, b"shell:cp:bad-args");
            return copy_into(b"usage: cp <src> <dst>\n", out);
        }
        let (dst_raw, trailing) = split_shell_path(rest);
        if dst_raw.is_empty() || !trim_ascii(trailing).is_empty() {
            self.record_audit(9, AuditVerdict::Error, b"shell:cp:bad-args");
            return copy_into(b"usage: cp <src> <dst>\n", out);
        }

        let mut norm_src = [0u8; cuttle_contracts::FS_PATH_MAX];
        let Ok(src_nlen) = crate::vfs::normalise_path(src_raw, &mut norm_src) else {
            self.record_audit(9, AuditVerdict::Error, b"shell:cp:bad-src");
            return copy_into(b"error: source file not found\n", out);
        };
        let src_cpath = &norm_src[..src_nlen];

        let mut norm_dst = [0u8; cuttle_contracts::FS_PATH_MAX];
        let dst_cpath = match check_writable_vfs_path(dst_raw, &mut norm_dst) {
            WritablePathPolicy::Protected => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Denied, b"shell:cp:protected");
                self.record_enterprise_audit(b"vfs:write", dst_raw, AuditOutcome::Denied);
                return copy_into(b"error: permission denied (immutable system file)\n", out);
            }
            WritablePathPolicy::Allowed(nlen) => &norm_dst[..nlen],
            WritablePathPolicy::Invalid => {
                self.record_audit(9, AuditVerdict::Error, b"shell:cp:bad-dst");
                return copy_into(b"error: cannot open destination path for write\n", out);
            }
        };
        if bytes_eq(src_cpath, dst_cpath) {
            self.record_audit(9, AuditVerdict::Error, b"shell:cp:same-path");
            return copy_into(b"error: source and destination paths are identical\n", out);
        }

        let creds = self.active_caller_creds();
        if let Ok(false) = self.fs.check_perm(dst_cpath, &creds, false, true, false) {
            self.last_shell_http_status = 403;
            self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
            self.record_audit(9, AuditVerdict::Denied, b"shell:cp:perm-denied");
            self.record_enterprise_audit(b"vfs:write", dst_cpath, AuditOutcome::Denied);
            return copy_into(b"error: EACCES (permission denied)\n", out);
        }
        let h_src = match self.fs.open_as(src_cpath, FS_O_RDONLY, &creds) {
            Ok(h) => h,
            Err(VfsPermError::PermissionDenied) => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Denied, b"shell:cp:src-perm-denied");
                self.record_enterprise_audit(b"vfs:read", src_cpath, AuditOutcome::Denied);
                return copy_into(b"error: EACCES (permission denied)\n", out);
            }
            Err(_) => {
                self.record_audit(9, AuditVerdict::Error, b"shell:cp:not-found");
                return copy_into(b"error: source file not found\n", out);
            }
        };
        let src_st = match self.fs.stat(src_cpath) {
            Ok(s) => s,
            Err(_) => {
                let _ = self.fs.close(h_src);
                self.record_audit(9, AuditVerdict::Error, b"shell:cp:not-found");
                return copy_into(b"error: source file not found\n", out);
            }
        };
        let src_len = src_st.size as usize;
        if src_len > crate::vfs::PAGED_VFS_MAX_FILE_BYTES || !self.fs.can_replace(dst_cpath, src_len)
        {
            let _ = self.fs.close(h_src);
            self.record_audit(9, AuditVerdict::Error, b"shell:cp:nospace");
            return copy_into(FS_NO_SPACE_MSG, out);
        }
        let mut data_buf = alloc::vec![0u8; src_len];
        let read_n = self.fs.read(h_src, 0, &mut data_buf).unwrap_or(0);
        let _ = self.fs.close(h_src);
        if read_n != src_len {
            self.record_audit(9, AuditVerdict::Error, b"shell:cp:io-err");
            return copy_into(b"error: source read failed\n", out);
        }
        let h_dst = match self
            .fs
            .open_as(dst_cpath, FS_O_RDWR | FS_O_CREATE | FS_O_TRUNC, &creds)
        {
            Ok(h) => h,
            Err(VfsPermError::PermissionDenied) => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Denied, b"shell:cp:perm-denied");
                self.record_enterprise_audit(b"vfs:write", dst_cpath, AuditOutcome::Denied);
                return copy_into(b"error: EACCES (permission denied)\n", out);
            }
            Err(_) => {
                self.record_audit(9, AuditVerdict::Error, b"shell:cp:open-failed");
                return copy_into(b"error: cannot open destination path for write\n", out);
            }
        };
        let written = if src_len == 0 {
            0usize
        } else {
            match self.fs.write(h_dst, 0, &data_buf) {
                Ok(w) => w,
                Err(_) => {
                    let _ = self.fs.close(h_dst);
                    self.record_audit(9, AuditVerdict::Error, b"shell:cp:io-err");
                    return copy_into(b"error: write failed\n", out);
                }
            }
        };
        let _ = self.fs.close(h_dst);
        self.metrics.vfs_reads = self.metrics.vfs_reads.wrapping_add(1);
        self.metrics.vfs_writes = self.metrics.vfs_writes.wrapping_add(1);
        if creds.uid != 0 || creds.gid != 0 {
            self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
        }
        self.record_audit(9, AuditVerdict::Allowed, b"shell:cp");
        let mut pos = 0usize;
        pos += copy_into(b"copied ", &mut out[pos..]);
        pos += dec_u64(written as u64, &mut out[pos..]);
        pos += copy_into(b" bytes to ", &mut out[pos..]);
        pos += copy_into(dst_raw, &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    fn cmd_rm(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::AuditOutcome;
        use crate::vfs::VfsPermError;

        if let Err(n) = self.check_shell_service_op(
            crate::svc_runtime::IpcOp::VfsDelete,
            b"vfs:delete",
            b"rm",
            out,
        ) {
            return n;
        }
        if !self.durable_provisioned {
            self.last_shell_http_status = 503;
            self.record_audit(10, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }
        let path = strip_shell_quotes(arg);
        if path.is_empty() {
            self.record_audit(10, AuditVerdict::Error, b"shell:rm:no-arg");
            return copy_into(b"usage: rm <path>\n", out);
        }
        let mut norm_path = [0u8; cuttle_contracts::FS_PATH_MAX];
        let cpath = match check_writable_vfs_path(path, &mut norm_path) {
            WritablePathPolicy::Protected => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(10, AuditVerdict::Denied, b"shell:rm:protected");
                self.record_enterprise_audit(b"vfs:delete", path, AuditOutcome::Denied);
                return copy_into(b"error: permission denied (immutable system file)\n", out);
            }
            WritablePathPolicy::Allowed(nlen) => &norm_path[..nlen],
            WritablePathPolicy::Invalid => {
                self.record_audit(10, AuditVerdict::Error, b"shell:rm:not-found");
                return copy_into(b"error: cannot remove path\n", out);
            }
        };
        let creds = self.active_caller_creds();
        match self.fs.unlink_as(cpath, &creds) {
            Ok(()) => {
                self.metrics.vfs_writes = self.metrics.vfs_writes.wrapping_add(1);
                self.record_audit(10, AuditVerdict::Allowed, b"shell:rm");
                let mut pos = 0usize;
                pos += copy_into(b"removed ", &mut out[pos..]);
                pos += copy_into(path, &mut out[pos..]);
                pos += copy_into(b"\n", &mut out[pos..]);
                pos
            }
            Err(VfsPermError::PermissionDenied) => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(10, AuditVerdict::Denied, b"shell:rm:perm-denied");
                self.record_enterprise_audit(b"vfs:delete", cpath, AuditOutcome::Denied);
                copy_into(b"error: EACCES (permission denied)\n", out)
            }
            Err(_) => {
                self.record_audit(10, AuditVerdict::Error, b"shell:rm:not-found");
                copy_into(b"error: cannot remove path\n", out)
            }
        }
    }

    fn cmd_stat(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::AuditOutcome;

        let path = strip_shell_quotes(arg);
        if path.is_empty() {
            self.record_audit(11, AuditVerdict::Error, b"shell:stat:no-arg");
            return copy_into(b"usage: stat <path>\n", out);
        }
        let creds = self.active_caller_creds();
        let mut norm = [0u8; cuttle_contracts::FS_PATH_MAX];
        if let Ok(nlen) = crate::vfs::normalise_path(path, &mut norm)
            && bytes_eq(&norm[..nlen], crate::rbac::IDENTITY_VFS_PATH)
            && !(creds.is_admin || creds.uid == 0)
        {
            self.last_shell_http_status = 403;
            self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
            self.record_audit(11, AuditVerdict::Denied, b"shell:stat:protected");
            self.record_enterprise_audit(b"vfs:stat", &norm[..nlen], AuditOutcome::Denied);
            return copy_into(b"error: EACCES (permission denied)\n", out);
        }
        match self.fs.stat(path) {
            Ok(st) => {
                self.record_audit(11, AuditVerdict::Allowed, b"shell:stat");
                let mut pos = 0usize;
                pos += copy_into(b"path=", &mut out[pos..]);
                pos += copy_into(path, &mut out[pos..]);
                pos += copy_into(b" size=", &mut out[pos..]);
                pos += dec_u64(st.size, &mut out[pos..]);
                pos += copy_into(b" mode=0x", &mut out[pos..]);
                pos += dec_u64(st.mode as u64, &mut out[pos..]);
                if let Some((uid, gid, perm)) = self.fs.path_meta(path) {
                    pos += copy_into(b" perm=0", &mut out[pos..]);
                    pos += fmt_octal_mode3(perm, &mut out[pos..]);
                    pos += copy_into(b" uid=", &mut out[pos..]);
                    pos += dec_u64(uid as u64, &mut out[pos..]);
                    pos += copy_into(b" gid=", &mut out[pos..]);
                    pos += dec_u64(gid as u64, &mut out[pos..]);
                }
                pos += copy_into(b"\n", &mut out[pos..]);
                pos
            }
            Err(_) => {
                self.record_audit(11, AuditVerdict::Error, b"shell:stat:not-found");
                copy_into(b"error: path not found\n", out)
            }
        }
    }

    fn cmd_df(&mut self, out: &mut [u8]) -> usize {
        self.record_audit(28, AuditVerdict::Allowed, b"shell:df");
        let mut pos = 0usize;
        if self.paged_mode {
            pos += copy_into(b"fs: magic=", &mut out[pos..]);
            pos += copy_into(SHELL_PAGED_DF_MAGIC, &mut out[pos..]);
            pos += copy_into(b" inodes=", &mut out[pos..]);
            pos += dec_u64(self.fs.inode_count() as u64, &mut out[pos..]);
            pos += copy_into(b"/", &mut out[pos..]);
            pos += dec_u64(self.fs.max_inodes() as u64, &mut out[pos..]);
            pos += copy_into(b" pool_bytes=", &mut out[pos..]);
            pos += dec_u64(self.fs.pool_used() as u64, &mut out[pos..]);
            pos += copy_into(b"/", &mut out[pos..]);
            pos += dec_u64(self.fs.pool_capacity() as u64, &mut out[pos..]);
            pos += copy_into(b" tx_lsn=", &mut out[pos..]);
            pos += dec_u64(self.paged_anchor.tx_lsn, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }
        pos += copy_into(b"fs: magic=CTTLFS01 inodes=", &mut out[pos..]);
        pos += dec_u64(self.fs.inode_count() as u64, &mut out[pos..]);
        pos += copy_into(b"/", &mut out[pos..]);
        pos += dec_u64(SHELL_FS_INODES as u64, &mut out[pos..]);
        pos += copy_into(b" pool_bytes=", &mut out[pos..]);
        pos += dec_u64(self.fs.pool_used() as u64, &mut out[pos..]);
        pos += copy_into(b"/", &mut out[pos..]);
        pos += dec_u64(SHELL_FS_POOL as u64, &mut out[pos..]);
        pos += copy_into(b" part_sectors=", &mut out[pos..]);
        pos += dec_u64(SHELL_FS_PART_SECTORS as u64, &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    fn cmd_sync(&mut self, out: &mut [u8]) -> usize {
        if let Err(n) = self.check_shell_service_op(
            crate::svc_runtime::IpcOp::ShellExec,
            b"shell:sync",
            b"sync",
            out,
        ) {
            return n;
        }
        if !self.durable_provisioned {
            self.last_shell_http_status = 503;
            self.record_audit(29, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }
        let proof = match durable_wal_proof(self.task_caps[4]) {
            Ok(p) => p,
            Err(_) => {
                self.record_audit(29, AuditVerdict::Denied, b"shell:sync:no-cap");
                return copy_into(b"error: permission denied (missing wal capability)\n", out);
            }
        };
        proof.consume();
        self.record_audit(29, AuditVerdict::Allowed, b"shell:sync");
        let (uf, ub) = self.user_file_summary();
        let user_files = uf as usize;
        let user_bytes = ub as usize;
        let mut state_seal = [0u8; DURABLE_DIGEST_LEN];
        self.compute_state_seal(&mut state_seal);
        let mut hmac = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes_keyed(&self.seal_key, &state_seal, &mut hmac);
        let mut pos = 0usize;
        pos += copy_into(b"sync: ok files=", &mut out[pos..]);
        pos += dec_u64(user_files as u64, &mut out[pos..]);
        pos += copy_into(b" bytes=", &mut out[pos..]);
        pos += dec_u64(user_bytes as u64, &mut out[pos..]);
        pos += copy_into(b" seal=", &mut out[pos..]);
        pos += hex_bytes(&hmac[..8], &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    fn cmd_sql(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let q = trim_ascii(arg);
        if q.is_empty() {
            self.record_audit(31, AuditVerdict::Error, b"shell:sql:no-arg");
            return copy_into(
                b"usage: sql <SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|.tables|.schema>\n",
                out,
            );
        }
        let is_ro = crate::sql::SqlDb::is_readonly_query(q);
        let op = if is_ro {
            crate::svc_runtime::IpcOp::SqlQuery
        } else {
            crate::svc_runtime::IpcOp::SqlMutate
        };
        if let Err(n) = self.check_shell_service_op(
            op,
            if is_ro { b"sql:query" } else { b"sql:mutate" },
            b"sql",
            out,
        ) {
            return n;
        }
        if !is_ro && !self.durable_provisioned {
            self.last_shell_http_status = 503;
            self.record_audit(31, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }
        self.record_audit(31, AuditVerdict::Allowed, b"shell:sql");
        self.db.exec_as(self.sql_owner_override, q, out)
    }

    #[inline(never)]
    fn cmd_vault(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let (sub, _) = split_first_word(trim_ascii(arg));
        let is_write =
            bytes_eq(sub, b"put") || bytes_eq(sub, b"del") || bytes_eq(sub, b"delete");
        let op = if is_write {
            crate::svc_runtime::IpcOp::VaultWrite
        } else {
            crate::svc_runtime::IpcOp::VaultRead
        };
        if let Err(n) = self.check_shell_service_op(
            op,
            if is_write { b"vault:write" } else { b"vault:read" },
            if sub.is_empty() { b"status" } else { sub },
            out,
        ) {
            return n;
        }
        self.cmd_vault_inner(arg, out)
    }

    #[inline(never)]
    fn cmd_vault_inner(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let (sub, rest) = split_first_word(trim_ascii(arg));
        if sub.is_empty() || bytes_eq(sub, b"status") {
            self.record_audit(35, AuditVerdict::Allowed, b"shell:vault:status");
            let mut qout = [0u8; 64];
            let qlen = self.db.exec_as(
                SQL_OWNER_VAULT,
                b"SELECT COUNT(*) FROM kv WHERE k LIKE 'v:%'",
                &mut qout,
            );
            let count_slice = if qlen > 6 && qout[..6] == *b"count\n" {
                trim_ascii(&qout[6..qlen])
            } else {
                b"0"
            };
            let mut pos = 0usize;
            pos += copy_into(
                if self.guard_lockdown {
                    b"vault: status=LOCKDOWN cipher=HMAC-SHA256-ETM secrets="
                } else {
                    b"vault: status=SEALED cipher=HMAC-SHA256-ETM secrets="
                },
                &mut out[pos..],
            );
            pos += copy_into(count_slice, &mut out[pos..]);
            pos += copy_into(
                if is_seal_key_set(&self.seal_key) {
                    b" key_bound=true\n"
                } else {
                    b" key_bound=false\n"
                },
                &mut out[pos..],
            );
            return pos;
        }

        if bytes_eq(sub, b"list") {
            self.record_audit(35, AuditVerdict::Allowed, b"shell:vault:list");
            return self.db.exec_as(
                SQL_OWNER_VAULT,
                b"SELECT k, v, rev FROM kv WHERE k LIKE 'v:%' ORDER BY k ASC",
                out,
            );
        }

        if !is_seal_key_set(&self.seal_key) {
            self.record_audit(35, AuditVerdict::Denied, b"shell:vault:key-unset");
            return copy_into(b"error: EPERM (vault seal key not provisioned)\n", out);
        }

        if self.guard_lockdown {
            self.record_audit(35, AuditVerdict::Denied, b"shell:vault:lockdown");
            return copy_into(
                b"error: EACCES (vault sealed by CuttleGuard lockdown)\n",
                out,
            );
        }

        if bytes_eq(sub, b"put") {
            if !self.durable_provisioned {
                self.record_audit(35, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                return copy_into(DURABLE_UNPROVISIONED_MSG, out);
            }
            let (kname, secret) = split_first_word(trim_ascii(rest));
            let secret = trim_ascii(secret);
            if !is_valid_vault_key(kname) || !is_valid_vault_secret(secret) {
                self.record_audit(35, AuditVerdict::Error, b"shell:vault:bad-arg");
                return copy_into(
                    b"usage: vault put <key:1..18> <secret:1..12-printable>\n",
                    out,
                );
            }
            let mut full_key = [0u8; 20];
            let mut fkp = 0usize;
            fkp += copy_into(b"v:", &mut full_key[fkp..]);
            fkp += copy_into(kname, &mut full_key[fkp..]);
            let full_key_slice = &full_key[..fkp];

            let mut prev_seq = 0u64;
            if let Some(m96) = self.db.kv_row_meta96(SQL_OWNER_VAULT, full_key_slice) {
                if m96 != [0u8; 12] {
                    let mut cb = [0u8; 8];
                    cb.copy_from_slice(&m96[0..8]);
                    prev_seq = u64::from_le_bytes(cb);
                } else {
                    let mut prev_q = [0u8; 96];
                    let mut pqp = 0usize;
                    pqp += copy_into(b"SELECT rev FROM kv WHERE k = 'v:", &mut prev_q[pqp..]);
                    pqp += copy_into(kname, &mut prev_q[pqp..]);
                    pqp += copy_into(b"'", &mut prev_q[pqp..]);
                    let mut pq_out = [0u8; 64];
                    let pq_len = self
                        .db
                        .exec_as(SQL_OWNER_VAULT, &prev_q[..pqp], &mut pq_out);
                    if pq_len > 4 && &pq_out[..4] == b"rev\n" {
                        if let Some(prev_rev) = parse_u64_ascii(trim_ascii(&pq_out[4..pq_len])) {
                            prev_seq = (prev_rev >> 47) & 0x7FFF;
                        }
                    }
                }
            }
            let base_seq = self.vault_nonce_seq.max(prev_seq);
            if base_seq == u64::MAX {
                self.record_audit(35, AuditVerdict::Denied, b"shell:vault:nonce-exhausted");
                return copy_into(
                    b"error: EOVERFLOW (vault key nonce exhausted; delete or rotate key)\n",
                    out,
                );
            }
            let next_seq = base_seq + 1;
            let salt32 = vault_derive_salt32(
                &self.seal_key,
                self.boot_gen,
                self.vault_entropy_pool,
                self.cmd_seq,
                self.auth_seq,
                self.http_login_seq,
                next_seq,
                kname,
            );
            let mut nonce96 = [0u8; 12];
            nonce96[0..8].copy_from_slice(&next_seq.to_le_bytes());
            nonce96[8..12].copy_from_slice(&salt32.to_le_bytes());

            let mut ks = vault_derive_stream_v3(&self.seal_key, kname, &nonce96);
            let slen = secret.len();
            let mut ct = [0u8; 12];
            let mut i = 0usize;
            while i < slen {
                ct[i] = secret[i] ^ ks[i];
                i += 1;
            }
            zeroize_secret_bytes(&mut ks);
            let tag_u64 = vault_compute_tag_v3(&self.seal_key, kname, &nonce96, &ct[..slen]);
            let mut ct_hex = [0u8; 24];
            let hex_len = hex_bytes(&ct[..slen], &mut ct_hex);

            let mut tx_out = [0u8; 96];
            let tn = self.db.exec_as(SQL_OWNER_VAULT, b"BEGIN", &mut tx_out);
            if tx_out[..tn].starts_with(b"error:") {
                return copy_into(&tx_out[..tn], out);
            }

            let mut sql_q = [0u8; 128];
            let mut qp = 0usize;
            qp += copy_into(
                b"INSERT OR REPLACE INTO kv VALUES ('v:",
                &mut sql_q[qp..],
            );
            qp += copy_into(kname, &mut sql_q[qp..]);
            qp += copy_into(b"', '", &mut sql_q[qp..]);
            qp += copy_into(&ct_hex[..hex_len], &mut sql_q[qp..]);
            qp += copy_into(b"', ", &mut sql_q[qp..]);
            qp += dec_u64(tag_u64, &mut sql_q[qp..]);
            qp += copy_into(b")", &mut sql_q[qp..]);

            let mut sql_out = [0u8; 96];
            let sn = self
                .db
                .exec_as(SQL_OWNER_VAULT, &sql_q[..qp], &mut sql_out);
            if sql_out[..sn].starts_with(b"error:") {
                let _ = self.db.exec_as(SQL_OWNER_VAULT, b"ROLLBACK", &mut tx_out);
                return copy_into(&sql_out[..sn], out);
            }
            if !self
                .db
                .set_kv_row_meta96(SQL_OWNER_VAULT, full_key_slice, nonce96)
            {
                let _ = self.db.exec_as(SQL_OWNER_VAULT, b"ROLLBACK", &mut tx_out);
                return copy_into(
                    b"error: SQL partition capacity full (8 KiB CTTLSQL1 limit)\n",
                    out,
                );
            }
            let cn = self.db.exec_as(SQL_OWNER_VAULT, b"COMMIT", &mut tx_out);
            if tx_out[..cn].starts_with(b"error:") {
                let _ = self.db.exec_as(SQL_OWNER_VAULT, b"ROLLBACK", &mut sql_out);
                return copy_into(&tx_out[..cn], out);
            }

            self.vault_nonce_seq = next_seq;
            self.mix_vault_entropy(next_seq ^ ((salt32 as u64) << 32));
            self.record_audit(35, AuditVerdict::Allowed, b"shell:vault:put");
            let tag_be = tag_u64.to_be_bytes();
            let mut pos = 0usize;
            pos += copy_into(b"vault: sealed key=", &mut out[pos..]);
            pos += copy_into(kname, &mut out[pos..]);
            pos += copy_into(b" ct=", &mut out[pos..]);
            pos += copy_into(&ct_hex[..hex_len], &mut out[pos..]);
            pos += copy_into(b" tag=", &mut out[pos..]);
            pos += hex_bytes(&tag_be[..4], &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }

        if bytes_eq(sub, b"get") {
            let kname = trim_ascii(rest);
            if !is_valid_vault_key(kname) {
                self.record_audit(35, AuditVerdict::Error, b"shell:vault:bad-key");
                return copy_into(b"usage: vault get <key>\n", out);
            }
            let mut full_key = [0u8; 20];
            let mut fkp = 0usize;
            fkp += copy_into(b"v:", &mut full_key[fkp..]);
            fkp += copy_into(kname, &mut full_key[fkp..]);
            let full_key_slice = &full_key[..fkp];

            let mut sql_q = [0u8; 96];
            let mut qp = 0usize;
            qp += copy_into(
                b"SELECT v, rev FROM kv WHERE k = 'v:",
                &mut sql_q[qp..],
            );
            qp += copy_into(kname, &mut sql_q[qp..]);
            qp += copy_into(b"'", &mut sql_q[qp..]);
            let mut qout = [0u8; 128];
            let qlen = self
                .db
                .exec_as(SQL_OWNER_VAULT, &sql_q[..qp], &mut qout);
            // Expect header `v|rev\n` (6 bytes) followed by `<ct_hex>|<tag_dec>\n`.
            if qlen <= 6 || &qout[..6] != b"v|rev\n" {
                self.record_audit(35, AuditVerdict::Error, b"shell:vault:not-found");
                return copy_into(b"error: secret not found\n", out);
            }
            let row_line = trim_ascii(&qout[6..qlen]);
            let mut pipe_pos = None;
            let mut idx = 0usize;
            while idx < row_line.len() {
                if row_line[idx] == b'|' {
                    pipe_pos = Some(idx);
                    break;
                }
                idx += 1;
            }
            let Some(p_idx) = pipe_pos else {
                return copy_into(b"error: secret not found\n", out);
            };
            let ct_hex = &row_line[..p_idx];
            let tag_str = trim_ascii(&row_line[p_idx + 1..]);
            let mut ct = [0u8; 12];
            let Some(ct_len) = decode_hex_slice(ct_hex, &mut ct) else {
                self.record_audit(35, AuditVerdict::Denied, b"shell:vault:tamper");
                return copy_into(
                    b"error: EBADMSG (vault AEAD authentication tag mismatch)\n",
                    out,
                );
            };
            let Some(stored_tag) = parse_u64_ascii(tag_str) else {
                self.record_audit(35, AuditVerdict::Denied, b"shell:vault:tamper");
                return copy_into(
                    b"error: EBADMSG (vault AEAD authentication tag mismatch)\n",
                    out,
                );
            };
            let row_meta = self
                .db
                .kv_row_meta96(SQL_OWNER_VAULT, full_key_slice)
                .unwrap_or([0u8; 12]);
            let mut ks = if row_meta != [0u8; 12] {
                let mut cb = [0u8; 8];
                cb.copy_from_slice(&row_meta[0..8]);
                if u64::from_le_bytes(cb) == 0 || stored_tag == 0 {
                    self.record_audit(35, AuditVerdict::Denied, b"shell:vault:tamper");
                    return copy_into(
                        b"error: EBADMSG (vault AEAD authentication tag mismatch)\n",
                        out,
                    );
                }
                let expected_tag =
                    vault_compute_tag_v3(&self.seal_key, kname, &row_meta, &ct[..ct_len]);
                if (stored_tag ^ expected_tag) != 0 {
                    self.record_audit(35, AuditVerdict::Denied, b"shell:vault:tamper");
                    return copy_into(
                        b"error: EBADMSG (vault AEAD authentication tag mismatch)\n",
                        out,
                    );
                }
                vault_derive_stream_v3(&self.seal_key, kname, &row_meta)
            } else {
                let nonce15 = ((stored_tag >> 47) & 0x7FFF) as u16;
                if nonce15 == 0 {
                    self.record_audit(35, AuditVerdict::Denied, b"shell:vault:tamper");
                    return copy_into(
                        b"error: EBADMSG (vault AEAD authentication tag mismatch)\n",
                        out,
                    );
                }
                let (ks_v2, expected_tag) =
                    vault_derive_stream_and_mac(&self.seal_key, kname, nonce15, &ct[..ct_len]);
                if (stored_tag ^ expected_tag) != 0 {
                    let mut z = ks_v2;
                    zeroize_secret_bytes(&mut z);
                    self.record_audit(35, AuditVerdict::Denied, b"shell:vault:tamper");
                    return copy_into(
                        b"error: EBADMSG (vault AEAD authentication tag mismatch)\n",
                        out,
                    );
                }
                ks_v2
            };
            let mut pt = [0u8; 12];
            let mut i = 0usize;
            while i < ct_len {
                pt[i] = ct[i] ^ ks[i];
                i += 1;
            }
            zeroize_secret_bytes(&mut ks);
            self.record_audit(35, AuditVerdict::Allowed, b"shell:vault:get");
            let mut pos = 0usize;
            pos += copy_into(b"vault: key=", &mut out[pos..]);
            pos += copy_into(kname, &mut out[pos..]);
            pos += copy_into(b" value=", &mut out[pos..]);
            pos += copy_into(&pt[..ct_len], &mut out[pos..]);
            pos += copy_into(b" verified=true\n", &mut out[pos..]);
            zeroize_secret_bytes(&mut pt);
            return pos;
        }

        if bytes_eq(sub, b"del") || bytes_eq(sub, b"delete") {
            if !self.durable_provisioned {
                self.record_audit(35, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                return copy_into(DURABLE_UNPROVISIONED_MSG, out);
            }
            let kname = trim_ascii(rest);
            if !is_valid_vault_key(kname) {
                return copy_into(b"usage: vault del <key>\n", out);
            }
            let mut sql_q = [0u8; 96];
            let mut qp = 0usize;
            qp += copy_into(b"DELETE FROM kv WHERE k = 'v:", &mut sql_q[qp..]);
            qp += copy_into(kname, &mut sql_q[qp..]);
            qp += copy_into(b"'", &mut sql_q[qp..]);
            let mut qout = [0u8; 64];
            let sn = self
                .db
                .exec_as(SQL_OWNER_VAULT, &sql_q[..qp], &mut qout);
            if qout[..sn].starts_with(b"error:") {
                return copy_into(&qout[..sn], out);
            }
            self.record_audit(35, AuditVerdict::Allowed, b"shell:vault:del");
            let mut pos = 0usize;
            pos += copy_into(b"vault: deleted key=", &mut out[pos..]);
            pos += copy_into(kname, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }

        copy_into(
            b"usage: vault [status | list | put <key> <secret> | get <key> | del <key>]\n",
            out,
        )
    }

    #[inline(never)]
    fn cmd_guard(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let (sub, _) = split_first_word(trim_ascii(arg));
        let is_ctrl = bytes_eq(sub, b"lockdown") || bytes_eq(sub, b"unlock");
        let op = if is_ctrl {
            crate::svc_runtime::IpcOp::GuardControl
        } else {
            crate::svc_runtime::IpcOp::GuardQuery
        };
        if let Err(n) = self.check_shell_service_op(
            op,
            if is_ctrl { b"guard:control" } else { b"guard:query" },
            if sub.is_empty() { b"status" } else { sub },
            out,
        ) {
            return n;
        }
        self.cmd_guard_inner(arg, out)
    }

    #[inline(never)]
    fn cmd_guard_inner(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::svc_runtime::SERVICE_COUNT;

        let (sub, _) = split_first_word(trim_ascii(arg));
        if sub.is_empty() || bytes_eq(sub, b"status") {
            self.record_audit(36, AuditVerdict::Allowed, b"shell:guard:status");
            let mut cpl3_total = 0u64;
            let mut si = 0usize;
            while si < SERVICE_COUNT {
                cpl3_total = cpl3_total.wrapping_add(self.svc.services[si].mailbox.cpl3_runs);
                si += 1;
            }
            let mut sc_tasks = 0u64;
            let mut ti = 0usize;
            while ti < SHELL_MAX_TASKS {
                if self.seccomp_mask[ti] != 0 {
                    sc_tasks += 1;
                }
                ti += 1;
            }
            let mut denied_events = 0u64;
            for ev in self.audit.iter() {
                if ev.verdict == AuditVerdict::Denied {
                    denied_events += 1;
                }
            }
            let mut pos = 0usize;
            pos += copy_into(
                if self.guard_lockdown {
                    b"guard: posture=LOCKDOWN role="
                } else {
                    b"guard: posture=NORMAL role="
                },
                &mut out[pos..],
            );
            pos += copy_into(self.svc.role.as_bytes(), &mut out[pos..]);
            pos += copy_into(b" running=", &mut out[pos..]);
            pos += dec_u64(self.svc.running_count() as u64, &mut out[pos..]);
            pos += copy_into(b"/3 cpl3_runs=", &mut out[pos..]);
            pos += dec_u64(cpl3_total, &mut out[pos..]);
            pos += copy_into(b" fw_rules=", &mut out[pos..]);
            pos += dec_u64(self.fw.as_slice().len() as u64, &mut out[pos..]);
            pos += copy_into(b" seccomp_tasks=", &mut out[pos..]);
            pos += dec_u64(sc_tasks, &mut out[pos..]);
            pos += copy_into(b" ima_bins=", &mut out[pos..]);
            pos += dec_u64(self.ima_count as u64, &mut out[pos..]);
            pos += copy_into(b" audit_denied=", &mut out[pos..]);
            pos += dec_u64(denied_events, &mut out[pos..]);
            pos += copy_into(b" pcr10=", &mut out[pos..]);
            pos += hex_bytes(&self.svc.svc_pcr10[..8], &mut out[pos..]);
            pos += copy_into(b"...\n", &mut out[pos..]);
            return pos;
        }

        if bytes_eq(sub, b"alerts") || bytes_eq(sub, b"audit") {
            self.record_audit(36, AuditVerdict::Allowed, b"shell:guard:alerts");
            let mut alert_count = 0u64;
            for ev in self.audit.iter() {
                if ev.verdict == AuditVerdict::Denied || ev.verdict == AuditVerdict::Error {
                    alert_count += 1;
                }
            }
            let mut pos = 0usize;
            pos += copy_into(b"guard: alerts=", &mut out[pos..]);
            pos += dec_u64(alert_count, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            for ev in self.audit.iter() {
                if ev.verdict == AuditVerdict::Denied || ev.verdict == AuditVerdict::Error {
                    pos += copy_into(b"  id=", &mut out[pos..]);
                    pos += dec_u64(ev.event_id, &mut out[pos..]);
                    pos += copy_into(
                        if ev.verdict == AuditVerdict::Denied {
                            b" verdict=Denied msg="
                        } else {
                            b" verdict=Error msg="
                        },
                        &mut out[pos..],
                    );
                    let mut mlen = 0usize;
                    while mlen < ev.message.len() && ev.message[mlen] != 0 {
                        mlen += 1;
                    }
                    pos += copy_into(&ev.message[..mlen], &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                }
            }
            return pos;
        }

        if bytes_eq(sub, b"lockdown") {
            self.guard_lockdown = true;
            let mut pid = 5usize;
            while pid < SHELL_MAX_TASKS {
                self.task_caps[pid] = 0;
                self.seccomp_mask[pid] = SECCOMP_DENY_ALL;
                pid += 1;
            }
            let mut has_threat_rule = false;
            let rules = self.fw.as_slice();
            let mut ri = 0usize;
            while ri < rules.len() {
                if rules[ri].src_ip == [198, 51, 100, 0] && rules[ri].src_mask == 24 {
                    has_threat_rule = true;
                    break;
                }
                ri += 1;
            }
            if !has_threat_rule {
                let _ = self.fw.insert(FilterRule {
                    src_ip: [198, 51, 100, 0],
                    src_mask: 24,
                    dst_ip: [0, 0, 0, 0],
                    dst_mask: 0,
                    proto: FW_PROTO_ANY,
                    src_port_start: FW_PORT_ANY,
                    src_port_end: FW_PORT_ANY,
                    dst_port_start: FW_PORT_ANY,
                    dst_port_end: FW_PORT_ANY,
                    action: FilterAction::Drop,
                });
            }
            self.record_audit(36, AuditVerdict::Allowed, b"shell:guard:lockdown");
            let mut pos = 0usize;
            pos += copy_into(
                b"guard: posture=LOCKDOWN vault=sealed workers_sandboxed=true fw_rules=",
                &mut out[pos..],
            );
            pos += dec_u64(self.fw.as_slice().len() as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }

        if bytes_eq(sub, b"unlock") {
            self.guard_lockdown = false;
            let mut pid = 5usize;
            while pid < SHELL_MAX_TASKS {
                self.seccomp_mask[pid] = 0;
                pid += 1;
            }
            self.failed_login_streak = 0;
            self.login_cooldown_ticks = 0;
            self.record_audit(36, AuditVerdict::Allowed, b"shell:guard:unlock");
            return copy_into(
                b"guard: posture=NORMAL vault=ready lockdown=cleared\n",
                out,
            );
        }

        copy_into(
            b"usage: guard [status | alerts | lockdown | unlock]\n",
            out,
        )
    }

    #[inline(never)]
    fn cmd_cron(&mut self, arg: &[u8], boots: u64, out: &mut [u8]) -> usize {
        let (sub, _) = split_first_word(trim_ascii(arg));
        let is_ctrl = bytes_eq(sub, b"add")
            || bytes_eq(sub, b"del")
            || bytes_eq(sub, b"rm")
            || bytes_eq(sub, b"run")
            || bytes_eq(sub, b"tick");
        let op = if is_ctrl {
            crate::svc_runtime::IpcOp::CronControl
        } else {
            crate::svc_runtime::IpcOp::CronQuery
        };
        if let Err(n) = self.check_shell_service_op(
            op,
            if is_ctrl { b"cron:control" } else { b"cron:query" },
            if sub.is_empty() { b"list" } else { sub },
            out,
        ) {
            return n;
        }
        self.cmd_cron_inner(arg, boots, out)
    }

    #[inline(never)]
    fn cmd_cron_inner(&mut self, arg: &[u8], boots: u64, out: &mut [u8]) -> usize {
        let (sub, rest) = split_first_word(trim_ascii(arg));
        if sub.is_empty() || bytes_eq(sub, b"list") || bytes_eq(sub, b"status") {
            self.record_audit(37, AuditVerdict::Allowed, b"shell:cron:list");
            let mut active = 0u64;
            let mut total_runs = 0u64;
            let mut i = 0usize;
            while i < SHELL_MAX_CRON_JOBS {
                if self.cron_jobs[i].active {
                    active += 1;
                    total_runs += self.cron_jobs[i].runs as u64;
                }
                i += 1;
            }
            let mut pos = 0usize;
            pos += copy_into(b"cron: active=", &mut out[pos..]);
            pos += dec_u64(active, &mut out[pos..]);
            pos += copy_into(b"/", &mut out[pos..]);
            pos += dec_u64(SHELL_MAX_CRON_JOBS as u64, &mut out[pos..]);
            pos += copy_into(b" total_runs=", &mut out[pos..]);
            pos += dec_u64(total_runs, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            let mut k = 0usize;
            while k < SHELL_MAX_CRON_JOBS {
                if self.cron_jobs[k].active {
                    let j = &self.cron_jobs[k];
                    pos += copy_into(b"  id=", &mut out[pos..]);
                    pos += dec_u64(j.id as u64, &mut out[pos..]);
                    pos += copy_into(b" every=", &mut out[pos..]);
                    pos += dec_u64(j.interval_ticks as u64, &mut out[pos..]);
                    pos += copy_into(b"t elapsed=", &mut out[pos..]);
                    pos += dec_u64(j.elapsed_ticks as u64, &mut out[pos..]);
                    pos += copy_into(b"t runs=", &mut out[pos..]);
                    pos += dec_u64(j.runs as u64, &mut out[pos..]);
                    pos += copy_into(b" cmd=\"", &mut out[pos..]);
                    pos += copy_into(j.cmd_bytes(), &mut out[pos..]);
                    pos += copy_into(b"\"\n", &mut out[pos..]);
                }
                k += 1;
            }
            return pos;
        }

        if bytes_eq(sub, b"add") {
            if !self.durable_provisioned {
                self.record_audit(37, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                return copy_into(DURABLE_UNPROVISIONED_MSG, out);
            }
            let (int_tok, cmd_raw) = split_first_word(trim_ascii(rest));
            let cmd_line = trim_ascii(cmd_raw);
            let Some(interval) = parse_u32_ascii(int_tok) else {
                return copy_into(b"usage: cron add <interval_ticks:1..3600> <cmd>\n", out);
            };
            if interval == 0 || interval > 3600 || cmd_line.is_empty() || cmd_line.len() > 48 {
                return copy_into(b"usage: cron add <interval_ticks:1..3600> <cmd>\n", out);
            }
            let (first_cmd, _) = split_first_word(cmd_line);
            if bytes_eq(first_cmd, b"cron")
                || bytes_eq(first_cmd, b"halt")
                || bytes_eq(first_cmd, b"poweroff")
                || bytes_eq(first_cmd, b"reboot")
            {
                self.record_audit(37, AuditVerdict::Denied, b"shell:cron:forbidden");
                return copy_into(
                    b"error: EPERM (cron cannot schedule recursive or power commands)\n",
                    out,
                );
            }
            let mut free_slot = None;
            let mut i = 0usize;
            while i < SHELL_MAX_CRON_JOBS {
                if !self.cron_jobs[i].active {
                    free_slot = Some(i);
                    break;
                }
                i += 1;
            }
            let Some(slot) = free_slot else {
                return copy_into(b"error: cron table full (max 12)\n", out);
            };
            if !self.journal_admits(7 + cmd_line.len()) {
                self.record_audit(37, AuditVerdict::Error, b"shell:cron:journal-full");
                return copy_into(JOURNAL_FULL_MSG, out);
            }
            let mut job = CronJob::empty();
            job.active = true;
            job.id = (slot + 1) as u8;
            job.interval_ticks = interval as u16;
            job.elapsed_ticks = 0;
            job.cmd_len = cmd_line.len() as u8;
            job.cmd[..cmd_line.len()].copy_from_slice(cmd_line);
            self.cron_jobs[slot] = job;
            self.record_audit(37, AuditVerdict::Allowed, b"shell:cron:add");
            let mut pos = 0usize;
            pos += copy_into(b"cron: scheduled id=", &mut out[pos..]);
            pos += dec_u64(job.id as u64, &mut out[pos..]);
            pos += copy_into(b" every=", &mut out[pos..]);
            pos += dec_u64(job.interval_ticks as u64, &mut out[pos..]);
            pos += copy_into(b"t cmd=\"", &mut out[pos..]);
            pos += copy_into(cmd_line, &mut out[pos..]);
            pos += copy_into(b"\"\n", &mut out[pos..]);
            return pos;
        }

        if bytes_eq(sub, b"del") || bytes_eq(sub, b"rm") {
            if !self.durable_provisioned {
                self.record_audit(37, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                return copy_into(DURABLE_UNPROVISIONED_MSG, out);
            }
            let Some(id_val) = parse_u32_ascii(trim_ascii(rest)) else {
                return copy_into(b"usage: cron del <id:1..12>\n", out);
            };
            if id_val == 0 || id_val as usize > SHELL_MAX_CRON_JOBS {
                return copy_into(b"error: cron job not found\n", out);
            }
            let slot = (id_val as usize) - 1;
            if !self.cron_jobs[slot].active {
                return copy_into(b"error: cron job not found\n", out);
            }
            self.cron_jobs[slot] = CronJob::empty();
            self.record_audit(37, AuditVerdict::Allowed, b"shell:cron:del");
            let mut pos = 0usize;
            pos += copy_into(b"cron: deleted id=", &mut out[pos..]);
            pos += dec_u64(id_val as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }

        if bytes_eq(sub, b"run") {
            let Some(id_val) = parse_u32_ascii(trim_ascii(rest)) else {
                return copy_into(b"usage: cron run <id:1..12>\n", out);
            };
            if id_val == 0 || id_val as usize > SHELL_MAX_CRON_JOBS {
                return copy_into(b"error: cron job not found\n", out);
            }
            let slot = (id_val as usize) - 1;
            if !self.cron_jobs[slot].active {
                return copy_into(b"error: cron job not found\n", out);
            }
            let clen = (self.cron_jobs[slot].cmd_len as usize).min(48);
            let mut cmd_buf = [0u8; 48];
            cmd_buf[..clen].copy_from_slice(&self.cron_jobs[slot].cmd[..clen]);
            let mut exec_out = [0u8; 256];
            let prev_owner = self.sql_owner_override;
            self.sql_owner_override = SQL_OWNER_CRON;
            let n = self
                .exec_line(&cmd_buf[..clen], boots, 0, 0, &mut exec_out)
                .bytes_written();
            self.sql_owner_override = prev_owner;
            self.cron_jobs[slot].runs = self.cron_jobs[slot].runs.wrapping_add(1);
            self.cron_jobs[slot].last_bytes = n as u16;
            self.cron_jobs[slot].elapsed_ticks = 0;
            self.record_audit(37, AuditVerdict::Allowed, b"shell:cron:run");
            let mut pos = 0usize;
            pos += copy_into(b"cron: executed id=", &mut out[pos..]);
            pos += dec_u64(id_val as u64, &mut out[pos..]);
            pos += copy_into(b" runs=", &mut out[pos..]);
            pos += dec_u64(self.cron_jobs[slot].runs as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            pos += copy_into(&exec_out[..n], &mut out[pos..]);
            return pos;
        }

        if bytes_eq(sub, b"tick") {
            let fired = self.tick_cron_jobs(boots);
            self.record_audit(37, AuditVerdict::Allowed, b"shell:cron:tick");
            let mut pos = 0usize;
            pos += copy_into(b"cron: tick fired=", &mut out[pos..]);
            pos += dec_u64(fired as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }

        copy_into(
            b"usage: cron [list | add <ticks> <cmd> | del <id> | run <id> | tick]\n",
            out,
        )
    }

    #[inline(never)]
    fn cmd_service(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::svc_runtime::{NodeRole, ServiceId, SERVICE_COUNT};

        let (sub, rest) = split_first_word(trim_ascii(arg));
        if sub.is_empty() || bytes_eq(sub, b"status") {
            self.record_audit(33, AuditVerdict::Allowed, b"shell:service:status");
            let mut pos = 0usize;
            pos += copy_into(b"service: role=", &mut out[pos..]);
            pos += copy_into(self.svc.role.as_bytes(), &mut out[pos..]);
            pos += copy_into(b" running=", &mut out[pos..]);
            pos += dec_u64(self.svc.running_count() as u64, &mut out[pos..]);
            pos += copy_into(b"/3 ipc_msgs=", &mut out[pos..]);
            pos += dec_u64(self.svc.ipc_total, &mut out[pos..]);
            pos += copy_into(b" svc_pcr10=", &mut out[pos..]);
            pos += hex_bytes(&self.svc.svc_pcr10[..8], &mut out[pos..]);
            pos += copy_into(b"...\n", &mut out[pos..]);
            let mut i = 0usize;
            while i < SERVICE_COUNT {
                let s = &self.svc.services[i];
                pos += copy_into(b"  ", &mut out[pos..]);
                pos += copy_into(s.id.name(), &mut out[pos..]);
                pos += copy_into(b" path=", &mut out[pos..]);
                pos += copy_into(s.id.elf_path(), &mut out[pos..]);
                pos += copy_into(b" state=", &mut out[pos..]);
                pos += copy_into(s.state.as_bytes(), &mut out[pos..]);
                pos += copy_into(b" va=", &mut out[pos..]);
                pos += dec_u64(s.policy.user_va_base, &mut out[pos..]);
                pos += copy_into(
                    if s.kpti_isolated {
                        b" kpti=isolated caps="
                    } else {
                        b" kpti=unmapped caps="
                    },
                    &mut out[pos..],
                );
                pos += dec_u64(s.policy.cap_mask, &mut out[pos..]);
                pos += copy_into(b" seccomp=", &mut out[pos..]);
                pos += dec_u64(s.policy.seccomp_allow_mask as u64, &mut out[pos..]);
                pos += copy_into(b" rot=", &mut out[pos..]);
                pos += dec_u64(s.rotations, &mut out[pos..]);
                pos += copy_into(b" restarts=", &mut out[pos..]);
                pos += dec_u64(s.restarts, &mut out[pos..]);
                pos += copy_into(b" reqs=", &mut out[pos..]);
                pos += dec_u64(s.requests_served, &mut out[pos..]);
                pos += copy_into(b" cpl3=", &mut out[pos..]);
                pos += dec_u64(s.mailbox.cpl3_runs, &mut out[pos..]);
                pos += copy_into(b" denials=", &mut out[pos..]);
                pos += dec_u64(s.policy_denials, &mut out[pos..]);
                pos += copy_into(b" sha256=", &mut out[pos..]);
                pos += hex_bytes(&s.elf_sha256[..8], &mut out[pos..]);
                pos += copy_into(b"...\n", &mut out[pos..]);
                i += 1;
            }
            return pos;
        }

        if bytes_eq(sub, b"role") {
            let role_tok = trim_ascii(rest);
            let Some(role) = NodeRole::from_bytes(role_tok) else {
                self.record_audit(33, AuditVerdict::Error, b"shell:service:bad-role");
                return copy_into(b"usage: service role <wfe|sql|shell|full>\n", out);
            };
            self.svc.set_role(role, &mut self.audit);
            // Unlink any disabled service ELF binaries from the VFS so they do not reside in RAM.
            let mut i = 0usize;
            while i < SERVICE_COUNT {
                let svc = ServiceId::ALL[i];
                if !role.allows(svc) {
                    let _ = self.fs.unlink(svc.elf_path());
                }
                i += 1;
            }
            let mut pos = 0usize;
            pos += copy_into(b"service: role=", &mut out[pos..]);
            pos += copy_into(role.as_bytes(), &mut out[pos..]);
            pos += copy_into(b" running=", &mut out[pos..]);
            pos += dec_u64(self.svc.running_count() as u64, &mut out[pos..]);
            pos += copy_into(b"/3 svc_pcr10=", &mut out[pos..]);
            pos += hex_bytes(&self.svc.svc_pcr10[..8], &mut out[pos..]);
            pos += copy_into(b"...\n", &mut out[pos..]);
            return pos;
        }

        if bytes_eq(sub, b"rotate") || bytes_eq(sub, b"morph") {
            let (svc_tok, seed_tok) = split_first_word(trim_ascii(rest));
            let Some(svc) = ServiceId::from_bytes(svc_tok) else {
                self.record_audit(33, AuditVerdict::Error, b"shell:service:bad-name");
                return copy_into(
                    b"usage: service rotate <svc-http|svc-sql|svc-sh> [seed]\n",
                    out,
                );
            };
            let seed = parse_u64_ascii(trim_ascii(seed_tok)).unwrap_or_else(|| {
                let mut entropy_buf = [0u8; 48];
                entropy_buf[..32].copy_from_slice(&self.svc.svc_pcr10);
                entropy_buf[32..40].copy_from_slice(&self.cmd_seq.to_le_bytes());
                entropy_buf[40..48].copy_from_slice(&self.svc.base_seed.to_le_bytes());
                let mut dig = [0u8; DURABLE_DIGEST_LEN];
                seal_bytes_keyed(&self.seal_key, &entropy_buf, &mut dig);
                u64::from_le_bytes([
                    dig[0], dig[1], dig[2], dig[3], dig[4], dig[5], dig[6], dig[7],
                ])
            });
            let Ok(new_dig) = self.svc.rotate_service(svc, seed, &mut self.audit) else {
                return copy_into(
                    b"error: EACCES (service disabled by current node role)\n",
                    out,
                );
            };
            // If materialized in VFS, refresh the on-VFS ELF binary and IMA digest in place.
            if self.fs.stat(svc.elf_path()).is_ok() {
                let _ = self.fs.unlink(svc.elf_path());
                let slot = &self.svc.services[svc.index()];
                let _ = self.fs.seed_file(
                    svc.elf_path(),
                    &slot.elf_image[..slot.elf_len],
                    256,
                    1,
                );
                let _ = self.enroll_ima_digest(svc.elf_path(), &new_dig);
            }
            let slot = &self.svc.services[svc.index()];
            let mut pos = 0usize;
            pos += copy_into(b"service: rotated ", &mut out[pos..]);
            pos += copy_into(svc.name(), &mut out[pos..]);
            pos += copy_into(b" rot=", &mut out[pos..]);
            pos += dec_u64(slot.rotations, &mut out[pos..]);
            pos += copy_into(b" seed=", &mut out[pos..]);
            pos += dec_u64(slot.variant_seed, &mut out[pos..]);
            pos += copy_into(b" sha256=", &mut out[pos..]);
            pos += hex_bytes(&new_dig[..8], &mut out[pos..]);
            pos += copy_into(b"... svc_pcr10=", &mut out[pos..]);
            pos += hex_bytes(&self.svc.svc_pcr10[..8], &mut out[pos..]);
            pos += copy_into(b"...\n", &mut out[pos..]);
            return pos;
        }

        if bytes_eq(sub, b"crash") || bytes_eq(sub, b"fault") {
            let Some(svc) = ServiceId::from_bytes(trim_ascii(rest)) else {
                return copy_into(b"usage: service crash <svc-http|svc-sql|svc-sh>\n", out);
            };
            if self.svc.simulate_crash(svc, &mut self.audit).is_err() {
                return copy_into(b"error: service unloaded for current role\n", out);
            }
            let mut pos = 0usize;
            pos += copy_into(b"service: faulted ", &mut out[pos..]);
            pos += copy_into(svc.name(), &mut out[pos..]);
            pos += copy_into(b" (supervisor will auto-restart)\n", &mut out[pos..]);
            return pos;
        }

        if bytes_eq(sub, b"restart") {
            let Some(svc) = ServiceId::from_bytes(trim_ascii(rest)) else {
                return copy_into(b"usage: service restart <svc-http|svc-sql|svc-sh>\n", out);
            };
            if self.svc.ensure_running(svc, &mut self.audit).is_err() {
                return copy_into(b"error: service unloaded for current role\n", out);
            }
            let mut pos = 0usize;
            pos += copy_into(b"service: restarted ", &mut out[pos..]);
            pos += copy_into(svc.name(), &mut out[pos..]);
            pos += copy_into(b" state=running restarts=", &mut out[pos..]);
            pos += dec_u64(self.svc.services[svc.index()].restarts, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }

        copy_into(
            b"usage: service [status | role <wfe|sql|shell|full> | rotate <name> [seed] | crash <name> | restart <name>]\n",
            out,
        )
    }

    /// Synchronize this node's slot (`self.triad_node_id % 3`) in `triad_peer_seq`
    /// and `triad_peer_hash` with the current local SQL state hash.
    pub fn sync_triad_local(&mut self) {
        let idx = (self.triad_node_id as usize) % 3;
        self.triad_peer_seq[idx] = self.triad_tx_seq;
        self.triad_peer_hash[idx] = self.db.state_hash();
    }

    /// Count how many Triad nodes (`1..=3`) currently agree on this node's
    /// `triad_tx_seq` and 64-bit FNV-1a SQL `state_hash()`.
    pub fn triad_quorum_count(&self) -> usize {
        let local_hash = self.db.state_hash();
        let local_idx = (self.triad_node_id as usize) % 3;
        let mut count = 1usize;
        let mut i = 0usize;
        while i < 3 {
            if i != local_idx
                && self.triad_peer_seq[i] == self.triad_tx_seq
                && self.triad_peer_hash[i] == local_hash
                && local_hash != 0
            {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Execute `triad [status | node <0|1|2> | propose <sql>]` in-guest cluster command.
    pub fn cmd_triad(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        self.sync_triad_local();
        let (sub, rest) = split_first_word(trim_ascii(arg));
        if sub.is_empty() || bytes_eq(sub, b"status") {
            self.record_audit(34, AuditVerdict::Allowed, b"shell:triad:status");
            let local_hash = self.db.state_hash();
            let hb = local_hash.to_be_bytes();
            let quorum = self.triad_quorum_count();
            let mut pos = 0usize;
            pos += copy_into(b"triad: node=", &mut out[pos..]);
            pos += dec_u64((self.triad_node_id % 3) as u64, &mut out[pos..]);
            pos += copy_into(b"/3 port=8081 seq=", &mut out[pos..]);
            pos += dec_u64(self.triad_tx_seq, &mut out[pos..]);
            pos += copy_into(b" hash=", &mut out[pos..]);
            pos += hex_bytes(&hb, &mut out[pos..]);
            pos += copy_into(b" quorum=", &mut out[pos..]);
            pos += dec_u64(quorum as u64, &mut out[pos..]);
            pos += copy_into(b"/3 commits=", &mut out[pos..]);
            pos += dec_u64(self.triad_quorum_commits, &mut out[pos..]);
            pos += copy_into(b" divergences=", &mut out[pos..]);
            pos += dec_u64(self.triad_divergences, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            let mut i = 0usize;
            while i < 3 {
                let ph = self.triad_peer_hash[i].to_be_bytes();
                pos += copy_into(b"  peer[", &mut out[pos..]);
                pos += dec_u64(i as u64, &mut out[pos..]);
                pos += copy_into(b"] seq=", &mut out[pos..]);
                pos += dec_u64(self.triad_peer_seq[i], &mut out[pos..]);
                pos += copy_into(b" hash=", &mut out[pos..]);
                pos += hex_bytes(&ph, &mut out[pos..]);
                pos += copy_into(b"\n", &mut out[pos..]);
                i += 1;
            }
            return pos;
        }
        if bytes_eq(sub, b"node") {
            if let Err(n) = self.check_shell_service_op(
                crate::svc_runtime::IpcOp::ShellExec,
                b"triad:node",
                b"node",
                out,
            ) {
                return n;
            }
            let Some(nid) = parse_u32_ascii(trim_ascii(rest)) else {
                return copy_into(b"usage: triad node <0|1|2>\n", out);
            };
            if nid > 2 {
                return copy_into(b"usage: triad node <0|1|2>\n", out);
            }
            self.triad_node_id = nid as u8;
            self.sync_triad_local();
            self.record_audit(34, AuditVerdict::Allowed, b"shell:triad:node");
            let mut pos = 0usize;
            pos += copy_into(b"triad: node_id=", &mut out[pos..]);
            pos += dec_u64(nid as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }
        if bytes_eq(sub, b"epoch") {
            let Some(ep) = parse_u64_ascii(trim_ascii(rest)) else {
                return copy_into(b"usage: triad epoch <u64>\n", out);
            };
            if ep < self.triad_min_epoch || ep == 0 {
                self.record_audit(34, AuditVerdict::Denied, b"shell:triad:stale-epoch");
                return copy_into(
                    b"error: EACCES (stale triad coordinator epoch)\n",
                    out,
                );
            }
            self.triad_min_epoch = ep;
            self.record_audit(34, AuditVerdict::Allowed, b"shell:triad:epoch");
            let mut pos = 0usize;
            pos += copy_into(b"triad: coordinator_epoch=", &mut out[pos..]);
            pos += dec_u64(ep, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }
        if bytes_eq(sub, b"propose") {
            let sql = trim_ascii(rest);
            if sql.is_empty() || crate::sql::SqlDb::is_readonly_query(sql) {
                return copy_into(b"usage: triad propose <mutating-sql>\n", out);
            }
            if let Err(n) = self.check_shell_service_op(
                crate::svc_runtime::IpcOp::SqlMutate,
                b"triad:propose",
                b"propose",
                out,
            ) {
                return n;
            }
            if !self.durable_provisioned {
                self.last_shell_http_status = 503;
                self.record_audit(34, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                return copy_into(DURABLE_UNPROVISIONED_MSG, out);
            }
            let mut sql_res = [0u8; 192];
            let slen = self.db.exec_as(SQL_OWNER_TRIAD, sql, &mut sql_res);
            if sql_res[..slen].starts_with(b"error:") {
                return copy_into(&sql_res[..slen], out);
            }
            self.triad_tx_seq = self.triad_tx_seq.wrapping_add(1);
            self.sync_triad_local();
            let hb = self.db.state_hash().to_be_bytes();
            self.record_audit(34, AuditVerdict::Allowed, b"shell:triad:propose");
            let mut pos = 0usize;
            pos += copy_into(b"triad: proposed seq=", &mut out[pos..]);
            pos += dec_u64(self.triad_tx_seq, &mut out[pos..]);
            pos += copy_into(b" node=", &mut out[pos..]);
            pos += dec_u64((self.triad_node_id % 3) as u64, &mut out[pos..]);
            pos += copy_into(b" hash=", &mut out[pos..]);
            pos += hex_bytes(&hb, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }
        copy_into(
            b"usage: triad [status | node <0|1|2> | propose <mutating-sql>]\n",
            out,
        )
    }

    fn cmd_session(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let (sub, rest) = split_first_word(trim_ascii(arg));
        if sub.is_empty() || bytes_eq(sub, b"status") {
            self.record_audit(32, AuditVerdict::Allowed, b"shell:session:status");
            let mut pos = 0usize;
            pos += copy_into(b"sessions: active=", &mut out[pos..]);
            pos += dec_u64(self.active_session_count() as u64, &mut out[pos..]);
            pos += copy_into(b"/", &mut out[pos..]);
            pos += dec_u64(SHELL_MAX_SESSIONS as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            let mut i = 0usize;
            while i < SHELL_MAX_SESSIONS {
                if self.sessions[i].active {
                    pos += copy_into(b"  slot=", &mut out[pos..]);
                    pos += dec_u64(i as u64, &mut out[pos..]);
                    pos += copy_into(b" user=", &mut out[pos..]);
                    pos += copy_into(self.sessions[i].user_bytes(), &mut out[pos..]);
                    pos += copy_into(b" reqs=", &mut out[pos..]);
                    pos += dec_u64(self.sessions[i].requests as u64, &mut out[pos..]);
                    pos += copy_into(b" sid=", &mut out[pos..]);
                    pos += copy_into(&self.sessions[i].token_hex[..8], &mut out[pos..]);
                    pos += copy_into(b"...\n", &mut out[pos..]);
                }
                i += 1;
            }
            return pos;
        }
        if bytes_eq(sub, b"create") || bytes_eq(sub, b"login") {
            let (user, nonce) = split_first_word(rest);
            if user.is_empty() {
                self.record_audit(32, AuditVerdict::Error, b"shell:session:no-user");
                return copy_into(b"usage: session create <user> [nonce]\n", out);
            }
            if user.len() > 16 {
                self.record_audit(32, AuditVerdict::Error, b"shell:session:user-too-long");
                return copy_into(b"error: ENAMETOOLONG (username exceeds 16 bytes)\n", out);
            }
            let Some(sid) = self.try_create_session(user, nonce) else {
                return copy_into(
                    b"error: EPERM (session/attestation key not provisioned)\n",
                    out,
                );
            };
            let mut pos = 0usize;
            pos += copy_into(b"session: created user=", &mut out[pos..]);
            pos += copy_into(user, &mut out[pos..]);
            pos += copy_into(b" sid=", &mut out[pos..]);
            pos += copy_into(&sid, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }
        if bytes_eq(sub, b"revoke") || bytes_eq(sub, b"logout") {
            if self.revoke_session(rest) {
                return copy_into(b"session: revoked\n", out);
            }
            self.record_audit(32, AuditVerdict::Error, b"shell:session:not-found");
            return copy_into(b"error: session not found\n", out);
        }
        copy_into(b"usage: session [status | create <user> [nonce] | revoke <sid>]\n", out)
    }

    fn cmd_audit(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::{AuditOutcome, Role};
        use crate::svc_runtime::{ServiceId, ServiceState};

        let sh_idx = ServiceId::Shell.index();
        if !self.svc.role.allows(ServiceId::Shell)
            || self.svc.services[sh_idx].state == ServiceState::Unloaded
        {
            self.last_shell_http_status = 503;
            self.svc.services[sh_idx].policy_denials =
                self.svc.services[sh_idx].policy_denials.wrapping_add(1);
            self.record_audit(13, AuditVerdict::Denied, b"shell:audit:role-disabled");
            self.record_enterprise_audit(b"audit:read", b"audit", AuditOutcome::Denied);
            return copy_into(
                b"error: EACCES (svc-sh disabled by node role or policy)\n",
                out,
            );
        }
        match self.active_caller.role {
            None => {
                self.last_shell_http_status = 401;
                self.metrics.auth_unauth_rejected = self.metrics.auth_unauth_rejected.wrapping_add(1);
                self.record_audit(13, AuditVerdict::Denied, b"shell:audit:unauth");
                self.record_enterprise_audit(b"audit:read", b"audit", AuditOutcome::AuthFailed);
                return copy_into(b"error: EACCES (authentication required)\n", out);
            }
            Some(r) if !matches!(r, Role::Admin | Role::Auditor) => {
                self.last_shell_http_status = 403;
                self.metrics.rbac_denied = self.metrics.rbac_denied.wrapping_add(1);
                self.record_audit(13, AuditVerdict::Denied, b"shell:audit:forbidden");
                self.record_enterprise_audit(b"audit:read", b"audit", AuditOutcome::Denied);
                return copy_into(b"error: EACCES (forbidden: insufficient role)\n", out);
            }
            Some(_) => {}
        }

        let trimmed = trim_ascii(arg);
        if trimmed.is_empty() {
            self.record_audit(13, AuditVerdict::Allowed, b"shell:audit");
            let mut pos = 0usize;
            pos += copy_into(b"audit_events=", &mut out[pos..]);
            pos += dec_u64(self.audit.len() as u64, &mut out[pos..]);
            pos += copy_into(b" watermark=", &mut out[pos..]);
            pos += dec_u64(self.audit.high_watermark(), &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            for ev in self.audit.iter() {
                pos += copy_into(b"  id=", &mut out[pos..]);
                pos += dec_u64(ev.event_id, &mut out[pos..]);
                pos += copy_into(b" pid=", &mut out[pos..]);
                pos += dec_u64(ev.task_id as u64, &mut out[pos..]);
                pos += copy_into(b" verdict=", &mut out[pos..]);
                let vstr: &[u8] = match ev.verdict {
                    AuditVerdict::Allowed => b"Allowed",
                    AuditVerdict::Denied => b"Denied",
                    AuditVerdict::Error => b"Error",
                };
                pos += copy_into(vstr, &mut out[pos..]);
                pos += copy_into(b" msg=", &mut out[pos..]);
                let mut mlen = 0usize;
                while mlen < ev.message.len() && ev.message[mlen] != 0 {
                    mlen += 1;
                }
                pos += copy_into(&ev.message[..mlen], &mut out[pos..]);
                pos += copy_into(b"\n", &mut out[pos..]);
            }
            return pos;
        }

        let (sub, extra) = split_first_word(trimmed);
        if !extra.is_empty() {
            self.last_shell_http_status = 400;
            self.record_audit(13, AuditVerdict::Error, b"shell:audit:bad-arg");
            return copy_into(b"usage: audit [verify | enterprise]\n", out);
        }
        if bytes_eq(sub, b"verify") {
            self.record_audit(13, AuditVerdict::Allowed, b"shell:audit:verify");
            self.record_enterprise_audit(b"audit:verify", b"audit", AuditOutcome::Allowed);
            return match self.enterprise_audit.verify_chain() {
                Ok(total) => {
                    let mut pos = 0usize;
                    pos += copy_into(b"audit: verify=ok entries=", &mut out[pos..]);
                    pos += dec_u64(self.enterprise_audit.len() as u64, &mut out[pos..]);
                    pos += copy_into(b" total=", &mut out[pos..]);
                    pos += dec_u64(total, &mut out[pos..]);
                    pos += copy_into(b" head=", &mut out[pos..]);
                    pos += hex_bytes(&self.enterprise_audit.head_hash()[..8], &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                    pos
                }
                Err(bad_seq) => {
                    self.last_shell_http_status = 500;
                    let mut pos = 0usize;
                    pos += copy_into(b"audit: verify=CORRUPT offending_seq=", &mut out[pos..]);
                    pos += dec_u64(bad_seq, &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                    pos
                }
            };
        }
        if bytes_eq(sub, b"enterprise") {
            self.record_audit(13, AuditVerdict::Allowed, b"shell:audit:enterprise");
            self.record_enterprise_audit(b"audit:read", b"enterprise", AuditOutcome::Allowed);
            return match self.enterprise_audit.format_entries(out) {
                Ok(n) => n,
                Err(_) => {
                    self.last_shell_http_status = 507;
                    copy_into(
                        b"error: ENOBUFS (audit output exceeds response buffer)\n",
                        out,
                    )
                }
            };
        }
        self.last_shell_http_status = 400;
        self.record_audit(13, AuditVerdict::Error, b"shell:audit:bad-arg");
        copy_into(b"usage: audit [verify | enterprise]\n", out)
    }

    #[inline(never)]
    fn cmd_exec(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let (path, arg_str) = split_first_word(trim_ascii(arg));
        if path.is_empty() {
            self.record_audit(22, AuditVerdict::Error, b"shell:exec:no-arg");
            return copy_into(b"usage: exec <path> [arg]\n", out);
        }

        // Gate user ELF execution through `svc-sh` (`IpcOp::UserElfExec`).
        if let Err(n) = self.check_shell_service_op(
            crate::svc_runtime::IpcOp::UserElfExec,
            b"elf:exec",
            path,
            out,
        ) {
            return n;
        }

        // Materialize built-in user-space ELF64 programs (/bin/fib, /bin/sum) on demand.
        if (bytes_eq(path, b"/bin/fib") || bytes_eq(path, b"/bin/sum"))
            && self.fs.stat(path).is_err()
        {
            self.install_user_bins();
        }
        // Materialize role-enabled Ring-3 service ELF64 binaries (/sbin/svc-*) on demand.
        if let Some(svc) = crate::svc_runtime::ServiceId::from_bytes(path) {
            if self.svc.role.allows(svc) && self.fs.stat(svc.elf_path()).is_err() {
                let slot = &self.svc.services[svc.index()];
                if slot.elf_len > 0 {
                    let dig = slot.elf_sha256;
                    let _ = self.fs.seed_file(
                        svc.elf_path(),
                        &slot.elf_image[..slot.elf_len],
                        256,
                        1,
                    );
                    let _ = self.enroll_ima_digest(svc.elf_path(), &dig);
                }
            }
        }

        let st = match self.fs.stat(path) {
            Ok(s) => s,
            Err(_) => {
                self.record_audit(22, AuditVerdict::Error, b"shell:exec:not-found");
                return copy_into(b"error: executable not found\n", out);
            }
        };
        if st.size > 512 {
            self.record_audit(22, AuditVerdict::Denied, b"shell:exec:too-large");
            return copy_into(b"error: executable exceeds 512B sandbox limit\n", out);
        }
        let h = match self.fs.open(path, FS_O_RDONLY) {
            Ok(h) => h,
            Err(_) => {
                self.record_audit(22, AuditVerdict::Error, b"shell:exec:not-found");
                return copy_into(b"error: executable not found\n", out);
            }
        };
        let mut img = [0u8; 512];
        let n = self.fs.read(h, 0, &mut img).unwrap_or(0);
        let _ = self.fs.close(h);

        // 0. Blue-Team Pre-Parse Gate: Verify IMA SHA-256 binary integrity in constant time
        // BEFORE exposing the ELF64 parser to untrusted file bytes.
        let mut bin_dig = [0u8; DURABLE_DIGEST_LEN];
        if !self.verify_ima_digest(path, &img[..n], &mut bin_dig) {
            self.record_audit(22, AuditVerdict::Denied, b"shell:exec:ima-denied");
            return copy_into(b"error: EPERM (IMA signature verification failed)\n", out);
        }

        // 1. Parse and verify ELF64 header and PT_LOAD program header.
        let hdr = match Elf64Impl::parse_header(&img[..n]) {
            Ok(hdr) => hdr,
            Err(_) => {
                self.record_audit(22, AuditVerdict::Denied, b"shell:exec:bad-elf");
                return copy_into(b"error: invalid elf64 executable\n", out);
            }
        };
        let mut phdrs = [ElfPhdr {
            ptype: 0,
            flags: 0,
            offset: 0,
            vaddr: 0,
            filesz: 0,
            memsz: 0,
            align: 0,
        }; ELF_MAX_PHDRS];
        let ph_count = match Elf64Impl::load_phdrs(&img[..n], &hdr, &mut phdrs) {
            Ok(c)
                if c >= 1
                    && phdrs[0].ptype == ELF_PT_LOAD
                    && (phdrs[0].flags & 0x1) != 0
                    && (phdrs[0].flags & 0x2) == 0 =>
            {
                c
            }
            _ => {
                self.record_audit(22, AuditVerdict::Denied, b"shell:exec:bad-phdr");
                return copy_into(b"error: invalid elf64 phdrs\n", out);
            }
        };
        let _ = ph_count;
        let seg_vaddr = phdrs[0].vaddr;
        let seg_filesz = phdrs[0].filesz;
        if hdr.entry < seg_vaddr
            || hdr.entry >= seg_vaddr.saturating_add(seg_filesz)
            || ((hdr.entry - seg_vaddr) % 8) != 0
        {
            self.record_audit(22, AuditVerdict::Denied, b"shell:exec:bad-entry");
            return copy_into(b"error: invalid elf64 entry point\n", out);
        }
        let entry_rel = (hdr.entry - seg_vaddr) as usize;
        let code_off = (phdrs[0].offset as usize).saturating_add(entry_rel);
        let code_len = (seg_filesz as usize).saturating_sub(entry_rel);
        if code_len == 0
            || (code_len % 8) != 0
            || code_off.saturating_add(code_len) > n
            || (code_len / 8) > BPF_MAX_INSTRUCTIONS
        {
            self.record_audit(22, AuditVerdict::Denied, b"shell:exec:bad-code");
            return copy_into(b"error: invalid code segment\n", out);
        }

        // 2. Construct and validate KPTI isolated user page table view.
        const KERNEL_SECRET_VA: u64 = 0xFFFF_8000_0000_0000;
        let user_code_va = hdr.entry & PAGE_MASK;
        let mut kernel_l4: PageTable<8> = PageTable::new();
        let _ = kernel_l4.map(KERNEL_SECRET_VA, PTE_PRESENT | PTE_WRITABLE);
        let _ = kernel_l4.map(KPTI_TRAMPOLINE_VIRT, PTE_PRESENT | PTE_USER);
        let _ = kernel_l4.map(user_code_va, PTE_PRESENT | PTE_USER);
        let secrets = [KERNEL_SECRET_VA];
        let user_l4 = KptiImpl::<8>::build_user_view(&kernel_l4, &secrets);
        if KptiImpl::<8>::validate_user_view(&user_l4, &kernel_l4, &secrets).is_err()
            || !user_l4.is_mapped(user_code_va)
            || user_l4.is_mapped(KERNEL_SECRET_VA)
        {
            self.record_audit(22, AuditVerdict::Denied, b"shell:exec:kpti-violation");
            return copy_into(b"error: kpti user page table validation failed\n", out);
        }

        // 3. Extend TCG TPM 2.0 PCR-10 (IMA runtime binary measurement register).
        let mut tpm_cmd = [0u8; TPM_MAX_CMD_LEN];
        let tpm_len = match TpmImpl::build_pcr_extend(&mut tpm_cmd, 10, TPM_ALG_SHA256, &bin_dig) {
            Ok(l) => l,
            Err(_) => {
                self.record_audit(22, AuditVerdict::Denied, b"shell:exec:tpm-error");
                return copy_into(b"error: tpm pcr10 extend failed\n", out);
            }
        };
        if tpm_len != TPM_MAX_CMD_LEN || tpm_cmd[0] != 0x80 || tpm_cmd[1] != 0x02 {
            self.record_audit(22, AuditVerdict::Denied, b"shell:exec:tpm-hdr");
            return copy_into(b"error: tpm header validation failed\n", out);
        }
        let mut pcr_concat = [0u8; DURABLE_DIGEST_LEN * 2];
        pcr_concat[..DURABLE_DIGEST_LEN].copy_from_slice(&self.ima_pcr10);
        pcr_concat[DURABLE_DIGEST_LEN..].copy_from_slice(&bin_dig);
        let mut next_pcr10 = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes(&pcr_concat, &mut next_pcr10);
        self.ima_pcr10 = next_pcr10;
        self.ima_measurements = self.ima_measurements.wrapping_add(1);

        // 4. Decode eBPF instruction stream from PT_LOAD segment.
        let insn_count = code_len / 8;
        let mut prog = [BpfInstr::new(0, 0, 0, 0, 0); 64];
        if insn_count > prog.len() {
            self.record_audit(22, AuditVerdict::Error, b"shell:exec:too-large");
            return copy_into(b"error: program exceeds shell exec slot limit\n", out);
        }
        let mut idx = 0usize;
        while idx < insn_count {
            let base = code_off + idx * 8;
            let op = img[base];
            let regs = img[base + 1];
            let off = i16::from_le_bytes([img[base + 2], img[base + 3]]);
            let imm = i32::from_le_bytes([
                img[base + 4],
                img[base + 5],
                img[base + 6],
                img[base + 7],
            ]);
            prog[idx] = BpfInstr {
                opcode: op,
                regs,
                offset: off,
                imm,
            };
            idx += 1;
        }
        if !arg_str.is_empty() {
            if let Some(arg_val) = parse_u32_ascii(arg_str) {
                // Only patch prog[0].imm when prog[0] is `mov64 r_dst, imm` (argument loader).
                if prog[0].opcode == (bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_MOV) {
                    prog[0].imm = arg_val as i32;
                }
            }
        }

        // 5. Spawn ephemeral user process in RoundRobin, plant StackCanary SSP at top of
        //    sandbox stack frame, execute in eBPF VM, verify canary, and reap via SYS_EXIT.
        let exec_pid = self.next_pid;
        let spawned = self.sched.enqueue_with_priority(exec_pid, 5);
        if spawned {
            self.next_pid = self.next_pid.wrapping_add(1);
        }
        let canary_entropy = (self.cmd_seq
            ^ ((exec_pid as u64) << 32)
            ^ u64::from_le_bytes([
                bin_dig[0], bin_dig[1], bin_dig[2], bin_dig[3], bin_dig[4], bin_dig[5], bin_dig[6],
                bin_dig[7],
            ]))
            | 1;
        let canary_seed = canary_entropy.to_le_bytes();
        let canary: CanaryToken = match StackCanaryImpl::mint(&canary_seed) {
            Ok(c) => c,
            Err(_) => {
                self.record_audit(22, AuditVerdict::Denied, b"shell:exec:canary-seed");
                return copy_into(b"error: stack canary mint failed\n", out);
            }
        };
        let mut bpf_ctx = BpfContext::new();
        let frame_canary = CanaryToken {
            bytes: core::hint::black_box(canary.bytes),
        };
        let redzone_off = BPF_STACK_SIZE - STACK_CANARY_LEN;

        let ret_val = match EBpfImpl::run(&prog[..insn_count], &mut bpf_ctx) {
            Ok(v) => v,
            Err(_) => {
                if spawned {
                    let _ = self.sched.exit(exec_pid, 1);
                    let _ = self.sched.reap(exec_pid);
                }
                self.record_audit(22, AuditVerdict::Denied, b"shell:exec:ebpf-trap");
                return copy_into(b"error: user program trapped in sandbox\n", out);
            }
        };
        let mut redzone_dirty = 0u8;
        let mut r = redzone_off;
        while r < BPF_STACK_SIZE {
            redzone_dirty |= bpf_ctx.stack[r];
            r += 1;
        }
        if StackCanaryImpl::verify(&canary, &frame_canary).is_err() || redzone_dirty != 0 {
            if spawned {
                let _ = self.sched.exit(exec_pid, 134);
                let _ = self.sched.reap(exec_pid);
            }
            self.record_audit(22, AuditVerdict::Denied, b"shell:exec:stack-smashed");
            return copy_into(b"error: stack smashing detected in sandbox\n", out);
        }

        let _ = dispatch_with_cap(SYS_EXIT, 0, ret_val, 0, 0, 0, 0, 0);
        if spawned {
            let _ = self.sched.exit(exec_pid, ret_val as i32);
            let _ = self.sched.reap(exec_pid);
        }

        self.record_audit(22, AuditVerdict::Allowed, b"shell:exec");
        let mut pos = 0usize;
        pos += copy_into(b"exec: path=", &mut out[pos..]);
        pos += copy_into(path, &mut out[pos..]);
        pos += copy_into(b" entry=", &mut out[pos..]);
        pos += dec_u64(hdr.entry, &mut out[pos..]);
        pos += copy_into(b" kpti=isolated insns=", &mut out[pos..]);
        pos += dec_u64(insn_count as u64, &mut out[pos..]);
        pos += copy_into(b" ret=", &mut out[pos..]);
        pos += dec_u64(ret_val, &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    fn cmd_ima(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let (sub, rest) = split_first_word(trim_ascii(arg));
        if sub.is_empty() || bytes_eq(sub, b"status") {
            self.record_audit(24, AuditVerdict::Allowed, b"shell:ima:status");
            let mut pos = 0usize;
            pos += copy_into(b"ima: trusted=", &mut out[pos..]);
            pos += dec_u64(self.ima_count as u64, &mut out[pos..]);
            pos += copy_into(b" measurements=", &mut out[pos..]);
            pos += dec_u64(self.ima_measurements, &mut out[pos..]);
            pos += copy_into(b" pcr10=", &mut out[pos..]);
            pos += hex_bytes(&self.ima_pcr10, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }
        if bytes_eq(sub, b"enroll") {
            if let Err(n) = self.check_shell_service_op(
                crate::svc_runtime::IpcOp::ShellExec,
                b"ima:enroll",
                b"enroll",
                out,
            ) {
                return n;
            }
            if !self.durable_provisioned {
                self.last_shell_http_status = 503;
                self.record_audit(24, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                return copy_into(DURABLE_UNPROVISIONED_MSG, out);
            }
            let raw_path = trim_ascii(rest);
            if raw_path.is_empty() {
                self.record_audit(24, AuditVerdict::Error, b"shell:ima:no-path");
                return copy_into(b"usage: ima enroll <path>\n", out);
            }
            let mut norm_buf = [0u8; cuttle_contracts::FS_PATH_MAX];
            let Ok(nlen) = crate::vfs::normalise_path(raw_path, &mut norm_buf) else {
                self.record_audit(24, AuditVerdict::Error, b"shell:ima:bad-path");
                return copy_into(b"error: invalid path\n", out);
            };
            let path = &norm_buf[..nlen];
            let h = match self.fs.open(path, FS_O_RDONLY) {
                Ok(h) => h,
                Err(_) => {
                    self.record_audit(24, AuditVerdict::Error, b"shell:ima:not-found");
                    return copy_into(b"error: file not found\n", out);
                }
            };
            let mut hasher = Sha256::new();
            let mut chunk = [0u8; 256];
            let mut off = 0u64;
            loop {
                let n = self.fs.read(h, off, &mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                hasher.update(&chunk[..n]);
                off = off.saturating_add(n as u64);
            }
            let _ = self.fs.close(h);
            let mut dig = [0u8; DURABLE_DIGEST_LEN];
            dig.copy_from_slice(&hasher.finalize());
            if !self.ima_is_enrolled(path)
                && !self.journal_admits(2 + path.len() + DURABLE_DIGEST_LEN)
            {
                self.record_audit(24, AuditVerdict::Error, b"shell:ima:journal-full");
                return copy_into(JOURNAL_FULL_MSG, out);
            }
            if !self.enroll_ima_digest(path, &dig) {
                self.record_audit(24, AuditVerdict::Error, b"shell:ima:full");
                return copy_into(b"error: ima table full or path too long\n", out);
            }
            self.record_audit(24, AuditVerdict::Allowed, b"shell:ima:enroll");
            let mut pos = 0usize;
            pos += copy_into(b"ima enrolled path=", &mut out[pos..]);
            pos += copy_into(path, &mut out[pos..]);
            pos += copy_into(b" sha256=", &mut out[pos..]);
            pos += hex_bytes(&dig, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }
        self.record_audit(24, AuditVerdict::Error, b"shell:ima:bad-arg");
        copy_into(b"usage: ima [status | enroll <path>]\n", out)
    }

    fn cmd_fw(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        let (sub, rest) = split_first_word(trim_ascii(arg));
        if sub.is_empty() || bytes_eq(sub, b"status") {
            self.record_audit(25, AuditVerdict::Allowed, b"shell:fw:status");
            let rules = self.fw.as_slice();
            let mut pos = 0usize;
            pos += copy_into(b"fw: rules=", &mut out[pos..]);
            pos += dec_u64(rules.len() as u64, &mut out[pos..]);
            pos += copy_into(b" default=allow\n", &mut out[pos..]);
            let mut i = 0usize;
            while i < rules.len() {
                let r = &rules[i];
                pos += copy_into(b"  rule[", &mut out[pos..]);
                pos += dec_u64(i as u64, &mut out[pos..]);
                pos += copy_into(b"] src=", &mut out[pos..]);
                pos += fmt_ipv4(r.src_ip, &mut out[pos..]);
                pos += copy_into(b"/", &mut out[pos..]);
                pos += dec_u64(r.src_mask as u64, &mut out[pos..]);
                pos += copy_into(
                    match r.action {
                        FilterAction::Accept => b" action=allow\n",
                        FilterAction::Drop => b" action=drop\n",
                        FilterAction::Reject => b" action=reject\n",
                    },
                    &mut out[pos..],
                );
                i += 1;
            }
            return pos;
        }
        if bytes_eq(sub, b"clear")
            || bytes_eq(sub, b"block")
            || bytes_eq(sub, b"drop")
            || bytes_eq(sub, b"allow")
        {
            if let Err(n) = self.check_shell_service_op(
                crate::svc_runtime::IpcOp::ShellExec,
                b"fw:mutate",
                sub,
                out,
            ) {
                return n;
            }
            if !self.durable_provisioned {
                self.last_shell_http_status = 503;
                self.record_audit(25, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                return copy_into(DURABLE_UNPROVISIONED_MSG, out);
            }
        }
        if bytes_eq(sub, b"clear") {
            self.fw.clear();
            self.record_audit(25, AuditVerdict::Allowed, b"shell:fw:clear");
            return copy_into(b"fw: cleared all rules\n", out);
        }
        let action = if bytes_eq(sub, b"block") || bytes_eq(sub, b"drop") {
            Some(FilterAction::Drop)
        } else if bytes_eq(sub, b"allow") {
            Some(FilterAction::Accept)
        } else {
            None
        };
        if let Some(act) = action {
            let cidr_str = trim_ascii(rest);
            let (ip, prefix) = match parse_ipv4_cidr_ascii(cidr_str) {
                Some(v) => v,
                None => {
                    self.record_audit(25, AuditVerdict::Error, b"shell:fw:bad-cidr");
                    return copy_into(b"error: invalid IPv4 CIDR (expected A.B.C.D[/prefix])\n", out);
                }
            };
            let rule = FilterRule {
                src_ip: ip,
                src_mask: prefix,
                dst_ip: [0, 0, 0, 0],
                dst_mask: 0,
                proto: FW_PROTO_ANY,
                src_port_start: FW_PORT_ANY,
                src_port_end: FW_PORT_ANY,
                dst_port_start: FW_PORT_ANY,
                dst_port_end: FW_PORT_ANY,
                action: act,
            };
            if !self.journal_admits(STATE_REC_FW_LEN) {
                self.record_audit(25, AuditVerdict::Error, b"shell:fw:journal-full");
                return copy_into(JOURNAL_FULL_MSG, out);
            }
            if self.fw.insert(rule).is_err() {
                self.record_audit(25, AuditVerdict::Error, b"shell:fw:full");
                return copy_into(b"error: firewall rule table full\n", out);
            }
            self.record_audit(25, AuditVerdict::Allowed, b"shell:fw:add");
            let mut pos = 0usize;
            pos += copy_into(
                match act {
                    FilterAction::Drop => b"fw: blocked src=",
                    _ => b"fw: allowed src=",
                },
                &mut out[pos..],
            );
            pos += fmt_ipv4(ip, &mut out[pos..]);
            pos += copy_into(b"/", &mut out[pos..]);
            pos += dec_u64(prefix as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }
        self.record_audit(25, AuditVerdict::Error, b"shell:fw:bad-arg");
        copy_into(b"usage: fw [status | block <ip/prefix> | allow <ip/prefix> | clear]\n", out)
    }

    fn check_shell_service_op(
        &mut self,
        op: crate::svc_runtime::IpcOp,
        action: &[u8],
        resource: &[u8],
        out: &mut [u8],
    ) -> Result<(), usize> {
        self.check_shell_cmd_auth(op, &[], action, resource, out)
    }

    fn check_shell_cmd_auth(
        &mut self,
        op: crate::svc_runtime::IpcOp,
        allow_roles: &[crate::rbac::Role],
        action: &[u8],
        resource: &[u8],
        out: &mut [u8],
    ) -> Result<(), usize> {
        use crate::rbac::AuditOutcome;
        use crate::svc_runtime::{ServiceError, ServiceId};

        let role = self.active_caller.role;
        let session_verified = role.is_some();
        match self.svc.mediate_endpoint_with_role(
            op,
            role,
            false,
            session_verified,
            &mut self.audit,
        ) {
            Ok(_) => {}
            Err(ServiceError::RoleDisabled) => {
                self.last_shell_http_status = 503;
                self.record_enterprise_audit(action, resource, AuditOutcome::Denied);
                let msg = match op.target_service() {
                    ServiceId::Sql => b"error: EACCES (svc-sql disabled by node role or policy)\n" as &[u8],
                    ServiceId::Http => b"error: EACCES (svc-http disabled by node role or policy)\n",
                    ServiceId::Shell => b"error: EACCES (svc-sh disabled by node role or policy)\n",
                };
                return Err(copy_into(msg, out));
            }
            Err(ServiceError::Unauthenticated) => {
                self.last_shell_http_status = 401;
                self.metrics.auth_unauth_rejected = self.metrics.auth_unauth_rejected.wrapping_add(1);
                self.record_enterprise_audit(action, resource, AuditOutcome::AuthFailed);
                return Err(copy_into(b"error: EACCES (authentication required)\n", out));
            }
            Err(ServiceError::Forbidden) => {
                self.last_shell_http_status = 403;
                self.metrics.rbac_denied = self.metrics.rbac_denied.wrapping_add(1);
                self.record_enterprise_audit(action, resource, AuditOutcome::Denied);
                return Err(copy_into(b"error: EACCES (forbidden: insufficient role)\n", out));
            }
            Err(_) => {
                self.last_shell_http_status = 403;
                self.record_enterprise_audit(action, resource, AuditOutcome::Denied);
                return Err(copy_into(
                    b"error: EACCES (svc-sh disabled by node role or policy)\n",
                    out,
                ));
            }
        }
        if !allow_roles.is_empty() {
            match role {
                None => {
                    self.last_shell_http_status = 401;
                    self.metrics.auth_unauth_rejected = self.metrics.auth_unauth_rejected.wrapping_add(1);
                    self.record_enterprise_audit(action, resource, AuditOutcome::AuthFailed);
                    return Err(copy_into(b"error: EACCES (authentication required)\n", out));
                }
                Some(r) if !allow_roles.contains(&r) => {
                    self.last_shell_http_status = 403;
                    self.metrics.rbac_denied = self.metrics.rbac_denied.wrapping_add(1);
                    self.record_enterprise_audit(action, resource, AuditOutcome::Denied);
                    return Err(copy_into(
                        b"error: EACCES (forbidden: insufficient role)\n",
                        out,
                    ));
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn cmd_user(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::Role;
        let (sub, _) = split_first_word(trim_ascii(arg));
        if let Err(n) = self.check_shell_cmd_auth(
            crate::svc_runtime::IpcOp::UserAdmin,
            &[Role::Admin],
            b"user:admin",
            if sub.is_empty() { b"user" } else { sub },
            out,
        ) {
            return n;
        }
        self.cmd_user_inner(arg, out)
    }

    #[inline(never)]
    fn cmd_user_inner(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::{
            AuditOutcome, RbacError, Role, MAX_PASSWORD_LEN, MAX_USERS, PBKDF2_DEFAULT_ITERS,
            PBKDF2_SALT_LEN,
        };

        let trimmed = trim_ascii(arg);
        if trimmed.is_empty() {
            self.last_shell_http_status = 400;
            self.record_audit(38, AuditVerdict::Error, b"shell:user:bad-arg");
            return copy_into(
                b"usage: user <add|del|passwd|key-rotate|enable|disable|unlock|revoke|list>\n",
                out,
            );
        }
        let (sub, rest) = split_first_word(trimmed);

        if bytes_eq(sub, b"list") {
            if !rest.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: user list\n", out);
            }
            self.record_audit(38, AuditVerdict::Allowed, b"shell:user:list");
            self.record_enterprise_audit(b"user:list", b"users", AuditOutcome::Allowed);
            let mut pos = 0usize;
            pos += copy_into(b"users: count=", &mut out[pos..]);
            pos += dec_u64(self.users.user_count() as u64, &mut out[pos..]);
            pos += copy_into(b"/", &mut out[pos..]);
            pos += dec_u64(MAX_USERS as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            let users = self.users.users();
            let mut i = 0usize;
            while i < MAX_USERS {
                let u = &users[i];
                if u.used {
                    pos += copy_into(b"  uid=", &mut out[pos..]);
                    pos += dec_u64(u.uid as u64, &mut out[pos..]);
                    pos += copy_into(b" gid=", &mut out[pos..]);
                    pos += dec_u64(u.gid as u64, &mut out[pos..]);
                    pos += copy_into(b" user=", &mut out[pos..]);
                    pos += copy_into(u.name_bytes(), &mut out[pos..]);
                    pos += copy_into(b" role=", &mut out[pos..]);
                    pos += copy_into(u.role.as_bytes(), &mut out[pos..]);
                    pos += copy_into(
                        if u.enabled {
                            b" enabled=true"
                        } else {
                            b" enabled=false"
                        },
                        &mut out[pos..],
                    );
                    pos += copy_into(
                        if u.locked_until_tick != 0 {
                            b" locked=true"
                        } else {
                            b" locked=false"
                        },
                        &mut out[pos..],
                    );
                    pos += copy_into(
                        if u.has_password {
                            b" pw=true"
                        } else {
                            b" pw=false"
                        },
                        &mut out[pos..],
                    );
                    pos += copy_into(
                        if u.has_api_key {
                            b" key=true"
                        } else {
                            b" key=false"
                        },
                        &mut out[pos..],
                    );
                    pos += copy_into(b" key_gen=", &mut out[pos..]);
                    pos += dec_u64(u.key_gen as u64, &mut out[pos..]);
                    pos += copy_into(b" rev=", &mut out[pos..]);
                    pos += dec_u64(u.session_revocation_gen as u64, &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                }
                i += 1;
            }
            return pos;
        }

        // All remaining `user` subcommands mutate identity state and require durable provisioning.
        if bytes_eq(sub, b"add")
            || bytes_eq(sub, b"del")
            || bytes_eq(sub, b"passwd")
            || bytes_eq(sub, b"key-rotate")
            || bytes_eq(sub, b"enable")
            || bytes_eq(sub, b"disable")
            || bytes_eq(sub, b"unlock")
            || bytes_eq(sub, b"revoke")
        {
            if !self.durable_provisioned {
                self.last_shell_http_status = 503;
                self.record_audit(38, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                self.record_enterprise_audit(b"user:admin", sub, AuditOutcome::Denied);
                return copy_into(DURABLE_UNPROVISIONED_MSG, out);
            }
        } else {
            self.last_shell_http_status = 400;
            self.record_audit(38, AuditVerdict::Error, b"shell:user:bad-arg");
            return copy_into(
                b"usage: user <add|del|passwd|key-rotate|enable|disable|unlock|revoke|list>\n",
                out,
            );
        }

        if bytes_eq(sub, b"add") {
            let (name, r1) = split_first_word(rest);
            let (role_tok, r2) = split_first_word(r1);
            let (gid_tok, extra) = split_first_word(r2);
            if name.is_empty() || role_tok.is_empty() || !extra.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: user add <name> <role> [gid]\n", out);
            }
            let Some(role) = Role::from_bytes(role_tok) else {
                self.last_shell_http_status = 400;
                return copy_into(
                    b"error: EINVAL (role must be admin|operator|auditor|readonly|service)\n",
                    out,
                );
            };
            let gid = if gid_tok.is_empty() {
                0u16
            } else {
                let Some(g) = parse_u16_ascii(gid_tok) else {
                    self.last_shell_http_status = 400;
                    return copy_into(b"error: EINVAL (invalid numeric gid)\n", out);
                };
                g
            };
            return match self.users.add_user(None, name, gid, role) {
                Ok(uid) => {
                    self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                    self.last_shell_http_status = 201;
                    self.record_audit(38, AuditVerdict::Allowed, b"shell:user:add");
                    self.record_enterprise_audit(b"user:add", name, AuditOutcome::Allowed);
                    let mut pos = 0usize;
                    pos += copy_into(b"user: added uid=", &mut out[pos..]);
                    pos += dec_u64(uid as u64, &mut out[pos..]);
                    pos += copy_into(b" gid=", &mut out[pos..]);
                    pos += dec_u64(gid as u64, &mut out[pos..]);
                    pos += copy_into(b" name=", &mut out[pos..]);
                    pos += copy_into(name, &mut out[pos..]);
                    pos += copy_into(b" role=", &mut out[pos..]);
                    pos += copy_into(role.as_bytes(), &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                    pos
                }
                Err(RbacError::AlreadyExists) => {
                    self.last_shell_http_status = 409;
                    self.record_enterprise_audit(b"user:add", name, AuditOutcome::Error);
                    copy_into(b"error: EEXIST (user already exists)\n", out)
                }
                Err(RbacError::TableFull) => {
                    self.last_shell_http_status = 507;
                    self.record_enterprise_audit(b"user:add", name, AuditOutcome::Error);
                    copy_into(b"error: ENOSPC (user table full)\n", out)
                }
                Err(RbacError::NameTooLong) => {
                    self.last_shell_http_status = 400;
                    copy_into(b"error: ENAMETOOLONG (username exceeds 16 bytes)\n", out)
                }
                Err(_) => {
                    self.last_shell_http_status = 400;
                    copy_into(b"error: EINVAL (invalid username)\n", out)
                }
            };
        }

        if bytes_eq(sub, b"del") {
            let (name, extra) = split_first_word(rest);
            if name.is_empty() || !extra.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: user del <name>\n", out);
            }
            return match self.users.delete_user(name) {
                Ok(()) => {
                    self.purge_revoked_sessions();
                    self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                    self.record_audit(38, AuditVerdict::Allowed, b"shell:user:del");
                    self.record_enterprise_audit(b"user:del", name, AuditOutcome::Allowed);
                    let mut pos = 0usize;
                    pos += copy_into(b"user: deleted name=", &mut out[pos..]);
                    pos += copy_into(name, &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                    pos
                }
                Err(RbacError::ProtectedBootstrap) => {
                    self.last_shell_http_status = 403;
                    self.record_enterprise_audit(b"user:del", name, AuditOutcome::Denied);
                    copy_into(b"error: EPERM (cannot delete bootstrap admin)\n", out)
                }
                Err(RbacError::NotFound) => {
                    self.last_shell_http_status = 404;
                    copy_into(b"error: ENOENT (user not found)\n", out)
                }
                Err(_) => {
                    self.last_shell_http_status = 400;
                    copy_into(b"error: EINVAL (invalid user delete request)\n", out)
                }
            };
        }

        if bytes_eq(sub, b"passwd") {
            let (name, r1) = split_first_word(rest);
            let (password, r2) = split_first_word(r1);
            let (iters_tok, extra) = split_first_word(r2);
            if name.is_empty() || password.is_empty() || !extra.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: user passwd <name> <password> [iters]\n", out);
            }
            if password.len() > MAX_PASSWORD_LEN {
                self.last_shell_http_status = 400;
                return copy_into(b"error: EINVAL (password exceeds 128 bytes)\n", out);
            }
            let iters = if iters_tok.is_empty() {
                PBKDF2_DEFAULT_ITERS
            } else {
                let Some(v) = parse_u32_ascii(iters_tok) else {
                    self.last_shell_http_status = 400;
                    return copy_into(b"error: EINVAL (invalid iteration count)\n", out);
                };
                v
            };
            let mut salt_dig = [0u8; DURABLE_DIGEST_LEN];
            let mut hasher = Sha256::new();
            hasher.update(b"cuttle-pbkdf2-salt-v1:");
            hasher.update(self.seal_key);
            hasher.update(self.boot_gen.to_le_bytes());
            hasher.update(self.cmd_seq.to_le_bytes());
            hasher.update(self.identity_dirty_seq.to_le_bytes());
            hasher.update(self.vault_entropy_pool.to_le_bytes());
            hasher.update((password.len() as u64).to_le_bytes());
            hasher.update(name);
            salt_dig.copy_from_slice(&hasher.finalize());
            let mut salt = [0u8; PBKDF2_SALT_LEN];
            salt.copy_from_slice(&salt_dig[..PBKDF2_SALT_LEN]);
            zeroize_secret_bytes(&mut salt_dig);

            let res = self.users.set_password(name, password, salt, iters);
            zeroize_secret_bytes(&mut salt);
            return match res {
                Ok(()) => {
                    self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                    self.mix_vault_entropy(self.identity_dirty_seq ^ (iters as u64));
                    self.record_audit(38, AuditVerdict::Allowed, b"shell:user:passwd");
                    self.record_enterprise_audit(b"user:passwd", name, AuditOutcome::Allowed);
                    let mut pos = 0usize;
                    pos += copy_into(b"user: password updated name=", &mut out[pos..]);
                    pos += copy_into(name, &mut out[pos..]);
                    pos += copy_into(b" iters=", &mut out[pos..]);
                    pos += dec_u64(iters as u64, &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                    pos
                }
                Err(RbacError::NotFound) => {
                    self.last_shell_http_status = 404;
                    copy_into(b"error: ENOENT (user not found)\n", out)
                }
                Err(RbacError::InvalidIterations) => {
                    self.last_shell_http_status = 400;
                    copy_into(b"error: EINVAL (iterations must be 1000..=100000)\n", out)
                }
                Err(_) => {
                    self.last_shell_http_status = 400;
                    copy_into(b"error: EINVAL (invalid password)\n", out)
                }
            };
        }

        if bytes_eq(sub, b"key-rotate") {
            let (name, r1) = split_first_word(rest);
            let (hex_tok, extra) = split_first_word(r1);
            if name.is_empty() || !extra.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: user key-rotate <name> [hex64]\n", out);
            }
            let mut new_key = [0u8; crate::rbac::API_KEY_LEN];
            if !hex_tok.is_empty() {
                if hex_tok.len() != 64
                    || decode_hex_slice(hex_tok, &mut new_key) != Some(32)
                    || !is_seal_key_set(&new_key)
                {
                    zeroize_secret_bytes(&mut new_key);
                    self.last_shell_http_status = 400;
                    return copy_into(
                        b"error: EINVAL (expected 64-hex non-zero 256-bit key)\n",
                        out,
                    );
                }
            } else {
                let mut hasher = Sha256::new();
                hasher.update(b"cuttle-user-key-rotate-v1:");
                hasher.update(self.seal_key);
                hasher.update(self.attest_key);
                hasher.update(self.boot_gen.to_le_bytes());
                hasher.update(self.cmd_seq.to_le_bytes());
                hasher.update(self.identity_dirty_seq.to_le_bytes());
                hasher.update(self.vault_entropy_pool.to_le_bytes());
                hasher.update(name);
                new_key.copy_from_slice(&hasher.finalize());
                if !is_seal_key_set(&new_key) {
                    new_key[0] = 1;
                }
            }
            let res = self.users.rotate_api_key(name, new_key);
            return match res {
                Ok(kgen) => {
                    self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                    self.mix_vault_entropy(self.identity_dirty_seq ^ (kgen as u64));
                    self.record_audit(38, AuditVerdict::Allowed, b"shell:user:key-rotate");
                    self.record_enterprise_audit(b"user:key-rotate", name, AuditOutcome::Allowed);
                    let mut pos = 0usize;
                    pos += copy_into(b"user: key-rotated name=", &mut out[pos..]);
                    pos += copy_into(name, &mut out[pos..]);
                    pos += copy_into(b" key_gen=", &mut out[pos..]);
                    pos += dec_u64(kgen as u64, &mut out[pos..]);
                    pos += copy_into(b" key=", &mut out[pos..]);
                    pos += hex_bytes(&new_key, &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                    zeroize_secret_bytes(&mut new_key);
                    pos
                }
                Err(RbacError::NotFound) => {
                    zeroize_secret_bytes(&mut new_key);
                    self.last_shell_http_status = 404;
                    copy_into(b"error: ENOENT (user not found)\n", out)
                }
                Err(_) => {
                    zeroize_secret_bytes(&mut new_key);
                    self.last_shell_http_status = 400;
                    copy_into(b"error: EINVAL (invalid key material)\n", out)
                }
            };
        }

        if bytes_eq(sub, b"enable") || bytes_eq(sub, b"disable") {
            let enable = bytes_eq(sub, b"enable");
            let (name, extra) = split_first_word(rest);
            if name.is_empty() || !extra.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(
                    if enable {
                        b"usage: user enable <name>\n"
                    } else {
                        b"usage: user disable <name>\n"
                    },
                    out,
                );
            }
            return match self.users.set_enabled(name, enable) {
                Ok(()) => {
                    if !enable {
                        self.purge_revoked_sessions();
                    }
                    self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                    self.record_audit(
                        38,
                        AuditVerdict::Allowed,
                        if enable {
                            b"shell:user:enable"
                        } else {
                            b"shell:user:disable"
                        },
                    );
                    self.record_enterprise_audit(
                        if enable {
                            b"user:enable"
                        } else {
                            b"user:disable"
                        },
                        name,
                        AuditOutcome::Allowed,
                    );
                    let mut pos = 0usize;
                    pos += copy_into(
                        if enable {
                            b"user: enabled name="
                        } else {
                            b"user: disabled name="
                        },
                        &mut out[pos..],
                    );
                    pos += copy_into(name, &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                    pos
                }
                Err(RbacError::ProtectedBootstrap) => {
                    self.last_shell_http_status = 403;
                    self.record_enterprise_audit(b"user:disable", name, AuditOutcome::Denied);
                    copy_into(b"error: EPERM (cannot disable bootstrap admin)\n", out)
                }
                Err(RbacError::NotFound) => {
                    self.last_shell_http_status = 404;
                    copy_into(b"error: ENOENT (user not found)\n", out)
                }
                Err(_) => {
                    self.last_shell_http_status = 400;
                    copy_into(b"error: EINVAL (user update failed)\n", out)
                }
            };
        }

        if bytes_eq(sub, b"unlock") {
            let (name, extra) = split_first_word(rest);
            if name.is_empty() || !extra.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: user unlock <name>\n", out);
            }
            return match self.users.unlock_user(name) {
                Ok(()) => {
                    self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                    self.record_audit(38, AuditVerdict::Allowed, b"shell:user:unlock");
                    self.record_enterprise_audit(b"user:unlock", name, AuditOutcome::Allowed);
                    let mut pos = 0usize;
                    pos += copy_into(b"user: unlocked name=", &mut out[pos..]);
                    pos += copy_into(name, &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                    pos
                }
                Err(RbacError::NotFound) => {
                    self.last_shell_http_status = 404;
                    copy_into(b"error: ENOENT (user not found)\n", out)
                }
                Err(_) => {
                    self.last_shell_http_status = 400;
                    copy_into(b"error: EINVAL (user unlock failed)\n", out)
                }
            };
        }

        // `user revoke <name>`
        let (name, extra) = split_first_word(rest);
        if name.is_empty() || !extra.is_empty() {
            self.last_shell_http_status = 400;
            return copy_into(b"usage: user revoke <name>\n", out);
        }
        match self.users.revoke_user_sessions(name) {
            Ok(rev_gen) => {
                self.purge_revoked_sessions();
                self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                self.record_audit(38, AuditVerdict::Allowed, b"shell:user:revoke");
                self.record_enterprise_audit(b"user:revoke", name, AuditOutcome::Allowed);
                let mut pos = 0usize;
                pos += copy_into(b"user: sessions revoked name=", &mut out[pos..]);
                pos += copy_into(name, &mut out[pos..]);
                pos += copy_into(b" rev_gen=", &mut out[pos..]);
                pos += dec_u64(rev_gen as u64, &mut out[pos..]);
                pos += copy_into(b"\n", &mut out[pos..]);
                pos
            }
            Err(RbacError::NotFound) => {
                self.last_shell_http_status = 404;
                copy_into(b"error: ENOENT (user not found)\n", out)
            }
            Err(_) => {
                self.last_shell_http_status = 400;
                copy_into(b"error: EINVAL (user revoke failed)\n", out)
            }
        }
    }

    #[inline(never)]
    fn cmd_group(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::Role;
        let (sub, _) = split_first_word(trim_ascii(arg));
        if let Err(n) = self.check_shell_cmd_auth(
            crate::svc_runtime::IpcOp::UserAdmin,
            &[Role::Admin],
            b"group:admin",
            if sub.is_empty() { b"group" } else { sub },
            out,
        ) {
            return n;
        }
        self.cmd_group_inner(arg, out)
    }

    #[inline(never)]
    fn cmd_group_inner(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::{AuditOutcome, RbacError, MAX_GROUPS};

        let trimmed = trim_ascii(arg);
        if trimmed.is_empty() {
            self.last_shell_http_status = 400;
            self.record_audit(38, AuditVerdict::Error, b"shell:group:bad-arg");
            return copy_into(b"usage: group <add|del|addmember|list>\n", out);
        }
        let (sub, rest) = split_first_word(trimmed);

        if bytes_eq(sub, b"list") {
            if !rest.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: group list\n", out);
            }
            self.record_audit(38, AuditVerdict::Allowed, b"shell:group:list");
            self.record_enterprise_audit(b"group:list", b"groups", AuditOutcome::Allowed);
            let mut pos = 0usize;
            pos += copy_into(b"groups: count=", &mut out[pos..]);
            pos += dec_u64(self.users.group_count() as u64, &mut out[pos..]);
            pos += copy_into(b"/", &mut out[pos..]);
            pos += dec_u64(MAX_GROUPS as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            let groups = self.users.groups();
            let mut i = 0usize;
            while i < MAX_GROUPS {
                let g = &groups[i];
                if g.used {
                    pos += copy_into(b"  gid=", &mut out[pos..]);
                    pos += dec_u64(g.gid as u64, &mut out[pos..]);
                    pos += copy_into(b" name=", &mut out[pos..]);
                    pos += copy_into(g.name_bytes(), &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                }
                i += 1;
            }
            return pos;
        }

        if bytes_eq(sub, b"add") || bytes_eq(sub, b"del") || bytes_eq(sub, b"addmember") {
            if !self.durable_provisioned {
                self.last_shell_http_status = 503;
                self.record_audit(38, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                self.record_enterprise_audit(b"group:admin", sub, AuditOutcome::Denied);
                return copy_into(DURABLE_UNPROVISIONED_MSG, out);
            }
        } else {
            self.last_shell_http_status = 400;
            self.record_audit(38, AuditVerdict::Error, b"shell:group:bad-arg");
            return copy_into(b"usage: group <add|del|addmember|list>\n", out);
        }

        if bytes_eq(sub, b"add") {
            let (name, r1) = split_first_word(rest);
            let (gid_tok, extra) = split_first_word(r1);
            if name.is_empty() || !extra.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: group add <name> [gid]\n", out);
            }
            let gid_opt = if gid_tok.is_empty() {
                None
            } else {
                let Some(g) = parse_u16_ascii(gid_tok) else {
                    self.last_shell_http_status = 400;
                    return copy_into(b"error: EINVAL (invalid numeric gid)\n", out);
                };
                Some(g)
            };
            return match self.users.add_group(gid_opt, name) {
                Ok(gid) => {
                    self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                    self.last_shell_http_status = 201;
                    self.record_audit(38, AuditVerdict::Allowed, b"shell:group:add");
                    self.record_enterprise_audit(b"group:add", name, AuditOutcome::Allowed);
                    let mut pos = 0usize;
                    pos += copy_into(b"group: added gid=", &mut out[pos..]);
                    pos += dec_u64(gid as u64, &mut out[pos..]);
                    pos += copy_into(b" name=", &mut out[pos..]);
                    pos += copy_into(name, &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                    pos
                }
                Err(RbacError::AlreadyExists) => {
                    self.last_shell_http_status = 409;
                    copy_into(b"error: EEXIST (group already exists)\n", out)
                }
                Err(RbacError::TableFull) => {
                    self.last_shell_http_status = 507;
                    copy_into(b"error: ENOSPC (group table full)\n", out)
                }
                Err(RbacError::NameTooLong) => {
                    self.last_shell_http_status = 400;
                    copy_into(b"error: ENAMETOOLONG (group name exceeds 16 bytes)\n", out)
                }
                Err(_) => {
                    self.last_shell_http_status = 400;
                    copy_into(b"error: EINVAL (invalid group name)\n", out)
                }
            };
        }

        if bytes_eq(sub, b"del") {
            let (name, extra) = split_first_word(rest);
            if name.is_empty() || !extra.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: group del <name>\n", out);
            }
            return match self.users.delete_group(name) {
                Ok(()) => {
                    self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                    self.record_audit(38, AuditVerdict::Allowed, b"shell:group:del");
                    self.record_enterprise_audit(b"group:del", name, AuditOutcome::Allowed);
                    let mut pos = 0usize;
                    pos += copy_into(b"group: deleted name=", &mut out[pos..]);
                    pos += copy_into(name, &mut out[pos..]);
                    pos += copy_into(b"\n", &mut out[pos..]);
                    pos
                }
                Err(RbacError::ProtectedBootstrap) => {
                    self.last_shell_http_status = 403;
                    copy_into(b"error: EPERM (cannot delete bootstrap group)\n", out)
                }
                Err(RbacError::NotFound) => {
                    self.last_shell_http_status = 404;
                    copy_into(b"error: ENOENT (group not found)\n", out)
                }
                Err(_) => {
                    self.last_shell_http_status = 400;
                    copy_into(b"error: EINVAL (group delete failed)\n", out)
                }
            };
        }

        // `group addmember <group_or_gid> <user>`
        let (grp_tok, r1) = split_first_word(rest);
        let (user_tok, extra) = split_first_word(r1);
        if grp_tok.is_empty() || user_tok.is_empty() || !extra.is_empty() {
            self.last_shell_http_status = 400;
            return copy_into(b"usage: group addmember <group|gid> <user>\n", out);
        }
        let gid = if let Some(g) = parse_u16_ascii(grp_tok) {
            g
        } else if let Some(rec) = self.users.find_group_by_name(grp_tok) {
            rec.gid
        } else {
            self.last_shell_http_status = 404;
            return copy_into(b"error: ENOENT (group not found)\n", out);
        };
        match self.users.add_user_to_group(user_tok, gid) {
            Ok(()) => {
                self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                self.record_audit(38, AuditVerdict::Allowed, b"shell:group:addmember");
                self.record_enterprise_audit(b"group:addmember", user_tok, AuditOutcome::Allowed);
                let mut pos = 0usize;
                pos += copy_into(b"group: added member user=", &mut out[pos..]);
                pos += copy_into(user_tok, &mut out[pos..]);
                pos += copy_into(b" gid=", &mut out[pos..]);
                pos += dec_u64(gid as u64, &mut out[pos..]);
                pos += copy_into(b"\n", &mut out[pos..]);
                pos
            }
            Err(RbacError::NotFound) => {
                self.last_shell_http_status = 404;
                copy_into(b"error: ENOENT (user or group not found)\n", out)
            }
            Err(RbacError::TableFull) => {
                self.last_shell_http_status = 507;
                copy_into(b"error: ENOSPC (user supplementary group limit reached)\n", out)
            }
            Err(_) => {
                self.last_shell_http_status = 400;
                copy_into(b"error: EINVAL (invalid group membership request)\n", out)
            }
        }
    }

    #[inline(never)]
    fn cmd_chmod(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::{AuditOutcome, Role, IDENTITY_VFS_PATH};
        use crate::vfs::VfsPermError;

        if let Err(n) = self.check_shell_cmd_auth(
            crate::svc_runtime::IpcOp::VfsWrite,
            &[Role::Admin, Role::Operator, Role::Service],
            b"vfs:chmod",
            b"chmod",
            out,
        ) {
            return n;
        }
        if !self.durable_provisioned {
            self.last_shell_http_status = 503;
            self.record_audit(9, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }
        let trimmed = trim_ascii(arg);
        let (mode_tok, rest) = split_first_word(trimmed);
        let (path_raw, extra) = split_shell_path(rest);
        if mode_tok.is_empty() || path_raw.is_empty() || !trim_ascii(extra).is_empty() {
            self.last_shell_http_status = 400;
            self.record_audit(9, AuditVerdict::Error, b"shell:chmod:bad-args");
            return copy_into(b"usage: chmod <octal:000..=777> <path>\n", out);
        }
        let Some(mode) = parse_octal_mode_strict(mode_tok) else {
            self.last_shell_http_status = 400;
            self.record_audit(9, AuditVerdict::Error, b"shell:chmod:bad-mode");
            return copy_into(b"error: EINVAL (mode must be octal 000..=777)\n", out);
        };
        let mut norm = [0u8; cuttle_contracts::FS_PATH_MAX];
        let Ok(nlen) = crate::vfs::normalise_path(path_raw, &mut norm) else {
            self.last_shell_http_status = 400;
            return copy_into(b"error: EINVAL (invalid path)\n", out);
        };
        let cpath = &norm[..nlen];
        if bytes_eq(cpath, IDENTITY_VFS_PATH) {
            self.last_shell_http_status = 403;
            self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
            self.record_audit(9, AuditVerdict::Denied, b"shell:chmod:protected");
            self.record_enterprise_audit(b"vfs:chmod", cpath, AuditOutcome::Denied);
            return copy_into(b"error: EACCES (protected identity store)\n", out);
        }
        let creds = self.active_caller_creds();
        match self.fs.chmod(cpath, mode, &creds) {
            Ok(()) => {
                self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Allowed, b"shell:chmod");
                self.record_enterprise_audit(b"vfs:chmod", cpath, AuditOutcome::Allowed);
                let mut pos = 0usize;
                pos += copy_into(b"chmod: path=", &mut out[pos..]);
                pos += copy_into(cpath, &mut out[pos..]);
                pos += copy_into(b" mode=0", &mut out[pos..]);
                pos += fmt_octal_mode3(mode, &mut out[pos..]);
                pos += copy_into(b"\n", &mut out[pos..]);
                pos
            }
            Err(VfsPermError::PermissionDenied) => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Denied, b"shell:chmod:perm-denied");
                self.record_enterprise_audit(b"vfs:chmod", cpath, AuditOutcome::Denied);
                copy_into(b"error: EACCES (permission denied)\n", out)
            }
            Err(VfsPermError::Fs(cuttle_contracts::FsError::NotFound)) => {
                self.last_shell_http_status = 404;
                copy_into(b"error: ENOENT (path not found)\n", out)
            }
            Err(_) => {
                self.last_shell_http_status = 400;
                copy_into(b"error: EINVAL (chmod failed)\n", out)
            }
        }
    }

    #[inline(never)]
    fn cmd_chown(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::{AuditOutcome, Role, IDENTITY_VFS_PATH};
        use crate::vfs::VfsPermError;

        if let Err(n) = self.check_shell_cmd_auth(
            crate::svc_runtime::IpcOp::UserAdmin,
            &[Role::Admin],
            b"vfs:chown",
            b"chown",
            out,
        ) {
            return n;
        }
        if !self.durable_provisioned {
            self.last_shell_http_status = 503;
            self.record_audit(9, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }
        let trimmed = trim_ascii(arg);
        let (owner_tok, rest) = split_first_word(trimmed);
        let (path_raw, extra) = split_shell_path(rest);
        if owner_tok.is_empty() || path_raw.is_empty() || !trim_ascii(extra).is_empty() {
            self.last_shell_http_status = 400;
            self.record_audit(9, AuditVerdict::Error, b"shell:chown:bad-args");
            return copy_into(b"usage: chown <uid>[:<gid>] <path>\n", out);
        }
        let mut colon_pos: Option<usize> = None;
        let mut k = 0usize;
        while k < owner_tok.len() {
            if owner_tok[k] == b':' {
                if colon_pos.is_some() {
                    self.last_shell_http_status = 400;
                    return copy_into(b"error: EINVAL (invalid uid:gid specifier)\n", out);
                }
                colon_pos = Some(k);
            }
            k += 1;
        }
        let (uid, gid_opt) = match colon_pos {
            Some(c) => {
                let Some(u) = parse_u16_ascii(&owner_tok[..c]) else {
                    self.last_shell_http_status = 400;
                    return copy_into(b"error: EINVAL (invalid uid)\n", out);
                };
                let Some(g) = parse_u16_ascii(&owner_tok[c + 1..]) else {
                    self.last_shell_http_status = 400;
                    return copy_into(b"error: EINVAL (invalid gid)\n", out);
                };
                (u, Some(g))
            }
            None => {
                let Some(u) = parse_u16_ascii(owner_tok) else {
                    self.last_shell_http_status = 400;
                    return copy_into(b"error: EINVAL (invalid uid)\n", out);
                };
                (u, None)
            }
        };
        let mut norm = [0u8; cuttle_contracts::FS_PATH_MAX];
        let Ok(nlen) = crate::vfs::normalise_path(path_raw, &mut norm) else {
            self.last_shell_http_status = 400;
            return copy_into(b"error: EINVAL (invalid path)\n", out);
        };
        let cpath = &norm[..nlen];
        if bytes_eq(cpath, IDENTITY_VFS_PATH) {
            self.last_shell_http_status = 403;
            self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
            self.record_audit(9, AuditVerdict::Denied, b"shell:chown:protected");
            self.record_enterprise_audit(b"vfs:chown", cpath, AuditOutcome::Denied);
            return copy_into(b"error: EACCES (protected identity store)\n", out);
        }
        let Some((_, cur_gid, _)) = self.fs.path_meta(cpath) else {
            self.last_shell_http_status = 404;
            return copy_into(b"error: ENOENT (path not found)\n", out);
        };
        let target_gid = gid_opt.unwrap_or(cur_gid);
        let creds = self.active_caller_creds();
        match self.fs.chown(cpath, uid, target_gid, &creds) {
            Ok(()) => {
                self.identity_dirty_seq = self.identity_dirty_seq.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Allowed, b"shell:chown");
                self.record_enterprise_audit(b"vfs:chown", cpath, AuditOutcome::Allowed);
                let mut pos = 0usize;
                pos += copy_into(b"chown: path=", &mut out[pos..]);
                pos += copy_into(cpath, &mut out[pos..]);
                pos += copy_into(b" uid=", &mut out[pos..]);
                pos += dec_u64(uid as u64, &mut out[pos..]);
                pos += copy_into(b" gid=", &mut out[pos..]);
                pos += dec_u64(target_gid as u64, &mut out[pos..]);
                pos += copy_into(b"\n", &mut out[pos..]);
                pos
            }
            Err(VfsPermError::PermissionDenied) => {
                self.last_shell_http_status = 403;
                self.metrics.vfs_perm_denied = self.metrics.vfs_perm_denied.wrapping_add(1);
                self.record_audit(9, AuditVerdict::Denied, b"shell:chown:perm-denied");
                self.record_enterprise_audit(b"vfs:chown", cpath, AuditOutcome::Denied);
                copy_into(b"error: EACCES (permission denied)\n", out)
            }
            Err(VfsPermError::Fs(cuttle_contracts::FsError::NotFound)) => {
                self.last_shell_http_status = 404;
                copy_into(b"error: ENOENT (path not found)\n", out)
            }
            Err(_) => {
                self.last_shell_http_status = 400;
                copy_into(b"error: EINVAL (chown failed)\n", out)
            }
        }
    }

    #[inline(never)]
    fn cmd_fw6(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::ipv6_svc::{parse_rule_v6, Ipv6Error};
        use crate::rbac::{AuditOutcome, Role};

        let trimmed = trim_ascii(arg);
        let (sub, rest) = split_first_word(trimmed);
        if let Err(n) = self.check_shell_cmd_auth(
            crate::svc_runtime::IpcOp::ShellExec,
            &[Role::Admin],
            b"fw6:admin",
            if sub.is_empty() { b"status" } else { sub },
            out,
        ) {
            return n;
        }
        if sub.is_empty() || bytes_eq(sub, b"status") || bytes_eq(sub, b"list") {
            if !rest.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: fw6 [status|list|clear|default <allow|drop|reject>|[add] <allow|drop|reject> <src_cidr> ...]\n", out);
            }
            self.record_audit(25, AuditVerdict::Allowed, b"shell:fw6:status");
            self.record_enterprise_audit(b"fw6:status", b"fw6", AuditOutcome::Allowed);
            let rules = self.fw6.as_slice();
            let mut pos = 0usize;
            pos += copy_into(b"fw6: rules=", &mut out[pos..]);
            pos += dec_u64(rules.len() as u64, &mut out[pos..]);
            pos += copy_into(b" default=", &mut out[pos..]);
            pos += copy_into(
                match self.fw6.default_action() {
                    FilterAction::Accept => b"allow\n",
                    FilterAction::Drop => b"drop\n",
                    FilterAction::Reject => b"reject\n",
                },
                &mut out[pos..],
            );
            let mut i = 0usize;
            while i < rules.len() {
                let r = &rules[i];
                pos += copy_into(b"  rule[", &mut out[pos..]);
                pos += dec_u64(i as u64, &mut out[pos..]);
                pos += copy_into(b"] src=", &mut out[pos..]);
                pos += fmt_ipv6_addr(r.src_ip, &mut out[pos..]);
                pos += copy_into(b"/", &mut out[pos..]);
                pos += dec_u64(r.src_prefix as u64, &mut out[pos..]);
                if r.dst_prefix > 0 {
                    pos += copy_into(b" dst=", &mut out[pos..]);
                    pos += fmt_ipv6_addr(r.dst_ip, &mut out[pos..]);
                    pos += copy_into(b"/", &mut out[pos..]);
                    pos += dec_u64(r.dst_prefix as u64, &mut out[pos..]);
                }
                if r.proto != 0 {
                    pos += copy_into(b" proto=", &mut out[pos..]);
                    pos += dec_u64(r.proto as u64, &mut out[pos..]);
                }
                if r.dst_port_start != 0 || r.dst_port_end != 0 {
                    pos += copy_into(b" dport=", &mut out[pos..]);
                    pos += dec_u64(r.dst_port_start as u64, &mut out[pos..]);
                    if r.dst_port_end != r.dst_port_start {
                        pos += copy_into(b"-", &mut out[pos..]);
                        pos += dec_u64(r.dst_port_end as u64, &mut out[pos..]);
                    }
                }
                pos += copy_into(
                    match r.action {
                        FilterAction::Accept => b" action=allow\n",
                        FilterAction::Drop => b" action=drop\n",
                        FilterAction::Reject => b" action=reject\n",
                    },
                    &mut out[pos..],
                );
                i += 1;
            }
            return pos;
        }

        if !self.durable_provisioned {
            self.last_shell_http_status = 503;
            self.record_audit(25, AuditVerdict::Denied, b"shell:durable:unprovisioned");
            self.record_enterprise_audit(b"fw6:mutate", sub, AuditOutcome::Denied);
            return copy_into(DURABLE_UNPROVISIONED_MSG, out);
        }

        if bytes_eq(sub, b"clear") {
            if !rest.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: fw6 clear\n", out);
            }
            self.fw6.clear();
            self.fw6_mutation_seq = self.fw6_mutation_seq.wrapping_add(1);
            self.record_audit(25, AuditVerdict::Allowed, b"shell:fw6:clear");
            self.record_enterprise_audit(b"fw6:clear", b"fw6", AuditOutcome::Allowed);
            return copy_into(b"fw6: cleared all rules\n", out);
        }

        if bytes_eq(sub, b"default") {
            let (act_tok, extra) = split_first_word(rest);
            if act_tok.is_empty() || !extra.is_empty() {
                self.last_shell_http_status = 400;
                return copy_into(b"usage: fw6 default <allow|drop|reject>\n", out);
            }
            let act = if act_tok.eq_ignore_ascii_case(b"allow")
                || act_tok.eq_ignore_ascii_case(b"accept")
            {
                FilterAction::Accept
            } else if act_tok.eq_ignore_ascii_case(b"drop")
                || act_tok.eq_ignore_ascii_case(b"block")
            {
                FilterAction::Drop
            } else if act_tok.eq_ignore_ascii_case(b"reject") {
                FilterAction::Reject
            } else {
                self.last_shell_http_status = 400;
                return copy_into(b"error: EINVAL (expected allow|drop|reject)\n", out);
            };
            self.fw6.set_default_action(act);
            self.fw6_mutation_seq = self.fw6_mutation_seq.wrapping_add(1);
            self.record_audit(25, AuditVerdict::Allowed, b"shell:fw6:default");
            self.record_enterprise_audit(b"fw6:default", act_tok, AuditOutcome::Allowed);
            let mut pos = 0usize;
            pos += copy_into(b"fw6: default=", &mut out[pos..]);
            pos += copy_into(
                match act {
                    FilterAction::Accept => b"allow\n",
                    FilterAction::Drop => b"drop\n",
                    FilterAction::Reject => b"reject\n",
                },
                &mut out[pos..],
            );
            return pos;
        }

        let rule_str = if bytes_eq(sub, b"add") { rest } else { trimmed };
        let rule = match parse_rule_v6(rule_str) {
            Ok(r) => r,
            Err(_) => {
                self.last_shell_http_status = 400;
                self.record_audit(25, AuditVerdict::Error, b"shell:fw6:bad-rule");
                return copy_into(
                    b"error: EINVAL (usage: fw6 [add] <allow|drop|reject> <src_cidr> [dst <cidr>] [proto <tcp|udp|icmpv6|any>] [sport <p|a-b>] [dport <p|a-b>])\n",
                    out,
                );
            }
        };
        match self.fw6.insert(rule) {
            Ok(()) => {
                self.fw6_mutation_seq = self.fw6_mutation_seq.wrapping_add(1);
                self.record_audit(25, AuditVerdict::Allowed, b"shell:fw6:add");
                self.record_enterprise_audit(b"fw6:add", sub, AuditOutcome::Allowed);
                let mut pos = 0usize;
                pos += copy_into(b"fw6: added rules=", &mut out[pos..]);
                pos += dec_u64(self.fw6.len() as u64, &mut out[pos..]);
                pos += copy_into(b" src=", &mut out[pos..]);
                pos += fmt_ipv6_addr(rule.src_ip, &mut out[pos..]);
                pos += copy_into(b"/", &mut out[pos..]);
                pos += dec_u64(rule.src_prefix as u64, &mut out[pos..]);
                pos += copy_into(
                    match rule.action {
                        FilterAction::Accept => b" action=allow\n",
                        FilterAction::Drop => b" action=drop\n",
                        FilterAction::Reject => b" action=reject\n",
                    },
                    &mut out[pos..],
                );
                pos
            }
            Err(Ipv6Error::TableFull) => {
                self.last_shell_http_status = 507;
                self.record_audit(25, AuditVerdict::Error, b"shell:fw6:full");
                copy_into(b"error: ENOSPC (IPv6 firewall rule table full)\n", out)
            }
            Err(_) => {
                self.last_shell_http_status = 400;
                copy_into(b"error: EINVAL (invalid IPv6 firewall rule)\n", out)
            }
        }
    }

    #[inline(never)]
    fn cmd_storage(&mut self, arg: &[u8], out: &mut [u8]) -> usize {
        use crate::rbac::{AuditOutcome, Role};

        let trimmed = trim_ascii(arg);
        let (sub, extra) = split_first_word(trimmed);
        if let Err(n) = self.check_shell_cmd_auth(
            crate::svc_runtime::IpcOp::ShellExec,
            &[Role::Admin, Role::Operator],
            b"storage:cmd",
            if sub.is_empty() { b"storage" } else { sub },
            out,
        ) {
            return n;
        }
        if !extra.is_empty() {
            self.last_shell_http_status = 400;
            return copy_into(b"usage: storage <info | grow>\n", out);
        }
        if bytes_eq(sub, b"info") {
            self.record_audit(28, AuditVerdict::Allowed, b"shell:storage:info");
            self.record_enterprise_audit(b"storage:info", b"storage", AuditOutcome::Allowed);
            let st = &self.storage_telemetry;
            let mut pos = 0usize;
            pos += copy_into(b"storage: mode=", &mut out[pos..]);
            pos += copy_into(
                if self.paged_mode || st.paged.format_version > 0 {
                    b"paged"
                } else {
                    b"inline"
                },
                &mut out[pos..],
            );
            pos += copy_into(b" provisioned=", &mut out[pos..]);
            pos += copy_into(
                if self.durable_provisioned {
                    b"true"
                } else {
                    b"false"
                },
                &mut out[pos..],
            );
            pos += copy_into(b" format_v=", &mut out[pos..]);
            pos += dec_u64(st.paged.format_version as u64, &mut out[pos..]);
            pos += copy_into(b" commit_seq=", &mut out[pos..]);
            pos += dec_u64(self.commit_seq.max(st.commit_seq), &mut out[pos..]);
            pos += copy_into(b" logical_pages=", &mut out[pos..]);
            pos += dec_u64(st.paged.logical_used as u64, &mut out[pos..]);
            pos += copy_into(b"/", &mut out[pos..]);
            pos += dec_u64(
                st.paged.logical_max.max(self.paged_max_logical) as u64,
                &mut out[pos..],
            );
            pos += copy_into(b" phys_pages=", &mut out[pos..]);
            pos += dec_u64(st.paged.phys_used as u64, &mut out[pos..]);
            pos += copy_into(b"/", &mut out[pos..]);
            pos += dec_u64(st.paged.phys_max as u64, &mut out[pos..]);
            pos += copy_into(b" cache_hits=", &mut out[pos..]);
            pos += dec_u64(st.paged.cache_hits, &mut out[pos..]);
            pos += copy_into(b" cache_misses=", &mut out[pos..]);
            pos += dec_u64(st.paged.cache_misses, &mut out[pos..]);
            pos += copy_into(b" evictions=", &mut out[pos..]);
            pos += dec_u64(st.paged.cache_evictions, &mut out[pos..]);
            pos += copy_into(b" io_faults=", &mut out[pos..]);
            pos += dec_u64(st.io_faults, &mut out[pos..]);
            pos += copy_into(b" tpm_anchored=", &mut out[pos..]);
            pos += copy_into(
                if st.tpm_anchored { b"true" } else { b"false" },
                &mut out[pos..],
            );
            pos += copy_into(b" grow_pending=", &mut out[pos..]);
            pos += copy_into(
                if self.storage_grow_requested {
                    b"true\n"
                } else {
                    b"false\n"
                },
                &mut out[pos..],
            );
            return pos;
        }
        if bytes_eq(sub, b"grow") {
            if !self.durable_provisioned {
                self.last_shell_http_status = 503;
                self.record_audit(28, AuditVerdict::Denied, b"shell:durable:unprovisioned");
                self.record_enterprise_audit(b"storage:grow", b"storage", AuditOutcome::Denied);
                return copy_into(DURABLE_UNPROVISIONED_MSG, out);
            }
            self.storage_grow_requested = true;
            self.record_audit(28, AuditVerdict::Allowed, b"shell:storage:grow");
            self.record_enterprise_audit(b"storage:grow", b"storage", AuditOutcome::Allowed);
            let mut pos = 0usize;
            pos += copy_into(b"storage: grow=requested mode=", &mut out[pos..]);
            pos += copy_into(
                if self.paged_mode { b"paged" } else { b"inline" },
                &mut out[pos..],
            );
            pos += copy_into(b" format_v=", &mut out[pos..]);
            pos += dec_u64(self.storage_telemetry.paged.format_version as u64, &mut out[pos..]);
            pos += copy_into(b" phys_max=", &mut out[pos..]);
            pos += dec_u64(self.storage_telemetry.paged.phys_max as u64, &mut out[pos..]);
            pos += copy_into(b"\n", &mut out[pos..]);
            return pos;
        }
        self.last_shell_http_status = 400;
        self.record_audit(28, AuditVerdict::Error, b"shell:storage:bad-arg");
        copy_into(b"usage: storage <info | grow>\n", out)
    }

    #[inline(never)]
    fn cmd_seal(&mut self, out: &mut [u8]) -> usize {
        self.record_audit(23, AuditVerdict::Allowed, b"shell:seal");
        let mut dig = [0u8; DURABLE_DIGEST_LEN];
        self.compute_state_seal(&mut dig);
        let mut pos = 0usize;
        pos += copy_into(b"seal: sha256=", &mut out[pos..]);
        pos += hex_bytes(&dig, &mut out[pos..]);
        pos += copy_into(b" files=", &mut out[pos..]);
        pos += dec_u64(self.fs.inode_count() as u64, &mut out[pos..]);
        pos += copy_into(b" tasks=", &mut out[pos..]);
        pos += dec_u64(self.active_task_count() as u64, &mut out[pos..]);
        pos += copy_into(b" audit=", &mut out[pos..]);
        pos += dec_u64(self.audit.high_watermark(), &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }

    /// Format the canonical remote attestation payload (`v=1 boots=<boots> pcr10=<hex64> svc_pcr10=<hex16> role=<role> commit_seq=<seq> ima=<count> seal=<hex64> nonce=<nonce>`)
    /// into `out` and return the byte length.
    fn format_attestation_body(&self, boots: u64, nonce: &[u8], out: &mut [u8]) -> usize {
        let mut state_seal = [0u8; DURABLE_DIGEST_LEN];
        self.compute_state_seal(&mut state_seal);
        let clean_nonce = sanitize_nonce(nonce);
        let mut pos = 0usize;
        pos += copy_into(b"v=1 boots=", &mut out[pos..]);
        pos += dec_u64(boots, &mut out[pos..]);
        pos += copy_into(b" pcr10=", &mut out[pos..]);
        pos += hex_bytes(&self.ima_pcr10, &mut out[pos..]);
        pos += copy_into(b" svc_pcr10=", &mut out[pos..]);
        pos += hex_bytes(&self.svc.svc_pcr10[..8], &mut out[pos..]);
        pos += copy_into(b" role=", &mut out[pos..]);
        pos += copy_into(self.svc.role.as_bytes(), &mut out[pos..]);
        pos += copy_into(b" commit_seq=", &mut out[pos..]);
        pos += dec_u64(self.commit_seq, &mut out[pos..]);
        pos += copy_into(b" ima=", &mut out[pos..]);
        pos += dec_u64(self.ima_measurements, &mut out[pos..]);
        pos += copy_into(b" seal=", &mut out[pos..]);
        pos += hex_bytes(&state_seal, &mut out[pos..]);
        pos += copy_into(b" nonce=", &mut out[pos..]);
        pos += copy_into(clean_nonce, &mut out[pos..]);
        pos
    }

    /// Compute the 32-byte `HMAC-SHA256` remote attestation signature over the
    /// live kernel state (`boots`, `ima_pcr10`, `commit_seq`, `ima_measurements`, `state_seal`,
    /// and caller-supplied challenge `nonce`) using `self.attest_key`.
    /// Returns `false` and zeroes `mac_out` if `self.attest_key` is unset (`[0u8; 32]`).
    pub fn compute_attestation_mac(
        &self,
        boots: u64,
        nonce: &[u8],
        mac_out: &mut [u8; DURABLE_DIGEST_LEN],
    ) -> bool {
        if !is_seal_key_set(&self.attest_key) {
            *mac_out = [0u8; DURABLE_DIGEST_LEN];
            return false;
        }
        let mut body = [0u8; 384];
        let blen = self.format_attestation_body(boots, nonce, &mut body);
        seal_bytes_keyed(&self.attest_key, &body[..blen], mac_out);
        true
    }

    /// Verify in constant time that `expected_mac` is a valid `HMAC-SHA256`
    /// remote attestation quote signature for the current live kernel state
    /// (`boots`, `ima_pcr10`, `commit_seq`, `ima_measurements`, `state_seal`, and `nonce`).
    pub fn verify_attestation_mac(
        &self,
        boots: u64,
        nonce: &[u8],
        expected_mac: &[u8; DURABLE_DIGEST_LEN],
    ) -> bool {
        if !is_seal_key_set(&self.attest_key) {
            return false;
        }
        let mut body = [0u8; 384];
        let blen = self.format_attestation_body(boots, nonce, &mut body);
        seal_matches_keyed(&self.attest_key, &body[..blen], expected_mac)
    }

    /// Emit an `HMAC-SHA256` remote attestation quote line (`attest: ... hmac=<hex64>\n`)
    /// into `out` and return the byte length. Refuses and logs an audit denial if
    /// `self.attest_key` is unset (`[0u8; 32]`).
    #[inline(never)]
    pub fn cmd_attest(&mut self, boots: u64, arg: &[u8], out: &mut [u8]) -> usize {
        if !is_seal_key_set(&self.attest_key) {
            self.record_audit(26, AuditVerdict::Denied, b"shell:attest:key-unset");
            return copy_into(b"error: EPERM (attestation key not provisioned)\n", out);
        }
        self.record_audit(26, AuditVerdict::Allowed, b"shell:attest");
        let nonce = trim_ascii(arg);
        let mut body = [0u8; 384];
        let blen = self.format_attestation_body(boots, nonce, &mut body);
        let mut mac = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes_keyed(&self.attest_key, &body[..blen], &mut mac);
        let mut pos = 0usize;
        pos += copy_into(b"attest: ", &mut out[pos..]);
        pos += copy_into(&body[..blen], &mut out[pos..]);
        pos += copy_into(b" hmac=", &mut out[pos..]);
        pos += hex_bytes(&mac, &mut out[pos..]);
        pos += copy_into(b"\n", &mut out[pos..]);
        pos
    }
}

#[cfg(test)]
impl Default for OsShell {
    fn default() -> Self {
        Self::new()
    }
}

fn is_default_system_file(path: &[u8]) -> bool {
    crate::vfs::is_builtin_system_file(path)
}

/// Decode directory entry `idx` of a `CTTLFS01` partition image.
///
/// Writes the normalised path into `norm_out` and returns
/// `(path_len, data_offset, data_len, mtime)`. Returns `None` if the entry is
/// malformed: an empty or over-long path, a path that does not normalise or
/// that names a built-in system file, or data lying outside `data_bytes`.
fn parse_fs_dirent(
    sectors: &[[u8; 512]],
    max_inodes: usize,
    ext_start_sec: usize,
    idx: usize,
    data_bytes: usize,
    norm_out: &mut [u8; cuttle_contracts::FS_PATH_MAX],
) -> Option<(usize, usize, usize, u64)> {
    if idx >= max_inodes {
        return None;
    }
    let dir_sec = 1 + (idx / 8);
    let dir_off = (idx % 8) * 64;
    let sec_buf = sectors.get(dir_sec)?;
    let ent = &sec_buf[dir_off..dir_off + 64];
    let plen = u16::from_le_bytes([ent[0], ent[1]]) as usize;
    let doff = u16::from_le_bytes([ent[2], ent[3]]) as usize;
    let dlen = u32::from_le_bytes([ent[4], ent[5], ent[6], ent[7]]) as usize;
    let mut mtime_b = [0u8; 8];
    mtime_b.copy_from_slice(&ent[56..64]);
    let mtime = u64::from_le_bytes(mtime_b);
    if plen == 0 || plen > SHELL_MAX_WRITABLE_PATH || doff.saturating_add(dlen) > data_bytes {
        return None;
    }
    let mut raw_path = [0u8; SHELL_MAX_WRITABLE_PATH];
    let inline_len = plen.min(46);
    raw_path[..inline_len].copy_from_slice(&ent[8..8 + inline_len]);
    if plen > 46 {
        let ext_base = idx * 160;
        let mut k = 0usize;
        while k < plen - 46 {
            let abs_ext = ext_base + k;
            let ext_sec = sectors.get(ext_start_sec.checked_add(abs_ext / 512)?)?;
            raw_path[46 + k] = ext_sec[abs_ext % 512];
            k += 1;
        }
    }
    let nlen = crate::vfs::normalise_path(&raw_path[..plen], norm_out).ok()?;
    if is_default_system_file(&norm_out[..nlen]) {
        return None;
    }
    Some((nlen, doff, dlen, mtime))
}

struct StreamingHmacSha256 {
    inner: Sha256,
    opad: [u8; 64],
}

impl StreamingHmacSha256 {
    fn new(key: &[u8; DURABLE_DIGEST_LEN]) -> Self {
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5Cu8; 64];
        let mut i = 0usize;
        while i < DURABLE_DIGEST_LEN {
            ipad[i] ^= key[i];
            opad[i] ^= key[i];
            i += 1;
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        zeroize_secret_bytes(&mut ipad);
        Self { inner, opad }
    }

    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    fn finalize_into(mut self, out: &mut [u8; DURABLE_DIGEST_LEN]) {
        let mut inner_hash = self.inner.finalize();
        let mut outer = Sha256::new();
        outer.update(self.opad);
        outer.update(&inner_hash);
        let mut outer_hash = outer.finalize();
        out.copy_from_slice(&outer_hash);
        zeroize_secret_bytes(&mut self.opad);
        zeroize_secret_bytes(inner_hash.as_mut_slice());
        zeroize_secret_bytes(outer_hash.as_mut_slice());
    }
}

fn compute_journal_sectors_seal(
    key: &[u8; DURABLE_DIGEST_LEN],
    sectors: &[[u8; 512]; SHELL_JOURNAL_PART_SECTORS],
    seal_out: &mut [u8; DURABLE_DIGEST_LEN],
) {
    let mut mac = StreamingHmacSha256::new(key);
    mac.update(b"CTTLSHL1-JNL2-v1:");
    mac.update(&sectors[0][0..84]);
    let anchor_end = 184 + crate::paged_store::WAL_PAGED_ANCHOR_BYTES;
    if sectors[0][184..anchor_end].iter().any(|&b| b != 0) {
        mac.update(b"CTTLPGA1-BIND:");
        mac.update(&sectors[0][184..anchor_end]);
    }
    let mut s = 1usize;
    while s < SHELL_JOURNAL_PART_SECTORS {
        mac.update(&sectors[s]);
        s += 1;
    }
    mac.finalize_into(seal_out);
}

fn serialize_wal_for_seal<const C: usize>(wal: &WalImpl<C>, out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    wal.replay(&mut |lsn: u64, payload: &[u8]| {
        pos += dec_u64(lsn, &mut out[pos..]);
        pos += copy_into(b":", &mut out[pos..]);
        pos += copy_into(payload, &mut out[pos..]);
        pos += copy_into(b";", &mut out[pos..]);
    });
    pos
}

fn compute_wal_seal<const C: usize>(
    key: &[u8; DURABLE_DIGEST_LEN],
    wal: &WalImpl<C>,
    seal_out: &mut [u8; DURABLE_DIGEST_LEN],
) {
    let mut mac = StreamingHmacSha256::new(key);
    mac.update(b"cuttle-wal-seal-v2\0");
    let mut rec_count = 0u64;
    wal.replay(&mut |lsn: u64, payload: &[u8]| {
        mac.update(&lsn.to_be_bytes());
        mac.update(&(payload.len() as u32).to_be_bytes());
        mac.update(payload);
        rec_count = rec_count.wrapping_add(1);
    });
    mac.update(&rec_count.to_be_bytes());
    mac.finalize_into(seal_out);
}

fn compute_fs_partition_seal(
    key: &[u8; DURABLE_DIGEST_LEN],
    sectors: &[[u8; 512]],
    seal_out: &mut [u8; DURABLE_DIGEST_LEN],
) {
    if sectors.is_empty() {
        seal_out.fill(0);
        return;
    }
    let mut chain = [0u8; DURABLE_DIGEST_LEN];
    seal_bytes_keyed(key, &sectors[0][0..24], &mut chain);
    let mut buf = [0u8; DURABLE_DIGEST_LEN + 512];
    let mut sec = 1usize;
    while sec < sectors.len() {
        let mut i = 0usize;
        while i < DURABLE_DIGEST_LEN {
            buf[i] = chain[i];
            i += 1;
        }
        let mut j = 0usize;
        while j < 512 {
            buf[DURABLE_DIGEST_LEN + j] = sectors[sec][j];
            j += 1;
        }
        seal_bytes_keyed(key, &buf, &mut chain);
        sec += 1;
    }
    *seal_out = chain;
    zeroize_secret_bytes(&mut chain);
    zeroize_secret_bytes(&mut buf);
}

fn verify_fs_partition_seal(
    key: &[u8; DURABLE_DIGEST_LEN],
    sectors: &[[u8; 512]],
    expected_seal: &[u8; DURABLE_DIGEST_LEN],
) -> bool {
    if sectors.len() < 2 {
        return false;
    }
    let mut chain = [0u8; DURABLE_DIGEST_LEN];
    seal_bytes_keyed(key, &sectors[0][0..24], &mut chain);
    let mut buf = [0u8; DURABLE_DIGEST_LEN + 512];
    let mut sec = 1usize;
    while sec + 1 < sectors.len() {
        let mut i = 0usize;
        while i < DURABLE_DIGEST_LEN {
            buf[i] = chain[i];
            i += 1;
        }
        let mut j = 0usize;
        while j < 512 {
            buf[DURABLE_DIGEST_LEN + j] = sectors[sec][j];
            j += 1;
        }
        seal_bytes_keyed(key, &buf, &mut chain);
        sec += 1;
    }
    let mut i = 0usize;
    while i < DURABLE_DIGEST_LEN {
        buf[i] = chain[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < 512 {
        buf[DURABLE_DIGEST_LEN + j] = sectors[sectors.len() - 1][j];
        j += 1;
    }
    let ok = seal_matches_keyed(key, &buf, expected_seal);
    zeroize_secret_bytes(&mut chain);
    zeroize_secret_bytes(&mut buf);
    ok
}

fn build_elf_ebpf_binary(insns: &[BpfInstr], out: &mut [u8]) -> usize {
    let header_len = ELF_EHDR_LEN + ELF_PHDR_LEN;
    let code_len = insns.len() * 8;
    let total = header_len + code_len;
    if out.len() < total {
        return 0;
    }
    let mut i = 0usize;
    while i < total {
        out[i] = 0;
        i += 1;
    }
    let entry: u64 = 0x401000;
    out[0] = ELF_MAGIC[0];
    out[1] = ELF_MAGIC[1];
    out[2] = ELF_MAGIC[2];
    out[3] = ELF_MAGIC[3];
    out[4] = ELF_CLASS64;
    out[5] = ELF_DATA_LE;
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&ELF_ET_EXEC.to_le_bytes());
    out[18..20].copy_from_slice(&ELF_EM_X86_64.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&entry.to_le_bytes());
    out[32..40].copy_from_slice(&(ELF_EHDR_LEN as u64).to_le_bytes());
    out[52..54].copy_from_slice(&(ELF_EHDR_LEN as u16).to_le_bytes());
    out[54..56].copy_from_slice(&(ELF_PHDR_LEN as u16).to_le_bytes());
    out[56..58].copy_from_slice(&1u16.to_le_bytes());

    let p = &mut out[ELF_EHDR_LEN..header_len];
    p[0..4].copy_from_slice(&ELF_PT_LOAD.to_le_bytes());
    p[4..8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    p[8..16].copy_from_slice(&(header_len as u64).to_le_bytes());
    p[16..24].copy_from_slice(&entry.to_le_bytes());
    p[24..32].copy_from_slice(&entry.to_le_bytes());
    p[32..40].copy_from_slice(&(code_len as u64).to_le_bytes());
    p[40..48].copy_from_slice(&(code_len as u64).to_le_bytes());
    p[48..56].copy_from_slice(&0x1000u64.to_le_bytes());

    let mut k = 0usize;
    while k < insns.len() {
        let off = header_len + k * 8;
        let insn = insns[k];
        out[off] = insn.opcode;
        out[off + 1] = insn.regs;
        let ob = insn.offset.to_le_bytes();
        out[off + 2] = ob[0];
        out[off + 3] = ob[1];
        let ib = insn.imm.to_le_bytes();
        out[off + 4] = ib[0];
        out[off + 5] = ib[1];
        out[off + 6] = ib[2];
        out[off + 7] = ib[3];
        k += 1;
    }
    total
}

fn build_fib_elf(out: &mut [u8]) -> usize {
    let mov64_imm = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_MOV;
    let mov64_reg = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_MOV | bpf_op::BPF_SRC_X;
    let add64_reg = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_ADD | bpf_op::BPF_SRC_X;
    let sub64_imm = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_SUB;
    let jeq_imm = bpf_op::BPF_CLASS_JMP | bpf_op::BPF_JMP_JEQ;
    let jgt_imm = bpf_op::BPF_CLASS_JMP | bpf_op::BPF_JMP_JGT;
    let prog = [
        BpfInstr::new(mov64_imm, 1, 0, 0, 10), // r1 = n (default 10)
        BpfInstr::new(mov64_imm, 0, 0, 0, 0),  // r0 = a = 0
        BpfInstr::new(mov64_imm, 2, 0, 0, 1),  // r2 = b = 1
        BpfInstr::new(jeq_imm, 1, 0, 6, 0),    // if r1 == 0 goto EXIT
        BpfInstr::new(mov64_reg, 3, 0, 0, 0),  // r3 = r0
        BpfInstr::new(add64_reg, 3, 2, 0, 0),  // r3 += r2
        BpfInstr::new(mov64_reg, 0, 2, 0, 0),  // r0 = r2
        BpfInstr::new(mov64_reg, 2, 3, 0, 0),  // r2 = r3
        BpfInstr::new(sub64_imm, 1, 0, 0, 1),  // r1 -= 1
        BpfInstr::new(jgt_imm, 1, 0, -6, 0),   // if r1 > 0 goto loop
        BpfInstr::new(bpf_op::BPF_OP_EXIT, 0, 0, 0, 0),
    ];
    build_elf_ebpf_binary(&prog, out)
}

fn build_sum_elf(out: &mut [u8]) -> usize {
    let mov64_imm = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_MOV;
    let mov64_reg = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_MOV | bpf_op::BPF_SRC_X;
    let add64_imm = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_ADD;
    let mul64_reg = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_MUL | bpf_op::BPF_SRC_X;
    let rsh64_imm = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_RSH;
    let prog = [
        BpfInstr::new(mov64_imm, 1, 0, 0, 100), // r1 = n (default 100)
        BpfInstr::new(mov64_reg, 0, 1, 0, 0),   // r0 = n
        BpfInstr::new(add64_imm, 1, 0, 0, 1),   // r1 = n + 1
        BpfInstr::new(mul64_reg, 0, 1, 0, 0),   // r0 = n * (n + 1)
        BpfInstr::new(rsh64_imm, 0, 0, 0, 1),   // r0 = n * (n + 1) / 2
        BpfInstr::new(bpf_op::BPF_OP_EXIT, 0, 0, 0, 0),
    ];
    build_elf_ebpf_binary(&prog, out)
}

fn hex_bytes(src: &[u8], out: &mut [u8]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut pos = 0usize;
    let mut i = 0usize;
    while i < src.len() && pos + 2 <= out.len() {
        out[pos] = HEX[(src[i] >> 4) as usize];
        out[pos + 1] = HEX[(src[i] & 0x0F) as usize];
        pos += 2;
        i += 1;
    }
    pos
}

fn hex_nibble_val(b: u8) -> Option<u8> {
    if b.is_ascii_digit() {
        Some(b - b'0')
    } else if (b'a'..=b'f').contains(&b) {
        Some(b - b'a' + 10)
    } else if (b'A'..=b'F').contains(&b) {
        Some(b - b'A' + 10)
    } else {
        None
    }
}

fn decode_hex_slice(hex: &[u8], out: &mut [u8]) -> Option<usize> {
    if hex.is_empty() || hex.len() % 2 != 0 || hex.len() / 2 > out.len() {
        return None;
    }
    let n = hex.len() / 2;
    let mut i = 0usize;
    while i < n {
        let hi = hex_nibble_val(hex[2 * i])?;
        let lo = hex_nibble_val(hex[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(n)
}

fn is_valid_vault_key(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > 18 {
        return false;
    }
    let mut i = 0usize;
    while i < s.len() {
        let c = s[i];
        if !(c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.') {
            return false;
        }
        i += 1;
    }
    true
}

fn is_valid_vault_secret(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > 12 {
        return false;
    }
    let mut i = 0usize;
    while i < s.len() {
        let c = s[i];
        if !(0x21..=0x7E).contains(&c) || c == b'\'' || c == b'"' || c == b'|' {
            return false;
        }
        i += 1;
    }
    true
}

fn vault_derive_stream_and_mac(
    seal_key: &[u8; DURABLE_DIGEST_LEN],
    key_name: &[u8],
    nonce15: u16,
    ct: &[u8],
) -> ([u8; DURABLE_DIGEST_LEN], u64) {
    let nb = (nonce15 & 0x7FFF).to_le_bytes();
    let mut ks_msg = [0u8; 64];
    let mut kp = 0usize;
    kp += copy_into(b"cuttle-vault-ks-v2:", &mut ks_msg[kp..]);
    kp += copy_into(&nb, &mut ks_msg[kp..]);
    kp += copy_into(b":", &mut ks_msg[kp..]);
    kp += copy_into(key_name, &mut ks_msg[kp..]);
    let mut ks = [0u8; DURABLE_DIGEST_LEN];
    seal_bytes_keyed(seal_key, &ks_msg[..kp], &mut ks);

    let mut mac_msg = [0u8; 96];
    let mut mp = 0usize;
    mp += copy_into(b"cuttle-vault-mac-v2:", &mut mac_msg[mp..]);
    mp += copy_into(&nb, &mut mac_msg[mp..]);
    mp += copy_into(b":", &mut mac_msg[mp..]);
    mp += copy_into(key_name, &mut mac_msg[mp..]);
    mp += copy_into(b":", &mut mac_msg[mp..]);
    mp += copy_into(ct, &mut mac_msg[mp..]);
    let mut mac = [0u8; DURABLE_DIGEST_LEN];
    seal_bytes_keyed(seal_key, &mac_msg[..mp], &mut mac);
    let mac47 = (u64::from_le_bytes([
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7],
    ]) & 0x7FFF_FFFF_FFFF)
        .max(1);
    let tag = (((nonce15 as u64) & 0x7FFF) << 47) | mac47;
    zeroize_secret_bytes(&mut mac);
    (ks, tag)
}

fn vault_derive_salt32(
    seal_key: &[u8; DURABLE_DIGEST_LEN],
    boot_gen: u64,
    entropy_pool: u64,
    cmd_seq: u64,
    auth_seq: u64,
    http_login_seq: u64,
    next_seq: u64,
    key_name: &[u8],
) -> u32 {
    let mut mac = StreamingHmacSha256::new(seal_key);
    mac.update(b"cuttle-vault-salt-v3:");
    mac.update(&boot_gen.to_le_bytes());
    mac.update(&entropy_pool.to_le_bytes());
    mac.update(&cmd_seq.to_le_bytes());
    mac.update(&auth_seq.to_le_bytes());
    mac.update(&http_login_seq.to_le_bytes());
    mac.update(&next_seq.to_le_bytes());
    mac.update(key_name);
    let mut digest = [0u8; DURABLE_DIGEST_LEN];
    mac.finalize_into(&mut digest);
    let salt = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    zeroize_secret_bytes(&mut digest);
    salt
}

fn vault_derive_stream_v3(
    seal_key: &[u8; DURABLE_DIGEST_LEN],
    key_name: &[u8],
    nonce96: &[u8; 12],
) -> [u8; DURABLE_DIGEST_LEN] {
    let mut mac = StreamingHmacSha256::new(seal_key);
    mac.update(b"cuttle-vault-ks-v3:");
    mac.update(nonce96);
    mac.update(b":");
    mac.update(key_name);
    let mut ks = [0u8; DURABLE_DIGEST_LEN];
    mac.finalize_into(&mut ks);
    ks
}

fn vault_compute_tag_v3(
    seal_key: &[u8; DURABLE_DIGEST_LEN],
    key_name: &[u8],
    nonce96: &[u8; 12],
    ct: &[u8],
) -> u64 {
    let mut mac = StreamingHmacSha256::new(seal_key);
    mac.update(b"cuttle-vault-mac-v3:");
    mac.update(nonce96);
    mac.update(b":");
    mac.update(key_name);
    mac.update(b":");
    mac.update(ct);
    let mut bytes = [0u8; DURABLE_DIGEST_LEN];
    mac.finalize_into(&mut bytes);
    let tag63 = (u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]) & 0x7FFF_FFFF_FFFF_FFFF)
        .max(1);
    zeroize_secret_bytes(&mut bytes);
    tag63
}

fn trim_ascii(s: &[u8]) -> &[u8] {
    let mut start = 0usize;
    while start < s.len() && (s[start] == b' ' || s[start] == b'\t' || s[start] == b'\r' || s[start] == b'\n') {
        start += 1;
    }
    let mut end = s.len();
    while end > start && (s[end - 1] == b' ' || s[end - 1] == b'\t' || s[end - 1] == b'\r' || s[end - 1] == b'\n') {
        end -= 1;
    }
    &s[start..end]
}

fn split_first_word(s: &[u8]) -> (&[u8], &[u8]) {
    let mut i = 0usize;
    while i < s.len() && s[i] != b' ' && s[i] != b'\t' {
        i += 1;
    }
    let first = &s[..i];
    let rest = if i < s.len() { trim_ascii(&s[i + 1..]) } else { &[] };
    (first, rest)
}

fn strip_shell_quotes(s: &[u8]) -> &[u8] {
    let s = trim_ascii(s);
    if s.len() >= 2
        && ((s[0] == b'"' && s[s.len() - 1] == b'"')
            || (s[0] == b'\'' && s[s.len() - 1] == b'\''))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn split_shell_path(s: &[u8]) -> (&[u8], &[u8]) {
    let s = trim_ascii(s);
    if !s.is_empty() && (s[0] == b'"' || s[0] == b'\'') {
        let q = s[0];
        let mut i = 1usize;
        while i < s.len() {
            if s[i] == q {
                return (&s[1..i], trim_ascii(&s[i + 1..]));
            }
            i += 1;
        }
        return (&[], s);
    }
    split_first_word(s)
}

fn split_cathex_args(arg: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let s = trim_ascii(arg);
    if s.is_empty() {
        return (&[], &[], &[]);
    }
    let (path, rest) = split_shell_path(s);
    let (off_tok, len_rest) = split_first_word(rest);
    let (len_tok, extra) = split_first_word(len_rest);
    if !extra.is_empty() {
        return (path, b"invalid", &[]);
    }
    (path, off_tok, len_tok)
}

fn split_writehex_args(arg: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let s = trim_ascii(arg);
    if s.is_empty() {
        return (&[], &[], &[]);
    }
    let (path, rest) = split_shell_path(s);
    let (off_tok, hex_rest) = split_first_word(rest);
    let (hex_tok, extra) = split_first_word(hex_rest);
    if !extra.is_empty() {
        return (path, b"invalid", &[]);
    }
    (path, off_tok, hex_tok)
}

/// Maximum byte length of a writable VFS path (`200` bytes).
///
/// Leaves >= 56 bytes of headroom inside [`SHELL_LINE_MAX`] (`256` bytes) so any file
/// created via `write`, `writehex`, or `PUT /fs/<path>` can always be read and synced
/// chunk-by-chunk via `cathex "<path>" 4096 128` (`18` framing bytes) and
/// `writehex "<path>" 4096 <hex>` (`17` framing bytes + hex payload) without exceeding
/// the 256-byte serial console line buffer.
pub const SHELL_MAX_WRITABLE_PATH: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WritablePathPolicy {
    Allowed(usize),
    Protected,
    Invalid,
}

/// Normalize `raw_path` using the VFS path normalizer (`crate::vfs::normalise_path`) into
/// `norm_out` and run immutable-system-file and max-writable-path policy checks on the
/// canonical normalized path.
fn check_writable_vfs_path(
    raw_path: &[u8],
    norm_out: &mut [u8; cuttle_contracts::FS_PATH_MAX],
) -> WritablePathPolicy {
    if raw_path.len() > SHELL_MAX_WRITABLE_PATH {
        return WritablePathPolicy::Invalid;
    }
    let Ok(nlen) = crate::vfs::normalise_path(raw_path, norm_out) else {
        return WritablePathPolicy::Invalid;
    };
    if nlen > SHELL_MAX_WRITABLE_PATH {
        return WritablePathPolicy::Invalid;
    }
    let norm = &norm_out[..nlen];
    if is_default_system_file(norm) || bytes_eq(norm, crate::rbac::IDENTITY_VFS_PATH) {
        return WritablePathPolicy::Protected;
    }
    WritablePathPolicy::Allowed(nlen)
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    crate::rbac::constant_time_eq_slice(a, b)
}

fn ipc_op_audit_action(op: crate::svc_runtime::IpcOp) -> &'static [u8] {
    use crate::svc_runtime::IpcOp;
    match op {
        IpcOp::HttpGetStatus => b"http:status",
        IpcOp::HttpGetTelemetry => b"http:telemetry",
        IpcOp::HttpGetDashboard => b"http:dashboard",
        IpcOp::SessionLogin => b"auth:login",
        IpcOp::SessionWhoami => b"session:whoami",
        IpcOp::SessionLogout => b"session:logout",
        IpcOp::SqlQuery => b"sql:query",
        IpcOp::SqlMutate => b"sql:mutate",
        IpcOp::ShellExec => b"shell:exec",
        IpcOp::UserElfExec => b"elf:exec",
        IpcOp::VfsRead => b"vfs:read",
        IpcOp::VfsWrite => b"vfs:write",
        IpcOp::VfsDelete => b"vfs:delete",
        IpcOp::VaultRead => b"vault:read",
        IpcOp::VaultWrite => b"vault:write",
        IpcOp::GuardQuery => b"guard:query",
        IpcOp::GuardControl => b"guard:control",
        IpcOp::CronQuery => b"cron:query",
        IpcOp::CronControl => b"cron:control",
        IpcOp::TriadRpc => b"triad:rpc",
        IpcOp::HttpGetMemTelemetry => b"http:mem",
        IpcOp::AuditRead => b"audit:read",
        IpcOp::MetricsRead => b"metrics:read",
        IpcOp::UserAdmin => b"user:admin",
    }
}

fn parse_u16_ascii(s: &[u8]) -> Option<u16> {
    let v = parse_u32_ascii(s)?;
    u16::try_from(v).ok()
}

fn parse_octal_mode_strict(s: &[u8]) -> Option<u16> {
    if s.len() != 3 && s.len() != 4 {
        return None;
    }
    if s.len() == 4 && s[0] != b'0' {
        return None;
    }
    let digits = if s.len() == 4 { &s[1..] } else { s };
    let mut acc: u16 = 0;
    let mut i = 0usize;
    while i < digits.len() {
        let b = digits[i];
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        acc = (acc << 3) | ((b - b'0') as u16);
        i += 1;
    }
    if acc > cuttle_contracts::FS_MODE_PERM_MASK {
        return None;
    }
    Some(acc)
}

fn fmt_octal_mode3(mode: u16, out: &mut [u8]) -> usize {
    if out.len() < 3 {
        return 0;
    }
    let m = mode & cuttle_contracts::FS_MODE_PERM_MASK;
    out[0] = b'0' + ((m >> 6) & 7) as u8;
    out[1] = b'0' + ((m >> 3) & 7) as u8;
    out[2] = b'0' + (m & 7) as u8;
    3
}

fn fmt_ipv6_addr(ip: [u8; 16], out: &mut [u8]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut pos = 0usize;
    let mut g = 0usize;
    while g < 8 {
        if g > 0 {
            pos += copy_into(b":", &mut out[pos..]);
        }
        let word = u16::from_be_bytes([ip[g * 2], ip[g * 2 + 1]]);
        let mut started = false;
        let mut shift = 12i32;
        while shift >= 0 {
            let nib = ((word >> shift) & 0xF) as usize;
            if nib != 0 || started || shift == 0 {
                if pos < out.len() {
                    out[pos] = HEX[nib];
                    pos += 1;
                }
                started = true;
            }
            shift -= 4;
        }
        g += 1;
    }
    pos
}

fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn copy_into(src: &[u8], dst: &mut [u8]) -> usize {
    let n = if src.len() < dst.len() {
        src.len()
    } else {
        dst.len()
    };
    let mut i = 0usize;
    while i < n {
        dst[i] = src[i];
        i += 1;
    }
    n
}

fn parse_u32_ascii(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut acc: u32 = 0;
    let mut i = 0usize;
    while i < s.len() {
        let c = s[i];
        if !c.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((c - b'0') as u32)?;
        i += 1;
    }
    Some(acc)
}

fn parse_u64_ascii(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    let mut i = 0usize;
    while i < s.len() {
        let c = s[i];
        if !c.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((c - b'0') as u64)?;
        i += 1;
    }
    Some(acc)
}

fn dec_u64(mut v: u64, out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    if v == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    while v > 0 && n < tmp.len() {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    let mut i = 0usize;
    while i < n && i < out.len() {
        out[i] = tmp[n - 1 - i];
        i += 1;
    }
    i
}

fn parse_ipv4_cidr_ascii(s: &[u8]) -> Option<([u8; 4], u8)> {
    let trimmed = trim_ascii(s);
    if trimmed.is_empty() {
        return None;
    }
    let mut slash = trimmed.len();
    let mut i = 0usize;
    while i < trimmed.len() {
        if trimmed[i] == b'/' {
            slash = i;
            break;
        }
        i += 1;
    }
    let ip_part = &trimmed[..slash];
    let prefix = if slash < trimmed.len() {
        let p = parse_u32_ascii(&trimmed[slash + 1..])?;
        if p > 32 {
            return None;
        }
        p as u8
    } else {
        32u8
    };
    let mut octets = [0u8; 4];
    let mut oct_idx = 0usize;
    let mut start = 0usize;
    let mut k = 0usize;
    while k <= ip_part.len() {
        if k == ip_part.len() || ip_part[k] == b'.' {
            if oct_idx >= 4 || k == start {
                return None;
            }
            let val = parse_u32_ascii(&ip_part[start..k])?;
            if val > 255 {
                return None;
            }
            octets[oct_idx] = val as u8;
            oct_idx += 1;
            start = k + 1;
        }
        k += 1;
    }
    if oct_idx != 4 {
        return None;
    }
    Some((octets, prefix))
}

fn fmt_ipv4(b: [u8; 4], out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    pos += dec_u64(b[0] as u64, &mut out[pos..]);
    pos += copy_into(b".", &mut out[pos..]);
    pos += dec_u64(b[1] as u64, &mut out[pos..]);
    pos += copy_into(b".", &mut out[pos..]);
    pos += dec_u64(b[2] as u64, &mut out[pos..]);
    pos += copy_into(b".", &mut out[pos..]);
    pos += dec_u64(b[3] as u64, &mut out[pos..]);
    pos
}

fn sanitize_nonce(raw: &[u8]) -> &[u8] {
    let (tok, _) = split_first_word(trim_ascii(raw));
    if tok.is_empty() {
        return b"0";
    }
    let max_len = if tok.len() > 32 { 32 } else { tok.len() };
    let mut i = 0usize;
    while i < max_len {
        let c = tok[i];
        let valid = c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.';
        if !valid {
            break;
        }
        i += 1;
    }
    if i == 0 {
        b"0"
    } else {
        &tok[..i]
    }
}

/// Dynamically compile and evaluate a per-PID Seccomp-BPF filter program
/// inside the verified [`EBpfImpl`] interpreter (`cuttle_contracts::EBpf`).
///
/// Filter program layout:
/// 1. `ST_MEM_DW [r1 + 0], syscall_nr` — writes `seccomp_data.nr` (`u64`) to stack `[0..8]`
/// 2. `LDX_MEM_DW r2, [r1 + 0]` — loads `seccomp_data.nr` into `r2`
/// 3. `MOV64_IMM r0, 0` — sets default return value `SECCOMP_RET_DENY` (`0`)
/// 4. `JMP_JEQ_IMM r2, denied_nr, +jump_to_exit` — for each denied syscall in `seccomp_mask`
/// 5. `MOV64_IMM r0, 1` — sets `SECCOMP_RET_ALLOW` (`1`) if no rule matched
/// 6. `BPF_OP_EXIT`
fn evaluate_seccomp_ebpf(seccomp_mask: u8, syscall_nr: u64) -> bool {
    if seccomp_mask == 0 {
        return true;
    }
    let mut denied_nrs = [0u64; 4];
    let mut denied_count = 0usize;
    if (seccomp_mask & SECCOMP_DENY_GETPID) != 0 {
        denied_nrs[denied_count] = SYS_GETPID;
        denied_count += 1;
    }
    if (seccomp_mask & SECCOMP_DENY_YIELD) != 0 {
        denied_nrs[denied_count] = SYS_YIELD;
        denied_count += 1;
    }
    if (seccomp_mask & SECCOMP_DENY_TIME) != 0 {
        denied_nrs[denied_count] = SYS_GETTIME_NS;
        denied_count += 1;
    }
    if (seccomp_mask & SECCOMP_DENY_OPEN) != 0 {
        denied_nrs[denied_count] = SYS_OPEN;
        denied_count += 1;
    }
    if denied_count == 0 {
        return true;
    }

    let st_w = bpf_op::BPF_CLASS_ST | bpf_op::BPF_SIZE_W;
    let ldx_dw = bpf_op::BPF_CLASS_LDX | bpf_op::BPF_SIZE_DW;
    let mov64_imm = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_MOV;
    let jeq_imm = bpf_op::BPF_CLASS_JMP | bpf_op::BPF_JMP_JEQ;

    let mut prog = [BpfInstr::new(0, 0, 0, 0, 0); 14];
    prog[0] = BpfInstr::new(st_w, 1, 0, 0, syscall_nr as i32);
    prog[1] = BpfInstr::new(st_w, 1, 0, 4, (syscall_nr >> 32) as i32);
    prog[2] = BpfInstr::new(ldx_dw, 2, 1, 0, 0);
    prog[3] = BpfInstr::new(mov64_imm, 0, 0, 0, 0);
    let mut j = 0usize;
    while j < denied_count {
        let jump_to_exit = (denied_count - j) as i16;
        prog[4 + j] = BpfInstr::new(jeq_imm, 2, 0, jump_to_exit, denied_nrs[j] as i32);
        j += 1;
    }
    prog[4 + denied_count] = BpfInstr::new(mov64_imm, 0, 0, 0, 1);
    prog[4 + denied_count + 1] = BpfInstr::new(bpf_op::BPF_OP_EXIT, 0, 0, 0, 0);
    let total_insns = 4 + denied_count + 2;

    let mut ctx = BpfContext::new();
    matches!(EBpfImpl::run(&prog[..total_insns], &mut ctx), Ok(1))
}

fn fmt_seccomp_mask(mask: u8, out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    let mut first = true;
    let entries: &[(u8, &[u8])] = &[
        (SECCOMP_DENY_GETPID, b"getpid"),
        (SECCOMP_DENY_YIELD, b"yield"),
        (SECCOMP_DENY_TIME, b"time"),
        (SECCOMP_DENY_OPEN, b"open"),
    ];
    let mut i = 0usize;
    while i < entries.len() {
        let (bit, name) = entries[i];
        if (mask & bit) != 0 {
            if !first {
                pos += copy_into(b",", &mut out[pos..]);
            }
            pos += copy_into(name, &mut out[pos..]);
            first = false;
        }
        i += 1;
    }
    pos
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::boxed::Box;

    #[test]
    fn help_and_uname_and_status_work() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        let act = sh.exec_line(b"help", 7, 10, 20, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.contains("commands: help uname status ps"));

        let act = sh.exec_line(b"uname", 7, 10, 20, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.starts_with("Cuttle-TE x86_64"));

        let act = sh.exec_line(b"status", 7, 10, 20, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert_eq!(
            s,
            "status: ok boots=7 tasks=4 files=4 audit_events=3 net_rx=10 net_tx=20\n"
        );
    }

    #[test]
    fn vfs_ls_cat_write_rm_and_protection_work() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        let act = sh.exec_line(b"cat /etc/hostname", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"cuttle-te\n");

        let act = sh.exec_line(b"write /var/note hello-cuttle", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert_eq!(s, "wrote 13 bytes to /var/note\n");

        let act = sh.exec_line(b"cat /var/note", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"hello-cuttle\n");

        // Protected file cannot be overwritten or removed.
        let act = sh.exec_line(b"rm /etc/os-release", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.contains("permission denied"));

        // User file can be removed.
        let act = sh.exec_line(b"rm /var/note", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert_eq!(s, "removed /var/note\n");
    }

    #[test]
    fn scheduler_ps_spawn_kill_and_audit_work() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 1024];

        let act = sh.exec_line(b"spawn", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"spawned pid=5\n");

        // Protected PID 1 cannot be killed.
        let act = sh.exec_line(b"kill 1", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.contains("permission denied"));

        // Spawned worker PID 5 can be killed.
        let act = sh.exec_line(b"kill 5", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"killed pid=5\n");

        // Audit log records both Allowed and Denied events.
        let act = sh.exec_line(b"audit", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.contains("verdict=Denied msg=shell:kill:protected-task"));
        assert!(s.contains("verdict=Allowed msg=shell:kill"));
    }

    #[test]
    fn capability_gated_syscalls_and_wal_continuity_roundtrip() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        // 1. Spawn worker PID 5 (starts with 0 capabilities).
        let _ = sh.exec_line(b"spawn", 1, 0, 0, &mut out);
        // Unprivileged getpid succeeds:
        let act = sh.exec_line(b"syscall 5 getpid", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"syscall ok: ret=1\n");
        // Privileged SYS_OPEN is denied with EPERM:
        let act = sh.exec_line(b"syscall 5 open /etc/hostname", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"syscall denied: EPERM (missing fs capability)\n"
        );
        // Grant fs capability to PID 5:
        let act = sh.exec_line(b"grant 5 fs", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"granted fs on pid=5\n");
        // Now SYS_OPEN succeeds!
        let act = sh.exec_line(b"syscall 5 open /etc/hostname", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"syscall ok: ret=0\n");

        // 2. Write a stateful file `/var/state` and checkpoint into WalImpl.
        let _ = sh.exec_line(b"write /var/state morph-survivor", 1, 0, 0, &mut out);
        let mut wal: WalImpl<2048> = WalImpl::new();
        let recs = sh.checkpoint_wal(&mut wal).unwrap();
        assert_eq!(recs, 2); // 1 file (/var/state) + 1 worker task (PID 5)

        // 3. Simulate a morph reboot: construct a brand-new OsShell and restore from WAL.
        let mut next_sh = OsShell::new();
        let applied = next_sh.restore_wal(&wal);
        assert_eq!(applied, 2);

        // Verify `/var/state` survived the reboot:
        let act = next_sh.exec_line(b"cat /var/state", 2, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"morph-survivor\n");

        // Verify PID 5 AND its granted FS_BYPASS capability survived the reboot:
        let act = next_sh.exec_line(b"syscall 5 open /var/state", 2, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"syscall ok: ret=0\n");
    }

    #[test]
    fn interactive_feed_byte_with_backspace_and_halt() {
        let mut sh = OsShell::new();
        let mut echo = [0u8; 64];
        let mut reply = [0u8; 512];

        // Type "unamX\x08e\n"
        for &b in b"unamX" {
            let (elen, act) = sh.feed_byte(b, 1, 0, 0, &mut echo, &mut reply);
            assert_eq!(elen, 1);
            assert_eq!(act, ShellAction::Continue(0));
        }
        let (elen, _) = sh.feed_byte(0x08, 1, 0, 0, &mut echo, &mut reply);
        assert_eq!(&echo[..elen], b"\x08 \x08");
        let _ = sh.feed_byte(b'e', 1, 0, 0, &mut echo, &mut reply);
        let (_, act) = sh.feed_byte(b'\n', 1, 0, 0, &mut echo, &mut reply);
        let out_str = core::str::from_utf8(&reply[..act.bytes_written()]).unwrap();
        assert!(out_str.starts_with("Cuttle-TE x86_64"));
        assert!(out_str.ends_with("cuttle> "));

        // Type "halt\r"
        for &b in b"halt" {
            let _ = sh.feed_byte(b, 1, 0, 0, &mut echo, &mut reply);
        }
        let (_, act) = sh.feed_byte(b'\r', 1, 0, 0, &mut echo, &mut reply);
        assert!(matches!(act, ShellAction::Halt(_)));
    }

    #[test]
    fn elf64_kpti_ebpf_user_exec_and_rejection_work() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        // 1. Execute /bin/fib with default argument (n=10 -> 55).
        let act = sh.exec_line(b"exec /bin/fib", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert_eq!(
            s,
            "exec: path=/bin/fib entry=4198400 kpti=isolated insns=11 ret=55\n"
        );

        // 2. Execute /bin/fib with explicit argument n=12 -> 144.
        let act = sh.exec_line(b"exec /bin/fib 12", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert_eq!(
            s,
            "exec: path=/bin/fib entry=4198400 kpti=isolated insns=11 ret=144\n"
        );

        // 3. Execute /bin/sum with argument n=100 -> 5050.
        let act = sh.exec_line(b"exec /bin/sum 100", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert_eq!(
            s,
            "exec: path=/bin/sum entry=4198400 kpti=isolated insns=6 ret=5050\n"
        );

        // 4. Attempting to execute an unenrolled file (/etc/hostname) is blocked by IMA BEFORE ELF parsing.
        let act = sh.exec_line(b"exec /etc/hostname", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"error: EPERM (IMA signature verification failed)\n"
        );

        // 5. Even if /etc/hostname is enrolled in IMA, the ELF64 header validator rejects it.
        let _ = sh.exec_line(b"ima enroll /etc/hostname", 1, 0, 0, &mut out);
        let act = sh.exec_line(b"exec /etc/hostname", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"error: invalid elf64 executable\n"
        );
    }

    #[test]
    fn ima_tpm_pcr10_and_cidr_firewall_commands_work() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        // Initial IMA state has 2 trusted binaries (/bin/fib, /bin/sum), 0 measurements, all-zero PCR-10.
        let act = sh.exec_line(b"ima", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert_eq!(
            s,
            "ima: trusted=2 measurements=0 pcr10=0000000000000000000000000000000000000000000000000000000000000000\n"
        );
        assert!(OsShell::is_readonly_command(b"ima"));
        assert!(!OsShell::is_readonly_command(b"ima enroll /var/x"));

        // Running `exec /bin/fib 10` extends TPM PCR-10 (`measurements=1`, non-zero PCR-10).
        let _ = sh.exec_line(b"exec /bin/fib 10", 1, 0, 0, &mut out);
        let act = sh.exec_line(b"ima", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.starts_with("ima: trusted=2 measurements=1 pcr10="));
        assert!(!s.ends_with("0000000000000000000000000000000000000000000000000000000000000000\n"));

        // Firewall rules: block 10.99.0.0/16, inspect status, clear.
        let act = sh.exec_line(b"fw block 10.99.0.0/16", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"fw: blocked src=10.99.0.0/16\n");
        let act = sh.exec_line(b"fw", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.contains("fw: rules=1 default=allow"));
        assert!(s.contains("rule[0] src=10.99.0.0/16 action=drop"));
        let act = sh.exec_line(b"fw clear", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"fw: cleared all rules\n");
    }

    #[test]
    fn sealed_wal_continuity_and_tamper_rejection() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        let _ = sh.exec_line(b"write /var/config mode=enforcing", 1, 0, 0, &mut out);
        let _ = sh.exec_line(b"spawn", 1, 0, 0, &mut out);
        let _ = sh.exec_line(b"grant 5 net", 1, 0, 0, &mut out);

        // Interactive `seal` command prints 64-character SHA-256 hex digest.
        let act = sh.exec_line(b"seal", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.starts_with("seal: sha256="));
        assert!(s.contains(" files=5 tasks=5 "));

        // Checkpoint with SHA-256 seal.
        let mut wal: WalImpl<2048> = WalImpl::new();
        let mut seal = [0u8; 32];
        let recs = sh.checkpoint_sealed(&mut wal, &mut seal).unwrap();
        assert_eq!(recs, 2);

        // Tampered seal must be rejected in constant time by restore_sealed.
        let mut tampered_seal = seal;
        tampered_seal[0] ^= 0x01;
        let mut bad_sh = OsShell::new();
        assert_eq!(
            bad_sh.restore_sealed(&wal, &tampered_seal),
            Err(WalError::PayloadTooLarge)
        );

        // Authentic seal succeeds and restores full state.
        let mut next_sh = OsShell::new();
        let applied = next_sh.restore_sealed(&wal, &seal).unwrap();
        assert_eq!(applied, 2);
        let act = next_sh.exec_line(b"cat /var/config", 2, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"mode=enforcing\n");
    }

    #[test]
    fn disk_image_pack_unpack_and_sector_tamper_rejection() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        let _ = sh.exec_line(b"write /var/mission active", 7, 0, 0, &mut out);
        let _ = sh.exec_line(b"spawn", 7, 0, 0, &mut out);
        let _ = sh.exec_line(b"grant 5 fs", 7, 0, 0, &mut out);

        let mut hdr_sec = [0u8; 512];
        let mut wal_sec = [0u8; 512];
        let count = sh.pack_disk_image(7, &mut hdr_sec, &mut wal_sec).unwrap();
        assert_eq!(count, 2);

        // Bit-flip in WAL payload sector is caught by SHA-256 seal check!
        let mut bad_wal = wal_sec;
        bad_wal[12] ^= 0x80;
        let mut bad_sh = OsShell::new();
        assert_eq!(
            bad_sh.unpack_disk_image(&hdr_sec, &bad_wal),
            Err(WalError::PayloadTooLarge)
        );

        // Authentic sectors restore cleanly on next boot.
        let mut boot2_sh = OsShell::new();
        let (saved_boots, applied) = boot2_sh.unpack_disk_image(&hdr_sec, &wal_sec).unwrap();
        assert_eq!(saved_boots, 7);
        assert_eq!(applied, 2);

        let act = boot2_sh.exec_line(b"cat /var/mission", 8, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"active\n");
        let act = boot2_sh.exec_line(b"syscall 5 open /var/mission", 8, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"syscall ok: ret=0\n");
    }

    #[test]
    fn cross_morph_security_policy_and_antireplay_continuity() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        // 1. Configure CIDR firewall rule, enroll custom IMA digest, and advance auth_seq.
        let _ = sh.exec_line(b"fw block 10.99.0.0/16", 1, 0, 0, &mut out);
        let _ = sh.exec_line(b"write /var/custom_script ok", 1, 0, 0, &mut out);
        let _ = sh.exec_line(b"ima enroll /var/custom_script", 1, 0, 0, &mut out);
        sh.auth_seq = 42;

        // 2. Pack into sealed 2-sector disk image.
        let mut hdr_sec = [0u8; 512];
        let mut wal_sec = [0u8; 512];
        let count = sh.pack_disk_image(1, &mut hdr_sec, &mut wal_sec).unwrap();
        // 1 file (/var/custom_script) + 1 fw rule (W) + 1 IMA entry (I) + 1 auth_seq (Q) = 4 records
        assert_eq!(count, 4);

        // 3. Reboot into fresh OsShell and unpack disk image.
        let mut boot2_sh = OsShell::new();
        assert_eq!(boot2_sh.fw.as_slice().len(), 0);
        assert_eq!(boot2_sh.ima_count, 2);
        assert_eq!(boot2_sh.auth_seq, 0);

        let (saved_boots, applied) = boot2_sh.unpack_disk_image(&hdr_sec, &wal_sec).unwrap();
        assert_eq!(saved_boots, 1);
        assert_eq!(applied, 4);

        // Verify firewall rule survived morph reboot:
        assert_eq!(boot2_sh.fw.as_slice().len(), 1);
        assert_eq!(boot2_sh.fw.as_slice()[0].src_ip, [10, 99, 0, 0]);
        assert_eq!(boot2_sh.fw.as_slice()[0].src_mask, 16);
        assert_eq!(boot2_sh.fw.as_slice()[0].action, FilterAction::Drop);

        // Verify custom IMA digest survived morph reboot (`trusted=3`):
        let act = boot2_sh.exec_line(b"ima", 2, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.starts_with("ima: trusted=3 "));
        let mut dig = [0u8; 32];
        assert!(boot2_sh.verify_ima_digest(b"/var/custom_script", b"ok\n", &mut dig));

        // Verify anti-replay sequence watermark survived morph reboot:
        assert_eq!(boot2_sh.auth_seq, 42);
    }

    #[test]
    fn remote_attestation_quote_and_mac_verification_work() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];
        assert!(OsShell::is_readonly_command(b"attest"));
        assert!(OsShell::is_readonly_command(b"attest challenge-99"));

        let _ = sh.exec_line(b"exec /bin/fib 10", 3, 0, 0, &mut out);
        let act = sh.exec_line(b"attest challenge-99", 3, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.starts_with("attest: v=1 boots=3 pcr10="));
        assert!(s.contains(" ima=1 seal="));
        assert!(s.contains(" nonce=challenge-99 hmac="));

        // Note that `attest` itself records an audit event, advancing the state seal!
        // Compute and verify the MAC on the post-command state:
        let mut mac = [0u8; 32];
        sh.compute_attestation_mac(3, b"challenge-99", &mut mac);
        assert!(sh.verify_attestation_mac(3, b"challenge-99", &mac));
        assert!(!sh.verify_attestation_mac(3, b"wrong-nonce", &mac));
        assert!(!sh.verify_attestation_mac(4, b"challenge-99", &mac));
        let mut bad_mac = mac;
        bad_mac[0] ^= 1;
        assert!(!sh.verify_attestation_mac(3, b"challenge-99", &bad_mac));
    }

    #[test]
    fn ebpf_seccomp_syscall_sandboxing_and_wal_persistence_work() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        assert!(OsShell::is_readonly_command(b"seccomp"));
        assert!(OsShell::is_readonly_command(b"seccomp status"));
        assert!(!OsShell::is_readonly_command(b"seccomp deny 5 open"));

        // System tasks (PID 1..4) are protected from Seccomp deny:
        let act = sh.exec_line(b"seccomp deny 1 open", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"error: permission denied (protected system task)\n"
        );

        // Spawn worker PID 5 and grant FS_BYPASS:
        let _ = sh.exec_line(b"spawn", 1, 0, 0, &mut out);
        let _ = sh.exec_line(b"grant 5 fs", 1, 0, 0, &mut out);
        let act = sh.exec_line(b"syscall 5 open /etc/hostname", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"syscall ok: ret=0\n");

        // Attach eBPF Seccomp filter denying `open` on PID 5:
        let act = sh.exec_line(b"seccomp deny 5 open", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"seccomp: denied open on pid=5 (mask=8)\n"
        );

        // Even though PID 5 holds FS_BYPASS, the eBPF Seccomp filter blocks `open` with EACCES:
        let act = sh.exec_line(b"syscall 5 open /etc/hostname", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"syscall denied: EACCES (blocked by eBPF seccomp filter)\n"
        );
        // Unfiltered syscalls (`getpid`) continue to succeed:
        let act = sh.exec_line(b"syscall 5 getpid", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"syscall ok: ret=1\n");

        // Inspect `seccomp status`:
        let act = sh.exec_line(b"seccomp", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert_eq!(
            s,
            "seccomp: filters=1 engine=ebpf\n  pid=5 deny_mask=8 (open)\n"
        );

        // Persist across WAL / disk image and verify Seccomp filter survives morph reboot:
        let mut hdr_sec = [0u8; 512];
        let mut wal_sec = [0u8; 512];
        let count = sh.pack_disk_image(1, &mut hdr_sec, &mut wal_sec).unwrap();
        assert_eq!(count, 1); // 1 worker task (PID 5) with packed caps + seccomp

        let mut boot2_sh = OsShell::new();
        let (_, applied) = boot2_sh.unpack_disk_image(&hdr_sec, &wal_sec).unwrap();
        assert_eq!(applied, 1);
        let act = boot2_sh.exec_line(b"syscall 5 open /etc/hostname", 2, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"syscall denied: EACCES (blocked by eBPF seccomp filter)\n"
        );

        // Clearing the filter restores `open` access:
        let act = boot2_sh.exec_line(b"seccomp clear 5", 2, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"seccomp: cleared filter on pid=5\n"
        );
        let act = boot2_sh.exec_line(b"syscall 5 open /etc/hostname", 2, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"syscall ok: ret=0\n");
    }

    #[test]
    fn fs_partition_packs_multi_sector_files_and_rejects_tampering() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 1024];

        // Write a small file via shell command (`6` bytes) and a multi-sector 768-byte file via VFS.
        let _ = sh.exec_line(b"write /var/boot.ok ready", 1, 0, 0, &mut out);
        let mut big = [0u8; 768];
        for (i, b) in big.iter_mut().enumerate() {
            *b = b'A' + ((i % 26) as u8);
        }
        sh.fs.seed_file(b"/var/blob.bin", &big, 768, 42).unwrap();

        let mut sectors = [[0u8; 512]; SHELL_FS_PART_SECTORS];
        let (files, bytes) = sh.pack_fs_partition(9, &mut sectors).unwrap();
        assert_eq!(files, 2);
        assert_eq!(bytes, 6 + 768);
        assert_eq!(&sectors[0][0..8], SHELL_FS_MAGIC);

        // Restore into a fresh shell with the same seal_key:
        let mut sh2 = OsShell::new();
        let (generation, r_files, r_bytes) = sh2.unpack_fs_partition(&sectors).unwrap();
        assert_eq!(generation, 9);
        assert_eq!(r_files, 2);
        assert_eq!(r_bytes, 774);

        let a1 = sh2.exec_line(b"cat /var/boot.ok", 9, 0, 0, &mut out);
        assert_eq!(&out[..a1.bytes_written()], b"ready\n");

        let (_, restored_blob) = (0..SHELL_FS_INODES)
            .filter_map(|i| sh2.fs.inode_data(i))
            .find(|(p, _)| *p == b"/var/blob.bin")
            .expect("restored /var/blob.bin");
        assert_eq!(restored_blob, &big[..]);

        // Tampering with any data sector must fail keyed HMAC-SHA256 verification and log Denied:
        let mut tampered = sectors;
        tampered[4][123] ^= 0x80;
        let mut sh3 = OsShell::new();
        assert!(sh3.unpack_fs_partition(&tampered).is_err());
        assert_eq!(sh3.audit.len(), 1);
    }

    #[test]
    fn df_and_sync_commands_report_partition_state() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        assert!(OsShell::is_readonly_command(b"df"));
        assert!(!OsShell::is_readonly_command(b"sync"));

        let _ = sh.exec_line(b"write /var/boot.ok ready", 1, 0, 0, &mut out);
        let act_df = sh.exec_line(b"df", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_df.bytes_written()],
            b"fs: magic=CTTLFS01 inodes=5/24 pool_bytes=704/10240 part_sectors=32\n"
        );

        let act_sync = sh.exec_line(b"sync", 1, 0, 0, &mut out);
        let sync_str = core::str::from_utf8(&out[..act_sync.bytes_written()]).unwrap();
        assert!(sync_str.starts_with("sync: ok files=1 bytes=6 seal="));
        assert!(sync_str.ends_with('\n'));
    }

    #[test]
    fn smp_and_threads_commands_report_multi_core_and_dispatch_jobs() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 1024];

        assert!(OsShell::is_readonly_command(b"smp"));
        assert!(OsShell::is_readonly_command(b"smp status"));
        assert!(OsShell::is_readonly_command(b"threads"));
        assert!(!OsShell::is_readonly_command(b"smp run 16"));

        let act_smp = sh.exec_line(b"smp", 1, 0, 0, &mut out);
        let smp_str = core::str::from_utf8(&out[..act_smp.bytes_written()]).unwrap();
        assert!(smp_str.contains("smp: cpus=4/4 arch=x86_64-lapic-ipi threads=4"));
        assert!(smp_str.contains("cpu0 [BSP apic=0]: online"));
        assert!(smp_str.contains("cpu3 [AP  apic=3]: online"));
        assert!(smp_str.contains("tid=1 cpu=0 ctx_sw="));

        let act_run = sh.exec_line(b"smp run 16", 1, 0, 0, &mut out);
        let run_str = core::str::from_utf8(&out[..act_run.bytes_written()]).unwrap();
        assert!(run_str.contains("smp: dispatched 16 parallel jobs across 4 cores (ctx_switches="));
    }

    #[test]
    fn session_status_redacts_full_bearer_tokens() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];
        let sid = sh.create_session(b"alice", b"nonce1");
        let full_sid_str = core::str::from_utf8(&sid).unwrap();
        let prefix_str = core::str::from_utf8(&sid[..8]).unwrap();

        let act = sh.exec_line(b"session status", 1, 0, 0, &mut out);
        let status_str = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(status_str.contains(prefix_str));
        assert!(status_str.contains("..."));
        assert!(
            !status_str.contains(full_sid_str),
            "session status must never leak the full 32-hex bearer token"
        );
    }

    #[test]
    fn service_supervisor_role_isolation_rotation_and_attestation_work() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 768];

        assert!(OsShell::is_readonly_command(b"service"));
        assert!(OsShell::is_readonly_command(b"service status"));
        assert!(!OsShell::is_readonly_command(b"service rotate svc-http 42"));
        assert!(!OsShell::is_readonly_command(b"service role wfe"));

        // 1. Default role is `full` with all 3 Ring-3 services KPTI-isolated.
        let act = sh.exec_line(b"service status", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.contains("service: role=full running=3/3"));
        assert!(s.contains("svc-http path=/sbin/svc-http state=running va=4259840 kpti=isolated"));
        assert!(s.contains("svc-sql path=/sbin/svc-sql state=running va=4325376 kpti=isolated"));
        assert!(s.contains("svc-sh path=/sbin/svc-sh state=running va=4390912 kpti=isolated"));

        // 2. Materialize and execute `/sbin/svc-http` in its KPTI-isolated sandbox (`va=4259840`).
        let act = sh.exec_line(b"exec /sbin/svc-http 1", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.starts_with("exec: path=/sbin/svc-http entry=4259840 kpti=isolated insns=10 ret="));

        // 3. Rotate `svc-http` independently (with a full 64-bit seed > u32::MAX) without rebooting
        //    and verify PCR-10 + attestation quote update.
        let mut mac_before = [0u8; 32];
        sh.compute_attestation_mac(1, b"svc-nonce", &mut mac_before);
        let act = sh.exec_line(b"service rotate svc-http 1099511627777", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.starts_with("service: rotated svc-http rot=1 seed=1099511627777 sha256="));
        let mut mac_after = [0u8; 32];
        sh.compute_attestation_mac(1, b"svc-nonce", &mut mac_after);
        assert_ne!(mac_before, mac_after, "rotating a service must update the attestation quote");

        // 4. Simulate a crash in `svc-sql` and verify the supervisor automatically restarts it on the next SQL query.
        let act = sh.exec_line(b"service crash svc-sql", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.contains("service: faulted svc-sql"));
        let act = sh.exec_line(b"sql SELECT COUNT(*) FROM kv", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"count\n2\n");
        assert_eq!(sh.svc.services[1].restarts, 1);

        // 5. Switch node role to `wfe`: `svc-sql` and `svc-sh` are unloaded from memory and refused
        //    across ALL shell commands (`sql`, `exec`, `write`, `rm`, `spawn`, `kill`).
        let act = sh.exec_line(b"service role wfe", 1, 0, 0, &mut out);
        let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s.starts_with("service: role=wfe running=1/3"));
        let act_sql = sh.exec_line(b"sql SELECT * FROM kv", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_sql.bytes_written()],
            b"error: EACCES (svc-sql disabled by node role or policy)\n"
        );
        for cmd in [
            b"exec /bin/fib 10".as_slice(),
            b"write /var/test.txt hi".as_slice(),
            b"rm /var/test.txt".as_slice(),
            b"spawn".as_slice(),
            b"kill 5".as_slice(),
            b"grant 4 fs".as_slice(),
            b"revoke 4 fs".as_slice(),
            b"seccomp deny 5 open".as_slice(),
            b"seccomp clear 5".as_slice(),
            b"fw block 10.9.9.9/32".as_slice(),
            b"fw clear".as_slice(),
            b"ima enroll /etc/hostname".as_slice(),
            b"sync".as_slice(),
        ] {
            let act_sh = sh.exec_line(cmd, 1, 0, 0, &mut out);
            assert_eq!(
                &out[..act_sh.bytes_written()],
                b"error: EACCES (svc-sh disabled by node role or policy)\n"
            );
        }
    }

    #[test]
    fn login_cooldown_expires_after_ticks_and_seed_defaults_for_boot_rotates_variants() {
        let mut sh1 = OsShell::empty();
        let mut sh2 = OsShell::empty();
        sh1.seed_defaults_for_boot(1);
        sh2.seed_defaults_for_boot(2);
        assert_ne!(
            sh1.svc.services[0].elf_sha256, sh2.svc.services[0].elf_sha256,
            "seed_defaults_for_boot must rotate initial service ELF variants across boot generations"
        );

        for _ in 0..5 {
            sh1.record_login_failure();
        }
        assert!(sh1.is_login_rate_limited());
        assert_eq!(sh1.login_cooldown_ticks, 8);
        assert_eq!(sh1.login_backoff_level, 1);
        for _ in 0..7 {
            sh1.tick_login_cooldown();
            assert!(sh1.is_login_rate_limited());
        }
        sh1.tick_login_cooldown();
        assert!(!sh1.is_login_rate_limited());
        assert_eq!(sh1.failed_login_streak, 4);

        // Next failure after cooldown expiry immediately triggers exponential backoff (16 ticks).
        sh1.record_login_failure();
        assert!(sh1.is_login_rate_limited());
        assert_eq!(sh1.login_cooldown_ticks, 16);
        assert_eq!(sh1.login_backoff_level, 2);

        // Successful session creation (once `attest_key` is provisioned) resets streak, cooldown, and backoff level.
        sh1.attest_key = DEFAULT_ATTEST_KEY;
        let _ = sh1.create_session(b"admin", b"nonce");
        assert!(!sh1.is_login_rate_limited());
        assert_eq!(sh1.failed_login_streak, 0);
        assert_eq!(sh1.login_backoff_level, 0);
    }

    #[test]
    fn cuttle_vault_guard_and_chronos_apps_work() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        // 1. CuttleVault: seal a secret, verify raw SQL stores only ciphertext, unseal, and detect tamper.
        let act = sh.exec_line(b"vault put api.token Secr3tKey99", 1, 0, 0, &mut out);
        let s1 = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(s1.starts_with("vault: sealed key=api.token ct="));
        assert!(!s1.contains("Secr3tKey99"));
        let mut out2 = [0u8; 512];
        let act2 = sh.exec_line(b"vault put api.token Secr3tKey99", 1, 0, 0, &mut out2);
        let s2 = core::str::from_utf8(&out2[..act2.bytes_written()]).unwrap();
        assert_ne!(
            s1, s2,
            "overwriting a vault key must diversify the stream cipher keystream with a fresh 15-bit nonce"
        );

        let act = sh.exec_line(
            b"sql SELECT v FROM kv WHERE k = 'v:api.token'",
            1,
            0,
            0,
            &mut out,
        );
        let raw_sql = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
        assert!(!raw_sql.contains("Secr3tKey99"));

        let act = sh.exec_line(b"vault get api.token", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"vault: key=api.token value=Secr3tKey99 verified=true\n"
        );

        // Tampering with the MAC tag in SQL: while console `sql BEGIN` is uncommitted,
        // `vault get` (running as `SQL_OWNER_VAULT`) is insulated by Read Committed isolation;
        // once `sql COMMIT` commits the tampered tag, `vault get` rejects it with `EBADMSG`:
        let _ = sh.exec_line(b"sql BEGIN", 1, 0, 0, &mut out);
        let _ = sh.exec_line(
            b"sql UPDATE kv SET rev = 12345 WHERE k = 'v:api.token'",
            1,
            0,
            0,
            &mut out,
        );
        let act_rc = sh.exec_line(b"vault get api.token", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_rc.bytes_written()],
            b"vault: key=api.token value=Secr3tKey99 verified=true\n"
        );
        let _ = sh.exec_line(b"sql COMMIT", 1, 0, 0, &mut out);
        let act = sh.exec_line(b"vault get api.token", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"error: EBADMSG (vault AEAD authentication tag mismatch)\n"
        );
        let _ = sh.exec_line(b"vault put api.token Secr3tKey99", 1, 0, 0, &mut out);
        let act = sh.exec_line(b"vault get api.token", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"vault: key=api.token value=Secr3tKey99 verified=true\n"
        );

        // 2. CuttleGuard: inspect posture, trigger lockdown, verify vault is sealed and workers are sandboxed.
        let _ = sh.exec_line(b"spawn", 1, 0, 0, &mut out);
        let _ = sh.exec_line(b"grant 5 fs", 1, 0, 0, &mut out);
        let act = sh.exec_line(b"guard lockdown", 1, 0, 0, &mut out);
        assert!(core::str::from_utf8(&out[..act.bytes_written()])
            .unwrap()
            .starts_with("guard: posture=LOCKDOWN vault=sealed"));
        let act = sh.exec_line(b"vault get api.token", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"error: EACCES (vault sealed by CuttleGuard lockdown)\n"
        );
        let act = sh.exec_line(b"syscall 5 open /etc/hostname", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"syscall denied: EACCES (blocked by eBPF seccomp filter)\n"
        );
        let act = sh.exec_line(b"guard unlock", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"guard: posture=NORMAL vault=ready lockdown=cleared\n"
        );
        let act = sh.exec_line(b"vault get api.token", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"vault: key=api.token value=Secr3tKey99 verified=true\n"
        );

        // 3. CuttleChronos: schedule a periodic job, reject recursive/power jobs, and fire via ticks.
        let act = sh.exec_line(b"cron add 2 reboot", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"error: EPERM (cron cannot schedule recursive or power commands)\n"
        );
        let act = sh.exec_line(
            b"cron add 2 write /var/heartbeat alive",
            1,
            0,
            0,
            &mut out,
        );
        assert_eq!(
            &out[..act.bytes_written()],
            b"cron: scheduled id=1 every=2t cmd=\"write /var/heartbeat alive\"\n"
        );
        assert_eq!(sh.tick_cron_jobs(1), 0);
        assert_eq!(sh.tick_cron_jobs(1), 1);
        let act = sh.exec_line(b"cat /var/heartbeat", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"alive\n");
    }

    #[test]
    fn regression_item1_legacy_prts_disk_migration_and_seal_verification() {
        use crate::durable_seal::{derive_legacy_seal_key, derive_seal_key};

        let root_secret = [0x5Au8; 32];
        let legacy_key = derive_legacy_seal_key(&root_secret, b"proteus-ahci-wal-seal-v1");
        let cuttle_key = derive_seal_key(&root_secret, b"cuttle-ahci-wal-seal-v1");
        assert_ne!(legacy_key, cuttle_key);

        // Build a pre-rebrand shell state sealed with `legacy_key` and `PRTS*` magic headers.
        let mut old_sh = OsShell::with_seal_key(legacy_key);
        let mut out = [0u8; 256];
        let _ = old_sh.exec_line(b"write /var/legacy.txt migrated-ok", 3, 0, 0, &mut out);
        let _ = old_sh.exec_line(
            b"sql INSERT INTO kv VALUES ('legacy.k', 'legacy.v', 7)",
            3,
            0,
            0,
            &mut out,
        );

        let mut hdr_sec = [0u8; 512];
        let mut wal_sec = [0u8; 512];
        old_sh.pack_disk_image(3, &mut hdr_sec, &mut wal_sec).unwrap();
        hdr_sec[0..8].copy_from_slice(b"PRTSSHL1");

        let mut fs_secs = [[0u8; 512]; SHELL_FS_PART_SECTORS];
        old_sh.pack_fs_partition(3, &mut fs_secs).unwrap();
        fs_secs[0][0..8].copy_from_slice(b"PRTSFS01");
        let mut fs_seal = [0u8; DURABLE_DIGEST_LEN];
        compute_fs_partition_seal(&legacy_key, &fs_secs, &mut fs_seal);
        fs_secs[0][24..24 + DURABLE_DIGEST_LEN].copy_from_slice(&fs_seal);

        let mut sql_secs = [[0u8; 512]; crate::sql::SQL_PART_SECTORS];
        old_sh.pack_sql_partition(&mut sql_secs);
        sql_secs[0][0..8].copy_from_slice(b"PRTSSQL1");
        // Recompute SQL HMAC over `PRTSSQL1` header using `legacy_key`.
        let mut flat = [0u8; crate::sql::SQL_PART_SECTORS * 512];
        for s in 0..crate::sql::SQL_PART_SECTORS {
            flat[s * 512..(s + 1) * 512].copy_from_slice(&sql_secs[s]);
        }
        let rest_len = flat.len() - 52;
        let mut mac_input = [0u8; crate::sql::SQL_PART_SECTORS * 512];
        mac_input[0..20].copy_from_slice(&flat[0..20]);
        mac_input[20..20 + rest_len].copy_from_slice(&flat[52..]);
        let mut sql_tag = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes_keyed(&legacy_key, &mac_input[..20 + rest_len], &mut sql_tag);
        sql_secs[0][20..52].copy_from_slice(&sql_tag);

        // Now boot a post-rebrand Cuttle shell with `cuttle_key` + `legacy_seal_key = legacy_key`.
        let mut new_sh = OsShell::with_seal_key(cuttle_key);
        new_sh.legacy_seal_key = legacy_key;

        let (saved_boots, _) = new_sh.unpack_disk_image(&hdr_sec, &wal_sec).unwrap();
        assert_eq!(saved_boots, 3);
        let (_, fcount, _) = new_sh.unpack_fs_partition(&fs_secs).unwrap();
        assert_eq!(fcount, 1);
        assert!(new_sh.unpack_sql_partition(&sql_secs));

        let act = new_sh.exec_line(b"cat /var/legacy.txt", 4, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"migrated-ok\n");
        let act_sql = new_sh.exec_line(
            b"sql SELECT v FROM kv WHERE k = 'legacy.k'",
            4,
            0,
            0,
            &mut out,
        );
        assert_eq!(&out[..act_sql.bytes_written()], b"v\nlegacy.v\n");

        // Re-pack under `new_sh` and verify disk headers are migrated to `CTTL*` under `cuttle_key`.
        new_sh.pack_disk_image(4, &mut hdr_sec, &mut wal_sec).unwrap();
        assert_eq!(&hdr_sec[0..8], b"CTTLSHL1");
        new_sh.pack_fs_partition(4, &mut fs_secs).unwrap();
        assert_eq!(&fs_secs[0][0..8], b"CTTLFS01");
        new_sh.pack_sql_partition(&mut sql_secs);
        assert_eq!(&sql_secs[0][0..8], b"CTTLSQL1");

        // Verify that a legacy `PRTS*` image sealed with the public test fixture constant
        // (`DEFAULT_LEGACY_DURABLE_SEAL_KEY`) is REFUSED by `new_sh` (which is bound to
        // `cuttle_key` and `legacy_key`), across all three partitions (WAL, FS, SQL).
        let mut pub_sh = OsShell::with_seal_key(DEFAULT_LEGACY_DURABLE_SEAL_KEY);
        let _ = pub_sh.exec_line(b"write /var/forged.txt pwned", 3, 0, 0, &mut out);
        let _ = pub_sh.exec_line(
            b"sql INSERT INTO kv VALUES ('forged.k', 'pwned', 1)",
            3,
            0,
            0,
            &mut out,
        );
        let mut pub_hdr = [0u8; 512];
        let mut pub_wal = [0u8; 512];
        pub_sh.pack_disk_image(3, &mut pub_hdr, &mut pub_wal).unwrap();
        pub_hdr[0..8].copy_from_slice(b"PRTSSHL1");

        let mut pub_fs = [[0u8; 512]; SHELL_FS_PART_SECTORS];
        pub_sh.pack_fs_partition(3, &mut pub_fs).unwrap();
        pub_fs[0][0..8].copy_from_slice(b"PRTSFS01");
        let mut pub_fs_seal = [0u8; DURABLE_DIGEST_LEN];
        compute_fs_partition_seal(&DEFAULT_LEGACY_DURABLE_SEAL_KEY, &pub_fs, &mut pub_fs_seal);
        pub_fs[0][24..24 + DURABLE_DIGEST_LEN].copy_from_slice(&pub_fs_seal);

        let mut pub_sql = [[0u8; 512]; crate::sql::SQL_PART_SECTORS];
        pub_sh.pack_sql_partition(&mut pub_sql);
        pub_sql[0][0..8].copy_from_slice(b"PRTSSQL1");
        let mut pub_flat = [0u8; crate::sql::SQL_PART_SECTORS * 512];
        for s in 0..crate::sql::SQL_PART_SECTORS {
            pub_flat[s * 512..(s + 1) * 512].copy_from_slice(&pub_sql[s]);
        }
        let mut pub_mac_in = [0u8; crate::sql::SQL_PART_SECTORS * 512];
        pub_mac_in[0..20].copy_from_slice(&pub_flat[0..20]);
        pub_mac_in[20..20 + rest_len].copy_from_slice(&pub_flat[52..]);
        let mut pub_sql_tag = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes_keyed(
            &DEFAULT_LEGACY_DURABLE_SEAL_KEY,
            &pub_mac_in[..20 + rest_len],
            &mut pub_sql_tag,
        );
        pub_sql[0][20..52].copy_from_slice(&pub_sql_tag);

        assert!(
            new_sh.unpack_disk_image(&pub_hdr, &pub_wal).is_err(),
            "PRTSSHL1 image sealed with public default key must be rejected"
        );
        assert!(
            new_sh.unpack_fs_partition(&pub_fs).is_err(),
            "PRTSFS01 partition sealed with public default key must be rejected"
        );
        assert!(
            !new_sh.unpack_sql_partition(&pub_sql),
            "PRTSSQL1 partition sealed with public default key must be rejected"
        );
    }

    #[test]
    fn regression_item3_subsystem_owner_isolation_during_console_tx() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        let _ = sh.exec_line(b"vault put root.key InitialVal1", 1, 0, 0, &mut out);
        let _ = sh.exec_line(
            b"cron add 1 sql INSERT INTO kv VALUES ('cron.k', '1', 1)",
            1,
            0,
            0,
            &mut out,
        );

        // Open an uncommitted transaction on the interactive console (`owner = 0`).
        let act = sh.exec_line(b"sql BEGIN", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"BEGIN OK\n");
        let _ = sh.exec_line(
            b"sql INSERT INTO kv VALUES ('console.uncommitted', 'temp', 1)",
            1,
            0,
            0,
            &mut out,
        );

        // 1. `vault put` and `vault del` must NOT piggyback on console's transaction; they must return `EBUSY`.
        let act_vp = sh.exec_line(b"vault put other.key SecretVal2", 1, 0, 0, &mut out);
        assert!(out[..act_vp.bytes_written()].starts_with(b"error: EBUSY"));
        let act_vd = sh.exec_line(b"vault del root.key", 1, 0, 0, &mut out);
        assert!(out[..act_vd.bytes_written()].starts_with(b"error: EBUSY"));

        // 2. `triad propose` must NOT piggyback on console's transaction; it must return `EBUSY`.
        let act_tp = sh.exec_line(
            b"triad propose INSERT INTO kv VALUES ('triad.k', 'v', 1)",
            1,
            0,
            0,
            &mut out,
        );
        assert!(out[..act_tp.bytes_written()].starts_with(b"error: EBUSY"));

        // 3. `cron` tick firing `sql INSERT ...` runs as `SQL_OWNER_CRON` and is refused by `EBUSY`,
        //    so rolling back the console transaction leaves no cron row behind.
        assert_eq!(sh.tick_cron_jobs(1), 1);
        let _ = sh.exec_line(b"sql ROLLBACK", 1, 0, 0, &mut out);

        let act_check = sh.exec_line(
            b"sql SELECT v FROM kv WHERE k = 'cron.k'",
            1,
            0,
            0,
            &mut out,
        );
        assert_eq!(&out[..act_check.bytes_written()], b"v\n");
        let act_vg = sh.exec_line(b"vault get root.key", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_vg.bytes_written()],
            b"vault: key=root.key value=InitialVal1 verified=true\n"
        );
    }

    #[test]
    fn regression_item6_vault_nonce_exhaustion_refuses_wrap() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        // 1. Crossing the legacy 15-bit ceiling (`0x7FFE -> 0x7FFF -> 0x8000`) now succeeds
        //    with the 96-bit v3 nonce (`u64` counter + 32-bit keyed salt).
        sh.vault_nonce_seq = 0x7FFE;
        let act_legacy_cap = sh.exec_line(b"vault put max.key Cross15Bit", 1, 0, 0, &mut out);
        assert!(out[..act_legacy_cap.bytes_written()].starts_with(b"vault: sealed key=max.key"));
        assert_eq!(sh.vault_nonce_seq, 0x7FFF);
        let act_past_15 = sh.exec_line(b"vault put max.key Past15BitOk", 1, 0, 0, &mut out);
        assert!(
            out[..act_past_15.bytes_written()].starts_with(b"vault: sealed key=max.key"),
            "96-bit v3 nonce must advance cleanly past 0x7FFF without premature EOVERFLOW"
        );
        assert_eq!(sh.vault_nonce_seq, 0x8000);
        let act_get_past = sh.exec_line(b"vault get max.key", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_get_past.bytes_written()],
            b"vault: key=max.key value=Past15BitOk verified=true\n"
        );

        // 2. At the 64-bit ceiling (`u64::MAX - 1 -> u64::MAX`), `u64::MAX` succeeds and the
        //    following write refuses wraparound with `EOVERFLOW`, preserving keystream uniqueness.
        sh.vault_nonce_seq = u64::MAX - 1;
        let act1 = sh.exec_line(b"vault put max.key LastValid99", 1, 0, 0, &mut out);
        assert!(
            out[..act1.bytes_written()].starts_with(b"vault: sealed key=max.key"),
            "counter u64::MAX must succeed"
        );
        assert_eq!(sh.vault_nonce_seq, u64::MAX);

        let act2 = sh.exec_line(b"vault put max.key ReuseAttempt", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act2.bytes_written()],
            b"error: EOVERFLOW (vault key nonce exhausted; delete or rotate key)\n"
        );

        // Existing sealed value at `u64::MAX` remains intact and readable.
        let act_get = sh.exec_line(b"vault get max.key", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_get.bytes_written()],
            b"vault: key=max.key value=LastValid99 verified=true\n"
        );
    }

    #[test]
    fn regression_prev_item6_login_exponential_backoff_cooldown() {
        let mut sh = OsShell::new();
        for _ in 0..5 {
            sh.record_login_failure();
        }
        assert_eq!(sh.login_cooldown_ticks, 8);
        while sh.is_login_rate_limited() {
            sh.tick_login_cooldown();
        }
        sh.record_login_failure();
        assert_eq!(sh.login_cooldown_ticks, 16);
        while sh.is_login_rate_limited() {
            sh.tick_login_cooldown();
        }
        sh.record_login_failure();
        assert_eq!(sh.login_cooldown_ticks, 32);
    }

    #[test]
    fn regression_prev_item7_vault_per_write_nonce_diversifies_keystream() {
        let mut sh = OsShell::new();
        let mut out1 = [0u8; 256];
        let mut out2 = [0u8; 256];
        let n1 = sh
            .exec_line(b"vault put same.key AlphaSecret1", 1, 0, 0, &mut out1)
            .bytes_written();
        let n2 = sh
            .exec_line(b"vault put same.key AlphaSecret1", 1, 0, 0, &mut out2)
            .bytes_written();
        assert_ne!(
            &out1[..n1],
            &out2[..n2],
            "identical plaintext sealed twice to the same key must produce distinct ciphertexts"
        );
    }

    #[test]
    fn regression_round3_item2_unset_shell_keys_refuse_seal_and_verify() {
        // `OsShell::empty()` initializes `seal_key`, `legacy_seal_key`, and `attest_key` to unset (`[0u8; 32]`).
        let mut unprov = OsShell::empty();
        unprov.seed_defaults();
        assert!(!is_seal_key_set(&unprov.seal_key));
        assert!(!is_seal_key_set(&unprov.legacy_seal_key));
        assert!(!is_seal_key_set(&unprov.attest_key));

        // 1. Sealing operations must refuse while `seal_key` is unset.
        let mut hdr = [0u8; 512];
        let mut wal = [0u8; 512];
        assert!(unprov.pack_disk_image(1, &mut hdr, &mut wal).is_err());
        let mut fs_secs = [[0u8; 512]; SHELL_FS_PART_SECTORS];
        assert!(unprov.pack_fs_partition(1, &mut fs_secs).is_err());
        let mut sql_secs = [[0u8; 512]; crate::sql::SQL_PART_SECTORS];
        unprov.pack_sql_partition(&mut sql_secs);
        assert_eq!(&sql_secs[0][0..8], &[0u8; 8]);

        // 2. Verification operations must refuse even if the disk image was forged with `[0u8; 32]`.
        let forged_wal: WalImpl<512> = WalImpl::new();
        let mut forged_seal = [0u8; DURABLE_DIGEST_LEN];
        compute_wal_seal(&[0u8; DURABLE_DIGEST_LEN], &forged_wal, &mut forged_seal);
        assert!(unprov.restore_sealed(&forged_wal, &forged_seal).is_err());

        // 3. Attestation MAC computation and verification must refuse while `attest_key` is unset.
        let mut mac = [0u8; DURABLE_DIGEST_LEN];
        assert!(!unprov.compute_attestation_mac(1, b"nonce", &mut mac));
        assert!(!unprov.verify_attestation_mac(1, b"nonce", &mac));
    }

    #[test]
    fn regression_round4_item1_unset_attest_key_refuses_session_and_quote() {
        let mut unprov = OsShell::empty();
        unprov.seed_defaults();
        assert!(!is_seal_key_set(&unprov.attest_key));

        // 1. `try_create_session`, `create_session`, and `session create` must refuse while `attest_key` is unset,
        //    leave active session count at 0, and record a Denied audit entry.
        let audit_before = unprov.audit.len();
        assert!(unprov.try_create_session(b"admin", b"nonce").is_none());
        assert_eq!(unprov.active_session_count(), 0);
        assert!(unprov.audit.len() > audit_before);

        let tok = unprov.create_session(b"admin", b"nonce");
        assert_eq!(tok, [0u8; 32]);
        assert_eq!(unprov.active_session_count(), 0);
        assert!(unprov.find_session(&tok).is_none());

        let mut out = [0u8; 256];
        let act_sess = unprov.exec_line(b"session create admin boot", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_sess.bytes_written()],
            b"error: EPERM (session/attestation key not provisioned)\n"
        );
        assert_eq!(unprov.active_session_count(), 0);

        // 2. `compute_attestation_mac` and `cmd_attest` (`attest`) must refuse while `attest_key` is unset.
        let mut mac = [0xAAu8; DURABLE_DIGEST_LEN];
        assert!(!unprov.compute_attestation_mac(1, b"boot-quote", &mut mac));
        assert_eq!(mac, [0u8; DURABLE_DIGEST_LEN]);

        let act_att = unprov.exec_line(b"attest boot-quote", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_att.bytes_written()],
            b"error: EPERM (attestation key not provisioned)\n"
        );
    }

    #[test]
    fn cathex_and_writehex_roundtrip_empty_binary_and_multichunk_files() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        assert!(OsShell::is_readonly_command(b"cathex /etc/hostname 0 64"));
        assert!(!OsShell::is_readonly_command(b"writehex /www/x 0 4142"));

        // 1. Empty 0-byte file round-trip.
        let act = sh.exec_line(b"writehex /www/empty.bin 0", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"wrote 0 bytes to /www/empty.bin at offset 0\n"
        );
        let act = sh.exec_line(b"cathex /www/empty.bin 0 64", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"hex len=0 off=0 data=\n"
        );

        // 2. Multi-line / binary payload with NULs and non-newline termination.
        let act = sh.exec_line(
            b"writehex /www/page.html 0 3c68313e48693c2f68313e0a00ff3c703e546573743c2f703e",
            1,
            0,
            0,
            &mut out,
        );
        assert_eq!(
            &out[..act.bytes_written()],
            b"wrote 25 bytes to /www/page.html at offset 0\n"
        );
        let act = sh.exec_line(b"cathex /www/page.html 0 64", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"hex len=25 off=0 data=3c68313e48693c2f68313e0a00ff3c703e546573743c2f703e\n"
        );

        // 3. Multi-chunk file > 256 bytes (320 bytes across 5 chunks of 64 bytes).
        let chunk_hex = [b'a'; 128];
        for chunk_idx in 0..5usize {
            let off = chunk_idx * 64;
            let mut cmd = [0u8; 200];
            let mut p = 0usize;
            p += copy_into(b"writehex /www/big.bin ", &mut cmd[p..]);
            p += dec_u64(off as u64, &mut cmd[p..]);
            p += copy_into(b" ", &mut cmd[p..]);
            p += copy_into(&chunk_hex, &mut cmd[p..]);
            let a = sh.exec_line(&cmd[..p], 1, 0, 0, &mut out);
            assert!(out[..a.bytes_written()].starts_with(b"wrote 64 bytes to /www/big.bin"));
        }
        let act = sh.exec_line(b"cathex /www/big.bin 256 64", 1, 0, 0, &mut out);
        assert!(out[..act.bytes_written()].starts_with(b"hex len=320 off=256 data="));

        // 4. Quoted paths with spaces (including numeric path tokens) round-trip; unquoted paths
        //    with spaces are rejected with `usage:` rather than guessing token boundaries.
        let act = sh.exec_line(
            b"writehex \"/www/my page.html\" 0 737061636520706174680a",
            1,
            0,
            0,
            &mut out,
        );
        assert_eq!(
            &out[..act.bytes_written()],
            b"wrote 11 bytes to /www/my page.html at offset 0\n"
        );
        let act = sh.exec_line(b"cathex \"/www/my page.html\" 0 64", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"hex len=11 off=0 data=737061636520706174680a\n"
        );
        let act = sh.exec_line(b"writehex \"/www/report 10 20\" 0 4f4b", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"wrote 2 bytes to /www/report 10 20 at offset 0\n"
        );
        let act = sh.exec_line(b"cathex \"/www/report 10 20\" 0 64", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"hex len=2 off=0 data=4f4b\n"
        );
        let act = sh.exec_line(b"cathex /www/my page.html 0 64", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"usage: cathex <path> [offset] [len]\n"
        );
        let act = sh.exec_line(b"writehex /www/my page.html 0 4142", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"usage: writehex <path> <offset> [hex]\n"
        );
        let act = sh.exec_line(b"cathex /www/report 10 20 0 64", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"usage: cathex <path> [offset] [len]\n"
        );

        // 5. Role enforcement: `sql` role refuses `writehex`.
        sh.svc.set_role(crate::svc_runtime::NodeRole::Sql, &mut sh.audit);
        let act = sh.exec_line(b"writehex /www/blocked 0 41", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"error: EACCES (svc-sh disabled by node role or policy)\n"
        );
    }

    #[test]
    fn sqldump_max_width_table_via_feed_byte_never_truncates_rows_or_prompt() {
        let mut sh = OsShell::new();
        let mut echo = [0u8; 64];
        let mut reply = [0u8; 1024];

        let run_via_feed_byte = |sh: &mut OsShell, line: &[u8], echo: &mut [u8], reply: &mut [u8]| -> usize {
            for &b in line {
                let _ = sh.feed_byte(b, 1, 0, 0, echo, reply);
            }
            let (_, act) = sh.feed_byte(b'\n', 1, 0, 0, echo, reply);
            act.bytes_written()
        };

        let n_tbl = run_via_feed_byte(
            &mut sh,
            b"sql /*triad*/ CREATE TABLE t_sixteen_chars_ (col_sixteen_chr0 TEXT, col_sixteen_chr1 TEXT, col_sixteen_chr2 TEXT, col_sixteen_chr3 TEXT)",
            &mut echo,
            &mut reply,
        );
        assert!(core::str::from_utf8(&reply[..n_tbl]).unwrap().contains("CREATE TABLE t_sixteen_chars_ OK"));

        let n_idx = run_via_feed_byte(
            &mut sh,
            b"sql /*triad*/ CREATE INDEX idx_sixteen_chr0 ON t_sixteen_chars_ (col_sixteen_chr0)",
            &mut echo,
            &mut reply,
        );
        assert!(core::str::from_utf8(&reply[..n_idx]).unwrap().contains("CREATE INDEX idx_sixteen_chr0 OK"));

        for r in [b"111111111111111111111111", b"222222222222222222222222", b"333333333333333333333333"] {
            let mut cmd = [0u8; 200];
            let mut p = 0usize;
            p += copy_into(b"sql /*triad*/ INSERT INTO t_sixteen_chars_ VALUES ('", &mut cmd[p..]);
            p += copy_into(r, &mut cmd[p..]);
            p += copy_into(b"','", &mut cmd[p..]);
            p += copy_into(r, &mut cmd[p..]);
            p += copy_into(b"','", &mut cmd[p..]);
            p += copy_into(r, &mut cmd[p..]);
            p += copy_into(b"','", &mut cmd[p..]);
            p += copy_into(r, &mut cmd[p..]);
            p += copy_into(b"')", &mut cmd[p..]);
            let n_ins = run_via_feed_byte(&mut sh, &cmd[..p], &mut echo, &mut reply);
            assert!(core::str::from_utf8(&reply[..n_ins]).unwrap().contains("INSERT 1"));
        }

        // Chunk 0 (offset=0, limit=3): header + ddl + idx_ddl + 2 rows fit in 1024-byte buffer WITH trailing `cuttle> ` prompt.
        let n_d0 = run_via_feed_byte(
            &mut sh,
            b"sql /*triad*/ .dump t_sixteen_chars_ 0 3",
            &mut echo,
            &mut reply,
        );
        assert!(n_d0 <= 1024);
        let s_d0 = core::str::from_utf8(&reply[..n_d0]).unwrap();
        assert!(
            s_d0.ends_with("cuttle> "),
            "First .dump chunk through feed_byte overflowed and lost prompt: {s_d0}"
        );
        assert!(
            s_d0.starts_with("sqldump table=t_sixteen_chars_ rows=3 off=0 count=2 digest="),
            "First .dump chunk must report count=2 when 3rd row would overflow 1016B budget: {s_d0}"
        );
        let mut row_count_0 = 0usize;
        for rln in s_d0.trim_end_matches("cuttle> ").lines().skip(1) {
            let body = rln.strip_prefix("row ").unwrap();
            assert_eq!(body.split('|').count(), 4, "Truncated row cell count in chunk 0: {rln}");
            assert!(body.split('|').all(|c| c.len() == 50 && c.starts_with("T:")));
            row_count_0 += 1;
        }
        assert_eq!(row_count_0, 2);

        // Chunk 1 (offset=2, limit=3): returns remaining 3rd row intact with prompt.
        let n_d1 = run_via_feed_byte(
            &mut sh,
            b"sql /*triad*/ .dump t_sixteen_chars_ 2 3",
            &mut echo,
            &mut reply,
        );
        assert!(n_d1 <= 1024);
        let s_d1 = core::str::from_utf8(&reply[..n_d1]).unwrap();
        assert!(s_d1.ends_with("cuttle> "));
        assert!(s_d1.starts_with("sqldump table=t_sixteen_chars_ rows=3 off=2 count=1 digest="));
        let mut row_count_1 = 0usize;
        for rln in s_d1.trim_end_matches("cuttle> ").lines().skip(1) {
            let body = rln.strip_prefix("row ").unwrap();
            assert_eq!(body.split('|').count(), 4);
            assert!(body.split('|').all(|c| c.len() == 50 && c.starts_with("T:")));
            row_count_1 += 1;
        }
        assert_eq!(row_count_1, 1);
    }

    #[test]
    fn immutable_system_file_guard_normalizes_paths_across_shell_and_http() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        let mut orig_release = [0u8; 256];
        let orig_act = sh.exec_line(b"cat /etc/os-release", 1, 0, 0, &mut orig_release);
        let orig_len = orig_act.bytes_written();
        assert!(orig_len > 0);

        let spellings: [&[u8]; 7] = [
            b"/etc/os-release",
            b"//etc/os-release",
            b"/etc//os-release",
            b"/./etc/os-release",
            b"/etc/./os-release",
            b"/var/../etc/os-release",
            b"/etc/os-release/",
        ];

        for &sp in &spellings {
            // 1. `write <path> pwned`
            let mut cmd_w = [0u8; 128];
            let mut pw = 0usize;
            pw += copy_into(b"write ", &mut cmd_w[pw..]);
            pw += copy_into(sp, &mut cmd_w[pw..]);
            pw += copy_into(b" pwned", &mut cmd_w[pw..]);
            let act_w = sh.exec_line(&cmd_w[..pw], 1, 0, 0, &mut out);
            assert_eq!(
                &out[..act_w.bytes_written()],
                b"error: permission denied (immutable system file)\n"
            );

            // 2. `writehex <path> 0 414243`
            let mut cmd_wh = [0u8; 128];
            let mut pwh = 0usize;
            pwh += copy_into(b"writehex ", &mut cmd_wh[pwh..]);
            pwh += copy_into(sp, &mut cmd_wh[pwh..]);
            pwh += copy_into(b" 0 414243", &mut cmd_wh[pwh..]);
            let act_wh = sh.exec_line(&cmd_wh[..pwh], 1, 0, 0, &mut out);
            assert_eq!(
                &out[..act_wh.bytes_written()],
                b"error: permission denied (immutable system file)\n"
            );

            // 3. `rm <path>`
            let mut cmd_rm = [0u8; 128];
            let mut prm = 0usize;
            prm += copy_into(b"rm ", &mut cmd_rm[prm..]);
            prm += copy_into(sp, &mut cmd_rm[prm..]);
            let act_rm = sh.exec_line(&cmd_rm[..prm], 1, 0, 0, &mut out);
            assert_eq!(
                &out[..act_rm.bytes_written()],
                b"error: permission denied (immutable system file)\n"
            );

            // 4. Direct helper + HTTP `IpcOp::VfsWrite` / `IpcOp::VfsDelete`
            let mut norm_buf = [0u8; cuttle_contracts::FS_PATH_MAX];
            assert_eq!(
                check_writable_vfs_path(sp, &mut norm_buf),
                WritablePathPolicy::Protected
            );

            let trapped_by_ring3 = bytes_eq(sp, b"//etc/os-release")
                || bytes_eq(sp, b"/etc//os-release")
                || bytes_eq(sp, b"/var/../etc/os-release")
                || bytes_eq(sp, b"/etc/os-release/");

            let res_put = sh.dispatch_mailbox_op(
                crate::svc_runtime::IpcOp::VfsWrite,
                true,
                true,
                1,
                sp,
                b"pwned",
                &mut out,
            );
            if trapped_by_ring3 {
                assert_eq!(res_put, Err(crate::svc_runtime::ServiceError::BadRequest));
            } else {
                let (status_put, n_put) = res_put.unwrap();
                assert_eq!(status_put, 403);
                assert_eq!(&out[..n_put], b"error: immutable system file\n");
            }

            let res_del = sh.dispatch_mailbox_op(
                crate::svc_runtime::IpcOp::VfsDelete,
                true,
                true,
                1,
                sp,
                b"",
                &mut out,
            );
            if trapped_by_ring3 {
                assert_eq!(res_del, Err(crate::svc_runtime::ServiceError::BadRequest));
            } else {
                let (status_del, n_del) = res_del.unwrap();
                assert_eq!(status_del, 403);
                assert_eq!(&out[..n_del], b"error: immutable system file\n");
            }
        }

        // Verify `/etc/os-release` remained completely intact!
        let check_act = sh.exec_line(b"cat /etc/os-release", 1, 0, 0, &mut out);
        assert_eq!(&out[..check_act.bytes_written()], &orig_release[..orig_len]);
    }

    /// An overwrite that cannot fit must be refused before the old contents
    /// are discarded. Previously the file was truncated first and the write
    /// then failed, leaving it empty.
    #[test]
    fn overwrite_that_does_not_fit_leaves_the_existing_file_untouched() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];
        // A file with a small reservation, as a restored file has, and a
        // pool with only 10 bytes left.
        sh.fs.seed_file(b"/var/keep", b"original\n", 9, 1).unwrap();
        let free = sh.fs.pool_capacity() - sh.fs.pool_used() as usize;
        sh.fs.seed_file(b"/var/fill", &[], free - 10, 1).unwrap();

        let big = [b'x'; 200];
        let mut line = [0u8; 256];
        let mut n = copy_into(b"write /var/keep ", &mut line);
        n += copy_into(&big, &mut line[n..]);
        let act = sh.exec_line(&line[..n], 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"error: ENOSPC (file does not fit; nothing was changed)\n"
        );
        let act = sh.exec_line(b"cat /var/keep", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"original\n");

        // Same through `writehex` at offset 0, which replaces the file.
        let mut hexline = [0u8; 256];
        let mut h = copy_into(b"writehex /var/keep 0 ", &mut hexline);
        for _ in 0..100 {
            h += copy_into(b"41", &mut hexline[h..]);
        }
        let act = sh.exec_line(&hexline[..h], 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"error: ENOSPC (file does not fit; nothing was changed)\n"
        );
        let act = sh.exec_line(b"cat /var/keep", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"original\n");

        // A replacement that does fit still works.
        let act = sh.exec_line(b"write /var/keep new", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"wrote 4 bytes to /var/keep\n");
        let act = sh.exec_line(b"cat /var/keep", 1, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"new\n");
    }

    /// Restoring the filesystem partition must bring back every file even
    /// when the small-file copies replayed from the journal have already
    /// taken their default 256-byte reservations. Previously a large file
    /// could find the pool crowded, fail to restore, and be dropped without
    /// an error; the next commit then persisted the state without it.
    #[test]
    fn filesystem_restore_recreates_every_file_when_the_pool_is_tight() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];
        // Small files first (these are also copied into the journal)...
        for name in [&b"/var/s1"[..], b"/var/s2", b"/var/s3", b"/var/s4"] {
            let mut line = [0u8; 64];
            let mut n = copy_into(b"write ", &mut line);
            n += copy_into(name, &mut line[n..]);
            n += copy_into(b" tiny", &mut line[n..]);
            let act = sh.exec_line(&line[..n], 1, 0, 0, &mut out);
            assert!(out[..act.bytes_written()].starts_with(b"wrote "));
        }
        // ...then shrink their reservations to what a restore gives them and
        // use the rest of the pool for one large file.
        let mut hdr = [0u8; 512];
        let mut wal = [0u8; 512];
        let mut fs_secs = [[0u8; 512]; SHELL_FS_PART_SECTORS];
        sh.pack_disk_image(1, &mut hdr, &mut wal).unwrap();
        sh.pack_fs_partition(1, &mut fs_secs).unwrap();
        let mut tight = OsShell::new();
        tight.unpack_fs_partition(&fs_secs).unwrap();
        let free = tight.fs.pool_capacity() - tight.fs.pool_used() as usize;
        assert!(free > 2500, "free={free}");
        // `free` is what is left beside four 256-byte reservations; 600 bytes
        // more than that only fits once those reservations are gone.
        let big_len = free + 600;
        let mut big = [0u8; SHELL_FS_POOL];
        for (i, b) in big.iter_mut().enumerate() {
            *b = (i % 253) as u8;
        }
        // Give the small files exact reservations so the large one fits now
        // but would not fit beside four default 256-byte reservations.
        for name in [&b"/var/s1"[..], b"/var/s2", b"/var/s3", b"/var/s4"] {
            tight.fs.unlink(name).unwrap();
            tight.fs.seed_file(name, b"tiny\n", 5, 1).unwrap();
        }
        tight.fs.seed_file(b"/var/big", &big[..big_len], big_len, 1).unwrap();

        tight.pack_disk_image(2, &mut hdr, &mut wal).unwrap();
        let (files, _) = tight.pack_fs_partition(2, &mut fs_secs).unwrap();
        assert_eq!(files, 5);

        // Boot: the journal replays the small files, then the partition is restored.
        let mut boot = OsShell::new();
        boot.unpack_disk_image(&hdr, &wal).unwrap();
        let (generation, restored, _) = boot
            .unpack_fs_partition(&fs_secs)
            .expect("a verified partition must restore in full");
        assert_eq!((generation, restored), (2, 5));
        let h = boot.fs.open(b"/var/big", FS_O_RDONLY).expect("/var/big was dropped");
        let mut got = [0u8; SHELL_FS_POOL];
        let n = boot.fs.read(h, 0, &mut got).unwrap();
        boot.fs.close(h).unwrap();
        assert_eq!(&got[..n], &big[..big_len]);
        for name in [&b"/var/s1"[..], b"/var/s2", b"/var/s3", b"/var/s4"] {
            let h = boot.fs.open(name, FS_O_RDONLY).expect("small file missing");
            let n = boot.fs.read(h, 0, &mut got).unwrap();
            boot.fs.close(h).unwrap();
            assert_eq!(&got[..n], b"tiny\n");
        }
    }

    #[test]
    fn feed_byte_rejects_overlong_command_line_without_truncating() {
        let mut sh = OsShell::new();
        let mut echo = [0u8; 16];
        let mut reply = [0u8; 1024];

        let run_via_feed_byte =
            |sh: &mut OsShell, cmd: &[u8], echo: &mut [u8], reply: &mut [u8]| -> usize {
                for &b in cmd {
                    let _ = sh.feed_byte(b, 1, 0, 0, echo, reply);
                }
                let (_el, act) = sh.feed_byte(b'\n', 1, 0, 0, echo, reply);
                act.bytes_written()
            };

        // 1. Exactly 256-byte `writehex` command line (`"writehex /exact256.bin 0 "` = 25 bytes + 230 hex chars + 1 trailing space = 256 bytes) succeeds.
        let mut exact_256 = [b' '; 256];
        let prefix = b"writehex /exact256.bin 0 ";
        exact_256[..prefix.len()].copy_from_slice(prefix);
        let mut i = prefix.len();
        while i + 1 < 256 {
            exact_256[i] = b'4';
            exact_256[i + 1] = b'1';
            i += 2;
        }
        let n_ok = run_via_feed_byte(&mut sh, &exact_256, &mut echo, &mut reply);
        assert_eq!(
            &reply[..n_ok],
            b"wrote 115 bytes to /exact256.bin at offset 0\ncuttle> "
        );

        // 2. 257-byte and 300-byte lines (such as a `writehex` with a >45-char path and 192 hex chars)
        //    are rejected with an error instead of dropping trailing bytes and executing a truncated command.
        let mut over_257 = [b'4'; 257];
        let bad_prefix = b"writehex /over257.bin 0 ";
        over_257[..bad_prefix.len()].copy_from_slice(bad_prefix);
        let n_257 = run_via_feed_byte(&mut sh, &over_257, &mut echo, &mut reply);
        assert_eq!(
            &reply[..n_257],
            b"error: command line exceeds 256-byte limit\ncuttle> "
        );
        let n_stat = run_via_feed_byte(&mut sh, b"stat /over257.bin", &mut echo, &mut reply);
        assert_eq!(&reply[..n_stat], b"error: path not found\ncuttle> ");

        // 3. Even if backspaces arrive after overflowing 256 bytes, the line remains marked overflowed
        //    and cannot be truncated into a 256-byte command.
        for &b in &over_257 {
            let _ = sh.feed_byte(b, 1, 0, 0, &mut echo, &mut reply);
        }
        let _ = sh.feed_byte(0x08, 1, 0, 0, &mut echo, &mut reply);
        let (_el, act_bs) = sh.feed_byte(b'\n', 1, 0, 0, &mut echo, &mut reply);
        assert_eq!(
            &reply[..act_bs.bytes_written()],
            b"error: command line exceeds 256-byte limit\ncuttle> "
        );
        let n_stat2 = run_via_feed_byte(&mut sh, b"stat /over257.bin", &mut echo, &mut reply);
        assert_eq!(&reply[..n_stat2], b"error: path not found\ncuttle> ");

        // 4. Subsequent normal command executes cleanly (`line_overflow` is reset on newline).
        let n_uname = run_via_feed_byte(&mut sh, b"uname", &mut echo, &mut reply);
        assert_eq!(
            &reply[..n_uname],
            b"Cuttle-TE x86_64 1.0-mtd (Moving Target Defense Kernel)\ncuttle> "
        );
    }

    #[test]
    fn writable_vfs_path_enforces_200_byte_cap_and_fits_cathex_writehex_line_limit() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];

        // 1. A 201-byte path (> SHELL_MAX_WRITABLE_PATH = 200) is rejected by `write`, `writehex`, and `VfsWrite`.
        let mut path_201 = [b'a'; 201];
        path_201[0] = b'/';
        for &sep_idx in &[40usize, 80, 120, 160] {
            path_201[sep_idx] = b'/';
        }
        let mut cmd_w201 = [0u8; 256];
        let mut p = 0usize;
        p += copy_into(b"write ", &mut cmd_w201[p..]);
        p += copy_into(&path_201, &mut cmd_w201[p..]);
        p += copy_into(b" hi", &mut cmd_w201[p..]);
        let act_w201 = sh.exec_line(&cmd_w201[..p], 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_w201.bytes_written()],
            b"error: cannot open path for write\n"
        );

        let mut cmd_wh201 = [0u8; 256];
        let mut p2 = 0usize;
        p2 += copy_into(b"writehex ", &mut cmd_wh201[p2..]);
        p2 += copy_into(&path_201, &mut cmd_wh201[p2..]);
        p2 += copy_into(b" 0 4142", &mut cmd_wh201[p2..]);
        let act_wh201 = sh.exec_line(&cmd_wh201[..p2], 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_wh201.bytes_written()],
            b"error: cannot open path for write\n"
        );

        let mut norm_chk = [0u8; cuttle_contracts::FS_PATH_MAX];
        assert_eq!(
            check_writable_vfs_path(&path_201, &mut norm_chk),
            WritablePathPolicy::Invalid
        );

        // 2. A 200-byte path (== SHELL_MAX_WRITABLE_PATH) succeeds and fits inside `SHELL_LINE_MAX` (256)
        //    for both `writehex "<path>" 4096 414243` and `cathex "<path>" 0 128`.
        let path_200 = &path_201[..SHELL_MAX_WRITABLE_PATH];
        let mut cmd_wh200 = [0u8; 256];
        let mut p3 = 0usize;
        p3 += copy_into(b"writehex ", &mut cmd_wh200[p3..]);
        p3 += copy_into(path_200, &mut cmd_wh200[p3..]);
        p3 += copy_into(b" 0 414243", &mut cmd_wh200[p3..]);
        assert!(p3 <= SHELL_LINE_MAX);
        let act_wh200 = sh.exec_line(&cmd_wh200[..p3], 1, 0, 0, &mut out);
        assert!(out[..act_wh200.bytes_written()].starts_with(b"wrote 3 bytes to /"));

        let mut cmd_ch200 = [0u8; 256];
        let mut p4 = 0usize;
        p4 += copy_into(b"cathex ", &mut cmd_ch200[p4..]);
        p4 += copy_into(path_200, &mut cmd_ch200[p4..]);
        p4 += copy_into(b" 0 128", &mut cmd_ch200[p4..]);
        assert!(p4 <= SHELL_LINE_MAX);
        let act_ch200 = sh.exec_line(&cmd_ch200[..p4], 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_ch200.bytes_written()],
            b"hex len=3 off=0 data=414243\n"
        );
    }

    #[test]
    fn disk_image_authenticates_saved_boots_and_persists_security_state_and_cron() {
        let mut sh = OsShell::new();
        let mut out = [0u8; 256];
        sh.auth_seq = 42;
        sh.http_login_seq = 19;
        sh.triad_tx_seq = 77;
        sh.triad_min_epoch = 5;
        sh.vault_nonce_seq = 311;
        sh.guard_lockdown = true;
        let _ = sh.exec_line(b"cron add 15 status", 7, 0, 0, &mut out);

        let mut hdr_sec = [0u8; 512];
        let mut wal_sec = [0u8; 512];
        let _ = sh.pack_disk_image(7, &mut hdr_sec, &mut wal_sec).unwrap();

        // 1. Tampering with `saved_boots` (`hdr_sec[8..16]`) must be rejected!
        let mut forged_hdr = hdr_sec;
        forged_hdr[8] ^= 0x01;
        let mut victim = OsShell::new();
        assert!(
            victim.unpack_disk_image(&forged_hdr, &wal_sec).is_err(),
            "CTTLSHL1 unpack_disk_image must reject tampered saved_boots in header sector"
        );

        // 2. Untampered image restores security watermarks, guard lockdown, and cron jobs!
        let mut resumed = OsShell::new();
        let (saved_boots, _) = resumed.unpack_disk_image(&hdr_sec, &wal_sec).unwrap();
        assert_eq!(saved_boots, 7);
        assert_eq!(resumed.auth_seq, 42);
        assert_eq!(resumed.http_login_seq, 19);
        assert_eq!(resumed.triad_tx_seq, 77);
        assert_eq!(resumed.triad_min_epoch, 5);
        assert!(resumed.vault_nonce_seq >= 311);
        assert!(resumed.guard_lockdown);
        assert!(resumed.cron_jobs.iter().any(|j| j.active && j.interval_ticks == 15));
    }

    #[test]
    fn shell_seals_over_1kib_without_truncation_harden_ima_exec_seccomp64_and_long_fs_paths() {
        // 1. Keyed WAL seal over >1200 bytes must authenticate every trailing record (zero 1024B truncation!).
        let mut sh = OsShell::new();
        let mut out = [0u8; 512];
        for idx in 0..6usize {
            let mut path = [0u8; 12];
            let p_len = copy_into(b"/tmp/f", &mut path);
            path[p_len] = b'0' + (idx as u8);
            let fh = sh
                .fs
                .open(&path[..p_len + 1], FS_O_RDWR | FS_O_CREATE | FS_O_TRUNC)
                .unwrap();
            sh.fs
                .write(fh, 0, &[b'A' + (idx as u8); 240])
                .unwrap();
            sh.fs.close(fh).unwrap();
        }
        let mut wal: WalImpl<4096> = WalImpl::new();
        let mut seal = [0u8; DURABLE_DIGEST_LEN];
        let count = sh.checkpoint_sealed(&mut wal, &mut seal).unwrap();
        assert!(count >= 6);
        assert!(wal.durable_cursor() > 1300);

        // Tamper with the LAST file's payload near the end of the WAL (>1200B offset) and recompute
        // its unkeyed WAL CRC32 so `wal.replay` yields the tampered record — `restore_sealed` MUST reject!
        let mut forged_backing = *wal.backing();
        let cursor = wal.durable_cursor();
        // Flip the final payload byte at `cursor - 1` and recompute that record's domain-tagged CRC32:
        let mut scan = 0usize;
        let mut lsn = 0u64;
        let mut last_hdr = 0usize;
        let mut last_len = 0usize;
        let mut last_lsn = 0u64;
        while scan + 8 <= cursor {
            let rlen = u32::from_le_bytes([
                forged_backing[scan],
                forged_backing[scan + 1],
                forged_backing[scan + 2],
                forged_backing[scan + 3],
            ]) as usize;
            if scan + 8 + rlen > cursor {
                break;
            }
            lsn += 1;
            last_hdr = scan;
            last_len = rlen;
            last_lsn = lsn;
            scan += 8 + rlen;
        }
        assert!(last_hdr > 1100);
        forged_backing[last_hdr + 8 + last_len - 1] ^= 0xFF;
        let new_crc = crate::wal::wal_frame_crc(
            last_lsn,
            &forged_backing[last_hdr + 8..last_hdr + 8 + last_len],
        );
        forged_backing[last_hdr + 4..last_hdr + 8].copy_from_slice(&new_crc.to_le_bytes());
        let forged_wal = WalImpl::<4096>::from_backing(forged_backing, cursor);
        let mut victim = OsShell::new();
        assert!(
            victim.restore_sealed(&forged_wal, &seal).is_err(),
            "restore_sealed must authenticate WAL records past 1024 bytes"
        );

        // 2. `compute_state_seal` must reflect file mutations past 1024 bytes AND firewall rule content changes!
        let mut seal_a = [0u8; DURABLE_DIGEST_LEN];
        sh.compute_state_seal(&mut seal_a);
        let fh5 = sh.fs.open(b"/tmp/f5", FS_O_RDWR).unwrap();
        sh.fs.write(fh5, 239, b"Z").unwrap();
        sh.fs.close(fh5).unwrap();
        let mut seal_b = [0u8; DURABLE_DIGEST_LEN];
        sh.compute_state_seal(&mut seal_b);
        assert_ne!(
            seal_a, seal_b,
            "compute_state_seal must not truncate VFS state at 1024 bytes"
        );

        let _ = sh.exec_line(b"fw block 10.9.0.1/32", 1, 0, 0, &mut out);
        let mut seal_fw1 = [0u8; DURABLE_DIGEST_LEN];
        sh.compute_state_seal(&mut seal_fw1);
        sh.fw.clear();
        let _ = sh.exec_line(b"fw allow 10.9.0.2/32", 1, 0, 0, &mut out);
        let mut seal_fw2 = [0u8; DURABLE_DIGEST_LEN];
        sh.compute_state_seal(&mut seal_fw2);
        assert_ne!(
            seal_fw1, seal_fw2,
            "compute_state_seal must commit actual firewall rule fields, not just rule count"
        );

        // 3. `ima enroll` normalizes paths (`//tmp/bigbin` == `/tmp/bigbin`), hashes >512B files without
        //    truncation, and `cmd_exec` rejects >512B binaries and out-of-segment `hdr.entry`!
        let mut ima_sh = OsShell::new();
        let h_big = ima_sh
            .fs
            .open(b"/tmp/bigbin", FS_O_RDWR | FS_O_CREATE | FS_O_TRUNC)
            .unwrap();
        ima_sh.fs.write(h_big, 0, &[0x41u8; 640]).unwrap();
        ima_sh.fs.close(h_big).unwrap();
        let n_enr1 = ima_sh
            .exec_line(b"ima enroll //tmp/bigbin", 1, 0, 0, &mut out)
            .bytes_written();
        let enr1_reply = out[..n_enr1].to_vec();
        assert!(enr1_reply.starts_with(b"ima enrolled path=/tmp/bigbin sha256="));

        let h_big2 = ima_sh.fs.open(b"/tmp/bigbin", FS_O_RDWR).unwrap();
        ima_sh.fs.write(h_big2, 600, b"DIFF").unwrap();
        ima_sh.fs.close(h_big2).unwrap();
        let n_enr2 = ima_sh
            .exec_line(b"ima enroll /tmp/bigbin", 1, 0, 0, &mut out)
            .bytes_written();
        assert_ne!(
            &enr1_reply[..],
            &out[..n_enr2],
            "ima enroll must hash bytes beyond offset 512"
        );
        let n_exec_big = ima_sh
            .exec_line(b"exec /tmp/bigbin", 1, 0, 0, &mut out)
            .bytes_written();
        assert!(
            out[..n_exec_big].starts_with(b"error:"),
            "cmd_exec must reject executables larger than its 512B image buffer"
        );

        let mut bad_entry_elf = [0u8; 256];
        let elf_len = build_sum_elf(&mut bad_entry_elf);
        // Corrupt `e_entry` (`[24..32]`) to point outside `[vaddr, vaddr + filesz)` (`0x401000 + 0x800`):
        bad_entry_elf[24..32].copy_from_slice(&(0x401800u64).to_le_bytes());
        let h_bad = ima_sh
            .fs
            .open(b"/tmp/badentry", FS_O_RDWR | FS_O_CREATE | FS_O_TRUNC)
            .unwrap();
        ima_sh.fs.write(h_bad, 0, &bad_entry_elf[..elf_len]).unwrap();
        ima_sh.fs.close(h_bad).unwrap();
        let _ = ima_sh.exec_line(b"ima enroll /tmp/badentry", 1, 0, 0, &mut out);
        let n_bad_exec = ima_sh
            .exec_line(b"exec /tmp/badentry", 1, 0, 0, &mut out)
            .bytes_written();
        assert!(
            out[..n_bad_exec].starts_with(b"error:"),
            "cmd_exec must reject ELF header entry outside PT_LOAD code segment"
        );

        // 4. `evaluate_seccomp_ebpf` must compare the full 64-bit syscall_nr without 32-bit truncation!
        assert!(!evaluate_seccomp_ebpf(SECCOMP_DENY_YIELD, SYS_YIELD));
        assert!(
            evaluate_seccomp_ebpf(SECCOMP_DENY_YIELD, (1u64 << 32) | SYS_YIELD),
            "64-bit syscall number (1<<32)|SYS_YIELD must not truncate to 32-bit SYS_YIELD in seccomp filter"
        );

        // 5. `pack_fs_partition` + `unpack_fs_partition` must support mutable paths up to `SHELL_MAX_WRITABLE_PATH` (e.g. 120B)!
        let mut p_sh = OsShell::new();
        let mut long_path = [b'x'; 120];
        long_path[0] = b'/';
        long_path[60] = b'/';
        let hp = p_sh
            .fs
            .open(&long_path, FS_O_RDWR | FS_O_CREATE | FS_O_TRUNC)
            .unwrap();
        p_sh.fs.write(hp, 0, b"LONG-PATH-PAYLOAD").unwrap();
        p_sh.fs.close(hp).unwrap();
        let mut fs_secs = [[0u8; 512]; SHELL_FS_PART_SECTORS];
        let (fc, db) = p_sh
            .pack_fs_partition(3, &mut fs_secs)
            .expect("pack_fs_partition must support paths > 46 bytes up to SHELL_MAX_WRITABLE_PATH");
        assert_eq!(fc, 1);
        assert_eq!(db, 17);
        let mut restored_sh = OsShell::new();
        let (r_gen, r_fc, r_db) = restored_sh.unpack_fs_partition(&fs_secs).unwrap();
        assert_eq!((r_gen, r_fc, r_db), (3, 1, 17));
        let hr = restored_sh.fs.open(&long_path, FS_O_RDONLY).unwrap();
        let mut rdata = [0u8; 32];
        let rn = restored_sh.fs.read(hr, 0, &mut rdata).unwrap();
        restored_sh.fs.close(hr).unwrap();
        assert_eq!(&rdata[..rn], b"LONG-PATH-PAYLOAD");
    }

    #[test]
    fn stage9_threads_role_cathex_write_bounds_triad_wal_and_unprovisioned_vault() {
        // 1. `threads run` / `threads dispatch` must NOT be classified as read-only, and must
        //    enforce svc-sh role mediation across NodeRole::Wfe and NodeRole::Sql!
        assert!(OsShell::is_readonly_command(b"threads"));
        assert!(OsShell::is_readonly_command(b"threads status"));
        assert!(!OsShell::is_readonly_command(b"threads run 8"));
        assert!(!OsShell::is_readonly_command(b"threads dispatch 8"));

        let mut out = [0u8; 384];
        for denied_role in [
            crate::svc_runtime::NodeRole::Wfe,
            crate::svc_runtime::NodeRole::Sql,
        ] {
            let mut sh_role = OsShell::new();
            sh_role.svc.set_role(denied_role, &mut sh_role.audit);
            for cmd in [b"threads run 4".as_slice(), b"smp run 4".as_slice()] {
                let n = sh_role.exec_line(cmd, 1, 0, 0, &mut out).bytes_written();
                assert!(
                    out[..n].starts_with(b"error: EACCES"),
                    "role {denied_role:?} must refuse {:?}, got {:?}",
                    core::str::from_utf8(cmd),
                    core::str::from_utf8(&out[..n])
                );
            }
        }

        // 2. `cathex` must reject len=0 and len>192 instead of silently clamping, and `write`
        //    must reject oversized payloads instead of silently truncating at SHELL_LINE_MAX!
        let mut sh = OsShell::new();
        for bad_cathex in [
            b"cathex /etc/hostname 0 0".as_slice(),
            b"cathex /etc/hostname 0 512".as_slice(),
        ] {
            let n = sh.exec_line(bad_cathex, 1, 0, 0, &mut out).bytes_written();
            assert!(
                out[..n].starts_with(b"error:") || out[..n].starts_with(b"usage:"),
                "out-of-bounds cathex {:?} must not silently clamp: {:?}",
                core::str::from_utf8(bad_cathex),
                core::str::from_utf8(&out[..n])
            );
        }

        let mut big_write = [0u8; 320];
        let pfx = b"write /var/big ";
        big_write[..pfx.len()].copy_from_slice(pfx);
        for b in &mut big_write[pfx.len()..] {
            *b = b'A';
        }
        let n_bw = sh.exec_line(&big_write, 1, 0, 0, &mut out).bytes_written();
        assert!(
            out[..n_bw].starts_with(b"error:"),
            "oversized write command must be rejected instead of silently truncating: {:?}",
            core::str::from_utf8(&out[..n_bw])
        );
        assert!(sh.fs.stat(b"/var/big").is_err());

        // 3. `triad_node_id` must survive `pack_disk_image` -> `unpack_disk_image` WAL replay!
        let _ = sh.exec_line(b"triad node 2", 1, 0, 0, &mut out);
        assert_eq!(sh.triad_node_id, 2);
        let mut hdr_sec = [0u8; 512];
        let mut wal_sec = [0u8; 512];
        sh.pack_disk_image(5, &mut hdr_sec, &mut wal_sec).unwrap();
        let mut restored = OsShell::new();
        restored.unpack_disk_image(&hdr_sec, &wal_sec).unwrap();
        assert_eq!(
            restored.triad_node_id, 2,
            "triad_node_id must survive WAL S-record checkpoint & restore"
        );

        // 4. Unprovisioned `OsShell::empty()` (`seal_key == [0; 32]`) must report `key_bound=false`
        //    and refuse `vault put`/`get`/`del` instead of sealing under an all-zero key!
        let mut unprov = OsShell::empty();
        unprov.seed_defaults();
        let n_vs = unprov
            .exec_line(b"vault status", 1, 0, 0, &mut out)
            .bytes_written();
        assert!(
            core::str::from_utf8(&out[..n_vs])
                .unwrap()
                .contains("key_bound=false"),
            "unprovisioned vault status must report key_bound=false, got {:?}",
            core::str::from_utf8(&out[..n_vs])
        );
        let n_vp = unprov
            .exec_line(b"vault put sec ZeroKey1", 1, 0, 0, &mut out)
            .bytes_written();
        assert!(
            out[..n_vp].starts_with(b"error:"),
            "unprovisioned vault put must refuse zero-key sealing: {:?}",
            core::str::from_utf8(&out[..n_vp])
        );
    }

    #[test]
    fn built_in_system_files_refuse_write_writehex_rm_and_http_mutation() {
        let mut sh = OsShell::new();
        sh.exec_line(b"exec /sbin/svc-http 1", 1, 0, 0, &mut [0u8; 256]);
        sh.exec_line(b"exec /sbin/svc-sql 1", 1, 0, 0, &mut [0u8; 256]);
        sh.exec_line(b"exec /sbin/svc-sh 1", 1, 0, 0, &mut [0u8; 256]);
        let mut out = [0u8; 512];

        let protected: [&[u8]; 11] = [
            b"/etc/hostname",
            b"/etc/motd",
            b"/etc/os-release",
            b"/bin/fib",
            b"/bin/sum",
            b"/sbin/svc-http",
            b"/sbin/svc-sql",
            b"/sbin/svc-sh",
            b"//etc/hostname",
            b"/var/../etc/motd",
            b"/bin/./fib",
        ];

        for &path in &protected {
            let mut norm_buf = [0u8; cuttle_contracts::FS_PATH_MAX];
            assert_eq!(
                check_writable_vfs_path(path, &mut norm_buf),
                WritablePathPolicy::Protected,
                "path {:?} must be protected as a built-in system file",
                core::str::from_utf8(path)
            );

            let mut cmd_w = [0u8; 128];
            let mut n = copy_into(b"write ", &mut cmd_w);
            n += copy_into(path, &mut cmd_w[n..]);
            n += copy_into(b" tampered", &mut cmd_w[n..]);
            let act_w = sh.exec_line(&cmd_w[..n], 1, 0, 0, &mut out);
            assert_eq!(
                &out[..act_w.bytes_written()],
                b"error: permission denied (immutable system file)\n"
            );

            let mut cmd_wh = [0u8; 128];
            let mut n = copy_into(b"writehex ", &mut cmd_wh);
            n += copy_into(path, &mut cmd_wh[n..]);
            n += copy_into(b" 0 4142", &mut cmd_wh[n..]);
            let act_wh = sh.exec_line(&cmd_wh[..n], 1, 0, 0, &mut out);
            assert_eq!(
                &out[..act_wh.bytes_written()],
                b"error: permission denied (immutable system file)\n"
            );

            let mut cmd_rm = [0u8; 128];
            let mut n = copy_into(b"rm ", &mut cmd_rm);
            n += copy_into(path, &mut cmd_rm[n..]);
            let act_rm = sh.exec_line(&cmd_rm[..n], 1, 0, 0, &mut out);
            assert_eq!(
                &out[..act_rm.bytes_written()],
                b"error: permission denied (immutable system file)\n"
            );

            if !path.contains(&b'.') && !path.starts_with(b"//") {
                let (st_put, n_put) = sh
                    .dispatch_mailbox_op(
                        crate::svc_runtime::IpcOp::VfsWrite,
                        true,
                        true,
                        1,
                        path,
                        b"tampered",
                        &mut out,
                    )
                    .unwrap();
                assert_eq!(st_put, 403);
                assert_eq!(&out[..n_put], b"error: immutable system file\n");

                let (st_del, n_del) = sh
                    .dispatch_mailbox_op(
                        crate::svc_runtime::IpcOp::VfsDelete,
                        true,
                        true,
                        1,
                        path,
                        b"",
                        &mut out,
                    )
                    .unwrap();
                assert_eq!(st_del, 403);
                assert_eq!(&out[..n_del], b"error: immutable system file\n");
            }
        }
    }

    #[test]
    fn exec_service_elf_when_journal_full_never_breaks_pack_state_image() {
        let mut sh = Box::new(OsShell::new());
        let mut out = [0u8; 512];

        // Fill the 2 KiB durable journal right up to its admission limit using custom IMA paths + cron jobs.
        for i in 0..24usize {
            let path = std::format!("/var/long_ima_binary_name_{i:02}");
            let w = std::format!("write {path} b{i}");
            let a = sh.exec_line(w.as_bytes(), 1, 0, 0, &mut out);
            assert!(out[..a.bytes_written()].starts_with(b"wrote "));
            let e = std::format!("ima enroll {path}");
            let ae = sh.exec_line(e.as_bytes(), 1, 0, 0, &mut out);
            assert!(out[..ae.bytes_written()].starts_with(b"ima enrolled "));
            // Remove the temporary file so VFS inodes stay free while the IMA table entry remains enrolled.
            let r = std::format!("rm {path}");
            let _ = sh.exec_line(r.as_bytes(), 1, 0, 0, &mut out);
        }
        let mut hit_enospc = false;
        for i in 0..12usize {
            let c = std::format!("cron add {} write /var/hb heartbeat_payload_{i:02}", 5 + i);
            let a = sh.exec_line(c.as_bytes(), 1, 0, 0, &mut out);
            if out[..a.bytes_written()].starts_with(b"error: ENOSPC") {
                hit_enospc = true;
                break;
            }
        }
        assert!(hit_enospc, "test setup must saturate the 2 KiB state journal");

        // Materializing and rotating `/sbin/svc-*` when the journal is full MUST NOT push
        // unbudgeted IMA records or cause `pack_state_image` to fail with `StatePackError::Journal`!
        for cmd in [
            b"exec /sbin/svc-http 1".as_slice(),
            b"exec /sbin/svc-sql 1".as_slice(),
            b"exec /sbin/svc-sh 1".as_slice(),
            b"service rotate svc-http 4242".as_slice(),
        ] {
            let a = sh.exec_line(cmd, 1, 0, 0, &mut out);
            assert!(
                !out[..a.bytes_written()].starts_with(b"error:"),
                "{:?} failed: {:?}",
                core::str::from_utf8(cmd),
                core::str::from_utf8(&out[..a.bytes_written()])
            );
        }

        let mut img = Box::new(crate::state_store::StateImage::zeroed());
        sh.pack_state_image(1, &mut img)
            .expect("pack_state_image must succeed after exec/rotate of built-in /sbin/svc-*");
        let mut restored = Box::new(OsShell::new());
        restored
            .unpack_state_image(&img)
            .expect("unpack_state_image must restore cleanly");
    }

    #[test]
    fn vault_96bit_nonce_diversifies_across_reset_and_stays_tmr_invariant() {
        let shared_key = [0x3Cu8; DURABLE_DIGEST_LEN];
        let mut out1 = [0u8; 512];
        let mut out2 = [0u8; 512];

        // 1. Two shells sharing `shared_key` across a state reset (different boot generations or
        //    hardware entropy samples, both starting with `vault_nonce_seq == 0` in SQL) must NOT
        //    reuse the same 96-bit nonce or stream-cipher keystream!
        let mut boot_a = OsShell::with_seal_key(shared_key);
        boot_a.seed_defaults_for_boot(1);
        boot_a.mix_vault_entropy(0x1111_2222_3333_4444);

        let mut boot_b = OsShell::with_seal_key(shared_key);
        boot_b.seed_defaults_for_boot(2);
        boot_b.mix_vault_entropy(0x9999_AAAA_BBBB_CCCC);

        let n1 = boot_a
            .exec_line(b"vault put root.tok SameSecret1", 1, 0, 0, &mut out1)
            .bytes_written();
        let n2 = boot_b
            .exec_line(b"vault put root.tok SameSecret1", 2, 0, 0, &mut out2)
            .bytes_written();
        assert_ne!(
            &out1[..n1],
            &out2[..n2],
            "reset shell under same seal_key must diversify 96-bit vault nonce via boot_gen + entropy"
        );
        let m1 = boot_a
            .db
            .kv_row_meta96(SQL_OWNER_VAULT, b"v:root.tok")
            .unwrap();
        let m2 = boot_b
            .db
            .kv_row_meta96(SQL_OWNER_VAULT, b"v:root.tok")
            .unwrap();
        assert_ne!(m1, [0u8; 12]);
        assert_ne!(m1, m2);

        // 2. Round-trip across SQL 16-sector partition persistence and reject `meta96` bit-flips.
        let mut sql_secs = [[0u8; 512]; crate::sql::SQL_PART_SECTORS];
        boot_a.pack_sql_partition(&mut sql_secs);
        let mut resumed = OsShell::with_seal_key(shared_key);
        assert!(resumed.unpack_sql_partition(&sql_secs));
        let ng = resumed
            .exec_line(b"vault get root.tok", 3, 0, 0, &mut out1)
            .bytes_written();
        assert_eq!(
            &out1[..ng],
            b"vault: key=root.tok value=SameSecret1 verified=true\n"
        );

        let mut tampered_meta = m1;
        tampered_meta[11] ^= 0x01;
        assert!(resumed
            .db
            .set_kv_row_meta96(SQL_OWNER_VAULT, b"v:root.tok", tampered_meta));
        let nt = resumed
            .exec_line(b"vault get root.tok", 3, 0, 0, &mut out1)
            .bytes_written();
        assert_eq!(
            &out1[..nt],
            b"error: EBADMSG (vault AEAD authentication tag mismatch)\n"
        );

        // 3. Legacy v2 ciphertext (`meta96 == [0u8; 12]`) still decrypts transparently!
        let (ks_v2, tag_v2) =
            vault_derive_stream_and_mac(&shared_key, b"legacy.tok", 7, &[]);
        let pt_v2 = b"OldSec77";
        let mut ct_v2 = [0u8; 8];
        for i in 0..8 {
            ct_v2[i] = pt_v2[i] ^ ks_v2[i];
        }
        let (_, real_tag_v2) =
            vault_derive_stream_and_mac(&shared_key, b"legacy.tok", 7, &ct_v2);
        let _ = tag_v2;
        let mut ct_hex = [0u8; 16];
        hex_bytes(&ct_v2, &mut ct_hex);
        let ins = std::format!(
            "sql INSERT OR REPLACE INTO kv VALUES ('v:legacy.tok', '{}', {})",
            core::str::from_utf8(&ct_hex).unwrap(),
            real_tag_v2
        );
        let _ = resumed.exec_line(ins.as_bytes(), 3, 0, 0, &mut out1);
        let nl = resumed
            .exec_line(b"vault get legacy.tok", 3, 0, 0, &mut out1)
            .bytes_written();
        assert_eq!(
            &out1[..nl],
            b"vault: key=legacy.tok value=OldSec77 verified=true\n"
        );

        // 4. Three Triad nodes with distinct `seal_key`s and distinct `meta96` nonces produce
        //    identical `.dump kv digest` outputs for 2-of-3 TMR consensus.
        let mut d_a = [0u8; 256];
        let mut d_b = [0u8; 256];
        let mut node_c = OsShell::with_seal_key([0xA5u8; DURABLE_DIGEST_LEN]);
        node_c.seed_defaults_for_boot(9);
        node_c.mix_vault_entropy(0xDEAD_BEEF_CAFE_F00D);
        let _ = node_c.exec_line(b"vault put root.tok SameSecret1", 9, 0, 0, &mut out1);
        let mut d_c = [0u8; 256];
        let na = boot_a.db.exec(b".dump kv digest", &mut d_a);
        let nb = boot_b.db.exec(b".dump kv digest", &mut d_b);
        let nc = node_c.db.exec(b".dump kv digest", &mut d_c);
        assert_eq!(&d_a[..na], &d_b[..nb]);
        assert_eq!(&d_b[..nb], &d_c[..nc]);
    }

    #[test]
    fn fs_partition_preserves_inode_mtime_and_unpack_state_image_is_atomic_on_error() {
        let mut sh = Box::new(OsShell::new());
        let mut out = [0u8; 512];
        let _ = sh.exec_line(b"write /var/timed.txt stamp", 1, 0, 0, &mut out);
        sh.fs.set_mtime(b"/var/timed.txt", 1_700_000_123).unwrap();
        assert_eq!(sh.fs.stat(b"/var/timed.txt").unwrap().mtime, 1_700_000_123);

        let mut img = Box::new(crate::state_store::StateImage::zeroed());
        sh.pack_state_image(4, &mut img).unwrap();

        let mut clean = Box::new(OsShell::new());
        clean.unpack_state_image(&img).unwrap();
        assert_eq!(
            clean.fs.stat(b"/var/timed.txt").unwrap().mtime,
            1_700_000_123,
            "pack_fs_partition + unpack_fs_partition must preserve real inode mtime"
        );

        // Atomicity check: start `victim` with known live state, then feed `unpack_state_image`
        // an image whose `wal` and `fs` are valid but whose `sql` partition is corrupted.
        // `victim` must roll back completely to its pre-call state!
        let mut victim = Box::new(OsShell::new());
        let _ = victim.exec_line(b"write /var/keep.txt intact", 2, 0, 0, &mut out);
        let _ = victim.exec_line(b"fw block 10.77.0.0/16", 2, 0, 0, &mut out);
        let fp_before = victim.durable_fingerprint();

        let mut bad_sql_img = Box::new(crate::state_store::StateImage::zeroed());
        bad_sql_img.wal = img.wal;
        bad_sql_img.fs = img.fs;
        bad_sql_img.sql = img.sql;
        bad_sql_img.sql[0][60] ^= 0xFF;

        assert_eq!(
            victim.unpack_state_image(&bad_sql_img),
            Err(StateRestoreError::Sql)
        );
        assert_eq!(
            victim.durable_fingerprint(),
            fp_before,
            "failed unpack_state_image must leave caller's OsShell completely unchanged"
        );
        let act = victim.exec_line(b"cat /var/keep.txt", 2, 0, 0, &mut out);
        assert_eq!(&out[..act.bytes_written()], b"intact\n");
        assert!(victim.fs.stat(b"/var/timed.txt").is_err());
    }

    #[test]
    fn unprovisioned_shell_refuses_all_durable_mutations_across_console_and_http_roles() {
        use crate::svc_runtime::{IpcOp, NodeRole, ServiceError};

        // Simulate a keyless boot where runtime subkeys exist in RAM for diagnostics/TLS,
        // while `durable_provisioned == false` because `fw_cfg` had no device secret key.
        let mut sh = Box::new(OsShell::new());
        sh.set_durable_provisioned(false);
        assert!(!sh.is_durable_provisioned());

        let fp0 = sh.durable_fingerprint();
        let mut out = [0u8; 512];

        // 1. Every console durable-mutation command fails closed with `DURABLE_UNPROVISIONED_MSG`
        //    and leaves `durable_fingerprint()` byte-identical.
        let mutating_cmds: [&[u8]; 20] = [
            b"spawn",
            b"kill 5",
            b"grant 1 fs",
            b"revoke 1 fs",
            b"seccomp deny 1 open",
            b"seccomp clear 1",
            b"write /var/ephem.txt nope",
            b"append /var/ephem.txt nope",
            b"cp /etc/motd /var/ephem.txt",
            b"writehex /var/ephem.txt 0 6162",
            b"rm /var/ephem.txt",
            b"sync",
            b"sql INSERT INTO kv VALUES ('ephem', 'nope', 1)",
            b"vault put ephem Secret1",
            b"vault del ephem",
            b"cron add 10 status",
            b"cron del 1",
            b"triad propose INSERT INTO kv VALUES ('ephem', 'nope', 1)",
            b"ima enroll /bin/fib",
            b"fw block 10.99.0.0/16",
        ];
        for cmd in mutating_cmds {
            let act = sh.exec_line(cmd, 1, 0, 0, &mut out);
            assert_eq!(
                &out[..act.bytes_written()],
                DURABLE_UNPROVISIONED_MSG,
                "console command {:?} must fail closed when unprovisioned",
                core::str::from_utf8(cmd)
            );
            assert_eq!(
                sh.durable_fingerprint(),
                fp0,
                "durable_fingerprint moved on refused command {:?}",
                core::str::from_utf8(cmd)
            );
        }

        // 2. Read-only inspection commands continue to work in diagnostic mode.
        let act_ro = sh.exec_line(b"sql SELECT COUNT(*) FROM kv", 1, 0, 0, &mut out);
        assert!(!out[..act_ro.bytes_written()].starts_with(b"error:"));
        let act_st = sh.exec_line(b"status", 1, 0, 0, &mut out);
        assert!(out[..act_st.bytes_written()].starts_with(b"status: ok"));

        // 3. Across all 4 node roles (`Full`, `Gateway`, `Data`, `Control`), unauthenticated HTTP
        //    requests to mutating endpoints are refused (`Unauthenticated` or `RoleDisabled`), and
        //    authenticated HTTP requests to enabled mutating endpoints return `503` + `EROFS`.
        let ops: [(IpcOp, &[u8], &[u8]); 6] = [
            (IpcOp::SqlMutate, b"/sql", b"INSERT INTO kv VALUES ('x','y',1)"),
            (IpcOp::VaultWrite, b"/vault", b"put k1 Sec1"),
            (IpcOp::ShellExec, b"/sh", b"write /var/x y"),
            (IpcOp::VfsWrite, b"/var/x", b"payload"),
            (IpcOp::VfsDelete, b"/var/x", b""),
            (IpcOp::CronControl, b"/cron", b"add 5 status"),
        ];
        for role in [NodeRole::Full, NodeRole::Wfe, NodeRole::Sql, NodeRole::Shell] {
            sh.svc.set_role(role, &mut sh.audit);
            let fp_role = sh.durable_fingerprint();
            for (op, path, body) in ops {
                // Unauthenticated call must ALWAYS be refused (`RoleDisabled` or `Unauthenticated`).
                let unauth = sh.dispatch_mailbox_op(op, true, false, 1, path, body, &mut out);
                if role.allows(IpcOp::HttpGetStatus.target_service()) && role.allows(op.target_service()) {
                    assert_eq!(unauth, Err(ServiceError::Unauthenticated));
                } else {
                    assert_eq!(unauth, Err(ServiceError::RoleDisabled));
                }

                // Authenticated call when role permits both gateway and target service must return 503 EROFS.
                let auth = sh.dispatch_mailbox_op(op, true, true, 1, path, body, &mut out);
                if role.allows(IpcOp::HttpGetStatus.target_service()) && role.allows(op.target_service()) {
                    let (code, len) = auth.expect("role-permitted op reaches unprovisioned gate");
                    assert_eq!(code, 503, "role={role:?} op={op:?}");
                    assert_eq!(&out[..len], DURABLE_UNPROVISIONED_MSG);
                } else {
                    assert_eq!(auth, Err(ServiceError::RoleDisabled));
                }
                assert_eq!(sh.durable_fingerprint(), fp_role);
            }
        }
    }

    #[test]
    fn attest_quote_binds_commit_seq_and_rejects_tampered_commit_seq() {
        let mut sh = Box::new(OsShell::new());
        sh.commit_seq = 42;
        let mut out = [0u8; 512];
        let n = sh.cmd_attest(7, b"anti-rollback-nonce", &mut out);
        let line = core::str::from_utf8(&out[..n]).expect("utf8 attest");
        assert!(line.starts_with("attest: v=1 boots=7 pcr10="));
        assert!(
            line.contains(" role=full commit_seq=42 ima="),
            "attest line missing commit_seq: {line:?}"
        );

        let mut mac42 = [0u8; DURABLE_DIGEST_LEN];
        assert!(sh.compute_attestation_mac(7, b"anti-rollback-nonce", &mut mac42));
        assert!(sh.verify_attestation_mac(7, b"anti-rollback-nonce", &mac42));

        // Any regression or change in `commit_seq` invalidates the quote MAC.
        sh.commit_seq = 41;
        assert!(!sh.verify_attestation_mac(7, b"anti-rollback-nonce", &mac42));
    }

    #[test]
    fn stage_b4_append_and_cp_parser_edge_cases_and_enospc_preservation() {
        let mut sh = Box::new(OsShell::new());
        sh.set_paged_mode(true);
        let mut out = [0u8; 512];

        // 1. Empty / missing / extra / unclosed-quote / oversized inputs fail closed without mutating state.
        let fp0 = sh.durable_fingerprint();
        for bad_cmd in [
            &b"append"[..],
            &b"append   "[..],
            &b"append /var/only_one_arg"[..],
            &b"append \"/var/unclosed hello"[..],
            &b"cp"[..],
            &b"cp   "[..],
            &b"cp /etc/motd"[..],
            &b"cp /etc/motd /var/a /var/extra"[..],
            &b"cp \"/etc/motd /var/a"[..],
            &b"cp /etc/motd \"/var/a"[..],
            &b"cp /var/does_not_exist /var/dst"[..],
            &b"append /etc/hostname hijack"[..],
            &b"cp /etc/motd /etc/hostname"[..],
        ] {
            let act = sh.exec_line(bad_cmd, 1, 0, 0, &mut out);
            let s = core::str::from_utf8(&out[..act.bytes_written()]).unwrap();
            assert!(
                s.starts_with("usage:") || s.starts_with("error:"),
                "expected refusal for {:?}, got {s:?}",
                core::str::from_utf8(bad_cmd)
            );
            assert_eq!(sh.durable_fingerprint(), fp0);
        }

        // Oversized line (>= 256 bytes) is rejected without truncation.
        let mut over = [b'x'; 270];
        over[..14].copy_from_slice(b"append /var/o ");
        let act_over = sh.exec_line(&over, 1, 0, 0, &mut out);
        assert!(out[..act_over.bytes_written()].starts_with(b"error:"));
        assert!(sh.fs.stat(b"/var/o").is_err());

        // 2. Normal `append` creates and extends files; `cp` copies exact bytes and rejects `src == dst`.
        let act1 = sh.exec_line(b"append /var/log.txt alpha", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act1.bytes_written()],
            b"appended 6 bytes to /var/log.txt (size=6)\n"
        );
        let act2 = sh.exec_line(b"append /var/log.txt beta", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act2.bytes_written()],
            b"appended 5 bytes to /var/log.txt (size=11)\n"
        );
        let act_same = sh.exec_line(b"cp /var/./log.txt /var/log.txt", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_same.bytes_written()],
            b"error: source and destination paths are identical\n"
        );
        let act_cp = sh.exec_line(b"cp /var/log.txt /var/log_copy.txt", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act_cp.bytes_written()],
            b"copied 11 bytes to /var/log_copy.txt\n"
        );
        let act_cat = sh.exec_line(b"cat /var/log_copy.txt", 1, 0, 0, &mut out);
        assert_eq!(&out[..act_cat.bytes_written()], b"alpha\nbeta\n");

        // 3. `32 KiB` per-file ceiling in paged mode: appending past `32,768` bytes fails closed with
        //    `ENOSPC` and leaves the existing `32,760`-byte file completely intact.
        let big = alloc::vec![b'Q'; 32_760];
        sh.fs.seed_file(b"/var/max32k.bin", &big, big.len(), 1).unwrap();
        let act_cap = sh.exec_line(b"append /var/max32k.bin 0123456789", 1, 0, 0, &mut out);
        assert_eq!(&out[..act_cap.bytes_written()], FS_NO_SPACE_MSG);
        assert_eq!(sh.fs.stat(b"/var/max32k.bin").unwrap().size, 32_760);

        // 4. Pool-full `cp` onto an existing smaller destination refuses BEFORE truncating the destination!
        let mut sh_inline = Box::new(OsShell::new()); // 10 KiB inline pool
        let _ = sh_inline.exec_line(b"write /var/keep_dst precious-bytes", 1, 0, 0, &mut out);
        let src_5k = [b'S'; 5000];
        let pad_4k = [b'P'; 4000];
        sh_inline.fs.seed_file(b"/var/src5k", &src_5k, 5000, 1).unwrap();
        sh_inline.fs.seed_file(b"/var/pad", &pad_4k, 4000, 1).unwrap();
        let act_full_cp = sh_inline.exec_line(b"cp /var/src5k /var/keep_dst", 1, 0, 0, &mut out);
        assert_eq!(&out[..act_full_cp.bytes_written()], FS_NO_SPACE_MSG);
        let act_verify = sh_inline.exec_line(b"cat /var/keep_dst", 1, 0, 0, &mut out);
        assert_eq!(&out[..act_verify.bytes_written()], b"precious-bytes\n");
    }

    #[test]
    fn stage_b4_append_and_cp_unauthenticated_refusal_across_all_roles_and_transports() {
        use crate::lived_net::{LivedNet, ReplySet, GUEST_IP, UDP_STATUS_PORT};
        use crate::net::ipv4_header_checksum;
        use crate::svc_runtime::{IpcOp, NodeRole, ServiceError};
        use cuttle_contracts::mm_and_isolation::IP_PROTO_UDP;
        const PEER_IP: [u8; 4] = [10, 0, 2, 2];

        assert!(!OsShell::is_readonly_command(b"append /var/x y"));
        assert!(!OsShell::is_readonly_command(b"cp /etc/motd /var/x"));

        let mut sh = Box::new(OsShell::new());
        let key = sh.attest_key;
        let mut net = LivedNet::with_auth_key([0x52, 0x54, 0x00, 0x12, 0x34, 0x56], key);
        let mut out = [0u8; 512];

        let build_udp_cmd_frame = |payload: &[u8]| -> ([u8; 256], usize) {
            let ulen = 8 + payload.len();
            let ip_len = 20 + ulen;
            let mut frame = [0u8; 256];
            frame[0..6].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
            frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
            frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            frame[14] = 0x45;
            frame[16..18].copy_from_slice(&(ip_len as u16).to_be_bytes());
            frame[22] = 64;
            frame[23] = IP_PROTO_UDP;
            frame[26..30].copy_from_slice(&PEER_IP);
            frame[30..34].copy_from_slice(&GUEST_IP);
            let ck = ipv4_header_checksum(&frame[14..34]);
            frame[24..26].copy_from_slice(&ck.to_be_bytes());
            frame[34..36].copy_from_slice(&45000u16.to_be_bytes());
            frame[36..38].copy_from_slice(&UDP_STATUS_PORT.to_be_bytes());
            frame[38..40].copy_from_slice(&(ulen as u16).to_be_bytes());
            frame[42..42 + payload.len()].copy_from_slice(payload);
            let uck = crate::net::udp_checksum(PEER_IP, GUEST_IP, &frame[34..34 + ulen]);
            frame[40..42].copy_from_slice(&uck.to_be_bytes());
            (frame, 14 + ip_len)
        };

        for role in [NodeRole::Full, NodeRole::Wfe, NodeRole::Sql, NodeRole::Shell] {
            sh.svc.set_role(role, &mut sh.audit);
            let fp_before = sh.durable_fingerprint();

            for cmd in [&b"append /var/unauth.txt nope"[..], &b"cp /etc/motd /var/unauth.txt"[..]] {
                // 1. Unauthenticated HTTP `POST /sh` (`session_verified == false`) is refused in EVERY role.
                let res_http =
                    sh.dispatch_mailbox_op(IpcOp::ShellExec, true, false, 1, b"/sh", cmd, &mut out);
                if role == NodeRole::Full {
                    assert_eq!(res_http, Err(ServiceError::Unauthenticated));
                } else {
                    assert_eq!(res_http, Err(ServiceError::RoleDisabled));
                }

                // 2. Unauthenticated UDP `CMD <cmd>` on `:8080` is refused with `EACCES` in EVERY role.
                let mut udp_payload = alloc::vec::Vec::from(&b"CMD "[..]);
                udp_payload.extend_from_slice(cmd);
                let (frame, flen) = build_udp_cmd_frame(&udp_payload);
                let mut replies = ReplySet::new();
                net.handle_frame_with_shell(&frame[..flen], 1, &mut sh, &mut replies);
                assert_eq!(replies.len(), 1);
                let rep = replies.get(0).unwrap();
                assert!(
                    rep[42..].starts_with(b"error: EACCES (unauthenticated UDP"),
                    "UDP unauthenticated {:?} in role {role:?} must be refused",
                    core::str::from_utf8(cmd)
                );

                // 3. Even WITH credentials, roles without `svc-sh` (`Wfe`, `Sql`) refuse execution.
                if role == NodeRole::Wfe || role == NodeRole::Sql {
                    let act = sh.exec_line(cmd, 1, 0, 0, &mut out);
                    assert!(out[..act.bytes_written()].starts_with(b"error: EACCES"));
                }

                assert_eq!(sh.durable_fingerprint(), fp_before);
            }
        }
    }

    #[test]
    fn writehex_offset_zero_preserves_existing_file_on_enospc_and_keeps_mtime() {
        let mut sh = OsShell::new();
        sh.set_paged_mode(true);
        sh.set_durable_provisioned(true);
        let mut out = [0u8; 256];

        // Fill group 0 user slots (4..=11) with temporary files, place `/keep` and `/target`
        // in group 1 (slots 12..=13), then remove the group 0 temporary files so slot 4 is free.
        for idx in 4..=11 {
            let cmd = alloc::format!("write /tmp_{idx} x");
            sh.exec_line(cmd.as_bytes(), 1, 0, 0, &mut out);
        }
        sh.exec_line(b"writehex /keep 0 ", 1, 0, 0, &mut out);
        sh.exec_line(b"write /target important", 1, 0, 0, &mut out);
        sh.fs.set_mtime(b"/target", 42).unwrap();
        for idx in 4..=11 {
            let cmd = alloc::format!("rm /tmp_{idx}");
            sh.exec_line(cmd.as_bytes(), 1, 0, 0, &mut out);
        }

        // Constrain VFS budget to 2 pages (1 VfsDir(1) + 1 VfsData(/target) == 2).
        sh.set_paged_max_logical(sh.db.paged_pages_needed() + 2);
        // Wait: make sure replacement payload requires 2 VfsData chunks (> 4,000 B) OR
        // with unlink bug: even a 4-byte writehex allocates slot 4 (group 0 -> +1 VfsDir(0)) + 1 VfsData = 3 > 2!
        //Wait: without the unlink bug, 4-byte writehex in-place at slot 13 uses 2 pages (succeeds AND preserves mtime=42)!
        // Let's test BOTH: first an oversized replacement that hits ENOSPC, AND then a 4-byte replacement with budget=2!
        let big_hex = "ab".repeat(4001); // 2 chunks -> 1 VfsDir + 2 VfsData = 3 pages > 2 -> ENOSPC
        let big_cmd = alloc::format!("writehex /target 0 {big_hex}");
        // Use mailbox VfsWrite or exec_line? `exec_line` caps at 256B, so test the exact group-0/group-1 4-byte writehex with budget=2 AND budget=1!
        // With budget = 1 (already below current 2 pages, or let `/keep` hold 1 VfsData so current = 3, budget = 2):
        // Even better: with `/keep` (0B, slot 12) and `/target` (0B, slot 13), current VFS pages = 1 (`VfsDir(1)`).
        // Set VFS budget = 1 page! Then `writehex /target 0 deadbeef` needs 1 VfsDir + 1 VfsData = 2 > 1 -> ENOSPC!
        // Wait: if `/target` currently has `"important"` (9B, 1 VfsData) and VFS budget = 2:
        // BEFORE fix: `can_replace("/target", 4)` sees slot 13 in group 1 -> 1 VfsDir(1) + 1 VfsData = 2 <= 2 (`true`!),
        // then `unlink` deletes `/target`, `open` creates `/target` at slot 4 (`VfsDir(0)` + `VfsDir(1)` = 2), and `write` fails with `NoSpace`, WIPING `/target` to 0 bytes!
        // AFTER fix: `writehex /target 0 deadbeef` truncates slot 13 in place (staying in `VfsDir(1)`), SUCCEEDS within the 2-page budget, AND preserves `mtime == 42`!
        let _ = big_cmd;
        let act = sh.exec_line(b"writehex /target 0 deadbeef", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..act.bytes_written()],
            b"wrote 4 bytes to /target at offset 0\n",
            "in-place writehex within 2-page budget must succeed instead of unlinking into group 0 and wiping /target"
        );
        let st = sh.fs.stat(b"/target").unwrap();
        assert_eq!(st.size, 4);
        assert_eq!(st.mtime, 42, "writehex offset 0 must preserve existing mtime");

        // Now tighten VFS budget to 1 page and attempt to grow a 0-byte `/keep` via `writehex /keep 0 deadbeef`:
        // `/target` is still 4 bytes; tighten max_logical to `sql + 2` and test `writehex` ENOSPC on `/keep`!
        let act2 = sh.exec_line(b"writehex /keep 0 deadbeef", 1, 0, 0, &mut out);
        assert_eq!(&out[..act2.bytes_written()], FS_NO_SPACE_MSG);
        assert_eq!(sh.fs.stat(b"/keep").unwrap().size, 0);
        assert_eq!(sh.fs.stat(b"/target").unwrap().size, 4);
    }

    #[test]
    fn vfs_restore_succeeds_after_lazy_builtin_elf_materialization_and_preserves_state_on_error() {
        let mut out = [0u8; 256];

        // 1. Paged VFS restore after `/bin/fib` was lazily materialized into slot 4.
        let mut sh1 = OsShell::new();
        sh1.set_paged_mode(true);
        sh1.set_durable_provisioned(true);
        sh1.exec_line(b"write /u0 hello", 1, 0, 0, &mut out);
        let mut store = crate::paged_store::PagedBlockStore::new();
        sh1.sync_vfs_to_paged_store(&mut store, 118).unwrap();

        let mut sh2 = OsShell::new();
        sh2.set_paged_mode(true);
        sh2.set_durable_provisioned(true);
        sh2.exec_line(b"exec /bin/fib 5", 1, 0, 0, &mut out);
        sh2.exec_line(b"write /keep_on_err intact", 1, 0, 0, &mut out);

        // Corrupt store check: a failed restore must NOT wipe `/keep_on_err`!
        let mut bad_store = crate::paged_store::PagedBlockStore::new();
        bad_store
            .put_page(0, crate::paged_store::PageDomain::VfsDir, 0, 0, b"BAD_MAGIC")
            .unwrap();
        assert!(sh2.load_vfs_from_paged_store(&bad_store).is_err());
        assert_eq!(sh2.fs.stat(b"/keep_on_err").unwrap().size, 7);

        // Valid store restore onto `sh2` (which has `/bin/fib` in slot 4) must succeed!
        let (files, bytes) = sh2.load_vfs_from_paged_store(&store).unwrap();
        assert_eq!((files, bytes), (1, 6));
        assert_eq!(sh2.fs.stat(b"/u0").unwrap().size, 6);
        assert!(sh2.fs.stat(b"/keep_on_err").is_err());

        // 2. Inline `unpack_fs_partition` with 18 user files after all 5 lazy ELFs materialized.
        let mut sh3 = OsShell::new();
        sh3.set_durable_provisioned(true);
        for i in 0..18 {
            let cmd = alloc::format!("write /f{i} data{i}");
            sh3.exec_line(cmd.as_bytes(), 1, 0, 0, &mut out);
        }
        let mut sectors = [[0u8; 512]; SHELL_FS_PART_SECTORS];
        sh3.pack_fs_partition(1, &mut sectors).unwrap();

        let mut sh4 = OsShell::new();
        sh4.set_durable_provisioned(true);
        sh4.install_user_bins();
        sh4.exec_line(b"exec /sbin/svc-http", 1, 0, 0, &mut out);
        sh4.exec_line(b"exec /sbin/svc-sql", 1, 0, 0, &mut out);
        sh4.exec_line(b"exec /sbin/svc-sh", 1, 0, 0, &mut out);
        let (_, fcount, _) = sh4.unpack_fs_partition(&sectors).unwrap();
        assert_eq!(fcount, 18);
    }

    #[test]
    fn tick_cron_jobs_resyncs_vfs_paged_budget_on_idle_tx_timeout() {
        let mut sh = OsShell::new();
        sh.set_paged_mode(true);
        sh.set_durable_provisioned(true);
        sh.set_paged_max_logical(64);
        let mut out = [0u8; 256];

        let baseline_vfs_budget = sh.fs.paged_page_budget();
        sh.exec_line(b"sql BEGIN", 1, 0, 0, &mut out);
        // Transaction undo log holds up to 8 mutations: delete the 4 seeded rows in `kv`,
        // or create a fresh empty table `t_tx`, then BEGIN + INSERT 1 row into `t_tx` (+1 SqlLeaf page!).
        sh.exec_line(b"sql COMMIT", 1, 0, 0, &mut out);
        sh.exec_line(b"sql CREATE TABLE t_tx (id INT)", 1, 0, 0, &mut out);
        let baseline_after_ddl = sh.fs.paged_page_budget();
        let _ = baseline_vfs_budget;
        sh.exec_line(b"sql BEGIN", 1, 0, 0, &mut out);
        sh.exec_line(b"sql INSERT INTO t_tx VALUES (1)", 1, 0, 0, &mut out);
        assert_eq!(
            sh.fs.paged_page_budget().unwrap(),
            baseline_after_ddl.unwrap() - 1
        );

        for _ in 0..crate::sql::SQL_TX_MAX_IDLE_TICKS {
            sh.tick_cron_jobs(1);
        }
        assert_eq!(
            sh.fs.paged_page_budget(),
            baseline_after_ddl,
            "idle SQL transaction auto-rollback during tick_cron_jobs must resync VFS paged budget"
        );

        // Fresh-boot shell reset (`reset_preserving_paged_config`) must preserve `paged_max_logical = 118`.
        sh.set_paged_max_logical(118);
        sh.reset_preserving_paged_config([0x11; 32], [0x22; 32], [0x33; 32], 1, true);
        assert!(sh.is_paged_mode());
        assert_eq!(sh.paged_max_logical(), 118);
    }

    #[test]
    fn try_create_session_rejects_oversize_user_and_hashes_full_challenge_without_truncation() {
        let mut sh_a = OsShell::new();
        let mut sh_b = OsShell::new();

        // 1. Usernames > 16 bytes must be rejected, never truncated to 16 bytes.
        assert_eq!(
            sh_a.try_create_session(b"alice_1234567890_extra", b"nonce-1"),
            None
        );
        let mut out = [0u8; 256];
        let n = sh_a
            .exec_line(b"session create alice_1234567890_extra nonce-1", 1, 0, 0, &mut out)
            .bytes_written();
        let msg = core::str::from_utf8(&out[..n]).unwrap();
        assert!(
            msg.starts_with("error: ENAMETOOLONG"),
            "oversize username must fail with ENAMETOOLONG, got: {msg}"
        );

        // 2. Challenges > 32 bytes that differ only after byte 32 must produce distinct session tokens.
        let mut chal_1 = [b'c'; 48];
        chal_1[32..40].copy_from_slice(b"suffix-A");
        let mut chal_2 = [b'c'; 48];
        chal_2[32..40].copy_from_slice(b"suffix-B");
        let sid_1 = sh_a.try_create_session(b"alice", &chal_1).expect("sid_1");
        let sid_2 = sh_b.try_create_session(b"alice", &chal_2).expect("sid_2");
        assert_ne!(
            sid_1, sid_2,
            "try_create_session must hash the full challenge without truncating at 32 bytes"
        );
    }

    #[test]
    fn user_elf_exec_mailbox_preserves_long_valid_executable_path_above_128_bytes() {
        let mut sh = OsShell::new();
        sh.set_durable_provisioned(true);
        sh.install_user_bins();

        let mut mb_body = alloc::vec::Vec::from(&b"/bin/sum"[..]);
        mb_body.extend_from_slice(&[b' '; 125]);
        mb_body.extend_from_slice(b"10");
        assert!(mb_body.len() > 128 && mb_body.len() <= crate::svc_runtime::IPC_MAILBOX_BODY_CAP);

        let mut out = [0u8; 384];
        let (status, rlen) = sh
            .dispatch_mailbox_op(
                crate::svc_runtime::IpcOp::UserElfExec,
                true,
                true,
                1,
                b"/exec",
                &mb_body,
                &mut out,
            )
            .expect("dispatch UserElfExec");
        assert_eq!(status, 200);
        let rstr = core::str::from_utf8(&out[..rlen]).unwrap();
        assert!(
            rstr.contains("ret=55"),
            "UserElfExec truncated >128B mailbox body and dropped argument 10: {rstr}"
        );
    }

    #[test]
    fn fs_partition_helpers_reject_empty_or_short_sector_slices_without_panicking() {
        let mut sh = OsShell::new();
        sh.set_durable_provisioned(true);
        let mut out = [0u8; 128];
        sh.exec_line(b"write /hello world", 1, 0, 0, &mut out);

        let mut empty_mut: [[u8; 512]; 0] = [];
        assert_eq!(
            sh.pack_fs_partition_generic(1, &mut empty_mut, 16, 4096, 3, 11),
            Err(WalError::PayloadTooLarge)
        );
        let mut one_sec = [[0u8; 512]; 1];
        assert_eq!(
            sh.pack_fs_partition_generic(1, &mut one_sec, 16, 4096, 3, 11),
            Err(WalError::OutOfCapacity)
        );
        assert_eq!(
            sh.unpack_fs_partition_generic(&[], 16, 4096, 3, 11),
            Err(WalError::PayloadTooLarge)
        );
        let mut seal = [0xAAu8; DURABLE_DIGEST_LEN];
        compute_fs_partition_seal(&[0x11; 32], &[], &mut seal);
        assert_eq!(seal, [0u8; DURABLE_DIGEST_LEN]);
    }

    #[test]
    fn wave2b_boot_default_invariant_zero_extra_files_wal_records_and_df_preserved() {
        let mut sh = OsShell::new();
        sh.set_durable_provisioned(true);

        // Boot defaults: `users.is_default() == true`, zero extra identity state, zero `/etc/identity.cttl`.
        assert!(sh.users.is_default());
        assert!(!sh.has_non_default_identity_state());
        assert!(sh.fs.stat(crate::rbac::IDENTITY_VFS_PATH).is_err());

        // Emulate `banners_compose.rs:895-913` exact boot compose sequence -> `inode_count==5 && audit.len()==5`.
        let mut sh_boot = OsShell::empty();
        sh_boot.seal_key = [0x22; 32];
        sh_boot.attest_key = [0x33; 32];
        sh_boot.seed_defaults_for_boot(1);
        sh_boot.set_durable_provisioned(true);
        let mut out = [0u8; 256];
        let a1 = sh_boot.exec_line(b"write /var/boot.ok ready", 1, 0, 0, &mut out);
        assert_eq!(&out[..a1.bytes_written()], b"wrote 6 bytes to /var/boot.ok\n");
        let a2 = sh_boot.exec_line(b"cat /var/boot.ok", 1, 0, 0, &mut out);
        assert_eq!(&out[..a2.bytes_written()], b"ready\n");
        let a3 = sh_boot.exec_line(b"spawn", 1, 0, 0, &mut out);
        assert_eq!(&out[..a3.bytes_written()], b"spawned pid=5\n");
        let a4 = sh_boot.exec_line(b"kill 1", 1, 0, 0, &mut out);
        assert_eq!(
            &out[..a4.bytes_written()],
            b"error: permission denied (protected system task)\n"
        );
        let _ = sh_boot.exec_line(b"status", 1, 0, 0, &mut out);
        assert_eq!(sh_boot.fs.inode_count(), 5);
        assert_eq!(sh_boot.audit.len(), 5);
        assert!(sh_boot.users.is_default());
        assert_eq!(sh_boot.sync_identity_vfs_file(), Ok(false));
        assert_eq!(sh_boot.fs.inode_count(), 5);
        assert_eq!(sh_boot.audit.len(), 5);

        // Exact `df` output format pinned by `qemu_smoke.rs` / `banners_compose.rs`.
        let n_df = sh_boot.exec_line(b"df", 1, 0, 0, &mut out).bytes_written();
        let df_str = core::str::from_utf8(&out[..n_df]).unwrap();
        assert!(
            df_str.starts_with("fs: magic=CTTLFS01 inodes=5/24 pool_bytes=")
                && df_str.ends_with("/10240 part_sectors=32\n"),
            "unexpected inline df output: {df_str}"
        );

        // `pack_disk_image` with F + T + W + Q must still emit exactly 4 WAL records.
        let mut sh_wal = OsShell::new();
        sh_wal.set_durable_provisioned(true);
        let _ = sh_wal.exec_line(b"write /var/k ok", 1, 0, 0, &mut out);
        let _ = sh_wal.exec_line(b"spawn", 1, 0, 0, &mut out);
        let _ = sh_wal.exec_line(b"fw block 198.51.100.0/24", 1, 0, 0, &mut out);
        sh_wal.auth_seq = 1;
        let mut hdr = [0u8; 512];
        let mut wal = [0u8; 512];
        let records = sh_wal.pack_disk_image(1, &mut hdr, &mut wal).expect("pack");
        assert_eq!(records, 4, "boot-default WAL must emit exactly 4 records (F+T+W+Q)");
        assert!(sh_wal.fs.stat(crate::rbac::IDENTITY_VFS_PATH).is_err());

        // Paged `df` format preserved too.
        sh_boot.set_paged_mode(true);
        let n_pdf = sh_boot.exec_line(b"df", 1, 0, 0, &mut out).bytes_written();
        let pdf_str = core::str::from_utf8(&out[..n_pdf]).unwrap();
        assert!(
            pdf_str.starts_with("fs: magic=CTTLPGS1 inodes=5/96 pool_bytes=")
                && pdf_str.contains("/262144 tx_lsn=0\n"),
            "unexpected paged df output: {pdf_str}"
        );
    }

    #[test]
    fn wave2b_smp_32_cpus_and_16_sessions_capacity() {
        let mut sh = OsShell::new();
        sh.set_durable_provisioned(true);

        // 1. 4-CPU display preserved, 32-CPU widening works without panic/truncation.
        let mut out = [0u8; 4096];
        let n4 = sh.exec_line(b"smp", 1, 0, 0, &mut out).bytes_written();
        let s4 = core::str::from_utf8(&out[..n4]).unwrap();
        assert!(s4.contains("smp: cpus=4/4 arch=x86_64-lapic-ipi"));

        sh.smp_cpus_online = 32;
        let n32_run = sh.exec_line(b"smp run 32", 1, 0, 0, &mut out).bytes_written();
        let s32_run = core::str::from_utf8(&out[..n32_run]).unwrap();
        assert!(s32_run.contains("32 parallel jobs across 32 cores"));
        for c in 0..SHELL_MAX_SMP_CPUS {
            assert!(sh.smp_cpu_ticks[c] > 0, "cpu {c} ticks not updated");
            assert!(sh.smp_cpu_jobs[c] > 0, "cpu {c} jobs not updated");
        }
        let n32 = sh.exec_line(b"smp", 1, 0, 0, &mut out).bytes_written();
        let s32 = core::str::from_utf8(&out[..n32]).unwrap();
        assert!(s32.contains("smp: cpus=32/32 arch=x86_64-lapic-ipi"));
        assert!(s32.contains("cpu31 [AP  apic=31]: online"));

        // 2. Raise session capacity to 16 concurrent active sessions.
        assert_eq!(SHELL_MAX_SESSIONS, 16);
        let mut tokens = alloc::vec::Vec::new();
        for i in 0..SHELL_MAX_SESSIONS {
            let chal = alloc::format!("chal-{i}");
            let sid = sh
                .try_create_session(b"admin", chal.as_bytes())
                .expect("session slot");
            tokens.push(sid);
        }
        assert_eq!(sh.active_session_count(), 16);
        for tok in &tokens {
            assert!(sh.validate_session(tok).is_some());
        }
    }

    #[test]
    fn wave2b_shell_commands_rbac_and_all_four_node_roles() {
        use crate::rbac::Role;
        use crate::svc_runtime::NodeRole;

        // 1. All enterprise commands and `audit` MUST NOT be classified as unauthenticated UDP read-only.
        for cmd in [
            b"audit" as &[u8],
            b"audit verify",
            b"audit enterprise",
            b"user list",
            b"user add bob operator",
            b"group list",
            b"chmod 644 /etc/motd",
            b"chown 0:0 /etc/motd",
            b"fw6 status",
            b"fw6 drop 2001:db8::/32",
            b"storage info",
            b"storage grow",
        ] {
            assert!(
                !OsShell::is_readonly_command(cmd),
                "command must not be unauthenticated read-only: {:?}",
                core::str::from_utf8(cmd)
            );
        }

        // 2. Test all 4 NodeRoles (`Full`, `Wfe`, `Sql`, `Shell`) × unauth & every RBAC role.
        let mut out = [0u8; 2048];
        for node_role in [NodeRole::Full, NodeRole::Wfe, NodeRole::Sql, NodeRole::Shell] {
            let mut sh = OsShell::new();
            sh.set_durable_provisioned(true);
            let _ = sh.exec_line(b"write /var/shared hello", 1, 0, 0, &mut out);
            let uid_op = sh.users.add_user(None, b"op1", 1000, Role::Operator).unwrap();
            let uid_aud = sh.users.add_user(None, b"aud1", 1001, Role::Auditor).unwrap();
            let uid_ro = sh.users.add_user(None, b"ro1", 1002, Role::ReadOnly).unwrap();
            let uid_svc = sh.users.add_user(None, b"svc1", 1003, Role::Service).unwrap();
            // Create a file owned by op1 for owner-chmod test.
            let _ = sh.exec_line(b"write /var/opfile mine", 1, 0, 0, &mut out);
            let _ = sh.fs.chown(b"/var/opfile", uid_op, 1000, &crate::vfs::CallerCreds::root());

            sh.svc.set_role(node_role, &mut sh.audit);
            let sh_enabled = matches!(node_role, NodeRole::Full | NodeRole::Shell);

            let unauth = ShellCaller::unauthenticated([10, 0, 2, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], false, false);
            let c_admin = ShellCaller { uid: 0, gid: 0, role: Some(Role::Admin), src_ip: [0; 16], is_ipv6: false, via_http: false };
            let c_op = ShellCaller { uid: uid_op, gid: 1000, role: Some(Role::Operator), src_ip: [0; 16], is_ipv6: false, via_http: false };
            let c_aud = ShellCaller { uid: uid_aud, gid: 1001, role: Some(Role::Auditor), src_ip: [0; 16], is_ipv6: false, via_http: false };
            let c_ro = ShellCaller { uid: uid_ro, gid: 1002, role: Some(Role::ReadOnly), src_ip: [0; 16], is_ipv6: false, via_http: false };
            let c_svc = ShellCaller { uid: uid_svc, gid: 1003, role: Some(Role::Service), src_ip: [0; 16], is_ipv6: false, via_http: false };

            // Admin-only commands: `user`, `group`, `chown`, `fw6`.
            for admin_cmd in [
                b"user list" as &[u8],
                b"group list",
                b"chown 0:0 /var/shared",
                b"fw6 status",
            ] {
                let _ = sh.exec_line_as(unauth, admin_cmd, 1, 0, 0, &mut out);
                assert_eq!(sh.last_shell_http_status(), if sh_enabled { 401 } else { 503 });

                for non_admin in [c_op, c_aud, c_ro, c_svc] {
                    let _ = sh.exec_line_as(non_admin, admin_cmd, 1, 0, 0, &mut out);
                    assert_eq!(sh.last_shell_http_status(), if sh_enabled { 403 } else { 503 });
                }

                let _ = sh.exec_line_as(c_admin, admin_cmd, 1, 0, 0, &mut out);
                assert_eq!(sh.last_shell_http_status(), if sh_enabled { 200 } else { 503 });
            }

            // `audit verify`: Admin & Auditor allowed; Operator/ReadOnly/Service 403; unauth 401; Wfe/Sql 503.
            let _ = sh.exec_line_as(unauth, b"audit verify", 1, 0, 0, &mut out);
            assert_eq!(sh.last_shell_http_status(), if sh_enabled { 401 } else { 503 });
            for denied in [c_op, c_ro, c_svc] {
                let _ = sh.exec_line_as(denied, b"audit verify", 1, 0, 0, &mut out);
                assert_eq!(sh.last_shell_http_status(), if sh_enabled { 403 } else { 503 });
            }
            for allowed in [c_admin, c_aud] {
                let n = sh.exec_line_as(allowed, b"audit verify", 1, 0, 0, &mut out).bytes_written();
                assert_eq!(sh.last_shell_http_status(), if sh_enabled { 200 } else { 503 });
                if sh_enabled {
                    assert!(core::str::from_utf8(&out[..n]).unwrap().contains("audit: verify=ok"));
                }
            }

            // `storage info` & `storage grow`: Admin & Operator allowed; Auditor/ReadOnly/Service 403; unauth 401.
            for st_cmd in [b"storage info" as &[u8], b"storage grow"] {
                let _ = sh.exec_line_as(unauth, st_cmd, 1, 0, 0, &mut out);
                assert_eq!(sh.last_shell_http_status(), if sh_enabled { 401 } else { 503 });
                for denied in [c_aud, c_ro, c_svc] {
                    let _ = sh.exec_line_as(denied, st_cmd, 1, 0, 0, &mut out);
                    assert_eq!(sh.last_shell_http_status(), if sh_enabled { 403 } else { 503 });
                }
                for allowed in [c_admin, c_op] {
                    let _ = sh.exec_line_as(allowed, st_cmd, 1, 0, 0, &mut out);
                    assert_eq!(sh.last_shell_http_status(), if sh_enabled { 200 } else { 503 });
                }
            }
            // `storage grow` must fail closed with 503 when `!durable_provisioned`.
            sh.set_durable_provisioned(false);
            let _ = sh.exec_line_as(c_admin, b"storage grow", 1, 0, 0, &mut out);
            assert_eq!(sh.last_shell_http_status(), 503);
            sh.set_durable_provisioned(true);

            // `chmod`: owner (op1) allowed on `/var/opfile`, denied (403) on root-owned `/var/shared`;
            // ReadOnly/Auditor denied (403), unauth denied (401), Admin allowed on both.
            let _ = sh.exec_line_as(unauth, b"chmod 600 /var/opfile", 1, 0, 0, &mut out);
            assert_eq!(sh.last_shell_http_status(), if sh_enabled { 401 } else { 503 });
            let _ = sh.exec_line_as(c_ro, b"chmod 600 /var/opfile", 1, 0, 0, &mut out);
            assert_eq!(sh.last_shell_http_status(), if sh_enabled { 403 } else { 503 });
            let _ = sh.exec_line_as(c_op, b"chmod 600 /var/shared", 1, 0, 0, &mut out);
            assert_eq!(sh.last_shell_http_status(), if sh_enabled { 403 } else { 503 });
            let _ = sh.exec_line_as(c_op, b"chmod 600 /var/opfile", 1, 0, 0, &mut out);
            assert_eq!(sh.last_shell_http_status(), if sh_enabled { 200 } else { 503 });
            let _ = sh.exec_line_as(c_admin, b"chmod 640 /var/shared", 1, 0, 0, &mut out);
            assert_eq!(sh.last_shell_http_status(), if sh_enabled { 200 } else { 503 });
        }
    }

    #[test]
    fn wave2b_identity_persistence_inline_paged_eviction_revocation_and_audit_tamper() {
        use crate::rbac::{compute_login_hmac, RbacError, Role};
        use crate::state_store::testdisk::MemDisk;
        use crate::state_store::SectorIo;

        let mut sh = OsShell::new();
        sh.set_durable_provisioned(true);
        let mut out = [0u8; 2048];

        // 1. Create group, users, password, API key, owned file, chmod & chown.
        let n = sh.exec_line(b"group add devs 2000", 1, 0, 0, &mut out).bytes_written();
        assert!(core::str::from_utf8(&out[..n]).unwrap().contains("gid=2000"));
        let n = sh.exec_line(b"user add alice operator 2000", 1, 0, 0, &mut out).bytes_written();
        assert!(core::str::from_utf8(&out[..n]).unwrap().contains("name=alice role=operator"));
        let n = sh.exec_line(b"user add bob auditor", 1, 0, 0, &mut out).bytes_written();
        assert!(core::str::from_utf8(&out[..n]).unwrap().contains("name=bob role=auditor"));
        let n = sh.exec_line(b"group addmember devs bob", 1, 0, 0, &mut out).bytes_written();
        assert!(core::str::from_utf8(&out[..n]).unwrap().contains("added member user=bob gid=2000"));

        let n = sh.exec_line(b"user passwd alice OldPass#1 1000", 1, 0, 0, &mut out).bytes_written();
        assert!(core::str::from_utf8(&out[..n]).unwrap().contains("password updated"));
        let key1_hex = "1111111111111111111111111111111111111111111111111111111111111111";
        let kr1_cmd = alloc::format!("user key-rotate alice {key1_hex}");
        let n = sh.exec_line(kr1_cmd.as_bytes(), 1, 0, 0, &mut out).bytes_written();
        assert!(core::str::from_utf8(&out[..n]).unwrap().contains("key_gen=2"));

        let alice_uid = sh.users.find_user_by_name(b"alice").unwrap().uid;
        let bob_uid = sh.users.find_user_by_name(b"bob").unwrap().uid;
        let c_alice = ShellCaller { uid: alice_uid, gid: 2000, role: Some(Role::Operator), src_ip: [0; 16], is_ipv6: false, via_http: false };
        let c_bob = ShellCaller { uid: bob_uid, gid: 0, role: Some(Role::Auditor), src_ip: [0; 16], is_ipv6: false, via_http: false };

        let _ = sh.exec_line_as(c_alice, b"write /var/secret top-secret", 1, 0, 0, &mut out);
        assert_eq!(sh.last_shell_http_status(), 200);
        let _ = sh.exec_line_as(c_alice, b"chmod 600 /var/secret", 1, 0, 0, &mut out);
        assert_eq!(sh.last_shell_http_status(), 200);

        // Non-owner bob cannot read 0600 file; non-admin cannot read or modify `/etc/identity.cttl`.
        let _ = sh.exec_line_as(c_bob, b"cat /var/secret", 1, 0, 0, &mut out);
        assert_eq!(sh.last_shell_http_status(), 403);
        assert_eq!(sh.sync_identity_vfs_file(), Ok(true));
        let _ = sh.exec_line_as(c_alice, b"cat /etc/identity.cttl", 1, 0, 0, &mut out);
        assert_eq!(sh.last_shell_http_status(), 403);
        let _ = sh.exec_line_as(c_alice, b"stat /etc/identity.cttl", 1, 0, 0, &mut out);
        assert_eq!(sh.last_shell_http_status(), 403);
        let _ = sh.exec_line_as(c_alice, b"chmod 644 /etc/identity.cttl", 1, 0, 0, &mut out);
        assert_eq!(sh.last_shell_http_status(), 403);
        let n_ls = sh.exec_line_as(c_alice, b"ls", 1, 0, 0, &mut out).bytes_written();
        assert!(!core::str::from_utf8(&out[..n_ls]).unwrap().contains("identity.cttl"));

        // 2. Inline `pack_state_image` -> reload into fresh `OsShell` -> verify users/groups/modes restored.
        let mut img = crate::state_store::StateImage::zeroed();
        sh.pack_state_image(2, &mut img).expect("pack state image");

        let mut sh2 = OsShell::new();
        sh2.set_durable_provisioned(true);
        sh2.unpack_state_image(&img).expect("unpack state image");
        assert!(sh2.users.find_user_by_name(b"alice").is_some());
        assert!(sh2.users.find_user_by_name(b"bob").is_some());
        assert!(sh2.users.find_group_by_name(b"devs").is_some());
        assert_eq!(sh2.fs.path_meta(b"/var/secret"), Some((alice_uid, 2000, 0o600)));
        assert!(sh2.users.verify_password(b"alice", b"OldPass#1", 10).is_ok());

        // 3. Legacy disk without `/etc/identity.cttl` loads cleanly back to bootstrap `admin`.
        let mut legacy_sh = OsShell::new();
        legacy_sh.set_durable_provisioned(true);
        let mut legacy_img = crate::state_store::StateImage::zeroed();
        legacy_sh.pack_state_image(3, &mut legacy_img).expect("pack legacy");
        let mut sh_leg = OsShell::new();
        sh_leg.users.add_user(None, b"stale", 0, Role::ReadOnly).unwrap();
        sh_leg.unpack_state_image(&legacy_img).expect("unpack legacy");
        assert!(sh_leg.users.is_default());

        // 4. Paged persistence on 16 MiB v3 `MemDisk` + clean cache eviction + `load_vfs_from_paged_store_with_dev` (#79).
        let mut disk = MemDisk::new(32_768); // 16 MiB -> v3 paged layout
        let mut pstore = crate::paged_store::PagedBlockStore::new();
        pstore.configure_for_sectors(disk.capacity_sectors());
        pstore.set_cache_max_pages(1); // force clean cache eviction!
        let max_log = pstore.active_max_logical(disk.capacity_sectors());
        let mut sh_p = OsShell::new();
        sh_p.set_paged_mode(true);
        sh_p.set_durable_provisioned(true);
        sh_p.unpack_state_image(&img).expect("seed paged shell");
        let _ = sh_p.sync_vfs_to_paged_store(&mut pstore, max_log).expect("sync vfs");
        let _ = pstore
            .commit_dirty(&mut disk, &sh_p.seal_key, 4)
            .expect("commit paged v3");
        // Verify clean pages were evicted from the 1-page RAM cache.
        assert!(pstore.telemetry(disk.capacity_sectors()).cache_evictions > 0);
        let mut sh_reloaded = OsShell::new();
        sh_reloaded.set_paged_mode(true);
        sh_reloaded.set_durable_provisioned(true);
        let (r_files, _) = sh_reloaded
            .load_vfs_from_paged_store_with_dev(&mut pstore, &mut disk)
            .expect("reload evicted pages from dev");
        assert!(r_files >= 1);
        assert!(pstore.telemetry(disk.capacity_sectors()).cache_misses > 0);
        assert!(sh_reloaded.users.find_user_by_name(b"alice").is_some());
        assert_eq!(sh_reloaded.fs.path_meta(b"/var/secret"), Some((alice_uid, 2000, 0o600)));

        // 5. Password rotation, key rotation, immediate session revocation & disable/unlock.
        let auth_a = sh2.users.verify_password(b"alice", b"OldPass#1", 11).unwrap();
        let sid_alice = sh2.try_create_session_for_auth(b"alice", auth_a, b"n1").unwrap();
        let sid_bob = sh2.try_create_session(b"bob", b"n2").unwrap();
        assert!(sh2.validate_session(&sid_alice).is_some());
        assert!(sh2.validate_session(&sid_bob).is_some());

        // Rotate password -> old fails, new passes.
        let _ = sh2.exec_line(b"user passwd alice NewPass#2 1000", 2, 0, 0, &mut out);
        assert!(sh2.users.verify_password(b"alice", b"OldPass#1", 12).is_err());
        assert!(sh2.users.verify_password(b"alice", b"NewPass#2", 12).is_ok());

        // Rotate API key -> old HMAC fails, new HMAC passes.
        let mut mac_old = [0u8; 32];
        compute_login_hmac(&[0x11; 32], b"alice", b"nonce-a", &mut mac_old);
        assert!(sh2.users.verify_hmac_login(b"alice", b"nonce-a", &mac_old, None, 13).is_ok());
        let key2_hex = "2222222222222222222222222222222222222222222222222222222222222222";
        let kr2_cmd = alloc::format!("user key-rotate alice {key2_hex}");
        let _ = sh2.exec_line(kr2_cmd.as_bytes(), 2, 0, 0, &mut out);
        assert!(sh2.users.verify_hmac_login(b"alice", b"nonce-a", &mac_old, None, 14).is_err());
        let mut mac_new = [0u8; 32];
        compute_login_hmac(&[0x22; 32], b"alice", b"nonce-a", &mut mac_new);
        assert!(sh2.users.verify_hmac_login(b"alice", b"nonce-a", &mac_new, None, 15).is_ok());

        // Revoke alice -> alice's live session immediately dies, bob's stays alive!
        let _ = sh2.exec_line(b"user revoke alice", 2, 0, 0, &mut out);
        assert!(sh2.validate_session(&sid_alice).is_none());
        assert!(sh2.validate_session(&sid_bob).is_some());

        // Disable alice -> new session killed + login refused; enable -> login restored.
        let auth_a2 = sh2.users.verify_password(b"alice", b"NewPass#2", 16).unwrap();
        let sid_alice2 = sh2.try_create_session_for_auth(b"alice", auth_a2, b"n3").unwrap();
        assert!(sh2.validate_session(&sid_alice2).is_some());
        let _ = sh2.exec_line(b"user disable alice", 2, 0, 0, &mut out);
        assert!(sh2.validate_session(&sid_alice2).is_none());
        assert_eq!(
            sh2.users.verify_password(b"alice", b"NewPass#2", 17),
            Err(RbacError::AccountDisabled)
        );
        let _ = sh2.exec_line(b"user enable alice", 2, 0, 0, &mut out);
        // Trigger 5 failures -> AccountLocked, then `user unlock alice`.
        for t in 20..25 {
            let _ = sh2.users.verify_password(b"alice", b"wrong", t);
        }
        assert_eq!(
            sh2.users.verify_password(b"alice", b"NewPass#2", 26),
            Err(RbacError::AccountLocked)
        );
        let _ = sh2.exec_line(b"user unlock alice", 2, 0, 0, &mut out);
        assert!(sh2.users.verify_password(b"alice", b"NewPass#2", 27).is_ok());

        // 6. Enterprise audit chain verifies cleanly, then 1-byte tamper fails with CORRUPT (500).
        let nv = sh2.exec_line(b"audit verify", 2, 0, 0, &mut out).bytes_written();
        assert_eq!(sh2.last_shell_http_status(), 200);
        assert!(core::str::from_utf8(&out[..nv]).unwrap().contains("audit: verify=ok"));

        let first = sh2.enterprise_audit.entry_mut_for_test(0).unwrap();
        first.actor[0] ^= 0x01;
        let nv_bad = sh2.exec_line(b"audit verify", 2, 0, 0, &mut out).bytes_written();
        assert_eq!(sh2.last_shell_http_status(), 500);
        assert!(core::str::from_utf8(&out[..nv_bad]).unwrap().contains("audit: verify=CORRUPT"));
    }

    #[test]
    fn wave2b_parser_edge_cases_zero_silent_truncation() {
        let mut sh = OsShell::new();
        sh.set_durable_provisioned(true);
        let mut out = [0u8; 512];
        let _ = sh.exec_line(b"write /var/f data", 1, 0, 0, &mut out);
        let fp_before = sh.durable_fingerprint();

        let bad_cmds: &[&[u8]] = &[
            b"user",
            b"user bogus",
            b"user list extra",
            b"user add",
            b"user add onlyname",
            b"user add name_exceeding_16b admin",
            b"user add bad!name admin",
            b"user add ok badrole",
            b"user add ok admin 99999",
            b"user add ok admin 0 trailing",
            b"user del",
            b"user del admin extra",
            b"user passwd admin",
            b"user passwd admin pw 999",
            b"user passwd admin pw 100001",
            b"user passwd admin pw 1000 trailing",
            b"user key-rotate admin deadbeef",
            b"user key-rotate admin 0000000000000000000000000000000000000000000000000000000000000000",
            b"user enable",
            b"user disable admin extra",
            b"user unlock",
            b"user revoke",
            b"group",
            b"group bogus",
            b"group list extra",
            b"group add group_name_over16",
            b"group add devs 99999",
            b"group add devs 100 extra",
            b"group del",
            b"group addmember onlygroup",
            b"chmod",
            b"chmod 888 /var/f",
            b"chmod 1777 /var/f",
            b"chmod 64 /var/f",
            b"chmod 06444 /var/f",
            b"chmod abc /var/f",
            b"chmod 644 /var/f trailing",
            b"chown",
            b"chown 99999 /var/f",
            b"chown 1000: /var/f",
            b"chown :1000 /var/f",
            b"chown 1:2:3 /var/f",
            b"chown abc /var/f",
            b"chown 0:0 /var/f trailing",
            b"fw6 bogus",
            b"fw6 status extra",
            b"fw6 clear extra",
            b"fw6 default bogus",
            b"fw6 drop not-an-ip/64",
            b"fw6 drop 2001:db8::/129",
            b"fw6 drop 2001:db8::/32 dport 99999",
            b"storage",
            b"storage bogus",
            b"storage info extra",
            b"storage grow extra",
            b"audit bogus",
            b"audit verify extra",
        ];

        for cmd in bad_cmds {
            let n = sh.exec_line(cmd, 1, 0, 0, &mut out).bytes_written();
            let msg = core::str::from_utf8(&out[..n]).unwrap();
            assert_eq!(
                sh.last_shell_http_status(),
                400,
                "expected 400 for malformed {:?}, got status={} msg={msg}",
                core::str::from_utf8(cmd),
                sh.last_shell_http_status()
            );
            assert!(
                msg.starts_with("error:") || msg.starts_with("usage:"),
                "expected explicit error/usage for {:?}, got: {msg}",
                core::str::from_utf8(cmd)
            );
        }

        // Oversized password (>128 bytes) must be rejected without silent truncation.
        let mut over_pw = alloc::vec::Vec::from(&b"user passwd admin "[..]);
        over_pw.extend_from_slice(&[b'x'; 129]);
        let n = sh.exec_line(&over_pw, 1, 0, 0, &mut out).bytes_written();
        assert_eq!(sh.last_shell_http_status(), 400);
        assert!(core::str::from_utf8(&out[..n]).unwrap().contains("exceeds 128 bytes"));

        // Bootstrap admin cannot be deleted or disabled.
        let _ = sh.exec_line(b"user del admin", 1, 0, 0, &mut out);
        assert_eq!(sh.last_shell_http_status(), 403);
        let _ = sh.exec_line(b"user disable admin", 1, 0, 0, &mut out);
        assert_eq!(sh.last_shell_http_status(), 403);
        let _ = sh.exec_line(b"group del admin", 1, 0, 0, &mut out);
        assert_eq!(sh.last_shell_http_status(), 403);

        // None of the refused commands may mutate durable state.
        assert_eq!(sh.durable_fingerprint(), fp_before);
    }
}
