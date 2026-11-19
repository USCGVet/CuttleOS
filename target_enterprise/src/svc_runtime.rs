//! Ring-3 User-Space Service Runtime, Role-Specific ELF64 Loader, KPTI Address-Space
//! Isolation, Deny-by-Default Capability/Seccomp Policy, IPC Bus & Supervisor (`svc_runtime`).
//!
//! Implements **Option 3 (Minimal Shared Ring-0 Microkernel + Role-Specific Ring-3 Service ELFs)**:
//!
//! 1. **Role-Specific Service Provisioning ([`NodeRole`])**:
//!    - [`NodeRole::Wfe`]: Web Front-End / Gateway node — loads only `svc-http` (`/sbin/svc-http`).
//!      Neither `svc-sql` nor `svc-sh` ELF binaries are loaded into memory.
//!    - [`NodeRole::Sql`]: SQL RAID Storage node — loads only `svc-sql` (`/sbin/svc-sql`).
//!      Neither `svc-http` nor `svc-sh` ELF binaries are loaded into memory.
//!    - [`NodeRole::Shell`]: Bastion / Remote Execution node — loads only `svc-sh` (`/sbin/svc-sh`).
//!    - [`NodeRole::Full`]: Unified standalone appliance — loads `svc-http`, `svc-sql`, and `svc-sh`
//!      into three mutually isolated KPTI user virtual address spaces (`0x41_0000`, `0x42_0000`, `0x43_0000`).
//! 2. **Deny-by-Default Per-Service Policy ([`ServicePolicy`])**:
//!    - Every service declares the exact capability mask (`cap_mask`) and allowed syscall bitmask
//!      (`seccomp_allow_mask`) it requires. The kernel refuses any undeclared capability or syscall
//!      with [`ServiceError::CapabilityDenied`] (`EPERM`) or [`ServiceError::SeccompDenied`] (`EACCES`).
//! 3. **Independent Per-Service Binary Rotation & Attestation ([`ServiceSupervisor::rotate_service`])**:
//!    - Individual Ring-3 service ELFs can be re-morphed with a new `variant_seed` and restarted in
//!      place **without rebooting the kernel**, re-verifying IMA SHA-256 + KPTI isolation and extending
//!      TPM 2.0 `PCR-10` (`svc_pcr10`).

#![allow(clippy::needless_range_loop)]

use cuttle_contracts::{
    bpf_op, caps, AuditEvent, AuditLog, AuditVerdict, BpfContext, BpfInstr, CanaryToken, EBpf,
    Elf64, ElfPhdr, Kpti, StackCanary, Tpm, AUDIT_MESSAGE_LEN, BPF_STACK_SIZE, ELF_CLASS64,
    ELF_DATA_LE, ELF_EHDR_LEN, ELF_EM_X86_64, ELF_ET_EXEC, ELF_MAGIC, ELF_MAX_PHDRS, ELF_PHDR_LEN,
    ELF_PT_LOAD, STACK_CANARY_LEN, TPM_ALG_SHA256,
};

use crate::audit::AuditLogImpl;
use crate::durable_seal::{seal_bytes, seal_bytes_keyed, seal_matches, DURABLE_DIGEST_LEN};
use crate::ebpf::EBpfImpl;
use crate::elf64::Elf64Impl;
use crate::kpti::{
    KptiImpl, PageTable, KPTI_TRAMPOLINE_VIRT, PAGE_MASK, PTE_PRESENT, PTE_USER, PTE_WRITABLE,
};
use crate::stack_canary::StackCanaryImpl;
use crate::tpm::{TpmImpl, TPM_MAX_CMD_LEN};

/// Number of Ring-3 appliance services managed by [`ServiceSupervisor`].
pub const SERVICE_COUNT: usize = 3;
/// Maximum byte size of a synthesized Ring-3 service ELF64 binary.
pub const SVC_ELF_CAP: usize = 256;
/// Maximum number of in-flight messages retained in the [`IpcBus`] ring.
pub const IPC_RING_CAP: usize = 8;

/// Service capability bit: permission to send/receive messages on the kernel [`IpcBus`].
pub const SVC_CAP_IPC: u64 = 1 << 8;
/// Service capability bit: permission to spawn/execute sandboxed user ELF64 binaries.
pub const SVC_CAP_EXEC: u64 = 1 << 9;

/// Dedicated KPTI user virtual address base for `svc-http` (`/sbin/svc-http`).
pub const SVC_HTTP_USER_VA: u64 = 0x0000_0000_0041_0000;
/// Dedicated KPTI user virtual address base for `svc-sql` (`/sbin/svc-sql`).
pub const SVC_SQL_USER_VA: u64 = 0x0000_0000_0042_0000;
/// Dedicated KPTI user virtual address base for `svc-sh` (`/sbin/svc-sh`).
pub const SVC_SH_USER_VA: u64 = 0x0000_0000_0043_0000;
/// Kernel secret virtual address that must never be mapped into any Ring-3 service page table.
pub const KERNEL_SECRET_VA: u64 = 0xFFFF_8000_0000_0000;

/// Syscall bitmask mediated by the per-service eBPF Seccomp filter.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SvcSyscall {
    /// Query service PID (`SYS_GETPID`).
    GetPid = 1 << 0,
    /// Yield processor slice (`SYS_YIELD`).
    Yield = 1 << 1,
    /// Read monotonic clock (`SYS_GETTIME_NS`).
    GetTime = 1 << 2,
    /// Open or mutate VFS files (`SYS_OPEN`).
    Open = 1 << 3,
    /// Send/receive bounded inter-service RPC on [`IpcBus`].
    IpcSend = 1 << 4,
    /// Bind/accept/transmit HTTP/HTTPS network sockets (`CAP_NET`).
    NetIo = 1 << 5,
    /// Read/write sealed SQL block storage sectors (`CAP_STORAGE`).
    StorageIo = 1 << 6,
    /// Execute interactive shell or user ELF64 sandbox (`CAP_EXEC`).
    Exec = 1 << 7,
}

impl SvcSyscall {
    /// Raw bitmask representation of this syscall.
    pub const fn bit(self) -> u8 {
        self as u8
    }

    /// Required capability bitmask for this syscall (deny-by-default).
    pub const fn required_cap(self) -> u64 {
        match self {
            SvcSyscall::GetPid | SvcSyscall::Yield | SvcSyscall::GetTime => 0,
            SvcSyscall::Open => caps::FS_BYPASS,
            SvcSyscall::IpcSend => SVC_CAP_IPC,
            SvcSyscall::NetIo => caps::NET_RAW,
            SvcSyscall::StorageIo => caps::DURABLE_WAL_WRITE,
            SvcSyscall::Exec => SVC_CAP_EXEC,
        }
    }
}

/// Appliance node role profile determining which Ring-3 service ELFs are loaded into memory.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NodeRole {
    /// Web Front-End / Gateway Appliance: loads only `svc-http` (`/sbin/svc-http`).
    Wfe,
    /// SQL RAID Storage Appliance: loads only `svc-sql` (`/sbin/svc-sql`).
    Sql,
    /// Bastion / Remote Exec Appliance: loads only `svc-sh` (`/sbin/svc-sh`).
    Shell,
    /// Unified Standalone Appliance: loads `svc-http`, `svc-sql`, and `svc-sh`.
    Full,
}

impl NodeRole {
    /// Canonical ASCII name for this role profile.
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            NodeRole::Wfe => b"wfe",
            NodeRole::Sql => b"sql",
            NodeRole::Shell => b"shell",
            NodeRole::Full => b"full",
        }
    }

    /// Parse a role profile name (`"wfe"`, `"sql"`, `"shell"`, `"full"`).
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if bytes_eq(raw, b"wfe") || bytes_eq(raw, b"http") {
            Some(NodeRole::Wfe)
        } else if bytes_eq(raw, b"sql") || bytes_eq(raw, b"db") {
            Some(NodeRole::Sql)
        } else if bytes_eq(raw, b"shell") || bytes_eq(raw, b"sh") {
            Some(NodeRole::Shell)
        } else if bytes_eq(raw, b"full") || bytes_eq(raw, b"all") {
            Some(NodeRole::Full)
        } else {
            None
        }
    }

    /// Returns `true` if `svc` is provisioned and permitted to load under this node role.
    pub const fn allows(self, svc: ServiceId) -> bool {
        match (self, svc) {
            (NodeRole::Full, _) => true,
            (NodeRole::Wfe, ServiceId::Http) => true,
            (NodeRole::Sql, ServiceId::Sql) => true,
            (NodeRole::Shell, ServiceId::Shell) => true,
            _ => false,
        }
    }
}

/// Identifier for an isolated Ring-3 user-space service.
#[repr(usize)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ServiceId {
    /// Web server, TLS/HTTP router, and dashboard renderer (`/sbin/svc-http`).
    Http = 0,
    /// Embedded relational SQL engine and `CTTLSQL1` storage service (`/sbin/svc-sql`).
    Sql = 1,
    /// Authenticated remote shell and measured user ELF sandbox (`/sbin/svc-sh`).
    Shell = 2,
}

impl ServiceId {
    /// All three appliance services in canonical order.
    pub const ALL: [ServiceId; SERVICE_COUNT] =
        [ServiceId::Http, ServiceId::Sql, ServiceId::Shell];

    /// Index into fixed `[_; SERVICE_COUNT]` arrays.
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Canonical service name (`"svc-http"`, `"svc-sql"`, `"svc-sh"`).
    pub const fn name(self) -> &'static [u8] {
        match self {
            ServiceId::Http => b"svc-http",
            ServiceId::Sql => b"svc-sql",
            ServiceId::Shell => b"svc-sh",
        }
    }

    /// VFS binary path (`/sbin/svc-http`, `/sbin/svc-sql`, `/sbin/svc-sh`).
    pub const fn elf_path(self) -> &'static [u8] {
        match self {
            ServiceId::Http => b"/sbin/svc-http",
            ServiceId::Sql => b"/sbin/svc-sql",
            ServiceId::Shell => b"/sbin/svc-sh",
        }
    }

    /// Dedicated KPTI user-space virtual address base (`0x41_0000`, `0x42_0000`, `0x43_0000`).
    pub const fn user_va_base(self) -> u64 {
        match self {
            ServiceId::Http => SVC_HTTP_USER_VA,
            ServiceId::Sql => SVC_SQL_USER_VA,
            ServiceId::Shell => SVC_SH_USER_VA,
        }
    }

    /// Dedicated Ring-3 task PID assigned by the supervisor.
    pub const fn pid(self) -> u16 {
        match self {
            ServiceId::Http => 8,
            ServiceId::Sql => 9,
            ServiceId::Shell => 10,
        }
    }

    /// Deny-by-default capability and syscall policy for this service.
    pub const fn policy(self) -> ServicePolicy {
        match self {
            ServiceId::Http => ServicePolicy {
                cap_mask: caps::NET_RAW | SVC_CAP_IPC,
                seccomp_allow_mask: SvcSyscall::GetPid.bit()
                    | SvcSyscall::Yield.bit()
                    | SvcSyscall::GetTime.bit()
                    | SvcSyscall::IpcSend.bit()
                    | SvcSyscall::NetIo.bit(),
                user_va_base: SVC_HTTP_USER_VA,
            },
            ServiceId::Sql => ServicePolicy {
                cap_mask: caps::DURABLE_WAL_WRITE | SVC_CAP_IPC,
                seccomp_allow_mask: SvcSyscall::GetPid.bit()
                    | SvcSyscall::Yield.bit()
                    | SvcSyscall::GetTime.bit()
                    | SvcSyscall::IpcSend.bit()
                    | SvcSyscall::StorageIo.bit(),
                user_va_base: SVC_SQL_USER_VA,
            },
            ServiceId::Shell => ServicePolicy {
                cap_mask: caps::FS_BYPASS | SVC_CAP_IPC | SVC_CAP_EXEC,
                seccomp_allow_mask: SvcSyscall::GetPid.bit()
                    | SvcSyscall::Yield.bit()
                    | SvcSyscall::GetTime.bit()
                    | SvcSyscall::Open.bit()
                    | SvcSyscall::IpcSend.bit()
                    | SvcSyscall::Exec.bit(),
                user_va_base: SVC_SH_USER_VA,
            },
        }
    }

    /// Parse a service identifier from ASCII (`"svc-http"`/`"http"`, `"svc-sql"`/`"sql"`, `"svc-sh"`/`"sh"`).
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if bytes_eq(raw, b"svc-http") || bytes_eq(raw, b"http") || bytes_eq(raw, b"/sbin/svc-http")
        {
            Some(ServiceId::Http)
        } else if bytes_eq(raw, b"svc-sql")
            || bytes_eq(raw, b"sql")
            || bytes_eq(raw, b"/sbin/svc-sql")
        {
            Some(ServiceId::Sql)
        } else if bytes_eq(raw, b"svc-sh")
            || bytes_eq(raw, b"sh")
            || bytes_eq(raw, b"shell")
            || bytes_eq(raw, b"/sbin/svc-sh")
        {
            Some(ServiceId::Shell)
        } else {
            None
        }
    }
}

/// Deny-by-default security policy declared by a Ring-3 service manifest.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ServicePolicy {
    /// Granted kernel capabilities; any capability bit not set here is refused (`EPERM`).
    pub cap_mask: u64,
    /// Allowed syscall bitmask; any syscall bit not set here is blocked by Seccomp (`EACCES`).
    pub seccomp_allow_mask: u8,
    /// Isolated user-space virtual address base mapped in the service's KPTI page table.
    pub user_va_base: u64,
}

impl ServicePolicy {
    /// Returns `true` if `cap` is granted by this service's policy.
    pub const fn allows_cap(&self, cap: u64) -> bool {
        (self.cap_mask & cap) == cap
    }

    /// Returns `true` if `sys` is permitted by this service's eBPF Seccomp allowlist.
    pub const fn allows_syscall(&self, sys: SvcSyscall) -> bool {
        (self.seccomp_allow_mask & sys.bit()) != 0
    }
}

/// Lifecycle state of a Ring-3 service under [`ServiceSupervisor`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ServiceState {
    /// Not provisioned for the current [`NodeRole`]; binary is unloaded and unmapped from RAM.
    Unloaded,
    /// Verified ELF64 loaded, KPTI page table isolated, and actively serving IPC/syscalls.
    Running,
    /// Faulted or crashed; eligible for automatic supervisor restart on next mediation or tick.
    Faulted,
}

impl ServiceState {
    /// Canonical ASCII state label.
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            ServiceState::Unloaded => b"unloaded",
            ServiceState::Running => b"running",
            ServiceState::Faulted => b"faulted",
        }
    }
}

/// High-level IPC / endpoint operation mediated by [`ServiceSupervisor`].
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IpcOp {
    /// `GET /`, `GET /status`, `GET /healthz` (`svc-http`, public).
    HttpGetStatus = 1,
    /// `GET /ps`, `/smp`, `/ls`, `/attest`, etc. (`svc-http`, public read-only).
    HttpGetTelemetry = 2,
    /// `GET /app`, `GET /dashboard` (`svc-http`, public HTML render; no token leak).
    HttpGetDashboard = 3,
    /// `POST /session/login` (`svc-http`, requires valid HMAC-SHA256 proof).
    SessionLogin = 4,
    /// `GET /session/whoami` (`svc-http`, requires valid session `sid`).
    SessionWhoami = 5,
    /// `POST /session/logout` (`svc-http`, requires valid session `sid`).
    SessionLogout = 6,
    /// `GET /sql?<SELECT>` or `POST /sql` read-only query (`svc-http -> svc-sql` IPC, public).
    SqlQuery = 7,
    /// `POST /sql` mutating statement (`svc-http -> svc-sql` IPC, requires valid session `sid`).
    SqlMutate = 8,
    /// `POST /sh` interactive command (`svc-http -> svc-sh` IPC, requires valid session `sid`).
    ShellExec = 9,
    /// `POST /exec` user ELF64 sandbox execution (`svc-http -> svc-sh` IPC, requires valid session `sid`).
    UserElfExec = 10,
    /// `GET /fs/<path>` read-only VFS fetch (`svc-http`, public).
    VfsRead = 11,
    /// `PUT /fs/<path>` VFS write (`svc-http -> svc-sh` IPC, requires valid session `sid`).
    VfsWrite = 12,
    /// `DELETE /fs/<path>` VFS unlink (`svc-http -> svc-sh` IPC, requires valid session `sid`).
    VfsDelete = 13,
    /// `GET /vault` or `GET /vault/<key>` AEAD secret read (`svc-http -> svc-sh` IPC, requires valid session `sid`).
    VaultRead = 14,
    /// `PUT /vault/<key>`, `POST /vault/<key>`, `DELETE /vault/<key>` AEAD secret mutation (`svc-http -> svc-sh` IPC, requires valid session `sid`).
    VaultWrite = 15,
    /// `GET /guard` live Blue-Team security posture report (`svc-http`, public read-only).
    GuardQuery = 16,
    /// `POST /guard` security posture control (`svc-http -> svc-sh` IPC, requires valid session `sid`).
    GuardControl = 17,
    /// `GET /cron` scheduled periodic jobs query (`svc-http`, public read-only).
    CronQuery = 18,
    /// `POST /cron` scheduled periodic jobs mutation (`svc-http -> svc-sh` IPC, requires valid session `sid`).
    CronControl = 19,
    /// `POST /triad/rpc` authenticated Triad coordinator RPC (`svc-http -> svc-sh` IPC, requires HMAC proof).
    TriadRpc = 20,
    /// `GET /mem` authenticated Ring-0 heap, slab, and physical-frame telemetry (`svc-http`, requires valid session `sid`).
    HttpGetMemTelemetry = 21,
    /// `GET /audit` authenticated tamper-evident audit log export (`svc-http`, gated to `Auditor`/`Admin`).
    AuditRead = 22,
    /// `GET /metrics` authenticated OpenMetrics/Prometheus telemetry (`svc-http`, requires valid session `sid`).
    MetricsRead = 23,
    /// Multi-user account, group, credential, and RBAC administration (`svc-http -> svc-sh` IPC, `Admin`-only).
    UserAdmin = 24,
}

impl IpcOp {
    /// Returns `true` if this operation requires an authenticated session token (`sid`).
    pub const fn requires_session(self) -> bool {
        matches!(
            self,
            IpcOp::SessionWhoami
                | IpcOp::SessionLogout
                | IpcOp::HttpGetMemTelemetry
                | IpcOp::AuditRead
                | IpcOp::MetricsRead
                | IpcOp::UserAdmin
                | IpcOp::SqlMutate
                | IpcOp::ShellExec
                | IpcOp::UserElfExec
                | IpcOp::VfsWrite
                | IpcOp::VfsDelete
                | IpcOp::VaultRead
                | IpcOp::VaultWrite
                | IpcOp::GuardControl
                | IpcOp::CronControl
                | IpcOp::TriadRpc
        )
    }

    /// Target service that executes the operation (`svc-http`, `svc-sql`, or `svc-sh`).
    pub const fn target_service(self) -> ServiceId {
        match self {
            IpcOp::HttpGetStatus
            | IpcOp::HttpGetTelemetry
            | IpcOp::HttpGetDashboard
            | IpcOp::HttpGetMemTelemetry
            | IpcOp::AuditRead
            | IpcOp::MetricsRead
            | IpcOp::SessionLogin
            | IpcOp::SessionWhoami
            | IpcOp::SessionLogout
            | IpcOp::VfsRead
            | IpcOp::GuardQuery
            | IpcOp::CronQuery => ServiceId::Http,
            IpcOp::SqlQuery | IpcOp::SqlMutate => ServiceId::Sql,
            IpcOp::ShellExec
            | IpcOp::UserElfExec
            | IpcOp::VfsWrite
            | IpcOp::VfsDelete
            | IpcOp::VaultRead
            | IpcOp::VaultWrite
            | IpcOp::GuardControl
            | IpcOp::CronControl
            | IpcOp::TriadRpc
            | IpcOp::UserAdmin => ServiceId::Shell,
        }
    }

    /// Primary syscall exercised by the target service when handling this operation.
    pub const fn target_syscall(self) -> SvcSyscall {
        match self {
            IpcOp::HttpGetStatus
            | IpcOp::HttpGetTelemetry
            | IpcOp::HttpGetDashboard
            | IpcOp::HttpGetMemTelemetry
            | IpcOp::AuditRead
            | IpcOp::MetricsRead
            | IpcOp::SessionLogin
            | IpcOp::SessionWhoami
            | IpcOp::SessionLogout
            | IpcOp::VfsRead
            | IpcOp::GuardQuery
            | IpcOp::CronQuery => SvcSyscall::NetIo,
            IpcOp::SqlQuery | IpcOp::SqlMutate => SvcSyscall::StorageIo,
            IpcOp::ShellExec
            | IpcOp::UserElfExec
            | IpcOp::GuardControl
            | IpcOp::CronControl
            | IpcOp::TriadRpc => SvcSyscall::Exec,
            IpcOp::VfsWrite
            | IpcOp::VfsDelete
            | IpcOp::VaultRead
            | IpcOp::VaultWrite
            | IpcOp::UserAdmin => SvcSyscall::Open,
        }
    }
}

/// Fault / refusal codes returned by [`ServiceSupervisor`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ServiceError {
    /// Target service is not loaded because the active [`NodeRole`] disables it (`503` / `ENOSYS`).
    RoleDisabled,
    /// Endpoint requires an authenticated session token (`sid`) (`401 Unauthorized`).
    Unauthenticated,
    /// Caller is authenticated, but their RBAC [`crate::rbac::Role`] lacks permission for this operation (`403 Forbidden`).
    Forbidden,
    /// Service attempted an operation outside its declared `cap_mask` (`403` / `EPERM`).
    CapabilityDenied,
    /// Service attempted a syscall blocked by its eBPF Seccomp allowlist (`403` / `EACCES`).
    SeccompDenied,
    /// Service ELF64 image failed IMA SHA-256 verification (`EPERM`).
    ImaVerificationFailed,
    /// Service KPTI user page table failed kernel/cross-service isolation validation (`EFAULT`).
    KptiIsolationFailed,
    /// Service eBPF handler trapped or corrupted its stack canary (`EFAULT`).
    SandboxTrap,
    /// Incoming request path (`> 64` bytes) or body (`> 2048` bytes) exceeds [`IpcMailbox`] capacity (`413` / `E2BIG`).
    PayloadTooLarge,
    /// Incoming request path or body failed lexical pre-filter validation (`400 Bad Request` / `EINVAL`).
    BadRequest,
}

/// Bounded zero-allocation IPC message recorded on the kernel [`IpcBus`].
#[derive(Copy, Clone, Debug)]
pub struct IpcMessage {
    /// Monotonic IPC sequence number.
    pub seq: u64,
    /// Sender service.
    pub src: ServiceId,
    /// Destination service.
    pub dst: ServiceId,
    /// Mediated operation code.
    pub op: IpcOp,
    /// Whether the caller presented a verified session proof.
    pub session_verified: bool,
}

impl IpcMessage {
    /// Empty IPC message slot.
    pub const fn empty() -> Self {
        Self {
            seq: 0,
            src: ServiceId::Http,
            dst: ServiceId::Http,
            op: IpcOp::HttpGetStatus,
            session_verified: false,
        }
    }
}

/// Byte length of each service's diversified x86-64 `CPL=3` machine-code stub
/// (`mov eax, cs; mov rsi, rax; mov rax, [rsp-0x20]; mov rdx, rax; xor rdx, salt32; mov [rsp-0x18], rdx; mov edi, 2; int 0x80`).
pub const SVC_RING3_STUB_LEN: usize = 32;
/// Maximum byte length of a staged request path inside [`IpcMailbox`].
pub const IPC_MAILBOX_PATH_CAP: usize = 64;
/// Maximum byte length of a staged request body inside [`IpcMailbox`].
pub const IPC_MAILBOX_BODY_CAP: usize = 2048;

/// SQL statement verb classified inside the isolated `svc-sql` Ring-3 (`CPL=3`)
/// user-space parser before the Ring-0 [`crate::sql::SqlDb`] engine is invoked.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Ring3SqlVerb {
    /// Non-SQL operation (`svc-http` or `svc-sh`).
    None = 0,
    /// `SELECT ...` read-only query.
    Select = 1,
    /// `INSERT INTO ...` row insertion.
    Insert = 2,
    /// `UPDATE ... SET ...` row mutation.
    Update = 3,
    /// `DELETE FROM ...` row deletion.
    Delete = 4,
    /// `CREATE TABLE ...` or `CREATE INDEX ...` schema mutation.
    Create = 5,
    /// `DROP TABLE ...` or `DROP INDEX ...` schema mutation.
    Drop = 6,
    /// `BEGIN` transaction start.
    Begin = 7,
    /// `COMMIT` transaction commit.
    Commit = 8,
    /// `ROLLBACK` transaction abort.
    Rollback = 9,
    /// `.tables`, `SHOW TABLES`, `.schema`, or `DESCRIBE` read-only introspection.
    Meta = 10,
    /// `ALTER TABLE ...` schema mutation.
    Alter = 11,
    /// `EXPLAIN ...` read-only query plan introspection.
    Explain = 12,
    /// Unrecognized SQL verb (treated conservatively as mutating).
    Unknown = 255,
}

/// Output produced by [`ServiceSupervisor::parse_and_validate_ring3_mailbox`]
/// after scanning, tokenizing, and validating a staged [`IpcMailbox`] request
/// inside the target service's isolated Ring-3 (`CPL=3`, `PTE_U`) user address space.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ring3ParseSummary {
    /// Target service that executed the user-space parser (`Http`, `Sql`, or `Shell`).
    pub service: ServiceId,
    /// Canonical user-space virtual address (`0x0041_0000`, `0x0042_0000`, or `0x0043_0000`)
    /// verified in the service's KPTI `user_l4` page table.
    pub user_va: u64,
    /// Number of lexical tokens parsed in Ring-3 user space.
    pub token_count: u8,
    /// Classified SQL verb when `service == ServiceId::Sql` (or [`Ring3SqlVerb::None`]).
    pub sql_verb: Ring3SqlVerb,
    /// Whether the Ring-3 parser classified the request as state-mutating.
    pub is_mutating: bool,
    /// Seeded 64-bit structural digest produced by executing the service's diversified
    /// Ring-3 parser (`variant_seed`-dependent) over the staged mailbox buffers.
    pub parser_digest: u64,
}

/// Per-service IPC & hardware execution mailbox.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IpcMailbox {
    /// Monotonic count of IPC/endpoint requests delivered to this service's mailbox.
    pub req_seq: u64,
    /// Last [`IpcOp`] discriminant delivered to this service (`0` when idle).
    pub last_op: u8,
    /// Last HTTP/IPC status code produced by this service's mailbox handler (`200`, `201`, `403`, `404`, `500`).
    pub last_status: u16,
    /// Last response payload byte length produced by this service's mailbox handler.
    pub last_resp_len: u16,
    /// Per-service 32-bit mailbox canary verified across hardware `CPL=3` mailbox transitions.
    pub canary: u32,
    /// Last 64-bit response tag returned by this service's ELF64 handler.
    pub resp_tag: u64,
    /// Number of populated user-mode entries verified in the serialized x86-64 PML4 (`x86_pml4::serialize_into`).
    pub pml4_entries: usize,
    /// Count of hardware Ring-3 (`CPL=3`, `CS=0x23`) executions completed via `iretq` -> `int 0x80`.
    pub cpl3_runs: u64,
    /// Count of staged requests scanned, tokenized, and validated in Ring-3 user space.
    pub ring3_parsed_runs: u64,
    /// Count of malformed or adversarial requests rejected by the Ring-3 user-space parser before Ring-0 execution.
    pub ring3_parser_rejects: u64,
    /// Lexical token count extracted by the Ring-3 user-space parser on the last validated request.
    pub last_token_count: u8,
    /// Seeded 64-bit structural digest computed by the diversified Ring-3 parser on the last validated request.
    pub last_parser_digest: u64,
    /// Staged request path byte length (`0..=IPC_MAILBOX_PATH_CAP`).
    pub req_path_len: u8,
    /// Staged request body byte length (`0..=IPC_MAILBOX_BODY_CAP`).
    pub req_body_len: u16,
    /// Staged request path buffer delivered into this service's mailbox.
    pub req_path: [u8; IPC_MAILBOX_PATH_CAP],
    /// Staged request body buffer delivered into this service's mailbox.
    pub req_body: [u8; IPC_MAILBOX_BODY_CAP],
}

impl IpcMailbox {
    /// Construct a zeroed service mailbox.
    pub const fn empty() -> Self {
        Self {
            req_seq: 0,
            last_op: 0,
            last_status: 0,
            last_resp_len: 0,
            canary: 0,
            resp_tag: 0,
            pml4_entries: 0,
            cpl3_runs: 0,
            ring3_parsed_runs: 0,
            ring3_parser_rejects: 0,
            last_token_count: 0,
            last_parser_digest: 0,
            req_path_len: 0,
            req_body_len: 0,
            req_path: [0u8; IPC_MAILBOX_PATH_CAP],
            req_body: [0u8; IPC_MAILBOX_BODY_CAP],
        }
    }
}

/// Per-service runtime descriptor managed by [`ServiceSupervisor`].
#[derive(Copy, Clone, Debug)]
pub struct ServiceSlot {
    /// Service identifier (`Http`, `Sql`, `Shell`).
    pub id: ServiceId,
    /// Current lifecycle state (`Unloaded`, `Running`, `Faulted`).
    pub state: ServiceState,
    /// Deny-by-default security policy enforced by the kernel.
    pub policy: ServicePolicy,
    /// Active binary diversification seed used to synthesize `elf_image` and `ring3_code`.
    pub variant_seed: u64,
    /// Number of times this service's ELF binary has been rotated in place without rebooting.
    pub rotations: u64,
    /// Number of automatic supervisor restarts after faults/crashes.
    pub restarts: u64,
    /// Total mediated requests served by this service.
    pub requests_served: u64,
    /// Total policy violations (capability/seccomp/auth refusals) recorded against this service.
    pub policy_denials: u64,
    /// Whether KPTI user page table isolation is currently verified for this service.
    pub kpti_isolated: bool,
    /// Live per-service KPTI user page table (`UserL4`) isolating this service's address space.
    pub user_l4: PageTable<8>,
    /// Per-service IPC & hardware execution mailbox.
    pub mailbox: IpcMailbox,
    /// Diversified x86-64 Ring-3 (`CPL=3`) machine-code stub executed via `iretq` -> `int 0x80`.
    pub ring3_code: [u8; SVC_RING3_STUB_LEN],
    /// Expected `RDX` (`arg0`) syscall argument produced when `ring3_code` executes at `CPL=3`.
    pub ring3_expected_arg0: u64,
    /// SHA-256 digest of the currently loaded ELF64 binary (`[0; 32]` when `Unloaded`).
    pub elf_sha256: [u8; DURABLE_DIGEST_LEN],
    /// Valid byte length of `elf_image` (`0` when `Unloaded`).
    pub elf_len: usize,
    /// In-memory ELF64 service binary (`[0; 256]` when `Unloaded` to minimize memory footprint).
    pub elf_image: [u8; SVC_ELF_CAP],
    /// Armed one-shot Ring-3 (`CPL=3`) `#UD` fault injection flag for live supervisor containment proofs.
    pub inject_ring3_fault_once: bool,
}

impl ServiceSlot {
    /// Construct an unloaded service slot for `id`.
    pub const fn empty(id: ServiceId) -> Self {
        Self {
            id,
            state: ServiceState::Unloaded,
            policy: id.policy(),
            variant_seed: 0,
            rotations: 0,
            restarts: 0,
            requests_served: 0,
            policy_denials: 0,
            kpti_isolated: false,
            user_l4: PageTable::new(),
            mailbox: IpcMailbox::empty(),
            ring3_code: [0u8; SVC_RING3_STUB_LEN],
            ring3_expected_arg0: 0,
            elf_sha256: [0u8; DURABLE_DIGEST_LEN],
            elf_len: 0,
            elf_image: [0u8; SVC_ELF_CAP],
            inject_ring3_fault_once: false,
        }
    }
}

/// Derive a deterministic per-node AND per-boot 64-bit base seed from a 256-bit `seal_key`
/// and monotonic `boot_gen` counter so both distinct nodes and reboots of the same node
/// start with fresh service ELF variants (`svc-http`, `svc-sql`, `svc-sh`).
pub fn derive_service_base_seed_for_boot(
    seal_key: &[u8; DURABLE_DIGEST_LEN],
    boot_gen: u64,
) -> u64 {
    let mut label = [0u8; 35];
    let prefix = b"cuttle-svc-variant-seed-v1:";
    label[..27].copy_from_slice(prefix);
    label[27..35].copy_from_slice(&boot_gen.to_le_bytes());
    let mut dig = [0u8; DURABLE_DIGEST_LEN];
    seal_bytes_keyed(seal_key, &label, &mut dig);
    let raw = u64::from_le_bytes([
        dig[0], dig[1], dig[2], dig[3], dig[4], dig[5], dig[6], dig[7],
    ]);
    crate::durable_seal::zeroize_secret_bytes(&mut dig);
    if raw == 0 {
        1
    } else {
        raw
    }
}

/// Derive a deterministic per-node 64-bit base seed from a 256-bit `seal_key` (boot generation 1).
pub fn derive_service_base_seed(seal_key: &[u8; DURABLE_DIGEST_LEN]) -> u64 {
    derive_service_base_seed_for_boot(seal_key, 1)
}

/// Maximum machine-code capacity for the position-independent `CPL=3` mailbox sanitizer & FNV-1a worker.
pub const SVC_RING3_WORKER_CAP: usize = 512;

/// Verdict returned by hardware `CPL=3` execution of the synthesized Ring-3 mailbox sanitizer worker.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Ring3MailboxHwVerdict {
    /// Request path, control-byte rules, and mailbox canaries passed at `CPL=3`, returning 64-bit FNV-1a hash.
    Ok(u64),
    /// Request path failed `CPL=3` structural or `..` traversal validation (`verdict == 2`).
    RejectedPath,
    /// Request body contained forbidden NUL or ASCII control bytes at `CPL=3` (`verdict == 3`).
    RejectedBody,
    /// Hardware Ring-3 worker faulted (`#UD`/`#PF`/`#GP`), mismatched canaries, or was preempted (`0x40`).
    FaultedOrPreempted,
}

/// Hardware Ring-3 (`CPL=3`) mailbox sanitizer & FNV-1a worker callback:
/// `fn(service_id, worker_code, canary, strict_vfs, path, body, expected_fnv1a) -> Ring3MailboxHwVerdict`.
pub type Ring3MailboxHwHook =
    fn(ServiceId, &[u8], u32, bool, &[u8], &[u8], u64) -> Ring3MailboxHwVerdict;

/// Hardware Ring-3 (`CPL=3`, `CS=0x23`/`SS=0x1B`, `PTE_U` user page) execution callback:
/// `fn(ring3_code, mailbox_req_word, expected_arg0) -> bool`.
pub type Ring3HwHook = fn(&[u8; SVC_RING3_STUB_LEN], u64, u64) -> bool;

/// Capability-aware hardware Ring-3 (`CPL=3`) execution callback:
/// `fn(service_id, ring3_code, mailbox_req_word, expected_arg0, service_cap_mask) -> bool`.
pub type Ring3CapHwHook = fn(ServiceId, &[u8; SVC_RING3_STUB_LEN], u64, u64, u64) -> bool;

/// Ring-3 Service Init / Supervisor, KPTI Loader, IPC Bus, and Policy Enforcer.
#[derive(Copy, Clone, Debug)]
pub struct ServiceSupervisor {
    /// Active appliance role profile (`Wfe`, `Sql`, `Shell`, or `Full`).
    pub role: NodeRole,
    /// Per-node base seed used to derive per-service variant seeds when booting or enabling services.
    pub base_seed: u64,
    /// Per-service runtime slots (`svc-http`, `svc-sql`, `svc-sh`).
    pub services: [ServiceSlot; SERVICE_COUNT],
    /// Rolling TPM 2.0 `PCR-10` service measurement register (`SHA256(svc_pcr10 || elf_sha256)`).
    pub svc_pcr10: [u8; DURABLE_DIGEST_LEN],
    /// Total service binary measurements extended into `svc_pcr10`.
    pub svc_measurements: u64,
    /// Bounded circular IPC message ring.
    pub ipc_ring: [IpcMessage; IPC_RING_CAP],
    /// Write cursor into `ipc_ring`.
    pub ipc_head: usize,
    /// Monotonic count of inter-service IPC messages mediated by the kernel.
    pub ipc_total: u64,
    /// Optional bare-metal hardware Ring-3 (`CPL=3`) execution callback invoked on every mediated endpoint.
    pub ring3_hw_hook: Option<Ring3HwHook>,
    /// Optional capability-aware hardware Ring-3 (`CPL=3`) execution callback receiving `(ServiceId, code, req, exp, cap_mask)`.
    pub ring3_cap_hw_hook: Option<Ring3CapHwHook>,
    /// Optional bare-metal hardware Ring-3 (`CPL=3`) mailbox sanitizer & FNV-1a worker callback.
    pub ring3_mailbox_hw_hook: Option<Ring3MailboxHwHook>,
}

impl ServiceSupervisor {
    /// Construct an unseeded supervisor suitable for `const` static initialization.
    pub const fn empty() -> Self {
        Self {
            role: NodeRole::Full,
            base_seed: 1,
            services: [
                ServiceSlot::empty(ServiceId::Http),
                ServiceSlot::empty(ServiceId::Sql),
                ServiceSlot::empty(ServiceId::Shell),
            ],
            svc_pcr10: [0u8; DURABLE_DIGEST_LEN],
            svc_measurements: 0,
            ipc_ring: [IpcMessage::empty(); IPC_RING_CAP],
            ipc_head: 0,
            ipc_total: 0,
            ring3_hw_hook: None,
            ring3_cap_hw_hook: None,
            ring3_mailbox_hw_hook: None,
        }
    }

    /// Register a bare-metal hardware Ring-3 (`CPL=3`) execution callback so every
    /// mediated service request executes the service's diversified x86-64 machine-code
    /// stub at hardware `CPL=3` via `iretq` -> `int 0x80` on `TSS.RSP0`.
    pub fn set_ring3_hw_hook(&mut self, hook: Ring3HwHook) {
        self.ring3_hw_hook = Some(hook);
    }

    /// Register a capability-aware hardware Ring-3 (`CPL=3`) execution callback receiving
    /// `(service_id, ring3_code, mailbox_req_word, expected_arg0, service_cap_mask)`.
    pub fn set_ring3_cap_hw_hook(&mut self, hook: Ring3CapHwHook) {
        self.ring3_cap_hw_hook = Some(hook);
    }

    /// Register a bare-metal hardware Ring-3 (`CPL=3`) mailbox sanitizer & FNV-1a worker callback.
    pub fn set_ring3_mailbox_hw_hook(&mut self, hook: Ring3MailboxHwHook) {
        self.ring3_mailbox_hw_hook = Some(hook);
    }

    /// Arm a one-shot Ring-3 (`CPL=3`) illegal-instruction (`ud2`) fault on `svc`'s next mailbox
    /// sanitizer run to prove live hardware trap containment (`Faulted`) and supervisor auto-restart.
    pub fn arm_ring3_fault_injection_once(&mut self, svc: ServiceId) {
        self.services[svc.index()].inject_ring3_fault_once = true;
    }

    /// Derive a per-service variant seed from the node's `base_seed` and `svc`.
    #[inline]
    pub const fn derive_slot_seed(&self, svc: ServiceId) -> u64 {
        let idx = (svc.index() as u64) + 1;
        let mixed = self
            .base_seed
            .wrapping_add(idx.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            ^ idx.wrapping_mul(0x517C_C1B7_2722_0A95);
        if mixed == 0 {
            idx
        } else {
            mixed
        }
    }

    /// Initialize and start all services permitted by `role` with initial `base_seed`.
    pub fn init_role(&mut self, role: NodeRole, base_seed: u64) {
        self.role = role;
        self.base_seed = if base_seed == 0 { 1 } else { base_seed };
        let mut i = 0usize;
        while i < SERVICE_COUNT {
            let svc = ServiceId::ALL[i];
            if role.allows(svc) {
                let seed = self.derive_slot_seed(svc);
                let _ = self.load_and_verify_service(svc, seed, false);
            } else {
                self.unload_service(svc);
            }
            i += 1;
        }
    }

    /// Switch the node's role profile at runtime, immediately unloading any disallowed
    /// service ELFs (zeroing their memory pages and KPTI mappings) and loading any newly
    /// enabled service ELFs using the node's per-service seed.
    pub fn set_role<const N: usize>(&mut self, role: NodeRole, audit: &mut AuditLogImpl<N>) {
        self.role = role;
        let mut i = 0usize;
        while i < SERVICE_COUNT {
            let svc = ServiceId::ALL[i];
            if role.allows(svc) {
                if self.services[i].state != ServiceState::Running {
                    let seed = if self.services[i].variant_seed == 0 {
                        self.derive_slot_seed(svc)
                    } else {
                        self.services[i].variant_seed
                    };
                    let _ = self.load_and_verify_service(svc, seed, false);
                }
            } else {
                self.unload_service(svc);
            }
            i += 1;
        }
        record_svc_audit(audit, 40, AuditVerdict::Allowed, b"svc:role:updated");
    }

    /// Unload a service from memory and clear its ELF image, Ring-3 stub, and live KPTI page table.
    fn unload_service(&mut self, svc: ServiceId) {
        let idx = svc.index();
        self.services[idx].state = ServiceState::Unloaded;
        self.services[idx].kpti_isolated = false;
        self.services[idx].user_l4 = PageTable::new();
        self.services[idx].mailbox = IpcMailbox::empty();
        self.services[idx].ring3_code = [0u8; SVC_RING3_STUB_LEN];
        self.services[idx].ring3_expected_arg0 = 0;
        self.services[idx].elf_sha256 = [0u8; DURABLE_DIGEST_LEN];
        self.services[idx].elf_len = 0;
        self.services[idx].elf_image = [0u8; SVC_ELF_CAP];
    }

    /// Synthesize, IMA-hash, ELF64-parse, KPTI-isolate, and TPM `PCR-10`-extend a service binary.
    fn load_and_verify_service(
        &mut self,
        svc: ServiceId,
        variant_seed: u64,
        is_rotation: bool,
    ) -> Result<(), ServiceError> {
        if !self.role.allows(svc) {
            self.unload_service(svc);
            return Err(ServiceError::RoleDisabled);
        }
        let idx = svc.index();
        let mut img = [0u8; SVC_ELF_CAP];
        let elf_len = build_service_elf(svc, variant_seed, &mut img);
        if elf_len == 0 {
            return Err(ServiceError::ImaVerificationFailed);
        }

        // 1. Compute IMA SHA-256 binary measurement digest.
        let mut bin_dig = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes(&img[..elf_len], &mut bin_dig);

        // 2. Parse and validate ELF64 header and PT_LOAD segment.
        let hdr = Elf64Impl::parse_header(&img[..elf_len])
            .map_err(|_| ServiceError::ImaVerificationFailed)?;
        if hdr.entry != svc.user_va_base() {
            return Err(ServiceError::KptiIsolationFailed);
        }
        let mut phdrs = [ElfPhdr {
            ptype: 0,
            flags: 0,
            offset: 0,
            vaddr: 0,
            filesz: 0,
            memsz: 0,
            align: 0,
        }; ELF_MAX_PHDRS];
        let ph_count = Elf64Impl::load_phdrs(&img[..elf_len], &hdr, &mut phdrs)
            .map_err(|_| ServiceError::ImaVerificationFailed)?;
        if ph_count < 1 || phdrs[0].ptype != ELF_PT_LOAD || phdrs[0].vaddr != svc.user_va_base() {
            return Err(ServiceError::KptiIsolationFailed);
        }

        // 3. Build and validate the service's live KPTI user page table (`user_l4`) and
        //    serialize it via `kpti::x86_pml4::serialize_into` to verify hardware x86-64 PML4 layout:
        //    - Maps KPTI_TRAMPOLINE_VIRT and ONLY this service's user_va_base.
        //    - Excludes KERNEL_SECRET_VA AND excludes all peer services' virtual addresses!
        let user_l4 = build_service_user_l4(svc);
        if !verify_service_kpti_isolation(&user_l4, svc) {
            return Err(ServiceError::KptiIsolationFailed);
        }

        // 4. Synthesize the service's diversified x86-64 Ring-3 (`CPL=3`) machine-code stub.
        let (ring3_code, ring3_expected_arg0) = build_service_ring3_stub(svc, variant_seed);

        // 5. Build and verify TCG TPM 2.0 PCR-10 Extend command and update svc_pcr10.
        let mut tpm_cmd = [0u8; TPM_MAX_CMD_LEN];
        let tpm_len = TpmImpl::build_pcr_extend(&mut tpm_cmd, 10, TPM_ALG_SHA256, &bin_dig)
            .map_err(|_| ServiceError::ImaVerificationFailed)?;
        if tpm_len != TPM_MAX_CMD_LEN || tpm_cmd[0] != 0x80 || tpm_cmd[1] != 0x02 {
            return Err(ServiceError::ImaVerificationFailed);
        }
        let mut pcr_concat = [0u8; DURABLE_DIGEST_LEN * 2];
        pcr_concat[..DURABLE_DIGEST_LEN].copy_from_slice(&self.svc_pcr10);
        pcr_concat[DURABLE_DIGEST_LEN..].copy_from_slice(&bin_dig);
        let mut next_pcr = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes(&pcr_concat, &mut next_pcr);
        self.svc_pcr10 = next_pcr;
        self.svc_measurements = self.svc_measurements.wrapping_add(1);

        // 6. Commit verified service binary, Ring-3 stub, and live user_l4 page table into the supervisor slot.
        let slot = &mut self.services[idx];
        slot.state = ServiceState::Running;
        slot.policy = svc.policy();
        slot.variant_seed = variant_seed;
        if is_rotation {
            slot.rotations = slot.rotations.wrapping_add(1);
        }
        slot.user_l4 = user_l4;
        slot.kpti_isolated = true;
        slot.mailbox.pml4_entries = slot.user_l4.len();
        let raw_canary = ((variant_seed as u32).wrapping_mul(0x9E37_79B9)) ^ 0xA55A_3C3C;
        slot.mailbox.canary = if raw_canary == 0 {
            0xA55A_3C3D
        } else {
            raw_canary
        };
        slot.ring3_code = ring3_code;
        slot.ring3_expected_arg0 = ring3_expected_arg0;
        slot.elf_sha256 = bin_dig;
        slot.elf_len = elf_len;
        slot.elf_image = img;
        Ok(())
    }

    /// Independently re-morph, reload, and re-attest a single Ring-3 service ELF binary in place
    /// without rebooting the kernel or disrupting peer services.
    pub fn rotate_service<const N: usize>(
        &mut self,
        svc: ServiceId,
        new_seed: u64,
        audit: &mut AuditLogImpl<N>,
    ) -> Result<[u8; DURABLE_DIGEST_LEN], ServiceError> {
        if !self.role.allows(svc) {
            self.services[svc.index()].policy_denials =
                self.services[svc.index()].policy_denials.wrapping_add(1);
            record_svc_audit(audit, 41, AuditVerdict::Denied, b"svc:rotate:role-disabled");
            return Err(ServiceError::RoleDisabled);
        }
        let effective_seed = if new_seed == self.services[svc.index()].variant_seed {
            new_seed.wrapping_add(0xA5A5_5A5A)
        } else {
            new_seed
        };
        self.load_and_verify_service(svc, effective_seed, true)?;
        let msg: &[u8] = match svc {
            ServiceId::Http => b"svc:rotate:svc-http",
            ServiceId::Sql => b"svc:rotate:svc-sql",
            ServiceId::Shell => b"svc:rotate:svc-sh",
        };
        record_svc_audit(audit, 41, AuditVerdict::Allowed, msg);
        Ok(self.services[svc.index()].elf_sha256)
    }

    /// Inject a simulated service crash/fault into `svc` so supervisor auto-restart can be verified.
    pub fn simulate_crash<const N: usize>(
        &mut self,
        svc: ServiceId,
        audit: &mut AuditLogImpl<N>,
    ) -> Result<(), ServiceError> {
        let idx = svc.index();
        if !self.role.allows(svc) || self.services[idx].state == ServiceState::Unloaded {
            return Err(ServiceError::RoleDisabled);
        }
        self.services[idx].state = ServiceState::Faulted;
        record_svc_audit(audit, 42, AuditVerdict::Error, b"svc:supervisor:fault");
        Ok(())
    }

    /// Ensure `svc` is running; if it is in [`ServiceState::Faulted`], automatically restart it
    /// from its verified ELF64 image and log the recovery to `audit`.
    pub fn ensure_running<const N: usize>(
        &mut self,
        svc: ServiceId,
        audit: &mut AuditLogImpl<N>,
    ) -> Result<(), ServiceError> {
        let idx = svc.index();
        if !self.role.allows(svc) || self.services[idx].state == ServiceState::Unloaded {
            self.services[idx].policy_denials =
                self.services[idx].policy_denials.wrapping_add(1);
            record_svc_audit(audit, 43, AuditVerdict::Denied, b"svc:error:role-unloaded");
            return Err(ServiceError::RoleDisabled);
        }
        if self.services[idx].state == ServiceState::Faulted {
            let seed = self.services[idx].variant_seed;
            self.load_and_verify_service(svc, seed, false)?;
            self.services[idx].restarts = self.services[idx].restarts.wrapping_add(1);
            record_svc_audit(audit, 43, AuditVerdict::Allowed, b"svc:supervisor:restart");
        }
        Ok(())
    }

    /// Mediate a direct syscall from `svc`, enforcing its deny-by-default capability mask,
    /// eBPF Seccomp syscall allowlist, IMA binary integrity, and live KPTI `user_l4` isolation.
    pub fn mediate_syscall<const N: usize>(
        &mut self,
        svc: ServiceId,
        sys: SvcSyscall,
        audit: &mut AuditLogImpl<N>,
    ) -> Result<(), ServiceError> {
        self.ensure_running(svc, audit)?;
        let idx = svc.index();
        let policy = self.services[idx].policy;

        // 1. Enforce eBPF Seccomp per-service syscall allowlist (deny-by-default).
        if !policy.allows_syscall(sys) {
            self.services[idx].policy_denials =
                self.services[idx].policy_denials.wrapping_add(1);
            record_svc_audit(audit, 44, AuditVerdict::Denied, b"svc:seccomp:denied");
            return Err(ServiceError::SeccompDenied);
        }

        // 2. Enforce per-service capability mask (deny-by-default).
        let req_cap = sys.required_cap();
        if req_cap != 0 && !policy.allows_cap(req_cap) {
            self.services[idx].policy_denials =
                self.services[idx].policy_denials.wrapping_add(1);
            record_svc_audit(audit, 44, AuditVerdict::Denied, b"svc:cap:denied");
            return Err(ServiceError::CapabilityDenied);
        }

        // 3. Verify live ELF64 IMA digest in constant time before running handler code.
        let elf_len = self.services[idx].elf_len;
        if elf_len == 0
            || !seal_matches(
                &self.services[idx].elf_image[..elf_len],
                &self.services[idx].elf_sha256,
            )
        {
            self.services[idx].policy_denials =
                self.services[idx].policy_denials.wrapping_add(1);
            record_svc_audit(audit, 44, AuditVerdict::Denied, b"svc:ima:tampered");
            return Err(ServiceError::ImaVerificationFailed);
        }

        // 4. Validate the service's actual live `user_l4` page table against KPTI invariants.
        if !self.services[idx].kpti_isolated
            || !verify_service_kpti_isolation(&self.services[idx].user_l4, svc)
        {
            self.services[idx].kpti_isolated = false;
            self.services[idx].policy_denials =
                self.services[idx].policy_denials.wrapping_add(1);
            record_svc_audit(audit, 44, AuditVerdict::Denied, b"svc:kpti:violation");
            return Err(ServiceError::KptiIsolationFailed);
        }
        Ok(())
    }

    /// Check role availability (`RoleDisabled`), session credentials (`Unauthenticated`),
    /// and RBAC role authorization (`Forbidden`) before staging or pre-filtering an incoming
    /// mailbox request:
    ///
    /// 1. Verifies that the entry service (`svc-http` for network requests) and target service
    ///    (`svc-http`, `svc-sql`, or `svc-sh`) are provisioned under the current [`NodeRole`]
    ///    (returning [`ServiceError::RoleDisabled`] -> `503` if disabled by role).
    /// 2. Enforces the standing endpoint credential gate (`op.requires_session() => session_verified`,
    ///    returning [`ServiceError::Unauthenticated`] -> `401` if missing).
    /// 3. Enforces RBAC role authorization (`role.allows(op)`, returning
    ///    [`ServiceError::Forbidden`] -> `403` when authenticated with an insufficient role).
    pub fn check_endpoint_access_with_role<const N: usize>(
        &mut self,
        op: IpcOp,
        role: Option<crate::rbac::Role>,
        via_http_gateway: bool,
        session_verified: bool,
        audit: &mut AuditLogImpl<N>,
    ) -> Result<(), ServiceError> {
        let target = op.target_service();

        // 1. Check role availability first so requests to services disabled by the node's role
        //    always return `RoleDisabled` (503) rather than misleading `Unauthenticated` (401).
        if via_http_gateway {
            let http_idx = ServiceId::Http.index();
            if !self.role.allows(ServiceId::Http)
                || self.services[http_idx].state == ServiceState::Unloaded
            {
                self.services[http_idx].policy_denials =
                    self.services[http_idx].policy_denials.wrapping_add(1);
                record_svc_audit(audit, 43, AuditVerdict::Denied, b"svc:error:role-unloaded");
                return Err(ServiceError::RoleDisabled);
            }
        }
        let target_idx = target.index();
        if !self.role.allows(target) || self.services[target_idx].state == ServiceState::Unloaded {
            self.services[target_idx].policy_denials =
                self.services[target_idx].policy_denials.wrapping_add(1);
            record_svc_audit(audit, 43, AuditVerdict::Denied, b"svc:error:role-unloaded");
            return Err(ServiceError::RoleDisabled);
        }

        // 2. Standing Rule (Step 6): Refuse unauthenticated calls to credentialed endpoints BEFORE touching service state.
        if op.requires_session() && (!session_verified || role.is_none()) {
            self.services[target_idx].policy_denials =
                self.services[target_idx].policy_denials.wrapping_add(1);
            record_svc_audit(audit, 45, AuditVerdict::Denied, b"svc:auth:unauthenticated");
            return Err(ServiceError::Unauthenticated);
        }

        // 3. Enterprise RBAC role authorization check (`403 Forbidden`).
        if let Some(caller_role) = role
            && !caller_role.allows(op)
        {
            self.services[target_idx].policy_denials =
                self.services[target_idx].policy_denials.wrapping_add(1);
            record_svc_audit(audit, 45, AuditVerdict::Denied, b"svc:rbac:forbidden");
            return Err(ServiceError::Forbidden);
        }

        Ok(())
    }

    /// Check role availability (`RoleDisabled`) and session credential requirements (`Unauthenticated`)
    /// before staging or pre-filtering an incoming mailbox request.
    ///
    /// Legacy wrapper delegating to [`ServiceSupervisor::check_endpoint_access_with_role`]
    /// with `Role::Admin` when `session_verified` is `true`.
    pub fn check_endpoint_access<const N: usize>(
        &mut self,
        op: IpcOp,
        via_http_gateway: bool,
        session_verified: bool,
        audit: &mut AuditLogImpl<N>,
    ) -> Result<(), ServiceError> {
        let role = if session_verified {
            Some(crate::rbac::Role::Admin)
        } else {
            None
        };
        self.check_endpoint_access_with_role(op, role, via_http_gateway, session_verified, audit)
    }

    /// Mediate an external HTTP/TCP/TLS endpoint or service entry point with explicit RBAC [`crate::rbac::Role`] enforcement.
    pub fn mediate_endpoint_with_role<const N: usize>(
        &mut self,
        op: IpcOp,
        role: Option<crate::rbac::Role>,
        via_http_gateway: bool,
        session_verified: bool,
        audit: &mut AuditLogImpl<N>,
    ) -> Result<u64, ServiceError> {
        let target = op.target_service();
        let target_idx = target.index();
        self.check_endpoint_access_with_role(op, role, via_http_gateway, session_verified, audit)?;

        // 3. When arriving over HTTP/HTTPS, `svc-http` must be loaded and allowed `NetIo`.
        if via_http_gateway {
            self.mediate_syscall(ServiceId::Http, SvcSyscall::NetIo, audit)?;
            if target != ServiceId::Http {
                // `svc-http` must use IPC (`SvcSyscall::IpcSend` + `SVC_CAP_IPC`) to talk to `svc-sql` or `svc-sh`.
                self.mediate_syscall(ServiceId::Http, SvcSyscall::IpcSend, audit)?;
                self.mediate_syscall(target, SvcSyscall::IpcSend, audit)?;
                self.ipc_total = self.ipc_total.wrapping_add(1);
                let msg = IpcMessage {
                    seq: self.ipc_total,
                    src: ServiceId::Http,
                    dst: target,
                    op,
                    session_verified,
                };
                self.ipc_ring[self.ipc_head % IPC_RING_CAP] = msg;
                self.ipc_head = (self.ipc_head + 1) % IPC_RING_CAP;
                self.services[ServiceId::Http.index()].requests_served =
                    self.services[ServiceId::Http.index()]
                        .requests_served
                        .wrapping_add(1);
            }
        }

        // 4. Mediate the target service's syscall & capability policy.
        let sys = op.target_syscall();
        self.mediate_syscall(target, sys, audit)?;

        // 5. Execute the target service's loaded ELF64 eBPF handler inside an in-stack canary frame
        //    and, when a bare-metal hardware Ring-3 (`CPL=3`) hook is registered, execute the target
        //    service's diversified x86-64 machine-code stub at hardware `CPL=3` (`iretq` -> `int 0x80`).
        let ret = self.execute_service_elf(target, op as u64)?;
        if self.ring3_cap_hw_hook.is_some() || self.ring3_hw_hook.is_some() {
            let code = self.services[target_idx].ring3_code;
            let expected_arg0 = self.services[target_idx].ring3_expected_arg0;
            let cap_mask = self.services[target_idx].policy.cap_mask;
            let next_seq = self.services[target_idx].mailbox.req_seq.wrapping_add(1);
            let mb_req = ((self.services[target_idx].mailbox.canary as u64) << 32)
                | (next_seq & 0xFFFF_FFFF);
            let hw_ok = match (self.ring3_cap_hw_hook, self.ring3_hw_hook) {
                (Some(cap_hook), _) => cap_hook(target, &code, mb_req, expected_arg0, cap_mask),
                (None, Some(hook)) => hook(&code, mb_req, expected_arg0),
                (None, None) => true,
            };
            if !hw_ok {
                self.services[target_idx].state = ServiceState::Faulted;
                self.services[target_idx].policy_denials =
                    self.services[target_idx].policy_denials.wrapping_add(1);
                record_svc_audit(audit, 44, AuditVerdict::Denied, b"svc:cpl3:trap");
                return Err(ServiceError::SandboxTrap);
            }
            self.services[target_idx].mailbox.cpl3_runs =
                self.services[target_idx].mailbox.cpl3_runs.wrapping_add(1);
        }
        let slot = &mut self.services[target_idx];
        slot.requests_served = slot.requests_served.wrapping_add(1);
        slot.mailbox.req_seq = slot.mailbox.req_seq.wrapping_add(1);
        slot.mailbox.last_op = op as u8;
        slot.mailbox.resp_tag = ret;
        Ok(ret)
    }

    /// Mediate an external HTTP/TCP/TLS endpoint or service entry point.
    ///
    /// Legacy wrapper delegating to [`ServiceSupervisor::mediate_endpoint_with_role`]
    /// with `Role::Admin` when `session_verified` is `true`.
    pub fn mediate_endpoint<const N: usize>(
        &mut self,
        op: IpcOp,
        via_http_gateway: bool,
        session_verified: bool,
        audit: &mut AuditLogImpl<N>,
    ) -> Result<u64, ServiceError> {
        let role = if session_verified {
            Some(crate::rbac::Role::Admin)
        } else {
            None
        };
        self.mediate_endpoint_with_role(op, role, via_http_gateway, session_verified, audit)
    }

    /// Stage an incoming request path and body into `svc`'s [`IpcMailbox`] prior to
    /// or immediately after endpoint mediation so the target service handler reads
    /// exclusively from its isolated mailbox buffer.
    ///
    /// Rejects any `path` exceeding [`IPC_MAILBOX_PATH_CAP`] (`64` bytes) or `body`
    /// exceeding [`IPC_MAILBOX_BODY_CAP`] (`2048` bytes) with [`ServiceError::PayloadTooLarge`]
    /// instead of silently truncating.
    pub fn stage_mailbox_request(
        &mut self,
        svc: ServiceId,
        path: &[u8],
        body: &[u8],
    ) -> Result<(), ServiceError> {
        if path.len() > IPC_MAILBOX_PATH_CAP || body.len() > IPC_MAILBOX_BODY_CAP {
            return Err(ServiceError::PayloadTooLarge);
        }
        let mb = &mut self.services[svc.index()].mailbox;
        let plen = path.len();
        let blen = body.len();
        mb.req_path = [0u8; IPC_MAILBOX_PATH_CAP];
        mb.req_body = [0u8; IPC_MAILBOX_BODY_CAP];
        mb.req_path[..plen].copy_from_slice(path);
        mb.req_body[..blen].copy_from_slice(body);
        mb.req_path_len = plen as u8;
        mb.req_body_len = blen as u16;
        Ok(())
    }

    /// Record the HTTP/IPC status code and response byte length produced by `svc`'s
    /// mailbox handler upon completing a dispatched request.
    pub fn complete_mailbox_response(&mut self, svc: ServiceId, status_code: u16, resp_len: usize) {
        let mb = &mut self.services[svc.index()].mailbox;
        mb.last_status = status_code;
        mb.last_resp_len = resp_len.min(u16::MAX as usize) as u16;
    }

    /// Kernel-mode (`CPL=0`) mailbox lexical pre-filter and structural validator over the
    /// staged [`IpcMailbox`] (`req_path`, `req_body`), executed before [`ServiceSupervisor::mediate_endpoint`]
    /// increments request counters or invokes the downstream engine (`SqlDb`, `OsShell`, VFS).
    ///
    /// Note on execution privilege: This pre-filter runs in kernel mode (`CPL=0`) over the fixed-size
    /// mailbox buffers and verifies the software `PageTable<8>` KPTI invariant model (`user_l4`), while
    /// hardware `CPL=3` execution (`iretq -> int 0x80`) is performed on bare metal by the registered
    /// `ring3_hw_hook` stub during [`ServiceSupervisor::mediate_endpoint`].
    ///
    /// Enforces:
    /// 1. Software KPTI user page-table invariant check (`verify_service_kpti_isolation`) and non-zero mailbox canary.
    /// 2. Path validation (`ring3_validate_path`): non-empty, leading `/`, printable ASCII, no `..` traversal.
    /// 3. Body byte validation: binary payloads permitted on VFS operations (`VfsWrite`, `VfsRead`, `VfsDelete`);
    ///    text commands/queries reject NUL bytes, non-whitespace ASCII control bytes, and embedded newlines.
    /// 4. Shared engine-aligned lexical classification:
    ///    - `svc-sql`: classifies via [`crate::sql::SqlDb::is_readonly_query`], allows empty body on
    ///      `IpcOp::SqlQuery` (`.tables`), allows `.TABLES`/`.schema`/`.dump` and trailing semicolons (`SELECT ... ;;`),
    ///      rejects unbalanced quotes or stacked statements (`; <stmt>`) with [`ServiceError::BadRequest`],
    ///      and refuses mutating SQL verbs on read-only `IpcOp::SqlQuery` channels with [`ServiceError::Unauthenticated`].
    ///    - `svc-sh`: validates single-line printable commands (including `write /var/note it's`, `a;b`, `fish&chips`)
    ///      and rejects empty or multi-line commands with [`ServiceError::BadRequest`].
    /// 5. Computes a `variant_seed`-diversified structural digest over the tokenized mailbox state.
    pub fn validate_mailbox_request_prefilter<const N: usize>(
        &mut self,
        op: IpcOp,
        audit: &mut AuditLogImpl<N>,
    ) -> Result<Ring3ParseSummary, ServiceError> {
        self.parse_and_validate_ring3_mailbox(op, audit)
    }

    /// Backwards-compatible alias for [`ServiceSupervisor::validate_mailbox_request_prefilter`].
    /// Runs in kernel mode (`CPL=0`) as a lexical pre-filter before [`ServiceSupervisor::mediate_endpoint`].
    pub fn parse_and_validate_ring3_mailbox<const N: usize>(
        &mut self,
        op: IpcOp,
        audit: &mut AuditLogImpl<N>,
    ) -> Result<Ring3ParseSummary, ServiceError> {
        let svc = op.target_service();
        let idx = svc.index();
        if !self.role.allows(svc) || self.services[idx].state == ServiceState::Unloaded {
            return Err(ServiceError::RoleDisabled);
        }
        if self.services[idx].state == ServiceState::Faulted {
            self.ensure_running(svc, audit)?;
        }
        if !self.services[idx].kpti_isolated
            || !verify_service_kpti_isolation(&self.services[idx].user_l4, svc)
        {
            self.services[idx].kpti_isolated = false;
            self.services[idx].policy_denials =
                self.services[idx].policy_denials.wrapping_add(1);
            record_svc_audit(audit, 46, AuditVerdict::Denied, b"svc:ring3:kpti-violation");
            return Err(ServiceError::KptiIsolationFailed);
        }
        if self.services[idx].mailbox.canary == 0 {
            self.services[idx].policy_denials =
                self.services[idx].policy_denials.wrapping_add(1);
            return Err(ServiceError::SandboxTrap);
        }

        let plen = (self.services[idx].mailbox.req_path_len as usize).min(IPC_MAILBOX_PATH_CAP);
        let blen = (self.services[idx].mailbox.req_body_len as usize).min(IPC_MAILBOX_BODY_CAP);
        let mut path_copy = [0u8; IPC_MAILBOX_PATH_CAP];
        let mut body_copy = [0u8; IPC_MAILBOX_BODY_CAP];
        path_copy[..plen].copy_from_slice(&self.services[idx].mailbox.req_path[..plen]);
        body_copy[..blen].copy_from_slice(&self.services[idx].mailbox.req_body[..blen]);
        let path = &path_copy[..plen];
        let body = &body_copy[..blen];

        let is_vfs_op = matches!(op, IpcOp::VfsRead | IpcOp::VfsWrite | IpcOp::VfsDelete);

        // 0. Execute real position-independent x86-64 Ring-3 (`CPL=3`) mailbox sanitizer &
        //    FNV-1a worker over isolated KPTI user pages (`User RX` + `User RW+NX`) when
        //    armed on bare metal (or when one-shot fault injection is armed).
        if self.services[idx].inject_ring3_fault_once || self.ring3_mailbox_hw_hook.is_some() {
            self.invoke_ring3_mailbox_worker_hook(svc, is_vfs_op, path, body, audit)?;
        }

        // 1. Validate request path.
        if !ring3_validate_path(path, is_vfs_op) {
            self.services[idx].mailbox.ring3_parser_rejects = self.services[idx]
                .mailbox
                .ring3_parser_rejects
                .wrapping_add(1);
            record_svc_audit(audit, 46, AuditVerdict::Denied, b"svc:prefilter:bad-path");
            return Err(ServiceError::BadRequest);
        }

        // 2. Reject embedded NUL or non-whitespace ASCII control bytes in text request bodies
        //    (binary bodies are permitted on VFS operations such as `PUT /fs/<path>`).
        if !is_vfs_op && !ring3_validate_body_bytes(body) {
            self.services[idx].mailbox.ring3_parser_rejects = self.services[idx]
                .mailbox
                .ring3_parser_rejects
                .wrapping_add(1);
            record_svc_audit(audit, 46, AuditVerdict::Denied, b"svc:prefilter:ctrl-byte");
            return Err(ServiceError::BadRequest);
        }

        // 3. Service-specific lexical tokenization & structural pre-filter validation.
        let (token_count, sql_verb, is_mutating) = match svc {
            ServiceId::Sql => {
                let allow_empty = op == IpcOp::SqlQuery;
                let Some((toks, verb, mutating)) = ring3_parse_sql_body_for_op(body, allow_empty)
                else {
                    self.services[idx].mailbox.ring3_parser_rejects = self.services[idx]
                        .mailbox
                        .ring3_parser_rejects
                        .wrapping_add(1);
                    record_svc_audit(audit, 46, AuditVerdict::Denied, b"svc:prefilter:sql-syntax");
                    return Err(ServiceError::BadRequest);
                };
                if op == IpcOp::SqlQuery && mutating {
                    self.services[idx].mailbox.ring3_parser_rejects = self.services[idx]
                        .mailbox
                        .ring3_parser_rejects
                        .wrapping_add(1);
                    self.services[idx].policy_denials =
                        self.services[idx].policy_denials.wrapping_add(1);
                    record_svc_audit(
                        audit,
                        46,
                        AuditVerdict::Denied,
                        b"svc:prefilter:sql-ro-violation",
                    );
                    return Err(ServiceError::Unauthenticated);
                }
                (toks, verb, mutating)
            }
            ServiceId::Shell => {
                if matches!(op, IpcOp::ShellExec | IpcOp::UserElfExec | IpcOp::TriadRpc) {
                    let Some(toks) = ring3_parse_shell_body(body, op == IpcOp::UserElfExec) else {
                        self.services[idx].mailbox.ring3_parser_rejects = self.services[idx]
                            .mailbox
                            .ring3_parser_rejects
                            .wrapping_add(1);
                        record_svc_audit(
                            audit,
                            46,
                            AuditVerdict::Denied,
                            b"svc:prefilter:sh-syntax",
                        );
                        return Err(ServiceError::BadRequest);
                    };
                    (toks, Ring3SqlVerb::None, true)
                } else {
                    if !is_vfs_op && !ring3_is_single_line(body) {
                        self.services[idx].mailbox.ring3_parser_rejects = self.services[idx]
                            .mailbox
                            .ring3_parser_rejects
                            .wrapping_add(1);
                        record_svc_audit(
                            audit,
                            46,
                            AuditVerdict::Denied,
                            b"svc:prefilter:multiline",
                        );
                        return Err(ServiceError::BadRequest);
                    }
                    let toks = ring3_count_generic_tokens(path, body);
                    let mutating = matches!(
                        op,
                        IpcOp::VfsWrite
                            | IpcOp::VfsDelete
                            | IpcOp::VaultWrite
                            | IpcOp::GuardControl
                            | IpcOp::CronControl
                            | IpcOp::UserAdmin
                    );
                    (toks, Ring3SqlVerb::None, mutating)
                }
            }
            ServiceId::Http => {
                let toks = ring3_count_generic_tokens(path, body);
                let mutating = matches!(op, IpcOp::SessionLogin | IpcOp::SessionLogout);
                (toks, Ring3SqlVerb::None, mutating)
            }
        };

        // 4. Compute variant_seed-diversified structural digest over the validated tokens.
        let parser_digest = ring3_compute_parser_digest(
            self.services[idx].variant_seed,
            &self.services[idx].ring3_code,
            self.services[idx].mailbox.canary,
            op as u8,
            token_count,
            sql_verb as u8,
            path,
            body,
        );

        let mb = &mut self.services[idx].mailbox;
        mb.ring3_parsed_runs = mb.ring3_parsed_runs.wrapping_add(1);
        mb.last_token_count = token_count;
        mb.last_parser_digest = parser_digest;

        Ok(Ring3ParseSummary {
            service: svc,
            user_va: svc.user_va_base(),
            token_count,
            sql_verb,
            is_mutating,
            parser_digest,
        })
    }

    /// Synthesize and invoke the service's position-independent `CPL=3` x86-64 mailbox worker
    /// via `ring3_mailbox_hw_hook` (or trigger contained `Faulted` transition on fault injection).
    #[inline(never)]
    fn invoke_ring3_mailbox_worker_hook<const N: usize>(
        &mut self,
        svc: ServiceId,
        is_vfs_op: bool,
        path: &[u8],
        body: &[u8],
        audit: &mut AuditLogImpl<N>,
    ) -> Result<(), ServiceError> {
        let idx = svc.index();
        let inject_fault = self.services[idx].inject_ring3_fault_once;
        self.services[idx].inject_ring3_fault_once = false;

        let Some(hook) = self.ring3_mailbox_hw_hook else {
            if inject_fault {
                self.services[idx].state = ServiceState::Faulted;
                self.services[idx].policy_denials =
                    self.services[idx].policy_denials.wrapping_add(1);
                record_svc_audit(audit, 46, AuditVerdict::Denied, b"svc:cpl3:fault-contained");
                return Err(ServiceError::SandboxTrap);
            }
            return Ok(());
        };

        let seed = self.services[idx].variant_seed;
        let canary = self.services[idx].mailbox.canary;
        let mut worker_code = [0u8; SVC_RING3_WORKER_CAP];
        let worker_len = build_ring3_mailbox_worker_code(svc, seed, &mut worker_code);
        if inject_fault && worker_len >= 2 {
            // Overwrite prologue with `ud2` (`0F 0B`) to prove live hardware `#UD` trap containment
            // at `CPL=3` (`CS=0x23`) on `TSS.RSP0` without crashing the kernel or peer services.
            worker_code[0] = 0x0F;
            worker_code[1] = 0x0B;
        }
        // The hardware `CPL=3` worker mailbox page stages up to 512 body bytes (`0x50..0x250`,
        // canary at `0x260`), while the Ring-0 pre-filter validates the full `IPC_MAILBOX_BODY_CAP`
        // (`2048` B). Hash the exact 512-byte prefix staged into the hardware worker page.
        let hw_body = &body[..body.len().min(512)];
        let expected_fnv = compute_ring3_mailbox_fnv1a(svc, seed, path, hw_body);
        match hook(
            svc,
            &worker_code[..worker_len],
            canary,
            is_vfs_op,
            path,
            hw_body,
            expected_fnv,
        ) {
            Ring3MailboxHwVerdict::Ok(hw_fnv) => {
                if hw_fnv != expected_fnv {
                    self.services[idx].state = ServiceState::Faulted;
                    self.services[idx].policy_denials =
                        self.services[idx].policy_denials.wrapping_add(1);
                    record_svc_audit(audit, 46, AuditVerdict::Denied, b"svc:cpl3:hash-mismatch");
                    return Err(ServiceError::SandboxTrap);
                }
                Ok(())
            }
            Ring3MailboxHwVerdict::RejectedPath => {
                self.services[idx].mailbox.ring3_parser_rejects = self.services[idx]
                    .mailbox
                    .ring3_parser_rejects
                    .wrapping_add(1);
                record_svc_audit(audit, 46, AuditVerdict::Denied, b"svc:cpl3:bad-path");
                Err(ServiceError::BadRequest)
            }
            Ring3MailboxHwVerdict::RejectedBody => {
                self.services[idx].mailbox.ring3_parser_rejects = self.services[idx]
                    .mailbox
                    .ring3_parser_rejects
                    .wrapping_add(1);
                record_svc_audit(audit, 46, AuditVerdict::Denied, b"svc:cpl3:ctrl-byte");
                Err(ServiceError::BadRequest)
            }
            Ring3MailboxHwVerdict::FaultedOrPreempted => {
                self.services[idx].state = ServiceState::Faulted;
                self.services[idx].policy_denials =
                    self.services[idx].policy_denials.wrapping_add(1);
                record_svc_audit(audit, 46, AuditVerdict::Denied, b"svc:cpl3:fault-contained");
                Err(ServiceError::SandboxTrap)
            }
        }
    }

    /// Execute the eBPF instruction stream inside `svc`'s loaded ELF64 `PT_LOAD` segment,
    /// planting the [`StackCanaryImpl`] token directly at `[r10 - 8 .. r10]` inside `ctx.stack`
    /// via a 2-instruction prologue and verifying post-run that the executed program did not
    /// corrupt the canary slot.
    fn execute_service_elf(&self, svc: ServiceId, arg_op: u64) -> Result<u64, ServiceError> {
        let slot = &self.services[svc.index()];
        let header_len = ELF_EHDR_LEN + ELF_PHDR_LEN;
        if slot.elf_len <= header_len || ((slot.elf_len - header_len) % 8) != 0 {
            return Err(ServiceError::ImaVerificationFailed);
        }
        let code_len = slot.elf_len - header_len;
        let insn_count = code_len / 8;
        if insn_count == 0 || insn_count > 16 {
            return Err(ServiceError::ImaVerificationFailed);
        }

        let seed_bytes = (slot.variant_seed ^ 0x55AA_55AA_55AA_55AA).to_le_bytes();
        let canary: CanaryToken =
            StackCanaryImpl::mint(&seed_bytes).map_err(|_| ServiceError::SandboxTrap)?;
        let canary_lo = i32::from_le_bytes([
            canary.bytes[0],
            canary.bytes[1],
            canary.bytes[2],
            canary.bytes[3],
        ]);
        let canary_hi = i32::from_le_bytes([
            canary.bytes[4],
            canary.bytes[5],
            canary.bytes[6],
            canary.bytes[7],
        ]);

        let st_mem_w = bpf_op::BPF_CLASS_ST | bpf_op::BPF_SIZE_W;
        let mut prog = [BpfInstr::new(0, 0, 0, 0, 0); 18];
        // Prologue: plant 8-byte stack canary at [r10 - 8 .. r10] inside ctx.stack.
        prog[0] = BpfInstr::new(st_mem_w, 10, 0, -8, canary_lo);
        prog[1] = BpfInstr::new(st_mem_w, 10, 0, -4, canary_hi);

        let mut i = 0usize;
        while i < insn_count {
            let base = header_len + i * 8;
            let op = slot.elf_image[base];
            let regs = slot.elf_image[base + 1];
            let off = i16::from_le_bytes([slot.elf_image[base + 2], slot.elf_image[base + 3]]);
            let imm = i32::from_le_bytes([
                slot.elf_image[base + 4],
                slot.elf_image[base + 5],
                slot.elf_image[base + 6],
                slot.elf_image[base + 7],
            ]);
            prog[2 + i] = BpfInstr {
                opcode: op,
                regs,
                offset: off,
                imm,
            };
            i += 1;
        }
        if prog[2].opcode == (bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_MOV) {
            prog[2].imm = arg_op as i32;
        }

        let mut ctx = BpfContext::new();
        ctx.regs[1] = slot.mailbox.req_body_len as u64;
        let ret = EBpfImpl::run(&prog[..2 + insn_count], &mut ctx)
            .map_err(|_| ServiceError::SandboxTrap)?;

        let canary_off = BPF_STACK_SIZE - STACK_CANARY_LEN;
        let mut observed_bytes = [0u8; STACK_CANARY_LEN];
        observed_bytes.copy_from_slice(&ctx.stack[canary_off..BPF_STACK_SIZE]);
        let observed = CanaryToken {
            bytes: observed_bytes,
        };
        if StackCanaryImpl::verify(&canary, &observed).is_err() {
            return Err(ServiceError::SandboxTrap);
        }
        Ok(ret)
    }

    /// Count of currently loaded (`ServiceState::Running`) Ring-3 services.
    pub fn running_count(&self) -> usize {
        let mut c = 0usize;
        let mut i = 0usize;
        while i < SERVICE_COUNT {
            if self.services[i].state == ServiceState::Running {
                c += 1;
            }
            i += 1;
        }
        c
    }

    /// Verify live KPTI page table isolation across all currently running services.
    pub fn verify_all_kpti_isolated(&self) -> bool {
        let mut i = 0usize;
        while i < SERVICE_COUNT {
            let svc = ServiceId::ALL[i];
            if self.services[i].state == ServiceState::Running {
                if !verify_service_kpti_isolation(&self.services[i].user_l4, svc) {
                    return false;
                }
            } else if self.services[i].user_l4.len() != 0 {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Build the reference kernel page table and peer secret list for `svc`.
fn build_service_kernel_reference(svc: ServiceId) -> (PageTable<8>, [u64; 3]) {
    let own_va = svc.user_va_base() & PAGE_MASK;
    let mut kernel_l4: PageTable<8> = PageTable::new();
    let _ = kernel_l4.map(KERNEL_SECRET_VA, PTE_PRESENT | PTE_WRITABLE);
    let _ = kernel_l4.map(KPTI_TRAMPOLINE_VIRT, PTE_PRESENT | PTE_USER);
    let _ = kernel_l4.map(own_va, PTE_PRESENT | PTE_USER);

    let mut peer_secrets = [KERNEL_SECRET_VA; 3];
    let mut s_idx = 1usize;
    let mut i = 0usize;
    while i < SERVICE_COUNT {
        let other = ServiceId::ALL[i];
        if other != svc {
            let other_va = other.user_va_base() & PAGE_MASK;
            let _ = kernel_l4.map(other_va, PTE_PRESENT | PTE_WRITABLE);
            if s_idx < 3 {
                peer_secrets[s_idx] = other_va;
                s_idx += 1;
            }
        }
        i += 1;
    }
    (kernel_l4, peer_secrets)
}

/// Construct the isolated KPTI user page table (`UserL4`) for `svc`.
pub fn build_service_user_l4(svc: ServiceId) -> PageTable<8> {
    let (kernel_l4, peer_secrets) = build_service_kernel_reference(svc);
    KptiImpl::<8>::build_user_view(&kernel_l4, &peer_secrets)
}

/// Verify that a service's live `user_l4` KPTI page table maps `svc.user_va_base()` and
/// `KPTI_TRAMPOLINE_VIRT`, leaves `KERNEL_SECRET_VA` and every peer service's `user_va_base()`
/// unmapped, and serializes cleanly into a hardware x86-64 PML4 via [`crate::kpti::x86_pml4::serialize_into`].
pub fn verify_service_kpti_isolation(user_l4: &PageTable<8>, svc: ServiceId) -> bool {
    let own_va = svc.user_va_base() & PAGE_MASK;
    let (kernel_l4, peer_secrets) = build_service_kernel_reference(svc);
    if KptiImpl::<8>::validate_user_view(user_l4, &kernel_l4, &peer_secrets).is_err() {
        return false;
    }
    if user_l4.len() != 2
        || !user_l4.is_mapped(own_va)
        || !user_l4.is_mapped(KPTI_TRAMPOLINE_VIRT)
        || user_l4.is_mapped(KERNEL_SECRET_VA)
    {
        return false;
    }
    let mut k = 0usize;
    while k < SERVICE_COUNT {
        let other = ServiceId::ALL[k];
        if other != svc && user_l4.is_mapped(other.user_va_base() & PAGE_MASK) {
            return false;
        }
        k += 1;
    }
    let mut pml4_bytes = [0u8; crate::kpti::x86_pml4::PML4_BYTES];
    let serialized = crate::kpti::x86_pml4::serialize_into(user_l4, &mut pml4_bytes);
    if serialized != 2 {
        return false;
    }
    let mut idx = 0usize;
    while idx < serialized {
        let off = idx * 8;
        let pte = u64::from_le_bytes([
            pml4_bytes[off],
            pml4_bytes[off + 1],
            pml4_bytes[off + 2],
            pml4_bytes[off + 3],
            pml4_bytes[off + 4],
            pml4_bytes[off + 5],
            pml4_bytes[off + 6],
            pml4_bytes[off + 7],
        ]);
        if (pte & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER) {
            return false;
        }
        idx += 1;
    }
    true
}

/// Synthesize a diversified 32-byte x86-64 Ring-3 (`CPL=3`) machine-code stub for `svc`
/// parameterized by `variant_seed` that reads the user-mapped IPC mailbox request + canary word
/// from `[rsp - 0x20]`, signs it with `salt32`, writes the response to `[rsp - 0x18]`, and
/// traps to Ring-0 via `int 0x80`:
///
/// ```text
///   8C C8                         mov eax, cs
///   48 89 C6                      mov rsi, rax
///   48 8B 44 24 E0                mov rax, qword ptr [rsp - 0x20]
///   48 89 C2                      mov rdx, rax
///   48 81 F2 <imm32 LE>           xor rdx, <salt32>
///   48 89 54 24 E8                mov qword ptr [rsp - 0x18], rdx
///   BF 02 00 00 00                mov edi, 2        (SYS_GETPID)
///   CD 80                         int 0x80
/// ```
///
/// Returns `(ring3_code, expected_arg0)`.
pub fn build_service_ring3_stub(
    svc: ServiceId,
    variant_seed: u64,
) -> ([u8; SVC_RING3_STUB_LEN], u64) {
    let salt32 = (((variant_seed as u32) ^ ((variant_seed >> 32) as u32)) & 0x7FFF_FF00)
        | (svc.pid() as u32);
    let b = salt32.to_le_bytes();
    let code: [u8; SVC_RING3_STUB_LEN] = [
        0x8C, 0xC8, // mov eax, cs
        0x48, 0x89, 0xC6, // mov rsi, rax
        0x48, 0x8B, 0x44, 0x24, 0xE0, // mov rax, [rsp - 0x20]
        0x48, 0x89, 0xC2, // mov rdx, rax
        0x48, 0x81, 0xF2, b[0], b[1], b[2], b[3], // xor rdx, salt32
        0x48, 0x89, 0x54, 0x24, 0xE8, // mov [rsp - 0x18], rdx
        0xBF, 0x02, 0x00, 0x00, 0x00, // mov edi, 2 (SYS_GETPID)
        0xCD, 0x80, // int 0x80
    ];
    (code, salt32 as u64)
}

/// Synthesize a morphed 64-bit ELF (`ELF64` + `PT_LOAD`) for `svc` parameterized by `variant_seed`.
///
/// The generated eBPF `.text` segment permutes its scratch registers (`r2..r5`), commutes setup
/// instructions, and folds `variant_seed` into cancelable immediate masks so every rotation
/// produces a genuinely distinct ELF binary and SHA-256 digest while preserving functional behavior.
pub fn build_service_elf(svc: ServiceId, variant_seed: u64, out: &mut [u8; SVC_ELF_CAP]) -> usize {
    let mov64_imm = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_MOV;
    let mov64_reg = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_MOV | bpf_op::BPF_SRC_X;
    let add64_imm = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_ADD;
    let sub64_imm = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_SUB;
    let xor64_reg = bpf_op::BPF_CLASS_ALU64 | bpf_op::BPF_OP_XOR | bpf_op::BPF_SRC_X;
    let exit_op = bpf_op::BPF_CLASS_JMP | bpf_op::BPF_OP_EXIT;

    let base_tag: i32 = match svc {
        ServiceId::Http => 0x4854_5450, // "HTTP"
        ServiceId::Sql => 0x5351_4C31,  // "SQL1"
        ServiceId::Shell => 0x5348_454C, // "SHEL"
    };
    let salt = ((variant_seed as i32) ^ ((variant_seed >> 32) as i32)) & 0x00FF_FFFF;
    // Rotate scratch register choice across {r2, r3, r4, r5} based on variant_seed.
    let scratch_a = 2u8 + ((variant_seed as u8) & 1);
    let scratch_b = 4u8 + (((variant_seed >> 1) as u8) & 1);

    // Commute setup order of r0 and scratch_a when bit 2 of variant_seed is set.
    let (i1, i2) = if (variant_seed & 4) == 0 {
        (
            BpfInstr::new(mov64_imm, 0, 0, 0, base_tag),
            BpfInstr::new(mov64_imm, scratch_a, 0, 0, salt),
        )
    } else {
        (
            BpfInstr::new(mov64_imm, scratch_a, 0, 0, salt),
            BpfInstr::new(mov64_imm, 0, 0, 0, base_tag),
        )
    };

    let insns = [
        BpfInstr::new(mov64_imm, 1, 0, 0, 1), // r1 = op_arg
        i1,
        i2,
        BpfInstr::new(mov64_reg, scratch_b, scratch_a, 0, 0),
        BpfInstr::new(add64_imm, 0, 0, 0, salt),
        BpfInstr::new(sub64_imm, 0, 0, 0, salt),
        BpfInstr::new(xor64_reg, scratch_a, scratch_b, 0, 0), // scratch_a = 0
        BpfInstr::new(xor64_reg, 0, scratch_a, 0, 0),         // r0 ^= 0
        BpfInstr::new(xor64_reg, 0, 1, 0, 0),                 // r0 = base_tag ^ op_arg
        BpfInstr::new(exit_op, 0, 0, 0, 0),
    ];

    let header_len = ELF_EHDR_LEN + ELF_PHDR_LEN;
    let code_len = insns.len() * 8;
    let total = header_len + code_len;
    if total > SVC_ELF_CAP {
        return 0;
    }
    let mut z = 0usize;
    while z < SVC_ELF_CAP {
        out[z] = 0;
        z += 1;
    }

    let entry = svc.user_va_base();
    out[0] = ELF_MAGIC[0];
    out[1] = ELF_MAGIC[1];
    out[2] = ELF_MAGIC[2];
    out[3] = ELF_MAGIC[3];
    out[4] = ELF_CLASS64;
    out[5] = ELF_DATA_LE;
    out[6] = 1;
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

fn record_svc_audit<const N: usize>(
    audit: &mut AuditLogImpl<N>,
    syscall_nr: u32,
    verdict: AuditVerdict,
    msg: &[u8],
) {
    let mut message = [0u8; AUDIT_MESSAGE_LEN];
    let n = msg.len().min(AUDIT_MESSAGE_LEN);
    let mut i = 0usize;
    while i < n {
        message[i] = msg[i];
        i += 1;
    }
    let _ = audit.append(AuditEvent {
        event_id: 0,
        wall_unix: audit.high_watermark().wrapping_add(1),
        task_id: 1, // init / service supervisor
        syscall_nr,
        verdict,
        message,
    });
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

/// Compute the deterministic `variant_seed`-diversified 64-bit FNV-1a digest over `(path, 0xFF, body)`
/// matching the hardware `CPL=3` worker synthesized by [`build_ring3_mailbox_worker_code`].
pub fn compute_ring3_mailbox_fnv1a(
    svc: ServiceId,
    variant_seed: u64,
    path: &[u8],
    body: &[u8],
) -> u64 {
    const FNV_PRIME: u64 = 0x0000_0001_0000_01B3;
    let svc_mix = ((svc.index() as u64) + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut h = 0xCBF2_9CE4_8422_2325u64 ^ variant_seed ^ svc_mix;
    let mut i = 0usize;
    while i < path.len() {
        h ^= path[i] as u64;
        h = h.wrapping_mul(FNV_PRIME);
        i += 1;
    }
    h ^= 0xFF;
    h = h.wrapping_mul(FNV_PRIME);
    let mut j = 0usize;
    while j < body.len() {
        h ^= body[j] as u64;
        h = h.wrapping_mul(FNV_PRIME);
        j += 1;
    }
    if h == 0 {
        1
    } else {
        h
    }
}

#[inline]
fn emit_bytes(out: &mut [u8; SVC_RING3_WORKER_CAP], pos: &mut usize, bytes: &[u8]) {
    let n = bytes.len();
    out[*pos..*pos + n].copy_from_slice(bytes);
    *pos += n;
}

#[inline]
fn emit_jcc_rel32(out: &mut [u8; SVC_RING3_WORKER_CAP], pos: &mut usize, cc: u8) -> usize {
    emit_bytes(out, pos, &[0x0F, cc, 0, 0, 0, 0]);
    *pos - 4
}

#[inline]
fn emit_jmp_rel32(out: &mut [u8; SVC_RING3_WORKER_CAP], pos: &mut usize) -> usize {
    emit_bytes(out, pos, &[0xE9, 0, 0, 0, 0]);
    *pos - 4
}

#[inline]
fn patch_rel32(out: &mut [u8; SVC_RING3_WORKER_CAP], disp_off: usize, target: usize) {
    let next_ip = disp_off + 4;
    let rel = (target as isize - next_ip as isize) as i32;
    out[disp_off..disp_off + 4].copy_from_slice(&rel.to_le_bytes());
}

/// Synthesize a position-independent x86-64 Ring-3 (`CPL=3`, `CS=0x23`) mailbox sanitizer and
/// 64-bit FNV-1a worker for `svc` diversified by `variant_seed`.
///
/// Shared `User RW + NX` mailbox page layout at `rsi = rsp & -4096` (`user_va + 0x2000`):
/// - `[rsi + 0x000]`: `canary: u32` (must be non-zero and match `[rsi + 0x260]`)
/// - `[rsi + 0x004]`: `strict_vfs: u8` (`1` for VFS ops, `0` otherwise)
/// - `[rsi + 0x005]`: `path_len: u8` (`1..=64`)
/// - `[rsi + 0x006]`: `body_len: u16` (`0..=512`)
/// - `[rsi + 0x010..0x050]`: `path` bytes
/// - `[rsi + 0x050..0x250]`: `body` bytes
/// - `[rsi + 0x260]`: `canary_tail: u32`
/// - `[rsi + 0x268]`: output `u64` FNV-1a digest (also returned in `RDX` to `int 0x80`)
/// - `[rsi + 0x270]`: output `u32` verdict (`1 = Ok`, `2 = RejectedPath`, `3 = RejectedBody`, `4 = BadCanary`)
pub fn build_ring3_mailbox_worker_code(
    svc: ServiceId,
    variant_seed: u64,
    out: &mut [u8; SVC_RING3_WORKER_CAP],
) -> usize {
    const CC_AE: u8 = 0x83;
    const CC_Z: u8 = 0x84;
    const CC_NZ: u8 = 0x85;
    const CC_BE: u8 = 0x86;
    const CC_A: u8 = 0x87;

    *out = [0u8; SVC_RING3_WORKER_CAP];
    let mut pos = 0usize;

    // Seed-diversified polymorphic NOP prologue so each service & rotation shifts code offsets.
    match variant_seed & 3 {
        0 => {}
        1 => emit_bytes(out, &mut pos, &[0x90]),
        2 => emit_bytes(out, &mut pos, &[0x66, 0x90]),
        _ => emit_bytes(out, &mut pos, &[0x0F, 0x1F, 0x00]),
    }

    // Position-independent mailbox base: `mov rsi, rsp; and rsi, -4096`.
    emit_bytes(out, &mut pos, &[0x48, 0x89, 0xE6]);
    emit_bytes(out, &mut pos, &[0x48, 0x81, 0xE6, 0x00, 0xF0, 0xFF, 0xFF]);

    // Verify head/tail mailbox canaries (`[rsi + 0] != 0 && [rsi + 0] == [rsi + 0x260]`).
    emit_bytes(out, &mut pos, &[0x8B, 0x06]); // mov eax, [rsi]
    emit_bytes(out, &mut pos, &[0x85, 0xC0]); // test eax, eax
    let j_can_zero = emit_jcc_rel32(out, &mut pos, CC_Z);
    emit_bytes(out, &mut pos, &[0x3B, 0x86, 0x60, 0x02, 0x00, 0x00]); // cmp eax, [rsi + 0x260]
    let j_can_mismatch = emit_jcc_rel32(out, &mut pos, CC_NZ);

    // Load `strict_vfs` -> `edi`, `path_len` -> `ebx`, seeded FNV-1a basis -> `rdx`, prime -> `r8`.
    emit_bytes(out, &mut pos, &[0x0F, 0xB6, 0x7E, 0x04]); // movzx edi, byte ptr [rsi + 4]
    emit_bytes(out, &mut pos, &[0x0F, 0xB6, 0x5E, 0x05]); // movzx ebx, byte ptr [rsi + 5]

    let svc_mix = ((svc.index() as u64) + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let basis = 0xCBF2_9CE4_8422_2325u64 ^ variant_seed ^ svc_mix;
    emit_bytes(out, &mut pos, &[0x48, 0xBA]); // movabs rdx, basis
    emit_bytes(out, &mut pos, &basis.to_le_bytes());
    emit_bytes(
        out,
        &mut pos,
        &[0x49, 0xB8, 0xB3, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
    ); // movabs r8, 0x100000001B3

    let mut fail_path_patches = [0usize; 12];
    let mut fp_n = 0usize;

    // Path bounds & leading `/` check (`1 <= path_len <= 64 && path[0] == '/'`).
    emit_bytes(out, &mut pos, &[0x85, 0xDB]); // test ebx, ebx
    fail_path_patches[fp_n] = emit_jcc_rel32(out, &mut pos, CC_Z);
    fp_n += 1;
    emit_bytes(out, &mut pos, &[0x83, 0xFB, 0x40]); // cmp ebx, 64
    fail_path_patches[fp_n] = emit_jcc_rel32(out, &mut pos, CC_A);
    fp_n += 1;
    emit_bytes(out, &mut pos, &[0x80, 0x7E, 0x10, 0x2F]); // cmp byte ptr [rsi + 0x10], '/'
    fail_path_patches[fp_n] = emit_jcc_rel32(out, &mut pos, CC_NZ);
    fp_n += 1;

    // Strict VFS trailing slash check (`strict_vfs && path_len > 1 && path[path_len - 1] == '/'`).
    emit_bytes(out, &mut pos, &[0x85, 0xFF]); // test edi, edi
    let j_tr_not_vfs = emit_jcc_rel32(out, &mut pos, CC_Z);
    emit_bytes(out, &mut pos, &[0x83, 0xFB, 0x01]); // cmp ebx, 1
    let j_tr_len1 = emit_jcc_rel32(out, &mut pos, CC_BE);
    emit_bytes(out, &mut pos, &[0x80, 0x7C, 0x1E, 0x0F, 0x2F]); // cmp byte ptr [rsi + rbx + 0x0F], '/'
    fail_path_patches[fp_n] = emit_jcc_rel32(out, &mut pos, CC_Z);
    fp_n += 1;
    let lbl_skip_trail = pos;
    patch_rel32(out, j_tr_not_vfs, lbl_skip_trail);
    patch_rel32(out, j_tr_len1, lbl_skip_trail);

    // Path character, `//`, and `..` traversal loop (`ecx = 0..ebx`).
    emit_bytes(out, &mut pos, &[0x31, 0xC9]); // xor ecx, ecx
    let lbl_path_loop = pos;
    emit_bytes(out, &mut pos, &[0x39, 0xD9]); // cmp ecx, ebx
    let j_path_done = emit_jcc_rel32(out, &mut pos, CC_AE);
    emit_bytes(out, &mut pos, &[0x0F, 0xB6, 0x44, 0x0E, 0x10]); // movzx eax, byte ptr [rsi + rcx + 0x10]

    emit_bytes(out, &mut pos, &[0x3C, 0x20]); // cmp al, 0x20
    fail_path_patches[fp_n] = emit_jcc_rel32(out, &mut pos, CC_BE);
    fp_n += 1;
    emit_bytes(out, &mut pos, &[0x3C, 0x7F]); // cmp al, 0x7F
    fail_path_patches[fp_n] = emit_jcc_rel32(out, &mut pos, CC_AE);
    fp_n += 1;

    // `strict_vfs` double-slash `//` check.
    emit_bytes(out, &mut pos, &[0x85, 0xFF]); // test edi, edi
    let j_db_not_vfs = emit_jcc_rel32(out, &mut pos, CC_Z);
    emit_bytes(out, &mut pos, &[0x3C, 0x2F]); // cmp al, '/'
    let j_db_not_sl = emit_jcc_rel32(out, &mut pos, CC_NZ);
    emit_bytes(out, &mut pos, &[0x41, 0x89, 0xC9]); // mov r9d, ecx
    emit_bytes(out, &mut pos, &[0x41, 0xFF, 0xC1]); // inc r9d
    emit_bytes(out, &mut pos, &[0x41, 0x39, 0xD9]); // cmp r9d, ebx
    let j_db_end = emit_jcc_rel32(out, &mut pos, CC_AE);
    emit_bytes(out, &mut pos, &[0x80, 0x7C, 0x0E, 0x11, 0x2F]); // cmp byte ptr [rsi + rcx + 0x11], '/'
    fail_path_patches[fp_n] = emit_jcc_rel32(out, &mut pos, CC_Z);
    fp_n += 1;
    let lbl_skip_dbl = pos;
    patch_rel32(out, j_db_not_vfs, lbl_skip_dbl);
    patch_rel32(out, j_db_not_sl, lbl_skip_dbl);
    patch_rel32(out, j_db_end, lbl_skip_dbl);

    // `..` path traversal segment check (`path[0] == '/'` guarantees `ecx >= 1` when `al == '.'`).
    emit_bytes(out, &mut pos, &[0x3C, 0x2E]); // cmp al, '.'
    let j_dd_not_dot = emit_jcc_rel32(out, &mut pos, CC_NZ);
    emit_bytes(out, &mut pos, &[0x41, 0x89, 0xC9]); // mov r9d, ecx
    emit_bytes(out, &mut pos, &[0x41, 0xFF, 0xC1]); // inc r9d
    emit_bytes(out, &mut pos, &[0x41, 0x39, 0xD9]); // cmp r9d, ebx
    let j_dd_end = emit_jcc_rel32(out, &mut pos, CC_AE);
    emit_bytes(out, &mut pos, &[0x80, 0x7C, 0x0E, 0x11, 0x2E]); // cmp byte ptr [rsi + rcx + 0x11], '.'
    let j_dd_not_dot2 = emit_jcc_rel32(out, &mut pos, CC_NZ);
    emit_bytes(out, &mut pos, &[0x80, 0x7C, 0x0E, 0x0F, 0x2F]); // cmp byte ptr [rsi + rcx + 0x0F], '/'
    let j_dd_no_prev_sl = emit_jcc_rel32(out, &mut pos, CC_NZ);
    emit_bytes(out, &mut pos, &[0x41, 0xFF, 0xC1]); // inc r9d (`ecx + 2`)
    emit_bytes(out, &mut pos, &[0x41, 0x39, 0xD9]); // cmp r9d, ebx
    fail_path_patches[fp_n] = emit_jcc_rel32(out, &mut pos, CC_Z);
    fp_n += 1;
    emit_bytes(out, &mut pos, &[0x80, 0x7C, 0x0E, 0x12, 0x2F]); // cmp byte ptr [rsi + rcx + 0x12], '/'
    fail_path_patches[fp_n] = emit_jcc_rel32(out, &mut pos, CC_Z);
    fp_n += 1;
    emit_bytes(out, &mut pos, &[0x80, 0x7C, 0x0E, 0x12, 0x3F]); // cmp byte ptr [rsi + rcx + 0x12], '?'
    fail_path_patches[fp_n] = emit_jcc_rel32(out, &mut pos, CC_Z);
    fp_n += 1;
    let lbl_skip_dd = pos;
    patch_rel32(out, j_dd_not_dot, lbl_skip_dd);
    patch_rel32(out, j_dd_end, lbl_skip_dd);
    patch_rel32(out, j_dd_not_dot2, lbl_skip_dd);
    patch_rel32(out, j_dd_no_prev_sl, lbl_skip_dd);

    // FNV-1a fold path byte: `xor rdx, rax; imul rdx, r8; inc ecx; jmp lbl_path_loop`.
    emit_bytes(out, &mut pos, &[0x48, 0x31, 0xC2]);
    emit_bytes(out, &mut pos, &[0x49, 0x0F, 0xAF, 0xD0]);
    emit_bytes(out, &mut pos, &[0xFF, 0xC1]);
    let j_path_back = emit_jmp_rel32(out, &mut pos);
    patch_rel32(out, j_path_back, lbl_path_loop);

    let lbl_path_done = pos;
    patch_rel32(out, j_path_done, lbl_path_done);

    // Domain separator `0xFF` between `path` and `body`.
    emit_bytes(out, &mut pos, &[0xB8, 0xFF, 0x00, 0x00, 0x00]); // mov eax, 0xFF
    emit_bytes(out, &mut pos, &[0x48, 0x31, 0xC2]); // xor rdx, rax
    emit_bytes(out, &mut pos, &[0x49, 0x0F, 0xAF, 0xD0]); // imul rdx, r8

    // Body bounds & control-character validation + FNV-1a hashing (`body_len <= 512`).
    let mut fail_body_patches = [0usize; 6];
    let mut fb_n = 0usize;
    emit_bytes(out, &mut pos, &[0x0F, 0xB7, 0x5E, 0x06]); // movzx ebx, word ptr [rsi + 6]
    emit_bytes(out, &mut pos, &[0x81, 0xFB, 0x00, 0x02, 0x00, 0x00]); // cmp ebx, 512
    fail_body_patches[fb_n] = emit_jcc_rel32(out, &mut pos, CC_A);
    fb_n += 1;

    emit_bytes(out, &mut pos, &[0x31, 0xC9]); // xor ecx, ecx
    let lbl_body_loop = pos;
    emit_bytes(out, &mut pos, &[0x39, 0xD9]); // cmp ecx, ebx
    let j_body_done = emit_jcc_rel32(out, &mut pos, CC_AE);
    emit_bytes(out, &mut pos, &[0x0F, 0xB6, 0x44, 0x0E, 0x50]); // movzx eax, byte ptr [rsi + rcx + 0x50]

    emit_bytes(out, &mut pos, &[0x85, 0xFF]); // test edi, edi (`strict_vfs` permits binary VFS bodies)
    let j_bc_vfs = emit_jcc_rel32(out, &mut pos, CC_NZ);
    emit_bytes(out, &mut pos, &[0x85, 0xC0]); // test eax, eax
    fail_body_patches[fb_n] = emit_jcc_rel32(out, &mut pos, CC_Z);
    fb_n += 1;
    emit_bytes(out, &mut pos, &[0x3C, 0x7F]); // cmp al, 0x7F
    fail_body_patches[fb_n] = emit_jcc_rel32(out, &mut pos, CC_Z);
    fb_n += 1;
    emit_bytes(out, &mut pos, &[0x3C, 0x20]); // cmp al, 0x20
    let j_bc_printable = emit_jcc_rel32(out, &mut pos, CC_AE);
    emit_bytes(out, &mut pos, &[0x3C, 0x09]); // cmp al, '\t'
    let j_bc_tab = emit_jcc_rel32(out, &mut pos, CC_Z);
    emit_bytes(out, &mut pos, &[0x3C, 0x0A]); // cmp al, '\n'
    let j_bc_lf = emit_jcc_rel32(out, &mut pos, CC_Z);
    emit_bytes(out, &mut pos, &[0x3C, 0x0D]); // cmp al, '\r'
    fail_body_patches[fb_n] = emit_jcc_rel32(out, &mut pos, CC_NZ);
    fb_n += 1;

    let lbl_skip_bctrl = pos;
    patch_rel32(out, j_bc_vfs, lbl_skip_bctrl);
    patch_rel32(out, j_bc_printable, lbl_skip_bctrl);
    patch_rel32(out, j_bc_tab, lbl_skip_bctrl);
    patch_rel32(out, j_bc_lf, lbl_skip_bctrl);

    emit_bytes(out, &mut pos, &[0x48, 0x31, 0xC2]); // xor rdx, rax
    emit_bytes(out, &mut pos, &[0x49, 0x0F, 0xAF, 0xD0]); // imul rdx, r8
    emit_bytes(out, &mut pos, &[0xFF, 0xC1]); // inc ecx
    let j_body_back = emit_jmp_rel32(out, &mut pos);
    patch_rel32(out, j_body_back, lbl_body_loop);

    let lbl_body_done = pos;
    patch_rel32(out, j_body_done, lbl_body_done);

    // Ensure non-zero FNV-1a digest (`if rdx == 0 { rdx = 1 }`), write `[rsi + 0x268]` & `[rsi + 0x270] = 1`.
    emit_bytes(out, &mut pos, &[0x48, 0x85, 0xD2]); // test rdx, rdx
    emit_bytes(out, &mut pos, &[0x75, 0x03]); // jnz +3
    emit_bytes(out, &mut pos, &[0x48, 0xFF, 0xC2]); // inc rdx
    emit_bytes(out, &mut pos, &[0x48, 0x89, 0x96, 0x68, 0x02, 0x00, 0x00]); // mov [rsi + 0x268], rdx
    emit_bytes(
        out,
        &mut pos,
        &[0xC7, 0x86, 0x70, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
    ); // mov dword ptr [rsi + 0x270], 1
    let j_exit_ok = emit_jmp_rel32(out, &mut pos);

    // Failure path 1: RejectedPath (`verdict = 2`).
    let lbl_fail_path = pos;
    let mut k = 0usize;
    while k < fp_n {
        patch_rel32(out, fail_path_patches[k], lbl_fail_path);
        k += 1;
    }
    emit_bytes(out, &mut pos, &[0x31, 0xD2]); // xor edx, edx
    emit_bytes(
        out,
        &mut pos,
        &[0xC7, 0x86, 0x70, 0x02, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00],
    );
    let j_exit_fp = emit_jmp_rel32(out, &mut pos);

    // Failure path 2: RejectedBody (`verdict = 3`).
    let lbl_fail_body = pos;
    let mut m = 0usize;
    while m < fb_n {
        patch_rel32(out, fail_body_patches[m], lbl_fail_body);
        m += 1;
    }
    emit_bytes(out, &mut pos, &[0x31, 0xD2]); // xor edx, edx
    emit_bytes(
        out,
        &mut pos,
        &[0xC7, 0x86, 0x70, 0x02, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00],
    );
    let j_exit_fb = emit_jmp_rel32(out, &mut pos);

    // Failure path 3: BadCanary (`verdict = 4`).
    let lbl_fail_canary = pos;
    patch_rel32(out, j_can_zero, lbl_fail_canary);
    patch_rel32(out, j_can_mismatch, lbl_fail_canary);
    emit_bytes(out, &mut pos, &[0x31, 0xD2]); // xor edx, edx
    emit_bytes(
        out,
        &mut pos,
        &[0xC7, 0x86, 0x70, 0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00],
    );

    // Exit cleanly via `SYS_EXIT` (`mov edi, 0x52; int 0x80`).
    let lbl_exit = pos;
    patch_rel32(out, j_exit_ok, lbl_exit);
    patch_rel32(out, j_exit_fp, lbl_exit);
    patch_rel32(out, j_exit_fb, lbl_exit);
    emit_bytes(out, &mut pos, &[0xBF, 0x52, 0x00, 0x00, 0x00, 0xCD, 0x80]);

    pos
}

fn eq_ascii_nocase(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        let ca = if a[i] >= b'A' && a[i] <= b'Z' {
            a[i] + 32
        } else {
            a[i]
        };
        let cb = if b[i] >= b'A' && b[i] <= b'Z' {
            b[i] + 32
        } else {
            b[i]
        };
        if ca != cb {
            return false;
        }
        i += 1;
    }
    true
}

fn trim_ring3_ws(s: &[u8]) -> &[u8] {
    let mut start = 0usize;
    while start < s.len()
        && (s[start] == b' ' || s[start] == b'\t' || s[start] == b'\r' || s[start] == b'\n')
    {
        start += 1;
    }
    let mut end = s.len();
    while end > start
        && (s[end - 1] == b' '
            || s[end - 1] == b'\t'
            || s[end - 1] == b'\r'
            || s[end - 1] == b'\n')
    {
        end -= 1;
    }
    &s[start..end]
}

fn ring3_validate_path(path: &[u8], strict_vfs: bool) -> bool {
    if path.is_empty() || path.len() > IPC_MAILBOX_PATH_CAP || path[0] != b'/' {
        return false;
    }
    let mut i = 0usize;
    while i < path.len() {
        let b = path[i];
        if b <= 0x20 || b >= 0x7F {
            return false;
        }
        if strict_vfs && i + 1 < path.len() && b == b'/' && path[i + 1] == b'/' {
            return false;
        }
        // Reject `..` path traversal segments (`/..`, `../`, or `/../`).
        if b == b'.' && i + 1 < path.len() && path[i + 1] == b'.' {
            let prev_slash = i == 0 || path[i - 1] == b'/';
            let next_slash = i + 2 == path.len() || path[i + 2] == b'/' || path[i + 2] == b'?';
            if prev_slash && next_slash {
                return false;
            }
        }
        i += 1;
    }
    if strict_vfs && path.len() > 1 && path[path.len() - 1] == b'/' {
        return false;
    }
    true
}

fn ring3_validate_body_bytes(body: &[u8]) -> bool {
    if body.len() > IPC_MAILBOX_BODY_CAP {
        return false;
    }
    let mut i = 0usize;
    while i < body.len() {
        let b = body[i];
        if b == 0 || (b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r') || b == 0x7F {
            return false;
        }
        i += 1;
    }
    true
}

fn ring3_is_single_line(body: &[u8]) -> bool {
    let trimmed = trim_ring3_ws(body);
    let mut i = 0usize;
    while i < trimmed.len() {
        if trimmed[i] == b'\n' || trimmed[i] == b'\r' {
            return false;
        }
        i += 1;
    }
    true
}

/// Tokenize and validate a SQL statement in the kernel-mode mailbox lexical pre-filter.
/// Returns `Some((token_count, sql_verb, is_mutating))` or `None` on malformed input.
pub fn ring3_parse_sql_body(body: &[u8]) -> Option<(u8, Ring3SqlVerb, bool)> {
    ring3_parse_sql_body_for_op(body, false)
}

/// Alias for [`ring3_parse_sql_body`]: tokenize and classify a Ring-3 SQL request
/// (including `ALTER` as mutating and `EXPLAIN` as read-only).
pub fn parse_ring3_sql_request(body: &[u8]) -> Option<(u8, Ring3SqlVerb, bool)> {
    ring3_parse_sql_body_for_op(body, false)
}

fn ring3_parse_sql_body_for_op(
    body: &[u8],
    allow_empty_as_tables: bool,
) -> Option<(u8, Ring3SqlVerb, bool)> {
    let ws_trimmed = trim_ring3_ws(body);
    if ws_trimmed.len() > IPC_MAILBOX_BODY_CAP {
        return None;
    }
    if ws_trimmed.is_empty() {
        if allow_empty_as_tables {
            return Some((1, Ring3SqlVerb::Meta, false));
        }
        return None;
    }

    // Strip trailing whitespace and trailing semicolons (`SELECT ... ;;` -> `SELECT ...`),
    // matching `SqlDb`'s `trim_sql`.
    let mut end = ws_trimmed.len();
    while end > 0
        && (ws_trimmed[end - 1] == b' '
            || ws_trimmed[end - 1] == b'\t'
            || ws_trimmed[end - 1] == b'\r'
            || ws_trimmed[end - 1] == b'\n'
            || ws_trimmed[end - 1] == b';')
    {
        end -= 1;
    }
    let trimmed = &ws_trimmed[..end];
    if trimmed.is_empty() {
        return None;
    }

    // 1. Scan character-by-character for single-line structure, balanced single quotes,
    //    and absence of interior unquoted semicolons (stacked multi-statement queries).
    let mut in_quote = false;
    let mut i = 0usize;
    while i < trimmed.len() {
        let b = trimmed[i];
        if b == b'\n' || b == b'\r' {
            return None;
        }
        if in_quote {
            if b == b'\'' {
                if i + 1 < trimmed.len() && trimmed[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_quote = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_quote = true;
            i += 1;
            continue;
        }
        if b == b';' {
            return None;
        }
        i += 1;
    }
    if in_quote {
        return None;
    }

    // 2. Classify using the shared `SqlDb::is_readonly_query` predicate and extract the leading SQL verb.
    let is_ro = crate::sql::SqlDb::is_readonly_query(trimmed);
    let after_prefix = if trimmed.len() >= 9 && eq_ascii_nocase(&trimmed[..9], b"/*triad*/") {
        trim_ring3_ws(&trimmed[9..])
    } else if trimmed.len() >= 5 && eq_ascii_nocase(&trimmed[..5], b"/*t*/") {
        trim_ring3_ws(&trimmed[5..])
    } else {
        trimmed
    };
    let mut first_end = 0usize;
    while first_end < after_prefix.len() {
        let c = after_prefix[first_end];
        if c == b' ' || c == b'\t' || c == b'\r' || c == b'\n' || c == b';' || c == b'(' {
            break;
        }
        first_end += 1;
    }
    if first_end == 0 {
        return None;
    }
    let verb_bytes = &after_prefix[..first_end];
    let verb = if eq_ascii_nocase(verb_bytes, b"SELECT") {
        Ring3SqlVerb::Select
    } else if eq_ascii_nocase(verb_bytes, b".tables")
        || eq_ascii_nocase(verb_bytes, b".schema")
        || eq_ascii_nocase(verb_bytes, b".dump")
        || eq_ascii_nocase(verb_bytes, b"SHOW")
        || eq_ascii_nocase(verb_bytes, b"DESCRIBE")
    {
        Ring3SqlVerb::Meta
    } else if eq_ascii_nocase(verb_bytes, b"INSERT") || eq_ascii_nocase(verb_bytes, b"REPLACE") {
        Ring3SqlVerb::Insert
    } else if eq_ascii_nocase(verb_bytes, b"UPDATE") {
        Ring3SqlVerb::Update
    } else if eq_ascii_nocase(verb_bytes, b"DELETE") {
        Ring3SqlVerb::Delete
    } else if eq_ascii_nocase(verb_bytes, b"CREATE") {
        Ring3SqlVerb::Create
    } else if eq_ascii_nocase(verb_bytes, b"DROP") {
        Ring3SqlVerb::Drop
    } else if eq_ascii_nocase(verb_bytes, b"BEGIN") {
        Ring3SqlVerb::Begin
    } else if eq_ascii_nocase(verb_bytes, b"COMMIT") {
        Ring3SqlVerb::Commit
    } else if eq_ascii_nocase(verb_bytes, b"ROLLBACK") {
        Ring3SqlVerb::Rollback
    } else if eq_ascii_nocase(verb_bytes, b"ALTER") {
        Ring3SqlVerb::Alter
    } else if eq_ascii_nocase(verb_bytes, b"EXPLAIN") {
        Ring3SqlVerb::Explain
    } else {
        return None;
    };
    let is_mutating = !(is_ro || verb == Ring3SqlVerb::Explain);

    let toks = ring3_count_sql_tokens(trimmed);
    if toks == 0 {
        return None;
    }
    Some((toks, verb, is_mutating))
}

fn ring3_count_sql_tokens(s: &[u8]) -> u8 {
    let mut count = 0u8;
    let mut i = 0usize;
    while i < s.len() {
        let b = s[i];
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' || b == b';' {
            i += 1;
            continue;
        }
        count = count.saturating_add(1);
        if b == b'\'' {
            i += 1;
            while i < s.len() {
                if s[i] == b'\'' {
                    if i + 1 < s.len() && s[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if b == b'(' || b == b')' || b == b',' || b == b'=' {
            i += 1;
        } else {
            while i < s.len() {
                let c = s[i];
                if c == b' '
                    || c == b'\t'
                    || c == b'\r'
                    || c == b'\n'
                    || c == b'('
                    || c == b')'
                    || c == b','
                    || c == b'='
                    || c == b'\''
                    || c == b';'
                {
                    break;
                }
                i += 1;
            }
        }
    }
    count
}

/// Tokenize and validate a single-line shell or user-ELF command in the mailbox lexical pre-filter.
pub fn ring3_parse_shell_body(body: &[u8], is_elf_exec: bool) -> Option<u8> {
    let trimmed = trim_ring3_ws(body);
    if trimmed.is_empty() || trimmed.len() > IPC_MAILBOX_BODY_CAP {
        return None;
    }
    if !ring3_is_single_line(trimmed) {
        return None;
    }

    // Extract leading word to see if this is `sql <query>` inside the shell.
    let mut first_end = 0usize;
    while first_end < trimmed.len() && trimmed[first_end] != b' ' && trimmed[first_end] != b'\t' {
        first_end += 1;
    }
    let first_word = &trimmed[..first_end];
    if !is_elf_exec && eq_ascii_nocase(first_word, b"sql") {
        let rest = trim_ring3_ws(&trimmed[first_end..]);
        let (sql_toks, _, _) = ring3_parse_sql_body_for_op(rest, false)?;
        return Some(sql_toks.saturating_add(1));
    }

    if is_elf_exec {
        let mut i = 0usize;
        while i < trimmed.len() {
            let b = trimmed[i];
            if b == b'.' && i + 1 < trimmed.len() && trimmed[i + 1] == b'.' {
                return None;
            }
            if b == b';' || b == b'|' || b == b'`' || b == b'&' || b == b'\'' || b == b'"' {
                return None;
            }
            i += 1;
        }
    }

    let mut toks = 0u8;
    let mut k = 0usize;
    while k < trimmed.len() {
        while k < trimmed.len() && (trimmed[k] == b' ' || trimmed[k] == b'\t') {
            k += 1;
        }
        if k < trimmed.len() {
            toks = toks.saturating_add(1);
            while k < trimmed.len() && trimmed[k] != b' ' && trimmed[k] != b'\t' {
                k += 1;
            }
        }
    }
    if toks == 0 {
        None
    } else {
        Some(toks)
    }
}

fn ring3_count_generic_tokens(path: &[u8], body: &[u8]) -> u8 {
    let mut toks = 0u8;
    let mut i = 0usize;
    while i < path.len() {
        if path[i] != b'/' && (i == 0 || path[i - 1] == b'/') {
            toks = toks.saturating_add(1);
        }
        i += 1;
    }
    let tb = trim_ring3_ws(body);
    let mut k = 0usize;
    while k < tb.len() {
        while k < tb.len() && (tb[k] == b' ' || tb[k] == b'\t') {
            k += 1;
        }
        if k < tb.len() {
            toks = toks.saturating_add(1);
            while k < tb.len() && tb[k] != b' ' && tb[k] != b'\t' {
                k += 1;
            }
        }
    }
    toks.max(1)
}

#[allow(clippy::too_many_arguments)]
fn ring3_compute_parser_digest(
    variant_seed: u64,
    ring3_code: &[u8; SVC_RING3_STUB_LEN],
    canary: u32,
    op_byte: u8,
    token_count: u8,
    sql_verb: u8,
    path: &[u8],
    body: &[u8],
) -> u64 {
    let mut acc = variant_seed
        ^ ((canary as u64) << 32)
        ^ ((op_byte as u64) << 16)
        ^ ((token_count as u64) << 8)
        ^ (sql_verb as u64)
        ^ 0xCBF2_9CE4_8422_2325;
    let mut i = 0usize;
    while i < SVC_RING3_STUB_LEN {
        acc = (acc ^ (ring3_code[i] as u64)).wrapping_mul(0x0000_0100_0000_01B3);
        i += 1;
    }
    let mut p = 0usize;
    while p < path.len() {
        acc = (acc ^ (path[p] as u64)).wrapping_mul(0x0000_0100_0000_01B3);
        p += 1;
    }
    let mut b = 0usize;
    while b < body.len() {
        acc = (acc ^ (body[b] as u64)).wrapping_mul(0x0000_0100_0000_01B3);
        b += 1;
    }
    if acc == 0 {
        1
    } else {
        acc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_profiles_load_only_provisioned_services_and_zero_unused_memory() {
        let mut sup = ServiceSupervisor::empty();
        let mut audit: AuditLogImpl<16> = AuditLogImpl::new();

        // 1. WFE role loads ONLY svc-http; svc-sql and svc-sh are unloaded and zeroed in RAM.
        sup.init_role(NodeRole::Wfe, 100);
        assert_eq!(sup.running_count(), 1);
        assert_eq!(
            sup.services[ServiceId::Http.index()].state,
            ServiceState::Running
        );
        assert!(sup.services[ServiceId::Http.index()].elf_len > 0);
        assert_eq!(
            sup.services[ServiceId::Sql.index()].state,
            ServiceState::Unloaded
        );
        assert_eq!(sup.services[ServiceId::Sql.index()].elf_len, 0);
        assert_eq!(
            sup.services[ServiceId::Shell.index()].state,
            ServiceState::Unloaded
        );
        assert_eq!(sup.services[ServiceId::Shell.index()].elf_len, 0);

        // Calling SQL or Shell endpoints on a WFE-only node is refused with RoleDisabled!
        assert_eq!(
            sup.mediate_endpoint(IpcOp::SqlQuery, true, false, &mut audit),
            Err(ServiceError::RoleDisabled)
        );
        assert_eq!(
            sup.mediate_endpoint(IpcOp::ShellExec, true, true, &mut audit),
            Err(ServiceError::RoleDisabled)
        );
        // Calling HTTP dashboard / status on WFE node succeeds!
        assert!(sup
            .mediate_endpoint(IpcOp::HttpGetDashboard, true, false, &mut audit)
            .is_ok());

        // 2. SQL role loads ONLY svc-sql; svc-http and svc-sh are unloaded.
        sup.set_role(NodeRole::Sql, &mut audit);
        assert_eq!(sup.running_count(), 1);
        assert_eq!(
            sup.services[ServiceId::Http.index()].state,
            ServiceState::Unloaded
        );
        assert_eq!(
            sup.services[ServiceId::Sql.index()].state,
            ServiceState::Running
        );
        assert!(sup
            .mediate_endpoint(IpcOp::SqlQuery, false, false, &mut audit)
            .is_ok());
        assert_eq!(
            sup.mediate_endpoint(IpcOp::HttpGetDashboard, true, false, &mut audit),
            Err(ServiceError::RoleDisabled)
        );
    }

    #[test]
    fn deny_by_default_capability_and_seccomp_policy_blocks_cross_service_actions() {
        let mut sup = ServiceSupervisor::empty();
        let mut audit: AuditLogImpl<16> = AuditLogImpl::new();
        sup.init_role(NodeRole::Full, 42);

        // svc-http is denied direct block storage IO, file open, and exec:
        assert_eq!(
            sup.mediate_syscall(ServiceId::Http, SvcSyscall::StorageIo, &mut audit),
            Err(ServiceError::SeccompDenied)
        );
        assert_eq!(
            sup.mediate_syscall(ServiceId::Http, SvcSyscall::Open, &mut audit),
            Err(ServiceError::SeccompDenied)
        );
        assert_eq!(
            sup.mediate_syscall(ServiceId::Http, SvcSyscall::Exec, &mut audit),
            Err(ServiceError::SeccompDenied)
        );

        // svc-sql is denied raw network socket IO, file open, and exec:
        assert_eq!(
            sup.mediate_syscall(ServiceId::Sql, SvcSyscall::NetIo, &mut audit),
            Err(ServiceError::SeccompDenied)
        );
        assert_eq!(
            sup.mediate_syscall(ServiceId::Sql, SvcSyscall::Open, &mut audit),
            Err(ServiceError::SeccompDenied)
        );
        assert_eq!(
            sup.mediate_syscall(ServiceId::Sql, SvcSyscall::Exec, &mut audit),
            Err(ServiceError::SeccompDenied)
        );

        // svc-sh is denied raw network socket IO and SQL block storage IO:
        assert_eq!(
            sup.mediate_syscall(ServiceId::Shell, SvcSyscall::NetIo, &mut audit),
            Err(ServiceError::SeccompDenied)
        );
        assert_eq!(
            sup.mediate_syscall(ServiceId::Shell, SvcSyscall::StorageIo, &mut audit),
            Err(ServiceError::SeccompDenied)
        );
    }

    #[test]
    fn standing_credential_gate_refuses_every_protected_endpoint_without_session() {
        let mut sup = ServiceSupervisor::empty();
        let mut audit: AuditLogImpl<32> = AuditLogImpl::new();
        sup.init_role(NodeRole::Full, 77);

        let protected_ops = [
            IpcOp::SessionWhoami,
            IpcOp::SessionLogout,
            IpcOp::SqlMutate,
            IpcOp::ShellExec,
            IpcOp::UserElfExec,
            IpcOp::VfsWrite,
            IpcOp::VfsDelete,
        ];
        for op in protected_ops {
            assert_eq!(
                sup.mediate_endpoint(op, true, false, &mut audit),
                Err(ServiceError::Unauthenticated),
                "protected endpoint {:?} must be refused when session_verified == false",
                op
            );
        }

        // With verified session credentials, all protected endpoints succeed and record IPC:
        for op in protected_ops {
            assert!(
                sup.mediate_endpoint(op, true, true, &mut audit).is_ok(),
                "protected endpoint {:?} must succeed when session_verified == true",
                op
            );
        }
        assert!(sup.ipc_total >= 5);
    }

    #[test]
    fn independent_service_rotation_mutates_elf_digest_and_extends_pcr10() {
        let mut sup = ServiceSupervisor::empty();
        let mut audit: AuditLogImpl<16> = AuditLogImpl::new();
        sup.init_role(NodeRole::Full, 1);

        let dig_http_before = sup.services[ServiceId::Http.index()].elf_sha256;
        let dig_sql_before = sup.services[ServiceId::Sql.index()].elf_sha256;
        let pcr_before = sup.svc_pcr10;
        let meas_before = sup.svc_measurements;

        // Rotate ONLY svc-http with seed 9999:
        let dig_http_after = sup
            .rotate_service(ServiceId::Http, 9999, &mut audit)
            .expect("rotate svc-http");
        assert_ne!(
            dig_http_before, dig_http_after,
            "rotating svc-http must produce a new morphed ELF64 binary digest"
        );
        assert_eq!(
            sup.services[ServiceId::Sql.index()].elf_sha256,
            dig_sql_before,
            "rotating svc-http must not disturb svc-sql"
        );
        assert_eq!(sup.services[ServiceId::Http.index()].rotations, 1);
        assert_ne!(sup.svc_pcr10, pcr_before);
        assert_eq!(sup.svc_measurements, meas_before + 1);

        // Crash svc-sql and verify supervisor automatically restarts it on next SQL request:
        sup.simulate_crash(ServiceId::Sql, &mut audit).unwrap();
        assert_eq!(
            sup.services[ServiceId::Sql.index()].state,
            ServiceState::Faulted
        );
        assert!(sup
            .mediate_endpoint(IpcOp::SqlQuery, true, false, &mut audit)
            .is_ok());
        assert_eq!(
            sup.services[ServiceId::Sql.index()].state,
            ServiceState::Running
        );
        assert_eq!(sup.services[ServiceId::Sql.index()].restarts, 1);
    }

    #[test]
    fn distinct_device_keys_boot_distinct_service_variants_and_live_kpti_catches_corruption() {
        let mut audit: AuditLogImpl<16> = AuditLogImpl::new();
        let key_a = [0x11u8; DURABLE_DIGEST_LEN];
        let key_b = [0x22u8; DURABLE_DIGEST_LEN];
        let seed_a = derive_service_base_seed(&key_a);
        let seed_b = derive_service_base_seed(&key_b);
        assert_ne!(seed_a, seed_b);

        let mut sup_a = ServiceSupervisor::empty();
        let mut sup_b = ServiceSupervisor::empty();
        sup_a.init_role(NodeRole::Full, seed_a);
        sup_b.init_role(NodeRole::Full, seed_b);

        for i in 0..SERVICE_COUNT {
            assert_ne!(
                sup_a.services[i].elf_sha256, sup_b.services[i].elf_sha256,
                "nodes with distinct device keys must boot distinct service ELF variants"
            );
        }

        // Verify that corrupting a service's live `user_l4` page table (mapping KERNEL_SECRET_VA
        // or a peer service's VA) is immediately caught by `verify_all_kpti_isolated` and `mediate_syscall`:
        assert!(sup_a.verify_all_kpti_isolated());
        let _ = sup_a.services[ServiceId::Http.index()]
            .user_l4
            .map(KERNEL_SECRET_VA, PTE_PRESENT | PTE_USER);
        assert!(!sup_a.verify_all_kpti_isolated());
        assert_eq!(
            sup_a.mediate_syscall(ServiceId::Http, SvcSyscall::NetIo, &mut audit),
            Err(ServiceError::KptiIsolationFailed)
        );

        // Verify that an eBPF instruction that clobbers the stack canary slot `[r10 - 8]` inside `ctx.stack`
        // is caught by `StackCanaryImpl::verify` with `Err(ServiceError::SandboxTrap)`:
        let sql_idx = ServiceId::Sql.index();
        let header_len = ELF_EHDR_LEN + ELF_PHDR_LEN;
        let smash_insn = BpfInstr::new(bpf_op::BPF_CLASS_ST | bpf_op::BPF_SIZE_W, 10, 0, -8, 0x1337);
        let off = header_len + 3 * 8;
        sup_b.services[sql_idx].elf_image[off] = smash_insn.opcode;
        sup_b.services[sql_idx].elf_image[off + 1] = smash_insn.regs;
        sup_b.services[sql_idx].elf_image[off + 2..off + 4]
            .copy_from_slice(&smash_insn.offset.to_le_bytes());
        sup_b.services[sql_idx].elf_image[off + 4..off + 8]
            .copy_from_slice(&smash_insn.imm.to_le_bytes());
        let elf_len = sup_b.services[sql_idx].elf_len;
        let mut new_dig = [0u8; DURABLE_DIGEST_LEN];
        seal_bytes(&sup_b.services[sql_idx].elf_image[..elf_len], &mut new_dig);
        sup_b.services[sql_idx].elf_sha256 = new_dig;
        assert_eq!(
            sup_b.mediate_endpoint(IpcOp::SqlQuery, true, false, &mut audit),
            Err(ServiceError::SandboxTrap)
        );
    }

    #[test]
    fn role_disabled_refusal_precedes_unauthenticated_across_all_roles() {
        let mut sup = ServiceSupervisor::empty();
        let mut audit: AuditLogImpl<32> = AuditLogImpl::new();

        // On a WFE node, unauthenticated calls to SQL or Shell return RoleDisabled (503),
        // while unauthenticated calls to protected HTTP session ops return Unauthenticated (401).
        sup.init_role(NodeRole::Wfe, 500);
        assert_eq!(
            sup.mediate_endpoint(IpcOp::SqlMutate, true, false, &mut audit),
            Err(ServiceError::RoleDisabled)
        );
        assert_eq!(
            sup.mediate_endpoint(IpcOp::ShellExec, true, false, &mut audit),
            Err(ServiceError::RoleDisabled)
        );
        assert_eq!(
            sup.mediate_endpoint(IpcOp::SessionWhoami, true, false, &mut audit),
            Err(ServiceError::Unauthenticated)
        );

        // On a SQL node, any HTTP gateway call returns RoleDisabled (503), and direct
        // unauthenticated SQL mutations return Unauthenticated (401).
        sup.set_role(NodeRole::Sql, &mut audit);
        assert_eq!(
            sup.mediate_endpoint(IpcOp::ShellExec, true, false, &mut audit),
            Err(ServiceError::RoleDisabled)
        );
        assert_eq!(
            sup.mediate_endpoint(IpcOp::SqlMutate, false, false, &mut audit),
            Err(ServiceError::Unauthenticated)
        );
    }

    #[test]
    fn per_boot_seed_rotation_and_ring3_stub_mailbox_tracking() {
        let mut audit: AuditLogImpl<16> = AuditLogImpl::new();
        let same_key = [0x42u8; DURABLE_DIGEST_LEN];
        let seed_boot1 = derive_service_base_seed_for_boot(&same_key, 1);
        let seed_boot2 = derive_service_base_seed_for_boot(&same_key, 2);
        assert_ne!(
            seed_boot1, seed_boot2,
            "rebooting a node with the same seal_key must mix boot_gen into a fresh service seed"
        );

        let mut sup1 = ServiceSupervisor::empty();
        let mut sup2 = ServiceSupervisor::empty();
        sup1.init_role(NodeRole::Full, seed_boot1);
        sup2.init_role(NodeRole::Full, seed_boot2);
        for i in 0..SERVICE_COUNT {
            assert_ne!(
                sup1.services[i].elf_sha256, sup2.services[i].elf_sha256,
                "consecutive boots on the same node must start with distinct service ELF variants"
            );
            assert_ne!(
                sup1.services[i].ring3_code, sup2.services[i].ring3_code,
                "consecutive boots must also diversify the CPL=3 x86-64 machine-code stub"
            );
            assert_eq!(sup1.services[i].mailbox.pml4_entries, 2);
        }

        let tag = sup1
            .mediate_endpoint(IpcOp::SqlQuery, true, false, &mut audit)
            .expect("mediate SqlQuery");
        let sql_mb = sup1.services[ServiceId::Sql.index()].mailbox;
        assert_eq!(sql_mb.req_seq, 1);
        assert_eq!(sql_mb.last_op, IpcOp::SqlQuery as u8);
        assert_eq!(sql_mb.resp_tag, tag);

        // Verify stage_mailbox_request rejects paths > 64B and bodies > 256B instead of truncating:
        let long_path = [b'a'; IPC_MAILBOX_PATH_CAP + 1];
        assert_eq!(
            sup1.stage_mailbox_request(ServiceId::Sql, &long_path, b"SELECT 1"),
            Err(ServiceError::PayloadTooLarge)
        );
        let long_body = [b'x'; IPC_MAILBOX_BODY_CAP + 1];
        assert_eq!(
            sup1.stage_mailbox_request(ServiceId::Sql, b"/sql", &long_body),
            Err(ServiceError::PayloadTooLarge)
        );
    }

    #[test]
    fn exhaustive_isolation_boundary_fault_injection_matrix_across_all_roles_and_services() {
        let mut audit: AuditLogImpl<64> = AuditLogImpl::new();

        let roles = [NodeRole::Wfe, NodeRole::Sql, NodeRole::Shell, NodeRole::Full];
        let syscalls = [
            SvcSyscall::GetPid,
            SvcSyscall::Yield,
            SvcSyscall::GetTime,
            SvcSyscall::Open,
            SvcSyscall::IpcSend,
            SvcSyscall::NetIo,
            SvcSyscall::StorageIo,
            SvcSyscall::Exec,
        ];
        let all_ops = [
            IpcOp::HttpGetStatus,
            IpcOp::HttpGetTelemetry,
            IpcOp::HttpGetDashboard,
            IpcOp::SessionLogin,
            IpcOp::SessionWhoami,
            IpcOp::SessionLogout,
            IpcOp::SqlQuery,
            IpcOp::SqlMutate,
            IpcOp::ShellExec,
            IpcOp::UserElfExec,
            IpcOp::VfsRead,
            IpcOp::VfsWrite,
            IpcOp::VfsDelete,
            IpcOp::VaultRead,
            IpcOp::VaultWrite,
            IpcOp::GuardQuery,
            IpcOp::GuardControl,
            IpcOp::CronQuery,
            IpcOp::CronControl,
            IpcOp::TriadRpc,
        ];

        // 1. Exhaustive 4 NodeRoles × 3 ServiceIds × 8 SvcSyscalls matrix (96 combinations):
        for role in roles {
            let mut sup = ServiceSupervisor::empty();
            sup.init_role(role, 2026);
            for svc in ServiceId::ALL {
                let expected_policy = svc.policy();
                for sys in syscalls {
                    let res = sup.mediate_syscall(svc, sys, &mut audit);
                    if !role.allows(svc) {
                        assert_eq!(
                            res,
                            Err(ServiceError::RoleDisabled),
                            "role={role:?} svc={svc:?} sys={sys:?} must be RoleDisabled"
                        );
                    } else if !expected_policy.allows_syscall(sys) {
                        assert_eq!(
                            res,
                            Err(ServiceError::SeccompDenied),
                            "role={role:?} svc={svc:?} sys={sys:?} must be SeccompDenied"
                        );
                    } else {
                        assert_eq!(
                            res,
                            Ok(()),
                            "role={role:?} svc={svc:?} sys={sys:?} must be permitted"
                        );
                    }
                }
            }

            // 2. Exhaustive 4 NodeRoles × 19 IpcOps × {unauthenticated, authenticated} matrix (152 combinations):
            for op in all_ops {
                let target = op.target_service();
                for authed in [false, true] {
                    // Direct service invocation (`via_http_gateway = false`):
                    let res_direct = sup.mediate_endpoint(op, false, authed, &mut audit);
                    if !role.allows(target) {
                        assert_eq!(
                            res_direct,
                            Err(ServiceError::RoleDisabled),
                            "direct role={role:?} op={op:?} authed={authed} must be RoleDisabled"
                        );
                    } else if op.requires_session() && !authed {
                        assert_eq!(
                            res_direct,
                            Err(ServiceError::Unauthenticated),
                            "direct role={role:?} op={op:?} unauthed must be Unauthenticated"
                        );
                    } else {
                        assert!(
                            res_direct.is_ok(),
                            "direct role={role:?} op={op:?} authed={authed} must succeed, got {res_direct:?}"
                        );
                    }

                    // Via HTTP gateway (`via_http_gateway = true`): requires both `ServiceId::Http` and `target`:
                    let res_gw = sup.mediate_endpoint(op, true, authed, &mut audit);
                    if !role.allows(ServiceId::Http) || !role.allows(target) {
                        assert_eq!(
                            res_gw,
                            Err(ServiceError::RoleDisabled),
                            "gateway role={role:?} op={op:?} authed={authed} must be RoleDisabled"
                        );
                    } else if op.requires_session() && !authed {
                        assert_eq!(
                            res_gw,
                            Err(ServiceError::Unauthenticated),
                            "gateway role={role:?} op={op:?} unauthed must be Unauthenticated"
                        );
                    } else {
                        assert!(
                            res_gw.is_ok(),
                            "gateway role={role:?} op={op:?} authed={authed} must succeed, got {res_gw:?}"
                        );
                    }
                }
            }
        }

        // 3. Fault Injection A — Capability Stripping (`CapabilityDenied` even when Seccomp allows):
        let mut sup_cap = ServiceSupervisor::empty();
        sup_cap.init_role(NodeRole::Full, 3030);
        sup_cap.services[ServiceId::Sql.index()].policy.cap_mask = 0;
        assert_eq!(
            sup_cap.mediate_syscall(ServiceId::Sql, SvcSyscall::StorageIo, &mut audit),
            Err(ServiceError::CapabilityDenied),
            "stripping DURABLE_WAL_WRITE while Seccomp still allows StorageIo must fail with CapabilityDenied"
        );

        // 4. Fault Injection B — Live ELF64 Single-Bit Code Corruption (`ImaVerificationFailed`):
        let mut sup_ima = ServiceSupervisor::empty();
        sup_ima.init_role(NodeRole::Full, 4040);
        for svc in ServiceId::ALL {
            let idx = svc.index();
            sup_ima.services[idx].elf_image[ELF_EHDR_LEN + ELF_PHDR_LEN + 2] ^= 0x01;
            assert_eq!(
                sup_ima.mediate_syscall(svc, SvcSyscall::GetPid, &mut audit),
                Err(ServiceError::ImaVerificationFailed),
                "single-bit flip in live ELF64 image of {svc:?} must be caught by constant-time IMA SHA-256 check"
            );
        }

        // 5. Fault Injection C — Cross-Service KPTI Page-Table Mapping (`KptiIsolationFailed`):
        for svc in ServiceId::ALL {
            for peer in ServiceId::ALL {
                if svc == peer {
                    continue;
                }
                let mut sup_kpti = ServiceSupervisor::empty();
                sup_kpti.init_role(NodeRole::Full, 5050);
                let _ = sup_kpti.services[svc.index()]
                    .user_l4
                    .map(peer.user_va_base(), PTE_PRESENT | PTE_USER);
                assert!(
                    !sup_kpti.verify_all_kpti_isolated(),
                    "cross-mapping peer {peer:?} VA into {svc:?} user_l4 must fail KPTI verification"
                );
                assert_eq!(
                    sup_kpti.mediate_syscall(svc, SvcSyscall::GetPid, &mut audit),
                    Err(ServiceError::KptiIsolationFailed),
                    "mediate_syscall on {svc:?} with cross-mapped {peer:?} VA must return KptiIsolationFailed"
                );
            }
        }

        // 6. Fault Injection D — Hardware Ring-3 (`CPL=3`) Stub Verification Failure (`SandboxTrap`):
        fn rejecting_ring3_hook(_code: &[u8; SVC_RING3_STUB_LEN], _req: u64, _exp: u64) -> bool {
            false
        }
        fn accepting_ring3_hook(code: &[u8; SVC_RING3_STUB_LEN], req: u64, exp: u64) -> bool {
            code.windows(2).any(|w| w == [0xCD, 0x80]) && (req >> 32) != 0 && exp != 0
        }
        let mut sup_r3 = ServiceSupervisor::empty();
        sup_r3.init_role(NodeRole::Full, 6060);
        sup_r3.set_ring3_hw_hook(rejecting_ring3_hook);
        assert_eq!(
            sup_r3.mediate_endpoint(IpcOp::HttpGetStatus, true, false, &mut audit),
            Err(ServiceError::SandboxTrap),
            "failing hardware CPL=3 stub hook must return SandboxTrap"
        );
        assert_eq!(sup_r3.services[ServiceId::Http.index()].mailbox.cpl3_runs, 0);

        sup_r3.set_ring3_hw_hook(accepting_ring3_hook);
        assert!(sup_r3
            .mediate_endpoint(IpcOp::HttpGetStatus, true, false, &mut audit)
            .is_ok());
        assert_eq!(sup_r3.services[ServiceId::Http.index()].mailbox.cpl3_runs, 1);
    }

    #[test]
    fn regression_item2_mailbox_rejects_oversized_body() {
        let mut sup = ServiceSupervisor::empty();
        sup.init_role(NodeRole::Full, 777);

        let exact_path = [b'p'; IPC_MAILBOX_PATH_CAP];
        let exact_body = [b'b'; IPC_MAILBOX_BODY_CAP];
        assert_eq!(
            sup.stage_mailbox_request(ServiceId::Sql, &exact_path, &exact_body),
            Ok(())
        );
        let mb_before = sup.services[ServiceId::Sql.index()].mailbox;
        assert_eq!(mb_before.req_path_len as usize, IPC_MAILBOX_PATH_CAP);
        assert_eq!(mb_before.req_body_len as usize, IPC_MAILBOX_BODY_CAP);

        let oversized_path = [b'p'; IPC_MAILBOX_PATH_CAP + 1];
        assert_eq!(
            sup.stage_mailbox_request(ServiceId::Sql, &oversized_path, b"SELECT 1"),
            Err(ServiceError::PayloadTooLarge)
        );

        let oversized_body = [b'b'; IPC_MAILBOX_BODY_CAP + 1];
        assert_eq!(
            sup.stage_mailbox_request(ServiceId::Sql, b"/sql", &oversized_body),
            Err(ServiceError::PayloadTooLarge)
        );
        // Existing staged mailbox content must not be silently overwritten on rejection:
        let mb_after = sup.services[ServiceId::Sql.index()].mailbox;
        assert_eq!(mb_after.req_seq, mb_before.req_seq);
        assert_eq!(mb_after.req_body_len, mb_before.req_body_len);
    }

    #[test]
    fn ring3_user_space_request_parser_rejects_injections_and_diversifies_across_rotations() {
        let mut sup = ServiceSupervisor::empty();
        let mut audit: AuditLogImpl<64> = AuditLogImpl::new();
        sup.init_role(NodeRole::Full, 0xCAFE_2026);

        // 1. Valid SQL SELECT & INSERT parsed in isolated svc-sql Ring-3 mailbox:
        sup.stage_mailbox_request(
            ServiceId::Sql,
            b"/sql",
            b"SELECT k, v FROM kv WHERE k = 'cluster.role'",
        )
        .unwrap();
        let sum_sel = sup
            .parse_and_validate_ring3_mailbox(IpcOp::SqlQuery, &mut audit)
            .expect("valid SELECT must pass Ring-3 parser");
        assert_eq!(sum_sel.service, ServiceId::Sql);
        assert_eq!(sum_sel.user_va, ServiceId::Sql.user_va_base());
        assert_eq!(sum_sel.sql_verb, Ring3SqlVerb::Select);
        assert!(!sum_sel.is_mutating);
        assert!(sum_sel.token_count >= 8);

        // Rotating svc-sql mutates the Ring-3 parser bytecode digest while preserving exact classification:
        let _ = sup
            .rotate_service(ServiceId::Sql, 0xBEEF_9999, &mut audit)
            .unwrap();
        sup.stage_mailbox_request(
            ServiceId::Sql,
            b"/sql",
            b"SELECT k, v FROM kv WHERE k = 'cluster.role'",
        )
        .unwrap();
        let sum_sel_rotated = sup
            .parse_and_validate_ring3_mailbox(IpcOp::SqlQuery, &mut audit)
            .unwrap();
        assert_eq!(sum_sel_rotated.sql_verb, Ring3SqlVerb::Select);
        assert_eq!(sum_sel_rotated.token_count, sum_sel.token_count);
        assert_ne!(
            sum_sel_rotated.parser_digest, sum_sel.parser_digest,
            "rotating svc-sql must diversify the Ring-3 parser bytecode digest"
        );

        // 2. Read-only `SqlQuery` channel refuses mutating SQL verbs in Ring-3 user space:
        for mutating_sql in [
            b"INSERT INTO kv VALUES ('a', 'b', 1)".as_slice(),
            b"UPDATE kv SET v = 'x' WHERE k = 'a'".as_slice(),
            b"DELETE FROM kv".as_slice(),
            b"DROP TABLE kv".as_slice(),
        ] {
            sup.stage_mailbox_request(ServiceId::Sql, b"/sql", mutating_sql)
                .unwrap();
            assert_eq!(
                sup.parse_and_validate_ring3_mailbox(IpcOp::SqlQuery, &mut audit),
                Err(ServiceError::Unauthenticated),
                "mutating SQL on SqlQuery must be refused in Ring-3 before SqlDb runs"
            );
        }

        // 3. Edge-case & Malformed SQL payloads (empty on SqlMutate, unbalanced quotes,
        //    stacked multi-statement injection, unknown verb, NUL/control bytes, embedded newlines)
        //    are rejected with `BadRequest` without inflating `policy_denials` or `requests_served`:
        let sql_denials_before = sup.services[ServiceId::Sql.index()].policy_denials;
        let bad_sql_payloads: &[&[u8]] = &[
            b"",
            b"   \t\r\n  ",
            b";;;",
            b"SELECT * FROM kv WHERE k = 'unterminated",
            b"SELECT * FROM kv; DROP TABLE kv",
            b"INSERT INTO kv VALUES ('a', 'b', 1); DELETE FROM kv",
            b"SELECT * FROM kv\nDROP TABLE kv",
            b"SELECT * FROM kv WHERE k = 'a\0b'",
            b"SELECT * FROM kv WHERE k = 'a\x07b'",
            b"FOOBAR * FROM kv",
        ];
        for bad in bad_sql_payloads {
            sup.stage_mailbox_request(ServiceId::Sql, b"/sql", bad)
                .unwrap();
            assert_eq!(
                sup.validate_mailbox_request_prefilter(IpcOp::SqlMutate, &mut audit),
                Err(ServiceError::BadRequest),
                "malformed SQL {:?} must return BadRequest",
                core::str::from_utf8(bad).unwrap_or("<binary>")
            );
        }
        assert_eq!(
            sup.services[ServiceId::Sql.index()].policy_denials,
            sql_denials_before,
            "BadRequest pre-filter rejections must not inflate policy_denials"
        );

        // Valid SQL edge cases (`""` on SqlQuery -> `.tables`, `SELECT ... ;;`, `.TABLES`, `.dump`):
        for valid_ro_sql in [
            b"".as_slice(),
            b"SELECT * FROM kv ;;".as_slice(),
            b".TABLES".as_slice(),
            b".dump kv".as_slice(),
        ] {
            sup.stage_mailbox_request(ServiceId::Sql, b"/sql", valid_ro_sql)
                .unwrap();
            let sum_ro = sup
                .validate_mailbox_request_prefilter(IpcOp::SqlQuery, &mut audit)
                .expect("valid read-only SQL edge case must pass pre-filter");
            assert!(!sum_ro.is_mutating);
        }

        // 4. Adversarial Path Traversal & Malformed Paths rejected with `BadRequest`:
        let sh_denials_before = sup.services[ServiceId::Shell.index()].policy_denials;
        let bad_paths: &[&[u8]] = &[
            b"",
            b"relative/path",
            b"/../etc/os-release",
            b"/fs/../../etc/shadow",
            b"/var/..//secret",
            b"/var/bad\0path",
            b"/var/bad path",
        ];
        for bad_p in bad_paths {
            sup.stage_mailbox_request(ServiceId::Shell, bad_p, b"ok")
                .unwrap();
            assert_eq!(
                sup.validate_mailbox_request_prefilter(IpcOp::VfsWrite, &mut audit),
                Err(ServiceError::BadRequest),
                "bad path {:?} must return BadRequest",
                core::str::from_utf8(bad_p).unwrap_or("<binary>")
            );
        }

        // Binary bodies are permitted on `IpcOp::VfsWrite`:
        sup.stage_mailbox_request(
            ServiceId::Shell,
            b"/var/blob.bin",
            b"\x00\x01\x02\x7f\xfe\xff",
        )
        .unwrap();
        assert!(sup
            .validate_mailbox_request_prefilter(IpcOp::VfsWrite, &mut audit)
            .is_ok());

        // 5. Valid single-line shell arguments (`write /var/note it's`, `a;b`, `fish&chips`) pass,
        //    while empty/multi-line commands and `..` ELF paths are rejected with `BadRequest`:
        for valid_sh in [
            b"write /var/note it's".as_slice(),
            b"write /var/note a;b".as_slice(),
            b"write /var/note fish&chips".as_slice(),
        ] {
            sup.stage_mailbox_request(ServiceId::Shell, b"/sh", valid_sh)
                .unwrap();
            assert!(
                sup.validate_mailbox_request_prefilter(IpcOp::ShellExec, &mut audit)
                    .is_ok(),
                "valid single-line shell command {:?} must pass pre-filter",
                core::str::from_utf8(valid_sh).unwrap()
            );
        }
        let bad_shell_cmds: &[&[u8]] = &[
            b"",
            b"   \t  ",
            b"status\nreboot",
            b"status\r\nhalt",
            b"sql SELECT * FROM kv; DROP TABLE kv",
        ];
        for bad_sh in bad_shell_cmds {
            sup.stage_mailbox_request(ServiceId::Shell, b"/sh", bad_sh)
                .unwrap();
            assert_eq!(
                sup.validate_mailbox_request_prefilter(IpcOp::ShellExec, &mut audit),
                Err(ServiceError::BadRequest),
                "malformed shell command {:?} must return BadRequest",
                core::str::from_utf8(bad_sh).unwrap_or("<binary>")
            );
        }
        sup.stage_mailbox_request(ServiceId::Shell, b"/exec", b"/bin/../sbin/init")
            .unwrap();
        assert_eq!(
            sup.validate_mailbox_request_prefilter(IpcOp::UserElfExec, &mut audit),
            Err(ServiceError::BadRequest)
        );
        assert_eq!(
            sup.services[ServiceId::Shell.index()].policy_denials,
            sh_denials_before,
            "BadRequest pre-filter rejections must not inflate policy_denials"
        );
        assert!(sup.services[ServiceId::Sql.index()].mailbox.ring3_parser_rejects >= 10);
        assert!(sup.services[ServiceId::Shell.index()].mailbox.ring3_parser_rejects >= 13);
    }

    #[test]
    fn ring3_cap_hook_passes_service_cap_mask_and_fault_auto_restarts_on_mailbox_dispatch() {
        use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        static FORCE_TRAP: AtomicBool = AtomicBool::new(false);
        static OBSERVED_CAP_MASK: AtomicU64 = AtomicU64::new(u64::MAX);

        fn cap_checking_hook(
            svc: ServiceId,
            code: &[u8; SVC_RING3_STUB_LEN],
            req: u64,
            exp: u64,
            cap_mask: u64,
        ) -> bool {
            OBSERVED_CAP_MASK.store(cap_mask, Ordering::SeqCst);
            if FORCE_TRAP.load(Ordering::SeqCst) {
                return false;
            }
            cap_mask == svc.policy().cap_mask
                && cap_mask != u64::MAX
                && code.windows(2).any(|w| w == [0xCD, 0x80])
                && (req >> 32) != 0
                && exp != 0
        }

        let mut sh = crate::shell::OsShell::new();
        sh.svc.set_ring3_cap_hw_hook(cap_checking_hook);

        // 1. Force a hardware Ring-3 fault during SqlQuery mailbox dispatch:
        FORCE_TRAP.store(true, Ordering::SeqCst);
        let mut resp = [0u8; 512];
        assert_eq!(
            sh.dispatch_mailbox_op(
                IpcOp::SqlQuery,
                true,
                false,
                1,
                b"/sql",
                b"SELECT k FROM kv",
                &mut resp
            ),
            Err(ServiceError::SandboxTrap)
        );
        // Hook must have received svc-sql's bounded capability mask (NOT u64::MAX),
        // and the faulted service must enter ServiceState::Faulted:
        assert_eq!(
            OBSERVED_CAP_MASK.load(Ordering::SeqCst),
            ServiceId::Sql.policy().cap_mask
        );
        assert_eq!(
            sh.svc.services[ServiceId::Sql.index()].state,
            ServiceState::Faulted,
            "hardware Ring-3 trap must mark target service Faulted"
        );

        // 2. Subsequent mailbox dispatch after clearing the transient fault must automatically
        //    restart svc-sql via ensure_running instead of returning RoleDisabled:
        FORCE_TRAP.store(false, Ordering::SeqCst);
        let (status, len) = sh
            .dispatch_mailbox_op(
                IpcOp::SqlQuery,
                true,
                false,
                1,
                b"/sql",
                b"SELECT k FROM kv",
                &mut resp,
            )
            .expect("Faulted service must auto-restart on next dispatch_mailbox_op");
        assert_eq!(status, 200);
        assert!(len > 0);
        assert_eq!(
            sh.svc.services[ServiceId::Sql.index()].state,
            ServiceState::Running
        );
        assert_eq!(sh.svc.services[ServiceId::Sql.index()].restarts, 1);
    }

    #[test]
    fn canary_derivation_never_produces_zero_on_collision_seed() {
        let mut sup = ServiceSupervisor::empty();
        sup.init_role(NodeRole::Full, 1);
        let mut audit: AuditLogImpl<16> = AuditLogImpl::new();
        // (0x5356_4C1Cu32.wrapping_mul(0x9E37_79B9)) ^ 0xA55A_3C3C == 0
        sup.rotate_service(ServiceId::Http, 0x5356_4C1C, &mut audit)
            .unwrap();
        assert_ne!(
            sup.services[ServiceId::Http.index()].mailbox.canary, 0,
            "mailbox canary must never evaluate to 0 on 32-bit bijective collision seed"
        );
        sup.stage_mailbox_request(ServiceId::Http, b"/status", b"")
            .unwrap();
        assert!(
            sup.validate_mailbox_request_prefilter(IpcOp::HttpGetStatus, &mut audit)
                .is_ok()
        );
    }

    #[test]
    fn stage16_ring3_mailbox_worker_codegen_diversity_and_fault_auto_restart() {
        let mut code_a = [0u8; SVC_RING3_WORKER_CAP];
        let mut code_b = [0u8; SVC_RING3_WORKER_CAP];
        let len_a = build_ring3_mailbox_worker_code(ServiceId::Http, 0x1111_2222_3333_4444, &mut code_a);
        let len_b = build_ring3_mailbox_worker_code(ServiceId::Http, 0x9999_AAAA_BBBB_CCCC, &mut code_b);
        assert!((64..=SVC_RING3_WORKER_CAP).contains(&len_a));
        assert!((64..=SVC_RING3_WORKER_CAP).contains(&len_b));
        assert_ne!(
            &code_a[..len_a],
            &code_b[..len_b],
            "MTD variant seeds must diversify Ring-3 mailbox worker machine code"
        );
        // Verify position-independent `mov rsi, rsp; and rsi, -4096` and `int 0x80` exit exist.
        assert!(code_a[..len_a]
            .windows(10)
            .any(|w| w == [0x48, 0x89, 0xE6, 0x48, 0x81, 0xE6, 0x00, 0xF0, 0xFF, 0xFF]));
        assert!(code_a[..len_a].windows(2).any(|w| w == [0xCD, 0x80]));

        fn mock_ring3_mailbox_hw(
            _svc: ServiceId,
            code: &[u8],
            _canary: u32,
            is_vfs_op: bool,
            path: &[u8],
            body: &[u8],
            expected_fnv: u64,
        ) -> Ring3MailboxHwVerdict {
            // Detect injected `ud2` (`0F 0B`) hardware trap!
            if code.len() >= 2 && code[0] == 0x0F && code[1] == 0x0B {
                return Ring3MailboxHwVerdict::FaultedOrPreempted;
            }
            if !ring3_validate_path(path, is_vfs_op) {
                return Ring3MailboxHwVerdict::RejectedPath;
            }
            if !is_vfs_op {
                for &b in body {
                    if b == 0 || b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7F {
                        return Ring3MailboxHwVerdict::RejectedBody;
                    }
                }
            }
            Ring3MailboxHwVerdict::Ok(expected_fnv)
        }

        let mut sh = crate::OsShell::new();
        sh.svc.set_ring3_mailbox_hw_hook(mock_ring3_mailbox_hw);
        let mut resp = [0u8; 256];

        // 1. Valid request executes CPL=3 mailbox worker and succeeds.
        let (st, n) = sh
            .dispatch_mailbox_op(IpcOp::HttpGetStatus, true, false, 1, b"/status", b"", &mut resp)
            .expect("valid CPL=3 mailbox dispatch");
        assert_eq!(st, 200);
        assert!(n > 0);

        // 2. Path traversal (`..`) is rejected inside the CPL=3 worker (`BadRequest`).
        assert_eq!(
            sh.dispatch_mailbox_op(
                IpcOp::HttpGetStatus,
                true,
                false,
                1,
                b"/../etc/passwd",
                b"",
                &mut resp,
            ),
            Err(ServiceError::BadRequest)
        );

        // 3. Control-byte injection in non-VFS body is rejected inside the CPL=3 worker (`BadRequest`).
        assert_eq!(
            sh.dispatch_mailbox_op(
                IpcOp::SqlQuery,
                true,
                false,
                1,
                b"/sql",
                b"SELECT 1\0DROP TABLE kv",
                &mut resp,
            ),
            Err(ServiceError::BadRequest)
        );

        // 4. One-shot `ud2` Ring-3 fault injection isolates `ServiceId::Http` (`Faulted`) while
        //    `Sql` and `Shell` keep running, and auto-restarts `Http` on the next call!
        sh.svc.arm_ring3_fault_injection_once(ServiceId::Http);
        assert_eq!(
            sh.dispatch_mailbox_op(
                IpcOp::HttpGetStatus,
                true,
                false,
                1,
                b"/status",
                b"",
                &mut resp,
            ),
            Err(ServiceError::SandboxTrap)
        );
        assert_eq!(
            sh.svc.services[ServiceId::Http.index()].state,
            ServiceState::Faulted
        );
        assert_eq!(
            sh.svc.services[ServiceId::Sql.index()].state,
            ServiceState::Running
        );
        assert_eq!(
            sh.svc.services[ServiceId::Shell.index()].state,
            ServiceState::Running
        );

        let (st2, _) = sh
            .dispatch_mailbox_op(IpcOp::HttpGetStatus, true, false, 1, b"/status", b"", &mut resp)
            .expect("Faulted CPL=3 service must auto-restart on next request");
        assert_eq!(st2, 200);
        assert_eq!(
            sh.svc.services[ServiceId::Http.index()].state,
            ServiceState::Running
        );
        assert_eq!(sh.svc.services[ServiceId::Http.index()].restarts, 1);

        // 5. Forged FNV-1a digest from a compromised CPL=3 worker must be caught as `SandboxTrap`!
        fn forged_fnv_hook(
            _svc: ServiceId,
            _code: &[u8],
            _canary: u32,
            _is_vfs_op: bool,
            _path: &[u8],
            _body: &[u8],
            expected_fnv: u64,
        ) -> Ring3MailboxHwVerdict {
            Ring3MailboxHwVerdict::Ok(expected_fnv ^ 0xDEAD)
        }
        sh.svc.set_ring3_mailbox_hw_hook(forged_fnv_hook);
        assert_eq!(
            sh.dispatch_mailbox_op(
                IpcOp::HttpGetStatus,
                true,
                false,
                1,
                b"/status",
                b"",
                &mut resp,
            ),
            Err(ServiceError::SandboxTrap)
        );
    }

    #[test]
    fn rbac_role_and_unauthenticated_refusal_matrix_across_all_node_roles() {
        use crate::rbac::Role;

        let mut audit: AuditLogImpl<64> = AuditLogImpl::new();
        let node_roles = [NodeRole::Full, NodeRole::Wfe, NodeRole::Sql, NodeRole::Shell];
        let ops = [
            IpcOp::AuditRead,
            IpcOp::MetricsRead,
            IpcOp::UserAdmin,
            IpcOp::SqlQuery,
            IpcOp::SqlMutate,
            IpcOp::VfsWrite,
            IpcOp::VfsDelete,
            IpcOp::ShellExec,
            IpcOp::TriadRpc,
            IpcOp::VaultRead,
            IpcOp::VaultWrite,
            IpcOp::HttpGetMemTelemetry,
        ];

        for node_role in node_roles {
            let mut sup = ServiceSupervisor::empty();
            sup.init_role(node_role, 2026);

            for op in ops {
                let target = op.target_service();
                for via_http in [false, true] {
                    let role_enabled =
                        node_role.allows(target) && (!via_http || node_role.allows(ServiceId::Http));

                    // 1. Unauthenticated caller MUST be refused (`RoleDisabled` if service unloaded,
                    //    `Unauthenticated` if op requires a session, `Ok` only for public `SqlQuery`).
                    let unauth = sup.mediate_endpoint_with_role(op, None, via_http, false, &mut audit);
                    if !role_enabled {
                        assert_eq!(
                            unauth,
                            Err(ServiceError::RoleDisabled),
                            "unauth node={node_role:?} op={op:?} gw={via_http}"
                        );
                    } else if op.requires_session() {
                        assert_eq!(
                            unauth,
                            Err(ServiceError::Unauthenticated),
                            "unauth node={node_role:?} op={op:?} gw={via_http}"
                        );
                    } else {
                        assert!(
                            unauth.is_ok(),
                            "public op {op:?} on node={node_role:?} gw={via_http} should pass"
                        );
                    }

                    // 2. Claiming `session_verified=true` with `role=None` on a protected op MUST still fail closed (`Unauthenticated`).
                    if role_enabled && op.requires_session() {
                        assert_eq!(
                            sup.mediate_endpoint_with_role(op, None, via_http, true, &mut audit),
                            Err(ServiceError::Unauthenticated),
                            "missing role on protected op={op:?} must return Unauthenticated"
                        );
                    }

                    // 3. Authenticated caller with EACH RBAC role MUST enforce `Forbidden` vs `Ok`:
                    for rbac_role in Role::ALL {
                        let res = sup.mediate_endpoint_with_role(
                            op,
                            Some(rbac_role),
                            via_http,
                            true,
                            &mut audit,
                        );
                        if !role_enabled {
                            assert_eq!(
                                res,
                                Err(ServiceError::RoleDisabled),
                                "node={node_role:?} rbac={rbac_role:?} op={op:?} gw={via_http}"
                            );
                        } else if !rbac_role.allows(op) {
                            assert_eq!(
                                res,
                                Err(ServiceError::Forbidden),
                                "insufficient role node={node_role:?} rbac={rbac_role:?} op={op:?} gw={via_http}"
                            );
                        } else {
                            assert!(
                                res.is_ok(),
                                "authorized node={node_role:?} rbac={rbac_role:?} op={op:?} gw={via_http} got {res:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn ring3_sql_alter_explain_and_2048b_mailbox_body_cap() {
        assert_eq!(IPC_MAILBOX_BODY_CAP, 2048);

        // ALTER is mutating; EXPLAIN is read-only.
        let (toks_alt, verb_alt, mut_alt) =
            parse_ring3_sql_request(b"ALTER TABLE kv ADD COLUMN tag TEXT DEFAULT 'x'").unwrap();
        assert_eq!(verb_alt, Ring3SqlVerb::Alter);
        assert!(mut_alt);
        assert!(toks_alt >= 7);

        let (toks_exp, verb_exp, mut_exp) =
            parse_ring3_sql_request(b"EXPLAIN SELECT * FROM kv WHERE k = 'a'").unwrap();
        assert_eq!(verb_exp, Ring3SqlVerb::Explain);
        assert!(!mut_exp);
        assert!(toks_exp >= 8);

        let mut sup = ServiceSupervisor::empty();
        let mut audit: AuditLogImpl<32> = AuditLogImpl::new();
        sup.init_role(NodeRole::Full, 0xABCD_1234);

        // ALTER on read-only SqlQuery channel is refused; ALTER on SqlMutate passes pre-filter.
        sup.stage_mailbox_request(
            ServiceId::Sql,
            b"/sql",
            b"ALTER TABLE kv ADD COLUMN owner INT",
        )
        .unwrap();
        assert_eq!(
            sup.validate_mailbox_request_prefilter(IpcOp::SqlQuery, &mut audit),
            Err(ServiceError::Unauthenticated)
        );
        let sum_alt = sup
            .validate_mailbox_request_prefilter(IpcOp::SqlMutate, &mut audit)
            .unwrap();
        assert_eq!(sum_alt.sql_verb, Ring3SqlVerb::Alter);
        assert!(sum_alt.is_mutating);

        // EXPLAIN passes read-only SqlQuery channel.
        sup.stage_mailbox_request(ServiceId::Sql, b"/sql", b"EXPLAIN SELECT * FROM kv")
            .unwrap();
        let sum_exp = sup
            .validate_mailbox_request_prefilter(IpcOp::SqlQuery, &mut audit)
            .unwrap();
        assert_eq!(sum_exp.sql_verb, Ring3SqlVerb::Explain);
        assert!(!sum_exp.is_mutating);

        // REPLACE INTO parses as mutating Insert (refused on SqlQuery, allowed on SqlMutate).
        sup.stage_mailbox_request(
            ServiceId::Sql,
            b"/sql",
            b"REPLACE INTO kv VALUES ('k1', 'v1', 1)",
        )
        .unwrap();
        assert_eq!(
            sup.validate_mailbox_request_prefilter(IpcOp::SqlQuery, &mut audit),
            Err(ServiceError::Unauthenticated)
        );
        let sum_rep = sup
            .validate_mailbox_request_prefilter(IpcOp::SqlMutate, &mut audit)
            .unwrap();
        assert_eq!(sum_rep.sql_verb, Ring3SqlVerb::Insert);
        assert!(sum_rep.is_mutating);

        // Wide 1024-byte SQL query (> old 256B cap, > 512B hw worker page prefix) validates cleanly
        // both with and without the hardware CPL=3 mailbox hook; 2049-byte query returns PayloadTooLarge.
        let mut wide_sql = [b' '; 1024];
        let prefix = b"SELECT k FROM kv WHERE k = '";
        wide_sql[..prefix.len()].copy_from_slice(prefix);
        let mut idx = prefix.len();
        while idx < 1023 {
            wide_sql[idx] = b'a';
            idx += 1;
        }
        wide_sql[1023] = b'\'';

        fn mock_hw_512(
            _svc: ServiceId,
            _code: &[u8],
            _canary: u32,
            _is_vfs: bool,
            _path: &[u8],
            body: &[u8],
            expected_fnv: u64,
        ) -> Ring3MailboxHwVerdict {
            if body.len() > 512 {
                return Ring3MailboxHwVerdict::RejectedBody;
            }
            Ring3MailboxHwVerdict::Ok(expected_fnv)
        }
        sup.set_ring3_mailbox_hw_hook(mock_hw_512);
        sup.stage_mailbox_request(ServiceId::Sql, b"/sql", &wide_sql)
            .unwrap();
        let sum_wide = sup
            .validate_mailbox_request_prefilter(IpcOp::SqlQuery, &mut audit)
            .unwrap();
        assert_eq!(sum_wide.sql_verb, Ring3SqlVerb::Select);
        assert!(!sum_wide.is_mutating);

        let oversized = [b'a'; IPC_MAILBOX_BODY_CAP + 1];
        assert_eq!(
            sup.stage_mailbox_request(ServiceId::Sql, b"/sql", &oversized),
            Err(ServiceError::PayloadTooLarge)
        );
    }
}
