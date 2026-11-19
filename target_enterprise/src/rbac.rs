//! Enterprise Multi-User Identity, Role-Based Access Control (RBAC),
//! PBKDF2-HMAC-SHA256 Credential Verification, Bounded Persistence (`CTTLID01`),
//! and Tamper-Evident Hash-Chained Audit Log (`rbac`).
//!
//! Pure `no_std` implementation designed to operate inside Cuttle OS's fixed
//! kernel budgets with zero silent truncation and explicit secret zeroization.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::durable_seal::{constant_time_eq, is_seal_key_set, zeroize_secret_bytes, DURABLE_DIGEST_LEN};
use crate::svc_runtime::IpcOp;
use crate::tls::hmac_sha256_parts;
use crate::vfs::{normalise_path, validate_path, CallerCreds, PAGED_VFS_MAX_INODES};
use cuttle_contracts::{FS_MODE_PERM_MASK, FS_PATH_MAX};

type HmacSha256 = Hmac<Sha256>;

/// Maximum number of user accounts stored in [`UserTable`].
pub const MAX_USERS: usize = 16;
/// Maximum number of groups stored in [`UserTable`].
pub const MAX_GROUPS: usize = 8;
/// Maximum byte length of a username.
pub const MAX_USERNAME_LEN: usize = 16;
/// Maximum byte length of a group name.
pub const MAX_GROUPNAME_LEN: usize = 16;
/// Maximum supplementary group memberships per user.
pub const MAX_EXTRA_GIDS: usize = 4;
/// Maximum accepted plaintext password byte length (oversized inputs are rejected, never truncated).
pub const MAX_PASSWORD_LEN: usize = 128;
/// Per-user PBKDF2 salt byte length (128 bits).
pub const PBKDF2_SALT_LEN: usize = 16;
/// PBKDF2-HMAC-SHA256 derived credential verifier length (256 bits).
pub const PBKDF2_HASH_LEN: usize = 32;
/// Default PBKDF2-HMAC-SHA256 iteration count (tuned for bare-metal TCG responsiveness).
pub const PBKDF2_DEFAULT_ITERS: u32 = 10_000;
/// Minimum permitted PBKDF2 iteration count for stored user credentials.
pub const PBKDF2_MIN_ITERS: u32 = 1_000;
/// Maximum permitted PBKDF2 iteration count (caps login CPU DoS).
pub const PBKDF2_MAX_ITERS: u32 = 100_000;
/// Per-user HMAC/API key byte length (256 bits).
pub const API_KEY_LEN: usize = 32;
/// Consecutive failed authentication attempts before account lockout engages.
pub const MAX_FAILED_ATTEMPTS: u8 = 5;
/// Default lockout duration in kernel ticks after [`MAX_FAILED_ATTEMPTS`] consecutive failures.
pub const LOCKOUT_COOLDOWN_TICKS: u64 = 300;
/// Binary persistence header magic for serialized identity + VFS permission state.
pub const IDENTITY_BLOB_MAGIC: [u8; 8] = *b"CTTLID01";
/// Binary persistence format version.
pub const IDENTITY_BLOB_VERSION: u16 = 1;
/// Hard ceiling on serialized `CTTLID01` identity blob size in bytes.
pub const IDENTITY_BLOB_MAX_BYTES: usize = 4096;
/// Kernel-protected VFS path storing encrypted identity persistence state.
pub const IDENTITY_VFS_PATH: &[u8] = b"/etc/identity.cttl";
/// Maximum non-default VFS permission metadata entries persisted in `CTTLID01`.
pub const MAX_VFS_META_RECORDS: usize = PAGED_VFS_MAX_INODES;
/// Maximum byte length of an enterprise audit action label.
pub const AUDIT_ACTION_LEN: usize = 24;
/// Maximum byte length of an enterprise audit resource identifier.
pub const AUDIT_RESOURCE_LEN: usize = 32;
/// Default ring capacity for [`EnterpriseAuditLog64`].
pub const ENTERPRISE_AUDIT_CAP: usize = 64;

const BLOB_HEADER_LEN: usize = 20;
const BLOB_TRAILER_LEN: usize = 32;

const USER_FLAG_ENABLED: u8 = 1 << 0;
const USER_FLAG_HAS_PASSWORD: u8 = 1 << 1;
const USER_FLAG_HAS_API_KEY: u8 = 1 << 2;
const USER_FLAG_KNOWN_MASK: u8 = USER_FLAG_ENABLED | USER_FLAG_HAS_PASSWORD | USER_FLAG_HAS_API_KEY;

/// Enterprise RBAC role assigned to each user account and authenticated session.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// Full administrative authority across all services, identity/RBAC, VFS ownership, audit, and system control.
    Admin = 0,
    /// Operational mutations (SQL writes, VFS writes subject to POSIX permissions, guard/cron/shell ops) without user admin or `/audit` export.
    Operator = 1,
    /// Read-only inspection plus `/audit` log read/verify and `/metrics` telemetry.
    Auditor = 2,
    /// Read-only SQL/VFS/status/metrics access without mutations or `/audit` access.
    ReadOnly = 3,
    /// Scoped service-to-service operations (SQL/VFS/TriadRpc) without interactive admin, shell, metrics, or audit export.
    Service = 4,
}

impl Role {
    /// All defined RBAC roles in canonical order.
    pub const ALL: [Role; 5] = [
        Role::Admin,
        Role::Operator,
        Role::Auditor,
        Role::ReadOnly,
        Role::Service,
    ];

    /// Decode a wire/discriminant byte into a [`Role`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Role::Admin),
            1 => Some(Role::Operator),
            2 => Some(Role::Auditor),
            3 => Some(Role::ReadOnly),
            4 => Some(Role::Service),
            _ => None,
        }
    }

    /// Canonical lowercase ASCII role label.
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Role::Admin => b"admin",
            Role::Operator => b"operator",
            Role::Auditor => b"auditor",
            Role::ReadOnly => b"readonly",
            Role::Service => b"service",
        }
    }

    /// Parse a role name from ASCII bytes (case-insensitive).
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if eq_ascii_nocase(raw, b"admin") {
            Some(Role::Admin)
        } else if eq_ascii_nocase(raw, b"operator") {
            Some(Role::Operator)
        } else if eq_ascii_nocase(raw, b"auditor") {
            Some(Role::Auditor)
        } else if eq_ascii_nocase(raw, b"readonly")
            || eq_ascii_nocase(raw, b"read-only")
            || eq_ascii_nocase(raw, b"ro")
        {
            Some(Role::ReadOnly)
        } else if eq_ascii_nocase(raw, b"service") || eq_ascii_nocase(raw, b"svc") {
            Some(Role::Service)
        } else {
            None
        }
    }

    /// Pure RBAC permission matrix: returns `true` iff `self` is permitted to execute `op`.
    pub const fn allows(self, op: IpcOp) -> bool {
        allows(self, op)
    }
}

/// Pure RBAC permission matrix mapping `(role, op)` to authorization verdict.
pub const fn allows(role: Role, op: IpcOp) -> bool {
    match op {
        // Public status, dashboard, session lifecycle, and non-sensitive read-only queries.
        IpcOp::HttpGetStatus
        | IpcOp::HttpGetTelemetry
        | IpcOp::HttpGetDashboard
        | IpcOp::SessionLogin
        | IpcOp::SessionWhoami
        | IpcOp::SessionLogout
        | IpcOp::SqlQuery
        | IpcOp::VfsRead
        | IpcOp::GuardQuery
        | IpcOp::CronQuery => true,

        // Authenticated observability & kernel memory telemetry.
        IpcOp::MetricsRead | IpcOp::HttpGetMemTelemetry => matches!(
            role,
            Role::Admin | Role::Operator | Role::Auditor | Role::ReadOnly
        ),

        // Tamper-evident audit export is restricted strictly to Auditor and Admin.
        IpcOp::AuditRead => matches!(role, Role::Admin | Role::Auditor),

        // User, group, credential, and RBAC administration is Admin-only.
        IpcOp::UserAdmin => matches!(role, Role::Admin),

        // Data-plane mutations and service RPCs (subject to VFS POSIX mode checks where applicable).
        IpcOp::SqlMutate | IpcOp::VfsWrite | IpcOp::VfsDelete | IpcOp::VaultRead | IpcOp::TriadRpc => {
            matches!(role, Role::Admin | Role::Operator | Role::Service)
        }

        // Interactive shell, ELF sandbox, vault secret mutations, guard/cron control.
        IpcOp::ShellExec
        | IpcOp::UserElfExec
        | IpcOp::VaultWrite
        | IpcOp::GuardControl
        | IpcOp::CronControl => matches!(role, Role::Admin | Role::Operator),
    }
}

/// Errors produced by RBAC identity management, cryptography, serialization, and audit formatting.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RbacError {
    /// Username or group name is empty or contains disallowed characters.
    InvalidName,
    /// Username, group name, or password exceeds its maximum permitted length.
    NameTooLong,
    /// Password is empty or exceeds [`MAX_PASSWORD_LEN`].
    InvalidPassword,
    /// PBKDF2 iteration count is outside allowed bounds (`0` for raw PBKDF2, or outside `1_000..=100_000` for accounts).
    InvalidIterations,
    /// API key is invalid (e.g. all-zero key material).
    InvalidKey,
    /// Target user or group already exists (duplicate name or ID).
    AlreadyExists,
    /// Target user or group was not found.
    NotFound,
    /// User table, group table, or supplementary group list is full.
    TableFull,
    /// Attempted to delete, disable, or strip privileges from the bootstrap `uid=0` admin or `gid=0` group.
    ProtectedBootstrap,
    /// Account is disabled.
    AccountDisabled,
    /// Account is temporarily locked out due to consecutive failed authentication attempts.
    AccountLocked,
    /// Supplied password or HMAC proof did not match.
    InvalidCredentials,
    /// Output buffer is too small to hold the full output (never silently truncates).
    BufferTooSmall,
    /// Input blob or payload exceeds [`IDENTITY_BLOB_MAX_BYTES`] or field bounds.
    PayloadTooLarge,
    /// Serialized `CTTLID01` blob is empty, truncated, has trailing bytes, bad magic, bad digest, or invalid fields.
    MalformedBlob,
    /// Underlying cryptographic primitive rejected parameters.
    CryptoError,
}

/// Result returned on successful authentication against [`UserTable`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AuthSuccess {
    /// Authenticated user ID.
    pub uid: u16,
    /// Primary group ID.
    pub gid: u16,
    /// Assigned RBAC role.
    pub role: Role,
    /// Current per-user session revocation generation (must match on every subsequent request).
    pub session_revocation_gen: u32,
}

/// Constant-time equality comparison for arbitrary equal-length byte slices.
pub fn constant_time_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// RFC 2898 §5.2 `PBKDF2-HMAC-SHA256` built over the vetted [`hmac::Hmac`] + [`sha2::Sha256`] crates.
///
/// Writes `out.len()` derived key bytes into `out` (`1 <= out.len() <= 255 * 32`, `iterations >= 1`).
/// Zeroizes intermediate PRF state before returning.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), RbacError> {
    if iterations == 0 {
        return Err(RbacError::InvalidIterations);
    }
    if out.is_empty() || out.len() > 255 * PBKDF2_HASH_LEN {
        return Err(RbacError::BufferTooSmall);
    }

    let base_mac = HmacSha256::new_from_slice(password).map_err(|_| RbacError::CryptoError)?;
    let mut u_block = [0u8; PBKDF2_HASH_LEN];
    let mut t_block = [0u8; PBKDF2_HASH_LEN];
    let mut written = 0usize;
    let mut block_index = 1u32;

    while written < out.len() {
        // U_1 = PRF(Password, Salt || INT_32_BE(i))
        let mut mac = base_mac.clone();
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let first = mac.finalize().into_bytes();
        u_block.copy_from_slice(&first);
        t_block.copy_from_slice(&u_block);

        // U_2 .. U_c
        let mut iter = 1u32;
        while iter < iterations {
            let mut next_mac = base_mac.clone();
            next_mac.update(&u_block);
            let next_bytes = next_mac.finalize().into_bytes();
            u_block.copy_from_slice(&next_bytes);
            let mut j = 0usize;
            while j < PBKDF2_HASH_LEN {
                t_block[j] ^= u_block[j];
                j += 1;
            }
            iter += 1;
        }

        let take = (out.len() - written).min(PBKDF2_HASH_LEN);
        out[written..written + take].copy_from_slice(&t_block[..take]);
        written += take;
        block_index = block_index
            .checked_add(1)
            .ok_or(RbacError::BufferTooSmall)?;
    }

    zeroize_secret_bytes(&mut u_block);
    zeroize_secret_bytes(&mut t_block);
    Ok(())
}

/// Verify a plaintext `password` against a stored `salt`, `iterations`, and `expected_hash`
/// in constant time using [`pbkdf2_hmac_sha256`].
pub fn verify_pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    expected_hash: &[u8; PBKDF2_HASH_LEN],
) -> Result<bool, RbacError> {
    let mut derived = [0u8; PBKDF2_HASH_LEN];
    pbkdf2_hmac_sha256(password, salt, iterations, &mut derived)?;
    let matched = constant_time_eq(&derived, expected_hash);
    zeroize_secret_bytes(&mut derived);
    Ok(matched)
}

/// Compute the canonical per-user HTTP/CLI HMAC login proof:
/// `HMAC-SHA256(key, "cuttle-http-login-v1:" || username || ":" || nonce)`.
pub fn compute_login_hmac(
    key: &[u8; API_KEY_LEN],
    username: &[u8],
    nonce: &[u8],
    out: &mut [u8; DURABLE_DIGEST_LEN],
) {
    hmac_sha256_parts(key, &[b"cuttle-http-login-v1:", username, b":", nonce], out);
}

/// Validate a username or group name (`1..=16` bytes, ASCII `[A-Za-z0-9._-]`).
pub fn validate_identity_name(name: &[u8]) -> Result<(), RbacError> {
    if name.is_empty() {
        return Err(RbacError::InvalidName);
    }
    if name.len() > MAX_USERNAME_LEN {
        return Err(RbacError::NameTooLong);
    }
    let mut i = 0usize;
    while i < name.len() {
        let b = name[i];
        let ok = b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-';
        if !ok {
            return Err(RbacError::InvalidName);
        }
        i += 1;
    }
    Ok(())
}

/// Fixed-size user account descriptor stored in [`UserTable`].
///
/// Zeroizes secret credential material (`salt`, `pbkdf2_hash`, `api_key`) on drop,
/// deletion, password update, and API-key rotation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRecord {
    /// Whether this table slot holds an active user record.
    pub used: bool,
    /// Numeric user ID (`0` = bootstrap `admin`).
    pub uid: u16,
    /// Primary group ID (`0` = bootstrap `admin` group).
    pub gid: u16,
    /// Supplementary group IDs (up to [`MAX_EXTRA_GIDS`]).
    pub extra_gids: [u16; MAX_EXTRA_GIDS],
    /// Count of valid entries in `extra_gids`.
    pub extra_gid_count: u8,
    /// Username bytes (`name[..name_len]`).
    pub name: [u8; MAX_USERNAME_LEN],
    /// Live byte length of `name` (`1..=16` when `used`).
    pub name_len: u8,
    /// Assigned RBAC role.
    pub role: Role,
    /// Whether the account is enabled for authentication.
    pub enabled: bool,
    /// Consecutive failed authentication attempts since last success or unlock.
    pub failed_attempts: u8,
    /// Kernel tick until which authentication is refused due to lockout (`0` = unlocked).
    pub locked_until_tick: u64,
    /// Whether a salted PBKDF2-HMAC-SHA256 password hash is configured.
    pub has_password: bool,
    /// Per-user random salt for PBKDF2-HMAC-SHA256.
    pub salt: [u8; PBKDF2_SALT_LEN],
    /// Stored PBKDF2-HMAC-SHA256 verifier digest.
    pub pbkdf2_hash: [u8; PBKDF2_HASH_LEN],
    /// Iteration count used to compute `pbkdf2_hash` (`1_000..=100_000`).
    pub pbkdf2_iters: u32,
    /// Whether a per-user 256-bit HMAC/API key is configured.
    pub has_api_key: bool,
    /// Per-user 256-bit HMAC/API key (zeroized on drop/delete/rotate).
    pub api_key: [u8; API_KEY_LEN],
    /// Monotonic key rotation generation for `api_key`.
    pub key_gen: u32,
    /// Monotonic session revocation generation; incrementing invalidates all active sessions for this user.
    pub session_revocation_gen: u32,
}

impl UserRecord {
    /// Construct an empty unused slot (`const fn`).
    pub const fn empty() -> Self {
        Self {
            used: false,
            uid: 0,
            gid: 0,
            extra_gids: [0u16; MAX_EXTRA_GIDS],
            extra_gid_count: 0,
            name: [0u8; MAX_USERNAME_LEN],
            name_len: 0,
            role: Role::ReadOnly,
            enabled: false,
            failed_attempts: 0,
            locked_until_tick: 0,
            has_password: false,
            salt: [0u8; PBKDF2_SALT_LEN],
            pbkdf2_hash: [0u8; PBKDF2_HASH_LEN],
            pbkdf2_iters: PBKDF2_DEFAULT_ITERS,
            has_api_key: false,
            api_key: [0u8; API_KEY_LEN],
            key_gen: 0,
            session_revocation_gen: 0,
        }
    }

    /// Construct the default bootstrap `uid=0` (`admin`) account (`const fn`).
    pub const fn bootstrap_admin() -> Self {
        let mut name = [0u8; MAX_USERNAME_LEN];
        name[0] = b'a';
        name[1] = b'd';
        name[2] = b'm';
        name[3] = b'i';
        name[4] = b'n';
        Self {
            used: true,
            uid: 0,
            gid: 0,
            extra_gids: [0u16; MAX_EXTRA_GIDS],
            extra_gid_count: 0,
            name,
            name_len: 5,
            role: Role::Admin,
            enabled: true,
            failed_attempts: 0,
            locked_until_tick: 0,
            has_password: false,
            salt: [0u8; PBKDF2_SALT_LEN],
            pbkdf2_hash: [0u8; PBKDF2_HASH_LEN],
            pbkdf2_iters: PBKDF2_DEFAULT_ITERS,
            has_api_key: false,
            api_key: [0u8; API_KEY_LEN],
            key_gen: 1,
            session_revocation_gen: 1,
        }
    }

    /// Active username slice.
    pub fn name_bytes(&self) -> &[u8] {
        let len = (self.name_len as usize).min(MAX_USERNAME_LEN);
        &self.name[..len]
    }

    /// Convert this account into VFS [`CallerCreds`] for POSIX permission enforcement.
    pub const fn to_caller_creds(&self) -> CallerCreds {
        CallerCreds {
            uid: self.uid,
            gid: self.gid,
            extra_gids: self.extra_gids,
            extra_gid_count: self.extra_gid_count,
            is_admin: matches!(self.role, Role::Admin) || self.uid == 0,
        }
    }

    /// Wipe all sensitive credential buffers in this record using volatile zeroization.
    pub fn zeroize_secrets(&mut self) {
        zeroize_secret_bytes(&mut self.salt);
        zeroize_secret_bytes(&mut self.pbkdf2_hash);
        zeroize_secret_bytes(&mut self.api_key);
    }

    fn is_bootstrap_default(&self) -> bool {
        self.used
            && self.uid == 0
            && self.gid == 0
            && self.extra_gid_count == 0
            && self.name_bytes() == b"admin"
            && self.role == Role::Admin
            && self.enabled
            && self.failed_attempts == 0
            && self.locked_until_tick == 0
            && !self.has_password
            && !self.has_api_key
            && self.pbkdf2_iters == PBKDF2_DEFAULT_ITERS
            && self.key_gen == 1
            && self.session_revocation_gen == 1
    }
}

impl Drop for UserRecord {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Fixed-size group descriptor stored in [`UserTable`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GroupRecord {
    /// Whether this group slot is occupied.
    pub used: bool,
    /// Numeric group ID (`0` = bootstrap `admin` group).
    pub gid: u16,
    /// Group name bytes (`name[..name_len]`).
    pub name: [u8; MAX_GROUPNAME_LEN],
    /// Live byte length of `name`.
    pub name_len: u8,
}

impl GroupRecord {
    /// Construct an empty group slot (`const fn`).
    pub const fn empty() -> Self {
        Self {
            used: false,
            gid: 0,
            name: [0u8; MAX_GROUPNAME_LEN],
            name_len: 0,
        }
    }

    /// Construct the default bootstrap `gid=0` (`admin`) group (`const fn`).
    pub const fn bootstrap_admin() -> Self {
        let mut name = [0u8; MAX_GROUPNAME_LEN];
        name[0] = b'a';
        name[1] = b'd';
        name[2] = b'm';
        name[3] = b'i';
        name[4] = b'n';
        Self {
            used: true,
            gid: 0,
            name,
            name_len: 5,
        }
    }

    /// Active group name slice.
    pub fn name_bytes(&self) -> &[u8] {
        let len = (self.name_len as usize).min(MAX_GROUPNAME_LEN);
        &self.name[..len]
    }

    fn is_bootstrap_default(&self) -> bool {
        self.used && self.gid == 0 && self.name_bytes() == b"admin"
    }
}

/// Non-default VFS ownership & permission record persisted alongside [`UserTable`] in `CTTLID01`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VfsMetaEntry {
    /// Normalized absolute VFS file path bytes (`path[..path_len]`).
    pub path: [u8; FS_PATH_MAX],
    /// Valid byte length of `path`.
    pub path_len: u16,
    /// Owner user ID.
    pub uid: u16,
    /// Owner group ID.
    pub gid: u16,
    /// POSIX permission bits (`0o000..=0o777`).
    pub mode: u16,
}

impl VfsMetaEntry {
    /// Construct a validated VFS metadata entry from a normalized absolute path slice and `(uid, gid, mode)`.
    /// Rejects relative paths, `..` traversal, non-canonical paths, and modes `> 0o777`.
    pub fn from_parts(path: &[u8], uid: u16, gid: u16, mode: u16) -> Result<Self, RbacError> {
        if validate_path(path).is_err() || mode > FS_MODE_PERM_MASK {
            return Err(RbacError::MalformedBlob);
        }
        let mut norm = [0u8; FS_PATH_MAX];
        let n = normalise_path(path, &mut norm).map_err(|_| RbacError::MalformedBlob)?;
        if n != path.len() || &norm[..n] != path || path == b"/" {
            return Err(RbacError::MalformedBlob);
        }
        Ok(Self {
            path: norm,
            path_len: n as u16,
            uid,
            gid,
            mode,
        })
    }

    /// Borrow the normalized path bytes.
    pub fn path_bytes(&self) -> &[u8] {
        let len = (self.path_len as usize).min(FS_PATH_MAX);
        &self.path[..len]
    }
}

/// Fixed-capacity `no_std` enterprise user and group directory with PBKDF2-HMAC-SHA256
/// and per-user HMAC credential verification, lockout, rotation, and session revocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserTable {
    users: [UserRecord; MAX_USERS],
    groups: [GroupRecord; MAX_GROUPS],
    next_auto_uid: u16,
    next_auto_gid: u16,
}

impl UserTable {
    /// Construct a boot-default [`UserTable`] containing only the bootstrap `uid=0` (`admin`)
    /// user and `gid=0` (`admin`) group (`const fn`, zero heap allocations).
    pub const fn new() -> Self {
        let users = [
            UserRecord::bootstrap_admin(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
            UserRecord::empty(),
        ];
        let mut groups = [const { GroupRecord::empty() }; MAX_GROUPS];
        groups[0] = GroupRecord::bootstrap_admin();
        Self {
            users,
            groups,
            next_auto_uid: 1000,
            next_auto_gid: 1000,
        }
    }

    /// Returns `true` iff this table is still at untouched boot defaults (only bootstrap
    /// `uid=0` `admin` and `gid=0` `admin` with no password/API key/mutations).
    ///
    /// Used by persistence hooks to emit zero extra WAL records or VFS files at defaults,
    /// preserving legacy disk compatibility and boot-compose record counts.
    pub fn is_default(&self) -> bool {
        let mut admin_user_found = false;
        let mut i = 0usize;
        while i < MAX_USERS {
            if self.users[i].used {
                if self.users[i].is_bootstrap_default() && !admin_user_found {
                    admin_user_found = true;
                } else {
                    return false;
                }
            }
            i += 1;
        }
        let mut admin_group_found = false;
        let mut g = 0usize;
        while g < MAX_GROUPS {
            if self.groups[g].used {
                if self.groups[g].is_bootstrap_default() && !admin_group_found {
                    admin_group_found = true;
                } else {
                    return false;
                }
            }
            g += 1;
        }
        admin_user_found && admin_group_found
    }

    /// Count of active user accounts.
    pub fn user_count(&self) -> usize {
        let mut n = 0usize;
        let mut i = 0usize;
        while i < MAX_USERS {
            if self.users[i].used {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Count of active groups.
    pub fn group_count(&self) -> usize {
        let mut n = 0usize;
        let mut i = 0usize;
        while i < MAX_GROUPS {
            if self.groups[i].used {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Borrow all user slots (inspect `u.used`).
    pub fn users(&self) -> &[UserRecord; MAX_USERS] {
        &self.users
    }

    /// Borrow all group slots (inspect `g.used`).
    pub fn groups(&self) -> &[GroupRecord; MAX_GROUPS] {
        &self.groups
    }

    /// Look up an active user by exact username.
    pub fn find_user_by_name(&self, name: &[u8]) -> Option<&UserRecord> {
        let idx = self.find_user_idx_by_name(name)?;
        Some(&self.users[idx])
    }

    /// Look up an active user by numeric `uid`.
    pub fn find_user_by_uid(&self, uid: u16) -> Option<&UserRecord> {
        let idx = self.find_user_idx_by_uid(uid)?;
        Some(&self.users[idx])
    }

    /// Look up an active group by exact group name.
    pub fn find_group_by_name(&self, name: &[u8]) -> Option<&GroupRecord> {
        let idx = self.find_group_idx_by_name(name)?;
        Some(&self.groups[idx])
    }

    /// Look up an active group by numeric `gid`.
    pub fn find_group_by_gid(&self, gid: u16) -> Option<&GroupRecord> {
        let idx = self.find_group_idx_by_gid(gid)?;
        Some(&self.groups[idx])
    }

    /// Build [`CallerCreds`] for `uid` if the user exists and is enabled.
    pub fn caller_creds(&self, uid: u16) -> Option<CallerCreds> {
        let u = self.find_user_by_uid(uid)?;
        if !u.enabled {
            return None;
        }
        Some(u.to_caller_creds())
    }

    /// Add a new user account. If `uid` is `None`, allocates the next free `uid >= 1000`.
    pub fn add_user(
        &mut self,
        uid: Option<u16>,
        name: &[u8],
        gid: u16,
        role: Role,
    ) -> Result<u16, RbacError> {
        validate_identity_name(name)?;
        if self.find_user_idx_by_name(name).is_some() {
            return Err(RbacError::AlreadyExists);
        }
        let chosen_uid = match uid {
            Some(id) => {
                if self.find_user_idx_by_uid(id).is_some() {
                    return Err(RbacError::AlreadyExists);
                }
                id
            }
            None => self.alloc_uid()?,
        };
        let slot_idx = self.find_free_user_slot().ok_or(RbacError::TableFull)?;
        let mut rec = UserRecord::empty();
        rec.used = true;
        rec.uid = chosen_uid;
        rec.gid = gid;
        rec.name[..name.len()].copy_from_slice(name);
        rec.name_len = name.len() as u8;
        rec.role = role;
        rec.enabled = true;
        rec.pbkdf2_iters = PBKDF2_DEFAULT_ITERS;
        rec.key_gen = 1;
        rec.session_revocation_gen = 1;
        self.users[slot_idx] = rec;
        if chosen_uid >= self.next_auto_uid && chosen_uid < u16::MAX {
            self.next_auto_uid = chosen_uid + 1;
        }
        Ok(chosen_uid)
    }

    /// Delete a user account by name, zeroizing all stored credential material.
    /// Refuses deleting the bootstrap `uid=0` admin account.
    pub fn delete_user(&mut self, name: &[u8]) -> Result<(), RbacError> {
        let idx = self
            .find_user_idx_by_name(name)
            .ok_or(RbacError::NotFound)?;
        if self.users[idx].uid == 0 {
            return Err(RbacError::ProtectedBootstrap);
        }
        self.users[idx].zeroize_secrets();
        self.users[idx] = UserRecord::empty();
        Ok(())
    }

    /// Update a user's RBAC [`Role`]. Refuses demoting the bootstrap `uid=0` admin account.
    pub fn set_user_role(&mut self, name: &[u8], role: Role) -> Result<(), RbacError> {
        let idx = self
            .find_user_idx_by_name(name)
            .ok_or(RbacError::NotFound)?;
        if self.users[idx].uid == 0 && role != Role::Admin {
            return Err(RbacError::ProtectedBootstrap);
        }
        self.users[idx].role = role;
        Ok(())
    }

    /// Set or rotate a user's PBKDF2-HMAC-SHA256 password verifier.
    ///
    /// Rejects empty or oversized passwords (`> 128` bytes) and out-of-range iterations
    /// (`!(1_000..=100_000)`). Zeroizes previous hash/salt before writing the new verifier.
    pub fn set_password(
        &mut self,
        name: &[u8],
        password: &[u8],
        salt: [u8; PBKDF2_SALT_LEN],
        iterations: u32,
    ) -> Result<(), RbacError> {
        if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
            return Err(RbacError::InvalidPassword);
        }
        if !(PBKDF2_MIN_ITERS..=PBKDF2_MAX_ITERS).contains(&iterations) {
            return Err(RbacError::InvalidIterations);
        }
        let idx = self
            .find_user_idx_by_name(name)
            .ok_or(RbacError::NotFound)?;
        let mut digest = [0u8; PBKDF2_HASH_LEN];
        pbkdf2_hmac_sha256(password, &salt, iterations, &mut digest)?;
        zeroize_secret_bytes(&mut self.users[idx].salt);
        zeroize_secret_bytes(&mut self.users[idx].pbkdf2_hash);
        self.users[idx].salt = salt;
        self.users[idx].pbkdf2_hash = digest;
        self.users[idx].pbkdf2_iters = iterations;
        self.users[idx].has_password = true;
        zeroize_secret_bytes(&mut digest);
        Ok(())
    }

    /// Provision or rotate a user's 256-bit HMAC/API key, zeroizing any previous key and
    /// advancing `key_gen`. Rejects all-zero key material.
    pub fn rotate_api_key(
        &mut self,
        name: &[u8],
        new_key: [u8; API_KEY_LEN],
    ) -> Result<u32, RbacError> {
        if !is_seal_key_set(&new_key) {
            return Err(RbacError::InvalidKey);
        }
        let idx = self
            .find_user_idx_by_name(name)
            .ok_or(RbacError::NotFound)?;
        zeroize_secret_bytes(&mut self.users[idx].api_key);
        self.users[idx].api_key = new_key;
        self.users[idx].has_api_key = true;
        self.users[idx].key_gen = self.users[idx].key_gen.saturating_add(1);
        Ok(self.users[idx].key_gen)
    }

    /// Enable or disable an account. Disabling immediately increments `session_revocation_gen`
    /// so any live sessions for this user are invalidated. Refuses disabling `uid=0`.
    pub fn set_enabled(&mut self, name: &[u8], enabled: bool) -> Result<(), RbacError> {
        let idx = self
            .find_user_idx_by_name(name)
            .ok_or(RbacError::NotFound)?;
        if self.users[idx].uid == 0 && !enabled {
            return Err(RbacError::ProtectedBootstrap);
        }
        self.users[idx].enabled = enabled;
        if !enabled {
            self.users[idx].session_revocation_gen =
                self.users[idx].session_revocation_gen.saturating_add(1);
        }
        Ok(())
    }

    /// Revoke all active sessions belonging to `name` without affecting other users.
    pub fn revoke_user_sessions(&mut self, name: &[u8]) -> Result<u32, RbacError> {
        let idx = self
            .find_user_idx_by_name(name)
            .ok_or(RbacError::NotFound)?;
        self.users[idx].session_revocation_gen =
            self.users[idx].session_revocation_gen.saturating_add(1);
        Ok(self.users[idx].session_revocation_gen)
    }

    /// Clear consecutive failed login attempts and lockout timer for `name`.
    pub fn unlock_user(&mut self, name: &[u8]) -> Result<(), RbacError> {
        let idx = self
            .find_user_idx_by_name(name)
            .ok_or(RbacError::NotFound)?;
        self.users[idx].failed_attempts = 0;
        self.users[idx].locked_until_tick = 0;
        Ok(())
    }

    /// Returns `Some(&UserRecord)` iff `uid` exists, is enabled, and its `session_revocation_gen`
    /// matches the session's recorded `revocation_gen`.
    pub fn verify_session_active(&self, uid: u16, revocation_gen: u32) -> Option<&UserRecord> {
        let u = self.find_user_by_uid(uid)?;
        if u.enabled && u.session_revocation_gen == revocation_gen {
            Some(u)
        } else {
            None
        }
    }

    /// Authenticate `name` using a plaintext `password` at kernel tick `now_tick`.
    ///
    /// Enforces account enabled state, lockout cooldown, constant-time PBKDF2-HMAC-SHA256
    /// verification, and failure-counter escalation (`>= 5` failures locks account for
    /// [`LOCKOUT_COOLDOWN_TICKS`] ticks).
    pub fn verify_password(
        &mut self,
        name: &[u8],
        password: &[u8],
        now_tick: u64,
    ) -> Result<AuthSuccess, RbacError> {
        validate_identity_name(name)?;
        if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
            return Err(RbacError::InvalidPassword);
        }
        let idx = self
            .find_user_idx_by_name(name)
            .ok_or(RbacError::InvalidCredentials)?;
        self.check_lockout_and_enabled(idx, now_tick)?;

        if !self.users[idx].has_password {
            return Err(self.record_auth_failure(idx, now_tick));
        }

        let salt = self.users[idx].salt;
        let expected = self.users[idx].pbkdf2_hash;
        let iters = self.users[idx].pbkdf2_iters;
        let ok = verify_pbkdf2_hmac_sha256(password, &salt, iters, &expected)?;
        if !ok {
            return Err(self.record_auth_failure(idx, now_tick));
        }
        Ok(self.record_auth_success(idx))
    }

    /// Authenticate `name` using an HMAC-SHA256 login proof (`cuttle-http-login-v1:<name>:<nonce>`).
    ///
    /// - If the user has a per-user `api_key`, verifies against `user.api_key`.
    /// - For backward compatibility with existing single-key provisioning, `uid == 0` (`admin`)
    ///   also accepts `device_key` when `device_key` is `Some(k)` with non-zero `k`.
    pub fn verify_hmac_login(
        &mut self,
        name: &[u8],
        nonce: &[u8],
        provided_mac: &[u8; DURABLE_DIGEST_LEN],
        device_key: Option<&[u8; DURABLE_DIGEST_LEN]>,
        now_tick: u64,
    ) -> Result<AuthSuccess, RbacError> {
        validate_identity_name(name)?;
        if nonce.is_empty() || nonce.len() > 64 {
            return Err(RbacError::InvalidCredentials);
        }
        let idx = self
            .find_user_idx_by_name(name)
            .ok_or(RbacError::InvalidCredentials)?;
        self.check_lockout_and_enabled(idx, now_tick)?;

        let mut matched = false;
        if self.users[idx].has_api_key {
            let mut expected = [0u8; DURABLE_DIGEST_LEN];
            compute_login_hmac(&self.users[idx].api_key, name, nonce, &mut expected);
            matched |= constant_time_eq(&expected, provided_mac);
            zeroize_secret_bytes(&mut expected);
        }
        if !matched
            && self.users[idx].uid == 0
            && let Some(dev_key) = device_key
            && is_seal_key_set(dev_key)
        {
            let mut expected = [0u8; DURABLE_DIGEST_LEN];
            compute_login_hmac(dev_key, name, nonce, &mut expected);
            matched |= constant_time_eq(&expected, provided_mac);
            zeroize_secret_bytes(&mut expected);
        }

        if !matched {
            return Err(self.record_auth_failure(idx, now_tick));
        }
        Ok(self.record_auth_success(idx))
    }

    /// Add a new group. If `gid` is `None`, allocates the next free `gid >= 1000`.
    pub fn add_group(&mut self, gid: Option<u16>, name: &[u8]) -> Result<u16, RbacError> {
        validate_identity_name(name)?;
        if self.find_group_idx_by_name(name).is_some() {
            return Err(RbacError::AlreadyExists);
        }
        let chosen_gid = match gid {
            Some(id) => {
                if self.find_group_idx_by_gid(id).is_some() {
                    return Err(RbacError::AlreadyExists);
                }
                id
            }
            None => self.alloc_gid()?,
        };
        let slot_idx = self.find_free_group_slot().ok_or(RbacError::TableFull)?;
        let mut rec = GroupRecord::empty();
        rec.used = true;
        rec.gid = chosen_gid;
        rec.name[..name.len()].copy_from_slice(name);
        rec.name_len = name.len() as u8;
        self.groups[slot_idx] = rec;
        if chosen_gid >= self.next_auto_gid && chosen_gid < u16::MAX {
            self.next_auto_gid = chosen_gid + 1;
        }
        Ok(chosen_gid)
    }

    /// Delete a group by name. Refuses deleting bootstrap `gid=0`.
    pub fn delete_group(&mut self, name: &[u8]) -> Result<(), RbacError> {
        let idx = self
            .find_group_idx_by_name(name)
            .ok_or(RbacError::NotFound)?;
        let gid = self.groups[idx].gid;
        if gid == 0 {
            return Err(RbacError::ProtectedBootstrap);
        }
        self.groups[idx] = GroupRecord::empty();
        // Scrub supplementary memberships referencing the removed group.
        let mut u = 0usize;
        while u < MAX_USERS {
            if self.users[u].used {
                self.remove_extra_gid_at(u, gid);
            }
            u += 1;
        }
        Ok(())
    }

    /// Add `username` to supplementary group `gid` (group must exist).
    pub fn add_user_to_group(&mut self, username: &[u8], gid: u16) -> Result<(), RbacError> {
        if self.find_group_idx_by_gid(gid).is_none() {
            return Err(RbacError::NotFound);
        }
        let u_idx = self
            .find_user_idx_by_name(username)
            .ok_or(RbacError::NotFound)?;
        let u = &mut self.users[u_idx];
        if u.gid == gid {
            return Ok(());
        }
        let count = (u.extra_gid_count as usize).min(MAX_EXTRA_GIDS);
        let mut i = 0usize;
        while i < count {
            if u.extra_gids[i] == gid {
                return Ok(());
            }
            i += 1;
        }
        if count >= MAX_EXTRA_GIDS {
            return Err(RbacError::TableFull);
        }
        u.extra_gids[count] = gid;
        u.extra_gid_count = (count + 1) as u8;
        Ok(())
    }

    /// Remove supplementary group `gid` from `username`.
    pub fn remove_user_from_group(&mut self, username: &[u8], gid: u16) -> Result<(), RbacError> {
        let u_idx = self
            .find_user_idx_by_name(username)
            .ok_or(RbacError::NotFound)?;
        self.remove_extra_gid_at(u_idx, gid);
        Ok(())
    }

    /// Serialize this [`UserTable`] plus optional non-default VFS permission entries into
    /// a bounded `CTTLID01` binary blob (`<= 4096` bytes) with trailing SHA-256 digest.
    ///
    /// Returns [`RbacError::BufferTooSmall`] if `out` cannot hold the entire encoded blob
    /// (never silently truncates).
    pub fn encode_blob(
        &self,
        vfs_meta: &[VfsMetaEntry],
        out: &mut [u8],
    ) -> Result<usize, RbacError> {
        if vfs_meta.len() > MAX_VFS_META_RECORDS {
            return Err(RbacError::PayloadTooLarge);
        }
        let cap = out.len().min(IDENTITY_BLOB_MAX_BYTES);
        if cap < BLOB_HEADER_LEN + BLOB_TRAILER_LEN {
            return Err(RbacError::BufferTooSmall);
        }
        let payload_limit = cap - BLOB_TRAILER_LEN;
        let mut pos = BLOB_HEADER_LEN;

        let mut user_count = 0u8;
        let mut i = 0usize;
        while i < MAX_USERS {
            let u = &self.users[i];
            if u.used {
                user_count = user_count.saturating_add(1);
                let mut flags = 0u8;
                if u.enabled {
                    flags |= USER_FLAG_ENABLED;
                }
                if u.has_password {
                    flags |= USER_FLAG_HAS_PASSWORD;
                }
                if u.has_api_key {
                    flags |= USER_FLAG_HAS_API_KEY;
                }
                let nlen = (u.name_len as usize).min(MAX_USERNAME_LEN);
                let extra_cnt = (u.extra_gid_count as usize).min(MAX_EXTRA_GIDS);
                let mut need = 2 + 2 + 1 + (MAX_EXTRA_GIDS * 2) + 1 + 1 + 1 + 8 + 4 + 4 + 4 + 1 + nlen;
                if u.has_password {
                    need += PBKDF2_SALT_LEN + PBKDF2_HASH_LEN;
                }
                if u.has_api_key {
                    need += API_KEY_LEN;
                }
                if pos.saturating_add(need) > payload_limit {
                    return Err(RbacError::BufferTooSmall);
                }
                write_u16_le(out, &mut pos, u.uid);
                write_u16_le(out, &mut pos, u.gid);
                out[pos] = extra_cnt as u8;
                pos += 1;
                let mut e = 0usize;
                while e < MAX_EXTRA_GIDS {
                    let gval = if e < extra_cnt { u.extra_gids[e] } else { 0 };
                    write_u16_le(out, &mut pos, gval);
                    e += 1;
                }
                out[pos] = u.role as u8;
                pos += 1;
                out[pos] = flags;
                pos += 1;
                out[pos] = u.failed_attempts;
                pos += 1;
                write_u64_le(out, &mut pos, u.locked_until_tick);
                write_u32_le(out, &mut pos, u.key_gen);
                write_u32_le(out, &mut pos, u.session_revocation_gen);
                write_u32_le(out, &mut pos, u.pbkdf2_iters);
                out[pos] = nlen as u8;
                pos += 1;
                out[pos..pos + nlen].copy_from_slice(&u.name[..nlen]);
                pos += nlen;
                if u.has_password {
                    out[pos..pos + PBKDF2_SALT_LEN].copy_from_slice(&u.salt);
                    pos += PBKDF2_SALT_LEN;
                    out[pos..pos + PBKDF2_HASH_LEN].copy_from_slice(&u.pbkdf2_hash);
                    pos += PBKDF2_HASH_LEN;
                }
                if u.has_api_key {
                    out[pos..pos + API_KEY_LEN].copy_from_slice(&u.api_key);
                    pos += API_KEY_LEN;
                }
            }
            i += 1;
        }

        let mut group_count = 0u8;
        let mut g = 0usize;
        while g < MAX_GROUPS {
            let grp = &self.groups[g];
            if grp.used {
                group_count = group_count.saturating_add(1);
                let nlen = (grp.name_len as usize).min(MAX_GROUPNAME_LEN);
                let need = 2 + 1 + nlen;
                if pos.saturating_add(need) > payload_limit {
                    return Err(RbacError::BufferTooSmall);
                }
                write_u16_le(out, &mut pos, grp.gid);
                out[pos] = nlen as u8;
                pos += 1;
                out[pos..pos + nlen].copy_from_slice(&grp.name[..nlen]);
                pos += nlen;
            }
            g += 1;
        }

        let mut m = 0usize;
        while m < vfs_meta.len() {
            let entry = &vfs_meta[m];
            let pbytes = entry.path_bytes();
            if validate_path(pbytes).is_err() || entry.mode > FS_MODE_PERM_MASK {
                return Err(RbacError::MalformedBlob);
            }
            let need = 2 + pbytes.len() + 2 + 2 + 2;
            if pos.saturating_add(need) > payload_limit {
                return Err(RbacError::BufferTooSmall);
            }
            write_u16_le(out, &mut pos, pbytes.len() as u16);
            out[pos..pos + pbytes.len()].copy_from_slice(pbytes);
            pos += pbytes.len();
            write_u16_le(out, &mut pos, entry.uid);
            write_u16_le(out, &mut pos, entry.gid);
            write_u16_le(out, &mut pos, entry.mode);
            m += 1;
        }

        let payload_len = (pos - BLOB_HEADER_LEN) as u32;
        out[0..8].copy_from_slice(&IDENTITY_BLOB_MAGIC);
        out[8..10].copy_from_slice(&IDENTITY_BLOB_VERSION.to_le_bytes());
        out[10] = user_count;
        out[11] = group_count;
        out[12..14].copy_from_slice(&(vfs_meta.len() as u16).to_le_bytes());
        out[14..16].copy_from_slice(&0u16.to_le_bytes());
        out[16..20].copy_from_slice(&payload_len.to_le_bytes());

        let digest: [u8; 32] = Sha256::digest(&out[..pos]).into();
        out[pos..pos + BLOB_TRAILER_LEN].copy_from_slice(&digest);
        Ok(pos + BLOB_TRAILER_LEN)
    }

    /// Decode and strictly validate a `CTTLID01` binary blob into a fresh [`UserTable`] and
    /// caller-supplied `vfs_meta_out` slice.
    ///
    /// Rejects empty, oversized (`> 4096` bytes), truncated, trailing-garbage, corrupted-digest,
    /// duplicate-ID/name, invalid-role, or bootstrap-stripping blobs cleanly without mutating
    /// any existing table.
    pub fn decode_blob(
        input: &[u8],
        vfs_meta_out: &mut [VfsMetaEntry],
    ) -> Result<(Self, usize), RbacError> {
        if input.len() > IDENTITY_BLOB_MAX_BYTES {
            return Err(RbacError::PayloadTooLarge);
        }
        if input.len() < BLOB_HEADER_LEN + BLOB_TRAILER_LEN {
            return Err(RbacError::MalformedBlob);
        }
        if input[0..8] != IDENTITY_BLOB_MAGIC {
            return Err(RbacError::MalformedBlob);
        }
        let ver = u16::from_le_bytes([input[8], input[9]]);
        if ver != IDENTITY_BLOB_VERSION {
            return Err(RbacError::MalformedBlob);
        }
        let user_count = input[10] as usize;
        let group_count = input[11] as usize;
        let vfs_meta_count = u16::from_le_bytes([input[12], input[13]]) as usize;
        let reserved = u16::from_le_bytes([input[14], input[15]]);
        let payload_len = u32::from_le_bytes([input[16], input[17], input[18], input[19]]) as usize;

        if reserved != 0
            || user_count == 0
            || user_count > MAX_USERS
            || group_count == 0
            || group_count > MAX_GROUPS
            || vfs_meta_count > MAX_VFS_META_RECORDS
        {
            return Err(RbacError::MalformedBlob);
        }
        if vfs_meta_count > vfs_meta_out.len() {
            return Err(RbacError::BufferTooSmall);
        }
        let body_end = BLOB_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(RbacError::MalformedBlob)?;
        let expected_total = body_end
            .checked_add(BLOB_TRAILER_LEN)
            .ok_or(RbacError::MalformedBlob)?;
        if expected_total != input.len() {
            return Err(RbacError::MalformedBlob);
        }

        let computed: [u8; 32] = Sha256::digest(&input[..body_end]).into();
        let mut stored = [0u8; 32];
        stored.copy_from_slice(&input[body_end..expected_total]);
        if !constant_time_eq(&computed, &stored) {
            return Err(RbacError::MalformedBlob);
        }

        let mut table = Self {
            users: [const { UserRecord::empty() }; MAX_USERS],
            groups: [const { GroupRecord::empty() }; MAX_GROUPS],
            next_auto_uid: 1000,
            next_auto_gid: 1000,
        };

        let mut pos = BLOB_HEADER_LEN;
        let mut has_root_user = false;
        let mut u_idx = 0usize;
        while u_idx < user_count {
            let uid = read_u16_le(input, &mut pos, body_end)?;
            let gid = read_u16_le(input, &mut pos, body_end)?;
            let extra_cnt = read_u8(input, &mut pos, body_end)? as usize;
            if extra_cnt > MAX_EXTRA_GIDS {
                return Err(RbacError::MalformedBlob);
            }
            let mut extra_gids = [0u16; MAX_EXTRA_GIDS];
            let mut e = 0usize;
            while e < MAX_EXTRA_GIDS {
                extra_gids[e] = read_u16_le(input, &mut pos, body_end)?;
                e += 1;
            }
            let role_byte = read_u8(input, &mut pos, body_end)?;
            let role = Role::from_u8(role_byte).ok_or(RbacError::MalformedBlob)?;
            let flags = read_u8(input, &mut pos, body_end)?;
            if (flags & !USER_FLAG_KNOWN_MASK) != 0 {
                return Err(RbacError::MalformedBlob);
            }
            let enabled = (flags & USER_FLAG_ENABLED) != 0;
            let has_password = (flags & USER_FLAG_HAS_PASSWORD) != 0;
            let has_api_key = (flags & USER_FLAG_HAS_API_KEY) != 0;

            let failed_attempts = read_u8(input, &mut pos, body_end)?;
            let locked_until_tick = read_u64_le(input, &mut pos, body_end)?;
            let key_gen = read_u32_le(input, &mut pos, body_end)?;
            let session_revocation_gen = read_u32_le(input, &mut pos, body_end)?;
            let pbkdf2_iters = read_u32_le(input, &mut pos, body_end)?;
            let nlen = read_u8(input, &mut pos, body_end)? as usize;
            if nlen == 0 || nlen > MAX_USERNAME_LEN {
                return Err(RbacError::MalformedBlob);
            }
            let name_slice = read_slice(input, &mut pos, nlen, body_end)?;
            validate_identity_name(name_slice).map_err(|_| RbacError::MalformedBlob)?;

            if uid == 0 {
                if role != Role::Admin || !enabled {
                    return Err(RbacError::MalformedBlob);
                }
                has_root_user = true;
            }
            if table.find_user_idx_by_uid(uid).is_some()
                || table.find_user_idx_by_name(name_slice).is_some()
            {
                return Err(RbacError::MalformedBlob);
            }

            let mut salt = [0u8; PBKDF2_SALT_LEN];
            let mut pbkdf2_hash = [0u8; PBKDF2_HASH_LEN];
            if has_password {
                if !(PBKDF2_MIN_ITERS..=PBKDF2_MAX_ITERS).contains(&pbkdf2_iters) {
                    return Err(RbacError::MalformedBlob);
                }
                salt.copy_from_slice(read_slice(input, &mut pos, PBKDF2_SALT_LEN, body_end)?);
                pbkdf2_hash.copy_from_slice(read_slice(
                    input,
                    &mut pos,
                    PBKDF2_HASH_LEN,
                    body_end,
                )?);
            }
            let mut api_key = [0u8; API_KEY_LEN];
            if has_api_key {
                api_key.copy_from_slice(read_slice(input, &mut pos, API_KEY_LEN, body_end)?);
                if !is_seal_key_set(&api_key) {
                    return Err(RbacError::MalformedBlob);
                }
            }

            let mut rec = UserRecord::empty();
            rec.used = true;
            rec.uid = uid;
            rec.gid = gid;
            rec.extra_gids = extra_gids;
            rec.extra_gid_count = extra_cnt as u8;
            rec.name[..nlen].copy_from_slice(name_slice);
            rec.name_len = nlen as u8;
            rec.role = role;
            rec.enabled = enabled;
            rec.failed_attempts = failed_attempts;
            rec.locked_until_tick = locked_until_tick;
            rec.has_password = has_password;
            rec.salt = salt;
            rec.pbkdf2_hash = pbkdf2_hash;
            rec.pbkdf2_iters = pbkdf2_iters;
            rec.has_api_key = has_api_key;
            rec.api_key = api_key;
            rec.key_gen = key_gen;
            rec.session_revocation_gen = session_revocation_gen;
            table.users[u_idx] = rec;

            zeroize_secret_bytes(&mut salt);
            zeroize_secret_bytes(&mut pbkdf2_hash);
            zeroize_secret_bytes(&mut api_key);

            if uid >= table.next_auto_uid && uid < u16::MAX {
                table.next_auto_uid = uid + 1;
            }
            u_idx += 1;
        }

        let mut has_root_group = false;
        let mut g_idx = 0usize;
        while g_idx < group_count {
            let gid = read_u16_le(input, &mut pos, body_end)?;
            let nlen = read_u8(input, &mut pos, body_end)? as usize;
            if nlen == 0 || nlen > MAX_GROUPNAME_LEN {
                return Err(RbacError::MalformedBlob);
            }
            let name_slice = read_slice(input, &mut pos, nlen, body_end)?;
            validate_identity_name(name_slice).map_err(|_| RbacError::MalformedBlob)?;
            if table.find_group_idx_by_gid(gid).is_some()
                || table.find_group_idx_by_name(name_slice).is_some()
            {
                return Err(RbacError::MalformedBlob);
            }
            if gid == 0 {
                has_root_group = true;
            }
            let mut rec = GroupRecord::empty();
            rec.used = true;
            rec.gid = gid;
            rec.name[..nlen].copy_from_slice(name_slice);
            rec.name_len = nlen as u8;
            table.groups[g_idx] = rec;
            if gid >= table.next_auto_gid && gid < u16::MAX {
                table.next_auto_gid = gid + 1;
            }
            g_idx += 1;
        }

        let mut m_idx = 0usize;
        while m_idx < vfs_meta_count {
            let plen = read_u16_le(input, &mut pos, body_end)? as usize;
            if plen == 0 || plen > FS_PATH_MAX {
                return Err(RbacError::MalformedBlob);
            }
            let pslice = read_slice(input, &mut pos, plen, body_end)?;
            let uid = read_u16_le(input, &mut pos, body_end)?;
            let gid = read_u16_le(input, &mut pos, body_end)?;
            let mode = read_u16_le(input, &mut pos, body_end)?;
            vfs_meta_out[m_idx] = VfsMetaEntry::from_parts(pslice, uid, gid, mode)?;
            m_idx += 1;
        }

        if pos != body_end || !has_root_user || !has_root_group {
            return Err(RbacError::MalformedBlob);
        }

        Ok((table, vfs_meta_count))
    }

    fn check_lockout_and_enabled(&mut self, idx: usize, now_tick: u64) -> Result<(), RbacError> {
        if !self.users[idx].enabled {
            return Err(RbacError::AccountDisabled);
        }
        if self.users[idx].locked_until_tick > now_tick {
            return Err(RbacError::AccountLocked);
        }
        // Cooldown expired: clear stale lock state before evaluating fresh attempt.
        if self.users[idx].locked_until_tick > 0 && now_tick >= self.users[idx].locked_until_tick {
            self.users[idx].locked_until_tick = 0;
            self.users[idx].failed_attempts = 0;
        }
        Ok(())
    }

    fn record_auth_failure(&mut self, idx: usize, now_tick: u64) -> RbacError {
        let next = self.users[idx].failed_attempts.saturating_add(1);
        self.users[idx].failed_attempts = next;
        if next >= MAX_FAILED_ATTEMPTS {
            self.users[idx].locked_until_tick = now_tick.saturating_add(LOCKOUT_COOLDOWN_TICKS);
            RbacError::AccountLocked
        } else {
            RbacError::InvalidCredentials
        }
    }

    fn record_auth_success(&mut self, idx: usize) -> AuthSuccess {
        self.users[idx].failed_attempts = 0;
        self.users[idx].locked_until_tick = 0;
        AuthSuccess {
            uid: self.users[idx].uid,
            gid: self.users[idx].gid,
            role: self.users[idx].role,
            session_revocation_gen: self.users[idx].session_revocation_gen,
        }
    }

    fn find_user_idx_by_name(&self, name: &[u8]) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_USERS {
            if self.users[i].used && self.users[i].name_bytes() == name {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn find_user_idx_by_uid(&self, uid: u16) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_USERS {
            if self.users[i].used && self.users[i].uid == uid {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn find_free_user_slot(&self) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_USERS {
            if !self.users[i].used {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn find_group_idx_by_name(&self, name: &[u8]) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_GROUPS {
            if self.groups[i].used && self.groups[i].name_bytes() == name {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn find_group_idx_by_gid(&self, gid: u16) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_GROUPS {
            if self.groups[i].used && self.groups[i].gid == gid {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn find_free_group_slot(&self) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_GROUPS {
            if !self.groups[i].used {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn alloc_uid(&self) -> Result<u16, RbacError> {
        let mut cand = self.next_auto_uid.max(1);
        let mut tries = 0u32;
        while tries < 65_535 {
            if cand != 0 && self.find_user_idx_by_uid(cand).is_none() {
                return Ok(cand);
            }
            cand = if cand == u16::MAX { 1 } else { cand + 1 };
            tries += 1;
        }
        Err(RbacError::TableFull)
    }

    fn alloc_gid(&self) -> Result<u16, RbacError> {
        let mut cand = self.next_auto_gid.max(1);
        let mut tries = 0u32;
        while tries < 65_535 {
            if cand != 0 && self.find_group_idx_by_gid(cand).is_none() {
                return Ok(cand);
            }
            cand = if cand == u16::MAX { 1 } else { cand + 1 };
            tries += 1;
        }
        Err(RbacError::TableFull)
    }

    fn remove_extra_gid_at(&mut self, u_idx: usize, gid: u16) {
        let u = &mut self.users[u_idx];
        let count = (u.extra_gid_count as usize).min(MAX_EXTRA_GIDS);
        let mut i = 0usize;
        while i < count {
            if u.extra_gids[i] == gid {
                let mut k = i;
                while k + 1 < count {
                    u.extra_gids[k] = u.extra_gids[k + 1];
                    k += 1;
                }
                u.extra_gids[count - 1] = 0;
                u.extra_gid_count = (count - 1) as u8;
                return;
            }
            i += 1;
        }
    }
}

impl Default for UserTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Outcome verdict recorded in [`EnterpriseAuditEntry`].
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    /// Operation was authorized and completed successfully.
    Allowed = 0,
    /// Operation was denied by RBAC, VFS permissions, or security policy.
    Denied = 1,
    /// Authentication failed (bad password/HMAC, disabled, or locked account).
    AuthFailed = 2,
    /// Operation failed due to malformed input or runtime error.
    Error = 3,
}

impl AuditOutcome {
    /// Canonical lowercase ASCII outcome label.
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            AuditOutcome::Allowed => b"allowed",
            AuditOutcome::Denied => b"denied",
            AuditOutcome::AuthFailed => b"auth_failed",
            AuditOutcome::Error => b"error",
        }
    }
}

/// Single tamper-evident SHA-256 hash-chained per-user audit record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EnterpriseAuditEntry {
    /// 1-based monotonic audit sequence number.
    pub seq: u64,
    /// Kernel tick when the event was recorded.
    pub tick: u64,
    /// Actor numeric user ID (`u16::MAX` when unauthenticated/anonymous).
    pub actor_uid: u16,
    /// Actor username bytes (`actor[..actor_len]`).
    pub actor: [u8; MAX_USERNAME_LEN],
    /// Live byte length of `actor`.
    pub actor_len: u8,
    /// Actor RBAC role.
    pub role: Role,
    /// Source IP address bytes (`[0..4]` for IPv4 when `!is_ipv6`, `[0..16]` for IPv6 when `is_ipv6`).
    pub src_ip: [u8; 16],
    /// `true` iff `src_ip` holds an IPv6 address.
    pub is_ipv6: bool,
    /// Action label bytes (`action[..action_len]`).
    pub action: [u8; AUDIT_ACTION_LEN],
    /// Live byte length of `action`.
    pub action_len: u8,
    /// Resource identifier bytes (`resource[..resource_len]`).
    pub resource: [u8; AUDIT_RESOURCE_LEN],
    /// Live byte length of `resource`.
    pub resource_len: u8,
    /// Outcome verdict.
    pub outcome: AuditOutcome,
    /// SHA-256 hash of the preceding audit entry (or anchor hash for oldest retained entry).
    pub prev_hash: [u8; 32],
    /// SHA-256 hash sealing `prev_hash` and all canonical fields of this entry.
    pub entry_hash: [u8; 32],
}

impl EnterpriseAuditEntry {
    /// Construct an empty zeroed entry (`const fn`).
    pub const fn empty() -> Self {
        Self {
            seq: 0,
            tick: 0,
            actor_uid: 0,
            actor: [0u8; MAX_USERNAME_LEN],
            actor_len: 0,
            role: Role::ReadOnly,
            src_ip: [0u8; 16],
            is_ipv6: false,
            action: [0u8; AUDIT_ACTION_LEN],
            action_len: 0,
            resource: [0u8; AUDIT_RESOURCE_LEN],
            resource_len: 0,
            outcome: AuditOutcome::Allowed,
            prev_hash: [0u8; 32],
            entry_hash: [0u8; 32],
        }
    }

    /// Actor username slice.
    pub fn actor_bytes(&self) -> &[u8] {
        let len = (self.actor_len as usize).min(MAX_USERNAME_LEN);
        &self.actor[..len]
    }

    /// Action label slice.
    pub fn action_bytes(&self) -> &[u8] {
        let len = (self.action_len as usize).min(AUDIT_ACTION_LEN);
        &self.action[..len]
    }

    /// Resource identifier slice.
    pub fn resource_bytes(&self) -> &[u8] {
        let len = (self.resource_len as usize).min(AUDIT_RESOURCE_LEN);
        &self.resource[..len]
    }
}

/// Default 64-entry tamper-evident enterprise audit log.
pub type EnterpriseAuditLog64 = EnterpriseAuditLog<ENTERPRISE_AUDIT_CAP>;

/// Fixed-capacity `no_std` tamper-evident SHA-256 hash-chained per-user audit log.
#[derive(Clone, Debug)]
pub struct EnterpriseAuditLog<const N: usize> {
    entries: [EnterpriseAuditEntry; N],
    len: usize,
    head: usize,
    total_events: u64,
    anchor_hash: [u8; 32],
    head_hash: [u8; 32],
}

impl<const N: usize> EnterpriseAuditLog<N> {
    /// Construct an empty hash-chained audit log (`const fn`).
    pub const fn new() -> Self {
        Self {
            entries: [EnterpriseAuditEntry::empty(); N],
            len: 0,
            head: 0,
            total_events: 0,
            anchor_hash: [0u8; 32],
            head_hash: [0u8; 32],
        }
    }

    /// Number of currently retained entries (`<= N`).
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no events have been recorded yet.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total monotonic events ever appended (including evicted entries after ring wrap).
    pub const fn total_events(&self) -> u64 {
        self.total_events
    }

    /// Current head SHA-256 chain digest (`[0; 32]` when empty).
    pub const fn head_hash(&self) -> [u8; 32] {
        self.head_hash
    }

    /// Anchor SHA-256 digest linking into the oldest retained entry (`[0; 32]` before ring wrap).
    pub const fn anchor_hash(&self) -> [u8; 32] {
        self.anchor_hash
    }

    /// Append a new tamper-evident per-user event to the hash chain and return its sequence number.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        tick: u64,
        actor_uid: u16,
        actor: &[u8],
        role: Role,
        src_ip: [u8; 16],
        is_ipv6: bool,
        action: &[u8],
        resource: &[u8],
        outcome: AuditOutcome,
    ) -> u64 {
        let next_seq = self.total_events.wrapping_add(1);
        let mut entry = EnterpriseAuditEntry::empty();
        entry.seq = next_seq;
        entry.tick = tick;
        entry.actor_uid = actor_uid;
        let alen = actor.len().min(MAX_USERNAME_LEN);
        entry.actor[..alen].copy_from_slice(&actor[..alen]);
        entry.actor_len = alen as u8;
        entry.role = role;
        entry.src_ip = src_ip;
        entry.is_ipv6 = is_ipv6;
        let act_len = action.len().min(AUDIT_ACTION_LEN);
        entry.action[..act_len].copy_from_slice(&action[..act_len]);
        entry.action_len = act_len as u8;
        let res_len = resource.len().min(AUDIT_RESOURCE_LEN);
        entry.resource[..res_len].copy_from_slice(&resource[..res_len]);
        entry.resource_len = res_len as u8;
        entry.outcome = outcome;
        entry.prev_hash = self.head_hash;
        entry.entry_hash = compute_audit_entry_hash(&entry);

        if N > 0 {
            if self.len == N {
                // Evicting the oldest slot at `self.head`: advance `anchor_hash` to its sealed hash
                // so the remaining retained chain stays verifiably anchored.
                self.anchor_hash = self.entries[self.head].entry_hash;
                self.entries[self.head] = entry;
                self.head = (self.head + 1) % N;
            } else {
                let idx = (self.head + self.len) % N;
                self.entries[idx] = entry;
                self.len += 1;
            }
        }
        self.total_events = next_seq;
        self.head_hash = entry.entry_hash;
        next_seq
    }

    /// Borrow the `i`-th retained entry in oldest-to-newest chronological order (`0..self.len()`).
    pub fn get(&self, i: usize) -> Option<&EnterpriseAuditEntry> {
        if i >= self.len || N == 0 {
            return None;
        }
        let idx = (self.head + i) % N;
        Some(&self.entries[idx])
    }

    /// Verify the entire retained SHA-256 hash chain from `anchor_hash` through `head_hash`.
    ///
    /// Returns `Ok(total_events)` when every retained entry's `prev_hash`, sequence continuity,
    /// and recomputed SHA-256 digest match cleanly; returns `Err(offending_seq)` on the first
    /// tampered or inconsistent entry.
    pub fn verify_chain(&self) -> Result<u64, u64> {
        if self.len == 0 {
            if self.total_events == 0
                && constant_time_eq(&self.anchor_hash, &[0u8; 32])
                && constant_time_eq(&self.head_hash, &[0u8; 32])
            {
                return Ok(0);
            }
            if N == 0 {
                return Ok(self.total_events);
            }
            return Err(0);
        }

        let expected_first_seq = self.total_events.saturating_sub(self.len as u64) + 1;
        let mut expected_prev = self.anchor_hash;
        let mut i = 0usize;
        while i < self.len {
            let idx = (self.head + i) % N;
            let entry = &self.entries[idx];
            let expected_seq = expected_first_seq.saturating_add(i as u64);
            if entry.seq != expected_seq {
                return Err(entry.seq);
            }
            if !constant_time_eq(&entry.prev_hash, &expected_prev) {
                return Err(entry.seq);
            }
            let recomputed = compute_audit_entry_hash(entry);
            if !constant_time_eq(&recomputed, &entry.entry_hash) {
                return Err(entry.seq);
            }
            expected_prev = entry.entry_hash;
            i += 1;
        }

        if !constant_time_eq(&expected_prev, &self.head_hash) {
            return Err(self.total_events);
        }
        Ok(self.total_events)
    }

    /// Format the full audit log header and all retained entries into `out`.
    ///
    /// Returns [`RbacError::BufferTooSmall`] if `out` cannot hold the complete output
    /// (never silently truncates).
    pub fn format_entries(&self, out: &mut [u8]) -> Result<usize, RbacError> {
        self.format_tail(self.len, out)
    }

    /// Format the audit log header and the newest `max_entries` retained entries into `out`.
    ///
    /// Returns [`RbacError::BufferTooSmall`] if `out` cannot fit the requested entries
    /// (never silently truncates).
    pub fn format_tail(&self, max_entries: usize, out: &mut [u8]) -> Result<usize, RbacError> {
        let mut w = CheckedWriter::new(out);
        let chain_ok = self.verify_chain().is_ok();
        let take = self.len.min(max_entries);
        let start = self.len.saturating_sub(take);

        w.write_bytes(b"enterprise_audit entries=")?;
        w.write_u64(take as u64)?;
        w.write_bytes(b" retained=")?;
        w.write_u64(self.len as u64)?;
        w.write_bytes(b" total=")?;
        w.write_u64(self.total_events)?;
        w.write_bytes(b" chain=")?;
        w.write_bytes(if chain_ok { b"ok" } else { b"CORRUPT" })?;
        w.write_bytes(b" head=")?;
        w.write_hex(&self.head_hash[..8])?;
        w.write_bytes(b"\n")?;

        let mut i = start;
        while i < self.len {
            if let Some(e) = self.get(i) {
                w.write_bytes(b"  seq=")?;
                w.write_u64(e.seq)?;
                w.write_bytes(b" tick=")?;
                w.write_u64(e.tick)?;
                w.write_bytes(b" uid=")?;
                w.write_u64(e.actor_uid as u64)?;
                w.write_bytes(b" user=")?;
                w.write_sanitized_bytes(if e.actor_len == 0 {
                    b"-"
                } else {
                    e.actor_bytes()
                })?;
                w.write_bytes(b" role=")?;
                w.write_bytes(e.role.as_bytes())?;
                w.write_bytes(b" ip=")?;
                w.write_ip(&e.src_ip, e.is_ipv6)?;
                w.write_bytes(b" action=")?;
                w.write_sanitized_bytes(e.action_bytes())?;
                w.write_bytes(b" resource=")?;
                w.write_sanitized_bytes(e.resource_bytes())?;
                w.write_bytes(b" outcome=")?;
                w.write_bytes(e.outcome.as_bytes())?;
                w.write_bytes(b" hash=")?;
                w.write_hex(&e.entry_hash[..8])?;
                w.write_bytes(b"\n")?;
            }
            i += 1;
        }
        Ok(w.pos)
    }

    /// Test-only direct mutable access to a retained ring slot for tamper-detection proofs.
    #[cfg(test)]
    pub(crate) fn entry_mut_for_test(&mut self, i: usize) -> Option<&mut EnterpriseAuditEntry> {
        if i >= self.len || N == 0 {
            return None;
        }
        let idx = (self.head + i) % N;
        Some(&mut self.entries[idx])
    }
}

impl<const N: usize> Default for EnterpriseAuditLog<N> {
    fn default() -> Self {
        Self::new()
    }
}

fn compute_audit_entry_hash(e: &EnterpriseAuditEntry) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"cuttle-audit-v1:");
    hasher.update(e.prev_hash);
    hasher.update(e.seq.to_le_bytes());
    hasher.update(e.tick.to_le_bytes());
    hasher.update(e.actor_uid.to_le_bytes());
    hasher.update([e.actor_len]);
    hasher.update(e.actor_bytes());
    hasher.update([e.role as u8]);
    hasher.update([u8::from(e.is_ipv6)]);
    hasher.update(e.src_ip);
    hasher.update([e.action_len]);
    hasher.update(e.action_bytes());
    hasher.update([e.resource_len]);
    hasher.update(e.resource_bytes());
    hasher.update([e.outcome as u8]);
    hasher.finalize().into()
}

struct CheckedWriter<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl<'a> CheckedWriter<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }

    fn write_bytes(&mut self, src: &[u8]) -> Result<(), RbacError> {
        let end = self
            .pos
            .checked_add(src.len())
            .ok_or(RbacError::BufferTooSmall)?;
        if end > self.out.len() {
            return Err(RbacError::BufferTooSmall);
        }
        self.out[self.pos..end].copy_from_slice(src);
        self.pos = end;
        Ok(())
    }

    fn write_sanitized_bytes(&mut self, src: &[u8]) -> Result<(), RbacError> {
        let end = self
            .pos
            .checked_add(src.len())
            .ok_or(RbacError::BufferTooSmall)?;
        if end > self.out.len() {
            return Err(RbacError::BufferTooSmall);
        }
        let mut i = 0usize;
        while i < src.len() {
            let b = src[i];
            // Replace whitespace/control/non-ASCII bytes with '?' to prevent audit log line spoofing.
            self.out[self.pos + i] = if b > 0x20 && b < 0x7F { b } else { b'?' };
            i += 1;
        }
        self.pos = end;
        Ok(())
    }

    fn write_u64(&mut self, mut v: u64) -> Result<(), RbacError> {
        let mut tmp = [0u8; 20];
        let mut n = 0usize;
        if v == 0 {
            return self.write_bytes(b"0");
        }
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        let mut rev = [0u8; 20];
        let mut i = 0usize;
        while i < n {
            rev[i] = tmp[n - 1 - i];
            i += 1;
        }
        self.write_bytes(&rev[..n])
    }

    fn write_hex(&mut self, bytes: &[u8]) -> Result<(), RbacError> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            let pair = [HEX[(b >> 4) as usize], HEX[(b & 0x0F) as usize]];
            self.write_bytes(&pair)?;
            i += 1;
        }
        Ok(())
    }

    fn write_ip(&mut self, ip: &[u8; 16], is_ipv6: bool) -> Result<(), RbacError> {
        if !is_ipv6 {
            self.write_u64(ip[0] as u64)?;
            self.write_bytes(b".")?;
            self.write_u64(ip[1] as u64)?;
            self.write_bytes(b".")?;
            self.write_u64(ip[2] as u64)?;
            self.write_bytes(b".")?;
            self.write_u64(ip[3] as u64)?;
            Ok(())
        } else {
            let mut g = 0usize;
            while g < 8 {
                if g > 0 {
                    self.write_bytes(b":")?;
                }
                self.write_hex(&ip[g * 2..g * 2 + 2])?;
                g += 1;
            }
            Ok(())
        }
    }
}

fn eq_ascii_nocase(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        let ca = a[i].to_ascii_lowercase();
        let cb = b[i].to_ascii_lowercase();
        if ca != cb {
            return false;
        }
        i += 1;
    }
    true
}

fn write_u16_le(out: &mut [u8], pos: &mut usize, v: u16) {
    out[*pos..*pos + 2].copy_from_slice(&v.to_le_bytes());
    *pos += 2;
}

fn write_u32_le(out: &mut [u8], pos: &mut usize, v: u32) {
    out[*pos..*pos + 4].copy_from_slice(&v.to_le_bytes());
    *pos += 4;
}

fn write_u64_le(out: &mut [u8], pos: &mut usize, v: u64) {
    out[*pos..*pos + 8].copy_from_slice(&v.to_le_bytes());
    *pos += 8;
}

fn read_u8(input: &[u8], pos: &mut usize, end: usize) -> Result<u8, RbacError> {
    if *pos >= end {
        return Err(RbacError::MalformedBlob);
    }
    let v = input[*pos];
    *pos += 1;
    Ok(v)
}

fn read_u16_le(input: &[u8], pos: &mut usize, end: usize) -> Result<u16, RbacError> {
    let next = pos.checked_add(2).ok_or(RbacError::MalformedBlob)?;
    if next > end {
        return Err(RbacError::MalformedBlob);
    }
    let v = u16::from_le_bytes([input[*pos], input[*pos + 1]]);
    *pos = next;
    Ok(v)
}

fn read_u32_le(input: &[u8], pos: &mut usize, end: usize) -> Result<u32, RbacError> {
    let next = pos.checked_add(4).ok_or(RbacError::MalformedBlob)?;
    if next > end {
        return Err(RbacError::MalformedBlob);
    }
    let v = u32::from_le_bytes([
        input[*pos],
        input[*pos + 1],
        input[*pos + 2],
        input[*pos + 3],
    ]);
    *pos = next;
    Ok(v)
}

fn read_u64_le(input: &[u8], pos: &mut usize, end: usize) -> Result<u64, RbacError> {
    let next = pos.checked_add(8).ok_or(RbacError::MalformedBlob)?;
    if next > end {
        return Err(RbacError::MalformedBlob);
    }
    let v = u64::from_le_bytes([
        input[*pos],
        input[*pos + 1],
        input[*pos + 2],
        input[*pos + 3],
        input[*pos + 4],
        input[*pos + 5],
        input[*pos + 6],
        input[*pos + 7],
    ]);
    *pos = next;
    Ok(v)
}

fn read_slice<'a>(
    input: &'a [u8],
    pos: &mut usize,
    len: usize,
    end: usize,
) -> Result<&'a [u8], RbacError> {
    let next = pos.checked_add(len).ok_or(RbacError::MalformedBlob)?;
    if next > end {
        return Err(RbacError::MalformedBlob);
    }
    let s = &input[*pos..next];
    *pos = next;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode<const N: usize>(hex: &str) -> [u8; N] {
        let bytes = hex.as_bytes();
        assert_eq!(bytes.len(), N * 2);
        let mut out = [0u8; N];
        let mut i = 0usize;
        while i < N {
            let hi = (bytes[i * 2] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i * 2 + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
            i += 1;
        }
        out
    }

    #[test]
    fn pbkdf2_hmac_sha256_rfc6070_kat_vectors_and_constant_time_verify() {
        // Classic RFC 6070 test inputs evaluated with HMAC-SHA256 (verified against OpenSSL/Python hashlib):
        // Vector 1: P="password", S="salt", c=1, dkLen=32
        let mut dk32 = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut dk32).unwrap();
        assert_eq!(
            dk32,
            hex_decode::<32>("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
        );

        // Vector 2: P="password", S="salt", c=2, dkLen=32
        pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut dk32).unwrap();
        assert_eq!(
            dk32,
            hex_decode::<32>("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")
        );

        // Vector 3: P="password", S="salt", c=4096, dkLen=32
        pbkdf2_hmac_sha256(b"password", b"salt", 4096, &mut dk32).unwrap();
        let expected_v3 =
            hex_decode::<32>("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
        assert_eq!(dk32, expected_v3);

        // Constant-time verify matches exact hash and rejects 1-bit flip:
        assert!(verify_pbkdf2_hmac_sha256(b"password", b"salt", 4096, &expected_v3).unwrap());
        let mut flipped = expected_v3;
        flipped[31] ^= 0x01;
        assert!(!verify_pbkdf2_hmac_sha256(b"password", b"salt", 4096, &flipped).unwrap());

        // Vector 4 (multi-block dkLen=40): P="passwordPASSWORDpassword", S="saltSALTsaltSALTsaltSALTsaltSALTsalt", c=4096
        let mut dk40 = [0u8; 40];
        pbkdf2_hmac_sha256(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            &mut dk40,
        )
        .unwrap();
        assert_eq!(
            dk40,
            hex_decode::<40>(
                "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"
            )
        );

        // Vector 5 (embedded NULs, dkLen=16): P="pass\0word", S="sa\0lt", c=4096
        let mut dk16 = [0u8; 16];
        pbkdf2_hmac_sha256(b"pass\0word", b"sa\0lt", 4096, &mut dk16).unwrap();
        assert_eq!(
            dk16,
            hex_decode::<16>("89b69d0516f829893c696226650a8687")
        );

        // Extra edge vectors: password > 64-byte HMAC block size (80B) & empty password:
        pbkdf2_hmac_sha256(&[b'A'; 80], b"long-salt-0123456789", 1000, &mut dk32).unwrap();
        assert_eq!(
            dk32,
            hex_decode::<32>("49800fedb0af7cef85824525bc110357841e3539ed0358fd913bf25dfa631de1")
        );
        pbkdf2_hmac_sha256(b"", b"salt", 1, &mut dk32).unwrap();
        assert_eq!(
            dk32,
            hex_decode::<32>("f135c27993baf98773c5cdb40a5706ce6a345cde61b000a67858650cd6a324d7")
        );

        // Parameter validation: 0 iterations and empty output rejected:
        assert_eq!(
            pbkdf2_hmac_sha256(b"password", b"salt", 0, &mut dk32),
            Err(RbacError::InvalidIterations)
        );
        assert_eq!(
            pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut []),
            Err(RbacError::BufferTooSmall)
        );
    }

    #[test]
    fn role_permission_matrix_enforces_least_privilege() {
        // Admin is allowed every operation.
        let ops = [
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
            IpcOp::HttpGetMemTelemetry,
            IpcOp::AuditRead,
            IpcOp::MetricsRead,
            IpcOp::UserAdmin,
        ];
        for op in ops {
            assert!(allows(Role::Admin, op), "Admin must allow {:?}", op);
        }

        // AuditRead strictly limited to Admin and Auditor.
        assert!(allows(Role::Auditor, IpcOp::AuditRead));
        assert!(!allows(Role::Operator, IpcOp::AuditRead));
        assert!(!allows(Role::ReadOnly, IpcOp::AuditRead));
        assert!(!allows(Role::Service, IpcOp::AuditRead));

        // UserAdmin strictly limited to Admin.
        for r in [Role::Operator, Role::Auditor, Role::ReadOnly, Role::Service] {
            assert!(!allows(r, IpcOp::UserAdmin));
        }

        // MetricsRead allowed for human/observer roles, denied for Service.
        for r in [Role::Admin, Role::Operator, Role::Auditor, Role::ReadOnly] {
            assert!(allows(r, IpcOp::MetricsRead));
        }
        assert!(!allows(Role::Service, IpcOp::MetricsRead));

        // Auditor and ReadOnly cannot mutate SQL, VFS, Vault, Shell, Guard, Cron, or TriadRpc.
        for r in [Role::Auditor, Role::ReadOnly] {
            for mut_op in [
                IpcOp::SqlMutate,
                IpcOp::VfsWrite,
                IpcOp::VfsDelete,
                IpcOp::VaultRead,
                IpcOp::VaultWrite,
                IpcOp::ShellExec,
                IpcOp::UserElfExec,
                IpcOp::GuardControl,
                IpcOp::CronControl,
                IpcOp::TriadRpc,
            ] {
                assert!(!allows(r, mut_op), "{:?} must deny {:?}", r, mut_op);
            }
        }

        // Service allows SQL/VFS/TriadRpc/VaultRead, denies interactive shell/vault write/admin.
        assert!(allows(Role::Service, IpcOp::SqlMutate));
        assert!(allows(Role::Service, IpcOp::VfsWrite));
        assert!(allows(Role::Service, IpcOp::TriadRpc));
        assert!(!allows(Role::Service, IpcOp::ShellExec));
        assert!(!allows(Role::Service, IpcOp::VaultWrite));
        assert!(!allows(Role::Service, IpcOp::GuardControl));

        // Role string parsing round-trip.
        for r in Role::ALL {
            assert_eq!(Role::from_bytes(r.as_bytes()), Some(r));
            assert_eq!(Role::from_u8(r as u8), Some(r));
        }
        assert_eq!(Role::from_bytes(b"ROOT"), None);
        assert_eq!(Role::from_u8(99), None);
    }

    #[test]
    fn user_lifecycle_lockout_revocation_rotation_and_bootstrap_compat() {
        let mut tbl = UserTable::new();
        assert!(tbl.is_default());
        assert_eq!(tbl.user_count(), 1);
        assert_eq!(tbl.group_count(), 1);

        // Bootstrap admin accepts legacy device-key HMAC login without any custom password/API key.
        let dev_key = [0x42u8; API_KEY_LEN];
        let mut mac = [0u8; DURABLE_DIGEST_LEN];
        compute_login_hmac(&dev_key, b"admin", b"nonce-1", &mut mac);
        let auth = tbl
            .verify_hmac_login(b"admin", b"nonce-1", &mac, Some(&dev_key), 10)
            .expect("bootstrap admin device-key HMAC login must succeed");
        assert_eq!(auth.uid, 0);
        assert_eq!(auth.role, Role::Admin);
        assert!(tbl.is_default(), "successful bootstrap login must keep default state");

        // Cannot delete, disable, or demote bootstrap uid=0 admin or delete gid=0 group.
        assert_eq!(tbl.delete_user(b"admin"), Err(RbacError::ProtectedBootstrap));
        assert_eq!(
            tbl.set_enabled(b"admin", false),
            Err(RbacError::ProtectedBootstrap)
        );
        assert_eq!(
            tbl.set_user_role(b"admin", Role::ReadOnly),
            Err(RbacError::ProtectedBootstrap)
        );
        assert_eq!(
            tbl.delete_group(b"admin"),
            Err(RbacError::ProtectedBootstrap)
        );

        // Create group + user, configure salted PBKDF2 password & per-user API key.
        let ops_gid = tbl.add_group(None, b"ops").unwrap();
        let alice_uid = tbl.add_user(None, b"alice", ops_gid, Role::Operator).unwrap();
        assert!(!tbl.is_default());
        assert_eq!(alice_uid, 1000);

        // Bounds checks: reject weak/excessive PBKDF2 iterations and empty/oversized passwords/names.
        assert_eq!(
            tbl.set_password(b"alice", b"secret", [1u8; 16], 999),
            Err(RbacError::InvalidIterations)
        );
        assert_eq!(
            tbl.set_password(b"alice", b"secret", [1u8; 16], 100_001),
            Err(RbacError::InvalidIterations)
        );
        assert_eq!(
            tbl.set_password(b"alice", b"", [1u8; 16], 1_000),
            Err(RbacError::InvalidPassword)
        );
        assert_eq!(
            tbl.set_password(b"alice", &[b'x'; MAX_PASSWORD_LEN + 1], [1u8; 16], 1_000),
            Err(RbacError::InvalidPassword)
        );
        assert_eq!(
            tbl.add_user(None, b"username_exceeds_16", 0, Role::ReadOnly),
            Err(RbacError::NameTooLong)
        );
        assert_eq!(
            tbl.add_user(None, b"bad name!", 0, Role::ReadOnly),
            Err(RbacError::InvalidName)
        );

        tbl.set_password(b"alice", b"CorrectHorseBattery", [0x5Au8; 16], 1_000)
            .unwrap();
        let ok = tbl
            .verify_password(b"alice", b"CorrectHorseBattery", 100)
            .unwrap();
        assert_eq!(ok.uid, alice_uid);
        assert_eq!(ok.role, Role::Operator);
        assert!(tbl
            .verify_session_active(alice_uid, ok.session_revocation_gen)
            .is_some());

        // Lockout after 5 consecutive failures; refuses even the RIGHT password during cooldown;
        // unlocks automatically once cooldown elapses OR via admin `unlock_user`.
        for attempt in 1..MAX_FAILED_ATTEMPTS {
            assert_eq!(
                tbl.verify_password(b"alice", b"wrong", 200),
                Err(RbacError::InvalidCredentials),
                "attempt {attempt} should return InvalidCredentials"
            );
        }
        assert_eq!(
            tbl.verify_password(b"alice", b"wrong", 200),
            Err(RbacError::AccountLocked)
        );
        assert_eq!(
            tbl.verify_password(b"alice", b"CorrectHorseBattery", 250),
            Err(RbacError::AccountLocked)
        );
        // After cooldown (200 + 300 = 500), valid password works again:
        assert!(tbl
            .verify_password(b"alice", b"CorrectHorseBattery", 500)
            .is_ok());

        // Per-user API key + rotation invalidates old key and rejects all-zero keys.
        assert_eq!(
            tbl.rotate_api_key(b"alice", [0u8; API_KEY_LEN]),
            Err(RbacError::InvalidKey)
        );
        let key1 = [0x11u8; API_KEY_LEN];
        let key2 = [0x22u8; API_KEY_LEN];
        assert_eq!(tbl.rotate_api_key(b"alice", key1).unwrap(), 2);
        let mut mac1 = [0u8; DURABLE_DIGEST_LEN];
        compute_login_hmac(&key1, b"alice", b"n1", &mut mac1);
        assert!(tbl
            .verify_hmac_login(b"alice", b"n1", &mac1, Some(&dev_key), 600)
            .is_ok());

        // Non-admin user must NOT accept device_key fallback!
        let mut dev_mac_alice = [0u8; DURABLE_DIGEST_LEN];
        compute_login_hmac(&dev_key, b"alice", b"n2", &mut dev_mac_alice);
        assert_eq!(
            tbl.verify_hmac_login(b"alice", b"n2", &dev_mac_alice, Some(&dev_key), 601),
            Err(RbacError::InvalidCredentials)
        );

        // Rotate alice's API key -> key1 immediately stops working, key2 works.
        assert_eq!(tbl.rotate_api_key(b"alice", key2).unwrap(), 3);
        assert_eq!(
            tbl.verify_hmac_login(b"alice", b"n1", &mac1, Some(&dev_key), 602),
            Err(RbacError::InvalidCredentials)
        );
        let mut mac2 = [0u8; DURABLE_DIGEST_LEN];
        compute_login_hmac(&key2, b"alice", b"n3", &mut mac2);
        assert!(tbl
            .verify_hmac_login(b"alice", b"n3", &mac2, Some(&dev_key), 603)
            .is_ok());

        // Per-user session revocation affects ONLY target user (bob stays valid).
        let bob_uid = tbl.add_user(None, b"bob", 0, Role::Auditor).unwrap();
        let bob_gen = tbl.find_user_by_uid(bob_uid).unwrap().session_revocation_gen;
        let new_alice_gen = tbl.revoke_user_sessions(b"alice").unwrap();
        assert_ne!(new_alice_gen, ok.session_revocation_gen);
        assert!(tbl
            .verify_session_active(alice_uid, ok.session_revocation_gen)
            .is_none());
        assert!(tbl.verify_session_active(bob_uid, bob_gen).is_some());

        // Disabling alice rejects logins and revokes active session.
        tbl.set_enabled(b"alice", false).unwrap();
        assert!(tbl.verify_session_active(alice_uid, new_alice_gen).is_none());
        assert_eq!(
            tbl.verify_password(b"alice", b"CorrectHorseBattery", 700),
            Err(RbacError::AccountDisabled)
        );

        // Deleting alice wipes stored secrets in slot.
        let slot_before = tbl.find_user_idx_by_name(b"alice").unwrap();
        tbl.delete_user(b"alice").unwrap();
        assert!(!tbl.users[slot_before].used);
        assert_eq!(tbl.users[slot_before].api_key, [0u8; API_KEY_LEN]);
        assert_eq!(tbl.users[slot_before].pbkdf2_hash, [0u8; PBKDF2_HASH_LEN]);
        assert_eq!(tbl.users[slot_before].salt, [0u8; PBKDF2_SALT_LEN]);
    }

    #[test]
    fn identity_blob_cttlid01_roundtrip_and_strict_parser_edge_cases() {
        let mut tbl = UserTable::new();
        let g_aud = tbl.add_group(Some(200), b"auditors").unwrap();
        let u_aud = tbl.add_user(Some(1001), b"auditor1", g_aud, Role::Auditor).unwrap();
        tbl.add_user_to_group(b"auditor1", 0).unwrap();
        tbl.set_password(b"auditor1", b"AuditPass#99", [0x33u8; 16], 1_000)
            .unwrap();
        tbl.rotate_api_key(b"auditor1", [0x77u8; API_KEY_LEN]).unwrap();

        let meta_in = [
            VfsMetaEntry::from_parts(b"/var/audit.log", u_aud, g_aud, 0o640).unwrap(),
            VfsMetaEntry::from_parts(b"/var/secret", 0, 0, 0o600).unwrap(),
        ];
        let mut blob = [0u8; IDENTITY_BLOB_MAX_BYTES];
        let len = tbl.encode_blob(&meta_in, &mut blob).unwrap();
        assert!(len >= BLOB_HEADER_LEN + BLOB_TRAILER_LEN && len <= IDENTITY_BLOB_MAX_BYTES);

        // Encoding into too-small buffer refuses without silent truncation.
        let mut tiny = [0u8; 64];
        assert_eq!(
            tbl.encode_blob(&meta_in, &mut tiny),
            Err(RbacError::BufferTooSmall)
        );

        // Clean decode round-trips users, groups, credentials, and VFS metadata exactly.
        let mut meta_out = [VfsMetaEntry::from_parts(b"/a", 0, 0, 0o644).unwrap(); 8];
        let (mut decoded, meta_n) = UserTable::decode_blob(&blob[..len], &mut meta_out).unwrap();
        assert_eq!(meta_n, 2);
        assert_eq!(meta_out[0], meta_in[0]);
        assert_eq!(meta_out[1], meta_in[1]);
        assert_eq!(decoded.user_count(), 2);
        assert_eq!(decoded.group_count(), 2);
        assert!(decoded
            .verify_password(b"auditor1", b"AuditPass#99", 10)
            .is_ok());

        // Strict edge-case rejections:
        // 1. Empty input
        assert_eq!(
            UserTable::decode_blob(&[], &mut meta_out),
            Err(RbacError::MalformedBlob)
        );
        // 2. Oversized input (> 4096 bytes)
        let oversized = [0u8; IDENTITY_BLOB_MAX_BYTES + 1];
        assert_eq!(
            UserTable::decode_blob(&oversized, &mut meta_out),
            Err(RbacError::PayloadTooLarge)
        );
        // 3. Truncated input
        assert_eq!(
            UserTable::decode_blob(&blob[..len - 1], &mut meta_out),
            Err(RbacError::MalformedBlob)
        );
        // 4. Trailing garbage byte
        let mut with_trailing = [0u8; IDENTITY_BLOB_MAX_BYTES];
        with_trailing[..len].copy_from_slice(&blob[..len]);
        with_trailing[len] = 0xFF;
        assert_eq!(
            UserTable::decode_blob(&with_trailing[..len + 1], &mut meta_out),
            Err(RbacError::MalformedBlob)
        );
        // 5. 1-bit flip in payload rejected by SHA-256 digest
        let mut tampered = [0u8; IDENTITY_BLOB_MAX_BYTES];
        tampered[..len].copy_from_slice(&blob[..len]);
        tampered[BLOB_HEADER_LEN + 2] ^= 0x01;
        assert_eq!(
            UserTable::decode_blob(&tampered[..len], &mut meta_out),
            Err(RbacError::MalformedBlob)
        );
        // 6. Bad magic
        let mut bad_magic = [0u8; IDENTITY_BLOB_MAX_BYTES];
        bad_magic[..len].copy_from_slice(&blob[..len]);
        bad_magic[0] = b'X';
        assert_eq!(
            UserTable::decode_blob(&bad_magic[..len], &mut meta_out),
            Err(RbacError::MalformedBlob)
        );
        // 7. Output metadata buffer too small
        let mut small_meta = [VfsMetaEntry::from_parts(b"/a", 0, 0, 0o644).unwrap(); 1];
        assert_eq!(
            UserTable::decode_blob(&blob[..len], &mut small_meta),
            Err(RbacError::BufferTooSmall)
        );
    }

    #[test]
    fn enterprise_audit_log_hash_chain_wrap_tamper_detection_and_non_truncating_format() {
        let mut log: EnterpriseAuditLog<4> = EnterpriseAuditLog::new();
        assert_eq!(log.verify_chain(), Ok(0));

        let v4 = [10, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let v6 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

        // Append 6 entries into a 4-slot ring to exercise wrap-around anchor advancement.
        for seq in 1u64..=6 {
            let is_v6 = (seq % 2) == 0;
            let got = log.record(
                seq * 10,
                if seq == 1 { 0 } else { 1000 },
                if seq == 1 { b"admin" } else { b"alice" },
                if seq == 1 { Role::Admin } else { Role::Operator },
                if is_v6 { v6 } else { v4 },
                is_v6,
                b"sql:mutate",
                b"/sql",
                if seq == 5 {
                    AuditOutcome::Denied
                } else {
                    AuditOutcome::Allowed
                },
            );
            assert_eq!(got, seq);
        }
        assert_eq!(log.len(), 4);
        assert_eq!(log.total_events(), 6);
        assert_eq!(log.verify_chain(), Ok(6));
        assert_ne!(log.anchor_hash(), [0u8; 32]);

        // Formatting into adequate buffer succeeds and includes IPv4, IPv6, actor, role, chain=ok.
        let mut buf = [0u8; 2048];
        let n = log.format_entries(&mut buf).unwrap();
        let text = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(text.contains("chain=ok"));
        assert!(text.contains("user=alice"));
        assert!(text.contains("role=operator"));
        assert!(text.contains("ip=10.0.2.2"));
        assert!(text.contains("ip=fe80:0000:0000:0000:0000:0000:0000:0001"));
        assert!(text.contains("outcome=denied"));

        // Too-small buffer MUST fail with BufferTooSmall (never silently truncate).
        let mut small = [0u8; 40];
        assert_eq!(log.format_entries(&mut small), Err(RbacError::BufferTooSmall));

        // Tampering ANY field of an entry (resource, outcome, actor, prev_hash, entry_hash)
        // is immediately caught with the exact offending sequence number!
        let mut tampered_res = log.clone();
        tampered_res.entry_mut_for_test(1).unwrap().resource[1] ^= 0x01;
        assert_eq!(tampered_res.verify_chain(), Err(4));

        let mut tampered_outcome = log.clone();
        tampered_outcome.entry_mut_for_test(2).unwrap().outcome = AuditOutcome::Allowed;
        assert_eq!(tampered_outcome.verify_chain(), Err(5));

        let mut tampered_hash = log.clone();
        tampered_hash.entry_mut_for_test(0).unwrap().prev_hash[0] ^= 0x80;
        assert_eq!(tampered_hash.verify_chain(), Err(3));

        // Default 64-entry EnterpriseAuditLog64 wrap-around & bounded format_tail:
        let mut log64 = EnterpriseAuditLog64::new();
        for seq in 1u64..=70 {
            log64.record(seq, 0, b"admin", Role::Admin, v4, false, b"audit:op", b"/audit", AuditOutcome::Allowed);
        }
        assert_eq!(log64.len(), 64);
        assert_eq!(log64.total_events(), 70);
        assert_eq!(log64.verify_chain(), Ok(70));
        let mut tail_buf = [0u8; 1024];
        let tn = log64.format_tail(2, &mut tail_buf).unwrap();
        let tail_str = core::str::from_utf8(&tail_buf[..tn]).unwrap();
        assert!(tail_str.contains("entries=2 retained=64 total=70 chain=ok"));
        assert!(tail_str.contains("seq=69"));
        assert!(tail_str.contains("seq=70"));
        assert!(!tail_str.contains("seq=68"));

        // Newline/control-byte log injection in resource/action/actor is neutralized on format
        // while preserving exact cryptographic chain integrity.
        let mut log_inj: EnterpriseAuditLog<4> = EnterpriseAuditLog::new();
        log_inj.record(
            1,
            1000,
            b"bad\nactor",
            Role::ReadOnly,
            v4,
            false,
            b"act\r\nspoof",
            b"/fs/a\nseq=99",
            AuditOutcome::Denied,
        );
        assert_eq!(log_inj.verify_chain(), Ok(1));
        let mut inj_buf = [0u8; 512];
        let in_len = log_inj.format_entries(&mut inj_buf).unwrap();
        let inj_txt = core::str::from_utf8(&inj_buf[..in_len]).unwrap();
        assert_eq!(inj_txt.lines().count(), 2, "must not allow newline log line spoofing");
        assert!(inj_txt.contains("user=bad?actor"));
        assert!(inj_txt.contains("action=act??spoof"));
        assert!(inj_txt.contains("resource=/fs/a?seq=99"));
    }

    #[test]
    fn cttlid01_rejects_structurally_invalid_blobs_even_with_valid_sha256_trailer() {
        // VfsMetaEntry rejects relative, root, non-canonical, and traversal paths + > 0o777 mode.
        assert_eq!(
            VfsMetaEntry::from_parts(b"/var/../etc/shadow", 0, 0, 0o600),
            Err(RbacError::MalformedBlob)
        );
        assert_eq!(
            VfsMetaEntry::from_parts(b"//var//x", 0, 0, 0o644),
            Err(RbacError::MalformedBlob)
        );
        assert_eq!(
            VfsMetaEntry::from_parts(b"/", 0, 0, 0o644),
            Err(RbacError::MalformedBlob)
        );
        assert_eq!(
            VfsMetaEntry::from_parts(b"/var/ok", 0, 0, 0o1000),
            Err(RbacError::MalformedBlob)
        );
        let mut tbl = UserTable::new();
        tbl.add_user(Some(1001), b"op1", 0, Role::Operator).unwrap();
        tbl.set_password(b"op1", b"Pass1234!", [0xABu8; 16], 1_000)
            .unwrap();
        let mut blob = [0u8; IDENTITY_BLOB_MAX_BYTES];
        let len = tbl.encode_blob(&[], &mut blob).unwrap();
        let body_end = len - BLOB_TRAILER_LEN;

        let re_sign = |buf: &mut [u8]| {
            let dig: [u8; 32] = Sha256::digest(&buf[..body_end]).into();
            buf[body_end..len].copy_from_slice(&dig);
        };
        let mut meta_out = [VfsMetaEntry::from_parts(b"/a", 0, 0, 0o644).unwrap(); 4];

        // 1. Corrupt bootstrap admin uid=0 -> uid=99 (strips root admin) with valid SHA-256 -> rejected!
        let mut no_root = blob;
        no_root[BLOB_HEADER_LEN..BLOB_HEADER_LEN + 2].copy_from_slice(&99u16.to_le_bytes());
        re_sign(&mut no_root);
        assert_eq!(
            UserTable::decode_blob(&no_root[..len], &mut meta_out),
            Err(RbacError::MalformedBlob)
        );

        // 2. Corrupt role discriminant of first user to 99 with valid SHA-256 -> rejected!
        let mut bad_role = blob;
        // Offset in UserRecord: uid(2)+gid(2)+extra_cnt(1)+extra_gids(8) = 13 -> role byte at +13
        bad_role[BLOB_HEADER_LEN + 13] = 99;
        re_sign(&mut bad_role);
        assert_eq!(
            UserTable::decode_blob(&bad_role[..len], &mut meta_out),
            Err(RbacError::MalformedBlob)
        );

        // 3. Corrupt flags reserved bit (0x80) with valid SHA-256 -> rejected!
        let mut bad_flags = blob;
        bad_flags[BLOB_HEADER_LEN + 14] |= 0x80;
        re_sign(&mut bad_flags);
        assert_eq!(
            UserTable::decode_blob(&bad_flags[..len], &mut meta_out),
            Err(RbacError::MalformedBlob)
        );

        // 4. Corrupt reserved header bytes [14..16] with valid SHA-256 -> rejected!
        let mut bad_rsvd = blob;
        bad_rsvd[14] = 1;
        re_sign(&mut bad_rsvd);
        assert_eq!(
            UserTable::decode_blob(&bad_rsvd[..len], &mut meta_out),
            Err(RbacError::MalformedBlob)
        );

        // 5. Verify `is_default()` flips false on password/key/revocation mutations of bootstrap admin:
        let mut d1 = UserTable::new();
        assert!(d1.is_default());
        d1.revoke_user_sessions(b"admin").unwrap();
        assert!(!d1.is_default());
    }
}
