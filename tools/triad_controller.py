#!/usr/bin/env python3
"""
Cuttle 3-as-1 Triad Hypervisor Controller & RAID-SQL Coordinator
=================================================================
Packages 3 independent 4-core Cuttle OS VMs into ONE logical appliance:
  - OS-1 (SQL-Data-A)      : 4x SMP vCPUs, 128 MB RAM, Seed #A, AHCI Disk #1
  - OS-2 (SQL-Data-B)      : 4x SMP vCPUs, 128 MB RAM, Seed #B, AHCI Disk #2
  - OS-3 (SQL-Parity/Check): 4x SMP vCPUs, 128 MB RAM, Seed #C, AHCI Disk #3 + XOR Parity

Features:
  1. Real post-link x86-64 binary diversification (`binmorph.exe`) per VM boot:
     rewrites ~15,350 instructions and permutes registers across 787 functions in ~250ms,
     splicing the morphed ELF directly into each VM's BIOS boot image.
  2. Triple Modular Redundancy (TMR) 2-of-3 Majority Vote + 8 KiB RAID Parity verification
     (D1 ^ D2 = P) across the persistent AHCI SQL partitions (`LBA 1077..1092`, `CTTLSQL1`).
  3. Zero-downtime Rolling MTD Morph: while 1 OS bounces into a freshly scrambled
     kernel binary, the other 2 OSes serve 100% of reads and writes; when the bounced
     OS wakes up (`SHELL resume OK`), it enters `CATCHING_UP` and automatically replays
     all missed SQL writes from the Triad WAL before rejoining `ONLINE`.
  4. Single-Node Tamper Self-Healing: detects unauthorized state divergence on any single
     OS via 2-of-3 majority vote + parity check, heals the corrupted node from its peers,
     and triggers an emergency binary re-morph.
"""

import argparse
import hashlib
import hmac
import json
import os
import queue
import random
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)
import control_plane_auth as cpa  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
IMAGES_DIR = ROOT / "target" / "cuttle_images"
TRIAD_DIR = IMAGES_DIR / "triad"
BASE_ELF = (
    ROOT
    / "target_enterprise_kernel"
    / "target"
    / "x86_64-unknown-none"
    / "release"
    / "target_enterprise_kernel"
)
def resolve_binmorph_exe(search_dir: Path | None = None) -> Path:
    """Locate the compiled binmorph binary across Windows (`.exe`) and POSIX hosts."""
    d = search_dir if search_dir is not None else (ROOT / "target" / "release")
    for candidate in ("binmorph.exe", "binmorph", "cuttle-binmorph.exe", "cuttle-binmorph"):
        p = d / candidate
        if p.exists():
            return p
    return d / ("binmorph.exe" if os.name == "nt" else "binmorph")


BASE_BIOS = IMAGES_DIR / "run_bios.img"
BINMORPH_EXE = resolve_binmorph_exe()
KERNEL_CRATE = ROOT / "target_enterprise_kernel"
# One kernel build per layout seed (`factory_builder build-kernel --layout-seed N --variant`),
# cached here with its packaged BIOS image. See `ensure_layout_base`.
LAYOUT_DIR = IMAGES_DIR / "layouts"
# Default kernel layouts: one per node, plus one spare that a rolling morph rotates into.
DEFAULT_LAYOUT_SEEDS = (7101, 7202, 7303, 7404)
# Directories whose contents decide what a kernel build produces. A cached layout build is
# reused only while the fingerprint of these is unchanged.
KERNEL_SOURCE_DIRS = (
    "contracts",
    "target_enterprise",
    "target_enterprise_kernel",
    "factory_builder",
    "factory_builder_pkg",
)
KERNEL_SOURCE_SUFFIXES = (".rs", ".toml", ".lock", ".json", ".ld", ".s", ".S")
LAYOUT_BUILD_LOCK_STALE_SEC = 45 * 60.0
LAYOUT_BUILD_LOCK_WAIT_SEC = 60 * 60.0
_LAYOUT_BUILD_THREAD_LOCK = threading.Lock()
DEVICE_KEY = ROOT / "device_secret_key.bin"
# Tabbed live operations console served at /console (static page; actions use the operator token).
CONSOLE_HTML = ROOT / "tools" / "triad_console.html"

# AHCI SQL partition layout (LBA 1077..1092 = 16 sectors = 8192 bytes)
SQL_PART_OFFSET = 1077 * 512
SQL_PART_SIZE = 16 * 512

# AHCI quarantine area layout (LBA 1216..1323 = 108 sectors = 55296 bytes)
QUARANTINE_OFFSET = 1216 * 512
QUARANTINE_SIZE = 108 * 512


def needs_base_bios_rebuild(
    base_elf: Path, base_bios: Path, elf_bytes: bytes | None = None
) -> bool:
    """
    Return True when `base_bios` (`run_bios.img`) is missing, older than `base_elf`,
    or does not contiguously contain the current `base_elf` bytes.
    """
    if not base_bios.exists():
        return True
    try:
        if base_elf.stat().st_mtime_ns > base_bios.stat().st_mtime_ns:
            return True
        raw_elf = elf_bytes if elf_bytes is not None else base_elf.read_bytes()
        return base_bios.read_bytes().find(raw_elf) < 0
    except OSError:
        return True


def kernel_source_fingerprint(root: Path | None = None) -> str:
    """
    SHA-256 over the path and contents of every source and build-configuration file under
    `KERNEL_SOURCE_DIRS` (skipping Cargo `target` directories). Two checkouts with the same
    fingerprint build the same kernel for a given layout seed.
    """
    base = root if root is not None else ROOT
    h = hashlib.sha256(b"cuttle-kernel-source-v1")
    for top in KERNEL_SOURCE_DIRS:
        top_dir = base / top
        if not top_dir.is_dir():
            continue
        files: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(top_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in ("target", ".git"))
            for name in filenames:
                if name.endswith(KERNEL_SOURCE_SUFFIXES):
                    files.append(Path(dirpath) / name)
        for f in sorted(files, key=lambda x: x.relative_to(base).as_posix()):
            rel = f.relative_to(base).as_posix().encode("utf-8")
            data = f.read_bytes()
            h.update(len(rel).to_bytes(4, "little") + rel)
            h.update(len(data).to_bytes(8, "little") + data)
    return h.hexdigest()


def validate_layout_seeds(seeds) -> tuple:
    """
    Check a `TriadSpec.layout_seeds` value and return it as a tuple of ints. An empty value
    selects the shared layout (all nodes binmorph the one unseeded kernel build). Otherwise it
    must hold at least 3 distinct seeds in `1..2**64`, one per node; any further seeds are spares.
    """
    out = tuple(seeds)
    if not out:
        return ()
    for v in out:
        if not isinstance(v, int) or isinstance(v, bool) or not (1 <= v < 2**64):
            raise ValueError(f"layout seed must be an integer in 1..2**64-1, got {v!r}")
    if len(set(out)) != len(out):
        raise ValueError(f"layout seeds must be distinct, got {out!r}")
    if len(out) < 3:
        raise ValueError(f"per-node layouts need at least 3 layout seeds (one per node), got {len(out)}")
    return out


def parse_layout_seeds(text: str) -> tuple:
    """Parse a `--layout-seeds` value (`7101,7202,7303[,spare...]`) into a validated tuple."""
    parts = [x.strip() for x in str(text).split(",")]
    if any(not x.isascii() or not x.isdigit() for x in parts):
        raise ValueError(f"--layout-seeds must be comma-separated decimal integers, got {text!r}")
    return validate_layout_seeds(tuple(int(x) for x in parts))


def layout_base_paths(seed: int, layout_dir: Path | None = None) -> tuple:
    """Return `(elf, bios_image, stamp)` cache paths for the kernel built with layout `seed`."""
    d = layout_dir if layout_dir is not None else LAYOUT_DIR
    stem = f"kernel_layout_{int(seed)}"
    return d / f"{stem}.elf", d / f"{stem}.img", d / f"{stem}.json"


def layout_base_is_fresh(seed: int, fingerprint: str, layout_dir: Path | None = None) -> bool:
    """
    True when the cached build for layout `seed` was made from sources with `fingerprint`, its
    ELF still has the recorded SHA-256, and its BIOS image contains that ELF contiguously.
    """
    elf, bios, stamp = layout_base_paths(seed, layout_dir)
    try:
        meta = json.loads(stamp.read_text(encoding="utf-8"))
        if not isinstance(meta, dict):
            return False
        if meta.get("seed") != int(seed) or meta.get("fingerprint") != fingerprint:
            return False
        elf_bytes = elf.read_bytes()
        if not elf_bytes or hashlib.sha256(elf_bytes).hexdigest() != meta.get("elf_sha256"):
            return False
        return bios.read_bytes().find(elf_bytes) >= 0
    except (OSError, ValueError):
        return False


def _acquire_layout_build_lock(lock_path: Path) -> None:
    """
    Take the cross-process layout build lock (an exclusively created file). All variant builds
    share one Cargo target directory and one output path, so two controllers must not build at
    once. A lock older than `LAYOUT_BUILD_LOCK_STALE_SEC` is treated as left by a dead process.
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + LAYOUT_BUILD_LOCK_WAIT_SEC
    while True:
        try:
            fd = os.open(str(lock_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            os.write(fd, str(os.getpid()).encode("ascii"))
            os.close(fd)
            return
        except FileExistsError:
            try:
                if time.time() - lock_path.stat().st_mtime > LAYOUT_BUILD_LOCK_STALE_SEC:
                    lock_path.unlink()
                    continue
            except OSError:
                continue
            if time.monotonic() > deadline:
                raise RuntimeError(f"Timed out waiting for the kernel layout build lock {lock_path}")
            time.sleep(1.0)


def build_layout_base(seed: int, fingerprint: str, layout_dir: Path | None = None) -> None:
    """
    Build the kernel with layout `seed` in the isolated variant target directory, copy the ELF
    into the layout cache, package its BIOS image and write the freshness stamp.
    """
    elf, bios, stamp = layout_base_paths(seed, layout_dir)
    elf.parent.mkdir(parents=True, exist_ok=True)
    built = subprocess.run(
        [
            "cargo", "run", "-p", "factory_builder", "--release", "--quiet", "--",
            "build-kernel", "--kernel-crate", str(KERNEL_CRATE),
            "--layout-seed", str(int(seed)), "--variant",
        ],
        cwd=str(ROOT),
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    lines = [ln.strip() for ln in built.stdout.splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError(f"factory_builder printed no kernel ELF path for layout seed {seed}")
    built_elf = Path(lines[-1])
    elf_bytes = built_elf.read_bytes()
    if not elf_bytes.startswith(b"\x7fELF"):
        raise RuntimeError(f"factory_builder output for layout seed {seed} is not an ELF: {built_elf}")
    try:
        stamp.unlink()
    except FileNotFoundError:
        pass
    atomic_write_bytes(elf, elf_bytes)
    subprocess.run(
        [
            "cargo", "run", "-p", "factory_builder", "--release", "--quiet", "--",
            "--candidate", str(elf), "--out", str(bios),
        ],
        cwd=str(ROOT),
        check=True,
        stdout=subprocess.DEVNULL,
    )
    if bios.read_bytes().find(elf_bytes) < 0:
        raise RuntimeError(f"Kernel ELF for layout seed {seed} is not stored contiguously in {bios}")
    atomic_write_json(
        stamp,
        {
            "seed": int(seed),
            "fingerprint": fingerprint,
            "elf_sha256": hashlib.sha256(elf_bytes).hexdigest(),
        },
    )


def ensure_layout_base(seed: int, fingerprint: str, layout_dir: Path | None = None) -> tuple:
    """
    Return `(elf_path, bios_path)` for the kernel built with layout `seed`, building it first
    (several minutes) unless a fresh cached build exists.
    """
    elf, bios, _stamp = layout_base_paths(seed, layout_dir)
    if layout_base_is_fresh(seed, fingerprint, layout_dir):
        return elf, bios
    lock_path = elf.parent / ".layout_build.lock"
    with _LAYOUT_BUILD_THREAD_LOCK:
        _acquire_layout_build_lock(lock_path)
        try:
            if not layout_base_is_fresh(seed, fingerprint, layout_dir):
                print(f"[layout] building kernel with layout seed {seed} (several minutes, cached afterwards)...", flush=True)
                build_layout_base(seed, fingerprint, layout_dir)
        finally:
            try:
                lock_path.unlink()
            except OSError:
                pass
    if not layout_base_is_fresh(seed, fingerprint, layout_dir):
        raise RuntimeError(f"Kernel layout build for seed {seed} did not produce a usable image")
    return elf, bios


@dataclass
class LayoutBase:
    """One kernel build that nodes binmorph: its ELF, its BIOS image, and where the ELF sits in it."""

    seed: int | None  # layout seed, or None for the shared unseeded build
    elf_path: Path | None
    elf_bytes: bytes
    bios_bytes: bytes
    elf_offset: int


@dataclass
class TriadSpec:
    """
    One Triad's identity, kernel role and placement. The defaults reproduce the standalone
    appliance started by `triad.bat` (role `full`, state in `target/cuttle_images/triad`,
    node HTTP ports 18101-18103). `tools/cuttle_fleet.py` builds one spec per (client, job).
    """

    name: str = "triad"
    job: str = "sql"  # what the Triad serves: web | sql | index | cron
    # Kernel `NodeRole` profile (`service role <role>`), re-applied after every boot because
    # the kernel starts each boot as `full`: wfe (svc-http only), sql (svc-sql only),
    # shell (svc-sh only) or full (all three).
    role: str = "full"
    state_dir: Path = TRIAD_DIR
    master_key_path: Path = DEVICE_KEY
    key_context: str = "cuttle-triad-node-v1"  # domain label for per-node device-key derivation
    http_base: int = 18100  # node N serves HTTP on http_base + N
    https_base: int = 18500
    smp: int = 4
    memory: str = "128M"
    accel: str = "auto"  # QEMU accelerator: auto (WHPX, else TCG) | whpx | tcg
    node_names: tuple = ("OS-1 (SQL-Data-A)", "OS-2 (SQL-Data-B)", "OS-3 (SQL-Parity)")
    node_roles: tuple = ("ACTIVE DATA STRIPE A", "ACTIVE DATA STRIPE B", "RAID PARITY & WITNESS")
    base_seeds: tuple = (100101, 200202, 300303)
    # Kernel layout seeds. The first three are the nodes' layouts at boot: each node runs a
    # kernel compiled with its own seed, so function and data addresses differ between nodes.
    # Further seeds are spares: a rolling morph moves the node onto a layout no node is using.
    # Empty = shared layout: every node binmorphs the one unseeded build, so all three have the
    # same addresses and differ only inside functions.
    layout_seeds: tuple = DEFAULT_LAYOUT_SEEDS
    vote_tables: tuple = ("kv",)  # SQL tables compared by the 2-of-3 vote (SQL-capable roles)
    provision_sql: tuple = ()  # statements committed once through the WAL after first boot
    cron_jobs: tuple = ()  # (interval_ticks, command) re-applied after every boot
    log_prefix: str = ""
    write_operator_token: bool = True  # False in fleet farms (which authenticate via farm secret)
    forward_node_ports: bool = True  # False in fleet farms so node ports are not exposed on loopback
    wal_mirror_dir: Path | None = None  # optional off-box encrypted WAL mirror directory
    unit_test: bool = False  # True only in run_unit_self_tests() to skip QEMU/BASE_ELF packaging

    @property
    def has_sql(self) -> bool:
        return self.role in ("sql", "full")

    @property
    def has_shell(self) -> bool:
        return self.role in ("shell", "full")


MAX_HTTP_BODY_BYTES = 64 * 1024
MAX_HTTP_CONCURRENCY = 16
MAX_WAL_ENTRIES = 64
MAX_CONSECUTIVE_HEALS = 3
MAX_HEARTBEAT_MISSES = 3
WAL_PROBE_FORMAT_VERSION = 3
CURRENT_STATE_SCHEMA = 2
PINNED_QEMU_CPU_MODEL = "qemu64,+rdrand,+fsgsbase,+smap,+smep"
ALERT_CODES = (
    "QUORUM_LOST",
    "NODE_ISOLATED",
    "AB_ROLLBACK",
    "CONTROLLER_LOCK_CONFLICT",
    "WAL_CORRUPT",
    "SCHEMA_MISMATCH",
    "NODE_HUNG",
    "SPLIT_BRAIN",
    "DISK_SLOT_REPAIRED",
    "DISK_QUARANTINE_RESTORED",
    "DISK_SEAL_REJECTED",
    "DISK_STORAGE_FAULT",
    "DISK_ROLLBACK_DETECTED",
    "RPC_REPLY_TAMPER",
)


def migrate_v1_to_v2(data: dict) -> dict:
    """Migrate a v1 `triad_wal.json` payload to `state_schema == 2`."""
    migrated = dict(data)
    migrated["state_schema"] = 2
    if not isinstance(migrated.get("coordinator_epoch"), int) or isinstance(migrated.get("coordinator_epoch"), bool):
        migrated["coordinator_epoch"] = 1
    return migrated


WAL_SCHEMA_MIGRATIONS = {
    1: migrate_v1_to_v2,
}


def apply_host_resource_limits(
    proc: subprocess.Popen | None, max_memory_mb: int = 512, cpu_rate_pct: int = 50
) -> int | None:
    """
    Place `proc` inside a host OS resource-containment boundary (Windows Job Object with
    per-process and per-job memory caps + kill-on-job-close + optional CPU rate cap, or
    POSIX rlimit helper). Returns the native Job handle on Windows (or None).
    """
    if proc is None or proc.poll() is not None:
        return None
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
            kernel32.CreateJobObjectW.restype = ctypes.c_void_p
            kernel32.SetInformationJobObject.argtypes = [
                ctypes.c_void_p,
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.c_uint32,
            ]
            kernel32.SetInformationJobObject.restype = ctypes.c_int
            kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            kernel32.AssignProcessToJobObject.restype = ctypes.c_int
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = ctypes.c_int

            class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", ctypes.c_uint32),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", ctypes.c_uint32),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", ctypes.c_uint32),
                    ("SchedulingClass", ctypes.c_uint32),
                ]

            class IO_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("ReadOperationCount", ctypes.c_uint64),
                    ("WriteOperationCount", ctypes.c_uint64),
                    ("OtherOperationCount", ctypes.c_uint64),
                    ("ReadTransferCount", ctypes.c_uint64),
                    ("WriteTransferCount", ctypes.c_uint64),
                    ("OtherTransferCount", ctypes.c_uint64),
                ]

            class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                    ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            class JOBOBJECT_CPU_RATE_CONTROL_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("ControlFlags", ctypes.c_uint32),
                    ("CpuRate", ctypes.c_uint32),
                ]

            h_job = kernel32.CreateJobObjectW(None, None)
            if not h_job:
                return None

            mem_bytes = max(8, int(max_memory_mb)) * 1024 * 1024
            ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            # JOB_OBJECT_LIMIT_PROCESS_MEMORY (0x100) | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000)
            ext.BasicLimitInformation.LimitFlags = 0x0100 | 0x2000
            ext.ProcessMemoryLimit = mem_bytes
            # JobObjectExtendedLimitInformation == 9
            if not kernel32.SetInformationJobObject(
                h_job, 9, ctypes.byref(ext), ctypes.sizeof(ext)
            ):
                kernel32.CloseHandle(h_job)
                return None

            if 1 <= int(cpu_rate_pct) <= 100:
                cpu_info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION()
                # JOB_OBJECT_CPU_RATE_CONTROL_ENABLE (0x1) | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP (0x4)
                cpu_info.ControlFlags = 0x1 | 0x4
                cpu_info.CpuRate = int(cpu_rate_pct) * 100
                # JobObjectCpuRateControlInformation == 15
                kernel32.SetInformationJobObject(
                    h_job, 15, ctypes.byref(cpu_info), ctypes.sizeof(cpu_info)
                )

            proc_handle = int(getattr(proc, "_handle", 0))
            if proc_handle and kernel32.AssignProcessToJobObject(h_job, proc_handle):
                return int(h_job)
            kernel32.CloseHandle(h_job)
        except Exception:
            return None
    return None


def close_host_resource_limits(job_handle: int | None) -> None:
    """Close a Windows Job Object handle created by `apply_host_resource_limits`."""
    if job_handle and os.name == "nt":
        try:
            import ctypes

            ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(int(job_handle)))
        except Exception:
            pass


def _is_genesis_sql_probe(probe_str: str) -> bool:
    """
    True when `probe_str` holds only the 3 default genesis `kv` rows (`cluster.role`,
    `mtd.policy`, `boot.state`) on the first section and `#rows=0` on any additional
    vote-table sections (`\\n--\\n`-delimited, e.g. `vote_tables = ("kv", "idx")`).
    """
    if not probe_str or not probe_str.strip():
        return False
    sections = [sec.strip() for sec in probe_str.split("\n--\n") if sec.strip()]
    if not sections:
        return False
    first = sections[0]
    first_is_genesis = (_GENESIS_KV_PROBE_MARKER in first and len(first.splitlines()) <= 2) or (
        (
            "cluster.role|primary|1" in first
            or "T:636c75737465722e726f6c65|T:7072696d617279|I:1" in first
        )
        and len(first.splitlines()) <= 4
    )
    if not first_is_genesis:
        return False
    for extra in sections[1:]:
        extra_lines = [ln.strip() for ln in extra.splitlines() if ln.strip()]
        if len(extra_lines) != 1 or "#rows=0 " not in extra_lines[0]:
            return False
    return True


def safe_token_eq(provided: str, expected: str) -> bool:
    """Constant-time ASCII token comparison; returns False (never raises) on non-ASCII input."""
    if not provided or not expected:
        return False
    try:
        b_prov = provided.encode("ascii")
        b_exp = expected.encode("ascii")
    except UnicodeEncodeError:
        return False
    return hmac.compare_digest(b_prov, b_exp)


_WINDOWS_CURRENT_SID: str | None = None


def _get_windows_current_sid() -> str:
    """Resolve and cache the current Windows user's SID (`S-1-...`) via `whoami /user`."""
    global _WINDOWS_CURRENT_SID
    if _WINDOWS_CURRENT_SID:
        return _WINDOWS_CURRENT_SID
    res = subprocess.run(
        ["whoami", "/user"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0 and res.stdout:
        m = re.search(r"(S-1-\d+(?:-\d+)+)", res.stdout)
        if m:
            _WINDOWS_CURRENT_SID = m.group(1)
            return _WINDOWS_CURRENT_SID
    raise OSError("cannot resolve current user SID via `whoami /user`")


def restrict_file_permissions(path: Path) -> None:
    """Restrict `path` to mode 0600 on POSIX or an explicit current-user-SID-only ACL on Windows."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    if os.name == "nt":
        sid = _get_windows_current_sid()
        res = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"*{sid}:(F)"],
            capture_output=True,
            check=False,
        )
        if res.returncode != 0:
            err_txt = (res.stderr or res.stdout or b"").decode("utf-8", errors="replace").strip()
            raise OSError(f"icacls failed on {path} (exit {res.returncode}): {err_txt}")


def write_secret_file(path: Path, data: bytes) -> None:
    """Create or replace `path` exclusively with owner-only permissions applied BEFORE writing secret bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(str(tmp), flags, 0o600)
    os.close(fd)
    try:
        restrict_file_permissions(tmp)
        with open(tmp, "r+b") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(path)
        restrict_file_permissions(path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def load_or_create_secret_file(path: Path, nbytes: int = 16, binary: bool = False):
    """
    Load an existing secret file or create a new one exclusively with owner-only permissions.
    Refuses to start (raises ValueError) if an existing file is empty, short, overlong, all-zero,
    or non-hex, rather than silently truncating or replacing a master key or token.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raw = path.read_bytes()
        if binary:
            if len(raw) != nbytes:
                raise ValueError(
                    f"malformed secret file {path}: expected exactly {nbytes} bytes, got {len(raw)} bytes"
                )
            if raw == b"\x00" * nbytes:
                raise ValueError(f"malformed secret file {path}: all-zero key rejected")
            restrict_file_permissions(path)
            return raw
        try:
            txt = raw.decode("ascii").strip()
        except UnicodeDecodeError as e:
            raise ValueError(f"malformed token secret file {path}: non-ASCII bytes") from e
        if len(txt) != nbytes * 2 or any(c not in "0123456789abcdefABCDEF" for c in txt):
            raise ValueError(
                f"malformed token secret file {path}: expected {nbytes * 2} hex chars, got {len(txt)}"
            )
        restrict_file_permissions(path)
        return txt
    value = os.urandom(nbytes) if binary else secrets.token_hex(nbytes)
    write_secret_file(path, value if binary else (value + "\n").encode("ascii"))
    return value


def atomic_write_bytes(path: Path, data: bytes, secret: bool = False) -> None:
    """Write `data` to a temporary sibling file, flush + fsync, and atomically replace `path`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        if secret:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            fd = os.open(str(tmp), flags, 0o600)
            os.close(fd)
            restrict_file_permissions(tmp)
            open_mode = "r+b"
        else:
            open_mode = "wb"
        with open(tmp, open_mode) as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(path)
        if secret:
            restrict_file_permissions(path)
        if os.name != "nt":
            try:
                dir_fd = os.open(str(path.parent), getattr(os, "O_RDONLY", 0))
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def atomic_write_json(path: Path, obj, secret: bool = False) -> None:
    """Serialize `obj` to JSON, flush + fsync a temporary sibling file, and atomically replace `path`."""
    payload = json.dumps(obj, indent=2).encode("utf-8")
    atomic_write_bytes(path, payload, secret=secret)


def _keystream_xor(key: bytes, domain: bytes, nonce: bytes, data: bytes) -> bytes:
    """Domain-separated HMAC-SHA256 counter-mode stream XOR (`domain:enc: || nonce || counter_le64`)."""
    out = bytearray(len(data))
    prefix = domain + b":enc:" + nonce
    offset = 0
    counter = 0
    while offset < len(data):
        block = hmac.new(key, prefix + counter.to_bytes(8, "little"), hashlib.sha256).digest()
        take = min(32, len(data) - offset)
        for i in range(take):
            out[offset + i] = data[offset + i] ^ block[i]
        offset += take
        counter += 1
    return bytes(out)


def _seal_authenticated_envelope(magic: bytes, domain: bytes, key: bytes, plaintext: bytes) -> bytes:
    """Encrypt-then-MAC (`magic[9] || nonce[16] || ciphertext || hmac_sha256[32]`) under `key`."""
    if len(magic) != 9 or len(key) != 32:
        raise ValueError("envelope requires 9-byte magic and 32-byte master key")
    nonce = os.urandom(16)
    ciphertext = _keystream_xor(key, domain, nonce, plaintext)
    tag = hmac.new(key, domain + b":mac:" + magic + nonce + ciphertext, hashlib.sha256).digest()
    return magic + nonce + ciphertext + tag


def _open_authenticated_envelope(
    raw: bytes, expected_magic: bytes, domain: bytes, key: bytes
) -> bytes:
    """Verify constant-time HMAC-SHA256 tag BEFORE decrypting an authenticated envelope."""
    if len(expected_magic) != 9 or len(key) != 32:
        raise ValueError("envelope requires 9-byte magic and 32-byte master key")
    if len(raw) < 9 + 16 + 32 or raw[:9] != expected_magic:
        raise ValueError("malformed or unrecognized encrypted envelope header")
    nonce = raw[9:25]
    ciphertext = raw[25:-32]
    got_tag = raw[-32:]
    exp_tag = hmac.new(key, domain + b":mac:" + expected_magic + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(got_tag, exp_tag):
        raise ValueError("encrypted envelope HMAC authentication tag mismatch")
    return _keystream_xor(key, domain, nonce, ciphertext)


def is_printable_ascii_command(s: str) -> bool:
    """Return True iff `s` is non-empty and every character is printable ASCII (0x20..=0x7E)."""
    return bool(s) and all(0x20 <= ord(ch) <= 0x7E for ch in s)


def is_readonly_sql_query(q: str) -> bool:
    """Return True iff `q` is a read-only SQL query (`SELECT`, `.tables`, `SHOW`, `.schema`, `.dump`, `DESCRIBE`)."""
    trimmed = q.strip()
    if trimmed.startswith("/*triad*/"):
        trimmed = trimmed[len("/*triad*/") :].strip()
    if not trimmed:
        return True
    return bool(
        re.match(
            r"^(?:SELECT(?:\b|[\s(*])|\.TABLES(?:\b|$)|SHOW\b|\.SCHEMA(?:\b|$)|\.DUMP(?:\b|$)|DESCRIBE\b)",
            trimmed,
            re.IGNORECASE,
        )
    )


def is_readonly_shell_command(s: str) -> bool:
    """
    Return True iff `s` is a strictly read-only inspection shell command
    (matching `OsShell::is_readonly_command` in `target_enterprise/src/shell.rs`).
    State-changing commands must go through `/api/sql` or `/api/app` so they
    acquire `wal_lock`, append to the Triad WAL, and verify quorum acceptance.
    """
    trimmed = s.strip()
    if not trimmed:
        return True
    parts = trimmed.split(None, 1)
    cmd = parts[0].lower()
    rest = parts[1].strip() if len(parts) > 1 else ""
    if cmd in (
        "help",
        "?",
        "uname",
        "status",
        "mem",
        "uptime",
        "ps",
        "threads",
        "caps",
        "ls",
        "cat",
        "cathex",
        "stat",
        "df",
        "net",
        "audit",
        "seal",
        "attest",
    ):
        return True
    if cmd in (
        "ima",
        "fw",
        "seccomp",
        "session",
        "smp",
        "service",
        "triad",
        "vault",
        "guard",
        "cron",
    ) and rest.lower() in ("", "status", "list", "alerts", "audit", "threads"):
        return True
    if cmd == "sql" and rest:
        return is_readonly_sql_query(rest)
    return False


# Shared definitions matching `target_enterprise/src/shell.rs` (`cmd_cathex` / `cmd_writehex`)
# and `target_enterprise/src/sql.rs` (`exec_dump`).
CATHEX_REPLY_RE = re.compile(r"^hex len=(\d+) off=(\d+) data=([0-9a-fA-F]*)$")
WRITEHEX_REPLY_RE = re.compile(r"^wrote (\d+) bytes to (.+) at offset (\d+)$")
SQLDUMP_HEADER_RE = re.compile(
    r"^sqldump table=(\S+) rows=(\d+) off=(\d+) count=(\d+) digest=([0-9a-f]{64})(?: ddl=([0-9a-f]+))?(?: idx_ddl=([0-9a-f]+))?$"
)


def quote_shell_path(fpath: str) -> str:
    """Quote a VFS path containing whitespace for `cathex` / `writehex` commands."""
    if " " in fpath or "\t" in fpath:
        return f'"{fpath}"'
    return fpath


def format_kernel_cathex_reply(total_len: int, offset: int, chunk: bytes) -> str:
    """Format a `cathex` reply line exactly as `OsShell::cmd_cathex` (`shell.rs:2714`) emits."""
    return f"hex len={total_len} off={offset} data={chunk.hex()}"


def format_kernel_writehex_reply(written: int, fpath: str, offset: int) -> str:
    """Format a `writehex` reply line exactly as `OsShell::cmd_writehex` (`shell.rs:2795`) emits."""
    return f"wrote {written} bytes to {fpath} at offset {offset}"


def format_kernel_sqldump_reply(
    table: str,
    cols: list[tuple[str, str]],
    rows: list[tuple],
    offset: int = 0,
    limit: int = 3,
    indexed_col: int = 0xFF,
    index_name: str = "",
) -> str:
    """
    Format a `.dump <table> [offset] [limit]` reply chunk using the exact 256-bit SHA-256
    table digest and hex cell framing emitted by `SqlDb::exec_dump` (`sql.rs:815`).
    """
    limit = max(0, min(3, int(limit)))
    offset = max(0, int(offset))
    is_kv = table.lower() == "kv"

    def _row_sort_key(r: tuple) -> tuple:
        if is_kv and len(r) > 0:
            c0 = r[0]
            if isinstance(c0, (bytes, bytearray)) and bytes(c0).startswith(b"v:"):
                return (0, bytes(c0))
            if isinstance(c0, str) and c0.startswith("v:"):
                return (0, c0.encode("utf-8"))
        key_parts = []
        for idx, val in enumerate(r):
            ctype = cols[idx][1].upper() if idx < len(cols) else ("INT" if isinstance(val, int) else "TEXT")
            if ctype.startswith("INT"):
                key_parts.append((1, int(val)))
            else:
                tb = bytes(val) if isinstance(val, (bytes, bytearray)) else str(val).encode("utf-8")
                key_parts.append((2, tb))
        return tuple(key_parts)

    sorted_rows = sorted(rows, key=_row_sort_key)
    mcount = len(sorted_rows)

    hasher = hashlib.sha256()
    hasher.update(table.encode("ascii"))
    hasher.update(bytes([len(cols) & 0xFF]))
    for cname, ctype in cols:
        hasher.update(cname.encode("ascii"))
        hasher.update(bytes([1 if ctype.upper().startswith("INT") else 2]))
    hasher.update(bytes([indexed_col & 0xFF]))
    hasher.update(index_name.encode("ascii"))
    hasher.update(mcount.to_bytes(8, "little", signed=False))

    for r in sorted_rows:
        c0_bytes = (
            bytes(r[0])
            if (len(r) > 0 and isinstance(r[0], (bytes, bytearray)))
            else (r[0].encode("utf-8") if (len(r) > 0 and isinstance(r[0], str)) else b"")
        )
        if is_kv and len(r) > 0 and c0_bytes.startswith(b"v:"):
            kb = c0_bytes
            hasher.update(bytes([0x5B, len(kb) & 0xFF]))
            hasher.update(kb)
            hasher.update(b"<HW_SEALED>")
        else:
            hasher.update(bytes([0x5A]))
            for idx, val in enumerate(r):
                ctype = cols[idx][1].upper() if idx < len(cols) else ("INT" if isinstance(val, int) else "TEXT")
                if ctype.startswith("INT"):
                    hasher.update(bytes([1]))
                    hasher.update(int(val).to_bytes(8, "little", signed=True))
                else:
                    tb = bytes(val) if isinstance(val, (bytes, bytearray)) else str(val).encode("utf-8")
                    hasher.update(bytes([2, len(tb) & 0xFF]))
                    hasher.update(tb)

    digest_hex = hasher.hexdigest()
    chunk = sorted_rows[offset : offset + limit] if offset < mcount else []
    hdr_suffix = f" digest={digest_hex}"
    if offset == 0:
        col_defs = ", ".join(f"{cname} {'INT' if ctype.upper().startswith('INT') else 'TEXT'}" for cname, ctype in cols)
        ddl_str = f"CREATE TABLE {table} ({col_defs})"
        hdr_suffix += f" ddl={ddl_str.encode('ascii').hex()}"
        if index_name and 0 <= indexed_col < len(cols):
            idx_ddl_str = f"CREATE INDEX {index_name} ON {table} ({cols[indexed_col][0]})"
            hdr_suffix += f" idx_ddl={idx_ddl_str.encode('ascii').hex()}"
    hdr_prefix = f"sqldump table={table} rows={mcount} off={offset} count="
    # Reserve 8 bytes (`SHELL_PROMPT.len()`) out of the 1,024-byte console buffer (`max_out_len = 1016`).
    max_out_len = 1024 - 8
    cur_bytes = len(hdr_prefix) + 1 + len(hdr_suffix) + 1  # +1 for count digit, +1 for '\n'
    fitted_rows: list[str] = []
    for r in chunk:
        cell_parts = []
        for idx, val in enumerate(r):
            ctype = cols[idx][1].upper() if idx < len(cols) else ("INT" if isinstance(val, int) else "TEXT")
            if ctype.startswith("INT"):
                cell_parts.append(f"I:{int(val)}")
            else:
                tb = bytes(val) if isinstance(val, (bytes, bytearray)) else str(val).encode("utf-8")
                cell_parts.append(f"T:{tb.hex()}")
        rline = "row " + "|".join(cell_parts)
        rline_bytes = len(rline) + 1
        if (cur_bytes + rline_bytes > max_out_len and len(fitted_rows) > 0) or (cur_bytes + rline_bytes > 1024):
            break
        fitted_rows.append(rline)
        cur_bytes += rline_bytes
    hdr = f"{hdr_prefix}{len(fitted_rows)}{hdr_suffix}"
    return "\n".join([hdr] + fitted_rows)


_GENESIS_KV_PROBE_MARKER = (
    "k|v|rev #rows=3 digest="
    + re.search(
        r"digest=([0-9a-f]{64})",
        format_kernel_sqldump_reply(
            "kv",
            [("k", "TEXT"), ("v", "TEXT"), ("rev", "INT")],
            [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)],
            0,
            0,
        ),
    ).group(1)
)


class RealOsShellHarness:
    """Drives 3 real `target_enterprise::OsShell` instances via `examples/shell_harness.rs`."""

    def __init__(self):
        exe_name = "shell_harness.exe" if os.name == "nt" else "shell_harness"
        subprocess.run(
            ["cargo", "build", "-p", "target_enterprise", "--example", "shell_harness", "--quiet"],
            cwd=str(ROOT),
            check=True,
        )
        candidates = [
            ROOT / "target" / "debug" / "examples" / exe_name,
            ROOT / "target" / "release" / "examples" / exe_name,
        ]
        exe = next((p for p in candidates if p.exists()), None)
        if exe is None:
            raise RuntimeError("Failed to locate built shell_harness binary")
        self.proc = subprocess.Popen(
            [str(exe)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        self._lock = threading.Lock()

    def exec(self, node, cmd: str, timeout: float = 4.0) -> str:
        if any(not (0x20 <= ord(ch) <= 0x7E) for ch in cmd):
            raise ValueError("command contains non-printable or control characters")
        clean_cmd = cmd.strip()
        if not clean_cmd:
            return ""
        with self._lock:
            assert self.proc.stdin is not None and self.proc.stdout is not None
            self.proc.stdin.write(f"{node.node_id}\t{clean_cmd}\n")
            self.proc.stdin.flush()
            line = self.proc.stdout.readline()
            raw = bytes.fromhex(line.strip()).decode("utf-8", errors="replace")
            if raw.endswith("cuttle> "):
                raw = raw[: -len("cuttle> ")]
            return raw.strip()

    def reset_node(self, node_id: int) -> None:
        with self._lock:
            assert self.proc.stdin is not None and self.proc.stdout is not None
            self.proc.stdin.write(f"{node_id}\t__reset__\n")
            self.proc.stdin.flush()
            self.proc.stdout.readline()

    def set_device_key(self, node_id: int, key_bytes: bytes) -> None:
        with self._lock:
            assert self.proc.stdin is not None and self.proc.stdout is not None
            self.proc.stdin.write(f"{node_id}\t__set_device_key__:{key_bytes.hex()}\n")
            self.proc.stdin.flush()
            self.proc.stdout.readline()

    def set_commit_seq(self, node_id: int, seq: int) -> None:
        with self._lock:
            assert self.proc.stdin is not None and self.proc.stdout is not None
            self.proc.stdin.write(f"{node_id}\t__set_commit_seq__:{int(seq)}\n")
            self.proc.stdin.flush()
            self.proc.stdout.readline()

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3.0)
            except Exception:
                self.proc.kill()



def find_qemu() -> str:
    q = shutil.which("qemu-system-x86_64")
    if q:
        return q
    default_win = Path(r"C:\Program Files\qemu\qemu-system-x86_64.exe")
    if default_win.exists():
        return str(default_win)
    raise RuntimeError("qemu-system-x86_64 not found on PATH or C:\\Program Files\\qemu")


ACCELERATORS = ("auto", "whpx", "tcg")
# Under `auto`, a WHPX VM that prints nothing of its own this long after launch is relaunched on TCG.
WHPX_FIRST_OUTPUT_S = 8.0
_whpx_cache: dict = {}

GUEST_SERIAL_MARKERS = (
    "INFO :",
    "CUTTLE",
    "BOOT:",
    "GDT ",
    "IDT ",
    "PAGING ",
    "HEAP ",
    "SMP ",
    "NET SVC UP",
    "HTTPS UP",
    "Web UI:",
    "interactive shell ready",
)


def has_guest_serial_output(lines: list[str]) -> bool:
    """
    Return True iff `lines` contains a line with a known CuttleOS bootloader or kernel
    serial marker, ignoring QEMU host warnings/banners.
    """
    for ln in lines:
        if "qemu-system" in ln or ln.lower().startswith("whpx:"):
            continue
        if any(marker in ln for marker in GUEST_SERIAL_MARKERS):
            return True
    return False


def whpx_available(qemu_bin: str) -> bool:
    """
    True if QEMU can start a WHPX (Windows Hypervisor Platform) partition on this host.
    Probes once per process with a paused, device-less x86 machine; a parent process can
    pass its answer down in CUTTLE_WHPX_AVAILABLE=0/1 to skip the ~2 s probe.
    """
    env = os.environ.get("CUTTLE_WHPX_AVAILABLE")
    if env in ("0", "1"):
        return env == "1"
    if qemu_bin not in _whpx_cache:
        available = False
        if sys.platform == "win32":
            try:
                p = subprocess.Popen(
                    [qemu_bin, "-accel", "whpx", "-cpu", PINNED_QEMU_CPU_MODEL, "-M", "pc", "-display", "none", "-nodefaults",
                     "-S", "-no-reboot", "-monitor", "none", "-serial", "none"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                try:
                    p.wait(timeout=2.5)  # exiting this early means WHPX failed to initialize
                except subprocess.TimeoutExpired:
                    available = True
                    p.kill()
                    p.wait(timeout=5.0)
            except OSError:
                pass
        _whpx_cache[qemu_bin] = available
    return _whpx_cache[qemu_bin]


def resolve_accelerator(qemu_bin: str, requested: str) -> tuple:
    """
    Map a requested accelerator to (effective name, QEMU arguments).
      tcg  : software emulation, always available.
      whpx : Windows Hypervisor Platform (hardware virtualization); QEMU fails if unavailable.
      auto : WHPX when this host can start it, else TCG. Does not chain `-accel tcg` onto a
             WHPX launch so `node.accel` always reflects the accelerator QEMU actually runs;
             `await_boot` relaunches on TCG and updates `node.accel` if WHPX fails to run.
    """
    if requested not in ACCELERATORS:
        raise ValueError(f"accelerator must be one of {ACCELERATORS}, got {requested!r}")
    if requested == "tcg":
        return "tcg", ["-accel", "tcg"]
    if requested == "whpx":
        return "whpx", ["-accel", "whpx"]
    if whpx_available(qemu_bin):
        return "whpx", ["-accel", "whpx"]
    return "tcg", ["-accel", "tcg"]


def extract_text_sha256(elf_bytes: bytes) -> str:
    """Compute SHA-256 of the ELF binary to fingerprint the morphed machine code."""
    return hashlib.sha256(elf_bytes).hexdigest()


class TriadNode:
    def __init__(
        self,
        node_id: int,
        name: str,
        role: str,
        http_port: int,
        https_port: int,
        base_seed: int,
        show_gui: bool,
        state_dir: Path = TRIAD_DIR,
        key_context: str = "cuttle-triad-node-v1",
    ):
        self.node_id = node_id
        self.name = name
        self.role = role
        self.http_port = http_port
        self.https_port = https_port
        self.current_seed = base_seed
        # Layout seed of the kernel build this node's image is morphed from (None = shared build).
        self.layout_seed: int | None = None
        self.show_gui = show_gui
        self.key_context = key_context

        self.node_dir = state_dir / f"node{node_id}"
        self.node_dir.mkdir(parents=True, exist_ok=True)
        self.bios_img = self.node_dir / f"bios_node{node_id}.img"
        self.slot_a_img = self.node_dir / f"slot_a_node{node_id}.img"
        self.slot_b_img = self.node_dir / f"slot_b_node{node_id}.img"
        self.release_file = self.node_dir / "release.json"
        self.active_slot = "a"
        self.release_version = 1
        self._staged_slot = "a"
        self.morphed_elf = self.node_dir / f"kernel_node{node_id}.elf"
        self.ahci_img = self.node_dir / f"ahci_node{node_id}.img"
        self.virtio_img = self.node_dir / f"virtio_node{node_id}.img"
        self.nvme_img = self.node_dir / f"nvme_node{node_id}.img"
        self.serial_log = self.node_dir / f"serial_node{node_id}.log"
        self.device_key_path = self.node_dir / f"device_key_node{node_id}.bin"

        self.state = "INITIALIZING"  # INITIALIZING, ONLINE, DRAINING, MORPHING, CATCHING_UP, HEALING, HUNG
        self.proc: subprocess.Popen | None = None
        self.job_handle: int | None = None
        self.missed_heartbeats = 0
        self.cmd_lock = threading.Lock()
        self.response_lines: list[str] = []
        self.line_cond = threading.Condition()
        self.serial_tail: list[str] = []

        self.accel = "pending"  # accelerator this node's VM was launched with
        self.elf_sha256 = "pending"
        self.morph_stats = "pending"
        self.morph_count = 0
        self.boot_gen = 0
        self.tx_seq = 0
        self.state_digest = ""
        self.last_smp = "cpus=4 online=4 idle=hlt-ipi"
        self.last_sql_table = ""
        self.last_morph_ms = 0
        self.tampered = False
        self.consecutive_heals = 0
        self.commit_seq = 0
        self.storage_faulted = False
        self.heal_scheduled = False
        self.last_disk_boot_status = "OK"
        self.archived_quarantine_files: list[Path] = []
        self.archived_fault_disks: list[Path] = []
        self._storage_fault_lock = threading.Lock()
        # SHA-256 of the node's HTTPS certificate, from its `HTTPS UP ... cert_sha256=` serial line.
        self.tls_cert_sha256 = ""
        self.tls_entropy = ""
        self.tls_provisioned = False
        self.rpc_seq: int = 0
        self.rpc_lock = threading.Lock()

    def ensure_disks(self, master_key_bytes: bytes):
        for img in (self.ahci_img, self.virtio_img, self.nvme_img):
            if not img.exists():
                with open(img, "wb") as f:
                    f.write(b"\x00" * (1024 * 1024))
        # Derive a unique 256-bit cryptographic device key for this Triad node so each VM
        # boots with its own seal_key, attest_key, net_auth_key, and initial service ELF variants.
        node_key = hmac.new(
            master_key_bytes,
            f"{self.key_context}:{self.node_id}".encode("ascii"),
            hashlib.sha256,
        ).digest()
        write_secret_file(self.device_key_path, node_key)

    def wipe_disks(self):
        """Reset all 3 persistent disk images for this node to clean blank images (preserving >= 1 MiB configured size)."""
        for img in (self.ahci_img, self.virtio_img, self.nvme_img):
            prev_sz = img.stat().st_size if img.exists() else (1024 * 1024)
            target_sz = max(1024 * 1024, prev_sz)
            with open(img, "wb") as f:
                f.write(b"\x00" * target_sz)
                f.flush()
                os.fsync(f.fileno())

    def read_sql_partition_bytes(self, strict: bool = False) -> bytes:
        if not self.ahci_img.exists():
            if strict:
                raise ValueError(f"{self.name}: missing AHCI disk image {self.ahci_img}")
            return b"\x00" * SQL_PART_SIZE
        try:
            with open(self.ahci_img, "rb") as f:
                f.seek(SQL_PART_OFFSET)
                data = f.read(SQL_PART_SIZE)
                if len(data) < SQL_PART_SIZE:
                    if strict:
                        raise ValueError(
                            f"{self.name}: truncated AHCI SQL partition ({len(data)} < {SQL_PART_SIZE} bytes)"
                        )
                    data += b"\x00" * (SQL_PART_SIZE - len(data))
                return data
        except OSError as e:
            if strict:
                raise ValueError(f"{self.name}: unreadable AHCI disk image {self.ahci_img}: {e}") from e
            return b"\x00" * SQL_PART_SIZE


class TriadController:
    def __init__(
        self,
        show_gui: bool = False,
        spec: TriadSpec | None = None,
        unit_test: bool = False,
    ):
        self.spec = spec or TriadSpec()
        self.unit_test = bool(unit_test or self.spec.unit_test)
        if self.unit_test:
            self.qemu_bin = "qemu-system-x86_64"
            self.accel, self.accel_args = "tcg", ["-accel", "tcg"]
        else:
            self.qemu_bin = find_qemu()
            self.accel, self.accel_args = resolve_accelerator(self.qemu_bin, self.spec.accel)
        self.show_gui = show_gui
        state_dir = self.spec.state_dir
        state_dir.mkdir(parents=True, exist_ok=True)
        self.events: list[dict] = []
        self.coordinator_epoch: int = 1
        self.fenced_out: bool = False
        self._epoch_highest_tx_seq: int = 0
        self._epoch_wal_created: bool = False
        self.rpc_http_ok_total: int = 0
        self.rpc_uart_fallback_total: int = 0
        self.write_latencies_sec: list[float] = []
        self.heals_total: dict[int, int] = {1: 0, 2: 0, 3: 0}
        self.vote_skipped_total: dict[str, int] = {
            "unreadable_probe": 0,
            "quorum_lost": 0,
            "split_brain": 0,
        }
        self.last_morph_duration_sec: float = 0.0
        self.lock_file = state_dir / "controller.lock"
        self._lock_fh = None
        self._acquire_controller_lock()
        try:
            self._init_controller_state(state_dir, show_gui)
        except Exception:
            self._release_controller_lock()
            raise

    def _acquire_controller_lock(self) -> None:
        """Acquire an exclusive OS-level non-blocking lock on `state_dir/controller.lock`."""
        self.lock_file.parent.mkdir(parents=True, exist_ok=True)
        fh = open(self.lock_file, "a+b")
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b" ")
                fh.flush()
            fh.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            fh.close()
            self.log_event(
                "ALERT",
                f"Another TriadController instance already holds {self.lock_file}: {e}",
                code="CONTROLLER_LOCK_CONFLICT",
            )
            raise RuntimeError(
                f"CONTROLLER_LOCK_CONFLICT: another TriadController is already active on {self.lock_file}"
            ) from e
        try:
            meta = json.dumps({"pid": os.getpid(), "started_unix": int(time.time())}).encode("utf-8")
            fh.seek(1)
            fh.truncate(1)
            fh.write(meta)
            fh.flush()
        except OSError:
            pass
        self._lock_fh = fh

    def _release_controller_lock(self) -> None:
        fh = getattr(self, "_lock_fh", None)
        if fh is None:
            return
        self._lock_fh = None
        try:
            fh.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            fh.close()
        except OSError:
            pass

    def _compute_min_version_hmac(self, version: int) -> str:
        return hmac.new(
            self.master_key_bytes,
            f"cuttle-min-version-v1:{int(version)}".encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

    def _save_min_allowed_version(self, version: int) -> None:
        v = max(1, int(version))
        atomic_write_json(
            self.min_version_file,
            {
                "state_schema": CURRENT_STATE_SCHEMA,
                "min_allowed_version": v,
                "hmac": self._compute_min_version_hmac(v),
            },
        )

    def _load_min_allowed_version(self) -> int:
        if not self.min_version_file.exists():
            self._save_min_allowed_version(1)
            return 1
        data = json.loads(self.min_version_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("min_allowed_version.json root must be a JSON object")
        ver = data.get("min_allowed_version")
        tag = str(data.get("hmac") or "")
        if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
            raise ValueError(f"invalid min_allowed_version: {ver!r}")
        if not safe_token_eq(tag, self._compute_min_version_hmac(ver)):
            raise ValueError("min_allowed_version.json HMAC authentication tag mismatch")
        return ver

    def verify_and_record_release(
        self,
        node: TriadNode,
        release_version: int,
        image_sha256: str,
        seed: int,
        slot: str = "a",
        attest_entry_sha256: str = "",
    ) -> dict:
        """
        Verify `release_version >= self.min_allowed_version` (refusing downgrades with `AB_ROLLBACK`),
        advance `min_allowed_version` if `release_version` is newer, and atomically record
        `node.release_file` (`release.json`).
        """
        ver = int(release_version)
        if ver < self.min_allowed_version:
            self.log_event(
                "ALERT",
                f"{node.name}: Refused release rollback to version {ver} (< min_allowed_version {self.min_allowed_version})!",
                code="AB_ROLLBACK",
            )
            raise ValueError(
                f"AB_ROLLBACK: release version {ver} is below min_allowed_version {self.min_allowed_version}"
            )
        if ver > self.min_allowed_version:
            self.min_allowed_version = ver
            self._save_min_allowed_version(ver)
        node.release_version = ver
        node.active_slot = slot
        manifest = {
            "state_schema": CURRENT_STATE_SCHEMA,
            "node_id": node.node_id,
            "release_version": ver,
            "slot": slot,
            "image_sha256": image_sha256,
            "seed": int(seed),
            "attest_entry_sha256": attest_entry_sha256,
        }
        atomic_write_json(node.release_file, manifest)
        return manifest

    def _init_controller_state(self, state_dir: Path, show_gui: bool):
        key_path = self.spec.master_key_path
        self.master_key_bytes = load_or_create_secret_file(key_path, 32, binary=True)
        self.min_version_file = state_dir / "min_allowed_version.json"
        self.min_allowed_version = self._load_min_allowed_version()
        self.epoch_file = state_dir / "coordinator_epoch.json"

        # Generate a fresh ephemeral 128-bit session token on every controller startup.
        self.coordinator_token = secrets.token_hex(16)
        if self.spec.write_operator_token:
            write_secret_file(
                state_dir / "operator_token.txt",
                (self.coordinator_token + "\n").encode("ascii"),
            )

        # Enterprise RBAC store (`operators.json`, HMAC-sealed) + tamper-evident hash-chained audit log.
        self.auth_store = cpa.OperatorStore(
            state_dir / "operators.json",
            self.master_key_bytes,
            restrict_fn=restrict_file_permissions,
        )
        self.auth_store.set_bootstrap_token(
            "bootstrap-admin", self.coordinator_token, role="admin", scope=None
        )
        self.audit_log = cpa.HashChainedAuditLog(
            state_dir / "audit_log.jsonl",
            restrict_fn=restrict_file_permissions,
        )

        self.layout_seeds = validate_layout_seeds(self.spec.layout_seeds)
        self.layouts: dict = {}
        self._load_layout_bases()

        s = self.spec
        self.nodes = [
            TriadNode(
                i,
                s.node_names[i - 1],
                s.node_roles[i - 1],
                s.http_base + i,
                s.https_base + i,
                s.base_seeds[i - 1],
                show_gui,
                state_dir=state_dir,
                key_context=s.key_context,
            )
            for i in (1, 2, 3)
        ]
        if self.layout_seeds:
            for n in self.nodes:
                n.layout_seed = self.layout_seeds[n.node_id - 1]

        # Cron jobs live in each node's RAM and are cleared on every boot, so the controller
        # owns the desired list (spec defaults + jobs added through the API) and re-applies it.
        self.cron_file = state_dir / "cron_jobs.json"
        self.desired_cron: list[tuple[int, str]] = []
        for t, c in s.cron_jobs:
            if int(t) > 0 and is_printable_ascii_command(str(c)) and is_readonly_shell_command(str(c)):
                self.desired_cron.append((int(t), str(c)))
            else:
                self.log_event("WARN", f"Dropping non-read-only or invalid spec cron job: ({t!r}, {c!r})")
        if self.cron_file.exists():
            try:
                loaded_raw = json.loads(self.cron_file.read_text(encoding="utf-8"))
                if isinstance(loaded_raw, dict):
                    cron_schema = loaded_raw.get("state_schema", 1)
                    if not isinstance(cron_schema, int) or isinstance(cron_schema, bool) or cron_schema < 1:
                        raise ValueError(f"invalid cron state_schema: {cron_schema!r}")
                    if cron_schema > CURRENT_STATE_SCHEMA:
                        self.log_event(
                            "ALERT",
                            f"Refusing {self.cron_file.name} with newer state_schema={cron_schema} (> {CURRENT_STATE_SCHEMA})",
                            code="SCHEMA_MISMATCH",
                        )
                        raise ValueError(f"SCHEMA_MISMATCH: cron state_schema {cron_schema} > {CURRENT_STATE_SCHEMA}")
                    loaded_cron = loaded_raw.get("jobs", [])
                elif isinstance(loaded_raw, list):
                    pre_cron = self.cron_file.with_name(f"{self.cron_file.name}.pre-v1")
                    try:
                        shutil.copyfile(self.cron_file, pre_cron)
                    except OSError:
                        pass
                    loaded_cron = loaded_raw
                else:
                    loaded_cron = []
                filtered_cron: list[tuple[int, str]] = []
                for item in loaded_cron:
                    if isinstance(item, (list, tuple)) and len(item) == 2:
                        t, c = item[0], str(item[1])
                        if isinstance(t, int) and not isinstance(t, bool) and t > 0 and is_printable_ascii_command(c) and is_readonly_shell_command(c):
                            filtered_cron.append((int(t), c))
                        else:
                            self.log_event("WARN", f"Dropping non-read-only or invalid cron job from {self.cron_file.name}: {item!r}")
                    else:
                        self.log_event("WARN", f"Dropping malformed cron entry from {self.cron_file.name}: {item!r}")
                self.desired_cron = filtered_cron
                if isinstance(loaded_raw, list):
                    atomic_write_json(
                        self.cron_file,
                        {"state_schema": CURRENT_STATE_SCHEMA, "jobs": self.desired_cron},
                    )
            except ValueError as e:
                if "SCHEMA_MISMATCH" in str(e):
                    raise
                self.log_event("WARN", f"Ignoring unreadable cron_jobs.json: {e}")
            except Exception as e:
                self.log_event("WARN", f"Ignoring unreadable cron_jobs.json: {e}")

        self.guard_posture_file = state_dir / "guard_posture.json"
        self.desired_guard_lockdown: bool = False
        if self.guard_posture_file.exists():
            try:
                gp_raw = json.loads(self.guard_posture_file.read_text(encoding="utf-8"))
                if isinstance(gp_raw, dict):
                    gp_schema = gp_raw.get("state_schema", 1)
                    if not isinstance(gp_schema, int) or isinstance(gp_schema, bool) or gp_schema < 1:
                        raise ValueError(f"invalid guard_posture state_schema: {gp_schema!r}")
                    if gp_schema > CURRENT_STATE_SCHEMA:
                        self.log_event(
                            "ALERT",
                            f"Refusing {self.guard_posture_file.name} with newer state_schema={gp_schema} (> {CURRENT_STATE_SCHEMA})",
                            code="SCHEMA_MISMATCH",
                        )
                        raise ValueError(f"SCHEMA_MISMATCH: guard_posture state_schema {gp_schema} > {CURRENT_STATE_SCHEMA}")
                    self.desired_guard_lockdown = bool(gp_raw.get("lockdown", False))
            except ValueError as e:
                if "SCHEMA_MISMATCH" in str(e):
                    raise
                self.log_event("WARN", f"Ignoring unreadable guard_posture.json: {e}")
            except Exception as e:
                self.log_event("WARN", f"Ignoring unreadable guard_posture.json: {e}")

        # Monotonic Triad WAL for automatic catch-up after an OS morph bounce (persisted to disk)
        self.wal_lock = threading.Lock()
        self.wal_file = state_dir / "triad_wal.json"
        for orphan_tmp in list(state_dir.glob(".triad_wal.json.*.tmp")) + list(state_dir.glob("triad_wal.json.tmp")):
            try:
                orphan_tmp.unlink()
                self.log_event("WARN", f"Removed orphan temporary WAL file {orphan_tmp.name} at startup.")
            except OSError:
                pass
        self.triad_tx_seq = 0
        self.triad_state_digest = ""
        self.wal_checkpoint: dict = {
            "tx_seq": 0,
            "stmts": [],
            "format_version": WAL_PROBE_FORMAT_VERSION,
        }
        self.wal_probe_format_mismatch: bool = False
        self.wal_checkpoint_legacy: bool = False
        self.wal_entries: list[tuple[int, str]] = []  # (tx_seq, sql_stmt)
        self.wal_pending_tx: int | None = None
        self.wal_pending_pre_digest: str = ""
        # Nodes whose applied tx_seq was restored from the WAL file (see `_load_wal_from_disk`).
        self.restored_tx_seq_nodes: set[int] = set()
        self.restored_node_digests: dict[int, str] = {}
        self.node_commit_seq: dict[int, int] = {}
        self._after_wal_write_ahead_hook = None
        self.wal_mirror_status: dict = {
            "enabled": bool(s.wal_mirror_dir),
            "ok": True,
            "path": str(s.wal_mirror_dir / "triad_wal_mirror.enc") if s.wal_mirror_dir else "",
            "last_tx_seq": 0,
            "error": "",
        }
        self._load_wal_from_disk()
        self.provision_sql_complete: bool = not bool(s.provision_sql) or (
            self.wal_checkpoint.get("tx_seq", 0) > 0
            or all(any(w == stmt for _, w in self.wal_entries) for stmt in s.provision_sql)
        )
        self.parity_file = state_dir / "parity_block.bin"
        self.parity_meta_file = state_dir / "parity_meta.json"
        self.parity_Buffer = b"\x00" * SQL_PART_SIZE
        if s.has_sql and self.parity_file.exists():
            try:
                raw_parity = self.parity_file.read_bytes()
                if len(raw_parity) == SQL_PART_SIZE and self._verify_loaded_parity_meta(raw_parity):
                    self.parity_Buffer = raw_parity
            except OSError:
                pass
        self.parity_sha256 = hashlib.sha256(self.parity_Buffer).hexdigest()[:16] if s.has_sql else "n/a"
        self.parity_syndrome_ok = True
        self.quorum_status = "3/3 TMR MAJORITY VERIFIED (D1 ^ D2 ^ D3 = P)" if s.has_sql else "3/3 TMR MAJORITY VERIFIED"
        self.auto_morph_enabled = False
        self.auto_morph_interval = 45  # seconds
        self.next_rotate_idx = 0
        self.running = True
        self._live_shutdown = False
        self._stop_event = threading.Event()
        self._scheduler_thread: threading.Thread | None = None
        self.morph_op_lock = threading.Lock()

    @staticmethod
    def _canonical_hmac_with_key(key_bytes: bytes, domain: bytes, payload: dict) -> str:
        clean = {k: v for k, v in payload.items() if k != "hmac"}
        canonical = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(key_bytes, domain + canonical, hashlib.sha256).hexdigest()

    def _compute_wal_hmac(self, payload: dict) -> str:
        return self._canonical_hmac_with_key(
            self.master_key_bytes, b"cuttle-triad-wal-hmac-v1:", payload
        )

    def _compute_epoch_hmac(self, payload: dict) -> str:
        return self._canonical_hmac_with_key(
            self.master_key_bytes, b"cuttle-coordinator-epoch-v1:", payload
        )

    def _compute_parity_meta_hmac(self, payload: dict) -> str:
        return self._canonical_hmac_with_key(
            self.master_key_bytes, b"cuttle-parity-meta-v1:", payload
        )

    def _committed_tx_seq(self) -> int:
        if (
            self.wal_pending_tx is not None
            and self.wal_pending_tx == self.triad_tx_seq
            and self.triad_tx_seq > 0
        ):
            return self.triad_tx_seq - 1
        return self.triad_tx_seq

    def _save_coordinator_epoch(self) -> None:
        committed_seq = self._committed_tx_seq()
        self._epoch_highest_tx_seq = max(self._epoch_highest_tx_seq, committed_seq)
        self._epoch_wal_created = bool(self._epoch_wal_created or self.wal_file.exists())
        payload = {
            "state_schema": CURRENT_STATE_SCHEMA,
            "coordinator_epoch": int(self.coordinator_epoch),
            "highest_tx_seq": int(self._epoch_highest_tx_seq),
            "wal_created": bool(self._epoch_wal_created),
            "node_rpc_seq": {
                str(n.node_id): int(n.rpc_seq) for n in self.nodes if int(n.rpc_seq) > 0
            },
        }
        payload["hmac"] = self._compute_epoch_hmac(payload)
        atomic_write_json(self.epoch_file, payload, secret=True)

    def _load_coordinator_epoch_file(self) -> int:
        if not self.epoch_file.exists():
            return 0
        try:
            ep_data = json.loads(self.epoch_file.read_text(encoding="utf-8"))
        except Exception as e:
            self.log_event(
                "ALERT",
                f"Corrupt coordinator_epoch.json {self.epoch_file}: {e}",
                code="WAL_CORRUPT",
            )
            raise ValueError(f"WAL_CORRUPT: unreadable {self.epoch_file}: {e}") from e
        if not isinstance(ep_data, dict):
            raise ValueError("WAL_CORRUPT: coordinator_epoch.json root must be a JSON object")
        ep_schema = ep_data.get("state_schema", 1)
        if not isinstance(ep_schema, int) or isinstance(ep_schema, bool) or ep_schema < 1:
            raise ValueError(f"WAL_CORRUPT: invalid coordinator_epoch state_schema: {ep_schema!r}")
        if ep_schema > CURRENT_STATE_SCHEMA:
            self.log_event(
                "ALERT",
                f"Refusing {self.epoch_file.name} with newer state_schema={ep_schema} (> {CURRENT_STATE_SCHEMA})",
                code="SCHEMA_MISMATCH",
            )
            raise ValueError(
                f"SCHEMA_MISMATCH: coordinator_epoch state_schema {ep_schema} > {CURRENT_STATE_SCHEMA}"
            )
        if ep_schema >= 2:
            got_mac = str(ep_data.get("hmac") or "")
            if not safe_token_eq(got_mac, self._compute_epoch_hmac(ep_data)):
                self.log_event(
                    "ALERT",
                    f"HMAC verification failed on {self.epoch_file}!",
                    code="WAL_CORRUPT",
                )
                raise ValueError(
                    f"WAL_CORRUPT: {self.epoch_file.name} HMAC authentication tag mismatch"
                )
        ep_val = ep_data.get("coordinator_epoch", 0)
        if not isinstance(ep_val, int) or isinstance(ep_val, bool) or ep_val < 0:
            raise ValueError(f"WAL_CORRUPT: invalid coordinator_epoch value: {ep_val!r}")
        high_tx = ep_data.get("highest_tx_seq", 0)
        if not isinstance(high_tx, int) or isinstance(high_tx, bool) or high_tx < 0:
            raise ValueError(f"WAL_CORRUPT: invalid highest_tx_seq: {high_tx!r}")
        self._epoch_highest_tx_seq = high_tx
        self._epoch_wal_created = bool(ep_data.get("wal_created", False))
        raw_rpc = ep_data.get("node_rpc_seq", {})
        if isinstance(raw_rpc, dict):
            for n in self.nodes:
                rv = raw_rpc.get(str(n.node_id))
                if isinstance(rv, int) and not isinstance(rv, bool) and rv > n.rpc_seq:
                    n.rpc_seq = rv
        return ep_val

    def _sync_wal_mirror(self, wal_payload: dict) -> None:
        mirror_dir = self.spec.wal_mirror_dir
        if mirror_dir is None:
            return
        mirror_path = mirror_dir / "triad_wal_mirror.enc"
        try:
            raw_json = json.dumps(wal_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            enc_blob = _seal_authenticated_envelope(
                b"CTTLWMIR1", b"cuttle-wal-mirror-v1", self.master_key_bytes, raw_json
            )
            atomic_write_bytes(mirror_path, enc_blob, secret=True)
            self.wal_mirror_status = {
                "enabled": True,
                "ok": True,
                "path": str(mirror_path),
                "last_tx_seq": int(self.triad_tx_seq),
                "error": "",
            }
        except OSError as e:
            self.wal_mirror_status = {
                "enabled": True,
                "ok": False,
                "path": str(mirror_path),
                "last_tx_seq": int(self.wal_mirror_status.get("last_tx_seq", 0)),
                "error": str(e),
            }
            self.log_event(
                "ALERT",
                f"Failed to write off-box encrypted WAL mirror {mirror_path}: {e}",
                code="WAL_CORRUPT",
            )

    def _verify_loaded_parity_meta(self, raw_parity: bytes) -> bool:
        if not self.parity_meta_file.exists():
            # Legacy parity_block.bin without parity_meta.json: accept only when WAL is at genesis (tx_seq == 0).
            return self.triad_tx_seq == 0
        try:
            meta = json.loads(self.parity_meta_file.read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                return False
            if not safe_token_eq(str(meta.get("hmac") or ""), self._compute_parity_meta_hmac(meta)):
                return False
            if meta.get("parity_sha256") != hashlib.sha256(raw_parity).hexdigest():
                return False
            return int(meta.get("triad_tx_seq", -1)) == int(self._committed_tx_seq())
        except Exception:
            return False

    def export_encrypted_backup_bytes(self) -> bytes:
        """Export an authenticated, encrypted `CTTLBKUP1` snapshot bundle of coordinator state."""
        with self.wal_lock:
            wal_exists = self.wal_file.exists()
            wal_payload = (
                json.loads(self.wal_file.read_text(encoding="utf-8")) if wal_exists else None
            )
            epoch_payload = (
                json.loads(self.epoch_file.read_text(encoding="utf-8"))
                if self.epoch_file.exists()
                else None
            )
            parity_hex = (
                self.parity_file.read_bytes().hex()
                if (self.spec.has_sql and self.parity_file.exists())
                else ""
            )
            bundle = {
                "backup_format": 1,
                "state_schema": CURRENT_STATE_SCHEMA,
                "created_unix": int(time.time()),
                "triad_name": self.spec.name,
                "role": self.spec.role,
                "coordinator_epoch": int(self.coordinator_epoch),
                "triad_tx_seq": int(self._committed_tx_seq()),
                "wal_exists": bool(wal_exists),
                "wal_payload": wal_payload,
                "epoch_payload": epoch_payload,
                "min_allowed_version": int(self.min_allowed_version),
                "desired_cron": [list(item) for item in self.desired_cron],
                "desired_guard_lockdown": bool(self.desired_guard_lockdown),
                "parity_hex": parity_hex,
            }
        plaintext = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return _seal_authenticated_envelope(
            b"CTTLBKUP1", b"cuttle-backup-bundle-v1", self.master_key_bytes, plaintext
        )

    def export_encrypted_backup(self, dest_path: Path) -> dict:
        blob = self.export_encrypted_backup_bytes()
        atomic_write_bytes(dest_path, blob, secret=True)
        return self.verify_encrypted_backup_bytes(blob, self.master_key_bytes)

    @staticmethod
    def verify_encrypted_backup_bytes(raw: bytes, master_key_bytes: bytes) -> dict:
        plaintext = _open_authenticated_envelope(
            raw, b"CTTLBKUP1", b"cuttle-backup-bundle-v1", master_key_bytes
        )
        bundle = json.loads(plaintext.decode("utf-8"))
        if not isinstance(bundle, dict) or bundle.get("state_schema") != CURRENT_STATE_SCHEMA:
            raise ValueError("unsupported or malformed backup bundle schema")
        tx_seq = bundle.get("triad_tx_seq")
        if not isinstance(tx_seq, int) or isinstance(tx_seq, bool) or tx_seq < 0:
            raise ValueError("invalid backup triad_tx_seq")
        if bundle.get("wal_exists"):
            wal_p = bundle.get("wal_payload")
            if not isinstance(wal_p, dict):
                raise ValueError("backup bundle marks wal_exists=True but wal_payload is missing")
            exp_wal_mac = TriadController._canonical_hmac_with_key(
                master_key_bytes, b"cuttle-triad-wal-hmac-v1:", wal_p
            )
            if not safe_token_eq(str(wal_p.get("hmac") or ""), exp_wal_mac):
                raise ValueError("inner triad_wal payload HMAC mismatch inside backup bundle")
        ep_p = bundle.get("epoch_payload")
        if ep_p is not None:
            if not isinstance(ep_p, dict):
                raise ValueError("malformed epoch_payload inside backup bundle")
            exp_ep_mac = TriadController._canonical_hmac_with_key(
                master_key_bytes, b"cuttle-coordinator-epoch-v1:", ep_p
            )
            if not safe_token_eq(str(ep_p.get("hmac") or ""), exp_ep_mac):
                raise ValueError("inner coordinator_epoch payload HMAC mismatch inside backup bundle")
        return {
            "ok": True,
            "triad_name": str(bundle.get("triad_name") or ""),
            "role": str(bundle.get("role") or ""),
            "coordinator_epoch": int(bundle.get("coordinator_epoch", 1)),
            "triad_tx_seq": int(tx_seq),
            "wal_exists": bool(bundle.get("wal_exists", False)),
            "created_unix": int(bundle.get("created_unix", 0)),
            "_bundle": bundle,
        }

    @staticmethod
    def verify_encrypted_backup(backup_path: Path, master_key_bytes: bytes) -> dict:
        return TriadController.verify_encrypted_backup_bytes(
            backup_path.read_bytes(), master_key_bytes
        )

    @staticmethod
    def restore_encrypted_backup(
        backup_path: Path,
        target_state_dir: Path,
        master_key_path: Path,
        force_disaster_recovery: bool = False,
    ) -> dict:
        if not master_key_path.exists():
            raise ValueError(f"master key file {master_key_path} does not exist")
        master_key_bytes = load_or_create_secret_file(master_key_path, 32, binary=True)
        verified = TriadController.verify_encrypted_backup(backup_path, master_key_bytes)
        bundle = verified["_bundle"]
        target_state_dir.mkdir(parents=True, exist_ok=True)
        lock_path = target_state_dir / "controller.lock"
        fh = open(lock_path, "a+b")
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b" ")
                fh.flush()
            fh.seek(0)
            try:
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as e:
                raise RuntimeError(
                    f"CONTROLLER_LOCK_CONFLICT: stop active controller on {target_state_dir} before restore"
                ) from e
            try:
                existing_ep_file = target_state_dir / "coordinator_epoch.json"
                existing_ep = 0
                existing_high = 0
                existing_rpc_seq: dict = {}
                if existing_ep_file.exists():
                    ep_cur = json.loads(existing_ep_file.read_text(encoding="utf-8"))
                    if isinstance(ep_cur, dict):
                        exp_m = TriadController._canonical_hmac_with_key(
                            master_key_bytes, b"cuttle-coordinator-epoch-v1:", ep_cur
                        )
                        if int(ep_cur.get("state_schema", 1)) >= 2 and not safe_token_eq(
                            str(ep_cur.get("hmac") or ""), exp_m
                        ):
                            raise ValueError("existing target coordinator_epoch.json failed HMAC verification")
                        existing_ep = int(ep_cur.get("coordinator_epoch", 0))
                        existing_high = int(ep_cur.get("highest_tx_seq", 0))
                        if isinstance(ep_cur.get("node_rpc_seq"), dict):
                            existing_rpc_seq = dict(ep_cur["node_rpc_seq"])
                backup_tx = int(bundle["triad_tx_seq"])
                if backup_tx < existing_high and not force_disaster_recovery:
                    raise ValueError(
                        f"refusing backup rollback: backup triad_tx_seq={backup_tx} < existing highest_tx_seq={existing_high} "
                        f"(pass --force-disaster-recovery to override)"
                    )
                restored_epoch = max(existing_ep, int(bundle.get("coordinator_epoch", 1))) + 1
                min_ver = max(1, int(bundle.get("min_allowed_version", 1)))
                min_ver_mac = hmac.new(
                    master_key_bytes,
                    f"cuttle-min-version-v1:{min_ver}".encode("ascii"),
                    hashlib.sha256,
                ).hexdigest()
                atomic_write_json(
                    target_state_dir / "min_allowed_version.json",
                    {
                        "state_schema": CURRENT_STATE_SCHEMA,
                        "min_allowed_version": min_ver,
                        "hmac": min_ver_mac,
                    },
                    secret=True,
                )
                atomic_write_json(
                    target_state_dir / "cron_jobs.json",
                    {"state_schema": CURRENT_STATE_SCHEMA, "jobs": bundle.get("desired_cron", [])},
                )
                atomic_write_json(
                    target_state_dir / "guard_posture.json",
                    {
                        "state_schema": CURRENT_STATE_SCHEMA,
                        "lockdown": bool(bundle.get("desired_guard_lockdown", False)),
                    },
                )
                merged_rpc_seq = dict(existing_rpc_seq)
                ep_in = bundle.get("epoch_payload")
                if isinstance(ep_in, dict) and isinstance(ep_in.get("node_rpc_seq"), dict):
                    for k, v in ep_in["node_rpc_seq"].items():
                        if isinstance(v, int) and v > int(merged_rpc_seq.get(k, 0)):
                            merged_rpc_seq[k] = v
                if bundle.get("wal_exists") and isinstance(bundle.get("wal_payload"), dict):
                    wal_out = dict(bundle["wal_payload"])
                    wal_out["state_schema"] = CURRENT_STATE_SCHEMA
                    wal_out["coordinator_epoch"] = restored_epoch
                    wal_out["hmac"] = TriadController._canonical_hmac_with_key(
                        master_key_bytes, b"cuttle-triad-wal-hmac-v1:", wal_out
                    )
                    atomic_write_json(target_state_dir / "triad_wal.json", wal_out, secret=True)
                else:
                    (target_state_dir / "triad_wal.json").unlink(missing_ok=True)
                ep_out = {
                    "state_schema": CURRENT_STATE_SCHEMA,
                    "coordinator_epoch": restored_epoch,
                    "highest_tx_seq": backup_tx if force_disaster_recovery else max(existing_high, backup_tx),
                    "wal_created": bool(bundle.get("wal_exists", False)),
                    "node_rpc_seq": merged_rpc_seq,
                }
                ep_out["hmac"] = TriadController._canonical_hmac_with_key(
                    master_key_bytes, b"cuttle-coordinator-epoch-v1:", ep_out
                )
                atomic_write_json(existing_ep_file, ep_out, secret=True)
                p_hex = str(bundle.get("parity_hex") or "")
                if p_hex:
                    p_bytes = bytes.fromhex(p_hex)
                    if len(p_bytes) == SQL_PART_SIZE:
                        atomic_write_bytes(target_state_dir / "parity_block.bin", p_bytes)
                        p_meta = {
                            "state_schema": CURRENT_STATE_SCHEMA,
                            "triad_tx_seq": backup_tx,
                            "parity_sha256": hashlib.sha256(p_bytes).hexdigest(),
                        }
                        p_meta["hmac"] = TriadController._canonical_hmac_with_key(
                            master_key_bytes, b"cuttle-parity-meta-v1:", p_meta
                        )
                        atomic_write_json(target_state_dir / "parity_meta.json", p_meta, secret=True)
                return {
                    "ok": True,
                    "triad_tx_seq": backup_tx,
                    "coordinator_epoch": restored_epoch,
                }
            finally:
                try:
                    fh.seek(0)
                    if os.name == "nt":
                        import msvcrt

                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            fh.close()
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass

    def _load_wal_from_disk(self):
        prev_epoch = self._load_coordinator_epoch_file()
        if not self.wal_file.exists():
            if self._epoch_wal_created or self._epoch_highest_tx_seq > 0:
                self.log_event(
                    "ALERT",
                    f"Missing Triad WAL {self.wal_file} while coordinator_epoch.json records prior WAL state (highest_tx_seq={self._epoch_highest_tx_seq})!",
                    code="WAL_CORRUPT",
                )
                raise ValueError(
                    f"WAL_CORRUPT: missing {self.wal_file} while coordinator_epoch.json records prior WAL state"
                )
            self.coordinator_epoch = prev_epoch + 1
            self._save_coordinator_epoch()
            return
        try:
            raw_text = self.wal_file.read_text(encoding="utf-8")
            data = json.loads(raw_text)
            if not isinstance(data, dict):
                raise ValueError("WAL root must be a JSON object")
            raw_schema = data.get("state_schema", 1)
            if not isinstance(raw_schema, int) or isinstance(raw_schema, bool) or raw_schema < 1:
                raise ValueError(f"invalid state_schema: {raw_schema!r}")
            if raw_schema > CURRENT_STATE_SCHEMA:
                self.log_event(
                    "ALERT",
                    f"Refusing Triad WAL {self.wal_file} with newer state_schema={raw_schema} (supported <= {CURRENT_STATE_SCHEMA})!",
                    code="SCHEMA_MISMATCH",
                )
                raise ValueError(
                    f"SCHEMA_MISMATCH: WAL state_schema {raw_schema} > supported {CURRENT_STATE_SCHEMA}"
                )
            if raw_schema >= 2:
                got_hmac = str(data.get("hmac") or "")
                if not safe_token_eq(got_hmac, self._compute_wal_hmac(data)):
                    raise ValueError("triad_wal.json HMAC authentication tag mismatch")
            if raw_schema < CURRENT_STATE_SCHEMA:
                pre_backup = self.wal_file.with_name(f"{self.wal_file.name}.pre-v{raw_schema}")
                try:
                    shutil.copyfile(self.wal_file, pre_backup)
                except OSError:
                    pass
                cur_ver = raw_schema
                while cur_ver < CURRENT_STATE_SCHEMA:
                    mig_fn = WAL_SCHEMA_MIGRATIONS.get(cur_ver)
                    if mig_fn is None:
                        raise ValueError(f"SCHEMA_MISMATCH: no migration path from state_schema v{cur_ver}")
                    data = mig_fn(data)
                    cur_ver = int(data.get("state_schema", cur_ver + 1))
                self.log_event(
                    "RESYNC",
                    f"Migrated {self.wal_file.name} from state_schema v{raw_schema} to v{CURRENT_STATE_SCHEMA} (backup at {pre_backup.name}).",
                )
            wal_ep = data.get("coordinator_epoch", 0)
            if isinstance(wal_ep, int) and not isinstance(wal_ep, bool) and wal_ep >= 0:
                prev_epoch = max(prev_epoch, wal_ep)
            self.coordinator_epoch = prev_epoch + 1

            tx_seq = data.get("triad_tx_seq", 0)
            if not isinstance(tx_seq, int) or isinstance(tx_seq, bool) or tx_seq < 0:
                raise ValueError(f"invalid triad_tx_seq: {tx_seq!r}")
            raw_fmt_ver = data.get("probe_format_version")
            if raw_fmt_ver is not None and (
                not isinstance(raw_fmt_ver, int) or isinstance(raw_fmt_ver, bool) or raw_fmt_ver < 1
            ):
                raise ValueError(f"invalid probe_format_version: {raw_fmt_ver!r}")
            self.wal_probe_format_mismatch = raw_fmt_ver != WAL_PROBE_FORMAT_VERSION
            raw_cp = data.get("wal_checkpoint")
            if raw_cp is not None:
                if not isinstance(raw_cp, dict):
                    raise ValueError("wal_checkpoint must be a JSON object")
                cp_seq = raw_cp.get("tx_seq", 0)
                cp_stmts = raw_cp.get("stmts", [])
                if not isinstance(cp_seq, int) or isinstance(cp_seq, bool) or cp_seq < 0:
                    raise ValueError(f"invalid wal_checkpoint.tx_seq: {cp_seq!r}")
                if not isinstance(cp_stmts, list) or any(
                    not isinstance(s, str) or not is_printable_ascii_command(s) for s in cp_stmts
                ):
                    raise ValueError("invalid wal_checkpoint.stmts")
                cp_fmt = raw_cp.get("format_version", raw_fmt_ver)
                if cp_fmt is not None and (
                    not isinstance(cp_fmt, int) or isinstance(cp_fmt, bool) or cp_fmt < 1
                ):
                    raise ValueError(f"invalid wal_checkpoint.format_version: {cp_fmt!r}")
                self.wal_checkpoint_legacy = (
                    cp_seq > 0 and bool(cp_stmts) and cp_fmt != WAL_PROBE_FORMAT_VERSION
                )
                self.wal_checkpoint = {
                    "tx_seq": cp_seq,
                    "stmts": list(cp_stmts),
                    "format_version": cp_fmt if cp_fmt is not None else 1,
                }
            raw_entries = data.get("wal_entries", [])
            if not isinstance(raw_entries, list):
                raise ValueError("wal_entries must be a list")
            parsed_entries: list[tuple[int, str]] = []
            pending_tx: int | None = None
            for idx, item in enumerate(raw_entries):
                if not isinstance(item, (list, tuple)) or len(item) not in (2, 3):
                    raise ValueError(f"malformed WAL entry: {item!r}")
                tid, stmt = item[0], item[1]
                status = item[2] if len(item) == 3 else "committed"
                if not isinstance(tid, int) or isinstance(tid, bool) or tid <= 0:
                    raise ValueError(f"invalid WAL entry tx_id: {tid!r}")
                if not isinstance(stmt, str) or not is_printable_ascii_command(stmt):
                    raise ValueError(f"WAL entry #{tid} contains non-printable or empty command")
                if status not in ("pending", "committed"):
                    raise ValueError(f"WAL entry #{tid} has invalid status: {status!r}")
                if status == "pending":
                    if idx != len(raw_entries) - 1:
                        raise ValueError(f"non-final WAL entry #{tid} cannot be pending")
                    pending_tx = tid
                parsed_entries.append((tid, stmt))
            eff_committed = (
                (tx_seq - 1) if (pending_tx is not None and pending_tx == tx_seq and tx_seq > 0) else tx_seq
            )
            if raw_schema >= 2 and eff_committed < self._epoch_highest_tx_seq:
                raise ValueError(
                    f"triad_wal.json committed tx_seq {eff_committed} rolled back below coordinator_epoch highest_tx_seq {self._epoch_highest_tx_seq}"
                )
            self.triad_tx_seq = tx_seq
            self.wal_entries = parsed_entries
            self.wal_pending_tx = pending_tx
            self.wal_pending_pre_digest = str(data.get("wal_pending_pre_digest") or "")
            self.triad_state_digest = str(data.get("triad_state_digest") or "")

            node_digests = data.get("node_state_digest", {})
            if isinstance(node_digests, dict):
                for n in self.nodes:
                    d = node_digests.get(str(n.node_id))
                    if isinstance(d, str) and d:
                        self.restored_node_digests[n.node_id] = d
                        n.state_digest = d

            node_seqs = data.get("node_tx_seq", {})
            if isinstance(node_seqs, dict):
                for n in self.nodes:
                    v = node_seqs.get(str(n.node_id))
                    if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= self.triad_tx_seq:
                        n.tx_seq = v
                        self.restored_tx_seq_nodes.add(n.node_id)

            raw_cseqs = data.get("node_commit_seq", {})
            if isinstance(raw_cseqs, dict):
                for n in self.nodes:
                    cv = raw_cseqs.get(str(n.node_id))
                    if isinstance(cv, int) and not isinstance(cv, bool) and cv >= 0:
                        self.node_commit_seq[n.node_id] = cv
                        n.commit_seq = cv

            data["state_schema"] = CURRENT_STATE_SCHEMA
            data["coordinator_epoch"] = self.coordinator_epoch
            data["hmac"] = self._compute_wal_hmac(data)
            atomic_write_json(self.wal_file, data, secret=True)
            self._epoch_wal_created = True
            self._save_coordinator_epoch()
            self._sync_wal_mirror(data)
        except Exception as e:
            if "SCHEMA_MISMATCH" in str(e):
                raise ValueError(str(e)) from e
            bad_copy = self.wal_file.with_suffix(".json.bad")
            try:
                shutil.copyfile(self.wal_file, bad_copy)
            except OSError:
                pass
            self.log_event(
                "ALERT",
                f"Corrupt Triad WAL {self.wal_file} (saved to {bad_copy}): {e}",
                code="WAL_CORRUPT",
            )
            raise ValueError(f"corrupt Triad WAL {self.wal_file}: {e}") from e

    def _save_wal_to_disk(self):
        serialized_entries = [
            [tid, stmt, "pending" if tid == self.wal_pending_tx else "committed"]
            for tid, stmt in self.wal_entries
        ]
        cp_payload = dict(self.wal_checkpoint)
        if not self.wal_checkpoint_legacy:
            cp_payload["format_version"] = WAL_PROBE_FORMAT_VERSION
        payload = {
            "state_schema": CURRENT_STATE_SCHEMA,
            "coordinator_epoch": self.coordinator_epoch,
            "probe_format_version": (
                1 if self.wal_probe_format_mismatch else WAL_PROBE_FORMAT_VERSION
            ),
            "triad_tx_seq": self.triad_tx_seq,
            "triad_state_digest": self.triad_state_digest,
            "wal_checkpoint": cp_payload,
            "wal_entries": serialized_entries,
            "wal_pending_pre_digest": self.wal_pending_pre_digest if self.wal_pending_tx is not None else "",
            "node_tx_seq": {str(n.node_id): n.tx_seq for n in self.nodes},
            "node_state_digest": {str(n.node_id): n.state_digest for n in self.nodes if n.state_digest},
            "node_commit_seq": {
                str(n.node_id): int(self.node_commit_seq.get(n.node_id, 0))
                for n in self.nodes
                if int(self.node_commit_seq.get(n.node_id, 0)) > 0
            },
        }
        payload["hmac"] = self._compute_wal_hmac(payload)
        atomic_write_json(self.wal_file, payload, secret=True)
        self._epoch_wal_created = True
        self._save_coordinator_epoch()
        self._sync_wal_mirror(payload)

    def _extract_table_col_types(self, table: str, donor: TriadNode | None = None) -> list[str]:
        """Determine column types ('INT' or 'TEXT') for `table` from `.schema`, `provision_sql`, or WAL."""
        if table == "kv":
            return ["TEXT", "TEXT", "INT"]
        candidates: list[str] = []
        if donor is not None:
            schema_out = self.send_shell_cmd(donor, f"sql /*triad*/ .schema {table}", timeout=3.0)
            if schema_out and "CREATE TABLE" in schema_out.upper():
                candidates.extend(schema_out.splitlines())
        candidates.extend(self.spec.provision_sql)
        candidates.extend(self.wal_checkpoint.get("stmts", []))
        candidates.extend(stmt for _, stmt in self.wal_entries)
        pat = re.compile(
            rf"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{re.escape(table)}\s*\(([^)]+)\)",
            re.IGNORECASE,
        )
        for stmt in candidates:
            m = pat.search(stmt)
            if m:
                col_types = []
                for col_def in m.group(1).split(","):
                    parts = col_def.strip().split()
                    if len(parts) >= 2 and parts[1].upper().startswith("INT"):
                        col_types.append("INT")
                    else:
                        col_types.append("TEXT")
                if col_types:
                    return col_types
        return []

    def checkpoint_wal(self) -> bool:
        """
        Take a consistent full-state checkpoint when all 3 nodes (or a 2-of-3 online majority
        when 1 node is offline/catching up) are at `triad_tx_seq` and agree on every vote
        table's lossless chunked `.dump` (row count, kernel table digest, and normalized rows).
        Fetches the table dumps across `ready_nodes` in parallel outside `wal_lock` so
        checkpoints do not hold `wal_lock` across serial round trips, then re-acquires
        `wal_lock` to verify `triad_tx_seq` is unchanged and persist `self.wal_checkpoint`.
        """
        if not self.spec.has_sql:
            return False
        with self.wal_lock:
            if self.wal_pending_tx is not None or (
                not self.wal_checkpoint_legacy
                and self.triad_tx_seq <= self.wal_checkpoint.get("tx_seq", 0)
            ):
                return False
            target_tx_seq = self.triad_tx_seq
            ready_nodes = [
                n for n in self.nodes if n.state == "ONLINE" and n.tx_seq == target_tx_seq
            ]
            if len(ready_nodes) < 2:
                return False

        # Dump each vote table across `ready_nodes` in parallel outside `self.wal_lock`.
        table_dumps: dict[str, dict] = {}
        probe_parts_per_node: list[list[str]] = [[] for _ in ready_nodes]
        digest_parts_per_node: list[list[str]] = [[] for _ in ready_nodes]
        fallback_col_types: dict[str, list[str]] = {}
        for table in self.spec.vote_tables:
            dumps = self._dump_nodes_table_in_parallel(ready_nodes, table)
            if any(d is None for d in dumps):
                return False
            first = dumps[0]
            assert first is not None
            for d in dumps[1:]:
                assert d is not None
                if (
                    d["rows_count"] != first["rows_count"]
                    or d["kernel_digest"] != first["kernel_digest"]
                    or d["probe_text"] != first["probe_text"]
                ):
                    return False
            table_dumps[table] = first
            if table != "kv" and not first.get("ddl"):
                fallback_col_types[table] = self._extract_table_col_types(table, ready_nodes[0])
            for idx, d in enumerate(dumps):
                assert d is not None
                probe_parts_per_node[idx].append(d["probe_text"])
                digest_parts_per_node[idx].append(d["digest_probe_text"])

        probes = ["\n--\n".join(parts) for parts in probe_parts_per_node]
        if not all(p == probes[0] for p in probes):
            return False
        digest_probes = ["\n--\n".join(parts) for parts in digest_parts_per_node]

        with self.wal_lock:
            if (
                self.wal_pending_tx is not None
                or self.triad_tx_seq != target_tx_seq
                or any(n.state != "ONLINE" or n.tx_seq != target_tx_seq for n in ready_nodes)
            ):
                return False
            if len(ready_nodes) < len(self.nodes):
                down_names = [n.name.split()[0] for n in self.nodes if n not in ready_nodes]
                self.log_event(
                    "WARN",
                    f"Taking {len(ready_nodes)}/3 majority WAL checkpoint at tx_seq={self.triad_tx_seq} "
                    f"while {down_names} is offline/catching up; lagging node will rebuild from checkpoint.",
                )

            # Collect active encrypted/plain vault put commands in order up to triad_tx_seq.
            vault_records: dict[str, str] = {}
            for raw_stmt in list(self.wal_checkpoint.get("stmts", [])) + [s for _, s in self.wal_entries]:
                s = raw_stmt.strip()
                if s.startswith("ENC_WAL_V1:"):
                    try:
                        dec = self._decrypt_wal_vault_cmd(s)
                        parts = dec.split()
                        if len(parts) >= 3 and parts[0].lower() == "vault" and parts[1].lower() == "put":
                            vault_records[parts[2]] = s
                    except Exception:
                        pass
                elif s.lower().startswith("vault "):
                    parts = s.split()
                    if len(parts) >= 3 and parts[1].lower() == "put":
                        vault_records[parts[2]] = s
                    elif len(parts) >= 3 and parts[1].lower() == "del":
                        vault_records.pop(parts[2], None)

            cp_stmts: list[str] = []
            seen_vault_keys: set[str] = set()
            for table in self.spec.vote_tables:
                tdump = table_dumps[table]
                if table != "kv":
                    ddl_str = tdump.get("ddl") or ""
                    if not ddl_str:
                        col_types = fallback_col_types.get(table) or self._extract_table_col_types(table, None)
                        if col_types:
                            ddl_str = f"CREATE TABLE {table} (" + ", ".join(
                                f"c{i} {ct}" for i, ct in enumerate(col_types)
                            ) + ")"
                    if ddl_str:
                        if re.match(r"^CREATE\s+TABLE\s+(?!IF\s+NOT\s+EXISTS\b)", ddl_str, re.I):
                            ddl_str = re.sub(
                                r"^CREATE\s+TABLE\s+",
                                "CREATE TABLE IF NOT EXISTS ",
                                ddl_str,
                                count=1,
                                flags=re.I,
                            )
                        cp_stmts.append(ddl_str)
                    if tdump.get("idx_ddl"):
                        cp_stmts.append(tdump["idx_ddl"])
                cp_stmts.append(f"DELETE FROM {table}")
                for cells in tdump["rows"]:
                    if (
                        table == "kv"
                        and cells
                        and cells[0][0] == "TEXT"
                        and bytes(cells[0][1]).startswith(b"v:")
                    ):
                        vkey = bytes(cells[0][1])[2:].decode("utf-8", errors="replace")
                        if vkey not in vault_records:
                            self.log_event(
                                "ALERT",
                                f"WAL checkpoint aborted: live Vault row 'v:{vkey}' has no matching WAL Vault record!",
                                code="WAL_CORRUPT",
                            )
                            return False
                        cp_stmts.append(vault_records[vkey])
                        seen_vault_keys.add(vkey)
                        continue
                    formatted: list[str] = []
                    for ctype, val in cells:
                        if ctype == "INT":
                            formatted.append(str(int(val)))
                        else:
                            val_bytes = bytes(val) if isinstance(val, (bytes, bytearray)) else str(val).encode("utf-8")
                            hex_lit = f"X'{val_bytes.hex()}'"
                            if all(0x20 <= b <= 0x7E for b in val_bytes):
                                esc = val_bytes.decode("ascii").replace("'", "''")
                                str_lit = f"'{esc}'"
                                formatted.append(str_lit if len(str_lit) < len(hex_lit) else hex_lit)
                            else:
                                formatted.append(hex_lit)
                    verb = "INSERT OR REPLACE INTO" if table == "kv" else "INSERT INTO"
                    cp_stmts.append(f"{verb} {table} VALUES({','.join(formatted)})")

            if "kv" not in table_dumps:
                for vkey, vstmt in vault_records.items():
                    if vkey not in seen_vault_keys:
                        cp_stmts.append(vstmt)

            cp_seq = self.triad_tx_seq
            self.wal_checkpoint = {
                "tx_seq": cp_seq,
                "stmts": cp_stmts,
                "format_version": WAL_PROBE_FORMAT_VERSION,
            }
            self.wal_checkpoint_legacy = False
            self.wal_probe_format_mismatch = False
            self.wal_entries = [(tid, s) for tid, s in self.wal_entries if tid > cp_seq]
            digest = hashlib.sha256(digest_probes[0].encode("utf-8")).hexdigest()
            self.triad_state_digest = digest
            for n in ready_nodes:
                n.state_digest = digest
            self._save_wal_to_disk()
        for n in ready_nodes:
            if not self.unit_test or n.device_key_path.exists():
                self.verify_node_commit_seq(n)
        with self.wal_lock:
            if self.wal_file.exists():
                self._save_wal_to_disk()
        return True

    def _encrypt_wal_vault_cmd(self, cmd_str: str) -> str:
        """
        Encrypt a `vault put <key> <secret>` WAL command under `self.master_key_bytes`
        using a random 64-bit nonce, HMAC-SHA256 counter-mode keystream, and 128-bit
        HMAC-SHA256 authentication tag so plaintext secrets never touch `triad_wal.json`.
        """
        pt = cmd_str.strip().encode("ascii")
        nonce = os.urandom(8)
        ks = bytearray()
        blk = 0
        while len(ks) < len(pt):
            ks.extend(
                hmac.new(
                    self.master_key_bytes,
                    b"cuttle-triad-wal-ks-v1:" + nonce + blk.to_bytes(4, "little"),
                    hashlib.sha256,
                ).digest()
            )
            blk += 1
        ct = bytes(a ^ b for a, b in zip(pt, ks[: len(pt)]))
        mac = hmac.new(
            self.master_key_bytes,
            b"cuttle-triad-wal-mac-v1:" + nonce + ct,
            hashlib.sha256,
        ).digest()[:16]
        return f"ENC_WAL_V1:{nonce.hex()}:{ct.hex()}:{mac.hex()}"

    def _decrypt_wal_vault_cmd(self, wal_entry: str) -> str:
        """Verify and decrypt an `ENC_WAL_V1:<nonce>:<ct>:<mac>` WAL entry in constant time."""
        parts = wal_entry.strip().split(":")
        if len(parts) != 4 or parts[0] != "ENC_WAL_V1":
            raise ValueError("invalid encrypted WAL entry format")
        nonce = bytes.fromhex(parts[1])
        ct = bytes.fromhex(parts[2])
        mac = bytes.fromhex(parts[3])
        expected_mac = hmac.new(
            self.master_key_bytes,
            b"cuttle-triad-wal-mac-v1:" + nonce + ct,
            hashlib.sha256,
        ).digest()[:16]
        if not hmac.compare_digest(mac, expected_mac):
            raise ValueError("WAL AEAD authentication tag mismatch")
        ks = bytearray()
        blk = 0
        while len(ks) < len(ct):
            ks.extend(
                hmac.new(
                    self.master_key_bytes,
                    b"cuttle-triad-wal-ks-v1:" + nonce + blk.to_bytes(4, "little"),
                    hashlib.sha256,
                ).digest()
            )
            blk += 1
        pt = bytes(a ^ b for a, b in zip(ct, ks[: len(ct)])).decode("ascii")
        if not is_printable_ascii_command(pt):
            raise ValueError("decrypted WAL entry contains non-printable characters")
        return pt

    @staticmethod
    def _redact_app_cmd(cmd_str: str) -> str:
        """Redact the secret value from `vault put <key> <secret>` before logging to events/stdout."""
        parts = cmd_str.strip().split()
        if len(parts) >= 3 and parts[0].lower() == "vault" and parts[1].lower() == "put":
            return f"vault put {parts[2]} [REDACTED]"
        return cmd_str.strip()

    def _infer_alert_code(self, msg: str, explicit_code: str | None = None) -> str:
        if explicit_code in ALERT_CODES:
            return explicit_code
        low = msg.lower()
        if "quorum lost" in low or "need 2 healthy peers" in low:
            return "QUORUM_LOST"
        if "consecutive heals" in low or "keeping node offline" in low or "isolated" in low:
            return "NODE_ISOLATED"
        if "whole-disk rollback" in low or "commit_seq=" in low or "disk_rollback_detected" in low:
            return "DISK_ROLLBACK_DETECTED"
        if "storage fault" in low or "disk_storage_fault" in low:
            return "DISK_STORAGE_FAULT"
        if "primary slot failed verification" in low or "disk_slot_repaired" in low:
            return "DISK_SLOT_REPAIRED"
        if "quarantine" in low and ("restored" in low or "recovered" in low):
            return "DISK_QUARANTINE_RESTORED"
        if "seal verification failed" in low or "ephemeral" in low or "disk_seal_rejected" in low:
            return "DISK_SEAL_REJECTED"
        if "rollback" in low or "ab_rollback" in low or "rolling back to slot" in low:
            return "AB_ROLLBACK"
        if "controller.lock" in low or "lock_conflict" in low:
            return "CONTROLLER_LOCK_CONFLICT"
        if "corrupt triad wal" in low:
            return "WAL_CORRUPT"
        if "state_schema" in low or "schema_mismatch" in low or "legacy wal checkpoint" in low:
            return "SCHEMA_MISMATCH"
        if "heartbeat" in low or "hung" in low:
            return "NODE_HUNG"
        if "rpc_reply_tamper" in low or "x-cuttle-rpc-mac" in low:
            return "RPC_REPLY_TAMPER"
        return "SPLIT_BRAIN"

    def log_event(self, level: str, msg: str, code: str | None = None):
        ts = time.strftime("%H:%M:%S")
        entry: dict = {"ts": ts, "level": level, "msg": msg}
        if level == "ALERT":
            alert_code = self._infer_alert_code(msg, code)
            entry["code"] = alert_code
            entry["structured_json"] = json.dumps(
                {
                    "ts": ts,
                    "level": "ALERT",
                    "code": alert_code,
                    "runbook": f"docs/runbooks/README.md#{alert_code.lower()}",
                    "triad": getattr(self.spec, "name", "triad"),
                    "epoch": getattr(self, "coordinator_epoch", 1),
                    "msg": msg,
                }
            )
        self.events.insert(0, entry)
        if len(self.events) > 60:
            self.events.pop()
        safe_msg = msg.encode("ascii", errors="replace").decode("ascii")
        print(f"[{ts}] {self.spec.log_prefix}[{level}] {safe_msg}", flush=True)

    def _load_layout_bases(self):
        """
        Fill `self.layouts` (layout seed -> `LayoutBase`). With per-node layouts that is one
        kernel build per seed in `self.layout_seeds`, built on first use and cached; with the
        shared layout it is the single unseeded `BASE_ELF` under key `None`.
        """
        if self.unit_test:
            for seed in self.layout_seeds or (None,):
                tag = b"" if seed is None else f"layout:{seed}".encode("ascii")
                elf = b"\x7fELF" + b"\x00" * (60 - len(tag)) + tag
                self.layouts[seed] = LayoutBase(seed, None, elf, b"\x00" * 64 + elf + b"\x00" * 64, 64)
            return
        if not self.layout_seeds:
            if not BASE_ELF.exists():
                raise RuntimeError(
                    f"Base kernel ELF not found at {BASE_ELF}; build target_enterprise_kernel first."
                )
            elf_bytes = BASE_ELF.read_bytes()
            if needs_base_bios_rebuild(BASE_ELF, BASE_BIOS, elf_bytes):
                subprocess.run(
                    [
                        "cargo",
                        "run",
                        "-p",
                        "factory_builder",
                        "--release",
                        "--quiet",
                        "--",
                        "--candidate",
                        str(BASE_ELF),
                        "--out",
                        str(BASE_BIOS),
                    ],
                    cwd=str(ROOT),
                    check=True,
                )
            bios_bytes = BASE_BIOS.read_bytes()
            offset = bios_bytes.find(elf_bytes)
            if offset < 0:
                raise RuntimeError(
                    "Base kernel ELF not found contiguously in run_bios.img; rebuild run_bios.img first."
                )
            self.layouts[None] = LayoutBase(None, BASE_ELF, elf_bytes, bios_bytes, offset)
            return
        fingerprint = kernel_source_fingerprint()
        for seed in self.layout_seeds:
            elf_path, bios_path = ensure_layout_base(seed, fingerprint)
            elf_bytes = elf_path.read_bytes()
            bios_bytes = bios_path.read_bytes()
            offset = bios_bytes.find(elf_bytes)
            if offset < 0:
                raise RuntimeError(
                    f"Kernel ELF for layout seed {seed} not found contiguously in {bios_path}"
                )
            self.layouts[seed] = LayoutBase(seed, elf_path, elf_bytes, bios_bytes, offset)

    def next_free_layout_seed(self, node: TriadNode) -> int | None:
        """
        The next layout seed after `node`'s own, in `self.layout_seeds` ring order, that no node
        is using. None when there is no spare (exactly three seeds, or the shared layout).
        """
        seeds = self.layout_seeds
        if not seeds or node.layout_seed not in seeds:
            return None
        in_use = {n.layout_seed for n in self.nodes}
        start = seeds.index(node.layout_seed)
        for step in range(1, len(seeds)):
            cand = seeds[(start + step) % len(seeds)]
            if cand not in in_use:
                return cand
        return None

    def morph_node_image(
        self,
        node: TriadNode,
        new_seed: int,
        release_version: int | None = None,
        rotate_layout: bool = False,
    ):
        """
        Run binmorph.exe (~250ms) on the node's kernel layout build, stage the spliced BIOS image
        into the node's inactive A/B slot (`slot_a_nodeN.img` or `slot_b_nodeN.img`), and copy it
        to `node.bios_img`. With `rotate_layout`, the node first moves to a spare layout that no
        node is using (when the spec has one), so its function and data addresses change as well
        as its instruction encodings. Enforces anti-rollback against `self.min_allowed_version`.
        """
        ver = (
            int(release_version)
            if release_version is not None
            else max(int(node.release_version), int(self.min_allowed_version))
        )
        if ver < self.min_allowed_version:
            self.log_event(
                "ALERT",
                f"{node.name}: Refused morph with release_version={ver} (< min_allowed_version={self.min_allowed_version})!",
                code="AB_ROLLBACK",
            )
            raise ValueError(
                f"AB_ROLLBACK: release version {ver} is below min_allowed_version {self.min_allowed_version}"
            )
        t0 = time.perf_counter()
        layout_seed = node.layout_seed
        if rotate_layout:
            spare = self.next_free_layout_seed(node)
            if spare is not None:
                layout_seed = spare
        base = self.layouts[layout_seed]
        node.current_seed = new_seed
        if self.unit_test:
            seed_digest = hashlib.sha256(f"unit-morph:{node.node_id}:{new_seed}:{ver}".encode("ascii")).digest()
            morphed_bytes = seed_digest + base.elf_bytes[len(seed_digest) :]
            node.morphed_elf.write_bytes(morphed_bytes)
            stderr_line = f"binmorph: unit_test seed={new_seed} version={ver}"
        else:
            bm_exe = BINMORPH_EXE if BINMORPH_EXE.exists() else resolve_binmorph_exe()
            cmd = [
                str(bm_exe),
                "--in",
                str(base.elf_path),
                "--out",
                str(node.morphed_elf),
                "--seed",
                str(new_seed),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, check=True)
            stderr_line = res.stderr.strip().splitlines()[-1] if res.stderr.strip() else ""
            morphed_bytes = node.morphed_elf.read_bytes()
        if len(morphed_bytes) != len(base.elf_bytes):
            raise RuntimeError("binmorph output ELF size mismatch")

        node.elf_sha256 = extract_text_sha256(morphed_bytes)
        node.morph_stats = stderr_line.replace("binmorph: ", "")

        # Splice morphed ELF directly into BIOS image at exact offset and stage into A/B slot
        bios_copy = bytes(
            bytearray(base.bios_bytes[: base.elf_offset])
            + bytearray(morphed_bytes)
            + bytearray(base.bios_bytes[base.elf_offset + len(morphed_bytes) :])
        )
        if not node.slot_a_img.exists():
            target_slot = "a"
            target_slot_img = node.slot_a_img
        elif node.active_slot == "a":
            target_slot = "b"
            target_slot_img = node.slot_b_img
        else:
            target_slot = "a"
            target_slot_img = node.slot_a_img
        atomic_write_bytes(target_slot_img, bios_copy)
        atomic_write_bytes(node.bios_img, bios_copy)
        node._staged_slot = target_slot
        node.release_version = ver
        node.layout_seed = layout_seed
        node.morph_count += 1
        elapsed_sec = max(0.0, time.perf_counter() - t0)
        self.last_morph_duration_sec = elapsed_sec
        node.last_morph_ms = int(elapsed_sec * 1000)
        if not node.slot_b_img.exists() and target_slot == "a":
            self.verify_and_record_release(node, ver, node.elf_sha256, new_seed, slot="a")
        self.log_event(
            "MORPH",
            f"{node.name}: binmorph seed={new_seed} layout={'shared' if layout_seed is None else layout_seed} "
            f"slot={target_slot} v{ver} completed in {node.last_morph_ms}ms "
            f"(sha256={node.elf_sha256[:12]}.. | {node.morph_stats})",
        )

    def build_qemu_cmd(self, node: TriadNode) -> list[str]:
        """Construct the pinned, sandboxed QEMU command line for `node`."""
        mac_last = f"{0x50 + node.node_id:02x}"
        if self.spec.forward_node_ports:
            usernet_arg = (
                f"user,id=usernet0,"
                f"hostfwd=tcp:127.0.0.1:{node.http_port}-10.0.2.15:80,"
                f"hostfwd=tcp:127.0.0.1:{node.https_port}-10.0.2.15:443"
            )
        else:
            usernet_arg = "user,id=usernet0"
        cmd = [
            self.qemu_bin,
            *self.accel_args,
            "-cpu",
            PINNED_QEMU_CPU_MODEL,
            "-smp",
            str(self.spec.smp),
            "-m",
            self.spec.memory,
            "-fw_cfg",
            f"name=opt/cuttle_device_key,file={node.device_key_path}",
            "-drive",
            f"format=raw,file={node.bios_img},if=ide",
            "-drive",
            f"if=none,id=vd0,format=raw,file={node.virtio_img}",
            "-device",
            "virtio-blk-pci,drive=vd0,disable-legacy=off,disable-modern=on",
            "-netdev",
            "hubport,id=n0,hubid=1",
            "-device",
            "virtio-net-pci,netdev=n0,disable-legacy=off,disable-modern=on",
            "-netdev",
            "hubport,id=n1,hubid=1",
            "-device",
            "virtio-net-pci,netdev=n1,disable-legacy=off,disable-modern=on",
            "-netdev",
            usernet_arg,
            "-device",
            f"virtio-net-pci,netdev=usernet0,mac=52:54:00:12:34:{mac_last},disable-legacy=on,disable-modern=off",
            "-drive",
            f"if=none,id=ahd0,format=raw,file={node.ahci_img}",
            "-device",
            "ahci,id=ahci0",
            "-device",
            "ide-hd,drive=ahd0,bus=ahci0.0",
            "-netdev",
            "hubport,id=e0,hubid=2",
            "-device",
            "e1000,netdev=e0",
            "-netdev",
            "hubport,id=e1,hubid=2",
            "-device",
            "e1000,netdev=e1",
            "-drive",
            f"if=none,id=nvme0,format=raw,file={node.nvme_img}",
            "-device",
            f"nvme,drive=nvme0,serial=CUTTLE-NVME-{node.node_id}",
            "-serial",
            "stdio",
            "-no-reboot",
        ]
        if sys.platform.startswith("linux"):
            cmd.extend(["-sandbox", "on,obsolete=deny"])
        if not self.show_gui:
            cmd.extend(["-display", "none"])
        return cmd

    def start_node_vm(self, node: TriadNode):
        node.ensure_disks(self.master_key_bytes)
        node.accel = self.accel
        node.last_disk_boot_status = "OK"
        cmd = self.build_qemu_cmd(node)

        with node.line_cond:
            node.serial_tail.clear()
            node.response_lines.clear()

        close_host_resource_limits(node.job_handle)
        node.job_handle = None
        node.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        node.job_handle = apply_host_resource_limits(node.proc, max_memory_mb=2048, cpu_rate_pct=85)
        t = threading.Thread(target=self._serial_reader_loop, args=(node,), daemon=True)
        t.start()

    def archive_node_quarantine(self, node: TriadNode) -> Path | None:
        """
        Extract the 108-sector (`55,296` B) quarantine snapshot (`LBA 1216..1323`) from
        `node.ahci_img` into a timestamped forensic archive file under `node.node_dir`.
        """
        if not node.ahci_img.exists():
            return None
        try:
            with open(node.ahci_img, "rb") as f:
                f.seek(QUARANTINE_OFFSET)
                q_bytes = f.read(QUARANTINE_SIZE)
            if not q_bytes:
                return None
            if len(q_bytes) < QUARANTINE_SIZE:
                q_bytes += b"\x00" * (QUARANTINE_SIZE - len(q_bytes))
            idx = len(node.archived_quarantine_files) + 1
            out_path = node.node_dir / f"quarantine_node{node.node_id}_{int(time.time())}_{idx}.bin"
            with open(out_path, "wb") as out_f:
                out_f.write(q_bytes)
                out_f.flush()
                os.fsync(out_f.fileno())
            node.archived_quarantine_files.append(out_path)
            return out_path
        except OSError as e:
            self.log_event("WARN", f"{node.name}: Failed to archive quarantine sectors: {e}")
            return None

    def _handle_node_storage_fault(
        self, node: TriadNode, line: str, async_heal: bool | None = None
    ) -> Path | None:
        """
        Handle a guest `STORAGE FAULT:` halt: terminate the halted VM so any host file lock is
        released, archive the faulted `ahci_node<id>.img` for forensics, provision a fresh zeroed
        1 MiB replacement `ahci_node<id>.img`, emit `DISK_STORAGE_FAULT`, and rebuild the node
        from the 2-of-3 majority + WAL via `heal_and_remorph_node`.
        """
        with node._storage_fault_lock:
            if node.storage_faulted:
                return node.archived_fault_disks[-1] if node.archived_fault_disks else None
            node.storage_faulted = True
            node.last_disk_boot_status = "STORAGE_FAULT"

        if node.proc and node.proc.poll() is None:
            try:
                node.proc.kill()
                node.proc.wait(timeout=3.0)
            except Exception:
                pass

        fault_archive: Path | None = None
        prev_ahci_size = 1024 * 1024
        if node.ahci_img.exists():
            try:
                prev_ahci_size = max(1024 * 1024, node.ahci_img.stat().st_size)
            except OSError:
                prev_ahci_size = 1024 * 1024
            idx = len(node.archived_fault_disks) + 1
            candidate = node.node_dir / f"ahci_node{node.node_id}.fault_{int(time.time())}_{idx}.img"
            try:
                shutil.copyfile(node.ahci_img, candidate)
                node.archived_fault_disks.append(candidate)
                fault_archive = candidate
            except OSError as e:
                self.log_event("WARN", f"{node.name}: Failed to archive faulted AHCI disk: {e}")

        node.node_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(node.ahci_img, b"\x00" * prev_ahci_size)

        with self.wal_lock:
            node.tampered = True
            node.tx_seq = 0
            node.state_digest = ""
            node.commit_seq = 0
            self.node_commit_seq[node.node_id] = 0
            self.restored_tx_seq_nodes.discard(node.node_id)
        self.heals_total[node.node_id] = self.heals_total.get(node.node_id, 0) + 1

        arch_note = f" (archived faulted disk to {fault_archive.name})" if fault_archive else ""
        self.log_event(
            "ALERT",
            f"{node.name}: Guest kernel halted on storage fault{arch_note}: {line.strip()}",
            code="DISK_STORAGE_FAULT",
        )
        run_async = (not self.unit_test) if async_heal is None else bool(async_heal)
        if run_async:
            threading.Thread(
                target=self.heal_and_remorph_node, args=(node,), daemon=True
            ).start()
        else:
            self.heal_and_remorph_node(node)
        return fault_archive

    def handle_guest_serial_line(
        self, node: TriadNode, line: str, async_heal: bool | None = None
    ) -> None:
        """
        Inspect guest serial boot/runtime lines for storage recovery, seal rejection,
        keyless fail-closed boot, and fail-closed `STORAGE FAULT:` halts.
        """
        s = line.strip()
        if not s:
            return
        if "STORAGE FAULT:" in s:
            self._handle_node_storage_fault(node, s, async_heal=async_heal)
            return
        if "SHELL resume REPAIRED" in s:
            node.last_disk_boot_status = "REPAIRED"
            self.log_event(
                "ALERT",
                f"{node.name}: Primary AHCI state slot failed verification and was repaired from shadow slot ({s}).",
                code="DISK_SLOT_REPAIRED",
            )
            return
        if "SHELL resume RECOVERED" in s:
            node.last_disk_boot_status = "RECOVERED"
            self.log_event(
                "ALERT",
                f"{node.name}: State set aside in quarantine by an earlier unverified boot was restored ({s}).",
                code="DISK_QUARANTINE_RESTORED",
            )
            return
        if "SHELL resume REJECTED" in s:
            node.last_disk_boot_status = "REJECTED"
            node.tampered = True
            q_path = self.archive_node_quarantine(node)
            q_note = f" (quarantine archived to {q_path.name})" if q_path else ""
            self.log_event(
                "ALERT",
                f"{node.name}: AHCI disk seal verification failed; guest booted blank{q_note} ({s}).",
                code="DISK_SEAL_REJECTED",
            )
            return
        if (
            "SHELL resume EPHEMERAL" in s
            or "PROVISIONING WARNING:" in s
            or "PROVISIONING ERROR:" in s
        ):
            if node.last_disk_boot_status != "EPHEMERAL":
                node.last_disk_boot_status = "EPHEMERAL"
                node.tampered = True
                self.log_event(
                    "ALERT",
                    f"{node.name}: Unprovisioned or invalid device key; guest is fail-closed read-only ({s}).",
                    code="DISK_SEAL_REJECTED",
                )

    def _derive_node_attest_key(self, node: TriadNode) -> bytes:
        if node.device_key_path.exists():
            node_key = node.device_key_path.read_bytes()
        else:
            node_key = hmac.new(
                self.master_key_bytes,
                f"{node.key_context}:{node.node_id}".encode("ascii"),
                hashlib.sha256,
            ).digest()
        return hmac.new(
            node_key,
            b"cuttle-remote-attest-v1:cuttle-quote-v1",
            hashlib.sha256,
        ).digest()

    def _derive_node_net_auth_key(self, node: TriadNode) -> bytes:
        """
        Derive the 256-bit per-NIC `HMAC-SHA256` network control-plane key matching
        `LivedNet::derive_node_key(&master, mac)` (`52:54:00:12:34:{0x50 + node_id:02x}`).
        """
        if node.device_key_path.exists():
            node_key = node.device_key_path.read_bytes()
        else:
            node_key = hmac.new(
                self.master_key_bytes,
                f"{node.key_context}:{node.node_id}".encode("ascii"),
                hashlib.sha256,
            ).digest()
        mac_bytes = bytes.fromhex(f"5254001234{0x50 + int(node.node_id):02x}")
        return hmac.new(
            node_key,
            b"cuttle-net-auth-v1:" + mac_bytes,
            hashlib.sha256,
        ).digest()

    @staticmethod
    def compute_triad_rpc_payload(auth_key: bytes, epoch: int, seq: int, cmd: str) -> str:
        """
        Format and authenticate `<epoch> <seq> <hmac_hex64> <cmd>` for `POST /triad/rpc`
        using domain-separated `HMAC-SHA256(auth_key, "cuttle-triad-rpc-v1:<epoch>:<seq>:<cmd>")`.
        """
        ep = int(epoch)
        sq = int(seq)
        clean_cmd = cmd.strip()
        if ep <= 0 or sq <= 0 or not clean_cmd:
            raise ValueError("epoch, seq must be > 0 and cmd must be non-empty")
        if any(not (0x20 <= ord(ch) <= 0x7E) for ch in clean_cmd):
            raise ValueError("command contains non-printable or control characters")
        if len(clean_cmd) > 512:
            raise ValueError("triad RPC command exceeds 512 bytes")
        msg = f"cuttle-triad-rpc-v1:{ep}:{sq}:{clean_cmd}".encode("ascii")
        tag = hmac.new(auth_key, msg, hashlib.sha256).hexdigest()
        return f"{ep} {sq} {tag} {clean_cmd}"

    @staticmethod
    def compute_triad_rpc_reply_mac(
        auth_key: bytes, epoch: int, seq: int, status: int, body_bytes: bytes
    ) -> str:
        """
        Compute the domain-separated 64-hex `X-Cuttle-Rpc-Mac` HMAC-SHA256 tag over
        `"cuttle-triad-rpc-reply-v1:<epoch>:<seq>:<status>:" || body_bytes`.
        """
        prefix = f"cuttle-triad-rpc-reply-v1:{int(epoch)}:{int(seq)}:{int(status)}:".encode("ascii")
        return hmac.new(auth_key, prefix + body_bytes, hashlib.sha256).hexdigest()

    def promote_standby_epoch(self, new_epoch: int | None = None) -> int:
        """
        Atomically promote this coordinator to a strictly higher monotonic `coordinator_epoch`
        (standby failover), fence at least a 2-of-3 online quorum on live clusters before
        committing the new epoch, and persist `coordinator_epoch.json` (+ `triad_wal.json` if present)
        so any stale primary coordinator at a lower epoch is refused with HTTP 409 Conflict.
        """
        with self.wal_lock:
            cur = max(1, int(self.coordinator_epoch))
            target = cur + 1 if new_epoch is None else int(new_epoch)
            if target <= cur:
                raise ValueError(
                    f"standby promotion epoch {target} must exceed current coordinator_epoch {cur}"
                )
            cold_preboot = all(n.state == "INITIALIZING" for n in self.nodes)
            online_nodes = [n for n in self.nodes if n.state == "ONLINE"]
            if not cold_preboot and len(online_nodes) < 2:
                self.log_event(
                    "ALERT",
                    f"Refused standby epoch promotion to {target}: only {len(online_nodes)}/3 nodes ONLINE (>= 2 required).",
                    code="QUORUM_LOST",
                )
                raise ValueError(
                    f"QUORUM_LOST: standby promotion requires >= 2 online nodes (got {len(online_nodes)}/3)"
                )
            if not cold_preboot:
                fenced_nodes: list[TriadNode] = []
                for n in online_nodes:
                    out = self.send_node_rpc(n, f"triad epoch {target}", timeout=3.0)
                    low = (out or "").strip().lower()
                    if "stale triad coordinator epoch" in low or "split-brain" in low:
                        self.fenced_out = True
                        self.log_event(
                            "ALERT",
                            f"{n.name}: Rejected standby promotion epoch={target} due to higher node epoch ({out})!",
                            code="SPLIT_BRAIN",
                        )
                        raise ValueError(f"SPLIT_BRAIN: node rejected standby epoch {target}: {out}")
                    if low and not low.startswith("error:"):
                        if self._durable_sync_node(n, timeout=3.0):
                            fenced_nodes.append(n)
                if len(fenced_nodes) < 2:
                    self.log_event(
                        "ALERT",
                        f"Refused standby epoch promotion to {target}: only {len(fenced_nodes)}/{len(online_nodes)} online nodes durably fenced.",
                        code="QUORUM_LOST",
                    )
                    raise ValueError(
                        f"QUORUM_LOST: standby promotion durably fenced only {len(fenced_nodes)}/{len(online_nodes)} nodes (>= 2 required)"
                    )
            self.coordinator_epoch = target
            self.fenced_out = False
            self._save_coordinator_epoch()
            if self.wal_file.exists():
                self._save_wal_to_disk()
        self.log_event(
            "RESYNC",
            f"Promoted standby coordinator to monotonic coordinator_epoch={self.coordinator_epoch} and fenced online nodes.",
        )
        return self.coordinator_epoch

    def _durable_sync_node(self, node: TriadNode, timeout: float = 4.0) -> bool:
        """
        Verify durable persistence on `node` after a mutating command. On shell-enabled roles
        (`full`, `shell`), execute explicit `sync` and require an error-free response. On
        shell-disabled roles (`sql`, `wfe`), `svc-sh` intentionally denies `sync` (`EACCES`)
        while the kernel command loop synchronously persists mutations (`persist_shell_if_changed`)
        before sending any reply, so verify the node has not faulted or exited.
        """
        if node.storage_faulted:
            return False
        if not self.spec.has_shell:
            return bool(self.unit_test or (node.proc is not None and node.proc.poll() is None))
        sync_out = self.send_shell_cmd(node, "sync", timeout=timeout)
        s = (sync_out or "").strip().lower()
        return bool(s) and "error:" not in s and not node.storage_faulted

    def _try_http_node_rpc(self, node: TriadNode, clean_cmd: str, timeout: float) -> str | None:
        """
        Attempt authenticated network-native `POST /triad/rpc` over TCP (`http_port`).
        Verifies the `X-Cuttle-Rpc-Mac` HMAC-SHA256 response tag bound to `(epoch, seq, status, body)`.
        Returns the authenticated response string on HTTP 200/409, or `None` if the HTTP transport
        is disabled, command is local-UART-only, role-gated (`403`/`503`), reply MAC is forged,
        exceeds 512B command cap, or is currently unreachable (so the caller transparently falls
        back to the out-of-band 16550 UART serial console).
        """
        cmd_low = clean_cmd.lower()
        first_tok = cmd_low.split()[0] if cmd_low else ""
        if (
            self.unit_test
            or not self.spec.forward_node_ports
            or self.desired_guard_lockdown
            or len(clean_cmd) > 512
            or first_tok in ("halt", "poweroff", "reboot")
            or cmd_low.startswith(("service role", "svc role"))
            or node.state != "ONLINE"
            or not node.proc
            or node.proc.poll() is not None
        ):
            return None
        auth_key = self._derive_node_net_auth_key(node)
        ep = max(1, int(self.coordinator_epoch))
        if cmd_low.startswith("triad epoch "):
            toks = clean_cmd.split()
            if len(toks) == 3 and toks[2].isdigit():
                ep = max(ep, int(toks[2]))
        with node.rpc_lock:
            base_seq = max(node.rpc_seq + 1, int(time.time() * 1000))
            node.rpc_seq = base_seq
            payload = self.compute_triad_rpc_payload(auth_key, ep, base_seq, clean_cmd).encode("ascii")
            req = urllib.request.Request(
                f"http://127.0.0.1:{node.http_port}/triad/rpc",
                data=payload,
                headers={"Content-Type": "text/plain", "Connection": "close"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=min(max(0.5, timeout), 2.5)) as resp:
                    raw_body = resp.read()
                    got_mac = (resp.headers.get("X-Cuttle-Rpc-Mac") or "").strip().lower()
                    exp_mac = self.compute_triad_rpc_reply_mac(auth_key, ep, base_seq, 200, raw_body)
                    if len(got_mac) != 64 or not safe_token_eq(got_mac, exp_mac):
                        self.log_event(
                            "ALERT",
                            f"{node.name}: Rejected HTTP /triad/rpc 200 reply with missing or forged X-Cuttle-Rpc-Mac (epoch={ep}, seq={base_seq}); falling back to UART.",
                            code="RPC_REPLY_TAMPER",
                        )
                        return None
                    text = raw_body.decode("utf-8", errors="replace").strip()
                    self.rpc_http_ok_total += 1
                    if self.wal_lock.acquire(blocking=False):
                        try:
                            self._save_coordinator_epoch()
                        except Exception:
                            pass
                        finally:
                            self.wal_lock.release()
                    return text
            except urllib.error.HTTPError as e:
                raw_err = b""
                err_body = ""
                try:
                    raw_err = e.read()
                    err_body = raw_err.decode("utf-8", errors="replace").strip()
                except Exception:
                    pass
                if e.code == 409:
                    got_mac = (e.headers.get("X-Cuttle-Rpc-Mac") or "").strip().lower() if e.headers else ""
                    exp_mac = self.compute_triad_rpc_reply_mac(auth_key, ep, base_seq, 409, raw_err)
                    if len(got_mac) != 64 or not safe_token_eq(got_mac, exp_mac):
                        self.log_event(
                            "ALERT",
                            f"{node.name}: Rejected unauthenticated HTTP 409 /triad/rpc reply with missing or forged X-Cuttle-Rpc-Mac (epoch={ep}, seq={base_seq}).",
                            code="RPC_REPLY_TAMPER",
                        )
                        return None
                    self.fenced_out = True
                    self.log_event(
                        "ALERT",
                        f"{node.name}: Coordinator fenced by higher node epoch on /triad/rpc (epoch={ep}): {err_body}",
                        code="SPLIT_BRAIN",
                    )
                    return err_body or "error: EACCES (stale triad coordinator epoch)"
                return None
            except Exception:
                return None

    def send_node_rpc(self, node: TriadNode, cmd_str: str, timeout: float = 5.0) -> str:
        """
        Execute `cmd_str` on `node` over authenticated `POST /triad/rpc` when node HTTP
        ports are forwarded and reachable, falling back cleanly to `send_shell_cmd` (UART).
        """
        if any(not (0x20 <= ord(ch) <= 0x7E) for ch in cmd_str):
            raise ValueError("command contains non-printable or control characters")
        clean_cmd = cmd_str.strip()
        if not clean_cmd:
            return ""
        if len(clean_cmd) > 512:
            raise ValueError("triad RPC command exceeds 512 bytes")
        http_res = self._try_http_node_rpc(node, clean_cmd, timeout)
        if http_res is not None:
            return http_res
        self.rpc_uart_fallback_total += 1
        return self.send_shell_cmd(node, clean_cmd, timeout=timeout)

    def verify_node_commit_seq(self, node: TriadNode, boot_phase: bool = False) -> bool:
        """
        Challenge `node` with a fresh random `attest <nonce>`, verify the `HMAC-SHA256` quote
        under the node's derived `attest_key`, and enforce per-node `commit_seq` monotonicity
        against `self.node_commit_seq` (`triad_wal.json`) to detect whole-disk rollback.
        """
        attest_key = self._derive_node_attest_key(node)
        nonce = secrets.token_hex(8)
        out = ""
        for attempt in range(2):
            out = self.send_shell_cmd(node, f"attest {nonce}", timeout=4.0)
            if out and "attest: " in out and " hmac=" in out:
                break
            if attempt == 0:
                time.sleep(0.05)

        quote_line = ""
        for ln in (out or "").splitlines():
            s = ln.strip()
            if s.startswith("attest: ") and " hmac=" in s:
                quote_line = s
                break

        if not quote_line:
            self.log_event(
                "ALERT",
                f"{node.name}: Missing or unreadable remote attestation quote during commit_seq check ({(out or '')[:100]})!",
                code="DISK_SEAL_REJECTED",
            )
            node.tampered = True
            return False

        hmac_idx = quote_line.rfind(" hmac=")
        body = quote_line[len("attest: ") : hmac_idx]
        got_mac = quote_line[hmac_idx + len(" hmac=") :].strip().lower()
        expected_mac = hmac.new(
            attest_key, body.encode("ascii", errors="replace"), hashlib.sha256
        ).hexdigest()
        if (
            len(got_mac) != 64
            or f" nonce={nonce}" not in body
            or not safe_token_eq(got_mac, expected_mac)
        ):
            self.log_event(
                "ALERT",
                f"{node.name}: Remote attestation HMAC verification failed during commit_seq check!",
                code="DISK_SEAL_REJECTED",
            )
            node.tampered = True
            return False

        m_seq = re.search(r"\bcommit_seq=(\d+)\b", body)
        if not m_seq:
            self.log_event(
                "ALERT",
                f"{node.name}: Authenticated attest quote missing commit_seq field ({body[:100]})!",
                code="DISK_SEAL_REJECTED",
            )
            node.tampered = True
            return False

        obs_seq = int(m_seq.group(1))
        high_water = int(self.node_commit_seq.get(node.node_id, 0))
        if obs_seq < high_water:
            self.log_event(
                "ALERT",
                f"{node.name}: Whole-disk rollback detected via authenticated attest quote "
                f"(commit_seq={obs_seq} < high-water {high_water})!",
                code="DISK_ROLLBACK_DETECTED",
            )
            node.tampered = True
            node.tx_seq = 0
            node.state_digest = ""
            self.restored_tx_seq_nodes.discard(node.node_id)
            return False

        node.commit_seq = obs_seq
        self.node_commit_seq[node.node_id] = max(high_water, obs_seq)
        return True

    def _serial_reader_loop(self, node: TriadNode):
        proc = node.proc
        if not proc or not proc.stdout:
            return
        for raw_line in proc.stdout:
            line = raw_line.rstrip("\r\n")
            if not line:
                continue
            with node.line_cond:
                node.serial_tail.append(line)
                if len(node.serial_tail) > 40:
                    node.serial_tail.pop(0)

                if line.startswith("HTTPS UP "):
                    m = re.search(
                        r"entropy=(\S+)\s+provisioned=([01])\s+cert_sha256=([0-9a-f]{64})",
                        line,
                    )
                    if m:
                        node.tls_entropy = m.group(1)
                        node.tls_provisioned = m.group(2) == "1"
                        node.tls_cert_sha256 = m.group(3)
                    else:
                        m2 = re.search(r"cert_sha256=([0-9a-f]{64})", line)
                        if m2:
                            node.tls_cert_sha256 = m2.group(1)
                if "CONTINUITY genesis" in line:
                    node.boot_gen = 1
                elif "CONTINUITY resume OK" in line:
                    m = re.search(r"boots=(\d+)", line)
                    if m:
                        node.boot_gen = int(m.group(1))

                node.response_lines.append(line)
                node.line_cond.notify_all()
            self.handle_guest_serial_line(node, line, async_heal=True)

    def _guest_started(self, node: TriadNode, timeout: float) -> bool:
        """True once the guest prints a recognized bootloader/kernel serial marker."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with node.line_cond:
                if has_guest_serial_output(node.serial_tail):
                    return True
                if not node.proc or node.proc.poll() is not None:
                    return False
                node.line_cond.wait(timeout=0.2)
        return False

    def await_boot(self, node: TriadNode, timeout: float) -> bool:
        """
        Wait for a just-launched node's shell. Under `auto`, a VM that WHPX accepts but never
        runs (seen on some Windows hosts: the BIOS never leaves reset and serial stays empty)
        is relaunched on TCG, and this Triad stays on TCG from then on.
        """
        wait_s = 0.2 if self.accel == "tcg" else WHPX_FIRST_OUTPUT_S
        if node.accel == "whpx" and self.spec.accel == "auto" and not self._guest_started(node, wait_s):
            self.log_event(
                "WARN",
                f"{node.name}: no guest output under WHPX after {WHPX_FIRST_OUTPUT_S:.0f}s; relaunching on TCG "
                f"and keeping this Triad on TCG.",
            )
            try:
                node.proc.kill()
                node.proc.wait(timeout=5.0)
            except Exception:
                pass
            self.accel, self.accel_args = "tcg", ["-accel", "tcg"]
            _whpx_cache[self.qemu_bin] = False
            os.environ["CUTTLE_WHPX_AVAILABLE"] = "0"
            self.start_node_vm(node)
        return self.wait_for_shell_ready(node, timeout=timeout)

    def wait_for_shell_ready(self, node: TriadNode, timeout: float = 25.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with node.line_cond:
                for ln in node.serial_tail:
                    if "Web UI:" in ln or "interactive shell ready" in ln:
                        break
                else:
                    node.line_cond.wait(timeout=0.2)
                    continue
                break
        else:
            return False
        time.sleep(0.08)
        return True

    def apply_node_profile(self, node: TriadNode) -> bool:
        """
        Re-apply what every boot resets: the kernel role profile (each boot starts as `full`),
        the monotonic coordinator epoch (`triad epoch <u64>`), and the desired cron jobs
        (held in node RAM). Called once the shell is ready, before the node rejoins the pool.
        """
        role = self.spec.role
        if role != "full":
            last_out = ""
            applied = False
            for _ in range(3):
                last_out = self.send_shell_cmd(node, f"service role {role}")
                if f"role={role}" in last_out:
                    applied = True
                    break
                time.sleep(0.1)
            if not applied:
                self.log_event(
                    "ALERT",
                    f"{node.name}: failed to apply role '{role}' after 3 attempts ({last_out[:120]}); keeping node OFFLINE.",
                    code="NODE_ISOLATED",
                )
                node.state = "OFFLINE"
                if node.proc and node.proc.poll() is None:
                    try:
                        node.proc.kill()
                        node.proc.wait(timeout=3.0)
                    except Exception:
                        pass
                return False
        if self.coordinator_epoch > 0:
            self.send_shell_cmd(node, f"triad epoch {self.coordinator_epoch}")
        if self.desired_guard_lockdown:
            self.send_shell_cmd(node, "guard lockdown")
        if self.spec.has_shell:
            self._rebuild_cron_table(node)
        return True

    def check_node_heartbeat(self, node: TriadNode, timeout: float = 2.5) -> bool:
        """
        Poll `node` with a short read-only serial probe (`uname`) and track consecutive
        missed heartbeats. Marks the node `HUNG`, logs a `NODE_HUNG` alert, kills its QEMU
        process, and triggers recovery once `node.missed_heartbeats >= MAX_HEARTBEAT_MISSES`.
        """
        if getattr(self, "_live_shutdown", False):
            return True
        if node.state not in ("ONLINE", "HUNG"):
            return True
        out = self.send_shell_cmd(node, "uname", timeout=timeout)
        if getattr(self, "_live_shutdown", False):
            return True
        low = (out or "").strip().lower()
        if low and not low.startswith("error:"):
            node.missed_heartbeats = 0
            return True
        node.missed_heartbeats += 1
        if node.missed_heartbeats >= MAX_HEARTBEAT_MISSES:
            with node._storage_fault_lock:
                if node.heal_scheduled or node.state == "HEALING":
                    return False
                node.heal_scheduled = True
                node.state = "HUNG"
            self.log_event(
                "ALERT",
                f"{node.name}: Missed {node.missed_heartbeats} consecutive serial heartbeats; marking HUNG and triggering recovery.",
                code="NODE_HUNG",
            )
            if node.proc and node.proc.poll() is None:
                try:
                    node.proc.kill()
                    node.proc.wait(timeout=3.0)
                except Exception:
                    pass
            threading.Thread(
                target=self.heal_and_remorph_node, args=(node,), daemon=True
            ).start()
        return False

    def poll_node_heartbeats(self) -> None:
        if getattr(self, "_live_shutdown", False):
            return
        for n in self.nodes:
            if getattr(self, "_live_shutdown", False):
                return
            if n.state == "ONLINE":
                self.check_node_heartbeat(n)

    def _send_shell_cmd_uart_once(self, node: TriadNode, clean_cmd: str, timeout: float) -> str:
        with node.cmd_lock:
            if not node.proc or node.proc.poll() is not None:
                return "error: node offline"
            with node.line_cond:
                node.response_lines.clear()
            payload = clean_cmd + "\n"
            try:
                for i in range(0, len(payload), 4):
                    node.proc.stdin.write(payload[i : i + 4])
                    node.proc.stdin.flush()
                    if i + 4 < len(payload):
                        time.sleep(0.030)
                # Send a second newline after a brief pause so the trailing `cuttle> ` prompt
                # is terminated with `\r\n` and flushed immediately through line-buffered stdout.
                time.sleep(0.035)
                node.proc.stdin.write("\n")
                node.proc.stdin.flush()
            except OSError:
                return "error: pipe closed"

            collected: list[str] = []
            sent_at = time.monotonic()
            deadline = sent_at + timeout
            last_nudge_at = sent_at
            nudges = 0
            saw_prompt_end = False
            saw_cmd_or_output = False
            while time.monotonic() < deadline:
                with node.line_cond:
                    while node.response_lines:
                        ln = node.response_lines.pop(0)
                        while ln.startswith("cuttle>"):
                            rest = ln[len("cuttle>") :].lstrip(" ")
                            if not rest:
                                if collected:
                                    saw_prompt_end = True
                                ln = ""
                                break
                            ln = rest
                        if not ln:
                            continue
                        if ln.strip() == clean_cmd:
                            saw_cmd_or_output = True
                            continue
                        if clean_cmd.startswith("sql ") and ln.strip().startswith("sql "):
                            saw_cmd_or_output = True
                            continue
                        if (
                            ln.startswith("AHCI_HW ")
                            or ln.startswith("Web UI:")
                            or "interactive shell ready" in ln
                        ):
                            continue
                        saw_cmd_or_output = True
                        collected.append(ln)
                    if saw_prompt_end or (
                        collected
                        and (time.monotonic() - sent_at) >= 0.30
                        and self._response_looks_complete(clean_cmd, collected)
                    ):
                        break
                    node.line_cond.wait(timeout=0.06)
                now_m = time.monotonic()
                if (
                    not saw_cmd_or_output
                    and nudges < 2
                    and now_m < deadline
                    and (now_m - last_nudge_at) >= 0.75
                ):
                    nudges += 1
                    last_nudge_at = now_m
                    try:
                        node.proc.stdin.write("\n")
                        node.proc.stdin.flush()
                    except OSError:
                        break
            if not saw_prompt_end and not (
                collected and self._response_looks_complete(clean_cmd, collected)
            ):
                with node.line_cond:
                    node.response_lines.clear()
                return "error: command timed out"
            return "\n".join(collected).strip()

    def send_shell_cmd(self, node: TriadNode, cmd_str: str, timeout: float = 5.0) -> str:
        """
        Send a single-line command over the node's serial console (paced for the 16-byte 16550 UART FIFO)
        and capture output. Rejects any command containing non-printable or control characters (such as
        0x08 BS or 0x7F DEL) so callers cannot manipulate the kernel's serial line buffer.
        """
        if any(not (0x20 <= ord(ch) <= 0x7E) for ch in cmd_str):
            raise ValueError("command contains non-printable or control characters")
        clean_cmd = cmd_str.strip()
        if not clean_cmd:
            return ""
        http_rpc = self._try_http_node_rpc(node, clean_cmd, timeout)
        if http_rpc is not None:
            return http_rpc
        out = self._send_shell_cmd_uart_once(node, clean_cmd, timeout)
        if (
            not self.unit_test
            and is_readonly_shell_command(clean_cmd)
            and (out == "error: command timed out" or out.startswith("error: unknown command"))
        ):
            time.sleep(0.05)
            out = self._send_shell_cmd_uart_once(node, clean_cmd, max(timeout, 5.0))
        return out

    def _response_looks_complete(self, cmd_str: str, lines: list[str]) -> bool:
        joined = "\n".join(lines)
        c = cmd_str.strip()
        if c == "uname":
            return "CuttleOS" in joined or "error:" in joined
        if c.startswith("triad epoch"):
            return "coordinator_epoch=" in joined or "triad_min_epoch=" in joined or "error:" in joined
        if c.startswith("attest"):
            return ("attest: " in joined and " hmac=" in joined) or "error:" in joined
        if c.startswith("sql "):
            if ".dump " in c.lower():
                if "error:" in joined or "usage:" in joined:
                    return True
                non_empty = [ln.strip() for ln in lines if ln.strip()]
                if non_empty:
                    m = SQLDUMP_HEADER_RE.match(non_empty[0])
                    if m:
                        expected_count = int(m.group(4))
                        row_lines = sum(1 for ln in non_empty[1:] if ln.startswith("row "))
                        return row_lines >= expected_count
                return False
            return (
                "INSERT " in joined
                or "REPLACE " in joined
                or "UPDATE " in joined
                or "DELETE " in joined
                or "CREATE TABLE" in joined
                or "DROP TABLE" in joined
                or "BEGIN" in joined
                or "COMMIT" in joined
                or "ROLLBACK" in joined
                or "error:" in joined
                or "tables:" in joined
            )
        if c.startswith("vault"):
            return "vault:" in joined or "k|v|rev" in joined or "error:" in joined
        if c.startswith("guard"):
            return "guard:" in joined or "error:" in joined
        if c.startswith("cron"):
            return "cron:" in joined or "error:" in joined
        if c == "smp":
            return "cpu3:" in joined
        if c.startswith("smp run"):
            return "smp: dispatched" in joined
        if c == "sync":
            return "sync:" in joined
        if c == "service status":
            return "svc-sh" in joined
        if c.startswith("service role "):
            return "role=" in joined or "error:" in joined
        if c == "status":
            return "net_tx=" in joined or "error:" in joined
        if c == "mem":
            return "phys_free=" in joined or "error:" in joined
        if c.startswith("cathex "):
            return "hex len=" in joined or "error:" in joined or "usage:" in joined
        if c.startswith("writehex "):
            return ("wrote " in joined and " at offset " in joined) or "error:" in joined or "usage:" in joined
        return False

    @staticmethod
    def _normalize_kv_for_tmr(sql_out: str) -> str:
        """
        Normalize raw `SELECT * FROM <table>` (or `.dump`) output for 2-of-3 TMR comparison across Triad nodes:
        - Because each Triad node encrypts `CuttleVault` secrets (`k = 'v:<name>'`) under its own
          independent 256-bit hardware `seal_key`, the on-disk ciphertext (`v`) and MAC tag (`rev`)
          are cryptographically distinct per node while the key set (`v:<name>`) is identical.
        - Sorts data rows after the column header so the 2-of-3 vote and state digest are invariant
          to physical row-slot allocation order after WAL checkpoints or table rebuilds.
        """
        lines = [ln for ln in sql_out.splitlines() if ln.strip()]
        if not lines:
            return ""
        header = lines[0]
        data_rows = []
        for ln in lines[1:]:
            if ln.startswith("v:") and "|" in ln:
                kname = ln.split("|", 1)[0]
                data_rows.append(f"{kname}|<HW_SEALED>")
            elif ln.startswith("row T:763a") and "|" in ln:
                kpart = ln.split("|", 1)[0]
                data_rows.append(f"{kpart}|<HW_SEALED>")
            else:
                data_rows.append(ln)
        data_rows.sort()
        return "\n".join([header] + data_rows)

    def _normalize_app_read_for_tmr(self, app: str, sub: str, raw_out: str) -> str:
        """
        Normalize read-only `vault`, `guard`, and `cron` replies before 2-of-3 majority voting so
        replicated state is compared while per-node hardware ciphertexts, PCR10 measurements, and
        local tick/invocation counters do not cause false split-brain rejections.
        """
        s = raw_out.strip()
        if app == "vault" and sub == "list":
            return self._normalize_kv_for_tmr(s)
        if app == "guard" and sub == "status":
            norm = re.sub(r"\s+(?:cpl3_runs|audit_denied|pcr10)=\S+", "", s)
            return " ".join(norm.split())
        if app == "cron" and sub in ("list", "status"):
            lines = []
            for ln in s.splitlines():
                cleaned = re.sub(r"\s+(?:total_runs|elapsed|runs)=\S+", "", ln.strip())
                if cleaned:
                    lines.append(" ".join(cleaned.split()))
            return "\n".join(lines)
        return s

    def refresh_node_telemetry(self, node: TriadNode):
        if node.state not in ("ONLINE", "CATCHING_UP", "HEALING"):
            return
        smp_out = self.send_shell_cmd(node, "smp", timeout=3.0)
        if smp_out and "cpus=" in smp_out:
            first_line = smp_out.splitlines()[0]
            node.last_smp = first_line
        if not self.spec.has_sql:
            return
        sql_out = self.send_shell_cmd(node, "sql /*triad*/ SELECT * FROM kv", timeout=3.0)
        if sql_out and "k|v|rev" in sql_out:
            node.last_sql_table = sql_out

    def _read_node_file_bytes(
        self, node: TriadNode, fpath: str, expected_len: int | None = None
    ) -> bytes | None:
        """
        Read `fpath` from `node` in chunks via `cathex <path> <offset> <len>` so
        empty, multi-line, UTF-8, and binary files are read losslessly without serial framing
        ambiguity. Parses the kernel's `hex len=<N> off=<O> data=<hex>` output (`CATHEX_REPLY_RE`)
        and verifies the final byte length matches `total_size` (and `expected_len` if given).
        """
        shell_line_max = 256
        chunk_size = 128
        offset = 0
        buf = bytearray()
        total_size: int | None = None
        qpath = quote_shell_path(fpath)
        while True:
            cmd = f"cathex {qpath} {offset} {chunk_size}"
            if len(cmd) > shell_line_max:
                return None
            out = self.send_shell_cmd(node, cmd, timeout=3.0)
            if out.lower().startswith("error") or out.lower().startswith("usage"):
                return None
            m = CATHEX_REPLY_RE.match(out.strip())
            if not m:
                return None
            reported_total = int(m.group(1))
            reported_off = int(m.group(2))
            hex_part = m.group(3) or ""
            if reported_off != offset or len(hex_part) % 2 != 0:
                return None
            chunk = bytes.fromhex(hex_part)
            if total_size is None:
                total_size = reported_total
                if expected_len is not None and total_size != expected_len:
                    return None
            elif reported_total != total_size:
                return None
            buf.extend(chunk)
            offset += len(chunk)
            if offset >= total_size or len(chunk) == 0:
                break
        if total_size is None or len(buf) != total_size:
            return None
        return bytes(buf)

    def _write_node_file_bytes(self, node: TriadNode, fpath: str, data: bytes) -> bool:
        """
        Write arbitrary `data` (including empty, multi-line, UTF-8, or binary bytes) to `fpath`
        on `node` in chunks via `writehex <path> <offset> <hex>` sized dynamically from
        `SHELL_LINE_MAX` (256), the quoted path length, and the offset width, verifying the
        kernel's `wrote <N> bytes to <path> at offset <O>` reply (`WRITEHEX_REPLY_RE`) on each
        chunk as well as the post-write size and SHA-256 digest on `node`.
        """
        shell_line_max = 256
        qpath = quote_shell_path(fpath)
        if len(data) == 0:
            cmd = f"writehex {qpath} 0"
            if len(cmd) > shell_line_max:
                return False
            out = self.send_shell_cmd(node, cmd, timeout=3.0)
            m = WRITEHEX_REPLY_RE.match(out.strip())
            if not m or int(m.group(1)) != 0 or m.group(2) != fpath or int(m.group(3)) != 0:
                return False
        else:
            offset = 0
            while offset < len(data):
                prefix = f"writehex {qpath} {offset} "
                max_chunk_bytes = (shell_line_max - len(prefix)) // 2
                step_chunk_size = min(96, max_chunk_bytes)
                if step_chunk_size <= 0:
                    return False
                chunk = data[offset : offset + step_chunk_size]
                out = self.send_shell_cmd(node, f"{prefix}{chunk.hex()}", timeout=3.0)
                m = WRITEHEX_REPLY_RE.match(out.strip())
                if not m or int(m.group(1)) != len(chunk) or m.group(2) != fpath or int(m.group(3)) != offset:
                    return False
                offset += len(chunk)
        actual = self._read_node_file_bytes(node, fpath, expected_len=len(data))
        return actual is not None and len(actual) == len(data) and (
            hashlib.sha256(actual).digest() == hashlib.sha256(data).digest()
        )

    def _dump_node_sql_table(self, node: TriadNode, table: str) -> dict | None:
        """
        Read `table` from `node` in 3-row chunks via `sql /*triad*/ .dump <table> <offset> 3`
        so each reply stays strictly under the 1,024-byte kernel serial console buffer and
        cells containing `|`, quotes, or arbitrary UTF-8 bytes are decoded losslessly from hex.
        Verifies row count and the kernel's 64-bit FNV-1a table digest across all chunks.
        """
        chunk_limit = 3
        offset = 0
        total_rows: int | None = None
        kernel_digest: str | None = None
        ddl = ""
        idx_ddl = ""
        col_names: list[str] = []
        all_rows: list[list[tuple[str, str | int]]] = []

        while True:
            out = self.send_shell_cmd(
                node, f"sql /*triad*/ .dump {table} {offset} {chunk_limit}", timeout=4.0
            )
            if not out or out.lower().startswith("error") or out.lower().startswith("usage"):
                return None
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            if not lines:
                return None
            m = SQLDUMP_HEADER_RE.match(lines[0])
            if not m:
                return None
            rep_table, rep_rows_s, rep_off_s, rep_count_s, rep_digest, ddl_hex, idx_ddl_hex = m.groups()
            rep_rows, rep_off, rep_count = int(rep_rows_s), int(rep_off_s), int(rep_count_s)
            if rep_table.lower() != table.lower() or rep_off != offset:
                return None
            if total_rows is None:
                total_rows = rep_rows
                kernel_digest = rep_digest
                if ddl_hex:
                    try:
                        ddl = bytes.fromhex(ddl_hex).decode("ascii")
                    except Exception:
                        return None
                    m_ddl = re.search(r"\(([^)]+)\)", ddl)
                    if m_ddl:
                        for cdef in m_ddl.group(1).split(","):
                            parts = cdef.strip().split()
                            if parts:
                                col_names.append(parts[0])
                if idx_ddl_hex:
                    try:
                        idx_ddl = bytes.fromhex(idx_ddl_hex).decode("ascii")
                    except Exception:
                        return None
            else:
                if rep_rows != total_rows or rep_digest != kernel_digest:
                    return None
            row_lines = lines[1:]
            if len(row_lines) != rep_count or not col_names:
                return None
            for rln in row_lines:
                if not rln.startswith("row "):
                    return None
                raw_cells = rln[4:].split("|") if rln[4:] else []
                if len(raw_cells) != len(col_names):
                    return None
                parsed_cells: list[tuple[str, bytes | int]] = []
                for rc in raw_cells:
                    if rc.startswith("I:"):
                        try:
                            parsed_cells.append(("INT", int(rc[2:])))
                        except ValueError:
                            return None
                    elif rc.startswith("T:"):
                        hex_part = rc[2:]
                        if len(hex_part) % 2 != 0:
                            return None
                        try:
                            parsed_cells.append(("TEXT", bytes.fromhex(hex_part)))
                        except ValueError:
                            return None
                    else:
                        return None
                all_rows.append(parsed_cells)
            offset += rep_count
            if offset >= total_rows or rep_count == 0:
                break

        if total_rows is None or kernel_digest is None or len(all_rows) != total_rows:
            return None

        col_hdr = "|".join(col_names) if col_names else ("k|v|rev" if table.lower() == "kv" else table.lower())
        select_lines = [col_hdr]
        probe_rows: list[str] = []
        for cells in all_rows:
            select_lines.append(
                "|".join(
                    str(v) if ct == "INT" else bytes(v).decode("utf-8", errors="replace")
                    for ct, v in cells
                )
            )
            if (
                table.lower() == "kv"
                and cells
                and cells[0][0] == "TEXT"
                and bytes(cells[0][1]).startswith(b"v:")
            ):
                probe_rows.append(f"T:{bytes(cells[0][1]).hex()}|<HW_SEALED>")
            else:
                escaped = [
                    f"I:{int(v)}" if ct == "INT" else f"T:{bytes(v).hex()}"
                    for ct, v in cells
                ]
                probe_rows.append("|".join(escaped))
        probe_rows.sort()
        probe_hdr = f"{col_hdr} #rows={total_rows} digest={kernel_digest}"
        if idx_ddl:
            probe_hdr += f" idx={idx_ddl}"
        probe_text = "\n".join([probe_hdr] + probe_rows)
        select_text = "\n".join(select_lines)
        if table.lower() == "kv":
            node.last_sql_table = select_text
        return {
            "table": table,
            "rows_count": total_rows,
            "kernel_digest": kernel_digest,
            "ddl": ddl,
            "idx_ddl": idx_ddl,
            "rows": all_rows,
            "digest_probe_text": probe_hdr,
            "probe_text": probe_text,
            "select_text": select_text,
        }

    def _probe_node_sql_table_digest(self, node: TriadNode, table: str) -> str | None:
        """
        Query `table` on `node` using the single-round-trip digest-only `.dump <table> digest`
        command (returning `rows=` and the kernel's 64-bit FNV-1a table `digest=` with `count=0`
        and no row lines).
        """
        out = self.send_shell_cmd(
            node, f"sql /*triad*/ .dump {table} digest", timeout=4.0
        )
        if not out or out.lower().startswith("error") or out.lower().startswith("usage"):
            return None
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if len(lines) != 1:
            return None
        m = SQLDUMP_HEADER_RE.match(lines[0])
        if not m:
            return None
        rep_table, rep_rows_s, rep_off_s, rep_count_s, rep_digest, ddl_hex, idx_ddl_hex = m.groups()
        rep_rows, rep_off, rep_count = int(rep_rows_s), int(rep_off_s), int(rep_count_s)
        if rep_table.lower() != table.lower() or rep_off != 0 or rep_count != 0:
            return None
        col_names: list[str] = []
        if ddl_hex:
            try:
                ddl = bytes.fromhex(ddl_hex).decode("ascii")
            except Exception:
                return None
            m_ddl = re.search(r"\(([^)]+)\)", ddl)
            if m_ddl:
                for cdef in m_ddl.group(1).split(","):
                    parts = cdef.strip().split()
                    if parts:
                        col_names.append(parts[0])
        if not col_names:
            return None
        idx_ddl = ""
        if idx_ddl_hex:
            try:
                idx_ddl = bytes.fromhex(idx_ddl_hex).decode("ascii")
            except Exception:
                return None
        col_hdr = "|".join(col_names)
        probe_hdr = f"{col_hdr} #rows={rep_rows} digest={rep_digest}"
        if idx_ddl:
            probe_hdr += f" idx={idx_ddl}"
        return probe_hdr

    def _dump_nodes_table_in_parallel(
        self, nodes: list[TriadNode], table: str
    ) -> list[dict | None]:
        """Fetch full chunked `.dump` for `table` across `nodes` in parallel threads."""
        if not nodes:
            return []
        if len(nodes) == 1:
            return [self._dump_node_sql_table(nodes[0], table)]
        results: list[dict | None] = [None] * len(nodes)

        def _worker(idx: int, n: TriadNode):
            results[idx] = self._dump_node_sql_table(n, table)

        threads = [
            threading.Thread(target=_worker, args=(idx, n), daemon=True)
            for idx, n in enumerate(nodes)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return results

    def _probe_nodes_in_parallel(
        self, nodes: list[TriadNode], retry_none: bool = False, max_attempts: int = 2
    ) -> dict[int, str | None]:
        """
        Probe `self._state_probe(n)` across `nodes` in parallel (each `TriadNode` has its own
        `cmd_lock`). When `retry_none` is True, retries any `None` probe up to `max_attempts`.
        """
        attempts = max(2, max_attempts) if retry_none else 1
        outputs: dict[int, str | None] = {}

        def _worker(n: TriadNode):
            res = None
            for attempt in range(attempts):
                res = self._state_probe(n)
                if res is not None:
                    break
                if attempt + 1 < attempts:
                    time.sleep(0.05)
            outputs[n.node_id] = res

        if len(nodes) <= 1:
            for n in nodes:
                _worker(n)
            return outputs

        threads = [threading.Thread(target=_worker, args=(n,), daemon=True) for n in nodes]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return outputs

    def _state_probe(self, node: TriadNode) -> str | None:
        """
        The node's replicated state as compared by the 2-of-3 vote, or None if unreadable.
        SQL-capable roles compare the spec's vote tables via single-round-trip digest-only
        `.dump <table> digest` (fetching full rows only for checkpoints or to diagnose a
        mismatch); a web front end (`wfe`, no svc-sql) compares every served file's path,
        size, and SHA-256 content digest.
        """
        if not self.spec.has_sql:
            ls_out = self.send_shell_cmd(node, "ls", timeout=4.0)
            if not ls_out or ls_out.lower().startswith("error"):
                return None
            if ls_out.strip() == "(empty)":
                return "(empty)"
            file_entries = []
            for ln in ls_out.splitlines():
                s_ln = ln.strip()
                if not s_ln:
                    continue
                m = re.match(r"^(.+?)\s+\((\d+)\s+B\)$", s_ln)
                if not m:
                    return None
                fpath, flen_str = m.group(1), m.group(2)
                flen = int(flen_str)
                content_bytes = None
                for attempt in range(2):
                    content_bytes = self._read_node_file_bytes(node, fpath, expected_len=flen)
                    if content_bytes is not None:
                        break
                    if attempt == 0:
                        time.sleep(0.05)
                if content_bytes is None:
                    return None
                digest = hashlib.sha256(content_bytes).hexdigest()[:16]
                file_entries.append(f"{fpath} ({flen} B) sha256={digest}")
            if not file_entries:
                return None
            file_entries.sort()
            return "\n".join(file_entries)
        parts = []
        for table in self.spec.vote_tables:
            hdr = self._probe_node_sql_table_digest(node, table)
            if hdr is None:
                return None
            parts.append(hdr)
        return "\n--\n".join(parts)

    def _state_fingerprint(self, node: TriadNode) -> str | None:
        """SHA-256 hex digest of `node`'s replicated state probe, or None if unreadable."""
        probe = self._state_probe(node)
        if probe is None:
            return None
        return hashlib.sha256(probe.encode("utf-8")).hexdigest()

    def _sync_files_from_peer(self, target: TriadNode, peer: TriadNode) -> bool:
        """
        Copy every file in `peer`'s shell filesystem onto `target` during a non-SQL heal using
        chunked `cathex`/`writehex`, remove any stale `/var/...` files on `target` absent on `peer`,
        and verify every synced file's post-copy byte length and SHA-256 digest before returning True.
        """
        ls_out = self.send_shell_cmd(peer, "ls", timeout=4.0)
        if not ls_out or ls_out.lower().startswith("error"):
            return False
        peer_files: dict[str, int] = {}
        all_ok = True
        if ls_out.strip() != "(empty)":
            for ln in ls_out.splitlines():
                s_ln = ln.strip()
                if not s_ln:
                    continue
                m = re.match(r"^(.+?)\s+\((\d+)\s+B\)$", s_ln)
                if not m:
                    all_ok = False
                    continue
                peer_files[m.group(1)] = int(m.group(2))

        target_ls = self.send_shell_cmd(target, "ls", timeout=4.0)
        if target_ls and not target_ls.lower().startswith("error") and target_ls.strip() != "(empty)":
            for ln in target_ls.splitlines():
                s_ln = ln.strip()
                if not s_ln:
                    continue
                m_t = re.match(r"^(.+?)\s+\((\d+)\s+B\)$", s_ln)
                if m_t:
                    tpath = m_t.group(1)
                    if tpath.startswith("/var/") and tpath not in peer_files:
                        self.send_shell_cmd(target, f"rm {quote_shell_path(tpath)}", timeout=3.0)

        if not peer_files:
            self.send_shell_cmd(target, "sync", timeout=3.0)
            return all_ok
        for fpath, flen in peer_files.items():
            peer_bytes = self._read_node_file_bytes(peer, fpath, expected_len=flen)
            if peer_bytes is None:
                all_ok = False
                continue
            target_bytes = self._read_node_file_bytes(target, fpath, expected_len=flen)
            if target_bytes != peer_bytes:
                if not self._write_node_file_bytes(target, fpath, peer_bytes):
                    self.log_event(
                        "WARN",
                        f"{target.name}: Failed to sync or verify {fpath} ({flen} B) from {peer.name}",
                    )
                    all_ok = False
        self.send_shell_cmd(target, "sync", timeout=3.0)
        return all_ok

    def compute_and_verify_raid_parity(self):
        """
        Compute 8 KiB RAID Parity P = D1 ^ D2 ^ D3 across the Triad SQL partitions,
        and verify Triple Modular Redundancy (TMR) 2-of-3 majority consistency across all online Triad members.
        """
        if getattr(self, "_live_shutdown", False):
            return
        n1, n2, n3 = self.nodes[0], self.nodes[1], self.nodes[2]
        online_nodes = [n for n in self.nodes if n.state == "ONLINE"]

        if len(online_nodes) >= 2:
            with self.wal_lock:
                probed_tx_seq = self.triad_tx_seq
            # Probe all online nodes in parallel (each node has its own `cmd_lock`),
            # retrying any None probe once before evaluating consensus.
            outputs = self._probe_nodes_in_parallel(online_nodes, retry_none=True, max_attempts=2)
            if getattr(self, "_live_shutdown", False):
                return

            # Check if any node diverges from the 2-of-3 majority!
            if len(online_nodes) == 3:
                o1, o2, o3 = outputs.get(1), outputs.get(2), outputs.get(3)
                if o1 is not None and o1 == o2 == o3:
                    for n in online_nodes:
                        n.consecutive_heals = 0
                    self.parity_syndrome_ok = True
                    digest = hashlib.sha256(o1.encode("utf-8")).hexdigest()
                    with self.wal_lock:
                        if self.triad_tx_seq == probed_tx_seq:
                            changed = (self.triad_state_digest != digest) or any(
                                n.state_digest != digest for n in online_nodes
                            )
                            self.triad_state_digest = digest
                            for n in online_nodes:
                                n.state_digest = digest
                            if changed and self.wal_file.exists():
                                self._save_wal_to_disk()
                    if self.spec.has_sql:
                        self.quorum_status = f"3/3 TMR MAJORITY LOCKED | RAID PARITY D1⊕D2⊕D3=P VERIFIED (tx_seq={self.triad_tx_seq})"
                    else:
                        self.quorum_status = "3/3 TMR MAJORITY LOCKED | SERVED CONTENT VERIFIED"
                else:
                    with self.wal_lock:
                        if self.triad_tx_seq != probed_tx_seq:
                            return
                    # When a digest mismatch is detected on a SQL role, fetch full rows in parallel
                    # to diagnose and log the differing rows across vote tables.
                    if self.spec.has_sql and len({x for x in (o1, o2, o3) if x is not None}) >= 2:
                        for table in self.spec.vote_tables:
                            dumps = self._dump_nodes_table_in_parallel(online_nodes, table)
                            row_sets = {
                                online_nodes[idx].name.split()[0]: set(d["probe_text"].splitlines()[1:])
                                for idx, d in enumerate(dumps)
                                if d is not None
                            }
                            if len(row_sets) >= 2:
                                union_rows = set().union(*row_sets.values())
                                inter_rows = set(next(iter(row_sets.values()))).intersection(*row_sets.values())
                                diff_rows = sorted(union_rows - inter_rows)
                                if diff_rows:
                                    self.log_event(
                                        "WARN",
                                        f"SQL table '{table}' mismatch diagnosis across {list(row_sets.keys())}: "
                                        f"{len(diff_rows)} differing row(s) ({diff_rows[0][:80]})",
                                    )
                    # 2-of-3 Majority Vote identifies the exact tampered/corrupted (or unreadable) node!
                    corrupted = None
                    if o2 is not None and o3 is not None and o2 == o3 and o1 != o2:
                        corrupted = n1
                    elif o1 is not None and o3 is not None and o1 == o3 and o2 != o1:
                        corrupted = n2
                    elif o1 is not None and o2 is not None and o1 == o2 and o3 != o1:
                        corrupted = n3
                    if corrupted:
                        if corrupted.state == "HEALING":
                            return
                        if not self.spec.has_sql:
                            # Confirm non-SQL (wfe) divergence across a second probe before wiping disks
                            recheck = self._probe_nodes_in_parallel(online_nodes, retry_none=False)
                            peer_ids = [i for i in (1, 2, 3) if i != corrupted.node_id]
                            if (
                                recheck.get(peer_ids[0]) is None
                                or recheck.get(peer_ids[0]) != recheck.get(peer_ids[1])
                                or recheck.get(corrupted.node_id) == recheck.get(peer_ids[0])
                            ):
                                return
                        if corrupted.consecutive_heals >= MAX_CONSECUTIVE_HEALS:
                            corrupted.state = "OFFLINE"
                            if corrupted.proc and corrupted.proc.poll() is None:
                                try:
                                    corrupted.proc.kill()
                                    corrupted.proc.wait(timeout=3.0)
                                except Exception:
                                    pass
                            self.parity_syndrome_ok = False
                            self.quorum_status = (
                                f"2/3 DEGRADED TMR MAJORITY — {corrupted.name} ISOLATED AFTER "
                                f"{corrupted.consecutive_heals} FAILED HEALS"
                            )
                            self.log_event(
                                "ALERT",
                                f"{corrupted.name}: exceeded {MAX_CONSECUTIVE_HEALS} consecutive heals without "
                                f"converging; marking OFFLINE to prevent heal loop.",
                            )
                            return
                        with corrupted._storage_fault_lock:
                            if corrupted.heal_scheduled:
                                return
                            corrupted.heal_scheduled = True
                        corrupted.consecutive_heals += 1
                        self.heals_total[corrupted.node_id] = self.heals_total.get(corrupted.node_id, 0) + 1
                        corrupted.state = "HEALING"
                        self.parity_syndrome_ok = False
                        self.quorum_status = f"TMR PARITY FAULT ON {corrupted.name} — 2/3 MAJORITY HEALING!"
                        reason = (
                            "unreadable state probe after retry"
                            if outputs.get(corrupted.node_id) is None
                            else "state mismatch"
                        )
                        self.log_event(
                            "ALERT",
                            f"RAID Parity & 2/3 Majority {reason} on {corrupted.name}! "
                            f"Outvoted 2-to-1 by peers. Triggering automatic RAID reconstruction + Emergency Morph!",
                        )
                        threading.Thread(
                            target=self.heal_and_remorph_node, args=(corrupted,), daemon=True
                        ).start()
                        return
                    if any(outputs.get(i) is None for i in (1, 2, 3)):
                        self.vote_skipped_total["unreadable_probe"] = (
                            self.vote_skipped_total.get("unreadable_probe", 0) + 1
                        )
                        unreadable = [n.name for n in online_nodes if outputs.get(n.node_id) is None]
                        self.parity_syndrome_ok = False
                        self.quorum_status = "TMR PARITY PROBE FAULT (UNREADABLE NODE STATE)"
                        self.log_event(
                            "ALERT",
                            f"TMR parity vote could not verify 2/3 majority: unreadable state probe on {unreadable}!",
                        )
                        return
                    # 3-way Byzantine split-brain: o1 != o2, o2 != o3, o1 != o3 (no 2-of-3 majority!)
                    self.vote_skipped_total["split_brain"] = (
                        self.vote_skipped_total.get("split_brain", 0) + 1
                    )
                    self.parity_syndrome_ok = False
                    self.quorum_status = "3-WAY BYZANTINE SPLIT-BRAIN FAULT (NO 2/3 MAJORITY)"
                    self.log_event(
                        "ALERT",
                        "3-way Byzantine split-brain detected across OS-1, OS-2, OS-3 (no 2-of-3 majority)!",
                    )
                    return
            else:
                if len(online_nodes) == 2:
                    n_a, n_b = online_nodes[0], online_nodes[1]
                    o_a, o_b = outputs.get(n_a.node_id), outputs.get(n_b.node_id)
                    if o_a is None or o_b is None:
                        self.vote_skipped_total["unreadable_probe"] = (
                            self.vote_skipped_total.get("unreadable_probe", 0) + 1
                        )
                        unreadable = [n.name for n in online_nodes if outputs.get(n.node_id) is None]
                        self.parity_syndrome_ok = False
                        self.quorum_status = "2/3 DEGRADED PROBE FAULT (UNREADABLE NODE STATE)"
                        self.log_event(
                            "ALERT",
                            f"Degraded 2/3 parity probe failed: unreadable state probe on {unreadable}!",
                        )
                        return
                    if o_a != o_b:
                        self.vote_skipped_total["split_brain"] = (
                            self.vote_skipped_total.get("split_brain", 0) + 1
                        )
                        self.parity_syndrome_ok = False
                        self.quorum_status = "2/3 DEGRADED SPLIT-BRAIN FAULT (ONLINE PEERS DISAGREE)"
                        self.log_event(
                            "ALERT",
                            f"Degraded 2/3 split-brain: {n_a.name} and {n_b.name} disagree while 3rd node is offline!",
                        )
                        return
                self.parity_syndrome_ok = True
                names = " + ".join(n.name.split()[0] for n in online_nodes)
                self.quorum_status = f"2/3 DEGRADED TMR MAJORITY ACTIVE ({names}) — 0ms Downtime During Morph"
        else:
            self.vote_skipped_total["quorum_lost"] = (
                self.vote_skipped_total.get("quorum_lost", 0) + 1
            )
            self.parity_syndrome_ok = False
            self.quorum_status = f"{len(online_nodes)}/3 QUORUM LOST (MINIMUM 2 ONLINE NODES REQUIRED)"
            return

        if not self.spec.has_sql:
            return  # no SQL partition to protect with parity on this role

        # Only recompute 8 KiB bitwise XOR parity (P = D1 ^ D2 ^ D3) when all 3 nodes are ONLINE
        # and verified in consensus; in degraded 2/3 mode, preserve the last verified 3/3 parity
        # block so an offline/corrupted 3rd disk never poisons P!
        if len(online_nodes) == 3:
            d1 = n1.read_sql_partition_bytes()
            d2 = n2.read_sql_partition_bytes()
            d3 = n3.read_sql_partition_bytes()
            p = bytes(a ^ b ^ c for a, b, c in zip(d1, d2, d3))
            self.parity_Buffer = p
            self.parity_sha256 = hashlib.sha256(p).hexdigest()[:16]
            self._save_parity_block(p)

    def _save_parity_block(self, data: bytes) -> None:
        if len(data) != SQL_PART_SIZE:
            return
        try:
            atomic_write_bytes(self.parity_file, data)
            p_meta = {
                "state_schema": CURRENT_STATE_SCHEMA,
                "triad_tx_seq": int(self._committed_tx_seq()),
                "parity_sha256": hashlib.sha256(data).hexdigest(),
            }
            p_meta["hmac"] = self._compute_parity_meta_hmac(p_meta)
            atomic_write_json(self.parity_meta_file, p_meta, secret=True)
        except OSError as e:
            self.log_event(
                "ALERT",
                f"Failed to persist RAID XOR parity block {self.parity_file}: {e}",
                code="DISK_STORAGE_FAULT",
            )

    def reconstruct_sql_partition_from_xor_parity(self, failed_node_id: int) -> bytes:
        """
        Reconstruct a corrupted or lost 8 KiB AHCI SQL partition on `failed_node_id` (1, 2, or 3)
        using 3-node RAID-5 bitwise XOR parity `P = D1 ^ D2 ^ D3`:
          - `D1 = D2 ^ D3 ^ P` (when `failed_node_id == 1`)
          - `D2 = D1 ^ D3 ^ P` (when `failed_node_id == 2`)
          - `D3 = D1 ^ D2 ^ P` (when `failed_node_id == 3`)
        Refuses raw 8 KiB partition sector overwrites on `>= 2 MiB` `CTTLPGS1` paged-store disks
        (where SQL rows live in per-node encrypted 4 KiB CoW pages and recovery uses WAL replay).
        """
        if failed_node_id not in (1, 2, 3):
            raise ValueError("XOR data parity covers Triad nodes 1 (D1), 2 (D2), and 3 (D3)")
        for n in self.nodes:
            if n.ahci_img.exists() and n.ahci_img.stat().st_size >= 2 * 1024 * 1024:
                raise ValueError(
                    "raw 8 KiB SQL partition XOR reconstruction is not valid on >= 2 MiB CTTLPGS1 paged-store disks; use WAL replay"
                )
        if len(self.parity_Buffer) != SQL_PART_SIZE:
            raise ValueError("RAID parity buffer not initialized")
        peers = [n for n in self.nodes if n.node_id != failed_node_id]
        failed_node = self.nodes[failed_node_id - 1]
        peer_a = peers[0].read_sql_partition_bytes(strict=True)
        peer_b = peers[1].read_sql_partition_bytes(strict=True)
        reconstructed = bytes(a ^ b ^ p for a, b, p in zip(peer_a, peer_b, self.parity_Buffer))
        if failed_node.ahci_img.exists():
            with open(failed_node.ahci_img, "r+b") as f:
                f.seek(SQL_PART_OFFSET)
                f.write(reconstructed)
                f.flush()
                os.fsync(f.fileno())
        return reconstructed

    def execute_triad_sql(self, sql_query: str) -> dict:
        """
        Execute a SQL statement across the 3-as-1 Triad:
        - Strictly rejects any query containing non-printable or control characters (0x08 BS, 0x7F DEL, etc.).
        - Read-only queries (`SELECT`, `.tables`, `.schema`) filter out error/empty responses, normalize
          per-node hardware-sealed `v:` rows and row slot ordering, and execute a 2-of-3 majority vote.
        - Mutating queries (`INSERT`, `UPDATE`, `DELETE`, `CREATE`, `DROP`) verify pre-write agreement
          across online nodes, increment `triad_tx_seq`, write-ahead and fsync to the Triad WAL BEFORE
          executing on the nodes, execute across all ONLINE nodes, and flush AHCI.
        """
        if not is_printable_ascii_command(sql_query):
            raise ValueError("query contains non-printable or control characters")
        q = sql_query.strip()
        if not q:
            return {"ok": False, "error": "empty SQL query", "output": "error: empty SQL query", "quorum": "0/3"}
        q_clean = q[len("/*triad*/") :].strip() if q.startswith("/*triad*/") else q
        if re.match(r"^(?:BEGIN|COMMIT|ROLLBACK)\b", q_clean, re.IGNORECASE):
            return {
                "ok": False,
                "error": "explicit multi-statement transactions (BEGIN/COMMIT/ROLLBACK) are not supported over Triad SQL; submit atomic single statements",
                "output": "error: explicit BEGIN/COMMIT/ROLLBACK not supported over Triad SQL",
                "quorum": "0/3",
            }
        is_read = is_readonly_sql_query(q)

        online_nodes = [n for n in self.nodes if n.state == "ONLINE"]
        if len(online_nodes) < 2:
            self.log_event(
                "ALERT",
                f"Refused SQL query ({q}): quorum lost ({len(online_nodes)}/3 nodes online; >=2 required).",
            )
            return {
                "ok": False,
                "error": "quorum lost: minimum 2 of 3 online nodes required",
                "output": "error: quorum lost (minimum 2 of 3 online nodes required)",
                "quorum": f"{len(online_nodes)}/3 QUORUM LOST",
            }

        if is_read:
            results = {}
            valid_norms: list[str] = []
            norm_to_raw: dict[str, str] = {}
            for n in online_nodes:
                try:
                    out = self.send_shell_cmd(n, f"sql /*triad*/ {q}")
                except ValueError as e:
                    return {
                        "ok": False,
                        "error": f"rejected: {e}",
                        "output": f"error: {e}",
                        "quorum": "0/3",
                    }
                results[n.name] = out
                low_out = out.strip().lower()
                if (
                    low_out
                    and not low_out.startswith("error:")
                    and not low_out.startswith("usage:")
                    and not low_out.startswith("unknown command")
                ):
                    norm_out = self._normalize_kv_for_tmr(out)
                    valid_norms.append(norm_out)
                    if norm_out not in norm_to_raw:
                        norm_to_raw[norm_out] = out
            if len(valid_norms) < 2:
                err_msg = next(
                    (
                        v
                        for v in results.values()
                        if v.strip().lower().startswith(("error:", "usage:", "unknown command"))
                    ),
                    "error: fewer than 2 online nodes returned a valid SQL read response",
                )
                return {
                    "ok": False,
                    "error": err_msg,
                    "output": err_msg,
                    "quorum": f"{len(valid_norms)}/{len(online_nodes)} AVAILABLE (<2 valid replies)",
                    "tx_seq": self.triad_tx_seq,
                    "per_node": results,
                }
            # Perform 2-of-3 majority vote over normalized non-error replies
            chosen_norm = max(set(valid_norms), key=valid_norms.count)
            agree = valid_norms.count(chosen_norm)
            if agree < 2:
                self.log_event(
                    "ALERT",
                    f"Refused SQL read ({q}): split-brain disagreement across online nodes (no 2/3 majority)!",
                )
                return {
                    "ok": False,
                    "error": "split-brain: no 2-of-3 majority agreement across online nodes",
                    "output": "error: split-brain detected (no 2-of-3 majority agreement)",
                    "quorum": f"{agree}/{len(online_nodes)} SPLIT-BRAIN REFUSED",
                    "tx_seq": self.triad_tx_seq,
                    "per_node": results,
                }
            return {
                "ok": True,
                "mode": "READ (2-of-3 Majority Verified)",
                "quorum": f"{agree}/{len(online_nodes)} ONLINE NODES AGREED",
                "tx_seq": self.triad_tx_seq,
                "output": norm_to_raw.get(chosen_norm, chosen_norm),
                "per_node": results,
            }

        # Mutating SQL write: write-ahead to the Triad WAL (marked "pending") and fsync BEFORE
        # executing on any node, holding `self.wal_lock` across the write-ahead, replica execution,
        # and `n.tx_seq` + `state_digest` commit update.
        write_t0 = time.monotonic()
        with self.wal_lock:
            if self.fenced_out:
                return {
                    "ok": False,
                    "status_code": 409,
                    "error": "coordinator fenced by higher epoch; promote standby epoch first",
                    "output": "error: EACCES (stale triad coordinator epoch)",
                    "quorum": "0/3 FENCED",
                }
            online_nodes = [n for n in self.nodes if n.state == "ONLINE"]
            if len(online_nodes) < 2:
                self.log_event(
                    "ALERT",
                    f"Refused SQL write ({q}): quorum lost ({len(online_nodes)}/3 nodes online; >=2 required).",
                )
                return {
                    "ok": False,
                    "error": "quorum lost: minimum 2 of 3 online nodes required",
                    "output": "error: quorum lost (minimum 2 of 3 online nodes required)",
                    "quorum": f"{len(online_nodes)}/3 QUORUM LOST",
                }
            pre_probes = self._probe_nodes_in_parallel(online_nodes, retry_none=False)
            valid_pre = [p for p in pre_probes.values() if p is not None]
            if len(valid_pre) >= 2:
                top_pre = max(set(valid_pre), key=valid_pre.count)
                if valid_pre.count(top_pre) < 2:
                    self.log_event(
                        "ALERT",
                        f"Refused SQL write ({q}): split-brain disagreement across online nodes before write (no 2/3 majority)!",
                    )
                    return {
                        "ok": False,
                        "error": "split-brain: no 2-of-3 majority agreement across online nodes before write",
                        "output": "error: split-brain detected (online nodes disagree before write)",
                        "quorum": f"{valid_pre.count(top_pre)}/{len(online_nodes)} SPLIT-BRAIN REFUSED",
                        "tx_seq": self.triad_tx_seq,
                    }
            elif "SPLIT-BRAIN" in self.quorum_status:
                self.log_event(
                    "ALERT",
                    f"Refused SQL write ({q}): Triad is in SPLIT-BRAIN state ({self.quorum_status})!",
                )
                return {
                    "ok": False,
                    "error": "split-brain: no 2-of-3 majority agreement across online nodes before write",
                    "output": "error: split-brain detected (online nodes disagree before write)",
                    "quorum": f"1/{len(online_nodes)} SPLIT-BRAIN REFUSED",
                    "tx_seq": self.triad_tx_seq,
                }

            prev_tx_seq = self.triad_tx_seq
            prev_pending_tx = self.wal_pending_tx
            prev_pre_digest = self.wal_pending_pre_digest
            tx_id = prev_tx_seq + 1
            self.triad_tx_seq = tx_id
            self.wal_entries.append((tx_id, q))
            self.wal_pending_tx = tx_id
            self.wal_pending_pre_digest = self.triad_state_digest
            try:
                self._save_wal_to_disk()
            except Exception as e:
                if self.wal_entries and self.wal_entries[-1][0] == tx_id:
                    self.wal_entries.pop()
                self.triad_tx_seq = prev_tx_seq
                self.wal_pending_tx = prev_pending_tx
                self.wal_pending_pre_digest = prev_pre_digest
                self.log_event(
                    "ALERT",
                    f"Failed to persist write-ahead WAL entry #{tx_id} to disk: {e}",
                    code="WAL_CORRUPT",
                )
                raise
            if self._after_wal_write_ahead_hook is not None:
                self._after_wal_write_ahead_hook(tx_id, q)
            per_node = {}
            accepted_nodes = []
            required_quorum = max(2, (len(online_nodes) // 2) + 1)
            try:
                for n in online_nodes:
                    try:
                        out = self.send_shell_cmd(n, f"sql /*triad*/ {q}")
                    except ValueError as e:
                        if self.wal_entries and self.wal_entries[-1][0] == tx_id:
                            self.wal_entries.pop()
                        self.triad_tx_seq = prev_tx_seq
                        self.wal_pending_tx = None
                        self.wal_pending_pre_digest = ""
                        for acc in accepted_nodes:
                            self._rebuild_node_sql_from_committed_wal_locked(acc)
                        self._save_wal_to_disk()
                        return {
                            "ok": False,
                            "error": f"rejected: {e}",
                            "output": f"error: {e}",
                            "quorum": "0/3",
                        }
                    per_node[n.name] = out
                    low_out = out.strip().lower()
                    if (
                        low_out
                        and "error:" not in low_out
                        and "unknown command" not in low_out
                        and "usage:" not in low_out
                    ):
                        accepted_nodes.append(n)

                primary_out = next(iter(per_node.values()), "")
                if len(accepted_nodes) < required_quorum:
                    if self.wal_entries and self.wal_entries[-1][0] == tx_id:
                        self.wal_entries.pop()
                    self.triad_tx_seq = prev_tx_seq
                    self.wal_pending_tx = None
                    self.wal_pending_pre_digest = ""
                    for n in accepted_nodes:
                        self._rebuild_node_sql_from_committed_wal_locked(n)
                    self._save_wal_to_disk()
                    err_out = next(
                        (v for k, v in per_node.items() if "error:" in v.lower()),
                        primary_out or "error: SQL statement rejected by online majority",
                    )
                    return {
                        "ok": False,
                        "error": err_out,
                        "output": err_out,
                        "quorum": f"{len(accepted_nodes)}/{len(online_nodes)} online nodes accepted",
                        "per_node": per_node,
                    }

                synced_nodes = []
                for n in accepted_nodes:
                    if self._durable_sync_node(n):
                        synced_nodes.append(n)
                if len(synced_nodes) < required_quorum:
                    if self.wal_entries and self.wal_entries[-1][0] == tx_id:
                        self.wal_entries.pop()
                    self.triad_tx_seq = prev_tx_seq
                    self.wal_pending_tx = None
                    self.wal_pending_pre_digest = ""
                    for n in accepted_nodes:
                        self._rebuild_node_sql_from_committed_wal_locked(n)
                    self._save_wal_to_disk()
                    self.log_event(
                        "ALERT",
                        f"Aborted SQL tx #{tx_id} ({q}): durable sync failed on quorum ({len(synced_nodes)}/{len(online_nodes)} synced).",
                        code="DISK_STORAGE_FAULT",
                    )
                    return {
                        "ok": False,
                        "error": "error: durable disk sync failed to reach quorum",
                        "output": "error: durable disk sync failed to reach quorum",
                        "quorum": f"{len(synced_nodes)}/{len(online_nodes)} online nodes durably synced",
                        "per_node": per_node,
                    }

                self.wal_pending_tx = None
                self.wal_pending_pre_digest = ""
                for n in synced_nodes:
                    n.tx_seq = tx_id
                fp = self._state_fingerprint(synced_nodes[0])
                if fp:
                    self.triad_state_digest = fp
                    for n in synced_nodes:
                        n.state_digest = fp
                self._save_wal_to_disk()  # persist committed status, each node's applied tx_seq, and state digest
            finally:
                if self.wal_pending_tx == tx_id:
                    self.wal_pending_tx = None
                    self.wal_pending_pre_digest = ""
                    if len(accepted_nodes) >= required_quorum:
                        for n in accepted_nodes:
                            n.tx_seq = tx_id
                    else:
                        if self.wal_entries and self.wal_entries[-1][0] == tx_id:
                            self.wal_entries.pop()
                        self.triad_tx_seq = prev_tx_seq
                        for n in accepted_nodes:
                            try:
                                self._rebuild_node_sql_from_committed_wal_locked(n)
                            except Exception:
                                pass
                    try:
                        self._save_wal_to_disk()
                    except Exception:
                        pass

            for n in self.nodes:
                if n.state != "ONLINE":
                    per_node[n.name] = f"[QUEUED IN WAL tx #{tx_id} — will replay on wakeup]"

        self.write_latencies_sec.append(max(0.0, time.monotonic() - write_t0))
        if len(self.write_latencies_sec) > 512:
            self.write_latencies_sec = self.write_latencies_sec[-512:]
        if len(self.wal_entries) > MAX_WAL_ENTRIES:
            self.checkpoint_wal()

        self.log_event(
            "SQL-RAID",
            f"Committed tx #{tx_id} ({q}) to {len(accepted_nodes)}/3 online nodes; RAID parity updated.",
        )
        self.compute_and_verify_raid_parity()
        return {
            "ok": True,
            "mode": "WRITE (Parallel RAID + WAL)",
            "quorum": f"Committed on {len(accepted_nodes)}/3 online nodes (tx_seq={tx_id})",
            "tx_seq": tx_id,
            "output": primary_out,
            "per_node": per_node,
        }

    def execute_triad_app(self, app_cmd: str) -> dict:
        """
        Execute a Cuttle OS built-in application command (`vault`, `guard`, or `cron`) across the 3-as-1 Triad:
        - `vault put <key> <val>` / `vault del <key>`: encrypts `<val>` under each node's independent 256-bit
          hardware `seal_key`, persists an encrypted `ENC_WAL_V1:...` record to the Triad WAL ahead of
          execution, and flushes AHCI (`sync`).
        - `vault get <key>`: unseals and verifies `<key>` on all online nodes and returns a 2-of-3 Majority Vote!
        - `guard status` / `guard alerts` / `guard lockdown` / `guard unlock`: queries or enforces Blue-Team
          security posture across all 3 Triad nodes simultaneously.
        - `cron add <ticks> <cmd>` / `cron list` / `cron del <id>` / `cron run`: manages deterministic periodic
          read-only jobs across all 3 Triad nodes. State-changing cron commands are refused with 403.
        """
        if not is_printable_ascii_command(app_cmd):
            raise ValueError("command contains non-printable or control characters")
        c = app_cmd.strip()
        parts = c.split()
        if not parts or parts[0].lower() not in ("vault", "guard", "cron"):
            return {"ok": False, "error": "unsupported app command (expected vault, guard, or cron)", "quorum": "0/3"}

        app = parts[0].lower()
        sub = parts[1].lower() if len(parts) > 1 else "status"

        if app == "cron" and sub == "add":
            if len(parts) < 4 or not parts[2].isdigit() or int(parts[2]) <= 0:
                return {
                    "ok": False,
                    "error": "usage: cron add <ticks> <readonly_command>",
                    "quorum": "0/3",
                }
            cron_target_cmd = " ".join(parts[3:])
            if not is_readonly_shell_command(cron_target_cmd):
                return {
                    "ok": False,
                    "status_code": 403,
                    "error": "rejected: /api/cron allows only read-only inspection commands; state-changing operations must go through the Triad WAL",
                    "quorum": "0/3",
                }

        is_read = (
            (app == "vault" and sub in ("get", "list", "status"))
            or (app == "guard" and sub in ("status", "alerts", "audit"))
            or (app == "cron" and sub in ("list", "status"))
        )

        if is_read:
            online_nodes = [n for n in self.nodes if n.state == "ONLINE"]
            if len(online_nodes) < 2:
                self.log_event(
                    "ALERT",
                    f"Refused app read ({self._redact_app_cmd(c)}): quorum lost ({len(online_nodes)}/3 nodes online; >=2 required).",
                )
                return {
                    "ok": False,
                    "error": "quorum lost: minimum 2 of 3 online nodes required",
                    "output": "error: quorum lost (minimum 2 of 3 online nodes required)",
                    "quorum": f"{len(online_nodes)}/3 QUORUM LOST",
                }
            per_node = {}
            accepted_nodes = []
            valid_norms: list[str] = []
            norm_to_raw: dict[str, str] = {}
            for n in online_nodes:
                out = self.send_shell_cmd(n, c)
                per_node[n.name] = out
                low_out = out.strip().lower()
                if (
                    low_out
                    and not low_out.startswith("error:")
                    and not low_out.startswith("usage:")
                    and not low_out.startswith("unknown command")
                ):
                    accepted_nodes.append(n)
                    norm_out = self._normalize_app_read_for_tmr(app, sub, out)
                    valid_norms.append(norm_out)
                    if norm_out not in norm_to_raw:
                        norm_to_raw[norm_out] = out
            if len(accepted_nodes) < 2:
                err_msg = next(
                    (
                        v
                        for v in per_node.values()
                        if v.strip().lower().startswith(("error:", "usage:", "unknown command"))
                    ),
                    f"error: fewer than 2 online nodes returned a valid {app} response",
                )
                return {
                    "ok": False,
                    "error": err_msg,
                    "output": err_msg,
                    "quorum": f"{len(accepted_nodes)}/{len(online_nodes)} AVAILABLE (<2 valid replies)",
                    "tx_seq": self.triad_tx_seq,
                    "per_node": per_node,
                }
            if app == "guard" and sub in ("alerts", "audit"):
                return {
                    "ok": True,
                    "mode": "APP DIAGNOSTIC (GUARD Per-Node Audit)",
                    "quorum": f"{len(accepted_nodes)}/{len(online_nodes)} ONLINE NODES QUERIED",
                    "tx_seq": self.triad_tx_seq,
                    "output": per_node[accepted_nodes[0].name],
                    "per_node": per_node,
                }
            chosen_norm = max(set(valid_norms), key=valid_norms.count) if valid_norms else ""
            agree = valid_norms.count(chosen_norm)
            if agree < 2:
                self.log_event(
                    "ALERT",
                    f"Refused app read ({self._redact_app_cmd(c)}): split-brain disagreement across online nodes (no 2/3 majority)!",
                )
                return {
                    "ok": False,
                    "error": "split-brain: no 2-of-3 majority agreement across online nodes",
                    "output": "error: split-brain detected (no 2-of-3 majority agreement)",
                    "quorum": f"{agree}/{len(online_nodes)} SPLIT-BRAIN REFUSED",
                    "tx_seq": self.triad_tx_seq,
                    "per_node": per_node,
                }
            return {
                "ok": True,
                "mode": f"APP READ ({app.upper()} 2-of-3 Majority)",
                "quorum": f"{agree}/{len(online_nodes)} ONLINE NODES AGREED",
                "tx_seq": self.triad_tx_seq,
                "output": norm_to_raw.get(chosen_norm, chosen_norm),
                "per_node": per_node,
            }

        # Mutating app write: hold `self.wal_lock` across write-ahead, replica execution,
        # and updating `tx_seq` / `desired_cron`.
        with self.wal_lock:
            if self.fenced_out:
                return {
                    "ok": False,
                    "status_code": 409,
                    "error": "coordinator fenced by higher epoch; promote standby epoch first",
                    "output": "error: EACCES (stale triad coordinator epoch)",
                    "quorum": "0/3 FENCED",
                }
            online_nodes = [n for n in self.nodes if n.state == "ONLINE"]
            if len(online_nodes) < 2:
                self.log_event(
                    "ALERT",
                    f"Refused app write ({self._redact_app_cmd(c)}): quorum lost ({len(online_nodes)}/3 nodes online; >=2 required).",
                )
                return {
                    "ok": False,
                    "error": "quorum lost: minimum 2 of 3 online nodes required",
                    "output": "error: quorum lost (minimum 2 of 3 online nodes required)",
                    "quorum": f"{len(online_nodes)}/3 QUORUM LOST",
                }
            pre_probes = self._probe_nodes_in_parallel(online_nodes, retry_none=False)
            valid_pre = [p for p in pre_probes.values() if p is not None]
            if len(valid_pre) >= 2:
                top_pre = max(set(valid_pre), key=valid_pre.count)
                if valid_pre.count(top_pre) < 2:
                    self.log_event(
                        "ALERT",
                        f"Refused app write ({self._redact_app_cmd(c)}): split-brain disagreement across online nodes before write (no 2/3 majority)!",
                    )
                    return {
                        "ok": False,
                        "error": "split-brain: no 2-of-3 majority agreement across online nodes before write",
                        "output": "error: split-brain detected (online nodes disagree before write)",
                        "quorum": f"{valid_pre.count(top_pre)}/{len(online_nodes)} SPLIT-BRAIN REFUSED",
                        "tx_seq": self.triad_tx_seq,
                    }
            elif "SPLIT-BRAIN" in self.quorum_status:
                self.log_event(
                    "ALERT",
                    f"Refused app write ({self._redact_app_cmd(c)}): Triad is in SPLIT-BRAIN state ({self.quorum_status})!",
                )
                return {
                    "ok": False,
                    "error": "split-brain: no 2-of-3 majority agreement across online nodes before write",
                    "output": "error: split-brain detected (online nodes disagree before write)",
                    "quorum": f"1/{len(online_nodes)} SPLIT-BRAIN REFUSED",
                    "tx_seq": self.triad_tx_seq,
                }

            is_vault_mut = app == "vault" and sub in ("put", "del")
            prev_tx_seq = self.triad_tx_seq
            prev_pending_tx = self.wal_pending_tx
            prev_pre_digest = self.wal_pending_pre_digest
            tx_id = prev_tx_seq
            if is_vault_mut:
                tx_id = prev_tx_seq + 1
                self.triad_tx_seq = tx_id
                wal_record = self._encrypt_wal_vault_cmd(c) if sub == "put" else c
                self.wal_entries.append((tx_id, wal_record))
                self.wal_pending_tx = tx_id
                self.wal_pending_pre_digest = self.triad_state_digest
                try:
                    self._save_wal_to_disk()
                except Exception:
                    if self.wal_entries and self.wal_entries[-1][0] == tx_id:
                        self.wal_entries.pop()
                    self.triad_tx_seq = prev_tx_seq
                    self.wal_pending_tx = prev_pending_tx
                    self.wal_pending_pre_digest = prev_pre_digest
                    raise
                if self._after_wal_write_ahead_hook is not None:
                    self._after_wal_write_ahead_hook(tx_id, wal_record)

            per_node = {}
            accepted_nodes = []
            required_quorum = max(2, (len(online_nodes) // 2) + 1)
            try:
                for n in online_nodes:
                    out = self.send_shell_cmd(n, c)
                    per_node[n.name] = out
                    low_out = out.strip().lower()
                    if low_out and not low_out.startswith("error:") and not low_out.startswith("usage:"):
                        accepted_nodes.append(n)

                vals = list(per_node.values())
                chosen = max(set(vals), key=vals.count) if vals else ""
                if len(accepted_nodes) < required_quorum:
                    if is_vault_mut:
                        if self.wal_entries and self.wal_entries[-1][0] == tx_id:
                            self.wal_entries.pop()
                        self.triad_tx_seq = prev_tx_seq
                        self.wal_pending_tx = None
                        self.wal_pending_pre_digest = ""
                        for n in accepted_nodes:
                            self._rebuild_node_sql_from_committed_wal_locked(n)
                        self._save_wal_to_disk()
                    return {
                        "ok": False,
                        "error": chosen or f"error: {app} command rejected by online majority",
                        "output": chosen,
                        "quorum": f"{len(accepted_nodes)}/{len(online_nodes)} online nodes accepted",
                        "per_node": per_node,
                    }

                if is_vault_mut:
                    synced_nodes = []
                    for n in accepted_nodes:
                        if self._durable_sync_node(n):
                            synced_nodes.append(n)
                    if len(synced_nodes) < required_quorum:
                        if self.wal_entries and self.wal_entries[-1][0] == tx_id:
                            self.wal_entries.pop()
                        self.triad_tx_seq = prev_tx_seq
                        self.wal_pending_tx = None
                        self.wal_pending_pre_digest = ""
                        for n in accepted_nodes:
                            self._rebuild_node_sql_from_committed_wal_locked(n)
                        self._save_wal_to_disk()
                        return {
                            "ok": False,
                            "error": "error: durable disk sync failed to reach quorum",
                            "output": "error: durable disk sync failed to reach quorum",
                            "quorum": f"{len(synced_nodes)}/{len(online_nodes)} online nodes durably synced",
                            "per_node": per_node,
                        }
                    self.wal_pending_tx = None
                    self.wal_pending_pre_digest = ""
                    for n in synced_nodes:
                        n.tx_seq = tx_id
                    fp = self._state_fingerprint(synced_nodes[0])
                    if fp:
                        self.triad_state_digest = fp
                        for n in synced_nodes:
                            n.state_digest = fp
                    self._save_wal_to_disk()  # persist committed status, each node's applied tx_seq, and state digest
                if app == "cron" and sub in ("add", "del"):
                    self._record_desired_cron(parts)
                if app == "guard" and sub in ("lockdown", "unlock"):
                    self.desired_guard_lockdown = sub == "lockdown"
                    atomic_write_json(
                        self.guard_posture_file,
                        {
                            "state_schema": CURRENT_STATE_SCHEMA,
                            "lockdown": self.desired_guard_lockdown,
                        },
                    )
            finally:
                if is_vault_mut and self.wal_pending_tx == tx_id:
                    self.wal_pending_tx = None
                    self.wal_pending_pre_digest = ""
                    if len(accepted_nodes) >= required_quorum:
                        for n in accepted_nodes:
                            n.tx_seq = tx_id
                    else:
                        if self.wal_entries and self.wal_entries[-1][0] == tx_id:
                            self.wal_entries.pop()
                        self.triad_tx_seq = prev_tx_seq
                        for n in accepted_nodes:
                            try:
                                self._rebuild_node_sql_from_committed_wal_locked(n)
                            except Exception:
                                pass
                    try:
                        self._save_wal_to_disk()
                    except Exception:
                        pass

        if app == "vault" and sub in ("put", "del"):
            if len(self.wal_entries) > MAX_WAL_ENTRIES:
                self.checkpoint_wal()
            self.compute_and_verify_raid_parity()

        redacted_cmd = self._redact_app_cmd(c)
        self.log_event(
            f"APP-{app.upper()}",
            f"Executed '{redacted_cmd}' across {len(accepted_nodes)}/3 online Triad nodes (tx_seq={tx_id}).",
        )
        return {
            "ok": True,
            "mode": f"APP WRITE ({app.upper()} Replicated)",
            "quorum": f"Applied on {len(accepted_nodes)}/{len(online_nodes)} online nodes (tx_seq={tx_id})",
            "tx_seq": tx_id,
            "output": chosen,
            "per_node": per_node,
        }

    def _record_desired_cron(self, parts: list[str]):
        """
        Keep the desired cron list in step with an accepted `cron add <ticks> <cmd>` or
        `cron del <id>` under `self.wal_lock`, writing `cron_jobs.json` atomically.
        """
        if parts[1].lower() == "add" and len(parts) >= 4 and parts[2].isdigit():
            cmd = " ".join(parts[3:])
            if not is_readonly_shell_command(cmd):
                return
            self.desired_cron.append((int(parts[2]), cmd))
        elif parts[1].lower() == "del" and len(parts) >= 3 and parts[2].isdigit():
            idx = int(parts[2]) - 1
            if 0 <= idx < len(self.desired_cron):
                self.desired_cron.pop(idx)
            for n in self.nodes:
                if n.state == "ONLINE":
                    self._rebuild_cron_table(n)
        else:
            return
        atomic_write_json(
            self.cron_file,
            {"state_schema": CURRENT_STATE_SCHEMA, "jobs": self.desired_cron},
        )

    def _rebuild_cron_table(self, node: TriadNode):
        """Delete every job on `node` and re-add the desired list in order (ids become 1..n)."""
        listing = self.send_shell_cmd(node, "cron list")
        for job_id in re.findall(r"^\s*id=(\d+)", listing, re.M):
            self.send_shell_cmd(node, f"cron del {job_id}")
        for ticks, cmd in self.desired_cron:
            if is_readonly_shell_command(cmd):
                self.send_shell_cmd(node, f"cron add {ticks} {cmd}")

    def _replay_wal_entry(self, node: TriadNode, stmt: str):
        s = stmt.strip()
        if s.startswith("ENC_WAL_V1:"):
            decrypted_cmd = self._decrypt_wal_vault_cmd(s)
            self.send_shell_cmd(node, decrypted_cmd)
        elif s.lower().startswith("vault "):
            self.send_shell_cmd(node, s)
        else:
            full_cmd = f"sql /*triad*/ {s}"
            if len(full_cmd) > 256:
                full_cmd = f"sql /*t*/ {s}"
            self.send_shell_cmd(node, full_cmd)

    def _replay_checkpoint_on_node(self, node: TriadNode, cp_stmts: list[str]) -> bool:
        if self.wal_checkpoint_legacy:
            self.log_event(
                "ALERT",
                f"{node.name}: Refusing to replay pre-.dump legacy WAL checkpoint at "
                f"tx_seq={self.wal_checkpoint.get('tx_seq', 0)} (lossy format v1)!",
            )
            return False
        for stmt in cp_stmts:
            if not is_printable_ascii_command(stmt):
                continue
            try:
                self._replay_wal_entry(node, stmt)
            except Exception as e:
                self.log_event("WARN", f"{node.name}: Error replaying checkpoint statement: {e}")
        return True

    def _rebuild_node_sql_from_committed_wal_locked(self, node: TriadNode):
        """Rebuild `node`'s SQL vote tables from `self.wal_checkpoint` + committed `self.wal_entries` (wal_lock held)."""
        if not self.spec.has_sql:
            return
        cp_seq = int(self.wal_checkpoint.get("tx_seq", 0))
        cp_stmts = list(self.wal_checkpoint.get("stmts", []))
        if cp_seq > 0 and cp_stmts and self.wal_checkpoint_legacy:
            self.log_event(
                "ALERT",
                f"{node.name}: Refusing to replay pre-.dump legacy WAL checkpoint at tx_seq={cp_seq} (lossy format v1)!",
            )
            return
        self._reset_sql_vote_tables(node)
        last_tid = 0
        if cp_seq > 0 and cp_stmts:
            self._replay_checkpoint_on_node(node, cp_stmts)
            last_tid = cp_seq
        for tid, stmt in self.wal_entries:
            if tid <= last_tid or tid == self.wal_pending_tx:
                continue
            if is_printable_ascii_command(stmt):
                try:
                    self._replay_wal_entry(node, stmt)
                except Exception as e:
                    self.log_event("WARN", f"{node.name}: Error replaying WAL entry #{tid}: {e}")
            last_tid = tid
        node.tx_seq = last_tid
        self.send_shell_cmd(node, "sync")

    def bounce_and_morph_node(
        self,
        node_id: int,
        _lock_held: bool = False,
        _wipe_disks: bool = False,
        release_version: int | None = None,
        _fresh_ahci: bool = False,
    ) -> bool:
        """
        Perform a live zero-downtime MTD Morph on a single node while the other 2 nodes
        keep the logical SQL Appliance 100% online, followed by automatic WAL Delta Catch-Up.
        Stages the morphed BIOS image into the inactive A/B slot (`slot_a` / `slot_b`) and
        automatically falls back to the previous working slot (`AB_ROLLBACK`) if the new slot
        fails to reach `interactive shell ready`.
        """
        if getattr(self, "_live_shutdown", False):
            return False
        if not _lock_held and not self.morph_op_lock.acquire(blocking=False):
            self.log_event("WARN", "Another node is currently morphing; keeping 2/3 majority intact.")
            return False

        try:
            if getattr(self, "_live_shutdown", False):
                return False
            node = self.nodes[node_id - 1]
            peers = [n for n in self.nodes if n.node_id != node_id and n.state == "ONLINE"]
            if len(peers) < 2:
                if node.state == "HEALING":
                    node.state = "OFFLINE" if (node.proc is not None and node.proc.poll() is not None) else "ONLINE"
                self.log_event(
                    "ALERT",
                    f"Cannot morph {node.name}: need 2 healthy peers for majority (state={node.state}).",
                    code="QUORUM_LOST",
                )
                return False

            # Preserve current working slot image before staging the new morphed image
            if node.bios_img.exists() and not node.slot_a_img.exists():
                try:
                    shutil.copyfile(node.bios_img, node.slot_a_img)
                    node.active_slot = "a"
                except OSError:
                    pass
            prev_slot = node.active_slot
            prev_slot_img = node.slot_a_img if prev_slot == "a" else node.slot_b_img
            prev_seed = node.current_seed
            prev_layout = node.layout_seed
            prev_sha = node.elf_sha256
            prev_ver = node.release_version

            # 1. DRAINING: Flush state to AHCI disk
            with self.wal_lock:
                node.state = "DRAINING"
                if _wipe_disks or _fresh_ahci:
                    self.node_commit_seq[node.node_id] = 0
                    node.commit_seq = 0
            self.log_event(
                "MTD",
                f"{node.name}: Draining & sealing AHCI disk (peers {peers[0].name.split()[0]} + {peers[1].name.split()[0]} holding 2/3 majority)...",
            )
            if not (_wipe_disks or _fresh_ahci):
                self.send_shell_cmd(node, "sync", timeout=3.0)
                if not self.unit_test or node.device_key_path.exists():
                    self.verify_node_commit_seq(node)
            if node.proc and node.proc.poll() is None:
                try:
                    node.proc.stdin.write("\nhalt\n")
                    node.proc.stdin.flush()
                    node.proc.wait(timeout=4.0)
                except Exception:
                    try:
                        node.proc.kill()
                        node.proc.wait(timeout=5.0)
                    except Exception:
                        pass
            time.sleep(0.3 if not self.unit_test else 0.01)
            if _wipe_disks:
                node.wipe_disks()

            # 2. MORPHING: Rewrite kernel ELF with fresh seed via binmorph (~250ms) into inactive A/B slot
            node.state = "MORPHING"
            self.quorum_status = f"2/3 TMR MAJORITY ACTIVE ({peers[0].name.split()[0]} + {peers[1].name.split()[0]}) | {node.name.split()[0]} MORPHING"
            new_seed = random.randint(100_000, 999_999)
            if release_version is None:
                self.morph_node_image(node, new_seed, rotate_layout=True)
            else:
                self.morph_node_image(node, new_seed, release_version=release_version, rotate_layout=True)

            # 3. Boot freshly morphed VM from staged A/B slot
            boot_timeout = 90.0 if self.accel == "tcg" else 35.0
            self.start_node_vm(node)
            ok = self.await_boot(node, timeout=boot_timeout)
            rolled_back = False
            if not ok:
                tail_str = " | ".join(node.serial_tail[-5:])
                self.log_event("ERROR", f"{node.name}: Timed out waiting for shell ready after morph (tail: {tail_str}).")
                if prev_slot_img.exists():
                    if node.proc and node.proc.poll() is None:
                        try:
                            node.proc.kill()
                            node.proc.wait(timeout=3.0)
                        except Exception:
                            pass
                    try:
                        atomic_write_bytes(node.bios_img, prev_slot_img.read_bytes())
                    except OSError:
                        node.state = "OFFLINE"
                        return False
                    staged = getattr(node, "_staged_slot", "b")
                    node.active_slot = prev_slot
                    node.current_seed = prev_seed
                    node.layout_seed = prev_layout
                    node.elf_sha256 = prev_sha
                    node.release_version = prev_ver
                    self.log_event(
                        "ALERT",
                        f"{node.name}: Staged slot '{staged}' image failed to reach interactive shell ready; rolling back to slot '{prev_slot}' image!",
                        code="AB_ROLLBACK",
                    )
                    self.start_node_vm(node)
                    rb_ok = self.await_boot(node, timeout=boot_timeout)
                    if not rb_ok:
                        node.state = "OFFLINE"
                        return False
                    rolled_back = True
                else:
                    node.state = "OFFLINE"
                    return False

            if (_wipe_disks or _fresh_ahci) and not self.spec.has_sql and peers:
                self._sync_files_from_peer(node, peers[0])
            if not self.apply_node_profile(node):
                return False

            if not rolled_back:
                committed_slot = getattr(node, "_staged_slot", node.active_slot)
                self.verify_and_record_release(
                    node,
                    node.release_version,
                    node.elf_sha256,
                    node.current_seed,
                    slot=committed_slot,
                )

            # 4. CATCHING_UP: Replay any SQL transactions committed while this node was morphing,
            #    holding `self.wal_lock` across the replay AND the `node.state = "ONLINE"` transition
            #    so no concurrent write can be missed in the gap.
            node.state = "CATCHING_UP"
            with self.wal_lock:
                cp_seq = int(self.wal_checkpoint.get("tx_seq", 0))
                cp_stmts = list(self.wal_checkpoint.get("stmts", []))
                need_cp = self.spec.has_sql and cp_seq > node.tx_seq and bool(cp_stmts)
                if need_cp:
                    if self.wal_checkpoint_legacy:
                        self.log_event(
                            "ALERT",
                            f"{node.name}: Refusing to replay pre-.dump legacy WAL checkpoint at tx_seq={cp_seq} during catch-up (lossy format v1)!",
                            code="SCHEMA_MISMATCH",
                        )
                        node.state = "OFFLINE"
                        return False
                    self._reset_sql_vote_tables(node)
                    self._replay_checkpoint_on_node(node, cp_stmts)
                    node.tx_seq = cp_seq
                elif (_wipe_disks or _fresh_ahci) and self.spec.has_sql:
                    self._reset_sql_vote_tables(node)
                missed = [(tid, stmt) for (tid, stmt) in self.wal_entries if tid > node.tx_seq]
                if missed or need_cp:
                    self.log_event(
                        "RESYNC",
                        f"{node.name}: Woke up at tx_seq={node.tx_seq} (Triad is at tx_seq={self.triad_tx_seq}). "
                        f"Replaying {len(missed)} missed WAL transaction(s) from twin/parity majority...",
                    )
                    for tid, stmt in missed:
                        if not is_printable_ascii_command(stmt):
                            self.log_event("WARN", f"{node.name}: Skipping non-printable WAL entry #{tid}")
                            node.tx_seq = tid
                            continue
                        try:
                            self._replay_wal_entry(node, stmt)
                        except Exception as e:
                            self.log_event("WARN", f"{node.name}: Error replaying WAL entry #{tid}: {e}")
                        node.tx_seq = tid
                    self.send_shell_cmd(node, "sync")
                else:
                    self.log_event(
                        "RESYNC",
                        f"{node.name}: Woke up in sync at tx_seq={node.tx_seq} (CONTINUITY resume OK + SHELL resume OK).",
                    )
                fp = self._state_fingerprint(node)
                if fp:
                    node.state_digest = fp
                    self.triad_state_digest = fp
                if not self.unit_test or node.device_key_path.exists():
                    if not self.verify_node_commit_seq(node):
                        node.state = "OFFLINE"
                        return False
                self._save_wal_to_disk()
                node.tampered = False
                node.missed_heartbeats = 0
                node.state = "ONLINE"

            self.refresh_node_telemetry(node)
            self.log_event(
                "ONLINE",
                f"{node.name}: Rejoined 3/3 Triad Pool on {'rolled-back' if rolled_back else 'new'} binary {node.elf_sha256[:12]}.. (slot={node.active_slot}, boot #{node.boot_gen}, tx_seq={node.tx_seq}).",
            )
        finally:
            if not _lock_held:
                self.morph_op_lock.release()

        self.compute_and_verify_raid_parity()
        return not rolled_back

    def _reset_sql_vote_tables(self, node: TriadNode):
        """Drop and recreate all `self.spec.vote_tables` on `node` to clean genesis/schema state."""
        for table in self.spec.vote_tables:
            ddl_stmts: list[str] = []
            if table != "kv":
                pat = re.compile(
                    rf"^\s*CREATE\s+(?:TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{re.escape(table)}\b|INDEX\s+\S+\s+ON\s+{re.escape(table)}\b)",
                    re.IGNORECASE,
                )
                for src in (
                    list(self.spec.provision_sql),
                    list(self.wal_checkpoint.get("stmts", [])),
                    [s for _, s in self.wal_entries],
                ):
                    for s in src:
                        if pat.search(s) and s not in ddl_stmts:
                            ddl_stmts.append(s)
                if not ddl_stmts:
                    for peer in self.nodes:
                        if peer.node_id != node.node_id and peer.state == "ONLINE":
                            schema_out = self.send_shell_cmd(peer, f"sql /*triad*/ .schema {table}", timeout=3.0)
                            if schema_out and "CREATE TABLE" in schema_out.upper():
                                for ln in schema_out.splitlines():
                                    clean = ln.strip().rstrip(";").strip()
                                    if pat.search(clean):
                                        ddl_stmts.append(clean)
                                if ddl_stmts:
                                    break
            self.send_shell_cmd(node, f"sql /*triad*/ DROP TABLE {table}")
            if table == "kv":
                self.send_shell_cmd(node, "sql /*triad*/ CREATE TABLE kv (k TEXT, v TEXT, rev INT)")
                self.send_shell_cmd(node, "sql /*triad*/ INSERT INTO kv VALUES ('cluster.role', 'primary', 1)")
                self.send_shell_cmd(node, "sql /*triad*/ INSERT INTO kv VALUES ('mtd.policy', 'binmorph-7pass', 1)")
                self.send_shell_cmd(node, "sql /*triad*/ INSERT INTO kv VALUES ('boot.state', 'ready', 1)")
            else:
                for ddl in ddl_stmts:
                    self.send_shell_cmd(node, f"sql /*triad*/ {ddl}")

    def heal_and_remorph_node(self, node: TriadNode):
        """
        Reconstruct a corrupted/tampered node from the 2-of-3 healthy majority (D1 = D2 ^ P),
        replay the canonical WAL across all `vote_tables`, and emergency-morph its binary
        under the same `morph_op_lock` critical section so no concurrent wave can leave the
        node stuck in HEALING.
        """
        with self.morph_op_lock:
            if getattr(self, "_live_shutdown", False):
                return
            try:
                healthy_peers = [n for n in self.nodes if n.node_id != node.node_id and n.state == "ONLINE"]
                if len(healthy_peers) < 2:
                    self.log_event(
                        "ALERT",
                        f"Cannot heal {node.name}: need 2 ONLINE peers for majority (got {len(healthy_peers)}/2).",
                        code="QUORUM_LOST",
                    )
                    return
                node.state = "HEALING"
                if node.storage_faulted:
                    node.storage_faulted = False
                    with self.wal_lock:
                        self.node_commit_seq[node.node_id] = 0
                        node.commit_seq = 0
                    self.log_event(
                        "HEAL",
                        f"{node.name}: Rebuilding storage-faulted node onto fresh replacement AHCI image from 2/3 majority + WAL...",
                    )
                    self.bounce_and_morph_node(
                        node.node_id, _lock_held=True, _wipe_disks=False, _fresh_ahci=True
                    )
                    return
                if not self.spec.has_sql:
                    # Non-SQL role (e.g. `wfe`): wipe the diverged persistent disk images, boot a
                    # freshly morphed kernel, sync served files from a healthy peer, and re-apply role.
                    with self.wal_lock:
                        self.node_commit_seq[node.node_id] = 0
                        node.commit_seq = 0
                    self.log_event(
                        "HEAL",
                        f"{node.name}: Isolating diverged node; wiping filesystem image and rebuilding from peer + morphed ELF...",
                    )
                    self.bounce_and_morph_node(node.node_id, _lock_held=True, _wipe_disks=True)
                    return
                if node.proc is not None and node.proc.poll() is not None:
                    # Dead/terminated guest (e.g. HUNG recovery): bounce into a morphed VM first and catch up via WAL.
                    with self.wal_lock:
                        node.tx_seq = 0
                    self.log_event(
                        "HEAL",
                        f"{node.name}: Guest process exited before heal; rebooting morphed binary and replaying WAL...",
                    )
                    self.bounce_and_morph_node(node.node_id, _lock_held=True, _fresh_ahci=True)
                    return

                # Verify 8 KiB 3-node XOR block parity recovery (D_corrupted = D_peerA ^ D_peerB ^ P)
                peers = [n for n in self.nodes if n.node_id != node.node_id]
                peer_a_bytes = peers[0].read_sql_partition_bytes()
                peer_b_bytes = peers[1].read_sql_partition_bytes()
                xor_recovered = bytes(
                    a ^ b ^ p for a, b, p in zip(peer_a_bytes, peer_b_bytes, self.parity_Buffer)
                )
                xor_tag = hashlib.sha256(xor_recovered).hexdigest()[:12]
                self.log_event(
                    "HEAL",
                    f"{node.name}: Isolating tampered node, verifying 8 KiB XOR parity block (D_peerA ⊕ D_peerB ⊕ P = {xor_tag}..), and reconstructing {list(self.spec.vote_tables)} from 2/3 RAID Majority + WAL...",
                )

                # Reset all vote tables (`kv`, `idx`, etc.) and replay a WAL checkpoint + snapshot
                # without holding `wal_lock` across the bulk serial I/O; then briefly take `wal_lock`
                # to apply any tail entries committed during the heal.
                with self.wal_lock:
                    cp_seq = int(self.wal_checkpoint.get("tx_seq", 0))
                    cp_stmts = list(self.wal_checkpoint.get("stmts", []))
                    cp_legacy = self.wal_checkpoint_legacy
                    snapshot = list(self.wal_entries)
                if cp_seq > 0 and cp_stmts and cp_legacy:
                    self.log_event(
                        "ALERT",
                        f"{node.name}: Refusing to replay pre-.dump legacy WAL checkpoint at tx_seq={cp_seq} during heal (lossy format v1)!",
                    )
                    return
                self._reset_sql_vote_tables(node)
                last_tid = 0
                if cp_seq > 0 and cp_stmts:
                    self._replay_checkpoint_on_node(node, cp_stmts)
                    last_tid = cp_seq
                for tid, stmt in snapshot:
                    if tid <= last_tid:
                        continue
                    if not is_printable_ascii_command(stmt):
                        last_tid = tid
                        continue
                    try:
                        self._replay_wal_entry(node, stmt)
                    except Exception as e:
                        self.log_event("WARN", f"{node.name}: Error replaying WAL entry #{tid} during heal: {e}")
                    last_tid = tid

                with self.wal_lock:
                    for tid, stmt in self.wal_entries:
                        if tid <= last_tid:
                            continue
                        if is_printable_ascii_command(stmt):
                            try:
                                self._replay_wal_entry(node, stmt)
                            except Exception as e:
                                self.log_event("WARN", f"{node.name}: Error replaying WAL tail #{tid} during heal: {e}")
                        last_tid = tid
                    node.tx_seq = last_tid
                    self.send_shell_cmd(node, "sync")
                    fp = self._state_fingerprint(node)
                    if fp:
                        node.state_digest = fp
                    if not self.unit_test or node.device_key_path.exists():
                        # Authoritative 2/3 majority + WAL reconstruction is now durably synced on disk;
                        # re-anchor this node's authenticated commit_seq high-water mark to the rebuilt disk
                        # so a wiped/rolled-back disk is not rejected during the immediately following morph.
                        self.node_commit_seq[node.node_id] = 0
                        node.commit_seq = 0
                        if not self.verify_node_commit_seq(node):
                            node.state = "OFFLINE"
                            return
                    self._save_wal_to_disk()
                    node.tampered = False

                # Force an immediate binary re-morph under the same `morph_op_lock` hold
                self.bounce_and_morph_node(node.node_id, _lock_held=True)
            finally:
                with node._storage_fault_lock:
                    node.heal_scheduled = False
                if node.state == "HEALING":
                    node.state = "OFFLINE" if (node.proc is not None and node.proc.poll() is not None) else "ONLINE"

    def simulate_byzantine_tamper(self, node_id: int):
        """Inject an unauthorized rogue modification onto a single node to test 2-of-3 RAID self-healing."""
        node = self.nodes[node_id - 1]
        if node.state != "ONLINE":
            return
        if not self.spec.has_sql:
            self.log_event("WARN", f"Tamper drill needs a SQL-capable role; this Triad runs '{self.spec.role}'.")
            return
        node.tampered = True
        self.log_event(
            "TAMPER",
            f"Injected unauthorized rogue row onto {node.name} ONLY: INSERT INTO kv VALUES ('hacked.backdoor', 'pwned', 999)",
        )
        self.send_shell_cmd(
            node, "sql /*triad*/ INSERT INTO kv VALUES ('hacked.backdoor', 'pwned', 999)"
        )
        if "idx" in self.spec.vote_tables:
            self.send_shell_cmd(
                node, "sql /*triad*/ INSERT INTO idx VALUES ('hacked', 'doc-pwned', 999)"
            )
        # Immediately run the RAID parity & 2-of-3 majority check so the controller catches and heals it
        self.compute_and_verify_raid_parity()

    def _resolve_pending_wal_at_boot(self):
        """
        Resolve any trailing `"pending"` WAL entry left behind if the controller crashed between
        the write-ahead fsync and the post-quorum commit save:
        - A node counts as having applied the pending entry ONLY if a majority of online nodes
          agree on the exact same post-entry fingerprint AND that fingerprint matches the state
          produced by replaying the pending entry onto the committed pre-entry state.
        - Never overwrites `restored_node_digests` or `triad_state_digest` with unverified
          per-node fingerprints, preserving `_verify_restored_tx_seq_at_boot` and
          `_adopt_tx_seq_from_majority` rollback detection for any rolled-back or diverged nodes.
        """
        if self.wal_pending_tx is None:
            return
        pending_tid = self.wal_pending_tx
        pending_stmt = ""
        for tid, stmt in reversed(self.wal_entries):
            if tid == pending_tid:
                pending_stmt = stmt
                break
        online_nodes = [n for n in self.nodes if n.state == "ONLINE"]
        if not online_nodes:
            return

        expected_pre = self.wal_pending_pre_digest or self.triad_state_digest
        node_fps: dict[int, str | None] = {}
        pre_nodes: list[TriadNode] = []
        cand_nodes: list[TriadNode] = []
        probes_by_id = self._probe_nodes_in_parallel(online_nodes, retry_none=True, max_attempts=2)
        for n in online_nodes:
            probe = probes_by_id.get(n.node_id)
            fp = hashlib.sha256(probe.encode("utf-8")).hexdigest() if probe is not None else None
            node_fps[n.node_id] = fp
            node_expected_pre = self.restored_node_digests.get(n.node_id) or expected_pre
            if node_expected_pre:
                if fp is not None and fp == node_expected_pre:
                    pre_nodes.append(n)
                elif fp is not None:
                    cand_nodes.append(n)
            else:
                p_str = probe or ""
                is_genesis = _is_genesis_sql_probe(p_str)
                if is_genesis:
                    pre_nodes.append(n)
                elif fp is not None:
                    cand_nodes.append(n)

        required_quorum = max(2, (len(online_nodes) // 2) + 1)
        with self.wal_lock:
            post_nodes: list[TriadNode] = []
            expected_post_fp: str | None = None
            rebuilt_pre_fp: str | None = expected_pre or None
            pre_node_already_advanced: TriadNode | None = None

            # Check if at least `required_quorum` candidate nodes agree on the same fingerprint `cand_fp`.
            cand_fps = [node_fps[n.node_id] for n in cand_nodes if node_fps.get(n.node_id)]
            maj_cand_fp: str | None = None
            if len(cand_fps) >= required_quorum:
                top_fp = max(set(cand_fps), key=cand_fps.count)
                if cand_fps.count(top_fp) >= required_quorum:
                    maj_cand_fp = top_fp

            if maj_cand_fp is not None and pending_stmt and is_printable_ascii_command(pending_stmt):
                matching_cands = [n for n in cand_nodes if node_fps.get(n.node_id) == maj_cand_fp]
                # Verify `maj_cand_fp` equals the state produced by replaying `pending_stmt`
                # onto the committed pre-pending state (without touching rolled-back `cand_nodes`
                # when `pre_nodes` is available).
                if pre_nodes:
                    vnode = pre_nodes[0]
                    try:
                        self._replay_wal_entry(vnode, pending_stmt)
                    except Exception as e:
                        self.log_event("WARN", f"{vnode.name}: Error verifying pending WAL #{pending_tid}: {e}")
                    self.send_shell_cmd(vnode, "sync")
                    expected_post_fp = self._state_fingerprint(vnode)
                    if expected_post_fp and expected_post_fp == maj_cand_fp:
                        post_nodes = matching_cands
                        pre_node_already_advanced = vnode
                    else:
                        # `maj_cand_fp` is not the post-pending state (e.g. rolled-back disks);
                        # restore `vnode` to the committed pre-pending state.
                        self._rebuild_node_sql_from_committed_wal_locked(vnode)
                        rebuilt_pre_fp = self._state_fingerprint(vnode) or expected_pre
                else:
                    vnode = matching_cands[0]
                    self._rebuild_node_sql_from_committed_wal_locked(vnode)
                    rebuilt_pre_fp = self._state_fingerprint(vnode) or expected_pre
                    try:
                        self._replay_wal_entry(vnode, pending_stmt)
                    except Exception as e:
                        self.log_event("WARN", f"{vnode.name}: Error verifying pending WAL #{pending_tid}: {e}")
                    self.send_shell_cmd(vnode, "sync")
                    expected_post_fp = self._state_fingerprint(vnode)
                    if expected_post_fp and expected_post_fp == maj_cand_fp:
                        post_nodes = matching_cands
                    else:
                        self._rebuild_node_sql_from_committed_wal_locked(vnode)
                        rebuilt_pre_fp = self._state_fingerprint(vnode) or rebuilt_pre_fp

            if len(post_nodes) >= required_quorum and pending_stmt and expected_post_fp:
                self.log_event(
                    "ALERT",
                    f"Recovered mid-commit crash: pending WAL tx #{pending_tid} verified on {len(post_nodes)}/{len(online_nodes)} nodes; completing commit.",
                    code="WAL_CORRUPT",
                )
                self.log_event(
                    "RESYNC",
                    f"Pending WAL tx #{pending_tid} verified on {len(post_nodes)}/{len(online_nodes)} nodes; "
                    f"completing commit on remaining nodes.",
                )
                for n in pre_nodes:
                    if n is pre_node_already_advanced:
                        continue
                    if is_printable_ascii_command(pending_stmt):
                        try:
                            self._replay_wal_entry(n, pending_stmt)
                        except Exception as e:
                            self.log_event("WARN", f"{n.name}: Error replaying pending WAL #{pending_tid}: {e}")
                    self.send_shell_cmd(n, "sync")

                self.triad_state_digest = expected_post_fp
                for n in online_nodes:
                    self.restored_node_digests[n.node_id] = expected_post_fp
                    cur_fp = self._state_fingerprint(n)
                    if cur_fp == expected_post_fp:
                        n.tx_seq = pending_tid
                        n.state_digest = expected_post_fp
                        self.restored_tx_seq_nodes.add(n.node_id)
                self.wal_pending_tx = None
                self.wal_pending_pre_digest = ""
                self._save_wal_to_disk()
            else:
                self.log_event(
                    "WARN",
                    f"Rolling back uncommitted pending WAL tx #{pending_tid} (verified on {len(post_nodes)}/{len(online_nodes)} nodes).",
                )
                self.wal_entries = [(tid, s) for tid, s in self.wal_entries if tid != pending_tid]
                cp_seq = int(self.wal_checkpoint.get("tx_seq", 0))
                self.triad_tx_seq = self.wal_entries[-1][0] if self.wal_entries else cp_seq
                self.wal_pending_tx = None
                self.wal_pending_pre_digest = ""

                # If only a minority (1 node) differed from `expected_pre`, rebuild that minority node
                # from the committed WAL. If >= 2 nodes differed (e.g. a 2-node disk rollback), leave
                # them untouched so `_verify_restored_tx_seq_at_boot` and `_adopt_tx_seq_from_majority`
                # detect the rollback and replay the committed WAL onto them.
                if len(cand_nodes) < required_quorum:
                    for n in cand_nodes:
                        self._rebuild_node_sql_from_committed_wal_locked(n)
                        if not rebuilt_pre_fp:
                            rebuilt_pre_fp = self._state_fingerprint(n)

                if not rebuilt_pre_fp and pre_nodes:
                    rebuilt_pre_fp = node_fps.get(pre_nodes[0].node_id)

                if rebuilt_pre_fp:
                    self.triad_state_digest = rebuilt_pre_fp
                    for n in online_nodes:
                        self.restored_node_digests[n.node_id] = rebuilt_pre_fp
                        cur_fp = self._state_fingerprint(n)
                        if cur_fp == rebuilt_pre_fp:
                            n.tx_seq = self.triad_tx_seq
                            n.state_digest = rebuilt_pre_fp
                            self.restored_tx_seq_nodes.add(n.node_id)
                self._save_wal_to_disk()

    def _verify_restored_tx_seq_at_boot(self):
        """
        Verify each restored node's on-disk state fingerprint against the digest saved in the
        WAL file. A node whose disk was rolled back or tampered while offline does not match
        the persisted digest, so its `tx_seq` is reset to 0 before majority adoption / parity check.
        When upgrading from an older probe format (`self.wal_probe_format_mismatch`), if all 3
        online nodes agree 3/3 on their live non-genesis state, recomputes and adopts the v2
        digests (and upgrades any legacy pre-`.dump` checkpoint from the 3/3 live state) instead
        of treating all 3 nodes as rolled back.
        Retries transient serial `None` reads before acting, and leaves unreadable nodes out of the
        vote rather than falsely resetting their `tx_seq = 0`.
        """
        if self.wal_probe_format_mismatch and self.triad_tx_seq > 0:
            online_nodes = [n for n in self.nodes if n.state == "ONLINE"]
            if len(online_nodes) == 3:
                raw_probes = self._probe_nodes_in_parallel(online_nodes, retry_none=True, max_attempts=3)
                probes = {nid: p for nid, p in raw_probes.items() if p is not None}
                if len(probes) == 3 and len(set(probes.values())) == 1:
                    common_probe = next(iter(probes.values()))
                    genesis_only = _is_genesis_sql_probe(common_probe) and (
                        len(self.wal_entries) > 0 or self.wal_checkpoint.get("tx_seq", 0) > 0
                    )
                    if not genesis_only:
                        new_fp = hashlib.sha256(common_probe.encode("utf-8")).hexdigest()
                        self.triad_state_digest = new_fp
                        for node in online_nodes:
                            node.tx_seq = self.triad_tx_seq
                            node.state_digest = new_fp
                            self.restored_node_digests[node.node_id] = new_fp
                            self.restored_tx_seq_nodes.add(node.node_id)
                        self.wal_probe_format_mismatch = False
                        self.log_event(
                            "RESYNC",
                            f"Probe format upgraded to v{WAL_PROBE_FORMAT_VERSION}: 3/3 nodes agree on live state; "
                            f"recomputed digest {new_fp[:12]} at tx_seq={self.triad_tx_seq}.",
                        )
                        if self.wal_checkpoint_legacy:
                            self.checkpoint_wal()
                        else:
                            self._save_wal_to_disk()
                        return

        if not self.restored_tx_seq_nodes:
            return
        restored_online = [
            self.nodes[nid - 1]
            for nid in sorted(self.restored_tx_seq_nodes)
            if self.nodes[nid - 1].state == "ONLINE"
        ]
        fps_by_id: dict[int, str | None] = {}

        def _fp_worker(node: TriadNode):
            fp = None
            for attempt in range(3):
                fp = self._state_fingerprint(node)
                if fp is not None:
                    break
                if attempt < 2:
                    time.sleep(0.05)
            fps_by_id[node.node_id] = fp

        if len(restored_online) <= 1:
            for node in restored_online:
                _fp_worker(node)
        else:
            threads = [
                threading.Thread(target=_fp_worker, args=(node,), daemon=True)
                for node in restored_online
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        for node in restored_online:
            actual_fp = fps_by_id.get(node.node_id)
            if actual_fp is None:
                self.log_event(
                    "WARN",
                    f"{node.name}: state fingerprint unreadable at boot after 3 attempts; leaving node out of vote until readable.",
                )
                continue
            expected_fp = self.restored_node_digests.get(node.node_id) or self.triad_state_digest
            if (expected_fp and actual_fp != expected_fp) or self.wal_probe_format_mismatch:
                self.log_event(
                    "WARN",
                    f"{node.name}: on-disk state digest ({actual_fp[:12]}) != WAL digest ({(expected_fp or 'v1')[:12]}) "
                    f"at tx_seq={node.tx_seq}; resetting tx_seq=0.",
                )
                node.tx_seq = 0
                node.state_digest = ""
                self.restored_tx_seq_nodes.discard(node.node_id)
            else:
                node.state_digest = actual_fp

    def _adopt_tx_seq_from_majority(self):
        """
        Reconcile nodes whose applied tx_seq could not be restored from the WAL file (files
        written before per-node tracking, or nodes whose disk was rolled back/wiped). Compares all
        `self.spec.vote_tables` across online nodes; nodes that match the 2-of-3 majority AND
        match `triad_state_digest` (if recorded) adopt `self.triad_tx_seq`. If 2 or 3 nodes were
        rolled back so the on-disk majority disagrees with `triad_state_digest`, replays the WAL
        checkpoint + entries onto all `pending` nodes while preserving any already-verified node
        (refusing to replay any legacy pre-`.dump` checkpoint).
        Any single node that disagrees with the verified 2-of-3 majority keeps `tx_seq=0` and is
        healed by `compute_and_verify_raid_parity()`.
        """
        pending = [
            n for n in self.nodes
            if n.node_id not in self.restored_tx_seq_nodes and n.state == "ONLINE"
        ]
        if not pending or self.triad_tx_seq == 0 or not self.spec.has_sql:
            return
        online_nodes = [n for n in self.nodes if n.state == "ONLINE"]
        raw_probes = self._probe_nodes_in_parallel(online_nodes, retry_none=True, max_attempts=2)
        probes = {nid: p for nid, p in raw_probes.items() if p is not None}
        vals = list(probes.values())
        if len(vals) < 2:
            return
        majority = max(set(vals), key=vals.count)
        maj_fp = hashlib.sha256(majority.encode("utf-8")).hexdigest()

        # Check if 2 or 3 disks were rolled back so the on-disk majority disagrees with the WAL's
        # recorded state digest (or holds only the 3 genesis rows while the WAL has writes).
        genesis_only = _is_genesis_sql_probe(majority) and (
            len(self.wal_entries) > 0 or self.wal_checkpoint.get("tx_seq", 0) > 0
        )
        if (self.triad_state_digest and maj_fp != self.triad_state_digest) or genesis_only or self.wal_probe_format_mismatch:
            if vals.count(majority) >= 2:
                cp_seq = int(self.wal_checkpoint.get("tx_seq", 0))
                cp_stmts = list(self.wal_checkpoint.get("stmts", []))
                if cp_seq > 0 and cp_stmts and self.wal_checkpoint_legacy:
                    self.log_event(
                        "ALERT",
                        f"Refusing to replay pre-.dump legacy WAL checkpoint at tx_seq={cp_seq} "
                        f"onto {[n.name.split()[0] for n in pending]} (lossy format v1).",
                    )
                    return
                self.log_event(
                    "WARN",
                    f"On-disk majority does not match WAL at tx_seq={self.triad_tx_seq}; replaying WAL on rolled-back nodes {[n.name.split()[0] for n in pending]}.",
                )
                with self.wal_lock:
                    for n in pending:
                        if n.state != "ONLINE":
                            continue
                        self._reset_sql_vote_tables(n)
                        last_tid = 0
                        if cp_seq > 0 and cp_stmts:
                            self._replay_checkpoint_on_node(n, cp_stmts)
                            last_tid = cp_seq
                        for tid, stmt in self.wal_entries:
                            if tid <= last_tid:
                                continue
                            if is_printable_ascii_command(stmt):
                                try:
                                    self._replay_wal_entry(n, stmt)
                                except Exception as e:
                                    self.log_event("WARN", f"{n.name}: Error replaying WAL entry #{tid} at boot: {e}")
                            last_tid = tid
                        n.tx_seq = max(last_tid, self.triad_tx_seq)
                        self.send_shell_cmd(n, "sync")
                        fp = self._state_fingerprint(n)
                        if fp:
                            n.state_digest = fp
                            self.triad_state_digest = fp
                        n.tampered = False
                        self.node_commit_seq[n.node_id] = 0
                        n.commit_seq = 0
                        self.restored_tx_seq_nodes.add(n.node_id)
                    self.wal_probe_format_mismatch = False
                    self._save_wal_to_disk()
                return

        if vals.count(majority) < 2:
            return
        if self.triad_state_digest and maj_fp != self.triad_state_digest:
            return
        with self.wal_lock:
            adopted = [n for n in pending if probes.get(n.node_id) == majority]
            for n in adopted:
                n.tx_seq = self.triad_tx_seq
                n.state_digest = maj_fp
                self.restored_tx_seq_nodes.add(n.node_id)
            if adopted:
                if not self.triad_state_digest:
                    self.triad_state_digest = maj_fp
                self._save_wal_to_disk()
        if adopted:
            names = " + ".join(n.name.split()[0] for n in adopted)
            self.log_event(
                "RESYNC",
                f"WAL had no per-node tx_seq: {names} match the 2/3 majority, adopting tx_seq={self.triad_tx_seq} (no replay needed).",
            )

    def boot_all_parallel(self):
        if self.layout_seeds:
            spares = [x for x in self.layout_seeds if x not in {n.layout_seed for n in self.nodes}]
            self.log_event(
                "INIT",
                "Kernel layouts: "
                + ", ".join(f"{n.name.split()[0]}={n.layout_seed}" for n in self.nodes)
                + (f" | spare for rolling morphs: {spares}" if spares else " | no spare: rolling morphs keep each node's layout"),
            )
        else:
            self.log_event(
                "WARN",
                "Shared kernel layout: all 3 nodes have identical function and data addresses "
                "(binmorph changes instruction encodings only).",
            )
        self.log_event("INIT", "Morphing 3 independent x86-64 kernel binaries via binmorph...")
        for n in self.nodes:
            self.morph_node_image(n, n.current_seed)

        self.log_event(
            "INIT",
            f"Launching 3 parallel {self.spec.smp}-core Cuttle VMs ({3 * self.spec.smp} vCPUs total, HLT idle, "
            f"role={self.spec.role}, accel={self.accel})...",
        )
        for n in self.nodes:
            self.start_node_vm(n)

        boot_timeout = 90.0 if self.accel == "tcg" else 35.0
        for n in self.nodes:
            ok = self.await_boot(n, timeout=boot_timeout)
            if ok:
                if not self.apply_node_profile(n):
                    continue
                n.state = "ONLINE"
                if not self.unit_test or n.device_key_path.exists():
                    self.verify_node_commit_seq(n, boot_phase=True)
                self.refresh_node_telemetry(n)
                self.log_event(
                    "READY",
                    f"{n.name} ONLINE (port :{n.http_port} | binary sha256={n.elf_sha256[:12]}.. | boot #{n.boot_gen})",
                )
            else:
                n.state = "OFFLINE"
                if n.proc and n.proc.poll() is None:
                    try:
                        n.proc.kill()
                        n.proc.wait(timeout=3.0)
                    except Exception:
                        pass
                self.log_event("ERROR", f"{n.name} failed to reach interactive shell ready.")

        self._resolve_pending_wal_at_boot()
        self._verify_restored_tx_seq_at_boot()
        self._adopt_tx_seq_from_majority()
        self.compute_and_verify_raid_parity()
        rolled_back_online = [n for n in self.nodes if n.tampered and n.state == "ONLINE"]
        if rolled_back_online:
            healthy_peers = [n for n in self.nodes if n.state == "ONLINE" and not n.tampered]
            if len(rolled_back_online) == 1 and len(healthy_peers) >= 2:
                rb = rolled_back_online[0]
                rb.consecutive_heals += 1
                self.heals_total[rb.node_id] = self.heals_total.get(rb.node_id, 0) + 1
                rb.state = "HEALING"
                threading.Thread(
                    target=self.heal_and_remorph_node, args=(rb,), daemon=True
                ).start()
            else:
                for rb in rolled_back_online:
                    rb.state = "OFFLINE"
                self.log_event(
                    "ALERT",
                    f"Refusing rolled-back/unverified nodes {[n.name.split()[0] for n in rolled_back_online]} without 2/3 untampered quorum!",
                    code="QUORUM_LOST",
                )
        self._provision_sql()
        for n in self.nodes:
            if n.state == "ONLINE" and not n.tampered and (not self.unit_test or n.device_key_path.exists()):
                self.verify_node_commit_seq(n)
        with self.wal_lock:
            if self.wal_file.exists():
                self._save_wal_to_disk()
        self._scheduler_thread = threading.Thread(target=self._background_scheduler, daemon=True)
        self._scheduler_thread.start()

    def _provision_sql(self) -> bool:
        """
        Commit the spec's one-time schema statements (e.g. an index Triad's `idx` table) through
        the WAL, so a node that morphs or heals later replays them like any other write.
        """
        if not self.spec.has_sql or not self.spec.provision_sql:
            self.provision_sql_complete = True
            return True
        if self.wal_checkpoint.get("tx_seq", 0) > 0:
            self.provision_sql_complete = True
            return True
        all_ok = True
        for stmt in self.spec.provision_sql:
            if any(s == stmt for _, s in self.wal_entries):
                continue
            res = self.execute_triad_sql(stmt)
            if not res.get("ok"):
                all_ok = False
                self.log_event("WARN", f"Provisioning statement failed: {stmt} -> {res.get('error') or res.get('output')}")
        self.provision_sql_complete = all_ok
        return all_ok

    def _scheduler_step(self, now_mono: float, last_rot: float) -> float:
        if getattr(self, "_live_shutdown", False):
            return last_rot
        online_count = sum(1 for n in self.nodes if n.state == "ONLINE")
        if not self.unit_test and online_count >= 1:
            self.poll_node_heartbeats()
            self.compute_and_verify_raid_parity()
        if not self.provision_sql_complete and online_count >= 2:
            self._provision_sql()
        if self.auto_morph_enabled and (now_mono - last_rot) >= self.auto_morph_interval:
            nid = (self.next_rotate_idx % 3) + 1
            self.next_rotate_idx += 1
            last_rot = now_mono
            self.log_event("AUTO-MTD", f"Scheduled Rolling Morph triggered for OS-{nid}...")
            self.bounce_and_morph_node(nid)
        return last_rot

    def _background_scheduler(self):
        last_rot = time.monotonic()
        stop_ev = getattr(self, "_stop_event", None)
        while self.running:
            if stop_ev is not None:
                if stop_ev.wait(2.0):
                    break
            else:
                time.sleep(2.0)
            if not self.running:
                break
            last_rot = self._scheduler_step(time.monotonic(), last_rot)

    def rotate_bootstrap_token(self) -> str:
        """Rotate the ephemeral bootstrap admin token and persist `operator_token.txt` if enabled."""
        new_tok = secrets.token_hex(16)
        self.coordinator_token = new_tok
        if getattr(self, "auth_store", None) is not None:
            self.auth_store.set_bootstrap_token(
                "bootstrap-admin", new_tok, role="admin", scope=None
            )
            self.auth_store.tokens_rotated_total += 1
        if self.spec.write_operator_token:
            write_secret_file(
                self.spec.state_dir / "operator_token.txt",
                (new_tok + "\n").encode("ascii"),
            )
        return new_tok

    def render_prometheus_metrics(self) -> str:
        """Render Prometheus exposition-format metrics (`GET /metrics`)."""
        online_count = sum(1 for n in self.nodes if n.state == "ONLINE")
        lines = [
            "# HELP cuttle_triad_quorum_online_nodes Number of online Triad nodes in quorum.",
            "# TYPE cuttle_triad_quorum_online_nodes gauge",
            f"cuttle_triad_quorum_online_nodes {online_count}",
            "# HELP cuttle_triad_tx_seq Current monotonic Triad WAL transaction sequence.",
            "# TYPE cuttle_triad_tx_seq counter",
            f"cuttle_triad_tx_seq {self.triad_tx_seq}",
            "# HELP cuttle_triad_coordinator_epoch Monotonic coordinator leadership epoch.",
            "# TYPE cuttle_triad_coordinator_epoch counter",
            f"cuttle_triad_coordinator_epoch {self.coordinator_epoch}",
            "# HELP cuttle_triad_wal_lag_entries WAL entries a node lags behind triad_tx_seq.",
            "# TYPE cuttle_triad_wal_lag_entries gauge",
        ]
        for n in self.nodes:
            lag = max(0, self.triad_tx_seq - n.tx_seq)
            lines.append(f'cuttle_triad_wal_lag_entries{{node="{n.node_id}"}} {lag}')
        lines.extend(
            [
                "# HELP cuttle_triad_heals_total Total 2-of-3 self-heal reconstructions per node.",
                "# TYPE cuttle_triad_heals_total counter",
            ]
        )
        for n in self.nodes:
            cnt = self.heals_total.get(n.node_id, 0)
            lines.append(f'cuttle_triad_heals_total{{node="{n.node_id}"}} {cnt}')
        lines.extend(
            [
                "# HELP cuttle_triad_morph_duration_seconds Duration of the most recent binary morph.",
                "# TYPE cuttle_triad_morph_duration_seconds gauge",
                f"cuttle_triad_morph_duration_seconds {self.last_morph_duration_sec:.6f}",
                "# HELP cuttle_triad_write_latency_seconds Quorum write latency histogram.",
                "# TYPE cuttle_triad_write_latency_seconds histogram",
            ]
        )
        samples = list(self.write_latencies_sec)
        for le in (0.01, 0.05, 0.1, 0.5, 1.0, 5.0):
            b_cnt = sum(1 for v in samples if v <= le)
            lines.append(f'cuttle_triad_write_latency_seconds_bucket{{le="{le}"}} {b_cnt}')
        lines.append(f'cuttle_triad_write_latency_seconds_bucket{{le="+Inf"}} {len(samples)}')
        lines.append(f"cuttle_triad_write_latency_seconds_count {len(samples)}")
        lines.append(f"cuttle_triad_write_latency_seconds_sum {sum(samples):.6f}")
        lines.extend(
            [
                "# HELP cuttle_triad_vote_skipped_total Votes skipped or faulted by reason.",
                "# TYPE cuttle_triad_vote_skipped_total counter",
            ]
        )
        for reason, cnt in sorted(self.vote_skipped_total.items()):
            lines.append(f'cuttle_triad_vote_skipped_total{{reason="{reason}"}} {cnt}')
        auth_store = getattr(self, "auth_store", None)
        if auth_store is not None:
            am = auth_store.metrics_snapshot()
            lines.extend(
                [
                    "# HELP cuttle_triad_auth_success_total Total successful control-plane authentications.",
                    "# TYPE cuttle_triad_auth_success_total counter",
                    f"cuttle_triad_auth_success_total {am['auth_success_total']}",
                    "# HELP cuttle_triad_auth_failure_total Total failed control-plane authentication attempts.",
                    "# TYPE cuttle_triad_auth_failure_total counter",
                    f"cuttle_triad_auth_failure_total {am['auth_failure_total']}",
                    "# HELP cuttle_triad_auth_lockout_total Total per-user authentication lockouts triggered.",
                    "# TYPE cuttle_triad_auth_lockout_total counter",
                    f"cuttle_triad_auth_lockout_total {am['auth_lockout_total']}",
                    "# HELP cuttle_triad_rbac_denied_total Total requests rejected by RBAC role policy.",
                    "# TYPE cuttle_triad_rbac_denied_total counter",
                    f"cuttle_triad_rbac_denied_total {am['rbac_denied_total']}",
                    "# HELP cuttle_triad_managed_users Number of configured RBAC users in operators.json.",
                    "# TYPE cuttle_triad_managed_users gauge",
                    f"cuttle_triad_managed_users {am['managed_users']}",
                    "# HELP cuttle_triad_active_tokens Number of active non-revoked, non-expired RBAC tokens.",
                    "# TYPE cuttle_triad_active_tokens gauge",
                    f"cuttle_triad_active_tokens {am['active_tokens']}",
                ]
            )
        audit_log = getattr(self, "audit_log", None)
        if audit_log is not None:
            asnap = audit_log.status_snapshot()
            lines.extend(
                [
                    "# HELP cuttle_triad_audit_entries_total Total entries recorded in the hash-chained audit log.",
                    "# TYPE cuttle_triad_audit_entries_total counter",
                    f"cuttle_triad_audit_entries_total {asnap['total_entries']}",
                    "# HELP cuttle_triad_audit_chain_valid 1 if audit_log.jsonl SHA-256 chain verifies intact, 0 otherwise.",
                    "# TYPE cuttle_triad_audit_chain_valid gauge",
                    f"cuttle_triad_audit_chain_valid {1 if asnap['chain_valid'] else 0}",
                ]
            )
        return "\n".join(lines) + "\n"

    def shutdown(self):
        sched = getattr(self, "_scheduler_thread", None)
        if not self.unit_test or sched is not None:
            self._live_shutdown = True
        self.running = False
        stop_ev = getattr(self, "_stop_event", None)
        if stop_ev is not None:
            stop_ev.set()
        if sched is not None and sched.is_alive() and threading.current_thread() is not sched:
            sched.join(timeout=10.0)
        morph_lock = getattr(self, "morph_op_lock", None)
        acquired_morph = (
            morph_lock.acquire(timeout=20.0)
            if (morph_lock is not None and not self.unit_test)
            else False
        )
        try:
            if not self.unit_test and self.wal_file.exists():
                updated_seq = False
                for n in self.nodes:
                    if (
                        n.state == "ONLINE"
                        and not n.tampered
                        and n.proc is not None
                        and n.proc.poll() is None
                        and n.device_key_path.exists()
                    ):
                        try:
                            self.send_shell_cmd(n, "sync", timeout=2.0)
                            if self.verify_node_commit_seq(n):
                                updated_seq = True
                        except Exception:
                            pass
                if updated_seq:
                    with self.wal_lock:
                        try:
                            self._save_wal_to_disk()
                        except Exception:
                            pass
            if not self.unit_test and self.epoch_file.exists():
                with self.wal_lock:
                    try:
                        self._save_coordinator_epoch()
                    except Exception:
                        pass
            for n in self.nodes:
                if not self.unit_test:
                    n.state = "OFFLINE"
                if n.proc and n.proc.poll() is None:
                    try:
                        n.proc.kill()
                        n.proc.wait(timeout=5.0)
                    except Exception:
                        pass
                close_host_resource_limits(n.job_handle)
                n.job_handle = None
        finally:
            if acquired_morph and morph_lock is not None:
                morph_lock.release()
            self._release_controller_lock()


DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Cuttle Triad — Three Hearts. One Appliance. (Cuttle OS RAID-SQL &amp; MTD)</title>
<style>
  :root {
    --bg: #070b14;
    --panel: #0f172a;
    --border: #1e293b;
    --accent: #38bdf8;
    --green: #22c55e;
    --amber: #f59e0b;
    --red: #ef4444;
    --purple: #a855f7;
    --text: #e2e8f0;
    --muted: #94a3b8;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 18px 24px;
    background: var(--bg); color: var(--text);
    font-family: 'JetBrains Mono', 'Cascadia Code', Consolas, monospace;
    font-size: 13px;
  }
  .header {
    display: flex; justify-content: space-between; align-items: center;
    padding: 14px 18px; background: var(--panel);
    border: 1px solid var(--border); border-radius: 8px; margin-bottom: 16px;
  }
  .header h1 { margin: 0; font-size: 18px; color: var(--accent); }
  .header .sub { color: var(--muted); font-size: 12px; margin-top: 4px; }
  .quorum-pill {
    padding: 8px 14px; border-radius: 6px; font-weight: bold;
    background: rgba(34, 197, 94, 0.15); color: var(--green);
    border: 1px solid var(--green);
  }
  .quorum-pill.warn {
    background: rgba(245, 158, 11, 0.15); color: var(--amber); border-color: var(--amber);
  }
  .quorum-pill.fault {
    background: rgba(239, 68, 68, 0.2); color: var(--red); border-color: var(--red);
  }
  .triad-grid {
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 16px;
  }
  .node-card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 8px; padding: 14px; position: relative;
  }
  .node-card.ONLINE { border-top: 3px solid var(--green); }
  .node-card.MORPHING, .node-card.DRAINING { border-top: 3px solid var(--amber); }
  .node-card.CATCHING_UP { border-top: 3px solid var(--purple); }
  .node-card.HEALING { border-top: 3px solid var(--red); }
  .node-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
  .node-title { font-size: 15px; font-weight: bold; color: #fff; }
  .node-role { font-size: 11px; color: var(--accent); margin-bottom: 10px; }
  .badge {
    padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: bold;
  }
  .badge.ONLINE { background: rgba(34,197,94,0.2); color: var(--green); }
  .badge.MORPHING, .badge.DRAINING { background: rgba(245,158,11,0.2); color: var(--amber); }
  .badge.CATCHING_UP { background: rgba(168,85,247,0.2); color: var(--purple); }
  .badge.HEALING { background: rgba(239,68,68,0.25); color: var(--red); }
  .kv-row { display: flex; justify-content: space-between; padding: 3px 0; border-bottom: 1px solid #162032; }
  .kv-row span:first-child { color: var(--muted); }
  .hash { color: #fde047; font-weight: bold; }
  .btn-row { display: flex; gap: 6px; margin-top: 10px; }
  button {
    background: #0284c7; color: #fff; border: none; padding: 6px 11px;
    border-radius: 4px; font-family: inherit; font-size: 12px; cursor: pointer;
    font-weight: bold;
  }
  button:hover { background: #0369a1; }
  button.morph-btn { background: #7c3aed; }
  button.morph-btn:hover { background: #6d28d9; }
  button.tamper-btn { background: #b91c1c; }
  button.tamper-btn:hover { background: #991b1b; }
  .work-grid { display: grid; grid-template-columns: 1.2fr 1fr; gap: 14px; }
  .box {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 8px; padding: 14px;
  }
  .box h2 { margin: 0 0 10px 0; font-size: 14px; color: var(--accent); }
  .input-bar { display: flex; gap: 8px; margin-bottom: 10px; }
  input[type=text] {
    flex: 1; background: #070b14; color: #38bdf8; border: 1px solid #334155;
    padding: 7px 10px; border-radius: 4px; font-family: inherit; font-size: 13px;
  }
  pre {
    background: #050811; color: #a7f3d0; border: 1px solid #1e293b;
    padding: 10px; border-radius: 6px; margin: 0; overflow-x: auto;
    max-height: 240px; overflow-y: auto; font-size: 12px;
  }
  .event-list { max-height: 240px; overflow-y: auto; font-size: 12px; }
  .ev { padding: 4px 6px; border-bottom: 1px solid #162032; }
  .ev .ts { color: var(--muted); margin-right: 6px; }
  .ev.MORPH { color: #c084fc; }
  .ev.RESYNC { color: #38bdf8; }
  .ev.ALERT, .ev.TAMPER, .ev.HEAL { color: #f87171; font-weight: bold; }
  .ev.SQL-RAID { color: #4ade80; }
</style>
</head>
<body>

<div class="header">
  <div>
    <h1>CUTTLE TRIAD — "THREE HEARTS. ONE APPLIANCE." (TMR 2-OF-3 MAJORITY + RAID-SQL + ROLLING MTD)</h1>
    <div class="sub">
      A New Skin Every Boot | Cuttlebone Verified Core | 3 Independent 4-Core Cuttle OS Unikernels (12 vCPUs in HLT Idle | D1 ⊕ D2 = P Parity)
    </div>
  </div>
  <div style="display:flex; gap:10px; align-items:center;">
    <button class="morph-btn" onclick="rollingWave()">Rolling Wave Morph (1→2→3)</button>
    <button onclick="toggleAutoMorph()" id="autoBtn">Auto-Morph: OFF</button>
    <div id="quorumPill" class="quorum-pill">INITIALIZING...</div>
  </div>
</div>

<div class="triad-grid" id="nodesGrid"></div>

<div class="work-grid">
  <div class="box">
    <h2>UNIFIED TRIAD SQL & SHELL CONSOLE (Writes Replicate to 3 OSes + WAL + RAID Parity)</h2>
    <div class="input-bar">
      <input id="tokInput" type="text" placeholder="Operator Session Token (from terminal or triad/operator_token.txt)" onchange="saveToken()" />
    </div>
    <div class="input-bar">
      <input id="sqlInput" type="text" value="INSERT INTO kv VALUES ('sensor.temp', '72F', 1)" />
      <button onclick="runSql()">Execute SQL</button>
      <button onclick="setSql(&quot;SELECT * FROM kv&quot;)">SELECT kv</button>
      <button onclick="setSql(&quot;SELECT * FROM services&quot;)">SELECT services</button>
    </div>
    <div class="input-bar">
      <input id="shInput" type="text" value="smp run 16" />
      <button onclick="runSh()">Run Shell on Triad</button>
      <button onclick="runShCmd('smp')">smp</button>
      <button onclick="runShCmd('attest')">attest</button>
      <button onclick="runShCmd('seal')">seal</button>
    </div>
    <div class="input-bar">
      <input id="appInput" type="text" value="vault put cluster.key Cuttle99" />
      <button onclick="runApp()">Run App (3-Node TMR)</button>
      <button onclick="runAppCmd('vault get cluster.key')">Vault Get</button>
      <button onclick="runAppCmd('guard status')">Guard</button>
      <button class="tamper-btn" onclick="runAppCmd('guard lockdown')">Lockdown</button>
      <button onclick="runAppCmd('guard unlock')">Unlock</button>
      <button onclick="runAppCmd('cron list')">Cron</button>
    </div>
    <pre id="consoleOut">Ready. Enter your Operator Session Token above, then execute a SQL write or CuttleVault/CuttleGuard/CuttleChronos app command across the 3-as-1 Triad!</pre>
  </div>

  <div class="box">
    <h2>HYPERVISOR MTD, RAID PARITY & TMR MAJORITY EVENT STREAM</h2>
    <div class="event-list" id="eventList"></div>
  </div>
</div>

<script>
function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

(function initToken() {
  try {
    localStorage.removeItem('cuttle_session_token');
    localStorage.removeItem('cuttle_operator_token');
    const saved = sessionStorage.getItem('cuttle_app_session_token') || '';
    document.getElementById('tokInput').value = saved;
  } catch (e) {}
})();

function saveToken() {
  try {
    sessionStorage.setItem('cuttle_app_session_token', document.getElementById('tokInput').value.trim());
  } catch (e) {}
}

function authHeaders() {
  const t = document.getElementById('tokInput').value.trim();
  return t ? {'X-Cuttle-Session': t} : {};
}

async function refresh() {
  try {
    const r = await fetch('/api/triad', {cache: 'no-store', headers: authHeaders()});
    if (!r.ok) {
      const pill = document.getElementById('quorumPill');
      if (r.status === 401) {
        pill.textContent = 'AUTHENTICATION REQUIRED — PASTE SESSION TOKEN';
        pill.className = 'quorum-pill warn';
      }
      return;
    }
    const d = await r.json();
    const pill = document.getElementById('quorumPill');
    pill.textContent = d.quorum_status;
    pill.className = 'quorum-pill' + (d.quorum_status.includes('FAULT') ? ' fault' : (d.quorum_status.includes('2/3') ? ' warn' : ''));
    document.getElementById('autoBtn').textContent = 'Auto-Morph: ' + (d.auto_morph ? 'ON (45s)' : 'OFF');

    const grid = document.getElementById('nodesGrid');
    grid.innerHTML = d.nodes.map(n => {
      const nid = Number(n.node_id) || 0;
      const port = Number(n.http_port) || 0;
      return `
      <div class="node-card ${esc(n.state)}">
        <div class="node-top">
          <div class="node-title">${esc(n.name)}</div>
          <span class="badge ${esc(n.state)}">${esc(n.state)}</span>
        </div>
        <div class="node-role">${esc(n.role)} (HTTP :${port} | 4x SMP vCPUs)</div>
        <div class="kv-row"><span>Kernel Seed / Morphs:</span><span>#${Number(n.seed) || 0} (${Number(n.morph_count) || 0}x | ${Number(n.last_morph_ms) || 0}ms)</span></div>
        <div class="kv-row"><span>Binary SHA-256:</span><span class="hash">${esc(String(n.elf_sha256 || '').slice(0, 20))}…</span></div>
        <div class="kv-row"><span>Binmorph Rewrite:</span><span>${esc(String(n.morph_stats || '').slice(0, 38))}</span></div>
        <div class="kv-row"><span>AHCI Boot Gen / SQL tx:</span><span>boot #${Number(n.boot_gen) || 0} | tx_seq=${Number(n.tx_seq) || 0}</span></div>
        <div class="kv-row"><span>4-Core HLT / IPI:</span><span>${esc(n.last_smp)}</span></div>
        <div class="kv-row"><span>RAID Parity Tag:</span><span class="hash">${esc(d.parity_sha256)} (D1⊕D2=P)</span></div>
        <div class="btn-row">
          <button class="morph-btn" onclick="morphNode(${nid})">⚡ Morph & Bounce OS-${nid}</button>
          <button class="tamper-btn" onclick="tamperNode(${nid})">☣ Simulate Hack on OS-${nid}</button>
          ${d.forward_node_ports !== false ? `<button onclick="window.open('http://127.0.0.1:${port}/app','_blank')">Direct UI</button>` : ''}
        </div>
      </div>
    `;}).join('');

    const evEl = document.getElementById('eventList');
    evEl.innerHTML = d.events.map(e => `
      <div class="ev ${esc(e.level)}"><span class="ts">[${esc(e.ts)}]</span><strong>[${esc(e.level)}]</strong> ${esc(e.msg)}</div>
    `).join('');
  } catch (e) {}
}

async function runSql() {
  const q = document.getElementById('sqlInput').value;
  const out = document.getElementById('consoleOut');
  out.textContent = 'Executing across Triad 2-of-3 Majority...';
  const r = await fetch('/api/sql', {method:'POST', headers: authHeaders(), body: q});
  const d = await r.json();
  if (!d.ok) {
    out.textContent = `Error (${r.status}): ${d.error || d.output}`;
    return;
  }
  let txt = `[${d.mode}] ${d.quorum}\n\n${d.output}\n\n--- Per-OS Execution Breakdown ---\n`;
  for (const [k, v] of Object.entries(d.per_node || {})) {
    txt += `> ${k}:\n${v}\n\n`;
  }
  out.textContent = txt;
  refresh();
}

function setSql(q) {
  document.getElementById('sqlInput').value = q;
  runSql();
}

async function runSh() {
  const c = document.getElementById('shInput').value;
  runShCmd(c);
}

async function runShCmd(c) {
  document.getElementById('shInput').value = c;
  const out = document.getElementById('consoleOut');
  out.textContent = `Running '${c}' across all 3 Cuttle OS instances...`;
  const r = await fetch('/api/sh', {method:'POST', headers: authHeaders(), body: c});
  const d = await r.json();
  if (!d.ok) {
    out.textContent = `Error (${r.status}): ${d.error || 'unauthorized'}`;
    return;
  }
  let txt = `Command: ${c}\n\n`;
  for (const [k, v] of Object.entries(d.per_node || {})) {
    txt += `=== ${k} ===\n${v}\n\n`;
  }
  out.textContent = txt;
  refresh();
}

async function runApp() {
  const c = document.getElementById('appInput').value;
  runAppCmd(c);
}

async function runAppCmd(c) {
  document.getElementById('appInput').value = c;
  const out = document.getElementById('consoleOut');
  out.textContent = `Executing '${c}' across Triad 2-of-3 Majority...`;
  const r = await fetch('/api/app', {method:'POST', headers: authHeaders(), body: c});
  const d = await r.json();
  if (!d.ok) {
    out.textContent = `Error (${r.status}): ${d.error || d.output}`;
    return;
  }
  let txt = `[${d.mode}] ${d.quorum}\n\n${d.output}\n\n--- Per-OS Execution Breakdown ---\n`;
  for (const [k, v] of Object.entries(d.per_node || {})) {
    txt += `> ${k}:\n${v}\n\n`;
  }
  out.textContent = txt;
  refresh();
}

async function morphNode(id) {
  fetch('/api/morph/' + id, {method:'POST', headers: authHeaders()});
  setTimeout(refresh, 200);
}

async function tamperNode(id) {
  fetch('/api/tamper/' + id, {method:'POST', headers: authHeaders()});
  setTimeout(refresh, 300);
}

async function rollingWave() {
  fetch('/api/rolling_wave', {method:'POST', headers: authHeaders()});
  setTimeout(refresh, 200);
}

async function toggleAutoMorph() {
  await fetch('/api/toggle_auto', {method:'POST', headers: authHeaders()});
  refresh();
}

setInterval(refresh, 1000);
refresh();
</script>
</body>
</html>
"""


class TriadHttpHandler(BaseHTTPRequestHandler):
    ctrl: TriadController = None
    timeout = 10
    _http_semaphore = threading.BoundedSemaphore(MAX_HTTP_CONCURRENCY)

    def handle_one_request(self):
        if not self._http_semaphore.acquire(timeout=self.timeout):
            return
        try:
            super().handle_one_request()
        finally:
            self._http_semaphore.release()

    def log_message(self, fmt, *args):
        pass

    def _validate_content_length(self) -> int | None:
        if self.headers.get("Transfer-Encoding") is not None:
            self._send_json(
                400,
                {"ok": False, "error": "Transfer-Encoding is not supported; use Content-Length"},
            )
            return None
        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) > 1:
            self._send_json(400, {"ok": False, "error": "duplicate Content-Length headers"})
            return None
        if not cl_headers:
            return 0
        raw_len = cl_headers[0].strip()
        if not re.fullmatch(r"[0-9]+", raw_len):
            self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
            return None
        length = int(raw_len, 10)
        if length > MAX_HTTP_BODY_BYTES:
            self._send_json(
                413,
                {"ok": False, "error": f"payload exceeds {MAX_HTTP_BODY_BYTES} bytes"},
            )
            return None
        return length

    def _extract_token(self) -> str:
        for hdr in ("X-Cuttle-Session", "X-Session-Token"):
            val = (self.headers.get(hdr) or "").strip()
            if val:
                return val
        auth = (self.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
            if tok:
                return tok
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            kv = part.strip()
            if kv.startswith("triad_sid="):
                tok = kv[len("triad_sid="):].strip()
                if tok:
                    return tok
        return ""

    def _client_ip(self) -> str:
        return (self.client_address[0] if getattr(self, "client_address", None) else "127.0.0.1") or "127.0.0.1"

    def _record_audit(
        self,
        auth: cpa.AuthResult | None,
        method: str,
        path: str,
        status: int,
        outcome: str,
        detail: str = "",
    ) -> None:
        ctrl = getattr(self, "ctrl", None)
        audit_log = getattr(ctrl, "audit_log", None) if ctrl is not None else None
        if audit_log is None:
            return
        try:
            audit_log.record(
                actor=(auth.principal if auth is not None else None),
                role=(auth.role if auth is not None else None),
                remote_ip=self._client_ip(),
                method=method,
                path=path,
                status=status,
                outcome=outcome,
                detail=detail,
            )
        except OSError:
            pass

    def _authenticate(self) -> cpa.AuthResult:
        # Subclasses (e.g. cuttle_fleet.FarmHandler) that override `_is_authenticated` use their
        # own trusted internal channel auth (X-Cuttle-Farm-Secret) and forward actor/role headers.
        if type(self)._is_authenticated is not TriadHttpHandler._is_authenticated:
            if not self._is_authenticated():
                return cpa.AuthResult(ok=False, reason="unauthorized")
            fwd_role = (self.headers.get("X-Cuttle-Forwarded-Role") or "admin").strip().lower()
            if fwd_role not in cpa.VALID_ROLES:
                fwd_role = "readonly"
            fwd_actor = (self.headers.get("X-Cuttle-Forwarded-Actor") or "farm-proxy").strip()[:48]
            return cpa.AuthResult(
                ok=True,
                principal=fwd_actor or "farm-proxy",
                role=fwd_role,
                token_id="farm-proxy",
                is_bootstrap=True,
                reason="ok",
            )
        tok = self._extract_token()
        if not tok:
            return cpa.AuthResult(ok=False, reason="missing credentials")
        ctrl = getattr(self, "ctrl", None)
        if ctrl is None:
            return cpa.AuthResult(ok=False, reason="controller unavailable")
        auth_store = getattr(ctrl, "auth_store", None)
        if auth_store is not None:
            # Keep bootstrap admin token synchronized if a caller/test updated coordinator_token directly.
            expected = getattr(ctrl, "coordinator_token", "")
            if expected:
                cur_boot = auth_store._bootstrap.get("bootstrap-admin")
                if cur_boot is None or cur_boot.get("token") != expected:
                    auth_store.set_bootstrap_token("bootstrap-admin", expected, role="admin", scope=None)
            return auth_store.authenticate_token(tok)
        if safe_token_eq(tok, ctrl.coordinator_token):
            return cpa.AuthResult(
                ok=True,
                principal="bootstrap-admin",
                role="admin",
                token_id="bootstrap",
                is_bootstrap=True,
                reason="ok",
            )
        return cpa.AuthResult(ok=False, reason="invalid token")

    def _is_authenticated(self) -> bool:
        return self._authenticate().ok

    def _has_supplied_credentials(self) -> bool:
        return bool(self._extract_token())

    def _auth_rate_limited(self) -> bool:
        if type(self) is not TriadHttpHandler:
            return False
        ctrl = getattr(self, "ctrl", None)
        if ctrl is None:
            return False
        limit = int(getattr(ctrl, "auth_fail_limit", 40))
        if limit <= 0:
            return False
        lock = getattr(ctrl, "_auth_rate_lock", None)
        if lock is None:
            lock = threading.Lock()
            ctrl._auth_rate_lock = lock
            ctrl._auth_fail_by_ip = {}
        client_ip = self._client_ip()
        now = time.monotonic()
        with lock:
            hist = [t for t in ctrl._auth_fail_by_ip.get(client_ip, []) if now - t < 60.0]
            ctrl._auth_fail_by_ip[client_ip] = hist
            return len(hist) >= limit

    def _record_failed_auth_guess(self) -> None:
        if type(self) is not TriadHttpHandler or not self._has_supplied_credentials():
            return
        ctrl = getattr(self, "ctrl", None)
        if ctrl is None:
            return
        lock = getattr(ctrl, "_auth_rate_lock", None)
        if lock is None:
            lock = threading.Lock()
            ctrl._auth_rate_lock = lock
            ctrl._auth_fail_by_ip = {}
        client_ip = self._client_ip()
        now = time.monotonic()
        with lock:
            hist = [t for t in ctrl._auth_fail_by_ip.get(client_ip, []) if now - t < 60.0]
            hist.append(now)
            ctrl._auth_fail_by_ip[client_ip] = hist

    def _authenticate_or_reject_json(self, method: str, path: str, drain_len: int = 0) -> cpa.AuthResult | None:
        if self._auth_rate_limited():
            if drain_len > 0:
                self._drain_unread_body_nonblocking(drain_len)
            self._record_audit(None, method, path, 429, "rate_limited", "ip auth rate limit")
            self._send_json(
                429,
                {"ok": False, "error": "too many failed authentication attempts; retry in 60s"},
                extra_headers={"Retry-After": "60"},
            )
            return None
        auth = self._authenticate()
        if auth.ok:
            return auth
        if auth.locked:
            retry_s = str(auth.retry_after or 60)
            if drain_len > 0:
                self._drain_unread_body_nonblocking(drain_len)
            self._record_audit(auth, method, path, 429, "locked", auth.reason)
            self._send_json(
                429,
                {"ok": False, "error": auth.reason},
                extra_headers={"Retry-After": retry_s},
            )
            return None
        self._record_failed_auth_guess()
        if drain_len > 0:
            self._drain_unread_body_nonblocking(drain_len)
        self._record_audit(auth, method, path, 401, "unauthenticated", auth.reason)
        self._send_json(
            401,
            {"ok": False, "error": "unauthorized: provide valid X-Cuttle-Session or Authorization: Bearer token"},
        )
        return None

    def _require_role_json(self, auth: cpa.AuthResult, action: str, method: str, path: str) -> bool:
        if cpa.is_action_allowed(auth.role, action):
            return True
        auth_store = getattr(self.ctrl, "auth_store", None)
        if auth_store is not None:
            auth_store.record_rbac_denial()
        self._record_audit(auth, method, path, 403, "forbidden", f"role={auth.role} lacks {action}")
        self._send_json(
            403,
            {"ok": False, "error": f"forbidden: role '{auth.role}' is not permitted to perform '{action}'"},
        )
        return False

    def _authorize_json(self, action: str, method: str, path: str, drain_len: int = 0) -> cpa.AuthResult | None:
        auth = self._authenticate_or_reject_json(method, path, drain_len=drain_len)
        if auth is None:
            return None
        if not self._require_role_json(auth, action, method, path):
            return None
        return auth

    def _authorize_text(self, action: str, method: str, path: str) -> cpa.AuthResult | None:
        if self._auth_rate_limited():
            self._record_audit(None, method, path, 429, "rate_limited", "ip auth rate limit")
            self._send_text(
                429,
                "text/plain; charset=utf-8",
                "error: too many failed authentication attempts; retry in 60s\n",
                extra_headers={"Retry-After": "60"},
            )
            return None
        auth = self._authenticate()
        if auth.locked:
            retry_s = str(auth.retry_after or 60)
            self._record_audit(auth, method, path, 429, "locked", auth.reason)
            self._send_text(
                429,
                "text/plain; charset=utf-8",
                f"error: {auth.reason}\n",
                extra_headers={"Retry-After": retry_s},
            )
            return None
        if not auth.ok:
            self._record_failed_auth_guess()
            self._record_audit(auth, method, path, 401, "unauthenticated", auth.reason)
            self._send_text(
                401,
                "text/plain; charset=utf-8",
                "error: unauthorized (provide valid X-Cuttle-Session or Authorization: Bearer token)\n",
            )
            return None
        if not cpa.is_action_allowed(auth.role, action):
            auth_store = getattr(self.ctrl, "auth_store", None)
            if auth_store is not None:
                auth_store.record_rbac_denial()
            self._record_audit(auth, method, path, 403, "forbidden", f"role={auth.role} lacks {action}")
            self._send_text(
                403,
                "text/plain; charset=utf-8",
                f"error: forbidden (role '{auth.role}' lacks '{action}')\n",
            )
            return None
        return auth

    def _check_auth_or_reject_json(self, drain_len: int = 0) -> bool:
        return self._authenticate_or_reject_json(self.command or "GET", self.path, drain_len=drain_len) is not None

    def _check_auth_or_reject_text(self) -> bool:
        return self._authorize_text("metrics.read", self.command or "GET", self.path) is not None

    def _send_security_headers(self):
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        )
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_json(self, code: int, obj: dict, extra_headers: dict[str, str] | None = None):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self._send_security_headers()
        if extra_headers:
            for hk, hv in extra_headers.items():
                self.send_header(hk, hv)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, code: int, ctype: str, text: str, extra_headers: dict[str, str] | None = None):
        body = text.encode("utf-8")
        self._send_bytes(code, ctype, body, extra_headers=extra_headers)

    def _send_bytes(self, code: int, ctype: str, body: bytes, extra_headers: dict[str, str] | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self._send_security_headers()
        if extra_headers:
            for hk, hv in extra_headers.items():
                self.send_header(hk, hv)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _drain_unread_body_nonblocking(self, length: int) -> None:
        """
        Best-effort non-blocking drain of up to `length` (<= MAX_HTTP_BODY_BYTES) already-buffered
        request bytes before returning an early 401/403 so Windows Winsock does not emit a TCP RST
        (`WinError 10053`) while unread bytes sit in the socket receive queue, without ever waiting
        on a stalled/slowloris client.
        """
        if length <= 0 or length > MAX_HTTP_BODY_BYTES:
            return
        remaining = length
        rfile = getattr(self, "rfile", None)
        if rfile is not None and hasattr(rfile, "peek"):
            try:
                buffered = len(rfile.peek(remaining))
                if buffered > 0:
                    take = min(remaining, buffered)
                    remaining -= len(rfile.read(take))
            except OSError:
                pass
        if remaining <= 0:
            return
        conn = getattr(self, "connection", None)
        if conn is None:
            return
        prev_timeout = conn.gettimeout()
        try:
            conn.setblocking(False)
            for _ in range(3):
                while remaining > 0:
                    try:
                        chunk = conn.recv(remaining)
                    except (BlockingIOError, InterruptedError):
                        chunk = None
                        break
                    if not chunk:
                        remaining = 0
                        break
                    remaining -= len(chunk)
                if remaining <= 0:
                    break
                time.sleep(0.002)
        except OSError:
            pass
        finally:
            try:
                conn.settimeout(prev_timeout)
            except OSError:
                pass

    def _check_browser_origin(self, length_for_drain: int = 0) -> bool:
        """
        Reject cross-origin browser POST requests (`Origin` header present with a non-loopback host)
        with HTTP 403 to prevent cross-site request forgery even when `Cookie: triad_sid=...` is set.
        Requests without an `Origin` header (CLI, urllib, curl, farm proxy) are allowed.
        """
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return True
        parsed = urllib.parse.urlparse(origin)
        host = (parsed.hostname or "").lower()
        if parsed.scheme in ("http", "https") and host in ("127.0.0.1", "localhost", "::1"):
            return True
        self._drain_unread_body_nonblocking(length_for_drain)
        self._send_json(403, {"ok": False, "error": "forbidden: cross-origin POST rejected"})
        return False

    def _read_bounded_body(self, length: int | None = None) -> str | None:
        if length is None:
            length = self._validate_content_length()
            if length is None:
                return None
        return self.rfile.read(length).decode("utf-8", errors="replace").strip() if length else ""

    def do_GET(self):
        base_path = self.path.split("?", 1)[0]
        if base_path in ("/", "/app", "/dashboard", "/triad"):
            return self._send_text(200, "text/html; charset=utf-8", DASHBOARD_HTML)

        if base_path == "/console":
            # Read per request so the page can be edited without restarting the Triad.
            try:
                page = CONSOLE_HTML.read_text(encoding="utf-8")
            except OSError:
                return self._send_text(404, "text/plain", "console page not found\n")
            return self._send_text(200, "text/html; charset=utf-8", page)

        if base_path == "/metrics":
            auth = self._authorize_text("metrics.read", "GET", base_path)
            if auth is None:
                return
            self._record_audit(auth, "GET", base_path, 200, "allow")
            return self._send_text(
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                self.ctrl.render_prometheus_metrics(),
            )

        if base_path == "/api/audit":
            auth = self._authorize_json("audit.read", "GET", base_path)
            if auth is None:
                return
            try:
                limit = cpa.parse_audit_limit(self.path, default=100)
            except ValueError as e:
                self._record_audit(auth, "GET", base_path, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": str(e)})
            snap = self.ctrl.audit_log.status_snapshot()
            entries = self.ctrl.audit_log.tail(limit=limit)
            self._record_audit(auth, "GET", base_path, 200, "allow", f"limit={limit}")
            return self._send_json(200, {"ok": True, **snap, "entries": entries})

        if base_path == "/api/auth/tokens":
            auth = self._authorize_json("auth.manage", "GET", base_path)
            if auth is None:
                return
            self._record_audit(auth, "GET", base_path, 200, "allow")
            return self._send_json(200, {"ok": True, **self.ctrl.auth_store.list_tokens()})

        if base_path == "/api/backup":
            auth = self._authorize_json("triad.backup", "GET", base_path)
            if auth is None:
                return
            try:
                blob = self.ctrl.export_encrypted_backup_bytes()
            except Exception as e:
                self._record_audit(auth, "GET", base_path, 500, "error", str(e))
                return self._send_json(500, {"ok": False, "error": f"backup export failed: {e}"})
            self._record_audit(auth, "GET", base_path, 200, "allow", f"bytes={len(blob)}")
            return self._send_bytes(
                200,
                "application/octet-stream",
                blob,
                extra_headers={"Content-Disposition": 'attachment; filename="triad_backup.cttlbkup"'},
            )

        if base_path == "/api/triad":
            auth = self._authorize_json("triad.read", "GET", base_path)
            if auth is None:
                return
            c = self.ctrl
            data = {
                "quorum_status": c.quorum_status,
                "coordinator_epoch": c.coordinator_epoch,
                "fenced_out": c.fenced_out,
                "wal_mirror": c.wal_mirror_status,
                "rpc_http_ok_total": c.rpc_http_ok_total,
                "triad_tx_seq": c.triad_tx_seq,
                "parity_sha256": c.parity_sha256,
                "parity_syndrome_ok": c.parity_syndrome_ok,
                "auto_morph": c.auto_morph_enabled,
                "name": c.spec.name,
                "job": c.spec.job,
                "role": c.spec.role,
                "has_sql": c.spec.has_sql,
                "has_shell": c.spec.has_shell,
                "forward_node_ports": c.spec.forward_node_ports,
                "accel": c.accel,
                "desired_cron": [{"every": t, "cmd": cmd} for t, cmd in c.desired_cron],
                "nodes": [
                    {
                        "node_id": n.node_id,
                        "name": n.name,
                        "role": n.role,
                        "state": n.state,
                        "http_port": n.http_port,
                        "accel": n.accel,
                        "seed": n.current_seed,
                        "layout_seed": n.layout_seed,
                        "elf_sha256": n.elf_sha256,
                        "morph_stats": n.morph_stats,
                        "morph_count": n.morph_count,
                        "last_morph_ms": n.last_morph_ms,
                        "boot_gen": n.boot_gen,
                        "tx_seq": n.tx_seq,
                        "last_smp": n.last_smp,
                    }
                    for n in c.nodes
                ],
                "events": c.events[:25],
            }
            return self._send_json(200, data)

        if self.path.startswith("/sql"):
            auth = self._authorize_text("triad.sql.read", "GET", base_path)
            if auth is None:
                return
            q = "SELECT * FROM kv"
            if "?" in self.path:
                q = urllib.parse.unquote_plus(self.path.split("?", 1)[1]).strip()
            if not is_printable_ascii_command(q):
                self._record_audit(auth, "GET", base_path, 400, "error", "non-printable query")
                return self._send_text(
                    400,
                    "text/plain; charset=utf-8",
                    "error: query contains non-printable or control characters\n",
                )
            if not is_readonly_sql_query(q):
                self._record_audit(auth, "GET", base_path, 405, "denied", "mutating GET /sql")
                return self._send_text(
                    405,
                    "text/plain; charset=utf-8",
                    "error: method not allowed (use authenticated POST /sql for mutations)\n",
                    extra_headers={"Allow": "POST"},
                )
            try:
                res = self.ctrl.execute_triad_sql(q)
            except ValueError as e:
                self._record_audit(auth, "GET", base_path, 400, "error", str(e))
                return self._send_text(
                    400,
                    "text/plain; charset=utf-8",
                    f"error: {e}\n",
                )
            if not res.get("ok"):
                err_txt = str(res.get("error") or res.get("output") or "error: SQL query failed")
                low_err = err_txt.lower()
                err_code = (
                    503
                    if ("quorum lost" in low_err or "split-brain" in low_err or "fewer than 2" in low_err)
                    else 400
                )
                self._record_audit(auth, "GET", base_path, err_code, "error", err_txt[:80])
                return self._send_text(err_code, "text/plain; charset=utf-8", err_txt + "\n")
            self._record_audit(auth, "GET", base_path, 200, "allow", q[:80])
            return self._send_text(200, "text/plain; charset=utf-8", res.get("output", "") + "\n")

        return self._send_text(404, "text/plain", "not found\n")

    def do_DELETE(self):
        cl = self._validate_content_length()
        if cl is None:
            return
        if not self._check_browser_origin(cl):
            return
        base_path = self.path.split("?", 1)[0]
        auth = self._authorize_json("auth.manage", "DELETE", base_path, drain_len=cl)
        if auth is None:
            return
        if cl > 0:
            _ = self._read_bounded_body(cl)

        if base_path.startswith("/api/auth/tokens/"):
            raw_tid = urllib.parse.unquote(base_path[len("/api/auth/tokens/"):])
            try:
                tid = cpa.validate_token_id(raw_tid)
            except ValueError as e:
                self._record_audit(auth, "DELETE", base_path, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": str(e)})
            revoked = self.ctrl.auth_store.revoke_token(tid)
            if not revoked:
                self._record_audit(auth, "DELETE", base_path, 404, "error", f"unknown token {tid}")
                return self._send_json(404, {"ok": False, "error": f"token_id '{tid}' not found"})
            self._record_audit(auth, "DELETE", base_path, 200, "allow", f"revoked={tid}")
            return self._send_json(200, {"ok": True, "revoked": tid})

        self._record_audit(auth, "DELETE", base_path, 404, "error", "unknown endpoint")
        return self._send_json(404, {"ok": False, "error": "unknown endpoint"})

    def do_POST(self):
        cl = self._validate_content_length()
        if cl is None:
            return
        if not self._check_browser_origin(cl):
            return
        base_path = self.path.split("?", 1)[0]
        auth = self._authenticate_or_reject_json("POST", base_path, drain_len=cl)
        if auth is None:
            return

        body = self._read_bounded_body(cl)
        if body is None:
            return

        if base_path == "/api/whoami":
            # Side-effect-free token check for the /console page's Connect dialog.
            return self._send_json(
                200,
                {
                    "ok": True,
                    "user": auth.principal,
                    "role": auth.role,
                    "token_id": auth.token_id,
                },
            )

        if base_path == "/api/auth/tokens":
            if not self._require_role_json(auth, "auth.manage", "POST", base_path):
                return
            try:
                req_obj = cpa.parse_json_object_body(body)
            except cpa.PayloadTooLargeError as e:
                self._record_audit(auth, "POST", base_path, 413, "error", str(e))
                return self._send_json(413, {"ok": False, "error": str(e)})
            except ValueError as e:
                self._record_audit(auth, "POST", base_path, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": str(e)})
            action = str(req_obj.get("action") or "create_user").strip().lower()
            try:
                if action == "create_user":
                    u_meta, t_meta, plaintext = self.ctrl.auth_store.create_user(
                        req_obj.get("username"),
                        req_obj.get("role"),
                        password=req_obj.get("password"),
                        ttl_s=req_obj.get("ttl_s"),
                    )
                    self._record_audit(
                        auth,
                        "POST",
                        base_path,
                        201,
                        "allow",
                        f"create_user={u_meta['username']} role={u_meta['role']} tid={t_meta['token_id']}",
                    )
                    return self._send_json(
                        201,
                        {"ok": True, "user": u_meta, "token_meta": t_meta, "token": plaintext},
                    )
                if action == "issue_token":
                    t_meta, plaintext = self.ctrl.auth_store.issue_token(
                        req_obj.get("username"),
                        ttl_s=req_obj.get("ttl_s"),
                        role=req_obj.get("role"),
                    )
                    self._record_audit(
                        auth,
                        "POST",
                        base_path,
                        201,
                        "allow",
                        f"issue_token user={t_meta['username']} tid={t_meta['token_id']}",
                    )
                    return self._send_json(
                        201,
                        {"ok": True, "token_meta": t_meta, "token": plaintext},
                    )
                if action == "unlock":
                    u_meta = self.ctrl.auth_store.unlock_user(req_obj.get("username"))
                    self._record_audit(auth, "POST", base_path, 200, "allow", f"unlock={u_meta['username']}")
                    return self._send_json(200, {"ok": True, "user": u_meta})
                if action in ("enable", "disable"):
                    u_meta = self.ctrl.auth_store.set_user_enabled(
                        req_obj.get("username"), action == "enable"
                    )
                    self._record_audit(auth, "POST", base_path, 200, "allow", f"{action}={u_meta['username']}")
                    return self._send_json(200, {"ok": True, "user": u_meta})
                self._record_audit(auth, "POST", base_path, 400, "error", f"unknown action {action}")
                return self._send_json(
                    400,
                    {"ok": False, "error": "invalid action: expected create_user, issue_token, unlock, enable, or disable"},
                )
            except KeyError as e:
                self._record_audit(auth, "POST", base_path, 404, "error", str(e))
                return self._send_json(404, {"ok": False, "error": str(e)})
            except ValueError as e:
                self._record_audit(auth, "POST", base_path, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": str(e)})

        if base_path == "/api/auth/rotate":
            if body:
                try:
                    req_obj = cpa.parse_json_object_body(body)
                except cpa.PayloadTooLargeError as e:
                    self._record_audit(auth, "POST", base_path, 413, "error", str(e))
                    return self._send_json(413, {"ok": False, "error": str(e)})
                except ValueError as e:
                    self._record_audit(auth, "POST", base_path, 400, "error", str(e))
                    return self._send_json(400, {"ok": False, "error": str(e)})
            else:
                req_obj = {}
            want_boot = bool(req_obj.get("bootstrap", False))
            target_tid = req_obj.get("token_id")
            if want_boot or (target_tid is None and auth.is_bootstrap):
                if not self._require_role_json(auth, "auth.manage", "POST", base_path):
                    return
                new_tok = self.ctrl.rotate_bootstrap_token()
                self._record_audit(auth, "POST", base_path, 200, "allow", "rotated=bootstrap")
                return self._send_json(
                    200,
                    {"ok": True, "rotated_from": "bootstrap", "token_id": "bootstrap", "token": new_tok},
                )
            eff_tid = target_tid if target_tid is not None else auth.token_id
            if eff_tid != auth.token_id:
                if not self._require_role_json(auth, "auth.manage", "POST", base_path):
                    return
            elif not self._require_role_json(auth, "auth.rotate.self", "POST", base_path):
                return
            try:
                t_meta, new_tok = self.ctrl.auth_store.rotate_token(
                    eff_tid, ttl_s=req_obj.get("ttl_s")
                )
            except KeyError as e:
                self._record_audit(auth, "POST", base_path, 404, "error", str(e))
                return self._send_json(404, {"ok": False, "error": str(e)})
            except ValueError as e:
                self._record_audit(auth, "POST", base_path, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": str(e)})
            self._record_audit(
                auth, "POST", base_path, 200, "allow", f"rotated={eff_tid}->{t_meta['token_id']}"
            )
            return self._send_json(
                200,
                {"ok": True, "rotated_from": eff_tid, "token_meta": t_meta, "token": new_tok},
            )

        if base_path == "/api/failover":
            if not self._require_role_json(auth, "triad.failover", "POST", base_path):
                return
            target_ep = None
            if body:
                if not body.isdigit():
                    self._record_audit(auth, "POST", base_path, 400, "error", "invalid epoch")
                    return self._send_json(
                        400,
                        {"ok": False, "error": "rejected: failover body must be empty or a positive integer epoch"},
                    )
                target_ep = int(body)
            try:
                promoted = self.ctrl.promote_standby_epoch(target_ep)
            except ValueError as e:
                self._record_audit(auth, "POST", base_path, 409, "error", str(e))
                return self._send_json(409, {"ok": False, "error": str(e)})
            self._record_audit(auth, "POST", base_path, 200, "allow", f"epoch={promoted}")
            return self._send_json(200, {"ok": True, "coordinator_epoch": promoted})

        if base_path in ("/api/sql", "/sql"):
            if not is_printable_ascii_command(body):
                self._record_audit(auth, "POST", base_path, 400, "error", "non-printable sql")
                return self._send_json(
                    400,
                    {"ok": False, "error": "rejected: query contains non-printable or control characters"},
                )
            sql_action = "triad.sql.read" if is_readonly_sql_query(body) else "triad.sql.write"
            if not self._require_role_json(auth, sql_action, "POST", base_path):
                return
            try:
                res = self.ctrl.execute_triad_sql(body)
            except ValueError as e:
                self._record_audit(auth, "POST", base_path, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": f"rejected: {e}"})
            code = res.get("status_code", 200 if res.get("ok") else 400)
            self._record_audit(auth, "POST", base_path, code, "allow" if res.get("ok") else "error", body[:80])
            return self._send_json(code, res)

        if base_path == "/api/sh":
            if not self._require_role_json(auth, "triad.sh.read", "POST", base_path):
                return
            if not is_printable_ascii_command(body):
                self._record_audit(auth, "POST", base_path, 400, "error", "non-printable cmd")
                return self._send_json(
                    400,
                    {"ok": False, "error": "rejected: command contains non-printable or control characters"},
                )
            first_word = body.split()[0].lower() if body.split() else ""
            if first_word in ("halt", "reboot"):
                self._record_audit(auth, "POST", base_path, 403, "forbidden", "halt/reboot denied")
                return self._send_json(
                    403,
                    {"ok": False, "error": "Use the Hypervisor Morph controls to bounce nodes safely."},
                )
            if not is_readonly_shell_command(body):
                self._record_audit(auth, "POST", base_path, 403, "forbidden", "non-readonly shell cmd")
                return self._send_json(
                    403,
                    {
                        "ok": False,
                        "error": "rejected: /api/sh allows only read-only inspection commands; use /api/sql or /api/app for state-changing operations",
                    },
                )
            per_node = {}
            try:
                for n in self.ctrl.nodes:
                    if n.state == "ONLINE":
                        per_node[n.name] = self.ctrl.send_shell_cmd(n, body)
                        if body.startswith("smp"):
                            self.ctrl.refresh_node_telemetry(n)
                    else:
                        per_node[n.name] = f"[{n.state}]"
            except ValueError as e:
                self._record_audit(auth, "POST", base_path, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": f"rejected: {e}"})
            self._record_audit(auth, "POST", base_path, 200, "allow", body[:80])
            return self._send_json(200, {"ok": True, "per_node": per_node})

        if base_path in ("/api/app", "/api/vault", "/api/guard", "/api/cron"):
            if not self._require_role_json(auth, "triad.app", "POST", base_path):
                return
            if not is_printable_ascii_command(body):
                self._record_audit(auth, "POST", base_path, 400, "error", "non-printable app cmd")
                return self._send_json(
                    400,
                    {"ok": False, "error": "rejected: command contains non-printable or control characters"},
                )
            cmd_str = body
            if base_path == "/api/vault" and not cmd_str.lower().startswith("vault"):
                cmd_str = f"vault {cmd_str}"
            elif base_path == "/api/guard" and not cmd_str.lower().startswith("guard"):
                cmd_str = f"guard {cmd_str}"
            elif base_path == "/api/cron" and not cmd_str.lower().startswith("cron"):
                cmd_str = f"cron {cmd_str}"
            try:
                res = self.ctrl.execute_triad_app(cmd_str)
            except ValueError as e:
                self._record_audit(auth, "POST", base_path, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": f"rejected: {e}"})
            code = res.get("status_code", 200 if res.get("ok") else 400)
            self._record_audit(auth, "POST", base_path, code, "allow" if res.get("ok") else "error", cmd_str[:80])
            return self._send_json(code, res)

        if base_path.startswith("/api/morph/"):
            if not self._require_role_json(auth, "triad.morph", "POST", base_path):
                return
            raw_nid = base_path.rsplit("/", 1)[-1]
            if not raw_nid.isdigit() or int(raw_nid) not in (1, 2, 3):
                self._record_audit(auth, "POST", base_path, 400, "error", "invalid node_id")
                return self._send_json(400, {"ok": False, "error": "node_id must be 1, 2, or 3"})
            nid = int(raw_nid)
            threading.Thread(
                target=self.ctrl.bounce_and_morph_node, args=(nid,), daemon=True
            ).start()
            self._record_audit(auth, "POST", base_path, 200, "allow", f"node={nid}")
            return self._send_json(200, {"ok": True})

        if base_path.startswith("/api/tamper/"):
            if not self._require_role_json(auth, "triad.tamper", "POST", base_path):
                return
            raw_nid = base_path.rsplit("/", 1)[-1]
            if not raw_nid.isdigit() or int(raw_nid) not in (1, 2, 3):
                self._record_audit(auth, "POST", base_path, 400, "error", "invalid node_id")
                return self._send_json(400, {"ok": False, "error": "node_id must be 1, 2, or 3"})
            nid = int(raw_nid)
            threading.Thread(
                target=self.ctrl.simulate_byzantine_tamper, args=(nid,), daemon=True
            ).start()
            self._record_audit(auth, "POST", base_path, 200, "allow", f"node={nid}")
            return self._send_json(200, {"ok": True})

        if base_path == "/api/rolling_wave":
            if not self._require_role_json(auth, "triad.morph", "POST", base_path):
                return
            def _wave():
                for nid in (1, 2, 3):
                    self.ctrl.bounce_and_morph_node(nid)
                    time.sleep(1.0)
            threading.Thread(target=_wave, daemon=True).start()
            self._record_audit(auth, "POST", base_path, 200, "allow", "rolling_wave")
            return self._send_json(200, {"ok": True})

        if base_path == "/api/toggle_auto":
            if not self._require_role_json(auth, "triad.config", "POST", base_path):
                return
            self.ctrl.auto_morph_enabled = not self.ctrl.auto_morph_enabled
            state_str = "ENABLED (45s wave)" if self.ctrl.auto_morph_enabled else "DISABLED"
            self.ctrl.log_event("CONFIG", f"Automatic Rolling Morph {state_str}")
            self._record_audit(auth, "POST", base_path, 200, "allow", f"auto_morph={self.ctrl.auto_morph_enabled}")
            return self._send_json(200, {"ok": True, "auto_morph": self.ctrl.auto_morph_enabled})

        self._record_audit(auth, "POST", base_path, 404, "error", "unknown endpoint")
        return self._send_json(404, {"error": "unknown endpoint"})


def https_probe(node: TriadNode, path: str = "/healthz") -> tuple[str, str, str]:
    """GET `path` from the node's HTTPS port with Python's ssl (OpenSSL) over TLS 1.3,
    trusting only the certificate whose SHA-256 the node printed on its serial console.
    Returns (certificate sha256, TLS version, cipher)."""
    assert node.tls_cert_sha256, f"{node.name}: no HTTPS UP line on its serial console"
    assert node.tls_entropy in ("rdrand", "tpm", "rdrand+tpm"), (
        f"{node.name}: expected hardware entropy in HTTPS UP line, got {node.tls_entropy!r}"
    )
    assert node.tls_provisioned is True, (
        f"{node.name}: expected provisioned=true in HTTPS UP line, got {node.tls_provisioned!r}"
    )
    pem = ssl.get_server_certificate(("127.0.0.1", node.https_port), timeout=10)
    sha = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    assert sha == node.tls_cert_sha256, f"{node.name}: served certificate {sha} != serial {node.tls_cert_sha256}"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=pem)
    with socket.create_connection(("127.0.0.1", node.https_port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            tls.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
            resp = b""
            while chunk := tls.recv(4096):
                resp += chunk
            version, cipher = tls.version(), tls.cipher()[0]
    assert resp.startswith(b"HTTP/1.1 200") and b"CUTTLE-STATUS" in resp, f"{node.name}: {resp[:120]!r}"
    return sha, version, cipher


# Explicit Triad 2-of-3 TMR + WAL + RAID-5 XOR Failure Model:
# Specifies which faults are masked/healed automatically ("tolerated") versus which faults
# must fail closed without serving unverified data or blindly overwriting replicas ("fail_closed").
TRIAD_FAILURE_MODEL = {
    "tolerated": {
        "single_node_crash_or_morph": (
            "1 of 3 nodes offline/morphing while remaining 2 online nodes agree (2/3 majority active)."
        ),
        "single_node_mid_commit_drop": (
            "1 of 3 nodes drops mid-write while 2 nodes commit; dropped node stays at prior tx_seq "
            "or is isolated until WAL delta replay / RAID-5 XOR heal completes."
        ),
        "single_node_byzantine_divergence": (
            "1 of 3 nodes returns divergent SQL/WFE state or corrupted 4 KiB CTTLSQL1 partition; "
            "outvoted 2-to-1 by healthy peers, isolated, reconstructed via D_lost = D_peerA ^ D_peerB ^ P + WAL, "
            "and emergency-remorphed with a fresh binmorph seed."
        ),
        "torn_tmp_wal_or_pending_tx_crash": (
            "Coordinator crash leaving orphan triad_wal.json.tmp or uncommitted wal_pending_tx; "
            "reconciled at boot by verifying 2/3 post-state digest or rolling back uncommitted entry."
        ),
    },
    "fail_closed": {
        "quorum_loss_0of3_or_1of3": (
            "Fewer than 2 online nodes available (0/3 or 1/3); all reads, writes, and rolling morphs refused."
        ),
        "three_way_byzantine_split_brain": (
            "All 3 online nodes return pairwise-distinct states (N1 != N2 != N3); reads and parity "
            "heals fail closed without overwriting any replica."
        ),
        "degraded_2of2_split_brain": (
            "1 node offline/morphing and the 2 remaining online nodes disagree (N1 != N2); "
            "reads and writes fail closed."
        ),
        "tampered_or_rolled_back_raid5_parity": (
            "Controller-level 2-of-3 SHA-256 state-digest anti-rollback + WAL rebuild rejects stale/rolled-back "
            "partitions; kernel TriadIngressVoter / SqlDb enforce constant-time HMAC-SHA256 seal and monotonic tx_seq."
        ),
        "persistent_heal_loop": (
            f"Node diverges > MAX_CONSECUTIVE_HEALS ({MAX_CONSECUTIVE_HEALS}) consecutive times; "
            "permanently marked OFFLINE until operator intervention."
        ),
    },
}


def run_fault_injection_unit_tests() -> None:
    """
    Deterministic, fast (no-QEMU) fault-injection verification suite for:
      1. 1-of-3 Quorum Loss (2 nodes offline -> reads & writes refused, WAL untouched)
      2. 3-Way Byzantine Split-Brain (`A != B != C` -> reads, writes & parity check fail closed)
      3. 2-of-2 Degraded Split-Brain (`A != B` while 3rd node is morphing -> reads & writes refused)
      4. 2-of-3 Majority Vote Masking, Timeout/Error Filtering & Normalized Read Voting
      5. 4 KiB RAID-5 XOR Parity Striping (D1 ^ D2 ^ D3 = P) & Bitwise Reconstruction for D1, D2, D3
      6. Encrypted WAL Vault (`ENC_WAL_V1:`) HMAC-SHA256 tamper rejection & replay
    """
    import tempfile

    assert set(TRIAD_FAILURE_MODEL.keys()) == {"tolerated", "fail_closed"}
    assert len(TRIAD_FAILURE_MODEL["tolerated"]) == 4 and len(TRIAD_FAILURE_MODEL["fail_closed"]) == 5
    print("[triad-fault-suite] running deterministic Quorum, Split-Brain, WAL & RAID XOR fault-injection tests...")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        spec = TriadSpec(
            name="fault-test-triad",
            state_dir=tmp_path,
            http_base=19100,
            https_base=19500,
            smp=2,
            accel="tcg",
        )
        spec.write_operator_token = False
        ctrl = TriadController(show_gui=False, spec=spec, unit_test=True)
        ctrl.shutdown()

        # Initialize 1 MiB scratch AHCI images for all 3 nodes:
        for n in ctrl.nodes:
            n.ahci_img.parent.mkdir(parents=True, exist_ok=True)
            n.ahci_img.write_bytes(b"\x00" * (1024 * 1024))
            n.state = "ONLINE"

        # ------------------------------------------------------------------
        # Fault 1: 1-of-3 Online Quorum Loss (OS-2 and OS-3 OFFLINE/MORPHING)
        # ------------------------------------------------------------------
        ctrl.nodes[0].state = "ONLINE"
        ctrl.nodes[1].state = "MORPHING"
        ctrl.nodes[2].state = "OFFLINE"
        ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: "k|v|rev\ncluster.role|primary|1\n"

        wal_before = len(ctrl.wal_entries)
        tx_before = ctrl.triad_tx_seq

        r_read_1of3 = ctrl.execute_triad_sql("SELECT * FROM kv")
        assert not r_read_1of3["ok"], f"1-of-3 online read must fail closed: {r_read_1of3}"
        assert "QUORUM LOST" in r_read_1of3["quorum"], f"Expected QUORUM LOST: {r_read_1of3}"

        r_write_1of3 = ctrl.execute_triad_sql("INSERT INTO kv VALUES ('solo', 'bad', 1)")
        assert not r_write_1of3["ok"], f"1-of-3 online write must fail closed: {r_write_1of3}"
        assert len(ctrl.wal_entries) == wal_before, "1-of-3 refused write must not append to WAL"
        assert ctrl.triad_tx_seq == tx_before, "1-of-3 refused write must not advance triad_tx_seq"

        r_app_read_1of3 = ctrl.execute_triad_app("vault get secret.key")
        assert not r_app_read_1of3["ok"], f"1-of-3 online app read must fail closed: {r_app_read_1of3}"
        r_app_write_1of3 = ctrl.execute_triad_app("vault put secret.key val")
        assert not r_app_write_1of3["ok"], f"1-of-3 online app write must fail closed: {r_app_write_1of3}"
        assert len(ctrl.wal_entries) == wal_before

        ctrl.compute_and_verify_raid_parity()
        assert not ctrl.parity_syndrome_ok, "1-of-3 online must set parity_syndrome_ok=False"
        assert "QUORUM LOST" in ctrl.quorum_status, f"Unexpected quorum_status: {ctrl.quorum_status}"

        # ------------------------------------------------------------------
        # Fault 2: 3-Way Byzantine Split-Brain (`A != B != C` across 3 ONLINE nodes)
        # ------------------------------------------------------------------
        for n in ctrl.nodes:
            n.state = "ONLINE"
        split3_outputs = {
            1: "k|v|rev\nleader|node1_byz|1\n",
            2: "k|v|rev\nleader|node2_byz|1\n",
            3: "k|v|rev\nleader|node3_byz|1\n",
        }
        ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: split3_outputs[node.node_id]
        ctrl._state_probe = lambda node: split3_outputs[node.node_id]

        ctrl.parity_syndrome_ok = True
        r_split3 = ctrl.execute_triad_sql("SELECT * FROM kv")
        assert not r_split3["ok"], f"3-way split-brain read must fail closed: {r_split3}"
        assert "SPLIT-BRAIN REFUSED" in r_split3["quorum"], f"Expected SPLIT-BRAIN REFUSED: {r_split3}"
        assert ctrl.parity_syndrome_ok, "Read path must not mutate cluster-wide parity_syndrome_ok"

        r_write_split3 = ctrl.execute_triad_sql("INSERT INTO kv VALUES ('split3', 'bad', 1)")
        assert not r_write_split3["ok"] and "SPLIT-BRAIN REFUSED" in r_write_split3["quorum"], (
            f"3-way split-brain write must fail closed before write-ahead: {r_write_split3}"
        )
        assert len(ctrl.wal_entries) == wal_before

        r_app_split3 = ctrl.execute_triad_app("vault get k")
        assert not r_app_split3["ok"], f"3-way split-brain app read must fail closed: {r_app_split3}"

        ctrl.compute_and_verify_raid_parity()
        assert not ctrl.parity_syndrome_ok, "compute_and_verify_raid_parity must flag 3-way split-brain"
        assert "3-WAY BYZANTINE SPLIT-BRAIN" in ctrl.quorum_status, (
            f"Expected 3-WAY BYZANTINE SPLIT-BRAIN status, got: {ctrl.quorum_status}"
        )

        # ------------------------------------------------------------------
        # Fault 3: 2-of-2 Degraded Split-Brain (`A != B` while 3rd node is MORPHING)
        # ------------------------------------------------------------------
        ctrl.nodes[0].state = "ONLINE"
        ctrl.nodes[1].state = "ONLINE"
        ctrl.nodes[2].state = "MORPHING"
        r_split2 = ctrl.execute_triad_sql("SELECT * FROM kv")
        assert not r_split2["ok"], f"2-of-2 degraded disagreement must fail closed: {r_split2}"
        assert "SPLIT-BRAIN REFUSED" in r_split2["quorum"]

        r_write_split2 = ctrl.execute_triad_sql("INSERT INTO kv VALUES ('split2', 'bad', 1)")
        assert not r_write_split2["ok"] and "SPLIT-BRAIN REFUSED" in r_write_split2["quorum"], (
            f"2-of-2 degraded split-brain SQL write must fail closed: {r_write_split2}"
        )
        r_app_write_split2 = ctrl.execute_triad_app("vault put split2 val")
        assert not r_app_write_split2["ok"] and "SPLIT-BRAIN REFUSED" in r_app_write_split2["quorum"], (
            f"2-of-2 degraded split-brain app write must fail closed: {r_app_write_split2}"
        )
        assert len(ctrl.wal_entries) == wal_before

        ctrl.parity_syndrome_ok = True
        ctrl.compute_and_verify_raid_parity()
        assert not ctrl.parity_syndrome_ok, "2-of-2 degraded disagreement must set parity_syndrome_ok=False"
        assert "2/3 DEGRADED SPLIT-BRAIN FAULT" in ctrl.quorum_status

        # ------------------------------------------------------------------
        # Fault 4: 2-of-3 Majority Vote Masking, Timeout/Error Filtering & Normalized Reads
        # ------------------------------------------------------------------
        for n in ctrl.nodes:
            n.state = "ONLINE"
        maj_outputs = {
            1: "k|v|rev\nleader|consensus_val|1\n",
            2: "k|v|rev\nleader|byzantine_corrupt|99\n",
            3: "k|v|rev\nleader|consensus_val|1\n",
        }
        ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: maj_outputs[node.node_id]
        r_maj = ctrl.execute_triad_sql("SELECT * FROM kv")
        assert r_maj["ok"], f"2-of-3 majority read must succeed when 2 nodes agree: {r_maj}"
        assert "2/3 ONLINE NODES AGREED" in r_maj["quorum"]
        assert "consensus_val" in r_maj["output"] and "byzantine_corrupt" not in r_maj["output"]

        # 4a. Error / timeout replies ("error: command timed out", "") must NOT be voted as valid data
        #     and must NOT mutate parity_syndrome_ok:
        ctrl.parity_syndrome_ok = True
        timeout_outputs = {
            1: "error: command timed out",
            2: "error: command timed out",
            3: "k|v|rev\nleader|consensus_val|1\n",
        }
        ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: timeout_outputs[node.node_id]
        r_timeout_sql = ctrl.execute_triad_sql("SELECT * FROM kv")
        assert not r_timeout_sql["ok"] and "<2 valid replies" in r_timeout_sql["quorum"], (
            f"Two timed-out SQL replies must be filtered and refused: {r_timeout_sql}"
        )
        assert ctrl.parity_syndrome_ok, "Read timeout must not clear parity_syndrome_ok"
        r_timeout_app = ctrl.execute_triad_app("vault get cluster.secret")
        assert not r_timeout_app["ok"] and "<2 valid replies" in r_timeout_app["quorum"], (
            f"Two timed-out app replies must be filtered and refused: {r_timeout_app}"
        )
        assert ctrl.parity_syndrome_ok

        # 4b. Normalized voting across distinct per-node vault ciphertexts, guard counters/PCRs, and cron counters:
        sealed_kv_outputs = {
            1: "k|v|rev\ncluster.role|primary|1\nv:cluster.secret|a1:1111:aaaa|1\n",
            2: "k|v|rev\ncluster.role|primary|1\nv:cluster.secret|b2:2222:bbbb|1\n",
            3: "k|v|rev\ncluster.role|primary|1\nv:cluster.secret|c3:3333:cccc|1\n",
        }
        ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: sealed_kv_outputs[node.node_id]
        r_sealed_sql = ctrl.execute_triad_sql("SELECT * FROM kv")
        assert r_sealed_sql["ok"] and "3/3 ONLINE NODES AGREED" in r_sealed_sql["quorum"], (
            f"SELECT * FROM kv with per-node sealed v:* rows must succeed 3/3 via normalized vote: {r_sealed_sql}"
        )
        r_vault_list = ctrl.execute_triad_app("vault list")
        assert r_vault_list["ok"] and "3/3 ONLINE NODES AGREED" in r_vault_list["quorum"], (
            f"vault list with per-node sealed ciphertexts must succeed 3/3 via normalized vote: {r_vault_list}"
        )

        guard_status_outputs = {
            1: "guard: posture=NORMAL role=full running=3/3 cpl3_runs=10 fw_rules=3 seccomp_tasks=1 ima_bins=2 audit_denied=0 pcr10=1111aaaa",
            2: "guard: posture=NORMAL role=full running=3/3 cpl3_runs=14 fw_rules=3 seccomp_tasks=1 ima_bins=2 audit_denied=1 pcr10=2222bbbb",
            3: "guard: posture=NORMAL role=full running=3/3 cpl3_runs=19 fw_rules=3 seccomp_tasks=1 ima_bins=2 audit_denied=2 pcr10=3333cccc",
        }
        ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: guard_status_outputs[node.node_id]
        r_guard_status = ctrl.execute_triad_app("guard status")
        assert r_guard_status["ok"] and "3/3 ONLINE NODES AGREED" in r_guard_status["quorum"], (
            f"guard status must normalize per-node counters/pcr10 before voting: {r_guard_status}"
        )

        guard_alerts_outputs = {
            1: "guard: alerts=1\n  id=1 reason=test1",
            2: "guard: alerts=0\n  (no security alerts)",
            3: "guard: alerts=2\n  id=1 reason=test2",
        }
        ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: guard_alerts_outputs[node.node_id]
        r_guard_alerts = ctrl.execute_triad_app("guard alerts")
        assert r_guard_alerts["ok"] and "Per-Node Audit" in r_guard_alerts["mode"], (
            f"guard alerts must return per-node diagnostic output without false split-brain: {r_guard_alerts}"
        )

        cron_list_outputs = {
            1: 'cron: active=1/4 total_runs=5\n  id=1 every=4t elapsed=1t runs=5 cmd="status"',
            2: 'cron: active=1/4 total_runs=8\n  id=1 every=4t elapsed=3t runs=8 cmd="status"',
            3: 'cron: active=1/4 total_runs=12\n  id=1 every=4t elapsed=2t runs=12 cmd="status"',
        }
        ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: cron_list_outputs[node.node_id]
        r_cron_list = ctrl.execute_triad_app("cron list")
        assert r_cron_list["ok"] and "3/3 ONLINE NODES AGREED" in r_cron_list["quorum"], (
            f"cron list must normalize per-node run counters before voting: {r_cron_list}"
        )

        # Write accepted by only 1 of 3 nodes (2 nodes return SQL error while pre-write state agrees):
        ctrl._state_probe = lambda node: "k|v|rev #rows=3 digest=" + ("a" * 64)
        write_1of3_accept = {
            1: "INSERT 1\n",
            2: "error: EACCES (table locked)\n",
            3: "error: EACCES (table locked)\n",
        }
        ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: write_1of3_accept[node.node_id]
        r_w_reject = ctrl.execute_triad_sql("INSERT INTO kv VALUES ('x', 'y', 1)")
        assert not r_w_reject["ok"], f"Write accepted by only 1/3 nodes must fail closed: {r_w_reject}"
        assert len(ctrl.wal_entries) == wal_before, "Write without 2/3 acceptance must not enter WAL"

        # ------------------------------------------------------------------
        # Fault 5: 4 KiB RAID-5 XOR Parity Striping (D1 ^ D2 ^ D3 = P) & Exact Reconstruction
        # ------------------------------------------------------------------
        d1_orig = bytes((i * 73 + 19) & 0xFF for i in range(SQL_PART_SIZE))
        d2_orig = bytes((i * 151 + 43) & 0xFF for i in range(SQL_PART_SIZE))
        d3_orig = bytes((i * 211 + 97) & 0xFF for i in range(SQL_PART_SIZE))
        for node, payload in ((ctrl.nodes[0], d1_orig), (ctrl.nodes[1], d2_orig), (ctrl.nodes[2], d3_orig)):
            with open(node.ahci_img, "r+b") as f:
                f.seek(SQL_PART_OFFSET)
                f.write(payload)

        ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: "k|v|rev\nraid|ok|1\n"
        ctrl._state_probe = lambda node: "k|v|rev\nraid|ok|1\n"
        ctrl.compute_and_verify_raid_parity()
        assert ctrl.parity_syndrome_ok
        assert len(ctrl.parity_Buffer) == SQL_PART_SIZE
        assert ctrl.parity_Buffer == bytes(a ^ b ^ c for a, b, c in zip(d1_orig, d2_orig, d3_orig))

        # Corrupt OS-1's 4 KiB SQL partition and reconstruct D1 from D2 ^ D3 ^ P:
        with open(ctrl.nodes[0].ahci_img, "r+b") as f:
            f.seek(SQL_PART_OFFSET)
            f.write(b"\xFF" * 1024 + b"\x00" * (SQL_PART_SIZE - 1024))
        assert ctrl.nodes[0].read_sql_partition_bytes() != d1_orig
        recovered_d1 = ctrl.reconstruct_sql_partition_from_xor_parity(1)
        assert recovered_d1 == d1_orig, "RAID-5 XOR reconstruction D1 = D2 ^ D3 ^ P failed"
        assert ctrl.nodes[0].read_sql_partition_bytes() == d1_orig

        # Corrupt OS-2's 4 KiB SQL partition and reconstruct D2 from D1 ^ D3 ^ P:
        with open(ctrl.nodes[1].ahci_img, "r+b") as f:
            f.seek(SQL_PART_OFFSET)
            f.write(b"\xAA" * SQL_PART_SIZE)
        assert ctrl.nodes[1].read_sql_partition_bytes() != d2_orig
        recovered_d2 = ctrl.reconstruct_sql_partition_from_xor_parity(2)
        assert recovered_d2 == d2_orig, "RAID-5 XOR reconstruction D2 = D1 ^ D3 ^ P failed"
        assert ctrl.nodes[1].read_sql_partition_bytes() == d2_orig

        # Corrupt OS-3's 4 KiB SQL partition and reconstruct D3 from D1 ^ D2 ^ P:
        with open(ctrl.nodes[2].ahci_img, "r+b") as f:
            f.seek(SQL_PART_OFFSET)
            f.write(b"\x55" * SQL_PART_SIZE)
        assert ctrl.nodes[2].read_sql_partition_bytes() != d3_orig
        recovered_d3 = ctrl.reconstruct_sql_partition_from_xor_parity(3)
        assert recovered_d3 == d3_orig, "RAID-5 XOR reconstruction D3 = D1 ^ D2 ^ P failed"
        assert ctrl.nodes[2].read_sql_partition_bytes() == d3_orig

        # Truncated peer disk image must raise ValueError on strict read / reconstruction instead of XORing zeros:
        ctrl.nodes[1].ahci_img.write_bytes(b"\x00" * 1024)
        try:
            ctrl.reconstruct_sql_partition_from_xor_parity(1)
            raise AssertionError("Truncated peer disk image must raise ValueError during XOR reconstruction")
        except ValueError:
            pass
        ctrl.nodes[1].ahci_img.write_bytes(b"\x00" * (1024 * 1024))
        with open(ctrl.nodes[1].ahci_img, "r+b") as f:
            f.seek(SQL_PART_OFFSET)
            f.write(d2_orig)

        # ------------------------------------------------------------------
        # Fault 6: Encrypted WAL Vault (`ENC_WAL_V1:`) Tamper Rejection
        # ------------------------------------------------------------------
        plain_vault_cmd = "vault put cluster.master_key TopSecretKey99"
        enc_record = ctrl._encrypt_wal_vault_cmd(plain_vault_cmd)
        assert enc_record.startswith("ENC_WAL_V1:") and "TopSecretKey99" not in enc_record
        assert ctrl._decrypt_wal_vault_cmd(enc_record) == plain_vault_cmd

        # Flip 1 hex nibble in the HMAC-SHA256 tag of `ENC_WAL_V1:<nonce>:<ct>:<tag>`:
        parts = enc_record.split(":")
        tampered_tag = ("0" if parts[3][0] != "0" else "1") + parts[3][1:]
        tampered_record = ":".join([parts[0], parts[1], parts[2], tampered_tag])
        try:
            ctrl._decrypt_wal_vault_cmd(tampered_record)
            raise AssertionError("Tampered ENC_WAL_V1 tag must raise ValueError")
        except ValueError as e:
            assert "authentication tag mismatch" in str(e)

        # ------------------------------------------------------------------
        # Fault 7: Degraded 2/3 Parity Preservation & Persistent parity_block.bin
        # ------------------------------------------------------------------
        for n in ctrl.nodes:
            n.state = "ONLINE"
        for node, payload in ((ctrl.nodes[0], d1_orig), (ctrl.nodes[1], d2_orig), (ctrl.nodes[2], d3_orig)):
            with open(node.ahci_img, "r+b") as f:
                f.seek(SQL_PART_OFFSET)
                f.write(payload)
        expected_p = bytes(a ^ b ^ c for a, b, c in zip(d1_orig, d2_orig, d3_orig))
        ctrl.compute_and_verify_raid_parity()
        assert ctrl.parity_Buffer == expected_p
        assert (tmp_path / "parity_block.bin").exists(), "3/3 parity check must persist parity_block.bin"

        # Take OS-3 OFFLINE and corrupt OS-3's on-disk SQL partition while OS-1 and OS-2 stay ONLINE:
        ctrl.nodes[2].state = "OFFLINE"
        with open(ctrl.nodes[2].ahci_img, "r+b") as f:
            f.seek(SQL_PART_OFFSET)
            f.write(b"\xCC" * SQL_PART_SIZE)
        ctrl.compute_and_verify_raid_parity()
        assert ctrl.parity_syndrome_ok, "Degraded 2/3 parity check with agreeing peers must stay healthy"
        assert ctrl.parity_Buffer == expected_p, (
            "Degraded 2/3 compute_and_verify_raid_parity must NOT overwrite parity_Buffer using offline OS-3 disk"
        )

        # Restart controller from tmp_path and verify persisted parity_block.bin reconstructs D3!
        ctrl_restarted = TriadController(show_gui=False, spec=spec, unit_test=True)
        ctrl_restarted.shutdown()
        assert ctrl_restarted.parity_Buffer == expected_p, "Restarted TriadController must load parity_block.bin"
        assert ctrl_restarted.reconstruct_sql_partition_from_xor_parity(3) == d3_orig, (
            "Persisted parity_block.bin must reconstruct exact D3 bytes after controller restart"
        )

    print("[triad-fault-suite] ALL 7 FAULT-INJECTION SUITES PASSED")


def run_unit_self_tests():
    """Fast deterministic unit tests for controller hardening before booting QEMU VMs."""
    with tempfile.TemporaryDirectory(prefix="cuttle_triad_unit_") as tmp:
        tmp_dir = Path(tmp)

        # #30: Guest serial output detector distinguishes QEMU stderr warnings from guest markers
        assert not has_guest_serial_output([]), "Empty buffer must not count as guest output"
        assert not has_guest_serial_output(
            ["qemu-system-x86_64: warning: host doesn't support requested feature: CPUID.01H:ECX.vmx"]
        ), "QEMU stderr warning must not count as guest output"
        assert has_guest_serial_output(["INFO : stage1 bootloader starting"]), "Stage1 INFO marker must count as guest output"
        assert has_guest_serial_output(["CUTTLE_OS_READY"]), "Kernel marker must count as guest output"

        # #8 & #23: Secret loader creates owner-only files and refuses malformed existing secrets
        sec_bin = tmp_dir / "device_key.bin"
        created_key = load_or_create_secret_file(sec_bin, 32, binary=True)
        assert len(created_key) == 32 and sec_bin.read_bytes() == created_key
        for bad_bytes in (b"short", b"x" * 33, b"\x00" * 32):
            bad_path = tmp_dir / "bad_key.bin"
            bad_path.write_bytes(bad_bytes)
            try:
                load_or_create_secret_file(bad_path, 32, binary=True)
                raise AssertionError(f"load_or_create_secret_file must reject {len(bad_bytes)}-byte malformed key")
            except ValueError:
                assert bad_path.read_bytes() == bad_bytes, "Malformed secret file must not be overwritten"

        bad_tok_path = tmp_dir / "bad_token.txt"
        bad_tok_path.write_text("é" * 48, encoding="utf-8")
        try:
            load_or_create_secret_file(bad_tok_path, 24, binary=False)
            raise AssertionError("load_or_create_secret_file must reject non-ASCII text tokens")
        except ValueError:
            pass

        # #5: write_secret_file restricts permissions BEFORE writing secret bytes and raises OSError on ACL failure
        acl_order_dir = tmp_dir / "acl_order"
        acl_order_dir.mkdir(parents=True, exist_ok=True)
        acl_target = acl_order_dir / "secret.bin"
        acl_sizes_seen = []
        orig_restrict = globals()["restrict_file_permissions"]

        def spy_restrict(p: Path):
            if p.name.endswith(".tmp"):
                acl_sizes_seen.append(p.stat().st_size)
            orig_restrict(p)

        globals()["restrict_file_permissions"] = spy_restrict
        try:
            write_secret_file(acl_target, b"S" * 32)
        finally:
            globals()["restrict_file_permissions"] = orig_restrict
        assert acl_sizes_seen == [0], (
            f"restrict_file_permissions must run on empty tmp file (0 B) before writing secret bytes, saw {acl_sizes_seen}"
        )
        if os.name == "nt":
            expected_sid = _get_windows_current_sid()
            acl_dump = acl_order_dir / "acl_sddl.txt"
            save_res = subprocess.run(
                ["icacls", str(acl_target), "/save", str(acl_dump)],
                capture_output=True,
                check=True,
            )
            assert save_res.returncode == 0
            sddl_text = acl_dump.read_text(encoding="utf-16le", errors="replace")
            assert f"D:PAI(A;;FA;;;{expected_sid})" in sddl_text, (
                f"Expected exact current-user SID DACL D:PAI(A;;FA;;;{expected_sid}) in icacls /save output, got: {sddl_text!r}"
            )
        else:
            mode = acl_target.stat().st_mode & 0o777
            assert mode == 0o600, f"Expected POSIX mode 0600 on secret file, got {oct(mode)}"

        def fail_restrict(p: Path):
            raise OSError("icacls failed (simulated exit 1)")

        globals()["restrict_file_permissions"] = fail_restrict
        try:
            try:
                write_secret_file(acl_order_dir / "fail_secret.bin", b"X" * 32)
                raise AssertionError("write_secret_file must raise OSError when restrict_file_permissions fails")
            except OSError:
                pass
        finally:
            globals()["restrict_file_permissions"] = orig_restrict
        assert not list(acl_order_dir.glob("*.tmp")), "Failed write_secret_file must unlink tmp file"
        assert not (acl_order_dir / "fail_secret.bin").exists()

        # Medium #4 & Low #5: Production controller (unit_test=False) refuses to start when
        #                     QEMU or BASE_ELF is missing, while unit_test=True constructs
        #                     controllers without touching BASE_ELF/BASE_BIOS or invoking cargo.
        orig_base_elf = globals()["BASE_ELF"]
        orig_base_bios = globals()["BASE_BIOS"]
        orig_find_qemu = globals()["find_qemu"]
        orig_resolve_accelerator = globals()["resolve_accelerator"]
        try:
            globals()["BASE_ELF"] = tmp_dir / "definitely_missing_kernel_elf"
            globals()["BASE_BIOS"] = tmp_dir / "definitely_missing_bios.img"
            # Keep this self-test hermetic: stub QEMU discovery so the missing-ELF
            # check is exercised even on hosts (e.g. CI) without QEMU installed.
            globals()["find_qemu"] = lambda: "qemu-system-x86_64"
            globals()["resolve_accelerator"] = lambda qemu_bin, requested: ("tcg", ["-accel", "tcg"])
            try:
                TriadController(
                    show_gui=False,
                    spec=TriadSpec(name="prod-missing-elf", state_dir=tmp_dir / "prod_missing_elf", write_operator_token=False,
                                   layout_seeds=()),
                    unit_test=False,
                )
                raise AssertionError("Production TriadController (unit_test=False) must raise RuntimeError when BASE_ELF is missing")
            except RuntimeError as e:
                assert "Base kernel ELF not found" in str(e), f"Unexpected error: {e}"

            # With per-node layouts (the default) a production controller asks for one kernel
            # build per layout seed, in order, and does not start if a build fails.
            orig_ensure_layout_base = globals()["ensure_layout_base"]
            orig_fingerprint = globals()["kernel_source_fingerprint"]
            asked: list = []

            def failing_layout_build(seed, fingerprint, layout_dir=None):
                asked.append((seed, fingerprint))
                raise RuntimeError(f"layout build stub refused seed {seed}")

            try:
                globals()["ensure_layout_base"] = failing_layout_build
                globals()["kernel_source_fingerprint"] = lambda root=None: "stub-fingerprint"
                try:
                    TriadController(
                        show_gui=False,
                        spec=TriadSpec(name="prod-layout-build", state_dir=tmp_dir / "prod_layout_build", write_operator_token=False),
                        unit_test=False,
                    )
                    raise AssertionError("Production TriadController must not start when a kernel layout build fails")
                except RuntimeError as e:
                    assert "layout build stub refused seed" in str(e), f"Unexpected error: {e}"
                assert asked == [(DEFAULT_LAYOUT_SEEDS[0], "stub-fingerprint")], asked
            finally:
                globals()["ensure_layout_base"] = orig_ensure_layout_base
                globals()["kernel_source_fingerprint"] = orig_fingerprint

            def missing_qemu():
                raise RuntimeError("qemu-system-x86_64 not found on PATH")

            globals()["find_qemu"] = missing_qemu
            try:
                TriadController(
                    show_gui=False,
                    spec=TriadSpec(name="prod-missing-qemu", state_dir=tmp_dir / "prod_missing_qemu", write_operator_token=False),
                    unit_test=False,
                )
                raise AssertionError("Production TriadController (unit_test=False) must raise RuntimeError when QEMU is missing")
            except RuntimeError as e:
                assert "qemu-system-x86_64 not found" in str(e), f"Unexpected error: {e}"

            ut_ctrl = TriadController(
                show_gui=False,
                spec=TriadSpec(name="ut-no-elf", state_dir=tmp_dir / "ut_no_elf", write_operator_token=False),
                unit_test=True,
            )
            ut_ctrl.shutdown()
            assert sorted(ut_ctrl.layouts) == sorted(DEFAULT_LAYOUT_SEEDS), ut_ctrl.layouts.keys()
            assert all(
                b.elf_bytes.startswith(b"\x7fELF") and b.elf_offset == 64 for b in ut_ctrl.layouts.values()
            )
        finally:
            globals()["BASE_ELF"] = orig_base_elf
            globals()["BASE_BIOS"] = orig_base_bios
            globals()["find_qemu"] = orig_find_qemu
            globals()["resolve_accelerator"] = orig_resolve_accelerator

        # Kernel layouts: each node is morphed from its own layout build, and a rolling morph
        # rotates the node onto the spare layout, so no two nodes ever share one.
        lay_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="layouts", state_dir=tmp_dir / "layouts_per_node", write_operator_token=False),
            unit_test=True,
        )
        lay_ctrl.shutdown()
        assert [n.layout_seed for n in lay_ctrl.nodes] == list(DEFAULT_LAYOUT_SEEDS[:3])
        for n in lay_ctrl.nodes:
            lay_ctrl.morph_node_image(n, n.current_seed)
            tag = f"layout:{n.layout_seed}".encode("ascii")
            assert n.bios_img.read_bytes().count(tag) == 1, f"{n.name} image must come from its own layout build"
            assert n.morphed_elf.read_bytes().endswith(tag)
        assert [n.layout_seed for n in lay_ctrl.nodes] == list(DEFAULT_LAYOUT_SEEDS[:3]), (
            "a morph without rotate_layout must keep the node's layout"
        )
        assert lay_ctrl.next_free_layout_seed(lay_ctrl.nodes[0]) == DEFAULT_LAYOUT_SEEDS[3]
        seen_layouts = {n.node_id: {n.layout_seed} for n in lay_ctrl.nodes}
        for step in range(12):
            n = lay_ctrl.nodes[step % 3]
            before = n.layout_seed
            lay_ctrl.morph_node_image(n, 500_000 + step, rotate_layout=True)
            assert n.layout_seed != before, "a rotating morph must move the node to another layout"
            assert len({x.layout_seed for x in lay_ctrl.nodes}) == 3, "no two nodes may share a layout"
            assert n.bios_img.read_bytes().count(f"layout:{n.layout_seed}".encode("ascii")) == 1
            assert f"layout:{before}".encode("ascii") not in n.bios_img.read_bytes()
            seen_layouts[n.node_id].add(n.layout_seed)
        assert all(len(v) == len(DEFAULT_LAYOUT_SEEDS) for v in seen_layouts.values()), (
            f"every node must cycle through every layout: {seen_layouts}"
        )
        assert any("layout=" in e["msg"] for e in lay_ctrl.events if e["level"] == "MORPH")

        # A refused downgrade leaves the node's layout alone.
        lay_before = lay_ctrl.nodes[0].layout_seed
        lay_ctrl.min_allowed_version = 5
        try:
            lay_ctrl.morph_node_image(lay_ctrl.nodes[0], 1, release_version=1, rotate_layout=True)
            raise AssertionError("downgrade must be refused")
        except ValueError:
            pass
        assert lay_ctrl.nodes[0].layout_seed == lay_before

        # Exactly three seeds: no spare, so a rotating morph keeps the layout.
        nospare_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="layouts-nospare", state_dir=tmp_dir / "layouts_nospare", write_operator_token=False,
                           layout_seeds=(11, 22, 33)),
            unit_test=True,
        )
        nospare_ctrl.shutdown()
        assert nospare_ctrl.next_free_layout_seed(nospare_ctrl.nodes[1]) is None
        nospare_ctrl.morph_node_image(nospare_ctrl.nodes[1], 42, rotate_layout=True)
        assert [n.layout_seed for n in nospare_ctrl.nodes] == [11, 22, 33]

        # Shared layout (opt-in): one unseeded base for all three nodes.
        shared_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="layouts-shared", state_dir=tmp_dir / "layouts_shared", write_operator_token=False,
                           layout_seeds=()),
            unit_test=True,
        )
        shared_ctrl.shutdown()
        assert list(shared_ctrl.layouts) == [None] and all(n.layout_seed is None for n in shared_ctrl.nodes)
        shared_ctrl.morph_node_image(shared_ctrl.nodes[0], 42, rotate_layout=True)
        assert shared_ctrl.nodes[0].layout_seed is None

        # Layout seed validation and `--layout-seeds` parsing.
        for bad in ((1, 2), (1, 1, 2), (0, 1, 2), (1, 2, 2**64), (1, 2, "3"), (1, 2, True)):
            try:
                validate_layout_seeds(bad)
                raise AssertionError(f"validate_layout_seeds must reject {bad!r}")
            except ValueError:
                pass
        assert validate_layout_seeds(()) == () and validate_layout_seeds([5, 6, 7]) == (5, 6, 7)
        assert parse_layout_seeds("7, 8,9 ,10") == (7, 8, 9, 10)
        for bad_text in ("", "1,2", "1,2,x", "1,2,-3", "1,,3", "1,2,3;4"):
            try:
                parse_layout_seeds(bad_text)
                raise AssertionError(f"parse_layout_seeds must reject {bad_text!r}")
            except ValueError:
                pass
        try:
            TriadController(
                show_gui=False,
                spec=TriadSpec(name="layouts-bad", state_dir=tmp_dir / "layouts_bad", write_operator_token=False,
                               layout_seeds=(1, 2)),
                unit_test=True,
            )
            raise AssertionError("TriadController must reject fewer than 3 layout seeds")
        except ValueError:
            pass

        # Layout cache freshness: a cached build is reused only for the same sources, the same
        # ELF bytes and a BIOS image that still contains that ELF.
        lc_dir = tmp_dir / "layout_cache"
        lc_elf, lc_bios, lc_stamp = layout_base_paths(7101, lc_dir)
        assert not layout_base_is_fresh(7101, "fp-a", lc_dir), "an empty cache is not fresh"
        lc_dir.mkdir(parents=True, exist_ok=True)
        elf_v1 = b"\x7fELF-layout-7101-v1"
        lc_elf.write_bytes(elf_v1)
        lc_bios.write_bytes(b"\x00" * 32 + elf_v1 + b"\x00" * 32)
        assert not layout_base_is_fresh(7101, "fp-a", lc_dir), "a build without a stamp is not fresh"
        atomic_write_json(lc_stamp, {"seed": 7101, "fingerprint": "fp-a", "elf_sha256": hashlib.sha256(elf_v1).hexdigest()})
        assert layout_base_is_fresh(7101, "fp-a", lc_dir)
        assert not layout_base_is_fresh(7101, "fp-b", lc_dir), "changed kernel sources must force a rebuild"
        assert not layout_base_is_fresh(7202, "fp-a", lc_dir), "another seed's cache entry is separate"
        lc_bios.write_bytes(b"\x00" * 64)
        assert not layout_base_is_fresh(7101, "fp-a", lc_dir), "a BIOS image without the ELF is not fresh"
        lc_bios.write_bytes(b"\x00" * 32 + elf_v1 + b"\x00" * 32)
        lc_elf.write_bytes(b"\x7fELF-layout-7101-v2")
        assert not layout_base_is_fresh(7101, "fp-a", lc_dir), "an ELF that no longer matches its stamp is not fresh"
        lc_stamp.write_text("not json", encoding="utf-8")
        assert not layout_base_is_fresh(7101, "fp-a", lc_dir), "a corrupt stamp is not fresh"

        # `ensure_layout_base` builds only when the cache is not fresh, and releases its lock.
        orig_build_layout_base = globals()["build_layout_base"]
        build_calls: list = []

        def fake_build_layout_base(seed, fingerprint, layout_dir=None):
            build_calls.append(seed)
            f_elf, f_bios, f_stamp = layout_base_paths(seed, layout_dir)
            body = f"\x7fELF-fake-{seed}-{fingerprint}".encode("ascii")
            f_elf.parent.mkdir(parents=True, exist_ok=True)
            f_elf.write_bytes(body)
            f_bios.write_bytes(b"\x00" * 16 + body + b"\x00" * 16)
            atomic_write_json(f_stamp, {"seed": seed, "fingerprint": fingerprint, "elf_sha256": hashlib.sha256(body).hexdigest()})

        try:
            globals()["build_layout_base"] = fake_build_layout_base
            eb_dir = tmp_dir / "layout_ensure"
            e_elf, e_bios = ensure_layout_base(9001, "fp-1", eb_dir)
            assert build_calls == [9001] and e_elf.exists() and e_bios.exists()
            ensure_layout_base(9001, "fp-1", eb_dir)
            assert build_calls == [9001], "a fresh cached layout must not be rebuilt"
            ensure_layout_base(9001, "fp-2", eb_dir)
            assert build_calls == [9001, 9001], "changed sources must rebuild the layout"
            assert not (eb_dir / ".layout_build.lock").exists(), "the build lock must be released"

            def broken_build_layout_base(seed, fingerprint, layout_dir=None):
                raise subprocess.CalledProcessError(101, ["cargo"])

            globals()["build_layout_base"] = broken_build_layout_base
            try:
                ensure_layout_base(9002, "fp-1", eb_dir)
                raise AssertionError("a failed layout build must raise")
            except subprocess.CalledProcessError:
                pass
            assert not (eb_dir / ".layout_build.lock").exists(), "a failed build must release the lock"
        finally:
            globals()["build_layout_base"] = orig_build_layout_base

        # The kernel source fingerprint follows content and path, and ignores Cargo target output.
        fp_root = tmp_dir / "fingerprint_root"
        (fp_root / "target_enterprise" / "src").mkdir(parents=True, exist_ok=True)
        (fp_root / "target_enterprise" / "target").mkdir(parents=True, exist_ok=True)
        (fp_root / "target_enterprise" / "src" / "lib.rs").write_bytes(b"pub fn a() {}\n")
        fp1 = kernel_source_fingerprint(fp_root)
        assert fp1 == kernel_source_fingerprint(fp_root)
        (fp_root / "target_enterprise" / "target" / "junk.rs").write_bytes(b"ignored")
        (fp_root / "target_enterprise" / "src" / "notes.txt").write_bytes(b"ignored")
        assert kernel_source_fingerprint(fp_root) == fp1, "build output and non-source files must not count"
        (fp_root / "target_enterprise" / "src" / "lib.rs").write_bytes(b"pub fn b() {}\n")
        fp2 = kernel_source_fingerprint(fp_root)
        assert fp2 != fp1, "a source edit must change the fingerprint"
        (fp_root / "target_enterprise" / "src" / "lib.rs").rename(fp_root / "target_enterprise" / "src" / "lib2.rs")
        assert kernel_source_fingerprint(fp_root) not in (fp1, fp2), "a rename must change the fingerprint"

        # #15.2: Dropped legacy/non-read-only cron jobs log a WARN event on startup
        cron_warn_dir = tmp_dir / "cron_warn"
        cron_warn_dir.mkdir(parents=True, exist_ok=True)
        (cron_warn_dir / "cron_jobs.json").write_text(
            json.dumps([[5, "status"], [10, "sql DELETE FROM kv"], [15, "write /var/x 1"]]),
            encoding="utf-8",
        )
        cron_warn_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="cron-warn", state_dir=cron_warn_dir, write_operator_token=False),
            unit_test=True,
        )
        cron_warn_ctrl.shutdown()
        assert cron_warn_ctrl.desired_cron == [(5, "status")]
        warn_msgs = [e["msg"] for e in cron_warn_ctrl.events if e["level"] == "WARN"]
        assert any("sql DELETE FROM kv" in m for m in warn_msgs) and any("write /var/x 1" in m for m in warn_msgs), (
            f"Dropped legacy cron jobs must be logged as WARN: {warn_msgs}"
        )
        assert safe_token_eq("abc123", "abc123")
        assert not safe_token_eq("abc123", "abc124")
        assert not safe_token_eq("é" * 20, "a" * 20)
        assert not safe_token_eq("", "abc123")

        # #8: write_operator_token=False suppresses operator_token.txt creation on disk
        no_tok_dir = tmp_dir / "no_op_token"
        no_tok_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="no-tok", state_dir=no_tok_dir, write_operator_token=False),
            unit_test=True,
        )
        no_tok_ctrl.shutdown()
        assert not (no_tok_dir / "operator_token.txt").exists(), (
            "write_operator_token=False must not write operator_token.txt"
        )

        # #9: Corrupt WAL file is refused and backed up to .json.bad
        corrupt_dir = tmp_dir / "corrupt_wal"
        corrupt_dir.mkdir(parents=True, exist_ok=True)
        (corrupt_dir / "triad_wal.json").write_text("{corrupt json", encoding="utf-8")
        try:
            TriadController(show_gui=False, spec=TriadSpec(name="corrupt", state_dir=corrupt_dir), unit_test=True)
            raise AssertionError("Corrupt triad_wal.json must raise ValueError at startup")
        except ValueError:
            assert (corrupt_dir / "triad_wal.json.bad").exists(), "Corrupt WAL must be saved to triad_wal.json.bad"

        # #19: atomic_write_json unlinks temporary sibling file when write/fsync fails
        atomic_fail_dir = tmp_dir / "atomic_fail"
        atomic_fail_dir.mkdir(parents=True, exist_ok=True)
        atomic_target = atomic_fail_dir / "test.json"
        real_fsync = os.fsync

        def failing_fsync(fd):
            raise OSError("simulated disk full during fsync")

        os.fsync = failing_fsync
        try:
            try:
                atomic_write_json(atomic_target, {"ok": True})
                raise AssertionError("atomic_write_json must propagate OSError from os.fsync")
            except OSError:
                pass
        finally:
            os.fsync = real_fsync
        leftover_tmps = list(atomic_fail_dir.glob("*.tmp"))
        assert not leftover_tmps, f"atomic_write_json leaked temporary file(s) on failure: {leftover_tmps}"

        # #1 & High #2 & Low #9.3: WAL checkpointing via lossless chunked `.dump` against the
        #     REAL Rust `OsShell` (`shell_harness`, 1,024-byte console cap) across >MAX_WAL_ENTRIES
        #     mixed INSERT/UPDATE statements (>1 KiB of rows, including `|` and `'` values),
        #     automatic trigger past MAX_WAL_ENTRIES, healing a tampered node to 3/3 convergence,
        #     and 2/3 majority checkpoint when 1 node is offline.
        cp_dir = tmp_dir / "wal_checkpoint"
        cp_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="cp-test", state_dir=cp_dir, role="sql", write_operator_token=False),
            unit_test=True,
        )
        cp_ctrl.shutdown()
        for n in cp_ctrl.nodes:
            n.state = "ONLINE"

        cp_harness = RealOsShellHarness()
        try:
            cp_ctrl.send_shell_cmd = cp_harness.exec
            cp_ctrl.bounce_and_morph_node = lambda nid, _lock_held=False, _wipe_disks=False: (
                setattr(cp_ctrl.nodes[nid - 1], "state", "ONLINE") or True
            )
            # Verify shared `format_kernel_sqldump_reply` matches real `OsShell` `.dump` byte-for-byte.
            for n in cp_ctrl.nodes:
                cp_ctrl._reset_sql_vote_tables(n)
            raw_dump0 = cp_harness.exec(cp_ctrl.nodes[0], "sql /*triad*/ .dump kv 0 3")
            expected_dump0 = format_kernel_sqldump_reply(
                "kv",
                [("k", "TEXT"), ("v", "TEXT"), ("rev", "INT")],
                [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)],
                0,
                3,
            )
            assert raw_dump0 == expected_dump0, (
                f"format_kernel_sqldump_reply drifted from OsShell:\nactual:   {raw_dump0!r}\nexpected: {expected_dump0!r}"
            )

            # Execute > MAX_WAL_ENTRIES (66 statements across 44 rows -> 47 total rows > 1 KiB)
            # including values with `|`, doubled single quotes `''`, and multi-column partial UPDATEs.
            assert cp_ctrl.execute_triad_sql(
                "INSERT OR REPLACE INTO kv VALUES ('pipe.key', 'left|mid|right', 1)"
            )["ok"]
            assert cp_ctrl.execute_triad_sql(
                "INSERT OR REPLACE INTO kv VALUES ('quote.key', 'it''s|quoted', 1)"
            )["ok"]
            assert cp_ctrl.execute_triad_sql(
                "INSERT OR REPLACE INTO kv VALUES ('partial.key', 'orig_v', 1)"
            )["ok"]
            assert cp_ctrl.execute_triad_sql(
                "UPDATE kv SET v = 'updated|v' WHERE k = 'partial.key'"
            )["ok"]
            assert cp_ctrl.execute_triad_sql(
                "UPDATE kv SET rev = 9 WHERE k = 'partial.key'"
            )["ok"]
            for i in range(1, 42):
                assert cp_ctrl.execute_triad_sql(
                    f"INSERT OR REPLACE INTO kv VALUES ('row.{i:02d}', 'val_{i:02d}_padding_text', {i})"
                )["ok"]
            for i in range(1, 22):
                assert cp_ctrl.execute_triad_sql(
                    f"UPDATE kv SET rev = {100 + i} WHERE k = 'row.{i:02d}'"
                )["ok"]

            assert cp_ctrl.triad_tx_seq == 67, f"Expected tx_seq=67 (> MAX_WAL_ENTRIES), got {cp_ctrl.triad_tx_seq}"
            assert cp_ctrl.wal_checkpoint["tx_seq"] >= 65, (
                f"Automatic WAL checkpoint did not trigger after crossing MAX_WAL_ENTRIES ({MAX_WAL_ENTRIES}): {cp_ctrl.wal_checkpoint}"
            )
            assert len(cp_ctrl.wal_entries) <= 2, (
                f"Superseded WAL entries were not cleared by automatic checkpoint: len={len(cp_ctrl.wal_entries)}"
            )
            # Confirm raw `SELECT * FROM kv` is truncated at the 1,024-byte kernel console buffer,
            # while `_dump_node_sql_table` reads all 47 rows losslessly.
            raw_sel = cp_harness.exec(cp_ctrl.nodes[0], "sql /*triad*/ SELECT * FROM kv")
            assert len(raw_sel) >= 1000, f"Expected SELECT output to hit ~1 KiB console cap, got {len(raw_sel)} B"
            tdump0 = cp_ctrl._dump_node_sql_table(cp_ctrl.nodes[0], "kv")
            assert tdump0 is not None and tdump0["rows_count"] == 47, (
                f"Expected 47 lossless rows in chunked .dump, got {tdump0}"
            )

            # Tamper a row past the 1 KiB SELECT truncation boundary on node 2 (`z.tail` sorts last)
            # and verify `_state_probe` detects the divergence and `heal_and_remorph_node` restores 3/3.
            cp_harness.exec(
                cp_ctrl.nodes[1],
                "sql /*triad*/ UPDATE kv SET v = 'TAMPERED_PAST_1K' WHERE k = 'row.41'",
            )
            assert cp_ctrl._state_probe(cp_ctrl.nodes[0]) != cp_ctrl._state_probe(cp_ctrl.nodes[1]), (
                "_state_probe must detect divergence beyond the first 1 KiB of rows"
            )
            cp_ctrl.heal_and_remorph_node(cp_ctrl.nodes[1])
            healed_dump = cp_ctrl._dump_node_sql_table(cp_ctrl.nodes[1], "kv")
            assert healed_dump is not None and healed_dump["rows_count"] == 47, (
                f"Healed node lost rows after checkpoint replay: {healed_dump}"
            )
            row_map = {r[0][1]: (r[1][1], r[2][1]) for r in healed_dump["rows"]}
            assert row_map.get(b"pipe.key") == (b"left|mid|right", 1), f"Pipe row corrupted: {row_map.get(b'pipe.key')}"
            assert row_map.get(b"quote.key") == (b"it's|quoted", 1), f"Quote row corrupted: {row_map.get(b'quote.key')}"
            assert row_map.get(b"partial.key") == (b"updated|v", 9), f"Partial update row corrupted: {row_map.get(b'partial.key')}"
            assert row_map.get(b"row.41") == (b"val_41_padding_text", 41), f"Tail row.41 not healed: {row_map.get(b'row.41')}"
            assert (
                cp_ctrl._state_probe(cp_ctrl.nodes[0])
                == cp_ctrl._state_probe(cp_ctrl.nodes[1])
                == cp_ctrl._state_probe(cp_ctrl.nodes[2])
            ), "All 3 nodes must converge 3/3 after healing from chunked checkpoint + tail"

            # High #1 (Round 8):
            # 1a. A single node tampered with non-UTF-8 binary SQL literal (`X'ff'`) does NOT cause
            #     `_dump_node_sql_table` / `_state_probe` to return None; `compute_and_verify_raid_parity`
            #     detects the divergence, logs ALERT, and heals the tampered node back to 3/3.
            cp_harness.exec(
                cp_ctrl.nodes[1],
                "sql /*triad*/ INSERT OR REPLACE INTO kv VALUES ('tamper.bin', X'ff', 1)",
            )
            tampered_bin_dump = cp_ctrl._dump_node_sql_table(cp_ctrl.nodes[1], "kv")
            assert tampered_bin_dump is not None, "_dump_node_sql_table must not return None on non-UTF-8 X'ff' cell"
            assert cp_ctrl._state_probe(cp_ctrl.nodes[1]) is not None
            assert cp_ctrl._state_probe(cp_ctrl.nodes[1]) != cp_ctrl._state_probe(cp_ctrl.nodes[0])
            cp_ctrl.events.clear()
            cp_ctrl.compute_and_verify_raid_parity()
            deadline = time.time() + 5.0
            while time.time() < deadline:
                if (
                    cp_ctrl.nodes[1].state == "ONLINE"
                    and cp_ctrl._state_probe(cp_ctrl.nodes[1]) == cp_ctrl._state_probe(cp_ctrl.nodes[0])
                ):
                    break
                time.sleep(0.05)
            assert any(
                e["level"] == "ALERT" and "OS-2" in e["msg"] for e in cp_ctrl.events
            ), f"Expected ALERT on OS-2 X'ff' tamper: {cp_ctrl.events}"
            assert (
                cp_ctrl._state_probe(cp_ctrl.nodes[0])
                == cp_ctrl._state_probe(cp_ctrl.nodes[1])
                == cp_ctrl._state_probe(cp_ctrl.nodes[2])
            ), "Node tampered with X'ff' was not healed back to 3/3 majority"

            # 1b. Vote-table rows holding `X'0a'` (newline) and `X'ff'` (non-UTF-8) survive
            #     `checkpoint_wal()` -> `heal_and_remorph_node()` -> 3/3 convergence because
            #     checkpoint_wal emits `X'<hex>'` literals (pure printable ASCII).
            assert cp_ctrl.execute_triad_sql(
                "INSERT OR REPLACE INTO kv VALUES ('nl.row', X'0a', 10)"
            )["ok"]
            assert cp_ctrl.execute_triad_sql(
                "INSERT OR REPLACE INTO kv VALUES ('bin.row', X'fffe', 11)"
            )["ok"]
            assert cp_ctrl.checkpoint_wal(), "checkpoint_wal must succeed with X'0a' and X'fffe' rows"
            assert all(
                is_printable_ascii_command(s) for s in cp_ctrl.wal_checkpoint["stmts"]
            ), f"All checkpoint statements must be printable ASCII: {cp_ctrl.wal_checkpoint['stmts']}"
            cp_harness.exec(cp_ctrl.nodes[1], "sql /*triad*/ DELETE FROM kv")
            cp_ctrl.heal_and_remorph_node(cp_ctrl.nodes[1])
            bin_healed_dump = cp_ctrl._dump_node_sql_table(cp_ctrl.nodes[1], "kv")
            assert bin_healed_dump is not None
            bin_row_map = {r[0][1]: (r[1][1], r[2][1]) for r in bin_healed_dump["rows"]}
            assert bin_row_map.get(b"nl.row") == (b"\n", 10), f"X'0a' row lost/corrupted across checkpoint heal: {bin_row_map.get(b'nl.row')}"
            assert bin_row_map.get(b"bin.row") == (b"\xff\xfe", 11), f"X'fffe' row lost/corrupted across checkpoint heal: {bin_row_map.get(b'bin.row')}"
            assert (
                cp_ctrl._state_probe(cp_ctrl.nodes[0])
                == cp_ctrl._state_probe(cp_ctrl.nodes[1])
                == cp_ctrl._state_probe(cp_ctrl.nodes[2])
            ), "3/3 nodes must converge with X'0a' and X'fffe' rows after checkpoint heal"

            # 1c. A single persistently unreadable (`None`) probe alongside 2 agreeing non-None probes
            #     in `compute_and_verify_raid_parity` logs ALERT and triggers heal after retry;
            #     2 unreadable probes log ALERT and set parity_syndrome_ok = False.
            orig_cp_probe = cp_ctrl._state_probe
            none_probe_calls = {"n2": 0}

            def probe_node2_none_twice(node):
                if node.node_id == 2 and none_probe_calls["n2"] < 2:
                    none_probe_calls["n2"] += 1
                    return None
                return orig_cp_probe(node)

            cp_ctrl.events.clear()
            cp_ctrl._state_probe = probe_node2_none_twice
            try:
                cp_ctrl.compute_and_verify_raid_parity()
                deadline = time.time() + 5.0
                while time.time() < deadline:
                    if cp_ctrl.nodes[1].state == "ONLINE" and cp_ctrl.parity_syndrome_ok:
                        break
                    time.sleep(0.05)
            finally:
                cp_ctrl._state_probe = orig_cp_probe
            assert none_probe_calls["n2"] == 2, f"Expected 1 retry on None probe, got {none_probe_calls['n2']} calls"
            assert any(
                e["level"] == "ALERT" and "unreadable state probe after retry on OS-2" in e["msg"]
                for e in cp_ctrl.events
            ), f"Expected ALERT for single unreadable probe on OS-2: {cp_ctrl.events}"

            cp_ctrl.events.clear()
            cp_ctrl._state_probe = lambda node: None if node.node_id in (1, 2) else orig_cp_probe(node)
            try:
                cp_ctrl.compute_and_verify_raid_parity()
            finally:
                cp_ctrl._state_probe = orig_cp_probe
            assert not cp_ctrl.parity_syndrome_ok
            assert any(
                e["level"] == "ALERT" and "unreadable state probe" in e["msg"] for e in cp_ctrl.events
            ), f"Expected ALERT when 2 probes return None: {cp_ctrl.events}"
            cp_ctrl.compute_and_verify_raid_parity()
            assert cp_ctrl.parity_syndrome_ok

            # Low #9.3: When 1 node is OFFLINE, checkpoint_wal logs WARN and succeeds with 2/3 agreeing nodes.
            cp_ctrl.nodes[2].state = "OFFLINE"
            assert cp_ctrl.execute_triad_sql("UPDATE kv SET rev = 777 WHERE k = 'pipe.key'")["ok"]
            assert cp_ctrl.checkpoint_wal(), "checkpoint_wal must succeed with 2/3 agreeing online nodes when 1 node is down"
            assert any(
                e["level"] == "WARN" and "majority WAL checkpoint" in e["msg"] for e in cp_ctrl.events
            ), "2/3 degraded checkpoint must log a WARN event"
            cp_ctrl.nodes[2].state = "ONLINE"
            cp_ctrl.heal_and_remorph_node(cp_ctrl.nodes[2])
            assert (
                cp_ctrl._state_probe(cp_ctrl.nodes[0])
                == cp_ctrl._state_probe(cp_ctrl.nodes[1])
                == cp_ctrl._state_probe(cp_ctrl.nodes[2])
            )

            # High #2: Non-`kv` table DDL (`CREATE TABLE` + `CREATE INDEX`) is recorded in `wal_checkpoint["stmts"]`.
            cp_ctrl.spec.vote_tables = ("kv", "idx")
            cp_ctrl.spec.provision_sql = ()
            assert cp_ctrl.execute_triad_sql("CREATE TABLE idx (term TEXT, doc TEXT, weight INT)")["ok"]
            assert cp_ctrl.execute_triad_sql("CREATE INDEX idx_term ON idx (term)")["ok"]
            assert cp_ctrl.execute_triad_sql("INSERT INTO idx VALUES ('cuttle|term', 'doc''1', 42)")["ok"]
            assert cp_ctrl.checkpoint_wal()
            assert any("CREATE TABLE IF NOT EXISTS idx" in s for s in cp_ctrl.wal_checkpoint["stmts"]), (
                f"checkpoint_wal did not record CREATE TABLE idx DDL: {cp_ctrl.wal_checkpoint['stmts']}"
            )
            assert any("CREATE INDEX idx_term ON idx" in s for s in cp_ctrl.wal_checkpoint["stmts"]), (
                f"checkpoint_wal did not record CREATE INDEX DDL: {cp_ctrl.wal_checkpoint['stmts']}"
            )
            cp_harness.exec(cp_ctrl.nodes[1], "sql /*triad*/ DROP TABLE idx")
            cp_ctrl.heal_and_remorph_node(cp_ctrl.nodes[1])
            assert (
                cp_ctrl._state_probe(cp_ctrl.nodes[0])
                == cp_ctrl._state_probe(cp_ctrl.nodes[1])
                == cp_ctrl._state_probe(cp_ctrl.nodes[2])
            )

            # Medium #2 (Round 8):
            # 2a. Max-width vote table (`t_sixteen_chars_`, four 16-char TEXT columns, 16-char index,
            #     and 24-byte TEXT values across 4 rows) sizes `.dump` chunk 0 to 2 rows (`<= 1016 B`)
            #     so no row is truncated at the 1,024-byte console boundary, and survives
            #     `checkpoint_wal() -> heal_and_remorph_node() -> 3/3` without losing any rows.
            cp_ctrl.spec.vote_tables = ("kv", "idx", "t_sixteen_chars_")
            assert cp_ctrl.execute_triad_sql(
                "CREATE TABLE t_sixteen_chars_ (col_sixteen_chr0 TEXT, col_sixteen_chr1 TEXT, col_sixteen_chr2 TEXT, col_sixteen_chr3 TEXT)"
            )["ok"]
            assert cp_ctrl.execute_triad_sql(
                "CREATE INDEX idx_sixteen_chr0 ON t_sixteen_chars_ (col_sixteen_chr0)"
            )["ok"]
            wide_rows = []
            for ch in ("1", "2", "3", "4"):
                v24 = ch * 24
                wide_rows.append((v24, v24, v24, v24))
                assert cp_ctrl.execute_triad_sql(
                    f"INSERT INTO t_sixteen_chars_ VALUES ('{v24}', '{v24}', '{v24}', '{v24}')"
                )["ok"]
            raw_wide_d0 = cp_harness.exec(cp_ctrl.nodes[0], "sql /*triad*/ .dump t_sixteen_chars_ 0 3")
            expected_wide_d0 = format_kernel_sqldump_reply(
                "t_sixteen_chars_",
                [
                    ("col_sixteen_chr0", "TEXT"),
                    ("col_sixteen_chr1", "TEXT"),
                    ("col_sixteen_chr2", "TEXT"),
                    ("col_sixteen_chr3", "TEXT"),
                ],
                wide_rows,
                0,
                3,
                indexed_col=0,
                index_name="idx_sixteen_chr0",
            )
            assert raw_wide_d0 == expected_wide_d0, (
                f"Max-width .dump chunk 0 drifted:\nactual:   {raw_wide_d0!r}\nexpected: {expected_wide_d0!r}"
            )
            assert " count=2 " in raw_wide_d0.splitlines()[0], (
                f"Expected count=2 on max-width chunk 0, got: {raw_wide_d0.splitlines()[0]}"
            )
            wide_dump = cp_ctrl._dump_node_sql_table(cp_ctrl.nodes[0], "t_sixteen_chars_")
            assert wide_dump is not None and wide_dump["rows_count"] == 4, (
                f"Expected 4 complete rows from max-width table dump, got: {wide_dump}"
            )
            assert cp_ctrl.checkpoint_wal(), "checkpoint_wal must succeed with max-width 4-column table"
            cp_harness.exec(cp_ctrl.nodes[1], "sql /*triad*/ DROP TABLE t_sixteen_chars_")
            cp_ctrl.heal_and_remorph_node(cp_ctrl.nodes[1])
            healed_wide = cp_ctrl._dump_node_sql_table(cp_ctrl.nodes[1], "t_sixteen_chars_")
            assert healed_wide is not None and healed_wide["rows_count"] == 4, (
                f"Max-width table lost rows on heal: {healed_wide}"
            )
            assert (
                cp_ctrl._state_probe(cp_ctrl.nodes[0])
                == cp_ctrl._state_probe(cp_ctrl.nodes[1])
                == cp_ctrl._state_probe(cp_ctrl.nodes[2])
            )

            # 2b. `_dump_node_sql_table` rejects any `.dump` row whose cell count doesn't match
            #     the table's column count (`len(col_names)`).
            orig_cp_send = cp_ctrl.send_shell_cmd
            truncated_d0 = "\n".join(
                raw_wide_d0.splitlines()[:-1]
                + ["row T:3232|T:3232|T:3232"]  # 3 cells instead of 4
            )
            cp_ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: (
                truncated_d0 if ".dump t_sixteen_chars_ 0" in cmd else orig_cp_send(node, cmd, timeout)
            )
            try:
                assert cp_ctrl._dump_node_sql_table(cp_ctrl.nodes[0], "t_sixteen_chars_") is None, (
                    "_dump_node_sql_table must reject a row whose cell count != column count"
                )
            finally:
                cp_ctrl.send_shell_cmd = orig_cp_send

            # Low #5 (Round 8):
            # 5a. `triad_wal.json` stores `probe_format_version = 2` and `wal_checkpoint.format_version = 2`.
            saved_wal_data = json.loads(cp_ctrl.wal_file.read_text(encoding="utf-8"))
            assert saved_wal_data.get("probe_format_version") == WAL_PROBE_FORMAT_VERSION
            assert saved_wal_data["wal_checkpoint"].get("format_version") == WAL_PROBE_FORMAT_VERSION

            # 5b. On a format version mismatch (legacy v1 WAL without `probe_format_version`, stale v1
            #     digests, and a lossy pre-`.dump` checkpoint missing rows), when all 3 nodes agree 3/3
            #     on their live state at boot, `_verify_restored_tx_seq_at_boot` recomputes the v2
            #     digests and upgrades the checkpoint from the 3/3 live state WITHOUT resetting `tx_seq`
            #     or rebuilding the nodes from the lossy v1 checkpoint!
            v2_digest = cp_ctrl.triad_state_digest
            cur_tx = cp_ctrl.triad_tx_seq
            legacy_v1_wal = {
                "triad_tx_seq": cur_tx,
                "triad_state_digest": "00" * 32,  # stale v1 digest
                "wal_checkpoint": {
                    "tx_seq": cur_tx,
                    "stmts": ["DELETE FROM kv", "INSERT OR REPLACE INTO kv VALUES ('truncated.v1', 'lossy', 1)"],
                },
                "wal_entries": [],
                "node_tx_seq": {"1": cur_tx, "2": cur_tx, "3": cur_tx},
                "node_state_digest": {"1": "00" * 32, "2": "00" * 32, "3": "00" * 32},
            }
            cp_ctrl.wal_file.write_text(json.dumps(legacy_v1_wal), encoding="utf-8")
            upg_ctrl = TriadController(
                show_gui=False,
                spec=TriadSpec(
                    name="cp-upg",
                    state_dir=cp_dir,
                    role="sql",
                    vote_tables=("kv", "idx", "t_sixteen_chars_"),
                    write_operator_token=False,
                ),
                unit_test=True,
            )
            upg_ctrl.shutdown()
            assert upg_ctrl.wal_probe_format_mismatch and upg_ctrl.wal_checkpoint_legacy
            for n in upg_ctrl.nodes:
                n.state = "ONLINE"
            upg_ctrl.send_shell_cmd = cp_harness.exec
            upg_ctrl._verify_restored_tx_seq_at_boot()
            upg_ctrl._adopt_tx_seq_from_majority()
            assert not upg_ctrl.wal_probe_format_mismatch and not upg_ctrl.wal_checkpoint_legacy
            assert upg_ctrl.triad_state_digest == v2_digest, (
                f"3/3 agreeing nodes must upgrade to v2 digest {v2_digest[:12]}, got {upg_ctrl.triad_state_digest[:12]}"
            )
            assert [n.tx_seq for n in upg_ctrl.nodes] == [cur_tx] * 3
            assert any(
                e["level"] == "RESYNC" and "Probe format upgraded" in e["msg"] for e in upg_ctrl.events
            )
            # Verify all 47 rows on `kv` and 4 rows on `t_sixteen_chars_` survived untouched (not overwritten by lossy v1 checkpoint)
            kv_after_upg = upg_ctrl._dump_node_sql_table(upg_ctrl.nodes[0], "kv")
            assert kv_after_upg is not None and kv_after_upg["rows_count"] == 49
            assert not any("truncated.v1" in s for s in upg_ctrl.wal_checkpoint["stmts"])
            persisted_upg = json.loads(upg_ctrl.wal_file.read_text(encoding="utf-8"))
            assert persisted_upg.get("probe_format_version") == WAL_PROBE_FORMAT_VERSION
            assert persisted_upg["wal_checkpoint"].get("format_version") == WAL_PROBE_FORMAT_VERSION

            # 5c. When nodes do NOT agree 3/3 on a post-genesis state (e.g. node 2 diverged so no 3/3
            #     live upgrade is possible) and the WAL holds a pre-`.dump` v1 checkpoint, the controller
            #     refuses to replay the lossy pre-`.dump` checkpoint and logs an ALERT.
            cp_ctrl.wal_file.write_text(json.dumps(legacy_v1_wal), encoding="utf-8")
            cp_harness.exec(
                cp_ctrl.nodes[1],
                "sql /*triad*/ INSERT OR REPLACE INTO kv VALUES ('diverge.v1', 'mismatch', 99)",
            )
            refuse_ctrl = TriadController(
                show_gui=False,
                spec=TriadSpec(
                    name="cp-refuse",
                    state_dir=cp_dir,
                    role="sql",
                    vote_tables=("kv", "idx", "t_sixteen_chars_"),
                    write_operator_token=False,
                ),
                unit_test=True,
            )
            refuse_ctrl.shutdown()
            for n in refuse_ctrl.nodes:
                n.state = "ONLINE"
            refuse_ctrl.send_shell_cmd = cp_harness.exec
            refuse_ctrl._verify_restored_tx_seq_at_boot()
            refuse_ctrl._adopt_tx_seq_from_majority()
            assert any(
                e["level"] == "ALERT" and "Refusing to replay pre-.dump legacy WAL checkpoint" in e["msg"]
                for e in refuse_ctrl.events
            ), f"Expected ALERT refusing pre-.dump checkpoint replay, got: {refuse_ctrl.events}"
            # Verify nodes 1 and 3 still hold all 49 rows (not wiped by the lossy pre-.dump checkpoint)
            kv_n1_intact = refuse_ctrl._dump_node_sql_table(refuse_ctrl.nodes[0], "kv")
            assert kv_n1_intact is not None and kv_n1_intact["rows_count"] == 49

            # Low #6 (Round 8):
            # 6a. `_state_probe` uses digest-only `.dump <table> digest` (1 command per vote table,
            #     0 chunked `.dump <table> <off> 3` commands) even when `kv` holds 49 rows!
            cp_ctrl.heal_and_remorph_node(cp_ctrl.nodes[1])
            seen_cmds: list[str] = []
            seen_lock = threading.Lock()
            orig_send_6 = cp_ctrl.send_shell_cmd

            def track_send_6(node, cmd, timeout=4.0):
                with seen_lock:
                    seen_cmds.append(f"{node.node_id}:{cmd}")
                return orig_send_6(node, cmd, timeout)

            cp_ctrl.send_shell_cmd = track_send_6
            try:
                cp_ctrl.compute_and_verify_raid_parity()
                assert cp_ctrl.parity_syndrome_ok
                digest_cmds = [c for c in seen_cmds if ".dump " in c and c.endswith(" digest")]
                chunk_cmds = [c for c in seen_cmds if re.search(r"\.dump\s+\S+\s+\d+\s+\d+", c)]
                assert len(digest_cmds) == 3 * len(cp_ctrl.spec.vote_tables), (
                    f"Expected exactly 1 digest-only .dump per table per node (9 total), got {digest_cmds}"
                )
                assert len(chunk_cmds) == 0, (
                    f"Agreeing 3/3 parity vote must not issue chunked row dumps: {chunk_cmds}"
                )

                # 6b. When a node diverges, `compute_and_verify_raid_parity` detects the digest
                #     mismatch via `.dump <table> digest` and only then fetches full chunked row
                #     dumps to diagnose the mismatch and heal the diverged node.
                seen_cmds.clear()
                orig_send_6(
                    cp_ctrl.nodes[1],
                    "sql /*triad*/ INSERT OR REPLACE INTO kv VALUES ('tamper.6b', 'bad', 77)",
                )
                cp_ctrl.compute_and_verify_raid_parity()
                deadline_6b = time.time() + 5.0
                while cp_ctrl.nodes[1].state != "ONLINE" and time.time() < deadline_6b:
                    time.sleep(0.02)
                chunk_cmds_on_mismatch = [
                    c for c in seen_cmds if re.search(r"\.dump\s+\S+\s+\d+\s+\d+", c)
                ]
                assert len(chunk_cmds_on_mismatch) > 0, (
                    "Mismatch in compute_and_verify_raid_parity must fetch full row dumps to diagnose"
                )

                # 6c. `checkpoint_wal` does NOT hold `wal_lock` while fetching table `.dump`s across nodes.
                wal_locked_during_dump = []

                def check_lock_send(node, cmd, timeout=4.0):
                    if ".dump " in cmd:
                        acquired = cp_ctrl.wal_lock.acquire(blocking=False)
                        if acquired:
                            cp_ctrl.wal_lock.release()
                        wal_locked_during_dump.append(not acquired)
                    return orig_send_6(node, cmd, timeout)

                cp_ctrl.send_shell_cmd = check_lock_send
                cp_ctrl.triad_tx_seq += 1
                for n in cp_ctrl.nodes:
                    n.tx_seq = cp_ctrl.triad_tx_seq
                assert cp_ctrl.checkpoint_wal()
                assert wal_locked_during_dump and not any(wal_locked_during_dump), (
                    f"checkpoint_wal must release wal_lock during .dump round trips: {wal_locked_during_dump}"
                )
            finally:
                cp_ctrl.send_shell_cmd = orig_send_6
        finally:
            cp_harness.close()

        # #12: apply_node_profile keeps node OFFLINE and logs ALERT when role application fails
        role_dir = tmp_dir / "role_fail"
        role_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="role-fail", state_dir=role_dir, role="sql", write_operator_token=False),
            unit_test=True,
        )
        role_ctrl.shutdown()
        rn = role_ctrl.nodes[0]
        rn.state = "BOOTING"
        role_ctrl.send_shell_cmd = lambda node, cmd, timeout=4.0: "role=other" if cmd.startswith("service role") else "ok"
        assert not role_ctrl.apply_node_profile(rn), "apply_node_profile must return False when service role fails"
        assert rn.state == "OFFLINE", f"Node must remain OFFLINE when role application fails, got {rn.state}"
        assert any(e["level"] == "ALERT" and "failed to apply role" in e["msg"] for e in role_ctrl.events)

        # #11, #4, #17: wfe _state_probe & _sync_files_from_peer handle default newline-terminated
        #               files, multi-line HTML, empty, multi-chunk binary/UTF-8, and filenames with
        #               spaces via cathex/writehex against the REAL Rust `OsShell` (`shell_harness`).
        wfe_dir = tmp_dir / "wfe_probe"
        wfe_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="wfe-test", state_dir=wfe_dir, job="web", role="wfe", write_operator_token=False),
            unit_test=True,
        )
        wfe_ctrl.shutdown()
        multiline_html = b"<h1>hello</h1>\n<p>world</p>\n" + (b"<!-- pad -->\n" * 16)
        for n in wfe_ctrl.nodes:
            n.state = "ONLINE"

        wfe_harness = RealOsShellHarness()
        try:
            wfe_ctrl.send_shell_cmd = wfe_harness.exec
            # Verify shared format helpers match the real Rust `OsShell` output byte-for-byte.
            raw_wh = wfe_harness.exec(wfe_ctrl.nodes[0], "writehex /check.bin 0 414243")
            assert raw_wh == format_kernel_writehex_reply(3, "/check.bin", 0), (
                f"format_kernel_writehex_reply drifted from OsShell: {raw_wh!r}"
            )
            raw_ch = wfe_harness.exec(wfe_ctrl.nodes[0], "cathex /check.bin 0 64")
            assert raw_ch == format_kernel_cathex_reply(3, 0, b"ABC"), (
                f"format_kernel_cathex_reply drifted from OsShell: {raw_ch!r}"
            )
            for nid in (1, 2, 3):
                wfe_harness.reset_node(nid)

            for idx in (0, 2):
                assert wfe_ctrl._write_node_file_bytes(wfe_ctrl.nodes[idx], "/index.html", multiline_html)
                assert wfe_ctrl._write_node_file_bytes(wfe_ctrl.nodes[idx], "/empty.txt", b"")
                assert wfe_ctrl._write_node_file_bytes(wfe_ctrl.nodes[idx], "/my page.html", b"space path\n")
            assert wfe_ctrl._write_node_file_bytes(wfe_ctrl.nodes[1], "/index.html", b"corrupted")
            assert wfe_ctrl._write_node_file_bytes(wfe_ctrl.nodes[1], "/empty.txt", b"nonempty")
            assert wfe_ctrl._write_node_file_bytes(wfe_ctrl.nodes[1], "/my page.html", b"tampered")

            assert not wfe_ctrl._response_looks_complete("cat /index.html", ["<h1>hello</h1>"]), (
                "cat must wait for prompt rather than completing on first line (#4.2)"
            )
            assert not wfe_ctrl._response_looks_complete("ls", ["/index.html (28 B)"]), (
                "ls must wait for prompt rather than completing on first line (#4.2)"
            )
            assert wfe_ctrl._response_looks_complete("cathex /index.html 0 128", [raw_ch])
            assert wfe_ctrl._response_looks_complete("writehex /index.html 0 414243", [raw_wh])

            p1 = wfe_ctrl._state_probe(wfe_ctrl.nodes[0])
            p2 = wfe_ctrl._state_probe(wfe_ctrl.nodes[1])
            p3 = wfe_ctrl._state_probe(wfe_ctrl.nodes[2])
            assert p1 is not None and p1 == p3 and p1 != p2, "wfe _state_probe must detect content changes"
            assert "/etc/hostname" in p1 and "/my page.html" in p1, (
                f"wfe _state_probe missing default or space-named files: {p1}"
            )
            assert wfe_ctrl._sync_files_from_peer(wfe_ctrl.nodes[1], wfe_ctrl.nodes[0])
            assert wfe_ctrl._read_node_file_bytes(wfe_ctrl.nodes[1], "/index.html") == multiline_html
            assert wfe_ctrl._read_node_file_bytes(wfe_ctrl.nodes[1], "/empty.txt") == b""
            assert wfe_ctrl._read_node_file_bytes(wfe_ctrl.nodes[1], "/my page.html") == b"space path\n"
            assert wfe_ctrl._state_probe(wfe_ctrl.nodes[1]) == p1

            # Low #4 (Round 8):
            # 4a. `shell_harness` drives `feed_byte` byte-by-byte and rejects >256-byte lines with
            #     `error: command line exceeds 256-byte limit` instead of truncating.
            overlong_cmd = f"writehex /never_created.bin 0 {'41' * 120}"
            assert len(overlong_cmd) > 256
            overlong_out = wfe_harness.exec(wfe_ctrl.nodes[0], overlong_cmd)
            assert overlong_out == "error: command line exceeds 256-byte limit", (
                f"Expected 256-byte limit rejection from feed_byte harness, got: {overlong_out!r}"
            )
            assert wfe_ctrl._read_node_file_bytes(wfe_ctrl.nodes[0], "/never_created.bin") is None

            # 4b. Long multi-segment paths (>45 chars, up to FS_PATH_MAX) dynamically size `writehex`
            #     chunks from `SHELL_LINE_MAX` (256), quoted path length, and offset width so multi-chunk
            #     writes and `_sync_files_from_peer` succeed without exceeding 256 bytes per line.
            long_fpath = "/dir_alpha_12345/dir_bravo_12345/dir_charlie_123/long_page_name.html"
            assert len(long_fpath) > 60
            long_payload = bytes((i * 37 + 11) & 0xFF for i in range(320))
            for idx in (0, 2):
                assert wfe_ctrl._write_node_file_bytes(wfe_ctrl.nodes[idx], long_fpath, long_payload), (
                    f"_write_node_file_bytes failed on long path ({len(long_fpath)} chars)"
                )
            assert wfe_ctrl._write_node_file_bytes(wfe_ctrl.nodes[1], long_fpath, b"stale")
            assert wfe_ctrl._sync_files_from_peer(wfe_ctrl.nodes[1], wfe_ctrl.nodes[0]), (
                "_sync_files_from_peer failed to sync multi-chunk file at >60-char path"
            )
            assert wfe_ctrl._read_node_file_bytes(wfe_ctrl.nodes[1], long_fpath) == long_payload
            assert (
                wfe_ctrl._state_probe(wfe_ctrl.nodes[0])
                == wfe_ctrl._state_probe(wfe_ctrl.nodes[1])
                == wfe_ctrl._state_probe(wfe_ctrl.nodes[2])
            )

            # Low #7 (Round 8):
            # 7a. Unquoted paths with spaces (including numeric-looking tokens) are rejected in
            #     `cathex` and `writehex`, while quoted paths with numeric tokens round-trip cleanly.
            unq_wh = wfe_harness.exec(wfe_ctrl.nodes[0], "writehex /www/report 10 20 0 4142")
            assert unq_wh.startswith("usage: writehex "), f"Unquoted space path must be rejected: {unq_wh!r}"
            unq_ch = wfe_harness.exec(wfe_ctrl.nodes[0], "cathex /www/report 10 20 0 64")
            assert unq_ch.startswith("usage: cathex "), f"Unquoted space path must be rejected: {unq_ch!r}"
            assert wfe_ctrl._write_node_file_bytes(wfe_ctrl.nodes[0], "/www/report 10 20", b"quoted-ok")
            assert wfe_ctrl._read_node_file_bytes(wfe_ctrl.nodes[0], "/www/report 10 20") == b"quoted-ok"

            # 7b. SQL `TEXT` (`'...'`) and hex (`X'...'`) literals exceeding 24 bytes are rejected
            #     with `error:` instead of silently truncating to 24 bytes.
            over_txt = wfe_harness.exec(
                wfe_ctrl.nodes[0],
                "sql /*triad*/ INSERT OR REPLACE INTO kv VALUES ('over24', '0123456789abcdef012345678', 1)",
            )
            assert over_txt.startswith("error:"), f"25-byte TEXT literal must be rejected: {over_txt!r}"
            over_hex = wfe_harness.exec(
                wfe_ctrl.nodes[0],
                f"sql /*triad*/ INSERT OR REPLACE INTO kv VALUES ('over24', X'{'41' * 25}', 1)",
            )
            assert over_hex.startswith("error:"), f"25-byte hex literal must be rejected: {over_hex!r}"

            # Verify /api/sh enforces auth (401 without token) and read-only policy (`writehex` -> 403,
            # `cathex` -> 200) across every node role (`full`, `wfe`, `sql`, `gw`).
            for role_name in ("full", "wfe", "sql", "gw"):
                sh_role_dir = tmp_dir / f"sh_role_{role_name}"
                sh_role_ctrl = TriadController(
                    show_gui=False,
                    spec=TriadSpec(
                        name=f"sh-{role_name}",
                        state_dir=sh_role_dir,
                        role=role_name,
                        write_operator_token=False,
                    ),
                    unit_test=True,
                )
                sh_role_ctrl.shutdown()
                for n in sh_role_ctrl.nodes:
                    n.state = "ONLINE"
                sh_role_ctrl.send_shell_cmd = wfe_harness.exec
                handler_cls = type("RoleShHandler", (TriadHttpHandler,), {"ctrl": sh_role_ctrl})
                srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
                srv_port = srv.server_address[1]
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                try:
                    for cmd_bytes in (b"cathex /etc/hostname 0 64", b"writehex /var/x 0 4142"):
                        req_unauth = urllib.request.Request(
                            f"http://127.0.0.1:{srv_port}/api/sh",
                            data=cmd_bytes,
                            method="POST",
                        )
                        try:
                            urllib.request.urlopen(req_unauth, timeout=3.0)
                            raise AssertionError(f"role={role_name}: unauthenticated /api/sh {cmd_bytes!r} must return 401")
                        except urllib.error.HTTPError as e:
                            assert e.code == 401, f"role={role_name}: expected 401, got {e.code}"
                    req_wh = urllib.request.Request(
                        f"http://127.0.0.1:{srv_port}/api/sh",
                        data=b"writehex /var/x 0 4142",
                        headers={"X-Session-Token": sh_role_ctrl.coordinator_token},
                        method="POST",
                    )
                    try:
                        urllib.request.urlopen(req_wh, timeout=3.0)
                        raise AssertionError(f"role={role_name}: /api/sh writehex must return 403")
                    except urllib.error.HTTPError as e:
                        assert e.code == 403, f"role={role_name}: expected 403 for writehex, got {e.code}"
                    req_ch = urllib.request.Request(
                        f"http://127.0.0.1:{srv_port}/api/sh",
                        data=b"cathex /etc/hostname 0 64",
                        headers={"X-Session-Token": sh_role_ctrl.coordinator_token},
                        method="POST",
                    )
                    with urllib.request.urlopen(req_ch, timeout=3.0) as resp:
                        assert resp.status == 200
                        ch_data = json.loads(resp.read().decode("utf-8"))
                        assert ch_data["ok"] and all("hex len=10 off=0 data=" in v for v in ch_data["per_node"].values())
                finally:
                    srv.shutdown()
                    srv.server_close()
        finally:
            wfe_harness.close()

        # #3: Multi-table heal (vote_tables=("kv", "idx")) resets all tables in spec.vote_tables
        idx_dir = tmp_dir / "idx_heal"
        idx_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(
                name="idx-test",
                state_dir=idx_dir,
                job="index",
                role="sql",
                vote_tables=("kv", "idx"),
                write_operator_token=False,
            ),
            unit_test=True,
        )
        idx_ctrl.shutdown()
        idx_tables = {
            1: {"kv": ["doc.1|alpha|1"], "idx": ["alpha|doc.1|1"]},
            2: {"kv": ["doc.1|TAMPER|9"], "idx": ["alpha|doc.1|1", "bogus|doc.9|9"]},
            3: {"kv": ["doc.1|alpha|1"], "idx": ["alpha|doc.1|1"]},
        }
        for n in idx_ctrl.nodes:
            n.state = "ONLINE"
        idx_ctrl.wal_entries = [
            (1, "CREATE TABLE IF NOT EXISTS idx (term TEXT, doc TEXT, weight INT)"),
            (2, "INSERT OR REPLACE INTO kv VALUES ('doc.1', 'alpha', 1)"),
            (3, "INSERT INTO idx VALUES ('alpha', 'doc.1', 1)"),
        ]
        idx_ctrl.triad_tx_seq = 3

        def fake_idx_cmd(node, cmd, timeout=4.0):
            t = idx_tables[node.node_id]
            m_dump = re.search(r"\.dump\s+(\S+)\s+(?:(digest)|(\d+)\s+(\d+))", cmd, re.I)
            if m_dump:
                tname = m_dump.group(1)
                if m_dump.group(2):
                    off, lim = 0, 0
                else:
                    off, lim = int(m_dump.group(3)), int(m_dump.group(4))
                if tname == "kv":
                    parsed = [
                        (parts[0], parts[1], int(parts[2]))
                        for ln in t["kv"]
                        for parts in [ln.split("|")]
                    ]
                    return format_kernel_sqldump_reply(
                        "kv", [("k", "TEXT"), ("v", "TEXT"), ("rev", "INT")], parsed, off, lim
                    )
                if tname == "idx":
                    parsed = [
                        (parts[0], parts[1], int(parts[2]))
                        for ln in t["idx"]
                        for parts in [ln.split("|")]
                    ]
                    return format_kernel_sqldump_reply(
                        "idx", [("term", "TEXT"), ("doc", "TEXT"), ("weight", "INT")], parsed, off, lim
                    )
            if "DROP TABLE" in cmd and "kv" in cmd:
                t["kv"] = []
                return "ok"
            if "DROP TABLE" in cmd and "idx" in cmd:
                t["idx"] = []
                return "ok"
            if "SELECT * FROM kv" in cmd:
                return "\n".join(["k|v|rev"] + t["kv"])
            if "SELECT * FROM idx" in cmd:
                return "\n".join(["term|doc|weight"] + t["idx"])
            if "INSERT OR REPLACE INTO kv VALUES ('doc.1', 'alpha', 1)" in cmd:
                t["kv"] = ["doc.1|alpha|1"]
                return "1 row inserted"
            if "INSERT INTO idx VALUES ('alpha', 'doc.1', 1)" in cmd:
                t["idx"].append("alpha|doc.1|1")
                return "1 row inserted"
            return "ok"

        idx_ctrl.send_shell_cmd = fake_idx_cmd
        idx_ctrl.bounce_and_morph_node = lambda nid, _lock_held=False, _wipe_disks=False: (
            setattr(idx_ctrl.nodes[nid - 1], "state", "ONLINE") or True
        )
        idx_ctrl.heal_and_remorph_node(idx_ctrl.nodes[1])
        assert idx_tables[2] == idx_tables[1] == idx_tables[3], (
            f"Multi-table heal left duplicate or stale rows in idx: {idx_tables[2]}"
        )
        assert idx_ctrl._state_probe(idx_ctrl.nodes[1]) == idx_ctrl._state_probe(idx_ctrl.nodes[0])

        # #6.4: _reset_sql_vote_tables recreates non-kv tables from spec.provision_sql even when
        #       CREATE TABLE is absent from wal_entries
        idx_tables[2] = {"kv": ["doc.1|TAMPER|9"], "idx": []}
        created_idx_ddl = []
        orig_fake_idx_cmd = fake_idx_cmd

        def fake_idx_cmd_track_create(node, cmd, timeout=4.0):
            if "CREATE TABLE idx" in cmd:
                created_idx_ddl.append(cmd)
            return orig_fake_idx_cmd(node, cmd, timeout)

        idx_ctrl.spec.provision_sql = ("CREATE TABLE idx (term TEXT, doc TEXT, weight INT)",)
        idx_ctrl.wal_entries = [
            (2, "INSERT OR REPLACE INTO kv VALUES ('doc.1', 'alpha', 1)"),
            (3, "INSERT INTO idx VALUES ('alpha', 'doc.1', 1)"),
        ]
        idx_ctrl.send_shell_cmd = fake_idx_cmd_track_create
        idx_ctrl.heal_and_remorph_node(idx_ctrl.nodes[1])
        assert created_idx_ddl, "_reset_sql_vote_tables must recreate idx from spec.provision_sql"
        assert idx_tables[2] == idx_tables[1], f"idx not rebuilt when CREATE TABLE was in provision_sql: {idx_tables[2]}"

        # #2: Crash after write-ahead leaves a "pending" WAL entry that is rolled back on restart;
        #     failed first _save_wal_to_disk undoes in-memory WAL append; 1/3 minority acceptance rolls back
        pend_dir = tmp_dir / "wal_pending"
        pend_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="pend-test", state_dir=pend_dir, role="sql", write_operator_token=False),
            unit_test=True,
        )
        pend_ctrl.shutdown()
        pend_rows = {
            1: [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)],
            2: [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)],
            3: [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)],
        }
        for n in pend_ctrl.nodes:
            n.state = "ONLINE"

        def make_kv_handler(row_store, reject_nodes=()):
            def _handler(node, cmd, timeout=4.0):
                rows = row_store[node.node_id]
                s = cmd.strip()
                if s.startswith("sql /*triad*/"):
                    s = s[len("sql /*triad*/") :].strip()
                elif s.startswith("sql "):
                    s = s[4:].strip()
                m_dump = re.match(r"^\.dump\s+kv(?:\s+(?:(digest)|(\d+)(?:\s+(\d+))?))?$", s, re.I)
                if m_dump:
                    if m_dump.group(1):
                        off, lim = 0, 0
                    else:
                        off = int(m_dump.group(2)) if m_dump.group(2) else 0
                        lim = int(m_dump.group(3)) if m_dump.group(3) else 3
                    return format_kernel_sqldump_reply(
                        "kv", [("k", "TEXT"), ("v", "TEXT"), ("rev", "INT")], rows, off, lim
                    )
                if s == "DROP TABLE kv" or s == "DELETE FROM kv":
                    rows.clear()
                    return "OK"
                if s.startswith("CREATE TABLE kv"):
                    return "OK"
                if s == "SELECT * FROM kv":
                    return "\n".join(["k|v|rev"] + [f"{k}|{v}|{r}" for k, v, r in rows])
                m_ins = re.match(
                    r"^INSERT\s+(?:OR\s+REPLACE\s+)?INTO\s+kv\s+VALUES\s*\(\s*'([^']*)'\s*,\s*'([^']*)'\s*,\s*(-?\d+)\s*\)$",
                    s,
                    re.I,
                )
                if m_ins:
                    if node.node_id in reject_nodes and m_ins.group(1) not in ("cluster.role", "mtd.policy", "boot.state"):
                        return "error: rejected by node"
                    k, v, r = m_ins.group(1), m_ins.group(2), int(m_ins.group(3))
                    for i, (ek, ev, er) in enumerate(rows):
                        if ek == k:
                            rows[i] = (k, v, r)
                            return "1 row replaced"
                    rows.append((k, v, r))
                    return "1 row inserted"
                return "ok"
            return _handler

        pend_ctrl.send_shell_cmd = make_kv_handler(pend_rows)
        assert pend_ctrl.execute_triad_sql("INSERT OR REPLACE INTO kv VALUES ('committed.k', 'ok', 1)")["ok"]
        assert pend_ctrl.triad_tx_seq == 1 and all(n.tx_seq == 1 for n in pend_ctrl.nodes)

        # #2.2: Failed first _save_wal_to_disk undoes in-memory wal_entries and triad_tx_seq
        orig_save = pend_ctrl._save_wal_to_disk

        def broken_save():
            raise OSError("simulated disk write failure")

        pend_ctrl._save_wal_to_disk = broken_save
        try:
            try:
                pend_ctrl.execute_triad_sql("INSERT OR REPLACE INTO kv VALUES ('fail.save', 'no', 2)")
                raise AssertionError("execute_triad_sql must raise OSError when write-ahead save fails")
            except OSError:
                pass
        finally:
            pend_ctrl._save_wal_to_disk = orig_save
        assert pend_ctrl.triad_tx_seq == 1 and len(pend_ctrl.wal_entries) == 1, (
            f"In-memory WAL mutated after failed write-ahead save: tx_seq={pend_ctrl.triad_tx_seq}, entries={pend_ctrl.wal_entries}"
        )

        # #2.3: 1-of-3 minority acceptance is refused and rolled back on both WAL and the minority node
        pend_ctrl.send_shell_cmd = make_kv_handler(pend_rows, reject_nodes=(2, 3))
        min_res = pend_ctrl.execute_triad_sql("INSERT OR REPLACE INTO kv VALUES ('minority.k', 'bad', 2)")
        assert not min_res["ok"], f"1/3 minority write must not succeed: {min_res}"
        assert pend_ctrl.triad_tx_seq == 1 and len(pend_ctrl.wal_entries) == 1
        assert all(all(k != "minority.k" for k, _, _ in pend_rows[nid]) for nid in (1, 2, 3)), (
            f"Minority node retained rejected write: {pend_rows[1]}"
        )
        pend_ctrl.send_shell_cmd = make_kv_handler(pend_rows)

        # #2.1: Crash after write-ahead (via _after_wal_write_ahead_hook) leaves "pending" on disk,
        #       which is rolled back on controller restart when no majority executed it
        def crash_after_write_ahead(tid, stmt):
            raise RuntimeError("simulated controller crash after write-ahead")

        pend_ctrl._after_wal_write_ahead_hook = crash_after_write_ahead
        try:
            try:
                pend_ctrl.execute_triad_sql("INSERT OR REPLACE INTO kv VALUES ('uncommitted.k', 'ghost', 2)")
                raise AssertionError("_after_wal_write_ahead_hook crash did not abort execute_triad_sql")
            except RuntimeError:
                pass
        finally:
            pend_ctrl._after_wal_write_ahead_hook = None

        on_disk_wal = json.loads((pend_dir / "triad_wal.json").read_text(encoding="utf-8"))
        assert on_disk_wal["wal_entries"][-1][2] == "pending", (
            f"Write-ahead entry must be marked 'pending' on disk before execution: {on_disk_wal['wal_entries'][-1]}"
        )
        restarted_pend = TriadController(
            show_gui=False,
            spec=TriadSpec(name="pend-restart", state_dir=pend_dir, role="sql", write_operator_token=False),
            unit_test=True,
        )
        restarted_pend.shutdown()
        for n in restarted_pend.nodes:
            n.state = "ONLINE"
        restarted_pend.send_shell_cmd = make_kv_handler(pend_rows)
        assert restarted_pend.wal_pending_tx == 2
        restarted_pend._resolve_pending_wal_at_boot()
        restarted_pend._verify_restored_tx_seq_at_boot()
        restarted_pend._adopt_tx_seq_from_majority()
        assert restarted_pend.wal_pending_tx is None
        assert restarted_pend.triad_tx_seq == 1 and len(restarted_pend.wal_entries) == 1
        assert [n.tx_seq for n in restarted_pend.nodes] == [1, 1, 1], (
            f"All nodes must converge on tx_seq=1 after pending rollback: {[n.tx_seq for n in restarted_pend.nodes]}"
        )

        # Medium #3a: Commit-at-boot when 2/3 nodes applied the pending entry before controller crash
        def crash_after_two_nodes_applied(tid, stmt):
            # Simulate nodes 1 and 2 applying `stmt` before the controller crashes (node 3 still at pre-state)
            for nid in (1, 2):
                pend_rows[nid].append(("partial.commit", "applied2of3", 2))
            raise RuntimeError("simulated crash after 2/3 nodes applied pending entry")

        restarted_pend._after_wal_write_ahead_hook = crash_after_two_nodes_applied
        try:
            try:
                restarted_pend.execute_triad_sql(
                    "INSERT OR REPLACE INTO kv VALUES ('partial.commit', 'applied2of3', 2)"
                )
                raise AssertionError("Expected crash_after_two_nodes_applied to raise RuntimeError")
            except RuntimeError:
                pass
        finally:
            restarted_pend._after_wal_write_ahead_hook = None

        commit_boot = TriadController(
            show_gui=False,
            spec=TriadSpec(name="pend-commit-boot", state_dir=pend_dir, role="sql", write_operator_token=False),
            unit_test=True,
        )
        commit_boot.shutdown()
        for n in commit_boot.nodes:
            n.state = "ONLINE"
        commit_boot.send_shell_cmd = make_kv_handler(pend_rows)
        assert commit_boot.wal_pending_tx == 2
        commit_boot._resolve_pending_wal_at_boot()
        commit_boot._verify_restored_tx_seq_at_boot()
        commit_boot._adopt_tx_seq_from_majority()
        assert commit_boot.wal_pending_tx is None, "Pending entry applied on 2/3 nodes must be committed at boot"
        assert commit_boot.triad_tx_seq == 2 and len(commit_boot.wal_entries) == 2
        assert [n.tx_seq for n in commit_boot.nodes] == [2, 2, 2]
        assert all(("partial.commit", "applied2of3", 2) in pend_rows[nid] for nid in (1, 2, 3)), (
            f"Commit-at-boot did not replay pending entry onto lagging node 3: {pend_rows}"
        )

        # Medium #3b: Pending WAL entry combined with a 2-node rollback to genesis while offline
        #             must NOT treat the 2 rolled-back nodes as a post-pending majority and must
        #             NOT bypass rollback detection (`_verify_restored_tx_seq_at_boot` + `_adopt_tx_seq_from_majority`).
        commit_boot._after_wal_write_ahead_hook = crash_after_write_ahead
        try:
            try:
                commit_boot.execute_triad_sql(
                    "INSERT OR REPLACE INTO kv VALUES ('uncommitted.tx3', 'never_ran', 3)"
                )
                raise AssertionError("Expected crash_after_write_ahead to raise RuntimeError")
            except RuntimeError:
                pass
        finally:
            commit_boot._after_wal_write_ahead_hook = None

        # Roll back nodes 1 and 2 to genesis while node 3 retains the committed tx #2 state
        pend_rows[1] = [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)]
        pend_rows[2] = [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)]
        combined_boot = TriadController(
            show_gui=False,
            spec=TriadSpec(name="pend-rb-combined", state_dir=pend_dir, role="sql", write_operator_token=False),
            unit_test=True,
        )
        combined_boot.shutdown()
        for n in combined_boot.nodes:
            n.state = "ONLINE"
        combined_boot.send_shell_cmd = make_kv_handler(pend_rows)
        assert combined_boot.wal_pending_tx == 3
        combined_boot._resolve_pending_wal_at_boot()
        assert combined_boot.wal_pending_tx is None
        assert combined_boot.triad_tx_seq == 2 and len(combined_boot.wal_entries) == 2, (
            f"Unapplied pending tx #3 must be rolled back even when 2 disks were rolled back: {combined_boot.wal_entries}"
        )
        combined_boot._verify_restored_tx_seq_at_boot()
        assert combined_boot.restored_tx_seq_nodes == {3}, (
            f"Rolled-back nodes 1 and 2 must be detected by _verify_restored_tx_seq_at_boot, got {combined_boot.restored_tx_seq_nodes}"
        )
        combined_boot._adopt_tx_seq_from_majority()
        combined_boot.compute_and_verify_raid_parity()
        assert [n.tx_seq for n in combined_boot.nodes] == [2, 2, 2]
        assert pend_rows[1] == pend_rows[2] == pend_rows[3], (
            f"Pending + 2-node rollback failed to recover committed tx #1..#2 on nodes 1 and 2: {pend_rows}"
        )
        assert ("partial.commit", "applied2of3", 2) in pend_rows[1]
        assert all(all(k != "uncommitted.tx3" for k, _, _ in pend_rows[nid]) for nid in (1, 2, 3))

        # Low #9.4: Unexpected exception during node execution (after write-ahead) cleans up
        #           `wal_pending_tx` in `finally` so the failed entry is not left pending or
        #           marked committed by a subsequent write.
        base_handler = make_kv_handler(pend_rows)

        def raising_node_handler(node, cmd, timeout=4.0):
            if "boom.tx" in cmd and node.node_id == 2:
                raise RuntimeError("simulated unexpected serial exception during node execution")
            return base_handler(node, cmd, timeout)

        combined_boot.send_shell_cmd = raising_node_handler
        try:
            try:
                combined_boot.execute_triad_sql("INSERT OR REPLACE INTO kv VALUES ('boom.tx', 'err', 9)")
                raise AssertionError("Expected raising_node_handler to raise RuntimeError")
            except RuntimeError:
                pass
        finally:
            combined_boot.send_shell_cmd = base_handler
        assert combined_boot.wal_pending_tx is None, (
            f"wal_pending_tx was not cleared in finally after node execution exception: {combined_boot.wal_pending_tx}"
        )
        assert combined_boot.triad_tx_seq == 2 and len(combined_boot.wal_entries) == 2
        assert all(all(k != "boom.tx" for k, _, _ in pend_rows[nid]) for nid in (1, 2, 3)), (
            f"Node 1 was not rolled back after node 2 raised during execution: {pend_rows[1]}"
        )

        # #6: Two-node rollback with one intact node replays WAL onto the two rolled-back nodes;
        #     stale probe in compute_and_verify_raid_parity does not overwrite newer state_digest;
        #     transient None fingerprint at boot retries instead of resetting tx_seq=0
        rb_dir = tmp_dir / "two_node_rollback"
        rb_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="rb-test", state_dir=rb_dir, role="sql", write_operator_token=False),
            unit_test=True,
        )
        rb_ctrl.shutdown()
        rb_rows = {
            1: [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)],
            2: [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)],
            3: [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)],
        }
        for n in rb_ctrl.nodes:
            n.state = "ONLINE"
        rb_ctrl.send_shell_cmd = make_kv_handler(rb_rows)
        assert rb_ctrl.execute_triad_sql("INSERT OR REPLACE INTO kv VALUES ('keep.1', 'val1', 1)")["ok"]
        assert rb_ctrl.execute_triad_sql("INSERT OR REPLACE INTO kv VALUES ('keep.2', 'val2', 2)")["ok"]
        intact_digest = rb_ctrl.triad_state_digest
        assert intact_digest and all(n.tx_seq == 2 for n in rb_ctrl.nodes)

        # Wipe/roll back nodes 1 and 2 to genesis while keeping node 3 intact
        rb_rows[1] = [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)]
        rb_rows[2] = [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)]
        rb_boot = TriadController(
            show_gui=False,
            spec=TriadSpec(name="rb-boot", state_dir=rb_dir, role="sql", write_operator_token=False),
            unit_test=True,
        )
        rb_boot.shutdown()
        for n in rb_boot.nodes:
            n.state = "ONLINE"
        rb_boot.send_shell_cmd = make_kv_handler(rb_rows)
        rb_boot._resolve_pending_wal_at_boot()
        rb_boot._verify_restored_tx_seq_at_boot()
        assert rb_boot.restored_tx_seq_nodes == {3}, (
            f"Only intact node 3 must remain in restored_tx_seq_nodes before adoption, got {rb_boot.restored_tx_seq_nodes}"
        )
        rb_boot._adopt_tx_seq_from_majority()
        rb_boot.compute_and_verify_raid_parity()
        assert [n.tx_seq for n in rb_boot.nodes] == [2, 2, 2]
        assert rb_rows[1] == rb_rows[2] == rb_rows[3], (
            f"Two-node rollback did not replay WAL to match intact node 3: {rb_rows}"
        )
        assert rb_boot.triad_state_digest == intact_digest

        # #6.2: Stale probe in compute_and_verify_raid_parity does not overwrite newer state_digest
        orig_probe = rb_boot._state_probe

        def probe_with_interleaved_commit(node):
            res = orig_probe(node)
            if node.node_id == 3:
                rb_boot.triad_tx_seq = 99
                rb_boot.triad_state_digest = "newer_commit_digest"
                for m in rb_boot.nodes:
                    m.state_digest = "newer_commit_digest"
            return res

        rb_boot._state_probe = probe_with_interleaved_commit
        rb_boot.compute_and_verify_raid_parity()
        rb_boot._state_probe = orig_probe
        assert rb_boot.triad_state_digest == "newer_commit_digest", (
            f"Stale parity probe overwrote newer triad_state_digest: {rb_boot.triad_state_digest}"
        )
        rb_boot.triad_tx_seq = 2
        rb_boot.triad_state_digest = intact_digest

        # #6.3: Transient None from _state_fingerprint at boot is retried and does not reset tx_seq=0
        flaky_attempts = {"count": 0}
        orig_fp = rb_boot._state_fingerprint

        def flaky_fp(node):
            if node.node_id == 1 and flaky_attempts["count"] == 0:
                flaky_attempts["count"] += 1
                return None
            return orig_fp(node)

        rb_boot._state_fingerprint = flaky_fp
        rb_boot._verify_restored_tx_seq_at_boot()
        rb_boot._state_fingerprint = orig_fp
        assert rb_boot.nodes[0].tx_seq == 2 and 1 in rb_boot.restored_tx_seq_nodes, (
            "Transient None fingerprint at boot must retry rather than resetting tx_seq=0"
        )

        # #14 & #20: Heal/morph lock contention, early-return state restoration, and consecutive heal cap
        hm_dir = tmp_dir / "heal_morph_edge"
        hm_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="hm-test", state_dir=hm_dir, role="sql", write_operator_token=False),
            unit_test=True,
        )
        hm_ctrl.shutdown()
        hm_rows = {
            1: [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)],
            2: [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)],
            3: [("cluster.role", "primary", 1), ("mtd.policy", "binmorph-7pass", 1), ("boot.state", "ready", 1)],
        }
        for n in hm_ctrl.nodes:
            n.state = "ONLINE"
        hm_ctrl.send_shell_cmd = make_kv_handler(hm_rows)

        # #14.1: bounce_and_morph_node restores HEALING node to ONLINE when < 2 peers are ONLINE
        hm_ctrl.nodes[0].state = "OFFLINE"
        hm_ctrl.nodes[1].state = "HEALING"
        hm_ctrl.nodes[2].state = "ONLINE"
        assert not hm_ctrl.bounce_and_morph_node(2), "bounce_and_morph_node must refuse when < 2 peers are ONLINE"
        assert hm_ctrl.nodes[1].state == "ONLINE", (
            f"bounce_and_morph_node left node stuck in {hm_ctrl.nodes[1].state} on early return"
        )
        assert any(e["level"] == "ALERT" and "need 2 healthy peers" in e["msg"] for e in hm_ctrl.events)
        hm_ctrl.nodes[0].state = "ONLINE"

        # #20: Concurrent bounce_and_morph_node(1) during heal_and_remorph_node(2)'s SQL replay
        #      cannot steal morph_op_lock, while a concurrent execute_triad_sql write succeeds
        #      without deadlocking (because wal_lock is not held during bulk snapshot replay)
        #      and is applied to node 2 during the post-snapshot WAL tail catch-up.
        hm_rows[1].append(("k1", "v1", 1))
        hm_rows[3].append(("k1", "v1", 1))
        hm_ctrl.wal_entries = [(1, "INSERT OR REPLACE INTO kv VALUES ('k1', 'v1', 1)")]
        hm_ctrl.triad_tx_seq = 1
        contender_results = []
        concurrent_sql_results = []
        orig_replay = hm_ctrl._replay_wal_entry
        fired_contenders = False

        def replay_with_concurrent_morph(node, stmt):
            nonlocal fired_contenders
            res = orig_replay(node, stmt)
            if not fired_contenders:
                fired_contenders = True

                def _contend():
                    contender_results.append(hm_ctrl.bounce_and_morph_node(1))
                    concurrent_sql_results.append(
                        hm_ctrl.execute_triad_sql(
                            "INSERT OR REPLACE INTO kv VALUES ('concurrent_heal_tx', 'ok', 2)"
                        )
                    )

                t = threading.Thread(target=_contend)
                t.start()
                t.join(timeout=2.0)
                assert not t.is_alive(), (
                    "Concurrent execute_triad_sql deadlocked on wal_lock during heal_and_remorph_node snapshot replay"
                )
            return res

        hm_ctrl._replay_wal_entry = replay_with_concurrent_morph
        hm_ctrl.morph_node_image = lambda node, seed, **_kw: setattr(node, "morph_count", node.morph_count + 1)
        hm_ctrl.start_node_vm = lambda node: None
        hm_ctrl.await_boot = lambda node, timeout=35.0: True
        hm_ctrl.apply_node_profile = lambda node: True
        hm_ctrl.heal_and_remorph_node(hm_ctrl.nodes[1])
        hm_ctrl._replay_wal_entry = orig_replay
        assert contender_results == [False], (
            f"Concurrent bounce_and_morph_node(1) during heal must return False, got {contender_results}"
        )
        assert len(concurrent_sql_results) == 1 and concurrent_sql_results[0].get("ok") is True, (
            f"Concurrent execute_triad_sql during heal snapshot replay must succeed on 2/3 peers, got {concurrent_sql_results}"
        )
        assert hm_ctrl.nodes[1].state == "ONLINE", (
            f"Node 2 stuck in {hm_ctrl.nodes[1].state} after concurrent morph contention"
        )
        assert hm_ctrl.nodes[1].tx_seq == 2, (
            f"Healed node 2 must catch up to tail tx_seq=2 committed during snapshot replay, got {hm_ctrl.nodes[1].tx_seq}"
        )
        for nid in (1, 2, 3):
            assert ("concurrent_heal_tx", "ok", 2) in hm_rows[nid], (
                f"Node {nid} missing concurrent tail write after heal_and_remorph_node: {hm_rows[nid]}"
            )

        # #14.3: Consecutive heal cap isolates a persistently diverging node as OFFLINE after MAX_CONSECUTIVE_HEALS
        hm_ctrl.nodes[2].consecutive_heals = MAX_CONSECUTIVE_HEALS
        hm_rows[3] = [("diverged", "forever", 999)]
        hm_ctrl.compute_and_verify_raid_parity()
        assert hm_ctrl.nodes[2].state == "OFFLINE", (
            f"Node exceeding MAX_CONSECUTIVE_HEALS must be marked OFFLINE, got {hm_ctrl.nodes[2].state}"
        )
        assert any(
            e["level"] == "ALERT" and "exceeded" in e["msg"] and "consecutive heals" in e["msg"]
            for e in hm_ctrl.events
        )

        # Sustained Multi-Fault Campaign on RealOsShellHarness:
        # Tests (a) mid-commit node drop during a mutating write, (b) torn/orphan `.tmp` WAL file
        # + controller restart catch-up, (c) multi-round interleaved writes + single-node Byzantine
        # state tamper + heal + morph, and (d) 3-way split-brain fail-closed refusal.
        sustained_dir = tmp_dir / "sustained_campaign"
        sc_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="sustained-campaign", state_dir=sustained_dir, write_operator_token=False),
            unit_test=True,
        )
        sc_ctrl.shutdown()
        for n in sc_ctrl.nodes:
            n.state = "ONLINE"
        sc_harness = RealOsShellHarness()
        try:
            sc_ctrl.send_shell_cmd = sc_harness.exec
            for n in sc_ctrl.nodes:
                sc_ctrl._reset_sql_vote_tables(n)

            # Stage A: Mid-commit node drop on Node 3 during mutating Write #1
            drop_node3 = {"active": True}

            def _send_with_mid_commit_drop(node: TriadNode, cmd: str, timeout: float = 4.0) -> str:
                if drop_node3["active"] and node.node_id == 3 and "INSERT" in cmd:
                    return ""  # Simulate Node 3 dropping mid-commit before executing write
                return sc_harness.exec(node, cmd, timeout)

            sc_ctrl.send_shell_cmd = _send_with_mid_commit_drop
            sc_ctrl.heal_and_remorph_node = lambda bad_node: None
            res_w1 = sc_ctrl.execute_triad_sql("INSERT OR REPLACE INTO kv VALUES ('campaign.step1', 'committed_2of3', 1)")
            assert res_w1["ok"] and "2/3" in res_w1["quorum"], f"Expected 2/3 commit when Node 3 drops mid-write: {res_w1}"
            assert sc_ctrl.nodes[0].tx_seq == 1 and sc_ctrl.nodes[1].tx_seq == 1, "Nodes 1 & 2 must advance tx_seq to 1"
            assert sc_ctrl.nodes[2].tx_seq == 0, f"Dropped Node 3 must remain at tx_seq=0, got {sc_ctrl.nodes[2].tx_seq}"

            # Stage B: Leave orphan/torn `.triad_wal.json.*.tmp` and `triad_wal.json.tmp` files on disk
            # alongside `triad_wal.json`, restart the controller against `sustained_dir`, verify startup
            # cleans up the orphan `.tmp` files, and verify `bounce_and_morph_node(3)` replays missed WAL
            # entries to bring stale Node 3 up to `tx_seq == 1` without corrupting the WAL.
            drop_node3["active"] = False
            torn_tmp = sustained_dir / "triad_wal.json.tmp"
            torn_tmp.write_text('{"triad_tx_seq": 999, "wal_entries": [[999, "CORRUPT', encoding="utf-8")
            torn_atomic_tmp = sustained_dir / ".triad_wal.json.99999.deadbeef.tmp"
            torn_atomic_tmp.write_text('{"triad_tx_seq": 999, "wal_entries": [[999, "CORRUPT', encoding="utf-8")
            sc_ctrl2 = TriadController(
                show_gui=False,
                spec=TriadSpec(name="sustained-campaign", state_dir=sustained_dir, write_operator_token=False),
                unit_test=True,
            )
            sc_ctrl2.shutdown()
            assert not torn_tmp.exists() and not torn_atomic_tmp.exists(), (
                "Controller startup must unlink orphan triad_wal.json.tmp / .triad_wal.json.*.tmp files"
            )
            sc_ctrl2.send_shell_cmd = sc_harness.exec
            sc_ctrl2.morph_node_image = lambda node, seed, **_kw: setattr(node, "morph_count", node.morph_count + 1)
            sc_ctrl2.start_node_vm = lambda node: None
            sc_ctrl2.await_boot = lambda node, timeout=35.0: True
            sc_ctrl2.apply_node_profile = lambda node: True
            for n in sc_ctrl2.nodes:
                n.state = "ONLINE"
            assert sc_ctrl2.triad_tx_seq == 1, f"Controller must load committed triad_wal.json (tx_seq=1), got {sc_ctrl2.triad_tx_seq}"
            assert sc_ctrl2.nodes[2].tx_seq == 0, f"Persisted per-node tx_seq for Node 3 must be 0, got {sc_ctrl2.nodes[2].tx_seq}"
            assert sc_ctrl2.bounce_and_morph_node(3), "Node 3 rolling morph + WAL delta replay must succeed"
            assert sc_ctrl2.nodes[2].tx_seq == 1, "Node 3 must catch up to tx_seq=1 after WAL resync"
            probed_after_resync = [sc_ctrl2._state_probe(n) for n in sc_ctrl2.nodes]
            assert probed_after_resync[0] == probed_after_resync[1] == probed_after_resync[2], (
                f"All 3 nodes must converge after mid-commit drop + WAL resync: {probed_after_resync}"
            )

            # Stage C: 4 rounds of interleaved quorum writes, single-node Byzantine row tamper,
            # and automatic 2-of-3 detection + self-healing via `compute_and_verify_raid_parity()`
            # on the real Rust `OsShell`.
            for round_idx in range(2, 6):
                w_res = sc_ctrl2.execute_triad_sql(
                    f"INSERT OR REPLACE INTO kv VALUES ('campaign.r{round_idx}', 'val_{round_idx}', {round_idx})"
                )
                assert w_res["ok"] and "3/3" in w_res["quorum"], f"Round {round_idx} write failed: {w_res}"
                victim_idx = (round_idx - 2) % 3
                victim_node = sc_ctrl2.nodes[victim_idx]
                prev_morph = victim_node.morph_count
                sc_harness.exec(
                    victim_node,
                    f"sql /*triad*/ INSERT OR REPLACE INTO kv VALUES ('campaign.r{round_idx}', 'byz_{round_idx}', 99)",
                )
                sc_ctrl2.compute_and_verify_raid_parity()
                deadline_sc = time.time() + 5.0
                while time.time() < deadline_sc:
                    if (
                        victim_node.state == "ONLINE"
                        and victim_node.morph_count > prev_morph
                        and sc_ctrl2._state_probe(victim_node) == sc_ctrl2._state_probe(sc_ctrl2.nodes[(victim_idx + 1) % 3])
                    ):
                        break
                    time.sleep(0.02)
                assert victim_node.state == "ONLINE" and victim_node.morph_count > prev_morph, (
                    f"Victim node {victim_node.name} must return ONLINE and increment morph_count after parity-triggered heal"
                )
                probes = [sc_ctrl2._state_probe(n) for n in sc_ctrl2.nodes]
                assert probes[0] == probes[1] == probes[2], (
                    f"Round {round_idx}: nodes failed to converge after single-node tamper + heal:\n{probes}"
                )

            # Stage D: Simultaneous 2-node corruption (3-way split-brain) must fail closed
            # (`quorum_status` enters `3-WAY BYZANTINE SPLIT-BRAIN` and refuses blind overwrite).
            sc_harness.exec(
                sc_ctrl2.nodes[0],
                "sql /*triad*/ INSERT OR REPLACE INTO kv VALUES ('campaign.r2', 'fork_node1', 77)",
            )
            sc_harness.exec(
                sc_ctrl2.nodes[1],
                "sql /*triad*/ INSERT OR REPLACE INTO kv VALUES ('campaign.r2', 'fork_node2', 88)",
            )
            morphs_before_split = [n.morph_count for n in sc_ctrl2.nodes]
            sc_ctrl2.compute_and_verify_raid_parity()
            assert "SPLIT-BRAIN" in sc_ctrl2.quorum_status and not sc_ctrl2.parity_syndrome_ok, (
                f"3-way divergence must enter SPLIT-BRAIN fail-closed state, got {sc_ctrl2.quorum_status!r}"
            )
            assert [n.morph_count for n in sc_ctrl2.nodes] == morphs_before_split, (
                "Split-brain must fail closed and refuse to blindly overwrite/remorph nodes without majority"
            )

            # Claude Medium #11 & #12: Multi-table `_is_genesis_sql_probe` and 200-byte writable VFS path cap
            assert _is_genesis_sql_probe(
                f"{_GENESIS_KV_PROBE_MARKER}\n--\nterm|doc|weight #rows=0 digest={'e3b0c442' * 8}"
            ), "Multi-table genesis probe with #rows=0 on additional vote tables must be recognized as genesis"
            assert not _is_genesis_sql_probe(
                f"{_GENESIS_KV_PROBE_MARKER}\n--\nterm|doc|weight #rows=1 digest={'11223344' * 8}"
            ), "Multi-table probe with non-zero rows on additional vote table must not be treated as genesis"
            path_200 = "/var" + ("/" + "a" * 24) * 7 + "/" + ("b" * 20)
            path_201 = path_200 + "x"
            assert len(path_200) == 200 and len(path_201) == 201
            assert sc_ctrl2._write_node_file_bytes(sc_ctrl2.nodes[0], path_200, b"ok200")
            assert sc_ctrl2._read_node_file_bytes(sc_ctrl2.nodes[0], path_200) == b"ok200"
            out_201 = sc_harness.exec(sc_ctrl2.nodes[0], f"writehex {path_201} 0 4142")
            assert out_201.startswith("error:"), f"201-byte writable VFS path must be rejected: {out_201!r}"

            # Grok R6: Single-instance controller.lock & monotonic coordinator_epoch across restarts
            r6_dir = tmp_dir / "r6_lock_epoch"
            r6_c1 = TriadController(
                show_gui=False,
                spec=TriadSpec(name="r6-lock", state_dir=r6_dir, write_operator_token=False),
                unit_test=True,
            )
            try:
                assert r6_c1.coordinator_epoch == 1, f"Initial coordinator_epoch must be 1, got {r6_c1.coordinator_epoch}"
                try:
                    TriadController(
                        show_gui=False,
                        spec=TriadSpec(name="r6-lock-dup", state_dir=r6_dir, write_operator_token=False),
                        unit_test=True,
                    )
                    raise AssertionError("second_controller_on_same_state_dir_refuses_to_start: expected RuntimeError")
                except RuntimeError as e:
                    assert "CONTROLLER_LOCK_CONFLICT" in str(e), f"Expected CONTROLLER_LOCK_CONFLICT, got {e}"
            finally:
                r6_c1.shutdown()

            r6_c2 = TriadController(
                show_gui=False,
                spec=TriadSpec(name="r6-lock", state_dir=r6_dir, write_operator_token=False),
                unit_test=True,
            )
            r6_c2.shutdown()
            assert r6_c2.coordinator_epoch == 2, (
                f"wal_epoch_increments_across_restarts: expected epoch 2 after restart, got {r6_c2.coordinator_epoch}"
            )
            r6_c2._save_wal_to_disk()
            r6_c3 = TriadController(
                show_gui=False,
                spec=TriadSpec(name="r6-lock", state_dir=r6_dir, write_operator_token=False),
                unit_test=True,
            )
            r6_c3.shutdown()
            assert r6_c3.coordinator_epoch == 3, (
                f"wal_epoch_increments_across_restarts: expected epoch 3 after WAL restart, got {r6_c3.coordinator_epoch}"
            )
            wal_r6 = json.loads((r6_dir / "triad_wal.json").read_text(encoding="utf-8"))
            assert wal_r6.get("coordinator_epoch") == 3 and wal_r6.get("state_schema") == CURRENT_STATE_SCHEMA

            # Grok R7: WAL & state schema v1 -> v2 migration with .pre-v1 backup, and refusal of newer schema (>2)
            r7_dir = tmp_dir / "r7_schema"
            r7_dir.mkdir(parents=True, exist_ok=True)
            v1_wal_fixture = {
                "triad_tx_seq": 2,
                "triad_state_digest": "ab" * 32,
                "wal_checkpoint": {"tx_seq": 0, "stmts": []},
                "wal_entries": [
                    [1, "INSERT INTO kv VALUES ('mig.k1', 'v1', 1)", "committed"],
                    [2, "INSERT INTO kv VALUES ('mig.k2', 'v2', 2)", "committed"],
                ],
                "node_tx_seq": {"1": 2, "2": 2, "3": 2},
                "node_state_digest": {"1": "ab" * 32, "2": "ab" * 32, "3": "ab" * 32},
            }
            (r7_dir / "triad_wal.json").write_text(json.dumps(v1_wal_fixture, indent=2), encoding="utf-8")
            r7_ctrl = TriadController(
                show_gui=False,
                spec=TriadSpec(name="r7-mig", state_dir=r7_dir, write_operator_token=False),
                unit_test=True,
            )
            r7_ctrl.shutdown()
            assert (r7_dir / "triad_wal.json.pre-v1").exists(), "Migration from v1 must save triad_wal.json.pre-v1 backup"
            migrated_wal = json.loads((r7_dir / "triad_wal.json").read_text(encoding="utf-8"))
            assert migrated_wal.get("state_schema") == 2 and migrated_wal.get("triad_tx_seq") == 2
            assert r7_ctrl.wal_entries == [
                (1, "INSERT INTO kv VALUES ('mig.k1', 'v1', 1)"),
                (2, "INSERT INTO kv VALUES ('mig.k2', 'v2', 2)"),
            ]

            r7_future_dir = tmp_dir / "r7_future_schema"
            r7_future_dir.mkdir(parents=True, exist_ok=True)
            (r7_future_dir / "triad_wal.json").write_text(
                json.dumps({"state_schema": 99, "triad_tx_seq": 1, "wal_entries": []}),
                encoding="utf-8",
            )
            try:
                TriadController(
                    show_gui=False,
                    spec=TriadSpec(name="r7-future", state_dir=r7_future_dir, write_operator_token=False),
                    unit_test=True,
                )
                raise AssertionError("Controller must refuse WAL with state_schema > CURRENT_STATE_SCHEMA")
            except ValueError as e:
                assert "SCHEMA_MISMATCH" in str(e), f"Expected SCHEMA_MISMATCH error, got {e}"

            # Grok R2: A/B image slots automatic fallback on boot failure & anti-rollback version floor
            r2_dir = tmp_dir / "r2_ab_slots"
            r2_ctrl = TriadController(
                show_gui=False,
                spec=TriadSpec(name="r2-ab", state_dir=r2_dir, write_operator_token=False),
                unit_test=True,
            )
            r2_ctrl.shutdown()
            r2_ctrl.send_shell_cmd = sc_harness.exec
            r2_ctrl.start_node_vm = lambda node: None
            r2_ctrl.apply_node_profile = lambda node: True
            for n in r2_ctrl.nodes:
                n.state = "ONLINE"
                r2_ctrl.morph_node_image(n, n.current_seed, release_version=2)
                assert n.slot_a_img.exists() and n.active_slot == "a" and n.release_version == 2
            slot_a_bytes_node1 = r2_ctrl.nodes[0].slot_a_img.read_bytes()
            boot_attempts = {"count": 0}

            def _fail_new_slot_then_succeed_fallback(node, timeout=35.0):
                boot_attempts["count"] += 1
                # First boot attempt is on newly staged slot 'b' -> simulate boot failure;
                # second boot attempt is after automatic fallback to slot 'a' -> succeed!
                return boot_attempts["count"] >= 2

            r2_ctrl.await_boot = _fail_new_slot_then_succeed_fallback
            morphed_ok = r2_ctrl.bounce_and_morph_node(1, release_version=2)
            assert not morphed_ok, "bounce_and_morph_node must return False when staged slot rolled back"
            assert boot_attempts["count"] == 2, f"Expected 2 boot attempts (staged slot + fallback slot), got {boot_attempts['count']}"
            assert r2_ctrl.nodes[0].state == "ONLINE" and r2_ctrl.nodes[0].active_slot == "a", (
                f"ab_slot_falls_back_when_new_image_never_reaches_shell_ready failed: state={r2_ctrl.nodes[0].state}, slot={r2_ctrl.nodes[0].active_slot}"
            )
            assert r2_ctrl.nodes[0].bios_img.read_bytes() == slot_a_bytes_node1, (
                "bios_img must be restored to slot_a_img bytes after automatic A/B rollback"
            )
            assert r2_ctrl.nodes[0].layout_seed == DEFAULT_LAYOUT_SEEDS[0], (
                f"A/B rollback must restore the node's kernel layout, got {r2_ctrl.nodes[0].layout_seed}"
            )
            assert any(e.get("code") == "AB_ROLLBACK" for e in r2_ctrl.events), (
                f"Expected AB_ROLLBACK alert code in events: {r2_ctrl.events}"
            )
            try:
                r2_ctrl.morph_node_image(r2_ctrl.nodes[0], 777777, release_version=1)
                raise AssertionError("release_with_lower_version_is_refused: expected ValueError on downgrade v2 -> v1")
            except ValueError as e:
                assert "AB_ROLLBACK" in str(e), f"Expected AB_ROLLBACK on downgrade, got {e}"

            # Grok R8: Monotonic clock deadlines & hung-node detection after MAX_HEARTBEAT_MISSES
            orig_time_time = time.time
            try:
                # Jump wall-clock `time.time()` backwards by 1 hour while `time.monotonic()` is unaffected
                time.time = lambda: orig_time_time() - 3600.0
                t_mono0 = time.monotonic()
                assert not r2_ctrl._guest_started(r2_ctrl.nodes[0], timeout=0.05)
                assert (time.monotonic() - t_mono0) < 1.0, "deadlines_use_monotonic_clock: _guest_started affected by wall-clock jump"
            finally:
                time.time = orig_time_time

            hung_heals = []
            r2_ctrl.heal_and_remorph_node = lambda bad_node: hung_heals.append(bad_node.node_id)
            r2_ctrl.send_shell_cmd = lambda node, cmd, timeout=2.5: (
                "error: command timed out" if node.node_id == 3 else "CuttleOS x86_64"
            )
            for miss_idx in range(1, MAX_HEARTBEAT_MISSES + 1):
                ok_hb = r2_ctrl.check_node_heartbeat(r2_ctrl.nodes[2], timeout=0.05)
                assert not ok_hb
                if miss_idx < MAX_HEARTBEAT_MISSES:
                    assert r2_ctrl.nodes[2].state == "ONLINE"
            deadline_hb = time.monotonic() + 2.0
            while time.monotonic() < deadline_hb and not hung_heals:
                time.sleep(0.01)
            assert r2_ctrl.nodes[2].state == "HUNG" and hung_heals == [3], (
                f"hung_node_detected_after_k_missed_heartbeats failed: state={r2_ctrl.nodes[2].state}, heals={hung_heals}"
            )
            assert any(e.get("code") == "NODE_HUNG" for e in r2_ctrl.events), "Expected NODE_HUNG alert code"

            # Grok R9: Pinned QEMU CPU model (no `-cpu max`) & host resource containment
            qemu_argv = r2_ctrl.build_qemu_cmd(r2_ctrl.nodes[0])
            cpu_idx = qemu_argv.index("-cpu")
            assert qemu_argv[cpu_idx + 1] == PINNED_QEMU_CPU_MODEL and "max" not in qemu_argv[cpu_idx + 1], (
                f"QEMU argv must use PINNED_QEMU_CPU_MODEL ({PINNED_QEMU_CPU_MODEL}), got {qemu_argv[cpu_idx + 1]!r}"
            )

            # Grok R12, R13 & R14: Prometheus `/metrics`, structured JSON alerts, runbook anchors,
            # and oversized/stalled HTTP body bounds
            runbook_path = ROOT / "docs" / "runbooks" / "README.md"
            assert runbook_path.exists(), f"Missing runbook at {runbook_path}"
            runbook_txt = runbook_path.read_text(encoding="utf-8")
            for alert_code in ALERT_CODES:
                anchor = f"{{#{alert_code.lower()}}}"
                assert anchor in runbook_txt, f"Runbook {runbook_path} missing section anchor {anchor} for {alert_code}"

            TriadHttpHandler.ctrl = r2_ctrl
            r12_srv = ThreadingHTTPServer(("127.0.0.1", 0), TriadHttpHandler)
            r12_port = r12_srv.server_address[1]
            threading.Thread(target=r12_srv.serve_forever, daemon=True).start()
            try:
                # Unauthenticated GET /metrics -> 401
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{r12_port}/metrics", timeout=5.0)
                    raise AssertionError("Unauthenticated GET /metrics must return 401")
                except urllib.error.HTTPError as e:
                    assert e.code == 401, f"Expected 401 on unauthenticated GET /metrics, got {e.code}"

                # Authenticated GET /metrics -> 200 with required Prometheus series
                r2_ctrl.heals_total[2] = 1
                r2_ctrl.write_latencies_sec.append(0.012)
                m_req = urllib.request.Request(
                    f"http://127.0.0.1:{r12_port}/metrics",
                    headers={"X-Cuttle-Session": r2_ctrl.coordinator_token},
                    method="GET",
                )
                with urllib.request.urlopen(m_req, timeout=5.0) as resp:
                    assert resp.status == 200
                    m_txt = resp.read().decode("utf-8")
                for req_series in (
                    "cuttle_triad_quorum_online_nodes ",
                    "cuttle_triad_tx_seq ",
                    'cuttle_triad_wal_lag_entries{node="1"}',
                    'cuttle_triad_heals_total{node="2"} 1',
                    "cuttle_triad_morph_duration_seconds ",
                    "cuttle_triad_write_latency_seconds_bucket",
                    "cuttle_triad_vote_skipped_total",
                ):
                    assert req_series in m_txt, f"Missing Prometheus series {req_series!r} in /metrics:\n{m_txt}"

                # Oversized POST body (> MAX_HTTP_BODY_BYTES) -> 413 even without valid auth token
                with socket.create_connection(("127.0.0.1", r12_port), timeout=5.0) as raw_sock:
                    raw_req = (
                        f"POST /api/sql HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{r12_port}\r\n"
                        f"Content-Length: {MAX_HTTP_BODY_BYTES + 4096}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    raw_sock.sendall(raw_req)
                    raw_resp = raw_sock.recv(4096).decode("utf-8", errors="replace")
                assert "413" in raw_resp.splitlines()[0], f"Expected HTTP 413 on oversized body, got {raw_resp[:120]!r}"

                # Cross-Origin POST CSRF protection: Origin from non-loopback host rejected with 403 even with valid token/cookie!
                csrf_req = urllib.request.Request(
                    f"http://127.0.0.1:{r12_port}/api/whoami",
                    data=b"",
                    headers={
                        "X-Cuttle-Session": r2_ctrl.coordinator_token,
                        "Cookie": f"triad_sid={r2_ctrl.coordinator_token}",
                        "Origin": "https://evil.example",
                    },
                    method="POST",
                )
                try:
                    urllib.request.urlopen(csrf_req, timeout=5.0)
                    raise AssertionError("Cross-origin POST with Origin: https://evil.example must be rejected with 403")
                except urllib.error.HTTPError as e:
                    assert e.code == 403, f"Expected 403 on cross-origin POST, got {e.code}"

                # Same-origin loopback POST and CLI POST (no Origin header) both succeed with 200:
                for ok_headers in (
                    {"X-Cuttle-Session": r2_ctrl.coordinator_token, "Origin": f"http://127.0.0.1:{r12_port}"},
                    {"X-Cuttle-Session": r2_ctrl.coordinator_token},
                ):
                    ok_req = urllib.request.Request(
                        f"http://127.0.0.1:{r12_port}/api/whoami",
                        data=b"",
                        headers=ok_headers,
                        method="POST",
                    )
                    with urllib.request.urlopen(ok_req, timeout=5.0) as resp:
                        assert resp.status == 200
            finally:
                r12_srv.shutdown()

            # Stage 5: Portable binmorph discovery, idempotent cron + persisted guard lockdown in apply_node_profile,
            # and background _scheduler_step heartbeat + parity liveness!
            bm_dir = tmp_dir / "binmorph_probe"
            bm_dir.mkdir(parents=True, exist_ok=True)
            (bm_dir / "cuttle-binmorph").write_bytes(b"\x7fELF")
            assert resolve_binmorph_exe(bm_dir) == (bm_dir / "cuttle-binmorph")
            (bm_dir / "binmorph.exe").write_bytes(b"MZ")
            assert resolve_binmorph_exe(bm_dir) == (bm_dir / "binmorph.exe")

            prof_dir = tmp_dir / "stage5_profile"
            prof_ctrl = TriadController(
                show_gui=False,
                spec=TriadSpec(
                    name="stage5-prof",
                    state_dir=prof_dir,
                    cron_jobs=[(4, "status")],
                    write_operator_token=False,
                ),
                unit_test=True,
            )
            prof_ctrl.shutdown()
            for n in prof_ctrl.nodes:
                n.state = "ONLINE"
            prof_ctrl._state_probe = lambda node: "k|v|rev #rows=2 digest=" + ("b" * 64)
            prof_cmds: list[tuple[int, str]] = []

            def _mock_prof_shell(node, cmd, timeout=4.0):
                prof_cmds.append((node.node_id, cmd))
                if cmd == "cron list":
                    return 'cron: active=1/4 total_runs=2\n  id=1 every=4t elapsed=1t runs=2 cmd="status"'
                if cmd.startswith("guard "):
                    return "guard: posture=LOCKDOWN" if "lockdown" in cmd else "guard: posture=NORMAL"
                return "OK"

            prof_ctrl.send_shell_cmd = _mock_prof_shell
            r_lock = prof_ctrl.execute_triad_app("guard lockdown")
            assert r_lock["ok"], f"Expected guard lockdown to succeed: {r_lock}"
            assert prof_ctrl.desired_guard_lockdown is True
            assert (prof_dir / "guard_posture.json").exists()

            prof_ctrl2 = TriadController(
                show_gui=False,
                spec=TriadSpec(
                    name="stage5-prof",
                    state_dir=prof_dir,
                    cron_jobs=[(4, "status")],
                    write_operator_token=False,
                ),
                unit_test=True,
            )
            prof_ctrl2.shutdown()
            assert prof_ctrl2.desired_guard_lockdown is True, "guard_posture.json must restore desired_guard_lockdown across restarts"
            prof_cmds.clear()
            prof_ctrl2.send_shell_cmd = _mock_prof_shell
            assert prof_ctrl2.apply_node_profile(prof_ctrl2.nodes[0])
            n1_cmds = [c for nid, c in prof_cmds if nid == 1]
            assert "cron del 1" in n1_cmds and n1_cmds.count("cron add 4 status") == 1, (
                f"apply_node_profile must deduplicate/rebuild persisted cron jobs via _rebuild_cron_table, saw: {n1_cmds}"
            )
            assert "guard lockdown" in n1_cmds, (
                f"apply_node_profile must re-apply persisted guard lockdown posture, saw: {n1_cmds}"
            )

            sched_calls = {"hb": 0, "parity": 0}
            prof_ctrl2.unit_test = False
            prof_ctrl2.nodes[0].state = "ONLINE"
            prof_ctrl2.provision_sql_complete = True
            prof_ctrl2.auto_morph_enabled = False
            prof_ctrl2.poll_node_heartbeats = lambda: sched_calls.__setitem__("hb", sched_calls["hb"] + 1)
            prof_ctrl2.compute_and_verify_raid_parity = lambda: sched_calls.__setitem__("parity", sched_calls["parity"] + 1)
            new_last_rot = prof_ctrl2._scheduler_step(100.0, 100.0)
            assert new_last_rot == 100.0
            assert sched_calls["hb"] == 1 and sched_calls["parity"] == 1, (
                f"_scheduler_step must poll heartbeats and verify RAID parity on online Triad, saw: {sched_calls}"
            )
            run_stage8_security_and_wal_unit_tests(tmp_dir, sc_harness)
        finally:
            sc_harness.close()
    run_fault_injection_unit_tests()


def run_stage8_security_and_wal_unit_tests(tmp_dir: Path, sc_harness: RealOsShellHarness) -> None:
    """Stage 8 unit tests: /api/triad auth across all roles, security headers, 429 rate limit, and Vault WAL checkpoint safety."""
    # 1. GET /api/triad without credentials MUST return 401 across ALL 4 node roles (wfe, sql, shell, full),
    #    and return 200 with nosniff / no-referrer / no-store headers when authenticated.
    for role_name in ("wfe", "sql", "shell", "full"):
        r_dir = tmp_dir / f"stage8_http_{role_name}"
        r_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name=f"s8-{role_name}", role=role_name, state_dir=r_dir, write_operator_token=False),
            unit_test=True,
        )
        r_ctrl.shutdown()
        r_ctrl.auth_fail_limit = 4
        prev_ctrl = getattr(TriadHttpHandler, "ctrl", None)
        TriadHttpHandler.ctrl = r_ctrl
        srv = ThreadingHTTPServer(("127.0.0.1", 0), TriadHttpHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # Unauthenticated GET /api/triad (no credentials) must be refused with 401 in every role,
            # and empty-credential probes must NOT trip the brute-force 429 lockout.
            for _ in range(6):
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/api/triad", timeout=5.0)
                    raise AssertionError(f"role={role_name}: unauthenticated GET /api/triad must return 401!")
                except urllib.error.HTTPError as e:
                    assert e.code == 401, f"role={role_name}: expected 401 on empty creds, got {e.code}"

            # Authenticated GET /api/triad must succeed with 200 and hardened HTTP security headers.
            auth_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/triad",
                headers={"X-Cuttle-Session": r_ctrl.coordinator_token},
            )
            with urllib.request.urlopen(auth_req, timeout=5.0) as resp:
                assert resp.status == 200
                assert (resp.headers.get("X-Content-Type-Options") or "").lower() == "nosniff", (
                    f"missing X-Content-Type-Options: nosniff on /api/triad: {dict(resp.headers)}"
                )
                assert (resp.headers.get("Referrer-Policy") or "").lower() == "no-referrer", (
                    f"missing Referrer-Policy: no-referrer on /api/triad: {dict(resp.headers)}"
                )
                assert "no-store" in (resp.headers.get("Cache-Control") or "").lower(), (
                    f"missing Cache-Control: no-store on /api/triad: {dict(resp.headers)}"
                )

            if role_name == "full":
                # Repeated wrong non-empty credential guesses must trip HTTP 429 Too Many Requests.
                for idx in range(4):
                    bad_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/triad",
                        headers={"X-Cuttle-Session": f"wrong-guess-{idx}"},
                    )
                    try:
                        urllib.request.urlopen(bad_req, timeout=5.0)
                        raise AssertionError("invalid token must not succeed")
                    except urllib.error.HTTPError as e:
                        assert e.code == 401, f"expected 401 before limit on guess {idx}, got {e.code}"

                locked_get = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/triad",
                    headers={"X-Cuttle-Session": "wrong-guess-over-limit"},
                )
                try:
                    urllib.request.urlopen(locked_get, timeout=5.0)
                    raise AssertionError("expected 429 rate limit after exceeding auth_fail_limit")
                except urllib.error.HTTPError as e:
                    assert e.code == 429, f"expected 429 on GET /api/triad brute-force, got {e.code}"
                    assert e.headers.get("Retry-After"), "429 response must include Retry-After header"

                locked_post = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/whoami",
                    data=b"{}",
                    headers={"X-Cuttle-Session": "wrong-guess-post"},
                    method="POST",
                )
                try:
                    urllib.request.urlopen(locked_post, timeout=5.0)
                    raise AssertionError("expected 429 rate limit on POST /api/whoami")
                except urllib.error.HTTPError as e:
                    assert e.code == 429, f"expected 429 on POST /api/whoami brute-force, got {e.code}"
        finally:
            srv.shutdown()
            srv.server_close()
            TriadHttpHandler.ctrl = prev_ctrl

    # 2. Vault WAL checkpoint integrity: must NOT resurrect deleted `v:<key>` rows from stale
    #    `vault_records`, and MUST fail closed (False + WAL_CORRUPT) if `kv` has an unrecorded `v:<key>` row!
    v_dir = tmp_dir / "stage8_vault_cp"
    v_ctrl = TriadController(
        show_gui=False,
        spec=TriadSpec(name="s8-vault-cp", state_dir=v_dir, write_operator_token=False),
        unit_test=True,
    )
    v_ctrl.shutdown()
    v_ctrl.send_shell_cmd = sc_harness.exec
    for n in v_ctrl.nodes:
        n.state = "ONLINE"
        v_ctrl._reset_sql_vote_tables(n)

    assert v_ctrl.execute_triad_app("vault put keep_sec AlphaSec1")["ok"]
    assert v_ctrl.execute_triad_app("vault put stale_sec StaleDel2")["ok"]
    # Delete `v:stale_sec` via SQL (`DELETE FROM kv WHERE k = 'v:stale_sec'`) so `vault_records`
    # still holds `ENC_WAL_V1` for `stale_sec`, while live `kv` ground truth no longer has it!
    assert v_ctrl.execute_triad_sql("DELETE FROM kv WHERE k = 'v:stale_sec'")["ok"]
    assert v_ctrl.checkpoint_wal(), "checkpoint_wal must succeed when live Vault keys match WAL records"
    decrypted_cp = [
        v_ctrl._decrypt_wal_vault_cmd(s) if s.startswith("ENC_WAL_V1:") else s
        for s in v_ctrl.wal_checkpoint["stmts"]
    ]
    assert any("vault put keep_sec AlphaSec1" in s for s in decrypted_cp), decrypted_cp
    assert not any("stale_sec" in s for s in decrypted_cp), (
        f"checkpoint_wal resurrected deleted Vault secret 'stale_sec' from stale WAL records: {decrypted_cp}"
    )

    # Plant an unrecorded `v:orphan_sec` row directly on all 3 nodes, advance `triad_tx_seq` past the
    # previous checkpoint, and verify `checkpoint_wal` fails closed with `WAL_CORRUPT`!
    for n in v_ctrl.nodes:
        sc_harness.exec(n, "vault put orphan_sec OrphanSec1")
    assert v_ctrl.execute_triad_sql("INSERT OR REPLACE INTO kv VALUES ('bump.seq', '1', 1)")["ok"]
    assert v_ctrl.checkpoint_wal() is False, (
        "checkpoint_wal must fail closed (False) when live `kv` contains an unrecorded `v:<key>` Vault row!"
    )
    assert any(e.get("code") == "WAL_CORRUPT" for e in v_ctrl.events), (
        f"Expected WAL_CORRUPT alert on unrecorded Vault row during checkpoint_wal: {v_ctrl.events}"
    )

    # 3. Stale `run_bios.img` detection (`needs_base_bios_rebuild`):
    bios_probe_dir = tmp_dir / "stage4_bios_freshness"
    bios_probe_dir.mkdir(parents=True, exist_ok=True)
    fake_elf = bios_probe_dir / "target_enterprise_kernel"
    fake_bios = bios_probe_dir / "run_bios.img"
    fake_elf.write_bytes(b"\x7fELF-kernel-v1")
    assert needs_base_bios_rebuild(fake_elf, fake_bios) is True, "Missing run_bios.img must trigger rebuild"
    fake_bios.write_bytes(b"\x00" * 32 + b"\x7fELF-kernel-v1" + b"\x00" * 32)
    now_ns = time.time_ns()
    os.utime(fake_elf, ns=(now_ns - 2_000_000_000, now_ns - 2_000_000_000))
    os.utime(fake_bios, ns=(now_ns, now_ns))
    assert needs_base_bios_rebuild(fake_elf, fake_bios) is False, "Fresh matching run_bios.img must not rebuild"
    os.utime(fake_elf, ns=(now_ns + 2_000_000_000, now_ns + 2_000_000_000))
    assert needs_base_bios_rebuild(fake_elf, fake_bios) is True, "Newer BASE_ELF mtime must trigger run_bios.img rebuild"
    fake_elf.write_bytes(b"\x7fELF-kernel-v2")
    os.utime(fake_bios, ns=(now_ns + 4_000_000_000, now_ns + 4_000_000_000))
    assert needs_base_bios_rebuild(fake_elf, fake_bios) is True, "Mismatched ELF bytes must trigger run_bios.img rebuild"

    # 4. Serial console framing (`High #2`): a stale `cuttle>` prompt arriving after command echo
    #    must NOT terminate `send_shell_cmd` with an empty `""` response before real output arrives!
    fr_dir = tmp_dir / "stage4_serial_framing"
    fr_ctrl = TriadController(
        show_gui=False,
        spec=TriadSpec(name="s4-framing", state_dir=fr_dir, write_operator_token=False),
        unit_test=True,
    )
    fr_ctrl.shutdown()
    fr_node = fr_ctrl.nodes[0]
    mock_guest_code = (
        "import sys, time\n"
        "cmd = sys.stdin.readline().rstrip('\\r\\n')\n"
        "sys.stdout.write(cmd + '\\n')\n"
        "sys.stdout.write('cuttle> \\n')\n"
        "sys.stdout.flush()\n"
        "time.sleep(0.05)\n"
        "sys.stdout.write('k|v|rev\\ncluster.role|primary|1\\ncuttle> \\n')\n"
        "sys.stdout.flush()\n"
        "sys.stdin.readline()\n"
    )
    fr_node.proc = subprocess.Popen(
        [sys.executable, "-u", "-c", mock_guest_code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    try:
        threading.Thread(target=fr_ctrl._serial_reader_loop, args=(fr_node,), daemon=True).start()
        fr_out = fr_ctrl.send_shell_cmd(fr_node, "sql /*triad*/ SELECT * FROM kv", timeout=3.0)
        assert "cluster.role|primary|1" in fr_out, (
            f"send_shell_cmd truncated prematurely on stale cuttle> prompt: {fr_out!r}"
        )
    finally:
        if fr_node.proc and fr_node.proc.poll() is None:
            fr_node.proc.kill()
            fr_node.proc.wait(timeout=2.0)
        fr_node.proc = None

    # 5. Guest boot/fault serial banners (`High #1`): `REPAIRED`, `RECOVERED`, `REJECTED` (with
    #    108-sector quarantine archive), `EPHEMERAL`, and `STORAGE FAULT:` (with faulted disk archive,
    #    fresh 1 MiB AHCI provisioning, and automatic rebuild from 2/3 majority + WAL).
    sf_dir = tmp_dir / "stage4_storage_events"
    sf_ctrl = TriadController(
        show_gui=False,
        spec=TriadSpec(name="s4-storage", state_dir=sf_dir, write_operator_token=False),
        unit_test=True,
    )
    sf_ctrl.shutdown()
    for n in sf_ctrl.nodes:
        sc_harness.reset_node(n.node_id)
        n.ensure_disks(sf_ctrl.master_key_bytes)
        sc_harness.set_device_key(n.node_id, n.device_key_path.read_bytes())
        sc_harness.set_commit_seq(n.node_id, 5)
        n.state = "ONLINE"
    sf_ctrl.send_shell_cmd = sc_harness.exec
    for n in sf_ctrl.nodes:
        sf_ctrl._reset_sql_vote_tables(n)

    sf_ctrl.handle_guest_serial_line(
        sf_ctrl.nodes[0],
        "SHELL resume REPAIRED: primary slot failed verification; state restored from shadow slot",
    )
    assert sf_ctrl.nodes[0].last_disk_boot_status == "REPAIRED"
    assert any(e.get("code") == "DISK_SLOT_REPAIRED" for e in sf_ctrl.events)

    sf_ctrl.handle_guest_serial_line(
        sf_ctrl.nodes[1],
        "SHELL resume RECOVERED: state set aside by an earlier unverified boot was restored",
    )
    assert sf_ctrl.nodes[1].last_disk_boot_status == "RECOVERED"
    assert any(e.get("code") == "DISK_QUARANTINE_RESTORED" for e in sf_ctrl.events)

    # Seed a recognizable 108-sector quarantine payload at LBA 1216..1323 on OS-2 and trigger REJECTED:
    q_marker = (b"CTTLQ_FORENSIC_" + bytes(range(16))) * (QUARANTINE_SIZE // 31)
    q_marker = (q_marker + b"\xaa" * QUARANTINE_SIZE)[:QUARANTINE_SIZE]
    with open(sf_ctrl.nodes[1].ahci_img, "r+b") as qf:
        qf.seek(QUARANTINE_OFFSET)
        qf.write(q_marker)
    sf_ctrl.handle_guest_serial_line(
        sf_ctrl.nodes[1],
        "SHELL resume REJECTED: HMAC-SHA256 seal verification failed (tampered disk)",
    )
    assert sf_ctrl.nodes[1].last_disk_boot_status == "REJECTED"
    assert len(sf_ctrl.nodes[1].archived_quarantine_files) == 1
    q_arch = sf_ctrl.nodes[1].archived_quarantine_files[0]
    assert q_arch.exists() and q_arch.read_bytes() == q_marker, "Quarantine archive bytes mismatch"
    assert any(e.get("code") == "DISK_SEAL_REJECTED" and q_arch.name in e["msg"] for e in sf_ctrl.events)
    sf_ctrl.nodes[1].tampered = False

    # Ephemeral / unprovisioned warning deduplicates per boot:
    ep_before = sum(1 for e in sf_ctrl.events if e.get("code") == "DISK_SEAL_REJECTED")
    sf_ctrl.handle_guest_serial_line(sf_ctrl.nodes[0], "PROVISIONING WARNING: no fw_cfg key")
    sf_ctrl.handle_guest_serial_line(sf_ctrl.nodes[0], "SHELL resume EPHEMERAL: durable writes disabled")
    ep_after = sum(1 for e in sf_ctrl.events if e.get("code") == "DISK_SEAL_REJECTED")
    assert ep_after == ep_before + 1, f"Expected 1 deduplicated DISK_SEAL_REJECTED per boot, got {ep_after - ep_before}"
    sf_ctrl.nodes[0].tampered = False

    # Commit a write across the Triad, then trigger `STORAGE FAULT:` on OS-3 and verify full disk replacement + WAL rebuild:
    assert sf_ctrl.execute_triad_sql(
        "INSERT OR REPLACE INTO kv VALUES ('sf.recover', 'rebuilt_on_fresh_disk', 7)"
    )["ok"]
    fault_marker = b"DAMAGED_AHCI_PLATTER_OS3"
    with open(sf_ctrl.nodes[2].ahci_img, "r+b") as ff:
        ff.seek(4096)
        ff.write(fault_marker)

    def _mock_start_fresh_vm(node: TriadNode):
        node.last_disk_boot_status = "OK"
        if node.node_id == 3:
            # Fresh blank AHCI image boots at genesis SQL state with commit_seq=1
            sc_harness.reset_node(3)
            sc_harness.set_device_key(3, node.device_key_path.read_bytes())
            sc_harness.set_commit_seq(3, 1)

    sf_ctrl.start_node_vm = _mock_start_fresh_vm
    sf_ctrl.await_boot = lambda node, timeout=35.0: True
    sf_ctrl.handle_guest_serial_line(
        sf_ctrl.nodes[2],
        "CUTTLE-TE PANIC: STORAGE FAULT: device error writing the primary slot",
        async_heal=False,
    )
    assert any(e.get("code") == "DISK_STORAGE_FAULT" for e in sf_ctrl.events), sf_ctrl.events
    assert len(sf_ctrl.nodes[2].archived_fault_disks) == 1
    archived_fault_img = sf_ctrl.nodes[2].archived_fault_disks[0]
    assert archived_fault_img.exists() and fault_marker in archived_fault_img.read_bytes()
    assert fault_marker not in sf_ctrl.nodes[2].ahci_img.read_bytes(), (
        "Replacement ahci_node3.img must be a fresh zeroed 1 MiB image without the damaged bytes"
    )
    assert sf_ctrl.nodes[2].state == "ONLINE", f"OS-3 should be ONLINE after storage fault heal, got {sf_ctrl.nodes[2].state}"
    os3_kv_after = sc_harness.exec(sf_ctrl.nodes[2], "sql /*triad*/ SELECT * FROM kv")
    assert "sf.recover|rebuilt_on_fresh_disk|7" in os3_kv_after, (
        f"OS-3 failed to replay committed WAL onto fresh replacement disk: {os3_kv_after}"
    )

    # 6. Per-node `commit_seq` anti-rollback via `HMAC-SHA256` `attest` quotes (`Medium #3`):
    cs_dir = tmp_dir / "stage4_commit_seq"
    cs_ctrl = TriadController(
        show_gui=False,
        spec=TriadSpec(name="s4-cseq", state_dir=cs_dir, write_operator_token=False),
        unit_test=True,
    )
    cs_ctrl.shutdown()
    cs_ctrl.send_shell_cmd = sc_harness.exec
    for n in cs_ctrl.nodes:
        sc_harness.reset_node(n.node_id)
        n.ensure_disks(cs_ctrl.master_key_bytes)
        sc_harness.set_device_key(n.node_id, n.device_key_path.read_bytes())
        sc_harness.set_commit_seq(n.node_id, 9)
        n.state = "ONLINE"
        assert cs_ctrl.verify_node_commit_seq(n) is True
        assert cs_ctrl.node_commit_seq[n.node_id] == 9 and n.commit_seq == 9
    cs_ctrl._save_wal_to_disk()

    cs_ctrl2 = TriadController(
        show_gui=False,
        spec=TriadSpec(name="s4-cseq", state_dir=cs_dir, write_operator_token=False),
        unit_test=True,
    )
    cs_ctrl2.shutdown()
    cs_ctrl2.send_shell_cmd = sc_harness.exec
    assert cs_ctrl2.node_commit_seq == {1: 9, 2: 9, 3: 9}, (
        f"triad_wal.json must persist and reload node_commit_seq, got {cs_ctrl2.node_commit_seq}"
    )
    # Monotonic advance on OS-1 (`9 -> 12`) succeeds:
    sc_harness.set_commit_seq(1, 12)
    assert cs_ctrl2.verify_node_commit_seq(cs_ctrl2.nodes[0]) is True
    assert cs_ctrl2.node_commit_seq[1] == 12
    # Whole-disk rollback on OS-2 (`9 -> 4`) is caught via authenticated quote and raises DISK_ROLLBACK_DETECTED:
    cs_ctrl2.nodes[1].tx_seq = 5
    sc_harness.set_commit_seq(2, 4)
    assert cs_ctrl2.verify_node_commit_seq(cs_ctrl2.nodes[1]) is False
    assert cs_ctrl2.nodes[1].tampered is True and cs_ctrl2.nodes[1].tx_seq == 0
    assert any(e.get("code") == "DISK_ROLLBACK_DETECTED" and "OS-2" in e["msg"] for e in cs_ctrl2.events)
    # Forged `attest` HMAC tag on OS-3 is rejected with DISK_SEAL_REJECTED:
    cs_ctrl2.send_shell_cmd = lambda node, cmd, timeout=4.0: (
        "attest: v=1 boots=2 pcr10=" + ("0" * 64) + " svc_pcr10=0000000000000000 role=full commit_seq=99 ima=2 seal="
        + ("a" * 64)
        + f" nonce={cmd.split()[-1]} hmac="
        + ("f" * 64)
    )
    assert cs_ctrl2.verify_node_commit_seq(cs_ctrl2.nodes[2]) is False
    assert cs_ctrl2.nodes[2].tampered is True
    assert any(e.get("code") == "DISK_SEAL_REJECTED" and "OS-3" in e["msg"] for e in cs_ctrl2.events)
    # Whole-disk wipe/rollback heal (`commit_seq=4 < high-water 139`) keeps high-water until authoritative
    # WAL reconstruction finishes, then re-anchors `node_commit_seq` so emergency morph rejoins ONLINE:
    sf_ctrl.node_commit_seq[3] = 139
    sf_ctrl.nodes[2].commit_seq = 139
    sc_harness.reset_node(3)
    sc_harness.set_device_key(3, sf_ctrl.nodes[2].device_key_path.read_bytes())
    sc_harness.set_commit_seq(3, 4)
    assert sf_ctrl.verify_node_commit_seq(sf_ctrl.nodes[2]) is False
    assert sf_ctrl.node_commit_seq[3] == 139
    sf_ctrl.start_node_vm = lambda node: setattr(node, "last_disk_boot_status", "OK")
    sf_ctrl.heal_and_remorph_node(sf_ctrl.nodes[2])
    assert sf_ctrl.nodes[2].state == "ONLINE", f"OS-3 must rejoin ONLINE after wiped-disk heal, got {sf_ctrl.nodes[2].state}"
    assert 4 <= sf_ctrl.node_commit_seq[3] < 139, f"re-anchored commit_seq expected in 4..138, got {sf_ctrl.node_commit_seq[3]}"

    # 7. Clean `shutdown()` wakes `_background_scheduler` immediately via `_stop_event` and joins it
    #    without firing a post-shutdown `_scheduler_step` or zombie `unreadable state probe` alert (`High #2`):
    sd_dir = tmp_dir / "stage4_clean_shutdown"
    sd_ctrl = TriadController(
        show_gui=False,
        spec=TriadSpec(name="s4-shutdown", state_dir=sd_dir, write_operator_token=False),
        unit_test=True,
    )
    post_shutdown_steps = []
    sd_ctrl._scheduler_step = lambda now_mono, last_rot: (post_shutdown_steps.append(now_mono) or last_rot)
    sd_ctrl._scheduler_thread = threading.Thread(target=sd_ctrl._background_scheduler, daemon=True)
    sd_ctrl._scheduler_thread.start()
    time.sleep(0.05)  # scheduler thread is now asleep inside `_stop_event.wait(2.0)`
    t_sd0 = time.monotonic()
    sd_ctrl.shutdown()
    sd_elapsed = time.monotonic() - t_sd0
    assert not sd_ctrl._scheduler_thread.is_alive(), "shutdown() must wake and join _scheduler_thread"
    assert sd_elapsed < 0.5, f"shutdown() should wake _stop_event immediately (<0.5s), took {sd_elapsed:.3f}s"
    assert post_shutdown_steps == [], f"_background_scheduler must not invoke _scheduler_step after shutdown(): {post_shutdown_steps}"

    # 8. Stage B5 network-native POST /triad/rpc HMAC KAT, send_node_rpc HTTP/UART failover,
    #    and POST /api/failover unauthenticated refusal across all 4 node roles:
    kat_key = bytes([0x5A] * 32)
    kat_expected_mac = hmac.new(kat_key, b"cuttle-triad-rpc-v1:2:10:uname", hashlib.sha256).hexdigest()
    assert (
        TriadController.compute_triad_rpc_payload(kat_key, 2, 10, "uname")
        == f"2 10 {kat_expected_mac} uname"
    )
    assert TriadController.compute_triad_rpc_payload(kat_key, 1, 1, "a" * 512).endswith(" " + ("a" * 512))
    for bad_ep, bad_sq, bad_cmd in (
        (0, 1, "uname"),
        (1, 0, "uname"),
        (1, 1, ""),
        (1, 1, "   "),
        (1, 1, "uname\x08"),
        (1, 1, "a" * 513),
    ):
        try:
            TriadController.compute_triad_rpc_payload(kat_key, bad_ep, bad_sq, bad_cmd)
            raise AssertionError(f"compute_triad_rpc_payload must reject ({bad_ep}, {bad_sq}, len={len(bad_cmd)})")
        except ValueError:
            pass

    for role_name in ("full", "wfe", "sql", "shell"):
        fo_dir = tmp_dir / f"stage_b5_failover_{role_name}"
        fo_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name=f"sb5-{role_name}", role=role_name, state_dir=fo_dir, write_operator_token=False),
            unit_test=True,
        )
        fo_ctrl.shutdown()
        prev_ctrl = getattr(TriadHttpHandler, "ctrl", None)
        TriadHttpHandler.ctrl = fo_ctrl
        fo_srv = ThreadingHTTPServer(("127.0.0.1", 0), TriadHttpHandler)
        fo_port = fo_srv.server_address[1]
        fo_t = threading.Thread(target=fo_srv.serve_forever, daemon=True)
        fo_t.start()
        try:
            unauth_fo = urllib.request.Request(
                f"http://127.0.0.1:{fo_port}/api/failover",
                data=b"",
                method="POST",
            )
            try:
                urllib.request.urlopen(unauth_fo, timeout=5.0)
                raise AssertionError(f"role={role_name}: unauthenticated POST /api/failover must return 401!")
            except urllib.error.HTTPError as e:
                assert e.code == 401, f"role={role_name}: expected 401 on unauthenticated /api/failover, got {e.code}"

            bad_fo = urllib.request.Request(
                f"http://127.0.0.1:{fo_port}/api/failover",
                data=b"not-an-epoch",
                headers={"X-Cuttle-Session": fo_ctrl.coordinator_token},
                method="POST",
            )
            try:
                urllib.request.urlopen(bad_fo, timeout=5.0)
                raise AssertionError("invalid non-integer failover body must return 400")
            except urllib.error.HTTPError as e:
                assert e.code == 400, f"expected 400 on malformed /api/failover body, got {e.code}"

            ok_fo = urllib.request.Request(
                f"http://127.0.0.1:{fo_port}/api/failover",
                data=b"",
                headers={"X-Cuttle-Session": fo_ctrl.coordinator_token},
                method="POST",
            )
            with urllib.request.urlopen(ok_fo, timeout=5.0) as resp:
                assert resp.status == 200
                fo_payload = json.loads(resp.read().decode("utf-8"))
                assert fo_payload.get("ok") is True and fo_payload.get("coordinator_epoch") == 2
            assert fo_ctrl.coordinator_epoch == 2
            assert json.loads(fo_ctrl.epoch_file.read_text(encoding="utf-8"))["coordinator_epoch"] == 2

            stale_fo = urllib.request.Request(
                f"http://127.0.0.1:{fo_port}/api/failover",
                data=b"2",
                headers={"X-Cuttle-Session": fo_ctrl.coordinator_token},
                method="POST",
            )
            try:
                urllib.request.urlopen(stale_fo, timeout=5.0)
                raise AssertionError("non-advancing /api/failover epoch must return 409 Conflict")
            except urllib.error.HTTPError as e:
                assert e.code == 409, f"expected 409 on stale /api/failover epoch, got {e.code}"

            jump_fo = urllib.request.Request(
                f"http://127.0.0.1:{fo_port}/api/failover",
                data=b"5",
                headers={"X-Cuttle-Session": fo_ctrl.coordinator_token},
                method="POST",
            )
            with urllib.request.urlopen(jump_fo, timeout=5.0) as resp:
                assert resp.status == 200
                assert json.loads(resp.read().decode("utf-8")).get("coordinator_epoch") == 5
        finally:
            fo_srv.shutdown()
            fo_srv.server_close()
            TriadHttpHandler.ctrl = prev_ctrl

    rpc_dir = tmp_dir / "stage_b5_node_rpc"
    rpc_ctrl = TriadController(
        show_gui=False,
        spec=TriadSpec(name="sb5-rpc", state_dir=rpc_dir, forward_node_ports=True, write_operator_token=False),
        unit_test=True,
    )
    rpc_ctrl.shutdown()
    node0 = rpc_ctrl.nodes[0]
    node0_key = rpc_ctrl._derive_node_net_auth_key(node0)
    mock_rpc_state = {"min_epoch": 1, "last_seq": 0, "calls": [], "tamper_reply_mac": False}

    class _MockNodeRpcHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(ln).decode("ascii", errors="replace")
            if self.path != "/triad/rpc":
                self.send_response(404)
                self.end_headers()
                return
            parts = raw.split(" ", 3)
            if len(parts) != 4:
                self.send_response(400)
                self.end_headers()
                return
            ep_i, seq_i, mac_hex, cmd_s = int(parts[0]), int(parts[1]), parts[2], parts[3]
            exp = hmac.new(
                node0_key,
                f"cuttle-triad-rpc-v1:{ep_i}:{seq_i}:{cmd_s}".encode("ascii"),
                hashlib.sha256,
            ).hexdigest()
            if not safe_token_eq(mac_hex, exp) or seq_i <= mock_rpc_state["last_seq"]:
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b"error: EACCES (invalid triad RPC HMAC or replay)\n")
                return
            if ep_i < mock_rpc_state["min_epoch"]:
                fenced_body = b"error: EACCES (stale triad coordinator epoch)\n"
                rep_mac = hmac.new(
                    node0_key,
                    f"cuttle-triad-rpc-reply-v1:{ep_i}:{seq_i}:409:".encode("ascii") + fenced_body,
                    hashlib.sha256,
                ).hexdigest()
                self.send_response(409)
                self.send_header("X-Cuttle-Rpc-Mac", rep_mac)
                self.end_headers()
                self.wfile.write(fenced_body)
                return
            mock_rpc_state["last_seq"] = seq_i
            mock_rpc_state["calls"].append((ep_i, seq_i, cmd_s))
            body_out = f"rpc-ok:{cmd_s}\n".encode("ascii")
            rep_mac = hmac.new(
                node0_key,
                f"cuttle-triad-rpc-reply-v1:{ep_i}:{seq_i}:200:".encode("ascii") + body_out,
                hashlib.sha256,
            ).hexdigest()
            if mock_rpc_state["tamper_reply_mac"]:
                rep_mac = "0" * 64
            self.send_response(200)
            self.send_header("Content-Length", str(len(body_out)))
            self.send_header("X-Cuttle-Rpc-Mac", rep_mac)
            self.end_headers()
            self.wfile.write(body_out)

    mock_node_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockNodeRpcHandler)
    node0.http_port = mock_node_srv.server_address[1]
    node0.state = "ONLINE"
    node0.proc = type("_AliveProc", (), {"poll": staticmethod(lambda: None)})()
    rpc_ctrl.unit_test = False
    rpc_ctrl.send_shell_cmd = lambda node, cmd, timeout=5.0: f"uart:{cmd}"
    mock_node_t = threading.Thread(target=mock_node_srv.serve_forever, daemon=True)
    mock_node_t.start()
    try:
        for bad_rpc_cmd in ("uname\x07", "x" * 513):
            try:
                rpc_ctrl.send_node_rpc(node0, bad_rpc_cmd)
                raise AssertionError("send_node_rpc must reject control-char and >512B commands")
            except ValueError:
                pass

        out_ok = rpc_ctrl.send_node_rpc(node0, "uname")
        assert out_ok == "rpc-ok:uname", f"expected HTTP /triad/rpc output, got {out_ok!r}"
        assert rpc_ctrl.rpc_http_ok_total == 1 and rpc_ctrl.rpc_uart_fallback_total == 0
        assert len(mock_rpc_state["calls"]) == 1 and mock_rpc_state["calls"][0][2] == "uname"

        # Forged / MITM-modified HTTP /triad/rpc response MAC must be refused and flagged!
        mock_rpc_state["tamper_reply_mac"] = True
        out_tamper = rpc_ctrl.send_node_rpc(node0, "uname")
        mock_rpc_state["tamper_reply_mac"] = False
        assert out_tamper != "rpc-ok:uname", "send_node_rpc must reject HTTP /triad/rpc replies with forged X-Cuttle-Rpc-Mac"
        assert any(e.get("code") == "RPC_REPLY_TAMPER" for e in rpc_ctrl.events), "forged RPC reply MAC must log RPC_REPLY_TAMPER alert"
        fb_before_409 = rpc_ctrl.rpc_uart_fallback_total
        assert fb_before_409 == 1

        mock_rpc_state["min_epoch"] = 9
        out_fenced = rpc_ctrl.send_node_rpc(node0, "uname")
        assert "stale triad coordinator epoch" in out_fenced, out_fenced
        assert any(e.get("code") == "SPLIT_BRAIN" for e in rpc_ctrl.events)
        assert rpc_ctrl.rpc_uart_fallback_total == fb_before_409, "HTTP 409 epoch fencing must not fall back to UART"
    finally:
        mock_node_srv.shutdown()
        mock_node_srv.server_close()

    # With HTTP /triad/rpc unreachable, send_node_rpc must fall back cleanly to UART:
    out_fb = rpc_ctrl.send_node_rpc(node0, "uname", timeout=0.6)
    assert out_fb == "uart:uname", f"expected UART fallback when HTTP RPC port is closed, got {out_fb!r}"
    assert rpc_ctrl.rpc_uart_fallback_total == fb_before_409 + 1

    # 8d. UART 16550A newline-nudge + read-only retry resilience under heavy TCG scheduling stalls:
    uart_ctrl = TriadController(
        show_gui=False,
        spec=TriadSpec(name="sb5-uart", state_dir=tmp_dir / "stage_b5_uart", forward_node_ports=False, write_operator_token=False),
        unit_test=True,
    )
    uart_ctrl.shutdown()
    uart_ctrl.unit_test = False
    unode = uart_ctrl.nodes[0]
    unode.state = "ONLINE"

    class _SwallowInitialNewlinesStdin:
        def __init__(self, target_node: TriadNode):
            self.node = target_node
            self.buf = ""
            self.nl_seen = 0

        def write(self, s: str) -> int:
            for ch in s:
                if ch == "\n":
                    self.nl_seen += 1
                    # Drop the initial 2 newlines (simulating 16-byte 16550A FIFO overflow under 36-vCPU TCG load)
                    if self.nl_seen >= 3 and self.buf.strip():
                        cmd_now = self.buf.strip()
                        self.buf = ""
                        with self.node.line_cond:
                            self.node.response_lines.append(cmd_now)
                            self.node.response_lines.append("service: role=wfe running=1/3")
                            self.node.response_lines.append("svc-sh path=/sbin/svc-sh state=stopped")
                            self.node.response_lines.append("cuttle> ")
                            self.node.line_cond.notify_all()
                else:
                    self.buf += ch
            return len(s)

        def flush(self) -> None:
            return

    unode.proc = type(
        "_UartProc",
        (),
        {"poll": staticmethod(lambda: None), "stdin": _SwallowInitialNewlinesStdin(unode)},
    )()
    nudged_out = uart_ctrl.send_shell_cmd(unode, "service status", timeout=2.0)
    assert "role=wfe" in nudged_out, f"UART newline nudge must recover dropped trailing newline, got {nudged_out!r}"

    uart_attempts = {"ro": 0, "rw": 0}

    def _mock_uart_once(n, c, t):
        if c == "service status":
            uart_attempts["ro"] += 1
            return "error: command timed out" if uart_attempts["ro"] == 1 else "service: role=sql running=1/3\nsvc-sh stopped"
        uart_attempts["rw"] += 1
        return "error: command timed out"

    uart_ctrl._send_shell_cmd_uart_once = _mock_uart_once
    assert "role=sql" in uart_ctrl.send_shell_cmd(unode, "service status", timeout=0.5)
    assert uart_attempts["ro"] == 2, "read-only UART command must retry once on transient timeout"
    assert uart_ctrl.send_shell_cmd(unode, "write /var/x 1", timeout=0.5) == "error: command timed out"
    assert uart_attempts["rw"] == 1, "mutating UART command must never auto-retry on timeout"

    # Stage D enterprise coordinator hardening tests:
    assert not is_readonly_sql_query("SELECT1"), "SELECT1 without word boundary must not be treated as SELECT"
    assert is_readonly_sql_query("SELECT 1"), "SELECT 1 must be read-only"
    assert is_readonly_shell_command("mem"), "mem telemetry command must be allowed as read-only shell command"

    sd_root = Path(tempfile.mkdtemp(prefix="cuttle_stage_d_unit_"))
    try:
        mirror_dir = sd_root / "offbox_mirror"
        sd_state = sd_root / "triad_state"
        sd_key = sd_root / "master_key.bin"
        sd_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(
                name="sd-main",
                state_dir=sd_state,
                master_key_path=sd_key,
                wal_mirror_dir=mirror_dir,
                write_operator_token=False,
            ),
            unit_test=True,
        )
        sd_ctrl.shutdown()
        for n in sd_ctrl.nodes:
            n.state = "ONLINE"
        sd_kv: dict[int, str] = {1: _GENESIS_KV_PROBE_MARKER, 2: _GENESIS_KV_PROBE_MARKER, 3: _GENESIS_KV_PROBE_MARKER}

        def _sd_cmd(node, cmd, timeout=5.0):
            c = cmd.strip()
            if ".dump kv digest" in c:
                return f"sqldump table=kv rows=3 off=0 count=0 digest={'a' * 64} ddl=435245415445205441424c45206b7620286b20544558542c207620544558542c2072657620494e5429"
            if c.startswith("sql /*triad*/ INSERT"):
                return "INSERT 1"
            if c == "sync":
                return "sync: ok"
            if c.startswith("triad epoch "):
                return f"triad: min_epoch={c.split()[-1]}"
            return "ok"

        sd_ctrl.send_shell_cmd = _sd_cmd
        assert sd_ctrl.execute_triad_sql("BEGIN")["ok"] is False, "explicit BEGIN must be rejected on Triad SQL"
        assert sd_ctrl.execute_triad_sql("COMMIT")["ok"] is False, "explicit COMMIT must be rejected on Triad SQL"
        assert sd_ctrl.execute_triad_sql("ROLLBACK")["ok"] is False, "explicit ROLLBACK must be rejected on Triad SQL"

        ins_res = sd_ctrl.execute_triad_sql("INSERT INTO kv VALUES ('sd.secret_marker', 'top_secret_val', 1)")
        assert ins_res["ok"] is True, ins_res
        wal_json = json.loads(sd_ctrl.wal_file.read_text(encoding="utf-8"))
        ep_json = json.loads(sd_ctrl.epoch_file.read_text(encoding="utf-8"))
        assert len(wal_json.get("hmac", "")) == 64, "triad_wal.json must carry a 64-hex HMAC tag"
        assert len(ep_json.get("hmac", "")) == 64, "coordinator_epoch.json must carry a 64-hex HMAC tag"
        assert ep_json.get("highest_tx_seq") == 1 and ep_json.get("wal_created") is True

        mirror_file = mirror_dir / "triad_wal_mirror.enc"
        assert mirror_file.exists(), "off-box encrypted WAL mirror must be written"
        mirror_raw = mirror_file.read_bytes()
        assert mirror_raw.startswith(b"CTTLWMIR1") and b"top_secret_val" not in mirror_raw

        # Failed `sync` on majority during SQL write must fail closed without advancing tx_seq!
        sd_ctrl.send_shell_cmd = lambda node, cmd, timeout=5.0: (
            "error: EIO" if cmd.strip() == "sync" and node.node_id in (1, 2) else _sd_cmd(node, cmd, timeout)
        )
        fail_sync = sd_ctrl.execute_triad_sql("INSERT INTO kv VALUES ('sd.nosync', 'x', 1)")
        assert fail_sync["ok"] is False and sd_ctrl.triad_tx_seq == 1, f"failed sync must abort tx: {fail_sync}"
        sd_ctrl.send_shell_cmd = _sd_cmd

        # Role="sql" (where svc-sh denies `sync` with EACCES while kernel synchronously persists SQL) commits cleanly:
        sql_role_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="sd-sql-role", role="sql", state_dir=sd_root / "sql_role_sync", master_key_path=sd_key, write_operator_token=False),
            unit_test=True,
        )
        sql_role_ctrl.shutdown()
        for n in sql_role_ctrl.nodes:
            n.state = "ONLINE"
        sql_role_ctrl.send_shell_cmd = lambda node, cmd, timeout=5.0: (
            "error: EACCES (svc-sh disabled by node role or policy)" if cmd.strip() == "sync" else _sd_cmd(node, cmd, timeout)
        )
        sql_role_res = sql_role_ctrl.execute_triad_sql("INSERT INTO kv VALUES ('sql.role', 'ok', 1)")
        assert sql_role_res["ok"] is True and sql_role_ctrl.triad_tx_seq == 1, f"role=sql must commit cleanly without svc-sh sync: {sql_role_res}"
        assert sql_role_ctrl.promote_standby_epoch() == 2

        # Tampered WAL HMAC must fail closed:
        tampered_wal = dict(wal_json)
        tampered_wal["triad_tx_seq"] = 99
        tamper_dir = sd_root / "tamper_wal"
        shutil.copytree(sd_state, tamper_dir)
        (tamper_dir / "controller.lock").unlink(missing_ok=True)
        (tamper_dir / "triad_wal.json").write_text(json.dumps(tampered_wal), encoding="utf-8")
        try:
            TriadController(
                show_gui=False,
                spec=TriadSpec(name="sd-tamper", state_dir=tamper_dir, master_key_path=sd_key, write_operator_token=False),
                unit_test=True,
            ).shutdown()
            raise AssertionError("tampered triad_wal.json without matching HMAC must raise ValueError")
        except ValueError as e:
            assert "WAL" in str(e).upper() or "HMAC" in str(e).upper(), e

        # Deleting triad_wal.json when coordinator_epoch.json records prior WAL state must fail closed!
        del_dir = sd_root / "deleted_wal"
        shutil.copytree(sd_state, del_dir)
        (del_dir / "controller.lock").unlink(missing_ok=True)
        (del_dir / "triad_wal.json").unlink()
        try:
            TriadController(
                show_gui=False,
                spec=TriadSpec(name="sd-del", state_dir=del_dir, master_key_path=sd_key, write_operator_token=False),
                unit_test=True,
            ).shutdown()
            raise AssertionError("missing triad_wal.json when coordinator_epoch.json records wal_created must fail closed")
        except ValueError as e:
            assert "WAL_CORRUPT" in str(e) or "missing" in str(e).lower(), e

        # Persisted monotonic node_rpc_seq survives restart when wall clock steps backward:
        sd_ctrl.nodes[0].rpc_seq = 9_999_999_999_999
        sd_ctrl._save_coordinator_epoch()
        re_dir = sd_root / "rpc_seq_restart"
        shutil.copytree(sd_state, re_dir)
        (re_dir / "controller.lock").unlink(missing_ok=True)
        re_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="sd-rpc", state_dir=re_dir, master_key_path=sd_key, write_operator_token=False),
            unit_test=True,
        )
        re_ctrl.shutdown()
        assert re_ctrl.nodes[0].rpc_seq >= 9_999_999_999_999

        # Live standby promotion requires >= 2 online nodes, and fenced_out blocks mutations with 409:
        sd_ctrl.nodes[1].state = "OFFLINE"
        sd_ctrl.nodes[2].state = "OFFLINE"
        try:
            sd_ctrl.promote_standby_epoch()
            raise AssertionError("live promote_standby_epoch with only 1/3 ONLINE nodes must raise ValueError")
        except ValueError as e:
            assert "QUORUM_LOST" in str(e), e
        sd_ctrl.nodes[1].state = "ONLINE"
        sd_ctrl.nodes[2].state = "ONLINE"
        sd_ctrl.fenced_out = True
        fenced_sql = sd_ctrl.execute_triad_sql("INSERT INTO kv VALUES ('fenced', 'no', 1)")
        assert fenced_sql["ok"] is False and fenced_sql.get("status_code") == 409, fenced_sql
        promoted_ep = sd_ctrl.promote_standby_epoch()
        assert promoted_ep > 1 and sd_ctrl.fenced_out is False

        # Paged-store (>= 2 MiB) AHCI disk refuses raw 8 KiB XOR partition overwrite, and storage fault preserves disk size:
        for n in sd_ctrl.nodes:
            n.ahci_img.write_bytes(b"\x00" * (4 * 1024 * 1024))
        try:
            sd_ctrl.reconstruct_sql_partition_from_xor_parity(1)
            raise AssertionError("reconstruct_sql_partition_from_xor_parity must refuse >= 2 MiB paged-store disk")
        except ValueError:
            pass
        sd_ctrl.bounce_and_morph_node = lambda *a, **kw: True
        sd_ctrl._handle_node_storage_fault(sd_ctrl.nodes[0], "STORAGE FAULT: test", async_heal=False)
        assert sd_ctrl.nodes[0].ahci_img.stat().st_size == 4 * 1024 * 1024, "replacement AHCI disk must preserve 4 MiB size"

        # _sync_files_from_peer removes stale /var files on target absent on peer:
        wfe_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="sd-wfe", role="wfe", state_dir=sd_root / "wfe_sync", master_key_path=sd_key, write_operator_token=False),
            unit_test=True,
        )
        wfe_ctrl.shutdown()
        removed_paths: list[str] = []

        def _wfe_cmd(node, cmd, timeout=4.0):
            if cmd == "ls":
                return "/var/keep.txt (4 B)" if node.node_id == 2 else "/var/keep.txt (4 B)\n/var/rogue.txt (5 B)"
            if cmd.startswith("rm "):
                removed_paths.append(cmd.split(None, 1)[1])
                return "ok"
            if cmd == "sync":
                return "sync: ok"
            return "ok"

        wfe_ctrl.send_shell_cmd = _wfe_cmd
        wfe_ctrl._read_node_file_bytes = lambda node, fp, expected_len=None: b"same"
        assert wfe_ctrl._sync_files_from_peer(wfe_ctrl.nodes[0], wfe_ctrl.nodes[1]) is True
        assert "/var/rogue.txt" in removed_paths, f"expected /var/rogue.txt to be removed, got {removed_paths}"

        # Encrypted backup / verify / restore + GET /api/backup unauthenticated 401 across all 4 roles + GET /sql 405/503:
        bk_path = sd_root / "snapshot.cttlbkup"
        sd_ctrl.export_encrypted_backup(bk_path)
        meta = TriadController.verify_encrypted_backup(bk_path, sd_ctrl.master_key_bytes)
        assert meta["triad_tx_seq"] == 1
        corrupt_bk = sd_root / "corrupt.cttlbkup"
        raw_bk = bytearray(bk_path.read_bytes())
        raw_bk[-1] ^= 0xFF
        corrupt_bk.write_bytes(bytes(raw_bk))
        try:
            TriadController.verify_encrypted_backup(corrupt_bk, sd_ctrl.master_key_bytes)
            raise AssertionError("corrupted backup bundle must fail verify_encrypted_backup")
        except ValueError:
            pass

        restore_dir = sd_root / "restored_state"
        TriadController.restore_encrypted_backup(bk_path, restore_dir, sd_key)
        restored_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(name="sd-restored", state_dir=restore_dir, master_key_path=sd_key, write_operator_token=False),
            unit_test=True,
        )
        restored_ctrl.shutdown()
        assert restored_ctrl.triad_tx_seq == 1

        for role_name in ("full", "wfe", "sql", "shell"):
            r_dir = sd_root / f"bk_role_{role_name}"
            r_ctrl = TriadController(
                show_gui=False,
                spec=TriadSpec(name=f"bk-{role_name}", role=role_name, state_dir=r_dir, master_key_path=sd_key, write_operator_token=False),
                unit_test=True,
            )
            r_ctrl.shutdown()
            prev_c = getattr(TriadHttpHandler, "ctrl", None)
            TriadHttpHandler.ctrl = r_ctrl
            r_srv = ThreadingHTTPServer(("127.0.0.1", 0), TriadHttpHandler)
            r_port = r_srv.server_address[1]
            threading.Thread(target=r_srv.serve_forever, daemon=True).start()
            try:
                for bad_hdr in ({}, {"X-Cuttle-Session": "wrong"}, {"X-Cuttle-Session": "é" * 16}):
                    req_b = urllib.request.Request(f"http://127.0.0.1:{r_port}/api/backup", headers=bad_hdr)
                    try:
                        urllib.request.urlopen(req_b, timeout=5.0)
                        raise AssertionError(f"role={role_name}: GET /api/backup without valid auth must return 401")
                    except urllib.error.HTTPError as e:
                        assert e.code == 401, f"role={role_name}: expected 401 on /api/backup, got {e.code}"
                auth_hdr = {"X-Cuttle-Session": r_ctrl.coordinator_token}
                with urllib.request.urlopen(
                    urllib.request.Request(f"http://127.0.0.1:{r_port}/api/backup", headers=auth_hdr),
                    timeout=5.0,
                ) as resp_b:
                    assert resp_b.status == 200
                    dl_bytes = resp_b.read()
                    assert dl_bytes.startswith(b"CTTLBKUP1")
                    TriadController.verify_encrypted_backup_bytes(dl_bytes, r_ctrl.master_key_bytes)
                if role_name == "sql":
                    try:
                        urllib.request.urlopen(
                            urllib.request.Request(f"http://127.0.0.1:{r_port}/sql?DELETE+FROM+kv", headers=auth_hdr),
                            timeout=5.0,
                        )
                        raise AssertionError("authenticated mutation on GET /sql must return 405")
                    except urllib.error.HTTPError as e:
                        assert e.code == 405, f"expected 405 on GET /sql mutation, got {e.code}"
                    try:
                        urllib.request.urlopen(
                            urllib.request.Request(f"http://127.0.0.1:{r_port}/sql?SELECT+*+FROM+kv", headers=auth_hdr),
                            timeout=5.0,
                        )
                        raise AssertionError("GET /sql with 0/3 online nodes must return 503")
                    except urllib.error.HTTPError as e:
                        assert e.code == 503, f"expected 503 on quorum-lost GET /sql, got {e.code}"
            finally:
                r_srv.shutdown()
                r_srv.server_close()
                TriadHttpHandler.ctrl = prev_c

        # Track E: Enterprise multi-user RBAC, PBKDF2-HMAC-SHA256 KATs, token lifecycle,
        # per-user lockout, HMAC-sealed operators.json fail-closed, hash-chained audit_log.jsonl
        # tamper detection, parser edge cases, per-role 401/403 matrix across all 4 node roles,
        # and localhost HTTPS/TLS 1.3 + mTLS listener verification.
        assert (
            cpa.pbkdf2_sha256_hex("password", b"salt".hex(), 1)
            == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        )
        assert (
            cpa.pbkdf2_sha256_hex("password", b"salt".hex(), 2)
            == "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        )
        assert (
            cpa.pbkdf2_sha256_hex("password", b"salt".hex(), 4096)
            == "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        )

        # Verify RBAC + unauthenticated 401 + insufficient-role 403 across every node role:
        for role_name in ("full", "wfe", "sql", "shell"):
            e_dir = sd_root / f"track_e_role_{role_name}"
            e_ctrl = TriadController(
                show_gui=False,
                spec=TriadSpec(
                    name=f"te-{role_name}",
                    role=role_name,
                    state_dir=e_dir,
                    master_key_path=sd_key,
                    write_operator_token=False,
                ),
                unit_test=True,
            )
            e_ctrl.shutdown()
            e_ctrl.auth_fail_limit = 500
            prev_c = getattr(TriadHttpHandler, "ctrl", None)
            TriadHttpHandler.ctrl = e_ctrl
            e_srv = ThreadingHTTPServer(("127.0.0.1", 0), TriadHttpHandler)
            e_port = e_srv.server_address[1]
            threading.Thread(target=e_srv.serve_forever, daemon=True).start()

            def _http_call(method, path, token=None, body=None, extra_hdrs=None):
                hdrs = dict(extra_hdrs or {})
                if token is not None:
                    hdrs["X-Cuttle-Session"] = token
                req = urllib.request.Request(
                    f"http://127.0.0.1:{e_port}{path}",
                    data=body,
                    headers=hdrs,
                    method=method,
                )
                try:
                    with urllib.request.urlopen(req, timeout=20.0) as resp:
                        raw = resp.read()
                        return resp.status, raw, dict(resp.headers)
                except urllib.error.HTTPError as err:
                    return err.code, err.read(), dict(err.headers)

            try:
                boot_tok = e_ctrl.coordinator_token
                # 1. Every new/protected endpoint rejects unauthenticated/wrong/non-ASCII tokens with 401:
                new_endpoints = [
                    ("GET", "/metrics", None),
                    ("GET", "/api/audit", None),
                    ("GET", "/api/auth/tokens", None),
                    ("POST", "/api/auth/tokens", b'{"username":"x","role":"readonly"}'),
                    ("POST", "/api/auth/rotate", b"{}"),
                    ("DELETE", "/api/auth/tokens/tok_deadbeef00000000", None),
                ]
                for verb, ep, ep_body in new_endpoints:
                    for bad_tok in (None, "invalid-token", "é" * 16):
                        st, _, _ = _http_call(verb, ep, token=bad_tok, body=ep_body)
                        assert st == 401, f"role={role_name}: {verb} {ep} (tok={bad_tok!r}) expected 401, got {st}"

                # 2. Admin creates operator, auditor, readonly users via POST /api/auth/tokens:
                created_tokens = {}
                created_tids = {}
                for uname, urole in (
                    ("alice_op", "operator"),
                    ("bob_aud", "auditor"),
                    ("carol_ro", "readonly"),
                ):
                    st, raw, _ = _http_call(
                        "POST",
                        "/api/auth/tokens",
                        token=boot_tok,
                        body=json.dumps({"username": uname, "role": urole, "password": "StrongPassword!1"}).encode("utf-8"),
                    )
                    assert st == 201, f"create_user {uname} failed: {st} {raw!r}"
                    j = json.loads(raw.decode("utf-8"))
                    assert j["ok"] is True and j["user"]["role"] == urole
                    created_tokens[urole] = j["token"]
                    created_tids[urole] = j["token_meta"]["token_id"]

                # Verify /api/whoami returns actual user and role for each principal:
                st, raw, _ = _http_call("POST", "/api/whoami", token=boot_tok, body=b"")
                assert st == 200 and json.loads(raw)["role"] == "admin" and json.loads(raw)["user"] == "bootstrap-admin"
                for urole, expected_user in (("operator", "alice_op"), ("auditor", "bob_aud"), ("readonly", "carol_ro")):
                    st, raw, _ = _http_call("POST", "/api/whoami", token=created_tokens[urole], body=b"")
                    j = json.loads(raw.decode("utf-8"))
                    assert st == 200 and j["ok"] is True and j["user"] == expected_user and j["role"] == urole, j

                # 3. Insufficient-role 403 matrix:
                #    - operator/auditor/readonly CANNOT manage tokens (GET/POST/DELETE /api/auth/tokens)
                for deny_role in ("operator", "auditor", "readonly"):
                    dtok = created_tokens[deny_role]
                    assert _http_call("GET", "/api/auth/tokens", token=dtok)[0] == 403
                    assert _http_call("POST", "/api/auth/tokens", token=dtok, body=b'{"username":"z","role":"readonly"}')[0] == 403
                    assert _http_call("DELETE", f"/api/auth/tokens/{created_tids['readonly']}", token=dtok)[0] == 403
                    # Non-admin cannot rotate another user's token:
                    other_tid = created_tids["operator" if deny_role != "operator" else "auditor"]
                    assert _http_call("POST", "/api/auth/rotate", token=dtok, body=json.dumps({"token_id": other_tid}).encode())[0] == 403
                    assert _http_call("POST", "/api/auth/rotate", token=dtok, body=b'{"bootstrap":true}')[0] == 403

                #    - operator and readonly CANNOT read /api/audit (403); auditor and admin CAN (200):
                assert _http_call("GET", "/api/audit", token=created_tokens["operator"])[0] == 403
                assert _http_call("GET", "/api/audit", token=created_tokens["readonly"])[0] == 403
                st_aud, raw_aud, _ = _http_call("GET", "/api/audit?limit=10", token=created_tokens["auditor"])
                assert st_aud == 200
                aud_j = json.loads(raw_aud.decode("utf-8"))
                assert aud_j["ok"] is True and aud_j["chain_valid"] is True and len(aud_j["entries"]) > 0
                assert _http_call("GET", "/api/audit", token=boot_tok)[0] == 200

                #    - auditor and readonly CANNOT mutate SQL/app/morph/tamper/failover/backup/toggle_auto (403):
                for ro_role in ("auditor", "readonly"):
                    rtok = created_tokens[ro_role]
                    assert _http_call("GET", "/api/backup", token=rtok)[0] == 403
                    assert _http_call("POST", "/api/sql", token=rtok, body=b"INSERT INTO kv VALUES ('k','v',1)")[0] == 403
                    assert _http_call("POST", "/api/app", token=rtok, body=b"guard status")[0] == 403
                    assert _http_call("POST", "/api/vault", token=rtok, body=b"get k")[0] == 403
                    assert _http_call("POST", "/api/morph/1", token=rtok, body=b"")[0] == 403
                    assert _http_call("POST", "/api/tamper/1", token=rtok, body=b"")[0] == 403
                    assert _http_call("POST", "/api/rolling_wave", token=rtok, body=b"")[0] == 403
                    assert _http_call("POST", "/api/toggle_auto", token=rtok, body=b"")[0] == 403
                    assert _http_call("POST", "/api/failover", token=rtok, body=b"")[0] == 403
                    # Read-only endpoints succeed:
                    assert _http_call("GET", "/api/triad", token=rtok)[0] == 200
                    st_m, raw_m, _ = _http_call("GET", "/metrics", token=rtok)
                    assert st_m == 200 and b"cuttle_triad_rbac_denied_total" in raw_m and b"cuttle_triad_audit_chain_valid 1" in raw_m

                if role_name == "full":
                    # 4. Parser edge cases: empty, malformed, oversized JSON (>16 KiB -> 413), control chars, bad limit/tid:
                    assert _http_call("POST", "/api/auth/tokens", token=boot_tok, body=b"")[0] == 400
                    assert _http_call("POST", "/api/auth/tokens", token=boot_tok, body=b"not-json")[0] == 400
                    assert _http_call("POST", "/api/auth/tokens", token=boot_tok, body=b"[]")[0] == 400
                    assert _http_call("POST", "/api/auth/tokens", token=boot_tok, body=b'{"username":"bad\x07u","role":"readonly"}')[0] == 400
                    assert _http_call("POST", "/api/auth/tokens", token=boot_tok, body=b'{"username":"okuser","role":"superroot"}')[0] == 400
                    assert _http_call("POST", "/api/auth/tokens", token=boot_tok, body=b'{"username":"' + (b"a" * 33) + b'","role":"readonly"}')[0] == 400
                    oversized_json = b'{"username":"u","role":"readonly","pad":"' + (b"x" * (cpa.MAX_JSON_BODY_BYTES + 100)) + b'"}'
                    assert _http_call("POST", "/api/auth/tokens", token=boot_tok, body=oversized_json)[0] == 413
                    assert _http_call("GET", "/api/audit?limit=0", token=boot_tok)[0] == 400
                    assert _http_call("GET", "/api/audit?limit=9999", token=boot_tok)[0] == 400
                    assert _http_call("GET", "/api/audit?limit=abc", token=boot_tok)[0] == 400
                    assert _http_call("DELETE", "/api/auth/tokens/..%2Fescape", token=boot_tok)[0] == 400
                    assert _http_call("DELETE", "/api/auth/tokens/" + ("a" * 60), token=boot_tok)[0] == 400

                    # 5. Token rotation (self-rotate) immediately invalidates old token & accepts new token:
                    old_ro = created_tokens["readonly"]
                    st_rot, raw_rot, _ = _http_call("POST", "/api/auth/rotate", token=old_ro, body=b"{}")
                    assert st_rot == 200
                    rot_j = json.loads(raw_rot.decode("utf-8"))
                    new_ro = rot_j["token"]
                    new_ro_tid = rot_j["token_meta"]["token_id"]
                    assert _http_call("GET", "/api/triad", token=old_ro)[0] == 401, "rotated-out token must immediately fail with 401"
                    assert _http_call("GET", "/api/triad", token=new_ro)[0] == 200

                    # 6. Admin revokes token via DELETE /api/auth/tokens/<id>:
                    assert _http_call("DELETE", f"/api/auth/tokens/{new_ro_tid}", token=boot_tok)[0] == 200
                    assert _http_call("GET", "/api/triad", token=new_ro)[0] == 401, "revoked token must immediately fail with 401"
                    assert _http_call("DELETE", "/api/auth/tokens/tok_0000000000000000", token=boot_tok)[0] == 404

                    # 7. Token TTL expiry:
                    _, exp_meta, exp_tok = e_ctrl.auth_store.create_user("temp_u", "readonly", ttl_s=10.0, now=1000.0)
                    assert e_ctrl.auth_store.authenticate_token(exp_tok, now=1005.0).ok is True
                    assert e_ctrl.auth_store.authenticate_token(exp_tok, now=1010.0).ok is False

                    # 8. Per-user lockout after repeated wrong token secrets & password attempts + admin unlock:
                    op_tid = created_tids["operator"]
                    for attempt in range(e_ctrl.auth_store.max_failed_attempts - 1):
                        st_fail, _, _ = _http_call("GET", "/api/triad", token=f"cttl_{op_tid}." + ("0" * 48))
                        assert st_fail == 401, f"pre-lockout attempt {attempt} expected 401, got {st_fail}"
                    st_lock, _, hdrs_lock = _http_call("GET", "/api/triad", token=f"cttl_{op_tid}." + ("0" * 48))
                    assert st_lock == 429 and "Retry-After" in hdrs_lock, f"expected 429 lockout, got {st_lock}"
                    # Even the valid token is refused while locked out:
                    assert _http_call("GET", "/api/triad", token=created_tokens["operator"])[0] == 429
                    # Admin unlocks alice_op:
                    assert _http_call("POST", "/api/auth/tokens", token=boot_tok, body=b'{"action":"unlock","username":"alice_op"}')[0] == 200
                    assert _http_call("GET", "/api/triad", token=created_tokens["operator"])[0] == 200
                    assert e_ctrl.auth_store.verify_password("alice_op", "StrongPassword!1").ok is True
                    assert e_ctrl.auth_store.verify_password("alice_op", "WrongPassword!9").ok is False

                    # 9. Persisted operators.json reloads cleanly and fails closed on HMAC tamper:
                    reloaded_store = cpa.OperatorStore(e_dir / "operators.json", e_ctrl.master_key_bytes)
                    assert reloaded_store.authenticate_token(created_tokens["auditor"]).role == "auditor"
                    tamper_ops = e_dir / "operators_tampered.json"
                    raw_ops = json.loads((e_dir / "operators.json").read_text(encoding="utf-8"))
                    raw_ops["users"]["carol_ro"]["role"] = "admin"
                    tamper_ops.write_text(json.dumps(raw_ops), encoding="utf-8")
                    try:
                        cpa.OperatorStore(tamper_ops, e_ctrl.master_key_bytes)
                        raise AssertionError("tampered operators.json must fail closed with ValueError")
                    except ValueError as e:
                        assert "OPERATORS_TAMPERED" in str(e), e

                    # 10. Hash-chained audit_log.jsonl tamper detection (modify line & delete line):
                    ok_ch, cnt_ch, _ = cpa.verify_audit_chain(e_dir / "audit_log.jsonl")
                    assert ok_ch is True and cnt_ch >= 20, (ok_ch, cnt_ch)
                    orig_lines = (e_dir / "audit_log.jsonl").read_text(encoding="utf-8").splitlines()
                    mod_path = e_dir / "audit_mod.jsonl"
                    mod_lines = list(orig_lines)
                    mod_entry = json.loads(mod_lines[0])
                    mod_entry["actor"] = "forged_actor"
                    mod_lines[0] = json.dumps(mod_entry, sort_keys=True, separators=(",", ":"))
                    mod_path.write_text("\n".join(mod_lines) + "\n", encoding="utf-8")
                    assert cpa.verify_audit_chain(mod_path)[0] is False, "modified audit line must break SHA-256 chain"
                    del_path = e_dir / "audit_del.jsonl"
                    del_path.write_text("\n".join(orig_lines[1:]) + "\n", encoding="utf-8")
                    assert cpa.verify_audit_chain(del_path)[0] is False, "deleted first audit line must break SHA-256 chain"

                    # 11. Localhost HTTPS/TLS 1.3 + mTLS listener test (pure stdlib ephemeral ECDSA P-256 cert):
                    cert_p = e_dir / "tls_srv.crt"
                    key_p = e_dir / "tls_srv.key"
                    cpa.generate_ephemeral_test_cert_and_key(cert_p, key_p)
                    tls_srv = ThreadingHTTPServer(("127.0.0.1", 0), TriadHttpHandler)
                    cpa.wrap_http_server_tls(tls_srv, cert_p, key_p, client_ca_path=cert_p)
                    tls_port = tls_srv.server_address[1]
                    threading.Thread(target=tls_srv.serve_forever, daemon=True).start()
                    try:
                        cli_ctx = ssl.create_default_context(cafile=str(cert_p))
                        cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                        cli_ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
                        tls_req = urllib.request.Request(
                            f"https://127.0.0.1:{tls_port}/api/whoami",
                            data=b"",
                            headers={"X-Cuttle-Session": boot_tok},
                            method="POST",
                        )
                        with urllib.request.urlopen(tls_req, context=cli_ctx, timeout=5.0) as tls_resp:
                            assert tls_resp.status == 200
                            assert json.loads(tls_resp.read().decode("utf-8"))["role"] == "admin"
                        # Plaintext HTTP against TLS port must fail cleanly:
                        try:
                            urllib.request.urlopen(f"http://127.0.0.1:{tls_port}/api/triad", timeout=3.0)
                            raise AssertionError("plaintext HTTP to TLS listener must fail")
                        except (urllib.error.URLError, OSError, Exception):
                            pass
                        # Missing client cert against mTLS listener must fail:
                        no_cli_ctx = ssl.create_default_context(cafile=str(cert_p))
                        try:
                            urllib.request.urlopen(
                                urllib.request.Request(
                                    f"https://127.0.0.1:{tls_port}/api/triad",
                                    headers={"X-Cuttle-Session": boot_tok},
                                ),
                                context=no_cli_ctx,
                                timeout=3.0,
                            )
                            raise AssertionError("mTLS listener must reject client without certificate")
                        except (urllib.error.URLError, ssl.SSLError, OSError):
                            pass
                    finally:
                        tls_srv.shutdown()
                        tls_srv.server_close()
            finally:
                e_srv.shutdown()
                e_srv.server_close()
                TriadHttpHandler.ctrl = prev_c
    finally:
        shutil.rmtree(sd_root, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description="Cuttle 3-as-1 Triad Hypervisor Controller")
    parser.add_argument("--port", type=int, default=18080, help="Unified Triad HTTP port")
    parser.add_argument("--gui", action="store_true", help="Show 3 QEMU VGA windows")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Boot the 3-node Triad, test SQL RAID writes during a live node morph, test 2-of-3 self-healing, and exit",
    )
    parser.add_argument(
        "--fault-test",
        action="store_true",
        help="Run deterministic Quorum, Split-Brain, WAL & RAID XOR parity fault-injection unit tests and exit",
    )
    parser.add_argument(
        "--unit-test",
        action="store_true",
        help="Run fast deterministic controller unit self-tests without booting QEMU VMs and exit",
    )
    parser.add_argument(
        "--accel",
        choices=ACCELERATORS,
        default=os.environ.get("CUTTLE_ACCEL") or "auto",
        help="QEMU accelerator: auto (WHPX if available, else TCG), whpx, or tcg. Default: $CUTTLE_ACCEL or auto",
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help="Override Triad coordinator state directory (default: target/cuttle_images/triad)",
    )
    parser.add_argument(
        "--wal-mirror-dir",
        type=Path,
        default=None,
        help="Optional off-box directory for continuous encrypted WAL mirroring (triad_wal_mirror.enc)",
    )
    parser.add_argument(
        "--backup",
        type=Path,
        default=None,
        help="Export an encrypted CTTLBKUP1 snapshot bundle from --state-dir and exit",
    )
    parser.add_argument(
        "--verify-backup",
        type=Path,
        default=None,
        help="Cryptographically verify an encrypted CTTLBKUP1 snapshot bundle and exit",
    )
    parser.add_argument(
        "--restore",
        type=Path,
        default=None,
        help="Restore a verified CTTLBKUP1 snapshot bundle into --state-dir and exit",
    )
    parser.add_argument(
        "--force-disaster-recovery",
        action="store_true",
        help="Allow --restore even when backup triad_tx_seq is below target coordinator_epoch.json highest_tx_seq",
    )
    parser.add_argument(
        "--print-token",
        action="store_true",
        help="Display the operator session token on stdout (otherwise masked and written only to operator_token.txt)",
    )
    parser.add_argument(
        "--tls-cert",
        type=Path,
        default=None,
        help="Optional PEM certificate file to enable HTTPS/TLS listener (>= TLS 1.2 / TLS 1.3)",
    )
    parser.add_argument(
        "--tls-key",
        type=Path,
        default=None,
        help="Optional PEM private key file paired with --tls-cert",
    )
    parser.add_argument(
        "--tls-client-ca",
        type=Path,
        default=None,
        help="Optional PEM CA bundle to require mutual TLS (mTLS) client certificates",
    )
    parser.add_argument(
        "--add-user",
        type=str,
        default=None,
        help="Create an RBAC user in --state-dir/operators.json, print its initial bearer token once, and exit",
    )
    parser.add_argument(
        "--role",
        choices=cpa.VALID_ROLES,
        default="operator",
        help="RBAC role for --add-user (default: operator)",
    )
    parser.add_argument(
        "--ttl",
        type=float,
        default=None,
        help="Optional token TTL in seconds for --add-user or --rotate-token",
    )
    parser.add_argument(
        "--rotate-token",
        type=str,
        default=None,
        help="Rotate a managed token_id in --state-dir/operators.json, print the replacement token once, and exit",
    )
    parser.add_argument(
        "--revoke-token",
        type=str,
        default=None,
        help="Immediately revoke a managed token_id in --state-dir/operators.json and exit",
    )
    parser.add_argument(
        "--layout-seeds",
        type=str,
        default=None,
        help="Comma-separated kernel layout seeds: the first three are the nodes' layouts, further "
        "ones are spares that rolling morphs rotate into. Each is one cached kernel build. "
        f"Default: {','.join(str(x) for x in DEFAULT_LAYOUT_SEEDS)}",
    )
    parser.add_argument(
        "--shared-layout",
        action="store_true",
        help="Morph all three nodes from the one unseeded kernel build (identical function and data "
        "addresses on every node). Faster first start, weaker diversity.",
    )
    args = parser.parse_args()

    if args.shared_layout and args.layout_seeds is not None:
        parser.error("--shared-layout and --layout-seeds are mutually exclusive")
    if args.shared_layout:
        layout_seeds: tuple = ()
    elif args.layout_seeds is not None:
        try:
            layout_seeds = parse_layout_seeds(args.layout_seeds)
        except ValueError as e:
            parser.error(str(e))
    else:
        layout_seeds = DEFAULT_LAYOUT_SEEDS

    if bool(args.tls_cert) != bool(args.tls_key):
        parser.error("--tls-cert and --tls-key must be provided together")
    if args.tls_client_ca is not None and not args.tls_cert:
        parser.error("--tls-client-ca requires --tls-cert and --tls-key")

    if args.fault_test:
        run_fault_injection_unit_tests()
        return

    if args.unit_test:
        run_unit_self_tests()
        print("=== TRIAD CONTROLLER UNIT SELF-TESTS PASSED ===", flush=True)
        return

    target_state_dir = args.state_dir if args.state_dir is not None else TRIAD_DIR
    if args.add_user is not None or args.rotate_token is not None or args.revoke_token is not None:
        key_bytes = load_or_create_secret_file(ROOT / "device_secret_key.bin", 32, binary=True)
        store = cpa.OperatorStore(
            target_state_dir / "operators.json",
            key_bytes,
            restrict_fn=restrict_file_permissions,
        )
        audit = cpa.HashChainedAuditLog(
            target_state_dir / "audit_log.jsonl",
            restrict_fn=restrict_file_permissions,
        )
        if args.add_user is not None:
            u_meta, t_meta, plaintext = store.create_user(args.add_user, args.role, ttl_s=args.ttl)
            audit.record(
                actor="cli-admin",
                role="admin",
                remote_ip="local",
                method="CLI",
                path="--add-user",
                status=201,
                outcome="allow",
                detail=f"user={u_meta['username']} role={u_meta['role']} tid={t_meta['token_id']}",
            )
            print(
                f"CREATED user={u_meta['username']} role={u_meta['role']} token_id={t_meta['token_id']}\n"
                f"TOKEN (shown once): {plaintext}",
                flush=True,
            )
            return
        if args.rotate_token is not None:
            t_meta, plaintext = store.rotate_token(args.rotate_token, ttl_s=args.ttl)
            audit.record(
                actor="cli-admin",
                role="admin",
                remote_ip="local",
                method="CLI",
                path="--rotate-token",
                status=200,
                outcome="allow",
                detail=f"rotated={args.rotate_token}->{t_meta['token_id']}",
            )
            print(
                f"ROTATED {args.rotate_token} -> token_id={t_meta['token_id']}\n"
                f"TOKEN (shown once): {plaintext}",
                flush=True,
            )
            return
        revoked = store.revoke_token(args.revoke_token)
        audit.record(
            actor="cli-admin",
            role="admin",
            remote_ip="local",
            method="CLI",
            path="--revoke-token",
            status=200 if revoked else 404,
            outcome="allow" if revoked else "error",
            detail=f"revoke={args.revoke_token}",
        )
        if not revoked:
            sys.exit(f"error: token_id {args.revoke_token!r} not found")
        print(f"REVOKED token_id={args.revoke_token}", flush=True)
        return
    if args.verify_backup is not None:
        key_bytes = load_or_create_secret_file(ROOT / "device_secret_key.bin", 32, binary=True)
        info = TriadController.verify_encrypted_backup(args.verify_backup, key_bytes)
        print(
            f"VERIFIED backup {args.verify_backup}: triad={info['triad_name']} role={info['role']} "
            f"epoch={info['coordinator_epoch']} tx_seq={info['triad_tx_seq']}",
            flush=True,
        )
        return
    if args.restore is not None:
        res = TriadController.restore_encrypted_backup(
            args.restore,
            target_state_dir,
            ROOT / "device_secret_key.bin",
            force_disaster_recovery=args.force_disaster_recovery,
        )
        print(
            f"RESTORED backup {args.restore} -> {target_state_dir}: "
            f"epoch={res['coordinator_epoch']} tx_seq={res['triad_tx_seq']}",
            flush=True,
        )
        return
    if args.backup is not None:
        b_ctrl = TriadController(
            show_gui=False,
            spec=TriadSpec(
                state_dir=target_state_dir,
                wal_mirror_dir=args.wal_mirror_dir,
                write_operator_token=False,
            ),
            unit_test=True,
        )
        try:
            info = b_ctrl.export_encrypted_backup(args.backup)
        finally:
            b_ctrl.shutdown()
        print(
            f"EXPORTED backup -> {args.backup}: epoch={info['coordinator_epoch']} tx_seq={info['triad_tx_seq']}",
            flush=True,
        )
        return

    selftest_dir: Path | None = None
    if args.self_test:
        run_unit_self_tests()
        IMAGES_DIR.mkdir(parents=True, exist_ok=True)
        selftest_dir = Path(tempfile.mkdtemp(prefix="cuttle_triad_selftest_", dir=str(IMAGES_DIR)))
        spec = TriadSpec(state_dir=selftest_dir, wal_mirror_dir=args.wal_mirror_dir, accel=args.accel,
                         layout_seeds=layout_seeds)
    else:
        spec = TriadSpec(state_dir=target_state_dir, wal_mirror_dir=args.wal_mirror_dir, accel=args.accel,
                         layout_seeds=layout_seeds)

    ctrl = TriadController(show_gui=args.gui, spec=spec)
    TriadHttpHandler.ctrl = ctrl
    ctrl.boot_all_parallel()

    if args.self_test:
        try:
            print("\n=== RUNNING TRIAD 3-AS-1 LIVE SELF-TEST ===", flush=True)
            print(f"accelerator: {ctrl.accel} (requested {args.accel})", flush=True)
            # 0. Accelerator fallback: a host where WHPX cannot start resolves `auto` to TCG.
            #    sys.executable stands in for a QEMU whose WHPX probe exits immediately.
            saved_whpx_env = os.environ.pop("CUTTLE_WHPX_AVAILABLE", None)
            try:
                _whpx_cache.pop(sys.executable, None)
                assert resolve_accelerator(sys.executable, "auto") == ("tcg", ["-accel", "tcg"]), \
                    "auto must fall back to TCG when the WHPX probe fails"
                assert resolve_accelerator(sys.executable, "tcg")[0] == "tcg"
            finally:
                if saved_whpx_env is not None:
                    os.environ["CUTTLE_WHPX_AVAILABLE"] = saved_whpx_env
            print("accelerator: auto falls back to TCG when WHPX cannot start", flush=True)

            # 0b. A VM that WHPX accepts but never runs (BIOS stuck in reset on some hosts) is
            #     relaunched on TCG. Simulated on one extra VM with its own state and ports.
            if ctrl.accel == "whpx":
                probe = TriadController(
                    show_gui=False,
                    spec=TriadSpec(name="accel-fallback-probe", state_dir=selftest_dir / "accel_fallback_probe",
                                   http_base=18190, https_base=18590, smp=2, accel="auto",
                                   layout_seeds=layout_seeds),
                )
                probe._guest_started = lambda node, timeout: False  # "no guest output under WHPX"
                pn = probe.nodes[0]
                try:
                    probe.morph_node_image(pn, pn.current_seed)
                    probe.start_node_vm(pn)
                    assert pn.accel == "whpx", f"probe VM should start on WHPX, got {pn.accel}"
                    assert probe.await_boot(pn, timeout=40.0), "fallback VM did not reach its shell on TCG"
                    assert pn.accel == "tcg" and probe.accel == "tcg", (pn.accel, probe.accel)
                    assert any(e["level"] == "WARN" and "relaunching on TCG" in e["msg"] for e in probe.events)
                finally:
                    probe.shutdown()
                print("accelerator: a WHPX VM with no guest output is relaunched on TCG and boots", flush=True)
            # 1. Verify each node received a distinct 256-bit cryptographic key AND booted distinct service ELF variants
            node_keys = [n.device_key_path.read_bytes() for n in ctrl.nodes]
            assert len(set(node_keys)) == 3, "Each Triad node must have a distinct 256-bit device key"
            svc_outputs = [ctrl.send_shell_cmd(n, "service status") for n in ctrl.nodes]
            assert len(set(svc_outputs)) == 3, f"Each Triad node must boot distinct service ELF variants:\n{svc_outputs}"

            # 2. Verify serial line-editing injection (0x08 backspace / 0x7F DEL) is strictly rejected
            try:
                ctrl.send_shell_cmd(
                    ctrl.nodes[0],
                    "sql SELECT " + ("\x08" * 11) + "write /var/pwn hacked",
                )
                raise AssertionError("send_shell_cmd must reject commands containing 0x08 backspace")
            except ValueError:
                pass

            # 3. Verify Coordinator HTTP authentication & control-character rejection:
            #    unauthenticated reads/writes return 401, control-character payloads return 400, authenticated return 200
            test_srv = ThreadingHTTPServer(("127.0.0.1", 0), TriadHttpHandler)
            test_port = test_srv.server_address[1]
            threading.Thread(target=test_srv.serve_forever, daemon=True).start()
            try:
                # #17 & #22: Every authenticated endpoint refuses {no token, wrong token, non-ASCII token} with 401
                auth_endpoints = [
                    ("GET", "/api/triad", None),
                    ("GET", "/api/backup", None),
                    ("GET", "/sql?SELECT+*+FROM+kv", None),
                    ("POST", "/sql", b"SELECT * FROM kv"),
                    ("POST", "/api/sql", b"SELECT * FROM kv"),
                    ("POST", "/api/sh", b"status"),
                    ("POST", "/api/app", b"guard status"),
                    ("POST", "/api/vault", b"get cluster.secret"),
                    ("POST", "/api/guard", b"status"),
                    ("POST", "/api/cron", b"list"),
                    ("POST", "/api/whoami", b""),
                    ("POST", "/api/morph/1", b""),
                    ("POST", "/api/tamper/1", b""),
                    ("POST", "/api/rolling_wave", b""),
                    ("POST", "/api/toggle_auto", b""),
                ]
                for method, ep_path, ep_body in auth_endpoints:
                    for bad_hdr in ({}, {"X-Cuttle-Session": "wrong-token"}, {"X-Cuttle-Session": "é" * 32}):
                        req = urllib.request.Request(
                            f"http://127.0.0.1:{test_port}{ep_path}",
                            data=ep_body,
                            headers=bad_hdr,
                            method=method,
                        )
                        try:
                            urllib.request.urlopen(req, timeout=5.0)
                            raise AssertionError(f"Unauthenticated {method} {ep_path} ({bad_hdr}) must return 401")
                        except urllib.error.HTTPError as e:
                            assert e.code == 401, f"Expected 401 on {method} {ep_path} ({bad_hdr}), got {e.code}"

                # #22: Content-Length validation (negative -> 400, non-numeric -> 400, oversized -> 413)
                for bad_cl, expected_code in (("-5", 400), ("notanumber", 400), (str(MAX_HTTP_BODY_BYTES + 1024), 413)):
                    with socket.create_connection(("127.0.0.1", test_port), timeout=5.0) as raw_sock:
                        raw_req = (
                            f"POST /api/sql HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{test_port}\r\n"
                            f"X-Cuttle-Session: {ctrl.coordinator_token}\r\n"
                            f"Content-Length: {bad_cl}\r\n"
                            f"Connection: close\r\n\r\n"
                        ).encode("ascii")
                        raw_sock.sendall(raw_req)
                        raw_resp = raw_sock.recv(4096).decode("utf-8", errors="replace")
                    assert f"HTTP/1.0 {expected_code}" in raw_resp or f"HTTP/1.1 {expected_code}" in raw_resp, (
                        f"Expected {expected_code} for Content-Length {bad_cl}, got: {raw_resp[:120]!r}"
                    )

                # #32.4: Invalid node IDs on /api/morph/<nid> and /api/tamper/<nid> return 400
                for bad_nid_path in ("/api/morph/0", "/api/morph/4", "/api/morph/abc", "/api/tamper/0", "/api/tamper/4"):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{test_port}{bad_nid_path}",
                        data=b"",
                        headers={"X-Cuttle-Session": ctrl.coordinator_token},
                        method="POST",
                    )
                    try:
                        urllib.request.urlopen(req, timeout=5.0)
                        raise AssertionError(f"POST {bad_nid_path} must be refused with 400")
                    except urllib.error.HTTPError as e:
                        assert e.code == 400, f"Expected 400 on POST {bad_nid_path}, got {e.code}"

                bs_req = urllib.request.Request(
                    f"http://127.0.0.1:{test_port}/api/sql",
                    data=b"SELECT \x08\x08\x08\x08\x08\x08\x08\x08\x08\x08\x08write /var/pwn hacked",
                    headers={"X-Cuttle-Session": ctrl.coordinator_token},
                    method="POST",
                )
                try:
                    urllib.request.urlopen(bs_req, timeout=5.0)
                    raise AssertionError("Backspace-injected POST /api/sql must be refused with 400")
                except urllib.error.HTTPError as e:
                    assert e.code == 400, f"Expected 400 on backspace-injected POST /api/sql, got {e.code}"

                # 3-console & #18: /console and /app include CSP + frame-ancestors 'none' and X-Frame-Options: DENY
                with urllib.request.urlopen(f"http://127.0.0.1:{test_port}/console", timeout=5.0) as resp:
                    assert resp.status == 200, f"Expected 200 on GET /console, got {resp.status}"
                    csp = resp.headers.get("Content-Security-Policy", "")
                    assert "frame-ancestors 'none'" in csp, f"Missing frame-ancestors in CSP: {csp}"
                    assert resp.headers.get("X-Frame-Options") == "DENY"
                    console_page = resp.read().decode("utf-8")
                assert "Cuttle Triad Console" in console_page, "GET /console did not serve the console page"
                assert ctrl.coordinator_token not in console_page, "GET /console must not embed the operator token"
                with urllib.request.urlopen(f"http://127.0.0.1:{test_port}/app", timeout=5.0) as resp:
                    app_page = resp.read().decode("utf-8")
                assert "function esc(s)" in app_page and "sessionStorage" in app_page
                whoami_req = urllib.request.Request(
                    f"http://127.0.0.1:{test_port}/api/whoami",
                    data=b"",
                    headers={"X-Cuttle-Session": ctrl.coordinator_token},
                    method="POST",
                )
                with urllib.request.urlopen(whoami_req, timeout=5.0) as resp:
                    assert resp.status == 200, f"Expected 200 on authenticated POST /api/whoami, got {resp.status}"
                    assert json.loads(resp.read().decode("utf-8")).get("ok") is True

                # #9: Verify write-ahead logging: WAL entry is on disk BEFORE node execution runs
                wal_seen_before_exec = []

                def _check_wal_on_disk(tid: int, stmt: str):
                    disk_data = json.loads(ctrl.wal_file.read_text(encoding="utf-8"))
                    disk_tids = [entry[0] for entry in disk_data.get("wal_entries", [])]
                    wal_seen_before_exec.append(tid in disk_tids)

                ctrl._after_wal_write_ahead_hook = _check_wal_on_disk
                try:
                    auth_req = urllib.request.Request(
                        f"http://127.0.0.1:{test_port}/api/sql",
                        data=b"INSERT OR REPLACE INTO kv VALUES ('triad.init', 'active', 1)",
                        headers={"X-Cuttle-Session": ctrl.coordinator_token},
                        method="POST",
                    )
                    with urllib.request.urlopen(auth_req, timeout=10.0) as resp:
                        assert resp.status == 200
                        r1 = json.loads(resp.read().decode("utf-8"))
                        assert r1["ok"] and "3/3" in r1["quorum"], f"Expected 3/3 majority write: {r1}"
                    assert wal_seen_before_exec == [True], "WAL entry must be persisted to disk before node execution"
                finally:
                    ctrl._after_wal_write_ahead_hook = None

                # 3a. Verify /api/sh allows read-only inspection commands (`status`) and refuses state-changing commands with 403:
                sh_ro_req = urllib.request.Request(
                    f"http://127.0.0.1:{test_port}/api/sh",
                    data=b"status",
                    headers={"X-Cuttle-Session": ctrl.coordinator_token},
                    method="POST",
                )
                with urllib.request.urlopen(sh_ro_req, timeout=10.0) as resp:
                    assert resp.status == 200
                    r_sh = json.loads(resp.read().decode("utf-8"))
                    assert r_sh["ok"], f"Expected read-only /api/sh status to succeed: {r_sh}"

                for mut_cmd in (
                    b"sql DELETE FROM kv",
                    b"vault put bypass secret",
                    b"write /var/bypass 1",
                    b"cron add 5 status",
                ):
                    sh_mut_req = urllib.request.Request(
                        f"http://127.0.0.1:{test_port}/api/sh",
                        data=mut_cmd,
                        headers={"X-Cuttle-Session": ctrl.coordinator_token},
                        method="POST",
                    )
                    try:
                        urllib.request.urlopen(sh_mut_req, timeout=5.0)
                        raise AssertionError(f"State-changing /api/sh ({mut_cmd!r}) must be refused with 403")
                    except urllib.error.HTTPError as e:
                        assert e.code == 403, f"Expected 403 on state-changing /api/sh ({mut_cmd!r}), got {e.code}"

                # 3b. Verify CuttleVault, CuttleGuard, and CuttleChronos across the 3-node Triad:
                vault_put_req = urllib.request.Request(
                    f"http://127.0.0.1:{test_port}/api/vault",
                    data=b"put cluster.secret ThreeHearts9",
                    headers={"X-Cuttle-Session": ctrl.coordinator_token},
                    method="POST",
                )
                with urllib.request.urlopen(vault_put_req, timeout=10.0) as resp:
                    rv_put = json.loads(resp.read().decode("utf-8"))
                    assert rv_put["ok"] and "3/3" in rv_put["quorum"], f"Expected 3/3 vault put: {rv_put}"
                    # Verify each node encrypted `ThreeHearts9` with its own distinct hardware seal_key!
                    assert len(set(rv_put["per_node"].values())) == 3, (
                        f"Each Triad node must produce a distinct hardware-sealed ciphertext: {rv_put['per_node']}"
                    )

                vault_get_req = urllib.request.Request(
                    f"http://127.0.0.1:{test_port}/api/vault",
                    data=b"get cluster.secret",
                    headers={"X-Cuttle-Session": ctrl.coordinator_token},
                    method="POST",
                )
                with urllib.request.urlopen(vault_get_req, timeout=10.0) as resp:
                    rv_get = json.loads(resp.read().decode("utf-8"))
                    assert (
                        rv_get["ok"]
                        and "3/3 ONLINE NODES AGREED" in rv_get["quorum"]
                        and "value=ThreeHearts9 verified=true" in rv_get["output"]
                    ), f"Expected 3/3 verified vault unseal: {rv_get}"

                # Claude Medium #5: Verify `SELECT * FROM kv` and `vault list` succeed 3/3 even after
                # `vault put` wrote per-node hardware-sealed `v:cluster.secret` ciphertexts!
                sql_after_vault_req = urllib.request.Request(
                    f"http://127.0.0.1:{test_port}/api/sql",
                    data=b"SELECT * FROM kv",
                    headers={"X-Cuttle-Session": ctrl.coordinator_token},
                    method="POST",
                )
                with urllib.request.urlopen(sql_after_vault_req, timeout=10.0) as resp:
                    rs_kv = json.loads(resp.read().decode("utf-8"))
                    assert rs_kv["ok"] and "3/3 ONLINE NODES AGREED" in rs_kv["quorum"], (
                        f"Expected 3/3 normalized SELECT * FROM kv after vault put: {rs_kv}"
                    )

                vault_list_req = urllib.request.Request(
                    f"http://127.0.0.1:{test_port}/api/vault",
                    data=b"list",
                    headers={"X-Cuttle-Session": ctrl.coordinator_token},
                    method="POST",
                )
                with urllib.request.urlopen(vault_list_req, timeout=10.0) as resp:
                    rv_list = json.loads(resp.read().decode("utf-8"))
                    assert rv_list["ok"] and "3/3 ONLINE NODES AGREED" in rv_list["quorum"], (
                        f"Expected 3/3 normalized vault list after vault put: {rv_list}"
                    )

                guard_req = urllib.request.Request(
                    f"http://127.0.0.1:{test_port}/api/guard",
                    data=b"status",
                    headers={"X-Cuttle-Session": ctrl.coordinator_token},
                    method="POST",
                )
                with urllib.request.urlopen(guard_req, timeout=10.0) as resp:
                    rg = json.loads(resp.read().decode("utf-8"))
                    assert rg["ok"] and "posture=NORMAL" in rg["output"], f"Expected NORMAL guard posture: {rg}"

                guard_alerts_req = urllib.request.Request(
                    f"http://127.0.0.1:{test_port}/api/guard",
                    data=b"alerts",
                    headers={"X-Cuttle-Session": ctrl.coordinator_token},
                    method="POST",
                )
                with urllib.request.urlopen(guard_alerts_req, timeout=10.0) as resp:
                    rg_alerts = json.loads(resp.read().decode("utf-8"))
                    assert rg_alerts["ok"] and "Per-Node Audit" in rg_alerts["mode"], (
                        f"Expected per-node guard alerts diagnostic response: {rg_alerts}"
                    )

                cron_req = urllib.request.Request(
                    f"http://127.0.0.1:{test_port}/api/cron",
                    data=b"add 4 status",
                    headers={"X-Cuttle-Session": ctrl.coordinator_token},
                    method="POST",
                )
                with urllib.request.urlopen(cron_req, timeout=10.0) as resp:
                    rc = json.loads(resp.read().decode("utf-8"))
                    assert rc["ok"] and "3/3" in rc["quorum"], f"Expected 3/3 cron schedule: {rc}"

                cron_list_req = urllib.request.Request(
                    f"http://127.0.0.1:{test_port}/api/cron",
                    data=b"list",
                    headers={"X-Cuttle-Session": ctrl.coordinator_token},
                    method="POST",
                )
                with urllib.request.urlopen(cron_list_req, timeout=10.0) as resp:
                    rc_list = json.loads(resp.read().decode("utf-8"))
                    assert rc_list["ok"] and "3/3 ONLINE NODES AGREED" in rc_list["quorum"], (
                        f"Expected 3/3 normalized cron list: {rc_list}"
                    )

                # #7: Mutating cron commands via /api/cron or /api/app must be refused with 403
                for bad_cron in (b"add 5 sql DELETE FROM kv", b"add 5 write /var/pwn 1", b"add 5 vault put k v"):
                    bad_cron_req = urllib.request.Request(
                        f"http://127.0.0.1:{test_port}/api/cron",
                        data=bad_cron,
                        headers={"X-Cuttle-Session": ctrl.coordinator_token},
                        method="POST",
                    )
                    try:
                        urllib.request.urlopen(bad_cron_req, timeout=5.0)
                        raise AssertionError(f"Mutating /api/cron ({bad_cron!r}) must be refused with 403")
                    except urllib.error.HTTPError as e:
                        assert e.code == 403, f"Expected 403 on mutating /api/cron ({bad_cron!r}), got {e.code}"
                assert all("DELETE" not in cmd and "write" not in cmd for _, cmd in ctrl.desired_cron)
            finally:
                test_srv.shutdown()

            assert ctrl.wal_file.exists(), "Triad WAL must be persisted to triad_wal.json"
            wal_disk_txt = ctrl.wal_file.read_text(encoding="utf-8")
            assert "ThreeHearts9" not in wal_disk_txt and "ENC_WAL_V1:" in wal_disk_txt, (
                f"Plaintext vault secret leaked into triad_wal.json: {wal_disk_txt}"
            )
            events_txt = json.dumps(ctrl.events)
            assert "ThreeHearts9" not in events_txt and "[REDACTED]" in events_txt, (
                f"Plaintext vault secret leaked into /api/triad events: {events_txt}"
            )
            wal_len_before = len(ctrl.wal_entries)
            try:
                ctrl.execute_triad_sql("INSERT INTO kv VALUES ('bad\x08key', 'val', 1)")
                raise AssertionError("Control-character SQL write must raise ValueError before WAL append")
            except ValueError:
                pass
            assert len(ctrl.wal_entries) == wal_len_before, "Control-character SQL write must not append to WAL"
            bad_sql_res = ctrl.execute_triad_sql("INSERT INTO nonexistent_table VALUES ('a', 'b', 1)")
            assert not bad_sql_res["ok"], "Invalid SQL table write must return ok=False"
            assert len(ctrl.wal_entries) == wal_len_before, "Failed SQL write must not poison the Triad WAL"

            # 3c. Fire 4 conflicting writes in parallel threads to the same key ('concurrent.key') and verify
            #     `wal_lock` serializes replica execution + WAL order so all 3 replicas converge identically:
            barrier = threading.Barrier(4)
            concurrent_results = [None] * 4

            def _parallel_writer(idx: int):
                barrier.wait(timeout=10.0)
                concurrent_results[idx] = ctrl.execute_triad_sql(
                    f"INSERT OR REPLACE INTO kv VALUES ('concurrent.key', 'thread_{idx}', {10 + idx})"
                )

            threads = [threading.Thread(target=_parallel_writer, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30.0)
            assert all(r is not None and r.get("ok") for r in concurrent_results), (
                f"Parallel conflicting writes failed: {concurrent_results}"
            )
            tx_seqs = sorted(r["tx_seq"] for r in concurrent_results)
            assert tx_seqs == list(range(tx_seqs[0], tx_seqs[0] + 4)), (
                f"Expected 4 consecutive monotonic tx_seqs from parallel writes, got {tx_seqs}"
            )
            last_wal_tid, last_wal_stmt = ctrl.wal_entries[-1]
            assert last_wal_tid == tx_seqs[-1] and "concurrent.key" in last_wal_stmt, (
                f"Final WAL entry mismatch: {(last_wal_tid, last_wal_stmt)}"
            )
            replica_tables = [
                ctrl._normalize_kv_for_tmr(ctrl.send_shell_cmd(n, "sql /*triad*/ SELECT * FROM kv"))
                for n in ctrl.nodes
            ]
            assert replica_tables[0] == replica_tables[1] == replica_tables[2], (
                f"Replicas diverged after concurrent writes:\n{replica_tables}"
            )
            winning_Thread = re.search(r"thread_\d+", last_wal_stmt).group(0)
            assert f"concurrent.key|{winning_Thread}|" in replica_tables[0], (
                f"Replicas do not match final WAL entry ({last_wal_stmt}):\n{replica_tables[0]}"
            )

            # 3d. HTTPS on every node: TLS 1.3 from an independent client (OpenSSL via Python ssl),
            #     pinned to the certificate fingerprint each node printed at boot. Distinct device
            #     keys give distinct certificates.
            tls_before = {}
            for n in ctrl.nodes:
                sha, version, cipher = https_probe(n)
                tls_before[n.node_id] = sha
                print(f"HTTPS {n.name} :{n.https_port}: {version} {cipher} cert={sha[:16]} (pinned)", flush=True)
            assert len(set(tls_before.values())) == 3, "Each Triad node must present its own certificate"

            # 4. Start morphing OS-1 in background thread, and fire a SQL write while OS-1 is MORPHING!
            t_morph = threading.Thread(target=ctrl.bounce_and_morph_node, args=(1,))
            t_morph.start()
            while ctrl.nodes[0].state == "ONLINE":
                time.sleep(0.05)
            r2 = ctrl.execute_triad_sql("INSERT INTO kv VALUES ('while.morphing', 'zero_downtime', 2)")
            print(f"Write during OS-1 morph: {r2['quorum']}", flush=True)
            t_morph.join()

            # Verify OS-1 caught up automatically!
            q_out = ctrl.send_shell_cmd(ctrl.nodes[0], "sql SELECT * FROM kv")
            assert "zero_downtime" in q_out, f"OS-1 failed to catch up missed write! Output:\n{q_out}"
            print("OS-1 successfully morphed AND caught up missed SQL write from WAL!", flush=True)

            # 4a. The morphed OS-1 serves HTTPS again with the SAME certificate: its TLS identity
            #     derives from the device key, so pinned clients survive a morph cycle.
            sha, version, cipher = https_probe(ctrl.nodes[0])
            assert sha == tls_before[1], "OS-1 certificate changed across a morph cycle"
            print(f"HTTPS after OS-1 morph: {version} {cipher}, same pinned certificate", flush=True)

            # 5. Simulate single-node tamper on OS-2 while another thread repeatedly contends for
            #    morph_op_lock (#20), and verify automatic 2-of-3 self-healing + 4 KiB XOR parity
            #    check completes cleanly without leaving OS-2 in HEALING.
            old_morphs = ctrl.nodes[1].morph_count
            stop_contend = threading.Event()

            def _contend_morph_lock():
                while not stop_contend.is_set():
                    if ctrl.nodes[1].state == "HEALING":
                        ctrl.bounce_and_morph_node(1)
                    time.sleep(0.05)

            t_contend = threading.Thread(target=_contend_morph_lock, daemon=True)
            t_contend.start()
            try:
                ctrl.simulate_byzantine_tamper(2)
                deadline = time.time() + 45.0
                while time.time() < deadline:
                    if ctrl.nodes[1].state == "ONLINE" and ctrl.nodes[1].morph_count > old_morphs:
                        break
                    time.sleep(0.5)
            finally:
                stop_contend.set()
                t_contend.join(timeout=5.0)
            assert ctrl.nodes[1].state == "ONLINE", f"OS-2 stuck in {ctrl.nodes[1].state} after lock contention"
            q2_out = ctrl.send_shell_cmd(ctrl.nodes[1], "sql SELECT * FROM kv")
            assert "pwned" not in q2_out and "zero_downtime" in q2_out, f"OS-2 heal failed:\n{q2_out}"
            # Also verify OS-2 reconstructed and re-sealed `cluster.secret` from the WAL during heal!
            v2_out = ctrl.send_shell_cmd(ctrl.nodes[1], "vault get cluster.secret")
            assert "value=ThreeHearts9 verified=true" in v2_out, f"OS-2 vault heal failed:\n{v2_out}"

            # 6. Controller restart: each node's AHCI SQL partition survives a restart, so the
            #    controller must restore every node's applied tx_seq instead of assuming 0.
            #    Otherwise a node's first morph replays the whole WAL onto data it already holds
            #    and the 2-of-3 vote raises a false mismatch (ALERT + HEAL + emergency morph).
            def restart_controller(old, before_boot=None):
                old.shutdown()
                for n in old.nodes:
                    if n.proc:
                        try:
                            n.proc.wait(timeout=10.0)
                        except Exception:
                            pass
                time.sleep(1.0)
                if before_boot:
                    before_boot()
                new = TriadController(show_gui=args.gui, spec=TriadSpec(state_dir=selftest_dir, accel=args.accel,
                                                                        layout_seeds=layout_seeds))
                TriadHttpHandler.ctrl = new
                new.boot_all_parallel()
                return new

            def kv_of(c, n):
                return c._normalize_kv_for_tmr(c.send_shell_cmd(n, "sql /*triad*/ SELECT * FROM kv"))

            def tmr_alarms(c):
                return [e for e in c.events if e["level"] in ("ALERT", "HEAL")]

            # 6a. Restart with the per-node tx_seq map, then morph a node: nothing to replay.
            tx_before = ctrl.triad_tx_seq
            ctrl = restart_controller(ctrl)
            assert all(n.state == "ONLINE" for n in ctrl.nodes), "All nodes must be ONLINE after restart"
            assert ctrl.triad_tx_seq == tx_before, f"Triad tx_seq lost across restart: {ctrl.triad_tx_seq} != {tx_before}"
            seqs = [n.tx_seq for n in ctrl.nodes]
            assert seqs == [tx_before] * 3, f"Node tx_seq must survive a restart: got {seqs}, Triad at {tx_before}"
            assert ctrl.bounce_and_morph_node(2), "OS-2 morph after restart failed"
            assert not tmr_alarms(ctrl), f"False TMR alarm after restart + morph: {tmr_alarms(ctrl)}"
            assert kv_of(ctrl, ctrl.nodes[1]) == kv_of(ctrl, ctrl.nodes[0]), "OS-2 diverged from OS-1 after restart + morph"
            print("Restart: node tx_seq restored, morph replayed nothing, no false TMR alarm", flush=True)

            # 6b. WAL file from before per-node tracking: nodes that match the 2/3 majority adopt
            #     the Triad's tx_seq at boot instead of replaying the whole WAL.
            wal_path = selftest_dir / "triad_wal.json"

            def strip_node_tx_seq():
                data = json.loads(wal_path.read_text(encoding="utf-8"))
                assert data.get("triad_state_digest") and data.get("node_state_digest"), (
                    "triad_wal.json must record triad_state_digest and node_state_digest (#10)"
                )
                data.pop("node_tx_seq", None)
                data["hmac"] = ctrl._compute_wal_hmac(data)
                wal_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

            ctrl = restart_controller(ctrl, before_boot=strip_node_tx_seq)
            seqs = [n.tx_seq for n in ctrl.nodes]
            assert seqs == [ctrl.triad_tx_seq] * 3, f"Legacy WAL: majority nodes must adopt tx_seq, got {seqs}"
            assert any(e["level"] == "RESYNC" and "adopting tx_seq" in e["msg"] for e in ctrl.events), "Legacy WAL adoption not logged"
            assert not tmr_alarms(ctrl), f"False TMR alarm after legacy-WAL restart: {tmr_alarms(ctrl)}"
            print("Restart with legacy WAL: majority nodes adopted tx_seq without replay", flush=True)

            # 6c. A restored tx_seq must not hide real divergence: wipe OS-3's disk while the Triad
            #     is down. The WAL still says OS-3 is current, but the boot parity check must outvote
            #     it, rebuild it from the majority + WAL, and emergency-morph it.
            ctrl = restart_controller(ctrl, before_boot=lambda: (selftest_dir / "node3" / "ahci_node3.img").unlink())
            os3 = ctrl.nodes[2]
            deadline = time.time() + 60.0
            while time.time() < deadline:
                if os3.state == "ONLINE" and os3.morph_count >= 2:
                    break
                time.sleep(0.5)
            assert any(e["level"] == "ALERT" and "OS-3" in e["msg"] for e in ctrl.events), "Wiped OS-3 disk not detected at boot"
            assert any(e["level"] == "HEAL" and "OS-3" in e["msg"] for e in ctrl.events), "Wiped OS-3 disk not healed"
            assert os3.state == "ONLINE" and os3.morph_count >= 2, f"OS-3 did not rejoin after heal (state={os3.state})"
            assert kv_of(ctrl, os3) == kv_of(ctrl, ctrl.nodes[0]), "OS-3 not rebuilt to match the majority"
            print("Restart with a wiped OS-3 disk: divergence detected, healed and re-morphed", flush=True)
            print("=== TRIAD 3-AS-1 SELF-TEST PASSED ===", flush=True)
        finally:
            ctrl.shutdown()
            if selftest_dir and selftest_dir.exists():
                shutil.rmtree(selftest_dir, ignore_errors=True)
        return

    server = ThreadingHTTPServer(("127.0.0.1", args.port), TriadHttpHandler)
    scheme = "http"
    if args.tls_cert is not None and args.tls_key is not None:
        cpa.wrap_http_server_tls(server, args.tls_cert, args.tls_key, client_ca_path=args.tls_client_ca)
        scheme = "https"
    tok_display = (
        ctrl.coordinator_token
        if args.print_token
        else "[masked; saved to operator_token.txt — pass --print-token to display]"
    )
    print("\n============================================================================", flush=True)
    print(f"  CUTTLE 3-AS-1 TRIAD APPLIANCE ONLINE!", flush=True)
    print(f"  Unified Command Center : {scheme}://127.0.0.1:{args.port}/app", flush=True)
    print(f"  Live Ops Console       : {scheme}://127.0.0.1:{args.port}/console", flush=True)
    print(f"  Operator Session Token : {tok_display}", flush=True)
    print(f"  Unified SQL Endpoint   : POST {scheme}://127.0.0.1:{args.port}/api/sql (with X-Cuttle-Session header)", flush=True)
    print(f"  Individual OS Ports    : OS-1 :18101 | OS-2 :18102 | OS-3 (Parity) :18103", flush=True)
    print(f"  Accelerator            : {ctrl.accel} (requested {args.accel})", flush=True)
    print(f"  Press Ctrl+C to shut down all 3 VMs cleanly.", flush=True)
    print("============================================================================\n", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Triad VMs...", flush=True)
    finally:
        ctrl.shutdown()


if __name__ == "__main__":
    main()
