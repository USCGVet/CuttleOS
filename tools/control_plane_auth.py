#!/usr/bin/env python3
"""
Cuttle Control-Plane Enterprise Identity, RBAC, Hash-Chained Audit & TLS Helpers
================================================================================

Python stdlib-only security module shared by `tools/triad_controller.py` and
`tools/cuttle_fleet.py`:

  * Multi-user RBAC (`admin`, `operator`, `auditor`, `readonly`) persisted in
    HMAC-SHA256-sealed `operators.json` (fail-closed on tamper/truncation).
  * Backward-compatible in-memory registration of legacy single-token bootstrap
    credentials (`operator_token.txt`, `provider_token.txt`, `client_token.txt`).
  * Salted PBKDF2-HMAC-SHA256 credential hashing (`hashlib.pbkdf2_hmac`),
    constant-time comparison (`hmac.compare_digest`), per-user lockout on
    repeated failures, token TTL, rotation, and immediate revocation.
  * Tamper-evident append-only SHA-256 hash-chained JSONL audit log
    (`audit_log.jsonl`) with `verify_audit_chain()`.
  * Optional TLS/HTTPS listener helper (`build_tls_context`,
    `wrap_http_server_tls`) enforcing TLS >= 1.2 (negotiates TLS 1.3) and
    optional mTLS client certificate verification.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import ssl
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

VALID_ROLES: tuple[str, ...] = ("admin", "operator", "auditor", "readonly")

# Role -> permitted control-plane actions.
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": frozenset(
        {
            "whoami",
            "auth.manage",
            "auth.rotate.self",
            "audit.read",
            "metrics.read",
            "triad.read",
            "triad.sql.read",
            "triad.sql.write",
            "triad.sh.read",
            "triad.app",
            "triad.morph",
            "triad.tamper",
            "triad.backup",
            "triad.failover",
            "triad.config",
            "fleet.read",
            "fleet.control",
        }
    ),
    "operator": frozenset(
        {
            "whoami",
            "auth.rotate.self",
            "metrics.read",
            "triad.read",
            "triad.sql.read",
            "triad.sql.write",
            "triad.sh.read",
            "triad.app",
            "triad.morph",
            "triad.tamper",
            "triad.backup",
            "triad.failover",
            "triad.config",
            "fleet.read",
            "fleet.control",
        }
    ),
    "auditor": frozenset(
        {
            "whoami",
            "auth.rotate.self",
            "audit.read",
            "metrics.read",
            "triad.read",
            "triad.sql.read",
            "triad.sh.read",
            "fleet.read",
        }
    ),
    "readonly": frozenset(
        {
            "whoami",
            "auth.rotate.self",
            "metrics.read",
            "triad.read",
            "triad.sql.read",
            "triad.sh.read",
            "fleet.read",
        }
    ),
}

USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$")
TOKEN_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$")
SCOPE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}$")

MAX_USERS = 128
MAX_TOKENS_PER_USER = 8
MAX_TOKEN_LEN = 256
MAX_PASSWORD_LEN = 256
MAX_OPERATORS_FILE_BYTES = 512 * 1024
MAX_JSON_BODY_BYTES = 16 * 1024
MAX_AUDIT_LIMIT = 500
MAX_TTL_SECONDS = 10 * 365 * 24 * 3600  # 10 years

PBKDF2_PASSWORD_ITERATIONS = 100_000
PBKDF2_TOKEN_ITERATIONS = 20_000
PBKDF2_MIN_ITERATIONS = 10_000

DEFAULT_MAX_FAILED_ATTEMPTS = 5
DEFAULT_LOCKOUT_SECONDS = 300.0
OPERATORS_SCHEMA_VERSION = 1
GENESIS_AUDIT_HASH = "0" * 64


class PayloadTooLargeError(ValueError):
    """Raised when a parsed request payload exceeds its hard upper bound."""


def safe_eq(a: str, b: str) -> bool:
    """Constant-time ASCII equality comparison that rejects non-ASCII cleanly."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    try:
        return hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))
    except UnicodeEncodeError:
        return False


def is_clean_ascii(text: str, *, max_len: int) -> bool:
    """True iff `text` is printable ASCII (0x20..0x7E) within `max_len`."""
    if not isinstance(text, str) or len(text) > max_len:
        return False
    return all(0x20 <= ord(ch) <= 0x7E for ch in text)


def has_control_chars(text: str) -> bool:
    """True if `text` contains any ASCII control character (< 0x20 or 0x7F)."""
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def validate_username(username: object) -> str:
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        raise ValueError(
            "invalid username: must be 1..32 ASCII chars matching [a-zA-Z0-9][a-zA-Z0-9._-]*"
        )
    return username


def validate_role(role: object) -> str:
    if not isinstance(role, str) or role not in VALID_ROLES:
        raise ValueError(f"invalid role {role!r}: must be one of {VALID_ROLES}")
    return role


def validate_token_id(token_id: object) -> str:
    if not isinstance(token_id, str) or not TOKEN_ID_RE.fullmatch(token_id):
        raise ValueError(
            "invalid token_id: must be 1..48 ASCII chars matching [a-zA-Z0-9][a-zA-Z0-9._-]*"
        )
    return token_id


def validate_scope(scope: object) -> str | None:
    if scope is None or scope == "":
        return None
    if not isinstance(scope, str) or not SCOPE_RE.fullmatch(scope):
        raise ValueError(f"invalid client scope {scope!r}: must match {SCOPE_RE.pattern}")
    return scope


def validate_ttl_seconds(ttl_s: object) -> float | None:
    if ttl_s is None:
        return None
    if isinstance(ttl_s, bool) or not isinstance(ttl_s, (int, float)):
        raise ValueError(f"invalid ttl_s {ttl_s!r}: must be a positive number")
    val = float(ttl_s)
    if not math.isfinite(val) or val <= 0 or val > MAX_TTL_SECONDS:
        raise ValueError(f"invalid ttl_s {ttl_s!r}: must be in (0, {MAX_TTL_SECONDS}]")
    return val


def validate_password(password: object) -> str:
    if not isinstance(password, str) or len(password) < 8 or len(password) > MAX_PASSWORD_LEN:
        raise ValueError(f"invalid password: length must be 8..{MAX_PASSWORD_LEN}")
    if has_control_chars(password):
        raise ValueError("invalid password: control characters are forbidden")
    return password


def pbkdf2_sha256_hex(secret: str, salt_hex: str, iterations: int) -> str:
    """Derive a 32-byte PBKDF2-HMAC-SHA256 hex digest using Python's OpenSSL-backed stdlib."""
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 1:
        raise ValueError("iterations must be a positive integer")
    salt = bytes.fromhex(salt_hex)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, iterations, dklen=32)
    return dk.hex()


def is_action_allowed(role: str | None, action: str) -> bool:
    """Check whether `role` is permitted to execute `action`."""
    if not role or role not in ROLE_PERMISSIONS:
        return False
    return action in ROLE_PERMISSIONS[role]


def parse_json_object_body(raw: bytes | str, *, max_bytes: int = MAX_JSON_BODY_BYTES) -> dict:
    """
    Strictly parse a JSON object body. Rejects oversized inputs with
    `PayloadTooLargeError` (never silently truncates) and rejects non-UTF-8,
    malformed JSON, non-object roots, and control characters inside string fields
    with `ValueError`.
    """
    if isinstance(raw, str):
        raw_bytes = raw.encode("utf-8")
    elif isinstance(raw, (bytes, bytearray)):
        raw_bytes = bytes(raw)
    else:
        raise ValueError("request body must be bytes or str")
    if len(raw_bytes) > max_bytes:
        raise PayloadTooLargeError(f"JSON payload exceeds {max_bytes} bytes")
    if not raw_bytes.strip():
        raise ValueError("empty JSON body")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError("request body is not valid UTF-8") from e
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"malformed JSON: {e.msg}") from e
    if not isinstance(obj, dict):
        raise ValueError("JSON root must be an object")

    def _check_val(v):
        if isinstance(v, str):
            if has_control_chars(v):
                raise ValueError("JSON string field contains forbidden control characters")
        elif isinstance(v, list):
            if len(v) > 64:
                raise ValueError("JSON array field exceeds 64 elements")
            for item in v:
                _check_val(item)
        elif isinstance(v, dict):
            if len(v) > 32:
                raise ValueError("JSON object exceeds 32 keys")
            for k, iv in v.items():
                if not isinstance(k, str) or has_control_chars(k) or len(k) > 64:
                    raise ValueError("invalid JSON object key")
                _check_val(iv)

    _check_val(obj)
    return obj


def parse_audit_limit(path_with_query: str, *, default: int = 100) -> int:
    """Parse `?limit=<int>` strictly in `1..=MAX_AUDIT_LIMIT` (never truncates/clamps silently)."""
    if "?" not in path_with_query:
        return default
    qs = path_with_query.split("?", 1)[1]
    if len(qs) > 256:
        raise ValueError("query string exceeds 256 bytes")
    params = urllib.parse.parse_qs(qs, keep_blank_values=True, strict_parsing=False)
    if "limit" not in params:
        return default
    vals = params["limit"]
    if len(vals) != 1 or not re.fullmatch(r"[0-9]{1,6}", vals[0]):
        raise ValueError(f"invalid limit parameter: must be an integer in 1..{MAX_AUDIT_LIMIT}")
    n = int(vals[0], 10)
    if not (1 <= n <= MAX_AUDIT_LIMIT):
        raise ValueError(f"limit {n} out of range 1..{MAX_AUDIT_LIMIT}")
    return n


def redact_audit_detail(text: str, *, max_len: int = 160) -> str:
    """Sanitize and redact sensitive material before recording in `audit_log.jsonl`."""
    if not text:
        return ""
    cleaned = "".join(ch if 0x20 <= ord(ch) <= 0x7E else " " for ch in str(text))
    cleaned = re.sub(r"cttl_[a-zA-Z0-9._-]+\.[0-9a-fA-F]+", "cttl_<REDACTED>", cleaned)
    cleaned = re.sub(
        r"(?i)\b(vault\s+put\s+\S+)\s+\S+",
        r"\1 [REDACTED]",
        cleaned,
    )
    cleaned = re.sub(
        r'(?i)("password"\s*:\s*)"[^"]*"',
        r'\1"[REDACTED]"',
        cleaned,
    )
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _default_restrict_perms(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _atomic_write_bytes(
    path: Path,
    data: bytes,
    restrict_fn: Callable[[Path], None] | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.close(fd)
        if restrict_fn is not None:
            restrict_fn(tmp_path)
        else:
            _default_restrict_perms(tmp_path)
        with open(tmp_path, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


@dataclass(frozen=True)
class AuthResult:
    """Result of authenticating a bearer/session token or operator password."""

    ok: bool
    principal: str | None = None
    role: str | None = None
    scope: str | None = None
    token_id: str | None = None
    is_bootstrap: bool = False
    reason: str = ""
    locked: bool = False
    retry_after: int = 0


class OperatorStore:
    """
    HMAC-SHA256-sealed multi-user RBAC & token lifecycle store (`operators.json`),
    backward-compatible with legacy single-token bootstrap credentials.
    """

    def __init__(
        self,
        store_path: Path,
        master_key: bytes,
        *,
        restrict_fn: Callable[[Path], None] | None = None,
        max_failed_attempts: int = DEFAULT_MAX_FAILED_ATTEMPTS,
        lockout_seconds: float = DEFAULT_LOCKOUT_SECONDS,
        token_iterations: int = PBKDF2_TOKEN_ITERATIONS,
        password_iterations: int = PBKDF2_PASSWORD_ITERATIONS,
    ):
        if not isinstance(master_key, (bytes, bytearray)) or len(master_key) < 16:
            raise ValueError("OperatorStore requires a >= 16-byte master_key")
        self.store_path = Path(store_path)
        self._hmac_key = hmac.new(
            bytes(master_key), b"cuttle-operators-store-v1", hashlib.sha256
        ).digest()
        self._restrict_fn = restrict_fn
        self.max_failed_attempts = max(1, int(max_failed_attempts))
        self.lockout_seconds = max(1.0, float(lockout_seconds))
        self.token_iterations = max(PBKDF2_MIN_ITERATIONS, int(token_iterations))
        self.password_iterations = max(PBKDF2_MIN_ITERATIONS, int(password_iterations))
        self._lock = threading.RLock()

        # Persisted state (`operators.json`).
        self._users: dict[str, dict] = {}
        self._tokens: dict[str, dict] = {}

        # In-memory legacy bootstrap tokens (`operator_token.txt` / `provider_token.txt` / `client_token.txt`).
        self._bootstrap: dict[str, dict] = {}

        # Observability counters (exported to Prometheus `/metrics`).
        self.auth_success_total: int = 0
        self.auth_failure_total: int = 0
        self.auth_lockout_total: int = 0
        self.rbac_denied_total: int = 0
        self.tokens_issued_total: int = 0
        self.tokens_rotated_total: int = 0
        self.tokens_revoked_total: int = 0

        if self.store_path.exists():
            self._load_sealed()

    def _compute_store_hmac(self, payload: dict) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()

    def _save_sealed(self) -> None:
        payload = {
            "schema": OPERATORS_SCHEMA_VERSION,
            "users": self._users,
            "tokens": self._tokens,
        }
        envelope = {
            "schema": OPERATORS_SCHEMA_VERSION,
            "users": self._users,
            "tokens": self._tokens,
            "hmac": self._compute_store_hmac(payload),
        }
        raw = (json.dumps(envelope, indent=2, sort_keys=True) + "\n").encode("utf-8")
        if len(raw) > MAX_OPERATORS_FILE_BYTES:
            raise ValueError(f"operators store exceeds {MAX_OPERATORS_FILE_BYTES} bytes")
        _atomic_write_bytes(self.store_path, raw, restrict_fn=self._restrict_fn)

    def _load_sealed(self) -> None:
        raw = self.store_path.read_bytes()
        if len(raw) == 0 or len(raw) > MAX_OPERATORS_FILE_BYTES:
            raise ValueError(
                f"OPERATORS_TAMPERED: {self.store_path} size {len(raw)} out of bounds (1..{MAX_OPERATORS_FILE_BYTES})"
            )
        try:
            env = json.loads(raw.decode("utf-8"))
        except Exception as e:
            raise ValueError(f"OPERATORS_TAMPERED: invalid JSON in {self.store_path}: {e}") from e
        if not isinstance(env, dict):
            raise ValueError(f"OPERATORS_TAMPERED: {self.store_path} root must be a JSON object")
        if env.get("schema") != OPERATORS_SCHEMA_VERSION:
            raise ValueError(f"OPERATORS_TAMPERED: unsupported schema {env.get('schema')!r}")
        tag = env.get("hmac")
        if not isinstance(tag, str) or len(tag) != 64:
            raise ValueError("OPERATORS_TAMPERED: missing or malformed HMAC tag")
        users = env.get("users")
        tokens = env.get("tokens")
        if not isinstance(users, dict) or not isinstance(tokens, dict):
            raise ValueError("OPERATORS_TAMPERED: users and tokens must be JSON objects")
        payload = {"schema": OPERATORS_SCHEMA_VERSION, "users": users, "tokens": tokens}
        expected = self._compute_store_hmac(payload)
        if not safe_eq(tag, expected):
            raise ValueError(
                f"OPERATORS_TAMPERED: HMAC-SHA256 verification failed for {self.store_path}"
            )
        # Validate loaded user and token records strictly.
        for uname, urec in users.items():
            validate_username(uname)
            if not isinstance(urec, dict):
                raise ValueError(f"OPERATORS_TAMPERED: invalid user record for {uname!r}")
            validate_role(urec.get("role"))
            validate_scope(urec.get("scope"))
        for tid, trec in tokens.items():
            validate_token_id(tid)
            if not isinstance(trec, dict):
                raise ValueError(f"OPERATORS_TAMPERED: invalid token record for {tid!r}")
            validate_username(trec.get("username"))
            validate_role(trec.get("role"))
            validate_scope(trec.get("scope"))
            iters = trec.get("iterations")
            if not isinstance(iters, int) or isinstance(iters, bool) or iters < PBKDF2_MIN_ITERATIONS:
                raise ValueError(f"OPERATORS_TAMPERED: invalid PBKDF2 iteration count on {tid!r}")
        self._users = users
        self._tokens = tokens

    # ---- Legacy bootstrap tokens (backward compatibility) ----

    def set_bootstrap_token(
        self,
        principal: str,
        token: str,
        *,
        role: str = "admin",
        scope: str | None = None,
    ) -> None:
        validate_role(role)
        validate_scope(scope)
        if not token or not is_clean_ascii(token, max_len=MAX_TOKEN_LEN):
            raise ValueError("bootstrap token must be non-empty printable ASCII")
        with self._lock:
            self._bootstrap[principal] = {
                "principal": principal,
                "token": token,
                "role": role,
                "scope": scope,
            }

    def remove_bootstrap_token(self, principal: str) -> None:
        with self._lock:
            self._bootstrap.pop(principal, None)

    # ---- Managed user & token lifecycle ----

    def _new_token_record(
        self,
        username: str,
        role: str,
        *,
        scope: str | None,
        ttl_s: float | None,
        rotated_from: str | None,
        now: float,
    ) -> tuple[dict, str]:
        tid = "tok_" + secrets.token_hex(8)
        secret_hex = secrets.token_hex(24)  # 192 bits of entropy
        salt_hex = secrets.token_hex(16)
        secret_hash = pbkdf2_sha256_hex(secret_hex, salt_hex, self.token_iterations)
        rec = {
            "token_id": tid,
            "username": username,
            "role": role,
            "scope": scope,
            "salt_hex": salt_hex,
            "secret_hash_hex": secret_hash,
            "iterations": self.token_iterations,
            "created_at": now,
            "expires_at": (now + ttl_s) if ttl_s is not None else None,
            "revoked": False,
            "revoked_at": None,
            "rotated_from": rotated_from,
            "last_used_at": None,
        }
        plaintext = f"cttl_{tid}.{secret_hex}"
        return rec, plaintext

    @staticmethod
    def _public_token_meta(rec: dict) -> dict:
        return {
            "token_id": rec["token_id"],
            "username": rec["username"],
            "role": rec["role"],
            "scope": rec.get("scope"),
            "created_at": rec["created_at"],
            "expires_at": rec.get("expires_at"),
            "revoked": bool(rec.get("revoked", False)),
            "revoked_at": rec.get("revoked_at"),
            "rotated_from": rec.get("rotated_from"),
            "last_used_at": rec.get("last_used_at"),
        }

    @staticmethod
    def _public_user_meta(urec: dict) -> dict:
        return {
            "username": urec["username"],
            "role": urec["role"],
            "scope": urec.get("scope"),
            "enabled": bool(urec.get("enabled", True)),
            "failed_attempts": int(urec.get("failed_attempts", 0)),
            "locked_until": float(urec.get("locked_until", 0.0)),
            "has_password": bool(urec.get("password_hash_hex")),
            "created_at": urec["created_at"],
        }

    def create_user(
        self,
        username: str,
        role: str,
        *,
        password: str | None = None,
        scope: str | None = None,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> tuple[dict, dict, str]:
        """Create a new RBAC user and issue their initial bearer token."""
        uname = validate_username(username)
        r = validate_role(role)
        sc = validate_scope(scope)
        ttl = validate_ttl_seconds(ttl_s)
        ts = time.time() if now is None else float(now)

        pw_salt = None
        pw_hash = None
        pw_iters = None
        if password is not None:
            pw = validate_password(password)
            pw_salt = secrets.token_hex(16)
            pw_iters = self.password_iterations
            pw_hash = pbkdf2_sha256_hex(pw, pw_salt, pw_iters)

        with self._lock:
            if uname in self._users:
                raise ValueError(f"user {uname!r} already exists")
            if len(self._users) >= MAX_USERS:
                raise ValueError(f"maximum user limit ({MAX_USERS}) reached")
            urec = {
                "username": uname,
                "role": r,
                "scope": sc,
                "enabled": True,
                "failed_attempts": 0,
                "locked_until": 0.0,
                "password_salt_hex": pw_salt,
                "password_hash_hex": pw_hash,
                "password_iterations": pw_iters,
                "created_at": ts,
            }
            trec, plaintext = self._new_token_record(
                uname, r, scope=sc, ttl_s=ttl, rotated_from=None, now=ts
            )
            self._users[uname] = urec
            self._tokens[trec["token_id"]] = trec
            self.tokens_issued_total += 1
            self._save_sealed()
            return self._public_user_meta(urec), self._public_token_meta(trec), plaintext

    def issue_token(
        self,
        username: str,
        *,
        ttl_s: float | None = None,
        scope: str | None = None,
        role: str | None = None,
        now: float | None = None,
    ) -> tuple[dict, str]:
        """Issue an additional bearer token for an existing user."""
        uname = validate_username(username)
        ttl = validate_ttl_seconds(ttl_s)
        ts = time.time() if now is None else float(now)
        with self._lock:
            urec = self._users.get(uname)
            if urec is None:
                raise KeyError(f"unknown user {uname!r}")
            if not urec.get("enabled", True):
                raise ValueError(f"user {uname!r} is disabled")
            active_for_user = [
                t
                for t in self._tokens.values()
                if t["username"] == uname and not t.get("revoked", False)
            ]
            if len(active_for_user) >= MAX_TOKENS_PER_USER:
                raise ValueError(
                    f"user {uname!r} already has {MAX_TOKENS_PER_USER} active tokens"
                )
            eff_role = validate_role(role) if role is not None else urec["role"]
            eff_scope = validate_scope(scope) if scope is not None else urec.get("scope")
            trec, plaintext = self._new_token_record(
                uname, eff_role, scope=eff_scope, ttl_s=ttl, rotated_from=None, now=ts
            )
            self._tokens[trec["token_id"]] = trec
            self.tokens_issued_total += 1
            self._save_sealed()
            return self._public_token_meta(trec), plaintext

    def rotate_token(
        self,
        token_id: str,
        *,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> tuple[dict, str]:
        """Atomically revoke `token_id` and issue a replacement token for the same user/role/scope."""
        tid = validate_token_id(token_id)
        ttl = validate_ttl_seconds(ttl_s)
        ts = time.time() if now is None else float(now)
        with self._lock:
            old = self._tokens.get(tid)
            if old is None:
                raise KeyError(f"unknown token_id {tid!r}")
            if old.get("revoked", False):
                raise ValueError(f"token_id {tid!r} is already revoked")
            urec = self._users.get(old["username"])
            if urec is None or not urec.get("enabled", True):
                raise ValueError(f"user {old['username']!r} is disabled")
            # Preserve existing TTL duration if ttl_s was omitted and old token had a TTL.
            if ttl is None and old.get("expires_at") is not None:
                orig_ttl = max(1.0, float(old["expires_at"]) - float(old["created_at"]))
                ttl = min(orig_ttl, float(MAX_TTL_SECONDS))
            old["revoked"] = True
            old["revoked_at"] = ts
            new_rec, plaintext = self._new_token_record(
                old["username"],
                old["role"],
                scope=old.get("scope"),
                ttl_s=ttl,
                rotated_from=tid,
                now=ts,
            )
            self._tokens[new_rec["token_id"]] = new_rec
            self.tokens_rotated_total += 1
            self._save_sealed()
            return self._public_token_meta(new_rec), plaintext

    def revoke_token(self, token_id: str, *, now: float | None = None) -> bool:
        """Immediately revoke `token_id`. Returns False if unknown."""
        tid = validate_token_id(token_id)
        ts = time.time() if now is None else float(now)
        with self._lock:
            rec = self._tokens.get(tid)
            if rec is None:
                return False
            if not rec.get("revoked", False):
                rec["revoked"] = True
                rec["revoked_at"] = ts
                self.tokens_revoked_total += 1
                self._save_sealed()
            return True

    def set_user_enabled(self, username: str, enabled: bool) -> dict:
        uname = validate_username(username)
        with self._lock:
            urec = self._users.get(uname)
            if urec is None:
                raise KeyError(f"unknown user {uname!r}")
            urec["enabled"] = bool(enabled)
            self._save_sealed()
            return self._public_user_meta(urec)

    def unlock_user(self, username: str) -> dict:
        uname = validate_username(username)
        with self._lock:
            urec = self._users.get(uname)
            if urec is None:
                raise KeyError(f"unknown user {uname!r}")
            urec["failed_attempts"] = 0
            urec["locked_until"] = 0.0
            self._save_sealed()
            return self._public_user_meta(urec)

    def list_tokens(self, *, include_revoked: bool = True) -> dict:
        with self._lock:
            users = [self._public_user_meta(u) for _, u in sorted(self._users.items())]
            tokens = [
                self._public_token_meta(t)
                for _, t in sorted(self._tokens.items())
                if include_revoked or not t.get("revoked", False)
            ]
            bootstrap = [
                {
                    "principal": b["principal"],
                    "role": b["role"],
                    "scope": b.get("scope"),
                }
                for _, b in sorted(self._bootstrap.items())
            ]
            return {"users": users, "tokens": tokens, "bootstrap": bootstrap}

    # ---- Authentication (token & password) ----

    def _record_user_failure_locked(self, urec: dict, now: float) -> tuple[bool, int]:
        fails = int(urec.get("failed_attempts", 0)) + 1
        urec["failed_attempts"] = fails
        locked = False
        retry_after = 0
        if fails >= self.max_failed_attempts:
            urec["locked_until"] = now + self.lockout_seconds
            locked = True
            retry_after = max(1, int(math.ceil(self.lockout_seconds)))
            self.auth_lockout_total += 1
        self._save_sealed()
        return locked, retry_after

    def verify_password(
        self, username: str, password: str, *, now: float | None = None
    ) -> AuthResult:
        """Verify salted PBKDF2-HMAC-SHA256 password for `username` with lockout enforcement."""
        ts = time.time() if now is None else float(now)
        if (
            not isinstance(username, str)
            or not USERNAME_RE.fullmatch(username)
            or not isinstance(password, str)
            or not password
            or len(password) > MAX_PASSWORD_LEN
            or has_control_chars(password)
        ):
            with self._lock:
                self.auth_failure_total += 1
            return AuthResult(ok=False, reason="invalid credentials")

        with self._lock:
            urec = self._users.get(username)
            if urec is None or not urec.get("password_hash_hex"):
                self.auth_failure_total += 1
                return AuthResult(ok=False, reason="invalid credentials")
            if not urec.get("enabled", True):
                self.auth_failure_total += 1
                return AuthResult(ok=False, principal=username, reason="account disabled")
            locked_until = float(urec.get("locked_until", 0.0))
            if locked_until > ts:
                self.auth_lockout_total += 1
                return AuthResult(
                    ok=False,
                    principal=username,
                    reason="account locked due to repeated failed attempts",
                    locked=True,
                    retry_after=max(1, int(math.ceil(locked_until - ts))),
                )
            computed = pbkdf2_sha256_hex(
                password,
                str(urec["password_salt_hex"]),
                int(urec["password_iterations"]),
            )
            if not safe_eq(computed, str(urec["password_hash_hex"])):
                self.auth_failure_total += 1
                locked, retry_after = self._record_user_failure_locked(urec, ts)
                return AuthResult(
                    ok=False,
                    principal=username,
                    reason="account locked due to repeated failed attempts"
                    if locked
                    else "invalid credentials",
                    locked=locked,
                    retry_after=retry_after,
                )
            if urec.get("failed_attempts", 0) or urec.get("locked_until", 0.0):
                urec["failed_attempts"] = 0
                urec["locked_until"] = 0.0
                self._save_sealed()
            self.auth_success_total += 1
            return AuthResult(
                ok=True,
                principal=username,
                role=urec["role"],
                scope=urec.get("scope"),
                reason="ok",
            )

    def authenticate_token(
        self, raw_token: str, *, now: float | None = None
    ) -> AuthResult:
        """Authenticate a managed `cttl_<id>.<secret>` token or a legacy bootstrap token."""
        ts = time.time() if now is None else float(now)
        if not raw_token or not is_clean_ascii(raw_token, max_len=MAX_TOKEN_LEN):
            with self._lock:
                self.auth_failure_total += 1
            return AuthResult(ok=False, reason="invalid token format")

        with self._lock:
            # 1. Structured managed token (`cttl_<token_id>.<secret_hex>`)
            if raw_token.startswith("cttl_") and "." in raw_token:
                body = raw_token[5:]
                tid, secret_part = body.split(".", 1)
                if TOKEN_ID_RE.fullmatch(tid) and secret_part:
                    trec = self._tokens.get(tid)
                    if trec is not None:
                        uname = trec["username"]
                        urec = self._users.get(uname)
                        if urec is None or not urec.get("enabled", True):
                            self.auth_failure_total += 1
                            return AuthResult(
                                ok=False, principal=uname, token_id=tid, reason="account disabled"
                            )
                        locked_until = float(urec.get("locked_until", 0.0))
                        if locked_until > ts:
                            self.auth_lockout_total += 1
                            return AuthResult(
                                ok=False,
                                principal=uname,
                                token_id=tid,
                                reason="account locked due to repeated failed attempts",
                                locked=True,
                                retry_after=max(1, int(math.ceil(locked_until - ts))),
                            )
                        if trec.get("revoked", False):
                            self.auth_failure_total += 1
                            return AuthResult(
                                ok=False, principal=uname, token_id=tid, reason="token revoked"
                            )
                        expires_at = trec.get("expires_at")
                        if expires_at is not None and ts >= float(expires_at):
                            self.auth_failure_total += 1
                            return AuthResult(
                                ok=False, principal=uname, token_id=tid, reason="token expired"
                            )
                        computed = pbkdf2_sha256_hex(
                            secret_part, str(trec["salt_hex"]), int(trec["iterations"])
                        )
                        if safe_eq(computed, str(trec["secret_hash_hex"])):
                            trec["last_used_at"] = ts
                            if urec.get("failed_attempts", 0) or urec.get("locked_until", 0.0):
                                urec["failed_attempts"] = 0
                                urec["locked_until"] = 0.0
                                self._save_sealed()
                            self.auth_success_total += 1
                            return AuthResult(
                                ok=True,
                                principal=uname,
                                role=trec["role"],
                                scope=trec.get("scope"),
                                token_id=tid,
                                is_bootstrap=False,
                                reason="ok",
                            )
                        # Secret mismatch on a known active token_id counts toward per-user lockout.
                        self.auth_failure_total += 1
                        locked, retry_after = self._record_user_failure_locked(urec, ts)
                        return AuthResult(
                            ok=False,
                            principal=uname,
                            token_id=tid,
                            reason="account locked due to repeated failed attempts"
                            if locked
                            else "invalid token secret",
                            locked=locked,
                            retry_after=retry_after,
                        )

            # 2. Legacy single-token bootstrap credentials (constant-time scan over all entries)
            matched_boot = None
            for b in self._bootstrap.values():
                if safe_eq(raw_token, b["token"]):
                    matched_boot = b
            if matched_boot is not None:
                self.auth_success_total += 1
                return AuthResult(
                    ok=True,
                    principal=matched_boot["principal"],
                    role=matched_boot["role"],
                    scope=matched_boot.get("scope"),
                    token_id="bootstrap",
                    is_bootstrap=True,
                    reason="ok",
                )

            self.auth_failure_total += 1
            return AuthResult(ok=False, reason="invalid token")

    def record_rbac_denial(self) -> None:
        with self._lock:
            self.rbac_denied_total += 1

    def metrics_snapshot(self) -> dict[str, int]:
        with self._lock:
            now = time.time()
            active_tokens = sum(
                1
                for t in self._tokens.values()
                if not t.get("revoked", False)
                and (t.get("expires_at") is None or float(t["expires_at"]) > now)
            )
            return {
                "auth_success_total": self.auth_success_total,
                "auth_failure_total": self.auth_failure_total,
                "auth_lockout_total": self.auth_lockout_total,
                "rbac_denied_total": self.rbac_denied_total,
                "tokens_issued_total": self.tokens_issued_total,
                "tokens_rotated_total": self.tokens_rotated_total,
                "tokens_revoked_total": self.tokens_revoked_total,
                "managed_users": len(self._users),
                "active_tokens": active_tokens,
            }


def _compute_audit_entry_hash(entry_without_hash: dict) -> str:
    canonical = json.dumps(
        entry_without_hash, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_audit_chain(path: Path) -> tuple[bool, int, str]:
    """
    Verify the tamper-evident SHA-256 hash chain of `audit_log.jsonl`.

    Returns `(valid, verified_count_or_bad_seq, detail_or_head_sha256)`.
    An empty or non-existent log verifies as `(True, 0, GENESIS_AUDIT_HASH)`.
    """
    p = Path(path)
    if not p.exists():
        return True, 0, GENESIS_AUDIT_HASH
    try:
        raw = p.read_bytes()
    except OSError as e:
        return False, 0, f"read error: {e}"
    if not raw:
        return True, 0, GENESIS_AUDIT_HASH
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as e:
        return False, 0, f"invalid UTF-8: {e}"

    expected_seq = 1
    expected_prev = GENESIS_AUDIT_HASH
    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            return False, idx, f"blank line at line {idx}"
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as e:
            return False, idx, f"malformed JSON at line {idx}: {e.msg}"
        if not isinstance(entry, dict):
            return False, idx, f"non-object entry at line {idx}"
        seq = entry.get("seq")
        if seq != expected_seq:
            return False, idx, f"sequence discontinuity at line {idx}: expected {expected_seq}, got {seq!r}"
        prev_hash = entry.get("prev_sha256")
        if not isinstance(prev_hash, str) or not safe_eq(prev_hash, expected_prev):
            return False, idx, f"prev_sha256 mismatch at seq {expected_seq}"
        recorded_hash = entry.get("entry_sha256")
        if not isinstance(recorded_hash, str) or len(recorded_hash) != 64:
            return False, idx, f"missing/malformed entry_sha256 at seq {expected_seq}"
        body = {k: v for k, v in entry.items() if k != "entry_sha256"}
        recomputed = _compute_audit_entry_hash(body)
        if not safe_eq(recorded_hash, recomputed):
            return False, idx, f"entry_sha256 tamper detected at seq {expected_seq}"
        expected_prev = recorded_hash
        expected_seq += 1
    return True, expected_seq - 1, expected_prev


class HashChainedAuditLog:
    """Append-only SHA-256 hash-chained structured JSONL audit log."""

    def __init__(
        self,
        log_path: Path,
        *,
        restrict_fn: Callable[[Path], None] | None = None,
    ):
        self.log_path = Path(log_path)
        self._restrict_fn = restrict_fn
        self._lock = threading.Lock()
        self.seq: int = 0
        self.head_sha256: str = GENESIS_AUDIT_HASH
        self.chain_valid: bool = True
        self.chain_error: str = ""
        self._init_from_disk()

    def _init_from_disk(self) -> None:
        if not self.log_path.exists():
            return
        ok, count, info = verify_audit_chain(self.log_path)
        if ok:
            self.seq = count
            self.head_sha256 = info
            self.chain_valid = True
            self.chain_error = ""
        else:
            self.chain_valid = False
            self.chain_error = info
            # Still recover tail sequence best-effort so new entries don't reuse seq=1,
            # while `verify_chain()` continues reporting tampered history.
            try:
                lines = [ln for ln in self.log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.seq = len(lines)
                if lines:
                    last = json.loads(lines[-1])
                    if isinstance(last, dict) and isinstance(last.get("entry_sha256"), str):
                        self.head_sha256 = last["entry_sha256"]
            except Exception:
                pass

    def record(
        self,
        *,
        actor: str | None,
        role: str | None,
        remote_ip: str,
        method: str,
        path: str,
        status: int,
        outcome: str,
        detail: str = "",
        ts: str | None = None,
    ) -> dict:
        stamp = (
            ts
            if ts is not None
            else datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        safe_path = redact_audit_detail(path, max_len=160)
        safe_detail = redact_audit_detail(detail, max_len=160)
        with self._lock:
            next_seq = self.seq + 1
            body = {
                "ts": stamp,
                "seq": next_seq,
                "actor": actor or "anonymous",
                "role": role or "none",
                "remote_ip": str(remote_ip or "127.0.0.1"),
                "method": str(method).upper()[:16],
                "path": safe_path,
                "status": int(status),
                "outcome": str(outcome)[:32],
                "detail": safe_detail,
                "prev_sha256": self.head_sha256,
            }
            entry_hash = _compute_audit_entry_hash(body)
            entry = dict(body)
            entry["entry_sha256"] = entry_hash
            line = json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n"
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            is_new = not self.log_path.exists()
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            if is_new:
                if self._restrict_fn is not None:
                    self._restrict_fn(self.log_path)
                else:
                    _default_restrict_perms(self.log_path)
            self.seq = next_seq
            self.head_sha256 = entry_hash
            return entry

    def verify_chain(self) -> tuple[bool, int, str]:
        with self._lock:
            ok, count, info = verify_audit_chain(self.log_path)
            self.chain_valid = ok
            self.chain_error = "" if ok else info
            return ok, count, info

    def tail(self, limit: int = 100) -> list[dict]:
        lim = max(1, min(int(limit), MAX_AUDIT_LIMIT))
        with self._lock:
            if not self.log_path.exists():
                return []
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
            out: list[dict] = []
            for ln in lines[-lim:]:
                if not ln.strip():
                    continue
                try:
                    obj = json.loads(ln)
                    if isinstance(obj, dict):
                        out.append(obj)
                except json.JSONDecodeError:
                    out.append({"corrupt_line": ln[:120]})
            return out

    def status_snapshot(self) -> dict:
        ok, count, info = self.verify_chain()
        return {
            "chain_valid": ok,
            "total_entries": count if ok else self.seq,
            "head_sha256": info if ok else self.head_sha256,
            "error": None if ok else info,
        }


# ---------------------------------------------------------------------------
# Optional TLS / HTTPS Listener Helpers (stdlib `ssl`)
# ---------------------------------------------------------------------------


def build_tls_context(
    cert_path: Path,
    key_path: Path,
    client_ca_path: Path | None = None,
) -> ssl.SSLContext:
    """
    Build a hardened server `ssl.SSLContext` enforcing TLS >= 1.2 (negotiates
    TLS 1.3 when supported by client) with optional mTLS (`client_ca_path`).
    """
    cert_p = Path(cert_path)
    key_p = Path(key_path)
    if not cert_p.is_file():
        raise FileNotFoundError(f"TLS certificate file not found: {cert_p}")
    if not key_p.is_file():
        raise FileNotFoundError(f"TLS private key file not found: {key_p}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if hasattr(ssl, "OP_NO_COMPRESSION"):
        ctx.options |= ssl.OP_NO_COMPRESSION
    if hasattr(ssl, "OP_SINGLE_DH_USE"):
        ctx.options |= ssl.OP_SINGLE_DH_USE
    if hasattr(ssl, "OP_SINGLE_ECDH_USE"):
        ctx.options |= ssl.OP_SINGLE_ECDH_USE
    try:
        ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!MD5:!RC4")
    except ssl.SSLError:
        pass
    ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
    if client_ca_path is not None:
        ca_p = Path(client_ca_path)
        if not ca_p.is_file():
            raise FileNotFoundError(f"TLS client CA file not found: {ca_p}")
        ctx.load_verify_locations(cafile=str(ca_p))
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def wrap_http_server_tls(
    server,
    cert_path: Path,
    key_path: Path,
    client_ca_path: Path | None = None,
) -> ssl.SSLContext:
    """Wrap an `HTTPServer`/`ThreadingHTTPServer` listening socket with TLS."""
    ctx = build_tls_context(cert_path, key_path, client_ca_path=client_ca_path)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return ctx


# ---------------------------------------------------------------------------
# Pure-Python Ephemeral Self-Signed ECDSA P-256 X.509v3 Cert Generator
# (Used exclusively by `--unit-test` so localhost HTTPS/mTLS tests run on
# Windows and Linux with zero external `openssl` binary dependency.)
# ---------------------------------------------------------------------------

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _p256_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + _P256_A) * pow(2 * y1, _P256_P - 2, _P256_P)) % _P256_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _P256_P - 2, _P256_P)) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    y3 = (lam * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def _p256_mul(k: int, pt=_P256_G):
    res = None
    addend = pt
    while k > 0:
        if k & 1:
            res = _p256_add(res, addend)
        addend = _p256_add(addend, addend)
        k >>= 1
    return res


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _der_int(n: int) -> bytes:
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _der_tlv(0x02, b)


def _der_seq(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_set(*items: bytes) -> bytes:
    return _der_tlv(0x31, b"".join(items))


def _der_oid(oid: tuple[int, ...]) -> bytes:
    out = bytearray([40 * oid[0] + oid[1]])
    for comp in oid[2:]:
        if comp == 0:
            out.append(0)
            continue
        chunks = []
        v = comp
        while v:
            chunks.append(v & 0x7F)
            v >>= 7
        for i in range(len(chunks) - 1, -1, -1):
            out.append(chunks[i] | (0x80 if i > 0 else 0))
    return _der_tlv(0x06, bytes(out))


def _der_bitstr(b: bytes) -> bytes:
    return _der_tlv(0x03, b"\x00" + b)


def _der_octstr(b: bytes) -> bytes:
    return _der_tlv(0x04, b)


def _to_pem(label: str, der: bytes) -> str:
    b64 = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN {label}-----\n{b64}-----END {label}-----\n"


def generate_ephemeral_test_cert_and_key(
    cert_path: Path,
    key_path: Path,
    *,
    common_name: str = "localhost",
) -> None:
    """
    Generate an ephemeral self-signed ECDSA P-256 X.509v3 certificate & PKCS#8
    private key PEM pair for localhost unit tests (pure Python stdlib).
    """
    d = 1 + secrets.randbelow(_P256_N - 2)
    qx, qy = _p256_mul(d)
    pub_uncompressed = b"\x04" + qx.to_bytes(32, "big") + qy.to_bytes(32, "big")

    oid_ec_pubkey = _der_oid((1, 2, 840, 10045, 2, 1))
    oid_prime256v1 = _der_oid((1, 2, 840, 10045, 3, 1, 7))
    oid_ecdsa_sha256 = _der_oid((1, 2, 840, 10045, 4, 3, 2))
    oid_cn = _der_oid((2, 5, 4, 3))
    oid_basic_constraints = _der_oid((2, 5, 29, 19))
    oid_key_usage = _der_oid((2, 5, 29, 15))
    oid_san = _der_oid((2, 5, 29, 17))

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    not_before = (now_utc - datetime.timedelta(minutes=5)).strftime("%y%m%d%H%M%SZ").encode("ascii")
    not_after = (now_utc + datetime.timedelta(days=7)).strftime("%y%m%d%H%M%SZ").encode("ascii")

    name = _der_seq(_der_set(_der_seq(oid_cn, _der_tlv(0x0C, common_name.encode("utf-8")))))
    validity = _der_seq(_der_tlv(0x17, not_before), _der_tlv(0x17, not_after))
    spki = _der_seq(_der_seq(oid_ec_pubkey, oid_prime256v1), _der_bitstr(pub_uncompressed))

    # Extensions: BasicConstraints(CA:TRUE), KeyUsage(digitalSignature|keyCertSign), SAN(localhost, 127.0.0.1)
    ext_bc = _der_seq(
        oid_basic_constraints,
        _der_tlv(0x01, b"\xff"),  # critical
        _der_octstr(_der_seq(_der_tlv(0x01, b"\xff"))),
    )
    ext_ku = _der_seq(
        oid_key_usage,
        _der_tlv(0x01, b"\xff"),  # critical
        _der_octstr(_der_tlv(0x03, b"\x02\x84")),  # bits 0 (digitalSignature) + 5 (keyCertSign)
    )
    ext_san = _der_seq(
        oid_san,
        _der_octstr(
            _der_seq(
                _der_tlv(0x82, common_name.encode("ascii")),
                _der_tlv(0x87, bytes([127, 0, 0, 1])),
            )
        ),
    )
    extensions = _der_tlv(0xA3, _der_seq(ext_bc, ext_ku, ext_san))

    serial = int.from_bytes(secrets.token_bytes(15), "big") | 1
    sig_alg = _der_seq(oid_ecdsa_sha256)
    tbs = _der_seq(
        _der_tlv(0xA0, _der_int(2)),  # v3
        _der_int(serial),
        sig_alg,
        name,
        validity,
        name,
        spki,
        extensions,
    )

    z = int.from_bytes(hashlib.sha256(tbs).digest(), "big")
    while True:
        k = 1 + secrets.randbelow(_P256_N - 2)
        rx, _ = _p256_mul(k)
        r = rx % _P256_N
        if r == 0:
            continue
        s = (pow(k, _P256_N - 2, _P256_N) * (z + r * d)) % _P256_N
        if s != 0:
            break
    sig_der = _der_seq(_der_int(r), _der_int(s))
    cert_der = _der_seq(tbs, sig_alg, _der_bitstr(sig_der))

    # PKCS#8 PrivateKeyInfo wrapping RFC 5915 ECPrivateKey
    ec_priv = _der_seq(
        _der_int(1),
        _der_octstr(d.to_bytes(32, "big")),
        _der_tlv(0xA1, _der_bitstr(pub_uncompressed)),
    )
    pkcs8_der = _der_seq(
        _der_int(0),
        _der_seq(oid_ec_pubkey, oid_prime256v1),
        _der_octstr(ec_priv),
    )

    _atomic_write_bytes(Path(cert_path), _to_pem("CERTIFICATE", cert_der).encode("ascii"))
    _atomic_write_bytes(Path(key_path), _to_pem("PRIVATE KEY", pkcs8_der).encode("ascii"))
