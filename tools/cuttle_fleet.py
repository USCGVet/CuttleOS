#!/usr/bin/env python3
"""
Cuttle Fleet: one provider managing isolated client farms of Triads
====================================================================

    provider ── client farm (own OS process, master key, client token, state dir, port block)
                 └─ Triads by job: web (wfe) · sql · index · cron  (kernel role profiles)
                      └─ 3 VMs each (2-of-3 vote, WAL, rolling MTD morphs)

Usage:
    python tools/cuttle_fleet.py                 # provider: launch every farm, serve /fleet
    python tools/cuttle_fleet.py farm --client X # one client farm (launched by the provider)
    python tools/cuttle_fleet.py --self-test     # isolation + auth self-test on a 2-client fleet

Plans, jobs and clients come from tools/fleet.toml. State lives under
target/cuttle_images/fleet/<client>/ (gitignored).

Trust boundaries:
  * The provider token sees and manages every client. A client token sees only that client.
  * Farms bind 127.0.0.1 and accept only the per-run secret the provider passes them in the
    environment; browsers never talk to a farm directly.
  * Fleet VMs run with host loopback port forwarding disabled (`forward_node_ports=False`), so
    one client process on the host cannot connect directly to another client's VM `:80`/`:443`.
  * Each client farm derives its node device keys from its own random master key, so no key
    material is shared between clients.
"""

import argparse
import concurrent.futures
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import control_plane_auth as cpa  # noqa: E402
import triad_controller as tc  # noqa: E402

FLEET_CONFIG = tc.ROOT / "tools" / "fleet.toml"
FLEET_DIR = tc.IMAGES_DIR / "fleet"
FARM_SECRET_ENV = "CUTTLE_FARM_SECRET"
FLEET_DIR_ENV = "CUTTLE_FLEET_DIR"
CLIENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}$")
JOB_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
VALID_ROLES = ("wfe", "sql", "shell", "full")
# Service whose request counter is a job's headline KPI.
PRIMARY_SERVICE = {"wfe": "svc-http", "sql": "svc-sql", "shell": "svc-sh", "full": "svc-sh"}
HISTORY_LEN = 60


# --------------------------------------------------------------------------------------------
# config
# --------------------------------------------------------------------------------------------

MEMORY_SPEC_RE = re.compile(r"^(\d+)([MmGg])$")
_FARM_SHUTDOWN_LOCK = threading.Lock()


def _parse_memory_mb(raw_mem: str, where: str = "plan") -> int:
    if not isinstance(raw_mem, str):
        raise ValueError(f"{where}: memory {raw_mem!r} must be a string like '128M' or '1G'")
    m = MEMORY_SPEC_RE.match(raw_mem.strip())
    if not m:
        raise ValueError(f"{where}: memory {raw_mem!r} must match '<int><M|G>' (e.g. '128M')")
    val = int(m.group(1))
    mem_mb = val * 1024 if m.group(2).upper() == "G" else val
    if not (64 <= mem_mb <= 2048):
        raise ValueError(f"{where}: memory {raw_mem!r} ({mem_mb} MiB) must be between 64M and 2048M")
    return mem_mb


def load_fleet_config(path: Path = FLEET_CONFIG) -> dict:
    cfg = tomllib.loads(path.read_text(encoding="utf-8"))
    jobs, plans, clients = cfg.get("jobs", {}), cfg.get("plans", {}), cfg.get("clients", [])
    if not clients:
        raise ValueError("fleet config must declare at least 1 client")
    for job_id, job in jobs.items():
        if not JOB_ID_RE.match(job_id):
            raise ValueError(f"job id {job_id!r} must match {JOB_ID_RE.pattern}")
        if job.get("role") not in VALID_ROLES:
            raise ValueError(f"job '{job_id}': role must be one of {VALID_ROLES}")
    for plan_id, plan in plans.items():
        plan_jobs = plan.get("jobs", [])
        for job_id in plan_jobs:
            if job_id not in jobs:
                raise ValueError(f"plan '{plan_id}' uses unknown job '{job_id}'")
        if len(set(plan_jobs)) != len(plan_jobs):
            raise ValueError(f"plan '{plan_id}' has duplicate jobs in {plan_jobs!r}")
        if not 1 <= len(plan_jobs) <= 5:
            raise ValueError(
                f"plan '{plan_id}' must have 1-5 jobs (port block is 100 per client with +50 HTTPS offset)"
            )
        vcpus = plan.get("vcpus", 2)
        if not isinstance(vcpus, int) or isinstance(vcpus, bool) or not (1 <= vcpus <= 64):
            raise ValueError(f"plan '{plan_id}': vcpus {vcpus!r} must be an integer in 1..64")
        _parse_memory_mb(plan.get("memory", "128M"), f"plan '{plan_id}'")
    for where, value in [("provider", cfg.get("provider", {}).get("accelerator"))] + [
        (f"plan '{p}'", v.get("accelerator")) for p, v in plans.items()
    ]:
        if value is not None and value not in tc.ACCELERATORS:
            raise ValueError(f"{where}: accelerator must be one of {tc.ACCELERATORS}")
    seen = set()
    for c in clients:
        if not CLIENT_ID_RE.match(c.get("id", "")):
            raise ValueError(f"client id {c.get('id')!r} must match {CLIENT_ID_RE.pattern}")
        if c["id"] in seen:
            raise ValueError(f"duplicate client id '{c['id']}'")
        if c.get("plan") not in plans:
            raise ValueError(f"client '{c['id']}' uses unknown plan '{c.get('plan')}'")
        seen.add(c["id"])

    prov = cfg.setdefault("provider", {})
    prov.setdefault("port", 18888)
    prov.setdefault("farm_port_base", 18900)
    prov.setdefault("vm_port_base", 20000)
    prov.setdefault("auth_fail_limit", 40)
    boot_stagger = prov.get("boot_stagger_s", 8)
    if (
        not isinstance(boot_stagger, (int, float))
        or isinstance(boot_stagger, bool)
        or boot_stagger < 0
    ):
        raise ValueError(f"provider.boot_stagger_s {boot_stagger!r} must be a number >= 0")
    auth_fail_limit = prov["auth_fail_limit"]
    if not isinstance(auth_fail_limit, int) or isinstance(auth_fail_limit, bool) or auth_fail_limit < 0:
        raise ValueError(f"provider.auth_fail_limit {auth_fail_limit!r} must be an integer >= 0")

    port_owners: dict[int, str] = {}

    def claim_port(p: int, label: str):
        if not isinstance(p, int) or isinstance(p, bool) or not (1024 <= p <= 65535):
            raise ValueError(f"{label}: port {p!r} must be an integer in 1024..65535")
        if p in port_owners:
            raise ValueError(f"port collision on {p}: {label} collides with {port_owners[p]}")
        port_owners[p] = label

    claim_port(prov["port"], "provider.port")
    farm_base = prov["farm_port_base"]
    vm_base = prov["vm_port_base"]
    for slot, c in enumerate(clients):
        cid = c["id"]
        claim_port(farm_base + slot, f"client '{cid}' farm port")
        plan_jobs = plans[c["plan"]].get("jobs", [])
        for t, job_id in enumerate(plan_jobs):
            base = vm_base + slot * 100 + t * 10
            for nid in (1, 2, 3):
                claim_port(base + nid, f"client '{cid}' job '{job_id}' node {nid} http_port")
                claim_port(base + 50 + nid, f"client '{cid}' job '{job_id}' node {nid} https_port")
    return cfg


def fleet_dir() -> Path:
    override = os.environ.get(FLEET_DIR_ENV)
    return Path(override) if override else FLEET_DIR


def client_slot(cfg: dict, client_id: str) -> int:
    for i, c in enumerate(cfg["clients"]):
        if c["id"] == client_id:
            return i
    raise KeyError(client_id)


def _seed(*parts) -> int:
    digest = hashlib.sha256(":".join(str(p) for p in parts).encode()).digest()
    return 100_000 + int.from_bytes(digest[:4], "little") % 900_000


def triad_specs(cfg: dict, client: dict) -> list:
    """One TriadSpec per job in the client's plan, each with its own ports and state dir."""
    slot = client_slot(cfg, client["id"])
    prov, plan = cfg["provider"], cfg["plans"][client["plan"]]
    cdir = fleet_dir() / client["id"]
    # CUTTLE_ACCEL (set by `--accel` on the provider) overrides the plan, then the fleet default.
    accel = os.environ.get("CUTTLE_ACCEL") or plan.get("accelerator") or prov.get("accelerator", "auto")
    specs = []
    for t, job_id in enumerate(plan["jobs"]):
        job = cfg["jobs"][job_id]
        base = prov["vm_port_base"] + slot * 100 + t * 10
        short = job.get("short", job_id)
        specs.append(
            tc.TriadSpec(
                name=f"{client['id']}-{job_id}",
                job=job_id,
                role=job["role"],
                state_dir=cdir / job_id,
                master_key_path=cdir / "master_key.bin",
                key_context=f"cuttle-farm-node-v1:{client['id']}:{job_id}",
                http_base=base,
                https_base=base + 50,
                smp=int(plan.get("vcpus", 2)),
                memory=str(plan.get("memory", "128M")),
                accel=accel,
                node_names=tuple(f"OS-{i} ({short}-{x})" for i, x in ((1, "A"), (2, "B"), (3, "C"))),
                node_roles=tuple(f"{job.get('label', job_id).upper()} · REPLICA {x}" for x in "ABC"),
                base_seeds=tuple(_seed(client["id"], job_id, i) for i in (1, 2, 3)),
                vote_tables=tuple(job.get("vote_tables", ["kv"])),
                provision_sql=tuple(job.get("provision_sql", [])),
                cron_jobs=tuple((int(a), str(b)) for a, b in job.get("cron", [])),
                log_prefix=f"[{client['id']}/{job_id}] ",
                write_operator_token=False,
                forward_node_ports=False,
            )
        )
    return specs


def load_or_create_secret(path: Path, nbytes: int = 16, binary: bool = False):
    return tc.load_or_create_secret_file(path, nbytes=nbytes, binary=binary)


# --------------------------------------------------------------------------------------------
# farm (one process per client)
# --------------------------------------------------------------------------------------------

def parse_service_status(out: str) -> dict:
    """`service status` -> {'role': .., 'svc': {name: {'state', 'reqs', 'denials'}}}."""
    info = {"role": None, "svc": {}}
    m = re.search(r"role=(\w+)", out)
    if m:
        info["role"] = m.group(1)
    for ln in out.splitlines():
        m = re.match(r"\s*(svc-\w+) .*?state=(\w+).*?reqs=(\d+).*?denials=(\d+)", ln)
        if m:
            info["svc"][m.group(1)] = {"state": m.group(2), "reqs": int(m.group(3)), "denials": int(m.group(4))}
    return info


def _num(pattern: str, text: str):
    m = re.search(pattern, text or "")
    return int(m.group(1)) if m else None


def _table_row_count(ctrl, node, table: str) -> int | None:
    """Query exact row count via `.dump <table> digest` so 1 KiB console buffer limits never truncate `rows`."""
    dump_out = ctrl.send_shell_cmd(node, f"sql /*triad*/ .dump {table} digest", timeout=3.0)
    if dump_out and "sqldump" in dump_out:
        n = _num(r"\brows=(\d+)", dump_out)
        if n is not None:
            return n
    sel_out = ctrl.send_shell_cmd(node, f"sql /*triad*/ SELECT * FROM {table}", timeout=3.0)
    return max(0, len(sel_out.splitlines()) - 1) if "|" in sel_out else None


class Farm:
    """One client's Triads, their per-role telemetry and optional synthetic load."""

    def __init__(self, cfg: dict, client: dict):
        self.cfg = cfg
        self.client = client
        self.plan_id = client["plan"]
        self.plan = cfg["plans"][self.plan_id]
        (fleet_dir() / client["id"]).mkdir(parents=True, exist_ok=True)
        load_or_create_secret(fleet_dir() / client["id"] / "master_key.bin", 32, binary=True)
        self.triads: dict = {}
        for spec in triad_specs(cfg, client):
            self.triads[spec.job] = tc.TriadController(show_gui=False, spec=spec)
        self.load_enabled = bool(cfg["provider"].get("synthetic_load", False))
        self.auth_fail_limit = int(cfg["provider"].get("auth_fail_limit", 40))
        self._auth_rate_lock = threading.Lock()
        self._auth_fail_by_ip: dict[str, list[float]] = {}
        self.booted = False
        self.boot_error = None
        self.started_at = time.time()
        self.running = True
        self._shutting_down = False
        self.kpi: dict = {job: {} for job in self.triads}
        self.history: dict = {job: {"reqs_rate": [], "online": []} for job in self.triads}
        self._last_reqs: dict = {}
        self._load_tick = 0

    # ---- lifecycle ----
    def boot(self):
        try:
            for ctrl in self.triads.values():
                ctrl.boot_all_parallel()
            self.booted = True
        except Exception as e:  # surfaced to the provider via /api/farm
            self.boot_error = f"{type(e).__name__}: {e}"
            return
        threading.Thread(target=self._telemetry_loop, daemon=True).start()
        threading.Thread(target=self._load_loop, daemon=True).start()

    def shutdown(self):
        with _FARM_SHUTDOWN_LOCK:
            if getattr(self, "_shutting_down", False):
                return
            self._shutting_down = True
            self.running = False
        for ctrl in self.triads.values():
            ctrl.shutdown()

    # ---- telemetry ----
    def _telemetry_loop(self):
        while self.running:
            t0 = time.time()
            for job, ctrl in self.triads.items():
                try:
                    self._sample(job, ctrl)
                except Exception as e:
                    self.kpi[job]["error"] = str(e)
            time.sleep(max(1.0, 5.0 - (time.time() - t0)))

    def _sample(self, job: str, ctrl):
        online = [n for n in ctrl.nodes if n.state == "ONLINE"]
        primary = PRIMARY_SERVICE[ctrl.spec.role]
        reqs = denials = rx = tx = 0
        roles = set()
        for n in online:
            svc = parse_service_status(ctrl.send_shell_cmd(n, "service status", timeout=3.0))
            if svc["role"]:
                roles.add(svc["role"])
            reqs += svc["svc"].get(primary, {}).get("reqs", 0)
            denials += sum(s["denials"] for s in svc["svc"].values())
            st = ctrl.send_shell_cmd(n, "status", timeout=3.0)
            rx += _num(r"net_rx=(\d+)", st) or 0
            tx += _num(r"net_tx=(\d+)", st) or 0
        k = {
            "online": len(online),
            "primary_service": primary,
            "reqs_total": reqs,
            "denials": denials,
            "net_rx": rx,
            "net_tx": tx,
            "roles_seen": sorted(roles),
            "sampled_at": time.time(),
        }
        if ctrl.spec.has_sql and online:
            k["rows"] = _table_row_count(ctrl, online[0], "kv")
            if "idx" in ctrl.spec.vote_tables:
                k["index_rows"] = _table_row_count(ctrl, online[0], "idx")
        if ctrl.spec.role == "full" and online:  # running jobs needs svc-sh, `cron list` needs svc-http
            out = ctrl.send_shell_cmd(online[0], "cron list", timeout=3.0)
            k["cron_active"] = _num(r"active=(\d+)", out)
            k["cron_runs"] = _num(r"total_runs=(\d+)", out)
        prev = self._last_reqs.get(job)
        now = time.time()
        rate = 0.0
        if prev and now > prev[0] and reqs >= prev[1]:
            rate = (reqs - prev[1]) / (now - prev[0])
        self._last_reqs[job] = (now, reqs)
        k["reqs_rate"] = round(rate, 2)
        self.kpi[job] = k
        h = self.history[job]
        h["reqs_rate"].append(k["reqs_rate"])
        h["online"].append(len(online))
        for series in h.values():
            del series[:-HISTORY_LEN]

    # ---- synthetic load (labelled as such in the console) ----
    def _load_loop(self):
        while self.running:
            time.sleep(3.0)
            if not self.load_enabled:
                continue
            self._load_tick += 1
            for job, ctrl in self.triads.items():
                try:
                    self._load_step(job, ctrl)
                except Exception:
                    pass

    def _load_step(self, job: str, ctrl):
        online = [n for n in ctrl.nodes if n.state == "ONLINE"]
        if not online:
            return
        if ctrl.spec.role == "wfe":
            for n in online:
                try:
                    if ctrl.spec.forward_node_ports:
                        urllib.request.urlopen(f"http://127.0.0.1:{n.http_port}/status", timeout=2.0).read()
                    else:
                        # Exercise svc-http via IpcOp::GuardQuery when host port forwarding is disabled.
                        ctrl.send_shell_cmd(n, "guard status", timeout=2.0)
                except Exception:
                    pass
        elif job == "index":
            ctrl.execute_triad_sql("SELECT * FROM idx WHERE term = 'cuttle'")
            if self._load_tick % 10 == 0:
                ctrl.execute_triad_sql(f"UPDATE idx SET rank = {self._load_tick} WHERE term = 'cuttle'")
        elif ctrl.spec.has_sql:
            ctrl.execute_triad_sql("SELECT * FROM kv")
            if self._load_tick % 10 == 0:
                ctrl.execute_triad_sql(f"UPDATE kv SET v = '{self._load_tick}' WHERE k = 'load.counter'")

    # ---- summary served to the provider ----
    def summary(self) -> dict:
        triads = []
        for job, ctrl in self.triads.items():
            jcfg = self.cfg["jobs"][job]
            recent = [e for e in ctrl.events[:40] if e["level"] in ("ALERT", "ERROR", "TAMPER")]
            triads.append(
                {
                    "job": job,
                    "label": jcfg.get("label", job),
                    "role": ctrl.spec.role,
                    "name": ctrl.spec.name,
                    "accel": ctrl.accel,
                    "has_sql": ctrl.spec.has_sql,
                    "forward_node_ports": ctrl.spec.forward_node_ports,
                    "online": sum(1 for n in ctrl.nodes if n.state == "ONLINE"),
                    "nodes": [
                        {
                            "node_id": n.node_id,
                            "name": n.name,
                            "state": n.state,
                            "http_port": n.http_port,
                            "morph_count": n.morph_count,
                            "tx_seq": n.tx_seq,
                            "elf": n.elf_sha256[:12],
                        }
                        for n in ctrl.nodes
                    ],
                    "quorum_status": ctrl.quorum_status,
                    "parity_ok": ctrl.parity_syndrome_ok,
                    "tx_seq": ctrl.triad_tx_seq,
                    "auto_morph": ctrl.auto_morph_enabled,
                    "morphs": sum(n.morph_count for n in ctrl.nodes),
                    "kpi": self.kpi.get(job, {}),
                    "history": self.history.get(job, {}),
                    "alerts": len(recent),
                    "last_event": ctrl.events[0] if ctrl.events else None,
                }
            )
        return {
            "client": self.client["id"],
            "name": self.client.get("name", self.client["id"]),
            "plan": self.plan_id,
            "plan_label": self.plan.get("label", self.plan_id),
            "booted": self.booted,
            "boot_error": self.boot_error,
            "load": self.load_enabled,
            "uptime_s": int(time.time() - self.started_at),
            "triads": triads,
        }


def _fleet_auth_rate_limited(handler: tc.TriadHttpHandler, owner) -> bool:
    if owner is None:
        return False
    limit = int(getattr(owner, "auth_fail_limit", 40))
    if limit <= 0:
        return False
    lock = getattr(owner, "_auth_rate_lock", None)
    if lock is None:
        lock = threading.Lock()
        owner._auth_rate_lock = lock
        owner._auth_fail_by_ip = {}
    client_ip = (handler.client_address[0] if getattr(handler, "client_address", None) else "127.0.0.1") or "127.0.0.1"
    now = time.monotonic()
    with lock:
        hist = [t for t in owner._auth_fail_by_ip.get(client_ip, []) if now - t < 60.0]
        owner._auth_fail_by_ip[client_ip] = hist
        return len(hist) >= limit


def _fleet_record_auth_failure(handler: tc.TriadHttpHandler, owner) -> None:
    if owner is None:
        return
    lock = getattr(owner, "_auth_rate_lock", None)
    if lock is None:
        lock = threading.Lock()
        owner._auth_rate_lock = lock
        owner._auth_fail_by_ip = {}
    client_ip = (handler.client_address[0] if getattr(handler, "client_address", None) else "127.0.0.1") or "127.0.0.1"
    now = time.monotonic()
    with lock:
        hist = [t for t in owner._auth_fail_by_ip.get(client_ip, []) if now - t < 60.0]
        hist.append(now)
        owner._auth_fail_by_ip[client_ip] = hist


class FarmHandler(tc.TriadHttpHandler):
    """Farm API. Every request needs the provider's per-run farm secret.

    /api/farm                 GET   farm summary (triads, KPIs, history)
    /api/load                 POST  toggle synthetic load
    /api/shutdown             POST  stop every VM and exit
    /api/t/<job>/<triad path> any   the Triad controller API of that job's Triad
    """

    farm: Farm = None
    secret: str = ""

    def _has_farm_credentials(self) -> bool:
        return bool((self.headers.get("X-Cuttle-Farm-Secret") or "").strip()) or self._has_supplied_credentials()

    def _is_authenticated(self) -> bool:
        val = (self.headers.get("X-Cuttle-Farm-Secret") or "").strip()
        return tc.safe_token_eq(val, self.secret)

    def _route_triad(self) -> bool:
        m = re.match(r"^/api/t/([a-z0-9-]+)(/.*)$", self.path)
        ctrl = self.farm.triads.get(m.group(1)) if m else None
        if ctrl is None:
            return False
        self.ctrl = ctrl  # instance attribute: the base handler's routes act on this Triad
        self.path = m.group(2)
        return True

    def do_GET(self):
        has_cred = self._has_farm_credentials()
        if has_cred and _fleet_auth_rate_limited(self, self.farm):
            return self._send_json(
                429,
                {"ok": False, "error": "too many failed authentication attempts; retry in 60s"},
                extra_headers={"Retry-After": "60"},
            )
        if not self._is_authenticated():
            if has_cred:
                _fleet_record_auth_failure(self, self.farm)
            return self._send_json(401, {"ok": False, "error": "unauthorized"})
        if self.path.split("?", 1)[0] == "/api/farm":
            return self._send_json(200, self.farm.summary())
        if not self._route_triad():
            return self._send_json(404, {"error": "unknown endpoint"})
        return tc.TriadHttpHandler.do_GET(self)

    def do_POST(self):
        cl = self._validate_content_length()
        if cl is None:
            return None
        if not self._check_browser_origin(cl):
            return None
        has_cred = self._has_farm_credentials()
        if has_cred and _fleet_auth_rate_limited(self, self.farm):
            self._drain_unread_body_nonblocking(cl)
            return self._send_json(
                429,
                {"ok": False, "error": "too many failed authentication attempts; retry in 60s"},
                extra_headers={"Retry-After": "60"},
            )
        if not self._is_authenticated():
            if has_cred:
                _fleet_record_auth_failure(self, self.farm)
            self._drain_unread_body_nonblocking(cl)
            return self._send_json(401, {"ok": False, "error": "unauthorized"})
        if self.path in ("/api/load", "/api/shutdown"):
            body = self._read_bounded_body(cl)
            if body is None:
                return None
            if self.path == "/api/load":
                self.farm.load_enabled = not self.farm.load_enabled
                return self._send_json(200, {"ok": True, "load": self.farm.load_enabled})
            self._send_json(200, {"ok": True})
            threading.Thread(target=_farm_exit, args=(self.farm,), daemon=True).start()
            return None
        if not self._route_triad():
            self._drain_unread_body_nonblocking(cl)
            return self._send_json(404, {"error": "unknown endpoint"})
        return tc.TriadHttpHandler.do_POST(self)

    def do_DELETE(self):
        cl = self._validate_content_length()
        if cl is None:
            return None
        if not self._check_browser_origin(cl):
            return None
        has_cred = self._has_farm_credentials()
        if has_cred and _fleet_auth_rate_limited(self, self.farm):
            self._drain_unread_body_nonblocking(cl)
            return self._send_json(
                429,
                {"ok": False, "error": "too many failed authentication attempts; retry in 60s"},
                extra_headers={"Retry-After": "60"},
            )
        if not self._is_authenticated():
            if has_cred:
                _fleet_record_auth_failure(self, self.farm)
            self._drain_unread_body_nonblocking(cl)
            return self._send_json(401, {"ok": False, "error": "unauthorized"})
        if not self._route_triad():
            self._drain_unread_body_nonblocking(cl)
            return self._send_json(404, {"error": "unknown endpoint"})
        return tc.TriadHttpHandler.do_DELETE(self)


def _farm_exit(farm: Farm):
    farm.shutdown()
    time.sleep(0.5)
    os._exit(0)


def run_farm(client_id: str):
    secret = os.environ.pop(FARM_SECRET_ENV, "")
    if len(secret) < 32:
        sys.exit(f"farm: {FARM_SECRET_ENV} must be set by the provider")
    cfg = load_fleet_config(Path(os.environ.get("CUTTLE_FLEET_CONFIG", FLEET_CONFIG)))
    client = next((c for c in cfg["clients"] if c["id"] == client_id), None)
    if client is None:
        sys.exit(f"farm: unknown client {client_id!r}")
    farm = Farm(cfg, client)
    FarmHandler.farm = farm
    FarmHandler.secret = secret
    port = cfg["provider"]["farm_port_base"] + client_slot(cfg, client_id)
    server = ThreadingHTTPServer(("127.0.0.1", port), FarmHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    # The provider holds our stdin open; EOF means it is gone, so stop the VMs and exit.
    def watch_parent():
        try:
            sys.stdin.read()
        except Exception:
            pass
        _farm_exit(farm)

    threading.Thread(target=watch_parent, daemon=True).start()
    print(f"farm {client_id}: API on 127.0.0.1:{port}, booting {len(farm.triads)} Triads", flush=True)
    farm.boot()
    print(f"farm {client_id}: booted={farm.booted} error={farm.boot_error}", flush=True)
    while True:
        time.sleep(3600)


# --------------------------------------------------------------------------------------------
# provider
# --------------------------------------------------------------------------------------------

class Provider:
    def __init__(self, cfg: dict, config_path: Path = FLEET_CONFIG):
        self.cfg = cfg
        self.config_path = config_path
        self.clients = {c["id"]: c for c in cfg["clients"]}
        # Probe WHPX once here; farms inherit the answer instead of each probing (~2.5 s apiece).
        self.whpx = tc.whpx_available(tc.find_qemu())
        os.environ["CUTTLE_WHPX_AVAILABLE"] = "1" if self.whpx else "0"
        self.accel_setting = os.environ.get("CUTTLE_ACCEL") or cfg["provider"].get("accelerator", "auto")
        fd = fleet_dir()
        fd.mkdir(parents=True, exist_ok=True)
        self.provider_master_key = load_or_create_secret(
            fd / "provider_master_key.bin", 32, binary=True
        )
        # Fresh provider token every start; client tokens persist so clients keep their credentials.
        self.provider_token = secrets.token_hex(16)
        tc.write_secret_file(fd / "provider_token.txt", (self.provider_token + "\n").encode("ascii"))
        self.client_tokens: dict[str, str | None] = {}
        self.token_errors: dict[str, str] = {}
        self.status = {}
        for cid in self.clients:
            try:
                self.client_tokens[cid] = load_or_create_secret(fd / cid / "client_token.txt")
                self.status[cid] = "stopped"
            except (OSError, ValueError) as e:
                self.client_tokens[cid] = None
                self.token_errors[cid] = str(e)
                self.status[cid] = "error"
                print(f"[WARN] client '{cid}' disabled due to malformed client_token.txt: {e}", flush=True)
        # Enterprise multi-user RBAC store (`operators.json`, HMAC-sealed) + hash-chained audit log.
        self.auth_store = cpa.OperatorStore(
            fd / "operators.json",
            self.provider_master_key,
            restrict_fn=tc.restrict_file_permissions,
        )
        self.auth_store.set_bootstrap_token(
            "bootstrap-provider", self.provider_token, role="admin", scope=None
        )
        for cid, tok in self.client_tokens.items():
            if tok:
                self.auth_store.set_bootstrap_token(
                    f"client:{cid}", tok, role="operator", scope=cid
                )
        self.audit_log = cpa.HashChainedAuditLog(
            fd / "audit_log.jsonl",
            restrict_fn=tc.restrict_file_permissions,
        )
        self.farm_secrets = {cid: secrets.token_hex(24) for cid in self.clients}
        self.procs: dict = {}
        self.farm_jobs: dict = {}
        self.cache: dict = {cid: None for cid in self.clients}
        self.lock = threading.Lock()
        self.client_locks: dict[str, threading.Lock] = {cid: threading.Lock() for cid in self.clients}
        self.auth_fail_limit = int(cfg["provider"].get("auth_fail_limit", 40))
        self._auth_rate_lock = threading.Lock()
        self._auth_fail_by_ip: dict[str, list[float]] = {}
        self.running = True

    # ---- auth ----
    def rotate_provider_token(self) -> str:
        """Rotate the ephemeral bootstrap provider admin token and rewrite `provider_token.txt`."""
        new_tok = secrets.token_hex(16)
        self.provider_token = new_tok
        self.auth_store.set_bootstrap_token(
            "bootstrap-provider", new_tok, role="admin", scope=None
        )
        self.auth_store.tokens_rotated_total += 1
        tc.write_secret_file(
            fleet_dir() / "provider_token.txt", (new_tok + "\n").encode("ascii")
        )
        return new_tok

    def authenticate(self, token: str) -> tuple[cpa.AuthResult, str | None, str | None]:
        """Authenticate `token` -> `(AuthResult, 'provider'|'client'|None, client_id|None)`."""
        if not token:
            return cpa.AuthResult(ok=False, reason="missing credentials"), None, None
        cur_boot = self.auth_store._bootstrap.get("bootstrap-provider")
        if cur_boot is None or cur_boot.get("token") != self.provider_token:
            self.auth_store.set_bootstrap_token(
                "bootstrap-provider", self.provider_token, role="admin", scope=None
            )
        res = self.auth_store.authenticate_token(token)
        if not res.ok:
            return res, None, None
        if res.scope is not None:
            return res, "client", res.scope
        return res, "provider", None

    def scope_for(self, token: str):
        """('provider', None) | ('client', client_id) | (None, None)."""
        _, scope, own = self.authenticate(token)
        return scope, own

    # ---- farms ----
    def farm_port(self, cid: str) -> int:
        return self.cfg["provider"]["farm_port_base"] + client_slot(self.cfg, cid)

    def start_farm(self, cid: str):
        with self.client_locks[cid]:
            with self.lock:
                if cid in self.token_errors:
                    self.status[cid] = "error"
                    return
                p = self.procs.get(cid)
                if p and p.poll() is None:
                    return
                plan = self.cfg["plans"][self.clients[cid]["plan"]]
                plan_jobs = plan.get("jobs", [])
                mem_mb = _parse_memory_mb(str(plan.get("memory", "128M")), f"plan '{self.clients[cid]['plan']}'")
                job_mem_mb = max(2048, 3 * len(plan_jobs) * mem_mb + 512)
                env = dict(os.environ)
                env[FARM_SECRET_ENV] = self.farm_secrets[cid]
                env[FLEET_DIR_ENV] = str(fleet_dir())
                env["CUTTLE_FLEET_CONFIG"] = str(self.config_path)
                (fleet_dir() / cid).mkdir(parents=True, exist_ok=True)
                with open(fleet_dir() / cid / "farm.log", "a", encoding="utf-8") as log:
                    self.procs[cid] = subprocess.Popen(
                        [sys.executable, str(Path(__file__).resolve()), "farm", "--client", cid],
                        stdin=subprocess.PIPE,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        env=env,
                        creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
                        start_new_session=(os.name != "nt"),
                    )
                self.farm_jobs[cid] = tc.apply_host_resource_limits(
                    self.procs[cid], max_memory_mb=job_mem_mb, cpu_rate_pct=90
                )
                self.status[cid] = "starting"
                self.cache[cid] = None

    def stop_farm(self, cid: str):
        import signal as _sig

        with self.client_locks[cid]:
            p = self.procs.get(cid)
            if not p or p.poll() is not None:
                if p and p.stdin:
                    try:
                        p.stdin.close()
                    except OSError:
                        pass
                tc.close_host_resource_limits(self.farm_jobs.pop(cid, None))
                self.status[cid] = "stopped"
                return
            self.status[cid] = "stopping"
            try:
                self.farm_request(cid, "POST", "/api/shutdown", b"", timeout=5.0)
            except Exception:
                pass
            if p.stdin:
                try:
                    p.stdin.close()
                except OSError:
                    pass
            try:
                p.wait(timeout=30.0)
            except subprocess.TimeoutExpired:
                if os.name != "nt" and hasattr(os, "killpg"):
                    try:
                        os.killpg(p.pid, _sig.SIGKILL)
                    except OSError:
                        p.kill()
                else:
                    p.kill()
            tc.close_host_resource_limits(self.farm_jobs.pop(cid, None))
            self.status[cid] = "stopped"
            self.cache[cid] = None

    def farm_request(
        self,
        cid: str,
        method: str,
        path: str,
        body: bytes = b"",
        timeout: float = 30.0,
        *,
        actor: str | None = None,
        role: str | None = None,
    ):
        hdrs = {"X-Cuttle-Farm-Secret": self.farm_secrets[cid], "Content-Type": "text/plain"}
        if actor:
            hdrs["X-Cuttle-Forwarded-Actor"] = str(actor)[:48]
        if role:
            hdrs["X-Cuttle-Forwarded-Role"] = str(role)[:16]
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.farm_port(cid)}{path}",
            data=body if method == "POST" else None,
            method=method,
            headers=hdrs,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.headers.get("Content-Type", "application/json"), r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Content-Type", "application/json"), e.read()

    def _poll_single_farm(self, cid: str) -> None:
        p = self.procs.get(cid)
        if not p:
            return
        if p.poll() is not None:
            if self.procs.get(cid) is p and self.status[cid] not in ("stopped", "stopping"):
                self.status[cid] = "error"
            return
        try:
            code, _, raw = self.farm_request(cid, "GET", "/api/farm", timeout=4.0)
            if code == 200 and self.procs.get(cid) is p:
                summary = json.loads(raw)
                self.cache[cid] = summary
                if summary.get("boot_error"):
                    self.status[cid] = "error"
                elif summary.get("booted"):
                    self.status[cid] = "running"
                else:
                    self.status[cid] = "booting"
        except Exception:
            if self.procs.get(cid) is p and self.status[cid] == "running":
                self.status[cid] = "unreachable"

    def poll_once(self) -> None:
        cids = list(self.clients.keys())
        if not cids:
            return
        max_workers = max(1, min(8, len(cids)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            list(pool.map(self._poll_single_farm, cids))

    def poll_loop(self):
        while self.running:
            self.poll_once()
            time.sleep(2.0)

    def fleet_view(self, scope: str, cid_scope) -> dict:
        clients = []
        for cid, c in self.clients.items():
            if scope == "client" and cid != cid_scope:
                continue
            plan = self.cfg["plans"][c["plan"]]
            clients.append(
                {
                    "id": cid,
                    "name": c.get("name", cid),
                    "plan": c["plan"],
                    "plan_label": plan.get("label", c["plan"]),
                    "jobs": plan["jobs"],
                    "status": self.status[cid],
                    "token_error": self.token_errors.get(cid),
                    "farm": self.cache[cid],
                }
            )
        jobs = {j: {"label": v.get("label", j), "role": v["role"]} for j, v in self.cfg["jobs"].items()}
        plans = {p: {"label": v.get("label", p), "jobs": v["jobs"]} for p, v in self.cfg["plans"].items()}
        return {"scope": scope, "client": cid_scope, "clients": clients, "jobs": jobs, "plans": plans}

    def render_prometheus_metrics(self, scope: str, cid_scope: str | None) -> str:
        """Render tenant-scoped Prometheus/OpenMetrics telemetry (`GET /metrics`)."""
        visible_cids = [
            cid for cid in sorted(self.clients)
            if scope != "client" or cid == cid_scope
        ]
        lines = [
            "# HELP cuttle_fleet_clients_total Number of visible client farms.",
            "# TYPE cuttle_fleet_clients_total gauge",
            f"cuttle_fleet_clients_total {len(visible_cids)}",
            "# HELP cuttle_fleet_client_up 1 if client farm status is running, 0 otherwise.",
            "# TYPE cuttle_fleet_client_up gauge",
        ]
        for cid in visible_cids:
            st = self.status.get(cid, "unknown")
            lines.append(f'cuttle_fleet_client_up{{client="{cid}",status="{st}"}} {1 if st == "running" else 0}')
        lines.extend(
            [
                "# HELP cuttle_fleet_triad_online_nodes Number of online VMs per client Triad.",
                "# TYPE cuttle_fleet_triad_online_nodes gauge",
                "# HELP cuttle_fleet_triad_tx_seq Monotonic WAL sequence per client Triad.",
                "# TYPE cuttle_fleet_triad_tx_seq counter",
                "# HELP cuttle_fleet_triad_morphs_total Cumulative binary morph count per client Triad.",
                "# TYPE cuttle_fleet_triad_morphs_total counter",
                "# HELP cuttle_fleet_triad_alerts Active alert count per client Triad.",
                "# TYPE cuttle_fleet_triad_alerts gauge",
            ]
        )
        for cid in visible_cids:
            summary = self.cache.get(cid)
            if not isinstance(summary, dict):
                continue
            for t in summary.get("triads", []):
                job = t.get("job", "unknown")
                role = t.get("role", "full")
                lines.append(
                    f'cuttle_fleet_triad_online_nodes{{client="{cid}",job="{job}",role="{role}"}} {int(t.get("online", 0))}'
                )
                lines.append(
                    f'cuttle_fleet_triad_tx_seq{{client="{cid}",job="{job}"}} {int(t.get("tx_seq", 0))}'
                )
                lines.append(
                    f'cuttle_fleet_triad_morphs_total{{client="{cid}",job="{job}"}} {int(t.get("morphs", 0))}'
                )
                lines.append(
                    f'cuttle_fleet_triad_alerts{{client="{cid}",job="{job}"}} {int(t.get("alerts", 0))}'
                )
        if scope == "provider":
            am = self.auth_store.metrics_snapshot()
            asnap = self.audit_log.status_snapshot()
            lines.extend(
                [
                    "# HELP cuttle_fleet_auth_success_total Successful provider control-plane authentications.",
                    "# TYPE cuttle_fleet_auth_success_total counter",
                    f"cuttle_fleet_auth_success_total {am['auth_success_total']}",
                    "# HELP cuttle_fleet_auth_failure_total Failed provider control-plane authentication attempts.",
                    "# TYPE cuttle_fleet_auth_failure_total counter",
                    f"cuttle_fleet_auth_failure_total {am['auth_failure_total']}",
                    "# HELP cuttle_fleet_auth_lockout_total Per-user lockouts triggered on provider control-plane.",
                    "# TYPE cuttle_fleet_auth_lockout_total counter",
                    f"cuttle_fleet_auth_lockout_total {am['auth_lockout_total']}",
                    "# HELP cuttle_fleet_rbac_denied_total Requests denied by RBAC policy.",
                    "# TYPE cuttle_fleet_rbac_denied_total counter",
                    f"cuttle_fleet_rbac_denied_total {am['rbac_denied_total']}",
                    "# HELP cuttle_fleet_managed_users Number of configured RBAC users in operators.json.",
                    "# TYPE cuttle_fleet_managed_users gauge",
                    f"cuttle_fleet_managed_users {am['managed_users']}",
                    "# HELP cuttle_fleet_active_tokens Number of active non-revoked RBAC tokens.",
                    "# TYPE cuttle_fleet_active_tokens gauge",
                    f"cuttle_fleet_active_tokens {am['active_tokens']}",
                    "# HELP cuttle_fleet_audit_entries_total Total entries recorded in provider audit_log.jsonl.",
                    "# TYPE cuttle_fleet_audit_entries_total counter",
                    f"cuttle_fleet_audit_entries_total {asnap['total_entries']}",
                    "# HELP cuttle_fleet_audit_chain_valid 1 if provider audit_log.jsonl chain is intact, 0 otherwise.",
                    "# TYPE cuttle_fleet_audit_chain_valid gauge",
                    f"cuttle_fleet_audit_chain_valid {1 if asnap['chain_valid'] else 0}",
                ]
            )
        return "\n".join(lines) + "\n"

    def shutdown(self):
        self.running = False
        threads = [threading.Thread(target=self.stop_farm, args=(cid,)) for cid in self.clients]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=40.0)


class ProviderHandler(tc.TriadHttpHandler):
    """Provider console + API. Every /api route and /metrics requires a valid token.

    GET    /fleet                                 console page (no data, no tokens embedded)
    GET    /metrics                               tenant-scoped Prometheus metrics
    GET    /api/audit                             provider audit log (auditor/admin)
    GET    /api/auth/tokens                       list RBAC users/tokens (provider admin)
    POST   /api/auth/tokens                       create user / issue token / unlock (provider admin)
    POST   /api/auth/rotate                       rotate own token or target token (admin)
    DELETE /api/auth/tokens/<id>                  revoke token (provider admin)
    POST   /api/whoami                            {scope, client, user, role, token_id}
    GET    /api/fleet                             provider: every client; client: only itself
    POST   /api/c/<id>/start | stop | load        provider operator/admin only
    GET    /api/c/<id>/farm                       that client's farm summary
    *      /api/c/<id>/t/<job>/<triad path>       RBAC-checked & proxied to the client's farm
    """

    provider: Provider = None

    def _token(self) -> str:
        for hdr in ("X-Cuttle-Session", "X-Session-Token"):
            val = (self.headers.get(hdr) or "").strip()
            if val:
                return val
        auth = (self.headers.get("Authorization") or "").strip()
        return auth[7:].strip() if auth.lower().startswith("bearer ") else ""

    def _scope(self):
        return self.provider.scope_for(self._token())

    def _provider_audit(
        self,
        auth: cpa.AuthResult | None,
        method: str,
        path: str,
        status: int,
        outcome: str,
        detail: str = "",
    ) -> None:
        audit_log = getattr(self.provider, "audit_log", None)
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

    def _require_provider_role(
        self,
        auth: cpa.AuthResult,
        action: str,
        method: str,
        path: str,
        *,
        text_mode: bool = False,
    ) -> bool:
        if cpa.is_action_allowed(auth.role, action):
            return True
        self.provider.auth_store.record_rbac_denial()
        self._provider_audit(auth, method, path, 403, "forbidden", f"role={auth.role} lacks {action}")
        if text_mode:
            self._send_text(
                403,
                "text/plain; charset=utf-8",
                f"error: forbidden (role '{auth.role}' lacks '{action}')\n",
            )
        else:
            self._send_json(
                403,
                {"ok": False, "error": f"forbidden: role '{auth.role}' is not permitted to perform '{action}'"},
            )
        return False

    @staticmethod
    def _proxied_triad_action(method: str, sub_path: str, body: bytes) -> str:
        sub_base = sub_path.split("?", 1)[0]
        if method == "GET":
            if sub_base == "/api/backup":
                return "triad.backup"
            if sub_base == "/api/audit":
                return "audit.read"
            if sub_base == "/api/auth/tokens":
                return "auth.manage"
            if sub_base == "/metrics":
                return "metrics.read"
            if sub_base.startswith("/sql"):
                return "triad.sql.read"
            return "triad.read"
        if method == "DELETE":
            return "auth.manage"
        if sub_base == "/api/whoami":
            return "whoami"
        if sub_base == "/api/sh":
            return "triad.sh.read"
        if sub_base in ("/api/sql", "/sql"):
            txt = body.decode("utf-8", errors="replace").strip()
            return "triad.sql.read" if tc.is_readonly_sql_query(txt) else "triad.sql.write"
        if sub_base in ("/api/app", "/api/vault", "/api/guard", "/api/cron"):
            return "triad.app"
        if sub_base.startswith("/api/morph/") or sub_base == "/api/rolling_wave":
            return "triad.morph"
        if sub_base.startswith("/api/tamper/"):
            return "triad.tamper"
        if sub_base == "/api/failover":
            return "triad.failover"
        if sub_base == "/api/toggle_auto":
            return "triad.config"
        if sub_base.startswith("/api/auth/"):
            return "auth.manage"
        return "triad.read"

    def _send_raw(self, code: int, ctype: str, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self._send_security_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        base = self.path.split("?", 1)[0]
        if base in ("/", "/fleet"):
            try:
                page = tc.CONSOLE_HTML.read_text(encoding="utf-8")
            except OSError:
                return self._send_text(404, "text/plain", "console page not found\n")
            return self._send_text(200, "text/html; charset=utf-8", page)
        return self._dispatch("GET", b"")

    def do_DELETE(self):
        length = self._validate_content_length()
        if length is None:
            return
        if not self._check_browser_origin(length):
            return
        base = self.path.split("?", 1)[0]
        tok = self._token()
        if tok and _fleet_auth_rate_limited(self, self.provider):
            self._drain_unread_body_nonblocking(length)
            self._provider_audit(None, "DELETE", base, 429, "rate_limited")
            return self._send_json(
                429,
                {"ok": False, "error": "too many failed authentication attempts; retry in 60s"},
                extra_headers={"Retry-After": "60"},
            )
        auth, scope, own = self.provider.authenticate(tok)
        if auth.locked:
            self._drain_unread_body_nonblocking(length)
            self._provider_audit(auth, "DELETE", base, 429, "locked", auth.reason)
            return self._send_json(
                429,
                {"ok": False, "error": auth.reason},
                extra_headers={"Retry-After": str(auth.retry_after or 60)},
            )
        if scope is None:
            if tok:
                _fleet_record_auth_failure(self, self.provider)
            self._drain_unread_body_nonblocking(length)
            self._provider_audit(auth, "DELETE", base, 401, "unauthenticated", auth.reason)
            return self._send_json(
                401,
                {"ok": False, "error": "unauthorized: provide a provider or client token"},
            )
        body = self.rfile.read(length) if length else b""
        return self._dispatch("DELETE", body, pre_auth=(auth, scope, own))

    def do_POST(self):
        length = self._validate_content_length()
        if length is None:
            return
        if not self._check_browser_origin(length):
            return
        base = self.path.split("?", 1)[0]
        tok = self._token()
        if tok and _fleet_auth_rate_limited(self, self.provider):
            self._drain_unread_body_nonblocking(length)
            self._provider_audit(None, "POST", base, 429, "rate_limited")
            return self._send_json(
                429,
                {"ok": False, "error": "too many failed authentication attempts; retry in 60s"},
                extra_headers={"Retry-After": "60"},
            )
        auth, scope, own = self.provider.authenticate(tok)
        if auth.locked:
            self._drain_unread_body_nonblocking(length)
            self._provider_audit(auth, "POST", base, 429, "locked", auth.reason)
            return self._send_json(
                429,
                {"ok": False, "error": auth.reason},
                extra_headers={"Retry-After": str(auth.retry_after or 60)},
            )
        if scope is None:
            if tok:
                _fleet_record_auth_failure(self, self.provider)
            self._drain_unread_body_nonblocking(length)
            self._provider_audit(auth, "POST", base, 401, "unauthenticated", auth.reason)
            return self._send_json(
                401,
                {"ok": False, "error": "unauthorized: provide a provider or client token"},
            )
        body = self.rfile.read(length) if length else b""
        return self._dispatch("POST", body, pre_auth=(auth, scope, own))

    def _dispatch(self, method: str, body: bytes, pre_auth=None):
        base = self.path.split("?", 1)[0]
        is_text_ep = method == "GET" and base == "/metrics"
        if pre_auth is not None:
            auth, scope, own = pre_auth
        else:
            tok = self._token()
            if tok and _fleet_auth_rate_limited(self, self.provider):
                self._provider_audit(None, method, base, 429, "rate_limited")
                if is_text_ep:
                    return self._send_text(
                        429,
                        "text/plain; charset=utf-8",
                        "error: too many failed authentication attempts; retry in 60s\n",
                        extra_headers={"Retry-After": "60"},
                    )
                return self._send_json(
                    429,
                    {"ok": False, "error": "too many failed authentication attempts; retry in 60s"},
                    extra_headers={"Retry-After": "60"},
                )
            auth, scope, own = self.provider.authenticate(tok)
            if auth.locked:
                self._provider_audit(auth, method, base, 429, "locked", auth.reason)
                retry_s = str(auth.retry_after or 60)
                if is_text_ep:
                    return self._send_text(
                        429,
                        "text/plain; charset=utf-8",
                        f"error: {auth.reason}\n",
                        extra_headers={"Retry-After": retry_s},
                    )
                return self._send_json(
                    429,
                    {"ok": False, "error": auth.reason},
                    extra_headers={"Retry-After": retry_s},
                )
            if scope is None:
                if tok:
                    _fleet_record_auth_failure(self, self.provider)
                self._provider_audit(auth, method, base, 401, "unauthenticated", auth.reason)
                if is_text_ep:
                    return self._send_text(
                        401,
                        "text/plain; charset=utf-8",
                        "error: unauthorized (provide a provider or client token)\n",
                    )
                return self._send_json(
                    401, {"ok": False, "error": "unauthorized: provide a provider or client token"}
                )

        if method == "GET" and base == "/metrics":
            if not self._require_provider_role(auth, "metrics.read", method, base, text_mode=True):
                return
            self._provider_audit(auth, method, base, 200, "allow", f"scope={scope}")
            return self._send_text(
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                self.provider.render_prometheus_metrics(scope, own),
            )

        if method == "GET" and base == "/api/audit":
            if scope != "provider":
                self.provider.auth_store.record_rbac_denial()
                self._provider_audit(auth, method, base, 403, "forbidden", "client scope denied /api/audit")
                return self._send_json(403, {"ok": False, "error": "forbidden: provider auditor/admin required"})
            if not self._require_provider_role(auth, "audit.read", method, base):
                return
            try:
                limit = cpa.parse_audit_limit(self.path, default=100)
            except ValueError as e:
                self._provider_audit(auth, method, base, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": str(e)})
            snap = self.provider.audit_log.status_snapshot()
            entries = self.provider.audit_log.tail(limit=limit)
            self._provider_audit(auth, method, base, 200, "allow", f"limit={limit}")
            return self._send_json(200, {"ok": True, **snap, "entries": entries})

        if method == "GET" and base == "/api/auth/tokens":
            if scope != "provider":
                self.provider.auth_store.record_rbac_denial()
                self._provider_audit(auth, method, base, 403, "forbidden", "client scope denied /api/auth/tokens")
                return self._send_json(403, {"ok": False, "error": "forbidden: provider admin required"})
            if not self._require_provider_role(auth, "auth.manage", method, base):
                return
            self._provider_audit(auth, method, base, 200, "allow")
            return self._send_json(200, {"ok": True, **self.provider.auth_store.list_tokens()})

        if method == "POST" and base == "/api/auth/tokens":
            if scope != "provider":
                self.provider.auth_store.record_rbac_denial()
                self._provider_audit(auth, method, base, 403, "forbidden", "client scope denied /api/auth/tokens")
                return self._send_json(403, {"ok": False, "error": "forbidden: provider admin required"})
            if not self._require_provider_role(auth, "auth.manage", method, base):
                return
            try:
                req_obj = cpa.parse_json_object_body(body)
            except cpa.PayloadTooLargeError as e:
                self._provider_audit(auth, method, base, 413, "error", str(e))
                return self._send_json(413, {"ok": False, "error": str(e)})
            except ValueError as e:
                self._provider_audit(auth, method, base, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": str(e)})
            try:
                req_client = cpa.validate_scope(req_obj.get("client"))
            except ValueError as e:
                self._provider_audit(auth, method, base, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": str(e)})
            if req_client is not None and req_client not in self.provider.clients:
                self._provider_audit(auth, method, base, 400, "error", f"unknown client {req_client}")
                return self._send_json(400, {"ok": False, "error": f"unknown client scope {req_client!r}"})
            action = str(req_obj.get("action") or "create_user").strip().lower()
            try:
                if action == "create_user":
                    u_meta, t_meta, plaintext = self.provider.auth_store.create_user(
                        req_obj.get("username"),
                        req_obj.get("role"),
                        password=req_obj.get("password"),
                        scope=req_client or None,
                        ttl_s=req_obj.get("ttl_s"),
                    )
                    self._provider_audit(
                        auth,
                        method,
                        base,
                        201,
                        "allow",
                        f"create_user={u_meta['username']} role={u_meta['role']} scope={u_meta['scope']} tid={t_meta['token_id']}",
                    )
                    return self._send_json(
                        201, {"ok": True, "user": u_meta, "token_meta": t_meta, "token": plaintext}
                    )
                if action == "issue_token":
                    t_meta, plaintext = self.provider.auth_store.issue_token(
                        req_obj.get("username"),
                        ttl_s=req_obj.get("ttl_s"),
                        scope=req_client or None,
                        role=req_obj.get("role"),
                    )
                    self._provider_audit(
                        auth,
                        method,
                        base,
                        201,
                        "allow",
                        f"issue_token user={t_meta['username']} tid={t_meta['token_id']}",
                    )
                    return self._send_json(201, {"ok": True, "token_meta": t_meta, "token": plaintext})
                if action == "unlock":
                    u_meta = self.provider.auth_store.unlock_user(req_obj.get("username"))
                    self._provider_audit(auth, method, base, 200, "allow", f"unlock={u_meta['username']}")
                    return self._send_json(200, {"ok": True, "user": u_meta})
                if action in ("enable", "disable"):
                    u_meta = self.provider.auth_store.set_user_enabled(
                        req_obj.get("username"), action == "enable"
                    )
                    self._provider_audit(auth, method, base, 200, "allow", f"{action}={u_meta['username']}")
                    return self._send_json(200, {"ok": True, "user": u_meta})
                self._provider_audit(auth, method, base, 400, "error", f"unknown action {action}")
                return self._send_json(
                    400,
                    {"ok": False, "error": "invalid action: expected create_user, issue_token, unlock, enable, or disable"},
                )
            except KeyError as e:
                self._provider_audit(auth, method, base, 404, "error", str(e))
                return self._send_json(404, {"ok": False, "error": str(e)})
            except ValueError as e:
                self._provider_audit(auth, method, base, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": str(e)})

        if method == "POST" and base == "/api/auth/rotate":
            if body.strip():
                try:
                    req_obj = cpa.parse_json_object_body(body)
                except cpa.PayloadTooLargeError as e:
                    self._provider_audit(auth, method, base, 413, "error", str(e))
                    return self._send_json(413, {"ok": False, "error": str(e)})
                except ValueError as e:
                    self._provider_audit(auth, method, base, 400, "error", str(e))
                    return self._send_json(400, {"ok": False, "error": str(e)})
            else:
                req_obj = {}
            want_boot = bool(req_obj.get("bootstrap", False))
            target_tid = req_obj.get("token_id")
            if want_boot or (target_tid is None and auth.is_bootstrap and scope == "provider"):
                if scope != "provider" or not self._require_provider_role(auth, "auth.manage", method, base):
                    if scope != "provider":
                        self.provider.auth_store.record_rbac_denial()
                        self._provider_audit(auth, method, base, 403, "forbidden", "bootstrap rotate denied")
                        return self._send_json(403, {"ok": False, "error": "forbidden: provider admin required"})
                    return
                new_tok = self.provider.rotate_provider_token()
                self._provider_audit(auth, method, base, 200, "allow", "rotated=bootstrap-provider")
                return self._send_json(
                    200,
                    {"ok": True, "rotated_from": "bootstrap", "token_id": "bootstrap", "token": new_tok},
                )
            eff_tid = target_tid if target_tid is not None else auth.token_id
            if eff_tid == "bootstrap" or not eff_tid:
                self._provider_audit(auth, method, base, 400, "error", "cannot self-rotate static client bootstrap token")
                return self._send_json(
                    400,
                    {"ok": False, "error": "managed token_id required to rotate this credential"},
                )
            if eff_tid != auth.token_id:
                if scope != "provider":
                    self.provider.auth_store.record_rbac_denial()
                    self._provider_audit(auth, method, base, 403, "forbidden", "cross-token rotate denied")
                    return self._send_json(403, {"ok": False, "error": "forbidden: provider admin required"})
                if not self._require_provider_role(auth, "auth.manage", method, base):
                    return
            elif not self._require_provider_role(auth, "auth.rotate.self", method, base):
                return
            try:
                t_meta, new_tok = self.provider.auth_store.rotate_token(
                    eff_tid, ttl_s=req_obj.get("ttl_s")
                )
            except KeyError as e:
                self._provider_audit(auth, method, base, 404, "error", str(e))
                return self._send_json(404, {"ok": False, "error": str(e)})
            except ValueError as e:
                self._provider_audit(auth, method, base, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": str(e)})
            self._provider_audit(auth, method, base, 200, "allow", f"rotated={eff_tid}->{t_meta['token_id']}")
            return self._send_json(
                200,
                {"ok": True, "rotated_from": eff_tid, "token_meta": t_meta, "token": new_tok},
            )

        if method == "DELETE" and base.startswith("/api/auth/tokens/"):
            if scope != "provider":
                self.provider.auth_store.record_rbac_denial()
                self._provider_audit(auth, method, base, 403, "forbidden", "client scope denied token revoke")
                return self._send_json(403, {"ok": False, "error": "forbidden: provider admin required"})
            if not self._require_provider_role(auth, "auth.manage", method, base):
                return
            raw_tid = urllib.parse.unquote(base[len("/api/auth/tokens/"):])
            try:
                tid = cpa.validate_token_id(raw_tid)
            except ValueError as e:
                self._provider_audit(auth, method, base, 400, "error", str(e))
                return self._send_json(400, {"ok": False, "error": str(e)})
            if not self.provider.auth_store.revoke_token(tid):
                self._provider_audit(auth, method, base, 404, "error", f"unknown token {tid}")
                return self._send_json(404, {"ok": False, "error": f"token_id '{tid}' not found"})
            self._provider_audit(auth, method, base, 200, "allow", f"revoked={tid}")
            return self._send_json(200, {"ok": True, "revoked": tid})

        if method == "POST" and base == "/api/whoami":
            c = self.provider.clients.get(own) if own else None
            return self._send_json(
                200,
                {
                    "ok": True,
                    "scope": scope,
                    "client": own,
                    "name": c.get("name") if c else None,
                    "user": auth.principal,
                    "role": auth.role,
                    "token_id": auth.token_id,
                },
            )
        if method == "GET" and base == "/api/fleet":
            if not self._require_provider_role(auth, "fleet.read", method, base):
                return
            return self._send_json(200, self.provider.fleet_view(scope, own))
        m = re.match(r"^/api/c/([a-z0-9-]+)(/.*)$", self.path)
        if not m:
            self._provider_audit(auth, method, base, 404, "error", "unknown endpoint")
            return self._send_json(404, {"error": "unknown endpoint"})
        cid, rest = m.group(1), m.group(2)
        if scope == "client" and cid != own:
            self.provider.auth_store.record_rbac_denial()
            self._provider_audit(auth, method, base, 403, "forbidden", f"cross-client access to {cid}")
            return self._send_json(403, {"ok": False, "error": "forbidden: this token is scoped to another client"})
        if cid not in self.provider.clients:
            self._provider_audit(auth, method, base, 404, "error", f"unknown client {cid}")
            return self._send_json(404, {"error": "unknown endpoint"})
        if method == "POST" and rest in ("/start", "/stop", "/load"):
            if scope != "provider":
                self.provider.auth_store.record_rbac_denial()
                self._provider_audit(auth, method, base, 403, "forbidden", "provider token required")
                return self._send_json(403, {"ok": False, "error": "forbidden: provider token required"})
            if not self._require_provider_role(auth, "fleet.control", method, base):
                return
            if rest == "/start":
                self.provider.start_farm(cid)
            elif rest == "/stop":
                threading.Thread(target=self.provider.stop_farm, args=(cid,), daemon=True).start()
            else:
                if self.provider.status[cid] in ("stopped", "stopping", "error"):
                    self._provider_audit(auth, method, base, 503, "error", f"farm is {self.provider.status[cid]}")
                    return self._send_json(503, {"ok": False, "error": f"farm is {self.provider.status[cid]}"})
                try:
                    code, ctype, raw = self.provider.farm_request(
                        cid, "POST", "/api/load", b"", actor=auth.principal, role=auth.role
                    )
                except Exception as e:
                    self._provider_audit(auth, method, base, 502, "error", str(e))
                    return self._send_json(502, {"ok": False, "error": f"farm unreachable: {e}"})
                self._provider_audit(auth, method, base, code, "allow" if code < 400 else "error")
                return self._send_raw(code, ctype, raw)
            self._provider_audit(auth, method, base, 200, "allow", f"client={cid} action={rest}")
            return self._send_json(200, {"ok": True, "status": self.provider.status[cid]})
        if method == "GET" and rest == "/farm":
            if not self._require_provider_role(auth, "fleet.read", method, base):
                return
            summary = self.provider.cache.get(cid)
            return self._send_json(200, {"status": self.provider.status[cid], "farm": summary})
        if not rest.startswith("/t/"):
            self._provider_audit(auth, method, base, 404, "error", "unknown endpoint")
            return self._send_json(404, {"error": "unknown endpoint"})
        tm = re.match(r"^/t/([a-z0-9-]+)(/.*)$", rest)
        if not tm:
            self._provider_audit(auth, method, base, 404, "error", "malformed triad route")
            return self._send_json(404, {"error": "unknown endpoint"})
        needed = self._proxied_triad_action(method, tm.group(2), body)
        if not self._require_provider_role(auth, needed, method, base):
            return
        if self.provider.status[cid] in ("stopped", "stopping", "error"):
            self._provider_audit(auth, method, base, 503, "error", f"farm is {self.provider.status[cid]}")
            return self._send_json(503, {"ok": False, "error": f"farm is {self.provider.status[cid]}"})
        try:
            code, ctype, raw = self.provider.farm_request(
                cid, method, "/api" + rest, body, actor=auth.principal, role=auth.role
            )
        except Exception as e:
            self._provider_audit(auth, method, base, 502, "error", str(e))
            return self._send_json(502, {"ok": False, "error": f"farm unreachable: {e}"})
        self._provider_audit(auth, method, base, code, "allow" if code < 400 else "error")
        return self._send_raw(code, ctype, raw)


def run_provider(
    config_path: Path = FLEET_CONFIG,
    print_token: bool = False,
    *,
    tls_cert: Path | None = None,
    tls_key: Path | None = None,
    tls_client_ca: Path | None = None,
):
    cfg = load_fleet_config(config_path)
    provider = Provider(cfg, config_path)
    ProviderHandler.provider = provider
    port = cfg["provider"]["port"]
    server = ThreadingHTTPServer(("127.0.0.1", port), ProviderHandler)
    scheme = "http"
    if tls_cert is not None and tls_key is not None:
        cpa.wrap_http_server_tls(server, tls_cert, tls_key, client_ca_path=tls_client_ca)
        scheme = "https"
    threading.Thread(target=provider.poll_loop, daemon=True).start()
    threading.Thread(target=server.serve_forever, daemon=True).start()

    tok_disp = (
        f"{provider.provider_token} (saved to {fleet_dir() / 'provider_token.txt'})"
        if print_token
        else f"[masked; saved to {fleet_dir() / 'provider_token.txt'} — pass --print-token to display]"
    )
    print("\n============================================================================", flush=True)
    print("  CUTTLE FLEET PROVIDER ONLINE", flush=True)
    print(f"  Console        : {scheme}://127.0.0.1:{port}/fleet", flush=True)
    print(f"  Provider token : {tok_disp}", flush=True)
    print(f"  Client tokens  : {fleet_dir()}\\<client>\\client_token.txt", flush=True)
    vms = sum(3 * len(cfg["plans"][c["plan"]]["jobs"]) for c in cfg["clients"])
    print(f"  Clients        : {len(cfg['clients'])} farms, {vms} VMs; farm logs in {fleet_dir()}\\<client>\\farm.log", flush=True)
    print(f"  Accelerator    : {provider.accel_setting} (WHPX available: {'yes' if provider.whpx else 'no, using TCG'})", flush=True)
    print("  Press Ctrl+C to stop every farm cleanly.", flush=True)
    print("============================================================================\n", flush=True)

    stagger = float(cfg["provider"].get("boot_stagger_s", 8))
    try:
        for cid in provider.clients:
            provider.start_farm(cid)
            print(f"[{time.strftime('%H:%M:%S')}] launched farm '{cid}' ({provider.clients[cid]['plan']})", flush=True)
            time.sleep(stagger)
        last = None
        while True:
            line = " | ".join(f"{cid}:{provider.status[cid]}" for cid in provider.clients)
            if line != last:
                print(f"[{time.strftime('%H:%M:%S')}] {line}", flush=True)
                last = line
            time.sleep(2.0)
    except KeyboardInterrupt:
        print("\nStopping every client farm...", flush=True)
    finally:
        provider.shutdown()
        server.shutdown()


# --------------------------------------------------------------------------------------------
# self-test: isolation and authorization on a 2-client fleet
# --------------------------------------------------------------------------------------------

SELFTEST_CONFIG = """
[provider]
port = 18899
farm_port_base = 18950
vm_port_base = 21000
boot_stagger_s = 0
synthetic_load = false
auth_fail_limit = 500

[jobs.web]
label = "Web front end"
short = "Web"
role = "wfe"

[jobs.sql]
label = "SQL database"
short = "SQL"
role = "sql"

[jobs.index]
label = "Search index"
short = "Index"
role = "sql"
vote_tables = ["kv", "idx"]
provision_sql = ["CREATE TABLE idx (term TEXT, doc TEXT, rank INT)", "CREATE INDEX idx_term ON idx (term)", "INSERT INTO idx VALUES ('cuttle', 'doc-1', 1)"]

[jobs.cron]
label = "Business jobs (cron)"
short = "Cron"
role = "full"
cron = [[40, "status"]]

[plans.basic]
jobs = ["web", "sql"]
vcpus = 2

[plans.pro]
jobs = ["web", "sql", "index", "cron"]
vcpus = 2

[[clients]]
id = "alpha"
name = "Alpha Test Co"
plan = "pro"

[[clients]]
id = "bravo"
name = "Bravo Test Co"
plan = "basic"
"""


def run_fleet_unit_tests(work: Path):
    """Fast deterministic unit tests for fleet config and secret validation (#15, #23)."""
    # #15a: 6-job plan rejected (would collide HTTP on job 5 with HTTPS on job 0)
    six_jobs_cfg = work / "six_jobs.toml"
    six_jobs_cfg.write_text(
        SELFTEST_CONFIG
        + '\n[jobs.j5]\nrole = "wfe"\n[jobs.j6]\nrole = "wfe"\n[plans.too_many]\njobs = ["web", "sql", "index", "cron", "j5", "j6"]\n',
        encoding="utf-8",
    )
    try:
        load_fleet_config(six_jobs_cfg)
        raise AssertionError("load_fleet_config must reject a 6-job plan")
    except ValueError as e:
        assert "1-5 jobs" in str(e), e

    # #15b: Overlapping provider.port and farm_port_base rejected
    overlap_cfg = work / "overlap.toml"
    overlap_cfg.write_text(
        SELFTEST_CONFIG.replace("farm_port_base = 18950", "farm_port_base = 18899"),
        encoding="utf-8",
    )
    try:
        load_fleet_config(overlap_cfg)
        raise AssertionError("load_fleet_config must reject overlapping provider/farm ports")
    except ValueError as e:
        assert "port collision" in str(e), e

    # #23: Malformed secret file rejected
    bad_sec = work / "bad_master.bin"
    bad_sec.write_bytes(b"short")
    try:
        load_or_create_secret(bad_sec, 32, binary=True)
        raise AssertionError("load_or_create_secret must reject truncated master_key.bin")
    except ValueError:
        pass

    # Round-6 #15: A malformed client_token.txt on one client isolates only that client
    # (`status='error'`), rather than crashing Provider.__init__ for the entire fleet.
    iso_dir = work / "iso_state"
    (iso_dir / "bravo").mkdir(parents=True, exist_ok=True)
    (iso_dir / "bravo" / "client_token.txt").write_text("not-valid-hex\n", encoding="utf-8")
    iso_cfg_path = work / "iso_fleet.toml"
    iso_cfg_path.write_text(SELFTEST_CONFIG, encoding="utf-8")
    old_fleet_env = os.environ.get(FLEET_DIR_ENV)
    old_whpx_env = os.environ.get("CUTTLE_WHPX_AVAILABLE")
    try:
        os.environ[FLEET_DIR_ENV] = str(iso_dir)
        os.environ["CUTTLE_WHPX_AVAILABLE"] = "0"
        iso_cfg = load_fleet_config(iso_cfg_path)
        iso_prov = Provider(iso_cfg, iso_cfg_path)
        assert iso_prov.status["alpha"] == "stopped", iso_prov.status
        assert iso_prov.status["bravo"] == "error", iso_prov.status
        assert iso_prov.client_tokens["alpha"] is not None
        assert iso_prov.client_tokens["bravo"] is None
        assert "bravo" in iso_prov.token_errors
        assert iso_prov.scope_for(iso_prov.client_tokens["alpha"]) == ("client", "alpha")
    finally:
        if old_fleet_env is None:
            os.environ.pop(FLEET_DIR_ENV, None)
        else:
            os.environ[FLEET_DIR_ENV] = old_fleet_env
        if old_whpx_env is None:
            os.environ.pop("CUTTLE_WHPX_AVAILABLE", None)
        else:
            os.environ["CUTTLE_WHPX_AVAILABLE"] = old_whpx_env

    # R9: Per-process host resource limits (Windows Job Object memory cap + CPU rate control)
    # terminate a runaway child that exceeds its memory limit without affecting a peer child.
    # Use an explicit stdin pipe barrier so both Job Objects are attached BEFORE either child
    # allocates memory (eliminates scheduling race under heavy host CPU load).
    runaway_proc = subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.read(1); x = bytearray(96 * 1024 * 1024); print(len(x))"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    peer_proc = subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.read(1); x = bytearray(1024 * 1024); print('peer-ok')"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    job_runaway = tc.apply_host_resource_limits(runaway_proc, max_memory_mb=32, cpu_rate_pct=50)
    job_peer = tc.apply_host_resource_limits(peer_proc, max_memory_mb=256, cpu_rate_pct=50)
    try:
        for proc in (runaway_proc, peer_proc):
            if proc.stdin is not None:
                try:
                    proc.stdin.write(b"g")
                    proc.stdin.flush()
                    proc.stdin.close()
                except OSError:
                    pass
        runaway_rc = runaway_proc.wait(timeout=10.0)
        peer_rc = peer_proc.wait(timeout=10.0)
        if os.name == "nt" and job_runaway is not None:
            assert runaway_rc != 0, "R9: runaway child must fail/terminate when exceeding Job Object memory cap"
        assert peer_rc == 0, f"R9: peer child must succeed unaffected (rc={peer_rc})"
    finally:
        for proc in (runaway_proc, peer_proc):
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)
        tc.close_host_resource_limits(job_runaway)
        tc.close_host_resource_limits(job_peer)

    # Stage 5a: Farm._sample uses `.dump <table> digest` so row counts stay exact past 1 KiB SELECT truncation!
    class _DummyNode:
        state = "ONLINE"

    class _DummySpec:
        role = "sql"
        has_sql = True
        vote_tables = ("kv", "idx")

    class _DummyCtrl:
        spec = _DummySpec()
        nodes = [_DummyNode()]

        def send_shell_cmd(self, node, cmd, timeout=3.0):
            if cmd == "service status":
                return "services: role=sql running=1/3\n  svc-sql state=up reqs=42 denials=0"
            if cmd == "status":
                return "net_rx=10 net_tx=12"
            if cmd == "sql /*triad*/ .dump kv digest":
                return "sqldump table=kv rows=63 off=0 count=0 digest=" + ("a" * 64) + " ddl=4352\n"
            if cmd == "sql /*triad*/ .dump idx digest":
                return "sqldump table=idx rows=58 off=0 count=0 digest=" + ("b" * 64) + " ddl=4352\n"
            if "SELECT * FROM" in cmd:
                # Simulate 1 KiB console buffer truncation after only 11 rows!
                return "k|v|rev\n" + "".join(f"k{i}|val{i}|1\n" for i in range(11))
            return ""

    dummy_farm = object.__new__(Farm)
    dummy_farm.kpi = {"index": {}}
    dummy_farm.history = {"index": {"reqs_rate": [], "online": []}}
    dummy_farm._last_reqs = {}
    dummy_farm._sample("index", _DummyCtrl())
    assert dummy_farm.kpi["index"]["rows"] == 63, (
        f"Farm._sample must report exact 63 rows via .dump kv digest instead of truncated SELECT *, got {dummy_farm.kpi['index']}"
    )
    assert dummy_farm.kpi["index"]["index_rows"] == 58, (
        f"Farm._sample must report exact 58 index_rows via .dump idx digest, got {dummy_farm.kpi['index']}"
    )

    # Stage 5b: Provider.poll_once() polls multiple farms concurrently (no N * timeout head-of-line blocking)
    # and ProviderHandler rejects cross-origin POST requests with HTTP 403!
    poll_dir = work / "poll_state"
    poll_cfg_path = work / "poll_fleet.toml"
    poll_cfg_path.write_text(SELFTEST_CONFIG, encoding="utf-8")
    old_fleet_env2 = os.environ.get(FLEET_DIR_ENV)
    old_whpx_env2 = os.environ.get("CUTTLE_WHPX_AVAILABLE")
    try:
        os.environ[FLEET_DIR_ENV] = str(poll_dir)
        os.environ["CUTTLE_WHPX_AVAILABLE"] = "0"
        poll_cfg = load_fleet_config(poll_cfg_path)
        poll_prov = Provider(poll_cfg, poll_cfg_path)

        class _LiveProc:
            def poll(self):
                return None

        poll_prov.procs["alpha"] = _LiveProc()
        poll_prov.procs["bravo"] = _LiveProc()

        def _slow_farm_req(cid, method, path, body=b"", timeout=4.0):
            time.sleep(0.35)
            return 200, "application/json", json.dumps({"booted": True, "boot_error": None}).encode("utf-8")

        poll_prov.farm_request = _slow_farm_req
        t_p0 = time.monotonic()
        poll_prov.poll_once()
        elapsed_poll = time.monotonic() - t_p0
        assert poll_prov.status["alpha"] == "running" and poll_prov.status["bravo"] == "running", poll_prov.status
        assert elapsed_poll < 0.65, (
            f"Provider.poll_once() must poll client farms concurrently (<0.65s for two 0.35s farms), took {elapsed_poll:.3f}s"
        )

        ProviderHandler.provider = poll_prov
        p_srv = ThreadingHTTPServer(("127.0.0.1", 0), ProviderHandler)
        p_port = p_srv.server_address[1]
        threading.Thread(target=p_srv.serve_forever, daemon=True).start()
        try:
            csrf_req = urllib.request.Request(
                f"http://127.0.0.1:{p_port}/api/whoami",
                data=b"",
                headers={"X-Cuttle-Session": poll_prov.provider_token, "Origin": "https://evil.example"},
                method="POST",
            )
            try:
                urllib.request.urlopen(csrf_req, timeout=5.0)
                raise AssertionError("ProviderHandler must reject cross-origin POST with 403")
            except urllib.error.HTTPError as e:
                assert e.code == 403, f"Expected 403 on cross-origin Provider POST, got {e.code}"

            ok_req = urllib.request.Request(
                f"http://127.0.0.1:{p_port}/api/whoami",
                data=b"",
                headers={"X-Cuttle-Session": poll_prov.provider_token, "Origin": f"http://127.0.0.1:{p_port}"},
                method="POST",
            )
            with urllib.request.urlopen(ok_req, timeout=5.0) as resp:
                assert resp.status == 200

            # Stage 11a: Strict RFC 9110 Content-Length (`^\d+$`, no duplicates, no Transfer-Encoding)
            # and per-IP failed non-empty credential 429 rate-limiting on ProviderHandler & FarmHandler!
            import socket as _sock

            with _sock.create_connection(("127.0.0.1", p_port), timeout=5.0) as s:
                s.sendall(
                    f"POST /api/whoami HTTP/1.1\r\nHost: 127.0.0.1:{p_port}\r\nContent-Length: +5\r\n\r\nhello".encode(
                        "ascii"
                    )
                )
                first_line = s.makefile("rb").readline().decode("latin1")
                assert " 400 " in first_line, f"Content-Length: +5 must be rejected with 400, got {first_line!r}"

            with _sock.create_connection(("127.0.0.1", p_port), timeout=5.0) as s:
                s.sendall(
                    f"POST /api/whoami HTTP/1.1\r\nHost: 127.0.0.1:{p_port}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode(
                        "ascii"
                    )
                )
                first_line = s.makefile("rb").readline().decode("latin1")
                assert " 400 " in first_line, f"Transfer-Encoding must be rejected with 400, got {first_line!r}"

            poll_prov.auth_fail_limit = 3
            for _ in range(3):
                bad_req = urllib.request.Request(
                    f"http://127.0.0.1:{p_port}/api/fleet",
                    headers={"X-Cuttle-Session": "wrong-token-guess"},
                )
                try:
                    urllib.request.urlopen(bad_req, timeout=5.0)
                    raise AssertionError("wrong token must fail")
                except urllib.error.HTTPError as e:
                    assert e.code == 401, e.code
            rl_req = urllib.request.Request(
                f"http://127.0.0.1:{p_port}/api/fleet",
                headers={"X-Cuttle-Session": "wrong-token-guess"},
            )
            try:
                urllib.request.urlopen(rl_req, timeout=5.0)
                raise AssertionError("4th wrong token guess must be rate-limited with 429")
            except urllib.error.HTTPError as e:
                assert e.code == 429, f"Expected 429 after auth_fail_limit, got {e.code}"
                assert e.headers.get("Retry-After") == "60"
        finally:
            p_srv.shutdown()

        # Stage 11b: `load_fleet_config` must reject path-traversal job IDs, duplicate jobs in a plan,
        # zero/bool vcpus, negative boot_stagger_s, empty clients, and must normalize omitted provider ports.
        for label, snippet in (
            ("bad_job_id", '\n[jobs."../escape"]\nrole = "wfe"\n'),
            ("dup_plan_job", '\n[plans.dup]\njobs = ["web", "web"]\nvcpus = 2\n'),
            ("bool_vcpus", '\n[plans.bv]\njobs = ["web"]\nvcpus = true\n'),
            ("zero_vcpus", '\n[plans.zv]\njobs = ["web"]\nvcpus = 0\n'),
        ):
            bad_p = work / f"s11_{label}.toml"
            bad_p.write_text(SELFTEST_CONFIG + snippet, encoding="utf-8")
            try:
                load_fleet_config(bad_p)
                raise AssertionError(f"load_fleet_config must reject {label}")
            except ValueError:
                pass

        omitted_ports_p = work / "s11_omitted_ports.toml"
        omitted_ports_p.write_text(
            '[jobs.web]\nrole = "wfe"\n[plans.basic]\njobs = ["web"]\n[[clients]]\nid = "alpha"\nplan = "basic"\n',
            encoding="utf-8",
        )
        norm_cfg = load_fleet_config(omitted_ports_p)
        assert norm_cfg["provider"]["port"] == 18888
        assert len(triad_specs(norm_cfg, norm_cfg["clients"][0])) == 1

        # Stage 11c: FarmHandler rate-limits wrong non-empty secrets with 429 and drains POST body on 404.
        dummy_farm_http = object.__new__(Farm)
        dummy_farm_http.triads = {}
        dummy_farm_http.load_enabled = False
        dummy_farm_http.auth_fail_limit = 2
        FarmHandler.farm = dummy_farm_http
        FarmHandler.secret = "s" * 48
        f_srv = ThreadingHTTPServer(("127.0.0.1", 0), FarmHandler)
        f_port = f_srv.server_address[1]
        threading.Thread(target=f_srv.serve_forever, daemon=True).start()
        try:
            unk_req = urllib.request.Request(
                f"http://127.0.0.1:{f_port}/api/unknown",
                data=b"payload-to-drain",
                headers={"X-Cuttle-Farm-Secret": FarmHandler.secret},
                method="POST",
            )
            try:
                urllib.request.urlopen(unk_req, timeout=5.0)
                raise AssertionError("unknown Farm POST route must return 404")
            except urllib.error.HTTPError as e:
                assert e.code == 404, e.code
            for _ in range(2):
                try:
                    urllib.request.urlopen(
                        urllib.request.Request(
                            f"http://127.0.0.1:{f_port}/api/farm",
                            headers={"X-Cuttle-Farm-Secret": "x" * 48},
                        ),
                        timeout=5.0,
                    )
                except urllib.error.HTTPError as e:
                    assert e.code == 401, e.code
            try:
                urllib.request.urlopen(
                    urllib.request.Request(
                        f"http://127.0.0.1:{f_port}/api/farm",
                        headers={"X-Cuttle-Farm-Secret": "x" * 48},
                    ),
                    timeout=5.0,
                )
                raise AssertionError("3rd wrong Farm secret must return 429")
            except urllib.error.HTTPError as e:
                assert e.code == 429, f"Expected 429 on FarmHandler, got {e.code}"
        finally:
            f_srv.shutdown()

        # Stage D fleet coordinator hardening tests:
        # 1) synthetic_load defaults to False when omitted from [provider]:
        assert norm_cfg["provider"].get("synthetic_load", False) is False
        dummy_farm_def = object.__new__(Farm)
        dummy_farm_def.load_enabled = bool(norm_cfg["provider"].get("synthetic_load", False))
        # Verify Farm.__init__ default via a minimal no-boot check on load_fleet_config:
        for bad_mem_label, bad_mem_val in (("zero_mem", '"0M"'), ("huge_mem", '"8192M"'), ("bad_mem", '"xyz"')):
            bm_p = work / f"sd_{bad_mem_label}.toml"
            bm_p.write_text(
                SELFTEST_CONFIG + f'\n[plans.badm]\njobs = ["web"]\nmemory = {bad_mem_val}\n',
                encoding="utf-8",
            )
            try:
                load_fleet_config(bm_p)
                raise AssertionError(f"load_fleet_config must reject {bad_mem_label}={bad_mem_val}")
            except ValueError:
                pass

        # 2) POST /api/c/<id>/load on a stopped farm returns 503 cleanly (never crashes with ConnectionRefusedError),
        #    and stale process identity in _poll_single_farm does not clobber a newer process!
        sd_prov_dir = work / "sd_prov_state"
        sd_prov_cfg_p = work / "sd_prov.toml"
        sd_prov_cfg_p.write_text(SELFTEST_CONFIG, encoding="utf-8")
        os.environ[FLEET_DIR_ENV] = str(sd_prov_dir)
        sd_prov = Provider(load_fleet_config(sd_prov_cfg_p), sd_prov_cfg_p)
        assert "alpha" in getattr(sd_prov, "client_locks", {}), "Provider must maintain per-client locks"
        ProviderHandler.provider = sd_prov
        sd_srv = ThreadingHTTPServer(("127.0.0.1", 0), ProviderHandler)
        sd_port = sd_srv.server_address[1]
        threading.Thread(target=sd_srv.serve_forever, daemon=True).start()
        try:
            stopped_load_req = urllib.request.Request(
                f"http://127.0.0.1:{sd_port}/api/c/alpha/load",
                data=b"",
                headers={"X-Cuttle-Session": sd_prov.provider_token},
                method="POST",
            )
            try:
                urllib.request.urlopen(stopped_load_req, timeout=5.0)
                raise AssertionError("POST /api/c/alpha/load on stopped farm must return 503")
            except urllib.error.HTTPError as e:
                assert e.code == 503, f"expected 503 on stopped farm /load, got {e.code}"
        finally:
            sd_srv.shutdown()

        # 3) Idempotent single-entry Farm.shutdown():
        shut_calls = {"n": 0}
        idem_farm = object.__new__(Farm)
        idem_farm.running = True
        idem_farm.triads = {
            "sql": type("_C", (), {"shutdown": staticmethod(lambda: shut_calls.__setitem__("n", shut_calls["n"] + 1))})()
        }
        idem_farm.shutdown()
        idem_farm.shutdown()
        assert shut_calls["n"] == 1, f"Farm.shutdown() must be idempotent single-entry, called {shut_calls['n']} times"

        # Track E: Fleet enterprise RBAC, tenant-scoped /metrics, /api/audit, token lifecycle
        # (create/rotate/revoke/lockout/HMAC-tamper fail-closed), parser edge cases, and TLS/mTLS listener.
        te_dir = work / "track_e_fleet_state"
        te_cfg_p = work / "track_e_fleet.toml"
        te_cfg_p.write_text(SELFTEST_CONFIG, encoding="utf-8")
        os.environ[FLEET_DIR_ENV] = str(te_dir)
        te_prov = Provider(load_fleet_config(te_cfg_p), te_cfg_p)
        te_prov.auth_fail_limit = 500
        ProviderHandler.provider = te_prov
        te_srv = ThreadingHTTPServer(("127.0.0.1", 0), ProviderHandler)
        te_port = te_srv.server_address[1]
        threading.Thread(target=te_srv.serve_forever, daemon=True).start()

        def _fcall(method, path, token=None, body=None, headers=None):
            hdrs = dict(headers or {})
            if token is not None:
                hdrs["X-Cuttle-Session"] = token
            req = urllib.request.Request(
                f"http://127.0.0.1:{te_port}{path}",
                data=body,
                headers=hdrs,
                method=method,
            )
            try:
                with urllib.request.urlopen(req, timeout=20.0) as r:
                    return r.status, r.read(), dict(r.headers)
            except urllib.error.HTTPError as e:
                return e.code, e.read(), dict(e.headers)

        try:
            p_tok = te_prov.provider_token
            a_tok = te_prov.client_tokens["alpha"]
            assert a_tok is not None

            # 1. Unauthenticated / wrong / non-ASCII tokens refused with 401 on every endpoint:
            for verb, ep, ep_body in (
                ("GET", "/metrics", None),
                ("GET", "/api/audit", None),
                ("GET", "/api/auth/tokens", None),
                ("POST", "/api/auth/tokens", b'{"username":"x","role":"readonly"}'),
                ("POST", "/api/auth/rotate", b"{}"),
                ("DELETE", "/api/auth/tokens/tok_deadbeef00000000", None),
                ("GET", "/api/fleet", None),
                ("POST", "/api/whoami", b""),
            ):
                for bad_tok in (None, "bad-token", "é" * 16):
                    st, _, _ = _fcall(verb, ep, token=bad_tok, body=ep_body)
                    assert st == 401, f"fleet {verb} {ep} (tok={bad_tok!r}) expected 401, got {st}"

            # 2. Provider admin creates operator, auditor, readonly, and client-scoped alpha readonly users:
            role_toks = {}
            role_tids = {}
            for uname, urole, uclient in (
                ("fleet_op", "operator", None),
                ("fleet_aud", "auditor", None),
                ("fleet_ro", "readonly", None),
                ("alpha_ro", "readonly", "alpha"),
            ):
                payload = {"username": uname, "role": urole}
                if uclient:
                    payload["client"] = uclient
                st, raw, _ = _fcall("POST", "/api/auth/tokens", token=p_tok, body=json.dumps(payload).encode("utf-8"))
                assert st == 201, f"create fleet user {uname} failed: {st} {raw!r}"
                j = json.loads(raw.decode("utf-8"))
                role_toks[uname] = j["token"]
                role_tids[uname] = j["token_meta"]["token_id"]

            # Verify /api/whoami returns actual user, role, scope, and client:
            st, raw, _ = _fcall("POST", "/api/whoami", token=p_tok, body=b"")
            w_p = json.loads(raw.decode("utf-8"))
            assert st == 200 and w_p["scope"] == "provider" and w_p["role"] == "admin" and w_p["user"] == "bootstrap-provider"
            st, raw, _ = _fcall("POST", "/api/whoami", token=role_toks["alpha_ro"], body=b"")
            w_a = json.loads(raw.decode("utf-8"))
            assert st == 200 and w_a["scope"] == "client" and w_a["client"] == "alpha" and w_a["role"] == "readonly" and w_a["user"] == "alpha_ro"

            # 3. Insufficient-role & tenant-scope 403 matrix:
            for non_admin_tok in (role_toks["fleet_op"], role_toks["fleet_aud"], role_toks["fleet_ro"], role_toks["alpha_ro"], a_tok):
                assert _fcall("GET", "/api/auth/tokens", token=non_admin_tok)[0] == 403
                assert _fcall("POST", "/api/auth/tokens", token=non_admin_tok, body=b'{"username":"z","role":"readonly"}')[0] == 403
                assert _fcall("DELETE", f"/api/auth/tokens/{role_tids['fleet_ro']}", token=non_admin_tok)[0] == 403
            # /api/audit allowed ONLY for provider admin & provider auditor:
            assert _fcall("GET", "/api/audit", token=role_toks["fleet_op"])[0] == 403
            assert _fcall("GET", "/api/audit", token=role_toks["fleet_ro"])[0] == 403
            assert _fcall("GET", "/api/audit", token=a_tok)[0] == 403
            st_aud, raw_aud, _ = _fcall("GET", "/api/audit?limit=20", token=role_toks["fleet_aud"])
            assert st_aud == 200 and json.loads(raw_aud)["chain_valid"] is True
            assert _fcall("GET", "/api/audit", token=p_tok)[0] == 200

            # Auditor & readonly cannot control farms or invoke mutating proxied triad endpoints:
            for ro_tok in (role_toks["fleet_aud"], role_toks["fleet_ro"], role_toks["alpha_ro"]):
                assert _fcall("POST", "/api/c/alpha/start", token=ro_tok, body=b"")[0] == 403
                assert _fcall("POST", "/api/c/alpha/stop", token=ro_tok, body=b"")[0] == 403
                assert _fcall("POST", "/api/c/alpha/load", token=ro_tok, body=b"")[0] == 403
                assert _fcall("POST", "/api/c/alpha/t/sql/api/morph/1", token=ro_tok, body=b"")[0] == 403
                assert _fcall("POST", "/api/c/alpha/t/sql/api/sql", token=ro_tok, body=b"INSERT INTO kv VALUES ('a','b',1)")[0] == 403
                assert _fcall("GET", "/api/c/alpha/t/sql/api/backup", token=ro_tok)[0] == 403
            # Client-scoped alpha_ro cannot view bravo:
            assert _fcall("GET", "/api/c/bravo/farm", token=role_toks["alpha_ro"])[0] == 403

            # 4. Tenant-scoped Prometheus /metrics:
            st_mp, raw_mp, _ = _fcall("GET", "/metrics", token=role_toks["fleet_ro"])
            txt_mp = raw_mp.decode("utf-8")
            assert st_mp == 200 and 'client="alpha"' in txt_mp and 'client="bravo"' in txt_mp
            assert "cuttle_fleet_rbac_denied_total" in txt_mp and "cuttle_fleet_audit_chain_valid 1" in txt_mp
            st_ma, raw_ma, _ = _fcall("GET", "/metrics", token=role_toks["alpha_ro"])
            txt_ma = raw_ma.decode("utf-8")
            assert st_ma == 200 and 'client="alpha"' in txt_ma and 'client="bravo"' not in txt_ma
            assert "cuttle_fleet_managed_users" not in txt_ma, "client-scoped /metrics must not leak provider-wide user count"

            # 5. Token rotation, revocation, lockout + unlock, parser edge cases:
            old_ro = role_toks["fleet_ro"]
            st_rot, raw_rot, _ = _fcall("POST", "/api/auth/rotate", token=old_ro, body=b"{}")
            assert st_rot == 200
            rot_j = json.loads(raw_rot.decode("utf-8"))
            new_ro = rot_j["token"]
            new_ro_tid = rot_j["token_meta"]["token_id"]
            assert _fcall("GET", "/api/fleet", token=old_ro)[0] == 401
            assert _fcall("GET", "/api/fleet", token=new_ro)[0] == 200
            assert _fcall("DELETE", f"/api/auth/tokens/{new_ro_tid}", token=p_tok)[0] == 200
            assert _fcall("GET", "/api/fleet", token=new_ro)[0] == 401

            # Lockout on fleet_op after max_failed_attempts wrong token secrets + admin unlock:
            op_tid = role_tids["fleet_op"]
            for _ in range(te_prov.auth_store.max_failed_attempts - 1):
                assert _fcall("GET", "/api/fleet", token=f"cttl_{op_tid}." + ("0" * 48))[0] == 401
            st_lk, _, hdr_lk = _fcall("GET", "/api/fleet", token=f"cttl_{op_tid}." + ("0" * 48))
            assert st_lk == 429 and "Retry-After" in hdr_lk
            assert _fcall("GET", "/api/fleet", token=role_toks["fleet_op"])[0] == 429
            assert _fcall("POST", "/api/auth/tokens", token=p_tok, body=b'{"action":"unlock","username":"fleet_op"}')[0] == 200
            assert _fcall("GET", "/api/fleet", token=role_toks["fleet_op"])[0] == 200

            # Parser edge cases (empty, malformed, oversized JSON -> 413, control chars, unknown/non-string client scope, bad limit/tid):
            assert _fcall("POST", "/api/auth/tokens", token=p_tok, body=b"")[0] == 400
            assert _fcall("POST", "/api/auth/tokens", token=p_tok, body=b"{bad")[0] == 400
            assert _fcall("POST", "/api/auth/tokens", token=p_tok, body=b'{"username":"x\x08y","role":"readonly"}')[0] == 400
            assert _fcall("POST", "/api/auth/tokens", token=p_tok, body=b'{"username":"ok1","role":"readonly","client":"ghost"}')[0] == 400
            assert _fcall("POST", "/api/auth/tokens", token=p_tok, body=b'{"username":"ok2","role":"readonly","client":["alpha"]}')[0] == 400
            assert _fcall("POST", "/api/auth/tokens", token=p_tok, body=b'{"username":"ok3","role":"readonly","client":123}')[0] == 400
            big_json = b'{"username":"u","role":"readonly","pad":"' + (b"x" * (cpa.MAX_JSON_BODY_BYTES + 100)) + b'"}'
            assert _fcall("POST", "/api/auth/tokens", token=p_tok, body=big_json)[0] == 413
            assert _fcall("GET", "/api/audit?limit=0", token=p_tok)[0] == 400
            assert _fcall("GET", "/api/audit?limit=501", token=p_tok)[0] == 400
            assert _fcall("DELETE", "/api/auth/tokens/..%2Fbad", token=p_tok)[0] == 400

            # Malformed /api/c/<id>/t/... routes must fail closed with 404 before calling farm_request:
            farm_req_calls = []
            orig_farm_req = te_prov.farm_request
            te_prov.farm_request = lambda *a, **kw: (farm_req_calls.append((a, kw)), (200, "application/json", b"{}"))[1]
            te_prov.status["alpha"] = "running"
            try:
                for bad_t_path in ("/api/c/alpha/t/", "/api/c/alpha/t/BAD_JOB/api/triad", "/api/c/alpha/t/sql"):
                    assert _fcall("GET", bad_t_path, token=role_toks["fleet_aud"])[0] == 404, bad_t_path
                    assert _fcall("POST", bad_t_path, token=p_tok, body=b"")[0] == 404, bad_t_path
                assert farm_req_calls == [], f"malformed /t/ routes must never call farm_request: {farm_req_calls}"
            finally:
                te_prov.farm_request = orig_farm_req
                te_prov.status["alpha"] = "stopped"

            # FarmHandler.do_DELETE: unauthenticated -> 401, unknown triad -> 404, forwarded RBAC -> 403/200:
            fd_triad = tc.TriadController(
                show_gui=False,
                spec=tc.TriadSpec(
                    name="farm-del-test",
                    state_dir=te_dir / "farm_del_triad",
                    master_key_path=te_dir / "farm_del_key.bin",
                    write_operator_token=False,
                ),
                unit_test=True,
            )
            fd_triad.shutdown()
            _, fd_tmeta, _ = fd_triad.auth_store.create_user("sub_u", "readonly")
            fd_farm = object.__new__(Farm)
            fd_farm.triads = {"sql": fd_triad}
            fd_farm.load_enabled = False
            fd_farm.auth_fail_limit = 50
            prev_ff, prev_fs = getattr(FarmHandler, "farm", None), getattr(FarmHandler, "secret", "")
            FarmHandler.farm = fd_farm
            FarmHandler.secret = "f" * 48
            fd_srv = ThreadingHTTPServer(("127.0.0.1", 0), FarmHandler)
            fd_port = fd_srv.server_address[1]
            threading.Thread(target=fd_srv.serve_forever, daemon=True).start()
            try:
                def _del_farm(path, hdrs):
                    req = urllib.request.Request(f"http://127.0.0.1:{fd_port}{path}", headers=hdrs, method="DELETE")
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as r:
                            return r.status
                    except urllib.error.HTTPError as e:
                        return e.code

                tok_path = f"/api/t/sql/api/auth/tokens/{fd_tmeta['token_id']}"
                assert _del_farm(tok_path, {}) == 401, "unauthenticated FarmHandler DELETE must return 401"
                assert _del_farm(tok_path, {"X-Cuttle-Farm-Secret": "0" * 48}) == 401
                assert _del_farm("/api/t/unknown/api/auth/tokens/tok_deadbeef00000000", {"X-Cuttle-Farm-Secret": FarmHandler.secret}) == 404
                assert _del_farm(tok_path, {"X-Cuttle-Farm-Secret": FarmHandler.secret, "X-Cuttle-Forwarded-Role": "readonly"}) == 403
                assert _del_farm(tok_path, {"X-Cuttle-Farm-Secret": FarmHandler.secret, "X-Cuttle-Forwarded-Role": "admin"}) == 200
                assert _del_farm("/api/t/sql/api/auth/tokens/tok_0000000000000000", {"X-Cuttle-Farm-Secret": FarmHandler.secret, "X-Cuttle-Forwarded-Role": "admin"}) == 404
            finally:
                fd_srv.shutdown()
                fd_srv.server_close()
                FarmHandler.farm = prev_ff
                FarmHandler.secret = prev_fs

            # 6. Tampered operators.json fails closed & tampered audit_log.jsonl fails verify_audit_chain:
            raw_ops = json.loads((te_dir / "operators.json").read_text(encoding="utf-8"))
            raw_ops["users"]["alpha_ro"]["role"] = "admin"
            bad_ops = te_dir / "bad_operators.json"
            bad_ops.write_text(json.dumps(raw_ops), encoding="utf-8")
            try:
                cpa.OperatorStore(bad_ops, te_prov.provider_master_key)
                raise AssertionError("tampered fleet operators.json must raise ValueError")
            except ValueError as e:
                assert "OPERATORS_TAMPERED" in str(e), e

            ok_c, cnt_c, _ = cpa.verify_audit_chain(te_dir / "audit_log.jsonl")
            assert ok_c is True and cnt_c >= 15
            bad_aud = te_dir / "bad_audit.jsonl"
            aud_lines = (te_dir / "audit_log.jsonl").read_text(encoding="utf-8").splitlines()
            tampered_first = json.loads(aud_lines[0])
            tampered_first["status"] = 999
            bad_aud.write_text(
                "\n".join([json.dumps(tampered_first, sort_keys=True, separators=(",", ":"))] + aud_lines[1:]) + "\n",
                encoding="utf-8",
            )
            assert cpa.verify_audit_chain(bad_aud)[0] is False

            # 7. Localhost HTTPS/TLS 1.3 + mTLS listener test on ProviderHandler:
            f_cert = te_dir / "fleet_srv.crt"
            f_key = te_dir / "fleet_srv.key"
            cpa.generate_ephemeral_test_cert_and_key(f_cert, f_key)
            ftls_srv = ThreadingHTTPServer(("127.0.0.1", 0), ProviderHandler)
            cpa.wrap_http_server_tls(ftls_srv, f_cert, f_key, client_ca_path=f_cert)
            ftls_port = ftls_srv.server_address[1]
            threading.Thread(target=ftls_srv.serve_forever, daemon=True).start()
            try:
                fctx = ssl.create_default_context(cafile=str(f_cert))
                fctx.minimum_version = ssl.TLSVersion.TLSv1_2
                fctx.load_cert_chain(certfile=str(f_cert), keyfile=str(f_key))
                req_tls = urllib.request.Request(
                    f"https://127.0.0.1:{ftls_port}/metrics",
                    headers={"X-Cuttle-Session": p_tok},
                )
                with urllib.request.urlopen(req_tls, context=fctx, timeout=5.0) as r_tls:
                    assert r_tls.status == 200 and b"cuttle_fleet_clients_total 2" in r_tls.read()
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{ftls_port}/metrics", timeout=3.0)
                    raise AssertionError("plaintext HTTP to TLS fleet listener must fail")
                except Exception:
                    pass
            finally:
                ftls_srv.shutdown()
                ftls_srv.server_close()
        finally:
            te_srv.shutdown()
            te_srv.server_close()
    finally:
        if old_fleet_env2 is None:
            os.environ.pop(FLEET_DIR_ENV, None)
        else:
            os.environ[FLEET_DIR_ENV] = old_fleet_env2
        if old_whpx_env2 is None:
            os.environ.pop("CUTTLE_WHPX_AVAILABLE", None)
        else:
            os.environ["CUTTLE_WHPX_AVAILABLE"] = old_whpx_env2


def run_self_test() -> int:
    import shutil
    import socket
    import tempfile

    tc.IMAGES_DIR.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="cuttle_fleet_selftest_", dir=str(tc.IMAGES_DIR)))
    run_fleet_unit_tests(work)
    cfg_path = work / "fleet.toml"
    cfg_path.write_text(SELFTEST_CONFIG, encoding="utf-8")
    os.environ[FLEET_DIR_ENV] = str(work / "state")
    cfg = load_fleet_config(cfg_path)
    provider = Provider(cfg, cfg_path)
    ProviderHandler.provider = provider
    server = ThreadingHTTPServer(("127.0.0.1", 0), ProviderHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=provider.poll_loop, daemon=True).start()

    def call(method, path, token=None, body=b"", headers=None):
        h = dict(headers or {})
        if token:
            h["X-Cuttle-Session"] = token
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body if method == "POST" else None, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=60.0) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else raw.decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, raw.decode("utf-8", "replace")

    P = provider.provider_token
    A = provider.client_tokens["alpha"]
    B = provider.client_tokens["bravo"]
    ok = False
    try:
        print("=== FLEET SELF-TEST: booting 2 client farms (alpha=pro, bravo=basic) ===", flush=True)
        for cid in provider.clients:
            provider.start_farm(cid)
        deadline = time.time() + 300
        while time.time() < deadline and not all(provider.status[c] == "running" for c in provider.clients):
            if any(provider.status[c] == "error" for c in provider.clients):
                raise AssertionError(f"farm failed to boot: {provider.status}; see {work}/state/<client>/farm.log")
            time.sleep(2.0)
        assert all(provider.status[c] == "running" for c in provider.clients), f"farms not running: {provider.status}"
        print("farms running", flush=True)

        # 1. Authentication (#17, #22): every provider and farm endpoint across every role refuses
        #    {no token, wrong token, non-ASCII token} with 401.
        provider_endpoints = [
            ("GET", "/api/fleet"),
            ("POST", "/api/whoami"),
            ("GET", "/api/c/alpha/farm"),
            ("POST", "/api/c/alpha/start"),
            ("POST", "/api/c/alpha/stop"),
            ("POST", "/api/c/alpha/load"),
        ]
        triad_subpaths = [
            ("GET", "/api/triad"),
            ("GET", "/api/backup"),
            ("GET", "/sql?SELECT+*+FROM+kv"),
            ("POST", "/sql"),
            ("POST", "/api/sql"),
            ("POST", "/api/sh"),
            ("POST", "/api/app"),
            ("POST", "/api/vault"),
            ("POST", "/api/guard"),
            ("POST", "/api/cron"),
            ("POST", "/api/whoami"),
            ("POST", "/api/morph/1"),
            ("POST", "/api/tamper/1"),
            ("POST", "/api/rolling_wave"),
            ("POST", "/api/toggle_auto"),
        ]
        for job in ("web", "sql", "index", "cron"):
            for m_verb, sub in triad_subpaths:
                provider_endpoints.append((m_verb, f"/api/c/alpha/t/{job}{sub}"))

        for method, path in provider_endpoints:
            for bad_tok in (None, "0" * 32, "é" * 32):
                code, _ = call(method, path, token=bad_tok)
                assert code == 401, f"provider {method} {path} (token={bad_tok!r}) must be 401, got {code}"

        farm_endpoints = [
            ("GET", "/api/farm"),
            ("POST", "/api/load"),
            ("POST", "/api/shutdown"),
        ]
        for job in ("web", "sql", "index", "cron"):
            for m_verb, sub in triad_subpaths:
                farm_endpoints.append((m_verb, f"/api/t/{job}{sub}"))

        alpha_farm_port = provider.farm_port("alpha")
        for method, path in farm_endpoints:
            for hdrs in ({}, {"X-Cuttle-Farm-Secret": "0" * 48}, {"X-Cuttle-Farm-Secret": "é" * 48}, {"X-Cuttle-Session": P}):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{alpha_farm_port}{path}",
                    data=b"" if method == "POST" else None,
                    headers=hdrs,
                    method=method,
                )
                try:
                    urllib.request.urlopen(req, timeout=5.0)
                    raise AssertionError(f"farm {method} {path} must refuse headers {list(hdrs)}")
                except urllib.error.HTTPError as e:
                    assert e.code == 401, f"farm {method} {path} expected 401, got {e.code}"

        # #22 / R13: Content-Length validation on ProviderHandler and FarmHandler (enforced even before auth)
        for target_port, target_path in ((port, "/api/whoami"), (alpha_farm_port, "/api/load")):
            for bad_cl, expected_code in (("-5", 400), ("notanumber", 400), (str(tc.MAX_HTTP_BODY_BYTES + 1024), 413)):
                with socket.create_connection(("127.0.0.1", target_port), timeout=5.0) as raw_sock:
                    raw_req = (
                        f"POST {target_path} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{target_port}\r\n"
                        f"Content-Length: {bad_cl}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    raw_sock.sendall(raw_req)
                    raw_resp = raw_sock.recv(4096).decode("utf-8", errors="replace")
                assert f"HTTP/1.0 {expected_code}" in raw_resp or f"HTTP/1.1 {expected_code}" in raw_resp, (
                    f"Expected {expected_code} for Content-Length {bad_cl} on port {target_port}, got: {raw_resp[:120]!r}"
                )
        print("auth: all provider & farm endpoints across all 4 roles refused unauthenticated/bad/non-ASCII tokens", flush=True)

        # 2. Scopes: the provider sees both clients; a client sees only itself and nothing provider-only.
        code, me = call("POST", "/api/whoami", P)
        assert code == 200 and me["scope"] == "provider", me
        code, me = call("POST", "/api/whoami", A)
        assert code == 200 and me["scope"] == "client" and me["client"] == "alpha", me
        code, fl = call("GET", "/api/fleet", P)
        assert code == 200 and {c["id"] for c in fl["clients"]} == {"alpha", "bravo"}, fl
        code, fl = call("GET", "/api/fleet", A)
        assert code == 200 and [c["id"] for c in fl["clients"]] == ["alpha"], fl
        for method, path in (("GET", "/api/c/bravo/farm"), ("GET", "/api/c/bravo/t/sql/api/triad"),
                             ("POST", "/api/c/bravo/t/sql/api/sql"), ("POST", "/api/c/bravo/t/sql/api/morph/1")):
            code, _ = call(method, path, A, b"SELECT * FROM kv")
            assert code == 403, f"client alpha -> {path} must be 403, got {code}"
        # #32.5: Client token querying a non-existent client ID gets 403 (cannot enumerate client IDs),
        # while provider token gets 404.
        code, _ = call("GET", "/api/c/nonexistent/farm", A)
        assert code == 403, f"client token querying nonexistent client must get 403, got {code}"
        code, _ = call("GET", "/api/c/nonexistent/farm", P)
        assert code == 404, f"provider token querying nonexistent client must get 404, got {code}"
        for path in ("/api/c/alpha/stop", "/api/c/alpha/start", "/api/c/alpha/load"):
            code, _ = call("POST", path, A)
            assert code == 403, f"client token on provider-only {path} must be 403, got {code}"
        print("scopes: provider sees all; client alpha is confined to its own farm (403 on other/unknown clients)", flush=True)

        # 2b. Network isolation (#16): farm VMs do not forward node HTTP/HTTPS ports on host loopback.
        for vm_port in (21101, 21151, 21001, 21051):
            try:
                with socket.create_connection(("127.0.0.1", vm_port), timeout=1.0):
                    raise AssertionError(f"Fleet VM port {vm_port} must not be forwarded on host loopback")
            except OSError:
                pass
        print("isolation: fleet VM node ports are not forwarded on host loopback", flush=True)

        # 3. Kernel roles are applied per job.
        expect = {("alpha", "web"): "wfe", ("alpha", "sql"): "sql", ("alpha", "index"): "sql",
                  ("alpha", "cron"): "full", ("bravo", "web"): "wfe", ("bravo", "sql"): "sql"}
        for (cid, job), role in expect.items():
            code, r = call("POST", f"/api/c/{cid}/t/{job}/api/sh", P, b"service status")
            assert code == 200, (cid, job, r)
            for name, out in r["per_node"].items():
                assert f"role={role}" in out, f"{cid}/{job} {name}: expected role={role}:\n{out}"
        code, wt = call("GET", "/api/c/alpha/t/web/api/triad", P)
        assert "SERVED CONTENT VERIFIED" in wt["quorum_status"], wt["quorum_status"]
        print("roles: web=wfe, sql=sql, index=sql, cron=full on every node", flush=True)

        # 3b. Every Triad runs on the accelerator the fleet setting resolves to on this host.
        #     Under "auto", a Triad starts on whpx if available and may fall back to tcg if WHPX
        #     produced no guest serial output (#14).
        setting = provider.accel_setting
        allowed_accels = {"whpx", "tcg"} if setting == "auto" else {setting}
        observed_accels = {}
        for cid in ("alpha", "bravo"):
            code, fm = call("GET", f"/api/c/{cid}/farm", P)
            accels = {t["job"]: t["accel"] for t in fm["farm"]["triads"]}
            observed_accels[cid] = accels
            assert set(accels.values()).issubset(allowed_accels), (
                f"{cid}: expected every Triad in {allowed_accels}: {accels}"
            )
        print(f"accelerator: every Triad runs on {observed_accels} (setting {setting})", flush=True)

        # 4. Data isolation: a row written to alpha's SQL Triad never appears in bravo's.
        code, r = call("POST", "/api/c/alpha/t/sql/api/sql", A, b"INSERT INTO kv VALUES ('isolation.probe', 'alpha-only', 1)")
        assert code == 200 and r["ok"], r
        code, ra = call("POST", "/api/c/alpha/t/sql/api/sql", A, b"SELECT * FROM kv")
        code, rb = call("POST", "/api/c/bravo/t/sql/api/sql", B, b"SELECT * FROM kv")
        assert "alpha-only" in ra["output"], ra
        assert "alpha-only" not in rb["output"] and all("alpha-only" not in v for v in rb["per_node"].values()), rb
        print("isolation: alpha's write is invisible to bravo", flush=True)

        # 5. Key isolation (#8): separate master keys, no device key shared across clients or jobs,
        #    and no unused operator_token.txt written in farm Triad directories.
        sd = work / "state"
        assert (sd / "alpha" / "master_key.bin").read_bytes() != (sd / "bravo" / "master_key.bin").read_bytes()
        dev_keys = [p.read_bytes() for p in sd.glob("*/*/node*/device_key_node*.bin")]
        assert len(dev_keys) == 18 and len(set(dev_keys)) == 18, f"expected 18 distinct device keys, got {len(set(dev_keys))}/{len(dev_keys)}"
        assert list(sd.glob("*/*/operator_token.txt")) == [], "farm Triads must not write unused operator_token.txt"
        print("keys: distinct master keys per client, 18 distinct node device keys, no unused operator_token.txt", flush=True)

        # 6. Index Triad provisioned through the WAL on every node, and multi-table heal (#3)
        #    drops and rebuilds both `kv` and `idx` without duplicate rows or a second ALERT.
        code, r = call("POST", "/api/c/alpha/t/index/api/sql", P, b"SELECT * FROM idx")
        assert code == 200 and all("cuttle|doc-1" in v for v in r["per_node"].values()), r
        idx_before_morphs = call("GET", "/api/c/alpha/t/index/api/triad", P)[1]["nodes"][1]["morph_count"]
        code, _ = call("POST", "/api/c/alpha/t/index/api/tamper/2", P)
        assert code == 200
        deadline = time.time() + 90
        while time.time() < deadline:
            t_idx = call("GET", "/api/c/alpha/t/index/api/triad", P)[1]
            if t_idx["nodes"][1]["state"] == "ONLINE" and t_idx["nodes"][1]["morph_count"] > idx_before_morphs:
                break
            time.sleep(1.0)
        code, r_idx = call("POST", "/api/c/alpha/t/index/api/sql", P, b"SELECT * FROM idx")
        assert code == 200 and r_idx["ok"] and "3/3" in r_idx["quorum"], f"index Triad did not converge after heal: {r_idx}"
        idx_outputs = list(r_idx["per_node"].values())
        assert idx_outputs[0] == idx_outputs[1] == idx_outputs[2], f"idx table diverged across nodes after heal: {idx_outputs}"
        assert idx_outputs[1].count("cuttle|doc-1") == 1, f"duplicate row in healed idx table:\n{idx_outputs[1]}"
        print("index: idx table provisioned and healed cleanly across both kv and idx without duplicate rows", flush=True)

        # 7. Cron desired state survives a morph (cron jobs live in node RAM).
        code, r = call("POST", "/api/c/alpha/t/cron/api/cron", P, b"cron add 7 uptime")
        assert code == 200 and r["ok"], r
        ctrl_morphs = lambda: call("GET", "/api/c/alpha/t/cron/api/triad", P)[1]["nodes"][0]["morph_count"]
        before = ctrl_morphs()
        code, _ = call("POST", "/api/c/alpha/t/cron/api/morph/1", P)
        assert code == 200
        deadline = time.time() + 90
        while time.time() < deadline:
            t = call("GET", "/api/c/alpha/t/cron/api/triad", P)[1]
            if t["nodes"][0]["state"] == "ONLINE" and t["nodes"][0]["morph_count"] > before:
                break
            time.sleep(1.0)
        code, r = call("POST", "/api/c/alpha/t/cron/api/sh", P, b"cron list")
        n1 = next(v for k, v in r["per_node"].items() if k.startswith("OS-1"))
        assert 'cmd="uptime"' in n1 and 'cmd="status"' in n1, f"cron jobs not restored after morph:\n{n1}"
        print("cron: desired jobs re-applied after OS-1 morphed", flush=True)

        # 8. The console page is served without credentials, embeds no token, and sets CSP (#18).
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/fleet", timeout=10.0) as resp:
            assert resp.status == 200
            csp = resp.headers.get("Content-Security-Policy", "")
            assert "frame-ancestors 'none'" in csp, f"Missing frame-ancestors in /fleet CSP: {csp}"
            assert resp.headers.get("X-Frame-Options") == "DENY"
            page = resp.read().decode("utf-8")
        assert "Cuttle Triad Console" in page
        assert all(t not in page for t in (P, A, B)), "console page must not embed tokens"
        print("console: /fleet served with CSP headers, no tokens embedded", flush=True)

        print("=== FLEET SELF-TEST PASSED ===", flush=True)
        ok = True
    finally:
        provider.shutdown()
        server.shutdown()
        if ok:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print(f"(state kept for inspection: {work})", flush=True)
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="Cuttle fleet provider / client farm")
    ap.add_argument("mode", nargs="?", default="provider", choices=("provider", "farm"))
    ap.add_argument("--client", help="client id (farm mode)")
    ap.add_argument("--config", default=str(FLEET_CONFIG), help="fleet config (provider mode)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--unit-test", action="store_true")
    ap.add_argument("--print-token", action="store_true", help="display provider token on stdout")
    ap.add_argument("--accel", choices=tc.ACCELERATORS, help="override every plan's QEMU accelerator")
    ap.add_argument("--tls-cert", type=Path, default=None, help="PEM certificate file to enable HTTPS/TLS listener")
    ap.add_argument("--tls-key", type=Path, default=None, help="PEM private key file paired with --tls-cert")
    ap.add_argument("--tls-client-ca", type=Path, default=None, help="Optional PEM CA bundle for mTLS client certificates")
    ap.add_argument("--add-user", type=str, default=None, help="Create an RBAC user in fleet operators.json and exit")
    ap.add_argument("--role", choices=cpa.VALID_ROLES, default="operator", help="RBAC role for --add-user")
    ap.add_argument("--client-scope", type=str, default=None, help="Optional client ID scope for --add-user")
    ap.add_argument("--ttl", type=float, default=None, help="Optional token TTL in seconds for --add-user / --rotate-token")
    ap.add_argument("--rotate-token", type=str, default=None, help="Rotate a managed token_id in fleet operators.json and exit")
    ap.add_argument("--revoke-token", type=str, default=None, help="Revoke a managed token_id in fleet operators.json and exit")
    args = ap.parse_args()
    if bool(args.tls_cert) != bool(args.tls_key):
        ap.error("--tls-cert and --tls-key must be provided together")
    if args.tls_client_ca is not None and not args.tls_cert:
        ap.error("--tls-client-ca requires --tls-cert and --tls-key")
    if args.accel:
        os.environ["CUTTLE_ACCEL"] = args.accel  # read by triad_specs; inherited by farm processes
    if args.unit_test:
        import shutil
        import tempfile

        tc.IMAGES_DIR.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="cuttle_fleet_unittest_", dir=str(tc.IMAGES_DIR)))
        try:
            run_fleet_unit_tests(work)
            print("FLEET UNIT TESTS PASSED", flush=True)
            sys.exit(0)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    if args.add_user is not None or args.rotate_token is not None or args.revoke_token is not None:
        fd = fleet_dir()
        fd.mkdir(parents=True, exist_ok=True)
        key_bytes = load_or_create_secret(fd / "provider_master_key.bin", 32, binary=True)
        store = cpa.OperatorStore(
            fd / "operators.json",
            key_bytes,
            restrict_fn=tc.restrict_file_permissions,
        )
        audit = cpa.HashChainedAuditLog(
            fd / "audit_log.jsonl",
            restrict_fn=tc.restrict_file_permissions,
        )
        if args.add_user is not None:
            u_meta, t_meta, plaintext = store.create_user(
                args.add_user, args.role, scope=args.client_scope, ttl_s=args.ttl
            )
            audit.record(
                actor="cli-admin",
                role="admin",
                remote_ip="local",
                method="CLI",
                path="--add-user",
                status=201,
                outcome="allow",
                detail=f"user={u_meta['username']} role={u_meta['role']} scope={u_meta['scope']} tid={t_meta['token_id']}",
            )
            print(
                f"CREATED user={u_meta['username']} role={u_meta['role']} scope={u_meta['scope']} token_id={t_meta['token_id']}\n"
                f"TOKEN (shown once): {plaintext}",
                flush=True,
            )
            sys.exit(0)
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
            sys.exit(0)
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
        sys.exit(0)
    if args.self_test:
        sys.exit(run_self_test())
    if args.mode == "farm":
        if not args.client:
            ap.error("farm mode needs --client")
        run_farm(args.client)
    else:
        run_provider(
            Path(args.config),
            print_token=args.print_token,
            tls_cert=args.tls_cert,
            tls_key=args.tls_key,
            tls_client_ca=args.tls_client_ca,
        )


if __name__ == "__main__":
    main()
