# Claude Recommendations

Round of 2026-11-16. The user asked two things: whether the OS itself is at enterprise level next to Linux or Windows, and to fix what is easy to fix. I worked alone this round (no review passes), so everything below I read or ran myself.

The short answers:

- **Enterprise level, feature for feature: no.** Section "Foundation gaps" says where it stands and what is missing, in order.
- **The builder closed almost everything from last round.** Every test named in the 42 status lines exists, and the suite passes.
- **I found and fixed two crash-recovery defects in this round's new code**, both in the path a real deployment would take, and both invisible to the tests as they were written. Details in "What I changed".
- **The TPM anchoring has two design problems left** (High 1 and 2), and it has still never run against a TPM.

**Commits reviewed:** `8576cec..d574c6d` (18 commits, 101 files, 16,329 lines added, 3,077 removed).

I did not read all of it. What I read in full:

- The TPM-anchored boot and commit paths and the state-disk selection in `target_enterprise/src/state_store.rs`.
- The kernel's use of them: `shell_store_boot`, `persist_shell_to_ahci` and `persist_shell_if_changed` in `banners_compose.rs`, and `StorageDisk::state_disk` in `hw_storage_drivers.rs`.
- The `/triad/rpc` handler in `lived_net.rs` and `OsShell::exec_triad_rpc`.
- The Stage 1 hardening commit (`1aea120`) and the non-test changes to `paged_store.rs`.
- Every line added outside tests in `target_enterprise` and the kernel that discards a result or substitutes a default value (118 lines, found by script), in context wherever it touched keys, storage or privileges.

"Not reviewed this round" at the end lists the rest. Line numbers are from `d574c6d`; for `state_store.rs`, which I changed, I name the function.

## Test status

Host: the user's Windows 11 machine; pinned `nightly-2026-10-22` for the kernel; QEMU under TCG.

**Builder's code as committed** (`d574c6d`, this checkout, before my changes):
- `cargo test --workspace --no-fail-fast`: **exit 0; 4,765 passed, 23 ignored** by cargo's own counts, in about 25 minutes (75 last round). The count includes the verifier's nested release run of `target_enterprise`, whose one deliberate failing probe (`watchdog::stage8_verifier_gate_probe::must_run_in_verifier`) appears in the log of a passing run.
- `git status` was empty before and after the run. Last round this run rewrote two source files.

**With my changes** (this checkout, all four required checks run after the last source edit):
- `cargo test --workspace --no-fail-fast`: **exit 0; 4,771 passed, 23 ignored.** The six extra are my three new tests, each counted once in the library run and once in the verifier's nested run. `target_enterprise` unit tests alone: 1,983.
- `cargo test -p factory_builder --test qemu_smoke -- --ignored`: **10 reported ok, of which 9 ran.** Passed: BIOS boot, UEFI/OVMF boot, three-seed morph continuity, 4 MiB page store across a reboot, 12 MiB page store with the TLS 1.3 burn-in, NVMe-only persistence, VirtIO-only and pinned multi-disk selection, sector faults (now without the backend pin), tampered seal. The tenth, the swtpm TPM case, returned early: this host's QEMU rejects `-tpmdev` and `swtpm` is not installed (I checked both).
- `(cd target_enterprise_kernel && cargo build --release)`: **passed.**
- `python -c "import ast; ..."` on `tools/triad_controller.py`: **passed.**
- Tree after the run: the five files I changed and this one, with each source and doc diff identical before and after, and nothing untracked.
- `cargo clippy -p target_enterprise --lib --no-deps` (the library half of the README's totality gate): **exit 0**, no denied lint, 197 style warnings, none on lines I added. Run in a separate worktree holding the same changes.

**Not run:** `triad_controller.py --self-test` and `--unit-test`, `cuttle_fleet.py --self-test` (live VMs), a `--prod` kernel build, the kernel half of the clippy gate, and anything on physical hardware or against a TPM.

## Verification of last round's items

"Exists and passes" means the named test is in the tree and its suite passed this round; where I also read the code I say so.

| Item | Builder's status | Verdict |
|---|---|---|
| High 1: test run modifies tracked source | Fixed (`bc9010d`) | **Verified fixed.** The four named tests exist and pass, and the full run left the tree unchanged. I did not re-read the staging code. |
| High 2: TPM rollback floor fail-open, can strand a node | Partly fixed (`c8eea75`) | **Partly fixed.** Read `boot_with_tpm`, `boot_with_present_tpm`, `commit_with_tpm`. The fail-open paths and the 64-step cap are gone, an anchored disk without its TPM is refused, and the kernel now calls the tested library functions. The replacement had a crash-recovery defect (fixed, row 1 below) and has two design problems (High 1, High 2). Still unverified against any TPM (Medium 1). |
| High 3: state disk is whichever backend answers first | Fixed (`6cd5278`) | **Partly fixed, now fixed.** Read `select_state_backend` and `StorageDisk::state_disk`: absent and failed are distinguished, selection is by authenticated store, ambiguity is refused, the choice is logged. It introduced a regression (row 2 below), which I fixed. |
| High 4: full page store halts the node | Fixed (`6cd5278`, `b07638e`) | Exists and passes, including a 16,384-row fill on a 12 MiB disk. Not re-read. |
| High 5: TPM device key not sealed | Partly fixed | **Partly fixed**, as the builder says. See Medium 2 for what the policy does and does not bind. |
| High 6: TCP clock advances per frame | Fixed (`7ed2d27`) | **Verified fixed.** One increment of `ticks` remains, in `tick_tcp_rto_with_replies` (`lived_net.rs:777`). Test exists and passes. |
| High 7: `/triad/rpc` outside the role gate | Fixed (`7ed2d27`) | **Verified fixed.** Read the handler (`lived_net.rs:4133-4293`) and `exec_triad_rpc` (`shell.rs:2021`): explicit `IpcOp::TriadRpc` check, typed refusal, role and power commands denied, SQL mediated per statement. |
| Medium 1–3, 5, 8 | Fixed | Exist and pass. Not re-read. |
| Medium 4, 9: Ring-3 SIMD/FS/GS state, hostile flags, IST stacks | Fixed (`b07638e`) | **Verified by the QEMU boot cases, which pass**: the boot banner's phase 3b (`proc_hw.rs:1472`) runs a Ring-3 program with `NT` set through `SYSCALL` and panics on a leak. |
| Medium 6: device timeouts are loop counts | Fixed (`6cd5278`) | Read `wait_for_dma_completion` (`smp_hw.rs:1061`): the deadline is a TSC value in both phases. The named tests cover the normal path only. |
| Medium 7: VirtIO-blk backend and pin untested | Fixed (`6cd5278`) | **Verified fixed.** `virtio_only_and_pinned_multi_disk_storage_selection_under_qemu` exists and passes under QEMU. |
| Medium 10: RPC replies unauthenticated | Fixed (`7ed2d27`) | Read: accepted and stale-epoch replies are signed. Test exists and passes. |
| Row 10: NVMe/VirtIO not-ready mid-commit | Unverified | Agreed, still unverified under fault. |
| Row 12: bad sector in the boot-counter hint | Unverified | **Verified for an unreadable sector**: `blkdebug_sector_io_faults_...` injects a read error on LBA 1024 and asserts the notice and a normal boot. A failed write or flush there is still untested. |
| Row 13: mistyped backend pin | Fixed (`6cd5278`) | **Verified fixed.** Parser test and QEMU case exist and pass. |
| Row 14: `SYSCALL` with `NT` under QEMU | Fixed (`b07638e`) | Verified, see Medium 4, 9. |
| Row 15: TPM failures silent | Partly fixed | Agreed. Failures are now errors, not warnings; no run against a TPM. |
| Table High 2: live Triad and fleet self-tests | Fixed, "executed and passed" | **Not verified.** I did not re-run them. |
| Table Low: `decide_ab_recovery` test name | Fixed (`6cd5278`) | **Verified fixed.** `durable_seal.rs:1038` exists and passes. |
| Low list (11 items) | Fixed, 2 partly, 1 disputed | Named tests exist and pass. Not re-read. I accept the dispute on the redo journal: it is what makes in-place healing possible. |

---

## What I changed

Nothing is committed. Five files: `target_enterprise/src/state_store.rs`, `target_enterprise/src/proc_vm.rs`, `factory_builder/tests/qemu_smoke.rs`, `README.md`, `docs/runbooks/README.md`, plus this file.

| # | Defect (before) | Fix | Proof |
|---|---|---|---|
| 1 | **A node with a TPM refused its own disk after a power cut during a commit.** `boot_with_present_tpm` reads the commit record, checks its counter against the TPM, runs recovery, and then required recovery to report an identical record. Recovery finishes an interrupted commit by rewriting the record as closed, so the two differed in the `state` field and the boot returned `BootError::Io`. The kernel halts on that with `STORAGE FAULT: state disk unusable at boot`. By then the disk was fully repaired, so the following boot worked; in a Triad the controller would meanwhile have archived and replaced a healthy disk. No test cut power inside a TPM-anchored commit. | The comparison ignores `state`: it is the same commit, the one the boot just checked against the TPM. | `state_store::node_tests::a_power_cut_anywhere_in_a_tpm_anchored_commit_is_recovered_by_the_next_boot`: power cut at every device operation of a commit, rotating three cache-loss models. The next boot must come up holding the old state or the new one, whole; the node must then commit; the boot after that must find that commit. **Before the fix it failed at operation 206** with `Io(DeviceError)`. |
| 2 | **Choosing the state disk refused a disk with one unreadable sector** (regression from `6cd5278`). In the default `auto` mode, `select_state_backend` read both state slots, the commit record and more from every attached disk, and any read error was `ProbeFailed`: `STORAGE REFUSED`, then a halt. This ran before boot, whose recovery repairs exactly that damage from the other slot, and it ran even with a single disk. The QEMU sector-fault case pinned the backend, and a pin skips the selection step, so it never exercised this. | Two parts. With one disk attached there is nothing to choose, so selection returns it and every decision stays with `ShellStore::boot`. With several, a slot or commit record the device cannot read no longer aborts the inspection: the other copy can still authenticate the disk. A disk that nothing authenticates and that cannot be read in full is still refused. | `...one_unreadable_sector_does_not_cost_the_node_its_state_disk`: four damaged sectors (two in the primary slot, one in the shadow slot, the commit record), each as the only disk and next to two blank disks, each followed by a boot that returns the state; both slots unreadable next to a blank disk is still refused. **It fails with either part of the fix removed** (I checked both). The QEMU case `blkdebug_sector_io_faults_heal_from_shadow_and_fail_closed_on_double_slot_eio` now runs **without** the pin and passes. I did not run it unpinned against the unfixed kernel; the host test is the before-and-after evidence. |
| 3 | **A capability mask defaulted to "everything".** The system-call handler saves a shared capability slot, swaps in the process's mask, and puts the saved value back. If the save failed it would have put back `u64::MAX`. The read cannot fail today (the index is always in range). | The fallback is `0`. | None; unreachable. A one-word hardening. |
| 4 | **The README counted a skipped test as passing.** "10 / 10 suites passing" includes the `swtpm` TPM case, which returns early on this host. | The row says 9 of 9 runnable suites pass and that the TPM path is unverified against any TPM. | Checked on this host: QEMU rejects `-tpmdev` and there is no `swtpm`, so the case returns early and cargo reports it `ok`. |

Also added, pinning behaviour I did not change: `...a_page_store_moved_to_a_disk_past_8_mib_is_refused_untouched_not_started_over` (Medium 3).

### Behaviour changes the builder should know about

- **`auto` selection with one disk no longer inspects the disk.** It is selected and logged (`STORAGE_BACKEND OK`) and boot decides. A disk too small for the store is now reported by boot (`STORAGE FAULT: state disk too small for the store`) instead of as a failed probe. The runbook line for `STORAGE_BACKEND OK` says this.
- **With several disks, an authenticated disk with a damaged slot is selected**, where before the node stopped. "Nothing authenticates it and it cannot be read in full" still stops.
- **`inspect_layout_readonly` returns a struct** (`LayoutInspection`) instead of a `Result`; it is private to the module.
- **The sector-fault QEMU case no longer writes `backend_pin.txt`.** Please do not put the pin back: the default configuration is what it must cover.
- The new TPM sweep test takes about 90 seconds in a debug build.

---

## High priority

### 1. The TPM anchor accepts the image from before the last commit, and two interrupted commits strand the node
- **Where:** `commit_anchored_with_present_tpm` (the counter is advanced before `finalize_staged_commit` writes the record that carries it) and the `Active(c_tpm), None` arm of `boot_with_present_tpm` (`min_expected = c_tpm.saturating_sub(1)`), both in `target_enterprise/src/state_store.rs`.
- **Problem (confirmed by reading; the builder's own test asserts the first half as intended behaviour):** because the counter moves first, boot has to accept a disk that is one behind the TPM.
  - A disk restored to its image from before the latest commit looks exactly like that, so it is accepted at any time, not only after a crash.
  - Each commit that advances the counter and then fails to make its record durable (a power cut in that window, or a device error on the commit sector) uses up the single step of slack. After the second one in a row the disk is two behind and boot returns `Rollback`. Only the operator re-anchor token brings the node back.
- **Effect:** `README.md:129` says the node fails closed if the disk trails the counter. It accepts trailing by one, and one commit is the most recent change: a revoked credential, a firewall rule, a row. Separately, a disk whose commit sector is failing is reported as a rollback after two boots instead of as the storage fault it is.
- **Fix:** write the record first, then advance the counter. Stage the shadow slot, write the `IN_FLIGHT` record carrying `counter + 1`, advance the TPM, install, close. At boot accept a record equal to the TPM, or one ahead (then advance the TPM to match before serving); refuse any record behind it. Nothing an interrupted commit leaves behind then widens a gap, and no older image is accepted. The first anchoring, where the counter's first value cannot be predicted, can keep today's order. Tests: extend the sweep in row 1 to cut power in two consecutive commits; assert that the previous image is refused straight after a commit.

### 2. Every commit writes TPM NV memory, and any TPM answer except success halts the node
- **Where:** `nv_increment_counter` (`target_enterprise/src/tpm.rs:1629`), called once per commit; `TPM_NV_COUNTER_ATTRS` (`tpm.rs:572`); `PersistError::TpmAnchor` is a storage fault (`target_enterprise_kernel/src/banners_compose.rs:655`, `:703`).
- **Problem (confirmed by reading; not run against a TPM):** the store commits on every durable change, so a node with a TPM performs one NV write per SQL statement or file write. Physical TPMs limit the NV write rate and have finite NV endurance; when throttling they answer with a retry or rate warning and expect the caller to wait. `nv_increment_counter` returns an error for every response code other than success, and nothing in `tpm.rs` handles either warning. It also reads the counter back after advancing it, so a failed read-back fails a commit whose counter has already moved (one more way to use up the slack in High 1).
- **Effect:** under a sustained write load a physical TPM is expected to throttle, and the first throttled answer stops the node with `STORAGE FAULT`. Over months the write count goes far past what TPM NV memory is specified for. The in-memory TPM the tests use never throttles and never wears.
- **Fix:** decide what the anchor covers and advance it less often: once per boot and then on a bounded schedule (every N commits or T seconds), with the records in between chained to the last anchored one. Handle the TPM's retry and rate warnings with a timed wait before failing. State the supported commit rate in the README.

---

## Medium priority

### 1. Nothing in the TPM path has run against a TPM
- **Where:** `swtpm_tis_rollback_and_reanchor_under_qemu_when_supported` (`factory_builder/tests/qemu_smoke.rs:2320`) returns early on this host. Every other TPM test uses `MemTpmTisBus` (`tpm.rs:1881`), written by the same author as the driver.
- **Problem:** policy sessions, NV attribute words, PCR policy digests, read locks and counter behaviour are checked only against a model that encodes the builder's reading of the specification.
- **Effect:** the first TPM-equipped machine is the first real test, and the failure modes there are a node that will not boot or cannot unseal its key.
- **Fix:** run the swtpm case on a Linux host or CI job. Until it passes, keep every TPM statement in the README marked unverified (I changed the test-count row; `README.md:33` already says it).

### 2. What the device-key policy binds, and what the README implies
- **Where:** `probe_and_unseal_tpm_nv_device_key` and `derive_pcr07_seal_aead_key` (`tpm.rs:1683`); `README.md:132`.
- **Problem (confirmed by reading):**
  - The policy is over PCR 0 and PCR 7 (firmware and Secure Boot state). Neither measures the kernel or the bootloader, so the policy is satisfied by any operating system started on that machine with the same firmware settings. The read lock protects only the rest of that boot.
  - The `CTK1` layer encrypts the key under a key derived from the PCR values. PCR values are readable by anyone, so this layer is an integrity check, not secrecy. The README lists it next to the policy as if it were a second barrier.
  - The rollback counter index is writable under an empty password (`tpm.rs:572`, `write_pwap_session` at `:686`), so anything able to issue TPM commands on the machine can advance it and strand the node (availability only; it cannot be moved back).
- **Effect:** the key is protected against a stolen disk and against changed firmware. It is not protected against another system booted on the same machine, unless Secure Boot is restricted to Cuttle-signed images.
- **Fix:** include a PCR that the boot chain extends with the kernel image, and extend it again after unsealing so nothing later in the boot can satisfy the policy. Describe `CTK1` as an integrity check. State the Secure Boot requirement in the README.

### 3. A page store is not found after its disk is grown past 8 MiB
- **Where:** `PagedLayoutSpec::for_sectors` (`target_enterprise/src/paged_store.rs:439`) picks the on-disk layout from the device's capacity; `verify_superblock` rejects a superblock of the other version (`paged_store.rs:608`). There is no migration.
- **Problem (confirmed with a test):** the v2 layout moves the second directory, the redo journal and the page pool. A store written on a disk under 16,384 sectors is invisible once the same contents are on a larger disk.
- **Effect:** growing a volume, or restoring an image onto a bigger device, stops the node with `STORAGE FAULT: page store does not hold the epoch the committed state anchors`. Nothing is lost or written: the pinned test shows the disk byte-identical afterwards and the contents readable again at the old size. It is an outage on a routine operation.
- **Fix:** read the superblock first and use the layout it records; choose by capacity only when formatting a blank store. Then add an explicit, power-cut-safe migration from v1 to v2 and change the pinned test to expect it.
- **Test:** `state_store::node_tests::a_page_store_moved_to_a_disk_past_8_mib_is_refused_untouched_not_started_over` pins today's safe refusal.

### 4. On a TPM node the commit record has no second copy
- **Where:** `peek_anchored_commit_headers` and the `Active(c_tpm), None` arm of `boot_with_present_tpm`.
- **Problem (confirmed by reading):** the counter value lives only in the one-sector commit record. If that sector is unreadable or damaged, a TPM node returns `CounterMissingOrUnanchored` and waits for the operator token. A node without a TPM recovers from the same damage through the slot seals (my new selection test boots through an unreadable commit record).
- **Effect:** one bad sector at LBA 1149 turns into an outage that needs an operator, only on the nodes with the stronger configuration.
- **Fix:** keep a second authenticated copy of the commit record and accept either.

---

## Low priority

- **Two "totality" changes return a wrong value instead of failing.** `chacha20_poly1305_encrypt_in_place` now returns an all-zero tag if encryption fails (`durable_seal.rs:267`), and `HashImpl::hash` returns without writing when the output buffer is short (`lib.rs:246`). Neither is reachable today. Return a `Result`, or keep the documented panic: a halt is safer than a silent zero.
- **The capability table is shared and swapped per call.** `handle_syscall` (`proc_vm.rs:1362`) writes the process's mask into `RUNTIME_CAP_TABLE[slot % CAP_TABLE_TASKS]` and restores it afterwards. Correctness depends on every user of that table being serialised by the process-table lock. I did not confirm that for kernel tasks sharing an index. Passing the mask as an argument removes the question.
- **`enterprise_12mib_paged_v2_and_sustained_tls13_burnin_zero_alloc_failures` still pins `ahci`.** Check whether it needs to, now that a single disk is selected without inspection.
- **The 12 MiB and 4 MiB page-store limits in `README.md:127` skip 8 MiB to 12 MiB disks**, which get the v2 layout with fewer than 1,024 pages.

---

## Foundation gaps: where this stands next to Linux and Windows Server

The comparison the user asked for. The right-hand column is from constants and module lists in the code, not from the README.

| Area | Linux / Windows Server | Cuttle OS at `d574c6d` |
|---|---|---|
| Hardware | Thousands of drivers; runs on physical servers | AHCI, NVMe (512-byte blocks only), VirtIO block and network, e1000. At most 4 CPUs and 8 GiB. Has run only under QEMU. |
| Programs | Thousands of processes; threads, shared libraries, `mmap`, signals, pipes; any language runtime | 16 processes; 20 system calls, none for starting a process, creating a thread or opening a socket; a program is at most 256 KiB with a 128 KiB heap. Three built-in services. |
| Storage | Terabyte file systems, volumes, RAID, snapshots, quotas, online resize | One state disk; 4 MiB of logical data at most; no resize (Medium 3). No file ownership or permissions (`vfs.rs:35` says so). |
| Database | Runs any database engine | Built-in SQL: 8 tables, 4 columns, 2,048 rows each; no joins. |
| Network | Full IPv4 and IPv6, routing, VLANs, bonding, tens of thousands of connections | 16 TCP connections; services on IPv4 only; IPv6 limited to ping and neighbour discovery; no routing. |
| Identity | Users, groups, ACLs, directory services, role-based access | One shared key per node. No accounts, groups or roles for people. |
| Management | SSH or remote shell, configuration management, package updates, live patching | Serial console, HTTP endpoints, and a Python controller on the host. Updates replace the whole image. |
| Observability | System logs, metrics, tracing, performance counters, SNMP | Serial log, an audit log, `/status`, `/mem`, a crash dump. |
| Virtualisation, containers | Yes | None. |
| Assurance | FIPS and Common Criteria evaluations, vendor support, decades of field exposure | No evaluation. No physical hardware run. No run against a TPM. |

Where it is ahead of a stock Linux or Windows install, for the narrow job it does:
- State is encrypted and authenticated by default, and every commit is read back before it is acknowledged.
- The storage core is tested by cutting power and injecting device errors at every operation.
- The kernel is a small Rust code base with no dynamic loading.
- Per-boot binary diversification and 2-of-3 voting are built in.

So it is a hardened single-purpose appliance kernel, and a credible one, not a general-purpose operating system. To move the foundation toward "enterprise", in the order I would take them:

1. **Run it on real hardware and against a real TPM.** Everything else is unproven until then.
2. **Finish the TPM anchoring** (High 1, High 2, Medium 4).
3. **Lift the scale limits that are architectural**: logical storage size and online growth, connection count, IPv6 services, more than 4 CPUs.
4. **Accounts and roles** for operators, with per-user audit.
5. **A general process model** (threads, a file and socket API for programs) only when applications are in scope.

---

## Process notes
- **A fault test has to run the default configuration.** The sector-fault QEMU case ran with the backend pinned, which skips state-disk selection, so the default path's refusal of that same disk never showed. I do not know why the pin was added; if it was added to get the case passing, that was the moment to stop and fix the code.
- **A new path through boot needs the old path's fault sweep.** `boot` and `commit` are swept at every operation; `boot_with_tpm` and `commit_with_tpm`, which the kernel actually calls, had no power-cut test at all. One sweep found row 1 at once.
- **"Never panics" is not "correct".** Replacing a panic with a default value moves a failure to somewhere quieter. Two instances this round were harmless (Low); the pattern is worth a rule: fallible functions return `Result`, they do not return zeros.
- **A skipped test is not a passing test.** Count it separately, in the README and in status lines.
- **Layouts chosen from the device, not from what is on it, break on the first resize** (Medium 3).

## Not reviewed this round
- `lived_net.rs` (1,735 lines changed) beyond the `/triad/rpc` handler and the clock: TCP window validation, persist probes, SYN handling, IPv6 firewall and DAD.
- `tcp.rs`, `https.rs`, `tls.rs`, `tls_provider.rs`, `x509.rs` and the other Stage 2 parser changes.
- `tpm.rs` (1,413 lines changed) beyond the functions named above: the policy session, NV define and read lock, and the in-memory TPM.
- `proc_vm.rs` and `proc_hw.rs`: per-process FXSAVE and FS/GS state, IST stacks, the Ring-3 test programs.
- `shell.rs`, `sql.rs`, `vfs.rs`: the page budgets and `ENOSPC` paths, and everything else changed there.
- `paged_store.rs` v2: I read the layout and superblock changes, not the commit and recovery changes line by line. Last round's seven fault tests are unchanged and pass.
- `phys_mm.rs`, `slab_alloc.rs`, `heap.rs`, `memory.rs`, `iommu.rs`, `smp.rs`, `smp_hw.rs` (beyond the wait loop), `main.rs`, the other banner files.
- AHCI port pinning and the NVMe emergency writer in `hw_storage_drivers.rs`; `e1000.rs`, `virtio_net.rs`, `virtio_blk.rs`.
- `morph_engine` and `diversity_demo` test isolation (verified by result only); `factory_builder` beyond running its tests.
- `tools/triad_controller.py` (1,388 lines changed) and `tools/cuttle_fleet.py`: not read, and their unit and live self-tests not run.
- The kernel half of the README's `cargo clippy` totality gate: not run.
- Live runs on physical hardware, with WHPX, or with a TPM. Every QEMU run was TCG.
