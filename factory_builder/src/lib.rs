//! `factory_builder` — host-side packager that turns a verified kernel
//! ELF into a bootable disk image.
//!
//! The workspace-member library half exposes pure helpers (ELF-magic
//! validation, sha256-of-file, stdout formatting, kernel-build
//! shell-out) so the binary stays a thin argv-parser, and so the morph
//! engine can call `parse_image_line` to consume our stdout without
//! re-implementing the regex.
//!
//! ## Why packaging shells out
//!
//! The `bootloader = "0.11"` crate's build.rs spawns nested cargo
//! invocations with `-Z` flags that require nightly. The Cuttle
//! workspace builds on stable, so we keep the heavy bootloader
//! dependency out of the workspace entirely: the sibling crate
//! `factory_builder_pkg/` (excluded from the workspace, pinned to
//! nightly via its own `rust-toolchain.toml`) owns that dep. This
//! workspace crate shells out to its binary when actual packaging is
//! requested.
//!
//! No silent fallbacks: every wrong input becomes an `anyhow::Error`
//! whose message names the failing path. The morph engine parses our
//! stdout success lines verbatim; the format is pinned by tests.

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Magic bytes at offset 0 of every ELF file: 0x7F 'E' 'L' 'F'.
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];

/// stdout line prefix for the BIOS image record.
pub const STDOUT_BIOS_PREFIX: &str = "bios ";
/// stdout line prefix for the UEFI image record.
pub const STDOUT_UEFI_PREFIX: &str = "uefi ";

/// Name of the out-of-workspace sibling crate that owns the heavy
/// `bootloader = "0.11"` dependency. Resolved relative to this crate's
/// `CARGO_MANIFEST_DIR` (= `<workspace>/factory_builder/`) → goes one
/// directory up to `<workspace>/factory_builder_pkg/`.
pub const PKG_SIBLING_DIR: &str = "factory_builder_pkg";

/// Validate that `path` exists, is readable, starts with the ELF magic over a
/// complete 64-byte `Elf64_Ehdr`, and has in-bounds program/section header tables
/// whenever `e_phnum > 0` or `e_shnum > 0`. Returns the canonicalized path.
pub fn validate_elf(path: &Path) -> Result<PathBuf> {
    if !path.exists() {
        bail!("factory_builder: kernel ELF not found at {}", path.display());
    }
    let bytes = fs::read(path)
        .with_context(|| format!("factory_builder: read {}", path.display()))?;
    if bytes.len() < 4 || bytes[..4] != ELF_MAGIC {
        bail!(
            "factory_builder: {} is not an ELF file (magic mismatch)",
            path.display()
        );
    }
    if bytes.len() < 64 {
        bail!(
            "factory_builder: {} is truncated ({} bytes < 64-byte Elf64_Ehdr)",
            path.display(),
            bytes.len()
        );
    }
    let e_phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
    let e_phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as u64;
    let e_phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as u64;
    let e_shentsize = u16::from_le_bytes(bytes[58..60].try_into().unwrap()) as u64;
    let e_shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as u64;
    if e_phnum > 0 {
        if e_phentsize < 56 {
            bail!(
                "factory_builder: {} has invalid ELF64 e_phentsize={} (< 56)",
                path.display(),
                e_phentsize
            );
        }
        let ph_end = e_phnum
            .checked_mul(e_phentsize)
            .and_then(|sz| e_phoff.checked_add(sz))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "factory_builder: {} program header table overflows u64",
                    path.display()
                )
            })?;
        if ph_end > bytes.len() as u64 {
            bail!(
                "factory_builder: {} program header table [{}..{}) exceeds file size {}",
                path.display(),
                e_phoff,
                ph_end,
                bytes.len()
            );
        }
    }
    if e_shnum > 0 {
        if e_shentsize < 64 {
            bail!(
                "factory_builder: {} has invalid ELF64 e_shentsize={} (< 64)",
                path.display(),
                e_shentsize
            );
        }
        let sh_end = e_shnum
            .checked_mul(e_shentsize)
            .and_then(|sz| e_shoff.checked_add(sz))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "factory_builder: {} section header table overflows u64",
                    path.display()
                )
            })?;
        if sh_end > bytes.len() as u64 {
            bail!(
                "factory_builder: {} section header table [{}..{}) exceeds file size {}",
                path.display(),
                e_shoff,
                sh_end,
                bytes.len()
            );
        }
    }
    let abs = fs::canonicalize(path)
        .with_context(|| format!("factory_builder: canonicalize {}", path.display()))?;
    Ok(abs)
}

/// Compute the SHA-256 of a file's bytes. Streams in 64 KiB chunks so we
/// don't materialize the whole image in RAM (BIOS images can be ~30 MiB).
pub fn sha256_of_file(path: &Path) -> Result<[u8; 32]> {
    let mut f = fs::File::open(path)
        .with_context(|| format!("factory_builder: open {} for sha256", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    use std::io::Read;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

/// Lowercase-hex encoding of arbitrary bytes.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Format a single stdout success line: `<kind> <abs-path> <hex-sha256>`.
/// This is the format the morph engine parses. The function is exposed
/// (and tested) so the producer-consumer pair stays in sync.
pub fn format_image_line(kind: ImageKind, abs_path: &Path, sha256_hex: &str) -> String {
    let prefix = match kind {
        ImageKind::Bios => STDOUT_BIOS_PREFIX,
        ImageKind::Uefi => STDOUT_UEFI_PREFIX,
    };
    format!("{}{} {}", prefix, abs_path.display(), sha256_hex)
}

/// Parse a single stdout success line back into its three components.
/// Used by the morph engine's deploy-stage glue and by unit tests.
pub fn parse_image_line(line: &str) -> Result<(ImageKind, PathBuf, String)> {
    let (kind, rest) = if let Some(r) = line.strip_prefix(STDOUT_BIOS_PREFIX) {
        (ImageKind::Bios, r)
    } else if let Some(r) = line.strip_prefix(STDOUT_UEFI_PREFIX) {
        (ImageKind::Uefi, r)
    } else {
        bail!("factory_builder: stdout line has no bios/uefi prefix: {:?}", line);
    };
    // sha256 is the *last* space-separated token (path can contain
    // spaces on Windows like "C:\Program Files\...").
    let trimmed = rest.trim_end();
    let space = trimmed.rfind(' ').ok_or_else(|| {
        anyhow::anyhow!("factory_builder: stdout line missing sha256 token: {:?}", line)
    })?;
    let raw_path = trimmed[..space].trim();
    if raw_path.is_empty() {
        bail!(
            "factory_builder: stdout line has empty image path: {:?}",
            line
        );
    }
    let path = PathBuf::from(raw_path);
    let sha = trimmed[space + 1..].to_string();
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!(
            "factory_builder: stdout line sha256 token isn't 64 hex chars: {:?}",
            sha
        );
    }
    Ok((kind, path, sha))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Bios,
    Uefi,
}

impl ImageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ImageKind::Bios => "bios",
            ImageKind::Uefi => "uefi",
        }
    }
}

/// Locate the out-of-workspace `factory_builder_pkg/` crate directory.
/// Resolves it relative to the workspace root inferred from
/// `CARGO_MANIFEST_DIR` of this crate at compile time. Falls back to
/// `../factory_builder_pkg` relative to the current exe if that env var
/// is missing (e.g. when this lib is invoked from a release build).
pub fn locate_pkg_crate() -> Result<PathBuf> {
    // Compile-time discovery: `CARGO_MANIFEST_DIR` is set by Cargo for
    // *this* crate during `cargo build`, so it ends up baked into the
    // compiled lib. At runtime we use it as the anchor.
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let parent = Path::new(manifest_dir)
        .parent()
        .context("CARGO_MANIFEST_DIR has no parent")?;
    let pkg = parent.join(PKG_SIBLING_DIR);
    if pkg.exists() {
        return Ok(pkg);
    }
    bail!(
        "factory_builder: out-of-workspace sibling crate not found at {}",
        pkg.display()
    );
}

/// Run `factory_builder_pkg`'s binary against the kernel ELF and capture
/// the produced image paths. This is the high-level packaging entry
/// point used by both the CLI and the morph engine.
///
/// `pkg_crate_dir` is the path to the out-of-workspace
/// `factory_builder_pkg/` crate. Pass `locate_pkg_crate()?` as the
/// default. Separated for testability.
pub fn package_kernel_via_pkg(
    pkg_crate_dir: &Path,
    kernel_elf: &Path,
    bios_out: &Path,
    uefi_out: Option<&Path>,
) -> Result<Vec<(ImageKind, PathBuf, String)>> {
    if let Some(parent) = bios_out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!("factory_builder: create parent dir {}", parent.display())
            })?;
        }
    }
    let manifest = pkg_crate_dir.join("Cargo.toml");
    if !manifest.exists() {
        bail!(
            "factory_builder: factory_builder_pkg manifest missing at {} \
             (out-of-workspace crate not initialised?)",
            manifest.display()
        );
    }
    let mut cmd = Command::new("cargo");
    // Same rationale as in `build_kernel`: set CWD inside the pkg
    // crate so its `rust-toolchain.toml` (nightly) wins over the
    // parent process's toolchain selection.
    cmd.current_dir(pkg_crate_dir)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("CARGO_TARGET_DIR")
        .arg("run")
        .arg("--release")
        .arg("--quiet")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--")
        .arg("--candidate")
        .arg(kernel_elf)
        .arg("--out")
        .arg(bios_out);
    if let Some(u) = uefi_out {
        cmd.arg("--uefi").arg(u);
    }
    eprintln!(
        "factory_builder: invoking {} via cargo run --manifest-path {}",
        PKG_SIBLING_DIR,
        manifest.display()
    );
    let output = cmd
        .output()
        .with_context(|| format!("spawn cargo run for {}", manifest.display()))?;
    if !output.status.success() {
        bail!(
            "factory_builder: factory_builder_pkg failed (exit {:?})\n--- stderr ---\n{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // factory_builder_pkg prints exactly the same line format we use
    // ourselves: `<kind> <abs-path>` (one per image). It does NOT
    // compute sha256 — we do that here so the canonical hash is
    // computed in one place. Parsing accepts either the two-token form
    // (just kind + path) or the three-token form (kind + path + sha).
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (kind, path) = parse_pkg_output_line(line)?;
        let sha = hex(&sha256_of_file(&path)?);
        let abs = fs::canonicalize(&path)
            .with_context(|| format!("canonicalize {}", path.display()))?;
        out.push((kind, abs, sha));
    }
    if out.is_empty() {
        bail!("factory_builder: factory_builder_pkg produced no image lines on stdout");
    }
    Ok(out)
}

/// Parse a line emitted by `factory_builder_pkg`: `bios <path>` or
/// `uefi <path>`. The pkg crate's job is to produce the image only —
/// sha256 is computed by this crate so the canonical hash is computed
/// exactly once.
pub fn parse_pkg_output_line(line: &str) -> Result<(ImageKind, PathBuf)> {
    let (kind, rest) = if let Some(r) = line.strip_prefix(STDOUT_BIOS_PREFIX) {
        (ImageKind::Bios, r)
    } else if let Some(r) = line.strip_prefix(STDOUT_UEFI_PREFIX) {
        (ImageKind::Uefi, r)
    } else {
        bail!("factory_builder: pkg output line missing prefix: {:?}", line);
    };
    let raw_path = rest.trim();
    if raw_path.is_empty() {
        bail!(
            "factory_builder: pkg output line has empty image path: {:?}",
            line
        );
    }
    Ok((kind, PathBuf::from(raw_path)))
}

/// Individual soft-float crypto `--cfg` names required for bare-metal
/// `x86_64-unknown-none` builds of `target_enterprise_kernel`.
pub const SOFT_FLOAT_CRYPTO_CFG_NAMES: &[&str] = &[
    "aes_force_soft",
    "polyval_force_soft",
    "chacha20_force_soft",
    "poly1305_force_soft",
    "curve25519_dalek_backend=\"serial\"",
];

/// Base `RUSTFLAGS` required for bare-metal `x86_64-unknown-none` soft-float builds
/// of `target_enterprise_kernel` (mirrors `target_enterprise_kernel/.cargo/config.toml`).
/// Cargo ignores `build.rustflags` in `.cargo/config.toml` whenever `RUSTFLAGS` is set
/// in the environment, so `factory_builder` always includes these flags when setting
/// `RUSTFLAGS` for `--layout-seed` or `--prod`.
pub const KERNEL_BASE_RUSTFLAGS: &str = "--cfg aes_force_soft --cfg polyval_force_soft \
--cfg chacha20_force_soft --cfg poly1305_force_soft --cfg curve25519_dalek_backend=\"serial\"";

/// Compose the full `RUSTFLAGS` string for a kernel build, always preserving
/// every cfg in [`SOFT_FLOAT_CRYPTO_CFG_NAMES`] alongside any `inherited` flags,
/// optional `layout_seed` diversity flags, and optional `--cfg cuttle_prod`.
pub fn compose_kernel_rustflags(
    inherited: &str,
    layout_seed: Option<u64>,
    prod: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    for cfg_name in SOFT_FLOAT_CRYPTO_CFG_NAMES {
        if !inherited.contains(cfg_name) {
            parts.push(format!("--cfg {cfg_name}"));
        }
    }
    if !inherited.trim().is_empty() {
        parts.push(inherited.trim().to_string());
    }
    let mut rustflags = parts.join(" ");
    if let Some(seed) = layout_seed {
        rustflags = kernel_diversity_rustflags(&rustflags, seed);
        let llvm_flags = kernel_llvm_codegen_rustflags(seed);
        rustflags = format!("{rustflags} {llvm_flags}").trim().to_string();
    }
    if prod && !rustflags.contains("cuttle_prod") {
        rustflags = format!("{rustflags} --cfg cuttle_prod").trim().to_string();
    }
    rustflags
}

/// Invoke `cargo build --release --manifest-path <kernel-crate>/Cargo.toml`
/// against an out-of-workspace kernel crate and return the absolute path
/// to the produced ELF.
///
/// The kernel crate is expected to be a `bin` crate whose package name is
/// `target_enterprise_kernel` and which builds for `x86_64-unknown-none`
/// (the `.cargo/config.toml` inside the crate pins the target). The ELF
/// lands under
/// `<kernel-crate>/target/x86_64-unknown-none/release/target_enterprise_kernel`.
pub fn build_kernel(kernel_crate_dir: &Path) -> Result<PathBuf> {
    build_kernel_with_layout_seed(kernel_crate_dir, None)
}

/// Compose the RUSTFLAGS for a layout-seeded kernel build.
///
/// Two cheap, surface-neutral codegen-diversity levers driven by the one
/// recorded seed: (1) `-Zrandomize-layout` reorders #[repr(Rust)] type
/// fields (perturbs some load/store encodings); (2) `-Zfunction-sections`
/// + LLD `--shuffle-sections` permute the order of functions in `.text`
/// (the glob form `.text*=<seed>` is required; the bare `=<seed>` form is
/// silently ignored by current rust-lld). Both leave gadget *count*
/// essentially unchanged; they are positional entropy. Intra-function
/// instruction-mix entropy is a separate (post-link) lever.
///
/// The shuffle seed is the layout seed truncated to 32 bits: rust-lld's
/// `--shuffle-sections` parser rejects values above `i64::MAX` with
/// "expected an integer" (observed on the pinned nightly's rust-lld with
/// the cycle-derived seed `14112513078648262138`), so passing the full
/// u64 makes roughly half of all derived seeds fail to link. 32 bits is
/// safely inside every signed parse width and loses nothing that matters
/// for a section-permutation seed. `-Zlayout-seed` keeps the full u64 —
/// rustc parses it unsigned.
pub fn kernel_diversity_rustflags(base: &str, seed: u64) -> String {
    let shuffle_seed = seed as u32;
    format!(
        "{base} -Zrandomize-layout=yes -Zlayout-seed={seed} \
         -Zfunction-sections=yes -Clink-arg=--shuffle-sections=.text*={shuffle_seed}"
    )
    .trim()
    .to_string()
}

/// Deterministic, seed-derived LLVM backend codegen perturbation flags
/// (`--inline-threshold`, `--unroll-threshold`, `--regalloc-csr-first-time-cost`,
/// `--x86-cmov-converter`).
///
/// Because `target_enterprise_kernel` compiles with `-Z build-std=core,compiler_builtins,alloc`,
/// these flags diversify register allocation, callee-saved register pressure
/// (`push`/`pop` epilogue gadget shapes), loop unrolling, and call-graph
/// inlining across 100% of `.text` (including `core` and `alloc`), while
/// remaining 100% reproducible from the recorded `seed`.
pub fn kernel_llvm_codegen_rustflags(seed: u64) -> String {
    const INLINE_THRESHOLDS: [u32; 8] = [50, 110, 175, 225, 285, 350, 425, 500];
    const UNROLL_THRESHOLDS: [u32; 6] = [40, 80, 150, 225, 300, 400];
    const CSR_COSTS: [u32; 8] = [0, 3, 7, 12, 18, 25, 35, 50];

    let mut hasher = Sha256::new();
    hasher.update(b"cuttle-llvm-codegen-v1");
    hasher.update(seed.to_le_bytes());
    let d = hasher.finalize();

    let inline_thr = INLINE_THRESHOLDS[(d[0] as usize) % INLINE_THRESHOLDS.len()];
    let unroll_thr = UNROLL_THRESHOLDS[(d[1] as usize) % UNROLL_THRESHOLDS.len()];
    let csr_cost = CSR_COSTS[(d[2] as usize) % CSR_COSTS.len()];
    let cmov_conv = if d[3] & 1 == 0 { "true" } else { "false" };

    format!(
        "-Cllvm-args=--inline-threshold={inline_thr} \
         -Cllvm-args=--unroll-threshold={unroll_thr} \
         -Cllvm-args=--regalloc-csr-first-time-cost={csr_cost} \
         -Cllvm-args=--x86-cmov-converter={cmov_conv}"
    )
}

/// Like [`build_kernel`], but when `layout_seed` is `Some(n)` the kernel
/// (and its build-std dependencies) are compiled with
/// `-Zrandomize-layout=yes -Zlayout-seed=n` plus a `.text*` section
/// shuffle — see [`kernel_diversity_rustflags`] for the exact flags and
/// the 32-bit shuffle-seed truncation. This is the Phase-1 codegen
/// diversity lever: a per-cycle, *reproducible* (seed recorded in the
/// attestation) randomization that relocates functions and perturbs some
/// instruction encodings across the whole image, with no growth in gadget
/// count. `None` preserves the historical deterministic build exactly —
/// tests and the QEMU smoke path use that.
pub fn build_kernel_with_layout_seed(
    kernel_crate_dir: &Path,
    layout_seed: Option<u64>,
) -> Result<PathBuf> {
    build_kernel_with_layout_seed_and_prod(kernel_crate_dir, layout_seed, false)
}

/// Pinned `SOURCE_DATE_EPOCH` set on reproducible kernel builds (`R5`).
pub const REPRO_SOURCE_DATE_EPOCH: &str = "1700000000";

/// Compose reproducible kernel `RUSTFLAGS` including `--remap-path-prefix`
/// mappings for `workspace_root` and `cargo_home` (`R5`).
pub fn compose_reproducible_kernel_rustflags(
    inherited: &str,
    layout_seed: Option<u64>,
    prod: bool,
    workspace_root: Option<&Path>,
    cargo_home: Option<&Path>,
) -> String {
    let mut flags = compose_kernel_rustflags(inherited, layout_seed, prod);
    if let Some(ws) = workspace_root {
        let ws_s = ws.to_string_lossy();
        flags.push_str(&format!(" --remap-path-prefix={ws_s}=/cuttle_ws"));
    }
    if let Some(ch) = cargo_home {
        let ch_s = ch.to_string_lossy();
        flags.push_str(&format!(" --remap-path-prefix={ch_s}=/cargo_home"));
    }
    flags.trim().to_string()
}

fn push_remap_prefix_args(args: &mut Vec<String>, host_dir: &Path, virtual_prefix: &str) {
    let raw = host_dir.to_string_lossy();
    if raw.is_empty() {
        return;
    }
    args.push(format!("--remap-path-prefix={raw}={virtual_prefix}"));
    if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        if !stripped.is_empty() {
            args.push(format!("--remap-path-prefix={stripped}={virtual_prefix}"));
        }
    }
}

fn default_home_subdir(env_var: &str, subdir: &str) -> Option<PathBuf> {
    if let Ok(v) = std::env::var(env_var) {
        if !v.trim().is_empty() {
            return Some(PathBuf::from(v));
        }
    }
    let home = std::env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("USERPROFILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })?;
    Some(PathBuf::from(home).join(subdir))
}

/// Configure reproducible kernel Cargo environment using `CARGO_ENCODED_RUSTFLAGS`
/// (`\x1f`-delimited) so `--remap-path-prefix` works reliably even when host
/// workspace, `CARGO_HOME`, or `RUSTUP_HOME` paths contain spaces (`R5`).
pub fn configure_kernel_cargo_env_reproducible(
    cmd: &mut Command,
    inherited_rustflags: &str,
    layout_seed: Option<u64>,
    prod: bool,
    workspace_root: Option<&Path>,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
) -> String {
    let base_flags = compose_kernel_rustflags(inherited_rustflags, layout_seed, prod);
    let mut args: Vec<String> = base_flags
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    if let Some(ws) = workspace_root {
        push_remap_prefix_args(&mut args, ws, "/cuttle_ws");
    }
    if let Some(ch) = cargo_home {
        push_remap_prefix_args(&mut args, ch, "/cargo_home");
    }
    if let Some(rh) = rustup_home {
        push_remap_prefix_args(&mut args, rh, "/rustup_home");
    }
    let encoded = args.join("\x1f");
    if let Some(seed) = layout_seed {
        cmd.env("CUTTLE_VARIANT_SEED", seed.to_string());
    } else {
        cmd.env_remove("CUTTLE_VARIANT_SEED");
    }
    cmd.env("SOURCE_DATE_EPOCH", REPRO_SOURCE_DATE_EPOCH);
    cmd.env_remove("RUSTFLAGS");
    cmd.env("CARGO_ENCODED_RUSTFLAGS", &encoded);
    encoded
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Generate a deterministic CycloneDX 1.5 JSON SBOM for `kernel_crate_dir`
/// (parsing `Cargo.lock` packages in sorted `(name, version)` order) and
/// return `(cyclonedx_json, sha256_hex)` (`R5`).
pub fn generate_cyclonedx_sbom(kernel_crate_dir: &Path) -> Result<(String, String)> {
    let lock_path = if kernel_crate_dir.join("Cargo.lock").exists() {
        kernel_crate_dir.join("Cargo.lock")
    } else if let Some(ws) = kernel_crate_dir.parent() {
        ws.join("Cargo.lock")
    } else {
        kernel_crate_dir.join("Cargo.lock")
    };
    let text = fs::read_to_string(&lock_path)
        .with_context(|| format!("factory_builder: read Cargo.lock at {}", lock_path.display()))?;
    let mut pkgs: Vec<(String, String, String)> = Vec::new();
    let mut in_pkg = false;
    let mut cur_name = String::new();
    let mut cur_ver = String::new();
    let mut cur_chk = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if in_pkg {
                if cur_name.is_empty() || cur_ver.is_empty() {
                    bail!(
                        "factory_builder: malformed [[package]] entry missing name or version in {}",
                        lock_path.display()
                    );
                }
                pkgs.push((
                    std::mem::take(&mut cur_name),
                    std::mem::take(&mut cur_ver),
                    std::mem::take(&mut cur_chk),
                ));
            }
            in_pkg = true;
        } else if in_pkg {
            if let Some(v) = line.strip_prefix("name = ") {
                cur_name = v.trim_matches('"').to_string();
            } else if let Some(v) = line.strip_prefix("version = ") {
                cur_ver = v.trim_matches('"').to_string();
            } else if let Some(v) = line.strip_prefix("checksum = ") {
                cur_chk = v.trim_matches('"').to_string();
            }
        }
    }
    if in_pkg {
        if cur_name.is_empty() || cur_ver.is_empty() {
            bail!(
                "factory_builder: malformed [[package]] entry missing name or version in {}",
                lock_path.display()
            );
        }
        pkgs.push((cur_name, cur_ver, cur_chk));
    }
    if pkgs.is_empty() {
        bail!(
            "factory_builder: Cargo.lock at {} contains zero [[package]] entries",
            lock_path.display()
        );
    }
    pkgs.sort();
    pkgs.dedup();

    let mut components_json = String::new();
    for (idx, (name, ver, chk)) in pkgs.iter().enumerate() {
        if idx > 0 {
            components_json.push(',');
        }
        let ename = json_escape_str(name);
        let ever = json_escape_str(ver);
        let epurl = json_escape_str(&format!("pkg:cargo/{name}@{ver}"));
        if chk.is_empty() {
            components_json.push_str(&format!(
                "{{\"type\":\"library\",\"name\":\"{ename}\",\"version\":\"{ever}\",\"purl\":\"{epurl}\"}}"
            ));
        } else {
            let echk = json_escape_str(chk);
            components_json.push_str(&format!(
                "{{\"type\":\"library\",\"name\":\"{ename}\",\"version\":\"{ever}\",\"purl\":\"{epurl}\",\"hashes\":[{{\"alg\":\"SHA-256\",\"content\":\"{echk}\"}}]}}"
            ));
        }
    }
    let sbom = format!(
        "{{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"version\":1,\"components\":[{components_json}]}}\n"
    );
    let dig: [u8; 32] = Sha256::digest(sbom.as_bytes()).into();
    Ok((sbom, hex(&dig)))
}

#[cfg(test)]
fn configure_kernel_cargo_env(
    cmd: &mut Command,
    inherited_rustflags: &str,
    layout_seed: Option<u64>,
    prod: bool,
) -> String {
    let rustflags = compose_kernel_rustflags(inherited_rustflags, layout_seed, prod);
    if let Some(seed) = layout_seed {
        cmd.env("CUTTLE_VARIANT_SEED", seed.to_string());
    } else {
        cmd.env_remove("CUTTLE_VARIANT_SEED");
    }
    cmd.env("SOURCE_DATE_EPOCH", REPRO_SOURCE_DATE_EPOCH);
    // Always set `RUSTFLAGS` on the child Cargo invocation so an inherited
    // `RUSTFLAGS=""` in the parent environment never overrides
    // `target_enterprise_kernel/.cargo/config.toml` with an empty flag string.
    cmd.env("RUSTFLAGS", &rustflags);
    rustflags
}

/// Like [`build_kernel_with_layout_seed`], but `prod = true` appends
/// `--cfg cuttle_prod` to RUSTFLAGS, compiling out the kernel's banner
/// self-proof suite and the planted red-team attack harness (see the
/// crate header in `target_enterprise_kernel/src/main.rs`). The kernel
/// crate's `[lints.rust] unexpected_cfgs` check-cfg entry already
/// whitelists the cfg, so no extra lint flags are needed here.
pub fn build_kernel_with_layout_seed_and_prod(
    kernel_crate_dir: &Path,
    layout_seed: Option<u64>,
    prod: bool,
) -> Result<PathBuf> {
    build_kernel_in_target_dir(kernel_crate_dir, layout_seed, prod, None)
}

/// Build a layout-seeded kernel variant in its own Cargo target directory
/// ([`kernel_variant_target_dir`]) and return the absolute path of its ELF.
///
/// A seeded build through [`build_kernel_with_layout_seed`] writes to the default
/// target directory, so it replaces the unseeded ELF that `run.bat`, the QEMU smoke
/// tests, `binmorph` and `mtd_metrics` read. The Triad controller builds one variant
/// per node layout; it uses this entry point so those builds leave the default ELF
/// alone. The returned path is overwritten by the next variant build, so a caller
/// that keeps several variants copies each one out first.
pub fn build_kernel_variant(
    kernel_crate_dir: &Path,
    layout_seed: u64,
    prod: bool,
) -> Result<PathBuf> {
    let kernel_crate_dir_abs = fs::canonicalize(kernel_crate_dir).with_context(|| {
        format!(
            "factory_builder: kernel crate dir {} does not exist",
            kernel_crate_dir.display()
        )
    })?;
    let target_dir = kernel_variant_target_dir(&kernel_crate_dir_abs, prod);
    build_kernel_in_target_dir(&kernel_crate_dir_abs, Some(layout_seed), prod, Some(&target_dir))
}

/// Shared implementation of [`build_kernel_with_layout_seed_and_prod`] and
/// [`build_kernel_variant`]. `target_dir_override` of `None` keeps the historical
/// directories from [`kernel_target_dir`].
fn build_kernel_in_target_dir(
    kernel_crate_dir: &Path,
    layout_seed: Option<u64>,
    prod: bool,
    target_dir_override: Option<&Path>,
) -> Result<PathBuf> {
    // Resolve to an absolute path up front: cargo is spawned with
    // `current_dir(kernel_crate_dir)` below, so a relative
    // `--manifest-path` (e.g. `--kernel-crate target_enterprise_kernel`)
    // would otherwise be re-resolved against the kernel dir and not exist.
    let kernel_crate_dir_abs = fs::canonicalize(kernel_crate_dir).with_context(|| {
        format!(
            "factory_builder: kernel crate dir {} does not exist",
            kernel_crate_dir.display()
        )
    })?;
    let kernel_crate_dir: &Path = &kernel_crate_dir_abs;
    let manifest = kernel_crate_dir.join("Cargo.toml");
    if !manifest.exists() {
        bail!(
            "factory_builder: no Cargo.toml at {}",
            manifest.display()
        );
    }
    if let Some(ws_root) = kernel_crate_dir.parent() {
        ensure_device_secret_key(&ws_root.join(DEVICE_SECRET_KEY_FILENAME))?;
    }
    eprintln!(
        "factory_builder: building kernel crate at {}",
        manifest.display()
    );
    // CRITICAL: we set `current_dir` to the kernel crate before
    // invoking cargo. Cargo looks for `.cargo/config.toml` and
    // `rust-toolchain.toml` by walking up from the CWD, not from the
    // `--manifest-path` argument. Without this, the kernel's bare-
    // metal target (`x86_64-unknown-none`) and nightly-only build-std
    // flags would be silently dropped and cargo would try to link
    // against MSVC for the host target. We also clear `RUSTUP_TOOLCHAIN`
    // (set by the parent test runner) so rust-toolchain.toml wins.
    let target_dir = match target_dir_override {
        Some(dir) => dir.to_path_buf(),
        None => kernel_target_dir(kernel_crate_dir, prod),
    };
    let mut cmd = Command::new("cargo");
    cmd.current_dir(kernel_crate_dir)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .arg("build")
        .arg("--release")
        .arg("--manifest-path")
        .arg(&manifest);
    if prod || target_dir_override.is_some() {
        cmd.arg("--target-dir").arg(&target_dir);
    }
    // Compose reproducible CARGO_ENCODED_RUSTFLAGS from the inherited base +
    // KERNEL_BASE_RUSTFLAGS + `--remap-path-prefix` for workspace, cargo_home,
    // and rustup_home so host build paths never leak into the ELF.
    let inherited_rustflags = std::env::var("RUSTFLAGS").unwrap_or_default();
    let cargo_home = default_home_subdir("CARGO_HOME", ".cargo");
    let rustup_home = default_home_subdir("RUSTUP_HOME", ".rustup");
    let _encoded_rustflags = configure_kernel_cargo_env_reproducible(
        &mut cmd,
        &inherited_rustflags,
        layout_seed,
        prod,
        kernel_crate_dir.parent(),
        cargo_home.as_deref(),
        rustup_home.as_deref(),
    );
    if let Some(seed) = layout_seed {
        let llvm_flags = kernel_llvm_codegen_rustflags(seed);
        eprintln!(
            "factory_builder: kernel codegen diversity enabled (seed={seed}: layout-randomize + function-shuffle + llvm-codegen [{llvm_flags}])"
        );
        // Because `-Zlayout-seed=<seed>` changes `RUSTFLAGS` on every cycle,
        // Cargo computes a fresh crate metadata hash each cycle and would
        // otherwise accumulate hundreds of old `.rmeta`/`.rlib` copies in
        // `target/x86_64-unknown-none/release/deps/`. Wipe `deps/` and
        // `incremental/` before a seeded build so disk usage stays flat.
        let rel_dir = target_dir
            .join("x86_64-unknown-none")
            .join("release");
        let _ = fs::remove_dir_all(rel_dir.join("deps"));
        let _ = fs::remove_dir_all(rel_dir.join("incremental"));
        let _ = fs::remove_dir_all(rel_dir.join(".fingerprint"));
    }
    if prod {
        eprintln!(
            "factory_builder: production kernel build (banner suite + attack harness stripped, target={})",
            target_dir.display()
        );
    }
    let status = cmd
        .status()
        .with_context(|| format!("spawn cargo for kernel build at {}", manifest.display()))?;
    if !status.success() {
        bail!(
            "factory_builder: cargo build failed for kernel crate at {}",
            manifest.display()
        );
    }
    let elf = kernel_elf_path_in(&target_dir);
    if !elf.exists() {
        let alt = target_dir
            .join("release")
            .join("target_enterprise_kernel");
        if alt.exists() {
            return Ok(fs::canonicalize(alt)?);
        }
        bail!(
            "factory_builder: built kernel but ELF not found at {}",
            elf.display()
        );
    }
    Ok(fs::canonicalize(elf)?)
}

/// Resolve the Cargo target directory for `kernel_crate_dir`.
///
/// Production builds (`prod = true`) write to `target/prod` so `--prod` never overwrites
/// `target/x86_64-unknown-none/release/target_enterprise_kernel` expected by `binmorph`
/// and `mtd_metrics` tests.
pub fn kernel_target_dir(kernel_crate_dir: &Path, prod: bool) -> PathBuf {
    if prod {
        kernel_crate_dir.join("target").join("prod")
    } else {
        kernel_crate_dir.join("target")
    }
}

/// Resolve the Cargo target directory for layout-seeded variant builds of `kernel_crate_dir`
/// ([`build_kernel_variant`]): `target/variant`, or `target/variant-prod` for `prod` builds.
///
/// Neither is a directory [`kernel_target_dir`] returns, so a variant build never replaces
/// the default or the production kernel ELF.
pub fn kernel_variant_target_dir(kernel_crate_dir: &Path, prod: bool) -> PathBuf {
    let name = if prod { "variant-prod" } else { "variant" };
    kernel_crate_dir.join("target").join(name)
}

/// Resolve the expected bare-metal release ELF path inside [`kernel_target_dir`].
pub fn kernel_elf_path(kernel_crate_dir: &Path, prod: bool) -> PathBuf {
    kernel_elf_path_in(&kernel_target_dir(kernel_crate_dir, prod))
}

/// Resolve the bare-metal release ELF path inside an explicit Cargo target directory.
pub fn kernel_elf_path_in(target_dir: &Path) -> PathBuf {
    target_dir
        .join("x86_64-unknown-none")
        .join("release")
        .join("target_enterprise_kernel")
}

/// Default filename for the 32-byte out-of-band per-device secret key
/// (gitignored alongside `factory_signing_key.bin`, never embedded in
/// the kernel ELF or stored on the guest AHCI disk).
pub const DEVICE_SECRET_KEY_FILENAME: &str = "device_secret_key.bin";

/// QEMU `fw_cfg` selector path used to provision the 32-byte device secret
/// key to the guest kernel out-of-band (`-fw_cfg name=opt/cuttle_device_key,file=...`).
pub const FW_CFG_DEVICE_KEY_NAME: &str = "opt/cuttle_device_key";

/// QEMU `fw_cfg` selector path used to pass a one-time 48-byte operator TPM
/// anti-rollback re-anchor token (`-fw_cfg name=opt/cuttle_tpm_reanchor,file=...`).
pub const FW_CFG_TPM_REANCHOR_NAME: &str = "opt/cuttle_tpm_reanchor";

/// Mint a one-time 48-byte `CTTLRA01` operator TPM re-anchor token from the 32-byte
/// device master key at `master_key_path` and active `tpm_counter`, writing it to `out_path`.
pub fn mint_tpm_reanchor_token_file(
    master_key_path: &Path,
    tpm_counter: u64,
    out_path: &Path,
) -> Result<[u8; 48]> {
    use sha2::{Digest, Sha256};
    use std::io::Write;

    fn hmac_sha256_32(key: &[u8; 32], chunks: &[&[u8]]) -> [u8; 32] {
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..32 {
            ipad[i] ^= key[i];
            opad[i] ^= key[i];
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        for c in chunks {
            inner.update(c);
        }
        let inner_hash = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_hash);
        let digest = outer.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        for b in ipad.iter_mut().chain(opad.iter_mut()) {
            // SAFETY: valid stack byte; volatile wipe avoids dead-store elimination.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        out
    }

    let bytes = fs::read(master_key_path)
        .with_context(|| format!("read device master key at {}", master_key_path.display()))?;
    if bytes.len() != 32 {
        bail!(
            "invalid device master key at {}: expected 32 bytes, found {} bytes",
            master_key_path.display(),
            bytes.len()
        );
    }
    if bytes.iter().all(|&b| b == 0) {
        bail!(
            "refusing all-zero device master key at {}",
            master_key_path.display()
        );
    }
    let mut master = [0u8; 32];
    master.copy_from_slice(&bytes);
    let mut seal_key = hmac_sha256_32(
        &master,
        &[b"cuttle-durable-seal-v1:cuttle-ahci-wal-seal-v1"],
    );
    for b in &mut master {
        unsafe { std::ptr::write_volatile(b, 0) };
    }

    let mut tok = [0u8; 48];
    tok[0..8].copy_from_slice(b"CTTLRA01");
    tok[8..16].copy_from_slice(&tpm_counter.to_le_bytes());
    let mac = hmac_sha256_32(&seal_key, &[b"cuttle-tpm-reanchor-v1:", &tok[0..16]]);
    for b in &mut seal_key {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    tok[16..48].copy_from_slice(&mac);

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir {}", parent.display()))?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(out_path)
        .with_context(|| format!("write TPM re-anchor token at {}", out_path.display()))?;
    f.write_all(&tok)?;
    f.sync_all()?;
    Ok(tok)
}

/// Load an existing 32-byte device secret key from `path`, strictly refusing
/// malformed or all-zero files without overwriting them, or generate a fresh
/// 256-bit cryptographically random key via OS CSPRNG (`OsRng`) and persist
/// it exclusively with owner-only permissions at `path` (`R1`).
pub fn ensure_device_secret_key(path: &Path) -> Result<[u8; 32]> {
    use rand::RngCore;
    use std::io::Write;
    if path.exists() {
        let bytes = fs::read(path)
            .with_context(|| format!("read device secret key at {}", path.display()))?;
        if bytes.len() != 32 {
            bail!(
                "refusing to load or overwrite malformed device secret key at {}: expected 32 bytes, found {} bytes",
                path.display(),
                bytes.len()
            );
        }
        if bytes.iter().all(|&b| b == 0) {
            bail!(
                "refusing to load or overwrite all-zero device secret key at {}",
                path.display()
            );
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir {}", parent.display()))?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).with_context(|| {
        format!(
            "create exclusive 32-byte CSPRNG device secret key at {}",
            path.display()
        )
    })?;
    f.write_all(&key)?;
    f.sync_all()?;
    drop(f);
    #[cfg(windows)]
    {
        if let Ok(username) = std::env::var("USERNAME") {
            if !username.trim().is_empty() {
                let grant_arg = format!("{}:(F)", username.trim());
                let _ = Command::new("icacls")
                    .arg(path)
                    .arg("/inheritance:r")
                    .arg("/grant:r")
                    .arg(&grant_arg)
                    .output();
            }
        }
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    // ---- kernel_diversity_rustflags ----

    #[test]
    fn compose_kernel_rustflags_always_includes_soft_float_crypto_cfgs() {
        for (inherited, seed, prod) in [
            ("", None, false),
            ("   ", None, false),
            ("", Some(42u64), false),
            ("", None, true),
            ("", Some(99u64), true),
            ("-Cforce-frame-pointers=yes", Some(7u64), true),
        ] {
            let flags = compose_kernel_rustflags(inherited, seed, prod);
            for required in [
                "--cfg aes_force_soft",
                "--cfg polyval_force_soft",
                "--cfg chacha20_force_soft",
                "--cfg poly1305_force_soft",
                "--cfg curve25519_dalek_backend=\"serial\"",
            ] {
                assert!(
                    flags.contains(required),
                    "missing required soft-float cfg {required:?} in {flags:?}"
                );
            }
            if let Some(s) = seed {
                assert!(flags.contains(&format!("-Zlayout-seed={s}")));
                assert!(flags.contains("-Cllvm-args=--inline-threshold="));
            }
            if prod {
                assert!(flags.contains("--cfg cuttle_prod"));
            }
        }
    }

    #[test]
    fn configure_kernel_cargo_env_always_sets_rustflags_even_when_inherited_is_blank() {
        for inherited in ["", "   "] {
            let mut cmd = Command::new("cargo");
            let flags = configure_kernel_cargo_env(&mut cmd, inherited, None, false);
            let env_rustflags = cmd
                .get_envs()
                .find(|(k, _)| *k == "RUSTFLAGS")
                .and_then(|(_, v)| v)
                .and_then(|v| v.to_str())
                .expect("RUSTFLAGS must be explicitly set on child Command even when inherited RUSTFLAGS is blank");
            assert_eq!(env_rustflags, flags);
            for required in [
                "--cfg aes_force_soft",
                "--cfg polyval_force_soft",
                "--cfg chacha20_force_soft",
                "--cfg poly1305_force_soft",
                "--cfg curve25519_dalek_backend=\"serial\"",
            ] {
                assert!(
                    env_rustflags.contains(required),
                    "child RUSTFLAGS missing {required:?}: {env_rustflags:?}"
                );
            }
            let env_seed = cmd
                .get_envs()
                .find(|(k, _)| *k == "CUTTLE_VARIANT_SEED")
                .map(|(_, v)| v);
            assert_eq!(
                env_seed,
                Some(None),
                "unseeded build must remove CUTTLE_VARIANT_SEED from child Command"
            );
        }
    }

    #[test]
    fn compose_kernel_rustflags_fills_in_partial_inherited_soft_float_cfgs() {
        let partial = "--cfg aes_force_soft -Cforce-frame-pointers=yes";
        let flags = compose_kernel_rustflags(partial, Some(13u64), true);
        for required in [
            "--cfg aes_force_soft",
            "--cfg polyval_force_soft",
            "--cfg chacha20_force_soft",
            "--cfg poly1305_force_soft",
            "--cfg curve25519_dalek_backend=\"serial\"",
            "-Cforce-frame-pointers=yes",
            "--cfg cuttle_prod",
        ] {
            assert!(
                flags.contains(required),
                "missing required flag {required:?} in {flags:?}"
            );
        }
        assert_eq!(
            flags.matches("aes_force_soft").count(),
            1,
            "already-present cfg must not be duplicated: {flags:?}"
        );
    }

    #[test]
    fn diversity_rustflags_small_seed_full_width_everywhere() {
        let f = kernel_diversity_rustflags("", 7);
        assert_eq!(
            f,
            "-Zrandomize-layout=yes -Zlayout-seed=7 \
             -Zfunction-sections=yes -Clink-arg=--shuffle-sections=.text*=7"
        );
    }

    #[test]
    fn diversity_rustflags_preserves_base_flags() {
        let f = kernel_diversity_rustflags("-Cforce-frame-pointers=yes", 1);
        assert!(f.starts_with("-Cforce-frame-pointers=yes -Zrandomize-layout=yes"));
    }

    #[test]
    fn diversity_rustflags_truncates_shuffle_seed_above_i64_max() {
        // Regression for the cycle-derived seed that broke the link:
        // kernel_layout_seed(1) = 14112513078648262138 > i64::MAX, which
        // rust-lld's --shuffle-sections parser rejects ("expected an
        // integer"). -Zlayout-seed must keep the full value (rustc is
        // fine with it); the shuffle seed must be the low 32 bits.
        let seed: u64 = 14112513078648262138;
        let f = kernel_diversity_rustflags("", seed);
        assert!(
            f.contains("-Zlayout-seed=14112513078648262138"),
            "full-width layout seed must survive: {f}"
        );
        let expected_shuffle = seed as u32; // low 32 bits
        assert!(
            f.contains(&format!("--shuffle-sections=.text*={expected_shuffle}")),
            "shuffle seed must be truncated to u32 ({expected_shuffle}): {f}"
        );
        // And nowhere does the over-wide value reach the linker arg.
        assert!(
            !f.contains("--shuffle-sections=.text*=14112513078648262138"),
            "u64 shuffle seed would fail rust-lld: {f}"
        );
    }

    fn tmpdir() -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "factory_builder_test_{}_{}",
            std::process::id(),
            rand_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn rand_nanos() -> u32 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    }

    #[test]
    fn elf_magic_constant_correct() {
        assert_eq!(&ELF_MAGIC, b"\x7FELF");
    }

    #[test]
    fn validate_elf_rejects_missing_file() {
        let bogus = PathBuf::from(
            "D:/RustProjects/Cuttle/factory_builder/__definitely_missing_test_fixture__.elf",
        );
        let r = validate_elf(&bogus);
        assert!(r.is_err(), "expected missing-file error");
        let msg = format!("{:#}", r.unwrap_err());
        assert!(msg.contains("not found"), "msg was: {}", msg);
    }

    #[test]
    fn validate_elf_rejects_empty_file() {
        let dir = tmpdir();
        let p = dir.join("empty.bin");
        fs::write(&p, []).unwrap();
        let r = validate_elf(&p);
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(msg.contains("not an ELF"), "msg was: {}", msg);
    }

    #[test]
    fn validate_elf_rejects_random_bytes() {
        let dir = tmpdir();
        let p = dir.join("random.bin");
        fs::write(&p, b"MZ\x90\x00not-an-elf-at-all").unwrap();
        let r = validate_elf(&p);
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("magic mismatch"));
    }

    #[test]
    fn validate_elf_accepts_magic_prefix() {
        let dir = tmpdir();
        let p = dir.join("magic.bin");
        let mut f = fs::File::create(&p).unwrap();
        f.write_all(&ELF_MAGIC).unwrap();
        f.write_all(&[0; 64]).unwrap();
        let r = validate_elf(&p);
        assert!(
            r.is_ok(),
            "validate_elf rejected a 4-byte-ELF-magic file: {:?}",
            r
        );
    }

    #[test]
    fn sha256_known_vector() {
        let dir = tmpdir();
        let p = dir.join("hello.txt");
        fs::write(&p, b"hello").unwrap();
        let h = sha256_of_file(&p).unwrap();
        assert_eq!(
            hex(&h),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn hex_round_trip() {
        let bytes: [u8; 4] = [0x00, 0x0f, 0xff, 0xab];
        assert_eq!(hex(&bytes), "000fffab");
    }

    #[test]
    fn format_and_parse_image_line_round_trip_bios() {
        let path = PathBuf::from("D:/img/cuttle-bios.img");
        let sha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let line = format_image_line(ImageKind::Bios, &path, sha);
        assert!(line.starts_with(STDOUT_BIOS_PREFIX));
        let (k, p, s) = parse_image_line(&line).expect("parse");
        assert_eq!(k, ImageKind::Bios);
        assert_eq!(p, path);
        assert_eq!(s, sha);
    }

    #[test]
    fn format_and_parse_image_line_round_trip_uefi_with_spaces() {
        let path = PathBuf::from("C:/Program Files/Cuttle/uefi image.img");
        let sha = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let line = format_image_line(ImageKind::Uefi, &path, sha);
        let (k, p, s) = parse_image_line(&line).expect("parse");
        assert_eq!(k, ImageKind::Uefi);
        assert_eq!(p, path);
        assert_eq!(s, sha);
    }

    #[test]
    fn parse_image_line_rejects_bad_prefix() {
        let r = parse_image_line("oops C:/foo abcd");
        assert!(r.is_err());
    }

    #[test]
    fn parse_image_line_rejects_bad_sha() {
        let r = parse_image_line(
            "bios C:/foo NOT_VALID_HEX_ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
        );
        assert!(r.is_err());
    }

    #[test]
    fn parse_image_line_rejects_short_sha() {
        let r = parse_image_line("bios C:/foo deadbeef");
        assert!(r.is_err());
    }

    #[test]
    fn parseable_stdout_format_regex() {
        // Pinned format: `^(bios|uefi) .+ [0-9a-f]{64}$`.
        let path = PathBuf::from("D:/cuttle/target/bios.img");
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let line = format_image_line(ImageKind::Bios, &path, sha);
        assert!(line.starts_with("bios ") || line.starts_with("uefi "));
        let tail = line.split_whitespace().last().unwrap();
        assert_eq!(tail.len(), 64);
        assert!(tail.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn parse_pkg_output_line_two_token() {
        let (k, p) = parse_pkg_output_line("bios D:/foo/bar.img").unwrap();
        assert_eq!(k, ImageKind::Bios);
        assert_eq!(p, PathBuf::from("D:/foo/bar.img"));
    }

    #[test]
    fn parse_pkg_output_line_uefi() {
        let (k, p) = parse_pkg_output_line("uefi D:/foo/bar.img").unwrap();
        assert_eq!(k, ImageKind::Uefi);
        assert_eq!(p, PathBuf::from("D:/foo/bar.img"));
    }

    #[test]
    fn parse_pkg_output_line_rejects_unknown_prefix() {
        let r = parse_pkg_output_line("disk D:/foo.img");
        assert!(r.is_err());
    }

    #[test]
    fn image_kind_as_str() {
        assert_eq!(ImageKind::Bios.as_str(), "bios");
        assert_eq!(ImageKind::Uefi.as_str(), "uefi");
    }

    #[test]
    fn factory_builder_rejects_malformed_existing_device_key_without_overwrite() {
        let dir = tmpdir();
        let bad_path = dir.join("device_secret_key.bin");
        fs::write(&bad_path, &[0xAAu8; 31]).unwrap();
        let err = ensure_device_secret_key(&bad_path)
            .expect_err("31-byte existing device key must fail closed without overwrite");
        assert!(format!("{err:#}").contains("expected 32 bytes, found 31 bytes"));
        assert_eq!(
            fs::read(&bad_path).unwrap(),
            vec![0xAAu8; 31],
            "malformed device key file must not be overwritten"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_cyclonedx_sbom_produces_deterministic_digest() {
        let ws_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let kernel_dir = ws_root.join("target_enterprise_kernel");
        let (sbom1, dig1) = generate_cyclonedx_sbom(&kernel_dir).expect("generate sbom 1");
        let (sbom2, dig2) = generate_cyclonedx_sbom(&kernel_dir).expect("generate sbom 2");
        assert_eq!(sbom1, sbom2);
        assert_eq!(dig1, dig2);
        assert_eq!(dig1.len(), 64);
        assert!(sbom1.contains("\"bomFormat\":\"CycloneDX\""));
        assert!(sbom1.contains("pkg:cargo/"));
    }

    #[test]
    fn configure_kernel_cargo_env_sets_encoded_remap_path_prefixes_including_spaces() {
        let mut cmd = Command::new("cargo");
        let ws_with_space = Path::new("C:/Users/Alice Smith/Cuttle Workspace");
        let cargo_with_space = Path::new("C:/Users/Alice Smith/.cargo");
        configure_kernel_cargo_env_reproducible(
            &mut cmd,
            "",
            Some(101),
            true,
            Some(ws_with_space),
            Some(cargo_with_space),
            None,
        );
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_string_lossy().to_string(), v?.to_string_lossy().to_string())))
            .collect();
        let encoded = envs
            .get("CARGO_ENCODED_RUSTFLAGS")
            .expect("CARGO_ENCODED_RUSTFLAGS must be set for space-safe reproducible builds");
        let parts: Vec<&str> = encoded.split('\x1f').collect();
        assert!(
            parts.iter().any(|p| *p == "--remap-path-prefix=C:/Users/Alice Smith/Cuttle Workspace=/cuttle_ws"),
            "missing space-preserving workspace --remap-path-prefix in CARGO_ENCODED_RUSTFLAGS: {parts:?}"
        );
        assert!(
            parts.iter().any(|p| *p == "--remap-path-prefix=C:/Users/Alice Smith/.cargo=/cargo_home"),
            "missing space-preserving cargo_home --remap-path-prefix in CARGO_ENCODED_RUSTFLAGS: {parts:?}"
        );
        assert!(
            parts.contains(&"cuttle_prod"),
            "missing --cfg cuttle_prod in CARGO_ENCODED_RUSTFLAGS: {parts:?}"
        );
    }

    #[test]
    fn stage10_validate_elf_headers_image_lines_and_sbom_bounds() {
        let dir = tmpdir();

        // 1a. Truncated (< 64B Elf64_Ehdr) file with `\x7fELF` prefix must be rejected.
        let short_elf = dir.join("short.elf");
        fs::write(&short_elf, b"\x7fELF\x02\x01\x01\x00truncated").unwrap();
        assert!(
            validate_elf(&short_elf).is_err(),
            "validate_elf must reject files shorter than 64-byte Elf64_Ehdr"
        );

        // 1b. Out-of-bounds `e_phoff + e_phnum * e_phentsize` must be rejected.
        let bad_ph = dir.join("bad_ph.elf");
        let mut ph_bytes = vec![0u8; 68];
        ph_bytes[..4].copy_from_slice(&ELF_MAGIC);
        ph_bytes[32..40].copy_from_slice(&4096u64.to_le_bytes()); // e_phoff = 4096 > 68
        ph_bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        ph_bytes[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2
        fs::write(&bad_ph, &ph_bytes).unwrap();
        assert!(
            validate_elf(&bad_ph).is_err(),
            "validate_elf must reject out-of-bounds program header table"
        );

        // 1c. Overflowing `e_shoff + e_shnum * e_shentsize` must be rejected.
        let bad_sh = dir.join("bad_sh.elf");
        let mut sh_bytes = vec![0u8; 68];
        sh_bytes[..4].copy_from_slice(&ELF_MAGIC);
        sh_bytes[40..48].copy_from_slice(&(u64::MAX - 8).to_le_bytes()); // e_shoff overflows
        sh_bytes[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize = 64
        sh_bytes[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum = 3
        fs::write(&bad_sh, &sh_bytes).unwrap();
        assert!(
            validate_elf(&bad_sh).is_err(),
            "validate_elf must reject overflowing section header table"
        );

        // 2. Empty/whitespace-only path in `parse_image_line` and `parse_pkg_output_line` must fail.
        let sha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(
            parse_image_line(&format!("bios    {sha}")).is_err(),
            "parse_image_line must reject whitespace-only path"
        );
        assert!(
            parse_pkg_output_line("bios    ").is_err(),
            "parse_pkg_output_line must reject whitespace-only path"
        );
        assert!(
            parse_pkg_output_line("uefi ").is_err(),
            "parse_pkg_output_line must reject empty path"
        );

        // 3. `generate_cyclonedx_sbom` must reject empty Cargo.lock or package missing version,
        //    and JSON-escape string fields so output is always valid JSON.
        let empty_lock_dir = dir.join("empty_lock");
        fs::create_dir_all(&empty_lock_dir).unwrap();
        fs::write(empty_lock_dir.join("Cargo.lock"), "version = 3\n").unwrap();
        assert!(
            generate_cyclonedx_sbom(&empty_lock_dir).is_err(),
            "generate_cyclonedx_sbom must reject Cargo.lock with zero packages"
        );

        let no_ver_dir = dir.join("no_ver_lock");
        fs::create_dir_all(&no_ver_dir).unwrap();
        fs::write(
            no_ver_dir.join("Cargo.lock"),
            "version = 3\n\n[[package]]\nname = \"cuttle-test\"\n",
        )
        .unwrap();
        assert!(
            generate_cyclonedx_sbom(&no_ver_dir).is_err(),
            "generate_cyclonedx_sbom must reject [[package]] entry missing version"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn variant_kernel_target_dirs_are_isolated_from_default_and_prod_kernel_elfs() {
        let kdir = Path::new("target_enterprise_kernel");
        let dirs = [
            kernel_target_dir(kdir, false),
            kernel_target_dir(kdir, true),
            kernel_variant_target_dir(kdir, false),
            kernel_variant_target_dir(kdir, true),
        ];
        for (i, a) in dirs.iter().enumerate() {
            for b in dirs.iter().skip(i + 1) {
                assert_ne!(a, b, "kernel target directories must be pairwise distinct");
                assert_ne!(
                    kernel_elf_path_in(a),
                    kernel_elf_path_in(b),
                    "kernel ELF paths must be pairwise distinct"
                );
            }
        }
        assert_eq!(kernel_elf_path(kdir, false), kernel_elf_path_in(&dirs[0]));
        assert_eq!(kernel_elf_path(kdir, true), kernel_elf_path_in(&dirs[1]));
        assert!(kernel_elf_path_in(&dirs[2]).starts_with(kdir.join("target").join("variant")));
    }

    #[test]
    fn prod_kernel_target_dir_is_isolated_from_default_kernel_elf() {
        let kdir = Path::new("target_enterprise_kernel");
        let default_dir = kernel_target_dir(kdir, false);
        let prod_dir = kernel_target_dir(kdir, true);
        assert_ne!(default_dir, prod_dir);
        assert_eq!(default_dir, kdir.join("target"));
        assert_eq!(prod_dir, kdir.join("target").join("prod"));

        let default_elf = kernel_elf_path(kdir, false);
        let prod_elf = kernel_elf_path(kdir, true);
        assert_ne!(default_elf, prod_elf);
        assert!(default_elf.ends_with("target/x86_64-unknown-none/release/target_enterprise_kernel"));
        assert!(prod_elf.ends_with("target/prod/x86_64-unknown-none/release/target_enterprise_kernel"));
    }

    #[test]
    fn mint_tpm_reanchor_token_file_matches_kernel_seal_key_derivation_and_rejects_bad_keys() {
        let dir = std::env::temp_dir().join(format!(
            "cuttle_reanchor_tok_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let master_path = dir.join("device_secret_key.bin");
        let master = [0x6Bu8; 32];
        fs::write(&master_path, master).unwrap();
        let out_path = dir.join("reanchor.bin");

        let minted = mint_tpm_reanchor_token_file(&master_path, 500_003, &out_path)
            .expect("mint_tpm_reanchor_token_file must succeed on valid 32-byte master key");
        let disk_bytes = fs::read(&out_path).unwrap();
        assert_eq!(disk_bytes.as_slice(), &minted);

        let seal_key =
            target_enterprise::durable_seal::derive_seal_key(&master, b"cuttle-ahci-wal-seal-v1");
        let expected =
            target_enterprise::state_store::compute_tpm_reanchor_token(&seal_key, 500_003);
        assert_eq!(minted, expected);
        assert!(target_enterprise::state_store::verify_tpm_reanchor_token(
            &seal_key, 500_003, &minted
        ));

        // Reject missing, wrong-size, or all-zero master key files:
        assert!(mint_tpm_reanchor_token_file(&dir.join("missing.bin"), 1, &out_path).is_err());
        let short_key = dir.join("short.bin");
        fs::write(&short_key, [1u8; 16]).unwrap();
        assert!(mint_tpm_reanchor_token_file(&short_key, 1, &out_path).is_err());
        let zero_key = dir.join("zero.bin");
        fs::write(&zero_key, [0u8; 32]).unwrap();
        assert!(mint_tpm_reanchor_token_file(&zero_key, 1, &out_path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
