//! Interactive installer / uninstaller for a hardened systemd service.
//!
//! `--systemd-on` installs the running executable to `/usr/local/bin/amo-enc-web`,
//! creates the dedicated unprivileged `amo-enc-web` user when it is missing,
//! hands the existing config/data/allowed roots to that user, writes a
//! hardened unit to `/etc/systemd/system/amo-enc-web.service`, enables it at
//! boot, starts it and verifies that it stays active. Every mutation is
//! journaled and rolled back if any step (including the startup check) fails,
//! so a failed run never leaves a partially configured service behind.
//!
//! `--systemd-off` stops and disables the service, optionally removes the
//! unit file after an explicit confirmation, and never touches the
//! configuration, encrypted files, app data, binary or service user.
//!
//! The unit never contains secrets: it only references the existing config
//! directory through `AMO_DATA_DIR`, so the app loads the configuration that
//! was already on disk. The master password and verifiers stay in
//! `config.toml` (mode 0600, owned by the service user).

use crate::config::Config;
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{lchown, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Application / unit name.
pub const SERVICE_NAME: &str = "amo-enc-web";
/// Dedicated unprivileged account the service runs as.
pub const SERVICE_USER: &str = "amo-enc-web";
/// Installed unit path.
pub const UNIT_PATH: &str = "/etc/systemd/system/amo-enc-web.service";
/// Installed binary path referenced by `ExecStart=`.
pub const BINARY_PATH: &str = "/usr/local/bin/amo-enc-web";

/// System directories that must never be handed to the service user as a
/// data directory or allowed root (and are therefore never chowned).
const PROTECTED_DIRS: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/lost+found",
    "/media",
    "/mnt",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/var",
];

/// Options used to render the unit file. Everything is plain data so the
/// renderer can be unit-tested without touching the host.
pub struct UnitOptions<'a> {
    pub binary: &'a Path,
    pub config_dir: &'a Path,
    pub data_dir: &'a Path,
    pub roots: &'a [PathBuf],
    pub port: u16,
}

/// Quote and escape a value for a systemd unit file. Specifiers (`%`) are
/// doubled, backslashes and double quotes are escaped, and newlines can never
/// leak out of the quoted value.
fn quote_unit(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '\n' | '\r' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Drop duplicate paths and paths already covered by a parent directory.
fn collapse_paths(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    paths.sort();
    paths.dedup();
    let mut out: Vec<PathBuf> = Vec::new();
    for p in paths {
        if out.iter().any(|parent| p.starts_with(parent)) {
            continue;
        }
        out.push(p);
    }
    out
}

fn paths_under(paths: &[&Path], bases: &[&str]) -> bool {
    paths.iter().any(|p| {
        bases
            .iter()
            .any(|b| *p == Path::new(b) || p.starts_with(*b))
    })
}

fn is_protected(path: &Path) -> bool {
    PROTECTED_DIRS.iter().any(|p| path == Path::new(p))
}

/// Render a hardened systemd unit. See the module docs for the guarantees.
pub fn render_unit(opts: &UnitOptions<'_>) -> String {
    let mut writable = vec![opts.data_dir.to_path_buf()];
    writable.extend(opts.roots.iter().cloned());
    let writable = collapse_paths(writable);

    let mut all_paths: Vec<PathBuf> =
        vec![opts.data_dir.to_path_buf(), opts.config_dir.to_path_buf()];
    all_paths.extend(opts.roots.iter().cloned());
    let all_refs: Vec<&Path> = all_paths.iter().map(PathBuf::as_path).collect();
    // ProtectHome / PrivateTmp would hide the configured vault from the
    // service, so they are only enabled when no configured path needs them.
    let touches_home = paths_under(&all_refs, &["/home", "/root", "/run/user"]);
    let touches_tmp = paths_under(&all_refs, &["/tmp", "/var/tmp"]);
    let privileged_port = opts.port < 1024;

    let mut s = String::new();
    s.push_str("# Installed by `amo-enc-web --systemd-on`; re-run it to regenerate.\n");
    s.push_str("[Unit]\n");
    s.push_str("Description=amo-enc-web encrypted file manager\n");
    s.push_str("After=network.target local-fs.target\n");
    s.push_str("StartLimitIntervalSec=60\n");
    s.push_str("StartLimitBurst=5\n\n");

    s.push_str("[Service]\n");
    s.push_str("Type=simple\n");
    s.push_str(&format!("User={SERVICE_USER}\n"));
    s.push_str(&format!("Group={SERVICE_USER}\n"));
    s.push_str(&format!(
        "WorkingDirectory={}\n",
        quote_unit(&opts.data_dir.to_string_lossy())
    ));
    s.push_str(&format!(
        "Environment={}\n",
        quote_unit(&format!("AMO_DATA_DIR={}", opts.config_dir.display()))
    ));
    s.push_str(&format!(
        "ExecStart={}\n",
        quote_unit(&opts.binary.to_string_lossy())
    ));
    s.push_str("Restart=on-failure\n");
    s.push_str("RestartSec=3\n");
    s.push_str("KillSignal=SIGINT\n");
    s.push_str("TimeoutStopSec=30\n");
    s.push_str("UMask=0077\n\n");

    s.push_str("NoNewPrivileges=true\n");
    s.push_str("ProtectSystem=strict\n");
    if touches_home {
        s.push_str(
            "# ProtectHome is off because configured paths live under /home, /root or /run/user.\n",
        );
    } else {
        s.push_str("ProtectHome=true\n");
    }
    if touches_tmp {
        s.push_str("# PrivateTmp is off because configured paths live under /tmp or /var/tmp.\n");
    } else {
        s.push_str("PrivateTmp=true\n");
    }
    s.push_str("PrivateDevices=true\n");
    s.push_str("ProtectKernelTunables=true\n");
    s.push_str("ProtectKernelModules=true\n");
    s.push_str("ProtectKernelLogs=true\n");
    s.push_str("ProtectControlGroups=true\n");
    s.push_str("ProtectClock=true\n");
    s.push_str("ProtectHostname=true\n");
    s.push_str("ProtectProc=invisible\n");
    s.push_str("RestrictNamespaces=true\n");
    s.push_str("RestrictRealtime=true\n");
    s.push_str("RestrictSUIDSGID=true\n");
    s.push_str("LockPersonality=true\n");
    s.push_str("MemoryDenyWriteExecute=true\n");
    s.push_str("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n");
    s.push_str("SystemCallArchitectures=native\n");
    s.push_str("SystemCallFilter=@system-service\n");
    s.push_str("SystemCallErrorNumber=EPERM\n\n");

    let quoted: Vec<String> = writable
        .iter()
        .map(|p| quote_unit(&p.to_string_lossy()))
        .collect();
    s.push_str(&format!("ReadWritePaths={}\n", quoted.join(" ")));
    if privileged_port {
        s.push_str("CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n");
        s.push_str("AmbientCapabilities=CAP_NET_BIND_SERVICE\n");
    } else {
        s.push_str("CapabilityBoundingSet=\n");
    }

    s.push_str("\n[Install]\n");
    s.push_str("WantedBy=multi-user.target\n");
    s
}

/// Check a rendered unit for the directives this installer promises and for
/// anything that would break the security guarantees (root execution, leaked
/// secrets, missing hardening / restart / boot directives).
pub fn validate_unit(text: &str) -> std::result::Result<(), Vec<String>> {
    let mut problems: Vec<String> = Vec::new();
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
        .collect();
    let has = |needle: &str| lines.iter().any(|l| *l == needle || l.starts_with(needle));

    for required in [
        "[Unit]",
        "[Service]",
        "[Install]",
        "Description=",
        "After=network.target",
        "WantedBy=multi-user.target",
        "Type=simple",
        &format!("User={SERVICE_USER}"),
        &format!("Group={SERVICE_USER}"),
        "WorkingDirectory=",
        "Environment=\"AMO_DATA_DIR=",
        "ExecStart=",
        "Restart=on-failure",
        "RestartSec=",
        "KillSignal=SIGINT",
        "UMask=0077",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "PrivateDevices=true",
        "RestrictSUIDSGID=true",
        "ReadWritePaths=",
        "CapabilityBoundingSet=",
        "SystemCallFilter=@system-service",
    ] {
        if !has(required) {
            problems.push(format!("missing required directive: {required}"));
        }
    }

    let exec_lines: Vec<&str> = lines
        .iter()
        .filter(|l| l.starts_with("ExecStart="))
        .copied()
        .collect();
    if exec_lines.len() != 1 {
        problems.push(format!(
            "expected exactly one ExecStart= line, found {}",
            exec_lines.len()
        ));
    } else {
        let value = exec_lines[0]
            .trim_start_matches("ExecStart=")
            .trim_matches('"');
        if value != BINARY_PATH {
            problems.push(format!(
                "ExecStart must invoke {BINARY_PATH}, found {value}"
            ));
        }
    }

    for line in &lines {
        if let Some(v) = line.strip_prefix("User=") {
            if v == "root" || v == "0" || v.contains("root") {
                problems.push("service must not run as root (User=root)".into());
            }
            if v != SERVICE_USER {
                problems.push(format!("unexpected User= value '{v}'"));
            }
        }
        if let Some(v) = line.strip_prefix("Group=") {
            if v == "root" || v == "0" || v.contains("root") {
                problems.push("service must not run in the root group (Group=root)".into());
            }
            if v != SERVICE_USER {
                problems.push(format!("unexpected Group= value '{v}'"));
            }
        }
        if let Some(v) = line.strip_prefix("CapabilityBoundingSet=") {
            if !v.is_empty() && v != "CAP_NET_BIND_SERVICE" {
                problems.push(format!(
                    "CapabilityBoundingSet is broader than allowed: '{v}'"
                ));
            }
        }
        let lower = line.to_ascii_lowercase();
        for token in [
            "master_verifier",
            "master_password",
            "password_hash",
            "$argon2",
            "master password",
            "login password",
            "login_password",
            "kdf.salt",
        ] {
            if lower.contains(token) {
                problems.push(format!("unit must not contain secret material ({token})"));
            }
        }
    }

    if problems.is_empty() {
        Ok(())
    } else {
        problems.sort();
        problems.dedup();
        Err(problems)
    }
}

/// True when any concrete secret from the configuration appears verbatim in
/// the rendered unit (defence in depth on top of [`validate_unit`]).
fn unit_leaks_secret(unit: &str, cfg: &Config) -> bool {
    for secret in [&cfg.master_verifier, &cfg.auth.password_hash, &cfg.kdf.salt] {
        if secret.len() >= 4 && unit.contains(secret.as_str()) {
            return true;
        }
    }
    false
}

/// `None` when systemd is usable on this host, otherwise a human-readable
/// reason. `systemctl` alone is not enough: the host must have been booted
/// with systemd (`/run/systemd/system`).
pub fn systemd_unavailable_reason() -> Option<String> {
    let mut why: Vec<String> = Vec::new();
    if !Path::new("/run/systemd/system").is_dir() {
        why.push("this host was not booted with systemd (/run/systemd/system is missing)".into());
    }
    if which("systemctl").is_none() {
        why.push("the systemctl command was not found".into());
    }
    if why.is_empty() {
        None
    } else {
        Some(format!("systemd is not available: {}", why.join("; ")))
    }
}

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and never fails.
    unsafe { libc::geteuid() == 0 }
}

fn which(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return p.is_file().then_some(p);
    }
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|v| std::env::split_paths(&v).collect())
        .unwrap_or_default();
    for d in [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ] {
        let p = PathBuf::from(d);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs.into_iter().map(|d| d.join(name)).find(|p| p.is_file())
}

fn lookup_user(name: &str) -> Option<(u32, u32)> {
    let c = CString::new(name).ok()?;
    // SAFETY: getpwnam returns either NULL or a pointer to a static passwd
    // struct; the fields are copied immediately.
    unsafe {
        let pw = libc::getpwnam(c.as_ptr());
        if pw.is_null() {
            None
        } else {
            Some(((*pw).pw_uid, (*pw).pw_gid))
        }
    }
}

fn run_raw(program: &Path, args: &[&str]) -> io::Result<Output> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
}

fn combined(out: &Output) -> String {
    let mut s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !err.is_empty() {
        if !s.is_empty() {
            s.push_str(" | ");
        }
        s.push_str(&err);
    }
    s
}

fn truncate_chars(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push_str("\n…");
    }
    out
}

fn describe_failure(what: &str, out: &Output) -> String {
    let code = out
        .status
        .code()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "signal".into());
    let detail = truncate_chars(&combined(out), 1200);
    if detail.is_empty() {
        format!("{what} failed (exit {code})")
    } else {
        format!("{what} failed (exit {code}): {detail}")
    }
}

fn run_cmd(program: &Path, args: &[&str]) -> std::result::Result<String, String> {
    let out =
        run_raw(program, args).map_err(|e| format!("cannot run {}: {e}", program.display()))?;
    if !out.status.success() {
        let name = program
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("command");
        return Err(describe_failure(
            &format!("{name} {}", args.join(" ")),
            &out,
        ));
    }
    Ok(combined(&out))
}

struct Systemctl {
    path: PathBuf,
}

impl Systemctl {
    fn find() -> std::result::Result<Self, String> {
        which("systemctl")
            .map(|path| Self { path })
            .ok_or_else(|| "systemctl was not found in PATH".to_string())
    }

    fn run(&self, args: &[&str]) -> std::result::Result<String, String> {
        run_cmd(&self.path, args)
    }

    fn raw(&self, args: &[&str]) -> std::result::Result<Output, String> {
        run_raw(&self.path, args).map_err(|e| format!("cannot run systemctl: {e}"))
    }

    /// State reported by `systemctl is-active` (`active`, `inactive`, ...).
    fn active(&self, service: &str) -> Option<String> {
        let out = self.raw(&["is-active", service]).ok()?;
        let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if state.is_empty() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            (!err.is_empty()).then_some(err)
        } else {
            Some(state)
        }
    }

    fn failed(&self, service: &str) -> bool {
        self.raw(&["is-failed", "--quiet", service])
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn enabled(&self, service: &str) -> bool {
        self.raw(&["is-enabled", "--quiet", service])
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn known(&self, service: &str) -> bool {
        if Path::new(UNIT_PATH).exists() {
            return true;
        }
        match self.raw(&["list-unit-files", "--all", "--no-legend", service]) {
            Ok(o) => !combined(&o).is_empty(),
            Err(_) => false,
        }
    }
}

fn confirm(prompt: &str) -> bool {
    print!("{prompt} [y/N]: ");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
    matches!(buf.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn path_to_unit_str(p: &Path) -> std::result::Result<String, String> {
    let s = p.to_str().ok_or_else(|| {
        format!(
            "path {} is not valid UTF-8 and cannot be written to a systemd unit",
            p.display()
        )
    })?;
    if s.contains(['\n', '\r', '\0']) {
        return Err(format!(
            "path {:?} contains a control character and cannot be written to a systemd unit",
            s
        ));
    }
    Ok(s.to_string())
}

fn canonical_dir(p: &Path, what: &str) -> std::result::Result<PathBuf, String> {
    let c = fs::canonicalize(p).map_err(|e| format!("{what} {}: {e}", p.display()))?;
    if !c.is_dir() {
        return Err(format!("{what} {} is not a directory", c.display()));
    }
    Ok(c)
}

/// Every strict ancestor of `path` must be executable by the service user.
/// Ancestors that do not exist yet are skipped because the installer creates
/// them as root-owned 0755 directories. When the service user does not exist
/// yet only the "other" execute bit can be relied on.
fn check_traversable_parents(
    path: &Path,
    uid: Option<u32>,
    gid: Option<u32>,
) -> std::result::Result<(), String> {
    let mut chain: Vec<PathBuf> = path.ancestors().skip(1).map(Path::to_path_buf).collect();
    chain.reverse();
    for ancestor in chain {
        let meta = match fs::metadata(&ancestor) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("cannot inspect {}: {e}", ancestor.display())),
        };
        if !meta.is_dir() {
            return Err(format!("{} is not a directory", ancestor.display()));
        }
        let mode = meta.permissions().mode() & 0o7777;
        let allowed = match (uid, gid) {
            (Some(u), Some(g)) => {
                (meta.uid() == u && mode & 0o100 != 0)
                    || (meta.gid() == g && mode & 0o010 != 0)
                    || mode & 0o001 != 0
            }
            _ => mode & 0o001 != 0,
        };
        if !allowed {
            return Err(format!(
                "{} is owned by uid {} with mode {:04o} and is not traversable by user '{SERVICE_USER}'",
                ancestor.display(),
                meta.uid(),
                mode
            ));
        }
    }
    Ok(())
}

#[derive(Debug)]
struct InstallPlan {
    config_file: PathBuf,
    data_dir: PathBuf,
    roots: Vec<PathBuf>,
    port: u16,
    bind: String,
    binary_source: PathBuf,
    user: Option<(u32, u32)>,
    unit_text: String,
}

/// Pure preflight: resolves and validates every path, checks reachability by
/// the service user and renders + validates the unit. Performs no mutations.
fn build_plan(
    cfg: &Config,
    config_path: &Path,
    binary_source: &Path,
) -> std::result::Result<InstallPlan, String> {
    let config_file = fs::canonicalize(config_path)
        .map_err(|e| format!("cannot resolve config {}: {e}", config_path.display()))?;
    let config_dir = config_file
        .parent()
        .ok_or_else(|| format!("config {} has no parent directory", config_file.display()))?
        .to_path_buf();
    let raw_data = if cfg.data_dir.is_absolute() {
        cfg.data_dir.clone()
    } else {
        config_dir.join(&cfg.data_dir)
    };
    let data_dir = canonical_dir(&raw_data, "data directory")?;
    if is_protected(&data_dir) {
        return Err(format!(
            "refusing to use system directory {} as the data directory; use a dedicated subdirectory",
            data_dir.display()
        ));
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    for raw in &cfg.allowed_roots {
        let joined = if raw.is_absolute() {
            raw.clone()
        } else {
            config_dir.join(raw)
        };
        let c = canonical_dir(&joined, "allowed root")?;
        if is_protected(&c) {
            return Err(format!(
                "refusing to hand system directory {} to user '{SERVICE_USER}'; configure a dedicated subdirectory as the allowed root",
                c.display()
            ));
        }
        if !roots.contains(&c) {
            roots.push(c);
        }
    }

    let user = lookup_user(SERVICE_USER);
    if let Some((uid, _)) = user {
        if uid == 0 {
            return Err(format!(
                "existing user '{SERVICE_USER}' has uid 0 (root); refusing to run the service as root"
            ));
        }
    }

    for p in [&config_file, &config_dir, &data_dir]
        .into_iter()
        .chain(roots.iter())
    {
        path_to_unit_str(p)?;
    }
    path_to_unit_str(binary_source)?;
    path_to_unit_str(Path::new(BINARY_PATH))?;

    let (uid, gid) = match user {
        Some((u, g)) => (Some(u), Some(g)),
        None => (None, None),
    };
    let check = |p: &Path, what: &str| -> std::result::Result<(), String> {
        check_traversable_parents(p, uid, gid).map_err(|e| {
            format!(
                "{what} {} is not reachable by service user '{SERVICE_USER}': {e}",
                p.display()
            )
        })
    };
    check(&config_file, "config file")?;
    check(&data_dir, "data directory")?;
    for root in &roots {
        check(root, "allowed root")?;
    }
    check(Path::new(BINARY_PATH), "install target")?;

    if !binary_source.is_file() {
        return Err(format!(
            "running executable {} is not a regular file",
            binary_source.display()
        ));
    }

    let binary = PathBuf::from(BINARY_PATH);
    let unit_text = render_unit(&UnitOptions {
        binary: &binary,
        config_dir: &config_dir,
        data_dir: &data_dir,
        roots: &roots,
        port: cfg.server.port,
    });
    validate_unit(&unit_text)
        .map_err(|errs| format!("rendered unit failed validation: {}", errs.join("; ")))?;
    if unit_leaks_secret(&unit_text, cfg) {
        return Err("rendered unit would contain secret material; refusing to install".into());
    }

    Ok(InstallPlan {
        config_file,
        data_dir,
        roots,
        port: cfg.server.port,
        bind: cfg.server.bind.clone(),
        binary_source: binary_source.to_path_buf(),
        user,
        unit_text,
    })
}

fn print_install_summary(plan: &InstallPlan) {
    println!();
    println!("amo-enc-web systemd installer");
    println!(
        "  Application   : amo-enc-web {} (amo-enc-web)",
        env!("CARGO_PKG_VERSION")
    );
    println!("  Binary source : {}", plan.binary_source.display());
    println!("  Binary target : {BINARY_PATH}");
    println!("  Config        : {}", plan.config_file.display());
    println!("  Config port   : {}", plan.port);
    println!("  Bind address  : {}", plan.bind);
    println!("  Data dir      : {}", plan.data_dir.display());
    if plan.roots.is_empty() {
        println!("  Allowed roots : (none configured)");
    } else {
        println!("  Allowed roots :");
        for root in &plan.roots {
            println!("                  {}", root.display());
        }
    }
    match plan.user {
        Some((uid, gid)) => println!(
            "  Service user  : {SERVICE_USER} (existing, uid {uid}, gid {gid}, unprivileged)"
        ),
        None => println!(
            "  Service user  : {SERVICE_USER} (will be created as a dedicated unprivileged system user)"
        ),
    }
    println!("  Unit file     : {UNIT_PATH}");
    println!("  Boot / restart: enabled at boot, Restart=on-failure");
    println!();
}

fn print_success(plan: &InstallPlan) {
    println!();
    println!("✓ amo-enc-web systemd service installed and running");
    println!("  Unit file  : {UNIT_PATH}");
    println!("  Binary     : {BINARY_PATH}");
    println!("  User/group : {SERVICE_USER}:{SERVICE_USER} (unprivileged)");
    println!(
        "  Config     : {} (preserved, port {})",
        plan.config_file.display(),
        plan.port
    );
    println!("  Data dir   : {} (preserved)", plan.data_dir.display());
    println!();
    println!("Manage the service:");
    println!("  sudo systemctl status {SERVICE_NAME}");
    println!("  sudo systemctl restart {SERVICE_NAME}");
    println!("  sudo systemctl stop {SERVICE_NAME}");
    println!("  sudo systemctl start {SERVICE_NAME}");
    println!("  sudo journalctl -u {SERVICE_NAME} -f");
    println!();
    println!(
        "It starts automatically at boot, restarts on failure and serves the existing vault on port {}.",
        plan.port
    );
}

/// Create the dedicated system user. Returns `(uid, gid)`.
fn create_service_user(data_dir: &Path) -> std::result::Result<(u32, u32), String> {
    let home = path_to_unit_str(data_dir)?;
    let shell = ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("/bin/false");
    let mut errors: Vec<String> = Vec::new();

    if let Some(useradd) = which("useradd") {
        let args = [
            "--system",
            "--user-group",
            "--home-dir",
            home.as_str(),
            "--no-create-home",
            "--shell",
            shell,
            "--comment",
            "amo-enc-web service user",
            SERVICE_USER,
        ];
        match run_raw(&useradd, &args) {
            Ok(out) if out.status.success() => {
                if let Some(ids) = lookup_user(SERVICE_USER) {
                    return Ok(ids);
                }
                errors.push("useradd finished but the user is still missing".into());
            }
            Ok(out) => errors.push(describe_failure("useradd", &out)),
            Err(e) => errors.push(format!("useradd could not run: {e}")),
        }
    }

    if let Some(adduser) = which("adduser") {
        // Debian / Ubuntu style.
        let args = [
            "--system",
            "--group",
            "--home",
            home.as_str(),
            "--no-create-home",
            "--shell",
            shell,
            "--gecos",
            "amo-enc-web service user",
            SERVICE_USER,
        ];
        match run_raw(&adduser, &args) {
            Ok(out) if out.status.success() => {
                if let Some(ids) = lookup_user(SERVICE_USER) {
                    return Ok(ids);
                }
                errors.push("adduser finished but the user is still missing".into());
            }
            Ok(out) => errors.push(describe_failure("adduser", &out)),
            Err(e) => errors.push(format!("adduser could not run: {e}")),
        }

        // BusyBox / Alpine style.
        if let Some(addgroup) = which("addgroup") {
            let _ = run_raw(&addgroup, &["-S", SERVICE_USER]);
        }
        let args = [
            "-S",
            "-D",
            "-H",
            "-h",
            home.as_str(),
            "-s",
            shell,
            "-G",
            SERVICE_USER,
            SERVICE_USER,
        ];
        match run_raw(&adduser, &args) {
            Ok(out) if out.status.success() => {
                if let Some(ids) = lookup_user(SERVICE_USER) {
                    return Ok(ids);
                }
                errors.push("adduser (BusyBox) finished but the user is still missing".into());
            }
            Ok(out) => errors.push(describe_failure("adduser (BusyBox)", &out)),
            Err(e) => errors.push(format!("adduser (BusyBox) could not run: {e}")),
        }
    }

    if errors.is_empty() {
        Err(format!(
            "cannot create service user '{SERVICE_USER}': neither `useradd` nor `adduser` is available"
        ))
    } else {
        Err(format!(
            "could not create service user '{SERVICE_USER}': {}",
            errors.join("; ")
        ))
    }
}

#[derive(Debug)]
struct OwnerChange {
    path: PathBuf,
    uid: u32,
    gid: u32,
    old_mode: Option<u32>,
}

fn record_ownership(
    path: &Path,
    meta: &fs::Metadata,
    new_mode: Option<u32>,
    journal: &mut Vec<OwnerChange>,
) {
    let old_mode = meta.permissions().mode() & 0o7777;
    let changed_mode = new_mode.filter(|m| *m != old_mode).map(|_| old_mode);
    journal.push(OwnerChange {
        path: path.to_path_buf(),
        uid: meta.uid(),
        gid: meta.gid(),
        old_mode: changed_mode,
    });
}

/// Give one regular file to the service user and force `mode` (0600 for the
/// config file). Records the previous state for rollback.
fn chown_file(
    path: &Path,
    uid: u32,
    gid: u32,
    mode: u32,
    journal: &mut Vec<OwnerChange>,
) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    record_ownership(path, &meta, Some(mode), journal);
    let old_mode = meta.permissions().mode() & 0o7777;
    let mut changed = false;
    if meta.uid() != uid || meta.gid() != gid {
        lchown(path, Some(uid), Some(gid))?;
        changed = true;
    }
    if old_mode != mode {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        changed = true;
    }
    if !changed {
        journal.pop();
    }
    Ok(())
}

/// Recursively hand a directory tree to the service user without following
/// symlinks, making sure the owner can read/write (and traverse directories).
fn chown_tree(path: &Path, uid: u32, gid: u32, journal: &mut Vec<OwnerChange>) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    let file_type = meta.file_type();
    let old_mode = meta.permissions().mode() & 0o7777;
    // Symlink targets may live outside the tree and are never chowned.
    if file_type.is_symlink() {
        if meta.uid() != uid || meta.gid() != gid {
            lchown(path, Some(uid), Some(gid))?;
            journal.push(OwnerChange {
                path: path.to_path_buf(),
                uid: meta.uid(),
                gid: meta.gid(),
                old_mode: None,
            });
        }
        return Ok(());
    }

    let (desired_mode, changed_mode) = if file_type.is_dir() {
        let desired = old_mode | 0o700;
        (desired, (desired != old_mode).then_some(old_mode))
    } else if file_type.is_file() {
        let desired = old_mode | 0o600;
        (desired, (desired != old_mode).then_some(old_mode))
    } else {
        (old_mode, None)
    };

    let ownership_changed = meta.uid() != uid || meta.gid() != gid;
    if ownership_changed || changed_mode.is_some() {
        journal.push(OwnerChange {
            path: path.to_path_buf(),
            uid: meta.uid(),
            gid: meta.gid(),
            old_mode: changed_mode,
        });
    }
    if ownership_changed {
        lchown(path, Some(uid), Some(gid))?;
    }
    if changed_mode.is_some() {
        fs::set_permissions(path, fs::Permissions::from_mode(desired_mode))?;
    }
    if file_type.is_dir() {
        for entry in fs::read_dir(path)? {
            chown_tree(&entry?.path(), uid, gid, journal)?;
        }
    }
    Ok(())
}

/// Copy the running executable to `BINARY_PATH`, keeping a backup of any
/// previous binary so rollback can restore it byte for byte.
fn install_binary(source: &Path, dest: &Path, txn: &mut Txn) -> anyhow::Result<()> {
    if source == dest {
        println!("    already running from {BINARY_PATH}; keeping the installed binary");
        return Ok(());
    }
    let parent = dest
        .parent()
        .context("binary target has no parent directory")?;
    fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    let pid = std::process::id();
    let backup = parent.join(format!(".{SERVICE_NAME}.bak.{pid}"));
    let tmp = parent.join(format!(".{SERVICE_NAME}.new.{pid}"));
    let existed = dest.exists();
    if existed {
        fs::copy(dest, &backup)
            .with_context(|| format!("cannot back up existing binary {}", dest.display()))?;
        let _ = fs::set_permissions(&backup, fs::Permissions::from_mode(0o755));
    }
    let result = (|| -> anyhow::Result<()> {
        fs::copy(source, &tmp)
            .with_context(|| format!("cannot copy {} to {}", source.display(), tmp.display()))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        if let Ok(f) = fs::File::open(&tmp) {
            let _ = f.sync_all();
        }
        fs::rename(&tmp, dest)
            .with_context(|| format!("cannot install binary at {}", dest.display()))?;
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        if existed {
            let _ = fs::remove_file(&backup);
        }
        return Err(e);
    }
    txn.binary_installed = true;
    txn.binary_backup = existed.then_some(backup);
    Ok(())
}

fn write_unit_file(bytes: &[u8], mode: u32) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let unit_path = Path::new(UNIT_PATH);
    let parent = unit_path
        .parent()
        .unwrap_or_else(|| Path::new("/etc/systemd/system"));
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{SERVICE_NAME}.service.tmp.{}",
        std::process::id()
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    if let Err(e) = fs::rename(&tmp, unit_path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn write_unit(text: &str, txn: &mut Txn) -> anyhow::Result<()> {
    let unit_path = Path::new(UNIT_PATH);
    txn.old_unit = match fs::read(unit_path) {
        Ok(bytes) => {
            let mode = fs::metadata(unit_path)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o644);
            Some((bytes, mode))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => bail!("cannot read existing {}: {e}", unit_path.display()),
    };
    txn.unit_touched = true;
    write_unit_file(text.as_bytes(), 0o644)
        .map_err(|e| anyhow::anyhow!("cannot write {UNIT_PATH}: {e}"))
}

fn wait_active(sc: &Systemctl, service: &str, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(state) = sc.active(service) {
            if state == "active" {
                return Ok(());
            }
            if state == "failed" {
                break;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    let state = sc.active(service).unwrap_or_else(|| "unknown".into());
    let show = sc
        .run(&[
            "show",
            service,
            "--property=ActiveState,SubState,Result,ExecMainStatus",
            "--no-pager",
        ])
        .unwrap_or_default();
    let logs = which("journalctl")
        .and_then(|j| run_raw(&j, &["-u", service, "-n", "25", "--no-pager"]).ok())
        .map(|o| combined(&o))
        .unwrap_or_default();
    let mut detail = format!("service did not become active (state: {state})");
    if !show.trim().is_empty() {
        detail.push_str(&format!("\n  {}", truncate_chars(show.trim(), 1200)));
    }
    if !logs.trim().is_empty() {
        detail.push_str(&format!(
            "\nrecent logs:\n{}",
            truncate_chars(logs.trim(), 2500)
        ));
    }
    bail!("{detail}")
}

struct Txn {
    sc: Systemctl,
    created_user: bool,
    ownership: Vec<OwnerChange>,
    binary_installed: bool,
    binary_backup: Option<PathBuf>,
    unit_touched: bool,
    old_unit: Option<(Vec<u8>, u32)>,
    daemon_reload_done: bool,
    enabled_attempted: bool,
    start_attempted: bool,
    was_enabled: bool,
    was_active: bool,
}

impl Txn {
    fn new(sc: Systemctl) -> Self {
        let service = format!("{SERVICE_NAME}.service");
        let was_enabled = sc.enabled(&service);
        let was_active = sc.active(&service).as_deref() == Some("active");
        Self {
            sc,
            created_user: false,
            ownership: Vec::new(),
            binary_installed: false,
            binary_backup: None,
            unit_touched: false,
            old_unit: None,
            daemon_reload_done: false,
            enabled_attempted: false,
            start_attempted: false,
            was_enabled,
            was_active,
        }
    }

    fn commit(&mut self) -> io::Result<()> {
        if let Some(backup) = self.binary_backup.take() {
            match fs::remove_file(&backup) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Undo every mutation performed so far. Continues on errors and returns
    /// a list of everything that could not be restored.
    fn rollback(&mut self) -> Vec<String> {
        let mut problems: Vec<String> = Vec::new();
        let service = format!("{SERVICE_NAME}.service");

        if self.start_attempted {
            if let Err(e) = self.sc.run(&["stop", &service]) {
                problems.push(format!("could not stop the service during rollback: {e}"));
            }
        }

        if self.unit_touched {
            let result = match &self.old_unit {
                Some((bytes, mode)) => write_unit_file(bytes, *mode),
                None => match fs::remove_file(UNIT_PATH) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e),
                },
            };
            if let Err(e) = result {
                problems.push(format!("could not restore {UNIT_PATH}: {e}"));
            }
        }

        if self.daemon_reload_done {
            if let Err(e) = self.sc.run(&["daemon-reload"]) {
                problems.push(format!(
                    "systemctl daemon-reload during rollback failed: {e}"
                ));
            }
        }

        if self.enabled_attempted {
            if self.was_enabled {
                if let Err(e) = self.sc.run(&["enable", &service]) {
                    problems.push(format!("could not re-enable the previous service: {e}"));
                }
            } else if let Err(e) = self.sc.run(&["disable", &service]) {
                problems.push(format!(
                    "could not disable the service during rollback: {e}"
                ));
            }
            let _ = self.sc.raw(&["reset-failed", &service]);
        }

        if self.was_active && self.start_attempted {
            if let Err(e) = self.sc.run(&["start", &service]) {
                problems.push(format!(
                    "could not restart the previously running service: {e}"
                ));
            }
        }

        if self.binary_installed {
            let dest = Path::new(BINARY_PATH);
            match self.binary_backup.take() {
                Some(backup) => {
                    if let Err(e) = fs::rename(&backup, dest) {
                        problems.push(format!(
                            "could not restore the previous binary {BINARY_PATH} from {}: {e}",
                            backup.display()
                        ));
                    }
                }
                None => match fs::remove_file(dest) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => problems.push(format!(
                        "could not remove installed binary {BINARY_PATH}: {e}"
                    )),
                },
            }
        }

        for change in self.ownership.drain(..).rev() {
            if let Err(e) = lchown(&change.path, Some(change.uid), Some(change.gid)) {
                problems.push(format!(
                    "could not restore ownership of {}: {e}",
                    change.path.display()
                ));
            }
            if let Some(mode) = change.old_mode {
                if let Err(e) = fs::set_permissions(&change.path, fs::Permissions::from_mode(mode))
                {
                    problems.push(format!(
                        "could not restore permissions of {}: {e}",
                        change.path.display()
                    ));
                }
            }
        }

        if self.created_user {
            let removed = ["userdel", "deluser"]
                .iter()
                .filter_map(|name| which(name))
                .any(|prog| {
                    run_raw(&prog, &[SERVICE_USER])
                        .map(|o| o.status.success())
                        .unwrap_or(false)
                });
            if !removed {
                problems.push(format!(
                    "system user '{SERVICE_USER}' was created during this attempt and could not be removed automatically; remove it manually if it is not needed"
                ));
            }
        }

        problems
    }
}

fn apply_steps(plan: &InstallPlan, txn: &mut Txn) -> Result<()> {
    let service = format!("{SERVICE_NAME}.service");

    // 1. Service user (dedicated, unprivileged).
    let (uid, gid) = match plan.user {
        Some(ids) => ids,
        None => {
            println!("  → creating system user '{SERVICE_USER}'...");
            let ids = create_service_user(&plan.data_dir).map_err(|e| anyhow::anyhow!(e))?;
            txn.created_user = true;
            ids
        }
    };
    if uid == 0 {
        bail!("service user '{SERVICE_USER}' resolves to uid 0 (root); refusing to install a root service");
    }

    // 2. Install the binary.
    println!("  → installing binary to {BINARY_PATH}...");
    install_binary(&plan.binary_source, Path::new(BINARY_PATH), txn)?;

    // 3. Preserve access: hand the config, data dir and roots to the user.
    println!("  → setting ownership and permissions...");
    chown_file(&plan.config_file, uid, gid, 0o600, &mut txn.ownership)
        .map_err(|e| anyhow::anyhow!("cannot secure config {}: {e}", plan.config_file.display()))?;
    chown_tree(&plan.data_dir, uid, gid, &mut txn.ownership).map_err(|e| {
        anyhow::anyhow!(
            "cannot set ownership of data directory {}: {e}",
            plan.data_dir.display()
        )
    })?;
    for root in &plan.roots {
        chown_tree(root, uid, gid, &mut txn.ownership).map_err(|e| {
            anyhow::anyhow!(
                "cannot set ownership of allowed root {}: {e}",
                root.display()
            )
        })?;
    }

    // 4. Write and verify the unit.
    println!("  → writing {UNIT_PATH}...");
    write_unit(&plan.unit_text, txn)?;
    if let Some(analyze) = which("systemd-analyze") {
        let out = run_raw(&analyze, &["verify", UNIT_PATH])
            .map_err(|e| anyhow::anyhow!("cannot run systemd-analyze: {e}"))?;
        if !out.status.success() {
            bail!(
                "systemd-analyze verify rejected {UNIT_PATH}: {}",
                truncate_chars(&combined(&out), 1200)
            );
        }
    }

    // 5. Reload, enable and start.
    println!("  → reloading systemd, enabling at boot and starting...");
    txn.sc
        .run(&["daemon-reload"])
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    txn.daemon_reload_done = true;
    txn.enabled_attempted = true;
    txn.sc
        .run(&["enable", &service])
        .map_err(|e| anyhow::anyhow!("could not enable {service} at boot: {e}"))?;
    txn.start_attempted = true;
    txn.sc
        .run(&["restart", &service])
        .map_err(|e| anyhow::anyhow!("could not start {service}: {e}"))?;
    wait_active(&txn.sc, &service, Duration::from_secs(10))?;
    if txn.sc.failed(&service) {
        bail!("{service} entered the failed state right after starting");
    }
    Ok(())
}

fn apply_install(sc: Systemctl, plan: &InstallPlan) -> Result<()> {
    let mut txn = Txn::new(sc);
    match apply_steps(plan, &mut txn) {
        Ok(()) => {
            if let Err(e) = txn.commit() {
                eprintln!("warning: could not clean up the installer backup: {e}");
            }
            Ok(())
        }
        Err(e) => {
            let problems = txn.rollback();
            let mut msg = format!("{e:#}");
            if problems.is_empty() {
                msg.push_str("\nRollback completed: no service was left partially configured.");
            } else {
                msg.push_str("\nRollback finished with problems:");
                for p in problems {
                    msg.push_str(&format!("\n  - {p}"));
                }
            }
            Err(anyhow::anyhow!(msg))
        }
    }
}

/// `--systemd-on`: interactive install. Returns an error (and leaves no
/// partially configured service) if systemd is unavailable, privileges are
/// missing, or any step including the startup check fails.
pub fn install(config_path: &Path) -> Result<()> {
    if !config_path.exists() {
        bail!(
            "no configuration found at {}; run `amo-enc-web --setup` first (this installer never creates a new vault)",
            config_path.display()
        );
    }
    let cfg = Config::load(config_path)
        .with_context(|| format!("cannot read configuration {}", config_path.display()))?;
    if !is_root() {
        bail!(
            "administrator privileges required: run with sudo, e.g. `sudo amo-enc-web --systemd-on --data-dir {}`",
            config_path.parent().unwrap_or_else(|| Path::new(".")).display()
        );
    }
    if let Some(reason) = systemd_unavailable_reason() {
        bail!("{reason}. The systemd service was NOT installed and nothing was changed.");
    }
    let sc = Systemctl::find().map_err(|e| {
        anyhow::anyhow!("{e}. The systemd service was NOT installed and nothing was changed.")
    })?;
    let binary_source = fs::canonicalize(
        std::env::current_exe().context("cannot determine the running executable")?,
    )
    .context("cannot resolve the running executable path")?;
    if !binary_source.is_file() {
        bail!(
            "running executable {} is not a regular file; nothing was changed",
            binary_source.display()
        );
    }

    let plan = match build_plan(&cfg, config_path, &binary_source) {
        Ok(p) => p,
        Err(msg) => bail!("{msg}. The systemd service was NOT installed and nothing was changed."),
    };

    print_install_summary(&plan);
    if !confirm("Install and start the systemd service now?") {
        println!("Cancelled: nothing was changed.");
        return Ok(());
    }

    apply_install(sc, &plan)?;
    print_success(&plan);
    Ok(())
}

/// `--systemd-off`: stop and disable, then optionally remove the unit file
/// after a second explicit confirmation. Configuration, encrypted files, app
/// data, binary and service user are never deleted.
pub fn uninstall(config_path: &Path) -> Result<()> {
    let service = format!("{SERVICE_NAME}.service");
    let unit_exists = Path::new(UNIT_PATH).exists();

    if let Some(reason) = systemd_unavailable_reason() {
        if unit_exists {
            bail!(
                "{reason}; the existing unit {UNIT_PATH} cannot be stopped or disabled safely on this host. Nothing was changed."
            );
        }
        println!(
            "amo-enc-web systemd service is not installed (no unit at {UNIT_PATH}); nothing to do."
        );
        return Ok(());
    }

    let sc = Systemctl::find().map_err(|e| anyhow::anyhow!(e))?;
    if !sc.known(&service) {
        println!("amo-enc-web systemd service is not installed at {UNIT_PATH}; nothing to do.");
        return Ok(());
    }
    if !is_root() {
        bail!(
            "administrator privileges required: run with sudo, e.g. `sudo amo-enc-web --systemd-off --data-dir {}`",
            config_path.parent().unwrap_or_else(|| Path::new(".")).display()
        );
    }

    let cfg = Config::load(config_path).ok();
    let state = sc.active(&service).unwrap_or_else(|| "unknown".into());
    let enabled = match sc.raw(&["is-enabled", &service]) {
        Ok(out) => {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if s.is_empty() {
                "unknown".into()
            } else {
                s
            }
        }
        Err(_) => "unknown".into(),
    };

    println!();
    println!("amo-enc-web systemd uninstaller");
    println!("  Unit file    : {UNIT_PATH}");
    println!("  Active state : {state}");
    println!("  Boot enabled : {enabled}");
    if let Some(c) = &cfg {
        println!("  Config kept  : {} (never deleted)", config_path.display());
        println!("  Data kept    : {} (never deleted)", c.data_dir.display());
    }
    println!(
        "  Preserved    : config.toml, encrypted files, app data, {BINARY_PATH}, user '{SERVICE_USER}'"
    );
    println!();

    if !confirm(&format!("Stop and disable {SERVICE_NAME}?")) {
        println!("Cancelled: the service was left unchanged.");
        return Ok(());
    }

    sc.run(&["stop", &service])
        .map_err(|e| anyhow::anyhow!("could not stop {service}: {e}"))?;
    let after = sc.active(&service).unwrap_or_else(|| "unknown".into());
    if matches!(
        after.as_str(),
        "active" | "activating" | "reloading" | "deactivating"
    ) {
        bail!(
            "`systemctl stop {service}` reported success but the service is still {after}; nothing else was changed"
        );
    }
    println!("  ✓ stopped (state: {after})");

    sc.run(&["disable", &service]).map_err(|e| {
        anyhow::anyhow!("the service was stopped but could not be disabled at boot: {e}")
    })?;
    println!("  ✓ disabled at boot");
    println!("  Config, encrypted files and app data were not touched.");

    if !confirm(&format!(
        "Also remove the unit file {UNIT_PATH}? (the binary and user '{SERVICE_USER}' are kept)"
    )) {
        println!(
            "Unit file kept. Re-enable later with: sudo systemctl enable --now {SERVICE_NAME}"
        );
        return Ok(());
    }

    let backup = fs::read(UNIT_PATH).ok();
    match fs::remove_file(UNIT_PATH) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            bail!("the service is stopped and disabled, but {UNIT_PATH} could not be removed: {e}")
        }
    }
    if let Err(e) = sc.run(&["daemon-reload"]) {
        if let Some(bytes) = backup {
            let _ = write_unit_file(&bytes, 0o644);
        }
        let _ = sc.run(&["daemon-reload"]);
        bail!(
            "the service is stopped and disabled, but systemd could not reload after removing {UNIT_PATH}: {e}. The unit file was restored; fix the systemd error and try again."
        );
    }
    let _ = sc.raw(&["reset-failed", &service]);
    println!("  ✓ unit file removed; systemd reloaded");
    println!();
    println!("Uninstall complete: service stopped and disabled, unit file removed.");
    println!(
        "Preserved: config, encrypted files, app data, {BINARY_PATH} and user '{SERVICE_USER}'."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg(data_dir: &Path, roots: &[&Path], port: u16) -> Config {
        let mut cfg: Config = toml::from_str(
            r#"
            data_dir = "/tmp/placeholder"
            allowed_roots = []
            chunk_size = 1048576
            master_verifier = "SECRET-MASTER-VERIFIER-0123456789"
            [server]
            bind = "127.0.0.1"
            port = 8000
            [auth]
            username = "admin"
            password_hash = "SECRET-LOGIN-HASH-abcdef0123456789"
            [kdf]
            m_kib = 1024
            t = 1
            p = 1
            salt = "SECRET-KDF-SALT-9876543210"
            "#,
        )
        .unwrap();
        cfg.data_dir = data_dir.to_path_buf();
        cfg.allowed_roots = roots.iter().map(|p| p.to_path_buf()).collect();
        cfg.server.port = port;
        cfg
    }

    fn render(dir: &Path, roots: &[&Path], port: u16) -> String {
        let binary = PathBuf::from(BINARY_PATH);
        let root_bufs: Vec<PathBuf> = roots.iter().map(|p| p.to_path_buf()).collect();
        render_unit(&UnitOptions {
            binary: &binary,
            config_dir: dir,
            data_dir: dir,
            roots: &root_bufs,
            port,
        })
    }

    #[test]
    fn unit_has_required_directives_and_hardening() {
        let dir = Path::new("/var/lib/amo-enc-web");
        let roots = [Path::new("/srv/files")];
        let unit = render(dir, &roots, 8000);
        validate_unit(&unit).unwrap();
        for needle in [
            "[Unit]",
            "[Service]",
            "[Install]",
            "User=amo-enc-web",
            "Group=amo-enc-web",
            "WorkingDirectory=\"/var/lib/amo-enc-web\"",
            "Environment=\"AMO_DATA_DIR=/var/lib/amo-enc-web\"",
            "ExecStart=\"/usr/local/bin/amo-enc-web\"",
            "Restart=on-failure",
            "RestartSec=3",
            "KillSignal=SIGINT",
            "NoNewPrivileges=true",
            "ProtectSystem=strict",
            "ProtectHome=true",
            "PrivateTmp=true",
            "PrivateDevices=true",
            "RestrictSUIDSGID=true",
            "MemoryDenyWriteExecute=true",
            "SystemCallFilter=@system-service",
            "WantedBy=multi-user.target",
            "ReadWritePaths=\"/srv/files\" \"/var/lib/amo-enc-web\"",
            "CapabilityBoundingSet=\n",
        ] {
            assert!(unit.contains(needle), "missing {needle:?} in:\n{unit}");
        }
        assert!(!unit.contains("User=root"));
        assert!(!unit.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE"));
    }

    #[test]
    fn privileged_port_gets_only_net_bind_capability() {
        let unit = render(Path::new("/var/lib/amo-enc-web"), &[], 443);
        validate_unit(&unit).unwrap();
        assert!(unit.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"));
        assert!(unit.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE\n"));
        assert!(!unit.contains("AmbientCapabilities=CAP_NET_ADMIN"));
    }

    #[test]
    fn quoting_escapes_spaces_quotes_specifiers_and_newlines() {
        let unit = render(
            Path::new("/srv/My Vault/100% \"safe\""),
            &[Path::new("/srv/Shared Files/a%b")],
            8000,
        );
        assert!(unit.contains("WorkingDirectory=\"/srv/My Vault/100%% \\\"safe\\\"\""));
        assert!(unit.contains("Environment=\"AMO_DATA_DIR=/srv/My Vault/100%% \\\"safe\\\"\""));
        assert!(unit.contains(
            "ReadWritePaths=\"/srv/My Vault/100%% \\\"safe\\\"\" \"/srv/Shared Files/a%%b\""
        ));
        // No raw newline ever comes from a quoted value.
        for line in unit.lines() {
            assert!(!line.contains("100%\n"));
        }
        validate_unit(&unit).unwrap();
    }

    #[test]
    fn protect_home_and_private_tmp_are_disabled_when_paths_need_them() {
        let home_unit = render(Path::new("/home/alice/.amo-enc-web"), &[], 8000);
        assert!(!home_unit.contains("ProtectHome=true"));
        assert!(home_unit.contains("ProtectHome is off"));
        assert!(home_unit.contains("PrivateTmp=true"));
        validate_unit(&home_unit).unwrap();

        let tmp_unit = render(
            Path::new("/tmp/amo-data"),
            &[Path::new("/var/tmp/shared")],
            8000,
        );
        assert!(!tmp_unit.contains("PrivateTmp=true"));
        assert!(tmp_unit.contains("PrivateTmp is off"));
        assert!(tmp_unit.contains("ProtectHome=true"));
        validate_unit(&tmp_unit).unwrap();

        let root_unit = render(Path::new("/var/lib/amo"), &[Path::new("/root/files")], 8000);
        assert!(!root_unit.contains("ProtectHome=true"));
        validate_unit(&root_unit).unwrap();
    }

    #[test]
    fn read_write_paths_are_collapsed() {
        let unit = render(
            Path::new("/srv/vault/data"),
            &[
                Path::new("/srv/vault"),
                Path::new("/srv/vault/data"),
                Path::new("/data2"),
            ],
            8000,
        );
        let line = unit
            .lines()
            .find(|l| l.starts_with("ReadWritePaths="))
            .unwrap();
        assert_eq!(line, "ReadWritePaths=\"/data2\" \"/srv/vault\"");
    }

    #[test]
    fn validate_rejects_root_weak_or_leaky_units() {
        let good = render(Path::new("/var/lib/amo"), &[], 8000);
        assert!(validate_unit(&good).is_ok());

        let root = good.replace("User=amo-enc-web", "User=root");
        let errs = validate_unit(&root).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("root")));
        assert!(errs.iter().any(|e| e.contains("unexpected User")));

        let no_restart = good.replace("Restart=on-failure\n", "");
        assert!(validate_unit(&no_restart)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("Restart=on-failure")));

        let leak = format!("{good}\nEnvironment=MASTER_PASSWORD=hunter2\n");
        assert!(validate_unit(&leak)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("secret material")));

        let broad_caps = good.replace(
            "CapabilityBoundingSet=\n",
            "CapabilityBoundingSet=CAP_SYS_ADMIN\n",
        );
        assert!(validate_unit(&broad_caps)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("CapabilityBoundingSet")));
    }

    #[test]
    fn rendered_unit_never_contains_config_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = tempfile::tempdir().unwrap();
        let cfg = sample_cfg(dir.path(), &[root_dir.path()], 8123);
        let unit_text = render(dir.path(), &[root_dir.path()], 8123);
        for secret in [&cfg.master_verifier, &cfg.auth.password_hash, &cfg.kdf.salt] {
            assert!(!unit_text.contains(secret.as_str()));
        }
        assert!(!unit_leaks_secret(&unit_text, &cfg));
        assert!(unit_leaks_secret(
            &format!("{unit_text}\n# {}\n", cfg.master_verifier),
            &cfg
        ));
        // The unit references the existing config dir and preserves the port.
        assert!(unit_text.contains(&format!("AMO_DATA_DIR={}", dir.path().display())));
    }

    #[test]
    fn protected_directories_are_refused() {
        for p in [
            "/", "/etc", "/home", "/root", "/usr", "/var", "/tmp", "/srv",
        ] {
            assert!(is_protected(Path::new(p)), "{p} should be protected");
        }
        for p in [
            "/var/lib/amo-enc-web",
            "/srv/amo-enc-web",
            "/home/alice/.amo-enc-web",
            "/tmp/amo-test-data",
        ] {
            assert!(!is_protected(Path::new(p)), "{p} should be allowed");
        }
    }

    #[test]
    fn traversal_requires_execute_permission_for_the_service_user() {
        let dir = tempfile::tempdir().unwrap();
        let open = dir.path().join("open");
        let closed = dir.path().join("closed");
        let nested = closed.join("vault");
        fs::create_dir_all(&open).unwrap();
        fs::create_dir_all(&nested).unwrap();

        // 0755 ancestors are traversable even by an unrelated uid.
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            check_traversable_parents(&open.join("config.toml"), Some(12345), Some(12345)).is_ok()
        );

        // A 0700 directory owned by someone else is not.
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
        let err = check_traversable_parents(&nested.join("config.toml"), Some(12345), Some(12345))
            .unwrap_err();
        assert!(err.contains("not traversable"), "{err}");

        // If the service user is the owner, 0700 is fine.
        let me = unsafe { libc::geteuid() };
        let my_gid = unsafe { libc::getegid() };
        assert!(
            check_traversable_parents(&nested.join("config.toml"), Some(me), Some(my_gid)).is_ok()
        );
    }

    #[test]
    fn build_plan_refuses_protected_roots_and_missing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let files = dir.path().join("files");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&files).unwrap();
        let cfg_path = data.join("config.toml");
        sample_cfg(&data, &[&files], 8000).save(&cfg_path).unwrap();

        // Protected roots (/etc, /) are rejected before any mutation.
        let cfg = sample_cfg(&data, &[Path::new("/etc")], 8000);
        let err = build_plan(&cfg, &cfg_path, Path::new(BINARY_PATH)).unwrap_err();
        assert!(err.contains("refusing to hand system directory"), "{err}");

        let cfg = sample_cfg(Path::new("/etc"), &[&files], 8000);
        let err = build_plan(&cfg, &cfg_path, Path::new(BINARY_PATH)).unwrap_err();
        assert!(err.contains("refusing to use system directory"), "{err}");

        // Missing allowed roots are rejected.
        let cfg = sample_cfg(&data, &[&dir.path().join("missing")], 8000);
        let err = build_plan(&cfg, &cfg_path, Path::new(BINARY_PATH)).unwrap_err();
        assert!(err.contains("allowed root"), "{err}");
    }

    #[test]
    fn build_plan_renders_a_valid_unit_and_never_mutates() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let files = dir.path().join("files");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&files).unwrap();
        // The vault must be reachable by "other" when the service user does
        // not exist yet, so mirror a real deployment directory.
        for p in [dir.path(), &data, &files] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cfg_path = data.join("config.toml");
        let cfg = sample_cfg(&data, &[&files], 8123);
        cfg.save(&cfg_path).unwrap();

        // The binary source must exist and be resolvable.
        let fake_bin = dir.path().join("amo-enc-web");
        fs::write(&fake_bin, b"#!/bin/sh\n").unwrap();
        let plan = build_plan(&cfg, &cfg_path, &fake_bin).unwrap();
        assert_eq!(plan.port, 8123);
        assert_eq!(plan.data_dir, fs::canonicalize(&data).unwrap());
        assert_eq!(plan.roots, vec![fs::canonicalize(&files).unwrap()]);
        validate_unit(&plan.unit_text).unwrap();
        assert!(plan.unit_text.contains("Environment=\"AMO_DATA_DIR="));
        assert!(plan.unit_text.contains(&format!(
            "WorkingDirectory=\"{}\"",
            fs::canonicalize(&data).unwrap().display()
        )));
        assert!(!unit_leaks_secret(&plan.unit_text, &cfg));
        // Read-only planning: config file mode and owner are untouched.
        let meta = fs::metadata(&cfg_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn non_utf8_and_newline_paths_cannot_be_written_to_a_unit() {
        let bad = Path::new("/srv/bad\npath");
        assert!(path_to_unit_str(bad).is_err());
        let good = Path::new("/srv/good path/100%");
        assert_eq!(path_to_unit_str(good).unwrap(), "/srv/good path/100%");
    }

    #[test]
    fn collision_of_parent_and_child_paths_is_collapsed() {
        let paths = collapse_paths(vec![
            PathBuf::from("/srv/vault/data"),
            PathBuf::from("/srv/vault"),
            PathBuf::from("/srv/vault-other"),
            PathBuf::from("/srv/vault"),
        ]);
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/srv/vault"),
                PathBuf::from("/srv/vault-other")
            ]
        );
    }
}
