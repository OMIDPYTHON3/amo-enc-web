use amo_enc_web::config::Config;
use amo_enc_web::fs_service::{AppState, FsService};
use amo_enc_web::{security, setup, store, web};
use clap::{Arg, Command};
use std::sync::{Arc, Mutex};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn cli() -> Command {
    Command::new("amo-enc-web")
        .version(VERSION)
        .about(
            "Encrypted file manager: encrypts files in place, streams decrypted media on demand.",
        )
        .arg(
            Arg::new("setup")
                .long("setup")
                .action(clap::ArgAction::SetTrue)
                .help("Run the first-run setup wizard again (rewrites config.toml)"),
        )
        .arg(
            Arg::new("config")
                .long("config")
                .action(clap::ArgAction::SetTrue)
                .help("Print the path of config.toml and exit"),
        )
        .arg(
            Arg::new("data-dir")
                .long("data-dir")
                .value_name("DIR")
                .help("Directory holding config.toml and the database"),
        )
        .arg(
            Arg::new("host")
                .long("host")
                .visible_alias("bind")
                .value_name("ADDR")
                .help("Bind address to listen on (default: config value, initially 127.0.0.1)"),
        )
        .arg(
            Arg::new("port")
                .short('p')
                .long("p")
                .visible_alias("port")
                .value_name("PORT")
                .value_parser(clap::value_parser!(u16).range(1..=65535))
                .help("TCP port to listen on (default: config value, initially 8000)"),
        )
        .arg(
            Arg::new("systemd-on")
                .long("systemd-on")
                .action(clap::ArgAction::SetTrue)
                .conflicts_with_all(["systemd-off", "setup", "config", "host", "port"])
                .help(
                    "Interactively install and start a hardened systemd service \
                     (requires root, systemd and an existing config; never runs as root)",
                ),
        )
        .arg(
            Arg::new("systemd-off")
                .long("systemd-off")
                .action(clap::ArgAction::SetTrue)
                .conflicts_with_all(["systemd-on", "setup", "config", "host", "port"])
                .help(
                    "Stop and disable the systemd service, optionally remove its unit \
                     (never deletes config, encrypted files or app data)",
                ),
        )
        .after_help(
            "Examples:\n  amo-enc-web --setup\n  amo-enc-web --host 0.0.0.0 --p 8005\n  amo-enc-web --config\n  sudo amo-enc-web --data-dir /var/lib/amo-enc-web --systemd-on\n  sudo amo-enc-web --data-dir /var/lib/amo-enc-web --systemd-off",
        )
}

fn config_path(data_dir: Option<&str>) -> std::path::PathBuf {
    if let Some(dir) = data_dir {
        return std::path::PathBuf::from(dir).join(amo_enc_web::config::CONFIG_FILE);
    }
    if let Ok(dir) = std::env::var("AMO_DATA_DIR") {
        return std::path::PathBuf::from(dir).join(amo_enc_web::config::CONFIG_FILE);
    }
    if let Some(home) = std::env::var_os("HOME") {
        return std::path::PathBuf::from(home)
            .join(".amo-enc-web")
            .join(amo_enc_web::config::CONFIG_FILE);
    }
    std::path::PathBuf::from("config.toml")
}

fn main() {
    let matches = cli().get_matches();
    let data_dir_arg = matches.get_one::<String>("data-dir").map(String::as_str);
    let path = config_path(data_dir_arg);
    if matches.get_flag("systemd-on") {
        if let Err(e) = amo_enc_web::systemd::install(&path) {
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    if matches.get_flag("systemd-off") {
        if let Err(e) = amo_enc_web::systemd::uninstall(&path) {
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    if matches.get_flag("config") {
        println!("{}", path.display());
        return;
    }
    let force_setup = matches.get_flag("setup");
    let host_override = matches.get_one::<String>("host").map(String::as_str);
    let port_override = matches.get_one::<u16>("port").copied();
    let run = || -> anyhow::Result<()> {
        let mut cfg = if force_setup || !path.exists() {
            if !path.exists() {
                println!("No configuration found at {}", path.display());
            }
            // The flags also seed the wizard defaults, so an interactive
            // `--setup --host 0.0.0.0 --p 8005` writes those values.
            setup::run_wizard_with_defaults(
                &path,
                host_override.unwrap_or("127.0.0.1"),
                port_override.unwrap_or(8000),
            )?
        } else {
            Config::load(&path)?
        };
        if let Some(dir) = data_dir_arg {
            cfg.data_dir = std::path::PathBuf::from(dir);
        }
        // CLI flags always win over the saved config for this run.
        if let Some(host) = host_override {
            cfg.server.bind = host.to_string();
        }
        if let Some(port) = port_override {
            cfg.server.port = port;
        }
        serve(cfg, path)
    };
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

/// Build the shared application state from a configuration. Exposed so the
/// binary and the integration tests construct identical state.
pub fn build_state(cfg: Arc<Config>, store: Arc<store::Store>) -> Arc<AppState> {
    build_state_with_config(cfg, store, None)
}

/// Build the shared application state and remember the `config.toml` path so
/// web settings changes can be persisted.
pub fn build_state_with_config(
    cfg: Arc<Config>,
    store: Arc<store::Store>,
    config_path: Option<std::path::PathBuf>,
) -> Arc<AppState> {
    let fs = FsService::new(cfg.clone(), store.clone());
    let algorithm = cfg
        .encryption_algorithm()
        .unwrap_or(amo_enc_web::crypto::format::Algorithm::XChaCha20Poly1305);
    Arc::new(AppState {
        throttle: security::LoginThrottle::new(
            cfg.security.login_max_attempts,
            std::time::Duration::from_secs(cfg.security.login_window_secs),
        ),
        sessions: security::SessionStore::new(std::time::Duration::from_secs(
            cfg.auth.session_minutes * 60,
        )),
        key: Mutex::new(None),
        config: cfg,
        store,
        fs,
        algorithm: Mutex::new(algorithm),
        config_path,
    })
}

fn serve(cfg: Config, path: std::path::PathBuf) -> anyhow::Result<()> {
    let cfg = Arc::new(cfg);
    std::fs::create_dir_all(&cfg.data_dir)?;
    let db_path = cfg.data_dir.join("amo-enc-web.sqlite");
    let store = Arc::new(store::Store::open(&db_path)?);
    let app = build_state_with_config(cfg.clone(), store, Some(path.clone()));
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();
    let router = web::build_router(app);
    let bind_display = cfg.bind_addr();
    let addr: std::net::SocketAddr = bind_display
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid bind address {}: {e}", bind_display))?;
    println!("amo-enc-web {VERSION}");
    println!("  config : {}", path.display());
    println!("  data   : {}", cfg.data_dir.display());
    for r in &cfg.allowed_roots {
        println!("  root   : {}", r.display());
    }
    println!("  web    : http://{addr}");
    println!("  status : vault locked - log in and unlock with the master password");
    if !is_loopback_bind(&cfg.server.bind) {
        eprintln!(
            "  warning: binding to {} (non-loopback) exposes amo-enc-web to the network; \
             use a reverse proxy with TLS and restrict access",
            cfg.server.bind
        );
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let listener = match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(e) => anyhow::bail!("cannot bind {addr}: {e}"),
        };
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            println!();
            println!("shutting down...");
        })
        .await?;
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(())
}

/// True when a bind address only accepts local connections. Anything else
/// (`0.0.0.0`, a LAN IP, a hostname other than `localhost`, ...) is exposed
/// to the network and triggers a startup warning.
fn is_loopback_bind(bind: &str) -> bool {
    let trimmed = bind.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_port_flags() {
        let m = cli()
            .try_get_matches_from(["amo-enc-web", "--host", "0.0.0.0", "--p", "8005"])
            .unwrap();
        assert_eq!(m.get_one::<String>("host").unwrap(), "0.0.0.0");
        assert_eq!(m.get_one::<u16>("port").copied(), Some(8005));

        // Long alias and short alias both work.
        let m = cli()
            .try_get_matches_from(["amo-enc-web", "--port", "9000"])
            .unwrap();
        assert_eq!(m.get_one::<u16>("port").copied(), Some(9000));
        let m = cli()
            .try_get_matches_from(["amo-enc-web", "--bind", "::", "-p", "443"])
            .unwrap();
        assert_eq!(m.get_one::<String>("host").unwrap(), "::");
        assert_eq!(m.get_one::<u16>("port").copied(), Some(443));

        // Defaults stay None so config values are preserved when flags are absent.
        let m = cli().try_get_matches_from(["amo-enc-web"]).unwrap();
        assert!(m.get_one::<String>("host").is_none());
        assert!(m.get_one::<u16>("port").is_none());

        // Out-of-range ports and unknown flags are rejected.
        assert!(cli()
            .try_get_matches_from(["amo-enc-web", "--p", "0"])
            .is_err());
        assert!(cli()
            .try_get_matches_from(["amo-enc-web", "--p", "70000"])
            .is_err());
        assert!(cli()
            .try_get_matches_from(["amo-enc-web", "--p", "abc"])
            .is_err());
    }

    #[test]
    fn systemd_flags_parse_and_conflict_cleanly() {
        let m = cli()
            .try_get_matches_from(["amo-enc-web", "--systemd-on"])
            .unwrap();
        assert!(m.get_flag("systemd-on"));
        assert!(!m.get_flag("systemd-off"));

        let m = cli()
            .try_get_matches_from(["amo-enc-web", "--systemd-off"])
            .unwrap();
        assert!(m.get_flag("systemd-off"));

        // Both at once, or combined with flags that only affect a foreground
        // run, are rejected instead of silently ignored.
        for argv in [
            vec!["amo-enc-web", "--systemd-on", "--systemd-off"],
            vec!["amo-enc-web", "--systemd-on", "--setup"],
            vec!["amo-enc-web", "--systemd-on", "--config"],
            vec!["amo-enc-web", "--systemd-off", "--host", "0.0.0.0"],
            vec!["amo-enc-web", "--systemd-on", "-p", "9000"],
        ] {
            assert!(
                cli().try_get_matches_from(argv.clone()).is_err(),
                "expected conflict for {argv:?}"
            );
        }

        // --data-dir is allowed and `--help` documents both flags.
        let m = cli()
            .try_get_matches_from([
                "amo-enc-web",
                "--systemd-on",
                "--data-dir",
                "/var/lib/amo-enc-web",
            ])
            .unwrap();
        assert_eq!(
            m.get_one::<String>("data-dir").unwrap(),
            "/var/lib/amo-enc-web"
        );
        let help = cli().render_help().to_string();
        assert!(help.contains("--systemd-on"));
        assert!(help.contains("--systemd-off"));
    }

    #[test]
    fn loopback_detection() {
        assert!(is_loopback_bind("127.0.0.1"));
        assert!(is_loopback_bind("127.0.0.2"));
        assert!(is_loopback_bind("localhost"));
        assert!(is_loopback_bind("LOCALHOST"));
        assert!(is_loopback_bind("::1"));
        assert!(is_loopback_bind("[::1]"));
        assert!(!is_loopback_bind("0.0.0.0"));
        assert!(!is_loopback_bind("::"));
        assert!(!is_loopback_bind("192.168.1.10"));
        assert!(!is_loopback_bind("example.com"));
        assert!(!is_loopback_bind(""));
    }
}
