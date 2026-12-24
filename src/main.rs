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
    if matches.get_flag("config") {
        println!("{}", path.display());
        return;
    }
    let force_setup = matches.get_flag("setup");
    let run = || -> anyhow::Result<()> {
        let mut cfg = if force_setup || !path.exists() {
            if !path.exists() {
                println!("No configuration found at {}", path.display());
            }
            setup::run_wizard(&path)?
        } else {
            Config::load(&path)?
        };
        if let Some(dir) = data_dir_arg {
            cfg.data_dir = std::path::PathBuf::from(dir);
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
    let fs = FsService::new(cfg.clone(), store.clone());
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
    })
}

fn serve(cfg: Config, path: std::path::PathBuf) -> anyhow::Result<()> {
    let cfg = Arc::new(cfg);
    std::fs::create_dir_all(&cfg.data_dir)?;
    let db_path = cfg.data_dir.join("amo-enc-web.sqlite");
    let store = Arc::new(store::Store::open(&db_path)?);
    let app = build_state(cfg.clone(), store);
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();
    let router = web::build_router(app);
    let addr: std::net::SocketAddr = cfg.bind_addr().parse()?;
    println!("amo-enc-web {VERSION}");
    println!("  config : {}", path.display());
    println!("  data   : {}", cfg.data_dir.display());
    for r in &cfg.allowed_roots {
        println!("  root   : {}", r.display());
    }
    println!("  web    : http://{addr}");
    println!("  status : vault locked - log in and unlock with the master password");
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
