use std::path::PathBuf;

use anyhow::Result;
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use easy_codex::config::{AppConfig, CompactFallback, standard_config_path};
use easy_codex::logging::{
    DEFAULT_MAX_LOG_BACKUPS, DEFAULT_MAX_LOG_BYTES, RotatingFileWriter, rotate_oversized_file,
};
use easy_codex::net;
use easy_codex::pool::oauth::{OAuthRefresher, parse_codex_auth_file, run_browser_oauth_login};
use easy_codex::pool::store::AccountStore;
use easy_codex::proxy::{self, AppState};
use easy_codex::quota;
use easy_codex::safety::{redact_id, redact_url};
use easy_codex::service;
use easy_codex::update::{self, DEFAULT_GITHUB_REPO, UpdateOptions};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "easy-codex",
    version,
    about = "Lightweight, safety-first local Codex proxy with custom compaction model routing and optional account pool"
)]
struct Cli {
    /// Path to TOML configuration file (defaults to ./config.toml or ~/.config/easy-codex/config.toml)
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the local loopback proxy daemon in the foreground (HTTP SSE + WebSocket)
    Serve {
        /// Optional path for size-rotated daemon log file (5 MiB x 3 backups, 0600 permissions)
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
    /// Show live daemon health, RSS memory usage, compaction metrics, and Codex integration status
    Status,
    /// Show live Codex 5h & weekly remaining quota for local Codex and all pool accounts
    Quota {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Run a comprehensive self-check across binary, config, launchd service, proxy, Codex config, and pool
    Doctor,
    /// Incrementally update Easy-Codex from GitHub Releases (precompiled) or GitHub source with automatic rollback
    Update {
        /// Only check if a newer version is available without installing
        #[arg(long)]
        check: bool,
        /// Force incremental git pull + cargo build --release from GitHub source instead of Release binaries
        #[arg(long)]
        from_source: bool,
        /// Install a specific GitHub Release tag (e.g. v0.1.1)
        #[arg(long)]
        version: Option<String>,
        /// Reinstall even if already on the latest version
        #[arg(long)]
        force: bool,
        /// Update binary only without restarting the running launchd daemon
        #[arg(long)]
        no_restart: bool,
        /// Override GitHub repository (owner/name)
        #[arg(long, default_value = DEFAULT_GITHUB_REPO)]
        repo: String,
    },
    /// Install, inspect, restart, or uninstall the macOS launchd auto-start background service
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
    /// One-command uninstall: stop background service, rollback ~/.codex/config.toml, and clean up
    Uninstall {
        /// Also remove ~/.config/easy-codex and encrypted ~/.local/share/easy-codex data
        #[arg(long)]
        purge: bool,
    },
    /// Manage local encrypted Codex account pool (browser OAuth login / import / status)
    Account {
        #[command(subcommand)]
        action: AccountCommands,
    },
    /// Initialize, inspect, or quickly update configuration
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },
}

#[derive(Debug, Subcommand)]
enum ServiceCommands {
    /// Install binary to ~/.local/bin, enable macOS launchd auto-start + crash KeepAlive, and attach Codex
    Install {
        /// Do not modify ~/.codex/config.toml (manual integration)
        #[arg(long)]
        no_codex_config: bool,
    },
    /// Stop and remove the launchd background service and rollback ~/.codex/config.toml
    Uninstall,
    /// Show launchd service status, live RSS memory usage, and compaction stats
    Status,
    /// Restart the running launchd background service
    Restart,
    /// Show recent sanitized daemon logs
    Logs {
        /// Number of trailing lines to show
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
    },
}

#[derive(Debug, Subcommand)]
enum AccountCommands {
    /// Add an account via official Codex OAuth 2.0 PKCE browser login (never touches ~/.codex/auth.json)
    Login {
        /// Human-friendly label for this account (e.g. b, backup1, team)
        #[arg(short, long)]
        label: String,
        /// Print the OAuth URL without auto-opening default browser (ideal for incognito / second Chrome profile)
        #[arg(long)]
        no_browser: bool,
        /// Login callback timeout in seconds
        #[arg(long, default_value_t = 300)]
        timeout: u64,
    },
    /// Import an existing Codex auth.json into the encrypted local pool
    Import {
        /// Human-friendly label for this account (e.g. main, backup1)
        #[arg(short, long)]
        label: String,
        /// Path to Codex auth.json (defaults to ~/.codex/auth.json)
        #[arg(short, long)]
        file: Option<PathBuf>,
    },
    /// List accounts in the local pool (secrets redacted)
    List,
    /// Check / refresh token health for one or all accounts in the pool
    Check {
        /// Optional account label or ID (checks all active accounts if omitted)
        id_or_label: Option<String>,
    },
    /// Enable an account
    Enable { id_or_label: String },
    /// Disable an account without deleting it
    Disable { id_or_label: String },
    /// Remove an account from the local pool
    Remove { id_or_label: String },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FallbackArg {
    Plaintext,
    OriginalModel,
    Error,
}

impl From<FallbackArg> for CompactFallback {
    fn from(value: FallbackArg) -> Self {
        match value {
            FallbackArg::Plaintext => CompactFallback::Plaintext,
            FallbackArg::OriginalModel => CompactFallback::OriginalModel,
            FallbackArg::Error => CompactFallback::Error,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ConfigCommands {
    /// Write a default config.toml to the given path (defaults to ~/.config/easy-codex/config.toml)
    Init {
        path: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Print effective validated configuration
    Show,
    /// Quickly switch compaction failure fallback mode (plaintext | original-model | error)
    SetFallback {
        /// Fallback mode when native compaction on compact.model fails
        #[arg(value_enum)]
        mode: FallbackArg,
        /// Do not auto-restart the background service after updating config
        #[arg(long)]
        no_restart: bool,
    },
    /// Quickly change the compaction model (e.g. gpt-6-luna)
    SetModel {
        model: String,
        /// Do not auto-restart the background service after updating config
        #[arg(long)]
        no_restart: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let log_file = match &cli.command {
        Commands::Serve { log_file } => log_file.clone(),
        _ => None,
    };
    init_tracing(log_file.as_deref())?;

    match cli.command {
        Commands::Config { action } => {
            handle_config_cmd(cli.config.as_deref(), action).await
        }
        Commands::Account { action } => {
            let cfg = AppConfig::load(cli.config.as_deref())?;
            handle_account_cmd(&cfg, action).await
        }
        Commands::Status => {
            let cfg = AppConfig::load(cli.config.as_deref())?;
            service::print_status(&cfg).await
        }
        Commands::Quota { json } => {
            let cfg = AppConfig::load(cli.config.as_deref())?;
            quota::run_quota_command(&cfg, json).await
        }
        Commands::Doctor => {
            let cfg = AppConfig::load(cli.config.as_deref())?;
            service::run_doctor(&cfg).await
        }
        Commands::Update {
            check,
            from_source,
            version,
            force,
            no_restart,
            repo,
        } => {
            let cfg = AppConfig::load(cli.config.as_deref())?;
            update::run_update(
                &cfg,
                UpdateOptions {
                    check_only: check,
                    from_source,
                    target_version: version,
                    force,
                    no_restart,
                    repo,
                },
            )
            .await
        }
        Commands::Service { action } => {
            let cfg = AppConfig::load(cli.config.as_deref())?;
            handle_service_cmd(&cfg, action).await
        }
        Commands::Uninstall { purge } => service::full_uninstall(purge),
        Commands::Serve { .. } => {
            let cfg = AppConfig::load(cli.config.as_deref())?;
            run_server(cfg).await
        }
    }
}

fn init_tracing(log_file: Option<&std::path::Path>) -> Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("easy_codex=info,warn"));
    if let Some(path) = log_file {
        rotate_oversized_file(&service::stdout_log_path(), DEFAULT_MAX_LOG_BYTES);
        rotate_oversized_file(&service::stderr_log_path(), DEFAULT_MAX_LOG_BYTES);
        let writer = RotatingFileWriter::new(
            path.to_path_buf(),
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_LOG_BACKUPS,
        )?;
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_ansi(false)
            .with_writer(writer)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .init();
    }
    Ok(())
}

async fn handle_service_cmd(cfg: &AppConfig, action: ServiceCommands) -> Result<()> {
    match action {
        ServiceCommands::Install { no_codex_config } => {
            service::install_service(!no_codex_config).await
        }
        ServiceCommands::Uninstall => service::uninstall_service(),
        ServiceCommands::Status => service::print_status(cfg).await,
        ServiceCommands::Restart => service::restart_service(cfg).await,
        ServiceCommands::Logs { lines } => service::print_logs(lines),
    }
}

async fn handle_config_cmd(
    cfg_path: Option<&std::path::Path>,
    action: ConfigCommands,
) -> Result<()> {
    match action {
        ConfigCommands::Init { path, force } => {
            let target = path.unwrap_or_else(standard_config_path);
            if target.exists() && !force {
                anyhow::bail!(
                    "{} already exists (pass --force to overwrite)",
                    target.display()
                );
            }
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let content = include_str!("../config.example.toml");
            std::fs::write(&target, content)?;
            println!("Wrote default config to {}", target.display());
            Ok(())
        }
        ConfigCommands::Show => {
            let cfg = AppConfig::load(cfg_path)?;
            println!("{}", toml::to_string_pretty(&cfg)?);
            Ok(())
        }
        ConfigCommands::SetFallback { mode, no_restart } => {
            service::set_compact_fallback(cfg_path, mode.into(), !no_restart).await
        }
        ConfigCommands::SetModel { model, no_restart } => {
            service::set_compact_model(cfg_path, &model, !no_restart).await
        }
    }
}

async fn handle_account_cmd(cfg: &AppConfig, action: AccountCommands) -> Result<()> {
    let store = AccountStore::open(&cfg.pool.data_dir)?;
    match action {
        AccountCommands::Login {
            label,
            no_browser,
            timeout,
        } => {
            let client = net::build_http_client(&cfg.server)?;
            let input =
                run_browser_oauth_login(&cfg.pool, &client, label, !no_browser, timeout).await?;
            let saved = store.upsert_account(input)?;
            println!(
                "\n账号 '{}' 浏览器 OAuth 登录成功并已加密入库！",
                saved.label
            );
            println!(
                "  ID={} | Email={} | AccountID={} | 独立设备ID={}",
                redact_id(&saved.id),
                saved.email.as_deref().unwrap_or("-"),
                saved
                    .chatgpt_account_id
                    .as_deref()
                    .map(redact_id)
                    .unwrap_or_else(|| "-".into()),
                redact_id(&saved.installation_id),
            );
            if cfg.pool.include_client_passthrough {
                println!(
                    "说明：当前已开启 include_client_passthrough=true，本机 Codex 原有登录态（A 号）与本池账号（如 '{}'）将自动按会话轮询与 429 冷却互补，零抢刷冲突。",
                    saved.label
                );
            }
            Ok(())
        }
        AccountCommands::Import { label, file } => {
            let auth_path = match file {
                Some(p) => p,
                None => easy_codex::config::home_dir()
                    .join(".codex")
                    .join("auth.json"),
            };
            let input = parse_codex_auth_file(&auth_path, label)?;
            let saved = store.upsert_account(input)?;
            println!(
                "Imported account '{}' (id={}, email={}, account_id={}, installation_id={})",
                saved.label,
                redact_id(&saved.id),
                saved.email.as_deref().unwrap_or("-"),
                saved
                    .chatgpt_account_id
                    .as_deref()
                    .map(redact_id)
                    .unwrap_or_else(|| "-".into()),
                redact_id(&saved.installation_id),
            );
            println!(
                "SAFETY REMINDER: Do NOT run official Codex CLI/App concurrently refreshing the same imported account to avoid refresh_token_reused."
            );
            Ok(())
        }
        AccountCommands::List => {
            let accounts = store.list_account_metas()?;
            if cfg.pool.include_client_passthrough {
                println!(
                    "本机 Codex 透传槽位: 已启用（A 号直接沿用官方 Codex 登录态，零刷新冲突）"
                );
            }
            if accounts.is_empty() {
                println!(
                    "本地加密池内暂无额外账号（mode={:?}；当前仅无感透传本机 Codex 登录态）。",
                    cfg.pool.mode
                );
                println!("提示：运行 `easy-codex account login --label b` 可通过浏览器 OAuth 登录第二个账号。");
                return Ok(());
            }
            println!(
                "{:<16} {:<14} {:<26} {:<20} {:<12}",
                "LABEL", "STATUS", "EMAIL", "TOKEN_EXPIRES", "INSTALL_ID"
            );
            for a in accounts {
                let exp_str = a
                    .expires_at
                    .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
                    .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "{:<16} {:<14} {:<26} {:<20} {:<12}",
                    a.label,
                    a.status.as_str(),
                    a.email.as_deref().unwrap_or("-"),
                    exp_str,
                    redact_id(&a.installation_id),
                );
            }
            Ok(())
        }
        AccountCommands::Check { id_or_label } => {
            let client = net::build_http_client(&cfg.server)?;
            let refresher = OAuthRefresher::new();
            let accounts = store.list_account_metas()?;
            let targets: Vec<_> = match id_or_label {
                Some(ref key) => accounts
                    .into_iter()
                    .filter(|a| a.label == *key || a.id == *key)
                    .collect(),
                None => accounts,
            };
            if targets.is_empty() {
                println!("账号池中未找到匹配账号。");
                return Ok(());
            }
            for acc in targets {
                match refresher.ensure_fresh(&store, &cfg.pool, &client, &acc.id).await {
                    Ok(fresh) => println!(
                        "[OK]   {} ({}) - status={} expires={}",
                        fresh.label,
                        fresh.email.as_deref().unwrap_or("-"),
                        fresh.status.as_str(),
                        fresh
                            .expires_at
                            .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
                            .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
                            .unwrap_or_else(|| "-".into()),
                    ),
                    Err(e) => println!("[FAIL] {} - {}", acc.label, e),
                }
            }
            Ok(())
        }
        AccountCommands::Enable { id_or_label } => {
            if store.set_enabled(&id_or_label, true)? {
                println!("Enabled account '{id_or_label}'.");
            } else {
                println!("Account '{id_or_label}' not found.");
            }
            Ok(())
        }
        AccountCommands::Disable { id_or_label } => {
            if store.set_enabled(&id_or_label, false)? {
                println!("Disabled account '{id_or_label}'.");
            } else {
                println!("Account '{id_or_label}' not found.");
            }
            Ok(())
        }
        AccountCommands::Remove { id_or_label } => {
            if store.remove_account(&id_or_label)? {
                println!("Removed account '{id_or_label}'.");
            } else {
                println!("Account '{id_or_label}' not found.");
            }
            Ok(())
        }
    }
}

async fn run_server(cfg: AppConfig) -> Result<()> {
    let listen_addr = cfg.listen_addr()?;
    let state = AppState::build(cfg.clone())?;
    let app = proxy::router(state);

    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    let detected_proxy = net::resolve_upstream_proxy(&cfg.server.upstream_proxy, "chatgpt.com")
        .map(|u| redact_url(&u))
        .unwrap_or_else(|| "direct".to_string());
    tracing::info!(
        listen = %listen_addr,
        upstream = %cfg.upstream_base(),
        upstream_proxy = %detected_proxy,
        compact_enabled = cfg.compact.enabled,
        compact_model = %cfg.compact.model,
        compact_mode = ?cfg.compact.mode,
        compact_fallback = ?cfg.compact.fallback,
        pool_mode = ?cfg.pool.mode,
        include_client_passthrough = cfg.pool.include_client_passthrough,
        "easy-codex proxy listening (loopback only)"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("easy-codex stopped cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
