use std::fs;
use std::future::Future;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{AppConfig, CompactFallback, home_dir, standard_config_path, standard_data_dir};
use crate::safety::redact_proxy_setting;

pub const LAUNCHD_LABEL: &str = "com.easy-codex.proxy";
pub const CODEX_MANAGED_MARKER: &str = "# managed-by: easy-codex";
pub const CODEX_BACKUP_PREFIX: &str = "# easy-codex-backup: ";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallMeta {
    pub version: String,
    pub repo_dir: Option<String>,
    pub repo_url: String,
    pub installed_commit: Option<String>,
    pub updated_at: String,
}

pub fn plist_path() -> PathBuf {
    home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist"))
}

pub fn installed_binary_path() -> PathBuf {
    home_dir().join(".local").join("bin").join("easy-codex")
}

pub fn log_dir() -> PathBuf {
    home_dir().join("Library").join("Logs").join("EasyCodex")
}

pub fn main_log_path() -> PathBuf {
    log_dir().join("easy-codex.log")
}

pub fn stdout_log_path() -> PathBuf {
    log_dir().join("proxy.log")
}

pub fn stderr_log_path() -> PathBuf {
    log_dir().join("proxy.err.log")
}

pub fn install_meta_path() -> PathBuf {
    standard_data_dir().join("install-meta.json")
}

pub fn read_install_meta() -> Option<InstallMeta> {
    let raw = fs::read_to_string(install_meta_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn write_install_meta(meta: &InstallMeta) -> Result<()> {
    let path = install_meta_path();
    if let Some(parent) = path.parent() {
        crate::crypto::ensure_secure_dir(parent)?;
    }
    let content = serde_json::to_string_pretty(meta)?;
    atomic_write(&path, &content)?;
    let _ = crate::crypto::set_file_mode_0600(&path);
    Ok(())
}

pub fn codex_config_path() -> PathBuf {
    home_dir().join(".codex").join("config.toml")
}

pub fn codex_backup_path() -> PathBuf {
    standard_data_dir().join("codex-config.toml.bak")
}

pub fn ensure_standard_config() -> Result<PathBuf> {
    let path = standard_config_path();
    if path.exists() {
        return Ok(path);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create config dir {}", parent.display()))?;
    }
    let content = include_str!("../config.example.toml");
    fs::write(&path, content)
        .with_context(|| format!("failed to write default config {}", path.display()))?;
    Ok(path)
}

/// Atomically replace `dst_bin` with `src_bin`, keeping a `.bak` copy of the previous
/// binary until `activate()` succeeds. If `activate()` fails, automatically restores
/// the previous binary from `.bak`.
pub async fn replace_binary_with_rollback<T, F, Fut>(
    src_bin: &Path,
    dst_bin: &Path,
    activate: F,
) -> Result<T>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    if let Some(parent) = dst_bin.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    let need_copy = match (fs::canonicalize(src_bin), fs::canonicalize(dst_bin)) {
        (Ok(src), Ok(dst)) => src != dst,
        _ => true,
    };

    let backup_path = dst_bin.with_extension("bak");
    let had_backup = if need_copy && dst_bin.exists() {
        fs::copy(dst_bin, &backup_path).with_context(|| {
            format!(
                "failed to back up existing binary {} to {}",
                dst_bin.display(),
                backup_path.display()
            )
        })?;
        set_executable_mode(&backup_path)?;
        true
    } else {
        false
    };

    if need_copy {
        // Atomic install via temp file + rename so replacing a running binary never causes ETXTBSY.
        let tmp_dst = dst_bin.with_extension("tmp");
        fs::copy(src_bin, &tmp_dst).with_context(|| {
            format!(
                "failed to copy {} to {}",
                src_bin.display(),
                tmp_dst.display()
            )
        })?;
        set_executable_mode(&tmp_dst)?;
        if let Err(e) = fs::rename(&tmp_dst, dst_bin) {
            let _ = fs::remove_file(&tmp_dst);
            if had_backup {
                let _ = fs::remove_file(&backup_path);
            }
            return Err(e)
                .with_context(|| format!("failed to install binary to {}", dst_bin.display()));
        }
    }

    match activate().await {
        Ok(val) => {
            if had_backup {
                let _ = fs::remove_file(&backup_path);
            }
            Ok(val)
        }
        Err(err) => {
            if had_backup && backup_path.exists() {
                if let Err(rb_err) = fs::rename(&backup_path, dst_bin) {
                    return Err(err).context(format!(
                        "activation failed AND binary rollback failed ({rb_err})"
                    ));
                }
                return Err(err).context("新版本启动校验失败，已自动回滚至旧版本二进制");
            }
            Err(err)
        }
    }
}

/// Check if a TCP listen address is free right now (returns Err with clear message if occupied).
pub fn ensure_listen_port_available(addr: SocketAddr) -> Result<()> {
    match TcpListener::bind(addr) {
        Ok(listener) => {
            drop(listener);
            Ok(())
        }
        Err(e) => bail!(
            "监听端口 {addr} 已被其他进程占用 ({e})；请关闭占用进程或修改 config.toml 的 server.listen"
        ),
    }
}

/// Wait briefly for launchd to release the loopback port after `bootout`, then verify it is free.
async fn wait_for_port_release(addr: SocketAddr, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if ensure_listen_port_available(addr).is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return ensure_listen_port_available(addr);
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

/// Reload plist if outdated, otherwise smoothly `kickstart -k` launchd and wait for `/healthz`.
pub async fn reload_or_restart_after_binary_swap(cfg: &AppConfig) -> Result<Value> {
    ensure_macos()?;
    let plist_file = plist_path();
    let expected_plist = render_launchd_plist(&installed_binary_path(), &standard_config_path());
    let existing_plist = fs::read_to_string(&plist_file).ok();

    let uid = current_uid()?;
    let target = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let domain = format!("gui/{uid}");

    if existing_plist.as_deref() != Some(expected_plist.as_str()) {
        let plist_bak = plist_file.with_extension("plist.bak");
        let had_old_plist = existing_plist.is_some();
        if had_old_plist {
            let _ = fs::copy(&plist_file, &plist_bak);
        }
        atomic_write(&plist_file, &expected_plist)?;

        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &target])
            .output();
        let listen_addr = cfg.listen_addr()?;
        if let Err(e) = wait_for_port_release(listen_addr, Duration::from_secs(3)).await {
            if had_old_plist && plist_bak.exists() {
                let _ = fs::rename(&plist_bak, &plist_file);
                let _ = Command::new("/bin/launchctl")
                    .args(["bootstrap", &domain, &plist_file.to_string_lossy()])
                    .output();
            }
            return Err(e);
        }

        let bootstrap = Command::new("/bin/launchctl")
            .args(["bootstrap", &domain, &plist_file.to_string_lossy()])
            .output()
            .context("failed to execute launchctl bootstrap")?;
        if !bootstrap.status.success() {
            let stderr = String::from_utf8_lossy(&bootstrap.stderr);
            if had_old_plist && plist_bak.exists() {
                let _ = fs::rename(&plist_bak, &plist_file);
                let _ = Command::new("/bin/launchctl")
                    .args(["bootstrap", &domain, &plist_file.to_string_lossy()])
                    .output();
            }
            bail!("launchctl bootstrap failed: {}", stderr.trim());
        }
        let _ = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", &target])
            .output();

        match wait_for_healthz(&cfg.server.listen, Duration::from_secs(10)).await {
            Ok(h) => {
                let _ = fs::remove_file(&plist_bak);
                Ok(h)
            }
            Err(e) => {
                if had_old_plist && plist_bak.exists() {
                    let _ = Command::new("/bin/launchctl")
                        .args(["bootout", &target])
                        .output();
                    let _ = fs::rename(&plist_bak, &plist_file);
                    let _ = Command::new("/bin/launchctl")
                        .args(["bootstrap", &domain, &plist_file.to_string_lossy()])
                        .output();
                }
                Err(e)
            }
        }
    } else {
        let out = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", &target])
            .output()
            .context("failed to execute launchctl kickstart")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("failed to restart launchd service: {}", stderr.trim());
        }
        wait_for_healthz(&cfg.server.listen, Duration::from_secs(10)).await
    }
}

/// Install binary to `~/.local/bin/easy-codex`, ensure `~/.config/easy-codex/config.toml`,
/// install + load macOS LaunchAgent (`RunAtLoad=true`, `KeepAlive=true`), verify `/healthz`,
/// and safely attach `openai_base_url` to `~/.codex/config.toml` (unless `attach_codex == false`).
///
/// Automatically rolls back the previous binary & LaunchAgent plist if startup or health check fails.
pub async fn install_service(attach_codex: bool) -> Result<()> {
    ensure_macos()?;

    let config_path = ensure_standard_config()?;
    let cfg = AppConfig::load(Some(&config_path))?;
    let listen_addr = cfg.listen_addr()?;

    let bin_dst = installed_binary_path();
    let current_exe = std::env::current_exe().context("failed to locate current executable")?;
    let plist_file = plist_path();
    let plist_bak = plist_file.with_extension("plist.bak");
    let had_old_plist = plist_file.exists();
    if had_old_plist {
        let _ = fs::copy(&plist_file, &plist_bak);
    }

    fs::create_dir_all(log_dir())
        .with_context(|| format!("failed to create log dir {}", log_dir().display()))?;

    let uid = current_uid()?;
    let target = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let domain = format!("gui/{uid}");

    let health_res = replace_binary_with_rollback(&current_exe, &bin_dst, || async {
        let plist = render_launchd_plist(&bin_dst, &config_path);
        if let Some(parent) = plist_file.parent() {
            fs::create_dir_all(parent)?;
        }
        atomic_write(&plist_file, &plist)
            .with_context(|| format!("failed to write {}", plist_file.display()))?;

        // Idempotent reload: bootout if already loaded, wait for port release, then bootstrap + kickstart.
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &target])
            .output();

        wait_for_port_release(listen_addr, Duration::from_secs(3)).await?;

        let bootstrap = Command::new("/bin/launchctl")
            .args(["bootstrap", &domain, &plist_file.to_string_lossy()])
            .output()
            .context("failed to execute launchctl bootstrap")?;
        if !bootstrap.status.success() {
            let stderr = String::from_utf8_lossy(&bootstrap.stderr);
            bail!("launchctl bootstrap failed: {}", stderr.trim());
        }

        let _ = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", &target])
            .output();

        wait_for_healthz(&cfg.server.listen, Duration::from_secs(10)).await
    })
    .await;

    let health = match health_res {
        Ok(h) => {
            if had_old_plist {
                let _ = fs::remove_file(&plist_bak);
            }
            h
        }
        Err(e) => {
            // Roll back plist and attempt to restore the previously working LaunchAgent.
            if had_old_plist && plist_bak.exists() {
                let _ = Command::new("/bin/launchctl")
                    .args(["bootout", &target])
                    .output();
                let _ = fs::rename(&plist_bak, &plist_file);
                let _ = Command::new("/bin/launchctl")
                    .args(["bootstrap", &domain, &plist_file.to_string_lossy()])
                    .output();
                let _ = Command::new("/bin/launchctl")
                    .args(["kickstart", "-k", &target])
                    .output();
            }
            return Err(e);
        }
    };

    // Record installation metadata so `easy-codex update --from-source` can find this repo automatically.
    let (repo_dir, commit) = detect_repo_info_from_exe(&current_exe);
    let existing_meta = read_install_meta();
    let meta = InstallMeta {
        version: env!("CARGO_PKG_VERSION").to_string(),
        repo_dir: repo_dir.or_else(|| existing_meta.as_ref().and_then(|m| m.repo_dir.clone())),
        repo_url: existing_meta
            .as_ref()
            .map(|m| m.repo_url.clone())
            .unwrap_or_else(|| {
                format!("https://github.com/{}.git", crate::update::DEFAULT_GITHUB_REPO)
            }),
        installed_commit: commit
            .or_else(|| existing_meta.as_ref().and_then(|m| m.installed_commit.clone())),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    let _ = write_install_meta(&meta);

    let pid = health.get("pid").and_then(Value::as_u64);
    let rss_kb = pid.and_then(query_process_rss_kb);

    if attach_codex {
        let proxy_base = format!("http://{}/backend-api/codex", cfg.server.listen);
        attach_codex_config(&codex_config_path(), &codex_backup_path(), &proxy_base)?;
    }

    println!("Easy-Codex v{} 后台服务安装并启动成功（开机自启 + 崩溃自动拉起）！", env!("CARGO_PKG_VERSION"));
    println!("  二进制路径 : {}", bin_dst.display());
    println!("  配置文件   : {}", config_path.display());
    println!("  LaunchAgent: {}", plist_file.display());
    println!("  轮转日志   : {}", main_log_path().display());
    if let Some(p) = pid {
        match rss_kb {
            Some(kb) => println!(
                "  运行状态   : PID {} | 常驻内存 {:.2} MB ({} KB RSS)",
                p,
                kb as f64 / 1024.0,
                kb
            ),
            None => println!("  运行状态   : PID {}", p),
        }
    }
    if let Some(proxy) = health.get("detected_proxy").and_then(Value::as_str) {
        println!("  出网代理   : {} (自动探测)", redact_proxy_setting(proxy));
    }
    println!(
        "  压缩策略   : model={} | mode={} | fallback={}",
        cfg.compact.model,
        serde_json::to_string(&cfg.compact.mode)
            .unwrap_or_default()
            .trim_matches('"'),
        serde_json::to_string(&cfg.compact.fallback)
            .unwrap_or_default()
            .trim_matches('"'),
    );
    if attach_codex {
        println!(
            "  Codex 接入 : 已自动写入 {}（卸载时自动无损回滚）",
            codex_config_path().display()
        );
    }
    println!("  后续更新   : 直接运行 `easy-codex update`（或 `~/.local/bin/easy-codex update`）即可增量更新");
    Ok(())
}

fn set_executable_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

fn detect_repo_info_from_exe(exe: &Path) -> (Option<String>, Option<String>) {
    let Ok(canon) = fs::canonicalize(exe) else {
        return (None, None);
    };
    let mut cur = canon.parent();
    while let Some(dir) = cur {
        if dir.join(".git").exists() && dir.join("Cargo.toml").exists() {
            let commit = Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(dir)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty());
            return (Some(dir.to_string_lossy().to_string()), commit);
        }
        cur = dir.parent();
    }
    (None, None)
}

pub async fn restart_service(cfg: &AppConfig) -> Result<()> {
    ensure_macos()?;
    let uid = current_uid()?;
    let target = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let out = Command::new("/bin/launchctl")
        .args(["kickstart", "-k", &target])
        .output()
        .context("failed to execute launchctl kickstart")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "failed to restart launchd service (is it installed?): {}",
            stderr.trim()
        );
    }
    let health = wait_for_healthz(&cfg.server.listen, Duration::from_secs(10)).await?;
    let pid = health.get("pid").and_then(Value::as_u64);
    println!(
        "Easy-Codex 服务已平滑重启 (PID={}).",
        pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into())
    );
    Ok(())
}

/// Stop and remove the macOS LaunchAgent and restore `~/.codex/config.toml` cleanly.
pub fn uninstall_service() -> Result<()> {
    ensure_macos()?;
    let uid = current_uid()?;
    let target = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &target])
        .output();

    let plist = plist_path();
    if plist.exists() {
        fs::remove_file(&plist)
            .with_context(|| format!("failed to remove {}", plist.display()))?;
        println!("已移除 LaunchAgent: {}", plist.display());
    } else {
        println!("LaunchAgent 未安装（跳过）。");
    }

    if detach_codex_config(&codex_config_path())? {
        println!(
            "已自动回滚 {}（完整保留你原有的其他 Codex 配置）。",
            codex_config_path().display()
        );
    } else {
        println!(
            "{} 中未发现 Easy-Codex 托管项（无需回滚）。",
            codex_config_path().display()
        );
    }
    Ok(())
}

/// Complete uninstallation: stops service, removes LaunchAgent, restores `~/.codex/config.toml`,
/// deletes logs and `~/.local/bin/easy-codex`, and optionally purges config + encrypted pool data.
pub fn full_uninstall(purge: bool) -> Result<()> {
    uninstall_service()?;

    let logs = log_dir();
    if logs.exists() {
        let _ = fs::remove_dir_all(&logs);
        println!("已清理日志目录: {}", logs.display());
    }

    let bin = installed_binary_path();
    if bin.exists() {
        let _ = fs::remove_file(&bin);
        println!("已移除二进制: {}", bin.display());
    }

    if purge {
        let cfg_dir = standard_config_path()
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| home_dir().join(".config").join("easy-codex"));
        if cfg_dir.exists() {
            fs::remove_dir_all(&cfg_dir)
                .with_context(|| format!("failed to remove {}", cfg_dir.display()))?;
            println!("已清除配置目录: {}", cfg_dir.display());
        }
        let data_dir = standard_data_dir();
        if data_dir.exists() {
            fs::remove_dir_all(&data_dir)
                .with_context(|| format!("failed to remove {}", data_dir.display()))?;
            println!("已清除加密数据目录: {}", data_dir.display());
        }
    } else {
        println!(
            "提示：你的配置文件（{}）与加密账号池（{}）已保留；如需彻底清零，请加 `--purge`。",
            standard_config_path().display(),
            standard_data_dir().display()
        );
    }

    println!("Easy-Codex 卸载完成。");
    Ok(())
}

pub async fn print_status(cfg: &AppConfig) -> Result<()> {
    let plist = plist_path();
    let launchd_installed = plist.exists();
    let codex_attached = is_codex_config_attached(&codex_config_path());

    println!("=== Easy-Codex 运行状态 ===");
    println!(
        "开机自启 (launchd): {}",
        if launchd_installed {
            format!("已安装 ({})", plist.display())
        } else {
            "未安装".to_string()
        }
    );
    println!(
        "Codex 配置接入    : {}",
        if codex_attached {
            format!("已接入 ({})", codex_config_path().display())
        } else {
            "未接入（官方直连）".to_string()
        }
    );

    match fetch_healthz(&cfg.server.listen).await {
        Ok(h) => {
            let pid = h.get("pid").and_then(Value::as_u64);
            let uptime = h.get("uptime_secs").and_then(Value::as_u64).unwrap_or(0);
            let rss_str = pid
                .and_then(query_process_rss_kb)
                .map(|kb| format!("{:.2} MB ({} KB RSS)", kb as f64 / 1024.0, kb))
                .unwrap_or_else(|| "-".to_string());
            println!(
                "代理守护进程      : 运行中 | PID={} | 运行时长={}s | 内存={}",
                pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                uptime,
                rss_str
            );
            println!(
                "监听地址          : http://{}/backend-api/codex",
                h.get("listen")
                    .and_then(Value::as_str)
                    .unwrap_or(&cfg.server.listen)
            );
            println!(
                "出网代理          : {} (当前探测: {})",
                redact_proxy_setting(
                    h.get("upstream_proxy").and_then(Value::as_str).unwrap_or("auto")
                ),
                h.get("detected_proxy")
                    .and_then(Value::as_str)
                    .map(redact_proxy_setting)
                    .unwrap_or_else(|| "直连".to_string())
            );
            println!(
                "压缩路由          : enabled={} | model={} | mode={} | fallback={}",
                h.get("compact_enabled").and_then(Value::as_bool).unwrap_or(true),
                h.get("compact_model").and_then(Value::as_str).unwrap_or("-"),
                h.get("compact_mode").and_then(Value::as_str).unwrap_or("-"),
                h.get("compact_fallback").and_then(Value::as_str).unwrap_or("-"),
            );
            println!(
                "账号池            : mode={} | 纳入本机Codex主号={} | 池内已登={} (活跃={})",
                h.get("pool_mode").and_then(Value::as_str).unwrap_or("-"),
                h.get("pool_include_client_passthrough")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                h.get("pool_accounts").and_then(Value::as_u64).unwrap_or(0),
                h.get("pool_active_accounts").and_then(Value::as_u64).unwrap_or(0),
            );
            if let Some(m) = h.get("metrics") {
                println!(
                    "统计指标          : 总请求={} | WS隧道={} | 压缩(原生成功={}, 明文兜底={}, 回退原模型={}, 失败={})",
                    m.get("total_requests").and_then(Value::as_u64).unwrap_or(0),
                    m.get("ws_tunnels").and_then(Value::as_u64).unwrap_or(0),
                    m.get("compact_native_ok").and_then(Value::as_u64).unwrap_or(0),
                    m.get("compact_plaintext_ok").and_then(Value::as_u64).unwrap_or(0),
                    m.get("compact_fallback_original").and_then(Value::as_u64).unwrap_or(0),
                    m.get("compact_errors").and_then(Value::as_u64).unwrap_or(0),
                );
                let cache_sess = m
                    .get("history_cache_sessions")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let cache_kb = m
                    .get("history_cache_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as f64
                    / 1024.0;
                println!("内存会话镜像      : {cache_sess} 个会话 ({cache_kb:.1} KiB)");
            }
        }
        Err(e) => {
            println!("代理守护进程      : 未响应 ({e})");
        }
    }

    Ok(())
}

pub async fn run_doctor(cfg: &AppConfig) -> Result<()> {
    println!("=== Easy-Codex 一键体检 (doctor) ===");
    let mut issues = 0u32;

    let bin = installed_binary_path();
    if bin.exists() {
        println!("[OK]   已安装二进制  : {}", bin.display());
    } else {
        println!("[WARN] 二进制未安装  : {}（运行 ./install.sh 安装）", bin.display());
        issues += 1;
    }

    let cfg_path = standard_config_path();
    if cfg_path.exists() {
        match AppConfig::load(Some(&cfg_path)) {
            Ok(_) => println!("[OK]   配置文件有效  : {}", cfg_path.display()),
            Err(e) => {
                println!("[FAIL] 配置文件异常  : {} ({e})", cfg_path.display());
                issues += 1;
            }
        }
    } else {
        println!("[WARN] 配置文件缺失  : {}", cfg_path.display());
        issues += 1;
    }

    let plist = plist_path();
    if plist.exists() {
        println!("[OK]   开机自启配置  : {}", plist.display());
    } else {
        println!("[WARN] 开机自启未装  : {}（运行 easy-codex service install）", plist.display());
        issues += 1;
    }

    match fetch_healthz(&cfg.server.listen).await {
        Ok(h) => {
            let pid = h.get("pid").and_then(Value::as_u64);
            let rss = pid
                .and_then(query_process_rss_kb)
                .map(|kb| format!("{:.2} MB RSS", kb as f64 / 1024.0))
                .unwrap_or_else(|| "-".into());
            let proxy = h
                .get("detected_proxy")
                .and_then(Value::as_str)
                .map(redact_proxy_setting)
                .unwrap_or_else(|| "直连".to_string());
            println!(
                "[OK]   守护进程健康  : PID={} | {} | 出网代理={}",
                pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                rss,
                proxy
            );
        }
        Err(e) => {
            println!("[FAIL] 守护进程无响应: {e}");
            issues += 1;
        }
    }

    let codex_cfg = codex_config_path();
    if is_codex_config_attached(&codex_cfg) {
        println!("[OK]   Codex 接入    : 已接入 {}", codex_cfg.display());
    } else {
        println!("[WARN] Codex 接入    : 未接入（当前为官方直连）");
        issues += 1;
    }

    match crate::pool::store::AccountStore::open(&cfg.pool.data_dir) {
        Ok(store) => {
            let accounts = store.list_account_metas().unwrap_or_default();
            let bad = accounts
                .iter()
                .filter(|a| a.status == crate::pool::store::AccountStatus::NeedsReauth)
                .count();
            if bad > 0 {
                println!(
                    "[WARN] 账号池状态    : 共 {} 个池内账号，其中 {} 个需要重新登录 (needs_reauth)",
                    accounts.len(),
                    bad
                );
                issues += 1;
            } else {
                println!(
                    "[OK]   账号池状态    : 池内 {} 个健康账号 | 纳入本机Codex主号={}",
                    accounts.len(),
                    cfg.pool.include_client_passthrough
                );
            }
        }
        Err(e) => {
            println!("[FAIL] 加密账号库异常: {e}");
            issues += 1;
        }
    }

    if issues == 0 {
        println!("\n体检结论：全部正常，可放心无感使用！");
    } else {
        println!("\n体检结论：发现 {issues} 项提醒，请按上方提示修复。");
    }
    Ok(())
}

pub fn print_logs(lines: usize) -> Result<()> {
    let mut printed = false;
    for (title, path) in [
        ("daemon", main_log_path()),
        ("stdout", stdout_log_path()),
        ("stderr", stderr_log_path()),
    ] {
        if !path.exists() {
            continue;
        }
        let content = fs::read_to_string(&path).unwrap_or_default();
        if content.trim().is_empty() {
            continue;
        }
        printed = true;
        println!("--- {} ({}) ---", title, path.display());
        let all: Vec<&str> = content.lines().collect();
        let start = all.len().saturating_sub(lines);
        for line in &all[start..] {
            println!("{line}");
        }
    }
    if !printed {
        println!("暂无日志（日志目录：{}）。", log_dir().display());
    }
    Ok(())
}

/// Update `compact.fallback` in the active config file (preserving comments) and optionally restart service.
pub async fn set_compact_fallback(
    explicit_cfg: Option<&Path>,
    fallback: CompactFallback,
    auto_restart: bool,
) -> Result<()> {
    let path = match AppConfig::resolve_existing_config_path(explicit_cfg) {
        Some(p) => p,
        None => ensure_standard_config()?,
    };
    let val = match fallback {
        CompactFallback::Plaintext => "plaintext",
        CompactFallback::OriginalModel => "original_model",
        CompactFallback::Error => "error",
    };
    update_toml_section_key(&path, "compact", "fallback", &format!("\"{val}\""))?;
    let cfg = AppConfig::load(Some(&path))?;
    println!("已更新 {} 中的 compact.fallback = \"{val}\"。", path.display());

    if auto_restart && plist_path().exists() && fetch_healthz(&cfg.server.listen).await.is_ok() {
        restart_service(&cfg).await?;
    }
    Ok(())
}

/// Update `compact.model` in the active config file (preserving comments) and optionally restart service.
pub async fn set_compact_model(
    explicit_cfg: Option<&Path>,
    model: &str,
    auto_restart: bool,
) -> Result<()> {
    let trimmed = model.trim();
    if trimmed.is_empty() {
        bail!("compact model cannot be empty");
    }
    let path = match AppConfig::resolve_existing_config_path(explicit_cfg) {
        Some(p) => p,
        None => ensure_standard_config()?,
    };
    update_toml_section_key(&path, "compact", "model", &format!("\"{trimmed}\""))?;
    let cfg = AppConfig::load(Some(&path))?;
    println!("已更新 {} 中的 compact.model = \"{trimmed}\"。", path.display());

    if auto_restart && plist_path().exists() && fetch_healthz(&cfg.server.listen).await.is_ok() {
        restart_service(&cfg).await?;
    }
    Ok(())
}

pub fn update_toml_section_key(
    path: &Path,
    section: &str,
    key: &str,
    raw_value: &str,
) -> Result<()> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let section_header = format!("[{section}]");
    let mut in_section = false;
    let mut replaced = false;
    let mut out = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_section && !replaced {
                out.push(format!("{key} = {raw_value}"));
                replaced = true;
            }
            in_section = trimmed == section_header;
            out.push(line.to_string());
            continue;
        }
        if in_section && !trimmed.starts_with('#') {
            if let Some((k, _)) = trimmed.split_once('=')
                && k.trim() == key
            {
                out.push(format!("{key} = {raw_value}"));
                replaced = true;
                continue;
            }
        }
        out.push(line.to_string());
    }

    if in_section && !replaced {
        out.push(format!("{key} = {raw_value}"));
        replaced = true;
    }
    if !replaced {
        out.push(String::new());
        out.push(section_header);
        out.push(format!("{key} = {raw_value}"));
    }

    let mut final_text = out.join("\n");
    final_text.push('\n');
    atomic_write(path, &final_text)
}

pub fn attach_codex_config(
    codex_cfg: &Path,
    backup_file: &Path,
    proxy_base_url: &str,
) -> Result<()> {
    if let Some(parent) = codex_cfg.parent() {
        fs::create_dir_all(parent)?;
    }
    let existing = if codex_cfg.exists() {
        fs::read_to_string(codex_cfg)
            .with_context(|| format!("failed to read {}", codex_cfg.display()))?
    } else {
        String::new()
    };

    if codex_cfg.exists() && !backup_file.exists() {
        if let Some(parent) = backup_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(backup_file, &existing);
    }

    let managed_line = format!("openai_base_url = \"{proxy_base_url}\" {CODEX_MANAGED_MARKER}");
    let updated = apply_codex_attach_transform(&existing, &managed_line);
    atomic_write(codex_cfg, &updated)
}

pub fn detach_codex_config(codex_cfg: &Path) -> Result<bool> {
    if !codex_cfg.exists() {
        return Ok(false);
    }
    let existing = fs::read_to_string(codex_cfg)
        .with_context(|| format!("failed to read {}", codex_cfg.display()))?;
    let (updated, changed) = apply_codex_detach_transform(&existing);
    if changed {
        atomic_write(codex_cfg, &updated)?;
    }
    Ok(changed)
}

pub fn is_codex_config_attached(codex_cfg: &Path) -> bool {
    fs::read_to_string(codex_cfg)
        .map(|s| s.lines().any(|l| l.contains(CODEX_MANAGED_MARKER)))
        .unwrap_or(false)
}

fn apply_codex_attach_transform(existing: &str, managed_line: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut in_top_level = true;
    let mut inserted = false;

    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if !inserted {
                lines.insert(0, managed_line.to_string());
                inserted = true;
            }
            in_top_level = false;
            lines.push(line.to_string());
            continue;
        }
        if line.contains(CODEX_MANAGED_MARKER) {
            if !inserted {
                lines.push(managed_line.to_string());
                inserted = true;
            }
            continue;
        }
        if in_top_level && !trimmed.starts_with('#') {
            if let Some((k, _)) = trimmed.split_once('=')
                && k.trim() == "openai_base_url"
            {
                lines.push(format!("{CODEX_BACKUP_PREFIX}{line}"));
                if !inserted {
                    lines.push(managed_line.to_string());
                    inserted = true;
                }
                continue;
            }
        }
        lines.push(line.to_string());
    }

    if !inserted {
        lines.insert(0, managed_line.to_string());
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn apply_codex_detach_transform(existing: &str) -> (String, bool) {
    let mut out: Vec<String> = Vec::new();
    let mut changed = false;

    for line in existing.lines() {
        if line.contains(CODEX_MANAGED_MARKER) {
            changed = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix(CODEX_BACKUP_PREFIX) {
            out.push(rest.to_string());
            changed = true;
            continue;
        }
        out.push(line.to_string());
    }

    let mut text = out.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    (text, changed)
}

/// Resolve the real destination path if `path` is a symlink, so `atomic_write`
/// updates the symlink's target file in-place without clobbering the symlink itself.
pub fn resolve_write_target(path: &Path) -> Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if let Ok(canon) = fs::canonicalize(path) {
                return Ok(canon);
            }
            let target = fs::read_link(path)
                .with_context(|| format!("failed to read symlink {}", path.display()))?;
            if target.is_absolute() {
                Ok(target)
            } else {
                Ok(path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(target))
            }
        }
        _ => Ok(path.to_path_buf()),
    }
}

fn atomic_write(path: &Path, content: &str) -> Result<()> {
    let target = resolve_write_target(path)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent dir {}", parent.display()))?;
    }
    let tmp = target.with_extension("easycodex.tmp");
    fs::write(&tmp, content)
        .with_context(|| format!("failed to write temporary file {}", tmp.display()))?;
    fs::rename(&tmp, &target)
        .with_context(|| format!("failed to replace {}", target.display()))?;
    Ok(())
}

fn render_launchd_plist(bin_path: &Path, config_path: &Path) -> String {
    let home = home_dir();
    let main_log = main_log_path();
    let out_log = stdout_log_path();
    let err_log = stderr_log_path();
    let path_env = format!(
        "{}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        home.join(".local/bin").display()
    );

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>

    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>--config</string>
        <string>{cfg}</string>
        <string>serve</string>
        <string>--log-file</string>
        <string>{main_log}</string>
    </array>

    <key>WorkingDirectory</key>
    <string>{home}</string>

    <key>EnvironmentVariables</key>
    <dict>
        <key>HOME</key>
        <string>{home}</string>
        <key>PATH</key>
        <string>{path_env}</string>
        <key>RUST_LOG</key>
        <string>easy_codex=info,warn</string>
    </dict>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <true/>

    <key>ThrottleInterval</key>
    <integer>1</integer>

    <key>ExitTimeOut</key>
    <integer>60</integer>

    <key>ProcessType</key>
    <string>Interactive</string>

    <key>StandardOutPath</key>
    <string>{out_log}</string>

    <key>StandardErrorPath</key>
    <string>{err_log}</string>
</dict>
</plist>
"#,
        bin = xml_escape(&bin_path.to_string_lossy()),
        cfg = xml_escape(&config_path.to_string_lossy()),
        main_log = xml_escape(&main_log.to_string_lossy()),
        home = xml_escape(&home.to_string_lossy()),
        path_env = xml_escape(&path_env),
        out_log = xml_escape(&out_log.to_string_lossy()),
        err_log = xml_escape(&err_log.to_string_lossy()),
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

async fn wait_for_healthz(listen: &str, timeout: Duration) -> Result<Value> {
    let deadline = Instant::now() + timeout;
    let mut last_err = anyhow!("timed out waiting for /healthz");
    while Instant::now() < deadline {
        match fetch_healthz(listen).await {
            Ok(v) => return Ok(v),
            Err(e) => {
                last_err = e;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    Err(last_err)
}

async fn fetch_healthz(listen: &str) -> Result<Value> {
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()?;
    let url = format!("http://{listen}/healthz");
    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        bail!("healthz returned HTTP {}", resp.status().as_u16());
    }
    Ok(resp.json::<Value>().await?)
}

pub fn query_process_rss_kb(pid: u64) -> Option<u64> {
    let out = Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

fn current_uid() -> Result<String> {
    let out = Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .context("failed to run id -u")?;
    if !out.status.success() {
        bail!("id -u exited with error");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn ensure_macos() -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    bail!("`easy-codex service` currently supports macOS launchd; on Linux please use a systemd user unit");
    #[cfg(target_os = "macos")]
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_attach_and_detach_roundtrip_preserves_user_settings() {
        let original = r#"model = "gpt-6.3-astra"
model_reasoning_effort = "medium"

[mcp_servers.pixso_mcp]
url = "https://pixso.cn/mcp"
"#;
        let managed = format!(
            "openai_base_url = \"http://127.0.0.1:18080/backend-api/codex\" {CODEX_MANAGED_MARKER}"
        );
        let attached = apply_codex_attach_transform(original, &managed);
        assert!(attached.starts_with("openai_base_url = \"http://127.0.0.1:18080/backend-api/codex\""));
        assert!(attached.contains("model = \"gpt-6.3-astra\""));
        assert!(attached.contains("[mcp_servers.pixso_mcp]"));

        // Idempotent second attach should not duplicate line.
        let attached2 = apply_codex_attach_transform(&attached, &managed);
        assert_eq!(attached2.matches(CODEX_MANAGED_MARKER).count(), 1);

        // User edits another key while attached; detach must preserve it.
        let user_edited = format!("{attached}\n# user note\n");
        let (detached, changed) = apply_codex_detach_transform(&user_edited);
        assert!(changed);
        assert!(!detached.contains(CODEX_MANAGED_MARKER));
        assert!(detached.contains("model = \"gpt-6.3-astra\""));
        assert!(detached.contains("# user note"));
    }

    #[test]
    fn codex_attach_and_detach_restores_previous_openai_base_url() {
        let original = "model = \"gpt-6.3-astra\"\nopenai_base_url = \"https://custom.example/v1\"\n";
        let managed = format!(
            "openai_base_url = \"http://127.0.0.1:18080/backend-api/codex\" {CODEX_MANAGED_MARKER}"
        );
        let attached = apply_codex_attach_transform(original, &managed);
        assert!(attached.contains("# easy-codex-backup: openai_base_url = \"https://custom.example/v1\""));
        let (detached, changed) = apply_codex_detach_transform(&attached);
        assert!(changed);
        assert_eq!(detached, original);
    }

    #[tokio::test]
    async fn binary_replacement_rolls_back_when_activation_fails() {
        let tmp = std::env::temp_dir().join(format!(
            "easy-codex-rb-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let old_bin = tmp.join("easy-codex");
        let new_bin = tmp.join("easy-codex-new");
        fs::write(&old_bin, b"old-binary-v0.1.0").unwrap();
        fs::write(&new_bin, b"broken-binary-v0.1.1").unwrap();

        let err = replace_binary_with_rollback::<(), _, _>(&new_bin, &old_bin, || async {
            bail!("simulated healthz failure")
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("自动回滚"));
        assert_eq!(fs::read(&old_bin).unwrap(), b"old-binary-v0.1.0");
        assert!(!old_bin.with_extension("bak").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn atomic_write_and_codex_attach_preserve_symlinks() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let tmp = std::env::temp_dir().join(format!(
                "easy-codex-symlink-test-{}",
                uuid::Uuid::new_v4().simple()
            ));
            let dotfiles = tmp.join("dotfiles");
            let codex_dir = tmp.join("codex");
            fs::create_dir_all(&dotfiles).unwrap();
            fs::create_dir_all(&codex_dir).unwrap();

            let real_cfg = dotfiles.join("config.toml");
            fs::write(&real_cfg, "model = \"gpt-6.3-astra\"\n").unwrap();
            let link_cfg = codex_dir.join("config.toml");
            symlink(&real_cfg, &link_cfg).unwrap();
            let backup = tmp.join("backup.toml");

            attach_codex_config(&link_cfg, &backup, "http://127.0.0.1:18080/backend-api/codex")
                .expect("attach via symlink");
            assert!(
                fs::symlink_metadata(&link_cfg)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "symlink must be preserved after attach"
            );
            let real_after_attach = fs::read_to_string(&real_cfg).unwrap();
            assert!(real_after_attach.contains(CODEX_MANAGED_MARKER));

            assert!(detach_codex_config(&link_cfg).expect("detach via symlink"));
            assert!(
                fs::symlink_metadata(&link_cfg)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "symlink must be preserved after detach"
            );
            assert_eq!(
                fs::read_to_string(&real_cfg).unwrap(),
                "model = \"gpt-6.3-astra\"\n"
            );

            let _ = fs::remove_dir_all(&tmp);
        }
    }

    #[test]
    fn detects_occupied_listen_port() {
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = occupied.local_addr().unwrap();
        let err = ensure_listen_port_available(addr).unwrap_err();
        assert!(err.to_string().contains("占用"));
        drop(occupied);
        assert!(ensure_listen_port_available(addr).is_ok());
    }
}
