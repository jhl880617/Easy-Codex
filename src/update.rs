use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::config::{AppConfig, standard_data_dir};
use crate::net;
use crate::service::{
    self, InstallMeta, installed_binary_path, plist_path, read_install_meta, write_install_meta,
};

pub const DEFAULT_GITHUB_REPO: &str = "jhl880617/Easy-Codex";
const MAX_RELEASE_BINARY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub check_only: bool,
    pub from_source: bool,
    pub target_version: Option<String>,
    pub force: bool,
    pub no_restart: bool,
    pub repo: String,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        Self {
            check_only: false,
            from_source: false,
            target_version: None,
            force: false,
            no_restart: false,
            repo: DEFAULT_GITHUB_REPO.to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

pub async fn run_update(cfg: &AppConfig, opts: UpdateOptions) -> Result<()> {
    let current_ver = env!("CARGO_PKG_VERSION");
    println!("=== Easy-Codex 增量更新 (当前版本: v{current_ver}) ===");

    if !opts.from_source {
        match try_update_from_release(cfg, &opts, current_ver).await {
            Ok(ReleaseOutcome::Completed) => return Ok(()),
            Ok(ReleaseOutcome::FallbackToSource(reason)) => {
                if opts.target_version.is_some() {
                    bail!("无法安装指定版本：{reason}");
                }
                println!("提示：{reason}");
                println!("==> 自动切换为 GitHub 源码增量更新通道（旧服务保持运行中）...");
            }
            Err(e) => return Err(e),
        }
    }

    update_from_git_source(cfg, &opts, current_ver).await
}

enum ReleaseOutcome {
    Completed,
    FallbackToSource(String),
}

async fn try_update_from_release(
    cfg: &AppConfig,
    opts: &UpdateOptions,
    current_ver: &str,
) -> Result<ReleaseOutcome> {
    let client = net::build_http_client(&cfg.server)?;
    let api_url = match opts.target_version.as_deref() {
        Some(tag) => {
            let normalized = if tag.starts_with('v') {
                tag.to_string()
            } else {
                format!("v{tag}")
            };
            format!(
                "https://api.github.com/repos/{}/releases/tags/{}",
                opts.repo, normalized
            )
        }
        None => format!(
            "https://api.github.com/repos/{}/releases/latest",
            opts.repo
        ),
    };

    println!("1/4 正在检查 GitHub Releases（后台服务保持运行，不中断 Codex）...");
    let resp = client
        .get(&api_url)
        .header("User-Agent", format!("easy-codex/{current_ver}"))
        .header("Accept", "application/vnd.github+json")
        .timeout(Duration::from_secs(20))
        .send()
        .await;

    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            return Ok(ReleaseOutcome::FallbackToSource(format!(
                "访问 GitHub Releases API 失败 ({e})"
            )));
        }
    };

    if resp.status().as_u16() == 404 {
        return Ok(ReleaseOutcome::FallbackToSource(
            "GitHub 尚未发布对应预编译 Release".to_string(),
        ));
    }
    if !resp.status().is_success() {
        return Ok(ReleaseOutcome::FallbackToSource(format!(
            "GitHub Releases API 返回 HTTP {}",
            resp.status().as_u16()
        )));
    }

    let release: GithubRelease = resp
        .json()
        .await
        .context("failed to parse GitHub release JSON")?;
    let remote_ver = release.tag_name.trim_start_matches('v');

    let cmp = compare_semver(remote_ver, current_ver);
    if !opts.force && opts.target_version.is_none() && cmp != Ordering::Greater {
        println!(
            "当前已是最新版本 v{current_ver}（远端最新 Release: {}），无需更新。",
            release.tag_name
        );
        return Ok(ReleaseOutcome::Completed);
    }

    let Some(asset_name) = expected_release_asset_name() else {
        return Ok(ReleaseOutcome::FallbackToSource(format!(
            "当前架构 ({}-{}) 暂无预编译包",
            std::env::consts::ARCH,
            std::env::consts::OS
        )));
    };

    let Some(bin_asset) = release.assets.iter().find(|a| a.name == asset_name) else {
        return Ok(ReleaseOutcome::FallbackToSource(format!(
            "Release {} 未包含本机架构产物 {}",
            release.tag_name, asset_name
        )));
    };

    if opts.check_only {
        println!(
            "发现可用预编译更新：v{current_ver} -> {} ({})",
            release.tag_name, bin_asset.name
        );
        if !release.html_url.is_empty() {
            println!("发布说明：{}", release.html_url);
        }
        println!("运行 `easy-codex update` 即可免编译自动更新。");
        return Ok(ReleaseOutcome::Completed);
    }

    let sums_asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt") || a.name == "SHA256SUMS");
    let expected_sha = if let Some(sa) = sums_asset {
        let txt = client
            .get(&sa.browser_download_url)
            .header("User-Agent", format!("easy-codex/{current_ver}"))
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .context("failed to download SHA256SUMS.txt")?
            .error_for_status()
            .context("SHA256SUMS.txt download returned error")?
            .text()
            .await?;
        parse_sha256_for_asset(&txt, &bin_asset.name)
            .ok_or_else(|| anyhow!("SHA256SUMS.txt 中未找到 {} 的校验值", bin_asset.name))?
    } else {
        bail!(
            "Release {} 缺少 SHA256SUMS.txt，为安全起见拒绝安装未校验二进制",
            release.tag_name
        );
    };

    println!(
        "2/4 正在下载预编译二进制 {}（{}）...",
        release.tag_name, bin_asset.name
    );
    let bin_dst = installed_binary_path();
    if let Some(parent) = bin_dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let download_tmp = bin_dst.with_extension("download.tmp");
    let actual_sha = download_and_hash_binary(&client, &bin_asset.browser_download_url, &download_tmp, current_ver)
        .await?;

    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        let _ = fs::remove_file(&download_tmp);
        bail!(
            "SHA-256 校验失败！预期 {}，实际 {}（已删除临时文件）",
            expected_sha,
            actual_sha
        );
    }
    println!("    SHA-256 校验通过 ({}...)", &actual_sha[..16]);

    let result = apply_binary_update(
        cfg,
        &download_tmp,
        &bin_dst,
        remote_ver,
        None,
        opts.no_restart,
    )
    .await;
    let _ = fs::remove_file(&download_tmp);
    result?;
    Ok(ReleaseOutcome::Completed)
}

async fn update_from_git_source(
    cfg: &AppConfig,
    opts: &UpdateOptions,
    current_ver: &str,
) -> Result<()> {
    let repo_url = format!("https://github.com/{}.git", opts.repo);
    let repo_dir = resolve_or_clone_source_repo(&repo_url)?;
    println!("1/4 源码仓库位置: {}", repo_dir.display());

    // Refuse to overwrite uncommitted local work.
    let status_out = run_git(&repo_dir, &["status", "--porcelain"])?;
    if !status_out.trim().is_empty() {
        bail!(
            "本地源码仓库 ({}) 存在未提交的改动，已安全中止 `git pull`。请先提交/暂存后再执行 `easy-codex update`。",
            repo_dir.display()
        );
    }

    let branch = run_git(&repo_dir, &["rev-parse", "--abbrev-ref", "HEAD"])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "HEAD")
        .unwrap_or_else(|| "main".to_string());

    println!("2/4 正在从 GitHub 拉取增量提交 (origin/{branch})...");
    run_git(&repo_dir, &["fetch", "origin", &branch])?;

    let local_head = run_git(&repo_dir, &["rev-parse", "HEAD"])?.trim().to_string();
    let remote_head = run_git(&repo_dir, &["rev-parse", &format!("origin/{branch}")])?
        .trim()
        .to_string();
    let meta = read_install_meta();
    let installed_commit = meta.as_ref().and_then(|m| m.installed_commit.clone());

    let needs_pull = local_head != remote_head;
    let needs_rebuild = needs_pull
        || opts.force
        || installed_commit.as_deref() != Some(remote_head.as_str());

    if opts.check_only {
        if needs_pull {
            let count = run_git(
                &repo_dir,
                &["rev-list", "--count", &format!("{local_head}..{remote_head}")],
            )
            .unwrap_or_else(|_| "?".to_string());
            println!(
                "发现 {} 个新提交：{} -> {}",
                count.trim(),
                short_sha(&local_head),
                short_sha(&remote_head)
            );
            println!("运行 `easy-codex update --from-source` 即可增量拉取并更新。");
        } else if needs_rebuild {
            println!(
                "本地源码已是最新提交 ({})，但已安装二进制尚未同步。运行 `easy-codex update --from-source` 可增量编译安装。",
                short_sha(&remote_head)
            );
        } else {
            println!(
                "当前已是最新版本 v{current_ver} (commit {})，无需更新。",
                short_sha(&remote_head)
            );
        }
        return Ok(());
    }

    if !needs_rebuild {
        println!(
            "当前已是最新版本 v{current_ver} (commit {})，无需更新。",
            short_sha(&remote_head)
        );
        return Ok(());
    }

    if needs_pull {
        run_git(&repo_dir, &["pull", "--ff-only", "origin", &branch])?;
        println!(
            "    增量代码已同步：{} -> {}",
            short_sha(&local_head),
            short_sha(&remote_head)
        );
    } else {
        println!("    源码已是最新提交 ({})，准备增量编译...", short_sha(&remote_head));
    }

    println!("3/4 正在执行 Cargo 增量编译（旧服务继续运行中）...");
    let build = Command::new("cargo")
        .args(["build", "--release"])
        .current_dir(&repo_dir)
        .status()
        .context("未检测到 cargo，无法执行源码增量编译（可等待 GitHub Release 预编译包或安装 Rust）")?;
    if !build.success() {
        bail!("cargo build --release 编译失败，当前运行中的服务未受影响");
    }

    let built_bin = repo_dir.join("target").join("release").join("easy-codex");
    if !built_bin.exists() {
        bail!("编译完成但未找到产物: {}", built_bin.display());
    }

    let new_ver = query_binary_version(&built_bin).unwrap_or_else(|| current_ver.to_string());
    let bin_dst = installed_binary_path();
    apply_binary_update(
        cfg,
        &built_bin,
        &bin_dst,
        &new_ver,
        Some((repo_dir.to_string_lossy().to_string(), remote_head)),
        opts.no_restart,
    )
    .await
}

async fn apply_binary_update(
    cfg: &AppConfig,
    new_bin: &Path,
    bin_dst: &Path,
    new_version: &str,
    source_info: Option<(String, String)>,
    no_restart: bool,
) -> Result<()> {
    println!("4/4 正在备份旧版本、原子写入新二进制并平滑重启服务...");
    let service_installed = cfg!(target_os = "macos") && plist_path().exists();

    let res = service::replace_binary_with_rollback(new_bin, bin_dst, || async {
        if no_restart || !service_installed {
            return Ok(None);
        }
        let health = service::reload_or_restart_after_binary_swap(cfg).await?;
        Ok(Some(health))
    })
    .await;

    match res {
        Ok(health_opt) => {
            let mut meta = read_install_meta().unwrap_or_else(|| InstallMeta {
                version: new_version.to_string(),
                repo_dir: None,
                repo_url: format!("https://github.com/{DEFAULT_GITHUB_REPO}.git"),
                installed_commit: None,
                updated_at: chrono::Utc::now().to_rfc3339(),
            });
            meta.version = new_version.to_string();
            meta.updated_at = chrono::Utc::now().to_rfc3339();
            if let Some((dir, sha)) = source_info {
                meta.repo_dir = Some(dir);
                meta.installed_commit = Some(sha);
            }
            let _ = write_install_meta(&meta);

            println!("Easy-Codex 更新成功！当前版本: v{new_version}");
            if let Some(health) = health_opt {
                let pid = health.get("pid").and_then(|v| v.as_u64());
                let live_ver = health
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or(new_version);
                let rss = pid
                    .and_then(service::query_process_rss_kb)
                    .map(|kb| format!("{:.2} MB RSS", kb as f64 / 1024.0))
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "  后台服务状态: 运行中 | 版本 v{} | PID={} | 内存 {}",
                    live_ver,
                    pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                    rss
                );
            } else if no_restart {
                println!("  已跳过重启（--no-restart），请稍后运行 `easy-codex service restart` 生效。");
            }
            Ok(())
        }
        Err(e) => {
            // Try to bring back the rolled-back old service if launchd is installed.
            if service_installed && !no_restart {
                let _ = service::restart_service(cfg).await;
            }
            Err(e)
        }
    }
}

async fn download_and_hash_binary(
    client: &reqwest::Client,
    url: &str,
    dst: &Path,
    user_agent_ver: &str,
) -> Result<String> {
    let resp = client
        .get(url)
        .header("User-Agent", format!("easy-codex/{user_agent_ver}"))
        .timeout(Duration::from_secs(120))
        .send()
        .await
        .context("failed to download release binary")?
        .error_for_status()
        .context("release binary download failed")?;

    if let Some(cl) = resp.content_length()
        && cl as usize > MAX_RELEASE_BINARY_BYTES
    {
        bail!("release binary too large ({cl} bytes)");
    }

    let mut file = fs::File::create(dst)
        .with_context(|| format!("failed to create {}", dst.display()))?;
    let mut hasher = Sha256::new();
    let mut total = 0usize;
    let mut stream = resp.bytes_stream();
    use std::io::Write;
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        total = total.saturating_add(chunk.len());
        if total > MAX_RELEASE_BINARY_BYTES {
            drop(file);
            let _ = fs::remove_file(dst);
            bail!("release binary exceeded size limit");
        }
        hasher.update(&chunk);
        file.write_all(&chunk)?;
    }
    file.flush()?;
    Ok(hex_encode(&hasher.finalize()))
}

fn resolve_or_clone_source_repo(repo_url: &str) -> Result<PathBuf> {
    if let Some(meta) = read_install_meta()
        && let Some(dir) = meta.repo_dir
    {
        let p = PathBuf::from(dir);
        if is_easy_codex_git_repo(&p) {
            return Ok(p);
        }
    }

    if let Ok(cwd) = std::env::current_dir()
        && is_easy_codex_git_repo(&cwd)
    {
        return Ok(cwd);
    }

    let managed_src = standard_data_dir().join("src");
    if is_easy_codex_git_repo(&managed_src) {
        return Ok(managed_src);
    }

    if let Some(parent) = managed_src.parent() {
        fs::create_dir_all(parent)?;
    }
    println!(
        "    未找到本地源码目录，正在首次浅克隆到 {} ...",
        managed_src.display()
    );
    let status = Command::new("git")
        .args([
            "clone",
            "--depth",
            "1",
            repo_url,
            &managed_src.to_string_lossy(),
        ])
        .status()
        .context("failed to execute git clone")?;
    if !status.success() {
        bail!("git clone {} 失败", repo_url);
    }
    Ok(managed_src)
}

fn is_easy_codex_git_repo(dir: &Path) -> bool {
    dir.join(".git").exists()
        && dir.join("Cargo.toml").exists()
        && fs::read_to_string(dir.join("Cargo.toml"))
            .map(|c| c.contains("name = \"easy-codex\""))
            .unwrap_or(false)
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .with_context(|| format!("failed to run git {}", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("git {} 失败: {}", args.join(" "), stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn query_binary_version(bin: &Path) -> Option<String> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .last()
        .map(|s| s.trim_start_matches('v').to_string())
}

fn expected_release_asset_name() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("easy-codex-aarch64-apple-darwin"),
        ("macos", "x86_64") => Some("easy-codex-x86_64-apple-darwin"),
        _ => None,
    }
}

pub fn compare_semver(a: &str, b: &str) -> Ordering {
    let parse = |s: &str| -> (u64, u64, u64) {
        let core = s.trim().trim_start_matches('v').split('-').next().unwrap_or("");
        let mut parts = core.split('.');
        let major = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        let minor = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        let patch = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        (major, minor, patch)
    };
    parse(a).cmp(&parse(b))
}

pub fn parse_sha256_for_asset(sums_txt: &str, asset_name: &str) -> Option<String> {
    for line in sums_txt.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let file = parts.next()?.trim_start_matches('*');
        if (file == asset_name || file.ends_with(&format!("/{asset_name}")))
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn short_sha(sha: &str) -> &str {
    if sha.len() >= 8 { &sha[..8] } else { sha }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_correctly() {
        assert_eq!(compare_semver("v0.1.1", "0.1.0"), Ordering::Greater);
        assert_eq!(compare_semver("0.2.0", "0.1.9"), Ordering::Greater);
        assert_eq!(compare_semver("0.1.1", "v0.1.1"), Ordering::Equal);
        assert_eq!(compare_semver("0.1.0", "0.1.1"), Ordering::Less);
    }

    #[test]
    fn parses_sha256sums_lines() {
        let sums = "\
# comment
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  easy-codex-aarch64-apple-darwin
fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *dist/easy-codex-x86_64-apple-darwin
";
        assert_eq!(
            parse_sha256_for_asset(sums, "easy-codex-aarch64-apple-darwin").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            parse_sha256_for_asset(sums, "easy-codex-x86_64-apple-darwin").as_deref(),
            Some("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        );
        assert!(parse_sha256_for_asset(sums, "missing-bin").is_none());
    }
}
