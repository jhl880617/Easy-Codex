use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use tracing_subscriber::fmt::MakeWriter;

use crate::crypto::set_file_mode_0600;

pub const DEFAULT_MAX_LOG_BYTES: u64 = 5 * 1024 * 1024; // 5 MiB per file
pub const DEFAULT_MAX_LOG_BACKUPS: usize = 3; // .1, .2, .3 (<= 20 MiB total)

struct RotatingInner {
    path: PathBuf,
    max_bytes: u64,
    max_backups: usize,
    current_size: u64,
    file: File,
}

impl RotatingInner {
    fn open(path: PathBuf, max_bytes: u64, max_backups: usize) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create log directory {}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("failed to open log file {}", path.display()))?;
        let _ = set_file_mode_0600(&path);
        let current_size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            max_bytes: max_bytes.max(1024),
            max_backups,
            current_size,
            file,
        })
    }

    fn rotate_if_needed(&mut self, incoming_len: u64) -> io::Result<()> {
        if self.current_size.saturating_add(incoming_len) <= self.max_bytes {
            return Ok(());
        }
        let _ = self.file.flush();

        if self.max_backups == 0 {
            self.file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.path)?;
            let _ = set_file_mode_0600(&self.path);
            self.current_size = 0;
            return Ok(());
        }

        // Remove oldest archive if present, then shift .{i} -> .{i+1}.
        let oldest = rotated_path(&self.path, self.max_backups);
        if oldest.exists() {
            let _ = fs::remove_file(&oldest);
        }
        for i in (1..self.max_backups).rev() {
            let src = rotated_path(&self.path, i);
            let dst = rotated_path(&self.path, i + 1);
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
        if self.path.exists() {
            let _ = fs::rename(&self.path, rotated_path(&self.path, 1));
        }

        self.file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        let _ = set_file_mode_0600(&self.path);
        self.current_size = 0;
        Ok(())
    }

    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.rotate_if_needed(buf.len() as u64)?;
        let written = self.file.write(buf)?;
        self.current_size = self.current_size.saturating_add(written as u64);
        Ok(written)
    }

    fn flush_inner(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub fn rotated_path(base: &Path, index: usize) -> PathBuf {
    let mut name = base.as_os_str().to_os_string();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

/// Lightweight size-based rotating file writer (0600 permissions, zero extra crates).
#[derive(Clone)]
pub struct RotatingFileWriter {
    inner: Arc<Mutex<RotatingInner>>,
}

impl RotatingFileWriter {
    pub fn new(path: PathBuf, max_bytes: u64, max_backups: usize) -> Result<Self> {
        let inner = RotatingInner::open(path, max_bytes, max_backups)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
        })
    }
}

pub struct RotatingGuard {
    inner: Arc<Mutex<RotatingInner>>,
}

impl Write for RotatingGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("log mutex poisoned"))?;
        guard.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("log mutex poisoned"))?;
        guard.flush_inner()
    }
}

impl<'a> MakeWriter<'a> for RotatingFileWriter {
    type Writer = RotatingGuard;

    fn make_writer(&'a self) -> Self::Writer {
        RotatingGuard {
            inner: self.inner.clone(),
        }
    }
}

/// Rotate/truncate an oversized auxiliary log file (e.g. launchd stdout/stderr redirect) at startup.
pub fn rotate_oversized_file(path: &Path, max_bytes: u64) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.len() <= max_bytes {
        return;
    }
    let backup = rotated_path(path, 1);
    let _ = fs::copy(path, &backup);
    let _ = set_file_mode_0600(&backup);
    if let Ok(file) = OpenOptions::new().write(true).truncate(true).open(path) {
        drop(file);
        let _ = set_file_mode_0600(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn rotates_files_and_caps_backup_count() {
        let tmp = std::env::temp_dir().join(format!(
            "easy-codex-logrot-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let log_file = tmp.join("easy-codex.log");
        let writer = RotatingFileWriter::new(log_file.clone(), 1024, 2).expect("writer");

        let chunk = format!("{}\n", "a".repeat(600));
        for _ in 0..8 {
            let mut w = writer.make_writer();
            w.write_all(chunk.as_bytes()).expect("write");
            w.flush().expect("flush");
        }

        assert!(log_file.exists());
        assert!(rotated_path(&log_file, 1).exists());
        assert!(rotated_path(&log_file, 2).exists());
        assert!(
            !rotated_path(&log_file, 3).exists(),
            "should never keep more than max_backups=2 archives"
        );
        let main_len = fs::metadata(&log_file).unwrap().len();
        assert!(main_len <= 1024, "active log exceeded max_bytes: {main_len}");

        let _ = fs::remove_dir_all(&tmp);
    }
}
