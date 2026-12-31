use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rand::RngCore;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

#[derive(Clone)]
pub struct SecretBox {
    key_bytes: [u8; KEY_LEN],
}

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBox([REDACTED])")
    }
}

impl SecretBox {
    pub fn load_or_create(data_dir: &Path) -> Result<Self> {
        ensure_secure_dir(data_dir)?;
        let key_path = data_dir.join("master.key");
        if key_path.exists() {
            set_file_mode_0600(&key_path)?;
            let raw = fs::read_to_string(&key_path)
                .with_context(|| format!("failed to read key file {}", key_path.display()))?;
            let decoded = B64
                .decode(raw.trim())
                .context("master.key is not valid base64")?;
            if decoded.len() != KEY_LEN {
                return Err(anyhow!(
                    "master.key decoded length must be {KEY_LEN} bytes, got {}",
                    decoded.len()
                ));
            }
            let mut key_bytes = [0u8; KEY_LEN];
            key_bytes.copy_from_slice(&decoded);
            Ok(Self { key_bytes })
        } else {
            let mut key_bytes = [0u8; KEY_LEN];
            rand::thread_rng().fill_bytes(&mut key_bytes);
            let encoded = B64.encode(key_bytes);
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(0o600);
            }
            let mut f = opts
                .open(&key_path)
                .with_context(|| format!("failed to create key file {}", key_path.display()))?;
            f.write_all(encoded.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            set_file_mode_0600(&key_path)?;
            Ok(Self { key_bytes })
        }
    }

    #[cfg(test)]
    pub fn from_raw(key_bytes: [u8; KEY_LEN]) -> Self {
        Self { key_bytes }
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<String> {
        let key = Key::<Aes256Gcm>::from_slice(&self.key_bytes);
        let cipher = Aes256Gcm::new(key);
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;
        let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!("v1:{}", B64.encode(combined)))
    }

    pub fn decrypt(&self, encoded: &str) -> Result<String> {
        let rest = encoded
            .strip_prefix("v1:")
            .ok_or_else(|| anyhow!("unsupported ciphertext version"))?;
        let combined = B64.decode(rest).context("invalid base64 ciphertext")?;
        if combined.len() <= NONCE_LEN {
            return Err(anyhow!("ciphertext too short"));
        }
        let (nonce_bytes, ciphertext) = combined.split_at(NONCE_LEN);
        let key = Key::<Aes256Gcm>::from_slice(&self.key_bytes);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| anyhow!("AES-256-GCM decryption failed"))?;
        String::from_utf8(plaintext).context("decrypted secret is not valid UTF-8")
    }
}

pub fn ensure_secure_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .with_context(|| format!("failed to create directory {}", dir.display()))?;
    }
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to chmod 0700 {}", dir.display()))?;
    }
    Ok(())
}

pub fn set_file_mode_0600(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed to chmod 0600 {}", path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_encryption() {
        let box_ = SecretBox::from_raw([7u8; KEY_LEN]);
        let enc = box_.encrypt("rt_secret_token_123").unwrap();
        assert!(enc.starts_with("v1:"));
        assert!(!enc.contains("rt_secret_token_123"));
        let dec = box_.decrypt(&enc).unwrap();
        assert_eq!(dec, "rt_secret_token_123");
    }
}
