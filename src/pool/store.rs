use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};

use crate::crypto::{SecretBox, ensure_secure_dir, set_file_mode_0600};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountStatus {
    Active,
    Cooldown,
    NeedsReauth,
    Disabled,
}

impl AccountStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AccountStatus::Active => "active",
            AccountStatus::Cooldown => "cooldown",
            AccountStatus::NeedsReauth => "needs_reauth",
            AccountStatus::Disabled => "disabled",
        }
    }

    pub fn parse_db_str(s: &str) -> Self {
        match s {
            "active" => AccountStatus::Active,
            "cooldown" => AccountStatus::Cooldown,
            "needs_reauth" => AccountStatus::NeedsReauth,
            "disabled" => AccountStatus::Disabled,
            _ => AccountStatus::Disabled,
        }
    }
}

#[derive(Clone)]
pub struct StoredAccount {
    pub id: String,
    pub label: String,
    pub email: Option<String>,
    pub chatgpt_account_id: Option<String>,
    pub installation_id: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub expires_at: Option<i64>,
    pub status: AccountStatus,
    pub cooldown_until: Option<i64>,
    pub refresh_retry_after: Option<i64>,
    pub refresh_fail_count: u32,
    pub last_error: Option<String>,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
}

impl std::fmt::Debug for StoredAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredAccount")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("email", &self.email)
            .field("status", &self.status)
            .field("expires_at", &self.expires_at)
            .field("cooldown_until", &self.cooldown_until)
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Lightweight account metadata without decrypting secret token columns.
#[derive(Debug, Clone)]
pub struct AccountMeta {
    pub id: String,
    pub label: String,
    pub email: Option<String>,
    pub chatgpt_account_id: Option<String>,
    pub installation_id: String,
    pub expires_at: Option<i64>,
    pub status: AccountStatus,
    pub cooldown_until: Option<i64>,
    pub refresh_retry_after: Option<i64>,
    pub refresh_fail_count: u32,
    pub last_error: Option<String>,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
}

pub struct NewAccountInput {
    pub label: String,
    pub email: Option<String>,
    pub chatgpt_account_id: Option<String>,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub expires_at: Option<i64>,
}

pub struct AccountStore {
    conn: Mutex<Connection>,
    secrets: SecretBox,
    data_dir: PathBuf,
    accounts_version: AtomicU64,
}

impl AccountStore {
    pub fn open(data_dir: &Path) -> Result<Self> {
        ensure_secure_dir(data_dir)?;
        let secrets = SecretBox::load_or_create(data_dir)?;
        let db_path = data_dir.join("pool.db");
        let conn = Connection::open(&db_path)
            .with_context(|| format!("failed to open SQLite database {}", db_path.display()))?;
        set_file_mode_0600(&db_path)?;

        conn.execute_batch(
            "
            PRAGMA busy_timeout = 5000;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL UNIQUE,
                email TEXT,
                chatgpt_account_id TEXT,
                installation_id TEXT NOT NULL,
                access_token_enc TEXT NOT NULL,
                refresh_token_enc TEXT,
                id_token_enc TEXT,
                expires_at INTEGER,
                status TEXT NOT NULL DEFAULT 'active',
                cooldown_until INTEGER,
                refresh_retry_after INTEGER,
                refresh_fail_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                last_used_at INTEGER,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS session_bindings (
                session_key TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                wrote_native_checkpoint INTEGER NOT NULL DEFAULT 0,
                last_seen INTEGER NOT NULL
            );
            ",
        )
        .context("failed to initialize accounts table")?;

        // Ensure DB and WAL/SHM sidecar files stay 0600.
        let _ = set_file_mode_0600(&db_path);
        for suffix in ["-wal", "-shm"] {
            let sidecar = data_dir.join(format!("pool.db{suffix}"));
            if sidecar.exists() {
                let _ = set_file_mode_0600(&sidecar);
            }
        }

        Ok(Self {
            conn: Mutex::new(conn),
            secrets,
            data_dir: data_dir.to_path_buf(),
            accounts_version: AtomicU64::new(0),
        })
    }

    /// Monotonic in-process mutation counter for the `accounts` table, used by
    /// `AccountPool` to immediately invalidate its short-TTL metadata cache on writes.
    pub fn accounts_version(&self) -> u64 {
        self.accounts_version.load(Ordering::Acquire)
    }

    fn bump_accounts_version(&self) {
        self.accounts_version.fetch_add(1, Ordering::Release);
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn upsert_account(&self, input: NewAccountInput) -> Result<StoredAccount> {
        let now = Utc::now().timestamp();
        let access_enc = self.secrets.encrypt(&input.access_token)?;
        let refresh_enc = match input.refresh_token.as_deref() {
            Some(rt) if !rt.trim().is_empty() => Some(self.secrets.encrypt(rt.trim())?),
            _ => None,
        };
        let id_enc = match input.id_token.as_deref() {
            Some(it) if !it.trim().is_empty() => Some(self.secrets.encrypt(it.trim())?),
            _ => None,
        };

        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let existing: Option<(String, String)> = conn
            .query_row(
                "SELECT id, installation_id FROM accounts WHERE label = ?1",
                params![&input.label],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let (id, installation_id) = match existing {
            Some((eid, inst)) => (eid, inst),
            None => (
                uuid::Uuid::new_v4().to_string(),
                uuid::Uuid::new_v4().to_string(),
            ),
        };

        conn.execute(
            "
            INSERT INTO accounts (
                id, label, email, chatgpt_account_id, installation_id,
                access_token_enc, refresh_token_enc, id_token_enc, expires_at,
                status, cooldown_until, refresh_retry_after, refresh_fail_count,
                last_error, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'active', NULL, NULL, 0, NULL, ?10)
            ON CONFLICT(label) DO UPDATE SET
                email = excluded.email,
                chatgpt_account_id = excluded.chatgpt_account_id,
                access_token_enc = excluded.access_token_enc,
                refresh_token_enc = COALESCE(excluded.refresh_token_enc, accounts.refresh_token_enc),
                id_token_enc = COALESCE(excluded.id_token_enc, accounts.id_token_enc),
                expires_at = excluded.expires_at,
                status = 'active',
                cooldown_until = NULL,
                refresh_retry_after = NULL,
                refresh_fail_count = 0,
                last_error = NULL
            ",
            params![
                &id,
                &input.label,
                &input.email,
                &input.chatgpt_account_id,
                &installation_id,
                &access_enc,
                &refresh_enc,
                &id_enc,
                &input.expires_at,
                now
            ],
        )?;

        drop(conn);
        self.bump_accounts_version();
        self.get_account(&id)?
            .ok_or_else(|| anyhow!("failed to reload saved account"))
    }

    pub fn list_accounts(&self) -> Result<Vec<StoredAccount>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let mut stmt = conn.prepare(
            "
            SELECT id, label, email, chatgpt_account_id, installation_id,
                   access_token_enc, refresh_token_enc, id_token_enc, expires_at,
                   status, cooldown_until, refresh_retry_after, refresh_fail_count,
                   last_error, last_used_at, created_at
            FROM accounts
            ORDER BY created_at ASC
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<i64>>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, Option<i64>>(10)?,
                row.get::<_, Option<i64>>(11)?,
                row.get::<_, u32>(12)?,
                row.get::<_, Option<String>>(13)?,
                row.get::<_, Option<i64>>(14)?,
                row.get::<_, i64>(15)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                label,
                email,
                chatgpt_account_id,
                installation_id,
                access_enc,
                refresh_enc,
                id_enc,
                expires_at,
                status,
                cooldown_until,
                refresh_retry_after,
                refresh_fail_count,
                last_error,
                last_used_at,
                created_at,
            ) = row?;

            let access_token = self.secrets.decrypt(&access_enc)?;
            let refresh_token = refresh_enc
                .as_deref()
                .map(|s| self.secrets.decrypt(s))
                .transpose()?;
            let id_token = id_enc
                .as_deref()
                .map(|s| self.secrets.decrypt(s))
                .transpose()?;

            out.push(StoredAccount {
                id,
                label,
                email,
                chatgpt_account_id,
                installation_id,
                access_token,
                refresh_token,
                id_token,
                expires_at,
                status: AccountStatus::parse_db_str(&status),
                cooldown_until,
                refresh_retry_after,
                refresh_fail_count,
                last_error,
                last_used_at,
                created_at,
            });
        }
        Ok(out)
    }

    /// List lightweight account metadata without reading or decrypting token columns.
    pub fn list_account_metas(&self) -> Result<Vec<AccountMeta>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let mut stmt = conn.prepare(
            "
            SELECT id, label, email, chatgpt_account_id, installation_id,
                   expires_at, status, cooldown_until, refresh_retry_after,
                   refresh_fail_count, last_error, last_used_at, created_at
            FROM accounts
            ORDER BY created_at ASC
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            let status: String = row.get(6)?;
            Ok(AccountMeta {
                id: row.get(0)?,
                label: row.get(1)?,
                email: row.get(2)?,
                chatgpt_account_id: row.get(3)?,
                installation_id: row.get(4)?,
                expires_at: row.get(5)?,
                status: AccountStatus::parse_db_str(&status),
                cooldown_until: row.get(7)?,
                refresh_retry_after: row.get(8)?,
                refresh_fail_count: row.get(9)?,
                last_error: row.get(10)?,
                last_used_at: row.get(11)?,
                created_at: row.get(12)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Count `(total_accounts, active_accounts)` without reading or decrypting tokens.
    pub fn count_accounts(&self) -> Result<(usize, usize)> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let total: i64 = conn.query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get(0))?;
        let active: i64 = conn.query_row(
            "SELECT COUNT(*) FROM accounts WHERE status = 'active'",
            [],
            |r| r.get(0),
        )?;
        Ok((total.max(0) as usize, active.max(0) as usize))
    }

    /// Fetch and decrypt a single account by `id` or `label` directly via SQL.
    pub fn get_account(&self, id_or_label: &str) -> Result<Option<StoredAccount>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let row = conn
            .query_row(
                "
                SELECT id, label, email, chatgpt_account_id, installation_id,
                       access_token_enc, refresh_token_enc, id_token_enc, expires_at,
                       status, cooldown_until, refresh_retry_after, refresh_fail_count,
                       last_error, last_used_at, created_at
                FROM accounts
                WHERE id = ?1 OR label = ?1
                LIMIT 1
                ",
                params![id_or_label],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, Option<String>>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<i64>>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, Option<i64>>(10)?,
                        row.get::<_, Option<i64>>(11)?,
                        row.get::<_, u32>(12)?,
                        row.get::<_, Option<String>>(13)?,
                        row.get::<_, Option<i64>>(14)?,
                        row.get::<_, i64>(15)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            id,
            label,
            email,
            chatgpt_account_id,
            installation_id,
            access_enc,
            refresh_enc,
            id_enc,
            expires_at,
            status,
            cooldown_until,
            refresh_retry_after,
            refresh_fail_count,
            last_error,
            last_used_at,
            created_at,
        )) = row
        else {
            return Ok(None);
        };

        let access_token = self.secrets.decrypt(&access_enc)?;
        let refresh_token = refresh_enc
            .as_deref()
            .map(|s| self.secrets.decrypt(s))
            .transpose()?;
        let id_token = id_enc
            .as_deref()
            .map(|s| self.secrets.decrypt(s))
            .transpose()?;

        Ok(Some(StoredAccount {
            id,
            label,
            email,
            chatgpt_account_id,
            installation_id,
            access_token,
            refresh_token,
            id_token,
            expires_at,
            status: AccountStatus::parse_db_str(&status),
            cooldown_until,
            refresh_retry_after,
            refresh_fail_count,
            last_error,
            last_used_at,
            created_at,
        }))
    }

    pub fn update_tokens(
        &self,
        id: &str,
        access_token: &str,
        refresh_token: Option<&str>,
        id_token: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let access_enc = self.secrets.encrypt(access_token)?;
        let refresh_enc = refresh_token
            .filter(|s| !s.trim().is_empty())
            .map(|s| self.secrets.encrypt(s.trim()))
            .transpose()?;
        let id_enc = id_token
            .filter(|s| !s.trim().is_empty())
            .map(|s| self.secrets.encrypt(s.trim()))
            .transpose()?;

        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "
            UPDATE accounts SET
                access_token_enc = ?2,
                refresh_token_enc = COALESCE(?3, refresh_token_enc),
                id_token_enc = COALESCE(?4, id_token_enc),
                expires_at = COALESCE(?5, expires_at),
                status = CASE WHEN status = 'needs_reauth' THEN 'active' ELSE status END,
                refresh_retry_after = NULL,
                refresh_fail_count = 0,
                last_error = NULL
            WHERE id = ?1
            ",
            params![id, access_enc, refresh_enc, id_enc, expires_at],
        )?;
        self.bump_accounts_version();
        Ok(())
    }

    pub fn mark_cooldown(&self, id: &str, until_ts: i64, reason: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "
            UPDATE accounts SET
                status = CASE WHEN status = 'disabled' OR status = 'needs_reauth' THEN status ELSE 'cooldown' END,
                cooldown_until = ?2,
                last_error = ?3
            WHERE id = ?1
            ",
            params![id, until_ts, reason],
        )?;
        self.bump_accounts_version();
        Ok(())
    }

    pub fn clear_expired_cooldown(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "
            UPDATE accounts SET status = 'active', cooldown_until = NULL
            WHERE id = ?1 AND status = 'cooldown'
            ",
            params![id],
        )?;
        self.bump_accounts_version();
        Ok(())
    }

    pub fn mark_needs_reauth(&self, id: &str, reason: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "
            UPDATE accounts SET
                status = 'needs_reauth',
                last_error = ?2
            WHERE id = ?1
            ",
            params![id, reason],
        )?;
        self.bump_accounts_version();
        Ok(())
    }

    pub fn record_refresh_backoff(
        &self,
        id: &str,
        fail_count: u32,
        retry_after_ts: i64,
        reason: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "
            UPDATE accounts SET
                refresh_fail_count = ?2,
                refresh_retry_after = ?3,
                last_error = ?4
            WHERE id = ?1
            ",
            params![id, fail_count, retry_after_ts, reason],
        )?;
        self.bump_accounts_version();
        Ok(())
    }

    pub fn touch_last_used(&self, id: &str) -> Result<()> {
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "UPDATE accounts SET last_used_at = ?2 WHERE id = ?1",
            params![id, now],
        )?;
        Ok(())
    }

    pub fn set_enabled(&self, id_or_label: &str, enabled: bool) -> Result<bool> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let new_status = if enabled { "active" } else { "disabled" };
        let rows = conn.execute(
            "UPDATE accounts SET status = ?2, cooldown_until = NULL WHERE id = ?1 OR label = ?1",
            params![id_or_label, new_status],
        )?;
        if rows > 0 {
            self.bump_accounts_version();
        }
        Ok(rows > 0)
    }

    pub fn remove_account(&self, id_or_label: &str) -> Result<bool> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let rows = conn.execute(
            "DELETE FROM accounts WHERE id = ?1 OR label = ?1",
            params![id_or_label],
        )?;
        if rows > 0 {
            self.bump_accounts_version();
        }
        Ok(rows > 0)
    }

    pub fn upsert_session_binding(
        &self,
        session_key: &str,
        account_id: &str,
        wrote_native_checkpoint: bool,
        last_seen_ts: i64,
    ) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "
            INSERT INTO session_bindings (session_key, account_id, wrote_native_checkpoint, last_seen)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(session_key) DO UPDATE SET
                account_id = excluded.account_id,
                wrote_native_checkpoint = CASE
                    WHEN session_bindings.account_id = excluded.account_id
                    THEN MAX(session_bindings.wrote_native_checkpoint, excluded.wrote_native_checkpoint)
                    ELSE excluded.wrote_native_checkpoint
                END,
                last_seen = excluded.last_seen
            ",
            params![
                session_key,
                account_id,
                if wrote_native_checkpoint { 1i64 } else { 0i64 },
                last_seen_ts
            ],
        )?;
        Ok(())
    }

    pub fn load_session_bindings(&self, min_last_seen_ts: i64) -> Result<Vec<(String, String, bool, i64)>> {
        const MAX_PERSISTENT_CHECKPOINT_BINDINGS: i64 = 10_000;
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        // Expire only non-checkpoint bindings; sessions that wrote a native encrypted compaction
        // checkpoint MUST stay bound to their original account indefinitely to avoid cross-account decrypt failures.
        let _ = conn.execute(
            "DELETE FROM session_bindings WHERE wrote_native_checkpoint = 0 AND last_seen < ?1",
            params![min_last_seen_ts],
        );
        // Guard against unbounded table growth for checkpoint bindings.
        let _ = conn.execute(
            "
            DELETE FROM session_bindings
            WHERE wrote_native_checkpoint = 1
              AND session_key NOT IN (
                  SELECT session_key
                  FROM session_bindings
                  WHERE wrote_native_checkpoint = 1
                  ORDER BY last_seen DESC
                  LIMIT ?1
              )
            ",
            params![MAX_PERSISTENT_CHECKPOINT_BINDINGS],
        );
        let mut stmt = conn.prepare(
            "
            SELECT session_key, account_id, wrote_native_checkpoint, last_seen
            FROM session_bindings
            WHERE wrote_native_checkpoint = 1 OR last_seen >= ?1
            ",
        )?;
        let rows = stmt.query_map(params![min_last_seen_ts], |row| {
            let sk: String = row.get(0)?;
            let aid: String = row.get(1)?;
            let cp: i64 = row.get(2)?;
            let ts: i64 = row.get(3)?;
            Ok((sk, aid, cp != 0, ts))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}
