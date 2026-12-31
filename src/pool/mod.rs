pub mod oauth;
pub mod store;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use chrono::Utc;
use reqwest::Client;

use crate::config::{PoolConfig, PoolMode};
use crate::pool::oauth::OAuthRefresher;
use crate::pool::store::{AccountMeta, AccountStatus, AccountStore};
use crate::safety::PoolCredentialInjection;

/// Virtual account ID representing the local Codex CLI client's own `Authorization` header
/// (zero refresh-token contention because official Codex CLI owns its own refresh lifecycle).
pub const LOCAL_PASSTHROUGH_ID: &str = "__local_codex__";

/// Short TTL for in-memory account metadata cache so cross-process CLI updates
/// (e.g. `easy-codex account login/remove`) are picked up promptly while avoiding
/// per-request SQLite reads on the hot path.
const ACCOUNT_META_CACHE_TTL: Duration = Duration::from_secs(3);
/// Minimum interval between SQLite timestamp flushes for unchanged sticky bindings.
const STICKY_PERSIST_INTERVAL_SECS: i64 = 60;
/// Periodic prune cadence for the in-memory sticky map (avoids O(N) retain on every request).
const STICKY_PRUNE_EVERY_LOOKUPS: u32 = 64;
const STICKY_PRUNE_INTERVAL_SECS: i64 = 60;
/// Minimum interval between SQLite `last_used_at` writes for the same managed account.
const MANAGED_TOUCH_PERSIST_INTERVAL_SECS: i64 = 30;

#[derive(Debug, Clone)]
struct StickyBinding {
    account_id: String,
    wrote_native_checkpoint: bool,
    last_seen_ts: i64,
    last_persisted_ts: i64,
}

#[derive(Debug)]
struct StickyState {
    bindings: HashMap<String, StickyBinding>,
    lookups_since_prune: u32,
    last_pruned_ts: i64,
}

#[derive(Debug, Clone)]
struct CachedAccountMetas {
    fetched_at: Instant,
    store_version: u64,
    accounts: Vec<AccountMeta>,
}

#[derive(Debug, Default)]
struct LocalPassthroughState {
    last_used_at: i64,
    cooldown_until: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct SelectedAccount {
    pub account_id: String,
    pub label: String,
    /// `Some(...)` when injecting managed pool credentials; `None` when forwarding local Codex auth untouched.
    pub injection: Option<PoolCredentialInjection>,
}

impl SelectedAccount {
    pub fn is_local_passthrough(&self) -> bool {
        self.injection.is_none()
    }
}

pub struct AccountPool {
    store: AccountStore,
    refresher: OAuthRefresher,
    cfg: PoolConfig,
    meta_cache: Mutex<Option<CachedAccountMetas>>,
    sticky: Mutex<StickyState>,
    local_state: Mutex<LocalPassthroughState>,
}

impl AccountPool {
    pub fn open(cfg: PoolConfig) -> Result<Self> {
        let store = AccountStore::open(&cfg.data_dir)?;
        let ttl = cfg.sticky_session_ttl_secs.max(60) as i64;
        let now_ts = Utc::now().timestamp();
        let min_ts = now_ts - ttl;
        let mut restored = HashMap::new();
        if let Ok(rows) = store.load_session_bindings(min_ts) {
            for (sk, account_id, wrote_native_checkpoint, last_seen_ts) in rows {
                restored.insert(
                    sk,
                    StickyBinding {
                        account_id,
                        wrote_native_checkpoint,
                        last_seen_ts,
                        last_persisted_ts: last_seen_ts,
                    },
                );
            }
        }
        Ok(Self {
            store,
            refresher: OAuthRefresher::new(),
            cfg,
            meta_cache: Mutex::new(None),
            sticky: Mutex::new(StickyState {
                bindings: restored,
                lookups_since_prune: 0,
                last_pruned_ts: now_ts,
            }),
            local_state: Mutex::new(LocalPassthroughState::default()),
        })
    }

    pub fn store(&self) -> &AccountStore {
        &self.store
    }

    pub fn refresher(&self) -> &OAuthRefresher {
        &self.refresher
    }

    fn cached_account_metas(&self) -> Result<Vec<AccountMeta>> {
        let version = self.store.accounts_version();
        if let Ok(guard) = self.meta_cache.lock()
            && let Some(cached) = guard.as_ref()
            && cached.store_version == version
            && cached.fetched_at.elapsed() < ACCOUNT_META_CACHE_TTL
        {
            return Ok(cached.accounts.clone());
        }

        let accounts = self.store.list_account_metas()?;
        let new_version = self.store.accounts_version();
        if let Ok(mut guard) = self.meta_cache.lock() {
            *guard = Some(CachedAccountMetas {
                fetched_at: Instant::now(),
                store_version: new_version,
                accounts: accounts.clone(),
            });
        }
        Ok(accounts)
    }

    fn record_managed_last_used(&self, account_id: &str, now_ts: i64) {
        let mut should_persist = true;
        if let Ok(mut guard) = self.meta_cache.lock()
            && let Some(cached) = guard.as_mut()
            && let Some(acc) = cached.accounts.iter_mut().find(|a| a.id == account_id)
        {
            if let Some(prev) = acc.last_used_at
                && now_ts - prev < MANAGED_TOUCH_PERSIST_INTERVAL_SECS
            {
                should_persist = false;
            }
            acc.last_used_at = Some(now_ts);
        }
        if should_persist {
            let _ = self.store.touch_last_used(account_id);
        }
    }

    /// Select an account for a request.
    ///
    /// - When pool is empty and `pool.mode = passthrough_if_empty`, returns `Ok(None)` (zero-overhead passthrough).
    /// - When pool has managed accounts AND `pool.mode = passthrough_if_empty` AND `include_client_passthrough = true`
    ///   AND the incoming request carries Codex's own `Authorization` header, the local Codex account (`__local_codex__`)
    ///   participates as a zero-contention peer alongside browser-logged-in pool accounts (A = local Codex, B/C = pool).
    pub async fn select_for_request(
        &self,
        client: &Client,
        session_key: Option<&str>,
        has_native_checkpoint: bool,
        client_has_auth: bool,
    ) -> Result<Option<SelectedAccount>> {
        let accounts = self.cached_account_metas()?;
        if accounts.is_empty() {
            return match self.cfg.mode {
                PoolMode::PassthroughIfEmpty => Ok(None),
                PoolMode::PoolOnly => bail!("account pool is empty (pool.mode = pool_only)"),
            };
        }

        let now_ts = Utc::now().timestamp();
        let mut eligible_managed: Vec<AccountMeta> = Vec::new();
        for acc in &accounts {
            match acc.status {
                AccountStatus::Active => eligible_managed.push(acc.clone()),
                AccountStatus::Cooldown => {
                    if acc.cooldown_until.is_none_or(|until| until <= now_ts) {
                        let _ = self.store.clear_expired_cooldown(&acc.id);
                        let mut revived = acc.clone();
                        revived.status = AccountStatus::Active;
                        revived.cooldown_until = None;
                        eligible_managed.push(revived);
                    }
                }
                AccountStatus::NeedsReauth | AccountStatus::Disabled => {}
            }
        }

        let local_allowed = self.cfg.mode == PoolMode::PassthroughIfEmpty
            && self.cfg.include_client_passthrough
            && client_has_auth;
        let local_eligible = local_allowed && self.is_local_eligible(now_ts);

        // Check sticky session binding first (safety & prompt cache priority).
        let bound_info = session_key.and_then(|key| self.lookup_sticky(key));
        let chosen_id: String = if let Some(binding) = bound_info {
            let locked_by_checkpoint = binding.wrote_native_checkpoint || has_native_checkpoint;
            let bound_available = if binding.account_id == LOCAL_PASSTHROUGH_ID {
                local_eligible
            } else {
                eligible_managed.iter().any(|a| a.id == binding.account_id)
            };

            if bound_available {
                binding.account_id
            } else if locked_by_checkpoint || !self.cfg.allow_mid_session_failover {
                let bound_label = if binding.account_id == LOCAL_PASSTHROUGH_ID {
                    "local-codex"
                } else {
                    accounts
                        .iter()
                        .find(|a| a.id == binding.account_id)
                        .map(|a| a.label.as_str())
                        .unwrap_or("unknown")
                };
                if locked_by_checkpoint {
                    bail!(
                        "session is bound to account '{}' because it holds native encrypted compaction state; account is currently unavailable (start a new thread to switch accounts safely)",
                        bound_label
                    );
                } else {
                    bail!(
                        "session is sticky-bound to account '{}' which is currently unavailable/cooling down (safety default: allow_mid_session_failover = false)",
                        bound_label
                    );
                }
            } else {
                self.pick_lru_candidate(&eligible_managed, local_eligible)?
            }
        } else {
            self.pick_lru_candidate(&eligible_managed, local_eligible)?
        };

        if chosen_id == LOCAL_PASSTHROUGH_ID {
            self.touch_local_used(now_ts);
            if let Some(key) = session_key {
                self.bind_sticky(key, LOCAL_PASSTHROUGH_ID, has_native_checkpoint);
            }
            return Ok(Some(SelectedAccount {
                account_id: LOCAL_PASSTHROUGH_ID.to_string(),
                label: "local-codex".to_string(),
                injection: None,
            }));
        }

        let fresh = self
            .refresher
            .ensure_fresh(&self.store, &self.cfg, client, &chosen_id)
            .await?;

        self.record_managed_last_used(&fresh.id, now_ts);
        if let Some(key) = session_key {
            self.bind_sticky(key, &fresh.id, has_native_checkpoint);
        }

        Ok(Some(SelectedAccount {
            account_id: fresh.id.clone(),
            label: fresh.label.clone(),
            injection: Some(PoolCredentialInjection {
                access_token: fresh.access_token,
                chatgpt_account_id: fresh.chatgpt_account_id,
                installation_id: fresh.installation_id,
            }),
        }))
    }

    /// Record that a session received a native OpenAI-sealed compaction block from `account_id`,
    /// permanently pinning that session to `account_id` to prevent cross-account decryption failures.
    pub fn mark_session_native_checkpoint(&self, session_key: Option<&str>, account_id: &str) {
        let Some(key) = session_key else {
            return;
        };
        self.bind_sticky(key, account_id, true);
    }

    /// Report a true upstream 429 rate-limit response.
    /// Safety invariant: compaction failures NEVER cool down a healthy account.
    pub fn report_rate_limited(
        &self,
        account_id: &str,
        retry_after_secs: Option<u64>,
        is_compaction: bool,
    ) {
        if is_compaction {
            tracing::warn!(
                account_id = %account_id,
                "ignoring 429 from compaction request so healthy account is not cooled down"
            );
            return;
        }
        let secs = retry_after_secs.unwrap_or(self.cfg.cooldown_429_secs).max(30);
        let until = Utc::now().timestamp() + secs as i64;

        if account_id == LOCAL_PASSTHROUGH_ID {
            if let Ok(mut st) = self.local_state.lock() {
                st.cooldown_until = Some(until);
            }
            tracing::warn!(
                account = "local-codex",
                cooldown_secs = secs,
                "local Codex passthrough account placed into 429 cooldown"
            );
            return;
        }

        if let Err(e) = self
            .store
            .mark_cooldown(account_id, until, &format!("HTTP 429 cooldown for {secs}s"))
        {
            tracing::error!(error = %e, "failed to record account 429 cooldown");
        } else {
            tracing::warn!(
                account_id = %account_id,
                cooldown_secs = secs,
                "account placed into 429 cooldown"
            );
        }
    }

    fn is_local_eligible(&self, now_ts: i64) -> bool {
        let Ok(mut st) = self.local_state.lock() else {
            return true;
        };
        if let Some(until) = st.cooldown_until {
            if until > now_ts {
                return false;
            }
            st.cooldown_until = None;
        }
        true
    }

    fn touch_local_used(&self, now_ts: i64) {
        if let Ok(mut st) = self.local_state.lock() {
            st.last_used_at = now_ts;
        }
    }

    fn local_last_used(&self) -> i64 {
        self.local_state
            .lock()
            .map(|st| st.last_used_at)
            .unwrap_or(0)
    }

    fn pick_lru_candidate(
        &self,
        eligible_managed: &[AccountMeta],
        local_eligible: bool,
    ) -> Result<String> {
        let mut best: Option<(i64, String)> = None;

        // Prefer local-codex on first-ever tie (last_used == 0) so primary account is used naturally first,
        // then round-robin cleanly across local-codex and browser-logged-in pool accounts by LRU.
        if local_eligible {
            best = Some((self.local_last_used(), LOCAL_PASSTHROUGH_ID.to_string()));
        }

        for acc in eligible_managed {
            let ts = acc.last_used_at.unwrap_or(0);
            let replace = match &best {
                None => true,
                Some((best_ts, _)) => ts < *best_ts,
            };
            if replace {
                best = Some((ts, acc.id.clone()));
            }
        }

        best.map(|(_, id)| id).ok_or_else(bail_msg)
    }

    fn lookup_sticky(&self, key: &str) -> Option<StickyBinding> {
        let ttl = self.cfg.sticky_session_ttl_secs.max(60) as i64;
        let now_ts = Utc::now().timestamp();
        let min_ts = now_ts - ttl;
        let mut state = self.sticky.lock().ok()?;
        state.lookups_since_prune = state.lookups_since_prune.saturating_add(1);
        if state.lookups_since_prune >= STICKY_PRUNE_EVERY_LOOKUPS
            || now_ts - state.last_pruned_ts >= STICKY_PRUNE_INTERVAL_SECS
        {
            state
                .bindings
                .retain(|_, v| v.wrote_native_checkpoint || v.last_seen_ts >= min_ts);
            state.lookups_since_prune = 0;
            state.last_pruned_ts = now_ts;
        }
        if let Some(entry) = state.bindings.get_mut(key) {
            if !entry.wrote_native_checkpoint && entry.last_seen_ts < min_ts {
                state.bindings.remove(key);
                return None;
            }
            entry.last_seen_ts = now_ts;
            return Some(entry.clone());
        }
        None
    }

    fn bind_sticky(&self, key: &str, account_id: &str, wrote_checkpoint: bool) {
        let now_ts = Utc::now().timestamp();
        let persist_cp = {
            let Ok(mut state) = self.sticky.lock() else {
                return;
            };
            let mut needs_persist = false;
            let final_cp = match state.bindings.get_mut(key) {
                None => {
                    needs_persist = true;
                    state.bindings.insert(
                        key.to_string(),
                        StickyBinding {
                            account_id: account_id.to_string(),
                            wrote_native_checkpoint: wrote_checkpoint,
                            last_seen_ts: now_ts,
                            last_persisted_ts: now_ts,
                        },
                    );
                    wrote_checkpoint
                }
                Some(entry) => {
                    if entry.account_id != account_id {
                        entry.account_id = account_id.to_string();
                        entry.wrote_native_checkpoint = wrote_checkpoint;
                        needs_persist = true;
                    } else if wrote_checkpoint && !entry.wrote_native_checkpoint {
                        entry.wrote_native_checkpoint = true;
                        needs_persist = true;
                    } else if now_ts - entry.last_persisted_ts >= STICKY_PERSIST_INTERVAL_SECS {
                        needs_persist = true;
                    }
                    entry.last_seen_ts = now_ts;
                    if needs_persist {
                        entry.last_persisted_ts = now_ts;
                    }
                    entry.wrote_native_checkpoint
                }
            };
            needs_persist.then_some(final_cp)
        };
        if let Some(final_cp) = persist_cp {
            let _ = self
                .store
                .upsert_session_binding(key, account_id, final_cp, now_ts);
        }
    }
}

fn bail_msg() -> anyhow::Error {
    anyhow::anyhow!(
        "no active accounts available in pool (all cooling down, disabled, or need reauth)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::store::NewAccountInput;

    #[test]
    fn sticky_binding_persists_across_pool_restart() {
        let tmp = std::env::temp_dir().join(format!(
            "easy-codex-sticky-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let cfg = PoolConfig {
            data_dir: tmp.clone(),
            ..Default::default()
        };

        {
            let pool = AccountPool::open(cfg.clone()).unwrap();
            let acc = pool
                .store()
                .upsert_account(NewAccountInput {
                    label: "b".into(),
                    email: Some("b@example.com".into()),
                    chatgpt_account_id: Some("acct_b".into()),
                    access_token: "tok_b".into(),
                    refresh_token: None,
                    id_token: None,
                    expires_at: Some(Utc::now().timestamp() + 3600),
                })
                .unwrap();
            pool.mark_session_native_checkpoint(Some("sess_persist_1"), &acc.id);
        }

        // Simulate process crash & restart by opening a fresh AccountPool on the same data_dir.
        let pool2 = AccountPool::open(cfg).unwrap();
        let binding = pool2
            .lookup_sticky("sess_persist_1")
            .expect("sticky binding should survive restart");
        assert!(binding.wrote_native_checkpoint);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn native_checkpoint_binding_survives_past_ttl_while_regular_binding_expires() {
        let tmp = std::env::temp_dir().join(format!(
            "easy-codex-pool-ttl-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let cfg = PoolConfig {
            data_dir: tmp.clone(),
            sticky_session_ttl_secs: 60,
            ..Default::default()
        };

        let store = AccountStore::open(&tmp).expect("open store");
        let stale_ts = Utc::now().timestamp() - 48 * 3600; // 48 hours ago (> 24h / > 60s TTL)
        store
            .upsert_session_binding("sess_with_native_cp", "acc_orig", true, stale_ts)
            .expect("insert cp binding");
        store
            .upsert_session_binding("sess_plain_expired", "acc_other", false, stale_ts)
            .expect("insert plain binding");
        drop(store);

        let pool = AccountPool::open(cfg).expect("reopen pool");
        let cp = pool
            .lookup_sticky("sess_with_native_cp")
            .expect("checkpoint binding must never expire");
        assert_eq!(cp.account_id, "acc_orig");
        assert!(cp.wrote_native_checkpoint);
        assert!(
            pool.lookup_sticky("sess_plain_expired").is_none(),
            "regular session without native checkpoint should expire after TTL"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn account_meta_cache_invalidates_immediately_on_store_write() {
        let tmp = std::env::temp_dir().join(format!(
            "easy-codex-meta-cache-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let cfg = PoolConfig {
            data_dir: tmp.clone(),
            ..Default::default()
        };

        let pool = AccountPool::open(cfg).expect("open pool");
        assert!(pool.cached_account_metas().unwrap().is_empty());

        pool.store()
            .upsert_account(NewAccountInput {
                label: "acc1".into(),
                email: Some("acc1@example.com".into()),
                chatgpt_account_id: Some("acct_1".into()),
                access_token: "tok_1".into(),
                refresh_token: None,
                id_token: None,
                expires_at: Some(Utc::now().timestamp() + 3600),
            })
            .unwrap();

        let metas = pool.cached_account_metas().unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].label, "acc1");

        pool.store().remove_account("acc1").unwrap();
        assert!(pool.cached_account_metas().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
