use crate::db::Database;
use crate::models::AgentHeartbeat;
use crate::org_lookup::OrgLookup;
use dashmap::DashMap;
use std::collections::HashMap;
use std::env;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};

const BUILTIN_ADMIN_USERNAME: &str = "realtime";
const BUILTIN_ADMIN_PASSWORD: &str = "realtime";
const DEFAULT_RESULT_QUEUE_SIZE: usize = 16_384;
const DEFAULT_RESULT_SPOOL_LEASE_BATCH: usize = 128;
const DEFAULT_RESULT_SPOOL_POLL_MS: u64 = 500;
const DEFAULT_RESULT_SPOOL_LEASE_SECONDS: i64 = 300;

fn result_queue_size() -> usize {
    env::var("GRAVITY_RESULT_QUEUE_SIZE")
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_RESULT_QUEUE_SIZE)
        .clamp(1024, 131_072)
}

/// 用户角色
#[derive(Debug, Clone, PartialEq)]
pub enum UserRole {
    Admin,
    Regular,
}

impl UserRole {
    /// 文件大小上限（字节）
    pub fn size_limit(&self) -> u64 {
        match self {
            UserRole::Admin => 10 * 1024 * 1024 * 1024, // 10 GB
            UserRole::Regular => 500 * 1024 * 1024,     // 500 MB
        }
    }

    /// 任务优先级
    pub fn priority(&self) -> i64 {
        match self {
            UserRole::Admin => 100,
            UserRole::Regular => 1,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            UserRole::Admin => "admin",
            UserRole::Regular => "user",
        }
    }
}

pub struct AppState {
    pub db: Database,
    pub agents: DashMap<String, AgentHeartbeat>,
    /// Agent 最近租约到的 batch，用于减少跨 batch 抖动和缓存失效。
    pub preferred_batches: DashMap<String, String>,
    /// 结果刷写唤醒通道；真正的结果体先落 result_spool，再由 worker 批量刷写。
    pub result_sender: mpsc::Sender<String>,
    pub result_receiver: Mutex<mpsc::Receiver<String>>,
    pub result_queue_capacity: usize,
    pub org_lookup: Option<OrgLookup>,
    /// 管理员凭据
    pub admin_username: String,
    pub admin_password: String,
    /// 普通用户表: username → password
    pub regular_users: HashMap<String, String>,
}

impl AppState {
    pub fn new(
        db: Database,
        org_lookup: Option<OrgLookup>,
        admin_username: String,
        admin_password: String,
        regular_users: HashMap<String, String>,
    ) -> Self {
        let queue_capacity = result_queue_size();
        let (result_tx, result_rx) = mpsc::channel(queue_capacity);
        Self {
            db,
            agents: DashMap::new(),
            preferred_batches: DashMap::new(),
            result_sender: result_tx,
            result_receiver: Mutex::new(result_rx),
            result_queue_capacity: queue_capacity,
            org_lookup,
            admin_username,
            admin_password,
            regular_users,
        }
    }

    /// 验证凭据，返回用户角色；失败返回 None
    pub fn authenticate(&self, username: &str, password: &str) -> Option<(UserRole, String)> {
        if username == self.admin_username && password == self.admin_password {
            return Some((UserRole::Admin, username.to_string()));
        }
        // 内置兼容管理员账号：realtime/realtime
        if username == BUILTIN_ADMIN_USERNAME && password == BUILTIN_ADMIN_PASSWORD {
            return Some((UserRole::Admin, username.to_string()));
        }
        if let Some(p) = self.regular_users.get(username) {
            if p == password {
                return Some((UserRole::Regular, username.to_string()));
            }
        }
        None
    }

    pub fn prune_stale_agent_state(&self, now_ts: i64, max_age_secs: i64) {
        self.agents
            .retain(|_, heartbeat| now_ts.saturating_sub(heartbeat.last_seen) < max_age_secs);
        self.preferred_batches
            .retain(|agent_id, _| self.agents.contains_key(agent_id));
    }

    pub fn clear_scheduler_hints(&self) {
        self.preferred_batches.clear();
    }

    pub fn start_result_workers(self: &Arc<Self>, workers: usize) {
        let worker_count = workers.max(1);
        for worker_id in 0..worker_count {
            let state = Arc::clone(self);
            tokio::spawn(async move {
                let worker_name = format!("result-worker-{}", worker_id);
                let lease_batch = env::var("GRAVITY_RESULT_SPOOL_LEASE_BATCH")
                    .ok()
                    .and_then(|raw| raw.trim().parse::<usize>().ok())
                    .unwrap_or(DEFAULT_RESULT_SPOOL_LEASE_BATCH)
                    .clamp(1, 2048);
                let poll_ms = env::var("GRAVITY_RESULT_SPOOL_POLL_MS")
                    .ok()
                    .and_then(|raw| raw.trim().parse::<u64>().ok())
                    .unwrap_or(DEFAULT_RESULT_SPOOL_POLL_MS)
                    .clamp(100, 10_000);
                let lease_seconds = env::var("GRAVITY_RESULT_SPOOL_LEASE_SECONDS")
                    .ok()
                    .and_then(|raw| raw.trim().parse::<i64>().ok())
                    .unwrap_or(DEFAULT_RESULT_SPOOL_LEASE_SECONDS)
                    .max(30);
                loop {
                    let wake_opt = {
                        let mut rx = state.result_receiver.lock().await;
                        tokio::time::timeout(Duration::from_millis(poll_ms), rx.recv())
                            .await
                            .ok()
                            .flatten()
                    };
                    if wake_opt.is_none() && state.result_sender.is_closed() {
                        break;
                    }

                    let leased_rows = match state
                        .db
                        .lease_result_spool(&worker_name, lease_batch, lease_seconds)
                        .await
                    {
                        Ok(rows) => rows,
                        Err(e) => {
                            eprintln!(
                                "❌ [ResultWorker-{}] lease_result_spool failed: {}",
                                worker_id, e
                            );
                            tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                            continue;
                        }
                    };
                    if leased_rows.is_empty() {
                        continue;
                    }

                    let mut save_entries = Vec::with_capacity(leased_rows.len());
                    let spool_ids: Vec<String> =
                        leased_rows.iter().map(|row| row.spool_id.clone()).collect();
                    let mut ack_failed = None;
                    for row in &leased_rows {
                        if let Some(lease_id) = row.req.task_id.as_deref() {
                            if let Err(e) = state.db.ack_lease(lease_id, &row.req.agent_id).await {
                                ack_failed =
                                    Some(format!("ack_lease failed: {} (lease={})", e, lease_id));
                                break;
                            }
                        }
                        save_entries.push(crate::db::SaveResultEntry { req: &row.req });
                    }

                    if let Some(error) = ack_failed {
                        let _ = state
                            .db
                            .release_result_spool_batch(&worker_name, &spool_ids, &error)
                            .await;
                        eprintln!("❌ [ResultWorker-{}] {}", worker_id, error);
                        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                        continue;
                    }

                    let touched_batches = match state
                        .db
                        .save_results_batch(&save_entries, state.org_lookup.as_ref())
                        .await
                    {
                        Ok(batch_ids) => batch_ids,
                        Err(e) => {
                            let error = format!("save_results_batch failed: {}", e);
                            let _ = state
                                .db
                                .release_result_spool_batch(&worker_name, &spool_ids, &error)
                                .await;
                            eprintln!("❌ [ResultWorker-{}] {}", worker_id, error);
                            tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                            continue;
                        }
                    };

                    if let Err(e) = state
                        .db
                        .complete_result_spool_batch(&worker_name, &spool_ids)
                        .await
                    {
                        let error = format!("complete_result_spool_batch failed: {}", e);
                        let _ = state
                            .db
                            .release_result_spool_batch(&worker_name, &spool_ids, &error)
                            .await;
                        eprintln!("❌ [ResultWorker-{}] {}", worker_id, error);
                        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                        continue;
                    }

                    if !touched_batches.is_empty() {
                        if let Err(e) = state.db.reconcile_alive_targets(&touched_batches).await {
                            eprintln!(
                                "❌ [ResultWorker-{}] reconcile_alive_targets failed: {}",
                                worker_id, e
                            );
                        }
                    }
                    let _ = state.db.check_completions().await;
                }
            });
        }
    }
}
