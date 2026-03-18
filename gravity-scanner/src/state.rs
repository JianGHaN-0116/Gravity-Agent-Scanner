use crate::db::Database;
use crate::models::AgentHeartbeat;
use crate::org_lookup::OrgLookup;
use dashmap::DashMap;
use std::collections::HashMap;
use std::env;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

const BUILTIN_ADMIN_USERNAME: &str = "realtime";
const BUILTIN_ADMIN_PASSWORD: &str = "realtime";
const DEFAULT_RESULT_QUEUE_SIZE: usize = 16_384;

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
    /// 结果写入队列（有界，避免无限 tokio::spawn）
    pub result_sender: mpsc::Sender<crate::models::SubmitResultRequest>,
    pub result_receiver: Mutex<mpsc::Receiver<crate::models::SubmitResultRequest>>,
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
        let (result_tx, result_rx) = mpsc::channel(result_queue_size());
        Self {
            db,
            agents: DashMap::new(),
            result_sender: result_tx,
            result_receiver: Mutex::new(result_rx),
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

    pub fn start_result_workers(self: &Arc<Self>, workers: usize) {
        let worker_count = workers.max(1);
        for worker_id in 0..worker_count {
            let state = Arc::clone(self);
            tokio::spawn(async move {
                loop {
                    let req_opt = {
                        let mut rx = state.result_receiver.lock().await;
                        rx.recv().await
                    };
                    let Some(req) = req_opt else {
                        break;
                    };

                    let mut scanned_count = req.scanned_count;
                    if let Some(lease_id) = req.task_id.as_deref() {
                        match state.db.ack_lease(lease_id, &req.agent_id).await {
                            Ok(acked) => scanned_count = acked,
                            Err(e) => {
                                eprintln!(
                                    "❌ [ResultWorker-{}] ack_lease failed: {} (lease={})",
                                    worker_id, e, lease_id
                                );
                                scanned_count = 0;
                            }
                        }
                    }

                    if let Err(e) = state
                        .db
                        .save_results(&req, state.org_lookup.as_ref(), scanned_count)
                        .await
                    {
                        eprintln!("❌ [ResultWorker-{}] save_results failed: {}", worker_id, e);
                    }
                    let _ = state.db.check_completions().await;
                }
            });
        }
    }
}
