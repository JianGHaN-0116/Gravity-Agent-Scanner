use crate::models::{AgentHeartbeat, TaskResponse};
use crate::db::Database;
use crate::org_lookup::OrgLookup;
use dashmap::DashMap;
use tokio::sync::{Mutex, mpsc};
use std::collections::HashMap;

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
            UserRole::Admin   => 10 * 1024 * 1024 * 1024, // 10 GB
            UserRole::Regular =>        500 * 1024 * 1024, // 500 MB
        }
    }

    /// 任务优先级
    pub fn priority(&self) -> i64 {
        match self {
            UserRole::Admin   => 100,
            UserRole::Regular => 1,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            UserRole::Admin   => "admin",
            UserRole::Regular => "user",
        }
    }
}

pub struct AppState {
    pub db: Database,
    pub agents: DashMap<String, AgentHeartbeat>,
    /// 高优先级队列（管理员，priority=100）
    pub task_queue_high: mpsc::Sender<TaskResponse>,
    pub task_receiver_high: Mutex<mpsc::Receiver<TaskResponse>>,
    /// 低优先级队列（普通用户，priority=1）
    pub task_queue_low: mpsc::Sender<TaskResponse>,
    pub task_receiver_low: Mutex<mpsc::Receiver<TaskResponse>>,
    pub org_lookup: OrgLookup,
    /// 管理员凭据
    pub admin_username: String,
    pub admin_password: String,
    /// 普通用户表: username → password
    pub regular_users: HashMap<String, String>,
}

impl AppState {
    pub fn new(
        db: Database,
        org_lookup: OrgLookup,
        admin_username: String,
        admin_password: String,
        regular_users: HashMap<String, String>,
    ) -> Self {
        let (tx_high, rx_high) = mpsc::channel(10000);
        let (tx_low,  rx_low)  = mpsc::channel(10000);
        Self {
            db,
            agents: DashMap::new(),
            task_queue_high: tx_high,
            task_receiver_high: Mutex::new(rx_high),
            task_queue_low: tx_low,
            task_receiver_low: Mutex::new(rx_low),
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
        if let Some(p) = self.regular_users.get(username) {
            if p == password {
                return Some((UserRole::Regular, username.to_string()));
            }
        }
        None
    }
}