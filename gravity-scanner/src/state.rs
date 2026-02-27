use crate::models::{AgentHeartbeat, TaskResponse};
use crate::db::Database; // 注意这里引用的是 Database 结构体
use crate::org_lookup::OrgLookup;
use dashmap::DashMap;
use tokio::sync::{Mutex, mpsc};

pub struct AppState {
    pub db: Database, // 封装了复杂的双层 DB 逻辑
    pub agents: DashMap<String, AgentHeartbeat>,
    pub task_queue: mpsc::Sender<TaskResponse>,
    pub task_receiver: Mutex<mpsc::Receiver<TaskResponse>>,
    pub org_lookup: OrgLookup,
}

impl AppState {
    pub fn new(db: Database, org_lookup: OrgLookup) -> Self {
        let (tx, rx) = mpsc::channel(10000); // 增加队列深度
        Self {
            db,
            agents: DashMap::new(),
            task_queue: tx,
            task_receiver: Mutex::new(rx),
            org_lookup,
        }
    }
}