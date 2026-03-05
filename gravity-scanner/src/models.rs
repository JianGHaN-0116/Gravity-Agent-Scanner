use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AgentHeartbeat {
    pub agent_id: String,
    pub hostname: String,
    pub public_ip: String,
    pub os: String,
    pub cpu_usage: f32,
    pub ram_usage: f32,
    pub pps: u64,
    pub last_seen: i64,
}

#[derive(Debug, Serialize, Deserialize, Clone, sqlx::FromRow)]
pub struct Batch {
    pub id: String,
    pub name: String,
    pub status: BatchStatus,
    pub total_targets: i64,
    pub scanned_targets: i64,
    pub alive_targets: i64,
    pub created_at: NaiveDateTime,
    pub submitted_by: String,
    pub priority: i64,
}

#[derive(Debug, Serialize, Deserialize, Clone, sqlx::Type, PartialEq)]
#[sqlx(type_name = "TEXT")]
pub enum BatchStatus {
    Running,
    Completed,
    Stopped,
    Failed,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TaskResponse {
    pub task_id: Option<String>,
    pub batch_id: Option<String>,
    pub targets: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SubmitResultRequest {
    pub batch_id: String,
    pub agent_id: String,
    #[serde(default)]
    pub task_id: Option<String>,
    pub scanned_count: i64,
    pub results: Vec<ScanResultPayload>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ScanResultPayload {
    pub ip: String,
    pub port: u16,
    pub latency_ms: i64,
}

// 数据库中的完整结果记录
#[derive(Debug, Serialize, Deserialize, Clone, sqlx::FromRow)]
pub struct ScanResult {
    pub id: i64,
    pub batch_id: String,
    pub agent_id: String,
    pub ip: String,
    pub port: u16,
    pub latency_ms: i64,
    pub org: String,
    pub created_at: NaiveDateTime,
}
