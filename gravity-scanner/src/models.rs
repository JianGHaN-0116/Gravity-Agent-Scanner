use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};

pub const MAX_CUSTOM_SCAN_PORTS: usize = 64;

pub fn parse_scan_ports_spec(spec: &str) -> Result<Vec<u16>, String> {
    let raw = spec.trim();
    if raw.is_empty() {
        return Ok(Vec::new());
    }

    let mut ports = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for token in raw
        .split(|ch: char| ch == ',' || ch == '\n' || ch == '\r' || ch.is_ascii_whitespace())
        .filter(|part| !part.trim().is_empty())
    {
        let token = token.trim();
        if let Some((start_raw, end_raw)) = token.split_once('-') {
            let start: u16 = start_raw
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range start: {}", token))?;
            let end: u16 = end_raw
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range end: {}", token))?;
            if start == 0 || end == 0 {
                return Err(format!("port must be between 1 and 65535: {}", token));
            }
            let (lo, hi) = if start <= end {
                (start, end)
            } else {
                (end, start)
            };
            for port in lo..=hi {
                if seen.insert(port) {
                    ports.push(port);
                    if ports.len() > MAX_CUSTOM_SCAN_PORTS {
                        return Err(format!(
                            "too many ports; limit is {}",
                            MAX_CUSTOM_SCAN_PORTS
                        ));
                    }
                }
            }
        } else {
            let port: u16 = token
                .parse()
                .map_err(|_| format!("invalid port: {}", token))?;
            if port == 0 {
                return Err(format!("port must be between 1 and 65535: {}", token));
            }
            if seen.insert(port) {
                ports.push(port);
                if ports.len() > MAX_CUSTOM_SCAN_PORTS {
                    return Err(format!(
                        "too many ports; limit is {}",
                        MAX_CUSTOM_SCAN_PORTS
                    ));
                }
            }
        }
    }

    Ok(ports)
}

pub fn scan_ports_to_csv(ports: &[u16]) -> Option<String> {
    if ports.is_empty() {
        None
    } else {
        Some(
            ports
                .iter()
                .map(|port| port.to_string())
                .collect::<Vec<_>>()
                .join(","),
        )
    }
}

pub fn scan_ports_from_csv(spec: Option<&str>) -> Vec<u16> {
    spec.and_then(|raw| parse_scan_ports_spec(raw).ok())
        .unwrap_or_default()
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_ports: Option<String>,
    #[serde(default)]
    pub scan_icmp: bool,
    #[serde(default)]
    pub scan_parallel_probes: bool,
    #[serde(default)]
    pub pending_tasks: i64,
    #[serde(default)]
    pub leased_tasks: i64,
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
pub struct TaskTargetRange {
    pub start: String,
    pub end: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TaskResponse {
    pub task_id: Option<String>,
    pub batch_id: Option<String>,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub target_ranges: Vec<TaskTargetRange>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub use_icmp: bool,
    #[serde(default)]
    pub use_parallel_probes: bool,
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
    #[serde(default = "default_alive_reason")]
    pub alive_reason: String,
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
    #[serde(default = "default_alive_reason")]
    pub alive_reason: String,
    pub org: String,
    pub created_at: NaiveDateTime,
}

fn default_alive_reason() -> String {
    "tcp_syn".to_string()
}
