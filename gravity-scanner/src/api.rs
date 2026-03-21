use axum::{
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use futures::TryStreamExt;
use serde::Deserialize;
use std::env;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_util::io::StreamReader;
use uuid::Uuid;

use crate::{
    models::*,
    state::{AppState, UserRole},
    web_assets::Assets,
};

const DEFAULT_UPLOAD_ENQUEUE_CHUNK_SIZE: usize = 16_384;
const MAX_UPLOAD_ENQUEUE_CHUNK_SIZE: usize = 65_536;
const DEFAULT_INLINE_EXPAND_MAX_HOSTS: usize = 16_777_216;
const MAX_INLINE_EXPAND_MAX_HOSTS: usize = 16_777_216;
const DEFAULT_AGENT_LEASE_MAX_TARGETS: usize = 200_000;
const MAX_AGENT_LEASE_MAX_TARGETS: usize = 200_000;
const DEFAULT_RESULT_QUEUE_LOW_WATERMARK: usize = 2_048;
const DEFAULT_RESULT_SPOOL_BACKLOG_HIGH_WATERMARK: usize = 8_192;
const FULL_IPV4_EXCLUDED_PREFIXES: &str =
    include_str!("../../config/ipv4_special_use_prefixes.txt");
static FULL_IPV4_EXCLUDED_RANGES: OnceLock<Vec<(u32, u32)>> = OnceLock::new();

fn read_env_usize(name: &str, default: usize, min: usize, max: usize) -> usize {
    env::var(name)
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

fn parse_bool_param(name: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid {} flag: {}", name, raw)),
    }
}

fn result_queue_low_watermark(capacity: usize) -> usize {
    read_env_usize(
        "GRAVITY_RESULT_QUEUE_LOW_WATERMARK",
        DEFAULT_RESULT_QUEUE_LOW_WATERMARK.min(capacity.max(1)),
        1,
        capacity.max(1),
    )
}

fn result_spool_backlog_high_watermark() -> usize {
    read_env_usize(
        "GRAVITY_RESULT_SPOOL_BACKLOG_HIGH_WATERMARK",
        DEFAULT_RESULT_SPOOL_BACKLOG_HIGH_WATERMARK,
        1,
        1_000_000,
    )
}

fn split_full_ipv4_scan_ranges(start: u32, end: u32) -> Option<Vec<(u32, u32)>> {
    if start != 0 || end != u32::MAX {
        return None;
    }

    let excluded_ranges = full_ipv4_excluded_ranges();
    let mut segments = Vec::with_capacity(excluded_ranges.len() + 1);
    let mut cursor = start;
    for &(skip_start, skip_end) in excluded_ranges {
        if cursor < skip_start {
            segments.push((cursor, skip_start - 1));
        }
        cursor = skip_end.saturating_add(1);
    }
    if cursor <= end {
        segments.push((cursor, end));
    }
    Some(segments)
}

fn full_ipv4_excluded_ranges() -> &'static [(u32, u32)] {
    FULL_IPV4_EXCLUDED_RANGES
        .get_or_init(|| {
            let mut ranges = Vec::new();
            for raw in FULL_IPV4_EXCLUDED_PREFIXES.lines() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let Some((addr_raw, prefix_raw)) = line.split_once('/') else {
                    continue;
                };
                let Ok(addr) = addr_raw.trim().parse::<Ipv4Addr>() else {
                    continue;
                };
                let Ok(prefix) = prefix_raw.trim().parse::<u8>() else {
                    continue;
                };
                if prefix > 32 {
                    continue;
                }
                let base = ipv4_to_u32(addr);
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix as u32)
                };
                let start = base & mask;
                let end = start | !mask;
                ranges.push((start, end));
            }

            ranges.sort_unstable_by_key(|range| range.0);
            let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
            for (start, end) in ranges {
                if let Some((_, last_end)) = merged.last_mut() {
                    if start <= last_end.saturating_add(1) {
                        *last_end = (*last_end).max(end);
                        continue;
                    }
                }
                merged.push((start, end));
            }
            merged
        })
        .as_slice()
}

#[derive(Debug, Deserialize, Default)]
struct UploadBatchParams {
    batch_name: Option<String>,
    ports: Option<String>,
    icmp: Option<String>,
    parallel_probes: Option<String>,
}

enum UploadTargetSpec {
    Single(String),
    Ipv4Range { start: u32, end: u32 },
    Ipv6Range { start: String, end: String },
}

fn ipv4_to_u32(ip: Ipv4Addr) -> u32 {
    u32::from(ip)
}

fn ipv4_range_host_count(start: u32, end: u32) -> i64 {
    let (start, end) = if start <= end {
        (start, end)
    } else {
        (end, start)
    };
    (end as i64).saturating_sub(start as i64).saturating_add(1)
}

fn ipv6_to_u128(ip: Ipv6Addr) -> u128 {
    u128::from(ip)
}

fn ipv6_u128_to_hex(value: u128) -> String {
    format!("{value:032x}")
}

fn ipv6_range_host_count(start: u128, end: u128) -> i64 {
    let (start, end) = if start <= end {
        (start, end)
    } else {
        (end, start)
    };
    let diff = end.saturating_sub(start);
    if diff >= i64::MAX as u128 {
        i64::MAX
    } else {
        (diff as i64).saturating_add(1)
    }
}

fn parse_upload_target_line(
    raw_line: &str,
    _inline_expand_max_hosts: usize,
) -> Result<Option<UploadTargetSpec>, String> {
    let trimmed = raw_line
        .trim()
        .trim_start_matches('\u{feff}')
        .trim_matches(|ch| ch == '\r' || ch == '\n');
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }

    // Accept both plain "ip-per-line" text and single-column CSV with an optional "ip" header.
    let candidate = if trimmed.contains(',') {
        trimmed
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_string()
    } else {
        trimmed.to_string()
    };

    if candidate.is_empty() || candidate.eq_ignore_ascii_case("ip") {
        return Ok(None);
    }

    if let Some((start_raw, end_raw)) = candidate.split_once('-') {
        if let (Ok(start), Ok(end)) = (
            start_raw.trim().parse::<Ipv4Addr>(),
            end_raw.trim().parse::<Ipv4Addr>(),
        ) {
            let start_u32 = ipv4_to_u32(start);
            let end_u32 = ipv4_to_u32(end);
            let (start_u32, end_u32) = if start_u32 <= end_u32 {
                (start_u32, end_u32)
            } else {
                (end_u32, start_u32)
            };
            return Ok(Some(UploadTargetSpec::Ipv4Range {
                start: start_u32,
                end: end_u32,
            }));
        }
        if let (Ok(start), Ok(end)) = (
            start_raw.trim().parse::<Ipv6Addr>(),
            end_raw.trim().parse::<Ipv6Addr>(),
        ) {
            let start_u128 = ipv6_to_u128(start);
            let end_u128 = ipv6_to_u128(end);
            let (start_u128, end_u128) = if start_u128 <= end_u128 {
                (start_u128, end_u128)
            } else {
                (end_u128, start_u128)
            };
            return Ok(Some(UploadTargetSpec::Ipv6Range {
                start: ipv6_u128_to_hex(start_u128),
                end: ipv6_u128_to_hex(end_u128),
            }));
        }
        return Err(format!("invalid IP range: {}", candidate));
    }

    if let Some((addr_raw, prefix_raw)) = candidate.split_once('/') {
        let prefix = prefix_raw
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("invalid CIDR prefix: {}", candidate))?;
        if let Ok(addr) = addr_raw.trim().parse::<Ipv4Addr>() {
            if prefix > 32 {
                return Err(format!("invalid IPv4 CIDR prefix: {}", candidate));
            }
            let base = ipv4_to_u32(addr);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix as u32)
            };
            let start = base & mask;
            let end = start | !mask;
            return Ok(Some(UploadTargetSpec::Ipv4Range { start, end }));
        }
        if let Ok(addr) = addr_raw.trim().parse::<Ipv6Addr>() {
            if prefix > 128 {
                return Err(format!("invalid IPv6 CIDR prefix: {}", candidate));
            }
            let base = ipv6_to_u128(addr);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix as u32)
            };
            let start = base & mask;
            let end = start | !mask;
            return Ok(Some(UploadTargetSpec::Ipv6Range {
                start: ipv6_u128_to_hex(start),
                end: ipv6_u128_to_hex(end),
            }));
        }
        return Err(format!(
            "only IPv4/IPv6 CIDR targets are supported here: {}",
            candidate
        ));
    }

    match candidate.parse::<IpAddr>() {
        Ok(ip) => Ok(Some(UploadTargetSpec::Single(ip.to_string()))),
        Err(_) => Err(format!("invalid target line: {}", candidate)),
    }
}

async fn flush_upload_chunk(
    state: &Arc<AppState>,
    batch_id: &str,
    priority: i64,
    chunk: &mut Vec<String>,
    queued_targets: &mut i64,
    task_generated_count: &mut i64,
) -> Result<(), String> {
    if chunk.is_empty() {
        return Ok(());
    }

    let inserted = enqueue_chunk(state, batch_id, priority, chunk).await?;
    *queued_targets += inserted as i64;
    *task_generated_count += 1;
    if *task_generated_count % 10 == 0 {
        println!(
            "📦 Batch {}: Generated {} task chunks...",
            batch_id, *task_generated_count
        );
    }
    chunk.clear();
    Ok(())
}

async fn queue_upload_target(
    state: &Arc<AppState>,
    batch_id: &str,
    priority: i64,
    chunk: &mut Vec<String>,
    enqueue_chunk_size: usize,
    ip_str: String,
    total_count: &mut i64,
    queued_targets: &mut i64,
    task_generated_count: &mut i64,
) -> Result<(), String> {
    chunk.push(ip_str);
    *total_count = total_count.saturating_add(1);
    if chunk.len() >= enqueue_chunk_size {
        flush_upload_chunk(
            state,
            batch_id,
            priority,
            chunk,
            queued_targets,
            task_generated_count,
        )
        .await?;
    }
    Ok(())
}

async fn queue_upload_ipv4_range(
    state: &Arc<AppState>,
    batch_id: &str,
    priority: i64,
    chunk: &mut Vec<String>,
    start: u32,
    end: u32,
    total_count: &mut i64,
    queued_targets: &mut i64,
    task_generated_count: &mut i64,
) -> Result<(), String> {
    flush_upload_chunk(
        state,
        batch_id,
        priority,
        chunk,
        queued_targets,
        task_generated_count,
    )
    .await?;

    let segments = split_full_ipv4_scan_ranges(start, end).unwrap_or_else(|| vec![(start, end)]);
    if segments.len() > 1 {
        println!(
            "🌐 Batch {}: Full IPv4 scan detected, excluding {} reserved/private ranges.",
            batch_id,
            full_ipv4_excluded_ranges().len()
        );
    }

    for (seg_start, seg_end) in segments {
        *total_count = total_count.saturating_add(ipv4_range_host_count(seg_start, seg_end));
        let inserted = state
            .db
            .enqueue_ipv4_range(batch_id, priority, seg_start, seg_end)
            .await
            .map_err(|e| format!("enqueue_ipv4_range failed: {}", e))?;
        *queued_targets += inserted;
        if inserted > 0 {
            *task_generated_count += 1;
            if *task_generated_count % 10 == 0 {
                println!(
                    "📦 Batch {}: Generated {} task chunks...",
                    batch_id, *task_generated_count
                );
            }
        }
    }
    Ok(())
}

async fn queue_upload_ipv6_range(
    state: &Arc<AppState>,
    batch_id: &str,
    priority: i64,
    chunk: &mut Vec<String>,
    start: &str,
    end: &str,
    total_count: &mut i64,
    queued_targets: &mut i64,
    task_generated_count: &mut i64,
) -> Result<(), String> {
    flush_upload_chunk(
        state,
        batch_id,
        priority,
        chunk,
        queued_targets,
        task_generated_count,
    )
    .await?;

    let start_u128 = u128::from_str_radix(start, 16)
        .map_err(|_| format!("invalid IPv6 range start: {}", start))?;
    let end_u128 =
        u128::from_str_radix(end, 16).map_err(|_| format!("invalid IPv6 range end: {}", end))?;
    *total_count = total_count.saturating_add(ipv6_range_host_count(start_u128, end_u128));
    let inserted = state
        .db
        .enqueue_ipv6_range(batch_id, priority, start, end)
        .await
        .map_err(|e| format!("enqueue_ipv6_range failed: {}", e))?;
    *queued_targets = queued_targets.saturating_add(inserted);
    if inserted > 0 {
        *task_generated_count += 1;
        if *task_generated_count % 10 == 0 {
            println!(
                "📦 Batch {}: Generated {} task chunks...",
                batch_id, *task_generated_count
            );
        }
    }
    Ok(())
}

/// 从 Authorization: Basic <base64> 头中提取用户名和密码
fn extract_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let auth_str = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = auth_str.strip_prefix("Basic ")?;
    let decoded_bytes = BASE64.decode(encoded.trim()).ok()?;
    let decoded = std::str::from_utf8(&decoded_bytes).ok()?;
    let mut parts = decoded.splitn(2, ':');
    let user = parts.next()?.to_string();
    let pass = parts.next()?.to_string();
    Some((user, pass))
}

/// 返回 401 未授权响应
fn unauthorized(msg: &'static str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

/// 返回 403 权限不足
fn forbidden(msg: &'static str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

pub fn create_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index_page))
        .route("/api/batch", post(upload_batch).get(list_batches))
        .route("/api/batch/:id/export", get(export_batch_results))
        .route("/api/batch/:id/export/stream", get(stream_batch_results))
        .route("/api/batch/:id/txt", get(download_batch_txt))
        .route("/api/agent/task", get(pull_task))
        .route("/api/agent/result", post(submit_result))
        .route("/api/agent/heartbeat", post(heartbeat))
        .route("/api/stats", get(get_stats))
        .route("/api/stop", post(stop_all_tasks))
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024 * 1024))
        .with_state(state)
}

async fn index_page() -> Response {
    let html = match Assets::get("index.html") {
        Some(content) => std::str::from_utf8(content.data.as_ref())
            .unwrap_or("Error parsing HTML")
            .to_string(),
        None => "<h1>Error: index.html not found</h1>".to_string(),
    };

    let mut resp = Html(html).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, max-age=0"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(header::EXPIRES, HeaderValue::from_static("0"));
    resp
}

async fn heartbeat(
    State(state): State<Arc<AppState>>,
    Json(mut hb): Json<AgentHeartbeat>,
) -> Json<String> {
    hb.last_seen = chrono::Utc::now().timestamp();
    state.agents.insert(hb.agent_id.clone(), hb);
    Json("pong".to_string())
}

async fn get_stats(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let now = chrono::Utc::now().timestamp();
    state.prune_stale_agent_state(now, 30);
    let mut agents: Vec<AgentHeartbeat> = Vec::new();
    for r in state.agents.iter() {
        agents.push(r.value().clone());
    }
    let queue_low_watermark = result_queue_low_watermark(state.result_queue_capacity);
    let queue = match state.db.get_queue_summary().await {
        Ok(summary) => summary,
        Err(e) => {
            eprintln!("❌ get_stats queue summary error: {}", e);
            crate::db::QueueSummary {
                running_batches: 0,
                completed_batches: 0,
                failed_batches: 0,
                stopped_batches: 0,
                pending_single_tasks: 0,
                leased_single_tasks: 0,
                pending_ipv4_range_rows: 0,
                pending_ipv6_range_rows: 0,
                leased_ipv4_range_rows: 0,
                leased_ipv6_range_rows: 0,
                pending_result_spool_rows: 0,
                leased_result_spool_rows: 0,
            }
        }
    };
    Json(serde_json::json!({
        "agents": agents,
        "agent_count": state.agents.len(),
        "preferred_batch_affinities": state.preferred_batches.len(),
        "result_queue_capacity": state.result_queue_capacity,
        "result_queue_available": state.result_sender.capacity(),
        "result_queue_low_watermark": queue_low_watermark,
        "queue": queue,
    }))
}

async fn stop_all_tasks(headers: HeaderMap, State(state): State<Arc<AppState>>) -> Response {
    // 仅管理员可以停止
    let (user, pass) = match extract_basic_auth(&headers) {
        Some(c) => c,
        None => return unauthorized("username and password required"),
    };
    match state.authenticate(&user, &pass) {
        Some((UserRole::Admin, _)) => {}
        Some((UserRole::Regular, _)) => return forbidden("admin only"),
        None => return unauthorized("invalid credentials"),
    }

    let dropped_count = state.db.drop_all_pending_tasks().await.unwrap_or(0);
    let _ = state.db.stop_all_batches().await;
    state.clear_scheduler_hints();
    println!(
        "🛑 [System] Emergency Stop. Dropped {} tasks.",
        dropped_count
    );
    Json(serde_json::json!({ "status": "stopped", "dropped_tasks": dropped_count })).into_response()
}

#[derive(Debug, Deserialize)]
struct PullTaskQuery {
    agent_id: Option<String>,
    wait_ms: Option<u64>,
    max_targets: Option<usize>,
}

async fn pull_task(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PullTaskQuery>,
) -> Json<TaskResponse> {
    let agent_id = q.agent_id.unwrap_or_else(|| "unknown-agent".to_string());
    let wait_ms = q.wait_ms.unwrap_or(20_000).min(60_000);
    let lease_cap = read_env_usize(
        "GRAVITY_AGENT_LEASE_MAX_TARGETS",
        DEFAULT_AGENT_LEASE_MAX_TARGETS,
        1,
        MAX_AGENT_LEASE_MAX_TARGETS,
    );
    let max_targets = q.max_targets.unwrap_or(lease_cap).clamp(1, lease_cap);
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
    const LEASE_SECONDS: i64 = 600;
    let result_spool_high_watermark = result_spool_backlog_high_watermark() as i64;

    loop {
        let spool_backlog = match state.db.get_queue_summary().await {
            Ok(summary) => summary.pending_result_spool_rows + summary.leased_result_spool_rows,
            Err(e) => {
                eprintln!("❌ pull_task queue summary error: {}", e);
                0
            }
        };
        if spool_backlog >= result_spool_high_watermark {
            if std::time::Instant::now() >= deadline {
                state.preferred_batches.remove(&agent_id);
                return Json(TaskResponse {
                    task_id: None,
                    batch_id: None,
                    targets: vec![],
                    target_ranges: vec![],
                    ports: vec![],
                    use_icmp: false,
                    use_parallel_probes: false,
                });
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            continue;
        }
        let preferred_batch_id = state
            .preferred_batches
            .get(&agent_id)
            .map(|entry| entry.value().clone());
        match state
            .db
            .lease_tasks(
                &agent_id,
                preferred_batch_id.as_deref(),
                max_targets,
                LEASE_SECONDS,
            )
            .await
        {
            Ok(Some(bundle)) => {
                state
                    .preferred_batches
                    .insert(agent_id.clone(), bundle.batch_id.clone());
                return Json(TaskResponse {
                    task_id: Some(bundle.lease_id),
                    batch_id: Some(bundle.batch_id),
                    targets: bundle.targets,
                    target_ranges: bundle.target_ranges,
                    ports: bundle.ports,
                    use_icmp: bundle.use_icmp,
                    use_parallel_probes: bundle.use_parallel_probes,
                });
            }
            Ok(None) => {}
            Err(e) => {
                if !is_sqlite_locked_error(&e) {
                    eprintln!("❌ pull_task lease error: {}", e);
                }
            }
        }

        if std::time::Instant::now() >= deadline {
            state.preferred_batches.remove(&agent_id);
            return Json(TaskResponse {
                task_id: None,
                batch_id: None,
                targets: vec![],
                target_ranges: vec![],
                ports: vec![],
                use_icmp: false,
                use_parallel_probes: false,
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

fn is_sqlite_locked_error(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => {
            let msg = db_err.message().to_ascii_lowercase();
            msg.contains("database is locked") || msg.contains("database table is locked")
        }
        _ => false,
    }
}

async fn submit_result(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SubmitResultRequest>,
) -> Response {
    // 如果没有数据也没进度，直接返回
    if req.results.is_empty() && req.scanned_count == 0 && req.task_id.is_none() {
        return Json(serde_json::json!({ "status": "ok" })).into_response();
    }

    let spool_id = match state.db.enqueue_result_spool(&req).await {
        Ok(id) => id,
        Err(e) => {
            eprintln!("❌ enqueue_result_spool failed: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "result spool unavailable"
                })),
            )
                .into_response();
        }
    };

    match state.result_sender.try_send(spool_id) {
        Ok(_) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            Json(serde_json::json!({ "status": "accepted" })).into_response()
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "result queue unavailable"
            })),
        )
            .into_response(),
    }
}

async fn enqueue_chunk(
    state: &Arc<AppState>,
    batch_id: &str,
    priority: i64,
    chunk: &[String],
) -> Result<usize, String> {
    state
        .db
        .enqueue_targets(batch_id, priority, chunk)
        .await
        .map_err(|e| format!("enqueue_targets failed: {}", e))
}

async fn finalize_batch_totals(
    state: &Arc<AppState>,
    batch_id: &str,
    total_count: i64,
    limit_exceeded: bool,
    enqueue_error: bool,
) {
    let _ = state
        .db
        .update_batch_total(batch_id.to_string(), total_count)
        .await;
    if enqueue_error {
        let _ = state.db.mark_batch_failed(batch_id).await;
    } else if limit_exceeded {
        let _ = sqlx::query("UPDATE batches SET status = 'Stopped' WHERE id = $1")
            .bind(batch_id)
            .execute(&state.db.master_pool)
            .await;
    }
}

async fn upload_batch(
    auth_headers: HeaderMap,
    Query(params): Query<UploadBatchParams>,
    State(state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Response {
    // 1. 提取凭据
    let (user, pass) = match extract_basic_auth(&auth_headers) {
        Some(c) => c,
        None => return unauthorized("username and password required"),
    };
    // 2. 验证并确定角色
    let (role, submitted_by) = match state.authenticate(&user, &pass) {
        Some(r) => r,
        None => return unauthorized("invalid username or password"),
    };

    // 3. 文件大小预检（Content-Length 头（如存在））
    let size_limit = role.size_limit();
    if let Some(content_length) = auth_headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
    {
        if content_length > size_limit {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({
                    "error": format!(
                        "File too large. Limit for {} is {} MB",
                        role.label(),
                        size_limit / 1024 / 1024
                    )
                })),
            )
                .into_response();
        }
    }

    let priority = role.priority();
    let custom_ports = match params
        .ports
        .as_deref()
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
    {
        Some(spec) => match parse_scan_ports_spec(spec) {
            Ok(ports) => ports,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("invalid ports: {}", err) })),
                )
                    .into_response()
            }
        },
        None => Vec::new(),
    };
    let scan_ports = scan_ports_to_csv(&custom_ports);
    let scan_icmp = match params
        .icmp
        .as_deref()
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
    {
        Some(raw) => match parse_bool_param("icmp", raw) {
            Ok(value) => value,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": err })),
                )
                    .into_response()
            }
        },
        None => true,
    };
    let scan_parallel_probes = match params
        .parallel_probes
        .as_deref()
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
    {
        Some(raw) => match parse_bool_param("parallel_probes", raw) {
            Ok(value) => value,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": err })),
                )
                    .into_response()
            }
        },
        None => true,
    };
    if !scan_icmp && !scan_parallel_probes {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "icmp 和 parallel_probes 不能同时关闭，否则没有任何探测会被发送"
            })),
        )
            .into_response();
    }
    if !scan_parallel_probes && !custom_ports.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "parallel_probes=off 时不能指定 ports，因为 TCP/UDP 探测已被关闭"
            })),
        )
            .into_response();
    }
    let batch_id = Uuid::new_v4().to_string();
    let batch_name = params
        .batch_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| name.chars().take(128).collect::<String>())
        .unwrap_or_else(|| "Uploaded Batch".to_string());

    let batch = Batch {
        id: batch_id.clone(),
        name: batch_name.clone(),
        status: BatchStatus::Running,
        total_targets: 0,
        scanned_targets: 0,
        alive_targets: 0,
        created_at: chrono::Utc::now().naive_utc(),
        submitted_by: submitted_by.clone(),
        priority,
        scan_ports: scan_ports.clone(),
        scan_icmp,
        scan_parallel_probes,
        pending_tasks: 0,
        leased_tasks: 0,
    };
    if let Err(e) = state.db.create_batch(batch).await {
        return Json(serde_json::json!({ "error": format!("DB Error: {}", e) })).into_response();
    }

    println!(
        "📤 [Upload] {} ({}) 提交任务 batch={} priority={} name={} ports={} icmp={} parallel_probes={}",
        submitted_by,
        role.label(),
        &batch_id[..8],
        priority,
        batch_name,
        scan_ports.as_deref().unwrap_or("default"),
        scan_icmp,
        scan_parallel_probes
    );

    println!("🔄 Start processing batch: {}", batch_id);
    let mut total_count: i64 = 0;
    let mut queued_targets: i64 = 0;
    let mut byte_count: u64 = 0;
    let mut task_generated_count = 0;
    let mut limit_exceeded = false;
    let mut enqueue_error: Option<String> = None;
    let enqueue_chunk_size = read_env_usize(
        "GRAVITY_UPLOAD_ENQUEUE_CHUNK_SIZE",
        DEFAULT_UPLOAD_ENQUEUE_CHUNK_SIZE,
        64,
        MAX_UPLOAD_ENQUEUE_CHUNK_SIZE,
    );
    let inline_expand_max_hosts = read_env_usize(
        "GRAVITY_INLINE_EXPAND_MAX_HOSTS",
        DEFAULT_INLINE_EXPAND_MAX_HOSTS,
        1,
        MAX_INLINE_EXPAND_MAX_HOSTS,
    );

    while let Ok(Some(field)) = multipart.next_field().await {
        let body_with_io_error =
            field.map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()));
        let stream_reader = StreamReader::new(body_with_io_error);
        let mut reader = BufReader::new(stream_reader);

        let mut line = String::new();
        let mut chunk = Vec::new();

        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => break,
                Ok(n) => {
                    byte_count += n as u64;
                    if byte_count > size_limit {
                        println!(
                            "⚠️  Batch {} exceeded size limit ({} MB), stopping.",
                            batch_id,
                            size_limit / 1024 / 1024
                        );
                        limit_exceeded = true;
                        break;
                    }
                    match parse_upload_target_line(&line, inline_expand_max_hosts) {
                        Ok(Some(UploadTargetSpec::Single(ip_str))) => {
                            if let Err(e) = queue_upload_target(
                                &state,
                                &batch_id,
                                priority,
                                &mut chunk,
                                enqueue_chunk_size,
                                ip_str,
                                &mut total_count,
                                &mut queued_targets,
                                &mut task_generated_count,
                            )
                            .await
                            {
                                enqueue_error = Some(e);
                                break;
                            }
                        }
                        Ok(Some(UploadTargetSpec::Ipv4Range { start, end })) => {
                            if let Err(e) = queue_upload_ipv4_range(
                                &state,
                                &batch_id,
                                priority,
                                &mut chunk,
                                start,
                                end,
                                &mut total_count,
                                &mut queued_targets,
                                &mut task_generated_count,
                            )
                            .await
                            {
                                enqueue_error = Some(e);
                                break;
                            }
                        }
                        Ok(Some(UploadTargetSpec::Ipv6Range { start, end })) => {
                            if let Err(e) = queue_upload_ipv6_range(
                                &state,
                                &batch_id,
                                priority,
                                &mut chunk,
                                &start,
                                &end,
                                &mut total_count,
                                &mut queued_targets,
                                &mut task_generated_count,
                            )
                            .await
                            {
                                enqueue_error = Some(e);
                                break;
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            enqueue_error = Some(e);
                            break;
                        }
                    }
                }
                Err(e) => {
                    println!("❌ Error reading line: {}", e);
                    break;
                }
            }
        }

        if enqueue_error.is_some() {
            break;
        }

        if !chunk.is_empty() {
            println!(
                "📦 Batch {}: Enqueue final chunk ({} targets)",
                batch_id,
                chunk.len()
            );
            if let Err(e) = flush_upload_chunk(
                &state,
                &batch_id,
                priority,
                &mut chunk,
                &mut queued_targets,
                &mut task_generated_count,
            )
            .await
            {
                enqueue_error = Some(e);
            }
        }

        if limit_exceeded || enqueue_error.is_some() {
            break;
        }
    }

    println!(
        "✅ Batch {} finished reading. Total IPs: {}  Bytes: {}  Chunks: {}",
        batch_id, total_count, byte_count, task_generated_count
    );

    finalize_batch_totals(
        &state,
        &batch_id,
        total_count,
        limit_exceeded,
        enqueue_error.is_some(),
    )
    .await;

    if let Some(err) = enqueue_error {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": format!("enqueue error: {}", err)
            })),
        )
            .into_response();
    }

    Json(serde_json::json!({
        "batch_id": batch_id,
        "batch_name": batch_name,
        "status": "processing",
        "submitted_by": submitted_by,
        "priority": priority,
        "scan_ports": custom_ports,
        "scan_icmp": scan_icmp,
        "scan_parallel_probes": scan_parallel_probes,
        "total_ips": total_count,
        "targets_queued": queued_targets,
        "tasks_queued": task_generated_count,
        "message": "Upload accepted"
    }))
    .into_response()
}

async fn list_batches(State(state): State<Arc<AppState>>) -> Json<Vec<Batch>> {
    let batches = state.db.get_batches().await.unwrap_or_default();
    Json(batches)
}

async fn export_batch_results(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Path(batch_id): Path<String>,
) -> Response {
    let (user, pass) = match extract_basic_auth(&headers) {
        Some(c) => c,
        None => return unauthorized("username and password required"),
    };
    if state.authenticate(&user, &pass).is_none() {
        return unauthorized("invalid credentials");
    }
    let results = state
        .db
        .get_scan_results(&batch_id)
        .await
        .unwrap_or_default();
    Json(results).into_response()
}

#[derive(Debug, Deserialize)]
struct StreamQuery {
    since_id: Option<i64>,
    limit: Option<usize>,
}

async fn stream_batch_results(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Path(batch_id): Path<String>,
    Query(q): Query<StreamQuery>,
) -> Response {
    let (user, pass) = match extract_basic_auth(&headers) {
        Some(c) => c,
        None => return unauthorized("username and password required"),
    };
    if state.authenticate(&user, &pass).is_none() {
        return unauthorized("invalid credentials");
    }
    let limit = q.limit.unwrap_or(1000).min(10000);
    let since_id = q.since_id.unwrap_or(0);
    let results = match state.db.get_scan_results_since(&batch_id, since_id, limit).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("❌ stream_batch_results error: {}", e);
            return Json(serde_json::json!({
                "error": format!("DB error: {}", e)
            })).into_response();
        }
    };
    Json(serde_json::json!({
        "batch_id": batch_id,
        "since_id": since_id,
        "count": results.len(),
        "results": results
    })).into_response()
}

async fn download_batch_txt(
    auth_headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Path(batch_id): Path<String>,
) -> Response {
    let (user, pass) = match extract_basic_auth(&auth_headers) {
        Some(c) => c,
        None => return unauthorized("username and password required"),
    };
    if state.authenticate(&user, &pass).is_none() {
        return unauthorized("invalid credentials");
    }
    let ips = match state.db.get_alive_ips(&batch_id).await {
        Ok(ips) => ips,
        Err(_) => {
            return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "DB Error").into_response()
        }
    };

    let content = ips.join("\n");
    let filename = format!(
        "alive_ips_{}.txt",
        batch_id.split('-').next().unwrap_or("batch")
    );

    let headers = [
        (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
        (
            header::CONTENT_DISPOSITION,
            &format!("attachment; filename=\"{}\"", filename),
        ),
    ];

    (headers, content).into_response()
}
