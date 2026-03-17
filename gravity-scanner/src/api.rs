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
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_util::io::StreamReader;
use uuid::Uuid;

use crate::{
    models::*,
    state::{AppState, UserRole},
    web_assets::Assets,
};

const UPLOAD_ENQUEUE_CHUNK_SIZE: usize = 500;

#[derive(Debug, Deserialize, Default)]
struct UploadBatchParams {
    batch_name: Option<String>,
    ports: Option<String>,
}

fn parse_upload_target_line(raw_line: &str) -> Option<String> {
    let trimmed = raw_line
        .trim()
        .trim_start_matches('\u{feff}')
        .trim_matches(|ch| ch == '\r' || ch == '\n');
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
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
        return None;
    }

    Some(candidate)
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
    let mut agents: Vec<AgentHeartbeat> = Vec::new();
    let now = chrono::Utc::now().timestamp();
    state.agents.retain(|_, v| now - v.last_seen < 30);
    for r in state.agents.iter() {
        agents.push(r.value().clone());
    }
    Json(serde_json::json!({ "agents": agents }))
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
    let max_targets = q.max_targets.unwrap_or(2_000).clamp(1, 10_000);
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
    const LEASE_SECONDS: i64 = 600;

    loop {
        match state
            .db
            .lease_tasks(&agent_id, max_targets, LEASE_SECONDS)
            .await
        {
            Ok(Some(bundle)) => {
                return Json(TaskResponse {
                    task_id: Some(bundle.lease_id),
                    batch_id: Some(bundle.batch_id),
                    targets: bundle.targets,
                    ports: bundle.ports,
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
            return Json(TaskResponse {
                task_id: None,
                batch_id: None,
                targets: vec![],
                ports: vec![],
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

    match state.result_sender.try_send(req) {
        Ok(_) => Json(serde_json::json!({ "status": "accepted" })).into_response(),
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": "result queue is full, retry later"
            })),
        )
            .into_response(),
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
        let _ = sqlx::query("UPDATE batches SET status = 'Stopped' WHERE id = ?")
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
        pending_tasks: 0,
        leased_tasks: 0,
    };
    if let Err(e) = state.db.create_batch(batch).await {
        return Json(serde_json::json!({ "error": format!("DB Error: {}", e) })).into_response();
    }

    println!(
        "📤 [Upload] {} ({}) 提交任务 batch={} priority={} name={} ports={}",
        submitted_by,
        role.label(),
        &batch_id[..8],
        priority,
        batch_name,
        scan_ports.as_deref().unwrap_or("default")
    );

    println!("🔄 Start processing batch: {}", batch_id);
    let mut total_count: i64 = 0;
    let mut queued_targets: i64 = 0;
    let mut byte_count: u64 = 0;
    let mut task_generated_count = 0;
    let mut limit_exceeded = false;
    let mut enqueue_error: Option<String> = None;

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
                    if let Some(ip_str) = parse_upload_target_line(&line) {
                        chunk.push(ip_str);
                        total_count += 1;
                        if chunk.len() >= UPLOAD_ENQUEUE_CHUNK_SIZE {
                            match enqueue_chunk(&state, &batch_id, priority, &chunk).await {
                                Ok(inserted) => {
                                    queued_targets += inserted as i64;
                                    task_generated_count += 1;
                                }
                                Err(e) => {
                                    enqueue_error = Some(e);
                                    break;
                                }
                            }
                            chunk = Vec::new();
                            if task_generated_count % 10 == 0 {
                                println!(
                                    "📦 Batch {}: Generated {} task chunks...",
                                    batch_id, task_generated_count
                                );
                            }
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
            match enqueue_chunk(&state, &batch_id, priority, &chunk).await {
                Ok(inserted) => {
                    queued_targets += inserted as i64;
                    task_generated_count += 1;
                }
                Err(e) => {
                    enqueue_error = Some(e);
                }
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
