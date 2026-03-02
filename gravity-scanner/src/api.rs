use axum::{
    extract::{State, Multipart, DefaultBodyLimit, Path},
    response::{Json, Html, IntoResponse, Response},
    routing::{get, post},
    http::{header, HeaderMap, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use std::sync::Arc;
use crate::{state::{AppState, UserRole}, models::*, web_assets::Assets};
use uuid::Uuid;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_util::io::StreamReader;
use futures::TryStreamExt;
use std::io;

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
    ).into_response()
}

/// 返回 403 权限不足
fn forbidden(msg: &'static str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({ "error": msg })),
    ).into_response()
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

// ... 页面和心跳代码不变 ...

async fn index_page() -> Html<String> {
    match Assets::get("index.html") {
        Some(content) => Html(std::str::from_utf8(content.data.as_ref()).unwrap_or("Error parsing HTML").to_string()),
        None => Html("<h1>Error: index.html not found</h1>".to_string()),
    }
}

async fn heartbeat(State(state): State<Arc<AppState>>, Json(mut hb): Json<AgentHeartbeat>) -> Json<String> {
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

    let mut dropped_count = 0;
    {
        let mut rx = state.task_receiver_high.lock().await;
        while rx.try_recv().is_ok() { dropped_count += 1; }
    }
    {
        let mut rx = state.task_receiver_low.lock().await;
        while rx.try_recv().is_ok() { dropped_count += 1; }
    }

    let _ = state.db.stop_all_batches().await;
    println!("🛑 [System] Emergency Stop. Dropped {} tasks.", dropped_count);
    Json(serde_json::json!({ "status": "stopped", "dropped_tasks": dropped_count })).into_response()
}

async fn pull_task(State(state): State<Arc<AppState>>) -> Json<TaskResponse> {
    // 高优先级（管理员）队列优先
    {
        let mut rx = state.task_receiver_high.lock().await;
        if let Ok(task) = rx.try_recv() {
            return Json(task);
        }
    }
    // 回落到普通用户队列
    let mut rx = state.task_receiver_low.lock().await;
    match rx.try_recv() {
        Ok(task) => Json(task),
        Err(_)   => Json(TaskResponse { task_id: None, batch_id: None, targets: vec![] }),
    }
}

// 🚀 核心升级：异步结果处理 (Fire-and-Forget)
async fn submit_result(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SubmitResultRequest>,
) -> Json<serde_json::Value> {
    
    // 如果没有数据也没进度，直接返回
    if req.results.is_empty() && req.scanned_count == 0 {
        return Json(serde_json::json!({ "status": "ok" }));
    }

    // 将耗时的 DB 操作扔到后台，立马给 Agent 返回 OK
    // 这样 Agent 就不需要等待 Master 写磁盘了，可以立刻去扫下一个包
    tokio::spawn(async move {
        if let Err(e) = state.db.save_results(&req, &state.org_lookup).await {
            eprintln!("❌ Failed to save results (Background): {}", e);
        }
        // 检查完成状态也可以异步做
        let _ = state.db.check_completions().await;
    });

    Json(serde_json::json!({ "status": "ok" }))
}

async fn upload_batch(
    auth_headers: HeaderMap,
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
        None    => return unauthorized("invalid username or password"),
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
                    "error": format!("File too large. Limit for {} is {} MB",
                        role.label(), size_limit / 1024 / 1024)
                })),
            ).into_response();
        }
    }

    let priority    = role.priority();
    let batch_id    = Uuid::new_v4().to_string();
    let task_queue  = match role {
        UserRole::Admin   => state.task_queue_high.clone(),
        UserRole::Regular => state.task_queue_low.clone(),
    };

    let batch = Batch {
        id: batch_id.clone(),
        name: "Uploaded Batch".to_string(),
        status: BatchStatus::Running,
        total_targets: 0,
        scanned_targets: 0,
        alive_targets: 0,
        created_at: chrono::Utc::now().naive_utc(),
        submitted_by: submitted_by.clone(),
        priority,
    };
    if let Err(e) = state.db.create_batch(batch).await {
        return Json(serde_json::json!({ "error": format!("DB Error: {}", e) })).into_response();
    }

    println!("📤 [Upload] {} ({}) 提交任务 batch={} priority={}",
        submitted_by, role.label(), &batch_id[..8], priority);

    // ✅ 关键修复：必须在 handler 内部读取 multipart body。
    // 一旦 handler 返回并发送 HTTP 响应，Hyper 会回收 body stream，
    // 放入 tokio::spawn 后台读取将立即得到 EOF（0 字节）。
    println!("🔄 Start processing batch: {}", batch_id);
    let mut total_count: i64 = 0;
    let mut byte_count: u64  = 0;
    let mut task_generated_count = 0;
    let mut limit_exceeded = false;

    while let Ok(Some(field)) = multipart.next_field().await {
        let body_with_io_error = field.map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()));
        let stream_reader = StreamReader::new(body_with_io_error);
        let mut reader = BufReader::new(stream_reader);

        let mut line  = String::new();
        let mut chunk = Vec::new();

        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => break,
                Ok(n) => {
                    byte_count += n as u64;
                    if byte_count > size_limit {
                        println!("⚠️  Batch {} exceeded size limit ({} MB), stopping.",
                            batch_id, size_limit / 1024 / 1024);
                        limit_exceeded = true;
                        break;
                    }
                    let ip_str = line.trim().to_string();
                    if !ip_str.is_empty() {
                        chunk.push(ip_str);
                        total_count += 1;
                        if chunk.len() >= 10000 {
                            let _ = task_queue.send(TaskResponse {
                                task_id:  Some(Uuid::new_v4().to_string()),
                                batch_id: Some(batch_id.clone()),
                                targets:  chunk,
                            }).await;
                            chunk = Vec::new();
                            task_generated_count += 1;
                            if task_generated_count % 10 == 0 {
                                println!("📦 Batch {}: Generated {} tasks...", batch_id, task_generated_count);
                            }
                        }
                    }
                }
                Err(e) => { println!("❌ Error reading line: {}", e); break; }
            }
        }
        if !chunk.is_empty() {
            println!("📦 Batch {}: Sending final chunk ({} targets)", batch_id, chunk.len());
            let _ = task_queue.send(TaskResponse {
                task_id:  Some(Uuid::new_v4().to_string()),
                batch_id: Some(batch_id.clone()),
                targets:  chunk,
            }).await;
            task_generated_count += 1;
        }
        if limit_exceeded { break; }
    }

    println!("✅ Batch {} finished reading. Total IPs: {}  Bytes: {}  Tasks: {}",
        batch_id, total_count, byte_count, task_generated_count);

    // DB 收尾操作放到后台，不影响响应速度
    let state_clone    = state.clone();
    let batch_id_clone = batch_id.clone();
    tokio::spawn(async move {
        let _ = state_clone.db.update_batch_total(batch_id_clone.clone(), total_count).await;
        if limit_exceeded {
            let _ = sqlx::query("UPDATE batches SET status = 'Stopped' WHERE id = ?")
                .bind(&batch_id_clone)
                .execute(&state_clone.db.master_pool)
                .await;
        }
    });

    Json(serde_json::json!({
        "batch_id":    batch_id,
        "status":      "processing",
        "submitted_by": submitted_by,
        "priority":    priority,
        "total_ips":   total_count,
        "tasks_queued": task_generated_count,
        "message":     "Upload accepted"
    })).into_response()
}

async fn list_batches(State(state): State<Arc<AppState>>) -> Json<Vec<Batch>> {
    let batches = state.db.get_batches().await.unwrap_or_default();
    Json(batches)
}

async fn export_batch_results(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Path(batch_id): Path<String>
) -> Response {
    let (user, pass) = match extract_basic_auth(&headers) {
        Some(c) => c,
        None => return unauthorized("username and password required"),
    };
    if state.authenticate(&user, &pass).is_none() {
        return unauthorized("invalid credentials");
    }
    let results = state.db.get_scan_results(&batch_id).await.unwrap_or_default();
    Json(results).into_response()
}

async fn download_batch_txt(
    auth_headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Path(batch_id): Path<String>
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
        Err(_) => return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "DB Error").into_response(),
    };

    let content = ips.join("\n");
    let filename = format!("alive_ips_{}.txt", batch_id.split('-').next().unwrap_or("batch"));
    
    let headers = [
        (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
        (header::CONTENT_DISPOSITION, &format!("attachment; filename=\"{}\"", filename)),
    ];

    (headers, content).into_response()
}