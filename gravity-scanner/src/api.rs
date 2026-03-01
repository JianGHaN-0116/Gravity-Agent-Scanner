use axum::{
    extract::{State, Multipart, DefaultBodyLimit, Path},
    response::{Json, Html, IntoResponse},
    routing::{get, post},
    http::header,
    Router,
};
use std::sync::Arc;
use crate::{state::AppState, models::*, web_assets::Assets};
use uuid::Uuid;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_util::io::StreamReader;
use futures::TryStreamExt;
use std::io;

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

async fn stop_all_tasks(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let mut rx = state.task_receiver.lock().await;
    let mut dropped_count = 0;
    while rx.try_recv().is_ok() {
        dropped_count += 1;
    }

    let _ = state.db.stop_all_batches().await;

    println!("🛑 [System] Emergency Stop Triggered. Dropped {} tasks.", dropped_count);
    Json(serde_json::json!({
        "status": "stopped",
        "dropped_tasks": dropped_count
    }))
}

async fn pull_task(State(state): State<Arc<AppState>>) -> Json<TaskResponse> {
    // 任务获取要快，锁时间要短
    let mut rx = state.task_receiver.lock().await;
    match rx.try_recv() {
        Ok(task) => Json(task),
        Err(_) => Json(TaskResponse { task_id: None, batch_id: None, targets: vec![] }),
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
    State(state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Json<serde_json::Value> {
    let batch_id = Uuid::new_v4().to_string();
    
    let batch = Batch {
        id: batch_id.clone(),
        name: "Uploaded Batch".to_string(),
        status: BatchStatus::Running,
        total_targets: 0,
        scanned_targets: 0,
        alive_targets: 0, 
        created_at: chrono::Utc::now().naive_utc(),
    };
    
    if let Err(e) = state.db.create_batch(batch.clone()).await {
        return Json(serde_json::json!({ "error": format!("DB Error: {}", e) }));
    }

    let state_clone = state.clone();
    let batch_id_clone = batch_id.clone();
    
    tokio::spawn(async move {
        println!("🔄 Start processing batch: {}", batch_id_clone);
        let mut total_count: i64 = 0;
        let mut task_generated_count = 0;

        while let Ok(Some(field)) = multipart.next_field().await {
            let body_with_io_error = field.map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()));
            let stream_reader = StreamReader::new(body_with_io_error);
            let mut reader = BufReader::new(stream_reader);

            let mut line = String::new();
            let mut chunk = Vec::new();

            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) => break, 
                    Ok(_) => {
                        let ip_str = line.trim().to_string();
                        if !ip_str.is_empty() {
                            chunk.push(ip_str);
                            total_count += 1;
                            
                            if chunk.len() >= 10000 {
                                let _ = state_clone.task_queue.send(TaskResponse {
                                    task_id: Some(Uuid::new_v4().to_string()),
                                    batch_id: Some(batch_id_clone.clone()),
                                    targets: chunk,
                                }).await;
                                chunk = Vec::new(); 
                                task_generated_count += 1;
                                if task_generated_count % 10 == 0 {
                                    println!("📦 Batch {}: Generated {} tasks...", batch_id_clone, task_generated_count);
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
            if !chunk.is_empty() {
                println!("📦 Batch {}: Sending final chunk ({} targets)", batch_id_clone, chunk.len());
                let _ = state_clone.task_queue.send(TaskResponse {
                    task_id: Some(Uuid::new_v4().to_string()),
                    batch_id: Some(batch_id_clone.clone()),
                    targets: chunk,
                }).await;
            }
        }
        
        let _ = state_clone.db.update_batch_total(batch_id_clone.clone(), total_count).await;
        println!("✅ Batch {} upload finished. Total IPs: {}", batch_id_clone, total_count);
    });

    Json(serde_json::json!({ 
        "batch_id": batch_id, 
        "status": "processing",
        "message": "Upload accepted" 
    }))
}

async fn list_batches(State(state): State<Arc<AppState>>) -> Json<Vec<Batch>> {
    let batches = state.db.get_batches().await.unwrap_or_default();
    Json(batches)
}

async fn export_batch_results(
    State(state): State<Arc<AppState>>,
    Path(batch_id): Path<String>
) -> Json<Vec<ScanResult>> {
    let results = state.db.get_scan_results(&batch_id).await.unwrap_or_default();
    Json(results)
}

async fn download_batch_txt(
    State(state): State<Arc<AppState>>,
    Path(batch_id): Path<String>
) -> impl IntoResponse {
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