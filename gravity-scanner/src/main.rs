use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

mod api;
mod db;
mod engine;
mod models;
mod org_lookup;
mod state;
mod web_assets;

fn read_env_bool(name: &str, default: bool) -> bool {
    match env::var(name) {
        Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        Err(_) => default,
    }
}

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the Master Node (自动内置 Agent，无需单独启动)
    Master {
        #[arg(short, long, default_value = "0.0.0.0:3000")]
        bind: String,
        #[arg(
            long,
            default_value = "postgres://gravity:gravity@127.0.0.1:5432/gravity_scanner"
        )]
        db_url: String,
        /// Agent 并发数，0 表示不限制（默认）
        #[arg(short, long, default_value_t = 0)]
        concurrency: usize,
        /// 手动指定 Agent 出口 IP 地址（IPv4/IPv6，不填则自动检测）
        #[arg(long)]
        source_ip: Option<String>,
        /// 禁用内置 Agent（仅运行 Master HTTP 服务）
        #[arg(long, default_value_t = false)]
        no_agent: bool,
        /// 管理员用户名（用于 Web/curl 认证）
        #[arg(long, default_value = "admin")]
        username: String,
        /// 管理员密码（用于 Web/curl 认证）
        #[arg(long, default_value = "admin123")]
        password: String,
        /// 普通用户（格式 username:password，可重复指定多次）
        /// 例: --user alice:pass1 --user bob:pass2
        #[arg(long = "user", value_name = "USER:PASS")]
        users: Vec<String>,
    },
    /// Start the Agent Node (standalone)
    Agent {
        #[arg(short, long, default_value = "http://127.0.0.1:3000")]
        server: String,
        #[arg(short, long, default_value_t = 100)]
        concurrency: usize,
        /// 手动指定 Agent 出口 IP 地址（IPv4/IPv6，不填则自动检测）
        #[arg(long)]
        source_ip: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            "info,gravity_scanner=debug",
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Master {
            bind,
            db_url,
            concurrency,
            source_ip,
            no_agent,
            username,
            password,
            users,
        } => {
            tracing::info!("Starting Master on {}", bind);

            let _ = tokio::fs::create_dir_all("/home/mlnba4090/final/data").await;

            let database = db::Database::new(&db_url).await;
            match database.get_batches().await {
                Ok(batches) => {
                    println!("🗄️  [DB] {}  (loaded batches: {})", db_url, batches.len());
                }
                Err(e) => {
                    eprintln!("⚠️  [DB] {}  (failed to read batches: {})", db_url, e);
                }
            }
            let org_lookup =
                read_env_bool("GRAVITY_SAVE_RESULT_ORG", false).then(org_lookup::OrgLookup::load);

            // 解析普通用户列表
            let mut regular_users: HashMap<String, String> = HashMap::new();
            for entry in &users {
                if let Some((u, p)) = entry
                    .splitn(2, ':')
                    .collect::<Vec<_>>()
                    .as_slice()
                    .split_first()
                {
                    if let Some(pass) = p.first() {
                        regular_users.insert(u.to_string(), pass.to_string());
                    }
                }
            }

            println!(
                "🔐 [Auth] Admin: {} + builtin realtime  |  Regular users: {}",
                username,
                regular_users.len()
            );
            let app_state = Arc::new(state::AppState::new(
                database,
                org_lookup,
                username,
                password,
                regular_users,
            ));
            let worker_count = std::thread::available_parallelism()
                .map(|n| n.get().max(2))
                .unwrap_or(4);
            app_state.start_result_workers(worker_count);
            let app = api::create_router(app_state);

            let listener = tokio::net::TcpListener::bind(&bind).await.unwrap();

            println!("✅ Master is Ready. Data Storage: One-DB-Per-Batch (./data/)");

            // 自动启动内置 Agent，连接本地 Master
            if !no_agent {
                let agent_server =
                    format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
                println!(
                    "🤖 [Master] Auto-starting built-in Agent → {}",
                    agent_server
                );
                tokio::spawn(async move {
                    // 等待 HTTP 服务就绪
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    engine::run_agent(agent_server, concurrency, source_ip).await;
                });
            }

            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        }
        Commands::Agent {
            server,
            concurrency,
            source_ip,
        } => {
            tracing::info!("Starting Agent connecting to {}", server);
            engine::run_agent(server, concurrency, source_ip).await;
        }
    }
}
