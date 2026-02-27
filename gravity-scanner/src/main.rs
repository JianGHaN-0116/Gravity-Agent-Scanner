use clap::{Parser, Subcommand};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use std::sync::Arc;
use std::net::SocketAddr;

mod models;
mod db;
mod api;
mod engine;
mod state;
mod web_assets;
mod org_lookup;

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
        #[arg(long, default_value = "sqlite:/home/mlnba4090/final/master.db")]
        db_url: String,
        /// Agent 并发数，0 表示不限制（默认）
        #[arg(short, long, default_value_t = 0)]
        concurrency: usize,
        /// 手动指定 Agent 出口 IPv6 地址（不填则自动检测）
        #[arg(long)]
        source_ip: Option<String>,
        /// 禁用内置 Agent（仅运行 Master HTTP 服务）
        #[arg(long, default_value_t = false)]
        no_agent: bool,
    },
    /// Start the Agent Node (standalone)
    Agent {
        #[arg(short, long, default_value = "http://127.0.0.1:3000")]
        server: String,
        #[arg(short, long, default_value_t = 100)]
        concurrency: usize,
        #[arg(long)]
        source_ip: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new("info,gravity_scanner=debug"))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Master { bind, db_url, concurrency, source_ip, no_agent } => {
            tracing::info!("Starting Master on {}", bind);
            
            let _ = tokio::fs::create_dir_all("/home/mlnba4090/final/data").await;

            let database = db::Database::new(&db_url).await;
            let org_lookup = org_lookup::OrgLookup::load();
            
            let app_state = Arc::new(state::AppState::new(database, org_lookup));
            let app = api::create_router(app_state);
            
            let listener = tokio::net::TcpListener::bind(&bind).await.unwrap();
            
            println!("✅ Master is Ready. Data Storage: One-DB-Per-Batch (./data/)");

            // 自动启动内置 Agent，连接本地 Master
            if !no_agent {
                let agent_server = format!(
                    "http://127.0.0.1:{}",
                    listener.local_addr().unwrap().port()
                );
                println!("🤖 [Master] Auto-starting built-in Agent → {}", agent_server);
                tokio::spawn(async move {
                    // 等待 HTTP 服务就绪
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    engine::run_agent(agent_server, concurrency, source_ip).await;
                });
            }
            
            axum::serve(
                listener, 
                app.into_make_service_with_connect_info::<SocketAddr>()
            ).await.unwrap();
        }
        Commands::Agent { server, concurrency, source_ip } => {
            tracing::info!("Starting Agent connecting to {}", server);
            engine::run_agent(server, concurrency, source_ip).await;
        }
    }
}