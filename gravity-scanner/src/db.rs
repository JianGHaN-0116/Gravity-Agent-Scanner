use sqlx::sqlite::{SqlitePool, SqlitePoolOptions, SqliteConnectOptions};
use sqlx::{Row, ConnectOptions}; // ⚠️ 虽然报警告，但保留 ConnectOptions 以防万一，或者像下面这样删除
// 修正版：
// use sqlx::Row; 
use std::str::FromStr;
use std::sync::Arc;
use dashmap::DashMap;
use crate::models::{Batch, ScanResult, SubmitResultRequest};
use crate::org_lookup::OrgLookup;
use tokio::fs;

#[derive(Clone)]
pub struct Database {
    pub master_pool: SqlitePool,
    pub batch_pools: Arc<DashMap<String, SqlitePool>>,
}

impl Database {
    pub async fn new(master_db_url: &str) -> Self {
        let _ = fs::create_dir_all("/home/mlnba4090/final/data").await;

        let options = SqliteConnectOptions::from_str(master_db_url)
            .expect("Invalid DB URL")
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);

        let master_pool = SqlitePoolOptions::new()
            .max_connections(20)
            .connect_with(options)
            .await
            .expect("Failed to connect to Master DB");

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS batches (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                status TEXT NOT NULL,
                total_targets INTEGER DEFAULT 0,
                scanned_targets INTEGER DEFAULT 0,
                alive_targets INTEGER DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                submitted_by TEXT NOT NULL DEFAULT 'unknown',
                priority INTEGER NOT NULL DEFAULT 1
            );
            "#
        )
        .execute(&master_pool)
        .await
        .expect("Failed to init Master DB");

        // 存量数据库迁移：忽略列已存在时的错误
        let _ = sqlx::query("ALTER TABLE batches ADD COLUMN submitted_by TEXT NOT NULL DEFAULT 'unknown'")
            .execute(&master_pool).await;
        let _ = sqlx::query("ALTER TABLE batches ADD COLUMN priority INTEGER NOT NULL DEFAULT 1")
            .execute(&master_pool).await;

        Self {
            master_pool,
            batch_pools: Arc::new(DashMap::new()),
        }
    }

    pub async fn get_batch_pool(&self, batch_id: &str) -> Result<SqlitePool, sqlx::Error> {
        if let Some(pool) = self.batch_pools.get(batch_id) {
            return Ok(pool.clone());
        }

        let db_path = format!("/home/mlnba4090/final/data/batch_{}.db", batch_id);
        let url = format!("sqlite:{}", db_path);
        
        let options = SqliteConnectOptions::from_str(&url)
            .map_err(|e| sqlx::Error::Configuration(e.into()))?
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .synchronous(sqlx::sqlite::SqliteSynchronous::Normal);

        let pool = SqlitePoolOptions::new()
            .max_connections(10)
            .idle_timeout(std::time::Duration::from_secs(60))
            .connect_with(options)
            .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                batch_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                latency_ms INTEGER NOT NULL,
                org TEXT NOT NULL DEFAULT 'Unknown',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(batch_id, ip)
            );
            CREATE INDEX IF NOT EXISTS idx_ip ON scan_results(ip);
            CREATE INDEX IF NOT EXISTS idx_org ON scan_results(org);
            "#
        )
        .execute(&pool)
        .await?;

        self.batch_pools.insert(batch_id.to_string(), pool.clone());
        Ok(pool)
    }

    pub async fn create_batch(&self, batch: Batch) -> Result<(), sqlx::Error> {
        let _ = self.get_batch_pool(&batch.id).await?;
        sqlx::query(
            "INSERT INTO batches (id, name, status, total_targets, scanned_targets, alive_targets, created_at, submitted_by, priority) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(&batch.id)
        .bind(&batch.name)
        .bind(batch.status)
        .bind(batch.total_targets)
        .bind(batch.scanned_targets)
        .bind(batch.alive_targets)
        .bind(batch.created_at)
        .bind(&batch.submitted_by)
        .bind(batch.priority)
        .execute(&self.master_pool)
        .await?;
        Ok(())
    }

    pub async fn update_batch_total(&self, batch_id: String, total: i64) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE batches SET total_targets = ? WHERE id = ?")
            .bind(total)
            .bind(batch_id)
            .execute(&self.master_pool)
            .await?;
        Ok(())
    }

    pub async fn get_batches(&self) -> Result<Vec<Batch>, sqlx::Error> {
        let rows = sqlx::query_as::<_, Batch>("SELECT * FROM batches ORDER BY created_at DESC")
            .fetch_all(&self.master_pool)
            .await?;
        Ok(rows)
    }

    pub async fn save_results(&self, req: &SubmitResultRequest, org_lookup: &OrgLookup) -> Result<(), sqlx::Error> {
        let batch_pool = self.get_batch_pool(&req.batch_id).await?;

        if !req.results.is_empty() {
            let mut inserted_count = 0;
            let mut tx = batch_pool.begin().await?;

            for res in &req.results {
                let org = org_lookup.lookup(&res.ip);
                let result = sqlx::query(
                    "INSERT OR IGNORE INTO scan_results (batch_id, agent_id, ip, port, latency_ms, org) VALUES (?, ?, ?, ?, ?, ?)"
                )
                .bind(&req.batch_id)
                .bind(&req.agent_id)
                .bind(&res.ip)
                .bind(res.port)
                .bind(res.latency_ms)
                .bind(&org)
                .execute(&mut *tx)
                .await?;

                if result.rows_affected() > 0 {
                    inserted_count += 1;
                }
            }
            tx.commit().await?;

            if inserted_count > 0 {
                let _ = sqlx::query("UPDATE batches SET alive_targets = alive_targets + ? WHERE id = ?")
                    .bind(inserted_count)
                    .bind(&req.batch_id)
                    .execute(&self.master_pool)
                    .await;
            }
        }

        if req.scanned_count > 0 {
             let _ = sqlx::query("UPDATE batches SET scanned_targets = scanned_targets + ? WHERE id = ?")
                .bind(req.scanned_count)
                .bind(&req.batch_id)
                .execute(&self.master_pool)
                .await;
        }

        Ok(())
    }

    pub async fn get_scan_results(&self, batch_id: &str) -> Result<Vec<ScanResult>, sqlx::Error> {
        let pool = self.get_batch_pool(batch_id).await?;
        let rows = sqlx::query_as::<_, ScanResult>("SELECT * FROM scan_results")
            .fetch_all(&pool)
            .await?;
        Ok(rows)
    }

    pub async fn get_alive_ips(&self, batch_id: &str) -> Result<Vec<String>, sqlx::Error> {
        let pool = self.get_batch_pool(batch_id).await?;
        let rows = sqlx::query("SELECT DISTINCT ip FROM scan_results")
            .fetch_all(&pool)
            .await?;
        let ips = rows.iter().map(|row| row.get("ip")).collect();
        Ok(ips)
    }

    pub async fn check_completions(&self) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE batches SET status = 'Completed' WHERE status = 'Running' AND total_targets > 0 AND scanned_targets >= total_targets")
            .execute(&self.master_pool)
            .await?;
        Ok(())
    }
    
    pub async fn stop_all_batches(&self) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE batches SET status = 'Stopped' WHERE status = 'Running'")
            .execute(&self.master_pool)
            .await?;
        Ok(())
    }
}