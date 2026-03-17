use crate::models::{scan_ports_from_csv, Batch, ScanResult, SubmitResultRequest};
use crate::org_lookup::OrgLookup;
use dashmap::DashMap;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use sqlx::{QueryBuilder, Row};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::fs;
use uuid::Uuid;

// SQLite SQLITE_MAX_VARIABLE_NUMBER = 32766; each row uses 7 binds → max 4680 rows/INSERT
const DB_WRITE_CHUNK_SIZE: usize = 500;

fn alive_reason_priority(reason: &str) -> u8 {
    match reason {
        "ssh_banner" => 4,
        "tcp_syn" => 3,
        "icmp" => 2,
        "udp" => 1,
        _ => 0,
    }
}

#[derive(Debug, Clone)]
pub struct LeasedTaskBundle {
    pub lease_id: String,
    pub batch_id: String,
    pub targets: Vec<String>,
    pub ports: Vec<u16>,
}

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
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .synchronous(sqlx::sqlite::SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(20));

        let master_pool = SqlitePoolOptions::new()
            .max_connections(8)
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
                priority INTEGER NOT NULL DEFAULT 1,
                scan_ports TEXT
            );
            "#,
        )
        .execute(&master_pool)
        .await
        .expect("Failed to init Master DB");

        // 存量数据库迁移：忽略列已存在时的错误
        let _ = sqlx::query(
            "ALTER TABLE batches ADD COLUMN submitted_by TEXT NOT NULL DEFAULT 'unknown'",
        )
        .execute(&master_pool)
        .await;
        let _ = sqlx::query("ALTER TABLE batches ADD COLUMN priority INTEGER NOT NULL DEFAULT 1")
            .execute(&master_pool)
            .await;
        let _ = sqlx::query("ALTER TABLE batches ADD COLUMN scan_ports TEXT")
            .execute(&master_pool)
            .await;

        // 持久化任务队列（支持租约与重试）
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS scan_tasks (
                id TEXT PRIMARY KEY,
                batch_id TEXT NOT NULL,
                target_ip TEXT NOT NULL,
                priority INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'pending',
                lease_id TEXT,
                lease_owner TEXT,
                lease_until INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(batch_id, target_ip)
            );
            CREATE INDEX IF NOT EXISTS idx_scan_tasks_sched
                ON scan_tasks(status, lease_until, priority, created_at);
            CREATE INDEX IF NOT EXISTS idx_scan_tasks_batch
                ON scan_tasks(batch_id);
            CREATE INDEX IF NOT EXISTS idx_scan_tasks_lease
                ON scan_tasks(lease_id);
            "#,
        )
        .execute(&master_pool)
        .await
        .expect("Failed to init scan_tasks table");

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
            .synchronous(sqlx::sqlite::SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(20));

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
                alive_reason TEXT NOT NULL DEFAULT 'tcp_syn',
                org TEXT NOT NULL DEFAULT 'Unknown',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(batch_id, ip)
            );
            CREATE TABLE IF NOT EXISTS service_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                batch_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                latency_ms INTEGER NOT NULL,
                alive_reason TEXT NOT NULL DEFAULT 'tcp_syn',
                org TEXT NOT NULL DEFAULT 'Unknown',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(batch_id, ip, port)
            );
            CREATE INDEX IF NOT EXISTS idx_ip ON scan_results(ip);
            CREATE INDEX IF NOT EXISTS idx_org ON scan_results(org);
            CREATE INDEX IF NOT EXISTS idx_service_ip ON service_observations(ip);
            CREATE INDEX IF NOT EXISTS idx_service_org ON service_observations(org);
            "#,
        )
        .execute(&pool)
        .await?;
        let _ = sqlx::query(
            "ALTER TABLE scan_results ADD COLUMN alive_reason TEXT NOT NULL DEFAULT 'tcp_syn'",
        )
        .execute(&pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE service_observations ADD COLUMN alive_reason TEXT NOT NULL DEFAULT 'tcp_syn'",
        )
        .execute(&pool)
        .await;

        self.batch_pools.insert(batch_id.to_string(), pool.clone());
        Ok(pool)
    }

    pub async fn create_batch(&self, batch: Batch) -> Result<(), sqlx::Error> {
        let _ = self.get_batch_pool(&batch.id).await?;
        sqlx::query(
            "INSERT INTO batches (id, name, status, total_targets, scanned_targets, alive_targets, created_at, submitted_by, priority, scan_ports) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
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
        .bind(&batch.scan_ports)
        .execute(&self.master_pool)
        .await?;
        Ok(())
    }

    pub async fn update_batch_total(
        &self,
        batch_id: String,
        total: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE batches SET total_targets = ? WHERE id = ?")
            .bind(total)
            .bind(batch_id)
            .execute(&self.master_pool)
            .await?;
        Ok(())
    }

    pub async fn mark_batch_failed(&self, batch_id: &str) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE batches SET status = 'Failed' WHERE id = ?")
            .bind(batch_id)
            .execute(&self.master_pool)
            .await?;
        Ok(())
    }

    pub async fn get_batches(&self) -> Result<Vec<Batch>, sqlx::Error> {
        let rows = sqlx::query_as::<_, Batch>(
            "SELECT
                b.id,
                b.name,
                b.status,
                b.total_targets,
                b.scanned_targets,
                b.alive_targets,
                b.created_at,
                b.submitted_by,
                b.priority,
                b.scan_ports,
                COALESCE(SUM(CASE WHEN st.status = 'pending' THEN 1 ELSE 0 END), 0) AS pending_tasks,
                COALESCE(SUM(CASE WHEN st.status = 'leased' THEN 1 ELSE 0 END), 0) AS leased_tasks
             FROM batches b
             LEFT JOIN scan_tasks st ON st.batch_id = b.id
             GROUP BY
                b.id,
                b.name,
                b.status,
                b.total_targets,
                b.scanned_targets,
                b.alive_targets,
                b.created_at,
                b.submitted_by,
                b.priority,
                b.scan_ports
             ORDER BY b.created_at DESC",
        )
            .fetch_all(&self.master_pool)
            .await?;
        Ok(rows)
    }

    pub async fn enqueue_targets(
        &self,
        batch_id: &str,
        priority: i64,
        targets: &[String],
    ) -> Result<usize, sqlx::Error> {
        if targets.is_empty() {
            return Ok(0);
        }

        let mut tx = self.master_pool.begin().await?;
        let mut inserted = 0usize;

        for chunk in targets.chunks(DB_WRITE_CHUNK_SIZE) {
            let mut qb = QueryBuilder::<sqlx::Sqlite>::new(
                "INSERT OR IGNORE INTO scan_tasks \
                 (id, batch_id, target_ip, priority, status, lease_until, updated_at) ",
            );
            qb.push_values(chunk, |mut b, ip| {
                b.push_bind(Uuid::new_v4().to_string())
                    .push_bind(batch_id)
                    .push_bind(ip)
                    .push_bind(priority)
                    .push_bind("pending")
                    .push_bind(0i64)
                    .push("CURRENT_TIMESTAMP");
            });
            let res = qb.build().execute(&mut *tx).await?;
            inserted += res.rows_affected() as usize;
        }

        tx.commit().await?;
        Ok(inserted)
    }

    pub async fn lease_tasks(
        &self,
        agent_id: &str,
        max_targets: usize,
        lease_seconds: i64,
    ) -> Result<Option<LeasedTaskBundle>, sqlx::Error> {
        // SQLite 在高并发写入时可能出现短暂锁冲突；这里做小退避重试。
        let mut backoff_ms: u64 = 25;
        for attempt in 0..10 {
            match self
                .lease_tasks_once(agent_id, max_targets, lease_seconds)
                .await
            {
                Err(e) if is_sqlite_locked(&e) && attempt < 9 => {
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(1500);
                }
                other => return other,
            }
        }
        Ok(None)
    }

    async fn lease_tasks_once(
        &self,
        agent_id: &str,
        max_targets: usize,
        lease_seconds: i64,
    ) -> Result<Option<LeasedTaskBundle>, sqlx::Error> {
        let max_targets = max_targets.max(1) as i64;
        let now_ts = chrono::Utc::now().timestamp();
        let lease_until = now_ts + lease_seconds.max(30);
        let mut conn = self.master_pool.acquire().await?;

        // 先拿写锁，避免“读后升级写锁”在高并发时更容易触发 SQLITE_BUSY。
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

        let outcome = async {
            let batch_row = sqlx::query(
                "SELECT st.batch_id, COALESCE(b.scan_ports, '') AS scan_ports
                 FROM scan_tasks st
                 LEFT JOIN batches b ON b.id = st.batch_id
                 WHERE (st.status = 'pending' OR (st.status = 'leased' AND st.lease_until < ?))
                 ORDER BY st.priority DESC, st.created_at ASC
                 LIMIT 1",
            )
            .bind(now_ts)
            .fetch_optional(&mut *conn)
            .await?;

            let Some(row) = batch_row else {
                return Ok(None);
            };
            let batch_id: String = row.get("batch_id");
            let scan_ports_raw: String = row.get("scan_ports");
            let lease_id = Uuid::new_v4().to_string();

            sqlx::query(
                "UPDATE scan_tasks
                 SET status='leased',
                     lease_id=?,
                     lease_owner=?,
                     lease_until=?,
                     attempts=attempts + 1,
                     updated_at=CURRENT_TIMESTAMP
                 WHERE id IN (
                    SELECT id FROM scan_tasks
                    WHERE batch_id=?
                      AND (status='pending' OR (status='leased' AND lease_until < ?))
                    ORDER BY created_at ASC
                    LIMIT ?
                 )",
            )
            .bind(&lease_id)
            .bind(agent_id)
            .bind(lease_until)
            .bind(&batch_id)
            .bind(now_ts)
            .bind(max_targets)
            .execute(&mut *conn)
            .await?;

            let leased_rows = sqlx::query(
                "SELECT target_ip FROM scan_tasks WHERE lease_id = ? ORDER BY created_at ASC",
            )
            .bind(&lease_id)
            .fetch_all(&mut *conn)
            .await?;

            if leased_rows.is_empty() {
                return Ok(None);
            }
            let targets = leased_rows
                .into_iter()
                .map(|r| r.get::<String, _>("target_ip"))
                .collect::<Vec<_>>();
            let ports = scan_ports_from_csv(Some(scan_ports_raw.as_str()));

            Ok(Some(LeasedTaskBundle {
                lease_id,
                batch_id,
                targets,
                ports,
            }))
        }
        .await;

        match outcome {
            Ok(bundle) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(bundle)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    pub async fn ack_lease(&self, lease_id: &str, agent_id: &str) -> Result<i64, sqlx::Error> {
        let mut backoff_ms: u64 = 25;
        for attempt in 0..8 {
            let res = sqlx::query("DELETE FROM scan_tasks WHERE lease_id = ? AND lease_owner = ?")
                .bind(lease_id)
                .bind(agent_id)
                .execute(&self.master_pool)
                .await;
            match res {
                Ok(done) => return Ok(done.rows_affected() as i64),
                Err(e) if is_sqlite_locked(&e) && attempt < 7 => {
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(1200);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(0)
    }

    pub async fn drop_all_pending_tasks(&self) -> Result<i64, sqlx::Error> {
        let res = sqlx::query("DELETE FROM scan_tasks WHERE status IN ('pending','leased')")
            .execute(&self.master_pool)
            .await?;
        Ok(res.rows_affected() as i64)
    }

    pub async fn save_results(
        &self,
        req: &SubmitResultRequest,
        org_lookup: &OrgLookup,
        scanned_count: i64,
    ) -> Result<(), sqlx::Error> {
        let batch_pool = self.get_batch_pool(&req.batch_id).await?;

        if !req.results.is_empty() {
            // 先落服务级观测，再汇聚为主机级“代表服务”结果。
            let mut tx = batch_pool.begin().await?;

            let mut enriched_results = Vec::with_capacity(req.results.len());
            for res in &req.results {
                enriched_results.push((
                    res.ip.clone(),
                    res.port,
                    res.latency_ms,
                    res.alive_reason.clone(),
                    org_lookup.lookup(&res.ip),
                ));
            }

            for chunk in enriched_results.chunks(DB_WRITE_CHUNK_SIZE) {
                let mut qb = QueryBuilder::<sqlx::Sqlite>::new(
                    "INSERT OR IGNORE INTO service_observations \
                     (batch_id, agent_id, ip, port, latency_ms, alive_reason, org) ",
                );
                qb.push_values(chunk, |mut b, row| {
                    b.push_bind(&req.batch_id)
                        .push_bind(&req.agent_id)
                        .push_bind(&row.0)
                        .push_bind(row.1)
                        .push_bind(row.2)
                        .push_bind(&row.3)
                        .push_bind(&row.4);
                });
                let _ = qb.build().execute(&mut *tx).await?;
            }

            // 主机级汇聚：每个 IP 选择最低延迟端口（同延迟取较小端口）
            let mut host_best =
                std::collections::HashMap::<String, (u16, i64, String, String)>::new();
            for (ip, port, latency_ms, alive_reason, org) in &enriched_results {
                host_best
                    .entry(ip.clone())
                    .and_modify(|best| {
                        if latency_ms < &best.1
                            || (latency_ms == &best.1
                                && (alive_reason_priority(alive_reason)
                                    > alive_reason_priority(best.2.as_str())
                                    || (alive_reason_priority(alive_reason)
                                        == alive_reason_priority(best.2.as_str())
                                        && port < &best.0)))
                        {
                            *best = (*port, *latency_ms, alive_reason.clone(), org.clone());
                        }
                    })
                    .or_insert((*port, *latency_ms, alive_reason.clone(), org.clone()));
            }

            let host_rows: Vec<(String, u16, i64, String, String)> = host_best
                .into_iter()
                .map(|(ip, (port, latency_ms, alive_reason, org))| {
                    (ip, port, latency_ms, alive_reason, org)
                })
                .collect();
            let mut inserted_hosts = 0i64;
            for chunk in host_rows.chunks(DB_WRITE_CHUNK_SIZE) {
                let mut qb = QueryBuilder::<sqlx::Sqlite>::new(
                    "INSERT OR IGNORE INTO scan_results \
                     (batch_id, agent_id, ip, port, latency_ms, alive_reason, org) ",
                );
                qb.push_values(chunk, |mut b, row| {
                    b.push_bind(&req.batch_id)
                        .push_bind(&req.agent_id)
                        .push_bind(&row.0)
                        .push_bind(row.1)
                        .push_bind(row.2)
                        .push_bind(&row.3)
                        .push_bind(&row.4);
                });
                let result = qb.build().execute(&mut *tx).await?;
                inserted_hosts += result.rows_affected() as i64;
            }

            tx.commit().await?;

            if inserted_hosts > 0 {
                let _ = sqlx::query(
                    "UPDATE batches SET alive_targets = alive_targets + ? WHERE id = ?",
                )
                .bind(inserted_hosts)
                .bind(&req.batch_id)
                .execute(&self.master_pool)
                .await;
            }
        }

        if scanned_count > 0 {
            let _ = sqlx::query(
                "UPDATE batches SET scanned_targets = scanned_targets + ? WHERE id = ?",
            )
            .bind(scanned_count)
            .bind(&req.batch_id)
            .execute(&self.master_pool)
            .await;
        }

        Ok(())
    }

    pub async fn get_scan_results(&self, batch_id: &str) -> Result<Vec<ScanResult>, sqlx::Error> {
        let pool = self.get_batch_pool(batch_id).await?;
        let service_rows = sqlx::query_as::<_, ScanResult>(
            "SELECT * FROM service_observations WHERE batch_id = ? ORDER BY created_at DESC",
        )
        .bind(batch_id)
        .fetch_all(&pool)
        .await?;
        if !service_rows.is_empty() {
            return Ok(service_rows);
        }

        // 兼容旧批次：旧库只有 scan_results 主机级数据。
        let host_rows =
            sqlx::query_as::<_, ScanResult>("SELECT * FROM scan_results WHERE batch_id = ?")
                .bind(batch_id)
                .fetch_all(&pool)
                .await?;
        Ok(host_rows)
    }

    pub async fn get_alive_ips(&self, batch_id: &str) -> Result<Vec<String>, sqlx::Error> {
        let pool = self.get_batch_pool(batch_id).await?;
        let rows = sqlx::query("SELECT DISTINCT ip FROM scan_results WHERE batch_id = ?")
            .bind(batch_id)
            .fetch_all(&pool)
            .await?;
        let ips = rows.iter().map(|row| row.get("ip")).collect();
        Ok(ips)
    }

    pub async fn check_completions(&self) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE batches SET status = 'Completed' WHERE lower(status) = 'running' AND total_targets > 0 AND scanned_targets >= total_targets")
            .execute(&self.master_pool)
            .await?;
        Ok(())
    }

    pub async fn stop_all_batches(&self) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE batches SET status = 'Stopped' WHERE lower(status) = 'running'")
            .execute(&self.master_pool)
            .await?;
        Ok(())
    }
}

fn is_sqlite_locked(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => {
            let msg = db_err.message().to_ascii_lowercase();
            msg.contains("database is locked") || msg.contains("database table is locked")
        }
        _ => false,
    }
}
