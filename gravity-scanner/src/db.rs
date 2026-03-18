use crate::models::{scan_ports_from_csv, Batch, ScanResult, SubmitResultRequest};
use crate::org_lookup::OrgLookup;
use dashmap::DashMap;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use sqlx::{QueryBuilder, Row};
use std::env;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::fs;
use uuid::Uuid;

// SQLite SQLITE_MAX_VARIABLE_NUMBER = 32766; each row uses 7 binds → max 4680 rows/INSERT
const DEFAULT_DB_WRITE_CHUNK_SIZE: usize = 4_600;
const MAX_DB_WRITE_CHUNK_SIZE: usize = 4_600;
const IPV6_CURSOR_DONE: &str = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";

fn save_result_org_enabled() -> bool {
    env::var("GRAVITY_SAVE_RESULT_ORG")
        .ok()
        .map(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn db_write_chunk_size() -> usize {
    env::var("GRAVITY_DB_WRITE_CHUNK_SIZE")
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_DB_WRITE_CHUNK_SIZE)
        .clamp(64, MAX_DB_WRITE_CHUNK_SIZE)
}

fn alive_reason_priority(reason: &str) -> u8 {
    match reason {
        "ssh_banner" => 4,
        "tcp_syn" => 3,
        "icmp" => 2,
        "udp" => 1,
        _ => 0,
    }
}

fn ipv4_host_count_i64(start_ip: i64, end_ip: i64) -> i64 {
    end_ip.saturating_sub(start_ip).saturating_add(1)
}

fn append_ipv4_targets(targets: &mut Vec<String>, start_ip: i64, end_ip: i64) {
    if end_ip < start_ip {
        return;
    }

    let count = ipv4_host_count_i64(start_ip, end_ip).max(0) as usize;
    targets.reserve(count);
    for ip in start_ip..=end_ip {
        targets.push(Ipv4Addr::from(ip as u32).to_string());
    }
}

fn ipv6_hex_to_u128(hex: &str) -> Option<u128> {
    u128::from_str_radix(hex, 16).ok()
}

fn ipv6_u128_to_hex(value: u128) -> String {
    format!("{value:032x}")
}

fn ipv6_next_cursor_hex(last: u128) -> String {
    if last == u128::MAX {
        IPV6_CURSOR_DONE.to_string()
    } else {
        ipv6_u128_to_hex(last + 1)
    }
}

fn ipv6_host_count_i64(start_ip: &str, end_ip: &str) -> i64 {
    let Some(start) = ipv6_hex_to_u128(start_ip) else {
        return 0;
    };
    let Some(end) = ipv6_hex_to_u128(end_ip) else {
        return 0;
    };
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

fn append_ipv6_targets(targets: &mut Vec<String>, start_ip: &str, end_ip: &str) {
    let Some(start) = ipv6_hex_to_u128(start_ip) else {
        return;
    };
    let Some(end) = ipv6_hex_to_u128(end_ip) else {
        return;
    };
    let (start, end) = if start <= end {
        (start, end)
    } else {
        (end, start)
    };
    let count = end.saturating_sub(start).saturating_add(1);
    let reserve = usize::try_from(count).unwrap_or(usize::MAX);
    targets.reserve(reserve);
    let mut current = start;
    loop {
        targets.push(Ipv6Addr::from(current).to_string());
        if current == end {
            break;
        }
        current = current.saturating_add(1);
    }
}

#[derive(Debug, Clone)]
pub struct LeasedTaskBundle {
    pub lease_id: String,
    pub batch_id: String,
    pub targets: Vec<String>,
    pub ports: Vec<u16>,
    pub use_icmp: bool,
    pub use_parallel_probes: bool,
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
                scan_ports TEXT,
                scan_icmp INTEGER NOT NULL DEFAULT 0,
                scan_parallel_probes INTEGER NOT NULL DEFAULT 1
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
        let _ = sqlx::query("ALTER TABLE batches ADD COLUMN scan_icmp INTEGER NOT NULL DEFAULT 0")
            .execute(&master_pool)
            .await;
        let _ = sqlx::query(
            "ALTER TABLE batches ADD COLUMN scan_parallel_probes INTEGER NOT NULL DEFAULT 1",
        )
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
            CREATE TABLE IF NOT EXISTS scan_task_ranges (
                id TEXT PRIMARY KEY,
                batch_id TEXT NOT NULL,
                start_ip INTEGER NOT NULL,
                end_ip INTEGER NOT NULL,
                next_ip INTEGER NOT NULL,
                priority INTEGER NOT NULL DEFAULT 1,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(batch_id, start_ip, end_ip)
            );
            CREATE INDEX IF NOT EXISTS idx_scan_task_ranges_batch
                ON scan_task_ranges(batch_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_scan_task_ranges_next
                ON scan_task_ranges(batch_id, next_ip, end_ip);
            CREATE TABLE IF NOT EXISTS scan_task_ipv6_ranges (
                id TEXT PRIMARY KEY,
                batch_id TEXT NOT NULL,
                start_ip TEXT NOT NULL,
                end_ip TEXT NOT NULL,
                next_ip TEXT NOT NULL,
                priority INTEGER NOT NULL DEFAULT 1,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(batch_id, start_ip, end_ip)
            );
            CREATE INDEX IF NOT EXISTS idx_scan_task_ipv6_ranges_batch
                ON scan_task_ipv6_ranges(batch_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_scan_task_ipv6_ranges_next
                ON scan_task_ipv6_ranges(batch_id, next_ip, end_ip);
            CREATE TABLE IF NOT EXISTS scan_range_leases (
                id TEXT PRIMARY KEY,
                lease_id TEXT NOT NULL,
                batch_id TEXT NOT NULL,
                range_task_id TEXT NOT NULL,
                start_ip INTEGER NOT NULL,
                end_ip INTEGER NOT NULL,
                lease_owner TEXT,
                lease_until INTEGER NOT NULL DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_scan_range_leases_lease
                ON scan_range_leases(lease_id);
            CREATE INDEX IF NOT EXISTS idx_scan_range_leases_batch
                ON scan_range_leases(batch_id, lease_until, created_at);
            CREATE TABLE IF NOT EXISTS scan_ipv6_range_leases (
                id TEXT PRIMARY KEY,
                lease_id TEXT NOT NULL,
                batch_id TEXT NOT NULL,
                range_task_id TEXT NOT NULL,
                start_ip TEXT NOT NULL,
                end_ip TEXT NOT NULL,
                lease_owner TEXT,
                lease_until INTEGER NOT NULL DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_scan_ipv6_range_leases_lease
                ON scan_ipv6_range_leases(lease_id);
            CREATE INDEX IF NOT EXISTS idx_scan_ipv6_range_leases_batch
                ON scan_ipv6_range_leases(batch_id, lease_until, created_at);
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
            "INSERT INTO batches (id, name, status, total_targets, scanned_targets, alive_targets, created_at, submitted_by, priority, scan_ports, scan_icmp, scan_parallel_probes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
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
        .bind(batch.scan_icmp)
        .bind(batch.scan_parallel_probes)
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
        let now_ts = chrono::Utc::now().timestamp();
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
                b.scan_icmp,
                b.scan_parallel_probes,
                (
                    COALESCE((SELECT COUNT(*) FROM scan_tasks st WHERE st.batch_id = b.id AND st.status = 'pending'), 0) +
                    COALESCE((SELECT COUNT(*) FROM scan_task_ranges sr WHERE sr.batch_id = b.id AND sr.next_ip <= sr.end_ip), 0) +
                    COALESCE((SELECT COUNT(*) FROM scan_range_leases rl WHERE rl.batch_id = b.id AND rl.lease_until < ?), 0) +
                    COALESCE((SELECT COUNT(*) FROM scan_task_ipv6_ranges sr6 WHERE sr6.batch_id = b.id AND sr6.next_ip <= sr6.end_ip), 0) +
                    COALESCE((SELECT COUNT(*) FROM scan_ipv6_range_leases rl6 WHERE rl6.batch_id = b.id AND rl6.lease_until < ?), 0)
                ) AS pending_tasks,
                (
                    COALESCE((SELECT COUNT(*) FROM scan_tasks st WHERE st.batch_id = b.id AND st.status = 'leased'), 0) +
                    COALESCE((SELECT COUNT(*) FROM scan_range_leases rl WHERE rl.batch_id = b.id AND rl.lease_until >= ?), 0) +
                    COALESCE((SELECT COUNT(*) FROM scan_ipv6_range_leases rl6 WHERE rl6.batch_id = b.id AND rl6.lease_until >= ?), 0)
                ) AS leased_tasks
             FROM batches b
             ORDER BY b.created_at DESC",
        )
        .bind(now_ts)
        .bind(now_ts)
        .bind(now_ts)
        .bind(now_ts)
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

        let write_chunk_size = db_write_chunk_size();
        for chunk in targets.chunks(write_chunk_size) {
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

    pub async fn enqueue_ipv4_range(
        &self,
        batch_id: &str,
        priority: i64,
        start_ip: u32,
        end_ip: u32,
    ) -> Result<i64, sqlx::Error> {
        let (start_ip, end_ip) = if start_ip <= end_ip {
            (start_ip as i64, end_ip as i64)
        } else {
            (end_ip as i64, start_ip as i64)
        };
        let host_count = ipv4_host_count_i64(start_ip, end_ip);

        let res = sqlx::query(
            "INSERT OR IGNORE INTO scan_task_ranges \
             (id, batch_id, start_ip, end_ip, next_ip, priority, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(batch_id)
        .bind(start_ip)
        .bind(end_ip)
        .bind(start_ip)
        .bind(priority)
        .execute(&self.master_pool)
        .await?;

        Ok(if res.rows_affected() > 0 {
            host_count
        } else {
            0
        })
    }

    pub async fn enqueue_ipv6_range(
        &self,
        batch_id: &str,
        priority: i64,
        start_ip: &str,
        end_ip: &str,
    ) -> Result<i64, sqlx::Error> {
        let (start_ip, end_ip) = match (ipv6_hex_to_u128(start_ip), ipv6_hex_to_u128(end_ip)) {
            (Some(start), Some(end)) if start <= end => {
                (ipv6_u128_to_hex(start), ipv6_u128_to_hex(end))
            }
            (Some(start), Some(end)) => (ipv6_u128_to_hex(end), ipv6_u128_to_hex(start)),
            _ => return Ok(0),
        };
        let host_count = ipv6_host_count_i64(&start_ip, &end_ip);

        let res = sqlx::query(
            "INSERT OR IGNORE INTO scan_task_ipv6_ranges \
             (id, batch_id, start_ip, end_ip, next_ip, priority, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(batch_id)
        .bind(&start_ip)
        .bind(&end_ip)
        .bind(&start_ip)
        .bind(priority)
        .execute(&self.master_pool)
        .await?;

        Ok(if res.rows_affected() > 0 {
            host_count
        } else {
            0
        })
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
                "SELECT batch_id, scan_ports, scan_icmp, scan_parallel_probes
                 FROM (
                    SELECT
                        st.batch_id AS batch_id,
                        COALESCE(b.scan_ports, '') AS scan_ports,
                        COALESCE(b.scan_icmp, 0) AS scan_icmp,
                        COALESCE(b.scan_parallel_probes, 1) AS scan_parallel_probes,
                        b.priority AS priority,
                        st.created_at AS created_at
                    FROM scan_tasks st
                    LEFT JOIN batches b ON b.id = st.batch_id
                    WHERE lower(COALESCE(b.status, 'running')) = 'running'
                      AND (st.status = 'pending' OR (st.status = 'leased' AND st.lease_until < ?))
                    UNION ALL
                    SELECT
                        sr.batch_id AS batch_id,
                        COALESCE(b.scan_ports, '') AS scan_ports,
                        COALESCE(b.scan_icmp, 0) AS scan_icmp,
                        COALESCE(b.scan_parallel_probes, 1) AS scan_parallel_probes,
                        b.priority AS priority,
                        sr.created_at AS created_at
                    FROM scan_task_ranges sr
                    LEFT JOIN batches b ON b.id = sr.batch_id
                    WHERE lower(COALESCE(b.status, 'running')) = 'running'
                      AND sr.next_ip <= sr.end_ip
                    UNION ALL
                    SELECT
                        rl.batch_id AS batch_id,
                        COALESCE(b.scan_ports, '') AS scan_ports,
                        COALESCE(b.scan_icmp, 0) AS scan_icmp,
                        COALESCE(b.scan_parallel_probes, 1) AS scan_parallel_probes,
                        b.priority AS priority,
                        rl.created_at AS created_at
                    FROM scan_range_leases rl
                    LEFT JOIN batches b ON b.id = rl.batch_id
                    WHERE lower(COALESCE(b.status, 'running')) = 'running'
                      AND rl.lease_until < ?
                    UNION ALL
                    SELECT
                        sr6.batch_id AS batch_id,
                        COALESCE(b.scan_ports, '') AS scan_ports,
                        COALESCE(b.scan_icmp, 0) AS scan_icmp,
                        COALESCE(b.scan_parallel_probes, 1) AS scan_parallel_probes,
                        b.priority AS priority,
                        sr6.created_at AS created_at
                    FROM scan_task_ipv6_ranges sr6
                    LEFT JOIN batches b ON b.id = sr6.batch_id
                    WHERE lower(COALESCE(b.status, 'running')) = 'running'
                      AND sr6.next_ip <= sr6.end_ip
                    UNION ALL
                    SELECT
                        rl6.batch_id AS batch_id,
                        COALESCE(b.scan_ports, '') AS scan_ports,
                        COALESCE(b.scan_icmp, 0) AS scan_icmp,
                        COALESCE(b.scan_parallel_probes, 1) AS scan_parallel_probes,
                        b.priority AS priority,
                        rl6.created_at AS created_at
                    FROM scan_ipv6_range_leases rl6
                    LEFT JOIN batches b ON b.id = rl6.batch_id
                    WHERE lower(COALESCE(b.status, 'running')) = 'running'
                      AND rl6.lease_until < ?
                 ) candidates
                 ORDER BY priority DESC, created_at ASC
                 LIMIT 1",
            )
            .bind(now_ts)
            .bind(now_ts)
            .bind(now_ts)
            .fetch_optional(&mut *conn)
            .await?;

            let Some(row) = batch_row else {
                return Ok(None);
            };
            let batch_id: String = row.get("batch_id");
            let scan_ports_raw: String = row.get("scan_ports");
            let use_icmp: bool = row.get("scan_icmp");
            let use_parallel_probes: bool = row.get("scan_parallel_probes");
            let lease_id = Uuid::new_v4().to_string();
            let mut remaining = max_targets;
            let mut targets = Vec::with_capacity(max_targets as usize);

            if remaining > 0 {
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
                .bind(remaining)
                .execute(&mut *conn)
                .await?;

                let leased_rows = sqlx::query(
                    "SELECT target_ip FROM scan_tasks WHERE lease_id = ? ORDER BY created_at ASC",
                )
                .bind(&lease_id)
                .fetch_all(&mut *conn)
                .await?;
                for row in leased_rows {
                    targets.push(row.get::<String, _>("target_ip"));
                }
                remaining -= targets.len() as i64;
            }

            if remaining > 0 {
                let expired_range_rows = sqlx::query(
                    "SELECT id, range_task_id, start_ip, end_ip
                     FROM scan_range_leases
                     WHERE batch_id = ?
                       AND lease_until < ?
                     ORDER BY created_at ASC",
                )
                .bind(&batch_id)
                .bind(now_ts)
                .fetch_all(&mut *conn)
                .await?;

                for row in expired_range_rows {
                    if remaining <= 0 {
                        break;
                    }
                    let row_id: String = row.get("id");
                    let range_task_id: String = row.get("range_task_id");
                    let start_ip: i64 = row.get("start_ip");
                    let end_ip: i64 = row.get("end_ip");
                    let available = ipv4_host_count_i64(start_ip, end_ip);
                    let take = remaining.min(available);
                    if take <= 0 {
                        continue;
                    }

                    let lease_end = start_ip + take - 1;
                    if take == available {
                        sqlx::query(
                            "UPDATE scan_range_leases
                             SET lease_id = ?, lease_owner = ?, lease_until = ?, updated_at = CURRENT_TIMESTAMP
                             WHERE id = ?",
                        )
                        .bind(&lease_id)
                        .bind(agent_id)
                        .bind(lease_until)
                        .bind(&row_id)
                        .execute(&mut *conn)
                        .await?;
                    } else {
                        sqlx::query(
                            "UPDATE scan_range_leases
                             SET start_ip = ?, updated_at = CURRENT_TIMESTAMP
                             WHERE id = ?",
                        )
                        .bind(lease_end + 1)
                        .bind(&row_id)
                        .execute(&mut *conn)
                        .await?;
                        sqlx::query(
                            "INSERT INTO scan_range_leases
                             (id, lease_id, batch_id, range_task_id, start_ip, end_ip, lease_owner, lease_until, updated_at)
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)",
                        )
                        .bind(Uuid::new_v4().to_string())
                        .bind(&lease_id)
                        .bind(&batch_id)
                        .bind(&range_task_id)
                        .bind(start_ip)
                        .bind(lease_end)
                        .bind(agent_id)
                        .bind(lease_until)
                        .execute(&mut *conn)
                        .await?;
                    }

                    append_ipv4_targets(&mut targets, start_ip, lease_end);
                    remaining -= take;
                }
            }

            if remaining > 0 {
                let expired_ipv6_range_rows = sqlx::query(
                    "SELECT id, range_task_id, start_ip, end_ip
                     FROM scan_ipv6_range_leases
                     WHERE batch_id = ?
                       AND lease_until < ?
                     ORDER BY created_at ASC",
                )
                .bind(&batch_id)
                .bind(now_ts)
                .fetch_all(&mut *conn)
                .await?;

                for row in expired_ipv6_range_rows {
                    if remaining <= 0 {
                        break;
                    }
                    let row_id: String = row.get("id");
                    let range_task_id: String = row.get("range_task_id");
                    let start_ip: String = row.get("start_ip");
                    let end_ip: String = row.get("end_ip");
                    let available = ipv6_host_count_i64(&start_ip, &end_ip);
                    let take = remaining.min(available);
                    if take <= 0 {
                        continue;
                    }

                    let Some(start_u128) = ipv6_hex_to_u128(&start_ip) else {
                        continue;
                    };
                    let lease_end = start_u128.saturating_add(take as u128).saturating_sub(1);
                    let lease_end_hex = ipv6_u128_to_hex(lease_end);
                    if take == available {
                        sqlx::query(
                            "UPDATE scan_ipv6_range_leases
                             SET lease_id = ?, lease_owner = ?, lease_until = ?, updated_at = CURRENT_TIMESTAMP
                             WHERE id = ?",
                        )
                        .bind(&lease_id)
                        .bind(agent_id)
                        .bind(lease_until)
                        .bind(&row_id)
                        .execute(&mut *conn)
                        .await?;
                    } else {
                        sqlx::query(
                            "UPDATE scan_ipv6_range_leases
                             SET start_ip = ?, updated_at = CURRENT_TIMESTAMP
                             WHERE id = ?",
                        )
                        .bind(ipv6_next_cursor_hex(lease_end))
                        .bind(&row_id)
                        .execute(&mut *conn)
                        .await?;
                        sqlx::query(
                            "INSERT INTO scan_ipv6_range_leases
                             (id, lease_id, batch_id, range_task_id, start_ip, end_ip, lease_owner, lease_until, updated_at)
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)",
                        )
                        .bind(Uuid::new_v4().to_string())
                        .bind(&lease_id)
                        .bind(&batch_id)
                        .bind(&range_task_id)
                        .bind(&start_ip)
                        .bind(&lease_end_hex)
                        .bind(agent_id)
                        .bind(lease_until)
                        .execute(&mut *conn)
                        .await?;
                    }

                    append_ipv6_targets(&mut targets, &start_ip, &lease_end_hex);
                    remaining -= take;
                }
            }

            if remaining > 0 {
                let fresh_range_rows = sqlx::query(
                    "SELECT id, next_ip, end_ip
                     FROM scan_task_ranges
                     WHERE batch_id = ?
                       AND next_ip <= end_ip
                     ORDER BY created_at ASC",
                )
                .bind(&batch_id)
                .fetch_all(&mut *conn)
                .await?;

                for row in fresh_range_rows {
                    if remaining <= 0 {
                        break;
                    }
                    let row_id: String = row.get("id");
                    let next_ip: i64 = row.get("next_ip");
                    let end_ip: i64 = row.get("end_ip");
                    let available = ipv4_host_count_i64(next_ip, end_ip);
                    let take = remaining.min(available);
                    if take <= 0 {
                        continue;
                    }

                    let lease_end = next_ip + take - 1;
                    sqlx::query(
                        "UPDATE scan_task_ranges
                         SET next_ip = ?, updated_at = CURRENT_TIMESTAMP
                         WHERE id = ?",
                    )
                    .bind(lease_end + 1)
                    .bind(&row_id)
                    .execute(&mut *conn)
                    .await?;
                    sqlx::query(
                        "INSERT INTO scan_range_leases
                         (id, lease_id, batch_id, range_task_id, start_ip, end_ip, lease_owner, lease_until, updated_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)",
                    )
                    .bind(Uuid::new_v4().to_string())
                    .bind(&lease_id)
                    .bind(&batch_id)
                    .bind(&row_id)
                    .bind(next_ip)
                    .bind(lease_end)
                    .bind(agent_id)
                    .bind(lease_until)
                    .execute(&mut *conn)
                    .await?;

                    append_ipv4_targets(&mut targets, next_ip, lease_end);
                    remaining -= take;
                }
            }

            if remaining > 0 {
                let fresh_ipv6_range_rows = sqlx::query(
                    "SELECT id, next_ip, end_ip
                     FROM scan_task_ipv6_ranges
                     WHERE batch_id = ?
                       AND next_ip <= end_ip
                     ORDER BY created_at ASC",
                )
                .bind(&batch_id)
                .fetch_all(&mut *conn)
                .await?;

                for row in fresh_ipv6_range_rows {
                    if remaining <= 0 {
                        break;
                    }
                    let row_id: String = row.get("id");
                    let next_ip: String = row.get("next_ip");
                    let end_ip: String = row.get("end_ip");
                    let available = ipv6_host_count_i64(&next_ip, &end_ip);
                    let take = remaining.min(available);
                    if take <= 0 {
                        continue;
                    }

                    let Some(next_u128) = ipv6_hex_to_u128(&next_ip) else {
                        continue;
                    };
                    let lease_end = next_u128.saturating_add(take as u128).saturating_sub(1);
                    let lease_end_hex = ipv6_u128_to_hex(lease_end);
                    sqlx::query(
                        "UPDATE scan_task_ipv6_ranges
                         SET next_ip = ?, updated_at = CURRENT_TIMESTAMP
                         WHERE id = ?",
                    )
                    .bind(ipv6_next_cursor_hex(lease_end))
                    .bind(&row_id)
                    .execute(&mut *conn)
                    .await?;
                    sqlx::query(
                        "INSERT INTO scan_ipv6_range_leases
                         (id, lease_id, batch_id, range_task_id, start_ip, end_ip, lease_owner, lease_until, updated_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)",
                    )
                    .bind(Uuid::new_v4().to_string())
                    .bind(&lease_id)
                    .bind(&batch_id)
                    .bind(&row_id)
                    .bind(&next_ip)
                    .bind(&lease_end_hex)
                    .bind(agent_id)
                    .bind(lease_until)
                    .execute(&mut *conn)
                    .await?;

                    append_ipv6_targets(&mut targets, &next_ip, &lease_end_hex);
                    remaining -= take;
                }
            }

            if targets.is_empty() {
                return Ok(None);
            }

            let ports = scan_ports_from_csv(Some(scan_ports_raw.as_str()));

            Ok(Some(LeasedTaskBundle {
                lease_id,
                batch_id,
                targets,
                ports,
                use_icmp,
                use_parallel_probes,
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
            let mut conn = match self.master_pool.acquire().await {
                Ok(conn) => conn,
                Err(e) => return Err(e),
            };
            let tx_res = async {
                sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

                let range_count_row = sqlx::query(
                    "SELECT COALESCE(SUM((end_ip - start_ip) + 1), 0) AS cnt
                     FROM scan_range_leases
                     WHERE lease_id = ? AND lease_owner = ?",
                )
                .bind(lease_id)
                .bind(agent_id)
                .fetch_one(&mut *conn)
                .await?;
                let range_count: i64 = range_count_row.get("cnt");
                let ipv6_range_rows = sqlx::query(
                    "SELECT start_ip, end_ip
                     FROM scan_ipv6_range_leases
                     WHERE lease_id = ? AND lease_owner = ?",
                )
                .bind(lease_id)
                .bind(agent_id)
                .fetch_all(&mut *conn)
                .await?;
                let ipv6_range_count = ipv6_range_rows.iter().fold(0i64, |acc, row| {
                    let start_ip: String = row.get("start_ip");
                    let end_ip: String = row.get("end_ip");
                    acc.saturating_add(ipv6_host_count_i64(&start_ip, &end_ip))
                });

                let single_res =
                    sqlx::query("DELETE FROM scan_tasks WHERE lease_id = ? AND lease_owner = ?")
                        .bind(lease_id)
                        .bind(agent_id)
                        .execute(&mut *conn)
                        .await?;
                sqlx::query("DELETE FROM scan_range_leases WHERE lease_id = ? AND lease_owner = ?")
                    .bind(lease_id)
                    .bind(agent_id)
                    .execute(&mut *conn)
                    .await?;
                sqlx::query(
                    "DELETE FROM scan_ipv6_range_leases WHERE lease_id = ? AND lease_owner = ?",
                )
                .bind(lease_id)
                .bind(agent_id)
                .execute(&mut *conn)
                .await?;

                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(single_res.rows_affected() as i64 + range_count + ipv6_range_count)
            }
            .await;

            match tx_res {
                Ok(count) => return Ok(count),
                Err(e) if is_sqlite_locked(&e) && attempt < 7 => {
                    let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(1200);
                }
                Err(e) => {
                    let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(e);
                }
            }
        }
        Ok(0)
    }

    pub async fn drop_all_pending_tasks(&self) -> Result<i64, sqlx::Error> {
        let res_tasks = sqlx::query("DELETE FROM scan_tasks WHERE status IN ('pending','leased')")
            .execute(&self.master_pool)
            .await?;
        let res_range_leases = sqlx::query("DELETE FROM scan_range_leases")
            .execute(&self.master_pool)
            .await?;
        let res_ipv6_range_leases = sqlx::query("DELETE FROM scan_ipv6_range_leases")
            .execute(&self.master_pool)
            .await?;
        let res_ranges = sqlx::query("DELETE FROM scan_task_ranges")
            .execute(&self.master_pool)
            .await?;
        let res_ipv6_ranges = sqlx::query("DELETE FROM scan_task_ipv6_ranges")
            .execute(&self.master_pool)
            .await?;
        Ok(res_tasks.rows_affected() as i64
            + res_range_leases.rows_affected() as i64
            + res_ipv6_range_leases.rows_affected() as i64
            + res_ranges.rows_affected() as i64
            + res_ipv6_ranges.rows_affected() as i64)
    }

    pub async fn save_results(
        &self,
        req: &SubmitResultRequest,
        org_lookup: Option<&OrgLookup>,
        scanned_count: i64,
    ) -> Result<(), sqlx::Error> {
        let batch_pool = self.get_batch_pool(&req.batch_id).await?;
        let write_chunk_size = db_write_chunk_size();
        let save_result_org = save_result_org_enabled();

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
                    if save_result_org {
                        org_lookup
                            .map(|lookup| lookup.lookup(&res.ip))
                            .unwrap_or_default()
                    } else {
                        String::new()
                    },
                ));
            }

            for chunk in enriched_results.chunks(write_chunk_size) {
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
            for chunk in host_rows.chunks(write_chunk_size) {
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
