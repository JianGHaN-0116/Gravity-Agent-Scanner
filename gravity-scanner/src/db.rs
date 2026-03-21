use crate::models::{scan_ports_from_csv, Batch, ScanResult, SubmitResultRequest, TaskTargetRange};
use crate::org_lookup::OrgLookup;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use sqlx::{QueryBuilder, Row};
use std::collections::{BTreeSet, HashMap};
use std::env;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::fs;
use uuid::Uuid;

// SQLite SQLITE_MAX_VARIABLE_NUMBER = 32766; each row uses 7 binds → max 4680 rows/INSERT
const DEFAULT_DB_WRITE_CHUNK_SIZE: usize = 4_600;
const MAX_DB_WRITE_CHUNK_SIZE: usize = 4_600;
const IPV6_CURSOR_DONE: &str = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
const DEFAULT_BATCH_DB_DIR: &str = "/home/mlnba4090/final/data";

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

fn batch_db_dir() -> PathBuf {
    env::var("GRAVITY_BATCH_DB_DIR")
        .ok()
        .map(|raw| raw.trim().to_string())
        .filter(|raw| !raw.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_BATCH_DB_DIR))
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

#[derive(Debug, Clone)]
pub struct LeasedTaskBundle {
    pub lease_id: String,
    pub batch_id: String,
    pub targets: Vec<String>,
    pub target_ranges: Vec<TaskTargetRange>,
    pub ports: Vec<u16>,
    pub use_icmp: bool,
    pub use_parallel_probes: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueueSummary {
    pub running_batches: i64,
    pub completed_batches: i64,
    pub failed_batches: i64,
    pub stopped_batches: i64,
    pub pending_single_tasks: i64,
    pub leased_single_tasks: i64,
    pub pending_ipv4_range_rows: i64,
    pub pending_ipv6_range_rows: i64,
    pub leased_ipv4_range_rows: i64,
    pub leased_ipv6_range_rows: i64,
    pub pending_result_spool_rows: i64,
    pub leased_result_spool_rows: i64,
}

#[derive(Debug, Clone)]
pub struct SaveResultEntry<'a> {
    pub req: &'a SubmitResultRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ResultSpoolPayload {
    req: SubmitResultRequest,
}

#[derive(Debug, Clone)]
pub struct LeasedResultSpoolEntry {
    pub spool_id: String,
    pub req: SubmitResultRequest,
}

#[derive(Clone)]
pub struct Database {
    pub master_pool: sqlx::PgPool,
    pub batch_pools: Arc<DashMap<String, SqlitePool>>,
}

impl Database {
    pub async fn new(master_db_url: &str) -> Self {
        fs::create_dir_all(batch_db_dir())
            .await
            .expect("Failed to create batch SQLite directory");
        if !(master_db_url.starts_with("postgres://") || master_db_url.starts_with("postgresql://"))
        {
            panic!("Master database must be PostgreSQL. Use a postgres:// or postgresql:// URL.");
        }

        let master_pool = PgPoolOptions::new()
            .max_connections(16)
            .acquire_timeout(Duration::from_secs(20))
            .connect(master_db_url)
            .await
            .expect("Failed to connect to Master Postgres DB");

        sqlx::raw_sql(
            r#"
            CREATE TABLE IF NOT EXISTS batches (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                status TEXT NOT NULL,
                total_targets BIGINT NOT NULL DEFAULT 0,
                scanned_targets BIGINT NOT NULL DEFAULT 0,
                alive_targets BIGINT NOT NULL DEFAULT 0,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                submitted_by TEXT NOT NULL DEFAULT 'unknown',
                priority BIGINT NOT NULL DEFAULT 1,
                last_lease_at BIGINT NOT NULL DEFAULT 0,
                last_lease_agent TEXT NOT NULL DEFAULT '',
                lease_count BIGINT NOT NULL DEFAULT 0,
                scan_ports TEXT,
                scan_icmp BOOLEAN NOT NULL DEFAULT FALSE,
                scan_parallel_probes BOOLEAN NOT NULL DEFAULT TRUE
            );
            CREATE INDEX IF NOT EXISTS idx_batches_sched
                ON batches(status, priority, last_lease_at, created_at);

            CREATE TABLE IF NOT EXISTS scan_tasks (
                id TEXT PRIMARY KEY,
                batch_id TEXT NOT NULL,
                target_ip TEXT NOT NULL,
                priority BIGINT NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'pending',
                lease_id TEXT,
                lease_owner TEXT,
                lease_until BIGINT NOT NULL DEFAULT 0,
                attempts BIGINT NOT NULL DEFAULT 0,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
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
                start_ip BIGINT NOT NULL,
                end_ip BIGINT NOT NULL,
                next_ip BIGINT NOT NULL,
                priority BIGINT NOT NULL DEFAULT 1,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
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
                priority BIGINT NOT NULL DEFAULT 1,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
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
                start_ip BIGINT NOT NULL,
                end_ip BIGINT NOT NULL,
                lease_owner TEXT,
                lease_until BIGINT NOT NULL DEFAULT 0,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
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
                lease_until BIGINT NOT NULL DEFAULT 0,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_scan_ipv6_range_leases_lease
                ON scan_ipv6_range_leases(lease_id);
            CREATE INDEX IF NOT EXISTS idx_scan_ipv6_range_leases_batch
                ON scan_ipv6_range_leases(batch_id, lease_until, created_at);

            CREATE TABLE IF NOT EXISTS result_spool (
                id TEXT PRIMARY KEY,
                batch_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                scanned_count BIGINT NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'pending',
                lease_owner TEXT NOT NULL DEFAULT '',
                lease_until BIGINT NOT NULL DEFAULT 0,
                attempts BIGINT NOT NULL DEFAULT 0,
                last_error TEXT NOT NULL DEFAULT '',
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_result_spool_sched
                ON result_spool(status, lease_until, created_at);
            CREATE INDEX IF NOT EXISTS idx_result_spool_batch
                ON result_spool(batch_id, created_at);
            "#,
        )
        .execute(&master_pool)
        .await
        .expect("Failed to initialize Master Postgres schema");

        Self {
            master_pool,
            batch_pools: Arc::new(DashMap::new()),
        }
    }

    pub async fn get_batch_pool(&self, batch_id: &str) -> Result<SqlitePool, sqlx::Error> {
        if let Some(pool) = self.batch_pools.get(batch_id) {
            return Ok(pool.clone());
        }

        let batch_dir = batch_db_dir();
        fs::create_dir_all(&batch_dir).await.map_err(sqlx::Error::Io)?;
        let db_path = batch_dir.join(format!("batch_{}.db", batch_id));
        let url = format!("sqlite:{}", db_path.display());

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
            "INSERT INTO batches
             (id, name, status, total_targets, scanned_targets, alive_targets, created_at, submitted_by, priority, scan_ports, scan_icmp, scan_parallel_probes)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             ON CONFLICT (id) DO NOTHING"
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
        sqlx::query("UPDATE batches SET total_targets = $1 WHERE id = $2")
            .bind(total)
            .bind(batch_id)
            .execute(&self.master_pool)
            .await?;
        Ok(())
    }

    pub async fn mark_batch_failed(&self, batch_id: &str) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE batches SET status = 'Failed' WHERE id = $1")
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
                    COALESCE((SELECT COUNT(*) FROM scan_range_leases rl WHERE rl.batch_id = b.id AND rl.lease_until < $1), 0) +
                    COALESCE((SELECT COUNT(*) FROM scan_task_ipv6_ranges sr6 WHERE sr6.batch_id = b.id AND sr6.next_ip <= sr6.end_ip), 0) +
                    COALESCE((SELECT COUNT(*) FROM scan_ipv6_range_leases rl6 WHERE rl6.batch_id = b.id AND rl6.lease_until < $2), 0)
                ) AS pending_tasks,
                (
                    COALESCE((SELECT COUNT(*) FROM scan_tasks st WHERE st.batch_id = b.id AND st.status = 'leased'), 0) +
                    COALESCE((SELECT COUNT(*) FROM scan_range_leases rl WHERE rl.batch_id = b.id AND rl.lease_until >= $3), 0) +
                    COALESCE((SELECT COUNT(*) FROM scan_ipv6_range_leases rl6 WHERE rl6.batch_id = b.id AND rl6.lease_until >= $4), 0)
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
            let mut qb = QueryBuilder::<sqlx::Postgres>::new(
                "INSERT INTO scan_tasks \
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
            qb.push(" ON CONFLICT (batch_id, target_ip) DO NOTHING");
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
            "INSERT INTO scan_task_ranges \
             (id, batch_id, start_ip, end_ip, next_ip, priority, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, CURRENT_TIMESTAMP)
             ON CONFLICT (batch_id, start_ip, end_ip) DO NOTHING",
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
            "INSERT INTO scan_task_ipv6_ranges \
             (id, batch_id, start_ip, end_ip, next_ip, priority, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, CURRENT_TIMESTAMP)
             ON CONFLICT (batch_id, start_ip, end_ip) DO NOTHING",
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
        preferred_batch_id: Option<&str>,
        max_targets: usize,
        lease_seconds: i64,
    ) -> Result<Option<LeasedTaskBundle>, sqlx::Error> {
        // SQLite 在高并发写入时可能出现短暂锁冲突；这里做小退避重试。
        let mut backoff_ms: u64 = 25;
        for attempt in 0..10 {
            match self
                .lease_tasks_once(agent_id, preferred_batch_id, max_targets, lease_seconds)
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
        preferred_batch_id: Option<&str>,
        max_targets: usize,
        lease_seconds: i64,
    ) -> Result<Option<LeasedTaskBundle>, sqlx::Error> {
        let max_targets = max_targets.max(1) as i64;
        let now_ts = chrono::Utc::now().timestamp();
        let lease_until = now_ts + lease_seconds.max(30);
        let mut tx = self.master_pool.begin().await?;

        let outcome = async {
            if let Some(preferred_batch_id) = preferred_batch_id.filter(|id| !id.trim().is_empty())
            {
                if let Some(bundle) = self
                    .lease_from_batch(
                        &mut tx,
                        agent_id,
                        preferred_batch_id,
                        max_targets,
                        now_ts,
                        lease_until,
                    )
                    .await?
                {
                    return Ok(Some(bundle));
                }
            }

            let batch_row = sqlx::query(
                "SELECT
                    b.id AS batch_id
                 FROM batches b
                 WHERE lower(COALESCE(b.status, 'running')) = 'running'
                   AND (
                        EXISTS (
                            SELECT 1 FROM scan_tasks st
                            WHERE st.batch_id = b.id
                              AND (st.status = 'pending' OR (st.status = 'leased' AND st.lease_until < $1))
                        )
                        OR EXISTS (
                            SELECT 1 FROM scan_task_ranges sr
                            WHERE sr.batch_id = b.id AND sr.next_ip <= sr.end_ip
                        )
                        OR EXISTS (
                            SELECT 1 FROM scan_range_leases rl
                            WHERE rl.batch_id = b.id AND rl.lease_until < $2
                        )
                        OR EXISTS (
                            SELECT 1 FROM scan_task_ipv6_ranges sr6
                            WHERE sr6.batch_id = b.id AND sr6.next_ip <= sr6.end_ip
                        )
                        OR EXISTS (
                            SELECT 1 FROM scan_ipv6_range_leases rl6
                            WHERE rl6.batch_id = b.id AND rl6.lease_until < $3
                        )
                   )
                 ORDER BY b.priority DESC, COALESCE(b.last_lease_at, 0) ASC, b.created_at ASC
                 LIMIT 1",
            )
            .bind(now_ts)
            .bind(now_ts)
            .bind(now_ts)
            .fetch_optional(&mut *tx)
            .await?;

            let Some(row) = batch_row else {
                return Ok(None);
            };
            let batch_id: String = row.get("batch_id");
            self.lease_from_batch(&mut tx, agent_id, &batch_id, max_targets, now_ts, lease_until)
                .await
        }
        .await;

        match outcome {
            Ok(bundle) => {
                tx.commit().await?;
                Ok(bundle)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    async fn lease_from_batch(
        &self,
        conn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        agent_id: &str,
        batch_id: &str,
        max_targets: i64,
        now_ts: i64,
        lease_until: i64,
    ) -> Result<Option<LeasedTaskBundle>, sqlx::Error> {
        let batch_row = sqlx::query(
            "SELECT COALESCE(scan_ports, '') AS scan_ports,
                    COALESCE(scan_icmp, FALSE) AS scan_icmp,
                    COALESCE(scan_parallel_probes, TRUE) AS scan_parallel_probes
             FROM batches
             WHERE id = $1 AND lower(COALESCE(status, 'running')) = 'running'",
        )
        .bind(batch_id)
        .fetch_optional(&mut **conn)
        .await?;
        let Some(row) = batch_row else {
            return Ok(None);
        };

        let scan_ports_raw: String = row.get("scan_ports");
        let use_icmp: bool = row.get("scan_icmp");
        let use_parallel_probes: bool = row.get("scan_parallel_probes");
        let lease_id = Uuid::new_v4().to_string();
        let mut remaining = max_targets;
        let mut targets = Vec::with_capacity(max_targets as usize);
        let mut target_ranges = Vec::new();

        if remaining > 0 {
            sqlx::query(
                "UPDATE scan_tasks
                 SET status='leased',
                     lease_id=$1,
                     lease_owner=$2,
                     lease_until=$3,
                     attempts=attempts + 1,
                     updated_at=CURRENT_TIMESTAMP
                 WHERE id IN (
                    SELECT id FROM scan_tasks
                    WHERE batch_id=$4
                      AND (status='pending' OR (status='leased' AND lease_until < $5))
                    ORDER BY created_at ASC
                    LIMIT $6
                 )",
            )
            .bind(&lease_id)
            .bind(agent_id)
            .bind(lease_until)
            .bind(batch_id)
            .bind(now_ts)
            .bind(remaining)
            .execute(&mut **conn)
            .await?;

            let leased_rows = sqlx::query(
                "SELECT target_ip FROM scan_tasks WHERE lease_id = $1 ORDER BY created_at ASC",
            )
            .bind(&lease_id)
            .fetch_all(&mut **conn)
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
                 WHERE batch_id = $1
                   AND lease_until < $2
                 ORDER BY created_at ASC",
            )
            .bind(batch_id)
            .bind(now_ts)
            .fetch_all(&mut **conn)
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
                         SET lease_id = $1, lease_owner = $2, lease_until = $3, updated_at = CURRENT_TIMESTAMP
                         WHERE id = $4",
                    )
                    .bind(&lease_id)
                    .bind(agent_id)
                    .bind(lease_until)
                    .bind(&row_id)
                    .execute(&mut **conn)
                    .await?;
                } else {
                    sqlx::query(
                        "UPDATE scan_range_leases
                         SET start_ip = $1, updated_at = CURRENT_TIMESTAMP
                         WHERE id = $2",
                    )
                    .bind(lease_end + 1)
                    .bind(&row_id)
                    .execute(&mut **conn)
                    .await?;
                    sqlx::query(
                        "INSERT INTO scan_range_leases
                         (id, lease_id, batch_id, range_task_id, start_ip, end_ip, lease_owner, lease_until, updated_at)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CURRENT_TIMESTAMP)",
                    )
                    .bind(Uuid::new_v4().to_string())
                    .bind(&lease_id)
                    .bind(batch_id)
                    .bind(&range_task_id)
                    .bind(start_ip)
                    .bind(lease_end)
                    .bind(agent_id)
                    .bind(lease_until)
                    .execute(&mut **conn)
                    .await?;
                }

                target_ranges.push(TaskTargetRange {
                    start: Ipv4Addr::from(start_ip as u32).to_string(),
                    end: Ipv4Addr::from(lease_end as u32).to_string(),
                });
                remaining -= take;
            }
        }

        if remaining > 0 {
            let expired_ipv6_range_rows = sqlx::query(
                "SELECT id, range_task_id, start_ip, end_ip
                 FROM scan_ipv6_range_leases
                 WHERE batch_id = $1
                   AND lease_until < $2
                 ORDER BY created_at ASC",
            )
            .bind(batch_id)
            .bind(now_ts)
            .fetch_all(&mut **conn)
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
                         SET lease_id = $1, lease_owner = $2, lease_until = $3, updated_at = CURRENT_TIMESTAMP
                         WHERE id = $4",
                    )
                    .bind(&lease_id)
                    .bind(agent_id)
                    .bind(lease_until)
                    .bind(&row_id)
                    .execute(&mut **conn)
                    .await?;
                } else {
                    sqlx::query(
                        "UPDATE scan_ipv6_range_leases
                         SET start_ip = $1, updated_at = CURRENT_TIMESTAMP
                         WHERE id = $2",
                    )
                    .bind(ipv6_next_cursor_hex(lease_end))
                    .bind(&row_id)
                    .execute(&mut **conn)
                    .await?;
                    sqlx::query(
                        "INSERT INTO scan_ipv6_range_leases
                         (id, lease_id, batch_id, range_task_id, start_ip, end_ip, lease_owner, lease_until, updated_at)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CURRENT_TIMESTAMP)",
                    )
                    .bind(Uuid::new_v4().to_string())
                    .bind(&lease_id)
                    .bind(batch_id)
                    .bind(&range_task_id)
                    .bind(&start_ip)
                    .bind(&lease_end_hex)
                    .bind(agent_id)
                    .bind(lease_until)
                    .execute(&mut **conn)
                    .await?;
                }

                target_ranges.push(TaskTargetRange {
                    start: Ipv6Addr::from(start_u128).to_string(),
                    end: Ipv6Addr::from(lease_end).to_string(),
                });
                remaining -= take;
            }
        }

        if remaining > 0 {
            let fresh_range_rows = sqlx::query(
                "SELECT id, next_ip, end_ip
                 FROM scan_task_ranges
                 WHERE batch_id = $1
                   AND next_ip <= end_ip
                 ORDER BY created_at ASC",
            )
            .bind(batch_id)
            .fetch_all(&mut **conn)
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
                     SET next_ip = $1, updated_at = CURRENT_TIMESTAMP
                     WHERE id = $2",
                )
                .bind(lease_end + 1)
                .bind(&row_id)
                .execute(&mut **conn)
                .await?;
                sqlx::query(
                    "INSERT INTO scan_range_leases
                     (id, lease_id, batch_id, range_task_id, start_ip, end_ip, lease_owner, lease_until, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CURRENT_TIMESTAMP)",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(&lease_id)
                .bind(batch_id)
                .bind(&row_id)
                .bind(next_ip)
                .bind(lease_end)
                .bind(agent_id)
                .bind(lease_until)
                .execute(&mut **conn)
                .await?;

                target_ranges.push(TaskTargetRange {
                    start: Ipv4Addr::from(next_ip as u32).to_string(),
                    end: Ipv4Addr::from(lease_end as u32).to_string(),
                });
                remaining -= take;
            }
        }

        if remaining > 0 {
            let fresh_ipv6_range_rows = sqlx::query(
                "SELECT id, next_ip, end_ip
                 FROM scan_task_ipv6_ranges
                 WHERE batch_id = $1
                   AND next_ip <= end_ip
                 ORDER BY created_at ASC",
            )
            .bind(batch_id)
            .fetch_all(&mut **conn)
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
                     SET next_ip = $1, updated_at = CURRENT_TIMESTAMP
                     WHERE id = $2",
                )
                .bind(ipv6_next_cursor_hex(lease_end))
                .bind(&row_id)
                .execute(&mut **conn)
                .await?;
                sqlx::query(
                    "INSERT INTO scan_ipv6_range_leases
                     (id, lease_id, batch_id, range_task_id, start_ip, end_ip, lease_owner, lease_until, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CURRENT_TIMESTAMP)",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(&lease_id)
                .bind(batch_id)
                .bind(&row_id)
                .bind(&next_ip)
                .bind(&lease_end_hex)
                .bind(agent_id)
                .bind(lease_until)
                .execute(&mut **conn)
                .await?;

                target_ranges.push(TaskTargetRange {
                    start: Ipv6Addr::from(next_u128).to_string(),
                    end: Ipv6Addr::from(lease_end).to_string(),
                });
                remaining -= take;
            }
        }

        if targets.is_empty() && target_ranges.is_empty() {
            return Ok(None);
        }

        sqlx::query(
            "UPDATE batches
             SET last_lease_at = $1, last_lease_agent = $2, lease_count = lease_count + 1
             WHERE id = $3",
        )
        .bind(now_ts)
        .bind(agent_id)
        .bind(batch_id)
        .execute(&mut **conn)
        .await?;

        let ports = scan_ports_from_csv(Some(scan_ports_raw.as_str()));

        Ok(Some(LeasedTaskBundle {
            lease_id,
            batch_id: batch_id.to_string(),
            targets,
            target_ranges,
            ports,
            use_icmp,
            use_parallel_probes,
        }))
    }

    pub async fn get_queue_summary(&self) -> Result<QueueSummary, sqlx::Error> {
        let now_ts = chrono::Utc::now().timestamp();
        let row = sqlx::query(
            "SELECT
                COALESCE(SUM(CASE WHEN lower(status) = 'running' THEN 1 ELSE 0 END), 0)::BIGINT AS running_batches,
                COALESCE(SUM(CASE WHEN lower(status) = 'completed' THEN 1 ELSE 0 END), 0)::BIGINT AS completed_batches,
                COALESCE(SUM(CASE WHEN lower(status) = 'failed' THEN 1 ELSE 0 END), 0)::BIGINT AS failed_batches,
                COALESCE(SUM(CASE WHEN lower(status) = 'stopped' THEN 1 ELSE 0 END), 0)::BIGINT AS stopped_batches
             FROM batches",
        )
        .fetch_one(&self.master_pool)
        .await?;
        let pending_single_tasks = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM scan_tasks WHERE status = 'pending'",
        )
        .fetch_one(&self.master_pool)
        .await?;
        let leased_single_tasks = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM scan_tasks WHERE status = 'leased' AND lease_until >= $1",
        )
        .bind(now_ts)
        .fetch_one(&self.master_pool)
        .await?;
        let pending_ipv4_range_rows = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM scan_task_ranges WHERE next_ip <= end_ip",
        )
        .fetch_one(&self.master_pool)
        .await?;
        let pending_ipv6_range_rows = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM scan_task_ipv6_ranges WHERE next_ip <= end_ip",
        )
        .fetch_one(&self.master_pool)
        .await?;
        let leased_ipv4_range_rows = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM scan_range_leases WHERE lease_until >= $1",
        )
        .bind(now_ts)
        .fetch_one(&self.master_pool)
        .await?;
        let leased_ipv6_range_rows = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM scan_ipv6_range_leases WHERE lease_until >= $1",
        )
        .bind(now_ts)
        .fetch_one(&self.master_pool)
        .await?;
        let pending_result_spool_rows = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM result_spool WHERE status = 'pending'",
        )
        .fetch_one(&self.master_pool)
        .await?;
        let leased_result_spool_rows = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM result_spool WHERE status = 'leased' AND lease_until >= $1",
        )
        .bind(now_ts)
        .fetch_one(&self.master_pool)
        .await?;

        Ok(QueueSummary {
            running_batches: row.get("running_batches"),
            completed_batches: row.get("completed_batches"),
            failed_batches: row.get("failed_batches"),
            stopped_batches: row.get("stopped_batches"),
            pending_single_tasks,
            leased_single_tasks,
            pending_ipv4_range_rows,
            pending_ipv6_range_rows,
            leased_ipv4_range_rows,
            leased_ipv6_range_rows,
            pending_result_spool_rows,
            leased_result_spool_rows,
        })
    }

    pub async fn enqueue_result_spool(
        &self,
        req: &SubmitResultRequest,
    ) -> Result<String, sqlx::Error> {
        let spool_id = Uuid::new_v4().to_string();
        let payload_json = serde_json::to_string(&ResultSpoolPayload { req: req.clone() })
            .map_err(|e| {
                sqlx::Error::Protocol(format!("serialize result spool payload failed: {e}"))
            })?;

        sqlx::query(
            "INSERT INTO result_spool
             (id, batch_id, agent_id, payload_json, scanned_count, status, lease_owner, lease_until, attempts, last_error, updated_at)
             VALUES ($1, $2, $3, $4, $5, 'pending', '', 0, 0, '', CURRENT_TIMESTAMP)",
        )
        .bind(&spool_id)
        .bind(&req.batch_id)
        .bind(&req.agent_id)
        .bind(payload_json)
        .bind(req.scanned_count)
        .execute(&self.master_pool)
        .await?;

        Ok(spool_id)
    }

    pub async fn lease_result_spool(
        &self,
        worker_id: &str,
        limit: usize,
        lease_seconds: i64,
    ) -> Result<Vec<LeasedResultSpoolEntry>, sqlx::Error> {
        let limit = limit.max(1) as i64;
        let now_ts = chrono::Utc::now().timestamp();
        let lease_until = now_ts + lease_seconds.max(30);
        let mut backoff_ms: u64 = 25;

        for attempt in 0..8 {
            let mut tx = self.master_pool.begin().await?;
            let tx_res: Result<Vec<LeasedResultSpoolEntry>, sqlx::Error> = {
                sqlx::query(
                    "UPDATE result_spool
                     SET status = 'leased',
                         lease_owner = $1,
                         lease_until = $2,
                         attempts = attempts + 1,
                         updated_at = CURRENT_TIMESTAMP
                     WHERE id IN (
                        SELECT id FROM result_spool
                        WHERE status = 'pending'
                           OR (status = 'leased' AND lease_until < $3)
                        ORDER BY created_at ASC
                        LIMIT $4
                     )",
                )
                .bind(worker_id)
                .bind(lease_until)
                .bind(now_ts)
                .bind(limit)
                .execute(&mut *tx)
                .await?;

                let rows = sqlx::query(
                    "SELECT id, payload_json
                     FROM result_spool
                     WHERE status = 'leased' AND lease_owner = $1 AND lease_until = $2
                     ORDER BY created_at ASC",
                )
                .bind(worker_id)
                .bind(lease_until)
                .fetch_all(&mut *tx)
                .await?;

                let mut entries = Vec::with_capacity(rows.len());
                for row in rows {
                    let spool_id: String = row.get("id");
                    let payload_json: String = row.get("payload_json");
                    let payload: ResultSpoolPayload =
                        serde_json::from_str(&payload_json).map_err(|e| {
                            sqlx::Error::Protocol(format!(
                                "decode result spool payload failed for {spool_id}: {e}"
                            ))
                        })?;
                    entries.push(LeasedResultSpoolEntry {
                        spool_id,
                        req: payload.req,
                    });
                }
                Ok(entries)
            };

            match tx_res {
                Ok(entries) => {
                    tx.commit().await?;
                    return Ok(entries);
                }
                Err(e) if is_sqlite_locked(&e) && attempt < 7 => {
                    let _ = tx.rollback().await;
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(1200);
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e);
                }
            }
        }

        Ok(Vec::new())
    }

    pub async fn release_result_spool_batch(
        &self,
        worker_id: &str,
        spool_ids: &[String],
        last_error: &str,
    ) -> Result<(), sqlx::Error> {
        if spool_ids.is_empty() {
            return Ok(());
        }

        let mut qb = QueryBuilder::<sqlx::Postgres>::new(
            "UPDATE result_spool
             SET status = 'pending',
             lease_owner = '',
                 lease_until = 0,
                 last_error = ",
        );
        qb.push_bind(last_error);
        qb.push(", updated_at = CURRENT_TIMESTAMP WHERE lease_owner = ");
        qb.push_bind(worker_id);
        qb.push(" AND id IN (");
        let mut separated = qb.separated(", ");
        for spool_id in spool_ids {
            separated.push_bind(spool_id);
        }
        separated.push_unseparated(")");
        qb.build().execute(&self.master_pool).await?;
        Ok(())
    }

    pub async fn complete_result_spool_batch(
        &self,
        worker_id: &str,
        spool_ids: &[String],
    ) -> Result<HashMap<String, i64>, sqlx::Error> {
        if spool_ids.is_empty() {
            return Ok(HashMap::new());
        }

        let mut backoff_ms: u64 = 25;
        for attempt in 0..8 {
            let mut tx = self.master_pool.begin().await?;
            let tx_res: Result<HashMap<String, i64>, sqlx::Error> = {
                let mut select_qb = QueryBuilder::<sqlx::Postgres>::new(
                    "SELECT id, batch_id, scanned_count FROM result_spool WHERE lease_owner = ",
                );
                select_qb.push_bind(worker_id);
                select_qb.push(" AND id IN (");
                let mut separated = select_qb.separated(", ");
                for spool_id in spool_ids {
                    separated.push_bind(spool_id);
                }
                separated.push_unseparated(")");
                let rows = select_qb.build().fetch_all(&mut *tx).await?;

                let mut scanned_by_batch = HashMap::<String, i64>::new();
                let mut owned_ids = Vec::with_capacity(rows.len());
                for row in rows {
                    let spool_id: String = row.get("id");
                    let batch_id: String = row.get("batch_id");
                    let scanned_count: i64 = row.get("scanned_count");
                    owned_ids.push(spool_id);
                    scanned_by_batch
                        .entry(batch_id)
                        .and_modify(|value| *value += scanned_count)
                        .or_insert(scanned_count);
                }

                if !owned_ids.is_empty() {
                    let mut delete_qb = QueryBuilder::<sqlx::Postgres>::new(
                        "DELETE FROM result_spool WHERE id IN (",
                    );
                    let mut delete_separated = delete_qb.separated(", ");
                    for spool_id in &owned_ids {
                        delete_separated.push_bind(spool_id);
                    }
                    delete_separated.push_unseparated(")");
                    delete_qb.build().execute(&mut *tx).await?;

                    for (batch_id, scanned_count) in &scanned_by_batch {
                        sqlx::query(
                            "UPDATE batches SET scanned_targets = scanned_targets + $1 WHERE id = $2",
                        )
                        .bind(scanned_count)
                        .bind(batch_id)
                        .execute(&mut *tx)
                        .await?;
                    }
                }

                Ok(scanned_by_batch)
            };

            match tx_res {
                Ok(scanned_by_batch) => {
                    tx.commit().await?;
                    return Ok(scanned_by_batch);
                }
                Err(e) if is_sqlite_locked(&e) && attempt < 7 => {
                    let _ = tx.rollback().await;
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(1200);
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e);
                }
            }
        }

        Ok(HashMap::new())
    }

    pub async fn ack_lease(&self, lease_id: &str, agent_id: &str) -> Result<i64, sqlx::Error> {
        let mut backoff_ms: u64 = 25;
        for attempt in 0..8 {
            let mut tx = match self.master_pool.begin().await {
                Ok(tx) => tx,
                Err(e) => return Err(e),
            };
            let tx_res: Result<i64, sqlx::Error> = {
                let range_count_row = sqlx::query(
                    "SELECT COALESCE(SUM((end_ip - start_ip) + 1), 0)::BIGINT AS cnt
                     FROM scan_range_leases
                     WHERE lease_id = $1 AND lease_owner = $2",
                )
                .bind(lease_id)
                .bind(agent_id)
                .fetch_one(&mut *tx)
                .await?;
                let range_count: i64 = range_count_row.get("cnt");
                let ipv6_range_rows = sqlx::query(
                    "SELECT start_ip, end_ip
                     FROM scan_ipv6_range_leases
                     WHERE lease_id = $1 AND lease_owner = $2",
                )
                .bind(lease_id)
                .bind(agent_id)
                .fetch_all(&mut *tx)
                .await?;
                let ipv6_range_count = ipv6_range_rows.iter().fold(0i64, |acc, row| {
                    let start_ip: String = row.get("start_ip");
                    let end_ip: String = row.get("end_ip");
                    acc.saturating_add(ipv6_host_count_i64(&start_ip, &end_ip))
                });

                let single_res =
                    sqlx::query("DELETE FROM scan_tasks WHERE lease_id = $1 AND lease_owner = $2")
                        .bind(lease_id)
                        .bind(agent_id)
                        .execute(&mut *tx)
                        .await?;
                sqlx::query(
                    "DELETE FROM scan_range_leases WHERE lease_id = $1 AND lease_owner = $2",
                )
                .bind(lease_id)
                .bind(agent_id)
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    "DELETE FROM scan_ipv6_range_leases WHERE lease_id = $1 AND lease_owner = $2",
                )
                .bind(lease_id)
                .bind(agent_id)
                .execute(&mut *tx)
                .await?;

                Ok(single_res.rows_affected() as i64 + range_count + ipv6_range_count)
            };

            match tx_res {
                Ok(count) => {
                    tx.commit().await?;
                    return Ok(count);
                }
                Err(e) if is_sqlite_locked(&e) && attempt < 7 => {
                    let _ = tx.rollback().await;
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(1200);
                }
                Err(e) => {
                    let _ = tx.rollback().await;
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

    pub async fn save_results_batch(
        &self,
        entries: &[SaveResultEntry<'_>],
        org_lookup: Option<&OrgLookup>,
    ) -> Result<Vec<String>, sqlx::Error> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }

        let write_chunk_size = db_write_chunk_size();
        let save_result_org = save_result_org_enabled();
        let mut grouped_entries = HashMap::<String, Vec<&SubmitResultRequest>>::new();
        for entry in entries {
            grouped_entries
                .entry(entry.req.batch_id.clone())
                .or_default()
                .push(entry.req);
        }

        let mut touched_batches = BTreeSet::new();
        for (batch_id, batch_entries) in grouped_entries {
            touched_batches.insert(batch_id.clone());
            let batch_pool = self.get_batch_pool(&batch_id).await?;
            let mut tx = batch_pool.begin().await?;
            let mut service_rows = Vec::<(String, String, u16, i64, String, String)>::new();

            for req in batch_entries {
                for res in &req.results {
                    service_rows.push((
                        req.agent_id.clone(),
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
            }

            for chunk in service_rows.chunks(write_chunk_size) {
                let mut qb = QueryBuilder::<sqlx::Sqlite>::new(
                    "INSERT OR IGNORE INTO service_observations \
                     (batch_id, agent_id, ip, port, latency_ms, alive_reason, org) ",
                );
                qb.push_values(chunk, |mut b, row| {
                    b.push_bind(&batch_id)
                        .push_bind(&row.0)
                        .push_bind(&row.1)
                        .push_bind(row.2)
                        .push_bind(row.3)
                        .push_bind(&row.4)
                        .push_bind(&row.5);
                });
                qb.build().execute(&mut *tx).await?;
            }

            let mut host_best = HashMap::<String, (String, u16, i64, String, String)>::new();
            for (agent_id, ip, port, latency_ms, alive_reason, org) in &service_rows {
                host_best
                    .entry(ip.clone())
                    .and_modify(|best| {
                        if latency_ms < &best.2
                            || (latency_ms == &best.2
                                && (alive_reason_priority(alive_reason)
                                    > alive_reason_priority(best.3.as_str())
                                    || (alive_reason_priority(alive_reason)
                                        == alive_reason_priority(best.3.as_str())
                                        && port < &best.1)))
                        {
                            *best = (
                                agent_id.clone(),
                                *port,
                                *latency_ms,
                                alive_reason.clone(),
                                org.clone(),
                            );
                        }
                    })
                    .or_insert((
                        agent_id.clone(),
                        *port,
                        *latency_ms,
                        alive_reason.clone(),
                        org.clone(),
                    ));
            }

            let host_rows: Vec<(String, String, u16, i64, String, String)> = host_best
                .into_iter()
                .map(|(ip, (agent_id, port, latency_ms, alive_reason, org))| {
                    (agent_id, ip, port, latency_ms, alive_reason, org)
                })
                .collect();
            for chunk in host_rows.chunks(write_chunk_size) {
                let mut qb = QueryBuilder::<sqlx::Sqlite>::new(
                    "INSERT OR IGNORE INTO scan_results \
                     (batch_id, agent_id, ip, port, latency_ms, alive_reason, org) ",
                );
                qb.push_values(chunk, |mut b, row| {
                    b.push_bind(&batch_id)
                        .push_bind(&row.0)
                        .push_bind(&row.1)
                        .push_bind(row.2)
                        .push_bind(row.3)
                        .push_bind(&row.4)
                        .push_bind(&row.5);
                });
                qb.build().execute(&mut *tx).await?;
            }

            tx.commit().await?;
        }

        Ok(touched_batches.into_iter().collect())
    }

    pub async fn reconcile_alive_targets(&self, batch_ids: &[String]) -> Result<(), sqlx::Error> {
        let mut seen = BTreeSet::new();
        for batch_id in batch_ids {
            if !seen.insert(batch_id.clone()) {
                continue;
            }
            let pool = self.get_batch_pool(batch_id).await?;
            let alive_targets = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM scan_results WHERE batch_id = ?",
            )
            .bind(batch_id)
            .fetch_one(&pool)
            .await?;
            sqlx::query("UPDATE batches SET alive_targets = $1 WHERE id = $2")
                .bind(alive_targets)
                .bind(batch_id)
                .execute(&self.master_pool)
                .await?;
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

    pub async fn get_scan_results_since(
        &self,
        batch_id: &str,
        since_id: i64,
        limit: usize,
    ) -> Result<Vec<ScanResult>, sqlx::Error> {
        let pool = self.get_batch_pool(batch_id).await?;
        // 先查 service_observations
        let service_rows = sqlx::query_as::<_, ScanResult>(
            "SELECT * FROM service_observations WHERE batch_id = ? AND id > ? ORDER BY id ASC LIMIT ?",
        )
        .bind(batch_id)
        .bind(since_id)
        .bind(limit as i64)
        .fetch_all(&pool)
        .await?;
        if !service_rows.is_empty() {
            return Ok(service_rows);
        }

        // 兼容旧批次：查 scan_results
        let host_rows = sqlx::query_as::<_, ScanResult>(
            "SELECT * FROM scan_results WHERE batch_id = ? AND id > ? ORDER BY id ASC LIMIT ?",
        )
        .bind(batch_id)
        .bind(since_id)
        .bind(limit as i64)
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
            if let Some(code) = db_err.code() {
                if matches!(code.as_ref(), "40P01" | "40001" | "55P03") {
                    return true;
                }
            }
            let msg = db_err.message().to_ascii_lowercase();
            msg.contains("database is locked") || msg.contains("database table is locked")
        }
        _ => false,
    }
}
