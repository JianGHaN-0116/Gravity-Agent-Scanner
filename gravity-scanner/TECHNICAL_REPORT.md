# gravity-scanner 技术汇报文档

**版本**：v1.3.0  
**语言**：Rust 2021 Edition  
**更新日期**：2026-03-22

---

## 目录

1. [项目定位与背景](#1-项目定位与背景)
2. [整体架构](#2-整体架构)
3. [核心模块详解](#3-核心模块详解)
4. [扫描引擎（engine.rs）](#4-扫描引擎enginers)
5. [HTTP API（api.rs）](#5-http-apiapirsapi)
6. [数据模型（models.rs）](#6-数据模型modelsrs)
7. [数据库层（db.rs）](#7-数据库层dbrs)
8. [应用状态与认证（state.rs）](#8-应用状态与认证statersrs)
9. [部署与启动](#9-部署与启动)
10. [环境变量调优参数](#10-环境变量调优参数)
11. [性能设计要点](#11-性能设计要点)
12. [安全设计](#12-安全设计)
13. [与上层平台的集成](#13-与上层平台的集成)
14. [已知限制与边界条件](#14-已知限制与边界条件)

---

## 1. 项目定位与背景

`gravity-scanner` 是 GravityAgent 平台中的**底层扫描执行引擎**，使用 Rust 编写，负责：

- 接收来自 Python Agent 层提交的 IPv4/IPv6 扫描批次任务；
- 以原始套接字（Raw Socket）方式高速发送 TCP SYN / ICMP / UDP 探测包；
- 接收并验证响应，判定目标存活状态；
- 将扫描结果写回 PostgreSQL 主库和批次级 SQLite 结果库；
- 提供 HTTP REST API 供上层系统查询批次状态、拉取任务、提交结果。

它不是一个简单的"ping 工具"，而是一套完整的**分布式主从扫描系统**，包含：

| 角色 | 说明 |
|------|------|
| **Master 节点** | 管理批次任务、调度分发、结果汇聚、提供 REST API 和 Web UI |
| **Agent 节点** | 从 Master 拉取任务、执行扫描、提交结果，可独立部署也可以作为内置进程随 Master 自动启动 |

---

## 2. 整体架构

```
┌──────────────────────────────────────────────────────────────────┐
│                         Python 上层平台                           │
│   agent/agent.py (CLI)  /  agent/web_app.py (Web)               │
│   提交批次 POST /api/upload  ←→  查询状态 GET /api/batches        │
└────────────────────────────┬─────────────────────────────────────┘
                             │ HTTP REST API
┌────────────────────────────▼─────────────────────────────────────┐
│                    gravity-scanner Master                         │
│  ┌─────────────┐   ┌──────────────┐   ┌────────────────────────┐ │
│  │  api.rs     │   │   state.rs   │   │       db.rs            │ │
│  │  Axum 路由  │──►│  AppState    │──►│  PostgreSQL (主库)     │ │
│  │  认证中间件  │   │  Agent 注册  │   │  SQLite (批次结果库)   │ │
│  │  上传解析   │   │  结果队列    │   │  result_spool (缓冲)   │ │
│  └─────────────┘   └──────────────┘   └────────────────────────┘ │
│                         ▲                                         │
│                         │ 内置 Agent 连接                         │
│  ┌──────────────────────┴───────────────────────────────────────┐ │
│  │                   engine.rs (Agent 扫描引擎)                  │ │
│  │  ┌──────────────┐  ┌────────────────┐  ┌──────────────────┐  │ │
│  │  │ 任务拉取循环  │  │  多线程包发送器 │  │  原始包接收服务  │  │ │
│  │  │ run_task_loop│  │ burst_sender   │  │spawn_receiver    │  │ │
│  │  └──────────────┘  └────────────────┘  └──────────────────┘  │ │
│  └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
         │                                        │
         ▼                                        ▼
  PostgreSQL 主库                          批次 SQLite 库
  (batches / tasks /                     data/batch_<id>.db
   result_spool 元数据)                   (scan_results 明细)
```

---

## 3. 核心模块详解

| 文件 | 职责 |
|------|------|
| `main.rs` | CLI 参数解析（`clap`），启动 Master 或 Agent 节点 |
| `engine.rs` | Agent 扫描引擎：原始包构造、发送、接收、结果汇聚 |
| `api.rs` | Axum HTTP 路由：批次提交、任务分发、结果接收、状态查询 |
| `db.rs` | 数据库抽象层：PostgreSQL 主库 + 每批次 SQLite 结果库 |
| `models.rs` | 公共数据结构定义（Batch、Task、ScanResult 等） |
| `state.rs` | 共享运行状态（AppState）：Agent 注册表、结果队列、认证 |
| `org_lookup.rs` | 基于 MaxMind GeoIP 的组织归属查询 |
| `web_assets.rs` | 嵌入式前端文件（`rust-embed`） |

---

## 4. 扫描引擎（engine.rs）

### 4.1 探测协议

Agent 对每个目标 IP 并发发送多种类型的探测包，通过任意一种探测的响应即可判定目标存活：

| 探测类型 | 说明 | 存活判定 |
|----------|------|----------|
| **TCP SYN** | 向端口 22/80/443 发送 SYN 包 | 收到 SYN-ACK，且 ACK 序号满足 cookie 验证 |
| **ICMP Echo** | 发送 ICMPv4/ICMPv6 Echo Request | 收到 Echo Reply，identifier/sequence 匹配 |
| **UDP/53** | 发送 DNS 查询包（google.com AAAA） | 收到 ICMP Port Unreachable（反向证明主机存活） |
| **UDP/443** | 发送 UDP 探测包至 443 端口 | 收到 ICMP Port Unreachable |
| **SSH Banner** | TCP 连接后读取 SSH Banner（可选 fallback） | 读到以 `SSH-` 开头的 Banner |

**存活原因优先级**（priority 越高越优先记录）：

```
ssh_banner (4) > tcp_syn (3) > icmp (2) > udp (1)
```

### 4.2 Stateless Cookie 机制

为避免维护大量连接状态，引擎采用**无状态 Cookie 验证**：

```
tcp_cookie = hash(COOKIE_SALT ‖ nonce ‖ ip) & 0xFFFF_FFFF

发送时：
  TCP SYN 的 Sequence Number = tcp_cookie

收到 SYN-ACK 时验证：
  received_ack_number == tcp_cookie.wrapping_add(1)  ✓
```

ICMP 的 identifier/sequence 字段、UDP 的源端口均从同一 cookie 派生，确保无状态验证的一致性。

### 4.3 多线程并发包发送

```
                  ┌──────────────────────────────┐
                  │    run_task_loop              │
                  │  (拉取任务 → 切分 chunk)      │
                  └──────────────┬───────────────┘
                                 │ 每 chunk 最多 8192 个目标
                  ┌──────────────▼───────────────┐
                  │    burst sender 线程池        │
                  │  (默认 = CPU 核心数，最多 32) │
                  │  IPv4 TCP/UDP/ICMP sender     │
                  │  IPv6 TCP/UDP/ICMP sender     │
                  └──────────────────────────────┘
```

- 每个 sender 线程对应独立的原始传输通道（`pnet::transport_channel`，16 MB 缓冲区）；
- 发送速率由 `GRAVITY_BURST_SENDER_THREADS` 控制，默认使用 CPU 核心数（上限 32）；
- 发包后等待"结果稳定"（`result_settle_idle_ms` 内无新响应）再提交，避免丢失末尾响应。

### 4.4 自适应端口优先级

当启用 `GRAVITY_ENABLE_APP_CONNECT_FALLBACK` 时，引擎会基于历史响应率对每个组织（ASN）动态调整探测端口顺序：

```rust
fn score(&self, port: u16) -> f64 {
    let (hits, attempts) = ...; // 来自 OrgProbeStats
    (hits + 1.0) / (attempts + 3.0)  // Laplace 平滑
}
```

### 4.5 IPv6 支持

- IPv4 和 IPv6 使用独立的 `PacketSenders`（分别持有 TCP/UDP/ICMP 传输通道）；
- 启动时自动检测出站接口：优先选择全球单播地址（`2000::/3`），次选 ULA 地址；
- 支持通过 `--source-ip` 手动指定出口 IP。

---

## 5. HTTP API（api.rs）

### 5.1 认证机制

所有需要认证的接口均采用 HTTP Basic Auth。支持三类凭据：

| 类型 | 说明 |
|------|------|
| 管理员 | 启动时通过 `--username` / `--password` 指定 |
| 内置实时账号 | `realtime` / `realtime`（固定，供内置 Agent 使用） |
| 普通用户 | 通过 `--user alice:pass1` 在启动时批量注册 |

管理员与普通用户的区别：

| 权限 | Admin | Regular |
|------|-------|---------|
| 批次提交上传大小上限 | 10 GB | 500 MB |
| 任务优先级 | 100 | 1 |
| 查看所有批次 | ✅ | ❌（只能看自己提交的） |

### 5.2 主要接口

#### 批次管理

| 方法 | 路径 | 说明 |
|------|------|------|
| `POST` | `/api/upload` | 上传目标地址列表，创建扫描批次（支持多部分表单） |
| `GET` | `/api/batches` | 查询所有批次状态（含进度、命中数、端口配置等） |
| `DELETE` | `/api/batches/:id` | 删除批次（同时删除 SQLite 结果库文件） |
| `POST` | `/api/batches/:id/stop` | 停止正在运行的批次 |

#### 任务调度（Agent 使用）

| 方法 | 路径 | 说明 |
|------|------|------|
| `POST` | `/api/get-task` | Agent 拉取下一批扫描任务（支持范围目标和离散目标） |
| `POST` | `/api/submit-result` | Agent 提交扫描结果（异步写入 result_spool） |

#### 结果查询

| 方法 | 路径 | 说明 |
|------|------|------|
| `GET` | `/api/results/:batch_id` | 查询批次扫描结果（支持分页） |
| `GET` | `/api/results/:batch_id/export` | 导出批次结果为 CSV 文件 |

#### Agent 心跳

| 方法 | 路径 | 说明 |
|------|------|------|
| `POST` | `/api/heartbeat` | Agent 汇报 CPU/内存/PPS 等运行状态 |
| `GET` | `/api/agents` | 查看所有在线 Agent（PPS、系统状态） |

#### 系统信息

| 方法 | 路径 | 说明 |
|------|------|------|
| `GET` | `/api/status` | 系统状态（Agent 数量、批次统计、结果队列水位） |
| `GET` | `/` | Web UI 入口 |

### 5.3 目标地址上传格式

`POST /api/upload` 接受以下目标格式（每行一条，支持混合）：

```
1.2.3.4                      # 单 IPv4 地址
2001:db8::1                  # 单 IPv6 地址
10.0.0.1-10.0.0.255          # IPv4 范围
2001:db8::1-2001:db8::ffff   # IPv6 范围
192.168.0.0/24               # IPv4 CIDR
2001:db8::/48                # IPv6 CIDR
# 注释行（以 # 开头）
```

支持的扫描配置参数（表单字段）：

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `batch_name` | 批次名称 | 自动生成 |
| `ports` | 自定义扫描端口（逗号或换行分隔，支持范围，最多 64 个） | 空（仅默认端口） |
| `icmp` | 是否启用 ICMP 探测 | `false` |
| `parallel_probes` | 是否并发发送所有探测类型 | `false` |

---

## 6. 数据模型（models.rs）

### 6.1 批次（Batch）

```rust
pub struct Batch {
    pub id: String,              // UUID
    pub name: String,
    pub status: BatchStatus,     // Running | Completed | Stopped | Failed
    pub total_targets: i64,
    pub scanned_targets: i64,
    pub alive_targets: i64,
    pub created_at: NaiveDateTime,
    pub submitted_by: String,
    pub priority: i64,
    pub scan_ports: Option<String>,    // CSV 格式端口列表
    pub scan_icmp: bool,
    pub scan_parallel_probes: bool,
    pub pending_tasks: i64,
    pub leased_tasks: i64,
}
```

### 6.2 扫描结果（ScanResult）

```rust
pub struct ScanResult {
    pub id: i64,
    pub batch_id: String,
    pub agent_id: String,
    pub ip: String,
    pub port: u16,
    pub latency_ms: i64,
    pub alive_reason: String,    // "tcp_syn" | "icmp" | "udp" | "ssh_banner"
    pub org: String,             // 组织归属（启用 org_lookup 时填充）
    pub created_at: NaiveDateTime,
}
```

### 6.3 Agent 心跳（AgentHeartbeat）

```rust
pub struct AgentHeartbeat {
    pub agent_id: String,
    pub hostname: String,
    pub public_ip: String,
    pub os: String,
    pub cpu_usage: f32,
    pub ram_usage: f32,
    pub pps: u64,          // 当前每秒发包数
    pub last_seen: i64,    // Unix 时间戳
}
```

---

## 7. 数据库层（db.rs）

### 7.1 双库设计

| 数据库 | 用途 | 位置 |
|--------|------|------|
| **PostgreSQL 主库** | 批次元数据、任务调度、result_spool 缓冲 | `postgres://gravity:gravity@127.0.0.1:5432/gravity_scanner` |
| **批次 SQLite 库** | 每批次的扫描结果明细（独立文件，便于归档） | `data/batch_<id>.db` |

### 7.2 PostgreSQL 主库核心表

```sql
-- 批次元数据
batches (
    id, name, status, total_targets, scanned_targets, alive_targets,
    created_at, submitted_by, priority, scan_ports, scan_icmp, scan_parallel_probes
)

-- 任务调度（IPv4 范围分段）
tasks_v4 (
    id, batch_id, start_ip, end_ip, leased_by, leased_at, status
)

-- 任务调度（IPv6 范围分段，使用 32 位十六进制游标）
tasks_v6 (
    id, batch_id, start_ip, end_ip, cursor, leased_by, leased_at, status
)

-- 离散目标任务
tasks_single (
    id, batch_id, targets_json, leased_by, leased_at, status
)

-- 结果写入缓冲（先落地，由后台 worker 批量刷写到 SQLite）
result_spool (
    id, batch_id, agent_id, task_id, payload_json, leased_by, lease_expires_at, status
)
```

### 7.3 批次 SQLite 结果表

```sql
scan_results (
    id, batch_id, agent_id, ip, port, latency_ms,
    alive_reason, org, created_at
)
```

### 7.4 Result Spool 设计

为避免 Agent 提交结果时直接写 SQLite 造成锁竞争，引入了**双阶段写入**：

```
Agent 提交结果
    │
    ▼
result_spool 表（PostgreSQL，高并发友好）
    │  每 500ms 轮询一次
    ▼
Result Worker（后台 Tokio 任务，N 个并行）
    │  批量租约 → ACK 任务 → 批量写入 SQLite → 释放租约
    ▼
batch_<id>.db / scan_results 表
    │
    ▼
reconcile_alive_targets（更新 batches 表 alive_targets 计数）
```

关键参数：

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `GRAVITY_RESULT_QUEUE_SIZE` | 16,384 | 结果通知队列容量 |
| `GRAVITY_RESULT_SPOOL_LEASE_BATCH` | 128 | 每次租约处理的条数 |
| `GRAVITY_RESULT_SPOOL_POLL_MS` | 500 ms | Worker 轮询间隔 |
| `GRAVITY_RESULT_SPOOL_LEASE_SECONDS` | 300 s | 租约超时（用于故障重试） |

### 7.5 IPv6 游标机制

IPv6 任务以 **32 字符十六进制字符串**存储起止地址（完整 128 位），任务拉取时使用游标分批推进：

```
任务范围：[start_hex, end_hex]
游标初始 = start_hex
每次拉取返回游标所指向的地址段（最多 agent_pull_max_targets 个）
游标推进到下一位置，直到到达 end_hex 或哨兵值 "zzzz...zzzz"
```

---

## 8. 应用状态与认证（state.rs）

### 8.1 AppState 结构

```rust
pub struct AppState {
    pub db: Database,
    pub agents: DashMap<String, AgentHeartbeat>,   // 在线 Agent 注册表
    pub preferred_batches: DashMap<String, String>, // Agent 上次服务的批次（调度提示）
    pub result_sender: mpsc::Sender<String>,        // 结果写入通知通道
    pub result_queue_capacity: usize,
    pub org_lookup: Option<OrgLookup>,
    pub admin_username: String,
    pub admin_password: String,
    pub regular_users: HashMap<String, String>,
}
```

### 8.2 Result Worker 并行写入

Master 启动时按 CPU 核心数启动 N 个 Result Worker，每个 Worker 独立从 `result_spool` 租约一批记录，完成：
1. `ack_lease`：确认 Agent 任务已完成；
2. `save_results_batch`：批量写入 SQLite；
3. `complete_result_spool_batch`：释放租约；
4. `reconcile_alive_targets`：更新存活计数；
5. `check_completions`：检查批次是否完成。

---

## 9. 部署与启动

### 9.1 前置依赖

- Rust 工具链（stable，推荐 1.75+）
- PostgreSQL 数据库
- Root 权限（原始套接字需要 `CAP_NET_RAW`）

### 9.2 编译

```bash
cd gravity-scanner
cargo build --release
```

### 9.3 启动 Master（含内置 Agent）

```bash
# 基本启动（内置 Agent 自动随 Master 启动）
sudo ./target/release/gravity-scanner master \
  --bind 0.0.0.0:3000 \
  --db-url postgres://gravity:gravity@127.0.0.1:5432/gravity_scanner

# 添加认证和普通用户
sudo ./target/release/gravity-scanner master \
  --username admin \
  --password mypassword \
  --user alice:pass1 \
  --user bob:pass2

# 仅运行 Master HTTP 服务（不启动内置 Agent）
sudo ./target/release/gravity-scanner master --no-agent

# 手动指定出口 IP（避免多网卡自动检测错误）
sudo ./target/release/gravity-scanner master \
  --source-ip 203.0.113.1
```

### 9.4 启动独立 Agent

```bash
sudo ./target/release/gravity-scanner agent \
  --server http://master-host:3000 \
  --concurrency 100
```

### 9.5 数据库初始化

`gravity-scanner` 启动时会自动运行 `sqlx` migration，无需手动建表。需提前创建数据库：

```sql
CREATE DATABASE gravity_scanner;
CREATE USER gravity WITH PASSWORD 'gravity';
GRANT ALL PRIVILEGES ON DATABASE gravity_scanner TO gravity;
```

---

## 10. 环境变量调优参数

### 扫描引擎

| 变量 | 默认值 | 范围 | 说明 |
|------|--------|------|------|
| `GRAVITY_SCAN_TIMEOUT_MS` | 900 | 100–10,000 | 单目标扫描超时（毫秒） |
| `GRAVITY_RESULT_SETTLE_IDLE_MS` | 120 | 50–5,000 | 结果稳定等待时间（毫秒） |
| `GRAVITY_BURST_SENDER_THREADS` | CPU 核心数 | 1–32 | 并发发包线程数 |
| `GRAVITY_AGENT_PULL_MAX_TARGETS` | 200,000 | 1–200,000 | 每次从 Master 拉取的最大目标数 |
| `GRAVITY_EXECUTION_TARGET_CHUNK_SIZE` | 8,192 | 64–65,536 | 每轮发包的目标块大小 |
| `GRAVITY_SHUFFLE_TARGETS` | false | — | 是否随机打散目标顺序 |
| `GRAVITY_ENABLE_APP_CONNECT_FALLBACK` | false | — | 是否启用 TCP 应用层连接回退（SSH Banner 读取） |
| `GRAVITY_ENABLE_ORG_LOOKUP` | false | — | 是否在 Agent 端启用组织归属查询 |

### API 层

| 变量 | 默认值 | 范围 | 说明 |
|------|--------|------|------|
| `GRAVITY_AGENT_LEASE_MAX_TARGETS` | 200,000 | 1–200,000 | Agent 单次拉取任务的目标上限 |
| `GRAVITY_UPLOAD_ENQUEUE_CHUNK_SIZE` | 16,384 | 1–65,536 | 上传时分批入队的行数 |
| `GRAVITY_INLINE_EXPAND_MAX_HOSTS` | 16,777,216 | — | 单次 CIDR 展开的最大主机数 |
| `GRAVITY_RESULT_QUEUE_LOW_WATERMARK` | 2,048 | — | 结果队列低水位（触发背压） |

### 数据库层

| 变量 | 默认值 | 范围 | 说明 |
|------|--------|------|------|
| `GRAVITY_DB_WRITE_CHUNK_SIZE` | 4,600 | 64–4,600 | SQLite 批量写入每批行数（受 SQLITE_MAX_VARIABLE_NUMBER 限制） |
| `GRAVITY_BATCH_DB_DIR` | `/home/mlnba4090/final/data` | — | 批次 SQLite 文件存储目录 |
| `GRAVITY_SAVE_RESULT_ORG` | false | — | 是否将组织归属写入扫描结果 |
| `GRAVITY_RESULT_QUEUE_SIZE` | 16,384 | 1,024–131,072 | 结果写入通知队列容量 |
| `GRAVITY_RESULT_SPOOL_LEASE_BATCH` | 128 | 1–2,048 | Result Worker 每次租约条数 |
| `GRAVITY_RESULT_SPOOL_POLL_MS` | 500 | 100–10,000 | Result Worker 轮询间隔（毫秒） |
| `GRAVITY_RESULT_SPOOL_LEASE_SECONDS` | 300 | 30+ | 租约超时秒数（用于故障重试） |

---

## 11. 性能设计要点

### 11.1 原始套接字 vs 高层连接

`gravity-scanner` 使用 `pnet` 库直接操作第四层原始传输通道，绕过操作系统的 TCP 连接状态机：

- **优点**：发包速率极高，单机可达数十万 PPS；无需为每个目标建立完整 TCP 连接。
- **代价**：需要 root 权限；需要自行实现响应匹配与验证（Stateless Cookie）。

### 11.2 DashMap 无锁并发

Agent 端使用 `dashmap::DashMap`（分片无锁哈希表）存储 pending 目标和已发现结果，避免全局锁竞争：

```
pending_v4: DashMap<Ipv4Addr, Arc<PendingTargetV4>>
pending_v6: DashMap<Ipv6Addr, Arc<PendingTargetV6>>
found_targets: DashMap<(String, u16), FoundObservation>
```

### 11.3 Result Spool 避免 SQLite 锁争用

SQLite 写并发能力有限。Result Spool 机制将 Agent 提交结果的写入操作解耦为：
- 高并发写入 PostgreSQL 的 `result_spool`（行级锁，无阻塞）；
- 后台 Worker 按批租约 → 顺序写入 SQLite（最大化吞吐，避免并发写锁）。

### 11.4 内存预分配

关键数据结构在创建时按预期容量预分配，避免频繁 rehash：

```rust
pending_v4: DashMap::with_capacity(tuning.agent_pull_max_targets.max(20_000))
pending_v6: DashMap::with_capacity(tuning.agent_pull_max_targets.max(20_000))
found_targets: DashMap::with_capacity((tuning.agent_pull_max_targets / 8).max(5_000))
```

---

## 12. 安全设计

### 12.1 Stateless Cookie 防伪造

响应验证基于哈希 Cookie，即使攻击者向扫描器源端口发送伪造 SYN-ACK，若其 ACK 序号不满足 `cookie.wrapping_add(1)` 的验证，将被丢弃，防止将无关流量误计为扫描命中。

### 12.2 HTTP Basic Auth

所有批次提交和结果查询接口均需认证。Admin 和 Regular 用户的权限有明确分级，普通用户无法查看其他用户的批次。

### 12.3 IPv4 特殊地址过滤

上传全段 IPv4（0.0.0.0/0）时，系统自动从扫描范围中排除 IANA 保留地址（私有地址、回环地址、多播地址等），配置文件来自 `config/ipv4_special_use_prefixes.txt`，编译时静态嵌入。

### 12.4 端口数量限制

自定义扫描端口最多允许 **64 个**（`MAX_CUSTOM_SCAN_PORTS`），防止 API 被滥用提交超量端口。

---

## 13. 与上层平台的集成

Python Agent 层通过 HTTP API 与 `gravity-scanner` 集成，关键调用链为：

```python
# agent/sixgraph.py / sixforest.py 等算法适配层生成候选地址后
# agent/agent.py 中的工具函数调用：

# 1. 创建扫描批次
POST http://127.0.0.1:3000/api/upload
Authorization: Basic cmVhbHRpbWU6cmVhbHRpbWU=  # realtime:realtime
Content-Type: multipart/form-data
  file=<目标地址列表>
  batch_name=<批次名>
  ports=22,80,443

# 2. 轮询批次状态
GET http://127.0.0.1:3000/api/batches

# 3. 等待完成后导出结果
GET http://127.0.0.1:3000/api/results/<batch_id>/export
```

---

## 14. 已知限制与边界条件

| 限制 | 说明 |
|------|------|
| **需要 root** | 原始套接字发包需要 root 权限或 `CAP_NET_RAW` |
| **单 Master** | 当前设计为单 Master，不支持多 Master 水平扩展 |
| **SQLite 并发写** | 多 Agent 高速提交时 SQLite 可能成为瓶颈（已通过 result_spool 缓解） |
| **IPv6 全段扫描不支持** | IPv6 地址空间 2¹²⁸，无法全段枚举，需配合上层算法生成目标 |
| **自定义端口上限** | 每个批次最多 64 个自定义端口 |
| **最大拉取量** | 单次 Agent 拉取最多 200,000 个目标（可调但有硬上限） |
| **无 TLS** | Master HTTP 服务默认不启用 TLS，生产部署建议在前面加反向代理 |
| **批次结果库路径硬编码** | 默认数据目录为 `/home/mlnba4090/final/data`，可通过 `GRAVITY_BATCH_DB_DIR` 覆盖 |

---

*本文档对应 gravity-scanner v1.3.0，基于 `src/` 目录源码生成。*
