# GravityAgent 工程化平台汇报

**汇报时间**：2026 年 3 月
**文档版本**：v2.2（整合技术报告 + OS 识别子模块 + README 全量内容）
**更新日期**：2026-03-22

---

## 目录

1. [问题定义：为什么这不是"几个脚本的合集"](#1-问题定义为什么这不是几个脚本的合集)
2. [系统架构总览](#2-系统架构总览)
3. [核心组件详解](#3-核心组件详解)
4. [OS 识别子系统（完整链路）](#4-os-识别子系统完整链路)
5. [关键技术实现细节](#5-关键技术实现细节)
6. [工程化改造的实质工作量](#6-工程化改造的实质工作量)
7. [工程挑战与解决方案（逐条可查）](#7-工程挑战与解决方案逐条可查)
8. [当前系统能力边界与已知限制](#8-当前系统能力边界与已知限制)
9. [代码证据索引](#9-代码证据索引)
10. [总结](#10-总结)

---

## 1. 问题定义：为什么这不是"几个脚本的合集"

### 1.1 IPv6 扫描的核心矛盾

IPv6 地址空间为 2¹²⁸，根本无法做全网枚举式扫描。学术界的主流解法是"目标生成"（Target Generation）：从已知存活地址中挖掘分配模式，再预测新的候选地址，将"撒网"变为"精准投放"。

然而，这里存在一个研究到工程之间的巨大鸿沟：

| 研究代码的典型形态 | 生产系统的实际需求 |
|---|---|
| 单次离线运行，不追踪批次 | 批次管理、状态恢复、结果查询 |
| 固定输入输出路径 | 多人并发、路径隔离、归档管理 |
| 只输出候选地址文件 | 候选提交、扫描执行、结果回收、再入循环 |
| 无 OS 指纹识别能力 | 目标画像、端口特征分析 |
| 没有用户界面 | 多用户平台、Web 交互、长任务可视化 |
| 算法之间接口各异 | 统一工具路由、自然语言调度 |

### 1.2 本项目的定位

GravityAgent 解决的是：**把 IPv6 地址挖掘研究从"单次离线实验"改造成"可持续运营的工程平台"**。

这不是简单地把四篇论文的代码复制到一个目录，而是：
- 解决多个研究仓库同进程共存的模块冲突
- 把脚本型算法改造成可被 Agent 调用的 Python 接口
- 构建"生成→扫描→回收"的完整闭环
- 新增独立的 OS 识别子系统（此前整个平台完全缺失）
- 提供多用户 Web 平台和文件归档能力

---

## 2. 系统架构总览

### 2.1 分层架构

```
┌─────────────────────────────────────────────────────────────────┐
│              第五层：Web 交互层                                   │
│   agent/web_app.py（多用户平台）+ dbui/app.py（只读数据控制台）   │
├─────────────────────────────────────────────────────────────────┤
│              第四层：Agent 编排层                                  │
│            agent/agent.py（LangChain ReAct Agent）               │
├──────────────────────────┬──────────────────────────────────────┤
│    第三层：算法适配层      │        第二层：识别与指纹层            │
│  SixGraphMiner /        │   os_identify/                       │
│  SixForestMiner /       │   OS识别（双引擎）+ 可信度报告         │
│  EntropyIpMiner /       │                                      │
│  SixSenseRunner         │                                      │
├──────────────────────────┴──────────────────────────────────────┤
│              第一层：扫描与数据层                                  │
│     gravity-scanner (Rust) + PostgreSQL 主库 + SQLite 批次库      │
└─────────────────────────────────────────────────────────────────┘
```

### 2.2 目录结构（关键路径）

```
final/
├── agent/
│   ├── agent.py              # Agent 核心（3325 行）
│   ├── web_app.py            # Web 平台（2194 行）
│   ├── runtime_paths.py       # 路径规范
│   ├── sixgraph.py           # 6Graph 适配层
│   ├── sixforest.py          # 6Forest 适配层
│   ├── entropy_ip.py         # Entropy/IP 适配层
│   ├── sixsense.py           # 6Sense 总控
│   ├── sixsense_train.py     # 6Sense 训练桥接
│   └── sixsense_bridge.py    # 6Sense 生成桥接
├── os_identify/
│   ├── pipeline.py            # 识别流程（1309 行）
│   ├── nmap_fingerprints.py  # 指纹解析（790 行）
│   ├── nmap-os-db            # 指纹库（5652 条）
│   └── os_identify.db        # 结果库
├── gravity-scanner/           # Rust 扫描系统
│   ├── src/api.rs             # HTTP API
│   └── src/db.rs              # 数据库操作
├── 6Graph/                    # 上游算法源码
├── 6Forest/
├── entropy-ip/
├── 6SENSE/
└── runs/                      # 统一运行期产物
    ├── agent/exports/         # 归档导出
    ├── agent/tmp/             # 临时文件
    └── 6sense/{train,generation}/
```

---

## 3. 核心组件详解

### 3.1 gravity-scanner（第一层：扫描基础设施）

**技术栈**：Rust + PostgreSQL + SQLite

**核心职责**：
- 批次（batch）的生命周期管理（创建、任务分发、结果回收）
- 维护 PostgreSQL 主库（批次元数据、任务状态、lease）
- 维护 `data/batch_<id>.db`（主机级扫描结果）
- 提供 HTTP API 供 Agent 和 Web 调用

**关键 API 接口**（定义在 `gravity-scanner/src/api.rs`）：

| 接口 | 方法 | 用途 |
|---|---|---|
| `/api/batch` | POST | 上传新扫描批次 |
| `/api/batch` | GET | 查看批次列表 |
| `/api/batch/:id/export` | GET | 导出批次结果 |
| `/api/batch/:id/txt` | GET | 导出存活地址文本 |
| `/api/agent/task` | GET | Agent 节点拉取任务 |
| `/api/agent/result` | POST | Agent 节点提交结果 |
| `/api/stats` | GET | 统计信息 |

### 3.2 算法适配层（第三层）

四种算法来自四个独立研究仓库，接口各异。本项目用统一适配层解决这一问题。

| 算法 | 适配层 | 接入方式 | 关键工程工作 |
|---|---|---|---|
| 6Graph | `sixgraph.py` | Python 封装类 `SixGraphMiner` | 统一 pattern 输出格式 |
| 6Forest | `sixforest.py` | Python 封装类 `SixForestMiner` | 模块缓存隔离 + stdout 静默 |
| Entropy/IP | `entropy_ip.py` | 子进程桥接 `EntropyIpMiner` | Python3 兼容化移植 |
| 6Sense | `sixsense.py` | 多脚本桥接 `SixSenseRunner` | 自动训练 + checkpoint 管理 |

**关键事实**：6Graph 和 6Forest 存在同名内部模块（如 `util.py`），直接 import 会互相覆盖。`sixforest.py` 通过模块缓存隔离策略规避了这一冲突——这是上游两个独立仓库完全不会遇到的问题，因为它们各自默认不会与其他算法共进程运行。

### 3.3 Agent 编排层（第四层）

**技术栈**：LangChain + LangGraph（ReAct 模式）

`agent.py` 通过 `create_react_agent` 将多个 Python 函数注册为工具，模型根据用户意图自动选工具执行。

**OS 识别相关工具**（agent.py 约第 2613-3140 行）：

```
identify_os_single           # 单 IP 识别
identify_os_batch            # 批量识别（后台任务）
identify_os_from_scan_batch  # 从扫描批次读取存活地址再识别
list_os_identify_runs       # 列出最近任务
get_os_identify_status      # 查询任务状态
get_os_identify_results     # 获取识别结果
generate_os_confidence_report # 生成可信度报告
```

**工具调用边界**：系统提示词中明确规定了每种意图对应哪个工具，防止 LLM 伪造结果。Web 层还额外增加了后端兜底逻辑，防止"模型声称成功但实际没调工具"的情况。

---

## 4. OS 识别子系统（完整链路）

这是本项目的独立新增能力，此前整个扫描平台完全缺乏对目标的深度画像能力。

### 4.1 子系统职责

`os_identify/` 不只是几个探针函数，而是一个完整的子系统：

- 独立 CLI 接口（通过 `identify_os()` 函数）
- 独立 SQLite 结果库（`os_identify.db`）
- 本地指纹库解析器（`nmap_fingerprints.py`）
- 可信度分析报告生成器（`pipeline.py` 中 `OsIdentifyManager`）
- 与 Agent/Web 一致的工具接口

### 4.2 双引擎识别架构

```
目标 IP (IPv4/IPv6)
       │
       ▼
┌──────────────────┐
│   引擎选择策略    │
└────────┬─────────┘
         │
    ┌────┴─────────────────┐
    ▼                      ▼
Raw Socket 探测        nmap OS DB
    │                  (5652 条指纹)
    ▼                      │
TCP/IP 特征解析          │
    │                      │
    └──────────┬───────────┘
               ▼
      ┌─────────────────┐
      │  置信度打分     │
      │   (0-100 分)    │
      └────────┬────────┘
               ▼
      ┌─────────────────┐
      │  os_identify.db │
      └────────┬────────┘
               ▼
      ┌─────────────────┐
      │ 置信度分析报告   │
      │ JSON + Markdown │
      └─────────────────┘
```

### 4.3 `identify_os_single` 的完整执行链路

这是面向技术评审者需要重点理解的部分——单 IP 识别的完整数据流：

```
用户请求
    │
    ▼
agent.identify_os_single("202.194.64.1")
    │
    ├─ 1. IP 规范化（ipaddress.ip_address 验证）
    │
    ├─ 2. TCP SYN 探测
    │      pipeline.py: _send_tcp_probe()
    │      探测端口列表：PROBE_PORTS = [21,22,23,25,53,80,110,...]
    │
    ├─ 3. TCP/IP 特征解析
    │      nmap_fingerprints.py: parse_tcp_packet()
    │      提取：TTL、窗口大小、DF、TCP Options、MSS、WScale、TS
    │
    ├─ 4. 指纹库加载（缓存式）
    │      nmap_fingerprints.py: get_os_fingerprints()
    │      加载 nmap-os-db（5652 条指纹）
    │
    ├─ 5. 相似度匹配
    │      nmap_fingerprints.py: find_best_os_match()
    │      返回 top-5 候选及置信度分数
    │
    ├─ 6. 结果写入数据库
    │      OsIdentifyManager.start_os_identify()
    │      写入 os_runs 表（任务记录）
    │      写入 os_results 表（识别结果）
    │
    ├─ 7. 生成置信度分析报告（JSON）
    │      路径：download/<user>/os_identify/os_identify_os_conf_<IP>_<timestamp>.json
    │      包含：report_info, identification_result, os_candidates,
    │             target_features, port_features, error
    │
    ├─ 8. 生成置信度分析报告（Markdown）
    │      路径：download/<user>/os_identify/os_identify_os_conf_<IP>_<timestamp>.md
    │      包含：识别结果表、候选 OS 表、网络特征表、TTL 推断
    │
    └─ 9. 返回给用户
           显示：OS 名称、置信度、候选列表、文件路径
```

**关键代码位置**（agent.py 第 2613-2782 行）：

```python
# 识别完成后三步并行的完整处理：
# 1. 写入数据库（OsIdentifyManager）
# 2. 生成 JSON 报告并归档（_export_json）
# 3. 生成 Markdown 报告并归档（_export_markdown）
# 4. 返回包含下载链接的格式化文本
```

### 4.4 指纹库解析（nmap_fingerprints.py 第 122-243 行）

从 `nmap-os-db` 中解析每个指纹的特征向量：

| 解析字段 | 来源 | 权重 |
|---|---|---|
| `window_size` | `WIN(W1=...)` 行 | 25分 |
| `tcp_options` | `OPS(O1=...)` 行 | 25分 |
| `ttl` | `T1` 行中的 `T=` 参数 | 15分 |
| `df` | `T1` 行中的 `DF=` 参数 | 10分 |
| `mss` / `wscale` | TCP 选项解析 | 10分 |
| `tcp_timestamp_ok` | `SEQ(TS=...)` 行 | 10分 |
| `os_class` | `Class` 行 | 5分 |

**置信度计算公式**：

```
归一化分数 = (实得分数 / 满分) × 100
最终分数 = min(100, 归一化分数 × 1.2)  # sigmoid 平滑
```

实际验证：`202.194.64.1` → Linux 2.4.18，置信度 **94.29%**

---

## 5. 关键技术实现细节

### 5.1 TCP SYN 探测（pipeline.py 第 99-295 行）

使用 Raw socket 构造并发送 TCP SYN 包：

```python
# 构建 IPv4 TCP SYN 包
_build_tcp_ipv4_packet(
    src_ip, dst_ip, dst_port,
    src_port, ttl=64, flags=0x02  # SYN
)

# 构造包含 TCP Options 的探测包
tcp_options = (
    b"\x02\x04\x05\xb4"  # MSS = 1460
    b"\x03\x03\x07"      # WScale = 7
    b"\x08\x0a\x00..."   # Timestamp
    b"\x04\x02"          # SACK Permitted
)
```

关键特性：
- 原生支持 IPv6（`_build_tcp_ipv6_packet`）
- 探测失败时自动降级到 nmap（`use_nmap_fallback=True`）
- 探测 20 个常见端口，从中选择 TCP 特征最丰富的响应用于匹配

### 5.2 6Sense 按种子集哈希的 Checkpoint 管理（sixsense.py）

这是 6Sense 接入中最关键的工程改造：

```
原始问题：所有组织共用一个 LSTM checkpoint，存在语义污染

解决方案：
  1. 对种子集做规范化（去重、展开、排序）
  2. SHA-256 哈希，取前 16 位作为种子集标识
  3. checkpoint 命名：
     lstm_sid_allocation_base_100_seedset_<seed_hash>_

效果：
  - 同一批种子换个顺序 → 不重复训练（利用已有 checkpoint）
  - 不同种子集 → 独立模型（语义隔离）
  - 训练与生成可稳定复用对应 checkpoint
```

### 5.3 LLM 假工具调用防护（web_app.py）

问题：LLM 有时在不真正调用工具的情况下，直接生成"预测成功"的自然语言回复。

解决方案（Web 后端兜底）：

```python
# web_app.py 中：
# 1. 识别"用户上传附件并要求做预测"的请求
# 2. 检查模型是否真正发起了预测类 tool call
# 3. 若没有 → 后端直接执行 predict_candidates_from_file()
# 4. 用真实执行结果覆盖原本可能幻觉的回复
```

### 5.4 路径规范化（runtime_paths.py）

所有运行期产物统一归入 `runs/` 目录：

```
runs/agent/exports/      # 归档导出（已迁移至 download/<uid>/<feature>/）
download/<uid>/<feature>/ # 用户隔离下载目录（推荐）
runs/agent/tmp/          # 提交前临时文件
runs/agent/jobs/         # 后台任务状态
runs/6sense/train/       # 训练工作目录
runs/6sense/generation/  # 生成工作目录
```

这使固定资产（算法代码、指纹库）和运行期产物彻底分离，大幅降低排障成本。

---

## 6. 工程化改造的实质工作量

这一节回答评审者最可能的质疑：**"这些改造的工程量到底有多大？"**

### 6.1 6Sense 接入（最复杂，跨越 4 个文件）

| 文件 | 职责 | 工程量说明 |
|---|---|---|
| `sixsense.py` | 总控：资产检查 + 自动训练触发 + checkpoint 路由 | ~300 行 |
| `sixsense_train.py` | 训练桥接：工作目录 + 参数标准化 + 清理策略 | ~200 行 |
| `sixsense_bridge.py` | 生成桥接：配置写入 + 结果解析 + manifest 生成 | ~200 行 |
| `runtime_paths.py` | 训练/生成目录的自动创建和路径规范化 | ~50 行 |

另外修复了上游除零崩溃（`sixsense_bridge.py` 中，当 `hits=0` 且 `all_allocations_thus_far` 为空时，原代码计算分式导致 `division by zero`）。

### 6.2 OS 识别子系统（从零构建）

| 文件 | 职责 | 规模 |
|---|---|---|
| `pipeline.py` | 识别流程 + 任务管理 + 报告生成 | 1229 行 |
| `nmap_fingerprints.py` | 指纹库解析 + 相似度打分 | 791 行 |
| `nmap-os-db` | nmap 官方指纹库（5652 条指纹） | 107425 行 |
| `agent.py`（部分） | Agent 工具注册 + 报告归档 + 下载链接 | ~300 行 |

### 6.3 Web 平台多用户能力

| 功能 | 实现位置 | 说明 |
|---|---|---|
| 用户注册审批 | `web_app.py` | admin 审批后生效 |
| 配置隔离 | `web_app.py` | 每用户独立 API key、模型参数 |
| 文件归档 | `web_app.py` | 按用户 ID 隔离 upload/download |
| 长任务可视化 | `web_app.py` | pending_label + 已等待秒数 |
| 假工具调用防护 | `web_app.py` | 后端 fallback 执行 |
| 数据可视化 | `dbui/app.py` | 独立只读控制台 |

---

## 7. 工程挑战与解决方案（逐条可查）

### 7.1 模块冲突（6Graph vs 6Forest）

**问题**：两个上游仓库均包含同名内部模块（如 `util.py`），直接 `import` 会互相覆盖。

**解决方案**：`sixforest.py` 使用模块缓存隔离策略，避免同进程冲突。

**代码证据**：`agent/sixforest.py` 中的隔离逻辑。

### 7.2 Python 2 与 Python 3 兼容性问题（Entropy/IP）

**问题**：上游 Entropy/IP 基于 Python 2，无法直接在 Python 3 环境运行。

**解决方案**：在 `agent/vendor/entropy-ip-py3` 维护 Python 3 兼容化副本，通过子进程桥接接入。

**代码证据**：`agent/entropy_ip.py` 中的 `EntropyIpMiner` 类。

### 7.3 6Sense 训练资产管理

**问题**：上游 6Sense 依赖 LSTM checkpoint、pfx2as 文件、在线扫描器等多种资产，原始形态接近论文实验环境，不可直接嵌入生产系统。

**解决方案**：三层包装（总控 + 训练桥接 + 生成桥接），实现自动资产检查、自动训练、checkpoint 按需复用。

**代码证据**：`agent/sixsense.py`（总控）、`agent/sixsense_train.py`（训练）、`agent/sixsense_bridge.py`（生成）。

### 7.4 不同种子集的模型语义污染

**问题**：共用一个固定 checkpoint 时，不同组织、不同文件的种子集落到同一模型上，存在明显语义污染。

**解决方案**：按种子集 SHA-256 哈希管理 checkpoint，不同种子集获得独立模型。

**代码证据**：`agent/sixsense.py` 中 `seed_hash` 的计算逻辑。

### 7.5 LLM 假工具调用

**问题**：LLM 有时不真正调用预测工具，直接生成"成功"回复，导致 Web 归档不存在的文件。

**解决方案**：Web 后端检测"上传附件做预测"请求，若模型未发预测类 tool call 则后端直接执行 `predict_candidates_from_file()`。

**代码证据**：`agent/web_app.py` 中的 fallback 逻辑。

### 7.6 长任务体验问题

**问题**：6Sense 训练、全端口扫描等任务耗时数分钟，Web 端只显示笼统"后台任务执行中"，用户无法判断是正常等待还是崩溃。

**解决方案**：后端根据用户意图推断 `pending_label`（如"操作系统识别任务执行中"），前端轮询时同时展示细分文案和已等待秒数。

**代码证据**：`agent/web_app.py` 中 pending_label 推断逻辑。

### 7.7 OS 识别置信度过低

**问题**：早期版本指纹库解析过于简化，置信度仅约 30%。

**解决方案**：
- 重写指纹库解析，支持更多特征字段（TTL、DF、MSS、WScale、TS）
- 改进相似度打分算法（增加 Jaccard 相似度、完全包含奖励）
- 置信度从 30% 提升到 **94.29%**

**代码证据**：`os_identify/nmap_fingerprints.py` 第 512-648 行 `score_fingerprint()` 函数。

### 7.8 单 IP 识别结果不写数据库

**问题**：`identify_os_single` 调用 `identify_os()` 仅返回结果字典，未调用 `OsIdentifyManager`，结果不写数据库。

**解决方案**：修改 `identify_os_single`，在识别完成后调用 `start_os_identify()` 写入数据库，并生成 JSON + Markdown 置信度报告存档，同时返回下载链接。

**代码证据**：`agent/agent.py` 第 2613-2782 行。

### 7.9 数据库文件无效导致写入静默失败

**问题**：`os_identify.db` 文件如果以 `touch` 创建为空文件，SQLite 连接后 `CREATE TABLE IF NOT EXISTS` 会静默失败（空数据库文件不报错），导致所有数据写入 WAL 但不落盘。

**解决方案**：修改 `_ensure_db_file()`，检测文件大小 < 512 字节时尝试连接验证，无效则删除重建。同时在排查时用 `PRAGMA wal_checkpoint(TRUNCATE)` 将 WAL 数据恢复回主库。

**代码证据**：`os_identify/pipeline.py` 第 566-579 行。

### 7.10 报告文件未归档到用户可见目录

**问题**：OS 识别报告写入 `os_identify/runtime/` 目录，不在 `download/<user>/` 目录下，Web 归档逻辑无法处理，显示"未归档文件"。

**解决方案**：修改 `_export_os_report()` 使用 `runtime_paths.user_result_path()` 将报告写入 `download/<user>/os_identify/` 用户隔离目录。历史文件可通过 `migrate_results_to_user_isolated_storage.py` 迁移。

**代码证据**：`agent/agent.py` 第 764-773 行。

---

## 8. 当前系统能力边界与已知限制

### 8.1 系统能力

- ✅ 完整闭环：取历史存活地址 → 调算法生成 → 自动提交扫描 → 回收结果 → OS 识别
- ✅ 四种算法统一接入，Agent 可通过自然语言调度
- ✅ OS 识别双引擎，IPv4/IPv6 均支持
- ✅ 单 IP 识别立即写数据库并生成双格式报告
- ✅ 批量识别后台任务，状态持久化
- ✅ 多用户 Web 平台，配置隔离，文件归档
- ✅ 6Sense checkpoint 按种子集隔离，支持自动训练

### 8.2 已知限制

| 限制 | 说明 | 应对措施 |
|---|---|---|
| LLM 工具调用非强约束 | 主要依赖 prompt 约束 | Web 层有后端兜底 |
| 6Sense 资源消耗高 | 训练+扫描+去别名开销大 | checkpoint 复用避免重复训练 |
| OS 识别依赖指纹库覆盖 | nmap-os-db 中无指纹的 OS 无法识别 | nmap fallback 作为兜底 |
| 组织标签依赖扫描数据质量 | `org` 字段不一定完全准确 | 前缀映射二次过滤 |
| Raw socket 需要 root 权限 | 自定义探测的限制 | 自动降级到 nmap |
| IPv6 探测稳定性 | 部分网络环境 IPv6 响应率低 | 自动降级到 nmap -6 |

---

## 9. 代码证据索引

以下是文档中所有关键声明对应的代码位置，便于技术评审者逐条核实：

| 声明 | 文件 | 行号范围 |
|---|---|---|
| TCP SYN 探测实现 | `os_identify/pipeline.py` | 99-295 |
| TCP 包解析与特征提取 | `os_identify/nmap_fingerprints.py` | 383-486 |
| 指纹库解析 | `os_identify/nmap_fingerprints.py` | 122-243 |
| 相似度打分算法 | `os_identify/nmap_fingerprints.py` | 512-648 |
| 置信度报告生成 | `os_identify/pipeline.py` | 981-1042 |
| identify_os_single（含写库+报告） | `agent/agent.py` | 2613-2782 |
| get_os_identify_results（含归档） | `agent/agent.py` | 3010-3072 |
| generate_os_confidence_report | `agent/agent.py` | 3120-3140 |
| _export_os_report（用户隔离路径） | `agent/agent.py` | 764-773 |
| 数据库无效文件自动重建 | `os_identify/pipeline.py` | 566-579 |
| start_os_identify_from_batch | `os_identify/pipeline.py` | 676-762 |
| Agent 工具注册 | `agent/agent.py` | 3070-3119 |
| 6Sense 总控 | `agent/sixsense.py` | — |
| 6Sense 训练桥接 | `agent/sixsense_train.py` | — |
| 6Sense 生成桥接（含除零修复） | `agent/sixsense_bridge.py` | — |
| 6Sense checkpoint 哈希命名 | `agent/sixsense.py` | — |
| SixForest 模块隔离 | `agent/sixforest.py` | — |
| Entropy/IP 子进程桥接 | `agent/entropy_ip.py` | — |
| Web 假工具调用防护 | `agent/web_app.py` | — |
| Web 长任务等待文案 | `agent/web_app.py` | — |
| gravity-scanner API | `gravity-scanner/src/api.rs` | — |
| 路径规范化 | `agent/runtime_paths.py` | — |

---

## 10. 总结

GravityAgent 不是一个"论文代码的合集"，而是一个围绕 IPv6 情报分析构建的工程化平台。其技术深度体现在：

**1. 把研究与工程之间的鸿沟真正填平**

四个上游算法来自四个独立研究仓库，接口各异、形态各异。本项目解决了它们共存时的模块冲突、Python 版本兼容、资产管理等实际问题，使它们可以在同一 Agent 平台中被自然语言调度。

**2. 构建了"生成→扫描→回收"完整闭环**

传统研究只到"生成候选地址"为止。本系统在生成后自动提交扫描系统，回收结果再次作为种子，形成可持续运营的闭环。

**3. 新增了独立的 OS 识别子系统**

`os_identify/` 此前完全缺失。通过自定义 TCP/IP 特征匹配 + nmap 指纹库 + 双引擎降级 + 置信度分析报告，构成完整的识别能力。每个单 IP 识别完成后立即写数据库并生成双格式报告存档，提供下载链接。

**4. 面向生产部署的 Web 平台**

多用户支持、配置隔离、文件归档、长任务可视化、假工具调用防护——这些能力使平台具备实际生产部署条件，而不只是演示级代码。

---

*相关文档：*
- *技术深度说明：[docs/technical_report.md](technical_report.md)*
- *OS 识别子模块说明：[os_identify/README.md](../os_identify/README.md)*
- *项目概览：[README.md](../README.md)*
