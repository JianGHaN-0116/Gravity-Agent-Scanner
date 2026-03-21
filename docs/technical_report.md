# GravityAgent 项目技术报告

更新时间：2026-03-22

## 1. 项目概述

GravityAgent 是一个面向 IPv6 扫描场景的工程化平台。它的目标不是单独复现某一篇地址生成论文，而是把研究型算法、批量扫描系统、操作系统识别、Web 多用户入口和文件归档串成同一套可运行闭环。

当前项目已经形成四类核心能力：

1. 面向扫描结果库的 IPv6 情报查询。
2. 面向组织或种子文件的地址模式挖掘与候选地址生成。
3. 面向目标 IPv6/IPv4 的操作系统识别。
4. 面向真实扫描系统的候选地址提交、结果回收和归档展示。

从工程形态上看，本项目不是一个单体程序，而是由以下子系统协作构成：

1. `gravity-scanner`：底层扫描与结果存储系统。
2. `os_identify/`：操作系统识别子系统。
3. `agent/agent.py`：命令行 Agent，负责把自然语言请求路由到工具。
4. `agent/web_app.py`：Web 多用户平台，负责用户管理、会话、后台任务和文件归档。
5. `agent/sixgraph.py`、`agent/sixforest.py`、`agent/entropy_ip.py`、`agent/sixsense.py`：算法适配与桥接层。
6. `6Graph/`、`6Forest/`、`entropy-ip/`、`6SENSE/`：上游算法代码或其本地副本。

## 2. 总体架构

### 2.1 分层结构

项目当前更适合抽象成五层。

#### 第一层：扫描与数据层

由 `gravity-scanner` 提供批次管理、任务分发、扫描结果落库和结果导出接口。它维护：

1. PostgreSQL 主库：保存批次摘要、任务状态、lease、结果暂存等元数据。
2. 批次结果库 `data/batch_<id>.db`：保存每个批次的主机级结果。

#### 第二层：识别与指纹层

由 `os_identify/` 提供 IPv4/IPv6 操作系统识别能力。它的职责包括：

1. 基于原始 TCP SYN 探测的端口发现。
2. 操作系统指纹识别（自定义匹配算法 + nmap 指纹库）。
3. IPv6 原生支持 + nmap fallback。
4. 任务状态持久化与可恢复执行。
5. 可信度分析报告生成。

#### 第三层：算法适配层

这一层不直接面对用户，而是把不同算法封装成统一的 Python 接口或子进程桥接：

1. `SixGraphMiner`
2. `SixForestMiner`
3. `EntropyIpMiner`
4. `SixSenseRunner`

它们负责把"上游研究代码"转换成"当前系统可以稳定调用的工程模块"。

#### 第四层：Agent 编排层

由 `agent/agent.py` 实现。其职责是：

1. 从扫描系统获取种子地址。
2. 根据用户意图选择查询、预测或 OS 识别工具。
3. 调用算法生成模式或候选地址。
4. 调用 `os_identify` 执行 OS 识别。
5. 将结果保存到统一路径。
6. 自动将候选地址提交回扫描系统。
7. 将批次号、文件路径和结果摘要返回给用户。

#### 第五层：Web 交互层

由 `agent/web_app.py` 实现。其职责是：

1. 用户认证与权限控制。
2. 多用户配置隔离。
3. 附件上传与下载归档。
4. 聊天历史保存。
5. 后台聊天任务调度。
6. 长任务等待文案细分与进度轮询。
7. 将 Agent 输出转换成 Web 可见的文件下载项。

### 2.2 目录结构

项目当前的关键目录如下：

```text
final/
├── README.md
├── docs/
│   ├── technical_report.md
│   └── presentation_report.md
├── master.db                   # 旧版兼容主库
├── data/
│   └── batch_<id>.db
├── dbui/
├── runs/
│   ├── agent/
│   │   ├── exports/
│   │   ├── jobs/
│   │   ├── tmp/
│   │   └── entropy_ip/
│   └── 6sense/
│       ├── train/
│       └── generation/
├── upload/
├── download/
├── agent/
│   ├── agent.py
│   ├── web_app.py
│   ├── runtime_paths.py
│   ├── sixgraph.py
│   ├── sixforest.py
│   ├── entropy_ip.py
│   ├── sixsense.py
│   ├── sixsense_train.py
│   ├── sixsense_bridge.py
│   └── org_ipv6_mapping.json
├── os_identify/
│   ├── pipeline.py              # 核心识别流程（1309 行）
│   ├── nmap_fingerprints.py    # 指纹库解析与匹配（790 行）
│   ├── nmap-os-db              # nmap OS 指纹库副本
│   ├── os_identify.db          # SQLite 结果库
│   └── README.md               # 子模块说明
├── gravity-scanner/
├── 6Graph/
├── 6Forest/
├── entropy-ip/
└── 6SENSE/
```

其中：

1. `6Graph/`、`6Forest/`、`entropy-ip/`、`6SENSE/` 是上游算法代码或其固定资产。
2. `agent/` 是本项目的核心编排与平台层。
3. `os_identify/` 是识别与指纹匹配层。
4. `runs/` 是统一运行期产物目录。
5. `upload/` 和 `download/` 是 Web 用户隔离目录。

## 3. 核心组件说明

### 3.1 gravity-scanner

`gravity-scanner` 是整个系统的基础设施层。它由 Rust 编写，负责批次生命周期和扫描数据落库。

#### 3.1.1 启动入口

主入口在 `gravity-scanner/src/main.rs`。当前默认主库连接串是：

```text
postgres://gravity:gravity@127.0.0.1:5432/gravity_scanner
```

同时程序会确保 `/home/mlnba4090/final/data` 存在，用于保存分批次的 SQLite 结果库。

#### 3.1.2 对外接口

核心 HTTP 接口定义在 `gravity-scanner/src/api.rs`，其中最关键的接口有：

1. `POST /api/batch`：上传新扫描批次。
2. `GET /api/batch`：查看批次列表。
3. `GET /api/batch/:id/export`：导出批次结果。
4. `GET /api/batch/:id/txt`：导出批次存活地址文本。
5. `GET /api/agent/task`：Agent 节点拉取扫描任务。
6. `POST /api/agent/result`：Agent 节点提交扫描结果。
7. `GET /api/stats`：统计信息。

#### 3.1.3 数据模型

主库中的核心表包括：

1. `batches`
2. `scan_tasks`

批次结果库中的核心表包括：

1. `scan_results`
2. `service_observations`

### 3.2 os_identify 识别子系统

`os_identify/` 是操作系统识别子系统，负责对 IPv4/IPv6 地址进行操作系统指纹识别。

#### 3.2.1 目标与职责

它负责以下工作：

1. TCP SYN 探测与端口发现。
2. 操作系统指纹识别（双引擎：自定义算法 + nmap 指纹库）。
3. IPv6 原生支持 + nmap fallback。
4. 结果持久化到 SQLite 数据库。
5. 可信度分析报告生成。

#### 3.2.2 双引擎识别架构

当前 OS 识别采用双引擎设计：

```
┌─────────────────────────────────────────────────────────────┐
│                    OS 识别双引擎架构                          │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│   目标 IP (IPv4/IPv6)                                        │
│          │                                                   │
│          ▼                                                   │
│   ┌─────────────────┐                                        │
│   │  引擎选择策略   │                                        │
│   └─────────────────┘                                        │
│          │                                                   │
│          ├──────────────┬──────────────────────┐           │
│          ▼              ▼                      ▼           │
│   ┌────────────┐  ┌──────────────┐  ┌──────────────┐     │
│   │ Raw Socket │  │ 自定义指纹    │  │ nmap OS DB   │     │
│   │   探测     │──▶│   匹配       │──▶│   (5652条)   │     │
│   └────────────┘  └──────────────┘  └──────────────┘     │
│          │              │                   │             │
│          └──────────────┴───────────────────┘             │
│                         │                                  │
│                         ▼                                  │
│              ┌─────────────────┐                          │
│              │  置信度打分     │                          │
│              │   (0-100分)     │                          │
│              └─────────────────┘                          │
│                         │                                  │
│                         ▼                                  │
│              ┌─────────────────┐                          │
│              │  SQLite 结果库   │                          │
│              │ os_identify.db  │                          │
│              └─────────────────┘                          │
│                         │                                  │
│                         ▼                                  │
│              ┌─────────────────┐                          │
│              │ 可信度分析报告   │                          │
│              │ JSON / Markdown │                          │
│              └─────────────────┘                          │
└─────────────────────────────────────────────────────────────┘
```

#### 3.2.3 指纹库解析

`nmap_fingerprints.py` 负责解析 nmap OS 指纹库，提取以下特征：

| 特征字段 | 说明 | 解析来源 |
|---------|------|---------|
| `window_size` | TCP 窗口大小 | `WIN(W1=...)` 行 |
| `tcp_options` | TCP 选项 | `OPS(O1=...)` 行 |
| `ttl` | 初始 TTL | `T1` 行中的 `T=` 参数 |
| `df` | Don't Fragment | `T1` 行中的 `DF=` 参数 |
| `seq_index` | 序列号增长模式 | `SEQ(OS=...)` 行 |
| `os_class` | OS 分类 | `Class` 行 |

#### 3.2.4 相似度打分算法

自定义打分算法对每个指纹计算 0-100 的置信度分数：

| 维度 | 权重 | 打分规则 |
|------|------|---------|
| Window Size | 25分 | 精确匹配满分，比例匹配按比例 |
| TCP Options | 25分 | Jaccard 相似度，完全包含奖励 |
| TTL | 15分 | 8以内差距满分，16以内高分 |
| DF 标志 | 10分 | 匹配加分，不匹配低惩罚 |
| MSS/WScale | 10分 | 特征匹配 |
| Timestamp | 10分 | TS 选项支持 |
| OS 分类 | 5分 | 特征推断与分类匹配 |

#### 3.2.5 IPv6 支持

IPv6 地址识别面临以下挑战：

1. Raw socket 在部分系统上需要特殊权限
2. IPv6 响应特征可能与 IPv4 不同

当前实现策略：

1. 优先尝试 Raw socket 探测
2. 探测失败时自动降级到 nmap
3. nmap 使用 `-6` 参数指定 IPv6 模式

#### 3.2.6 可信度分析报告

系统自动生成包含以下内容的分析报告：

1. **总体统计**：总目标数、识别数、识别率
2. **置信度分布**：高/中/低置信度占比
3. **OS 分布分析**：各操作系统数量和平均置信度
4. **网络特征分析**：TTL 分布、窗口大小、TCP 选项
5. **低置信度 IP 列表**：识别困难的 IP
6. **改进建议**：基于识别结果给出的建议

### 3.3 Agent 编排层

`agent/agent.py` 是项目的核心控制器。它基于 LangChain + LangGraph 的 ReAct agent 构建，通过工具调用完成查询、导出、挖掘、预测和识别。

#### 3.3.1 LLM 与工具注册

`agent.py` 中通过 `create_react_agent` 将多个 Python 函数注册成工具，再结合系统提示词让模型按意图自动选工具。

当前与识别相关的核心工具包括：

1. `identify_os_single`
2. `identify_os_batch`
3. `identify_os_from_scan_batch`
4. `list_os_identify_runs`
5. `get_os_identify_status`
6. `get_os_identify_results`
7. `generate_os_confidence_report`

当前预测类核心工具包括：

1. `predict_org_candidates_6graph`
2. `predict_org_candidates_6forest`
3. `predict_org_candidates_entropy_ip`
4. `predict_org_candidates_6sense`
5. `predict_candidates_from_file`

系统提示词中已经明确规定：

1. 用户要求"操作系统识别 / OS 指纹"时，调用 `identify_os_single` 或 `identify_os_batch`
2. 用户要求"生成可信度报告"时，调用 `generate_os_confidence_report`
3. 默认预测用 `6Graph`
4. 用户明确指定算法时切换到对应工具
5. 用户直接提供本地种子文件时优先调用 `predict_candidates_from_file`
6. 不允许在未真实调用工具时伪造文件路径或 batch id

#### 3.3.2 基础数据访问

Agent 的数据访问主要包括两类：

1. 从 scanner API 获取批次导出文本。
2. 直接读取本地兼容库与 `data/batch_<id>.db`，必要时回退到 API。

核心函数包括：

1. `_get_alive_ips_in_batch`
2. `_get_alive_ips_by_org`
3. `_get_alive_ips_for_org`

这些函数先尝试拿到扫描结果，再结合 `org_ipv6_mapping.json` 的组织前缀过滤逻辑做二次清洗。

#### 3.3.3 候选地址生成后的自动扫描

预测类工具不会只停留在"生成候选文件"这一步。当前工程实现中，候选文件生成后会自动提交给 `gravity-scanner` 发起新批次扫描。

对应逻辑包括：

1. `_auto_submit_prediction_candidates`
2. `_append_prediction_submit_result`

这意味着本系统对"地址预测"的定义不是离线研究实验，而是"生产式闭环"：生成、提交、追踪、导出全部连通。

### 3.4 Web 平台

`agent/web_app.py` 是多用户版本的交互入口。它在保留 Agent 能力的前提下，增加了平台化功能。

#### 3.4.1 用户与配置

Web 端使用 `agent/users.db` 保存：

1. 用户账户。
2. 待审批注册。
3. 每用户模型配置。
4. 扫描批次归属关系。
5. 聊天历史。

上传目录为：

```text
/home/mlnba4090/final/upload/<uid>/
```

下载目录为：

```text
/home/mlnba4090/final/download/<uid>/
```

下载目录按功能进一步细分：

```text
download/<uid>/
├── os_identify/          # OS 识别报告（JSON/Markdown）
├── candidates/           # 候选地址生成结果
├── patterns/            # 模式挖掘结果
├── alive_ips/           # 存活地址导出
├── batch_results/       # 批次扫描结果
└── service_probe/        # 服务探测结果
```

历史报告文件可通过迁移脚本归档到新目录：

```bash
python migrate_results_to_user_isolated_storage.py [--dry-run]
```

该脚本位于仓库根目录，可将 `os_identify/runtime/` 中的历史报告迁移到 `download/<uid>/os_identify/`。

### 3.5 独立数据可视化 WebUI

`dbui/app.py` 是独立于 `agent/web_app.py` 的只读数据控制台，负责：

1. 自动发现仓库内 SQLite 数据库。
2. 连接 gravity-scanner PostgreSQL 主库。
3. 统一浏览表、字段、样本数据和分布。
4. 执行只读 SQL 查询。

#### 3.4.2 后台聊天任务

Web 不直接同步执行长耗时的对话，而是通过后台 job 方式运行 `_run_chat_job`。这样像 6Sense 训练、候选生成、在线扫描、OS 识别等长任务不会阻塞 HTTP 请求线程。

#### 3.4.3 等待文案细分

当前 Web 端不再只显示笼统的"后台任务执行中"，而是由后端根据用户意图给出细分 `pending_label`，前端轮询时同时展示"已等待 xx 秒"。

当前已覆盖的主要文案包括：

1. `地址生成预测任务执行中`
2. `操作系统识别任务执行中`
3. `模式挖掘任务执行中`
4. `批次扫描提交任务执行中`
5. `扫描结果查询任务执行中`
6. `后台任务执行中`

这项改造直接解决了长任务对话看起来"像卡住了"的问题。

#### 3.4.4 文件归档

当 Agent 回复中包含绝对路径时，Web 会尝试：

1. 等待文件真正落盘。
2. 复制到 `download/<uid>/`。
3. 将回复文本中的原始路径替换成用户可见的归档项。

如果文件不存在或复制失败，就会显示为：

```text
未归档文件(<文件名>)
```

#### 3.4.5 防止假工具调用

当前 Web 端已经加入了后端兜底逻辑：

1. 识别"用户上传附件并要求做预测"的请求。
2. 如果模型没有真正发起预测类 tool call，则后端直接执行 `predict_candidates_from_file`。
3. 使用真实执行结果覆盖原本可能幻觉的自然语言回复。

这项改造的目标是防止出现"模型编造成功结果、Web 又去归档一个根本不存在的文件"的情况。

## 4. 运行路径规范

运行路径统一由 `agent/runtime_paths.py` 管理，目的是把固定资产和运行期产物彻底分开，降低排障成本。

当前关键路径包括：

1. `runs/agent/exports/`：用户可复用的导出文件。
2. `runs/agent/jobs/`：后台任务和 `os_identify` 状态目录。
3. `runs/agent/tmp/`：提交到 scanner 前的临时目标文件。
4. `runs/agent/entropy_ip/mine/<ts>/`：Entropy/IP 的中间产物。
5. `runs/6sense/train/<label>/<ts>/`：6Sense 训练工作目录。
6. `runs/6sense/generation/<label>/<ts>/`：6Sense 生成工作目录。

这一设计避免了把所有算法中间文件直接散落在仓库根目录。

## 5. 算法接入细节

### 5.1 6Graph 接入方式

`agent/sixgraph.py` 中的 `SixGraphMiner` 不是重写 6Graph，而是一个薄适配层。

它主要完成以下工作：

1. 动态把上游 `6Graph` 根目录加入 `sys.path`。
2. 调用上游空间分区和模式发现逻辑。
3. 将上游输出转换成统一的 pattern dict 格式。

统一后的 pattern 结果包含：

1. `pattern_hex32`
2. `pattern_colon`
3. `seed_count`
4. `free_nibbles`
5. `sample_seeds`

因此，对 Agent 来说，6Graph 不再是一个"只能跑脚本的算法仓库"，而是一个"可直接返回结构化结果的挖掘器"。

### 5.2 6Forest 接入方式

`agent/sixforest.py` 的思路与 6Graph 类似，但多做了两件工程化工作：

1. 通过模块缓存隔离避免与 6Graph 的同名模块冲突。
2. 通过 `redirect_stdout` 静默上游噪声输出，避免污染当前系统日志。

这说明当前项目并不是简单地在 `agent.py` 里 import 上游目录，而是已经处理了多个研究仓库共存时的运行时冲突问题。

### 5.3 Entropy/IP 接入方式

Entropy/IP 的上游代码本质上是一套串行脚本流程，不适合直接作为库函数复用。

当前项目的处理方式是：

1. 在 `agent/vendor/entropy-ip-py3` 内维护 Python3 可运行版本。
2. 通过 `EntropyIpMiner` 以子进程调用三个步骤。
3. 将输出回读并解析成统一结果。
4. 为每次运行写出 `manifest.json`。

这属于典型的"脚本型算法工程化接入"。

### 5.4 6Sense 接入方式

6Sense 的接入最复杂，因为它不只是一个静态预测器，而是一整条研究流水线。

#### 5.4.1 上游 6Sense 的原始形态

上游 6Sense 原本依赖多类资产和流程：

1. LSTM checkpoint
2. RouteViews `pfx2as`
3. `scanv6` 在线扫描器
4. `aliasv6` 去别名器
5. 训练与生成脚本

它更接近"论文实验环境"，而不是"可直接嵌入 Agent 的生产模块"。

#### 5.4.2 当前仓库的总控包装

当前仓库用 `agent/sixsense.py` 封装了 `SixSenseRunner`。其职责包括：

1. 检查 6Sense 必需路径。
2. 自动确认或预处理 `pfx2as`。
3. 自动探测可用 Python 环境。
4. 为当前种子集确定 checkpoint。
5. 在缺 checkpoint 时自动训练。
6. 调用生成桥接层发起真正的 6Sense 任务。

#### 5.4.3 按种子集哈希的 checkpoint 机制

这是当前仓库最重要的 6Sense 改造之一。

原先如果整个系统共用一个固定 checkpoint，那么不同组织、不同文件、不同种子分布都落到同一个模型上，存在明显的语义污染问题。当前实现改成：

1. 对种子集做规范化。
2. 规范化步骤包括去重、地址展开、排序。
3. 对规范化结果做 `sha256`。
4. 取前 16 位哈希作为种子集标识。
5. 生成 checkpoint 名：

```text
lstm_sid_allocation_base_100_seedset_<seed_hash>_
```

这样：

1. 同一批种子换个顺序不会重复训练。
2. 不同种子集会得到独立模型。
3. 训练与生成可以稳定复用对应 checkpoint。

#### 5.4.4 训练桥接

`agent/sixsense_train.py` 负责把上游训练逻辑桥接为一个受控脚本。

当前默认训练参数为：

1. `batch size = 3200`
2. `learning rate = 0.001`
3. `LSTM layers = [512, 256]`
4. `dropout = 0.2`
5. `epochs = 50`

训练脚本会：

1. 创建本轮训练工作目录。
2. 准备 `all_ips` 数据集。
3. 为模型目录建立桥接。
4. 调用上游训练逻辑。
5. 输出最终 `all_ips.hdf5`。
6. 清理同目录下其他 checkpoint 文件，只保留最后一版。

#### 5.4.5 生成桥接

`agent/sixsense_bridge.py` 负责：

1. 建立 6Sense 生成工作目录。
2. 写配置文件。
3. 调用上游 `ComparisonModel_online`。
4. 读取候选、去别名和别名结果。
5. 统一输出为当前工程规范下的文件名。

最终会在工作目录下形成：

1. `candidates_6sense_<label>.txt`
2. `dealiased_6sense_<label>.txt`
3. `aliased_6sense_<label>.txt`
4. `scanner.log`
5. `manifest.json`

#### 5.4.6 上游 bug 修复

当前仓库还修复了上游 6Sense 生成逻辑中的一个除零错误。

问题表现为：

1. 某轮生成结果 `hits = 0`
2. `all_allocations_thus_far` 也为空
3. 原始代码仍计算分式
4. 导致 `division by zero`

当前处理方式是：

1. 若当前分母为 0，则把 `diff` 直接置为 `0.0`
2. 使"没有命中"的场景被视为正常结果而不是异常崩溃

这属于对上游研究代码的稳定性修正。

## 6. OS 识别请求的完整时序

下面以"用户要求对一批 IP 做操作系统识别"为例说明。

### 6.1 Web 接收请求

1. 用户通过 Web 发起聊天请求。
2. 请求被保存为后台 job。
3. 后端根据消息内容推断 `pending_label`。
4. 前端进入轮询状态，显示"任务执行中，已等待 xx 秒"。

### 6.2 Agent 判定工具

1. 如果用户明确要求"操作系统识别 / OS 指纹"，则选择 `identify_os_single` 或 `identify_os_batch`。
2. 如果提供了 batch_id，则选择 `identify_os_from_scan_batch`。

### 6.3 os_identify 执行

1. 解析目标集合。
2. 执行 TCP SYN 探测。
3. 解析响应包的 TCP/IP 特征。
4. 与 nmap-os-db 指纹库做相似度匹配。
5. 如果 IPv6 探测失败，自动降级到 nmap。
6. 将结果落盘到 `os_identify.db`。

### 6.4 Agent 汇总结果

1. 整理 OS 名称、置信度、候选列表。
2. 输出文本摘要。
3. 输出归档 JSON 文件路径。

### 6.5 Web 归档与返回

1. Web 等待结果文件出现。
2. 复制到 `download/<uid>/`。
3. 在聊天回复中替换为用户可访问的下载项。

## 7. 与原本仓库代码的差异

这一节的"原本仓库代码"按"上游算法仓库的原始形态"理解，而不是某一次本地 git 提交的逐行 diff。

### 7.1 相对 6Graph 原始仓库

原始形态偏向研究代码和局部脚本。当前项目新增了：

1. Agent 可调用的 Python 封装类。
2. 与扫描系统的对接。
3. 输出格式标准化。
4. 统一运行路径管理。

### 7.2 相对 6Forest 原始仓库

除了 6Graph 已有的工程化改造外，当前项目还增加了：

1. 同名模块冲突规避。
2. 标准输出静默。

这类工作在上游单算法仓库中通常不存在，因为它们默认不会与其他算法共进程运行。

### 7.3 相对 Entropy/IP 原始仓库

原始仓库主要是脚本链。当前项目新增了：

1. Python3 兼容化的 vendored 副本。
2. 结构化桥接层。
3. 统一运行工作目录。
4. `manifest.json`。
5. Agent tool 接口。

### 7.4 相对 6Sense 原始仓库

这是差异最大的一部分。当前项目相对上游新增或修改了：

1. 自动化的 `pfx2as` 处理。
2. 训练和生成的桥接脚本。
3. 可被 Agent 调用的总控包装器。
4. 按种子集哈希的 checkpoint 管理。
5. 训练参数显式化和统一配置。
6. checkpoint 目录清理策略，只保留最终版本。
7. 生成过程除零异常修复。
8. 与在线扫描系统的自动联动。

### 7.5 相对一个纯 Agent 项目

如果把对比对象理解成"只有 LLM agent，没有算法桥接和 scanner 闭环的普通对话系统"，那么当前仓库额外提供了：

1. 扫描数据本地直连。
2. 多算法统一接入。
3. 操作系统识别子系统。
4. 候选地址自动提交扫描。
5. 多用户 Web 平台。
6. 文件隔离和归档。
7. 假 tool call 防护。
8. 长任务等待文案细分与耗时展示。

## 8. 当前系统的工程优势

### 8.1 闭环能力完整

当前仓库已经形成完整闭环：

1. 取历史存活地址作为种子。
2. 调算法挖掘或生成。
3. 自动提交扫描。
4. 再从新批次中回收结果。
5. 对指定目标做 OS 识别。

这比"单次离线预测脚本"更适合持续运营。

### 8.2 路径与产物可排障

`runs/`、`upload/`、`download/` 三类路径分离清晰，便于追踪某次运行的输入、模型、日志和输出。

### 8.3 OS 识别能力已形成独立模块

`os_identify/` 现在已经是一个独立子系统，而不是散落在 Agent 内部的若干探针函数。它有：

1. 独立 CLI（通过 `identify_os` 函数）。
2. 独立 SQLite 结果库。
3. 本地指纹库解析器。
4. 可信度分析报告生成器。
5. 与 Agent/Web 一致的工具接口。

这使得 OS 识别能力可以单独演进、测试和复用。

### 8.4 Web 侧风险收敛

后端 fallback 已经把"模型没调工具却声称成功"的主要风险收敛掉。长任务等待文案和已等待秒数也降低了用户对"页面卡住"的误判。

## 9. 当前已知限制与风险

### 9.1 仍然依赖上游算法代码质量

虽然做了桥接和修复，但各算法核心逻辑仍来自上游研究代码，后续仍可能遇到边界输入、性能和兼容性问题。

### 9.2 LLM 工具调用仍不是强约束

虽然 Web 已对"附件预测请求"做了后端兜底，但非附件场景下仍主要依赖提示词约束工具调用。

### 9.3 6Sense 资源消耗高

6Sense 涉及训练、在线扫描和去别名，资源开销明显高于 6Graph、6Forest 和 Entropy/IP，需要对运行时长和磁盘占用做额外关注。

### 9.4 组织标签质量依赖扫描数据

Agent 的按组织取种子逻辑依赖 `scan_results` 和 `service_observations` 中的 `org` 字段质量，因此需要借助前缀映射做二次过滤，说明原始标签并不总是完全可靠。

### 9.5 OS 识别置信度依赖指纹库覆盖

当前 OS 识别的置信度取决于 nmap-os-db 中是否包含目标 OS 的指纹。对于指纹库中不存在的 OS，识别结果可能不准确。

### 9.6 数据库文件无效导致写入静默失败

**问题**：`os_identify.db` 文件若以 `touch` 创建为空文件，SQLite 连接后 `CREATE TABLE IF NOT EXISTS` 会静默失败——空数据库文件不会报错，导致所有数据写入 WAL 而不落盘，表面看程序正常运行但数据库始终为空。

**现象**：调用 `start_os_identify()` 返回成功，WAL 文件持续增长，但 `os_results` 表始终无数据。

**修复**：在 `_ensure_db_file()` 中检测文件大小 < 512 字节时尝试连接验证，无效则删除重建。同时对已产生的 WAL 用 `PRAGMA wal_checkpoint(TRUNCATE)` 将数据恢复回主库。

**代码证据**：`os_identify/pipeline.py` 第 566-579 行。

### 9.7 报告文件写入路径导致归档失败

**问题**：`_export_os_report()` 将报告写入 `os_identify/runtime/` 目录，不在 Web 归档逻辑的允许范围（`download/`）内，导致文件无法被归档到用户可见目录，始终显示"未归档文件"。

**修复**：修改 `_export_os_report()` 使用 `runtime_paths.user_result_path()` 将报告写入 `download/<user>/os_identify/` 用户隔离目录，同时确保报告通过归档逻辑正确注册。

**代码证据**：`agent/agent.py` 第 764-773 行。

### 9.8 `identify_os_from_scan_batch` 参数名错误

**问题**：`OsIdentifyManager` 中方法定义使用 `batch_id` 参数，但 `agent.py` 调用时传入 `scanner_api` 等参数位置对应错误，导致参数被错误赋值。

**修复**：新增 `start_os_identify_from_batch()` 方法，参数顺序与调用方完全匹配。

**代码证据**：`os_identify/pipeline.py` 第 676-762 行。

## 10. 建议的后续文档化方向

如果继续完善项目文档，下一步建议补齐以下内容：

1. 一张系统架构图。
2. 一张"OS 识别请求"的时序图。
3. 一张 `gravity-scanner` 数据模型关系图。
4. 一份 `os_identify` 指纹匹配样例。
5. 一份按功能维度整理的配置项手册。
6. 一份基于具体 git 提交的代码变更报告。

## 11. 结论

GravityAgent 当前已经不是"几个算法仓库的简单拼接"，而是一个围绕 IPv6 情报分析构建的工程化平台。其核心价值不在于重新发明算法，而在于：

1. 把 6Graph、6Forest、Entropy/IP、6Sense 统一封装为 Agent 可调用能力。
2. 把操作系统识别建设成独立可复用的识别子系统。
3. 把候选地址生成和真实扫描系统联动起来。
4. 把研究代码改造成可运行、可复用、可排障的工程系统。
5. 在 Web 层补齐用户管理、文件归档、后台任务和等待状态可视化。

从当前实现看，最重的工程改造集中在三部分：

1. 6Sense 接入与 checkpoint 管理。
2. `os_identify` 的指纹库解析与双引擎识别能力。
3. Web 侧的防假调用、后台任务与等待状态细分。

这三部分共同决定了系统已经从"演示级论文代码集合"演进成"可持续运行的工程平台"。
