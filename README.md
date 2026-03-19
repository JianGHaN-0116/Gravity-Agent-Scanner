# GravityAgent

更新时间：2026-03-19

一个面向 IPv6 扫描场景的工程化平台：把研究型地址生成算法、批量扫描系统、组织情报查询、多用户 Web 入口和文件归档串成一个闭环。

它不是单独复现某一篇论文，而是把 `6Graph`、`6Forest`、`Entropy/IP`、`6Sense` 和 `gravity-scanner` 接到同一套可运行、可追踪、可落库的工作流里。

## 这项目到底解决什么问题

传统 IPv6 扫描有两个难点：

1. 地址空间极大，不能像 IPv4 那样直接全网枚举。
2. 研究代码通常只负责“生成候选地址”，很少直接解决“如何和真实扫描系统打通、如何追踪批次、如何给多人使用”。

GravityAgent 解决的是第二个问题，并尽量把第一个问题做成可落地系统：

- 从已有扫描结果中提取组织相关的存活 IPv6 地址
- 用多种算法做地址模式挖掘和候选生成
- 自动把候选地址提交给扫描器
- 把扫描结果写回 PostgreSQL 主库与批次级 SQLite 结果库
- 通过命令行或 Web 持续查询、导出、复用

一句话概括：

> 这是一个“IPv6 目标生成 + 扫描执行 + 结果回收 + 多用户交互”的统一平台。

## 核心能力

- 组织情报查询：按组织名查看 ASN、前缀、理论地址空间、历史存活地址
- 操作系统识别：对单个 IPv6、IP 列表或扫描批次存活地址仅做 OS 指纹识别
- 设备识别与服务探测：执行 OS 指纹识别 + 全端口服务探测，支持 Banner/TLS/HTTP/SSH 指纹识别
- 模式挖掘：对组织或种子地址调用 `6Graph`、`6Forest`、`Entropy/IP`
- 候选生成：基于上述算法或 `6Sense` 生成新的 IPv6 候选地址
- 自动扫描闭环：生成结果后自动提交到 `gravity-scanner`
- 批次追踪：查看批次状态、进度、命中数、结果导出
- Web 平台：注册审批、用户隔离、聊天历史、文件上传下载、后台任务
- 命令行 Agent：更适合调试、研究实验、快速联动

## 系统架构

```text
User / Browser / CLI
        |
        v
  agent/web_app.py   agent/agent.py
        |                  |
        +--------+---------+
                 |
                 v
          Agent orchestration
    (tool routing + result formatting)
                 |
     +-----------+------------+-------------+----------------+
     |           |            |             |                |
     v           v            v             v                v
  6Graph      6Forest    Entropy/IP      6Sense      service_identify
     \           |            |             /                |
      +----------+------------+------------+                 |
                             |                               |
                             v                               |
                    candidate IPv6 targets                   |
                             |                               |
                             v                               |
                      gravity-scanner <----------------------+
                             |
      +----------------------+-------------------+-------------------+
      |                      |                   |                   |
      v                      v                   v                   v
  PostgreSQL master     data/batch_<id>.db   agent/users.db      dbui/app.py
  (批次/任务元数据)        (批次结果 SQLite)     (Web 用户数据)       (只读数据控制台)
```

这套结构里最重要的设计不是“接了很多算法”，而是统一了它们的输入输出语义：

- 上游研究代码负责模式挖掘或候选生成
- `agent/` 负责把它们包装成稳定的工程接口
- `gravity-scanner` 负责真实扫描和结果持久化
- Web/CLI 负责交互、权限、归档和展示

## 仓库结构

```text
final/
├── README.md
├── docs/
│   └── technical_report.md        # 更完整的技术说明
├── agent/
│   ├── agent.py                   # 命令行 Agent
│   ├── web_app.py                 # Flask Web 平台
│   ├── runtime_paths.py           # 运行期路径规范
│   ├── sixgraph.py                # 6Graph 适配层
│   ├── sixforest.py               # 6Forest 适配层
│   ├── entropy_ip.py              # Entropy/IP 适配层
│   ├── sixsense.py                # 6Sense 适配层
│   ├── sixsense_bridge.py         # 6Sense 桥接执行逻辑
│   ├── sixsense_train.py          # 6Sense 训练辅助逻辑
│   ├── org_ipv6_mapping.json      # 组织到 ASN/前缀映射
│   └── templates/index.html       # Web 前端
├── service_identify/
│   ├── tool.py                    # OS 指纹识别 + 服务探测主逻辑
│   ├── nmap_fingerprints.py       # 指纹库解析与相似度打分
│   └── README.md                  # 子模块说明
├── gravity-scanner/               # Rust 扫描系统
├── dbui/                          # 独立只读数据可视化 WebUI
├── 6Graph/                        # 6Graph 源码
├── 6Forest/                       # 6Forest 源码
├── entropy-ip/                    # Entropy/IP 源码
├── 6SENSE/                        # 6Sense 代码和静态资产
├── master.db                      # 旧版兼容主库（当前 scanner 主库已改 PostgreSQL）
├── data/                          # 每个批次的结果库
├── runs/                          # 统一运行期产物
├── upload/                        # Web 上传目录
└── download/                      # Web 下载目录
```

## 你应该先理解的 5 个组件

### 1. `gravity-scanner`

底层扫描系统，Rust 编写，负责：

- 批次创建
- 任务分发
- 结果回收
- PostgreSQL 主库 + SQLite 批次库落盘
- 导出文本结果

它是“执行层”，不是“算法层”。

### 2. `agent/agent.py`

命令行 Agent，负责：

- 理解自然语言请求
- 选择合适的算法工具
- 在“仅操作系统识别”和“OS + 全端口服务探测”之间做分流
- 生成候选地址或模式文件
- 自动提交扫描
- 返回文件路径和批次号

它是“编排层”。

### 3. `agent/web_app.py`

多用户 Web 入口，负责：

- 注册、审批、登录
- 每用户模型配置隔离
- 上传下载隔离
- 长任务后台执行
- 长任务等待文案细分（如地址生成预测、操作系统识别、全端口服务探测、定制端口服务探测）
- 聊天历史保存

它是“平台层”。

### 4. `service_identify/`

服务识别子系统，负责：

- IPv6 TCP 端口发现
- OS 指纹识别
- HTTP/TLS/SSH/Banner 服务识别
- 本地 `nmap-service-probes` / `nmap-os-db` 指纹库解析与匹配
- 任务状态文件持久化

它是“识别层”。

### 5. `agent/sixsense.py` 等适配层

这些文件把研究代码封装成统一接口，解决的问题包括：

- 输入格式规范化
- 中间文件目录管理
- 训练/生成路径组织
- 子进程调用与日志归档
- 不同算法输出格式对齐

它们是“研究代码到生产代码之间的胶水层”。

## 支持的算法

### 地址模式挖掘 / 候选生成

- `6Graph`
- `6Forest`
- `Entropy/IP`
- `6Sense`

### 背后的工程差异

- `6Graph` / `6Forest` / `Entropy/IP` 更适合做离线模式分析和候选生成
- `6Sense` 更接近完整的“训练 + 生成 + 在线扫描 + 去别名”流程
- 本项目把它们都统一包装成 Agent 可调用工具

## 数据流是怎么跑起来的

一个典型流程如下：

1. 用户输入“为某组织生成候选 IPv6 地址并扫描”
2. Agent 查询该组织历史存活地址
3. Agent 选择算法，例如 `6Graph` 或 `6Sense`
4. 算法适配层生成模式文件或候选地址文件
5. Agent 自动把候选地址提交给 `gravity-scanner`
6. `gravity-scanner` 创建批次并执行扫描
7. 结果写入 PostgreSQL 主库和 `data/batch_<id>.db`
8. Web 或 CLI 再次查询批次结果并导出存活地址

这意味着“预测”在这里不是纯离线实验，而是可追踪的线上闭环。

## 快速开始

### 1. 基本依赖

- Python `3.9+`
- Rust 工具链（如果需要构建 `gravity-scanner`）
- SQLite
- PostgreSQL
- `curl`

Python 依赖可按下面安装：

```bash
pip install flask httpx langchain-core langchain-openai langgraph numpy networkx scikit-learn
```

如果要跑 `6Sense`，还需要一个可用的 Python 环境满足：

- `tensorflow`
- `pyasn`
- `pytricia`

### 2. 启动 Web 平台

```bash
cd /home/mlnba4090/final/agent
python3 web_app.py
```

默认监听 `0.0.0.0:8080`。

```bash
PORT=9000 python3 web_app.py
```

首次启动会创建管理员账号：

- 用户名：`admin`
- 密码：`admin123`

上线前必须改掉。

### 3. 启动命令行 Agent

```bash
cd /home/mlnba4090/final/agent
python3 agent.py
```

### 4. 构建并运行扫描器

如果需要单独启动扫描器：

```bash
cd /home/mlnba4090/final/gravity-scanner
cargo run --release
```

推荐显式指定 PostgreSQL 主库：

```bash
cargo run --release -- master --db-url postgres://gravity:gravity@127.0.0.1:5432/gravity_scanner
```

批次结果仍会写入仓库根目录下的 `data/`。

### 5. 启动独立数据可视化 WebUI

```bash
cd /home/mlnba4090/final/dbui
python3 app.py
```

默认监听 `0.0.0.0:5055`，用于只读浏览 PostgreSQL 主库、批次 SQLite、`agent/users.db` 等数据。

## 运行期目录约定

这个项目一个很重要的工程约束是：固定资产和运行期产物分离。

### 固定资产

- `6Graph/`
- `6Forest/`
- `entropy-ip/`
- `6SENSE/`

### 运行期产物

- `runs/agent/exports/`：对用户可见的导出结果
- `runs/agent/tmp/`：扫描前临时目标文件
- `runs/agent/entropy_ip/`：Entropy/IP 中间结果
- `runs/6sense/train/`：6Sense 训练目录
- `runs/6sense/generation/`：6Sense 生成目录
- `upload/<uid>/`：用户上传隔离目录
- `download/<uid>/`：用户下载隔离目录

路径规范由 [agent/runtime_paths.py](/home/mlnba4090/final/agent/runtime_paths.py) 统一管理。

## 关键配置

### Web / Agent 配置

常用字段：

- `llm_api_key`
- `llm_base_url`
- `llm_model`
- `scanner_api`
- `proxy_url`
- `enable_proxy`

Web 界面里可以按用户单独配置，保存后会自动重建该用户对应的 Agent。

### 6Sense 配置

`6Sense` 是这个仓库里依赖最重、链路最长的一部分。常用环境变量包括：

- `SIXSENSE_HOME`
- `SIXSENSE_PYTHON`
- `SIXSENSE_CHECKPOINT_DIR`
- `SIXSENSE_LSTM_CHECKPOINT`
- `SIXSENSE_PFX2AS_FILE`
- `SIXSENSE_ALIAS_PREFIX_FILE`
- `SIXSENSE_SCANV6_PATH`
- `SIXSENSE_ALIASV6_PATH`
- `SIXSENSE_TRAIN_EPOCHS`

当前实现支持：

- 自动检查 `tensorflow + pyasn + pytricia` 环境
- 自动将原始 `pfx2as` 预处理为 rounded 格式
- 基于规范化种子集哈希复用 checkpoint
- 缺少模型时自动训练 SID LSTM

## 关于 6Sense 静态资产

`6Sense` 依赖的不只是源码，还包括一些大体积静态文件，例如：

- `routeviews-*.pfx2as`
- rounded 后的 `pfx2as`
- checkpoint
- alias prefix 文件

其中部分大文件不适合直接放进 GitHub 标准仓库。当前仓库中：

- `6SENSE/routeviews-rv6-20260309-1200.pfx2as`
- `6SENSE/routeviews-rv6-20260309-1200.pfx2as.rounded`

已经保留。

但 `6SENSE/aliased-prefixes.txt` 没有提交到当前仓库。如果你要启用 6Sense 的 alias 过滤流程，需要自行准备该文件，并通过默认路径或 `SIXSENSE_ALIAS_PREFIX_FILE` 指向它。(IPv6 Hitlist 已在github开源)

## 常见使用场景

### 场景 1：按组织做模式挖掘

示例：

```text
对 UJN 的存活地址用 6Forest 做模式挖掘
```

适合：

- 看组织地址分配规律
- 先分析模式，再决定是否生成候选地址

### 场景 2：按组织生成候选并自动扫描

示例：

```text
为 CERN 生成 IPv6 候选地址并提交扫描
```

适合：

- 想快速得到新的扫描批次
- 希望把算法输出直接接到执行层

### 场景 3：对本地种子文件直接预测

示例：

```text
用 /path/to/seeds.txt 生成候选地址并扫描
```

适合：

- 研究实验
- 已有私有种子集
- 需要绕过组织映射直接测试算法

### 场景 4：只做操作系统识别

示例：

```text
识别这批 IPv6 的操作系统
```

适合：

- 只关心 OS / 设备类型
- 不希望顺带触发全端口服务探测

### 场景 5：做全端口服务探测

示例：

```text
探测这两个地址的开放服务
```

适合：

- 需要 OS 指纹 + 开放端口 + 应用层服务识别
- 需要全端口扫描和详细服务画像

## 主要接口

Web 常用接口包括：

- `POST /api/auth/login`
- `POST /api/auth/logout`
- `POST /api/register`
- `POST /api/chat`
- `GET /api/chat/history`
- `POST /api/scan/upload`
- `GET /api/scan/status/<batch_id>`
- `GET /api/scan/batches`
- `GET /api/scan/batch/<batch_id>/download`
- `GET /api/admin/pending`
- `GET /api/admin/users`
- `GET /api/admin/chat_logs`

完整实现可见 [agent/web_app.py](/home/mlnba4090/final/agent/web_app.py)。

## 服务识别说明

当前仓库里的服务识别能力由 [service_identify/README.md](/home/mlnba4090/final/service_identify/README.md) 详细说明。它有两个明确模式：

- `OS-only`：仅做操作系统识别
- `Service`：操作系统识别 + 全端口服务探测

在 Agent / Web 对话层也已经同步拆分：

- 用户要求“操作系统识别 / OS 指纹”时，只走 OS 识别
- 用户要求“服务探测 / 开放端口 / banner / 设备识别”时，走 OS + 全端口服务探测

## 为什么这个仓库“技术含量高”

不是因为它堆了很多模型，而是因为它把研究型代码真正工程化了：

- 统一了不同算法的输入输出协议
- 把“生成目标”接成“生成 -> 扫描 -> 回收 -> 导出”的闭环
- 兼容 CLI 与多用户 Web 两种入口
- 对运行期路径、临时文件、训练目录、归档文件做了规范化管理
- 用 PostgreSQL 主库 + SQLite 批次库让扫描结果具备可查询、可重放、可追踪的特性
- 在 `6Sense` 这种高依赖算法上补足了环境探测、自动训练和资产管理

这类工作通常不会出现在论文里，但决定了系统是否真的能跑、能维护、能扩展。

## 适合谁用

- 做 IPv6 地址模式研究的人
- 需要把研究算法接入真实扫描系统的人
- 想做组织级 IPv6 资产发现的人
- 需要多用户、可追踪、可归档 IPv6 扫描平台的人

## 常见问题

### 1. 为什么 Web 能跑，但 6Sense 不能跑

因为 Web 只依赖 Python 基础环境；`6Sense` 还依赖：

- `tensorflow`
- `pyasn`
- `pytricia`
- checkpoint
- `pfx2as` 文件
- `scanv6` / `aliasv6` 二进制

它不是“装上 Python 包就能跑”的轻量模块。

### 2. 为什么查询不到某组织数据

优先检查两件事：

- `agent/org_ipv6_mapping.json` 里是否有该组织
- PostgreSQL 主库和 `data/batch_<id>.db` 里是否已有相关扫描结果

### 3. 为什么生成了候选地址，但结果为空

可能原因包括：

- 生成算法对当前种子集不适配
- 扫描器没有真正运行
- 批次还没完成
- 目标段命中率本来就极低
- 结果库写入失败或尚未导出

## 进一步阅读

- 项目汇报报告：[docs/presentation_report.md](docs/presentation_report.md)
- 技术报告：[docs/technical_report.md](docs/technical_report.md)
- Agent 说明：[agent/README.md](agent/README.md)
- 数据控制台说明：[dbui/README.md](dbui/README.md)
- service_identify 说明：[service_identify/README.md](service_identify/README.md)

## 参考算法与论文

- 6Forest: `An Ensemble Learning-based Approach to Target Generation for Internet-wide IPv6 Scanning`, INFOCOM 2022
- 6Graph: `A graph-theoretic approach to address pattern mining for Internet-wide IPv6 scanning`, Computer Networks 2022
- Entropy/IP: `Uncovering Structure in IPv6 Addresses`, IMC 2016
- 6Sense: `Internet-Wide IPv6 Scanning and its Security Applications.`, USENIX Security 2024

如果你把这个仓库当成“若干论文代码的合集”，会低估它。

更准确的理解是：

> 它是一个把 IPv6 地址挖掘研究成果包装成可运行扫描平台的系统工程仓库。
