# GravityAgent

更新时间：2026-03-22

一个面向 IPv6 扫描场景的工程化平台：把研究型地址生成算法、批量扫描系统、组织情报查询、多用户 Web 入口和文件归档串成一个闭环。

它不是单独复现某一篇论文，而是把 `6Graph`、`6Forest`、`Entropy/IP`、`6Sense` 和 `gravity-scanner` 接到同一套可运行、可追踪、可落库的工作流里。

## 这项目到底解决什么问题

传统 IPv6 扫描有两个难点：

1. 地址空间极大，不能像 IPv4 那样直接全网枚举。
2. 研究代码通常只负责"生成候选地址"，很少直接解决"如何和真实扫描系统打通、如何追踪批次、如何给多人使用"。

GravityAgent 解决的是第二个问题，并尽量把第一个问题做成可落地系统：

- 从已有扫描结果中提取组织相关的存活 IPv6 地址
- 用多种算法做地址模式挖掘和候选生成
- 自动把候选地址提交给扫描器
- 把扫描结果写回 PostgreSQL 主库与批次级 SQLite 结果库
- 通过命令行或 Web 持续查询、导出、复用
- **对目标 IP 进行操作系统识别和可信度分析**

一句话概括：

> 这是一个"IPv6 目标生成 + 扫描执行 + 结果回收 + 多用户交互 + OS 识别"的统一平台。

## 核心能力

- 组织情报查询：按组织名查看 ASN、前缀、理论地址空间、历史存活地址
- **操作系统识别**：对单个或批量 IPv4/IPv6 地址进行 OS 指纹识别，支持可信度分析报告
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
  6Graph      6Forest    Entropy/IP      6Sense      os_identify
     \           |            |             /                |
      +----------+------------+------------+                 |
                             |                               |
                             v                               |
                    candidate IPv6 targets                   |
                             |                               |
                             v                               |
                      gravity-scanner <--------------------+
                             |
      +----------------------+-------------------+-------------------+
      |                      |                   |                   |
      v                      v                   v                   v
  PostgreSQL master     data/batch_<id>.db   agent/users.db      dbui/app.py
  (批次/任务元数据)        (批次结果 SQLite)     (Web 用户数据)       (只读数据控制台)
```

## os_identify 子系统

操作系统识别子系统是本项目的重要能力扩展。

### 核心特性

- **双引擎识别**：自定义 TCP/IP 特征匹配 + nmap OS 指纹库（5652 条指纹）
- **IPv6 支持**：原生支持 IPv6 地址识别，自动降级到 nmap fallback
- **批量处理**：后台任务模式处理大规模 IP 列表
- **可信度分析**：自动生成置信度分析报告（JSON/Markdown）

### 识别示例

```python
from os_identify import identify_os, get_os_identify_manager

# 单 IP 识别
result = identify_os("202.194.68.10")
print(f"OS: {result['best_os']}, 置信度: {result['confidence']:.1f}%")

# 批量识别
manager = get_os_identify_manager()
run = manager.start_os_identify(["1.2.3.4", "5.6.7.8"])

# 生成可信度报告
report = manager.generate_confidence_report(run["run_id"])
```

### Agent 工具

| 工具 | 说明 |
|------|------|
| `identify_os_single` | 单 IP 识别 |
| `identify_os_batch` | 批量识别 |
| `list_os_identify_runs` | 列出任务 |
| `get_os_identify_status` | 查询状态 |
| `get_os_identify_results` | 获取结果 |
| `generate_os_confidence_report` | 生成报告 |

详细说明见 [os_identify/README.md](os_identify/README.md)。

## 仓库结构

```text
final/
├── README.md
├── docs/
│   ├── technical_report.md        # 技术报告
│   └── presentation_report.md      # 汇报报告
├── agent/
│   ├── agent.py                   # 命令行 Agent
│   ├── web_app.py                 # Flask Web 平台
│   ├── runtime_paths.py           # 运行期路径规范
│   ├── sixgraph.py                # 6Graph 适配层
│   ├── sixforest.py               # 6Forest 适配层
│   ├── entropy_ip.py              # Entropy/IP 适配层
│   ├── sixsense.py                # 6Sense 适配层
│   └── org_ipv6_mapping.json      # 组织到 ASN/前缀映射
├── os_identify/
│   ├── pipeline.py                # 核心识别流程
│   ├── nmap_fingerprints.py      # 指纹库解析与匹配
│   ├── nmap-os-db                # nmap OS 指纹库
│   ├── os_identify.db            # SQLite 结果库
│   └── README.md                 # 子模块说明
├── gravity-scanner/               # Rust 扫描系统
├── dbui/                          # 独立只读数据可视化 WebUI
├── 6Graph/                        # 6Graph 源码
├── 6Forest/                       # 6Forest 源码
├── entropy-ip/                    # Entropy/IP 源码
├── 6SENSE/                        # 6Sense 代码和静态资产
├── data/                          # 每个批次的结果库
├── runs/                          # 统一运行期产物
├── upload/                        # Web 上传目录
└── download/                      # Web 下载目录
```

## 快速开始

### 1. 基本依赖

- Python `3.9+`
- Rust 工具链（如果需要构建 `gravity-scanner`）
- SQLite
- PostgreSQL

Python 依赖：

```bash
pip install flask httpx langchain-core langchain-openai langgraph numpy networkx scikit-learn
```

### 2. 启动 Web 平台

```bash
cd /home/mlnba4090/final/agent
python3 web_app.py
```

默认监听 `0.0.0.0:8080`。首次启动会创建管理员账号（admin/admin123）。

### 3. 启动命令行 Agent

```bash
cd /home/mlnba4090/final/agent
python3 agent.py
```

### 4. 启动数据可视化 WebUI

```bash
cd /home/mlnba4090/final/dbui
python3 app.py
```

默认监听 `0.0.0.0:5055`。

## 常见使用场景

### 场景 1：操作系统识别

```text
识别 202.194.68.10 的操作系统
识别这批 IPv6 的操作系统并生成报告
```

### 场景 2：按组织做模式挖掘

```text
对 UJN 的存活地址用 6Forest 做模式挖掘
```

### 场景 3：生成候选并扫描

```text
为 CERN 生成 IPv6 候选地址并提交扫描
```

### 场景 4：从本地文件预测

```text
用 /path/to/seeds.txt 生成候选地址并扫描
```

## 数据清理

### 连接主库

```bash
psql 'postgres://gravity:gravity@127.0.0.1:5432/gravity_scanner'
```

### 删除单个批次

```bash
rm /home/mlnba4090/final/data/batch_YOUR_BATCH_ID.db*
```

## 运行期目录约定

### 固定资产

- `6Graph/`
- `6Forest/`
- `entropy-ip/`
- `6SENSE/`
- `os_identify/nmap-os-db`

### 运行期产物

- `runs/agent/exports/`：归档导出（历史文件）
- `os_identify/os_identify.db`：OS 识别结果
- `data/batch_*.db`：批次扫描结果
- `upload/<uid>/`：用户上传
- `download/<uid>/<feature>/`：用户隔离下载目录（含 os_identify/candidates/patterns 等子目录）

## 进一步阅读

- 项目汇报报告：[docs/presentation_report.md](docs/presentation_report.md)
- 技术报告：[docs/technical_report.md](docs/technical_report.md)
- OS 识别说明：[os_identify/README.md](os_identify/README.md)

## 参考算法与论文

- 6Forest: `An Ensemble Learning-based Approach to Target Generation for Internet-wide IPv6 Scanning`, INFOCOM 2022
- 6Graph: `A graph-theoretic approach to address pattern mining for Internet-wide IPv6 scanning`, Computer Networks 2022
- Entropy/IP: `Uncovering Structure in IPv6 Addresses`, IMC 2016
- 6Sense: `Internet-Wide IPv6 Scanning and its Security Applications.`, USENIX Security 2024

如果你把这个仓库当成"若干论文代码的合集"，会低估它。

更准确的理解是：

> 它是一个把 IPv6 地址挖掘研究成果包装成可运行扫描平台的系统工程仓库。
