# IPv6 Intelligence Agent

更新时间：2026-03-19

`gravity-scanner` 的交互式查询与分析前端，读取共享数据目录 `/home/mlnba4090/final/`。当前主数据面由 PostgreSQL 主库、批次级 SQLite、Web 自身 `users.db` 和独立 `dbui` 共同组成。

## 文件结构

```
final/
├── master.db                   # 旧版兼容主库（当前 scanner 主库已改 PostgreSQL）
├── data/
│   └── batch_<id>.db           # 各批次扫描结果
├── dbui/                       # 独立只读数据可视化 WebUI
├── agent/
│   └── users.db                # Web 平台用户/聊天/配置 SQLite
├── runs/                       # 运行期产物根目录
│   ├── agent/
│   │   ├── exports/
│   │   │   ├── alive/          # 导出的存活地址列表
│   │   │   ├── patterns/       # 6Graph/6Forest/Entropy-IP 规则与模式结果
│   │   │   └── candidates/     # Agent 输出的候选地址文件
│   │   ├── tmp/                # 提交给 scanner 前的临时目标文件
│   │   ├── jobs/               # 预留给后台 job 元数据
│   │   └── entropy_ip/
│   │       └── mine/<ts>/      # Entropy/IP 中间文件与 manifest
│   └── 6sense/
│       ├── train/<label>/<ts>/      # 6Sense 训练工作目录
│       └── generation/<label>/<ts>/ # 6Sense 生成/扫描工作目录
├── 6SENSE/                     # 6Sense 固定资产与官方代码
│   ├── checkpoints/            # LSTM checkpoint
│   ├── routeviews-*.pfx2as*    # pfx2as 原始/rounded 文件
│   └── aliased-prefixes.txt    # alias prefix 输入文件
└── agent/
    ├── agent.py                # 主交互程序（本文件）
    ├── sixgraph.py             # 6Graph 模式挖掘适配层
    ├── sixforest.py            # 6Forest 模式挖掘适配层
    ├── entropy_ip.py           # Entropy/IP 模式挖掘适配层
    ├── runtime_paths.py        # 运行期路径规范
    └── org_ipv6_mapping.json   # 组织 → IPv6 前缀映射
```

## 数据存储约定

- `gravity-scanner` 主库：PostgreSQL，保存批次、任务、lease、result spool 等元数据
- `data/batch_<id>.db`：每个批次自己的 SQLite 结果库
- `agent/users.db`：Web 平台用户、配置、聊天历史
- `dbui/`：统一只读浏览 PostgreSQL 与 SQLite 的独立数据控制台

## 路径规范

固定资产与运行期文件分离：

- 固定资产继续放在 `/home/mlnba4090/final/6SENSE/`
- Agent 与算法运行产物统一放在 `/home/mlnba4090/final/runs/`

当前约定如下：

- `runs/agent/exports/`：对用户可见、可复用的导出结果
- `runs/agent/tmp/`：提交扫描前自动生成、可删除的临时文件
- `runs/agent/entropy_ip/mine/<ts>/`：Entropy/IP 的 `ips_hex32.txt`、`segments.txt`、`analysis.txt`、`encoded.csv`
- `runs/6sense/train/<label>/<ts>/`：6Sense 训练种子、dataset、模型链接、manifest
- `runs/6sense/generation/<label>/<ts>/`：6Sense 每次生成任务的 `seeds.txt`、`dataset/`、`scanner.log`、`6sense_config.ini`、`evaluation/`、候选结果文件、manifest

这样排查时只需要先判断：

- 看静态资源：进 `6SENSE/`
- 看一次训练或生成的中间过程：进 `runs/6sense/...`
- 看 Agent 导出的结果：进 `runs/agent/exports/...`

## 快速开始

```bash
# 依赖：Python 3.9+（6Graph/6Forest/Entropy-IP 模式挖掘需要 numpy，6Graph 额外需要 networkx，Entropy-IP 额外需要 scikit-learn）
python3 /home/mlnba4090/final/agent/agent.py
```

## 6Sense 配置说明

`predict_org_candidates_6sense` 依赖官方 6Sense 全流程，对应论文里的 3 个关键部件：

- 生成器模型：需要训练好的 LSTM checkpoint
- 在线扫描器：`6SENSE/scanv6/cmd/scanv6/scanv6`
- 去别名器：`6SENSE/offline-dealiaser/cmd/aliasv6/aliasv6`

当前仓库里扫描器和去别名器二进制已经存在，但默认并没有附带论文实现所需的 checkpoint 权重。Agent 现在会：

- 自动把原始 RouteViews `pfx2as` 文件预处理成 6Sense 需要的 rounded 格式
- 自动探测可用的 6Sense Python 环境（需要 `tensorflow`、`pyasn`、`pytricia`）
- 在缺少 checkpoint 时，先基于当前种子集训练 SID LSTM，再进入 6Sense 生成流程

默认 checkpoint 根目录是：

```text
/home/mlnba4090/final/6SENSE/checkpoints/
```

当前实现会基于“规范化后的种子集（去重、展开、排序）”自动计算哈希，并生成独立 checkpoint。例如：

```text
/home/mlnba4090/final/6SENSE/checkpoints/lstm_sid_allocation_base_100_seedset_<seed_hash>_/lstm_sid_allocation_base_100_seedset_<seed_hash>_all_ips.hdf5
```

如果你的权重目录或 checkpoint 名前缀不在默认位置，可通过环境变量覆盖：

```bash
export SIXSENSE_CHECKPOINT_DIR=/your/checkpoint/root
export SIXSENSE_LSTM_CHECKPOINT=lstm_sid_allocation_base_100_
export SIXSENSE_PFX2AS_FILE=/your/rounded.pfx2as
export SIXSENSE_PYTHON=/home/anaconda/envs/generator/bin/python
export SIXSENSE_TRAIN_EPOCHS=50
```

自动训练默认会在第一次运行 `predict_org_candidates_6sense` 时触发：

- 同一个规范化种子集会命中同一个哈希，因此复用已有 checkpoint
- 不同种子集会自动训练新的 checkpoint
- `SIXSENSE_LSTM_CHECKPOINT` 现在表示 checkpoint 名前缀，而不是固定单个模型名

当前 6Sense 运行目录已改为：

```text
/home/mlnba4090/final/runs/6sense/train/<label>/<timestamp>/
/home/mlnba4090/final/runs/6sense/generation/<label>/<timestamp>/
```

每个目录里都会写一个 `manifest.json`，用于快速查看这一轮任务的关键输入与输出路径。

## 模式挖掘工具

Agent 已注册：

- `identify_devices_and_services`
- `mine_org_patterns_6graph`
- `mine_org_patterns_6forest`
- `mine_org_patterns_entropy_ip`
- `predict_org_candidates_6graph`
- `predict_org_candidates_6forest`
- `predict_org_candidates_entropy_ip`
- `predict_candidates_from_file`

示例（显式指定 6Forest）：

```text
对 UJN 的存活地址用 6Forest 做模式挖掘
```

## 工作流程

```
主菜单
├── [1] 组织查询
│     ├── 列出已知组织，支持名称/序号/模糊匹配
│     ├── 输出：理论地址空间、已扫描存活地址数 & 示例列表
│     └── 支持导出完整存活地址列表
│
└── [2] 自定义扫描
      ├── 方式A：提供本地 IPv6 列表 .txt 文件路径
      ├── 方式B：手动粘贴 IPv6 地址
      └── 自动提交到 http://127.0.0.1:3000/api/batch → 轮询状态 → 展示结果
```

## 扩展组织映射

编辑 `org_ipv6_mapping.json`，按如下格式添加：

```json
"YourOrg": {
  "asn": ["AS12345"],
  "prefixes": [
    {"prefix": "2001:db8::/32", "address_space": "79228162514264337593543950336"}
  ]
}
```
