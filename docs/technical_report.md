# GravityAgent 项目技术报告

更新时间：2026-03-12

## 1. 项目概述

GravityAgent 是一个面向 `gravity-scanner` 的 IPv6 情报分析与候选地址生成平台。项目目标不是单独复现某一个论文算法，而是把多个 IPv6 地址模式挖掘/地址预测算法接入到统一的 Agent 编排层中，并进一步与扫描系统、Web 多用户平台、文件归档和批次追踪打通，形成完整闭环。

当前项目包含三类核心能力：

1. 面向扫描结果库的 IPv6 情报查询。
2. 面向组织或种子文件的地址模式挖掘与候选地址生成。
3. 面向真实扫描系统的候选地址提交、结果回收和归档展示。

从工程形态上看，本项目不是一个单体程序，而是由以下几个子系统协作构成：

1. `gravity-scanner`：底层扫描与结果存储系统。
2. `agent/agent.py`：命令行 Agent，负责把自然语言请求路由到工具。
3. `agent/web_app.py`：Web 多用户平台，负责用户管理、会话、上传下载隔离和后台任务。
4. `agent/sixgraph.py`、`agent/sixforest.py`、`agent/entropy_ip.py`、`agent/sixsense.py`：算法适配与桥接层。
5. `6Graph/`、`6Forest/`、`entropy-ip/`、`6SENSE/`：上游算法代码或其本地副本。

## 2. 总体架构

### 2.1 分层结构

项目可以抽象成四层。

#### 第一层：扫描与数据层

由 `gravity-scanner` 提供批次管理、任务分发、扫描结果落库和结果导出接口。它维护：

1. 主库 `master.db`：保存批次摘要、任务状态、进度等元数据。
2. 批次结果库 `data/batch_<id>.db`：保存每个批次的主机级和服务级结果。

#### 第二层：算法适配层

这一层不直接面对用户，而是把不同算法封装成统一的 Python 接口或子进程桥接：

1. `SixGraphMiner`
2. `SixForestMiner`
3. `EntropyIpMiner`
4. `SixSenseRunner`

它们负责把“上游研究代码”转换成“当前系统可以稳定调用的工程模块”。

#### 第三层：Agent 编排层

由 `agent/agent.py` 实现。其职责是：

1. 从扫描系统获取种子地址。
2. 根据用户意图选择算法工具。
3. 调用算法生成模式或候选地址。
4. 将结果保存到统一路径。
5. 自动将候选地址提交回扫描系统。
6. 将批次号、文件路径和结果摘要返回给用户。

#### 第四层：Web 交互层

由 `agent/web_app.py` 实现。其职责是：

1. 用户认证与权限控制。
2. 多用户配置隔离。
3. 附件上传与下载归档。
4. 聊天历史保存。
5. 后台聊天任务调度。
6. 将 Agent 输出转换成 Web 可见的文件下载项。

### 2.2 目录结构

项目当前的关键目录如下：

```text
final/
├── README.md
├── master.db
├── data/
│   └── batch_<id>.db
├── runs/
│   ├── agent/
│   │   ├── exports/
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
├── gravity-scanner/
├── 6Graph/
├── 6Forest/
├── entropy-ip/
└── 6SENSE/
```

其中：

1. `6Graph/`、`6Forest/`、`entropy-ip/`、`6SENSE/` 是上游算法代码或其固定资产。
2. `agent/` 是本项目的核心工程化层。
3. `runs/` 是统一运行期产物目录。
4. `upload/` 和 `download/` 是 Web 用户隔离目录。

## 3. 核心组件说明

### 3.1 gravity-scanner

`gravity-scanner` 是整个系统的基础设施层。它由 Rust 编写，负责批次生命周期和扫描数据落库。

#### 3.1.1 启动入口

主入口在 `gravity-scanner/src/main.rs`。默认主库路径是：

```text
/home/mlnba4090/final/master.db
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

这些表在 `gravity-scanner/src/db.rs` 中创建。当前系统查询组织存活地址时，主要读取这两张结果表中的 `org`、`ip` 等字段。

### 3.2 Agent 编排层

`agent/agent.py` 是项目的核心控制器。它基于 LangChain + LangGraph 的 ReAct agent 构建，通过工具调用完成查询、导出、挖掘和预测。

#### 3.2.1 LLM 与工具注册

`agent.py` 中通过 `create_react_agent` 将多个 Python 函数注册成工具，再结合系统提示词让模型按意图自动选工具。

当前预测类核心工具包括：

1. `predict_org_candidates_6graph`
2. `predict_org_candidates_6forest`
3. `predict_org_candidates_entropy_ip`
4. `predict_org_candidates_6sense`
5. `predict_candidates_from_file`

系统提示词中明确规定了：

1. 默认预测用 `6Graph`。
2. 用户明确指定算法时切换到对应工具。
3. 用户直接提供本地种子文件时优先调用 `predict_candidates_from_file`。
4. 不允许在未真实调用工具时伪造文件路径或 batch id。

#### 3.2.2 基础数据访问

Agent 的数据访问主要包括两类：

1. 从 scanner API 获取批次导出文本。
2. 直接读取 `master.db` 和 `data/batch_<id>.db`。

核心函数包括：

1. `_get_alive_ips_in_batch`
2. `_get_alive_ips_by_org`
3. `_get_alive_ips_for_org`

这些函数先尝试拿到扫描结果，再结合 `org_ipv6_mapping.json` 的组织前缀过滤逻辑做二次清洗。

#### 3.2.3 候选地址生成后的自动扫描

预测类工具不会只停留在“生成候选文件”这一步。当前工程实现中，候选文件生成后会自动提交给 `gravity-scanner` 发起新批次扫描。

对应逻辑包括：

1. `_auto_submit_prediction_candidates`
2. `_append_prediction_submit_result`

这意味着本系统对“地址预测”的定义不是离线研究实验，而是“生产式闭环”：生成、提交、追踪、导出全部连通。

### 3.3 Web 平台

`agent/web_app.py` 是多用户版本的交互入口。它在保留 Agent 能力的前提下，增加了平台化功能。

#### 3.3.1 用户与配置

Web 端使用 `agent/users.db` 保存：

1. 用户账户
2. 待审批注册
3. 每用户模型配置
4. 扫描批次归属关系
5. 聊天历史

上传目录为：

```text
/home/mlnba4090/final/upload/<uid>/
```

下载目录为：

```text
/home/mlnba4090/final/download/<uid>/
```

#### 3.3.2 后台聊天任务

Web 不直接同步执行长耗时的对话，而是通过后台 job 方式运行 `_run_chat_job`。这样像 6Sense 训练、候选生成、在线扫描等长任务不会阻塞 HTTP 请求线程。

#### 3.3.3 文件归档

当 Agent 回复中包含绝对路径时，Web 会尝试：

1. 等待文件真正落盘。
2. 复制到 `download/<uid>/`。
3. 将回复文本中的原始路径替换成用户可见的归档项。

如果文件不存在或复制失败，就会显示为：

```text
未归档文件(<文件名>)
```

这套机制是之前排查“模型口头说生成了文件，但实际上没有 tool call”的关键入口。

#### 3.3.4 防止假工具调用

当前 Web 端已经加入了后端兜底逻辑：

1. 识别“用户上传附件并要求做预测”的请求。
2. 如果模型没有真正发起预测类 tool call，则后端直接执行 `predict_candidates_from_file`。
3. 使用真实执行结果覆盖原本可能幻觉的自然语言回复。

这项改造的目标是防止出现“模型编造成功结果、Web 又去归档一个根本不存在的文件”的情况。

## 4. 运行路径规范

运行路径统一由 `agent/runtime_paths.py` 管理，目的是把固定资产和运行期产物彻底分开，降低排障成本。

当前关键路径包括：

1. `runs/agent/exports/`：用户可复用的导出文件。
2. `runs/agent/tmp/`：提交到 scanner 前的临时目标文件。
3. `runs/agent/entropy_ip/mine/<ts>/`：Entropy/IP 的中间产物。
4. `runs/6sense/train/<label>/<ts>/`：6Sense 训练工作目录。
5. `runs/6sense/generation/<label>/<ts>/`：6Sense 生成工作目录。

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

因此，对 Agent 来说，6Graph 不再是一个“只能跑脚本的算法仓库”，而是一个“可直接返回结构化结果的挖掘器”。

### 5.2 6Forest 接入方式

`agent/sixforest.py` 的思路与 6Graph 类似，但多做了两件工程化工作：

1. 通过模块缓存隔离避免与 6Graph 的同名模块冲突。
2. 通过 `redirect_stdout` 静默上游噪声输出，避免污染当前系统日志。

这说明当前项目并不是简单地在 `agent.py` 里 import 上游目录，而是已经处理了多个研究仓库共存时的运行时冲突问题。

### 5.3 Entropy/IP 接入方式

Entropy/IP 的上游代码本质上是一套串行脚本流程，不适合直接作为库函数复用。

当前项目的处理方式是：

1. 在 `agent/vendor/entropy-ip-py3` 内维护 Python3 可运行版本。
2. 通过 `EntropyIpMiner` 以子进程调用三个步骤：
   1. `a1-segments.py`
   2. `a2-mining.py`
   3. `a3-encode.py`
3. 将输出回读并解析成统一结果。
4. 为每次运行写出 `manifest.json`。

这属于典型的“脚本型算法工程化接入”。

### 5.4 6Sense 接入方式

6Sense 的接入最复杂，因为它不只是一个静态预测器，而是一整条研究流水线。

#### 5.4.1 上游 6Sense 的原始形态

上游 6Sense 原本依赖多类资产和流程：

1. LSTM checkpoint
2. RouteViews `pfx2as`
3. `scanv6` 在线扫描器
4. `aliasv6` 去别名器
5. 训练与生成脚本

它更接近“论文实验环境”，而不是“可直接嵌入 Agent 的生产模块”。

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

你之前提出“checkpoint 目录下只保留每次训练的最后一版”，当前实现已经在这里落地。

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
2. 使“没有命中”的场景被视为正常结果而不是异常崩溃

这属于对上游研究代码的稳定性修正。

## 6. 预测请求的完整时序

下面以“用户上传一个种子文件，要求基于 6Sense 生成地址”为例说明。

### 6.1 Web 接收请求

1. 用户通过 Web 上传文件。
2. 文件被保存到 `upload/<uid>/`。
3. 原始聊天消息和附件路径进入 `_run_chat_job`。

### 6.2 Agent 判定工具

1. 正常情况下，LLM 应根据系统提示词选择 `predict_candidates_from_file`。
2. 如果用户明确说“用 6sense”，则该工具内部会按 `algorithm="6sense"` 分支执行。

### 6.3 Web 防幻觉兜底

如果 LLM 没有发出 tool call，但请求明显是“带附件的预测请求”，则：

1. Web 后端直接分析文本中提到的算法。
2. 自动调用 `predict_candidates_from_file`。
3. 把真实工具执行结果作为最终回复。

### 6.4 6Sense 执行

1. 读取种子文件。
2. 规范化种子集。
3. 计算 seed-set hash。
4. 检查对应 checkpoint 是否存在。
5. 若不存在则训练。
6. 调用生成桥接层。
7. 产出候选、去别名和别名结果。

### 6.5 自动提交扫描

1. Agent 把候选地址写入临时文件。
2. 调用 scanner API 上传批次。
3. 返回新的 batch id。
4. 在回复文本中附带提交信息。

### 6.6 Web 归档

1. Web 从回复中提取文件路径。
2. 等待文件存在。
3. 复制到 `download/<uid>/`。
4. 将原始路径重写为下载目录可见文件。

## 7. 与原本仓库代码的差异

这一节的“原本仓库代码”按“上游算法仓库的原始形态”理解，而不是某一次本地 git 提交的逐行 diff。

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

1. 自动化的 `pfx2as` rounding 处理。
2. 训练和生成的桥接脚本。
3. 可被 Agent 调用的总控包装器。
4. 按种子集哈希的 checkpoint 管理。
5. 训练参数显式化和统一配置。
6. checkpoint 目录清理策略，只保留最终版本。
7. 生成过程除零异常修复。
8. 与在线扫描系统的自动联动。

换句话说，上游 6Sense 在当前项目中已经从“实验代码”变成“可被生产式 Agent 调度的模块”。

### 7.5 相对一个纯 Agent 项目

如果把对比对象理解成“只有 LLM agent、没有算法桥接和 scanner 闭环的普通对话系统”，那么当前仓库额外提供了：

1. 扫描数据本地直连。
2. 多算法统一接入。
3. 候选地址自动提交扫描。
4. 多用户 Web 平台。
5. 文件隔离和归档。
6. 假 tool call 防护。

## 8. 当前系统的工程优势

### 8.1 闭环能力完整

当前仓库已经形成完整闭环：

1. 取历史存活地址作为种子。
2. 调算法挖掘或生成。
3. 自动提交扫描。
4. 再从新批次中回收结果。

这比“单次离线预测脚本”更适合持续运营。

### 8.2 路径与产物可排障

`runs/`、`upload/`、`download/` 三类路径分离清晰，便于追踪某次运行的输入、模型、日志和输出。

### 8.3 6Sense 已具备可复用训练机制

按种子集哈希命名 checkpoint 后，模型复用边界更合理，也避免了不同种子集互相污染。

### 8.4 Web 侧风险收敛

后端 fallback 已经把“模型没调工具却声称成功”的主要风险收敛掉。

## 9. 当前已知限制与风险

### 9.1 仍然依赖上游算法代码质量

虽然做了桥接和修复，但各算法核心逻辑仍来自上游研究代码，后续仍可能遇到边界输入、性能和兼容性问题。

### 9.2 LLM 工具调用仍不是强约束

虽然 Web 已对“附件预测请求”做了后端兜底，但非附件场景下仍主要依赖提示词约束工具调用。

### 9.3 6Sense 资源消耗高

6Sense 涉及训练、在线扫描和去别名，资源开销明显高于 6Graph、6Forest 和 Entropy/IP，需要对运行时长和磁盘占用做额外关注。

### 9.4 组织标签质量依赖扫描数据

Agent 的按组织取种子逻辑依赖 `scan_results` 和 `service_observations` 中的 `org` 字段质量，因此需要借助前缀映射做二次过滤，说明原始标签并不总是完全可靠。

## 10. 建议的后续文档化方向

如果继续完善项目文档，下一步建议补齐以下内容：

1. 一张系统架构图。
2. 一张“附件预测请求”的时序图。
3. 一张 `gravity-scanner` 数据模型关系图。
4. 一份 6Sense 训练/生成目录样例。
5. 一份按功能维度整理的配置项手册。
6. 一份基于具体 git 提交的代码变更报告。

## 11. 结论

GravityAgent 当前已经不是“几个算法仓库的简单拼接”，而是一个围绕 IPv6 情报分析构建的工程化平台。其核心价值不在于重新发明算法，而在于：

1. 把 6Graph、6Forest、Entropy/IP、6Sense 统一封装为 Agent 可调用能力。
2. 把候选地址生成和真实扫描系统联动起来。
3. 把研究代码改造成可运行、可复用、可排障的工程系统。
4. 在 Web 层补齐用户管理、文件归档和防幻觉保护。

从当前实现看，最重的工程改造集中在 6Sense 接入和 Web 防假调用处理，这两部分也是系统从“演示级”走向“可持续使用”的关键。
