# GravityAgent

面向 `gravity-scanner` 的 IPv6 情报查询与扫描前端，提供两种使用方式：

- 命令行 Agent（`agent.py`）：适合快速对话式查询与批次提交
- Web 平台（`web_app.py`）：适合多用户、权限管理、文件上传与结果归档

项目默认读取共享目录 `/home/mlnba4090/final` 下的扫描数据（`master.db` 与 `data/batch_*.db`）。

## 1. 核心能力

- 组织情报查询：按组织名查询 ASN、前缀、理论地址空间与历史存活地址
- 地址模式挖掘：按组织调用 6Graph/6Forest/Entropy-IP 挖掘地址规律
- 地址预测：按组织调用 6Graph/6Forest/Entropy-IP 生成候选 IPv6 地址
- 扫描提交：支持 IPv6 地址、CIDR 网段、混合输入与文件上传
- 批次追踪：查看批次状态、进度、命中率与存活数
- 存活结果导出：按批次下载存活 IP 列表
- 普通用户注册后需管理员审批（Web）
- 管理员可启用/禁用用户（Web）
- 管理员可查看系统队列与用户对话记录（Web）
- 文件隔离（Web）：上传与下载目录按用户隔离，权限受控

## 2. 目录结构

```text
final/
├── master.db                      # gravity-scanner 主库（批次摘要）
├── data/
│   └── batch_<id>.db              # 各批次扫描结果
└── agent/
    ├── agent.py                   # 命令行 Agent（LangGraph ReAct）
    ├── web_app.py                 # Flask Web 应用（多用户版）
    ├── sixgraph.py                # 6Graph 模式挖掘适配层
    ├── sixforest.py               # 6Forest 模式挖掘适配层
    ├── entropy_ip.py              # Entropy/IP 模式挖掘适配层
    ├── org_ipv6_mapping.json      # 组织 -> ASN/IPv6 前缀映射
    ├── templates/
    │   └── index.html             # Web 前端页面
    ├── users.db                   # Web 用户/配置/历史（运行后生成）
    └── .secret_key                # Flask session 密钥（运行后生成）
```

## 3. 环境依赖

### 3.1 系统依赖

- Python 3.9+
- `curl`（用于提交扫描批次）
- 可访问中的 `gravity-scanner` 服务（默认 `http://127.0.0.1:3000`）

### 3.2 Python 依赖

```bash
pip install flask httpx langchain-core langchain-openai langgraph numpy networkx scikit-learn
```

## 4. 快速启动

### 4.1 启动 Web 平台（推荐）

```bash
cd /home/mlnba4090/final/agent
python3 web_app.py
```

默认监听 `0.0.0.0:8080`，可通过环境变量修改：

```bash
PORT=9000 python3 web_app.py
```

首次启动会自动创建管理员账号：

- 用户名：`admin`
- 初始密码：`admin123`

建议首次登录后立即修改密码。

### 4.2 启动命令行 Agent

```bash
cd /home/mlnba4090/final/agent
python3 agent.py
```

命令行模式适合单人调试或脚本联动；Web 模式更适合生产使用与多用户协作。

## 5. 配置说明

Web 端支持按用户保存模型与扫描配置，主要字段包括：

- `llm_api_key`
- `llm_base_url`
- `llm_model`
- `scanner_api`
- `proxy_url`
- `enable_proxy`

在界面中的「API 配置」页可在线更新，保存后对应用户的 Agent 会自动重建。

## 6. 主要接口（Web）

以下为常用接口分组（完整实现见 `web_app.py`）：

- 认证与账号：`POST /api/auth/login`、`POST /api/auth/logout`、`POST /api/register`、`POST /api/auth/change_password`
- 对话：`POST /api/chat`、`POST /api/chat/reset`、`GET /api/chat/history`
- 扫描：`POST /api/scan/upload`、`GET /api/scan/queue/<token>`、`GET /api/scan/status/<batch_id>`、`GET /api/scan/batches`、`GET /api/scan/batch/<batch_id>/download`
- 文件：`GET /api/files`、`GET /api/download?path=...`
- 管理员：`GET /api/admin/pending`、`POST /api/admin/approve/<reg_id>`、`POST /api/admin/reject/<reg_id>`、`GET /api/admin/users`、`POST /api/admin/users/<uid>/status`、`GET /api/admin/chat_logs`、`GET /api/admin/chat_logs/download`

## 7. 扩展指南

### 7.1 扩展组织映射

编辑 `org_ipv6_mapping.json`，新增组织条目：

```json
"YourOrg": {
  "asn": ["AS12345"],
  "prefixes": [
    {
      "prefix": "2001:db8::/32",
      "address_space": "79228162514264337593543950336"
    }
  ]
}
```

## 8. 常见问题

### Q1: 提交扫描时报 Scanner 不可达

- 检查 `gravity-scanner` 是否运行
- 检查 `scanner_api` 配置是否正确
- 在 Web 的「API 配置」页点击连通性测试

### Q2: 查询不到批次或存活地址

- 确认 `master.db` 与 `data/batch_*.db` 位于程序配置的 `BASE_DIR` 下
- 确认批次确实完成扫描，且对应结果库中有 `scan_results` 数据

### Q3: Windows 本地路径与默认 Linux 路径不一致

当前代码中 `BASE_DIR` 默认写死为 `/home/mlnba4090/final`。如在其他环境部署，请在 `agent.py` 和 `web_app.py` 中同步修改该路径。

## 9. 安全建议

- 不要在代码仓库中保存真实生产 `API Key`
- 部署时请替换默认管理员密码
- 建议将 `users.db` 与上传目录纳入备份与访问控制策略


## 10. 所用到的公开算法
### Algorithmic Categories
* [6Forest: An Ensemble Learning-based Approach to Target Generation for Internet-wide IPv6 Scanning](https://ieeexplore.ieee.org/document/9796925) Tao Yang. `INFOCOM 2022` [[code]](https://github.com/Lab-ANT/6Forest)
* [6Graph: : A graph-theoretic approach to address pattern mining for Internet-wide IPv6 scanning](https://dl.acm.org/doi/10.1016/j.comnet.2021.108666). Tao Yang. `Computer Networks 2022`[[code]](https://github.com/Lab-ANT/6Graph)
#### Statistical & Density-based
* [Entropy/IP: Uncovering Structure in IPv6 Addresses](https://www.entropy-ip.com/2016-v6structures.pdf). Paweł Foremski. `IMC 2016` [[code]](https://github.com/akamai/entropy-ip/)
### Generation Paradigms
#### Static Generation
* Entropy (Entropy/IP)
* 6Graph
* 6Forest
