# IPv6 Intelligence Agent

`gravity-scanner` 的交互式查询与分析前端，读取共享 DB 目录 `/home/mlnba4090/final/`。

## 文件结构

```
final/
├── master.db                   # Scanner 主库（批次列表）
├── data/
│   └── batch_<id>.db           # 各批次扫描结果
└── agent/
    ├── agent.py                # 主交互程序（本文件）
    ├── sixgraph.py             # 6Graph 模式挖掘适配层
    ├── sixforest.py            # 6Forest 模式挖掘适配层
    ├── entropy_ip.py           # Entropy/IP 模式挖掘适配层
    └── org_ipv6_mapping.json   # 组织 → IPv6 前缀映射
```

## 快速开始

```bash
# 依赖：Python 3.9+（6Graph/6Forest/Entropy-IP 模式挖掘需要 numpy，6Graph 额外需要 networkx，Entropy-IP 额外需要 scikit-learn）
python3 /home/mlnba4090/final/agent/agent.py
```

## 模式挖掘工具

Agent 已注册：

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
