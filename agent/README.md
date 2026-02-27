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
    ├── predictor.py            # 预测算法接口（Stub）
    └── org_ipv6_mapping.json   # 组织 → IPv6 前缀映射
```

## 快速开始

```bash
# 依赖：Python 3.9+，无需第三方包
python3 /home/mlnba4090/final/agent/agent.py
```

## 工作流程

```
主菜单
├── [1] 组织查询
│     ├── 列出已知组织，支持名称/序号/模糊匹配
│     ├── 输出：理论地址空间、已扫描存活地址数 & 示例列表
│     └── 可选：将存活地址作为种子 → 调用预测算法 → 可选提交二次扫描
│
└── [2] 自定义扫描
      ├── 方式A：提供本地 IPv6 列表 .txt 文件路径
      ├── 方式B：手动粘贴 IPv6 地址
      └── 自动提交到 http://127.0.0.1:3000/api/batch → 轮询状态 → 展示结果
```

## 扩展预测算法

编辑 `predictor.py`，实现 `PredictorProtocol` 接口并注册到 `_REGISTRY`：

```python
class MyPredictor:
    NAME = "my_algo"
    def predict(self, seed_addresses, org_prefixes, budget) -> list[str]:
        # 在此实现你的生成逻辑
        return [...]

_REGISTRY["my_algo"] = MyPredictor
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
