# OS 识别子系统 (os_identify)

更新时间：2026-03-22

## 概述

`os_identify` 是 GravityAgent 项目中的操作系统识别子系统，负责对 IPv4/IPv6 地址进行操作系统指纹识别。

### 核心特性

- **双引擎识别**：自定义 TCP/IP 特征匹配 + nmap OS 指纹库
- **IPv6 优先支持**：原生支持 IPv6 地址的操作系统识别
- **智能降级**：自定义引擎无法识别时自动使用 nmap 作为 fallback
- **批量处理**：支持后台任务模式处理大规模 IP 列表
- **结果持久化**：SQLite 数据库存储，天然支持查询和导出
- **可信度分析**：自动生成置信度分析报告

## 系统架构

```
┌─────────────────────────────────────────────────────────────┐
│                    os_identify 子系统                         │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│   ┌─────────────┐    ┌──────────────┐    ┌──────────────┐ │
│   │  TCP SYN     │───▶│  特征解析     │───▶│  指纹匹配    │ │
│   │  探测       │    │  parse_tcp   │    │  score_fp    │ │
│   └─────────────┘    └──────────────┘    └──────────────┘ │
│          │                                    │            │
│          ▼                                    ▼            │
│   ┌─────────────┐                      ┌──────────────┐   │
│   │  IPv4/IPv6  │                      │  nmap-os-db  │   │
│   │  Raw Socket  │                      │  (5652 条)   │   │
│   └─────────────┘                      └──────────────┘   │
│          │                                    │            │
│          └──────────────┬─────────────────────┘            │
│                         ▼                                  │
│              ┌──────────────────┐                         │
│              │  置信度评分 (0-100) │                        │
│              └──────────────────┘                         │
│                         │                                  │
│                         ▼                                  │
│              ┌──────────────────┐                         │
│              │  SQLite 结果库    │                         │
│              │  os_identify.db  │                         │
│              └──────────────────┘                         │
│                         │                                  │
│                         ▼                                  │
│              ┌──────────────────┐                         │
│              │  可信度分析报告   │                         │
│              │  JSON / Markdown  │                         │
│              └──────────────────┘                         │
└─────────────────────────────────────────────────────────────┘
```

## 数据库结构

### os_results 表（识别结果）

| 字段 | 类型 | 说明 |
|------|------|------|
| id | INTEGER | 主键，自增 |
| run_id | TEXT | 任务 ID |
| ip | TEXT | IP 地址 |
| best_os | TEXT | 最佳匹配操作系统 |
| confidence | REAL | 置信度 (0-100) |
| os_candidates_json | TEXT | 候选 OS 列表 (JSON) |
| target_features_json | TEXT | 目标网络特征 (JSON) |
| error | TEXT | 错误信息 |
| created_at | TEXT | 创建时间 |

### os_runs 表（任务记录）

| 字段 | 类型 | 说明 |
|------|------|------|
| run_id | TEXT | 任务 ID (主键) |
| name | TEXT | 任务名称 |
| status | TEXT | 状态 (queued/running/completed/failed) |
| targets_json | TEXT | 目标 IP 列表 (JSON) |
| total | INTEGER | 目标总数 |
| processed | INTEGER | 已处理数 |
| completed | INTEGER | 完成数 |
| os_distribution_json | TEXT | OS 分布统计 (JSON) |
| created_at | TEXT | 创建时间 |
| updated_at | TEXT | 更新时间 |

## 核心模块

### 1. nmap_fingerprints.py - 指纹库解析与匹配

#### 指纹解析

```python
from os_identify.nmap_fingerprints import get_os_fingerprints

# 加载 nmap OS 指纹库
fingerprints = get_os_fingerprints()
print(f"已加载 {len(fingerprints)} 条 OS 指纹")
```

**解析的特征字段**：

| 字段 | 说明 |
|------|------|
| `window_size` | TCP 窗口大小 |
| `tcp_options` | TCP 选项 (MSS, WScale, Timestamp 等) |
| `ttl` | 初始 TTL |
| `df` | Don't Fragment 标志 |
| `seq_index` | TCP 序列号增长模式 |
| `os_class` | OS 分类 (Linux/Windows/Embedded) |

#### 相似度打分算法

```python
from os_identify.nmap_fingerprints import score_fingerprint, TCPResponseFeatures

target = TCPResponseFeatures(
    ip_ttl=64,
    ip_flags_df=True,
    tcp_window_size=3661,
    tcp_options=['S', 'W0', 'T', 'N'],
    tcp_mss=1460,
    tcp_wscale=0,
)

score = score_fingerprint(target, fingerprint)
print(f"匹配分数: {score.total_score:.1f}")
print(f"匹配原因: {score.reason}")
```

**打分维度与权重**：

| 维度 | 权重 | 说明 |
|------|------|------|
| Window Size | 25分 | 精确匹配得满分，比例匹配按比例 |
| TCP Options | 25分 | Jaccard 相似度 + 完全包含奖励 |
| TTL | 15分 | 8以内差距满分，16以内高分 |
| DF 标志 | 10分 | 匹配加分，不匹配低惩罚 |
| MSS/WS | 10分 | 特征匹配 |
| Timestamp | 10分 | TS 选项支持 |
| OS 分类 | 5分 | 特征推断与指纹分类匹配 |

#### 特征提取

```python
from os_identify.nmap_fingerprints import parse_tcp_packet

features = parse_tcp_packet(raw_packet)
print(f"TTL: {features.ip_ttl}")
print(f"Window: {features.tcp_window_size}")
print(f"Options: {features.tcp_options}")
```

### 2. pipeline.py - 核心识别流程

#### 单 IP 识别

```python
from os_identify import identify_os

# IPv4 识别
result = identify_os("202.194.68.10")
print(f"OS: {result['best_os']}")
print(f"置信度: {result['confidence']:.1f}")

# IPv6 识别
result = identify_os("2001:da8:7005:320::10")
print(f"OS: {result['best_os']}")
print(f"置信度: {result['confidence']:.1f}")
print(f"来源: {result.get('source', '自定义')}")
```

#### 批量识别（后台任务）

```python
from os_identify import get_os_identify_manager

manager = get_os_identify_manager()
run = manager.start_os_identify(
    targets=["202.194.68.10", "2001:da8:7005:320::10"],
    name="test_os_identify"
)
print(f"任务已启动: {run['run_id']}")
```

#### 生成可信度报告

```python
from os_identify import get_os_identify_manager

manager = get_os_identify_manager()

# 生成 JSON 报告
report = manager.generate_confidence_report(run['run_id'])

# 导出 Markdown 报告
result = manager.export_report(run['run_id'], format="markdown")
print(f"报告已保存: {result['path']}")
```

### 3. __init__.py - 统一导出

```python
from os_identify import (
    # 核心函数
    identify_os,
    get_os_identify_manager,
    # 数据库路径
    DB_PATH,
    # 低层工具
    _send_tcp_probe,
    _probe_port_for_os,
    _canonical_ip,
    # 指纹库
    get_os_fingerprints,
    invalidate_cache,
)
```

## 使用示例

### 示例 1：快速单 IP 识别

```python
from os_identify import identify_os

# 识别山东大学 DNS 服务器
result = identify_os("202.194.68.10", timeout=3.0)
print(f"IP: {result['ip']}")
print(f"操作系统: {result['best_os']}")
print(f"置信度: {result['confidence']:.1f}%")

# 打印候选
for candidate in result.get('os_candidates', [])[:3]:
    print(f"  - {candidate['name']} ({candidate['score']:.1f})")
```

### 示例 2：批量识别任务

```python
from os_identify import get_os_identify_manager

manager = get_os_identify_manager()

# 从文件读取 IP 列表
with open('targets.txt') as f:
    ips = [line.strip() for line in f if line.strip()]

# 启动后台任务
run = manager.start_os_identify(
    targets=ips,
    name="批量 OS 识别任务",
    timeout=5.0
)

print(f"任务 ID: {run['run_id']}")
print(f"状态: {run['status']}")
print(f"目标数: {run['total']}")
```

### 示例 3：查询任务状态

```python
from os_identify import get_os_identify_manager

manager = get_os_identify_manager()

# 查询状态
run = manager.get_run("任务ID")
print(f"状态: {run['status']}")
print(f"进度: {run['processed']}/{run['total']}")

# 获取摘要
summary = manager.get_summary("任务ID")
print(f"识别率: {summary['total']}")
print(f"OS 分布: {summary['os_distribution']}")
```

### 示例 4：获取识别结果

```python
from os_identify import get_os_identify_manager

manager = get_os_identify_manager()

# 获取所有结果
results = manager.get_results("任务ID", limit=100)

# 获取高置信度结果
high_conf = manager.get_results(
    "任务ID",
    min_confidence=80.0
)

# 按 OS 类型过滤
linux_results = manager.get_results(
    "任务ID",
    os_filter="Linux"
)
```

### 示例 5：生成可信度报告

```python
from os_identify import get_os_identify_manager

manager = get_os_identify_manager()

# 生成完整报告
report = manager.generate_confidence_report("任务ID")

# 统计概览
print(f"总目标数: {report['overall_statistics']['total_ips']}")
print(f"识别率: {report['overall_statistics']['identification_rate']}%")
print(f"平均置信度: {report['confidence_distribution']['average']:.1f}%")

# 导出为 Markdown
result = manager.export_report(
    "任务ID",
    format="markdown",
    output_path="os_report.md"
)
```

## 可信度分析报告

报告包含以下内容：

### 1. 总体统计

```json
{
  "total_ips": 100,
  "identified": 85,
  "no_response": 15,
  "identification_rate": 85.0
}
```

### 2. 置信度分布

```json
{
  "average": 72.5,
  "high_confidence": {"count": 50, "percentage": 58.8},
  "medium_confidence": {"count": 25, "percentage": 29.4},
  "low_confidence": {"count": 10, "percentage": 11.8}
}
```

**置信度等级划分**：
- 高置信度：≥70%
- 中置信度：40-70%
- 低置信度：<40%

### 3. OS 分布分析

```json
{
  "Linux 2.6.x - 3.x": {
    "count": 60,
    "percentage": 70.6,
    "avg_confidence": 85.2,
    "sample_ips": ["202.194.68.10", "2001:da8:..."]
  }
}
```

### 4. 网络特征分析

```json
{
  "ttl_distribution": {
    "33-64 (常见 Unix/Linux)": 55,
    "65-128 (常见 Windows)": 25
  },
  "df_flag_usage": {"enabled": 80, "percentage": 94.1},
  "tcp_options": {"S": 80, "W": 75, "T": 70}
}
```

### 5. 改进建议

系统会根据识别结果自动生成建议：

```json
[
  {
    "level": "warning",
    "category": "coverage",
    "message": "识别率较低 (45.0%)",
    "suggestion": "尝试增加超时时间或更换探测端口"
  }
]
```

## Agent 工具集成

在 `agent/agent.py` 中已注册以下工具：

### identify_os_single

```python
# 单 IP 识别
identify_os_single(ip="202.194.68.10", timeout=3)
```

### identify_os_batch

```python
# 批量识别
identify_os_batch(
    targets="文件:/path/to/ips.txt",
    batch_name="测试任务",
    max_ips=1000
)
```

### list_os_identify_runs

```python
# 列出最近任务
list_os_identify_runs(limit=10)
```

### get_os_identify_status

```python
# 查询任务状态
get_os_identify_status(run_id="abc123...")
```

### get_os_identify_results

```python
# 获取结果
get_os_identify_results(
    run_id="abc123...",
    limit=50,
    os_filter="Linux"
)
```

### generate_os_confidence_report

```python
# 生成报告
generate_os_confidence_report(
    run_id="abc123...",
    format="markdown",
    save_file=True
)
```

## 依赖说明

### 系统依赖

- Python 3.9+
- nmap (可选，用于 fallback)
- root 权限 (用于 raw socket 探测)

### Python 依赖

```
ipaddress (内置)
socket (内置)
struct (内置)
json (内置)
sqlite3 (内置)
threading (内置)
pathlib (内置)
```

### nmap-os-db 查找路径

按以下顺序查找：

1. `/usr/share/nmap/nmap-os-db`
2. `/usr/local/share/nmap/nmap-os-db`
3. `~/.nmap/nmap-os-db`
4. `./os_identify/nmap-os-db`

## 性能考虑

### 并发处理

- 使用后台线程处理批量任务
- 每个 IP 独立探测
- 任务状态实时更新

### 超时配置

- 默认端口超时：3 秒
- 可通过 `timeout` 参数调整
- IPv6 可能需要更长的超时

### 数据库索引

已创建以下索引优化查询：

```sql
CREATE INDEX idx_os_results_run ON os_results(run_id);
CREATE INDEX idx_os_results_os ON os_results(best_os);
CREATE INDEX idx_os_results_confidence ON os_results(confidence);
```

## 故障排查

### 问题：识别结果全为空

**可能原因**：
1. 目标防火墙阻止 TCP 探测
2. 网络不可达
3. nmap-os-db 未安装

**解决方案**：
```python
# 确认指纹库可用
from os_identify.nmap_fingerprints import get_os_fingerprints
fps = get_os_fingerprints()
print(f"指纹数: {len(fps)}")  # 应该 > 5000
```

### 问题：IPv6 无法识别

**可能原因**：
1. Raw socket 不支持 IPv6
2. 内核不支持

**解决方案**：
```python
# 系统会自动使用 nmap fallback
result = identify_os("2001:db8::1", use_nmap_fallback=True)
```

### 问题：置信度过低

**可能原因**：
1. 目标 OS 不在指纹库中
2. 网络环境导致 TTL 变化
3. 防火墙修改了 TCP 响应

**解决方案**：
- 检查 `target_features` 中的 TTL 值
- 使用 nmap 进行二次确认
- 参考候选列表中的其他匹配结果

## 更新日志

### 2026-03-22

- 修复数据库无效文件导致写入静默失败（WAL 不落盘问题）
- 修复报告文件未归档到用户可见目录（改为写入 `download/<user>/os_identify/`）
- 新增 `start_os_identify_from_batch()` 方法，修复参数名错误
- Web 平台重启后正确加载最新代码

### 2026-03-21

- 简化系统，移除服务探测功能
- 优化指纹匹配算法，提高置信度
- 新增可信度分析报告功能
- 支持 JSON 和 Markdown 格式导出
- 修复 nmap-os-db 解析问题
- IPv6 识别支持 nmap fallback

### 早期版本

- 初始版本包含 OS 识别 + 服务探测
- 基于 nmap 指纹库实现相似度匹配
