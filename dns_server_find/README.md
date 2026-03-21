# DNS Server Find

文档更新时间：2026-03-19

`dns_server_find` 提供一条独立于 `gravity-scanner` 批次库的自动化流水线，用于：

1. 把 IPv4 前缀切分成多个 `gravity-scanner` 批次扫描。
2. 先探测 `53/tcp` 或 `53/udp` 是否命中，再从扫描结果中提取 `port=53` 的 IPv4 DNS 候选。
3. 对 IPv4 候选直接发起 DNS Query，只有确认有 DNS 响应才继续。
4. 对已确认的 IPv4 地址做 PTR 反查，获取对应主机名。
5. 对主机名做 AAAA 解析，得到候选 IPv6 地址。
6. 对候选 IPv6 直接发送 DNS Query，判定该服务器是否可视为 `dual_stack` / `single_stack` / `unknown`。

当前提交策略是流式的：

1. 接收 CIDR 网段后，不做全量展开落盘。
2. 按整数地址范围顺序推进，默认每 `1,000,000` 个 IPv4 地址生成一个临时 CSV。
3. 每生成一个 CSV 就立刻提交给 `gravity-scanner`，默认不等待前一批扫描结束，会边展开边持续提交。
4. `gravity-scanner` 批次名称按 `网段 + 提交序号` 命名，例如 `0.0.0.0_0_000001`、`0.0.0.0_0_000002`。

## 文件

- DB: `dns_server_find/dns_server_find.db`
- Worker/runtime 临时文件: `dns_server_find/runtime/`
- 代码入口: `dns_server_find/pipeline.py`
- IP 展开脚本: `dns_server_find/expand_public_ipv4.py`（已支持 IPv4 / IPv6）
- 可视化查看：可通过 `/home/mlnba4090/final/dbui` 里的独立数据控制台直接只读浏览该 SQLite

## 主要表

- `dns_runs`: 自动化流程 run 元数据与进度统计
- `dns_batches`: run 对应的 `gravity-scanner` 批次映射
  现在会额外记录 `batch_name` 和 `batch_seq`
- `dns_ipv4_servers`: 发现到的 IPv4 DNS 服务器
- `dns_hostnames`: PTR 反查得到的域名
- `dns_ipv6_candidates`: AAAA 解析出的 IPv6 与 DNS 测试结果

## Agent 接口

`agent.py` 已新增工具：

- `start_dns_server_discovery`
- `list_dns_server_discovery_runs`
- `get_dns_server_discovery_status`
- `get_dns_server_discovery_results`

## Web API

`agent/web_app.py` 已新增接口：

- `POST /api/dns_discovery/start`
- `GET /api/dns_discovery/runs`
- `GET /api/dns_discovery/run/<run_id>`
- `GET /api/dns_discovery/run/<run_id>/results`

## 判定规则

- `dual_stack`: `53/tcp` 或 `53/udp` 命中后，IPv4 DNS Query 成功，且至少一个 AAAA 对应 IPv6 能成功响应 DNS Query
- `single_stack`: IPv4 DNS Query 成功，PTR/AAAA 路径可走通，但未发现可工作的 IPv6 DNS 服务，或明确没有 AAAA
- `unknown`: IPv4 的 PTR 无法确认，或 AAAA 查询失败导致无法可靠判定

## IP 展开脚本

如果你需要把 IPv4 或 IPv6 CIDR 按地址逐行展开，并按选项跳过私有地址，可直接用：

```bash
python3 /home/mlnba4090/final/dns_server_find/expand_public_ipv4.py \
  --cidr 0.0.0.0/0 \
  --output /tmp/public_ipv4.txt
```

IPv6 示例：

```bash
python3 /home/mlnba4090/final/dns_server_find/expand_public_ipv4.py \
  --cidr 2001:db8::/120 \
  --output /tmp/public_ipv6.csv \
  --format csv
```

常用参数：

- `--start-ip 8.8.8.8`: 从某个地址继续展开
- `--limit 1000000`: 最多输出多少条
- `--exclude-special-use`: 额外排除常见特殊用途网段
- `--include-private`: 不排除 RFC1918 私有地址
- IPv6 下 `--include-private` 对应是否包含 `fc00::/7`（ULA）
- `--format csv`: 以 CSV 输出，只有一列 `ip`
- `--threads 4`: 使用多线程按 chunk 格式化后顺序写出
- `--chunk-size 262144`: 每个处理块包含多少个地址

示例：只生成前 100 万条、并排除常见特殊用途地址：

```bash
python3 /home/mlnba4090/final/dns_server_find/expand_public_ipv4.py \
  --cidr 0.0.0.0/0 \
  --output /tmp/public_ipv4_first_1m.txt \
  --limit 1000000 \
  --exclude-special-use
```

示例：多线程导出 CSV：

```bash
python3 /home/mlnba4090/final/dns_server_find/expand_public_ipv4.py \
  --cidr 0.0.0.0/0 \
  --output /tmp/public_ipv4.csv \
  --format csv \
  --threads 4 \
  --chunk-size 262144 \
  --exclude-special-use
```
