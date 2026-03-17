# DNS Server Find

`dns_server_find` 提供一条独立于 `gravity-scanner` 批次库的自动化流水线，用于：

1. 把 IPv4 前缀切分成多个 `gravity-scanner` 批次扫描。
2. 从扫描结果中提取 `port=53` 的 IPv4 DNS 服务器。
3. 对 IPv4 地址做 PTR 反查，获取对应主机名。
4. 对主机名做 AAAA 解析，得到候选 IPv6 地址。
5. 直接向 IPv6:53 发送 DNS 请求，判定该服务器是否可视为 `dual_stack` / `single_stack` / `unknown`。

## 文件

- DB: `dns_server_find/dns_server_find.db`
- Worker/runtime 临时文件: `dns_server_find/runtime/`
- 代码入口: `dns_server_find/pipeline.py`
- IPv4 展开脚本: `dns_server_find/expand_public_ipv4.py`

## 主要表

- `dns_runs`: 自动化流程 run 元数据与进度统计
- `dns_batches`: run 对应的 `gravity-scanner` 批次映射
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

- `dual_stack`: IPv4 DNS 存活，且至少一个 AAAA 对应 IPv6 能成功响应 DNS 请求
- `single_stack`: PTR/AAAA 路径可走通，但未发现可工作的 IPv6 DNS 服务，或明确没有 AAAA
- `unknown`: PTR 无法确认，或 AAAA 查询失败导致无法可靠判定

## IPv4 展开脚本

如果你需要把 `0.0.0.0/0` 按地址逐行展开，并跳过私有地址，可直接用：

```bash
python3 /home/mlnba4090/final/dns_server_find/expand_public_ipv4.py \
  --cidr 0.0.0.0/0 \
  --output /tmp/public_ipv4.txt
```

常用参数：

- `--start-ip 8.8.8.8`: 从某个地址继续展开
- `--limit 1000000`: 最多输出多少条
- `--exclude-special-use`: 额外排除常见特殊用途网段
- `--include-private`: 不排除 RFC1918 私有地址

示例：只生成前 100 万条、并排除常见特殊用途地址：

```bash
python3 /home/mlnba4090/final/dns_server_find/expand_public_ipv4.py \
  --cidr 0.0.0.0/0 \
  --output /tmp/public_ipv4_first_1m.txt \
  --limit 1000000 \
  --exclude-special-use
```
