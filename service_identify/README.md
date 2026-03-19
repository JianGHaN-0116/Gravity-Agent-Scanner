# service_identify

文档更新时间：2026-03-19

一个面向 IPv6 的 TCP/UDP 服务探测模块，直接使用本地指纹库做服务与 OS 识别，同时兼容本仓库 `agent/agent.py` 里的 `ServiceIdentifier` 调用接口。

## 当前能力

- TCP connect 扫描发现开放端口
- HTTP 指纹识别：状态行、`Server`、`Content-Type`、页面 `Title`
- TLS/HTTPS 识别：TLS 版本、Cipher、ALPN，必要时继续发起 HTTPS 请求
- SSH banner 识别
- SMTP / Redis / MySQL / RTSP 主动协议探针
- SSH 探测会先等服务端 banner，必要时补发客户端 `SSH-2.0` 字符串再读一次
- 在 root + scapy 环境下，支持原始 TCP 半连接/状态机级应用层确认，用于 `SYN` 可达但普通 `connect()` 被拒的端口
- 解析并利用系统自带的 `nmap-service-probes`
- 更强的版本指纹规则与正则匹配：会对 HTTP Server、SSH banner、SMTP banner、Redis INFO、MySQL 握手、RTSP Server 等字段做二次解析
- root + scapy 环境下自动启用原始 IPv6 TCP SYN 发现，非特权环境自动回退到 connect 扫描
- 简单设备画像推断：`web device` / `unix host`
- 任务状态文件按发现阶段和端口识别阶段持久化，支持按 `task_id` 更细粒度断点续扫
- 默认启用综合 UDP 扫描项：自动扫描 `nmap-service-probes` 中带端口定义的 UDP 协议端口集
- UDP 探测优先使用 `nmap-service-probes` 里的 UDP probe，并补充 DNS/mDNS、NTP、SNMP、CLDAP、SIP、SSDP、STUN、CoAP、memcached、TFTP、SQL Browser、IPMI RMCP 等内置探针/响应特征
- UDP 结果拆分为“观测状态”和“服务命中”；默认综合扫描不会把所有无响应端口都刷成 `open|filtered`
- 终端文本输出按 IP 流式打印：每个目标完成后立即输出该 IP 的结果，不再等整批结束
- Gravity Service Scan 文本输出

## Nmap 指纹库融合状态

- 已接入：`/usr/share/nmap/nmap-service-probes`
  现在会解析 Probe / match / softmatch / fallback / ports / sslports，并把匹配结果融入服务识别。
- 已接入：`/usr/share/nmap/nmap-os-db`
  现在会解析 MatchPoints / 指纹测试行，并结合原始 TCP/IP 采样结果做相似度打分，输出 `Device type` 和 `OS guess`。

这意味着：

- 服务识别能力已经开始借助 `nmap-service-probes` 增强。
- 已具备一版 OS 指纹能力：会对 open/closed 端口发送原始 TCP 探针，采集 `SEQ/OPS/WIN/ECN/T1-T7` 等字段并与 `nmap-os-db` 做加权匹配。
- 仍需说明：本项目目前是 IPv6 优先实现，而 Nmap 的 IPv6 OS 检测本身采用专门方法；这里的实现更接近“基于 `nmap-os-db` 语义的 best-effort OS 指纹匹配”，不是对 Nmap 内部 IPv6 机器学习模型的逐位复刻。
- 当 `SYN` 发现到端口开放，但后续应用层 `connect()` 被拒或超时时，会保留 `open` 结论，同时在版本列显示类似 `SYN-ACK; connect refused` 的证据摘要，避免重新退化成 `closed`。
- 对 SSH 和其他有首包 banner 的文本协议，会继续尝试原始 TCP `SYN -> ACK -> (可选 PSH)` 流程做二次确认。

## 命令行示例

说明：该模块的运行状态与产物仍主要落在 `runs/` 目录；数据库侧结果可通过 `/home/mlnba4090/final/dbui` 的只读数据控制台联动查看。

```bash
python -m service_identify 2001:da8:7005:395::44 -p 22,80,81,443,8080,8082,8088,8090
```

仅做操作系统识别：

```bash
python -m service_identify 2001:da8:7005:395::44 --scan-scope os
```

强制使用 SYN 发现：

```bash
python -m service_identify 2001:da8:7005:395::44 -p 22 --discovery-mode syn
```

使用激进时序做全端口扫描：

```bash
python -m service_identify 2001:da8:7005:395::43 -p all --timing aggressive
```

说明：

- `--timing auto` 是默认值
- 当 `-p all` 时会自动切到 `aggressive`
- 非全端口扫描默认仍使用 `normal`
- `--scan-scope os` 只做 OS 指纹，默认使用 `os-default` 端口集
- `--scan-scope service` 做 OS 指纹 + 服务探测

显式指定 UDP 端口：

```bash
python -m service_identify 2001:da8:7005:395::44 -p 22,80,443 --udp-ports 53,123
```

说明：

- `--udp-ports` 默认是 `udp-default`
- `--udp-ports none` 可关闭 UDP 扫描
- `--udp-ports all` 会扫描 `1-65535/udp`
- 手工指定的小端口集会保守输出无响应端口为 `open|filtered`
- 默认综合 UDP 扫描只把有响应/有命中的端口放进服务列表；无响应状态写入结果里的 `udp.observed_ports`

从文件读取目标：

```bash
python -m service_identify -f /home/mlnba4090/final/download/admin/alive_UJN.txt -p 22,80,443,8080,8443
```

输出完整 JSON：

```bash
python -m service_identify ::1 -p 18080,18081 --json
```

## 输出位置

状态文件默认写入：

```text
/home/mlnba4090/final/runs/agent/jobs/service_identify/<task_id>/state.json
```

内部断点续扫状态会额外写入：

```text
/home/mlnba4090/final/runs/agent/jobs/service_identify/<task_id>/runtime_state.json
```

这与 `agent/agent.py` 的 `identify_devices_and_services` 工具保持一致。

## 当前边界

- UDP 已经进入默认扫描项，但 `closed` / `filtered` 判定仍然不如 TCP 稳定，当前以 `响应 / 无响应 / 端口不可达` 为主
- `--udp-ports all` 的开销显著高于默认综合端口集，建议只在明确需要时启用
- 版本规则已经增强，但还没有覆盖所有应用协议
- 更复杂的数据库、消息队列和工业协议仍可以继续补探针
