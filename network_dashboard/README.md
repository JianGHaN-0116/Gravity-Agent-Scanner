# network_dashboard

一个用于监测设备网络情况的轻量 Web UI。

## 功能

- 双页面：`/realtime` 实时监测、`/history` 历史查询
- 主机信息：主机名、IP、运行时长
- TCP 概览：总连接数、ESTABLISHED、LISTEN
- 实时速率：总下载/上传速率（每 2 秒刷新）
- 网卡明细：每个接口的累计收发字节和报文数
- 主要网口 `eno1` 详情：链路状态、速率、双工、MTU、MAC、IPv4/IPv6、错误与丢包
- 历史持久化：自动保存最近 14 天网卡流量快照（SQLite）
- 图表查询：支持按时间范围加载 `eno1` 的流量走势图与速率走势图（1h/6h/24h/7d/14d）
- 图表规格：实时与历史图表均为固定尺寸，Y 轴按数据动态伸缩

## 运行方式

1. 安装依赖：

```bash
pip install -r requirements.txt
```

2. 启动服务：

```bash
python app.py
```

3. 打开浏览器：

- 实时页：http://127.0.0.1:7077/realtime
- 历史页：http://127.0.0.1:7077/history

## 说明

- 当前实现基于 Linux 的 `/proc` 文件系统（如 `/proc/net/dev`、`/proc/net/tcp`）。
- `eno1` IP 信息通过 `ip -j addr show eno1` 获取，请确保系统有 `ip` 命令。
- 历史数据库文件为 `traffic_history.db`，位于项目根目录。
- 如需部署到生产环境，建议关闭 `debug=True` 并通过 Gunicorn/Nginx 进行托管。
