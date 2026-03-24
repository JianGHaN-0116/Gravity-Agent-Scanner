# CLI 服务启动 WebUI

在 `cli` 目录下提供一个统一启动面板，用于管理以下服务：

- scanner (`gravity-scanner`)
- agent (`agent/web_app.py`)
- network dashboard (`network_dashboard/app.py`)
- dbui (`dbui/app.py`)
- frp (`frp/frpc -c frpc.toml`)

## 启动方式

```bash
cd /home/mlnba4090/final/cli
python3 app.py
```

打开：

- http://127.0.0.1:10010

## 说明

- 页面支持单个服务启动/停止，也支持“全部启动/全部停止”。
- 每个服务卡片内置实时日志窗口，启动后自动滚动刷新。
- scanner 默认使用 `gravity-scanner/target/debug/gravity-scanner`；如果不存在，会自动回退到 `cargo run -- master --bind 0.0.0.0:3000`。
- 服务进程由当前 WebUI 进程托管，关闭该 WebUI 后，请重新进入面板管理服务状态。
- 可通过环境变量 `CLI_WEBUI_PORT` 修改端口，例如：`CLI_WEBUI_PORT=10011 python3 app.py`。
