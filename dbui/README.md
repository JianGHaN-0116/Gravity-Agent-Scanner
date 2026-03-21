# Gravity Data Console

更新时间：2026-03-19

独立的数据可视化 WebUI，用于只读浏览：

- 项目里的所有 SQLite 数据库文件
- gravity-scanner 的 PostgreSQL 主库

## 启动

```bash
cd /home/mlnba4090/final/dbui
python3 app.py
```

默认监听 `0.0.0.0:5055`，可通过 `PORT` 改端口：

```bash
PORT=8091 python3 app.py
```

## PostgreSQL 配置

启动时会按下面顺序取默认连接串：

1. `DBUI_POSTGRES_URL`
2. `GRAVITY_DB_URL`
3. `DATABASE_URL`
4. `postgres://gravity:gravity@127.0.0.1:5432/gravity_scanner`
```
BEGIN;
TRUNCATE TABLE
  result_spool,
  scan_tasks,
  scan_range_leases,
  scan_ipv6_range_leases,
  scan_task_ranges,
  scan_task_ipv6_ranges,
  batches;
COMMIT;
```

也可以在页面顶部直接修改并测试。

## 功能

- 自动发现仓库内的 SQLite `.db/.sqlite/.sqlite3`
- 浏览表、列、分页数据
- 搜索当前表
- 查看列值分布图
- 运行只读 SQL（仅允许 `SELECT` / `WITH`）
- 当前布局已按“固定侧栏 + 可收缩主工作区”优化，避免中等宽度下的双栏重叠
