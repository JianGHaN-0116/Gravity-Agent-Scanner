#!/usr/bin/env python3
"""
agent.py — IPv6 Intelligence Agent (LangChain / LangGraph 架构)

框架 : LangGraph ReAct Agent  +  LangChain Tool Calling
工具集:
  list_organizations      列出所有已知组织
  query_org_stats         查询指定组织的地址空间与扫描存活数
  submit_scan             将 IPv6 列表提交给 gravity-scanner 扫描
  get_batch_status        查询某批次的扫描进度
  get_alive_ips           获取某批次的存活 IP 列表
"""

from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import httpx
from pathlib import Path
from typing import Annotated

from langchain_core.messages import HumanMessage
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

# ─────────────────────────────────────────────────────────────
# 全局配置
# ─────────────────────────────────────────────────────────────

BASE_DIR         = Path("/home/mlnba4090/final")
MASTER_DB        = BASE_DIR / "master.db"
BATCH_DB_DIR     = BASE_DIR / "data"
ORG_MAPPING_FILE = Path(__file__).parent / "org_ipv6_mapping.json"
SCANNER_API      = "http://127.0.0.1:3000"
SCANNER_USER     = os.getenv("SCANNER_USER", os.getenv("SCANNER_USERNAME", "admin"))
SCANNER_PASSWORD = os.getenv("SCANNER_PASSWORD", "admin123")
SCANNER_TIMEOUT  = 10.0

# LLM 配置
LLM_API_KEY  = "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"
LLM_BASE_URL = "https://integrate.api.nvidia.com/v1"
LLM_MODEL    = "z-ai/glm4.7"

# ─────────────────────────────────────────────────────────────
# 底层辅助函数（被 Tool 调用，不直接暴露给 LLM）
# ─────────────────────────────────────────────────────────────

def _load_org_mapping() -> dict:
    with open(ORG_MAPPING_FILE, encoding="utf-8") as f:
        raw = json.load(f)
    return {k: v for k, v in raw.items() if not k.startswith("_")}


def _open_ro(db_path: Path):
    if not db_path.exists():
        return None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.OperationalError:
        return None


def _get_all_batches() -> list[dict]:
    api_data = _scanner_api_get("/api/batch")
    if isinstance(api_data, list):
        return [dict(row) for row in api_data]

    conn = _open_ro(MASTER_DB)
    if conn is None:
        return []
    with conn:
        rows = conn.execute(
            "SELECT id, name, status, total_targets, scanned_targets, alive_targets, created_at "
            "FROM batches ORDER BY created_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def _resolve_batch_db_path(batch_id: str) -> Path | None:
    db_path = BATCH_DB_DIR / f"batch_{batch_id}.db"
    if db_path.exists():
        return db_path
    if not BATCH_DB_DIR.exists():
        return None
    candidates = sorted(BATCH_DB_DIR.glob(f"batch_{batch_id[:8]}*.db"))
    return candidates[0] if candidates else None


def _query_alive_ips_from_db(db_path: Path) -> list[str]:
    conn = _open_ro(db_path)
    if conn is None:
        return []
    with conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "scan_results" in tables:
            rows = conn.execute("SELECT DISTINCT ip FROM scan_results").fetchall()
        elif "service_observations" in tables:
            rows = conn.execute(
                "SELECT DISTINCT ip FROM service_observations"
            ).fetchall()
        else:
            rows = []
    return [r["ip"] for r in rows if r["ip"]]


def _get_alive_ips_in_batch(batch_id: str) -> list[str]:
    txt = _scanner_api_get_text(f"/api/batch/{batch_id}/txt", use_auth=True)
    if txt:
        lines = [line.strip() for line in txt.splitlines() if line.strip()]
        if lines:
            return list(dict.fromkeys(lines))

    db_path = _resolve_batch_db_path(batch_id)
    if db_path is None:
        return []
    return _query_alive_ips_from_db(db_path)


def _get_alive_ips_by_org(org_name: str) -> list[str]:
    """直接从 scanner 各批次 DB 的 org 列查询存活地址（精确匹配）。"""
    result: list[str] = []
    seen: set[str] = set()

    if BATCH_DB_DIR.exists():
        for db_file in sorted(BATCH_DB_DIR.glob("batch_*.db")):
            conn = _open_ro(db_file)
            if conn is None:
                continue
            with conn:
                tables = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                rows = []
                if "scan_results" in tables:
                    cols = {
                        row[1]
                        for row in conn.execute(
                            "PRAGMA table_info(scan_results)"
                        ).fetchall()
                    }
                    if "org" in cols:
                        rows = conn.execute(
                            "SELECT DISTINCT ip FROM scan_results WHERE org = ?",
                            (org_name,),
                        ).fetchall()
                if not rows and "service_observations" in tables:
                    cols = {
                        row[1]
                        for row in conn.execute(
                            "PRAGMA table_info(service_observations)"
                        ).fetchall()
                    }
                    if "org" in cols:
                        rows = conn.execute(
                            "SELECT DISTINCT ip FROM service_observations WHERE org = ?",
                            (org_name,),
                        ).fetchall()
            for r in rows:
                ip = r["ip"]
                if ip and ip not in seen:
                    seen.add(ip)
                    result.append(ip)

    # 分布式部署回退：若本地 data 目录无对应数据，尝试通过 API 拉取并过滤。
    if result:
        return result
    batches = _scanner_api_get("/api/batch")
    if not isinstance(batches, list):
        return result

    for b in batches[:200]:
        bid = b.get("id")
        if not bid:
            continue
        records = _scanner_api_get(f"/api/batch/{bid}/export", use_auth=True, timeout=15.0)
        if not isinstance(records, list):
            continue
        for row in records:
            if not isinstance(row, dict):
                continue
            if row.get("org") != org_name:
                continue
            ip = str(row.get("ip") or "").strip()
            if ip and ip not in seen:
                seen.add(ip)
                result.append(ip)
    return result


def _filter_ips_by_prefixes(ips: list[str], prefixes: list[str]) -> list[str]:
    networks = []
    for p in prefixes:
        try:
            networks.append(ipaddress.ip_network(p, strict=False))
        except ValueError:
            pass
    result = []
    for ip_str in ips:
        try:
            addr = ipaddress.ip_address(ip_str)
            if any(addr in net for net in networks):
                result.append(ip_str)
        except ValueError:
            pass
    return result


def _calc_space(prefixes_info: list[dict]) -> int:
    total = 0
    for entry in prefixes_info:
        try:
            total += int(entry["address_space"])
        except (KeyError, ValueError):
            net = ipaddress.ip_network(entry["prefix"], strict=False)
            total += net.num_addresses
    return total


def _scanner_auth() -> tuple[str, str]:
    return SCANNER_USER, SCANNER_PASSWORD


def _scanner_api_get(path: str, use_auth: bool = False, timeout: float = SCANNER_TIMEOUT):
    try:
        auth = _scanner_auth() if use_auth else None
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            resp = client.get(f"{SCANNER_API}{path}", auth=auth)
        resp.raise_for_status()
        return resp.json()
    except Exception:
        return None


def _scanner_api_get_text(path: str, use_auth: bool = False, timeout: float = SCANNER_TIMEOUT) -> str | None:
    try:
        auth = _scanner_auth() if use_auth else None
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            resp = client.get(f"{SCANNER_API}{path}", auth=auth)
        if resp.status_code != 200:
            return None
        text = (resp.text or "").strip()
        return text if text else None
    except Exception:
        return None


def _submit_batch_file(file_path: str) -> tuple[str | None, str | None]:
    """
    通过 curl 提交批次文件到 gravity-scanner。
    scanner 的 /api/batch 会校验 Basic Auth，并在失败时返回 {"error": "..."}。
    返回值：(batch_id, error_message)。
    """
    if not Path(file_path).is_file():
        return None, f"提交文件不存在: {file_path}"

    user, password = _scanner_auth()
    cmd = [
        "curl", "-sS",
        "--connect-timeout", "5",
        "--max-time", "120",
        "--retry", "2",
        "--retry-delay", "1",
        "--retry-connrefused",
        "-H", "Accept: application/json",
        "-X", "POST",
        f"{SCANNER_API}/api/batch",
        "-u", f"{user}:{password}",
        "-F", f"file=@{file_path}",
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return None, "上传超时（60s），请检查网络或 Scanner 负载。"
    except Exception as e:
        return None, f"调用 curl 异常: {e}"

    stdout = (result.stdout or "").strip()
    stderr = (result.stderr or "").strip()

    if stdout:
        try:
            resp = json.loads(stdout)
        except json.JSONDecodeError:
            resp = None
    else:
        resp = None

    if isinstance(resp, dict):
        batch_id = resp.get("batch_id")
        if batch_id:
            return str(batch_id), None
        if resp.get("error"):
            return None, f"Scanner 拒绝提交: {resp['error']}"

    if result.returncode != 0:
        detail = stderr or stdout or f"curl exit code {result.returncode}"
        return None, f"curl 请求失败: {detail}"

    if stdout:
        return None, f"Scanner 返回无法识别的响应: {stdout}"
    return None, "Scanner 未返回内容，请检查服务日志。"


def _expand_prefix_to_targets(prefix_str: str, budget: int = 65536) -> tuple[list[str], str]:
    """
    将 IPv6 CIDR 前缀展开为扫描目标地址列表。
    策略：
      - host_bits <= 16 (即 /112 及更精确)：全量枚举，最多 budget 条
      - host_bits > 16：按步长采样，均匀覆盖整个地址空间，共 budget 条
    返回 (地址列表, 说明字符串)
    """
    try:
        net = ipaddress.ip_network(prefix_str, strict=False)
    except ValueError as e:
        return [], f"无效的前缀 '{prefix_str}': {e}"

    if net.version != 6:
        return [], f"'{prefix_str}' 不是 IPv6 前缀"

    total     = net.num_addresses
    net_int   = int(net.network_address)
    host_bits = 128 - net.prefixlen

    if total <= budget:
        # 全量枚举（小网段）
        targets = [str(ipaddress.IPv6Address(net_int + i)) for i in range(total)]
        desc = f"全量展开 {prefix_str}，共 {total:,} 个地址"
    else:
        # 按步长均匀采样
        step = total // budget
        targets = [
            str(ipaddress.IPv6Address(net_int + i * step))
            for i in range(budget)
        ]
        desc = (
            f"网段 {prefix_str} 共 2^{host_bits} 个地址，"
            f"按步长 {step:,} 采样 {budget:,} 个目标"
        )
    return targets, desc


# ─────────────────────────────────────────────────────────────
# LangChain Tools
# ─────────────────────────────────────────────────────────────

@tool
def list_organizations() -> str:
    """列出所有在组织映射文件中已知的组织名称及其 ASN 与前缀数量。"""
    orgs = _load_org_mapping()
    lines = ["已知组织列表：\n"]
    for name, data in orgs.items():
        asn = ", ".join(data.get("asn", []))
        prefix_count = len(data.get("prefixes", []))
        lines.append(f"  • {name}  (ASN: {asn}, 前缀数: {prefix_count})")
    return "\n".join(lines)


@tool
def query_org_stats(
    org_name: Annotated[str, "组织名称，支持模糊匹配，如 UJN、Google、CERNET"],
) -> str:
    """
    查询指定组织的 IPv6 地址空间信息与扫描存活地址数。
    优先从 scanner 数据库的 org 列直接查询（高效）；
    若旧数据库无 org 列则回退到子网过滤。
    返回：理论地址空间大小、覆盖前缀列表、存活地址总数及前 20 条示例。
    """
    orgs = _load_org_mapping()

    if org_name in orgs:
        matched = org_name
    else:
        candidates = [k for k in orgs if org_name.lower() in k.lower()]
        if len(candidates) == 0:
            return f"未找到组织 '{org_name}'。请先调用 list_organizations 获取可用列表。"
        if len(candidates) > 1:
            return f"找到多个匹配: {candidates}，请指定更精确的名称。"
        matched = candidates[0]

    data          = orgs[matched]
    prefixes_info = data.get("prefixes", [])
    prefix_strs   = [p["prefix"] for p in prefixes_info]
    total_space   = _calc_space(prefixes_info)

    # 优先：直接从 scanner DB 的 org 列查询（新版 scanner 写入了 org 字段）
    all_alive = _get_alive_ips_by_org(matched)

    # 回退：如果 org 列查询为空，再尝试子网过滤（兼容旧 DB）
    if not all_alive:
        batches = _get_all_batches()
        for b in batches:
            ips = _get_alive_ips_in_batch(b["id"])
            all_alive.extend(_filter_ips_by_prefixes(ips, prefix_strs))
        all_alive = list(dict.fromkeys(all_alive))

    result_lines = [
        f"组织: {matched}",
        f"ASN: {', '.join(data.get('asn', []))}",
        f"前缀: {', '.join(prefix_strs)}",
        f"理论地址空间: {total_space:,} 个地址",
        f"已扫描存活地址数: {len(all_alive)}",
    ]
    if all_alive:
        show = all_alive[:20]
        result_lines.append(f"\n存活地址示例（前 {len(show)} 条）：")
        result_lines.extend(f"  {ip}" for ip in show)
        if len(all_alive) > 20:
            result_lines.append(f"  … 共 {len(all_alive)} 条，可调用 query_org_alive_ips 获取完整列表")
    else:
        result_lines.append("\n暂无该组织的存活地址扫描记录。")

    return "\n".join(result_lines)


@tool
def query_org_alive_ips(
    org_name:  Annotated[str,  "组织名称，支持模糊匹配，如 UJN、Google"],
    max_count: Annotated[int,  "最多返回条数，0 表示返回全部"] = 0,
    save_file: Annotated[bool, "是否将完整结果保存到文件"] = False,
) -> str:
    """
    直接从 scanner 数据库查询指定组织的全部存活 IPv6 地址列表。
    数据来源为 gravity-scanner 扫描结果数据库（按 org 字段检索，速度快）。
    可选将结果保存到文件。
    """
    orgs = _load_org_mapping()

    if org_name in orgs:
        matched = org_name
    else:
        candidates = [k for k in orgs if org_name.lower() in k.lower()]
        if len(candidates) == 0:
            return f"未找到组织 '{org_name}'。请先调用 list_organizations 获取可用列表。"
        if len(candidates) > 1:
            return f"找到多个匹配: {candidates}，请指定更精确的名称。"
        matched = candidates[0]

    all_alive = _get_alive_ips_by_org(matched)

    # 回退：旧 DB 无 org 列时用子网过滤
    if not all_alive:
        prefix_strs = [p["prefix"] for p in orgs[matched].get("prefixes", [])]
        batches = _get_all_batches()
        for b in batches:
            ips = _get_alive_ips_in_batch(b["id"])
            all_alive.extend(_filter_ips_by_prefixes(ips, prefix_strs))
        all_alive = list(dict.fromkeys(all_alive))

    if not all_alive:
        return f"组织 {matched} 暂无存活地址扫描记录。"

    total = len(all_alive)

    # 超过阈值时强制自动保存，避免将海量 IP 塞入 LLM 上下文导致 token 超限
    AUTO_SAVE_THRESHOLD = 500
    if total > AUTO_SAVE_THRESHOLD:
        save_file = True

    # 返回给 LLM 的条数：max_count=0 时使用默认预览上限 100
    DISPLAY_CAP = max_count if max_count > 0 else 100
    display = all_alive[:DISPLAY_CAP]

    lines = [f"组织 {matched} 存活地址（共 {total:,} 条）："]
    lines.extend(f"  {ip}" for ip in display)
    if total > DISPLAY_CAP:
        lines.append(f"  … 共 {total:,} 条，此处仅展示前 {DISPLAY_CAP} 条")

    if save_file:
        out_path = BASE_DIR / f"alive_{matched}.txt"
        out_path.write_text("\n".join(all_alive))
        lines.append(f"\n✅ 完整列表（{total:,} 条）已保存到: {out_path}")

    return "\n".join(lines)


@tool
def submit_scan(
    ipv6_list: Annotated[
        str,
        "IPv6 地址列表（每行一个，支持混入 CIDR 网段行如 2001:da8::/32），或传入 '文件:<绝对路径>'"
    ],
    cidr_budget: Annotated[int, "遇到 CIDR 行时每个网段最多展开多少个地址，默认 65536"] = 65536,
) -> str:
    """
    将 IPv6 地址列表提交给 gravity-scanner Master 进行扫描。
    支持三种输入格式（可混合）：
      1. 逐行 IPv6 地址
      2. CIDR 网段（如 2001:da8:7005::/48），会自动展开为目标地址
      3. '文件:<绝对路径>' 使用已有文件（文件中同样支持混合格式）
    返回 batch_id 以供后续调用 get_batch_status / get_alive_ips。
    """
    if _scanner_api_get("/api/stats") is None:
        return f"gravity-scanner Master 不可达（{SCANNER_API}），请先启动 Scanner。"

    use_tmp = False
    expand_notes: list[str] = []

    if ipv6_list.startswith("文件:"):
        file_path = ipv6_list[3:].strip()
        if not Path(file_path).is_file():
            return f"文件不存在: {file_path}"
        raw_lines = Path(file_path).read_text().splitlines()
        # 文件中也支持 CIDR 行，展开后写临时文件
        final_ips = _resolve_mixed_lines(raw_lines, cidr_budget, expand_notes)
        if raw_lines and all('/' in l for l in raw_lines if l.strip()):
            # 全是 CIDR，需要重新写临时文件
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, dir=BASE_DIR)
            tmp.write("\n".join(final_ips))
            tmp.flush()
            file_path = tmp.name
            use_tmp = True
        count = len(final_ips)
    else:
        raw_lines = [l.strip() for l in ipv6_list.splitlines() if l.strip()]
        if not raw_lines:
            return "未提供任何 IPv6 地址或网段。"
        final_ips = _resolve_mixed_lines(raw_lines, cidr_budget, expand_notes)
        if not final_ips:
            return "解析后无有效目标地址，请检查输入格式。"
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, dir=BASE_DIR)
        tmp.write("\n".join(final_ips))
        tmp.flush()
        file_path = tmp.name
        count = len(final_ips)
        use_tmp = True

    batch_id, submit_error = _submit_batch_file(file_path)

    if use_tmp:
        try:
            os.unlink(file_path)
        except OSError:
            pass

    if not batch_id:
        return f"提交失败：{submit_error or '请检查 Scanner 日志。'}"

    notes_str = ("\n" + "\n".join(f"  • {n}" for n in expand_notes)) if expand_notes else ""
    return (
        f"批次已创建！\n"
        f"batch_id  : {batch_id}\n"
        f"提交地址数: {count:,}\n"
        f"{notes_str}\n"
        f"可调用 get_batch_status(batch_id) 轮询进度。"
    )


def _resolve_mixed_lines(
    lines: list[str],
    budget: int,
    notes: list[str],
) -> list[str]:
    """将混合了裸 IP 和 CIDR 的行列表解析为纯 IP 列表。"""
    result: list[str] = []
    seen: set[str] = set()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if '/' in line:
            # CIDR 网段
            ips, desc = _expand_prefix_to_targets(line, budget)
            notes.append(desc)
            for ip in ips:
                if ip not in seen:
                    seen.add(ip)
                    result.append(ip)
        else:
            # 裸 IP 地址
            if line not in seen:
                seen.add(line)
                result.append(line)
    return result


@tool
def submit_scan_prefix(
    prefixes: Annotated[
        str,
        "IPv6 CIDR 前缀列表，每行一个，如：2001:da8:7005::/48\n2001:da8:700e::/48"
    ],
    budget: Annotated[
        int,
        "每个前缀最多展开多少个目标地址（默认 65536；小网段自动全量展开）"
    ] = 65536,
) -> str:
    """
    将一个或多个 IPv6 CIDR 网段展开为目标地址并提交给 gravity-scanner 扫描。
    适合直接扫描某个组织的地址段，如 submit_scan_prefix('2001:da8:7005::/48')。
    小网段（host 位 ≤16）全量枚举；大网段按均匀步长采样 budget 个地址。
    返回 batch_id 以供后续查询进度。
    """
    if _scanner_api_get("/api/stats") is None:
        return f"gravity-scanner Master 不可达（{SCANNER_API}），请先启动 Scanner。"

    prefix_list = [l.strip() for l in prefixes.splitlines() if l.strip()]
    if not prefix_list:
        return "未提供任何前缀。"

    all_ips: list[str] = []
    notes: list[str] = []
    seen: set[str] = set()

    for pfx in prefix_list:
        ips, desc = _expand_prefix_to_targets(pfx, budget)
        notes.append(desc)
        for ip in ips:
            if ip not in seen:
                seen.add(ip)
                all_ips.append(ip)

    if not all_ips:
        return "所有前缀展开后无有效地址，请检查输入。\n" + "\n".join(notes)

    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, dir=BASE_DIR)
    tmp.write("\n".join(all_ips))
    tmp.flush()
    file_path = tmp.name

    batch_id, submit_error = _submit_batch_file(file_path)
    try:
        os.unlink(file_path)
    except OSError:
        pass

    if not batch_id:
        return f"提交失败：{submit_error or '请检查 Scanner 日志。'}"

    notes_str = "\n".join(f"  • {n}" for n in notes)
    return (
        f"批次已创建！\n"
        f"batch_id  : {batch_id}\n"
        f"提交地址数: {len(all_ips):,}\n"
        f"展开详情:\n{notes_str}\n"
        f"可调用 get_batch_status(batch_id) 轮询进度。"
    )


@tool
def get_batch_status(
    batch_id: Annotated[str, "批次 ID，由 submit_scan 返回"],
) -> str:
    """查询指定扫描批次的当前状态（Running / Completed / Stopped）及进度数字。"""
    batches = _scanner_api_get("/api/batch")
    if batches is None:
        batches = _get_all_batches()

    for b in batches:
        bid = str(b.get("id", ""))
        if not bid:
            continue
        status_raw = str(b.get("status", "unknown"))
        status = status_raw.lower()
        if bid == batch_id or bid.startswith(batch_id):
            return (
                f"批次 {b['id']}\n"
                f"状态    : {status_raw} ({status})\n"
                f"总目标  : {b.get('total_targets', '?')}\n"
                f"已扫描  : {b.get('scanned_targets', '?')}\n"
                f"存活数  : {b.get('alive_targets', '?')}\n"
                f"创建时间: {b.get('created_at', '?')}"
            )
    return f"未找到 batch_id={batch_id}，请确认 ID 是否正确。"


@tool
def get_alive_ips(
    batch_id:  Annotated[str, "批次 ID"],
    max_count: Annotated[int, "最多返回多少条，默认 50"] = 50,
    save_file: Annotated[bool, "是否将完整结果保存到文件"] = False,
) -> str:
    """获取指定扫描批次的存活 IP 列表，可选保存到文件。"""
    ips = _get_alive_ips_in_batch(batch_id)

    if not ips:
        return f"批次 {batch_id} 暂无存活地址（可能仍在扫描中）。"

    total = len(ips)

    # 超过阈值时强制自动保存
    AUTO_SAVE_THRESHOLD = 500
    if total > AUTO_SAVE_THRESHOLD:
        save_file = True

    # 默认预览 50 条，避免超出 LLM context
    DISPLAY_CAP = max_count if max_count > 0 else 50
    msg_lines = [f"批次 {batch_id} 存活地址（共 {total:,} 条）："]
    for ip in ips[:DISPLAY_CAP]:
        msg_lines.append(f"  {ip}")
    if total > DISPLAY_CAP:
        msg_lines.append(f"  … 共 {total:,} 条，此处仅展示前 {DISPLAY_CAP} 条")

    if save_file:
        out_path = BASE_DIR / f"alive_{batch_id[:8]}.txt"
        out_path.write_text("\n".join(ips))
        msg_lines.append(f"\n✅ 完整列表（{total:,} 条）已保存到: {out_path}")

    return "\n".join(msg_lines)


# ─────────────────────────────────────────────────────────────
# LangGraph ReAct Agent
# ─────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """你是一个专业的 IPv6 网络情报助手，名叫 GravityAgent。
你可以使用以下工具帮助用户完成 IPv6 地址空间查询与扫描任务：

工具说明：
- list_organizations   : 列出所有可查询的组织
- query_org_stats      : 查询某组织的 IPv6 地址空间大小与已扫描存活地址数（含前 20 条示例）
- query_org_alive_ips  : 从 scanner 数据库直接获取某组织的完整存活地址列表，可保存到文件
- submit_scan          : 提交 IPv6 地址列表（支持逐行裸 IP、CIDR 网段、混合或文件路径）
- submit_scan_prefix   : 专门用于提交一个或多个 CIDR 网段进行扫描，支持自定义采样预算
- get_batch_status     : 查询扫描批次的当前进度
- get_alive_ips        : 获取某批次扫描到的存活 IP 列表

交互原则：
1. 当用户询问某组织的存活地址时，优先调用 query_org_alive_ips 从 scanner 数据库直接查询。
2. 当用户提供 CIDR 网段（含 '/' 的字符串）要求扫描时，调用 submit_scan_prefix；若用户提供混合输入则调用 submit_scan。
3. 提交大网段前，先告知用户将采样多少个目标地址，再执行提交。
4. 展示大数字时使用千位分隔符，地址列表超过 20 条时先给摘要并提示可保存文件。
5. ⚠️ 重要：当用户要求获取「完整」或「全量」地址列表时，必须以 save_file=True 调用工具，
   工具会自动将完整列表保存到文件并返回文件路径，切勿将海量 IP 列表直接输出到对话中。
6. 完成一项任务后，主动询问是否需要进一步操作。
"""


def build_agent():
    # 显式传入 httpx client，使用 HTTP 代理（绕过系统 socks5h 环境变量）
    _proxy = "http://127.0.0.1:7890"
    http_client       = httpx.Client(proxy=_proxy)
    http_async_client = httpx.AsyncClient(proxy=_proxy)

    llm = ChatOpenAI(
        model=LLM_MODEL,
        temperature=0,
        api_key=LLM_API_KEY,
        base_url=LLM_BASE_URL,
        http_client=http_client,
        http_async_client=http_async_client,
    )

    tools = [
        list_organizations,
        query_org_stats,
        query_org_alive_ips,
        submit_scan,
        submit_scan_prefix,
        get_batch_status,
        get_alive_ips,
    ]

    return create_react_agent(
        model=llm,
        tools=tools,
        prompt=SYSTEM_PROMPT,
    )


# ─────────────────────────────────────────────────────────────
# 多轮对话主循环
# ─────────────────────────────────────────────────────────────

BANNER = """\033[96m
╔══════════════════════════════════════════════════════════╗
║       GravityAgent — IPv6 Intelligence Assistant         ║
║       LangGraph ReAct + GPT-4o  |  gravity-scanner       ║
╚══════════════════════════════════════════════════════════╝
\033[0m输入 \033[93mq\033[0m 或 \033[93mexit\033[0m 退出。\n"""


def main() -> None:
    print(BANNER)
    agent = build_agent()

    # 维护完整对话历史，支持多轮上下文
    conversation_history: list = []

    while True:
        try:
            user_input = input("\033[1m\033[93m你 ▸\033[0m ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n\033[2m再见！\033[0m\n")
            break

        if not user_input:
            continue
        if user_input.lower() in ("q", "quit", "exit", "退出"):
            print("\033[2m再见！\033[0m\n")
            break

        conversation_history.append(HumanMessage(content=user_input))

        try:
            response = agent.invoke({"messages": conversation_history})
            # 取最后一条 AI 消息打印
            for msg in reversed(response["messages"]):
                if msg.type == "ai" and msg.content:
                    print(f"\n\033[92mGravityAgent ▸\033[0m {msg.content}\n")
                    break
            # 将完整消息历史（含 tool call 记录）保留供下一轮使用
            conversation_history = response["messages"]
        except Exception as e:
            print(f"\033[91m  ✘  Agent 出错: {e}\033[0m")


if __name__ == "__main__":
    main()
