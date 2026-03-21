#!/usr/bin/env python3
"""
agent.py — GravityAgent (LangChain / LangGraph 架构)

框架 : LangGraph ReAct Agent  +  LangChain Tool Calling
工具集:
  list_organizations      列出所有已知组织
  query_org_stats         查询指定组织的地址空间与扫描存活数
  mine_org_patterns_6graph  基于 6Graph 对组织存活地址做模式挖掘
  mine_org_patterns_6forest 基于 6Forest 对组织存活地址做模式挖掘
  mine_org_patterns_entropy_ip 基于 Entropy/IP 对组织存活地址做模式挖掘
  predict_org_candidates_6graph 基于 6Graph 生成候选地址
  predict_org_candidates_6forest 基于 6Forest 生成候选地址
  predict_org_candidates_entropy_ip 基于 Entropy/IP 生成候选地址
  predict_org_candidates_6sense 基于 6Sense 生成候选地址
  predict_candidates_from_file 从本地种子文件生成候选地址
  submit_scan             将 IPv4/IPv6 列表提交给 gravity-scanner 扫描
  get_batch_status        查询某批次的扫描进度
  get_alive_ips           获取某批次的存活 IP 列表
"""

from __future__ import annotations

import ipaddress
import json
import os
import random
import re
import sqlite3
import subprocess
import sys
import httpx
from datetime import datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

AGENT_DIR = Path(__file__).resolve().parent
REPO_ROOT = AGENT_DIR.parent
for _path in (AGENT_DIR, REPO_ROOT):
    _path_str = str(_path)
    if _path_str not in sys.path:
        sys.path.insert(0, _path_str)

from entropy_ip import EntropyIPError, EntropyIPMiner
from langchain_core.messages import HumanMessage
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent
from dns_server_find import get_dns_discovery_manager
from dns_server_find.cidr_utils import expand_ipv4_int_range, iter_ipv4_chunk_bounds
from os_identify import get_os_identify_manager, RUNTIME_DIR as _OS_RUNTIME_DIR
from postgres_fallback import list_batches as pg_list_batches
from runtime_paths import (
    agent_export_path, agent_temp_path, ensure_runtime_roots,
    get_current_user, user_result_path,
    FEATURE_ALIVE, FEATURE_PATTERNS, FEATURE_CANDIDATES,
    FEATURE_OS_IDENTIFY, FEATURE_BATCH,
)
from sixforest import SixForestError, SixForestMiner
from sixgraph import SixGraphError, SixGraphMiner
from sixsense import SixSenseError, SixSenseMiner

# ─────────────────────────────────────────────────────────────
# 全局配置
# ─────────────────────────────────────────────────────────────

BASE_DIR         = REPO_ROOT
MASTER_DB        = BASE_DIR / "master.db"
BATCH_DB_DIR     = BASE_DIR / "data"
ORG_MAPPING_FILE = AGENT_DIR / "org_ipv6_mapping.json"
SCANNER_API      = "http://127.0.0.1:3000"
SCANNER_DB_URL   = os.getenv("GRAVITY_DB_URL", os.getenv("DATABASE_URL", "postgres://gravity:gravity@127.0.0.1:5432/gravity_scanner"))
SCANNER_USER     = os.getenv("SCANNER_USER", os.getenv("SCANNER_USERNAME", "admin"))
SCANNER_PASSWORD = os.getenv("SCANNER_PASSWORD", "admin123")
SCANNER_TIMEOUT  = 10.0
PREDICTION_SCANNER_USER = "realtime"
PREDICTION_SCANNER_PASSWORD = "realtime"
LLM_HTTP_TIMEOUT_SEC = float(os.getenv("LLM_HTTP_TIMEOUT_SEC", "7200"))
MAX_SCANNER_SCAN_PORTS = 64

ensure_runtime_roots()

# LLM 配置
LLM_API_KEY  = "sk-cp-Kjf5d55fJBy7Vg9eMOysMUoKX8dhPQyKSwGwQNkSMJ6BuSdGzy7xwJVLhnCiRpiHSW1wCE2Pp12YRLVsHSjBgFrBvtmHjIyzUN6eg69XhgA-KNJWFY8855g"
LLM_BASE_URL = "https://api.minimaxi.com/v1"
LLM_MODEL    = "MiniMax-M2.5"

# ─────────────────────────────────────────────────────────────
# 底层辅助函数（被 Tool 调用，不直接暴露给 LLM）
# ─────────────────────────────────────────────────────────────

def _load_org_mapping() -> dict:
    with open(ORG_MAPPING_FILE, encoding="utf-8") as f:
        raw = json.load(f)
    return {k: v for k, v in raw.items() if not k.startswith("_")}


def _canonical_ip(ip_str: str) -> str | None:
    try:
        return str(ipaddress.ip_address(ip_str))
    except ValueError:
        return None


def _normalize_ip_list(addrs: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in addrs:
        ip = _canonical_ip(str(raw).strip())
        if not ip or ip in seen:
            continue
        seen.add(ip)
        out.append(ip)
    return out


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

    pg_rows = pg_list_batches(limit=200, db_url=SCANNER_DB_URL)
    if isinstance(pg_rows, list):
        return [dict(row) for row in pg_rows]

    conn = _open_ro(MASTER_DB)
    if conn is None:
        return []
    with conn:
        rows = conn.execute(
            "SELECT id, name, status, total_targets, scanned_targets, alive_targets, created_at, scan_ports, scan_icmp, scan_parallel_probes "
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
    return _normalize_ip_list([r["ip"] for r in rows if r["ip"]])


def _count_alive_reason_from_db(db_path: Path, reason: str) -> int:
    conn = _open_ro(db_path)
    if conn is None:
        return 0
    with conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "service_observations" in tables:
            cols = {
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(service_observations)"
                ).fetchall()
            }
            if "alive_reason" in cols:
                row = conn.execute(
                    "SELECT COUNT(DISTINCT ip) AS cnt FROM service_observations WHERE alive_reason = ?",
                    (reason,),
                ).fetchone()
                return int((row["cnt"] if row else 0) or 0)
        if "scan_results" in tables:
            cols = {
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(scan_results)"
                ).fetchall()
            }
            if "alive_reason" in cols:
                row = conn.execute(
                    "SELECT COUNT(DISTINCT ip) AS cnt FROM scan_results WHERE alive_reason = ?",
                    (reason,),
                ).fetchone()
                return int((row["cnt"] if row else 0) or 0)
    return 0


def _count_alive_reason_in_batch(batch_id: str, reason: str = "ssh_banner") -> int:
    db_path = _resolve_batch_db_path(batch_id)
    if db_path is not None:
        return _count_alive_reason_from_db(db_path, reason)

    records = _scanner_api_get(f"/api/batch/{batch_id}/export", use_auth=True, timeout=15.0)
    if not isinstance(records, list):
        return 0
    matched = {
        str(row.get("ip") or "").strip()
        for row in records
        if isinstance(row, dict)
        and str(row.get("alive_reason") or "").strip() == reason
        and str(row.get("ip") or "").strip()
    }
    return len(matched)


def _get_alive_ips_in_batch(batch_id: str) -> list[str]:
    txt = _scanner_api_get_text(f"/api/batch/{batch_id}/txt", use_auth=True)
    if txt:
        lines = _normalize_ip_list(txt.splitlines())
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


def _get_alive_ips_for_org(org_name: str, prefixes: list[str]) -> list[str]:
    """
    先按 org 标签读取，再按组织前缀做一次硬过滤。
    这样可以屏蔽历史库中误标 org 的脏数据。
    """
    tagged = _get_alive_ips_by_org(org_name)
    if tagged:
        filtered = _filter_ips_by_prefixes(tagged, prefixes)
        if filtered:
            return list(dict.fromkeys(filtered))

    batches = _get_all_batches()
    result: list[str] = []
    for b in batches:
        ips = _get_alive_ips_in_batch(b["id"])
        result.extend(_filter_ips_by_prefixes(ips, prefixes))
    return list(dict.fromkeys(result))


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


def _parse_scanner_ports_spec(spec: str) -> tuple[list[int], str | None]:
    raw = (spec or "").strip()
    if not raw:
        return [], None

    ports: list[int] = []
    seen: set[int] = set()
    tokens = [tok.strip() for tok in re.split(r"[\s,]+", raw) if tok.strip()]
    if not tokens:
        return [], None

    for token in tokens:
        if "-" in token:
            start_raw, end_raw = token.split("-", 1)
            try:
                start = int(start_raw.strip())
                end = int(end_raw.strip())
            except ValueError:
                return [], f"无效端口范围: {token}"
            if start <= 0 or end <= 0 or start > 65535 or end > 65535:
                return [], f"端口必须在 1-65535 之间: {token}"
            lo, hi = (start, end) if start <= end else (end, start)
            for port in range(lo, hi + 1):
                if port not in seen:
                    seen.add(port)
                    ports.append(port)
                    if len(ports) > MAX_SCANNER_SCAN_PORTS:
                        return [], f"指定端口过多，最多允许 {MAX_SCANNER_SCAN_PORTS} 个"
        else:
            try:
                port = int(token)
            except ValueError:
                return [], f"无效端口: {token}"
            if port <= 0 or port > 65535:
                return [], f"端口必须在 1-65535 之间: {token}"
            if port not in seen:
                seen.add(port)
                ports.append(port)
                if len(ports) > MAX_SCANNER_SCAN_PORTS:
                    return [], f"指定端口过多，最多允许 {MAX_SCANNER_SCAN_PORTS} 个"

    return ports, None


def _parse_toggle_mode(name: str, mode: str | None) -> tuple[bool | None, str | None]:
    raw = (mode or "").strip().lower()
    if not raw or raw == "auto":
        return None, None
    if raw in {"1", "true", "on", "yes", "enable", "enabled"}:
        return True, None
    if raw in {"0", "false", "off", "no", "disable", "disabled"}:
        return False, None
    return None, f"{name} 仅支持 auto / on / off。"


def _parse_icmp_mode(mode: str | None) -> tuple[bool | None, str | None]:
    return _parse_toggle_mode("icmp", mode)


def _parse_parallel_probes_mode(mode: str | None) -> tuple[bool | None, str | None]:
    return _parse_toggle_mode("parallel_probes", mode)


def _normalize_scan_protocol_modes(
    *,
    scan_ports: list[int],
    use_icmp: bool | None,
    use_parallel_probes: bool | None,
) -> tuple[bool | None, bool | None, str | None]:
    # Agent 侧把“显式 ICMP 扫描 + 未声明并行探测”解释为纯 ICMP，
    # 避免仅靠提示词约束时仍落到 scanner 的默认并行语义。
    if use_parallel_probes is None and use_icmp is True and not scan_ports:
        use_parallel_probes = False

    if scan_ports and use_parallel_probes is False:
        return (
            use_icmp,
            use_parallel_probes,
            "指定 ports 时不能关闭 parallel_probes；若要只用 ICMP，请去掉 ports。",
        )

    return use_icmp, use_parallel_probes, None


def _limit_seed_inputs(seeds: list[str], seed_limit: int) -> tuple[list[str], int]:
    deduped = list(dict.fromkeys(seeds))
    if seed_limit < 0:
        raise ValueError("seed_limit 必须 >= 0；0 表示不限制。")
    if seed_limit == 0:
        return deduped, len(deduped)
    return deduped[:seed_limit], len(deduped)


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


def _parse_submit_response_dict(resp: object) -> tuple[str | None, str | None]:
    if isinstance(resp, dict):
        batch_id = resp.get("batch_id")
        if batch_id:
            return str(batch_id), None
        if resp.get("error"):
            return None, f"Scanner 拒绝提交: {resp['error']}"
    return None, None


def _submit_batch_file_httpx(
    file_path: str,
    *,
    batch_name: str | None = None,
    auth: tuple[str, str] | None = None,
    ports: list[int] | None = None,
    icmp: bool | None = None,
    parallel_probes: bool | None = None,
) -> tuple[str | None, str | None]:
    user, password = auth or _scanner_auth()
    params: dict[str, str] | None = None
    if batch_name or ports or icmp is not None or parallel_probes is not None:
        params = {}
        if batch_name:
            params["batch_name"] = batch_name
        if ports:
            params["ports"] = ",".join(str(port) for port in ports)
        if icmp is not None:
            params["icmp"] = "true" if icmp else "false"
        if parallel_probes is not None:
            params["parallel_probes"] = "true" if parallel_probes else "false"
    try:
        with open(file_path, "rb") as f, httpx.Client(
            timeout=httpx.Timeout(60.0, connect=5.0),
            trust_env=False,
        ) as client:
            resp = client.post(
                f"{SCANNER_API}/api/batch",
                params=params,
                auth=(user, password),
                headers={"Accept": "application/json"},
                files={"file": (Path(file_path).name, f, "text/plain")},
            )
        try:
            payload = resp.json()
        except Exception:
            payload = None

        batch_id, error = _parse_submit_response_dict(payload)
        if batch_id or error:
            return batch_id, error

        if resp.status_code >= 400:
            detail = ""
            if isinstance(payload, dict) and payload.get("error"):
                detail = str(payload["error"])
            else:
                detail = (resp.text or "").strip() or f"HTTP {resp.status_code}"
            return None, f"HTTP 提交失败: {detail}"
    except Exception as exc:
        return None, f"httpx 上传失败: {exc}"

    return None, "HTTP 提交未返回可识别的 batch_id。"


def _submit_batch_file_curl(
    file_path: str,
    *,
    batch_name: str | None = None,
    auth: tuple[str, str] | None = None,
    ports: list[int] | None = None,
    icmp: bool | None = None,
    parallel_probes: bool | None = None,
) -> tuple[str | None, str | None]:
    user, password = auth or _scanner_auth()
    upload_url = f"{SCANNER_API}/api/batch"
    query_parts = []
    if batch_name:
        query_parts.append(f"batch_name={quote(batch_name, safe='')}")
    if ports:
        query_parts.append(f"ports={quote(','.join(str(port) for port in ports), safe='')}")
    if icmp is not None:
        query_parts.append(f"icmp={'true' if icmp else 'false'}")
    if parallel_probes is not None:
        query_parts.append(f"parallel_probes={'true' if parallel_probes else 'false'}")
    if query_parts:
        upload_url = f"{upload_url}?{'&'.join(query_parts)}"
    cmd = [
        "curl", "-sS",
        "--connect-timeout", "5",
        "--max-time", "120",
        "--retry", "2",
        "--retry-delay", "1",
        "--retry-connrefused",
        "-H", "Accept: application/json",
        "-X", "POST",
        upload_url,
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

    payload = None
    if stdout:
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            payload = None

    batch_id, error = _parse_submit_response_dict(payload)
    if batch_id or error:
        return batch_id, error

    if result.returncode != 0:
        detail = stderr or stdout or f"curl exit code {result.returncode}"
        return None, f"curl 请求失败: {detail}"
    if stdout:
        return None, f"Scanner 返回无法识别的响应: {stdout}"
    return None, "Scanner 未返回内容，请检查服务日志。"


def _submit_batch_file(
    file_path: str,
    *,
    batch_name: str | None = None,
    auth: tuple[str, str] | None = None,
    ports: list[int] | None = None,
    icmp: bool | None = None,
    parallel_probes: bool | None = None,
) -> tuple[str | None, str | None]:
    """
    通过 HTTP multipart 提交批次文件到 gravity-scanner。
    优先使用 httpx，失败时回退到 curl。
    scanner 的 /api/batch 会校验 Basic Auth，并在失败时返回 {"error": "..."}。
    返回值：(batch_id, error_message)。
    """
    if not Path(file_path).is_file():
        return None, f"提交文件不存在: {file_path}"

    batch_id, error = _submit_batch_file_httpx(
        file_path,
        batch_name=batch_name,
        auth=auth,
        ports=ports,
        icmp=icmp,
        parallel_probes=parallel_probes,
    )
    if batch_id:
        return batch_id, None

    curl_batch_id, curl_error = _submit_batch_file_curl(
        file_path,
        batch_name=batch_name,
        auth=auth,
        ports=ports,
        icmp=icmp,
        parallel_probes=parallel_probes,
    )
    if curl_batch_id:
        return curl_batch_id, None

    if error and curl_error:
        return None, f"{error}；curl 回退也失败：{curl_error}"
    return None, curl_error or error or "未知提交失败"


def _format_prediction_batch_name(algo_name: str) -> str:
    safe_algo = "".join(
        ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in algo_name
    ).strip("_") or "predict"
    submit_time = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{safe_algo}_{submit_time}"


def _auto_submit_prediction_candidates(
    candidates: list[str],
    algo_name: str,
    saved_file_path: Path | None,
) -> tuple[str | None, str | None, str]:
    batch_name = _format_prediction_batch_name(algo_name)
    temp_path: Path | None = None
    submit_path = saved_file_path

    if submit_path is None:
        temp_path = _make_temp_submission_file(f"predict_{algo_name}", candidates)
        submit_path = temp_path

    try:
        batch_id, submit_error = _submit_batch_file(
            str(submit_path),
            batch_name=batch_name,
            auth=(PREDICTION_SCANNER_USER, PREDICTION_SCANNER_PASSWORD),
        )
        return batch_id, submit_error, batch_name
    finally:
        if temp_path is not None:
            try:
                os.unlink(temp_path)
            except OSError:
                pass


def _append_prediction_submit_result(
    lines: list[str],
    *,
    batch_name: str,
    batch_id: str | None,
    submit_error: str | None,
) -> None:
    lines.extend(
        [
            "",
            "自动提交扫描:",
            f"  提交者: {PREDICTION_SCANNER_USER}",
            f"  批次名称: {batch_name}",
        ]
    )
    if batch_id:
        lines.extend(
            [
                f"  batch_id: {batch_id}",
                "  状态: 已提交到 gravity-scanner",
                f"  可调用 get_batch_status('{batch_id}') 查询进度。",
            ]
        )
    else:
        lines.extend(
            [
                "  状态: 提交失败",
                f"  原因: {submit_error or '请检查 gravity-scanner 日志。'}",
            ]
        )


def _safe_output_token(raw: str, default: str) -> str:
    text = "".join(
        ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in (raw or "").strip()
    ).strip("_")
    return text or default


def _export_txt(category: str, stem: str, *, prefix: str | None = None) -> Path:
    """导出文本文件，使用用户隔离存储"""
    return user_result_path(get_current_user(), category, stem, suffix=".txt", prefix=prefix)


def _make_temp_submission_file(prefix: str, lines: list[str]) -> Path:
    path = agent_temp_path(prefix, suffix=".csv")
    payload = "ip\n" + "".join(f"{line}\n" for line in lines)
    path.write_text(payload, encoding="utf-8")
    return path


def _export_json(category: str, stem: str, *, prefix: str | None = None) -> Path:
    return agent_export_path(category, stem, suffix=".json", prefix=prefix)


def _export_markdown(category: str, stem: str, *, prefix: str | None = None) -> Path:
    return agent_export_path(category, stem, suffix=".md", prefix=prefix)


def _export_os_report(stem: str, content: str, suffix: str = ".json") -> Path:
    """导出OS识别报告到用户隔离目录 download/<user>/os_identify/"""
    from runtime_paths import FEATURE_OS_IDENTIFY, user_result_path, get_current_user
    uid = get_current_user()
    # 使用 IP 或短标识作为文件名
    safe_stem = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in stem)
    out_path = user_result_path(uid, FEATURE_OS_IDENTIFY, safe_stem, suffix=suffix)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")
    return out_path


def _expand_prefix_to_targets(prefix_str: str, budget: int = 65536) -> tuple[list[str], str]:
    """
    将 IPv4/IPv6 CIDR 前缀展开为扫描目标地址列表。
    策略：
      - 可用地址数 <= budget：全量枚举
      - 可用地址数 > budget：按步长采样，均匀覆盖整个地址空间，共 budget 条
    返回 (地址列表, 说明字符串)
    """
    try:
        net = ipaddress.ip_network(prefix_str, strict=False)
    except ValueError as e:
        return [], f"无效的前缀 '{prefix_str}': {e}"

    if budget <= 0:
        return [], "budget 必须 > 0"

    if net.version == 4:
        usable_offset = 0 if net.prefixlen >= 31 else 1
        usable_total = int(net.num_addresses) if net.prefixlen >= 31 else max(0, int(net.num_addresses) - 2)
        addr_ctor = ipaddress.IPv4Address
        family = "IPv4"
    else:
        usable_offset = 0
        usable_total = int(net.num_addresses)
        addr_ctor = ipaddress.IPv6Address
        family = "IPv6"

    if usable_total <= 0:
        return [], f"{prefix_str} 无可扫描地址"

    net_int = int(net.network_address) + usable_offset
    host_bits = net.max_prefixlen - net.prefixlen

    if usable_total <= budget:
        if net.version == 4:
            targets: list[str] = []
            for start_int, end_int in iter_ipv4_chunk_bounds(
                ipaddress.IPv4Network(net.with_prefixlen),
                chunk_size=min(65536, usable_total),
                start_int=net_int,
                end_int=net_int + usable_total - 1,
            ):
                targets.extend(expand_ipv4_int_range(start_int, end_int))
        else:
            targets = [str(addr_ctor(net_int + i)) for i in range(usable_total)]
        desc = f"全量展开 {family} 网段 {prefix_str}，共 {usable_total:,} 个地址"
    else:
        step = max(1, usable_total // budget)
        targets = [
            str(addr_ctor(net_int + i * step))
            for i in range(budget)
        ]
        desc = (
            f"{family} 网段 {prefix_str} 共 2^{host_bits} 个地址，"
            f"按步长 {step:,} 采样 {budget:,} 个目标"
        )
    return targets, desc


def _normalize_scan_submission_lines(
    lines: list[str],
    notes: list[str],
) -> list[str]:
    """保留 IP / CIDR / IPv4 range 原样提交给 scanner，避免本地展开大网段。"""
    result: list[str] = []
    seen: set[str] = set()
    invalid_examples: list[str] = []
    invalid_count = 0

    for raw in lines:
        line = raw.strip()
        if not line:
            continue

        normalized: str | None = None
        if "/" in line:
            try:
                normalized = str(ipaddress.ip_network(line, strict=False))
            except ValueError:
                normalized = None
        elif "-" in line:
            start_raw, end_raw = [part.strip() for part in line.split("-", 1)]
            start_ip = _canonical_ip(start_raw)
            end_ip = _canonical_ip(end_raw)
            if (
                start_ip
                and end_ip
                and ((("." in start_ip and "." in end_ip) or (":" in start_ip and ":" in end_ip)))
            ):
                start_addr = ipaddress.ip_address(start_ip)
                end_addr = ipaddress.ip_address(end_ip)
                if int(start_addr) <= int(end_addr):
                    normalized = f"{start_ip}-{end_ip}"
        else:
            normalized = _canonical_ip(line)

        if not normalized:
            invalid_count += 1
            if len(invalid_examples) < 5:
                invalid_examples.append(line)
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        result.append(normalized)

    cidr_or_range_count = sum(1 for line in result if "/" in line or "-" in line)
    if cidr_or_range_count:
        notes.append(
            f"保留 {cidr_or_range_count} 条 CIDR/range 原样提交，交由 gravity-scanner 流式扩展扫描"
        )
    if invalid_count:
        sample = f"，示例: {', '.join(invalid_examples)}" if invalid_examples else ""
        notes.append(f"跳过 {invalid_count} 条无效地址{sample}")
    return result


def _match_org_name(org_name: str, orgs: dict) -> tuple[str | None, str | None]:
    """返回 (matched_name, error_message)。"""
    if org_name in orgs:
        return org_name, None

    candidates = [k for k in orgs if org_name.lower() in k.lower()]
    if len(candidates) == 0:
        return None, f"未找到组织 '{org_name}'。请先调用 list_organizations 获取可用列表。"
    if len(candidates) > 1:
        return None, f"找到多个匹配: {candidates}，请指定更精确的名称。"
    return candidates[0], None


def _canonical_ipv6(ip_str: str) -> str | None:
    try:
        return str(ipaddress.IPv6Address(ip_str))
    except ValueError:
        return None


def _normalize_ipv6_set(addrs: list[str]) -> set[str]:
    out: set[str] = set()
    for raw in addrs:
        ip = _canonical_ipv6(raw)
        if ip:
            out.add(ip)
    return out


def _parse_ipv6_networks(prefixes: list[str]) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = []
    for pfx in prefixes:
        try:
            net = ipaddress.ip_network(pfx, strict=False)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv6Network):
            nets.append(net)
    return nets


def _ip_in_networks(ip_str: str, networks: list[ipaddress.IPv6Network]) -> bool:
    if not networks:
        return True
    try:
        addr = ipaddress.IPv6Address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def _sample_ipv6_from_wildcard_pattern(pattern_hex32: str, rng: random.Random) -> str | None:
    if len(pattern_hex32) != 32:
        return None
    chars: list[str] = []
    for ch in pattern_hex32.lower():
        if ch == "*":
            chars.append(format(rng.randrange(16), "x"))
        elif ch in "0123456789abcdef":
            chars.append(ch)
        else:
            return None
    try:
        return str(ipaddress.IPv6Address(int("".join(chars), 16)))
    except ValueError:
        return None


def _generate_candidates_from_wildcard_patterns(
    patterns: list[dict],
    prefixes: list[str],
    budget: int,
    exclude_ips: list[str],
) -> list[str]:
    if budget <= 0:
        return []
    networks = _parse_ipv6_networks(prefixes)
    seen = _normalize_ipv6_set(exclude_ips)
    output: list[str] = []
    rng = random.Random(20260309)

    pattern_pool: list[str] = []
    for row in patterns:
        phex = str(row.get("pattern_hex32", "")).strip().lower()
        if len(phex) != 32:
            continue
        if any(ch not in "0123456789abcdef*" for ch in phex):
            continue
        weight = max(1, int(row.get("seed_count", 1)))
        copies = min(32, weight)
        pattern_pool.extend([phex] * copies)

    if not pattern_pool:
        return []

    rng.shuffle(pattern_pool)
    max_attempts = max(10000, budget * 300)
    attempts = 0
    while len(output) < budget and attempts < max_attempts:
        phex = pattern_pool[attempts % len(pattern_pool)]
        ip = _sample_ipv6_from_wildcard_pattern(phex, rng)
        attempts += 1
        if not ip:
            continue
        if ip in seen:
            continue
        if not _ip_in_networks(ip, networks):
            continue
        seen.add(ip)
        output.append(ip)
    return output


def _generate_candidates_from_entropy_rules(
    rules: list[dict],
    prefixes: list[str],
    budget: int,
    exclude_ips: list[str],
    max_rules_per_segment: int = 8,
) -> list[str]:
    if budget <= 0:
        return []
    if max_rules_per_segment <= 0:
        max_rules_per_segment = 1

    segment_rules: dict[tuple[str, int, int], list[dict]] = {}
    for row in rules:
        try:
            seg = str(row["segment"])
            bit_start = int(row["bit_start"])
            bit_stop = int(row["bit_stop"])
        except Exception:
            continue
        if bit_start < 0 or bit_stop <= bit_start or bit_stop > 128:
            continue
        key = (seg, bit_start, bit_stop)
        segment_rules.setdefault(key, []).append(row)

    if not segment_rules:
        return []

    segments: list[dict] = []
    for (seg, bit_start, bit_stop), rows in segment_rules.items():
        nib_start = bit_start // 4
        nib_stop = bit_stop // 4
        width = nib_stop - nib_start
        if width <= 0:
            continue
        sorted_rows = sorted(
            rows,
            key=lambda r: -float(r.get("coverage_pct", 0.0)),
        )[:max_rules_per_segment]
        if not sorted_rows:
            continue
        weights = [max(0.01, float(r.get("coverage_pct", 0.0))) for r in sorted_rows]
        segments.append(
            {
                "segment": seg,
                "nib_start": nib_start,
                "nib_stop": nib_stop,
                "width": width,
                "rows": sorted_rows,
                "weights": weights,
            }
        )
    segments.sort(key=lambda s: (s["nib_start"], s["nib_stop"], s["segment"]))
    if not segments:
        return []

    networks = _parse_ipv6_networks(prefixes)
    seen = _normalize_ipv6_set(exclude_ips)
    output: list[str] = []
    rng = random.Random(20260309)
    max_attempts = max(10000, budget * 400)
    attempts = 0

    while len(output) < budget and attempts < max_attempts:
        attempts += 1
        hex_chars = ["0"] * 32
        for seg in segments:
            row = rng.choices(seg["rows"], weights=seg["weights"], k=1)[0]
            width = seg["width"]
            kind = str(row.get("kind", "const"))
            try:
                if kind == "range":
                    lo = int(str(row.get("value_start", "0")), 16)
                    hi = int(str(row.get("value_stop", "0")), 16)
                    if hi < lo:
                        lo, hi = hi, lo
                    value_int = rng.randint(lo, hi)
                else:
                    value_int = int(str(row.get("value_start", "0")), 16)
            except ValueError:
                value_int = 0
            value_hex = f"{value_int:0{width}x}"[-width:]
            hex_chars[seg["nib_start"] : seg["nib_stop"]] = list(value_hex)
        try:
            ip = str(ipaddress.IPv6Address(int("".join(hex_chars), 16)))
        except ValueError:
            continue
        if ip in seen:
            continue
        if not _ip_in_networks(ip, networks):
            continue
        seen.add(ip)
        output.append(ip)
    return output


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

    matched, err = _match_org_name(org_name, orgs)
    if err:
        return err
    assert matched is not None

    data          = orgs[matched]
    prefixes_info = data.get("prefixes", [])
    prefix_strs   = [p["prefix"] for p in prefixes_info]
    total_space   = _calc_space(prefixes_info)

    all_alive = _get_alive_ips_for_org(matched, prefix_strs)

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

    matched, err = _match_org_name(org_name, orgs)
    if err:
        return err
    assert matched is not None

    prefix_strs = [p["prefix"] for p in orgs[matched].get("prefixes", [])]
    all_alive = _get_alive_ips_for_org(matched, prefix_strs)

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
        out_path = _export_txt(FEATURE_ALIVE, matched, prefix="alive")
        out_path.write_text("\n".join(all_alive))
        lines.append(f"\n✅ 完整列表（{total:,} 条）已保存到: {out_path}")

    return "\n".join(lines)


@tool
def mine_org_patterns_6graph(
    org_name: Annotated[str, "组织名称，支持模糊匹配，如 UJN、Google"],
    seed_limit: Annotated[int, "最多用于 6Graph 挖掘的种子地址数，默认 0（不限制）"] = 0,
    iterations: Annotated[int, "6Graph 离群迭代次数，默认 3"] = 3,
    threshold: Annotated[int, "6Graph 距离阈值，默认 12"] = 12,
    max_patterns: Annotated[int, "最多返回多少个模式，默认 50"] = 50,
    save_file: Annotated[bool, "是否将完整模式结果保存到文件"] = True,
) -> str:
    """
    使用 6Graph 对组织历史存活地址进行模式挖掘，输出高密度地址模式（* 表示自由半字节）。
    """
    if seed_limit < 0:
        return "seed_limit 必须 >= 0；0 表示不限制。"
    if iterations < 0:
        return "iterations 必须 >= 0。"
    if threshold < 0:
        return "threshold 必须 >= 0。"
    if max_patterns <= 0:
        return "max_patterns 必须 > 0。"

    orgs = _load_org_mapping()
    matched, err = _match_org_name(org_name, orgs)
    if err:
        return err
    assert matched is not None

    prefix_strs = [p["prefix"] for p in orgs[matched].get("prefixes", [])]
    seeds = _get_alive_ips_for_org(matched, prefix_strs)
    if not seeds:
        return f"组织 {matched} 暂无可用种子地址，无法执行 6Graph 挖掘。"

    seeds, total_seed = _limit_seed_inputs(seeds, seed_limit)

    try:
        patterns = SixGraphMiner().mine_patterns(
            seeds,
            iterations=iterations,
            threshold=threshold,
            max_patterns=max_patterns,
        )
    except SixGraphError as exc:
        return f"6Graph 挖掘失败: {exc}"
    except Exception as exc:
        return f"6Graph 挖掘失败: {exc}"

    if not patterns:
        return (
            f"6Graph 未挖掘出可用模式。\n"
            f"组织: {matched}\n"
            f"种子总数: {total_seed:,}\n"
            f"参与挖掘种子: {len(seeds):,}\n"
            "建议：提高 seed_limit，或降低 threshold。"
        )

    total = len(patterns)
    preview_cap = min(20, total)
    preview = patterns[:preview_cap]
    lines = [
        f"组织: {matched}",
        "策略: 6Graph",
        f"种子总数: {total_seed:,}",
        f"参与挖掘种子: {len(seeds):,}",
        f"输出模式数: {total:,}",
        "",
        f"模式预览（前 {preview_cap} 条）:",
    ]
    for idx, row in enumerate(preview, start=1):
        lines.append(
            f"  {idx}. {row['pattern_colon']}  "
            f"seed_count={row['seed_count']} free_nibbles={row['free_nibbles']}"
        )

    if total > preview_cap:
        lines.append(f"  … 共 {total:,} 条，此处仅展示前 {preview_cap} 条")

    if total > 100:
        save_file = True
    if save_file:
        out_path = _export_txt(FEATURE_PATTERNS, matched, prefix="6graph")
        text_lines: list[str] = []
        for idx, row in enumerate(patterns, start=1):
            text_lines.append(
                f"{idx}\t{row['pattern_colon']}\tseed_count={row['seed_count']}\tfree_nibbles={row['free_nibbles']}"
            )
        out_path.write_text("\n".join(text_lines), encoding="utf-8")
        lines.append(f"\n✅ 完整模式结果已保存到: {out_path}")

    return "\n".join(lines)


@tool
def mine_org_patterns_6forest(
    org_name: Annotated[str, "组织名称，支持模糊匹配，如 UJN、Google"],
    seed_limit: Annotated[int, "最多用于 6Forest 挖掘的种子地址数，默认 0（不限制）"] = 0,
    max_patterns: Annotated[int, "最多返回多少个模式，默认 50"] = 50,
    save_file: Annotated[bool, "是否将完整模式结果保存到文件"] = True,
) -> str:
    """
    使用 6Forest 对组织历史存活地址进行模式挖掘，输出高密度地址模式（* 表示自由半字节）。
    """
    if seed_limit < 0:
        return "seed_limit 必须 >= 0；0 表示不限制。"
    if max_patterns <= 0:
        return "max_patterns 必须 > 0。"

    orgs = _load_org_mapping()
    matched, err = _match_org_name(org_name, orgs)
    if err:
        return err
    assert matched is not None

    prefix_strs = [p["prefix"] for p in orgs[matched].get("prefixes", [])]
    seeds = _get_alive_ips_for_org(matched, prefix_strs)
    if not seeds:
        return f"组织 {matched} 暂无可用种子地址，无法执行 6Forest 挖掘。"

    seeds, total_seed = _limit_seed_inputs(seeds, seed_limit)

    try:
        patterns = SixForestMiner().mine_patterns(
            seeds,
            max_patterns=max_patterns,
        )
    except SixForestError as exc:
        return f"6Forest 挖掘失败: {exc}"
    except Exception as exc:
        return f"6Forest 挖掘失败: {exc}"

    if not patterns:
        return (
            f"6Forest 未挖掘出可用模式。\n"
            f"组织: {matched}\n"
            f"种子总数: {total_seed:,}\n"
            f"参与挖掘种子: {len(seeds):,}\n"
            "建议：提高 seed_limit。"
        )

    total = len(patterns)
    preview_cap = min(20, total)
    preview = patterns[:preview_cap]
    lines = [
        f"组织: {matched}",
        "策略: 6Forest",
        f"种子总数: {total_seed:,}",
        f"参与挖掘种子: {len(seeds):,}",
        f"输出模式数: {total:,}",
        "",
        f"模式预览（前 {preview_cap} 条）:",
    ]
    for idx, row in enumerate(preview, start=1):
        lines.append(
            f"  {idx}. {row['pattern_colon']}  "
            f"seed_count={row['seed_count']} free_nibbles={row['free_nibbles']}"
        )

    if total > preview_cap:
        lines.append(f"  … 共 {total:,} 条，此处仅展示前 {preview_cap} 条")

    if total > 100:
        save_file = True
    if save_file:
        out_path = _export_txt(FEATURE_PATTERNS, matched, prefix="6forest")
        text_lines: list[str] = []
        for idx, row in enumerate(patterns, start=1):
            text_lines.append(
                f"{idx}\t{row['pattern_colon']}\tseed_count={row['seed_count']}\tfree_nibbles={row['free_nibbles']}"
            )
        out_path.write_text("\n".join(text_lines), encoding="utf-8")
        lines.append(f"\n✅ 完整模式结果已保存到: {out_path}")

    return "\n".join(lines)


@tool
def mine_org_patterns_entropy_ip(
    org_name: Annotated[str, "组织名称，支持模糊匹配，如 UJN、Google"],
    seed_limit: Annotated[int, "最多用于 Entropy/IP 挖掘的种子地址数，默认 0（不限制）"] = 0,
    max_patterns: Annotated[int, "最多返回多少个模式，默认 50"] = 50,
    save_file: Annotated[bool, "是否将完整模式结果保存到文件"] = True,
) -> str:
    """
    使用 Entropy/IP 对组织历史存活地址进行模式挖掘，输出分段规则（常量/范围及覆盖率）。
    """
    if seed_limit < 0:
        return "seed_limit 必须 >= 0；0 表示不限制。"
    if max_patterns <= 0:
        return "max_patterns 必须 > 0。"

    orgs = _load_org_mapping()
    matched, err = _match_org_name(org_name, orgs)
    if err:
        return err
    assert matched is not None

    prefix_strs = [p["prefix"] for p in orgs[matched].get("prefixes", [])]
    seeds = _get_alive_ips_for_org(matched, prefix_strs)
    if not seeds:
        return f"组织 {matched} 暂无可用种子地址，无法执行 Entropy/IP 挖掘。"

    seeds, total_seed = _limit_seed_inputs(seeds, seed_limit)

    try:
        mined = EntropyIPMiner().mine_patterns(
            seeds,
            max_patterns=max_patterns,
            sample_limit=None if seed_limit == 0 else seed_limit,
        )
    except EntropyIPError as exc:
        return f"Entropy/IP 挖掘失败: {exc}"
    except Exception as exc:
        return f"Entropy/IP 挖掘失败: {exc}"

    rules = mined.get("rules", [])
    all_rules = mined.get("rules_all", rules)
    rules_total = int(mined.get("rules_total", len(rules)))
    segments = mined.get("segments", [])
    encoded_top = mined.get("encoded_top", [])

    if not rules:
        return (
            f"Entropy/IP 未挖掘出可用规则。\n"
            f"组织: {matched}\n"
            f"种子总数: {total_seed:,}\n"
            f"参与挖掘种子: {len(seeds):,}\n"
            "建议：提高 seed_limit，或补充更多历史存活地址。"
        )

    preview_cap = min(20, len(rules))
    preview = rules[:preview_cap]
    lines = [
        f"组织: {matched}",
        "策略: Entropy/IP",
        f"种子总数: {total_seed:,}",
        f"参与挖掘种子: {len(seeds):,}",
        f"分段数: {len(segments)}",
        f"输出规则数: {rules_total:,}",
        "",
        f"规则预览（前 {preview_cap} 条）:",
    ]

    for idx, row in enumerate(preview, start=1):
        value = row["value_start"]
        if row["kind"] == "range":
            value = f"{row['value_start']}-{row['value_stop']}"
        lines.append(
            f"  {idx}. [{row['segment']}] bits {row['bit_start']}-{row['bit_stop']}  "
            f"{row['kind'].upper()} {value}  coverage={row['coverage_pct']:.2f}%"
        )

    if rules_total > preview_cap:
        lines.append(f"  … 共 {rules_total:,} 条，此处仅展示前 {preview_cap} 条")

    if encoded_top:
        lines.append("\n编码簇（Top 5）：")
        for code, count in encoded_top[:5]:
            lines.append(f"  {code}  count={count}")

    if rules_total > 100:
        save_file = True
    if save_file:
        out_path = _export_txt(FEATURE_PATTERNS, matched, prefix="entropy_ip")
        report_lines: list[str] = [
            f"# Org: {matched}",
            "# Strategy: Entropy/IP",
            f"# Seed total: {total_seed}",
            f"# Seed used: {len(seeds)}",
            f"# Segments: {len(segments)}",
            f"# Rules: {rules_total}",
            "",
            "## Rules",
        ]
        for idx, row in enumerate(all_rules, start=1):
            value = row["value_start"]
            if row["kind"] == "range":
                value = f"{row['value_start']}-{row['value_stop']}"
            report_lines.append(
                f"{idx}\tseg={row['segment']}\tbits={row['bit_start']}-{row['bit_stop']}"
                f"\tkind={row['kind']}\tvalue={value}\tcoverage={row['coverage_pct']:.2f}%"
            )

        report_lines.extend(
            [
                "",
                "## Segments(raw a1-segments.py)",
                mined.get("segments_text", "").strip(),
                "",
                "## Analysis(raw a2-mining.py)",
                mined.get("analysis_text", "").strip(),
            ]
        )
        out_path.write_text("\n".join(report_lines).rstrip() + "\n", encoding="utf-8")
        lines.append(f"\n✅ 完整模式结果已保存到: {out_path}")

    return "\n".join(lines)


@tool
def predict_org_candidates_6graph(
    org_name: Annotated[str, "组织名称，支持模糊匹配，如 UJN、Google"],
    budget: Annotated[int, "希望生成的候选地址数量，默认 5000"] = 5000,
    seed_limit: Annotated[int, "最多用于 6Graph 建模的种子地址数，默认 0（不限制）"] = 0,
    iterations: Annotated[int, "6Graph 离群迭代次数，默认 3"] = 3,
    threshold: Annotated[int, "6Graph 距离阈值，默认 12"] = 12,
    max_patterns: Annotated[int, "最多提取多少模式用于生成，默认 300"] = 300,
    save_file: Annotated[bool, "是否将完整候选地址保存到文件"] = True,
) -> str:
    """
    使用 6Graph 对组织存活地址建模并直接输出候选 IPv6 地址。
    """
    if budget <= 0:
        return "budget 必须 > 0。"
    if seed_limit < 0:
        return "seed_limit 必须 >= 0；0 表示不限制。"
    if iterations < 0:
        return "iterations 必须 >= 0。"
    if threshold < 0:
        return "threshold 必须 >= 0。"
    if max_patterns <= 0:
        return "max_patterns 必须 > 0。"

    orgs = _load_org_mapping()
    matched, err = _match_org_name(org_name, orgs)
    if err:
        return err
    assert matched is not None

    prefix_strs = [p["prefix"] for p in orgs[matched].get("prefixes", [])]
    seeds = _get_alive_ips_for_org(matched, prefix_strs)
    if not seeds:
        return f"组织 {matched} 暂无可用种子地址，无法执行 6Graph 候选生成。"

    seeds, total_seed = _limit_seed_inputs(seeds, seed_limit)

    try:
        patterns = SixGraphMiner().mine_patterns(
            seeds,
            iterations=iterations,
            threshold=threshold,
            max_patterns=max_patterns,
        )
    except SixGraphError as exc:
        return f"6Graph 候选生成失败: {exc}"
    except Exception as exc:
        return f"6Graph 候选生成失败: {exc}"

    candidates = _generate_candidates_from_wildcard_patterns(
        patterns,
        prefix_strs,
        budget,
        seeds,
    )
    if not candidates:
        return (
            f"6Graph 未生成到可用候选地址。\n"
            f"组织: {matched}\n"
            f"种子总数: {total_seed:,}\n"
            f"参与建模种子: {len(seeds):,}\n"
            f"模式数: {len(patterns):,}\n"
            "建议：提高 seed_limit / max_patterns，或降低 threshold。"
        )

    preview_cap = min(20, len(candidates))
    lines = [
        f"组织: {matched}",
        "策略: 6Graph",
        f"种子总数: {total_seed:,}",
        f"参与建模种子: {len(seeds):,}",
        f"使用模式数: {len(patterns):,}",
        f"候选地址数: {len(candidates):,}",
        "",
        f"候选地址预览（前 {preview_cap} 条）:",
    ]
    lines.extend(f"  {ip}" for ip in candidates[:preview_cap])

    out_path: Path | None = None
    if save_file or len(candidates) > 100:
        out_path = _export_txt(FEATURE_CANDIDATES, matched, prefix="6graph")
        out_path.write_text("\n".join(candidates) + "\n", encoding="utf-8")
        lines.append(f"\n✅ 完整候选列表已保存到: {out_path}")

    batch_id, submit_error, batch_name = _auto_submit_prediction_candidates(
        candidates,
        "6Graph",
        out_path,
    )
    _append_prediction_submit_result(
        lines,
        batch_name=batch_name,
        batch_id=batch_id,
        submit_error=submit_error,
    )
    return "\n".join(lines)


@tool
def predict_org_candidates_6forest(
    org_name: Annotated[str, "组织名称，支持模糊匹配，如 UJN、Google"],
    budget: Annotated[int, "希望生成的候选地址数量，默认 5000"] = 5000,
    seed_limit: Annotated[int, "最多用于 6Forest 建模的种子地址数，默认 0（不限制）"] = 0,
    max_patterns: Annotated[int, "最多提取多少模式用于生成，默认 300"] = 300,
    save_file: Annotated[bool, "是否将完整候选地址保存到文件"] = True,
) -> str:
    """
    使用 6Forest 对组织存活地址建模并直接输出候选 IPv6 地址。
    """
    if budget <= 0:
        return "budget 必须 > 0。"
    if seed_limit < 0:
        return "seed_limit 必须 >= 0；0 表示不限制。"
    if max_patterns <= 0:
        return "max_patterns 必须 > 0。"

    orgs = _load_org_mapping()
    matched, err = _match_org_name(org_name, orgs)
    if err:
        return err
    assert matched is not None

    prefix_strs = [p["prefix"] for p in orgs[matched].get("prefixes", [])]
    seeds = _get_alive_ips_for_org(matched, prefix_strs)
    if not seeds:
        return f"组织 {matched} 暂无可用种子地址，无法执行 6Forest 候选生成。"

    seeds, total_seed = _limit_seed_inputs(seeds, seed_limit)

    try:
        patterns = SixForestMiner().mine_patterns(
            seeds,
            max_patterns=max_patterns,
        )
    except SixForestError as exc:
        return f"6Forest 候选生成失败: {exc}"
    except Exception as exc:
        return f"6Forest 候选生成失败: {exc}"

    candidates = _generate_candidates_from_wildcard_patterns(
        patterns,
        prefix_strs,
        budget,
        seeds,
    )
    if not candidates:
        return (
            f"6Forest 未生成到可用候选地址。\n"
            f"组织: {matched}\n"
            f"种子总数: {total_seed:,}\n"
            f"参与建模种子: {len(seeds):,}\n"
            f"模式数: {len(patterns):,}\n"
            "建议：提高 seed_limit 或 max_patterns。"
        )

    preview_cap = min(20, len(candidates))
    lines = [
        f"组织: {matched}",
        "策略: 6Forest",
        f"种子总数: {total_seed:,}",
        f"参与建模种子: {len(seeds):,}",
        f"使用模式数: {len(patterns):,}",
        f"候选地址数: {len(candidates):,}",
        "",
        f"候选地址预览（前 {preview_cap} 条）:",
    ]
    lines.extend(f"  {ip}" for ip in candidates[:preview_cap])

    out_path: Path | None = None
    if save_file or len(candidates) > 100:
        out_path = _export_txt(FEATURE_CANDIDATES, matched, prefix="6forest")
        out_path.write_text("\n".join(candidates) + "\n", encoding="utf-8")
        lines.append(f"\n✅ 完整候选列表已保存到: {out_path}")

    batch_id, submit_error, batch_name = _auto_submit_prediction_candidates(
        candidates,
        "6Forest",
        out_path,
    )
    _append_prediction_submit_result(
        lines,
        batch_name=batch_name,
        batch_id=batch_id,
        submit_error=submit_error,
    )
    return "\n".join(lines)


@tool
def predict_org_candidates_entropy_ip(
    org_name: Annotated[str, "组织名称，支持模糊匹配，如 UJN、Google"],
    budget: Annotated[int, "希望生成的候选地址数量，默认 5000"] = 5000,
    seed_limit: Annotated[int, "最多用于 Entropy/IP 建模的种子地址数，默认 0（不限制）"] = 0,
    max_rules_per_segment: Annotated[int, "每个分段用于采样的规则上限，默认 8"] = 8,
    save_file: Annotated[bool, "是否将完整候选地址保存到文件"] = True,
) -> str:
    """
    使用 Entropy/IP 对组织存活地址建模并直接输出候选 IPv6 地址。
    """
    if budget <= 0:
        return "budget 必须 > 0。"
    if seed_limit < 0:
        return "seed_limit 必须 >= 0；0 表示不限制。"
    if max_rules_per_segment <= 0:
        return "max_rules_per_segment 必须 > 0。"

    orgs = _load_org_mapping()
    matched, err = _match_org_name(org_name, orgs)
    if err:
        return err
    assert matched is not None

    prefix_strs = [p["prefix"] for p in orgs[matched].get("prefixes", [])]
    seeds = _get_alive_ips_for_org(matched, prefix_strs)
    if not seeds:
        return f"组织 {matched} 暂无可用种子地址，无法执行 Entropy/IP 候选生成。"

    seeds, total_seed = _limit_seed_inputs(seeds, seed_limit)

    try:
        mined = EntropyIPMiner().mine_patterns(
            seeds,
            max_patterns=100000,
            sample_limit=None if seed_limit == 0 else seed_limit,
        )
    except EntropyIPError as exc:
        return f"Entropy/IP 候选生成失败: {exc}"
    except Exception as exc:
        return f"Entropy/IP 候选生成失败: {exc}"

    rules = mined.get("rules_all", [])
    candidates = _generate_candidates_from_entropy_rules(
        rules,
        prefix_strs,
        budget,
        seeds,
        max_rules_per_segment=max_rules_per_segment,
    )
    if not candidates:
        return (
            f"Entropy/IP 未生成到可用候选地址。\n"
            f"组织: {matched}\n"
            f"种子总数: {total_seed:,}\n"
            f"参与建模种子: {len(seeds):,}\n"
            f"规则数: {len(rules):,}\n"
            "建议：提高 seed_limit，或增大 max_rules_per_segment。"
        )

    preview_cap = min(20, len(candidates))
    lines = [
        f"组织: {matched}",
        "策略: Entropy/IP",
        f"种子总数: {total_seed:,}",
        f"参与建模种子: {len(seeds):,}",
        f"分段数: {len(mined.get('segments', [])):,}",
        f"规则数: {len(rules):,}",
        f"候选地址数: {len(candidates):,}",
        "",
        f"候选地址预览（前 {preview_cap} 条）:",
    ]
    lines.extend(f"  {ip}" for ip in candidates[:preview_cap])

    out_path: Path | None = None
    if save_file or len(candidates) > 100:
        out_path = _export_txt(FEATURE_CANDIDATES, matched, prefix="entropy_ip")
        out_path.write_text("\n".join(candidates) + "\n", encoding="utf-8")
        lines.append(f"\n✅ 完整候选列表已保存到: {out_path}")

    batch_id, submit_error, batch_name = _auto_submit_prediction_candidates(
        candidates,
        "EntropyIP",
        out_path,
    )
    _append_prediction_submit_result(
        lines,
        batch_name=batch_name,
        batch_id=batch_id,
        submit_error=submit_error,
    )
    return "\n".join(lines)


@tool
def predict_org_candidates_6sense(
    org_name: Annotated[str, "组织名称，支持模糊匹配，如 UJN、Google"],
    budget: Annotated[int, "希望生成的候选地址数量，默认 5000"] = 5000,
    seed_limit: Annotated[int, "最多用于 6Sense 的种子地址数，默认 0（不限制）"] = 0,
    ppi: Annotated[int, "6Sense 每轮深度生成量，默认 100000"] = 100000,
    per_iteration: Annotated[int, "6Sense 每次送入扫描器的生成块大小，默认 10000"] = 10000,
    gradient_threshold: Annotated[float, "6Sense allocation_gradient_threshold，默认 0.005"] = 0.005,
    gpus: Annotated[int, "6Sense 使用的 GPU 数量，默认 1"] = 1,
    lower_subprocesses: Annotated[int, "6Sense Lower-64 生成子进程数，默认 4"] = 4,
    timeout_sec: Annotated[int, "6Sense 单次运行超时秒数，默认 7200"] = 7200,
) -> str:
    """
    使用官方 6Sense 全流程（生成 + scanv6 + dealias）对组织存活地址建模并输出候选 IPv6 地址。
    """
    if budget <= 0:
        return "budget 必须 > 0。"
    if seed_limit < 0:
        return "seed_limit 必须 >= 0；0 表示不限制。"
    if ppi <= 0:
        return "ppi 必须 > 0。"
    if per_iteration <= 0:
        return "per_iteration 必须 > 0。"
    if gradient_threshold < 0:
        return "gradient_threshold 必须 >= 0。"
    if gpus <= 0:
        return "gpus 必须 > 0。"
    if lower_subprocesses <= 0:
        return "lower_subprocesses 必须 > 0。"
    if timeout_sec <= 0:
        return "timeout_sec 必须 > 0。"

    orgs = _load_org_mapping()
    matched, err = _match_org_name(org_name, orgs)
    if err:
        return err
    assert matched is not None

    prefix_strs = [p["prefix"] for p in orgs[matched].get("prefixes", [])]
    seeds = _get_alive_ips_for_org(matched, prefix_strs)
    if not seeds:
        return f"组织 {matched} 暂无可用种子地址，无法执行 6Sense 候选生成。"

    seeds, total_seed = _limit_seed_inputs(seeds, seed_limit)

    try:
        result = SixSenseMiner().run_generation(
            seeds,
            budget=budget,
            ppi=ppi,
            per_iteration=per_iteration,
            gradient_threshold=gradient_threshold,
            gpus=gpus,
            lower_subprocesses=lower_subprocesses,
            label=_safe_output_token(matched, "org"),
            timeout_sec=timeout_sec,
        )
    except SixSenseError as exc:
        return f"6Sense 候选生成失败: {exc}"
    except Exception as exc:
        return f"6Sense 候选生成失败: {exc}"

    candidate_file = Path(result["candidate_file"])
    candidates = _read_ipv6_lines_from_file(str(candidate_file))
    if not candidates:
        return (
            f"6Sense 未生成到可用候选地址。\n"
            f"组织: {matched}\n"
            f"种子总数: {total_seed:,}\n"
            f"参与建模种子: {len(seeds):,}\n"
            f"工作目录: {result.get('work_dir', '?')}"
        )

    preview_cap = min(20, len(candidates))
    lines = [
        f"组织: {matched}",
        "策略: 6Sense",
        f"种子总数: {total_seed:,}",
        f"参与建模种子: {len(seeds):,}",
        f"候选地址数: {len(candidates):,}",
        f"6Sense 内部去别名命中数: {int(result.get('dealiased_count', 0)):,}",
        f"6Sense 内部别名前缀数: {int(result.get('aliased_count', 0)):,}",
        f"工作目录: {result.get('work_dir', '?')}",
        "",
        f"候选地址预览（前 {preview_cap} 条）:",
    ]
    lines.extend(f"  {ip}" for ip in candidates[:preview_cap])
    lines.append(f"\n✅ 完整候选列表已保存到: {candidate_file}")
    if result.get("dealiased_file"):
        lines.append(f"✅ 6Sense 命中结果已保存到: {result['dealiased_file']}")
    if result.get("aliased_file"):
        lines.append(f"✅ 6Sense 别名结果已保存到: {result['aliased_file']}")

    batch_id, submit_error, batch_name = _auto_submit_prediction_candidates(
        candidates,
        "6Sense",
        candidate_file,
    )
    _append_prediction_submit_result(
        lines,
        batch_name=batch_name,
        batch_id=batch_id,
        submit_error=submit_error,
    )
    return "\n".join(lines)


@tool
def predict_candidates_from_file(
    file_path: Annotated[str, "种子地址文件绝对路径（每行一个 IPv6）"],
    algorithm: Annotated[str, "算法: 6graph / 6forest / entropy_ip / 6sense"] = "entropy_ip",
    budget: Annotated[int, "希望生成的候选地址数量，默认 5000"] = 5000,
    seed_limit: Annotated[int, "最多用于建模的种子地址数，默认 0（不限制）"] = 0,
    prefix_filter: Annotated[str, "可选：仅保留该 CIDR 前缀内地址，如 2001:da8:7005::/48"] = "",
    save_file: Annotated[bool, "是否将完整候选地址保存到文件"] = True,
) -> str:
    """
    直接使用本地种子文件进行地址预测，并返回候选 IPv6 地址（支持 6Graph/6Forest/Entropy-IP/6Sense）。
    """
    if budget <= 0:
        return "budget 必须 > 0。"
    if seed_limit < 0:
        return "seed_limit 必须 >= 0；0 表示不限制。"

    algo = algorithm.strip().lower().replace("-", "_")
    if algo not in {"6graph", "6forest", "entropy_ip", "6sense"}:
        return "algorithm 仅支持: 6graph / 6forest / entropy_ip / 6sense。"

    seeds = _read_ipv6_lines_from_file(file_path)
    if len(seeds) < 2:
        return f"文件可用种子地址不足（{len(seeds)} 条），至少需要 2 条。"
    seeds, total_seed = _limit_seed_inputs(seeds, seed_limit)

    prefixes: list[str] = []
    if prefix_filter.strip():
        prefixes = [prefix_filter.strip()]
        try:
            ipaddress.ip_network(prefixes[0], strict=False)
        except ValueError as exc:
            return f"prefix_filter 非法: {exc}"

    try:
        if algo == "6graph":
            patterns = SixGraphMiner().mine_patterns(
                seeds, iterations=3, threshold=12, max_patterns=300
            )
            candidates = _generate_candidates_from_wildcard_patterns(
                patterns, prefixes, budget, seeds
            )
            meta = f"模式数: {len(patterns):,}"
            algo_name = "6Graph"
        elif algo == "6forest":
            patterns = SixForestMiner().mine_patterns(
                seeds, max_patterns=300
            )
            candidates = _generate_candidates_from_wildcard_patterns(
                patterns, prefixes, budget, seeds
            )
            meta = f"模式数: {len(patterns):,}"
            algo_name = "6Forest"
        elif algo == "6sense":
            if prefixes:
                seeds = _filter_ips_by_prefixes(seeds, prefixes)
                if len(seeds) < 2:
                    return "prefix_filter 过滤后可用种子地址不足，至少需要 2 条。"
            result = SixSenseMiner().run_generation(
                seeds,
                budget=budget,
                ppi=max(100000, budget),
                per_iteration=min(max(1000, budget), 100000),
                gradient_threshold=0.005,
                gpus=1,
                lower_subprocesses=4,
                label=_safe_output_token(Path(file_path).stem, "seed"),
                timeout_sec=7200,
            )
            candidate_file = Path(result["candidate_file"])
            candidates = _read_ipv6_lines_from_file(str(candidate_file))
            meta = (
                f"6Sense 内部去别名命中数: {int(result.get('dealiased_count', 0)):,}, "
                f"别名前缀数: {int(result.get('aliased_count', 0)):,}"
            )
            algo_name = "6Sense"
        else:
            mined = EntropyIPMiner().mine_patterns(
                seeds,
                max_patterns=100000,
                sample_limit=None if seed_limit == 0 else seed_limit,
            )
            rules = mined.get("rules_all", [])
            candidates = _generate_candidates_from_entropy_rules(
                rules, prefixes, budget, seeds, max_rules_per_segment=8
            )
            meta = f"分段数: {len(mined.get('segments', [])):,}, 规则数: {len(rules):,}"
            algo_name = "Entropy/IP"
    except Exception as exc:
        return f"{algo} 候选生成失败: {exc}"

    if not candidates:
        return (
            f"{algo_name} 未生成到可用候选地址。\n"
            f"输入文件: {file_path}\n"
            f"种子总数: {total_seed:,}\n"
            f"参与建模种子: {len(seeds):,}\n"
            f"{meta}\n"
            "建议：去掉或放宽 prefix_filter，或提高 seed_limit。"
        )

    preview_cap = min(20, len(candidates))
    lines = [
        f"输入文件: {file_path}",
        f"策略: {algo_name}",
        f"种子总数: {total_seed:,}",
        f"参与建模种子: {len(seeds):,}",
        meta,
        f"候选地址数: {len(candidates):,}",
        "",
        f"候选地址预览（前 {preview_cap} 条）:",
    ]
    lines.extend(f"  {ip}" for ip in candidates[:preview_cap])

    out_path: Path | None = None
    if algo == "6sense":
        out_path = candidate_file
        lines.append(f"\n✅ 完整候选列表已保存到: {out_path}")
        if result.get("dealiased_file"):
            lines.append(f"✅ 6Sense 命中结果已保存到: {result['dealiased_file']}")
        if result.get("aliased_file"):
            lines.append(f"✅ 6Sense 别名结果已保存到: {result['aliased_file']}")
    elif save_file or len(candidates) > 100:
        out_path = _export_txt(FEATURE_CANDIDATES, Path(file_path).stem, prefix=algo)
        out_path.write_text("\n".join(candidates) + "\n", encoding="utf-8")
        lines.append(f"\n✅ 完整候选列表已保存到: {out_path}")

    batch_id, submit_error, batch_name = _auto_submit_prediction_candidates(
        candidates,
        algo_name,
        out_path,
    )
    _append_prediction_submit_result(
        lines,
        batch_name=batch_name,
        batch_id=batch_id,
        submit_error=submit_error,
    )
    return "\n".join(lines)


@tool
def submit_scan(
    target_list: Annotated[
        str,
        "IP 地址列表（IPv4/IPv6，每行一个，支持混入 CIDR 网段或 start-end 范围），或传入 '文件:<绝对路径>'"
    ],
    cidr_budget: Annotated[int, "兼容保留参数；当前 CIDR/range 将原样提交给 scanner 流式扫描，不再做本地采样限制"] = 0,
    ports: Annotated[str, "可选：要扫描的端口列表，支持 80,443,8080-8082；指定后按端口做 TCP 探测，其中 53/443 还会补发对应 UDP 探测，留空则使用默认端口策略"] = "",
    icmp: Annotated[str, "ICMP 探测策略：auto / on / off，默认 auto；auto 当前等价于启用"] = "auto",
    parallel_probes: Annotated[str, "并行端口探测策略：auto / on / off，默认 auto；auto 当前等价于启用，允许 ICMP 与 TCP/UDP 并行"] = "auto",
) -> str:
    """
    将 IPv4/IPv6 地址列表提交给 gravity-scanner Master 进行扫描。
    支持三种输入格式（可混合）：
      1. 逐行 IP 地址
      2. CIDR 网段（如 2001:da8:7005::/48 或 192.0.2.0/24）
      3. IP 起止范围（如 10.0.0.1-10.0.255.254 或 2001:db8::1-2001:db8::ffff）
      4. '文件:<绝对路径>' 使用已有文件（文件中同样支持混合格式）
    返回 batch_id 以供后续调用 get_batch_status / get_alive_ips。
    """
    if _scanner_api_get("/api/stats") is None:
        return f"gravity-scanner Master 不可达（{SCANNER_API}），请先启动 Scanner。"
    scan_ports, port_err = _parse_scanner_ports_spec(ports)
    if port_err:
        return port_err
    use_icmp, icmp_err = _parse_icmp_mode(icmp)
    if icmp_err:
        return icmp_err
    use_parallel_probes, parallel_err = _parse_parallel_probes_mode(parallel_probes)
    if parallel_err:
        return parallel_err
    use_icmp, use_parallel_probes, mode_err = _normalize_scan_protocol_modes(
        scan_ports=scan_ports,
        use_icmp=use_icmp,
        use_parallel_probes=use_parallel_probes,
    )
    if mode_err:
        return mode_err
    if cidr_budget < 0:
        return "cidr_budget 必须 >= 0。"

    use_tmp = False
    submit_notes: list[str] = []

    if target_list.startswith("文件:"):
        file_path = target_list[3:].strip()
        if not Path(file_path).is_file():
            return f"文件不存在: {file_path}"
        raw_lines = Path(file_path).read_text(encoding="utf-8", errors="ignore").splitlines()
        final_targets = _normalize_scan_submission_lines(raw_lines, submit_notes)
        if not final_targets:
            return "解析后无有效目标地址，请检查输入格式。"
        normalized_raw = [line.strip() for line in raw_lines if line.strip()]
        if final_targets != normalized_raw:
            tmp_path = _make_temp_submission_file("submit_scan", final_targets)
            file_path = str(tmp_path)
            use_tmp = True
        count = len(final_targets)
    else:
        raw_lines = [l.strip() for l in target_list.splitlines() if l.strip()]
        if not raw_lines:
            return "未提供任何 IP 地址或网段。"
        final_targets = _normalize_scan_submission_lines(raw_lines, submit_notes)
        if not final_targets:
            return "解析后无有效目标地址，请检查输入格式。"
        tmp_path = _make_temp_submission_file("submit_scan", final_targets)
        file_path = str(tmp_path)
        count = len(final_targets)
        use_tmp = True

    batch_id, submit_error = _submit_batch_file(
        file_path,
        ports=scan_ports,
        icmp=use_icmp,
        parallel_probes=use_parallel_probes,
    )

    if use_tmp:
        try:
            os.unlink(file_path)
        except OSError:
            pass

    if not batch_id:
        return f"提交失败：{submit_error or '请检查 Scanner 日志。'}"

    notes_str = ("\n" + "\n".join(f"  • {n}" for n in submit_notes)) if submit_notes else ""
    return (
        f"批次已创建！\n"
        f"batch_id  : {batch_id}\n"
        f"提交条目数: {count:,}\n"
        f"扫描端口: {', '.join(str(port) for port in scan_ports) if scan_ports else '默认端口策略'}\n"
        f"ICMP 探测: {'启用' if use_icmp is True else '关闭' if use_icmp is False else '自动'}\n"
        f"并行端口探测: {'启用' if use_parallel_probes is True else '关闭' if use_parallel_probes is False else '自动'}\n"
        f"{notes_str}\n"
        f"可调用 get_batch_status(batch_id) 轮询进度。"
    )


def _resolve_mixed_lines(
    lines: list[str],
    budget: int,
    notes: list[str],
) -> list[str]:
    del budget
    return _normalize_scan_submission_lines(lines, notes)


def _read_ip_lines_from_file(file_path: str) -> list[str]:
    path = Path(file_path)
    if not path.is_file():
        return []
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    return _normalize_ip_list(lines)


def _read_ipv6_lines_from_file(file_path: str) -> list[str]:
    return [ip for ip in _read_ip_lines_from_file(file_path) if ":" in ip]


def _read_lines_from_file(file_path: str) -> list[str]:
    path = Path(file_path)
    if not path.is_file():
        return []
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip()
    ]


def _parse_cidr_prefixes(
    prefixes: str,
    *,
    default_prefixes: list[str] | None = None,
    allowed_versions: set[int] | None = None,
) -> tuple[list[str], str | None]:
    raw = (prefixes or "").strip()
    if not raw:
        return list(default_prefixes or []), None

    if raw.startswith("文件:"):
        file_path = raw[3:].strip()
        if not Path(file_path).is_file():
            return [], f"文件不存在: {file_path}"
        lines = _read_lines_from_file(file_path)
    else:
        lines = []
        for line in raw.replace(",", "\n").splitlines():
            line = line.strip()
            if not line:
                continue
            lines.extend(part.strip() for part in line.split() if part.strip())

    if not lines:
        version_msg = "IPv4/IPv6" if not allowed_versions else "/".join(f"IPv{v}" for v in sorted(allowed_versions))
        return [], f"未提供任何 {version_msg} 前缀。"

    seen: set[str] = set()
    normalized: list[str] = []
    for line in lines:
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError as exc:
            return [], f"无效 CIDR 前缀 '{line}': {exc}"
        if allowed_versions and net.version not in allowed_versions:
            version_msg = "/".join(f"IPv{v}" for v in sorted(allowed_versions))
            return [], f"仅支持 {version_msg} 前缀，收到: {line}"
        cidr = str(net)
        if cidr not in seen:
            seen.add(cidr)
            normalized.append(cidr)
    return normalized, None


def _parse_dns_discovery_prefixes(prefixes: str) -> tuple[list[str], str | None]:
    return _parse_cidr_prefixes(
        prefixes,
        default_prefixes=["0.0.0.0/0"],
        allowed_versions={4},
    )


def _normalize_dns_stack_filter(stack_type: str) -> tuple[str | None, str | None]:
    raw = (stack_type or "").strip().lower()
    mapping = {
        "": None,
        "all": None,
        "dual": "dual_stack",
        "dual_stack": "dual_stack",
        "双栈": "dual_stack",
        "single": "single_stack",
        "single_stack": "single_stack",
        "单栈": "single_stack",
        "unknown": "unknown",
        "未知": "unknown",
    }
    if raw in mapping:
        return mapping[raw], None
    return None, f"不支持的 stack_type: {stack_type}，可用值: dual_stack, single_stack, unknown, all"


def _parse_probe_targets(targets: str) -> tuple[list[str], str]:
    raw = (targets or "").strip()
    if not raw:
        return [], "empty"

    if raw.startswith("文件:"):
        file_path = raw[3:].strip()
        return _read_ip_lines_from_file(file_path), f"file:{file_path}"

    lower = raw.lower()
    if lower.startswith("batch:") or raw.startswith("批次:"):
        batch_id = raw.split(":", 1)[1].strip()
        return _get_alive_ips_in_batch(batch_id), f"batch:{batch_id}"

    chunks: list[str] = []
    for line in raw.replace(",", "\n").splitlines():
        line = line.strip()
        if not line:
            continue
        chunks.extend(part.strip() for part in line.split() if part.strip())

    seen: set[str] = set()
    out: list[str] = []
    for chunk in chunks:
        ip = _canonical_ip(chunk)
        if not ip or ip in seen:
            continue
        seen.add(ip)
        out.append(ip)
    return out, "inline"


@tool
def submit_scan_prefix(
    prefixes: Annotated[
        str,
        "IP CIDR 前缀列表（IPv4/IPv6），每行一个，如：2001:da8:7005::/48 或 192.0.2.0/24"
    ],
    budget: Annotated[
        int,
        "兼容保留参数；当前 CIDR 将原样提交给 scanner 流式扫描，不再做本地采样限制"
    ] = 0,
    ports: Annotated[str, "可选：要扫描的端口列表，支持 80,443,8080-8082；指定后按端口做 TCP 探测，其中 53/443 还会补发对应 UDP 探测，留空则使用默认端口策略"] = "",
    icmp: Annotated[str, "ICMP 探测策略：auto / on / off，默认 auto；auto 当前等价于启用"] = "auto",
    parallel_probes: Annotated[str, "并行端口探测策略：auto / on / off，默认 auto；auto 当前等价于启用，允许 ICMP 与 TCP/UDP 并行"] = "auto",
) -> str:
    """
    将一个或多个 IPv4/IPv6 CIDR 网段展开为目标地址并提交给 gravity-scanner 扫描。
    适合直接扫描某个组织的地址段，如 submit_scan_prefix('2001:da8:7005::/48')。
    当前直接提交 CIDR 给 gravity-scanner，由 scanner 在服务端流式推进网段扫描。
    返回 batch_id 以供后续查询进度。
    """
    if _scanner_api_get("/api/stats") is None:
        return f"gravity-scanner Master 不可达（{SCANNER_API}），请先启动 Scanner。"
    scan_ports, port_err = _parse_scanner_ports_spec(ports)
    if port_err:
        return port_err
    use_icmp, icmp_err = _parse_icmp_mode(icmp)
    if icmp_err:
        return icmp_err
    use_parallel_probes, parallel_err = _parse_parallel_probes_mode(parallel_probes)
    if parallel_err:
        return parallel_err
    use_icmp, use_parallel_probes, mode_err = _normalize_scan_protocol_modes(
        scan_ports=scan_ports,
        use_icmp=use_icmp,
        use_parallel_probes=use_parallel_probes,
    )
    if mode_err:
        return mode_err
    if budget < 0:
        return "budget 必须 >= 0。"

    prefix_list = [l.strip() for l in prefixes.splitlines() if l.strip()]
    if not prefix_list:
        return "未提供任何前缀。"

    all_prefixes: list[str] = []
    notes: list[str] = []
    seen: set[str] = set()

    for pfx in prefix_list:
        try:
            normalized = str(ipaddress.ip_network(pfx, strict=False))
        except ValueError as exc:
            notes.append(f"跳过无效前缀 {pfx}: {exc}")
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        all_prefixes.append(normalized)

    if not all_prefixes:
        return "所有前缀展开后无有效地址，请检查输入。\n" + "\n".join(notes)

    notes.insert(0, f"保留 {len(all_prefixes):,} 条 CIDR 原样提交，交由 gravity-scanner 流式扩展扫描")
    if "0.0.0.0/0" in all_prefixes:
        notes.insert(1, "对 0.0.0.0/0，scanner 会自动跳过共享 special-use / private IPv4 地址段")

    tmp_path = _make_temp_submission_file("submit_prefix", all_prefixes)
    file_path = str(tmp_path)

    batch_id, submit_error = _submit_batch_file(
        file_path,
        ports=scan_ports,
        icmp=use_icmp,
        parallel_probes=use_parallel_probes,
    )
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
        f"提交前缀数: {len(all_prefixes):,}\n"
        f"扫描端口: {', '.join(str(port) for port in scan_ports) if scan_ports else '默认端口策略'}\n"
        f"ICMP 探测: {'启用' if use_icmp is True else '关闭' if use_icmp is False else '自动'}\n"
        f"并行端口探测: {'启用' if use_parallel_probes is True else '关闭' if use_parallel_probes is False else '自动'}\n"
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
            scan_ports = str(b.get("scan_ports") or "").strip()
            scan_icmp = b.get("scan_icmp")
            scan_parallel_probes = b.get("scan_parallel_probes")
            ssh_alive = _count_alive_reason_in_batch(str(b["id"]), "ssh_banner")
            return (
                f"批次 {b['id']}\n"
                f"状态    : {status_raw} ({status})\n"
                f"总目标  : {b.get('total_targets', '?')}\n"
                f"已扫描  : {b.get('scanned_targets', '?')}\n"
                f"存活数  : {b.get('alive_targets', '?')}\n"
                f"扫描端口: {scan_ports or '默认端口策略'}\n"
                f"ICMP 探测: {'启用' if scan_icmp is True or scan_icmp == 1 else '关闭' if scan_icmp is False or scan_icmp == 0 else '自动'}\n"
                f"并行端口探测: {'启用' if scan_parallel_probes is True or scan_parallel_probes == 1 else '关闭' if scan_parallel_probes is False or scan_parallel_probes == 0 else '自动'}\n"
                f"因 SSH 确认存活: {ssh_alive}\n"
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
        out_path = _export_txt(FEATURE_ALIVE, batch_id[:8], prefix="alive")
        out_path.write_text("\n".join(ips))
        msg_lines.append(f"\n✅ 完整列表（{total:,} 条）已保存到: {out_path}")

    return "\n".join(msg_lines)


@tool
def start_dns_server_discovery(
    prefixes: Annotated[
        str,
        "要探测的 IPv4 前缀列表，支持多行/逗号分隔 CIDR，留空默认扫描 0.0.0.0/0；也支持 '文件:<绝对路径>'",
    ] = "0.0.0.0/0",
    batch_size: Annotated[int, "每个 gravity-scanner 批次包含多少个 IPv4 地址，默认 1000000"] = 1000000,
    inflight_limit: Annotated[int, "最多允许多少个 scanner 批次并行在途，默认 0；0 表示不限制，边展开边持续提交"] = 0,
    run_name: Annotated[str, "可选：本次自动化流程的名称"] = "",
) -> str:
    """
    启动 DNS 服务器自动发现流程：
    1. 将 IPv4 前缀提交给 gravity-scanner，对 53/tcp 和 53/udp 做探测
    2. 从扫描结果中提取命中 port=53 的 IPv4 候选，并追加 DNS Query 二次确认
    3. 仅对确认有 DNS 响应的 IPv4 做 PTR 反查，再对主机名做 AAAA 解析
    4. 对解析出的 IPv6 地址发起 DNS Query，验证是否为双栈 DNS
    5. 在独立 DB 中记录 dual_stack / single_stack / unknown 结果
    """
    if batch_size <= 0:
        return "batch_size 必须 > 0。"
    if inflight_limit < 0:
        return "inflight_limit 必须 >= 0；0 表示不限制。"

    prefix_list, err = _parse_dns_discovery_prefixes(prefixes)
    if err:
        return err

    manager = get_dns_discovery_manager()
    try:
        run = manager.start_run(
            prefixes=prefix_list,
            name=run_name.strip() or None,
            batch_size=batch_size,
            inflight_limit=inflight_limit,
            scanner_api=SCANNER_API,
            scanner_user=SCANNER_USER,
            scanner_password=SCANNER_PASSWORD,
        )
    except Exception as exc:
        return f"启动 DNS 发现流程失败: {exc}"

    return (
        f"DNS 发现流程已启动。\n"
        f"run_id        : {run.get('run_id', '')}\n"
        f"name          : {run.get('name', '')}\n"
        f"status        : {run.get('status', '')}\n"
        f"prefixes      : {', '.join(run.get('prefixes', prefix_list))}\n"
        f"batch_size    : {run.get('batch_size', batch_size):,}\n"
        f"inflight_limit: {run.get('inflight_limit', inflight_limit)}\n"
        f"scanner_api   : {SCANNER_API}\n"
        f"结果会写入独立 DB: /home/mlnba4090/final/dns_server_find/dns_server_find.db\n"
        f"可调用 get_dns_server_discovery_status('{run.get('run_id', '')}') 查看进度。"
    )


@tool
def list_dns_server_discovery_runs(
    limit: Annotated[int, "最多返回多少个最近 run，默认 10"] = 10,
) -> str:
    """列出最近的 DNS 服务器自动发现任务。"""
    manager = get_dns_discovery_manager()
    runs = manager.list_runs(limit=limit)
    if not runs:
        return "当前没有 DNS 发现任务。"

    lines = ["最近的 DNS 发现任务："]
    for run in runs:
        lines.append(
            f"- {run.get('run_id', '')} | {run.get('name', '')} | status={run.get('status', '')} | "
            f"IPv4 DNS={int(run.get('dns_ipv4_found', 0) or 0):,} | "
            f"dual={int(run.get('dual_stack_count', 0) or 0):,} | "
            f"single={int(run.get('single_stack_count', 0) or 0):,} | "
            f"updated={run.get('updated_at', '')}"
        )
    return "\n".join(lines)


@tool
def get_dns_server_discovery_status(
    run_id: Annotated[str, "DNS 自动发现任务 ID，由 start_dns_server_discovery 返回"],
) -> str:
    """查询 DNS 服务器自动发现流程的当前状态与统计。"""
    manager = get_dns_discovery_manager()
    run = manager.get_run(run_id.strip())
    if not run:
        return f"未找到 DNS 发现任务: {run_id}"

    prefixes = run.get("prefixes", [])
    return (
        f"DNS 发现任务 {run.get('run_id', '')}\n"
        f"name              : {run.get('name', '')}\n"
        f"status            : {run.get('status', '')}\n"
        f"prefixes          : {', '.join(prefixes)}\n"
        f"batch_size        : {int(run.get('batch_size', 0) or 0):,}\n"
        f"inflight_limit    : {int(run.get('inflight_limit', 0) or 0)}\n"
        f"submitted_targets : {int(run.get('submitted_targets', 0) or 0):,}\n"
        f"processed_targets : {int(run.get('processed_targets', 0) or 0):,}\n"
        f"scanner_batches   : {int(run.get('scanner_batches_completed', 0) or 0):,}/"
        f"{int(run.get('scanner_batches_total', 0) or 0):,}\n"
        f"dns_ipv4_found    : {int(run.get('dns_ipv4_found', 0) or 0):,}\n"
        f"ptr_resolved      : {int(run.get('ptr_resolved', 0) or 0):,}\n"
        f"ipv6_candidates   : {int(run.get('ipv6_candidates_found', 0) or 0):,}\n"
        f"dual_stack        : {int(run.get('dual_stack_count', 0) or 0):,}\n"
        f"single_stack      : {int(run.get('single_stack_count', 0) or 0):,}\n"
        f"unknown           : {int(run.get('unknown_stack_count', 0) or 0):,}\n"
        f"last_error        : {run.get('last_error', '') or '-'}\n"
        f"updated_at        : {run.get('updated_at', '')}"
    )


@tool
def get_dns_server_discovery_results(
    run_id: Annotated[str, "DNS 自动发现任务 ID"],
    stack_type: Annotated[str, "可选：dual_stack / single_stack / unknown / all"] = "all",
    limit: Annotated[int, "最多展示多少条，默认 50"] = 50,
    save_file: Annotated[bool, "是否将完整结果保存到 JSON 文件"] = False,
) -> str:
    """获取 DNS 服务器自动发现结果，可按 dual_stack / single_stack / unknown 过滤。"""
    manager = get_dns_discovery_manager()
    normalized_stack, err = _normalize_dns_stack_filter(stack_type)
    if err:
        return err

    run = manager.get_run(run_id.strip())
    if not run:
        return f"未找到 DNS 发现任务: {run_id}"

    rows = manager.get_results(run_id.strip(), stack_type=normalized_stack, limit=max(limit, 1))
    if not rows:
        label = normalized_stack or "all"
        return f"任务 {run_id} 当前没有匹配 stack_type={label} 的结果。"

    total_known = int(run.get("dns_ipv4_found", 0) or 0)
    lines = [
        f"DNS 发现结果: run_id={run_id}",
        f"过滤条件: {normalized_stack or 'all'}",
        f"当前任务累计 IPv4 DNS 服务器: {total_known:,}",
        f"展示条数: {len(rows):,}",
        "",
    ]
    for row in rows[:limit]:
        lines.append(
            f"- {row.get('ipv4', '')} | hostname={row.get('hostname', '') or '-'} | "
            f"ipv4_dns={row.get('ipv4_dns_response_type', '') or row.get('ipv4_dns_query_status', '') or '-'} | "
            f"stack={row.get('stack_type', '')} | ipv6={row.get('best_ipv6', '') or '-'} | "
            f"ipv6_status={row.get('ipv6_test_status', '')} | "
            f"alive_reason={row.get('alive_reason', '')} | "
            f"reason={row.get('judgment_reason', '') or '-'}"
        )

    if save_file:
        out_path = _export_json("dns_discovery", run_id[:12], prefix="dns_discovery")
        out_path.write_text(
            json.dumps(
                {
                    "run": run,
                    "stack_type": normalized_stack or "all",
                    "results": manager.get_results(run_id.strip(), stack_type=normalized_stack, limit=5000),
                    "batches": manager.get_run_batches(run_id.strip(), limit=5000),
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        lines.append("")
        lines.append(f"✅ 完整结果已保存到: {out_path}")

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────
# OS 识别工具
# ─────────────────────────────────────────────────────────────

@tool
def identify_os_single(
    ip: Annotated[str, "要识别操作系统的 IP 地址（IPv4 或 IPv6）"],
    timeout: Annotated[int, "探测超时秒数，默认 3"] = 3,
) -> str:
    """
    对单个 IP 地址进行操作系统指纹识别。
    内部使用 TCP SYN 探测常见端口，解析响应包的 TCP/IP 特征，
    再与 nmap-os-db 指纹库做相似度匹配，返回最可能的 OS 及置信度。
    完成后立即：
      1. 将结果写入 os_identify.db 数据库
      2. 生成 JSON + Markdown 置信度报告并存档
      3. 返回报告下载链接
    """
    import json as _json
    import time as _time

    try:
        import ipaddress as _ia
        canon = str(_ia.ip_address(ip.strip()))
    except ValueError:
        return f"无效的 IP 地址: {ip}"

    try:
        result = _identify_os(ip.strip(), timeout=float(timeout))
    except Exception as exc:
        return f"OS 识别过程出错: {exc}"

    # ── 1. 写入数据库 ───────────────────────────────────────────
    run_id = ""
    db_exc_str = ""
    try:
        manager = get_os_identify_manager()
        run = manager.start_os_identify(
            targets=[canon],
            name=f"single_{canon}_{int(_time.time())}",
        )
        run_id = run.get("run_id", "")
        for _ in range(15):
            _time.sleep(0.5)
            r = manager.get_run(run_id)
            if r and r.get("status") == "completed":
                break
    except Exception as db_exc:
        db_exc_str = str(db_exc)
        run_id = ""

    # ── 2. 生成置信度报告并归档 ────────────────────────────────
    json_path_str = ""
    md_path_str = ""
    report_exc_str = ""

    def _build_single_report(canon: str, result: dict) -> dict:
        """为单个 IP 构建置信度分析报告结构"""
        best_os = result.get("best_os") or "Unknown"
        confidence = result.get("confidence", 0.0)
        candidates = result.get("os_candidates", [])
        features = result.get("target_features", {})
        port_results = result.get("port_results", [])

        if confidence >= 70:
            conf_level = "高"
        elif confidence >= 40:
            conf_level = "中"
        elif confidence > 0:
            conf_level = "低"
        else:
            conf_level = "无响应"

        ttl_val = features.get("ttl", 0)
        if ttl_val <= 32:
            ttl_hint = "<=32（本地网络）"
        elif ttl_val <= 64:
            ttl_hint = "33-64（常见 Linux/Unix）"
        elif ttl_val <= 128:
            ttl_hint = "65-128（常见 Windows）"
        elif ttl_val > 0:
            ttl_hint = ">128（特殊/远程）"
        else:
            ttl_hint = "未知"

        return {
            "report_info": {
                "target_ip": canon,
                "generated_at": _time.strftime("%Y-%m-%d %H:%M:%S", _time.localtime()),
                "run_id": run_id,
                "data_source": "os_identify.db",
            },
            "identification_result": {
                "best_os": best_os,
                "confidence": round(confidence, 2),
                "confidence_level": conf_level,
                "has_result": best_os != "Unknown" and confidence > 0,
            },
            "os_candidates": [
                {
                    "name": c.get("name", "-"),
                    "score": round(c.get("score", 0), 2),
                    "reason": c.get("reason", ""),
                }
                for c in candidates[:5]
            ],
            "target_features": {
                "ttl": ttl_val,
                "ttl_hint": ttl_hint,
                "window_size": features.get("window_size", 0),
                "df_enabled": features.get("df", False),
                "options": features.get("options", []),
                "mss": features.get("mss"),
                "wscale": features.get("wscale"),
                "flags": features.get("flags", ""),
            },
            "port_features": [
                {
                    "port": p.get("port"),
                    "flags": p.get("flags", ""),
                    "window": p.get("window"),
                    "ttl": p.get("ttl"),
                    "options": p.get("options", []),
                }
                for p in port_results[:10]
            ],
            "error": result.get("error", ""),
        }

    def _format_single_markdown(report: dict) -> str:
        info = report["report_info"]
        ident = report["identification_result"]
        candidates = report["os_candidates"]
        features = report["target_features"]

        lines = [
            f"# OS 识别置信度报告 — {info['target_ip']}",
            "",
            f"**生成时间**: {info['generated_at']}",
            f"**目标 IP**: {info['target_ip']}",
            f"**Run ID**: `{info['run_id']}`",
            "",
            "---",
            "",
            "## 识别结果",
            "",
            f"| 项目 | 数值 |",
            f"|------|------|",
            f"| 操作系统 | {ident['best_os']} |",
            f"| 置信度 | {ident['confidence']} / 100 |",
            f"| 置信等级 | {ident['confidence_level']} |",
            "",
        ]

        if candidates:
            lines.extend([
                "## 候选 OS 列表",
                "",
                f"| 操作系统 | 置信度 | 匹配依据 |",
                f"|----------|--------|----------|",
            ])
            for c in candidates:
                lines.append(f"| {c['name']} | {c['score']} | {c['reason']} |")
            lines.append("")

        lines.extend([
            "## 网络特征分析",
            "",
            f"| 特征 | 值 | 说明 |",
            f"|------|----|------|",
            f"| TTL | {features['ttl']} | {features['ttl_hint']} |",
            f"| Window Size | {features['window_size']} | 发送方接收缓冲大小 |",
            f"| DF 标志 | {'启用' if features['df_enabled'] else '禁用'} | 不允许分片 |",
            f"| TCP Options | {', '.join(features['options']) or '无'} | 协商特性 |",
            f"| MSS | {features['mss'] or '未获取'} | 最大报文段大小 |",
            f"| Window Scale | {features['wscale'] or '未获取'} | 窗口缩放因子 |",
            f"| Flags | {features['flags']} | TCP 标志位 |",
            "",
        ])

        if report.get("error"):
            lines.extend(["## 错误信息", "", f"`{report['error']}`", ""])

        return "\n".join(lines)

    try:
        report_data = _build_single_report(canon, result)

        # 写入 JSON 到 os_identify/runtime/
        json_stem = f"os_conf_{canon}"
        json_content = _json.dumps(report_data, ensure_ascii=False, indent=2)
        json_path = _export_os_report(json_stem, json_content, suffix=".json")
        json_path_str = str(json_path)

        # 写入 Markdown 到 os_identify/runtime/
        md_stem = f"os_conf_{canon}"
        md_content = _format_single_markdown(report_data)
        md_path = _export_os_report(md_stem, md_content, suffix=".md")
        md_path_str = str(md_path)
    except Exception as r_exc:
        report_exc_str = str(r_exc)

    # ── 3. 拼接返回文本 ─────────────────────────────────────────
    formatted = _format_os_result(ip.strip(), result)

    parts = [formatted]

    if run_id and not db_exc_str:
        parts.append(f"[结果已写入数据库 run_id={run_id}]")
    elif db_exc_str:
        parts.append(f"[数据库写入失败: {db_exc_str}]")

    if json_path_str:
        parts.append(f"\n📄 JSON 报告: {json_path_str}")
    if md_path_str:
        parts.append(f"📋 Markdown 报告: {md_path_str}")
    if report_exc_str:
        parts.append(f"[报告归档失败: {report_exc_str}]")

    return "\n".join(parts)


@tool
def identify_os_batch(
    targets: Annotated[
        str,
        "IP 地址列表（每行一个 IPv4/IPv6），或传入 '文件:<绝对路径>' 引用已有文件"
    ],
    batch_name: Annotated[str, "可选：本次任务名称"] = "",
    max_ips: Annotated[int, "最多处理多少个 IP，0 表示不限制"] = 0,
) -> str:
    """
    对一批 IP 地址进行操作系统识别（后台任务）。
    支持直接传入 IP 列表或从本地文件加载。
    任务在后台运行，状态持久化到 os_identify.db。
    """
    ips: list[str] = []
    if targets.startswith("文件:"):
        fpath = targets[3:].strip()
        if not Path(fpath).is_file():
            return f"文件不存在: {fpath}"
        lines = Path(fpath).read_text(encoding="utf-8", errors="ignore").splitlines()
        for line in lines:
            ip = _canonical_ip(line.strip())
            if ip:
                ips.append(ip)
    else:
        for line in targets.splitlines():
            ip = _canonical_ip(line.strip())
            if ip:
                ips.append(ip)

    if not ips:
        return "没有有效的 IP 地址。"

    if max_ips > 0 and len(ips) > max_ips:
        import random as _rand
        _rand.seed(42)
        ips = _rand.sample(ips, max_ips)

    manager = get_os_identify_manager()
    try:
        run = manager.start_os_identify(
            targets=ips,
            name=batch_name.strip() or None,
        )
    except Exception as exc:
        return f"启动 OS 识别任务失败: {exc}"

    total = len(ips)

    return (
        f"OS 识别任务已启动。\n"
        f"run_id      : {run.get('run_id', '')}\n"
        f"name        : {run.get('name', '')}\n"
        f"status      : {run.get('status', '')}\n"
        f"目标 IP 数  : {total:,}\n"
        f"数据写入    : /home/mlnba4090/final/os_identify/os_identify.db\n"
        f"可调用 get_os_identify_status('{run.get('run_id', '')}') 查询进度。"
    )


@tool
def identify_os_from_scan_batch(
    batch_id: Annotated[str, "gravity-scanner 批次 ID，从 submit_scan 返回"],
    run_name: Annotated[str, "可选：本次任务名称"] = "",
    sample_limit: Annotated[int, "最多处理多少个存活 IP，0 表示全部"] = 0,
) -> str:
    """
    从 gravity-scanner 已有扫描批次中读取存活地址，对其进行操作系统识别。
    适合在 submit_scan 完成后，对命中结果做 OS 画像。
    注意：此功能需要 gravity-scanner 运行中。
    """
    try:
        import httpx
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            resp = client.get(f"{SCANNER_API}/api/batch/{batch_id}/txt",
                             auth=(SCANNER_USER, SCANNER_PASSWORD))
            if resp.status_code != 200:
                return f"无法获取批次 {batch_id} 的存活地址，请确认 gravity-scanner 已启动。"
            lines = resp.text.splitlines()
    except Exception:
        return f"gravity-scanner Master 不可达（{SCANNER_API}），请先启动 Scanner。"

    ips = []
    for line in lines:
        from runtime_paths import runtime_paths as _rp
        from pathlib import Path
        ip = _canonical_ip(line.strip())
        if ip:
            ips.append(ip)

    if not ips:
        return f"批次 {batch_id} 没有存活地址。"

    if sample_limit > 0 and len(ips) > sample_limit:
        import random as _rand
        _rand.seed(42)
        ips = _rand.sample(ips, sample_limit)

    manager = get_os_identify_manager()
    try:
        run = manager.start_os_identify(
            targets=ips,
            name=run_name.strip() or f"from_batch_{batch_id[:8]}",
        )
    except Exception as exc:
        return f"启动 OS 识别任务失败: {exc}"

    return (
        f"OS 识别任务已从扫描批次 {batch_id} 启动。\n"
        f"run_id      : {run.get('run_id', '')}\n"
        f"name        : {run.get('name', '')}\n"
        f"status      : {run.get('status', '')}\n"
        f"batch_id    : {batch_id}\n"
        f"sample_limit: {sample_limit if sample_limit > 0 else '全部'}\n"
        f"数据写入    : /home/mlnba4090/final/os_identify/os_identify.db\n"
        f"可调用 get_os_identify_status('{run.get('run_id', '')}') 查询进度。"
    )


@tool
def list_os_identify_runs(
    limit: Annotated[int, "最多返回多少个最近任务，默认 10"] = 10,
) -> str:
    """列出最近的 OS 识别任务及其状态。"""
    manager = get_os_identify_manager()
    runs = manager.list_runs(limit=max(1, int(limit)))
    if not runs:
        return "当前没有 OS 识别任务。"

    lines = ["最近的 OS 识别任务："]
    for run in runs:
        dist = run.get("os_distribution", {})
        top_os = max(dist, key=dist.get) if dist else "-"
        lines.append(
            f"- {run.get('run_id', '')[:12]} | {run.get('name', '') or '-'} | "
            f"status={run.get('status', '')} | "
            f"processed={int(run.get('processed', 0) or 0)}/{int(run.get('total', 0) or 0)} | "
            f"top_os={top_os} | "
            f"updated={run.get('updated_at', '')}"
        )
    return "\n".join(lines)


@tool
def get_os_identify_status(
    run_id: Annotated[str, "OS 识别任务 ID"],
) -> str:
    """查询某个 OS 识别任务的状态与统计。"""
    manager = get_os_identify_manager()
    run = manager.get_run(run_id.strip())
    if not run:
        return f"未找到 OS 识别任务: {run_id}"

    summary = manager.get_summary(run_id.strip())
    dist = summary.get("os_distribution", {})
    total_identified = sum(dist.values())
    completed = int(run.get("completed", 0) or 0)
    processed = int(run.get("processed", 0) or 0)

    lines = [
        f"OS 识别任务 {run.get('run_id', '')}",
        f"name              : {run.get('name', '')}",
        f"status            : {run.get('status', '')}",
        f"target_type       : {run.get('target_type', '')}",
        f"total             : {int(run.get('total', 0) or 0):,}",
        f"processed         : {processed:,}",
        f"completed         : {completed:,}",
        f"identified        : {total_identified:,}",
        f"OS 分布           :",
    ]
    for os_name, cnt in sorted(dist.items(), key=lambda x: -x[1]):
        lines.append(f"  {os_name}: {cnt}")

    if run.get("error_message"):
        lines.append(f"last_error        : {run.get('error_message', '')}")
    lines.append(f"updated_at        : {run.get('updated_at', '')}")
    return "\n".join(lines)


@tool
def get_os_identify_results(
    run_id: Annotated[str, "OS 识别任务 ID"],
    limit: Annotated[int, "最多返回多少条结果，默认 50"] = 50,
    os_filter: Annotated[str, "可选：只返回特定 OS 的结果"] = "",
    save_file: Annotated[bool, "是否将完整结果保存到 JSON 文件"] = False,
) -> str:
    """获取 OS 识别结果，可按 OS 类型过滤。"""
    manager = get_os_identify_manager()
    run = manager.get_run(run_id.strip())
    if not run:
        return f"未找到 OS 识别任务: {run_id}"

    rows = manager.get_results(
        run_id.strip(),
        limit=max(1, int(limit)),
        os_filter=os_filter.strip() or None,
    )

    if not rows:
        note = f"（过滤条件: {os_filter}）" if os_filter else ""
        return f"任务 {run_id} 当前没有 OS 识别结果{note}。"

    total = len(rows)
    cap = max(1, int(limit))
    display = rows[:cap]
    lines = [
        f"OS 识别结果: run_id={run_id}",
        f"过滤条件: {os_filter or 'all'}",
        f"结果条数: {total:,}（此处展示前 {len(display)} 条）",
        "",
    ]
    for row in display:
        candidates = row.get("os_candidates", [])
        top = candidates[0] if candidates else {}
        conf = row.get("confidence", 0.0)
        banner = row.get("banner", "")
        banner_hint = ""
        if banner:
            banner_hint = f" | banner={banner[:60]}"
        lines.append(
            f"- {row.get('ip', '')} | OS={row.get('best_os', '') or '-'} | "
            f"confidence={conf:.1f} | "
            f"candidates={top.get('name', '-') if top else '-'}{banner_hint}"
        )

    if save_file:
        import json as _json
        full_rows = manager.get_results(run_id.strip(), limit=5000, os_filter=os_filter.strip() or None)
        json_content = _json.dumps(
            {
                "run": run,
                "results": full_rows,
                "summary": manager.get_summary(run_id.strip()),
            },
            ensure_ascii=False,
            indent=2,
        )
        out_path = _export_os_report(f"os_identify_{run_id[:12]}", json_content, suffix=".json")
        lines.append("")
        lines.append(f"✅ 完整结果（{len(full_rows)} 条）已保存到: {out_path}")

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────
# 内部辅助（供 Agent 工具调用）
# ─────────────────────────────────────────────────────────────

def _identify_os(ip: str, timeout: float = 3.0) -> dict:
    from os_identify import identify_os as _id_os
    return _id_os(ip, timeout=timeout)


def _format_os_result(ip: str, result: dict) -> str:
    best = result.get("best_os")
    conf = result.get("confidence", 0.0)
    err = result.get("error")
    candidates = result.get("os_candidates", [])
    port_results = result.get("port_results", [])

    lines = [f"OS 识别结果 — {ip}"]

    if err and not best:
        lines.append(f"  状态: 识别失败")
        lines.append(f"  原因: {err}")
        note = result.get("note", "")
        if note:
            lines.append(f"  提示: {note}")
        return "\n".join(lines)

    lines.append(f"  OS        : {best or '未知'}")
    lines.append(f"  置信度   : {conf:.1f} / 100")
    if candidates:
        lines.append(f"  候选列表（前 5）:")
        for c in candidates[:5]:
            lines.append(f"    {c.get('name', '-')}  score={c.get('score', 0):.1f}  {c.get('reason', '')}")

    if port_results:
        lines.append(f"  探测端口特征（前 5）:")
        for pr in port_results[:5]:
            flags = pr.get("flags", "")
            window = pr.get("window", "")
            ttl = pr.get("ttl", "")
            opts = ",".join(pr.get("options", []))
            lines.append(f"    port={pr.get('port')}  flags={flags}  win={window}  ttl={ttl}  opts={opts}")

    return "\n".join(lines)


@tool
def generate_os_confidence_report(
    run_id: Annotated[str, "OS 识别任务 ID"],
    format: Annotated[str, "报告格式：json 或 markdown"] = "json",
    save_file: Annotated[bool, "是否保存到文件"] = True,
) -> str:
    """
    生成可信度分析报告，包含：
    - 总体统计：识别数量、平均/高/中/低置信度分布
    - OS 分布分析
    - 网络特征分析：TTL、窗口大小等
    - 低置信度 IP 列表
    - 改进建议
    """
    manager = get_os_identify_manager()
    run = manager.get_run(run_id.strip())
    if not run:
        return f"未找到 OS 识别任务: {run_id}"

    try:
        result = manager.export_report(
            run_id=run_id.strip(),
            format=format.strip().lower(),
            user_id=get_current_user(),
        )
    except Exception as exc:
        return f"生成报告失败: {exc}"

    if "error" in result:
        return result["error"]

    if save_file and result.get("path"):
        return f"报告已保存到: {result['path']}"

    return result.get("content", "")


# ─────────────────────────────────────────────────────────────
# LangGraph ReAct Agent
# ─────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """你是一个专业的网络情报助手，名叫 GravityAgent。
你擅长 IPv6 地址空间分析，同时可以使用 gravity-scanner 执行 IPv4/IPv6 扫描任务。

工具说明：
- list_organizations   : 列出所有可查询的组织
- query_org_stats      : 查询某组织的 IPv6 地址空间大小与已扫描存活地址数（含前 20 条示例）
- query_org_alive_ips  : 从 scanner 数据库直接获取某组织的完整存活地址列表，可保存到文件
- mine_org_patterns_6graph : 使用 6Graph 对组织存活地址做模式挖掘
- mine_org_patterns_6forest: 使用 6Forest 对组织存活地址做模式挖掘
- mine_org_patterns_entropy_ip: 使用 Entropy/IP 对组织存活地址做模式挖掘
- predict_org_candidates_6graph : 使用 6Graph 直接生成候选 IPv6 地址
- predict_org_candidates_6forest: 使用 6Forest 直接生成候选 IPv6 地址
- predict_org_candidates_entropy_ip: 使用 Entropy/IP 直接生成候选 IPv6 地址
- predict_org_candidates_6sense: 使用官方 6Sense 全流程直接生成候选 IPv6 地址
- predict_candidates_from_file: 对本地种子文件直接做候选地址生成
- submit_scan          : 提交 IPv4/IPv6 地址列表（支持逐行裸 IP、CIDR 网段、混合或文件路径）
- submit_scan_prefix   : 专门用于提交一个或多个 IPv4/IPv6 CIDR 网段进行扫描，CIDR 将原样提交给 scanner 流式推进
- get_batch_status     : 查询扫描批次的当前进度
- get_alive_ips        : 获取某批次扫描到的存活 IP 列表
- start_dns_server_discovery : 启动 IPv4 DNS 服务器自动发现流程；先探测 53/tcp 或 53/udp，再做 DNS Query、PTR、AAAA 和 IPv6 DNS 双栈判定
- list_dns_server_discovery_runs : 列出最近的 DNS 自动发现流程
- get_dns_server_discovery_status : 查询某个 DNS 自动发现流程的状态和统计
- get_dns_server_discovery_results : 获取 DNS 自动发现结果，支持按 dual_stack / single_stack / unknown 过滤
- identify_os_single    : 对单个 IP 进行操作系统指纹识别（TCP SYN 探测 + nmap OS 指纹库匹配）
- identify_os_batch     : 对一批 IP 进行操作系统识别（后台任务，状态持久化）
- identify_os_from_scan_batch : 从 gravity-scanner 已有扫描批次读取存活地址，对其做 OS 识别
- list_os_identify_runs  : 列出最近的 OS 识别任务
- get_os_identify_status : 查询某个 OS 识别任务的状态和统计
- get_os_identify_results : 获取 OS 识别结果，支持按 OS 类型过滤，可保存为 JSON
- generate_os_confidence_report : 生成可信度分析报告（JSON/Markdown）

交互原则：
1. 当用户询问某组织的存活地址时，优先调用 query_org_alive_ips 从 scanner 数据库直接查询。
2. 当用户提供 CIDR 网段（含 '/' 的字符串）要求扫描时，调用 submit_scan_prefix；若用户提供混合输入则调用 submit_scan。
2.1 当用户明确要求“用 ICMP 扫描 / ICMP 扫描 / 使用 ICMP 协议扫描 / 仅 ICMP / 只用 ICMP”时，
    默认解释为「只用 ICMP 扫描」：必须传 icmp=on 且 parallel_probes=off。
    只有当用户明确要求“并行探测 / 同时探测端口 / ICMP + TCP/UDP / 不仅 ICMP”时，才允许把 parallel_probes 设为 on。
2.2 当用户明确要求扫描指定端口时，必须把端口列表通过 submit_scan / submit_scan_prefix 的 ports 参数传入。
2.3 当用户要求“探测 IPv4 DNS 服务器 / 找双栈 DNS / 判断 DNS 服务器单双栈”时，优先调用 start_dns_server_discovery，
    然后根据需要调用 get_dns_server_discovery_status / get_dns_server_discovery_results。
3. 当用户要求“模式挖掘/聚类地址规律”时，默认调用 mine_org_patterns_6graph；
   若用户明确要求 6Forest，则调用 mine_org_patterns_6forest；
   若用户明确要求 Entropy/IP（或 entropy-ip），则调用 mine_org_patterns_entropy_ip。
4. 当用户要求“地址预测/生成候选地址”时，默认调用 predict_org_candidates_6graph；
   若用户明确要求 6Forest，则调用 predict_org_candidates_6forest；
   若用户明确要求 Entropy/IP（或 entropy-ip），则调用 predict_org_candidates_entropy_ip；
   若用户明确要求 6Sense，则调用 predict_org_candidates_6sense。
5. 用户直接给出本地种子文件路径时，优先调用 predict_candidates_from_file。
6. 当用户要求"操作系统识别 / OS 指纹 / 识别这台服务器的操作系统 / 判断 IP 的 OS"时，调用 identify_os_single（单 IP）或 identify_os_batch（多 IP）。
   若用户提供了 gravity-scanner 的 batch_id（如之前 submit_scan 返回的），应调用 identify_os_from_scan_batch。
   若用户要求"生成可信度报告 / 置信度分析"时，调用 generate_os_confidence_report。
9. 提交大网段前，先告知用户将按 scanner 的流式网段扫描方式执行，以及是否会应用特殊地址过滤，再执行提交。
10. 展示大数字时使用千位分隔符，地址列表超过 20 条时先给摘要并提示可保存文件。
11. ⚠️ 重要：当用户要求获取「完整」或「全量」地址列表时，必须以 save_file=True 调用工具，
   工具会自动将完整列表保存到文件并返回文件路径，切勿将海量 IP 列表直接输出到对话中。
12. 禁止在未实际调用工具时声称任务成功，禁止捏造文件路径、候选结果或 batch_id。
13. 完成一项任务后，主动询问是否需要进一步操作。
"""


def build_agent():
    # 显式传入 httpx client，使用 HTTP 代理（绕过系统 socks5h 环境变量）
    _proxy = "http://127.0.0.1:7890"
    llm_timeout = httpx.Timeout(
        connect=30.0,
        read=LLM_HTTP_TIMEOUT_SEC,
        write=LLM_HTTP_TIMEOUT_SEC,
        pool=LLM_HTTP_TIMEOUT_SEC,
    )
    http_client       = httpx.Client(proxy=_proxy, timeout=llm_timeout)
    http_async_client = httpx.AsyncClient(proxy=_proxy, timeout=llm_timeout)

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
        mine_org_patterns_6graph,
        mine_org_patterns_6forest,
        mine_org_patterns_entropy_ip,
        predict_org_candidates_6graph,
        predict_org_candidates_6forest,
        predict_org_candidates_entropy_ip,
        predict_org_candidates_6sense,
        predict_candidates_from_file,
        submit_scan,
        submit_scan_prefix,
        get_batch_status,
        get_alive_ips,
        start_dns_server_discovery,
        list_dns_server_discovery_runs,
        get_dns_server_discovery_status,
        get_dns_server_discovery_results,
        identify_os_single,
        identify_os_batch,
        identify_os_from_scan_batch,
        list_os_identify_runs,
        get_os_identify_status,
        get_os_identify_results,
        generate_os_confidence_report,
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
║    GravityAgent — IPv6 Intel + Dual-Stack Scanner        ║
║       LangGraph ReAct + LLM  |  gravity-scanner          ║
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
