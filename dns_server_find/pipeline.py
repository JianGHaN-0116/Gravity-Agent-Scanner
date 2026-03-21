from __future__ import annotations

import ipaddress
import json
import os
import random
import socket
import sqlite3
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from dns_server_find.cidr_utils import address_from_int, iter_ipv4_chunk_bounds

MODULE_DIR = Path(__file__).resolve().parent
RUNTIME_DIR = MODULE_DIR / "runtime"
DB_PATH = MODULE_DIR / "dns_server_find.db"

DEFAULT_SCANNER_API = os.getenv("SCANNER_API", "http://127.0.0.1:3000")
DEFAULT_SCANNER_USER = os.getenv("SCANNER_USER", os.getenv("SCANNER_USERNAME", "admin"))
DEFAULT_SCANNER_PASSWORD = os.getenv("SCANNER_PASSWORD", "admin123")
DEFAULT_PREFIXES = ["0.0.0.0/0"]
DEFAULT_BATCH_SIZE = 1_000_000
DEFAULT_INFLIGHT_LIMIT = 0
DEFAULT_POLL_INTERVAL_SEC = 2.0
DNS_QUERY_TIMEOUT_SEC = 2.5

# 流式模式：每次从scanner获取的新结果数量
STREAM_FETCH_LIMIT = 500
# 流式模式：轮询间隔（秒）
STREAM_POLL_INTERVAL_SEC = 1.0


@dataclass
class GeneratedChunk:
    prefix: str
    batch_seq: int
    start_int: int
    end_int: int
    start_ip: str
    end_ip: str
    target_count: int
    next_prefix_index: int
    next_ip_int: int
    generation_done: bool


def _now_text() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())


def _safe_name(name: str, fallback: str) -> str:
    text = "".join(
        ch if ch.isalnum() or ch in ("-", "_", ".", " ") else "_"
        for ch in (name or "").strip()
    ).strip("._ ")
    return text or fallback


def _format_prefix_batch_name(prefix: str, batch_seq: int) -> str:
    return _safe_name(f"{prefix}_{batch_seq:06d}", f"dns_batch_{batch_seq:06d}")[:120]


def _write_ipv4_range_submission(file_path: Path, start_int: int, end_int: int) -> int:
    start_ip = str(address_from_int(start_int, 4))
    end_ip = str(address_from_int(end_int, 4))
    with file_path.open("w", encoding="utf-8") as handle:
        if start_int == end_int:
            handle.write(f"{start_ip}\n")
        else:
            handle.write(f"{start_ip}-{end_ip}\n")
    return (end_int - start_int) + 1


def _write_prefix_submission(file_path: Path, prefix: str) -> None:
    with file_path.open("w", encoding="utf-8") as handle:
        handle.write(f"{prefix}\n")


def _normalize_prefixes(prefixes: list[str] | None) -> list[str]:
    items = prefixes or DEFAULT_PREFIXES
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in items:
        text = str(raw or "").strip()
        if not text:
            continue
        net = ipaddress.ip_network(text, strict=False)
        if net.version != 4:
            raise ValueError(f"只支持 IPv4 前缀，收到: {text}")
        cidr = str(net)
        if cidr not in seen:
            seen.add(cidr)
            normalized.append(cidr)
    if not normalized:
        raise ValueError("至少需要一个有效的 IPv4 前缀")
    return normalized


def _dedupe_strings(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in values:
        text = str(raw or "").strip().rstrip(".").lower()
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
    return out


def _sqlite_row_dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(row) for row in rows]


def _build_dns_query(domain: str = "google.com") -> tuple[int, bytes]:
    """构建DNS查询包，使用有效的域名查询"""
    txid = random.randint(0, 0xFFFF)
    
    # 构建域名查询: www.google.com -> 3www6google3com
    if domain:
        # 简化处理：将域名转换为DNS格式
        parts = domain.split('.')
        encoded = b''
        for part in parts:
            if part:
                encoded += bytes([len(part)]) + part.encode('ascii')
        encoded += b'\x00'  # 根域名终止符
    else:
        encoded = b'\x00'  # 空查询
    
    # DNS Header: TXID, Flags(标准查询), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    # Question Section: 编码的域名 + QTYPE(A=1) + QCLASS(IN=1)
    question = encoded + struct.pack("!HH", 1, 1)
    
    return txid, header + question


def _rcode_to_text(rcode: int | None) -> str:
    mapping = {
        0: "NOERROR",
        1: "FORMERR",
        2: "SERVFAIL",
        3: "NXDOMAIN",
        4: "NOTIMP",
        5: "REFUSED",
    }
    if rcode is None:
        return ""
    return mapping.get(int(rcode), f"RCODE_{int(rcode)}")


def _dns_test_server(address: str, timeout: float = DNS_QUERY_TIMEOUT_SEC) -> dict[str, Any]:
    txid, payload = _build_dns_query()
    started = time.perf_counter()
    try:
        ip_obj = ipaddress.ip_address(address)
    except ValueError as exc:
        return {
            "query_status": "invalid_ip",
            "latency_ms": None,
            "response_rcode": None,
            "response_type": "",
            "error": str(exc),
        }

    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        if family == socket.AF_INET6:
            sock.connect((address, 53, 0, 0))
        else:
            sock.connect((address, 53))
        sock.send(payload)
        data = sock.recv(2048)
        latency_ms = int((time.perf_counter() - started) * 1000)
    except Exception as exc:
        return {
            "query_status": "timeout" if isinstance(exc, TimeoutError) else "error",
            "latency_ms": None,
            "response_rcode": None,
            "response_type": "",
            "error": str(exc),
        }
    finally:
        try:
            sock.close()
        except OSError:
            pass

    if len(data) < 12:
        return {
            "query_status": "invalid_response",
            "latency_ms": latency_ms,
            "response_rcode": None,
            "response_type": "",
            "error": "response too short",
        }

    resp_id, flags, _, _, _, _ = struct.unpack("!HHHHHH", data[:12])
    if resp_id != txid:
        return {
            "query_status": "invalid_response",
            "latency_ms": latency_ms,
            "response_rcode": flags & 0x000F,
            "response_type": _rcode_to_text(flags & 0x000F),
            "error": "transaction id mismatch",
        }

    rcode = flags & 0x000F
    return {
        "query_status": "ok",
        "latency_ms": latency_ms,
        "response_rcode": rcode,
        "response_type": _rcode_to_text(rcode),
        "error": "",
    }


def _dns_test_ipv4_server(ipv4: str, timeout: float = DNS_QUERY_TIMEOUT_SEC) -> dict[str, Any]:
    return _dns_test_server(ipv4, timeout=timeout)


def _dns_test_ipv6_server(ipv6: str, timeout: float = DNS_QUERY_TIMEOUT_SEC) -> dict[str, Any]:
    result = _dns_test_server(ipv6, timeout=timeout)
    result["stack_type"] = "dual_stack" if result["query_status"] == "ok" else "single_stack"
    return result


def _resolve_ptr(ipv4: str) -> tuple[str, list[str], str]:
    try:
        hostname, aliases, _ = socket.gethostbyaddr(ipv4)
    except socket.herror as exc:
        return "not_found", [], str(exc)
    except Exception as exc:
        return "error", [], str(exc)

    hostnames = _dedupe_strings([hostname, *aliases])
    if not hostnames:
        return "not_found", [], "PTR 返回空主机名"
    return "resolved", hostnames, ""


def _resolve_aaaa(hostname: str) -> tuple[list[str], str]:
    try:
        infos = socket.getaddrinfo(
            hostname,
            53,
            family=socket.AF_INET6,
            type=socket.SOCK_DGRAM,
        )
    except socket.gaierror as exc:
        return [], str(exc)
    except Exception as exc:
        return [], str(exc)

    addrs = _dedupe_strings([info[4][0] for info in infos if info and info[4]])
    return addrs, ""


class DnsDiscoveryManager:
    def __init__(self, db_path: Path = DB_PATH):
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self._worker_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._stream_worker_threads: dict[str, threading.Thread] = {}
        RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
        self._ensure_db_file()
        self._init_db()

    def _ensure_db_file(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.db_path.exists():
            self.db_path.touch()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS dns_runs (
                    run_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'queued',
                    prefixes_json TEXT NOT NULL,
                    batch_size INTEGER NOT NULL,
                    inflight_limit INTEGER NOT NULL DEFAULT 0,
                    current_prefix_index INTEGER NOT NULL DEFAULT 0,
                    next_ip_int INTEGER NOT NULL DEFAULT 0,
                    generation_done INTEGER NOT NULL DEFAULT 0,
                    submitted_targets INTEGER NOT NULL DEFAULT 0,
                    processed_targets INTEGER NOT NULL DEFAULT 0,
                    scanner_batches_total INTEGER NOT NULL DEFAULT 0,
                    scanner_batches_completed INTEGER NOT NULL DEFAULT 0,
                    dns_ipv4_found INTEGER NOT NULL DEFAULT 0,
                    ptr_resolved INTEGER NOT NULL DEFAULT 0,
                    ipv6_candidates_found INTEGER NOT NULL DEFAULT 0,
                    dual_stack_count INTEGER NOT NULL DEFAULT 0,
                    single_stack_count INTEGER NOT NULL DEFAULT 0,
                    unknown_stack_count INTEGER NOT NULL DEFAULT 0,
                    scanner_api TEXT NOT NULL,
                    scanner_user TEXT NOT NULL,
                    scanner_password TEXT NOT NULL,
                    last_error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                    updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
                );

                CREATE TABLE IF NOT EXISTS dns_batches (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    batch_id TEXT NOT NULL UNIQUE,
                    batch_name TEXT NOT NULL DEFAULT '',
                    batch_seq INTEGER NOT NULL DEFAULT 0,
                    prefix TEXT NOT NULL,
                    start_ip TEXT NOT NULL,
                    end_ip TEXT NOT NULL,
                    target_count INTEGER NOT NULL,
                    scanner_status TEXT NOT NULL DEFAULT 'submitted',
                    processed INTEGER NOT NULL DEFAULT 0,
                    last_stream_id INTEGER NOT NULL DEFAULT 0,
                    submitted_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                    completed_at TEXT,
                    updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
                );
                CREATE INDEX IF NOT EXISTS idx_dns_batches_run ON dns_batches(run_id, scanner_status, processed);

                CREATE TABLE IF NOT EXISTS dns_ipv4_servers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    batch_id TEXT NOT NULL,
                    ipv4 TEXT NOT NULL,
                    probe_port INTEGER NOT NULL DEFAULT 53,
                    alive_reason TEXT NOT NULL DEFAULT 'udp',
                    ptr_status TEXT NOT NULL DEFAULT 'pending',
                    ptr_error TEXT NOT NULL DEFAULT '',
                    stack_type TEXT NOT NULL DEFAULT 'unknown',
                    ipv6_test_status TEXT NOT NULL DEFAULT 'pending',
                    best_ipv6 TEXT NOT NULL DEFAULT '',
                    ipv4_dns_query_status TEXT NOT NULL DEFAULT 'pending',
                    ipv4_dns_response_type TEXT NOT NULL DEFAULT '',
                    ipv4_dns_response_rcode INTEGER,
                    ipv4_dns_latency_ms INTEGER,
                    ipv4_dns_error TEXT NOT NULL DEFAULT '',
                    judgment_reason TEXT NOT NULL DEFAULT '',
                    last_enriched_at TEXT,
                    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                    updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                    UNIQUE(run_id, ipv4)
                );
                CREATE INDEX IF NOT EXISTS idx_dns_ipv4_run_stack ON dns_ipv4_servers(run_id, stack_type);

                CREATE TABLE IF NOT EXISTS dns_hostnames (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    ipv4 TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'ptr',
                    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                    UNIQUE(run_id, ipv4, hostname)
                );

                CREATE TABLE IF NOT EXISTS dns_ipv6_candidates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    ipv4 TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    ipv6 TEXT NOT NULL,
                    resolution_source TEXT NOT NULL DEFAULT 'aaaa',
                    query_status TEXT NOT NULL DEFAULT 'pending',
                    stack_type TEXT NOT NULL DEFAULT 'unknown',
                    latency_ms INTEGER,
                    response_rcode INTEGER,
                    error TEXT NOT NULL DEFAULT '',
                    last_tested_at TEXT,
                    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                    updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                    UNIQUE(run_id, ipv4, hostname, ipv6)
                );
                CREATE INDEX IF NOT EXISTS idx_dns_ipv6_run_stack ON dns_ipv6_candidates(run_id, stack_type);
                """
            )
            try:
                conn.execute(
                    "ALTER TABLE dns_ipv4_servers ADD COLUMN judgment_reason TEXT NOT NULL DEFAULT ''"
                )
            except sqlite3.OperationalError:
                pass
            for sql in (
                "ALTER TABLE dns_batches ADD COLUMN batch_name TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE dns_batches ADD COLUMN batch_seq INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE dns_ipv4_servers ADD COLUMN ipv4_dns_query_status TEXT NOT NULL DEFAULT 'pending'",
                "ALTER TABLE dns_ipv4_servers ADD COLUMN ipv4_dns_response_type TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE dns_ipv4_servers ADD COLUMN ipv4_dns_response_rcode INTEGER",
                "ALTER TABLE dns_ipv4_servers ADD COLUMN ipv4_dns_latency_ms INTEGER",
                "ALTER TABLE dns_ipv4_servers ADD COLUMN ipv4_dns_error TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE dns_batches ADD COLUMN last_stream_id INTEGER NOT NULL DEFAULT 0",
            ):
                try:
                    conn.execute(sql)
                except sqlite3.OperationalError:
                    pass

    def ensure_started(self) -> None:
        with self._lock:
            if self._worker_thread and self._worker_thread.is_alive():
                return
            self._stop_event.clear()
            self._worker_thread = threading.Thread(
                target=self._worker_loop,
                name="dns-server-find-worker",
                daemon=True,
            )
            self._worker_thread.start()

    def start_run(
        self,
        *,
        prefixes: list[str] | None = None,
        name: str | None = None,
        batch_size: int = DEFAULT_BATCH_SIZE,
        inflight_limit: int = DEFAULT_INFLIGHT_LIMIT,
        scanner_api: str | None = None,
        scanner_user: str | None = None,
        scanner_password: str | None = None,
    ) -> dict[str, Any]:
        normalized = _normalize_prefixes(prefixes)
        batch_size = max(1, int(batch_size))
        inflight_limit = max(0, int(inflight_limit))
        run_id = uuid.uuid4().hex
        run_name = _safe_name(
            name or f"dns_discovery_{time.strftime('%Y%m%d_%H%M%S')}",
            "dns_discovery",
        )

        self._ensure_db_file()
        self._init_db()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO dns_runs (
                    run_id, name, status, prefixes_json, batch_size, inflight_limit,
                    scanner_api, scanner_user, scanner_password, created_at, updated_at
                ) VALUES (?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    run_name,
                    json.dumps(normalized, ensure_ascii=False),
                    batch_size,
                    inflight_limit,
                    scanner_api or DEFAULT_SCANNER_API,
                    scanner_user or DEFAULT_SCANNER_USER,
                    scanner_password or DEFAULT_SCANNER_PASSWORD,
                    _now_text(),
                    _now_text(),
                ),
            )
        self.ensure_started()
        return self.get_run(run_id) or {"run_id": run_id, "name": run_name}

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, name, status, submitted_targets, processed_targets,
                       scanner_batches_total, scanner_batches_completed,
                       dns_ipv4_found, ptr_resolved, ipv6_candidates_found,
                       dual_stack_count, single_stack_count, unknown_stack_count,
                       last_error, created_at, updated_at
                FROM dns_runs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return _sqlite_row_dicts(rows)

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT run_id, name, status, prefixes_json, batch_size, inflight_limit,
                       current_prefix_index, next_ip_int, generation_done,
                       submitted_targets, processed_targets,
                       scanner_batches_total, scanner_batches_completed,
                       dns_ipv4_found, ptr_resolved, ipv6_candidates_found,
                       dual_stack_count, single_stack_count, unknown_stack_count,
                       last_error, created_at, updated_at
                FROM dns_runs
                WHERE run_id = ?
                """,
                (run_id,),
            ).fetchone()
        if not row:
            return None
        data = dict(row)
        try:
            data["prefixes"] = json.loads(data.pop("prefixes_json"))
        except Exception:
            data["prefixes"] = []
        return data

    def get_results(
        self,
        run_id: str,
        *,
        stack_type: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 5000))
        with self._connect() as conn:
            params: list[Any] = [run_id]
            where = ["s.run_id = ?"]
            if stack_type:
                where.append("s.stack_type = ?")
                params.append(stack_type)
            params.append(limit)
            rows = conn.execute(
                f"""
                SELECT s.ipv4, s.probe_port, s.alive_reason, s.ptr_status, s.ptr_error,
                       s.stack_type, s.ipv6_test_status, s.best_ipv6, s.judgment_reason, s.batch_id,
                       s.ipv4_dns_query_status, s.ipv4_dns_response_type, s.ipv4_dns_response_rcode,
                       s.ipv4_dns_latency_ms, s.ipv4_dns_error,
                       s.last_enriched_at, s.created_at, s.updated_at,
                       COALESCE(
                           (SELECT h.hostname
                            FROM dns_hostnames h
                            WHERE h.run_id = s.run_id AND h.ipv4 = s.ipv4
                            ORDER BY h.hostname ASC LIMIT 1),
                           ''
                       ) AS hostname,
                       COALESCE(
                           (SELECT c.latency_ms
                            FROM dns_ipv6_candidates c
                            WHERE c.run_id = s.run_id AND c.ipv4 = s.ipv4 AND c.ipv6 = s.best_ipv6
                            ORDER BY c.id DESC LIMIT 1),
                           NULL
                       ) AS ipv6_latency_ms
                FROM dns_ipv4_servers s
                WHERE {' AND '.join(where)}
                ORDER BY s.updated_at DESC, s.ipv4 ASC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return _sqlite_row_dicts(rows)

    def get_run_batches(self, run_id: str, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 5000))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT batch_id, prefix, start_ip, end_ip, target_count, scanner_status,
                       processed, submitted_at, completed_at, updated_at
                FROM dns_batches
                WHERE run_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (run_id, limit),
            ).fetchall()
        return _sqlite_row_dicts(rows)

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                active_runs = self._load_active_runs()
                for run in active_runs:
                    self._process_run(run)
            except Exception:
                pass
            self._stop_event.wait(DEFAULT_POLL_INTERVAL_SEC)

    def _load_active_runs(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM dns_runs
                WHERE status IN ('queued', 'running')
                ORDER BY created_at ASC
                """
            ).fetchall()
        return _sqlite_row_dicts(rows)

    def _process_run(self, run: dict[str, Any]) -> None:
        run_id = str(run["run_id"])
        if run.get("status") == "queued":
            self._update_run(run_id, status="running", updated_at=_now_text())
            run["status"] = "running"

        # 同步批次状态
        scanner_batches = self._sync_batch_statuses(run)
        
        # 启动流式处理线程（如果尚未启动）
        for batch in scanner_batches:
            batch_id = str(batch["batch_id"])
            thread_key = f"{run_id}_{batch_id}"
            if thread_key not in self._stream_worker_threads or not self._stream_worker_threads[thread_key].is_alive():
                self._start_stream_worker(run, batch)

        # 处理已完成的批次
        for batch in scanner_batches:
            if batch.get("processed"):
                continue
            status_lower = str(batch.get("scanner_status") or "").lower()
            if status_lower == "completed":
                self._process_completed_batch(run, batch)
            elif status_lower in {"failed", "stopped"}:
                self._mark_batch_processed(str(batch["batch_id"]), processed=True)
                self._update_run(
                    run_id,
                    status="failed" if status_lower == "failed" else run.get("status", "running"),
                    last_error=f"scanner batch {batch['batch_id']} ended with status={status_lower}",
                    updated_at=_now_text(),
                )
                self._refresh_metrics(run_id)
                return

        # 检查是否所有批次都已完成
        self._refresh_metrics(run_id)
        refreshed = self.get_run(run_id)
        if not refreshed:
            return

        # 生成新批次
        inflight = sum(
            1
            for batch in scanner_batches
            if str(batch.get("scanner_status") or "").lower() in {"submitted", "running"}
        )

        refreshed = self._get_run_row(run_id)
        if refreshed is None:
            return

        inflight_limit = int(refreshed["inflight_limit"])
        while (
            refreshed["status"] == "running"
            and int(refreshed["generation_done"]) == 0
            and (inflight_limit <= 0 or inflight < inflight_limit)
        ):
            chunk = self._generate_chunk(refreshed)
            if chunk is None:
                self._update_run(
                    run_id,
                    generation_done=1,
                    updated_at=_now_text(),
                )
                refreshed["generation_done"] = 1
                break
            batch_id, error = self._submit_chunk(run_id, refreshed, chunk)
            if not batch_id:
                self._update_run(
                    run_id,
                    status="failed",
                    last_error=error or "scanner submit failed",
                    updated_at=_now_text(),
                )
                return
            inflight += 1
            refreshed = self._get_run_row(run_id)
            if refreshed is None:
                return

        refreshed = self.get_run(run_id)
        if not refreshed:
            return

        # 检查是否整个运行完成
        if (
            refreshed["status"] == "running"
            and refreshed["generation_done"]
            and refreshed["scanner_batches_total"] == refreshed["scanner_batches_completed"]
        ):
            with self._connect() as conn:
                pending = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt
                    FROM dns_batches
                    WHERE run_id = ? AND processed = 0
                    """,
                    (run_id,),
                ).fetchone()
            if int((pending["cnt"] if pending else 0) or 0) == 0:
                self._update_run(run_id, status="completed", updated_at=_now_text())

    def _start_stream_worker(self, run: dict[str, Any], batch: dict[str, Any]) -> None:
        """启动流式处理线程，实时处理扫描结果"""
        run_id = str(run["run_id"])
        batch_id = str(batch["batch_id"])
        thread_key = f"{run_id}_{batch_id}"
        
        def stream_worker():
            run_data = dict(run)
            batch_data = dict(batch)
            while not self._stop_event.is_set():
                try:
                    if not self._stream_process_batch_results(run_data, batch_data):
                        break
                except Exception:
                    pass
                self._stop_event.wait(STREAM_POLL_INTERVAL_SEC)
        
        thread = threading.Thread(
            target=stream_worker,
            name=f"dns-stream-worker-{batch_id[:8]}",
            daemon=True,
        )
        self._stream_worker_threads[thread_key] = thread
        thread.start()

    def _stream_process_batch_results(self, run: dict[str, Any], batch: dict[str, Any]) -> bool:
        """流式获取并处理扫描结果，返回是否继续"""
        run_id = str(run["run_id"])
        batch_id = str(batch["batch_id"])
        
        # 获取当前批次状态
        with self._connect() as conn:
            row = conn.execute(
                "SELECT scanner_status, last_stream_id FROM dns_batches WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()
            if not row:
                return False
            scanner_status = row["scanner_status"]
            last_stream_id = row["last_stream_id"]
        
        # 如果批次已完成，不再轮询
        if scanner_status.lower() in {"completed", "failed", "stopped"}:
            return False
        
        # 从scanner获取新结果
        results = self._fetch_batch_results_incremental(
            scanner_api=str(run["scanner_api"]),
            scanner_user=str(run["scanner_user"]),
            scanner_password=str(run["scanner_password"]),
            batch_id=batch_id,
            since_id=last_stream_id,
            limit=STREAM_FETCH_LIMIT,
        )
        
        if not results:
            return True
        
        # 处理新结果
        processed_count = 0
        max_id = last_stream_id
        for item in results:
            item_id = int(item.get("id") or 0)
            if item_id > max_id:
                max_id = item_id
            
            # 只处理 port 53 的 IPv4 结果
            if str(item.get("port") or "") != "53":
                continue
            if ":" in str(item.get("ip") or ""):
                continue
            
            ipv4 = str(item.get("ip") or "").strip()
            if not ipv4:
                continue
            
            # 立即进行DNS查询验证
            confirm = _dns_test_ipv4_server(ipv4)
            dns_success = confirm.get("query_status") == "ok"
            alive_reason = str(item.get("alive_reason") or "")
            
            # 只有 DNS query 真正成功才保存
            # 记录 alive_reason 用于调试分析
            if dns_success:
                self._save_dns_server(run_id, batch_id, ipv4, item, confirm)
                processed_count += 1
                self._enrich_ipv4_server_async(run_id, batch_id, ipv4)
                print(f"[DNS] {ipv4}: alive_reason={alive_reason}, "
                      f"DNS query OK (latency={confirm.get('latency_ms')}ms)")
            else:
                # DNS query 失败，不保存。避免误标记
                print(f"[Skip] {ipv4}: alive_reason={alive_reason}, "
                      f"DNS query失败: {confirm.get('query_status')}, {confirm.get('error', 'N/A')}")
        
        # 更新 last_stream_id
        if max_id > last_stream_id:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE dns_batches SET last_stream_id = ?, updated_at = ? WHERE batch_id = ?",
                    (max_id, _now_text(), batch_id),
                )
        
        if processed_count > 0:
            print(f"[Stream] Batch {batch_id[:8]}: 发现 {processed_count} 个新DNS服务器, 总ID={max_id}")
        
        return True

    def _get_run_row(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM dns_runs WHERE run_id = ?", (run_id,)).fetchone()
        return dict(row) if row else None

    def _sync_batch_statuses(self, run: dict[str, Any]) -> list[dict[str, Any]]:
        run_id = str(run["run_id"])
        scanner_api = str(run["scanner_api"])
        batches_payload = self._scanner_get_json(scanner_api, "/api/batch")
        scanner_status_map: dict[str, str] = {}
        if isinstance(batches_payload, list):
            for item in batches_payload:
                if isinstance(item, dict) and item.get("id"):
                    scanner_status_map[str(item["id"])] = str(item.get("status") or "")

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM dns_batches
                WHERE run_id = ?
                ORDER BY id ASC
                """,
                (run_id,),
            ).fetchall()

            for row in rows:
                batch_id = str(row["batch_id"])
                scanner_status = scanner_status_map.get(batch_id, row["scanner_status"])
                status_lower = scanner_status.lower()
                completed_at = row["completed_at"]
                if status_lower in {"completed", "failed", "stopped"} and not completed_at:
                    completed_at = _now_text()
                conn.execute(
                    """
                    UPDATE dns_batches
                    SET scanner_status = ?, completed_at = ?, updated_at = ?
                    WHERE batch_id = ?
                    """,
                    (scanner_status, completed_at, _now_text(), batch_id),
                )

            conn.commit()
            updated_rows = conn.execute(
                "SELECT * FROM dns_batches WHERE run_id = ? ORDER BY id ASC",
                (run_id,),
            ).fetchall()
        return _sqlite_row_dicts(updated_rows)

    def _generate_chunk(self, run: dict[str, Any]) -> GeneratedChunk | None:
        prefixes = json.loads(run["prefixes_json"])
        prefix_index = int(run["current_prefix_index"])
        next_ip_int = int(run["next_ip_int"])
        batch_size = max(1, int(run["batch_size"]))

        while prefix_index < len(prefixes):
            prefix = str(prefixes[prefix_index])
            network = ipaddress.ip_network(prefix, strict=False)
            start_int = int(network.network_address)
            end_int = int(network.broadcast_address)
            if (
                network.version == 4
                and start_int == 0
                and end_int == (2**32 - 1)
            ):
                return GeneratedChunk(
                    prefix=prefix,
                    batch_seq=1,
                    start_int=start_int,
                    end_int=end_int,
                    start_ip=str(address_from_int(start_int, 4)),
                    end_ip=str(address_from_int(end_int, 4)),
                    target_count=(end_int - start_int) + 1,
                    next_prefix_index=prefix_index + 1,
                    next_ip_int=0,
                    generation_done=(prefix_index + 1) >= len(prefixes),
                )
            cursor = max(next_ip_int, start_int)
            if cursor > end_int:
                prefix_index += 1
                next_ip_int = 0
                continue

            bounds_iter = iter_ipv4_chunk_bounds(
                network,
                chunk_size=batch_size,
                start_int=cursor,
                end_int=end_int,
            )
            chunk_bounds = next(bounds_iter, None)
            if chunk_bounds is None:
                prefix_index += 1
                next_ip_int = 0
                continue
            chunk_start_int, chunk_end_int = chunk_bounds
            target_count = (chunk_end_int - chunk_start_int) + 1
            batch_seq = ((chunk_start_int - start_int) // batch_size) + 1

            exhausted = chunk_end_int >= end_int
            next_prefix_index = prefix_index + 1 if exhausted else prefix_index
            next_cursor = 0 if exhausted else chunk_end_int + 1
            generation_done = next_prefix_index >= len(prefixes) and exhausted
            return GeneratedChunk(
                prefix=prefix,
                batch_seq=batch_seq,
                start_int=chunk_start_int,
                end_int=chunk_end_int,
                start_ip=str(address_from_int(chunk_start_int, 4)),
                end_ip=str(address_from_int(chunk_end_int, 4)),
                target_count=target_count,
                next_prefix_index=next_prefix_index,
                next_ip_int=next_cursor,
                generation_done=generation_done,
            )

        return None

    def _submit_chunk(
        self,
        run_id: str,
        run: dict[str, Any],
        chunk: GeneratedChunk,
    ) -> tuple[str | None, str | None]:
        batch_name = _format_prefix_batch_name(chunk.prefix, chunk.batch_seq)
        temp_path = RUNTIME_DIR / f"{run_id}_{chunk.batch_seq:06d}_{uuid.uuid4().hex}.txt"
        is_full_ipv4_scan = (
            chunk.start_int == 0
            and chunk.end_int == (2**32 - 1)
            and chunk.prefix == "0.0.0.0/0"
        )
        if is_full_ipv4_scan:
            _write_prefix_submission(temp_path, chunk.prefix)
            written_count = chunk.target_count
        else:
            written_count = _write_ipv4_range_submission(
                temp_path, chunk.start_int, chunk.end_int
            )
        try:
            batch_id, submitted_count, error = self._submit_batch_file(
                scanner_api=str(run["scanner_api"]),
                scanner_user=str(run["scanner_user"]),
                scanner_password=str(run["scanner_password"]),
                file_path=temp_path,
                batch_name=batch_name,
            )
        finally:
            try:
                temp_path.unlink()
            except OSError:
                pass

        if not batch_id:
            return None, error or "scanner submit failed"
        if submitted_count is not None:
            written_count = submitted_count

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO dns_batches (
                    run_id, batch_id, batch_name, batch_seq, prefix, start_ip, end_ip, target_count,
                    scanner_status, processed, submitted_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'submitted', 0, ?, ?)
                """,
                (
                    run_id,
                    batch_id,
                    batch_name,
                    chunk.batch_seq,
                    chunk.prefix,
                    chunk.start_ip,
                    chunk.end_ip,
                    written_count,
                    _now_text(),
                    _now_text(),
                ),
            )
            conn.execute(
                """
                UPDATE dns_runs
                SET current_prefix_index = ?,
                    next_ip_int = ?,
                    generation_done = ?,
                    submitted_targets = submitted_targets + ?,
                    scanner_batches_total = scanner_batches_total + 1,
                    updated_at = ?
                WHERE run_id = ?
                """,
                (
                    chunk.next_prefix_index,
                    chunk.next_ip_int,
                    1 if chunk.generation_done else 0,
                    written_count,
                    _now_text(),
                    run_id,
                ),
            )
        return batch_id, None

    def _process_completed_batch(self, run: dict[str, Any], batch: dict[str, Any]) -> None:
        """处理已完成的批次，获取所有剩余结果"""
        run_id = str(run["run_id"])
        batch_id = str(batch["batch_id"])
        
        # 使用流式方式获取所有剩余结果
        last_stream_id = int(batch.get("last_stream_id") or 0)
        
        while True:
            records = self._fetch_batch_results_incremental(
                scanner_api=str(run["scanner_api"]),
                scanner_user=str(run["scanner_user"]),
                scanner_password=str(run["scanner_password"]),
                batch_id=batch_id,
                since_id=last_stream_id,
                limit=STREAM_FETCH_LIMIT,
            )
            
            if not records:
                break
            
            max_id = last_stream_id
            for item in records:
                item_id = int(item.get("id") or 0)
                if item_id > max_id:
                    max_id = item_id
                
                if str(item.get("port") or "") != "53":
                    continue
                if ":" in str(item.get("ip") or ""):
                    continue
                
                ipv4 = str(item.get("ip") or "").strip()
                if not ipv4:
                    continue
                
                confirm = _dns_test_ipv4_server(ipv4)
                dns_success = confirm.get("query_status") == "ok"
                
                if dns_success:
                    self._save_dns_server(run_id, batch_id, ipv4, item, confirm)
                    self._enrich_ipv4_server_async(run_id, batch_id, ipv4)
                else:
                    print(f"[Skip] {ipv4}: DNS query失败: {confirm.get('query_status')}, "
                          f"{confirm.get('error', 'N/A')}")
            
            if max_id == last_stream_id:
                break
            last_stream_id = max_id
            
            with self._connect() as conn:
                conn.execute(
                    "UPDATE dns_batches SET last_stream_id = ? WHERE batch_id = ?",
                    (last_stream_id, batch_id),
                )

        self._mark_batch_processed(batch_id, processed=True)

    def _save_dns_server(
        self,
        run_id: str,
        batch_id: str,
        ipv4: str,
        item: dict[str, Any],
        confirm: dict[str, Any],
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO dns_ipv4_servers (
                    run_id, batch_id, ipv4, probe_port, alive_reason,
                    ipv4_dns_query_status, ipv4_dns_response_type, ipv4_dns_response_rcode,
                    ipv4_dns_latency_ms, ipv4_dns_error,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, ipv4) DO UPDATE SET
                    batch_id = excluded.batch_id,
                    probe_port = excluded.probe_port,
                    alive_reason = excluded.alive_reason,
                    ipv4_dns_query_status = excluded.ipv4_dns_query_status,
                    ipv4_dns_response_type = excluded.ipv4_dns_response_type,
                    ipv4_dns_response_rcode = excluded.ipv4_dns_response_rcode,
                    ipv4_dns_latency_ms = excluded.ipv4_dns_latency_ms,
                    ipv4_dns_error = excluded.ipv4_dns_error,
                    updated_at = excluded.updated_at
                """,
                (
                    run_id,
                    batch_id,
                    ipv4,
                    int(item.get("port") or 53),
                    str(item.get("alive_reason") or "udp"),
                    str(confirm.get("query_status") or ""),
                    str(confirm.get("response_type") or ""),
                    confirm.get("response_rcode"),
                    confirm.get("latency_ms"),
                    str(confirm.get("error") or ""),
                    _now_text(),
                    _now_text(),
                ),
            )
            conn.commit()

    def _enrich_ipv4_server_async(self, run_id: str, batch_id: str, ipv4: str) -> None:
        """异步进行PTR和IPv6处理"""
        def enrich_worker():
            try:
                self._enrich_ipv4_server(run_id, batch_id, ipv4)
            except Exception:
                pass
        
        thread = threading.Thread(target=enrich_worker, daemon=True)
        thread.start()

    def _enrich_ipv4_server(self, run_id: str, batch_id: str, ipv4: str) -> None:
        ptr_status, hostnames, ptr_error = _resolve_ptr(ipv4)

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE dns_ipv4_servers
                SET ptr_status = ?, ptr_error = ?, updated_at = ?, last_enriched_at = ?
                WHERE run_id = ? AND ipv4 = ?
                """,
                (ptr_status, ptr_error, _now_text(), _now_text(), run_id, ipv4),
            )
            for hostname in hostnames:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO dns_hostnames (run_id, ipv4, hostname, source)
                    VALUES (?, ?, ?, 'ptr')
                    """,
                    (run_id, ipv4, hostname),
                )
            conn.commit()

        if not hostnames:
            self._set_ipv4_stack_state(
                run_id,
                ipv4,
                stack_type="unknown",
                ipv6_test_status="ptr_unresolved" if ptr_status != "resolved" else "no_hostname",
                best_ipv6="",
                judgment_reason=(
                    f"PTR {ptr_status}: {ptr_error}"
                    if ptr_error
                    else f"PTR {ptr_status}: no hostname returned"
                ),
            )
            return

        found_working_ipv6 = False
        saw_candidate = False
        best_ipv6 = ""
        best_status = "no_aaaa"
        best_reason = f"PTR resolved: {', '.join(hostnames[:3])}"

        for hostname in hostnames:
            ipv6_addrs, resolve_error = _resolve_aaaa(hostname)
            if not ipv6_addrs:
                if resolve_error:
                    best_status = "aaaa_lookup_error"
                    best_reason = f"PTR resolved to {hostname}, but AAAA lookup failed: {resolve_error}"
                else:
                    best_reason = f"PTR resolved to {hostname}, but no AAAA record was found"
                continue
            saw_candidate = True
            for ipv6 in ipv6_addrs:
                test_result = _dns_test_ipv6_server(ipv6)
                with self._connect() as conn:
                    conn.execute(
                        """
                        INSERT INTO dns_ipv6_candidates (
                            run_id, ipv4, hostname, ipv6, resolution_source,
                            query_status, stack_type, latency_ms, response_rcode,
                            error, last_tested_at, updated_at
                        ) VALUES (?, ?, ?, ?, 'aaaa', ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(run_id, ipv4, hostname, ipv6) DO UPDATE SET
                            query_status = excluded.query_status,
                            stack_type = excluded.stack_type,
                            latency_ms = excluded.latency_ms,
                            response_rcode = excluded.response_rcode,
                            error = excluded.error,
                            last_tested_at = excluded.last_tested_at,
                            updated_at = excluded.updated_at
                        """,
                        (
                            run_id,
                            ipv4,
                            hostname,
                            ipv6,
                            test_result["query_status"],
                            test_result["stack_type"],
                            test_result["latency_ms"],
                            test_result["response_rcode"],
                            test_result["error"],
                            _now_text(),
                            _now_text(),
                        ),
                    )
                if not best_ipv6:
                    best_ipv6 = ipv6
                if test_result["stack_type"] == "dual_stack":
                    found_working_ipv6 = True
                    best_ipv6 = ipv6
                    best_status = "ok"
                    best_reason = (
                        f"PTR resolved to {hostname}, AAAA resolved to {ipv6}, "
                        f"and IPv6 DNS query succeeded"
                    )
                    break
                best_status = str(test_result["query_status"] or "no_ipv6_dns")
                best_reason = (
                    f"PTR resolved to {hostname}, AAAA resolved to {ipv6}, "
                    f"but IPv6 DNS query {best_status}"
                )
            if found_working_ipv6:
                break

        if found_working_ipv6:
            self._set_ipv4_stack_state(
                run_id,
                ipv4,
                stack_type="dual_stack",
                ipv6_test_status=best_status,
                best_ipv6=best_ipv6,
                judgment_reason=best_reason,
            )
        elif saw_candidate:
            self._set_ipv4_stack_state(
                run_id,
                ipv4,
                stack_type="single_stack",
                ipv6_test_status=best_status or "no_ipv6_dns",
                best_ipv6=best_ipv6,
                judgment_reason=best_reason,
            )
        else:
            self._set_ipv4_stack_state(
                run_id,
                ipv4,
                stack_type="unknown" if best_status == "aaaa_lookup_error" else "single_stack",
                ipv6_test_status=best_status,
                best_ipv6="",
                judgment_reason=best_reason,
            )

    def _set_ipv4_stack_state(
        self,
        run_id: str,
        ipv4: str,
        *,
        stack_type: str,
        ipv6_test_status: str,
        best_ipv6: str,
        judgment_reason: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE dns_ipv4_servers
                SET stack_type = ?, ipv6_test_status = ?, best_ipv6 = ?, judgment_reason = ?,
                    updated_at = ?, last_enriched_at = ?
                WHERE run_id = ? AND ipv4 = ?
                """,
                (
                    stack_type,
                    ipv6_test_status,
                    best_ipv6,
                    judgment_reason,
                    _now_text(),
                    _now_text(),
                    run_id,
                    ipv4,
                ),
            )

    def _mark_batch_processed(self, batch_id: str, *, processed: bool) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE dns_batches SET processed = ?, updated_at = ? WHERE batch_id = ?",
                (1 if processed else 0, _now_text(), batch_id),
            )
        self._refresh_metrics_for_batch(batch_id)

    def _refresh_metrics_for_batch(self, batch_id: str) -> None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT run_id FROM dns_batches WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()
            if row:
                self._refresh_metrics(row["run_id"])

    def _refresh_metrics(self, run_id: str) -> None:
        with self._connect() as conn:
            scanner_batches_completed = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM dns_batches
                WHERE run_id = ? AND lower(scanner_status) IN ('completed', 'failed', 'stopped')
                """,
                (run_id,),
            ).fetchone()
            dns_ipv4_found = conn.execute(
                "SELECT COUNT(*) AS cnt FROM dns_ipv4_servers WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            ptr_resolved = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM dns_ipv4_servers
                WHERE run_id = ? AND ptr_status = 'resolved'
                """,
                (run_id,),
            ).fetchone()
            ipv6_candidates_found = conn.execute(
                "SELECT COUNT(*) AS cnt FROM dns_ipv6_candidates WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            dual_stack_count = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM dns_ipv4_servers
                WHERE run_id = ? AND stack_type = 'dual_stack'
                """,
                (run_id,),
            ).fetchone()
            single_stack_count = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM dns_ipv4_servers
                WHERE run_id = ? AND stack_type = 'single_stack'
                """,
                (run_id,),
            ).fetchone()
            unknown_stack_count = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM dns_ipv4_servers
                WHERE run_id = ? AND stack_type = 'unknown'
                """,
                (run_id,),
            ).fetchone()
            conn.execute(
                """
                UPDATE dns_runs
                SET scanner_batches_completed = ?,
                    dns_ipv4_found = ?,
                    ptr_resolved = ?,
                    ipv6_candidates_found = ?,
                    dual_stack_count = ?,
                    single_stack_count = ?,
                    unknown_stack_count = ?,
                    updated_at = ?
                WHERE run_id = ?
                """,
                (
                    int((scanner_batches_completed["cnt"] if scanner_batches_completed else 0) or 0),
                    int((dns_ipv4_found["cnt"] if dns_ipv4_found else 0) or 0),
                    int((ptr_resolved["cnt"] if ptr_resolved else 0) or 0),
                    int((ipv6_candidates_found["cnt"] if ipv6_candidates_found else 0) or 0),
                    int((dual_stack_count["cnt"] if dual_stack_count else 0) or 0),
                    int((single_stack_count["cnt"] if single_stack_count else 0) or 0),
                    int((unknown_stack_count["cnt"] if unknown_stack_count else 0) or 0),
                    _now_text(),
                    run_id,
                ),
            )

    def _update_run(self, run_id: str, **fields: Any) -> None:
        if not fields:
            return
        columns = ", ".join(f"{key} = ?" for key in fields)
        params = list(fields.values()) + [run_id]
        with self._connect() as conn:
            conn.execute(f"UPDATE dns_runs SET {columns} WHERE run_id = ?", params)

    def _scanner_get_json(self, scanner_api: str, path: str) -> dict[str, Any] | list[Any] | None:
        try:
            with httpx.Client(timeout=10.0, trust_env=False) as client:
                resp = client.get(f"{scanner_api}{path}")
                resp.raise_for_status()
                return resp.json()
        except Exception:
            return None

    def _fetch_batch_results(
        self,
        *,
        scanner_api: str,
        scanner_user: str,
        scanner_password: str,
        batch_id: str,
    ) -> list[dict[str, Any]] | None:
        try:
            with httpx.Client(timeout=20.0, trust_env=False) as client:
                resp = client.get(
                    f"{scanner_api}/api/batch/{batch_id}/export",
                    auth=(scanner_user, scanner_password),
                )
                resp.raise_for_status()
                payload = resp.json()
                return payload if isinstance(payload, list) else None
        except Exception:
            return None

    def _fetch_batch_results_incremental(
        self,
        *,
        scanner_api: str,
        scanner_user: str,
        scanner_password: str,
        batch_id: str,
        since_id: int = 0,
        limit: int = STREAM_FETCH_LIMIT,
    ) -> list[dict[str, Any]]:
        """增量获取扫描结果"""
        try:
            with httpx.Client(timeout=20.0, trust_env=False) as client:
                resp = client.get(
                    f"{scanner_api}/api/batch/{batch_id}/export/stream",
                    params={"since_id": since_id, "limit": limit},
                    auth=(scanner_user, scanner_password),
                )
                resp.raise_for_status()
                payload = resp.json()
                if isinstance(payload, dict) and "results" in payload:
                    return payload["results"] or []
                return payload if isinstance(payload, list) else []
        except Exception:
            return []

    def _submit_batch_file(
        self,
        *,
        scanner_api: str,
        scanner_user: str,
        scanner_password: str,
        file_path: Path,
        batch_name: str,
    ) -> tuple[str | None, int | None, str | None]:
        try:
            with httpx.Client(timeout=60.0, trust_env=False) as client:
                with file_path.open("rb") as handle:
                    resp = client.post(
                        f"{scanner_api}/api/batch",
                        params={
                            "batch_name": batch_name,
                            "ports": "53",
                            "icmp": "false",
                            "parallel_probes": "true",
                        },
                        files={"file": (file_path.name, handle, "text/plain")},
                        auth=(scanner_user, scanner_password),
                    )
                payload: Any
                try:
                    payload = resp.json()
                except Exception:
                    payload = None
                if resp.is_success and isinstance(payload, dict) and payload.get("batch_id"):
                    total_ips = payload.get("total_ips")
                    total_count: int | None = None
                    if total_ips is not None:
                        try:
                            total_count = max(0, int(total_ips))
                        except (TypeError, ValueError):
                            total_count = None
                    return str(payload["batch_id"]), total_count, None
                if isinstance(payload, dict) and payload.get("error"):
                    return None, None, str(payload["error"])
                return None, None, f"HTTP {resp.status_code}"
        except Exception as exc:
            return None, None, str(exc)


_MANAGER: DnsDiscoveryManager | None = None
_MANAGER_LOCK = threading.Lock()


def get_dns_discovery_manager() -> DnsDiscoveryManager:
    global _MANAGER
    with _MANAGER_LOCK:
        if _MANAGER is None:
            _MANAGER = DnsDiscoveryManager()
    return _MANAGER
