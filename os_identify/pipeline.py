"""
os_identify — 操作系统识别子系统

功能：
  1. 对单个 IPv4/IPv6 地址或地址列表进行操作系统指纹识别
  2. 使用 nmap OS 指纹库做相似度匹配
  3. 结果存储到 SQLite 数据库（IP、操作系统、置信度）
  4. 生成可信度分析报告

使用方式：
    from os_identify import identify_os, get_os_identify_manager

    # 单 IP 同步识别
    result = identify_os("8.8.8.8")
    print(result["best_os"], result["confidence"])

    # 启动后台批量任务
    manager = get_os_identify_manager()
    run = manager.start_os_identify(["1.2.3.4", "5.6.7.8"])

    # 生成可信度报告
    report = manager.generate_confidence_report(run["run_id"])
"""

from __future__ import annotations

import ipaddress
import json
import os
import random
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .nmap_fingerprints import (
    TCPResponseFeatures,
    Fingerprint,
    MatchScore,
    get_os_fingerprints,
    find_best_os_match,
    parse_tcp_packet,
)

MODULE_DIR = Path(__file__).resolve().parent
RUNTIME_DIR = MODULE_DIR / "runtime"
DB_PATH = MODULE_DIR / "os_identify.db"

DEFAULT_SCAN_TIMEOUT = 3.0
PROBE_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080]


# ─────────────────────────────────────────────────────────────
# 工具函数
# ─────────────────────────────────────────────────────────────

def _now_text() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())


def _safe_name(name: str, fallback: str) -> str:
    text = "".join(
        ch if ch.isalnum() or ch in ("-", "_", ".", " ") else "_"
        for ch in (name or "").strip()
    ).strip("._ ")
    return text or fallback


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


# ─────────────────────────────────────────────────────────────
# TCP 探测核心
# ─────────────────────────────────────────────────────────────

def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _build_tcp_ipv4_packet(
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    src_port: int,
    ttl: int,
    flags: int,
    seq: int = 0,
    ack: int = 0,
) -> bytes:
    """构建一个 TCP SYN 包（IPv4）"""
    src = src_ip.split(".")
    dst = dst_ip.split(".")
    if len(src) != 4 or len(dst) != 4:
        return b""

    src_int = sum(int(b) << (24 - 8 * i) for i, b in enumerate(src))
    dst_int = sum(int(b) << (24 - 8 * i) for i, b in enumerate(dst))

    tcp_options = (
        b"\x02\x04\x05\xb4"  # MSS = 1460
        b"\x03\x03\x07"      # WScale = 7
        b"\x08\x0a\x00\x00\x00\x00\x00\x00\x00\x00"  # Timestamp
        b"\x04\x02"           # SACK Permitted
    )
    tcp_header_len = 20 + len(tcp_options)
    pkt = struct.pack(
        "!BBHHHBBHII",
        0x45,                  # Version + IHL
        0,                     # TOS
        20 + tcp_header_len,   # Total length
        random.randint(0, 65535),  # ID
        0x4000,               # Flags: DF
        ttl,                  # TTL
        6,                    # Protocol: TCP
        0,                    # Checksum (placeholder)
        src_int,              # Source IP
        dst_int,              # Dest IP
    )

    tcp_pkt = struct.pack(
        "!HHIIBBHHH",
        src_port or random.randint(49152, 65535),  # src port
        dst_port,
        seq or random.randint(0, 0xFFFFFFFF),
        ack,
        (tcp_header_len // 4) << 4,  # data offset
        flags,
        65535,                # window
        0,                    # checksum placeholder
        0,                    # urgent pointer
    ) + tcp_options

    pseudo_src = src_int
    pseudo_dst = dst_int
    pseudo_len = len(tcp_pkt) + 6
    pseudo_proto = 6

    pseudo_header = struct.pack("!IIBBH", pseudo_src, pseudo_dst, pseudo_proto, pseudo_len, len(tcp_pkt))
    tcp_checksum = _checksum(pseudo_header + tcp_pkt)
    tcp_pkt = tcp_pkt[:16] + struct.pack("!H", tcp_checksum) + tcp_pkt[18:]

    full_pkt = pkt[:10] + b"\x00\x00" + pkt[12:] + tcp_pkt
    ip_checksum = _checksum(full_pkt)
    full_pkt = full_pkt[:10] + struct.pack("!H", ip_checksum) + full_pkt[12:]

    return full_pkt


def _build_tcp_ipv6_packet(
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    src_port: int,
    ttl: int,
    flags: int,
    seq: int = 0,
    ack: int = 0,
) -> bytes:
    """构建一个 TCP SYN 包（IPv6）"""
    try:
        src_bytes = ipaddress.IPv6Address(src_ip).packed
        dst_bytes = ipaddress.IPv6Address(dst_ip).packed
    except ValueError:
        return b""

    tcp_options = (
        b"\x02\x04\x05\xb4"
        b"\x03\x03\x07"
        b"\x08\x0a\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x04\x02"
    )
    tcp_header_len = 20 + len(tcp_options)

    tcp_pkt = struct.pack(
        "!HHIIBBHHH",
        src_port or random.randint(49152, 65535),
        dst_port,
        seq or random.randint(0, 0xFFFFFFFF),
        ack,
        (tcp_header_len // 4) << 4,
        flags,
        65535,
        0,
        0,
    ) + tcp_options

    payload_len = len(tcp_pkt)
    next_header = 6

    pseudo = src_bytes + dst_bytes + struct.pack("!I", payload_len) + b"\x00" * 3 + struct.pack("B", next_header) + tcp_pkt
    tcp_checksum = _checksum(pseudo)
    tcp_pkt = tcp_pkt[:16] + struct.pack("!H", tcp_checksum) + tcp_pkt[18:]

    ipv6_pkt = (
        struct.pack("!BBHHBBII",
            0x60, 0x00, 0x00, 0x00,
            payload_len,
            next_header,
            0,  # hop limit
            ttl,
        ) + dst_bytes + src_bytes
    )

    return ipv6_pkt + tcp_pkt


def _send_tcp_probe(
    dst_ip: str,
    dst_port: int,
    timeout: float = DEFAULT_SCAN_TIMEOUT,
) -> tuple[bytes | None, float]:
    """发送一个 TCP SYN 探测，返回原始响应包和延迟（秒）"""
    src_ip = "0.0.0.0"
    start = time.perf_counter()

    try:
        if ":" in dst_ip:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_TCP)
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sock.settimeout(timeout)

        syn_pkt = _build_tcp_ipv4_packet(
            src_ip, dst_ip, dst_port,
            random.randint(49152, 65535), 64, 0x02
        )
        if not syn_pkt:
            sock.close()
            return None, 0.0

        sock.sendto(syn_pkt, (dst_ip, dst_port))

        try:
            data, addr = sock.recvfrom(4096)
            latency = time.perf_counter() - start
            return data, latency
        except socket.timeout:
            return None, time.perf_counter() - start

    except (OSError, PermissionError, Exception):
        return None, time.perf_counter() - start
    finally:
        try:
            sock.close()
        except Exception:
            pass

    return None, time.perf_counter() - start


def _probe_port_for_os(
    dst_ip: str,
    dst_port: int,
    timeout: float = DEFAULT_SCAN_TIMEOUT,
) -> TCPResponseFeatures | None:
    """对单个端口进行探测并提取 TCP 特征"""
    raw, latency = _send_tcp_probe(dst_ip, dst_port, timeout)
    if raw:
        features = parse_tcp_packet(raw)
        if features:
            return features
    return None


def _get_local_ip() -> str:
    """获取本机出口 IP"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "0.0.0.0"


# ─────────────────────────────────────────────────────────────
# OS 识别核心
# ─────────────────────────────────────────────────────────────

def _identify_with_nmap(ip: str, timeout: float = 5.0) -> dict[str, Any]:
    """
    使用 nmap 进行 OS 识别（fallback）。
    支持 IPv4 和 IPv6。
    """
    import subprocess

    is_ipv6 = ":" in ip
    nmap_args = [
        "nmap",
        "-6" if is_ipv6 else "-4",
        "-O", "-T4", "--max-os-tries=1",
        "-p", "22,80,443",
        "--host-timeout", f"{int(timeout)}s",
        ip,
    ]

    try:
        result = subprocess.run(
            nmap_args,
            capture_output=True,
            text=True,
            timeout=timeout + 10,
        )

        output = result.stdout + result.stderr

        # 解析 nmap 输出
        best_os = None
        confidence = 0.0
        candidates = []
        port_results = []

        # 提取端口信息
        for line in output.splitlines():
            line = line.strip()
            if "/tcp" in line and "open" in line:
                parts = line.split()
                if parts:
                    try:
                        port = int(parts[0].split("/")[0])
                        port_results.append({"port": port, "flags": "SYN-ACK", "state": "open"})
                    except:
                        pass

        # 查找 OS 信息 - 真正的 OS 匹配行
        for line in output.splitlines():
            line = line.strip()
            # 跳过 TCP/IP fingerprint 行
            if line.startswith("OS:") and "SCAN(" in line:
                continue
            # 跳过 Fingerprint 行
            if line.startswith("Fingerprint"):
                continue
            # 查找 OS details
            if "OS details:" in line:
                os_info = line.split("OS details:", 1)[-1].strip()
                if os_info:
                    best_os = os_info
                    confidence = 65.0
                    candidates.append({
                        "name": os_info,
                        "score": 65.0,
                        "reason": "nmap OS fingerprint match",
                    })
            # 查找 OS classification (Aggressive os detects)
            elif "Aggressive OS guesses:" in line or "OS:" in line:
                if "OS:" in line and "SCAN(" in line:
                    continue
                if "matches for host" in line:
                    return {
                        "ip": ip,
                        "best_os": None,
                        "confidence": 0.0,
                        "os_candidates": [],
                        "port_results": port_results,
                        "error": "nmap 无法识别此主机 OS（指纹库无匹配）",
                        "source": "nmap",
                    }

        # 如果没有详细信息但有端口开放，尝试推断
        if not best_os and port_results:
            # 基于开放端口和 TTL 推断
            return {
                "ip": ip,
                "best_os": "Unknown (端口开放但无法精确识别)",
                "confidence": 10.0,
                "os_candidates": [],
                "port_results": port_results,
                "error": "nmap 指纹库无匹配",
                "source": "nmap",
            }

        if best_os:
            return {
                "ip": ip,
                "best_os": best_os,
                "confidence": confidence,
                "os_candidates": candidates,
                "port_results": port_results,
                "source": "nmap",
            }

        return {
            "ip": ip,
            "best_os": None,
            "confidence": 0.0,
            "os_candidates": [],
            "port_results": port_results,
            "error": "nmap 识别失败",
            "source": "nmap",
        }

    except subprocess.TimeoutExpired:
        return {"ip": ip, "error": "nmap 超时", "source": "nmap"}
    except FileNotFoundError:
        return {"ip": ip, "error": "nmap 未安装", "source": "nmap"}
    except Exception as e:
        return {"ip": ip, "error": str(e), "source": "nmap"}


def identify_os(
    ip: str,
    ports: list[int] | None = None,
    timeout: float = DEFAULT_SCAN_TIMEOUT,
    os_db_path: str | Path | None = None,
    top_k: int = 5,
    use_nmap_fallback: bool = True,
) -> dict[str, Any]:
    """
    对单个 IP 进行操作系统识别。

    Args:
        ip: 目标 IP（IPv4 或 IPv6）
        ports: 要探测的端口列表，默认 PROBE_PORTS
        timeout: 单个探测超时（秒）
        os_db_path: nmap-os-db 路径
        top_k: 返回多少个候选 OS
        use_nmap_fallback: 当原始探测失败时是否使用 nmap

    Returns:
        dict 包含: ip, best_os, confidence, os_candidates, port_results
    """
    canon = _canonical_ip(ip)
    if not canon:
        return {"error": f"无效 IP: {ip}", "ip": ip}

    if ports is None:
        ports = PROBE_PORTS

    fingerprints = get_os_fingerprints(db_path=os_db_path)

    if not fingerprints:
        # 直接使用 nmap fallback
        if use_nmap_fallback:
            return _identify_with_nmap(ip, timeout)
        return {
            "error": "nmap-os-db 加载失败，OS 识别不可用",
            "ip": canon,
            "note": "请安装 nmap（ apt install nmap）或指定 nmap-os-db 路径",
        }

    port_results: list[dict] = []
    all_features: list[TCPResponseFeatures] = []
    best_features: TCPResponseFeatures | None = None

    for port in ports:
        features = _probe_port_for_os(canon, port, timeout)
        if features:
            port_results.append({
                "port": port,
                "flags": features.tcp_flags,
                "window": features.tcp_window_size,
                "ttl": features.ip_ttl,
                "mss": features.tcp_mss,
                "wscale": features.tcp_wscale,
                "options": features.tcp_options,
                "df": features.ip_flags_df,
            })
            all_features.append(features)
            if not best_features or len(features.tcp_options) > len(best_features.tcp_options):
                best_features = features

    if not all_features:
        # Raw socket 探测失败，使用 nmap fallback
        if use_nmap_fallback:
            return _identify_with_nmap(ip, timeout)
        return {
            "ip": canon,
            "best_os": None,
            "confidence": 0.0,
            "os_candidates": [],
            "port_results": [],
            "error": "所有端口探测均无响应",
        }

    target = best_features or all_features[0]
    scored = find_best_os_match(target, fingerprints, top_k=top_k)

    os_candidates: list[dict] = []
    for s in scored:
        os_candidates.append({
            "name": s.fingerprint.name,
            "score": round(s.total_score, 2),
            "reason": s.reason,
        })

    best_os = scored[0].fingerprint.name if scored else None
    best_confidence = round(scored[0].total_score, 2) if scored else 0.0

    return {
        "ip": canon,
        "best_os": best_os,
        "confidence": best_confidence,
        "os_candidates": os_candidates,
        "port_results": port_results,
        "target_features": {
            "window_size": target.tcp_window_size,
            "ttl": target.ip_ttl,
            "options": target.tcp_options,
            "mss": target.tcp_mss,
            "wscale": target.tcp_wscale,
            "df": target.ip_flags_df,
            "flags": target.tcp_flags,
        },
    }


# ─────────────────────────────────────────────────────────────
# Pipeline Manager（任务持久化 + 后台处理）
# ─────────────────────────────────────────────────────────────

class OsIdentifyManager:
    """
    OS 识别任务管理器。

    支持：
      • 单 IP OS 识别（同步）
      • IP 列表批量识别（后台）
      • 结果存储：IP、操作系统、置信度
      • 可信度分析报告生成
    """

    def __init__(self, db_path: Path = DB_PATH):
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self._worker_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
        self._ensure_db_file()
        self._init_db()

    def _ensure_db_file(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.db_path.exists():
            self.db_path.touch()
            return
        # 如果文件存在但不是有效的 SQLite 数据库（太小或无有效头），则重建
        if self.db_path.stat().st_size < 512:
            try:
                conn = sqlite3.connect(str(self.db_path))
                conn.execute("SELECT 1")
                conn.close()
            except Exception:
                # 文件无效，重建
                self.db_path.unlink()
                self.db_path.touch()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        """初始化数据库表结构"""
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS os_runs (
                    run_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'queued',
                    targets_json TEXT NOT NULL DEFAULT '[]',
                    total INTEGER NOT NULL DEFAULT 0,
                    processed INTEGER NOT NULL DEFAULT 0,
                    completed INTEGER NOT NULL DEFAULT 0,
                    os_distribution_json TEXT NOT NULL DEFAULT '{}',
                    error_message TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                    updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
                );

                CREATE TABLE IF NOT EXISTS os_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    best_os TEXT NOT NULL DEFAULT '',
                    confidence REAL NOT NULL DEFAULT 0.0,
                    os_candidates_json TEXT NOT NULL DEFAULT '[]',
                    target_features_json TEXT NOT NULL DEFAULT '{}',
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                    UNIQUE(run_id, ip)
                );

                CREATE INDEX IF NOT EXISTS idx_os_results_run ON os_results(run_id);
                CREATE INDEX IF NOT EXISTS idx_os_results_os ON os_results(best_os);
                CREATE INDEX IF NOT EXISTS idx_os_results_confidence ON os_results(confidence);
            """)

    def ensure_started(self) -> None:
        with self._lock:
            if self._worker_thread and self._worker_thread.is_alive():
                return
            self._stop_event.clear()
            self._worker_thread = threading.Thread(
                target=self._worker_loop,
                name="os-identify-worker",
                daemon=True,
            )
            self._worker_thread.start()

    def start_os_identify(
        self,
        targets: list[str],
        name: str | None = None,
        timeout: float = DEFAULT_SCAN_TIMEOUT,
    ) -> dict[str, Any]:
        """
        启动一个 OS 识别任务。

        Args:
            targets: IP 地址列表（IPv4/IPv6）
            name: 任务名称（可选）
            timeout: 探测超时（秒）
        """
        run_id = uuid.uuid4().hex
        run_name = _safe_name(
            name or f"os_identify_{time.strftime('%Y%m%d_%H%M%S')}",
            "os_identify",
        )
        normalized = _normalize_ip_list(targets)

        if not normalized:
            return {"error": "没有有效的 IP 地址"}

        self._ensure_db_file()
        self._init_db()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO os_runs (run_id, name, status, targets_json, total)
                VALUES (?, ?, 'queued', ?, ?)
                """,
                (run_id, run_name, json.dumps(normalized), len(normalized)),
            )

        self.ensure_started()
        return self.get_run(run_id) or {"run_id": run_id, "name": run_name}

    def start_os_identify_from_batch(
        self,
        batch_id: str,
        name: str | None = None,
        timeout: float = DEFAULT_SCAN_TIMEOUT,
        scanner_api: str = "http://127.0.0.1:3000",
        scanner_user: str = "admin",
        scanner_password: str = "admin123",
        sample_limit: int = 0,
    ) -> dict[str, Any]:
        """
        从 gravity-scanner 已有扫描批次读取存活地址，启动 OS 识别任务。

        Args:
            batch_id: Scanner 批次 ID
            name: 任务名称（可选）
            timeout: 探测超时（秒）
            scanner_api: Scanner API 地址
            scanner_user: Scanner 用户名
            scanner_password: Scanner 密码
            sample_limit: 最多处理多少个 IP，0 表示不限制
        """
        import httpx

        try:
            with httpx.Client(timeout=30.0, trust_env=False) as client:
                resp = client.get(
                    f"{scanner_api}/api/batch/{batch_id}/txt",
                    auth=(scanner_user, scanner_password),
                )
            if resp.status_code != 200:
                return {"error": f"无法获取批次 {batch_id} 存活地址（HTTP {resp.status_code}）"}
            ips: list[str] = []
            for line in resp.text.splitlines():
                ip = _canonical_ip(line.strip())
                if ip:
                    ips.append(ip)
        except Exception as exc:
            return {"error": f"获取批次存活地址失败: {exc}"}

        if not ips:
            return {"error": f"批次 {batch_id} 没有存活地址"}

        if sample_limit > 0 and len(ips) > sample_limit:
            import random
            random.seed(42)
            ips = random.sample(ips, sample_limit)

        run_name = name or f"from_batch_{batch_id[:8]}"
        return self.start_os_identify(targets=ips, name=run_name, timeout=timeout)

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, name, status, total, processed, completed,
                       os_distribution_json, error_message, created_at, updated_at
                FROM os_runs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        results = []
        for row in rows:
            data = dict(row)
            try:
                data["os_distribution"] = json.loads(data.pop("os_distribution_json", "{}"))
            except Exception:
                data["os_distribution"] = {}
            results.append(data)
        return results

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT run_id, name, status, targets_json, total, processed,
                       completed, os_distribution_json, error_message,
                       created_at, updated_at
                FROM os_runs
                WHERE run_id = ?
                """,
                (run_id,),
            ).fetchone()
        if not row:
            return None
        data = dict(row)
        try:
            data["targets"] = json.loads(data.pop("targets_json", "[]"))
        except Exception:
            data["targets"] = []
        try:
            data["os_distribution"] = json.loads(data.pop("os_distribution_json", "{}"))
        except Exception:
            data["os_distribution"] = {}
        return data

    def get_results(
        self,
        run_id: str,
        limit: int = 200,
        min_confidence: float | None = None,
        os_filter: str | None = None,
    ) -> list[dict[str, Any]]:
        """获取识别结果"""
        limit = max(1, min(int(limit), 5000))
        with self._connect() as conn:
            params: list[Any] = [run_id]
            where = ["run_id = ?"]
            if os_filter:
                where.append("best_os = ?")
                params.append(os_filter)
            if min_confidence is not None:
                where.append("confidence >= ?")
                params.append(min_confidence)
            params.append(limit)
            rows = conn.execute(
                f"""
                SELECT ip, best_os, confidence, os_candidates_json,
                       target_features_json, error, created_at
                FROM os_results
                WHERE {' AND '.join(where)}
                ORDER BY confidence DESC, ip ASC
                LIMIT ?
                """,
                params,
            ).fetchall()
        results = []
        for row in rows:
            data = dict(row)
            try:
                data["os_candidates"] = json.loads(data.pop("os_candidates_json", "[]"))
            except Exception:
                data["os_candidates"] = []
            try:
                data["target_features"] = json.loads(data.pop("target_features_json", "{}"))
            except Exception:
                data["target_features"] = {}
            results.append(data)
        return results

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                active_runs = self._load_active_runs()
                for run in active_runs:
                    self._process_run(run)
            except Exception:
                pass
            self._stop_event.wait(2.0)

    def _load_active_runs(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM os_runs WHERE status IN ('queued','running') ORDER BY created_at ASC"
            ).fetchall()
        return [dict(row) for row in rows]

    def _process_run(self, run: dict[str, Any]) -> None:
        run_id = str(run["run_id"])
        if run.get("status") == "queued":
            self._update_run(run_id, status="running", updated_at=_now_text())
            run["status"] = "running"

        targets = json.loads(run.get("targets_json", "[]"))

        os_counts: dict[str, int] = {}
        processed = 0

        for ip in targets:
            try:
                result = identify_os(ip)

                best_os = result.get("best_os") or ""
                confidence = result.get("confidence", 0.0)
                os_candidates = result.get("os_candidates", [])
                target_features = result.get("target_features", {})
                error = result.get("error", "")

                self._save_result(
                    run_id=run_id,
                    ip=ip,
                    best_os=best_os,
                    confidence=confidence,
                    os_candidates=os_candidates,
                    target_features=target_features,
                    error=error,
                )

                if best_os:
                    os_counts[best_os] = os_counts.get(best_os, 0) + 1

                processed += 1
                if processed % 10 == 0:
                    self._update_run(
                        run_id,
                        processed=processed,
                        os_distribution_json=json.dumps(os_counts),
                        updated_at=_now_text(),
                    )

            except Exception as exc:
                self._save_result(
                    run_id=run_id,
                    ip=ip,
                    best_os="",
                    confidence=0.0,
                    os_candidates=[],
                    target_features={},
                    error=str(exc),
                )
                processed += 1

        self._update_run(
            run_id,
            status="completed",
            processed=processed,
            completed=processed,
            os_distribution_json=json.dumps(os_counts),
            updated_at=_now_text(),
        )

    def _save_result(
        self,
        run_id: str,
        ip: str,
        best_os: str,
        confidence: float,
        os_candidates: list,
        target_features: dict,
        error: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO os_results (
                    run_id, ip, best_os, confidence, os_candidates_json,
                    target_features_json, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    ip,
                    best_os,
                    confidence,
                    json.dumps(os_candidates, ensure_ascii=False),
                    json.dumps(target_features, ensure_ascii=False),
                    error,
                ),
            )

    def _update_run(self, run_id: str, **fields: Any) -> None:
        if not fields:
            return
        columns = ", ".join(f"{key} = ?" for key in fields)
        params = list(fields.values()) + [run_id]
        with self._connect() as conn:
            conn.execute(f"UPDATE os_runs SET {columns} WHERE run_id = ?", params)

    def get_summary(self, run_id: str) -> dict[str, Any]:
        """获取任务摘要"""
        run = self.get_run(run_id)
        if not run:
            return {"error": f"任务 {run_id} 不存在"}

        with self._connect() as conn:
            total = conn.execute(
                "SELECT COUNT(*) AS cnt FROM os_results WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            by_os = conn.execute(
                """
                SELECT best_os, COUNT(*) AS cnt
                FROM os_results
                WHERE run_id = ? AND best_os != ''
                GROUP BY best_os
                ORDER BY cnt DESC
                """,
                (run_id,),
            ).fetchall()
            confidence_stats = conn.execute(
                """
                SELECT AVG(confidence) as avg_conf, MIN(confidence) as min_conf,
                       MAX(confidence) as max_conf, COUNT(*) as total
                FROM os_results WHERE run_id = ?
                """,
                (run_id,),
            ).fetchone()

        distribution = {row["best_os"]: row["cnt"] for row in by_os}
        return {
            "run_id": run_id,
            "name": run.get("name", ""),
            "status": run.get("status", ""),
            "total": int(total["cnt"]) if total else 0,
            "os_distribution": distribution,
            "confidence_stats": {
                "avg": round(confidence_stats["avg_conf"] or 0, 2) if confidence_stats else 0,
                "min": round(confidence_stats["min_conf"] or 0, 2) if confidence_stats else 0,
                "max": round(confidence_stats["max_conf"] or 0, 2) if confidence_stats else 0,
            },
        }

    def generate_confidence_report(self, run_id: str) -> dict[str, Any]:
        """
        生成可信度分析报告。

        返回包含：
          - 总体统计：识别数量、平均/高/中/低置信度分布
          - OS 分布分析
          - 特征分析：TTL、窗口大小等特征分布
          - 低置信度 IP 列表
          - 建议
        """
        run = self.get_run(run_id)
        if not run:
            return {"error": f"任务 {run_id} 不存在"}

        results = self.get_results(run_id, limit=10000)
        if not results:
            return {"error": "没有识别结果"}

        total = len(results)
        confidences = [r["confidence"] for r in results]

        avg_conf = sum(confidences) / total if total else 0
        high_conf = sum(1 for c in confidences if c >= 70)
        medium_conf = sum(1 for c in confidences if 40 <= c < 70)
        low_conf = sum(1 for c in confidences if c > 0 and c < 40)
        no_response = sum(1 for c in confidences if c == 0)

        os_distribution: dict[str, Any] = {}
        for r in results:
            os_name = r.get("best_os") or "Unknown"
            if os_name not in os_distribution:
                os_distribution[os_name] = {"count": 0, "avg_confidence": 0.0, "ips": []}
            os_distribution[os_name]["count"] += 1
            os_distribution[os_name]["avg_confidence"] += r["confidence"]
            if len(os_distribution[os_name]["ips"]) < 5:
                os_distribution[os_name]["ips"].append(r["ip"])

        for os_name in os_distribution:
            count = os_distribution[os_name]["count"]
            if count > 0:
                os_distribution[os_name]["avg_confidence"] = round(
                    os_distribution[os_name]["avg_confidence"] / count, 2
                )

        ttl_distribution: dict[int, int] = {}
        window_distribution: dict[int, int] = {}
        options_distribution: dict[str, int] = {}
        df_count = 0

        for r in results:
            features = r.get("target_features", {})
            if features:
                ttl = features.get("ttl", 0)
                if ttl > 0:
                    ttl_distribution[ttl] = ttl_distribution.get(ttl, 0) + 1
                window = features.get("window_size", 0)
                if window > 0:
                    window_distribution[window] = window_distribution.get(window, 0) + 1
                if features.get("df"):
                    df_count += 1
                options = features.get("options", [])
                for opt in options:
                    options_distribution[opt] = options_distribution.get(opt, 0) + 1

        low_confidence_ips = [
            {"ip": r["ip"], "confidence": r["confidence"], "best_os": r.get("best_os") or "Unknown"}
            for r in results
            if 0 < r["confidence"] < 40
        ][:20]

        ttl_ranges = {}
        for ttl, count in sorted(ttl_distribution.items()):
            if ttl <= 32:
                ttl_ranges["<=32 (本地网络)"] = ttl_ranges.get("<=32 (本地网络)", 0) + count
            elif ttl <= 64:
                ttl_ranges["33-64 (常见 Unix/Linux)"] = ttl_ranges.get("33-64 (常见 Unix/Linux)", 0) + count
            elif ttl <= 128:
                ttl_ranges["65-128 (常见 Windows)"] = ttl_ranges.get("65-128 (常见 Windows)", 0) + count
            else:
                ttl_ranges[">128 (特殊/距离远)"] = ttl_ranges.get(">128 (特殊/距离远)", 0) + count

        report = {
            "report_info": {
                "run_id": run_id,
                "run_name": run.get("name", ""),
                "generated_at": _now_text(),
                "data_source": "os_identify.db",
            },
            "overall_statistics": {
                "total_ips": total,
                "identified": high_conf + medium_conf + low_conf,
                "no_response": no_response,
                "identification_rate": round((high_conf + medium_conf + low_conf) / total * 100, 1) if total else 0,
            },
            "confidence_distribution": {
                "average": round(avg_conf, 2),
                "high_confidence": {"count": high_conf, "percentage": round(high_conf / total * 100, 1) if total else 0},
                "medium_confidence": {"count": medium_conf, "percentage": round(medium_conf / total * 100, 1) if total else 0},
                "low_confidence": {"count": low_conf, "percentage": round(low_conf / total * 100, 1) if total else 0},
                "no_response": {"count": no_response, "percentage": round(no_response / total * 100, 1) if total else 0},
            },
            "os_distribution": {
                os_name: {
                    "count": info["count"],
                    "percentage": round(info["count"] / total * 100, 1) if total else 0,
                    "avg_confidence": info["avg_confidence"],
                    "sample_ips": info["ips"],
                }
                for os_name, info in sorted(os_distribution.items(), key=lambda x: -x[1]["count"])
            },
            "network_features_analysis": {
                "ttl_distribution": dict(sorted(ttl_ranges.items(), key=lambda x: -x[1])),
                "df_flag_usage": {"enabled": df_count, "percentage": round(df_count / total * 100, 1) if total else 0},
                "window_sizes": dict(sorted(window_distribution.items(), key=lambda x: -x[1])[:10]),
                "tcp_options": dict(sorted(options_distribution.items(), key=lambda x: -x[1])[:10]),
            },
            "low_confidence_ips": low_confidence_ips,
            "recommendations": self._generate_recommendations(
                total, high_conf, medium_conf, low_conf, no_response, os_distribution
            ),
        }

        return report

    def _generate_recommendations(
        self,
        total: int,
        high: int,
        medium: int,
        low: int,
        no_response: int,
        os_dist: dict,
    ) -> list[dict]:
        """生成改进建议"""
        recommendations = []

        identification_rate = (high + medium + low) / total * 100 if total else 0

        if identification_rate < 50:
            recommendations.append({
                "level": "warning",
                "category": "coverage",
                "message": f"识别率较低 ({identification_rate:.1f}%)，可能存在防火墙阻止探测",
                "suggestion": "尝试增加超时时间或更换探测端口",
            })
        elif identification_rate >= 80:
            recommendations.append({
                "level": "success",
                "category": "coverage",
                "message": f"识别率良好 ({identification_rate:.1f}%)",
                "suggestion": "当前配置可满足需求",
            })

        if high / total * 100 < 30 and total > 10:
            recommendations.append({
                "level": "info",
                "category": "accuracy",
                "message": "高置信度结果占比较低",
                "suggestion": "可考虑增加探测端口数量以获取更多 TCP 特征",
            })

        if len(os_dist) == 1 and total > 20:
            recommendations.append({
                "level": "info",
                "category": "diversity",
                "message": "所有目标识别为同一操作系统",
                "suggestion": "结果可能准确，但也可能存在指纹库覆盖不足的问题",
            })

        if no_response / total * 100 > 30:
            recommendations.append({
                "level": "warning",
                "category": "connectivity",
                "message": f"{no_response} 个目标无响应",
                "suggestion": "目标可能离线或被防火墙阻止",
            })

        return recommendations

    def export_report(
        self,
        run_id: str,
        format: str = "json",
        output_path: str | Path | None = None,
        user_id: str | None = None,
    ) -> dict[str, Any]:
        """导出报告为 JSON 或 Markdown 格式
        
        Args:
            run_id: 任务 ID
            format: 输出格式 (json/markdown)
            output_path: 自定义输出路径
            user_id: 用户 ID，用于用户隔离存储（download/<user>/os_identify/）
        """
        report = self.generate_confidence_report(run_id)
        if "error" in report:
            return report

        if format == "json":
            content = json.dumps(report, ensure_ascii=False, indent=2)
            ext = "json"
        elif format == "markdown":
            content = self._format_markdown_report(report)
            ext = "md"
        else:
            return {"error": f"不支持的格式: {format}"}

        if output_path:
            output_path = Path(output_path)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(content, encoding="utf-8")
            return {"success": True, "path": str(output_path)}
        else:
            # 如果提供了 user_id，使用用户隔离存储路径
            if user_id:
                try:
                    from agent.runtime_paths import user_os_identify_path
                    report_name = f"report_{run_id[:8]}"
                    save_path = user_os_identify_path(user_id, report_name, suffix=f".{ext}")
                    save_path.write_text(content, encoding="utf-8")
                    return {"success": True, "path": str(save_path), "content": content}
                except ImportError:
                    pass  # fallback to default path
            
            default_name = f"os_report_{run_id[:8]}.{ext}"
            default_path = RUNTIME_DIR / default_name
            default_path.parent.mkdir(parents=True, exist_ok=True)
            default_path.write_text(content, encoding="utf-8")
            return {"success": True, "path": str(default_path), "content": content}

    def _format_markdown_report(self, report: dict) -> str:
        """将报告格式化为 Markdown"""
        lines = [
            f"# OS 识别可信度分析报告",
            "",
            f"**任务名称**: {report['report_info']['run_name']}",
            f"**任务 ID**: {report['report_info']['run_id']}",
            f"**生成时间**: {report['report_info']['generated_at']}",
            "",
            "---",
            "",
            "## 总体统计",
            "",
            f"| 指标 | 数值 |",
            f"|------|------|",
            f"| 总目标数 | {report['overall_statistics']['total_ips']} |",
            f"| 成功识别 | {report['overall_statistics']['identified']} |",
            f"| 无响应 | {report['overall_statistics']['no_response']} |",
            f"| 识别率 | {report['overall_statistics']['identification_rate']}% |",
            "",
            "## 置信度分布",
            "",
            f"| 置信度等级 | 数量 | 占比 |",
            f"|------------|------|------|",
            f"| 高 (≥70%) | {report['confidence_distribution']['high_confidence']['count']} | {report['confidence_distribution']['high_confidence']['percentage']}% |",
            f"| 中 (40-70%) | {report['confidence_distribution']['medium_confidence']['count']} | {report['confidence_distribution']['medium_confidence']['percentage']}% |",
            f"| 低 (<40%) | {report['confidence_distribution']['low_confidence']['count']} | {report['confidence_distribution']['low_confidence']['percentage']}% |",
            f"| 无响应 | {report['confidence_distribution']['no_response']['count']} | {report['confidence_distribution']['no_response']['percentage']}% |",
            "",
            f"**平均置信度**: {report['confidence_distribution']['average']}%",
            "",
            "## 操作系统分布",
            "",
            f"| 操作系统 | 数量 | 占比 | 平均置信度 | 样例 IP |",
            f"|----------|------|------|------------|---------|",
        ]

        for os_name, info in report["os_distribution"].items():
            sample_ips = ", ".join(info["sample_ips"][:2])
            lines.append(f"| {os_name} | {info['count']} | {info['percentage']}% | {info['avg_confidence']}% | {sample_ips} |")

        lines.extend(["", "## 网络特征分析", ""])

        ttl_dist = report["network_features_analysis"]["ttl_distribution"]
        if ttl_dist:
            lines.append("### TTL 分布")
            lines.append("")
            for range_name, count in ttl_dist.items():
                lines.append(f"- {range_name}: {count}")
            lines.append("")

        df_usage = report["network_features_analysis"]["df_flag_usage"]
        lines.append(f"### DF (Don't Fragment) 标志: {df_usage['enabled']} ({df_usage['percentage']}%)")
        lines.append("")

        options = report["network_features_analysis"]["tcp_options"]
        if options:
            lines.append("### 常用 TCP 选项")
            lines.append("")
            for opt, count in options.items():
                lines.append(f"- {opt}: {count}")
            lines.append("")

        low_conf = report["low_confidence_ips"]
        if low_conf:
            lines.extend(["", "## 低置信度目标 (前20个)", ""])
            lines.append(f"| IP | 置信度 | 识别结果 |")
            lines.append(f"|-----|--------|----------|")
            for item in low_conf:
                lines.append(f"| {item['ip']} | {item['confidence']}% | {item['best_os']} |")
            lines.append("")

        recommendations = report["recommendations"]
        if recommendations:
            lines.extend(["", "## 建议", ""])
            for rec in recommendations:
                level_icon = {"warning": "⚠️", "info": "ℹ️", "success": "✅"}.get(rec["level"], "•")
                lines.append(f"{level_icon} **{rec['category'].upper()}**: {rec['message']}")
                lines.append(f"   > {rec['suggestion']}")
                lines.append("")

        return "\n".join(lines)


# ─────────────────────────────────────────────────────────────
# 单例导出
# ─────────────────────────────────────────────────────────────

_MANAGER: OsIdentifyManager | None = None
_MANAGER_LOCK = threading.Lock()


def get_os_identify_manager() -> OsIdentifyManager:
    global _MANAGER
    with _MANAGER_LOCK:
        if _MANAGER is None:
            _MANAGER = OsIdentifyManager()
    return _MANAGER
