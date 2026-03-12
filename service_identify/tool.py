from __future__ import annotations

import argparse
import asyncio
import html
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import time
import zlib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from .nmap_fingerprints import NmapOsDatabase, NmapServiceProbes

try:
    from scapy.all import (
        ICMPv6DestUnreach,
        IPv6 as ScapyIPv6,
        Raw as ScapyRaw,
        TCP as ScapyTCP,
        send as scapy_send,
        sr as scapy_sr,
        sr1 as scapy_sr1,
    )
except Exception:
    ICMPv6DestUnreach = None
    ScapyIPv6 = None
    ScapyRaw = None
    ScapyTCP = None
    scapy_send = None
    scapy_sr = None
    scapy_sr1 = None

try:
    from runtime_paths import AGENT_JOBS_ROOT, ensure_runtime_roots
except ImportError:
    REPO_ROOT = Path(__file__).resolve().parent.parent
    AGENT_JOBS_ROOT = REPO_ROOT / "runs" / "agent" / "jobs"

    def ensure_runtime_roots() -> None:
        (REPO_ROOT / "runs" / "agent" / "jobs").mkdir(parents=True, exist_ok=True)


ISO_TS = "%Y-%m-%dT%H:%M:%S"
MAX_PORT = 65535
BITMAP_BYTES = (MAX_PORT + 8) // 8
HTTP_HINT_PORTS = {
    80,
    81,
    280,
    443,
    591,
    593,
    8000,
    8008,
    8080,
    8081,
    8082,
    8088,
    8090,
    8443,
    8888,
    9000,
    9443,
}
TLS_HINT_PORTS = {443, 465, 563, 636, 8443, 9443, 10443}
SSH_HINT_PORTS = {22, 2222}
TEXT_BANNER_LIMIT = 4096
OS_SEQ_SAMPLE_COUNT = 6
OS_SEQ_GAP_SEC = 0.1
TITLE_RE = re.compile(r"(?is)<title[^>]*>\s*(.*?)\s*</title>")
PORT_SERVICE_HINTS = {
    22: "ssh",
    53: "dns",
    80: "http",
    81: "http",
    443: "https",
    465: "smtps",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    6379: "redis",
    8080: "http",
    8443: "https",
}
OS_DISCOVERY_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 443, 445,
    465, 587, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443,
    1, 7, 9, 19, 37, 113, 515, 1027, 49152,
]
TIMING_PRESETS: dict[str, dict[str, Any]] = {
    "normal": {
        "discovery_timeout": 0.8,
        "connect_timeout": 1.2,
        "read_timeout": 1.5,
        "tls_timeout": 4.0,
        "discovery_concurrency": 512,
        "discovery_retries": 1,
        "discovery_batch_size": 512,
        "discovery_batch_jitter_ms": (5, 20),
        "inter_port_delay_ms": (50, 300),
    },
    "aggressive": {
        "discovery_timeout": 0.25,
        "connect_timeout": 1.0,
        "read_timeout": 1.2,
        "tls_timeout": 3.0,
        "discovery_concurrency": 2048,
        "discovery_retries": 0,
        "discovery_batch_size": 4096,
        "discovery_batch_jitter_ms": (0, 2),
        "inter_port_delay_ms": (5, 25),
    },
}


class ServiceIdentifyError(RuntimeError):
    pass


@dataclass(slots=True)
class PortCheckResult:
    port: int
    state: str
    latency_ms: float | None = None
    error: str | None = None
    reason: str | None = None


@dataclass(slots=True)
class RawTcpProbeResult:
    state: str
    banner: bytes | None = None
    latency_ms: float | None = None
    reason: str | None = None


def _ts_now() -> str:
    return datetime.now().strftime(ISO_TS)


def _safe_label(raw: str, default: str = "item") -> str:
    token = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in raw.strip())
    token = token.strip("_")
    return token or default


def _chunked(items: list[int], size: int) -> list[list[int]]:
    return [items[idx: idx + size] for idx in range(0, len(items), size)]


def _ensure_ipv6_targets(targets: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for raw in targets:
        text = raw.strip()
        if not text:
            continue
        try:
            ip = ipaddress.ip_address(text)
        except ValueError as exc:
            raise ServiceIdentifyError(f"非法 IP: {text}") from exc
        normalized = ip.compressed
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result


def _set_bitmap(bitmap: bytearray, port: int) -> None:
    index = port // 8
    shift = port % 8
    bitmap[index] |= 1 << shift


def _bitmap_hex(bitmap: bytearray) -> str:
    return bitmap.hex()


def _port_display_name(service: str) -> str:
    if service == "https":
        return "ssl/http"
    return service


def _display_service_label(service_row: dict[str, Any]) -> str:
    service = _port_display_name(str(service_row.get("service") or "unknown"))
    if service != "unknown" and service_row.get("status") in {"softmatch", "port_hint", "syn_ack_only"}:
        return f"{service}?"
    return service


def _service_version(service_row: dict[str, Any]) -> str:
    metadata = service_row.get("metadata") or {}
    product = str(metadata.get("product") or "").strip()
    version = str(metadata.get("version") or "").strip()
    if product and version:
        return f"{product} {version}"
    if product:
        return product
    if version:
        return version
    if metadata.get("server"):
        return str(metadata["server"])
    if metadata.get("info"):
        return str(metadata["info"])
    banner = service_row.get("banner")
    if banner and "\x00" not in str(banner):
        return str(banner)
    summary = service_row.get("summary") or ""
    if summary:
        if service_row.get("status") == "syn_ack_only":
            return str(summary)
        return str(summary).split(";")[0]
    if metadata.get("tls_version"):
        return str(metadata["tls_version"])
    return ""


def _unidentified_service_status_and_summary(
    port: int,
    *,
    discovery_reason: str | None,
    connect_evidence: str | None,
) -> tuple[str, str]:
    if discovery_reason == "syn-ack":
        if connect_evidence == "refused":
            return "syn_ack_only", "SYN-ACK; connect refused"
        if connect_evidence == "timeout":
            return "syn_ack_only", "SYN-ACK; application timeout"
        if connect_evidence == "filtered":
            return "syn_ack_only", "SYN-ACK; connect filtered"
        if connect_evidence == "connected":
            return "port_hint" if port in PORT_SERVICE_HINTS else "connect_only", "TCP connect succeeded; protocol unknown"
        return "syn_ack_only", "SYN-ACK observed; protocol unknown"
    return "port_hint" if port in PORT_SERVICE_HINTS else "connect_only", "TCP connect succeeded; protocol unknown"


def _format_duration(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    return f"{seconds:.2f} seconds"


def _parse_int_pair(spec: str, *, label: str) -> tuple[int, int]:
    text = (spec or "").strip()
    left, sep, right = text.partition(",")
    if not sep or not left.strip().isdigit() or not right.strip().isdigit():
        raise ServiceIdentifyError(f"{label} 需要使用 min,max 形式")
    start = int(left.strip())
    end = int(right.strip())
    if start < 0 or end < 0:
        raise ServiceIdentifyError(f"{label} 不能为负数")
    if start > end:
        start, end = end, start
    return start, end


def _select_timing_profile_name(requested_timing: str, ports: list[int]) -> str:
    if requested_timing != "auto":
        return requested_timing
    return "aggressive" if len(ports) == MAX_PORT else "normal"


def _resolve_timing_config(args: argparse.Namespace, ports: list[int]) -> dict[str, Any]:
    profile_name = _select_timing_profile_name(args.timing, ports)
    config = dict(TIMING_PRESETS[profile_name])
    config["timing_profile"] = profile_name
    for key in (
        "discovery_timeout",
        "connect_timeout",
        "read_timeout",
        "tls_timeout",
        "discovery_concurrency",
        "discovery_retries",
        "discovery_batch_size",
    ):
        value = getattr(args, key)
        if value is not None:
            config[key] = value
    if args.discovery_batch_jitter_ms is not None:
        config["discovery_batch_jitter_ms"] = _parse_int_pair(
            args.discovery_batch_jitter_ms,
            label="discovery_batch_jitter_ms",
        )
    if args.inter_port_delay_ms is not None:
        config["inter_port_delay_ms"] = _parse_int_pair(
            args.inter_port_delay_ms,
            label="inter_port_delay_ms",
        )
    return config


def _preview_ports(ports: list[int], *, head: int = 12, tail: int = 4) -> str:
    if not ports:
        return ""
    if len(ports) <= head + tail:
        return ",".join(str(p) for p in ports)
    left = ",".join(str(p) for p in ports[:head])
    right = ",".join(str(p) for p in ports[-tail:])
    return f"{left},...,{right}"


def _http_host_header(ip: str) -> str:
    return f"[{ip}]"


def _decode_text(data: bytes) -> str:
    return data.decode("utf-8", errors="ignore") or data.decode("latin1", errors="ignore")


def _normalize_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _extract_title(body: str) -> str | None:
    match = TITLE_RE.search(body)
    if not match:
        return None
    title = html.unescape(match.group(1))
    title = _normalize_whitespace(title)
    return title or None


def _parse_http_response(raw: bytes) -> dict[str, Any] | None:
    text = _decode_text(raw)
    if not text.startswith("HTTP/"):
        return None
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    if not lines:
        return None
    status_line = lines[0].strip()
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    title = _extract_title(body)
    if not title and " " in status_line:
        title = status_line.split(" ", 2)[-1].strip() or None
    return {
        "status_line": status_line,
        "headers": headers,
        "title": title,
        "body_preview": _normalize_whitespace(body[:256]),
    }


def _http_summary(parsed: dict[str, Any], tls_meta: dict[str, Any] | None = None) -> str:
    parts = [parsed["status_line"]]
    headers = parsed["headers"]
    if headers.get("server"):
        parts.append(f"Server={headers['server']}")
    if tls_meta and tls_meta.get("tls_version"):
        parts.append(f"TLS={tls_meta['tls_version']}")
    if parsed.get("title"):
        parts.append(f"Title={parsed['title']}")
    return "; ".join(parts)


def _guess_banner_service(banner: str) -> tuple[str, list[str]]:
    lower = banner.lower()
    hints: list[str] = []
    if lower.startswith("ssh-"):
        return "ssh", hints
    if lower.startswith("220") and "smtp" in lower:
        return "smtp", hints
    if "ftp" in lower:
        return "ftp", hints
    if "imap" in lower:
        return "imap", hints
    if "pop3" in lower:
        return "pop3", hints
    if "mysql" in lower:
        return "mysql", hints
    if "redis" in lower:
        return "redis", hints
    if "mongodb" in lower:
        return "mongodb", hints
    return "unknown", hints


def _device_hints_from_metadata(service: str, metadata: dict[str, Any]) -> list[str]:
    hints: list[str] = []
    for text in (
        metadata.get("server"),
        metadata.get("title"),
        metadata.get("product"),
        metadata.get("banner"),
        metadata.get("info"),
    ):
        if not text:
            continue
        lowered = str(text).lower()
        if "tengine" in lowered:
            hints.append("server:tengine")
        if "nginx" in lowered:
            hints.append("server:nginx")
        if "apache" in lowered:
            hints.append("server:apache")
        if "openresty" in lowered:
            hints.append("server:openresty")
        if "jetty" in lowered:
            hints.append("server:jetty")
        if "iis" in lowered:
            hints.append("server:iis")
        if "openssh" in lowered:
            hints.append("ssh:openssh")
        if "bind" in lowered:
            hints.append("dns:bind")
        if "dns" in lowered and service in {"dns", "domain"}:
            hints.append("service:dns")
    if metadata.get("device_type_hint"):
        hints.append(f"device:{metadata['device_type_hint']}")
    if service in {"http", "https"}:
        hints.append("device:web")
    return list(dict.fromkeys(hints))


def _infer_device_profile(services: list[dict[str, Any]], open_ports: list[int]) -> dict[str, Any] | None:
    if not services and not open_ports:
        return None
    service_names = sorted({svc["service"] for svc in services})
    evidence: list[str] = []
    matched_fields: list[str] = []
    confidence = 0.2
    device_type = "generic host"
    product = None
    vendor = None
    supporting_services = 0

    if any(name in {"http", "https"} for name in service_names):
        device_type = "web device"
        confidence = 0.45
        supporting_services += 1
        matched_fields.append("service_name")
    if 80 in open_ports and 443 in open_ports:
        evidence.append("ports:80+443")
        matched_fields.append("port_combo")
        confidence = max(confidence, 0.6)
    for svc in services:
        metadata = svc.get("metadata") or {}
        server = str(metadata.get("server") or "").lower()
        title = str(metadata.get("title") or "")
        if server:
            supporting_services += 1
        if "openssh" in server or "openssh" in str(svc.get("banner") or "").lower():
            device_type = "unix host"
            confidence = max(confidence, 0.55)
            evidence.append("banner:openssh")
        if metadata.get("device_type_hint"):
            device_type = str(metadata["device_type_hint"])
            confidence = max(confidence, 0.72)
            matched_fields.append("nmap_service_probe")
            evidence.append(f"device:{metadata['device_type_hint']}")
        if "tengine" in server:
            vendor = vendor or None
            evidence.append("server:tengine")
        if "nginx" in server:
            evidence.append("server:nginx")
        if metadata.get("product"):
            product = product or str(metadata["product"])
        if title and title.lower() not in {"403 forbidden", "404 not found"}:
            product = product or title
    if not evidence and service_names:
        evidence.append("services:" + ",".join(service_names[:4]))
    return {
        "vendor": vendor,
        "device_type": device_type,
        "product": product,
        "confidence": round(min(confidence, 0.95), 2),
        "evidence": list(dict.fromkeys(evidence)),
        "matched_fields": list(dict.fromkeys(matched_fields)),
        "supporting_services": supporting_services,
        "open_ports": open_ports,
        "service_names": service_names,
    }


def _merge_device_profiles(
    service_profile: dict[str, Any] | None,
    os_profile: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if not os_profile:
        return service_profile
    os_conf = float(os_profile.get("accuracy") or 0.0)
    os_device_type = str(os_profile.get("device_type") or "").strip()
    os_vendor = str(os_profile.get("vendor") or "").strip() or None
    if not service_profile:
        return {
            "vendor": os_vendor,
            "device_type": os_device_type or "unknown device",
            "product": os_profile.get("name"),
            "confidence": round(os_conf, 2),
            "evidence": [f"os:{os_profile.get('name', '')}".strip(":")],
            "matched_fields": ["nmap_os_db"],
            "supporting_services": 0,
            "open_ports": os_profile.get("open_ports", []),
            "service_names": [],
        }
    merged = dict(service_profile)
    if os_conf >= float(service_profile.get("confidence") or 0.0):
        if os_vendor:
            merged["vendor"] = os_vendor
        if os_device_type:
            merged["device_type"] = os_device_type
        if os_profile.get("name"):
            merged["product"] = merged.get("product") or os_profile["name"]
        merged["confidence"] = round(max(os_conf, float(service_profile.get("confidence") or 0.0)), 2)
    evidence = list(service_profile.get("evidence") or [])
    if os_profile.get("name"):
        evidence.append(f"os:{os_profile['name']}")
    merged["evidence"] = list(dict.fromkeys(evidence))
    matched_fields = list(service_profile.get("matched_fields") or [])
    matched_fields.append("nmap_os_db")
    merged["matched_fields"] = list(dict.fromkeys(matched_fields))
    return merged


class _StateStore:
    def __init__(
        self,
        task_id: str,
        ordered_targets: list[str],
        ordered_ports: list[int],
        port_order_meta: dict[str, Any],
        config: dict[str, Any],
    ) -> None:
        ensure_runtime_roots()
        self.task_id = task_id
        self.task_dir = AGENT_JOBS_ROOT / "service_identify" / task_id
        self.task_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.task_dir / "state.json"
        self.ordered_targets = ordered_targets
        self.ordered_ports = ordered_ports
        self._lock = asyncio.Lock()
        now = _ts_now()
        self.data: dict[str, Any] = {
            "task_id": task_id,
            "created_at": now,
            "updated_at": now,
            "status": "running",
            "targets_order": ordered_targets,
            "ports": {
                "count": len(ordered_ports),
                "strategy": port_order_meta["strategy"],
                "stride": port_order_meta["stride"],
                "start_index": port_order_meta["start_index"],
                "preview": port_order_meta["preview"],
                "sample": port_order_meta["sample"],
            },
            "config": config,
            "targets": {
                ip: {
                    "ip": ip,
                    "status": "pending",
                    "created_at": now,
                    "updated_at": now,
                    "progress": {
                        "discovery_scanned_ports": 0,
                        "discovery_pct": 0.0,
                        "open_ports": 0,
                        "fingerprint_scanned_ports": 0,
                        "fingerprint_pct": 0.0,
                    },
                    "discovery": {
                        "completed": False,
                        "updated_at": now,
                        "scanned_bitmap": _bitmap_hex(bytearray(BITMAP_BYTES)),
                        "state_bitmaps": {
                            "open": _bitmap_hex(bytearray(BITMAP_BYTES)),
                            "closed": _bitmap_hex(bytearray(BITMAP_BYTES)),
                            "filtered": _bitmap_hex(bytearray(BITMAP_BYTES)),
                            "timeout": _bitmap_hex(bytearray(BITMAP_BYTES)),
                            "error": _bitmap_hex(bytearray(BITMAP_BYTES)),
                        },
                        "counts": {"open": 0, "closed": 0, "filtered": 0, "timeout": 0, "error": 0},
                        "open_ports_preview": [],
                        "open_port_count": 0,
                        "scanned_ports": 0,
                        "observed_ports": [],
                    },
                    "fingerprint": {
                        "completed": False,
                        "updated_at": now,
                        "scanned_bitmap": _bitmap_hex(bytearray(BITMAP_BYTES)),
                        "services": {},
                        "counts": {},
                    },
                    "services": [],
                    "service_status_counts": {},
                    "device_profile": None,
                    "error": None,
                }
                for ip in ordered_targets
            },
        }
        if self.state_file.exists():
            self.load()
        else:
            self.save()

    def load(self) -> None:
        try:
            self.data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ServiceIdentifyError(f"读取状态文件失败: {self.state_file}: {exc}") from exc

    def save(self) -> None:
        self.data["updated_at"] = _ts_now()
        self.state_file.write_text(
            json.dumps(self.data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    async def update_target(self, ip: str, payload: dict[str, Any]) -> None:
        async with self._lock:
            self.data["targets"][ip] = payload
            self.save()

    async def mark_completed(self) -> None:
        async with self._lock:
            self.data["status"] = "completed"
            self.data["completed_at"] = _ts_now()
            self.save()


class ServiceIdentifier:
    def __init__(
        self,
        *,
        discovery_timeout: float = 0.8,
        connect_timeout: float = 1.2,
        read_timeout: float = 1.5,
        tls_timeout: float = 4.0,
        discovery_concurrency: int = 512,
        discovery_retries: int = 1,
        discovery_batch_size: int = 512,
        discovery_batch_jitter_ms: tuple[int, int] = (5, 20),
        inter_port_delay_ms: tuple[int, int] = (50, 300),
        discovery_mode: str = "auto",
    ) -> None:
        if discovery_timeout <= 0 or connect_timeout <= 0 or read_timeout <= 0 or tls_timeout <= 0:
            raise ServiceIdentifyError("超时配置必须大于 0")
        self.discovery_timeout = discovery_timeout
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self.tls_timeout = tls_timeout
        self.discovery_concurrency = max(1, discovery_concurrency)
        self.discovery_retries = max(0, discovery_retries)
        self.discovery_batch_size = max(1, discovery_batch_size)
        self.discovery_batch_jitter_ms = discovery_batch_jitter_ms
        self.inter_port_delay_ms = inter_port_delay_ms
        self._rand = random.Random()
        self.discovery_mode = self._normalize_discovery_mode(discovery_mode)
        self.nmap_service_probes = NmapServiceProbes.load()
        self.nmap_os_db = NmapOsDatabase.load()

    @staticmethod
    def _normalize_discovery_mode(mode: str) -> str:
        text = (mode or "auto").strip().lower()
        if text not in {"auto", "connect", "syn"}:
            raise ServiceIdentifyError("discovery_mode 仅支持 auto、connect、syn")
        return text

    @staticmethod
    def timing_profile_name(requested_timing: str, ports: list[int]) -> str:
        return _select_timing_profile_name(requested_timing, ports)

    @staticmethod
    def timing_config(requested_timing: str, ports: list[int]) -> dict[str, Any]:
        profile_name = ServiceIdentifier.timing_profile_name(requested_timing, ports)
        return {
            **TIMING_PRESETS[profile_name],
            "timing_profile": profile_name,
        }

    @staticmethod
    def _syn_available() -> bool:
        return all(item is not None for item in (ScapyIPv6, ScapyTCP, scapy_sr, scapy_send)) and os.geteuid() == 0

    @staticmethod
    def _raw_tcp_available() -> bool:
        return all(item is not None for item in (ScapyIPv6, ScapyTCP, ScapyRaw, scapy_send, scapy_sr1)) and os.geteuid() == 0

    @staticmethod
    def _os_detect_available() -> bool:
        return ServiceIdentifier._raw_tcp_available()

    @staticmethod
    def _hex(value: int | None) -> str:
        if value is None:
            return ""
        return format(max(0, int(value)), "X")

    @staticmethod
    def _guess_tg(hlim: int | None) -> str:
        if hlim is None:
            return ""
        for candidate in (32, 64, 128, 255):
            if hlim <= candidate:
                return ServiceIdentifier._hex(candidate)
        return ServiceIdentifier._hex(hlim)

    @staticmethod
    def _tcp_flag_string(flags: int) -> str:
        order = (
            (0x80, "C"),
            (0x40, "E"),
            (0x20, "U"),
            (0x10, "A"),
            (0x08, "P"),
            (0x04, "R"),
            (0x02, "S"),
            (0x01, "F"),
        )
        return "".join(label for mask, label in order if flags & mask)

    @staticmethod
    def _encode_tcp_options(options: list[tuple[Any, Any]] | None) -> str:
        if not options:
            return ""
        out: list[str] = []
        for name, value in options:
            label = str(name)
            if label == "MSS":
                out.append(f"M{ServiceIdentifier._hex(int(value))}")
            elif label == "WScale":
                out.append(f"W{ServiceIdentifier._hex(int(value))}")
            elif label == "SAckOK":
                out.append("S")
            elif label == "Timestamp":
                try:
                    tsval = int(value[0])
                except Exception:
                    tsval = 0
                out.append(f"T{ServiceIdentifier._hex(tsval)}")
            elif label == "NOP":
                out.append("N")
            elif label == "EOL":
                out.append("L")
        return "".join(out)

    @staticmethod
    def _crc32_hex(payload: bytes) -> str:
        return format(zlib.crc32(payload) & 0xFFFFFFFF, "X")

    @staticmethod
    def _sequence_gcd(values: list[int]) -> int:
        diffs = [abs(right - left) for left, right in zip(values, values[1:]) if right != left]
        if not diffs:
            return 0
        current = diffs[0]
        for item in diffs[1:]:
            current = math.gcd(current, item)
        return current

    @staticmethod
    def _sequence_sp(values: list[int]) -> int:
        diffs = [abs(right - left) for left, right in zip(values, values[1:]) if right != left]
        if len(diffs) < 2:
            return 0
        mean = sum(diffs) / len(diffs)
        variance = sum((item - mean) ** 2 for item in diffs) / len(diffs)
        if mean <= 0:
            return 0
        return min(255, int(round((math.sqrt(variance) / mean) * 256)))

    @staticmethod
    def _sequence_isr(values: list[int], send_times: list[float]) -> int:
        if len(values) < 2 or len(send_times) < 2:
            return 0
        diffs = [abs(right - left) for left, right in zip(values, values[1:]) if right != left]
        gaps = [right - left for left, right in zip(send_times, send_times[1:])]
        rates = [diff / gap for diff, gap in zip(diffs, gaps) if gap > 0]
        if not rates:
            return 0
        avg_rate = sum(rates) / len(rates)
        if avg_rate <= 0:
            return 0
        return min(255, int(round(math.log2(avg_rate) * 8)))

    @staticmethod
    def _sequence_ts(timestamp_values: list[int], send_times: list[float]) -> str:
        if not timestamp_values:
            return ""
        if any(value == 0 for value in timestamp_values):
            return "0"
        if len(timestamp_values) < 2 or len(send_times) < 2:
            return "U"
        diffs = [right - left for left, right in zip(timestamp_values, timestamp_values[1:]) if right >= left]
        gaps = [right - left for left, right in zip(send_times, send_times[1:])]
        rates = [diff / gap for diff, gap in zip(diffs, gaps) if gap > 0 and diff > 0]
        if not rates:
            return "U"
        avg_rate = sum(rates) / len(rates)
        if avg_rate < 5.66:
            return "1"
        if avg_rate < 70:
            return "7"
        if avg_rate < 150:
            return "8"
        return ServiceIdentifier._hex(int(round(math.log2(avg_rate))))

    def _effective_discovery_mode(self) -> str:
        if self.discovery_mode == "auto":
            return "syn" if self._syn_available() else "connect"
        if self.discovery_mode == "syn" and not self._syn_available():
            raise ServiceIdentifyError("请求 syn 发现模式，但当前环境缺少 root 或 scapy 能力")
        return self.discovery_mode

    @staticmethod
    def parse_ports(spec: str | None) -> list[int]:
        if spec is None:
            return list(range(1, MAX_PORT + 1))
        text = spec.strip().lower()
        if text in {"os", "os-default", "os_default"}:
            return list(OS_DISCOVERY_PORTS)
        if not text or text == "all":
            return list(range(1, MAX_PORT + 1))
        ports: set[int] = set()
        for part in text.split(","):
            token = part.strip()
            if not token:
                continue
            if "-" in token:
                left, right = token.split("-", 1)
                if not left.isdigit() or not right.isdigit():
                    raise ServiceIdentifyError(f"非法端口范围: {token}")
                start = int(left)
                end = int(right)
                if start > end:
                    start, end = end, start
                if start < 1 or end > MAX_PORT:
                    raise ServiceIdentifyError(f"端口超范围: {token}")
                ports.update(range(start, end + 1))
            else:
                if not token.isdigit():
                    raise ServiceIdentifyError(f"非法端口: {token}")
                port = int(token)
                if port < 1 or port > MAX_PORT:
                    raise ServiceIdentifyError(f"端口超范围: {token}")
                ports.add(port)
        if not ports:
            raise ServiceIdentifyError("未解析到任何端口")
        return sorted(ports)

    @staticmethod
    def default_os_ports() -> list[int]:
        return list(OS_DISCOVERY_PORTS)

    def identify_targets(
        self,
        targets: list[str],
        *,
        ports: list[int] | None = None,
        max_workers: int = 8,
        task_id: str | None = None,
        resume: bool = True,
        service_detection: bool = True,
        os_detection: bool = True,
    ) -> dict[str, Any]:
        normalized_targets = _ensure_ipv6_targets(targets)
        if not normalized_targets:
            raise ServiceIdentifyError("未提供有效目标")
        if not service_detection and not os_detection:
            raise ServiceIdentifyError("service_detection 和 os_detection 不能同时为 False")
        ordered_ports, order_meta = self._build_port_order(ports or self.parse_ports("all"))
        max_workers = max(1, min(max_workers, len(normalized_targets)))
        task_id = task_id or f"svc_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:12]}"
        state = _StateStore(
            task_id=task_id,
            ordered_targets=normalized_targets,
            ordered_ports=ordered_ports,
            port_order_meta=order_meta,
            config={
                "discovery_timeout": self.discovery_timeout,
                "discovery_mode": self._effective_discovery_mode(),
                "connect_timeout": self.connect_timeout,
                "read_timeout": self.read_timeout,
                "tls_timeout": self.tls_timeout,
                "discovery_concurrency": self.discovery_concurrency,
                "discovery_retries": self.discovery_retries,
                "discovery_batch_size": self.discovery_batch_size,
                "discovery_batch_jitter_ms": list(self.discovery_batch_jitter_ms),
                "inter_port_delay_ms": list(self.inter_port_delay_ms),
                "service_detection": service_detection,
                "os_detection": os_detection,
            },
        )

        started_at = state.data.get("created_at", _ts_now())
        results = asyncio.run(
            self._identify_targets_async(
                normalized_targets,
                ordered_ports,
                state,
                max_workers=max_workers,
                resume=resume,
                service_detection=service_detection,
                os_detection=os_detection,
            )
        )
        result = {
            "task_id": task_id,
            "task_dir": str(state.task_dir),
            "state_file": str(state.state_file),
            "started_at": started_at,
            "completed_at": state.data.get("completed_at", _ts_now()),
            "port_count": len(ordered_ports),
            "port_strategy": order_meta["strategy"],
            "port_order_stride": order_meta["stride"],
            "port_order_start_index": order_meta["start_index"],
            "ports_preview": order_meta["preview"],
            "port_order_sample": order_meta["sample"],
            "discovery_batch_size": self.discovery_batch_size,
            "discovery_concurrency": self.discovery_concurrency,
            "discovery_retries": self.discovery_retries,
            "discovery_mode": self._effective_discovery_mode(),
            "discovery_batch_jitter_ms": list(self.discovery_batch_jitter_ms),
            "inter_port_delay_ms": list(self.inter_port_delay_ms),
            "service_detection": service_detection,
            "os_detection": os_detection,
            "target_count": len(normalized_targets),
            "results": results,
        }
        return result

    async def _identify_targets_async(
        self,
        targets: list[str],
        ordered_ports: list[int],
        state: _StateStore,
        *,
        max_workers: int,
        resume: bool,
        service_detection: bool,
        os_detection: bool,
    ) -> list[dict[str, Any]]:
        semaphore = asyncio.Semaphore(max_workers)
        results_by_ip: dict[str, dict[str, Any]] = {}

        async def scan_one(ip: str) -> None:
            async with semaphore:
                entry = state.data["targets"].get(ip, {})
                if resume and entry.get("status") == "completed":
                    results_by_ip[ip] = self._finalize_result_from_state(entry)
                    return
                await state.update_target(ip, {**entry, "status": "running", "updated_at": _ts_now()})
                try:
                    target_payload = await self._scan_target(
                        ip,
                        ordered_ports,
                        service_detection=service_detection,
                        os_detection=os_detection,
                    )
                except Exception as exc:
                    now = _ts_now()
                    target_payload = {
                        **state.data["targets"][ip],
                        "status": "completed",
                        "updated_at": now,
                        "error": str(exc),
                    }
                await state.update_target(ip, target_payload)
                results_by_ip[ip] = self._finalize_result_from_state(target_payload)

        await asyncio.gather(*(scan_one(ip) for ip in targets))
        await state.mark_completed()
        return [results_by_ip[ip] for ip in targets]

    def _build_port_order(self, ports: list[int]) -> tuple[list[int], dict[str, Any]]:
        count = len(ports)
        if count == 0:
            raise ServiceIdentifyError("端口列表为空")
        stride = max(1, count // 7)
        while math.gcd(stride, count) != 1:
            stride += 1
        start_index = min(count - 1, count // 3)
        ordered = [ports[(start_index + idx * stride) % count] for idx in range(count)]
        meta = {
            "strategy": "jump",
            "stride": stride,
            "start_index": start_index,
            "preview": _preview_ports(ordered),
            "sample": ordered[:24],
        }
        return ordered, meta

    async def _scan_target(
        self,
        ip: str,
        ordered_ports: list[int],
        *,
        service_detection: bool,
        os_detection: bool,
    ) -> dict[str, Any]:
        discovery = await self._discover_ports(ip, ordered_ports)
        services: list[dict[str, Any]] = []
        service_status_counts: dict[str, int] = {}
        fingerprint_bitmap = bytearray(BITMAP_BYTES)
        service_map: dict[str, dict[str, Any]] = {}
        open_port_meta = {
            int(row["port"]): row
            for row in discovery["observed_ports"]
            if row.get("state") == "open"
        }

        if service_detection:
            for idx, port in enumerate(discovery["open_ports"]):
                if idx:
                    await asyncio.sleep(self._rand.randint(*self.inter_port_delay_ms) / 1000.0)
                svc = await self._identify_open_port(ip, port, discovery_meta=open_port_meta.get(port))
                services.append(svc)
                service_map[str(port)] = svc
                _set_bitmap(fingerprint_bitmap, port)
                status = svc.get("status", "unknown")
                service_status_counts[status] = service_status_counts.get(status, 0) + 1

        os_profile = await self._identify_os_profile(ip, discovery) if os_detection else None
        device_profile = _merge_device_profiles(
            _infer_device_profile(services, discovery["open_ports"]),
            os_profile,
        )
        now = _ts_now()
        target_payload = {
            "ip": ip,
            "status": "completed",
            "created_at": now,
            "updated_at": now,
            "progress": {
                "discovery_scanned_ports": discovery["scanned_ports"],
                "discovery_pct": 100.0,
                "open_ports": len(discovery["open_ports"]),
                "fingerprint_scanned_ports": len(services),
                "fingerprint_pct": 100.0,
            },
            "discovery": {
                "completed": True,
                "updated_at": now,
                "scanned_bitmap": discovery["scanned_bitmap"],
                "state_bitmaps": discovery["state_bitmaps"],
                "counts": discovery["counts"],
                "open_ports_preview": discovery["open_ports"][:32],
                "open_port_count": len(discovery["open_ports"]),
                "scanned_ports": discovery["scanned_ports"],
                "observed_ports": discovery["observed_ports"],
            },
            "fingerprint": {
                "completed": True,
                "updated_at": now,
                "scanned_bitmap": _bitmap_hex(fingerprint_bitmap),
                "services": service_map,
                "counts": service_status_counts,
            },
            "services": services,
            "service_status_counts": service_status_counts,
            "device_profile": device_profile,
            "os_profile": os_profile,
            "error": None,
        }
        return target_payload

    async def _identify_os_profile(self, ip: str, discovery: dict[str, Any]) -> dict[str, Any] | None:
        if self.nmap_os_db is None or not self._os_detect_available():
            return None
        open_ports = discovery.get("open_ports") or []
        if not open_ports:
            return None
        closed_port = None
        for row in discovery.get("observed_ports") or []:
            if row.get("state") == "closed":
                closed_port = int(row["port"])
                break
        if closed_port is None:
            return None
        subject = await asyncio.to_thread(self._collect_os_subject, ip, int(open_ports[0]), closed_port)
        if not subject:
            return None
        matches = self.nmap_os_db.match_subject(subject, limit=3)
        if not matches:
            return {
                "accuracy": 0.0,
                "open_ports": open_ports,
                "subject_fingerprint": subject,
                "matches": [],
            }
        best = matches[0]
        best_class = best.classes[0] if best.classes else {}
        return {
            "name": best.fingerprint.name,
            "accuracy": round(best.accuracy, 4),
            "match_points": best.match_points,
            "possible_points": best.possible_points,
            "vendor": best_class.get("vendor"),
            "os_family": best_class.get("os_family"),
            "generation": best_class.get("generation"),
            "device_type": best_class.get("device_type"),
            "cpes": best.fingerprint.cpes,
            "classes": best.classes,
            "open_ports": open_ports,
            "subject_fingerprint": subject,
            "matches": [
                {
                    "name": item.fingerprint.name,
                    "accuracy": round(item.accuracy, 4),
                    "match_points": item.match_points,
                    "possible_points": item.possible_points,
                    "classes": item.classes,
                    "cpes": item.fingerprint.cpes,
                }
                for item in matches
            ],
        }

    def _collect_os_subject(self, ip: str, open_port: int, closed_port: int) -> dict[str, dict[str, str]] | None:
        seq_results = self._collect_os_sequence(ip, open_port)
        if not seq_results:
            return None
        subject: dict[str, dict[str, str]] = {
            "SEQ": seq_results["SEQ"],
            "OPS": seq_results["OPS"],
            "WIN": seq_results["WIN"],
            "T1": seq_results["T1"],
        }
        for category, packet in (
            ("ECN", self._os_probe_packet(open_port, flags="SEC", window=3, ecn=True)),
            ("T2", self._os_probe_packet(open_port, flags="", window=128)),
            ("T3", self._os_probe_packet(open_port, flags="SFUP", window=256)),
            ("T4", self._os_probe_packet(open_port, flags="A", window=1024)),
            ("T5", self._os_probe_packet(closed_port, flags="S", window=31337)),
            ("T6", self._os_probe_packet(closed_port, flags="A", window=32768)),
            ("T7", self._os_probe_packet(closed_port, flags="FPU", window=65535)),
        ):
            response = self._send_os_tcp_probe(ip, packet["sport"], packet["packet"])
            tests = self._build_os_response_tests(packet["packet"], response, include_cc=(category == "ECN"))
            if tests:
                subject[category] = tests
        return subject

    def _os_probe_packet(self, port: int, *, flags: str, window: int, ecn: bool = False) -> dict[str, Any]:
        sport = 40000 + self._rand.randint(0, 20000)
        seq = self._rand.randint(0, 2**32 - 1)
        options = [
            ("WScale", 10),
            ("NOP", None),
            ("MSS", 1460),
            ("Timestamp", (0xFFFFFFFF, 0)),
            ("SAckOK", b""),
        ]
        packet = ScapyIPv6(dst="::1") / ScapyTCP(
            sport=sport,
            dport=port,
            flags=flags,
            window=window,
            seq=seq,
            options=options,
        )
        if ecn:
            packet = ScapyIPv6(dst="::1") / ScapyTCP(
                sport=sport,
                dport=port,
                flags=flags,
                window=window,
                seq=seq,
                options=options,
            )
        return {"sport": sport, "seq": seq, "packet": packet}

    def _send_os_tcp_probe(self, ip: str, sport: int, packet: Any) -> Any:
        probe = packet.copy()
        probe[ScapyIPv6].dst = ip
        response = scapy_sr1(probe, timeout=max(self.discovery_timeout, 0.5), retry=0, verbose=0)
        if response is None:
            return None
        if response.haslayer(ScapyTCP) and int(response[ScapyTCP].flags) & 0x12 == 0x12:
            try:
                reset = ScapyIPv6(dst=ip) / ScapyTCP(
                    sport=sport,
                    dport=int(probe[ScapyTCP].dport),
                    flags="R",
                    seq=int(response[ScapyTCP].ack),
                    ack=int(response[ScapyTCP].seq) + 1,
                )
                scapy_send(reset, verbose=0)
            except Exception:
                pass
        return response

    def _collect_os_sequence(self, ip: str, open_port: int) -> dict[str, dict[str, str]] | None:
        responses: list[Any] = []
        matched_times: list[float] = []
        seq_values: list[int] = []
        ts_values: list[int] = []
        ops: dict[str, str] = {}
        wins: dict[str, str] = {}
        first_matched_packet: Any = None
        for idx in range(OS_SEQ_SAMPLE_COUNT):
            sport = 35000 + self._rand.randint(0, 20000)
            seq = self._rand.randint(0, 2**32 - 1)
            packet = ScapyIPv6(dst=ip) / ScapyTCP(
                sport=sport,
                dport=open_port,
                flags="S",
                window=1,
                seq=seq,
                options=[
                    ("WScale", 10),
                    ("NOP", None),
                    ("MSS", 1460),
                    ("Timestamp", (0xFFFFFFFF - idx, 0)),
                    ("SAckOK", b""),
                ],
            )
            sent_at = time.time()
            response = scapy_sr1(packet, timeout=max(self.discovery_timeout, 0.5), retry=0, verbose=0)
            if response is None or not response.haslayer(ScapyTCP):
                continue
            flags = int(response[ScapyTCP].flags)
            if flags & 0x12 != 0x12:
                continue
            if first_matched_packet is None:
                first_matched_packet = packet.copy()
            responses.append(response)
            matched_times.append(sent_at)
            seq_values.append(int(response[ScapyTCP].seq))
            wins[f"W{idx + 1}"] = self._hex(int(response[ScapyTCP].window))
            ops[f"O{idx + 1}"] = self._encode_tcp_options(list(response[ScapyTCP].options or []))
            for opt_name, opt_value in response[ScapyTCP].options or []:
                if opt_name == "Timestamp":
                    try:
                        ts_values.append(int(opt_value[0]))
                    except Exception:
                        pass
            try:
                scapy_send(
                    ScapyIPv6(dst=ip)
                    / ScapyTCP(
                        sport=sport,
                        dport=open_port,
                        flags="R",
                        seq=int(response[ScapyTCP].ack),
                        ack=int(response[ScapyTCP].seq) + 1,
                    ),
                    verbose=0,
                )
            except Exception:
                pass
            time.sleep(OS_SEQ_GAP_SEC)
        if not responses:
            return None
        first = responses[0]
        t1 = self._build_os_response_tests(first_matched_packet, first)
        seq_block = {
            "SP": self._hex(self._sequence_sp(seq_values)),
            "GCD": self._hex(self._sequence_gcd(seq_values)),
            "ISR": self._hex(self._sequence_isr(seq_values, matched_times)),
            "TS": self._sequence_ts(ts_values, matched_times[:len(ts_values)]),
        }
        return {"SEQ": seq_block, "OPS": ops, "WIN": wins, "T1": t1}

    def _build_os_response_tests(self, probe: Any, response: Any, *, include_cc: bool = False) -> dict[str, str]:
        if response is None or not response.haslayer(ScapyTCP):
            return {"R": "N"}
        tcp = response[ScapyTCP]
        payload = self._extract_tcp_payload(response)
        result = {
            "R": "Y",
            "T": self._hex(getattr(response, "hlim", None)),
            "TG": self._guess_tg(getattr(response, "hlim", None)),
            "W": self._hex(int(tcp.window)),
            "O": self._encode_tcp_options(list(tcp.options or [])),
            "F": self._tcp_flag_string(int(tcp.flags)),
            "RD": self._crc32_hex(payload) if payload else "0",
        }
        if probe is not None:
            probe_tcp = probe[ScapyTCP]
            ack_value = int(tcp.ack)
            seq_value = int(tcp.seq)
            if ack_value == int(probe_tcp.seq) + 1:
                result["A"] = "S+"
            elif ack_value == int(probe_tcp.seq):
                result["A"] = "S"
            elif ack_value == 0:
                result["A"] = "Z"
            else:
                result["A"] = "O"
            if seq_value == 0:
                result["S"] = "Z"
            elif ack_value == int(probe_tcp.seq) + 1:
                result["S"] = "A"
            else:
                result["S"] = "O"
        if include_cc:
            flags = int(tcp.flags)
            if flags & 0x40 and flags & 0x80:
                result["CC"] = "S"
            elif flags & 0x40:
                result["CC"] = "Y"
            elif flags & 0x80:
                result["CC"] = "N"
        return {key: value for key, value in result.items() if value != ""}

    async def _discover_ports(self, ip: str, ordered_ports: list[int]) -> dict[str, Any]:
        if self._effective_discovery_mode() == "syn":
            return await self._discover_ports_syn(ip, ordered_ports)
        scanned_bitmap = bytearray(BITMAP_BYTES)
        bitmaps = {name: bytearray(BITMAP_BYTES) for name in ("open", "closed", "filtered", "timeout", "error")}
        counts = {name: 0 for name in ("open", "closed", "filtered", "timeout", "error")}
        observed_ports: list[dict[str, Any]] = []
        open_ports: list[int] = []
        sem = asyncio.Semaphore(self.discovery_concurrency)

        async def check_with_sem(port: int) -> PortCheckResult:
            async with sem:
                return await self._check_port(ip, port)

        for batch in _chunked(ordered_ports, self.discovery_batch_size):
            results = await asyncio.gather(*(check_with_sem(port) for port in batch))
            for item in results:
                _set_bitmap(scanned_bitmap, item.port)
                state_name = item.state if item.state in bitmaps else "error"
                _set_bitmap(bitmaps[state_name], item.port)
                counts[state_name] += 1
                if state_name == "open":
                    open_ports.append(item.port)
                if state_name in {"open", "closed", "error"} or len(ordered_ports) <= 64:
                    observed_ports.append(
                        {
                            "port": item.port,
                            "state": state_name,
                            "latency_ms": item.latency_ms,
                            "error": item.error,
                            "reason": item.reason,
                        }
                    )
            await asyncio.sleep(self._rand.randint(*self.discovery_batch_jitter_ms) / 1000.0)

        observed_ports.sort(key=lambda row: row["port"])
        open_ports.sort()
        return {
            "counts": counts,
            "open_ports": open_ports,
            "scanned_ports": len(ordered_ports),
            "scanned_bitmap": _bitmap_hex(scanned_bitmap),
            "state_bitmaps": {name: _bitmap_hex(bitmap) for name, bitmap in bitmaps.items()},
            "observed_ports": observed_ports,
        }

    async def _discover_ports_syn(self, ip: str, ordered_ports: list[int]) -> dict[str, Any]:
        scanned_bitmap = bytearray(BITMAP_BYTES)
        bitmaps = {name: bytearray(BITMAP_BYTES) for name in ("open", "closed", "filtered", "timeout", "error")}
        counts = {name: 0 for name in ("open", "closed", "filtered", "timeout", "error")}
        observed_ports: list[dict[str, Any]] = []
        open_ports: list[int] = []

        for batch in _chunked(ordered_ports, self.discovery_batch_size):
            results = await asyncio.to_thread(self._syn_scan_batch, ip, batch)
            for item in results:
                _set_bitmap(scanned_bitmap, item.port)
                state_name = item.state if item.state in bitmaps else "error"
                _set_bitmap(bitmaps[state_name], item.port)
                counts[state_name] += 1
                if state_name == "open":
                    open_ports.append(item.port)
                if state_name in {"open", "closed", "filtered", "error"} or len(ordered_ports) <= 64:
                    observed_ports.append(
                        {
                            "port": item.port,
                            "state": state_name,
                            "latency_ms": item.latency_ms,
                            "error": item.error,
                            "reason": item.reason,
                        }
                    )
            await asyncio.sleep(self._rand.randint(*self.discovery_batch_jitter_ms) / 1000.0)

        observed_ports.sort(key=lambda row: row["port"])
        open_ports.sort()
        return {
            "counts": counts,
            "open_ports": open_ports,
            "scanned_ports": len(ordered_ports),
            "scanned_bitmap": _bitmap_hex(scanned_bitmap),
            "state_bitmaps": {name: _bitmap_hex(bitmap) for name, bitmap in bitmaps.items()},
            "observed_ports": observed_ports,
        }

    def _syn_scan_batch(self, ip: str, ports: list[int]) -> list[PortCheckResult]:
        if not self._syn_available():
            raise ServiceIdentifyError("syn 发现模式不可用")
        sent_meta: dict[int, tuple[int, float]] = {}
        packets = []
        for port in ports:
            sport = 40000 + (port % 20000) + self._rand.randint(0, 999)
            while sport in sent_meta:
                sport = 40000 + self._rand.randint(0, 20000)
            sent_meta[sport] = (port, time.perf_counter())
            packets.append(ScapyIPv6(dst=ip) / ScapyTCP(sport=sport, dport=port, flags="S", seq=self._rand.randint(0, 2**32 - 1)))
        ans, unans = scapy_sr(
            packets,
            timeout=self.discovery_timeout,
            retry=self.discovery_retries,
            verbose=0,
        )
        results_by_port: dict[int, PortCheckResult] = {}
        reset_packets = []
        for sent, recv in ans:
            sport = int(sent[ScapyTCP].sport)
            port, started = sent_meta.get(sport, (int(sent[ScapyTCP].dport), time.perf_counter()))
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            if recv.haslayer(ScapyTCP):
                flags = int(recv[ScapyTCP].flags)
                if flags & 0x12 == 0x12:
                    results_by_port[port] = PortCheckResult(port=port, state="open", latency_ms=latency_ms, reason="syn-ack")
                    reset_packets.append(
                        ScapyIPv6(dst=ip)
                        / ScapyTCP(
                            sport=sport,
                            dport=port,
                            flags="R",
                            seq=int(recv[ScapyTCP].ack),
                            ack=int(recv[ScapyTCP].seq) + 1,
                        )
                    )
                    continue
                if flags & 0x14 == 0x14 or flags & 0x04:
                    results_by_port[port] = PortCheckResult(port=port, state="closed", latency_ms=latency_ms, reason="rst")
                    continue
            if ICMPv6DestUnreach is not None and recv.haslayer(ICMPv6DestUnreach):
                code = int(recv[ICMPv6DestUnreach].code)
                results_by_port[port] = PortCheckResult(
                    port=port,
                    state="filtered",
                    latency_ms=latency_ms,
                    error=f"icmpv6 unreachable code={code}",
                    reason=f"icmpv6-unreach-{code}",
                )
                continue
            results_by_port[port] = PortCheckResult(port=port, state="error", latency_ms=latency_ms, error=recv.summary(), reason="unexpected-reply")
        if reset_packets:
            scapy_send(reset_packets, verbose=0)
        for sent in unans:
            sport = int(sent[ScapyTCP].sport)
            port, _ = sent_meta.get(sport, (int(sent[ScapyTCP].dport), 0.0))
            if port not in results_by_port:
                results_by_port[port] = PortCheckResult(port=port, state="timeout", error="timeout", reason="no-response")
        return [results_by_port[port] for port in ports]

    async def _check_port(self, ip: str, port: int) -> PortCheckResult:
        attempt_errors: list[str] = []
        for attempt in range(self.discovery_retries + 1):
            started = time.perf_counter()
            writer: asyncio.StreamWriter | None = None
            try:
                conn = asyncio.open_connection(
                    host=ip,
                    port=port,
                    family=socket.AF_INET6,
                )
                _, writer = await asyncio.wait_for(conn, timeout=self.discovery_timeout)
                latency_ms = round((time.perf_counter() - started) * 1000, 2)
                writer.close()
                await writer.wait_closed()
                return PortCheckResult(port=port, state="open", latency_ms=latency_ms, reason="connect")
            except ConnectionRefusedError:
                return PortCheckResult(port=port, state="closed", reason="connection-refused")
            except asyncio.TimeoutError:
                attempt_errors.append("timeout")
                if attempt >= self.discovery_retries:
                    return PortCheckResult(port=port, state="timeout", error="timeout", reason="connect-timeout")
            except OSError as exc:
                errno = getattr(exc, "errno", None)
                if errno in {111, 61}:
                    return PortCheckResult(port=port, state="closed", reason=f"errno-{errno}")
                if errno in {101, 110, 113}:
                    return PortCheckResult(port=port, state="filtered", error=str(exc), reason=f"errno-{errno}")
                attempt_errors.append(str(exc))
                if attempt >= self.discovery_retries:
                    return PortCheckResult(port=port, state="error", error=str(exc), reason=f"errno-{errno}")
            finally:
                if writer is not None:
                    try:
                        writer.close()
                        await writer.wait_closed()
                    except Exception:
                        pass
        return PortCheckResult(port=port, state="error", error="; ".join(attempt_errors[-3:]), reason="unknown")

    async def _identify_open_port(self, ip: str, port: int, discovery_meta: dict[str, Any] | None = None) -> dict[str, Any]:
        discovery_reason = str(discovery_meta.get("reason") or "") if discovery_meta else None
        if port in SSH_HINT_PORTS:
            ssh = await self._probe_ssh(ip, port)
            if ssh:
                return ssh
            if discovery_reason == "syn-ack":
                ssh = await self._probe_ssh_raw(ip, port)
                if ssh:
                    return ssh

        if port in TLS_HINT_PORTS:
            tls = await self._probe_tls(ip, port, try_http=True)
            if tls:
                return tls
            http = await self._probe_http(ip, port)
            if http:
                return http

        if port in HTTP_HINT_PORTS:
            http = await self._probe_http(ip, port)
            if http:
                if "https port" in str(http.get("summary", "")).lower():
                    tls = await self._probe_tls(ip, port, try_http=True)
                    if tls:
                        return tls
                return http
            tls = await self._probe_tls(ip, port, try_http=True)
            if tls:
                return tls

        ssh = await self._probe_ssh(ip, port)
        if ssh:
            return ssh
        banner = await self._probe_banner(ip, port)
        if banner:
            return banner
        if discovery_reason == "syn-ack":
            raw_banner = await self._probe_banner_raw(ip, port)
            if raw_banner:
                return raw_banner
        http = await self._probe_http(ip, port)
        if http:
            if "https port" in str(http.get("summary", "")).lower():
                tls = await self._probe_tls(ip, port, try_http=True)
                if tls:
                    return tls
            return http
        tls = await self._probe_tls(ip, port, try_http=True)
        if tls:
            return tls
        nmap_probe = await self._probe_with_nmap_service_probes(ip, port)
        if nmap_probe:
            return nmap_probe
        connect_evidence = None
        if discovery_reason == "syn-ack":
            connect_evidence = await self._probe_connect_evidence(ip, port)
        status, summary = _unidentified_service_status_and_summary(
            port,
            discovery_reason=discovery_reason,
            connect_evidence=connect_evidence,
        )
        return {
            "port": port,
            "transport": "tcp",
            "service": PORT_SERVICE_HINTS.get(port, "unknown"),
            "status": status,
            "summary": summary,
            "banner": None,
            "metadata": {
                "discovery_reason": discovery_reason,
                "connect_evidence": connect_evidence,
            },
            "latency_ms": None,
            "device_hints": [],
            "device_hint": None,
        }

    async def _probe_ssh(self, ip: str, port: int) -> dict[str, Any] | None:
        started = time.perf_counter()
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip, port=port, family=socket.AF_INET6),
                timeout=self.connect_timeout,
            )
            try:
                data = await asyncio.wait_for(reader.read(256), timeout=min(self.read_timeout, 1.0))
            except asyncio.TimeoutError:
                data = b""
            if not data:
                writer.write(b"SSH-2.0-gravity-service-identify_1.0\r\n")
                await asyncio.wait_for(writer.drain(), timeout=min(self.read_timeout, 1.0))
                data = await asyncio.wait_for(reader.read(256), timeout=self.read_timeout)
            if not data:
                return None
            banner = _decode_text(data).strip()
            if not banner.lower().startswith("ssh-"):
                return None
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            metadata = {"product": banner, "banner": banner}
            hints = _device_hints_from_metadata("ssh", metadata)
            return {
                "port": port,
                "transport": "tcp",
                "service": "ssh",
                "status": "identified",
                "summary": banner,
                "banner": banner,
                "metadata": metadata,
                "latency_ms": latency_ms,
                "device_hints": hints,
                "device_hint": hints[0] if hints else None,
            }
        except Exception:
            return None
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def _probe_ssh_raw(self, ip: str, port: int) -> dict[str, Any] | None:
        client_id = b"SSH-2.0-gravity-service-identify_1.0\r\n"
        result = await asyncio.to_thread(
            self._raw_tcp_banner_probe,
            ip,
            port,
            client_payload=client_id,
            passive_timeout=min(self.read_timeout, 1.0),
            send_payload_immediately=True,
        )
        if result.state != "open" or not result.banner:
            return None
        banner = _decode_text(result.banner).strip()
        if not banner.lower().startswith("ssh-"):
            return None
        metadata = {
            "product": banner,
            "banner": banner,
            "probe_method": "raw_tcp_half_open",
        }
        hints = _device_hints_from_metadata("ssh", metadata)
        return {
            "port": port,
            "transport": "tcp",
            "service": "ssh",
            "status": "identified",
            "summary": banner,
            "banner": banner,
            "metadata": metadata,
            "latency_ms": result.latency_ms,
            "device_hints": hints,
            "device_hint": hints[0] if hints else None,
        }

    async def _probe_connect_evidence(self, ip: str, port: int) -> str | None:
        writer: asyncio.StreamWriter | None = None
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip, port=port, family=socket.AF_INET6),
                timeout=min(self.connect_timeout, max(self.discovery_timeout, 0.5)),
            )
            return "connected"
        except ConnectionRefusedError:
            return "refused"
        except asyncio.TimeoutError:
            return "timeout"
        except OSError as exc:
            errno = getattr(exc, "errno", None)
            if errno in {111, 61}:
                return "refused"
            if errno in {101, 110, 113}:
                return "filtered"
            return f"error:{errno}" if errno is not None else "error"
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    @staticmethod
    def _extract_tcp_payload(packet: Any) -> bytes:
        if ScapyRaw is None or packet is None or not packet.haslayer(ScapyRaw):
            return b""
        return bytes(packet[ScapyRaw].load)

    def _raw_tcp_banner_probe(
        self,
        ip: str,
        port: int,
        *,
        client_payload: bytes | None = None,
        passive_timeout: float | None = None,
        send_payload_immediately: bool = False,
    ) -> RawTcpProbeResult:
        if not self._raw_tcp_available():
            return RawTcpProbeResult(state="unavailable", reason="raw-tcp-unavailable")
        started = time.perf_counter()
        sport = 40000 + self._rand.randint(0, 20000)
        seq = self._rand.randint(0, 2**32 - 1)
        next_seq = seq + 1
        next_ack = 0
        try:
            syn = ScapyIPv6(dst=ip) / ScapyTCP(sport=sport, dport=port, flags="S", seq=seq)
            synack = scapy_sr1(syn, timeout=max(self.discovery_timeout, 0.5), retry=0, verbose=0)
            if synack is None or not synack.haslayer(ScapyTCP):
                return RawTcpProbeResult(state="timeout", reason="syn-timeout")
            flags = int(synack[ScapyTCP].flags)
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            if flags & 0x12 != 0x12:
                if flags & 0x14 == 0x14 or flags & 0x04:
                    return RawTcpProbeResult(state="reset", latency_ms=latency_ms, reason="rst-after-syn")
                if ICMPv6DestUnreach is not None and synack.haslayer(ICMPv6DestUnreach):
                    return RawTcpProbeResult(state="filtered", latency_ms=latency_ms, reason="icmpv6-unreach")
                return RawTcpProbeResult(state="error", latency_ms=latency_ms, reason="unexpected-syn-reply")

            next_ack = int(synack[ScapyTCP].seq) + 1
            banner = b""
            if client_payload and send_payload_immediately:
                data_packet = (
                    ScapyIPv6(dst=ip)
                    / ScapyTCP(sport=sport, dport=port, flags="PA", seq=next_seq, ack=next_ack)
                    / ScapyRaw(load=client_payload)
                )
                data_reply = scapy_sr1(data_packet, timeout=max(self.read_timeout, 0.5), retry=0, verbose=0)
                next_seq += len(client_payload)
                if data_reply is not None and data_reply.haslayer(ScapyTCP):
                    data_flags = int(data_reply[ScapyTCP].flags)
                    if data_flags & 0x04:
                        return RawTcpProbeResult(state="reset", latency_ms=latency_ms, reason="rst-after-data")
                    payload = self._extract_tcp_payload(data_reply)
                    if payload:
                        banner = payload
                        next_ack = int(data_reply[ScapyTCP].seq) + len(payload)
            else:
                ack = ScapyIPv6(dst=ip) / ScapyTCP(sport=sport, dport=port, flags="A", seq=next_seq, ack=next_ack)
                ack_reply = scapy_sr1(ack, timeout=passive_timeout or min(self.read_timeout, 1.0), retry=0, verbose=0)
                if ack_reply is not None and ack_reply.haslayer(ScapyTCP):
                    ack_flags = int(ack_reply[ScapyTCP].flags)
                    if ack_flags & 0x04:
                        return RawTcpProbeResult(state="reset", latency_ms=latency_ms, reason="rst-after-ack")
                    payload = self._extract_tcp_payload(ack_reply)
                    if payload:
                        banner = payload
                        next_ack = int(ack_reply[ScapyTCP].seq) + len(payload)

            if not banner and client_payload and not send_payload_immediately:
                data_packet = (
                    ScapyIPv6(dst=ip)
                    / ScapyTCP(sport=sport, dport=port, flags="PA", seq=next_seq, ack=next_ack)
                    / ScapyRaw(load=client_payload)
                )
                data_reply = scapy_sr1(data_packet, timeout=max(self.read_timeout, 0.5), retry=0, verbose=0)
                next_seq += len(client_payload)
                if data_reply is not None and data_reply.haslayer(ScapyTCP):
                    data_flags = int(data_reply[ScapyTCP].flags)
                    if data_flags & 0x04:
                        return RawTcpProbeResult(state="reset", latency_ms=latency_ms, reason="rst-after-data")
                    payload = self._extract_tcp_payload(data_reply)
                    if payload:
                        banner = payload
                        next_ack = int(data_reply[ScapyTCP].seq) + len(payload)

            return RawTcpProbeResult(
                state="open",
                banner=banner or None,
                latency_ms=latency_ms,
                reason="raw-banner" if banner else "raw-handshake-only",
            )
        except Exception as exc:
            return RawTcpProbeResult(state="error", reason=str(exc))
        finally:
            if self._raw_tcp_available():
                try:
                    reset_packet = ScapyIPv6(dst=ip) / ScapyTCP(
                        sport=sport,
                        dport=port,
                        flags="R",
                        seq=next_seq,
                        ack=next_ack,
                    )
                    scapy_send(reset_packet, verbose=0)
                except Exception:
                    pass

    async def _probe_with_nmap_service_probes(self, ip: str, port: int) -> dict[str, Any] | None:
        if self.nmap_service_probes is None:
            return None
        for probe in self.nmap_service_probes.probes_for_port(port):
            response = await self._send_nmap_probe(ip, port, probe.payload, use_tls=port in probe.sslports)
            if not response:
                continue
            matched = self.nmap_service_probes.match_probe_response(probe, response)
            if not matched:
                continue
            service = self._normalize_service_name(str(matched.get("service") or "unknown"))
            metadata = {
                "product": matched.get("product") or None,
                "version": matched.get("version") or None,
                "info": matched.get("info") or None,
                "hostname": matched.get("hostname") or None,
                "os_hint": matched.get("os") or None,
                "device_type_hint": matched.get("device_type") or None,
                "cpes": [item for item in matched.get("cpes") or [] if item],
                "nmap_probe": matched.get("probe_name"),
            }
            preview = _normalize_whitespace(_decode_text(response[:160]))
            summary_bits = [bit for bit in (metadata["product"], metadata["version"], metadata["info"]) if bit]
            if not summary_bits:
                summary_bits = [preview or f"Fingerprint probe {probe.name} matched {service}"]
            banner_value = preview if preview and "\x00" not in preview else None
            hints = _device_hints_from_metadata(service, metadata)
            return {
                "port": port,
                "transport": "tcp",
                "service": service,
                "status": "softmatch" if matched.get("is_soft") else "identified",
                "summary": "; ".join(summary_bits),
                "banner": banner_value,
                "metadata": metadata,
                "latency_ms": None,
                "device_hints": hints,
                "device_hint": hints[0] if hints else None,
            }
        return None

    async def _send_nmap_probe(self, ip: str, port: int, payload: bytes, *, use_tls: bool) -> bytes | None:
        writer: asyncio.StreamWriter | None = None
        try:
            open_kwargs: dict[str, Any] = {
                "host": ip,
                "port": port,
                "family": socket.AF_INET6,
            }
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                open_kwargs["ssl"] = ctx
                open_kwargs["server_hostname"] = None
            timeout = max(self.read_timeout, 0.5)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(**open_kwargs),
                timeout=max(self.connect_timeout, 0.5),
            )
            if payload:
                writer.write(payload)
                await asyncio.wait_for(writer.drain(), timeout=timeout)
            wait_s = timeout
            if self.nmap_service_probes:
                matched_probe = next((probe for probe in self.nmap_service_probes.probes if probe.payload == payload), None)
                if matched_probe is not None:
                    wait_s = max(wait_s, matched_probe.totalwaitms / 1000.0)
            data = await asyncio.wait_for(reader.read(TEXT_BANNER_LIMIT), timeout=wait_s)
            return data or None
        except Exception:
            return None
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    @staticmethod
    def _normalize_service_name(service: str) -> str:
        aliases = {
            "domain": "dns",
            "ssl": "tls",
        }
        return aliases.get(service, service)

    async def _probe_http(self, ip: str, port: int) -> dict[str, Any] | None:
        started = time.perf_counter()
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip, port=port, family=socket.AF_INET6),
                timeout=self.connect_timeout,
            )
            request = (
                f"GET / HTTP/1.1\r\n"
                f"Host: {_http_host_header(ip)}\r\n"
                f"User-Agent: gravity-service-identify/1.0\r\n"
                f"Accept: */*\r\n"
                f"Connection: close\r\n\r\n"
            ).encode()
            writer.write(request)
            await asyncio.wait_for(writer.drain(), timeout=self.read_timeout)
            data = await asyncio.wait_for(reader.read(TEXT_BANNER_LIMIT), timeout=self.read_timeout)
            parsed = _parse_http_response(data)
            if not parsed:
                return None
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            metadata = {
                "status_line": parsed["status_line"],
                "server": parsed["headers"].get("server"),
                "content_type": parsed["headers"].get("content-type"),
                "www_authenticate": parsed["headers"].get("www-authenticate"),
                "x_powered_by": parsed["headers"].get("x-powered-by"),
                "location": parsed["headers"].get("location"),
                "title": parsed.get("title"),
            }
            hints = _device_hints_from_metadata("http", metadata)
            return {
                "port": port,
                "transport": "tcp",
                "service": "http",
                "status": "identified",
                "summary": _http_summary(parsed),
                "banner": parsed["status_line"],
                "metadata": metadata,
                "latency_ms": latency_ms,
                "device_hints": hints,
                "device_hint": hints[0] if hints else None,
            }
        except Exception:
            return None
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def _probe_tls(self, ip: str, port: int, *, try_http: bool) -> dict[str, Any] | None:
        started = time.perf_counter()
        writer: asyncio.StreamWriter | None = None
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=ip,
                    port=port,
                    family=socket.AF_INET6,
                    ssl=ctx,
                    server_hostname=None,
                ),
                timeout=self.tls_timeout,
            )
            ssl_obj = writer.get_extra_info("ssl_object")
            tls_meta = {
                "tls_version": ssl_obj.version() if ssl_obj else None,
                "cipher": ssl_obj.cipher()[0] if ssl_obj and ssl_obj.cipher() else None,
                "alpn": ssl_obj.selected_alpn_protocol() if ssl_obj else None,
            }
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            if try_http:
                request = (
                    f"GET / HTTP/1.1\r\n"
                    f"Host: {_http_host_header(ip)}\r\n"
                    f"User-Agent: gravity-service-identify/1.0\r\n"
                    f"Accept: */*\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode()
                writer.write(request)
                await asyncio.wait_for(writer.drain(), timeout=self.read_timeout)
                data = await asyncio.wait_for(reader.read(TEXT_BANNER_LIMIT), timeout=self.read_timeout)
                parsed = _parse_http_response(data)
                if parsed:
                    metadata = {
                        **tls_meta,
                        "status_line": parsed["status_line"],
                        "server": parsed["headers"].get("server"),
                        "content_type": parsed["headers"].get("content-type"),
                        "www_authenticate": parsed["headers"].get("www-authenticate"),
                        "x_powered_by": parsed["headers"].get("x-powered-by"),
                        "location": parsed["headers"].get("location"),
                        "title": parsed.get("title"),
                    }
                    hints = _device_hints_from_metadata("https", metadata)
                    return {
                        "port": port,
                        "transport": "tcp",
                        "service": "https",
                        "status": "identified",
                        "summary": _http_summary(parsed, tls_meta),
                        "banner": parsed["status_line"],
                        "metadata": metadata,
                        "latency_ms": latency_ms,
                        "device_hints": hints,
                        "device_hint": hints[0] if hints else None,
                    }
            hints = _device_hints_from_metadata("https", tls_meta)
            summary_parts = [part for part in (tls_meta.get("tls_version"), tls_meta.get("cipher"), tls_meta.get("alpn")) if part]
            summary = "; ".join(summary_parts) if summary_parts else "TLS 握手成功，但未返回应用层数据"
            return {
                "port": port,
                "transport": "tcp",
                "service": "https",
                "status": "connect_only",
                "summary": summary,
                "banner": None,
                "metadata": tls_meta,
                "latency_ms": latency_ms,
                "device_hints": hints,
                "device_hint": hints[0] if hints else None,
            }
        except Exception:
            return None
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def _probe_banner(self, ip: str, port: int) -> dict[str, Any] | None:
        started = time.perf_counter()
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip, port=port, family=socket.AF_INET6),
                timeout=self.connect_timeout,
            )
            data = await asyncio.wait_for(reader.read(256), timeout=min(self.read_timeout, 0.8))
            if not data:
                return None
            banner = _normalize_whitespace(_decode_text(data))
            if not banner:
                return None
            service, _ = _guess_banner_service(banner)
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            metadata = {"banner": banner}
            hints = _device_hints_from_metadata(service, metadata)
            return {
                "port": port,
                "transport": "tcp",
                "service": service,
                "status": "banner_only" if service == "unknown" else "identified",
                "summary": banner,
                "banner": banner,
                "metadata": metadata,
                "latency_ms": latency_ms,
                "device_hints": hints,
                "device_hint": hints[0] if hints else None,
            }
        except Exception:
            return None
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def _probe_banner_raw(self, ip: str, port: int) -> dict[str, Any] | None:
        result = await asyncio.to_thread(
            self._raw_tcp_banner_probe,
            ip,
            port,
            passive_timeout=min(self.read_timeout, 1.0),
        )
        if result.state != "open" or not result.banner:
            return None
        banner = _normalize_whitespace(_decode_text(result.banner))
        if not banner:
            return None
        service, _ = _guess_banner_service(banner)
        metadata = {
            "banner": banner,
            "probe_method": "raw_tcp_half_open",
        }
        hints = _device_hints_from_metadata(service, metadata)
        return {
            "port": port,
            "transport": "tcp",
            "service": service,
            "status": "banner_only" if service == "unknown" else "identified",
            "summary": banner,
            "banner": banner,
            "metadata": metadata,
            "latency_ms": result.latency_ms,
            "device_hints": hints,
            "device_hint": hints[0] if hints else None,
        }

    def _finalize_result_from_state(self, entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "ip": entry.get("ip"),
            "discovery": entry.get("discovery") or {},
            "services": entry.get("services") or [],
            "service_status_counts": entry.get("service_status_counts") or {},
            "device_profile": entry.get("device_profile"),
            "os_profile": entry.get("os_profile"),
            "error": entry.get("error"),
        }


def format_scan_report(scan_result: dict[str, Any], *, show_closed: bool = True) -> str:
    started_at = scan_result.get("started_at") or _ts_now()
    target_count = len(scan_result.get("results") or [])
    service_detection = bool(scan_result.get("service_detection", True))
    lines = [
        f"Starting Gravity Service Scan 1.0 at {started_at}",
    ]
    for row in scan_result.get("results") or []:
        ip = row.get("ip") or "<unknown>"
        discovery = row.get("discovery") or {}
        os_profile = row.get("os_profile") or {}
        counts = discovery.get("counts") or {}
        services = row.get("services") or []
        observed = discovery.get("observed_ports") or []
        service_by_port = {svc["port"]: svc for svc in services}
        shown: list[dict[str, Any]] = []
        shown_ports: set[int] = set()

        for svc in services:
            shown.append(
                {
                    "port": svc["port"],
                    "state": "open",
                    "service": _display_service_label(svc),
                    "version": _service_version(svc),
                    "latency_ms": svc.get("latency_ms"),
                }
            )
            shown_ports.add(svc["port"])

        if show_closed:
            for item in observed:
                if item.get("state") != "closed":
                    continue
                port = int(item["port"])
                if port in shown_ports:
                    continue
                shown.append(
                    {
                        "port": port,
                        "state": "closed",
                        "service": "unknown",
                        "version": "",
                        "latency_ms": item.get("latency_ms"),
                    }
                )
                shown_ports.add(port)

        shown.sort(key=lambda item: item["port"])
        up_latency = None
        latencies = [item.get("latency_ms") for item in shown if item.get("latency_ms") is not None]
        if latencies:
            up_latency = min(latencies) / 1000.0

        hidden = max(0, discovery.get("scanned_ports", 0) - len(shown))
        hidden_label = ""
        if counts.get("filtered", 0) and not counts.get("timeout", 0):
            hidden_label = "filtered"
        elif counts.get("timeout", 0) and not counts.get("filtered", 0):
            hidden_label = "timeout"
        elif counts.get("filtered", 0) or counts.get("timeout", 0):
            hidden_label = "filtered/timeout"
        elif counts.get("closed", 0) and not show_closed:
            hidden_label = "closed"

        lines.append(f"Gravity Service Scan report for {ip}")
        if up_latency is not None:
            lines.append(f"Host is up ({up_latency:.4f}s latency).")
        else:
            lines.append("Host is up.")
        if os_profile.get("name"):
            if os_profile.get("device_type"):
                lines.append(f"Device type: {os_profile['device_type']}")
            lines.append(
                f"OS guess: {os_profile['name']} "
                f"({float(os_profile.get('accuracy') or 0.0) * 100:.1f}%)"
            )
        if hidden and hidden_label:
            lines.append(f"Not shown: {hidden} {hidden_label} ports")
        if service_detection:
            lines.append("PORT     STATE  SERVICE         VERSION")
            for item in shown:
                port_text = f"{item['port']}/tcp"
                service = item["service"][:15]
                version = item["version"]
                lines.append(f"{port_text:<8} {item['state']:<6} {service:<15} {version}")
            lines.append("")
        else:
            lines.append("OS-only fingerprint run; service probing skipped.")
            lines.append("")

    completed_at = scan_result.get("completed_at") or _ts_now()
    started_ts = datetime.strptime(started_at, ISO_TS)
    completed_ts = datetime.strptime(completed_at, ISO_TS)
    elapsed = max(0.0, (completed_ts - started_ts).total_seconds())
    lines.append("Service fingerprinting completed.")
    lines.append(
        f"Gravity Service Scan done: {target_count} IP address ({target_count} host up) scanned in {_format_duration(elapsed)}"
    )
    return "\n".join(lines)


def format_nmap_report(scan_result: dict[str, Any], *, show_closed: bool = True) -> str:
    return format_scan_report(scan_result, show_closed=show_closed)


def _load_targets_from_args(args: argparse.Namespace) -> list[str]:
    targets: list[str] = []
    if args.file:
        path = Path(args.file)
        if not path.exists():
            raise ServiceIdentifyError(f"目标文件不存在: {path}")
        targets.extend(line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    targets.extend(args.targets or [])
    return _ensure_ipv6_targets(targets)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="IPv6 TCP 服务探测器，使用本地指纹库做服务与 OS 识别。")
    parser.add_argument("targets", nargs="*", help="一个或多个 IPv6 目标")
    parser.add_argument("-f", "--file", help="目标文件，每行一个 IPv6")
    parser.add_argument("-p", "--ports", default="22,80,81,443,8080,8082,8088,8090", help="端口列表，如 22,80,443 或 all")
    parser.add_argument("--scan-scope", choices=["os", "service"], default="service", help="扫描范围：os=仅操作系统识别，service=操作系统识别+服务探测")
    parser.add_argument("--timing", choices=["auto", *sorted(TIMING_PRESETS)], default="auto", help="时序预设：auto/normal/aggressive")
    parser.add_argument("--connect-timeout", type=float, default=None, help="TCP 建连超时秒数")
    parser.add_argument("--read-timeout", type=float, default=None, help="应用层读取超时秒数")
    parser.add_argument("--discovery-timeout", type=float, default=None, help="端口发现阶段单端口超时秒数")
    parser.add_argument("--discovery-concurrency", type=int, default=None, help="connect 发现阶段并发数")
    parser.add_argument("--discovery-retries", type=int, default=None, help="发现阶段重试次数")
    parser.add_argument("--discovery-batch-size", type=int, default=None, help="每批次探测端口数")
    parser.add_argument("--discovery-batch-jitter-ms", default=None, help="批次间抖动，格式 min,max 毫秒")
    parser.add_argument("--inter-port-delay-ms", default=None, help="服务识别阶段端口间延迟，格式 min,max 毫秒")
    parser.add_argument("--discovery-mode", default="auto", choices=["auto", "syn", "connect"], help="端口发现模式：auto/syn/connect")
    parser.add_argument("--tls-timeout", type=float, default=None, help="TLS 握手超时秒数")
    parser.add_argument("--max-workers", type=int, default=8, help="主机级并发数")
    parser.add_argument("--task-id", help="任务 ID；配合 --resume 可断点续扫")
    parser.add_argument("--no-resume", action="store_true", help="禁用断点续扫")
    parser.add_argument("--json", action="store_true", help="输出完整 JSON")
    parser.add_argument("--json-out", help="将完整 JSON 保存到指定文件")
    parser.add_argument("--hide-closed", action="store_true", help="不显示 closed 端口")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        targets = _load_targets_from_args(args)
        if not targets:
            raise ServiceIdentifyError("未提供目标")
        port_spec = args.ports
        if args.scan_scope == "os" and port_spec == parser.get_default("ports"):
            port_spec = "os-default"
        ports = ServiceIdentifier.parse_ports(port_spec)
        timing = _resolve_timing_config(args, ports)
        scanner = ServiceIdentifier(
            discovery_timeout=timing["discovery_timeout"],
            connect_timeout=timing["connect_timeout"],
            read_timeout=timing["read_timeout"],
            tls_timeout=timing["tls_timeout"],
            discovery_concurrency=timing["discovery_concurrency"],
            discovery_retries=timing["discovery_retries"],
            discovery_batch_size=timing["discovery_batch_size"],
            discovery_batch_jitter_ms=timing["discovery_batch_jitter_ms"],
            inter_port_delay_ms=timing["inter_port_delay_ms"],
            discovery_mode=args.discovery_mode,
        )
        result = scanner.identify_targets(
            targets,
            ports=ports,
            max_workers=args.max_workers,
            task_id=args.task_id,
            resume=not args.no_resume,
            service_detection=args.scan_scope == "service",
            os_detection=True,
        )
        if args.json_out:
            out_path = Path(args.json_out)
            out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(format_scan_report(result, show_closed=not args.hide_closed))
        return 0
    except ServiceIdentifyError as exc:
        parser.error(str(exc))
    except KeyboardInterrupt:
        return 130
    return 2
