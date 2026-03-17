from __future__ import annotations

import argparse
import asyncio
import errno
import html
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import struct
import time
import zlib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable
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
SMTP_HINT_PORTS = {25, 587, 2525}
REDIS_HINT_PORTS = {6379, 6380, 16379}
MYSQL_HINT_PORTS = {3306, 33060}
RTSP_HINT_PORTS = {554, 8554}
TEXT_BANNER_LIMIT = 4096
OS_SEQ_SAMPLE_COUNT = 6
OS_SEQ_GAP_SEC = 0.1
TITLE_RE = re.compile(r"(?is)<title[^>]*>\s*(.*?)\s*</title>")
SMALL_UDP_NO_RESPONSE_REPORT_LIMIT = 64
PORT_SERVICE_HINTS = {
    25: "smtp",
    22: "ssh",
    53: "dns",
    80: "http",
    81: "http",
    443: "https",
    465: "smtps",
    554: "rtsp",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    6379: "redis",
    8080: "http",
    8443: "https",
}
UDP_DEFAULT_PORTS_EXTRA = {
    53,
    69,
    88,
    123,
    137,
    138,
    161,
    162,
    389,
    443,
    500,
    514,
    520,
    623,
    853,
    1194,
    1434,
    1812,
    1813,
    1900,
    3478,
    3479,
    3702,
    4500,
    5004,
    5005,
    5060,
    5061,
    5353,
    5355,
    5683,
    5684,
    784,
    11211,
}
UDP_SERVICE_HINTS = {
    53: "dns",
    69: "tftp",
    88: "kerberos",
    123: "ntp",
    137: "netbios-ns",
    138: "netbios-dgm",
    161: "snmp",
    162: "snmptrap",
    389: "cldap",
    443: "quic",
    500: "isakmp",
    514: "syslog",
    520: "rip",
    623: "ipmi-rmcp",
    784: "quic",
    853: "dns-over-quic",
    1194: "openvpn",
    1434: "ms-sql-s",
    1812: "radius",
    1813: "radius-acct",
    1900: "ssdp",
    3478: "stun",
    3479: "stun",
    3702: "ws-discovery",
    4500: "nat-t-ike",
    5004: "rtp",
    5005: "rtp",
    5060: "sip",
    5061: "sips",
    5353: "mdns",
    5355: "llmnr",
    5683: "coap",
    5684: "coaps",
    11211: "memcached",
}
VERSION_FINGERPRINT_RULES: dict[str, list[dict[str, Any]]] = {
    "http": [
        {
            "fields": ("server", "banner"),
            "pattern": re.compile(
                r"(?i)\b(?P<product>tengine|nginx|openresty|apache(?:/httpd)?|lighttpd|jetty|caddy|gunicorn|uvicorn|twistedweb|microsoft-iis)(?:[ /](?P<version>[0-9][\w.\-]+))?"
            ),
        },
    ],
    "https": [
        {
            "fields": ("server", "banner"),
            "pattern": re.compile(
                r"(?i)\b(?P<product>tengine|nginx|openresty|apache(?:/httpd)?|lighttpd|jetty|caddy|gunicorn|uvicorn|twistedweb|microsoft-iis)(?:[ /](?P<version>[0-9][\w.\-]+))?"
            ),
        },
    ],
    "ssh": [
        {
            "fields": ("banner", "product"),
            "pattern": re.compile(
                r"(?i)^SSH-[0-9.]+-(?P<product>OpenSSH|Dropbear|libssh|TinySSH|Sun_SSH|RomSShell|Cisco-[\w-]+|AsyncSSH|PuTTY)(?:[_ -](?P<version>[A-Za-z0-9][\w.\-p]+))?"
            ),
        },
    ],
    "smtp": [
        {
            "fields": ("banner", "product", "info"),
            "pattern": re.compile(
                r"(?i)\b(?P<product>Postfix|Exim|Sendmail|Exchange|OpenSMTPD|Haraka|Courier|qmail)(?:[ /-](?P<version>[0-9][\w.\-]+))?"
            ),
        },
    ],
    "redis": [
        {
            "fields": ("info", "banner", "summary"),
            "pattern": re.compile(r"(?i)redis[_ -]?version[:=](?P<version>[0-9][\w.\-]+)"),
            "default_product": "Redis",
        },
        {
            "fields": ("banner", "summary"),
            "pattern": re.compile(r"(?i)\b(?P<product>Redis)\b(?:[ /-](?P<version>[0-9][\w.\-]+))?"),
        },
    ],
    "mysql": [
        {
            "fields": ("product", "banner", "summary"),
            "pattern": re.compile(r"(?i)\b(?P<product>MariaDB|MySQL)(?:[ /-](?P<version>[0-9][\w.\-]+))?"),
        },
    ],
    "rtsp": [
        {
            "fields": ("server", "banner"),
            "pattern": re.compile(
                r"(?i)\b(?P<product>LIVE555|GStreamer|VLC|QuickTime Streaming Server|DahuaRtspServer|Hipcam RealServer|Rtsp Server)(?:[ /-](?P<version>[0-9][\w.\-]+))?"
            ),
        },
    ],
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


@dataclass(slots=True)
class UdpProbeResult:
    state: str
    payload: bytes | None = None
    latency_ms: float | None = None
    error: str | None = None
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


def _bitmap_has(bitmap: bytes | bytearray, port: int) -> bool:
    index = port // 8
    shift = port % 8
    if index >= len(bitmap):
        return False
    return bool(bitmap[index] & (1 << shift))


def _bitmap_hex(bitmap: bytearray) -> str:
    return bitmap.hex()


def _port_display_name(service: str) -> str:
    if service == "https":
        return "ssl/http"
    return service


def _display_service_label(service_row: dict[str, Any]) -> str:
    service = _port_display_name(str(service_row.get("service") or "unknown"))
    if service != "unknown" and service_row.get("status") in {"softmatch", "port_hint", "syn_ack_only", "open_filtered"}:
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


def _deep_merge_dict(target: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _deep_merge_dict(target[key], value)
        else:
            target[key] = value
    return target


def _select_timing_profile_name(requested_timing: str, ports: list[int], udp_ports: list[int] | None = None) -> str:
    if requested_timing != "auto":
        return requested_timing
    udp_count = len(udp_ports or [])
    if len(ports) == MAX_PORT or udp_count == MAX_PORT or len(ports) + udp_count >= 4096:
        return "aggressive"
    return "normal"


def _resolve_timing_config(args: argparse.Namespace, ports: list[int], udp_ports: list[int] | None = None) -> dict[str, Any]:
    profile_name = _select_timing_profile_name(args.timing, ports, udp_ports)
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


def _empty_udp_counts() -> dict[str, int]:
    return {
        "identified": 0,
        "softmatch": 0,
        "responsive": 0,
        "open_filtered": 0,
        "closed": 0,
        "no_response": 0,
        "error": 0,
    }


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
    if lower.startswith("+pong") or lower.startswith("-noauth") or lower.startswith("-err"):
        return "redis", hints
    if lower.startswith("rtsp/1.0"):
        return "rtsp", hints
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


def _apply_version_fingerprints(service_row: dict[str, Any]) -> dict[str, Any]:
    service = str(service_row.get("service") or "unknown")
    metadata = dict(service_row.get("metadata") or {})
    if service == "https":
        candidate_rules = VERSION_FINGERPRINT_RULES.get("https", [])
    else:
        candidate_rules = VERSION_FINGERPRINT_RULES.get(service, [])
    for rule in candidate_rules:
        for field in rule.get("fields", ()):
            value = metadata.get(field)
            if value is None and field in {"banner", "summary"}:
                value = service_row.get(field)
            if not value:
                continue
            match = rule["pattern"].search(str(value))
            if not match:
                continue
            product = match.groupdict().get("product") or rule.get("default_product")
            version = match.groupdict().get("version")
            info = match.groupdict().get("info")
            if product and not metadata.get("product"):
                metadata["product"] = product
            if version and not metadata.get("version"):
                metadata["version"] = version
            if info and not metadata.get("info"):
                metadata["info"] = info
            break
    service_row["metadata"] = metadata
    return service_row


def _parse_mysql_handshake(data: bytes) -> dict[str, Any] | None:
    if len(data) < 6:
        return None
    payload_length = data[0] | (data[1] << 8) | (data[2] << 16)
    if payload_length <= 0 or len(data) < payload_length + 4:
        return None
    payload = data[4:4 + payload_length]
    if not payload:
        return None
    protocol_version = payload[0]
    if protocol_version == 0 or protocol_version > 0x20:
        return None
    try:
        version_end = payload.index(b"\x00", 1)
    except ValueError:
        return None
    version_text = _decode_text(payload[1:version_end]).strip()
    if not version_text:
        return None
    product = "MariaDB" if "mariadb" in version_text.lower() else "MySQL"
    return {
        "protocol_version": protocol_version,
        "product": product,
        "version": version_text,
        "banner": f"{product} handshake protocol {protocol_version}",
    }


def _parse_rtsp_response(data: bytes) -> dict[str, Any] | None:
    text = _decode_text(data)
    if not text.upper().startswith("RTSP/"):
        return None
    head, _, _ = text.partition("\r\n\r\n")
    lines = [line.strip() for line in head.split("\r\n") if line.strip()]
    if not lines:
        return None
    status_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    return {"status_line": status_line, "headers": headers}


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


def _service_evidence(service_row: dict[str, Any]) -> list[str]:
    metadata = dict(service_row.get("metadata") or {})
    evidence: list[str] = []
    summary = str(service_row.get("summary") or "").strip()
    banner = str(service_row.get("banner") or "").strip()
    if summary:
        evidence.append(summary)
    if banner and banner != summary:
        evidence.append(f"banner={banner}")
    for key in (
        "product",
        "version",
        "server",
        "title",
        "tls_version",
        "cipher",
        "nmap_probe",
        "builtin_probe",
        "discovery_reason",
        "connect_evidence",
        "info",
        "os_hint",
        "device_type_hint",
    ):
        value = metadata.get(key)
        if value:
            evidence.append(f"{key}={value}")
    return list(dict.fromkeys(evidence))


def _summarize_os_profile(os_profile: dict[str, Any] | None) -> dict[str, Any] | None:
    if not os_profile:
        return None
    match_points = os_profile.get("match_points")
    possible_points = os_profile.get("possible_points")
    evidence: list[str] = []
    if match_points is not None and possible_points is not None:
        evidence.append(f"match_points={match_points}/{possible_points}")
    if os_profile.get("open_ports"):
        evidence.append("open_ports=" + ",".join(str(port) for port in os_profile.get("open_ports") or []))
    return {
        "name": os_profile.get("name"),
        "accuracy": os_profile.get("accuracy"),
        "vendor": os_profile.get("vendor"),
        "os_family": os_profile.get("os_family"),
        "generation": os_profile.get("generation"),
        "device_type": os_profile.get("device_type"),
        "cpes": list(os_profile.get("cpes") or []),
        "evidence": evidence,
    }


def _summarize_target_state(target: dict[str, Any]) -> dict[str, Any]:
    services = sorted(
        list(target.get("services") or []),
        key=lambda row: (int(row.get("port", 0)), str(row.get("transport") or "tcp")),
    )
    discovery = dict(target.get("discovery") or {})
    service_keys = {
        (int(row.get("port", 0)), str(row.get("transport") or "tcp"))
        for row in services
    }

    open_ports: list[str] = [f"{int(port)}/tcp" for port in discovery.get("open_ports") or []]
    for row in services:
        port = int(row.get("port", 0))
        transport = str(row.get("transport") or "tcp")
        label = f"{port}/{transport}"
        if transport == "udp" or (port, transport) not in service_keys:
            if label not in open_ports:
                open_ports.append(label)
        elif label not in open_ports:
            open_ports.append(label)

    port_service_map = [
        {
            "port": f"{int(row.get('port', 0))}/{str(row.get('transport') or 'tcp')}",
            "service": row.get("service") or "unknown",
            "status": row.get("status"),
            "version": _service_version(row) or None,
            "evidence": _service_evidence(row),
        }
        for row in services
    ]

    open_services = list(
        dict.fromkeys(
            str(row.get("service") or "unknown")
            for row in services
            if str(row.get("service") or "unknown") != "unknown"
        )
    )
    os_summary = _summarize_os_profile(target.get("os_profile"))
    device_profile = dict(target.get("device_profile") or {})
    return {
        "ip": target.get("ip"),
        "status": target.get("status"),
        "os": os_summary,
        "open_ports": open_ports,
        "open_services": open_services,
        "port_service_map": port_service_map,
        "judgment_evidence": {
            "device_profile": list(device_profile.get("evidence") or []),
            "os": list((os_summary or {}).get("evidence") or []),
        },
        "error": target.get("error"),
    }


def _summarize_state_report(data: dict[str, Any]) -> dict[str, Any]:
    targets = data.get("targets") or {}
    ordered_targets = data.get("targets_order") or list(targets)
    return {
        "task_id": data.get("task_id"),
        "status": data.get("status"),
        "created_at": data.get("created_at"),
        "updated_at": data.get("updated_at"),
        "completed_at": data.get("completed_at"),
        "target_count": len(ordered_targets),
        "results": {
            ip: _summarize_target_state(targets[ip])
            for ip in ordered_targets
            if ip in targets
        },
    }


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
        self.runtime_state_file = self.task_dir / "runtime_state.json"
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
                    "udp": {
                        "completed": False,
                        "updated_at": now,
                        "scanned_ports": 0,
                        "responsive_ports": 0,
                        "counts": _empty_udp_counts(),
                        "services": [],
                        "observed_ports": [],
                    },
                    "services": [],
                    "service_status_counts": {},
                    "device_profile": None,
                    "error": None,
                }
                for ip in ordered_targets
            },
        }
        if self.runtime_state_file.exists() or self.state_file.exists():
            self.load()
        else:
            self.save()

    def load(self) -> None:
        source = self.runtime_state_file if self.runtime_state_file.exists() else self.state_file
        try:
            self.data = json.loads(source.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ServiceIdentifyError(f"读取状态文件失败: {source}: {exc}") from exc

    def save(self) -> None:
        self.data["updated_at"] = _ts_now()
        self.runtime_state_file.write_text(
            json.dumps(self.data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        self.state_file.write_text(
            json.dumps(_summarize_state_report(self.data), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    async def update_target(self, ip: str, payload: dict[str, Any]) -> None:
        async with self._lock:
            self.data["targets"][ip] = payload
            self.save()

    async def patch_target(self, ip: str, patch: dict[str, Any]) -> None:
        async with self._lock:
            current = self.data["targets"].setdefault(ip, {})
            _deep_merge_dict(current, patch)
            current["updated_at"] = _ts_now()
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
        udp_concurrency: int | None = None,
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
        self.udp_concurrency = max(1, int(udp_concurrency or min(64, max(16, discovery_concurrency // 8 or 16))))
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
    def default_udp_ports() -> list[int]:
        ports = set(UDP_DEFAULT_PORTS_EXTRA)
        probes = NmapServiceProbes.load()
        if probes is not None:
            ports.update(probes.ports_for_protocol("UDP"))
        return sorted(port for port in ports if 1 <= port <= MAX_PORT)

    @staticmethod
    def resolve_udp_ports(spec: str | None) -> tuple[list[int], bool, str]:
        text = (spec or "").strip().lower()
        if text in {"", "default", "udp-default", "udp_default"}:
            return ServiceIdentifier.default_udp_ports(), False, "default"
        if text in {"none", "off", "disable", "disabled"}:
            return [], False, "none"
        ports = ServiceIdentifier.parse_ports(spec)
        scan_mode = "all" if text == "all" else "custom"
        report_no_response = scan_mode == "custom" and len(ports) <= SMALL_UDP_NO_RESPONSE_REPORT_LIMIT
        return ports, report_no_response, scan_mode

    @staticmethod
    def parse_udp_ports(spec: str | None) -> list[int]:
        return ServiceIdentifier.resolve_udp_ports(spec)[0]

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
        udp_ports: list[int] | None = None,
        udp_report_no_response: bool = False,
        udp_scan_mode: str = "custom",
        max_workers: int = 8,
        task_id: str | None = None,
        resume: bool = True,
        service_detection: bool = True,
        os_detection: bool = True,
        on_target_complete: Callable[[dict[str, Any]], None] | None = None,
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
                "udp_concurrency": self.udp_concurrency,
                "service_detection": service_detection,
                "os_detection": os_detection,
                "udp_port_count": len(udp_ports or []),
                "udp_ports_preview": _preview_ports(udp_ports or []),
                "udp_scan_mode": udp_scan_mode,
                "udp_report_no_response": udp_report_no_response,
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
                udp_ports=sorted(set(udp_ports or [])),
                udp_report_no_response=udp_report_no_response,
                on_target_complete=on_target_complete,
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
            "udp_concurrency": self.udp_concurrency,
            "service_detection": service_detection,
            "os_detection": os_detection,
            "udp_port_count": len(udp_ports or []),
            "udp_ports_preview": _preview_ports(sorted(set(udp_ports or []))),
            "udp_scan_mode": udp_scan_mode,
            "udp_report_no_response": udp_report_no_response,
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
        udp_ports: list[int],
        udp_report_no_response: bool,
        on_target_complete: Callable[[dict[str, Any]], None] | None,
    ) -> list[dict[str, Any]]:
        semaphore = asyncio.Semaphore(max_workers)
        results_by_ip: dict[str, dict[str, Any]] = {}

        async def scan_one(ip: str) -> None:
            async with semaphore:
                entry = state.data["targets"].get(ip, {})
                if resume and entry.get("status") == "completed":
                    finalized = self._finalize_result_from_state(entry)
                    results_by_ip[ip] = finalized
                    if on_target_complete is not None:
                        on_target_complete(finalized)
                    return
                await state.patch_target(ip, {"status": "running"})
                try:
                    target_payload = await self._scan_target(
                        ip,
                        ordered_ports,
                        state=state,
                        resume_entry=entry if resume else None,
                        service_detection=service_detection,
                        os_detection=os_detection,
                        udp_ports=udp_ports,
                        udp_report_no_response=udp_report_no_response,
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
                finalized = self._finalize_result_from_state(target_payload)
                results_by_ip[ip] = finalized
                if on_target_complete is not None:
                    on_target_complete(finalized)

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
        state: _StateStore,
        resume_entry: dict[str, Any] | None,
        service_detection: bool,
        os_detection: bool,
        udp_ports: list[int],
        udp_report_no_response: bool,
    ) -> dict[str, Any]:
        resume_entry = dict(resume_entry or {})
        resume_discovery = dict(resume_entry.get("discovery") or {})
        resume_fingerprint = dict(resume_entry.get("fingerprint") or {})
        discovery = await self._discover_ports(
            ip,
            ordered_ports,
            resume_state=resume_discovery,
            progress_cb=lambda snapshot: state.patch_target(
                ip,
                {
                    "progress": {
                        "discovery_scanned_ports": snapshot["scanned_ports"],
                        "discovery_pct": round((snapshot["scanned_ports"] / max(1, len(ordered_ports))) * 100.0, 2),
                        "open_ports": len(snapshot["open_ports"]),
                    },
                    "discovery": {
                        "completed": snapshot["scanned_ports"] >= len(ordered_ports),
                        "updated_at": _ts_now(),
                        "scanned_bitmap": snapshot["scanned_bitmap"],
                        "state_bitmaps": snapshot["state_bitmaps"],
                        "counts": snapshot["counts"],
                        "open_ports_preview": snapshot["open_ports"][:32],
                        "open_port_count": len(snapshot["open_ports"]),
                        "scanned_ports": snapshot["scanned_ports"],
                        "observed_ports": snapshot["observed_ports"],
                    },
                },
            ),
        )
        existing_services = dict(resume_fingerprint.get("services") or {})
        services: list[dict[str, Any]] = [existing_services[key] for key in sorted(existing_services, key=lambda item: int(item))]
        service_status_counts: dict[str, int] = dict(
            resume_entry.get("service_status_counts") or resume_fingerprint.get("counts") or {}
        )
        fingerprint_bitmap = bytearray.fromhex(
            str(resume_fingerprint.get("scanned_bitmap") or _bitmap_hex(bytearray(BITMAP_BYTES)))
        )
        service_map: dict[str, dict[str, Any]] = dict(existing_services)
        open_port_meta = {
            int(row["port"]): row
            for row in discovery["observed_ports"]
            if row.get("state") == "open"
        }

        if service_detection:
            already_scanned_tcp = {int(port_text) for port_text in service_map}
            pending_tcp_ports = [port for port in discovery["open_ports"] if port not in already_scanned_tcp]
            for idx, port in enumerate(pending_tcp_ports):
                if idx or services:
                    await asyncio.sleep(self._rand.randint(*self.inter_port_delay_ms) / 1000.0)
                svc = await self._identify_open_port(ip, port, discovery_meta=open_port_meta.get(port))
                services.append(svc)
                service_map[str(port)] = svc
                _set_bitmap(fingerprint_bitmap, port)
                status = svc.get("status", "unknown")
                service_status_counts[status] = service_status_counts.get(status, 0) + 1
                await state.patch_target(
                    ip,
                    {
                        "progress": {
                            "open_ports": len(discovery["open_ports"]),
                            "fingerprint_scanned_ports": len(service_map),
                            "fingerprint_pct": round((len(service_map) / max(1, len(discovery["open_ports"]))) * 100.0, 2),
                        },
                        "fingerprint": {
                            "updated_at": _ts_now(),
                            "scanned_bitmap": _bitmap_hex(fingerprint_bitmap),
                            "services": service_map,
                            "counts": service_status_counts,
                        },
                        "services": services,
                        "service_status_counts": service_status_counts,
                    },
                )

            udp_state = dict(resume_entry.get("udp") or {})
            udp_observed_map = {
                str(int(item["port"])): item
                for item in (udp_state.get("observed_ports") or [])
                if "port" in item
            }
            pending_udp_ports = [port for port in udp_ports if str(port) not in udp_observed_map]
            udp_services = [
                item
                for item in (udp_state.get("services") or [])
                if item.get("transport") == "udp"
            ]
            udp_counts = _empty_udp_counts()
            for key, value in dict(udp_state.get("counts") or {}).items():
                if key in udp_counts:
                    udp_counts[key] = int(value)
            services.extend(udp_services)
            await self._scan_udp_ports(
                ip,
                pending_udp_ports,
                state=state,
                services=services,
                udp_services=udp_services,
                udp_observed_map=udp_observed_map,
                udp_counts=udp_counts,
                service_status_counts=service_status_counts,
                include_no_response=udp_report_no_response,
            )
        else:
            udp_state = dict(resume_entry.get("udp") or {})
            udp_services = list(udp_state.get("services") or [])
            udp_observed_map = {
                str(int(item["port"])): item
                for item in (udp_state.get("observed_ports") or [])
                if "port" in item
            }
            udp_counts = _empty_udp_counts()
            for key, value in dict(udp_state.get("counts") or {}).items():
                if key in udp_counts:
                    udp_counts[key] = int(value)
            services.extend(udp_services)

        os_profile = await self._identify_os_profile(ip, discovery) if os_detection else None
        device_profile = _merge_device_profiles(
            _infer_device_profile(services, discovery["open_ports"]),
            os_profile,
        )
        now = _ts_now()
        services.sort(key=lambda row: (int(row.get("port", 0)), str(row.get("transport") or "tcp")))
        target_payload = {
            "ip": ip,
            "status": "completed",
            "created_at": resume_entry.get("created_at", now),
            "updated_at": now,
            "progress": {
                "discovery_scanned_ports": discovery["scanned_ports"],
                "discovery_pct": 100.0,
                "open_ports": len(discovery["open_ports"]),
                "fingerprint_scanned_ports": len(service_map),
                "fingerprint_pct": 100.0 if discovery["open_ports"] else 0.0,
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
            "udp": {
                "completed": True,
                "updated_at": now,
                "scanned_ports": len(udp_ports),
                "responsive_ports": len(udp_services),
                "counts": udp_counts,
                "services": udp_services,
                "observed_ports": [udp_observed_map[key] for key in sorted(udp_observed_map, key=lambda item: int(item))],
            },
            "services": services,
            "service_status_counts": service_status_counts,
            "device_profile": device_profile,
            "os_profile": os_profile,
            "error": None,
        }
        return target_payload

    async def _scan_udp_ports(
        self,
        ip: str,
        pending_udp_ports: list[int],
        *,
        state: _StateStore,
        services: list[dict[str, Any]],
        udp_services: list[dict[str, Any]],
        udp_observed_map: dict[str, dict[str, Any]],
        udp_counts: dict[str, int],
        service_status_counts: dict[str, int],
        include_no_response: bool,
    ) -> None:
        if not pending_udp_ports:
            return

        semaphore = asyncio.Semaphore(self.udp_concurrency)
        patch_interval = max(8, min(self.udp_concurrency, 32))

        async def scan_one(port: int) -> tuple[int, dict[str, Any]]:
            async with semaphore:
                return port, await self._identify_udp_port(ip, port, include_no_response=include_no_response)

        async def flush_state() -> None:
            await state.patch_target(
                ip,
                {
                    "udp": {
                        "updated_at": _ts_now(),
                        "scanned_ports": len(udp_observed_map),
                        "responsive_ports": len(udp_services),
                        "counts": udp_counts,
                        "services": sorted(udp_services, key=lambda row: int(row.get("port", 0))),
                        "observed_ports": [udp_observed_map[key] for key in sorted(udp_observed_map, key=lambda item: int(item))],
                    },
                    "services": sorted(services, key=lambda row: (int(row.get("port", 0)), str(row.get("transport") or "tcp"))),
                    "service_status_counts": service_status_counts,
                },
            )

        completed = 0
        futures = [asyncio.create_task(scan_one(port)) for port in pending_udp_ports]
        try:
            for future in asyncio.as_completed(futures):
                port, udp_result = await future
                observation = dict(udp_result.get("observation") or {"port": port, "state": "error"})
                udp_observed_map[str(port)] = observation
                observed_state = str(observation.get("state") or "error")
                if observed_state not in udp_counts:
                    observed_state = "error"
                    observation["state"] = observed_state
                udp_counts[observed_state] += 1

                udp_svc = udp_result.get("service")
                if udp_svc is not None:
                    udp_services.append(udp_svc)
                    services.append(udp_svc)
                    status = str(udp_svc.get("status") or "unknown")
                    service_status_counts[status] = service_status_counts.get(status, 0) + 1

                completed += 1
                if udp_svc is not None or completed % patch_interval == 0 or completed == len(pending_udp_ports):
                    await flush_state()
        finally:
            for future in futures:
                if not future.done():
                    future.cancel()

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

    def _resume_discovery_state(
        self,
        ordered_ports: list[int],
        resume_state: dict[str, Any] | None,
    ) -> tuple[bytearray, dict[str, bytearray], dict[str, int], dict[int, dict[str, Any]], list[int], list[int]]:
        scanned_bitmap = bytearray(BITMAP_BYTES)
        bitmaps = {name: bytearray(BITMAP_BYTES) for name in ("open", "closed", "filtered", "timeout", "error")}
        counts = {name: 0 for name in ("open", "closed", "filtered", "timeout", "error")}
        observed_by_port: dict[int, dict[str, Any]] = {}
        if resume_state:
            try:
                scanned_bitmap = bytearray.fromhex(str(resume_state.get("scanned_bitmap") or _bitmap_hex(scanned_bitmap)))
            except ValueError:
                scanned_bitmap = bytearray(BITMAP_BYTES)
            for state_name in bitmaps:
                try:
                    bitmaps[state_name] = bytearray.fromhex(
                        str((resume_state.get("state_bitmaps") or {}).get(state_name) or _bitmap_hex(bitmaps[state_name]))
                    )
                except ValueError:
                    bitmaps[state_name] = bytearray(BITMAP_BYTES)
            stored_counts = resume_state.get("counts") or {}
            counts.update({name: int(stored_counts.get(name) or 0) for name in counts})
            for row in resume_state.get("observed_ports") or []:
                try:
                    observed_by_port[int(row["port"])] = row
                except Exception:
                    continue
        open_ports = sorted(port for port in ordered_ports if _bitmap_has(bitmaps["open"], port))
        remaining_ports = [port for port in ordered_ports if not _bitmap_has(scanned_bitmap, port)]
        return scanned_bitmap, bitmaps, counts, observed_by_port, open_ports, remaining_ports

    @staticmethod
    def _discovery_snapshot(
        *,
        counts: dict[str, int],
        open_ports: list[int],
        scanned_bitmap: bytearray,
        bitmaps: dict[str, bytearray],
        observed_by_port: dict[int, dict[str, Any]],
    ) -> dict[str, Any]:
        observed_ports = [observed_by_port[port] for port in sorted(observed_by_port)]
        return {
            "counts": dict(counts),
            "open_ports": sorted(open_ports),
            "scanned_ports": sum(counts.values()),
            "scanned_bitmap": _bitmap_hex(scanned_bitmap),
            "state_bitmaps": {name: _bitmap_hex(bitmap) for name, bitmap in bitmaps.items()},
            "observed_ports": observed_ports,
        }

    async def _discover_ports(
        self,
        ip: str,
        ordered_ports: list[int],
        *,
        resume_state: dict[str, Any] | None = None,
        progress_cb: Any | None = None,
    ) -> dict[str, Any]:
        if self._effective_discovery_mode() == "syn":
            return await self._discover_ports_syn(ip, ordered_ports, resume_state=resume_state, progress_cb=progress_cb)
        scanned_bitmap, bitmaps, counts, observed_by_port, open_ports, remaining_ports = self._resume_discovery_state(
            ordered_ports,
            resume_state,
        )
        sem = asyncio.Semaphore(self.discovery_concurrency)

        async def check_with_sem(port: int) -> PortCheckResult:
            async with sem:
                return await self._check_port(ip, port)

        if not remaining_ports:
            return self._discovery_snapshot(
                counts=counts,
                open_ports=open_ports,
                scanned_bitmap=scanned_bitmap,
                bitmaps=bitmaps,
                observed_by_port=observed_by_port,
            )

        for batch in _chunked(remaining_ports, self.discovery_batch_size):
            results = await asyncio.gather(*(check_with_sem(port) for port in batch))
            for item in results:
                _set_bitmap(scanned_bitmap, item.port)
                state_name = item.state if item.state in bitmaps else "error"
                _set_bitmap(bitmaps[state_name], item.port)
                counts[state_name] += 1
                if state_name == "open" and item.port not in open_ports:
                    open_ports.append(item.port)
                if state_name in {"open", "closed", "error"} or len(ordered_ports) <= 64:
                    observed_by_port[item.port] = {
                        "port": item.port,
                        "state": state_name,
                        "latency_ms": item.latency_ms,
                        "error": item.error,
                        "reason": item.reason,
                    }
            if progress_cb is not None:
                await progress_cb(
                    self._discovery_snapshot(
                        counts=counts,
                        open_ports=open_ports,
                        scanned_bitmap=scanned_bitmap,
                        bitmaps=bitmaps,
                        observed_by_port=observed_by_port,
                    )
                )
            await asyncio.sleep(self._rand.randint(*self.discovery_batch_jitter_ms) / 1000.0)

        return self._discovery_snapshot(
            counts=counts,
            open_ports=open_ports,
            scanned_bitmap=scanned_bitmap,
            bitmaps=bitmaps,
            observed_by_port=observed_by_port,
        )

    async def _discover_ports_syn(
        self,
        ip: str,
        ordered_ports: list[int],
        *,
        resume_state: dict[str, Any] | None = None,
        progress_cb: Any | None = None,
    ) -> dict[str, Any]:
        scanned_bitmap, bitmaps, counts, observed_by_port, open_ports, remaining_ports = self._resume_discovery_state(
            ordered_ports,
            resume_state,
        )

        if not remaining_ports:
            return self._discovery_snapshot(
                counts=counts,
                open_ports=open_ports,
                scanned_bitmap=scanned_bitmap,
                bitmaps=bitmaps,
                observed_by_port=observed_by_port,
            )

        for batch in _chunked(remaining_ports, self.discovery_batch_size):
            results = await asyncio.to_thread(self._syn_scan_batch, ip, batch)
            for item in results:
                _set_bitmap(scanned_bitmap, item.port)
                state_name = item.state if item.state in bitmaps else "error"
                _set_bitmap(bitmaps[state_name], item.port)
                counts[state_name] += 1
                if state_name == "open" and item.port not in open_ports:
                    open_ports.append(item.port)
                if state_name in {"open", "closed", "filtered", "error"} or len(ordered_ports) <= 64:
                    observed_by_port[item.port] = {
                        "port": item.port,
                        "state": state_name,
                        "latency_ms": item.latency_ms,
                        "error": item.error,
                        "reason": item.reason,
                    }
            if progress_cb is not None:
                await progress_cb(
                    self._discovery_snapshot(
                        counts=counts,
                        open_ports=open_ports,
                        scanned_bitmap=scanned_bitmap,
                        bitmaps=bitmaps,
                        observed_by_port=observed_by_port,
                    )
                )
            await asyncio.sleep(self._rand.randint(*self.discovery_batch_jitter_ms) / 1000.0)

        return self._discovery_snapshot(
            counts=counts,
            open_ports=open_ports,
            scanned_bitmap=scanned_bitmap,
            bitmaps=bitmaps,
            observed_by_port=observed_by_port,
        )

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
                return self._finalize_service_row(ssh)
            if discovery_reason == "syn-ack":
                ssh = await self._probe_ssh_raw(ip, port)
                if ssh:
                    return self._finalize_service_row(ssh)

        if port in TLS_HINT_PORTS:
            tls = await self._probe_tls(ip, port, try_http=True)
            if tls:
                return self._finalize_service_row(tls)
            http = await self._probe_http(ip, port)
            if http:
                return self._finalize_service_row(http)

        if port in HTTP_HINT_PORTS:
            http = await self._probe_http(ip, port)
            if http:
                if "https port" in str(http.get("summary", "")).lower():
                    tls = await self._probe_tls(ip, port, try_http=True)
                    if tls:
                        return self._finalize_service_row(tls)
                return self._finalize_service_row(http)
            tls = await self._probe_tls(ip, port, try_http=True)
            if tls:
                return self._finalize_service_row(tls)

        if port in SMTP_HINT_PORTS:
            smtp = await self._probe_smtp(ip, port)
            if smtp:
                return self._finalize_service_row(smtp)
        if port in REDIS_HINT_PORTS:
            redis = await self._probe_redis(ip, port)
            if redis:
                return self._finalize_service_row(redis)
        if port in MYSQL_HINT_PORTS:
            mysql = await self._probe_mysql(ip, port)
            if mysql:
                return self._finalize_service_row(mysql)
        if port in RTSP_HINT_PORTS:
            rtsp = await self._probe_rtsp(ip, port)
            if rtsp:
                return self._finalize_service_row(rtsp)

        ssh = await self._probe_ssh(ip, port)
        if ssh:
            return self._finalize_service_row(ssh)
        smtp = await self._probe_smtp(ip, port)
        if smtp:
            return self._finalize_service_row(smtp)
        redis = await self._probe_redis(ip, port)
        if redis:
            return self._finalize_service_row(redis)
        mysql = await self._probe_mysql(ip, port)
        if mysql:
            return self._finalize_service_row(mysql)
        rtsp = await self._probe_rtsp(ip, port)
        if rtsp:
            return self._finalize_service_row(rtsp)
        banner = await self._probe_banner(ip, port)
        if banner:
            return self._finalize_service_row(banner)
        if discovery_reason == "syn-ack":
            raw_banner = await self._probe_banner_raw(ip, port)
            if raw_banner:
                return self._finalize_service_row(raw_banner)
        http = await self._probe_http(ip, port)
        if http:
            if "https port" in str(http.get("summary", "")).lower():
                tls = await self._probe_tls(ip, port, try_http=True)
                if tls:
                    return self._finalize_service_row(tls)
            return self._finalize_service_row(http)
        tls = await self._probe_tls(ip, port, try_http=True)
        if tls:
            return self._finalize_service_row(tls)
        nmap_probe = await self._probe_with_nmap_service_probes(ip, port)
        if nmap_probe:
            return self._finalize_service_row(nmap_probe)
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

    def _finalize_service_row(self, service_row: dict[str, Any]) -> dict[str, Any]:
        finalized = _apply_version_fingerprints(dict(service_row))
        metadata = dict(finalized.get("metadata") or {})
        finalized["metadata"] = metadata
        finalized["device_hints"] = _device_hints_from_metadata(str(finalized.get("service") or "unknown"), metadata)
        hints = finalized.get("device_hints") or []
        finalized["device_hint"] = hints[0] if hints else None
        return finalized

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

    def _udp_outcome(
        self,
        port: int,
        state: str,
        *,
        service: dict[str, Any] | None = None,
        latency_ms: float | None = None,
        reason: str | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        return {
            "state": state,
            "observation": {
                "port": port,
                "state": state,
                "latency_ms": latency_ms,
                "reason": reason,
                "error": error,
            },
            "service": self._finalize_service_row(service) if service is not None else None,
        }

    def _build_udp_service_row(
        self,
        port: int,
        *,
        service: str,
        status: str,
        summary: str,
        banner: str | None,
        metadata: dict[str, Any] | None = None,
        latency_ms: float | None = None,
    ) -> dict[str, Any]:
        return {
            "port": port,
            "transport": "udp",
            "service": self._normalize_service_name(service),
            "status": status,
            "summary": summary,
            "banner": banner,
            "metadata": metadata or {},
            "latency_ms": latency_ms,
            "device_hints": [],
            "device_hint": None,
        }

    @staticmethod
    def _udp_response_preview(payload: bytes) -> str:
        return _normalize_whitespace(_decode_text(payload[:160]))

    @staticmethod
    def _extract_text_header(text: str, header: str) -> str | None:
        match = re.search(rf"(?im)^{re.escape(header)}\s*:\s*(.+)$", text)
        if not match:
            return None
        value = _normalize_whitespace(match.group(1))
        return value or None

    def _udp_builtin_probe_payloads(self, ip: str, port: int) -> list[tuple[str, bytes]]:
        if port == 53:
            return [
                (
                    "dns-version-bind",
                    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03",
                )
            ]
        if port == 69:
            return [("tftp-rrq", b"\x00\x01nmap.txt\x00octet\x00")]
        if port == 123:
            return [
                (
                    "ntp-request",
                    b"\xe3\x00\x04\xfa\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                    b"\x00\x00\x00\x00\x00\x00\x00\x00\xc5\x4f\x23\x4b\x71\xb1\x52\xf3",
                )
            ]
        if port in {161, 162}:
            return [
                (
                    "snmp-public",
                    b"0\x82\x00/\x02\x01\x00\x04\x06public\xa0\x82\x00 \x02\x04L3\xa7V\x02\x01\x00"
                    b"\x02\x01\x000\x82\x00\x100\x82\x00\x0c\x06\x08+\x06\x01\x02\x01\x01\x05\x00\x05\x00",
                )
            ]
        if port == 389:
            return [
                (
                    "cldap-search",
                    b"\x30\x84\x00\x00\x00\x2d\x02\x01\x07\x63\x84\x00\x00\x00\x24\x04\x00\x0a\x01\x00"
                    b"\x0a\x01\x00\x02\x01\x00\x02\x01\x64\x01\x01\x00\x87\x0bobjectClass\x30\x84\x00\x00\x00\x00",
                )
            ]
        if port == 623:
            return [("ipmi-rmcp", b"\x06\x00\xff\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09\x20\x18\xc8\x81\x00\x38\x8e\x04\xb5")]
        if port == 1434:
            return [("sqlping", b"\x02")]
        if port in {1900, 3702}:
            return [
                (
                    "ssdp-discover",
                    (
                        f"M-SEARCH * HTTP/1.1\r\nHOST: [{ip}]:1900\r\nMAN: \"ssdp:discover\"\r\n"
                        f"MX: 1\r\nST: ssdp:all\r\n\r\n"
                    ).encode(),
                )
            ]
        if port in {3478, 3479}:
            return [("stun-binding", b"\x00\x01\x00\x00\x21\x12\xa4\x42abcdefghijkl")]
        if port == 5353:
            return [
                (
                    "dns-sd",
                    b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                    b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01",
                )
            ]
        if port in {5060, 5061}:
            return [
                (
                    "sip-options",
                    b"OPTIONS sip:nm SIP/2.0\r\n"
                    b"Via: SIP/2.0/UDP nm;branch=foo;rport\r\n"
                    b"From: <sip:nm@nm>;tag=root\r\n"
                    b"To: <sip:nm2@nm2>\r\n"
                    b"Call-ID: 50000\r\n"
                    b"CSeq: 42 OPTIONS\r\n"
                    b"Max-Forwards: 70\r\n"
                    b"Content-Length: 0\r\n"
                    b"Contact: <sip:nm@nm>\r\n"
                    b"Accept: application/sdp\r\n\r\n",
                )
            ]
        if port in {5683, 5684}:
            return [("coap-core", b"@\x01\x01\xce\xbb.well-known\x04core")]
        if port == 11211:
            return [("memcached-stats", b"stats\r\n")]
        return []

    def _match_builtin_udp_signature(self, port: int, response: bytes) -> dict[str, Any] | None:
        preview = self._udp_response_preview(response)
        text = _decode_text(response[:512])
        text_upper = text.upper()

        if len(response) >= 12:
            flags = struct.unpack("!H", response[2:4])[0]
            if flags & 0x8000:
                service = "dns"
                if port == 5353:
                    service = "mdns"
                elif port == 5355:
                    service = "llmnr"
                banner = preview or service.upper()
                return self._build_udp_service_row(
                    port,
                    service=service,
                    status="identified",
                    summary=f"{service.upper()} response received",
                    banner=banner,
                    metadata={
                        "transaction_id": response[:2].hex(),
                        "flags": format(flags, "04x"),
                        "banner": banner,
                    },
                )

        if port == 69 and len(response) >= 4:
            opcode = struct.unpack("!H", response[:2])[0]
            if opcode in {3, 5}:
                return self._build_udp_service_row(
                    port,
                    service="tftp",
                    status="identified",
                    summary="TFTP response received",
                    banner=preview or "TFTP",
                    metadata={"opcode": opcode},
                )

        if port == 123 and len(response) >= 48:
            version = (response[0] >> 3) & 0x07
            mode = response[0] & 0x07
            stratum = int(response[1])
            return self._build_udp_service_row(
                port,
                service="ntp",
                status="identified",
                summary=f"NTP response received; version={version}; mode={mode}; stratum={stratum}",
                banner=f"NTP v{version}",
                metadata={"version": version, "mode": mode, "stratum": stratum},
            )

        if port in {161, 162} and response.startswith(b"\x30"):
            version = None
            if b"\x02\x01\x03" in response[:24]:
                version = "3"
            elif b"\x02\x01\x01" in response[:24]:
                version = "2c"
            elif b"\x02\x01\x00" in response[:24]:
                version = "1"
            return self._build_udp_service_row(
                port,
                service="snmp",
                status="identified",
                summary="SNMP response received",
                banner=preview or "SNMP",
                metadata={"snmp_version": version},
            )

        if port == 389 and response.startswith(b"\x30"):
            return self._build_udp_service_row(
                port,
                service="cldap",
                status="identified",
                summary="CLDAP response received",
                banner=preview or "CLDAP",
                metadata={"banner": preview or None},
            )

        if port == 623 and len(response) >= 4 and response[0] == 0x06 and response[1] == 0x00:
            return self._build_udp_service_row(
                port,
                service="ipmi-rmcp",
                status="identified",
                summary="IPMI RMCP response received",
                banner=preview or "IPMI RMCP",
                metadata={"banner": preview or None},
            )

        if port == 1434 and ("SERVERNAME;" in text_upper or "INSTANCENAME;" in text_upper):
            return self._build_udp_service_row(
                port,
                service="ms-sql-s",
                status="identified",
                summary="SQL Server Browser response received",
                banner=preview or "SQL Server Browser",
                metadata={"banner": preview or None},
            )

        if port in {1900, 3702} and (
            text_upper.startswith("HTTP/1.1")
            or text_upper.startswith("NOTIFY * HTTP/1.1")
            or "SSDP" in text_upper
            or "UPNP" in text_upper
        ):
            server = self._extract_text_header(text, "Server")
            location = self._extract_text_header(text, "Location")
            st_value = self._extract_text_header(text, "ST") or self._extract_text_header(text, "NT")
            summary_bits = [bit for bit in (server, st_value, location) if bit]
            return self._build_udp_service_row(
                port,
                service="ssdp",
                status="identified",
                summary="; ".join(summary_bits) if summary_bits else "SSDP response received",
                banner=preview or "SSDP",
                metadata={"server": server, "location": location, "st": st_value},
            )

        if port in {3478, 3479} and len(response) >= 20 and response[4:8] == b"\x21\x12\xa4\x42":
            return self._build_udp_service_row(
                port,
                service="stun",
                status="identified",
                summary=f"STUN response received; type=0x{response[:2].hex()}",
                banner="STUN",
                metadata={"message_type": response[:2].hex()},
            )

        if port in {5060, 5061} and text.startswith("SIP/2.0"):
            server = self._extract_text_header(text, "Server") or self._extract_text_header(text, "User-Agent")
            status_line = text.splitlines()[0].strip()
            return self._build_udp_service_row(
                port,
                service="sip",
                status="identified",
                summary=server or status_line,
                banner=status_line,
                metadata={"server": server, "status_line": status_line},
            )

        if port in {5683, 5684} and len(response) >= 4 and (response[0] >> 6) == 1:
            code = int(response[1])
            return self._build_udp_service_row(
                port,
                service="coap",
                status="identified",
                summary=f"CoAP response received; code={code >> 5}.{code & 0x1F:02d}",
                banner=preview or "CoAP",
                metadata={"code": code, "token_length": response[0] & 0x0F},
            )

        if port == 11211 and (
            text.startswith("STAT ")
            or text.startswith("VERSION ")
            or text.startswith("ERROR")
            or text.startswith("END")
        ):
            version_match = re.search(r"(?im)^VERSION\s+([^\r\n]+)", text)
            version = version_match.group(1).strip() if version_match else None
            return self._build_udp_service_row(
                port,
                service="memcached",
                status="identified",
                summary=f"memcached {version}" if version else "memcached response received",
                banner=preview or "memcached",
                metadata={"version": version},
            )

        return None

    async def _identify_udp_port(self, ip: str, port: int, *, include_no_response: bool) -> dict[str, Any]:
        direct = await self._probe_udp_with_nmap_service_probes(ip, port)
        if direct is not None:
            return direct
        builtin = await self._probe_udp_with_builtin_payloads(ip, port)
        if builtin is not None:
            return builtin
        if include_no_response:
            return self._udp_outcome(
                port,
                "open_filtered",
                service=self._build_udp_service_row(
                    port,
                    service=UDP_SERVICE_HINTS.get(port, PORT_SERVICE_HINTS.get(port, "unknown")),
                    status="open_filtered",
                    summary="UDP no-response; open|filtered",
                    banner=None,
                    metadata={},
                ),
                reason="no-response",
            )
        return self._udp_outcome(port, "no_response", reason="no-response")

    async def _probe_udp_with_nmap_service_probes(self, ip: str, port: int) -> dict[str, Any] | None:
        if self.nmap_service_probes is None:
            return None
        fallback_service: dict[str, Any] | None = None
        for probe in self.nmap_service_probes.probes_for_port(port, protocol="UDP", limit=12):
            result = await self._send_udp_probe(
                ip,
                port,
                probe.payload,
                wait_s=max(self.read_timeout, probe.totalwaitms / 1000.0),
            )
            if result.state == "closed":
                return self._udp_outcome(port, "closed", latency_ms=result.latency_ms, reason=result.reason, error=result.error)
            if result.state != "responsive" or not result.payload:
                continue
            matched = self.nmap_service_probes.match_probe_response(probe, result.payload)
            if matched:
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
                preview = self._udp_response_preview(result.payload)
                summary_bits = [bit for bit in (metadata["product"], metadata["version"], metadata["info"]) if bit]
                if not summary_bits:
                    summary_bits = [preview or f"Fingerprint probe {probe.name} matched {service}"]
                status = "softmatch" if matched.get("is_soft") else "identified"
                return self._udp_outcome(
                    port,
                    status,
                    service=self._build_udp_service_row(
                        port,
                        service=service,
                        status=status,
                        summary="; ".join(summary_bits),
                        banner=preview if preview and "\x00" not in preview else None,
                        metadata=metadata,
                        latency_ms=result.latency_ms,
                    ),
                    latency_ms=result.latency_ms,
                    reason=f"nmap-probe:{probe.name}",
                )
            builtin = self._match_builtin_udp_signature(port, result.payload)
            if builtin is not None:
                metadata = dict(builtin.get("metadata") or {})
                metadata["nmap_probe"] = probe.name
                builtin["metadata"] = metadata
                builtin["latency_ms"] = result.latency_ms
                return self._udp_outcome(
                    port,
                    "identified",
                    service=builtin,
                    latency_ms=result.latency_ms,
                    reason=f"builtin-signature:{probe.name}",
                )
            if fallback_service is None:
                preview = self._udp_response_preview(result.payload)
                fallback_service = self._build_udp_service_row(
                    port,
                    service=UDP_SERVICE_HINTS.get(port, PORT_SERVICE_HINTS.get(port, "unknown")),
                    status="responsive",
                    summary=preview or f"UDP response received from probe {probe.name}",
                    banner=preview if preview and "\x00" not in preview else None,
                    metadata={"nmap_probe": probe.name, "banner_preview": preview or None},
                    latency_ms=result.latency_ms,
                )
        if fallback_service is None:
            return None
        return self._udp_outcome(
            port,
            "responsive",
            service=fallback_service,
            latency_ms=fallback_service.get("latency_ms"),
            reason="responsive-unmatched",
        )

    async def _probe_udp_with_builtin_payloads(self, ip: str, port: int) -> dict[str, Any] | None:
        fallback_service: dict[str, Any] | None = None
        for probe_name, payload in self._udp_builtin_probe_payloads(ip, port):
            result = await self._send_udp_probe(ip, port, payload)
            if result.state == "closed":
                return self._udp_outcome(port, "closed", latency_ms=result.latency_ms, reason=result.reason, error=result.error)
            if result.state != "responsive" or not result.payload:
                continue
            builtin = self._match_builtin_udp_signature(port, result.payload)
            if builtin is not None:
                metadata = dict(builtin.get("metadata") or {})
                metadata["builtin_probe"] = probe_name
                builtin["metadata"] = metadata
                builtin["latency_ms"] = result.latency_ms
                return self._udp_outcome(
                    port,
                    "identified",
                    service=builtin,
                    latency_ms=result.latency_ms,
                    reason=f"builtin-probe:{probe_name}",
                )
            if fallback_service is None:
                preview = self._udp_response_preview(result.payload)
                fallback_service = self._build_udp_service_row(
                    port,
                    service=UDP_SERVICE_HINTS.get(port, PORT_SERVICE_HINTS.get(port, "unknown")),
                    status="responsive",
                    summary=preview or f"UDP response received from probe {probe_name}",
                    banner=preview if preview and "\x00" not in preview else None,
                    metadata={"builtin_probe": probe_name, "banner_preview": preview or None},
                    latency_ms=result.latency_ms,
                )
        if fallback_service is None:
            return None
        return self._udp_outcome(
            port,
            "responsive",
            service=fallback_service,
            latency_ms=fallback_service.get("latency_ms"),
            reason="responsive-builtin",
        )

    async def _send_udp_probe(self, ip: str, port: int, payload: bytes, *, wait_s: float | None = None) -> UdpProbeResult:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sock.setblocking(False)
        started = time.perf_counter()
        try:
            await loop.sock_connect(sock, (ip, port, 0, 0))
            await loop.sock_sendall(sock, payload)
            data = await asyncio.wait_for(loop.sock_recv(sock, TEXT_BANNER_LIMIT), timeout=max(wait_s or self.read_timeout, 0.5))
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            return UdpProbeResult(state="responsive", payload=data or None, latency_ms=latency_ms, reason="response")
        except asyncio.TimeoutError:
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            return UdpProbeResult(state="no_response", latency_ms=latency_ms, reason="no-response")
        except ConnectionRefusedError as exc:
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            return UdpProbeResult(state="closed", latency_ms=latency_ms, error=str(exc), reason="port-unreachable")
        except OSError as exc:
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            if exc.errno in {errno.ECONNREFUSED, errno.ECONNRESET}:
                return UdpProbeResult(state="closed", latency_ms=latency_ms, error=str(exc), reason="port-unreachable")
            return UdpProbeResult(state="error", latency_ms=latency_ms, error=str(exc), reason=f"oserror-{exc.errno}")
        finally:
            sock.close()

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

    async def _probe_smtp(self, ip: str, port: int) -> dict[str, Any] | None:
        started = time.perf_counter()
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip, port=port, family=socket.AF_INET6),
                timeout=self.connect_timeout,
            )
            try:
                data = await asyncio.wait_for(reader.read(512), timeout=min(self.read_timeout, 1.0))
            except asyncio.TimeoutError:
                data = b""
            if not data:
                writer.write(b"EHLO gravity.local\r\n")
                await asyncio.wait_for(writer.drain(), timeout=self.read_timeout)
                data = await asyncio.wait_for(reader.read(1024), timeout=self.read_timeout)
            if not data:
                return None
            banner = _normalize_whitespace(_decode_text(data))
            if not banner.startswith("220") and "smtp" not in banner.lower() and "esmtp" not in banner.lower():
                return None
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            metadata = {"banner": banner, "product": banner}
            return {
                "port": port,
                "transport": "tcp",
                "service": "smtp",
                "status": "identified",
                "summary": banner,
                "banner": banner,
                "metadata": metadata,
                "latency_ms": latency_ms,
                "device_hints": [],
                "device_hint": None,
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

    async def _probe_redis(self, ip: str, port: int) -> dict[str, Any] | None:
        started = time.perf_counter()
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip, port=port, family=socket.AF_INET6),
                timeout=self.connect_timeout,
            )
            writer.write(b"PING\r\n")
            await asyncio.wait_for(writer.drain(), timeout=self.read_timeout)
            data = await asyncio.wait_for(reader.read(512), timeout=self.read_timeout)
            if not data:
                return None
            banner = _normalize_whitespace(_decode_text(data))
            lower = banner.lower()
            if not (lower.startswith("+pong") or lower.startswith("-noauth") or lower.startswith("-err")):
                return None
            info_text = ""
            try:
                writer.write(b"INFO server\r\n")
                await asyncio.wait_for(writer.drain(), timeout=self.read_timeout)
                info_data = await asyncio.wait_for(reader.read(2048), timeout=min(self.read_timeout, 1.5))
                info_text = _normalize_whitespace(_decode_text(info_data))
            except Exception:
                info_text = ""
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            metadata = {
                "banner": banner,
                "info": info_text or banner,
                "product": "Redis",
            }
            summary = info_text.split("redis_version:", 1)[-1].split("\\r\\n", 1)[0] if "redis_version:" in info_text.lower() else banner
            return {
                "port": port,
                "transport": "tcp",
                "service": "redis",
                "status": "identified",
                "summary": summary,
                "banner": banner,
                "metadata": metadata,
                "latency_ms": latency_ms,
                "device_hints": [],
                "device_hint": None,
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

    async def _probe_mysql(self, ip: str, port: int) -> dict[str, Any] | None:
        started = time.perf_counter()
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip, port=port, family=socket.AF_INET6),
                timeout=self.connect_timeout,
            )
            data = await asyncio.wait_for(reader.read(512), timeout=self.read_timeout)
            parsed = _parse_mysql_handshake(data)
            if not parsed:
                return None
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            summary = f"{parsed['product']} {parsed['version']} (protocol {parsed['protocol_version']})"
            return {
                "port": port,
                "transport": "tcp",
                "service": "mysql",
                "status": "identified",
                "summary": summary,
                "banner": parsed["banner"],
                "metadata": parsed,
                "latency_ms": latency_ms,
                "device_hints": [],
                "device_hint": None,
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

    async def _probe_rtsp(self, ip: str, port: int) -> dict[str, Any] | None:
        started = time.perf_counter()
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip, port=port, family=socket.AF_INET6),
                timeout=self.connect_timeout,
            )
            request = (
                "OPTIONS * RTSP/1.0\r\n"
                "CSeq: 1\r\n"
                "User-Agent: gravity-service-identify/1.0\r\n\r\n"
            ).encode()
            writer.write(request)
            await asyncio.wait_for(writer.drain(), timeout=self.read_timeout)
            data = await asyncio.wait_for(reader.read(TEXT_BANNER_LIMIT), timeout=self.read_timeout)
            parsed = _parse_rtsp_response(data)
            if not parsed:
                return None
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            metadata = {
                "status_line": parsed["status_line"],
                "server": parsed["headers"].get("server"),
                "public": parsed["headers"].get("public"),
            }
            return {
                "port": port,
                "transport": "tcp",
                "service": "rtsp",
                "status": "identified",
                "summary": parsed["status_line"],
                "banner": parsed["status_line"],
                "metadata": metadata,
                "latency_ms": latency_ms,
                "device_hints": [],
                "device_hint": None,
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
            "udp": entry.get("udp") or {},
            "services": entry.get("services") or [],
            "service_status_counts": entry.get("service_status_counts") or {},
            "device_profile": entry.get("device_profile"),
            "os_profile": entry.get("os_profile"),
            "error": entry.get("error"),
        }


def format_scan_report(scan_result: dict[str, Any], *, show_closed: bool = True) -> str:
    lines = [format_scan_start(scan_result)]
    service_detection = bool(scan_result.get("service_detection", True))
    for row in scan_result.get("results") or []:
        lines.append(format_target_report(row, show_closed=show_closed, service_detection=service_detection))
    lines.append(format_scan_footer(scan_result))
    return "\n".join(line for line in lines if line)


def format_nmap_report(scan_result: dict[str, Any], *, show_closed: bool = True) -> str:
    return format_scan_report(scan_result, show_closed=show_closed)


def format_scan_start(scan_result: dict[str, Any]) -> str:
    started_at = scan_result.get("started_at") or _ts_now()
    return f"Starting Gravity Service Scan 1.0 at {started_at}"


def format_target_report(
    row: dict[str, Any],
    *,
    show_closed: bool = True,
    service_detection: bool = True,
) -> str:
    ip = row.get("ip") or "<unknown>"
    discovery = row.get("discovery") or {}
    os_profile = row.get("os_profile") or {}
    counts = discovery.get("counts") or {}
    services = row.get("services") or []
    observed = discovery.get("observed_ports") or []
    shown: list[dict[str, Any]] = []
    shown_ports: set[tuple[int, str]] = set()

    for svc in services:
        shown.append(
            {
                "port": svc["port"],
                "transport": svc.get("transport", "tcp"),
                "state": "open",
                "service": _display_service_label(svc),
                "version": _service_version(svc),
                "latency_ms": svc.get("latency_ms"),
            }
        )
        shown_ports.add((int(svc["port"]), str(svc.get("transport", "tcp"))))

    if show_closed:
        for item in observed:
            if item.get("state") != "closed":
                continue
            port = int(item["port"])
            if (port, "tcp") in shown_ports:
                continue
            shown.append(
                {
                    "port": port,
                    "transport": "tcp",
                    "state": "closed",
                    "service": "unknown",
                    "version": "",
                    "latency_ms": item.get("latency_ms"),
                }
            )
            shown_ports.add((port, "tcp"))

    shown.sort(key=lambda item: (int(item["port"]), str(item.get("transport") or "tcp")))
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

    lines = [f"Gravity Service Scan report for {ip}"]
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
            port_text = f"{item['port']}/{item.get('transport', 'tcp')}"
            service = item["service"][:15]
            version = item["version"]
            lines.append(f"{port_text:<8} {item['state']:<6} {service:<15} {version}")
    else:
        lines.append("OS-only fingerprint run; service probing skipped.")
    return "\n".join(lines)


def format_scan_footer(scan_result: dict[str, Any]) -> str:
    started_at = scan_result.get("started_at") or _ts_now()
    completed_at = scan_result.get("completed_at") or _ts_now()
    target_count = len(scan_result.get("results") or [])
    started_ts = datetime.strptime(started_at, ISO_TS)
    completed_ts = datetime.strptime(completed_at, ISO_TS)
    elapsed = max(0.0, (completed_ts - started_ts).total_seconds())
    return "\n".join(
        [
            "Service fingerprinting completed.",
            f"Gravity Service Scan done: {target_count} IP address ({target_count} host up) scanned in {_format_duration(elapsed)}",
        ]
    )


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
    parser = argparse.ArgumentParser(description="IPv6 TCP/UDP 服务探测器，使用本地指纹库做服务与 OS 识别。")
    parser.add_argument("targets", nargs="*", help="一个或多个 IPv6 目标")
    parser.add_argument("-f", "--file", help="目标文件，每行一个 IPv6")
    parser.add_argument("-p", "--ports", default="22,80,81,443,8080,8082,8088,8090", help="端口列表，如 22,80,443 或 all")
    parser.add_argument(
        "--udp-ports",
        default="udp-default",
        help="UDP 端口列表，如 53,123；默认 udp-default，none 关闭，all 为 1-65535",
    )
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
        udp_ports, udp_report_no_response, udp_scan_mode = ServiceIdentifier.resolve_udp_ports(args.udp_ports)
        if args.scan_scope != "service":
            udp_ports = []
            udp_report_no_response = False
            udp_scan_mode = "none"
        timing = _resolve_timing_config(args, ports, udp_ports)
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
        on_target_complete: Callable[[dict[str, Any]], None] | None = None
        if not args.json:
            print(format_scan_start({"started_at": _ts_now()}), flush=True)

            def _stream_target_result(row: dict[str, Any]) -> None:
                print("", flush=True)
                print(
                    format_target_report(
                        row,
                        show_closed=not args.hide_closed,
                        service_detection=args.scan_scope == "service",
                    ),
                    flush=True,
                )

            on_target_complete = _stream_target_result
        result = scanner.identify_targets(
            targets,
            ports=ports,
            udp_ports=udp_ports,
            udp_report_no_response=udp_report_no_response,
            udp_scan_mode=udp_scan_mode,
            max_workers=args.max_workers,
            task_id=args.task_id,
            resume=not args.no_resume,
            service_detection=args.scan_scope == "service",
            os_detection=True,
            on_target_complete=on_target_complete,
        )
        if args.json_out:
            out_path = Path(args.json_out)
            out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print("", flush=True)
            print(format_scan_footer(result))
        return 0
    except ServiceIdentifyError as exc:
        parser.error(str(exc))
    except KeyboardInterrupt:
        return 130
    return 2
