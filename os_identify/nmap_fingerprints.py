"""
nmap_fingerprints.py — nmap OS 指纹库解析与 TCP/IP 特征匹配

支持格式：
  • nmap-os-db  : 纯文本格式，单个指纹块以 "Fingerprint " 分隔
  • nmap-service-probes: 文本格式，匹配规则以 "Probe " 关键字开头
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# ─────────────────────────────────────────────────────────────
# 数据结构
# ─────────────────────────────────────────────────────────────

@dataclass
class Fingerprint:
    """单个 OS 指纹记录"""
    line_no: int
    name: str
    fingerprint_str: str  # 原始指纹字符串
    # TCP 响应特征
    seq_index: int | None = None
    ipid_values: list[int] = field(default_factory=list)
    tcp_timestamp_ok: bool = False
    tcp_options: str = ""
    window_size: int | None = None
    seq: int | None = None
    ack: int | None = None
    flags: str = ""
    icmp: dict = field(default_factory=dict)
    raw: str = ""  # 完整原始块
    # 新增：更多特征
    ttl: int | None = None  # 初始 TTL
    df: bool | None = None  # Don't Fragment
    mss: int | None = None  # Maximum Segment Size
    wscale: int | None = None  # Window Scale
    # 分类特征
    os_class: str = ""  # 如 "Linux", "Windows", "Router", "Embedded"
    vendor: str = ""  # 厂商


@dataclass
class ServiceProbe:
    """单个服务探针规则"""
    probe_name: str
    probe_str: bytes | None = None
    match_rules: list[dict] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    ssl_ports: list[int] = field(default_factory=list)
    total_wait_seconds: int = 5
    tcpWrappedRegex: str = ""
    rare_hostname_matched: str = ""


@dataclass
class ProbeResult:
    """一次 TCP 探针交互的原始响应"""
    raw: bytes = b""
    banner: str = ""
    http_headers: dict = field(default_factory=dict)
    tls_info: dict = field(default_factory=dict)
    ssh_info: dict = field(default_factory=dict)
    matched_service: str = ""
    matched_fingerprint: str = ""
    matched_pattern: str = ""


# ─────────────────────────────────────────────────────────────
# nmap-os-db 解析
# ─────────────────────────────────────────────────────────────

def _parse_seq_line(line: str) -> dict[str, Any]:
    """解析 SEQ/TCP/IPID/ICMP 等单行特征"""
    info: dict[str, Any] = {}
    line = line.strip()
    if line.startswith("#") or not line:
        return info

    parts = re.split(r"\s+(?=\w+=)", line)
    for part in parts:
        if "=" not in part:
            continue
        key, raw_val = part.split("=", 1)
        key = key.strip()
        raw_val = raw_val.strip().rstrip(";")
        val: Any = raw_val

        try:
            if raw_val.startswith("0x"):
                val = int(raw_val, 16)
            elif "," in raw_val:
                parts_list = raw_val.split(",")
                try:
                    val = [int(p.strip(), 0) for p in parts_list]
                except ValueError:
                    val = [v.strip() for v in parts_list]
            else:
                val = int(raw_val, 0)
        except ValueError:
            val = raw_val

        info[key] = val
    return info


def _parse_seq_block(block: str) -> dict[str, Any]:
    """解析整个 SEQ 测试块"""
    result: dict[str, Any] = {}
    for line in block.splitlines():
        info = _parse_seq_line(line)
        result.update(info)
    return result


def _parse_os_db(path: str | Path) -> list[Fingerprint]:
    """
    解析 nmap-os-db 文件，返回指纹列表。
    
    nmap-os-db 格式摘要（单个指纹块）：
      Fingerprint <name>
      (Test (TCP NULL)|(...))?
      Key1=Value1;
      Key2=Value2;
      ...
    
    解析策略：使用正则提取关键特征
    """
    db_path = Path(path)
    if not db_path.exists():
        return []

    fingerprints: list[Fingerprint] = []
    content = db_path.read_text(errors="ignore")

    # 使用正则匹配整个指纹块
    pattern = r"Fingerprint\s+(.+?)\n(.*?)(?=\nFingerprint\s|\Z)"
    for match in re.finditer(pattern, content, re.DOTALL):
        name = match.group(1).strip()
        block = match.group(2)

        fp = _parse_fingerprint_block(name, block, match.start())
        if fp:
            fingerprints.append(fp)

    return fingerprints


def _parse_fingerprint_block(name: str, block: str, offset: int) -> Fingerprint | None:
    """解析单个指纹块"""
    fp = Fingerprint(
        line_no=0,
        name=name,
        fingerprint_str=name,
        raw=block,
    )

    # 从 Class 行提取 OS 分类
    class_match = re.search(r"Class\s+(.+?)(?:\n|$)", block)
    if class_match:
        class_info = class_match.group(1)
        fp.os_class = class_info
        # 简单分类
        if "Linux" in class_info or "Unix" in class_info:
            fp.os_class = "Linux/Unix"
        elif "Windows" in class_info:
            fp.os_class = "Windows"
        elif "Router" in class_info or "embedded" in class_info.lower():
            fp.os_class = "Embedded/Router"
        elif "Mac" in class_info or "Apple" in class_info:
            fp.os_class = "macOS/iOS"

    # 解析 SEQ 行
    seq_match = re.search(r"SEQ\(([^)]+)\)", block)
    if seq_match:
        seq_info = _parse_seq_line(seq_match.group(1))
        if "OS" in seq_info:
            try:
                fp.seq_index = int(seq_info["OS"]) if not isinstance(seq_info["OS"], list) else None
            except:
                pass
        if "TS" in seq_info:
            fp.tcp_timestamp_ok = True

    # 解析 OPS 行 - TCP Options
    ops_match = re.search(r"OPS\(\s*O1=([^)\s]+)", block)
    if ops_match:
        ops_str = ops_match.group(1)
        opts = _parse_ops_string(ops_str)
        fp.tcp_options = ",".join(opts)

    # 解析 WIN 行 - Window Size
    win_match = re.search(r"WIN\(\s*W1=([^)\s]+)", block)
    if win_match:
        try:
            ws = win_match.group(1).rstrip("%;")
            fp.window_size = int(ws, 0)
        except ValueError:
            pass

    # 解析 T1 行获取更多信息
    t1_match = re.search(r"T1\(\s*([^)]+)\)", block)
    if t1_match:
        try:
            t1_info = _parse_seq_line(t1_match.group(1))
            if "DF" in t1_info:
                fp.df = t1_info["DF"] in ("Y", "True", True, 1)
            if "T" in t1_info:
                ttl_str = str(t1_info["T"])
                if "-" in ttl_str:
                    # 范围值，取中间值
                    try:
                        parts = ttl_str.split("-")
                        fp.ttl = (int(parts[0]) + int(parts[1])) // 2
                    except:
                        pass
                else:
                    try:
                        fp.ttl = int(ttl_str, 0)
                    except:
                        pass
        except:
            pass

    # 尝试解析 Class 行获取 TTL
    class_match = re.search(r"Class\s+[^|]*\|\s*([^|]+)\s*\|", block)
    if class_match and fp.ttl is None:
        class_str = class_match.group(1)
        # 从类信息推断 TTL 范围
        if "Linux" in class_str:
            fp.ttl = 64
        elif "Windows" in class_str:
            fp.ttl = 128
        elif "embedded" in class_str.lower():
            fp.ttl = 255

    return fp


def _parse_ops_string(ops: str) -> list[str]:
    """解析 OPS 选项字符串"""
    options = []
    # 移除百分比和 M 前缀
    ops = re.sub(r"%[^,;]*", "", ops)
    ops = ops.replace("M", "")

    for part in ops.split(","):
        part = part.strip()
        if not part or part == "N":
            continue
        if part not in options:
            options.append(part)

    # 标准化选项
    normalized = []
    for opt in options:
        if opt in ("S", "S5", "S6", "S7"):
            if "S" not in normalized:
                normalized.append("S")
        elif opt.startswith("W"):
            if "W" not in normalized:
                normalized.append("W")
        elif opt == "T" or opt.startswith("T"):
            if "T" not in normalized:
                normalized.append("T")
        elif opt == "M":
            if "M" not in normalized:
                normalized.append("M")
        elif opt and opt != "N":
            normalized.append(opt)

    return normalized


# ─────────────────────────────────────────────────────────────
# nmap-service-probes 解析（服务识别用）
# ─────────────────────────────────────────────────────────────

def _parse_service_probes(path: str | Path) -> list[ServiceProbe]:
    """解析 nmap-service-probes 文件"""
    db_path = Path(path)
    if not db_path.exists():
        return []

    probes: list[ServiceProbe] = []
    current: ServiceProbe | None = None

    for line in db_path.read_text(errors="ignore").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if stripped.startswith("Probe "):
            if current:
                probes.append(current)
            parts = stripped.split(None, 3)
            current = ServiceProbe(
                probe_name=parts[2] if len(parts) > 2 else "unknown",
                probe_str=parts[3].encode("latin-1") if len(parts) > 3 else None,
            )
        elif stripped.startswith("match "):
            if not current:
                continue
            parts = stripped.split(None, 3)
            if len(parts) >= 3:
                rule: dict[str, Any] = {
                    "service": parts[1],
                    "pattern": parts[2] if len(parts) > 2 else "",
                    "version": parts[3] if len(parts) > 3 else "",
                }
                current.match_rules.append(rule)
        elif stripped.startswith("ports "):
            if current:
                port_str = stripped[len("ports "):].strip()
                current.ports = _parse_port_list(port_str)
        elif stripped.startswith("ssl_ports "):
            if current:
                port_str = stripped[len("ssl_ports "):].strip()
                current.ssl_ports = _parse_port_list(port_str)

    if current:
        probes.append(current)

    return probes


def _parse_port_list(port_str: str) -> list[int]:
    """解析 nmap 端口列表: 80,443,8080-8090"""
    ports: list[int] = []
    for part in port_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            try:
                start, end = part.split("-", 1)
                for p in range(int(start.strip()), int(end.strip()) + 1):
                    if 0 < p <= 65535 and p not in ports:
                        ports.append(p)
            except ValueError:
                pass
        else:
            try:
                p = int(part)
                if 0 < p <= 65535 and p not in ports:
                    ports.append(p)
            except ValueError:
                pass
    return ports


# ─────────────────────────────────────────────────────────────
# TCP 响应特征提取（核心匹配用）
# ─────────────────────────────────────────────────────────────

@dataclass
class TCPResponseFeatures:
    """从目标 TCP 响应包中提取的特征向量"""
    ip_ttl: int = 0
    ip_id: int = 0
    ip_flags_df: bool = False
    tcp_window_size: int = 0
    tcp_options: list[str] = field(default_factory=list)
    tcp_flags: str = ""
    tcp_seq: int = 0
    tcp_ack: int = 0
    tcp_data_offset: int = 0
    tcp_mss: int | None = None
    tcp_wscale: int | None = None
    tcp_timestamp_val: int | None = None
    tcp_timestamp_echo: int | None = None
    tcp_sack_ok: bool = False
    tcp_nop: bool = False
    banner: str = ""


def parse_tcp_packet(raw: bytes) -> TCPResponseFeatures | None:
    """解析一个原始 TCP 包（IPv4），返回特征向量"""
    if len(raw) < 20:
        return None

    try:
        version_ihl = raw[0]
        version = (version_ihl >> 4) & 0xF
        if version != 4:
            return None
        ihl = (version_ihl & 0xF) * 4
        ttl = raw[8]
        ip_id = struct.unpack("!H", raw[4:6])[0]
        flags_fragment = struct.unpack("!H", raw[6:8])[0]
        df = bool(flags_fragment & 0x4000)
        protocol = raw[9]

        if protocol != 6:
            return None

        src_port = struct.unpack("!H", raw[ihl:ihl + 2])[0]
        dst_port = struct.unpack("!H", raw[ihl + 2:ihl + 4])[0]
        tcp_seq = struct.unpack("!I", raw[ihl + 4:ihl + 8])[0]
        tcp_ack = struct.unpack("!I", raw[ihl + 8:ihl + 12])[0]
        data_offset_flags = struct.unpack("!H", raw[ihl + 12:ihl + 14])[0]
        tcp_data_offset = ((data_offset_flags >> 12) & 0xF) * 4
        flags_byte = data_offset_flags & 0x3F
        tcp_window = struct.unpack("!H", raw[ihl + 14:ihl + 16])[0]

        flag_names = []
        if flags_byte & 0x01: flag_names.append("F")
        if flags_byte & 0x02: flag_names.append("S")
        if flags_byte & 0x04: flag_names.append("R")
        if flags_byte & 0x08: flag_names.append("P")
        if flags_byte & 0x10: flag_names.append("A")
        if flags_byte & 0x20: flag_names.append("U")
        flags_str = "".join(flag_names)

        options: list[str] = []
        mss: int | None = None
        wscale: int | None = None
        ts_val: int | None = None
        ts_echo: int | None = None
        sack_ok = False
        has_nop = False

        opt_end = ihl + tcp_data_offset
        opt_ptr = ihl + 20
        while opt_ptr + 1 < opt_end and opt_ptr + 1 < len(raw):
            opt_kind = raw[opt_ptr]
            if opt_kind == 0:
                break
            if opt_kind == 1:
                has_nop = True
                options.append("N")
                opt_ptr += 1
                continue
            if opt_ptr + 2 > opt_end or opt_ptr + 2 > len(raw):
                break
            opt_len = raw[opt_ptr + 1]
            if opt_len < 2:
                break
            opt_data = raw[opt_ptr + 2:opt_ptr + opt_len]
            if opt_kind == 2 and len(opt_data) >= 2:
                mss = struct.unpack("!H", opt_data[:2])[0]
                options.append("S")
            elif opt_kind == 3 and len(opt_data) >= 1:
                wscale = opt_data[0]
                options.append("W")
            elif opt_kind == 4 and len(opt_data) >= 1:
                sack_ok = True
                options.append("M")
            elif opt_kind == 8 and len(opt_data) >= 8:
                ts_val = struct.unpack("!I", opt_data[:4])[0]
                ts_echo = struct.unpack("!I", opt_data[4:8])[0]
                options.append("T")
            opt_ptr += opt_len

        features = TCPResponseFeatures(
            ip_ttl=ttl,
            ip_id=ip_id,
            ip_flags_df=df,
            tcp_window_size=tcp_window,
            tcp_options=options,
            tcp_flags=flags_str,
            tcp_seq=tcp_seq,
            tcp_ack=tcp_ack,
            tcp_data_offset=tcp_data_offset,
            tcp_mss=mss,
            tcp_wscale=wscale,
            tcp_timestamp_val=ts_val,
            tcp_timestamp_echo=ts_echo,
            tcp_sack_ok=sack_ok,
            tcp_nop=has_nop,
        )

        payload_start = ihl + tcp_data_offset
        if payload_start < len(raw):
            features.banner = raw[payload_start:].decode("utf-8", errors="replace").strip()

        return features

    except Exception:
        return None


def extract_banner_from_response(raw: bytes) -> str:
    """从原始 TCP 包中提取应用层 banner"""
    features = parse_tcp_packet(raw)
    if features:
        return features.banner
    if len(raw) > 60:
        return raw[60:].decode("utf-8", errors="replace").strip()
    return raw.decode("utf-8", errors="replace").strip()


# ─────────────────────────────────────────────────────────────
# 指纹相似度打分 - 优化版本
# ─────────────────────────────────────────────────────────────

@dataclass
class MatchScore:
    """指纹匹配分数"""
    fingerprint: Fingerprint
    total_score: float = 0.0
    matched_keys: dict = field(default_factory=dict)
    reason: str = ""


def score_fingerprint(
    target: TCPResponseFeatures,
    fp: Fingerprint,
) -> MatchScore:
    """
    优化的指纹打分算法。
    
    返回 0-100 的置信度分数。
    
    打分维度：
      1. TCP Window Size (25分)
      2. TCP Options (25分) 
      3. TTL 范围 (15分)
      4. DF 标志 (10分)
      5. MSS/WS (10分)
      6. Timestamp (10分)
      7. OS 分类匹配 (5分)
    """
    score = MatchScore(fingerprint=fp, matched_keys={})
    total_possible = 0
    matched: list[str] = []

    # 1. TCP Window Size 匹配 (25分)
    if fp.window_size is not None and fp.window_size > 0:
        total_possible += 25
        if target.tcp_window_size > 0:
            if fp.window_size == target.tcp_window_size:
                score.total_score += 25
                matched.append(f"WIN={target.tcp_window_size}")
            else:
                # 使用对数比例计算相似度
                ratio = min(target.tcp_window_size, fp.window_size) / max(target.tcp_window_size, fp.window_size)
                score.total_score += 25 * ratio
                matched.append(f"WIN≈{target.tcp_window_size}")
    elif target.tcp_window_size > 0:
        total_possible += 5
        score.total_score += 5
        matched.append(f"WIN={target.tcp_window_size}")

    # 2. TCP Options 匹配 (25分)
    if target.tcp_options:
        total_possible += 25
        target_opts = set(target.tcp_options)

        # 解析指纹的 options
        fp_opts = set()
        if fp.tcp_options:
            fp_opts = set(opt.strip() for opt in fp.tcp_options.split(",") if opt.strip())

        if fp_opts:
            # 精确匹配得分
            intersection = fp_opts & target_opts
            union = fp_opts | target_opts

            if union:
                # Jaccard 相似度
                jaccard = len(intersection) / len(union)
                # 额外奖励完全包含
                if fp_opts <= target_opts:
                    jaccard = min(1.0, jaccard * 1.2)
                score.total_score += 25 * jaccard
                matched.append(f"OPS({len(intersection)}/{len(fp_opts)})")
        else:
            # 指纹没有精确 options 信息，任何响应都得分
            score.total_score += 15

    # 3. TTL 范围匹配 (15分)
    if target.ip_ttl > 0:
        total_possible += 15
        if fp.ttl is not None and fp.ttl > 0:
            # 计算 TTL 差距
            diff = abs(target.ip_ttl - fp.ttl)
            if diff == 0:
                score.total_score += 15
                matched.append(f"TTL={target.ip_ttl}")
            elif diff <= 8:  # 8以内认为是同一 OS
                score.total_score += 12
                matched.append(f"TTL≈{target.ip_ttl}")
            elif diff <= 16:
                score.total_score += 8
            else:
                # TTL 差距大，惩罚
                score.total_score += max(0, 5 - diff // 16)
        else:
            # 指纹没有 TTL 信息，不给分也不扣分
            score.total_score += 5

    # 4. DF 标志 (10分)
    if target.ip_flags_df:
        total_possible += 10
        if fp.df is None or fp.df:
            score.total_score += 10
            matched.append("DF=1")
        else:
            score.total_score += 2
            matched.append("DF mismatch")

    # 5. MSS 和 Window Scale (10分)
    if target.tcp_mss is not None or target.tcp_wscale is not None:
        total_possible += 10
        score.total_score += 5  # 基础分
        if target.tcp_mss is not None:
            matched.append(f"MSS={target.tcp_mss}")
            score.total_score += 2
        if target.tcp_wscale is not None:
            matched.append(f"WS={target.tcp_wscale}")
            score.total_score += 3

    # 6. TCP Timestamp (10分)
    if target.tcp_timestamp_val is not None:
        total_possible += 10
        score.total_score += 5
        matched.append("TS=1")
        if fp.tcp_timestamp_ok:
            score.total_score += 5
            matched.append("TS_MATCH")
    elif fp.tcp_timestamp_ok:
        # 指纹有 TS，但目标没有，不扣分
        total_possible += 5

    # 7. OS 分类加权
    if fp.os_class:
        total_possible += 5
        if _infer_os_from_features(target) == fp.os_class:
            score.total_score += 5
            matched.append(f"CLASS={fp.os_class}")

    # 归一化到 0-100
    if total_possible > 0:
        normalized = (score.total_score / total_possible) * 100
        # 应用 sigmoid 风格的平滑，避免极端分数
        score.total_score = min(100, normalized * 1.2)

    score.matched_keys = {"details": matched, "total_possible": total_possible}
    score.reason = "; ".join(matched[:5]) if matched else "low match"

    return score


def _infer_os_from_features(features: TCPResponseFeatures) -> str:
    """基于网络特征推断 OS 类型"""
    ttl = features.ip_ttl
    ws = features.tcp_wscale
    mss = features.tcp_mss

    if ttl > 0:
        if ttl <= 64:
            return "Linux/Unix"
        elif ttl <= 128:
            return "Windows"
        elif ttl <= 255:
            return "Embedded/Router"

    if ws is not None:
        if ws >= 7:
            return "Linux/Unix"
        elif ws <= 2:
            return "Windows"

    return "Unknown"


def find_best_os_match(
    target: TCPResponseFeatures,
    fingerprints: list[Fingerprint],
    top_k: int = 5,
) -> list[MatchScore]:
    """
    在指纹库中找到最匹配的 OS。
    返回 top_k 个候选，按分数降序。
    """
    scored = []
    for fp in fingerprints:
        s = score_fingerprint(target, fp)
        scored.append(s)

    scored.sort(key=lambda x: x.total_score, reverse=True)
    return scored[:top_k]


# ─────────────────────────────────────────────────────────────
# Banner / Service 匹配
# ─────────────────────────────────────────────────────────────

def match_banner_service(
    banner: str,
    probes: list[ServiceProbe],
    min_score: float = 0.6,
) -> list[tuple[ServiceProbe, dict]]:
    """用 banner 内容匹配 nmap-service-probes 中的规则"""
    if not banner.strip():
        return []

    results: list[tuple[ServiceProbe, dict]] = []
    for probe in probes:
        for rule in probe.match_rules:
            pattern = rule.get("pattern", "")
            if not pattern:
                continue
            try:
                match = re.search(pattern, banner, re.IGNORECASE)
                if match:
                    score = 1.0 if match.group(0) else 0.8
                    if score >= min_score:
                        results.append((probe, rule))
            except re.error:
                if pattern.lower() in banner.lower():
                    results.append((probe, rule))

    return results


# ─────────────────────────────────────────────────────────────
# 缓存式指纹库加载
# ─────────────────────────────────────────────────────────────

_OS_DB_CACHE: list[Fingerprint] | None = None
_SERVICE_PROBES_CACHE: list[ServiceProbe] | None = None


def get_os_fingerprints(
    db_path: str | Path | None = None,
) -> list[Fingerprint]:
    """获取 OS 指纹库（带缓存）"""
    global _OS_DB_CACHE
    if _OS_DB_CACHE is not None:
        return _OS_DB_CACHE
    if db_path is None:
        db_path = _default_os_db_path()
    _OS_DB_CACHE = _parse_os_db(db_path)
    return _OS_DB_CACHE


def get_service_probes(
    db_path: str | Path | None = None,
) -> list[ServiceProbe]:
    """获取服务探针库（带缓存）"""
    global _SERVICE_PROBES_CACHE
    if _SERVICE_PROBES_CACHE is not None:
        return _SERVICE_PROBES_CACHE
    if db_path is None:
        db_path = _default_service_probes_path()
    _SERVICE_PROBES_CACHE = _parse_service_probes(db_path)
    return _SERVICE_PROBES_CACHE


def _default_os_db_path() -> Path:
    """查找 nmap-os-db"""
    candidates = [
        Path("/usr/share/nmap/nmap-os-db"),
        Path("/usr/local/share/nmap/nmap-os-db"),
        Path.home() / ".nmap/nmap-os-db",
        Path(__file__).parent / "nmap-os-db",
    ]
    for p in candidates:
        if p.exists():
            return p
    return candidates[0]


def _default_service_probes_path() -> Path:
    """查找 nmap-service-probes"""
    candidates = [
        Path("/usr/share/nmap/nmap-service-probes"),
        Path("/usr/local/share/nmap/nmap-service-probes"),
        Path.home() / ".nmap/nmap-service-probes",
        Path(__file__).parent / "nmap-service-probes",
    ]
    for p in candidates:
        if p.exists():
            return p
    return candidates[0]


def invalidate_cache() -> None:
    """清空指纹库缓存，强制重新加载"""
    global _OS_DB_CACHE, _SERVICE_PROBES_CACHE
    _OS_DB_CACHE = None
    _SERVICE_PROBES_CACHE = None
