#!/usr/bin/env python3
"""
从 BIND queries 日志中提取客户端 IPv6 地址，
并按指定 IPv6 前缀和查询类型过滤后写入 txt。

示例:
  python3 extract_aaaa_clients.py \
    /home/mlnba4090/final/dnslog/query.20240501.log \
    /home/mlnba4090/final/dnslog/aaaa_clients_2001_da8_7005_64.txt
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import sys
import time
from pathlib import Path


CLIENT_RE = re.compile(r"client\s+@\S+\s+([0-9A-Fa-f:]+)#\d+")
QTYPE_RE = re.compile(r"\sIN\s([A-Z0-9]+)\s")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="提取 AAAA 查询日志中的指定 IPv6 前缀客户端地址"
    )
    parser.add_argument("input_log", type=Path, help="输入日志文件路径")
    parser.add_argument("output_txt", type=Path, help="输出 txt 文件路径")
    parser.add_argument(
        "--prefix",
        default="2001:da8:7005::/64",
        help="要过滤的 IPv6 网段，默认 2001:da8:7005::/64",
    )
    parser.add_argument(
        "--qtype",
        default="ALL",
        help="查询类型过滤，默认 ALL；可选如 AAAA、A、TYPE65",
    )
    return parser.parse_args()


def render_progress(current: int, total: int, start_time: float) -> None:
    width = 32
    ratio = 1.0 if total <= 0 else min(max(current / total, 0.0), 1.0)
    filled = int(width * ratio)
    bar = "#" * filled + "-" * (width - filled)
    elapsed = max(time.time() - start_time, 0.001)
    speed = current / elapsed / (1024 * 1024)
    line = (
        f"\r[{bar}] {ratio * 100:6.2f}% "
        f"{current / (1024 * 1024):8.1f}/{total / (1024 * 1024):8.1f} MB "
        f"{speed:6.1f} MB/s"
    )
    sys.stderr.write(line)
    sys.stderr.flush()


def extract_clients(
    input_log: Path,
    network: ipaddress.IPv6Network,
    query_type: str,
) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    total_size = input_log.stat().st_size
    start_time = time.time()
    last_update = 0.0
    wanted_qtype = query_type.strip().upper()

    with input_log.open("r", encoding="utf-8", errors="ignore") as handle:
        while True:
            line = handle.readline()
            if not line:
                break

            now = time.time()
            if now - last_update >= 0.2:
                render_progress(handle.tell(), total_size, start_time)
                last_update = now

            if wanted_qtype != "ALL":
                qtype_match = QTYPE_RE.search(line)
                if not qtype_match or qtype_match.group(1).upper() != wanted_qtype:
                    continue

            match = CLIENT_RE.search(line)
            if not match:
                continue

            raw_ip = match.group(1)
            try:
                ip = ipaddress.IPv6Address(raw_ip)
            except ipaddress.AddressValueError:
                continue

            normalized = str(ip)
            if ip in network and normalized not in seen:
                seen.add(normalized)
                result.append(normalized)

    render_progress(total_size, total_size, start_time)
    sys.stderr.write("\n")
    return result


def main() -> int:
    args = parse_args()

    if not args.input_log.is_file():
        raise SystemExit(f"输入日志不存在: {args.input_log}")

    try:
        network = ipaddress.IPv6Network(args.prefix, strict=False)
    except ValueError as exc:
        raise SystemExit(f"无效前缀 {args.prefix}: {exc}") from exc

    if network.version != 6:
        raise SystemExit(f"前缀不是 IPv6: {args.prefix}")

    clients = extract_clients(args.input_log, network, args.qtype)

    args.output_txt.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(clients)
    if content:
        content += "\n"
    args.output_txt.write_text(content, encoding="utf-8")

    print(f"prefix: {network}")
    print(f"qtype: {args.qtype.strip().upper()}")
    print(f"count: {len(clients)}")
    print(f"output: {args.output_txt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
