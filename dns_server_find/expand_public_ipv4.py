#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ipaddress
import sys
from pathlib import Path
from typing import Iterable, TextIO

RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

SPECIAL_USE_NETWORKS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Stream IPv4 addresses from a CIDR while skipping private ranges. "
            "The generator is streaming and does not hold the address space in memory."
        )
    )
    parser.add_argument(
        "--cidr",
        default="0.0.0.0/0",
        help="IPv4 CIDR to expand. Default: 0.0.0.0/0",
    )
    parser.add_argument(
        "--output",
        default="-",
        help="Output file path. Use '-' for stdout. Default: -",
    )
    parser.add_argument(
        "--start-ip",
        default="",
        help="Optional start IPv4 inside the CIDR for resuming.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Maximum number of addresses to emit. Default: 0 (no limit).",
    )
    parser.add_argument(
        "--exclude-private",
        action="store_true",
        default=True,
        help="Exclude RFC1918 private address space. Enabled by default.",
    )
    parser.add_argument(
        "--include-private",
        action="store_true",
        help="Override and include RFC1918 private ranges.",
    )
    parser.add_argument(
        "--exclude-special-use",
        action="store_true",
        help=(
            "Also exclude common non-public/special-use ranges such as 0/8, 127/8, "
            "169.254/16, 100.64/10, 224/4 and 240/4."
        ),
    )
    parser.add_argument(
        "--progress-every",
        type=int,
        default=1_000_000,
        help="Print progress to stderr every N emitted addresses. Default: 1000000.",
    )
    return parser.parse_args()


def intersect_range(
    network: ipaddress.IPv4Network, root: ipaddress.IPv4Network
) -> tuple[int, int] | None:
    start = max(int(network.network_address), int(root.network_address))
    end = min(int(network.broadcast_address), int(root.broadcast_address))
    if start > end:
        return None
    return start, end


def merged_excluded_ranges(
    root: ipaddress.IPv4Network,
    *,
    exclude_private: bool,
    exclude_special_use: bool,
) -> list[tuple[int, int]]:
    excluded: list[tuple[int, int]] = []
    if exclude_private:
        for network in RFC1918_NETWORKS:
            hit = intersect_range(network, root)
            if hit is not None:
                excluded.append(hit)
    if exclude_special_use:
        for network in SPECIAL_USE_NETWORKS:
            hit = intersect_range(network, root)
            if hit is not None:
                excluded.append(hit)

    if not excluded:
        return []

    excluded.sort()
    merged: list[tuple[int, int]] = [excluded[0]]
    for start, end in excluded[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end + 1:
            merged[-1] = (last_start, max(last_end, end))
        else:
            merged.append((start, end))
    return merged


def iter_ipv4_addresses(
    root: ipaddress.IPv4Network,
    *,
    start_ip: ipaddress.IPv4Address | None,
    exclude_private: bool,
    exclude_special_use: bool,
    limit: int,
) -> Iterable[str]:
    root_start = int(root.network_address)
    root_end = int(root.broadcast_address)
    cursor = max(root_start, int(start_ip)) if start_ip is not None else root_start
    excluded = merged_excluded_ranges(
        root,
        exclude_private=exclude_private,
        exclude_special_use=exclude_special_use,
    )

    emitted = 0
    index = 0
    while cursor <= root_end and (limit <= 0 or emitted < limit):
        while index < len(excluded) and excluded[index][1] < cursor:
            index += 1

        if index < len(excluded):
            skip_start, skip_end = excluded[index]
            if skip_start <= cursor <= skip_end:
                cursor = skip_end + 1
                continue

        yield str(ipaddress.IPv4Address(cursor))
        cursor += 1
        emitted += 1


def open_output(path: str) -> tuple[TextIO, bool]:
    if path == "-":
        return sys.stdout, False
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    return out_path.open("w", encoding="utf-8"), True


def main() -> int:
    args = parse_args()

    try:
        root = ipaddress.IPv4Network(args.cidr, strict=False)
    except ValueError as exc:
        print(f"Invalid IPv4 CIDR: {exc}", file=sys.stderr)
        return 2

    start_ip: ipaddress.IPv4Address | None = None
    if args.start_ip:
        try:
            start_ip = ipaddress.IPv4Address(args.start_ip)
        except ValueError as exc:
            print(f"Invalid --start-ip: {exc}", file=sys.stderr)
            return 2
        if start_ip not in root:
            print(f"--start-ip {start_ip} is outside CIDR {root}", file=sys.stderr)
            return 2

    exclude_private = bool(args.exclude_private and not args.include_private)
    limit = max(0, int(args.limit))
    progress_every = max(0, int(args.progress_every))

    stream, should_close = open_output(args.output)
    emitted = 0
    try:
        for ip_text in iter_ipv4_addresses(
            root,
            start_ip=start_ip,
            exclude_private=exclude_private,
            exclude_special_use=bool(args.exclude_special_use),
            limit=limit,
        ):
            stream.write(ip_text)
            stream.write("\n")
            emitted += 1
            if progress_every and emitted % progress_every == 0:
                print(f"[expand_public_ipv4] emitted={emitted}", file=sys.stderr)
    except BrokenPipeError:
        return 0
    finally:
        if should_close:
            stream.close()

    print(
        (
            f"[expand_public_ipv4] done cidr={root} emitted={emitted} "
            f"exclude_private={exclude_private} exclude_special_use={bool(args.exclude_special_use)}"
        ),
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
