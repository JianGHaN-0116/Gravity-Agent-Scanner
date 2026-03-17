#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import ipaddress
import sys
import time
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from io import StringIO
from pathlib import Path
from typing import Iterable, TextIO

try:
    from dns_server_find.cidr_utils import (
        address_from_int,
        iter_ip_chunk_bounds,
        parse_network,
    )
except ModuleNotFoundError:
    SCRIPT_DIR = Path(__file__).resolve().parent
    PARENT_DIR = SCRIPT_DIR.parent
    if str(PARENT_DIR) not in sys.path:
        sys.path.insert(0, str(PARENT_DIR))
    from dns_server_find.cidr_utils import (
        address_from_int,
        iter_ip_chunk_bounds,
        parse_network,
    )

RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)

SPECIAL_USE_NETWORKS = (
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

RFC4193_NETWORKS = (
    ipaddress.IPv6Network("fc00::/7"),
)

SPECIAL_USE_V6_NETWORKS = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
    ipaddress.IPv6Network("2001:db8::/32"),
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Stream IPv4 or IPv6 addresses from a CIDR while skipping private ranges. "
            "The generator is streaming and does not hold the address space in memory."
        )
    )
    parser.add_argument(
        "--cidr",
        default="0.0.0.0/0",
        help="IPv4 or IPv6 CIDR to expand. Default: 0.0.0.0/0",
    )
    parser.add_argument(
        "--output",
        default="-",
        help="Output file path. Use '-' for stdout. Default: -",
    )
    parser.add_argument(
        "--format",
        choices=("txt", "csv"),
        default="txt",
        help="Output format. Default: txt",
    )
    parser.add_argument(
        "--start-ip",
        default="",
        help="Optional start IP inside the CIDR for resuming.",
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
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=65536,
        help="How many IPs to process per chunk. Default: 65536.",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=1,
        help="Number of worker threads used to format chunks. Default: 1.",
    )
    return parser.parse_args()


def intersect_range(
    network: ipaddress._BaseNetwork, root: ipaddress._BaseNetwork
) -> tuple[int, int] | None:
    if network.version != root.version:
        return None
    start = max(int(network.network_address), int(root.network_address))
    end = min(int(network.broadcast_address), int(root.broadcast_address))
    if start > end:
        return None
    return start, end


def merged_excluded_ranges(
    root: ipaddress.IPv4Network | ipaddress.IPv6Network,
    *,
    exclude_private: bool,
    exclude_special_use: bool,
) -> list[tuple[int, int]]:
    excluded: list[tuple[int, int]] = []
    if exclude_private:
        private_networks = RFC1918_NETWORKS if root.version == 4 else RFC4193_NETWORKS
        for network in private_networks:
            hit = intersect_range(network, root)
            if hit is not None:
                excluded.append(hit)
    if exclude_special_use:
        special_networks = SPECIAL_USE_NETWORKS if root.version == 4 else SPECIAL_USE_V6_NETWORKS
        for network in special_networks:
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
    root: ipaddress.IPv4Network | ipaddress.IPv6Network,
    *,
    start_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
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

        yield str(address_from_int(cursor, root.version))
        cursor += 1
        emitted += 1


def open_output(path: str) -> tuple[TextIO, bool]:
    if path == "-":
        return sys.stdout, False
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    return out_path.open("w", encoding="utf-8"), True


def count_emit_targets(
    root: ipaddress.IPv4Network | ipaddress.IPv6Network,
    *,
    start_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    exclude_private: bool,
    exclude_special_use: bool,
    limit: int,
) -> int:
    root_start = int(root.network_address)
    root_end = int(root.broadcast_address)
    cursor = max(root_start, int(start_ip)) if start_ip is not None else root_start
    final_end = root_end
    excluded = merged_excluded_ranges(
        root,
        exclude_private=exclude_private,
        exclude_special_use=exclude_special_use,
    )

    remaining = max(0, final_end - cursor + 1)
    for start, end in excluded:
        if end < cursor or start > final_end:
            continue
        overlap_start = max(start, cursor)
        overlap_end = min(end, final_end)
        if overlap_start <= overlap_end:
            remaining -= overlap_end - overlap_start + 1
    remaining = max(0, remaining)
    if limit > 0:
        remaining = min(remaining, limit)
    return remaining


def iter_emit_chunk_bounds(
    root: ipaddress.IPv4Network | ipaddress.IPv6Network,
    *,
    start_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    exclude_private: bool,
    exclude_special_use: bool,
    limit: int,
    chunk_size: int,
) -> Iterable[tuple[int, int]]:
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
            allowed_end = min(root_end, skip_start - 1)
        else:
            allowed_end = root_end

        remaining = limit - emitted if limit > 0 else 0
        effective_end = allowed_end
        if limit > 0:
            effective_end = min(effective_end, cursor + remaining - 1)

        for chunk_start, chunk_end in iter_ip_chunk_bounds(
            root,
            chunk_size=chunk_size,
            start_int=cursor,
            end_int=effective_end,
        ):
            yield chunk_start, chunk_end
            emitted += chunk_end - chunk_start + 1
            if limit > 0 and emitted >= limit:
                return
        cursor = allowed_end + 1


def _serialize_chunk(
    start_int: int,
    end_int: int,
    *,
    output_format: str,
    version: int,
) -> tuple[str, int]:
    if end_int < start_int:
        return "", 0

    if output_format == "txt":
        lines = [str(address_from_int(value, version)) for value in range(start_int, end_int + 1)]
        return "".join(f"{line}\n" for line in lines), len(lines)

    buffer = StringIO()
    writer = csv.writer(buffer)
    count = 0
    for value in range(start_int, end_int + 1):
        writer.writerow((str(address_from_int(value, version)),))
        count += 1
    return buffer.getvalue(), count


class _ProgressReporter:
    def __init__(
        self,
        *,
        total: int,
        progress_every: int,
        label: str,
    ) -> None:
        self.total = max(0, int(total))
        self.progress_every = max(0, int(progress_every))
        self.label = label
        self.enabled = self.progress_every > 0
        self.next_checkpoint = self.progress_every if self.enabled else 0
        self.started_at = time.perf_counter()
        self.stderr_is_tty = bool(getattr(sys.stderr, "isatty", lambda: False)())
        self.last_emitted = -1

    def update(self, emitted: int, *, force: bool = False) -> None:
        if not self.enabled:
            return

        emitted = max(0, int(emitted))
        if not force and emitted < self.next_checkpoint:
            return
        if emitted == self.last_emitted and not force:
            return

        if not force:
            while emitted >= self.next_checkpoint:
                self.next_checkpoint += self.progress_every

        elapsed = max(1e-9, time.perf_counter() - self.started_at)
        rate = emitted / elapsed

        if self.total > 0:
            ratio = min(1.0, emitted / self.total)
            pct = ratio * 100.0
            if self.stderr_is_tty:
                bar_width = 30
                filled = min(bar_width, int(ratio * bar_width))
                bar = "#" * filled + "-" * (bar_width - filled)
                print(
                    (
                        f"\r[{self.label}] |{bar}| {pct:6.2f}% "
                        f"({emitted:,}/{self.total:,}) {rate:,.0f} ip/s"
                    ),
                    end="",
                    file=sys.stderr,
                    flush=True,
                )
            else:
                print(
                    (
                        f"[{self.label}] {pct:6.2f}% "
                        f"({emitted:,}/{self.total:,}) rate={rate:,.0f} ip/s"
                    ),
                    file=sys.stderr,
                )
        else:
            if self.stderr_is_tty:
                print(
                    f"\r[{self.label}] emitted={emitted:,} rate={rate:,.0f} ip/s",
                    end="",
                    file=sys.stderr,
                    flush=True,
                )
            else:
                print(
                    f"[{self.label}] emitted={emitted:,} rate={rate:,.0f} ip/s",
                    file=sys.stderr,
                )

        self.last_emitted = emitted

    def finish(self, emitted: int) -> None:
        if not self.enabled:
            return
        self.update(emitted, force=True)
        if self.stderr_is_tty:
            print(file=sys.stderr, flush=True)


def write_ipv4_export(
    stream: TextIO,
    *,
    root: ipaddress.IPv4Network | ipaddress.IPv6Network,
    start_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None,
    exclude_private: bool = True,
    exclude_special_use: bool = False,
    limit: int = 0,
    output_format: str = "txt",
    chunk_size: int = 65536,
    threads: int = 1,
    progress_every: int = 0,
    progress_label: str = "expand_public_ipv4",
    include_header: bool = True,
) -> int:
    emitted = 0
    submitted = 0
    limit = max(0, int(limit))
    chunk_size = max(1, int(chunk_size))
    threads = max(1, int(threads))
    total = count_emit_targets(
        root,
        start_ip=start_ip,
        exclude_private=exclude_private,
        exclude_special_use=exclude_special_use,
        limit=limit,
    )
    progress_reporter = _ProgressReporter(
        total=total,
        progress_every=progress_every,
        label=progress_label,
    )

    if output_format == "csv" and include_header:
        stream.write("ip\n")

    if threads == 1:
        for chunk_start, chunk_end in iter_emit_chunk_bounds(
            root,
            start_ip=start_ip,
            exclude_private=exclude_private,
            exclude_special_use=exclude_special_use,
            limit=limit,
            chunk_size=chunk_size,
        ):
            payload, chunk_count = _serialize_chunk(
                chunk_start,
                chunk_end,
                output_format=output_format,
                version=root.version,
            )
            stream.write(payload)
            emitted += chunk_count
            progress_reporter.update(emitted)
        progress_reporter.finish(emitted)
        return emitted

    inflight_limit = max(2, threads * 2)
    pending: deque[Future[tuple[str, int]]] = deque()
    with ThreadPoolExecutor(max_workers=threads) as executor:
        for chunk_start, chunk_end in iter_emit_chunk_bounds(
            root,
            start_ip=start_ip,
            exclude_private=exclude_private,
            exclude_special_use=exclude_special_use,
            limit=limit,
            chunk_size=chunk_size,
        ):
            pending.append(
                executor.submit(
                    _serialize_chunk,
                    chunk_start,
                    chunk_end,
                    output_format=output_format,
                    version=root.version,
                )
            )
            submitted += 1
            if len(pending) >= inflight_limit:
                payload, chunk_count = pending.popleft().result()
                stream.write(payload)
                emitted += chunk_count
                progress_reporter.update(emitted)

        while pending:
            payload, chunk_count = pending.popleft().result()
            stream.write(payload)
            emitted += chunk_count
            progress_reporter.update(emitted)

    progress_reporter.finish(emitted)

    return emitted


def write_ip_export(
    stream: TextIO,
    *,
    root: ipaddress.IPv4Network | ipaddress.IPv6Network,
    start_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None,
    exclude_private: bool = True,
    exclude_special_use: bool = False,
    limit: int = 0,
    output_format: str = "txt",
    chunk_size: int = 65536,
    threads: int = 1,
    progress_every: int = 0,
    progress_label: str = "expand_ip",
    include_header: bool = True,
) -> int:
    return write_ipv4_export(
        stream,
        root=root,
        start_ip=start_ip,
        exclude_private=exclude_private,
        exclude_special_use=exclude_special_use,
        limit=limit,
        output_format=output_format,
        chunk_size=chunk_size,
        threads=threads,
        progress_every=progress_every,
        progress_label=progress_label,
        include_header=include_header,
    )


def main() -> int:
    args = parse_args()

    try:
        root = parse_network(args.cidr)
    except ValueError as exc:
        print(f"Invalid IP CIDR: {exc}", file=sys.stderr)
        return 2

    start_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    if args.start_ip:
        try:
            start_ip = ipaddress.ip_address(args.start_ip)
        except ValueError as exc:
            print(f"Invalid --start-ip: {exc}", file=sys.stderr)
            return 2
        if start_ip.version != root.version:
            print(
                f"--start-ip version {start_ip.version} does not match CIDR version {root.version}",
                file=sys.stderr,
            )
            return 2
        if start_ip not in root:
            print(f"--start-ip {start_ip} is outside CIDR {root}", file=sys.stderr)
            return 2

    exclude_private = bool(args.exclude_private and not args.include_private)
    limit = max(0, int(args.limit))
    progress_every = max(0, int(args.progress_every))
    chunk_size = max(1, int(args.chunk_size))
    threads = max(1, int(args.threads))

    stream, should_close = open_output(args.output)
    try:
        emitted = write_ipv4_export(
            stream,
            root=root,
            start_ip=start_ip,
            exclude_private=exclude_private,
            exclude_special_use=bool(args.exclude_special_use),
            limit=limit,
            output_format=args.format,
            chunk_size=chunk_size,
            threads=threads,
            progress_every=progress_every,
            progress_label="expand_public_ipv4",
            include_header=True,
        )
    except BrokenPipeError:
        return 0
    finally:
        if should_close:
            stream.close()

    print(
        (
            f"[expand_public_ipv4] done cidr={root} emitted={emitted} "
            f"format={args.format} threads={threads} chunk_size={chunk_size} "
            f"ip_version={root.version} "
            f"exclude_private={exclude_private} exclude_special_use={bool(args.exclude_special_use)}"
        ),
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
