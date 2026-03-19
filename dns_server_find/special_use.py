from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Iterator

from dns_server_find.cidr_utils import iter_ip_chunk_bounds, parse_network

MODULE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = MODULE_DIR.parent
SHARED_IPV4_SPECIAL_USE_PATH = PROJECT_ROOT / "config" / "ipv4_special_use_prefixes.txt"

PRIVATE_LIKE_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)

DEFAULT_SHARED_IPV4_EXCLUDED_NETWORKS = (
    *PRIVATE_LIKE_NETWORKS,
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.88.99.0/24"),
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


def _load_shared_ipv4_excluded_networks() -> tuple[ipaddress.IPv4Network, ...]:
    try:
        lines = SHARED_IPV4_SPECIAL_USE_PATH.read_text(encoding="utf-8").splitlines()
    except OSError:
        return DEFAULT_SHARED_IPV4_EXCLUDED_NETWORKS

    networks: list[ipaddress.IPv4Network] = []
    seen: set[str] = set()
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            network = ipaddress.IPv4Network(line, strict=False)
        except ValueError:
            continue
        cidr = str(network)
        if cidr in seen:
            continue
        seen.add(cidr)
        networks.append(network)

    return tuple(networks) if networks else DEFAULT_SHARED_IPV4_EXCLUDED_NETWORKS


SHARED_IPV4_EXCLUDED_NETWORKS = _load_shared_ipv4_excluded_networks()
RFC1918_NETWORKS = PRIVATE_LIKE_NETWORKS
SPECIAL_USE_NETWORKS = tuple(
    network
    for network in SHARED_IPV4_EXCLUDED_NETWORKS
    if network not in PRIVATE_LIKE_NETWORKS
)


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


def is_full_ipv4_space(network: str | ipaddress.IPv4Network) -> bool:
    parsed = parse_network(network)
    return (
        isinstance(parsed, ipaddress.IPv4Network)
        and int(parsed.network_address) == 0
        and int(parsed.broadcast_address) == (2**32 - 1)
    )


def iter_ipv4_public_chunk_bounds(
    cidr: str | ipaddress.IPv4Network,
    *,
    chunk_size: int,
    start_int: int | None = None,
    end_int: int | None = None,
) -> Iterator[tuple[int, int]]:
    root = parse_network(cidr)
    if not isinstance(root, ipaddress.IPv4Network):
        raise ValueError(f"expected IPv4 network, got {root}")

    root_start = int(root.network_address)
    root_end = int(root.broadcast_address)
    cursor = max(root_start, start_int if start_int is not None else root_start)
    final_end = min(root_end, end_int if end_int is not None else root_end)
    excluded = merged_excluded_ranges(
        root,
        exclude_private=True,
        exclude_special_use=True,
    )

    index = 0
    while cursor <= final_end:
        while index < len(excluded) and excluded[index][1] < cursor:
            index += 1

        if index < len(excluded):
            skip_start, skip_end = excluded[index]
            if skip_start <= cursor <= skip_end:
                cursor = skip_end + 1
                continue
            allowed_end = min(final_end, skip_start - 1)
        else:
            allowed_end = final_end

        for chunk_start, chunk_end in iter_ip_chunk_bounds(
            root,
            chunk_size=chunk_size,
            start_int=cursor,
            end_int=allowed_end,
        ):
            yield chunk_start, chunk_end
        cursor = allowed_end + 1
