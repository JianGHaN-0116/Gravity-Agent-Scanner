from __future__ import annotations

import ipaddress
from typing import Iterator

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def parse_network(cidr: str | IPNetwork) -> IPNetwork:
    if isinstance(cidr, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return cidr
    return ipaddress.ip_network(str(cidr), strict=False)


def network_bounds(cidr: str | IPNetwork) -> tuple[IPNetwork, int, int]:
    network = parse_network(cidr)
    return network, int(network.network_address), int(network.broadcast_address)


def address_from_int(value: int, version: int) -> IPAddress:
    if version == 4:
        return ipaddress.IPv4Address(value)
    if version == 6:
        return ipaddress.IPv6Address(value)
    raise ValueError(f"unsupported IP version: {version}")


def expand_ip_int_range(start_int: int, end_int: int, *, version: int) -> list[str]:
    if end_int < start_int:
        return []
    addr_ctor = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    return [str(addr_ctor(value)) for value in range(start_int, end_int + 1)]


def iter_ip_chunk_bounds(
    cidr: str | IPNetwork,
    *,
    chunk_size: int = 65536,
    start_int: int | None = None,
    end_int: int | None = None,
) -> Iterator[tuple[int, int]]:
    if chunk_size <= 0:
        raise ValueError("chunk_size must be > 0")

    network, network_start, network_end = network_bounds(cidr)
    cur = max(network_start, start_int if start_int is not None else network_start)
    final_end = min(network_end, end_int if end_int is not None else network_end)

    if cur > final_end:
        return

    while cur <= final_end:
        batch_end = min(cur + chunk_size - 1, final_end)
        yield cur, batch_end
        cur = batch_end + 1


def expand_cidr_chunks(
    cidr: str | IPNetwork,
    chunk_size: int = 65536,
) -> Iterator[list[str]]:
    network = parse_network(cidr)
    for start_int, end_int in iter_ip_chunk_bounds(network, chunk_size=chunk_size):
        yield expand_ip_int_range(start_int, end_int, version=network.version)


def ipv4_network_bounds(
    cidr: str | ipaddress.IPv4Network,
) -> tuple[ipaddress.IPv4Network, int, int]:
    network = parse_network(cidr)
    if network.version != 4:
        raise ValueError(f"expected IPv4 network, got {network}")
    return network, int(network.network_address), int(network.broadcast_address)


def expand_ipv4_int_range(start_int: int, end_int: int) -> list[str]:
    return expand_ip_int_range(start_int, end_int, version=4)


def iter_ipv4_chunk_bounds(
    cidr: str | ipaddress.IPv4Network,
    *,
    chunk_size: int = 65536,
    start_int: int | None = None,
    end_int: int | None = None,
) -> Iterator[tuple[int, int]]:
    network = parse_network(cidr)
    if network.version != 4:
        raise ValueError(f"expected IPv4 network, got {network}")
    yield from iter_ip_chunk_bounds(
        network,
        chunk_size=chunk_size,
        start_int=start_int,
        end_int=end_int,
    )


def expand_ipv4_cidr_chunks(
    cidr: str | ipaddress.IPv4Network,
    chunk_size: int = 65536,
) -> Iterator[list[str]]:
    yield from expand_cidr_chunks(cidr, chunk_size=chunk_size)
