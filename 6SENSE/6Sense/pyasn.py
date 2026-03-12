from __future__ import annotations

import ipaddress
import re
from pathlib import Path


class pyasn:
    _CACHE: dict[str, tuple[list[int], dict[int, dict[int, tuple[int | None, str]]]]] = {}

    def __init__(self, filename: str):
        path = str(Path(filename).resolve())
        if path not in self._CACHE:
            self._CACHE[path] = self._load(path)
        self._prefix_lengths_desc, self._tables = self._CACHE[path]

    @staticmethod
    def _parse_asn(raw: str) -> int | None:
        raw = (raw or "").strip()
        if not raw:
            return None
        m = re.search(r"\d+", raw)
        return int(m.group(0)) if m else None

    @classmethod
    def _load(cls, path: str):
        tables: dict[int, dict[int, tuple[int | None, str]]] = {}
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) < 2:
                    continue
                prefix = parts[0]
                try:
                    net = ipaddress.ip_network(prefix, strict=False)
                except ValueError:
                    continue
                if net.version != 6:
                    continue
                plen = int(net.prefixlen)
                tables.setdefault(plen, {})[int(net.network_address)] = (
                    cls._parse_asn(parts[1]),
                    str(net),
                )
        return sorted(tables.keys(), reverse=True), tables

    def lookup(self, ip: str):
        ip_int = int(ipaddress.IPv6Address(ip))
        for plen in self._prefix_lengths_desc:
            shift = 128 - plen
            net_int = (ip_int >> shift) << shift if shift > 0 else ip_int
            if net_int in self._tables[plen]:
                return self._tables[plen][net_int]
        return None, None
