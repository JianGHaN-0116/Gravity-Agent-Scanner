from __future__ import annotations

import importlib
import ipaddress
import os
import sys
from pathlib import Path

import numpy as np


class SixGraphError(RuntimeError):
    """6Graph runtime error."""


def _ipv6_to_nibbles(ip_str: str) -> list[int]:
    return [int(ch, 16) for ch in ipaddress.IPv6Address(ip_str).exploded.replace(":", "")]


def _pattern_to_colon(pattern_hex32: str) -> str:
    blocks = [pattern_hex32[i : i + 4] for i in range(0, 32, 4)]
    return ":".join(blocks)


class SixGraphMiner:
    NAME = "6graph"

    def __init__(self) -> None:
        default_home = Path("/home/mlnba4090/final/6Graph")
        self.home = Path(os.getenv("SIXGRAPH_HOME", str(default_home))).resolve()

    def _load_modules(self):
        if not self.home.exists():
            raise SixGraphError(f"未找到 6Graph 目录: {self.home}")
        home_str = str(self.home)
        if home_str not in sys.path:
            sys.path.insert(0, home_str)
        # 6Graph / 6Forest 都使用同名模块，先清理缓存避免串模块。
        sys.modules.pop("SpacePartition", None)
        sys.modules.pop("PatternMining", None)
        try:
            sp = importlib.import_module("SpacePartition")
            pm = importlib.import_module("PatternMining")
        except Exception as exc:
            raise SixGraphError(f"加载 6Graph 模块失败: {exc}") from exc
        return sp, pm

    def mine_patterns(
        self,
        seed_addresses: list[str],
        *,
        iterations: int = 3,
        threshold: int = 12,
        max_patterns: int = 100,
    ) -> list[dict]:
        if iterations < 0:
            raise SixGraphError("iterations 必须 >= 0")
        if threshold < 0:
            raise SixGraphError("threshold 必须 >= 0")
        if max_patterns <= 0:
            return []

        seeds: list[str] = []
        seen: set[str] = set()
        for raw in seed_addresses:
            raw = (raw or "").strip()
            if not raw:
                continue
            try:
                ip = str(ipaddress.IPv6Address(raw))
            except ipaddress.AddressValueError:
                continue
            if ip not in seen:
                seen.add(ip)
                seeds.append(ip)
        if len(seeds) < 2:
            return []

        arr = np.array([_ipv6_to_nibbles(ip) for ip in seeds], dtype=np.uint8)
        if arr.ndim != 2 or arr.shape[1] != 32:
            raise SixGraphError("6Graph 输入种子格式异常。")

        sp, pm = self._load_modules()
        pm.threshold = int(threshold)

        patterns: list[np.ndarray] = []
        outliers: list[np.ndarray] = []

        for region in sp.DHC(arr):
            p, o = pm.OutlierDetect(region)
            patterns.extend(p)
            outliers.extend(o)

        for _ in range(iterations):
            if len(outliers) < 2:
                break
            stacked = np.vstack(outliers)
            outliers = []
            for region in sp.DHC(stacked):
                p, o = pm.OutlierDetect(region)
                patterns.extend(p)
                outliers.extend(o)

        results: list[dict] = []
        for p in patterns:
            if not isinstance(p, np.ndarray) or p.ndim != 2 or p.shape[0] < 2:
                continue
            tarr = p.T
            pattern_chars: list[str] = []
            free_nibbles = 0
            for idx in range(32):
                splits = np.bincount(tarr[idx], minlength=16)
                nonzero = np.where(splits > 0)[0]
                if len(nonzero) == 1:
                    pattern_chars.append(format(int(nonzero[0]), "x"))
                else:
                    pattern_chars.append("*")
                    free_nibbles += 1
            pattern_hex32 = "".join(pattern_chars)
            sample_ips = [
                str(ipaddress.IPv6Address(int("".join(format(int(x), "x") for x in row), 16)))
                for row in p[:3]
            ]
            results.append(
                {
                    "pattern_hex32": pattern_hex32,
                    "pattern_colon": _pattern_to_colon(pattern_hex32),
                    "seed_count": int(p.shape[0]),
                    "free_nibbles": int(free_nibbles),
                    "sample_seeds": sample_ips,
                }
            )

        results.sort(key=lambda x: (-x["seed_count"], x["free_nibbles"], x["pattern_hex32"]))
        return results[:max_patterns]
