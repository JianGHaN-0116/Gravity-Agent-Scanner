from __future__ import annotations

import importlib
import ipaddress
import os
import sys
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

import numpy as np


class SixForestError(RuntimeError):
    """6Forest runtime error."""


def _ipv6_to_nibbles(ip_str: str) -> list[int]:
    return [int(ch, 16) for ch in ipaddress.IPv6Address(ip_str).exploded.replace(":", "")]


def _pattern_to_colon(pattern_hex32: str) -> str:
    blocks = [pattern_hex32[i : i + 4] for i in range(0, 32, 4)]
    return ":".join(blocks)


class SixForestMiner:
    NAME = "6forest"

    def __init__(self) -> None:
        default_home = Path("/home/mlnba4090/final/6Forest")
        self.home = Path(os.getenv("SIXFOREST_HOME", str(default_home))).resolve()

    def _load_modules(self):
        if not self.home.exists():
            raise SixForestError(f"未找到 6Forest 目录: {self.home}")
        home_str = str(self.home)
        if home_str not in sys.path:
            sys.path.insert(0, home_str)
        # 6Forest / 6Graph 都使用同名模块，先清理缓存避免串模块。
        sys.modules.pop("SpacePartition", None)
        sys.modules.pop("OutlierDetection", None)
        try:
            sp = importlib.import_module("SpacePartition")
            od = importlib.import_module("OutlierDetection")
        except Exception as exc:
            raise SixForestError(f"加载 6Forest 模块失败: {exc}") from exc
        return sp, od

    def mine_patterns(
        self,
        seed_addresses: list[str],
        *,
        max_patterns: int = 100,
    ) -> list[dict]:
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
            raise SixForestError("6Forest 输入种子格式异常。")

        sp, od = self._load_modules()

        patterns: list[np.ndarray] = []
        mute_out = StringIO()
        with redirect_stdout(mute_out):
            for region in sp.DHC(arr):
                p, _ = od.OutlierDetect(region)
                patterns.extend(p)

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
