from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

from runtime_paths import entropy_ip_run_dir


class EntropyIPError(RuntimeError):
    """Entropy/IP runtime error."""


_SEGMENT_LINE_RE = re.compile(
    r"^# segment\t(?P<stype>[^\t]+)\t\s*(?P<start>\d+)\t\s*(?P<stop>\d+)\t(?P<avg>[0-9.]+)"
)
_CONST_RULE_RE = re.compile(r"^\s{2}(?P<val>[0-9a-f]+)\s+(?P<pct>[0-9]+(?:\.[0-9]+)?)%$")
_RANGE_RULE_RE = re.compile(
    r"^\*\s+(?P<start>[0-9a-f]+)-(?P<stop>[0-9a-f]+)\s+(?P<pct>[0-9]+(?:\.[0-9]+)?)%$"
)


def _ipv6_to_hex32(ip_str: str) -> str:
    return ipaddress.IPv6Address(ip_str).exploded.replace(":", "").lower()


def _parse_bits_from_header(line: str) -> tuple[str, int, int] | None:
    # Example: "A: bits 0-32 (hex chars  1- 8)"
    if ": bits " not in line:
        return None
    try:
        seg_name, tail = line.split(": bits ", 1)
        bit_range = tail.split(" ", 1)[0]
        bit_start_s, bit_stop_s = bit_range.split("-", 1)
        return seg_name.strip(), int(bit_start_s), int(bit_stop_s)
    except Exception:
        return None


class EntropyIPMiner:
    NAME = "entropy-ip"

    def __init__(self) -> None:
        default_home = Path("/home/mlnba4090/final/agent/vendor/entropy-ip-py3")
        self.home = Path(os.getenv("ENTROPY_IP_HOME", str(default_home))).resolve()

    def _script(self, filename: str) -> Path:
        path = self.home / filename
        if not path.is_file():
            raise EntropyIPError(f"未找到 Entropy/IP 脚本: {path}")
        return path

    def _run_script(self, script_name: str, args: list[str], stdout_path: Path) -> None:
        script = self._script(script_name)
        cmd = [sys.executable, str(script), *args]
        with stdout_path.open("w", encoding="utf-8") as out:
            proc = subprocess.run(
                cmd,
                cwd=str(self.home),
                stdout=out,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
        if proc.returncode != 0:
            detail = (proc.stderr or "").strip().splitlines()[-5:]
            raise EntropyIPError(
                f"{script_name} 执行失败 (code={proc.returncode}): "
                + (" | ".join(detail) if detail else "无错误输出")
            )

    def _parse_segments(self, segments_text: str) -> list[dict]:
        segments: list[dict] = []
        for raw in segments_text.splitlines():
            line = raw.strip()
            if not line:
                continue
            m = _SEGMENT_LINE_RE.match(line)
            if not m:
                continue
            segments.append(
                {
                    "stype": m.group("stype"),
                    "bit_start": int(m.group("start")),
                    "bit_stop": int(m.group("stop")),
                    "avg_entropy": float(m.group("avg")),
                }
            )
        return segments

    def _parse_analysis(self, analysis_text: str) -> list[dict]:
        rules: list[dict] = []
        current_segment: str | None = None
        current_start = 0
        current_stop = 0

        for raw in analysis_text.splitlines():
            line = raw.rstrip("\n")
            if not line.strip():
                continue

            header = _parse_bits_from_header(line.strip())
            if header:
                current_segment, current_start, current_stop = header
                continue

            if current_segment is None:
                continue

            m_const = _CONST_RULE_RE.match(line)
            if m_const:
                val = m_const.group("val").lower()
                rules.append(
                    {
                        "segment": current_segment,
                        "bit_start": current_start,
                        "bit_stop": current_stop,
                        "kind": "const",
                        "value_start": val,
                        "value_stop": val,
                        "coverage_pct": float(m_const.group("pct")),
                    }
                )
                continue

            m_range = _RANGE_RULE_RE.match(line)
            if m_range:
                rules.append(
                    {
                        "segment": current_segment,
                        "bit_start": current_start,
                        "bit_stop": current_stop,
                        "kind": "range",
                        "value_start": m_range.group("start").lower(),
                        "value_stop": m_range.group("stop").lower(),
                        "coverage_pct": float(m_range.group("pct")),
                    }
                )

        rules.sort(
            key=lambda r: (
                -r["coverage_pct"],
                r["segment"],
                r["kind"],
                r["value_start"],
                r["value_stop"],
            )
        )
        return rules

    def mine_patterns(
        self,
        seed_addresses: list[str],
        *,
        max_patterns: int = 100,
        sample_limit: int | None = None,
    ) -> dict:
        if max_patterns <= 0:
            return {
                "seed_count": 0,
                "used_seed_count": 0,
                "segments": [],
                "rules": [],
                "rules_all": [],
                "rules_total": 0,
                "encoded_top": [],
                "segments_text": "",
                "analysis_text": "",
                "encoded_text": "",
            }

        if sample_limit is not None and sample_limit <= 1:
            raise EntropyIPError("sample_limit 必须 > 1")

        if not self.home.exists():
            raise EntropyIPError(f"未找到 Entropy/IP 目录: {self.home}")

        seeds_hex: list[str] = []
        seen: set[str] = set()
        for raw in seed_addresses:
            raw = (raw or "").strip()
            if not raw:
                continue
            try:
                ip_hex = _ipv6_to_hex32(raw)
            except ipaddress.AddressValueError:
                continue
            if ip_hex not in seen:
                seen.add(ip_hex)
                seeds_hex.append(ip_hex)

        total_seeds = len(seeds_hex)
        if total_seeds < 2:
            return {
                "seed_count": total_seeds,
                "used_seed_count": total_seeds,
                "segments": [],
                "rules": [],
                "rules_all": [],
                "rules_total": 0,
                "encoded_top": [],
                "segments_text": "",
                "analysis_text": "",
                "encoded_text": "",
            }

        used = seeds_hex if sample_limit is None else seeds_hex[:sample_limit]

        run_dir = entropy_ip_run_dir("mine")
        ips_path = run_dir / "ips_hex32.txt"
        segments_path = run_dir / "segments.txt"
        analysis_path = run_dir / "analysis.txt"
        encoded_path = run_dir / "encoded.csv"

        ips_path.write_text("\n".join(used) + "\n", encoding="utf-8")

        self._run_script("a1-segments.py", [str(ips_path)], segments_path)
        self._run_script("a2-mining.py", [str(ips_path), str(segments_path)], analysis_path)
        self._run_script("a3-encode.py", [str(ips_path), str(analysis_path)], encoded_path)

        segments_text = segments_path.read_text(encoding="utf-8", errors="ignore")
        analysis_text = analysis_path.read_text(encoding="utf-8", errors="ignore")
        encoded_text = encoded_path.read_text(encoding="utf-8", errors="ignore")

        (run_dir / "manifest.json").write_text(
            "{\n"
            f'  "kind": "entropy-ip",\n'
            f'  "seed_count": {total_seeds},\n'
            f'  "used_seed_count": {len(used)},\n'
            f'  "ips_path": "{ips_path}",\n'
            f'  "segments_path": "{segments_path}",\n'
            f'  "analysis_path": "{analysis_path}",\n'
            f'  "encoded_path": "{encoded_path}"\n'
            "}\n",
            encoding="utf-8",
        )

        segments = self._parse_segments(segments_text)
        rules_all = self._parse_analysis(analysis_text)
        rules = rules_all[:max_patterns]

        encoded_lines = [line.strip() for line in encoded_text.splitlines() if line.strip()]
        encoded_top = Counter(encoded_lines).most_common(10)

        return {
            "seed_count": total_seeds,
            "used_seed_count": len(used),
            "segments": segments,
            "rules": rules,
            "rules_all": rules_all,
            "rules_total": len(rules_all),
            "encoded_top": encoded_top,
            "segments_text": segments_text,
            "analysis_text": analysis_text,
            "encoded_text": encoded_text,
            "work_dir": str(run_dir),
            "ips_path": str(ips_path),
            "segments_path": str(segments_path),
            "analysis_path": str(analysis_path),
            "encoded_path": str(encoded_path),
        }
