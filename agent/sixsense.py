from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from runtime_paths import ensure_runtime_roots, sixsense_generation_dir, sixsense_train_dir


class SixSenseError(RuntimeError):
    """6Sense runtime error."""


class SixSenseMiner:
    NAME = "6sense"
    DEFAULT_TRAIN_EPOCHS = 50
    DEFAULT_TRAIN_BATCH_SIZE = 3200

    def __init__(self) -> None:
        ensure_runtime_roots()
        self.repo_root = Path("/home/mlnba4090/final")
        self.default_checkpoint_root = self.repo_root / "6SENSE" / "checkpoints"
        self.default_checkpoint_prefix = "lstm_sid_allocation_base_100_"
        self.default_raw_pfx2as_file = (
            self.repo_root / "6SENSE" / "routeviews-rv6-20260309-1200.pfx2as"
        )
        self.default_rounded_pfx2as_file = self.default_raw_pfx2as_file.with_name(
            self.default_raw_pfx2as_file.name + ".rounded"
        )
        self.home = Path(
            os.getenv("SIXSENSE_HOME", str(self.repo_root / "6SENSE" / "6Sense"))
        ).resolve()
        self.bridge = (Path(__file__).resolve().parent / "sixsense_bridge.py").resolve()
        self.train_script = (Path(__file__).resolve().parent / "sixsense_train.py").resolve()
        self.python_cmd = self._resolve_python_cmd()
        self.scanv6_path = Path(
            os.getenv(
                "SIXSENSE_SCANV6_PATH",
                str(self.repo_root / "6SENSE" / "scanv6" / "cmd" / "scanv6" / "scanv6"),
            )
        ).resolve()
        alias_bin = Path(
            os.getenv(
                "SIXSENSE_ALIASV6_PATH",
                str(
                    self.repo_root
                    / "6SENSE"
                    / "offline-dealiaser"
                    / "cmd"
                    / "aliasv6"
                    / "aliasv6"
                ),
            )
        ).resolve()
        self.offline_dealiaser_dir = alias_bin.parent
        self.pfx2as_file = Path(
            os.getenv(
                "SIXSENSE_PFX2AS_FILE",
                str(self.default_rounded_pfx2as_file),
            )
        ).resolve()
        self.alias_prefix_file = Path(
            os.getenv(
                "SIXSENSE_ALIAS_PREFIX_FILE",
                str(self.repo_root / "6SENSE" / "aliased-prefixes.txt"),
            )
        ).resolve()
        self.checkpoint_dir = os.getenv(
            "SIXSENSE_CHECKPOINT_DIR",
            str(self.default_checkpoint_root),
        ).strip()
        self.checkpoint_prefix = os.getenv(
            "SIXSENSE_LSTM_CHECKPOINT",
            self.default_checkpoint_prefix,
        ).strip()
        self.blocklist_file = os.getenv("SIXSENSE_BLOCKLIST_FILE", "/dev/null").strip() or "/dev/null"
        self.protocol = os.getenv("SIXSENSE_PROTOCOL", "icmp6_echoscan").strip() or "icmp6_echoscan"
        self.target_port = int(os.getenv("SIXSENSE_TARGET_PORT", "80"))
        self.source_ip = os.getenv("SIXSENSE_SOURCE_IP", "").strip()
        self.interface = os.getenv("SIXSENSE_INTERFACE", "").strip()
        self.gateway_mac = os.getenv("SIXSENSE_GATEWAY_MAC", "").strip()
        self.senders = int(os.getenv("SIXSENSE_SENDERS", "1"))
        self.receivers = int(os.getenv("SIXSENSE_RECEIVERS", "256"))
        self.receiver_buffer_size = int(
            os.getenv("SIXSENSE_RECEIVER_BUFFER_SIZE", "17179869184")
        )
        self.rate = int(os.getenv("SIXSENSE_RATE", "10000"))
        self.probes = int(os.getenv("SIXSENSE_PROBES", "1"))
        self.rounding_script = self.home / "rounding.py"
        self.train_epochs = int(
            os.getenv("SIXSENSE_TRAIN_EPOCHS", str(self.DEFAULT_TRAIN_EPOCHS))
        )
        self.train_batch_size = int(
            os.getenv("SIXSENSE_TRAIN_BATCH_SIZE", str(self.DEFAULT_TRAIN_BATCH_SIZE))
        )
        self.train_validation_split = float(
            os.getenv("SIXSENSE_TRAIN_VALIDATION_SPLIT", "0.15")
        )
        self.train_timeout_sec = int(os.getenv("SIXSENSE_TRAIN_TIMEOUT_SEC", "43200"))

    @staticmethod
    def _write_manifest(path: Path, payload: dict) -> None:
        path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    @staticmethod
    def _normalized_seed_set(seeds: list[str]) -> list[str]:
        return sorted(dict.fromkeys(seeds))

    @staticmethod
    def _seed_set_hash(seeds: list[str]) -> str:
        normalized = "\n".join(SixSenseMiner._normalized_seed_set(seeds)).encode("utf-8")
        return hashlib.sha256(normalized).hexdigest()[:16]

    def _checkpoint_name_for_seeds(self, seeds: list[str]) -> tuple[str, str]:
        seed_hash = self._seed_set_hash(seeds)
        prefix = self.checkpoint_prefix
        if not prefix.endswith("_"):
            prefix = f"{prefix}_"
        return f"{prefix}seedset_{seed_hash}_", seed_hash

    def _checkpoint_file(self, checkpoint_name: str) -> Path:
        checkpoint_root = Path(self.checkpoint_dir).resolve() / checkpoint_name
        return checkpoint_root / f"{checkpoint_name}all_ips.hdf5"

    @staticmethod
    def _python_supports_6sense(python_cmd: list[str]) -> bool:
        if not python_cmd:
            return False
        try:
            proc = subprocess.run(
                [
                    *python_cmd,
                    "-c",
                    "import tensorflow, pyasn, pytricia; print('ok')",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except Exception:
            return False
        return proc.returncode == 0 and "ok" in (proc.stdout or "")

    def _resolve_python_cmd(self) -> list[str]:
        explicit = os.getenv("SIXSENSE_PYTHON", "").strip()
        candidates: list[list[str]] = []
        seen: set[tuple[str, ...]] = set()

        def add(raw: str) -> None:
            raw = (raw or "").strip()
            if not raw:
                return
            cmd = shlex.split(raw)
            if not cmd:
                return
            key = tuple(cmd)
            if key in seen:
                return
            seen.add(key)
            candidates.append(cmd)

        if explicit:
            add(explicit)
        add(sys.executable)
        add(str(self.repo_root / "6SENSE" / "6Sense" / ".venv" / "bin" / "python"))
        add("/home/anaconda/envs/generator/bin/python")
        add("/home/anaconda/bin/python3")
        add("python3")

        for cmd in candidates:
            if self._python_supports_6sense(cmd):
                return cmd

        return shlex.split(explicit) if explicit else [sys.executable]

    def _looks_like_raw_routeviews(self, path: Path) -> bool:
        try:
            with path.open(encoding="utf-8", errors="ignore") as fh:
                for raw in fh:
                    line = raw.strip()
                    if not line or line.startswith(";"):
                        continue
                    parts = line.split("\t")
                    return len(parts) >= 3 and "/" not in parts[0]
        except OSError:
            return False
        return False

    def _ensure_pfx2as_file(self) -> Path:
        if self.pfx2as_file.is_file() and not self._looks_like_raw_routeviews(self.pfx2as_file):
            return self.pfx2as_file

        raw_path = self.pfx2as_file
        if not raw_path.is_file():
            raw_path = self.default_raw_pfx2as_file
        if not raw_path.is_file():
            raise SixSenseError(
                f"未找到 pfx2as 文件: {self.pfx2as_file}\n"
                f"也未找到默认 RouteViews 文件: {self.default_raw_pfx2as_file}"
            )

        rounded_path = (
            self.pfx2as_file
            if self.pfx2as_file != raw_path
            else self.default_rounded_pfx2as_file
        )
        if rounded_path.is_file() and not self._looks_like_raw_routeviews(rounded_path):
            self.pfx2as_file = rounded_path.resolve()
            return self.pfx2as_file

        if not self.rounding_script.is_file():
            raise SixSenseError(f"未找到 6Sense rounding.py: {self.rounding_script}")

        try:
            proc = subprocess.run(
                [*self.python_cmd, str(self.rounding_script), str(raw_path), str(rounded_path)],
                cwd=str(self.repo_root),
                capture_output=True,
                text=True,
                timeout=1800,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SixSenseError(f"pfx2as 预处理超时: {raw_path}") from exc
        except Exception as exc:
            raise SixSenseError(f"执行 rounding.py 失败: {exc}") from exc

        if proc.returncode != 0 or not rounded_path.is_file():
            detail = "\n".join((proc.stderr or proc.stdout or "").splitlines()[-20:]).strip()
            raise SixSenseError(
                "pfx2as 预处理失败，6Sense 需要论文/官方 README 中要求的 rounded pfx2as 文件。\n"
                f"输入: {raw_path}\n"
                f"输出: {rounded_path}\n"
                f"详情: {detail or f'退出码 {proc.returncode}'}"
            )

        self.pfx2as_file = rounded_path.resolve()
        return self.pfx2as_file

    @staticmethod
    def _hex_to_ipv6(raw_hex: str) -> str:
        return str(ipaddress.IPv6Address(int(raw_hex, 16)))

    @staticmethod
    def _eui64_link_local_to_mac(ipv6: str) -> str | None:
        try:
            addr = ipaddress.IPv6Address(ipv6)
        except ipaddress.AddressValueError:
            return None
        if not addr.is_link_local:
            return None
        packed = addr.packed
        iid = packed[8:]
        if iid[3:5] != b"\xff\xfe":
            return None
        mac = bytearray([iid[0] ^ 0x02, iid[1], iid[2], iid[5], iid[6], iid[7]])
        return ":".join(f"{b:02x}" for b in mac)

    def _autodetect_scanv6_network(self) -> tuple[str, str, str] | None:
        route_file = Path("/proc/net/ipv6_route")
        addr_file = Path("/proc/net/if_inet6")
        if not route_file.is_file() or not addr_file.is_file():
            return None

        default_iface = ""
        gateway_ip = ""
        best_metric: int | None = None
        for raw in route_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = raw.split()
            if len(parts) < 10:
                continue
            dest_hex = parts[0]
            dest_plen = parts[1]
            next_hop_hex = parts[4]
            metric_hex = parts[5]
            iface = parts[9]
            if dest_hex != "0" * 32 or dest_plen != "00":
                continue
            try:
                metric = int(metric_hex, 16)
            except ValueError:
                metric = 2**31 - 1
            if best_metric is not None and metric >= best_metric:
                continue
            default_iface = iface
            gateway_ip = self._hex_to_ipv6(next_hop_hex)
            best_metric = metric

        if not default_iface or not gateway_ip:
            return None

        source_candidates: list[tuple[int, str]] = []
        for raw in addr_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = raw.split()
            if len(parts) != 6:
                continue
            addr_hex, _, _, scope_hex, flags_hex, iface = parts
            if iface != default_iface or scope_hex != "00":
                continue
            try:
                flags = int(flags_hex, 16)
            except ValueError:
                flags = 0xFFFF
            source_candidates.append((flags, self._hex_to_ipv6(addr_hex)))

        if not source_candidates:
            return None
        source_candidates.sort(key=lambda item: item[0])
        source_ip = source_candidates[0][1]
        gateway_mac = self._eui64_link_local_to_mac(gateway_ip)
        if not gateway_mac:
            return None
        return default_iface, source_ip, gateway_mac

    def _ensure_scanner_network(self) -> None:
        if self.interface and self.source_ip and self.gateway_mac:
            return
        detected = self._autodetect_scanv6_network()
        if not detected:
            return
        iface, source_ip, gateway_mac = detected
        if not self.interface:
            self.interface = iface
        if not self.source_ip:
            self.source_ip = source_ip
        if not self.gateway_mac:
            self.gateway_mac = gateway_mac

    def _validate_scanner_runtime(self) -> None:
        self._ensure_scanner_network()
        missing: list[str] = []
        if not self.interface:
            missing.append("SIXSENSE_INTERFACE")
        if not self.source_ip:
            missing.append("SIXSENSE_SOURCE_IP")
        if not self.gateway_mac:
            missing.append("SIXSENSE_GATEWAY_MAC")
        if missing:
            raise SixSenseError(
                "6Sense 需要在线调用 scanv6，当前扫描器网卡配置不完整。\n"
                f"缺少环境变量: {', '.join(missing)}\n"
                "scanv6 至少要求配置 outgoing interface、source IPv6、gateway MAC，"
                "否则会像当前这样在 scanner.log 中直接 fatal 退出。"
            )

        try:
            ipaddress.IPv6Address(self.source_ip)
        except ipaddress.AddressValueError as exc:
            raise SixSenseError(f"SIXSENSE_SOURCE_IP 不是合法 IPv6 地址: {self.source_ip}") from exc

        if not re.fullmatch(r"(?i)[0-9a-f]{2}(?::[0-9a-f]{2}){5}", self.gateway_mac):
            raise SixSenseError(
                f"SIXSENSE_GATEWAY_MAC 格式非法: {self.gateway_mac}\n"
                "正确示例: aa:bb:cc:dd:ee:ff"
            )

    def _ensure_checkpoint(
        self,
        seeds: list[str],
        *,
        checkpoint_name: str,
        seed_hash: str,
        label: str,
        timeout_sec: int,
    ) -> Path:
        checkpoint_file = self._checkpoint_file(checkpoint_name)
        if checkpoint_file.is_file():
            return checkpoint_file

        checkpoint_root = Path(self.checkpoint_dir).resolve()
        checkpoint_root.mkdir(parents=True, exist_ok=True)
        train_work_dir = sixsense_train_dir(label)
        seed_file = train_work_dir / "train_seeds.txt"
        seed_file.write_text("\n".join(seeds) + "\n", encoding="utf-8")
        self._write_manifest(
            train_work_dir / "manifest.json",
            {
                "kind": "6sense-train",
                "label": label,
                "seed_hash": seed_hash,
                "seed_file": str(seed_file),
                "checkpoint_dir": str(checkpoint_root),
                "checkpoint_prefix": self.checkpoint_prefix,
                "checkpoint_name": checkpoint_name,
                "pfx2as_file": str(self.pfx2as_file),
            },
        )

        try:
            proc = subprocess.run(
                [
                    *self.python_cmd,
                    str(self.train_script),
                    "--sixsense-home",
                    str(self.home),
                    "--seed-file",
                    str(seed_file),
                    "--work-dir",
                    str(train_work_dir),
                    "--checkpoint-dir",
                    str(checkpoint_root),
                    "--checkpoint-name",
                    checkpoint_name,
                    "--pfx2as-file",
                    str(self.pfx2as_file),
                    "--epochs",
                    str(self.train_epochs),
                    "--batch-size",
                    str(self.train_batch_size),
                    "--validation-split",
                    str(self.train_validation_split),
                ],
                cwd=str(self.repo_root),
                capture_output=True,
                text=True,
                timeout=max(timeout_sec, self.train_timeout_sec),
                check=False,
                env={**os.environ, "PYTHONUNBUFFERED": "1", "MPLBACKEND": "Agg"},
            )
        except subprocess.TimeoutExpired as exc:
            raise SixSenseError(
                f"6Sense checkpoint 训练超时（>{max(timeout_sec, self.train_timeout_sec)}s）。"
            ) from exc
        except Exception as exc:
            raise SixSenseError(f"启动 6Sense checkpoint 训练失败: {exc}") from exc

        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
        payload = None
        if stdout:
            for line in reversed(stdout.splitlines()):
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue

        if proc.returncode != 0 or not checkpoint_file.is_file():
            detail = None
            if isinstance(payload, dict):
                detail = payload.get("error")
            if not detail:
                detail = "\n".join((stderr or stdout).splitlines()[-20:]).strip()
            raise SixSenseError(
                "6Sense 自动训练 checkpoint 失败。\n"
                f"期望输出: {checkpoint_file}\n"
                f"详情: {detail or f'退出码 {proc.returncode}'}"
            )

        return checkpoint_file

    def _validate(self) -> None:
        if not self.home.is_dir():
            raise SixSenseError(f"未找到 6Sense 目录: {self.home}")
        if not self.bridge.is_file():
            raise SixSenseError(f"未找到 6Sense bridge 脚本: {self.bridge}")
        if not self.train_script.is_file():
            raise SixSenseError(f"未找到 6Sense train 脚本: {self.train_script}")
        if not self.python_cmd:
            raise SixSenseError("SIXSENSE_PYTHON 未配置。")
        if not self._python_supports_6sense(self.python_cmd):
            raise SixSenseError(
                "未找到可用的 6Sense Python 环境。\n"
                f"当前解释器: {' '.join(self.python_cmd)}\n"
                "该环境至少需要安装 tensorflow、pyasn、pytricia。"
            )
        self._validate_scanner_runtime()
        if not self.scanv6_path.is_file():
            raise SixSenseError(f"未找到 scanv6 可执行文件: {self.scanv6_path}")
        if not self.offline_dealiaser_dir.is_dir():
            raise SixSenseError(f"未找到 offline-dealiaser 目录: {self.offline_dealiaser_dir}")
        self._ensure_pfx2as_file()
        if not self.alias_prefix_file.is_file():
            raise SixSenseError(f"未找到 aliased prefixes 文件: {self.alias_prefix_file}")
        if not self.checkpoint_dir:
            raise SixSenseError(
                f"checkpoint 根目录未配置，建议使用标准路径: {self.default_checkpoint_root}"
            )
        if not self.checkpoint_prefix:
            raise SixSenseError(
                f"checkpoint 名前缀未配置，建议使用标准前缀: {self.default_checkpoint_prefix}"
            )
        Path(self.checkpoint_dir).resolve().mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _safe_token(raw: str, default: str) -> str:
        text = "".join(
            ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in (raw or "").strip()
        ).strip("_")
        return text or default

    @staticmethod
    def _prepare_seeds(seed_addresses: list[str]) -> list[str]:
        seen: set[str] = set()
        seeds: list[str] = []
        for raw in seed_addresses:
            raw = (raw or "").strip()
            if not raw:
                continue
            try:
                ip = ipaddress.IPv6Address(raw).exploded
            except ipaddress.AddressValueError:
                continue
            if ip in seen:
                continue
            seen.add(ip)
            seeds.append(ip)
        return seeds

    def run_generation(
        self,
        seed_addresses: list[str],
        *,
        budget: int,
        ppi: int = 100000,
        per_iteration: int = 10000,
        gradient_threshold: float = 0.005,
        gpus: int = 1,
        lower_subprocesses: int = 4,
        label: str = "seed",
        timeout_sec: int = 7200,
        simulation: bool = False,
    ) -> dict:
        self._validate()

        seeds = self._prepare_seeds(seed_addresses)
        if len(seeds) < 2:
            raise SixSenseError(f"可用种子地址不足: {len(seeds)}")

        if budget <= 0:
            raise SixSenseError("budget 必须 > 0")
        if ppi <= 0:
            raise SixSenseError("ppi 必须 > 0")
        if per_iteration <= 0:
            raise SixSenseError("per_iteration 必须 > 0")
        if gradient_threshold < 0:
            raise SixSenseError("gradient_threshold 必须 >= 0")
        if gpus <= 0:
            raise SixSenseError("gpus 必须 > 0")
        if lower_subprocesses <= 0:
            raise SixSenseError("lower_subprocesses 必须 > 0")

        safe_label = self._safe_token(label, "seed")
        checkpoint_name, seed_hash = self._checkpoint_name_for_seeds(seeds)
        checkpoint_file = self._ensure_checkpoint(
            seeds,
            checkpoint_name=checkpoint_name,
            seed_hash=seed_hash,
            label=safe_label,
            timeout_sec=timeout_sec,
        )
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        work_dir = sixsense_generation_dir(safe_label)

        seed_file = work_dir / "seeds.txt"
        seed_file.write_text("\n".join(seeds) + "\n", encoding="utf-8")
        self._write_manifest(
            work_dir / "manifest.json",
            {
                "kind": "6sense-generation",
                "label": safe_label,
                "budget": budget,
                "ppi": ppi,
                "per_iteration": per_iteration,
                "gradient_threshold": gradient_threshold,
                "gpus": gpus,
                "lower_subprocesses": lower_subprocesses,
                "simulation": simulation,
                "seed_hash": seed_hash,
                "seed_file": str(seed_file),
                "checkpoint_prefix": self.checkpoint_prefix,
                "checkpoint_name": checkpoint_name,
                "checkpoint_file": str(checkpoint_file),
                "pfx2as_file": str(self.pfx2as_file),
                "alias_prefix_file": str(self.alias_prefix_file),
            },
        )

        comparison_name = f"6SENSE_{safe_label}_{ts}"
        cmd = [
            *self.python_cmd,
            str(self.bridge),
            "--sixsense-home",
            str(self.home),
            "--seed-file",
            str(seed_file),
            "--work-dir",
            str(work_dir),
            "--budget",
            str(budget),
            "--ppi",
            str(ppi),
            "--per-iteration",
            str(per_iteration),
            "--gradient-threshold",
            str(gradient_threshold),
            "--comparison-name",
            comparison_name,
            "--label",
            safe_label,
            "--checkpoint-dir",
            str(Path(self.checkpoint_dir).resolve()),
            "--checkpoint-name",
            checkpoint_name,
            "--pfx2as-file",
            str(self.pfx2as_file),
            "--alias-prefix-file",
            str(self.alias_prefix_file),
            "--scanv6-path",
            str(self.scanv6_path),
            "--offline-dealiaser-dir",
            str(self.offline_dealiaser_dir),
            "--protocol",
            self.protocol,
            "--target-port",
            str(self.target_port),
            "--blocklist-file",
            self.blocklist_file,
            "--source-ip",
            self.source_ip,
            "--interface",
            self.interface,
            "--gateway-mac",
            self.gateway_mac,
            "--senders",
            str(self.senders),
            "--receivers",
            str(self.receivers),
            "--receiver-buffer-size",
            str(self.receiver_buffer_size),
            "--rate",
            str(self.rate),
            "--probes",
            str(self.probes),
            "--cooldown-time",
            "0",
            "--gpus",
            str(gpus),
            "--lower-subprocesses",
            str(lower_subprocesses),
        ]
        if simulation:
            cmd.append("--simulation")

        env = os.environ.copy()
        env.setdefault("PYTHONUNBUFFERED", "1")

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(self.repo_root),
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
                env=env,
            )
        except subprocess.TimeoutExpired:
            raise SixSenseError(f"6Sense 运行超时（>{timeout_sec}s）。")
        except Exception as exc:
            raise SixSenseError(f"启动 6Sense 失败: {exc}") from exc

        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()

        payload = None
        if stdout:
            for line in reversed(stdout.splitlines()):
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue

        if proc.returncode != 0:
            if isinstance(payload, dict) and payload.get("error"):
                raise SixSenseError(str(payload["error"]))
            detail = "\n".join((stderr or stdout).splitlines()[-20:]).strip()
            raise SixSenseError(detail or f"6Sense 运行失败，退出码 {proc.returncode}")

        if not isinstance(payload, dict) or not payload.get("ok"):
            detail = payload.get("error") if isinstance(payload, dict) else None
            if not detail:
                detail = "\n".join((stderr or stdout).splitlines()[-20:]).strip()
            raise SixSenseError(detail or "6Sense 返回结果无法解析。")

        payload["seed_file"] = str(seed_file)
        payload["stderr_tail"] = "\n".join(stderr.splitlines()[-20:]) if stderr else ""
        return payload
