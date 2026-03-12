#!/usr/bin/env python3
from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import os
import shutil
import sys
from pathlib import Path
from typing import TYPE_CHECKING


DEFAULT_SIXSENSE_HOME = (Path(__file__).resolve().parents[1] / "6SENSE" / "6Sense").resolve()
if DEFAULT_SIXSENSE_HOME.is_dir():
    default_home_str = str(DEFAULT_SIXSENSE_HOME)
    if default_home_str not in sys.path:
        sys.path.insert(0, default_home_str)

if TYPE_CHECKING:
    from Generator.AllocationGenerator import NaiveWeightUpdateWithoutZerosEvenFirst
    from Generator.DatasetEncoders import AllocationEncoder
    from Generator.Generator import Generator_AUL
    from Generator.MultiProcessIIDGenerator import MultiProcessIIDGenerator
    from Generator.MultiProcessSIDGenerator import MultiProcessSIDGenerator
    from Generator.NN_models import GeneratorMaskedLSTM
    from Generator.RunGeneration import ComparisonModel_online
    from Generator.Sampling import predict_base_function_faster
    from Generator.SeedObject import SeedObject


def _safe_token(raw: str, default: str) -> str:
    text = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in (raw or "").strip())
    text = text.strip("_")
    return text or default


def _read_seed_file(path: Path) -> list[str]:
    seen: set[str] = set()
    seeds: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line:
            continue
        ip = ipaddress.IPv6Address(line).exploded
        if ip in seen:
            continue
        seen.add(ip)
        seeds.append(ip)
    return seeds


def _read_unique_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    seen: set[str] = set()
    out: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line in seen:
            continue
        seen.add(line)
        out.append(line)
    return out


def _cleanup_checkpoint_artifacts(checkpoint_dir: Path, checkpoint_name: str) -> list[str]:
    target_dir = checkpoint_dir / checkpoint_name
    final_file = target_dir / f"{checkpoint_name}all_ips.hdf5"
    if not target_dir.is_dir():
        return []
    removed: list[str] = []
    for path in sorted(target_dir.glob("*.hdf5")):
        if path == final_file:
            continue
        path.unlink(missing_ok=True)
        removed.append(path.name)
    return removed


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser()
    p.add_argument("--sixsense-home", required=True)
    p.add_argument("--seed-file", required=True)
    p.add_argument("--work-dir", required=True)
    p.add_argument("--budget", type=int, required=True)
    p.add_argument("--ppi", type=int, required=True)
    p.add_argument("--per-iteration", type=int, required=True)
    p.add_argument("--gradient-threshold", type=float, required=True)
    p.add_argument("--comparison-name", required=True)
    p.add_argument("--label", required=True)
    p.add_argument("--checkpoint-dir", required=True)
    p.add_argument("--checkpoint-name", required=True)
    p.add_argument("--pfx2as-file", required=True)
    p.add_argument("--alias-prefix-file", required=True)
    p.add_argument("--scanv6-path", required=True)
    p.add_argument("--offline-dealiaser-dir", required=True)
    p.add_argument("--protocol", default="icmp6_echoscan")
    p.add_argument("--target-port", type=int, default=80)
    p.add_argument("--blocklist-file", default="/dev/null")
    p.add_argument("--source-ip", default="")
    p.add_argument("--interface", default="")
    p.add_argument("--gateway-mac", default="")
    p.add_argument("--senders", type=int, default=1)
    p.add_argument("--receivers", type=int, default=256)
    p.add_argument("--receiver-buffer-size", type=int, default=17179869184)
    p.add_argument("--rate", type=int, default=10000)
    p.add_argument("--probes", type=int, default=1)
    p.add_argument("--cooldown-time", type=int, default=0)
    p.add_argument("--gpus", type=int, default=1)
    p.add_argument("--lower-subprocesses", type=int, default=4)
    p.add_argument("--simulation", action="store_true")
    p.add_argument("--simulation-hitrate", type=int, default=10)
    return p


def _load_6sense_runtime():
    from Generator.AllocationGenerator import NaiveWeightUpdateWithoutZerosEvenFirst
    from Generator.DatasetEncoders import AllocationEncoder
    from Generator.Generator import Generator_AUL
    from Generator.MultiProcessIIDGenerator import MultiProcessIIDGenerator
    from Generator.MultiProcessSIDGenerator import MultiProcessSIDGenerator
    from Generator.NN_models import GeneratorMaskedLSTM
    from Generator.RunGeneration import ComparisonModel_online
    from Generator.Sampling import predict_base_function_faster
    from Generator.SeedObject import SeedObject

    return {
        "NaiveWeightUpdateWithoutZerosEvenFirst": NaiveWeightUpdateWithoutZerosEvenFirst,
        "AllocationEncoder": AllocationEncoder,
        "Generator_AUL": Generator_AUL,
        "MultiProcessIIDGenerator": MultiProcessIIDGenerator,
        "MultiProcessSIDGenerator": MultiProcessSIDGenerator,
        "GeneratorMaskedLSTM": GeneratorMaskedLSTM,
        "ComparisonModel_online": ComparisonModel_online,
        "predict_base_function_faster": predict_base_function_faster,
        "SeedObject": SeedObject,
    }


def main() -> int:
    args = _build_arg_parser().parse_args()
    work_dir = Path(args.work_dir).resolve()
    seed_file = Path(args.seed_file).resolve()
    sixsense_home = Path(args.sixsense_home).resolve()
    checkpoint_dir = Path(args.checkpoint_dir).resolve()

    try:
        if args.budget <= 0:
            raise ValueError("budget 必须 > 0")
        if args.ppi <= 0:
            raise ValueError("ppi 必须 > 0")
        if args.per_iteration <= 0:
            raise ValueError("per_iteration 必须 > 0")
        if args.gradient_threshold < 0:
            raise ValueError("gradient_threshold 必须 >= 0")
        if not sixsense_home.is_dir():
            raise FileNotFoundError(f"未找到 6Sense 目录: {sixsense_home}")
        if not seed_file.is_file():
            raise FileNotFoundError(f"未找到种子文件: {seed_file}")
        if not checkpoint_dir.is_dir():
            raise FileNotFoundError(f"未找到 checkpoint 目录: {checkpoint_dir}")
        if not Path(args.pfx2as_file).is_file():
            raise FileNotFoundError(f"未找到 pfx2as 文件: {args.pfx2as_file}")
        if not Path(args.alias_prefix_file).is_file():
            raise FileNotFoundError(f"未找到 alias prefix 文件: {args.alias_prefix_file}")
        if not Path(args.scanv6_path).is_file():
            raise FileNotFoundError(f"未找到 scanv6 可执行文件: {args.scanv6_path}")
        if not Path(args.offline_dealiaser_dir).is_dir():
            raise FileNotFoundError(f"未找到 offline dealiaser 目录: {args.offline_dealiaser_dir}")

        work_dir.mkdir(parents=True, exist_ok=True)
        dataset_dir = work_dir / "dataset"
        dataset_dir.mkdir(parents=True, exist_ok=True)

        seeds = _read_seed_file(seed_file)
        if len(seeds) < 2:
            raise ValueError(f"可用种子地址不足: {len(seeds)}")

        dataset_path = dataset_dir / "all_ips"
        dataset_path.write_text("\n".join(seeds) + "\n", encoding="utf-8")

        model_link = work_dir / "models"
        if model_link.exists() or model_link.is_symlink():
            if model_link.is_dir() and not model_link.is_symlink():
                shutil.rmtree(model_link)
            else:
                model_link.unlink()
        model_link.symlink_to(checkpoint_dir, target_is_directory=True)

        home_str = str(sixsense_home)
        if home_str not in sys.path:
            sys.path.insert(0, home_str)

        import config as conf

        conf.HOME_DIRECTORY = str(work_dir) + "/"
        conf.DATASET_FILE = "dataset/"
        conf.OFFLINE_DEALIASER_PATH = str(Path(args.offline_dealiaser_dir).resolve())
        conf.UPDATED_PFX_AS_FILE = str(Path(args.pfx2as_file).resolve())
        conf.ALIAS_PREFIX_FILE = str(Path(args.alias_prefix_file).resolve())
        conf.MODEL_CHECKPOINTS = "models/"
        conf.CHECKPOINT_LSTM = args.checkpoint_name
        conf.PORT_TO_SCAN = args.protocol
        conf.SCANNER_PATH = str(Path(args.scanv6_path).resolve())
        conf.SCANNER_LOG_FILEPATH = str(work_dir / "scanner.log")
        conf.SCANNER_CONFIG_FILE = str(work_dir / "6sense_config.ini")
        conf.RESET_CONFIG = True
        conf.icmp_dest_unreach_output_file = str(work_dir / "destination_unreachable.json")
        conf.blocklist_file = args.blocklist_file
        conf.source_ip = args.source_ip
        conf.interface = args.interface
        conf.gateway_mac = args.gateway_mac
        conf.cooldown_time = args.cooldown_time
        conf.senders = args.senders
        conf.receivers = args.receivers
        conf.receiver_buffer_size = args.receiver_buffer_size
        conf.rate = args.rate
        conf.probes = args.probes
        conf.expanded = "true"
        conf.flush = "true"
        conf.simulation = "true" if args.simulation else "false"
        conf.simulation_hitrate = args.simulation_hitrate
        conf.target_port = args.target_port

        with contextlib.redirect_stdout(sys.stderr):
            runtime = _load_6sense_runtime()

            seed_dataset = runtime["SeedObject"](
                args.comparison_name,
                prefix=conf.HOME_DIRECTORY,
                sid_checkpoint=conf.CHECKPOINT_LSTM,
                dataset_prefix=conf.DATASET_FILE,
                lower_names_to_use=["all_ips"],
                lower=True,
                checkpoint_folder=conf.MODEL_CHECKPOINTS,
                prefix_filename=conf.UPDATED_PFX_AS_FILE,
            )

            runtime["ComparisonModel_online"](
                args.budget,
                args.comparison_name,
                runtime["Generator_AUL"],
                seed_dataset,
                ppi=args.ppi,
                per_iteration=args.per_iteration,
                allocation_gradient_threshold=args.gradient_threshold,
                Lower64=runtime["MultiProcessIIDGenerator"],
                Upper64=runtime["MultiProcessSIDGenerator"],
                Allocations=runtime["NaiveWeightUpdateWithoutZerosEvenFirst"],
                Upper64_HPs={
                    "sampler": runtime["predict_base_function_faster"],
                    "model": runtime["GeneratorMaskedLSTM"],
                    "sampling_batch_size": 10500,
                    "gpus": args.gpus,
                    "lr": 1e-3,
                    "dropout": 0.2,
                    "layers": [512, 256],
                    "encoder": runtime["AllocationEncoder"],
                    "preload": True,
                    "validation_split": 0.15,
                },
                Lower64_HPs={
                    "Allocations": seed_dataset.allocation_proc_models.allocation_strings,
                    "subprocesses": args.lower_subprocesses,
                },
                Allocation_HPs={"threshold": 0.5, "observation_window": 3},
            )

        allocation_dir = Path(seed_dataset.ALLOCATION_FILEPATH)
        ssid_dir = Path(seed_dataset.SSID_FILEPATH)
        result_dir = ssid_dir if ssid_dir.is_dir() else allocation_dir

        generated = _read_unique_lines(result_dir / "generated")
        dealiased = _read_unique_lines(result_dir / "dealiased")
        aliased = _read_unique_lines(result_dir / "aliased")
        removed_checkpoint_files = _cleanup_checkpoint_artifacts(
            checkpoint_dir,
            args.checkpoint_name,
        )

        label = _safe_token(args.label, "seed")
        candidate_file = work_dir / f"candidates_6sense_{label}.txt"
        candidate_file.write_text("\n".join(generated) + ("\n" if generated else ""), encoding="utf-8")

        dealiased_file = work_dir / f"dealiased_6sense_{label}.txt"
        if dealiased:
            dealiased_file.write_text("\n".join(dealiased) + "\n", encoding="utf-8")

        aliased_file = work_dir / f"aliased_6sense_{label}.txt"
        if aliased:
            aliased_file.write_text("\n".join(aliased) + "\n", encoding="utf-8")

        print(
            json.dumps(
                {
                    "ok": True,
                    "candidate_count": len(generated),
                    "dealiased_count": len(dealiased),
                    "aliased_count": len(aliased),
                    "seed_count": len(seeds),
                    "candidate_file": str(candidate_file),
                    "dealiased_file": str(dealiased_file) if dealiased else "",
                    "aliased_file": str(aliased_file) if aliased else "",
                    "allocation_dir": str(allocation_dir),
                    "ssid_dir": str(ssid_dir),
                    "result_dir": str(result_dir),
                    "removed_checkpoint_files": removed_checkpoint_files,
                    "work_dir": str(work_dir),
                    "preview": generated[:20],
                },
                ensure_ascii=False,
            )
        )
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
