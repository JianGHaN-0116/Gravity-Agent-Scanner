#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import sys
from pathlib import Path


DEFAULT_SIXSENSE_HOME = (Path(__file__).resolve().parents[1] / "6SENSE" / "6Sense").resolve()
DEFAULT_TRAIN_EPOCHS = 50
DEFAULT_TRAIN_BATCH_SIZE = 3200
DEFAULT_LEARNING_RATE = 1e-3
DEFAULT_DROPOUT = 0.2
DEFAULT_LSTM_LAYERS = [512, 256]
if DEFAULT_SIXSENSE_HOME.is_dir():
    default_home_str = str(DEFAULT_SIXSENSE_HOME)
    if default_home_str not in sys.path:
        sys.path.insert(0, default_home_str)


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


def _cleanup_checkpoint_artifacts(checkpoint_file: Path) -> list[str]:
    checkpoint_dir = checkpoint_file.parent
    if not checkpoint_dir.is_dir():
        return []
    removed: list[str] = []
    for path in sorted(checkpoint_dir.glob("*.hdf5")):
        if path == checkpoint_file:
            continue
        path.unlink(missing_ok=True)
        removed.append(path.name)
    return removed


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser()
    p.add_argument("--sixsense-home", required=True)
    p.add_argument("--seed-file", required=True)
    p.add_argument("--work-dir", required=True)
    p.add_argument("--checkpoint-dir", required=True)
    p.add_argument("--checkpoint-name", required=True)
    p.add_argument("--pfx2as-file", required=True)
    p.add_argument("--epochs", type=int, default=DEFAULT_TRAIN_EPOCHS)
    p.add_argument("--batch-size", type=int, default=DEFAULT_TRAIN_BATCH_SIZE)
    p.add_argument("--validation-split", type=float, default=0.15)
    p.add_argument("--learning-rate", type=float, default=DEFAULT_LEARNING_RATE)
    p.add_argument("--dropout", type=float, default=DEFAULT_DROPOUT)
    p.add_argument("--force", action="store_true")
    return p


def main() -> int:
    args = _build_arg_parser().parse_args()
    work_dir = Path(args.work_dir).resolve()
    seed_file = Path(args.seed_file).resolve()
    sixsense_home = Path(args.sixsense_home).resolve()
    checkpoint_dir = Path(args.checkpoint_dir).resolve()
    checkpoint_file = checkpoint_dir / args.checkpoint_name / f"{args.checkpoint_name}all_ips.hdf5"

    try:
        if args.epochs <= 0:
            raise ValueError("epochs 必须 > 0")
        if args.batch_size <= 0:
            raise ValueError("batch_size 必须 > 0")
        if not 0 <= args.validation_split < 1:
            raise ValueError("validation_split 必须在 [0, 1) 范围内")
        if not sixsense_home.is_dir():
            raise FileNotFoundError(f"未找到 6Sense 目录: {sixsense_home}")
        if not seed_file.is_file():
            raise FileNotFoundError(f"未找到种子文件: {seed_file}")
        if not Path(args.pfx2as_file).is_file():
            raise FileNotFoundError(f"未找到 pfx2as 文件: {args.pfx2as_file}")

        if checkpoint_file.is_file() and not args.force:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "skipped": True,
                        "checkpoint_file": str(checkpoint_file),
                    },
                    ensure_ascii=False,
                )
            )
            return 0

        work_dir.mkdir(parents=True, exist_ok=True)
        dataset_dir = work_dir / "dataset"
        dataset_dir.mkdir(parents=True, exist_ok=True)
        checkpoint_dir.mkdir(parents=True, exist_ok=True)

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

        os.environ.setdefault("MPLBACKEND", "Agg")

        import config as conf
        from Generator.DatasetEncoders import AllocationEncoder
        from Generator.ModelWrapper import ModelBase
        from Generator.NN_models import GeneratorMaskedLSTM
        from Generator.SeedObject import SeedObject

        conf.HOME_DIRECTORY = str(work_dir) + "/"
        conf.DATASET_FILE = "dataset/"
        conf.UPDATED_PFX_AS_FILE = str(Path(args.pfx2as_file).resolve())
        conf.MODEL_CHECKPOINTS = "models/"
        conf.CHECKPOINT_LSTM = args.checkpoint_name

        seed_dataset = SeedObject(
            "6SENSE_CHECKPOINT_TRAIN",
            prefix=conf.HOME_DIRECTORY,
            sid_checkpoint=conf.CHECKPOINT_LSTM,
            dataset_prefix=conf.DATASET_FILE,
            lower_names_to_use=["all_ips"],
            lower=False,
            upper=True,
            checkpoint_folder=conf.MODEL_CHECKPOINTS,
            prefix_filename=conf.UPDATED_PFX_AS_FILE,
        )

        allocation_samples = seed_dataset.allocation_dataset

        def sample_allocations(count: int, _category: str):
            if allocation_samples.shape[0] == 0:
                raise ValueError("allocation_dataset 为空，无法初始化 SID 训练。")
            idx = os.urandom(count * 2)
            picks = [b % allocation_samples.shape[0] for b in idx[:count]]
            return allocation_samples[picks, :]

        model = ModelBase(
            dataset=seed_dataset.sid_datasets,
            PriorLevel=sample_allocations,
            hps={
                "model": GeneratorMaskedLSTM,
                "seq_length": 8,
                "max_length": 16,
                "checkpoint": seed_dataset.sid_generator_checkpoints,
                "lr": args.learning_rate,
                "dropout": args.dropout,
                "layers": DEFAULT_LSTM_LAYERS,
                "encoder": AllocationEncoder,
                "preload": False,
                "validation_split": args.validation_split,
                "BATCH_SIZE": args.batch_size,
            },
        )
        model.TrainLSTM(args.epochs, plot=False, name="6SENSE_CHECKPOINT_TRAIN")

        if not checkpoint_file.is_file():
            raise FileNotFoundError(f"训练完成但未生成 checkpoint: {checkpoint_file}")

        removed_files = _cleanup_checkpoint_artifacts(checkpoint_file)

        print(
            json.dumps(
                {
                    "ok": True,
                    "checkpoint_file": str(checkpoint_file),
                    "checkpoint_dir": str(checkpoint_dir),
                    "epochs": args.epochs,
                    "seed_count": len(seeds),
                    "removed_checkpoint_files": removed_files,
                    "work_dir": str(work_dir),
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
