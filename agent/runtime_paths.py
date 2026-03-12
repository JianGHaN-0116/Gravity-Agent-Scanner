from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from uuid import uuid4


REPO_ROOT = Path("/home/mlnba4090/final")
RUNS_ROOT = Path(os.getenv("AGENT_RUNS_ROOT", str(REPO_ROOT / "runs"))).resolve()

AGENT_ROOT = RUNS_ROOT / "agent"
AGENT_EXPORTS_ROOT = AGENT_ROOT / "exports"
AGENT_TMP_ROOT = AGENT_ROOT / "tmp"
AGENT_JOBS_ROOT = AGENT_ROOT / "jobs"
ENTROPY_IP_ROOT = AGENT_ROOT / "entropy_ip"

SIXSENSE_ROOT = RUNS_ROOT / "6sense"
SIXSENSE_TRAIN_ROOT = SIXSENSE_ROOT / "train"
SIXSENSE_GENERATION_ROOT = SIXSENSE_ROOT / "generation"


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def safe_token(raw: str, default: str = "item") -> str:
    text = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in (raw or "").strip())
    text = text.strip("_")
    return text or default


def timestamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def ensure_runtime_roots() -> None:
    for root in (
        RUNS_ROOT,
        AGENT_ROOT,
        AGENT_EXPORTS_ROOT,
        AGENT_TMP_ROOT,
        AGENT_JOBS_ROOT,
        ENTROPY_IP_ROOT,
        SIXSENSE_ROOT,
        SIXSENSE_TRAIN_ROOT,
        SIXSENSE_GENERATION_ROOT,
    ):
        ensure_dir(root)


def agent_export_path(category: str, name: str, *, suffix: str = ".txt", prefix: str | None = None) -> Path:
    ensure_runtime_roots()
    category_dir = ensure_dir(AGENT_EXPORTS_ROOT / safe_token(category, "misc"))
    stem = safe_token(name, "item")
    file_prefix = safe_token(prefix, "artifact") if prefix else safe_token(category, "artifact")
    return category_dir / f"{file_prefix}_{stem}{suffix}"


def agent_temp_path(prefix: str, *, suffix: str = ".txt") -> Path:
    ensure_runtime_roots()
    token = safe_token(prefix, "tmp")
    return AGENT_TMP_ROOT / f"{token}_{timestamp()}_{uuid4().hex[:8]}{suffix}"


def entropy_ip_run_dir(label: str = "run") -> Path:
    ensure_runtime_roots()
    path = ENTROPY_IP_ROOT / safe_token(label, "run") / timestamp()
    return ensure_dir(path)


def sixsense_train_dir(label: str) -> Path:
    ensure_runtime_roots()
    path = SIXSENSE_TRAIN_ROOT / safe_token(label, "train") / timestamp()
    return ensure_dir(path)


def sixsense_generation_dir(label: str) -> Path:
    ensure_runtime_roots()
    path = SIXSENSE_GENERATION_ROOT / safe_token(label, "run") / timestamp()
    return ensure_dir(path)
