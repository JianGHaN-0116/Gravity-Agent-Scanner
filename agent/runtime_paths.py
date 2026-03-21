from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from uuid import uuid4


REPO_ROOT = Path("/home/mlnba4090/final")
RUNS_ROOT = Path(os.getenv("AGENT_RUNS_ROOT", str(REPO_ROOT / "runs"))).resolve()
DOWNLOAD_ROOT = REPO_ROOT / "download"

AGENT_ROOT = RUNS_ROOT / "agent"
AGENT_EXPORTS_ROOT = AGENT_ROOT / "exports"
AGENT_TMP_ROOT = AGENT_ROOT / "tmp"
AGENT_JOBS_ROOT = AGENT_ROOT / "jobs"
ENTROPY_IP_ROOT = AGENT_ROOT / "entropy_ip"

SIXSENSE_ROOT = RUNS_ROOT / "6sense"
SIXSENSE_TRAIN_ROOT = SIXSENSE_ROOT / "train"
SIXSENSE_GENERATION_ROOT = SIXSENSE_ROOT / "generation"

# 功能子目录名称常量
FEATURE_OS_IDENTIFY = "os_identify"       # OS 识别结果
FEATURE_PATTERNS = "patterns"             # 模式挖掘结果
FEATURE_CANDIDATES = "candidates"          # 候选地址生成结果
FEATURE_ALIVE = "alive_ips"               # 存活地址查询结果
FEATURE_BATCH = "batch_results"           # 批次扫描结果
FEATURE_SIXSENSE = "6sense"               # 6Sense 相关结果
FEATURE_ENTROPY_IP = "entropy_ip"         # Entropy/IP 相关结果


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


# ─────────────────────────────────────────────────────────────
# 用户隔离结果存储路径（download/<user>/<feature>/）
# ─────────────────────────────────────────────────────────────

# 当前用户上下文（用于命令行工具，在 web_app 中会被设置为实际用户）
_current_user_id: str = "default"
_current_user_lock = __import__("threading").Lock()


def set_current_user(user_id: str) -> None:
    """设置当前用户上下文，用于命令行工具"""
    global _current_user_id
    with _current_user_lock:
        _current_user_id = user_id


def get_current_user() -> str:
    """获取当前用户上下文"""
    return _current_user_id


def ensure_download_root() -> None:
    """确保 download 根目录存在"""
    ensure_dir(DOWNLOAD_ROOT)


def ensure_user_feature_dir(user_id: str, feature: str) -> Path:
    """
    获取用户指定功能的存储目录，不存在则创建。
    
    Args:
        user_id: 用户 ID
        feature: 功能标识，如 FEATURE_OS_IDENTIFY
        
    Returns:
        Path: download/<user_id>/<feature>/ 目录路径
    """
    ensure_download_root()
    user_dir = DOWNLOAD_ROOT / safe_token(user_id, "user")
    feature_dir = user_dir / feature
    return ensure_dir(feature_dir)


def user_result_path(
    user_id: str | None,
    feature: str,
    name: str,
    *,
    suffix: str = ".txt",
    prefix: str | None = None,
) -> Path:
    """
    生成用户结果文件的完整路径。
    目录结构: download/<user_id>/<feature>/<prefix>_<name>_<timestamp>.<suffix>
    
    Args:
        user_id: 用户 ID，为 None 则使用当前用户上下文
        feature: 功能标识
        name: 结果名称（如组织名、任务名等）
        suffix: 文件后缀，默认 .txt
        prefix: 文件名前缀，默认使用 feature
        
    Returns:
        Path: 完整的文件路径
    """
    uid = user_id if user_id else get_current_user()
    feature_dir = ensure_user_feature_dir(uid, feature)
    stem = safe_token(name, "result")
    file_prefix = safe_token(prefix, feature) if prefix else safe_token(feature, "result")
    ts = timestamp()
    return feature_dir / f"{file_prefix}_{stem}_{ts}{suffix}"


def user_os_identify_path(user_id: str, ip: str, suffix: str = ".json") -> Path:
    """生成 OS 识别结果文件路径"""
    safe_ip = safe_token(ip.replace(":", "_"), "ip")
    return user_result_path(user_id, FEATURE_OS_IDENTIFY, safe_ip, suffix=suffix)


def user_patterns_path(user_id: str, org_name: str, algorithm: str, suffix: str = ".txt") -> Path:
    """生成模式挖掘结果文件路径"""
    combined = f"{algorithm}_{org_name}"
    return user_result_path(user_id, FEATURE_PATTERNS, combined, prefix=algorithm, suffix=suffix)


def user_candidates_path(user_id: str, org_name: str, algorithm: str, suffix: str = ".txt") -> Path:
    """生成候选地址结果文件路径"""
    combined = f"{algorithm}_{org_name}"
    return user_result_path(user_id, FEATURE_CANDIDATES, combined, prefix=algorithm, suffix=suffix)


def user_alive_ips_path(user_id: str, org_name: str, suffix: str = ".txt") -> Path:
    """生成存活地址结果文件路径"""
    return user_result_path(user_id, FEATURE_ALIVE, org_name, suffix=suffix)


def user_batch_result_path(user_id: str, batch_id: str, suffix: str = ".txt") -> Path:
    """生成批次扫描结果文件路径"""
    return user_result_path(user_id, FEATURE_BATCH, batch_id, suffix=suffix)


def list_user_results(user_id: str, feature: str | None = None) -> list[Path]:
    """
    列出用户的结果文件。
    
    Args:
        user_id: 用户 ID
        feature: 功能标识，为 None 则列出所有功能目录
        
    Returns:
        list[Path]: 结果文件路径列表
    """
    user_dir = DOWNLOAD_ROOT / safe_token(user_id, "user")
    if not user_dir.exists():
        return []
    
    results = []
    if feature:
        feature_dir = user_dir / feature
        if feature_dir.exists():
            results.extend(sorted(feature_dir.iterdir()))
    else:
        for feat_dir in user_dir.iterdir():
            if feat_dir.is_dir():
                results.extend(sorted(feat_dir.iterdir()))
    return [f for f in results if f.is_file()]


def get_all_user_dirs() -> list[str]:
    """获取所有用户目录名"""
    if not DOWNLOAD_ROOT.exists():
        return []
    return [d.name for d in DOWNLOAD_ROOT.iterdir() if d.is_dir()]
