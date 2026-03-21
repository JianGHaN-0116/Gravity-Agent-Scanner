#!/usr/bin/env python3
"""
迁移脚本：将现有结果文件迁移到新的 download/<user>/<feature>/ 目录结构

使用方式：
    python migrate_results_to_user_isolated_storage.py [--dry-run]

注意事项：
    - 默认会执行实际迁移，添加 --dry-run 仅预览操作
    - 迁移前会备份原文件
"""

import json
import os
import re
import shutil
import sys
from datetime import datetime
from pathlib import Path

# 配置路径
REPO_ROOT = Path("/home/mlnba4090/final")
DOWNLOAD_ROOT = REPO_ROOT / "download"
OS_IDENTIFY_RUNTIME = REPO_ROOT / "os_identify" / "runtime"

# 功能目录常量
FEATURE_OS_IDENTIFY = "os_identify"
FEATURE_PATTERNS = "patterns"
FEATURE_CANDIDATES = "candidates"
FEATURE_ALIVE = "alive_ips"
FEATURE_BATCH = "batch_results"
FEATURE_SERVICE_PROBE = "service_probe"


def safe_token(raw: str, default: str = "item") -> str:
    """安全的文件名 token"""
    text = "".join(
        ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in (raw or "").strip()
    ).strip("_")
    return text or default


def timestamp() -> str:
    """当前时间戳"""
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def ensure_dir(path: Path) -> Path:
    """确保目录存在"""
    path.mkdir(parents=True, exist_ok=True)
    return path


def migrate_file(src: Path, dest_dir: Path, dry_run: bool = False) -> bool:
    """迁移单个文件"""
    if not src.exists():
        print(f"  ⚠ 源文件不存在: {src}")
        return False
    
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_file = dest_dir / src.name
    
    if dest_file.exists():
        # 文件已存在，添加时间戳后缀
        stem = dest_file.stem
        suffix = dest_file.suffix
        new_name = f"{stem}_migrated_{timestamp()}{suffix}"
        dest_file = dest_dir / new_name
    
    if dry_run:
        print(f"  📋 [DRY-RUN] 将迁移: {src}")
        print(f"      -> {dest_file}")
        return True
    else:
        try:
            shutil.copy2(src, dest_file)
            print(f"  ✅ 已迁移: {src.name} -> {dest_file.relative_to(REPO_ROOT)}")
            return True
        except Exception as e:
            print(f"  ❌ 迁移失败: {src} - {e}")
            return False


def migrate_os_identify_files(user_id: str = "admin", dry_run: bool = False):
    """迁移 OS 识别结果文件"""
    print(f"\n📁 迁移 OS 识别结果 (用户: {user_id})")
    
    dest_dir = DOWNLOAD_ROOT / user_id / FEATURE_OS_IDENTIFY
    runtime_dir = OS_IDENTIFY_RUNTIME
    
    if not runtime_dir.exists():
        print("  ⚠ OS identify runtime 目录不存在")
        return
    
    # 迁移 os_probe_*.json 和 os_probe_*.md 文件
    os_probe_files = list(runtime_dir.glob("os_probe_*.json")) + list(runtime_dir.glob("os_probe_*.md"))
    
    if not os_probe_files:
        print("  ⚠ 没有找到 OS probe 文件")
        return
    
    print(f"  找到 {len(os_probe_files)} 个文件")
    
    for f in os_probe_files:
        migrate_file(f, dest_dir, dry_run)


def migrate_service_probe_files(user_id: str = "admin", dry_run: bool = False):
    """迁移服务探测结果文件"""
    print(f"\n📁 迁移服务探测结果 (用户: {user_id})")
    
    dest_dir = DOWNLOAD_ROOT / user_id / FEATURE_SERVICE_PROBE
    runtime_dir = OS_IDENTIFY_RUNTIME
    
    if not runtime_dir.exists():
        print("  ⚠ OS identify runtime 目录不存在")
        return
    
    # 迁移 service_probe_*.json 文件
    service_files = list(runtime_dir.glob("service_probe_*.json"))
    
    if not service_files:
        print("  ⚠ 没有找到服务探测文件")
        return
    
    print(f"  找到 {len(service_files)} 个文件")
    
    for f in service_files:
        migrate_file(f, dest_dir, dry_run)


def migrate_existing_download_files(dry_run: bool = False):
    """迁移 download/admin/ 目录下的现有文件"""
    print(f"\n📁 迁移 download/admin/ 现有文件")
    
    admin_dir = DOWNLOAD_ROOT / "admin"
    if not admin_dir.exists():
        print("  ⚠ admin 目录不存在")
        return
    
    files = list(admin_dir.glob("*"))
    if not files:
        print("  ⚠ 没有找到文件")
        return
    
    print(f"  找到 {len(files)} 个文件/目录")
    
    # 按文件类型分类
    for f in files:
        if f.is_file():
            if f.name.startswith("os_probe_"):
                dest_dir = admin_dir / FEATURE_OS_IDENTIFY
                migrate_file(f, dest_dir, dry_run)
            elif f.name.startswith("service_probe_"):
                dest_dir = admin_dir / FEATURE_SERVICE_PROBE
                migrate_file(f, dest_dir, dry_run)
            elif f.name.startswith("IPv6_"):
                dest_dir = admin_dir / FEATURE_CANDIDATES
                migrate_file(f, dest_dir, dry_run)
            else:
                print(f"  ⚠ 未分类文件: {f.name}")


def reorganize_download_structure(dry_run: bool = False):
    """重组 download 目录结构"""
    print("\n📁 重组 download 目录结构")
    
    # 确保各功能目录存在
    for user_dir in DOWNLOAD_ROOT.iterdir():
        if not user_dir.is_dir():
            continue
        
        user_id = user_dir.name
        
        # 创建功能子目录
        for feature in [FEATURE_OS_IDENTIFY, FEATURE_PATTERNS, FEATURE_CANDIDATES, 
                        FEATURE_ALIVE, FEATURE_BATCH, FEATURE_SERVICE_PROBE]:
            ensure_dir(user_dir / feature)
        
        print(f"  ✅ 已创建 {user_id} 的功能目录结构")


def main():
    dry_run = "--dry-run" in sys.argv
    
    print("=" * 60)
    print("GravityAgent 结果文件迁移工具")
    print("=" * 60)
    
    if dry_run:
        print("\n⚠️  DRY-RUN 模式：仅预览操作，不实际执行迁移\n")
    
    # 1. 重组 download 目录结构
    reorganize_download_structure(dry_run)
    
    # 2. 迁移 os_identify/runtime/ 下的文件
    migrate_os_identify_files("admin", dry_run)
    
    # 3. 迁移服务探测文件
    migrate_service_probe_files("admin", dry_run)
    
    # 4. 迁移 download/admin/ 下现有文件
    migrate_existing_download_files(dry_run)
    
    print("\n" + "=" * 60)
    if dry_run:
        print("✅ DRY-RUN 完成，请检查上述预览结果")
        print("   如确认无误，请移除 --dry-run 参数执行实际迁移")
    else:
        print("✅ 迁移完成")
        print("\n📋 新的目录结构:")
        print(f"   {DOWNLOAD_ROOT}/<user>/")
        print(f"       ├── {FEATURE_OS_IDENTIFY}/    # OS 识别结果")
        print(f"       ├── {FEATURE_PATTERNS}/      # 模式挖掘结果")
        print(f"       ├── {FEATURE_CANDIDATES}/    # 候选地址结果")
        print(f"       ├── {FEATURE_ALIVE}/         # 存活地址查询结果")
        print(f"       ├── {FEATURE_BATCH}/         # 批次扫描结果")
        print(f"       └── {FEATURE_SERVICE_PROBE}/ # 服务探测结果")
    print("=" * 60)


if __name__ == "__main__":
    main()
