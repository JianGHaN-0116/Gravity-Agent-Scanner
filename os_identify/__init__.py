"""
os_identify — 操作系统识别子系统

功能：
  1. 对单个 IPv4/IPv6 地址或地址列表进行操作系统指纹识别
  2. 使用 nmap OS 指纹库做相似度匹配
  3. 结果存储到 SQLite 数据库（IP、操作系统、置信度）
  4. 生成可信度分析报告（JSON/Markdown）

使用方式：
    from os_identify import identify_os, get_os_identify_manager

    # 单 IP 同步识别
    result = identify_os("8.8.8.8")
    print(result["best_os"], result["confidence"])

    # 启动后台批量任务
    manager = get_os_identify_manager()
    run = manager.start_os_identify(["1.2.3.4", "5.6.7.8"])

    # 生成可信度报告（JSON）
    report = manager.generate_confidence_report(run["run_id"])

    # 导出报告为 Markdown
    result = manager.export_report(run["run_id"], format="markdown")
"""

from .pipeline import (
    OsIdentifyManager,
    DEFAULT_SCAN_TIMEOUT,
    DB_PATH,
    MODULE_DIR,
    RUNTIME_DIR,
    identify_os,
    get_os_identify_manager,
    _probe_port_for_os,
    _send_tcp_probe,
    _build_tcp_ipv4_packet,
    _build_tcp_ipv6_packet,
    _canonical_ip,
    _normalize_ip_list,
    _get_local_ip,
    _checksum,
)

from .nmap_fingerprints import (
    TCPResponseFeatures,
    Fingerprint,
    MatchScore,
    parse_tcp_packet,
    score_fingerprint,
    find_best_os_match,
    get_os_fingerprints,
    invalidate_cache,
)

__all__ = [
    # Manager
    "OsIdentifyManager",
    "get_os_identify_manager",
    # 核心识别函数
    "identify_os",
    # 低层工具（供调试/测试）
    "_probe_port_for_os",
    "_send_tcp_probe",
    "_build_tcp_ipv4_packet",
    "_build_tcp_ipv6_packet",
    "_canonical_ip",
    "_normalize_ip_list",
    "_get_local_ip",
    "_checksum",
    # 指纹库
    "TCPResponseFeatures",
    "Fingerprint",
    "MatchScore",
    "parse_tcp_packet",
    "score_fingerprint",
    "find_best_os_match",
    "get_os_fingerprints",
    "invalidate_cache",
    # 常量
    "DEFAULT_SCAN_TIMEOUT",
    "DB_PATH",
    "MODULE_DIR",
    "RUNTIME_DIR",
]
