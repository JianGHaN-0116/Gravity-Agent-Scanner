#!/usr/bin/env python3
"""
web_app.py — GravityAgent Web Interface  (Multi-User Edition)
"""
from __future__ import annotations

import hashlib, heapq, ipaddress, json, os, re, secrets, shutil, sqlite3, subprocess
import sys
import threading, time
import uuid
from datetime import datetime
from functools import wraps
from pathlib import Path

import httpx
from flask import Flask, g, jsonify, render_template, request, send_file, session

AGENT_DIR = Path(__file__).resolve().parent
BASE_DIR = AGENT_DIR.parent
for _path in (AGENT_DIR, BASE_DIR):
    _path_str = str(_path)
    if _path_str not in sys.path:
        sys.path.insert(0, _path_str)

from dns_server_find.expand_public_ipv4 import write_ip_export
from postgres_fallback import get_batch_by_id as pg_get_batch_by_id, list_batches as pg_list_batches
from runtime_paths import agent_temp_path, ensure_runtime_roots

BASE_DIR     = BASE_DIR
BATCH_DB_DIR = BASE_DIR / "data"
MASTER_DB    = BASE_DIR / "master.db"
AGENT_DIR    = AGENT_DIR
USERS_DB     = AGENT_DIR / "users.db"
UPLOAD_DIR   = BASE_DIR / "upload"
DOWNLOAD_DIR = BASE_DIR / "download"
SCANNER_USER_DEFAULT = os.getenv("SCANNER_USER", os.getenv("SCANNER_USERNAME", "admin"))
SCANNER_PASSWORD_DEFAULT = os.getenv("SCANNER_PASSWORD", "admin123")
BUILTIN_ADMINS = [
    ("admin", "管理员", "admin123"),
    ("realtime", "实时管理员", "realtime"),
]

# 文件大小限制
MAX_SIZE_ADMIN = 10 * 1024 ** 3   # 10 GB
MAX_SIZE_USER  = 500 * 1024 ** 2  # 500 MB
LLM_HTTP_TIMEOUT_SEC = float(os.getenv("LLM_HTTP_TIMEOUT_SEC", "7200"))
FILE_READY_TIMEOUT_SEC = float(os.getenv("FILE_READY_TIMEOUT_SEC", "43200"))
FILE_READY_POLL_SEC = float(os.getenv("FILE_READY_POLL_SEC", "1.0"))
CHAT_JOB_SYNC_WAIT_SEC = float(os.getenv("CHAT_JOB_SYNC_WAIT_SEC", "2.0"))
CHAT_JOB_RETENTION_SEC = float(os.getenv("CHAT_JOB_RETENTION_SEC", "86400"))

ensure_runtime_roots()

DEFAULT_CONFIG = {
    "llm_api_key":  "sk-cp-Kjf5d55fJBy7Vg9eMOysMUoKX8dhPQyKSwGwQNkSMJ6BuSdGzy7xwJVLhnCiRpiHSW1wCE2Pp12YRLVsHSjBgFrBvtmHjIyzUN6eg69XhgA-KNJWFY8855g",
    "llm_base_url": "https://api.minimaxi.com/v1",
    "llm_model":    "MiniMax-M2.5",
    "scanner_api":  "http://127.0.0.1:3000",
    "scanner_db_url": os.getenv("GRAVITY_DB_URL", os.getenv("DATABASE_URL", "postgres://gravity:gravity@127.0.0.1:5432/gravity_scanner")),
    "scanner_user": SCANNER_USER_DEFAULT,
    "scanner_password": SCANNER_PASSWORD_DEFAULT,
    "proxy_url":    "http://127.0.0.1:7890",
    "enable_proxy": True,
}

MAX_CIDR_EXPAND_LIMIT = int(os.getenv("MAX_CIDR_EXPAND_LIMIT", "20000000"))

# ── DB ────────────────────────────────────────────────────────

def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(USERS_DB))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

def init_db():
    # 确保上传/下载目录存在
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    with _db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                user_id       TEXT PRIMARY KEY,
                name          TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role          TEXT NOT NULL DEFAULT 'user',
                status        TEXT NOT NULL DEFAULT 'active',
                created_at    TEXT DEFAULT (datetime('now','localtime'))
            );
            CREATE TABLE IF NOT EXISTS pending_registrations (
                reg_id        INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id       TEXT NOT NULL UNIQUE,
                name          TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                submitted_at  TEXT DEFAULT (datetime('now','localtime')),
                status        TEXT NOT NULL DEFAULT 'pending'
            );
            CREATE TABLE IF NOT EXISTS user_configs (
                user_id     TEXT PRIMARY KEY,
                config_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scan_ownership (
                batch_id     TEXT PRIMARY KEY,
                user_id      TEXT NOT NULL,
                priority     INTEGER NOT NULL DEFAULT 1,
                submitted_at TEXT DEFAULT (datetime('now','localtime'))
            );
            CREATE TABLE IF NOT EXISTS user_files (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     TEXT NOT NULL,
                file_path   TEXT NOT NULL UNIQUE,
                file_name   TEXT NOT NULL,
                file_size   INTEGER DEFAULT 0,
                created_at  TEXT DEFAULT (datetime('now','localtime'))
            );
            CREATE TABLE IF NOT EXISTS chat_history (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     TEXT NOT NULL,
                role        TEXT NOT NULL,
                content     TEXT NOT NULL,
                tool_calls  TEXT DEFAULT '[]',
                created_at  TEXT DEFAULT (datetime('now','localtime'))
            );
            CREATE INDEX IF NOT EXISTS idx_chat_history_user ON chat_history(user_id, id);
            CREATE TABLE IF NOT EXISTS dns_discovery_ownership (
                run_id       TEXT PRIMARY KEY,
                user_id      TEXT NOT NULL,
                created_at   TEXT DEFAULT (datetime('now','localtime'))
            );
            CREATE TABLE IF NOT EXISTS os_identify_ownership (
                run_id       TEXT PRIMARY KEY,
                user_id      TEXT NOT NULL,
                created_at   TEXT DEFAULT (datetime('now','localtime'))
            );
        """)
    _ensure_admin_accounts()

def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()

def _ensure_admin_accounts():
    """
    确保内置管理员账号存在。
    - 保留默认 admin/admin123（兼容旧使用习惯）
    - 新增 realtime/realtime（用户要求）
    """
    with _db() as conn:
        for user_id, name, password in BUILTIN_ADMINS:
            row = conn.execute(
                "SELECT user_id FROM users WHERE user_id=?",
                (user_id,),
            ).fetchone()
            if row:
                # 对内置管理员做强制对齐，确保角色与优先级语义稳定。
                conn.execute(
                    "UPDATE users SET name=?, password_hash=?, role='admin', status='active' WHERE user_id=?",
                    (name, _sha256(password), user_id),
                )
            else:
                conn.execute(
                    "INSERT INTO users (user_id,name,password_hash,role,status) VALUES (?,?,?,?,?)",
                    (user_id, name, _sha256(password), "admin", "active"),
                )

    print("\n⚙  内置管理员账号已就绪")
    print("   admin / admin123")
    print("   realtime / realtime\n")

def _builtin_admin_match(user_id: str, password: str) -> tuple[bool, str]:
    for uid, name, pwd in BUILTIN_ADMINS:
        if user_id == uid and password == pwd:
            return True, name
    return False, ""

def _upsert_admin_user(user_id: str, name: str, password: str):
    with _db() as conn:
        row = conn.execute(
            "SELECT user_id FROM users WHERE user_id=?",
            (user_id,),
        ).fetchone()
        if row:
            conn.execute(
                "UPDATE users SET name=?, password_hash=?, role='admin', status='active' WHERE user_id=?",
                (name, _sha256(password), user_id),
            )
        else:
            conn.execute(
                "INSERT INTO users (user_id,name,password_hash,role,status) VALUES (?,?,?,?,?)",
                (user_id, name, _sha256(password), "admin", "active"),
            )

# ── Auth ──────────────────────────────────────────────────────

def _current_user() -> dict | None:
    uid = session.get("user_id")
    if not uid:
        return None
    with _db() as conn:
        row = conn.execute(
            "SELECT user_id,name,role,status FROM users WHERE user_id=?",(uid,)
        ).fetchone()
    if row and row["status"] == "active":
        return dict(row)
    return None

def login_required(f):
    @wraps(f)
    def dec(*a, **kw):
        u = _current_user()
        if not u: return jsonify({"error":"未登录","code":"UNAUTHORIZED"}),401
        g.user = u; return f(*a, **kw)
    return dec

def admin_required(f):
    @wraps(f)
    def dec(*a, **kw):
        u = _current_user()
        if not u: return jsonify({"error":"未登录","code":"UNAUTHORIZED"}),401
        if u["role"]!="admin": return jsonify({"error":"需要管理员权限","code":"FORBIDDEN"}),403
        g.user = u; return f(*a, **kw)
    return dec

# ── Per-user config & Agent ───────────────────────────────────

_agent_cache: dict[str,object] = {}
_agent_lock  = threading.Lock()
_conv_hist:  dict[str,list]   = {}
_conv_lock   = threading.Lock()
_chat_jobs: dict[str,dict] = {}
_chat_jobs_lock = threading.Lock()

def _get_cfg(uid: str) -> dict:
    with _db() as conn:
        row = conn.execute("SELECT config_json FROM user_configs WHERE user_id=?",(uid,)).fetchone()
    if row:
        try: return {**DEFAULT_CONFIG, **json.loads(row["config_json"])}
        except: pass
    return dict(DEFAULT_CONFIG)

def _save_cfg(uid: str, cfg: dict):
    with _db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO user_configs (user_id,config_json) VALUES (?,?)",
            (uid, json.dumps(cfg, ensure_ascii=False)),
        )


def _register_user_file(uid: str, file_path: Path) -> str:
    target = file_path.resolve()
    with _db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO user_files(user_id,file_path,file_name,file_size) VALUES(?,?,?,?)",
            (uid, str(target), target.name, target.stat().st_size),
        )
    return str(target)

def _configure_agent_runtime(uid: str):
    import agent as am

    cfg = _get_cfg(uid)
    am.SCANNER_API = cfg["scanner_api"]
    am.SCANNER_USER = cfg.get("scanner_user", SCANNER_USER_DEFAULT)
    am.SCANNER_PASSWORD = cfg.get("scanner_password", SCANNER_PASSWORD_DEFAULT)
    am.LLM_API_KEY = cfg["llm_api_key"]
    am.LLM_BASE_URL = cfg["llm_base_url"]
    am.LLM_MODEL = cfg["llm_model"]
    return am

def _build_agent(uid: str):
    from langchain_openai import ChatOpenAI
    from langgraph.prebuilt import create_react_agent
    am = _configure_agent_runtime(uid)
    cfg   = _get_cfg(uid)
    proxy = cfg["proxy_url"] if cfg.get("enable_proxy") else None
    llm_timeout = httpx.Timeout(
        connect=30.0,
        read=LLM_HTTP_TIMEOUT_SEC,
        write=LLM_HTTP_TIMEOUT_SEC,
        pool=LLM_HTTP_TIMEOUT_SEC,
    )
    hc    = httpx.Client(proxy=proxy, timeout=llm_timeout) if proxy else httpx.Client(trust_env=False, timeout=llm_timeout)
    ahc   = httpx.AsyncClient(proxy=proxy, timeout=llm_timeout) if proxy else httpx.AsyncClient(trust_env=False, timeout=llm_timeout)
    llm = ChatOpenAI(model=cfg["llm_model"],temperature=0,api_key=cfg["llm_api_key"],
        base_url=cfg["llm_base_url"],http_client=hc,http_async_client=ahc)
    tools=[am.list_organizations,am.query_org_stats,am.query_org_alive_ips,
           am.mine_org_patterns_6graph, am.mine_org_patterns_6forest, am.mine_org_patterns_entropy_ip,
           am.predict_org_candidates_6graph, am.predict_org_candidates_6forest, am.predict_org_candidates_entropy_ip, am.predict_org_candidates_6sense,
           am.predict_candidates_from_file,
           am.submit_scan,am.submit_scan_prefix,am.get_batch_status,am.get_alive_ips,
           am.start_dns_server_discovery, am.list_dns_server_discovery_runs,
           am.get_dns_server_discovery_status, am.get_dns_server_discovery_results,
           am.identify_os_single, am.identify_os_batch, am.identify_os_from_scan_batch,
           am.list_os_identify_runs, am.get_os_identify_status, am.get_os_identify_results]
    return create_react_agent(model=llm,tools=tools,prompt=am.SYSTEM_PROMPT)

def _get_agent(uid: str):
    with _agent_lock:
        if uid not in _agent_cache:
            _agent_cache[uid] = _build_agent(uid)
        return _agent_cache[uid]

def _rebuild_agent(uid: str):
    with _agent_lock:
        _agent_cache[uid] = _build_agent(uid)

# ── Priority Scan Queue ───────────────────────────────────────

_pq:      list           = []
_pq_lock  = threading.Lock()
_pq_event = threading.Event()
_pq_meta: dict[str,dict] = {}

def _enqueue(
    uid: str,
    role: str,
    fpath: str,
    count: int,
    scan_ports: list[int] | None = None,
    scan_icmp: bool | None = None,
    scan_parallel_probes: bool | None = None,
) -> str:
    token = secrets.token_hex(8)
    pri   = 100 if role=="admin" else 1
    scan_ports = list(scan_ports or [])
    with _pq_lock:
        heapq.heappush(
            _pq,
            (-pri, time.time(), token, uid, fpath, tuple(scan_ports), scan_icmp, scan_parallel_probes),
        )
        _pq_meta[token] = {"status":"queued","user_id":uid,"priority":pri,
            "submitted_count":count,"batch_id":None,
            "scan_ports": ",".join(str(p) for p in scan_ports),
            "scan_icmp": scan_icmp,
            "scan_parallel_probes": scan_parallel_probes,
            "error":"",
            "queued_at":datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    _pq_event.set()
    return token

def _scan_worker():
    while True:
        _pq_event.wait(timeout=5); _pq_event.clear()
        while True:
            with _pq_lock:
                if not _pq: break
                item = heapq.heappop(_pq)
            _,_,token,uid,fpath,scan_ports,scan_icmp,scan_parallel_probes = item
            with _pq_lock:
                if token in _pq_meta: _pq_meta[token]["status"]="submitting"
            batch_id, submit_error = _do_submit(
                uid,
                fpath,
                list(scan_ports),
                scan_icmp,
                scan_parallel_probes,
            )
            try: os.unlink(fpath)
            except: pass
            with _pq_lock:
                if token in _pq_meta:
                    _pq_meta[token]["status"]="submitted" if batch_id else "failed"
                    _pq_meta[token]["batch_id"]=batch_id
                    _pq_meta[token]["error"]=submit_error or ""
            if batch_id:
                pri = _pq_meta.get(token,{}).get("priority",1)
                with _db() as conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO scan_ownership(batch_id,user_id,priority) VALUES(?,?,?)",
                        (batch_id,uid,pri))

threading.Thread(target=_scan_worker,daemon=True,name="scan-worker").start()

# ── Scanner helpers ───────────────────────────────────────────

def _scanner_get(path: str, cfg: dict|None=None) -> dict|list|None:
    base=(cfg or DEFAULT_CONFIG).get("scanner_api",DEFAULT_CONFIG["scanner_api"])
    try:
        with httpx.Client(trust_env=False,timeout=5) as c:
            return c.get(f"{base}{path}").json()
    except: return None

def _normalize_status(status: str) -> str:
    s = (status or "").strip().lower()
    if s in ("running", "completed", "stopped", "failed", "pending"):
        return s
    return "unknown"

def _do_submit(
    uid: str,
    fpath: str,
    scan_ports: list[int] | None = None,
    scan_icmp: bool | None = None,
    scan_parallel_probes: bool | None = None,
) -> tuple[str|None, str|None]:
    if not Path(fpath).is_file():
        return None, f"提交文件不存在: {fpath}"

    try:
        am = _configure_agent_runtime(uid)
        return am._submit_batch_file(
            str(fpath),
            ports=scan_ports or None,
            icmp=scan_icmp,
            parallel_probes=scan_parallel_probes,
        )
    except Exception as e:
        return None, f"提交异常: {e}"

def _get_batch_info(bid: str, cfg: dict|None=None) -> dict|None:
    data=_scanner_get("/api/batch", cfg)
    if isinstance(data,list):
        for b in data:
            id_=b.get("id","")
            if id_==bid or id_.startswith(bid):
                submitted_by = str(b.get("submitted_by") or "").strip()
                return {
                    **b,
                    "status_raw": b.get("status", ""),
                    "status": _normalize_status(str(b.get("status", ""))),
                    "submitted_by": submitted_by,
                }
    pg_row = pg_get_batch_by_id(bid, db_url=(cfg or DEFAULT_CONFIG).get("scanner_db_url"))
    if isinstance(pg_row, dict):
        return {
            **pg_row,
            "status_raw": pg_row.get("status", ""),
            "status": _normalize_status(str(pg_row.get("status", ""))),
            "submitted_by": str(pg_row.get("submitted_by") or "").strip(),
        }
    if MASTER_DB.exists():
        try:
            conn=sqlite3.connect(f"file:{MASTER_DB}?mode=ro",uri=True)
            conn.row_factory=sqlite3.Row
            row=conn.execute("SELECT * FROM batches WHERE id=? OR id LIKE ?",
                (bid,bid[:8]+"%")).fetchone()
            conn.close()
            if row:
                d = dict(row)
                d["status_raw"] = d.get("status", "")
                d["status"] = _normalize_status(str(d.get("status", "")))
                return d
        except: pass
    return None

_FILE_PATH_RE = re.compile(r"(/[\w/.\-]+\.(?:txt|csv|json|list|md))")
_UUID_RE = re.compile(
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    re.IGNORECASE,
)


def _extract_file_paths(reply: str) -> list[str]:
    if not reply:
        return []
    paths = _FILE_PATH_RE.findall(reply)
    # 去重且保持顺序
    return list(dict.fromkeys(paths))


def _wait_until_files_ready(paths: list[str], timeout_sec: float) -> list[str]:
    if not paths:
        return []
    pending = list(dict.fromkeys(paths))
    deadline = time.time() + max(1.0, timeout_sec)
    while pending and time.time() < deadline:
        pending = [p for p in pending if not Path(p).is_file()]
        if pending:
            time.sleep(max(0.2, FILE_READY_POLL_SEC))
    return [p for p in paths if Path(p).is_file()]


def _safe_token(s: str, default: str) -> str:
    token = re.sub(r"[^0-9A-Za-z._-]+", "_", (s or "").strip()).strip("._-")
    return token or default


def _is_file_prediction_request(raw_msg: str, attached_file_path: str) -> bool:
    if not attached_file_path:
        return False
    text = (raw_msg or "").strip().lower()
    if not text:
        return True
    keywords = (
        "预测",
        "生成",
        "候选",
        "predict",
        "candidate",
        "6sense",
        "6graph",
        "6forest",
        "entropy",
    )
    return any(k in text for k in keywords)


def _infer_file_prediction_algorithm(raw_msg: str) -> str:
    text = (raw_msg or "").lower()
    if "6sense" in text:
        return "6sense"
    if "6forest" in text:
        return "6forest"
    if "entropy/ip" in text or "entropy-ip" in text or "entropy_ip" in text or "entropy" in text:
        return "entropy_ip"
    if "6graph" in text:
        return "6graph"
    return "6graph"


def _infer_prefix_filter(raw_msg: str) -> str:
    text = raw_msg or ""
    m = re.search(r"((?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f:]+/\d{1,3})", text)
    return m.group(1) if m else ""


def _fallback_predict_from_file(uid: str, raw_msg: str, attached_file_path: str) -> tuple[str, list[str]]:
    am = _configure_agent_runtime(uid)
    result = am.predict_candidates_from_file.invoke(
        {
            "file_path": attached_file_path,
            "algorithm": _infer_file_prediction_algorithm(raw_msg),
            "budget": 5000,
            "seed_limit": 0,
            "prefix_filter": _infer_prefix_filter(raw_msg),
            "save_file": True,
        }
    )
    return (
        "检测到模型未实际调用预测工具，已由后端直接执行附件预测。\n\n"
        f"{result}",
        ["predict_candidates_from_file"],
    )


def _infer_algorithm_from_path(p: Path) -> str:
    name = p.name.lower()
    if "6sense" in name:
        return "6sense"
    if "entropy" in name:
        return "entropy_ip"
    if "6forest" in name:
        return "6forest"
    if "6graph" in name:
        return "6graph"
    return "predict"


def _infer_batch_id_from_path(p: Path) -> str:
    src = p.name.lower()
    m = _UUID_RE.search(src)
    if m:
        return m.group(1)
    m = re.search(r"batch[_-]?([0-9a-z-]{8,64})", src, re.IGNORECASE)
    if m:
        return m.group(1)
    m = re.search(r"alive[_-]?([0-9a-z-]{8,64})", src, re.IGNORECASE)
    if m:
        return m.group(1)
    return "nobatch"


def _is_prediction_result_file(p: Path) -> bool:
    name = p.name.lower()
    return (
        name.startswith("candidates_")
        or "candidate" in name
        or "predict" in name
    )


def _next_available_path(base: Path) -> Path:
    if not base.exists():
        return base
    stem = base.stem
    suffix = base.suffix
    idx = 1
    while True:
        cand = base.with_name(f"{stem}_{idx}{suffix}")
        if not cand.exists():
            return cand
        idx += 1


def _reg_file(uid: str, path: str) -> str | None:
    p = Path(path)
    if not p.exists() or not p.is_file():
        return None

    uid_dl_dir = DOWNLOAD_DIR / uid
    uid_dl_dir.mkdir(parents=True, exist_ok=True)

    # 预测文件统一命名：batchID+用户名+预测算法+时间
    if _is_prediction_result_file(p):
        with _db() as conn:
            row = conn.execute("SELECT name FROM users WHERE user_id=?", (uid,)).fetchone()
        user_name = row["name"] if row and row["name"] else uid
        batch_id = _safe_token(_infer_batch_id_from_path(p), "nobatch")
        algo = _safe_token(_infer_algorithm_from_path(p), "predict")
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        ext = p.suffix or ".txt"
        file_name = f"{batch_id}_{_safe_token(user_name, uid)}_{algo}_{ts}{ext}"
    else:
        file_name = p.name

    dest = _next_available_path(uid_dl_dir / file_name)
    try:
        shutil.copy2(str(p), str(dest))
        target = dest.resolve()
    except Exception:
        return None

    with _db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO user_files(user_id,file_path,file_name,file_size) VALUES(?,?,?,?)",
            (uid, str(target), target.name, target.stat().st_size),
        )
    return str(target)


def _organize_reply_file_links(
    uid: str,
    reply: str,
    *,
    wait_timeout_sec: float = 0.0,
) -> tuple[str, list[str], list[str]]:
    """
    将回复中出现的绝对路径统一整理到 download/<uid>/ 并回写路径。
    返回：(rewritten_reply, registered_download_paths, discovered_paths)。
    """
    discovered = _extract_file_paths(reply)
    if not discovered:
        return reply, [], []

    if wait_timeout_sec > 0:
        ready_paths = _wait_until_files_ready(discovered, wait_timeout_sec)
    else:
        ready_paths = [p for p in discovered if Path(p).is_file()]

    path_map: dict[str, str] = {}
    registered: list[str] = []
    for src in ready_paths:
        dst = _reg_file(uid, src)
        if not dst:
            continue
        if not _path_under_root(Path(dst), DOWNLOAD_DIR):
            continue
        path_map[src] = dst
        registered.append(dst)

    rewritten = reply
    # 优先替换长路径，避免短路径误替换
    for src in sorted(list(dict.fromkeys(discovered)), key=len, reverse=True):
        dst = path_map.get(src)
        if dst:
            rewritten = rewritten.replace(src, dst)
        else:
            # 未能归档到 download 的路径不再作为链接输出
            rewritten = rewritten.replace(src, f"未归档文件({Path(src).name})")

    return rewritten, list(dict.fromkeys(registered)), discovered


# ── Chat history persistence ──────────────────────────────────

def _db_save_msg(uid: str, role: str, content: str, tool_calls: list | None = None):
    with _db() as conn:
        conn.execute(
            "INSERT INTO chat_history(user_id,role,content,tool_calls) VALUES(?,?,?,?)",
            (uid, role, content, json.dumps(tool_calls or [], ensure_ascii=False)),
        )

def _db_load_history(uid: str) -> list[dict]:
    with _db() as conn:
        rows = conn.execute(
            "SELECT role,content,tool_calls,created_at FROM chat_history "
            "WHERE user_id=? ORDER BY id ASC", (uid,)
        ).fetchall()
    result = []
    for r in rows:
        try: tc = json.loads(r["tool_calls"] or "[]")
        except: tc = []
        result.append({"role": r["role"], "content": r["content"],
                        "tool_calls": tc, "created_at": r["created_at"]})
    return result

def _db_clear_history(uid: str):
    with _db() as conn:
        conn.execute("DELETE FROM chat_history WHERE user_id=?", (uid,))


def _cleanup_chat_jobs() -> None:
    now = time.time()
    stale: list[str] = []
    with _chat_jobs_lock:
        for token, job in _chat_jobs.items():
            finished_at = float(job.get("finished_at") or 0.0)
            if finished_at and now - finished_at > CHAT_JOB_RETENTION_SEC:
                stale.append(token)
        for token in stale:
            _chat_jobs.pop(token, None)


def _find_running_chat_job(uid: str) -> str | None:
    with _chat_jobs_lock:
        for token, job in _chat_jobs.items():
            if job.get("user_id") != uid:
                continue
            if job.get("status") in {"queued", "running"}:
                return token
    return None


def _infer_chat_pending_label(raw_msg: str, attached_file_path: str) -> str:
    text = (raw_msg or "").strip().lower()
    if _is_file_prediction_request(raw_msg, attached_file_path):
        return "地址生成预测任务执行中"

    prediction_keywords = (
        "预测",
        "候选",
        "生成地址",
        "地址生成",
        "predict",
        "candidate",
        "generate",
        "6sense",
    )
    if any(keyword in text for keyword in prediction_keywords):
        return "地址生成预测任务执行中"


    pattern_mining_keywords = (
        "模式挖掘",
        "挖掘模式",
        "规律",
        "pattern mining",
        "mine pattern",
    )
    pattern_algo_keywords = ("6graph", "6forest", "entropy", "entropy/ip", "entropy-ip", "entropy_ip")
    if any(keyword in text for keyword in pattern_mining_keywords):
        return "模式挖掘任务执行中"
    if any(keyword in text for keyword in pattern_algo_keywords) and not any(keyword in text for keyword in prediction_keywords):
        return "模式挖掘任务执行中"

    scan_submit_keywords = (
        "提交扫描",
        "开始扫描",
        "批量扫描",
        "scan batch",
        "submit scan",
        "submit_scan",
    )
    if any(keyword in text for keyword in scan_submit_keywords):
        return "批次扫描提交任务执行中"

    scan_status_keywords = (
        "扫描进度",
        "批次状态",
        "batch status",
        "get_batch_status",
        "存活地址",
        "alive ip",
    )
    if any(keyword in text for keyword in scan_status_keywords):
        return "扫描结果查询任务执行中"
    if "batch" in text and ("状态" in text or "进度" in text):
        return "扫描结果查询任务执行中"
    if "批次" in text and ("状态" in text or "进度" in text):
        return "扫描结果查询任务执行中"
    if "存活" in text and "地址" in text:
        return "扫描结果查询任务执行中"

    return "后台任务执行中"


def _register_chat_job(uid: str, message: str, attached_file_path: str) -> tuple[str, threading.Event]:
    _cleanup_chat_jobs()
    token = uuid.uuid4().hex
    done = threading.Event()
    pending_label = _infer_chat_pending_label(message, attached_file_path)
    with _chat_jobs_lock:
        _chat_jobs[token] = {
            "token": token,
            "user_id": uid,
            "status": "queued",
            "message": message,
            "attached_file_path": attached_file_path,
            "reply": "",
            "tool_calls": [],
            "error": "",
            "created_at": datetime.now().isoformat(timespec="seconds"),
            "started_at": 0.0,
            "finished_at": 0.0,
            "pending_label": pending_label,
            "done_event": done,
        }
    return token, done


def _run_chat_job(uid: str, chat_msg: str, raw_msg: str, attached_file_path: str) -> dict:
    from langchain_core.messages import AIMessage, HumanMessage

    agent = _get_agent(uid)
    with _conv_lock:
        if uid not in _conv_hist:
            _conv_hist[uid] = _rebuild_conv_from_db(uid)
        hist = _conv_hist[uid]
        hist.append(HumanMessage(content=chat_msg))
        snap = list(hist)

    resp = agent.invoke({"messages": snap})
    reply = ""
    tools: list[str] = []
    for m in resp["messages"]:
        if m.type == "ai" and m.content:
            reply = m.content
        if hasattr(m, "tool_calls") and m.tool_calls:
            for tc in m.tool_calls:
                tools.append(tc.get("name", ""))
    tools = list(dict.fromkeys(tools))

    prediction_tools = {
        "predict_org_candidates_6graph",
        "predict_org_candidates_6forest",
        "predict_org_candidates_entropy_ip",
        "predict_org_candidates_6sense",
        "predict_candidates_from_file",
    }
    predicted = any(t in prediction_tools for t in tools)
    fallback_used = False
    if not predicted and _is_file_prediction_request(raw_msg, attached_file_path):
        reply, tools = _fallback_predict_from_file(uid, raw_msg, attached_file_path)
        predicted = True
        fallback_used = True

    wait_timeout = FILE_READY_TIMEOUT_SEC if predicted else 0.0
    reply, registered_paths, discovered_paths = _organize_reply_file_links(
        uid,
        reply,
        wait_timeout_sec=wait_timeout,
    )

    if predicted and registered_paths:
        links_block = "\n".join(f"- {p}" for p in registered_paths)
        reply = f"{reply}\n\n候选地址文件已生成，可下载：\n{links_block}"
    elif predicted and discovered_paths and not registered_paths:
        reply = (
            f"{reply}\n\n"
            f"候选文件尚未就绪（已等待 {int(FILE_READY_TIMEOUT_SEC)} 秒），"
            "请稍后在“结果文件”中刷新查看。"
        )

    with _conv_lock:
        if fallback_used:
            _conv_hist[uid] = [*snap, AIMessage(content=reply)]
        else:
            _conv_hist[uid] = list(resp["messages"])

    user_record = raw_msg or "（用户仅上传了文件）"
    if attached_file_path:
        user_record += f"\n[附件] {attached_file_path}"
    _db_save_msg(uid, "human", user_record)
    _db_save_msg(uid, "ai", reply, tools)
    return {"reply": reply, "tool_calls": tools}


def _start_chat_job(token: str, uid: str, chat_msg: str, raw_msg: str, attached_file_path: str) -> None:
    def worker():
        with _chat_jobs_lock:
            job = _chat_jobs.get(token)
            if not job:
                return
            job["status"] = "running"
            job["started_at"] = time.time()
            done = job["done_event"]
        try:
            result = _run_chat_job(uid, chat_msg, raw_msg, attached_file_path)
            with _chat_jobs_lock:
                job = _chat_jobs.get(token)
                if job:
                    job["status"] = "done"
                    job["reply"] = result["reply"]
                    job["tool_calls"] = result["tool_calls"]
                    job["finished_at"] = time.time()
        except Exception as exc:
            with _chat_jobs_lock:
                job = _chat_jobs.get(token)
                if job:
                    job["status"] = "error"
                    job["error"] = str(exc)
                    job["finished_at"] = time.time()
        finally:
            done.set()

    threading.Thread(target=worker, daemon=True).start()

def _rebuild_conv_from_db(uid: str) -> list:
    """从数据库重建 LangChain 消息列表，用于恢复上下文"""
    from langchain_core.messages import HumanMessage, AIMessage
    rows = _db_load_history(uid)
    msgs = []
    for r in rows:
        if r["role"] == "human":
            msgs.append(HumanMessage(content=r["content"]))
        elif r["role"] == "ai":
            msgs.append(AIMessage(content=r["content"]))
    return msgs


def _path_under_root(path: Path, root: Path) -> bool:
    try:
        p = path.resolve()
        r = root.resolve()
    except Exception:
        return False
    return p == r or str(p).startswith(str(r) + os.sep)

# ── Flask App ─────────────────────────────────────────────────

app=Flask(__name__,template_folder=str(AGENT_DIR/"templates"))

# 持久化 secret_key，重启后 session 不失效
_SK_FILE = AGENT_DIR / ".secret_key"
if _SK_FILE.exists():
    app.secret_key = _SK_FILE.read_text().strip()
else:
    _sk = secrets.token_hex(32)
    _SK_FILE.write_text(_sk)
    app.secret_key = _sk

from datetime import timedelta
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
)

@app.route("/")
def index(): return render_template("index.html")

# Auth routes
@app.route("/api/auth/login",methods=["POST"])
def api_login():
    d=request.get_json(force=True)
    uid=(d.get("user_id") or "").strip(); pw=d.get("password") or ""
    if not uid or not pw: return jsonify({"error":"用户名和密码不能为空"}),400

    # 内置管理员兜底：确保 realtime/admin 在 users 表异常时依然可登录。
    ok, builtin_name = _builtin_admin_match(uid, pw)
    if ok:
        _upsert_admin_user(uid, builtin_name, pw)
        session.permanent=True; session["user_id"]=uid
        return jsonify({"user_id":uid,"name":builtin_name,"role":"admin"})

    with _db() as conn:
        row=conn.execute(
            "SELECT user_id,name,role,status,password_hash FROM users WHERE user_id=?",(uid,)
        ).fetchone()
    if not row or row["password_hash"]!=_sha256(pw):
        return jsonify({"error":"用户名或密码错误"}),401
    if row["status"]!="active": return jsonify({"error":"账号已被禁用"}),403
    session.permanent=True; session["user_id"]=row["user_id"]
    return jsonify({"user_id":row["user_id"],"name":row["name"],"role":row["role"]})

@app.route("/api/auth/logout",methods=["POST"])
def api_logout(): session.clear(); return jsonify({"status":"ok"})

@app.route("/api/auth/me")
def api_me():
    u=_current_user()
    if not u: return jsonify({"error":"未登录","code":"UNAUTHORIZED"}),401
    return jsonify(u)

@app.route("/api/auth/change_password",methods=["POST"])
@login_required
def api_change_password():
    d=request.get_json(force=True)
    old=d.get("old_password") or ""; new=d.get("new_password") or ""
    if len(new)<6: return jsonify({"error":"新密码长度至少 6 位"}),400
    uid=g.user["user_id"]
    with _db() as conn:
        row=conn.execute("SELECT password_hash FROM users WHERE user_id=?",(uid,)).fetchone()
        if not row or row["password_hash"]!=_sha256(old):
            return jsonify({"error":"原密码错误"}),401
        conn.execute("UPDATE users SET password_hash=? WHERE user_id=?",(_sha256(new),uid))
    return jsonify({"status":"ok","message":"密码已修改"})

# Register
@app.route("/api/register",methods=["POST"])
def api_register():
    d=request.get_json(force=True)
    uid=(d.get("user_id") or "").strip(); name=(d.get("name") or "").strip(); pw=d.get("password") or ""
    if not uid or not name or not pw: return jsonify({"error":"用户名、姓名和密码均不能为空"}),400
    if not(3<=len(uid)<=32): return jsonify({"error":"用户名长度须在 3–32 字符之间"}),400
    if len(pw)<6: return jsonify({"error":"密码长度至少 6 位"}),400
    with _db() as conn:
        if conn.execute("SELECT 1 FROM users WHERE user_id=?",(uid,)).fetchone():
            return jsonify({"error":"该用户名已存在"}),409
        if conn.execute("SELECT 1 FROM pending_registrations WHERE user_id=? AND status='pending'",(uid,)).fetchone():
            return jsonify({"error":"该用户名已有待审核申请"}),409
        conn.execute("INSERT INTO pending_registrations(user_id,name,password_hash) VALUES(?,?,?)",
            (uid,name,_sha256(pw)))
    return jsonify({"status":"ok","message":"注册申请已提交，请等待管理员审核"})

# Admin routes
@app.route("/api/admin/pending")
@admin_required
def api_admin_pending():
    with _db() as conn:
        rows=conn.execute(
            "SELECT reg_id,user_id,name,submitted_at,status FROM pending_registrations ORDER BY submitted_at DESC"
        ).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/admin/approve/<int:reg_id>",methods=["POST"])
@admin_required
def api_admin_approve(reg_id):
    with _db() as conn:
        row=conn.execute(
            "SELECT * FROM pending_registrations WHERE reg_id=? AND status='pending'",(reg_id,)
        ).fetchone()
        if not row: return jsonify({"error":"申请不存在或已处理"}),404
        conn.execute(
            "INSERT OR IGNORE INTO users(user_id,name,password_hash,role,status) VALUES(?,?,?,?,?)",
            (row["user_id"],row["name"],row["password_hash"],"user","active"))
        conn.execute("UPDATE pending_registrations SET status='approved' WHERE reg_id=?",(reg_id,))
    return jsonify({"status":"ok","message":f"已批准用户 {row['user_id']}"})

@app.route("/api/admin/reject/<int:reg_id>",methods=["POST"])
@admin_required
def api_admin_reject(reg_id):
    with _db() as conn:
        row=conn.execute(
            "SELECT user_id FROM pending_registrations WHERE reg_id=? AND status='pending'",(reg_id,)
        ).fetchone()
        if not row: return jsonify({"error":"申请不存在或已处理"}),404
        conn.execute("UPDATE pending_registrations SET status='rejected' WHERE reg_id=?",(reg_id,))
    return jsonify({"status":"ok","message":"已拒绝申请"})

@app.route("/api/admin/users")
@admin_required
def api_admin_users():
    with _db() as conn:
        rows=conn.execute(
            "SELECT user_id,name,role,status,created_at FROM users ORDER BY created_at DESC"
        ).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/admin/users/<uid>/status",methods=["POST"])
@admin_required
def api_admin_user_toggle(uid):
    d=request.get_json(force=True); ns=d.get("status")
    if ns not in("active","disabled"): return jsonify({"error":"无效状态"}),400
    if uid=="admin": return jsonify({"error":"不能修改管理员状态"}),403
    with _db() as conn:
        conn.execute("UPDATE users SET status=? WHERE user_id=?",(ns,uid))
    with _agent_lock: _agent_cache.pop(uid,None)
    return jsonify({"status":"ok"})

# Per-user config
@app.route("/api/config",methods=["GET"])
@login_required
def api_config_get():
    cfg=_get_cfg(g.user["user_id"])
    key=cfg.get("llm_api_key","")
    cfg["llm_api_key_display"]=(key[:8]+"..."+key[-4:]) if len(key)>12 else key
    cfg.pop("llm_api_key",None)
    return jsonify(cfg)

@app.route("/api/config",methods=["POST"])
@login_required
def api_config_set():
    d=request.get_json(force=True); uid=g.user["user_id"]
    allowed={"llm_api_key","llm_base_url","llm_model","scanner_api","scanner_user","scanner_password","proxy_url","enable_proxy"}
    cfg=_get_cfg(uid)
    for k,v in d.items():
        if k in allowed: cfg[k]=v
    _save_cfg(uid,cfg)
    threading.Thread(target=_rebuild_agent,args=(uid,),daemon=True).start()
    return jsonify({"status":"ok","message":"配置已保存，Agent 正在重新初始化…"})


@app.route("/api/chat/upload", methods=["POST"])
@login_required
def api_chat_upload():
    """上传聊天附件（种子文件），返回可供工具调用的本地绝对路径。"""
    if "file" not in request.files:
        return jsonify({"error": "未收到文件"}), 400
    f = request.files["file"]
    if not f or not f.filename:
        return jsonify({"error": "文件名为空"}), 400

    uid = g.user["user_id"]
    role = g.user["role"]
    max_size = MAX_SIZE_ADMIN if role == "admin" else MAX_SIZE_USER
    allow_ext = {".txt", ".csv", ".list", ".json", ".log"}

    src_name = Path(f.filename).name
    suffix = Path(src_name).suffix.lower() or ".txt"
    if suffix not in allow_ext:
        return jsonify({"error": f"不支持的文件类型: {suffix}"}), 400

    safe_stem = re.sub(r"[^0-9A-Za-z._-]+", "_", Path(src_name).stem).strip("._-") or "chat_seed"
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    uid_up_dir = UPLOAD_DIR / uid / "chat"
    uid_up_dir.mkdir(parents=True, exist_ok=True)
    save_path = uid_up_dir / f"{safe_stem}_{ts}{suffix}"

    try:
        f.save(str(save_path))
    except Exception as exc:
        return jsonify({"error": f"保存上传文件失败: {exc}"}), 500

    fsize = save_path.stat().st_size if save_path.exists() else 0
    if fsize > max_size:
        try:
            save_path.unlink(missing_ok=True)
        except Exception:
            pass
        limit_str = "10 GB" if role == "admin" else "500 MB"
        return jsonify({"error": f"文件大小 ({fsize/1024/1024:.1f} MB) 超出限制，您的上限为 {limit_str}"}), 413

    _reg_file(uid, str(save_path))

    return jsonify(
        {
            "status": "ok",
            "file_path": str(save_path.resolve()),
            "file_name": save_path.name,
            "size": fsize,
        }
    )

# Chat
@app.route("/api/chat",methods=["POST"])
@login_required
def api_chat():
    body = request.get_json(force=True) or {}
    msg = (body.get("message") or "").strip()
    attached_file_path = (body.get("attached_file_path") or "").strip()

    uid = g.user["user_id"]
    if not msg and not attached_file_path:
        return jsonify({"error": "消息不能为空"}), 400

    if attached_file_path:
        p = Path(attached_file_path)
        if not p.is_absolute():
            p = (BASE_DIR / attached_file_path).resolve()
        user_root = (UPLOAD_DIR / uid).resolve()
        if not _path_under_root(p, user_root):
            return jsonify({"error": "附件路径非法或无权限"}), 403
        if not p.is_file():
            return jsonify({"error": f"附件不存在: {p}"}), 400

    chat_msg = msg
    if attached_file_path:
        if not chat_msg:
            chat_msg = "请使用我上传的文件做地址预测，生成候选地址并返回下载路径。"
        chat_msg += (
            f"\n\n[用户本轮上传文件]\n"
            f"file_path: {attached_file_path}\n"
            "若用户要做地址预测，必须调用 predict_candidates_from_file 并使用此 file_path；"
            "禁止在未调用工具时声称预测成功、捏造文件路径或 batch_id。"
        )
    running = _find_running_chat_job(uid)
    if running:
        with _chat_jobs_lock:
            running_job = dict(_chat_jobs.get(running) or {})
        return jsonify({
            "pending": True,
            "job_token": running,
            "status": "running",
            "message": "上一条长任务仍在执行，请等待其完成。",
            "pending_label": running_job.get("pending_label") or "后台任务执行中",
        }), 202

    token, done = _register_chat_job(uid, msg, attached_file_path)
    _start_chat_job(token, uid, chat_msg, msg, attached_file_path)
    if done.wait(timeout=max(0.0, CHAT_JOB_SYNC_WAIT_SEC)):
        with _chat_jobs_lock:
            job = dict(_chat_jobs.get(token) or {})
        if job.get("status") == "done":
            return jsonify({"reply": job.get("reply", ""), "tool_calls": job.get("tool_calls", [])})
        return jsonify({"error": job.get("error") or "任务执行失败"}), 500

    return jsonify({
        "pending": True,
        "job_token": token,
        "status": "running",
        "message": "任务已提交到后台继续执行，请稍候。",
        "pending_label": _infer_chat_pending_label(msg, attached_file_path),
    }), 202


@app.route("/api/chat/job/<token>")
@login_required
def api_chat_job(token):
    _cleanup_chat_jobs()
    with _chat_jobs_lock:
        job = dict(_chat_jobs.get(token) or {})
    if not job:
        return jsonify({"error": "无效 job token"}), 404
    if g.user["role"] != "admin" and job.get("user_id") != g.user["user_id"]:
        return jsonify({"error": "无权限"}), 403
    status = job.get("status", "queued")
    if status == "done":
        return jsonify({
            "status": status,
            "reply": job.get("reply", ""),
            "tool_calls": job.get("tool_calls", []),
            "elapsed_sec": max(
                0.0,
                (job.get("finished_at") or time.time()) - (job.get("started_at") or time.time()),
            ),
            "pending_label": job.get("pending_label") or "后台任务执行中",
        })
    if status == "error":
        return jsonify(
            {
                "status": status,
                "error": job.get("error") or "任务执行失败",
                "elapsed_sec": max(0.0, time.time() - (job.get("started_at") or time.time())),
                "pending_label": job.get("pending_label") or "后台任务执行中",
            }
        ), 500
    return jsonify({
        "status": status,
        "message": "任务仍在执行中。",
        "created_at": job.get("created_at", ""),
        "elapsed_sec": max(0.0, time.time() - (job.get("started_at") or time.time())),
        "pending_label": job.get("pending_label") or "后台任务执行中",
    }), 202

@app.route("/api/chat/reset",methods=["POST"])
@login_required
def api_chat_reset():
    uid=g.user["user_id"]
    with _conv_lock: _conv_hist.pop(uid,None)
    _db_clear_history(uid)
    return jsonify({"status":"ok"})

@app.route("/api/chat/history")
@login_required
def api_chat_history():
    """返回当前用户的历史对话记录（供前端渲染）"""
    return jsonify(_db_load_history(g.user["user_id"]))

# Scan upload
@app.route("/api/scan/upload",methods=["POST"])
@login_required
def api_scan_upload():
    if "file" not in request.files: return jsonify({"error":"未收到文件"}),400
    f=request.files["file"]
    if not f.filename: return jsonify({"error":"文件名为空"}),400
    uid=g.user["user_id"]; role=g.user["role"]; cfg=_get_cfg(uid)
    if _scanner_get("/api/stats",cfg) is None:
        return jsonify({"error":f"Scanner 不可达 ({cfg['scanner_api']})，请先启动 gravity-scanner"}),503
    # 保存上传文件到 upload/<uid>/ 目录
    uid_up_dir = UPLOAD_DIR / uid
    uid_up_dir.mkdir(parents=True, exist_ok=True)
    stem   = Path(f.filename).stem or "upload"
    suffix = Path(f.filename).suffix or ".txt"
    ts     = datetime.now().strftime("%Y%m%d_%H%M%S")
    upload_path = uid_up_dir / f"{stem}_{ts}{suffix}"
    f.save(str(upload_path))
    # 文件大小限制检查
    max_size   = MAX_SIZE_ADMIN if role == "admin" else MAX_SIZE_USER
    limit_str  = "10 GB"        if role == "admin" else "500 MB"
    fsize = upload_path.stat().st_size
    if fsize > max_size:
        try: upload_path.unlink()
        except: pass
        return jsonify({"error":f"文件大小 ({fsize/1024/1024:.1f} MB) 超出限制，您的上限为 {limit_str}"}),413
    try:
        import agent as am
        am.SCANNER_API=cfg["scanner_api"]
        ports_raw = (request.form.get("ports") or "").strip()
        scan_ports, port_err = am._parse_scanner_ports_spec(ports_raw)
        if port_err:
            return jsonify({"error":port_err}),400
        scan_icmp, icmp_err = am._parse_icmp_mode(request.form.get("icmp"))
        if icmp_err:
            return jsonify({"error":icmp_err}),400
        scan_parallel_probes, parallel_err = am._parse_parallel_probes_mode(
            request.form.get("parallel_probes")
        )
        if parallel_err:
            return jsonify({"error":parallel_err}),400
        raw=[l.strip() for l in open(str(upload_path)) if l.strip() and not l.startswith("#")]
        notes=[]; targets=am._normalize_scan_submission_lines(raw, notes)
        if not targets:
            return jsonify({"error":"文件中未找到有效的 IP 地址、CIDR 或 IP range 行"}),400
        # 目标文件放临时目录，由 worker 提交后删除；CIDR/range 原样透传给 scanner。
        sub_path = str(agent_temp_path("web_scan_queue", suffix=".txt"))
        Path(sub_path).write_text("\n".join(targets) + "\n", encoding="utf-8")
        count=len(targets)
    except Exception as e:
        return jsonify({"error":f"文件解析失败: {e}"}),500
    token=_enqueue(uid,role,sub_path,count,scan_ports,scan_icmp,scan_parallel_probes)
    return jsonify({"queue_token":token,"submitted_count":count,
        "expand_notes":notes[:10],"priority":100 if role=="admin" else 1,
        "scan_ports": scan_ports,
        "scan_icmp": scan_icmp,
        "scan_parallel_probes": scan_parallel_probes,
        "max_size_mb": max_size//1024//1024})


@app.route("/api/scan/expand_cidr_csv", methods=["POST"])
@login_required
def api_scan_expand_cidr_csv():
    payload = request.get_json(silent=True) or {}
    prefixes_raw = str(payload.get("prefixes") or "").strip()
    if not prefixes_raw:
        return jsonify({"error":"缺少 prefixes"}),400

    limit = int(payload.get("limit") or 0)
    if limit < 0:
        return jsonify({"error":"limit 必须 >= 0"}),400
    if limit == 0:
        limit = MAX_CIDR_EXPAND_LIMIT
    if limit > MAX_CIDR_EXPAND_LIMIT:
        return jsonify({"error":f"limit 超出上限，当前最大允许 {MAX_CIDR_EXPAND_LIMIT:,}"}),400

    exclude_special_use = bool(payload.get("exclude_special_use", False))
    include_private = bool(payload.get("include_private", False))
    chunk_size = max(1, int(payload.get("chunk_size") or 262144))
    threads = max(1, int(payload.get("threads") or 4))

    try:
        import agent as am

        prefix_list, err = am._parse_cidr_prefixes(
            prefixes_raw,
            default_prefixes=[],
            allowed_versions=None,
        )
        if err:
            return jsonify({"error": err}), 400

        uid = g.user["user_id"]
        uid_dl_dir = DOWNLOAD_DIR / uid
        uid_dl_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = uid_dl_dir / f"cidr_expand_{ts}.csv"

        remaining = limit
        emitted_total = 0
        with out_path.open("w", encoding="utf-8", newline="") as stream:
            stream.write("ip\n")
            for raw_prefix in prefix_list:
                if remaining <= 0:
                    break
                network = ipaddress.ip_network(raw_prefix, strict=False)
                emitted = write_ip_export(
                    stream,
                    root=network,
                    exclude_private=not include_private,
                    exclude_special_use=exclude_special_use,
                    limit=remaining,
                    output_format="csv",
                    chunk_size=chunk_size,
                    threads=threads,
                    progress_every=0,
                    progress_label="web_expand_cidr_csv",
                    include_header=(emitted_total == 0),
                )
                emitted_total += emitted
                remaining -= emitted

        registered_path = _register_user_file(uid, out_path)
        return jsonify({
            "status":"ok",
            "file_path": registered_path,
            "file_name": Path(registered_path).name,
            "download_url": f"/api/download?path={registered_path}",
            "prefixes": prefix_list,
            "emitted_count": emitted_total,
            "exclude_special_use": exclude_special_use,
            "include_private": include_private,
            "chunk_size": chunk_size,
            "threads": threads,
            "limit": limit,
        })
    except Exception as exc:
        return jsonify({"error": f"CIDR 展开失败: {exc}"}), 500

@app.route("/api/scan/queue/<token>")
@login_required
def api_scan_queue(token):
    with _pq_lock: info=dict(_pq_meta.get(token) or {})
    if not info: return jsonify({"error":"无效 token"}),404
    if g.user["role"]!="admin" and info.get("user_id")!=g.user["user_id"]:
        return jsonify({"error":"无权限"}),403
    return jsonify(info)

@app.route("/api/scan/status/<batch_id>")
@login_required
def api_scan_status(batch_id):
    cfg = _get_cfg(g.user["user_id"])
    info=_get_batch_info(batch_id, cfg)
    if not info: return jsonify({"error":f"未找到批次 {batch_id}"}),404
    if g.user["role"]!="admin":
        uid = g.user["user_id"]
        owned_ok = False
        with _db() as conn:
            row=conn.execute("SELECT user_id FROM scan_ownership WHERE batch_id=?",(batch_id,)).fetchone()
            owned_ok = bool(row and row["user_id"]==uid)
        submitted_by = str(info.get("submitted_by") or "")
        if not owned_ok and submitted_by != uid:
            return jsonify({"error":"无权限访问此批次"}),403
    t=info.get("total_targets",0) or 0; s=info.get("scanned_targets",0) or 0; a=info.get("alive_targets",0) or 0
    ssh_alive = _count_alive_reason(batch_id, cfg, "ssh_banner")
    return jsonify({"batch_id":batch_id,"status":info.get("status","unknown"),
        "status_raw": info.get("status_raw", info.get("status", "")),
        "total_targets":t,"scanned_targets":s,"alive_targets":a,
        "submitted_by": info.get("submitted_by",""),
        "scan_ports": str(info.get("scan_ports") or ""),
        "scan_icmp": info.get("scan_icmp"),
        "scan_parallel_probes": info.get("scan_parallel_probes"),
        "ssh_alive_targets": ssh_alive,
        "hit_rate":round(a/t*100,2) if t else 0.0,
        "progress":round(s/t*100,1) if t else 0.0,"created_at":info.get("created_at","")})

@app.route("/api/scan/batches")
@login_required
def api_scan_batches():
    uid=g.user["user_id"]; is_admin=g.user["role"]=="admin"
    cfg = _get_cfg(uid)
    if not is_admin:
        with _db() as conn:
            owned={r["batch_id"] for r in conn.execute(
                "SELECT batch_id FROM scan_ownership WHERE user_id=?",(uid,)).fetchall()}
    else: owned=None
    # 构建提交者映射（管理员视图使用）
    with _db() as conn:
        ownership_map = {
            r["batch_id"]: {"user_id": r["user_id"], "user_name": r["user_name"] or r["user_id"]}
            for r in conn.execute(
                "SELECT so.batch_id, so.user_id, u.name AS user_name "
                "FROM scan_ownership so LEFT JOIN users u ON so.user_id=u.user_id"
            ).fetchall()
        }
        user_name_map = {
            r["user_id"]: (r["name"] or r["user_id"])
            for r in conn.execute("SELECT user_id,name FROM users").fetchall()
        }
    data=_scanner_get("/api/batch", cfg)
    if isinstance(data,list):
        result=[]
        for b in data:
            bid=b.get("id","")
            owner=ownership_map.get(bid,{})
            submitted_uid = str(b.get("submitted_by") or "").strip()
            if not submitted_uid or submitted_uid.lower() == "unknown":
                submitted_uid = str(owner.get("user_id") or "").strip()
            if owned is not None and (bid not in owned and submitted_uid != uid): continue
            t=b.get("total_targets",0) or 0; a=b.get("alive_targets",0) or 0
            submitted_name = owner.get("user_name") or user_name_map.get(submitted_uid, submitted_uid)
            result.append({"id":bid,"name":b.get("name",""),
                "status_raw": b.get("status",""),
                "status": _normalize_status(str(b.get("status",""))),
                "total_targets":t,"scanned_targets":b.get("scanned_targets",0),
                "alive_targets":a,"hit_rate":round(a/t*100,2) if t else 0.0,
                "created_at":b.get("created_at",""),
                "scan_ports": str(b.get("scan_ports","") or ""),
                "scan_icmp": b.get("scan_icmp"),
                "scan_parallel_probes": b.get("scan_parallel_probes"),
                "submitted_by":submitted_uid,
                "submitted_name":submitted_name})
        return jsonify(result)
    pg_rows = pg_list_batches(limit=200, db_url=cfg.get("scanner_db_url"))
    if isinstance(pg_rows, list):
        result=[]
        for b in pg_rows:
            bid=b.get("id","")
            owner=ownership_map.get(bid,{})
            submitted_uid = str(b.get("submitted_by") or "").strip()
            if not submitted_uid or submitted_uid.lower() == "unknown":
                submitted_uid = str(owner.get("user_id") or "").strip()
            if owned is not None and (bid not in owned and submitted_uid != uid):
                continue
            t=b.get("total_targets",0) or 0
            a=b.get("alive_targets",0) or 0
            submitted_name = owner.get("user_name") or user_name_map.get(submitted_uid, submitted_uid)
            result.append({
                "id": bid,
                "name": b.get("name",""),
                "status_raw": b.get("status",""),
                "status": _normalize_status(str(b.get("status",""))),
                "total_targets": t,
                "scanned_targets": b.get("scanned_targets",0),
                "alive_targets": a,
                "hit_rate": round(a/t*100,2) if t else 0.0,
                "created_at": b.get("created_at",""),
                "scan_ports": str(b.get("scan_ports","") or ""),
                "scan_icmp": b.get("scan_icmp"),
                "scan_parallel_probes": b.get("scan_parallel_probes"),
                "submitted_by": submitted_uid,
                "submitted_name": submitted_name,
            })
        return jsonify(result)
    if MASTER_DB.exists():
        try:
            conn=sqlite3.connect(f"file:{MASTER_DB}?mode=ro",uri=True)
            conn.row_factory=sqlite3.Row
            if owned is not None:
                ph=",".join("?"*len(owned)) if owned else "NULL"
                rows=conn.execute(
                    f"SELECT id,name,status,total_targets,scanned_targets,alive_targets,created_at,submitted_by,scan_ports,scan_icmp,scan_parallel_probes "
                    f"FROM batches WHERE id IN ({ph}) ORDER BY created_at DESC LIMIT 50",list(owned)).fetchall()
            else:
                rows=conn.execute(
                    "SELECT id,name,status,total_targets,scanned_targets,alive_targets,created_at,submitted_by,scan_ports,scan_icmp,scan_parallel_probes "
                    "FROM batches ORDER BY created_at DESC LIMIT 50").fetchall()
            conn.close()
            result=[]
            for r in rows:
                d=dict(r); t=d.get("total_targets",0) or 0; a=d.get("alive_targets",0) or 0
                d["status_raw"] = d.get("status","")
                d["status"] = _normalize_status(str(d.get("status","")))
                d["hit_rate"]=round(a/t*100,2) if t else 0.0
                owner=ownership_map.get(d.get("id",""),{})
                submitted_uid = str(d.get("submitted_by") or "").strip()
                if not submitted_uid or submitted_uid.lower() == "unknown":
                    submitted_uid = str(owner.get("user_id") or "").strip()
                if owned is not None and (d.get("id","") not in owned and submitted_uid != uid):
                    continue
                d["submitted_by"]=submitted_uid
                d["submitted_name"]=owner.get("user_name") or user_name_map.get(submitted_uid, submitted_uid)
                result.append(d)
            return jsonify(result)
        except Exception as e: return jsonify({"error":str(e)}),500
    return jsonify([])


def _dns_run_owned_by_user(run_id: str, user_id: str) -> bool:
    with _db() as conn:
        row = conn.execute(
            "SELECT user_id FROM dns_discovery_ownership WHERE run_id=?",
            (run_id,),
        ).fetchone()
    return bool(row and row["user_id"] == user_id)


@app.route("/api/dns_discovery/start", methods=["POST"])
@login_required
def api_dns_discovery_start():
    cfg = _get_cfg(g.user["user_id"])
    if _scanner_get("/api/stats", cfg) is None:
        return jsonify({"error":f"Scanner 不可达 ({cfg['scanner_api']})，请先启动 gravity-scanner"}),503

    payload = request.get_json(silent=True) or {}
    prefixes_raw = str(payload.get("prefixes") or "").strip()
    batch_size = int(payload.get("batch_size") or 1000000)
    inflight_limit = int(payload.get("inflight_limit") or 0)
    run_name = str(payload.get("run_name") or "").strip()

    try:
        import agent as am
        from dns_server_find import get_dns_discovery_manager

        prefix_list, err = am._parse_dns_discovery_prefixes(prefixes_raw)
        if err:
            return jsonify({"error": err}), 400

        manager = get_dns_discovery_manager()
        run = manager.start_run(
            prefixes=prefix_list,
            name=run_name or None,
            batch_size=batch_size,
            inflight_limit=inflight_limit,
            scanner_api=cfg["scanner_api"],
            scanner_user=cfg.get("scanner_user", SCANNER_USER_DEFAULT),
            scanner_password=cfg.get("scanner_password", SCANNER_PASSWORD_DEFAULT),
        )
        with _db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO dns_discovery_ownership(run_id,user_id) VALUES(?,?)",
                (run["run_id"], g.user["user_id"]),
            )
        return jsonify(run)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"启动 DNS 发现流程失败: {exc}"}), 500


@app.route("/api/dns_discovery/runs")
@login_required
def api_dns_discovery_runs():
    limit = int(request.args.get("limit", 20) or 20)
    try:
        from dns_server_find import get_dns_discovery_manager

        runs = get_dns_discovery_manager().list_runs(limit=limit)
        if g.user["role"] != "admin":
            uid = g.user["user_id"]
            runs = [run for run in runs if _dns_run_owned_by_user(run.get("run_id", ""), uid)]
        return jsonify(runs)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/dns_discovery/run/<run_id>")
@login_required
def api_dns_discovery_run(run_id: str):
    try:
        from dns_server_find import get_dns_discovery_manager

        manager = get_dns_discovery_manager()
        run = manager.get_run(run_id)
        if not run:
            return jsonify({"error": f"未找到 DNS 发现任务 {run_id}"}), 404
        if g.user["role"] != "admin" and not _dns_run_owned_by_user(run_id, g.user["user_id"]):
            return jsonify({"error":"无权限访问此任务"}),403
        run["batches"] = manager.get_run_batches(run_id, limit=200)
        return jsonify(run)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/dns_discovery/run/<run_id>/results")
@login_required
def api_dns_discovery_results(run_id: str):
    stack_type = (request.args.get("stack_type") or "").strip()
    limit = int(request.args.get("limit", 200) or 200)
    try:
        import agent as am
        from dns_server_find import get_dns_discovery_manager

        if g.user["role"] != "admin" and not _dns_run_owned_by_user(run_id, g.user["user_id"]):
            return jsonify({"error":"无权限访问此任务"}),403

        normalized_stack, err = am._normalize_dns_stack_filter(stack_type)
        if err:
            return jsonify({"error": err}), 400

        manager = get_dns_discovery_manager()
        run = manager.get_run(run_id)
        if not run:
            return jsonify({"error": f"未找到 DNS 发现任务 {run_id}"}), 404
        return jsonify({
            "run": run,
            "results": manager.get_results(run_id, stack_type=normalized_stack, limit=limit),
        })
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


# ── OS 识别 ────────────────────────────────────────────────

def _os_run_owned_by_user(run_id: str, user_id: str) -> bool:
    with _db() as conn:
        row = conn.execute(
            "SELECT user_id FROM os_identify_ownership WHERE run_id=?",
            (run_id,),
        ).fetchone()
    return bool(row and row["user_id"] == user_id)


@app.route("/api/os_identify/start", methods=["POST"])
@login_required
def api_os_identify_start():
    cfg = _get_cfg(g.user["user_id"])
    payload = request.get_json(silent=True) or {}
    targets_raw = str(payload.get("targets") or "").strip()
    mode = str(payload.get("mode") or "os_only").strip()
    run_name = str(payload.get("name") or "").strip()
    scanner_api = cfg.get("scanner_api", "http://127.0.0.1:3000")

    if not targets_raw:
        return jsonify({"error": "缺少 targets 参数"}), 400
    if mode not in ("os_only", "service"):
        return jsonify({"error": "mode 仅支持: os_only / service"}), 400

    try:
        import agent as am
        from os_identify import get_os_identify_manager

        # 解析目标 IP
        ips: list[str] = []
        if targets_raw.startswith("batch:"):
            batch_id = targets_raw[len("batch:"):].strip()
            if not batch_id:
                return jsonify({"error": "batch: 后缺少 batch_id"}), 400
            # 从 scanner 批次获取存活 IP
            try:
                with httpx.Client(timeout=15.0, trust_env=False) as client:
                    resp = client.get(
                        f"{scanner_api}/api/batch/{batch_id}/txt",
                        auth=(cfg.get("scanner_user", "admin"), cfg.get("scanner_password", "admin123")),
                    )
                if resp.status_code == 200:
                    for line in resp.text.splitlines():
                        ip = am._canonical_ip(line.strip())
                        if ip:
                            ips.append(ip)
                else:
                    return jsonify({"error": f"无法获取批次 {batch_id} 存活地址（HTTP {resp.status_code}）"}), 502
            except Exception as exc:
                return jsonify({"error": f"无法获取批次存活地址: {exc}"}), 502
        elif targets_raw.startswith("文件:"):
            fpath = targets_raw[len("文件:"):].strip()
            if not Path(fpath).is_file():
                return jsonify({"error": f"文件不存在: {fpath}"}), 400
            for line in Path(fpath).read_text(encoding="utf-8", errors="ignore").splitlines():
                ip = am._canonical_ip(line.strip())
                if ip:
                    ips.append(ip)
        else:
            for line in targets_raw.splitlines():
                ip = am._canonical_ip(line.strip())
                if ip:
                    ips.append(ip)

        if not ips:
            return jsonify({"error": "没有有效的 IP 地址"}), 400

        manager = get_os_identify_manager()
        run = manager.start_os_identify(
            targets=ips,
            mode=mode,
            name=run_name or None,
        )
        with _db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO os_identify_ownership(run_id,user_id) VALUES(?,?)",
                (run["run_id"], g.user["user_id"]),
            )
        return jsonify(run)
    except Exception as exc:
        return jsonify({"error": f"启动 OS 识别任务失败: {exc}"}), 500


@app.route("/api/os_identify/from_batch", methods=["POST"])
@login_required
def api_os_identify_from_batch():
    cfg = _get_cfg(g.user["user_id"])
    payload = request.get_json(silent=True) or {}
    batch_id = str(payload.get("batch_id") or "").strip()
    mode = str(payload.get("mode") or "os_only").strip()
    run_name = str(payload.get("name") or "").strip()
    sample_limit = max(0, int(payload.get("sample_limit") or 0))

    if not batch_id:
        return jsonify({"error": "缺少 batch_id 参数"}), 400
    if mode not in ("os_only", "service"):
        return jsonify({"error": "mode 仅支持: os_only / service"}), 400

    try:
        from os_identify import get_os_identify_manager

        manager = get_os_identify_manager()
        run = manager.start_os_identify_from_batch(
            batch_id=batch_id,
            mode=mode,
            name=run_name or None,
            scanner_api=cfg.get("scanner_api", "http://127.0.0.1:3000"),
            scanner_user=cfg.get("scanner_user", "admin"),
            scanner_password=cfg.get("scanner_password", "admin123"),
            sample_limit=sample_limit,
        )
        with _db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO os_identify_ownership(run_id,user_id) VALUES(?,?)",
                (run["run_id"], g.user["user_id"]),
            )
        return jsonify(run)
    except Exception as exc:
        return jsonify({"error": f"启动 OS 识别任务失败: {exc}"}), 500


@app.route("/api/os_identify/runs")
@login_required
def api_os_identify_runs():
    limit = int(request.args.get("limit", 20) or 20)
    try:
        from os_identify import get_os_identify_manager

        manager = get_os_identify_manager()
        runs = manager.list_runs(limit=limit)
        if g.user["role"] != "admin":
            uid = g.user["user_id"]
            runs = [run for run in runs if _os_run_owned_by_user(run.get("run_id", ""), uid)]
        return jsonify(runs)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/os_identify/run/<run_id>")
@login_required
def api_os_identify_run(run_id: str):
    try:
        from os_identify import get_os_identify_manager

        if g.user["role"] != "admin" and not _os_run_owned_by_user(run_id, g.user["user_id"]):
            return jsonify({"error": "无权限访问此任务"}), 403

        manager = get_os_identify_manager()
        run = manager.get_run(run_id)
        if not run:
            return jsonify({"error": f"未找到 OS 识别任务 {run_id}"}), 404
        return jsonify(run)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/os_identify/run/<run_id>/status")
@login_required
def api_os_identify_run_status(run_id: str):
    try:
        from os_identify import get_os_identify_manager

        if g.user["role"] != "admin" and not _os_run_owned_by_user(run_id, g.user["user_id"]):
            return jsonify({"error": "无权限访问此任务"}), 403

        manager = get_os_identify_manager()
        summary = manager.get_summary(run_id)
        return jsonify(summary)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/os_identify/run/<run_id>/results")
@login_required
def api_os_identify_results(run_id: str):
    limit = max(1, int(request.args.get("limit", 200) or 200))
    os_filter = (request.args.get("os_filter") or "").strip()
    try:
        from os_identify import get_os_identify_manager

        if g.user["role"] != "admin" and not _os_run_owned_by_user(run_id, g.user["user_id"]):
            return jsonify({"error": "无权限访问此任务"}), 403

        manager = get_os_identify_manager()
        run = manager.get_run(run_id)
        if not run:
            return jsonify({"error": f"未找到 OS 识别任务 {run_id}"}), 404
        results = manager.get_results(
            run_id,
            limit=limit,
            os_filter=os_filter or None,
        )
        summary = manager.get_summary(run_id)
        return jsonify({"run": run, "results": results, "summary": summary})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/scanner/health")
def api_scanner_health():
    u=_current_user(); cfg=_get_cfg(u["user_id"]) if u else DEFAULT_CONFIG
    stats=_scanner_get("/api/stats",cfg)
    if stats is not None: return jsonify({"status":"ok","stats":stats})
    return jsonify({"status":"unreachable","scanner_api":cfg["scanner_api"]})

@app.route("/api/download")
@login_required
def api_download():
    raw=request.args.get("path","").strip()
    if not raw: return jsonify({"error":"缺少 path 参数"}),400
    p=Path(raw) if Path(raw).is_absolute() else BASE_DIR/raw
    try: p=p.resolve()
    except: return jsonify({"error":"路径无效"}),400
    allowed_roots=[BASE_DIR.resolve(),Path("/tmp").resolve(),
                   UPLOAD_DIR.resolve(),DOWNLOAD_DIR.resolve()]
    if not any(str(p).startswith(str(r)) for r in allowed_roots):
        return jsonify({"error":"不允许访问该路径"}),403
    if not p.exists() or not p.is_file():
        # 清理失效文件索引，避免前端继续显示“幽灵文件”
        with _db() as conn:
            conn.execute("DELETE FROM user_files WHERE file_path=?", (str(p),))
        return jsonify({"error":f"文件不存在: {p}"}),404
    if g.user["role"]!="admin":
        with _db() as conn:
            row=conn.execute("SELECT user_id FROM user_files WHERE file_path=?",(str(p),)).fetchone()
        if not row or row["user_id"]!=g.user["user_id"]:
            return jsonify({"error":"无权限下载此文件"}),403
    return send_file(str(p),as_attachment=True,download_name=p.name)

@app.route("/api/files")
@login_required
def api_files():
    uid=g.user["user_id"]; is_admin=g.user["role"]=="admin"
    with _db() as conn:
        if is_admin:
            rows=conn.execute(
                "SELECT f.file_path,f.file_name,f.file_size,f.created_at,f.user_id,"
                "u.name AS user_name FROM user_files f "
                "LEFT JOIN users u ON f.user_id=u.user_id ORDER BY f.created_at DESC").fetchall()
        else:
            rows=conn.execute(
                "SELECT file_path,file_name,file_size,created_at,user_id,'' AS user_name "
                "FROM user_files WHERE user_id=? ORDER BY created_at DESC",(uid,)).fetchall()
        result=[]
        stale_paths: list[str] = []
        for r in rows:
            fp = Path(r["file_path"])
            if not fp.exists() or not fp.is_file():
                stale_paths.append(r["file_path"])
                continue
            try:
                sz = fp.stat().st_size
            except OSError:
                sz = r["file_size"] or 0
            result.append({"name":r["file_name"],"path":r["file_path"],"size":sz,
                "created_at":r["created_at"],"user_id":r["user_id"],"user_name":r["user_name"] or r["user_id"]})
        if stale_paths:
            conn.executemany(
                "DELETE FROM user_files WHERE file_path=?",
                [(p,) for p in stale_paths]
            )
    return jsonify(result)

@app.route("/api/admin/chat_logs")
@admin_required
def api_admin_chat_logs():
    """查询指定用户在时间区间内的对话记录（JSON 预览）"""
    uid    = request.args.get("user_id","").strip()
    start  = request.args.get("start","").strip()   # YYYY-MM-DD
    end    = request.args.get("end","").strip()     # YYYY-MM-DD
    if not uid: return jsonify({"error":"缺少 user_id"}),400
    conds  = ["user_id=?"]
    params: list = [uid]
    if start:
        conds.append("created_at >= ?"); params.append(start+" 00:00:00")
    if end:
        conds.append("created_at <= ?"); params.append(end+" 23:59:59")
    where  = " AND ".join(conds)
    with _db() as conn:
        rows = conn.execute(
            f"SELECT role,content,tool_calls,created_at FROM chat_history "
            f"WHERE {where} ORDER BY id ASC", params
        ).fetchall()
    result = []
    for r in rows:
        try: tc = json.loads(r["tool_calls"] or "[]")
        except: tc = []
        result.append({"role":r["role"],"content":r["content"],
                        "tool_calls":tc,"created_at":r["created_at"]})
    return jsonify(result)

@app.route("/api/admin/chat_logs/download")
@admin_required
def api_admin_chat_logs_download():
    """将指定用户在时间区间内的对话记录导出为 TXT 文件"""
    uid   = request.args.get("user_id","").strip()
    start = request.args.get("start","").strip()
    end   = request.args.get("end","").strip()
    if not uid: return jsonify({"error":"缺少 user_id"}),400
    # 获取用户名
    with _db() as conn:
        urow = conn.execute("SELECT name FROM users WHERE user_id=?",(uid,)).fetchone()
        conds  = ["user_id=?"]
        params: list = [uid]
        if start:
            conds.append("created_at >= ?"); params.append(start+" 00:00:00")
        if end:
            conds.append("created_at <= ?"); params.append(end+" 23:59:59")
        where = " AND ".join(conds)
        rows = conn.execute(
            f"SELECT role,content,tool_calls,created_at FROM chat_history "
            f"WHERE {where} ORDER BY id ASC", params
        ).fetchall()
    uname = urow["name"] if urow else uid
    lines = [
        f"===== 对话记录导出 =====",
        f"用户：{uname} ({uid})",
        f"时间范围：{start or '不限'} ~ {end or '不限'}",
        f"共 {len(rows)} 条消息",
        f"导出时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "="*40, "",
    ]
    for r in rows:
        role_label = "【用户】" if r["role"]=="human" else "【AI】"
        lines.append(f"[{r['created_at']}] {role_label}")
        lines.append(r["content"])
        try:
            tc = json.loads(r["tool_calls"] or "[]")
            if tc: lines.append(f"  ⚡ 调用工具：{', '.join(tc)}")
        except: pass
        lines.append("")
    content = "\n".join(lines).encode("utf-8")
    fname   = f"chat_{uid}_{start or 'all'}_{end or 'all'}.txt"
    from flask import Response
    return Response(content, mimetype="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})

@app.route("/api/admin/chat_users")
@admin_required
def api_admin_chat_users():
    """列出有对话记录的用户及消息数"""
    with _db() as conn:
        rows = conn.execute(
            "SELECT ch.user_id, u.name, COUNT(*) AS msg_count, "
            "  MIN(ch.created_at) AS first_at, MAX(ch.created_at) AS last_at "
            "FROM chat_history ch LEFT JOIN users u ON ch.user_id=u.user_id "
            "GROUP BY ch.user_id ORDER BY last_at DESC"
        ).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/scan/batch/<batch_id>/download")
@login_required
def api_batch_download(batch_id: str):
    """代理 gravity-scanner /api/batch/:id/txt，下载存活 IP 列表"""
    uid = g.user["user_id"]; is_admin = g.user["role"] == "admin"
    cfg = _get_cfg(uid)
    if not is_admin:
        info = _get_batch_info(batch_id, cfg)
        submitted_by = str(info.get("submitted_by") if info else "")
        with _db() as conn:
            row = conn.execute(
                "SELECT user_id FROM scan_ownership WHERE batch_id=?", (batch_id,)
            ).fetchone()
        owned_ok = bool(row and row["user_id"] == uid)
        if not owned_ok and submitted_by != uid:
            return jsonify({"error": "无权限下载此批次"}), 403
    base = cfg.get("scanner_api", DEFAULT_CONFIG["scanner_api"])
    scanner_user = cfg.get("scanner_user", DEFAULT_CONFIG.get("scanner_user", SCANNER_USER_DEFAULT))
    scanner_password = cfg.get("scanner_password", DEFAULT_CONFIG.get("scanner_password", SCANNER_PASSWORD_DEFAULT))
    try:
        with httpx.Client(trust_env=False, timeout=30) as c:
            r = c.get(
                f"{base}/api/batch/{batch_id}/txt",
                auth=(scanner_user, scanner_password),
            )
        if r.status_code == 200:
            content = r.content
            # 若 scanner 返回空，尝试从本地 DB 读取
            if not content.strip():
                ips = _get_alive_ips_local(batch_id)
                content = "\n".join(ips).encode()
            fname = f"alive_{batch_id[:12]}.txt"
            from flask import Response
            return Response(content, mimetype="text/plain",
                            headers={"Content-Disposition": f'attachment; filename="{fname}"'})

        # Scanner 返回非 200 时，尝试本地 DB 回退
        ips = _get_alive_ips_local(batch_id)
        if ips:
            content = "\n".join(ips).encode()
            fname = f"alive_{batch_id[:12]}.txt"
            from flask import Response
            return Response(content, mimetype="text/plain",
                            headers={"Content-Disposition": f'attachment; filename="{fname}"'})

        # 无法回退时返回更明确的错误信息
        detail = ""
        try:
            data = r.json()
            if isinstance(data, dict) and data.get("error"):
                detail = f": {data['error']}"
        except Exception:
            detail = f": {r.text[:200]}" if r.text else ""
        return jsonify({"error": f"Scanner 返回 {r.status_code}{detail}"}), 502
    except Exception as e:
        # Fallback：从本地批次 DB 读取
        ips = _get_alive_ips_local(batch_id)
        if ips:
            content = "\n".join(ips).encode()
            fname = f"alive_{batch_id[:12]}.txt"
            from flask import Response
            return Response(content, mimetype="text/plain",
                            headers={"Content-Disposition": f'attachment; filename="{fname}"'})
        return jsonify({"error": f"无法获取存活地址: {e}"}), 502

def _get_alive_ips_local(batch_id: str) -> list:
    """从本地 data/batch_<id>.db 读取存活 IP"""
    db_path = BATCH_DB_DIR / f"batch_{batch_id}.db"
    if not db_path.exists():
        # 尝试模糊匹配
        candidates = list(BATCH_DB_DIR.glob(f"batch_{batch_id[:8]}*.db")) if BATCH_DB_DIR.exists() else []
        if not candidates:
            return []
        db_path = candidates[0]
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "scan_results" in tables:
            rows = conn.execute("SELECT DISTINCT ip FROM scan_results").fetchall()
        elif "service_observations" in tables:
            rows = conn.execute(
                "SELECT DISTINCT ip FROM service_observations"
            ).fetchall()
        else:
            rows = []
        conn.close()
        return [r["ip"] for r in rows if r["ip"]]
    except Exception:
        return []


def _count_alive_reason_local(batch_id: str, reason: str = "ssh_banner") -> int:
    db_path = BATCH_DB_DIR / f"batch_{batch_id}.db"
    if not db_path.exists():
        candidates = list(BATCH_DB_DIR.glob(f"batch_{batch_id[:8]}*.db")) if BATCH_DB_DIR.exists() else []
        if not candidates:
            return 0
        db_path = candidates[0]
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "service_observations" in tables:
            cols = {
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(service_observations)"
                ).fetchall()
            }
            if "alive_reason" in cols:
                row = conn.execute(
                    "SELECT COUNT(DISTINCT ip) AS cnt FROM service_observations WHERE alive_reason = ?",
                    (reason,),
                ).fetchone()
                conn.close()
                return int((row["cnt"] if row else 0) or 0)
        if "scan_results" in tables:
            cols = {
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(scan_results)"
                ).fetchall()
            }
            if "alive_reason" in cols:
                row = conn.execute(
                    "SELECT COUNT(DISTINCT ip) AS cnt FROM scan_results WHERE alive_reason = ?",
                    (reason,),
                ).fetchone()
                conn.close()
                return int((row["cnt"] if row else 0) or 0)
        conn.close()
    except Exception:
        return 0
    return 0


def _count_alive_reason(batch_id: str, cfg: dict | None = None, reason: str = "ssh_banner") -> int:
    local_db_path = BATCH_DB_DIR / f"batch_{batch_id}.db"
    if not local_db_path.exists():
        candidates = list(BATCH_DB_DIR.glob(f"batch_{batch_id[:8]}*.db")) if BATCH_DB_DIR.exists() else []
        local_db_path = candidates[0] if candidates else None
    if local_db_path is not None:
        return _count_alive_reason_local(batch_id, reason)

    cfg = cfg or DEFAULT_CONFIG
    base = cfg.get("scanner_api", DEFAULT_CONFIG["scanner_api"])
    scanner_user = cfg.get("scanner_user", DEFAULT_CONFIG.get("scanner_user", SCANNER_USER_DEFAULT))
    scanner_password = cfg.get("scanner_password", DEFAULT_CONFIG.get("scanner_password", SCANNER_PASSWORD_DEFAULT))
    try:
        with httpx.Client(trust_env=False, timeout=15) as c:
            r = c.get(
                f"{base}/api/batch/{batch_id}/export",
                auth=(scanner_user, scanner_password),
            )
        if r.status_code != 200:
            return 0
        rows = r.json()
        if not isinstance(rows, list):
            return 0
        return len({
            str(row.get("ip") or "").strip()
            for row in rows
            if isinstance(row, dict)
            and str(row.get("alive_reason") or "").strip() == reason
            and str(row.get("ip") or "").strip()
        })
    except Exception:
        return 0

@app.route("/api/scan/queue_list")
@admin_required
def api_queue_list():
    with _pq_lock: return jsonify(list(_pq_meta.values()))

if __name__=="__main__":
    import sys; sys.path.insert(0,str(AGENT_DIR))
    init_db()
    port=int(os.environ.get("PORT",8080))
    print(f"\n🚀  GravityAgent Web UI 启动中…  http://0.0.0.0:{port}\n")
    app.run(host="0.0.0.0",port=port,debug=False,threaded=True)
