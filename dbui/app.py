#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from flask import Flask, jsonify, render_template, request


REPO_ROOT = Path("/home/mlnba4090/final").resolve()
APP_ROOT = Path(__file__).resolve().parent
ALLOWED_SQLITE_SUFFIXES = {".db", ".sqlite", ".sqlite3"}
DEFAULT_POSTGRES_URL = os.getenv(
    "DBUI_POSTGRES_URL",
    os.getenv(
        "GRAVITY_DB_URL",
        os.getenv(
            "DATABASE_URL",
            "postgres://gravity:gravity@127.0.0.1:5432/gravity_scanner",
        ),
    ),
)
APP_STATE: dict[str, str] = {"postgres_url": DEFAULT_POSTGRES_URL}
DISALLOWED_SQL_KEYWORDS = {
    "insert",
    "update",
    "delete",
    "create",
    "alter",
    "drop",
    "truncate",
    "grant",
    "revoke",
    "comment",
    "copy",
    "vacuum",
    "analyze",
    "reindex",
    "cluster",
    "call",
    "do",
    "merge",
    "attach",
    "detach",
    "replace",
    "upsert",
    "pragma",
}
IGNORED_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "target",
    "dist",
    "build",
}

app = Flask(__name__, template_folder=str(APP_ROOT / "templates"), static_folder=str(APP_ROOT / "static"))


class AppError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


@app.errorhandler(AppError)
def handle_app_error(err: AppError):
    return jsonify({"ok": False, "error": err.message}), err.status_code


@app.errorhandler(404)
def handle_404(_err):
    return jsonify({"ok": False, "error": "Not found"}), 404


@app.errorhandler(Exception)
def handle_unexpected(err: Exception):
    return jsonify({"ok": False, "error": str(err)}), 500


def mask_postgres_url(url: str) -> str:
    if not url:
        return ""
    parsed = urlparse(url)
    if not parsed.scheme:
        return url
    hostname = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""
    username = parsed.username or ""
    password = "***" if parsed.password else ""
    auth = username
    if password:
        auth = f"{username}:{password}" if username else password
    if auth:
        auth = f"{auth}@"
    return f"{parsed.scheme}://{auth}{hostname}{port}{parsed.path or ''}"


def json_ok(**payload: Any):
    payload["ok"] = True
    return jsonify(payload)


def discover_sqlite_files() -> list[Path]:
    found: list[Path] = []
    for path in REPO_ROOT.rglob("*"):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in ALLOWED_SQLITE_SUFFIXES:
            found.append(path.resolve())
    return sorted(set(found))


def is_allowed_sqlite_path(raw_path: str) -> bool:
    if not raw_path:
        return False
    try:
        path = Path(raw_path).resolve()
    except OSError:
        return False
    if not path.is_file() or path.suffix.lower() not in ALLOWED_SQLITE_SUFFIXES:
        return False
    allowed_roots = [REPO_ROOT, Path("/tmp").resolve()]
    return any(root == path or root in path.parents for root in allowed_roots)


def quote_sqlite_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def quote_pg_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def quote_pg_literal(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


def sanitize_table_name(name: str) -> str:
    if not name:
        raise AppError("Missing table name")
    return name


def sqlite_connect_ro(path: str) -> sqlite3.Connection:
    if not is_allowed_sqlite_path(path):
        raise AppError("SQLite path is not allowed", 403)
    conn = sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def split_statements(sql: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    in_single = False
    in_double = False
    i = 0
    while i < len(sql):
        ch = sql[i]
        if ch == "'" and not in_double:
            escaped = i + 1 < len(sql) and sql[i + 1] == "'"
            current.append(ch)
            if escaped:
                current.append(sql[i + 1])
                i += 2
                continue
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            current.append(ch)
            i += 1
            continue
        if ch == ";" and not in_single and not in_double:
            segment = "".join(current).strip()
            if segment:
                parts.append(segment)
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def ensure_read_only_sql(sql: str) -> str:
    text = (sql or "").strip()
    if not text:
        raise AppError("SQL cannot be empty")
    statements = split_statements(text)
    if len(statements) != 1:
        raise AppError("Only one read-only SQL statement is allowed")
    stmt = statements[0]
    lowered = re.sub(r"\s+", " ", stmt.strip().lower())
    if not (lowered.startswith("select ") or lowered.startswith("with ")):
        raise AppError("Only SELECT / WITH queries are allowed")
    for keyword in DISALLOWED_SQL_KEYWORDS:
        if re.search(rf"\b{re.escape(keyword)}\b", lowered):
            raise AppError(f"Read-only mode rejected keyword: {keyword}")
    return stmt


def postgres_url() -> str:
    return APP_STATE.get("postgres_url", "").strip()


def postgres_enabled() -> bool:
    return bool(postgres_url())


def run_psql_raw(sql: str, *, url: str | None = None) -> str:
    db_url = (url or postgres_url()).strip()
    if not db_url:
        raise AppError("PostgreSQL URL is not configured")
    proc = subprocess.run(
        ["psql", "-d", db_url, "-X", "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PGAPPNAME": "gravity-dbui", "PGCLIENTENCODING": "UTF8"},
    )
    if proc.returncode != 0:
        message = proc.stderr.strip() or proc.stdout.strip() or "psql failed"
        raise AppError(message, 502)
    return proc.stdout.strip()


def run_postgres_json(sql: str, *, url: str | None = None) -> list[dict[str, Any]]:
    wrapped = (
        "SELECT COALESCE(json_agg(row_data), '[]'::json)::text "
        f"FROM ({sql}) AS row_data"
    )
    raw = run_psql_raw(wrapped, url=url)
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as err:
        raise AppError(f"Failed to decode PostgreSQL JSON output: {err}", 502)
    return parsed if isinstance(parsed, list) else []


def ping_postgres(url: str | None = None) -> dict[str, Any]:
    rows = run_postgres_json(
        "SELECT current_database() AS database, current_user AS username, version() AS version",
        url=url,
    )
    return rows[0] if rows else {}


def sqlite_source_payload(path: Path) -> dict[str, Any]:
    label = path.name
    if path.parent == REPO_ROOT / "data":
        label = f"Batch DB · {path.stem.replace('batch_', '')}"
    elif path == REPO_ROOT / "agent" / "users.db":
        label = "Web Users DB"
    elif path == REPO_ROOT / "master.db":
        label = "Legacy Master DB"
    return {
        "engine": "sqlite",
        "label": label,
        "source": str(path),
        "location": str(path.relative_to(REPO_ROOT)),
    }


def fetch_sqlite_tables(source: str) -> list[dict[str, Any]]:
    with sqlite_connect_ro(source) as conn:
        table_rows = conn.execute(
            "SELECT name, type FROM sqlite_master "
            "WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' "
            "ORDER BY type, name"
        ).fetchall()
        results: list[dict[str, Any]] = []
        for row in table_rows:
            name = row["name"]
            rel_type = row["type"]
            count_value: int | None = None
            if rel_type == "table":
                count_row = conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM {quote_sqlite_ident(name)}"
                ).fetchone()
                count_value = int(count_row["cnt"] or 0)
            results.append(
                {
                    "schema": "main",
                    "table": name,
                    "type": rel_type,
                    "row_estimate": count_value,
                }
            )
        return results


def fetch_postgres_tables() -> list[dict[str, Any]]:
    sql = """
    SELECT
        t.table_schema AS schema,
        t.table_name AS table,
        CASE
            WHEN t.table_type = 'BASE TABLE' THEN 'table'
            ELSE lower(t.table_type)
        END AS type,
        COALESCE(s.n_live_tup::bigint, 0) AS row_estimate
    FROM information_schema.tables t
    LEFT JOIN pg_stat_user_tables s
      ON s.schemaname = t.table_schema
     AND s.relname = t.table_name
    WHERE t.table_schema NOT IN ('pg_catalog', 'information_schema')
    ORDER BY t.table_schema, t.table_name
    """
    return run_postgres_json(sql)


def fetch_sqlite_columns(source: str, table: str) -> list[dict[str, Any]]:
    with sqlite_connect_ro(source) as conn:
        rows = conn.execute(
            f"PRAGMA table_info({quote_sqlite_ident(sanitize_table_name(table))})"
        ).fetchall()
    return [
        {
            "name": row["name"],
            "data_type": row["type"] or "TEXT",
            "nullable": row["notnull"] == 0,
            "default": row["dflt_value"],
            "primary_key": row["pk"] > 0,
        }
        for row in rows
    ]


def fetch_postgres_columns(schema: str, table: str) -> list[dict[str, Any]]:
    safe_schema = quote_pg_literal(schema)
    safe_table = quote_pg_literal(table)
    sql = f"""
    SELECT
        column_name AS name,
        data_type,
        is_nullable = 'YES' AS nullable,
        column_default AS default,
        ordinal_position,
        EXISTS (
            SELECT 1
            FROM information_schema.table_constraints tc
            JOIN information_schema.key_column_usage kcu
              ON tc.constraint_name = kcu.constraint_name
             AND tc.table_schema = kcu.table_schema
             AND tc.table_name = kcu.table_name
            WHERE tc.constraint_type = 'PRIMARY KEY'
              AND tc.table_schema = {safe_schema}
              AND tc.table_name = {safe_table}
              AND kcu.column_name = c.column_name
        ) AS primary_key
    FROM information_schema.columns c
    WHERE table_schema = {safe_schema}
      AND table_name = {safe_table}
    ORDER BY ordinal_position
    """
    return run_postgres_json(sql)


def fetch_sqlite_table_data(
    source: str,
    table: str,
    *,
    limit: int,
    offset: int,
    search: str,
) -> dict[str, Any]:
    safe_table = quote_sqlite_ident(sanitize_table_name(table))
    columns = fetch_sqlite_columns(source, table)
    column_names = [quote_sqlite_ident(col["name"]) for col in columns]
    where_clause = ""
    params: list[Any] = []
    if search and columns:
        parts = [f"CAST({col} AS TEXT) LIKE ?" for col in column_names[:20]]
        where_clause = " WHERE " + " OR ".join(parts)
        params = [f"%{search}%"] * len(parts)

    with sqlite_connect_ro(source) as conn:
        total_row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM {safe_table}{where_clause}", params
        ).fetchone()
        rows = conn.execute(
            f"SELECT * FROM {safe_table}{where_clause} LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    return {
        "columns": columns,
        "rows": [dict(row) for row in rows],
        "total": int(total_row["cnt"] or 0),
    }


def fetch_postgres_table_data(
    schema: str,
    table: str,
    *,
    limit: int,
    offset: int,
    search: str,
) -> dict[str, Any]:
    columns = fetch_postgres_columns(schema, table)
    qualified = f"{quote_pg_ident(schema)}.{quote_pg_ident(table)}"
    where_clause = ""
    if search and columns:
        pattern = quote_pg_literal(f"%{search}%")
        search_cols = [
            f"CAST({quote_pg_ident(col['name'])} AS TEXT) ILIKE {pattern}"
            for col in columns[:20]
        ]
        where_clause = " WHERE " + " OR ".join(search_cols)
    total_sql = f"SELECT COUNT(*)::bigint AS total FROM {qualified}{where_clause}"
    data_sql = (
        f"SELECT * FROM {qualified}{where_clause} "
        f"LIMIT {int(limit)} OFFSET {int(offset)}"
    )
    total_rows = run_postgres_json(total_sql)
    rows = run_postgres_json(data_sql)
    return {
        "columns": columns,
        "rows": rows,
        "total": int((total_rows[0] or {}).get("total", 0) if total_rows else 0),
    }


def sqlite_distribution(source: str, table: str, column: str, limit: int) -> list[dict[str, Any]]:
    safe_table = quote_sqlite_ident(sanitize_table_name(table))
    safe_column = quote_sqlite_ident(column)
    sql = (
        f"SELECT COALESCE(CAST({safe_column} AS TEXT), '(null)') AS bucket, "
        "COUNT(*) AS count "
        f"FROM {safe_table} "
        "GROUP BY 1 ORDER BY count DESC, bucket LIMIT ?"
    )
    with sqlite_connect_ro(source) as conn:
        rows = conn.execute(sql, (limit,)).fetchall()
    return [dict(row) for row in rows]


def postgres_distribution(schema: str, table: str, column: str, limit: int) -> list[dict[str, Any]]:
    qualified = f"{quote_pg_ident(schema)}.{quote_pg_ident(table)}"
    safe_column = quote_pg_ident(column)
    sql = f"""
    SELECT
        COALESCE(CAST({safe_column} AS TEXT), '(null)') AS bucket,
        COUNT(*)::bigint AS count
    FROM {qualified}
    GROUP BY 1
    ORDER BY count DESC, bucket
    LIMIT {int(limit)}
    """
    return run_postgres_json(sql)


def sqlite_query(source: str, sql: str, limit: int) -> dict[str, Any]:
    stmt = ensure_read_only_sql(sql)
    with sqlite_connect_ro(source) as conn:
        cursor = conn.execute(stmt)
        raw_rows = cursor.fetchmany(limit + 1)
        columns = [desc[0] for desc in cursor.description or []]
    rows = [dict(zip(columns, row)) for row in raw_rows[:limit]]
    return {"columns": columns, "rows": rows, "truncated": len(raw_rows) > limit}


def postgres_query(sql: str, limit: int) -> dict[str, Any]:
    stmt = ensure_read_only_sql(sql)
    limited = f"SELECT * FROM ({stmt}) AS limited_query LIMIT {int(limit)}"
    rows = run_postgres_json(limited)
    columns = list(rows[0].keys()) if rows else []
    return {"columns": columns, "rows": rows, "truncated": len(rows) >= limit}


@app.route("/")
def index():
    return render_template("index.html")


@app.get("/api/config")
def api_get_config():
    return json_ok(
        postgres_url=postgres_url(),
        postgres_url_masked=mask_postgres_url(postgres_url()),
        sqlite_sources=[sqlite_source_payload(path) for path in discover_sqlite_files()],
    )


@app.post("/api/config")
def api_set_config():
    payload = request.get_json(silent=True) or {}
    APP_STATE["postgres_url"] = str(payload.get("postgres_url") or "").strip()
    status: dict[str, Any] = {"enabled": postgres_enabled()}
    if postgres_enabled():
        try:
            status["connection"] = ping_postgres()
            status["reachable"] = True
        except AppError as err:
            status["reachable"] = False
            status["error"] = err.message
    return json_ok(postgres_url=postgres_url(), postgres_status=status)


@app.get("/api/sources")
def api_sources():
    sqlite_sources = [sqlite_source_payload(path) for path in discover_sqlite_files()]
    postgres_status: dict[str, Any] = {
        "engine": "postgres",
        "label": "PostgreSQL Master",
        "source": postgres_url(),
        "location": mask_postgres_url(postgres_url()),
        "configured": postgres_enabled(),
    }
    if postgres_enabled():
        try:
            postgres_status["connection"] = ping_postgres()
            postgres_status["reachable"] = True
        except AppError as err:
            postgres_status["reachable"] = False
            postgres_status["error"] = err.message
    return json_ok(sources=[*sqlite_sources, postgres_status])


@app.get("/api/tables")
def api_tables():
    engine = (request.args.get("engine") or "").strip()
    if engine == "sqlite":
        source = request.args.get("source") or ""
        return json_ok(tables=fetch_sqlite_tables(source))
    if engine == "postgres":
        return json_ok(tables=fetch_postgres_tables())
    raise AppError("Unsupported engine")


@app.get("/api/table")
def api_table():
    engine = (request.args.get("engine") or "").strip()
    schema = (request.args.get("schema") or "main").strip()
    table = request.args.get("table") or ""
    limit = max(1, min(int(request.args.get("limit", "50")), 200))
    offset = max(0, int(request.args.get("offset", "0")))
    search = (request.args.get("search") or "").strip()
    if engine == "sqlite":
        source = request.args.get("source") or ""
        data = fetch_sqlite_table_data(source, table, limit=limit, offset=offset, search=search)
    elif engine == "postgres":
        data = fetch_postgres_table_data(schema, table, limit=limit, offset=offset, search=search)
    else:
        raise AppError("Unsupported engine")
    return json_ok(**data)


@app.get("/api/distribution")
def api_distribution():
    engine = (request.args.get("engine") or "").strip()
    schema = (request.args.get("schema") or "main").strip()
    table = request.args.get("table") or ""
    column = request.args.get("column") or ""
    limit = max(1, min(int(request.args.get("limit", "12")), 50))
    if not column:
        raise AppError("Missing column")
    if engine == "sqlite":
        source = request.args.get("source") or ""
        rows = sqlite_distribution(source, table, column, limit)
    elif engine == "postgres":
        rows = postgres_distribution(schema, table, column, limit)
    else:
        raise AppError("Unsupported engine")
    return json_ok(rows=rows)


@app.post("/api/query")
def api_query():
    payload = request.get_json(silent=True) or {}
    engine = str(payload.get("engine") or "").strip()
    sql = str(payload.get("sql") or "")
    limit = max(1, min(int(payload.get("limit", 200)), 500))
    if engine == "sqlite":
        source = str(payload.get("source") or "")
        result = sqlite_query(source, sql, limit)
    elif engine == "postgres":
        result = postgres_query(sql, limit)
    else:
        raise AppError("Unsupported engine")
    return json_ok(**result)


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5055"))
    app.run(host="0.0.0.0", port=port, debug=False)
