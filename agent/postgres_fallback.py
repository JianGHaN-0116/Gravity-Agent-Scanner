from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Any


DEFAULT_POSTGRES_URL = "postgres://gravity:gravity@127.0.0.1:5432/gravity_scanner"


def postgres_master_url(explicit_url: str | None = None) -> str:
    return (
        explicit_url
        or os.getenv("GRAVITY_DB_URL")
        or os.getenv("DATABASE_URL")
        or DEFAULT_POSTGRES_URL
    ).strip()


def postgres_available() -> bool:
    return shutil.which("psql") is not None


def _quote_pg_literal(value: str) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


def _run_query(sql: str, *, db_url: str | None = None) -> list[dict[str, Any]] | None:
    if not postgres_available():
        return None
    url = postgres_master_url(db_url)
    if not url:
        return None
    wrapped = (
        "SELECT COALESCE(json_agg(row_data), '[]'::json)::text "
        f"FROM ({sql}) AS row_data"
    )
    try:
        proc = subprocess.run(
            ["psql", "-d", url, "-X", "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", wrapped],
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, "PGAPPNAME": "gravity-agent-fallback", "PGCLIENTENCODING": "UTF8"},
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    raw = proc.stdout.strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, list) else None


def get_batch_by_id(batch_id: str, *, db_url: str | None = None) -> dict[str, Any] | None:
    safe_id = _quote_pg_literal(batch_id)
    safe_prefix = _quote_pg_literal(f"{batch_id[:8]}%")
    rows = _run_query(
        "SELECT id, name, status, total_targets, scanned_targets, alive_targets, created_at, "
        "submitted_by, scan_ports, scan_icmp, scan_parallel_probes "
        "FROM batches "
        f"WHERE id = {safe_id} OR id LIKE {safe_prefix} "
        "ORDER BY created_at DESC LIMIT 1",
        db_url=db_url,
    )
    return rows[0] if rows else None


def list_batches(
    *,
    limit: int = 50,
    batch_ids: list[str] | None = None,
    db_url: str | None = None,
) -> list[dict[str, Any]] | None:
    limit = max(1, min(int(limit), 1000))
    where = ""
    if batch_ids is not None:
        if not batch_ids:
            return []
        literals = ", ".join(_quote_pg_literal(item) for item in batch_ids)
        where = f"WHERE id IN ({literals}) "
    return _run_query(
        "SELECT id, name, status, total_targets, scanned_targets, alive_targets, created_at, "
        "submitted_by, scan_ports, scan_icmp, scan_parallel_probes "
        f"FROM batches {where}ORDER BY created_at DESC LIMIT {limit}",
        db_url=db_url,
    )
