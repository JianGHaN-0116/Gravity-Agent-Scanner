from __future__ import annotations

import json
import sqlite3
import socket
import subprocess
import time
from pathlib import Path
from typing import Dict

from flask import Flask, jsonify, render_template, request


DB_PATH = Path(__file__).resolve().parent / 'traffic_history.db'
RETENTION_SECONDS = 14 * 24 * 3600
RANGE_SECONDS = {
    '1h': 3600,
    '6h': 6 * 3600,
    '24h': 24 * 3600,
    '7d': 7 * 24 * 3600,
    '14d': 14 * 24 * 3600,
}


app = Flask(__name__)
LAST_SNAPSHOT_STORE_TS = 0.0


def _db_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db() -> None:
    with _db_conn() as conn:
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS interface_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                iface TEXT NOT NULL,
                rx_bytes INTEGER NOT NULL,
                tx_bytes INTEGER NOT NULL
            )
            '''
        )
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_snapshots_iface_ts ON interface_snapshots(iface, ts)'
        )


_init_db()


def _cleanup_old_records(conn: sqlite3.Connection, now_ts: float) -> None:
    cutoff = now_ts - RETENTION_SECONDS
    conn.execute('DELETE FROM interface_snapshots WHERE ts < ?', (cutoff,))


def _store_snapshot(timestamp: float, interface_stats: Dict[str, Dict[str, int]]) -> None:
    if not interface_stats:
        return
    rows = [
        (timestamp, iface, values.get('rx_bytes', 0), values.get('tx_bytes', 0))
        for iface, values in interface_stats.items()
    ]
    with _db_conn() as conn:
        conn.executemany(
            'INSERT INTO interface_snapshots(ts, iface, rx_bytes, tx_bytes) VALUES (?, ?, ?, ?)',
            rows,
        )
        _cleanup_old_records(conn, timestamp)


def _read_uptime_seconds() -> float:
    try:
        raw = Path('/proc/uptime').read_text(encoding='utf-8').split()[0]
        return float(raw)
    except (OSError, ValueError, IndexError):
        return 0.0


def _format_uptime(seconds: float) -> str:
    seconds_int = int(seconds)
    days, rem = divmod(seconds_int, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def _read_default_ipv4() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def _read_network_bytes() -> Dict[str, Dict[str, int]]:
    stats: Dict[str, Dict[str, int]] = {}
    proc_path = Path('/proc/net/dev')
    if not proc_path.exists():
        return stats

    lines = proc_path.read_text(encoding='utf-8').splitlines()
    for line in lines[2:]:
        if ':' not in line:
            continue
        iface, metrics = line.split(':', 1)
        iface_name = iface.strip()
        fields = metrics.split()
        if len(fields) < 16:
            continue

        rx_bytes = int(fields[0])
        tx_bytes = int(fields[8])
        rx_packets = int(fields[1])
        tx_packets = int(fields[9])
        rx_errors = int(fields[2])
        tx_errors = int(fields[10])
        rx_dropped = int(fields[3])
        tx_dropped = int(fields[11])
        stats[iface_name] = {
            'rx_bytes': rx_bytes,
            'tx_bytes': tx_bytes,
            'rx_packets': rx_packets,
            'tx_packets': tx_packets,
            'rx_errors': rx_errors,
            'tx_errors': tx_errors,
            'rx_dropped': rx_dropped,
            'tx_dropped': tx_dropped,
        }

    return stats


def _read_tcp_counts() -> Dict[str, int]:
    tcp_path = Path('/proc/net/tcp')
    if not tcp_path.exists():
        return {'established': 0, 'listen': 0, 'total': 0}

    established = 0
    listen = 0
    total = 0

    lines = tcp_path.read_text(encoding='utf-8').splitlines()[1:]
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        state = parts[3]
        total += 1
        if state == '01':  # ESTABLISHED
            established += 1
        elif state == '0A':  # LISTEN
            listen += 1

    return {'established': established, 'listen': listen, 'total': total}


def _sysfs_value(iface: str, name: str, fallback: str = '-') -> str:
    path = Path('/sys/class/net') / iface / name
    try:
        return path.read_text(encoding='utf-8').strip()
    except OSError:
        return fallback


def _read_iface_addresses(iface: str) -> Dict[str, str]:
    try:
        result = subprocess.run(
            ['ip', '-j', 'addr', 'show', iface],
            check=False,
            capture_output=True,
            text=True,
            timeout=1.5,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return {'ipv4': '-', 'ipv6': '-'}
        payload = json.loads(result.stdout)
        if not payload:
            return {'ipv4': '-', 'ipv6': '-'}

        ipv4_list = []
        ipv6_list = []
        for addr_info in payload[0].get('addr_info', []):
            local = addr_info.get('local')
            if not local:
                continue
            family = addr_info.get('family')
            prefixlen = addr_info.get('prefixlen')
            cidr = f'{local}/{prefixlen}' if prefixlen is not None else local
            if family == 'inet':
                ipv4_list.append(cidr)
            elif family == 'inet6':
                ipv6_list.append(cidr)

        return {
            'ipv4': ', '.join(ipv4_list) if ipv4_list else '-',
            'ipv6': ', '.join(ipv6_list[:2]) if ipv6_list else '-',
        }
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return {'ipv4': '-', 'ipv6': '-'}


def _read_eno1_details(interface_stats: Dict[str, Dict[str, int]]) -> Dict[str, object]:
    iface = 'eno1'
    iface_path = Path('/sys/class/net') / iface
    if not iface_path.exists():
        return {'name': iface, 'exists': False}

    traffic = interface_stats.get(iface, {})
    addresses = _read_iface_addresses(iface)
    return {
        'name': iface,
        'exists': True,
        'operstate': _sysfs_value(iface, 'operstate'),
        'speed_mbps': _sysfs_value(iface, 'speed'),
        'duplex': _sysfs_value(iface, 'duplex'),
        'carrier': _sysfs_value(iface, 'carrier'),
        'mtu': _sysfs_value(iface, 'mtu'),
        'mac': _sysfs_value(iface, 'address'),
        'ipv4': addresses['ipv4'],
        'ipv6': addresses['ipv6'],
        'rx_bytes': traffic.get('rx_bytes', 0),
        'tx_bytes': traffic.get('tx_bytes', 0),
        'rx_packets': traffic.get('rx_packets', 0),
        'tx_packets': traffic.get('tx_packets', 0),
        'rx_errors': traffic.get('rx_errors', 0),
        'tx_errors': traffic.get('tx_errors', 0),
        'rx_dropped': traffic.get('rx_dropped', 0),
        'tx_dropped': traffic.get('tx_dropped', 0),
    }


def _query_history(iface: str, range_seconds: int, max_points: int = 720) -> Dict[str, object]:
    now_ts = time.time()
    cutoff = now_ts - range_seconds
    safe_max_points = max(120, min(max_points, 2000))
    bucket_seconds = max(1, int(range_seconds / safe_max_points))

    with _db_conn() as conn:
        rows = conn.execute(
            '''
            WITH grouped AS (
                SELECT
                    CAST(ts / ? AS INTEGER) AS bucket,
                    MAX(ts) AS ts,
                    MAX(rx_bytes) AS rx_bytes,
                    MAX(tx_bytes) AS tx_bytes
                FROM interface_snapshots
                WHERE iface = ? AND ts >= ?
                GROUP BY bucket
            )
            SELECT ts, rx_bytes, tx_bytes
            FROM grouped
            ORDER BY ts ASC
            ''',
            (bucket_seconds, iface, cutoff),
        ).fetchall()

    points = []
    if len(rows) < 2:
        return {
            'points': points,
            'samples': len(rows),
            'bucket_seconds': bucket_seconds,
            'max_points': safe_max_points,
        }

    prev = rows[0]
    for curr in rows[1:]:
        dt = float(curr['ts']) - float(prev['ts'])
        if dt <= 0:
            prev = curr
            continue

        rx_delta = max(0, int(curr['rx_bytes']) - int(prev['rx_bytes']))
        tx_delta = max(0, int(curr['tx_bytes']) - int(prev['tx_bytes']))
        total_delta = rx_delta + tx_delta

        rx_rate = rx_delta / dt
        tx_rate = tx_delta / dt
        total_rate = total_delta / dt

        points.append(
            {
                'timestamp': float(curr['ts']),
                'rx_delta_bytes': rx_delta,
                'tx_delta_bytes': tx_delta,
                'total_delta_bytes': total_delta,
                'rx_rate_bps': rx_rate,
                'tx_rate_bps': tx_rate,
                'total_rate_bps': total_rate,
            }
        )
        prev = curr

    return {
        'points': points,
        'samples': len(rows),
        'bucket_seconds': bucket_seconds,
        'max_points': safe_max_points,
    }


@app.route('/')
def index():
    return render_template('realtime.html')


@app.route('/realtime')
def realtime_page():
    return render_template('realtime.html')


@app.route('/history')
def history_page():
    return render_template('history.html')


@app.route('/api/network/status')
def network_status():
    global LAST_SNAPSHOT_STORE_TS
    hostname = socket.gethostname()
    uptime_seconds = _read_uptime_seconds()
    interface_stats = _read_network_bytes()
    now_ts = time.time()
    if now_ts - LAST_SNAPSHOT_STORE_TS >= 2.0:
        _store_snapshot(now_ts, interface_stats)
        LAST_SNAPSHOT_STORE_TS = now_ts

    eno1_details = _read_eno1_details(interface_stats)
    tcp_counts = _read_tcp_counts()

    timestamp = now_ts
    return jsonify(
        {
            'timestamp': timestamp,
            'host': {
                'hostname': hostname,
                'ip': _read_default_ipv4(),
                'uptime_seconds': uptime_seconds,
                'uptime_human': _format_uptime(uptime_seconds),
            },
            'tcp': tcp_counts,
            'interfaces': interface_stats,
            'eno1': eno1_details,
        }
    )


@app.route('/api/network/history')
def network_history():
    iface = request.args.get('iface', 'eno1').strip() or 'eno1'
    range_key = request.args.get('range', '24h').strip().lower()
    seconds = RANGE_SECONDS.get(range_key, RANGE_SECONDS['24h'])
    try:
        max_points = int(request.args.get('max_points', '720'))
    except ValueError:
        max_points = 720

    data = _query_history(iface, seconds, max_points=max_points)
    return jsonify(
        {
            'iface': iface,
            'range': range_key if range_key in RANGE_SECONDS else '24h',
            'retention_days': 14,
            'samples': data['samples'],
            'bucket_seconds': data['bucket_seconds'],
            'max_points': data['max_points'],
            'points': data['points'],
        }
    )


if __name__ == '__main__':
    _init_db()
    app.run(host='0.0.0.0', port=7077, debug=True)
