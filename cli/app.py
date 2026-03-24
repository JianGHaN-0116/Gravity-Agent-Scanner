import os
import signal
import subprocess
import threading
import time
from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from flask import Flask, Response, jsonify, redirect, render_template, request, url_for

BASE_DIR = Path(__file__).resolve().parents[1]


@dataclass
class ServiceConfig:
    key: str
    name: str
    cwd: Path
    command: List[str]
    url: str
    port: Optional[int] = None


@dataclass
class ServiceRuntime:
    process: Optional[subprocess.Popen]
    logs: List[str]
    max_logs: int = 1200


SERVICES: Dict[str, ServiceConfig] = {
    "scanner": ServiceConfig(
        key="scanner",
        name="Scanner",
        cwd=BASE_DIR / "gravity-scanner",
        command=["./target/debug/gravity-scanner", "master", "--bind", "0.0.0.0:3000"],
        url="http://127.0.0.1:3000",
        port=3000,
    ),
    "agent": ServiceConfig(
        key="agent",
        name="Agent Web",
        cwd=BASE_DIR / "agent",
        command=["python3", "web_app.py"],
        url="http://127.0.0.1:8080",
        port=8080,
    ),
    "network_dashboard": ServiceConfig(
        key="network_dashboard",
        name="Network Dashboard",
        cwd=BASE_DIR / "network_dashboard",
        command=["python3", "app.py"],
        url="http://127.0.0.1:7077/realtime",
        port=7077,
    ),
    "dbui": ServiceConfig(
        key="dbui",
        name="DBUI",
        cwd=BASE_DIR / "dbui",
        command=["python3", "app.py"],
        url="http://127.0.0.1:5055",
        port=5055,
    ),
    "frp": ServiceConfig(
        key="frp",
        name="FRP Client",
        cwd=BASE_DIR / "frp",
        command=["./frpc", "-c", "frpc.toml"],
        url="-",
        port=None,
    ),
}

app = Flask(__name__)
lock = threading.Lock()
runtimes: Dict[str, ServiceRuntime] = {
    key: ServiceRuntime(process=None, logs=[]) for key in SERVICES
}


def _append_log(key: str, line: str) -> None:
    runtime = runtimes[key]
    runtime.logs.append(line)
    if len(runtime.logs) > runtime.max_logs:
        runtime.logs[:] = runtime.logs[-runtime.max_logs :]


def _pump_logs(key: str, proc: subprocess.Popen) -> None:
    stream = proc.stdout
    if stream is None:
        return
    try:
        for raw_line in stream:
            line = raw_line.rstrip("\n")
            if line:
                _append_log(key, line)
    except Exception as exc:
        _append_log(key, f"[log-reader-error] {exc}")
    finally:
        code = proc.poll()
        _append_log(key, f"[process-exit] code={code}")


def _find_pids_by_port(port: int) -> List[int]:
    try:
        out = subprocess.check_output(["lsof", "-t", f"-iTCP:{port}", "-sTCP:LISTEN"], text=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return []

    pids: List[int] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            pids.append(int(line))
        except ValueError:
            continue
    return sorted(set(pids))


def _kill_pid(pid: int) -> Tuple[bool, str]:
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True, "already-exited"
    except PermissionError:
        return False, "permission-denied"

    for _ in range(20):
        try:
            os.kill(pid, 0)
            time.sleep(0.1)
        except ProcessLookupError:
            return True, "terminated"

    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True, "already-exited"
    except PermissionError:
        return False, "permission-denied"

    for _ in range(10):
        try:
            os.kill(pid, 0)
            time.sleep(0.1)
        except ProcessLookupError:
            return True, "killed"
    return False, "still-alive"


def _status(key: str) -> str:
    proc = runtimes[key].process
    if proc is None:
        return "stopped"
    if proc.poll() is None:
        return "running"
    return f"exited({proc.poll()})"


def _start_service(key: str) -> None:
    cfg = SERVICES[key]
    if _status(key) == "running":
        return

    runtime = runtimes[key]
    runtime.logs.clear()

    if cfg.port is not None:
        exists = _find_pids_by_port(cfg.port)
        if exists:
            _append_log(
                key,
                f"[{datetime.now().strftime('%H:%M:%S')}] port {cfg.port} already in use by pid(s): {exists}; skip start",
            )
            runtime.process = None
            return

    command = cfg.command
    if key == "scanner" and not (cfg.cwd / "target/debug/gravity-scanner").exists():
        command = ["cargo", "run", "--", "master", "--bind", "0.0.0.0:3000"]

    _append_log(key, f"[{datetime.now().strftime('%H:%M:%S')}] starting: {' '.join(command)}")
    proc = subprocess.Popen(
        command,
        cwd=str(cfg.cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
        env=os.environ.copy(),
    )
    runtime.process = proc

    t = threading.Thread(target=_pump_logs, args=(key, proc), daemon=True)
    t.start()


def _stop_service(key: str) -> None:
    runtime = runtimes[key]
    cfg = SERVICES[key]
    proc = runtime.process
    stopped = False

    if proc is not None:
        _append_log(key, f"[{datetime.now().strftime('%H:%M:%S')}] stopping pid={proc.pid}")
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _append_log(key, f"[{datetime.now().strftime('%H:%M:%S')}] SIGTERM timeout, try SIGKILL pgid={proc.pid}")
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=2)
                except Exception as exc:
                    _append_log(key, f"[{datetime.now().strftime('%H:%M:%S')}] killpg failed: {exc}")
            except ProcessLookupError:
                pass

        stopped = proc.poll() is not None
        if stopped:
            runtime.process = None

    if cfg.port is not None:
        pids = _find_pids_by_port(cfg.port)
        if pids:
            _append_log(key, f"[{datetime.now().strftime('%H:%M:%S')}] fallback stop by port {cfg.port}: pids={pids}")
        for pid in pids:
            ok, reason = _kill_pid(pid)
            _append_log(key, f"[{datetime.now().strftime('%H:%M:%S')}] pid={pid} stop={ok} reason={reason}")

        remain = _find_pids_by_port(cfg.port)
        if remain:
            _append_log(key, f"[{datetime.now().strftime('%H:%M:%S')}] port {cfg.port} still occupied by {remain}")
            if proc is not None:
                runtime.process = proc
        else:
            runtime.process = None
            stopped = True

    if stopped:
        _append_log(key, f"[{datetime.now().strftime('%H:%M:%S')}] stopped")
    else:
        _append_log(key, f"[{datetime.now().strftime('%H:%M:%S')}] stop attempted but process may still be alive")


@app.route("/")
def index():
    rows = []
    for key, cfg in SERVICES.items():
        proc = runtimes[key].process
        rows.append(
            {
                "key": key,
                "name": cfg.name,
                "status": _status(key),
                "url": cfg.url,
                "command": " ".join(cfg.command),
                "pid": proc.pid if proc and proc.poll() is None else None,
            }
        )
    return render_template("index.html", services=rows)


@app.get("/api/services")
def api_services():
    rows = []
    for key, cfg in SERVICES.items():
        proc = runtimes[key].process
        rows.append(
            {
                "key": key,
                "name": cfg.name,
                "status": _status(key),
                "url": cfg.url,
                "command": " ".join(cfg.command),
                "pid": proc.pid if proc and proc.poll() is None else None,
            }
        )
    return jsonify({"services": rows})


@app.get("/api/logs/<key>")
def api_logs(key: str):
    if key not in SERVICES:
        return jsonify({"error": "invalid service"}), 404

    raw_from = request.args.get("from", "0")
    try:
        start = max(0, int(raw_from))
    except ValueError:
        start = 0

    logs = list(runtimes[key].logs)
    if start > len(logs):
        start = 0

    lines = logs[start:]
    return jsonify(
        {
            "lines": lines,
            "start": start,
            "next": len(logs),
            "total": len(logs),
        }
    )


@app.get("/download-log/<key>")
def download_log(key: str):
    if key not in SERVICES:
        return Response("invalid service", status=404)

    logs = list(runtimes[key].logs)
    if not logs:
        logs = ["(no logs yet)"]

    content = "\n".join(logs) + "\n"
    filename = f"{key}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.log"
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"'
    }
    return Response(content, mimetype="text/plain; charset=utf-8", headers=headers)


@app.get("/download-logs")
def download_logs():
    now = datetime.now().strftime("%Y%m%d-%H%M%S")
    memory_file = BytesIO()

    with ZipFile(memory_file, mode="w", compression=ZIP_DEFLATED) as zf:
        for key in SERVICES:
            logs = list(runtimes[key].logs)
            if not logs:
                logs = ["(no logs yet)"]
            content = "\n".join(logs) + "\n"
            zf.writestr(f"{key}.log", content)

    memory_file.seek(0)
    headers = {
        "Content-Disposition": f'attachment; filename="service-logs-{now}.zip"'
    }
    return Response(memory_file.getvalue(), mimetype="application/zip", headers=headers)


@app.post("/start/<key>")
def start(key: str):
    if key in SERVICES:
        with lock:
            _start_service(key)
    return redirect(url_for("index"))


@app.post("/stop/<key>")
def stop(key: str):
    if key in SERVICES:
        with lock:
            _stop_service(key)
    return redirect(url_for("index"))


@app.post("/start-all")
def start_all():
    with lock:
        for key in SERVICES:
            _start_service(key)
    return redirect(url_for("index"))


@app.post("/stop-all")
def stop_all():
    with lock:
        for key in SERVICES:
            _stop_service(key)
    return redirect(url_for("index"))


if __name__ == "__main__":
    port = int(os.environ.get("CLI_WEBUI_PORT", "10010"))
    app.run(host="0.0.0.0", port=port, debug=False)
