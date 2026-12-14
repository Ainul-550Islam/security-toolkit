#!/usr/bin/env python3
"""Small concurrent API load test against local WSGI app."""

from __future__ import annotations

import io
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "python") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "python"))

from api.http import create_app  # noqa: E402
from api.router import build_default_services  # noqa: E402


def run_stress(threads: int = 4, requests_per_thread: int = 25) -> dict[str, float]:
    with tempfile.TemporaryDirectory() as tmp:
        services = build_default_services(os.path.join(tmp, "stress.db"))
        app = create_app(services)
        latencies: list[float] = []
        errors = 0
        lock = threading.Lock()

        def worker() -> None:
            nonlocal errors
            for _ in range(requests_per_thread):
                t0 = time.perf_counter()
                environ = {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": "/api/v1/healthz",
                    "QUERY_STRING": "",
                    "SERVER_NAME": "127.0.0.1",
                    "SERVER_PORT": "8000",
                    "wsgi.url_scheme": "https",
                    "wsgi.input": io.BytesIO(b""),
                    "CONTENT_LENGTH": "0",
                    "REMOTE_ADDR": "127.0.0.1",
                }
                status_box = [500]
                def start_response(status: str, _headers: list) -> None:
                    status_box[0] = int(status.split(" ", 1)[0])
                b"".join(app(environ, start_response))
                dt = (time.perf_counter() - t0) * 1000.0
                with lock:
                    latencies.append(dt)
                    if status_box[0] >= 500:
                        errors += 1

        ts = [threading.Thread(target=worker) for _ in range(threads)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        app.close()
        latencies.sort()
        p95 = latencies[int(0.95 * len(latencies))] if latencies else 0.0
        return {"total": float(len(latencies)), "errors": float(errors), "p95_ms": round(p95, 2)}


if __name__ == "__main__":
    print(run_stress())
