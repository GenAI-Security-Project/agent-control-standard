"""Hold a Guardian's step decision for a while before delivering it.

    adapter --POST--> this proxy --POST--> example Guardian
                       <-- sleep(delay) -- response

Only `steps/*` requests are held. `handshake/hello` and `system/ping` pass straight through, so
the session negotiates its timeout the normal way and the delay lands on decisions only.

The upstream call is made immediately, so the decision exists before the client stops waiting:
what is delayed is delivery, not computation. That is the shape #434 item 3 asks about — a
decision that arrives after the shim has given up on it.

    python late-answer-proxy.py <port> <upstream_url> <delay_seconds> [hold_prefixes]

Writes one JSON line per request to $BENCH_LOG when that is set.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HELD_PREFIX = "steps/"
_log_lock = threading.Lock()


def _log(entry: dict) -> None:
    path = os.environ.get("BENCH_LOG", "").strip()
    if not path:
        return
    with _log_lock, open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    upstream = ""
    delay = 0.0
    hold: tuple[str, ...] = (HELD_PREFIX,)

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - base class signature; keep the runner log readable
        pass

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        received = time.time()
        try:
            method = json.loads(body or b"{}").get("method", "")
        except json.JSONDecodeError:
            method = ""

        status, payload, upstream_error = 0, b"", ""
        try:
            req = urllib.request.Request(
                Handler.upstream + self.path,
                data=body,
                headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=30.0) as resp:
                status, payload = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            status, payload = e.code, e.read()
        except Exception as e:  # noqa: BLE001 - the run must survive a dead upstream and say so
            upstream_error = f"{type(e).__name__}: {e}"

        computed = time.time()
        held = any(method.startswith(p) for p in Handler.hold if p) and Handler.delay > 0
        _log({
            "phase": "received",
            "method": method,
            "held": held,
            "delay_set_s": Handler.delay,
            "t_received": round(received, 3),
            "t_upstream_done": round(computed, 3),
            "upstream_s": round(computed - received, 3),
            "upstream_status": status,
            "upstream_error": upstream_error,
            "bytes": len(payload),
        })
        if held:
            time.sleep(Handler.delay)
        delivered = time.time()

        client_gone = ""
        try:
            self.send_response(status or 502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError) as e:
            client_gone = type(e).__name__

        _log({
            "phase": "delivered",
            "method": method,
            "held": held,
            "delay_set_s": Handler.delay,
            "t_delivered": round(delivered, 3),
            "hold_s": round(delivered - computed, 3),
            "upstream_status": status,
            "client_gone": client_gone,
        })


def main(argv: list[str]) -> int:
    port, upstream, delay = int(argv[1]), argv[2], float(argv[3])
    Handler.upstream = upstream.rstrip("/")
    Handler.delay = delay
    if len(argv) > 4:
        Handler.hold = tuple(p.strip() for p in argv[4].split(",") if p.strip())
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"late-proxy listening on {port} -> {Handler.upstream} delay={delay}s hold={','.join(Handler.hold)}",
          flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
