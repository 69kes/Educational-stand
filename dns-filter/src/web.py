from __future__ import annotations

import os
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, Dict, List, Optional

from flask import Flask, jsonify, redirect, render_template, request, url_for 

from .blocklist import BlocklistManager
from .stats import StatsCollector
from flask import Response


StatusProvider = Callable[[], str]  # "running" / "stopped" / etc


@dataclass
class RecentBlocked:
    """
    Thread-safe ring buffer for last blocked domains.
    """

    maxlen: int = 20

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._items: Deque[str] = deque(maxlen=self.maxlen)

    def add(self, domain: str) -> None:
        dom = (domain or "").strip().lower().rstrip(".")
        if not dom:
            return
        with self._lock:
            self._items.appendleft(dom)

    def list(self) -> List[str]:
        with self._lock:
            return list(self._items)


def create_app(
    *,
    stats: StatsCollector,
    blocklist: BlocklistManager,
    status_provider: Optional[StatusProvider] = None,
    recent_blocked: Optional[RecentBlocked] = None,
) -> Flask:
    """
    Create Flask app.

    Integration points:
    - stats: StatsCollector
    - blocklist: BlocklistManager (keeps DomainFilter in sync)
    - status_provider(): returns "running"/"stopped" (or any short text)
    - recent_blocked: last blocked domains (can be updated by DNS server core)
    """
    app = Flask(__name__, template_folder="templates")
    app.config["JSON_SORT_KEYS"] = False

    @app.route("/metrics")
    def metrics():
        snap = stats.snapshot()
        blocked = snap.get('blocked', 0)
        total = snap.get('total', 0) or 1  # если total=0, чтобы избежать деления на ноль
        proxied = snap.get('proxied', 0)
        percent = round((blocked / total * 100), 2) if total > 0 else 0.0
        lines = [
            f"dns_filter_total_queries {snap.get('total', 0)}",
            f"dns_filter_blocked_queries {blocked}",
            f"dns_filter_proxied_queries {proxied}",
            f"dns_filter_blocked_percent {percent}",
        ]
        return Response("\n".join(lines), mimetype="text/plain")

    status_provider = status_provider or (lambda: "running")
    recent_blocked = recent_blocked or RecentBlocked(maxlen=20)

    def _stats_payload() -> Dict[str, object]:
        snap = stats.snapshot()
        total = snap.get("total", 0) or 0
        blocked = snap.get("blocked", 0) or 0
        proxied = snap.get("proxied", 0) or 0
        percent = (blocked / total * 100.0) if total else 0.0
        node = os.environ.get("NODE_NAME", "unknown")
        return {
            "total": int(total),
            "blocked": int(blocked),
            "proxied": int(proxied),
            "blocked_percent": round(percent, 2),
            "status": status_provider(),
            "node": node,
            "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        }

    @app.get("/")
    def index():
        data = _stats_payload()
        return render_template(
            "index.html",
            stats=data,
            blocklist=blocklist.list_all(),
            recent_blocked=recent_blocked.list(),
        )

    @app.post("/block")
    def add_block_form():
        domain = (request.form.get("domain") or "").strip()
        if domain:
            ok = blocklist.add(domain)
            if ok:
                recent_blocked.add(domain)
        return redirect(url_for("index"))

    @app.get("/api/stats")
    def api_stats():
        return jsonify(_stats_payload())

    @app.get("/api/blocklist")
    def api_blocklist_list():
        return jsonify({"domains": blocklist.list_all()})

    @app.post("/api/blocklist")
    def api_blocklist_add():
        payload = request.get_json(silent=True) or {}
        domain = (payload.get("domain") or "").strip()
        if not domain:
            return jsonify({"error": "domain is required"}), 400
        if not blocklist.add(domain):
            return jsonify({"error": "invalid domain"}), 400
        return jsonify({"ok": True, "domain": domain, "domains": blocklist.list_all()}), 201

    @app.delete("/api/blocklist/<path:domain>")
    def api_blocklist_delete(domain: str):
        domain = (domain or "").strip()
        if not domain:
            return jsonify({"error": "domain is required"}), 400
        blocklist.remove(domain)
        return jsonify({"ok": True, "domain": domain, "domains": blocklist.list_all()})

    # Expose for wiring from DNS server code if desired.
    app.recent_blocked = recent_blocked  # type: ignore[attr-defined]

    return app


if __name__ == "__main__":
    # Minimal standalone run for local dev.
    from .filter import DomainFilter

    stats = StatsCollector()
    filt = DomainFilter("blocklist.txt")
    mgr = BlocklistManager(path="blocklist.txt", domain_filter=filt)
    app = create_app(stats=stats, blocklist=mgr)
    app.run(host="127.0.0.1", port=5000, debug=True)

