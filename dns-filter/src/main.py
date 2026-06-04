from __future__ import annotations

import http.server
import logging
import os
import signal
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Optional

from werkzeug.serving import make_server

from dns_server import DNSServer

from .blocklist import BlocklistManager
from .cache import DNSCache
from .filter import DomainFilter
from .stats import StatsCollector
from .web import RecentBlocked, create_app


# ---------- Страница-заглушка для заблокированных сайтов ----------
BLOCKED_HTML = """<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Домен заблокирован</title>
    <style>
        body {
            margin: 0;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            background: #0f172a;
            color: #e2e8f0;
            font-family: 'Segoe UI', system-ui, sans-serif;
            text-align: center;
        }
        .container {
            background: #1e293b;
            padding: 48px 32px;
            border-radius: 24px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.5);
            max-width: 520px;
            width: 90%;
        }
        .icon {
            width: 80px;
            height: 80px;
            background: rgba(239,68,68,0.15);
            border-radius: 50%;
            margin: 0 auto 24px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 40px;
        }
        h2 {
            margin: 0 0 16px;
            font-size: 24px;
            font-weight: 600;
        }
        p {
            margin: 0;
            color: #94a3b8;
            line-height: 1.6;
        }
        .domain {
            color: #f87171;
            font-weight: 500;
        }
        .footer {
            margin-top: 24px;
            font-size: 12px;
            color: #64748b;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="icon">🛡️</div>
        <h2>Доступ заблокирован</h2>
        <p>
            Домен <span class="domain" id="domain"></span>
            был заблокирован DNS-фильтром.
        </p>
        <div class="footer">
            DNS Filter • Образовательный стенд • 2026
        </div>
    </div>
    <script>
        document.getElementById('domain').textContent = window.location.hostname;
    </script>
</body>
</html>
"""


class BlockedHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/html; charset=utf-8')
        self.end_headers()
        self.wfile.write(BLOCKED_HTML.encode())

    def log_message(self, format, *args):
        pass  # тихий режим


def create_self_signed_cert():
    cert_dir = tempfile.mkdtemp(prefix="dns-filter-")
    cert_path = os.path.join(cert_dir, "cert.pem")
    key_path = os.path.join(cert_dir, "key.pem")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key_path,
        "-out", cert_path, "-days", "365", "-nodes",
        "-subj", "/CN=DNS Filter/O=Educational Stand"
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert_path, key_path


def start_https_blocked_server():
    cert_path, key_path = create_self_signed_cert()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    server = http.server.HTTPServer(('0.0.0.0', 443), BlockedHandler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, name="https-blocked", daemon=True)
    thread.start()
    return server, thread


def watch_blocklist(stop_event, domain_filter, interval=10):
    path = domain_filter.blocklist_path
    last_mtime = None
    while not stop_event.is_set():
        try:
            if path.exists():
                mtime = path.stat().st_mtime
                if last_mtime is None or mtime != last_mtime:
                    domain_filter.reload()
                    last_mtime = mtime
            else:
                domain_filter.reload()
                last_mtime = None
        except Exception:
            pass
        stop_event.wait(interval)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    log = logging.getLogger("main")

    blocklist_path = Path(os.environ.get("BLOCKLIST_PATH", "blocklist.txt"))
    dns_host = os.environ.get("DNS_HOST", "0.0.0.0")
    dns_port = int(os.environ.get("DNS_PORT", "53"))
    web_host = os.environ.get("WEB_HOST", "0.0.0.0")
    web_port = int(os.environ.get("WEB_PORT", "8000"))

    stats = StatsCollector()
    cache = DNSCache(default_ttl_s=300, cleanup_interval_s=60, background_cleanup=True)
    domain_filter = DomainFilter(blocklist_path)
    blocklist_mgr = BlocklistManager(path=blocklist_path, domain_filter=domain_filter)
    recent_blocked = RecentBlocked(maxlen=20)

    # Запуск фоновой синхронизации
    stop_watchdog = threading.Event()
    watcher = threading.Thread(
        target=watch_blocklist,
        args=(stop_watchdog, domain_filter, 10),
        daemon=True,
    )
    watcher.start()

    dns = DNSServer(
        host=dns_host,
        port=dns_port,
        check_domain=domain_filter.is_blocked,
        upstream_host="8.8.8.8",
        upstream_port=53,
        blocked_ip_v4="192.168.0.202",   # Внешний IP балансировщика #202
        timeout_s=2.0,
        logger=logging.getLogger("dns"),
    )
    dns.core.cache = cache
    dns.core.on_total = stats.increment_total
    dns.core.on_proxied = stats.increment_proxied

    def _on_blocked(domain: str) -> None:
        stats.increment_blocked()
        recent_blocked.add(domain)

    dns.core.on_blocked = _on_blocked

    dns_thread = threading.Thread(target=dns.serve_forever, name="dns-main", daemon=True)
    dns_thread.start()

    https_server, https_thread = start_https_blocked_server()
    log.info("HTTPS blocked-page server listening on port 443")

    status = {"running": True}

    def status_provider() -> str:
        return "running" if status["running"] else "stopped"

    app = create_app(
        stats=stats,
        blocklist=blocklist_mgr,
        status_provider=status_provider,
        recent_blocked=recent_blocked,
    )

    httpd = make_server(web_host, web_port, app)

    stop_event = threading.Event()

    def _shutdown(_signum: Optional[int] = None, _frame=None) -> None:
        if stop_event.is_set():
            return
        stop_event.set()
        status["running"] = False
        log.info("Shutting down...")
        stop_watchdog.set()
        try:
            httpd.shutdown()
        except Exception:
            pass
        try:
            dns.shutdown()
        except Exception:
            pass
        try:
            cache.stop()
        except Exception:
            pass
        try:
            https_server.shutdown()
        except Exception:
            pass

    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, "SIGTERM"):
        try:
            signal.signal(signal.SIGTERM, _shutdown)
        except Exception:
            pass

    log.info("Web UI listening on http://%s:%s", web_host, web_port)
    try:
        httpd.serve_forever()
    finally:
        _shutdown()


if __name__ == "__main__":
    main()