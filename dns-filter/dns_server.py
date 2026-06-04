from __future__ import annotations

import logging
import socket
import socketserver
import threading
from dataclasses import dataclass
from typing import Callable, Optional, Protocol, Tuple

from dnslib import DNSHeader, DNSRecord, QTYPE, RCODE, RR, A, AAAA

Domain = str

class DomainChecker(Protocol):
    def __call__(self, domain: Domain) -> bool:
        """
        Return True if domain is blocked, otherwise False.
        """


def default_check_domain(_: Domain) -> bool:
    return False


def normalize_domain(name: str) -> str:
    name = name.strip().rstrip(".").lower()
    return name


def extract_qname_and_qtype(req: DNSRecord) -> Tuple[Optional[str], Optional[int]]:
    if not req.questions:
        return None, None
    q = req.questions[0]
    qname = str(q.qname)
    qtype = int(q.qtype)
    return normalize_domain(qname), qtype


@dataclass(frozen=True)
class UpstreamDNS:
    host: str = "8.8.8.8"
    port: int = 53
    timeout_s: float = 5.0

    def query_udp(self, payload: bytes) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout_s)
            s.sendto(payload, (self.host, self.port))
            resp, _ = s.recvfrom(4096)
            return resp

    def query_tcp(self, payload: bytes) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout_s)
            s.connect((self.host, self.port))
            msg = len(payload).to_bytes(2, "big") + payload
            s.sendall(msg)
            length_bytes = _recv_exact(s, 2)
            resp_len = int.from_bytes(length_bytes, "big")
            return _recv_exact(s, resp_len)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("TCP connection closed while reading")
        buf.extend(chunk)
    return bytes(buf)


def build_blocked_response(req: DNSRecord, blocked_ip_v4: str = "0.0.0.0") -> bytes:
    qname, qtype = extract_qname_and_qtype(req)
    header = DNSHeader(
        id=req.header.id,
        qr=1,
        aa=1,
        ra=1,
        rd=req.header.rd,
        rcode=RCODE.NOERROR,
    )
    resp = DNSRecord(header, q=req.q)

    if qname is None or qtype is None:
        resp.header.rcode = RCODE.FORMERR
        return resp.pack()

    if qtype == QTYPE.A:
        resp.add_answer(RR(rname=req.q.qname, rtype=QTYPE.A, rclass=1, ttl=60, rdata=A(blocked_ip_v4)))
        return resp.pack()

    if qtype == QTYPE.AAAA:
        resp.add_answer(RR(rname=req.q.qname, rtype=QTYPE.AAAA, rclass=1, ttl=60, rdata=AAAA("::")))
        return resp.pack()

    resp.header.rcode = RCODE.NXDOMAIN
    return resp.pack()


class DNSProxyCore:

    def __init__(
        self,
        *,
        check_domain: DomainChecker = default_check_domain,
        upstream: UpstreamDNS | None = None,
        blocked_ip_v4: str = "0.0.0.0",
        cache: object | None = None,
        cache_default_ttl_s: int = 300,
        on_total: Callable[[], None] | None = None,
        on_blocked: Callable[[str], None] | None = None,
        on_proxied: Callable[[], None] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.check_domain = check_domain
        self.upstream = upstream or UpstreamDNS()
        self.blocked_ip_v4 = blocked_ip_v4
        self.cache = cache
        self.cache_default_ttl_s = int(cache_default_ttl_s)
        self.on_total = on_total
        self.on_blocked = on_blocked
        self.on_proxied = on_proxied
        self.log = logger or logging.getLogger("dns")

    def handle_udp(self, data: bytes) -> bytes:
        req = DNSRecord.parse(data)
        domain, qtype = extract_qname_and_qtype(req)
        self._log_request("UDP", domain, qtype)
        if self.on_total is not None:
            self.on_total()

        if domain and self.check_domain(domain):
            self.log.info("BLOCK UDP %s (%s)", domain, QTYPE.get(qtype, qtype))
            if self.on_blocked is not None:
                self.on_blocked(domain)
            return build_blocked_response(req, blocked_ip_v4=self.blocked_ip_v4)

        cached = self._cache_get(domain, qtype)
        if cached is not None:
            # Подменяем ID на ID текущего запроса, чтобы клиент принял ответ
            try:
                cached_rec = DNSRecord.parse(cached)
                cached_rec.header.id = req.header.id
                return cached_rec.pack()
            except Exception:
                return cached   # если вдруг не распарсилось, возвращаем как есть

        try:
            resp = self.upstream.query_udp(data)
            self._cache_put(domain, qtype, resp)
            if self.on_proxied is not None:
                self.on_proxied()
            return resp                         
        except Exception as e:
            self.log.warning("Upstream UDP failed: %s", e)
            return self._servfail(req)
        
    def handle_tcp(self, data: bytes) -> bytes:
        req = DNSRecord.parse(data)
        domain, qtype = extract_qname_and_qtype(req)
        self._log_request("TCP", domain, qtype)
        if self.on_total is not None:
            self.on_total()

        if domain and self.check_domain(domain):
            self.log.info("BLOCK TCP %s (%s)", domain, QTYPE.get(qtype, qtype))
            if self.on_blocked is not None:
                self.on_blocked(domain)
            return build_blocked_response(req, blocked_ip_v4=self.blocked_ip_v4)

        cached = self._cache_get(domain, qtype)
        if cached is not None:
            return cached

        try:
            resp = self.upstream.query_tcp(data)
            # Корректируем ID ответа под ID запроса
            resp_rec = DNSRecord.parse(resp)
            if resp_rec.header.id != req.header.id:
                resp_rec.header.id = req.header.id
                resp = resp_rec.pack()
            self._cache_put(domain, qtype, resp)
            if self.on_proxied is not None:
                self.on_proxied()
            return resp
        except Exception as e:
            self.log.warning("Upstream TCP failed: %s", e)
            return self._servfail(req)

    def _cache_get(self, domain: Optional[str], qtype: Optional[int]) -> Optional[bytes]:
        if self.cache is None or not domain or qtype is None:
            return None
        qt = QTYPE.get(qtype, qtype)
        cached = self.cache.get(domain, str(qt))
        if cached is None:
            return None
        return cached

    def _cache_put(self, domain: Optional[str], qtype: Optional[int], resp: bytes) -> None:
        if self.cache is None or not domain or qtype is None:
            return
        qt = QTYPE.get(qtype, qtype)
        ttl = _min_ttl_from_response(resp) or self.cache_default_ttl_s
        # Нормализуем ID: устанавливаем ID=0 для кэша
        try:
            rec = DNSRecord.parse(resp)
            rec.header.id = 0
            resp_normalized = rec.pack()
        except Exception:
            resp_normalized = resp
        self.cache.put(domain, str(qt), resp_normalized, ttl)

    def _servfail(self, req: DNSRecord) -> bytes:
        header = DNSHeader(
            id=req.header.id,
            qr=1,
            ra=1,
            rd=req.header.rd,
            rcode=RCODE.SERVFAIL,
        )
        resp = DNSRecord(header, q=req.q)
        return resp.pack()

    def _log_request(self, proto: str, domain: Optional[str], qtype: Optional[int]) -> None:
        qt = QTYPE.get(qtype, qtype) if qtype is not None else "?"
        dn = domain or "<no-question>"
        self.log.info("%s %s %s", proto, dn, qt)


class DNSUDPHandler(socketserver.BaseRequestHandler):

    def handle(self) -> None:
        data, sock = self.request  # type: ignore[misc]
        core: DNSProxyCore = self.server.core  # type: ignore[attr-defined]
        try:
            resp = core.handle_udp(data)
        except Exception as e:
            core.log.exception("UDP handler error: %s", e)
            return
        sock.sendto(resp, self.client_address)


class DNSTCPHandler(socketserver.BaseRequestHandler):

    def handle(self) -> None:
        core: DNSProxyCore = self.server.core  # type: ignore[attr-defined]
        try:
            length_bytes = _recv_exact(self.request, 2)  # type: ignore[arg-type]
            msg_len = int.from_bytes(length_bytes, "big")
            data = _recv_exact(self.request, msg_len)  # type: ignore[arg-type]
            resp = core.handle_tcp(data)
            self.request.sendall(len(resp).to_bytes(2, "big") + resp)  # type: ignore[attr-defined]
        except Exception as e:
            core.log.exception("TCP handler error: %s", e)
            return


class DNSServer:

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = 53,
        check_domain: DomainChecker = default_check_domain,
        upstream_host: str = "8.8.8.8",
        upstream_port: int = 53,
        blocked_ip_v4: str = "0.0.0.0",
        timeout_s: float = 2.0,
        logger: logging.Logger | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.log = logger or logging.getLogger("dns")
        upstream = UpstreamDNS(host=upstream_host, port=upstream_port, timeout_s=timeout_s)
        self.core = DNSProxyCore(
            check_domain=check_domain,
            upstream=upstream,
            blocked_ip_v4=blocked_ip_v4,
            logger=self.log,
        )

        class _UDPServer(socketserver.UDPServer):
            allow_reuse_address = True

        class _TCPServer(socketserver.TCPServer):
            allow_reuse_address = True

        self._udp_server = _UDPServer((self.host, self.port), DNSUDPHandler)
        self._udp_server.core = self.core  # type: ignore[attr-defined]
        self._tcp_server = _TCPServer((self.host, self.port), DNSTCPHandler)
        self._tcp_server.core = self.core  # type: ignore[attr-defined]

        self._threads: list[threading.Thread] = []

    def serve_forever(self) -> None:
        self.log.info("DNS server listening on %s:%s (UDP+TCP)", self.host, self.port)
        self._threads = [
            threading.Thread(target=self._udp_server.serve_forever, name="dns-udp", daemon=True),
            threading.Thread(target=self._tcp_server.serve_forever, name="dns-tcp", daemon=True),
        ]
        for t in self._threads:
            t.start()

        try:
            for t in self._threads:
                t.join()
        except KeyboardInterrupt:
            self.shutdown()

    def shutdown(self) -> None:
        self.log.info("Shutting down DNS server")
        self._udp_server.shutdown()
        self._tcp_server.shutdown()
        self._udp_server.server_close()
        self._tcp_server.server_close()


def _configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def example_check_domain(domain: str) -> bool:
    """
    Example checker.
    Replace with your own logic (DB, list, regex, HTTP call, etc.).
    """
    blocked = {
        "example.com",
        "ads.example.net",
    }
    return domain in blocked


if __name__ == "__main__":
    _configure_logging()
    server = DNSServer(host="0.0.0.0", port=5353, check_domain=example_check_domain)
    server.serve_forever()


def _min_ttl_from_response(resp_bytes: bytes) -> Optional[int]:
    try:
        rec = DNSRecord.parse(resp_bytes)
        ttls = [int(rr.ttl) for rr in rec.rr if getattr(rr, "ttl", None) is not None]
        if not ttls:
            return None
        return max(0, min(ttls))
    except Exception:
        return None

