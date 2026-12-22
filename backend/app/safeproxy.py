"""Loopback filtering proxy for evidence capture.

All browser traffic, redirects included, goes through here. The proxy resolves each
host itself, refuses non-public addresses and connects to the address it checked.
"""

from __future__ import annotations

import ipaddress
import select
import socket
import socketserver
import threading
from contextlib import contextmanager
from urllib.parse import urlsplit


class Blocked(Exception):
    pass


def public_address(host: str, port: int, allow_private: bool = False) -> str:
    addresses = [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    if not allow_private and not all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addresses):
        raise Blocked(f"{host} resolves to a non-public address")
    return addresses[0]


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 65536:
            chunk = self.request.recv(4096)
            if not chunk:
                return
            head += chunk
        try:
            line, rest = head.split(b"\r\n", 1)
            method, target, version = line.decode("latin-1").split(" ", 2)
            if method == "CONNECT":
                parts = urlsplit("//" + target)
                port = parts.port or 443
            elif method in ("GET", "HEAD"):
                parts = urlsplit(target)
                port = parts.port or 80
            else:
                raise Blocked("only GET and HEAD are allowed")
            if port not in (80, 443) and not self.server.allow_private:
                raise Blocked(f"port {port} is not a web port")
            address = public_address(parts.hostname, port, self.server.allow_private)
            upstream = socket.create_connection((address, port), timeout=15)
        except (Blocked, OSError, ValueError) as error:
            self.server.errors.append(str(error))
            self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        with upstream:
            if method == "CONNECT":
                self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else:
                path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
                headers, _, body = rest.partition(b"\r\n\r\n")
                kept = [h for h in headers.split(b"\r\n") if not h.lower().startswith((b"connection:", b"proxy-connection:"))]
                upstream.sendall(f"{method} {path} {version}\r\n".encode("latin-1") + b"\r\n".join(kept) + b"\r\nConnection: close\r\n\r\n" + body)
            sockets = [self.request, upstream]
            while True:
                ready, _, _ = select.select(sockets, [], [], 20)
                if not ready:
                    return
                for source in ready:
                    try:
                        data = source.recv(65536)
                        if not data:
                            return
                        (upstream if source is self.request else self.request).sendall(data)
                    except OSError:
                        return


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


@contextmanager
def proxy(allow_private: bool = False):
    with _Server(("127.0.0.1", 0), _Handler) as server:
        server.allow_private = allow_private
        server.errors = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server
        finally:
            server.shutdown()
