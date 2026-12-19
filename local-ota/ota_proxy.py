#!/usr/bin/env python3
"""Local Google OTA checkin/update proxy for Sharp 803SH (SG803SH).

The phone normally asks Google's checkin service for OTA updates.  Google only
returns the Sharp update for a Japanese checkin origin.  This proxy intercepts
that checkin locally and serves a cached response, so no Japan VPN is needed.

It can also serve OTA packages from a local directory (or from a URL mapping),
so updates keep working after Google removes the original package.

TLS interception uses the compromised eMudhra intermediate CA (weak P-384 key
recovered from the Certificate Transparency public key).  The leaf certificate
is chained to "AAA Certificate Services", which the stock Android 11 trust
store on this phone still trusts.

Usage:
  python3 local-ota/ota_proxy.py --listen 0.0.0.0 --port 8443

Android setup:
  Wi-Fi proxy -> <computer-ip>:8443
  or with USB:
    adb reverse tcp:8443 tcp:8443
    adb shell settings put global http_proxy 127.0.0.1:8443

Package location:
  Put OTA zips in `local-ota/packages/<zip-filename>.zip`. The proxy maps
  each update URL to that directory by filename automatically. If a package is
  missing, it fetches the original URL unless `--offline` is given.
"""

from __future__ import annotations

import argparse
import gzip
import ipaddress
import json
import os
import selectors
import socket
import socketserver
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError as exc:  # pragma: no cover
    print(f"ota_proxy.py requires cryptography: {exc}", file=sys.stderr)
    raise SystemExit(1)

try:
    from checkin_generator_pb2 import (
        AndroidCheckinRequest,
        AndroidCheckinResponse,
    )
except ImportError as exc:  # pragma: no cover
    print(
        "ota_proxy.py requires protobuf and checkin_generator_pb2.py "
        f"(python3 -m pip install protobuf): {exc}",
        file=sys.stderr,
    )
    raise SystemExit(1)


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
        except Exception:
            pass


_configure_stdio()

BASE_DIR = Path(__file__).resolve().parent
INTERMEDIATE_PEM = BASE_DIR / "emudhra_aaa_g3b.pem"
INTERMEDIATE_PRIVATE_D = 156  # EM DV TLS CA - G3B, weak P-384 scalar
CHECKIN_HOSTS = {
    "android.googleapis.com",
    "android.clients.google.com",
    "checkin.gstatic.com",
}
DEFAULT_MAP = BASE_DIR / "ota_map.json"
DEFAULT_PACKAGES = BASE_DIR / "packages"
DEFAULT_CERT_DIR = BASE_DIR.parent / "out" / "ota_certs"


def log(message: str) -> None:
    print(f"[ota-proxy] {message}", flush=True)


def build_leaf_certificate(host: str, cert_dir: Path) -> tuple[Path, Path]:
    cert_dir.mkdir(parents=True, exist_ok=True)
    safe = host.replace("*", "_").replace(":", "_").replace("/", "_")
    cert_path = cert_dir / f"{safe}.crt"
    key_path = cert_dir / f"{safe}.key"
    if cert_path.exists() and key_path.exists():
        try:
            existing = x509.load_pem_x509_certificate(cert_path.read_bytes())
            now = datetime.now(timezone.utc)
            if hasattr(existing, "not_valid_before_utc"):
                nb = existing.not_valid_before_utc
                na = existing.not_valid_after_utc
            else:
                nb = existing.not_valid_before
                na = existing.not_valid_after
            if nb.tzinfo is None:
                nb = nb.replace(tzinfo=timezone.utc)
            if na.tzinfo is None:
                na = na.replace(tzinfo=timezone.utc)
            span = na - nb
            if nb <= now <= na and span.days <= 199:
                return cert_path, key_path
        except Exception:
            pass

    intermediate_pem = INTERMEDIATE_PEM.read_bytes()
    intermediate_cert = x509.load_pem_x509_certificate(intermediate_pem)
    intermediate_key = ec.derive_private_key(INTERMEDIATE_PRIVATE_D, ec.SECP384R1())

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])

    try:
        san_name = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        san_name = x509.DNSName(host)

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(intermediate_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName([san_name]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(intermediate_cert.public_key()),
            critical=False,
        )
        .sign(intermediate_key, hashes.SHA384())
    )

    cert_path.write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
        + intermediate_cert.public_bytes(serialization.Encoding.PEM)
    )
    key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    return cert_path, key_path


class OtaState:
    def __init__(self, map_path: Path, package_dir: Path, cert_dir: Path, offline: bool) -> None:
        self.map_path = map_path
        self.package_dir = package_dir
        self.cert_dir = cert_dir
        self.offline = offline
        self.package_dir.mkdir(parents=True, exist_ok=True)
        self.ssl_contexts: dict[str, ssl.SSLContext] = {}
        self.data = json.loads(map_path.read_text(encoding="utf-8"))
        self.mitm_hosts = self._collect_hosts()

    def _collect_hosts(self) -> set[str]:
        hosts = set(CHECKIN_HOSTS)
        for key in self.data.get("packages", {}):
            host = urllib.parse.urlsplit(key).hostname
            if host:
                hosts.add(host)
        for entry in self.data.get("responses", {}).values():
            url = entry.get("settings", {}).get("update_url")
            if url:
                host = urllib.parse.urlsplit(url).hostname
                if host:
                    hosts.add(host)
        return hosts

    def get_ssl_context(self, host: str) -> ssl.SSLContext:
        ctx = self.ssl_contexts.get(host)
        if ctx is not None:
            return ctx
        cert_path, key_path = build_leaf_certificate(host, self.cert_dir)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(cert_path), str(key_path))
        try:
            ctx.set_alpn_protocols(["http/1.1"])
        except NotImplementedError:
            pass
        self.ssl_contexts[host] = ctx
        return ctx

    def resolve_package(self, urls: list[str], path: str) -> Path | None:
        packages = self.data.get("packages", {})
        for url in urls:
            value = packages.get(url)
            if value:
                candidate = Path(value)
                if not candidate.is_absolute():
                    candidate = self.map_path.parent / candidate
                if candidate.is_file():
                    return candidate
        name = os.path.basename(path)
        candidate = self.package_dir / name
        if candidate.is_file():
            return candidate
        return None

    def build_checkin_response(self, fingerprint: str, request: AndroidCheckinRequest) -> bytes:
        entry = self.data.get("responses", {}).get(fingerprint)
        if entry is None:
            log(f"no cached checkin response for fingerprint: {fingerprint}")
            resp = AndroidCheckinResponse()
            resp.statsOk = True
            resp.timeMsec = int(time.time() * 1000)
            resp.androidId = request.id
            resp.securityToken = request.securityToken
            resp.settingsDiff = False
            return resp.SerializeToString()

        resp = AndroidCheckinResponse()
        resp.statsOk = True
        resp.timeMsec = int(time.time() * 1000)
        resp.androidId = request.id if request.id else entry.get("androidId", 0)
        resp.securityToken = (
            request.securityToken if request.securityToken else entry.get("securityToken", 0)
        )
        resp.deviceDataVersionInfo = entry.get("deviceDataVersionInfo", "")
        resp.settingsDiff = False
        settings = dict(self.data.get("base_settings", {}))
        for name, value in entry.get("settings", {}).items():
            if value is None:
                settings.pop(name, None)
            else:
                settings[name] = value
        for name, value in settings.items():
            item = resp.setting.add()
            item.name = name.encode("utf-8")
            item.value = str(value).encode("utf-8")
        log(
            f"checkin {fingerprint} -> "
            f"{settings.get('update_title', '(no update)')} "
            f"{settings.get('update_url', '')}"
        )
        return resp.SerializeToString()


def recv_until(sock: socket.socket, marker: bytes, initial: bytes = b"") -> bytes:
    data = initial
    while marker not in data:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
        if len(data) > 1024 * 1024:
            break
    return data


def read_chunked(sock: socket.socket, buf: bytes) -> bytes:
    out = bytearray()
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                return bytes(out)
            buf += chunk
        line, buf = buf.split(b"\r\n", 1)
        size = int(line.split(b";", 1)[0].strip(), 16)
        if size == 0:
            return bytes(out)
        while len(buf) < size + 2:
            chunk = sock.recv(65536)
            if not chunk:
                out += buf[:size]
                return bytes(out)
            buf += chunk
        out += buf[:size]
        buf = buf[size + 2 :]


def read_request(sock: socket.socket, initial: bytes = b""):
    data = recv_until(sock, b"\r\n\r\n", initial)
    if b"\r\n\r\n" not in data:
        return None
    head, rest = data.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    try:
        method, target, version = lines[0].decode("latin1").split(" ", 2)
    except ValueError:
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if b":" not in line:
            continue
        key, value = line.split(b":", 1)
        headers[key.decode("latin1").strip().lower()] = value.decode("latin1").strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = read_chunked(sock, rest)
    else:
        length = int(headers.get("content-length", "0") or 0)
        body = rest
        while len(body) < length:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
        body = body[:length]
    return method, target, version, headers, body


def send_headers(sock: socket.socket, status: str, headers: dict[str, str]) -> None:
    lines = [f"HTTP/1.1 {status}"]
    for key, value in headers.items():
        lines.append(f"{key}: {value}")
    lines.append("Connection: close")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin1"))


def send_bytes(sock: socket.socket, status: str, headers: dict[str, str], body: bytes) -> None:
    headers = dict(headers)
    headers.setdefault("Content-Length", str(len(body)))
    send_headers(sock, status, headers)
    sock.sendall(body)


def serve_local_file(sock: socket.socket, path: Path, method: str, headers: dict[str, str]) -> None:
    size = path.stat().st_size
    start = 0
    end = size - 1
    status = "200 OK"
    range_header = headers.get("range")
    if range_header and range_header.startswith("bytes="):
        spec = range_header[6:].split(",", 1)[0].strip()
        try:
            if spec.startswith("-"):
                suffix = int(spec[1:])
                start = max(0, size - suffix)
            else:
                first, last = spec.split("-", 1)
                start = int(first) if first else 0
                end = int(last) if last else size - 1
            if start >= size or start > end:
                raise ValueError
            end = min(end, size - 1)
            status = "206 Partial Content"
        except (ValueError, TypeError):
            send_bytes(
                sock,
                "416 Range Not Satisfiable",
                {"Content-Range": f"bytes */{size}"},
                b"",
            )
            return
    length = end - start + 1
    out_headers = {
        "Content-Type": "application/octet-stream",
        "Content-Length": str(length),
        "Accept-Ranges": "bytes",
        "Cache-Control": "no-store",
    }
    if status.startswith("206"):
        out_headers["Content-Range"] = f"bytes {start}-{end}/{size}"
    send_headers(sock, status, out_headers)
    if method == "HEAD":
        return
    with path.open("rb") as fh:
        fh.seek(start)
        left = length
        while left:
            chunk = fh.read(min(65536, left))
            if not chunk:
                break
            sock.sendall(chunk)
            left -= len(chunk)


def fetch_and_relay_package(
    sock: socket.socket, url: str, method: str, headers: dict[str, str]
) -> None:
    request_headers = {}
    if "range" in headers:
        request_headers["Range"] = headers["range"]
    request_headers["User-Agent"] = headers.get("user-agent", "ota-proxy/1.0")
    req = urllib.request.Request(url, headers=request_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=30) as resp:
            status = resp.status
            reason = resp.reason or "OK"
            out_headers = {}
            for key in ("Content-Type", "Content-Length", "Content-Range", "Accept-Ranges"):
                value = resp.headers.get(key)
                if value is not None:
                    out_headers[key] = value
            out_headers.setdefault("Content-Type", "application/octet-stream")
            if method == "HEAD":
                send_headers(sock, f"{status} {reason}", out_headers)
                return
            if "Content-Length" in out_headers:
                send_headers(sock, f"{status} {reason}", out_headers)
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    sock.sendall(chunk)
            else:
                body = resp.read()
                send_bytes(sock, f"{status} {reason}", out_headers, body)
    except urllib.error.HTTPError as exc:
        send_bytes(
            sock,
            f"{exc.code} {exc.reason}",
            {"Content-Type": "text/plain"},
            f"upstream error: {exc}\n".encode(),
        )
    except Exception as exc:
        send_bytes(
            sock,
            "502 Bad Gateway",
            {"Content-Type": "text/plain"},
            f"package fetch failed: {exc}\n".encode(),
        )


def parse_target(target: str) -> tuple[str, str]:
    parsed = urllib.parse.urlsplit(target)
    return (parsed.path or "/") + (("?" + parsed.query) if parsed.query else ""), parsed.scheme


class OtaProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sock: socket.socket = self.request
        sock.settimeout(30)
        first = recv_until(sock, b"\r\n\r\n")
        if b"\r\n\r\n" not in first:
            return
        head, rest = first.split(b"\r\n\r\n", 1)

        lines = head.split(b"\r\n")
        try:
            method, target, version = lines[0].decode("latin1").split(" ", 2)
        except ValueError:
            return

        if method != "CONNECT":
            self.handle_plain_http(sock, method, target, head, rest)
            return

        try:
            if target.startswith("["):
                host, port_s = target[1:].split("]", 1)
                port = int(port_s.lstrip(":"))
            else:
                host, port_s = target.rsplit(":", 1)
                port = int(port_s)
        except ValueError:
            return

        state: OtaState = self.server.state  # type: ignore[attr-defined]
        if host not in state.mitm_hosts:
            self.tunnel(sock, host, port)
            return

        sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        try:
            ctx = state.get_ssl_context(host)
            tls = ctx.wrap_socket(sock, server_side=True)
        except Exception as exc:
            log(f"TLS handshake for {host} failed: {exc}")
            return
        try:
            try:
                request = read_request(tls)
            except (TimeoutError, OSError, ssl.SSLError):
                return
            if request is None:
                return
            method, target, version, headers, body = request
            path, scheme = parse_target(target)
            self.route(tls, host, scheme, path, method, headers, body)
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def handle_plain_http(
        self, sock: socket.socket, method: str, target: str, head: bytes, rest: bytes
    ) -> None:
        state: OtaState = self.server.state  # type: ignore[attr-defined]
        lines = head.split(b"\r\n")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if b":" not in line:
                continue
            key, value = line.split(b":", 1)
            headers[key.decode("latin1").strip().lower()] = value.decode("latin1").strip()
        if headers.get("transfer-encoding", "").lower() == "chunked":
            body = read_chunked(sock, rest)
        else:
            length = int(headers.get("content-length", "0") or 0)
            body = rest
            while len(body) < length:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
            body = body[:length]

        parsed = urllib.parse.urlsplit(target)
        host = parsed.hostname or headers.get("host", "").split(":", 1)[0]
        path = (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")
        scheme = parsed.scheme or "http"
        self.route(sock, host, scheme, path, method, headers, body)

    def route(
        self,
        sock: socket.socket,
        host: str,
        scheme: str,
        path: str,
        method: str,
        headers: dict[str, str],
        body: bytes,
    ) -> None:
        state: OtaState = self.server.state  # type: ignore[attr-defined]
        if not scheme:
            scheme = "https"
        path_only = path.split("?", 1)[0]
        if host in (
            "connectivitycheck.gstatic.com",
            "connectivitycheck.android.com",
            "clients3.google.com",
        ) or path_only in ("/generate_204", "/gen_204"):
            log(f"connectivity check {host}{path_only} -> 204")
            send_bytes(sock, "204 No Content", {"Content-Length": "0"}, b"")
            return
        if host in CHECKIN_HOSTS and path_only.startswith("/checkin"):
            self.handle_checkin(sock, host, headers, body)
            return
        if method in ("GET", "HEAD"):
            url_no_query = f"{scheme}://{host}{path_only}"
            urls = [
                url_no_query,
                f"https://{host}{path_only}",
                f"http://{host}{path_only}",
                path_only,
            ]
            local = state.resolve_package(urls, path_only)
            if local is not None:
                log(f"package {url_no_query} -> {local}")
                serve_local_file(sock, local, method, headers)
                return
            if host == "ota.googlezip.net" or path_only.lower().endswith(".zip"):
                expected = state.package_dir / os.path.basename(path_only)
                log(f"package not found: {expected}")
            if not state.offline:
                log(f"package {url_no_query} -> direct fetch")
                fetch_and_relay_package(sock, url_no_query, method, headers)
                return
            send_bytes(
                sock,
                "404 Not Found",
                {"Content-Type": "text/plain"},
                b"package not found in local mirror\n",
            )
            return
        send_bytes(
            sock,
            "404 Not Found",
            {"Content-Type": "text/plain"},
            b"not handled by ota proxy\n",
        )

    def handle_checkin(
        self, sock: socket.socket, host: str, headers: dict[str, str], body: bytes
    ) -> None:
        state: OtaState = self.server.state  # type: ignore[attr-defined]
        raw = body
        if headers.get("content-encoding", "").lower() == "gzip" or body[:2] == b"\x1f\x8b":
            try:
                raw = gzip.decompress(body)
            except OSError:
                pass
        request = AndroidCheckinRequest()
        try:
            request.ParseFromString(raw)
        except Exception as exc:
            log(f"invalid checkin request: {exc}")
            send_bytes(
                sock,
                "400 Bad Request",
                {"Content-Type": "text/plain"},
                b"invalid checkin protobuf\n",
            )
            return
        fingerprint = request.checkin.build.id
        log(f"checkin host={host} fingerprint={fingerprint}")
        response = state.build_checkin_response(fingerprint, request)
        send_bytes(
            sock,
            "200 OK",
            {
                "Content-Type": "application/x-protobuffer",
                "Cache-Control": "no-store",
            },
            response,
        )

    @staticmethod
    def tunnel(client: socket.socket, host: str, port: int) -> None:
        try:
            upstream = socket.create_connection((host, port), timeout=15)
        except OSError:
            return
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

        def pipe(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        sel = selectors.DefaultSelector()
        sel.register(client, selectors.EVENT_READ, upstream)
        sel.register(upstream, selectors.EVENT_READ, client)
        try:
            while True:
                for key, _ in sel.select(timeout=30):
                    src = key.fileobj
                    dst = key.data
                    try:
                        data = src.recv(65536)
                    except OSError:
                        data = b""
                    if not data:
                        return
                    dst.sendall(data)
        except OSError:
            pass
        finally:
            sel.close()
            try:
                upstream.close()
            except OSError:
                pass


class ThreadingServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--listen", default="0.0.0.0", help="listen address")
    parser.add_argument("--port", type=int, default=8443, help="listen port")
    parser.add_argument("--map", default=str(DEFAULT_MAP), help="OTA map JSON")
    parser.add_argument("--packages", default=str(DEFAULT_PACKAGES), help="local package directory")
    parser.add_argument(
        "--cert-dir", default=str(DEFAULT_CERT_DIR), help="generated leaf certificate directory"
    )
    parser.add_argument(
        "--offline", action="store_true", help="do not fetch missing packages from the internet"
    )
    args = parser.parse_args()

    state = OtaState(
        Path(args.map),
        Path(args.packages),
        Path(args.cert_dir),
        args.offline,
    )
    if not INTERMEDIATE_PEM.is_file():
        log(f"missing intermediate certificate: {INTERMEDIATE_PEM}")
        return 1

    server = ThreadingServer((args.listen, args.port), OtaProxyHandler)
    server.state = state  # type: ignore[attr-defined]
    log(f"listening on {args.listen}:{args.port}")
    log(f"map: {args.map}")
    log(f"packages: {args.packages}")
    log(f"MITM hosts: {', '.join(sorted(state.mitm_hosts))}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log("stopping")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
