from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from . import __version__

DEFAULT_USER_AGENT = f"rights-precheck/{__version__} (+local-evidence-precheck)"
MAX_REDIRECTS = 5


class SnapshotError(RuntimeError):
    """Raised when fetching a remote URL snapshot fails."""


@dataclass(frozen=True)
class SnapshotResult:
    requested_url: str
    final_url: str
    status_code: int
    content_type: str
    fetched_at: str
    file_path: Path
    sha256: str
    size: int
    headers: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "content_type": self.content_type,
            "fetched_at": self.fetched_at,
            "file_path": str(self.file_path),
            "sha256": self.sha256,
            "size": self.size,
            "headers": self.headers,
        }


def is_http_url(value: str | Path) -> bool:
    if isinstance(value, Path):
        return False
    parsed = urllib_parse.urlparse(value.strip())
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _is_non_public_ip(raw_ip: str) -> bool:
    addr = ipaddress.ip_address(raw_ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return not addr.is_global


def resolve_and_validate_url(url: str, *, allow_private: bool = False) -> tuple[str, int, str]:
    """Validate URL scheme/destination and return (hostname, port, pinned_ip) to defeat DNS rebinding."""
    parsed = urllib_parse.urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise SnapshotError(f"unsupported URL scheme or host (only http/https allowed): {url}")

    host = parsed.hostname.strip().lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if not allow_private:
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
            raise SnapshotError(
                f"blocked non-public host '{host}' (pass --allow-private-urls only for explicit local preview testing)"
            )

    try:
        ipaddress.ip_address(host)
        is_literal_ip = True
    except ValueError:
        is_literal_ip = False

    if is_literal_ip:
        if not allow_private and _is_non_public_ip(host):
            raise SnapshotError(
                f"blocked non-public IP '{host}' (pass --allow-private-urls only for explicit local preview testing)"
            )
        return host, port, host

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SnapshotError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise SnapshotError(f"DNS resolution returned no addresses for {host}")

    pinned_ip: str | None = None
    for entry in infos:
        ip_str = entry[4][0]
        if not allow_private and _is_non_public_ip(ip_str):
            raise SnapshotError(
                f"blocked non-public resolved address '{ip_str}' for host '{host}' "
                "(pass --allow-private-urls only for explicit local preview testing)"
            )
        if pinned_ip is None:
            pinned_ip = ip_str
    assert pinned_ip is not None
    return host, port, pinned_ip


def validate_url_destination(url: str, *, allow_private: bool = False) -> None:
    """Validate URL scheme and block loopback/private/link-local targets unless explicitly allowed."""
    resolve_and_validate_url(url, allow_private=allow_private)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int | None = None, *, pinned_ip: str, **kwargs: Any) -> None:
        super().__init__(host, port=port, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        context: ssl.SSLContext | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, context=context or ssl.create_default_context(), **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)


class _PinnedHTTPHandler(urllib_request.HTTPHandler):
    def __init__(self, pinned_ip: str) -> None:
        super().__init__()
        self._pinned_ip = pinned_ip

    def http_open(self, req: urllib_request.Request):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPConnection(host, pinned_ip=self._pinned_ip, **kw),
            req,
        )


class _PinnedHTTPSHandler(urllib_request.HTTPSHandler):
    def __init__(self, pinned_ip: str) -> None:
        super().__init__()
        self._pinned_ip = pinned_ip

    def https_open(self, req: urllib_request.Request):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPSConnection(host, pinned_ip=self._pinned_ip, **kw),
            req,
        )


class _NoAutoRedirectHandler(urllib_request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _extension_for_snapshot(final_url: str, content_type: str) -> str:
    lowered_ct = content_type.lower().split(";", 1)[0].strip()
    if lowered_ct in {"text/html", "application/xhtml+xml"}:
        return ".html"
    if lowered_ct == "text/markdown":
        return ".md"
    if lowered_ct == "text/plain":
        return ".txt"
    if lowered_ct == "application/pdf":
        return ".pdf"
    suffix = Path(urllib_parse.urlparse(final_url).path).suffix.lower()
    if suffix in {".html", ".htm", ".md", ".txt", ".pdf", ".docx", ".xml"}:
        return suffix
    return ".html"


def fetch_url_snapshot(
    url: str,
    snapshot_dir: Path,
    *,
    filename_stem: str = "page",
    timeout_seconds: float = 20.0,
    max_bytes: int = 10 * 1024 * 1024,
    allow_private: bool | None = None,
) -> SnapshotResult:
    cleaned = url.strip()
    if allow_private is None:
        allow_private = os.environ.get("RIGHTS_PRECHECK_ALLOW_PRIVATE_URLS", "").strip().lower() in {
            "1", "true", "yes"
        }

    snapshot_dir.mkdir(parents=True, exist_ok=True)
    current_url = cleaned
    fetched_at = datetime.now(timezone.utc).isoformat()
    status_code = 200
    content_type = "application/octet-stream"
    body = b""
    selected_headers: dict[str, str] = {}

    for hop in range(MAX_REDIRECTS + 1):
        _host, _port, pinned_ip = resolve_and_validate_url(current_url, allow_private=allow_private)
        req = urllib_request.Request(
            current_url,
            headers={
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,text/markdown,text/plain;q=0.9,*/*;q=0.5",
            },
            method="GET",
        )
        # Disable ambient proxies so SSRF IP pinning cannot be bypassed by HTTP_PROXY/HTTPS_PROXY
        opener = urllib_request.build_opener(
            urllib_request.ProxyHandler({}),
            _NoAutoRedirectHandler(),
            _PinnedHTTPHandler(pinned_ip),
            _PinnedHTTPSHandler(pinned_ip),
        )
        try:
            with opener.open(req, timeout=timeout_seconds) as resp:
                status_code = int(getattr(resp, "status", 200))
                content_type = resp.headers.get("Content-Type", "application/octet-stream")
                chunks: list[bytes] = []
                total = 0
                while True:
                    block = resp.read(65536)
                    if not block:
                        break
                    total += len(block)
                    if total > max_bytes:
                        raise SnapshotError(f"remote response exceeded max_bytes ({max_bytes}): {current_url}")
                    chunks.append(block)
                body = b"".join(chunks)
                selected_headers = {
                    key.lower(): resp.headers.get(key, "")
                    for key in ("Content-Type", "Last-Modified", "ETag", "Link", "X-Robots-Tag")
                    if resp.headers.get(key) is not None
                }
                break
        except urllib_error.HTTPError as exc:
            if exc.code in {301, 302, 303, 307, 308}:
                location = exc.headers.get("Location") if exc.headers else None
                if not location:
                    raise SnapshotError(f"HTTP {exc.code} redirect without Location header: {current_url}") from exc
                if hop >= MAX_REDIRECTS:
                    raise SnapshotError(f"exceeded maximum redirects ({MAX_REDIRECTS})") from exc
                current_url = urllib_parse.urljoin(current_url, location.strip())
                continue
            raise SnapshotError(f"HTTP {exc.code} fetching {current_url}: {exc.reason}") from exc
        except SnapshotError:
            raise
        except urllib_error.URLError as exc:
            raise SnapshotError(f"network error fetching {current_url}: {exc.reason}") from exc
        except TimeoutError as exc:
            raise SnapshotError(f"timeout after {timeout_seconds}s fetching {current_url}") from exc

    final_url = current_url
    ext = _extension_for_snapshot(final_url, content_type)
    target_file = snapshot_dir / f"{filename_stem}{ext}"
    target_file.write_bytes(body)
    digest = hashlib.sha256(body).hexdigest()

    result = SnapshotResult(
        requested_url=cleaned,
        final_url=final_url,
        status_code=status_code,
        content_type=content_type,
        fetched_at=fetched_at,
        file_path=target_file,
        sha256=f"sha256:{digest}",
        size=len(body),
        headers=selected_headers,
    )
    (snapshot_dir / f"{filename_stem}.snapshot.json").write_text(
        json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True, indent=2),
        encoding="utf-8",
    )
    return result
