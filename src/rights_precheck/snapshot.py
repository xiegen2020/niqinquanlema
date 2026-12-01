from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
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


def validate_url_destination(url: str, *, allow_private: bool = False) -> None:
    """Validate URL scheme and block loopback/private/link-local targets unless explicitly allowed."""
    parsed = urllib_parse.urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise SnapshotError(f"unsupported URL scheme or host (only http/https allowed): {url}")
    if allow_private:
        return

    host = parsed.hostname.strip().lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise SnapshotError(
            f"blocked non-public host '{host}' (pass --allow-private-urls only for explicit local preview testing)"
        )
    try:
        if _is_non_public_ip(host):
            raise SnapshotError(
                f"blocked non-public IP '{host}' (pass --allow-private-urls only for explicit local preview testing)"
            )
        return
    except ValueError:
        pass

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SnapshotError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise SnapshotError(f"DNS resolution returned no addresses for {host}")
    for entry in infos:
        ip_str = entry[4][0]
        if _is_non_public_ip(ip_str):
            raise SnapshotError(
                f"blocked non-public resolved address '{ip_str}' for host '{host}' "
                "(pass --allow-private-urls only for explicit local preview testing)"
            )


class _SafeRedirectHandler(urllib_request.HTTPRedirectHandler):
    def __init__(self, *, allow_private: bool, max_redirects: int = MAX_REDIRECTS) -> None:
        super().__init__()
        self._allow_private = allow_private
        self._max_redirects = max_redirects
        self._hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._hops += 1
        if self._hops > self._max_redirects:
            raise SnapshotError(f"exceeded maximum redirects ({self._max_redirects})")
        resolved = urllib_parse.urljoin(req.full_url, newurl)
        validate_url_destination(resolved, allow_private=self._allow_private)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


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
    validate_url_destination(cleaned, allow_private=allow_private)

    snapshot_dir.mkdir(parents=True, exist_ok=True)
    req = urllib_request.Request(
        cleaned,
        headers={
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,text/markdown,text/plain;q=0.9,*/*;q=0.5",
        },
        method="GET",
    )
    opener = urllib_request.build_opener(_SafeRedirectHandler(allow_private=allow_private))
    fetched_at = datetime.now(timezone.utc).isoformat()
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            final_url = resp.geturl()
            validate_url_destination(final_url, allow_private=allow_private)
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
                    raise SnapshotError(f"remote response exceeded max_bytes ({max_bytes}): {final_url}")
                chunks.append(block)
            body = b"".join(chunks)
            selected_headers = {
                key.lower(): resp.headers.get(key, "")
                for key in ("Content-Type", "Last-Modified", "ETag", "Link", "X-Robots-Tag")
                if resp.headers.get(key) is not None
            }
    except SnapshotError:
        raise
    except urllib_error.HTTPError as exc:
        raise SnapshotError(f"HTTP {exc.code} fetching {cleaned}: {exc.reason}") from exc
    except urllib_error.URLError as exc:
        raise SnapshotError(f"network error fetching {cleaned}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise SnapshotError(f"timeout after {timeout_seconds}s fetching {cleaned}") from exc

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
