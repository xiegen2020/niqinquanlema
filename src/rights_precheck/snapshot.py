from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from . import __version__

DEFAULT_USER_AGENT = f"rights-precheck/{__version__} (+local-evidence-precheck)"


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
) -> SnapshotResult:
    cleaned = url.strip()
    if not is_http_url(cleaned):
        raise SnapshotError(f"unsupported URL scheme (only http/https allowed): {url}")

    snapshot_dir.mkdir(parents=True, exist_ok=True)
    req = urllib_request.Request(
        cleaned,
        headers={
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,text/markdown,text/plain;q=0.9,*/*;q=0.5",
        },
        method="GET",
    )
    fetched_at = datetime.now(timezone.utc).isoformat()
    try:
        with urllib_request.urlopen(req, timeout=timeout_seconds) as resp:
            final_url = resp.geturl()
            if not is_http_url(final_url):
                raise SnapshotError(f"blocked redirect to non-HTTP URL: {final_url}")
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
