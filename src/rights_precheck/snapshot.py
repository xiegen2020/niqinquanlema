from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from . import __version__
from .search_providers import is_valid_http_url

DEFAULT_USER_AGENT = f"rights-precheck/{__version__} (+local-evidence-precheck)"
MAX_REDIRECTS = 5
_ORIG_BUILD_OPENER = urllib_request.build_opener
_LINK_URI_RE = re.compile(r"<([^>]+)>")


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


def looks_like_http_url(value: str | Path) -> bool:
    """Detect HTTP(S) intent lexically (any string starting with http: or https:) before authority parsing."""
    if isinstance(value, Path):
        return False
    low = value.strip().lower()
    return low.startswith(("http:", "https:"))


def is_http_url(value: str | Path) -> bool:
    if isinstance(value, Path):
        return False
    return is_valid_http_url(value.strip())


def _is_non_public_ip(raw_ip: str) -> bool:
    addr = ipaddress.ip_address(raw_ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return not addr.is_global


def redact_url_for_report(url: str) -> str:
    """Strip userinfo, query string, and fragment so credentials never leak into reports, logs, or exceptions."""
    cleaned = url.strip()
    if not is_valid_http_url(cleaned):
        return "redacted_url"
    try:
        parsed = urllib_parse.urlsplit(cleaned)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            port = f":{parsed.port}" if parsed.port else ""
            path = parsed.path or "/"
            return f"{parsed.scheme}://{host}{port}{path}"
    except ValueError:
        pass
    return "redacted_url"


_redact_url_for_error = redact_url_for_report


def _extract_basic_auth_parts(url: str) -> tuple[str | None, str | None]:
    """Return (header_value 'Basic <b64>', raw_b64) if URL has userinfo, else (None, None)."""
    try:
        parsed = urllib_parse.urlsplit(url.strip())
    except ValueError:
        return None, None
    if parsed.username is None and parsed.password is None:
        return None, None
    raw_user = urllib_parse.unquote(parsed.username or "")
    raw_pass = urllib_parse.unquote(parsed.password or "")
    b64_token = base64.b64encode(f"{raw_user}:{raw_pass}".encode("utf-8")).decode("ascii")
    return f"Basic {b64_token}", b64_token


def _extract_basic_auth_header(url: str) -> str | None:
    header_val, _b64 = _extract_basic_auth_parts(url)
    return header_val


def _merge_request_secrets(url: str, long_tokens: set[str], short_tokens: set[str]) -> None:
    """Extract and merge all credential forms (raw, decoded, re-encoded, short, Basic base64) from a hop URL."""
    def _add(val: str | None) -> None:
        if not val:
            return
        if len(val) >= 3:
            long_tokens.add(val)
        else:
            short_tokens.add(val)

    def _add_variants(raw_val: str) -> None:
        if not raw_val:
            return
        _add(raw_val)
        dec = urllib_parse.unquote(raw_val)
        _add(dec)
        dec_plus = urllib_parse.unquote_plus(raw_val)
        _add(dec_plus)
        _add(urllib_parse.quote(dec, safe=""))
        _add(urllib_parse.quote(dec_plus, safe=""))
        _add(urllib_parse.quote_plus(dec_plus))

    try:
        parsed = urllib_parse.urlsplit(url.strip())
    except ValueError:
        return

    if "@" in parsed.netloc:
        raw_userinfo = parsed.netloc.rsplit("@", 1)[0]
        _add_variants(raw_userinfo)
        if ":" in raw_userinfo:
            raw_u, raw_p = raw_userinfo.split(":", 1)
            _add_variants(raw_u)
            _add_variants(raw_p)
        else:
            _add_variants(raw_userinfo)
    auth_hdr, auth_b64 = _extract_basic_auth_parts(url)
    if auth_hdr:
        _add(auth_hdr)
    if auth_b64:
        _add(auth_b64)

    if parsed.query:
        for pair in parsed.query.split("&"):
            if "=" in pair:
                _raw_k, raw_v = pair.split("=", 1)
                _add_variants(raw_v)
            elif pair:
                _add_variants(pair)


def _extract_request_secrets(url: str) -> tuple[list[str], set[str]]:
    long_tokens: set[str] = set()
    short_tokens: set[str] = set()
    _merge_request_secrets(url, long_tokens, short_tokens)
    return sorted(long_tokens, key=len, reverse=True), short_tokens


_HEX_PAIR_RE = re.compile(r"(?:%[0-9A-Fa-f]{2})+")


def _percent_decode_with_spans(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Decode %XX escapes into UTF-8 text while mapping each decoded char back to its exact [start, end) slice in text."""
    out_chars: list[str] = []
    spans: list[tuple[int, int]] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "%":
            m = _HEX_PAIR_RE.match(text, i)
            if m:
                raw_slice = m.group(0)
                start_i = m.start()
                raw_bytes = bytes(int(raw_slice[k + 1 : k + 3], 16) for k in range(0, len(raw_slice), 3))
                b_pos = 0
                b_len = len(raw_bytes)
                while b_pos < b_len:
                    # Decode valid UTF-8 sequence one codepoint at a time so spans remain byte-exact
                    lead = raw_bytes[b_pos]
                    if lead < 0x80:
                        seq_len = 1
                    elif (lead & 0xE0) == 0xC0:
                        seq_len = 2
                    elif (lead & 0xF0) == 0xE0:
                        seq_len = 3
                    elif (lead & 0xF8) == 0xF0:
                        seq_len = 4
                    else:
                        seq_len = 1
                    if b_pos + seq_len <= b_len:
                        try:
                            ch = raw_bytes[b_pos : b_pos + seq_len].decode("utf-8", errors="strict")
                            out_chars.append(ch)
                            spans.append((start_i + b_pos * 3, start_i + (b_pos + seq_len) * 3))
                            b_pos += seq_len
                            continue
                        except UnicodeDecodeError:
                            pass
                    # Invalid UTF-8 byte: preserve as latin-1 sentinel mapped to its single %XX triplet
                    out_chars.append(chr(lead))
                    spans.append((start_i + b_pos * 3, start_i + (b_pos + 1) * 3))
                    b_pos += 1
                i = m.end()
                continue
        out_chars.append(text[i])
        spans.append((i, i + 1))
        i += 1
    return "".join(out_chars), spans


def _scrub_long_secrets(
    text: str,
    long_secrets: list[str],
    *,
    replacement: str = "[REDACTED]",
    case_insensitive: bool = False,
) -> str:
    """Scrub long secrets across raw text AND percent-decoded views (handles arbitrary %XX unreserved-char escapes)."""
    if not text or not long_secrets:
        return text
    intervals: list[tuple[int, int]] = []
    decoded_text, spans = _percent_decode_with_spans(text)

    # Collect unique raw and percent-decoded secret needles (len >= 3)
    raw_needles: list[str] = []
    dec_needles: list[str] = []
    seen_raw: set[str] = set()
    seen_dec: set[str] = set()
    for sec in long_secrets:
        if len(sec) >= 3 and sec not in seen_raw:
            seen_raw.add(sec)
            raw_needles.append(sec)
        dec_sec = urllib_parse.unquote(sec)
        if len(dec_sec) >= 3 and dec_sec not in seen_dec:
            seen_dec.add(dec_sec)
            dec_needles.append(dec_sec)

    for needle in raw_needles:
        flags = re.IGNORECASE if (case_insensitive or "%" in needle) else 0
        for m in re.finditer(re.escape(needle), text, flags=flags):
            if m.end() > m.start():
                intervals.append((m.start(), m.end()))

    if decoded_text and spans:
        flags_dec = re.IGNORECASE if case_insensitive else 0
        # Search BOTH raw_needles and dec_needles in decoded_text so even double-encoded %25XX reflections are scrubbed!
        combined_dec: list[str] = list(dec_needles)
        for rn in raw_needles:
            if rn not in seen_dec:
                combined_dec.append(rn)
        for needle in combined_dec:
            n_flags = re.IGNORECASE if (case_insensitive or "%" in needle) else flags_dec
            for m in re.finditer(re.escape(needle), decoded_text, flags=n_flags):
                if m.end() > m.start():
                    orig_start = spans[m.start()][0]
                    orig_end = spans[m.end() - 1][1]
                    intervals.append((orig_start, orig_end))

    if not intervals:
        return text
    intervals.sort()
    merged: list[tuple[int, int]] = [intervals[0]]
    for st, en in intervals[1:]:
        prev_st, prev_en = merged[-1]
        if st <= prev_en:
            merged[-1] = (prev_st, max(prev_en, en))
        else:
            merged.append((st, en))

    parts: list[str] = []
    cursor = 0
    for st, en in merged:
        parts.append(text[cursor:st])
        parts.append(replacement)
        cursor = en
    parts.append(text[cursor:])
    return "".join(parts)


def _short_match(val: str, short_secrets: set[str], *, case_insensitive: bool = False) -> bool:
    if not val or not short_secrets:
        return False
    dec = urllib_parse.unquote(val)
    if case_insensitive:
        low_set = {s.lower() for s in short_secrets}
        return val.lower() in low_set or dec.lower() in low_set
    return val in short_secrets or dec in short_secrets


def _scrub_url_for_report(url: str, long_secrets: list[str], short_secrets: set[str]) -> str:
    """Redact URL credentials and scrub long & short secrets across full DNS hostnames, multi-segment paths, and path parameters."""
    redacted = redact_url_for_report(url)
    if redacted == "redacted_url":
        return redacted
    if not long_secrets and not short_secrets:
        return redacted
    try:
        parsed = urllib_parse.urlsplit(redacted)
    except ValueError:
        return "redacted_url"

    # 1. Scrub DNS hostname (first across full hostname so multi-label secrets like sample.token are caught,
    #    then per-label for short secrets; always RFC-valid "redacted" without brackets!)
    netloc = parsed.netloc
    if parsed.hostname and not netloc.startswith("["):
        try:
            ipaddress.IPv4Address(parsed.hostname)
            is_ipv4 = True
        except ValueError:
            is_ipv4 = False
        if not is_ipv4:
            port_suffix = f":{parsed.port}" if parsed.port else ""
            host_scrubbed = _scrub_long_secrets(
                parsed.hostname,
                long_secrets,
                replacement="redacted",
                case_insensitive=True,
            )
            labels = [
                "redacted" if _short_match(lbl, short_secrets, case_insensitive=True) else lbl
                for lbl in host_scrubbed.split(".")
                if lbl
            ]
            netloc = (".".join(labels) if labels else "redacted") + port_suffix

    # 2. Scrub path FIRST across full path (catches multi-segment secrets like sample/token and %XX unreserved escapes!),
    #    then per-segment & semicolon path parameters (;k=v or ;v) for short secrets
    full_path = _scrub_long_secrets(parsed.path, long_secrets, replacement="[REDACTED]")
    if short_secrets:
        new_segs: list[str] = []
        for seg in full_path.split("/"):
            if not seg:
                new_segs.append(seg)
                continue
            sub_parts = seg.split(";")
            main_seg = "[REDACTED]" if _short_match(sub_parts[0], short_secrets) else sub_parts[0]
            scrubbed_params: list[str] = [main_seg]
            for param in sub_parts[1:]:
                if "=" in param:
                    pk, pv = param.split("=", 1)
                    pk_clean = "[REDACTED]" if _short_match(pk, short_secrets) else pk
                    pv_clean = "[REDACTED]" if _short_match(pv, short_secrets) else pv
                    scrubbed_params.append(f"{pk_clean}={pv_clean}")
                else:
                    scrubbed_params.append("[REDACTED]" if _short_match(param, short_secrets) else param)
            new_segs.append(";".join(scrubbed_params))
        new_path = "/".join(new_segs)
    else:
        new_path = full_path
    return urllib_parse.urlunsplit((parsed.scheme, netloc, new_path, "", ""))


def sanitize_url_for_report(url: str) -> str:
    """Credential-aware report sanitizer for initial URLs (scrubs reflected query/userinfo secrets in path & host too)."""
    long_secrets, short_secrets = _extract_request_secrets(url)
    return _scrub_url_for_report(url, long_secrets, short_secrets)


def _split_outside_angles_and_quotes(text: str, delimiter: str, *, respect_angles: bool = True) -> list[str]:
    """RFC 8288 / RFC 9110 grammar-aware splitter: splits only on delimiter outside quoted strings (and optionally <...> URIs)."""
    parts: list[str] = []
    buf: list[str] = []
    in_angle = False
    in_quote = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quote = False
            i += 1
            continue
        if in_angle:
            buf.append(ch)
            if ch == ">":
                in_angle = False
            i += 1
            continue
        if respect_angles and ch == "<":
            in_angle = True
            buf.append(ch)
        elif ch == '"':
            in_quote = True
            buf.append(ch)
        elif ch == delimiter:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _scrub_header_param_value(raw_val: str, long_secrets: list[str], short_secrets: set[str]) -> str:
    stripped = raw_val.strip()
    quoted = len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"'
    # Unescape RFC 9110 quoted-pairs (\x -> x) BEFORE secret matching so title="Sample\Token" cannot hide SampleToken
    inner = re.sub(r"\\(.)", r"\1", stripped[1:-1]) if quoted else stripped
    cleaned = _scrub_long_secrets(inner, long_secrets)
    if short_secrets:
        if _short_match(cleaned, short_secrets):
            cleaned = "[REDACTED]"
        else:
            tokens = re.split(r"([^A-Za-z0-9%_-]+)", cleaned)
            cleaned = "".join(
                "[REDACTED]" if _short_match(tok, short_secrets) else tok
                for tok in tokens
            )
    if quoted:
        escaped = cleaned.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return cleaned


def _sanitize_header_value(header_name: str, value: str, long_secrets: list[str], short_secrets: set[str]) -> str:
    lower_name = header_name.lower()
    if lower_name == "link":
        parts: list[str] = []
        for entry in _split_outside_angles_and_quotes(value, ","):
            entry_s = entry.strip()
            if not entry_s:
                continue
            pieces = _split_outside_angles_and_quotes(entry_s, ";")
            uri_part = _LINK_URI_RE.sub(
                lambda m: f"<{_scrub_url_for_report(m.group(1), long_secrets, short_secrets)}>",
                pieces[0].strip(),
            )
            uri_part = _scrub_long_secrets(uri_part, long_secrets)
            sanitized_params: list[str] = [uri_part]
            for param in pieces[1:]:
                p_s = param.strip()
                if not p_s:
                    continue
                if "=" in p_s:
                    pk, pv = p_s.split("=", 1)
                    pk_clean = _scrub_header_param_value(pk.strip(), long_secrets, short_secrets)
                    pv_clean = _scrub_header_param_value(pv.strip(), long_secrets, short_secrets)
                    sanitized_params.append(f"{pk_clean}={pv_clean}")
                else:
                    sanitized_params.append(_scrub_header_param_value(p_s, long_secrets, short_secrets))
            parts.append("; ".join(sanitized_params))
        return ", ".join(parts)

    if lower_name == "content-type":
        # RFC 9110 media-type parameters support quoted-strings with backslash quoted-pair escapes
        pieces = _split_outside_angles_and_quotes(value, ";", respect_angles=False)
        sanitized_ct: list[str] = []
        if pieces:
            sanitized_ct.append(_scrub_header_param_value(pieces[0].strip(), long_secrets, short_secrets))
        for param in pieces[1:]:
            p_s = param.strip()
            if not p_s:
                continue
            if "=" in p_s:
                pk, pv = p_s.split("=", 1)
                pk_clean = _scrub_header_param_value(pk.strip(), long_secrets, short_secrets)
                pv_clean = _scrub_header_param_value(pv.strip(), long_secrets, short_secrets)
                sanitized_ct.append(f"{pk_clean}={pv_clean}")
            else:
                sanitized_ct.append(_scrub_header_param_value(p_s, long_secrets, short_secrets))
        return "; ".join(sanitized_ct)

    cleaned = _scrub_long_secrets(value, long_secrets)
    if short_secrets and lower_name == "etag":
        stripped = cleaned.strip()
        inner = stripped[2:].strip() if stripped.startswith("W/") else stripped
        if len(inner) >= 2 and inner[0] == '"' and inner[-1] == '"':
            if _short_match(inner[1:-1], short_secrets):
                return '"[REDACTED]"'
    return cleaned


def _origin_tuple(url: str) -> tuple[str, str, int] | None:
    if not is_valid_http_url(url.strip()):
        return None
    try:
        parsed = urllib_parse.urlsplit(url.strip())
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"} or not parsed.hostname:
            return None
        port = parsed.port or (443 if scheme == "https" else 80)
        return (scheme, parsed.hostname.strip().lower(), port)
    except ValueError:
        return None


def _build_clean_request(
    url: str,
    *,
    origin_tuple: tuple[str, str, int] | None,
    origin_basic_auth: str | None,
    headers: dict[str, str],
) -> urllib_request.Request | None:
    """Build a urllib Request with userinfo removed from authority and Basic auth restricted to originating origin."""
    cleaned = url.strip()
    if not is_valid_http_url(cleaned):
        return None
    try:
        parsed = urllib_parse.urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host_only = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    host_port = f"{host_only}:{port}" if port else host_only
    clean_url = urllib_parse.urlunsplit((parsed.scheme, host_port, parsed.path or "/", parsed.query, ""))

    req_headers = dict(headers)
    cur_origin = _origin_tuple(clean_url)
    if origin_basic_auth and origin_tuple is not None and cur_origin == origin_tuple:
        req_headers["Authorization"] = origin_basic_auth

    try:
        return urllib_request.Request(clean_url, headers=req_headers, method="GET")
    except ValueError:
        return None


def _safe_resolve_redirect(current_url: str, raw_location: str) -> str | None:
    """Safely resolve and strictly validate a redirect Location header without leaking malformed-URL errors."""
    loc = raw_location.strip()
    if not loc or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in loc):
        return None
    try:
        cur = urllib_parse.urlsplit(current_url)
        cur_host = f"[{cur.hostname}]" if cur.hostname and ":" in cur.hostname else (cur.hostname or "")
        cur_port = f":{cur.port}" if cur.port else ""
        base_clean = urllib_parse.urlunsplit((cur.scheme, f"{cur_host}{cur_port}", cur.path or "/", cur.query, ""))
        joined = urllib_parse.urljoin(base_clean, loc)
    except ValueError:
        return None
    if not is_valid_http_url(joined):
        return None
    return joined


def resolve_and_validate_url(
    url: str,
    *,
    allow_private: bool = False,
    on_network_connect: Callable[[], None] | None = None,
) -> tuple[str, int, str]:
    """Strictly validate URL authority before DNS/connect and emit fixed credential-free destination errors."""
    cleaned = url.strip()
    if not is_valid_http_url(cleaned):
        raise SnapshotError("unsupported URL scheme or host (only http/https allowed)")

    parse_failed = False
    parsed = None
    port = 80
    try:
        parsed = urllib_parse.urlsplit(cleaned)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        parse_failed = True
    if parse_failed or parsed is None or parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise SnapshotError("unsupported URL scheme or host (only http/https allowed)")

    host = parsed.hostname.strip().lower()

    if not allow_private:
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
            raise SnapshotError(
                "blocked non-public host (pass --allow-private-urls only for explicit local preview testing)"
            )

    try:
        ipaddress.ip_address(host)
        is_literal_ip = True
    except ValueError:
        is_literal_ip = False

    if is_literal_ip:
        if not allow_private and _is_non_public_ip(host):
            raise SnapshotError(
                "blocked non-public IP (pass --allow-private-urls only for explicit local preview testing)"
            )
        return host, port, host

    if on_network_connect is not None:
        on_network_connect()
    dns_failed = False
    infos = []
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        dns_failed = True
    if dns_failed:
        raise SnapshotError("DNS resolution failed")
    if not infos:
        raise SnapshotError("DNS resolution returned no addresses")

    pinned_ip: str | None = None
    for entry in infos:
        ip_str = entry[4][0]
        if not allow_private and _is_non_public_ip(ip_str):
            raise SnapshotError(
                "blocked non-public resolved address (pass --allow-private-urls only for explicit local preview testing)"
            )
        if pinned_ip is None:
            pinned_ip = ip_str
    assert pinned_ip is not None
    return host, port, pinned_ip


def validate_url_destination(url: str, *, allow_private: bool = False) -> None:
    """Validate URL scheme and block loopback/private/link-local targets unless explicitly allowed."""
    resolve_and_validate_url(url, allow_private=allow_private)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        on_connect: Callable[[], None] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, **kwargs)
        self._pinned_ip = pinned_ip
        self._on_connect = on_connect

    def connect(self) -> None:
        if self._on_connect is not None:
            self._on_connect()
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
        on_connect: Callable[[], None] | None = None,
        context: ssl.SSLContext | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, context=context or ssl.create_default_context(), **kwargs)
        self._pinned_ip = pinned_ip
        self._on_connect = on_connect

    def connect(self) -> None:
        if self._on_connect is not None:
            self._on_connect()
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)


class _PinnedHTTPHandler(urllib_request.HTTPHandler):
    def __init__(self, pinned_ip: str, on_connect: Callable[[], None] | None = None) -> None:
        super().__init__()
        self._pinned_ip = pinned_ip
        self._on_connect = on_connect

    def http_open(self, req: urllib_request.Request):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPConnection(host, pinned_ip=self._pinned_ip, on_connect=self._on_connect, **kw),
            req,
        )


class _PinnedHTTPSHandler(urllib_request.HTTPSHandler):
    def __init__(self, pinned_ip: str, on_connect: Callable[[], None] | None = None) -> None:
        super().__init__()
        self._pinned_ip = pinned_ip
        self._on_connect = on_connect

    def https_open(self, req: urllib_request.Request):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPSConnection(host, pinned_ip=self._pinned_ip, on_connect=self._on_connect, **kw),
            req,
        )


class _NoAutoRedirectHandler(urllib_request.HTTPRedirectHandler):
    def http_error_302(self, req, fp, code, msg, headers):
        raise urllib_error.HTTPError(req.full_url, code, "redirect", headers, fp)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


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
    try:
        suffix = Path(urllib_parse.urlsplit(final_url).path).suffix.lower()
    except ValueError:
        return ".html"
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
    on_network_connect: Callable[[], None] | None = None,
) -> SnapshotResult:
    cleaned = url.strip()
    if allow_private is None:
        allow_private = os.environ.get("RIGHTS_PRECHECK_ALLOW_PRIVATE_URLS", "").strip().lower() in {
            "1", "true", "yes"
        }

    long_set: set[str] = set()
    short_secrets: set[str] = set()
    _merge_request_secrets(cleaned, long_set, short_secrets)
    origin_tuple = _origin_tuple(cleaned)
    origin_basic_auth = _extract_basic_auth_header(cleaned)

    snapshot_dir.mkdir(parents=True, exist_ok=True)
    current_url = cleaned
    fetched_at = datetime.now(timezone.utc).isoformat()
    status_code = 200
    raw_content_type = "application/octet-stream"
    content_type = "application/octet-stream"
    body = b""
    selected_headers: dict[str, str] = {}
    base_headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,text/markdown,text/plain;q=0.9,*/*;q=0.5",
    }

    for hop in range(MAX_REDIRECTS + 1):
        _merge_request_secrets(current_url, long_set, short_secrets)
        long_secrets = sorted(long_set, key=len, reverse=True)
        _host, _port, pinned_ip = resolve_and_validate_url(
            current_url,
            allow_private=allow_private,
            on_network_connect=on_network_connect,
        )
        req = _build_clean_request(
            current_url,
            origin_tuple=origin_tuple,
            origin_basic_auth=origin_basic_auth,
            headers=base_headers,
        )
        if req is None:
            raise SnapshotError("unsupported URL scheme or host (only http/https allowed)")

        opener = urllib_request.build_opener(
            urllib_request.ProxyHandler({}),
            _NoAutoRedirectHandler(),
            _PinnedHTTPHandler(pinned_ip, on_connect=on_network_connect),
            _PinnedHTTPSHandler(pinned_ip, on_connect=on_network_connect),
        )
        if urllib_request.build_opener is not _ORIG_BUILD_OPENER and on_network_connect is not None:
            on_network_connect()

        err_msg: str | None = None
        next_redirect: str | None = None
        safe_label = _scrub_url_for_report(current_url, long_secrets, short_secrets)
        try:
            with opener.open(req, timeout=timeout_seconds) as resp:
                status_code = int(getattr(resp, "status", 200))
                raw_content_type = resp.headers.get("Content-Type", "application/octet-stream")
                content_type = _sanitize_header_value(
                    "Content-Type",
                    raw_content_type,
                    long_secrets,
                    short_secrets,
                )
                chunks: list[bytes] = []
                total = 0
                while True:
                    block = resp.read(65536)
                    if not block:
                        break
                    total += len(block)
                    if total > max_bytes:
                        err_msg = f"remote response exceeded max_bytes ({max_bytes}) from {safe_label}"
                        break
                    chunks.append(block)
                if err_msg is None:
                    body = b"".join(chunks)
                    selected_headers = {
                        key.lower(): _sanitize_header_value(key, resp.headers.get(key, ""), long_secrets, short_secrets)
                        for key in ("Content-Type", "Last-Modified", "ETag", "Link", "X-Robots-Tag")
                        if resp.headers.get(key) is not None
                    }
        except urllib_error.HTTPError as exc:
            if exc.code in {301, 302, 303, 307, 308}:
                location = exc.headers.get("Location") if exc.headers else None
                if not location:
                    err_msg = f"http_redirect_missing_location:{int(exc.code)} from {safe_label}"
                elif hop >= MAX_REDIRECTS:
                    err_msg = f"exceeded maximum redirects ({MAX_REDIRECTS})"
                else:
                    resolved = _safe_resolve_redirect(current_url, location)
                    if resolved is None:
                        err_msg = f"invalid_redirect:{int(exc.code)} from {safe_label}"
                    else:
                        next_redirect = resolved
            else:
                err_msg = f"http_error:{int(exc.code)} from {safe_label}"
        except http.client.HTTPException:
            err_msg = f"http_protocol_error from {safe_label}"
        except TimeoutError:
            err_msg = f"timeout after {timeout_seconds}s from {safe_label}"
        except (urllib_error.URLError, OSError):
            err_msg = f"network_error from {safe_label}"
        except ValueError:
            err_msg = f"invalid_url_or_redirect from {safe_label}"

        if err_msg is not None:
            raise SnapshotError(err_msg)
        if next_redirect is not None:
            current_url = next_redirect
            continue
        break

    long_secrets = sorted(long_set, key=len, reverse=True)
    safe_requested_url = _scrub_url_for_report(cleaned, long_secrets, short_secrets)
    safe_final_url = _scrub_url_for_report(current_url, long_secrets, short_secrets)
    # Infer snapshot extension from transport URL & raw Content-Type (output strictly restricted to 7 hardcoded allowlisted extensions)
    ext = _extension_for_snapshot(current_url, raw_content_type)
    target_file = snapshot_dir / f"{filename_stem}{ext}"
    target_file.write_bytes(body)
    digest = hashlib.sha256(body).hexdigest()

    result = SnapshotResult(
        requested_url=safe_requested_url,
        final_url=safe_final_url,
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


def fetch_json_pinned(
    url: str,
    *,
    timeout_seconds: float = 12.0,
    max_bytes: int = 1024 * 1024,
    allow_private: bool = False,
    on_network_connect: Callable[[], None] | None = None,
) -> Any:
    """Fetch JSON over DNS-pinned HTTP/HTTPS with ambient proxies disabled (SSRF-safe, secret-free errors)."""
    cleaned = url.strip()
    long_set: set[str] = set()
    short_secrets: set[str] = set()
    _merge_request_secrets(cleaned, long_set, short_secrets)
    origin_tuple = _origin_tuple(cleaned)
    origin_basic_auth = _extract_basic_auth_header(cleaned)
    base_headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "application/json,text/plain;q=0.5,*/*;q=0.1",
    }

    current_url = cleaned
    for hop in range(MAX_REDIRECTS + 1):
        _merge_request_secrets(current_url, long_set, short_secrets)
        long_secrets = sorted(long_set, key=len, reverse=True)
        _host, _port, pinned_ip = resolve_and_validate_url(
            current_url,
            allow_private=allow_private,
            on_network_connect=on_network_connect,
        )
        req = _build_clean_request(
            current_url,
            origin_tuple=origin_tuple,
            origin_basic_auth=origin_basic_auth,
            headers=base_headers,
        )
        if req is None:
            raise SnapshotError("unsupported URL scheme or host (only http/https allowed)")

        opener = urllib_request.build_opener(
            urllib_request.ProxyHandler({}),
            _NoAutoRedirectHandler(),
            _PinnedHTTPHandler(pinned_ip, on_connect=on_network_connect),
            _PinnedHTTPSHandler(pinned_ip, on_connect=on_network_connect),
        )
        if urllib_request.build_opener is not _ORIG_BUILD_OPENER and on_network_connect is not None:
            on_network_connect()

        err_msg: str | None = None
        next_redirect: str | None = None
        parsed_payload: Any = None
        has_payload = False
        safe_label = _scrub_url_for_report(current_url, long_secrets, short_secrets)
        try:
            with opener.open(req, timeout=timeout_seconds) as resp:
                chunks: list[bytes] = []
                total = 0
                while True:
                    block = resp.read(65536)
                    if not block:
                        break
                    total += len(block)
                    if total > max_bytes:
                        err_msg = f"remote JSON response exceeded max_bytes ({max_bytes}) from {safe_label}"
                        break
                    chunks.append(block)
                if err_msg is None:
                    raw_text = b"".join(chunks).decode("utf-8", errors="replace")
                    parsed_payload = json.loads(raw_text)
                    has_payload = True
        except urllib_error.HTTPError as exc:
            if exc.code in {301, 302, 303, 307, 308}:
                location = exc.headers.get("Location") if exc.headers else None
                if not location:
                    err_msg = f"http_redirect_missing_location:{int(exc.code)} from {safe_label}"
                elif hop >= MAX_REDIRECTS:
                    err_msg = f"exceeded maximum redirects ({MAX_REDIRECTS})"
                else:
                    resolved = _safe_resolve_redirect(current_url, location)
                    if resolved is None:
                        err_msg = f"invalid_redirect:{int(exc.code)} from {safe_label}"
                    else:
                        next_redirect = resolved
            else:
                err_msg = f"http_error:{int(exc.code)} from {safe_label}"
        except json.JSONDecodeError:
            err_msg = f"invalid_json from {safe_label}"
        except http.client.HTTPException:
            err_msg = f"http_protocol_error from {safe_label}"
        except TimeoutError:
            err_msg = f"timeout after {timeout_seconds}s from {safe_label}"
        except (urllib_error.URLError, OSError):
            err_msg = f"network_error from {safe_label}"
        except ValueError:
            err_msg = f"invalid_url_or_redirect from {safe_label}"

        if err_msg is not None:
            raise SnapshotError(err_msg)
        if next_redirect is not None:
            current_url = next_redirect
            continue
        if has_payload:
            return parsed_payload
    raise SnapshotError(f"exceeded maximum redirects ({MAX_REDIRECTS})")


def post_json_pinned(
    url: str,
    *,
    body: bytes,
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 20.0,
    max_bytes: int = 1024 * 1024,
    allow_private: bool = False,
    on_network_connect: Callable[[], None] | None = None,
) -> Any:
    """POST binary/JSON payload over DNS-pinned HTTP/HTTPS with redirects & proxies disabled (SSRF-safe, secret-free)."""
    cleaned = url.strip()
    long_set: set[str] = set()
    short_secrets: set[str] = set()
    _merge_request_secrets(cleaned, long_set, short_secrets)
    long_secrets = sorted(long_set, key=len, reverse=True)
    safe_label = _scrub_url_for_report(cleaned, long_secrets, short_secrets)

    _host, _port, pinned_ip = resolve_and_validate_url(
        cleaned,
        allow_private=allow_private,
        on_network_connect=on_network_connect,
    )
    req_headers: dict[str, str] = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "application/json,text/plain;q=0.5,*/*;q=0.1",
    }
    if headers:
        for k, v in headers.items():
            req_headers[str(k)] = str(v)

    origin_tuple = _origin_tuple(cleaned)
    origin_basic_auth = _extract_basic_auth_header(cleaned)
    req = _build_clean_request(
        cleaned,
        origin_tuple=origin_tuple,
        origin_basic_auth=origin_basic_auth,
        headers=req_headers,
    )
    if req is None:
        raise SnapshotError("unsupported URL scheme or host (only http/https allowed)")
    final_headers = dict(req_headers)
    auth_hdr = req.get_header("Authorization")
    if auth_hdr and "Authorization" not in final_headers:
        final_headers["Authorization"] = auth_hdr
    req = urllib_request.Request(req.full_url, data=body, headers=final_headers, method="POST")

    opener = urllib_request.build_opener(
        urllib_request.ProxyHandler({}),
        _NoAutoRedirectHandler(),
        _PinnedHTTPHandler(pinned_ip, on_connect=on_network_connect),
        _PinnedHTTPSHandler(pinned_ip, on_connect=on_network_connect),
    )
    if urllib_request.build_opener is not _ORIG_BUILD_OPENER and on_network_connect is not None:
        on_network_connect()

    err_msg: str | None = None
    parsed_payload: Any = None
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            chunks: list[bytes] = []
            total = 0
            while True:
                block = resp.read(65536)
                if not block:
                    break
                total += len(block)
                if total > max_bytes:
                    err_msg = f"remote JSON response exceeded max_bytes ({max_bytes}) from {safe_label}"
                    break
                chunks.append(block)
            if err_msg is None:
                raw_text = b"".join(chunks).decode("utf-8", errors="replace")
                parsed_payload = json.loads(raw_text)
    except urllib_error.HTTPError as exc:
        if exc.code in {301, 302, 303, 307, 308}:
            err_msg = f"redirect_error:{int(exc.code)} from {safe_label}"
        else:
            err_msg = f"http_error:{int(exc.code)} from {safe_label}"
    except json.JSONDecodeError:
        err_msg = f"invalid_json from {safe_label}"
    except http.client.HTTPException:
        err_msg = f"http_protocol_error from {safe_label}"
    except TimeoutError:
        err_msg = f"timeout after {timeout_seconds}s from {safe_label}"
    except (urllib_error.URLError, OSError):
        err_msg = f"network_error from {safe_label}"
    except ValueError:
        err_msg = f"invalid_url_or_redirect from {safe_label}"

    if err_msg is not None:
        raise SnapshotError(err_msg)
    return parsed_payload
