from __future__ import annotations

import ssl
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

MAX_SYNC_REDIRECTS = 5


_GITHUB_RELEASE_HOSTS = frozenset({
    "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
    "release-assets.githubusercontent.com", "github-releases.githubusercontent.com",
    "codeload.github.com",
})


class _HTTPSOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_SYNC_REDIRECTS

    def __init__(self, initial_host: str | None = None) -> None:
        self._initial_host = initial_host

    def redirect_request(self, req: Any, fp: Any, code: int, msg: Any, headers: Any, newurl: str) -> Any:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlparse(resolved)
        host = parsed.hostname or ""
        initial_host = self._initial_host or urllib.parse.urlparse(req.full_url).hostname
        if (
            parsed.scheme.lower() != "https"
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or not (
                host == initial_host
                or host in _GITHUB_RELEASE_HOSTS
                or host.endswith(".githubusercontent.com")
            )
        ):
            raise urllib.error.URLError(f"Blocked redirect to unsafe sync URL: {resolved}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def open_https_font_source(url: str, timeout: float) -> Any:
    parsed = urllib.parse.urlparse(url)
    if (
        not url.startswith("https://")
        or parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError(f"Refusing non-HTTPS or unsafe sync URL: {url}")

    director = urllib.request.OpenerDirector()
    director.add_handler(urllib.request.ProxyHandler())
    director.add_handler(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    director.add_handler(_HTTPSOnlyRedirectHandler(parsed.hostname))
    director.add_handler(urllib.request.HTTPErrorProcessor())
    director.add_handler(urllib.request.HTTPDefaultErrorHandler())
    director.add_handler(urllib.request.UnknownHandler())
    request = urllib.request.Request(
        url,
        headers={"User-Agent": f"rights-precheck/{__version__}"},
    )
    return director.open(request, timeout=timeout)
