from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import mimetypes
import os
from pathlib import Path
import stat
from typing import Any

from .models import Asset, ErrorRecord, make_asset_id

DEFAULT_EXCLUDED_DIRS = frozenset({".git", ".hg", ".svn", "__pycache__"})

CODE_EXTENSIONS = {
    ".bat", ".c", ".cc", ".cfg", ".cjs", ".cmake", ".cpp", ".cs", ".css",
    ".cts", ".dart", ".ets", ".go", ".gradle", ".graphql", ".h", ".hpp",
    ".ini", ".java", ".js", ".json", ".json5", ".jsx", ".kt", ".less",
    ".license", ".lock", ".lua", ".m", ".mjs", ".mm", ".mts", ".php", ".pl",
    ".pm", ".proto", ".ps1", ".py", ".r", ".rb", ".rs", ".sass", ".scala",
    ".scss", ".sh", ".sql", ".svelte", ".swift", ".toml", ".ts", ".tsx",
    ".vue", ".xml", ".yaml", ".yml",
}
WEBPAGE_EXTENSIONS = {".htm", ".html", ".xhtml"}
TEXT_EXTENSIONS = {".adoc", ".asciidoc", ".md", ".rst", ".txt"}
DOCUMENT_EXTENSIONS = {
    ".doc", ".docx", ".epub", ".odt", ".pdf", ".ppt", ".pptx", ".rtf",
    ".xls", ".xlsx",
}
SUBTITLE_EXTENSIONS = {".ass", ".srt", ".ssa", ".vtt"}
FONT_EXTENSIONS = {".otc", ".otf", ".ttc", ".ttf", ".woff", ".woff2"}
IMAGE_EXTENSIONS = {
    ".avif", ".bmp", ".gif", ".heic", ".heif", ".ico", ".jpeg", ".jpg",
    ".png", ".svg", ".tif", ".tiff", ".webp",
}
AUDIO_EXTENSIONS = {
    ".aac", ".aif", ".aiff", ".flac", ".m4a", ".mp3", ".ogg", ".opus",
    ".wav", ".wma",
}
VIDEO_EXTENSIONS = {
    ".avi", ".flv", ".m4v", ".mkv", ".mov", ".mp4", ".mpeg", ".mpg",
    ".webm", ".wmv",
}
LICENSE_FILENAMES = {
    "authors", "copying", "copying.lesser", "copying.md", "copying.txt",
    "license", "license.md", "license.rst", "license.txt",
    "notice", "notice.md", "notice.txt", "patents", "reuse.toml",
    "unlicense", "unlicense.md", "unlicense.txt",
}
SPECIAL_CODE_FILENAMES = {
    "cmakelists.txt", "dockerfile", "gemfile", "justfile", "makefile",
    "procfile", "go.mod", "go.sum", "go.work", "cargo.toml", "cargo.lock",
    "podfile", "podfile.lock", "pipfile", "pipfile.lock", "composer.json",
    "composer.lock", "pom.xml", "pubspec.yaml", "oh-package.json5",
}
FALLBACK_MIME_BY_EXTENSION = {
    ".adoc": "text/asciidoc",
    ".asciidoc": "text/asciidoc",
    ".avif": "image/avif",
    ".flac": "audio/flac",
    ".htm": "text/html",
    ".html": "text/html",
    ".license": "text/plain",
    ".m4a": "audio/mp4",
    ".md": "text/markdown",
    ".mkv": "video/x-matroska",
    ".otc": "font/collection",
    ".opus": "audio/opus",
    ".rst": "text/x-rst",
    ".toml": "application/toml",
    ".ttc": "font/collection",
    ".webp": "image/webp",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".xhtml": "application/xhtml+xml",
    ".yaml": "application/yaml",
    ".yml": "application/yaml",
}
KIND_MIME_PREFIXES = {
    "image": "image/",
    "audio": "audio/",
    "video": "video/",
}


@dataclass
class InventoryItem:
    asset: Asset
    absolute_path: Path


@dataclass
class InventoryResult:
    items: list[InventoryItem] = field(default_factory=list)
    errors: list[ErrorRecord] = field(default_factory=list)
    warnings: list[dict[str, Any]] = field(default_factory=list)


def is_license_artifact(path: Path) -> bool:
    lower_name = path.name.lower()
    return (
        lower_name in LICENSE_FILENAMES
        or path.suffix.lower() == ".license"
        or lower_name.startswith(("license-", "license_", "copying.", "copying-", "notice.", "unlicense-", "unlicense_"))
        or (path.parent.name.lower() == "licenses" and path.suffix.lower() in {".txt", ".md"})
    )


def _is_asciidoc_asc_file(path: Path) -> bool:
    """Distinguish AsciiDoc `.asc` documents from ASCII-armored PGP signatures/keys."""
    if path.suffix.lower() != ".asc":
        return False
    try:
        with path.open("rb") as fh:
            head = fh.read(512)
    except OSError:
        return False
    if not head or b"\x00" in head:
        return False
    stripped = head.lstrip()
    if stripped.startswith(b"-----BEGIN PGP ") or stripped.startswith(b"-----BEGIN "):
        return False
    return True


def guess_mime(path: Path) -> str:
    extension = path.suffix.lower()
    if extension in FALLBACK_MIME_BY_EXTENSION:
        return FALLBACK_MIME_BY_EXTENSION[extension]
    if extension == ".asc" and _is_asciidoc_asc_file(path):
        return "text/asciidoc"
    if path.name.lower() == "go.mod":
        return "text/plain"
    guessed = mimetypes.guess_type(path.name)[0]
    if guessed:
        return guessed
    if is_license_artifact(path) or path.name.lower() in SPECIAL_CODE_FILENAMES:
        return "text/plain"
    return "application/octet-stream"


def kind_for(path: Path, mime: str) -> str:
    lower_name = path.name.lower()
    if is_license_artifact(path) or lower_name in SPECIAL_CODE_FILENAMES:
        return "code"
    extension = path.suffix.lower()
    if extension in SUBTITLE_EXTENSIONS:
        return "subtitle"
    if extension in FONT_EXTENSIONS:
        return "font"
    if extension in WEBPAGE_EXTENSIONS:
        return "webpage"
    if extension in DOCUMENT_EXTENSIONS:
        return "document"
    if extension in TEXT_EXTENSIONS or (extension == ".asc" and _is_asciidoc_asc_file(path)):
        return "text"
    if extension in CODE_EXTENSIONS:
        return "code"
    if extension in IMAGE_EXTENSIONS:
        return "image"
    if extension in AUDIO_EXTENSIONS:
        return "audio"
    if extension in VIDEO_EXTENSIONS:
        return "video"
    for kind, prefix in KIND_MIME_PREFIXES.items():
        if mime.startswith(prefix):
            return kind
    if mime.startswith("text/"):
        return "text"
    return "unknown"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def is_symlink_or_reparse(path: Path) -> bool:
    """Detect POSIX symlinks as well as Windows symlinks, junctions, and reparse points."""
    if path.is_symlink():
        return True
    is_junction = getattr(os.path, "isjunction", None)
    if callable(is_junction):
        try:
            if is_junction(path):
                return True
        except OSError:
            return True
    try:
        st = os.lstat(path)
        file_attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        if file_attrs and (file_attrs & reparse_flag):
            return True
    except OSError:
        return True
    return False


def is_safe_child_path(candidate: Path, root: Path) -> bool:
    """Ensure candidate is a real in-root file/dir with no symlink/junction escape or UNC path."""
    raw_str = str(candidate)
    if raw_str.startswith("\\\\") or raw_str.startswith("//"):
        return False
    if is_symlink_or_reparse(candidate):
        return False
    try:
        resolved_root = root.resolve()
        resolved_candidate = candidate.resolve()
    except OSError:
        return False
    return _is_within(resolved_candidate, resolved_root)


def _warning(code: str, message: str, path: Path | str) -> dict[str, Any]:
    return {
        "code": code,
        "message": message,
        "path": str(path),
    }


def _read_item(path: Path, relative: str, *, source_url: str | None = None) -> InventoryItem:
    size = path.stat().st_size
    content_id = "sha256:" + sha256_file(path)
    mime = guess_mime(path)
    metadata: dict[str, Any] = {}
    if is_license_artifact(path):
        metadata["license_artifact"] = True
    asset = Asset(
        asset_id=make_asset_id(relative, None, content_id),
        content_id=content_id,
        kind=kind_for(path, mime),
        path=relative,
        mime=mime,
        size=size,
        source_path=relative,
        source_url=source_url,
        metadata=metadata,
    )
    return InventoryItem(asset=asset, absolute_path=path)


def scan_inventory(
    input_path: Path,
    output_root: Path,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
    source_url: str | None = None,
) -> InventoryResult:
    result = InventoryResult()
    output_root = output_root.resolve()

    if is_symlink_or_reparse(input_path):
        result.warnings.append(_warning("symlink_skipped", "Symbolic link or reparse point was not followed", input_path))
        return result

    if input_path.is_file():
        try:
            result.items.append(_read_item(input_path, input_path.name, source_url=source_url))
        except PermissionError as exc:
            result.errors.append(ErrorRecord("permission_denied", str(exc), str(input_path)))
        except OSError as exc:
            result.errors.append(ErrorRecord("read_failed", str(exc), str(input_path), retryable=True))
        return result

    resolved_input_root = input_path.resolve()

    def on_walk_error(exc: OSError) -> None:
        code = "permission_denied" if isinstance(exc, PermissionError) else "read_failed"
        result.errors.append(ErrorRecord(code, str(exc), exc.filename, retryable=not isinstance(exc, PermissionError)))

    for directory, directory_names, file_names in os.walk(
        input_path, topdown=True, followlinks=False, onerror=on_walk_error
    ):
        current = Path(directory)
        kept_directories = []
        for name in directory_names:
            candidate = current / name
            if is_symlink_or_reparse(candidate):
                result.warnings.append(_warning("symlink_skipped", "Symbolic link or reparse point was not followed", candidate))
                continue
            if name in excluded_dirs:
                relative_dir = candidate.relative_to(input_path).as_posix()
                result.warnings.append(
                    _warning("directory_excluded", f"Excluded VCS/internal directory: {name}", relative_dir)
                )
                continue
            try:
                resolved_cand = candidate.resolve()
            except OSError:
                result.warnings.append(_warning("path_unresolvable", "Directory could not be safely resolved", candidate))
                continue
            if not _is_within(resolved_cand, resolved_input_root):
                result.warnings.append(_warning("outside_root_skipped", "Directory resolved outside scan root", candidate))
                continue
            if _is_within(resolved_cand, output_root):
                continue
            kept_directories.append(name)
        directory_names[:] = kept_directories

        for name in file_names:
            candidate = current / name
            if is_symlink_or_reparse(candidate):
                result.warnings.append(_warning("symlink_skipped", "Symbolic link or reparse point was not followed", candidate))
                continue
            try:
                resolved_cand = candidate.resolve()
            except OSError:
                result.warnings.append(_warning("path_unresolvable", "File could not be safely resolved", candidate))
                continue
            if not _is_within(resolved_cand, resolved_input_root):
                result.warnings.append(_warning("outside_root_skipped", "File resolved outside scan root", candidate))
                continue
            if _is_within(resolved_cand, output_root):
                continue
            relative = candidate.relative_to(input_path).as_posix()
            try:
                result.items.append(_read_item(candidate, relative))
            except PermissionError as exc:
                result.errors.append(ErrorRecord("permission_denied", str(exc), relative))
            except OSError as exc:
                result.errors.append(ErrorRecord("read_failed", str(exc), relative, retryable=True))

    result.items.sort(key=lambda item: item.asset.path)
    return result
