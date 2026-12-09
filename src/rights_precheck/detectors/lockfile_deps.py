from __future__ import annotations

import json
from pathlib import Path
import re
import tomllib
from typing import Any
import xml.etree.ElementTree as ET

from ..inventory import is_license_artifact, is_safe_child_path
from ..models import UsageContext
from .policy import classify_license_expression, evaluate_expression_usage_restrictions

MAX_LOCKFILE_BYTES = 16 * 1024 * 1024  # 16 MiB bounded read for large monorepo lockfiles
MAX_LOCKFILE_PACKAGES = 2000

LOCKFILE_FILENAMES = frozenset({
    "package-lock.json",
    "pnpm-lock.yaml",
    "cargo.lock",
    "go.sum",
    "uv.lock",
    "poetry.lock",
    "composer.lock",
    "gradle.lockfile",
    "verification-metadata.xml",
    "packages.lock.json",
    "package.resolved",
    "podfile.lock",
})

_PNPM_PKG_KEY_RE = re.compile(r"^\s{2,4}['\"]?/?(@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([0-9A-Za-z.+_-]+)(?:\([^)]*\))?['\"]?:\s*$")
_CLASSIFIER_SPDX_MAP: tuple[tuple[str, str], ...] = (
    ("apache software license", "Apache-2.0"),
    ("mit license", "MIT"),
    ("bsd license", "BSD-3-Clause"),
    ("isc license", "ISC"),
    ("mozilla public license 2.0", "MPL-2.0"),
    ("gnu affero general public license v3", "AGPL-3.0-or-later"),
    ("gnu general public license v3", "GPL-3.0-or-later"),
    ("gnu general public license v2", "GPL-2.0-or-later"),
    ("gnu lesser general public license v3", "LGPL-3.0-or-later"),
    ("gnu lesser general public license v2", "LGPL-2.1-or-later"),
    ("python software foundation license", "PSF-2.0"),
    ("unlicense", "Unlicense"),
    ("eclipse public license 2.0", "EPL-2.0"),
)


def _read_bounded_text(path: Path, limit: int = MAX_LOCKFILE_BYTES) -> str | None:
    try:
        with path.open("rb") as fh:
            raw = fh.read(limit)
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8-sig", errors="replace")
    except OSError:
        return None


def _normalize_npm_license(raw: Any) -> str | None:
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    if isinstance(raw, dict):
        t = raw.get("type") or raw.get("name")
        if isinstance(t, str) and t.strip():
            return t.strip()
    if isinstance(raw, list):
        parts = [v for item in raw if (v := _normalize_npm_license(item))]
        if parts:
            return " OR ".join(dict.fromkeys(parts))
    return None


def _guess_license_from_dir(pkg_dir: Path, input_root: Path | None) -> tuple[str | None, str | None]:
    """Inspect a local vendored/installed package directory for license files or manifests (strictly inside input_root)."""
    from .code_declarations import _guess_license_file_hint, SPDX_LICENSE_RE

    if not pkg_dir.is_dir():
        return None, None
    if input_root is not None and not is_safe_child_path(pkg_dir, input_root):
        return None, None
    try:
        for child in sorted(pkg_dir.iterdir()):
            if not child.is_file() or not is_license_artifact(child):
                continue
            text = _read_bounded_text(child, limit=256 * 1024)
            if not text:
                continue
            m = SPDX_LICENSE_RE.search(text)
            if m:
                cleaned_expr = m.group(1).strip().rstrip("*/").strip().strip("`'\",;.")
                while cleaned_expr.endswith(")") and cleaned_expr.count(")") > cleaned_expr.count("("):
                    cleaned_expr = cleaned_expr[:-1].strip(" \t`'\",;.")
                if cleaned_expr:
                    return cleaned_expr, child.name
            hint = _guess_license_file_hint(text)
            if hint:
                return hint, child.name
    except OSError:
        return None, None
    return None, None


def _versions_match(expected: str | None, installed: str | None) -> bool:
    if not expected:
        return True
    if not installed:
        return False
    return expected.strip().lstrip("vV") == installed.strip().lstrip("vV")


def _inspect_local_npm_pkg_dir(
    pkg_dir: Path,
    input_root: Path | None,
    *,
    expected_version: str | None = None,
) -> tuple[str | None, str | None]:
    if not pkg_dir.is_dir():
        return None, None
    if input_root is not None and not is_safe_child_path(pkg_dir, input_root):
        return None, None
    pkg_json = pkg_dir / "package.json"
    if pkg_json.is_file():
        raw = _read_bounded_text(pkg_json, limit=256 * 1024)
        if raw:
            try:
                data = json.loads(raw)
                if isinstance(data, dict):
                    inst_ver = str(data.get("version") or "").strip() or None
                    if not _versions_match(expected_version, inst_ver):
                        return None, None
                    lic = _normalize_npm_license(data.get("license") or data.get("licenses"))
                    if lic:
                        return lic, "local_node_modules_package_json"
            except json.JSONDecodeError:
                pass
    hint, fname = _guess_license_from_dir(pkg_dir, input_root)
    if hint:
        return hint, f"local_node_modules:{fname}"
    return None, None


def _parse_package_lock(path: Path, input_root: Path | None) -> dict[str, Any]:
    raw = _read_bounded_text(path)
    if raw is None:
        return {"ecosystem": "npm", "parse_error": "unable to read package-lock.json"}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {"ecosystem": "npm", "parse_error": str(exc)}
    if not isinstance(data, dict):
        return {"ecosystem": "npm", "parse_error": "root must be JSON object"}

    packages: list[dict[str, Any]] = []
    lock_dir = path.parent
    pkg_map = data.get("packages")
    if isinstance(pkg_map, dict) and pkg_map:
        for pkg_key, entry in pkg_map.items():
            if not pkg_key or not isinstance(entry, dict):
                continue
            if len(packages) >= MAX_LOCKFILE_PACKAGES:
                break
            # Extract package name from path like node_modules/@scope/pkg or node_modules/a/node_modules/b
            name = entry.get("name")
            if not isinstance(name, str) or not name.strip():
                parts = pkg_key.replace("\\", "/").split("node_modules/")
                name = parts[-1].strip("/") if parts else pkg_key
            version = str(entry.get("version") or "").strip() or None
            lic = _normalize_npm_license(entry.get("license") or entry.get("licenses"))
            resolved_from = "lockfile" if lic else None
            if not lic:
                lic, resolved_from = _inspect_local_npm_pkg_dir(
                    lock_dir / pkg_key, input_root, expected_version=version
                )
            packages.append({
                "name": name,
                "version": version,
                "ecosystem": "npm",
                "license": lic,
                "resolved_from": resolved_from or "unresolved",
                "dev": bool(entry.get("dev")),
            })
    elif isinstance(data.get("dependencies"), dict):
        def _walk_v1(deps: dict[str, Any]) -> None:
            for dep_name, entry in deps.items():
                if len(packages) >= MAX_LOCKFILE_PACKAGES or not isinstance(entry, dict):
                    continue
                version = str(entry.get("version") or "").strip() or None
                lic, resolved_from = _inspect_local_npm_pkg_dir(
                    lock_dir / "node_modules" / dep_name, input_root, expected_version=version
                )
                packages.append({
                    "name": dep_name,
                    "version": version,
                    "ecosystem": "npm",
                    "license": lic,
                    "resolved_from": resolved_from or "unresolved",
                    "dev": bool(entry.get("dev")),
                })
                nested = entry.get("dependencies")
                if isinstance(nested, dict):
                    _walk_v1(nested)
        _walk_v1(data["dependencies"])
    return {"ecosystem": "npm", "packages": packages}


def _parse_pnpm_lock(path: Path, input_root: Path | None) -> dict[str, Any]:
    raw = _read_bounded_text(path)
    if raw is None:
        return {"ecosystem": "pnpm", "parse_error": "unable to read pnpm-lock.yaml"}
    packages: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    in_packages = False
    lock_dir = path.parent
    truncated = False
    for line in raw.splitlines():
        if re.match(r"^[A-Za-z0-9_-]+:\s*$", line):
            in_packages = line.strip() == "packages:"
            continue
        if not in_packages:
            continue
        m = _PNPM_PKG_KEY_RE.match(line)
        if not m:
            continue
        name, version = m.group(1).strip(), m.group(2).strip()
        if (name, version) in seen:
            continue
        if len(packages) >= MAX_LOCKFILE_PACKAGES:
            truncated = True
            continue
        seen.add((name, version))
        lic, resolved_from = _inspect_local_npm_pkg_dir(
            lock_dir / "node_modules" / name, input_root, expected_version=version
        )
        if not lic and version:
            # Also check pnpm virtual store: node_modules/.pnpm/<pkg@ver>/node_modules/<pkg>
            pnpm_key = f"{name.replace('/', '+')}@{version}"
            lic, resolved_from = _inspect_local_npm_pkg_dir(
                lock_dir / "node_modules" / ".pnpm" / pnpm_key / "node_modules" / name,
                input_root,
                expected_version=version,
            )
            if lic and resolved_from:
                resolved_from = f"pnpm_store:{resolved_from}"
        packages.append({
            "name": name,
            "version": version,
            "ecosystem": "pnpm",
            "license": lic,
            "resolved_from": resolved_from or "unresolved",
        })
    return {"ecosystem": "pnpm", "packages": packages, "packages_truncated": truncated}


def _build_local_cargo_workspace_map(lock_dir: Path, input_root: Path | None) -> dict[str, tuple[str, str | None, str]]:
    """Scan local Cargo workspace member manifests inside input_root, returning crate -> (license, version, source)."""
    out: dict[str, tuple[str, str | None, str]] = {}
    root_toml = lock_dir / "Cargo.toml"
    workspace_lic: str | None = None
    workspace_ver: str | None = None
    candidate_tomls: list[Path] = []
    if root_toml.is_file() and (input_root is None or is_safe_child_path(root_toml, input_root)):
        candidate_tomls.append(root_toml)
        rtext = _read_bounded_text(root_toml, limit=256 * 1024)
        if rtext:
            try:
                rdata = tomllib.loads(rtext)
                ws_pkg = (rdata.get("workspace") or {}).get("package") or {}
                if isinstance(ws_pkg.get("license"), str) and ws_pkg["license"].strip():
                    workspace_lic = ws_pkg["license"].strip()
                if isinstance(ws_pkg.get("version"), str) and ws_pkg["version"].strip():
                    workspace_ver = ws_pkg["version"].strip()
                seen_tomls: set[Path] = {root_toml.resolve()}
                for member_pat in ((rdata.get("workspace") or {}).get("members") or []):
                    if not isinstance(member_pat, str):
                        continue
                    pat = member_pat.strip().replace("\\", "/")
                    while pat.startswith("./"):
                        pat = pat[2:]
                    pat = pat.rstrip("/")
                    if not pat or pat == ".":
                        matched_dirs = [lock_dir]
                    elif pat.startswith("/") or ".." in Path(pat).parts or (len(pat) >= 2 and pat[1] == ":"):
                        continue
                    else:
                        try:
                            matched_dirs = sorted(lock_dir.glob(pat))[:80]
                        except (IndexError, ValueError, OSError, NotImplementedError):
                            continue
                    for m_dir in matched_dirs:
                        mtoml = m_dir / "Cargo.toml"
                        if mtoml.is_file() and (input_root is None or is_safe_child_path(mtoml, input_root)):
                            resolved_m = mtoml.resolve()
                            if resolved_m not in seen_tomls:
                                seen_tomls.add(resolved_m)
                                candidate_tomls.append(mtoml)
            except tomllib.TOMLDecodeError:
                pass
    for ctoml in candidate_tomls:
        ctext = _read_bounded_text(ctoml, limit=256 * 1024)
        if not ctext:
            continue
        try:
            cdata = tomllib.loads(ctext)
        except tomllib.TOMLDecodeError:
            continue
        cpkg = cdata.get("package") or {}
        cname = str(cpkg.get("name") or "").strip()
        if not cname:
            continue
        raw_ver = cpkg.get("version")
        cver = (
            workspace_ver
            if isinstance(raw_ver, dict) and raw_ver.get("workspace") is True
            else (str(raw_ver).strip() if isinstance(raw_ver, str) and raw_ver.strip() else None)
        )
        raw_lic = cpkg.get("license")
        clic = (
            workspace_lic
            if isinstance(raw_lic, dict) and raw_lic.get("workspace") is True
            else (str(raw_lic).strip() if isinstance(raw_lic, str) and raw_lic.strip() else None)
        )
        if clic:
            out[cname] = (clic, cver, "local_workspace_cargo_toml")
    return out


def _parse_cargo_lock(path: Path, input_root: Path | None) -> dict[str, Any]:
    raw = _read_bounded_text(path)
    if raw is None:
        return {"ecosystem": "cargo", "parse_error": "unable to read Cargo.lock"}
    try:
        data = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        return {"ecosystem": "cargo", "parse_error": str(exc)}
    packages: list[dict[str, Any]] = []
    vendor_root = path.parent / "vendor"
    ws_crates = _build_local_cargo_workspace_map(path.parent, input_root)
    raw_pkgs = data.get("package") or []
    truncated = False
    for pkg in raw_pkgs:
        if not isinstance(pkg, dict):
            continue
        if len(packages) >= MAX_LOCKFILE_PACKAGES:
            truncated = True
            break
        name = str(pkg.get("name") or "").strip()
        version = str(pkg.get("version") or "").strip() or None
        if not name:
            continue
        lic: str | None = None
        resolved_from: str | None = None
        if name in ws_crates and _versions_match(version, ws_crates[name][1]):
            lic, _, resolved_from = ws_crates[name]
        for cand_dir in (() if lic else (vendor_root / f"{name}-{version}" if version else vendor_root / name, vendor_root / name)):
            if not cand_dir.is_dir():
                continue
            if input_root is not None and not is_safe_child_path(cand_dir, input_root):
                continue
            version_ok = True
            ctoml = cand_dir / "Cargo.toml"
            if ctoml.is_file():
                ctext = _read_bounded_text(ctoml, limit=256 * 1024)
                if ctext:
                    try:
                        cdata = tomllib.loads(ctext)
                        c_pkg = cdata.get("package") or {}
                        inst_ver = str(c_pkg.get("version") or "").strip() or None
                        if not _versions_match(version, inst_ver):
                            version_ok = False
                            continue
                        c_lic = c_pkg.get("license")
                        if isinstance(c_lic, str) and c_lic.strip():
                            lic = c_lic.strip()
                            resolved_from = "local_vendor_cargo_toml"
                    except tomllib.TOMLDecodeError:
                        pass
            if version_ok and not lic:
                lic, fname = _guess_license_from_dir(cand_dir, input_root)
                if lic:
                    resolved_from = f"local_vendor:{fname}"
            if lic:
                break
        packages.append({
            "name": name,
            "version": version,
            "ecosystem": "cargo",
            "license": lic,
            "resolved_from": resolved_from or "unresolved",
        })
    return {"ecosystem": "cargo", "packages": packages, "packages_truncated": truncated}


def _parse_sibling_go_mod_requires(go_mod_path: Path, input_root: Path | None) -> dict[tuple[str, str], str] | None:
    """Parse sibling go.mod active require entries -> (module, version) -> selected_direct | selected_indirect."""
    if not go_mod_path.is_file():
        return None
    if input_root is not None and not is_safe_child_path(go_mod_path, input_root):
        return None
    raw = _read_bounded_text(go_mod_path, limit=512 * 1024)
    if raw is None:
        return None
    selected: dict[tuple[str, str], str] = {}
    in_req_block = False
    for raw_line in raw.splitlines():
        is_indirect = "// indirect" in raw_line
        code_part = raw_line.split("//", 1)[0].strip()
        if not code_part:
            continue
        if code_part.startswith("require ("):
            in_req_block = True
            continue
        if in_req_block and code_part == ")":
            in_req_block = False
            continue
        if in_req_block:
            parts = code_part.split()
            if len(parts) >= 2:
                selected[(parts[0], parts[1])] = "selected_indirect" if is_indirect else "selected_direct"
        elif code_part.startswith("require "):
            parts = code_part[len("require "):].strip().split()
            if len(parts) >= 2:
                selected[(parts[0], parts[1])] = "selected_indirect" if is_indirect else "selected_direct"
    return selected


def _parse_go_vendor_modules_txt(vendor_root: Path, input_root: Path | None) -> dict[str, str]:
    """Parse vendor/modules.txt `# <module> <version>` headers to bind vendored licenses to exact versions."""
    mod_txt = vendor_root / "modules.txt"
    if not mod_txt.is_file():
        return {}
    if input_root is not None and not is_safe_child_path(mod_txt, input_root):
        return {}
    raw = _read_bounded_text(mod_txt, limit=512 * 1024)
    if not raw:
        return {}
    out: dict[str, str] = {}
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith("# "):
            parts = s[2:].strip().split()
            if len(parts) >= 2 and not parts[1].startswith("=>"):
                out[parts[0]] = parts[1]
    return out


def _parse_go_sum(path: Path, input_root: Path | None) -> dict[str, Any]:
    raw = _read_bounded_text(path)
    if raw is None:
        return {"ecosystem": "go", "parse_error": "unable to read go.sum"}
    selected_map = _parse_sibling_go_mod_requires(path.parent / "go.mod", input_root)
    go_mod_reconciled = selected_map is not None
    vendor_root = path.parent / "vendor"
    vendored_versions = _parse_go_vendor_modules_txt(vendor_root, input_root)

    raw_rows: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    versions_per_mod: dict[str, set[str]] = {}
    truncated = False
    for line in raw.splitlines():
        parts = line.strip().split()
        if len(parts) < 3:
            continue
        mod_path = parts[0]
        version = parts[1].removesuffix("/go.mod")
        if (mod_path, version) in seen:
            continue
        if len(raw_rows) >= MAX_LOCKFILE_PACKAGES:
            truncated = True
            continue
        seen.add((mod_path, version))
        raw_rows.append((mod_path, version))
        versions_per_mod.setdefault(mod_path, set()).add(version)

    packages: list[dict[str, Any]] = []
    selected_direct = 0
    selected_indirect = 0
    checksum_only = 0
    for mod_path, version in raw_rows:
        if selected_map is not None:
            entry_kind = selected_map.get((mod_path, version), "checksum_only_historical")
            if entry_kind == "selected_direct":
                selected_direct += 1
            elif entry_kind == "selected_indirect":
                selected_indirect += 1
            else:
                checksum_only += 1
        else:
            entry_kind = "checksum_candidate"

        # Bind vendor/<module> licenses strictly to selected/version-matched entries (never attribute current vendor to historical go.sum rows!)
        allow_vendor = False
        if entry_kind in {"selected_direct", "selected_indirect"}:
            allow_vendor = (not vendored_versions) or _versions_match(version, vendored_versions.get(mod_path))
        elif entry_kind == "checksum_candidate":
            if vendored_versions:
                allow_vendor = _versions_match(version, vendored_versions.get(mod_path))
            else:
                allow_vendor = len(versions_per_mod.get(mod_path, set())) == 1

        if allow_vendor:
            lic, fname = _guess_license_from_dir(vendor_root / mod_path, input_root)
        else:
            lic, fname = None, None
        packages.append({
            "name": mod_path,
            "version": version,
            "ecosystem": "go",
            "entry_kind": entry_kind,
            "license": lic,
            "resolved_from": f"local_vendor:{fname}" if lic else "unresolved",
        })
    return {
        "ecosystem": "go",
        "packages": packages,
        "packages_truncated": truncated,
        "go_mod_reconciled": go_mod_reconciled,
        "selected_direct_count": selected_direct,
        "selected_indirect_count": selected_indirect,
        "checksum_only_count": checksum_only,
    }


def _build_local_python_venv_license_map(lock_dir: Path, input_root: Path | None) -> dict[str, list[tuple[str, str, str | None]]]:
    """Scan local project .venv/venv dist-info METADATA strictly inside input_root, returning name -> list of (license, source, version)."""
    out: dict[str, list[tuple[str, str, str | None]]] = {}
    for venv_name in (".venv", "venv"):
        venv_dir = lock_dir / venv_name
        if not venv_dir.is_dir():
            continue
        if input_root is not None and not is_safe_child_path(venv_dir, input_root):
            continue
        site_dirs = list(venv_dir.glob("Lib/site-packages")) + list(venv_dir.glob("lib/python*/site-packages"))
        for sp in site_dirs:
            if not sp.is_dir():
                continue
            for dist_info in sorted(sp.glob("*.dist-info")):
                meta_file = dist_info / "METADATA"
                if not meta_file.is_file():
                    continue
                text = _read_bounded_text(meta_file, limit=128 * 1024)
                if not text:
                    continue
                pkg_name: str | None = None
                pkg_ver: str | None = None
                lic_expr: str | None = None
                lic_plain: str | None = None
                classifiers: list[str] = []
                for line in text.splitlines():
                    if not line.strip():
                        break
                    low = line.lower()
                    if low.startswith("name:"):
                        pkg_name = line.split(":", 1)[1].strip().lower().replace("_", "-")
                    elif low.startswith("version:"):
                        pkg_ver = line.split(":", 1)[1].strip() or None
                    elif low.startswith("license-expression:"):
                        val = line.split(":", 1)[1].strip()
                        if val:
                            lic_expr = val
                    elif low.startswith("license:"):
                        val = line.split(":", 1)[1].strip()
                        if val and val.upper() != "UNKNOWN" and len(val) <= 120:
                            lic_plain = val
                    elif low.startswith("classifier:") and "license ::" in low:
                        classifiers.append(low)
                if not pkg_name:
                    continue
                resolved = lic_expr or lic_plain
                if not resolved and classifiers:
                    joined_cls = "\n".join(classifiers)
                    for needle, spdx in _CLASSIFIER_SPDX_MAP:
                        if needle in joined_cls:
                            resolved = spdx
                            break
                if resolved:
                    out.setdefault(pkg_name, []).append((resolved, f"local_venv:{dist_info.name}", pkg_ver))
    return out


def _parse_python_toml_lock(path: Path, ecosystem: str, input_root: Path | None) -> dict[str, Any]:
    raw = _read_bounded_text(path)
    if raw is None:
        return {"ecosystem": ecosystem, "parse_error": f"unable to read {path.name}"}
    try:
        data = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        return {"ecosystem": ecosystem, "parse_error": str(exc)}
    venv_map = _build_local_python_venv_license_map(path.parent, input_root)
    packages: list[dict[str, Any]] = []
    truncated = False
    for pkg in (data.get("package") or []):
        if not isinstance(pkg, dict):
            continue
        if len(packages) >= MAX_LOCKFILE_PACKAGES:
            truncated = True
            break
        name = str(pkg.get("name") or "").strip()
        version = str(pkg.get("version") or "").strip() or None
        if not name:
            continue
        norm_key = name.lower().replace("_", "-")
        hits = venv_map.get(norm_key) or []
        matched_hit = next((h for h in hits if _versions_match(version, h[2])), None)
        if matched_hit is not None:
            lic, resolved_from = matched_hit[0], matched_hit[1]
        else:
            lic, resolved_from = None, "unresolved"
        packages.append({
            "name": name,
            "version": version,
            "ecosystem": ecosystem,
            "license": lic,
            "resolved_from": resolved_from,
        })
    return {"ecosystem": ecosystem, "packages": packages, "packages_truncated": truncated}


def _parse_composer_lock(path: Path) -> dict[str, Any]:
    raw = _read_bounded_text(path)
    if raw is None:
        return {"ecosystem": "composer", "parse_error": "unable to read composer.lock"}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {"ecosystem": "composer", "parse_error": str(exc)}
    if not isinstance(data, dict):
        return {"ecosystem": "composer", "parse_error": "root must be JSON object"}
    packages: list[dict[str, Any]] = []
    for group_key, is_dev in (("packages", False), ("packages-dev", True)):
        for pkg in (data.get(group_key) or []):
            if not isinstance(pkg, dict) or len(packages) >= MAX_LOCKFILE_PACKAGES:
                continue
            name = str(pkg.get("name") or "").strip()
            if not name:
                continue
            version = str(pkg.get("version") or "").strip() or None
            lic = _normalize_npm_license(pkg.get("license"))
            packages.append({
                "name": name,
                "version": version,
                "ecosystem": "composer",
                "license": lic,
                "resolved_from": "lockfile" if lic else "unresolved",
                "dev": is_dev,
            })
    return {"ecosystem": "composer", "packages": packages}


def _normalize_pom_or_nuspec_license(raw: str | None) -> str | None:
    if not raw or not raw.strip():
        return None
    s = raw.strip()
    low = s.lower()
    if "apache" in low and ("2.0" in low or "version 2" in low):
        return "Apache-2.0"
    if "mit license" in low or low == "mit" or "opensource.org/licenses/mit" in low:
        return "MIT"
    if "bsd" in low and ("3-clause" in low or "new bsd" in low or "revised bsd" in low or "bsd-3" in low):
        return "BSD-3-Clause"
    if "bsd" in low and ("2-clause" in low or "simplified" in low or "bsd-2" in low):
        return "BSD-2-Clause"
    if ("agpl" in low or "affero" in low) and "3" in low:
        return "AGPL-3.0-only"
    if ("lgpl" in low or "lesser general public" in low or "library general public" in low) and "2.1" in low:
        return "LGPL-2.1-only"
    if ("lgpl" in low or "lesser general public" in low or "library general public" in low) and "3" in low:
        return "LGPL-3.0-only"
    if ("lgpl" in low or "lesser general public" in low or "library general public" in low) and "2" in low:
        return "LGPL-2.0-only"
    if ("gpl" in low or "general public license" in low) and "3" in low:
        return "GPL-3.0-only"
    if ("gpl" in low or "general public license" in low) and "2" in low:
        return "GPL-2.0-only"
    if ("epl" in low or "eclipse public license" in low) and ("2.0" in low or "v2" in low):
        return "EPL-2.0"
    if ("epl" in low or "eclipse public license" in low) and ("1.0" in low or "v1" in low):
        return "EPL-1.0"
    if ("mpl" in low or "mozilla public license" in low) and ("2.0" in low or "v2" in low):
        return "MPL-2.0"
    if ("cddl" in low or "common development and distribution" in low) and "1.1" in low:
        return "CDDL-1.1"
    if ("cddl" in low or "common development and distribution" in low) and "1.0" in low:
        return "CDDL-1.0"
    if "business source license" in low or "busl" in low:
        return "BUSL-1.1"
    if "server side public license" in low or "sspl" in low:
        return "SSPL-1.0"
    if "isc" in low:
        return "ISC"
    if "unlicense" in low:
        return "Unlicense"
    return s


def _lookup_local_maven_pom_license(
    lock_dir: Path,
    group_id: str,
    artifact_id: str,
    version: str,
    input_root: Path | None,
) -> tuple[str | None, str | None]:
    """Check strictly workspace-local vendor/maven or .m2/repository POM for license declarations."""
    rel_group = Path(*group_id.split("."))
    for base in (lock_dir / "vendor" / "maven", lock_dir / ".m2" / "repository", lock_dir / "maven-repo"):
        pom = base / rel_group / artifact_id / version / f"{artifact_id}-{version}.pom"
        if not pom.is_file():
            continue
        if input_root is not None and not is_safe_child_path(pom, input_root):
            continue
        raw = _read_bounded_text(pom, limit=256 * 1024)
        if not raw:
            continue
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            continue
        lics: list[str] = []
        for elem in root.iter():
            if elem.tag.rsplit("}", 1)[-1] == "license":
                name_el = next((c for c in elem if c.tag.rsplit("}", 1)[-1] == "name"), None)
                url_el = next((c for c in elem if c.tag.rsplit("}", 1)[-1] == "url"), None)
                val = _normalize_pom_or_nuspec_license((name_el.text if name_el is not None else None) or (url_el.text if url_el is not None else None))
                if val and val not in lics:
                    lics.append(val)
        if lics:
            return " OR ".join(lics), f"local_maven_pom:{pom.name}"
    return None, None


def _parse_gradle_lockfile(path: Path, input_root: Path | None) -> dict[str, Any]:
    raw = _read_bounded_text(path)
    if raw is None:
        return {"ecosystem": "gradle", "parse_error": "unable to read gradle.lockfile"}
    packages: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    truncated = False
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("empty="):
            continue
        coord_part, _sep, cfg_part = s.partition("=")
        parts = coord_part.strip().split(":")
        if len(parts) < 3:
            continue
        group_id, artifact_id, version = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if not group_id or not artifact_id or not version:
            continue
        name = f"{group_id}:{artifact_id}"
        if (name, version) in seen:
            continue
        if len(packages) >= MAX_LOCKFILE_PACKAGES:
            truncated = True
            continue
        seen.add((name, version))
        cfgs = [c.strip() for c in cfg_part.split(",") if c.strip()]
        is_dev = bool(cfgs) and all("test" in c.lower() for c in cfgs)
        lic, resolved_from = _lookup_local_maven_pom_license(path.parent, group_id, artifact_id, version, input_root)
        packages.append({
            "name": name,
            "version": version,
            "ecosystem": "gradle",
            "license": lic,
            "resolved_from": resolved_from or "unresolved",
            "dev": is_dev,
        })
    return {"ecosystem": "gradle", "packages": packages, "packages_truncated": truncated}


def _parse_gradle_verification_metadata(path: Path, input_root: Path | None) -> dict[str, Any]:
    raw = _read_bounded_text(path)
    if raw is None:
        return {"ecosystem": "gradle", "parse_error": "unable to read verification-metadata.xml"}
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        return {"ecosystem": "gradle", "parse_error": f"invalid XML: {exc}"}
    packages: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    truncated = False
    for elem in root.iter():
        if elem.tag.rsplit("}", 1)[-1] != "component":
            continue
        group_id = (elem.attrib.get("group") or "").strip()
        artifact_id = (elem.attrib.get("name") or "").strip()
        version = (elem.attrib.get("version") or "").strip()
        if not group_id or not artifact_id or not version:
            continue
        name = f"{group_id}:{artifact_id}"
        if (name, version) in seen:
            continue
        if len(packages) >= MAX_LOCKFILE_PACKAGES:
            truncated = True
            continue
        seen.add((name, version))
        lic, resolved_from = _lookup_local_maven_pom_license(path.parent.parent, group_id, artifact_id, version, input_root)
        packages.append({
            "name": name,
            "version": version,
            "ecosystem": "gradle",
            "license": lic,
            "resolved_from": resolved_from or "unresolved",
        })
    return {"ecosystem": "gradle", "packages": packages, "packages_truncated": truncated}


def _lookup_local_nuget_license(lock_dir: Path, pkg_name: str, version: str | None, input_root: Path | None) -> tuple[str | None, str | None]:
    """Inspect strictly workspace-local NuGet packages/ cache (.nuspec + LICENSE) for exact version."""
    if not version:
        return None, None
    low_name = pkg_name.lower()
    cand_dirs = [
        lock_dir / "packages" / low_name / version.lower(),
        lock_dir / "packages" / f"{pkg_name}.{version}",
        lock_dir / ".nuget" / "packages" / low_name / version.lower(),
    ]
    for pdir in cand_dirs:
        if not pdir.is_dir():
            continue
        if input_root is not None and not is_safe_child_path(pdir, input_root):
            continue
        for nuspec in sorted(pdir.glob("*.nuspec")):
            raw = _read_bounded_text(nuspec, limit=256 * 1024)
            if not raw:
                continue
            try:
                root = ET.fromstring(raw)
            except ET.ParseError:
                continue
            for elem in root.iter():
                local = elem.tag.rsplit("}", 1)[-1].lower()
                if local == "license" and elem.attrib.get("type", "").lower() == "expression" and (elem.text or "").strip():
                    return elem.text.strip(), f"local_nuget:{nuspec.name}"
                if local == "licenseurl" and (elem.text or "").strip():
                    norm = _normalize_pom_or_nuspec_license(elem.text)
                    if norm:
                        return norm, f"local_nuget:{nuspec.name}"
        hint, fname = _guess_license_from_dir(pdir, input_root)
        if hint:
            return hint, f"local_nuget:{fname}"
    return None, None


def _parse_nuget_packages_lock(path: Path, input_root: Path | None) -> dict[str, Any]:
    raw = _read_bounded_text(path)
    if raw is None:
        return {"ecosystem": "nuget", "parse_error": "unable to read packages.lock.json"}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {"ecosystem": "nuget", "parse_error": str(exc)}
    if not isinstance(data, dict):
        return {"ecosystem": "nuget", "parse_error": "root must be JSON object"}
    deps_by_tfm = data.get("dependencies")
    if not isinstance(deps_by_tfm, dict):
        return {"ecosystem": "nuget", "packages": []}
    packages: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    truncated = False
    for tfm_deps in deps_by_tfm.values():
        if not isinstance(tfm_deps, dict):
            continue
        for pkg_name, entry in tfm_deps.items():
            if not isinstance(entry, dict):
                continue
            dep_type = str(entry.get("type") or "").strip().lower()
            if dep_type == "project":
                continue
            version = str(entry.get("resolved") or entry.get("requested") or "").strip() or None
            key = (pkg_name.lower(), version or "")
            if key in seen:
                continue
            if len(packages) >= MAX_LOCKFILE_PACKAGES:
                truncated = True
                continue
            seen.add(key)
            lic, resolved_from = _lookup_local_nuget_license(path.parent, pkg_name, version, input_root)
            packages.append({
                "name": pkg_name,
                "version": version,
                "ecosystem": "nuget",
                "license": lic,
                "resolved_from": resolved_from or "unresolved",
            })
    return {"ecosystem": "nuget", "packages": packages, "packages_truncated": truncated}


def _parse_swift_package_resolved(path: Path, input_root: Path | None) -> dict[str, Any]:
    raw = _read_bounded_text(path)
    if raw is None:
        return {"ecosystem": "swift", "parse_error": "unable to read Package.resolved"}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {"ecosystem": "swift", "parse_error": str(exc)}
    if not isinstance(data, dict):
        return {"ecosystem": "swift", "parse_error": "root must be JSON object"}
    pins = data.get("pins")
    if not isinstance(pins, list) and isinstance(data.get("object"), dict):
        pins = data["object"].get("pins")
    if not isinstance(pins, list):
        return {"ecosystem": "swift", "packages": []}
    packages: list[dict[str, Any]] = []
    truncated = False
    for pin in pins:
        if not isinstance(pin, dict):
            continue
        if len(packages) >= MAX_LOCKFILE_PACKAGES:
            truncated = True
            break
        identity = str(pin.get("identity") or pin.get("package") or "").strip()
        if not identity:
            continue
        state = pin.get("state") if isinstance(pin.get("state"), dict) else {}
        version = str(state.get("version") or state.get("revision") or "").strip() or None
        lic: str | None = None
        resolved_from = "unresolved"
        for base in (path.parent / ".build" / "checkouts", path.parent / "Packages"):
            for cand_name in (identity, identity.lower()):
                hint, fname = _guess_license_from_dir(base / cand_name, input_root)
                if hint:
                    lic = hint
                    resolved_from = f"local_swift_checkout:{fname}"
                    break
            if lic:
                break
        packages.append({
            "name": identity,
            "version": version,
            "ecosystem": "swift",
            "license": lic,
            "resolved_from": resolved_from,
        })
    return {"ecosystem": "swift", "packages": packages, "packages_truncated": truncated}


_PODFILE_LOCK_POD_RE = re.compile(r"^\s{2}-\s+['\"]?([^'\"(\s]+)(?:\s+\(([^)]+)\))?['\"]?\s*:?\s*$")


def _lookup_local_pod_license(lock_dir: Path, pod_name: str, input_root: Path | None) -> tuple[str | None, str | None]:
    root_pod = pod_name.split("/", 1)[0].strip()
    pods_dir = lock_dir / "Pods"
    if not pods_dir.is_dir():
        return None, None
    if input_root is not None and not is_safe_child_path(pods_dir, input_root):
        return None, None
    podspec = pods_dir / "Local Podspecs" / f"{root_pod}.podspec.json"
    if podspec.is_file() and (input_root is None or is_safe_child_path(podspec, input_root)):
        raw = _read_bounded_text(podspec, limit=256 * 1024)
        if raw:
            try:
                ps = json.loads(raw)
                if isinstance(ps, dict):
                    lic = _normalize_npm_license(ps.get("license"))
                    if lic:
                        return lic, f"local_podspec:{podspec.name}"
            except json.JSONDecodeError:
                pass
    hint, fname = _guess_license_from_dir(pods_dir / root_pod, input_root)
    if hint:
        return hint, f"local_pods:{fname}"
    return None, None


def _parse_podfile_lock(path: Path, input_root: Path | None) -> dict[str, Any]:
    raw = _read_bounded_text(path)
    if raw is None:
        return {"ecosystem": "cocoapods", "parse_error": "unable to read Podfile.lock"}
    packages: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    in_pods = False
    truncated = False
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            in_pods = line.strip() == "PODS:"
            continue
        if not in_pods:
            continue
        m = _PODFILE_LOCK_POD_RE.match(line)
        if not m:
            continue
        pod_name = m.group(1).strip()
        version = (m.group(2) or "").strip() or None
        key = (pod_name.lower(), version or "")
        if key in seen:
            continue
        if len(packages) >= MAX_LOCKFILE_PACKAGES:
            truncated = True
            continue
        seen.add(key)
        lic, resolved_from = _lookup_local_pod_license(path.parent, pod_name, input_root)
        packages.append({
            "name": pod_name,
            "version": version,
            "ecosystem": "cocoapods",
            "license": lic,
            "resolved_from": resolved_from or "unresolved",
        })
    return {"ecosystem": "cocoapods", "packages": packages, "packages_truncated": truncated}


def inspect_lockfile(path: Path, input_root: Path | None = None) -> dict[str, Any]:
    """Offline transitive dependency parser for npm/pnpm/Cargo/Go/uv/Poetry/Composer/Gradle/NuGet/Swift/CocoaPods lockfiles."""
    lower_name = path.name.lower()
    if lower_name == "package-lock.json":
        parsed = _parse_package_lock(path, input_root)
    elif lower_name == "pnpm-lock.yaml":
        parsed = _parse_pnpm_lock(path, input_root)
    elif lower_name == "cargo.lock":
        parsed = _parse_cargo_lock(path, input_root)
    elif lower_name == "go.sum":
        parsed = _parse_go_sum(path, input_root)
    elif lower_name in {"uv.lock", "poetry.lock"}:
        parsed = _parse_python_toml_lock(path, "uv" if lower_name == "uv.lock" else "poetry", input_root)
    elif lower_name == "composer.lock":
        parsed = _parse_composer_lock(path)
    elif lower_name == "gradle.lockfile":
        parsed = _parse_gradle_lockfile(path, input_root)
    elif lower_name == "verification-metadata.xml":
        parsed = _parse_gradle_verification_metadata(path, input_root)
    elif lower_name == "packages.lock.json":
        parsed = _parse_nuget_packages_lock(path, input_root)
    elif lower_name == "package.resolved":
        parsed = _parse_swift_package_resolved(path, input_root)
    elif lower_name == "podfile.lock":
        parsed = _parse_podfile_lock(path, input_root)
    else:
        return {}

    if "parse_error" in parsed:
        return parsed

    packages: list[dict[str, Any]] = parsed.get("packages") or []
    license_dist: dict[str, int] = {}
    high_risk_pkgs: list[dict[str, Any]] = []
    copyleft_pkgs: list[dict[str, Any]] = []
    unresolved_pkgs: list[str] = []
    resolved_count = 0

    for pkg in packages:
        lic = pkg.get("license")
        cat = classify_license_expression(lic) if lic else "missing"
        pkg["license_category"] = cat
        if lic:
            resolved_count += 1
            license_dist[lic] = license_dist.get(lic, 0) + 1
            if cat in {"non_commercial", "proprietary", "source_available"}:
                high_risk_pkgs.append({
                    "name": pkg["name"],
                    "version": pkg.get("version"),
                    "license": lic,
                    "category": cat,
                    "resolved_from": pkg.get("resolved_from"),
                })
            elif cat in {"strong_copyleft", "weak_copyleft", "no_derivatives"}:
                copyleft_pkgs.append({
                    "name": pkg["name"],
                    "version": pkg.get("version"),
                    "license": lic,
                    "category": cat,
                    "resolved_from": pkg.get("resolved_from"),
                })
        else:
            unresolved_pkgs.append(f"{pkg['name']}@{pkg['version']}" if pkg.get("version") else pkg["name"])

    out_summary: dict[str, Any] = {
        "ecosystem": parsed.get("ecosystem"),
        "total_packages": len(packages),
        "resolved_license_count": resolved_count,
        "unresolved_license_count": len(unresolved_pkgs),
        "license_distribution": dict(sorted(license_dist.items())),
        "high_risk_packages": high_risk_pkgs[:100],
        "copyleft_packages": copyleft_pkgs[:100],
        "unresolved_sample": unresolved_pkgs[:50],
        "packages": packages,
        "packages_truncated": bool(parsed.get("packages_truncated")),
        "max_packages_limit": MAX_LOCKFILE_PACKAGES,
    }
    for extra_k in ("go_mod_reconciled", "selected_direct_count", "selected_indirect_count", "checksum_only_count"):
        if extra_k in parsed:
            out_summary[extra_k] = parsed[extra_k]
    return out_summary


def evaluate_lockfile_finding(template: dict[str, Any], usage: UsageContext) -> dict[str, Any]:
    """Context-aware policy evaluation for lockfile transitive dependency findings."""
    updated = dict(template)
    ev = dict(updated.get("evidence") or {})
    eco = str(ev.get("ecosystem") or "").lower()
    total = int(ev.get("total_packages") or 0)
    resolved = int(ev.get("resolved_license_count") or 0)
    unresolved = int(ev.get("unresolved_license_count") or 0)
    packages = [p for p in (ev.get("packages") or []) if isinstance(p, dict)]
    high_risk = list(ev.get("high_risk_packages") or [])
    copyleft = list(ev.get("copyleft_packages") or [])
    restricted_use = usage.commercial_use == "yes" or usage.distribution in {"public", "distribution"}

    conditions: list[str] = []
    missing: list[str] = []
    recs: list[str] = []

    # Per-package joint NC/ND evaluation using the shared SPDX AST evaluator (honors commercial_use=no AND catches NC-ND!)
    nc_conflicts: list[dict[str, Any]] = []
    nd_conflicts: list[dict[str, Any]] = []
    nc_nd_needs_info: list[dict[str, Any]] = []
    prop_pkgs: list[dict[str, Any]] = []
    source_avail: list[dict[str, Any]] = []
    agpl_pkgs: list[dict[str, Any]] = []
    strong_cp: list[dict[str, Any]] = []
    weak_cp: list[dict[str, Any]] = []

    eval_source = packages if packages else [*high_risk, *copyleft]
    for pkg in eval_source:
        if pkg.get("entry_kind") == "checksum_only_historical":
            continue
        lic = pkg.get("license")
        if not isinstance(lic, str) or not lic.strip():
            continue
        cat = str(pkg.get("license_category") or classify_license_expression(lic))
        j_state, j_reasons = evaluate_expression_usage_restrictions(lic, usage)
        if j_state == "conflict":
            if "non_commercial_restriction" in j_reasons:
                nc_conflicts.append(pkg)
            if "no_derivatives_restriction" in j_reasons:
                nd_conflicts.append(pkg)
            if not j_reasons:
                nc_conflicts.append(pkg)
        elif j_state == "needs_info":
            nc_nd_needs_info.append(pkg)
        if cat == "proprietary":
            prop_pkgs.append(pkg)
        elif cat == "source_available":
            source_avail.append(pkg)
        elif cat == "strong_copyleft":
            if lic.strip().lower().startswith("agpl-"):
                agpl_pkgs.append(pkg)
            else:
                strong_cp.append(pkg)
        elif cat == "weak_copyleft":
            weak_cp.append(pkg)

    status = "candidate_match"
    risk = "low"
    has_confirmed = False
    has_high = False
    has_medium = False

    # Accumulate ALL independent restriction categories rather than short-circuiting with if/elif!
    if nc_conflicts:
        has_confirmed = True
        has_high = True
        conditions.append("non_commercial_restriction")
        names = ", ".join(f"{p['name']}({p['license']})" for p in nc_conflicts[:8])
        missing.append(f"锁文件传递依赖中检出与当前商业使用冲突的非商用许可组件：{names}")
        recs.append("替换上述非商用传递依赖或另行取得商业授权后再对外发布")

    if prop_pkgs and restricted_use:
        has_confirmed = True
        has_high = True
        conditions.append("explicit_authorization_required")
        names = ", ".join(f"{p['name']}({p['license']})" for p in prop_pkgs[:8])
        missing.append(f"锁文件传递依赖中检出专有许可组件：{names}")
        recs.append("核验专有传递依赖的书面商业授权或替换为开源组件")

    if nd_conflicts:
        has_confirmed = True
        has_high = True
        conditions.append("no_derivatives_restriction")
        names = ", ".join(f"{p['name']}({p['license']})" for p in nd_conflicts[:8])
        missing.append(f"锁文件传递依赖中检出与当前修改分发冲突的禁止演绎（ND）组件：{names}")
        recs.append("替换禁止演绎传递依赖或避免修改后再分发")

    if source_avail and restricted_use:
        has_high = True
        conditions.append("source_available_commercial_restriction")
        names = ", ".join(f"{p['name']}({p['license']})" for p in source_avail[:8])
        missing.append(f"锁文件传递依赖中检出源码可用限制许可组件（如 BUSL/SSPL/SUL/FSL）：{names}")
        recs.append("核验上述传递依赖的 Additional Use Grant / 商业竞争与托管限制条款")

    if agpl_pkgs and (usage.distribution == "public" or "web" in usage.platforms):
        has_high = True
        conditions.extend(["copyleft_source_disclosure", "agpl_network_source_disclosure"])
        names = ", ".join(f"{p['name']}({p['license']})" for p in agpl_pkgs[:8])
        missing.append(f"锁文件传递依赖中检出 AGPL 网络强传染组件：{names}")
        recs.append("核验 AGPL 传递依赖的网络交互边界，确认是否须向在线用户开放对应源码或替换为宽松许可库")

    if strong_cp or (agpl_pkgs and not (usage.distribution == "public" or "web" in usage.platforms)):
        has_medium = True
        conditions.append("copyleft_source_disclosure")
        cp_list = strong_cp if strong_cp else agpl_pkgs
        names = ", ".join(f"{p['name']}({p['license']})" for p in cp_list[:8])
        missing.append(f"锁文件传递依赖中检出强 Copyleft 组件：{names}")
        recs.append("核验强 Copyleft 传递依赖的分发链接与源码披露义务")

    if nc_nd_needs_info:
        has_medium = True
        conditions.append("usage_context_confirmation_required")
        names = ", ".join(f"{p['name']}({p['license']})" for p in nc_nd_needs_info[:8])
        missing.append(f"锁文件传递依赖含非商用/禁止演绎条款，尚未明确对应使用场景：{names}")
        recs.append("明确 commercial_use / modifications / distribution 场景后重新评估受限传递依赖")

    if unresolved > 0:
        has_medium = True
        if eco == "go":
            if ev.get("go_mod_reconciled"):
                sd = int(ev.get("selected_direct_count") or 0)
                si = int(ev.get("selected_indirect_count") or 0)
                co = int(ev.get("checksum_only_count") or 0)
                missing.append(
                    f"go.sum 已与同目录 go.mod 对账（共 {total} 条：活跃直接依赖 {sd}、活跃间接依赖 {si}、仅校验和/历史版本 {co}）：已离线核验 {resolved} 条，尚有 {unresolved} 条未在本地 vendor 目录查到许可证"
                )
            else:
                missing.append(
                    f"go.sum 共解析 {total} 条模块校验和候选条目（可能包含历史或非活跃间接版本）：已离线核验 {resolved} 条，尚有 {unresolved} 条未在本地 vendor 目录查到许可证"
                )
            recs.append("执行 `go mod vendor` 落地活跃依赖源码并结合 `go.mod` 模块图核验实际生效依赖的许可证")
        else:
            missing.append(
                f"锁文件共 {total} 个传递依赖：已离线核验 {resolved} 个，尚有 {unresolved} 个未在本地 node_modules/vendor/.venv 落地源码中查到许可证"
            )
            recs.append("落地本地依赖目录（node_modules / vendor / .venv）后重扫，或接入 ORT 补齐未解析依赖的许可证核验")

    if weak_cp:
        conditions.append("weak_copyleft_modification_disclosure")
        if usage.modifications == "yes":
            has_medium = True
        recs.append("传递依赖含弱 Copyleft 组件（LGPL/MPL/EPL），保留版权声明并核验动态链接/文件级修改披露要求")

    if has_confirmed:
        status = "confirmed_conflict"
        risk = "high"
    elif has_high:
        status = "needs_information"
        risk = "high"
    elif has_medium:
        status = "needs_information"
        risk = "medium"
    elif total > 0:
        status = "candidate_match"
        risk = "low"
        conditions.append("retain_copyright_and_license")
        recs.append(f"全部 {total} 个锁文件传递依赖已离线解析且与当前使用场景无冲突；发版时请使用 --export-notices 生成第三方致谢声明")

    lic_block = dict(updated.get("license") or {})
    lic_block["conditions"] = sorted(set(lic_block.get("conditions") or []) | set(conditions))
    lic_block["scope_checked"] = bool(status == "confirmed_conflict" or (unresolved == 0 and usage.commercial_use != "unknown"))
    updated["status"] = status
    updated["risk"] = risk
    updated["license"] = lic_block
    updated["missing_evidence"] = list(dict.fromkeys(missing))
    updated["recommendations"] = list(dict.fromkeys(recs))
    return updated
