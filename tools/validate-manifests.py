#!/usr/bin/env python3
"""Validate Sirius NSE and Scribe channel manifests.

Validates:
  - manifest.json (NSE script catalog)
  - defaults.json (default NSE scripts run across built-in profiles)
  - scribe/manifest.json (Scribe Lua module catalog + sha256 integrity)

Uses only the Python 3 standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

MAX_SCRIBE_MODULE_BYTES = 1024 * 1024  # 1 MiB
MAX_REVIEW_PATH_SEGMENTS = 8

SCRIBE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
REVIEW_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")

ALLOWED_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
ALLOWED_CAPABILITIES = frozenset({"http.get", "http.head", "tcp.exchange"})
ALLOWED_SCRIBE_MODULE_KEYS = frozenset(
    {
        "id",
        "path",
        "sha256",
        "dialect",
        "min_api_version",
        "title",
        "description",
        "cve",
        "severity",
        "capabilities",
        "enabled_by_default",
        "references",
        "target_hints",
        "review",
    }
)
ALLOWED_TARGET_HINT_KEYS = frozenset({"protocols", "ports", "services"})
ALLOWED_REVIEW_KEYS = frozenset({"path", "min"})

# Legacy keys explicitly preserved for backward compatibility (see docs/MANIFEST-SPEC.md).
LEGACY_NSE_KEYS = {
    "vulners": "scripts/vulners.nse",
}


class DuplicateKeyError(ValueError):
    """Raised when a JSON object contains duplicate keys."""


def _is_int(value: Any) -> bool:
    """Return True if value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _no_duplicate_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise DuplicateKeyError(f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def load_json_strict(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh, object_pairs_hook=_no_duplicate_pairs_hook)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _has_symlink_component(root: Path, rel_path: str) -> bool:
    """Return True if any path component from root through rel_path is a symlink."""
    cur = root
    for part in Path(rel_path).parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _is_contained_in(root: Path, target_dir: Path, rel_path: str) -> bool:
    """Return True if rel_path is a clean relative POSIX path inside target_dir."""
    if not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        return False
    parts = rel_path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False
    try:
        resolved_dir = target_dir.resolve(strict=False)
        resolved_target = (root / rel_path).resolve(strict=False)
        resolved_target.relative_to(resolved_dir)
        return True
    except ValueError:
        return False


def validate_nse_manifest(repo_root: Path) -> list[str]:
    errors: list[str] = []
    manifest_path = repo_root / "manifest.json"
    scripts_dir = repo_root / "scripts"

    if not manifest_path.is_file():
        return [f"manifest.json: file not found at {manifest_path}"]
    if manifest_path.is_symlink():
        errors.append("manifest.json: must not be a symlink")

    try:
        data = load_json_strict(manifest_path)
    except (json.JSONDecodeError, DuplicateKeyError, OSError) as exc:
        return [f"manifest.json: failed to parse JSON: {exc}"]

    if not isinstance(data, dict):
        return ["manifest.json: root must be a JSON object"]

    for field in ("name", "version", "description"):
        val = data.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"manifest.json: missing or invalid required string field {field!r}")

    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        errors.append("manifest.json: 'scripts' must be a JSON object")
        return errors

    seen_paths: dict[str, str] = {}
    seen_names: dict[str, str] = {}

    for key, entry in scripts.items():
        prefix = f"manifest.json: scripts[{key!r}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix}: entry must be a JSON object")
            continue

        for field in ("name", "path", "protocol"):
            val = entry.get(field)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{prefix}: missing or invalid string field {field!r}")

        name = entry.get("name")
        rel_path = entry.get("path")

        if not isinstance(rel_path, str) or not rel_path:
            continue

        if not rel_path.startswith("scripts/") or not _is_contained_in(repo_root, scripts_dir, rel_path):
            errors.append(f"{prefix}: path {rel_path!r} must be a relative path under scripts/")
            continue

        if not rel_path.endswith(".nse"):
            errors.append(f"{prefix}: path {rel_path!r} must end with '.nse'")

        basename = rel_path.split("/")[-1]
        expected_legacy_path = LEGACY_NSE_KEYS.get(key)
        if expected_legacy_path is not None:
            if rel_path != expected_legacy_path:
                errors.append(
                    f"{prefix}: legacy key {key!r} must point to {expected_legacy_path!r}, got {rel_path!r}"
                )
        elif key != basename:
            errors.append(f"{prefix}: key {key!r} must equal basename {basename!r}")

        if isinstance(name, str) and name and f"{name}.nse" != basename:
            errors.append(f"{prefix}: name {name!r} does not match path basename {basename!r}")

        if rel_path in seen_paths:
            errors.append(f"{prefix}: duplicate path {rel_path!r} (also used by {seen_paths[rel_path]!r})")
        else:
            seen_paths[rel_path] = key

        if isinstance(name, str) and name:
            if name in seen_names:
                errors.append(f"{prefix}: duplicate script name {name!r} (also used by {seen_names[name]!r})")
            else:
                seen_names[name] = key

        if _has_symlink_component(repo_root, rel_path):
            errors.append(f"{prefix}: path {rel_path!r} must not be or traverse a symlink")
        else:
            full_path = repo_root / rel_path
            if not full_path.is_file():
                errors.append(f"{prefix}: file does not exist: {rel_path}")

    return errors


def validate_defaults(repo_root: Path) -> list[str]:
    errors: list[str] = []
    defaults_path = repo_root / "defaults.json"
    scripts_dir = repo_root / "scripts"

    if not defaults_path.is_file():
        return [f"defaults.json: file not found at {defaults_path}"]
    if defaults_path.is_symlink():
        errors.append("defaults.json: must not be a symlink")

    try:
        data = load_json_strict(defaults_path)
    except (json.JSONDecodeError, DuplicateKeyError, OSError) as exc:
        return [f"defaults.json: failed to parse JSON: {exc}"]

    if not isinstance(data, dict):
        return ["defaults.json: root must be a JSON object"]

    extra_root = set(data.keys()) - {"schema_version", "nse"}
    if extra_root:
        errors.append(f"defaults.json: unexpected root fields: {sorted(extra_root)}")

    if not _is_int(data.get("schema_version")) or data.get("schema_version") != 1:
        errors.append("defaults.json: 'schema_version' must be integer 1")

    nse = data.get("nse")
    if not isinstance(nse, dict):
        errors.append("defaults.json: 'nse' must be a JSON object")
        return errors

    extra_nse = set(nse.keys()) - {"default_scripts"}
    if extra_nse:
        errors.append(f"defaults.json: unexpected fields under 'nse': {sorted(extra_nse)}")

    default_scripts = nse.get("default_scripts")
    if not isinstance(default_scripts, list):
        errors.append("defaults.json: 'nse.default_scripts' must be a list of script names")
        return errors

    seen: set[str] = set()
    for idx, item in enumerate(default_scripts):
        prefix = f"defaults.json: nse.default_scripts[{idx}]"
        if not isinstance(item, str) or not item.strip():
            errors.append(f"{prefix}: must be a non-empty string")
            continue
        if item.endswith(".nse"):
            errors.append(f"{prefix}: script name {item!r} must not include '.nse' extension")
            continue
        if "/" in item or "\\" in item or item in (".", ".."):
            errors.append(f"{prefix}: script name {item!r} must not contain path separators")
            continue
        if item in seen:
            errors.append(f"{prefix}: duplicate default script {item!r}")
            continue
        seen.add(item)

        rel_path = f"scripts/{item}.nse"
        if not _is_contained_in(repo_root, scripts_dir, rel_path):
            errors.append(f"{prefix}: resolved path {rel_path!r} escapes scripts/")
            continue
        if _has_symlink_component(repo_root, rel_path):
            errors.append(f"{prefix}: {rel_path} must not be a symlink")
            continue
        if not (repo_root / rel_path).is_file():
            errors.append(f"{prefix}: referenced script does not exist: {rel_path}")

    return errors


def fix_scribe_hashes(repo_root: Path) -> tuple[list[str], list[str]]:
    """Recompute and rewrite sha256 values in scribe/manifest.json.

    Returns (updated_ids, errors).
    """
    scribe_dir = repo_root / "scribe"
    manifest_path = scribe_dir / "manifest.json"
    if not manifest_path.is_file():
        return [], [f"scribe/manifest.json: file not found at {manifest_path}"]

    try:
        data = load_json_strict(manifest_path)
    except (json.JSONDecodeError, DuplicateKeyError, OSError) as exc:
        return [], [f"scribe/manifest.json: failed to parse JSON: {exc}"]

    if not isinstance(data, dict) or not isinstance(data.get("modules"), dict):
        return [], ["scribe/manifest.json: invalid structure; cannot fix hashes"]

    updated: list[str] = []
    errors: list[str] = []
    for key, entry in data["modules"].items():
        if not isinstance(entry, dict):
            continue
        rel_path = entry.get("path")
        if not isinstance(rel_path, str):
            continue
        if not _is_contained_in(repo_root, scribe_dir, rel_path):
            errors.append(f"scribe/manifest.json: modules[{key!r}]: refusing to hash path outside scribe/: {rel_path!r}")
            continue
        if _has_symlink_component(repo_root, rel_path):
            errors.append(f"scribe/manifest.json: modules[{key!r}]: refusing to hash symlink: {rel_path!r}")
            continue
        full_path = repo_root / rel_path
        if not full_path.is_file():
            errors.append(f"scribe/manifest.json: modules[{key!r}]: file not found: {rel_path}")
            continue
        if full_path.stat().st_size > MAX_SCRIBE_MODULE_BYTES:
            errors.append(f"scribe/manifest.json: modules[{key!r}]: exceeds 1 MiB limit: {rel_path}")
            continue
        digest = sha256_file(full_path)
        if entry.get("sha256") != digest:
            entry["sha256"] = digest
            updated.append(key)

    if updated:
        with manifest_path.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")

    return updated, errors


def _validate_target_hints(prefix: str, hints: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(hints, dict):
        return [f"{prefix}.target_hints: must be a JSON object"]

    extra = set(hints.keys()) - ALLOWED_TARGET_HINT_KEYS
    if extra:
        errors.append(f"{prefix}.target_hints: unexpected keys: {sorted(extra)}")

    for list_field in ("protocols", "services"):
        if list_field in hints:
            val = hints[list_field]
            if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
                errors.append(f"{prefix}.target_hints.{list_field}: must be a list of non-empty strings")

    if "ports" in hints:
        ports = hints["ports"]
        if not isinstance(ports, list) or not all(_is_int(p) and 1 <= p <= 65535 for p in ports):
            errors.append(f"{prefix}.target_hints.ports: must be a list of integers in range 1..65535")

    return errors


def _validate_review(prefix: str, review: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(review, dict):
        return [f"{prefix}.review: must be a JSON object"]

    extra = set(review.keys()) - ALLOWED_REVIEW_KEYS
    if extra:
        errors.append(f"{prefix}.review: unexpected keys: {sorted(extra)}")

    if "path" not in review:
        errors.append(f"{prefix}.review: missing required field 'path'")
    else:
        path = review["path"]
        if not isinstance(path, str) or not path:
            errors.append(f"{prefix}.review.path: must be a non-empty string")
        else:
            segments = path.split(".")
            if len(segments) > MAX_REVIEW_PATH_SEGMENTS:
                errors.append(
                    f"{prefix}.review.path: has {len(segments)} segments, exceeding maximum of {MAX_REVIEW_PATH_SEGMENTS}"
                )
            for idx, seg in enumerate(segments):
                if not REVIEW_SEGMENT_RE.match(seg):
                    errors.append(
                        f"{prefix}.review.path: segment {idx} ({seg!r}) must match ^[A-Za-z0-9_]{{1,64}}$"
                    )

    if "min" in review:
        min_val = review["min"]
        if (
            isinstance(min_val, bool)
            or not isinstance(min_val, (int, float))
            or not math.isfinite(min_val)
        ):
            errors.append(
                f"{prefix}.review.min: must be a finite number (not a boolean or string), got {min_val!r}"
            )

    return errors


def validate_scribe_manifest(repo_root: Path, scribe_bin: str | None = None) -> list[str]:
    errors: list[str] = []
    scribe_dir = repo_root / "scribe"
    manifest_path = scribe_dir / "manifest.json"

    if not scribe_dir.is_dir():
        return [f"scribe/: directory not found at {scribe_dir}"]
    if scribe_dir.is_symlink():
        errors.append("scribe/: directory must not be a symlink")
    if not manifest_path.is_file():
        return errors + [f"scribe/manifest.json: file not found at {manifest_path}"]
    if manifest_path.is_symlink():
        errors.append("scribe/manifest.json: must not be a symlink")

    try:
        data = load_json_strict(manifest_path)
    except (json.JSONDecodeError, DuplicateKeyError, OSError) as exc:
        return errors + [f"scribe/manifest.json: failed to parse JSON: {exc}"]

    if not isinstance(data, dict):
        return errors + ["scribe/manifest.json: root must be a JSON object"]

    extra_root = set(data.keys()) - {"schema_version", "name", "version", "modules"}
    if extra_root:
        errors.append(f"scribe/manifest.json: unexpected root fields: {sorted(extra_root)}")

    if not _is_int(data.get("schema_version")) or data.get("schema_version") != 1:
        errors.append("scribe/manifest.json: 'schema_version' must be integer 1")

    if data.get("name") != "sirius-scribe":
        errors.append("scribe/manifest.json: 'name' must be 'sirius-scribe'")

    version = data.get("version")
    if not isinstance(version, str) or not SEMVER_RE.match(version):
        errors.append(f"scribe/manifest.json: 'version' must be a semantic version string (x.y.z), got {version!r}")

    modules = data.get("modules")
    if not isinstance(modules, dict):
        errors.append("scribe/manifest.json: 'modules' must be a JSON object")
        return errors

    listed_paths: set[str] = set()
    valid_modules_for_check: list[tuple[str, Path]] = []

    for key, entry in modules.items():
        prefix = f"scribe/manifest.json: modules[{key!r}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix}: entry must be a JSON object")
            continue

        extra_keys = set(entry.keys()) - ALLOWED_SCRIBE_MODULE_KEYS
        if extra_keys:
            errors.append(f"{prefix}: unexpected fields: {sorted(extra_keys)}")

        mod_id = entry.get("id")
        if not isinstance(mod_id, str) or mod_id != key:
            errors.append(f"{prefix}: 'id' ({mod_id!r}) must equal module key {key!r}")
        if not isinstance(key, str) or not SCRIBE_ID_RE.match(key):
            errors.append(
                f"{prefix}: module id {key!r} must match ^[a-z0-9][a-z0-9._-]{{0,127}}$"
            )

        expected_rel_path = f"scribe/{key}.lua"
        rel_path = entry.get("path")
        file_ok = False
        full_path: Path | None = None

        if not isinstance(rel_path, str):
            errors.append(f"{prefix}: 'path' must be a string")
        elif rel_path != expected_rel_path:
            errors.append(f"{prefix}: 'path' must equal {expected_rel_path!r}, got {rel_path!r}")
        elif not _is_contained_in(repo_root, scribe_dir, rel_path):
            errors.append(f"{prefix}: 'path' {rel_path!r} escapes scribe/ directory")
        else:
            listed_paths.add(rel_path)
            if _has_symlink_component(repo_root, rel_path):
                errors.append(f"{prefix}: {rel_path} must not be or traverse a symlink")
            else:
                full_path = repo_root / rel_path
                if not full_path.exists():
                    errors.append(f"{prefix}: module file does not exist: {rel_path}")
                elif not full_path.is_file():
                    errors.append(f"{prefix}: module path is not a regular file: {rel_path}")
                else:
                    size = full_path.stat().st_size
                    if size > MAX_SCRIBE_MODULE_BYTES:
                        errors.append(
                            f"{prefix}: module file {rel_path} is {size} bytes, exceeding 1 MiB ({MAX_SCRIBE_MODULE_BYTES}) limit"
                        )
                    else:
                        file_ok = True

        sha = entry.get("sha256")
        if not isinstance(sha, str) or not SHA256_HEX_RE.match(sha):
            errors.append(f"{prefix}: 'sha256' must be a 64-character lowercase hex string")
        elif file_ok and full_path is not None:
            actual_sha = sha256_file(full_path)
            if actual_sha != sha:
                errors.append(
                    f"{prefix}: sha256 mismatch for {rel_path} (manifest={sha}, actual={actual_sha}; run --fix-hashes to update)"
                )

        if entry.get("dialect") != "sirius":
            errors.append(f"{prefix}: 'dialect' must be 'sirius', got {entry.get('dialect')!r}")

        min_api = entry.get("min_api_version")
        if not _is_int(min_api) or min_api < 1:
            errors.append(f"{prefix}: 'min_api_version' must be a positive integer (>= 1)")

        for str_field in ("title", "description"):
            val = entry.get(str_field)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{prefix}: {str_field!r} must be a non-empty string")

        cve = entry.get("cve")
        if not isinstance(cve, list):
            errors.append(f"{prefix}: 'cve' must be a list of CVE strings")
        else:
            seen_cves: set[str] = set()
            for idx, item in enumerate(cve):
                if not isinstance(item, str) or not CVE_RE.match(item):
                    errors.append(f"{prefix}.cve[{idx}]: invalid CVE identifier {item!r}")
                elif item in seen_cves:
                    errors.append(f"{prefix}.cve[{idx}]: duplicate CVE identifier {item!r}")
                else:
                    seen_cves.add(item)

        severity = entry.get("severity")
        if severity not in ALLOWED_SEVERITIES:
            errors.append(
                f"{prefix}: 'severity' must be one of {sorted(ALLOWED_SEVERITIES)}, got {severity!r}"
            )

        caps = entry.get("capabilities")
        if not isinstance(caps, list):
            errors.append(f"{prefix}: 'capabilities' must be a list of capability names")
        else:
            seen_caps: set[str] = set()
            for idx, cap in enumerate(caps):
                if not isinstance(cap, str) or cap not in ALLOWED_CAPABILITIES:
                    errors.append(
                        f"{prefix}.capabilities[{idx}]: capability {cap!r} is not allowed (allowed: {sorted(ALLOWED_CAPABILITIES)})"
                    )
                elif cap in seen_caps:
                    errors.append(f"{prefix}.capabilities[{idx}]: duplicate capability {cap!r}")
                else:
                    seen_caps.add(cap)

        if not isinstance(entry.get("enabled_by_default"), bool):
            errors.append(f"{prefix}: 'enabled_by_default' must be a boolean")

        refs = entry.get("references")
        if not isinstance(refs, list) or not all(isinstance(r, str) and r.strip() for r in refs):
            errors.append(f"{prefix}: 'references' must be a list of non-empty strings")

        if "target_hints" in entry:
            errors.extend(_validate_target_hints(prefix, entry["target_hints"]))

        if "review" in entry:
            errors.extend(_validate_review(prefix, entry["review"]))

        if file_ok and full_path is not None:
            valid_modules_for_check.append((key, full_path))

    # Ensure every scribe/*.lua file on disk is listed in scribe/manifest.json (and no symlinks)
    for child in sorted(scribe_dir.iterdir()):
        if child.name == "manifest.json":
            continue
        if child.suffix == ".lua":
            rel = f"scribe/{child.name}"
            if child.is_symlink():
                errors.append(f"scribe/: symlink module file not allowed: {rel}")
            if rel not in listed_paths:
                errors.append(f"scribe/manifest.json: unlisted Lua module on disk: {rel}")
        elif child.is_symlink():
            errors.append(f"scribe/: symlink not allowed in scribe/: scribe/{child.name}")

    # Optional Scribe CLI --check linting
    if scribe_bin is not None:
        for mod_id, full_path in valid_modules_for_check:
            try:
                proc = subprocess.run(
                    [scribe_bin, "--dialect", "sirius", "--script", str(full_path), "--check"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            except OSError as exc:
                errors.append(f"scribe --check: failed to invoke {scribe_bin!r}: {exc}")
                break
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip()
                errors.append(
                    f"scribe --check failed for {mod_id} (exit {proc.returncode}): {detail}"
                )

    return errors


def validate_all(
    repo_root: Path,
    *,
    fix_hashes: bool = False,
    scribe_bin: str | None = None,
) -> tuple[list[str], list[str]]:
    """Run all validations. Returns (updated_hash_ids, errors)."""
    updated_ids: list[str] = []
    errors: list[str] = []

    if fix_hashes:
        updated_ids, fix_errors = fix_scribe_hashes(repo_root)
        errors.extend(fix_errors)

    errors.extend(validate_nse_manifest(repo_root))
    errors.extend(validate_defaults(repo_root))
    errors.extend(validate_scribe_manifest(repo_root, scribe_bin=scribe_bin))
    return updated_ids, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate manifest.json, defaults.json, and scribe/manifest.json."
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Path to the repository root (default: current directory).",
    )
    parser.add_argument(
        "--fix-hashes",
        action="store_true",
        help="Recompute and rewrite sha256 hashes in scribe/manifest.json before validating.",
    )
    parser.add_argument(
        "--scribe-bin",
        default=None,
        help="Optional path to the scribe binary; runs 'scribe --dialect sirius --script <file> --check' on every Scribe module.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    updated_ids, errors = validate_all(
        repo_root,
        fix_hashes=args.fix_hashes,
        scribe_bin=args.scribe_bin,
    )

    if updated_ids:
        print(f"Updated sha256 in scribe/manifest.json for: {', '.join(updated_ids)}")

    if errors:
        print(f"Validation failed with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    nse_count = len(load_json_strict(repo_root / "manifest.json")["scripts"])
    default_count = len(load_json_strict(repo_root / "defaults.json")["nse"]["default_scripts"])
    scribe_count = len(load_json_strict(repo_root / "scribe" / "manifest.json")["modules"])
    checked_note = f", scribe --check passed ({args.scribe_bin})" if args.scribe_bin else ""
    print(
        f"Validation passed: {nse_count} NSE scripts, {default_count} default NSE scripts, "
        f"{scribe_count} Scribe modules{checked_note}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
