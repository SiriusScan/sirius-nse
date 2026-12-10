#!/usr/bin/env python3
"""Unit tests for tools/validate-manifests.py."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

VALIDATOR_PATH = Path(__file__).resolve().parent / "validate-manifests.py"
SPEC = importlib.util.spec_from_file_location("validate_manifests", VALIDATOR_PATH)
assert SPEC is not None and SPEC.loader is not None
vm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vm)


SAMPLE_LUA = """return {
  api_version = 1,
  rule = function(target) return target.protocol == "tcp" end,
  action = function() return { verdict = "unknown", data = {}, findings = {} } end,
}
"""


def _write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _make_valid_repo(root: Path) -> None:
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "scribe").mkdir(parents=True, exist_ok=True)

    (root / "scripts" / "vulners.nse").write_text("-- vulners\n", encoding="utf-8")
    (root / "scripts" / "http-title.nse").write_text("-- http-title\n", encoding="utf-8")

    _write_json(
        root / "manifest.json",
        {
            "name": "sirius-nse",
            "version": "0.1.0",
            "description": "NSE scripts for Sirius",
            "scripts": {
                "vulners": {
                    "name": "vulners",
                    "path": "scripts/vulners.nse",
                    "protocol": "*",
                },
                "http-title.nse": {
                    "name": "http-title",
                    "path": "scripts/http-title.nse",
                    "protocol": "http",
                },
            },
        },
    )

    _write_json(
        root / "defaults.json",
        {
            "schema_version": 1,
            "nse": {
                "default_scripts": ["http-title"],
            },
        },
    )

    lua_path = root / "scribe" / "example-check.lua"
    lua_path.write_text(SAMPLE_LUA, encoding="utf-8")
    digest = hashlib.sha256(lua_path.read_bytes()).hexdigest()

    _write_json(
        root / "scribe" / "manifest.json",
        {
            "schema_version": 1,
            "name": "sirius-scribe",
            "version": "0.1.0",
            "modules": {
                "example-check": {
                    "id": "example-check",
                    "path": "scribe/example-check.lua",
                    "sha256": digest,
                    "dialect": "sirius",
                    "min_api_version": 1,
                    "title": "Example Check",
                    "description": "Example Scribe module for tests.",
                    "cve": [],
                    "severity": "info",
                    "capabilities": ["http.get"],
                    "enabled_by_default": False,
                    "references": ["https://example.invalid/doc"],
                    "target_hints": {
                        "protocols": ["tcp"],
                        "ports": [80, 443],
                        "services": ["http", "https"],
                    },
                }
            },
        },
    )


class TestValidateManifests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        _make_valid_repo(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_repo_passes(self) -> None:
        updated, errors = vm.validate_all(self.root)
        self.assertEqual(updated, [])
        self.assertEqual(errors, [])

    def test_nse_key_mismatch_fails(self) -> None:
        m = json.loads((self.root / "manifest.json").read_text(encoding="utf-8"))
        m["scripts"]["http-title"] = m["scripts"].pop("http-title.nse")
        _write_json(self.root / "manifest.json", m)
        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("must equal basename" in e for e in errors), errors)

    def test_nse_duplicate_path_fails(self) -> None:
        m = json.loads((self.root / "manifest.json").read_text(encoding="utf-8"))
        m["scripts"]["dup.nse"] = {
            "name": "http-title",
            "path": "scripts/http-title.nse",
            "protocol": "http",
        }
        _write_json(self.root / "manifest.json", m)
        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("duplicate path" in e for e in errors), errors)

    def test_nse_duplicate_json_key_fails(self) -> None:
        raw = '{"name":"x","version":"0.1.0","description":"d","scripts":{"a.nse":{"name":"a","path":"scripts/a.nse","protocol":"*"},"a.nse":{"name":"a","path":"scripts/a.nse","protocol":"*"}}}'
        (self.root / "manifest.json").write_text(raw, encoding="utf-8")
        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("duplicate JSON key" in e for e in errors), errors)

    def test_defaults_missing_script_fails(self) -> None:
        _write_json(
            self.root / "defaults.json",
            {"schema_version": 1, "nse": {"default_scripts": ["does-not-exist"]}},
        )
        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("does not exist" in e for e in errors), errors)

    def test_defaults_rejects_nse_suffix(self) -> None:
        _write_json(
            self.root / "defaults.json",
            {"schema_version": 1, "nse": {"default_scripts": ["http-title.nse"]}},
        )
        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("must not include '.nse'" in e for e in errors), errors)

    def test_scribe_sha256_mismatch_and_fix_hashes(self) -> None:
        sm_path = self.root / "scribe" / "manifest.json"
        sm = json.loads(sm_path.read_text(encoding="utf-8"))
        sm["modules"]["example-check"]["sha256"] = "0" * 64
        _write_json(sm_path, sm)

        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("sha256 mismatch" in e for e in errors), errors)

        updated, errors_after = vm.validate_all(self.root, fix_hashes=True)
        self.assertEqual(updated, ["example-check"])
        self.assertEqual(errors_after, [])

    def test_scribe_disallowed_capability_and_severity(self) -> None:
        sm_path = self.root / "scribe" / "manifest.json"
        sm = json.loads(sm_path.read_text(encoding="utf-8"))
        sm["modules"]["example-check"]["capabilities"] = ["http.post"]
        sm["modules"]["example-check"]["severity"] = "extreme"
        _write_json(sm_path, sm)

        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("not allowed" in e for e in errors), errors)
        self.assertTrue(any("'severity'" in e for e in errors), errors)

    def test_scribe_unlisted_lua_file_fails(self) -> None:
        (self.root / "scribe" / "orphan.lua").write_text(SAMPLE_LUA, encoding="utf-8")
        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("unlisted Lua module" in e for e in errors), errors)

    def test_scribe_symlink_rejected(self) -> None:
        target = self.root / "scripts" / "http-title.nse"
        link = self.root / "scribe" / "example-check.lua"
        link.unlink()
        os.symlink(target, link)

        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("symlink" in e for e in errors), errors)

    def test_scribe_size_limit_enforced(self) -> None:
        lua_path = self.root / "scribe" / "example-check.lua"
        lua_path.write_bytes(b"-" * (vm.MAX_SCRIBE_MODULE_BYTES + 1))
        sm_path = self.root / "scribe" / "manifest.json"
        sm = json.loads(sm_path.read_text(encoding="utf-8"))
        sm["modules"]["example-check"]["sha256"] = hashlib.sha256(lua_path.read_bytes()).hexdigest()
        _write_json(sm_path, sm)

        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("exceeding 1 MiB" in e for e in errors), errors)

    def test_scribe_invalid_id_and_path_traversal(self) -> None:
        sm_path = self.root / "scribe" / "manifest.json"
        sm = json.loads(sm_path.read_text(encoding="utf-8"))
        entry = sm["modules"].pop("example-check")
        entry["id"] = "Bad_ID!"
        entry["path"] = "scribe/../scripts/http-title.nse"
        sm["modules"]["Bad_ID!"] = entry
        _write_json(sm_path, sm)

        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("must match" in e for e in errors), errors)
        self.assertTrue(any("must equal" in e for e in errors), errors)

    def test_scribe_bin_flag_success_and_failure(self) -> None:
        ok_bin = self.root / "mock-scribe-ok.sh"
        ok_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ok_bin.chmod(ok_bin.stat().st_mode | stat.S_IXUSR)

        _, errors = vm.validate_all(self.root, scribe_bin=str(ok_bin))
        self.assertEqual(errors, [])

        fail_bin = self.root / "mock-scribe-fail.sh"
        fail_bin.write_text("#!/bin/sh\necho 'syntax error' >&2\nexit 1\n", encoding="utf-8")
        fail_bin.chmod(fail_bin.stat().st_mode | stat.S_IXUSR)

        _, errors = vm.validate_all(self.root, scribe_bin=str(fail_bin))
        self.assertTrue(any("scribe --check failed" in e and "syntax error" in e for e in errors), errors)

    def test_cli_exit_codes(self) -> None:
        rc = vm.main(["--repo-root", str(self.root)])
        self.assertEqual(rc, 0)

        (self.root / "scribe" / "orphan.lua").write_text(SAMPLE_LUA, encoding="utf-8")
        rc_fail = vm.main(["--repo-root", str(self.root)])
        self.assertEqual(rc_fail, 1)

    def _set_review(self, review_value: object) -> None:
        sm_path = self.root / "scribe" / "manifest.json"
        sm = json.loads(sm_path.read_text(encoding="utf-8"))
        sm["modules"]["example-check"]["review"] = review_value
        _write_json(sm_path, sm)

    def test_scribe_review_valid_cases(self) -> None:
        for valid_review in [
            {"path": "confidence.stack.score", "min": 2},
            {"path": "score", "min": 0.5},
            {"path": "a.b.c.d.e.f.g.h", "min": -1},
            {"path": "signals.patch_review_candidate"},
            {"path": "A_1." + "x" * 64},
        ]:
            with self.subTest(review=valid_review):
                self._set_review(valid_review)
                _, errors = vm.validate_all(self.root)
                self.assertEqual(errors, [])

    def test_scribe_review_rejects_wrong_type_and_extra_keys(self) -> None:
        for bad in ["confidence.stack.score", ["a"], True, None, 1]:
            with self.subTest(review=bad):
                self._set_review(bad)
                _, errors = vm.validate_all(self.root)
                self.assertTrue(any("review: must be a JSON object" in e for e in errors), errors)

        self._set_review({"path": "confidence.stack.score", "min": 2, "extra": 1})
        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("review: unexpected keys" in e for e in errors), errors)

    def test_scribe_review_rejects_bad_paths(self) -> None:
        self._set_review({"min": 2})
        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("missing required field 'path'" in e for e in errors), errors)

        for bad_path in [
            "",
            123,
            ".leading",
            "trailing.",
            "a..b",
            "bad-dash.score",
            "bad/slash",
            "has space",
            "x" * 65,
        ]:
            with self.subTest(path=bad_path):
                self._set_review({"path": bad_path})
                _, errors = vm.validate_all(self.root)
                self.assertTrue(any("review.path" in e for e in errors), errors)

        self._set_review({"path": "a.b.c.d.e.f.g.h.i", "min": 1})
        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("exceeding maximum of 8" in e for e in errors), errors)

    def test_scribe_review_rejects_invalid_min(self) -> None:
        for bad_min in [True, False, "2", None, [2], {"v": 2}]:
            with self.subTest(min=bad_min):
                self._set_review({"path": "confidence.stack.score", "min": bad_min})
                _, errors = vm.validate_all(self.root)
                self.assertTrue(any("review.min" in e for e in errors), errors)

        # Non-finite floats (NaN, Infinity, -Infinity) both directly and via raw JSON
        for non_finite in [float("nan"), float("inf"), float("-inf")]:
            with self.subTest(min=non_finite):
                errs = vm._validate_review("m", {"path": "confidence.stack.score", "min": non_finite})
                self.assertTrue(any("review.min" in e for e in errs), errs)

        sm_path = self.root / "scribe" / "manifest.json"
        raw = sm_path.read_text(encoding="utf-8")
        raw = raw.replace('"min": {"v": 2}', '"min": NaN')
        sm_path.write_text(raw, encoding="utf-8")
        _, errors = vm.validate_all(self.root)
        self.assertTrue(any("review.min" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
