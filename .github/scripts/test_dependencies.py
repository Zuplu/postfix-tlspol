# Copyright (c) 2024-2026 Zuplu
# SPDX-License-Identifier: MIT

"""Offline tests for the pinned UPKI input and the daily PR job."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import dependencies as deps
import release


class UPKITests(unittest.TestCase):
    def test_release_cpu_targets(self):
        expected = {
            "linux/amd64": "x86-64", "linux/amd64/v2": "x86-64-v2", "linux/amd64/v3": "x86-64-v3",
            "linux/386": "pentium4", "linux/arm/v6": "arm1176jzf-s", "linux/arm/v7": "generic",
            "linux/arm64": "generic", "linux/ppc64le": "pwr8", "linux/riscv64": "generic-rv64",
            "linux/s390x": "z196",
        }
        self.assertEqual(set(release.PLATFORMS), set(expected))
        for platform, cpu in expected.items():
            with self.subTest(platform=platform):
                selected = subprocess.check_output(
                    ["sh", "-eu", "-c", '. ./scripts/platform.sh; echo "$RUST_CPU"'],
                    cwd=deps.ROOT, env={"TARGETPLATFORM": platform}, text=True,
                )
                self.assertEqual(selected.strip(), cpu)

    def test_latest_stable(self):
        index = "\n".join(json.dumps(dict(name="upki-cli", vers=version, yanked=yanked, cksum="c" * 64))
                          for version, yanked in [("1.10.0", False), ("1.9.9", False),
                                                  ("1.11.0", True), ("2.0.0-rc.1", False)])
        with patch.object(deps, "metadata", return_value=index) as metadata:
            candidate = deps.discover("upki", {})
        metadata.assert_called_once_with("https://index.crates.io/up/ki/upki-cli")
        self.assertEqual(candidate["version"], "1.10.0")
        deps.validate("upki", candidate)
        with self.assertRaises(ValueError):
            deps.validate("upki", dict(candidate, url="https://invalid.test/upki.crate"))

    def test_invalid_archive_cannot_replace_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "upki.crate"
            out.write_bytes(b"previous")
            lock = json.loads((deps.LOCKS / "upki.json").read_text())
            with patch.object(deps, "download", lambda url, path: path.write_bytes(b"wrong")):
                with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                    deps.fetch("upki", lock, out)
            self.assertEqual(out.read_bytes(), b"previous")

    def test_verified_update_opens_signed_pr_and_dispatches_checks(self):
        archive = b"synthetic release"
        pin = {"version": "1.0.0", "url": deps.upki_url("1.0.0"), "sha256": "0" * 64}
        update = dict(version="1.0.1", url=deps.upki_url("1.0.1"), sha256=hashlib.sha256(archive).hexdigest())
        before = json.dumps(pin) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            name = "deployments/dependencies/upki.json"
            path = root / name
            path.parent.mkdir(parents=True)
            path.write_text(before)
            (root / "VERSION").write_text("1.0.0\n")
            with (patch.object(deps, "ROOT", root), patch.object(deps, "LOCKS", path.parent),
                  patch.object(sys, "argv", ["dependencies.py", "update", "upki", "--pull-request"]),
                  patch.object(deps, "discover", return_value=update),
                  patch.object(deps, "download", lambda url, file: file.write_bytes(archive)),
                  patch.object(release, "git", side_effect=["", before.strip(), "a" * 40]),
                  patch.object(release, "signed_commit", return_value="b" * 40) as sign,
                  patch.object(release, "GitHub") as github):
                api = github.return_value
                api.side_effect = [None, {}, {"encoding": "base64", "content": base64.b64encode(before.encode())},
                                   [], {"html_url": "https://example.test/pr"}, {"workflow_runs": []}, {}]
                deps.main()
            self.assertEqual(json.loads(path.read_text()), update)
            self.assertEqual(sign.call_args.args[1:4], ("build/upki-1.0.1", "a" * 40, {name: path.read_text()}))
            pr = api.call_args_list[4].args
            self.assertEqual(pr[:2], ("POST", "pulls"))
            self.assertEqual(pr[2]["base"], "main")
            self.assertEqual(pr[2]["head"], "build/upki-1.0.1")
            self.assertEqual(api.call_args.args[1], "actions/workflows/build-docker.yaml/dispatches")
            self.assertEqual(api.call_args.args[2]["inputs"]["publish"], "false")
