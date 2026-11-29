#!/usr/bin/env python3
"""Tests for `scan --root` compile-path handling (remappings / include paths / --exclude).

Positive: a remapped import (remappings.txt, foundry.toml, node_modules include path) compiles and
is scanned with --root, while the same tree without --root cannot compile it (so --root is what
makes it work). Negative: remappings / symlinks / targets that leave the project root are rejected
with exit 2 and a clear message. Detection itself is unchanged; R1 is just the visible signal.

Run (needs the validated venv + solc 0.8.24, see validate/README.md):
    .venv/bin/python3 validate/test_project_paths.py
"""
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = [sys.executable, os.path.join(REPO_ROOT, "scanner", "scan.py")]

IERC20 = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function approve(address spender, uint256 amount) external returns (bool); }
"""

WALLET = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {{IERC20}} from "{imp}";
contract Wallet {{
    address public owner;
    constructor() {{ owner = msg.sender; }}
    function approveAll(address token, address spender) external {{
        IERC20(token).approve(spender, type(uint256).max);
    }}
}}
"""


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(textwrap.dedent(text))
    return p


def scan(args, cwd):
    r = subprocess.run(SCAN + args + ["--format", "json", "--no-fail", "--color", "never"],
                       cwd=cwd, capture_output=True, text=True)
    data = json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else None
    return r.returncode, data, r.stderr


class ProjectPaths(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "proj")
        os.makedirs(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def assert_scanned_r1(self, data):
        self.assertEqual(data["skipped_count"], 0, data["skipped"])
        rules = {f["rule_id"] for f in data["findings"]}
        self.assertIn("R1", rules)
        locs = [f["location"] for f in data["findings"] if f["rule_id"] == "R1"]
        self.assertTrue(all(l.startswith("src/Wallet.sol:") for l in locs), locs)

    def test_remappings_txt(self):
        write(self.root, "lib/oz/token/IERC20.sol", IERC20)
        write(self.root, "src/Wallet.sol", WALLET.format(imp="@oz/token/IERC20.sol"))
        write(self.root, "remappings.txt", "@oz/=lib/oz/\n")
        rc, _data, err = scan(["src"], self.root)               # legacy: cannot resolve @oz/
        self.assertEqual(rc, 2)                                   # (single target -> hard error)
        self.assertIn("could not compile", err)
        rc, data, err = scan(["src", "--root", "."], self.root)
        self.assertEqual(rc, 0, err)
        self.assert_scanned_r1(data)

    def test_foundry_toml(self):
        write(self.root, "lib/oz/token/IERC20.sol", IERC20)
        write(self.root, "src/Wallet.sol", WALLET.format(imp="@oz/token/IERC20.sol"))
        write(self.root, "foundry.toml", '[profile.default]\nremappings = ["@oz/=lib/oz/"]\n')
        rc, data, err = scan(["src", "--root", "."], self.root)
        self.assertEqual(rc, 0, err)
        self.assert_scanned_r1(data)

    def test_explicit_remappings_file(self):
        write(self.root, "lib/oz/token/IERC20.sol", IERC20)
        write(self.root, "src/Wallet.sol", WALLET.format(imp="@oz/token/IERC20.sol"))
        write(self.root, "ci/remap.txt", "@oz/=lib/oz/\n")
        rc, data, err = scan(["src", "--root", ".", "--remappings", "ci/remap.txt"], self.root)
        self.assertEqual(rc, 0, err)
        self.assert_scanned_r1(data)

    def test_node_modules_include_path(self):
        write(self.root, "node_modules/@pkg/IERC20.sol", IERC20)
        write(self.root, "src/Wallet.sol", WALLET.format(imp="@pkg/IERC20.sol"))
        rc, data, err = scan(["src", "--root", "."], self.root)
        self.assertEqual(rc, 0, err)
        self.assert_scanned_r1(data)

    def test_exclude(self):
        write(self.root, "lib/oz/token/IERC20.sol", IERC20)
        write(self.root, "src/Wallet.sol", WALLET.format(imp="@oz/token/IERC20.sol"))
        write(self.root, "test/Mock.sol", WALLET.format(imp="@oz/token/IERC20.sol"))
        write(self.root, "remappings.txt", "@oz/=lib/oz/\n")
        rc, data, err = scan([".", "--root", ".", "--exclude", "lib/**", "--exclude", "test/"], self.root)
        self.assertEqual(rc, 0, err)
        files = {f["location"].split(":")[0] for f in data["findings"]}
        self.assertEqual(files, {"src/Wallet.sol"})

    # ---- negatives: every one must be exit 2 with a clear message ----
    def assert_rejected(self, args, needle):
        rc, _data, err = scan(args, self.root)
        self.assertEqual(rc, 2, err)
        self.assertIn(needle, err)

    def test_reject_parent_escape(self):
        write(self.root, "src/Wallet.sol", WALLET.format(imp="@x/IERC20.sol"))
        write(self.root, "remappings.txt", "@x/=../outside/\n")
        self.assert_rejected(["src", "--root", "."], "leaves the project root")

    def test_reject_absolute_target(self):
        write(self.root, "src/Wallet.sol", WALLET.format(imp="@x/IERC20.sol"))
        write(self.root, "remappings.txt", "@x=/etc/\n")
        self.assert_rejected(["src", "--root", "."], "absolute remapping target")

    def test_reject_symlink_escape(self):
        outside = os.path.join(self.tmp.name, "outside")
        write(outside, "IERC20.sol", IERC20)
        os.makedirs(os.path.join(self.root, "lib"))
        os.symlink(outside, os.path.join(self.root, "lib", "evil"))
        write(self.root, "src/Wallet.sol", WALLET.format(imp="@e/IERC20.sol"))
        write(self.root, "remappings.txt", "@e/=lib/evil/\n")
        self.assert_rejected(["src", "--root", "."], "resolves outside the project root")

    def test_reject_target_outside_root(self):
        other = os.path.join(self.tmp.name, "other")
        write(other, "Wallet.sol", WALLET.format(imp="./IERC20.sol"))
        self.assert_rejected([other, "--root", "."], "outside the project root")

    def test_remappings_needs_root(self):
        write(self.root, "src/Wallet.sol", WALLET.format(imp="./IERC20.sol"))
        write(self.root, "r.txt", "@x/=lib/x/\n")
        self.assert_rejected(["src", "--remappings", "r.txt"], "--remappings needs --root")


if __name__ == "__main__":
    unittest.main(verbosity=2)
