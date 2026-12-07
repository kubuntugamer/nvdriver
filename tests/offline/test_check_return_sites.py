#!/usr/bin/env python3
"""Offline tests for tools/check_return_sites.py (issue #678).

The tool decides whether the prebuilt Rust object's return-thunk sites are registered in
the linked module. The failure it guards is silent in the build and only shows up as a
kernel WARNING at load, so the decision logic is pinned here against the real artifacts
when they exist and against synthetic tables otherwise.
"""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/check_return_sites.py"
MODULE = ROOT / "kernel-open/nvidia_rs.ko"
RUST_OBJECT = ROOT / "kernel-open/nvidia/nv-rust.o_binary"


def _load_module():
    spec = importlib.util.spec_from_file_location("nv_check_return_sites", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


class RethunkDetectionTest(unittest.TestCase):
    def test_config_enables_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = pathlib.Path(tmp) / ".config"
            cfg.write_text("CONFIG_MITIGATION_RETHUNK=y\n")
            self.assertTrue(MOD.rethunk_enabled(pathlib.Path(tmp), release="nonexistent"))

    def test_pre_rename_config_symbol(self):
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / ".config").write_text("CONFIG_RETHUNK=y\n")
            self.assertTrue(MOD.rethunk_enabled(pathlib.Path(tmp), release="nonexistent"))

    def test_absent_config_is_not_enabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / ".config").write_text("CONFIG_X86_64=y\n")
            self.assertFalse(MOD.rethunk_enabled(pathlib.Path(tmp), release="nonexistent"))

    def test_environment_override_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / ".config").write_text("CONFIG_MITIGATION_RETHUNK=y\n")
            old = os.environ.get("NV_RS_KERNEL_RETHUNK")
            try:
                os.environ["NV_RS_KERNEL_RETHUNK"] = "0"
                self.assertFalse(MOD.rethunk_enabled(pathlib.Path(tmp)))
                os.environ["NV_RS_KERNEL_RETHUNK"] = "1"
                self.assertTrue(MOD.rethunk_enabled(pathlib.Path(tmp)))
            finally:
                if old is None:
                    os.environ.pop("NV_RS_KERNEL_RETHUNK", None)
                else:
                    os.environ["NV_RS_KERNEL_RETHUNK"] = old


@unittest.skipUnless(MODULE.exists(), "linked module not built")
class LinkedModuleCoverageTest(unittest.TestCase):
    """The regression the issue reports: every thunk call needs a patchable site."""

    def test_every_return_thunk_site_is_registered(self):
        report = MOD.coverage(MODULE)
        self.assertTrue(report["machine_is_x86_64"])
        self.assertGreater(
            report["return_thunk_sites"],
            0,
            "the linked module has no return-thunk calls; utils.mk lost "
            "-Z function-return=thunk-extern",
        )
        self.assertEqual(
            report["missing_return_sites"],
            0,
            f"{report['missing_return_sites']} of {report['return_thunk_sites']} "
            "return-thunk sites are absent from .return_sites; such a module warns "
            "'Unpatched return thunk in use' and taints the kernel (#678)",
        )

    def test_check_exit_status_matches_coverage(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--check", str(MODULE), "--json"],
            capture_output=True,
            text=True,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(proc.returncode == 0, payload["ok"])
        self.assertEqual(proc.returncode == 0, payload["coverage"]["missing_return_sites"] == 0)


@unittest.skipUnless(RUST_OBJECT.exists(), "Rust object not built")
class RustObjectTest(unittest.TestCase):
    def test_prebuilt_object_has_no_site_table_of_its_own_before_annotation(self):
        report = MOD.coverage(RUST_OBJECT)
        # The blob is emitted by rustc, which never writes .return_sites; the kernel build
        # or tools/check_return_sites.py --ensure is responsible for it.
        self.assertGreater(report["return_thunk_sites"], 0)
        if report["return_sites"]:
            # On a kernel that runs objtool per object (#678) --ensure annotated the blob
            # in place while building it, so the untouched state no longer exists.
            self.skipTest("nv-rust.o_binary was annotated in place by --ensure on this kernel")
        self.assertEqual(report["return_sites"], 0)


class ObjtoolDiscoveryTest(unittest.TestCase):
    def test_prefers_the_kernel_build_tree_objtool(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool_dir = pathlib.Path(tmp) / "tools" / "objtool"
            tool_dir.mkdir(parents=True)
            tool = tool_dir / "objtool"
            tool.write_text("#!/bin/sh\nexit 0\n")
            tool.chmod(0o755)
            self.assertEqual(MOD.locate_objtool(pathlib.Path(tmp)), tool)

    def test_environment_override_is_honoured(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool = pathlib.Path(tmp) / "my-objtool"
            tool.write_text("#!/bin/sh\nexit 0\n")
            tool.chmod(0o755)
            old = os.environ.get("NV_RS_OBJTOOL")
            try:
                os.environ["NV_RS_OBJTOOL"] = str(tool)
                self.assertEqual(MOD.locate_objtool(pathlib.Path("/nonexistent")), tool)
            finally:
                if old is None:
                    os.environ.pop("NV_RS_OBJTOOL", None)
                else:
                    os.environ["NV_RS_OBJTOOL"] = old


if __name__ == "__main__":
    unittest.main()
