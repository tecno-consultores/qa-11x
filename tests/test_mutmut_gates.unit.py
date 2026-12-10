# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Pruebas unitarias para mutmut_gates.py.example (FastAPI y Python, B-021)."""

from __future__ import annotations

import importlib.machinery
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
FASTAPI_GATES = REPO_ROOT / "fastapi" / "mutmut_gates.py.example"
PYTHON_GATES = REPO_ROOT / "python" / "mutmut_gates.py.example"


def _load_gates_module(path: Path, name: str) -> ModuleType:
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    mod = ModuleType(name)
    mod.__file__ = str(path)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


class TestMutmutGates(unittest.TestCase):
    """Valida parser v3/v2, fail-closed pyproject, Django, timeouts y exit codes."""

    def setUp(self) -> None:
        self.mod = _load_gates_module(FASTAPI_GATES, "_test_fastapi_mutmut_gates")

    def test_fastapi_and_python_templates_stay_in_parity(self) -> None:
        fa_lines = FASTAPI_GATES.read_text(encoding="utf-8").splitlines()[4:]
        py_lines = PYTHON_GATES.read_text(encoding="utf-8").splitlines()[4:]
        self.assertEqual(fa_lines, py_lines)

    def test_parse_mutmut_v3_line_by_line_and_aliases(self) -> None:
        raw = (
            "src.app.x_fn__mutmut_1: killed\n"
            "src.app.x_fn__mutmut_2: caught by type check\n"
            "src.app.x_fn__mutmut_3: survived\n"
            "src.app.x_fn__mutmut_4: no tests\n"
            "src.app.x_fn__mutmut_5: timeout\n"
            "src.app.x_fn__mutmut_6: suspicious\n"
            "src.app.x_fn__mutmut_7: skipped\n"
            "src.app.x_fn__mutmut_8: not checked\n"
            "test_killed: 999  # ruido que no debe confundirse con resumen\n"
        )
        summary = self.mod.parse_mutmut_results(raw)
        self.assertEqual(summary.killed, 2)
        self.assertEqual(summary.survived, 2)
        self.assertEqual(summary.timeout, 1)
        self.assertEqual(summary.suspicious, 1)
        self.assertEqual(summary.skipped, 1)
        self.assertEqual(summary.not_checked, 1)
        self.assertEqual(summary.evaluable, 5)

    def test_parse_mutmut_v2_anchored_summary_fallback(self) -> None:
        raw = (
            "Killed: 8\n"
            "Survived: 1\n"
            "Suspicious: 1\n"
            "Timeout: 2\n"
            "Not checked: 3\n"
            "Caught by type check: 1\n"
            "No tests: 0\n"
        )
        summary = self.mod.parse_mutmut_results(raw)
        self.assertEqual(summary.killed, 9)
        self.assertEqual(summary.survived, 1)
        self.assertEqual(summary.suspicious, 1)
        self.assertEqual(summary.timeout, 2)
        self.assertEqual(summary.not_checked, 3)

    def test_verify_execution_contracts_fails_closed_and_supports_django(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qa11x_mutmut_") as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                self.mod.verify_execution_contracts(root / "pyproject.toml")

            pyproj = root / "pyproject.toml"
            pyproj.write_text(
                '[tool.mutmut]\nsource_paths = ["src_legacy/"]\n', encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                self.mod.verify_execution_contracts(pyproj)

            pyproj.write_text(
                '[tool.mutmut]\nsource_paths = ["orders/"]\n', encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                self.mod.verify_execution_contracts(pyproj)

            (root / "manage.py").write_text("# django\n", encoding="utf-8")
            timeout_s = self.mod.verify_execution_contracts(pyproj)
            self.assertEqual(timeout_s, 30)

            pyproj.write_text(
                '[tool.mutmut]\nsource_paths = ["tests/"]\n', encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                self.mod.verify_execution_contracts(pyproj)

    def test_timeout_env_validation_and_nonzero_subprocess_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qa11x_mutmut_to_") as tmp:
            pyproj = Path(tmp) / "pyproject.toml"
            pyproj.write_text(
                '[tool.mutmut]\nsource_paths = ["src/"]\n', encoding="utf-8"
            )
            with patch.dict(os.environ, {"MUTMUT_BASELINE_TIMEOUT_SEC": "12"}):
                self.assertEqual(self.mod.verify_execution_contracts(pyproj), 12)
            with patch.dict(os.environ, {"MUTMUT_BASELINE_TIMEOUT_SEC": "0"}):
                with self.assertRaises(ValueError):
                    self.mod.verify_execution_contracts(pyproj)
            with patch.dict(os.environ, {"MUTMUT_BASELINE_TIMEOUT_SEC": "60"}):
                with self.assertRaises(ValueError):
                    self.mod.verify_execution_contracts(pyproj)

        err_proc = subprocess.CompletedProcess(
            args=["mutmut", "results"], returncode=2, stdout="", stderr="db corrupt"
        )
        with patch.object(self.mod.subprocess, "run", return_value=err_proc) as mocked:
            with self.assertRaises(RuntimeError):
                self.mod._load_mutmut_output(None, timeout_s=12)
            self.assertEqual(mocked.call_args.kwargs["timeout"], 12)

    def test_fallback_when_all_option_unsupported_and_cli_main(self) -> None:
        no_opt = subprocess.CompletedProcess(
            args=["mutmut", "results", "--all", "true"],
            returncode=2,
            stdout="",
            stderr="Error: No such option: --all",
        )
        ok_proc = subprocess.CompletedProcess(
            args=["mutmut", "results"],
            returncode=0,
            stdout="src.a__mutmut_1: killed\nsrc.a__mutmut_2: killed\n",
            stderr="",
        )
        with patch.object(self.mod.subprocess, "run", side_effect=[no_opt, ok_proc]):
            out = self.mod._load_mutmut_output(None, timeout_s=15)
            self.assertIn("killed", out)

        with tempfile.TemporaryDirectory(prefix="qa11x_mutmut_cli_") as tmp:
            root = Path(tmp)
            pyproj = root / "pyproject.toml"
            pyproj.write_text(
                '[tool.mutmut]\nsource_paths = ["src/"]\n', encoding="utf-8"
            )
            rep = root / "report.txt"
            rep.write_text(
                "src.m__1: killed\nsrc.m__2: killed\nsrc.m__3: killed\n"
                "src.m__4: killed\nsrc.m__5: survived\n",
                encoding="utf-8",
            )
            rc = self.mod.main(
                [
                    "--pyproject",
                    str(pyproj),
                    "--report-file",
                    str(rep),
                    "--tests-pkg",
                    "json",
                ]
            )
            self.assertEqual(rc, 0)

            rep.write_text("src.m__1: survived\n", encoding="utf-8")
            rc_fail = self.mod.main(
                [
                    "--pyproject",
                    str(pyproj),
                    "--report-file",
                    str(rep),
                    "--tests-pkg",
                    "json",
                ]
            )
            self.assertEqual(rc_fail, 1)


if __name__ == "__main__":
    unittest.main()
