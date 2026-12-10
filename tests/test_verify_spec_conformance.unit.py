#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pruebas unitarias deterministas para .agents/scripts/verify_spec_conformance.py."""

from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / ".agents" / "scripts" / "verify_spec_conformance.py"


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "verify_spec_conformance", SCRIPT_PATH
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


vsc = _load_module()


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(
        ["git", "config", "user.email", "qa@example.com"], cwd=root, check=True
    )
    subprocess.run(["git", "config", "user.name", "QA 11X"], cwd=root, check=True)


def _write_nominal_spec(
    root: Path, rel_spec: str = "docs/specs/features/orders.spec.md"
) -> None:
    src = root / "src" / "orders.py"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_text(
        "def create_order():\n    return 201\n\ndef reject_dup():\n    return 409\n",
        encoding="utf-8",
    )

    tst = root / "tests" / "test_orders.unit.py"
    tst.parent.mkdir(parents=True, exist_ok=True)
    tst.write_text(
        "# REQ-001 REQ-002\n"
        "def test_req_001():\n    assert True\n\n"
        "def test_req_002():\n    assert True\n",
        encoding="utf-8",
    )

    spec_file = root / rel_spec
    spec_file.parent.mkdir(parents=True, exist_ok=True)
    spec_file.write_text(
        "# Feature Spec: Orders\n\n"
        "- **Spec-ID:** SPEC-ORDERS\n"
        "- **Status:** APPROVED\n"
        "- **Origin:** FORWARD\n"
        "- **Scope:** `src/orders.py`\n\n"
        "## 1. Requirements (EARS)\n"
        "- **REQ-001** `[MUST]` (`Event-driven`): WHEN client posts order "
        "THE SYSTEM SHALL respond in <= 250ms.\n"
        "- **REQ-002** `[MUST]` (`Unwanted`): IF duplicate key "
        "THEN THE SYSTEM SHALL return 409.\n\n"
        "## 2. Conformance Matrix\n"
        "| REQ-ID | Priority | Status | Implementation | Verification Test "
        "| Notes |\n"
        "| :--- | :---: | :---: | :--- | :--- | :--- |\n"
        "| REQ-001 | MUST | PASS | `src/orders.py:L1` "
        "| `tests/test_orders.unit.py:L2` | ok |\n"
        "| REQ-002 | MUST | PASS | `src/orders.py:L4` "
        "| `tests/test_orders.unit.py:L5` | ok |\n",
        encoding="utf-8",
    )


class TestVerifySpecConformance(unittest.TestCase):
    """Cobertura trimodal y edge cases de verify_spec_conformance.py."""

    def test_skipped_when_no_specs_and_clean_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = vsc.main(["--workspace", str(root), "--exit-skipped-code", "20"])
            self.assertEqual(rc, 20)
            self.assertIn("SKIPPED", buf.getvalue())

    def test_load_spec_config_handles_invalid_and_custom_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".qa-11x.json").write_text("{bad", encoding="utf-8")
            cfg = vsc.load_spec_config(root)
            self.assertEqual(cfg.specs_dir, vsc.DEFAULT_SPECS_DIR)
            self.assertFalse(cfg.require_feature_specs)

            (root / ".qa-11x.json").write_text("[]", encoding="utf-8")
            self.assertEqual(
                vsc.load_spec_config(root).specs_dir, vsc.DEFAULT_SPECS_DIR
            )

            (root / ".qa-11x.json").write_text(
                json.dumps({"specsDir": "../escape", "requireFeatureSpecs": True}),
                encoding="utf-8",
            )
            cfg_bad = vsc.load_spec_config(root)
            self.assertEqual(cfg_bad.specs_dir, vsc.DEFAULT_SPECS_DIR)
            self.assertTrue(cfg_bad.require_feature_specs)

            (root / ".qa-11x.json").write_text(
                json.dumps(
                    {"specsDir": "./custom/specs/", "requireFeatureSpecs": False}
                ),
                encoding="utf-8",
            )
            self.assertEqual(vsc.load_spec_config(root).specs_dir, "custom/specs")

    def test_approved_spec_with_real_code_and_tagged_test_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            _write_nominal_spec(root)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = vsc.main(["--workspace", str(root), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "PASSED")
            self.assertEqual(
                payload["specs_checked"], ["docs/specs/features/orders.spec.md"]
            )

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = vsc.main(
                    [
                        "--workspace",
                        str(root),
                        "--spec",
                        "docs/specs/features/orders.spec.md",
                    ]
                )
            self.assertEqual(rc2, 0)
            self.assertIn("trazabilidad física", buf2.getvalue())

    def test_checkpoint_spec_path_and_draft_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            draft_path = root / "docs" / "specs" / "features" / "legacy.spec.md"
            draft_path.parent.mkdir(parents=True, exist_ok=True)
            draft_path.write_text(
                "# Feature Spec: Legacy\n"
                "- **Status:** DRAFT\n"
                "- **Origin:** BACKFILL_AS_BUILT\n\n"
                "- **REQ-001** `[MUST]`: THE SYSTEM SHALL preserve legacy IDs.\n",
                encoding="utf-8",
            )
            report_docs = vsc.audit_workspace_specs(root)
            self.assertEqual(report_docs.status, "PASSED")
            self.assertTrue(
                any("DRAFT_PENDING_HUMAN_REVIEW" in w for w in report_docs.warnings)
            )

            ckpt = root / ".agents" / ".cache" / "session_checkpoint.json"
            ckpt.parent.mkdir(parents=True, exist_ok=True)
            ckpt.write_text(
                json.dumps(
                    {
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/features/legacy.spec.md",
                    }
                ),
                encoding="utf-8",
            )
            report_ckpt = vsc.audit_workspace_specs(root)
            self.assertEqual(report_ckpt.status, "FAILED")
            self.assertTrue(
                any("BACKFILL_AS_BUILT" in b for b in report_ckpt.blockers)
            )

            ckpt.write_text("{corrupt", encoding="utf-8")
            self.assertIsNone(vsc._read_checkpoint_spec_path(root))

            # Certified-clean checkpoint does not expose active spec_path
            ckpt.write_text(
                json.dumps(
                    {
                        "status": "CERTIFIED_CLEAN",
                        "spec_path": "docs/specs/features/legacy.spec.md",
                    }
                ),
                encoding="utf-8",
            )
            self.assertIsNone(vsc._read_checkpoint_spec_path(root))

    def test_spec_missing_01_warning_and_strict_blocker_on_full_11x(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            route_file = root / "src" / "routes" / "billing.py"
            route_file.parent.mkdir(parents=True, exist_ok=True)
            route_file.write_text("def pay():\n    return 200\n", encoding="utf-8")

            rep_warn = vsc.audit_workspace_specs(root)
            self.assertEqual(rep_warn.status, "SKIPPED")
            self.assertTrue(any("SPEC-MISSING-01" in w for w in rep_warn.warnings))

            # Human output prints warning before SKIPPED line
            buf_warn = io.StringIO()
            with redirect_stdout(buf_warn):
                rc_warn = vsc.main(["--workspace", str(root)])
            self.assertEqual(rc_warn, 20)
            self.assertIn("SPEC-MISSING-01", buf_warn.getvalue())

            (root / ".qa-11x.json").write_text(
                json.dumps({"requireFeatureSpecs": True}), encoding="utf-8"
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = vsc.main(["--workspace", str(root)])
            self.assertEqual(rc, 1)
            self.assertIn("SPEC-MISSING-01", buf.getvalue())

    def test_detects_hallucinated_refs_and_matrix_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            src = root / "src" / "app.py"
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_text("x = 1\n", encoding="utf-8")
            tst = root / "tests" / "test_app.unit.py"
            tst.parent.mkdir(parents=True, exist_ok=True)
            tst.write_text("def test_generic():\n    assert True\n", encoding="utf-8")

            spec_file = root / "docs" / "specs" / "features" / "bad.spec.md"
            spec_file.parent.mkdir(parents=True, exist_ok=True)
            spec_file.write_text(
                "```markdown\n- **REQ-999**: fenced example ignored\n```\n"
                "- **Status:** APPROVED\n"
                "- **Origin:** INVALID_ORG\n"
                "DELTA_PENDING\n"
                "- **REQ-001** `[MUST]`: fast without modal or number\n"
                "- **REQ-001** `[MUST]`: THE SYSTEM SHALL duplicate id\n"
                "- **REQ-002** `[MUST]`: THE SYSTEM SHALL handle only happy path\n"
                "- **REQ-003** `[MUST]`: THE SYSTEM SHALL have out-of-range line\n"
                "- **REQ-004** `[MUST]`: THE SYSTEM SHALL have unapproved delta\n"
                "- **REQ-005** `[MUST]`: THE SYSTEM SHALL have missing test file\n"
                "- **REQ-006** `[MUST]`: THE SYSTEM SHALL reuse retired id\n"
                "- **REQ-007** `[MUST]`: THE SYSTEM SHALL have invalid row status\n"
                "- **REQ-008** `[SHOULD]`: THE SYSTEM SHALL be optional pending\n"
                "- **REQ-009** `[MUST]`: THE SYSTEM SHALL block priority downgrade\n"
                "- **REQ-010** `[MUST]`: THE SYSTEM SHALL block self spec citation\n\n"
                "| REQ-ID | Priority | Status | Implementation | Verification Test "
                "| Notes |\n"
                "| :--- | :---: | :---: | :--- | :--- | :--- |\n"
                "| REQ-001 | MUST | PENDING | `TBD` | `TBD` | |\n"
                "| REQ-003 | MUST | PASS | `src/app.py:L99` "
                "| `tests/test_app.unit.py:L1` | |\n"
                "| REQ-004 | MUST | DEVIATION | `src/app.py:L1` "
                "| `tests/test_app.unit.py:L1` | nope |\n"
                "| REQ-005 | MUST | PASS | `TBD` | `tests/missing.py:L1` | |\n"
                "| REQ-006 | MUST | RETIRED | `src/app.py:L1` "
                "| `tests/test_app.unit.py:L1` | |\n"
                "| REQ-007 | MUST | BOGUS | `src/app.py:L1` "
                "| `tests/test_app.unit.py:L1` | |\n"
                "| REQ-008 | SHOULD | PENDING | `TBD` | `TBD` | |\n"
                "| REQ-009 | SHOULD | MISSING | `TBD` | `TBD` | |\n"
                "| REQ-010 | MUST | PASS | `src/app.py:L1` "
                "| `docs/specs/features/bad.spec.md:L1` | |\n",
                encoding="utf-8",
            )
            blockers, _ = vsc.validate_single_spec(
                root,
                "docs/specs/features/bad.spec.md",
                has_prod_changes=True,
                from_checkpoint=False,
            )
            joined = "\n".join(blockers)
            self.assertIn("Origin", joined)
            self.assertIn("DELTA_PENDING", joined)
            self.assertIn("ID duplicado 'REQ-001'", joined)
            self.assertIn("sintaxis EARS", joined)
            self.assertIn("adverbio no medible", joined)
            self.assertIn("Unwanted", joined)
            self.assertIn("'REQ-002' falta en la Matriz", joined)
            self.assertIn("fuera de rango", joined)
            self.assertIn("no contiene token literal 'REQ-003'", joined)
            self.assertIn("deriva sin aprobar", joined)
            self.assertIn("referencia inválida 'TBD'", joined)
            self.assertIn("archivo no encontrado", joined)
            self.assertIn("ID retirado 'REQ-006'", joined)
            self.assertIn("estado inválido 'BOGUS'", joined)
            self.assertIn("requisito MUST 'REQ-009' incompleto", joined)
            self.assertIn("propia especificación", joined)

    def test_security_traversal_symlink_missing_headers_and_superseded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            b_trav, _ = vsc.validate_single_spec(
                root,
                "../outside.spec.md",
                has_prod_changes=False,
                from_checkpoint=False,
            )
            self.assertTrue(any("SEC-PATH-01" in e for e in b_trav))

            b_miss, _ = vsc.validate_single_spec(
                root,
                "./docs/specs/features/nope.spec.md",
                has_prod_changes=False,
                from_checkpoint=False,
            )
            self.assertTrue(any("no encontrada" in e for e in b_miss))

            target = root / "real.md"
            target.write_text("- **Status:** SUPERSEDED\n", encoding="utf-8")
            link = root / "link.spec.md"
            link.symlink_to(target)
            b_sym, _ = vsc.validate_single_spec(
                root, "link.spec.md", has_prod_changes=False, from_checkpoint=False
            )
            self.assertTrue(any("Symlink no permitido" in e for e in b_sym))

            empty_spec = root / "empty.spec.md"
            empty_spec.write_text("# Empty\n", encoding="utf-8")
            b_empty, _ = vsc.validate_single_spec(
                root, "empty.spec.md", has_prod_changes=False, from_checkpoint=False
            )
            self.assertTrue(any("Status:" in e for e in b_empty))
            self.assertTrue(any("ningún requisito" in e for e in b_empty))

            sup = root / "sup.spec.md"
            sup.write_text(
                "- **Status:** SUPERSEDED\n"
                "- **REQ-001**: THE SYSTEM SHALL retire old API.\n",
                encoding="utf-8",
            )
            b_sup, w_sup = vsc.validate_single_spec(
                root, "sup.spec.md", has_prod_changes=False, from_checkpoint=False
            )
            self.assertEqual(b_sup, [])
            self.assertEqual(w_sup, [])

            self.assertEqual(vsc._extract_porcelain_entry("x"), "")
            self.assertEqual(
                vsc._extract_porcelain_entry("D  docs/specs/features/old.spec.md"), ""
            )
            self.assertEqual(vsc._extract_porcelain_entry("R  a.py -> b.py"), "b.py")
            self.assertEqual(vsc._collect_git_changed_files(root), [])
            self.assertFalse(vsc._is_prod_code_file(".agents/x.py"))
            self.assertFalse(vsc._is_prod_code_file("README.md"))
            self.assertFalse(vsc._is_prod_code_file("tests/test_a.py"))
            self.assertTrue(vsc._is_prod_code_file("src/core.py"))
            self.assertTrue(vsc._is_prod_code_file("app/contest.php"))
            self.assertTrue(vsc._is_prod_code_file("src/latest.cs"))
            self.assertTrue(
                vsc._is_full_11x_prod_diff(["a.py", "b.py", "c.py", "d.py"])
            )

            bad_ref_errs = vsc._verify_file_line_ref(root, "../etc/passwd:L1", "test")
            self.assertTrue(any("SEC-PATH-01" in e for e in bad_ref_errs))

            # Defense-in-depth relative_to escape and subprocess OSError fallback
            orig_resolve = Path.resolve

            def _fake_resolve(path_self: Path, strict: bool = False) -> Path:
                if path_self.name == "escape.md":
                    return Path("/outside/escape.md")
                return orig_resolve(path_self, strict=strict)

            with patch.object(Path, "resolve", _fake_resolve):
                res_p, res_err = vsc._assert_safe_rel_file(root, "escape.md")
                self.assertIsNone(res_p)
                self.assertIn("fuera del workspace", res_err or "")

            with patch.object(
                vsc.subprocess, "run", side_effect=OSError("git missing")
            ):
                self.assertEqual(vsc._collect_git_changed_files(root), [])

    def test_comma_separated_multi_file_refs_rx06(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
            (root / "src" / "b.py").write_text("y = 2\n", encoding="utf-8")
            (root / "tests" / "test_ab.py").write_text(
                "# REQ-001\nassert True\n", encoding="utf-8"
            )
            spec_rel = "docs/specs/features/rx06.spec.md"
            spec_path = root / spec_rel
            spec_path.parent.mkdir(parents=True, exist_ok=True)
            tpl = (
                "# Feature Spec: RX06\n\n"
                "- **Spec-ID:** SPEC-RX06\n"
                "- **Status:** APPROVED\n"
                "- **Origin:** FORWARD\n"
                "- **Scope:** `src/a.py`, `src/b.py`\n\n"
                "## 1. Requirements (EARS)\n"
                "- **REQ-001** `[MUST]` (`Ubiquitous`): "
                "THE SYSTEM SHALL check refs.\n\n"
                "## 2. Conformance Matrix\n"
                "| REQ-ID | Priority | Status | Implementation | Verification Test "
                "| Notes |\n"
                "| :--- | :---: | :---: | :--- | :--- | :--- |\n"
                "| REQ-001 | MUST | PASS | {impl} | {test} | ok |\n"
            )
            spec_path.write_text(
                tpl.format(
                    impl="`src/a.py:L1`, `src/b.py:L1`",
                    test="`tests/test_ab.py:L1`",
                ),
                encoding="utf-8",
            )
            errs, _ = vsc.validate_single_spec(
                root, spec_rel, has_prod_changes=False, from_checkpoint=False
            )
            self.assertEqual(errs, [])

            spec_path.write_text(
                tpl.format(
                    impl="`src/a.py:L1`, `src/missing.py:L1`",
                    test="`tests/test_ab.py:L1`",
                ),
                encoding="utf-8",
            )
            errs_miss, _ = vsc.validate_single_spec(
                root, spec_rel, has_prod_changes=False, from_checkpoint=False
            )
            self.assertTrue(any("src/missing.py" in e for e in errs_miss))

            spec_path.write_text(
                tpl.format(
                    impl="`src/a.py:L1`",
                    test=f"`tests/test_ab.py:L1`, `{spec_rel}:L1`",
                ),
                encoding="utf-8",
            )
            errs_self, _ = vsc.validate_single_spec(
                root, spec_rel, has_prod_changes=False, from_checkpoint=False
            )
            self.assertTrue(any("propia especificación" in e for e in errs_self))

            self.assertEqual(vsc._split_file_line_refs(" , "), [""])
            self.assertTrue(
                any(
                    "referencia inválida" in e
                    for e in vsc._verify_file_line_ref(root, "", "x")
                )
            )


if __name__ == "__main__":
    unittest.main()
