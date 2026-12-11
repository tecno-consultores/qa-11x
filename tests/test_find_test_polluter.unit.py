# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pruebas unitarias para .agents/scripts/find_test_polluter.py (REQ-008)."""

from __future__ import annotations

import io
import json
import runpy
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

_SCRIPTS_DIR = str(Path(__file__).resolve().parent.parent / ".agents" / "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import find_test_polluter as ftp  # noqa: E402


def _create_dummy_tests(root: Path, count: int) -> list[str]:
    tests_dir = root / "tests"
    tests_dir.mkdir(parents=True, exist_ok=True)
    rels: list[str] = []
    for idx in range(count):
        f = tests_dir / f"test_mod_{idx:02d}.py"
        f.write_text(f"def test_{idx}(): assert True\n", encoding="utf-8")
        rels.append(f"tests/test_mod_{idx:02d}.py")
    return rels


def test_binary_bisection_isolates_polluter_in_log_n_runs_req_008(
    tmp_path: Path,
) -> None:
    """REQ-008: aísla el archivo contaminante en O(log N) ejecuciones."""
    files = _create_dummy_tests(tmp_path, 8)
    artifact = tmp_path / ".stray.tmp"
    culprit = "tests/test_mod_05.py"

    def runner(batch: list[str]) -> int:
        if culprit in batch:
            artifact.write_text("polluted\n", encoding="utf-8")
        return 0

    res = ftp.find_polluter(
        tmp_path, ".stray.tmp", files, runner, clean_between_runs=True
    )
    assert res.status == "FOUND"
    assert res.polluter == culprit
    assert res.mode == "binary"
    assert res.runs_executed == 4  # 1 full check + log2(8)=3 splits
    assert not artifact.exists()


def test_linear_scan_clean_preexisting_and_no_tests_req_008(tmp_path: Path) -> None:
    """REQ-008: cubre modos linear, CLEAN, PREEXISTING y NO_TESTS."""
    files = _create_dummy_tests(tmp_path, 4)
    dir_artifact = tmp_path / "stray_dir"

    def clean_runner(_batch: list[str]) -> int:
        return 0

    clean_bin = ftp.find_polluter(tmp_path, "stray_dir", files, clean_runner)
    assert clean_bin.status == "CLEAN"
    assert clean_bin.runs_executed == 1

    clean_lin = ftp.find_polluter(
        tmp_path, "stray_dir", files, clean_runner, linear=True
    )
    assert clean_lin.status == "CLEAN"
    assert clean_lin.runs_executed == 4

    no_tests = ftp.find_polluter(tmp_path, "stray_dir", [], clean_runner)
    assert no_tests.status == "NO_TESTS"

    def dir_polluter(batch: list[str]) -> int:
        if "tests/test_mod_02.py" in batch:
            dir_artifact.mkdir(exist_ok=True)
            (dir_artifact / "junk.txt").write_text("x", encoding="utf-8")
        return 0

    found_lin = ftp.find_polluter(
        tmp_path,
        "stray_dir",
        files,
        dir_polluter,
        linear=True,
        clean_between_runs=True,
    )
    assert found_lin.status == "FOUND"
    assert found_lin.polluter == "tests/test_mod_02.py"
    assert found_lin.runs_executed == 3
    assert not dir_artifact.exists()

    # Preexisting artifact aborts before executing any test
    dir_artifact.mkdir(exist_ok=True)
    pre = ftp.find_polluter(tmp_path, "stray_dir", files, clean_runner)
    assert pre.status == "PREEXISTING"
    assert pre.runs_executed == 0


def test_security_path_confinement_and_command_builder_req_008(tmp_path: Path) -> None:
    """REQ-008: rechaza path traversal, absolutos, symlinks externos y cmd vacío."""
    for bad in ("", "  ", "/etc/passwd", "../escape.txt", "a\x00b", "."):
        with pytest.raises(ValueError, match="SEC-PATH-01"):
            ftp.validate_confined_relative_path(tmp_path, bad, "artifact")

    outside = tmp_path.parent / "outside_polluter_target.txt"
    outside.write_text("ext", encoding="utf-8")
    try:
        link = tmp_path / "escape_link"
        link.symlink_to(outside)
        with pytest.raises(ValueError, match="SEC-PATH-01"):
            ftp.validate_confined_relative_path(tmp_path, "escape_link", "artifact")
    finally:
        outside.unlink(missing_ok=True)

    with pytest.raises(ValueError, match="SEC-PATH-01"):
        ftp.discover_test_files(tmp_path, "../tests/*.py")

    with pytest.raises(ValueError, match="vacío"):
        ftp.build_batch_command("   ", ["a.py"])

    assert ftp.build_batch_command("pytest -q {tests}", ["a.py", "b.py"]) == [
        "pytest",
        "-q",
        "a.py",
        "b.py",
    ]
    assert ftp.build_batch_command("pytest -q", ["a.py"]) == ["pytest", "-q", "a.py"]


def test_cli_main_subprocess_execution_json_and_errors_req_008(tmp_path: Path) -> None:
    """REQ-008: valida CLI real (shell=False), --json, CLEAN, FOUND y ERROR."""
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir(parents=True)
    (tests_dir / "test_a.py").write_text("print('ok')\n", encoding="utf-8")
    (tests_dir / "test_b.py").write_text(
        "from pathlib import Path\nPath('.leak').write_text('1', encoding='utf-8')\n",
        encoding="utf-8",
    )

    # Create a tiny helper script to run each file listed in {tests}
    runner_py = tmp_path / "run_batch.py"
    runner_py.write_text(
        "import sys\n"
        "for path in sys.argv[1:]:\n"
        "    exec(compile(open(path, encoding='utf-8').read(), path, 'exec'), {})\n",
        encoding="utf-8",
    )
    cmd = f"{sys.executable} {runner_py.as_posix()} {{tests}}"

    buf_found = io.StringIO()
    with redirect_stdout(buf_found):
        rc_found = ftp.main(
            [
                "--root",
                str(tmp_path),
                "--artifact",
                ".leak",
                "--glob",
                "tests/test_*.py",
                "--cmd-template",
                cmd,
                "--clean-between-runs",
                "--json",
            ]
        )
    assert rc_found == 1
    payload = json.loads(buf_found.getvalue())
    assert payload["status"] == "FOUND"
    assert payload["polluter"] == "tests/test_b.py"

    # Clean case (artifact never created)
    buf_clean = io.StringIO()
    with redirect_stdout(buf_clean):
        rc_clean = ftp.main(
            [
                "--root",
                str(tmp_path),
                "--artifact",
                ".never_created",
                "--glob",
                "tests/test_*.py",
                "--cmd-template",
                cmd,
            ]
        )
    assert rc_clean == 0
    assert "[CLEAN]" in buf_clean.getvalue()

    # Path traversal CLI error -> exit 2
    buf_err = io.StringIO()
    with redirect_stdout(buf_err):
        rc_err = ftp.main(
            [
                "--root",
                str(tmp_path),
                "--artifact",
                "../evil",
                "--glob",
                "tests/test_*.py",
                "--json",
            ]
        )
    assert rc_err == 2
    assert json.loads(buf_err.getvalue())["status"] == "ERROR"


def test_cli_entrypoint_dunder_main_req_008(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-008: ejecuta el entrypoint __main__ en proceso para cobertura 100%."""
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "find_test_polluter.py",
            "--root",
            str(tmp_path),
            "--artifact",
            "../evil",
            "--glob",
            "tests/test_*.py",
            "--json",
        ],
    )
    buf = io.StringIO()
    with redirect_stdout(buf), pytest.raises(SystemExit) as exc_info:
        runpy.run_path(str(Path(ftp.__file__).resolve()), run_name="__main__")
    assert exc_info.value.code == 2
