# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Tests de regresión Ola 1B.3d para R-019, BX-02 y R-020 (Python)."""

from __future__ import annotations

import json
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / ".agents" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import _api_parity_frameworks as apf  # noqa: E402
import lint_workflows as lw  # noqa: E402
import verify_alembic_orm_parity as orm  # noqa: E402
import verify_spec_conformance as vsc  # noqa: E402


def _git_init_commit(repo: Path, msg: str) -> None:
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "GIT_AUTHOR_NAME": "QA",
        "GIT_AUTHOR_EMAIL": "qa@test.local",
        "GIT_COMMITTER_NAME": "QA",
        "GIT_COMMITTER_EMAIL": "qa@test.local",
    }
    if not (repo / ".git").exists():
        subprocess.run(["git", "init", "-b", "main"], cwd=repo, env=env, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, env=env, check=True)
    subprocess.run(
        ["git", "commit", "--no-verify", "-m", msg], cwd=repo, env=env, check=True
    )


def test_r019_bx02_python_polyglot_orm_chronology_union_prisma_php_and_multi_stack(
    tmp_path: Path,
) -> None:
    """R-019 + BX-02: EF Core cronológico, DbSet+[Table], Go subdir, Prisma, PHP."""
    # 1. EF Core DropTable across migrations + union of [Table] and DbSet<T>
    ef_root = tmp_path / "ef"
    (ef_root / "Data").mkdir(parents=True)
    (ef_root / "Migrations").mkdir(parents=True)
    (ef_root / "Data" / "AppDbContext.cs").write_text(
        '[Table("custom_users")] public class User {}\n'
        "public class AppDbContext {\n"
        "  public DbSet<User> Users { get; set; }\n"
        "  public DbSet<Order> Orders { get; set; }\n"
        "}\n",
        encoding="utf-8",
    )
    (ef_root / "Migrations" / "001_Init.cs").write_text(
        'migrationBuilder.CreateTable(name: "custom_users", columns: t => new {});\n'
        'migrationBuilder.CreateTable(name: "Orders", columns: t => new {});\n',
        encoding="utf-8",
    )
    (ef_root / "Migrations" / "002_DropOrders.cs").write_text(
        'migrationBuilder.DropTable(name: "Orders");\n',
        encoding="utf-8",
    )
    assert orm.main(target_root=ef_root, exit_skipped_code=2) == 1

    # 2. Multi-stack accumulation (passing EF Core must NOT skip failing Go/PHP)
    multi = tmp_path / "multi"
    (multi / "dotnet-svc" / "Data").mkdir(parents=True)
    (multi / "dotnet-svc" / "Migrations").mkdir(parents=True)
    (multi / "dotnet-svc" / "Data" / "Ctx.cs").write_text(
        "public class Ctx { public DbSet<Item> Items { get; set; } }\n",
        encoding="utf-8",
    )
    (multi / "dotnet-svc" / "Migrations" / "001_Init.cs").write_text(
        'migrationBuilder.CreateTable(name: "Items", columns: t => new {});\n',
        encoding="utf-8",
    )
    (multi / "go-svc" / "queries").mkdir(parents=True)
    (multi / "go-svc" / "migrations").mkdir(parents=True)
    (multi / "go-svc" / "go.mod").write_text("module demo\n", encoding="utf-8")
    (multi / "go-svc" / "queries" / "orders.sql").write_text(
        "SELECT * FROM go_orders;\n", encoding="utf-8"
    )
    (multi / "go-svc" / "migrations" / "001_init.up.sql").write_text(
        "CREATE TABLE go_other (id INT);\n", encoding="utf-8"
    )
    assert orm.main(target_root=multi, exit_skipped_code=2) == 1

    # 3. Prisma 2-level migrations + PHP Laravel collector
    prisma_php = tmp_path / "prisma-php"
    (prisma_php / "prisma" / "migrations" / "20260101_init").mkdir(parents=True)
    (prisma_php / "prisma" / "schema.prisma").write_text(
        'model Invoice {\n  id Int @id\n  @@map("invoices")\n}\n',
        encoding="utf-8",
    )
    (
        prisma_php / "prisma" / "migrations" / "20260101_init" / "migration.sql"
    ).write_text("CREATE TABLE invoices (id INT);\n", encoding="utf-8")
    (prisma_php / "app" / "Models").mkdir(parents=True)
    (prisma_php / "database" / "migrations").mkdir(parents=True)
    (prisma_php / "app" / "Models" / "Ticket.php").write_text(
        "<?php\nclass Ticket extends Model { protected $table = 'tickets'; }\n",
        encoding="utf-8",
    )
    (prisma_php / "database" / "migrations" / "001_init.php").write_text(
        "<?php\nSchema::create('tickets', function ($t) {});\n",
        encoding="utf-8",
    )
    assert orm.main(target_root=prisma_php, exit_skipped_code=2) == 0


def test_r020_python_spec_conformance_bootstrap_base_ref_duplicates_and_superseded(
    tmp_path: Path,
) -> None:
    """R-020: sys.path sin PYTHONPATH, --base-ref/diff CI, duplicados, SUPERSEDED."""
    # 1. CLI bootstrap without PYTHONPATH
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "verify_spec_conformance.py"), "--help"],
        cwd=tmp_path,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "--base-ref" in proc.stdout

    # 2. Clean CI commit diff detected automatically via --base-ref & HEAD~1 fallback
    repo = tmp_path / "ci-repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Init\n", encoding="utf-8")
    _git_init_commit(repo, "init")
    cfg_payload = {
        "schemaVersion": 3,
        "tier": "standard",
        "requireFeatureSpecs": True,
    }
    (repo / ".qa-11x.json").write_text(json.dumps(cfg_payload), encoding="utf-8")
    (repo / "src" / "routes").mkdir(parents=True)
    (repo / "src" / "routes" / "billing.py").write_text("x = 1\n", encoding="utf-8")
    _git_init_commit(repo, "add billing route")

    rep_clean = vsc.audit_workspace_specs(repo)
    assert rep_clean.status == "FAILED"
    assert any("SPEC-MISSING-01" in b for b in rep_clean.blockers)

    # 3. Duplicate matrix row, SUPERSEDED from checkpoint, bounded "be secure"
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_billing.py").write_text(
        "# REQ-001 REQ-002 REQ-003\n", encoding="utf-8"
    )
    spec_dir = repo / "docs" / "specs" / "features"
    spec_dir.mkdir(parents=True)
    impl_ref = "`src/routes/billing.py:L1`"
    test_ref = "`tests/test_billing.py:L1`"
    (spec_dir / "dup.spec.md").write_text(
        "- **Status:** APPROVED\n"
        "- **Origin:** FORWARD\n"
        "- **REQ-001** `[MUST]`: THE SYSTEM SHALL issue secure HttpOnly cookies.\n"
        "- **REQ-002** `[MUST]` (`Unwanted`): IF bad THEN THE SYSTEM SHALL reject.\n"
        "- **REQ-003** `[SHOULD]`: THE SYSTEM SHALL ser seguro.\n"
        "| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |\n"
        "| :--- | :---: | :---: | :--- | :--- | :--- |\n"
        f"| REQ-001 | MUST | PASS | {impl_ref} | {test_ref} | ok |\n"
        f"| REQ-001 | MUST | PASS | {impl_ref} | {test_ref} | dup |\n"
        f"| REQ-002 | MUST | PASS | {impl_ref} | {test_ref} | ok |\n"
        f"| REQ-003 | SHOULD | PASS | {impl_ref} | {test_ref} | ok |\n",
        encoding="utf-8",
    )
    blockers, _ = vsc.validate_single_spec(
        repo,
        "docs/specs/features/dup.spec.md",
        has_prod_changes=True,
        from_checkpoint=False,
    )
    assert not any("'REQ-001'" in b and "adverbio" in b for b in blockers)
    assert any("'REQ-003'" in b and "adverbio" in b for b in blockers)
    assert any("REQ-001" in b and "duplicad" in b.lower() for b in blockers)

    (spec_dir / "old.spec.md").write_text(
        "- **Status:** SUPERSEDED\n"
        "- **REQ-001** `[MUST]`: THE SYSTEM SHALL retire old route.\n",
        encoding="utf-8",
    )
    sup_blockers, _ = vsc.validate_single_spec(
        repo,
        "docs/specs/features/old.spec.md",
        has_prod_changes=True,
        from_checkpoint=True,
    )
    assert any("SUPERSEDED" in b for b in sup_blockers)


def test_ola1b_python_sys_path_and_sdd_workflows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cubre sys.path bootstrap, lint_workflows y SDD diff fallbacks."""
    orig_path = list(sys.path)
    try:
        sys.path[:] = [p for p in sys.path if Path(p).resolve() != SCRIPTS_DIR]
        runpy.run_path(str(SCRIPTS_DIR / "verify_diff_coverage.py"), run_name="_t_vdc")
        sys.path[:] = [p for p in sys.path if Path(p).resolve() != SCRIPTS_DIR]
        runpy.run_path(
            str(SCRIPTS_DIR / "verify_spec_conformance.py"), run_name="_t_vsc"
        )
    finally:
        sys.path[:] = orig_path

    wf_lines = [
        "uses: actions/checkout@v4",
        "- name: x",
        "  # comment",
        "  uses: a/b@v1",
    ]
    assert lw._find_step_start(wf_lines, 0, 0) == 0
    assert lw._find_step_start(wf_lines, 3, 2) == 1

    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    cands = vsc._build_base_ref_candidates("develop")
    assert cands[:2] == ["develop", "origin/main"]
    monkeypatch.setattr(
        vsc,
        "_run_git_stdout",
        lambda _ws, *args: "sha" if args[0] == "rev-parse" else None,
    )
    assert vsc._collect_git_diff_files(tmp_path, "develop") == []


def test_ola1b_python_polyglot_api_and_orm_edges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cubre bordes de _api_parity_frameworks y verify_alembic_orm_parity."""
    assert apf._nextjs_route_segments(()) is None
    cs_dir = tmp_path / "cs_edge"
    cs_dir.mkdir()
    (cs_dir / "Ctrl.cs").write_text(
        '[Route("api/[controller]")]\nclass ItemsController {\n'
        '  [HttpGet("~/root")] public void R() {}\n'
        '  [HttpGet("/abs")] public void A() {}\n}\n',
        encoding="utf-8",
    )
    cs_paths = {r[1] for r in apf.extract_dotnet_routes_from_scope(cs_dir, tmp_path)}
    assert "/root" in cs_paths and "/abs" in cs_paths

    java_dir = tmp_path / "java_edge"
    java_dir.mkdir()
    (java_dir / "C.java").write_text(
        '@RestController\n@RequestMapping("/api")\npublic class C {\n'
        '  @RequestMapping("/no-verb") public void skip() {}\n}\n',
        encoding="utf-8",
    )
    (java_dir / "NoPrefix.java").write_text(
        "@RestController\npublic class NoPrefix {\n"
        '  @GetMapping("/np") public void np() {}\n}\n',
        encoding="utf-8",
    )
    java_routes = apf.extract_java_routes_from_scope(java_dir, tmp_path)
    assert any(r[1] == "/np" for r in java_routes)

    poly = tmp_path / "poly_edge"
    (poly / "Data").mkdir(parents=True)
    (poly / "Data" / "Ctx.cs").write_text(
        'b.Entity<Acct>().ToTable("ef_accts");\n'
        "public DbSet<Acct> Accts { get; set; }\n",
        encoding="utf-8",
    )
    assert orm._collect_ef_core_parity(poly) is not None
    assert orm._has_go_marker_dir(tmp_path / "no_such_dir") is False

    empty_prisma = tmp_path / "empty_prisma"
    empty_prisma.mkdir()
    (empty_prisma / "schema.prisma").write_text("datasource db {}\n", encoding="utf-8")
    assert orm._collect_prisma_parity(empty_prisma) is None

    empty_php = tmp_path / "empty_php"
    empty_php.mkdir()
    (empty_php / "plain.php").write_text("<?php echo 1;\n", encoding="utf-8")
    assert orm._collect_php_orm_parity(empty_php) is None

    # Blocker #1: EF Core Up()/Down(), PHP up()/down(), -- +goose Down, relative "."
    rel_proj = tmp_path / "rel_updown"
    (rel_proj / "Data").mkdir(parents=True)
    (rel_proj / "Migrations").mkdir(parents=True)
    (rel_proj / "Data" / "Ctx.cs").write_text(
        "public class Ctx { public DbSet<Item> Items { get; set; } }\n",
        encoding="utf-8",
    )
    (rel_proj / "Migrations" / "001_Init.cs").write_text(
        "public class M1 {\n"
        "  public override void Up(MigrationBuilder mb) {\n"
        '    var s = "escaped \\" { brace }";\n'
        '    mb.CreateTable(name: "old_items", columns: t => new {});\n'
        '    mb.RenameTable(name: "old_items", newName: "Items");\n'
        "  }\n"
        "  public override void Down(MigrationBuilder mb) {\n"
        '    mb.DropTable(name: "Items");\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (rel_proj / "Migrations" / "002_Unclosed.cs").write_text(
        'public void Up(MigrationBuilder mb) { var s = "unclosed',
        encoding="utf-8",
    )
    (rel_proj / "Migrations" / "003_Abstract.cs").write_text(
        "public abstract void Up(MigrationBuilder mb);",
        encoding="utf-8",
    )
    (rel_proj / "prisma" / "migrations" / "01_init").mkdir(parents=True)
    (rel_proj / "prisma" / "schema.prisma").write_text(
        "model Account {\n  id Int @id\n}\n", encoding="utf-8"
    )
    (rel_proj / "prisma" / "migrations" / "01_init" / "migration.sql").write_text(
        "DROP TABLE IF EXISTS account;\n"
        "CREATE TABLE account (id INT);\n"
        "-- +goose Down\n"
        "DROP TABLE account;\n",
        encoding="utf-8",
    )
    (rel_proj / "app" / "Models").mkdir(parents=True)
    (rel_proj / "migrations").mkdir(parents=True)
    (rel_proj / "app" / "Models" / "Job.php").write_text(
        "<?php\nclass Job { protected $table = 'jobs'; }\n", encoding="utf-8"
    )
    (rel_proj / "migrations" / "001_jobs.php").write_text(
        "<?php\nclass CreateJobs {\n"
        "  public function up(): void {\n"
        "    Schema::create('old_jobs', fn() => null);\n"
        "    Schema::rename('old_jobs', 'jobs');\n"
        "  }\n"
        "  public function down(): void {\n"
        "    Schema::dropIfExists('jobs');\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(rel_proj)
    assert orm.main(target_root=Path("."), exit_skipped_code=2) == 0
    assert orm._skip_code_quote('"unclosed', 0) == 9
    assert orm._extract_brace_block("{ unclosed", 0) == "{ unclosed"

    migs: set[str] = {"old_t", "drop_t"}
    orm._apply_php_migration_ops(
        "Schema::dropIfExists('drop_t'); Schema::rename('old_t', 'new_t');", migs
    )
    assert migs == {"new_t"}
