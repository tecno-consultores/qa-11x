# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Contratos de infraestructura y blueprints Ola 2 (LAB2-P04 / 15 stacks)."""

from __future__ import annotations

import importlib
import json
import re
import unittest
from pathlib import Path
from typing import Any

import _budgets

REPO_ROOT = Path(__file__).resolve().parent.parent
WAVE3_STACKS = ("dotnet", "go", "java", "rust")
KARATE_STACKS = (
    "fastapi",
    "node-backend",
    "php",
    "vue3",
    "react-frontend",
    *WAVE3_STACKS,
)
ZAP_STACKS = ("fastapi", "node-backend", "php", *WAVE3_STACKS)


def _load_yaml(path: Path) -> dict[str, Any]:
    yaml_mod = importlib.import_module("yaml")
    data = yaml_mod.safe_load(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


class TestBlueprintsInfraContracts(unittest.TestCase):
    """Verifica contratos ejecutables e invariantes de seguridad de Ola 2."""

    def test_b005_and_b038_compose_offline_readonly_and_karate_reports(self) -> None:
        for stack in KARATE_STACKS:
            cfg = _load_yaml(REPO_ROOT / stack / "docker-compose.qa.yml")
            karate = cfg["services"]["karatelabs"]
            self.assertTrue(karate.get("read_only"), f"{stack}: karatelabs read_only")
            vols = [str(v) for v in karate.get("volumes", [])]
            self.assertTrue(
                any("/app/target/karate-reports" in v for v in vols),
                f"{stack}: falta montaje /app/target/karate-reports",
            )
            mk_txt = (REPO_ROOT / stack / "Makefile.example").read_text("utf-8")
            self.assertIn("target/karate-reports", mk_txt)
            self.assertIn("exec mvn -B -o test", mk_txt)
            self.assertNotIn("mvn -B -o clean test", mk_txt)

        fa_cmp = (REPO_ROOT / "fastapi" / "docker-compose.qa.yml").read_text("utf-8")
        self.assertNotIn("--reload", fa_cmp)
        self.assertNotIn("uv pip install", fa_cmp)
        self.assertIn("UV_PYTHON_DOWNLOADS: 'false'", fa_cmp)

        py_cmp = (REPO_ROOT / "python" / "docker-compose.qa.yml").read_text("utf-8")
        self.assertNotIn("uv pip install", py_cmp)
        self.assertIn("/tmp/k6-reports/k6-summary.json", py_cmp)

        self.assertTrue(
            (REPO_ROOT / "mobile-appium" / "pnpm-workspace.yaml.example").is_file()
        )
        mob_cmp = (REPO_ROOT / "mobile-appium" / "docker-compose.qa.yml").read_text(
            "utf-8"
        )
        self.assertIn("pnpm_config_manage_package_manager_versions: 'false'", mob_cmp)
        self.assertIn("read_only: true", mob_cmp)

    def test_b007_and_b012_zap_fail_closed_and_wave3_templates(self) -> None:
        for stack in ZAP_STACKS:
            zap_path = REPO_ROOT / stack / "zap.yaml.example"
            self.assertTrue(zap_path.is_file(), f"Falta {zap_path}")
            zap = _load_yaml(zap_path)
            jobs = zap.get("jobs", [])
            job_types = [j.get("type") for j in jobs if isinstance(j, dict)]
            self.assertIn("exitStatus", job_types, f"{stack}: ZAP sin exitStatus")
            self.assertIn("requestor", job_types, f"{stack}: ZAP sin requestor")
            req_job = next(j for j in jobs if j.get("type") == "requestor")
            self.assertGreaterEqual(len(req_job.get("requests", [])), 3)
            exit_job = next(j for j in jobs if j.get("type") == "exitStatus")
            self.assertEqual(exit_job["parameters"]["errorExitValue"], 2)

        for stack in WAVE3_STACKS:
            self.assertTrue((REPO_ROOT / stack / "tests/load/smoke.k6.js").is_file())
            self.assertTrue((REPO_ROOT / stack / "test/api_test.feature").is_file())
            mk_txt = (REPO_ROOT / stack / "Makefile.example").read_text("utf-8")
            self.assertIn("-autorun /zap/wrk/zap.yaml", mk_txt)
            self.assertIn("zap-report.json", mk_txt)
            self.assertIn("relforcerowsecurity", mk_txt)
            self.assertIn("verify_alembic_orm_parity.py", mk_txt)
            self.assertIn("qa-perf: qa-load", mk_txt)

    def test_b013_nginx_negative_cache_cve_timeout_and_csp(self) -> None:
        for fe_stack in ("react-frontend", "vue3"):
            conf = (
                REPO_ROOT / fe_stack / "nginx" / "default.conf.example"
            ).read_text("utf-8")
            self.assertNotIn('immutable" always;', conf)
            self.assertNotIn('max-age=604800" always;', conf)
            self.assertIn(
                'add_header Cache-Control '
                '"no-cache, no-store, must-revalidate" always;',
                conf,
            )
            self.assertGreaterEqual(
                conf.count('proxy_set_header x-middleware-subrequest "";'), 2
            )
            self.assertIn("proxy_read_timeout 180s;", conf)
            self.assertIn("proxy_send_timeout 180s;", conf)
            csp_lines = [
                line for line in conf.splitlines() if "Content-Security-Policy" in line
            ]
            self.assertGreaterEqual(len(csp_lines), 4)
            for line in csp_lines:
                self.assertIn("object-src 'none';", line)

    def test_b017_b044_php_and_b018_b045_node_contracts(self) -> None:
        composer = json.loads(
            (REPO_ROOT / "php" / "composer.json.example").read_text("utf-8")
        )
        req_dev = composer["require-dev"]
        self.assertEqual(req_dev["cyclonedx/cyclonedx-php-composer"], "^6.1")
        self.assertEqual(req_dev["infection/infection"], "^0.35")
        self.assertEqual(req_dev["pestphp/pest"], "^4.0")
        self.assertEqual(req_dev["phpunit/phpunit"], "^12.0")

        php_ini = (REPO_ROOT / "php" / "php.ini.example").read_text("utf-8")
        self.assertIn("pcov.enabled = 0", php_ini)
        php_mk = (REPO_ROOT / "php" / "Makefile.example").read_text("utf-8")
        self.assertIn("PHP_INI_MOUNT", php_mk)
        self.assertIn("zz-qa11x.ini:ro", php_mk)
        self.assertIn("DB_CONNECTION=pgsql", php_mk)
        php_k6 = (REPO_ROOT / "php" / "tests/load/smoke.k6.js").read_text("utf-8")
        self.assertIn("shared-iterations", php_k6)
        self.assertIn("maxDuration: '15s'", php_k6)

        node_build = json.loads(
            (REPO_ROOT / "node-backend" / "tsconfig.build.json.example").read_text(
                "utf-8"
            )
        )
        self.assertEqual(node_build["compilerOptions"]["types"], ["node"])
        node_pkg = json.loads(
            (REPO_ROOT / "node-backend" / "package.json.example").read_text("utf-8")
        )
        self.assertNotIn("clinic", node_pkg["devDependencies"])
        self.assertIn("--cpu-prof", node_pkg["scripts"]["profile:cpu"])
        node_eslint = (
            REPO_ROOT / "node-backend" / "eslint.config.mjs.example"
        ).read_text("utf-8")
        self.assertIn("globals.node", node_eslint)

    def test_b023_b024_b025_b026_b047_b048_wave3_tooling_contracts(self) -> None:
        pmd = (REPO_ROOT / "java" / "pmd-ruleset.xml.example").read_text("utf-8")
        self.assertIn('name="methodReportLevel" value="6"', pmd)
        self.assertIn('name="reportLevel" value="16"', pmd)
        java_mk = (REPO_ROOT / "java" / "Makefile.example").read_text("utf-8")
        self.assertIn("tasks --all", java_mk)
        self.assertIn("flyway:migrate flyway:validate", java_mk)
        self.assertIn("cp -f build/reports/bom.json reports/sbom.cdx.json", java_mk)
        self.assertNotIn("mvn $(MVN_FLAGS) org.cyclonedx", java_mk)
        java_cmp = (REPO_ROOT / "java" / "docker-compose.qa.yml").read_text("utf-8")
        self.assertIn("${QA_APP_DB_PASSWORD:-app_password}", java_cmp)
        self.assertIn("${QA_DB_ADMIN_PASSWORD:-qa_password}", java_cmp)
        self.assertNotIn("PASSWORD: 'app_password'", java_cmp)
        self.assertNotIn("PASSWORD: 'qa_password'", java_cmp)

        rust_mk = (REPO_ROOT / "rust" / "Makefile.example").read_text("utf-8")
        self.assertNotIn("Migraciones verificadas estáticamente", rust_mk)
        self.assertIn("CARGO_NET_OFFLINE=true", rust_mk)
        self.assertIn("mutants.out/caught.txt", rust_mk)
        self.assertIn("$(CARGO_FETCH); \\", rust_mk)
        rust_deny = (REPO_ROOT / "rust" / "deny.toml.example").read_text("utf-8")
        self.assertIn('crate = "ecb"', rust_deny)

        dn_mk = (REPO_ROOT / "dotnet" / "Makefile.example").read_text("utf-8")
        self.assertIn("--connection", dn_mk)
        self.assertIn("ConnectionStrings__Migrations", dn_mk)
        self.assertNotIn("-u /nuget/packages", dn_mk)
        self.assertIn("--disable-github-licenses", dn_mk)
        self.assertIn("lines-covered", dn_mk)
        self.assertTrue(
            (REPO_ROOT / "dotnet" / "CodeMetricsConfig.txt.example").is_file()
        )
        self.assertIn(
            "CA1502: 5",
            (REPO_ROOT / "dotnet" / "CodeMetricsConfig.txt.example").read_text("utf-8"),
        )
        self.assertTrue((REPO_ROOT / "dotnet" / "BannedSymbols.txt.example").is_file())
        dn_props = (REPO_ROOT / "dotnet" / "Directory.Build.props.example").read_text(
            "utf-8"
        )
        self.assertIn("CodeMetricsConfig.txt", dn_props)
        self.assertIn("'$(QA_OFFLINE)' == 'true'", dn_props)

        go_lint = (REPO_ROOT / "go" / ".golangci.yml.example").read_text("utf-8")
        self.assertIn("formatters:", go_lint)
        self.assertIn("- gofmt", go_lint)
        go_mk = (REPO_ROOT / "go" / "Makefile.example").read_text("utf-8")
        self.assertIn("gofmt -l .", go_mk)
        self.assertIn("GOFLAGS=-mod=readonly", go_mk)
        self.assertIn("[SKIPPED]", go_mk)

    def test_b027_b028_b046_b049_b050_mobile_flutter_python_contracts(self) -> None:
        fl_cmp = _load_yaml(REPO_ROOT / "flutter" / "docker-compose.qa.yml")
        self.assertIn("appium-bridge", fl_cmp["services"])
        self.assertNotIn(
            "FLUTTER_INTEGRATION_DRIVER",
            json.dumps(fl_cmp["services"]["mobile-appium"]),
        )
        fl_opts = (REPO_ROOT / "flutter" / "analysis_options.yaml.example").read_text(
            "utf-8"
        )
        self.assertIn("**/*.g.dart", fl_opts)
        self.assertIn("# include: package:flutter_lints/flutter.yaml", fl_opts)
        fl_mut = (REPO_ROOT / "flutter" / "mutation_test.xml.example").read_text(
            "utf-8"
        )
        self.assertIn("<file>lib/**/*.g.dart</file>", fl_mut)
        self.assertNotIn("<regex>", fl_mut)
        self.assertIn(
            "Android Keystore AES-GCM",
            (REPO_ROOT / "flutter" / "README.md").read_text("utf-8"),
        )
        self.assertTrue((REPO_ROOT / "flutter" / "pubspec.yaml.example").is_file())
        self.assertTrue(
            (REPO_ROOT / "flutter" / "test/widget_smoke_test.dart.example").is_file()
        )
        for doc in (
            "flutter/README.md",
            "flutter/README.es.md",
            "mobile-appium/README.md",
            "mobile-appium/README.es.md",
        ):
            txt = (REPO_ROOT / doc).read_text("utf-8")
            self.assertIn("MASVS v2.1", txt)
            self.assertIn("SEC-MOB-01", txt)

        mob_mk = (REPO_ROOT / "mobile-appium" / "Makefile.example").read_text("utf-8")
        self.assertIn("$(PNPM_INSTALL_CMD)", mob_mk)
        self.assertIn(
            "pnpm sbom --sbom-format cyclonedx --sbom-spec-version 1.6", mob_mk
        )
        self.assertIn("docker run --rm --restart=no --network none", mob_mk)
        self.assertIn("EXIT INT TERM", mob_mk)
        mob_ts = json.loads(
            (REPO_ROOT / "mobile-appium" / "tsconfig.json.example").read_text("utf-8")
        )
        self.assertIn(
            "/opt/qa11x/node_modules/@types", mob_ts["compilerOptions"]["typeRoots"]
        )

        for py_stack in ("fastapi", "python"):
            pyproj = (REPO_ROOT / py_stack / "pyproject.toml.example").read_text(
                "utf-8"
            )
            self.assertIn("pytest-asyncio>=0.24.0", pyproj)
            self.assertIn("[tool.coverage.report]", pyproj)
            self.assertIn("reports/htmlcov", pyproj)
            self.assertIn('"S101"', pyproj)
            k6_txt = (REPO_ROOT / py_stack / "tests/load/smoke.k6.js").read_text(
                "utf-8"
            )
            self.assertIn("K6_P95_MS", k6_txt)
        clean_test = (
            REPO_ROOT
            / "fastapi"
            / "tests"
            / "test_production_no_dev_cleanliness.unit.py.example"
        ).read_text("utf-8")
        self.assertIn('"respx"', clean_test)
        self.assertIn('"memray"', clean_test)
        self.assertTrue(
            re.search(
                r"def test_.*",
                (REPO_ROOT / "python/tests/test_smoke.unit.py.example").read_text(
                    "utf-8"
                ),
            )
        )

    def _assert_stryker_example_contract(self, stack: str) -> None:
        cfg_path = REPO_ROOT / stack / "stryker.conf.json.example"
        raw = cfg_path.read_text(encoding="utf-8")
        self.assertNotIn("reports/mutation", raw, stack)
        cfg = json.loads(raw)
        self.assertEqual(
            cfg.get("htmlReporter", {}).get("fileName"),
            "StrykerOutput/mutation.html",
            stack,
        )
        self.assertIn("StrykerOutput", cfg.get("ignorePatterns", []), stack)
        self.assertIs(cfg.get("ignoreStatic"), True, stack)
        concurrency = cfg.get("concurrency")
        self.assertIsInstance(concurrency, int, stack)
        assert isinstance(concurrency, int)
        self.assertTrue(1 <= concurrency <= 4, stack)
        gi_lines = (
            (REPO_ROOT / stack / "gitignore.example")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.assertIn("StrykerOutput/", gi_lines, stack)

    def test_m04_stryker_html_reporter_uses_stryker_output(self) -> None:
        stryker_files = sorted(REPO_ROOT.glob("*/stryker.conf.json.example"))
        stacks = [p.parent.name for p in stryker_files]
        self.assertEqual(stacks, ["node-backend", "react-frontend", "vue3"])
        for stack in stacks:
            self._assert_stryker_example_contract(stack)
        self.assertIn("StrykerOutput", _budgets.CANONICAL_IGNORED_DIRS)
        self.assertNotIn("reports", _budgets.CANONICAL_IGNORED_DIRS)
        ts_ignored = (
            REPO_ROOT / "mcp-server" / "src" / "utils" / "ignoredDirs.ts"
        ).read_text(encoding="utf-8")
        self.assertIn("'StrykerOutput'", ts_ignored)
        self.assertNotIn("'reports'", ts_ignored)


if __name__ == "__main__":
    unittest.main()
