# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Contratos de limpieza, Pumba y Makefiles (Ola 1B.4a: R-021, B-010)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

ALL_15_STACKS = (
    "ai-evals",
    "bash-scripts",
    "dotnet",
    "fastapi",
    "flutter",
    "go",
    "java",
    "mobile-appium",
    "node-backend",
    "php",
    "python",
    "react-frontend",
    "rust",
    "vibe-rescue",
    "vue3",
)


class TestOla1bCleanupAndHardening(unittest.TestCase):
    """Valida endurecimiento de scripts/limpieza.sh, 15 stacks, pumba y Makefiles."""

    def test_all_limpieza_scripts_enforce_strict_bash_caps_cgroups_and_no_global_bak(
        self,
    ) -> None:
        scripts = [REPO_ROOT / "scripts" / "limpieza.sh"] + [
            REPO_ROOT / stack / "limpieza.sh" for stack in ALL_15_STACKS
        ]
        required_tokens = (
            "export LC_ALL=C",
            "set -Eeuo pipefail",
            "shopt -s inherit_errexit",
            "--cap-drop=ALL",
            "--cap-add=CHOWN",
            "--cap-add=FOWNER",
            "--cap-add=DAC_OVERRIDE",
            "--cpus=1.0",
            "--memory=256m",
            "--pids-limit=64",
        )
        for script_path in scripts:
            content = script_path.read_text(encoding="utf-8")
            rel = script_path.relative_to(REPO_ROOT).as_posix()
            for token in required_tokens:
                self.assertIn(token, content, f"Falta '{token}' en {rel}")
            self.assertNotIn(
                '-o -name "*.bak"',
                content,
                f"Borrado global de *.bak prohibido en Nivel 1 ({rel})",
            )
            self.assertIn(
                "*.11x-backup",
                content,
                f"Falta purga --deep de *.11x-backup en {rel}",
            )
            self.assertIn(
                "*.11x-incoming",
                content,
                f"Falta purga --deep de *.11x-incoming en {rel}",
            )

    def test_root_limpieza_covers_wave3_stacks_and_selective_target_preservation(
        self,
    ) -> None:
        root_clean = (REPO_ROOT / "scripts" / "limpieza.sh").read_text(encoding="utf-8")
        for token in (
            "dotnet",
            "java",
            "go",
            "flutter",
            "rust",
            ".dart_tool",
            ".pub-cache",
            ".gradle",
            "StrykerOutput",
            "mutants.out",
            ".gocache",
            ".golangci-cache",
            "TestResults",
            "build/reports",
            "pit-reports",
            "karate-reports",
        ):
            self.assertIn(token, root_clean, f"Falta '{token}' en scripts/limpieza.sh")

    def test_stack_limpieza_host_vs_alpine_parity(self) -> None:
        dotnet_sh = (REPO_ROOT / "dotnet" / "limpieza.sh").read_text(encoding="utf-8")
        self.assertRegex(
            dotnet_sh,
            r'find /work \\\( -name "\.git" -o -name "packages" \\\) -prune',
        )

        flutter_sh = (REPO_ROOT / "flutter" / "limpieza.sh").read_text(encoding="utf-8")
        self.assertIn('if [ "$3" = "true" ]', flutter_sh)

        java_sh = (REPO_ROOT / "java" / "limpieza.sh").read_text(encoding="utf-8")
        self.assertIn("/work/target", java_sh)
        self.assertIn("pit-reports", java_sh.split("alpine:3.21", 1)[1])

        rust_sh = (REPO_ROOT / "rust" / "limpieza.sh").read_text(encoding="utf-8")
        self.assertNotIn("! -name 'pit-reports'", rust_sh)
        self.assertIn("/work/target", rust_sh)
        self.assertIn("karate-reports", rust_sh.split("alpine:3.21", 1)[1])

        php_sh = (REPO_ROOT / "php" / "limpieza.sh").read_text(encoding="utf-8")
        self.assertIn("coverage/", php_sh)
        self.assertIn("pacts/", php_sh)
        self.assertIn("/work/coverage", php_sh)
        self.assertIn("/work/pacts", php_sh)

        python_sh = (REPO_ROOT / "python" / "limpieza.sh").read_text(encoding="utf-8")
        self.assertIn("pacts/", python_sh)
        self.assertIn("/work/pacts", python_sh)

        mobile_sh = (REPO_ROOT / "mobile-appium" / "limpieza.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn(".eslintcache", mobile_sh)

        for fe in ("react-frontend", "vue3"):
            fe_sh = (REPO_ROOT / fe / "limpieza.sh").read_text(encoding="utf-8")
            alpine_part = fe_sh.split("alpine:3.21", 1)[1]
            self.assertIn("/work/.vite-ssg-temp", alpine_part, fe)
            self.assertIn("/work/.agents/backups", alpine_part, fe)

    def test_pumba_services_hardened_and_duration_parameterized(self) -> None:
        for stack in ("fastapi", "node-backend", "php"):
            compose = (REPO_ROOT / stack / "docker-compose.qa.yml").read_text(
                encoding="utf-8"
            )
            match = re.search(
                r"(?ms)^  pumba:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|^volumes:|^networks:|\Z)",
                compose,
            )
            self.assertIsNotNone(match, f"Falta servicio pumba en {stack}")
            assert match is not None
            block = match.group(1)
            self.assertIn("cap_drop:", block, f"Falta cap_drop en pumba de {stack}")
            self.assertIn("- ALL", block, f"Falta cap_drop ALL en pumba de {stack}")
            self.assertIn(
                "read_only: true", block, f"Falta read_only en pumba de {stack}"
            )
            self.assertIn(
                "PUMBA_DURATION",
                block,
                f"Falta PUMBA_DURATION parametrizado en pumba de {stack}",
            )

    def test_makefiles_remove_noop_alpine_true_and_harden_frontend_docker_runs(
        self,
    ) -> None:
        for stack in ("ai-evals", "mobile-appium", "vibe-rescue"):
            mk = (REPO_ROOT / stack / "Makefile.example").read_text(encoding="utf-8")
            self.assertNotRegex(
                mk,
                r"alpine:3\.21@sha256:[0-9a-f]+\s+true\b",
                f"Fallback make clean no-op alpine true prohibido en {stack}",
            )

        for fe in ("react-frontend", "vue3"):
            mk = (REPO_ROOT / fe / "Makefile.example").read_text(encoding="utf-8")
            self.assertIn(
                "--cap-drop=ALL --cpus=1.0 --memory=512m --pids-limit=128",
                mk,
                f"Faltan --cap-drop=ALL y cgroups en {fe}/Makefile.example",
            )
            for target in ("qa-perf", "qa-e2e", "qa-bdd"):
                m = re.search(
                    rf"(?ms)^{target}:.*?(?=^[a-z0-9_-]+:|\Z)",
                    mk,
                )
                self.assertIsNotNone(m, f"Falta {target} en {fe}")
                assert m is not None
                self.assertIn(
                    '--profile \\"*\\"',
                    m.group(0),
                    f"Trap de {target} en {fe} debe usar --profile \"*\"",
                )

        psi_sh = (REPO_ROOT / "scripts" / "auditar-pagespeed.sh").read_text(
            encoding="utf-8"
        )
        for token in (
            "export LC_ALL=C",
            "set -Eeuo pipefail",
            "shopt -s inherit_errexit",
            "--cap-drop=ALL",
            "--cpus=1.0",
            "--memory=512m",
            "--pids-limit=128",
        ):
            self.assertIn(
                token, psi_sh, f"Falta '{token}' en scripts/auditar-pagespeed.sh"
            )

    def test_r027_scripts_hardening_trivy_edge_publish_and_install_skill(self) -> None:
        infra_sh = (REPO_ROOT / "scripts" / "auditar-infra.sh").read_text(
            encoding="utf-8"
        )
        for manifest in (
            "go.mod",
            "Cargo.toml",
            "pubspec.yaml",
            "pubspec.lock",
            "build.gradle*",
            "gradle.lockfile",
            "packages.lock.json",
            "*.csproj",
            "yarn.lock",
            "docker-compose.qa*.yaml",
            "docker-compose.qa*.yml.example",
        ):
            self.assertIn(
                manifest, infra_sh, f"Falta '{manifest}' en scripts/auditar-infra.sh"
            )

        edge_sh = (REPO_ROOT / "scripts" / "audit-edge.sh.example").read_text(
            encoding="utf-8"
        )
        self.assertIn("-K -", edge_sh)
        self.assertNotIn('-H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}"', edge_sh)
        self.assertIn("--connect-timeout", edge_sh)
        self.assertIn("--max-time", edge_sh)

        pub_sh = (REPO_ROOT / "scripts" / "publicar-mcp.sh").read_text(encoding="utf-8")
        self.assertIn("--data-urlencode", pub_sh)
        self.assertNotIn("?search=${SERVER_NAME}", pub_sh)
        self.assertIn("--connect-timeout", pub_sh)
        self.assertIn("--max-time", pub_sh)

        install_sh = (REPO_ROOT / "scripts" / "install-skill.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("qa-11x-spec-driven", install_sh)
        self.assertIn("*/_*.py", install_sh)
        help_block = install_sh.split("--help | -h)", 1)[1].split("exit 0", 1)[0]
        for target in ("gemini-cli", "opencode", "copilot", "agents"):
            self.assertIn(
                target,
                help_block,
                f"Falta target '{target}' en --help de install-skill",
            )

    def test_r028_rx05_action_and_workflows_contracts(self) -> None:
        action = (
            REPO_ROOT / ".github" / "actions" / "qa-11x-pr-check" / "action.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(
            '[ "${EFFECTIVE_TIER:-standard}" = "enterprise" ]',
            action,
            "RX-05: action.yml debe construir grafo AST en enterprise sin scripts",
        )
        self.assertIn("CERTIFY_UNAVAILABLE", action)
        self.assertIn("verdict-sha:", action)
        self.assertIn("generate_pr_verdict.py", action)
        self.assertIn("ign.search(line)", action)
        self.assertNotIn("ign.search(m.group(0))", action)
        self.assertIn('p.name == ".env"', action)
        self.assertIn("github.event_name == 'pull_request'", action)
        for ext in ("**/*.cs", "**/*.java", "**/*.go", "**/*.dart", "**/*.rs"):
            self.assertIn(ext, action, f"Falta glob Wave 3 '{ext}' en action.yml")
        for w3 in ("dotnet", "java", "go", "flutter", "rust"):
            self.assertIn(w3, action, f"Falta stack Wave 3 '{w3}' en action.yml")

        tiered = (
            REPO_ROOT / ".github" / "workflows" / "ci-tiered-qa.yml"
        ).read_text(encoding="utf-8")
        for ext in ("**/*.cs", "**/*.java", "**/*.go", "**/*.dart", "**/*.rs"):
            self.assertEqual(
                tiered.count(ext),
                2,
                f"ci-tiered-qa.yml debe incluir '{ext}' en las 2 claves cache-graph",
            )

        nightly = (
            REPO_ROOT / ".github" / "workflows" / "nightly-llm-audit.yml"
        ).read_text(encoding="utf-8")
        self.assertNotIn("pull_request:", nightly)

        ci_wf = (REPO_ROOT / ".github" / "workflows" / "qa-11x-ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("if: github.event_name == 'push'", ci_wf)

    def test_r028_hooks_alignment_contracts(self) -> None:
        lh = (REPO_ROOT / "lefthook.yml").read_text(encoding="utf-8")
        for token in (
            'QA_UID="$(id -u)"',
            "--entrypoint bash",
            "dotnet-lint:",
            "java-lint:",
            "go-lint:",
            "flutter-lint:",
            "rust-lint:",
            "tests/e2e/*.sh",
            "server.json",
        ):
            self.assertIn(token, lh, f"Falta '{token}' en lefthook.yml")
        self.assertLess(
            lh.index("mcp-unit-and-lint:"),
            lh.index("mcp-example-smoke:"),
            "mcp-unit-and-lint debe correr antes de mcp-example-smoke en lefthook.yml",
        )

        hooks = (REPO_ROOT / "instalar-hooks.sh").read_text(encoding="utf-8")
        for token in (
            "export LC_ALL=C",
            "set -Eeuo pipefail",
            "shopt -s inherit_errexit",
            "tests/e2e/*.sh",
            "DOTNET_STAGED",
            "GO_STAGED",
        ):
            self.assertIn(token, hooks, f"Falta '{token}' en instalar-hooks.sh")
        self.assertNotIn("SECURITY|ROADMAP", hooks)
        self.assertNotIn("catalogs/).*\\.md", hooks)

    def test_r031_bats_dockerenv_and_vitest_global_setup_hermeticity(self) -> None:
        bats_txt = (REPO_ROOT / "tests" / "bats" / "test_repo_scripts.bats").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("QA11X_DOCKERENV_OVERRIDE", bats_txt)
        self.assertIn("QA11X_DOCKERENV_PATH", bats_txt)

        vitest_cfg = (REPO_ROOT / "mcp-server" / "vitest.config.ts").read_text(
            encoding="utf-8"
        )
        self.assertIn("globalSetup", vitest_cfg)
        self.assertTrue(
            (REPO_ROOT / "mcp-server" / "tests" / "globalSetup.ts").is_file()
        )

        live_test = (
            REPO_ROOT / "mcp-server" / "tests" / "live-mcp-protocol.test.ts"
        ).read_text(encoding="utf-8")
        self.assertNotIn("tsconfig.build.json", live_test)

        ola1_test = (
            REPO_ROOT / "mcp-server" / "tests" / "ola1-real-runtime.unit.ts"
        ).read_text(encoding="utf-8")
        self.assertNotIn("if (!fs.existsSync(distEntry)) return;", ola1_test)


if __name__ == "__main__":
    unittest.main()
