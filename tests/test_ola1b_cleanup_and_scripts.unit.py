# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Contratos de limpieza, Pumba y Makefiles (Ola 1B.4a: R-021, B-010)."""

from __future__ import annotations

import importlib
import os
import re
import unittest
from pathlib import Path
from typing import Any

import lint_workflows

REPO_ROOT = Path(__file__).resolve().parent.parent

PINNED_BASH_QA_IMAGE = (
    "sinfallas/base-bash-qa:latest@sha256:"
    "9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
)
H09_AUDIT_MATRIX_IMAGES = (
    (
        "sinfallas/base-sast-opengrep:2.2.0@sha256:"
        "759284e4b46faf12393d8308d470a32a73894bb957571e11a2992646f5608449"
    ),
    (
        "sinfallas/base-ops-11x:2.1.1@sha256:"
        "8b5751ca67ca731d7453166fa0b7cbff49d5494f235ea322b2f652d86962d849"
    ),
    (
        "sinfallas/qa-11x-hub-api:1.2.2@sha256:"
        "9d521aa1f6069744e14d8a0acee731ec9367ab17103da143e3471b881be0dab0"
    ),
    (
        "sinfallas/qa-11x-hub-web:1.2.2@sha256:"
        "6cd349fa9161d327cbb1b6d7b8f69047489839e9f4be5d08dcee254f43616fd8"
    ),
)
SHA256_IMAGE_RE = re.compile(
    r"^[a-z0-9./_-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$"
)


def _load_yaml_dict(path: Path) -> dict[str, Any]:
    yaml_mod = importlib.import_module("yaml")
    data = yaml_mod.safe_load(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _collect_docker_run_blocks(text: str) -> list[str]:
    blocks: list[str] = []
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        if "docker run " not in lines[idx]:
            idx += 1
            continue
        chunk = [lines[idx]]
        while chunk[-1].rstrip().endswith("\\") and idx + 1 < len(lines):
            idx += 1
            chunk.append(lines[idx])
        blocks.append("\n".join(chunk))
        idx += 1
    return blocks


def _find_unhardened_docker_runs(text: str) -> list[str]:
    return [
        block
        for block in _collect_docker_run_blocks(text)
        if "--cap-drop=ALL" not in block
        or "--security-opt=no-new-privileges:true" not in block
    ]


ALL_16_STACKS = (
    "ai-evals",
    "bash-scripts",
    "dotnet",
    "fastapi",
    "flutter",
    "go",
    "iac",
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
    """Valida endurecimiento de scripts/limpieza.sh, 16 stacks, pumba y Makefiles."""

    def test_all_limpieza_scripts_enforce_strict_bash_caps_cgroups_and_no_global_bak(
        self,
    ) -> None:
        scripts = [REPO_ROOT / "scripts" / "limpieza.sh"] + [
            REPO_ROOT / stack / "limpieza.sh" for stack in ALL_16_STACKS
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
            "iac",
            ".terraform",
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

    def _assert_chaos_overlay_hardened(self, stack: str) -> None:
        overlay_path = REPO_ROOT / stack / "docker-compose.chaos.yml.example"
        self.assertTrue(overlay_path.is_file(), f"Falta {overlay_path}")
        raw = overlay_path.read_text(encoding="utf-8")
        self.assertIn("Opt-in Socketless Chaos Engineering overlay", raw, stack)
        self.assertNotIn("/var/run/docker.sock", raw, stack)
        self.assertNotIn("docker-socket-proxy", raw, stack)
        doc = _load_yaml_dict(overlay_path)
        services = doc.get("services")
        self.assertIsInstance(services, dict, f"services inválido en {stack}")
        assert isinstance(services, dict)
        self.assertEqual(set(services.keys()), {"chaos-proxy"}, stack)
        proxy = services["chaos-proxy"]
        self.assertIsInstance(proxy, dict, f"chaos-proxy inválido en {stack}")
        assert isinstance(proxy, dict)
        self.assertRegex(str(proxy.get("image", "")), SHA256_IMAGE_RE, stack)
        self.assertEqual(proxy.get("profiles"), ["chaos"], stack)
        self.assertEqual(proxy.get("restart"), "no", stack)
        self.assertTrue(proxy.get("read_only"), f"Falta read_only en {stack}")
        self.assertIn("ALL", proxy.get("cap_drop", []), stack)
        self.assertIn("no-new-privileges:true", proxy.get("security_opt", []), stack)
        self.assertIn("CHAOS_DURATION_SEC", raw, f"Falta CHAOS_DURATION_SEC en {stack}")
        self.assertIn("socketless_chaos_proxy.py", raw, stack)

    def _assert_chaos_makefile_overlay(self, stack: str) -> None:
        mk = (REPO_ROOT / stack / "Makefile.example").read_text(encoding="utf-8")
        self.assertIn(
            "CHAOS_COMPOSE_FILE ?= docker-compose.chaos.yml.example",
            mk,
            f"Falta CHAOS_COMPOSE_FILE en {stack}/Makefile.example",
        )
        self.assertIn(
            '-f "$(COMPOSE_FILE)" -f "$(CHAOS_COMPOSE_FILE)" --profile chaos',
            mk,
            f"Falta overlay chaos en {stack}/Makefile.example",
        )

    def test_pumba_services_hardened_and_duration_parameterized(self) -> None:
        qa_compose_paths = [
            REPO_ROOT / "docker-compose.qa.yml",
            REPO_ROOT / "mcp-server" / "docker-compose.qa.yml",
            REPO_ROOT / "mcp-server" / "example" / "docker-compose.qa.yml",
            *(REPO_ROOT / s / "docker-compose.qa.yml" for s in ALL_16_STACKS),
        ]
        for qa_path in qa_compose_paths:
            compose = qa_path.read_text(encoding="utf-8")
            rel = qa_path.relative_to(REPO_ROOT).as_posix()
            self.assertNotIn("/var/run/docker.sock", compose, rel)
            self.assertNotRegex(compose, r"(?m)^  pumba:\s*$", rel)

        for stack in ("fastapi", "node-backend", "php"):
            self._assert_chaos_overlay_hardened(stack)
            self._assert_chaos_makefile_overlay(stack)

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
        self.assertIn("qa-11x-convergence-loop", install_sh)
        self.assertIn("qa-11x-curia", install_sh)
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

    def test_h09_audit_base_images_matrix_pins_four_added_images(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "audit-base-images.yml"
        doc = _load_yaml_dict(wf_path)
        jobs = doc.get("jobs", {})
        matrix_images = jobs["trivy-base-images"]["strategy"]["matrix"]["image"]
        self.assertGreaterEqual(len(matrix_images), 17)
        for img in H09_AUDIT_MATRIX_IMAGES:
            self.assertIn(img, matrix_images)
        for img in matrix_images:
            self.assertRegex(str(img), SHA256_IMAGE_RE)

    def test_h09_audit_base_images_permissions_read_only_except_codeql(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "audit-base-images.yml"
        doc = _load_yaml_dict(wf_path)
        self.assertEqual(doc.get("permissions"), {"contents": "read"})
        jobs = doc.get("jobs", {})
        elevated = [
            name
            for name, cfg in jobs.items()
            if isinstance(cfg, dict) and "permissions" in cfg
        ]
        self.assertEqual(elevated, ["codeql-security-analysis"])
        self.assertEqual(
            jobs["codeql-security-analysis"]["permissions"],
            {"contents": "read", "security-events": "write", "actions": "read"},
        )

    def test_h09_core_workflows_enforce_docker_cap_drop_all(self) -> None:
        expected_counts = (
            ("audit-base-images.yml", 6),
            ("ci-tiered-qa.yml", 3),
            ("qa-11x-ci.yml", 1),
        )
        for wf_name, expected_runs in expected_counts:
            wf_txt = (REPO_ROOT / ".github" / "workflows" / wf_name).read_text(
                encoding="utf-8"
            )
            blocks = _collect_docker_run_blocks(wf_txt)
            self.assertEqual(len(blocks), expected_runs, wf_name)
            self.assertEqual(_find_unhardened_docker_runs(wf_txt), [], wf_name)

        unhardened = "docker run --rm --restart=no alpine:3.21 true\n"
        self.assertEqual(len(_find_unhardened_docker_runs(unhardened)), 1)
        rc, errors, _, _ = lint_workflows.lint_workflows_workspace(REPO_ROOT)
        self.assertEqual(rc, 0, f"lint_workflows fallo: {errors}")

    def test_h09_scripts_and_makefile_docker_hardening(self) -> None:
        sec_path = REPO_ROOT / "scripts" / "verificar-secretos.sh"
        infra_path = REPO_ROOT / "scripts" / "auditar-infra.sh"
        self.assertTrue(os.access(sec_path, os.X_OK))
        self.assertTrue(os.access(infra_path, os.X_OK))

        sec_txt = sec_path.read_text(encoding="utf-8")
        expected_default = f'BASH_QA_IMAGE="${{QA_BASH_IMAGE:-{PINNED_BASH_QA_IMAGE}}}"'
        self.assertIn(expected_default, sec_txt)
        self.assertNotIn(":-sinfallas/base-bash-qa:latest}", sec_txt)
        self.assertEqual(_find_unhardened_docker_runs(sec_txt), [])
        sec_blocks = _collect_docker_run_blocks(sec_txt)
        self.assertEqual(len(sec_blocks), 1)
        self.assertIn("--cap-drop=ALL --read-only", sec_blocks[0])
        self.assertIn("--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m", sec_blocks[0])
        self.assertIn('/repo:ro"', sec_blocks[0])

        infra_txt = infra_path.read_text(encoding="utf-8")
        trivy_line = next(
            ln
            for ln in infra_txt.splitlines()
            if ln.startswith("TRIVY_DOCKER_FLAGS=(")
        )
        self.assertIn("--cap-drop=ALL", trivy_line)
        self.assertIn("--security-opt=no-new-privileges:true", trivy_line)

        mk_txt = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn(f"BASH_IMG ?= {PINNED_BASH_QA_IMAGE}", mk_txt)

    def test_real_scanners_trivy_cache_and_ci_order(self) -> None:
        e2e_mjs = (
            REPO_ROOT / "tests" / "e2e" / "verify_real_docker_scanners_and_graphify.mjs"
        ).read_text(encoding="utf-8")
        self.assertIn("'.trivycache', 'db', 'trivy.db'", e2e_mjs)
        self.assertNotIn("'.agents', '.cache', 'trivy', 'db'", e2e_mjs)

        e2e_sh = (
            REPO_ROOT / "tests" / "e2e" / "test_real_docker_scanners_and_graphify.sh"
        ).read_text(encoding="utf-8")
        self.assertIn("TRIVY_CACHE_HOST_DIR", e2e_sh)
        self.assertEqual(_find_unhardened_docker_runs(e2e_sh), [])

        ci_yml = (REPO_ROOT / ".github" / "workflows" / "qa-11x-ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertLess(
            ci_yml.index("make audit && make sbom"),
            ci_yml.index("make test-real-scanners"),
        )


if __name__ == "__main__":
    unittest.main()
