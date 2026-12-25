# Stack Reference 19 — IaC (OpenTofu 1.13 & Terraform 1.17 — HCL, TFLint, Conftest, Trivy)

> **OUTPUT LANGUAGE & DYNAMIC MIRRORING:** Respond in **user's prompt language** (unless `AGENTS.md` fixes it); docs/commits match `README.md`/`CHANGELOG.md` (Spec 19; `.agents/**` English).
> **Pinned Base Images:**
> - OpenTofu `1.13` (MPL-2.0): `sinfallas/base-opentofu:1.13@sha256:83c907560c762851105633bcf94ebb28cea4a70a3523c3f6c8372b7ba2c90845`
> - Terraform `1.17` (BUSL-1.1): `sinfallas/base-terraform:1.17@sha256:7fb28d03cf8bb93284398d5c160871993fddc46cf506896f8e9a300c7616a2bf`

## 1. Rule Zero Toolchain & Dual-Engine Auto-Detection
- Run strictly non-root (`-u "$(id -u):$(id -g)"`, `HOME=/tmp`, `TF_IN_AUTOMATION=1`, `CHECKPOINT_DISABLE=1`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--network none` offline).
- `iac/Makefile.example` selects `qa-opentofu` or `qa-terraform` via `IAC_ENGINE=auto|opentofu|terraform` (auto-detecting `.tofurc` / `*.tofu` vs `.terraform-version`). Commit `.terraform.lock.hcl` for provider supply-chain pinning (`QA-DOCKER-LOCK-01`) and never commit `*.tfstate*` or secret `*.tfvars`.

## 2. Static Analysis, Policy-as-Code & STIG/OWASP Security
- **Format & Schema (`qa-lint`):** `tofu|terraform fmt -check -recursive`, `init -backend=false -input=false`, `validate`, and `tflint --recursive` enforcing typed/documented variables, documented outputs, pinned `required_version`, and zero unused declarations.
- **Policy-as-Code & Misconfig (`qa-policy` / `qa-sast`):** Enforce OPA/Rego v1 policies via `conftest test --policy policy .`, `trivy config --severity HIGH,CRITICAL --exit-code 1 .`, and offline OpenGrep SAST (`./scripts/auditar-sast.sh`).
- **DISA STIG / OWASP static checks:** Forbid unrestricted `0.0.0.0/0` / `::/0` ingress on administrative ports, public bucket ACLs (`public-read`, `public-read-write`), disabled storage encryption (`encrypted = false`, `storage_encrypted = false`), and hardcoded cloud secrets in `.tf`/`.tofu`/`.tfvars`.

## 3. Native Offline Testing, AST Graph & Hygiene
- **Native IaC Tests (`qa-unit`):** Author `tests/*.tftest.hcl` using `command = plan` and `mock_provider` blocks so `tofu test` / `terraform test` executes deterministically under `--network none`.
- **Graphify AST:** `sinfallas/remote-graphify` natively extracts `.tf`, `.tfvars`, and `.hcl` modules/resources (`./scripts/actualizar-grafos-graphify.sh`).
- **Workspace Hygiene:** `.terraform/` is Level-1 technical cache (purged on `make clean`); `.terraform.lock.hcl` and `reports/` are preserved. Never invoke `apply`/`destroy` in QA gates (`OPS-DEPLOY-GATE-01`).
