# IaC QA Blueprint — OpenTofu 1.13 & Terraform 1.17 (Standard 11X)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Enterprise QA-11X blueprint for **OpenTofu (`1.13`) & HashiCorp Terraform (`1.17`)** Infrastructure-as-Code repositories with automatic engine selection (`IAC_ENGINE=auto|opentofu|terraform`) under **Rule Zero** non-root, read-only, air-gapped Docker.

## Pinned Official Docker Images

- **OpenTofu Runner (MPL-2.0):** `sinfallas/base-opentofu:1.13@sha256:83c907560c762851105633bcf94ebb28cea4a70a3523c3f6c8372b7ba2c90845`
- **Terraform Runner (BUSL-1.1):** `sinfallas/base-terraform:1.17@sha256:7fb28d03cf8bb93284398d5c160871993fddc46cf506896f8e9a300c7616a2bf`
- **IaC Misconfiguration & SBOM Scanner:** `aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb`
- **AST Graph Extraction:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`

## Included Templates

- `docker-compose.qa.yml` — Hardened non-root compose (`cap_drop: [ALL]`, `read_only: true`, isolated provider caches `/tofu/plugin-cache`, `/terraform/plugin-cache`, `/tflint/plugins`, `TZ=${TZ:-UTC}`).
- `Makefile.example` — Unified OpenTofu/Terraform runner (`qa-lint`: `fmt -check`, `init -backend=false`, `validate`, `tflint --recursive`; `qa-unit`: native `*.tftest.hcl` offline tests; `qa-policy`: OPA/Rego `conftest` + `trivy config`; `qa-sast`, `qa-sbom`, `clean`, `down-caches`).
- `.tflint.hcl.example` — Strict HCL linting rules (`terraform_typed_variables`, `terraform_documented_variables`, `terraform_documented_outputs`, `terraform_required_version`, `terraform_unused_declarations`).
- `policy/iac.rego.example` — OPA/Rego v1 Conftest policy blocking unrestricted `0.0.0.0/0` security group ingress.
- `gitignore.example` — Preserves `.terraform.lock.hcl` while excluding `.terraform/`, `*.tfstate*`, `*.tfvars`, and the `13` `thin_repo_governance` `.agents/` entries.
- `limpieza.sh` — 3-level workspace cleanup preserving reports by default.

## Quick Start

```bash
cp Makefile.example Makefile
cp .tflint.hcl.example .tflint.hcl
mkdir -p policy && cp policy/iac.rego.example policy/iac.rego
cp gitignore.example .gitignore
make qa-ci                  # OpenTofu (default auto)
make IAC_ENGINE=terraform qa-ci
```
