# Blueprint QA IaC — OpenTofu 1.13 y Terraform 1.17 (Estándar 11X)

> 🌐 **Idioma:** [🇬🇧 Read in English](README.md) · **Español (Espejo 1:1)**

Blueprint QA-11X empresarial para repositorios de Infraestructura como Código en **OpenTofu (`1.13`) y HashiCorp Terraform (`1.17`)** con selección automática de motor (`IAC_ENGINE=auto|opentofu|terraform`) bajo **Regla Cero** en Docker no-root, solo lectura y sin red.

## Imágenes Docker Oficiales Pinneadas

- **Runner OpenTofu (MPL-2.0):** `sinfallas/base-opentofu:1.13@sha256:83c907560c762851105633bcf94ebb28cea4a70a3523c3f6c8372b7ba2c90845`
- **Runner Terraform (BUSL-1.1):** `sinfallas/base-terraform:1.17@sha256:7fb28d03cf8bb93284398d5c160871993fddc46cf506896f8e9a300c7616a2bf`
- **Escáner IaC y SBOM:** `aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb`
- **Extracción de Grafo AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`

## Plantillas Incluidas

- `docker-compose.qa.yml` — Compose endurecido no-root (`cap_drop: [ALL]`, `read_only: true`, cachés aislados `/tofu/plugin-cache`, `/terraform/plugin-cache`, `/tflint/plugins`, `TZ=${TZ:-UTC}`).
- `Makefile.example` — Orquestador unificado OpenTofu/Terraform (`qa-lint`: `fmt -check`, `init -backend=false`, `validate`, `tflint --recursive`; `qa-unit`: pruebas nativas offline `*.tftest.hcl`; `qa-policy`: OPA/Rego `conftest` + `trivy config`; `qa-sast`, `qa-sbom`, `clean`, `down-caches`).
- `.tflint.hcl.example` — Reglas estrictas de linting HCL (`terraform_typed_variables`, `terraform_documented_variables`, `terraform_documented_outputs`, `terraform_required_version`, `terraform_unused_declarations`).
- `policy/iac.rego.example` — Política OPA/Rego v1 para Conftest que bloquea ingress abierto `0.0.0.0/0`.
- `gitignore.example` — Preserva `.terraform.lock.hcl` mientras excluye `.terraform/`, `*.tfstate*`, `*.tfvars` y las `13` entradas `thin_repo_governance` de `.agents/`.
- `limpieza.sh` — Limpieza en 3 niveles preservando reportes humanos por defecto.

## Inicio Rápido

```bash
cp Makefile.example Makefile
cp .tflint.hcl.example .tflint.hcl
mkdir -p policy && cp policy/iac.rego.example policy/iac.rego
cp gitignore.example .gitignore
make qa-ci                  # OpenTofu (auto por defecto)
make IAC_ENGINE=terraform qa-ci
```
