> **[DIRECTIVA DE SISTEMA PARA AGENTES DE IA]:** Actúa como un Ingeniero Staff de Automatización QA y Experto DevOps. Lee, analiza y aplica estrictamente las siguientes restricciones arquitectónicas redactadas en español. Debes generar código que se alinee perfectamente con estas reglas, utilizando exclusivamente los contenedores Docker efímeros, frameworks de pruebas y umbrales estrictos de calidad (p. ej. 95% de cobertura, SAST, Profiling) especificados a continuación. No sugieras instalaciones locales. Emite tu respuesta final, explicaciones y comentarios de código en el idioma del prompt del usuario (por defecto español).

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)**

# Guía de Pruebas y Validación para API (FastAPI y Litestar)

Este documento contiene las instrucciones corporativas de Nivel 11X que DEBES seguir innegociablemente para generar, estructurar y ejecutar pruebas automatizadas en APIs ASGI asíncronas de Python construidas con **FastAPI** o **Litestar** (autodetectado sobre `sinfallas/base-python-uv:3.15` compartiendo `ruff`, `mypy --strict`, `pytest`, `mutmut`, `alembic`, `squawk`, `karate` y paridad Dual-Consumer de `@get`/`Controller`/`Router`). El objetivo no es solo probar que el código funciona, sino garantizar su resiliencia bajo estrés extremo, auditar su complejidad y certificar su seguridad estática y dinámica.

## 1. Reglas Estrictas de Ejecución (Docker Efímero y Caché)
**NUNCA** debes instruir la construcción de imágenes locales (`docker build`) ni construir comandos manuales de `docker compose run`. Todo se ejecuta de forma efímera y segura a través del `Makefile` proporcionado, utilizando los cachés de volumen persistentes:
*   Para la API, pruebas lógicas, contratos, profiling y estrés: `sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7` (tags disponibles: `3.11`, `3.12`, `3.13`, `3.14`, `3.15` y `latest`).
*   Para pruebas BDD de caja negra: `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a`.
*   Para Seguridad Dinámica (DAST): `zaproxy/zap-stable:2.15.0@sha256:8dc78e39fafc3281ac2cf54eab05c3ea02721a1ea58f1c135f981a57f4e218b1`.
*   Para Persistencia Real y Validación de Esquemas (Anti-Mock Blindness): `postgres:17-alpine@sha256:d3244e8ce3f165ee3c93d9c4a4b1d0fe48b3a89e2287b717fdcbbde92d405065`.
*   Para Caché de Alto Rendimiento y Sesiones: `eqalpha/keydb@sha256:6537505c42355ca1f571276bddf83f5b750f760f07b2a185a676481791e388ac` (`v6.3.4`).
*   Para Pruebas de Carga, Ingeniería del Caos Sin Socket y Observabilidad: `grafana/k6:2.4.0@sha256:d41bb79cd8de5a7ad619b53570e3712633e8bff0937010a5c6c57a4747e7a276`, `socketless_chaos_proxy.py` (no-root `sinfallas/base-python-uv:3.15`, `0 /var/run/docker.sock`, opt. `Toxiproxy`) y `prom/prometheus:v2.55.1@sha256:2659f4c2ebb718e7695cb9b25ffa7d6be64db013daba13e05c875451cf51b0d3`.
*   Para Extracción Efímera de Grafo AST (Graphify CLI): `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`.

**Obligatorio:** Utiliza metas de ejecución limpias (ej. `make qa-unit`) para aprovechar la configuración de `uv-cache`, evitando re-descargar dependencias masivamente.

## 2. Pila Tecnológica Requerida
La estrategia de validación de FastAPI abarca 14 capas transversales (Estándar Corporativo 11X). Debes configurar e integrar:

1.  **Calidad y Tipado Estricto:** `ruff` y `mypy` (`strict = true`).
2.  **Seguridad Estática (SAST):** `pip-audit` (CVEs) y `bandit`.
3.  **Seguridad Dinámica (DAST):** `OWASP ZAP` (`zaproxy/zap-stable:2.15.0`) mediante **Automation Framework** (`zap.yaml` desde `zap.yaml.example`, política `API-minimal` con `exitStatus` fail-closed, o fallback de escaneo rápido).
4.  **Deuda Técnica:** `radon` (Complejidad ciclomática Grado A, `CC <= 5`; mantenibilidad Grado A).
5.  **Profiling:** `cProfile` / `pstats` y `memray` no-root in-process (análisis de CPU/RAM sin `SYS_PTRACE` ni privilegios root).
6.  **Lógica Unitaria e Intercepción:** `pytest`, `pytest-cov` (>= 95%), y `pytest-mock` (aislamiento puro de I/O externo).
7.  **Paridad de Esquema Real (Anti-Mock Blindness):** `Alembic` + `PostgreSQL 17` efímero auditado con `.agents/scripts/verify_alembic_orm_parity.py` *(para proyectos **Django / DRF** que reutilizan `sinfallas/base-python-uv`, la autodetección mapea al blueprint [`python/`](../python/README.es.md) compartiendo la Compuerta 5 de paridad de rutas API vía `_api_parity_frameworks.py` y la Compuerta 7 de paridad ORM Django en `verify_alembic_orm_parity.py`)*.
8.  **Caché en Memoria Multi-Hilo:** `KeyDB` (`server-threads 2`) para operaciones atómicas, rate limiting y sesiones.
9.  **Fuzzing y Contratos:** Contratos de consumidor Pact V4 Zero-Infra (`make qa-contracts`) más fuzzing OpenAPI bajo demanda con `schemathesis` dentro del contenedor efímero `qa-backend`.
10. **Comportamiento (BDD):** `Karate Labs` (Escenarios funcionales Gherkin en `test/api_test.feature`).
11. **Pruebas de Mutación:** `mutmut` (Inserción de mutantes lógicos para auditar los *asserts*).
12. **Ingeniería del Caos Sin Socket:** `socketless_chaos_proxy.py` (`chaos-proxy`, `0 /var/run/docker.sock`, opt. `Toxiproxy`) orquestado con `Locust`/`k6` (inyección de latencia, jitter, drops y TCP resets con auto-recovery).
13. **Observabilidad:** `prometheus-fastapi-instrumentator` (Métricas RED en tiempo real) y OpenTelemetry (`InMemorySpanExporter` / `traceparent`).
14. **Pruebas Basadas en Propiedades y Fuzzing (`enterprise`):** Invariantes `Hypothesis` (`references/20-property-stateful-fuzz-determinism.md`).

## 3. Arquitectura de las Pruebas a Generar

### A. Observabilidad en Código (Requisito Previo Innegociable)
*   Antes de realizar cualquier auditoría, DEBES asegurar que el archivo raíz de FastAPI (ej. `src/main.py`) esté instrumentado inyectando estas dos líneas exactas para exponer la ruta `/metrics` de manera no intrusiva:

```python
    from prometheus_fastapi_instrumentator import Instrumentator
    # Inyectar después de definir app = FastAPI():
    Instrumentator().instrument(app).expose(app)
```

### B. Lógica Interna, Mocking y Frontera Anti-Mock Blindness
*   Usa `httpx` y el `TestClient` nativo de FastAPI para simular peticiones sin depender de la red externa.
*   **Frontera Estricta (Tool Boundary):** Todos los archivos de pruebas unitarias DEBEN llamarse `.unit.py` o `.spec.py` para aislar su ejecución.
*   **Aislamiento Unitario:** En pruebas `.unit.py`, usa `pytest-mock` para aislar llamadas HTTP hacia terceros o APIs externas.
*   **Imports Relativos a `src/` (`mutmut 3.x`):** Importa siempre los módulos de forma relativa a `src/` (`from main import ...`, `uvicorn main:app` con `PYTHONPATH=/app/src`, nunca `from src.main`) para que el trampolín de `mutmut` funcione sin errores.
*   **Anti-Mock Blindness (Obligatorio en Persistencia):** NUNCA simules la base de datos con mocks ciegos para validar modelos SQLAlchemy o migraciones Alembic. Las pruebas de integración (`.int.py` o flujos de repositorio) DEBEN validarse contra el contenedor `postgres:17` efímero. Hidrata `initdb/01-init-rls-role.sql.example` en `initdb/01-init-rls-role.sql` antes de ejecutar `make qa-integration` / `make qa-migration` para que PostgreSQL aprovisione el rol `app_runtime_user` (`NOBYPASSRLS`) usado por `DATABASE_URL`. Cada cambio en `src/models/` exige su correspondiente migración `alembic revision --autogenerate` verificada en PostgreSQL real.

### C. Análisis de Complejidad y Profiling No-Root (`radon` + `cProfile`/`memray`)
*   **Regla de Complejidad:** Ningún bloque de código generado puede superar complejidad ciclomática Grado `A` (`CC <= 5`). El índice de mantenibilidad (MI) debe ser Grado `A`.
*   **Profiling:** Para endpoints pesados, perfilaremos la aplicación bajo carga utilizando `cProfile`/`pstats` (`reports/profile-stats.txt`) y `memray` in-process no-root (`--cap-drop=ALL`, cero `SYS_PTRACE`) para detectar cuellos de botella de CPU/RAM y bloqueos en el *Event Loop*.

### D. Comportamiento y Caja Negra (`Karate Labs`)
*   Escribe archivos `.feature` en la carpeta `test/` (ej. `test/api_test.feature`). La API se considerará una caja negra opaca y será atacada a través de su puerto HTTP expuesto (8000).

### E. Contratos y Seguridad Dinámica (`Pact V4` / `Schemathesis` + `OWASP ZAP`)
*   `make qa-contracts` ejecuta contratos de consumidor Pact V4 Zero-Infra (`tests/contracts/test_pact_consumer.py`); opcionalmente puede invocarse fuzzing OpenAPI con `schemathesis` dentro del contenedor efímero `qa-backend` sobre `openapi.json` para detectar errores HTTP 500 no controlados por Pydantic.
*   `OWASP ZAP` se ejecuta mediante el **Automation Framework** (`zap.yaml` con política activa `API-minimal` y `exitStatus` fail-closed, o fallback de escaneo rápido si `zap.yaml` no existe) interceptando cabeceras OSHP faltantes (CORS, HSTS, X-Frame-Options) y hallazgos API de alto riesgo sin asfixiar el pipeline.

### F. Resiliencia Extrema (Ingeniería del Caos Sin Socket con `chaos-proxy`)
*   Las pruebas de estrés tradicionales asumen una red perfecta. El **Socketless Chaos Proxy** no-root (`.agents/scripts/socketless_chaos_proxy.py` ejecutado como `chaos-proxy` en `sinfallas/base-python-uv:3.15`, equivalente externo opcional `Toxiproxy`) está aislado en el overlay opt-in `docker-compose.chaos.yml.example` (`--profile chaos`, cero `/var/run/docker.sock`, `--cap-drop=ALL`, `read_only: true`) exclusivamente para laboratorio aislado, inyectando latencia determinista (Jitter), descartes y resets TCP sobre el tráfico hacia FastAPI mientras Locust/k6 envía oleadas de usuarios concurrentes. El objetivo es certificar que la arquitectura no entra en un interbloqueo (*deadlock*) cuando la infraestructura subyacente falla.

### G. Ingestión Inteligente (Paso 0 - Graphify AST CLI-First)
*   **Regla (Exclusiva para ti, IA):** Tienes estrictamente prohibido generar código o pruebas a ciegas. Extrae o refresca el grafo AST mediante el extractor CLI efímero (`./scripts/actualizar-grafos-graphify.sh fastapi`) y consulta invocadores/invocados vía `python3 .agents/scripts/inspect_blast_radius.py "<simbolo>"` (o la herramienta MCP `inspect_ast_blast_radius`), sin levantar demonios en el puerto 8080. Además, DEBES leer silenciosamente los lineamientos de linters y dependencias definidos en `pyproject.toml` para adaptar tu código a las reglas del repositorio y pasar las métricas en tu primer intento.

### H. Seguridad por Diseño Obligatoria (DISA ASD STIG V6R5 y OWASP ASVS 5.0)
*   Al programar o auditar endpoints en FastAPI, DEBES implementar y cubrir con pruebas unitarias/BDD los **22 patrones de [`docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.es.md`](../docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.es.md)**:
    *   **Sesiones e Identidad (`APSC-DV-000010, 000070, 000080, 000300, 000320, 000530` y `OWASP ASVS 5.0 V6/V7`):** Límites de sesiones concurrentes en KeyDB (con ACL endurecida `user default off`), *idle timeouts* por rol (**10 min** admin / **15 min** operador), rotación de ID de sesión con CSPRNG validado, bloqueo de cuenta tras **3 intentos fallidos en 15 min** con verificación Argon2id en tiempo constante (`DUMMY_ARGON2_HASH`), política STIG de 15 caracteres/5 generaciones y expiración de cuentas temporales (72h) e inactivas (35d).
    *   **Validación, Canonicalización y Archivos (`APSC-DV-002390, 002485, 002510, 002520, 002960` y `OWASP ASVS 5.0 V1/V2/V5`):** `ConfigDict(extra="forbid")`, normalización Unicode `NFKC` antes de validar, prohibición absoluta de `shell=True`/`pickle`/`yaml.load`, XML sin DTD ni entidades externas (`resolve_entities=False`, `no_network=True`), y validación de archivos por *Magic Bytes* y mapas de índices en lista blanca.
    *   **Auditoría Inmutable, Fail-Secure, OSHP y API Top 10 (`APSC-DV-000450, 000650, 001090, 001350, 002310, 002590, 002770, 003310` y `OWASP ASVS 5.0 V4/V11/V15/V16/OSHP`):** Logs UTC encadenados con HMAC-SHA256 libres de inyección CR/LF y con 0 secretos/tokens, alerta al **75% de almacenamiento de auditoría**, zeroización de búferes de secretos en memoria, purga de credenciales en exportaciones de BD, cabeceras **OWASP OSHP**, arranque *Fail-Secure* con auto-verificación criptográfica, cuotas anti-data-mining, mitigación de BOLA/BOPLA/BFLA, modelo de amenazas como código (`pytm`) y generación de **CycloneDX SBOM/CBOM**.

## 4. Comandos de Ejecución Local para Desarrolladores (y para la IA)

En lugar de construir comandos complejos de Docker, **DEBES** instruir al usuario (o ejecutar autónomamente si tienes acceso a terminal) utilizando el `Makefile` estandarizado:

**Paso 0: Ingestión de Contexto y Grafo AST (`CLI-First`)**
Extrae/actualiza el grafo de conocimiento AST del código fuente y consulta el radio de impacto antes de editar:
```bash
./scripts/actualizar-grafos-graphify.sh fastapi
python3 .agents/scripts/inspect_blast_radius.py "<simbolo_o_archivo>"
```

**Paso 1: Gestionar Servicios Efímeros vía Make (`Rule Zero`)**
Todos los servicios de persistencia (`postgres`, `keydb`), contratos de carga (`k6-smoke`, `karatelabs`) y caos arrancan y se detienen automáticamente mediante las metas `make`; ejecuta `make clean-cache` para limpiar los contenedores.

**Paso 2: Ejecutar las suites de validación estándar (Pipeline Regular)**

*   **Auditoría SAST, Linting y Complejidad:**
```bash
make qa-lint
```

*   **Pruebas Unitarias Aisladas (Cobertura innegociable >= 95%):**
```bash
make qa-unit
```

*   **Pruebas de Mutación (Solidez de Assertions):**
```bash
make qa-mutation
```

*   **Paridad de Esquema y Migraciones (PostgreSQL 17):**
```bash
make qa-migration
```

*   **Integración Cross-Módulo (Sin Mocks Ciegos):**
```bash
make qa-integration
```

*   **Contratos Zero-Infra (Pact V4) y Carga HTTP Base (k6):**
```bash
make qa-contracts
make qa-load
```

*   **Comportamiento BDD (Karate):**
```bash
make qa-bdd
```

*   **Seguridad Dinámica DAST (OWASP ZAP):**
```bash
make qa-dast
```

*   **Profiling In-Process No-Root (`cProfile`/`memray`), Observabilidad y SBOM CycloneDX:**
```bash
# El profiler no-root corre in-process con cap_drop: [ALL], no-new-privileges:true (cero SYS_PTRACE) escribiendo reports/profile-stats.txt.
# Incluye mutmut_gates.py (qa-mutation) y zap.yaml (.:/zap/wrk:ro + ./reports:/reports:rw -> reports/zap-report.{html,json}).
make qa-profile
make qa-observability
make qa-sbom
```

**Paso 3: Certificación de Nivel 11X (Ingeniería del Caos Sin Socket y Observabilidad)**
Este comando activa el perfil oculto. Despierta a `chaos-proxy` (`socketless_chaos_proxy.py`, cero `/var/run/docker.sock`), Locust/k6 y Prometheus simultáneamente para estresar la API mientras se simula una degradación severa de la red.
```bash
make qa-chaos
```
*(Durante el ataque, visualiza las métricas en `http://localhost:9090` o revisa `reports/chaos-report.html` para validar la tasa de supervivencia de los requests).*
