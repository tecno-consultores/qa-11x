// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { certify11xGate } from '../src/tools/certify-gate.js';
import {
  checkIgnoredTestsParity,
  collectIgnoredTestCandidates,
  isCandidateTestOrScriptPath,
} from '../src/tools/certifyGitignoreParity.js';
import {
  checkExecutableScriptsModeParity,
  isCandidateOperationalScriptPath,
  parseLsFilesStageOutput,
} from '../src/tools/certifyExecModeParity.js';
import {
  evaluateDjangoOrmParity,
  extractDjangoRoutesFromProject,
  extractFullstackJsFileRoutes,
  extractPhpRoutesEnhanced,
  extractSymfonyYamlRoutes,
  hasParityIgnoreNearIndex,
  joinUrlPaths,
  stripJsCommentsPreserveLines,
  stripPhpCommentsPreserveLines,
} from '../src/tools/certifyFrameworkParity.js';
import { WorkspacePathValidationError } from '../src/security/workspacePathValidator.js';
import { recordQaStageEvidence } from '../src/services/qa-evidence.js';
import { CertifyGateInputSchema } from '../src/types.js';

describe('certify-gate', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gate-test-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  function setupNominalProject(dir: string): void {
    fs.writeFileSync(path.join(dir, 'TESTING.md'), '# Testing QA 11X\nCoverage >= 95%');
    fs.writeFileSync(path.join(dir, 'CHANGELOG.md'), '# Changelog\n\n## [Unreleased]\n- Initial feature\n');
    fs.writeFileSync(path.join(dir, 'SECURITY.md'), '# Security Policy\nDISA STIG V6R5\n');
    fs.writeFileSync(path.join(dir, '.npmrc'), 'ignore-scripts=true\n');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'app' }, null, 2));

    const compDir = path.join(dir, 'src', 'components');
    fs.mkdirSync(compDir, { recursive: true });
    fs.writeFileSync(path.join(compDir, 'Header.vue'), '<template><header>ok</header></template>');
    fs.writeFileSync(path.join(compDir, 'Header.unit.ts'), '// unit test');

    const modelDir = path.join(dir, 'src', 'models');
    fs.mkdirSync(modelDir, { recursive: true });
    fs.writeFileSync(
      path.join(modelDir, 'user.py'),
      'from sqlalchemy.orm import DeclarativeBase\nclass User(DeclarativeBase):\n    __tablename__ = "users"\n'
    );
    const alembicDir = path.join(dir, 'alembic', 'versions');
    fs.mkdirSync(alembicDir, { recursive: true });
    fs.writeFileSync(path.join(alembicDir, '001_init.py'), '# migration');

    const graphDir = path.join(dir, 'graphify-out');
    fs.mkdirSync(graphDir, { recursive: true });
    fs.writeFileSync(
      path.join(graphDir, 'graph.json'),
      JSON.stringify({ nodes: [{ id: 'n_user', source_file: 'src/models/user.py' }], links: [] }),
      'utf8'
    );
  }

  it('certifica exitosamente un proyecto que cumple todas las compuertas 11X', async () => {
    setupNominalProject(tempDir);

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(true);
    expect(result.checks.zero_unmerged_examples).toBe(true);
    expect(result.checks.zero_secrets_exposed).toBe(true);
    expect(result.checks.json_integrity).toBe(true);
    expect(result.checks.zero_orphan_ui_components).toBe(true);
    expect(result.checks.orm_alembic_parity).toBe(true);
    expect(result.checks.security_stig_owasp_clean).toBe(true);
    expect(result.checks.documentation_synced).toBe(true);
    expect(result.checks.zero_orphan_api_endpoints).toBe(false);
    expect(result.checks.ast_topology_clean).toBe(true);
    expect(result.checks.lint_evidence_verified).toBe(false);
    expect(result.checks.unit_evidence_verified).toBe(false);
    expect(result.check_statuses?.zero_orphan_api_endpoints).toBe('SKIPPED');
    expect(result.check_statuses?.ast_topology_clean).toBe('PASSED');
    expect(result.check_statuses?.lint_evidence_verified).toBe('SKIPPED');
    expect(result.check_statuses?.unit_evidence_verified).toBe('SKIPPED');
    expect(result.skipped_checks).toEqual(
      expect.arrayContaining([
        'zero_orphan_api_endpoints',
        'lint_evidence_verified',
        'unit_evidence_verified',
      ])
    );
    expect(result.blockers).toHaveLength(0);
  });

  it('bloquea la certificación si existen archivos .example sin fusionar en la raíz', async () => {
    setupNominalProject(tempDir);
    fs.writeFileSync(path.join(tempDir, 'docker-compose.yml.example'), '# example');

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.checks.zero_unmerged_examples).toBe(false);
    expect(result.blockers.some((b) => b.includes('.example sin fusionar'))).toBe(true);
  });

  it('bloquea .example aunque manifest.json o package.json suplanten qa-11x, salvo opt-in explícito', async () => {
    setupNominalProject(tempDir);
    fs.writeFileSync(path.join(tempDir, 'manifest.json'), JSON.stringify({ repository: 'qa-11x' }));
    fs.mkdirSync(path.join(tempDir, 'mcp-server'), { recursive: true });
    fs.writeFileSync(path.join(tempDir, 'mcp-server', '.npmrc'), 'ignore-scripts=true\n');
    fs.writeFileSync(
      path.join(tempDir, 'mcp-server', 'package.json'),
      JSON.stringify({ name: '@sinfallas/mcp-qa-11x' })
    );
    fs.writeFileSync(path.join(tempDir, 'docker-compose.yml.example'), '# example');

    // Sin opt-in explícito debe bloquear aunque los metadatos digan qa-11x
    const spoofedRes = await certify11xGate(tempDir);
    expect(spoofedRes.gate_passed).toBe(false);
    expect(spoofedRes.checks.zero_unmerged_examples).toBe(false);
    expect(spoofedRes.check_statuses?.zero_unmerged_examples).toBe('FAILED');
    expect(spoofedRes.blockers.some((b) => b.includes('.example sin fusionar'))).toBe(true);

    // Con allowUnmergedExamples=true reporta SKIPPED y permite aprobar si strict=false
    const optInOptionRes = await certify11xGate(tempDir, { allowUnmergedExamples: true });
    expect(optInOptionRes.check_statuses?.zero_unmerged_examples).toBe('SKIPPED');
    expect(optInOptionRes.checks.zero_unmerged_examples).toBe(false);
    expect(optInOptionRes.skipped_checks).toContain('zero_unmerged_examples');
    expect(optInOptionRes.gate_passed).toBe(true);

    // Con strict=true un check SKIPPED bloquea la compuerta
    const strictOptInRes = await certify11xGate(tempDir, {
      allowUnmergedExamples: true,
      strict: true,
    });
    expect(strictOptInRes.gate_passed).toBe(false);
    expect(strictOptInRes.blockers).toContain('STRICT_SKIPPED_CHECK: zero_unmerged_examples');

    // Con variable de entorno QA11X_BLUEPRINT_SOURCE_REPO=1 también reporta SKIPPED
    const prevEnv = process.env.QA11X_BLUEPRINT_SOURCE_REPO;
    process.env.QA11X_BLUEPRINT_SOURCE_REPO = '1';
    try {
      const envOptInRes = await certify11xGate(tempDir);
      expect(envOptInRes.check_statuses?.zero_unmerged_examples).toBe('SKIPPED');
      expect(envOptInRes.gate_passed).toBe(true);
    } finally {
      if (prevEnv === undefined) {
        delete process.env.QA11X_BLUEPRINT_SOURCE_REPO;
      } else {
        process.env.QA11X_BLUEPRINT_SOURCE_REPO = prevEnv;
      }
    }
  });

  it('maneja manifest.json corrupto con generar-manifiesto.py y errores de lectura en CHANGELOG.md/ROADMAP.md', async () => {
    setupNominalProject(tempDir);
    fs.mkdirSync(path.join(tempDir, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(tempDir, 'scripts', 'generar-manifiesto.py'), '# gen\n');
    fs.writeFileSync(path.join(tempDir, 'manifest.json'), '{bad json');
    fs.rmSync(path.join(tempDir, 'CHANGELOG.md'));
    fs.mkdirSync(path.join(tempDir, 'CHANGELOG.md'));
    fs.mkdirSync(path.join(tempDir, 'ROADMAP.md'));

    const res = await certify11xGate(tempDir, { requireLintEvidence: false });
    expect(res.gate_passed).toBe(false);
    expect(res.blockers).toContain('No se pudo validar la integridad criptográfica de manifest.json.');
    expect(res.blockers).toContain('No se pudo leer CHANGELOG.md.');
  });

  it('rechaza rutas críticas del sistema, traversal .. y raíz tmpdir/HOME en certify11xGate (F2.5)', async () => {
    await expect(certify11xGate('/etc')).rejects.toThrow(WorkspacePathValidationError);
    await expect(certify11xGate('../outside')).rejects.toThrow(WorkspacePathValidationError);
    await expect(certify11xGate(os.tmpdir())).rejects.toThrow(WorkspacePathValidationError);
    await expect(certify11xGate(os.homedir())).rejects.toThrow(WorkspacePathValidationError);
  });

  it('bloquea la certificación si detecta claves duplicadas en JSON', async () => {
    setupNominalProject(tempDir);
    fs.writeFileSync(path.join(tempDir, 'config.json'), '{\n  "port": 8080,\n  "port": 9090\n}\n');

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.checks.json_integrity).toBe(false);
    expect(result.blockers.some((b) => b.includes('Claves duplicadas'))).toBe(true);
  });

  it('bloquea la certificación si existen componentes UI huérfanos sin prueba unitaria', async () => {
    setupNominalProject(tempDir);
    const compDir = path.join(tempDir, 'src', 'components');
    fs.writeFileSync(path.join(compDir, 'Modal.vue'), '<template><div>modal</div></template>');

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.checks.zero_orphan_ui_components).toBe(false);
    expect(result.blockers.some((b) => b.includes('Componente UI huérfano'))).toBe(true);
  });

  it('bloquea la certificación si existen modelos SQLAlchemy sin directorio de migraciones Alembic', async () => {
    setupNominalProject(tempDir);
    const alembicDir = path.join(tempDir, 'alembic');
    fs.rmSync(alembicDir, { recursive: true, force: true });

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.checks.orm_alembic_parity).toBe(false);
    expect(result.blockers.some((b) => b.includes('Modelos SQLAlchemy detectados'))).toBe(true);
  });

  it('bloquea la certificación si falta TESTING.md o CHANGELOG.md carece de ## [Unreleased]', async () => {
    setupNominalProject(tempDir);
    fs.unlinkSync(path.join(tempDir, 'TESTING.md'));
    fs.writeFileSync(path.join(tempDir, 'CHANGELOG.md'), '# Changelog\n\n## [1.0.0]\n');

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.checks.documentation_synced).toBe(false);
    expect(result.blockers.some((b) => b.includes('TESTING.md'))).toBe(true);
    expect(result.blockers.some((b) => b.includes('## [Unreleased]'))).toBe(true);
  });

  it('bloquea si falta por completo el archivo CHANGELOG.md', async () => {
    setupNominalProject(tempDir);
    fs.unlinkSync(path.join(tempDir, 'CHANGELOG.md'));

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.blockers.some((b) => b.includes('Falta archivo de historial CHANGELOG.md'))).toBe(true);
  });

  it('bloquea la certificación y propaga vulnerabilidad HIGH no secreta', async () => {
    setupNominalProject(tempDir);
    fs.writeFileSync(path.join(tempDir, 'src', 'schemas.py'), 'class UserCreateRequest(BaseModel):\n  name: str\n');

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.checks.security_stig_owasp_clean).toBe(false);
    expect(result.blockers.some((b) => b.includes('Vulnerabilidad HIGH'))).toBe(true);
  });

  it('bloquea la certificación y propaga secretos como vulnerabilidad crítica', async () => {
    setupNominalProject(tempDir);
    fs.writeFileSync(path.join(tempDir, 'secret.py'), 'TOKEN = "ghp_111122223333444455556666777788889999"\n'); // qa-secret-fixture-ok

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.checks.zero_secrets_exposed).toBe(false);
    expect(result.blockers.some((b) => b.includes('Secreto detectado'))).toBe(true);
  });

  it('bloquea la certificación si CHANGELOG.md tiene cabeceras de versión duplicadas o ACTIVE_TASK.md incumple reglas', async () => {
    setupNominalProject(tempDir);
    fs.writeFileSync(
      path.join(tempDir, 'CHANGELOG.md'),
      '# Changelog\n\n## [Unreleased]\n- Cambio 1\n\n## [1.0.0]\n- Inicial\n\n## [1.0.0]\n- Duplicado\n'
    );
    const agentsDir = path.join(tempDir, '.agents');
    fs.mkdirSync(agentsDir, { recursive: true });
    const bloatedLines = Array.from({ length: 42 }, (_, idx) => `- [ ] Fase ${idx + 1}`).join('\n');
    fs.writeFileSync(
      path.join(agentsDir, 'ACTIVE_TASK.md'),
      `# Active Task\n- **Estado:** COMPLETED (100%)\n${bloatedLines}\n`
    );

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.checks.documentation_synced).toBe(false);
    expect(result.blockers.some((b) => b.includes('Encabezado de versión duplicado en CHANGELOG.md: [1.0.0]'))).toBe(true);
    expect(result.blockers.some((b) => b.includes('excede el presupuesto compacto de 40 líneas'))).toBe(true);
    expect(result.blockers.some((b) => b.includes('marcado como COMPLETED pero aún contiene fases pendientes'))).toBe(true);

    const cacheDir = path.join(agentsDir, '.cache');
    fs.mkdirSync(cacheDir, { recursive: true });
    fs.writeFileSync(path.join(cacheDir, 'session_checkpoint.json'), '{bad json');
    const corruptCkpt = await certify11xGate(tempDir);
    expect(corruptCkpt.blockers.some((b) => b.includes('session_checkpoint.json contiene JSON corrupto'))).toBe(true);

    fs.writeFileSync(path.join(agentsDir, 'ACTIVE_TASK.md'), '# Active Task\n- **Estado:** IN_PROGRESS\n- [ ] F2\n');
    fs.writeFileSync(
      path.join(cacheDir, 'session_checkpoint.json'),
      JSON.stringify({ status: 'CERTIFIED_CLEAN', intent_140chars: 'x'.repeat(141), planned_steps: ['F2'] })
    );
    const incohCkpt = await certify11xGate(tempDir);
    expect(incohCkpt.blockers.some((b) => b.includes('excede 140 caracteres'))).toBe(true);
    expect(incohCkpt.blockers.some((b) => b.includes('aún tiene planned_steps'))).toBe(true);
    expect(incohCkpt.blockers.some((b) => b.includes('no coincide con Estado COMPLETED'))).toBe(true);
  });

  it('bloquea la certificación si graph.json presenta una violación topológica UI -> DB o está corrupto', async () => {
    setupNominalProject(tempDir);
    const graphDir = path.join(tempDir, 'graphify-out');
    fs.mkdirSync(graphDir, { recursive: true });
    fs.writeFileSync(
      path.join(graphDir, 'graph.json'),
      JSON.stringify({
        links: [{ source: 'src/views/Dashboard.vue', target: 'src/models.py' }],
      })
    );
    const vueGraphDir = path.join(tempDir, 'vue3', 'graphify-out');
    fs.mkdirSync(vueGraphDir, { recursive: true });
    fs.writeFileSync(path.join(vueGraphDir, 'graph.json'), '{ invalid json');

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.checks.ast_topology_clean).toBe(false);
    expect(result.blockers.some((b) => b.includes('Violación topológica AST'))).toBe(true);
    expect(result.blockers.some((b) => b.includes('Archivo de grafo AST corrupto'))).toBe(true);
  });

  it('detecta QA-KARATE-IDEMP en archivos .feature y SEC-12 en despachadores MCP sin validación RBAC', async () => {
    setupNominalProject(tempDir);
    fs.writeFileSync(
      path.join(tempDir, 'api_test.feature'),
      "Feature: API\nScenario: Test\nAnd header Idempotency-Key = '018f4a12-8888-7000-8000-000000000001'\n"
    );
    fs.writeFileSync(
      path.join(tempDir, 'src', 'mcp_dispatcher.py'),
      'async def execute_reboot_router(router_id: str):\n    return await service_reboot(router_id)\n'
    );

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.checks.security_stig_owasp_clean).toBe(false);
    expect(result.blockers.some((b) => b.includes('QA-KARATE-IDEMP'))).toBe(true);
    expect(result.blockers.some((b) => b.includes('SEC-12'))).toBe(true);
  });

  it('detecta llamadas HTTP huérfanas en frontend hacia endpoints inexistentes (zero_orphan_api_endpoints)', async () => {
    setupNominalProject(tempDir);

    const apiDir = path.join(tempDir, 'fastapi', 'src', 'api', 'v1');
    fs.mkdirSync(apiDir, { recursive: true });
    fs.writeFileSync(
      path.join(apiDir, 'routers.py'),
      'router = APIRouter(prefix="/devices")\n@router.get("")\nasync def list_devices():\n    return []\n@router.get("/{device_id}")\nasync def get_device(device_id: str):\n    return {}\n'
    );
    fs.writeFileSync(
      path.join(tempDir, 'fastapi', 'src', 'legacy.py'),
      '@app.get("status")\nasync def status():\n    return {}\n'
    );

    const nodeApiDir = path.join(tempDir, 'node-backend', 'src');
    fs.mkdirSync(path.join(nodeApiDir, 'node_modules'), { recursive: true });
    fs.writeFileSync(
      path.join(nodeApiDir, 'routes.ts'),
      'app.get("/api/v1/nodes/:id", (req, res) => res.json({}));\n'
    );

    const frontDir = path.join(tempDir, 'vue3', 'src', 'services');
    fs.mkdirSync(frontDir, { recursive: true });
    fs.writeFileSync(path.join(frontDir, 'api.unit.ts'), '// ignored test file\n');
    fs.writeFileSync(
      path.join(frontDir, 'api.ts'),
      'export async function fetchAll() {\n  await http.get("/api/v1/devices");\n  await http.get("api/v1/devices/123?refresh=true");\n  await http.get("/api/v1/nodes/abc");\n  await http.get("/health");\n  await http.get("https://external.example.com/status");\n  await http.post("/api/v1/nonexistent-endpoint");\n}\n'
    );

    const result = await certify11xGate(tempDir);
    expect(result.gate_passed).toBe(false);
    expect(result.checks.zero_orphan_api_endpoints).toBe(false);
    expect(
      result.blockers.some((b) =>
        b.includes('Llamada HTTP huérfana en frontend hacia endpoint inexistente (404/405): [POST] /api/v1/nonexistent-endpoint')
      )
    ).toBe(true);
  });

  it('excluye .env.example en zero_unmerged_examples y soporta estructura monorepo (fastapi/migrations/versions y docs en ../)', async () => {
    setupNominalProject(tempDir);
    // 1. .env.example en la raíz no debe bloquear zero_unmerged_examples
    fs.writeFileSync(path.join(tempDir, '.env.example'), 'DATABASE_URL=postgresql://...\n');
    // 2. Modelos en fastapi/src/models y migraciones en fastapi/migrations/versions
    fs.mkdirSync(path.join(tempDir, 'fastapi', 'src', 'models'), { recursive: true });
    fs.writeFileSync(path.join(tempDir, 'fastapi', 'src', 'models', 'user.py'), 'class User: pass\n');
    fs.mkdirSync(path.join(tempDir, 'fastapi', 'migrations', 'versions'), { recursive: true });

    const rootRes = await certify11xGate(tempDir);
    expect(rootRes.checks.zero_unmerged_examples).toBe(true);
    expect(rootRes.checks.orm_alembic_parity).toBe(true);
    expect(rootRes.gate_passed).toBe(true);

    // 3. Invocar certify11xGate directamente sobre el sub-stack fastapi/ (TESTING.md y CHANGELOG.md están en ../)
    const subStackRes = await certify11xGate(path.join(tempDir, 'fastapi'));
    expect(subStackRes.checks.documentation_synced).toBe(true);
  });

  it('exime env.example, *.env.example y variantes .env.*.example en zero_unmerged_examples sin eximir blueprints reales', async () => {
    setupNominalProject(tempDir);
    fs.writeFileSync(path.join(tempDir, 'env.example'), 'PORT=8080\n');
    fs.writeFileSync(path.join(tempDir, '.env.production.example'), 'APP_ENV=production\n');
    fs.writeFileSync(path.join(tempDir, 'env.staging.example'), 'APP_ENV=staging\n');
    fs.writeFileSync(path.join(tempDir, 'desechable.env.example'), 'CONTAINER_NAME=demo\n');
    fs.writeFileSync(path.join(tempDir, 'app.prod.env.example'), 'APP_ENV=prod\n');

    const okRes = await certify11xGate(tempDir);
    expect(okRes.checks.zero_unmerged_examples).toBe(true);
    expect(okRes.gate_passed).toBe(true);

    fs.writeFileSync(path.join(tempDir, 'pyproject.toml.example'), '[project]\nname="demo"\n');
    const failRes = await certify11xGate(tempDir);
    expect(failRes.checks.zero_unmerged_examples).toBe(false);
    expect(failRes.gate_passed).toBe(false);
    expect(failRes.blockers.some((b) => b.includes('pyproject.toml.example'))).toBe(true);
  });

  it('aprueba session_checkpoint.json IN_PROGRESS con intent_140chars válido', async () => {
    setupNominalProject(tempDir);
    const cacheDir = path.join(tempDir, '.agents', '.cache');
    fs.mkdirSync(cacheDir, { recursive: true });
    fs.writeFileSync(
      path.join(cacheDir, 'session_checkpoint.json'),
      JSON.stringify({ status: 'IN_PROGRESS', intent_140chars: 'Tarea activa en curso' })
    );
    const res = await certify11xGate(tempDir);
    expect(res.blockers.every((b) => !b.includes('session_checkpoint.json'))).toBe(true);
  });

  it('F1.9: bloquea en modo fail-closed ante JSON sintácticamente corrupto o ilegible y marca SKIPPED si no hay JSON', async () => {
    setupNominalProject(tempDir);
    fs.writeFileSync(path.join(tempDir, 'corrupt.json'), '{ "broken": true, }', 'utf8');
    fs.writeFileSync(path.join(tempDir, 'broken.json.example'), '{"unclosed": [1, 2', 'utf8');

    const corruptRes = await certify11xGate(tempDir);
    expect(corruptRes.gate_passed).toBe(false);
    expect(corruptRes.checks.json_integrity).toBe(false);
    expect(corruptRes.check_statuses?.json_integrity).toBe('FAILED');
    expect(corruptRes.blockers.some((b) => b.includes('INVALID_JSON:') && b.includes('corrupt.json'))).toBe(true);
    expect(corruptRes.blockers.some((b) => b.includes('INVALID_JSON:') && b.includes('broken.json.example'))).toBe(true);

    // Archivo JSON ilegible (sin permisos de lectura) también falla fail-closed
    fs.rmSync(path.join(tempDir, 'corrupt.json'));
    fs.rmSync(path.join(tempDir, 'broken.json.example'));
    const unreadableJson = path.join(tempDir, 'unreadable.json');
    fs.writeFileSync(unreadableJson, '{"ok": true}', 'utf8');
    fs.chmodSync(unreadableJson, 0o000);
    try {
      const unreadableRes = await certify11xGate(tempDir);
      expect(unreadableRes.gate_passed).toBe(false);
      expect(unreadableRes.check_statuses?.json_integrity).toBe('FAILED');
      expect(unreadableRes.blockers.some((b) => b.includes('INVALID_JSON:') && b.includes('unreadable.json'))).toBe(true);
    } finally {
      fs.chmodSync(unreadableJson, 0o600);
    }

    // Sin ningún .json ni .json.example -> SKIPPED (nunca PASSED)
    fs.rmSync(unreadableJson);
    fs.rmSync(path.join(tempDir, 'package.json'));
    const noJsonRes = await certify11xGate(tempDir);
    expect(noJsonRes.checks.json_integrity).toBe(false);
    expect(noJsonRes.check_statuses?.json_integrity).toBe('SKIPPED');
    expect(noJsonRes.skipped_checks).toContain('json_integrity');
    expect(noJsonRes.gate_passed).toBe(true);
  });

  it('F1.6/F1.7: en modo strict=true convierte checks SKIPPED en blockers y pasa cuando todos los 12 core checks tienen targets', async () => {
    expect(CertifyGateInputSchema.parse({ project_path: tempDir }).strict).toBe(false);
    expect(CertifyGateInputSchema.parse({ project_path: tempDir, strict: true }).strict).toBe(true);

    setupNominalProject(tempDir);
    const strictBlocked = await certify11xGate(tempDir, { strict: true });
    expect(strictBlocked.gate_passed).toBe(false);
    expect(strictBlocked.blockers).toEqual(
      expect.arrayContaining([
        'STRICT_SKIPPED_CHECK: zero_orphan_api_endpoints',
        'STRICT_SKIPPED_CHECK: lint_evidence_verified',
      ])
    );

    // Completar targets restantes para los 10 checks: API bidireccional, AST graph y lint evidence
    fs.mkdirSync(path.join(tempDir, 'fastapi', 'src', 'api', 'v1'), { recursive: true });
    fs.writeFileSync(
      path.join(tempDir, 'fastapi', 'src', 'api', 'v1', 'items.py'),
      'router = APIRouter(prefix="/items")\n@router.get("")\nasync def list_items():\n    return []\n',
      'utf8'
    );
    fs.mkdirSync(path.join(tempDir, 'vue3', 'src', 'views'), { recursive: true });
    fs.writeFileSync(
      path.join(tempDir, 'vue3', 'src', 'views', 'Items.vue'),
      '<script setup>http.get("/api/v1/items");</script>\n',
      'utf8'
    );
    fs.writeFileSync(path.join(tempDir, 'vue3', 'src', 'views', 'Items.unit.ts'), '// test\n', 'utf8');
    fs.mkdirSync(path.join(tempDir, 'graphify-out'), { recursive: true });
    fs.writeFileSync(
      path.join(tempDir, 'graphify-out', 'graph.json'),
      JSON.stringify({ nodes: [{ id: 'a', source_file: 'src/app.py' }], links: [] }),
      'utf8'
    );
    fs.mkdirSync(path.join(tempDir, '.git'), { recursive: true });
    const mockGit = ((cmd: string, args?: readonly string[]) => {
      if (path.basename(cmd) === 'git' && args?.includes('status')) return ' M src/models/user.py\n';
      if (path.basename(cmd) === 'git' && args?.[0] === 'rev-parse') return 'abc123\n';
      return '';
    }) as unknown as typeof execFileSync;
    recordQaStageEvidence(tempDir, 'lint', 'PASSED', mockGit);
    recordQaStageEvidence(tempDir, 'unit', 'PASSED', mockGit);

    const strictPassed = await certify11xGate(tempDir, { strict: true, execFileSyncFn: mockGit });
    expect(strictPassed.gate_passed).toBe(true);
    expect(strictPassed.skipped_checks).toEqual([]);
    expect(Object.values(strictPassed.check_statuses ?? {}).every((s) => s === 'PASSED')).toBe(true);
  });

  it('F1.6/F1.7: detecta endpoints backend huérfanos cuando existe directorio frontend con 0 llamadas API y omite solo en mono-layer real', async () => {
    setupNominalProject(tempDir);
    fs.mkdirSync(path.join(tempDir, 'fastapi', 'src', 'api', 'v1'), { recursive: true });
    fs.writeFileSync(
      path.join(tempDir, 'fastapi', 'src', 'api', 'v1', 'orders.py'),
      'router = APIRouter(prefix="/orders")\n@router.get("")\nasync def list_orders():\n    return []\n',
      'utf8'
    );

    // Sin frontend dir -> mono-layer backend -> SKIPPED (no false PASSED)
    const monoBackendRes = await certify11xGate(tempDir);
    expect(monoBackendRes.checks.zero_orphan_api_endpoints).toBe(false);
    expect(monoBackendRes.check_statuses?.zero_orphan_api_endpoints).toBe('SKIPPED');
    expect(monoBackendRes.skipped_checks).toContain('zero_orphan_api_endpoints');
    expect(monoBackendRes.gate_passed).toBe(true);

    // Con vue3/src existente en disco y 0 llamadas API -> FAILED (anti-mono-layer pitfall)
    fs.mkdirSync(path.join(tempDir, 'vue3', 'src', 'views'), { recursive: true });
    fs.writeFileSync(path.join(tempDir, 'vue3', 'src', 'views', 'Empty.vue'), '<template><div/></template>', 'utf8');
    fs.writeFileSync(path.join(tempDir, 'vue3', 'src', 'views', 'Empty.unit.ts'), '// unit', 'utf8');

    const fullstackOrphanRes = await certify11xGate(tempDir);
    expect(fullstackOrphanRes.gate_passed).toBe(false);
    expect(fullstackOrphanRes.checks.zero_orphan_api_endpoints).toBe(false);
    expect(fullstackOrphanRes.check_statuses?.zero_orphan_api_endpoints).toBe('FAILED');
    expect(
      fullstackOrphanRes.blockers.some((b) => b.includes('Endpoint backend huérfano') && b.includes('/api/v1/orders'))
    ).toBe(true);

    // Con directorio backend existente (0 rutas) y frontend haciendo llamadas API -> FAILED
    fs.writeFileSync(
      path.join(tempDir, 'fastapi', 'src', 'api', 'v1', 'orders.py'),
      '# sin rutas\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(tempDir, 'vue3', 'src', 'views', 'Empty.vue'),
      '<script setup>http.get("/api/v1/ghost");</script>',
      'utf8'
    );
    const ghostCallRes = await certify11xGate(tempDir);
    expect(ghostCallRes.check_statuses?.zero_orphan_api_endpoints).toBe('FAILED');
    expect(ghostCallRes.blockers.some((b) => b.includes('Llamada HTTP huérfana') && b.includes('/api/v1/ghost'))).toBe(
      true
    );

    // Sin backend dir (mono-layer frontend) -> SKIPPED
    fs.rmSync(path.join(tempDir, 'fastapi'), { recursive: true, force: true });
    const monoFrontendRes = await certify11xGate(tempDir);
    expect(monoFrontendRes.check_statuses?.zero_orphan_api_endpoints).toBe('SKIPPED');
    expect(monoFrontendRes.checks.zero_orphan_api_endpoints).toBe(false);
  });

  it('F1.6: empareja llamadas nativas fetch() con método implícito GET y método explícito POST', async () => {
    setupNominalProject(tempDir);
    fs.mkdirSync(path.join(tempDir, 'fastapi', 'src', 'api', 'v1'), { recursive: true });
    fs.writeFileSync(
      path.join(tempDir, 'fastapi', 'src', 'api', 'v1', 'devices.py'),
      [
        'router = APIRouter(prefix="/devices")',
        '@router.get("")',
        'async def list_devices():',
        '    return []',
        '@router.post("")',
        'async def create_device():',
        '    return {}',
      ].join('\n'),
      'utf8'
    );
    fs.mkdirSync(path.join(tempDir, 'frontend', 'src', 'api'), { recursive: true });
    fs.writeFileSync(
      path.join(tempDir, 'frontend', 'src', 'api', 'devicesClient.ts'),
      [
        'export async function load() { return fetch(`/api/v1/devices${q ? "?refresh=true" : ""}`); }',
        "export async function save(body: string) { return fetch('/api/v1/devices', {\n  method: 'POST',\n  body,\n}); }",
      ].join('\n'),
      'utf8'
    );

    const res = await certify11xGate(tempDir, { requireLintEvidence: false });
    expect(res.check_statuses?.zero_orphan_api_endpoints).toBe('PASSED');
    expect(res.checks.zero_orphan_api_endpoints).toBe(true);
    expect(res.blockers).toEqual([]);

    // Cobertura de rama: fetch sin comilla de cierre en la misma línea y ruta inexistente en checkUnmergedExamples
    fs.writeFileSync(
      path.join(tempDir, 'frontend', 'src', 'api', 'devicesClient.ts'),
      [
        "const bad = fetch('/api/v1/broken",
        "export async function load() { return fetch('/api/v1/devices'); }",
        "export async function save(body: string) { return fetch('/api/v1/devices', { method: 'POST', body }); }",
      ].join('\n'),
      'utf8'
    );
    const partialFetchRes = await certify11xGate(tempDir, { requireLintEvidence: false });
    expect(partialFetchRes.check_statuses?.zero_orphan_api_endpoints).toBe('PASSED');

    const missingDirRes = await certify11xGate(path.join(tempDir, 'does-not-exist'), { requireLintEvidence: false });
    expect(missingDirRes.gate_passed).toBe(false);
    expect(missingDirRes.blockers.length).toBeGreaterThan(0);
    expect(Object.values(missingDirRes.check_statuses ?? {})).toEqual(
      Array.from({ length: 13 }, () => 'SKIPPED')
    );
  });

  it('F3.4: aplica límite de 40 líneas totales (incluyendo en blanco) en ACTIVE_TASK.md y acepta CERTIFIED_CLEAN y COMPLETED (100%)', async () => {
    setupNominalProject(tempDir);
    const agentsDir = path.join(tempDir, '.agents');
    const cacheDir = path.join(agentsDir, '.cache');
    fs.mkdirSync(cacheDir, { recursive: true });

    // Exactamente 40 líneas con salto de línea final + CERTIFIED_CLEAN + Estado CERTIFIED_CLEAN pasa
    const exact40 = [
      '# Active Task',
      '- **Estado:** CERTIFIED_CLEAN',
      ...Array.from({ length: 38 }, (_, i) => `- [x] Paso ${i + 1}`),
    ].join('\n') + '\n';
    fs.writeFileSync(path.join(agentsDir, 'ACTIVE_TASK.md'), exact40, 'utf8');
    fs.writeFileSync(
      path.join(cacheDir, 'session_checkpoint.json'),
      JSON.stringify({ status: 'CERTIFIED_CLEAN', intent_140chars: 'Cierre limpio', planned_steps: [] })
    );
    const okClean = await certify11xGate(tempDir);
    expect(okClean.gate_passed).toBe(true);
    expect(okClean.blockers).toEqual([]);

    // REQ-33-03: Checkpoint con estado legado COMPLETED (100%) es rechazado (solo IN_PROGRESS | CERTIFIED_CLEAN)
    fs.writeFileSync(
      path.join(agentsDir, 'ACTIVE_TASK.md'),
      '# Active Task\n- **Estado:** COMPLETED (100%)\n- [x] Paso 1\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(cacheDir, 'session_checkpoint.json'),
      JSON.stringify({ status: 'COMPLETED (100%)', intent_140chars: 'Legado completado', planned_steps: [] })
    );
    const rejectedLegacy = await certify11xGate(tempDir);
    expect(rejectedLegacy.gate_passed).toBe(false);
    expect(rejectedLegacy.blockers.some((b) => b.includes('status inválido'))).toBe(true);

    // 22 líneas con contenido + 20 líneas en blanco = 42 líneas totales -> bloquea (> 40)
    const blankPadded = [
      '# Active Task',
      '- **Estado:** CERTIFIED_CLEAN',
      ...Array.from({ length: 20 }, () => ''),
      ...Array.from({ length: 20 }, (_, i) => `- [x] Item ${i + 1}`),
    ].join('\n');
    fs.writeFileSync(path.join(agentsDir, 'ACTIVE_TASK.md'), blankPadded, 'utf8');
    const blankBloated = await certify11xGate(tempDir);
    expect(blankBloated.gate_passed).toBe(false);
    expect(
      blankBloated.blockers.some((b) => b.includes('excede el presupuesto compacto de 40 líneas'))
    ).toBe(true);

    // Archivo ACTIVE_TASK.md vacío + checkpoint con status numérico inválido (tipo != string) -> FAIL-CLOSED
    fs.writeFileSync(path.join(agentsDir, 'ACTIVE_TASK.md'), '', 'utf8');
    fs.writeFileSync(
      path.join(cacheDir, 'session_checkpoint.json'),
      JSON.stringify({ status: 123, intent_140chars: 'Estado numérico', planned_steps: [] })
    );
    const badStatusRes = await certify11xGate(tempDir);
    expect(badStatusRes.gate_passed).toBe(false);
    expect(badStatusRes.blockers.some((b) => b.includes('status inválido o no textual'))).toBe(true);

    fs.writeFileSync(path.join(cacheDir, 'session_checkpoint.json'), 'null', 'utf8');
    const nullRootRes = await certify11xGate(tempDir);
    expect(nullRootRes.gate_passed).toBe(false);
    expect(nullRootRes.blockers.some((b) => b.includes('objeto JSON'))).toBe(true);
  });

  it('blocks fail-securely on unreadable project root, unreadable candidate test files, and unreadable ACTIVE_TASK.md', async () => {
    const lockedRoot = path.join(tempDir, 'locked-root');
    fs.mkdirSync(lockedRoot, { recursive: true });
    fs.chmodSync(lockedRoot, 0o000);
    try {
      const lockedRes = await certify11xGate(lockedRoot, {
        requireLintEvidence: false,
        allowUnmergedExamples: false,
      });
      expect(lockedRes.gate_passed).toBe(false);
      expect(lockedRes.check_statuses?.zero_unmerged_examples).toBe('FAILED');
      expect(lockedRes.check_statuses?.json_integrity).toBe('FAILED');
      expect(
        lockedRes.blockers.some((b) =>
          b.includes('No se pudo enumerar el directorio raíz para verificar archivos .example')
        )
      ).toBe(true);
      expect(
        lockedRes.blockers.some((b) =>
          b.includes('No se pudo enumerar el directorio raíz para validar integridad JSON')
        )
      ).toBe(true);
    } finally {
      fs.chmodSync(lockedRoot, 0o700);
    }

    const lockedFilesProj = path.join(tempDir, 'locked-files-proj');
    fs.mkdirSync(lockedFilesProj, { recursive: true });
    setupNominalProject(lockedFilesProj);
    fs.writeFileSync(
      path.join(lockedFilesProj, 'src', 'components', 'OrphanWidget.vue'),
      '<template><div/></template>',
      'utf8'
    );
    const testsDir = path.join(lockedFilesProj, 'tests');
    fs.mkdirSync(testsDir, { recursive: true });
    const unreadableTest = path.join(testsDir, 'unreadable.unit.ts');
    fs.writeFileSync(unreadableTest, '// unreadable test', 'utf8');
    const agentsDir = path.join(lockedFilesProj, '.agents');
    fs.mkdirSync(agentsDir, { recursive: true });
    const unreadableActiveTask = path.join(agentsDir, 'ACTIVE_TASK.md');
    fs.writeFileSync(unreadableActiveTask, '# Active Task', 'utf8');

    fs.chmodSync(unreadableTest, 0o000);
    fs.chmodSync(unreadableActiveTask, 0o000);
    try {
      const res = await certify11xGate(lockedFilesProj, { requireLintEvidence: false });
      expect(res.gate_passed).toBe(false);
      expect(res.check_statuses?.zero_orphan_ui_components).toBe('FAILED');
      expect(res.blockers).toContain('No se pudo leer .agents/ACTIVE_TASK.md.');
    } finally {
      fs.chmodSync(unreadableTest, 0o600);
      fs.chmodSync(unreadableActiveTask, 0o600);
    }
  });

  it('certify11xGate aborta tempranamente cuando AbortSignal ya fue cancelada', async () => {
    const controller = new AbortController();
    controller.abort(new Error('gate aborted by TaskStateGuard timeout'));
    await expect(
      certify11xGate(tempDir, { requireLintEvidence: false, signal: controller.signal })
    ).rejects.toThrow(/gate aborted by TaskStateGuard timeout/);

    const strReasonController = new AbortController();
    strReasonController.abort('cancelado manualmente en prueba');
    await expect(
      certify11xGate(tempDir, { requireLintEvidence: false, signal: strReasonController.signal })
    ).rejects.toThrow('cancelado manualmente en prueba');

    const emptyReasonController = new AbortController();
    emptyReasonController.abort('');
    await expect(
      certify11xGate(tempDir, { requireLintEvidence: false, signal: emptyReasonController.signal })
    ).rejects.toThrow('certify_11x_gate abortado por timeout o cancelación.');
  });

  it('soporta rutas PHP (.php), omite php/src sin rutas, evita fallback sobre .. cuando existe .git, ignora vendor/target/venv/build y verifica readme_sha256', async () => {
    setupNominalProject(tempDir);

    // php/src único sin rutas + frontend con llamadas -> SKIPPED sin falso bloqueador
    fs.mkdirSync(path.join(tempDir, 'php', 'src'), { recursive: true });
    fs.writeFileSync(path.join(tempDir, 'php', 'src', 'Entity.php'), '<?php class Entity {}', 'utf8');
    fs.mkdirSync(path.join(tempDir, 'frontend', 'src'), { recursive: true });
    fs.writeFileSync(path.join(tempDir, 'frontend', 'src', 'app.ts'), "fetch('/api/v1/items');", 'utf8');
    const phpOnlyNoRoutes = await certify11xGate(tempDir);
    expect(phpOnlyNoRoutes.check_statuses?.zero_orphan_api_endpoints).toBe('SKIPPED');

    // Con rutas PHP Laravel + Symfony attribute (explícito y default GET sin methods)
    fs.writeFileSync(
      path.join(tempDir, 'php', 'src', 'Routes.php'),
      "<?php\nRoute::get('/api/v1/items', fn() => []);\n#[Route('/api/v1/orders', methods: ['POST'])]\n#[Route('/api/v1/status')]\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(tempDir, 'frontend', 'src', 'app.ts'),
      "fetch('/api/v1/items'); fetch('/api/v1/orders', { method: 'POST' }); fetch('/api/v1/status');",
      'utf8'
    );
    const phpParityPass = await certify11xGate(tempDir);
    expect(phpParityPass.check_statuses?.zero_orphan_api_endpoints).toBe('PASSED');

    // vendor/, target/, venv/, build/ con JSON corrupto deben ser ignorados en checkJsonIntegrity
    for (const ignoredDir of ['vendor', 'target', 'venv', 'build']) {
      fs.mkdirSync(path.join(tempDir, ignoredDir), { recursive: true });
      fs.writeFileSync(path.join(tempDir, ignoredDir, 'bad.json'), '{corrupt', 'utf8');
    }
    const ignoredJsonPass = await certify11xGate(tempDir);
    expect(ignoredJsonPass.check_statuses?.json_integrity).toBe('PASSED');

    // readme_sha256 / readme_es_sha256 desfasados en manifest.json bloquean
    fs.mkdirSync(path.join(tempDir, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(tempDir, 'scripts', 'generar-manifiesto.py'), '# gen\n', 'utf8');
    fs.mkdirSync(path.join(tempDir, 'python'), { recursive: true });
    fs.writeFileSync(path.join(tempDir, 'python', 'README.md'), '# Python\n', 'utf8');
    fs.writeFileSync(path.join(tempDir, 'python', 'README.es.md'), '# Python ES\n', 'utf8');
    fs.writeFileSync(
      path.join(tempDir, 'manifest.json'),
      JSON.stringify({
        stacks: {
          python: {
            readme: 'python/README.md',
            readme_sha256: '0'.repeat(64),
            readme_es: 'python/README.es.md',
            readme_es_sha256: '0'.repeat(64),
          },
        },
      }),
      'utf8'
    );
    const shaMismatch = await certify11xGate(tempDir);
    expect(shaMismatch.gate_passed).toBe(false);
    expect(shaMismatch.blockers.some((b) => b.includes('sync_governance.py'))).toBe(true);

    // Subproyecto con propio .git NO hereda TESTING.md / CHANGELOG.md del directorio padre
    const childGitProj = path.join(tempDir, 'child-repo');
    fs.mkdirSync(path.join(childGitProj, '.git'), { recursive: true });
    const isolatedRes = await certify11xGate(childGitProj);
    expect(isolatedRes.gate_passed).toBe(false);
    expect(isolatedRes.blockers.some((b) => b.includes('CHANGELOG.md'))).toBe(true);

    // Entradas manifest.json con symlink interno, fuga por subdirectorio symlink o traversal '..' bloquean
    const outsideTarget = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-manifest-ext-'));
    try {
      fs.writeFileSync(path.join(outsideTarget, 'secret.md'), '# ext\n', 'utf8');
      fs.mkdirSync(path.join(tempDir, 'python'), { recursive: true });
      fs.symlinkSync(path.join(tempDir, 'python', 'README.md'), path.join(tempDir, 'python', 'leaf-link.md'));
      fs.symlinkSync(outsideTarget, path.join(tempDir, 'dir-escape'));
      fs.writeFileSync(
        path.join(tempDir, 'manifest.json'),
        JSON.stringify({
          common_files: [
            { path: 'python/leaf-link.md', sha256: '0'.repeat(64) },
            { path: 'dir-escape/secret.md', sha256: '0'.repeat(64) },
            { path: '../outside-rel.md', sha256: '0'.repeat(64) },
            { path: '../outside-rel.md', sha256: '0'.repeat(64) },
          ],
        }),
        'utf8'
      );
      const symlinkManifestRes = await certify11xGate(tempDir);
      expect(symlinkManifestRes.gate_passed).toBe(false);
      expect(symlinkManifestRes.blockers.some((b) => b.includes('Symlink no permitido'))).toBe(true);
      expect(symlinkManifestRes.blockers.some((b) => b.includes('dir-escape/secret.md'))).toBe(true);
      expect(symlinkManifestRes.blockers.some((b) => b.includes('Ruta insegura en manifiesto'))).toBe(true);
    } finally {
      fs.rmSync(outsideTarget, { recursive: true, force: true });
    }
  });

  it('detecta ciclos AST (A -> B -> A), violaciones services/routes, exención de archivos de prueba y Milestone EN pendiente en ROADMAP.md', async () => {
    setupNominalProject(tempDir);

    // AST cycle across modules + services -> routes layer violation + test file exemption + empty/dangling graphify-out
    const emptyGraphDir = path.join(tempDir, 'subpkg', 'graphify-out');
    fs.mkdirSync(emptyGraphDir, { recursive: true });
    const emptyJsonGraphDir = path.join(tempDir, 'emptyjsonpkg', 'graphify-out');
    fs.mkdirSync(emptyJsonGraphDir, { recursive: true });
    fs.writeFileSync(path.join(emptyJsonGraphDir, 'graph.json'), '{}', 'utf8');
    const danglingGraphDir = path.join(tempDir, 'danglingpkg', 'graphify-out');
    fs.mkdirSync(danglingGraphDir, { recursive: true });
    fs.symlinkSync(path.join(tempDir, 'does-not-exist-target.json'), path.join(danglingGraphDir, 'graph.json'));

    const graphDir = path.join(tempDir, 'graphify-out');
    fs.mkdirSync(graphDir, { recursive: true });
    fs.writeFileSync(
      path.join(graphDir, 'graph.json'),
      JSON.stringify({
        nodes: [
          { id: 'nB', source_file: 'src/routes/b.ts' },
          { id: 'nC', source_file: 'src/services/c.ts' },
          { id: 'nA', source_file: 'src/services/a.ts' },
          { id: 'nSame', source_file: 'src/services/a.ts' },
          { id: 'nFile', file: 'src/services/f.ts' },
          { id: 'nOnlyId' },
          { source_file: 'src/services/anon.ts' },
          { id: 'z_node', source_file: 'src/services/z.ts' },
          { id: 'a_node', source_file: 'src/services/a2.ts' },
          { id: 'nTest', source_file: 'tests/a.test.ts' },
        ],
        links: [
          {},
          { source: 'nB', target: 'nC', relation: 'calls' },
          { source: 'nC', target: 'nA', relation: 'calls' },
          { source: 'nA', target: 'nB', relation: 'calls' },
          { source: 'nA', target: 'nFile', relation: 'calls' },
          { source: 'nA', target: 'nB', relation: 'contains' },
          { source: 'nA', target: 'nSame', relation: 'calls' },
          { source: 'z_node', target: 'a_node', relation: 'calls' },
          { source: 'a_node', target: 'z_node', relation: 'calls' },
          { source: 'nTest', target: 'nA', relation: 'calls' },
        ],
      }),
      'utf8'
    );

    // Ignored node_modules graph + corrupt graph.json + English Milestone 27. / Milestone invalid-id in ROADMAP.md
    const nmGraphDir = path.join(tempDir, 'node_modules', 'pkg', 'graphify-out');
    fs.mkdirSync(nmGraphDir, { recursive: true });
    fs.writeFileSync(path.join(nmGraphDir, 'graph.json'), '{}', 'utf8');
    const symSubDir = path.join(tempDir, 'sym-subdir');
    fs.symlinkSync(tempDir, symSubDir);
    const corruptGraphDir = path.join(tempDir, 'corruptpkg', 'graphify-out');
    fs.mkdirSync(corruptGraphDir, { recursive: true });
    fs.writeFileSync(path.join(corruptGraphDir, 'graph.json'), '{bad json', 'utf8');

    // English Milestone 27 marked 100% in summary table but still has pending - [ ] item
    fs.writeFileSync(
      path.join(tempDir, 'ROADMAP.md'),
      [
        '# Roadmap',
        '| Milestone 27.1 | Done | 100% |',
        '| Milestone bad | Done | 100% |',
        '## Milestone bad: Ignored',
        '## Milestone 27.1.: Verification',
        '- [ ] Pending milestone verification task',
      ].join('\n'),
      'utf8'
    );

    const astAndRoadmapRes = await certify11xGate(tempDir, { requireLintEvidence: false });
    expect(astAndRoadmapRes.gate_passed).toBe(false);
    expect(astAndRoadmapRes.check_statuses?.ast_topology_clean).toBe('FAILED');
    expect(astAndRoadmapRes.blockers.some((b) => b.includes('Ciclo de dependencia AST'))).toBe(true);
    expect(astAndRoadmapRes.blockers.some((b) => b.includes('Violación topológica AST'))).toBe(true);
    expect(astAndRoadmapRes.blockers.some((b) => b.includes('Archivo de grafo AST corrupto'))).toBe(true);
    expect(astAndRoadmapRes.blockers.some((b) => b.includes('tests/a.test.ts'))).toBe(false);
    expect(astAndRoadmapRes.blockers.some((b) => b.includes('Milestone/Hito 27.1'))).toBe(true);
  });

  it('detecta src/pages/*.vue huérfano en raíz y reconoce pruebas unitarias bajo test/ en raíz', async () => {
    setupNominalProject(tempDir);
    fs.mkdirSync(path.join(tempDir, 'src', 'pages'), { recursive: true });
    fs.mkdirSync(path.join(tempDir, 'src', 'components'), { recursive: true });
    fs.mkdirSync(path.join(tempDir, 'test'), { recursive: true });

    fs.writeFileSync(
      path.join(tempDir, 'src', 'components', 'CoveredCard.vue'),
      '<template><div>ok</div></template>\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(tempDir, 'test', 'CoveredCard.spec.ts'),
      'import CoveredCard from "../src/components/CoveredCard.vue";\nexpect(CoveredCard).toBeDefined();\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(tempDir, 'src', 'pages', 'OrphanBillingPage.vue'),
      '<template><div>billing</div></template>\n',
      'utf8'
    );

    const failRes = await certify11xGate(tempDir, { requireLintEvidence: false });
    expect(failRes.check_statuses?.zero_orphan_ui_components).toBe('FAILED');
    expect(failRes.blockers.some((b) => b.includes('OrphanBillingPage.vue'))).toBe(true);
    expect(failRes.blockers.some((b) => b.includes('CoveredCard.vue'))).toBe(false);

    fs.writeFileSync(
      path.join(tempDir, 'test', 'OrphanBillingPage.test.ts'),
      'import OrphanBillingPage from "../src/pages/OrphanBillingPage.vue";\nexpect(OrphanBillingPage).toBeDefined();\n',
      'utf8'
    );
    const passRes = await certify11xGate(tempDir, { requireLintEvidence: false });
    expect(passRes.check_statuses?.zero_orphan_ui_components).toBe('PASSED');
  });

  it('certifica rutas Laravel (routes/api.php, grupos, apiResource) y Symfony (#[Route] de clase/método/__invoke y routes.yaml)', async () => {
    const phpDir = path.join(tempDir, 'php-fw-proj');
    fs.mkdirSync(phpDir, { recursive: true });
    setupNominalProject(phpDir);
    fs.rmSync(path.join(phpDir, 'src'), { recursive: true, force: true });
    fs.rmSync(path.join(phpDir, 'alembic'), { recursive: true, force: true });

    fs.writeFileSync(path.join(phpDir, 'composer.json'), '{"require":{"laravel/framework":"^11.0"}}', 'utf8');
    fs.mkdirSync(path.join(phpDir, 'routes'), { recursive: true });
    fs.mkdirSync(path.join(phpDir, 'src', 'Controller'), { recursive: true });
    fs.mkdirSync(path.join(phpDir, 'config'), { recursive: true });
    fs.mkdirSync(path.join(phpDir, 'frontend', 'src'), { recursive: true });

    fs.writeFileSync(
      path.join(phpDir, 'routes', 'web.php'),
      "<?php\nRoute::get('/login', fn() => []);\nRoute::get('/api/v2/hook', fn() => []);\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(phpDir, 'routes', 'api.php'),
      [
        '<?php',
        '# comentario PHP simple',
        "/* Route::get('/ignored', fn() => []); */",
        "Route::prefix('v1')->group(function () {",
        "  Route::get('/ping', fn() => 'a\\'b');",
        "  Route::any('/echo', fn() => []);",
        "  Route::match(['put', 'patch'], '/sync', fn() => []);",
        "  Route::group(['prefix' => 'admin'], function () {",
        "    Route::apiResource('orders', OrderController::class)->only(['index', 'update']);",
        "    Route::resource('notes', NoteController::class)->except(['index', 'store', 'show', 'update']);",
        '  });',
        '});',
        "Route::prefix('v2')->group(base_path('routes/v2.php'));",
        '// api-parity-ignore',
        "Route::get('/internal', fn() => []);",
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(phpDir, 'src', 'Controller', 'CatalogController.php'),
      [
        '<?php',
        'use Symfony\\Component\\Routing\\Attribute\\Route;',
        "#[Route('/api/v1/catalog')]",
        'final readonly class CatalogController {',
        "  #[Route('/{id}', methods: ['GET'])]",
        '  public function show(string $id) {}',
        "  #[Route(path: '/items', methods: 'POST|PUT')]",
        '  public function save() {}',
        "  #[Route(path: ['en' => '/localized'])]",
        '  public function loc() {}',
        '}',
        "#[Route('/api/v1/invokable', methods: ['POST'])]",
        'class InvokableController {',
        '  public function __invoke() {}',
        '}',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(phpDir, 'config', 'routes.yaml'),
      [
        'web_home:',
        '  path: /home',
        '  controller: App\\Controller\\Home::index',
        'api_yaml:',
        '  path: /api/v1/yaml-check',
        '  controller: App\\Controller\\Yaml::check',
        '  methods: [GET, POST]',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(phpDir, 'frontend', 'src', 'client.ts'),
      [
        "fetch('/api/v2/hook');",
        "fetch('/api/v1/ping');",
        "fetch('/api/v1/echo', { method: 'POST' });",
        "fetch('/api/v1/sync', { method: 'PUT' });",
        "fetch('/api/v1/sync', { method: 'PATCH' });",
        "fetch('/api/v1/admin/orders');",
        "fetch('/api/v1/admin/orders/5', { method: 'PATCH' });",
        "fetch('/api/v1/admin/notes/9', { method: 'DELETE' });",
        "fetch('/api/v1/catalog/10');",
        "fetch('/api/v1/catalog/items', { method: 'POST' });",
        "fetch('/api/v1/catalog/items', { method: 'PUT' });",
        "fetch('/api/v1/catalog/localized');",
        "fetch('/api/v1/invokable', { method: 'POST' });",
        "fetch('/api/v1/yaml-check');",
        "fetch('/api/v1/yaml-check', { method: 'POST' });",
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(path.join(phpDir, 'frontend', 'src', 'Widget.vue'), '<template><div/></template>\n', 'utf8');
    fs.writeFileSync(path.join(phpDir, 'frontend', 'src', 'Widget.unit.ts'), 'import "./Widget.vue";\n', 'utf8');

    const res = await certify11xGate(phpDir, { requireLintEvidence: false });
    expect(res.check_statuses?.zero_orphan_api_endpoints).toBe('PASSED');

    expect(joinUrlPaths('', '')).toBe('/');
    expect(joinUrlPaths('api/v1/', '/')).toBe('/api/v1');
    expect(stripPhpCommentsPreserveLines('"unclosed')).toBe('"unclosed');
    expect(stripPhpCommentsPreserveLines('/* unclosed\nline2')).toBe('           \n     ');
    expect(stripPhpCommentsPreserveLines('// eof')).toBe('      ');
    expect(hasParityIgnoreNearIndex('x = 1; // api-parity-ignore', 0)).toBe(true);
    expect(extractSymfonyYamlRoutes('broken:\n  no_colon\n', 'config/routes.yaml')).toEqual([]);
  });

  it('certifica rutas Django/DRF (urls.py, DefaultRouter, ViewSets, @action) y paridad ORM Django (models.Model vs migrations)', async () => {
    const djDir = path.join(tempDir, 'django-proj');
    fs.mkdirSync(djDir, { recursive: true });
    setupNominalProject(djDir);
    fs.rmSync(path.join(djDir, 'src'), { recursive: true, force: true });
    fs.rmSync(path.join(djDir, 'alembic'), { recursive: true, force: true });

    fs.writeFileSync(path.join(djDir, 'manage.py'), '#!/usr/bin/env python3\n', 'utf8');
    fs.mkdirSync(path.join(djDir, 'config'), { recursive: true });
    fs.mkdirSync(path.join(djDir, 'billing'), { recursive: true });
    fs.mkdirSync(path.join(djDir, 'frontend', 'src'), { recursive: true });

    fs.writeFileSync(
      path.join(djDir, 'config', 'urls.py'),
      [
        'from django.contrib import admin',
        'from django.urls import include, path, re_path',
        'import billing.views as bv',
        'urlpatterns = [',
        "  path('admin/', admin.site.urls),",
        "  path('api/v1/', include('billing.urls')),",
        "  re_path(r'^api/v1/files/(?P<slug>[\\w-]+)/<path:rest>$', bv.file_proxy),",
        ']',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(djDir, 'billing', 'views.py'),
      [
        'from rest_framework.decorators import action, api_view',
        'from rest_framework.generics import ListCreateAPIView',
        'from rest_framework.mixins import ListModelMixin',
        'from rest_framework.views import APIView',
        'from rest_framework.viewsets import GenericViewSet, ModelViewSet, ReadOnlyModelViewSet',
        "@api_view(['GET', 'POST'])",
        'def ping_fbv(request): return None',
        "@api_view(['POST'])",
        'def file_proxy(request, slug, rest): return None',
        'class InvoiceViewSet(ModelViewSet):',
        "  @action(detail=True, methods=['post'], url_path='approve')",
        '  def approve_invoice(self, request, pk=None): return None',
        '  @action(detail=False)',
        '  def stats_summary(self, request): return None',
        'class AuditViewSet(ReadOnlyModelViewSet):',
        '  pass',
        'class MixinOnlyViewSet(ListModelMixin, GenericViewSet):',
        '  pass',
        'class DirectReportView(APIView):',
        '  def get(self, request): return None',
        '  def delete(self, request): return None',
        'class CustomerListCreate(ListCreateAPIView):',
        '  pass',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(djDir, 'billing', 'urls.py'),
      [
        'from django.urls import include, path',
        'from rest_framework.routers import DefaultRouter',
        'from . import views',
        'router = DefaultRouter()',
        "router.register('invoices', views.InvoiceViewSet)",
        "router.register('audits', views.AuditViewSet)",
        "router.register('mixins', views.MixinOnlyViewSet)",
        'urlpatterns = [',
        "  path('', include(router.urls)),",
        "  path('ping/', views.ping_fbv),",
        "  path('reports/<int:pk>/', views.DirectReportView.as_view()),",
        "  path('customers/', views.CustomerListCreate.as_view()),",
        "  path('raw/<123>/', views.ping_fbv), # api-parity-ignore",
        ']',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(djDir, 'billing', 'models.py'),
      [
        'from django.db import models',
        'class AbstractBase(models.Model):',
        '  class Meta:',
        '    abstract = True',
        'class Invoice(models.Model):',
        '  pass',
        'class Ledger(models.Model):',
        '  class Meta:',
        "    db_table = 'custom_ledger'",
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(djDir, 'frontend', 'src', 'api.ts'),
      [
        "fetch('/api/v1/files/q1/a/b.pdf', { method: 'POST' });",
        "fetch('/api/v1/invoices');",
        "fetch('/api/v1/invoices', { method: 'POST' });",
        "fetch('/api/v1/invoices/1');",
        "fetch('/api/v1/invoices/1', { method: 'PUT' });",
        "fetch('/api/v1/invoices/1', { method: 'DELETE' });",
        "fetch('/api/v1/invoices/1/approve', { method: 'POST' });",
        "fetch('/api/v1/invoices/stats-summary');",
        "fetch('/api/v1/audits');",
        "fetch('/api/v1/audits/1');",
        "fetch('/api/v1/mixins');",
        "fetch('/api/v1/ping');",
        "fetch('/api/v1/ping', { method: 'POST' });",
        "fetch('/api/v1/reports/9');",
        "fetch('/api/v1/reports/9', { method: 'DELETE' });",
        "fetch('/api/v1/customers');",
        "fetch('/api/v1/customers', { method: 'POST' });",
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(path.join(djDir, 'frontend', 'src', 'App.vue'), '<template><div/></template>\n', 'utf8');
    fs.writeFileSync(path.join(djDir, 'frontend', 'src', 'App.unit.ts'), 'import "./App.vue";\n', 'utf8');

    const failOrm = await certify11xGate(djDir, { requireLintEvidence: false });
    expect(failOrm.check_statuses?.zero_orphan_api_endpoints).toBe('PASSED');
    expect(failOrm.check_statuses?.orm_alembic_parity).toBe('FAILED');

    fs.mkdirSync(path.join(djDir, 'billing', 'migrations'), { recursive: true });
    fs.writeFileSync(
      path.join(djDir, 'billing', 'migrations', '0001_initial.py'),
      [
        'from django.db import migrations',
        'class Migration(migrations.Migration):',
        '  operations = [',
        "    migrations.CreateModel(name='Invoice', fields=[]),",
        "    migrations.CreateModel(name='Unmanaged', fields=[], options={'managed': False}),",
        "    migrations.CreateModel(name='Ledger', fields=[]),",
        "    migrations.AlterModelTable(name='Ledger', table='custom_ledger'),",
        '  ]',
      ].join('\n'),
      'utf8'
    );
    const passAll = await certify11xGate(djDir, { requireLintEvidence: false });
    expect(passAll.check_statuses?.orm_alembic_parity).toBe('PASSED');
  });

  it('certifica Next.js App Router (page.tsx/route.ts), SvelteKit (+page.svelte/+server.ts) y Angular (*.component.ts / httpClient<T>)', async () => {
    const fsDir = path.join(tempDir, 'fullstack-modern-ui');
    fs.mkdirSync(fsDir, { recursive: true });
    setupNominalProject(fsDir);
    fs.rmSync(path.join(fsDir, 'src'), { recursive: true, force: true });
    fs.rmSync(path.join(fsDir, 'alembic'), { recursive: true, force: true });

    fs.mkdirSync(path.join(fsDir, 'app', '(grp)', 'orders'), { recursive: true });
    fs.mkdirSync(path.join(fsDir, 'app', '(grp)', 'billing'), { recursive: true });
    fs.mkdirSync(path.join(fsDir, 'app', 'api', 'v1', '(core)', '@slot', 'orders', '[id]'), { recursive: true });
    fs.mkdirSync(path.join(fsDir, 'app', 'api', 'v1', 'files', '[...slug]'), { recursive: true });
    fs.mkdirSync(path.join(fsDir, 'app', 'api', 'v1', 'tags', '[[tag]]'), { recursive: true });
    fs.mkdirSync(path.join(fsDir, 'src', 'routes', 'tasks'), { recursive: true });
    fs.mkdirSync(path.join(fsDir, 'src', 'routes', 'api', 'v1', 'tasks', '[id=uuid]'), { recursive: true });
    fs.mkdirSync(path.join(fsDir, 'src', 'app', 'users'), { recursive: true });
    fs.mkdirSync(path.join(fsDir, 'tests'), { recursive: true });

    fs.writeFileSync(path.join(fsDir, 'app', 'layout.tsx'), 'export default function L() { return null; }\n', 'utf8');
    fs.writeFileSync(
      path.join(fsDir, 'app', '(grp)', 'orders', 'page.tsx'),
      "export default function Orders() { fetch('/api/v1/orders/1'); fetch('/api/v1/files/a/b'); fetch('/api/v1/tags'); return null; }\n",
      'utf8'
    );
    fs.writeFileSync(path.join(fsDir, 'app', '(grp)', 'orders', 'page.test.tsx'), 'export {};\n', 'utf8');
    fs.writeFileSync(path.join(fsDir, 'app', '(grp)', 'billing', 'page.tsx'), 'export default function B() { return null; }\n', 'utf8');

    fs.writeFileSync(
      path.join(fsDir, 'app', 'api', 'v1', '(core)', '@slot', 'orders', '[id]', 'route.ts'),
      'export async function GET() {}\nexport const PUT = async () => {};\n',
      'utf8'
    );
    fs.writeFileSync(path.join(fsDir, 'app', 'api', 'v1', 'files', '[...slug]', 'route.ts'), 'export function GET() {}\n', 'utf8');
    fs.writeFileSync(path.join(fsDir, 'app', 'api', 'v1', 'tags', '[[tag]]', 'route.ts'), 'export function GET() {}\n', 'utf8');

    fs.writeFileSync(path.join(fsDir, 'src', 'routes', '+layout.svelte'), '<slot />\n', 'utf8');
    fs.writeFileSync(
      path.join(fsDir, 'src', 'routes', 'tasks', '+page.svelte'),
      "<script>fetch('/api/v1/tasks/abc', { method: 'PATCH' }); fetch('/api/v1/tasks/abc', { method: 'POST' });</script>\n",
      'utf8'
    );
    fs.writeFileSync(path.join(fsDir, 'src', 'routes', 'tasks', '+page.spec.ts'), 'export {};\n', 'utf8');
    fs.writeFileSync(
      path.join(fsDir, 'src', 'routes', 'api', 'v1', 'tasks', '[id=uuid]', '+server.ts'),
      'export const PATCH = async () => {};\nexport function fallback() {}\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(fsDir, 'src', 'app', 'users', 'user-list.component.ts'),
      "export class UserListComponent { run(httpClient: any) { httpClient.put<OrderDto>('/api/v1/orders/1', {}); } }\n",
      'utf8'
    );

    const orphanRes = await certify11xGate(fsDir, { requireLintEvidence: false });
    expect(orphanRes.check_statuses?.zero_orphan_api_endpoints).toBe('PASSED');
    expect(orphanRes.check_statuses?.zero_orphan_ui_components).toBe('FAILED');
    expect(orphanRes.blockers.some((b) => b.includes('billing/page.tsx'))).toBe(true);
    expect(orphanRes.blockers.some((b) => b.includes('user-list.component.ts'))).toBe(true);

    fs.writeFileSync(path.join(fsDir, 'tests', 'BillingPage.unit.tsx'), 'import "../app/(grp)/billing/page";\n', 'utf8');
    fs.writeFileSync(path.join(fsDir, 'tests', 'users.spec.ts'), 'TestBed.createComponent(UserListComponent);\n', 'utf8');

    fs.mkdirSync(path.join(fsDir, 'frontend', 'app'), { recursive: true });
    fs.writeFileSync(path.join(fsDir, 'frontend', 'package.json'), '{"name":"fe-sub"}\n', 'utf8');
    fs.writeFileSync(path.join(fsDir, 'frontend', 'app', 'page.tsx'), 'export default function RootHome() { return null; }\n', 'utf8');
    fs.writeFileSync(path.join(fsDir, 'frontend', 'app', 'index.unit.tsx'), 'import "./page";\n', 'utf8');

    const cleanRes = await certify11xGate(fsDir, { requireLintEvidence: false });
    expect(cleanRes.check_statuses?.zero_orphan_ui_components).toBe('PASSED');

    // Direct parser edge cases for 100% diff line & branch coverage
    expect(extractFullstackJsFileRoutes('export function GET() {}', 'src/lib/helper.ts')).toEqual([]);
    expect(extractFullstackJsFileRoutes('export function GET() {}', 'app/route.ts')[0]?.path).toBe('/');
    expect(extractFullstackJsFileRoutes('export function GET() {}', 'src/routes/+server.ts')[0]?.path).toBe('/');
    const unclosedLaravel = extractPhpRoutesEnhanced(
      "<?php\nRoute::prefix('/unclosed')->group(function () {\nRoute::get('/x', fn() => []);",
      'routes/api.php'
    );
    expect(unclosedLaravel.some((r) => r.path === '/api/unclosed/x')).toBe(true);
    const symEdges = extractPhpRoutesEnhanced(
      [
        '<?php',
        "#[NotRoute('/ignored')]",
        "#[Route(name: 'no_path')]",
        "#[Route('/m-empty', methods: [])]",
        "#[Route('/m-trace', methods: 'TRACE')]",
        "#[Route('/m-pipe', methods: 'post|put')]",
        'class InvEdgeController { public function __invoke() {} }',
        "#[Route('/eof-attr')]",
      ].join('\n'),
      'src/Controller/EdgeController.php'
    );
    expect(symEdges.some((r) => r.path === '/m-empty' && r.verb === 'GET')).toBe(true);
    expect(symEdges.some((r) => r.path === '/m-trace' && r.verb === 'GET')).toBe(true);
    expect(symEdges.some((r) => r.path === '/m-pipe' && r.verb === 'POST')).toBe(true);
  });

  it('valida regresiones adversariales en Laravel fluido, Auth.js destructurado, [id]/page, Django multi-router/ORM y llamadas frontend comentadas/multilínea', async () => {
    // 1. Laravel fluent chains, plural apiResources, YAML api-parity-ignore, JS comment strip & brace exports
    const lvRoutes = extractPhpRoutesEnhanced(
      [
        '<?php',
        '$notRoute->get("/ignored");',
        "Route::prefix('v1')->post('/single', fn() => []);",
        "Route::middleware('auth:sanctum')->group(function () { Route::get('/me', fn() => []); });",
        "Route::middleware('api')->match(['put'], '/hook', fn() => []);",
        "Route::middleware('api')->apiResource('tickets', TicketC::class)->only(['index']);",
        "Route::prefix('v2')->apiResources(['invoices' => InvoiceC::class]);",
      ].join('\n'),
      'routes/api.php'
    );
    const lvPairs = lvRoutes.map((r) => `${r.verb} ${r.path}`);
    expect(lvPairs).toContain('POST /api/v1/single');
    expect(lvPairs).toContain('GET /api/me');
    expect(lvPairs).toContain('PUT /api/hook');
    expect(lvPairs).toContain('GET /api/tickets');
    expect(lvPairs).toContain('DELETE /api/v2/invoices/{id}');

    const yamlRoutes = extractSymfonyYamlRoutes(
      [
        '# api-parity-ignore',
        '',
        'ignored_route:',
        '  path: /api/v1/ignored-yaml',
        '  controller: App\\C::a',
        'inline_ignored:',
        '  path: /api/v1/inline-yaml # api-parity-ignore',
        '  controller: App\\C::b',
        '  empty_val:',
      ].join('\n'),
      'config/routes.yaml'
    );
    expect(yamlRoutes.every((r) => r.ignoredInParity)).toBe(true);

    const strippedJs = stripJsCommentsPreserveLines(
      '// export function DELETE() {}\n/* block\nexport function PATCH() {}\n*/\n<!-- html\n-->\nconst s = "a\\"b";\nexport type { GET } from "./t";\nexport function Fn() {}\nexport { type T, , orig as PUT };\nexport const { a: GET, POST } = handlers;\n'
    );
    expect(strippedJs).not.toContain('DELETE');
    const authJsRoutes = extractFullstackJsFileRoutes(
      '// export function DELETE() {}\nexport type { GET } from "./t";\nexport function Helper() {}\nexport { type T, , orig as PUT };\nexport const { a: GET, POST } = handlers;\n',
      'app/api/auth/[...nextauth]/route.ts'
    );
    expect(authJsRoutes.map((r) => r.verb)).toEqual(['PUT', 'GET', 'POST']);

    // 2. Dynamic [id]/page cross-domain isolation + multiline generic HTTP calls + commented HTTP calls
    const dynDir = path.join(tempDir, 'adv-dyn-next');
    fs.mkdirSync(dynDir, { recursive: true });
    setupNominalProject(dynDir);
    fs.mkdirSync(path.join(dynDir, 'app', 'orders', '[id]'), { recursive: true });
    fs.mkdirSync(path.join(dynDir, 'app', 'users', '[id]'), { recursive: true });
    fs.mkdirSync(path.join(dynDir, 'app', 'api', 'v1', 'orders'), { recursive: true });
    fs.mkdirSync(path.join(dynDir, 'tests'), { recursive: true });
    fs.writeFileSync(
      path.join(dynDir, 'app', 'api', 'v1', 'orders', 'route.ts'),
      'export const { GET, POST } = handlers;\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dynDir, 'app', 'orders', '[id]', 'page.tsx'),
      [
        'export default function OrderIdPage(httpClient: { get: Function; request: Function }) {',
        "  // httpClient.get('/api/v1/ghost-commented');",
        '  /* httpClient.post("/api/v1/ghost-block"); */',
        '  httpClient.get<',
        '    Record<string, string>',
        "  >('/api/v1/orders');",
        "  httpClient.request<Record<string, unknown>>('POST', '/api/v1/orders');",
        '  httpClient.get<Unclosed("/api/v1/ignored");',
        '  httpClient.request<Unclosed("POST", "/api/v1/ignored");',
        '  return null;',
        '}',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dynDir, 'app', 'users', '[id]', 'page.tsx'),
      'export default function UserIdPage() { return null; }\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dynDir, 'tests', 'orders-id.test.tsx'),
      'import "../app/orders/[id]/page";\n',
      'utf8'
    );

    const dynGate = await certify11xGate(dynDir, { requireLintEvidence: false });
    expect(dynGate.check_statuses?.zero_orphan_api_endpoints).toBe('PASSED');
    expect(dynGate.check_statuses?.zero_orphan_ui_components).toBe('FAILED');
    expect(dynGate.blockers.some((b) => b.includes('users/[id]/page.tsx'))).toBe(true);
    expect(dynGate.blockers.some((b) => b.includes('orders/[id]/page.tsx'))).toBe(false);

    fs.writeFileSync(path.join(dynDir, 'tests', 'UsersIdPage.unit.tsx'), 'export {};\n', 'utf8');
    const dynClean = await certify11xGate(dynDir, { requireLintEvidence: false });
    expect(dynClean.check_statuses?.zero_orphan_ui_components).toBe('PASSED');

    // 3. Django multi-router, multi-hop include(), as_view({...}), apps.py label/name, RenameModel/DeleteModel/AlterModelTable/RunSQL
    const djAdv = path.join(tempDir, 'dj-adv');
    fs.mkdirSync(path.join(djAdv, 'config'), { recursive: true });
    fs.mkdirSync(path.join(djAdv, 'api'), { recursive: true });
    fs.mkdirSync(path.join(djAdv, 'billing', 'migrations'), { recursive: true });
    fs.mkdirSync(path.join(djAdv, 'geo', 'migrations'), { recursive: true });
    fs.writeFileSync(
      path.join(djAdv, 'config', 'urls.py'),
      "from django.urls import include, path\nurlpatterns = [path('api/', include('api.urls'))]\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(djAdv, 'api', 'urls.py'),
      "from django.urls import include, path\nurlpatterns = [path('v2/', include('billing.urls'))]\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(djAdv, 'billing', 'views.py'),
      'class OrderViewSet(ModelViewSet):\n    pass\nclass InvViewSet(ReadOnlyModelViewSet):\n    pass\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(djAdv, 'billing', 'urls.py'),
      [
        'from django.urls import include, path',
        "r1.register('orders', OrderViewSet)",
        "r2.register('invoices', InvViewSet)",
        'urlpatterns = [',
        "  path('sales/', include(r1.urls)),",
        "  path('acct/', include(r2.urls)),",
        "  path('inline/', OrderViewSet.as_view({'get': 'list', 'post': 'create'})),",
        "  path('raw-ping/', raw_ping_view),",
        ']',
      ].join('\n'),
      'utf8'
    );
    const djRoutes = extractDjangoRoutesFromProject(djAdv).map((r) => `${r.verb} ${r.path}`);
    expect(djRoutes).toContain('POST /api/v2/sales/orders');
    expect(djRoutes).toContain('GET /api/v2/acct/invoices');
    expect(djRoutes).not.toContain('GET /api/v2/sales/invoices');
    expect(djRoutes).toContain('POST /api/v2/inline');

    fs.writeFileSync(
      path.join(djAdv, 'billing', 'apps.py'),
      "class BillingConfig:\n    name = 'apps.billing'\n    label = 'bill'\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(djAdv, 'billing', 'models.py'),
      [
        'from django.db import models',
        'class Invoice(models.Model):',
        '    pass',
        'class Ledger(models.Model):',
        '    class Meta:',
        "        app_label = 'fin'",
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(djAdv, 'billing', 'migrations', '0001_initial.py'),
      [
        'operations = [',
        "  migrations.CreateModel(name='Draft', fields=[]),",
        "  migrations.CreateModel(name='Obsolete', fields=[]),",
        "  migrations.RenameModel('Draft', 'Invoice'),",
        "  migrations.DeleteModel('Obsolete'),",
        "  migrations.CreateModel(name='Ledger', fields=[]),",
        "  migrations.AlterModelTable(name='Ledger', table='fin_ledger'),",
        ']',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(djAdv, 'geo', 'apps.py'),
      "class GeoConfig:\n    name = 'pkg.geo_sub'\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(djAdv, 'geo', 'models.py'),
      "from django.contrib.gis.db import models\nclass Zone(models.Model):\n    class Meta:\n        db_table = 'geo_zones'\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(djAdv, 'geo', 'migrations', '0001_sql.py'),
      [
        'operations = [',
        '  migrations.RunSQL("CREATE TABLE IF NOT EXISTS tmp_z (id int); CREATE TABLE raw_z (id int); DROP TABLE IF EXISTS tmp_z; DROP TABLE raw_z; CREATE TABLE old_z (id int); ALTER TABLE old_z RENAME TO geo_zones;"),',
        ']',
      ].join('\n'),
      'utf8'
    );
    const ormParity = evaluateDjangoOrmParity(djAdv);
    expect(ormParity.detected).toBe(true);
    expect(ormParity.blockers).toEqual([]);
  });

  it('audita rutas full-stack Next.js/SvelteKit dentro de react-frontend/ y marcador Django en python/manage.py', async () => {
    const rfNextDir = path.join(tempDir, 'react-frontend-nextjs-sub');
    fs.mkdirSync(path.join(rfNextDir, 'react-frontend', 'app', 'api', 'v1', 'orders'), { recursive: true });
    fs.mkdirSync(path.join(rfNextDir, 'react-frontend', 'app', 'orders'), { recursive: true });
    fs.writeFileSync(
      path.join(rfNextDir, 'react-frontend', 'package.json'),
      JSON.stringify({ dependencies: { next: '^15.1.0' } }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(rfNextDir, 'react-frontend', 'app', 'api', 'v1', 'orders', 'route.ts'),
      'export async function GET() { return Response.json([]); }\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(rfNextDir, 'react-frontend', 'app', 'orders', 'page.tsx'),
      "export default function Orders() { fetch('/api/v1/orders'); return null; }\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(rfNextDir, 'react-frontend', 'app', 'orders', 'page.test.tsx'),
      'export {};\n',
      'utf8'
    );

    const rfNextRes = await certify11xGate(rfNextDir, { requireLintEvidence: false });
    expect(rfNextRes.check_statuses?.zero_orphan_ui_components).toBe('PASSED');
    expect(rfNextRes.check_statuses?.zero_orphan_api_endpoints).toBe('PASSED');

    const rfSvelteDir = path.join(tempDir, 'react-frontend-sveltekit-sub');
    fs.mkdirSync(path.join(rfSvelteDir, 'react-frontend', 'src', 'routes', 'api', 'v1', 'tasks'), {
      recursive: true,
    });
    fs.writeFileSync(
      path.join(rfSvelteDir, 'react-frontend', 'src', 'routes', 'api', 'v1', 'tasks', '+server.ts'),
      'export const GET = async () => new Response();\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(rfSvelteDir, 'react-frontend', 'src', 'routes', '+page.svelte'),
      "<script>fetch('/api/v1/tasks');</script>\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(rfSvelteDir, 'react-frontend', 'src', 'routes', '+page.spec.ts'),
      'export {};\n',
      'utf8'
    );

    const rfSvelteRes = await certify11xGate(rfSvelteDir, { requireLintEvidence: false });
    expect(rfSvelteRes.check_statuses?.zero_orphan_api_endpoints).toBe('PASSED');

    const pyDjangoDir = path.join(tempDir, 'python-django-sub-marker');
    fs.mkdirSync(path.join(pyDjangoDir, 'python'), { recursive: true });
    fs.mkdirSync(path.join(pyDjangoDir, 'react-frontend', 'src'), { recursive: true });
    fs.writeFileSync(path.join(pyDjangoDir, 'python', 'manage.py'), '#!/usr/bin/env python3\n', 'utf8');
    fs.writeFileSync(
      path.join(pyDjangoDir, 'react-frontend', 'src', 'client.ts'),
      "export const load = () => fetch('/api/v1/missing-endpoint');\n",
      'utf8'
    );

    const pyDjangoRes = await certify11xGate(pyDjangoDir, { requireLintEvidence: false });
    expect(pyDjangoRes.check_statuses?.zero_orphan_api_endpoints).toBe('FAILED');
  });

  it('QA-GITIGNORE-TEST-01: bloquea pruebas/scripts silenciados por .gitignore en raíz, monorepo y subdirs, respetando .git/info/exclude y # qa-gitignore-test-ok', async () => {
    const repo = path.join(tempDir, 'gitignore-parity-repo');
    fs.mkdirSync(repo, { recursive: true });
    setupNominalProject(repo);
    const gitBin = fs.existsSync('/usr/bin/git') ? '/usr/bin/git' : '/bin/git';
    execFileSync(gitBin, ['init', '-q'], { cwd: repo });
    execFileSync(gitBin, ['config', 'user.name', 'QA Bot'], { cwd: repo });
    execFileSync(gitBin, ['config', 'user.email', 'qa@example.com'], { cwd: repo });

    // Patrón amplio sin anclaje + regla exenta por pragma en línea previa + exclusión personal en .git/info/exclude
    fs.writeFileSync(
      path.join(repo, '.gitignore'),
      [
        'sbom*',
        'coverage*',
        'node_modules/',
        '.wdio-tmp/',
        '# qa-gitignore-test-ok',
        'scripts/exempt_local.sh',
      ].join('\n') + '\n',
      'utf8'
    );
    fs.writeFileSync(path.join(repo, '.git', 'info', 'exclude'), 'scripts/personal_scratch.sh\n', 'utf8');
    fs.mkdirSync(path.join(repo, 'test'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'backend', 'tests'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'frontend', 'src', 'components'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'go', 'pkg'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'java', 'src', 'test'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'dotnet'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'rust', 'tests'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'scripts'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'tests', 'coverage_suite', 'nested'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'node_modules', 'pkg'), { recursive: true });
    fs.mkdirSync(path.join(repo, '.wdio-tmp'), { recursive: true });

    // Sembrar commit base con archivos rastreados para que las carpetas existan en Git
    fs.writeFileSync(path.join(repo, 'test', 'base.bats'), '# ok\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'backend', 'tests', 'test_base.py'), 'def test_ok(): pass\n', 'utf8');
    execFileSync(gitBin, ['add', '.'], { cwd: repo });
    execFileSync(gitBin, ['commit', '-q', '-m', 'chore: init'], { cwd: repo });

    // Crear pruebas/scripts silenciados por sbom* y coverage* + ruido legítimo
    fs.writeFileSync(path.join(repo, 'test', 'sbom_and_infra.bats'), '@test "x" { true; }\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'backend', 'tests', 'sbom_unit_test.py'), 'def test_s(): pass\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'frontend', 'src', 'components', 'sbomCard.unit.ts'), 'export {};\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'go', 'pkg', 'sbom_test.go'), 'package p\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'java', 'src', 'test', 'sbomTest.java'), 'class S {}\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'dotnet', 'sbomTests.cs'), 'class S {}\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'rust', 'tests', 'sbom_flow.rs'), 'fn main() {}\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'scripts', 'sbom_helper.sh'), '#!/usr/bin/env bash\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'tests', 'coverage_suite', 'nested', 'test_cov.py'), 'def test_c(): pass\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'tests', 'coverage_suite', 'notes.txt'), 'ok\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'test', 'sbom_backup.bats.bak'), 'bak\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'scripts', 'sbom_tilde.sh~'), 'bak\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'scripts', 'personal_scratch.sh'), '#!/usr/bin/env bash\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'scripts', 'exempt_local.sh'), '#!/usr/bin/env bash\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'node_modules', 'pkg', 'sbom.bats'), 'ignored dir\n', 'utf8');
    fs.writeFileSync(path.join(repo, '.wdio-tmp', 'sbom.sh'), 'ignored wdio\n', 'utf8');
    fs.symlinkSync(
      path.join(repo, 'test', 'sbom_and_infra.bats'),
      path.join(repo, 'tests', 'coverage_suite', 'link.bats')
    );

    // Directorio profundo (> 6 niveles) para ejercitar el tope de recursión
    const deepDir = path.join(repo, 'tests', 'coverage_suite', 'a', 'b', 'c', 'd', 'e', 'f', 'g');
    fs.mkdirSync(deepDir, { recursive: true });
    fs.writeFileSync(path.join(deepDir, 'deep.bats'), 'deep\n', 'utf8');

    const failGate = await certify11xGate(repo, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(failGate.gate_passed).toBe(false);
    expect(failGate.checks.zero_ignored_tests).toBe(false);
    expect(failGate.check_statuses?.zero_ignored_tests).toBe('FAILED');
    expect(failGate.blockers.some((b) => b.includes('QA-GITIGNORE-TEST-01') && b.includes('.gitignore:1:sbom*') && b.includes('test/sbom_and_infra.bats'))).toBe(true);
    expect(failGate.blockers.some((b) => b.includes('backend/tests/sbom_unit_test.py'))).toBe(true);
    expect(failGate.blockers.some((b) => b.includes('frontend/src/components/sbomCard.unit.ts'))).toBe(true);
    expect(failGate.blockers.some((b) => b.includes('go/pkg/sbom_test.go'))).toBe(true);
    expect(failGate.blockers.some((b) => b.includes('java/src/test/sbomTest.java'))).toBe(true);
    expect(failGate.blockers.some((b) => b.includes('dotnet/sbomTests.cs'))).toBe(true);
    expect(failGate.blockers.some((b) => b.includes('rust/tests/sbom_flow.rs'))).toBe(true);
    expect(failGate.blockers.some((b) => b.includes('scripts/sbom_helper.sh'))).toBe(true);
    expect(failGate.blockers.some((b) => b.includes('.gitignore:2:coverage*') && b.includes('tests/coverage_suite/nested/test_cov.py'))).toBe(true);
    expect(failGate.blockers.some((b) => b.includes('personal_scratch.sh'))).toBe(false);
    expect(failGate.blockers.some((b) => b.includes('exempt_local.sh'))).toBe(false);
    expect(failGate.blockers.some((b) => b.includes('sbom_backup.bats.bak'))).toBe(false);
    expect(failGate.blockers.some((b) => b.includes('node_modules'))).toBe(false);
    expect(failGate.blockers.some((b) => b.includes('.wdio-tmp'))).toBe(false);
    expect(failGate.blockers.some((b) => b.includes('deep.bats'))).toBe(false);

    // Subdirectorio de monorepo también detecta su propio subconjunto
    const subOutcome = checkIgnoredTestsParity(path.join(repo, 'backend'));
    expect(subOutcome.status).toBe('FAILED');
    expect(subOutcome.blockers.some((b) => b.includes('backend/tests/sbom_unit_test.py'))).toBe(true);

    // Corregir .gitignore anclando artefactos en raíz -> zero_ignored_tests pasa a PASSED
    fs.writeFileSync(
      path.join(repo, '.gitignore'),
      [
        '/sbom-*.cdx.json',
        '/coverage/',
        'node_modules/',
        '.wdio-tmp/',
        '# qa-gitignore-test-ok',
        'scripts/exempt_local.sh',
      ].join('\n') + '\n',
      'utf8'
    );
    const passOutcome = checkIgnoredTestsParity(repo);
    expect(passOutcome.status).toBe('PASSED');
    expect(passOutcome.passed).toBe(true);
    expect(passOutcome.blockers).toEqual([]);
  });

  it('QA-GITIGNORE-TEST-01 (unit edge cases): cubre rutas no-Git, fallos de git, check-ignore exit 1, líneas malformadas y fallback fail-closed', () => {
    expect(isCandidateTestOrScriptPath('')).toBe(false);
    expect(isCandidateTestOrScriptPath('tests/')).toBe(false);
    expect(isCandidateTestOrScriptPath('node_modules/a.bats')).toBe(false);
    expect(isCandidateTestOrScriptPath('test/foo.bats.bak')).toBe(false);
    expect(isCandidateTestOrScriptPath('test/foo.sh~')).toBe(false);
    expect(isCandidateTestOrScriptPath('test/foo.bats')).toBe(true);
    expect(isCandidateTestOrScriptPath('tests/foo_test.php')).toBe(false);
    expect(isCandidateTestOrScriptPath('tests/test_foo.php')).toBe(true);
    expect(isCandidateTestOrScriptPath('tests/FooTest.php')).toBe(true);
    expect(isCandidateTestOrScriptPath('tests/foo.rs')).toBe(true);
    expect(isCandidateTestOrScriptPath('src/lib.rs')).toBe(false);

    // Non-git workspace -> SKIPPED
    const noGitDir = path.join(tempDir, 'no-git-parity');
    fs.mkdirSync(noGitDir, { recursive: true });
    expect(checkIgnoredTestsParity(noGitDir).status).toBe('SKIPPED');

    // Directorio ignorado inexistente en disco -> readDirectoryEntriesSafe maneja ENOENT sin lanzar
    expect(collectIgnoredTestCandidates(noGitDir, '!! missing_dir/\n!! \n!! node_modules/\n')).toEqual([]);
    expect(collectIgnoredTestCandidates(noGitDir, '!! ./\n!! /\n')).toEqual([]);

    const fakeGitDir = path.join(tempDir, 'mock-git-parity');
    fs.mkdirSync(path.join(fakeGitDir, '.git'), { recursive: true });

    // Error al ejecutar git status -> SKIPPED
    const failingStatusGit = (() => {
      throw new Error('git missing');
    }) as unknown as typeof execFileSync;
    expect(checkIgnoredTestsParity(fakeGitDir, failingStatusGit).status).toBe('SKIPPED');

    // git check-ignore retorna exit status 1 -> 0 bloqueadores (PASSED)
    const checkIgnoreExit1 = ((_cmd: string, args?: readonly string[]) => {
      if (args?.includes('status')) return '!! test/sbom.bats\n';
      const err = new Error('no match') as Error & { status?: number };
      err.status = 1;
      throw err;
    }) as unknown as typeof execFileSync;
    expect(checkIgnoredTestsParity(fakeGitDir, checkIgnoreExit1).status).toBe('PASSED');

    // git check-ignore falla con error fatal (status != 1) o salida vacía -> fallback fail-closed
    const checkIgnoreFatal = ((_cmd: string, args?: readonly string[]) => {
      if (args?.includes('status')) return '!! test/sbom.bats\n';
      throw new Error('fatal git');
    }) as unknown as typeof execFileSync;
    const fatalOut = checkIgnoredTestsParity(fakeGitDir, checkIgnoreFatal);
    expect(fatalOut.status).toBe('FAILED');
    expect(fatalOut.blockers[0]).toContain("test/sbom.bats");

    const checkIgnoreEmpty = ((_cmd: string, args?: readonly string[]) => {
      if (args?.includes('status')) return '!! test/sbom.bats\n';
      return '   \n';
    }) as unknown as typeof execFileSync;
    expect(checkIgnoredTestsParity(fakeGitDir, checkIgnoreEmpty).status).toBe('FAILED');

    // Líneas malformadas, fuente global externa, .git/info/exclude y archivo .gitignore inexistente en disco (cache + catch)
    const malformedCheckIgnore = ((_cmd: string, args?: readonly string[]) => {
      if (args?.includes('status')) return '!! test/a.bats\n!! test/b.bats\n';
      return [
        'no-tab-line',
        'nocolon\ttest/a.bats',
        'onecolon:1\ttest/a.bats',
        '.gitignore:notnum:sbom*\ttest/a.bats',
        '/home/dev/.gitignore:5:sbom*\ttest/a.bats',
        '.git/info/exclude:2:sbom*\ttest/a.bats',
        'sub/.gitignore:3:sbom*\ttest/a.bats',
        'sub/.gitignore:4:sbom*\ttest/b.bats',
      ].join('\n');
    }) as unknown as typeof execFileSync;
    const parsedOut = checkIgnoredTestsParity(fakeGitDir, malformedCheckIgnore);
    expect(parsedOut.status).toBe('FAILED');
    expect(parsedOut.blockers).toHaveLength(2);
    expect(parsedOut.blockers[0]).toContain('sub/.gitignore:3:sbom*');
    expect(parsedOut.blockers[1]).toContain('sub/.gitignore:4:sbom*');
  });

  it('QA-GIT-MODE-01: bloquea scripts ejecutables en 100644 o sin +x en disco e ignora librerías sin shebang, _*.py y fixtures', async () => {
    const repo = path.join(tempDir, 'exec-mode-repo');
    fs.mkdirSync(path.join(repo, 'scripts'), { recursive: true });
    fs.mkdirSync(path.join(repo, '.agents', 'scripts'), { recursive: true });
    fs.mkdirSync(path.join(repo, '.agents', 'skills', 'demo'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'backend'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'tests', 'fixtures'), { recursive: true });

    const gitBin = fs.existsSync('/usr/bin/git') ? '/usr/bin/git' : '/bin/git';
    execFileSync(gitBin, ['init', '-q'], { cwd: repo });
    execFileSync(gitBin, ['config', 'user.email', 'qa@example.com'], { cwd: repo });
    execFileSync(gitBin, ['config', 'user.name', 'QA Bot'], { cwd: repo });

    // Valid executable scripts (100755 + +x)
    const okSh = path.join(repo, 'scripts', 'ok.sh');
    fs.writeFileSync(okSh, '#!/usr/bin/env bash\necho ok\n', 'utf8');
    fs.chmodSync(okSh, 0o700);

    const okPy = path.join(repo, '.agents', 'scripts', 'tool.py');
    fs.writeFileSync(okPy, '#!/usr/bin/env python3\nprint("ok")\n', 'utf8');
    fs.chmodSync(okPy, 0o700);

    // Non-executable by design (must NOT trigger false positives)
    fs.writeFileSync(path.join(repo, 'scripts', 'sourced_lib.sh'), 'LIB_VAR=1\n', 'utf8');
    fs.chmodSync(path.join(repo, 'scripts', 'sourced_lib.sh'), 0o600);
    fs.writeFileSync(path.join(repo, '.agents', 'scripts', '_helper.py'), '#!/usr/bin/env python3\nX = 1\n', 'utf8');
    fs.chmodSync(path.join(repo, '.agents', 'scripts', '_helper.py'), 0o600);
    fs.writeFileSync(path.join(repo, '.agents', 'skills', 'demo', 'example.sh'), '#!/usr/bin/env bash\necho skill\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'scripts', 'template.sh.example'), '#!/usr/bin/env bash\necho tpl\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'tests', 'fixtures', 'sample.sh'), '#!/usr/bin/env bash\necho fix\n', 'utf8');
    fs.writeFileSync(path.join(repo, 'README.md'), '# Repo\n', 'utf8');
    fs.symlinkSync('ok.sh', path.join(repo, 'scripts', 'link.sh'));

    // 1. Both bad: 100644 in Git index AND missing +x on disk (with space in filename)
    const badBoth = path.join(repo, 'scripts', 'deploy app.sh');
    fs.writeFileSync(badBoth, '#!/usr/bin/env bash\necho bad both\n', 'utf8');
    fs.chmodSync(badBoth, 0o600);

    // 2. Bad Git mode only: 100644 in Git index, +x on disk (the HostGrid/CI escape)
    const badGitOnly = path.join(repo, 'backend', 'docker-entrypoint.sh');
    fs.writeFileSync(badGitOnly, '#!/usr/bin/env sh\nexec "$@"\n', 'utf8');
    fs.chmodSync(badGitOnly, 0o600);

    // 3. Bad disk mode only: 100755 in Git index, missing +x on disk (the Dropbox degradation)
    const badDiskOnly = path.join(repo, 'scripts', 'runner.py');
    fs.writeFileSync(badDiskOnly, '#!/usr/bin/env python3\nprint("run")\n', 'utf8');
    fs.chmodSync(badDiskOnly, 0o700);

    // 4. Tracked script deleted on working tree (must not crash or false-fail)
    const deletedSh = path.join(repo, 'scripts', 'deleted.sh');
    fs.writeFileSync(deletedSh, '#!/usr/bin/env bash\necho gone\n', 'utf8');
    fs.chmodSync(deletedSh, 0o600);

    execFileSync(gitBin, ['add', '.'], { cwd: repo });
    execFileSync(gitBin, ['commit', '-q', '-m', 'init'], { cwd: repo });

    // Restore +x on disk only for badGitOnly -> leaves git=100644, disk=+x
    fs.chmodSync(badGitOnly, 0o700);
    // Strip +x on disk for badDiskOnly -> leaves git=100755, disk=0600
    fs.chmodSync(badDiskOnly, 0o600);
    // Delete deleted.sh from working tree while still tracked
    fs.unlinkSync(deletedSh);

    const failGate = await certify11xGate(repo, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(failGate.gate_passed).toBe(false);
    expect(failGate.checks.executable_scripts_mode_ok).toBe(false);
    expect(failGate.check_statuses?.executable_scripts_mode_ok).toBe('FAILED');
    expect(
      failGate.blockers.some(
        (b) => b.includes('QA-GIT-MODE-01') && b.includes('scripts/deploy app.sh') && b.includes('missing +x on disk')
      )
    ).toBe(true);
    expect(
      failGate.blockers.some(
        (b) => b.includes('QA-GIT-MODE-01') && b.includes('backend/docker-entrypoint.sh') && b.includes('100644')
      )
    ).toBe(true);
    expect(
      failGate.blockers.some(
        (b) => b.includes('QA-GIT-MODE-01') && b.includes('scripts/runner.py') && b.includes('missing +x permission on disk')
      )
    ).toBe(true);
    expect(failGate.blockers.some((b) => b.includes('sourced_lib.sh'))).toBe(false);
    expect(failGate.blockers.some((b) => b.includes('_helper.py'))).toBe(false);
    expect(failGate.blockers.some((b) => b.includes('template.sh.example'))).toBe(false);
    expect(failGate.blockers.some((b) => b.includes('sample.sh'))).toBe(false);
    expect(failGate.blockers.some((b) => b.includes('deleted.sh'))).toBe(false);

    // Subdirectory scoping checks only backend/
    const subOutcome = checkExecutableScriptsModeParity(path.join(repo, 'backend'));
    expect(subOutcome.status).toBe('FAILED');
    expect(subOutcome.blockers).toHaveLength(1);
    expect(subOutcome.blockers[0]).toContain('backend/docker-entrypoint.sh');

    // On Windows platform, disk +x check is skipped while Git index 100755 is still enforced
    const winOutcome = checkExecutableScriptsModeParity(repo, execFileSync, 'win32');
    expect(winOutcome.status).toBe('FAILED');
    expect(winOutcome.blockers.some((b) => b.includes('scripts/runner.py'))).toBe(false);
    expect(winOutcome.blockers.some((b) => b.includes('scripts/deploy app.sh'))).toBe(true);

    // Remediate all 3 scripts -> PASSED
    fs.chmodSync(badBoth, 0o700);
    fs.chmodSync(badDiskOnly, 0o700);
    execFileSync(gitBin, ['update-index', '--chmod=+x', 'scripts/deploy app.sh', 'backend/docker-entrypoint.sh'], {
      cwd: repo,
    });
    const passOutcome = checkExecutableScriptsModeParity(repo);
    expect(passOutcome.status).toBe('PASSED');
    expect(passOutcome.passed).toBe(true);
    expect(passOutcome.blockers).toEqual([]);
  });

  it('QA-GIT-MODE-01 (unit edge cases): cubre rutas no-Git, fallos de git, parseo ls-files, unreadable shebang y no-file', () => {
    expect(isCandidateOperationalScriptPath('')).toBe(false);
    expect(isCandidateOperationalScriptPath('scripts/')).toBe(false);
    expect(isCandidateOperationalScriptPath('scripts/foo.sh~')).toBe(false);
    expect(isCandidateOperationalScriptPath('scripts/foo.sh.example')).toBe(false);
    expect(isCandidateOperationalScriptPath('.agents/rules/foo.sh')).toBe(false);
    expect(isCandidateOperationalScriptPath('tests/foo.sh')).toBe(false);
    expect(isCandidateOperationalScriptPath('scripts/foo.sh')).toBe(true);
    expect(isCandidateOperationalScriptPath('deploy/docker-entrypoint')).toBe(true);
    expect(isCandidateOperationalScriptPath('.agents/scripts/_common.py')).toBe(false);
    expect(isCandidateOperationalScriptPath('.agents/scripts/bump.py')).toBe(true);
    expect(isCandidateOperationalScriptPath('src/app.py')).toBe(false);

    const parsed = parseLsFilesStageOutput(
      [
        'invalid-no-tab',
        'nospace\tscripts/a.sh',
        '120000 deadbeef 0\tscripts/symlink.sh',
        '100644 deadbeef 0\t',
        '100644 deadbeef 0\tscripts/b.sh',
        '100755 deadbeef 0\tscripts/a.sh',
      ].join('\0')
    );
    expect(parsed).toEqual([
      { mode: '100755', relPath: 'scripts/a.sh' },
      { mode: '100644', relPath: 'scripts/b.sh' },
    ]);

    // Non-git workspace -> SKIPPED
    const noGitDir = path.join(tempDir, 'no-git-exec-mode');
    fs.mkdirSync(noGitDir, { recursive: true });
    expect(checkExecutableScriptsModeParity(noGitDir).status).toBe('SKIPPED');

    // Fake git workspace with failing ls-files -> SKIPPED
    const fakeGit = path.join(tempDir, 'fake-git-exec-mode');
    fs.mkdirSync(path.join(fakeGit, '.git'), { recursive: true });
    fs.mkdirSync(path.join(fakeGit, 'scripts', 'dir.sh'), { recursive: true });
    const lockedSh = path.join(fakeGit, 'scripts', 'locked.sh');
    fs.writeFileSync(lockedSh, '#!/usr/bin/env bash\necho x\n', 'utf8');
    fs.chmodSync(lockedSh, 0o000);
    try {
      const failingGit = (() => {
        throw new Error('git unavailable');
      }) as unknown as typeof execFileSync;
      expect(checkExecutableScriptsModeParity(fakeGit, failingGit).status).toBe('SKIPPED');

      // Directory masquerading as .sh + unreadable file -> ignored safely (no crash)
      const mockedLs = (() =>
        ['100644 deadbeef 0\tscripts/dir.sh', '100644 deadbeef 0\tscripts/locked.sh', ''].join(
          '\0'
        )) as unknown as typeof execFileSync;
      expect(checkExecutableScriptsModeParity(fakeGit, mockedLs).status).toBe('PASSED');
    } finally {
      fs.chmodSync(lockedSh, 0o600);
    }
  });
});
