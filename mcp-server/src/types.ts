// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { z } from 'zod';
import { ALL_STACK_NAMES } from './utils/stackRegistry.js';

export interface ManifestFileEntry {
  path: string;
  target_name: string;
  merge_strategy: string;
  sha256: string;
  size_bytes: number;
}

export type ResourceLanguage = 'en' | 'es';

export interface StackDefinition {
  description: string;
  readme: string;
  readme_es?: string;
  readme_sha256?: string;
  readme_es_sha256?: string;
  files: ManifestFileEntry[];
}

export interface Manifest {
  schema_version: string;
  blueprint_version: string;
  generated_at_utc: string;
  repository: string;
  default_branch: string;
  raw_base_url: string;
  mcp_tools_catalog_sha256?: string;
  mcp_tools_schema_sha256?: string;
  stacks: Record<string, StackDefinition>;
  common_files: ManifestFileEntry[];
  agent_governance_files: ManifestFileEntry[];
}

export const StackNameSchema = z.enum(ALL_STACK_NAMES);
export type StackName = z.infer<typeof StackNameSchema>;

export const OutputLanguageModeSchema = z.enum(['auto', 'es', 'en']);
export type OutputLanguageMode = z.infer<typeof OutputLanguageModeSchema>;

const PROJECT_PATH_DESC = 'Project path.';
const DRY_RUN_DEFAULT_DESC = 'Dry-run (default true).';

export const InspectProjectInputSchema = z.object({
  project_path: z.string().min(1).describe(PROJECT_PATH_DESC),
}).strict();

export const FetchBundleInputSchema = z.object({
  stack: StackNameSchema.describe('Stack name.'),
  include_common_and_agents: z
    .boolean()
    .default(true)
    .describe('Include common/.agents files.'),
  include_content: z
    .boolean()
    .default(false)
    .describe('Return raw contents (default false).'),
}).strict();

export const BootstrapMergeInputSchema = z.object({
  project_path: z.string().min(1).describe(PROJECT_PATH_DESC),
  stack: StackNameSchema,
  dry_run: z.boolean().default(true).describe(DRY_RUN_DEFAULT_DESC),
  create_backup: z.boolean().optional().default(true).describe('Create .11x-backup.'),
}).strict();

export const BlastRadiusInputSchema = z.object({
  project_path: z.string().min(1).describe('Project root.'),
  target_symbol: z.string().optional().default('').describe('Target file/symbol.'),
  max_items: z.number().int().min(1).max(200).default(20).describe('Max items.'),
  auto_build_if_missing: z.boolean().optional().default(false).describe('Build AST if missing.'),
  refresh_graph: z.boolean().optional().default(false).describe('Refresh AST graph.'),
  changed_since_ref: z.string().min(1).optional().describe('Git base ref.'),
  max_tokens_budget: z.number().int().min(100).max(100000).optional().default(4000).describe('Max token budget.'),
  include_git_signals: z.boolean().optional().default(false).describe('Mine Git signals.'),
}).strict();

export const CleanWorkspaceInputSchema = z.object({
  project_path: z.string().min(1).describe(PROJECT_PATH_DESC),
  dry_run: z.boolean().default(true).describe(DRY_RUN_DEFAULT_DESC),
  include_reports: z
    .boolean()
    .optional()
    .default(false)
    .describe('Purge reports (target/{site/jacoco,pit-reports,karate-reports}).'),
  deep_prune: z.boolean().default(false).describe('Purge L1/L2/L3 state.'),
}).strict();

export const AuditSecurityInputSchema = z.object({
  project_path: z.string().min(1).describe(PROJECT_PATH_DESC),
  max_findings: z.number().int().min(1).max(500).default(25).describe('Max findings.'),
  include_examples: z.boolean().optional().default(false).describe('Include *.example.'),
  ingest_external_sarif: z.boolean().optional().default(true).describe('Ingest external SARIF.'),
  strict_ignore_triggers: z.boolean().optional().default(false).describe('Flag weak ignores.'),
}).strict();

export const RunEphemeralQaInputSchema = z.object({
  project_path: z.string().min(1).describe(PROJECT_PATH_DESC),
  stage: z.enum([
    "lint",
    "unit",
    "migration",
    "integration",
    "ci",
    "parity",
    "orphans",
    "contracts",
    "bdd",
    "mutation",
    "sast",
    "dast",
    "e2e",
    "perf",
    "chaos",
    "profile",
    "all",
  ]).describe('QA stage.'),
  timeout_seconds: z.number().int().min(10).max(900).default(300).describe('Timeout (s).'),
  skip_if_docs_only: z.boolean().optional().default(false).describe('Skip if docs-only.'),
  expect_red: z.boolean().optional().default(false).describe('TDD RED check.'),
  auto_clean_caches: z.boolean().optional().default(true).describe('Auto-clean L1 caches.'),
}).strict();

export const CertifyGateInputSchema = z.object({
  project_path: z.string().min(1).describe(PROJECT_PATH_DESC),
  require_lint_evidence: z.boolean().optional().default(true).describe('Require lint evidence.'),
  require_unit_evidence: z.boolean().optional().default(true).describe('Require unit evidence.'),
  require_red_green_evidence: z.boolean().optional().describe('Require RED->GREEN.'),
  strict: z.boolean().optional().default(false).describe('Fail on SKIPPED.'),
  allow_unmerged_examples: z.boolean().optional().default(false).describe('Allow *.example files.'),
}).strict();

export interface CleanWorkspaceResult {
  project_path: string;
  dry_run: boolean;
  include_reports: boolean;
  deep_prune: boolean;
  found_targets: string[];
  removed_targets: string[];
  preserved_reports?: string[];
  found_containers?: string[];
  removed_containers?: string[];
  found_networks?: string[];
  removed_networks?: string[];
  docker_fallback_used: boolean;
  recommended_command: string;
}

export interface FetchedFileItem {
  path: string;
  target_name: string;
  merge_strategy: string;
  content: string;
  sha256_verified: boolean;
  size_bytes?: number;
  cached_path?: string;
}

export interface BrowserTestingReadiness {
  applicable: boolean; // true si detected_stacks incluye 'vue3' o 'react-frontend'
  playwright_test_installed: boolean; // '@playwright/test' en package.json
  axe_core_playwright_installed: boolean; // '@axe-core/playwright' en package.json
  lhci_cli_installed: boolean; // '@lhci/cli' en package.json
  e2e_spec_present: boolean; // existe e2e/accessibility.e2e.ts o e2e/*.e2e.ts
  browser_mcp_configured_in_ide: boolean; // detectado @playwright/mcp o chrome-devtools en config del IDE
  install_instructions: string[]; // Comandos claros o invocación de bootstrap_or_merge_11x
}

export interface VersionStampData {
  blueprint_version: string;
  mcp_version: string;
  updated_at_utc: string;
}

export interface UpdateAvailabilityInfo {
  update_needed: boolean;
  latest_version: string;
  running_mcp_version: string;
  installed_global_skills_version: string | null;
  installed_project_scripts_version: string | null;
  mcp_outdated: boolean;
  global_skills_outdated: boolean;
  project_scripts_outdated: boolean;
  recommended_command: string | null;
  agent_notice: string | null;
}

export interface GlobalSkillAutoSyncResult {
  synced: boolean;
  manifest_version: string | null;
  target_dirs: string[];
  updated_files_count: number;
}

export type CompanionMcpCategory =
  | 'browser_live'
  | 'sast_taint'
  | 'sca_container'
  | 'lsp_symbolic'
  | 'mobile_live'
  | 'persistent_memory';

export type CompanionMcpAdvisoryCode =
  | 'COMPANION_MEMORY_INSTALL'
  | 'COMPANION_MEMORY_TRIM_PROFILE';

export interface CompanionMcpAdvisory {
  readonly code: CompanionMcpAdvisoryCode;
  readonly category: CompanionMcpCategory;
  readonly severity: 'info';
  readonly message: string;
  readonly recommended_command: string;
}

export interface CompanionMcpCapabilitySummary {
  category: CompanionMcpCategory;
  detected: boolean;
  matched_servers: readonly string[];
  config_files: readonly string[];
  delegation_directive: string;
}

export interface CompanionMcpDiscoverySummary {
  detected_any: boolean;
  capabilities: readonly CompanionMcpCapabilitySummary[];
  delegation_directives: readonly string[];
  advisories?: readonly CompanionMcpAdvisory[];
}

export type StandardTier = 'starter' | 'standard' | 'enterprise';

export type RoadmapPolicy = 'living' | 'cumulative';

export type Qa11xExecutionPath = 'DOCS_ONLY' | 'MICRO_CHANGE' | 'FULL_11X' | 'AUTO';

export type GovernanceDocDecision = 'enabled' | 'declined' | 'legacy_preserved';

export type GovernanceFileId =
  | 'CHANGELOG.md'
  | 'ROADMAP.md'
  | 'TESTING.md'
  | 'SECURITY.md'
  | '.agents/boundaries.json'
  | 'architecture/calm.json'
  | 'docs/adr/0001-record-architecture-decisions.md'
  | '.github/CODEOWNERS';

export type GovernanceFileLevel = 'core' | 'contextual';

export type GovernanceFileState =
  | 'present_compatible'
  | 'present_legacy'
  | 'missing_unprompted'
  | 'declined'
  | 'not_applicable';

export interface GovernanceFileAssessment {
  readonly id: GovernanceFileId;
  readonly path: string;
  readonly level: GovernanceFileLevel;
  readonly state: GovernanceFileState;
  readonly required_for_tier: boolean;
  readonly min_tier: StandardTier;
  readonly applicable: boolean;
  readonly persisted_decision?: GovernanceDocDecision;
  readonly reason: string;
  readonly suggested_action: string;
}

export type BilingualMirrorsMode = 'auto' | boolean;

export interface GovernanceTemplateApplyItem {
  readonly id: GovernanceFileId;
  readonly relative_path: string;
  readonly action: 'created' | 'updated' | 'preserved' | 'declined' | 'legacy_preserved' | 'dry_run';
  readonly backup_path?: string;
  readonly mirror_path?: string;
}

export type RemoteRunnerMode = 'off' | 'ssh' | 'auto';
export type RemoteRunnerSyncMethod = 'tar' | 'rsync';
export type RemoteHostKeyChecking = 'yes' | 'accept-new';

export interface RemoteRunnerConfigV3 {
  readonly mode?: RemoteRunnerMode;
  readonly host?: string;
  readonly port?: number;
  readonly remoteBaseDir?: string;
  readonly syncMethod?: RemoteRunnerSyncMethod;
  readonly keepWorkspace?: boolean;
  readonly sshConnectTimeoutSeconds?: number;
  readonly strictHostKeyChecking?: RemoteHostKeyChecking;
}

export interface QaExecutionTargetInfo {
  readonly mode: 'local' | 'ssh';
  readonly host_alias?: string;
  readonly sync_method?: RemoteRunnerSyncMethod;
}

export interface RemoteRunnerHealthReport {
  readonly configured: boolean;
  readonly mode: RemoteRunnerMode;
  readonly host: string | null;
  readonly sync_method: RemoteRunnerSyncMethod;
  readonly ssh_ok: boolean;
  readonly remote_docker_ok: boolean;
  readonly remote_docker_version: string | null;
  readonly remote_make_ok: boolean;
  readonly remote_tar_ok: boolean;
  readonly remote_rsync_ok: boolean | null;
  readonly warnings: readonly string[];
  readonly error?: string;
}

export interface Qa11xProjectConfigV3 {
  readonly schemaVersion: 3;
  readonly tier: StandardTier;
  readonly tierConfirmedByUser: boolean;
  readonly lang: OutputLanguageMode;
  readonly stacks: readonly string[];
  readonly governanceDocs: Readonly<Record<string, GovernanceDocDecision>>;
  readonly ruleZeroEphemeralDocker: true;
  readonly vibePrototypeDetected?: boolean;
  readonly requireRedGreenEvidence?: boolean;
  readonly specsDir?: string;
  readonly requireFeatureSpecs?: boolean;
  readonly roadmapPolicy?: RoadmapPolicy;
  readonly remoteRunner?: RemoteRunnerConfigV3;
}

export type StandardPillarStatus = 'PRESENT' | 'PARTIAL' | 'MISSING' | 'PENDING_VERIFICATION';

export interface StandardReadinessPillar {
  readonly id: string;
  readonly name: string;
  readonly status: StandardPillarStatus;
  readonly required_for_tier: boolean;
  readonly min_tier: StandardTier;
  readonly missing_items: string[];
  readonly remediation: string;
}

export interface Standard11xReadiness {
  readonly declared_tier: StandardTier | null;
  readonly effective_tier: StandardTier;
  readonly tier_confirmed_by_user?: boolean;
  readonly qa_11x_banner?: string;
  readonly ast_graph_present: boolean;
  readonly ast_graph_files: string[];
  readonly has_graphify_script: boolean;
  readonly has_boundaries_config: boolean;
  readonly has_agents_md: boolean;
  readonly has_agents_connector: boolean;
  readonly has_qa_11x_config: boolean;
  readonly has_active_task_md: boolean;
  readonly has_local_governance_duplication: boolean;
  readonly missing_gitignore_entries: string[];
  readonly has_ci_workflow: boolean;
  readonly has_calm_architecture: boolean;
  readonly has_security_md: boolean;
  readonly changelog_has_unreleased: boolean;
  readonly missing_base_scripts: string[];
  readonly pillars: StandardReadinessPillar[];
  readonly missing_mandatory_pillars: string[];
  readonly recommended_audit_sequence: string[];
  readonly governance_files?: GovernanceFileAssessment[];
  readonly governance_onboarding_needed?: boolean;
}

export interface ProjectAuditResult {
  project_path: string;
  detected_stacks: string[];
  docker_daemon_required?: boolean;
  has_docker_compose_qa: boolean;
  has_makefile: boolean;
  has_lefthook: boolean;
  has_agents_dir: boolean;
  has_testing_md: boolean;
  has_changelog_md: boolean;
  strict_flags: {
    mypy_strict: boolean;
    tsconfig_strict: boolean;
    npmrc_ignore_scripts: boolean;
    phpstan_strict?: boolean;
    infection_mutation?: boolean;
  };
  missing_11x_files: string[];
  recommended_next_tool: string;
  browser_testing_readiness?: BrowserTestingReadiness;
  companion_mcps?: CompanionMcpDiscoverySummary;
  standard_11x_readiness?: Standard11xReadiness;
  update_available?: UpdateAvailabilityInfo;
}

export interface MergeResultItem {
  file: string;
  strategy: string;
  status: 'created' | 'merged' | 'skipped' | 'dry_run';
  changes: string[];
}

export interface BootstrapMergeResult {
  project_path: string;
  stack: string;
  dry_run: boolean;
  summary: {
    total_files: number;
    created: number;
    merged: number;
    skipped: number;
  };
  applied_changes: MergeResultItem[];
}

export type DiffTier = 'PRUNED_NOISE' | 'CRITICAL_FULL' | 'CORE_LOGIC' | 'TESTS_SUMMARY';

export type DiffAlertCode =
  | 'MISSING_KARATE_API_FEATURE'
  | 'BOUNDARY_VIOLATION_FORBIDDEN_GLOB'
  | 'BOUNDARY_VIOLATION_OUTSIDE_ALLOWED_GLOBS';

export interface DiffAlert {
  code: DiffAlertCode;
  severity: 'HIGH' | 'MEDIUM';
  file?: string;
  message: string;
}

export interface DiffFileSummary {
  file: string;
  tier: DiffTier;
  additions: number;
  deletions: number;
  pruned: boolean;
  ast_dependents: string[];
  test_cases?: string[];
  rendered_diff?: string;
}

export interface DiffBundleReport {
  base_ref: string;
  max_tokens_budget: number;
  raw_tokens_estimate: number;
  compacted_tokens_estimate: number;
  token_savings_pct: number;
  secret_leak_warning: boolean;
  redacted_occurrences: number;
  tiers_summary: Record<DiffTier, number>;
  alerts: DiffAlert[];
  boundary_globs?: {
    allowed_globs: string[];
    forbidden_globs: string[];
  };
  files: DiffFileSummary[];
  rendered_bundle: string;
}

export type BlastRiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface GitHotspotEntry {
  file: string;
  touches: number;
  fixes: number;
  churn_lines: number;
  score: number;
}

export interface GitTemporalCouplingPair {
  file_a: string;
  file_b: string;
  cochanges: number;
  confidence: number;
  cross_module: boolean;
  module_a: string;
  module_b: string;
}

export interface GitBusFactorAlert {
  module: string;
  commits: number;
  authors: number;
  top_author: string;
  top_author_pct: number;
}

export interface GitArchSignalsReport {
  detected: boolean;
  commits_analyzed: number;
  hotspots: GitHotspotEntry[];
  temporal_coupling_pairs: GitTemporalCouplingPair[];
  bus_factor_alerts: GitBusFactorAlert[];
}

export interface BlastRadiusResult {
  project_path: string;
  target_symbol: string;
  risk_level: BlastRiskLevel;
  dependent_files_count: number;
  dependent_files: string[];
  truncated_dependents_count?: number;
  suggested_tests_to_run: string[];
  declaring_files?: string[];
  outgoing_dependencies?: string[];
  graph_reports?: string[];
  ast_graph_detected?: boolean;
  ast_graph_rebuilt?: boolean;
  ast_graph_files?: string[];
  ast_graph_action_required?: string;
  diff_bundle?: DiffBundleReport;
  git_signals?: GitArchSignalsReport;
}

export type FindingConfidence = 'HIGH' | 'MEDIUM' | 'HEURISTIC';

export interface SecurityFinding {
  rule_id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  confidence?: FindingConfidence;
  source?: string;
  fingerprint?: string;
  stig_owasp_ref: string;
  file: string;
  line: number;
  message: string;
  remediation: string;
}

export type SuppressionTriggerStatus = 'VALID' | 'NO_TRIGGER' | 'EXPIRED';

export interface SuppressedSecurityFinding {
  rule_id: string;
  file: string;
  line: number;
  justification: string;
  trigger_status?: SuppressionTriggerStatus;
  trigger_ref?: string;
  expires_at?: string;
}

export interface GroupedSecurityFinding {
  rule_id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  confidence?: FindingConfidence;
  stig_owasp_ref: string;
  message: string;
  remediation: string;
  occurrences_count: number;
  locations: string[];
}

export interface SecurityAuditResult {
  project_path: string;
  passed: boolean;
  total_files_scanned: number;
  findings_count: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW?: number;
  };
  findings: SecurityFinding[];
  grouped_findings?: GroupedSecurityFinding[];
  truncated_findings_count?: number;
  suppressed_findings_count?: number;
  suppressed_findings?: SuppressedSecurityFinding[];
  suppressed_without_trigger_count?: number;
  expired_suppressions_count?: number;
  external_sarif_files?: string[];
  baseline_summary?: {
    present: boolean;
    valid: boolean;
    baselined_count: number;
    resolved_count: number;
    resolved_fingerprints: string[];
    diagnostics: string[];
  };
}

export interface QaCoverageFile {
  file: string;
  coverage_percent: number;
  missing_lines: string;
}

export interface QaCoverageSummary {
  detected: boolean;
  percent: number;
  threshold: number;
  passed: boolean;
  uncovered_files: QaCoverageFile[];
}

export interface QaFailedTest {
  test_name: string;
  error_summary: string;
}

export interface QaLinterIssue {
  file?: string;
  line?: number;
  rule?: string;
  message: string;
}

export interface QaSecurityAlerts {
  critical: number;
  high: number;
}

export interface QaMutationSummary {
  mutants_survived: number;
  mutation_score: number;
}

export type TrackedFindingStatus = 'NEW' | 'PERSISTENT' | 'REGRESSION_OSCILLATION';

export interface QaTrackedFindingSummary {
  fingerprint: string;
  layer: string;
  stack: string;
  relative_file: string;
  rule_or_test_name: string;
  canonical_message: string;
  status: TrackedFindingStatus;
  consecutive_streak: number;
  oscillations: number;
}

export interface QaCircuitBreakerAlert {
  triggered: boolean;
  code: 'BREAKER_42' | null;
  session_key: string;
  max_streak_observed: number;
  oscillations_observed: number;
  blocking_findings: QaTrackedFindingSummary[];
}

export type GateCheckStatus = 'PASSED' | 'FAILED' | 'SKIPPED';

export interface QaExecutionResult {
  status: 'PASSED' | 'FAILED' | 'SKIPPED';
  stage: string;
  exit_code: number;
  duration_ms: number;
  tests_detected?: number;
  red_phase_verified?: boolean;
  coverage: QaCoverageSummary;
  failed_tests: QaFailedTest[];
  linter_and_complexity_issues: QaLinterIssue[];
  security_alerts: QaSecurityAlerts;
  mutation_summary: QaMutationSummary | null;
  tail_log: string;
  cleaned_caches?: string[];
  circuit_breaker?: QaCircuitBreakerAlert;
  execution_target?: QaExecutionTargetInfo;
}

export interface CertifyGateResult {
  gate_passed: boolean;
  project_path: string;
  effective_tier?: StandardTier;
  tier_confirmed_by_user?: boolean;
  qa_11x_banner?: string;
  checks: {
    zero_unmerged_examples: boolean;
    zero_secrets_exposed: boolean;
    json_integrity: boolean;
    zero_orphan_ui_components: boolean;
    zero_orphan_api_endpoints: boolean;
    orm_alembic_parity: boolean;
    ast_topology_clean?: boolean;
    lint_evidence_verified?: boolean;
    unit_evidence_verified?: boolean;
    red_green_evidence_verified?: boolean;
    security_stig_owasp_clean: boolean;
    documentation_synced: boolean;
    zero_ignored_tests?: boolean;
    executable_scripts_mode_ok?: boolean;
  };
  check_statuses?: Record<string, GateCheckStatus>;
  skipped_checks?: string[];
  skipped_remediations?: Record<string, string>;
  ast_graph_auto_built?: boolean;
  blockers: string[];
  warnings?: string[];
  upstream_evolution_reminder?: string;
  update_available?: UpdateAvailabilityInfo;
}

export interface GitHubFetcherOptions {
  rawBaseUrl?: string;
  cacheDir?: string;
  localOverridePath?: string;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

export interface MergeFilesOptions {
  dryRun?: boolean;
  createBackup?: boolean;
  stack?: string;
}

// ============================================================================
// 📐 Contratos de Auditoría de Brechas de la Pirámide 11X (Hito 7)
// ============================================================================

export type PyramidLayerStatus =
  | 'COVERED'
  | 'PARTIAL'
  | 'MISSING'
  | 'NOT_APPLICABLE';

export type GapPriority = 'CRITICAL' | 'HIGH' | 'MEDIUM';

export interface PyramidLayerAudit {
  layer_number: number; // 1 a 13
  layer_id: string; // ej. "L03_UNIT_ISOLATED"
  layer_name: string; // Nombre en español de la capa 11X
  status: PyramidLayerStatus;
  required_for_tier?: boolean;
  applicable_stacks: StackName[];
  detected_evidence: string[]; // Archivos o scripts detectados (ej. ["tests/auth.unit.py", "Makefile:qa-unit"])
  missing_requirements: string[]; // Qué falta para llegar a COVERED
  recommended_blueprint_files: string[]; // Plantillas .example recomendadas del manifiesto
  make_target: string; // ej. "make qa-unit"
}

export interface UntestedApiEndpoint {
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: string;
  source_file: string;
  line: number;
}

export interface PrioritizedTestAction {
  step: number;
  priority: GapPriority;
  layer_number: number;
  title: string;
  action: string;
  target_files_to_create: string[];
  verification_command: string;
}

export interface OrphanSourceFile {
  source_file: string;
  expected_unit_test: string;
  stack: StackName;
}

export interface UntestedUiView {
  view_file: string;
  expected_unit_test: string;
  present_in_unit_test?: boolean;
  present_in_bdd_feature: boolean;
  present_in_e2e_spec: boolean;
}

export interface MissingTestInventory {
  orphan_source_files: OrphanSourceFile[];
  untested_api_endpoints: UntestedApiEndpoint[];
  untested_ui_views: UntestedUiView[];
  total_orphan_files_count?: number;
  total_untested_apis_count?: number;
  total_untested_views_count?: number;
}

export interface TestPyramidMetaGateAudit {
  readonly gate_id: string;
  readonly gate_name: string;
  readonly status: StandardPillarStatus;
  readonly required_for_tier: boolean;
  readonly missing_requirements: string[];
  readonly remediation: string;
}

export interface SpecCoverageSummary {
  readonly specs_dir: string;
  readonly spec_files_count: number;
  readonly approved_specs_count: number;
  readonly draft_specs_count: number;
  readonly backfill_draft_count: number;
  readonly unspecced_modules: string[];
  readonly total_unspecced_modules_count: number;
  readonly recommended_action: string;
}

export interface TestPyramidGapResult {
  project_path: string;
  effective_tier?: StandardTier;
  tier_confirmed_by_user?: boolean;
  qa_11x_banner?: string;
  detected_stacks: StackName[];
  pyramid_score_pct: number; // Porcentaje ponderado (0 a 100%) sobre las capas aplicables
  summary_counts: {
    covered: number;
    partial: number;
    missing: number;
    not_applicable: number;
  };
  layers_audit: PyramidLayerAudit[]; // Las 14 capas evaluadas
  meta_gates_audit?: TestPyramidMetaGateAudit[];
  spec_coverage?: SpecCoverageSummary;
  missing_test_inventory: MissingTestInventory;
  prioritized_action_plan: PrioritizedTestAction[];
}

export const AuditTestPyramidInputSchema = z.object({
  project_path: z.string().min(1).describe(PROJECT_PATH_DESC),
  stack: StackNameSchema.optional().describe('Optional stack.'),
  max_items: z.number().int().min(1).max(200).default(20).describe('Max items.'),
}).strict();

// ============================================================================
// 🔗 Contratos de Conector AGENTS.md (Hito 9)
// ============================================================================

export type AgentsTargetSpec = readonly string[] | 'auto' | 'all';

export interface BridgeFileSummary {
  agent_ids: string[];
  file_path: string;
  relative_path: string;
  format: string;
  action: InitAgentsAction;
  content: string;
}

export interface InitAgentsMdOptions {
  projectPath: string;
  dryRun?: boolean;
  lang?: OutputLanguageMode;
  agents?: AgentsTargetSpec;
  tier?: StandardTier;
  governanceDocs?: readonly string[];
  declineGovernanceDocs?: readonly string[];
  bilingualMirrors?: BilingualMirrorsMode;
}

export type InitAgentsAction = 'created' | 'appended' | 'updated_block' | 'unchanged' | 'dry_run';

export interface InitAgentsMdResult {
  project_path: string;
  agents_md_path: string;
  lang?: OutputLanguageMode;
  action: InitAgentsAction;
  detected_stacks: string[];
  content: string;
  bridged_agents?: string[];
  bridge_files?: BridgeFileSummary[];
  effective_tier?: StandardTier;
  tier_confirmed_by_user?: boolean;
  qa_11x_banner?: string;
  governance_files_applied?: GovernanceTemplateApplyItem[];
}

export const InitAgentsMdInputSchema = z.object({
  project_path: z.string().min(1).describe(PROJECT_PATH_DESC),
  dry_run: z.boolean().default(true).describe(DRY_RUN_DEFAULT_DESC),
  lang: OutputLanguageModeSchema.optional().describe('Docs language: auto|es|en.'),
  agents: z
    .union([z.enum(['auto', 'all']), z.array(z.string().min(1)).min(1)])
    .optional()
    .describe('Bridge targets: auto|all|IDs.'),
  tier: z.enum(['starter', 'standard', 'enterprise']).optional().describe('QA-11X tier.'),
  governance_docs: z.array(z.string().min(1)).optional().describe('Governance docs to create.'),
  decline_governance_docs: z.array(z.string().min(1)).optional().describe('Declined/legacy docs.'),
  bilingual_mirrors: z
    .union([z.literal('auto'), z.boolean()])
    .optional()
    .describe('Emit *.es.md mirrors.'),
}).strict();

// ============================================================================
// 🚀 Contratos de Evolución Continua y Pull Requests Zero-Trust (Hito 10)
// ============================================================================

export const ProposeEvolutionPrInputSchema = z.object({
  project_path: z.string().min(1).describe(PROJECT_PATH_DESC),
  target_blueprint_file: z.string().min(1).describe('Target AI file in qa-11x.'),
  target_human_doc_file: z.string().min(1).optional().describe('Target human doc.'),
  target_mcp_component: z.string().min(1).optional().describe('Target MCP component.'),
  improvement_title: z.string().min(5).describe('Proposal title.'),
  empirical_rationale: z.string().min(10).describe('Technical rationale.'),
  proposed_content_or_snippet: z.string().min(10).describe('Proposed snippet.'),
  proposed_human_doc_summary: z.string().min(10).optional().describe('Human doc summary.'),
  dry_run: z.boolean().optional().default(true).describe(DRY_RUN_DEFAULT_DESC),
  prefer_offline_fallback: z.boolean().optional().default(true).describe('Offline local file + URL.'),
  create_upstream_issue: z.boolean().optional().default(false).describe('Create GitHub Issue.'),
}).strict();
export type ProposeEvolutionPrInput = z.input<typeof ProposeEvolutionPrInputSchema>;

export interface EvolutionEmailTemplate {
  readonly to: string;
  readonly subject: string;
  readonly body: string;
  readonly attachment_path: string;
}

export interface ProposeEvolutionPrResult {
  status: 'PR_CREATED_VIA_GH' | 'ISSUE_CREATED_VIA_GH' | 'PROPOSAL_FILE_AND_URL_GENERATED';
  primary_channel: 'email';
  support_email: string;
  email_template: EvolutionEmailTemplate;
  prefilled_mailto_url: string;
  target_repo: string;
  target_blueprint_file: string;
  target_human_doc_file: string;
  target_mcp_component: string;
  branch_name: string;
  gh_cli_authenticated: boolean;
  pull_request_url: string | null;
  prefilled_github_url: string;
  local_proposal_file: string;
  message: string;
}

// ============================================================================
// 🧹 Contratos de Reconciliación y Deduplicación de .agents/ (Hito 13)
// ============================================================================

export const ReconcileAgentsInputSchema = z.object({
  project_path: z.string().min(1).describe(PROJECT_PATH_DESC),
  dry_run: z.boolean().default(true).describe(DRY_RUN_DEFAULT_DESC),
  prune_bridges: z.boolean().optional().default(false).describe('Prune unmodified bridges.'),
}).strict();

export type ReconciledRuleClassification =
  | 'CANONICAL_CLEAN'
  | 'REDUNDANT_PROMOTED_REMOVED'
  | 'DOMAIN_EXTRACTED_TO_DOMAIN_FILE'
  | 'DOMAIN_PRESERVED'
  | 'HYBRID_SECTION_REVIEW_RECOMMENDED'
  | 'BRIDGE_UPDATED'
  | 'BRIDGE_PRUNED'
  | 'LEGACY_ARTIFACT_CONSOLIDATED'
  | 'GITIGNORE_UPDATED'
  | 'ADVISORY_REPORT_ONLY';

export interface ReconciledRuleItem {
  file: string;
  classification: ReconciledRuleClassification;
  details: string;
}

export interface ReconcileAgentsResult {
  project_path: string;
  dry_run: boolean;
  backup_dir: string | null;
  domain_rules_file: string | null;
  removed_duplicate_sections_count: number;
  preserved_domain_sections_count: number;
  reconciled_items: ReconciledRuleItem[];
  advisories?: string[];
  consolidated_backups?: string[];
  gitignore_entries_added?: string[];
  bridges_processed?: string[];
  suggested_git_commands?: string[];
  skipped_dirty_git?: boolean;
}




