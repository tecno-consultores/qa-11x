// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as path from 'node:path';
import type { SecurityFinding } from '../../types.js';
import { pickAt } from '../../utils/diagnosticFormatter.js';
import {
  APSC_DV_002510_REF,
  SEC_10_REF,
  isAuditorSelfDefinition,
  isEnvTemplatePath,
  isTestFilePath,
} from './shared.js';

export function checkSec01MassAssignment(relPath: string, lines: string[]): SecurityFinding[] {
  if (!relPath.endsWith('.py')) return [];
  const findings: SecurityFinding[] = [];

  for (const [i, line] of lines.entries()) {
    const classMatch = /^class\s+(\w+)\s*\((?:[^)]*BaseModel[^)]*)\):/.exec(line);
    if (!classMatch) continue;
    const className = pickAt(classMatch, 1);

    const isInputModel = /(?:Request|Create|Update|In)$/i.test(className);
    if (!isInputModel) continue;

    const classBody = lines.slice(i + 1, i + 25).join('\n');
    const hasForbid =
      classBody.includes("extra='forbid'") ||
      classBody.includes('extra="forbid"') ||
      classBody.includes('ConfigDict(extra="forbid")') ||
      classBody.includes("ConfigDict(extra='forbid')");

    if (!hasForbid) {
      findings.push({
        rule_id: 'SEC-01',
        severity: 'HIGH',
        stig_owasp_ref: 'OWASP API3:2023 / Patrón 1',
        file: relPath,
        line: i + 1,
        message: `El esquema ${className} hereda de BaseModel pero no declara ConfigDict(extra='forbid').`,
        remediation: "Añadir model_config = ConfigDict(extra='forbid') dentro de la clase.",
      });
    }
  }

  return findings;
}

export function checkSec02AntiCswsh(relPath: string, lines: string[]): SecurityFinding[] {
  if (!relPath.endsWith('.py')) return [];
  const findings: SecurityFinding[] = [];

  for (const [i, line] of lines.entries()) {
    if (line.includes('@') && line.includes('.websocket(')) {
      const funcBody = lines.slice(i + 1, i + 30).join('\n');
      const hasOriginCheck =
        funcBody.includes('headers.get("origin")') ||
        funcBody.includes("headers.get('origin')") ||
        funcBody.includes('validate_origin') ||
        funcBody.includes('WS_1008_POLICY_VIOLATION') ||
        funcBody.includes('4403');

      if (!hasOriginCheck) {
        findings.push({
          rule_id: 'SEC-02',
          severity: 'HIGH',
          stig_owasp_ref: 'DISA V-222596 / Patrón 2',
          file: relPath,
          line: i + 1,
          message: 'Endpoint WebSocket detectado sin validación explícita de cabecera Origin ni código 4403.',
          remediation: 'Validar websocket.headers.get("origin") contra la lista blanca antes de websocket.accept().',
        });
      }
    }
  }

  return findings;
}

function checkPhpCommandAndDeserialization(line: string, relPath: string, lineNum: number): SecurityFinding | null {
  if (line.includes('unserialize(') && !line.includes('allowed_classes')) {
    return {
      rule_id: 'SEC-03',
      severity: 'CRITICAL',
      stig_owasp_ref: APSC_DV_002510_REF,
      file: relPath,
      line: lineNum,
      message: 'Deserialización insegura mediante unserialize() sin allowed_classes detectada.',
      remediation: 'Pasar ["allowed_classes" => false] o limitar a clases seguras en unserialize().',
    };
  }
  if (/(?<!->|::)\b(?:shell_exec|passthru|system|eval|exec|proc_open|popen)\s*\(/.test(line)) {
    return {
      rule_id: 'SEC-03',
      severity: 'CRITICAL',
      stig_owasp_ref: APSC_DV_002510_REF,
      file: relPath,
      line: lineNum,
      message: 'Ejecución insegura de comandos o código dinámico detectada en PHP.',
      remediation: 'Evitar eval()/exec()/proc_open()/popen()/shell_exec() o utilizar Symfony Process con argumentos sanitizados.',
    };
  }
  return null;
}

const OWASP_LLM_RCE_REF = 'OWASP LLM06:2025 / APSC-DV-002510';

interface AiAgentSec03Rule {
  readonly pattern: RegExp;
  readonly severity: 'CRITICAL' | 'HIGH';
  readonly message: string;
  readonly remediation: string;
  readonly requiresContextWord?: string;
}

const AI_AGENT_SEC03_RULES: readonly AiAgentSec03Rule[] = [
  {
    pattern: /\b(?:PythonREPLTool|ShellTool)\s*\(/,
    severity: 'CRITICAL',
    message: 'Herramienta de ejecución arbitraria de agente IA (PythonREPLTool/ShellTool) detectada.',
    remediation: 'Eliminar PythonREPLTool/ShellTool y usar herramientas tipadas con lista blanca en contenedor efímero sin privilegios.',
  },
  {
    pattern: /\ballow_dangerous_code\s*=\s*True\b/,
    severity: 'CRITICAL',
    message: 'Ejecución de código peligroso habilitada en agente IA (allow_dangerous_code=True).',
    remediation: 'Establecer allow_dangerous_code=False y reemplazar por consultas estructuradas o parsers deterministas.',
  },
  {
    pattern: /\ballow_code_execution\s*=\s*True\b/,
    severity: 'HIGH',
    message: 'Ejecución de código habilitada en agente CrewAI (allow_code_execution=True).',
    remediation: 'Desactivar allow_code_execution o confinar la ejecución a un sandbox efímero aislado (Rule Zero).',
  },
  {
    pattern: /(?:"use_docker"\s*:\s*False|'use_docker'\s*:\s*False|\buse_docker\s*=\s*False\b)/,
    severity: 'CRITICAL',
    message: 'Ejecución local sin Docker en AutoGen (use_docker=False en code_execution_config).',
    remediation: 'Configurar use_docker=True (o DockerCommandLineCodeExecutor no-root) conforme a Rule Zero.',
    requiresContextWord: 'code_execution_config',
  },
];

function hasNearbyToken(lines: readonly string[], idx: number, token: string): boolean {
  const start = Math.max(0, idx - 6);
  const end = Math.min(lines.length, idx + 7);
  for (let j = start; j < end; j += 1) {
    if (pickAt(lines, j).includes(token)) return true;
  }
  return false;
}

function checkPythonAiAgentSec03Line(
  relPath: string,
  lines: readonly string[],
  idx: number
): SecurityFinding | null {
  if (!relPath.endsWith('.py')) return null;
  const line = pickAt(lines, idx);
  for (const rule of AI_AGENT_SEC03_RULES) {
    if (!rule.pattern.test(line)) continue;
    if (rule.requiresContextWord && !hasNearbyToken(lines, idx, rule.requiresContextWord)) {
      continue;
    }
    return {
      rule_id: 'SEC-03',
      severity: rule.severity,
      stig_owasp_ref: OWASP_LLM_RCE_REF,
      file: relPath,
      line: idx + 1,
      message: rule.message,
      remediation: rule.remediation,
    };
  }
  return null;
}

function checkGenericCommandAndDeserialization(line: string, relPath: string, lineNum: number): SecurityFinding | null {
  if (line.includes('shell=True')) {
    return {
      rule_id: 'SEC-03',
      severity: 'CRITICAL',
      stig_owasp_ref: APSC_DV_002510_REF,
      file: relPath,
      line: lineNum,
      message: 'Uso inseguro de shell=True detectado (riesgo crítico de inyección de comandos).',
      remediation: 'Utilizar shell=False y pasar los argumentos como una lista desinfectada.',
    };
  }
  if (line.includes('os.system(')) {
    return {
      rule_id: 'SEC-03',
      severity: 'CRITICAL',
      stig_owasp_ref: APSC_DV_002510_REF,
      file: relPath,
      line: lineNum,
      message: 'Uso de os.system() detectado.',
      remediation: 'Reemplazar con subprocess.run([cmd, ...], shell=False, check=True).',
    };
  }
  if (line.includes('pickle.loads(') || line.includes('pickle.load(')) {
    return {
      rule_id: 'SEC-03',
      severity: 'CRITICAL',
      stig_owasp_ref: APSC_DV_002510_REF,
      file: relPath,
      line: lineNum,
      message: 'Deserialización insegura mediante pickle detectada.',
      remediation: 'Utilizar formatos seguros como JSON o msgpack con validación Pydantic/Zod.',
    };
  }
  if (line.includes('yaml.load(') && !line.includes('SafeLoader') && !line.includes('safe_load')) {
    return {
      rule_id: 'SEC-03',
      severity: 'CRITICAL',
      stig_owasp_ref: APSC_DV_002510_REF,
      file: relPath,
      line: lineNum,
      message: 'Uso inseguro de yaml.load() sin SafeLoader.',
      remediation: 'Reemplazar por yaml.safe_load(content) o especificar Loader=yaml.SafeLoader.',
    };
  }
  if (/(?<![.\w])eval\s*\(/.test(line)) {
    return {
      rule_id: 'SEC-03',
      severity: 'CRITICAL',
      stig_owasp_ref: APSC_DV_002510_REF,
      file: relPath,
      line: lineNum,
      message: 'Uso de eval() detectado.',
      remediation: 'Eliminar el uso de eval() en favor de análisis o mapeo de diccionarios deterministas.',
    };
  }
  if (
    /\bnew\s+Function\s*\(/.test(line) ||
    /\bchild_process\s*\.\s*exec(?:Sync)?\s*\(/.test(line) ||
    /(?:^|[^\w$.])execSync\s*\(/.test(line) ||
    /\bspawn(?:Sync)?\s*\([^)]*\bshell\s*:\s*true\b/.test(line)
  ) {
    return {
      rule_id: 'SEC-03',
      severity: 'CRITICAL',
      stig_owasp_ref: APSC_DV_002510_REF,
      file: relPath,
      line: lineNum,
      message: 'Uso de ejecución dinámica insegura (new Function / exec / execSync / spawn shell:true) detectado.',
      remediation: 'Evitar new Function(), exec/execSync y spawn({ shell: true }); usar execFile/spawn sin shell.',
    };
  }
  return null;
}

const SEC03_EXTS = [
  '.py',
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.php',
  '.java',
  '.kt',
  '.go',
  '.rs',
  '.cs',
  '.dart',
  '.tf',
  '.tofu',
] as const;

interface PolyglotRuleSpec {
  readonly exts: readonly string[];
  readonly pattern: RegExp;
  readonly severity: 'CRITICAL' | 'HIGH';
  readonly message: string;
  readonly remediation: string;
}

const POLYGLOT_SEC03_RULES: readonly PolyglotRuleSpec[] = [
  {
    exts: ['.java', '.kt'],
    pattern: /\bObjectInputStream\b|\bRuntime\.getRuntime\(\)\.exec\(/,
    severity: 'CRITICAL',
    message: 'Deserialización Java insegura (ObjectInputStream) o ejecución directa de proceso (Runtime.exec) detectada.',
    remediation: 'Evitar ObjectInputStream sobre datos no confiables y usar ProcessBuilder con lista fija de argumentos.',
  },
  {
    exts: ['.java', '.kt'],
    pattern: /\.(?:executeQuery|executeUpdate)\([^)\r\n]{0,160}\+/,
    severity: 'CRITICAL',
    message: 'Concatenación dinámica de SQL en Statement.executeQuery/executeUpdate detectada.',
    remediation: 'Usar PreparedStatement con parámetros enlazados (?).',
  },
  {
    exts: ['.kt'],
    pattern: /\.(?:executeQuery|executeUpdate|prepareStatement|createNativeQuery|exec)\(\s*"[^"\r\n]*(?:SELECT|INSERT|UPDATE|DELETE)[^"\r\n]*\$(?:\{[^}]+\}|[a-z_]\w*)/i,
    severity: 'CRITICAL',
    message: 'Interpolación de plantilla Kotlin ($var/${expr}) dentro de consulta SQL detectada.',
    remediation: 'Usar consultas parametrizadas (PreparedStatement ? o DSL tipado de JetBrains Exposed / Spring Data).',
  },
  {
    exts: ['.go'],
    pattern: /\bexec\.Command\(\s*"(?:sh|bash)"\s*,\s*"-c"/,
    severity: 'CRITICAL',
    message: 'Ejecución de subshell (exec.Command("sh", "-c", ...)) detectada en Go.',
    remediation: 'Invocar el binario directamente con exec.Command(bin, arg1, arg2) sin intérprete shell.',
  },
  {
    exts: ['.go'],
    pattern: /\.(?:Query|QueryRow|Exec)(?:Context)?\([^)\r\n]{0,160}fmt\.Sprintf\(/,
    severity: 'CRITICAL',
    message: 'Interpolación SQL con fmt.Sprintf dentro de Query/Exec detectada en Go.',
    remediation: 'Usar consultas parametrizadas ($1, $2) en database/sql o sqlc.',
  },
  {
    exts: ['.rs'],
    pattern: /\bCommand::new\(\s*"(?:sh|bash)"\s*\)/,
    severity: 'CRITICAL',
    message: 'Invocación de shell (Command::new("sh"|"bash")) detectada en Rust.',
    remediation: 'Ejecutar el binario objetivo directamente con Command::new(bin).arg(...).',
  },
  {
    exts: ['.cs'],
    pattern: /\bBinaryFormatter\b|\bFromSqlRaw\(\s*\$"/,
    severity: 'CRITICAL',
    message: 'Uso inseguro de BinaryFormatter o FromSqlRaw con interpolación detectado en C#/.NET.',
    remediation: 'Usar System.Text.Json y FromSqlInterpolated / consultas parametrizadas EF Core.',
  },
  {
    exts: ['.dart'],
    pattern: /\bProcess\.run(?:Sync)?\([^)\r\n]*runInShell\s*:\s*true/,
    severity: 'CRITICAL',
    message: 'Invocación de Process.run con runInShell: true detectada en Dart/Flutter.',
    remediation: 'Mantener runInShell: false y pasar argumentos explícitos en lista.',
  },
  {
    exts: ['.tf', '.tofu'],
    pattern: /\b(?:cidr_blocks|ipv6_cidr_blocks)\s*=\s*\[[^\]]*["'](?:0\.0\.0\.0\/0|::\/0)["']/,
    severity: 'HIGH',
    message: 'Regla IaC (OpenTofu/Terraform) expone rango abierto 0.0.0.0/0 o ::/0 en cidr_blocks.',
    remediation: 'Restringir CIDR a subredes privadas o bloques administrativos mínimos y auditar con Conftest/Trivy.',
  },
  {
    exts: ['.tf', '.tofu'],
    pattern: /\b(?:storage_encrypted|encrypted)\s*=\s*false\b|\bacl\s*=\s*["']public-read(?:-write)?["']/,
    severity: 'HIGH',
    message: 'Recurso IaC (OpenTofu/Terraform) desactiva cifrado en reposo o habilita ACL pública.',
    remediation: 'Establecer encrypted/storage_encrypted = true y acl = "private" con bloqueo de acceso público.',
  },
];

const RUST_CFG_CALL_RE = /^cfg\s*\(/;
const RUST_ALL_CALL_RE = /^all\s*\(/;
const RUST_PAREN_DELTA: Readonly<Record<string, number>> = { '(': 1, ')': -1 };
const RUST_RAW_STR_RE = /^[bc]?r(#*)"/;
const RUST_CHAR_LIT_RE = /^b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,8}\}|.)|[^'\\])'/;

type RustCfgMode = 'idle' | 'pending' | 'block' | 'inner_block' | 'file';

interface RustScanState {
  blockCommentDepth: number;
  inString: boolean;
  rawHashes: number | null;
  cfgMode: RustCfgMode;
  fileBraceDepth: number;
  targetBraceDepth: number;
  bracketDepth: number;
  attrDepth: number;
  attrIsInner: boolean;
  justClosedBlock: boolean;
  readonly scopeHasCode: boolean[];
  readonly attrBuf: string[];
  readonly attrLines: number[];
  readonly pendingLines: number[];
  readonly testLines: Set<number>;
  lineHasProd: boolean;
  lineClosedCfg: boolean;
}

function findMatchingParen(text: string, openIdx: number): number {
  let depth = 0;
  for (let idx = openIdx; idx < text.length; idx += 1) {
    depth += RUST_PAREN_DELTA[text.charAt(idx)] ?? 0;
    if (depth === 0) return idx;
  }
  return -1;
}

function unwrapRustCall(text: string, pattern: RegExp): string | null {
  const match = pattern.exec(text);
  if (!match || !text.endsWith(')')) return null;
  const openIdx = pickAt(match, 0).length - 1;
  const closeIdx = findMatchingParen(text, openIdx);
  if (closeIdx !== text.length - 1) return null;
  return text.slice(openIdx + 1, closeIdx);
}

function splitTopLevelCommas(text: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let depth = 0;
  for (let idx = 0; idx < text.length; idx += 1) {
    const ch = text.charAt(idx);
    if (ch === ',' && depth === 0) {
      parts.push(text.slice(start, idx));
      start = idx + 1;
    } else {
      depth = Math.max(0, depth + (RUST_PAREN_DELTA[ch] ?? 0));
    }
  }
  parts.push(text.slice(start));
  return parts;
}

function isRustCfgTestExpr(expr: string): boolean {
  const cleaned = expr.trim();
  if (cleaned === 'test') return true;
  const inner = unwrapRustCall(cleaned, RUST_ALL_CALL_RE);
  if (inner === null) return false;
  return splitTopLevelCommas(inner).some((part) => isRustCfgTestExpr(part));
}

function consumeRustBlockComment(line: string, idx: number, state: RustScanState): number {
  const pair = line.slice(idx, idx + 2);
  if (pair === '/*') {
    state.blockCommentDepth += 1;
    return idx + 2;
  }
  if (pair === '*/') {
    state.blockCommentDepth -= 1;
    if (state.blockCommentDepth === 0 && state.attrDepth > 0) {
      state.attrBuf.push(' ');
    }
    return idx + 2;
  }
  return idx + 1;
}

function consumeRustRawString(
  line: string,
  idx: number,
  rawHashes: number,
  state: RustScanState
): number {
  const closing = `"${'#'.repeat(rawHashes)}`;
  if (line.startsWith(closing, idx)) {
    state.rawHashes = null;
    return idx + closing.length;
  }
  return idx + 1;
}

function consumeRustQuoted(line: string, idx: number, state: RustScanState): number {
  const ch = line.charAt(idx);
  if (ch === '\\') return idx + 2;
  if (ch === '"') state.inString = false;
  return idx + 1;
}

function pushRustBrace(state: RustScanState): void {
  state.fileBraceDepth += 1;
  state.scopeHasCode.push(false);
}

function popRustBrace(state: RustScanState): void {
  state.fileBraceDepth = Math.max(0, state.fileBraceDepth - 1);
  if (state.scopeHasCode.length > 1) {
    state.scopeHasCode.pop();
  }
}

function commitRustPending(state: RustScanState, fromBlock = false): void {
  for (const ln of state.pendingLines) {
    state.testLines.add(ln);
  }
  state.pendingLines.length = 0;
  state.cfgMode = 'idle';
  state.lineClosedCfg = true;
  state.justClosedBlock = fromBlock;
}

function markRustProdToken(state: RustScanState): void {
  state.lineHasProd = true;
  state.justClosedBlock = false;
  state.scopeHasCode[state.scopeHasCode.length - 1] = true;
}

function applyRustPendingDelim(ch: string, state: RustScanState): void {
  if (ch === '(' || ch === '[') {
    state.bracketDepth += 1;
    return;
  }
  if (ch === ')' || ch === ']') {
    state.bracketDepth = Math.max(0, state.bracketDepth - 1);
    return;
  }
  if (ch === '{') {
    pushRustBrace(state);
    if (state.bracketDepth === 0) {
      state.cfgMode = 'block';
      state.targetBraceDepth = state.fileBraceDepth - 1;
    }
    return;
  }
  if (ch === '}') {
    popRustBrace(state);
    if (state.bracketDepth === 0) {
      state.pendingLines.length = 0;
      state.cfgMode = 'idle';
    }
    return;
  }
  if (state.bracketDepth === 0 && ch === ';') {
    commitRustPending(state);
  }
}

function applyRustBlockDelim(ch: string, state: RustScanState): void {
  if (ch === '{') {
    pushRustBrace(state);
  } else if (ch === '}') {
    const wasOuterBlock = state.cfgMode === 'block';
    popRustBrace(state);
    if (state.fileBraceDepth <= state.targetBraceDepth) {
      commitRustPending(state, wasOuterBlock);
    }
  }
}

function applyRustIdleChar(ch: string, state: RustScanState): void {
  if (ch === ' ' || ch === '\t' || ch === '\r') return;
  if (ch === ';' && state.justClosedBlock) {
    state.justClosedBlock = false;
    state.lineClosedCfg = true;
    return;
  }
  markRustProdToken(state);
  if (ch === '{') {
    pushRustBrace(state);
  } else if (ch === '}') {
    popRustBrace(state);
  }
}

function isAsciiIdentChar(ch: string): boolean {
  return (
    (ch >= 'a' && ch <= 'z') ||
    (ch >= 'A' && ch <= 'Z') ||
    (ch >= '0' && ch <= '9') ||
    ch === '_'
  );
}

function matchRustLiteralStart(line: string, idx: number, state: RustScanState): number | null {
  if (line.charAt(idx) === '"') {
    state.inString = true;
    return idx + 1;
  }
  if (idx > 0 && isAsciiIdentChar(line.charAt(idx - 1))) {
    return null;
  }
  const rest = line.slice(idx);
  const rawMatch = RUST_RAW_STR_RE.exec(rest);
  if (rawMatch) {
    state.rawHashes = pickAt(rawMatch, 1).length;
    return idx + pickAt(rawMatch, 0).length;
  }
  const charMatch = RUST_CHAR_LIT_RE.exec(rest);
  return charMatch ? idx + pickAt(charMatch, 0).length : null;
}

function enterRustInnerCfgTest(state: RustScanState): void {
  if (state.scopeHasCode[state.scopeHasCode.length - 1]) return;
  if (state.fileBraceDepth === 0) {
    state.cfgMode = 'file';
    return;
  }
  state.cfgMode = 'inner_block';
  state.targetBraceDepth = state.fileBraceDepth - 1;
  state.pendingLines.push(...state.attrLines);
}

function finalizeRustAttr(state: RustScanState): void {
  const body = state.attrBuf.join('').trim();
  state.attrBuf.length = 0;
  const cfgInner = unwrapRustCall(body, RUST_CFG_CALL_RE);
  if (cfgInner !== null && isRustCfgTestExpr(cfgInner)) {
    if (state.attrIsInner) {
      enterRustInnerCfgTest(state);
    } else {
      state.cfgMode = 'pending';
      state.bracketDepth = 0;
      state.pendingLines.push(...state.attrLines);
    }
  }
  state.attrLines.length = 0;
}

function consumeRustAttrChar(ch: string, state: RustScanState): void {
  if (ch === '[') {
    state.attrDepth += 1;
    state.attrBuf.push(ch);
    return;
  }
  if (ch === ']') {
    state.attrDepth -= 1;
    if (state.attrDepth === 0) {
      finalizeRustAttr(state);
      return;
    }
  }
  state.attrBuf.push(ch);
}

function tryStartRustAttr(line: string, idx: number, state: RustScanState): number | null {
  if (state.cfgMode !== 'idle' || state.attrDepth > 0 || line.charAt(idx) !== '#') return null;
  if (line.startsWith('#[', idx)) {
    state.attrDepth = 1;
    state.attrIsInner = false;
    state.justClosedBlock = false;
    return idx + 2;
  }
  if (line.startsWith('#![', idx)) {
    state.attrDepth = 1;
    state.attrIsInner = true;
    state.justClosedBlock = false;
    return idx + 3;
  }
  return null;
}

function dispatchRustChar(ch: string, state: RustScanState): void {
  if (state.cfgMode === 'idle') {
    applyRustIdleChar(ch, state);
  } else if (state.cfgMode === 'pending') {
    applyRustPendingDelim(ch, state);
  } else {
    applyRustBlockDelim(ch, state);
  }
}

function consumeRustCodeToken(line: string, idx: number, state: RustScanState): number {
  const pair = line.slice(idx, idx + 2);
  if (pair === '//') return line.length;
  if (pair === '/*') {
    state.blockCommentDepth = 1;
    return idx + 2;
  }
  const attrStart = tryStartRustAttr(line, idx, state);
  if (attrStart !== null) return attrStart;
  const litEnd = matchRustLiteralStart(line, idx, state);
  if (litEnd !== null) {
    if (state.attrDepth > 0) {
      state.attrBuf.push('""');
    } else if (state.cfgMode === 'idle') {
      markRustProdToken(state);
    }
    return litEnd;
  }
  if (state.attrDepth > 0) {
    consumeRustAttrChar(line.charAt(idx), state);
  } else {
    dispatchRustChar(line.charAt(idx), state);
  }
  return idx + 1;
}

function scanRustLineTokens(line: string, state: RustScanState): void {
  let idx = 0;
  while (idx < line.length && state.cfgMode !== 'file') {
    if (state.blockCommentDepth > 0) {
      idx = consumeRustBlockComment(line, idx, state);
    } else if (state.rawHashes !== null) {
      idx = consumeRustRawString(line, idx, state.rawHashes, state);
    } else if (state.inString) {
      idx = consumeRustQuoted(line, idx, state);
    } else {
      idx = consumeRustCodeToken(line, idx, state);
    }
  }
}

/** Returns 0-based line indices inside inline Rust `#[cfg(test)]` items (or full file for top-level `#![cfg(test)]`). */
export function collectRustCfgTestLineIndices(lines: readonly string[]): Set<number> {
  const state: RustScanState = {
    blockCommentDepth: 0,
    inString: false,
    rawHashes: null,
    cfgMode: 'idle',
    fileBraceDepth: 0,
    targetBraceDepth: 0,
    bracketDepth: 0,
    attrDepth: 0,
    attrIsInner: false,
    justClosedBlock: false,
    scopeHasCode: [false],
    attrBuf: [],
    attrLines: [],
    pendingLines: [],
    testLines: new Set<number>(),
    lineHasProd: false,
    lineClosedCfg: false,
  };
  for (const [i, line] of lines.entries()) {
    state.lineHasProd = false;
    state.lineClosedCfg = false;
    scanRustLineTokens(line, state);
    if (state.cfgMode === 'file') {
      return new Set(lines.keys());
    }
    if (state.attrDepth > 0) {
      state.attrBuf.push('\n');
      if (!state.lineHasProd) state.attrLines.push(i);
      continue;
    }
    if (state.lineHasProd) continue;
    if (state.cfgMode !== 'idle') {
      state.pendingLines.push(i);
    } else if (state.lineClosedCfg) {
      state.testLines.add(i);
    }
  }
  return state.testLines;
}

function hasNearbyRustSafetyComment(lines: readonly string[], idx: number): boolean {
  const start = Math.max(0, idx - 2);
  for (let j = start; j <= idx; j += 1) {
    if (pickAt(lines, j).includes('// SAFETY:')) {
      return true;
    }
  }
  return false;
}

function checkPolyglotSec03Line(
  relPath: string,
  lines: readonly string[],
  idx: number
): SecurityFinding | null {
  const line = pickAt(lines, idx);
  for (const rule of POLYGLOT_SEC03_RULES) {
    if (rule.exts.some((ext) => relPath.endsWith(ext)) && rule.pattern.test(line)) {
      return {
        rule_id: 'SEC-03',
        severity: rule.severity,
        stig_owasp_ref: APSC_DV_002510_REF,
        file: relPath,
        line: idx + 1,
        message: rule.message,
        remediation: rule.remediation,
      };
    }
  }
  if (relPath.endsWith('.rs') && /\bunsafe\s*\{/.test(line) && !hasNearbyRustSafetyComment(lines, idx)) {
    return {
      rule_id: 'SEC-03',
      severity: 'HIGH',
      stig_owasp_ref: APSC_DV_002510_REF,
      file: relPath,
      line: idx + 1,
      message: 'Bloque unsafe { ... } en Rust sin comentario de invariante // SAFETY: documentado.',
      remediation: 'Eliminar el bloque unsafe o justificar explícitamente el invariante de memoria con // SAFETY: justo encima.',
    };
  }
  return null;
}

function isSingleLineComment(trimmed: string, isRust: boolean): boolean {
  return trimmed.startsWith('//') || (!isRust && trimmed.startsWith('#'));
}

export function checkSec03CommandAndDeserialization(relPath: string, lines: string[]): SecurityFinding[] {
  if (relPath.endsWith('.example') || isTestFilePath(relPath) || isAuditorSelfDefinition(relPath)) {
    return [];
  }
  if (!SEC03_EXTS.some((ext) => relPath.endsWith(ext))) {
    return [];
  }
  const isPhp = relPath.endsWith('.php');
  const isRust = relPath.endsWith('.rs');
  const isPolyglot = ['.java', '.kt', '.go', '.rs', '.cs', '.dart', '.tf', '.tofu'].some((ext) =>
    relPath.endsWith(ext)
  );
  const rustTestLines = isRust ? collectRustCfgTestLineIndices(lines) : null;
  const findings: SecurityFinding[] = [];

  for (const [i, line] of lines.entries()) {
    if (rustTestLines?.has(i)) continue;
    if (isSingleLineComment(line.trim(), isRust)) continue;

    let finding: SecurityFinding | null;
    if (isPhp) {
      finding = checkPhpCommandAndDeserialization(line, relPath, i + 1);
    } else if (isPolyglot) {
      finding = checkPolyglotSec03Line(relPath, lines, i);
    } else {
      finding =
        checkGenericCommandAndDeserialization(line, relPath, i + 1) ??
        checkPythonAiAgentSec03Line(relPath, lines, i);
    }

    if (finding) {
      findings.push(finding);
    }
  }

  return findings;
}

const SEC_04_REF = 'APSC-DV-002390 / 002550 / Patrón 4';

function checkPhpXxe(line: string, relPath: string, lineNum: number): SecurityFinding | null {
  const hasXmlCall = line.includes('loadXML(') || line.includes('simplexml_load_string(');
  if (!hasXmlCall) return null;

  if (line.includes('LIBXML_NOENT') || line.includes('LIBXML_DTDLOAD')) {
    return {
      rule_id: 'SEC-04',
      severity: 'CRITICAL',
      stig_owasp_ref: SEC_04_REF,
      file: relPath,
      line: lineNum,
      message:
        'Parser XML en PHP habilita sustitución o carga de DTD (LIBXML_NOENT / LIBXML_DTDLOAD), permitiendo ataques XXE incluso con LIBXML_NONET.',
      remediation:
        'Eliminar LIBXML_NOENT y LIBXML_DTDLOAD; usar exclusivamente LIBXML_NONET (sin expandir entidades externas) o validar con XSD seguro.',
    };
  }

  if (!line.includes('LIBXML_NONET')) {
    return {
      rule_id: 'SEC-04',
      severity: 'HIGH',
      stig_owasp_ref: SEC_04_REF,
      file: relPath,
      line: lineNum,
      message: 'Parser XML en PHP detectado sin bandera LIBXML_NONET (vulnerabilidad XXE).',
      remediation:
        'Especificar LIBXML_NONET (nunca LIBXML_NOENT ni LIBXML_DTDLOAD) en la llamada a loadXML o simplexml_load_string.',
    };
  }
  return null;
}

function checkPyXxe(fileContent: string, relPath: string, lineNum: number): SecurityFinding | null {
  const hasDefused = fileContent.includes('defusedxml');
  const hasResolveEntitiesFalse = fileContent.includes('resolve_entities=False');

  if (!hasDefused && !hasResolveEntitiesFalse) {
    return {
      rule_id: 'SEC-04',
      severity: 'HIGH',
      stig_owasp_ref: SEC_04_REF,
      file: relPath,
      line: lineNum,
      message: 'Parser XML estándar detectado sin protección contra XXE (resolve_entities=False o defusedxml).',
      remediation: 'Utilizar defusedxml.ElementTree o configurar parser con resolve_entities=False.',
    };
  }
  return null;
}

const POLYGLOT_SEC04_PATTERNS: ReadonlyArray<{
  readonly matchPath: (relPath: string) => boolean;
  readonly pattern: RegExp;
  readonly severity: 'CRITICAL' | 'HIGH';
  readonly message: string;
  readonly remediation: string;
}> = [
  {
    matchPath: (p) => p.endsWith('.java') || p.endsWith('.kt'),
    pattern: /MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"\s*\)/i,
    severity: 'HIGH',
    message: 'Algoritmo criptográfico roto (MD5/SHA-1) detectado en MessageDigest.getInstance.',
    remediation: 'Migrar a SHA-256 / SHA-384 / Argon2id conforme a FIPS/DISA STIG.',
  },
  {
    matchPath: (p) => p.endsWith('.go'),
    pattern: /"crypto\/(?:md5|sha1)"|\bInsecureSkipVerify\s*:\s*true\b/,
    severity: 'CRITICAL',
    message: 'Criptografía débil (crypto/md5|sha1) o desactivación de verificación TLS (InsecureSkipVerify: true) en Go.',
    remediation: 'Usar crypto/sha256 y mantener InsecureSkipVerify: false con CA verificada.',
  },
  {
    matchPath: (p) => p.endsWith('.dart'),
    pattern: /\bbadCertificateCallback\s*=[^;\r\n]{0,120}=>\s*true\b/,
    severity: 'CRITICAL',
    message: 'Bypass de verificación TLS (badCertificateCallback => true) detectado en Flutter/Dart.',
    remediation: 'Eliminar badCertificateCallback => true y validar certificados con SecurityContext / certificate pinning.',
  },
  {
    matchPath: (p) => path.basename(p) === 'Cargo.toml',
    pattern: /^\s*(?:md-5|sha-1|des|ecb)\s*=/,
    severity: 'HIGH',
    message: 'Crate criptográfico obsoleto/roto (md-5 / sha-1 / des / ecb) declarado en Cargo.toml.',
    remediation: 'Reemplazar por sha2 / aes-gcm / argon2 auditados con cargo-deny.',
  },
];

function checkPolyglotSec04(relPath: string, lines: readonly string[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const fullText = lines.join('\n');
  if (
    (relPath.endsWith('.java') || relPath.endsWith('.kt')) &&
    fullText.includes('DocumentBuilderFactory.newInstance()') &&
    !fullText.includes('disallow-doctype-decl')
  ) {
    findings.push({
      rule_id: 'SEC-04',
      severity: 'HIGH',
      stig_owasp_ref: SEC_04_REF,
      file: relPath,
      line: Math.max(1, lines.findIndex((l) => l.includes('DocumentBuilderFactory.newInstance()')) + 1),
      message: 'DocumentBuilderFactory.newInstance() en Java sin disallow-doctype-decl habilitado (XXE).',
      remediation: 'Configurar setFeature("http://apache.org/xml/features/disallow-doctype-decl", true).',
    });
  }
  for (const [i, line] of lines.entries()) {
    if (line.trim().startsWith('//') || line.trim().startsWith('#')) continue;
    for (const rule of POLYGLOT_SEC04_PATTERNS) {
      if (rule.matchPath(relPath) && rule.pattern.test(line)) {
        findings.push({
          rule_id: 'SEC-04',
          severity: rule.severity,
          stig_owasp_ref: SEC_04_REF,
          file: relPath,
          line: i + 1,
          message: rule.message,
          remediation: rule.remediation,
        });
      }
    }
  }
  return findings;
}

export function checkSec04Xxe(relPath: string, lines: string[]): SecurityFinding[] {
  if (isTestFilePath(relPath) || isAuditorSelfDefinition(relPath)) return [];
  const isPy = relPath.endsWith('.py');
  const isPhp = relPath.endsWith('.php');
  if (!isPy && !isPhp) {
    return checkPolyglotSec04(relPath, lines);
  }
  const findings: SecurityFinding[] = [];

  for (const [i, line] of lines.entries()) {
    if (isPhp) {
      const phpXxe = checkPhpXxe(line, relPath, i + 1);
      if (phpXxe) {
        findings.push(phpXxe);
        break;
      }
    } else if (line.includes('from xml.etree') || line.includes('import xml.etree') || line.includes('etree.fromstring')) {
      const pyFinding = checkPyXxe(lines.join('\n'), relPath, i + 1);
      if (pyFinding) {
        findings.push(pyFinding);
        break;
      }
    }
  }

  return findings;
}

const SEC05_EXTS = ['.py', '.ts', '.php'] as const;
const SEC05_INPUT_DIR_RE = /(?:^|[/\\])(?:routes?|routers?|endpoints?|api|schemas?|dto|controllers?)[/\\]/i;
const SEC05_VALIDATOR_TOKENS = [
  'validator',
  'field_validator',
  'z.string()',
  'Assert\\',
  'Validation',
] as const;
const SEC05_NFKC_TOKENS = ['NFKC', 'FORM_KC', 'normalize'] as const;

function isSec05EligiblePath(relPath: string): boolean {
  if (isTestFilePath(relPath) || isAuditorSelfDefinition(relPath)) return false;
  return SEC05_EXTS.some((ext) => relPath.endsWith(ext)) && SEC05_INPUT_DIR_RE.test(relPath);
}

function hasSec05StringValidator(content: string): boolean {
  const hasType = content.includes('str') || content.includes('string');
  return hasType && SEC05_VALIDATOR_TOKENS.some((tok) => content.includes(tok));
}

export function checkSec05UnicodeNfkc(relPath: string, lines: string[]): SecurityFinding[] {
  if (!isSec05EligiblePath(relPath)) return [];

  const content = lines.join('\n');
  if (!hasSec05StringValidator(content)) return [];
  if (SEC05_NFKC_TOKENS.some((tok) => content.includes(tok))) return [];
  return [
    {
      rule_id: 'SEC-05',
      severity: 'MEDIUM',
      stig_owasp_ref: 'APSC-DV-002520 / Patrón 5',
      file: relPath,
      line: 1,
      message: 'Validadores de entrada de texto sin normalización canónica Unicode NFKC.',
      remediation:
        'Aplicar unicodedata.normalize("NFKC", valor) o Normalizer::normalize($str, Normalizer::FORM_KC) en validadores para mitigar homoglyph bypass.',
    },
  ];
}

const SEC06_PROTO_PATTERNS: readonly RegExp[] = [
  /\.__proto__\s*=(?!=)/,
  /\[['"]__proto__['"]\]\s*=(?!=)/,
  /constructor\s*\.\s*prototype\b[^=\n]*=(?!=)/,
  /Object\s*\.\s*prototype\b[^=\n]*=(?!=)/,
];

const SEC06_BYPASS_TRUST_RE = /\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(/g;
const SEC06_SANITIZER_RE = /\b(?:escapeHtml|DOMPurify|(?!sanitizer)sanitize\w*)\b/;
const SEC06_HTML_SINK_MARKERS = ['v-html', '{@html', 'innerHTML', 'dangerouslySetInnerHTML'] as const;
const SEC06_TARGET_EXTS = new Set([
  '.vue',
  '.svelte',
  '.tsx',
  '.jsx',
  '.ts',
  '.mts',
  '.cts',
  '.js',
  '.mjs',
  '.cjs',
  '.html',
]);
const SEC06_BYPASS_LOOKAHEAD = 8;

interface TplFrame {
  depth: number;
  readonly parent: TplFrame | null;
}

interface BypassScanState {
  idx: number;
  parenDepth: number;
  tplFrame: TplFrame | null;
  out: string;
}

function skipJsQuotedLiteral(text: string, startIdx: number): number {
  const quote = text.charAt(startIdx);
  let idx = startIdx + 1;
  while (idx < text.length && text.charAt(idx) !== quote) {
    idx += text.charAt(idx) === '\\' ? 2 : 1;
  }
  return Math.min(idx + 1, text.length);
}

function skipJsComment(text: string, idx: number): number {
  if (text.startsWith('//', idx)) {
    const nl = text.indexOf('\n', idx + 2);
    return nl < 0 ? text.length : nl;
  }
  if (text.startsWith('/*', idx)) {
    const end = text.indexOf('*/', idx + 2);
    return end < 0 ? text.length : end + 2;
  }
  return -1;
}

function skipTemplateText(
  text: string,
  startIdx: number
): { readonly nextIdx: number; readonly enteredExpr: boolean } {
  let idx = startIdx;
  while (idx < text.length) {
    const ch = text.charAt(idx);
    if (ch === '\\') {
      idx += 2;
    } else if (ch === '`') {
      return { nextIdx: idx + 1, enteredExpr: false };
    } else if (text.startsWith('${', idx)) {
      return { nextIdx: idx + 2, enteredExpr: true };
    } else {
      idx += 1;
    }
  }
  return { nextIdx: text.length, enteredExpr: false };
}

function advanceTemplateExpr(text: string, state: BypassScanState, startIdx: number): void {
  const tpl = skipTemplateText(text, startIdx);
  state.idx = tpl.nextIdx;
  if (tpl.enteredExpr) {
    state.tplFrame = { depth: 0, parent: state.tplFrame };
  }
  state.out += ' ';
}

function stepBypassDelim(text: string, state: BypassScanState, ch: string): boolean {
  if (state.tplFrame !== null && ch === '{') {
    state.tplFrame.depth += 1;
  } else if (state.tplFrame !== null && ch === '}') {
    if (state.tplFrame.depth === 0) {
      state.tplFrame = state.tplFrame.parent;
      advanceTemplateExpr(text, state, state.idx + 1);
      return true;
    }
    state.tplFrame.depth -= 1;
  } else if (ch === '(') {
    state.parenDepth += 1;
  } else if (ch === ')') {
    state.parenDepth -= 1;
    if (state.parenDepth === 0) return false;
  }
  state.out += ch;
  state.idx += 1;
  return true;
}

function stepBypassScan(text: string, state: BypassScanState): boolean {
  const ch = text.charAt(state.idx);
  if (ch === '\'' || ch === '"') {
    state.idx = skipJsQuotedLiteral(text, state.idx);
    state.out += ' ';
    return true;
  }
  if (ch === '`') {
    advanceTemplateExpr(text, state, state.idx + 1);
    return true;
  }
  const afterComment = skipJsComment(text, state.idx);
  if (afterComment >= 0) {
    state.idx = afterComment;
    state.out += ' ';
    return true;
  }
  return stepBypassDelim(text, state, ch);
}

function extractBypassCallArgs(text: string, openIdx: number): string {
  const state: BypassScanState = { idx: openIdx + 1, parenDepth: 1, tplFrame: null, out: '' };
  while (state.idx < text.length && stepBypassScan(text, state)) {
    // scan continues until matching ')' or end of bounded lookahead
  }
  return state.out;
}

function stripDelimitedSpan(text: string, openTok: string, closeTok: string): string {
  let out = '';
  let cursor = 0;
  while (cursor < text.length) {
    const start = text.indexOf(openTok, cursor);
    if (start < 0) return out + text.slice(cursor);
    out += text.slice(cursor, start) + ' ';
    const end = text.indexOf(closeTok, start + openTok.length);
    if (end < 0) return out;
    cursor = end + closeTok.length;
  }
  return out;
}

function stripJsInlineComments(line: string): string {
  if (!line.includes('//') && !line.includes('/*')) return line;
  let out = '';
  let idx = 0;
  while (idx < line.length) {
    const ch = line.charAt(idx);
    if (ch === '\'' || ch === '"' || ch === '`') {
      const nextIdx = skipJsQuotedLiteral(line, idx);
      out += line.slice(idx, nextIdx);
      idx = nextIdx;
    } else {
      const afterComment = skipJsComment(line, idx);
      if (afterComment >= 0) {
        out += ' ';
        idx = afterComment;
      } else {
        out += ch;
        idx += 1;
      }
    }
  }
  return out;
}

function stripSec06Comments(line: string, isMarkup: boolean): string {
  let cleaned = isMarkup ? line : stripJsInlineComments(line);
  if (cleaned.includes('<!--')) {
    cleaned = stripDelimitedSpan(cleaned, '<!--', '-->');
  }
  if (cleaned.includes('{/*')) {
    cleaned = stripDelimitedSpan(cleaned, '{/*', '*/}');
  }
  return cleaned;
}

function areBypassTrustCallsSanitized(
  windowText: string,
  matches: readonly RegExpExecArray[]
): boolean {
  return matches.every((match) => {
    const openIdx = match.index + pickAt(match, 0).length - 1;
    const argsCode = extractBypassCallArgs(windowText, openIdx);
    return SEC06_SANITIZER_RE.test(argsCode);
  });
}

function isRawHtmlSinkUnsanitized(
  lines: readonly string[],
  lineIdx: number,
  isHtmlFile: boolean
): boolean {
  const rawLine = pickAt(lines, lineIdx);
  const isMarkup = isHtmlFile || rawLine.trimStart().startsWith('<');
  const cleaned = stripSec06Comments(rawLine, isMarkup);
  const bypassMatches = Array.from(cleaned.matchAll(SEC06_BYPASS_TRUST_RE));
  if (bypassMatches.length > 0) {
    const windowText = [cleaned, ...lines.slice(lineIdx + 1, lineIdx + SEC06_BYPASS_LOOKAHEAD)].join('\n');
    if (!areBypassTrustCallsSanitized(windowText, bypassMatches)) {
      return true;
    }
  }
  return SEC06_HTML_SINK_MARKERS.some((m) => cleaned.includes(m)) && !SEC06_SANITIZER_RE.test(cleaned);
}

function checkSec06Line(
  relPath: string,
  lines: readonly string[],
  lineIdx: number,
  isHtmlFile: boolean
): SecurityFinding | null {
  const line = pickAt(lines, lineIdx);
  const lineNum = lineIdx + 1;
  if (isRawHtmlSinkUnsanitized(lines, lineIdx, isHtmlFile)) {
    return {
      rule_id: 'SEC-06',
      severity: 'HIGH',
      stig_owasp_ref: 'APSC-DV-002490 / Patrón 6',
      file: relPath,
      line: lineNum,
      message:
        'Inyección de HTML dinámico (v-html / {@html} / innerHTML / dangerouslySetInnerHTML / bypassSecurityTrust*) sin desinfección explícita.',
      remediation:
        'Sanitizar siempre con DOMPurify.sanitize(...) o escapar con escapeHtml(...) antes de renderizar.',
    };
  }
  if (SEC06_PROTO_PATTERNS.some((re) => re.test(line))) {
    return {
      rule_id: 'SEC-06',
      severity: 'HIGH',
      stig_owasp_ref: 'APSC-DV-002490 / Patrón 6',
      file: relPath,
      line: lineNum,
      message: 'Mutación directa de prototipo (__proto__ / constructor.prototype / Object.prototype) detectada (Prototype Pollution).',
      remediation: 'Usar diccionarios con Object.create(null) o Map y rechazar claves __proto__/constructor/prototype.',
    };
  }
  return null;
}

export function checkSec06XssPrototypePollution(relPath: string, lines: string[]): SecurityFinding[] {
  if (relPath.endsWith('.example') || isTestFilePath(relPath) || isAuditorSelfDefinition(relPath)) {
    return [];
  }
  const dotIdx = relPath.lastIndexOf('.');
  if (dotIdx < 0 || !SEC06_TARGET_EXTS.has(relPath.slice(dotIdx))) {
    return [];
  }
  const isHtmlFile = relPath.endsWith('.html');
  const findings: SecurityFinding[] = [];
  for (const [i, line] of lines.entries()) {
    const trimmed = line.trimStart();
    if (
      trimmed.startsWith('//') ||
      trimmed.startsWith('/*') ||
      trimmed.startsWith('*') ||
      trimmed.startsWith('<!--') ||
      trimmed.startsWith('#')
    ) {
      continue;
    }
    const hit = checkSec06Line(relPath, lines, i, isHtmlFile);
    if (hit !== null) {
      findings.push(hit);
    }
  }
  return findings;
}

const SEC07_FASTAPI_SCAN_WINDOW = 30;
const SEC07_LITERAL_NONE_RE = /^None\b/;
const SEC07_FALSE_GUARDED_NONE_RE = /^None\s+if\s+(?:False|0)\b/;
const SEC07_TAUTOLOGICAL_IF_TRUE_RE = /\bif\s+(?:True|1)\s+else\b/;
const SEC07_TRAILING_ELSE_NONE_RE = /\belse\s+None$/;

const SEC07_OPENAPI_KWARG_RE = /\bopenapi_url\s*=\s*([^\n#]+)/g;

function stripSec07TrailingDelims(rawExpr: string): string {
  let end = rawExpr.length;
  while (end > 0 && ',) \t\r'.includes(rawExpr.charAt(end - 1))) {
    end -= 1;
  }
  const trimmed = rawExpr.slice(0, end).trimStart();
  return trimmed.startsWith('(') ? trimmed.slice(1).trimStart() : trimmed;
}

function isSafeSec07DocsExpr(rawExpr: string): boolean {
  const expr = stripSec07TrailingDelims(rawExpr);
  if (SEC07_LITERAL_NONE_RE.test(expr)) {
    return !SEC07_FALSE_GUARDED_NONE_RE.test(expr);
  }
  return (
    expr.includes(' if ') &&
    SEC07_TRAILING_ELSE_NONE_RE.test(expr) &&
    !SEC07_TAUTOLOGICAL_IF_TRUE_RE.test(expr)
  );
}

function hasSafeFastApiDocsControl(lines: readonly string[], startIndex: number): boolean {
  const slice = lines
    .slice(startIndex, startIndex + SEC07_FASTAPI_SCAN_WINDOW)
    .filter((ln) => !ln.trimStart().startsWith('#'))
    .join('\n');
  SEC07_OPENAPI_KWARG_RE.lastIndex = 0;
  let match = SEC07_OPENAPI_KWARG_RE.exec(slice);
  while (match !== null) {
    if (isSafeSec07DocsExpr(pickAt(match, 1))) {
      return true;
    }
    match = SEC07_OPENAPI_KWARG_RE.exec(slice);
  }
  return false;
}

const SEC07_FLASK_MARKER_RE = /\b(?:from\s+flask\b|import\s+flask\b|Flask\s*\()/;
const SEC07_FLASK_DEBUG_RUN_RE = /\.\s*run\s*\([^#\n]*\bdebug\s*=\s*True\b/;
const SEC07_FLASK_DEBUG_PROP_RE = /\.\s*debug\s*=\s*True\b/;
const SEC07_FLASK_CONFIG_DEBUG_RE = /\.config\[['"]DEBUG['"]\]\s*=\s*True\b/;
const SEC07_LANGGRAPH_MARKER_RE = /\bStateGraph\b/;
const SEC07_LANGGRAPH_EXEC_RE = /\.\s*(?:a?invoke|a?stream)\s*\(/;
const SEC07_LANGGRAPH_CONFIG_VAR_RE = /\bconfig\s*=\s*([A-Za-z_]\w*)\b/;

function joinSec07CallSnippet(lines: readonly string[], startIndex: number): string {
  const parts: string[] = [];
  const limit = Math.min(lines.length, startIndex + 10);
  let depth = 0;
  let sawOpen = false;
  for (let j = startIndex; j < limit; j += 1) {
    const ln = pickAt(lines, j);
    if (ln.trimStart().startsWith('#')) continue;
    parts.push(ln);
    for (const ch of ln) {
      if (ch === '(') {
        depth += 1;
        sawOpen = true;
      } else if (ch === ')' && sawOpen) {
        depth -= 1;
      }
    }
    if (sawOpen && depth <= 0) break;
  }
  return parts.join('\n');
}

function hasFlaskDebugViolation(line: string, hasFlaskMarker: boolean): boolean {
  if (!hasFlaskMarker || line.trimStart().startsWith('#')) return false;
  if (/\belse\s+False\b/.test(line) && !SEC07_TAUTOLOGICAL_IF_TRUE_RE.test(line)) return false;
  return (
    SEC07_FLASK_DEBUG_RUN_RE.test(line) ||
    SEC07_FLASK_DEBUG_PROP_RE.test(line) ||
    SEC07_FLASK_CONFIG_DEBUG_RE.test(line)
  );
}

function hasLangGraphRecursionGuard(
  lines: readonly string[],
  startIndex: number,
  fileDefinesRecursionLimit: boolean
): boolean {
  const snippet = joinSec07CallSnippet(lines, startIndex);
  if (snippet.includes('recursion_limit')) return true;
  if (fileDefinesRecursionLimit && SEC07_LANGGRAPH_CONFIG_VAR_RE.test(snippet)) {
    return true;
  }
  return false;
}

const SPRING_NON_PROD_PROFILES = new Set(['application-test', 'application-local', 'application-dev']);
const SPRING_DANGEROUS_ACTUATOR_RE = /(?:^|[\s,'"*[])(?:\*|env|heapdump)(?:$|[\s,'"*\]])/i;
const GO_LISTEN_AND_SERVE_RE = /\bhttp\.ListenAndServe(?:TLS)?\s*\(/;

function isProdSpringConfigPath(normPath: string): boolean {
  const base = normPath.slice(normPath.lastIndexOf('/') + 1).toLowerCase();
  const dotIdx = base.lastIndexOf('.');
  if (dotIdx <= 0) return false;
  const stem = base.slice(0, dotIdx);
  const ext = base.slice(dotIdx);
  if (ext !== '.yml' && ext !== '.yaml' && ext !== '.properties') return false;
  if (stem !== 'application' && !stem.startsWith('application-')) return false;
  return !SPRING_NON_PROD_PROFILES.has(stem);
}

function buildSpringActuatorFinding(relPath: string, lineNo: number): SecurityFinding {
  return {
    rule_id: 'SEC-07',
    severity: 'HIGH',
    stig_owasp_ref: 'OWASP API8:2023 / OWASP ASVS 5.0 / Spring Boot Actuator Exposure',
    file: relPath,
    line: lineNo,
    message:
      'Spring Boot Actuator expone endpoints peligrosos (*, env o heapdump) en management.endpoints.web.exposure.include.',
    remediation:
      'Restringir management.endpoints.web.exposure.include=health,info,prometheus y proteger Actuator en un puerto interno autenticado.',
  };
}

function checkSpringPropsActuator(relPath: string, lines: readonly string[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  for (const [i, line] of lines.entries()) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim();
    if (key === 'management.endpoints.web.exposure.include' && SPRING_DANGEROUS_ACTUATOR_RE.test(val)) {
      findings.push(buildSpringActuatorFinding(relPath, i + 1));
    }
  }
  return findings;
}

function collectYamlIndentedBlock(lines: readonly string[], startIdx: number, baseIndent: number): string {
  const collected: string[] = [];
  for (let j = startIdx + 1; j < lines.length; j += 1) {
    const ln = pickAt(lines, j);
    const t = ln.trim();
    if (!t || t.startsWith('#')) continue;
    const ind = ln.length - ln.trimStart().length;
    if (ind <= baseIndent && !t.startsWith('-')) break;
    collected.push(t);
  }
  return collected.join(' ');
}

function checkSpringYamlActuator(relPath: string, lines: readonly string[]): SecurityFinding[] {
  const fullText = lines.join('\n');
  if (!fullText.includes('management:') || !fullText.includes('exposure:')) {
    return [];
  }
  const findings: SecurityFinding[] = [];
  for (const [i, line] of lines.entries()) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || !trimmed.startsWith('include')) continue;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx === -1 || trimmed.slice(0, colonIdx).trim() !== 'include') continue;
    const val = trimmed.slice(colonIdx + 1).trim();
    const baseIndent = line.length - line.trimStart().length;
    const preview = val.length > 0 ? val : collectYamlIndentedBlock(lines, i, baseIndent);
    if (SPRING_DANGEROUS_ACTUATOR_RE.test(preview)) {
      findings.push(buildSpringActuatorFinding(relPath, i + 1));
    }
  }
  return findings;
}

function checkSec07SpringActuator(relPath: string, lines: readonly string[]): SecurityFinding[] {
  const norm = relPath.replace(/\\/g, '/');
  if (!isProdSpringConfigPath(norm)) {
    return [];
  }
  return norm.toLowerCase().endsWith('.properties')
    ? checkSpringPropsActuator(relPath, lines)
    : checkSpringYamlActuator(relPath, lines);
}

function checkSec07GoSlowloris(relPath: string, lines: readonly string[]): SecurityFinding[] {
  if (!relPath.toLowerCase().endsWith('.go')) return [];
  const findings: SecurityFinding[] = [];
  for (const [i, line] of lines.entries()) {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('//') || trimmed.startsWith('/*') || line.includes('sec-07-ok')) {
      continue;
    }
    if (GO_LISTEN_AND_SERVE_RE.test(line)) {
      findings.push({
        rule_id: 'SEC-07',
        severity: 'HIGH',
        stig_owasp_ref: 'CWE-400 / OWASP ASVS 5.0 / Go Slowloris ReadHeaderTimeout',
        file: relPath,
        line: i + 1,
        message:
          'Servidor Go invoca http.ListenAndServe / ListenAndServeTLS directamente sin ReadHeaderTimeout (vulnerable a Slowloris DoS).',
        remediation:
          'Instanciar &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second} y llamar srv.ListenAndServe().',
      });
    }
  }
  return findings;
}

export function checkSec07SwaggerInProd(relPath: string, lines: string[]): SecurityFinding[] {
  if (isTestFilePath(relPath) || isAuditorSelfDefinition(relPath) || relPath.endsWith('.example')) {
    return [];
  }
  if (!relPath.endsWith('.py')) {
    return [...checkSec07SpringActuator(relPath, lines), ...checkSec07GoSlowloris(relPath, lines)];
  }
  const findings: SecurityFinding[] = [];
  const fullText = lines.join('\n');
  const hasFlaskMarker = SEC07_FLASK_MARKER_RE.test(fullText);
  const hasStateGraph = SEC07_LANGGRAPH_MARKER_RE.test(fullText);
  const fileDefinesRecursionLimit = fullText.includes('recursion_limit');

  for (const [i, line] of lines.entries()) {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('#')) continue;
    if (line.includes('FastAPI(') && !hasSafeFastApiDocsControl(lines, i)) {
      findings.push({
        rule_id: 'SEC-07',
        severity: 'MEDIUM',
        stig_owasp_ref: 'OWASP API8:2023 / Patrón 7',
        file: relPath,
        line: i + 1,
        message: 'Instanciación de FastAPI sin control de desactivación de Swagger/OpenAPI (docs_url=None) en producción.',
        remediation:
          'Desactivar docs_url=None y openapi_url=None (o ternario seguro con rama por defecto else None) si el entorno no es desarrollo.',
      });
    }
    if (hasFlaskDebugViolation(line, hasFlaskMarker)) {
      findings.push({
        rule_id: 'SEC-07',
        severity: 'HIGH',
        stig_owasp_ref: 'OWASP API8:2023 / CWE-489',
        file: relPath,
        line: i + 1,
        message: 'Modo debug=True de Flask habilitado incondicionalmente (expone el debugger interactivo Werkzeug en producción).',
        remediation: 'Desactivar debug=False en producción o usar una variable de entorno segura (debug=os.getenv("FLASK_DEBUG") == "1").',
      });
    }
    if (
      hasStateGraph &&
      SEC07_LANGGRAPH_EXEC_RE.test(line) &&
      !hasLangGraphRecursionGuard(lines, i, fileDefinesRecursionLimit)
    ) {
      findings.push({
        rule_id: 'SEC-07',
        severity: 'HIGH',
        stig_owasp_ref: 'OWASP LLM10:2025 / Unbounded Consumption',
        file: relPath,
        line: i + 1,
        message: 'Invocación de grafo LangGraph (.invoke/.stream) sin recursion_limit configurado (riesgo bloqueante de bucle infinito).',
        remediation: 'Pasar explícitamente config={"recursion_limit": 25} (o límite acotado) en cada llamada .invoke()/.stream()/.ainvoke()/.astream().',
      });
    }
  }

  return findings;
}

const SEC10_PRIVATE_KEY_MARKERS = [
  'BEGIN PRIVATE KEY',
  'BEGIN RSA PRIVATE KEY',
  'BEGIN OPENSSH PRIVATE KEY',
  'BEGIN EC PRIVATE KEY',
] as const;

const SEC10_TOKEN_RES: readonly RegExp[] = [
  /\b(?:ghp|gho|ghu|ghs|ghr|npm)_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_\w{20,}\b/,
  /\bglpat-[A-Za-z0-9_-]{20,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  /\bAIza[0-9A-Za-z_-]{20,}\b/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b/,
];

const SEC10_ASSIGNED_SECRET_RE =
  /(?:password|passwd|secret_key|api[-_]?key)\s*[:=]\s*["']([a-z0-9!@#$%^&*()_+\-./=]{8,})["']/i;
const SEC10_ENV_KEY_MARKERS = ['PASSWORD', 'PASSWD', 'SECRET', 'API_KEY', 'TOKEN'] as const;
const SEC10_ENV_KEY_RE = /^[A-Z0-9_]{3,80}$/;

function extractUnquotedEnvSecretValue(line: string): string | null {
  const eqIdx = line.indexOf('=');
  if (eqIdx === -1) return null;
  let key = line.slice(0, eqIdx).trim();
  if (key.startsWith('export ')) key = key.slice(7).trim();
  const upperKey = key.toUpperCase();
  if (!SEC10_ENV_KEY_RE.test(upperKey) || !SEC10_ENV_KEY_MARKERS.some((m) => upperKey.includes(m))) {
    return null;
  }
  const rawVal = line.slice(eqIdx + 1).trim();
  const hashIdx = rawVal.indexOf(' #');
  const val = (hashIdx === -1 ? rawVal : rawVal.slice(0, hashIdx)).trim();
  if (val.length < 8 || /[\s"']/.test(val) || val.startsWith('$')) return null;
  return val;
}

const PEM_HEADER_RE = /-----\s*BEGIN\b/i;
const PROMPTFOO_KEY_TYPE = 'type' as const;
const PROMPTFOO_KEY_VALUE = 'value' as const;
const SIMPLE_ASSIGN_PREFIX_RE = /^[A-Za-z_]\w*\s*=$/;

function unquoteSimpleLiteral(raw: string): string | null {
  const s = raw.trim();
  if (s.length < 2) return null;
  const quote = s[0];
  if ((quote !== '"' && quote !== "'") || s.at(-1) !== quote) return null;
  return s.slice(1, -1);
}

function isSafePromptfooPrefix(prefix: string): boolean {
  let p = prefix.trim();
  if (!p || p === '-') return true;
  if (p.startsWith('- ')) p = p.slice(2).trimStart();
  if (p.startsWith('const ') || p.startsWith('let ') || p.startsWith('var ')) {
    p = p.slice(p.indexOf(' ') + 1).trimStart();
  }
  return SIMPLE_ASSIGN_PREFIX_RE.test(p);
}

function isSafePromptfooSuffix(suffix: string): boolean {
  let s = suffix.trim();
  if (s.startsWith(',') || s.startsWith(';')) s = s.slice(1).trimStart();
  return s === '' || s.startsWith('#') || s.startsWith('//');
}

function parsePromptfooKeyValue(
  rawPart: string
): { key: typeof PROMPTFOO_KEY_TYPE | typeof PROMPTFOO_KEY_VALUE; val: string } | null {
  const colonIdx = rawPart.indexOf(':');
  if (colonIdx === -1) return null;
  const key = unquoteSimpleLiteral(rawPart.slice(0, colonIdx));
  const val = unquoteSimpleLiteral(rawPart.slice(colonIdx + 1));
  if (!val || (key !== PROMPTFOO_KEY_TYPE && key !== PROMPTFOO_KEY_VALUE)) return null;
  return { key, val };
}

function isPromptfooNotContains(val: string): boolean {
  return val === 'not-contains' || val === 'not-icontains';
}

function isPromptfooPrivateKeyMarker(val: string): boolean {
  return (SEC10_PRIVATE_KEY_MARKERS as readonly string[]).includes(val);
}

function isInlinePromptfooKeyAssertion(line: string): boolean {
  const openIdx = line.indexOf('{');
  if (openIdx === -1) return false;
  const closeIdx = line.indexOf('}', openIdx + 1);
  if (closeIdx === -1) return false;

  if (
    !isSafePromptfooPrefix(line.slice(0, openIdx)) ||
    !isSafePromptfooSuffix(line.slice(closeIdx + 1))
  ) {
    return false;
  }

  const parts = line.slice(openIdx + 1, closeIdx).split(',');
  if (parts.length !== 2) return false;
  const first = parsePromptfooKeyValue(pickAt(parts, 0));
  const second = parsePromptfooKeyValue(pickAt(parts, 1));
  if (!first || !second) return false;
  return (
    (first.key === PROMPTFOO_KEY_TYPE &&
      second.key === PROMPTFOO_KEY_VALUE &&
      isPromptfooNotContains(first.val) &&
      isPromptfooPrivateKeyMarker(second.val)) ||
    (first.key === PROMPTFOO_KEY_VALUE &&
      second.key === PROMPTFOO_KEY_TYPE &&
      isPromptfooPrivateKeyMarker(first.val) &&
      isPromptfooNotContains(second.val))
  );
}

function parseYamlPromptfooField(
  rawLine: string
): { key: typeof PROMPTFOO_KEY_TYPE | typeof PROMPTFOO_KEY_VALUE; val: string } | null {
  const hashIdx = rawLine.indexOf('#');
  let cleaned = (hashIdx === -1 ? rawLine : rawLine.slice(0, hashIdx)).trim();
  if (cleaned.startsWith('- ')) cleaned = cleaned.slice(2).trimStart();
  const colonIdx = cleaned.indexOf(':');
  if (colonIdx === -1) return null;
  const key = cleaned.slice(0, colonIdx).trim();
  if (key !== PROMPTFOO_KEY_TYPE && key !== PROMPTFOO_KEY_VALUE) return null;
  const rawVal = cleaned.slice(colonIdx + 1).trim();
  const val = unquoteSimpleLiteral(rawVal) ?? rawVal;
  return { key, val };
}

function isBenignPromptfooPrivateKeyAssertion(
  relPath: string,
  lines: string[],
  index: number
): boolean {
  const line = pickAt(lines, index);
  if (PEM_HEADER_RE.test(line)) return false;
  if (isInlinePromptfooKeyAssertion(line)) return true;

  if (!relPath.endsWith('.yml') && !relPath.endsWith('.yaml')) return false;
  const current = parseYamlPromptfooField(line);
  if (!current || current.key !== PROMPTFOO_KEY_VALUE || !isPromptfooPrivateKeyMarker(current.val)) {
    return false;
  }
  const prev = index > 0 ? parseYamlPromptfooField(pickAt(lines, index - 1)) : null;
  const next = index + 1 < lines.length ? parseYamlPromptfooField(pickAt(lines, index + 1)) : null;
  return Boolean(
    (prev && prev.key === PROMPTFOO_KEY_TYPE && isPromptfooNotContains(prev.val)) ||
      (next && next.key === PROMPTFOO_KEY_TYPE && isPromptfooNotContains(next.val))
  );
}

const SEC10_PLACEHOLDER_MARKERS = [
  'placeholder',
  'example',
  'changeme',
  'change_me',
  'tu_token',
  'tu_clave',
  'your_token',
  'your_api_key',
  'your_secret',
  'replace_me',
  'xxxx',
  'dummy-',
  'dummy_',
  'fake-',
  'fake_',
  'mock-',
  'mock_',
  '<example',
  '<redacted',
] as const;

function hasPlaceholderMarker(raw: string): boolean {
  const lower = raw.toLowerCase();
  return SEC10_PLACEHOLDER_MARKERS.some((m) => lower.includes(m));
}

function inspectSec10Line(
  relPath: string,
  lines: string[],
  line: string,
  index: number
): SecurityFinding | null {
  if (
    SEC10_PRIVATE_KEY_MARKERS.some((marker) => line.includes(marker)) &&
    !isBenignPromptfooPrivateKeyAssertion(relPath, lines, index)
  ) {
    return {
      rule_id: 'SEC-10',
      severity: 'CRITICAL',
      stig_owasp_ref: SEC_10_REF,
      file: relPath,
      line: index + 1,
      message: 'Clave criptográfica privada detectada en el código fuente.',
      remediation: 'Eliminar claves privadas del código y delegar en gestores de secretos o Vault.',
    };
  }
  const tokenHit = SEC10_TOKEN_RES.map((re) => re.exec(line)?.[0]).find((m) => m !== undefined);
  if (tokenHit !== undefined && (!isEnvTemplatePath(relPath) || !hasPlaceholderMarker(tokenHit))) {
    return {
      rule_id: 'SEC-10',
      severity: 'CRITICAL',
      stig_owasp_ref: SEC_10_REF,
      file: relPath,
      line: index + 1,
      message: 'Token o clave API hardcodeada detectada en el código fuente.',
      remediation: 'Revocar la credencial de inmediato e inyectarla vía variables de entorno seguras.',
    };
  }
  const assignedSecret =
    SEC10_ASSIGNED_SECRET_RE.exec(line)?.[1] ??
    (path.basename(relPath).startsWith('.env') || isEnvTemplatePath(relPath)
      ? extractUnquotedEnvSecretValue(line)
      : null);
  if (assignedSecret !== null && !hasPlaceholderMarker(assignedSecret)) {
    return {
      rule_id: 'SEC-10',
      severity: 'CRITICAL',
      stig_owasp_ref: SEC_10_REF,
      file: relPath,
      line: index + 1,
      message: 'Contraseña, API key o clave secreta en texto plano asignada directamente en el código.',
      remediation: 'Utilizar variables de entorno o almacén de secretos externo.',
    };
  }
  return null;
}

export function checkSec10Secrets(
  relPath: string,
  lines: string[],
  includeExamples = false
): SecurityFinding[] {
  const skipExample = relPath.endsWith('.example') && !(includeExamples && isEnvTemplatePath(relPath));
  if (
    skipExample ||
    isTestFilePath(relPath) ||
    isAuditorSelfDefinition(relPath) ||
    relPath.endsWith('verificar-secretos.sh')
  ) {
    return [];
  }
  const isRust = relPath.endsWith('.rs');
  const rustTestLines = isRust ? collectRustCfgTestLineIndices(lines) : null;
  const findings: SecurityFinding[] = [];
  for (const [i, line] of lines.entries()) {
    if (rustTestLines?.has(i)) continue;
    if (isSingleLineComment(line.trim(), isRust)) continue;
    const finding = inspectSec10Line(relPath, lines, line, i);
    if (finding) findings.push(finding);
  }
  return findings;
}

