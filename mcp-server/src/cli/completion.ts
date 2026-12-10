// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { pickAt } from '../utils/diagnosticFormatter.js';
import {
  type CliCommandOutput,
  type ResolvedCliLang,
  createMissingFlagErrorFormatter,
  extractValidatedLangFlag,
  hasHelpFlag,
  matchFlagValue,
} from './cliArgHelpers.js';
import {
  CLI_COMMAND_CATALOG,
  type CliFlagSpec,
  type CliSubcommandSpec,
  getCatalogCompletionSubcommands,
  renderSubcommandHelpText,
  resolveCliHelpLang,
} from './commandCatalog.js';

export const SUPPORTED_SHELLS = ['fish', 'bash', 'zsh'] as const;
export type SupportedShell = (typeof SUPPORTED_SHELLS)[number];

const BIN_NAME = 'mcp-qa-11x';
const ERROR_PREFIX = '❌ [completion]';

const SUBCOMMANDS = getCatalogCompletionSubcommands();

export const COMPLETION_HELP_TEXT = renderSubcommandHelpText('completion', 'en');

function escapeShellSingleQuote(text: string): string {
  return text.replaceAll("'", "'\\''");
}

function formatFishSubcommandFlag(subName: string, spec: CliFlagSpec): string {
  const shortPart = spec.short ? ` -s ${spec.short.slice(1)}` : '';
  const desc = escapeShellSingleQuote(spec.desc.en);
  if (spec.values && spec.values.length > 0) {
    return `complete -c ${BIN_NAME} -n '__fish_seen_subcommand_from ${subName}' -l ${spec.long.slice(2)}${shortPart} -x -a '${spec.values.join(' ')}' -d '${desc}'`;
  }
  const argPart = spec.argLabel ? ' -r' : '';
  return `complete -c ${BIN_NAME} -n '__fish_seen_subcommand_from ${subName}' -l ${spec.long.slice(2)}${shortPart}${argPart} -d '${desc}'`;
}

function buildFishCompletion(): string {
  const lines: string[] = [
    `# fish completion for ${BIN_NAME}`,
    `complete -c ${BIN_NAME} -f`,
  ];
  for (const sub of SUBCOMMANDS) {
    lines.push(
      `complete -c ${BIN_NAME} -n '__fish_use_subcommand' -a '${sub.name}' -d '${escapeShellSingleQuote(sub.summary)}'`
    );
  }
  for (const spec of CLI_COMMAND_CATALOG) {
    for (const flag of spec.flags) {
      lines.push(formatFishSubcommandFlag(spec.name, flag));
    }
  }
  lines.push(
    `complete -c ${BIN_NAME} -n '__fish_seen_subcommand_from completion' -a '${SUPPORTED_SHELLS.join(' ')}'`
  );
  return `${lines.join('\n')}\n`;
}

function formatBashSubcommandCase(spec: CliSubcommandSpec): string {
  const names = [spec.name, ...spec.aliases].join('|');
  const flagTokens = Array.from(
    new Set(spec.flags.flatMap((f) => (f.short ? [f.long, f.short] : [f.long])))
  ).join(' ');
  const choiceArms = spec.flags
    .filter((f) => f.values && f.values.length > 0)
    .map((f) => {
      const pat = f.short ? `${f.long}|${f.short}` : f.long;
      return `        ${pat}) COMPREPLY=( $(compgen -W "${f.values!.join(' ')}" -- "\${cur}") ); return 0 ;;`;
    });
  return [
    `    ${names})`,
    ...(choiceArms.length > 0 ? ['      case "${prev}" in', ...choiceArms, '      esac'] : []),
    `      COMPREPLY=( $(compgen -W "${flagTokens}" -- "\${cur}") )`,
    '      return 0',
    '      ;;',
  ].join('\n');
}

function buildBashCompletion(): string {
  const subNames = SUBCOMMANDS.map((s) => s.name).join(' ');
  const subCases = CLI_COMMAND_CATALOG.map(formatBashSubcommandCase).join('\n');

  return [
    `# bash completion for ${BIN_NAME}`,
    '_mcp_qa_11x_completions() {',
    '  local cur prev cmd',
    '  COMPREPLY=()',
    '  cur="${COMP_WORDS[COMP_CWORD]}"',
    '  prev=""',
    '  if [ "${COMP_CWORD}" -gt 0 ]; then',
    '    prev="${COMP_WORDS[COMP_CWORD-1]}"',
    '  fi',
    '  cmd="${COMP_WORDS[1]:-}"',
    '  if [ "${COMP_CWORD}" -eq 1 ]; then',
    `    COMPREPLY=( $(compgen -W "${subNames} --help -h --version -v --stdio --toolset" -- "\${cur}") )`,
    '    return 0',
    '  fi',
    '  if [ "${cmd}" = "completion" ] && [[ "${cur}" != -* ]]; then',
    `    COMPREPLY=( $(compgen -W "${SUPPORTED_SHELLS.join(' ')}" -- "\${cur}") )`,
    '    return 0',
    '  fi',
    '  case "${cmd}" in',
    subCases,
    '  esac',
    '  return 0',
    '}',
    `complete -F _mcp_qa_11x_completions ${BIN_NAME}`,
    '',
  ].join('\n');
}

function escapeZshDesc(text: string): string {
  return escapeShellSingleQuote(text).replaceAll(':', '\\:').replaceAll('[', '\\[').replaceAll(']', '\\]');
}

function formatZshFlagLine(spec: CliFlagSpec): string {
  const desc = escapeZshDesc(spec.desc.en);
  let suffix = '';
  if (spec.values && spec.values.length > 0) {
    suffix = `:${spec.zshMeta ?? 'value'}:(${spec.values.join(' ')})`;
  } else if (spec.argLabel) {
    suffix = ':value:';
  }
  const lines = [`        '${spec.long}[${desc}]${suffix}'`];
  if (spec.short) {
    lines.push(`        '${spec.short}[${desc}]${suffix}'`);
  }
  return lines.join(' \\\n');
}

function formatZshSubcommandCase(spec: CliSubcommandSpec): string {
  const names = [spec.name, ...spec.aliases].join('|');
  const flagLines = spec.flags.map(formatZshFlagLine).join(' \\\n');
  return [`    ${names})`, '      _arguments \\', flagLines, '      ;;'].join('\n');
}

function buildZshCompletion(): string {
  const subLines = SUBCOMMANDS.map(
    (s) => `    '${s.name}:${escapeZshDesc(s.summary)}'`
  );
  const subCases = CLI_COMMAND_CATALOG.map(formatZshSubcommandCase).join('\n');

  return [
    `#compdef ${BIN_NAME}`,
    '_mcp_qa_11x() {',
    '  local -a subcommands',
    '  subcommands=(',
    ...subLines,
    '  )',
    '  if (( CURRENT == 2 )); then',
    "    _describe 'command' subcommands",
    '    return',
    '  fi',
    '  local subcmd="${words[2]}"',
    '  shift words',
    '  (( CURRENT-- ))',
    '  if [[ "${subcmd}" == "completion" ]] && (( CURRENT == 2 )); then',
    '    local -a shells',
    `    shells=(${SUPPORTED_SHELLS.join(' ')})`,
    "    _describe 'shell' shells",
    '    return',
    '  fi',
    '  case "${subcmd}" in',
    subCases,
    '  esac',
    '}',
    `(( $+functions[compdef] )) && compdef _mcp_qa_11x ${BIN_NAME}`,
    '',
  ].join('\n');
}

const COMPLETION_VALUE_FLAGS = new Set(['--shell']);

function assignShellValue(
  current: string | undefined,
  value: string,
  isEn: boolean
): string {
  if (current !== undefined) {
    throw new Error(
      isEn
        ? `Unexpected positional argument in completion: '${value}'.`
        : `Argumento posicional inesperado en completion: '${value}'.`
    );
  }
  return value;
}

function consumeCompletionToken(
  args: readonly string[],
  index: number,
  state: { shell?: string; readonly lang: ResolvedCliLang }
): number {
  const arg = pickAt(args, index);
  const isEn = state.lang === 'en';
  const shellMatch = matchFlagValue(
    args,
    index,
    COMPLETION_VALUE_FLAGS,
    createMissingFlagErrorFormatter(state.lang)
  );
  if (shellMatch) {
    state.shell = assignShellValue(state.shell, shellMatch.value, isEn);
    return shellMatch.consumed;
  }
  if (arg.startsWith('-')) {
    throw new Error(
      isEn
        ? `Unknown option in completion: '${arg}'.`
        : `Opción desconocida en completion: '${arg}'.`
    );
  }
  state.shell = assignShellValue(state.shell, arg, isEn);
  return 0;
}

function parseShellArg(
  cleanArgs: readonly string[],
  lang: ResolvedCliLang
): string | undefined {
  const state: { shell?: string; readonly lang: ResolvedCliLang } = { lang };
  for (let i = 0; i < cleanArgs.length; i += 1) {
    i += consumeCompletionToken(cleanArgs, i, state);
  }
  return state.shell;
}

function isSupportedShell(raw: string): raw is SupportedShell {
  return (SUPPORTED_SHELLS as readonly string[]).includes(raw);
}

export function runCompletionCli(args: readonly string[]): CliCommandOutput {
  if (hasHelpFlag(args)) {
    return {
      exitCode: 0,
      output: renderSubcommandHelpText('completion', resolveCliHelpLang(args)),
    };
  }
  try {
    const { cleanArgs, resolvedLang: errLang } = extractValidatedLangFlag(args, {
      defaultLang: 'es',
      env: { QA_OUTPUT_LANG: process.env.QA_OUTPUT_LANG },
    });
    const rawShell = parseShellArg(cleanArgs, errLang);
    if (!rawShell) {
      return {
        exitCode: 1,
        output:
          errLang === 'en'
            ? `${ERROR_PREFIX} Specify a supported shell: ${SUPPORTED_SHELLS.join(', ')}.`
            : `${ERROR_PREFIX} Especifica un shell soportado: ${SUPPORTED_SHELLS.join(', ')}.`,
        isError: true,
      };
    }
    const normalized = rawShell.trim().toLowerCase();
    if (!isSupportedShell(normalized)) {
      return {
        exitCode: 1,
        output:
          errLang === 'en'
            ? `${ERROR_PREFIX} Unsupported shell: '${rawShell}'. Supported: ${SUPPORTED_SHELLS.join(', ')}.`
            : `${ERROR_PREFIX} Shell no soportado: '${rawShell}'. Soportados: ${SUPPORTED_SHELLS.join(', ')}.`,
        isError: true,
      };
    }
    const builders: Readonly<Record<SupportedShell, () => string>> = {
      fish: buildFishCompletion,
      bash: buildBashCompletion,
      zsh: buildZshCompletion,
    };
    return { exitCode: 0, output: builders[normalized]() };
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      exitCode: 1,
      output: `${ERROR_PREFIX} ${detail}`,
      isError: true,
    };
  }
}
