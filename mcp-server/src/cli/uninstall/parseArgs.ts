// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { parseAgentsOption } from '../../tools/initOrAppendAgentsMd.js';
import { pickAt } from '../../utils/diagnosticFormatter.js';
import {
  type ResolvedCliLang,
  createMissingFlagErrorFormatter,
  extractValidatedLangFlag,
  formatInvalidChoiceError,
  formatUnknownOptionError,
  matchFlagValue,
  suggestClosestToken,
} from '../cliArgHelpers.js';
import { SUPPORTED_MCP_CLIENTS } from '../mcp-config.js';
import type { ParsedUninstallArgs, UninstallScope } from './types.js';

const SUBCMD_UNINSTALL = 'uninstall' as const;
const VALID_SCOPES = new Set<string>(['project', 'global', 'all']);
const VALUE_FLAGS = new Set([
  '--scope',
  '--project-path',
  '-p',
  '--dir',
  '--agents',
  '-a',
  '--clients',
  '-c',
]);

interface MutableUninstallParseState {
  scope: UninstallScope;
  rawProjectPath: string | undefined;
  agentsRaw: string;
  clientsRaw: string;
  dryRun: boolean;
  noBackup: boolean;
  json: boolean;
  lang: ResolvedCliLang;
}

const VALUE_SETTERS: Readonly<Record<string, (val: string, state: MutableUninstallParseState) => void>> = {
  '--scope': (val, state) => {
    const normalized = val.trim().toLowerCase();
    if (!VALID_SCOPES.has(normalized)) {
      throw new Error(
        formatInvalidChoiceError({
          label: '--scope',
          value: val,
          allowed: Array.from(VALID_SCOPES),
          lang: state.lang,
        })
      );
    }
    state.scope = normalized as UninstallScope;
  },
  '--project-path': (val, state) => {
    state.rawProjectPath = val;
  },
  '-p': (val, state) => {
    state.rawProjectPath = val;
  },
  '--dir': (val, state) => {
    state.rawProjectPath = val;
  },
  '--agents': (val, state) => {
    state.agentsRaw = val;
  },
  '-a': (val, state) => {
    state.agentsRaw = val;
  },
  '--clients': (val, state) => {
    state.clientsRaw = val;
  },
  '-c': (val, state) => {
    state.clientsRaw = val;
  },
};

const BOOL_SETTERS: Readonly<Record<string, (state: MutableUninstallParseState) => void>> = {
  '--dry-run': (state) => {
    state.dryRun = true;
  },
  '--no-backup': (state) => {
    state.noBackup = true;
  },
  '--json': (state) => {
    state.json = true;
  },
};

const KNOWN_FLAGS: readonly string[] = [
  ...VALUE_FLAGS,
  ...Object.keys(BOOL_SETTERS),
  '--lang',
  '-l',
  '--help',
  '-h',
];

function validateClientList(rawClients: string, lang: ResolvedCliLang): string {
  const trimmed = rawClients.trim();
  const lowered = trimmed.toLowerCase();
  if (lowered === 'auto' || lowered === 'all') {
    return lowered;
  }
  const allowedSet = new Set<string>(SUPPORTED_MCP_CLIENTS);
  const parts = trimmed.split(',').map((item) => item.trim().toLowerCase());
  for (const part of parts) {
    if (!part || !allowedSet.has(part) || part === 'auto' || part === 'all') {
      const suggestion = suggestClosestToken(part, SUPPORTED_MCP_CLIENTS);
      const hint = suggestion ? ` (${suggestion}?)` : '';
      throw new Error(
        lang === 'en'
          ? `Unsupported MCP client in --clients: '${part || rawClients}'${hint}.`
          : `Cliente MCP no soportado en --clients: '${part || rawClients}'${hint}.`
      );
    }
  }
  return Array.from(new Set(parts)).join(',');
}

function consumeUninstallToken(
  cleanArgs: readonly string[],
  index: number,
  state: MutableUninstallParseState
): number {
  const token = pickAt(cleanArgs, index);
  const boolAction = Object.hasOwn(BOOL_SETTERS, token) ? BOOL_SETTERS[token] : undefined;
  if (boolAction) {
    boolAction(state);
    return 0;
  }
  const missingFmt = createMissingFlagErrorFormatter(state.lang);
  const matched = matchFlagValue(cleanArgs, index, VALUE_FLAGS, missingFmt);
  if (matched) {
    VALUE_SETTERS[matched.flag]?.(matched.value, state);
    return matched.consumed;
  }
  if (token.startsWith('-')) {
    throw new Error(formatUnknownOptionError(SUBCMD_UNINSTALL, token, KNOWN_FLAGS, state.lang));
  }
  throw new Error(
    state.lang === 'en'
      ? `Unexpected positional argument in uninstall: '${token}'.`
      : `Argumento posicional inesperado en uninstall: '${token}'.`
  );
}

/** Parses and validates CLI flags for `uninstall`. */
export function parseUninstallArgs(args: readonly string[]): ParsedUninstallArgs {
  const { cleanArgs, resolvedLang } = extractValidatedLangFlag(args, { defaultLang: 'es' });
  const state: MutableUninstallParseState = {
    scope: 'project',
    rawProjectPath: undefined,
    agentsRaw: 'auto',
    clientsRaw: 'auto',
    dryRun: false,
    noBackup: false,
    json: false,
    lang: resolvedLang,
  };
  for (let i = 0; i < cleanArgs.length; i += 1) {
    i += consumeUninstallToken(cleanArgs, i, state);
  }
  return {
    scope: state.scope,
    rawProjectPath: state.rawProjectPath,
    agents: parseAgentsOption(state.agentsRaw),
    clients: validateClientList(state.clientsRaw, state.lang),
    dryRun: state.dryRun,
    noBackup: state.noBackup,
    json: state.json,
    lang: state.lang,
  };
}
