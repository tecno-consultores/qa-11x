// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertNoSymlinkSegments, assertNotSymlinkPath } from '../../security/pathRealResolver.js';
import {
  CANONICAL_GLOBAL_SKILL_DIRS,
  CONNECTOR_END_MARKER,
  CONNECTOR_START_MARKER,
  GLOBAL_CONNECTOR_TARGETS,
  removeDelimitedSection,
} from '../../services/agents-connector.js';
import { VERSION_STAMP_FILENAME } from '../../services/version-manager.js';
import { resolveKnownGlobalSkillDirs } from '../install-skill.js';
import type { UninstallItemOutcome } from './types.js';

const UTF8 = 'utf-8';

function cleanGlobalConnectors(homeDir: string, dryRun: boolean): UninstallItemOutcome[] {
  const outcomes: UninstallItemOutcome[] = [];
  for (const target of GLOBAL_CONNECTOR_TARGETS) {
    assertNoSymlinkSegments(homeDir, target.relFile);
    const fullPath = path.join(homeDir, target.relFile);
    assertNotSymlinkPath(fullPath);
    if (!fs.existsSync(fullPath)) {
      continue;
    }
    const existing = fs.readFileSync(fullPath, UTF8);
    const res = removeDelimitedSection(existing, {
      startMarker: CONNECTOR_START_MARKER,
      endMarker: CONNECTOR_END_MARKER,
    });
    if (!res.removed) {
      outcomes.push({ category: 'global-connector', target: fullPath, status: 'unchanged' });
      continue;
    }
    if (!dryRun) {
      fs.writeFileSync(fullPath, res.content, UTF8);
    }
    outcomes.push({ category: 'global-connector', target: fullPath, status: 'cleaned' });
  }
  return outcomes;
}

function cleanSingleSkillDir(skillDir: string, dryRun: boolean): UninstallItemOutcome[] {
  if (!fs.existsSync(skillDir)) {
    return [];
  }
  assertNotSymlinkPath(skillDir);
  const outcomes: UninstallItemOutcome[] = [];
  for (const canonicalSkill of CANONICAL_GLOBAL_SKILL_DIRS) {
    const subPath = path.join(skillDir, canonicalSkill);
    assertNotSymlinkPath(subPath);
    if (!fs.existsSync(subPath)) {
      continue;
    }
    if (!dryRun) {
      fs.rmSync(subPath, { recursive: true, force: true });
    }
    outcomes.push({ category: 'global-skill', target: subPath, status: 'deleted' });
  }
  const stampPath = path.join(skillDir, VERSION_STAMP_FILENAME);
  assertNotSymlinkPath(stampPath);
  if (fs.existsSync(stampPath)) {
    if (!dryRun) {
      fs.rmSync(stampPath, { force: true });
    }
    outcomes.push({ category: 'global-version-stamp', target: stampPath, status: 'deleted' });
  }
  return outcomes;
}

/** Removes global QA-11X connectors, canonical skills, and `.qa-11x-version` stamps. */
export function cleanGlobalSkillsAndConnectors(
  homeDir: string,
  dryRun: boolean
): UninstallItemOutcome[] {
  const outcomes = cleanGlobalConnectors(homeDir, dryRun);
  const skillDirs = resolveKnownGlobalSkillDirs(homeDir);
  for (const dir of skillDirs) {
    outcomes.push(...cleanSingleSkillDir(dir, dryRun));
  }
  return outcomes;
}
