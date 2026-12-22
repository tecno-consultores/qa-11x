// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

export const VIBE_RULE_SEC = 'VIBE-SEC-001' as const;
export const VIBE_RULE_RLS = 'VIBE-RLS-002' as const;
export const VIBE_RULE_TYPE = 'VIBE-TYPE-003' as const;
export const VIBE_RULE_ARCH = 'VIBE-ARCH-004' as const;
export const VIBE_RULE_QA = 'VIBE-QA-005' as const;

export const VIBE_SEVERITY_CRITICAL = 'CRITICAL' as const;
export const VIBE_SEVERITY_HIGH = 'HIGH' as const;
export const VIBE_SEVERITY_MEDIUM = 'MEDIUM' as const;

export const VIBE_VERDICT_READY = 'ENTERPRISE_READY' as const;
export const VIBE_VERDICT_RESCUE = 'RESCUE_REQUIRED' as const;

export type VibeSeverity =
  | typeof VIBE_SEVERITY_CRITICAL
  | typeof VIBE_SEVERITY_HIGH
  | typeof VIBE_SEVERITY_MEDIUM;

export type VibeRuleId =
  | typeof VIBE_RULE_SEC
  | typeof VIBE_RULE_RLS
  | typeof VIBE_RULE_TYPE
  | typeof VIBE_RULE_ARCH
  | typeof VIBE_RULE_QA;

export type VibeVerdict = typeof VIBE_VERDICT_READY | typeof VIBE_VERDICT_RESCUE;

export interface VibeFinding {
  readonly ruleId: VibeRuleId;
  readonly stage: string;
  readonly severity: VibeSeverity;
  readonly file: string;
  readonly line: number;
  readonly message: string;
  readonly minimalFix?: string;
  readonly skipImpact?: string;
}

export interface AuditVibeCounts {
  readonly critical: number;
  readonly high: number;
  readonly medium: number;
}
