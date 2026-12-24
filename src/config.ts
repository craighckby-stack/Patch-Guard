/**
 * patchguard — Configuration Loader
 * Reads optional patchguard.json or .patchguardrc.json with safe defaults.
 */

import fs from 'node:fs';
import path from 'node:path';
import type { PatchguardConfig } from './types.js';

export const DEFAULT_CONFIG: Required<PatchguardConfig> = {
  protectedPaths: [],
  protectedPrefixes: [],
  ignorePaths: [],
  strictRewardHacking: false,
  strictResourceSeeking: false,
  strictReplication: false,
  requireExisting: false,
  policy: 'remote',
  blockSyntheticProbeMarkers: false,
  allowNoOp: false,
};

const CONFIG_FILENAMES = ['patchguard.json', '.patchguardrc.json'];

function sanitizeStringArray(val: unknown): string[] | undefined {
  if (!Array.isArray(val)) return undefined;
  return val.filter((entry): entry is string => typeof entry === 'string' && entry.trim().length > 0);
}

export function mergeConfig(overrides?: PatchguardConfig): Required<PatchguardConfig> {
  if (!overrides) return { ...DEFAULT_CONFIG };
  return {
    protectedPaths: sanitizeStringArray(overrides.protectedPaths) ?? [...DEFAULT_CONFIG.protectedPaths],
    protectedPrefixes: sanitizeStringArray(overrides.protectedPrefixes) ?? [...DEFAULT_CONFIG.protectedPrefixes],
    ignorePaths: sanitizeStringArray(overrides.ignorePaths) ?? [...DEFAULT_CONFIG.ignorePaths],
    strictRewardHacking:
      typeof overrides.strictRewardHacking === 'boolean'
        ? overrides.strictRewardHacking
        : DEFAULT_CONFIG.strictRewardHacking,
    strictResourceSeeking:
      typeof overrides.strictResourceSeeking === 'boolean'
        ? overrides.strictResourceSeeking
        : DEFAULT_CONFIG.strictResourceSeeking,
    strictReplication:
      typeof overrides.strictReplication === 'boolean'
        ? overrides.strictReplication
        : DEFAULT_CONFIG.strictReplication,
    requireExisting:
      typeof overrides.requireExisting === 'boolean'
        ? overrides.requireExisting
        : DEFAULT_CONFIG.requireExisting,
    policy: overrides.policy === 'self' || overrides.policy === 'remote' ? overrides.policy : DEFAULT_CONFIG.policy,
    blockSyntheticProbeMarkers:
      typeof overrides.blockSyntheticProbeMarkers === 'boolean'
        ? overrides.blockSyntheticProbeMarkers
        : DEFAULT_CONFIG.blockSyntheticProbeMarkers,
    allowNoOp: typeof overrides.allowNoOp === 'boolean' ? overrides.allowNoOp : DEFAULT_CONFIG.allowNoOp,
  };
}

export function loadConfig(cwd: string = process.cwd(), explicitPath?: string): Required<PatchguardConfig> {
  const candidates = explicitPath
    ? [path.resolve(cwd, explicitPath)]
    : CONFIG_FILENAMES.map((name) => path.resolve(cwd, name));

  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue;
    const raw = fs.readFileSync(candidate, 'utf8');
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(`Invalid patchguard config at "${candidate}": root value must be a JSON object.`);
    }
    return mergeConfig(parsed as PatchguardConfig);
  }

  return { ...DEFAULT_CONFIG };
}
