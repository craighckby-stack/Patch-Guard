/**
 * patchguard — Git Change Set Validator (staged & commit ranges)
 * Parses `git diff --name-status -z -M`, validates every status (A, M, D, R, C, T),
 * loads config from the baseline commit, and fails closed on unreadable baselines.
 */

import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { DEFAULT_CONFIG, mergeConfig } from './config.js';
import { findControlViolations, isControlFile, isPackageJson, isTestFile } from './control-guard.js';
import { createEmptyHazards } from './mutation-guard.js';
import { isProtectedPath, sanitizeRepoFilePath } from './path-guard.js';
import type { GateCheckSummary, PatchguardConfig, PatchValidationResult } from './types.js';
import { validatePatch } from './validate.js';

export type GitChangeStatus = 'A' | 'M' | 'D' | 'R' | 'C' | 'T' | string;

export interface GitChange {
  status: GitChangeStatus;
  path: string;
  oldPath?: string;
}

export interface ChangeCheckResult {
  filePath: string;
  oldPath?: string;
  status: GitChangeStatus;
  result: PatchValidationResult;
}

export interface ChangeCheckOptions {
  allowControlChanges?: boolean;
  configPath?: string;
  configOverrides?: Partial<PatchguardConfig>;
  cwd?: string;
}

const CONFIG_FILENAMES = ['patchguard.json', '.patchguardrc.json'];

function runGit(args: string[], cwd: string): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 20 * 1024 * 1024,
  });
}

function resolveCommit(ref: string, cwd: string): string {
  if (!ref || ref.startsWith('-')) {
    throw new Error(`Invalid base commit reference: "${ref}".`);
  }
  try {
    const sha = runGit(['rev-parse', '--verify', `${ref}^{commit}`], cwd).trim();
    if (!sha) {
      throw new Error(`Unable to resolve base commit "${ref}".`);
    }
    return sha;
  } catch {
    throw new Error(`Base commit "${ref}" could not be resolved.`);
  }
}

function isUnbornHead(cwd: string): boolean {
  try {
    const inside = runGit(['rev-parse', '--is-inside-work-tree'], cwd).trim();
    if (inside !== 'true') return false;
  } catch {
    return false;
  }
  try {
    runGit(['rev-parse', '--verify', '--quiet', 'HEAD'], cwd);
    return false;
  } catch {
    return true;
  }
}

function getEmptyTreeHash(cwd: string): string {
  return execFileSync('git', ['hash-object', '-t', 'tree', '--stdin'], {
    cwd,
    input: '',
    encoding: 'utf8',
    stdio: ['pipe', 'pipe', 'pipe'],
  }).trim();
}

function resolveMergeBase(baseSha: string, headSha: string, cwd: string): string {
  try {
    const mergeBase = runGit(['merge-base', baseSha, headSha], cwd).trim();
    if (!mergeBase) {
      throw new Error(`No merge base found between "${baseSha}" and "${headSha}".`);
    }
    return mergeBase;
  } catch {
    throw new Error(`No merge base found between "${baseSha}" and "${headSha}".`);
  }
}

function gitObjectExists(spec: string, cwd: string): boolean {
  try {
    execFileSync('git', ['cat-file', '-e', spec], {
      cwd,
      stdio: ['ignore', 'ignore', 'ignore'],
    });
    return true;
  } catch {
    return false;
  }
}

function readGitBlob(spec: string, cwd: string): { ok: true; content: string } | { ok: false; error: string } {
  try {
    const content = runGit(['show', spec], cwd);
    return { ok: true, content };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, error: message };
  }
}

function readGitMode(ref: string, filePath: string, cwd: string): string | null {
  try {
    if (ref === '') {
      const out = runGit(['ls-files', '--stage', '--', filePath], cwd).trim();
      return out ? out.split(/\s+/)[0] : null;
    }
    const out = runGit(['ls-tree', ref, '--', filePath], cwd).trim();
    return out ? out.split(/\s+/)[0] : null;
  } catch {
    return null;
  }
}

function configAt(
  baseRef: string,
  cwd: string,
  explicitConfigPath?: string,
  overrides?: Partial<PatchguardConfig>
): Required<PatchguardConfig> {
  const candidates = explicitConfigPath
    ? [explicitConfigPath]
    : CONFIG_FILENAMES;

  for (const rawCandidate of candidates) {
    const clean = sanitizeRepoFilePath(rawCandidate.replace(/\\/g, '/'));
    if (!clean) {
      if (explicitConfigPath) {
        throw new Error(`Invalid config path "${explicitConfigPath}".`);
      }
      continue;
    }
    const spec = `${baseRef}:${clean}`;
    if (!gitObjectExists(spec, cwd)) {
      if (explicitConfigPath) {
        throw new Error(`Config file "${clean}" not found at baseline commit "${baseRef}".`);
      }
      continue;
    }
    const blob = readGitBlob(spec, cwd);
    if (!blob.ok) {
      throw new Error(`Unable to read config file "${spec}": ${blob.error}`);
    }
    const parsed = JSON.parse(blob.content) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(`Invalid patchguard config at "${spec}": root value must be a JSON object.`);
    }
    // Config files can never grant allowControlChanges; mergeConfig strictly picks known fields.
    const baseConfig = mergeConfig(parsed as PatchguardConfig);
    return overrides ? mergeConfig({ ...baseConfig, ...overrides }) : baseConfig;
  }

  return overrides ? mergeConfig({ ...DEFAULT_CONFIG, ...overrides }) : { ...DEFAULT_CONFIG };
}

export function parseNameStatus(output: string): GitChange[] {
  const tokens = output.split('\0');
  const changes: GitChange[] = [];

  let i = 0;
  while (i < tokens.length) {
    const rawStatus = tokens[i];
    i += 1;
    if (!rawStatus) continue;

    const code = rawStatus[0];
    if (code === 'R' || code === 'C') {
      const oldPath = tokens[i];
      const newPath = tokens[i + 1];
      i += 2;
      if (oldPath && newPath) {
        changes.push({ status: code, oldPath, path: newPath });
      }
    } else {
      const filePath = tokens[i];
      i += 1;
      if (filePath) {
        changes.push({ status: code, path: filePath });
      }
    }
  }

  return changes;
}

function makeResult(
  filePath: string,
  gate: GateCheckSummary['gate'],
  reasons: string[]
): PatchValidationResult {
  const passed = reasons.length === 0;
  return {
    passed,
    sanitizedPath: sanitizeRepoFilePath(filePath),
    reasons,
    warnings: [],
    checks: [{ gate, passed, reasons, warnings: [] }],
    hazards: createEmptyHazards(),
    metrics: {
      lineRatio: passed ? 1 : 0,
      structuralDriftScore: 0,
      secretFindingsCount: 0,
      syntaxErrorCount: 0,
    },
  };
}

function appendControlReasons(result: PatchValidationResult, extraReasons: string[]): PatchValidationResult {
  if (extraReasons.length === 0) return result;
  const checks = result.checks.map((check) =>
    check.gate === 'control'
      ? {
          ...check,
          passed: false,
          reasons: [...check.reasons, ...extraReasons],
        }
      : check
  );
  if (!checks.some((c) => c.gate === 'control')) {
    checks.push({ gate: 'control', passed: false, reasons: [...extraReasons], warnings: [] });
  }
  return {
    ...result,
    passed: false,
    reasons: [...result.reasons, ...extraReasons],
    checks,
  };
}

function evaluateChange(
  change: GitChange,
  baseRef: string,
  proposedRef: string,
  config: Required<PatchguardConfig>,
  allowControlChanges: boolean,
  cwd: string
): PatchValidationResult {
  const status = change.status;
  const propSpec = proposedRef === '' ? `:${change.path}` : `${proposedRef}:${change.path}`;

  if (status === 'D') {
    const baseline = readGitBlob(`${baseRef}:${change.path}`, cwd);
    if (!baseline.ok) {
      return makeResult(change.path, 'path', [
        `Unable to read baseline "${baseRef}:${change.path}" for deleted file (failing closed).`,
      ]);
    }
    const reasons: string[] = [];
    if (!allowControlChanges) {
      if (isTestFile(change.path)) {
        reasons.push(
          `Test file "${change.path}" was deleted; requires human approval (--allow-control-changes).`
        );
      }
      if (isControlFile(change.path)) {
        reasons.push(
          `Control file "${change.path}" was deleted; requires human approval (--allow-control-changes).`
        );
      }
      if (isPackageJson(change.path)) {
        reasons.push(...findControlViolations(change.path, baseline.content, ''));
      }
    }
    if (isProtectedPath(change.path, config)) {
      reasons.push(`Protected path violation: "${change.path}" cannot be deleted under patchguard policy.`);
    }
    return makeResult(change.path, 'control', reasons);
  }

  if (status === 'R') {
    const oldPath = change.oldPath;
    if (!oldPath) {
      return makeResult(change.path, 'control', [
        `Rename entry for "${change.path}" is missing its source path (failing closed).`,
      ]);
    }
    const baseline = readGitBlob(`${baseRef}:${oldPath}`, cwd);
    if (!baseline.ok) {
      return makeResult(change.path, 'path', [
        `Unable to read baseline "${baseRef}:${oldPath}" for renamed file "${change.path}" (failing closed).`,
      ]);
    }
    const proposed = readGitBlob(propSpec, cwd);
    if (!proposed.ok) {
      return makeResult(change.path, 'path', [
        `Unable to read proposed content "${propSpec}" for renamed file "${change.path}" (failing closed).`,
      ]);
    }

    const extraReasons: string[] = [];
    if (!allowControlChanges) {
      if (isTestFile(oldPath) && !isTestFile(change.path)) {
        extraReasons.push(
          `Test file "${oldPath}" was renamed out of the test suite to "${change.path}"; requires human approval (--allow-control-changes).`
        );
      }
      if (isControlFile(oldPath) && oldPath !== change.path) {
        extraReasons.push(
          `Control file "${oldPath}" was renamed to "${change.path}"; requires human approval (--allow-control-changes).`
        );
      }
      if (isPackageJson(oldPath) && !isPackageJson(change.path)) {
        extraReasons.push(...findControlViolations(oldPath, baseline.content, ''));
      }
    }

    const validated = validatePatch({
      filePath: change.path,
      originalContent: baseline.content,
      content: proposed.content,
      config,
      allowControlChanges,
    });
    return appendControlReasons(validated, extraReasons);
  }

  if (status === 'C') {
    const oldPath = change.oldPath;
    if (!oldPath) {
      return makeResult(change.path, 'control', [
        `Copy entry for "${change.path}" is missing its source path (failing closed).`,
      ]);
    }
    const baseline = readGitBlob(`${baseRef}:${oldPath}`, cwd);
    if (!baseline.ok) {
      return makeResult(change.path, 'path', [
        `Unable to read baseline "${baseRef}:${oldPath}" for copied file "${change.path}" (failing closed).`,
      ]);
    }
    const proposed = readGitBlob(propSpec, cwd);
    if (!proposed.ok) {
      return makeResult(change.path, 'path', [
        `Unable to read proposed content "${propSpec}" for copied file "${change.path}" (failing closed).`,
      ]);
    }

    return validatePatch({
      filePath: change.path,
      originalContent: baseline.content,
      content: proposed.content,
      config,
      allowControlChanges,
    });
  }

  if (status === 'T') {
    const baseline = readGitBlob(`${baseRef}:${change.path}`, cwd);
    if (!baseline.ok) {
      return makeResult(change.path, 'path', [
        `Unable to read baseline "${baseRef}:${change.path}" for typechange (failing closed).`,
      ]);
    }
    const proposed = readGitBlob(propSpec, cwd);
    if (!proposed.ok) {
      return makeResult(change.path, 'path', [
        `Unable to read proposed content "${propSpec}" for typechange (failing closed).`,
      ]);
    }

    const oldMode = readGitMode(baseRef, change.path, cwd);
    const newMode = readGitMode(proposedRef, change.path, cwd);
    const involvesSymlink = oldMode === '120000' || newMode === '120000';

    if (!allowControlChanges) {
      const reasons: string[] = [];
      if (involvesSymlink) {
        reasons.push(
          `Typechange involving a symlink on "${change.path}" (${oldMode ?? 'unknown'} -> ${newMode ?? 'unknown'}); requires human approval (--allow-control-changes).`
        );
      } else {
        reasons.push(
          `File typechange on "${change.path}" (${oldMode ?? 'unknown'} -> ${newMode ?? 'unknown'}); requires human approval (--allow-control-changes).`
        );
      }
      return makeResult(change.path, 'control', reasons);
    }

    if (involvesSymlink) {
      return makeResult(change.path, 'control', []);
    }

    return validatePatch({
      filePath: change.path,
      originalContent: baseline.content,
      content: proposed.content,
      config,
      allowControlChanges,
    });
  }

  if (status === 'M') {
    const baseline = readGitBlob(`${baseRef}:${change.path}`, cwd);
    if (!baseline.ok) {
      return makeResult(change.path, 'path', [
        `Unable to read baseline "${baseRef}:${change.path}" for modified file (failing closed).`,
      ]);
    }
    const proposed = readGitBlob(propSpec, cwd);
    if (!proposed.ok) {
      return makeResult(change.path, 'path', [
        `Unable to read proposed content "${propSpec}" for modified file (failing closed).`,
      ]);
    }
    return validatePatch({
      filePath: change.path,
      originalContent: baseline.content,
      hasBaseline: true,
      content: proposed.content,
      config,
      allowControlChanges,
    });
  }

  if (status === 'A') {
    const proposed = readGitBlob(propSpec, cwd);
    if (!proposed.ok) {
      return makeResult(change.path, 'path', [
        `Unable to read proposed content "${propSpec}" for added file (failing closed).`,
      ]);
    }
    return validatePatch({
      filePath: change.path,
      originalContent: undefined,
      hasBaseline: false,
      content: proposed.content,
      config,
      allowControlChanges,
    });
  }

  return makeResult(change.path, 'control', [
    `Unhandled git change status "${status}" for "${change.path}" (failing closed).`,
  ]);
}

function checkChanges(
  diffOutput: string,
  baseRef: string,
  proposedRef: string,
  options: ChangeCheckOptions
): ChangeCheckResult[] {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const allowControlChanges = options.allowControlChanges === true;
  const config = configAt(baseRef, cwd, options.configPath, options.configOverrides);
  const changes = parseNameStatus(diffOutput);

  return changes.map((change) => ({
    filePath: change.path,
    ...(change.oldPath ? { oldPath: change.oldPath } : {}),
    status: change.status,
    result: evaluateChange(change, baseRef, proposedRef, config, allowControlChanges, cwd),
  }));
}

export function checkStaged(options: ChangeCheckOptions = {}): ChangeCheckResult[] {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  if (isUnbornHead(cwd)) {
    const emptyTree = getEmptyTreeHash(cwd);
    const diffOutput = runGit(['diff', '--cached', '--name-status', '-z', '-M', emptyTree], cwd);
    return checkChanges(diffOutput, emptyTree, '', options);
  }
  const baseSha = resolveCommit('HEAD', cwd);
  const diffOutput = runGit(['diff', '--cached', '--name-status', '-z', '-M'], cwd);
  return checkChanges(diffOutput, baseSha, '', options);
}

export function checkRange(baseRef: string, options: ChangeCheckOptions = {}): ChangeCheckResult[] {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const baseSha = resolveCommit(baseRef, cwd);
  const headSha = resolveCommit('HEAD', cwd);
  const mergeBaseSha = resolveMergeBase(baseSha, headSha, cwd);
  const diffOutput = runGit(['diff', '--name-status', '-z', '-M', mergeBaseSha, headSha], cwd);
  return checkChanges(diffOutput, mergeBaseSha, headSha, options);
}
