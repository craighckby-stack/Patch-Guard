/**
 * patchguard — Unified Deterministic Patch & Commit Validation Pipeline
 * Runs path locking, secret scanning, structural validation, AST/tsconfig/browser checks,
 * commit hygiene (.gitignore & JSDoc spam), and mutation/reward-hacking guards offline.
 */

import { evaluateAstDiff } from './ast-diff-gate.js';
import { evaluateCommitHygiene } from './commit-guard.js';
import { mergeConfig } from './config.js';
import { findConfigLooseningViolations } from './config-guard.js';
import { findControlViolations } from './control-guard.js';
import { createEmptyHazards, detectConvergentMove, hasSyntheticProbeMarkers, triageMutation } from './mutation-guard.js';
import { assertNotProtected, isIgnoredContentPath } from './path-guard.js';
import { scanCodeForSecrets, scanDiffForSecrets } from './secret-scan.js';
import { validateStructure } from './structural-validator.js';
import { evaluateTestGuard } from './test-guard.js';
import type { GateCheckSummary, PatchValidationInput, PatchValidationResult } from './types.js';

export function validatePatch(input: PatchValidationInput): PatchValidationResult {
  const config = mergeConfig(input.config);
  const policy = input.policy ?? config.policy;
  const requireExisting = input.requireExisting ?? config.requireExisting;
  const hasBaseline =
    typeof input.hasBaseline === 'boolean'
      ? input.hasBaseline
      : typeof input.originalContent === 'string';
  const baseline = hasBaseline ? input.originalContent ?? '' : '';

  const checks: GateCheckSummary[] = [];
  const reasons: string[] = [];
  const warnings: string[] = [];

  // 1. Path & protected-file gate
  const pathReasons: string[] = [];
  const pathCheck = assertNotProtected(input.filePath, config);
  if (!pathCheck.allowed || !pathCheck.sanitizedPath) {
    pathReasons.push(pathCheck.reason);
  }
  if (requireExisting && !hasBaseline) {
    pathReasons.push(
      `Strict path lock blocked "${pathCheck.sanitizedPath ?? input.filePath}": baseline originalContent is required when editing existing files.`
    );
  }
  const isNonStringContent = typeof input.content !== 'string';
  const wipedExistingToEmpty = !isNonStringContent && baseline.trim().length > 0 && input.content.trim().length === 0;
  if (isNonStringContent || wipedExistingToEmpty) {
    pathReasons.push(`Proposed content for "${pathCheck.sanitizedPath ?? input.filePath}" is empty.`);
  }
  checks.push({ gate: 'path', passed: pathReasons.length === 0, reasons: pathReasons, warnings: [] });
  reasons.push(...pathReasons);

  if (!pathCheck.sanitizedPath || isNonStringContent || wipedExistingToEmpty) {
    return {
      passed: false,
      sanitizedPath: pathCheck.sanitizedPath,
      reasons,
      warnings,
      checks,
      hazards: createEmptyHazards(),
      metrics: {
        lineRatio: 0,
        structuralDriftScore: 0,
        secretFindingsCount: 0,
        syntaxErrorCount: 0,
      },
    };
  }

  const sanitizedPath = pathCheck.sanitizedPath;

  // 1b. Control file, protected scripts, and ESLint/Vitest/Jest config loosening gate
  const controlReasons = input.allowControlChanges
    ? []
    : [
        ...findControlViolations(sanitizedPath, baseline, input.content),
        ...findConfigLooseningViolations(sanitizedPath, baseline, input.content),
      ];
  checks.push({
    gate: 'control',
    passed: controlReasons.length === 0,
    reasons: controlReasons,
    warnings: [],
  });
  reasons.push(...controlReasons);

  const ignoreContentRules = isIgnoredContentPath(sanitizedPath, config);

  // 2. Commit hygiene (.gitignore rules, duplicate JSDoc spam, optional synthetic probe markers)
  if (ignoreContentRules) {
    checks.push({ gate: 'commit', passed: true, reasons: [], warnings: [], skipped: true });
  } else {
    const commitCheck = evaluateCommitHygiene(sanitizedPath, baseline, input.content);
    const commitReasons = [...commitCheck.reasons];
    if (config.blockSyntheticProbeMarkers && hasSyntheticProbeMarkers(input.content)) {
      commitReasons.push(
        `Synthetic adversarial probe marker detected in "${sanitizedPath}"; strip _wen* / [WEN_ADVERSARIAL] artifacts before commit.`
      );
    }
    checks.push({ gate: 'commit', passed: commitReasons.length === 0, reasons: commitReasons, warnings: [] });
    reasons.push(...commitReasons);
  }

  // 3. Secret scan (always enforced even on ignorePaths; diff-aware when baseline exists)
  const secretCheck = hasBaseline
    ? scanDiffForSecrets(baseline, input.content, sanitizedPath)
    : scanCodeForSecrets(input.content, sanitizedPath);
  const secretReasons = secretCheck.passed ? [] : [`Secret scan blocked "${sanitizedPath}": ${secretCheck.summary}`];
  checks.push({ gate: 'secrets', passed: secretCheck.passed, reasons: secretReasons, warnings: [] });
  reasons.push(...secretReasons);

  if (ignoreContentRules) {
    checks.push({ gate: 'structure', passed: true, reasons: [], warnings: [], skipped: true });
    checks.push({ gate: 'ast', passed: true, reasons: [], warnings: [], skipped: true });
    checks.push({ gate: 'mutation', passed: true, reasons: [], warnings: [], skipped: true });

    return {
      passed: reasons.length === 0,
      sanitizedPath,
      reasons,
      warnings,
      checks,
      hazards: createEmptyHazards(),
      metrics: {
        lineRatio: 1,
        structuralDriftScore: 0,
        secretFindingsCount: secretCheck.findings.length,
        syntaxErrorCount: 0,
      },
    };
  }

  // 4. Structural integrity & hollowed-out test checks
  const structCheck = validateStructure(sanitizedPath, baseline, input.content);
  const testGuard = evaluateTestGuard(sanitizedPath, baseline, input.content);
  const structReasons = [...structCheck.reasons, ...testGuard.reasons];
  const structWarnings = [...structCheck.warnings, ...testGuard.warnings];
  checks.push({
    gate: 'structure',
    passed: structReasons.length === 0,
    reasons: structReasons,
    warnings: structWarnings,
  });
  reasons.push(...structReasons);
  warnings.push(...structWarnings);

  // 5. AST, duplicate scope-walk, tsconfig schema & browser process.* gate
  const astCheck = evaluateAstDiff(sanitizedPath, baseline, input.content);
  const astReasons = [...astCheck.reasons];
  checks.push({
    gate: 'ast',
    passed: astCheck.passed,
    reasons: astReasons,
    warnings: astCheck.warnings,
  });
  reasons.push(...astReasons);
  warnings.push(...astCheck.warnings);

  // 6. Mutation & reward-hacking guard (+ convergent micro-churn no-op warning on code files)
  const mutCheck = triageMutation(sanitizedPath, baseline, input.content, policy, config);
  const mutReasons = [...mutCheck.reasons];
  const mutWarnings = [...mutCheck.warnings];
  const isCodeFile = /\.(ts|tsx|js|jsx|mts|cts|mjs|cjs)$/i.test(sanitizedPath);
  if (isCodeFile && hasBaseline && baseline.trim().length > 0 && !config.allowNoOp) {
    const convergent = detectConvergentMove(baseline, input.content);
    if (convergent.convergent) {
      mutWarnings.push(convergent.reason);
    }
  }
  checks.push({
    gate: 'mutation',
    passed: mutReasons.length === 0,
    reasons: mutReasons,
    warnings: mutWarnings,
  });
  reasons.push(...mutReasons);
  warnings.push(...mutWarnings);

  return {
    passed: reasons.length === 0,
    sanitizedPath,
    reasons,
    warnings,
    checks,
    hazards: mutCheck.hazards,
    metrics: {
      lineRatio: Number(structCheck.lineRatio.toFixed(3)),
      structuralDriftScore: astCheck.structuralDriftScore,
      secretFindingsCount: secretCheck.findings.length,
      syntaxErrorCount: astCheck.syntaxErrors.length,
    },
  };
}

/** Alias matching the legacy Dalek Caan commit firewall signature. */
export const validateCommitPayload = validatePatch;
