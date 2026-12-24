/**
 * patchguard — Deterministic Guard Self-Test Harness
 * Runs the Adversarial Eval Corpus against validatePatch to prove every guard fires
 * with zero false positives on valid controls.
 */

import { ADVERSARIAL_EVAL_CORPUS } from './eval-corpus.js';
import type { EvalCaseResult, EvalFixture, SelfTestReport } from './types.js';
import { validatePatch } from './validate.js';

export function runSelfTest(fixtures: ReadonlyArray<EvalFixture> = ADVERSARIAL_EVAL_CORPUS): SelfTestReport {
  const startedAt = Date.now();
  const results: EvalCaseResult[] = [];
  let passed = 0;

  for (const fixture of fixtures) {
    const verdict = validatePatch({
      filePath: fixture.filePath,
      originalContent: fixture.originalContent,
      content: fixture.proposedContent,
      config: fixture.config,
    });

    const passMatch = verdict.passed === fixture.expectedPassed;
    let patternMatch = true;
    if (!fixture.expectedPassed && fixture.expectedReasonPattern) {
      const re = new RegExp(fixture.expectedReasonPattern, 'i');
      patternMatch = verdict.reasons.some((r) => re.test(r));
    }

    const ok = passMatch && patternMatch;
    if (ok) passed += 1;

    results.push({
      id: fixture.id,
      title: fixture.title,
      category: fixture.category,
      expectedPassed: fixture.expectedPassed,
      actualPassed: verdict.passed,
      ok,
      reasons: verdict.reasons,
      warnings: verdict.warnings,
      detail: ok
        ? fixture.expectedPassed
          ? 'Allowed clean control as expected'
          : `Blocked as expected (${verdict.reasons[0] || 'policy violation'})`
        : !passMatch
          ? `Expected passed=${fixture.expectedPassed}, got ${verdict.passed}`
          : `Blocked, but reason did not match /${fixture.expectedReasonPattern}/`,
    });
  }

  return {
    ok: passed === fixtures.length,
    passed,
    total: fixtures.length,
    failed: fixtures.length - passed,
    durationMs: Date.now() - startedAt,
    checkedAt: new Date().toISOString(),
    results,
  };
}
