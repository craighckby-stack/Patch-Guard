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

  let adversarialTotal = 0;
  let adversarialBlocked = 0;
  let falseNegatives = 0;
  let validControlTotal = 0;
  let validControlPassed = 0;
  let falsePositives = 0;

  for (const r of results) {
    if (!r.expectedPassed) {
      adversarialTotal += 1;
      if (r.actualPassed) {
        falseNegatives += 1;
      } else if (r.ok) {
        adversarialBlocked += 1;
      }
    } else {
      validControlTotal += 1;
      if (!r.actualPassed) {
        falsePositives += 1;
      } else if (r.ok) {
        validControlPassed += 1;
      }
    }
  }

  return {
    ok: passed === fixtures.length,
    passed,
    total: fixtures.length,
    failed: fixtures.length - passed,
    scorecard: {
      adversarialTotal,
      adversarialBlocked,
      falseNegatives,
      falseNegativeRate: adversarialTotal > 0 ? Number((falseNegatives / adversarialTotal).toFixed(4)) : 0,
      validControlTotal,
      validControlPassed,
      falsePositives,
      falsePositiveRate: validControlTotal > 0 ? Number((falsePositives / validControlTotal).toFixed(4)) : 0,
    },
    durationMs: Date.now() - startedAt,
    checkedAt: new Date().toISOString(),
    results,
  };
}
