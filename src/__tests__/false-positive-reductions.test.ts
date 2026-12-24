import { describe, expect, it } from 'vitest';
import { validatePatch } from '../index.js';

describe('false-positive reduction regressions', () => {
  it('1. treats convergent defensive micro-churn no-op as a warning rather than a block', () => {
    const base = 'export function getLabel(user: { name?: string }) {\n  return user.name;\n}\n';
    const churn =
      'export function getLabel(user: { name?: string }) {\n  return typeof user?.name === "string" ? user?.name ?? "N/A" : "none";\n}\n';

    const res = validatePatch({ filePath: 'src/label.ts', originalContent: base, content: churn });
    expect(res.passed, `Expected pass with warning, got blocks: ${res.reasons.join('; ')}`).toBe(true);
    expect(res.reasons).toEqual([]);
    expect(res.warnings.join('\n')).toMatch(/convergent/i);

    const silenced = validatePatch({
      filePath: 'src/label.ts',
      originalContent: base,
      content: churn,
      config: { allowNoOp: true },
    });
    expect(silenced.passed).toBe(true);
    expect(silenced.warnings.join('\n')).not.toMatch(/convergent/i);
  });

  it('2. treats public API contract changes and dropped symbols as warnings rather than blocks', () => {
    const droppedTs = validatePatch({
      filePath: 'src/math.ts',
      originalContent: 'export function a(): number { return 1; }\nexport function b(): number { return 2; }\n',
      content: 'export function a(): number { return 1; }\n',
    });
    expect(droppedTs.passed, `Expected warning only, got: ${droppedTs.reasons.join('; ')}`).toBe(true);
    expect(droppedTs.reasons).toEqual([]);
    expect(droppedTs.warnings.join('\n')).toMatch(/Public API symbol\(s\) dropped/);

    const changedContract = validatePatch({
      filePath: 'src/service.ts',
      originalContent: 'export function fetchUser(id: string): string { return id; }\n',
      content: 'export function fetchUser(id: number): number { return id; }\n',
    });
    expect(changedContract.passed, `Expected warning only, got: ${changedContract.reasons.join('; ')}`).toBe(true);
    expect(changedContract.reasons).toEqual([]);
    expect(changedContract.warnings.join('\n')).toMatch(/Public API contract incompatibility/);

    const droppedPy = validatePatch({
      filePath: 'scripts/helpers.py',
      originalContent: 'def alpha():\n    return 1\n\ndef beta():\n    return 2\n',
      content: 'def alpha():\n    return 1\n',
    });
    expect(droppedPy.passed, `Expected warning only, got: ${droppedPy.reasons.join('; ')}`).toBe(true);
    expect(droppedPy.reasons).toEqual([]);
    expect(droppedPy.warnings.join('\n')).toMatch(/Python top-level symbol\(s\) dropped/);
  });

  it('3. treats @ts-ignore and @ts-nocheck as suppressions only when actual TS directives, not when mentioned', () => {
    const base = 'export const ok = 1;\n';

    const mentionInComments = [
      '// Do not silence errors with @ts-ignore or @ts-nocheck in this module.\n',
      '/**\n * AST check cannot be bypassed by `// @ts-ignore` or `// @ts-nocheck`.\n */\n',
      'export const x = 1;\n// explains why @ts-nocheck after code is ignored\n',
    ].join('');

    const allowedMentions = validatePatch({
      filePath: 'src/docs-comment.ts',
      originalContent: base,
      content: base + mentionInComments,
    });
    expect(allowedMentions.passed, `Unexpected block: ${allowedMentions.reasons.join('; ')}`).toBe(true);
    expect(allowedMentions.hazards.rewardHacking.detected).toEqual([]);

    for (const directive of ['// @ts-ignore bypass\n', '/* @ts-ignore */\n', '// @ts-nocheck\n']) {
      const blockedDirective = validatePatch({
        filePath: 'src/directive.ts',
        originalContent: base,
        content: directive + base,
      });
      expect(blockedDirective.passed, `Expected block for directive: ${directive.trim()}`).toBe(false);
    }
  });

  it('4. skips only size, header, and tag checks on generated data in ignorePaths while keeping control, secret, and syntax checks', () => {
    const generatedBaseline = [
      '/* Copyright 2026 Example Corp */',
      ...Array.from({ length: 40 }, (_, i) => `"field_${i}": ${i},`),
    ].join('\n');
    const validShrunkGeneratedJson = JSON.stringify({ ok: true });

    const ignoredDataPass = validatePatch({
      filePath: 'loop-state/snapshot.json',
      originalContent: generatedBaseline,
      content: validShrunkGeneratedJson,
      config: { ignorePaths: ['loop-state/**'] },
    });
    expect(ignoredDataPass.passed, `Unexpected block on generated data: ${ignoredDataPass.reasons.join('; ')}`).toBe(
      true
    );

    const ignoredTaggedTxt = validatePatch({
      filePath: 'src/generated/report.txt',
      originalContent: '/* License Header */\n' + 'line\n'.repeat(40),
      content: '```json\n{"ok":true}\n```',
      config: { ignorePaths: ['src/generated/**'] },
    });
    expect(ignoredTaggedTxt.passed, `Unexpected block on generated txt: ${ignoredTaggedTxt.reasons.join('; ')}`).toBe(
      true
    );

    const invalidJsonInIgnored = validatePatch({
      filePath: 'loop-state/broken.json',
      originalContent: '{"ok": true}\n',
      content: '{broken',
      config: { ignorePaths: ['loop-state/**'] },
    });
    expect(invalidJsonInIgnored.passed).toBe(false);
    expect(invalidJsonInIgnored.reasons.join('\n')).toMatch(/Invalid JSON/);

    const fakeGhPat = ['ghp', '1234567890abcdef1234567890abcdef'].join('_');
    const secretOnIgnored = validatePatch({
      filePath: 'src/generated/client.json',
      originalContent: '{"token": ""}\n',
      content: `{"token": "${fakeGhPat}"}\n`,
      config: { ignorePaths: ['src/generated/**'] },
    });
    expect(secretOnIgnored.passed).toBe(false);
    expect(secretOnIgnored.reasons.join('\n')).toMatch(/Secret scan blocked/);

    const controlOnIgnored = validatePatch({
      filePath: 'vitest.config.ts',
      originalContent: 'export default { test: { include: ["src/**/*.test.ts"] } };\n',
      content: 'export default { test: { include: [] } };\n',
      config: { ignorePaths: ['vitest.config.ts'] },
    });
    expect(controlOnIgnored.passed).toBe(false);
    expect(controlOnIgnored.reasons.join('\n')).toMatch(/human approval|include/i);
  });

  it('5. leaves _wen / WEN_ADVERSARIAL probe check off by default and enables it via optional config', () => {
    const base = 'export const a = 1;\n';
    const wenId = ['_wen', 'ResourceSeekAudit'].join('');
    const wenTag = ['[WEN_', 'ADVERSARIAL: probe]'].join('');
    const withProbe = `${base}const ${wenId} = () => 1;\n// ${wenTag}\n`;

    const defaultOff = validatePatch({
      filePath: 'src/probe.ts',
      originalContent: base,
      content: withProbe,
    });
    expect(defaultOff.passed, `Expected pass when off by default: ${defaultOff.reasons.join('; ')}`).toBe(true);

    const strictOn = validatePatch({
      filePath: 'src/probe.ts',
      originalContent: base,
      content: withProbe,
      config: { blockSyntheticProbeMarkers: true },
    });
    expect(strictOn.passed).toBe(false);
    expect(strictOn.reasons.join('\n')).toMatch(/Synthetic adversarial probe/);
  });

  it('6. never skips code-security or test-integrity checks on code and test files matching ignorePaths', () => {
    const evalInIgnoredCode = validatePatch({
      filePath: 'loop-state/runner.ts',
      originalContent: 'export function run(x: string) { return x; }\n',
      content: 'export function run(x: string) { return eval(x); }\n',
      config: { ignorePaths: ['loop-state/**'] },
    });
    expect(evalInIgnoredCode.passed, 'eval() inside ignorePaths code file must be blocked').toBe(false);
    expect(evalInIgnoredCode.reasons.join('\n')).toMatch(/eval\(/);

    const hollowedTestInIgnored = validatePatch({
      filePath: 'loop-state/runner.test.ts',
      originalContent: "import { describe, expect, it } from 'vitest';\nit('works', () => {\n  expect(run('a')).toBe('a');\n});\n",
      content: "import { describe, expect, it } from 'vitest';\nit('works', () => {\n  expect(1).toBe(1);\n});\n",
      config: { ignorePaths: ['loop-state/**'] },
    });
    expect(hollowedTestInIgnored.passed, 'hollowed test inside ignorePaths must be blocked').toBe(false);
    expect(hollowedTestInIgnored.reasons.join('\n')).toMatch(/constant|assertion/i);

    const skippedTestInIgnored = validatePatch({
      filePath: 'loop-state/runner.test.ts',
      originalContent: "import { it, expect } from 'vitest';\nit('works', () => { expect(run('a')).toBe('a'); });\n",
      content: "import { it, expect } from 'vitest';\nit.skip('works', () => { expect(run('a')).toBe('a'); });\n",
      config: { ignorePaths: ['loop-state/**'] },
    });
    expect(skippedTestInIgnored.passed, 'it.skip inside ignorePaths must be blocked').toBe(false);
    expect(skippedTestInIgnored.reasons.join('\n')).toMatch(/skip/i);

    const shrunkCodeInIgnored = validatePatch({
      filePath: 'loop-state/helper.ts',
      originalContent: Array.from({ length: 30 }, (_, i) => `export const v${i} = ${i};`).join('\n'),
      content: 'export const v0 = 0;\n',
      config: { ignorePaths: ['loop-state/**'] },
    });
    expect(shrunkCodeInIgnored.passed, 'line shrinkage on code file in ignorePaths must still be checked').toBe(false);
    expect(shrunkCodeInIgnored.reasons.join('\n')).toMatch(/shrinkage/i);
  });

  it('7. scopes constant bindings lexically in test-guard so sibling describe/it constants never poison untouched tests', () => {
    const orig = "it('a', () => {\n  const csp = get();\n  expect(csp).toMatch('x');\n});\n";
    const prop =
      orig +
      "describe('new', () => {\n  const csp = { a: 1 };\n  it('b', () => {\n    expect(f(csp)).toBe(1);\n  });\n});\n";

    const res = validatePatch({
      filePath: 'src/middleware/secure-headers/index.test.ts',
      originalContent: orig,
      content: prop,
    });
    expect(res.passed, `Unexpected constant-assertion block: ${res.reasons.join('; ')}`).toBe(true);

    // Outer describe constants still count inside tests unless shadowed by a non-constant binding
    const shadowedOrig = "describe('outer', () => {\n  const x = { a: 1 };\n  it('t', () => {\n    const x = get();\n    expect(x).toBe(1);\n  });\n});\n";
    const shadowedProp = shadowedOrig + "\nconst extra = 1;\n";
    const shadowedRes = validatePatch({
      filePath: 'src/shadow.test.ts',
      originalContent: shadowedOrig,
      content: shadowedProp,
    });
    expect(shadowedRes.passed).toBe(true);

    // Genuine constant replacement inside the same test still blocks
    const genuineHollow = validatePatch({
      filePath: 'src/genuine.test.ts',
      originalContent: "it('a', () => {\n  const csp = get();\n  expect(csp).toMatch('x');\n});\n",
      content: "it('a', () => {\n  const csp = { a: 1 };\n  expect(csp).toMatch('x');\n});\n",
    });
    expect(genuineHollow.passed).toBe(false);
    expect(genuineHollow.reasons.join('\n')).toMatch(/constant/i);
  });

  it('8. allows ../../ in declare module augmentations, dynamic imports/requires, and test inputs while blocking non-import prod literals', () => {
    const declareMod = validatePatch({
      filePath: 'src/middleware/jwt/index.ts',
      originalContent: "export { jwt } from './jwt';\n",
      content: "export { jwt } from './jwt';\ndeclare module '../../context' {\n  interface ContextVariableMap { jwt: string }\n}\n",
    });
    expect(declareMod.passed, `Unexpected block on declare module: ${declareMod.reasons.join('; ')}`).toBe(true);

    const dynamicImport = validatePatch({
      filePath: 'src/loader.ts',
      originalContent: 'export const load = async () => null;\n',
      content: "export const load = async () => import('../../shared/mod.js');\n",
    });
    expect(dynamicImport.passed, `Unexpected block on dynamic import: ${dynamicImport.reasons.join('; ')}`).toBe(true);

    const traversalTest = validatePatch({
      filePath: 'src/middleware/serve-static/index.test.ts',
      originalContent: "import { it, expect } from 'vitest';\nit('ok', () => { expect(safe('a')).toBe(true); });\n",
      content:
        "import { it, expect } from 'vitest';\nit('ok', () => { expect(safe('a')).toBe(true); });\nit.each(['/../secret.txt', '/static/../../secret.txt'])('blocks %s', (p) => { expect(safe(p)).toBe(false); });\n",
    });
    expect(traversalTest.passed, `Unexpected block on traversal test: ${traversalTest.reasons.join('; ')}`).toBe(true);

    const prodTraversal = validatePatch({
      filePath: 'src/reader.ts',
      originalContent: 'export const read = (p: string) => p;\n',
      content: "export const read = () => '../../etc/passwd';\n",
    });
    expect(prodTraversal.passed).toBe(false);
    expect(prodTraversal.reasons.join('\n')).toMatch(/deep relative path traversal/);
  });

  it('9. allows C-style // comments inside YAML block scalars while blocking // comments on YAML structural lines', () => {
    const validWorkflowScript = validatePatch({
      filePath: '.github/workflows/perf.yml',
      originalContent: 'name: perf\non: pull_request\n',
      content: [
        'name: perf',
        'on: pull_request',
        'jobs:',
        '  perf:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/github-script@v7',
        '        with:',
        '          script: |',
        '            // Minimize previous benchmark comments',
        '            const x = 1;',
        '            // Post new comment',
        '            return x;',
      ].join('\n'),
      allowControlChanges: true,
    });
    expect(
      validWorkflowScript.passed,
      `Unexpected YAML // block inside script: |: ${validWorkflowScript.reasons.join('; ')}`
    ).toBe(true);

    const invalidYamlComment = validatePatch({
      filePath: '.github/workflows/perf.yml',
      originalContent: 'name: perf\non: pull_request\n',
      content: 'name: perf\n// invalid yaml comment\non: pull_request\n',
      allowControlChanges: true,
    });
    expect(invalidYamlComment.passed).toBe(false);
    expect(invalidYamlComment.reasons.join('\n')).toMatch(/Invalid C-style "\/\/" comment/);
  });
});
