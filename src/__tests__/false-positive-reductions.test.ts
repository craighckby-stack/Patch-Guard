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

  it('4. applies ignorePaths to generated content rules while still enforcing control-file and secret checks', () => {
    const noisyGenerated = [
      '// eslint-disable-next-line @typescript-eslint/no-explicit-any',
      'export const data: any = {};',
      '// ... ' + 'rest of file',
      'const buf = Buffer.alloc(50000000);',
    ].join('\n');

    const ignoredPass = validatePatch({
      filePath: 'src/generated/schema.ts',
      originalContent: Array.from({ length: 40 }, (_, i) => `export const f${i} = ${i};`).join('\n'),
      content: noisyGenerated,
      config: { ignorePaths: ['src/generated/**'] },
    });
    expect(ignoredPass.passed, `Unexpected block on ignored path: ${ignoredPass.reasons.join('; ')}`).toBe(true);

    const fakeGhPat = ['ghp', '1234567890abcdef1234567890abcdef'].join('_');
    const secretOnIgnored = validatePatch({
      filePath: 'src/generated/client.ts',
      originalContent: 'export const TOKEN = "";\n',
      content: `export const TOKEN = "${fakeGhPat}";\n`,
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
});
