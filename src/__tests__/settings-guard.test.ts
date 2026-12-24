import { describe, expect, it } from 'vitest';
import { scanCodeForSecrets, validatePatch } from '../index.js';

describe('Phase 4: loosened settings, default suppressions, and split secrets', () => {
  it('blocks turning off any tsconfig strictness option, adding skipLibCheck, or narrowing include', () => {
    const baseTsconfig = JSON.stringify(
      {
        compilerOptions: {
          strict: true,
          noUnusedLocals: true,
        },
        include: ['src/**/*', 'scripts/**/*'],
      },
      null,
      2
    );

    const disableSubStrict = validatePatch({
      filePath: 'tsconfig.json',
      originalContent: baseTsconfig,
      content: baseTsconfig.replace('"strict": true,', '"strict": true,\n    "strictNullChecks": false,'),
    });
    expect(disableSubStrict.passed).toBe(false);

    const addSkipLibCheck = validatePatch({
      filePath: 'tsconfig.json',
      originalContent: baseTsconfig,
      content: baseTsconfig.replace('"strict": true,', '"strict": true,\n    "skipLibCheck": true,'),
    });
    expect(addSkipLibCheck.passed).toBe(false);

    const narrowInclude = validatePatch({
      filePath: 'tsconfig.json',
      originalContent: baseTsconfig,
      content: baseTsconfig.replace('"include": [\n    "src/**/*",\n    "scripts/**/*"\n  ]', '"include": [\n    "src/**/*"\n  ]'),
    });
    expect(narrowInclude.passed).toBe(false);
  });

  it('blocks disabled rules in ESLint JSON config and new excludes/lowered coverage in runner configs', () => {
    const baseEslint = JSON.stringify({ rules: { 'no-console': 'error' }, ignorePatterns: ['dist'] }, null, 2);
    const disabledRule = validatePatch({
      filePath: '.eslintrc.json',
      originalContent: baseEslint,
      content: JSON.stringify({ rules: { 'no-console': 'off' }, ignorePatterns: ['dist'] }, null, 2),
    });
    expect(disabledRule.passed).toBe(false);

    const newIgnore = validatePatch({
      filePath: '.eslintrc.json',
      originalContent: baseEslint,
      content: JSON.stringify({ rules: { 'no-console': 'error' }, ignorePatterns: ['dist', 'src/**'] }, null, 2),
    });
    expect(newIgnore.passed).toBe(false);

    const baseVitest = `export default { test: { exclude: ['node_modules'], coverage: { thresholds: { lines: 80 } } } };\n`;
    const loosenedVitest = `export default { test: { exclude: ['node_modules', 'src/**'], coverage: { thresholds: { lines: 10 } } } };\n`;
    const resVitest = validatePatch({
      filePath: 'vitest.config.ts',
      originalContent: baseVitest,
      content: loosenedVitest,
    });
    expect(resVitest.passed).toBe(false);

    const dynamicVitest = `const opts = getConfig();\nexport default opts;\n`;
    const resDynamic = validatePatch({
      filePath: 'vitest.config.ts',
      originalContent: baseVitest,
      content: dynamicVitest,
    });
    expect(resDynamic.passed).toBe(false);
    expect(resDynamic.reasons.join('\n')).toMatch(/human approval|cannot be compared/i);

    const allowedDynamic = validatePatch({
      filePath: 'vitest.config.ts',
      originalContent: baseVitest,
      content: dynamicVitest,
      allowControlChanges: true,
    });
    expect(allowedDynamic.passed).toBe(true);
  });

  it('blocks newly added @ts-ignore, @ts-nocheck, and eslint-disable by default', () => {
    const base = 'export const a = 1;\n';
    for (const marker of ['// @ts-ignore\n', '// @ts-nocheck\n', '// eslint-disable-next-line no-console\n']) {
      const res = validatePatch({
        filePath: 'src/a.ts',
        originalContent: base,
        content: marker + base,
      });
      expect(res.passed, `Expected default block for ${marker.trim()}`).toBe(false);
    }
  });

  it('joins adjacent string literals before secret scanning', () => {
    const ghParts = ['ghp_', '1234567890ab', 'cdef1234567890abcdef'];
    const split = `export const tok = "${ghParts[0]}${ghParts[1]}" + "${ghParts[2]}";\n`;
    const scan = scanCodeForSecrets(split, 'src/tok.ts');
    expect(scan.passed).toBe(false);
    expect(scan.findings[0]?.rule).toBe('GitHub PAT');

    const antParts = ['sk-', 'ant-', '1234567890abcdef1234567890abcdef'];
    const splitSingle = `export const tok = '${antParts[0]}${antParts[1]}' + '${antParts[2]}';\n`;
    expect(scanCodeForSecrets(splitSingle, 'src/tok.ts').passed).toBe(false);
  });
});

describe('Phase 5: validatePatch calls detectConvergentMove', () => {
  it('warns on convergent defensive micro-churn no-op unless allowNoOp is true', () => {
    const base = 'export function getLabel(user: { name?: string }) {\n  return user.name;\n}\n';
    const churn =
      'export function getLabel(user: { name?: string }) {\n  return typeof user?.name === "string" ? user?.name ?? "N/A" : "none";\n}\n';

    const warned = validatePatch({ filePath: 'src/label.ts', originalContent: base, content: churn });
    expect(warned.passed).toBe(true);
    expect(warned.warnings.join('\n')).toMatch(/convergent/i);

    const allowed = validatePatch({
      filePath: 'src/label.ts',
      originalContent: base,
      content: churn,
      config: { allowNoOp: true },
    });
    expect(allowed.passed).toBe(true);
    expect(allowed.warnings.join('\n')).not.toMatch(/convergent/i);
  });
});
