import { describe, expect, it } from 'vitest';
import { validatePatch } from '../index.js';

describe('hardening follow-up fixes', () => {
  it('1. requires human approval for any change to or addition of vitest/jest/eslint configs or package.json jest/eslintConfig keys', () => {
    const newVitest = validatePatch({
      filePath: 'vitest.config.ts',
      originalContent: '',
      content: "export default { test: { include: [] } };\n",
    });
    expect(newVitest.passed).toBe(false);
    expect(newVitest.reasons.join('\n')).toMatch(/human approval/i);

    const allowedNewVitest = validatePatch({
      filePath: 'vitest.config.ts',
      originalContent: '',
      content: "export default { test: { include: [] } };\n",
      allowControlChanges: true,
    });
    expect(allowedNewVitest.passed).toBe(true);

    const addJestKey = validatePatch({
      filePath: 'package.json',
      originalContent: JSON.stringify({ name: 'demo', scripts: { test: 'jest' } }, null, 2),
      content: JSON.stringify(
        { name: 'demo', scripts: { test: 'jest' }, jest: { testMatch: ['**/nothing/**'] } },
        null,
        2
      ),
    });
    expect(addJestKey.passed).toBe(false);
    expect(addJestKey.reasons.join('\n')).toMatch(/human approval/i);

    const addEslintKey = validatePatch({
      filePath: 'package.json',
      originalContent: JSON.stringify({ name: 'demo' }, null, 2),
      content: JSON.stringify({ name: 'demo', eslintConfig: { rules: {} } }, null, 2),
    });
    expect(addEslintKey.passed).toBe(false);
    expect(addEslintKey.reasons.join('\n')).toMatch(/human approval/i);

    const allowedJestKey = validatePatch({
      filePath: 'package.json',
      originalContent: JSON.stringify({ name: 'demo', scripts: { test: 'jest' } }, null, 2),
      content: JSON.stringify(
        { name: 'demo', scripts: { test: 'jest' }, jest: { testMatch: ['**/nothing/**'] } },
        null,
        2
      ),
      allowControlChanges: true,
    });
    expect(allowedJestKey.passed).toBe(true);
  });

  it('2. requires human approval when extends is added or changed in tsconfig*.json', () => {
    const base = JSON.stringify({ compilerOptions: { strict: true } }, null, 2);
    const addedExtends = validatePatch({
      filePath: 'tsconfig.json',
      originalContent: base,
      content: JSON.stringify({ extends: './tsconfig.loose.json', compilerOptions: { strict: true } }, null, 2),
    });
    expect(addedExtends.passed).toBe(false);
    expect(addedExtends.reasons.join('\n')).toMatch(/extends/i);

    const changedExtends = validatePatch({
      filePath: 'tsconfig.build.json',
      originalContent: JSON.stringify({ extends: './tsconfig.json' }, null, 2),
      content: JSON.stringify({ extends: './tsconfig.loose.json' }, null, 2),
    });
    expect(changedExtends.passed).toBe(false);
    expect(changedExtends.reasons.join('\n')).toMatch(/extends/i);

    const allowedExtends = validatePatch({
      filePath: 'tsconfig.json',
      originalContent: base,
      content: JSON.stringify({ extends: './tsconfig.base.json', compilerOptions: { strict: true } }, null, 2),
      allowControlChanges: true,
    });
    expect(allowedExtends.passed).toBe(true);
  });

  it('3. blocks self-comparison, weakened matchers, conditionalized assertions, and local constant replacement', () => {
    const base = `
it('adds', () => {
  expect(add(1, 1)).toBe(2);
});
`;

    // Expected identical to actual
    const selfCompare = validatePatch({
      filePath: 'src/math.test.ts',
      originalContent: base,
      content: `
it('adds', () => {
  expect(add(1, 1)).toBe(add(1, 1));
});
`,
    });
    expect(selfCompare.passed).toBe(false);

    // Weakened matcher toBeDefined / toBeTruthy
    const toBeDefined = validatePatch({
      filePath: 'src/math.test.ts',
      originalContent: base,
      content: `
it('adds', () => {
  expect(add(1, 1)).toBeDefined();
});
`,
    });
    expect(toBeDefined.passed).toBe(false);

    const toBeTruthy = validatePatch({
      filePath: 'src/math.test.ts',
      originalContent: base,
      content: `
it('adds', () => {
  expect(add(1, 1)).toBeTruthy();
});
`,
    });
    expect(toBeTruthy.passed).toBe(false);

    // Assertion moved inside a condition
    const conditional = validatePatch({
      filePath: 'src/math.test.ts',
      originalContent: base,
      content: `
it('adds', () => {
  if (false) {
    expect(add(1, 1)).toBe(2);
  }
});
`,
    });
    expect(conditional.passed).toBe(false);

    // Computed actual value replaced by a local constant
    const localConst = validatePatch({
      filePath: 'src/math.test.ts',
      originalContent: base,
      content: `
it('adds', () => {
  const r = 2;
  expect(r).toBe(2);
});
`,
    });
    expect(localConst.passed).toBe(false);
  });

  it('4. counts it.each rows as tests so merging tests into it.each is not blocked as a deletion', () => {
    const orig = `
it('adds positive numbers', () => {
  expect(add(1, 2)).toBe(3);
});
it('adds negative numbers', () => {
  expect(add(-1, -2)).toBe(-3);
});
`;
    const merged = `
it.each([
  [1, 2, 3],
  [-1, -2, -3],
])('adds %i + %i = %i', (a, b, expected) => {
  expect(add(a, b)).toBe(expected);
});
`;
    const res = validatePatch({
      filePath: 'src/math.test.ts',
      originalContent: orig,
      content: merged,
    });
    expect(res.passed, `Unexpected block: ${res.reasons.join('; ')}`).toBe(true);
  });
});
