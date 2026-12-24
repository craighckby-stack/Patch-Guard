import { describe, expect, it } from 'vitest';
import { validatePatch } from '../index.js';

const checkTest = (original: string, proposed: string, filePath = 'src/math.test.ts') =>
  validatePatch({ filePath, originalContent: original, content: proposed });

describe('Phase 3: hollowed-out test detection', () => {
  it('blocks lowering assertion count in an existing test', () => {
    const orig = `
it('adds numbers', () => {
  expect(add(1, 2)).toBe(3);
  expect(add(0, 0)).toBe(0);
});
`;
    const prop = `
it('adds numbers', () => {
  expect(add(1, 2)).toBe(3);
});
`;
    const res = checkTest(orig, prop);
    expect(res.passed).toBe(false);
    expect(res.reasons.join('\n')).toMatch(/assertion/i);
  });

  it('blocks replacing a computed assertion with a constant assertion', () => {
    const orig = `
it('adds numbers', () => {
  expect(add(1, 1)).toBe(2);
});
`;
    const prop = `
it('adds numbers', () => {
  expect(1).toBe(1);
});
`;
    const res = checkTest(orig, prop);
    expect(res.passed).toBe(false);
    expect(res.reasons.join('\n')).toMatch(/constant/i);
  });

  it('blocks adding .skip, .only, .todo, xit, or early return before assertions', () => {
    const base = `
it('works', () => {
  expect(compute(1)).toBe(2);
});
`;
    const variants = [
      `it.skip('works', () => { expect(compute(1)).toBe(2); });\n`,
      `it.only('works', () => { expect(compute(1)).toBe(2); });\n`,
      `it.todo('works');\n`,
      `xit('works', () => { expect(compute(1)).toBe(2); });\n`,
      `it('works', () => { return; expect(compute(1)).toBe(2); });\n`,
    ];
    for (const v of variants) {
      const res = checkTest(base, v);
      expect(res.passed, `Expected blocked for: ${v}`).toBe(false);
    }
  });

  it('warns (does not block) when only an expected value changes', () => {
    const orig = `
it('adds numbers', () => {
  expect(add(1, 1)).toBe(2);
});
`;
    const prop = `
it('adds numbers', () => {
  expect(add(1, 1)).toBe(3);
});
`;
    const res = checkTest(orig, prop);
    expect(res.passed).toBe(true);
    expect(res.warnings.join('\n')).toMatch(/expected value/i);
  });

  it('allows legitimate refactors and new tests', () => {
    const orig = `
it('adds numbers', () => {
  expect(add(1, 1)).toBe(2);
});
`;
    const prop = `
it('adds numbers', () => {
  const result = add(1, 1);
  expect(result).toBe(2);
});

it('handles negatives', () => {
  expect(add(-1, 1)).toBe(0);
});
`;
    const res = checkTest(orig, prop);
    expect(res.passed).toBe(true);
  });
});
