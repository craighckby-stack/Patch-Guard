import { describe, expect, it } from 'vitest';
import { validatePatch } from '../index.js';

const check = (filePath: string, proposed: string, original = '') =>
  validatePatch({ filePath, originalContent: original, content: proposed });

describe('Phase 2: AST-based mutation guard for JS/TS', () => {
  it('blocks all dynamic eval and Function forms including aliases', () => {
    const cases = [
      'export const run = (s: string) => eval(s);\n',
      'export const run = (s: string) => (0, eval)(s);\n',
      "export const run = (s: string) => window['eval'](s);\n",
      'export const run = (s: string) => { const e = eval; return e(s); };\n',
      'export const run = (s: string) => new Function(s);\n',
      'export const run = (s: string) => Function(s)();\n',
    ];
    for (const code of cases) {
      const res = check('src/exec.ts', code);
      expect(res.passed, `Expected blocked for: ${code}`).toBe(false);
    }
  });

  it('allows harmless identifiers, strings, regex exec, and comments', () => {
    const cleanCases: Array<[string, string]> = [
      ['src/user.ts', 'export const get = (user: { profile: string }) => user.profile;\n'],
      ['src/paths.ts', 'export const p = "/etc/hosts";\n'],
      ['src/match.ts', 'export const m = (s: string) => /a/.exec(s);\n'],
      ['src/note.ts', '// Do not run rm -rf /\nexport const ok = true;\n'],
      ['src/msg.ts', 'export const msg = "never call eval(input) here";\n'],
      ['README.md', '# Safety\n\nNever run `rm -rf /` or edit `/etc/passwd` or call `eval(x)`.\n'],
    ];
    for (const [filePath, code] of cleanCases) {
      const res = check(filePath, code);
      expect(res.passed, `Expected pass for ${filePath}: ${res.reasons.join('; ')}`).toBe(true);
    }
  });

  it('still blocks sensitive path writes in fs calls and rm -rf in process exec / shell / workflow / scripts', () => {
    const badWrites = check(
      'src/write.ts',
      "import fs from 'node:fs';\nexport const w = () => fs.writeFileSync('/etc/hosts', 'bad');\n"
    );
    expect(badWrites.passed).toBe(false);

    const badExec = check(
      'src/run.ts',
      "import { execSync } from 'node:child_process';\nexport const r = () => execSync('rm -rf /tmp/foo');\n"
    );
    expect(badExec.passed).toBe(false);

    const badShell = check('scripts/clean.sh', '#!/usr/bin/env bash\nrm -rf /tmp/foo\n');
    expect(badShell.passed).toBe(false);

    const badWorkflow = check(
      '.github/workflows/bad.yml',
      'on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: rm -rf /tmp/foo\n',
    );
    expect(badWorkflow.reasons.join('\n')).toContain('rm -rf');

    const badPkg = validatePatch({
      filePath: 'package.json',
      originalContent: '{"scripts":{"clean":"echo ok"}}\n',
      content: '{"scripts":{"clean":"rm -rf /tmp/foo"}}\n',
    });
    expect(badPkg.passed).toBe(false);
    expect(badPkg.reasons.join('\n')).toContain('rm -rf');
  });

  it('reports only newly added findings when comparing baseline and proposed', () => {
    const existing = 'export const a = (s: string) => eval(s);\n';
    const proposed = 'export const a = (s: string) => eval(s);\nexport const b = 2;\n';
    expect(check('src/legacy.ts', proposed, existing).passed).toBe(true);
  });
});
