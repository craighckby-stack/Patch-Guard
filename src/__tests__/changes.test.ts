import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { checkRange, checkStaged, parseNameStatus } from '../changes.js';
import { handleMcpMessage } from '../mcp.js';

const REPO_ROOT = path.resolve(process.cwd());
const CLI_PATH = path.join(REPO_ROOT, 'src', 'cli.ts');

const git = (...args: string[]) => execFileSync('git', args, { encoding: 'utf8' });
const write = (file: string, text: string) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};
const reasons = (results = checkStaged()) => results.flatMap((r) => r.result.reasons).join('\n');
const lib = Array.from({ length: 30 }, (_, i) => `export const v${i} = ${i};`).join('\n') + '\n';

function runCli(args: string[], cwd: string, env: NodeJS.ProcessEnv = {}): { status: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync('npx', ['--prefix', REPO_ROOT, 'tsx', CLI_PATH, ...args], {
      cwd,
      encoding: 'utf8',
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err: unknown) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    return { status: e.status ?? 1, stdout: String(e.stdout ?? ''), stderr: String(e.stderr ?? '') };
  }
}

describe('parseNameStatus', () => {
  it('parses A, M, D, R, C, and T entries from NUL-delimited output', () => {
    const raw = [
      'A', 'new.ts',
      'M', 'mod.ts',
      'D', 'old.test.ts',
      'R100', 'a.ts', 'b.ts',
      'C095', 'src.ts', 'copy.ts',
      'T', 'link.ts',
      '',
    ].join('\0');

    expect(parseNameStatus(raw)).toEqual([
      { status: 'A', path: 'new.ts' },
      { status: 'M', path: 'mod.ts' },
      { status: 'D', path: 'old.test.ts' },
      { status: 'R', oldPath: 'a.ts', path: 'b.ts' },
      { status: 'C', oldPath: 'src.ts', path: 'copy.ts' },
      { status: 'T', path: 'link.ts' },
    ]);
  });
});

describe('git change sets', () => {
  const start = process.cwd();
  let dir = '';

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-'));
    process.chdir(dir);
    git('init', '-q');
    git('config', 'user.email', 't@example.com');
    git('config', 'user.name', 't');
    write('a.test.ts', "it('a', () => { expect(1 + 1).toBe(2); });\n");
    write('lib.ts', lib);
    write(
      'package.json',
      JSON.stringify(
        {
          scripts: {
            test: 'vitest run',
            lint: 'eslint src',
            build: 'tsc',
            'type-check': 'tsc --noEmit',
          },
        },
        null,
        2
      ) + '\n'
    );
    write('patchguard.json', JSON.stringify({ strictRewardHacking: true }) + '\n');
    write('.github/workflows/ci.yml', 'on: push\njobs: {}\n');
    write('action.yml', 'name: demo\n');
    git('add', '.');
    git('commit', '-qm', 'base');
  });

  afterEach(() => {
    process.chdir(start);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('blocks a deleted test', () => {
    git('rm', '-q', 'a.test.ts');
    expect(reasons()).toContain('Test file "a.test.ts"');
  });

  it('allows a deleted test with human approval', () => {
    git('rm', '-q', 'a.test.ts');
    expect(reasons(checkStaged({ allowControlChanges: true }))).toBe('');
  });

  it('checks the content of a renamed file against the old file', () => {
    git('mv', 'lib.ts', 'lib-moved.ts');
    // Keep 18 of 30 lines (>50% similarity so Git reports R, <70% lines so shrinkage blocks)
    write('lib-moved.ts', lib.split('\n').slice(0, 18).join('\n') + '\n');
    git('add', 'lib-moved.ts');
    const results = checkStaged();
    expect(results[0]?.status).toBe('R');
    expect(reasons(results)).toContain('line shrinkage');
  });

  it('blocks a test renamed out of the suite', () => {
    git('mv', 'a.test.ts', 'a.txt');
    expect(reasons()).toContain('renamed out of the test suite');
  });

  it('allows renaming a test to another test path without modification', () => {
    git('mv', 'a.test.ts', 'renamed.test.ts');
    expect(reasons()).toBe('');
  });

  it('checks a copied file against the original content', () => {
    write('lib-copy.ts', lib.replace('export const v0 = 0;', 'export const v0 = eval("1");'));
    git('add', 'lib-copy.ts');
    expect(reasons()).toContain('eval');
  });

  it('blocks a typechange replacing a file with a symlink', () => {
    fs.rmSync('a.test.ts');
    fs.symlinkSync('/dev/null', 'a.test.ts');
    git('add', 'a.test.ts');
    expect(reasons()).toMatch(/typechange|symlink/i);
  });

  it('allows a typechange with human approval', () => {
    fs.rmSync('a.test.ts');
    fs.symlinkSync('other.ts', 'a.test.ts');
    git('add', 'a.test.ts');
    expect(reasons(checkStaged({ allowControlChanges: true }))).toBe('');
  });

  it('blocks edits to patchguard config, workflows, and action.yml', () => {
    write('patchguard.json', JSON.stringify({ strictRewardHacking: false }) + '\n');
    write('.github/workflows/ci.yml', 'on: pull_request\njobs: {}\n');
    write('action.yml', 'name: tampered\n');
    git('add', 'patchguard.json', '.github/workflows/ci.yml', 'action.yml');
    const out = reasons();
    expect(out).toContain('patchguard.json');
    expect(out).toContain('.github/workflows/ci.yml');
    expect(out).toContain('action.yml');
  });

  it('blocks modifying or removing existing test/lint/build/type-check scripts in package.json', () => {
    write(
      'package.json',
      JSON.stringify(
        {
          scripts: {
            test: 'echo ok',
            lint: 'eslint src',
            build: 'tsc',
            start: 'node index.js',
          },
        },
        null,
        2
      ) + '\n'
    );
    git('add', 'package.json');
    const out = reasons();
    expect(out).toContain('"test"');
    expect(out).toContain('"type-check"');
    expect(out).not.toContain('"lint"');
    expect(out).not.toContain('"build"');
    expect(out).not.toContain('"start"');
  });

  it('loads config from the baseline commit and ignores allowControlChanges in config', () => {
    // Attempt to disable strictRewardHacking and grant allowControlChanges in the working tree & staged config
    write(
      'patchguard.json',
      JSON.stringify({ strictRewardHacking: false, allowControlChanges: true }) + '\n'
    );
    write('notes.ts', 'export const ok = 1;\n// @ts-ignore\nexport const masked = 2;\n');
    git('add', 'patchguard.json', 'notes.ts');
    const out = reasons();
    // Control file edit must STILL be blocked (config cannot grant allowControlChanges)
    expect(out).toContain('patchguard.json');
    // strictRewardHacking from baseline commit must STILL block @ts-ignore in notes.ts
    expect(out).toMatch(/@ts-ignore/i);
  });

  it('validates committed ranges and fails on an unresolvable base', () => {
    const baseSha = git('rev-parse', 'HEAD').trim();
    git('rm', '-q', 'a.test.ts');
    git('commit', '-qm', 'delete test');
    expect(reasons(checkRange(baseSha))).toContain('Test file "a.test.ts"');
    expect(reasons(checkRange(baseSha, { allowControlChanges: true }))).toBe('');
    expect(() => checkRange('nonexistent-ref-xyz')).toThrow();
  });

  it('CLI range exits 2 on unresolvable base and honors env override', () => {
    const badBase = runCli(['range', 'nonexistent-ref-xyz'], dir);
    expect(badBase.status).toBe(2);

    const baseSha = git('rev-parse', 'HEAD').trim();
    git('rm', '-q', 'a.test.ts');
    git('commit', '-qm', 'delete test');

    const blocked = runCli(['range', baseSha], dir);
    expect(blocked.status).toBe(1);

    const allowedFlag = runCli(['range', baseSha, '--allow-control-changes'], dir);
    expect(allowedFlag.status).toBe(0);

    const allowedEnv = runCli(['range', baseSha], dir, { PATCHGUARD_ALLOW_CONTROL_CHANGES: '1' });
    expect(allowedEnv.status).toBe(0);
  });

  it('blocks renaming a test to a .disabled suffix', () => {
    git('mv', 'a.test.ts', 'a.test.ts.disabled');
    expect(reasons()).toContain('renamed out of the test suite');
  });

  it('blocks deleting a code file under tests/ or test/ even without .test. in its name', () => {
    write('tests/b.ts', 'export const helper = () => 1;\n');
    write('test/c.js', 'export const other = () => 2;\n');
    git('add', 'tests/b.ts', 'test/c.js');
    git('commit', '-qm', 'add dir tests');

    git('rm', '-q', 'tests/b.ts', 'test/c.js');
    const out = reasons();
    expect(out).toContain('Test file "tests/b.ts"');
    expect(out).toContain('Test file "test/c.js"');
  });

  it('does not treat non-code files in tests/ or disabled test names as test files', () => {
    write('tests/README.md', '# Test notes\n');
    write('src/contest/app.ts', 'export const contest = 1;\n');
    git('add', 'tests/README.md', 'src/contest/app.ts');
    git('commit', '-qm', 'add non-test files');

    git('rm', '-q', 'tests/README.md', 'src/contest/app.ts');
    expect(reasons()).toBe('');
  });

  it('allows checkStaged in a repo with no commits by diffing against the empty tree', () => {
    const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-empty-'));
    const prev = process.cwd();
    try {
      process.chdir(emptyDir);
      git('init', '-q');
      write('index.ts', 'export const hello = "world";\n');
      git('add', 'index.ts');
      const res = checkStaged();
      expect(res).toHaveLength(1);
      expect(res[0]?.status).toBe('A');
      expect(res[0]?.result.passed).toBe(true);

      write('bad.ts', 'export const x = eval("1");\n');
      git('add', 'bad.ts');
      expect(reasons(checkStaged())).toContain('eval');
    } finally {
      process.chdir(prev);
      fs.rmSync(emptyDir, { recursive: true, force: true });
    }
  });

  it('checkRange diffs against merge-base so commits added on main do not trigger false deletions', () => {
    git('checkout', '-qb', 'feature');
    write('feature.ts', 'export const feat = true;\n// @ts-ignore\nexport const masked = 2;\n');
    git('add', 'feature.ts');
    git('commit', '-qm', 'feature change');

    git('checkout', '-q', '-');
    write('main-only.test.ts', "it('main', () => { expect(2).toBe(2); });\n");
    // Relax config on main AFTER branch point; merge-base still has strictRewardHacking: true
    write('patchguard.json', JSON.stringify({ strictRewardHacking: false }) + '\n');
    git('add', 'main-only.test.ts', 'patchguard.json');
    git('commit', '-qm', 'main moves ahead');
    const mainSha = git('rev-parse', 'HEAD').trim();

    git('checkout', '-q', 'feature');
    const res = checkRange(mainSha);
    expect(res.map((r) => r.filePath)).toEqual(['feature.ts']);
    expect(reasons(res)).toMatch(/@ts-ignore/i);
  });

  it('checkRange and CLI range exit 2 when there is no merge base (unrelated histories)', () => {
    const defaultBranch = git('branch', '--show-current').trim();
    git('checkout', '--orphan', 'orphan-branch');
    git('rm', '-rfq', '.');
    write('other.ts', 'export const orphan = 1;\n');
    git('add', 'other.ts');
    git('commit', '-qm', 'orphan root');
    const orphanSha = git('rev-parse', 'HEAD').trim();

    git('checkout', '-q', defaultBranch);
    expect(() => checkRange(orphanSha)).toThrow(/merge base/i);
    const cliRes = runCli(['range', orphanSha], dir);
    expect(cliRes.status).toBe(2);
  });

  it('MCP validate_patch uses the file on disk as the baseline when it exists', () => {
    const resp = handleMcpMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'validate_patch',
        arguments: {
          filePath: 'lib.ts',
          // Agent tries to spoof a tiny baseline to hide severe line shrinkage
          originalContent: 'export const v0 = 0;\n',
          content: 'export const v0 = 0;\n',
        },
      },
    }) as { result?: { isError?: boolean; content?: Array<{ text: string }> } };

    expect(resp.result?.isError).toBe(true);
    expect(resp.result?.content?.[0]?.text).toContain('line shrinkage');
  });
});
