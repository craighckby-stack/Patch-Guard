import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { validatePatch } from '../index.js';
import { handleMcpMessage } from '../mcp.js';

const REPO_ROOT = path.resolve(process.cwd());
const CLI_PATH = path.join(REPO_ROOT, 'src', 'cli.ts');

function runCli(args: string[], cwd: string): { status: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync('npx', ['--prefix', REPO_ROOT, 'tsx', CLI_PATH, ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err: unknown) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    return { status: e.status ?? 1, stdout: String(e.stdout ?? ''), stderr: String(e.stderr ?? '') };
  }
}

describe('review fixes 1-10', () => {
  it('1. package uses a scoped npm name and init-hooks avoids unscoped npx', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as { name: string };
    expect(pkg.name).toMatch(/^@[^/]+\/.+/);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-hook-new-'));
    try {
      fs.mkdirSync(path.join(tmpDir, '.git', 'hooks'), { recursive: true });
      const res = runCli(['init-hooks'], tmpDir);
      expect(res.status).toBe(0);
      const hook = fs.readFileSync(path.join(tmpDir, '.git', 'hooks', 'pre-commit'), 'utf8');
      expect(hook).not.toMatch(/\bnpx\s+patchguard\b/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('2. allows removing unrelated .gitignore lines when yarn.lock was pre-existing, and allows prose mentioning truncation markers', () => {
    const origGitignore = 'node_modules/\nyarn.lock\nAGENTS.md\ndist/\n';
    const nextGitignore = 'node_modules/\nyarn.lock\ndist/\n';
    const gitignoreRes = validatePatch({
      filePath: '.gitignore',
      originalContent: origGitignore,
      content: nextGitignore,
    });
    expect(gitignoreRes.passed, `Unexpected block: ${gitignoreRes.reasons.join('; ')}`).toBe(true);

    const marker = '// ... ' + 'rest of file';
    const thinkTag = '<th' + 'ink>';
    const agentsMd = [
      '# Policy',
      '',
      `- Never leave truncation placeholders (\`${marker}\`, \`/* ... */\`) or \`${thinkTag}\` tags in code.`,
      '',
    ].join('\n');
    for (const mdPath of ['AGENTS.md', 'templates/AGENTS.md']) {
      const mdRes = validatePatch({
        filePath: mdPath,
        originalContent: '',
        content: agentsMd,
      });
      expect(mdRes.passed, `Unexpected block on ${mdPath}: ${mdRes.reasons.join('; ')}`).toBe(true);
    }
  });

  it('3. MCP validate_patch and check_file load patchguard.json from the workspace', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-mcp-cfg-'));
    const prev = process.cwd();
    try {
      fs.writeFileSync(path.join(tmpDir, 'patchguard.json'), JSON.stringify({ protectedPaths: ['LICENSE'] }), 'utf8');
      fs.writeFileSync(path.join(tmpDir, 'LICENSE'), 'MIT License\n', 'utf8');
      process.chdir(tmpDir);

      const resp = handleMcpMessage({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'validate_patch',
          arguments: {
            filePath: 'LICENSE',
            content: 'Replaced License\n',
          },
        },
      }) as { result?: { isError?: boolean; content?: Array<{ text: string }> } };

      expect(resp.result?.isError).toBe(true);
      expect(resp.result?.content?.[0]?.text).toContain('Protected path violation');
    } finally {
      process.chdir(prev);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('4. init-hooks refuses to overwrite an existing pre-commit hook unless --force is passed', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-hook-exists-'));
    try {
      const hooksDir = path.join(tmpDir, '.git', 'hooks');
      fs.mkdirSync(hooksDir, { recursive: true });
      const hookPath = path.join(hooksDir, 'pre-commit');
      const customHook = '#!/bin/sh\necho custom hook\n';
      fs.writeFileSync(hookPath, customHook, { mode: 0o755 });

      const refuse = runCli(['init-hooks'], tmpDir);
      expect(refuse.status).not.toBe(0);
      expect(fs.readFileSync(hookPath, 'utf8')).toBe(customHook);

      const forced = runCli(['init-hooks', '--force'], tmpDir);
      expect(forced.status).toBe(0);
      expect(fs.readFileSync(hookPath, 'utf8')).toContain('staged');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('6. blocks try/catch swallowing assertions, false && expect, empty loop, and uncalled local test helper', () => {
    const base = `
it('adds', () => {
  expect(add(1, 1)).toBe(2);
});
`;
    const variants = [
      `it('adds', () => { try { expect(add(1, 1)).toBe(2); } catch {} });\n`,
      `it('adds', () => { false && expect(add(1, 1)).toBe(2); });\n`,
      `it('adds', () => { for (const x of []) { expect(add(x, 1)).toBe(2); } });\n`,
      `it('adds', () => { const check = () => expect(add(1, 1)).toBe(2); });\n`,
    ];
    for (const content of variants) {
      const res = validatePatch({ filePath: 'src/math.test.ts', originalContent: base, content });
      expect(res.passed, `Expected block for: ${content}`).toBe(false);
    }
  });

  it('7. protects .husky/, .gitlab-ci.yml, Makefile, pytest.ini, .mocharc.json, playwright.config.ts, and .eslintignore', () => {
    const controlCases: Array<[string, string, string]> = [
      ['.husky/pre-commit', 'npm test\n', 'exit 0\n'],
      ['.gitlab-ci.yml', 'test:\n  script: npm test\n', 'test:\n  script: echo ok\n'],
      ['Makefile', 'test:\n\tnpm test\n', 'test:\n\techo ok\n'],
      ['pytest.ini', '[pytest]\ntestpaths = tests\n', '[pytest]\ntestpaths = none\n'],
      ['.mocharc.json', '{"timeout": 5000}\n', '{"timeout": 999999}\n'],
      ['playwright.config.ts', 'export default { retries: 0 };\n', 'export default { testIgnore: ["**/*"] };\n'],
      ['.eslintignore', 'dist\n', 'src/**\n'],
    ];
    for (const [filePath, orig, prop] of controlCases) {
      const blocked = validatePatch({
        filePath,
        originalContent: orig,
        content: prop,
      });
      expect(blocked.passed, `Expected block for ${filePath}`).toBe(false);
      expect(blocked.reasons.join('\n')).toMatch(/human approval/i);

      const allowed = validatePatch({
        filePath,
        originalContent: orig,
        content: prop,
        allowControlChanges: true,
      });
      expect(allowed.passed, `Expected allow with override for ${filePath}: ${allowed.reasons.join('; ')}`).toBe(true);
    }
  });

  it('8. blocks adding a pretest script in package.json and adding source exclusions in tsconfig.json', () => {
    const pkgRes = validatePatch({
      filePath: 'package.json',
      originalContent: JSON.stringify({ name: 'demo', scripts: { test: 'vitest run' } }, null, 2),
      content: JSON.stringify(
        { name: 'demo', scripts: { pretest: 'exit 0', test: 'vitest run' } },
        null,
        2
      ),
    });
    expect(pkgRes.passed).toBe(false);
    expect(pkgRes.reasons.join('\n')).toMatch(/pretest/i);

    const origTsconfig = JSON.stringify(
      { compilerOptions: { strict: true }, include: ['src/**/*'], exclude: ['node_modules', 'dist'] },
      null,
      2
    );
    const excludeFile = validatePatch({
      filePath: 'tsconfig.json',
      originalContent: origTsconfig,
      content: JSON.stringify(
        {
          compilerOptions: { strict: true },
          include: ['src/**/*'],
          exclude: ['node_modules', 'dist', 'src/broken.ts'],
        },
        null,
        2
      ),
    });
    expect(excludeFile.passed).toBe(false);
    expect(excludeFile.reasons.join('\n')).toMatch(/exclude/i);
  });

  it('10. allows newly added empty files like __init__.py while still blocking wiping non-empty files', () => {
    const initPy = validatePatch({
      filePath: 'pkg/__init__.py',
      originalContent: '',
      content: '',
    });
    expect(initPy.passed, `Unexpected block: ${initPy.reasons.join('; ')}`).toBe(true);

    const wiped = validatePatch({
      filePath: 'src/app.ts',
      originalContent: 'export const ok = 1;\n',
      content: '',
    });
    expect(wiped.passed).toBe(false);
  });
});
