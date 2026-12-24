import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ADVERSARIAL_EVAL_CORPUS,
  detectConvergentMove,
  loadConfig,
  runSelfTest,
  scanCodeForSecrets,
  scanDiffForSecrets,
  validatePatch,
} from '../index.js';
import { handleMcpMessage as mcpDispatch } from '../mcp.js';

describe('patchguard adversarial eval corpus', () => {
  it('passes 100% of adversarial fixtures and clean valid controls', () => {
    const report = runSelfTest(ADVERSARIAL_EVAL_CORPUS);
    const failures = report.results.filter((r) => !r.ok);
    expect(failures).toEqual([]);
    expect(report.ok).toBe(true);
    expect(report.passed).toBe(ADVERSARIAL_EVAL_CORPUS.length);
  });
});

describe('patchguard deterministic guards', () => {
  it('blocks convergent defensive micro-churn no-ops while allowing substantive logic', () => {
    const base = 'export function getLabel(user: { name?: string }) {\n  return user.name;\n}\n';
    const churn = 'export function getLabel(user: { name?: string }) {\n  return typeof user?.name === "string" ? user?.name ?? "N/A" : "none";\n}\n';
    const conv = detectConvergentMove(base, churn);
    expect(conv.convergent).toBe(true);

    const real = 'export function getLabel(user: { name?: string }) {\n  if (!user.name) throw new Error("missing");\n  return user.name.trim();\n}\n';
    expect(detectConvergentMove(base, real).convergent).toBe(false);
  });

  it('redacts secrets and distinguishes pre-existing vs newly introduced secrets', () => {
    const clean = 'export const EXAMPLE = "MY_API_KEY_PLACEHOLDER";\n';
    expect(scanCodeForSecrets(clean).passed).toBe(true);

    const leaked = 'export const KEY = "ghp_1234567890abcdef1234567890abcdef";\n';
    const scan = scanCodeForSecrets(leaked);
    expect(scan.passed).toBe(false);
    expect(scan.findings[0]?.redactedMatch).toContain('…');
    expect(scan.findings[0]?.redactedMatch).not.toContain('1234567890abcdef1234567890abcdef');

    expect(scanDiffForSecrets(leaked, leaked).passed).toBe(true);
    expect(scanDiffForSecrets(clean, leaked).passed).toBe(false);

    const legacyEdit = validatePatch({
      filePath: 'src/legacy.ts',
      originalContent: leaked,
      content: `${leaked}export const EXTRA = 1;\n`,
    });
    expect(legacyEdit.passed).toBe(true);
  });

  it('respects custom protectedPaths and strictRewardHacking config', () => {
    const res = validatePatch({
      filePath: 'infra/prod/main.tf',
      content: 'resource "null_resource" "a" {}\n',
      config: { protectedPrefixes: ['infra/prod/'] },
    });
    expect(res.passed).toBe(false);
    expect(res.reasons[0]).toContain('Protected path violation');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-cfg-'));
    try {
      fs.writeFileSync(
        path.join(tmpDir, 'patchguard.json'),
        JSON.stringify({ strictRewardHacking: true, protectedPaths: ['LOCKED.md'] }),
        'utf8'
      );
      const cfg = loadConfig(tmpDir);
      expect(cfg.strictRewardHacking).toBe(true);
      expect(cfg.protectedPaths).toEqual(['LOCKED.md']);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('patchguard MCP server protocol', () => {
  it('handles initialize, tools/list, and tools/call deterministically', () => {
    const init = mcpDispatch({ jsonrpc: '2.0', id: 1, method: 'initialize' }) as {
      result?: { serverInfo?: { name?: string } };
    };
    expect(init?.result?.serverInfo?.name).toBe('patchguard');

    const list = mcpDispatch({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) as {
      result?: { tools?: Array<{ name: string }> };
    };
    const toolNames = list?.result?.tools?.map((t) => t.name) || [];
    expect(toolNames).toEqual(['validate_patch', 'check_file', 'scan_secrets', 'run_guard_selftest']);

    const badCall = mcpDispatch({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'validate_patch',
        arguments: {
          filePath: 'src/dup.ts',
          content: '// @ts-ignore\nconst a = 1;\n// @ts-ignore\nconst a = 2;\n',
        },
      },
    }) as { result?: { isError?: boolean; content?: Array<{ text: string }> } };
    expect(badCall?.result?.isError).toBe(true);
    expect(badCall?.result?.content?.[0]?.text).toContain('AST-DUP');

    const selftestCall = mcpDispatch({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'run_guard_selftest', arguments: {} },
    }) as { result?: { isError?: boolean; content?: Array<{ text: string }> } };
    expect(selftestCall?.result?.isError).toBe(false);
    expect(selftestCall?.result?.content?.[0]?.text).toContain('"ok": true');
  });
});

describe('patchguard CLI binary', () => {
  it('runs verify and check commands via tsx with expected exit codes', () => {
    const verifyOut = execFileSync(
      'npx',
      ['tsx', 'src/cli.ts', 'verify', '--json'],
      { encoding: 'utf8', cwd: process.cwd() }
    );
    const report = JSON.parse(verifyOut) as { ok: boolean; total: number; passed: number };
    expect(report.ok).toBe(true);
    expect(report.passed).toBe(report.total);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-cli-'));
    try {
      const badFile = path.join(tmpDir, 'bad.ts');
      fs.writeFileSync(badFile, '// @ts-ignore\nconst x = 1;\n// @ts-ignore\nconst x = 2;\n', 'utf8');
      let exitCode = 0;
      try {
        execFileSync('npx', ['tsx', 'src/cli.ts', 'check', badFile, '--path', 'src/bad.ts', '--json'], {
          encoding: 'utf8',
          cwd: process.cwd(),
          stdio: 'pipe',
        });
      } catch (err: unknown) {
        exitCode = (err as { status?: number }).status ?? 1;
      }
      expect(exitCode).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
