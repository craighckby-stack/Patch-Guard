#!/usr/bin/env node
/**
 * patchguard — CLI & Git Pre-Commit Hook Runner
 * Commands:
 *   patchguard check <file> [--baseline <file>] [--json] [--strict-reward-hacking] [--allow-control-changes] [--config <path>]
 *   patchguard diff <baseline> <proposed> [--path <virtual-path>] [--json] [--allow-control-changes] [--config <path>]
 *   patchguard staged [--json] [--strict-reward-hacking] [--allow-control-changes] [--config <path>]
 *   patchguard range <base-ref> [--json] [--strict-reward-hacking] [--allow-control-changes] [--config <path>]
 *   patchguard verify [--json]
 *   patchguard init-hooks
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { checkRange, checkStaged, type ChangeCheckResult } from './changes.js';
import { loadConfig, mergeConfig } from './config.js';
import { runSelfTest } from './selftest.js';
import type { PatchguardConfig, PatchValidationResult } from './types.js';
import { validatePatch } from './validate.js';

const VERSION = '1.0.3';

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) return args[idx + 1];
  const prefix = `${flag}=`;
  const eq = args.find((a) => a.startsWith(prefix));
  return eq ? eq.slice(prefix.length) : undefined;
}

function getPositionalArgs(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--baseline' || arg === '--path' || arg === '--config') {
      i += 1;
      continue;
    }
    if (arg.startsWith('--')) continue;
    out.push(arg);
  }
  return out;
}

function formatVerdictText(label: string, result: PatchValidationResult): string {
  const status = result.passed ? 'PASS' : 'BLOCK';
  const lines = [`[${status}] ${label}`];
  for (const r of result.reasons) lines.push(`  x ${r}`);
  for (const w of result.warnings) lines.push(`  ! ${w}`);
  return lines.join('\n');
}

function printChangeResults(results: ChangeCheckResult[], asJson: boolean, emptyLabel: string): number {
  if (results.length === 0) {
    if (asJson) {
      console.log(JSON.stringify({ passed: true, filesChecked: 0, results: [] }, null, 2));
    } else {
      console.log(`[PASS] ${emptyLabel}`);
    }
    return 0;
  }

  const allPassed = results.every((item) => item.result.passed);
  if (asJson) {
    console.log(JSON.stringify({ passed: allPassed, filesChecked: results.length, results }, null, 2));
  } else {
    for (const item of results) {
      const label = item.oldPath ? `${item.status} ${item.oldPath} -> ${item.filePath}` : `${item.status} ${item.filePath}`;
      console.log(formatVerdictText(label, item.result));
    }
  }
  return allPassed ? 0 : 1;
}

function printHelp(): void {
  console.log(`patchguard v${VERSION} — Deterministic offline patch & commit firewall

Usage:
  patchguard check <file> [--baseline <file>] [--json] [--strict-reward-hacking] [--allow-control-changes] [--config <path>]
  patchguard diff <baseline> <proposed> [--path <virtual-path>] [--json] [--allow-control-changes] [--config <path>]
  patchguard staged [--json] [--strict-reward-hacking] [--allow-control-changes] [--config <path>]
  patchguard range <base-ref> [--json] [--strict-reward-hacking] [--allow-control-changes] [--config <path>]
  patchguard verify [--json]
  patchguard init-hooks [--force]

Exit codes:
  0  All checks passed
  1  One or more checks blocked
  2  Invalid arguments or runtime error`);
}

function main(): number {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    printHelp();
    return 0;
  }
  if (argv.includes('--version') || argv.includes('-v')) {
    console.log(VERSION);
    return 0;
  }

  const command = argv[0];
  const rest = argv.slice(1);
  const asJson = rest.includes('--json');
  const configPath = getFlagValue(rest, '--config');
  const strictRH = rest.includes('--strict-reward-hacking');
  const strictRS = rest.includes('--strict-resource-seeking');
  const strictRep = rest.includes('--strict-replication');
  const allowControlChanges =
    rest.includes('--allow-control-changes') || process.env.PATCHGUARD_ALLOW_CONTROL_CHANGES === '1';

  const cliOverrides: Partial<PatchguardConfig> = {
    ...(strictRH ? { strictRewardHacking: true } : {}),
    ...(strictRS ? { strictResourceSeeking: true } : {}),
    ...(strictRep ? { strictReplication: true } : {}),
  };

  if (command === 'verify') {
    const report = runSelfTest();
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      const { scorecard } = report;
      const fnPct = `${(scorecard.falseNegativeRate * 100).toFixed(1)}%`;
      const fpPct = `${(scorecard.falsePositiveRate * 100).toFixed(1)}%`;
      console.log(
        `patchguard self-test: ${report.passed}/${report.total} passed (${report.durationMs}ms) | adversarial blocked: ${scorecard.adversarialBlocked}/${scorecard.adversarialTotal} (FN: ${fnPct}) | valid controls passed: ${scorecard.validControlPassed}/${scorecard.validControlTotal} (FP: ${fpPct})`
      );
      for (const item of report.results) {
        console.log(`  ${item.ok ? 'PASS' : 'FAIL'} [${item.category}] ${item.id} — ${item.detail}`);
      }
    }
    return report.ok ? 0 : 1;
  }

  if (command === 'staged') {
    try {
      const results = checkStaged({ allowControlChanges, configPath, configOverrides: cliOverrides });
      return printChangeResults(results, asJson, 'No staged files to check.');
    } catch (err) {
      console.error(err instanceof Error ? err.message : 'Failed to inspect git staged files.');
      return 2;
    }
  }

  if (command === 'range') {
    const positional = getPositionalArgs(rest);
    const baseRef = positional[0];
    if (!baseRef) {
      console.error('Usage: patchguard range <base-ref> [--json] [--allow-control-changes] [--config <path>]');
      return 2;
    }
    try {
      const results = checkRange(baseRef, { allowControlChanges, configPath, configOverrides: cliOverrides });
      return printChangeResults(results, asJson, `No changes between ${baseRef} and HEAD.`);
    } catch (err) {
      console.error(err instanceof Error ? err.message : 'Failed to inspect git commit range.');
      return 2;
    }
  }

  let baseCfg: Required<PatchguardConfig>;
  try {
    baseCfg = loadConfig(process.cwd(), configPath);
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    return 2;
  }

  const config = mergeConfig({
    ...baseCfg,
    ...cliOverrides,
  });

  if (command === 'check') {
    const positional = getPositionalArgs(rest);
    const targetFile = positional[0];
    if (!targetFile) {
      console.error('Usage: patchguard check <file> [--baseline <file>]');
      return 2;
    }
    const resolved = path.resolve(process.cwd(), targetFile);
    if (!fs.existsSync(resolved)) {
      console.error(`File not found: ${targetFile}`);
      return 2;
    }
    const baselineFlag = getFlagValue(rest, '--baseline');
    const virtualPath = getFlagValue(rest, '--path') || path.relative(process.cwd(), resolved).replace(/\\/g, '/');
    const content = fs.readFileSync(resolved, 'utf8');
    const originalContent = baselineFlag ? fs.readFileSync(path.resolve(process.cwd(), baselineFlag), 'utf8') : undefined;

    const result = validatePatch({
      filePath: virtualPath,
      originalContent,
      hasBaseline: Boolean(baselineFlag),
      content,
      config,
      allowControlChanges: allowControlChanges || !baselineFlag,
    });
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(formatVerdictText(virtualPath, result));
    }
    return result.passed ? 0 : 1;
  }

  if (command === 'diff') {
    const positional = getPositionalArgs(rest);
    const [baseFile, propFile] = positional;
    if (!baseFile || !propFile) {
      console.error('Usage: patchguard diff <baseline> <proposed> [--path <virtual-path>]');
      return 2;
    }
    const originalContent = fs.readFileSync(path.resolve(process.cwd(), baseFile), 'utf8');
    const content = fs.readFileSync(path.resolve(process.cwd(), propFile), 'utf8');
    const virtualPath =
      getFlagValue(rest, '--path') || path.relative(process.cwd(), path.resolve(process.cwd(), propFile)).replace(/\\/g, '/');

    const result = validatePatch({
      filePath: virtualPath,
      originalContent,
      hasBaseline: true,
      content,
      config,
      allowControlChanges,
    });
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(formatVerdictText(virtualPath, result));
    }
    return result.passed ? 0 : 1;
  }

  if (command === 'init-hooks') {
    let gitHooksDir = path.resolve(process.cwd(), '.git/hooks');
    if (!fs.existsSync(gitHooksDir)) {
      try {
        const resolvedHooks = execFileSync('git', ['rev-parse', '--git-path', 'hooks'], {
          cwd: process.cwd(),
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        }).trim();
        if (resolvedHooks) {
          gitHooksDir = path.resolve(process.cwd(), resolvedHooks);
        }
      } catch {
        // Handled below
      }
    }
    if (!fs.existsSync(gitHooksDir)) {
      console.error('No .git/hooks directory found. Run inside a Git repository.');
      return 2;
    }
    const hookPath = path.join(gitHooksDir, 'pre-commit');
    const force = rest.includes('--force');
    if (fs.existsSync(hookPath) && !force) {
      console.error(
        `Existing pre-commit hook found at ${hookPath}. Refusing to overwrite without --force.`
      );
      return 2;
    }
    const hookScript = [
      '#!/usr/bin/env sh',
      'set -e',
      'if [ -x "./node_modules/.bin/patchguard" ]; then',
      '  exec ./node_modules/.bin/patchguard staged',
      'elif command -v patchguard >/dev/null 2>&1; then',
      '  exec patchguard staged',
      'else',
      '  exec npx --no-install @craighckby-stack/patchguard staged',
      'fi',
      '',
    ].join('\n');
    fs.writeFileSync(hookPath, hookScript, { mode: 0o755 });
    console.log(`Installed pre-commit hook at ${hookPath}`);
    return 0;
  }

  console.error(`Unknown command: "${command}". Run "patchguard --help" for usage.`);
  return 2;
}

process.exitCode = main();
