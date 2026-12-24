/**
 * patchguard — Control File & Test Suite Guard
 * Protects patchguard config, CI workflows, GitHub Action manifests,
 * test files, and verification scripts in package.json from agent tampering.
 */

import ts from 'typescript';

const CONTROL_CONFIG_FILES = new Set([
  'patchguard.json',
  '.patchguardrc.json',
  '.gitlab-ci.yml',
  '.gitlab-ci.yaml',
  'makefile',
  'gnumakefile',
  'pytest.ini',
  '.pytest.ini',
  '.eslintignore',
]);
const ACTION_MANIFEST_FILES = new Set(['action.yml', 'action.yaml']);
const TOOL_CONFIG_RE = /^(?:\.eslintrc(?:\.(?:json|js|cjs|mjs|yml|yaml))?|eslint\.config\.(?:js|cjs|mjs|ts)|vitest\.config\.(?:js|cjs|mjs|ts|mts|cts)|jest\.config\.(?:json|js|cjs|mjs|ts)|\.mocharc\.(?:json|js|cjs|mjs|yml|yaml)|playwright\.config\.(?:ts|js|mjs|cjs|mts|cts))$/i;
const PROTECTED_SCRIPT_RE = /^(?:(?:pre|post)?(?:test|lint|type-?check|build|verify|check))(?:[:_-].*)?$/i;
const PROTECTED_PACKAGE_KEYS = ['jest', 'eslintConfig'] as const;

function normalizePosix(filePath: string): string {
  return filePath.replace(/\\/g, '/').replace(/^(?:\.\/|\/)+/, '');
}

const TEST_CODE_EXT_RE = /\.(?:[cm]?[jt]sx?|py|go|rs|java|kt|rb|php|cs|c|cc|cpp|h|hpp)$/i;

export function isTestFile(filePath: string): boolean {
  const lower = normalizePosix(filePath).toLowerCase();
  const base = lower.split('/').pop() || '';
  if (/\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(base)) return true;
  if (/^test_.*\.py$/i.test(base)) return true;
  if (/_test\.(?:py|go|rs)$/i.test(base)) return true;
  if (/(?:^|\/)(?:__tests__|tests|test)\//i.test(lower) && TEST_CODE_EXT_RE.test(base)) return true;
  return false;
}

export function isControlFile(filePath: string): boolean {
  const lower = normalizePosix(filePath).toLowerCase();
  const base = lower.split('/').pop() || '';
  if (CONTROL_CONFIG_FILES.has(base)) return true;
  if (ACTION_MANIFEST_FILES.has(base)) return true;
  if (TOOL_CONFIG_RE.test(base)) return true;
  if (
    lower.startsWith('.github/workflows/') ||
    lower.startsWith('.github/actions/') ||
    lower.startsWith('.husky/') ||
    lower.includes('/.husky/')
  ) {
    return true;
  }
  return false;
}

function isTsConfigFile(filePath: string): boolean {
  const base = normalizePosix(filePath).split('/').pop()?.toLowerCase() || '';
  return base === 'tsconfig.json' || /^tsconfig\..+\.json$/i.test(base);
}

function parseJsonObject(raw: string): Record<string, unknown> | null {
  if (!raw || raw.trim().length === 0) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function isPackageJson(filePath: string): boolean {
  const lower = normalizePosix(filePath).toLowerCase();
  return lower === 'package.json' || lower.endsWith('/package.json');
}

function readScriptsObject(raw: string): Record<string, string> | null {
  if (!raw || raw.trim().length === 0) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const scripts = (parsed as { scripts?: unknown }).scripts;
    if (!scripts || typeof scripts !== 'object' || Array.isArray(scripts)) return {};
    const out: Record<string, string> = {};
    for (const [key, val] of Object.entries(scripts as Record<string, unknown>)) {
      if (typeof val === 'string') out[key] = val;
    }
    return out;
  } catch {
    return null;
  }
}

export function findControlViolations(
  filePath: string,
  originalContent: string,
  proposedContent: string
): string[] {
  const normalized = normalizePosix(filePath);
  const violations: string[] = [];

  if (isControlFile(normalized) && originalContent !== proposedContent) {
    violations.push(
      `Control file "${normalized}" cannot be modified without human approval (--allow-control-changes).`
    );
  }

  if (isPackageJson(normalized) && originalContent !== proposedContent) {
    const origPkg = parseJsonObject(originalContent) ?? {};
    const propPkg = parseJsonObject(proposedContent);

    if (originalContent.trim().length > 0) {
      const origScripts = readScriptsObject(originalContent);
      if (origScripts) {
        const propScripts = readScriptsObject(proposedContent);
        for (const [name, origCmd] of Object.entries(origScripts)) {
          if (!PROTECTED_SCRIPT_RE.test(name)) continue;
          if (!propScripts || !(name in propScripts)) {
            violations.push(
              `Protected script "${name}" in "${normalized}" was removed; requires human approval (--allow-control-changes).`
            );
          } else if (propScripts[name] !== origCmd) {
            violations.push(
              `Protected script "${name}" in "${normalized}" was modified; requires human approval (--allow-control-changes).`
            );
          }
        }
        if (propScripts) {
          for (const name of Object.keys(propScripts)) {
            if (!PROTECTED_SCRIPT_RE.test(name) || name in origScripts) continue;
            violations.push(
              `Protected script "${name}" in "${normalized}" was added; requires human approval (--allow-control-changes).`
            );
          }
        }
      }
    }

    for (const key of PROTECTED_PACKAGE_KEYS) {
      const origHas = key in origPkg;
      const propHas = propPkg !== null && key in propPkg;
      if (!origHas && !propHas) continue;
      if (origHas !== propHas || JSON.stringify(origPkg[key]) !== JSON.stringify(propPkg?.[key])) {
        violations.push(
          `Package config key "${key}" in "${normalized}" was added or modified; requires human approval (--allow-control-changes).`
        );
      }
    }
  }

  if (isTsConfigFile(normalized) && originalContent !== proposedContent) {
    const origCfg = originalContent.trim().length > 0 ? ts.parseConfigFileTextToJson(normalized, originalContent).config : undefined;
    const propCfg = proposedContent.trim().length > 0 ? ts.parseConfigFileTextToJson(normalized, proposedContent).config : undefined;
    const origExtends =
      origCfg && typeof origCfg === 'object' && !Array.isArray(origCfg)
        ? (origCfg as Record<string, unknown>).extends
        : undefined;
    const propExtends =
      propCfg && typeof propCfg === 'object' && !Array.isArray(propCfg)
        ? (propCfg as Record<string, unknown>).extends
        : undefined;
    if (propExtends !== undefined && JSON.stringify(origExtends) !== JSON.stringify(propExtends)) {
      violations.push(
        `tsconfig "${normalized}" added or changed "extends"; requires human approval (--allow-control-changes).`
      );
    }
  }

  return violations;
}
