/**
 * patchguard — Control File & Test Suite Guard
 * Protects patchguard config, CI workflows, GitHub Action manifests,
 * test files, and verification scripts in package.json from agent tampering.
 */

const CONTROL_CONFIG_FILES = new Set(['patchguard.json', '.patchguardrc.json']);
const ACTION_MANIFEST_FILES = new Set(['action.yml', 'action.yaml']);
const PROTECTED_SCRIPT_RE = /^(?:(?:pre|post)?(?:test|lint|type-?check|build|verify|check))(?:[:_-].*)?$/i;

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
  if (lower.startsWith('.github/workflows/') || lower.startsWith('.github/actions/')) return true;
  return false;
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

  if (isPackageJson(normalized) && originalContent.trim().length > 0 && originalContent !== proposedContent) {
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
    }
  }

  return violations;
}
