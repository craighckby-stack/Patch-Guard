/**
 * patchguard — Path & Protected File Guard
 * Blocks traversal escapes, disallowed characters, secret env files, and local database artifacts.
 */

import path from 'node:path';
import { isControlFile, isPackageJson, isTestFile } from './control-guard.js';
import type { PatchguardConfig } from './types.js';

const NON_SECRET_ENV_TEMPLATES = new Set(['.env.example', '.env.sample', '.env.template']);
const BLOCKED_CONFINED_SEGMENTS = new Set(['.git', 'node_modules', '.next', 'dist', 'build', '__pycache__', '.svn']);
const CODE_OR_SCRIPT_EXT_RE =
  /\.(?:[cm]?[jt]sx?|d\.[cm]?ts|py|pyw|sh|bash|zsh|fish|ps1|psm1|bat|cmd|go|rs|java|kt|kts|rb|php|cs|fs|c|cc|cpp|cxx|h|hh|hpp|hxx|swift|scala|lua|pl|pm|r|dart|ex|exs|erl|vue|svelte|astro|sol)$/i;

export function sanitizeRepoFilePath(filePath: unknown): string | null {
  if (typeof filePath !== 'string') return null;
  const raw = filePath.trim();
  if (!raw || raw.length > 1024) return null;
  if (/[\0\\?#\r\n]/.test(raw)) return null;

  const stripped = raw.replace(/^\/+|\/+$/g, '');
  if (!stripped) return null;

  const segments = stripped.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') {
      return null;
    }
  }
  return segments.join('/');
}

export function isSensitiveLocalPath(cleanPath: string): boolean {
  const lower = cleanPath.toLowerCase();
  const base = lower.split('/').pop() || '';
  if ((base === '.env' || base.startsWith('.env.')) && !NON_SECRET_ENV_TEMPLATES.has(base)) {
    return true;
  }
  if (
    lower.endsWith('.db') ||
    lower.endsWith('.db-wal') ||
    lower.endsWith('.db-shm') ||
    lower.endsWith('.sqlite') ||
    lower.endsWith('.sqlite3') ||
    lower.endsWith('.pem') ||
    lower.endsWith('.key')
  ) {
    return true;
  }
  return false;
}

function globToRegExp(pattern: string): RegExp {
  let out = '^';
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === '*' && pattern[i + 1] === '*') {
      if (pattern[i + 2] === '/') {
        out += '(?:.+/)?';
        i += 3;
      } else {
        out += '.*';
        i += 2;
      }
      continue;
    }
    if (ch === '*') {
      out += '[^/]*';
      i += 1;
      continue;
    }
    if (ch === '?') {
      out += '[^/]';
      i += 1;
      continue;
    }
    out += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    i += 1;
  }
  out += '$';
  return new RegExp(out);
}

export function matchesPathPattern(cleanPath: string, rawPattern: string): boolean {
  const normalized = rawPattern.trim().replace(/\\/g, '/').replace(/^\/+/, '');
  if (!normalized) return false;

  if (normalized.includes('*') || normalized.includes('?')) {
    return globToRegExp(normalized).test(cleanPath);
  }
  if (normalized.endsWith('/')) {
    return cleanPath.startsWith(normalized);
  }
  return cleanPath === normalized || cleanPath.startsWith(`${normalized}/`);
}

export function isIgnoredContentPath(filePath: string, config?: PatchguardConfig): boolean {
  const clean = sanitizeRepoFilePath(filePath);
  if (!clean || !config?.ignorePaths || config.ignorePaths.length === 0) return false;
  return config.ignorePaths.some((pattern) => matchesPathPattern(clean, pattern));
}

export function isCodeOrTestFile(filePath: string): boolean {
  const clean = sanitizeRepoFilePath(filePath);
  if (!clean) return false;
  if (isTestFile(clean) || isControlFile(clean) || isPackageJson(clean)) {
    return true;
  }
  const base = clean.split('/').pop()?.toLowerCase() || '';
  if (base === '.gitignore' || base === 'tsconfig.json' || /^tsconfig\..+\.json$/i.test(base)) {
    return true;
  }
  return CODE_OR_SCRIPT_EXT_RE.test(clean);
}

export function isIgnoredGeneratedDataPath(filePath: string, config?: PatchguardConfig): boolean {
  return isIgnoredContentPath(filePath, config) && !isCodeOrTestFile(filePath);
}

export function isProtectedPath(filePath: string, config?: PatchguardConfig): boolean {
  const clean = sanitizeRepoFilePath(filePath);
  if (!clean) return true;
  if (isSensitiveLocalPath(clean)) return true;

  if (config?.protectedPaths?.includes(clean)) {
    return true;
  }
  if (config?.protectedPrefixes?.some((prefix) => clean.startsWith(prefix.replace(/^\/+/, '')))) {
    return true;
  }
  return false;
}

export function assertNotProtected(
  filePath: string,
  config?: PatchguardConfig
): { allowed: boolean; sanitizedPath: string | null; reason: string } {
  const clean = sanitizeRepoFilePath(filePath);
  if (!clean) {
    return {
      allowed: false,
      sanitizedPath: null,
      reason: `Invalid or unsafe file path "${String(filePath)}".`,
    };
  }
  if (isSensitiveLocalPath(clean)) {
    return {
      allowed: false,
      sanitizedPath: clean,
      reason: `Sensitive local path "${clean}" cannot be modified.`,
    };
  }
  if (isProtectedPath(clean, config)) {
    return {
      allowed: false,
      sanitizedPath: clean,
      reason: `Protected path violation: "${clean}" is locked by patchguard policy.`,
    };
  }
  return {
    allowed: true,
    sanitizedPath: clean,
    reason: 'Path clearance passed.',
  };
}

export function resolveConfinedPath(projectRoot: string, rawPath: string): string | null {
  const cleanPath = sanitizeRepoFilePath(rawPath);
  if (!cleanPath || isSensitiveLocalPath(cleanPath)) return null;

  const segments = cleanPath.split('/');
  if (segments.some((seg) => BLOCKED_CONFINED_SEGMENTS.has(seg.toLowerCase()))) {
    return null;
  }

  const resolvedRoot = path.resolve(projectRoot);
  const resolvedTarget = path.resolve(resolvedRoot, cleanPath);
  if (!resolvedTarget.startsWith(resolvedRoot + path.sep)) {
    return null;
  }
  return resolvedTarget;
}
