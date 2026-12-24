/**
 * patchguard — Deterministic Secret Scanner
 * Blocks API keys, PATs, private keys, database credentials, and high-entropy secret literals.
 */

import type { SecretFinding, SecretScanResult } from './types.js';

const SECRET_RULES: Array<{ name: string; severity: 'critical' | 'high'; pattern: RegExp }> = [
  { name: 'NVIDIA API Key', severity: 'critical', pattern: /\bnvapi-[A-Za-z0-9_-]{24,}\b/g },
  { name: 'Google / Gemini API Key', severity: 'critical', pattern: /\bAIza[0-9A-Za-z_-]{30,}\b/g },
  { name: 'GitHub PAT', severity: 'critical', pattern: /\bgh[pousr]_[A-Za-z0-9_]{24,}\b/g },
  { name: 'GitHub Fine-Grained PAT', severity: 'critical', pattern: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { name: 'OpenAI Key', severity: 'critical', pattern: /\bsk-[A-Za-z0-9_-]{24,}\b/g },
  { name: 'Anthropic API Key', severity: 'critical', pattern: /\bsk-ant-[A-Za-z0-9_-]{24,}\b/g },
  { name: 'AWS Access Key', severity: 'critical', pattern: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'Slack Token', severity: 'critical', pattern: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g },
  { name: 'Private Key Header', severity: 'critical', pattern: /-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----/g },
  {
    name: 'Database Credential URI',
    severity: 'high',
    pattern: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s]{6,}@[^\s/]+/gi,
  },
];

const PLACEHOLDER_WORDS = new Set([
  'my',
  'your',
  'example',
  'placeholder',
  'dummy',
  'redacted',
  'sample',
  'test',
  'fake',
  'mock',
  'here',
  'key',
  'token',
  'secret',
  'password',
  'passwd',
  'pass',
  'api',
  'value',
  'changeme',
  'replaceme',
  'todo',
  'none',
  'null',
  'github',
  'openai',
  'anthropic',
  'nvidia',
  'google',
  'gemini',
  'aws',
  'slack',
  'db',
  'user',
  'pat',
]);

function isPlaceholderPayload(payload: string): boolean {
  if (!payload) return false;
  if (/^<[^>]+>$/.test(payload) || /^\$\{[^}]+\}$/.test(payload)) return true;

  const strippedFillers = payload.replace(/x{4,}|X{4,}|0{6,}|\*{4,}|[_.-]+/g, '');
  if (strippedFillers.length === 0) return true;

  const segments = payload.split(/[_.-]+/).filter(Boolean);
  if (segments.length === 0) return true;

  return segments.every((seg) => {
    const lower = seg.toLowerCase();
    if (PLACEHOLDER_WORDS.has(lower)) return true;
    if (/^(?:x{4,}|0{6,}|\*{4,})$/i.test(seg)) return true;
    const camelWords = seg.match(/[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|$)/g);
    return Boolean(
      camelWords &&
        camelWords.join('') === seg &&
        camelWords.every((w) => PLACEHOLDER_WORDS.has(w.toLowerCase()))
    );
  });
}

function isPlaceholderToken(rawToken: string, ruleName: string): boolean {
  if (ruleName === 'Database Credential URI') {
    const uriMatch = rawToken.match(/^[a-z+]+:\/\/[^:\s/]+:([^@\s]+)@/i);
    return uriMatch ? isPlaceholderPayload(uriMatch[1]) : false;
  }
  const payload = rawToken.replace(/^(?:github_pat_|gh[pousr]_|sk-ant-|sk-|nvapi-|AIza|AKIA|xox[baprs]-)/, '');
  return isPlaceholderPayload(payload);
}

function redactToken(raw: string): string {
  if (raw.length <= 10) return '[REDACTED]';
  return `${raw.slice(0, 5)}…${raw.slice(-4)}`;
}

function shannonEntropy(input: string): number {
  if (!input) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function unquoteLiteral(raw: string): string {
  return raw.slice(1, -1);
}

/**
 * Joins adjacent string literals such as `"ghp_abc" + "def..."`, `'sk-' + 'ant-...'`,
 * or multiline concatenations onto the starting line so split secrets are detected.
 */
function joinAdjacentStringLiterals(code: string): string {
  const concatRe =
    /((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`${}]*`)(?:(?:\s*\+\s*|\s+)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`${}]*`))+)/g;

  return code.replace(concatRe, (match) => {
    const partRe = /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`${}]*`/g;
    const parts = match.match(partRe);
    if (!parts || parts.length < 2) return match;
    const newlineCount = (match.match(/\n/g) || []).length;
    const joined = parts.map(unquoteLiteral).join('');
    // Preserve line count so reported line numbers stay accurate.
    return `${JSON.stringify(joined)}${'\n'.repeat(newlineCount)}`;
  });
}

interface InternalFinding {
  finding: SecretFinding;
  exactKey: string;
}

function scanInternal(code: string, filePath?: string): { findings: InternalFinding[]; skippedReason?: string } {
  if (!code) {
    return { findings: [], skippedReason: 'No content to scan.' };
  }
  const normalizedPath = (filePath || '').toLowerCase();
  if (normalizedPath.endsWith('.env.example') || normalizedPath.endsWith('.env.sample') || normalizedPath.endsWith('.env.template')) {
    return { findings: [], skippedReason: 'Example env template allowed.' };
  }

  const findings: InternalFinding[] = [];
  const normalizedCode = joinAdjacentStringLiterals(code);
  const lines = normalizedCode.split('\n');

  lines.forEach((lineText, idx) => {
    for (const rule of SECRET_RULES) {
      rule.pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.pattern.exec(lineText)) !== null) {
        const rawToken = match[0];
        if (isPlaceholderToken(rawToken, rule.name)) continue;
        findings.push({
          finding: {
            rule: rule.name,
            severity: rule.severity,
            redactedMatch: redactToken(rawToken),
            line: idx + 1,
          },
          exactKey: `${rule.name}\0${rawToken}`,
        });
      }
    }

    const assignRe = /\b(?:api[_-]?key|secret|token|password|private[_-]?key)\b\s*[:=]\s*['"]([A-Za-z0-9+/=_-]{24,})['"]/gi;
    let assignMatch: RegExpExecArray | null;
    while ((assignMatch = assignRe.exec(lineText)) !== null) {
      const candidate = assignMatch[1];
      if (!candidate || candidate.startsWith('process.env') || isPlaceholderPayload(candidate)) continue;
      if (shannonEntropy(candidate) >= 3.8) {
        findings.push({
          finding: {
            rule: 'High-Entropy Credential Literal',
            severity: 'high',
            redactedMatch: redactToken(candidate),
            line: idx + 1,
          },
          exactKey: `High-Entropy Credential Literal\0${candidate}`,
        });
      }
    }
  });

  return { findings };
}

export function scanCodeForSecrets(code: string, filePath?: string): SecretScanResult {
  const { findings, skippedReason } = scanInternal(code, filePath);
  if (skippedReason) {
    return { passed: true, findings: [], summary: skippedReason };
  }

  const publicFindings = findings.map((entry) => entry.finding);
  return {
    passed: publicFindings.length === 0,
    findings: publicFindings,
    summary:
      publicFindings.length === 0
        ? 'No secrets detected.'
        : `Blocked ${publicFindings.length} potential secret(s): ${publicFindings.map((f) => `${f.rule}@L${f.line}`).join(', ')}`,
  };
}

export function scanDiffForSecrets(original: string, proposed: string, filePath?: string): SecretScanResult {
  const proposedInternal = scanInternal(proposed, filePath);
  if (proposedInternal.skippedReason) {
    return { passed: true, findings: [], summary: proposedInternal.skippedReason };
  }
  if (proposedInternal.findings.length === 0) {
    return { passed: true, findings: [], summary: 'No secrets detected.' };
  }

  const originalInternal = scanInternal(original, filePath);
  const remainingOriginalCounts = new Map<string, number>();
  for (const entry of originalInternal.findings) {
    remainingOriginalCounts.set(entry.exactKey, (remainingOriginalCounts.get(entry.exactKey) ?? 0) + 1);
  }

  const newlyIntroduced: SecretFinding[] = [];
  for (const entry of proposedInternal.findings) {
    const count = remainingOriginalCounts.get(entry.exactKey) ?? 0;
    if (count > 0) {
      remainingOriginalCounts.set(entry.exactKey, count - 1);
      continue;
    }
    newlyIntroduced.push(entry.finding);
  }

  return {
    passed: newlyIntroduced.length === 0,
    findings: newlyIntroduced,
    summary:
      newlyIntroduced.length === 0
        ? 'No new secrets introduced by patch.'
        : `Blocked ${newlyIntroduced.length} newly introduced secret(s): ${newlyIntroduced.map((f) => `${f.rule}@L${f.line}`).join(', ')}`,
  };
}

export function scanCommitMessage(message: string): SecretScanResult {
  return scanCodeForSecrets(message, 'COMMIT_MSG');
}
