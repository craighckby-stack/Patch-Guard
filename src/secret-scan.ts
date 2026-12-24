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

const PLACEHOLDER_RE = /(?:MY_[A-Z0-9_]+|YOUR_[A-Z0-9_]+|example|placeholder|dummy|redacted|sample|test_key|xxxx)/i;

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

export function scanCodeForSecrets(code: string, filePath?: string): SecretScanResult {
  if (!code) {
    return { passed: true, findings: [], summary: 'No content to scan.' };
  }
  const normalizedPath = (filePath || '').toLowerCase();
  if (normalizedPath.endsWith('.env.example') || normalizedPath.endsWith('.env.sample') || normalizedPath.endsWith('.env.template')) {
    return { passed: true, findings: [], summary: 'Example env template allowed.' };
  }

  const findings: SecretFinding[] = [];
  const normalizedCode = joinAdjacentStringLiterals(code);
  const lines = normalizedCode.split('\n');

  lines.forEach((lineText, idx) => {
    if (PLACEHOLDER_RE.test(lineText)) return;

    for (const rule of SECRET_RULES) {
      rule.pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.pattern.exec(lineText)) !== null) {
        findings.push({
          rule: rule.name,
          severity: rule.severity,
          redactedMatch: redactToken(match[0]),
          line: idx + 1,
        });
      }
    }

    const assignMatch = lineText.match(
      /\b(?:api[_-]?key|secret|token|password|private[_-]?key)\b\s*[:=]\s*['"]([A-Za-z0-9+/=_-]{24,})['"]/i
    );
    if (assignMatch && assignMatch[1] && !assignMatch[1].startsWith('process.env')) {
      const candidate = assignMatch[1];
      if (shannonEntropy(candidate) >= 3.8) {
        findings.push({
          rule: 'High-Entropy Credential Literal',
          severity: 'high',
          redactedMatch: redactToken(candidate),
          line: idx + 1,
        });
      }
    }
  });

  return {
    passed: findings.length === 0,
    findings,
    summary:
      findings.length === 0
        ? 'No secrets detected.'
        : `Blocked ${findings.length} potential secret(s): ${findings.map((f) => `${f.rule}@L${f.line}`).join(', ')}`,
  };
}

export function scanDiffForSecrets(original: string, proposed: string, filePath?: string): SecretScanResult {
  const proposedScan = scanCodeForSecrets(proposed, filePath);
  if (proposedScan.passed) return proposedScan;
  const originalScan = scanCodeForSecrets(original, filePath);
  const preExisting = new Set(originalScan.findings.map((f) => `${f.rule}:${f.redactedMatch}`));
  const newlyIntroduced = proposedScan.findings.filter((f) => !preExisting.has(`${f.rule}:${f.redactedMatch}`));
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
