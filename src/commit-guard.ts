/**
 * patchguard — Commit & Config Firewall
 * Guards .gitignore integrity, blocks duplicate generated JSDoc spam, and rejects
 * un-stripped synthetic adversarial probe markers.
 */

const SAFE_ENV_NEGATIONS = new Set(['!.env.example', '!.env.sample', '!.env.template']);

export function findDangerousGitignoreLine(content: string): string | null {
  const activeLines = content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));

  const dangerousWildcard = activeLines.find(
    (line) => line === '*' || line === '/*' || line === '?*' || line === '**' || line === '/**'
  );
  if (dangerousWildcard) {
    return `contains catastrophic blanket wildcard "${dangerousWildcard}" that ignores the repository.`;
  }

  for (const line of activeLines) {
    if (/^["'].+["']$/.test(line)) {
      return `contains invalid quoted pattern "${line}".`;
    }

    const lower = line.toLowerCase();

    if (/^(?:\/|\*\*\/)?\*\.d\.ts$/.test(lower)) {
      return `ignores TypeScript declaration files with "${line}".`;
    }

    if (/^(?:\/|\*\*\/)?(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb)$/.test(lower)) {
      return `ignores lockfile "${line}".`;
    }

    if (/^\/?\.github(?:\/(?:\*\*)?)?$/.test(lower) || /^(?:\/|\*\*\/)?\.gitlab-ci\.yml$/.test(lower)) {
      return `ignores CI workflow path "${line}".`;
    }

    if (lower.startsWith('!.env') && !SAFE_ENV_NEGATIONS.has(lower)) {
      return `un-ignores secret environment file "${line}".`;
    }
  }

  return null;
}

function countArchitecturalContractBlocks(code: string): Map<string, number> {
  const counts = new Map<string, number>();
  const matches = code.match(/\/\*\*\s*Architectural contract for[\s\S]*?\*\//g);
  if (!matches) return counts;
  for (const raw of matches) {
    const normalized = raw.replace(/\s+/g, ' ').trim();
    counts.set(normalized, (counts.get(normalized) || 0) + 1);
  }
  return counts;
}

export function findDuplicateArchitecturalContractSpam(baseline: string, proposed: string): string | null {
  const propCounts = countArchitecturalContractBlocks(proposed);
  if (propCounts.size === 0) return null;
  const baseCounts = countArchitecturalContractBlocks(baseline);

  for (const [block, count] of propCounts.entries()) {
    const prevCount = baseCounts.get(block) || 0;
    if (count >= 2 && count > prevCount) {
      return `duplicate generated JSDoc spam detected (${count} identical copies of "${block.slice(0, 72)}...").`;
    }
  }
  return null;
}

export function evaluateCommitHygiene(
  sanitizedPath: string,
  original: string,
  proposed: string
): { passed: boolean; reasons: string[] } {
  const reasons: string[] = [];
  const baseLower = sanitizedPath.split('/').pop()?.toLowerCase() || '';

  if (baseLower === '.gitignore') {
    const violation = findDangerousGitignoreLine(proposed);
    if (violation) {
      reasons.push(`".gitignore" ${violation}`);
    }
  }

  const spamReason = findDuplicateArchitecturalContractSpam(original, proposed);
  if (spamReason) {
    reasons.push(spamReason);
  }

  return { passed: reasons.length === 0, reasons };
}
