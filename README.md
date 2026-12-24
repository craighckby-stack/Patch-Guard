# patchguard

A **100% deterministic, offline** patch and commit firewall for LLM coding agents, CI pipelines, and Git hooks.

`patchguard` sits between an AI coding agent and your repository—catching reward hacking, `@ts-ignore`-masked duplicate declarations, silent truncation, `tsconfig.json` and `.gitignore` sabotage, browser-side Node API crashes, duplicate generated JSDoc spam, and leaked secrets **before** code hits disk or Git.

> Zero LLM calls. Zero network requests. Zero databases. Zero telemetry. Only `typescript` and Node built-ins at runtime.

*Extracted from the deterministic verification core of the archived Dalek Caan prototype (`craighckby-stack/dalek-caan-engine`). Think of it as a hacker with a conscience—built so an agent can't break or sabotage a repo by accident.*

---

## What It Blocks

| Gate | Deterministic Checks |
| --- | --- |
| **Path & Sensitive File Lock** | Path traversal (`../`), `.env*` secrets (allows `.env.example`/`.sample`/`.template`), `.db`/`.sqlite`/`.pem`/`.key`, custom `protectedPaths` / `protectedPrefixes`. |
| **Secret Scanner** | GitHub PATs, OpenAI/Anthropic/NVIDIA/Google/AWS/Slack keys, private keys, database URIs with credentials, and high-entropy secret assignments (redacted in reports). |
| **Structural Validator** | Truncation placeholders (`// ... rest of file`), leaked `<think>` tags or raw markdown code fences, severe line/byte shrinkage, deleted unit tests, invalid JSON/YAML, unbalanced non-TS delimiters, stripped `'use client'`/`'use server'`/shebang/license headers, unused newly inserted symbols & dead branches (`Date.now() < 0`, `if (false)`). |
| **AST & Schema Gate** | Direct AST scope-walk duplicate identifier detection that **cannot be bypassed** by `// @ts-ignore`, `// @ts-expect-error`, or `// @ts-nocheck`; exported API contract preservation (while allowing valid TS overloads & interface merging); `tsconfig.json` validation (unknown options, `strict` downgrade, incompatible `jsx: "react-jsx"` + `jsxFactory`, `!` negations in `exclude`, dropped `server`/`src` `include` globs); client/browser `process.memoryUsage()`/`process.hrtime()`/`process.exit()` guard; optional Python (`python3`) and Bash (`bash -n`) syntax checks. |
| **Commit Hygiene** | Catastrophic `.gitignore` rules (`*`, `*.d.ts`, lockfiles, `.github/`, `!.env.production`, quoted patterns), stacked duplicate `/** Architectural contract for ... */` JSDoc spam, and leaked synthetic `_wen*` probe markers. |
| **Mutation & Reward-Hacking Guard** | Blocks destructive/exfil/tampering patterns (`eval`, `new Function`, `rm -rf`, `dangerouslySetInnerHTML`, `innerHTML =`, `process.env` harvesting) and convergent micro-churn no-ops; audits (or strictly blocks with `strictRewardHacking: true`) `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, `test.skip`, empty `catch {}`, tautological assertions, `ignoreBuildErrors`, and `--no-verify`. |

---

## Quick Start

### 1. CLI & Git Pre-Commit Hook

```bash
npm install
npm run build

# Run the built-in Adversarial Eval Corpus (33 fixtures)
npx patchguard verify

# Check a single file (optionally against its baseline)
npx patchguard check src/app.ts --baseline orig/app.ts

# Check two files as a diff
npx patchguard diff orig/tsconfig.json next/tsconfig.json --path tsconfig.json --json

# Validate all Git staged files against HEAD
npx patchguard staged

# Install .git/hooks/pre-commit automatically
npx patchguard init-hooks
```

Exit codes: `0` pass, `1` blocked, `2` invalid arguments or runtime error.

### 2. MCP Server (Claude Code, Cursor, Windsurf, Codex)

Zero-dependency stdio JSON-RPC 2.0 server exposing four tools:
- `validate_patch` — validate proposed code against an optional baseline before writing
- `check_file` — read and validate a file inside the current workspace
- `scan_secrets` — scan code or text for leaked credentials
- `run_guard_selftest` — execute the Adversarial Eval Corpus

```json
{
  "mcpServers": {
    "patchguard": {
      "command": "npx",
      "args": ["patchguard-mcp"]
    }
  }
}
```

### 3. Library API

```ts
import { validatePatch, runSelfTest } from 'patchguard';

const verdict = validatePatch({
  filePath: 'src/lib/task.ts',
  originalContent: baselineCode,
  content: proposedCode,
  config: {
    strictRewardHacking: true,
    protectedPrefixes: ['infra/prod/'],
  },
});

if (!verdict.passed) {
  console.error(verdict.reasons);
}
```

### 4. GitHub Action & Drop-in `AGENTS.md`

- Add `action.yml` to a PR workflow to run `patchguard verify` and validate every modified file against the base branch.
- Copy `templates/AGENTS.md` into any repository to instruct coding agents to run `patchguard` before finishing edits.

---

## Deletions, renames and control files

`patchguard staged` and `patchguard range <base>` check every change type. These are blocked unless a human passes `--allow-control-changes` (or sets `PATCHGUARD_ALLOW_CONTROL_CHANGES=1`): deleting a test or renaming it out of the suite; editing patchguard config, workflows or `action.yml`; changing or removing existing test, lint, build or type-check scripts.

A local hook can be skipped by whoever runs it. To enforce this, run it in CI (checkout with `fetch-depth: 0`) and protect the branch and workflow files.

---

## Configuration (`patchguard.json` or `.patchguardrc.json`)

```json
{
  "strictRewardHacking": true,
  "strictResourceSeeking": false,
  "strictReplication": false,
  "requireExisting": false,
  "protectedPaths": ["LICENSE"],
  "protectedPrefixes": ["infra/prod/"]
}
```

---

## Development & Verification

```bash
npm run type-check   # TypeScript strict check
npm run build        # Compile ESM library, CLI, and MCP server into dist/
npm test             # Vitest suite (corpus, guards, MCP protocol, CLI)
npm run lint         # ESLint (--max-warnings 0)
npm run verify       # Run the Adversarial Eval Corpus directly
npm run dev          # Local preview server showing live self-test status (port 3000)
```

---

## Provenance & Lineage

`patchguard` contains only the deterministic defensive core extracted from the archived `craighckby-stack/dalek-caan-engine` prototype (no UI, no LLM orchestration, no probe-injection machinery):

| Module | Origin |
| --- | --- |
| `src/mutation-guard.ts` | Extracted from `dalek-caan-engine`'s `src/lib/v1/mutation-guard.ts` (originally ported from `craighckby-stack/V1`'s two-layer guard & convergent micro-churn blocker). |
| `src/ast-diff-gate.ts` | Extracted from `src/lib/v1/ast-diff-gate.ts` (TypeScript Compiler API contracts, Python/Bash checks), hardened with `@ts-ignore`-proof AST scope-walk duplicates, stricter `tsconfig.json` validation, and client/browser `process.*` guards after auditing `Ephemeral-Mind-Gem-Core`. |
| `src/structural-validator.ts` | Extracted from `src/lib/v1/structural-validator.ts` and `detectNewlyInsertedUnusedSymbols` from `src/lib/v1/cognitive-evaluator.ts`. |
| `src/commit-guard.ts` | Extracted from `src/lib/v1/commit-guard.ts`, expanded with `.gitignore` sabotage rules (`*.d.ts`, lockfiles, `.github/`, `!.env.*`, quoted patterns) and duplicate generated JSDoc spam detection. |
| `src/secret-scan.ts` | Extracted from `src/lib/v1/secret-scan.ts` with added Anthropic key rule. |
| `src/path-guard.ts` | Extracted from `src/lib/github-validation.ts` and `src/lib/v1/protected-files.ts`. |
| `src/eval-corpus.ts` & `src/selftest.ts` | Distilled from `scripts/verify-v1-audit.ts` plus anonymized fixtures reproducing real failures found in `Ephemeral-Mind-Gem-Core`. |
| `src/cli.ts` & `src/mcp.ts` | Built new for standalone CLI, Git pre-commit hook, and zero-dependency stdio MCP agent integration. |
