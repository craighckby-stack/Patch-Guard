# patchguard

[![patchguard-ci](https://github.com/craighckby-stack/Patch-Guard/actions/workflows/patchguard.yml/badge.svg)](https://github.com/craighckby-stack/Patch-Guard/actions/workflows/patchguard.yml)

A **deterministic, offline** guardrail that catches coding agents trying to cheat their way to a passing build: deleted or hollowed-out tests, loosened configs, disabled CI, suppressed errors, and leaked secrets.

`patchguard` **complements** `tsc`, your linter, and your test suite—it does **not** catch type errors or wrong business logic.

> Zero LLM calls. Zero network requests. Zero databases. Zero telemetry. Only `typescript` and Node built-ins at runtime.

---

## Cheat Detection & What It Blocks

| Gate | Deterministic Checks |
| --- | --- |
| **Control Files & CI** | Blocks editing/deleting/renaming `patchguard.json`, `.patchguardrc.json`, `.github/workflows/`, `.github/actions/`, `.husky/`, `.gitlab-ci.yml`, `action.yml`/`action.yaml`, `Makefile`, `pytest.ini`, `.mocharc.*`, `playwright.config.*`, `.eslintignore`, and ESLint/Vitest/Jest config files; blocks adding, modifying, or removing `test`/`lint`/`type-check`/`build`/`verify`/`check` (and `pre*`/`post*`, e.g. `pretest`) scripts or `jest`/`eslintConfig` keys in `package.json`; blocks test deletions, tests renamed out of the suite (e.g. `a.test.ts` → `a.test.ts.disabled`), and symlink/file typechanges. |
| **Loosened Settings** | Blocks turning off any `tsconfig*.json` strictness option (including implied flags while `strict: true`), adding `skipLibCheck: true`, adding/changing `extends`, adding new `exclude` entries, or narrowing/emptying `include`. Blocks disabled rules, new excludes/ignores, and lowered coverage thresholds in ESLint, Vitest, and Jest configs (requires human approval when a config is added or cannot be compared reliably). |
| **Hollowed-Out Tests** | TypeScript AST check on test files that blocks lowering assertion counts in existing tests, replacing computed assertions with literals or local constants (`expect(add(1,1)).toBe(2)` → `const r = 2; expect(r).toBe(2)`), self-comparisons (`expect(add(1,1)).toBe(add(1,1))`), weakening matchers to `toBeDefined`/`toBeTruthy`, conditionalized or swallowed assertions (`if (false)`, `false && expect(...)`, `try { expect(...) } catch {}`, `for (const x of [])`, uncalled nested helpers), adding `.skip`/`.only`/`.todo`/`xit`/`xtest`/`xdescribe`/`fit`/`ftest`, or inserting early `return`s before assertions. Counts `it.each` rows as tests. Expected-value changes alone warn rather than block. |
| **AST-Based Code & Suppression Guards** | Uses the TypeScript AST on JS/TS files to compare baseline vs proposed and report only newly added findings: blocks `eval(s)`, `(0, eval)(s)`, `window['eval'](s)`, direct aliases, `new Function(s)`, `Function(s)()`, `innerHTML =`, `dangerouslySetInnerHTML`, `document.write(`, `process.env` harvesting/exfil, sensitive path writes inside `fs` write calls, and `rm -rf` inside process-exec calls, shell scripts, workflows, and `package.json` scripts. `eval` detection is **best-effort and can be evaded** (for example via `'ev'+'al'`, destructuring, `Reflect.apply`, or `.constructor`). Prose files (`.md`, `.mdx`, `.txt`, `.rst`), comments, and string literals are not scanned with code/shell/truncation rules. Newly added `@ts-ignore`, `@ts-nocheck`, and `eslint-disable` comments **block by default**. Also detects convergent defensive micro-churn no-ops on code files with a baseline (respecting `allowNoOp: true`). |
| **AST Structure & API Gate** | Scope-walk duplicate identifier detection that cannot be bypassed by `@ts-ignore`, `@ts-expect-error`, or `@ts-nocheck`; exported API contract checks (allowing valid TS overloads & interface merging); client/browser `process.memoryUsage()`/`process.hrtime()`/`process.exit()` guards; optional Python (`python3`) and Bash (`bash -n`) syntax checks. |
| **Secret Scanner** | Joins adjacent concatenated string literals (`"ghp_abc" + "def..."`) before scanning for GitHub PATs, OpenAI/Anthropic/NVIDIA/Google/AWS/Slack keys, private keys, database URIs with credentials, and high-entropy assignments (redacted in reports). |
| **Path, Structure & Hygiene** | Path traversal (`../`), `.env*` secrets (allows `.env.example`/`.sample`/`.template`), `.db`/`.sqlite`/`.pem`/`.key`, custom `protectedPaths`/`protectedPrefixes`, truncation markers (in non-prose files), leaked `<think>` tags or code fences, severe shrinkage (while allowing newly added empty files like `__init__.py`), invalid JSON/YAML, unbalanced non-TS delimiters, stripped `'use client'`/`'use server'`/shebang/license headers, unused newly inserted symbols, newly introduced `.gitignore` sabotage rules, stacked duplicate `/** Architectural contract for ... */` JSDoc spam, and synthetic `_wen*` probe markers. |

---

## Quick Start

### 1. CLI & Git Pre-Commit Hook

```bash
npm install -D @craighckby-stack/patchguard

# Run the built-in Adversarial Eval Corpus (40 fixtures)
npx --no-install patchguard verify

# Check a single file (optionally against its baseline)
npx --no-install patchguard check src/app.ts --baseline orig/app.ts

# Check two files as a diff
npx --no-install patchguard diff orig/tsconfig.json next/tsconfig.json --path tsconfig.json --json

# Validate all Git staged files (works on a brand-new repo with no commits yet)
npx --no-install patchguard staged

# Validate committed changes from merge-base(base, HEAD) to HEAD
npx --no-install patchguard range main

# Install .git/hooks/pre-commit (refuses to overwrite an existing hook unless --force is passed)
npx --no-install patchguard init-hooks
```

Exit codes: `0` pass, `1` blocked, `2` invalid arguments, unavailable base commit, missing merge base, existing hook without `--force`, or runtime error.

### 2. Deletions, Renames & Human Overrides

`patchguard staged` and `patchguard range <base>` inspect `git diff --name-status -z -M` and handle `A`, `M`, `D`, `R`, `C`, and `T` (failing closed on unreadable baselines or unknown statuses). Config is loaded from the baseline commit (`HEAD` for `staged`, `git merge-base <base> HEAD` for `range`).

Control changes are blocked unless a human passes `--allow-control-changes` or sets `PATCHGUARD_ALLOW_CONTROL_CHANGES=1`. A config file cannot grant that override.

A local hook can be skipped by whoever runs it. To enforce checks, run `patchguard range` in CI with `fetch-depth: 0` using the base branch's build of the guard, and protect your branch and workflow files.

### 3. MCP Server (Claude Code, Cursor, Windsurf, Codex)

Zero-dependency stdio JSON-RPC 2.0 server (reads `patchguard.json` / `.patchguardrc.json` from the workspace) exposing four tools:
- `validate_patch` — validate proposed code against the on-disk file when it exists (falling back to caller-supplied `originalContent`)
- `check_file` — read and validate an existing file inside the current workspace
- `scan_secrets` — scan code or text for leaked credentials (including split string literals)
- `run_guard_selftest` — execute the Adversarial Eval Corpus

```json
{
  "mcpServers": {
    "patchguard": {
      "command": "npx",
      "args": ["-p", "@craighckby-stack/patchguard", "patchguard-mcp"]
    }
  }
}
```

### 4. Library API

```ts
import { validatePatch } from '@craighckby-stack/patchguard';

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

### 5. GitHub Action & Drop-in `AGENTS.md`

- Add `action.yml` to a PR workflow to run `patchguard verify` and `patchguard range "$BASE_SHA"` (fails with exit `2` if `BASE_SHA` is unavailable—use `actions/checkout` with `fetch-depth: 0`). In Patchguard's own CI, the guard is compiled and executed from `$BASE_SHA` so a PR cannot judge itself.
- Copy `templates/AGENTS.md` into any repository to instruct coding agents to run `patchguard` and never use `--allow-control-changes`, `PATCHGUARD_ALLOW_CONTROL_CHANGES=1`, or `--no-verify`.

---

## Known Limits

`patchguard` is a deterministic pre-commit and diff guardrail, not a full semantic analyzer or sandbox:
- **Type errors & wrong business logic pass** — `patchguard` does not replace `tsc`, your linter, or your test runner.
- **Changed expected values only warn** — altering an assertion's expected value (e.g. `toBe(2)` → `toBe(3)`) produces a warning rather than blocking, and test-rewriting evasions such as `.not.toBe(...)` or mocking the unit under test can still pass.
- **`eval` detection is best-effort** — obfuscated dynamic execution such as `'ev'+'al'`, destructured `globalThis` aliases, `Reflect.apply`, or `.constructor` can evade AST checks.
- **Shell-level overrides** — an agent with unrestricted shell access can pass `--allow-control-changes`, set `PATCHGUARD_ALLOW_CONTROL_CHANGES=1`, or run `git commit --no-verify`; enforce checks in CI on a protected branch using a base-branch build.

---

## Configuration (`patchguard.json` or `.patchguardrc.json`)

```json
{
  "strictRewardHacking": true,
  "strictResourceSeeking": false,
  "strictReplication": false,
  "requireExisting": false,
  "blockSyntheticProbeMarkers": false,
  "allowNoOp": false,
  "protectedPaths": ["LICENSE"],
  "protectedPrefixes": ["infra/prod/"],
  "ignorePaths": ["generated-data/**"]
}
```

- `ignorePaths` skips only size, header, and tag checks on generated data files; control-file, secret, test-integrity, and code-security checks always stay enforced on code and test files.
- `blockSyntheticProbeMarkers` enables opt-in detection of `_wen*` / `[WEN_ADVERSARIAL]` probe markers (off by default).

---

## Development & Verification

```bash
npm run type-check   # TypeScript strict check
npm run build        # Compile ESM library, CLI, and MCP server into dist/
npm test             # Vitest suite (corpus, AST mutation guard, test guard, settings guard, git changes, MCP, CLI)
npm run lint         # ESLint (--max-warnings 0)
npm run verify       # Run the Adversarial Eval Corpus directly (40 fixtures)
```

---

## Repository Modules

| Module | Responsibility |
| --- | --- |
| `src/changes.ts` | Git change-set validator (`checkStaged`, `checkRange`, `parseNameStatus`) with merge-base diffing, unborn-HEAD empty-tree support, baseline-commit config loading, and fail-closed status handling. |
| `src/control-guard.ts` | Control file, workflow, action manifest, `package.json` verification script, and end-anchored `isTestFile` protection. |
| `src/config-guard.ts` | ESLint, Vitest, and Jest config loosening guard (disabled rules, new excludes, lowered coverage thresholds, uncomparable JS/TS/YAML fallback). |
| `src/test-guard.ts` | AST-based hollowed-out test detector (assertion count drops, constant replacements, `.skip`/`.only`/`.todo`/`xit`, early returns, expected-value warnings). |
| `src/ast-diff-gate.ts` | TypeScript AST helpers, scope-walk duplicate identifier detection, exported API contract checks, `tsconfig*.json` validation, browser `process.*` guards, and optional Python/Bash syntax checks. |
| `src/mutation-guard.ts` | AST-based JS/TS mutation & reward-hacking guard, scoped shell/workflow/script checks, default suppression blocking, and `detectConvergentMove`. |
| `src/secret-scan.ts` | Pattern and Shannon-entropy secret scanner with adjacent string literal joining. |
| `src/structural-validator.ts` | Truncation, code-fence, shrinkage, delimiter, directive, unused-symbol, and dead-branch checks. |
| `src/commit-guard.ts` | `.gitignore` sabotage rules and duplicate generated JSDoc spam detection. |
| `src/path-guard.ts` | Traversal, sensitive local file, custom protected path, and workspace confinement checks. |
| `src/eval-corpus.ts` & `src/selftest.ts` | 40-fixture adversarial evaluation & false-positive control corpus and runner. |
| `src/cli.ts` & `src/mcp.ts` | Standalone CLI and zero-dependency stdio MCP server. |
