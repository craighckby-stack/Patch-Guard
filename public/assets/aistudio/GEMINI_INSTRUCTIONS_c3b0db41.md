# Patch-Guard: implementation instructions for Gemini

## Your role
You are editing `craighckby-stack/Patch-Guard`, a deterministic, offline TypeScript tool that checks changes made by coding agents. Its main job is to **catch an agent cheating to get a passing build**.

## Rules
1. Read each file before editing it. Make small, targeted edits; never return a truncated file or "rest unchanged" comments.
2. No LLM calls or network access in the tool. No new runtime dependencies (only `typescript` and Node built-ins).
3. For every fix, first add a test that fails, then make it pass.
4. Never delete, skip or weaken an existing test or eval fixture to get a pass. Do not add `@ts-ignore` or `eslint-disable`.
5. Do one phase at a time. After each, run `npm run type-check && npm run build && npm test && npm run lint && npm run verify`, show the real output, and stop for review. If you cannot run commands, say so; do not claim they passed.

## Phase 1: change coverage and self-protection
If `src/changes.ts` and `src/control-guard.ts` already exist, the patch is applied: run the checks and go to Phase 2. Otherwise implement:
- `staged` and a new `range <base>` command read `git diff --name-status -z -M` and handle every status, including D, R, C and T.
- Renames are validated against the old file's content.
- Fail closed: an unreadable baseline blocks the file; an unresolvable base exits 2.
- Block test deletion, and tests renamed out of the suite.
- Block edits to patchguard config, `.github/workflows/`, `action.yml`, and changes to existing test/lint/build/type-check scripts.
- Only a human override (`--allow-control-changes` or `PATCHGUARD_ALLOW_CONTROL_CHANGES=1`) allows these. A config file must not be able to grant it.
- `staged`/`range` load config from the baseline commit.
- MCP `validate_patch` uses the file on disk as the baseline when it exists.
- `action.yml` calls `range` with the PR base SHA and fails if it is unavailable.

## Phase 2: replace code regexes with syntax-tree checks
For JS/TS files, move the code rules in `src/mutation-guard.ts` onto the TypeScript AST (reuse the parsing in `src/ast-diff-gate.ts`). Compare baseline and proposed; report only newly added findings.

Must block:
- `eval(s)`, `(0,eval)(s)`, `window['eval'](s)`, `const e = eval; e(s)`
- `new Function(s)` and `Function(s)()`

Must pass:
- `user.profile`, `const p = "/etc/hosts"`, `/a/.exec(s)`
- A README or comment that says not to run `rm -rf /`
- The word `eval` inside a string or comment

Scope path and shell rules to actual file writes and process execution calls, and to shell scripts, workflows and package scripts. Do not apply them to prose.

## Phase 3: detect hollowed-out tests
In `src/structural-validator.ts` or a new `src/test-guard.ts`, using the AST, block when a test file change:
- lowers the number of assertions in any existing test;
- replaces an assertion on a computed value with a constant one, e.g. `expect(add(1,1)).toBe(2)` to `expect(1).toBe(1)`;
- adds `.skip`, `.only`, `.todo`, `xit` or an early `return` before assertions.

Legitimate refactors and new tests must pass. A change to an expected value alone should warn, not block.

## Phase 4: detect loosened settings
- `tsconfig*.json`: block turning off any strictness option, adding `skipLibCheck`, or narrowing `include`.
- ESLint, Vitest and Jest config: block disabled rules, new excludes and lowered coverage thresholds. If a JS config cannot be compared reliably, require human approval.
- Make newly added `@ts-ignore`, `@ts-nocheck` and `eslint-disable` block by default.
- Secret scanner: join adjacent string literals (`"ghp_abc" + "def..."`) before matching.

## Phase 5: make the README true
- `validatePatch` never calls `detectConvergentMove`. Call it for code files with a baseline, respecting `allowNoOp`, or remove the claim.
- `templates/AGENTS.md` is referenced but missing. Add it, and make sure it tells agents never to use the override or `--no-verify`.
- Describe the tool as a guardrail that complements `tsc` and tests. State that it does not catch type errors or wrong logic.
- Lead the README with cheat detection: deleted or hollowed tests, loosened configs, disabled CI.
- Fix any provenance or feature claim you cannot verify in the code.

## Report format after each phase
Files changed, tests added, command output, and anything still not covered.
