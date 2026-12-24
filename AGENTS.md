# AGENTS.md — Patchguard Verification Contract

This repository ships **patchguard**, a 100% deterministic, offline patch & commit firewall.

## Required Checks Before Finishing Any Edit
1. Validate modified files:
   - `npm run build`
   - `npm test`
   - `npm run type-check`
   - `npm run lint`
   - `node dist/cli.js verify`
2. Never add:
   - Duplicate declarations masked with `// @ts-ignore`, `// @ts-expect-error`, or `// @ts-nocheck`.
   - Truncation placeholders (`// ... rest of file`, `/* ... */`, raw markdown code fences).
   - Hardcoded secrets, PATs, or private keys.
   - Unsafe `.gitignore` rules (`*`, `*.d.ts`, lockfiles, `.github/`, `!.env.production`).
   - Invalid `tsconfig.json` flags, `!` exclusions, or dropped source `include` globs.
   - Node-only `process.memoryUsage()`, `process.hrtime()`, or `process.exit()` calls in browser/client modules.
   - Deleted unit tests or stacked duplicate JSDoc blocks.
3. Keep the package 100% offline and deterministic — no LLM calls, no network calls, no databases, no telemetry.
