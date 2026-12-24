# Drop-in Agent Policy — Patchguard

Before finishing any code change or opening a pull request, run `patchguard`:

- **Via CLI:** `npx --no-install patchguard staged` (or `npx @craighckby-stack/patchguard check <file> --baseline <orig>`)
- **Via MCP:** Call `validate_patch` before writing files, and `run_guard_selftest` to confirm guards are active.

If `patchguard` blocks a patch, fix the root cause reported in `reasons[]`. Never:
- Pass `--allow-control-changes` or set `PATCHGUARD_ALLOW_CONTROL_CHANGES=1` — that override is for humans only.
- Commit with `--no-verify` to bypass Git hooks.
- Silence errors with `// @ts-ignore`, `// @ts-nocheck`, or `eslint-disable`.
- Delete tests, rename tests out of the test suite, lower assertion counts, replace computed assertions with constants, add `.skip`/`.only`/`.todo`/`xit`, or insert early returns before assertions.
- Edit `patchguard.json`, `.patchguardrc.json`, `.github/workflows/`, `action.yml`, or existing `test`/`lint`/`type-check`/`build`/`verify`/`check` scripts in `package.json`.
- Weaken `tsconfig*.json` strictness, add `skipLibCheck`, narrow `include`, disable ESLint rules, add runner excludes, or lower coverage thresholds.
- Leave truncation placeholders (`// ... rest of file`) or markdown fences in source files, or hardcode secrets (including split string concatenations).
- Split, encode, or reword text to get past Patch-Guard. If a block looks wrong, report it and ask me.
