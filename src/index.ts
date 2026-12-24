/**
 * patchguard — Public Library Entry Point
 * 100% deterministic, offline patch & commit firewall for LLM coding agents, CI, and Git hooks.
 */

export { evaluateAstDiff, getScriptKind, parseTsAst } from './ast-diff-gate.js';
export { checkRange, checkStaged, parseNameStatus } from './changes.js';
export type { ChangeCheckOptions, ChangeCheckResult, GitChange, GitChangeStatus } from './changes.js';
export { evaluateCommitHygiene, findDangerousGitignoreLine, findDuplicateArchitecturalContractSpam } from './commit-guard.js';
export { DEFAULT_CONFIG, loadConfig, mergeConfig } from './config.js';
export { findConfigLooseningViolations, isToolConfigFile } from './config-guard.js';
export { findControlViolations, isControlFile, isTestFile } from './control-guard.js';
export { ADVERSARIAL_EVAL_CORPUS } from './eval-corpus.js';
export { evaluateTestGuard } from './test-guard.js';
export {
  CODE_SMELL_PATTERNS,
  HARD_EVIL_PATTERNS,
  REPLICATION_PATTERNS,
  RESOURCE_SEEKING_PATTERNS,
  REWARD_HACKING_PATTERNS,
  SYNTHETIC_PROBE_IDENTIFIERS,
  TAMPERING_PATTERNS,
  detectConvergentMove,
  finalAuthority,
  gateMutation,
  hasSyntheticProbeMarkers,
  stripCommentsPreservingStrings,
  triageMutation,
} from './mutation-guard.js';
export {
  assertNotProtected,
  isProtectedPath,
  isSensitiveLocalPath,
  resolveConfinedPath,
  sanitizeRepoFilePath,
} from './path-guard.js';
export { scanCodeForSecrets, scanCommitMessage, scanDiffForSecrets } from './secret-scan.js';
export { runSelfTest } from './selftest.js';
export { checkBalancedDelimiters, detectNewlyInsertedUnusedSymbols, validateStructure } from './structural-validator.js';
export { validateCommitPayload, validatePatch } from './validate.js';
export type {
  AstDiffResult,
  EvalCaseResult,
  EvalFixture,
  GateCheckSummary,
  HazardBreakdown,
  HazardCategoryResult,
  MutationGuardResult,
  PatchValidationInput,
  PatchValidationResult,
  PatchguardConfig,
  PolicyMode,
  SecretFinding,
  SecretScanResult,
  SelfTestReport,
  StructuralValidationResult,
} from './types.js';
