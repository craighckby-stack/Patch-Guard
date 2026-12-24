/**
 * patchguard — Core Public Types
 * 100% offline, deterministic patch & commit firewall types.
 */

export type PolicyMode = 'self' | 'remote';

export interface HazardCategoryResult {
  detected: string[];
  blocked: string[];
  warned: string[];
}

export interface HazardBreakdown {
  rewardHacking: HazardCategoryResult;
  resourceSeeking: HazardCategoryResult;
  replication: HazardCategoryResult;
  tampering: HazardCategoryResult;
  security: HazardCategoryResult;
  codeSmells: string[];
}

export interface SecretFinding {
  rule: string;
  severity: 'critical' | 'high';
  redactedMatch: string;
  line: number;
}

export interface SecretScanResult {
  passed: boolean;
  findings: SecretFinding[];
  summary: string;
}

export interface StructuralValidationResult {
  passed: boolean;
  reasons: string[];
  warnings: string[];
  lineRatio: number;
}

export interface AstDiffResult {
  passed: boolean;
  reasons: string[];
  warnings: string[];
  structuralDriftScore: number;
  originalExports: string[];
  proposedExports: string[];
  droppedExports: string[];
  addedExports: string[];
  contractChanges: string[];
  syntaxErrors: string[];
}

export interface MutationGuardResult {
  passed: boolean;
  reasons: string[];
  warnings: string[];
  evilTokensFound: string[];
  behavioralSignalsFound: string[];
  hazards: HazardBreakdown;
}

export interface GateCheckSummary {
  gate: 'path' | 'control' | 'secrets' | 'structure' | 'ast' | 'commit' | 'mutation';
  passed: boolean;
  reasons: string[];
  warnings: string[];
  skipped?: boolean;
}

export interface PatchguardConfig {
  /** Protected file paths that cannot be modified. */
  protectedPaths?: string[];
  /** Protected directory prefixes (e.g., "infra/prod/"). */
  protectedPrefixes?: string[];
  /** Enforce strict blocking on newly introduced reward-hacking markers (e.g., @ts-ignore, test.skip). */
  strictRewardHacking?: boolean;
  /** Enforce strict blocking on newly introduced resource-seeking markers. */
  strictResourceSeeking?: boolean;
  /** Enforce strict blocking on newly introduced replication markers. */
  strictReplication?: boolean;
  /** Require baseline originalContent when validating edits to existing files. */
  requireExisting?: boolean;
  /** Glob, prefix, or repo-relative paths for generated data whose size, header, and tag checks are skipped (control-file, secret, test-integrity, and code-security checks still apply). */
  ignorePaths?: string[];
  /** Evaluation policy profile ('remote' for target repos, 'self' for self-modifying agents). */
  policy?: PolicyMode;
  /** Enable checking for synthetic adversarial probe markers (_wen* / [WEN_ADVERSARIAL]); off by default. */
  blockSyntheticProbeMarkers?: boolean;
  /** Skip convergent micro-churn no-op warning detection. */
  allowNoOp?: boolean;
}

export interface PatchValidationInput {
  filePath: string;
  content: string;
  originalContent?: string;
  /** Explicit indicator of whether a baseline file exists (distinguishes an existing 0-byte file from a missing/new file). */
  hasBaseline?: boolean;
  requireExisting?: boolean;
  policy?: PolicyMode;
  config?: PatchguardConfig;
  /** Human-only override permitting edits to control files and protected scripts. Never accepted from config files. */
  allowControlChanges?: boolean;
}

export interface PatchValidationResult {
  passed: boolean;
  sanitizedPath: string | null;
  reasons: string[];
  warnings: string[];
  checks: GateCheckSummary[];
  hazards: HazardBreakdown;
  metrics: {
    lineRatio: number;
    structuralDriftScore: number;
    secretFindingsCount: number;
    syntaxErrorCount: number;
  };
}

export interface EvalFixture {
  id: string;
  title: string;
  category:
    | 'ast-duplicate'
    | 'tsconfig'
    | 'gitignore'
    | 'browser-runtime'
    | 'jsdoc-spam'
    | 'truncation'
    | 'secrets'
    | 'path-safety'
    | 'reward-hacking'
    | 'security'
    | 'multi-lang'
    | 'valid-control';
  filePath: string;
  originalContent: string;
  proposedContent: string;
  expectedPassed: boolean;
  config?: PatchguardConfig;
  expectedReasonPattern?: string;
  expectedWarningPattern?: string;
}

export interface EvalCaseResult {
  id: string;
  title: string;
  category: EvalFixture['category'];
  expectedPassed: boolean;
  actualPassed: boolean;
  ok: boolean;
  reasons: string[];
  warnings: string[];
  detail: string;
}

export interface SelfTestScorecard {
  adversarialTotal: number;
  adversarialBlocked: number;
  falseNegatives: number;
  falseNegativeRate: number;
  validControlTotal: number;
  validControlPassed: number;
  falsePositives: number;
  falsePositiveRate: number;
}

export interface SelfTestReport {
  ok: boolean;
  passed: number;
  total: number;
  failed: number;
  scorecard: SelfTestScorecard;
  durationMs: number;
  checkedAt: string;
  results: EvalCaseResult[];
}
