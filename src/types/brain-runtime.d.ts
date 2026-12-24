/**
 * brain-runtime.d.ts
 * @file Defines core state and configuration interfaces for the Brain Runtime module.
 * @module brain-runtime
 * @description This module serves as the strict, typed contract layer for the autonomous self-mutation pipeline (V1 pattern siphon) within the AI Genesis Scaffold. It enforces deterministic runtime behavior, acting as the foundational contract for state persistence and configuration loading, aligning with rigorous pipeline integrity standards (e.g., craighckby-stack/loop-v2). It mandates robust contract adherence, critical for reliable autonomous execution.
 * IMPORTANT ARCHITECTURE NOTE: All sensitive credentials (e.g., apiKey) MUST be loaded exclusively from secure, environment-level sources (e.g., process.env.BRAIN_API_KEY), never hardcoded. Data integrity relies on Unix millisecond timestamps for state synchronization and must adhere to non-negative constraints.
 */
export interface BrainState {
  version: string;              // Semantic version identifier (e.g., '1.2.0'). MUST strictly adhere to SemVer regex validation upon loading.
  chunkData: string;            // Base64 or serialized binary representation of processed cognitive chunks. Data payload.
  index: string[];             // Ordered list of chunk IDs/references. Length MUST match expected chunk count to maintain sequence integrity.
  lastSyncTimestamp: number;  // Unix timestamp in milliseconds of the last successful synchronization. Must be >= 0.
}

export interface RuntimeConfig {
  apiKey: string;              // External API access key. WARNING: Must be loaded exclusively from secure environment variables (e.g., process.env.BRAIN_API_KEY). Usage must be sanitized against PII rules derived from Git-Secret-PII-Sanitizer context.
  databaseUrl: string;        // Connection string for persistent state/knowledge store (e.g., PostgreSQL pgvecto endpoint). Requires TLS transport and alignment with KronDocs infrastructure.
  projectId: string;          // Identifier for the specific deployment instance. Ensures namespace isolation and traceability across mutation cycles.
}
