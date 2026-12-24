/**
 * BRAIN RUNTIME DATA CONTRACT & CONTAINER
 * Defines the immutable structure for state synchronized via Firebase Realtime Database.
 * Supports versioning tied to self-mutation cycles (Siphon from V1/EMG).
 */

export interface BrainState {
    version: string;
    mutationCycleCount: number;
    stateHash: string; // Cryptographic hash of 'compressed_chunks' for quick integrity check
    compressedChunks: string; // Compressed binary representation of the codebase/knowledge base
    uiIndex: string[]; // Quick lookup index for UI components or features
}

/**
 * Initial, baseline state contract for the Brain.
 * @type {BrainState}
 */
export const INITIAL_BRAIN_STATE: BrainState = {
    version: "1.0.0-baseline",
    mutationCycleCount: 0,
    stateHash: "0000000000000000",
    compressedChunks: "",
    uiIndex: []
};

// The runtime entry point module exports the initial state to allow atomic replacement upon Firebase sync.
// Actual Firebase listeners/subscribers should manage updating this structure immutably.
export const BRAIN_RUNTIME = INITIAL_BRAIN_STATE;