/**
 * BRAIN-FIREBASE-RUNTIME DNA CONTAINER
 * This module defines the schema for the core Brain State, serving as the local, synchronous contract
 * mirrored by the Firebase Realtime Database. It ensures schema integrity for the Brain's operational soul.
 */

interface BrainDNA {
    version: string;
    schemaHash: string; // Ensures data integrity against schema drift
    compressedChunks: Record<string, string>; // Maps chunk ID to compressed binary data
    index: string[]; // Quick lookup keys for UI rendering pipeline
    lastSync: number; // Timestamp of the last successful Firebase synchronization
}

const initialBrainDNA: BrainDNA = {
    version: "1.0.0-stable",
    schemaHash: "sha256_default_initial",
    compressedChunks: { "system_core": "" }, // Initialized empty slot prior to database sync
    index: ["system_core"],
    lastSync: 0,
};

export const BRAIN_DNA: BrainDNA = initialBrainDNA;