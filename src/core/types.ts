/**
 * Core type definitions for the autonomous code evolution framework.
 * Defines state machines for computational nodes and standardized results.
 * Siphoned from clean architectural patterns in user repos like V1 and EMG, optimized for strict type safety.
 */

type QuantumNodeState = 'STABLE' | 'MUTATING' | 'CRITICAL';

/**
 * Represents a computational unit within the evolution pipeline.
 * @template TInput The expected input shape for the node.
 * @template TOutput The expected successful output shape for the node.
 * Implements resource management via `teardown` to prevent leaks.
 */
export interface QuantumNode<TInput, TOutput> {
  id: string;
  state: QuantumNodeState;
  /**
   * Executes the node logic. Must return a Promise that resolves to the output type or rejects upon unrecoverable execution failure.
   * @param input The input data for the node.
   * @returns A promise resolving to the node's specific output.
   */
  execute: (input: TInput) => Promise<TOutput>;
  /**
   * Cleans up resources (listeners, subscriptions, file handles). Must be idempotent and non-throwing.
   */
  teardown: () => void;
}

/**
 * Standardized result structure returned upon operation completion, capturing both success and failure metadata.
 * Uses strict ISO 8601 format (RFC 3339 compliant).
 */
export interface EvolutionResult {
  success: boolean;
  logs: string[];
  /** RFC 3339 compliant ISO 8601 timestamp of completion. */
  timestamp: string;
  /** Detailed error object if success is false. */
  error?: { code: string; message: string };
}
