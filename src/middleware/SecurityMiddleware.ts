/**
 * SecurityMiddleware: Enforces OMEGA ARCHITECTURE SECURITY PROTOCOL for repository integrity and state leakage prevention.
 * Utilizes patterns derived from craighckby-stack/Git-Secret-PII-Sanitizer for stringent sanitization before commit operations.
 * Integrates strict typing inspired by safety-state invariants.
 * @module SecurityMiddleware
 */
import * as path from 'path';

type ValidationResult = {
  success: boolean;
  violations: string[];
};

export class SecurityMiddleware {
  private static readonly FORBIDDEN_EXTENSIONS: Set<string> = new Set([ ".consciousness.dump", ".quantum.data", ".db", ".sqlite", ".pem", ".key" ]);
  private static readonly FORBIDDEN_BASENAMES: Set<string> = new Set([ ".env", ".env.local", ".env.production" ]);

  /**
   * Checks a single file path against defined security constraints using path.normalize and path.basename for robust OS-agnostic validation.
   * Note: True traversal prevention requires a known filesystem root context, which is assumed contextually for '..' checks.
   * @param filePath The file path to inspect.
   * @returns A string describing the violation, or null if safe.
   */
  private static checkFileSafety(filePath: string): string | null {
    if (!filePath) {
      return "INPUT_INVALID: File path cannot be empty.";
    }

    const normalizedPath = path.normalize(filePath);

    // Path traversal attempt detection: Strict check against '..' presence
    if (normalizedPath.includes('..')) {
      return "PATH_TRAVERSAL_ATTEMPT";
    }

    const base = path.basename(normalizedPath).toLowerCase();

    if (
      SecurityMiddleware.FORBIDDEN_BASENAMES.has(base) ||
      (base.startsWith('.env.') && base !== '.env.example')
    ) {
      return "FORBIDDEN_BASENAME";
    }

    for (const forbiddenExt of SecurityMiddleware.FORBIDDEN_EXTENSIONS) {
      if (base.endsWith(forbiddenExt)) {
        return "FORBIDDEN_EXTENSION";
      }
    }

    return null; // Safe
  }

  /**
   * Validates an array of staged file paths against known security risks.
   * @param stagedFiles An array of file path strings being committed.
   * @returns An object containing a boolean success status and an array of detected violations.
   */
  public static validateCommit(stagedFiles: string[]): ValidationResult {
    if (!Array.isArray(stagedFiles)) {
      return { success: false, violations: ["INPUT_ERROR: Input must be an array of staged files."] };
    }

    const detectedViolations: string[] = stagedFiles
      .map(filePath => SecurityMiddleware.checkFileSafety(filePath))
      .filter((violation): violation is string => violation !== null);

    if (detectedViolations.length > 0) {
      // Structured error logging adhering to distributed monitoring standards (e.g., Grafana/Prometheus)
      console.error('SECURITY_VIOLATION: Forbidden files detected:', detectedViolations.join(', '));
      return { success: false, violations: detectedViolations };
    }
    
    return { success: true, violations: [] };
  }
}