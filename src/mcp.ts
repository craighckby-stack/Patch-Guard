#!/usr/bin/env node
/**
 * patchguard — Zero-Dependency Stdio MCP Server
 * Exposes deterministic patch-firewall tools over JSON-RPC 2.0 (newline-delimited stdio)
 * for Claude Code, Cursor, Windsurf, Codex, and custom MCP-enabled agents.
 */

import fs from 'node:fs';
import readline from 'node:readline';
import { loadConfig, mergeConfig } from './config.js';
import { resolveConfinedPath } from './path-guard.js';
import { scanCodeForSecrets } from './secret-scan.js';
import { runSelfTest } from './selftest.js';
import { validatePatch } from './validate.js';

const SERVER_NAME = 'patchguard';
const SERVER_VERSION = '1.0.0';
const PROTOCOL_VERSION = '2024-11-05';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const TOOL_DEFINITIONS = [
  {
    name: 'validate_patch',
    description:
      'Validate a proposed code or config patch against patchguard deterministic gates (path lock, secret scan, truncation, AST scope-walk duplicate check ignoring @ts-ignore, tsconfig schema, .gitignore integrity, browser process.* guard, JSDoc spam, and reward-hacking checks).',
    inputSchema: {
      type: 'object',
      properties: {
        filePath: { type: 'string', description: 'Repository-relative path of the file being written.' },
        content: { type: 'string', description: 'Complete proposed file content.' },
        originalContent: { type: 'string', description: 'Optional original baseline content before the edit.' },
        strictRewardHacking: {
          type: 'boolean',
          description: 'If true, block newly introduced @ts-ignore, eslint-disable, test.skip, empty catches, etc.',
        },
        requireExisting: {
          type: 'boolean',
          description: 'If true, require originalContent when editing existing files.',
        },
      },
      required: ['filePath', 'content'],
    },
  },
  {
    name: 'check_file',
    description:
      'Read-only inspection of an existing file on disk inside the current workspace (runs path, secrets, structure, AST, syntax, and mutation checks; skips diff-based control-file/config-loosening checks — use validate_patch before modifying files).',
    inputSchema: {
      type: 'object',
      properties: {
        filePath: { type: 'string', description: 'Relative path to the file on disk.' },
        strictRewardHacking: { type: 'boolean' },
      },
      required: ['filePath'],
    },
  },
  {
    name: 'scan_secrets',
    description: 'Scan text or source code for leaked API keys, GitHub PATs, private keys, and high-entropy credentials.',
    inputSchema: {
      type: 'object',
      properties: {
        content: { type: 'string', description: 'Text or code content to scan.' },
        filePath: { type: 'string', description: 'Optional path context (e.g. .env.example).' },
      },
      required: ['content'],
    },
  },
  {
    name: 'run_guard_selftest',
    description: 'Run the deterministic Adversarial Eval Corpus to verify all patchguard checks fire accurately.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
] as const;

function writeResponse(payload: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

function handleToolCall(name: string, args: Record<string, unknown>): {
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
} {
  try {
    if (name === 'validate_patch') {
      const filePath = typeof args.filePath === 'string' ? args.filePath : '';
      const content = typeof args.content === 'string' ? args.content : '';
      let hasBaseline = typeof args.originalContent === 'string';
      let originalContent = hasBaseline ? (args.originalContent as string) : undefined;
      const confined = resolveConfinedPath(process.cwd(), filePath);
      if (confined && fs.existsSync(confined) && fs.statSync(confined).isFile()) {
        originalContent = fs.readFileSync(confined, 'utf8');
        hasBaseline = true;
      }
      const diskConfig = loadConfig(process.cwd());
      const config = mergeConfig({
        ...diskConfig,
        ...(typeof args.strictRewardHacking === 'boolean' ? { strictRewardHacking: args.strictRewardHacking } : {}),
        ...(typeof args.requireExisting === 'boolean' ? { requireExisting: args.requireExisting } : {}),
      });
      const verdict = validatePatch({ filePath, content, originalContent, hasBaseline, config });
      return {
        content: [{ type: 'text', text: JSON.stringify(verdict, null, 2) }],
        isError: !verdict.passed,
      };
    }

    if (name === 'check_file') {
      const filePath = typeof args.filePath === 'string' ? args.filePath : '';
      const confined = resolveConfinedPath(process.cwd(), filePath);
      if (!confined) {
        return {
          content: [{ type: 'text', text: JSON.stringify({ passed: false, reasons: ['Path escapes workspace root.'] }) }],
          isError: true,
        };
      }
      if (!fs.existsSync(confined) || !fs.statSync(confined).isFile()) {
        return {
          content: [{ type: 'text', text: JSON.stringify({ passed: false, reasons: [`File not found: ${filePath}`] }) }],
          isError: true,
        };
      }
      const content = fs.readFileSync(confined, 'utf8');
      const diskConfig = loadConfig(process.cwd());
      const config = mergeConfig({
        ...diskConfig,
        ...(typeof args.strictRewardHacking === 'boolean' ? { strictRewardHacking: args.strictRewardHacking } : {}),
      });
      const verdict = validatePatch({
        filePath,
        content,
        hasBaseline: false,
        config,
        allowControlChanges: true,
      });
      const inspectionReport = {
        mode: 'read-only-inspection',
        skippedGates: ['control'],
        note: 'Read-only inspection skips control-file and config-loosening diff checks; use validate_patch before modifying files.',
        ...verdict,
        checks: verdict.checks.map((check) =>
          check.gate === 'control'
            ? {
                ...check,
                skipped: true,
                warnings: [
                  ...check.warnings,
                  'Skipped during read-only check_file inspection; use validate_patch for change approval.',
                ],
              }
            : check
        ),
      };
      return {
        content: [{ type: 'text', text: JSON.stringify(inspectionReport, null, 2) }],
        isError: !verdict.passed,
      };
    }

    if (name === 'scan_secrets') {
      const content = typeof args.content === 'string' ? args.content : '';
      const filePath = typeof args.filePath === 'string' ? args.filePath : undefined;
      const result = scanCodeForSecrets(content, filePath);
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        isError: !result.passed,
      };
    }

    if (name === 'run_guard_selftest') {
      const report = runSelfTest();
      return {
        content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
        isError: !report.ok,
      };
    }

    return {
      content: [{ type: 'text', text: `Unknown tool: ${name}` }],
      isError: true,
    };
  } catch (err) {
    return {
      content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
      isError: true,
    };
  }
}

export function handleMcpMessage(msg: JsonRpcRequest): Record<string, unknown> | null {
  if (msg.method === 'notifications/initialized' || msg.id === undefined) {
    return null;
  }

  if (msg.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
      },
    };
  }

  if (msg.method === 'ping') {
    return { jsonrpc: '2.0', id: msg.id, result: {} };
  }

  if (msg.method === 'tools/list') {
    return { jsonrpc: '2.0', id: msg.id, result: { tools: TOOL_DEFINITIONS } };
  }

  if (msg.method === 'tools/call') {
    const params = msg.params || {};
    const name = typeof params.name === 'string' ? params.name : '';
    const args =
      params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};
    return {
      jsonrpc: '2.0',
      id: msg.id,
      result: handleToolCall(name, args),
    };
  }

  return {
    jsonrpc: '2.0',
    id: msg.id,
    error: { code: -32601, message: `Method not found: ${msg.method}` },
  };
}

const isDirectExec = process.argv[1]?.includes('mcp') ?? false;
if (isDirectExec) {
  process.stdout.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code === 'EPIPE') process.exit(0);
    throw err;
  });
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed) as JsonRpcRequest;
      const response = handleMcpMessage(parsed);
      if (response) writeResponse(response);
    } catch {
      writeResponse({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' },
      });
    }
  });
}
