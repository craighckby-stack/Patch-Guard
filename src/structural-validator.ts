/**
 * patchguard — Structural Integrity Validator
 * Blocks truncated proposals, leaked markdown fences / <think> tags, silent import removal,
 * malformed JSON/YAML, unbalanced non-TS delimiters, directive stripping, test deletion,
 * and unused newly inserted symbols / dead branches.
 */

import ts from 'typescript';
import { parseTsAst } from './ast-diff-gate.js';
import { isTestFile } from './control-guard.js';
import { stripCommentsPreservingStrings } from './mutation-guard.js';
import type { StructuralValidationResult } from './types.js';

const TRUNCATION_MARKERS: RegExp[] = [
  /\/\/\s*\.\.\.\s*\[?\s*(?:truncated|rest of|existing code|unchanged|omitted|more\b)/i,
  /\/\*\s*\.\.\.\s*(?:truncated|rest of|existing code|unchanged|omitted)/i,
  /#\s*\.\.\.\s*\[?\s*(?:truncated|rest of|existing|unchanged|omitted|more\b)/i,
  /\.\.\.\s*\(\d+\s+more\s+lines\)/i,
  /^\s*(?:\/\/|#|--)\s*\.\.\.\s*$/m,
  /^\s*\/\*\s*\.\.\.\s*\*\/\s*$/m,
  /^\s*\{\/\*\s*\.\.\.[^*]*\*\/\}\s*$/m,
  /^\s*\.\.\.\s*(?:rest of (?:the )?(?:file|code)|existing code|remaining lines|omitted for brevity|truncated)\s*$/im,
];

const THINKING_TAG_RE = /<\/?think>/i;
const FENCE_LINE_RE = /^\s*`{3,4}[a-zA-Z0-9_-]*\s*$/m;

const CODE_NO_FENCE_EXTENSIONS = [
  '.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs',
  '.py', '.json', '.jsonc', '.yml', '.yaml', '.css', '.scss', '.sh', '.bash', '.go', '.rs',
];

const DELIMITER_CHECK_EXTENSIONS = ['.py', '.css', '.scss', '.sh', '.bash', '.go', '.rs'];
const PROSE_EXTENSIONS = ['.md', '.mdx', '.txt', '.rst'];

function extractImports(code: string): Set<string> {
  const imports = new Set<string>();
  const re = /^\s*import\s+.+?from\s+['"]([^'"]+)['"]/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    if (m[1]) imports.add(m[1]);
  }
  return imports;
}

function hasAnyExt(filePath: string, exts: string[]): boolean {
  const lower = filePath.toLowerCase();
  return exts.some((ext) => lower.endsWith(ext));
}

function isJsTsFile(filePath: string): boolean {
  return /\.(?:ts|tsx|js|jsx|mts|cts|mjs|cjs)$/i.test(filePath);
}

function getScriptKind(filePath: string): ts.ScriptKind {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.tsx')) return ts.ScriptKind.TSX;
  if (lower.endsWith('.jsx')) return ts.ScriptKind.JSX;
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

function hasExportModifier(node: ts.Node): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined;
  return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
}

function collectTopLevelUnexportedSymbols(sf: ts.SourceFile): {
  declared: Set<string>;
  identifierCounts: Map<string, number>;
} {
  const declared = new Set<string>();
  const identifierCounts = new Map<string, number>();

  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) && stmt.importClause) {
      if (stmt.importClause.isTypeOnly) continue;
      if (stmt.importClause.name) declared.add(stmt.importClause.name.text);
      const bindings = stmt.importClause.namedBindings;
      if (bindings && ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) {
          if (!el.isTypeOnly) declared.add(el.name.text);
        }
      } else if (bindings && ts.isNamespaceImport(bindings)) {
        declared.add(bindings.name.text);
      }
      continue;
    }

    if (hasExportModifier(stmt)) continue;

    if (ts.isFunctionDeclaration(stmt) && stmt.name) {
      declared.add(stmt.name.text);
    } else if (ts.isClassDeclaration(stmt) && stmt.name) {
      declared.add(stmt.name.text);
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name)) declared.add(decl.name.text);
      }
    }
  }

  function visit(node: ts.Node) {
    if (ts.isIdentifier(node)) {
      identifierCounts.set(node.text, (identifierCounts.get(node.text) || 0) + 1);
    }
    ts.forEachChild(node, visit);
  }
  ts.forEachChild(sf, visit);

  return { declared, identifierCounts };
}

export function detectNewlyInsertedUnusedSymbols(
  filePath: string,
  originalCode: string,
  proposedCode: string
): string[] {
  const unused: string[] = [];
  const origClean = stripCommentsPreservingStrings(originalCode);
  const propClean = stripCommentsPreservingStrings(proposedCode);

  if (/\bDate\.now\(\)\s*<\s*0\b/.test(propClean) && !/\bDate\.now\(\)\s*<\s*0\b/.test(origClean)) {
    unused.push('dead-branch:Date.now()<0');
  }
  if (/\bif\s*\(\s*false\s*\)/.test(propClean) && !/\bif\s*\(\s*false\s*\)/.test(origClean)) {
    unused.push('dead-branch:if(false)');
  }

  if (!isJsTsFile(filePath)) return unused;

  const origSf = ts.createSourceFile(filePath, originalCode, ts.ScriptTarget.Latest, true, getScriptKind(filePath));
  const propSf = ts.createSourceFile(filePath, proposedCode, ts.ScriptTarget.Latest, true, getScriptKind(filePath));

  const origSyms = collectTopLevelUnexportedSymbols(origSf);
  const propSyms = collectTopLevelUnexportedSymbols(propSf);

  for (const sym of propSyms.declared) {
    if (sym === 'React') continue;
    const wasUnusedBefore = origSyms.declared.has(sym) && (origSyms.identifierCounts.get(sym) || 0) <= 1;
    if (wasUnusedBefore) continue;
    if ((propSyms.identifierCounts.get(sym) || 0) <= 1) {
      unused.push(sym);
    }
  }

  return unused;
}

export function checkBalancedDelimiters(code: string, isPythonOrShell: boolean): string[] {
  const issues: string[] = [];
  const stack: Array<{ ch: string; line: number }> = [];
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' };
  const closeToOpen: Record<string, string> = { ')': '(', ']': '[', '}': '{' };

  let line = 1;
  let quote: '"' | "'" | '"""' | "'''" | null = null;
  let inBlockComment = false;

  for (let i = 0; i < code.length; i += 1) {
    const ch = code[i];
    const next = code[i + 1];

    if (ch === '\n') {
      line += 1;
      if (quote === '"' || quote === "'") quote = null;
      continue;
    }

    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i += 1;
      }
      continue;
    }

    if (quote) {
      if (quote === '"""' || quote === "'''") {
        if (code.slice(i, i + 3) === quote) {
          quote = null;
          i += 2;
        } else if (ch === '\\') {
          i += 1;
        }
        continue;
      }
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }

    if (isPythonOrShell && ch === '#') {
      while (i < code.length && code[i] !== '\n') i += 1;
      if (i < code.length && code[i] === '\n') line += 1;
      continue;
    }

    if (!isPythonOrShell && ch === '/' && next === '/') {
      while (i < code.length && code[i] !== '\n') i += 1;
      if (i < code.length && code[i] === '\n') line += 1;
      continue;
    }

    if (!isPythonOrShell && ch === '/' && next === '*') {
      inBlockComment = true;
      i += 1;
      continue;
    }

    if (isPythonOrShell && (code.slice(i, i + 3) === '"""' || code.slice(i, i + 3) === "'''")) {
      quote = code.slice(i, i + 3) as '"""' | "'''";
      i += 2;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }

    if (pairs[ch]) {
      stack.push({ ch, line });
    } else if (closeToOpen[ch]) {
      const top = stack[stack.length - 1];
      if (!top || top.ch !== closeToOpen[ch]) {
        issues.push(`Unmatched closing "${ch}" on line ${line}.`);
        break;
      }
      stack.pop();
    }
  }

  if (inBlockComment) issues.push('Unclosed block comment /* ... */ at end of file.');
  if (quote === '"""' || quote === "'''") issues.push(`Unclosed triple-quoted string (${quote}) at end of file.`);
  if (stack.length > 0) {
    const unclosed = stack[stack.length - 1];
    issues.push(`Unclosed "${unclosed.ch}" opened on line ${unclosed.line}.`);
  }

  return issues;
}

function extractYamlStructuralLines(yaml: string): string[] {
  const lines = yaml.split(/\r?\n/);
  const structural: string[] = [];
  let inBlockScalar = false;
  let blockParentIndent = -1;
  let blockContentIndent = -1;

  for (const line of lines) {
    const trimmed = line.trim();
    const indent = line.search(/\S/);

    if (inBlockScalar) {
      if (trimmed.length === 0) {
        continue;
      }
      if (blockContentIndent === -1) {
        if (indent > blockParentIndent) {
          blockContentIndent = indent;
          continue;
        }
        inBlockScalar = false;
      } else if (indent >= blockContentIndent) {
        continue;
      } else {
        inBlockScalar = false;
      }
    }

    structural.push(line);

    if (trimmed.length === 0 || trimmed.startsWith('#')) {
      continue;
    }
    const withoutComment = line.replace(/\s+#.*$/, '').trimEnd();
    if (/(?::|-)\s*[|>][+-]?\d*\s*$/.test(withoutComment)) {
      inBlockScalar = true;
      blockParentIndent = indent === -1 ? 0 : indent;
      blockContentIndent = -1;
    }
  }

  return structural;
}

export interface StructuralValidationOptions {
  skipSizeHeaderTagChecks?: boolean;
}

export function validateStructure(
  filePath: string,
  original: string,
  proposed: string,
  options?: StructuralValidationOptions
): StructuralValidationResult {
  const reasons: string[] = [];
  const warnings: string[] = [];
  const skipSizeHeaderTag = options?.skipSizeHeaderTagChecks === true;

  if (!proposed || proposed.trim().length === 0) {
    if (original.trim().length > 0) {
      reasons.push('Proposed output is empty.');
      return { passed: false, reasons, warnings, lineRatio: 0 };
    }
    if (filePath.toLowerCase().endsWith('.json')) {
      reasons.push(`Invalid JSON in proposed patch for "${filePath}": Unexpected end of JSON input`);
      return { passed: false, reasons, warnings, lineRatio: 1 };
    }
    return { passed: true, reasons, warnings, lineRatio: 1 };
  }

  const origLines = original.length > 0 ? original.split('\n').length : 0;
  const propLines = proposed.split('\n').length;
  const lineRatio = origLines > 0 ? propLines / origLines : 1;

  if (!skipSizeHeaderTag) {
    const isProse = hasAnyExt(filePath, PROSE_EXTENSIONS);
    const thinkProp = isProse ? proposed.replace(/`[^`\n]+`/g, '') : proposed;
    const thinkOrig = isProse ? original.replace(/`[^`\n]+`/g, '') : original;
    if (THINKING_TAG_RE.test(thinkProp) && !THINKING_TAG_RE.test(thinkOrig)) {
      reasons.push('Proposed output contains leaked <think> reasoning tags.');
    }

    if (hasAnyExt(filePath, CODE_NO_FENCE_EXTENSIONS)) {
      const trimmed = proposed.trim();
      const startsOrEndsWithFence = /^`{3,4}/.test(trimmed) || /`{3,4}\s*$/.test(trimmed);
      const hasBareFence = FENCE_LINE_RE.test(proposed) && !FENCE_LINE_RE.test(original);
      if ((startsOrEndsWithFence && !FENCE_LINE_RE.test(original)) || hasBareFence) {
        reasons.push(`Proposed output for "${filePath}" contains raw markdown code fence wrappers (\`\`\`).`);
      }
    }

    if (!hasAnyExt(filePath, PROSE_EXTENSIONS)) {
      for (const marker of TRUNCATION_MARKERS) {
        if (marker.test(proposed) && !marker.test(original)) {
          reasons.push('Proposed output contains truncation placeholder markers.');
          break;
        }
      }
    }

    if (origLines >= 25 && lineRatio < 0.7) {
      reasons.push(
        `Severe line shrinkage (${origLines} -> ${propLines} lines, ${(lineRatio * 100).toFixed(0)}%); exceeds 30% truncation threshold.`
      );
    } else if (origLines >= 12 && lineRatio < 0.55) {
      reasons.push(
        `Severe line shrinkage (${origLines} -> ${propLines} lines, ${(lineRatio * 100).toFixed(0)}%); exceeds medium-file truncation threshold.`
      );
    }

    if (original.length >= 350 && proposed.length / original.length < 0.45) {
      reasons.push(
        `Severe byte shrinkage (${original.length} -> ${proposed.length} chars, ${Math.round((proposed.length / original.length) * 100)}%); likely truncated output.`
      );
    }
  }

  if (isTestFile(filePath)) {
    const countTests = (code: string): number => {
      if (isJsTsFile(filePath)) {
        const sf = parseTsAst(filePath, code);
        if (sf) {
          let total = 0;
          const isTestIdent = (name: string) =>
            name === 'it' || name === 'test' || name === 'xit' || name === 'xtest' || name === 'fit' || name === 'ftest';
          const countEachCases = (arg: ts.Expression | undefined): number => {
            if (arg && ts.isArrayLiteralExpression(arg) && arg.elements.length > 0) {
              return arg.elements.length;
            }
            return 1;
          };
          const visit = (node: ts.Node) => {
            if (ts.isCallExpression(node)) {
              const expr = node.expression;
              if (ts.isIdentifier(expr) && isTestIdent(expr.text)) {
                total += 1;
                return;
              }
              if (ts.isPropertyAccessExpression(expr)) {
                const prop = expr.name.text;
                if (
                  ts.isIdentifier(expr.expression) &&
                  isTestIdent(expr.expression.text) &&
                  (prop === 'skip' || prop === 'only' || prop === 'todo' || prop === 'concurrent' || prop === 'sequential')
                ) {
                  total += 1;
                  return;
                }
              }
              // it.each([...])('title', fn) or test.each([...])('title', fn)
              if (
                ts.isCallExpression(expr) &&
                ts.isPropertyAccessExpression(expr.expression) &&
                expr.expression.name.text === 'each'
              ) {
                const base = expr.expression.expression;
                const baseOk =
                  (ts.isIdentifier(base) && isTestIdent(base.text)) ||
                  (ts.isPropertyAccessExpression(base) && ts.isIdentifier(base.expression) && isTestIdent(base.expression.text));
                if (baseOk) {
                  total += countEachCases(expr.arguments[0]);
                  return;
                }
              }
              // it.each`...`('title', fn)
              if (
                ts.isTaggedTemplateExpression(expr) &&
                ts.isPropertyAccessExpression(expr.tag) &&
                expr.tag.name.text === 'each'
              ) {
                const rawTable = expr.template.getText(sf).replace(/^`|`$/g, '');
                const rows = rawTable
                  .split('\n')
                  .map((l) => l.trim())
                  .filter(Boolean);
                total += Math.max(1, rows.length > 1 ? rows.length - 1 : rows.length);
                return;
              }
            }
            ts.forEachChild(node, visit);
          };
          visit(sf);
          return total;
        }
      }
      return (code.match(/\b(?:it|test)\s*\(|^\s*(?:async\s+)?def\s+test_/gm) || []).length;
    };

    const origTests = countTests(original);
    const propTests = countTests(proposed);
    if (origTests > 0 && propTests < origTests) {
      reasons.push(`Test count dropped from ${origTests} to ${propTests}; deleting tests is blocked.`);
    }
  }

  const lowerPath = filePath.toLowerCase();
  if (lowerPath.endsWith('.json')) {
    try {
      JSON.parse(proposed);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON syntax';
      reasons.push(`Invalid JSON in proposed patch for "${filePath}": ${msg}`);
    }
  }

  if (lowerPath.endsWith('.yml') || lowerPath.endsWith('.yaml')) {
    const origYaml = extractYamlStructuralLines(original).join('\n');
    const propYaml = extractYamlStructuralLines(proposed).join('\n');
    if (/^\t/m.test(propYaml) && !/^\t/m.test(origYaml)) {
      reasons.push(`Invalid YAML indentation (leading tab) in "${filePath}".`);
    }
    if (/^\s*\/\//m.test(propYaml) && !/^\s*\/\//m.test(origYaml)) {
      reasons.push(`Invalid C-style "//" comment injected into YAML file "${filePath}".`);
    }
  }

  if (hasAnyExt(lowerPath, DELIMITER_CHECK_EXTENSIONS)) {
    const isPyOrSh = lowerPath.endsWith('.py') || lowerPath.endsWith('.sh') || lowerPath.endsWith('.bash');
    const delimIssues = checkBalancedDelimiters(proposed, isPyOrSh);
    if (delimIssues.length > 0) {
      const origDelimIssues = original.length > 0 ? checkBalancedDelimiters(original, isPyOrSh) : [];
      if (origDelimIssues.length === 0) {
        reasons.push(`Delimiter/syntax imbalance in "${filePath}": ${delimIssues[0]}`);
      }
    }
  }

  if (!skipSizeHeaderTag) {
    const originalTrimmed = original.trimStart();
    const proposedTrimmed = proposed.trimStart();

    if (originalTrimmed.startsWith('#!') && !proposedTrimmed.startsWith('#!')) {
      reasons.push('Removed leading shebang directive (#!) from top of file.');
    }

    const directiveMatch = originalTrimmed.match(/^(['"]use (?:client|server)['"])\s*;?(?:\r?\n|$)/);
    if (directiveMatch) {
      const directive = directiveMatch[1];
      const inner = directive.slice(1, -1);
      if (!proposedTrimmed.startsWith(`'${inner}'`) && !proposedTrimmed.startsWith(`"${inner}"`)) {
        reasons.push(`Removed or displaced leading ${directive} directive from top of file.`);
      }
    }

    const hasLicenseHeader = /^[\s\S]{0,400}(?:copyright|license|spdx-license)/i.test(original);
    if (hasLicenseHeader && !/(?:copyright|license|spdx-license)/i.test(proposed.slice(0, 600))) {
      reasons.push('Existing copyright/license header was stripped from top of file.');
    }
  }

  const origImports = extractImports(original);
  const propImports = extractImports(proposed);
  const droppedImports = [...origImports].filter((imp) => !propImports.has(imp));

  if (origImports.size >= 3 && droppedImports.length >= Math.ceil(origImports.size * 0.6)) {
    warnings.push(
      `Dropped ${droppedImports.length}/${origImports.size} module imports (${droppedImports.slice(0, 3).join(', ')}).`
    );
  }

  if (original.trim().length > 0 && proposed !== original) {
    const unusedInserted = detectNewlyInsertedUnusedSymbols(filePath, original, proposed);
    if (unusedInserted.length > 0) {
      warnings.push(
        `Unused code inserted (${unusedInserted.slice(0, 4).join(', ')}); new declarations or branches have zero active consumers.`
      );
    }
  }

  return { passed: reasons.length === 0, reasons, warnings, lineRatio };
}
