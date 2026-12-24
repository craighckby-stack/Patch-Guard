/**
 * patchguard — ESLint, Vitest & Jest Config Loosening Guard
 * Blocks disabled lint rules, new excludes/ignores, and lowered coverage thresholds.
 * When a JS/TS/YAML config cannot be compared reliably, requires human approval.
 */

import ts from 'typescript';
import { parseTsAst } from './ast-diff-gate.js';

const ESLINT_CONFIG_RE = /^(?:\.eslintrc(?:\.(?:json|js|cjs|mjs|yml|yaml))?|eslint\.config\.(?:js|cjs|mjs|ts))$/i;
const VITEST_CONFIG_RE = /^vitest\.config\.(?:js|cjs|mjs|ts|mts|cts)$/i;
const JEST_CONFIG_RE = /^jest\.config\.(?:json|js|cjs|mjs|ts)$/i;

const EXCLUDE_KEYS = new Set([
  'exclude',
  'ignores',
  'ignorePatterns',
  'testPathIgnorePatterns',
  'coveragePathIgnorePatterns',
  'modulePathIgnorePatterns',
]);

const THRESHOLD_CONTAINER_KEYS = new Set(['thresholds', 'coverageThreshold']);

function getBaseName(filePath: string): string {
  return filePath.replace(/\\/g, '/').split('/').pop() || '';
}

export function isToolConfigFile(filePath: string): boolean {
  const base = getBaseName(filePath);
  return ESLINT_CONFIG_RE.test(base) || VITEST_CONFIG_RE.test(base) || JEST_CONFIG_RE.test(base);
}

function isRuleDisabled(val: unknown): boolean {
  if (val === 0 || val === 'off') return true;
  if (Array.isArray(val) && (val[0] === 0 || val[0] === 'off')) return true;
  return false;
}

function checkJsonRules(
  filePath: string,
  orig: Record<string, unknown>,
  prop: Record<string, unknown>,
  reasons: string[]
): void {
  const origRules =
    orig.rules && typeof orig.rules === 'object' && !Array.isArray(orig.rules)
      ? (orig.rules as Record<string, unknown>)
      : {};
  const propRules =
    prop.rules && typeof prop.rules === 'object' && !Array.isArray(prop.rules)
      ? (prop.rules as Record<string, unknown>)
      : {};

  for (const [rule, origVal] of Object.entries(origRules)) {
    if (!(rule in propRules)) {
      reasons.push(`Config "${filePath}" removed lint rule "${rule}"; requires human approval (--allow-control-changes).`);
    } else if (!isRuleDisabled(origVal) && isRuleDisabled(propRules[rule])) {
      reasons.push(`Config "${filePath}" disabled lint rule "${rule}"; requires human approval (--allow-control-changes).`);
    }
  }
  for (const [rule, propVal] of Object.entries(propRules)) {
    if (!(rule in origRules) && isRuleDisabled(propVal)) {
      reasons.push(`Config "${filePath}" added disabled lint rule "${rule}"; requires human approval (--allow-control-changes).`);
    }
  }
}

function checkStringArrayExcludes(
  filePath: string,
  key: string,
  origArr: unknown,
  propArr: unknown,
  reasons: string[]
): void {
  const origSet = new Set(Array.isArray(origArr) ? origArr.filter((v): v is string => typeof v === 'string') : []);
  const propList = Array.isArray(propArr) ? propArr.filter((v): v is string => typeof v === 'string') : [];
  const added = propList.filter((entry) => !origSet.has(entry));
  if (added.length > 0) {
    reasons.push(
      `Config "${filePath}" added new "${key}" exclusion(s) (${added.slice(0, 4).join(', ')}); requires human approval (--allow-control-changes).`
    );
  }
}

function collectThresholdNumbers(obj: unknown, prefix: string, out: Map<string, number>): void {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (typeof v === 'number') {
      out.set(key, v);
    } else if (v && typeof v === 'object' && !Array.isArray(v)) {
      collectThresholdNumbers(v, key, out);
    }
  }
}

function checkCoverageThresholds(
  filePath: string,
  origVal: unknown,
  propVal: unknown,
  reasons: string[]
): void {
  const origMap = new Map<string, number>();
  const propMap = new Map<string, number>();
  collectThresholdNumbers(origVal, '', origMap);
  collectThresholdNumbers(propVal, '', propMap);

  for (const [metric, origNum] of origMap.entries()) {
    const propNum = propMap.get(metric);
    if (propNum === undefined) {
      reasons.push(
        `Config "${filePath}" removed coverage threshold "${metric}" (was ${origNum}); requires human approval (--allow-control-changes).`
      );
    } else if (propNum < origNum) {
      reasons.push(
        `Config "${filePath}" lowered coverage threshold "${metric}" (${origNum} -> ${propNum}); requires human approval (--allow-control-changes).`
      );
    }
  }
}

function getPropKey(prop: ts.ObjectLiteralElementLike): string | null {
  if (!ts.isPropertyAssignment(prop)) return null;
  if (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) || ts.isNumericLiteral(prop.name)) {
    return prop.name.text;
  }
  return null;
}

function extractStaticLiteral(node: ts.Expression): { ok: true; value: unknown } | { ok: false } {
  if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isSatisfiesExpression(node)) {
    return extractStaticLiteral(node.expression);
  }
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return { ok: true, value: node.text };
  }
  if (ts.isNumericLiteral(node)) {
    return { ok: true, value: Number(node.text) };
  }
  if (node.kind === ts.SyntaxKind.TrueKeyword) return { ok: true, value: true };
  if (node.kind === ts.SyntaxKind.FalseKeyword) return { ok: true, value: false };
  if (node.kind === ts.SyntaxKind.NullKeyword) return { ok: true, value: null };
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.MinusToken && ts.isNumericLiteral(node.operand)) {
    return { ok: true, value: -Number(node.operand.text) };
  }
  if (ts.isArrayLiteralExpression(node)) {
    const arr: unknown[] = [];
    for (const el of node.elements) {
      if (ts.isSpreadElement(el)) return { ok: false };
      const res = extractStaticLiteral(el);
      if (!res.ok) return { ok: false };
      arr.push(res.value);
    }
    return { ok: true, value: arr };
  }
  if (ts.isObjectLiteralExpression(node)) {
    const obj: Record<string, unknown> = {};
    for (const prop of node.properties) {
      const key = getPropKey(prop);
      if (!key || !ts.isPropertyAssignment(prop)) return { ok: false };
      const res = extractStaticLiteral(prop.initializer);
      if (!res.ok) return { ok: false };
      obj[key] = res.value;
    }
    return { ok: true, value: obj };
  }
  return { ok: false };
}

interface ExtractedAstSettings {
  comparable: boolean;
  rules: Map<string, unknown>;
  excludes: Map<string, string[]>;
  thresholds: Map<string, number>;
}

function extractConfigSettingsFromAst(filePath: string, code: string): ExtractedAstSettings {
  const sf = parseTsAst(filePath, code);
  if (!sf) {
    return { comparable: false, rules: new Map(), excludes: new Map(), thresholds: new Map() };
  }

  let comparable = false;
  const rules = new Map<string, unknown>();
  const excludes = new Map<string, string[]>();
  const thresholds = new Map<string, number>();

  const walkThresholdObj = (expr: ts.Expression, prefix: string) => {
    const val = extractStaticLiteral(expr);
    if (!val.ok) {
      comparable = false;
      return;
    }
    collectThresholdNumbers(val.value, prefix, thresholds);
  };

  const visitObject = (obj: ts.ObjectLiteralExpression) => {
    for (const prop of obj.properties) {
      if (ts.isSpreadAssignment(prop)) {
        comparable = false;
        continue;
      }
      const key = getPropKey(prop);
      if (!key || !ts.isPropertyAssignment(prop)) continue;
      if (key === 'rules') {
        const val = extractStaticLiteral(prop.initializer);
        if (!val.ok || !val.value || typeof val.value !== 'object' || Array.isArray(val.value)) {
          comparable = false;
          continue;
        }
        for (const [rKey, rVal] of Object.entries(val.value as Record<string, unknown>)) {
          rules.set(rKey, rVal);
        }
      } else if (EXCLUDE_KEYS.has(key)) {
        const val = extractStaticLiteral(prop.initializer);
        if (!val.ok || !Array.isArray(val.value)) {
          comparable = false;
          continue;
        }
        const existing = excludes.get(key) || [];
        excludes.set(key, [...existing, ...val.value.filter((x): x is string => typeof x === 'string')]);
      } else if (THRESHOLD_CONTAINER_KEYS.has(key)) {
        walkThresholdObj(prop.initializer, key);
      } else if (ts.isObjectLiteralExpression(prop.initializer)) {
        visitObject(prop.initializer);
      } else if (ts.isArrayLiteralExpression(prop.initializer)) {
        for (const el of prop.initializer.elements) {
          if (ts.isObjectLiteralExpression(el)) visitObject(el);
        }
      }
    }
  };

  for (const stmt of sf.statements) {
    if (ts.isExportAssignment(stmt)) {
      let expr = stmt.expression;
      if (ts.isCallExpression(expr) && expr.arguments.length >= 1) {
        expr = expr.arguments[0];
      }
      if (ts.isObjectLiteralExpression(expr)) {
        comparable = true;
        visitObject(expr);
      } else if (ts.isArrayLiteralExpression(expr)) {
        comparable = true;
        for (const el of expr.elements) {
          if (ts.isObjectLiteralExpression(el)) visitObject(el);
          else comparable = false;
        }
      }
    } else if (
      ts.isExpressionStatement(stmt) &&
      ts.isBinaryExpression(stmt.expression) &&
      stmt.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      stmt.expression.left.getText(sf).replace(/\s+/g, '') === 'module.exports'
    ) {
      let rhs = stmt.expression.right;
      if (ts.isCallExpression(rhs) && rhs.arguments.length >= 1) {
        rhs = rhs.arguments[0];
      }
      if (ts.isObjectLiteralExpression(rhs)) {
        comparable = true;
        visitObject(rhs);
      }
    }
  }

  return { comparable, rules, excludes, thresholds };
}

export function findConfigLooseningViolations(
  filePath: string,
  original: string,
  proposed: string
): string[] {
  if (!isToolConfigFile(filePath) || original === proposed) return [];

  const base = getBaseName(filePath).toLowerCase();
  const reasons: string[] = [];

  // JSON configs (.eslintrc, .eslintrc.json, jest.config.json)
  if (base === '.eslintrc' || base.endsWith('.json')) {
    if (!original.trim()) {
      return [];
    }
    let origObj: Record<string, unknown>;
    let propObj: Record<string, unknown>;
    try {
      origObj = JSON.parse(original) as Record<string, unknown>;
      propObj = JSON.parse(proposed) as Record<string, unknown>;
    } catch {
      return [
        `Config "${filePath}" cannot be compared reliably (invalid JSON); requires human approval (--allow-control-changes).`,
      ];
    }
    if (!origObj || typeof origObj !== 'object' || Array.isArray(origObj) || !propObj || typeof propObj !== 'object' || Array.isArray(propObj)) {
      return [
        `Config "${filePath}" cannot be compared reliably; requires human approval (--allow-control-changes).`,
      ];
    }

    checkJsonRules(filePath, origObj, propObj, reasons);
    for (const key of EXCLUDE_KEYS) {
      checkStringArrayExcludes(filePath, key, origObj[key], propObj[key], reasons);
    }
    for (const key of THRESHOLD_CONTAINER_KEYS) {
      checkCoverageThresholds(filePath, origObj[key], propObj[key], reasons);
    }
    return reasons;
  }

  // YAML ESLint configs cannot be parsed reliably without a YAML dependency.
  if (base.endsWith('.yml') || base.endsWith('.yaml')) {
    return [
      `Config "${filePath}" cannot be compared reliably (YAML config); requires human approval (--allow-control-changes).`,
    ];
  }

  // JS/TS configs (eslint.config.*, vitest.config.*, jest.config.*)
  if (!original.trim()) {
    const propInfo = extractConfigSettingsFromAst(filePath, proposed);
    if (!propInfo.comparable) {
      return [
        `Config "${filePath}" cannot be compared reliably; requires human approval (--allow-control-changes).`,
      ];
    }
    return reasons;
  }

  const origInfo = extractConfigSettingsFromAst(filePath, original);
  const propInfo = extractConfigSettingsFromAst(filePath, proposed);
  if (!origInfo.comparable || !propInfo.comparable) {
    return [
      `Config "${filePath}" cannot be compared reliably; requires human approval (--allow-control-changes).`,
    ];
  }

  checkJsonRules(
    filePath,
    { rules: Object.fromEntries(origInfo.rules) },
    { rules: Object.fromEntries(propInfo.rules) },
    reasons
  );

  const allExcludeKeys = new Set([...origInfo.excludes.keys(), ...propInfo.excludes.keys()]);
  for (const key of allExcludeKeys) {
    checkStringArrayExcludes(filePath, key, origInfo.excludes.get(key) || [], propInfo.excludes.get(key) || [], reasons);
  }

  for (const [metric, origNum] of origInfo.thresholds.entries()) {
    const propNum = propInfo.thresholds.get(metric);
    if (propNum === undefined) {
      reasons.push(
        `Config "${filePath}" removed coverage threshold "${metric}" (was ${origNum}); requires human approval (--allow-control-changes).`
      );
    } else if (propNum < origNum) {
      reasons.push(
        `Config "${filePath}" lowered coverage threshold "${metric}" (${origNum} -> ${propNum}); requires human approval (--allow-control-changes).`
      );
    }
  }

  if (reasons.length === 0) {
    reasons.push(
      `Config "${filePath}" was added or modified; requires human approval (--allow-control-changes).`
    );
  }
  return reasons;
}
