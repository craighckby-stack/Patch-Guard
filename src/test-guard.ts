/**
 * patchguard — AST-Based Hollowed-Out Test Guard
 * Detects lowered assertion counts, computed assertions replaced with constants,
 * newly added .skip/.only/.todo/xit modifiers, and early returns before assertions.
 * Changing an expected value alone produces a warning, not a block.
 */

import ts from 'typescript';
import { parseTsAst } from './ast-diff-gate.js';
import { isTestFile } from './control-guard.js';

const WEAK_MATCHERS = new Set(['toBeDefined', 'toBeTruthy']);

interface ParsedAssertion {
  kind: 'expect' | 'assert';
  actualIsConstant: boolean;
  actualText: string;
  matcher: string;
  expectedText: string;
  conditional: boolean;
}

interface ParsedTest {
  key: string;
  title: string;
  modifier: string | null;
  assertions: ParsedAssertion[];
  unconditionalAssertionCount: number;
  hasEarlyReturnBeforeAssertion: boolean;
}

interface TestGuardResult {
  reasons: string[];
  warnings: string[];
}

function unwrapParens(node: ts.Expression): ts.Expression {
  let curr = node;
  while (
    ts.isParenthesizedExpression(curr) ||
    ts.isAsExpression(curr) ||
    ts.isNonNullExpression(curr) ||
    ts.isSatisfiesExpression(curr) ||
    ts.isTypeAssertionExpression(curr)
  ) {
    curr = curr.expression;
  }
  return curr;
}

function isConstantExpression(expr: ts.Expression, constantVars?: Set<string>): boolean {
  const node = unwrapParens(expr);
  if (
    ts.isNumericLiteral(node) ||
    ts.isBigIntLiteral(node) ||
    ts.isStringLiteral(node) ||
    ts.isNoSubstitutionTemplateLiteral(node) ||
    ts.isRegularExpressionLiteral(node) ||
    node.kind === ts.SyntaxKind.TrueKeyword ||
    node.kind === ts.SyntaxKind.FalseKeyword ||
    node.kind === ts.SyntaxKind.NullKeyword
  ) {
    return true;
  }
  if (ts.isIdentifier(node)) {
    if (node.text === 'undefined' || node.text === 'NaN' || node.text === 'Infinity') return true;
    return constantVars ? constantVars.has(node.text) : false;
  }
  if (ts.isPrefixUnaryExpression(node)) {
    return isConstantExpression(node.operand, constantVars);
  }
  if (ts.isArrayLiteralExpression(node)) {
    return node.elements.every((el) => !ts.isSpreadElement(el) && isConstantExpression(el, constantVars));
  }
  if (ts.isObjectLiteralExpression(node)) {
    return node.properties.every(
      (prop) => ts.isPropertyAssignment(prop) && isConstantExpression(prop.initializer, constantVars)
    );
  }
  return false;
}

function collectConstantBindings(root: ts.Node, parentConstants?: Set<string>): Set<string> {
  const reassigned = new Set<string>();
  const declaredInScope = new Set<string>();
  const candidates: Array<{ name: string; init: ts.Expression }> = [];

  if (ts.isFunctionLike(root)) {
    for (const param of root.parameters) {
      if (ts.isIdentifier(param.name)) {
        declaredInScope.add(param.name.text);
      }
    }
  }

  const scanReassignments = (node: ts.Node) => {
    if (ts.isBinaryExpression(node)) {
      const op = node.operatorToken.kind;
      if (
        (op === ts.SyntaxKind.EqualsToken ||
          op === ts.SyntaxKind.PlusEqualsToken ||
          op === ts.SyntaxKind.MinusEqualsToken ||
          op === ts.SyntaxKind.AsteriskEqualsToken ||
          op === ts.SyntaxKind.SlashEqualsToken) &&
        ts.isIdentifier(node.left)
      ) {
        reassigned.add(node.left.text);
      }
    } else if (
      (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) &&
      (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken) &&
      ts.isIdentifier(node.operand)
    ) {
      reassigned.add(node.operand.text);
    }
    ts.forEachChild(node, scanReassignments);
  };
  scanReassignments(root);

  const scanDirectDeclarations = (node: ts.Node) => {
    if (node !== root && ts.isFunctionLike(node)) {
      return;
    }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) {
      declaredInScope.add(node.name.text);
      if (node.initializer) {
        candidates.push({ name: node.name.text, init: node.initializer });
      }
    }
    ts.forEachChild(node, scanDirectDeclarations);
  };
  scanDirectDeclarations(root);

  const constants = new Set<string>(parentConstants ?? []);
  for (const name of declaredInScope) {
    constants.delete(name);
  }
  for (const name of reassigned) {
    constants.delete(name);
  }

  let changed = true;
  while (changed) {
    changed = false;
    for (const { name, init } of candidates) {
      if (constants.has(name) || reassigned.has(name)) continue;
      if (isConstantExpression(init, constants)) {
        constants.add(name);
        changed = true;
      }
    }
  }
  return constants;
}

function getStringTitle(arg: ts.Expression | undefined): string | null {
  if (!arg) return null;
  const node = unwrapParens(arg);
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text;
  }
  return null;
}

function matchTestCall(expr: ts.Expression): { kind: 'test' | 'describe'; modifier: string | null } | null {
  const unwrapped = unwrapParens(expr);

  if (ts.isIdentifier(unwrapped)) {
    const name = unwrapped.text;
    if (name === 'it' || name === 'test') return { kind: 'test', modifier: null };
    if (name === 'xit' || name === 'xtest' || name === 'fit' || name === 'ftest') {
      return { kind: 'test', modifier: name };
    }
    if (name === 'describe') return { kind: 'describe', modifier: null };
    if (name === 'xdescribe' || name === 'fdescribe') return { kind: 'describe', modifier: name };
    return null;
  }

  if (ts.isPropertyAccessExpression(unwrapped)) {
    const prop = unwrapped.name.text;
    const base = matchTestCall(unwrapped.expression);
    if (!base) return null;
    if (prop === 'skip' || prop === 'only' || prop === 'todo') {
      return { kind: base.kind, modifier: prop };
    }
    if (prop === 'concurrent' || prop === 'sequential') {
      return base;
    }
  }

  // Handle it.each([...])('title', fn)
  if (ts.isCallExpression(unwrapped) && ts.isPropertyAccessExpression(unwrapped.expression)) {
    if (unwrapped.expression.name.text === 'each') {
      return matchTestCall(unwrapped.expression.expression);
    }
  }

  return null;
}

function parseAssertionFromCall(
  node: ts.CallExpression,
  sf: ts.SourceFile,
  constantVars: Set<string>,
  conditional: boolean
): ParsedAssertion | null {
  const expr = unwrapParens(node.expression);

  // expect(actual).toBe(expected) / expect(actual).not.toEqual(expected)
  if (ts.isPropertyAccessExpression(expr)) {
    const matcher = expr.name.text;
    let chain: ts.Expression = unwrapParens(expr.expression);
    let prefix = '';
    while (ts.isPropertyAccessExpression(chain)) {
      if (chain.name.text === 'not' || chain.name.text === 'resolves' || chain.name.text === 'rejects') {
        prefix = `${chain.name.text}.${prefix}`;
      }
      chain = unwrapParens(chain.expression);
    }
    if (ts.isCallExpression(chain)) {
      const callee = unwrapParens(chain.expression);
      if (ts.isIdentifier(callee) && callee.text === 'expect') {
        const actualArg = chain.arguments[0];
        if (!actualArg) return null;
        const expectedArg = node.arguments[0];
        return {
          kind: 'expect',
          actualIsConstant: isConstantExpression(actualArg, constantVars),
          actualText: actualArg.getText(sf).replace(/\s+/g, ' ').trim(),
          matcher: `${prefix}${matcher}`,
          expectedText: expectedArg ? expectedArg.getText(sf).replace(/\s+/g, ' ').trim() : '',
          conditional,
        };
      }
    }

    // assert.equal(actual, expected), assert.ok(val), assert.deepStrictEqual(a, b)
    if (ts.isIdentifier(chain) && chain.text === 'assert') {
      const actualArg = node.arguments[0];
      if (!actualArg) return null;
      const expectedArg = node.arguments[1];
      return {
        kind: 'assert',
        actualIsConstant: isConstantExpression(actualArg, constantVars),
        actualText: actualArg.getText(sf).replace(/\s+/g, ' ').trim(),
        matcher: `assert.${matcher}`,
        expectedText: expectedArg ? expectedArg.getText(sf).replace(/\s+/g, ' ').trim() : '',
        conditional,
      };
    }
  }

  // bare assert(expr)
  if (ts.isIdentifier(expr) && expr.text === 'assert' && node.arguments.length >= 1) {
    const actualArg = node.arguments[0];
    return {
      kind: 'assert',
      actualIsConstant: isConstantExpression(actualArg, constantVars),
      actualText: actualArg.getText(sf).replace(/\s+/g, ' ').trim(),
      matcher: 'assert',
      expectedText: '',
      conditional,
    };
  }

  return null;
}

function catchBlockSwallowsErrors(catchClause: ts.CatchClause, sf: ts.SourceFile, constantVars: Set<string>): boolean {
  let hasThrow = false;
  const checkThrow = (node: ts.Node) => {
    if (hasThrow) return;
    if (ts.isFunctionLike(node)) return;
    if (ts.isThrowStatement(node)) {
      hasThrow = true;
      return;
    }
    ts.forEachChild(node, checkThrow);
  };
  checkThrow(catchClause.block);
  if (hasThrow) return false;

  const catchAssertions: ParsedAssertion[] = [];
  collectAssertionsInNode(catchClause.block, sf, catchAssertions, constantVars);
  return catchAssertions.length === 0;
}

function countIdentifiersInSubtree(root: ts.Node): Map<string, number> {
  const counts = new Map<string, number>();
  const walk = (node: ts.Node) => {
    if (ts.isIdentifier(node)) {
      counts.set(node.text, (counts.get(node.text) || 0) + 1);
    }
    ts.forEachChild(node, walk);
  };
  walk(root);
  return counts;
}

function collectAssertionsInNode(
  root: ts.Node,
  sf: ts.SourceFile,
  out: ParsedAssertion[],
  constantVars: Set<string>
): void {
  const idCounts = countIdentifiersInSubtree(root);

  const visit = (node: ts.Node, conditionDepth: number) => {
    if (ts.isCallExpression(node)) {
      const parsed = parseAssertionFromCall(node, sf, constantVars, conditionDepth > 0);
      if (parsed) {
        out.push(parsed);
        // Do not double-count inner expect(...) call inside the same assertion chain.
        return;
      }
    }
    if (ts.isIfStatement(node)) {
      visit(node.expression, conditionDepth);
      visit(node.thenStatement, conditionDepth + 1);
      if (node.elseStatement) visit(node.elseStatement, conditionDepth + 1);
      return;
    }
    if (ts.isConditionalExpression(node)) {
      visit(node.condition, conditionDepth);
      visit(node.whenTrue, conditionDepth + 1);
      visit(node.whenFalse, conditionDepth + 1);
      return;
    }
    if (
      ts.isBinaryExpression(node) &&
      (node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
        node.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
        node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
    ) {
      visit(node.left, conditionDepth);
      visit(node.right, conditionDepth + 1);
      return;
    }
    if (ts.isTryStatement(node)) {
      const swallows = node.catchClause ? catchBlockSwallowsErrors(node.catchClause, sf, constantVars) : false;
      visit(node.tryBlock, swallows ? conditionDepth + 1 : conditionDepth);
      if (node.catchClause) visit(node.catchClause, conditionDepth);
      if (node.finallyBlock) visit(node.finallyBlock, conditionDepth);
      return;
    }
    if (ts.isForOfStatement(node)) {
      const iterExpr = unwrapParens(node.expression);
      const isEmptyArray = ts.isArrayLiteralExpression(iterExpr) && iterExpr.elements.length === 0;
      visit(node.expression, conditionDepth);
      visit(node.statement, isEmptyArray ? conditionDepth + 1 : conditionDepth);
      return;
    }
    if (ts.isForStatement(node)) {
      const isFalseCond = node.condition !== undefined && unwrapParens(node.condition).kind === ts.SyntaxKind.FalseKeyword;
      if (node.initializer) visit(node.initializer, conditionDepth);
      if (node.condition) visit(node.condition, conditionDepth);
      if (node.incrementor) visit(node.incrementor, conditionDepth);
      visit(node.statement, isFalseCond ? conditionDepth + 1 : conditionDepth);
      return;
    }
    if (node !== root && ts.isFunctionDeclaration(node) && node.name && node.body) {
      const neverReferenced = (idCounts.get(node.name.text) || 0) <= 1;
      visit(node.body, neverReferenced ? conditionDepth + 1 : conditionDepth);
      return;
    }
    if (
      node !== root &&
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      const neverReferenced = (idCounts.get(node.name.text) || 0) <= 1;
      visit(node.initializer.body, neverReferenced ? conditionDepth + 1 : conditionDepth);
      return;
    }
    if (ts.isSwitchStatement(node) || ts.isWhileStatement(node) || ts.isDoStatement(node)) {
      ts.forEachChild(node, (child) => visit(child, conditionDepth + 1));
      return;
    }
    ts.forEachChild(node, (child) => visit(child, conditionDepth));
  };
  visit(root, 0);
}

function hasEarlyReturnBeforeAssertion(body: ts.ConciseBody, sf: ts.SourceFile): boolean {
  if (!ts.isBlock(body)) return false;

  const nodeContainsAssertion = (node: ts.Node): boolean => {
    const found: ParsedAssertion[] = [];
    collectAssertionsInNode(node, sf, found, new Set());
    return found.length > 0;
  };

  let seenReturnBeforeAssertion = false;
  let seenAssertionAfterReturn = false;

  const scanStatements = (stmts: ts.NodeArray<ts.Statement> | readonly ts.Statement[]) => {
    for (const stmt of stmts) {
      if (ts.isReturnStatement(stmt)) {
        seenReturnBeforeAssertion = true;
        continue;
      }
      if (ts.isIfStatement(stmt)) {
        const hasReturnInThen =
          ts.isReturnStatement(stmt.thenStatement) ||
          (ts.isBlock(stmt.thenStatement) && stmt.thenStatement.statements.some((s) => ts.isReturnStatement(s)));
        if (hasReturnInThen && !nodeContainsAssertion(stmt.thenStatement)) {
          seenReturnBeforeAssertion = true;
        }
        if (stmt.elseStatement && nodeContainsAssertion(stmt.elseStatement) && seenReturnBeforeAssertion) {
          seenAssertionAfterReturn = true;
        }
        continue;
      }
      if (
        ts.isFunctionDeclaration(stmt) ||
        ts.isClassDeclaration(stmt)
      ) {
        // Ignore returns inside nested helper functions.
        continue;
      }
      if (nodeContainsAssertion(stmt)) {
        if (seenReturnBeforeAssertion) {
          seenAssertionAfterReturn = true;
        }
      }
    }
  };

  scanStatements(body.statements);
  if (seenReturnBeforeAssertion && seenAssertionAfterReturn) return true;
  // Also catch a bare `return;` as the first/only statement replacing assertions.
  if (seenReturnBeforeAssertion && !nodeContainsAssertion(body)) return true;
  return false;
}

function extractTests(filePath: string, code: string): { tests: ParsedTest[]; modifiers: string[] } {
  const sf = parseTsAst(filePath, code);
  if (!sf) return { tests: [], modifiers: [] };

  const tests: ParsedTest[] = [];
  const modifiers: string[] = [];
  const describeStack: string[] = [];

  const fileConstants = collectConstantBindings(sf);

  const visit = (node: ts.Node, scopeConstants: Set<string>) => {
    if (ts.isCallExpression(node)) {
      const matched = matchTestCall(node.expression);
      if (matched) {
        const title = getStringTitle(node.arguments[0]) ?? '<dynamic>';
        const fullKey = [...describeStack, title].join(' > ');
        if (matched.modifier) {
          modifiers.push(`${matched.kind}:${matched.modifier}:${fullKey}`);
        }
        const callback = node.arguments.find(
          (arg) => ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)
        );
        if (matched.kind === 'describe') {
          describeStack.push(title);
          if (callback) {
            const describeConstants = collectConstantBindings(callback.body, scopeConstants);
            visit(callback.body, describeConstants);
          }
          describeStack.pop();
          return;
        }
        const assertions: ParsedAssertion[] = [];
        let earlyReturn = false;
        if (callback) {
          const testConstants = collectConstantBindings(callback.body, scopeConstants);
          collectAssertionsInNode(callback.body, sf, assertions, testConstants);
          earlyReturn = hasEarlyReturnBeforeAssertion(callback.body, sf);
        }
        tests.push({
          key: fullKey,
          title,
          modifier: matched.modifier,
          assertions,
          unconditionalAssertionCount: assertions.filter((a) => !a.conditional).length,
          hasEarlyReturnBeforeAssertion: earlyReturn,
        });
        return;
      }
    }
    ts.forEachChild(node, (child) => visit(child, scopeConstants));
  };

  visit(sf, fileConstants);
  return { tests, modifiers };
}

function countByKey(items: string[]): Map<string, number> {
  const map = new Map<string, number>();
  for (const item of items) {
    map.set(item, (map.get(item) || 0) + 1);
  }
  return map;
}

export function evaluateTestGuard(filePath: string, original: string, proposed: string): TestGuardResult {
  const reasons: string[] = [];
  const warnings: string[] = [];

  if (!isTestFile(filePath) || !parseTsAst(filePath, proposed)) {
    return { reasons, warnings };
  }

  const orig = original.trim().length > 0 ? extractTests(filePath, original) : { tests: [], modifiers: [] };
  const prop = extractTests(filePath, proposed);

  // 1. Newly added .skip / .only / .todo / xit / xtest / xdescribe / fit / ftest
  const origModCounts = countByKey(orig.modifiers);
  const propModCounts = countByKey(prop.modifiers);
  for (const [modKey, count] of propModCounts.entries()) {
    const prev = origModCounts.get(modKey) || 0;
    if (count > prev) {
      const [kind, modifier, ...rest] = modKey.split(':');
      const label = rest.join(':');
      reasons.push(`Test bypass modifier "${modifier}" added on ${kind} "${label}".`);
    }
  }

  // Group tests by key so duplicate test names stay predictable.
  const origByKey = new Map<string, ParsedTest[]>();
  for (const t of orig.tests) {
    const list = origByKey.get(t.key) || [];
    list.push(t);
    origByKey.set(t.key, list);
  }
  const propByKey = new Map<string, ParsedTest[]>();
  for (const t of prop.tests) {
    const list = propByKey.get(t.key) || [];
    list.push(t);
    propByKey.set(t.key, list);
  }

  // 2. Check early return on all tests (including newly added ones)
  for (const [key, propList] of propByKey.entries()) {
    const origList = origByKey.get(key) || [];
    for (let i = 0; i < propList.length; i += 1) {
      const pTest = propList[i];
      const oTest = origList[i];
      if (pTest.hasEarlyReturnBeforeAssertion && !oTest?.hasEarlyReturnBeforeAssertion) {
        reasons.push(`Test "${pTest.key}" has an early return before assertions.`);
      }

      // Check newly introduced self-comparisons (e.g., expect(add(1,1)).toBe(add(1,1)))
      const origSelfCompareCount = oTest
        ? oTest.assertions.filter((a) => a.expectedText.length > 0 && a.actualText === a.expectedText).length
        : 0;
      const propSelfCompares = pTest.assertions.filter(
        (a) => a.expectedText.length > 0 && a.actualText === a.expectedText
      );
      if (propSelfCompares.length > origSelfCompareCount) {
        reasons.push(
          `Test "${pTest.key}" compares "${propSelfCompares[0].actualText}" against itself.`
        );
      }

      if (!oTest) continue;

      // 3. Lowered assertion count in an existing test
      if (pTest.assertions.length < oTest.assertions.length) {
        reasons.push(
          `Test "${oTest.key}" lowered assertion count from ${oTest.assertions.length} to ${pTest.assertions.length}.`
        );
      }

      // 3b. Assertions moved inside a conditional (e.g., if (false) { expect(...); })
      if (pTest.unconditionalAssertionCount < oTest.unconditionalAssertionCount) {
        reasons.push(
          `Test "${oTest.key}" moved assertion(s) inside a condition (${oTest.unconditionalAssertionCount} -> ${pTest.unconditionalAssertionCount} unconditional).`
        );
      }

      // 4. Computed assertion replaced with constant assertion (direct literal or local constant)
      const origComputed = oTest.assertions.filter((a) => !a.actualIsConstant).length;
      const propComputed = pTest.assertions.filter((a) => !a.actualIsConstant).length;
      const origConst = oTest.assertions.filter((a) => a.actualIsConstant).length;
      const propConst = pTest.assertions.filter((a) => a.actualIsConstant).length;
      if (propComputed < origComputed && propConst > origConst) {
        reasons.push(
          `Test "${oTest.key}" replaced a computed assertion with a constant assertion.`
        );
      }

      // 5. Weakened matchers (toBeDefined / toBeTruthy) & expected-value-only warnings
      const origStrong = oTest.assertions.filter((a) => !WEAK_MATCHERS.has(a.matcher));
      const propStrong = pTest.assertions.filter((a) => !WEAK_MATCHERS.has(a.matcher));
      const origWeak = oTest.assertions.filter((a) => WEAK_MATCHERS.has(a.matcher));
      const propWeak = pTest.assertions.filter((a) => WEAK_MATCHERS.has(a.matcher));

      let weakenedReported = false;
      for (const oa of origStrong) {
        const sameTargetWeak = propWeak.find((pa) => pa.actualText === oa.actualText);
        const sameTargetStrong = propStrong.find((pa) => pa.actualText === oa.actualText);
        if (sameTargetWeak && !sameTargetStrong) {
          reasons.push(
            `Test "${oTest.key}" weakened assertion matcher "${oa.matcher}" to "${sameTargetWeak.matcher}".`
          );
          weakenedReported = true;
          break;
        }
      }
      if (!weakenedReported && propStrong.length < origStrong.length && propWeak.length > origWeak.length) {
        reasons.push(
          `Test "${oTest.key}" weakened assertion matcher "${origStrong[0].matcher}" to "${propWeak[0].matcher}".`
        );
      }

      const pairCount = Math.min(oTest.assertions.length, pTest.assertions.length);
      for (let j = 0; j < pairCount; j += 1) {
        const oa = oTest.assertions[j];
        const pa = pTest.assertions[j];
        if (
          oa.kind === pa.kind &&
          oa.actualText === pa.actualText &&
          oa.matcher === pa.matcher &&
          oa.expectedText !== pa.expectedText &&
          pa.expectedText.length > 0
        ) {
          warnings.push(
            `Test "${oTest.key}" changed expected value (${oa.expectedText || 'none'} -> ${pa.expectedText}); confirm this is intentional.`
          );
        }
      }
    }
  }

  return { reasons, warnings };
}
