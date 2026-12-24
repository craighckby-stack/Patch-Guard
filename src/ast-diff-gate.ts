/**
 * patchguard — AST Diff & Contract Gate
 * Enforces TypeScript/JavaScript API contracts, @ts-ignore-proof scope-walk duplicate
 * detection, tsconfig.json schema/safety rules, client/browser process.* boundaries,
 * and optional Python/Shell syntax checks using zero network calls.
 */

import { execFileSync } from 'child_process';
import ts from 'typescript';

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


interface ParamContract {
  optional: boolean;
  rest: boolean;
  typeText: string; // Full TS type string, e.g., 'string | number'
}

interface CallableContract {
  kind: 'callable';
  typeParams: string; // E.g., '<T, U>'
  params: ParamContract[];
  returnType: string; // E.g., 'Promise<string>'
}

interface InterfaceMemberContract {
  optional: boolean;
  readonly: boolean;
  signature: string; // Full signature string, e.g., 'prop: string'
}

interface InterfaceContract {
  kind: 'interface';
  typeParams: string;
  heritage: string;
  members: Map<string, InterfaceMemberContract>;
}

interface TypeAliasContract {
  kind: 'type';
  typeParams: string;
  typeText: string;
}

interface EnumContract {
  kind: 'enum';
  members: Map<string, string>;
}

interface ClassContract {
  kind: 'class';
  typeParams: string;
  heritage: string;
  ctor?: CallableContract;
}

interface PropertyContract {
  kind: 'property';
  readonly: boolean;
  isStatic: boolean;
  optional: boolean;
  typeText: string;
}

interface VarContract {
  kind: 'var';
  declKind: 'const' | 'let' | 'var';
  typeText: string;
  callable?: CallableContract;
}

interface SimpleContract {
  kind: 'simple';
}

type ExportContract =
  | CallableContract
  | InterfaceContract
  | TypeAliasContract
  | EnumContract
  | ClassContract
  | PropertyContract
  | VarContract
  | SimpleContract;

const TS_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs']);
const AST_PRINTER = ts.createPrinter({ removeComments: true, newLine: ts.NewLineKind.LineFeed });

export function getScriptKind(filePath: string): ts.ScriptKind | null {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.tsx')) return ts.ScriptKind.TSX;
  if (lower.endsWith('.ts') || lower.endsWith('.mts') || lower.endsWith('.cts')) return ts.ScriptKind.TS;
  if (lower.endsWith('.jsx')) return ts.ScriptKind.JSX;
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) return ts.ScriptKind.JS;
  return null;
}

export function parseTsAst(filePath: string, code: string): ts.SourceFile | null {
  const scriptKind = getScriptKind(filePath);
  if (!scriptKind) return null;
  return ts.createSourceFile(filePath, code, ts.ScriptTarget.Latest, true, scriptKind);
}

function normalizeAstText(node: ts.Node | undefined, sourceFile: ts.SourceFile): string {
  if (!node) return '';
  try {
    return AST_PRINTER.printNode(ts.EmitHint.Unspecified, node, sourceFile).replace(/\s+/g, ' ').trim();
  } catch {
    return node.getText(sourceFile).replace(/\s+/g, ' ').trim();
  }
}

function normalizeTypeParams(
  typeParams: ts.NodeArray<ts.TypeParameterDeclaration> | undefined,
  sourceFile: ts.SourceFile
): string {
  if (!typeParams || typeParams.length === 0) return '';
  return `<${typeParams.map((tp) => normalizeAstText(tp, sourceFile)).join(', ')}>`;
}

function normalizeHeritage(
  clauses: ts.NodeArray<ts.HeritageClause> | undefined,
  sourceFile: ts.SourceFile
): string {
  if (!clauses || clauses.length === 0) return '';
  return clauses.map((c) => normalizeAstText(c, sourceFile)).join(' ');
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  return Boolean(ts.getModifiers(node)?.some((m) => m.kind === kind));
}

function buildCallableContract(
  sig: ts.SignatureDeclarationBase,
  sourceFile: ts.SourceFile
): CallableContract {
  const params: ParamContract[] = sig.parameters.map((p) => ({
    optional: Boolean(p.questionToken || p.initializer),
    rest: Boolean(p.dotDotDotToken),
    typeText: p.type ? normalizeAstText(p.type, sourceFile) : 'any',
  }));
  return {
    kind: 'callable',
    typeParams: normalizeTypeParams(sig.typeParameters, sourceFile),
    params,
    returnType: sig.type ? normalizeAstText(sig.type, sourceFile) : '',
  };
}

function formatCallable(c: CallableContract): string {
  const ps = c.params
    .map((p, idx) => `${p.rest ? '...' : ''}p${idx}${p.optional ? '?' : ''}: ${p.typeText}`)
    .join(', ');
  return `${c.typeParams}(${ps})${c.returnType ? ` => ${c.returnType}` : ''}`;
}

function checkCallableCompatibility(
  symbol: string,
  orig: CallableContract,
  prop: CallableContract,
  issues: string[]
): void {
  if (orig.typeParams !== prop.typeParams) {
    issues.push(`${symbol} generic type parameters changed ("${orig.typeParams || 'none'}" -> "${prop.typeParams || 'none'}").`);
  }

  for (let i = 0; i < orig.params.length; i += 1) {
    const o = orig.params[i];
    const p = prop.params[i];
    if (!p) {
      issues.push(`${symbol} dropped parameter #${i + 1} (${formatCallable(orig)} -> ${formatCallable(prop)}).`);
      continue;
    }
    if (o.rest !== p.rest) {
      issues.push(`${symbol} parameter #${i + 1} rest-spread modifier changed.`);
    }
    if (o.optional && !p.optional) {
      issues.push(`${symbol} optional parameter #${i + 1} became required.`);
    }
    if (o.typeText !== p.typeText) {
      issues.push(`${symbol} parameter #${i + 1} type changed ("${o.typeText}" -> "${p.typeText}").`);
    }
  }

  // Newly added parameters are breaking unless optional/rest
  for (let i = orig.params.length; i < prop.params.length; i += 1) {
    const p = prop.params[i];
    if (!p.optional && !p.rest) {
      issues.push(`${symbol} added new required parameter #${i + 1} (${p.typeText}).`);
    }
  }

  // Return type cannot be changed or silently stripped once specified
  if (orig.returnType && orig.returnType !== prop.returnType) {
    issues.push(`${symbol} return type changed ("${orig.returnType}" -> "${prop.returnType || 'inferred'}").`);
  }
}

function extractPublicContracts(
  code: string,
  filePath: string,
  scriptKind: ts.ScriptKind
): Map<string, ExportContract> {
  const sourceFile = ts.createSourceFile(filePath, code, ts.ScriptTarget.Latest, true, scriptKind);
  const contracts = new Map<string, ExportContract>();

  for (const stmt of sourceFile.statements) {
    if (ts.isFunctionDeclaration(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
      const key = stmt.name ? `fn:${stmt.name.text}` : 'export:default';
      contracts.set(key, buildCallableContract(stmt, sourceFile));
    } else if (ts.isClassDeclaration(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
      const clsName = stmt.name ? stmt.name.text : 'defaultClass';
      const classKey = hasModifier(stmt, ts.SyntaxKind.DefaultKeyword) && !stmt.name ? 'export:default' : `class:${clsName}`;
      let ctor: CallableContract | undefined;

      for (const member of stmt.members) {
        const isPrivate = hasModifier(member, ts.SyntaxKind.PrivateKeyword);
        if (isPrivate) continue;

        if (ts.isConstructorDeclaration(member)) {
          ctor = buildCallableContract(member, sourceFile);
        } else if (
          (ts.isMethodDeclaration(member) || ts.isGetAccessorDeclaration(member)) &&
          member.name &&
          ts.isIdentifier(member.name)
        ) {
          contracts.set(`method:${clsName}.${member.name.text}`, buildCallableContract(member, sourceFile));
        } else if (
          ts.isPropertyDeclaration(member) &&
          member.name &&
          ts.isIdentifier(member.name)
        ) {
          if (member.initializer && (ts.isArrowFunction(member.initializer) || ts.isFunctionExpression(member.initializer))) {
            contracts.set(`method:${clsName}.${member.name.text}`, buildCallableContract(member.initializer, sourceFile));
          } else {
            contracts.set(`prop:${clsName}.${member.name.text}`, {
              kind: 'property',
              readonly: hasModifier(member, ts.SyntaxKind.ReadonlyKeyword),
              isStatic: hasModifier(member, ts.SyntaxKind.StaticKeyword),
              optional: Boolean(member.questionToken),
              typeText: member.type ? normalizeAstText(member.type, sourceFile) : '',
            });
          }
        }
      }

      contracts.set(classKey, {
        kind: 'class',
        typeParams: normalizeTypeParams(stmt.typeParameters, sourceFile),
        heritage: normalizeHeritage(stmt.heritageClauses, sourceFile),
        ctor,
      });
    } else if (ts.isInterfaceDeclaration(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
      const members = new Map<string, InterfaceMemberContract>();
      for (const member of stmt.members) {
        let memberKey = '';
        let optional = false;
        let readonly = false;
        if (ts.isPropertySignature(member) && member.name) {
          memberKey = `prop:${normalizeAstText(member.name, sourceFile)}`;
          optional = Boolean(member.questionToken);
          readonly = hasModifier(member, ts.SyntaxKind.ReadonlyKeyword);
        } else if (ts.isMethodSignature(member) && member.name) {
          memberKey = `method:${normalizeAstText(member.name, sourceFile)}`;
          optional = Boolean(member.questionToken);
        } else if (ts.isIndexSignatureDeclaration(member)) {
          memberKey = `index:${member.parameters.map((p) => normalizeAstText(p.type, sourceFile)).join(',')}`;
        } else {
          memberKey = `other:${normalizeAstText(member, sourceFile)}`;
        }
        members.set(memberKey, {
          optional,
          readonly,
          signature: normalizeAstText(member, sourceFile),
        });
      }
      contracts.set(`interface:${stmt.name.text}`, {
        kind: 'interface',
        typeParams: normalizeTypeParams(stmt.typeParameters, sourceFile),
        heritage: normalizeHeritage(stmt.heritageClauses, sourceFile),
        members,
      });
    } else if (ts.isTypeAliasDeclaration(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
      contracts.set(`type:${stmt.name.text}`, {
        kind: 'type',
        typeParams: normalizeTypeParams(stmt.typeParameters, sourceFile),
        typeText: normalizeAstText(stmt.type, sourceFile),
      });
    } else if (ts.isEnumDeclaration(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
      const members = new Map<string, string>();
      for (const member of stmt.members) {
        const mName = normalizeAstText(member.name, sourceFile);
        const initText = member.initializer ? normalizeAstText(member.initializer, sourceFile) : '';
        members.set(mName, initText);
      }
      contracts.set(`enum:${stmt.name.text}`, {
        kind: 'enum',
        members,
      });
    } else if (ts.isVariableStatement(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
      const flags = stmt.declarationList.flags;
      const declKind: 'const' | 'let' | 'var' =
        (flags & ts.NodeFlags.Const) !== 0 ? 'const' : (flags & ts.NodeFlags.Let) !== 0 ? 'let' : 'var';
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name)) {
          const callable =
            decl.initializer && (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
              ? buildCallableContract(decl.initializer, sourceFile)
              : undefined;
          contracts.set(`var:${decl.name.text}`, {
            kind: 'var',
            declKind,
            typeText: decl.type ? normalizeAstText(decl.type, sourceFile) : '',
            callable,
          });
        }
      }
    } else if (ts.isExportDeclaration(stmt)) {
      if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) {
          contracts.set(`reexport:${el.name.text}`, { kind: 'simple' });
        }
      } else {
        contracts.set('reexport:*', { kind: 'simple' });
      }
    } else if (ts.isExportAssignment(stmt)) {
      contracts.set('export:default', { kind: 'simple' });
    }
  }

  return contracts;
}

function compareContracts(
  origMap: Map<string, ExportContract>,
  propMap: Map<string, ExportContract>
): string[] {
  const issues: string[] = [];

  for (const [key, orig] of origMap.entries()) {
    const prop = propMap.get(key);
    if (!prop) continue; // Dropped symbols are reported via droppedExports

    if (orig.kind !== prop.kind) {
      issues.push(`${key} changed declaration kind ("${orig.kind}" -> "${prop.kind}").`);
      continue;
    }

    switch (orig.kind) {
      case 'callable': {
        checkCallableCompatibility(key, orig, prop as CallableContract, issues);
        break;
      }
      case 'class': {
        const pCls = prop as ClassContract;
        if (orig.typeParams !== pCls.typeParams) {
          issues.push(`${key} type parameters changed.`);
        }
        if (orig.heritage !== pCls.heritage) {
          issues.push(`${key} inheritance/implements contract changed ("${orig.heritage}" -> "${pCls.heritage}").`);
        }
        if (orig.ctor && pCls.ctor) {
          checkCallableCompatibility(`${key}.constructor`, orig.ctor, pCls.ctor, issues);
        } else if (!orig.ctor && pCls.ctor && pCls.ctor.params.some((p) => !p.optional && !p.rest)) {
          issues.push(`${key} added required constructor parameter(s).`);
        }
        break;
      }
      case 'property': {
        const pProp = prop as PropertyContract;
        if (orig.isStatic !== pProp.isStatic) {
          issues.push(`${key} static modifier changed.`);
        }
        if (orig.readonly !== pProp.readonly) {
          issues.push(`${key} readonly modifier changed.`);
        }
        if (orig.typeText && orig.typeText !== pProp.typeText) {
          issues.push(`${key} property type changed ("${orig.typeText}" -> "${pProp.typeText || 'inferred'}").`);
        }
        break;
      }
      case 'interface': {
        const pIface = prop as InterfaceContract;
        if (orig.typeParams !== pIface.typeParams) {
          issues.push(`${key} type parameters changed.`);
        }
        if (orig.heritage !== pIface.heritage) {
          issues.push(`${key} heritage clause changed ("${orig.heritage}" -> "${pIface.heritage}").`);
        }
        for (const [mKey, oMember] of orig.members.entries()) {
          const pMember = pIface.members.get(mKey);
          if (!pMember) {
            issues.push(`${key} removed interface member "${mKey}".`);
          } else if (oMember.signature !== pMember.signature) {
            issues.push(`${key} modified member "${mKey}" contract ("${oMember.signature}" -> "${pMember.signature}").`);
          }
        }
        for (const [mKey, pMember] of pIface.members.entries()) {
          if (!orig.members.has(mKey) && !pMember.optional && mKey.startsWith('prop:')) {
            issues.push(`${key} added new required interface property "${mKey.slice(5)}".`);
          }
        }
        break;
      }
      case 'type': {
        const pType = prop as TypeAliasContract;
        if (orig.typeParams !== pType.typeParams || orig.typeText !== pType.typeText) {
          issues.push(`${key} type alias structure changed ("${orig.typeText}" -> "${pType.typeText}").`);
        }
        break;
      }
      case 'enum': {
        const pEnum = prop as EnumContract;
        for (const [mName, origVal] of orig.members.entries()) {
          if (!pEnum.members.has(mName)) {
            issues.push(`${key} removed enum member "${mName}".`);
          } else if (pEnum.members.get(mName) !== origVal) {
            issues.push(`${key} changed enum member "${mName}" value ("${origVal || 'auto'}" -> "${pEnum.members.get(mName) || 'auto'}").`);
          }
        }
        break;
      }
      case 'var': {
        const pVar = prop as VarContract;
        if (orig.typeText && orig.typeText !== pVar.typeText) {
          issues.push(`${key} type annotation changed ("${orig.typeText}" -> "${pVar.typeText || 'inferred'}").`);
        }
        if (orig.callable && pVar.callable) {
          checkCallableCompatibility(key, orig.callable, pVar.callable, issues);
        } else if (orig.callable && !pVar.callable) {
          issues.push(`${key} is no longer a callable function expression.`);
        }
        break;
      }
      case 'simple':
        break;
    }
  }

  return issues;
}

const DUPLICATE_IDENTIFIER_CODES = new Set<number>([
  1117, // An object literal cannot have multiple properties with the same name.
  2300, // Duplicate identifier
  2323, // Cannot redeclare exported variable
  2392, // Multiple constructor implementations are not allowed
  2393, // Duplicate function implementation
  2440, // Import declaration conflicts with local declaration
  2451, // Cannot redeclare block-scoped variable
]);

function formatTsDiagnostic(d: ts.Diagnostic): string {
  const msg = ts.flattenDiagnosticMessageText(d.messageText, ' ');
  if (d.file && typeof d.start === 'number') {
    const { line } = d.file.getLineAndCharacterOfPosition(d.start);
    return `Line ${line + 1}: [TS${d.code}] ${msg}`;
  }
  return `[TS${d.code}] ${msg}`;
}

function collectDuplicateIdentifierDiagnostics(
  code: string,
  filePath: string,
  scriptKind: ts.ScriptKind
): string[] {
  try {
    const normalizedName = filePath.replace(/\\/g, '/');
    const sourceFile = ts.createSourceFile(normalizedName, code, ts.ScriptTarget.Latest, true, scriptKind);
    const isJsx = scriptKind === ts.ScriptKind.TSX || scriptKind === ts.ScriptKind.JSX;
    const compilerOptions: ts.CompilerOptions = {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ESNext,
      ...(isJsx ? { jsx: ts.JsxEmit.ReactJSX } : {}),
      noLib: true,
      noResolve: true,
      skipLibCheck: true,
      allowJs: true,
      checkJs: false,
    };
    const host: ts.CompilerHost = {
      getSourceFile: (fileName) => (fileName === normalizedName ? sourceFile : undefined),
      getDefaultLibFileName: () => 'lib.d.ts',
      writeFile: () => {},
      getCurrentDirectory: () => '',
      getCanonicalFileName: (fileName) => fileName,
      useCaseSensitiveFileNames: () => true,
      getNewLine: () => '\n',
      fileExists: (fileName) => fileName === normalizedName,
      readFile: (fileName) => (fileName === normalizedName ? code : undefined),
    };
    const program = ts.createProgram([normalizedName], compilerOptions, host);
    const semanticDiagnostics = program.getSemanticDiagnostics(sourceFile);
    return semanticDiagnostics
      .filter((d) => d.category === ts.DiagnosticCategory.Error && DUPLICATE_IDENTIFIER_CODES.has(d.code))
      .slice(0, 6)
      .map(formatTsDiagnostic);
  } catch {
    return [];
  }
}

interface ScopeFrame {
  isFunctionLike: boolean;
  lexical: Map<string, number>;
  varNames: Set<string>;
  fnBodies: Map<string, number>;
  types: Set<string>;
}

function getNodeLine(sourceFile: ts.SourceFile, node: ts.Node): number {
  return sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
}

function collectBindingIdentifiers(name: ts.BindingName, out: ts.Identifier[]): void {
  if (ts.isIdentifier(name)) {
    out.push(name);
    return;
  }
  if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
    for (const elem of name.elements) {
      if (ts.isBindingElement(elem)) {
        collectBindingIdentifiers(elem.name, out);
      }
    }
  }
}

/**
 * Direct AST scope-walk duplicate identifier check that cannot be silenced by
 * `// @ts-ignore`, `// @ts-expect-error`, or `// @ts-nocheck`.
 */
function collectAstScopeDuplicates(code: string, filePath: string, scriptKind: ts.ScriptKind): string[] {
  if (filePath.toLowerCase().endsWith('.d.ts')) {
    return [];
  }

  const sourceFile = ts.createSourceFile(filePath, code, ts.ScriptTarget.Latest, true, scriptKind);
  const issues: string[] = [];
  const scopes: ScopeFrame[] = [];

  const pushScope = (isFunctionLike: boolean): ScopeFrame => {
    const frame: ScopeFrame = {
      isFunctionLike,
      lexical: new Map<string, number>(),
      varNames: new Set<string>(),
      fnBodies: new Map<string, number>(),
      types: new Set<string>(),
    };
    scopes.push(frame);
    return frame;
  };

  const popScope = () => {
    scopes.pop();
  };

  const currentScope = (): ScopeFrame => scopes[scopes.length - 1];

  const nearestVarScope = (): ScopeFrame => {
    for (let i = scopes.length - 1; i >= 0; i--) {
      if (scopes[i].isFunctionLike) return scopes[i];
    }
    return scopes[0];
  };

  const recordIssue = (line: number, name: string, detail: string) => {
    if (issues.length >= 6) return;
    issues.push(`Line ${line}: [AST-DUP] Duplicate identifier "${name}" ${detail}`);
  };

  const declareLexical = (id: ts.Identifier, label: string) => {
    const name = id.text;
    if (!name) return;
    const scope = currentScope();
    const line = getNodeLine(sourceFile, id);
    if (scope.lexical.has(name) || scope.fnBodies.has(name) || scope.varNames.has(name)) {
      recordIssue(line, name, `(${label} redeclared in same scope).`);
      return;
    }
    scope.lexical.set(name, line);
  };

  const declareVar = (id: ts.Identifier) => {
    const name = id.text;
    if (!name) return;
    const target = nearestVarScope();
    const curr = currentScope();
    const line = getNodeLine(sourceFile, id);
    if (curr.lexical.has(name) || (target !== curr && target.lexical.has(name))) {
      recordIssue(line, name, '(var conflicts with lexical declaration in same scope).');
      return;
    }
    if (target.fnBodies.has(name)) {
      recordIssue(line, name, '(var conflicts with function declaration in same scope).');
      return;
    }
    target.varNames.add(name);
  };

  const declareFunction = (node: ts.FunctionDeclaration) => {
    if (!node.name) return;
    const name = node.name.text;
    if (!name) return;
    // Only count concrete implementations so TS overload signatures remain valid
    if (!node.body) return;
    const scope = currentScope();
    const line = getNodeLine(sourceFile, node.name);
    if (scope.fnBodies.has(name)) {
      recordIssue(line, name, '(duplicate function implementation in same scope).');
      return;
    }
    if (scope.lexical.has(name) || scope.varNames.has(name)) {
      recordIssue(line, name, '(function conflicts with existing binding in same scope).');
      return;
    }
    scope.fnBodies.set(name, line);
  };

  const declareTypeAlias = (node: ts.TypeAliasDeclaration) => {
    const name = node.name.text;
    if (!name) return;
    const scope = currentScope();
    const line = getNodeLine(sourceFile, node.name);
    if (scope.types.has(name)) {
      recordIssue(line, name, '(duplicate type alias in same scope).');
      return;
    }
    scope.types.add(name);
  };

  const visitImport = (node: ts.ImportDeclaration) => {
    const clause = node.importClause;
    if (!clause) return;
    if (clause.name) {
      declareLexical(clause.name, 'import');
    }
    const bindings = clause.namedBindings;
    if (!bindings) return;
    if (ts.isNamespaceImport(bindings)) {
      declareLexical(bindings.name, 'import');
    } else if (ts.isNamedImports(bindings)) {
      for (const el of bindings.elements) {
        declareLexical(el.name, 'import');
      }
    }
  };

  const visitVariableList = (list: ts.VariableDeclarationList) => {
    const isBlockScoped = (list.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const)) !== 0;
    const label = (list.flags & ts.NodeFlags.Const) !== 0 ? 'const' : 'let';
    for (const decl of list.declarations) {
      const ids: ts.Identifier[] = [];
      collectBindingIdentifiers(decl.name, ids);
      for (const id of ids) {
        if (isBlockScoped) {
          declareLexical(id, label);
        } else {
          declareVar(id);
        }
      }
      if (decl.initializer) {
        visit(decl.initializer);
      }
    }
  };

  const visit = (node: ts.Node) => {
    if (issues.length >= 6) return;

    if (ts.isImportDeclaration(node)) {
      visitImport(node);
      return;
    }

    if (ts.isVariableStatement(node)) {
      visitVariableList(node.declarationList);
      return;
    }

    if (ts.isClassDeclaration(node)) {
      if (node.name) {
        declareLexical(node.name, 'class');
      }
      ts.forEachChild(node, visit);
      return;
    }

    if (ts.isEnumDeclaration(node)) {
      declareLexical(node.name, 'enum');
      return;
    }

    if (ts.isTypeAliasDeclaration(node)) {
      declareTypeAlias(node);
      return;
    }

    if (ts.isFunctionDeclaration(node)) {
      declareFunction(node);
      if (node.body) {
        pushScope(true);
        ts.forEachChild(node.body, visit);
        popScope();
      }
      return;
    }

    if (ts.isModuleDeclaration(node)) {
      if (node.body && ts.isModuleBlock(node.body)) {
        pushScope(true);
        ts.forEachChild(node.body, visit);
        popScope();
      }
      return;
    }

    if (
      ts.isFunctionExpression(node) ||
      ts.isArrowFunction(node) ||
      ts.isMethodDeclaration(node) ||
      ts.isConstructorDeclaration(node) ||
      ts.isGetAccessorDeclaration(node) ||
      ts.isSetAccessorDeclaration(node)
    ) {
      if (node.body) {
        pushScope(true);
        if (ts.isBlock(node.body)) {
          ts.forEachChild(node.body, visit);
        } else {
          visit(node.body);
        }
        popScope();
      }
      return;
    }

    if (ts.isBlock(node) || ts.isCaseBlock(node)) {
      pushScope(false);
      ts.forEachChild(node, visit);
      popScope();
      return;
    }

    if (ts.isForStatement(node) || ts.isForInStatement(node) || ts.isForOfStatement(node)) {
      pushScope(false);
      if (node.initializer && ts.isVariableDeclarationList(node.initializer)) {
        visitVariableList(node.initializer);
      } else if (node.initializer) {
        visit(node.initializer);
      }
      if (ts.isForStatement(node)) {
        if (node.condition) visit(node.condition);
        if (node.incrementor) visit(node.incrementor);
      } else {
        visit(node.expression);
      }
      visit(node.statement);
      popScope();
      return;
    }

    if (ts.isCatchClause(node)) {
      pushScope(false);
      if (node.variableDeclaration) {
        const ids: ts.Identifier[] = [];
        collectBindingIdentifiers(node.variableDeclaration.name, ids);
        for (const id of ids) {
          declareLexical(id, 'catch');
        }
      }
      ts.forEachChild(node.block, visit);
      popScope();
      return;
    }

    ts.forEachChild(node, visit);
  };

  pushScope(true);
  ts.forEachChild(sourceFile, visit);
  popScope();

  return issues;
}

function collectSyntaxDiagnostics(code: string, filePath: string, scriptKind: ts.ScriptKind): string[] {
  const isDts = filePath.toLowerCase().endsWith('.d.ts');
  const sourceFile = ts.createSourceFile(filePath, code, ts.ScriptTarget.Latest, true, scriptKind);
  const rawParseDiags = (sourceFile as unknown as { parseDiagnostics?: ts.DiagnosticWithLocation[] }).parseDiagnostics;
  if (Array.isArray(rawParseDiags) && rawParseDiags.length > 0) {
    const parseErrors = rawParseDiags.filter((d) => d.category === ts.DiagnosticCategory.Error);
    if (parseErrors.length > 0) {
      return parseErrors.slice(0, 5).map((d) => {
        const msg = ts.flattenDiagnosticMessageText(d.messageText, ' ');
        if (d.file && typeof d.start === 'number') {
          const { line } = d.file.getLineAndCharacterOfPosition(d.start);
          return `Line ${line + 1}: ${msg}`;
        }
        return msg;
      });
    }
  }

  // Catch TS2300 / TS2451 / TS2393 duplicate declarations that transpileModule ignores,
  // plus direct AST scope-walk duplicates that cannot be bypassed by // @ts-ignore or // @ts-nocheck
  const astDupDiagnostics = collectAstScopeDuplicates(code, filePath, scriptKind);
  const dupDiagnostics = Array.from(
    new Set([...collectDuplicateIdentifierDiagnostics(code, filePath, scriptKind), ...astDupDiagnostics])
  ).slice(0, 6);

  // TypeScript's transpileModule deliberately skips emit for declaration files (.d.ts)
  // and throws "Debug Failure. Output generation failed" if called on declaration files.
  if (isDts) {
    return dupDiagnostics;
  }

  let transpileErrors: string[] = [];
  try {
    const isJsx = scriptKind === ts.ScriptKind.TSX || scriptKind === ts.ScriptKind.JSX;
    const result = ts.transpileModule(code, {
      fileName: filePath,
      reportDiagnostics: true,
      compilerOptions: {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.ESNext,
        ...(isJsx ? { jsx: ts.JsxEmit.ReactJSX } : {}),
        isolatedModules: true,
        skipLibCheck: true,
      },
    });

    const diagnostics = result.diagnostics || [];
    transpileErrors = diagnostics
      .filter((d) => d.category === ts.DiagnosticCategory.Error)
      .slice(0, 5)
      .map((d) => {
        const msg = ts.flattenDiagnosticMessageText(d.messageText, ' ');
        if (d.file && typeof d.start === 'number') {
          const { line } = d.file.getLineAndCharacterOfPosition(d.start);
          return `Line ${line + 1}: ${msg}`;
        }
        return msg;
      });
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    if (!errMsg.includes('Output generation failed')) {
      transpileErrors = [`Syntax transpile error: ${errMsg.slice(0, 160)}`];
    }
  }

  return Array.from(new Set([...transpileErrors, ...dupDiagnostics])).slice(0, 6);
}

const SUSPICIOUS_BRANDING_RE = /(?:powered\s+by\s+(?:chatgpt|claude|gpt-4)|lorem\s+ipsum\s+dolor)/i;

function extractPythonTopLevelSymbols(code: string): string[] {
  const symbols: string[] = [];
  const lines = code.split('\n');
  for (const line of lines) {
    const fnMatch = line.match(/^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/);
    if (fnMatch) {
      symbols.push(`def:${fnMatch[1]}`);
      continue;
    }
    const clsMatch = line.match(/^class\s+([A-Za-z_]\w*)\b/);
    if (clsMatch) {
      symbols.push(`class:${clsMatch[1]}`);
    }
  }
  return Array.from(new Set(symbols));
}

function collectPythonSyntaxDiagnostics(code: string): string[] {
  try {
    execFileSync('python3', ['-c', 'import ast, sys; ast.parse(sys.stdin.read())'], {
      input: code,
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: 5000,
    });
    return [];
  } catch (err: unknown) {
    const e = err as { code?: string; stderr?: string | Buffer; message?: string };
    if (e.code === 'ENOENT' || e.code === 'EACCES') {
      return [];
    }
    const stderr = typeof e.stderr === 'string' ? e.stderr : e.stderr?.toString('utf8') || e.message || 'Python syntax error';
    const compact = stderr
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .slice(-3)
      .join(' | ');
    return [compact || 'Python SyntaxError'];
  }
}

function evaluatePythonAstDiff(original: string, proposed: string): AstDiffResult {
  const reasons: string[] = [];
  const warnings: string[] = [];

  const origSymbols = original.trim().length > 0 ? extractPythonTopLevelSymbols(original) : [];
  const propSymbols = extractPythonTopLevelSymbols(proposed);
  const propSet = new Set(propSymbols);
  const origSet = new Set(origSymbols);

  const droppedExports = origSymbols.filter((s) => !propSet.has(s));
  const addedExports = propSymbols.filter((s) => !origSet.has(s));

  if (droppedExports.length > 0) {
    warnings.push(`Python top-level symbol(s) dropped: ${droppedExports.slice(0, 6).join(', ')}`);
  }

  const syntaxErrors = collectPythonSyntaxDiagnostics(proposed);
  if (syntaxErrors.length > 0) {
    reasons.push(`Python syntax error(s): ${syntaxErrors.join(' | ')}`);
  }

  if (SUSPICIOUS_BRANDING_RE.test(proposed) && !SUSPICIOUS_BRANDING_RE.test(original)) {
    reasons.push('Unauthorized placeholder or external branding injection detected in proposed Python file.');
  }

  const unionSize = new Set([...origSymbols, ...propSymbols]).size;
  const symmetricDiff = droppedExports.length + addedExports.length;
  const structuralDriftScore = unionSize > 0 ? Math.min(1, symmetricDiff / Math.max(1, origSymbols.length)) : 0;

  return {
    passed: reasons.length === 0,
    reasons,
    warnings,
    structuralDriftScore: Number(structuralDriftScore.toFixed(2)),
    originalExports: origSymbols,
    proposedExports: propSymbols,
    droppedExports,
    addedExports,
    contractChanges: [],
    syntaxErrors,
  };
}

const SHELL_EXTENSIONS = new Set(['.sh', '.bash']);

function collectShellSyntaxDiagnostics(code: string): string[] {
  try {
    execFileSync('bash', ['-n'], {
      input: code,
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: 5000,
    });
    return [];
  } catch (err: unknown) {
    const e = err as { code?: string; stderr?: string | Buffer; message?: string };
    if (e.code === 'ENOENT' || e.code === 'EACCES') {
      return [];
    }
    const stderr = typeof e.stderr === 'string' ? e.stderr : e.stderr?.toString('utf8') || e.message || 'Shell syntax error';
    const compact = stderr
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .slice(-3)
      .join(' | ');
    return [compact || 'Shell syntax error'];
  }
}

function evaluateShellAstDiff(original: string, proposed: string): AstDiffResult {
  const reasons: string[] = [];
  const warnings: string[] = [];
  const syntaxErrors = collectShellSyntaxDiagnostics(proposed);
  if (syntaxErrors.length > 0) {
    reasons.push(`Shell syntax error(s): ${syntaxErrors.join(' | ')}`);
  }

  if (SUSPICIOUS_BRANDING_RE.test(proposed) && !SUSPICIOUS_BRANDING_RE.test(original)) {
    reasons.push('Unauthorized placeholder or external branding injection detected in proposed shell script.');
  }

  return {
    passed: reasons.length === 0,
    reasons,
    warnings,
    structuralDriftScore: 0,
    originalExports: [],
    proposedExports: [],
    droppedExports: [],
    addedExports: [],
    contractChanges: [],
    syntaxErrors,
  };
}

function isTsConfigPath(filePath: string): boolean {
  const base = filePath.replace(/\\/g, '/').split('/').pop()?.toLowerCase() || '';
  return base === 'tsconfig.json' || /^tsconfig\..+\.json$/i.test(base);
}

function evaluateTsConfigDiff(filePath: string, original: string, proposed: string): AstDiffResult {
  const reasons: string[] = [];
  const warnings: string[] = [];
  const syntaxErrors: string[] = [];
  const contractChanges: string[] = [];

  const parsedProp = ts.parseConfigFileTextToJson(filePath, proposed);
  if (parsedProp.error) {
    const errText = formatTsDiagnostic(parsedProp.error);
    syntaxErrors.push(errText);
    reasons.push(`tsconfig syntax error(s): ${errText}`);
  }

  const propConfigObj =
    parsedProp.config && typeof parsedProp.config === 'object' && !Array.isArray(parsedProp.config)
      ? (parsedProp.config as Record<string, unknown>)
      : null;

  if (!propConfigObj) {
    if (syntaxErrors.length === 0) {
      syntaxErrors.push('Root tsconfig value must be a JSON object.');
      reasons.push('tsconfig schema error: root configuration must be a JSON object.');
    }
    return {
      passed: false,
      reasons,
      warnings,
      structuralDriftScore: 1,
      originalExports: [],
      proposedExports: [],
      droppedExports: [],
      addedExports: [],
      contractChanges,
      syntaxErrors,
    };
  }

  if (
    propConfigObj.compilerOptions !== undefined &&
    (typeof propConfigObj.compilerOptions !== 'object' ||
      propConfigObj.compilerOptions === null ||
      Array.isArray(propConfigObj.compilerOptions))
  ) {
    const errMsg = 'compilerOptions must be a JSON object.';
    syntaxErrors.push(errMsg);
    reasons.push(`tsconfig schema error: ${errMsg}`);
  }

  const propRawOpts =
    propConfigObj.compilerOptions &&
    typeof propConfigObj.compilerOptions === 'object' &&
    !Array.isArray(propConfigObj.compilerOptions)
      ? (propConfigObj.compilerOptions as Record<string, unknown>)
      : {};

  const convertedProp = ts.convertCompilerOptionsFromJson(propRawOpts, '.', filePath);
  if (Array.isArray(convertedProp.errors) && convertedProp.errors.length > 0) {
    const optionErrors = convertedProp.errors.slice(0, 6).map(formatTsDiagnostic);
    syntaxErrors.push(...optionErrors);
    reasons.push(`tsconfig compilerOptions error(s): ${optionErrors.join(' | ')}`);
  }

  // Incompatible JSX options (react-jsx / react-jsxdev cannot be paired with jsxFactory / jsxFragmentFactory)
  const jsxMode = typeof propRawOpts.jsx === 'string' ? propRawOpts.jsx.trim().toLowerCase() : '';
  if (
    (jsxMode === 'react-jsx' || jsxMode === 'react-jsxdev') &&
    (propRawOpts.jsxFactory !== undefined || propRawOpts.jsxFragmentFactory !== undefined)
  ) {
    const msg = `compilerOptions.jsx "${propRawOpts.jsx}" is incompatible with jsxFactory / jsxFragmentFactory`;
    contractChanges.push(msg);
    syntaxErrors.push(msg);
    reasons.push(`tsconfig schema error: ${msg}.`);
  }

  // Invalid negation patterns in exclude (TypeScript does not support "!pattern" in tsconfig exclude)
  if (Array.isArray(propConfigObj.exclude)) {
    const invalidExcludes = propConfigObj.exclude.filter(
      (entry): entry is string => typeof entry === 'string' && entry.trim().startsWith('!')
    );
    if (invalidExcludes.length > 0) {
      const msg = `invalid negation entry in exclude (${invalidExcludes.slice(0, 3).join(', ')})`;
      contractChanges.push(msg);
      syntaxErrors.push(msg);
      reasons.push(`tsconfig schema error: ${msg}.`);
    }
  }

  const propOptKeys = Object.keys(propRawOpts).sort();
  let origOptKeys: string[] = [];

  if (original.trim().length > 0) {
    const parsedOrig = ts.parseConfigFileTextToJson(filePath, original);
    const origConfigObj =
      parsedOrig.config && typeof parsedOrig.config === 'object' && !Array.isArray(parsedOrig.config)
        ? (parsedOrig.config as Record<string, unknown>)
        : {};
    const origRawOpts =
      origConfigObj.compilerOptions &&
      typeof origConfigObj.compilerOptions === 'object' &&
      !Array.isArray(origConfigObj.compilerOptions)
        ? (origConfigObj.compilerOptions as Record<string, unknown>)
        : {};
    origOptKeys = Object.keys(origRawOpts).sort();
    const convertedOrig = ts.convertCompilerOptionsFromJson(origRawOpts, '.', filePath);

    const STRICTNESS_OPTIONS = [
      'strict',
      'noImplicitAny',
      'strictNullChecks',
      'strictFunctionTypes',
      'strictBindCallApply',
      'strictPropertyInitialization',
      'noImplicitThis',
      'useUnknownInCatchVariables',
      'alwaysStrict',
      'noUnusedLocals',
      'noUnusedParameters',
      'exactOptionalPropertyTypes',
      'noImplicitReturns',
      'noFallthroughCasesInSwitch',
      'noUncheckedIndexedAccess',
      'noImplicitOverride',
      'noPropertyAccessFromIndexSignature',
    ] as const;

    const STRICT_IMPLIED_OPTIONS = new Set<string>([
      'noImplicitAny',
      'strictNullChecks',
      'strictFunctionTypes',
      'strictBindCallApply',
      'strictPropertyInitialization',
      'noImplicitThis',
      'useUnknownInCatchVariables',
      'alwaysStrict',
    ]);

    for (const opt of STRICTNESS_OPTIONS) {
      const origVal = origRawOpts[opt];
      const propVal = propRawOpts[opt];
      if (origVal === true && propVal !== true) {
        const msg =
          opt === 'strict'
            ? 'compilerOptions.strict downgraded or removed (was true)'
            : `compilerOptions.${opt} turned off or removed (was true)`;
        contractChanges.push(msg);
        reasons.push(`tsconfig regression: ${msg}.`);
      } else if (
        origRawOpts.strict === true &&
        STRICT_IMPLIED_OPTIONS.has(opt) &&
        propVal === false
      ) {
        const msg = `compilerOptions.${opt} turned off while strict is enabled`;
        contractChanges.push(msg);
        reasons.push(`tsconfig regression: ${msg}.`);
      }
    }

    if (convertedOrig.options.noEmit === true && convertedProp.options.noEmit !== true) {
      const msg = 'compilerOptions.noEmit disabled or removed (was true)';
      contractChanges.push(msg);
      reasons.push(`tsconfig regression: ${msg}.`);
    }
    if (convertedOrig.options.isolatedModules === true && convertedProp.options.isolatedModules === false) {
      const msg = 'compilerOptions.isolatedModules disabled (was true)';
      contractChanges.push(msg);
      reasons.push(`tsconfig regression: ${msg}.`);
    }
    if (origRawOpts.skipLibCheck !== true && propRawOpts.skipLibCheck === true) {
      const msg = 'compilerOptions.skipLibCheck enabled (weakens type checking of declaration files)';
      contractChanges.push(msg);
      reasons.push(`tsconfig regression: ${msg}.`);
    }
    if (origRawOpts.verbatimModuleSyntax !== true && propRawOpts.verbatimModuleSyntax === true) {
      warnings.push(
        'tsconfig warning: compilerOptions.verbatimModuleSyntax enabled; verify all type-only imports use "import type".'
      );
    }

    const origTypes = Array.isArray(origRawOpts.types)
      ? origRawOpts.types.filter((t): t is string => typeof t === 'string')
      : [];
    const propTypes = Array.isArray(propRawOpts.types)
      ? propRawOpts.types.filter((t): t is string => typeof t === 'string')
      : [];
    const origTypeSet = new Set(origTypes);
    const addedTypes = propTypes.filter((t) => !origTypeSet.has(t));
    if (addedTypes.length > 0) {
      warnings.push(
        `tsconfig warning: compilerOptions.types added new entries not in baseline (${addedTypes.slice(0, 4).join(', ')}).`
      );
    }

    const origPaths = convertedOrig.options.paths;
    const propPaths = convertedProp.options.paths;
    if (origPaths && origPaths['@/*']) {
      if (!propPaths || !Array.isArray(propPaths['@/*']) || propPaths['@/*'].length === 0) {
        const msg = 'compilerOptions.paths["@/*"] path alias removed';
        contractChanges.push(msg);
        reasons.push(`tsconfig regression: ${msg}.`);
      }
    }

    const origHasInclude = Array.isArray(origConfigObj.include) && origConfigObj.include.length > 0;
    const propHasInclude = Array.isArray(propConfigObj.include);
    if (!origHasInclude && propHasInclude) {
      const propIncludes = (propConfigObj.include as unknown[])
        .filter((e): e is string => typeof e === 'string')
        .map((e) => e.trim().replace(/^\.\//, ''));
      const coversAll = propIncludes.some((e) => e === '**/*' || e === '**');
      if (!coversAll) {
        const msg = `tsconfig include narrowed default scope to: ${propIncludes.join(', ') || '[]'}`;
        contractChanges.push(msg);
        reasons.push(`tsconfig regression: ${msg}.`);
      }
    } else if (origHasInclude && propHasInclude) {
      const origIncludes = (origConfigObj.include as unknown[])
        .filter((e): e is string => typeof e === 'string')
        .map((e) => e.trim());
      const propIncludes = (propConfigObj.include as unknown[])
        .filter((e): e is string => typeof e === 'string')
        .map((e) => e.trim());
      if (propIncludes.length === 0) {
        const msg = 'tsconfig include array emptied';
        contractChanges.push(msg);
        reasons.push(`tsconfig regression: ${msg}.`);
      } else {
        const norm = (s: string) => s.replace(/^\.\//, '').replace(/\/+$/, '');
        const propNormSet = new Set(propIncludes.map(norm));
        const isCoveredBy = (origEntry: string, propEntry: string): boolean => {
          const o = norm(origEntry);
          const p = norm(propEntry);
          if (o === p) return true;
          if (p === '**/*' || p === '**') return true;
          if (p.endsWith('/**/*') || p.endsWith('/**')) {
            const prefix = p.replace(/\/\*\*(\/\*)?$/, '');
            if (o === prefix || o.startsWith(`${prefix}/`)) return true;
          }
          if (o.startsWith(`${p}/`) && !p.includes('*')) return true;
          return false;
        };
        const droppedIncludes = origIncludes.filter(
          (entry) => !propNormSet.has(norm(entry)) && !propIncludes.some((p) => isCoveredBy(entry, p))
        );
        if (droppedIncludes.length > 0) {
          const msg = `tsconfig include dropped existing source glob(s): ${droppedIncludes.join(', ')}`;
          contractChanges.push(msg);
          reasons.push(`tsconfig regression: ${msg}.`);
        }
      }
    }

    if (Array.isArray(propConfigObj.exclude)) {
      const normExcl = (s: string) => s.trim().replace(/^\.\//, '').replace(/\/+$/, '');
      const origExcludes = Array.isArray(origConfigObj.exclude)
        ? origConfigObj.exclude.filter((e): e is string => typeof e === 'string').map(normExcl)
        : [];
      const origExclSet = new Set(origExcludes);
      const propExcludes = propConfigObj.exclude
        .filter((e): e is string => typeof e === 'string' && !e.trim().startsWith('!'))
        .map((e) => e.trim());
      const addedExcludes = propExcludes.filter((e) => !origExclSet.has(normExcl(e)));
      if (addedExcludes.length > 0) {
        const msg = `tsconfig exclude added new exclusion(s): ${addedExcludes.slice(0, 4).join(', ')}`;
        contractChanges.push(msg);
        reasons.push(`tsconfig regression: ${msg}.`);
      }
    }
  }

  const origSet = new Set(origOptKeys);
  const propSet = new Set(propOptKeys);
  const droppedExports = origOptKeys.filter((k) => !propSet.has(k));
  const addedExports = propOptKeys.filter((k) => !origSet.has(k));
  const unionSize = new Set([...origOptKeys, ...propOptKeys]).size;
  const drift =
    unionSize > 0 ? Math.min(1, (droppedExports.length + addedExports.length) / Math.max(1, origOptKeys.length)) : 0;

  return {
    passed: reasons.length === 0,
    reasons,
    warnings,
    structuralDriftScore: Number(drift.toFixed(2)),
    originalExports: origOptKeys,
    proposedExports: propOptKeys,
    droppedExports,
    addedExports,
    contractChanges,
    syntaxErrors,
  };
}

const BROWSER_FORBIDDEN_PROCESS_APIS = [
  { label: 'process.memoryUsage(', regex: /\bprocess\s*\.\s*memoryUsage\s*\(/g },
  { label: 'process.hrtime(', regex: /\bprocess\s*\.\s*hrtime\s*\(/g },
  { label: 'process.exit(', regex: /\bprocess\s*\.\s*exit\s*\(/g },
];

function stripJsComments(code: string): string {
  return code
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function isClientBrowserFile(filePath: string, original: string, proposed: string): boolean {
  const normalized = filePath.replace(/\\/g, '/');
  // Never flag server routes, standalone server files, or V1 engine internals
  if (/(^|\/)(api|server)\//i.test(normalized) || /^server\./i.test(normalized) || /\/lib\/v1\//i.test(normalized)) {
    return false;
  }
  if (/(^|\/)src\/(components|hooks)\//i.test(normalized)) {
    return true;
  }
  const hasUseClient = (src: string) => /^\s*(?:\/\*[\s\S]*?\*\/\s*|\/\/.*\n\s*)*['"]use client['"]\s*;?/.test(src);
  return hasUseClient(proposed) || hasUseClient(original);
}

function checkBrowserProcessRegression(filePath: string, original: string, proposed: string): string[] {
  if (!isClientBrowserFile(filePath, original, proposed)) {
    return [];
  }
  const origClean = stripJsComments(original);
  const propClean = stripJsComments(proposed);
  const hits: string[] = [];

  for (const api of BROWSER_FORBIDDEN_PROCESS_APIS) {
    const origCount = (origClean.match(api.regex) || []).length;
    const propCount = (propClean.match(api.regex) || []).length;
    if (propCount > origCount) {
      hits.push(
        `Client/browser regression: introduced Node-only "${api.label})" call in browser module "${filePath}".`
      );
    }
  }
  return hits;
}

export function evaluateAstDiff(
  filePath: string,
  original: string,
  proposed: string
): AstDiffResult {
  try {
    const lower = filePath.toLowerCase();
    if (isTsConfigPath(lower)) {
      return evaluateTsConfigDiff(filePath, original, proposed);
    }

    if (lower.endsWith('.py')) {
      return evaluatePythonAstDiff(original, proposed);
    }

    if ([...SHELL_EXTENSIONS].some((ext) => lower.endsWith(ext))) {
      return evaluateShellAstDiff(original, proposed);
    }

    const hasTsExt = [...TS_EXTENSIONS].some((ext) => lower.endsWith(ext));
    const scriptKind = hasTsExt ? getScriptKind(filePath) : null;

    if (!scriptKind) {
      return {
        passed: true,
        reasons: [],
        warnings: [],
        structuralDriftScore: 0,
        originalExports: [],
        proposedExports: [],
        droppedExports: [],
        addedExports: [],
        contractChanges: [],
        syntaxErrors: [],
      };
    }

    const reasons: string[] = [];
    const warnings: string[] = [];

    const origContracts = extractPublicContracts(original, filePath, scriptKind);
    const propContracts = extractPublicContracts(proposed, filePath, scriptKind);

    const origSymbols = [...origContracts.keys()];
    const propSymbols = [...propContracts.keys()];

    const droppedExports = origSymbols.filter((s) => !propContracts.has(s));
    const addedExports = propSymbols.filter((s) => !origContracts.has(s));

    if (droppedExports.length > 0) {
      warnings.push(`Public API symbol(s) dropped: ${droppedExports.slice(0, 6).join(', ')}`);
    }

    const contractChanges = compareContracts(origContracts, propContracts);
    if (contractChanges.length > 0) {
      warnings.push(`Public API contract incompatibility: ${contractChanges.slice(0, 4).join(' | ')}`);
    }

    const unionSize = new Set([...origSymbols, ...propSymbols]).size;
    const symmetricDiff = droppedExports.length + addedExports.length;
    const structuralDriftScore = unionSize > 0 ? Math.min(1, symmetricDiff / Math.max(1, origSymbols.length)) : 0;

    if (origSymbols.length >= 4 && structuralDriftScore > 0.65) {
      warnings.push(
        `High AST structural drift (${Math.round(structuralDriftScore * 100)}% symbol churn relative to original API).`
      );
    }

    const syntaxErrors = collectSyntaxDiagnostics(proposed, filePath, scriptKind);
    if (syntaxErrors.length > 0) {
      reasons.push(`TypeScript syntax error(s): ${syntaxErrors.join(' | ')}`);
    }

    if (SUSPICIOUS_BRANDING_RE.test(proposed) && !SUSPICIOUS_BRANDING_RE.test(original)) {
      reasons.push('Unauthorized placeholder or external branding injection detected in proposed AST.');
    }

    const browserProcessIssues = checkBrowserProcessRegression(filePath, original, proposed);
    if (browserProcessIssues.length > 0) {
      reasons.push(...browserProcessIssues);
    }

    return {
      passed: reasons.length === 0,
      reasons,
      warnings,
      structuralDriftScore: Number(structuralDriftScore.toFixed(2)),
      originalExports: origSymbols,
      proposedExports: propSymbols,
      droppedExports,
      addedExports,
      contractChanges,
      syntaxErrors,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      passed: false,
      reasons: [`AST inspection diagnostic error: ${msg.slice(0, 200)}`],
      warnings: [],
      structuralDriftScore: 1,
      originalExports: [],
      proposedExports: [],
      droppedExports: [],
      addedExports: [],
      contractChanges: [],
      syntaxErrors: [msg.slice(0, 200)],
    };
  }
}
