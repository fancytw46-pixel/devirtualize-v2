import * as luaparse from 'luaparse';

export interface LifterInput {
  code: string;
  ast: any;
  lookupFnName: string | null;
  lookupMap: Map<number, string>;
  poolTableName: string | null;
  innerBodyRange: [number, number] | null;
  mainVmFnRange: [number, number] | null;
  envParamName: string | null;
}

export interface LifterOutput {
  liftedCode: string;
  foldedExpressions: number;
  inlinedLookups: number;
  unflattenedBlocks: number;
}

interface CfgBlock {
  id: number;
  min: number;
  max: number;
  rawBody: string;
  stmts: any[];
}

function evalNumAst(node: any, stats?: { foldedExpressions: number }): number | null {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'NumericLiteral') {
    return typeof node.value === 'number' ? node.value : null;
  }
  if (node.type === 'UnaryExpression' && node.operator === '-') {
    const v = evalNumAst(node.argument, stats);
    if (v !== null) {
      if (stats) stats.foldedExpressions++;
      return -v;
    }
  }
  if (node.type === 'BinaryExpression') {
    const l = evalNumAst(node.left, stats);
    const r = evalNumAst(node.right, stats);
    if (l !== null && r !== null) {
      let res: number | null = null;
      switch (node.operator) {
        case '+':
          res = l + r;
          break;
        case '-':
          res = l - r;
          break;
        case '*':
          res = l * r;
          break;
        case '/':
          if (r !== 0) res = l / r;
          break;
        case '%':
          if (r !== 0) res = l % r;
          break;
        case '^':
          res = Math.pow(l, r);
          break;
      }
      if (res !== null && Number.isFinite(res)) {
        if (stats) stats.foldedExpressions++;
        return res;
      }
    }
  }
  return null;
}

function unescapeLuaString(raw: string): string {
  return raw
    .replace(/\\(\d{1,3})/g, (_, dec) => {
      const c = parseInt(dec, 10);
      return c >= 0 && c <= 255 ? String.fromCharCode(c) : _;
    })
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

export function formatLuaLiteral(str: string): string {
  const escaped = str
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\t/g, '\\t');
  return `"${escaped}"`;
}

function isDispatchIf(stmt: any, stateVar: string): boolean {
  return (
    stmt?.type === 'IfStatement' &&
    Array.isArray(stmt.clauses) &&
    stmt.clauses.length === 2 &&
    stmt.clauses[0].type === 'IfClause' &&
    stmt.clauses[1].type === 'ElseClause' &&
    stmt.clauses[0].condition?.type === 'BinaryExpression' &&
    stmt.clauses[0].condition.operator === '<' &&
    stmt.clauses[0].condition.left?.type === 'Identifier' &&
    stmt.clauses[0].condition.left.name === stateVar
  );
}

function collectCfgBlocks(
  stmt: any,
  stateVar: string,
  min: number,
  max: number,
  src: string,
  out: CfgBlock[]
) {
  if (!stmt) return;
  if (isDispatchIf(stmt, stateVar)) {
    const mid = evalNumAst(stmt.clauses[0].condition.right);
    if (mid === null) return;

    const thenBody = stmt.clauses[0].body || [];
    if (thenBody.length === 1 && isDispatchIf(thenBody[0], stateVar)) {
      collectCfgBlocks(thenBody[0], stateVar, min, mid - 1, src, out);
    } else if (thenBody.length > 0) {
      const start = thenBody[0].range[0];
      const end = thenBody[thenBody.length - 1].range[1];
      out.push({
        id: out.length,
        min,
        max: mid - 1,
        rawBody: src.slice(start, end),
        stmts: thenBody,
      });
    }

    const elseBody = stmt.clauses[1].body || [];
    if (elseBody.length === 1 && isDispatchIf(elseBody[0], stateVar)) {
      collectCfgBlocks(elseBody[0], stateVar, mid, max, src, out);
    } else if (elseBody.length > 0) {
      const start = elseBody[0].range[0];
      const end = elseBody[elseBody.length - 1].range[1];
      out.push({
        id: out.length,
        min: mid,
        max,
        rawBody: src.slice(start, end),
        stmts: elseBody,
      });
    }
  }
}

function replaceAstConstantsInSlice(
  codeSlice: string,
  baseOffset: number,
  rootNode: any,
  lookupFnName: string | null,
  lookupMap: Map<number, string>,
  stats: { foldedExpressions: number; inlinedLookups: number }
): string {
  const replacements: Array<{ start: number; end: number; text: string }> = [];

  function visit(node: any) {
    if (!node || typeof node !== 'object') return;

    if (
      lookupFnName &&
      node.type === 'CallExpression' &&
      node.base?.type === 'Identifier' &&
      node.base.name === lookupFnName &&
      node.arguments?.length === 1 &&
      node.range
    ) {
      const idx = evalNumAst(node.arguments[0], stats);
      if (idx !== null && lookupMap.has(idx)) {
        stats.inlinedLookups++;
        replacements.push({
          start: node.range[0],
          end: node.range[1],
          text: formatLuaLiteral(lookupMap.get(idx)!),
        });
        return;
      }
    }

    if ((node.type === 'BinaryExpression' || node.type === 'UnaryExpression') && node.range) {
      const val = evalNumAst(node, stats);
      if (val !== null) {
        replacements.push({
          start: node.range[0],
          end: node.range[1],
          text: String(val),
        });
        return;
      }
    }

    if (node.type === 'StringLiteral' && node.range && typeof node.raw === 'string') {
      if (/\\(\d{1,3}|x[0-9a-fA-F]{2})/.test(node.raw)) {
        const inner = node.raw.slice(1, -1);
        const unescaped = unescapeLuaString(inner);
        if (/^[\x20-\x7e\t\r\n]+$/.test(unescaped)) {
          replacements.push({
            start: node.range[0],
            end: node.range[1],
            text: formatLuaLiteral(unescaped),
          });
          return;
        }
      }
    }

    for (const k of Object.keys(node)) {
      if (k === 'range' || k === 'loc') continue;
      const child = node[k];
      if (Array.isArray(child)) {
        for (const item of child) visit(item);
      } else if (child && typeof child === 'object' && child.type) {
        visit(child);
      }
    }
  }

  if (Array.isArray(rootNode)) {
    for (const s of rootNode) visit(s);
  } else {
    visit(rootNode);
  }

  replacements.sort((a, b) => b.start - a.start);
  let out = codeSlice;
  let lastStart = Infinity;
  for (const r of replacements) {
    const rs = r.start - baseOffset;
    const re = r.end - baseOffset;
    if (rs < 0 || re > out.length || re > lastStart) continue;
    const prevCh = rs > 0 ? out[rs - 1] : '';
    const nextCh = re < out.length ? out[re] : '';
    const needPre = /[A-Za-z0-9_]/.test(prevCh) && /^[A-Za-z0-9_]/.test(r.text) ? ' ' : '';
    const needPost = /[A-Za-z0-9_]$/.test(r.text) && /[A-Za-z0-9_]/.test(nextCh) ? ' ' : '';
    out = out.slice(0, rs) + needPre + r.text + needPost + out.slice(re);
    lastStart = rs;
  }
  return out;
}

interface ParsedTransition {
  bodyLines: string[];
  kind: 'jump' | 'branch' | 'return' | 'dynamic';
  nextState?: number;
  condExpr?: string;
  thenState?: number;
  elseState?: number;
  returnExpr?: string;
}

function parseAndAnalyzeBlock(
  blockCode: string,
  stateVar: string,
  closureNames: Set<string>,
  allocFnName: string | null,
  gcFnName: string | null,
  stackName: string | null,
  envName: string | null
): ParsedTransition {
  let kind: ParsedTransition['kind'] = 'dynamic';
  let nextState: number | undefined;
  let condExpr: string | undefined;
  let thenState: number | undefined;
  let elseState: number | undefined;
  const keptStmts: string[] = [];

  let stmtsAst: any[] = [];
  try {
    const parsed = luaparse.parse(blockCode, { luaVersion: '5.1', ranges: true });
    if (Array.isArray(parsed.body)) {
      stmtsAst = parsed.body;
    }
  } catch {
    // Fallback below if malformed snippet
  }

  if (stmtsAst.length === 0) {
    return {
      bodyLines: blockCode
        .split(/\n+/)
        .map((l) => l.trim())
        .filter(Boolean),
      kind: 'dynamic',
    };
  }

  for (let i = 0; i < stmtsAst.length; i++) {
    const node = stmtsAst[i];
    const stmtText = blockCode.slice(node.range[0], node.range[1]).trim();

    if (
      node.type === 'AssignmentStatement' &&
      node.variables?.length === 1 &&
      node.variables[0].type === 'Identifier' &&
      node.variables[0].name === stateVar &&
      node.init?.length === 1
    ) {
      const rhs = node.init[0];
      // Case 1: stateVar = cond and THEN_NUM or ELSE_NUM
      if (
        rhs.type === 'LogicalExpression' &&
        rhs.operator === 'or' &&
        rhs.left?.type === 'LogicalExpression' &&
        rhs.left.operator === 'and'
      ) {
        const tVal = evalNumAst(rhs.left.right);
        const eVal = evalNumAst(rhs.right);
        if (tVal !== null && eVal !== null) {
          kind = 'branch';
          condExpr = blockCode.slice(rhs.left.left.range[0], rhs.left.left.range[1]).trim();
          thenState = tVal;
          elseState = eVal;
          continue;
        }
      }

      // Case 2: stateVar = CONST_NUM
      const numVal = evalNumAst(rhs);
      if (numVal !== null) {
        kind = 'jump';
        nextState = numVal;
        continue;
      }

      // Case 3: stateVar = nil or env[deadGlobal] -> VM exit / return
      if (rhs.type === 'NilLiteral' || (envName && rhs.type === 'IndexExpression' && rhs.base?.name === envName)) {
        kind = 'return';
        continue;
      }

      // Case 4: stateVar = temp (only treat as return/dynamic if no later stateVar assignment exists AND rhs isn't a boolean/temp reuse)
      if (rhs.type === 'BooleanLiteral') {
        // Reused as boolean literal temp, keep scanning
      } else {
        const hasLaterStateAssign = stmtsAst
          .slice(i + 1)
          .some(
            (later) =>
              later.type === 'AssignmentStatement' &&
              later.variables?.length === 1 &&
              later.variables[0].name === stateVar
          );
        if (!hasLaterStateAssign) {
          kind = 'return';
          continue;
        }
      }
    }

    // Filter out pure Prometheus GC / stack slot bookkeeping noise
    if (gcFnName && new RegExp(`^${gcFnName}\\([^()]+\\)$`).test(stmtText)) {
      continue;
    }
    if (allocFnName && new RegExp(`^[A-Za-z_]\\w*\\s*=\\s*${allocFnName}\\(\\)$`).test(stmtText)) {
      continue;
    }
    if (stackName && new RegExp(`^${stackName}\\[[^\\]]+\\]\\s*=\\s*nil$`).test(stmtText)) {
      continue;
    }

    let cleaned = stmtText;
    if (envName) {
      cleaned = cleaned.replace(
        new RegExp(`\\b${envName}\\[("([^"]+)")\\]`, 'g'),
        (_, _q, ident) => (/^[A-Za-z_][A-Za-z0-9_]*$/.test(ident) ? ident : `_ENV[${_q}]`)
      );
    }
    for (const cname of closureNames) {
      cleaned = cleaned.replace(
        new RegExp(`\\b${cname}\\((-?\\d+),\\s*\\{([^}]*)\\}\\)`, 'g'),
        (_, stNum) => `__fn_${stNum.replace('-', 'n')}`
      );
    }

    keptStmts.push(cleaned);
  }

  return {
    bodyLines: keptStmts,
    kind,
    nextState,
    condExpr,
    thenState,
    elseState,
  };
}

function simplifyRegisterExpressions(lines: string[], stackName: string | null): string[] {
  // Fold obvious short single-use register assignments inside each basic block:
  // e.g. `k = "game"\n l = _ENV[k]` or `b = game\n H = b["GetService"]\n l = H(b, "Players")` -> `game:GetService("Players")`
  const out: string[] = [];
  const env = new Map<string, string>();

  const substExpr = (expr: string): string => {
    let cur = expr.trim();
    // Replace `var["Prop"]` -> `var.Prop`
    cur = cur.replace(/\b([A-Za-z_]\w*)\["([A-Za-z_]\w*)"\]/g, '$1.$2');
    // Substitute known simple identifiers when safe (don't recurse infinitely)
    if (/^[A-Za-z_]\w*$/.test(cur) && env.has(cur)) {
      return env.get(cur)!;
    }
    return cur;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;

    // Skip dead `x = {}` followed by nothing or VM stack pushes
    if (stackName && new RegExp(`^${stackName}\\[[A-Za-z_]\\w*\\]\\s*=\\s*`).test(line)) {
      const mStack = new RegExp(`^${stackName}\\[([A-Za-z_]\\w*)\\]\\s*=\\s*(.+)$`).exec(line);
      if (mStack) {
        env.set(`${stackName}[${mStack[1]}]`, substExpr(mStack[2]));
      }
      continue;
    }

    // Match `var = val`
    const mAssign = /^([A-Za-z_]\w*)\s*=\s*(.+)$/.exec(line);
    if (mAssign) {
      const lhs = mAssign[1];
      let rhs = mAssign[2].trim();

      // Replace simple base identifiers inside rhs index/call patterns
      rhs = rhs.replace(/\b([A-Za-z_]\w*)\["([A-Za-z_]\w*)"\]/g, (_, obj, prop) => {
        const resolvedObj = env.get(obj) || obj;
        return `${resolvedObj}.${prop}`;
      });
      rhs = rhs.replace(/\b([A-Za-z_]\w*)\[([A-Za-z_]\w*)\]/g, (_, obj, key) => {
        const resolvedObj = env.get(obj) || obj;
        const resolvedKey = env.get(key) || key;
        const strMatch = /^"([A-Za-z_]\w*)"$/.exec(resolvedKey);
        if (strMatch) return `${resolvedObj}.${strMatch[1]}`;
        return `${resolvedObj}[${resolvedKey}]`;
      });

      // Resolve `fnVar(arg1, ...)` calls when `fnVar` resolves to an expression
      const mCall = /^([A-Za-z_]\w*)\((.*)\)$/.exec(rhs);
      if (mCall && env.has(mCall[1])) {
        const targetFn = env.get(mCall[1])!;
        const args = mCall[2]
          .split(',')
          .map((a) => a.trim())
          .filter(Boolean)
          .map((a) => env.get(a) || a);
        // Check self-call method sugar: obj.Method(obj, ...) -> obj:Method(...)
        const dotIdx = targetFn.lastIndexOf('.');
        if (dotIdx > 0 && args.length > 0 && args[0] === targetFn.slice(0, dotIdx)) {
          rhs = `${targetFn.slice(0, dotIdx)}:${targetFn.slice(dotIdx + 1)}(${args.slice(1).join(', ')})`;
        } else {
          rhs = `${targetFn}(${args.join(', ')})`;
        }
        out.push(`local ${lhs} = ${rhs}`);
        env.set(lhs, lhs);
        continue;
      }

      // If RHS is a pure literal or simple global/property alias, cache for next statements
      if (
        /^"[^"]*"$/.test(rhs) ||
        /^-?\d+(\.\d+)?$/.test(rhs) ||
        /^(true|false|nil)$/.test(rhs) ||
        /^[A-Za-z_]\w*(\.[A-Za-z_]\w*)*$/.test(rhs)
      ) {
        env.set(lhs, rhs);
        continue;
      }

      out.push(`${lhs} = ${rhs}`);
      env.delete(lhs);
      continue;
    }

    // Standalone call `fnVar(...)`
    const mBareCall = /^([A-Za-z_]\w*)\((.*)\)$/.exec(line);
    if (mBareCall) {
      const targetFn = env.get(mBareCall[1]) || mBareCall[1];
      const args = mBareCall[2]
        .split(',')
        .map((a) => a.trim())
        .filter(Boolean)
        .map((a) => env.get(a) || a);
      const dotIdx = targetFn.lastIndexOf('.');
      if (dotIdx > 0 && args.length > 0 && args[0] === targetFn.slice(0, dotIdx)) {
        out.push(`${targetFn.slice(0, dotIdx)}:${targetFn.slice(dotIdx + 1)}(${args.slice(1).join(', ')})`);
      } else {
        out.push(`${targetFn}(${args.join(', ')})`);
      }
      continue;
    }

    out.push(line);
  }

  return out;
}

export function liftPrometheusCfg(input: LifterInput): LifterOutput | null {
  const { code, ast, lookupFnName, lookupMap, mainVmFnRange } = input;
  if (!mainVmFnRange || !ast?.body?.[0]?.arguments?.[0]?.base?.body) return null;

  const stats = { foldedExpressions: 0, inlinedLookups: 0 };
  const outerBody = ast.body[0].arguments[0].base.body;
  const innerRet = outerBody[outerBody.length - 1];
  const innerFn = innerRet?.arguments?.[0]?.base;
  if (!innerFn || !Array.isArray(innerFn.body)) return null;

  const assignStmt = innerFn.body.find((s: any) => s.type === 'AssignmentStatement');
  if (!assignStmt || !Array.isArray(assignStmt.init)) return null;

  let vmFn: any = null;
  const closureNames = new Set<string>();
  let stackName: string | null = null;
  let allocFnName: string | null = null;
  let gcFnName: string | null = null;

  for (let i = 0; i < assignStmt.init.length; i++) {
    const init = assignStmt.init[i];
    const vname = assignStmt.variables?.[i]?.name;
    if (!vname) continue;
    if (
      init?.type === 'FunctionDeclaration' &&
      init.range?.[0] === mainVmFnRange[0] &&
      init.range?.[1] === mainVmFnRange[1]
    ) {
      vmFn = init;
    } else if (init?.type === 'FunctionDeclaration') {
      const fnSrc = code.slice(init.range[0], init.range[1]);
      if (fnSrc.includes('return function')) {
        closureNames.add(vname);
      } else if (fnSrc.includes('+1') && fnSrc.includes('return ') && fnSrc.length < 140) {
        allocFnName = vname;
      } else if (fnSrc.includes('=nil,nil') && fnSrc.length < 180) {
        gcFnName = vname;
      }
    } else if (init?.type === 'TableConstructorExpression' && !stackName) {
      stackName = vname;
    }
  }

  if (!vmFn || !Array.isArray(vmFn.body)) return null;
  const stateVar = vmFn.parameters?.[0]?.name;
  const whileStmt = vmFn.body.find((s: any) => s.type === 'WhileStatement');
  if (!stateVar || !whileStmt?.body?.[0]) return null;

  // Find initial entry state from innerFn's trailing ReturnStatement: return(k(INIT_STATE, {}))(...)
  let entryState: number | null = null;
  const innerTailRet = innerFn.body[innerFn.body.length - 1];
  if (innerTailRet?.type === 'ReturnStatement' && innerTailRet.arguments?.[0]) {
    const retArg = innerTailRet.arguments[0];
    const wrapperCall =
      retArg.type === 'CallExpression' && retArg.base?.type === 'CallExpression'
        ? retArg.base
        : retArg;
    if (wrapperCall?.type === 'CallExpression' && wrapperCall.arguments?.[0]) {
      entryState = evalNumAst(wrapperCall.arguments[0], stats);
    }
  }

  const rawBlocks: CfgBlock[] = [];
  collectCfgBlocks(whileStmt.body[0], stateVar, -Infinity, Infinity, code, rawBlocks);
  if (rawBlocks.length === 0) return null;

  const findBlock = (state: number): CfgBlock | undefined =>
    rawBlocks.find((b) => state >= b.min && state <= b.max);

  const blockCache = new Map<number, ParsedTransition>();
  const getParsedBlock = (block: CfgBlock): ParsedTransition => {
    const cached = blockCache.get(block.id);
    if (cached) return cached;
    const baseOffset = block.stmts[0].range[0];
    const decoded = replaceAstConstantsInSlice(
      block.rawBody,
      baseOffset,
      block.stmts,
      lookupFnName,
      lookupMap,
      stats
    );
    const parsed = parseAndAnalyzeBlock(
      decoded,
      stateVar,
      closureNames,
      allocFnName,
      gcFnName,
      stackName,
      input.envParamName
    );
    blockCache.set(block.id, parsed);
    return parsed;
  };

  // Reconstruct structured control flow starting from entryState (or first block if unknown)
  const liftedFunctions = new Map<string, string[]>();
  const spawnedSubStates: number[] = [];
  const visitedGlobally = new Set<number>();

  const liftCfgFromState = (startState: number, maxDepth = 400): string[] => {
    const lines: string[] = [];
    const localVisited = new Set<number>();

    const walk = (state: number, indent: string, budget: { steps: number }) => {
      let cur: number | undefined = state;
      while (cur !== undefined && budget.steps < maxDepth) {
        const blk = findBlock(cur);
        if (!blk) break;
        if (localVisited.has(blk.id)) {
          // Back-edge loop guard
          break;
        }
        localVisited.add(blk.id);
        visitedGlobally.add(blk.id);
        budget.steps++;

        const tr = getParsedBlock(blk);

        // Record any sub-closures referenced in this block
        for (const l of tr.bodyLines) {
          const matches = l.matchAll(/__fn_(n?\d+)/g);
          for (const m of matches) {
            const stNum = Number(m[1].replace('n', '-'));
            if (Number.isFinite(stNum) && !spawnedSubStates.includes(stNum)) {
              spawnedSubStates.push(stNum);
            }
          }
        }

        // Skip Anti-Tamper error blocks cleanly
        const joined = tr.bodyLines.join(' ');
        if (/Tamper Detected!/i.test(joined)) {
          break;
        }

        const simplified = simplifyRegisterExpressions(tr.bodyLines, stackName);
        for (const s of simplified) {
          lines.push(`${indent}${s}`);
        }

        if (tr.kind === 'jump' && tr.nextState !== undefined) {
          cur = tr.nextState;
          continue;
        }

        if (tr.kind === 'branch' && tr.thenState !== undefined && tr.elseState !== undefined) {
          lines.push(`${indent}if ${tr.condExpr || 'cond'} then`);
          walk(tr.thenState, `${indent}  `, budget);
          lines.push(`${indent}else`);
          walk(tr.elseState, `${indent}  `, budget);
          lines.push(`${indent}end`);
          break;
        }

        break;
      }
    };

    walk(startState, '', { steps: 0 });
    return lines;
  };

  const mainLines =
    entryState !== null
      ? liftCfgFromState(entryState, 500)
      : liftCfgFromState(rawBlocks[0].min === -Infinity ? 0 : rawBlocks[0].min, 500);

  // Lift top sub-closures spawned by the script (up to 40)
  for (let idx = 0; idx < spawnedSubStates.length && idx < 40; idx++) {
    const st = spawnedSubStates[idx];
    const fnName = `__fn_${String(st).replace('-', 'n')}`;
    if (liftedFunctions.has(fnName)) continue;
    const subLines = liftCfgFromState(st, 150);
    if (subLines.length > 0) {
      liftedFunctions.set(fnName, subLines);
    }
  }

  const outputParts: string[] = [];
  for (const [fnName, fnBody] of liftedFunctions.entries()) {
    outputParts.push(`local function ${fnName}(...)`);
    for (const l of fnBody) {
      outputParts.push(`  ${l}`);
    }
    outputParts.push('end');
    outputParts.push('');
  }

  outputParts.push(...mainLines);

  const liftedText = outputParts.join('\n').trim();
  if (!liftedText) return null;

  return {
    liftedCode: liftedText,
    foldedExpressions: stats.foldedExpressions,
    inlinedLookups: stats.inlinedLookups,
    unflattenedBlocks: visitedGlobally.size || rawBlocks.length,
  };
}
