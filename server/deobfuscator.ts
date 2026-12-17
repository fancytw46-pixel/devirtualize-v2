import * as fengari from 'fengari';
import * as luaparse from 'luaparse';
import type {
  ConstantPoolEntry,
  DeobfuscateResult,
  EnvDumpGlobalRead,
  EnvDumpGlobalWrite,
  EnvDumpResult,
  ObfuscatorFamily,
  ObfuscatorHint,
  SecurityIndicator,
} from '../src/types/deobfuscator.ts';
import { formatLuaLiteral, liftPrometheusCfg } from './prometheusLifter.ts';

const { lua, lauxlib, lualib, to_luastring, to_jsstring } = fengari;

const MAX_INPUT_BYTES = 6_000_000;
const MAX_AST_BYTES = 1_500_000;

const KNOWN_LUA_APIS = new Set([
  'print', 'warn', 'error', 'assert', 'pcall', 'xpcall', 'loadstring', 'load',
  'require', 'getfenv', 'setfenv', 'setmetatable', 'getmetatable', 'newproxy',
  'unpack', 'select', 'pairs', 'ipairs', 'next', 'type', 'typeof', 'tostring',
  'tonumber', 'rawget', 'rawset', 'rawequal', 'rawlen', 'string', 'table',
  'math', 'bit32', 'bit', 'utf8', 'os', 'debug', 'coroutine', 'buffer',
  'game', 'workspace', 'Workspace', 'script', 'plugin', 'shared', '_G', '_ENV',
  'Instance', 'Vector3', 'Vector2', 'CFrame', 'Color3', 'BrickColor', 'UDim',
  'UDim2', 'Enum', 'Rect', 'TweenInfo', 'Ray', 'Region3', 'NumberSequence',
  'ColorSequence', 'NumberRange', 'task', 'wait', 'delay', 'spawn', 'tick',
  'time', 'elapsedTime', 'GetService', 'FindFirstChild', 'WaitForChild',
  'GetChildren', 'GetDescendants', 'GetPlayers', 'HttpGet', 'HttpPost',
  'HttpService', 'JSONEncode', 'JSONDecode', 'Players', 'LocalPlayer',
  'Character', 'Humanoid', 'RunService', 'UserInputService', 'TweenService',
  'ReplicatedStorage', 'CoreGui', 'StarterGui', 'Lighting', 'MarketplaceService',
  'TeleportService', 'Shutdown', 'Kick', 'FireServer', 'InvokeServer',
  'OnClientEvent', 'Connect', 'Clone', 'Destroy', 'Drawing', 'syn', 'http',
  'request', 'http_request', 'setclipboard', 'toclipboard', 'getgenv',
  'getrenv', 'cloneref', 'gethui', 'checkcaller', 'hookfunction',
  'identifyexecutor', 'concat', 'insert', 'remove', 'sub', 'byte', 'char',
  'gmatch', 'gsub', 'match', 'find', 'len', 'lower', 'upper', 'floor',
  'random', 'abs', 'ceil', 'clamp', 'round', '__index', '__newindex',
  '__len', '__gc', '__metatable', '__call', '__tostring', '__concat',
]);

function safeLuaBytesToString(bytes: Uint8Array | null | undefined): {
  text: string;
  isBinary: boolean;
  hexPreview?: string;
} {
  if (!bytes || bytes.length === 0) {
    return { text: '', isBinary: false };
  }
  try {
    const str = to_jsstring(bytes);
    let controlCount = 0;
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      if ((code < 32 && code !== 9 && code !== 10 && code !== 13) || code === 127) {
        controlCount++;
      }
    }
    if (controlCount > Math.max(1, str.length * 0.15)) {
      return {
        text: '',
        isBinary: true,
        hexPreview: Buffer.from(bytes).toString('hex').slice(0, 64),
      };
    }
    return { text: str, isBinary: false };
  } catch {
    return {
      text: '',
      isBinary: true,
      hexPreview: Buffer.from(bytes).toString('hex').slice(0, 64),
    };
  }
}

function attachHookWithBudget(L: any, maxInstructions: number, maxMs: number) {
  const start = Date.now();
  let count = 0;
  lua.lua_sethook(
    L,
    () => {
      count += 2000;
      if (count > maxInstructions || Date.now() - start > maxMs) {
        lauxlib.luaL_error(L, to_luastring('SANDBOX_LIMIT_EXCEEDED'));
      }
    },
    lua.LUA_MASKCOUNT,
    2000
  );
}

function unescapeLuaString(raw: string): string {
  return raw
    .replace(/\\(\d{1,3})/g, (_, dec) => {
      const code = parseInt(dec, 10);
      return code >= 0 && code <= 255 ? String.fromCharCode(code) : _;
    })
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) =>
      String.fromCharCode(parseInt(hex, 16))
    );
}

function unescapeLuaBytes(raw: string): Uint8Array {
  const bytes: number[] = [];
  let i = 0;
  while (i < raw.length) {
    const ch = raw[i];
    if (ch !== '\\') {
      const cp = raw.codePointAt(i)!;
      const charLen = cp > 0xffff ? 2 : 1;
      const utf8 = Buffer.from(raw.slice(i, i + charLen), 'utf8');
      for (let b = 0; b < utf8.length; b++) bytes.push(utf8[b]);
      i += charLen;
      continue;
    }

    i++;
    if (i >= raw.length) break;
    const esc = raw[i];
    if (esc >= '0' && esc <= '9') {
      let numStr = esc;
      if (i + 1 < raw.length && raw[i + 1] >= '0' && raw[i + 1] <= '9') {
        numStr += raw[i + 1];
        if (i + 2 < raw.length && raw[i + 2] >= '0' && raw[i + 2] <= '9') {
          numStr += raw[i + 2];
        }
      }
      i += numStr.length;
      bytes.push(parseInt(numStr, 10) & 0xff);
      continue;
    }

    switch (esc) {
      case 'a': bytes.push(7); i++; break;
      case 'b': bytes.push(8); i++; break;
      case 'f': bytes.push(12); i++; break;
      case 'n': bytes.push(10); i++; break;
      case 'r': bytes.push(13); i++; break;
      case 't': bytes.push(9); i++; break;
      case 'v': bytes.push(11); i++; break;
      case '\\': bytes.push(92); i++; break;
      case '"': bytes.push(34); i++; break;
      case "'": bytes.push(39); i++; break;
      case '\n': bytes.push(10); i++; break;
      case '\r':
        bytes.push(10);
        i++;
        if (raw[i] === '\n') i++;
        break;
      case 'z':
        i++;
        while (i < raw.length && /\s/.test(raw[i])) i++;
        break;
      case 'x': {
        const hex = raw.slice(i + 1, i + 3);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) {
          bytes.push(parseInt(hex, 16));
          i += 3;
        } else {
          bytes.push(esc.charCodeAt(0));
          i++;
        }
        break;
      }
      case 'u': {
        const um = /^u\{([0-9a-fA-F]+)\}/.exec(raw.slice(i));
        if (um) {
          const utf8 = Buffer.from(String.fromCodePoint(parseInt(um[1], 16)), 'utf8');
          for (let b = 0; b < utf8.length; b++) bytes.push(utf8[b]);
          i += um[0].length;
        } else {
          bytes.push(esc.charCodeAt(0));
          i++;
        }
        break;
      }
      default: {
        const utf8 = Buffer.from(esc, 'utf8');
        for (let b = 0; b < utf8.length; b++) bytes.push(utf8[b]);
        i++;
        break;
      }
    }
  }
  return Uint8Array.from(bytes);
}

const LUA_KEYWORDS_FOR_LHS = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for',
  'function', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat',
  'return', 'then', 'true', 'until', 'while',
]);

interface LuaToken {
  kind: 'ws' | 'comment' | 'str' | 'num' | 'ident' | 'op';
  v: string;
  out: string;
}

function tokenizeLuau(src: string): LuaToken[] {
  const tokens: LuaToken[] = [];
  let i = 0;
  const len = src.length;

  const matchLongBracket = (idx: number): number | null => {
    if (src[idx] !== '[') return null;
    let j = idx + 1;
    while (j < len && src[j] === '=') j++;
    return src[j] === '[' ? j - idx - 1 : null;
  };

  const findClosingBracket = (startAfterOpen: number, eqCount: number): number => {
    const closeToken = ']' + '='.repeat(eqCount) + ']';
    const found = src.indexOf(closeToken, startAfterOpen);
    return found === -1 ? len : found + closeToken.length;
  };

  const multiOps = [
    '..=', '//=', '...', '..', '//', '==', '~=', '<=', '>=', '::',
    '+=', '-=', '*=', '/=', '%=', '^=',
  ];

  while (i < len) {
    const ch = src[i];

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f' || ch === '\v') {
      let j = i + 1;
      while (j < len && (src[j] === ' ' || src[j] === '\t' || src[j] === '\n' || src[j] === '\r' || src[j] === '\f' || src[j] === '\v')) {
        j++;
      }
      const v = src.slice(i, j);
      tokens.push({ kind: 'ws', v, out: v });
      i = j;
      continue;
    }

    // Comments (-- or --[=[...]=])
    if (ch === '-' && src[i + 1] === '-') {
      const eq = matchLongBracket(i + 2);
      const end =
        eq !== null
          ? findClosingBracket(i + 4 + eq, eq)
          : (() => {
              const nl = src.indexOf('\n', i);
              return nl === -1 ? len : nl;
            })();
      const v = src.slice(i, end);
      tokens.push({ kind: 'comment', v, out: v });
      i = end;
      continue;
    }

    // Long string literal ([=[...]=])
    if (ch === '[') {
      const eq = matchLongBracket(i);
      if (eq !== null) {
        const end = findClosingBracket(i + 2 + eq, eq);
        const v = src.slice(i, end);
        tokens.push({ kind: 'str', v, out: v });
        i = end;
        continue;
      }
    }

    // Quoted string literal
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      while (j < len) {
        if (src[j] === '\\') {
          j += 2;
          continue;
        }
        if (src[j] === quote) {
          j++;
          break;
        }
        j++;
      }
      const v = src.slice(i, j);
      tokens.push({ kind: 'str', v, out: v });
      i = j;
      continue;
    }

    // Numbers: 0b..., 0x..., or decimal
    if (
      (ch >= '0' && ch <= '9') ||
      (ch === '.' && i + 1 < len && src[i + 1] >= '0' && src[i + 1] <= '9')
    ) {
      let j = i;
      if (ch === '0' && (src[i + 1] === 'b' || src[i + 1] === 'B') && i + 2 < len && /[01_]/.test(src[i + 2])) {
        j += 2;
        while (j < len && (src[j] === '0' || src[j] === '1' || src[j] === '_')) j++;
      } else if (ch === '0' && (src[i + 1] === 'x' || src[i + 1] === 'X')) {
        j += 2;
        while (j < len && /[0-9a-fA-F_]/.test(src[j])) j++;
        if (j < len && src[j] === '.') {
          j++;
          while (j < len && /[0-9a-fA-F_]/.test(src[j])) j++;
        }
        if (j < len && (src[j] === 'p' || src[j] === 'P')) {
          j++;
          if (j < len && (src[j] === '+' || src[j] === '-')) j++;
          while (j < len && /[0-9_]/.test(src[j])) j++;
        }
      } else {
        while (j < len && /[0-9_]/.test(src[j])) j++;
        if (j < len && src[j] === '.' && src[j + 1] !== '.') {
          j++;
          while (j < len && /[0-9_]/.test(src[j])) j++;
        }
        if (j < len && (src[j] === 'e' || src[j] === 'E')) {
          j++;
          if (j < len && (src[j] === '+' || src[j] === '-')) j++;
          while (j < len && /[0-9_]/.test(src[j])) j++;
        }
      }
      const v = src.slice(i, j);
      tokens.push({ kind: 'num', v, out: v });
      i = j;
      continue;
    }

    // Identifiers / keywords
    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch === '_') {
      let j = i + 1;
      while (j < len) {
        const c = src[j];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c === '_') {
          j++;
        } else {
          break;
        }
      }
      const v = src.slice(i, j);
      tokens.push({ kind: 'ident', v, out: v });
      i = j;
      continue;
    }

    // Multi-char operators
    let matchedMulti: string | null = null;
    for (const op of multiOps) {
      if (src.startsWith(op, i)) {
        matchedMulti = op;
        break;
      }
    }
    if (matchedMulti) {
      tokens.push({ kind: 'op', v: matchedMulti, out: matchedMulti });
      i += matchedMulti.length;
      continue;
    }

    tokens.push({ kind: 'op', v: ch, out: ch });
    i++;
  }

  return tokens;
}

function extractLhsBeforeOp(out: string): { lhs: string; trimLen: number } | null {
  let end = out.length;
  while (end > 0 && (out[end - 1] === ' ' || out[end - 1] === '\t')) end--;
  if (end === 0) return null;

  let pos = end;
  while (pos > 0) {
    if (out[pos - 1] === ']') {
      let depth = 1;
      pos--;
      while (pos > 0 && depth > 0) {
        pos--;
        if (out[pos] === ']') depth++;
        else if (out[pos] === '[') depth--;
      }
      if (depth !== 0) return null;
      while (pos > 0 && (out[pos - 1] === ' ' || out[pos - 1] === '\t')) pos--;
    } else if (/[A-Za-z0-9_]/.test(out[pos - 1])) {
      while (pos > 0 && /[A-Za-z0-9_]/.test(out[pos - 1])) pos--;
      if (pos >= end || !/[A-Za-z_]/.test(out[pos])) return null;
      const ident = out.slice(pos, end).trim();
      if (pos === 0 || out[pos - 1] !== '.') {
        if (LUA_KEYWORDS_FOR_LHS.has(ident)) return null;
        break;
      }
      pos--; // consume '.'
      while (pos > 0 && (out[pos - 1] === ' ' || out[pos - 1] === '\t')) pos--;
    } else {
      break;
    }
  }

  const lhs = out.slice(pos, end).trim();
  if (!lhs) return null;
  return { lhs, trimLen: out.length - pos };
}

function desugarLuauCompoundOps(src: string): { code: string; changed: boolean } {
  let out = '';
  let changed = false;
  let i = 0;
  const len = src.length;

  const matchLongBracket = (idx: number): number | null => {
    if (src[idx] !== '[') return null;
    let j = idx + 1;
    while (j < len && src[j] === '=') j++;
    return src[j] === '[' ? j - idx - 1 : null;
  };

  const findClosingBracket = (startAfterOpen: number, eqCount: number): number => {
    const closeToken = ']' + '='.repeat(eqCount) + ']';
    const found = src.indexOf(closeToken, startAfterOpen);
    return found === -1 ? len : found + closeToken.length;
  };

  while (i < len) {
    const ch = src[i];

    // Comments (-- or --[=[...]=])
    if (ch === '-' && src[i + 1] === '-') {
      const eq = matchLongBracket(i + 2);
      if (eq !== null) {
        const end = findClosingBracket(i + 4 + eq, eq);
        out += src.slice(i, end);
        i = end;
      } else {
        const nl = src.indexOf('\n', i);
        const end = nl === -1 ? len : nl;
        out += src.slice(i, end);
        i = end;
      }
      continue;
    }

    // Long string literal ([=[...]=])
    if (ch === '[') {
      const eq = matchLongBracket(i);
      if (eq !== null) {
        const end = findClosingBracket(i + 2 + eq, eq);
        out += src.slice(i, end);
        i = end;
        continue;
      }
    }

    // Quoted string literal
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      while (j < len) {
        if (src[j] === '\\') {
          j += 2;
          continue;
        }
        if (src[j] === quote) {
          j++;
          break;
        }
        j++;
      }
      out += src.slice(i, j);
      i = j;
      continue;
    }

    // Compound assignment operators: +=, -=, *=, /=, %=, ^=, //=, ..=
    let opMatch: { op: string; rawLen: number } | null = null;
    if (src.startsWith('..=', i)) {
      opMatch = { op: '..', rawLen: 3 };
    } else if (src.startsWith('//=', i)) {
      opMatch = { op: '//', rawLen: 3 };
    } else if (
      src[i + 1] === '=' &&
      (ch === '+' || ch === '-' || ch === '*' || ch === '/' || ch === '%' || ch === '^')
    ) {
      opMatch = { op: ch, rawLen: 2 };
    }

    if (opMatch) {
      const lhsInfo = extractLhsBeforeOp(out);
      if (lhsInfo) {
        out = out.slice(0, out.length - lhsInfo.trimLen) + `${lhsInfo.lhs} = ${lhsInfo.lhs} ${opMatch.op} `;
        i += opMatch.rawLen;
        changed = true;
        continue;
      }
    }

    out += ch;
    i++;
  }

  return { code: out, changed };
}

const INLINE_IF_PREV_TOKENS = new Set([
  '=', 'return', '(', '[', '{', ',', '..', '+', '-', '*', '/', '//', '%', '^',
  '==', '~=', '<', '<=', '>', '>=', 'and', 'or', 'not', '#',
]);

const EXPR_BIN_OPS = new Set([
  '+', '-', '*', '/', '//', '%', '^', '..', '==', '~=', '<', '<=', '>', '>=', 'and', 'or',
]);

const EXPR_UNARY_OPS = new Set(['-', 'not', '#']);

const NON_ATOM_KEYWORDS = new Set([
  'and', 'break', 'continue', 'do', 'else', 'elseif', 'end', 'for',
  'function', 'goto', 'if', 'in', 'local', 'not', 'or', 'repeat',
  'return', 'then', 'until', 'while',
]);

function desugarLuauInlineIf(src: string): { code: string; changed: boolean } {
  const tokens = tokenizeLuau(src);
  const sig: LuaToken[] = [];
  for (const t of tokens) {
    if (t.kind !== 'ws' && t.kind !== 'comment') sig.push(t);
  }
  if (sig.length === 0) return { code: src, changed: false };

  let changed = false;

  const scanRange = (start: number, end: number) => {
    let i = start;
    while (i < end) {
      if (sig[i].v === 'if') {
        const prev = i > 0 ? sig[i - 1].v : '';
        if (INLINE_IF_PREV_TOKENS.has(prev)) {
          i = transformIfExpr(i);
          continue;
        }
      }
      i++;
    }
  };

  const skipBalanced = (start: number, openV: string, closeV: string): number => {
    let depth = 1;
    let i = start + 1;
    const innerStart = i;
    while (i < sig.length && depth > 0) {
      if (sig[i].v === openV) depth++;
      else if (sig[i].v === closeV) depth--;
      i++;
    }
    const innerEnd = depth === 0 ? i - 1 : sig.length;
    scanRange(innerStart, innerEnd);
    return i;
  };

  const skipFunctionExpr = (start: number): number => {
    let i = start + 1;
    if (sig[i]?.v === '(') {
      let pDepth = 1;
      i++;
      while (i < sig.length && pDepth > 0) {
        if (sig[i].v === '(') pDepth++;
        else if (sig[i].v === ')') pDepth--;
        i++;
      }
    }
    const bodyStart = i;
    let bDepth = 1;
    let expectingDo: 'while' | 'for' | null = null;
    while (i < sig.length && bDepth > 0) {
      const v = sig[i].v;
      const prev = i > 0 ? sig[i - 1].v : '';
      if (v === 'if') {
        if (!INLINE_IF_PREV_TOKENS.has(prev)) bDepth++;
      } else if (v === 'function') {
        if (prev !== '.' && prev !== ':') bDepth++;
      } else if (v === 'while' || v === 'for') {
        expectingDo = v;
        bDepth++;
      } else if (v === 'do') {
        if (expectingDo) {
          expectingDo = null;
        } else {
          bDepth++;
        }
      } else if (v === 'repeat') {
        bDepth++;
      } else if (v === 'end' || v === 'until') {
        bDepth--;
      }
      i++;
    }
    const bodyEnd = bDepth === 0 ? i - 1 : sig.length;
    scanRange(bodyStart, bodyEnd);
    return i;
  };

  const scanExpr = (start: number): number => {
    let i = start;
    while (i < sig.length) {
      while (i < sig.length && EXPR_UNARY_OPS.has(sig[i].v)) i++;
      if (i >= sig.length) break;

      const cur = sig[i];
      if (cur.v === 'if') {
        i = transformIfExpr(i);
      } else if (cur.v === '(') {
        i = skipBalanced(i, '(', ')');
      } else if (cur.v === '{') {
        i = skipBalanced(i, '{', '}');
      } else if (cur.v === 'function') {
        i = skipFunctionExpr(i);
      } else if (
        cur.kind === 'num' ||
        cur.kind === 'str' ||
        cur.v === '...' ||
        (cur.kind === 'ident' && !NON_ATOM_KEYWORDS.has(cur.v))
      ) {
        i++;
      } else {
        break;
      }

      // Postfix chain
      while (i < sig.length) {
        const pv = sig[i].v;
        if (pv === '.' && sig[i + 1]?.kind === 'ident') {
          i += 2;
        } else if (
          pv === ':' &&
          sig[i + 1]?.kind === 'ident' &&
          (sig[i + 2]?.v === '(' || sig[i + 2]?.v === '{' || sig[i + 2]?.kind === 'str')
        ) {
          i += 2;
        } else if (pv === '[') {
          i = skipBalanced(i, '[', ']');
        } else if (pv === '(') {
          i = skipBalanced(i, '(', ')');
        } else if (pv === '{') {
          i = skipBalanced(i, '{', '}');
        } else if (sig[i].kind === 'str') {
          i++;
        } else {
          break;
        }
      }

      if (i < sig.length && EXPR_BIN_OPS.has(sig[i].v)) {
        i++;
        continue;
      }
      break;
    }
    return i;
  };

  const transformIfExpr = (startIdx: number): number => {
    const savedOut = sig[startIdx].out;
    sig[startIdx].out = '(function() if';
    let i = scanExpr(startIdx + 1);
    if (sig[i]?.v !== 'then') {
      sig[startIdx].out = savedOut;
      return startIdx + 1;
    }

    changed = true;
    while (i < sig.length) {
      if (sig[i]?.v === 'then') {
        sig[i].out = 'then return ';
        i = scanExpr(i + 1);
      }
      if (sig[i]?.v === 'elseif') {
        i = scanExpr(i + 1);
        continue;
      }
      if (sig[i]?.v === 'else') {
        sig[i].out = 'else return ';
        i = scanExpr(i + 1);
        if (i > startIdx && sig[i - 1]) {
          sig[i - 1].out += ' end end)() ';
        }
        return i;
      }
      // Missing else fallback
      if (i > startIdx && sig[i - 1]) {
        sig[i - 1].out += ' else return nil end end)() ';
      }
      return i;
    }
    return i;
  };

  scanRange(0, sig.length);
  if (!changed) return { code: src, changed: false };
  return { code: tokens.map((t) => t.out).join(''), changed: true };
}

function desugarLuauContinue(src: string): { code: string; changed: boolean } {
  const tokens = tokenizeLuau(src);
  const sig: LuaToken[] = [];
  for (const t of tokens) {
    if (t.kind !== 'ws' && t.kind !== 'comment') sig.push(t);
  }
  if (!sig.some((t) => t.v === 'continue')) {
    return { code: src, changed: false };
  }

  interface BlockFrame {
    kind: 'while' | 'for' | 'repeat' | 'do' | 'if' | 'function';
    waitingDo?: boolean;
    continueLabel?: string;
  }

  const stack: BlockFrame[] = [];
  let labelCounter = 0;
  let changed = false;

  for (let p = 0; p < sig.length; p++) {
    const tok = sig[p];
    const v = tok.v;
    const prev = p > 0 ? sig[p - 1].v : '';
    const next = p + 1 < sig.length ? sig[p + 1].v : '';

    if (v === 'function') {
      if (prev !== '.' && prev !== ':') {
        stack.push({ kind: 'function' });
      }
    } else if (v === 'while' || v === 'for') {
      if (prev !== '.' && prev !== ':') {
        stack.push({ kind: v, waitingDo: true });
      }
    } else if (v === 'do') {
      const top = stack[stack.length - 1];
      if (top && top.waitingDo) {
        top.waitingDo = false;
      } else {
        stack.push({ kind: 'do' });
      }
    } else if (v === 'if') {
      if (prev !== '.' && prev !== ':') {
        stack.push({ kind: 'if' });
      }
    } else if (v === 'repeat') {
      if (prev !== '.' && prev !== ':') {
        stack.push({ kind: 'repeat' });
      }
    } else if (v === 'until') {
      while (stack.length > 0) {
        const frame = stack.pop()!;
        if (frame.kind === 'repeat') {
          if (frame.continueLabel) {
            tok.out = ` ::${frame.continueLabel}:: until `;
          }
          break;
        }
      }
    } else if (v === 'end') {
      if (prev !== '.' && prev !== ':') {
        const frame = stack.pop();
        if (frame?.continueLabel) {
          tok.out = ` ::${frame.continueLabel}:: end `;
        }
      }
    } else if (v === 'continue') {
      const isFieldOrMethod = prev === '.' || prev === ':' || prev === 'local' || prev === 'function';
      const isVarUse = next === '=' || next === '(' || next === '[' || next === '.' || next === ':' || next === ',';
      if (!isFieldOrMethod && !isVarUse) {
        for (let s = stack.length - 1; s >= 0; s--) {
          const frame = stack[s];
          if (frame.kind === 'function') break;
          if (frame.kind === 'while' || frame.kind === 'for' || frame.kind === 'repeat') {
            if (!frame.continueLabel) {
              frame.continueLabel = `__mv_c${++labelCounter}`;
            }
            tok.out = ` goto ${frame.continueLabel} `;
            changed = true;
            break;
          }
        }
      }
    }
  }

  if (!changed) return { code: src, changed: false };
  return { code: tokens.map((t) => t.out).join(''), changed: true };
}

function preprocessLuau(
  src: string,
  sandboxFloats = false
): { code: string; changed: boolean; isLuau: boolean } {
  let current = src;
  let changed = false;
  let isLuau = false;

  // Step 1: Numeric literals (0b..., numeric '_', and optional >= 32768 float promotion for Lua 5.3 int32 safety)
  if (/0[bB][01]|[\dA-Fa-f]_[\dA-Fa-f]|sandboxFloats/.test(current) || sandboxFloats) {
    const tokens = tokenizeLuau(current);
    let numChanged = false;
    for (const tok of tokens) {
      if (tok.kind !== 'num') continue;
      let raw = tok.v;
      if (raw.includes('_')) {
        raw = raw.replace(/_/g, '');
        isLuau = true;
        numChanged = true;
      }
      if (/^0[bB][01]+$/.test(raw)) {
        const val = parseInt(raw.slice(2), 2);
        isLuau = true;
        numChanged = true;
        tok.out = sandboxFloats && Number.isFinite(val) && val >= 32768 ? `${val}.0` : String(val);
        continue;
      }
      if (sandboxFloats) {
        if (/^0[xX][0-9a-fA-F]+$/.test(raw)) {
          const val = parseInt(raw.slice(2), 16);
          if (Number.isSafeInteger(val) && val >= 32768) {
            tok.out = `${val}.0`;
            numChanged = true;
            continue;
          }
        } else if (/^\d+$/.test(raw)) {
          const val = Number(raw);
          if (Number.isSafeInteger(val) && val >= 32768) {
            tok.out = `${val}.0`;
            numChanged = true;
            continue;
          }
        }
      }
      if (numChanged) tok.out = raw;
    }
    if (numChanged) {
      current = tokens.map((t) => t.out).join('');
      changed = true;
    }
  }

  // Step 2: Compound assignment operators (+=, -=, *=, /=, %=, ^=, //=, ..=)
  if (/(?:\+=|-=|\*=|\/=|%=|\^=|\.\.=|\/\/=)/.test(current)) {
    const comp = desugarLuauCompoundOps(current);
    if (comp.changed) {
      current = comp.code;
      changed = true;
      isLuau = true;
    }
  }

  // Step 3: Inline `if <cond> then <expr> else <expr>` expressions
  if (/\bif\b/.test(current)) {
    const inf = desugarLuauInlineIf(current);
    if (inf.changed) {
      current = inf.code;
      changed = true;
      isLuau = true;
    }
  }

  // Step 4: Loop `continue` statements -> `goto __mv_cN`
  if (/\bcontinue\b/.test(current)) {
    const cont = desugarLuauContinue(current);
    if (cont.changed) {
      current = cont.code;
      changed = true;
      isLuau = true;
    }
  }

  return { code: current, changed, isLuau };
}

function foldNumericAst(node: any, stats: { foldedExpressions: number }): number | null {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'NumericLiteral') {
    return typeof node.value === 'number' ? node.value : null;
  }
  if (node.type === 'UnaryExpression' && node.operator === '-') {
    const val = foldNumericAst(node.argument, stats);
    if (val !== null) {
      stats.foldedExpressions++;
      return -val;
    }
  }
  if (node.type === 'BinaryExpression') {
    const left = foldNumericAst(node.left, stats);
    const right = foldNumericAst(node.right, stats);
    if (left !== null && right !== null) {
      let res: number | null = null;
      switch (node.operator) {
        case '+':
          res = left + right;
          break;
        case '-':
          res = left - right;
          break;
        case '*':
          res = left * right;
          break;
        case '/':
          if (right !== 0) res = left / right;
          break;
        case '%':
          if (right !== 0) res = left % right;
          break;
        case '^':
          res = Math.pow(left, right);
          break;
      }
      if (res !== null && Number.isFinite(res)) {
        stats.foldedExpressions++;
        return res;
      }
    }
  }
  return null;
}

function isPrometheusNoiseIdentifier(s: string): boolean {
  if (!s || s.length < 7) return false;
  if (KNOWN_LUA_APIS.has(s)) return false;
  if (/^https?:\/\//i.test(s) || /\s/.test(s)) return false;
  const hasUpper = /[A-Z]/.test(s);
  const hasLower = /[a-z]/.test(s);
  const hasDigit = /\d/.test(s);
  return (
    /^[A-Za-z0-9]{8,20}$/.test(s) &&
    ((hasUpper && hasLower && hasDigit) || (hasUpper && hasLower && s.length >= 10))
  );
}

function classifyConstant(index: number, val: string, isBinary: boolean): ConstantPoolEntry {
  if (isBinary) {
    return { index, value: val, kind: 'encrypted_binary' };
  }
  if (/^https?:\/\//i.test(val)) {
    return { index, value: val, kind: 'url' };
  }
  if (KNOWN_LUA_APIS.has(val)) {
    return { index, value: val, kind: 'api' };
  }
  if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(val) && val.length <= 32) {
    return { index, value: val, kind: 'identifier' };
  }
  return { index, value: val, kind: 'string' };
}

interface PrometheusExtraction {
  detected: boolean;
  isWeAreDevs: boolean;
  lookupFnName: string | null;
  poolTableName: string | null;
  poolEntries: ConstantPoolEntry[];
  lookupMap: Map<number, string>;
  lookupOffset: number | null;
  innerBodyRange: [number, number] | null;
  mainVmFnRange: [number, number] | null;
  mainVmParamNames: string[];
  envParamName: string | null;
  hasAntiTamper: boolean;
  hasEncryptStrings: boolean;
  hasControlFlowFlattening: boolean;
}

function extractPrometheusOuter(code: string, ast: any): PrometheusExtraction {
  const empty: PrometheusExtraction = {
    detected: false,
    isWeAreDevs: code.includes('wearedevs.net/obfuscator'),
    lookupFnName: null,
    poolTableName: null,
    poolEntries: [],
    lookupMap: new Map(),
    lookupOffset: null,
    innerBodyRange: null,
    mainVmFnRange: null,
    mainVmParamNames: [],
    envParamName: null,
    hasAntiTamper: false,
    hasEncryptStrings: false,
    hasControlFlowFlattening: false,
  };

  if (!ast || !Array.isArray(ast.body) || ast.body.length !== 1) return empty;
  const retStmt = ast.body[0];
  if (retStmt.type !== 'ReturnStatement' || !retStmt.arguments?.[0]) return empty;
  const outerCall = retStmt.arguments[0];
  if (outerCall.type !== 'CallExpression' || outerCall.base?.type !== 'FunctionDeclaration') {
    return empty;
  }

  const outerFn = outerCall.base;
  const body = outerFn.body;
  if (!Array.isArray(body) || body.length < 4) return empty;

  const firstLocal = body[0];
  const lookupFnStmt = body.find((s: any) => s.type === 'FunctionDeclaration');
  const doStmt = body.find((s: any) => s.type === 'DoStatement');
  const innerReturn = body[body.length - 1];

  if (
    firstLocal?.type !== 'LocalStatement' ||
    !lookupFnStmt ||
    !doStmt ||
    innerReturn?.type !== 'ReturnStatement'
  ) {
    return empty;
  }

  const poolTableName = firstLocal.variables?.[0]?.name || null;
  const lookupFnName = lookupFnStmt.identifier?.name || null;
  if (!poolTableName || !lookupFnName) return empty;

  const prefixStart = body[0].range[0];
  const prefixEnd = body[body.length - 2].range[1];
  const prefixCode = code.slice(prefixStart, prefixEnd);

  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);
  // Generous budget so 150 KB+ Base64 + slice-reversal string pools never time out
  attachHookWithBudget(L, 6_000_000, 2500);

  const script = `${prefixCode}\nreturn ${poolTableName}, ${lookupFnName}`;
  const status = lauxlib.luaL_dostring(L, to_luastring(script));
  lua.lua_sethook(L, null, 0, 0);

  const poolEntries: ConstantPoolEntry[] = [];
  const lookupMap = new Map<number, string>();
  let hasEncryptStrings = false;

  if (status === lua.LUA_OK && lua.lua_istable(L, -2)) {
    const len = lua.lua_rawlen(L, -2);
    for (let i = 1; i <= len; i++) {
      lua.lua_rawgeti(L, -2, i);
      const t = lua.lua_type(L, -1);
      if (t === lua.LUA_TSTRING) {
        const bytes = lua.lua_tostring(L, -1);
        const decoded = safeLuaBytesToString(bytes);
        if (decoded.isBinary) {
          hasEncryptStrings = true;
          poolEntries.push(
            classifyConstant(i, `<encrypted_bytes:${bytes?.length || 0}b:${decoded.hexPreview || ''}>`, true)
          );
        } else {
          poolEntries.push(classifyConstant(i, decoded.text, false));
        }
      } else if (t === lua.LUA_TNUMBER) {
        poolEntries.push({ index: i, value: String(lua.lua_tonumber(L, -1)), kind: 'string' });
      }
      lua.lua_pop(L, 1);
    }
  }

  let lookupOffset: number | null = null;
  const fnRet = lookupFnStmt.body?.[0];
  if (fnRet?.type === 'ReturnStatement' && fnRet.arguments?.[0]?.type === 'IndexExpression') {
    const idxExpr = fnRet.arguments[0].index;
    const dummyStats = { foldedExpressions: 0 };
    if (idxExpr?.type === 'BinaryExpression') {
      const rightVal = foldNumericAst(idxExpr.right, dummyStats);
      if (rightVal !== null) {
        lookupOffset = idxExpr.operator === '+' ? rightVal : -rightVal;
      }
    }
  }

  if (lookupOffset !== null) {
    for (const entry of poolEntries) {
      if (entry.kind !== 'encrypted_binary') {
        lookupMap.set(entry.index - lookupOffset, entry.value);
      }
    }
  }

  const hasAntiTamper =
    poolEntries.some((e) => e.value === 'Tamper Detected!' || e.value === ':(%d*):') ||
    (poolEntries.some((e) => e.value === 'sethook') && poolEntries.some((e) => e.value === 'traceback'));

  let mainVmFnRange: [number, number] | null = null;
  let mainVmParamNames: string[] = [];
  let envParamName: string | null = null;
  const innerCall = innerReturn.arguments?.[0];
  const innerFn = innerCall?.type === 'CallExpression' ? innerCall.base : null;
  if (innerFn?.type === 'FunctionDeclaration' && Array.isArray(innerFn.body)) {
    envParamName = innerFn.parameters?.[0]?.name || null;
    const assignStmt = innerFn.body.find((s: any) => s.type === 'AssignmentStatement');
    if (assignStmt && Array.isArray(assignStmt.init)) {
      let bestLen = 0;
      for (const initExpr of assignStmt.init) {
        if (initExpr?.type === 'FunctionDeclaration' && initExpr.range) {
          const span = initExpr.range[1] - initExpr.range[0];
          if (span > bestLen) {
            bestLen = span;
            mainVmFnRange = initExpr.range;
            mainVmParamNames = (initExpr.parameters || []).map((p: any) => p.name || 'arg');
          }
        }
      }
    }
  }

  const innerCodeSlice = code.slice(innerReturn.range[0], innerReturn.range[1]);
  const hasControlFlowFlattening = /while\s+[A-Za-z_]\w*\s+do\s+if\s+[A-Za-z_]\w*\s*</.test(innerCodeSlice);

  return {
    detected: true,
    isWeAreDevs: empty.isWeAreDevs,
    lookupFnName,
    poolTableName,
    poolEntries,
    lookupMap,
    lookupOffset,
    innerBodyRange: innerReturn.range,
    mainVmFnRange,
    mainVmParamNames,
    envParamName,
    hasAntiTamper,
    hasEncryptStrings,
    hasControlFlowFlattening,
  };
}

interface LuaObfuscatorExtraction {
  detected: boolean;
  isChaoticEvil: boolean;
  xorFnName: string | null;
  poolEntries: ConstantPoolEntry[];
  decodedCallMap: Map<string, string>;
}

function stringLiteralNodeToBytes(node: any): Uint8Array | null {
  if (!node || node.type !== 'StringLiteral') return null;
  if (typeof node.raw === 'string') {
    if (node.raw.startsWith('"') || node.raw.startsWith("'")) {
      return unescapeLuaBytes(node.raw.slice(1, -1));
    }
    const longOpen = /^\[(=*)\[/.exec(node.raw);
    if (longOpen) {
      const eq = longOpen[1];
      let inner = node.raw.slice(longOpen[0].length, node.raw.length - (2 + eq.length));
      if (inner.startsWith('\r\n')) inner = inner.slice(2);
      else if (inner.startsWith('\n')) inner = inner.slice(1);
      return Buffer.from(inner, 'latin1');
    }
  }
  if (typeof node.value === 'string') {
    return Buffer.from(node.value, 'utf8');
  }
  return null;
}

function decodeXorStringBytes(
  cipher: Uint8Array,
  key: Uint8Array,
  keyOffset: number
): { text: string; isBinary: boolean; hexPreview?: string } {
  if (key.length === 0) {
    return {
      text: '',
      isBinary: cipher.length > 0,
      hexPreview: Buffer.from(cipher).toString('hex').slice(0, 64),
    };
  }
  const dec = new Uint8Array(cipher.length);
  for (let i = 0; i < cipher.length; i++) {
    dec[i] = cipher[i] ^ key[(i + keyOffset) % key.length];
  }
  return safeLuaBytesToString(dec);
}

function extractLuaObfuscator(code: string, ast: any): LuaObfuscatorExtraction {
  const head = code.slice(0, 4096);
  const hasBanner = /Welcome to LuaObfuscator\.com/i.test(head);
  const xorDeclMatch =
    /local\s+\w+\s*=\s*string\.char\s*;[\s\S]{0,350}?bit32\s+or\s+bit[\s\S]{0,200}?\.bxor[\s\S]{0,250}?local\s+function\s+([A-Za-z_]\w*)\s*\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*\)([\s\S]{0,550}?\bend\b)/.exec(
      head
    );

  if (!hasBanner && !xorDeclMatch) {
    return {
      detected: false,
      isChaoticEvil: false,
      xorFnName: null,
      poolEntries: [],
      decodedCallMap: new Map(),
    };
  }

  const xorFnName = xorDeclMatch?.[1] || null;
  const iterVarMatch = xorDeclMatch ? /\bfor\s+([A-Za-z_]\w*)\s*=/.exec(xorDeclMatch[4]) : null;
  const iterVar = iterVarMatch?.[1] || 'v\\d+';
  const usesZeroBasedKey =
    xorDeclMatch && new RegExp(`\\(\\s*${iterVar}\\s*-\\s*1\\s*\\)\\s*%`).test(xorDeclMatch[4]);
  const keyOffset = usesZeroBasedKey ? 0 : 1;

  const hasVmHeader =
    /\bmath\.ldexp\b/.test(head) &&
    (/\bgetfenv\b/.test(head) || /_ENV/.test(head)) &&
    /\btonumber\b/.test(head) &&
    /\bstring\.rep\b/.test(head);
  const hasLolStream = /(["'])LOL!\d{2}/.test(code.slice(0, 200_000));
  const isChaoticEvil = hasVmHeader || hasLolStream;

  const poolEntries: ConstantPoolEntry[] = [];
  const decodedCallMap = new Map<string, string>();
  const seenPool = new Set<string>();
  let idx = 1;

  const recordDecoded = (
    cipher: Uint8Array | null,
    key: Uint8Array | null,
    range?: [number, number]
  ) => {
    if (!cipher || !key || key.length === 0) return;
    const dec = decodeXorStringBytes(cipher, key, keyOffset);
    if (!dec.isBinary && dec.text) {
      if (range) {
        decodedCallMap.set(`${range[0]}:${range[1]}`, dec.text);
      }
      if (!seenPool.has(dec.text)) {
        seenPool.add(dec.text);
        poolEntries.push(classifyConstant(idx++, dec.text, false));
      }
    } else if (dec.isBinary) {
      const label = `<encrypted_bytes:${cipher.length}b:${dec.hexPreview || ''}>`;
      if (!seenPool.has(label)) {
        seenPool.add(label);
        poolEntries.push(classifyConstant(idx++, label, true));
      }
    }
  };

  if (xorFnName && ast) {
    const walk = (node: any) => {
      if (!node || typeof node !== 'object') return;
      if (
        node.type === 'CallExpression' &&
        node.base?.type === 'Identifier' &&
        node.base.name === xorFnName &&
        node.arguments?.length === 2 &&
        node.arguments[0]?.type === 'StringLiteral' &&
        node.arguments[1]?.type === 'StringLiteral'
      ) {
        const cipher = stringLiteralNodeToBytes(node.arguments[0]);
        const key = stringLiteralNodeToBytes(node.arguments[1]);
        recordDecoded(cipher, key, node.range);
        return;
      }
      for (const k of Object.keys(node)) {
        if (k === 'range' || k === 'loc') continue;
        const child = node[k];
        if (Array.isArray(child)) {
          for (const item of child) walk(item);
        } else if (child && typeof child === 'object' && child.type) {
          walk(child);
        }
      }
    };
    walk(ast);
  } else if (xorFnName) {
    const callRe = new RegExp(
      `\\b${xorFnName}\\s*\\(\\s*"([^"\\\\]*(?:\\\\.[^"\\\\]*)*)"\\s*,\\s*"([^"\\\\]*(?:\\\\.[^"\\\\]*)*)"\\s*\\)`,
      'g'
    );
    let m: RegExpExecArray | null;
    while ((m = callRe.exec(code)) !== null) {
      recordDecoded(unescapeLuaBytes(m[1]), unescapeLuaBytes(m[2]));
    }
  }

  return {
    detected: true,
    isChaoticEvil,
    xorFnName,
    poolEntries,
    decodedCallMap,
  };
}

interface IronBrew2Extraction {
  detected: boolean;
  sandboxCode: string;
  decodedBytes: Uint8Array | null;
  poolEntries: ConstantPoolEntry[];
}

function decodeIronBrewLzw(encoded: string): Uint8Array | null {
  if (!encoded || encoded.length < 4) return null;
  try {
    const dict: Uint8Array[] = new Array(256);
    for (let i = 0; i < 256; i++) dict[i] = Uint8Array.of(i);
    let pos = 0;
    const readCode = (): number | null => {
      if (pos >= encoded.length) return null;
      const len = parseInt(encoded[pos++], 36);
      if (!Number.isFinite(len) || len <= 0 || pos + len > encoded.length) return null;
      const val = parseInt(encoded.slice(pos, pos + len), 36);
      if (!Number.isFinite(val)) return null;
      pos += len;
      return val;
    };

    const first = readCode();
    if (first === null || first < 0 || first > 255) return null;
    let w: Uint8Array = Uint8Array.of(first);
    const out: Uint8Array[] = [w];
    let total = w.length;
    let dictSize = 256;

    while (pos < encoded.length) {
      const k = readCode();
      if (k === null) break;
      let entry: Uint8Array;
      if (dict[k] !== undefined) {
        entry = dict[k];
      } else if (k === dictSize) {
        entry = new Uint8Array(w.length + 1);
        entry.set(w, 0);
        entry[w.length] = w[0];
      } else {
        return null;
      }
      const nextEntry = new Uint8Array(w.length + 1);
      nextEntry.set(w, 0);
      nextEntry[w.length] = entry[0];
      dict[dictSize++] = nextEntry;
      out.push(entry);
      total += entry.length;
      if (total > 12_000_000) return null;
      w = entry;
    }

    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of out) {
      merged.set(chunk, offset);
      offset += chunk.length;
    }
    return merged;
  } catch {
    return null;
  }
}

function extractStringsFromIb2Bytes(raw: Uint8Array): ConstantPoolEntry[] {
  const counts = new Int32Array(256);
  const limit = Math.min(raw.length, 65536);
  for (let i = 0; i < limit; i++) counts[raw[i]]++;
  let xorKey = 0;
  let best = -1;
  for (let b = 0; b < 256; b++) {
    if (counts[b] > best) {
      best = counts[b];
      xorKey = b;
    }
  }

  const seen = new Set<string>();
  const entries: ConstantPoolEntry[] = [];
  let idx = 1;
  let cur = '';

  const flush = () => {
    if (cur.length >= 2 && cur.length <= 1024 && !seen.has(cur)) {
      if (/https?:\/\//i.test(cur) || KNOWN_LUA_APIS.has(cur) || /[A-Za-z_]{3,}/.test(cur)) {
        seen.add(cur);
        entries.push(classifyConstant(idx++, cur, false));
      }
    }
    cur = '';
  };

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i] ^ xorKey;
    if ((ch >= 32 && ch <= 126) || ch === 9 || ch === 10 || ch === 13) {
      cur += String.fromCharCode(ch);
    } else {
      flush();
    }
  }
  flush();
  return entries;
}

function extractIronBrew2(rawCode: string): IronBrew2Extraction {
  const head = rawCode.slice(0, 1500);
  const hasLdexp = /\bmath\.ldexp\b/.test(head);
  const hasGetfenv = /\bgetfenv\b/.test(head) && /_ENV/.test(head);
  const hasStrHelpers = /\bstring\.byte\b/.test(head) && /\bstring\.char\b/.test(head);

  if (!(hasLdexp && (hasGetfenv || hasStrHelpers))) {
    return { detected: false, sandboxCode: rawCode, decodedBytes: null, poolEntries: [] };
  }

  const lzwMatch = /(local\s+[A-Za-z_]\w*\s*=\s*)([A-Za-z_]\w*)\(\s*(["'])([0-9A-Za-z]{40,})\3\s*\)/.exec(
    rawCode.slice(0, 2_500_000)
  );
  if (!lzwMatch) {
    return { detected: true, sandboxCode: rawCode, decodedBytes: null, poolEntries: [] };
  }

  const decodedBytes = decodeIronBrewLzw(lzwMatch[4]);
  if (!decodedBytes || decodedBytes.length === 0) {
    return { detected: true, sandboxCode: rawCode, decodedBytes: null, poolEntries: [] };
  }

  const sandboxCode =
    rawCode.slice(0, lzwMatch.index) +
    lzwMatch[1] +
    '__IB2_DECODED' +
    rawCode.slice(lzwMatch.index + lzwMatch[0].length);

  const poolEntries = extractStringsFromIb2Bytes(decodedBytes);
  return {
    detected: true,
    sandboxCode,
    decodedBytes,
    poolEntries,
  };
}

interface MoonVeilExtraction {
  detected: boolean;
  version: 'v1.4.5' | '2.0.26' | null;
  isLightXor: boolean;
  xorFnName: string | null;
  b64FnName: string | null;
  poolEntries: ConstantPoolEntry[];
  decodedCallMap: Map<string, string>;
  hasCff: boolean;
  hasBinaryLiterals: boolean;
}

function decodeBase64Bytes(rawStr: string): Uint8Array | null {
  const cleaned = rawStr.replace(/[^A-Za-z0-9+/=]/g, '');
  if (!cleaned) return null;
  try {
    return new Uint8Array(Buffer.from(cleaned, 'base64'));
  } catch {
    return null;
  }
}

function extractMoonVeil(code: string, ast: any): MoonVeilExtraction {
  const head = code.slice(0, 4096);
  const sampleSlice = code.slice(0, 80_000);

  const hasBanner2026 = /MoonVeil\s+2\.0\.26/i.test(head);
  const hasBanner145 = /MoonVeil\s+(?:Obfuscator\s+)?v?1\.4\.5/i.test(head);

  const hasAscii85 = sampleSlice.includes(
    '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~'
  );
  const hasB64Alphabet = sampleSlice.includes(
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  );
  const hasBinaryLiterals = /\b0[bB][01_]+/.test(sampleSlice);

  const isStruct2026 =
    !hasBanner145 &&
    /^\s*(?:--[^\n]*\n\s*)*return\s*\(\s*\{/.test(head) &&
    (hasAscii85 || (hasBinaryLiterals && code.includes('4294967295')));

  const isLightXor145 =
    hasB64Alphabet &&
    /\bbit32\s*\.?\s*bxor\b/.test(head) &&
    /local\s+[A-Za-z_]\w*\s*=\s*function\s*\(\s*[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s*\)/.test(head);

  const isStruct145 =
    !hasBanner2026 &&
    !isStruct2026 &&
    (isLightXor145 ||
      (hasB64Alphabet &&
        (code.includes('4020593488') ||
          code.includes('4275669271') ||
          code.includes('1116352408') ||
          code.includes('>I2'))));

  const detected = hasBanner2026 || hasBanner145 || isStruct2026 || isStruct145;
  if (!detected) {
    return {
      detected: false,
      version: null,
      isLightXor: false,
      xorFnName: null,
      b64FnName: null,
      poolEntries: [],
      decodedCallMap: new Map(),
      hasCff: false,
      hasBinaryLiterals: false,
    };
  }

  const version: 'v1.4.5' | '2.0.26' =
    hasBanner2026 || isStruct2026 ? '2.0.26' : 'v1.4.5';

  const xorMatch =
    /local\s+([A-Za-z_]\w*)\s*=\s*function\s*\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*\)\s*local\s+[A-Za-z_]\w*\s*=\s*['"]['"]\s*for\s+[A-Za-z_]\w*\s*=\s*94\b/.exec(
      head
    );
  const b64Match =
    /local\s+([A-Za-z_]\w*)\s*=\s*\(\s*function\s*\(\s*[A-Za-z_]\w*\s*\)[\s\S]{0,240}?ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789\+\//.exec(
      head
    );

  const xorFnName = xorMatch?.[1] || null;
  const b64FnName = b64Match?.[1] || null;
  const isLightXor = Boolean(xorFnName && isLightXor145);

  const poolEntries: ConstantPoolEntry[] = [];
  const decodedCallMap = new Map<string, string>();
  const seenPool = new Set<string>();
  let idx = 1;

  const evalArgBytes = (node: any): Uint8Array | null => {
    if (!node || typeof node !== 'object') return null;
    if (node.type === 'StringLiteral') {
      return stringLiteralNodeToBytes(node);
    }
    if (b64FnName) {
      if (
        node.type === 'StringCallExpression' &&
        node.base?.type === 'Identifier' &&
        node.base.name === b64FnName &&
        node.argument?.type === 'StringLiteral'
      ) {
        return decodeBase64Bytes(node.argument.value || '');
      }
      if (
        node.type === 'CallExpression' &&
        node.base?.type === 'Identifier' &&
        node.base.name === b64FnName &&
        node.arguments?.length === 1 &&
        node.arguments[0]?.type === 'StringLiteral'
      ) {
        return decodeBase64Bytes(node.arguments[0].value || '');
      }
    }
    return null;
  };

  if (isLightXor && xorFnName && ast) {
    const walk = (node: any) => {
      if (!node || typeof node !== 'object') return;
      if (
        node.type === 'CallExpression' &&
        node.base?.type === 'Identifier' &&
        node.base.name === xorFnName &&
        node.arguments?.length === 2
      ) {
        const cipher = evalArgBytes(node.arguments[0]);
        const key = evalArgBytes(node.arguments[1]);
        if (cipher && key && key.length > 0) {
          const dec = decodeXorStringBytes(cipher, key, 0);
          if (!dec.isBinary && dec.text) {
            if (node.range) {
              decodedCallMap.set(`${node.range[0]}:${node.range[1]}`, dec.text);
            }
            if (!seenPool.has(dec.text)) {
              seenPool.add(dec.text);
              poolEntries.push(classifyConstant(idx++, dec.text, false));
            }
          } else if (dec.isBinary) {
            const label = `<encrypted_bytes:${cipher.length}b:${dec.hexPreview || ''}>`;
            if (!seenPool.has(label)) {
              seenPool.add(label);
              poolEntries.push(classifyConstant(idx++, label, true));
            }
          }
          return;
        }
      }
      for (const k of Object.keys(node)) {
        if (k === 'range' || k === 'loc') continue;
        const child = node[k];
        if (Array.isArray(child)) {
          for (const item of child) walk(item);
        } else if (child && typeof child === 'object' && child.type) {
          walk(child);
        }
      }
    };
    walk(ast);
  }

  const hasCff =
    /\bwhile\s+true\s+do\b/.test(sampleSlice) ||
    /\brepeat\b[\s\S]{0,400}\bif\s+[A-Za-z_]\w*\s*[<>]=?/.test(sampleSlice);

  return {
    detected: true,
    version,
    isLightXor,
    xorFnName,
    b64FnName,
    poolEntries,
    decodedCallMap,
    hasCff,
    hasBinaryLiterals,
  };
}

interface MoonSecExtraction {
  detected: boolean;
  version: 'V2' | 'V3' | null;
  sandboxCode: string;
  poolEntries: ConstantPoolEntry[];
  hasAntiTamper: boolean;
  hasCff: boolean;
}

function collectLuaTableStrings(
  L: any,
  tableIdx: number,
  out: Set<string>,
  visited: Set<number>,
  depth = 0
) {
  if (depth > 8 || out.size >= 800) return;
  const absIdx = tableIdx < 0 ? lua.lua_gettop(L) + tableIdx + 1 : tableIdx;
  const ptr = lua.lua_topointer(L, absIdx);
  if (ptr) {
    if (visited.has(ptr)) return;
    visited.add(ptr);
  }

  let iterated = 0;
  lua.lua_pushnil(L);
  while (lua.lua_next(L, absIdx) !== 0) {
    iterated++;
    if (iterated > 15000 || out.size >= 800) {
      lua.lua_pop(L, 2);
      break;
    }
    const valType = lua.lua_type(L, -1);
    if (valType === lua.LUA_TSTRING) {
      const decoded = safeLuaBytesToString(lua.lua_tostring(L, -1));
      if (!decoded.isBinary && decoded.text) {
        const s = decoded.text;
        if (s.length >= 2 && s.length <= 1024) {
          out.add(s);
        }
      }
    } else if (valType === lua.LUA_TTABLE) {
      collectLuaTableStrings(L, -1, out, visited, depth + 1);
    }
    lua.lua_pop(L, 1);
  }
}

function prepareMoonSecV3Code(rawCode: string): string {
  // MoonSec V3 inserts a 0-based cursor trap: `local n=0; r.pcall(function() r.missing() n=n+1 end)`
  // Initializing `n=1` prevents string.byte(u, 0, 3) off-by-one crashes during deserialization.
  return rawCode.replace(
    /(local\s+([A-Za-z_]\w*)\s*=\s*)0(\s*;\s*[A-Za-z_]\w*\.[A-Za-z_]\w*\s*\(\s*function\s*\(\s*\)\s*[A-Za-z_]\w*\.[A-Za-z_]\w*\s*\(\s*\)\s*\2\s*=\s*\2\s*\+\s*1\s+end\s*\))/g,
    '$11'
  );
}

function extractMoonSecPool(
  rawCode: string,
  version: 'V2' | 'V3'
): ConstantPoolEntry[] {
  let patched = '';
  if (version === 'V2') {
    const prepped = preprocessLuau(rawCode, true).code;
    const replaced = prepped.replace(
      /return\s+[A-Za-z_]\w*\s*\(\s*([A-Za-z_]\w*)\s*\(\s*\)\s*,\s*\{\s*\}\s*,\s*[A-Za-z_]\w*\s*\(\s*\)\s*\)\s*\(\s*\)\s*end\s*\)\s*_msec\(/,
      'if __CAPTURE_MS then __CAPTURE_MS($1()) end return function() end end)_msec('
    );
    if (replaced === prepped) return [];
    patched = replaced;
  } else {
    const prepped = prepareMoonSecV3Code(rawCode);
    const replaced = prepped.replace(
      /local\s+[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\s*\(\s*[A-Za-z_]\w*\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\)\s*;\s*return\s+[A-Za-z_]\w*\s*\(\s*\.\.\.\s*\)\s*;/,
      'if __CAPTURE_MS then __CAPTURE_MS($1[1] or $1) end return function() end;'
    );
    if (replaced === prepped) return [];
    patched = replaced;
  }

  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);

  const collected = new Set<string>();
  lua.lua_pushjsfunction(L, (state: any) => {
    if (lua.lua_istable(state, 1)) {
      collectLuaTableStrings(state, 1, collected, new Set<number>());
    }
    return 0;
  });
  lua.lua_setglobal(L, to_luastring('__CAPTURE_MS'));

  const bootstrap = `
    local _orig_unpack = table.unpack or unpack
    unpack = _orig_unpack
    string.gfind = string.gmatch
    ${version === 'V3' ? 'string.dump = nil' : ''}
    math.ldexp = math.ldexp or function(x, exp) return (x or 0) * (2 ^ (exp or 0)) end
    math.frexp = math.frexp or function(x)
      if not x or x == 0 then return 0, 0 end
      local e = math.floor(math.log(math.abs(x)) / math.log(2)) + 1
      return x / (2 ^ e), e
    end
    local _env = _ENV
    getfenv = function() return _env end
    setfenv = function(f, e) return f end
    newproxy = function(m)
      local t = {}
      if m then setmetatable(t, {}) end
      return t
    end
    bit32 = bit32 or {
      bxor = function(a, b) return (math.floor(a or 0) ~ math.floor(b or 0)) end,
      band = function(a, b) return (math.floor(a or 0) & math.floor(b or 0)) end,
      bor = function(a, b) return (math.floor(a or 0) | math.floor(b or 0)) end,
    }
  `;
  if (lauxlib.luaL_dostring(L, to_luastring(bootstrap)) !== lua.LUA_OK) {
    return [];
  }

  if (lauxlib.luaL_loadstring(L, to_luastring(patched)) !== lua.LUA_OK) {
    return [];
  }

  attachHookWithBudget(L, 1_800_000, 650);
  lua.lua_pcall(L, 0, 0, 0);
  lua.lua_sethook(L, null, 0, 0);

  const entries: ConstantPoolEntry[] = [];
  let idx = 1;
  for (const s of collected) {
    if (
      /discord\.gg\/gQEH2uZxUk/i.test(s) ||
      /Protected with MoonSec/i.test(s) ||
      /MoonSecV2/i.test(s)
    ) {
      continue;
    }
    entries.push(classifyConstant(idx++, s, false));
  }
  return entries;
}

function extractMoonSec(rawCode: string, hint: ObfuscatorHint): MoonSecExtraction {
  const head = rawCode.slice(0, 1200);
  const isV3Sig =
    /This file was protected with MoonSec V3/i.test(head) ||
    /Protected with MoonSec V3/i.test(head) ||
    (/\)\):gsub\('\.\+',\s*\(function\(/.test(head) &&
      /\bwhile\s+[A-Za-z_]\w*\s*<\s*\d+\s+do\b/.test(head));
  const isV2Sig =
    /Protected_by_MoonSecV2/i.test(head) ||
    /discord\.gg\/gQEH2uZxUk/i.test(head) ||
    /_msec\s*=\s*\(\s*function\b/.test(head) ||
    rawCode.includes('..:::MoonSec::..');

  const forced = hint === 'MoonSec-V2' || hint === 'MoonSec-V3';
  if (!isV3Sig && !isV2Sig && !forced) {
    return {
      detected: false,
      version: null,
      sandboxCode: rawCode,
      poolEntries: [],
      hasAntiTamper: false,
      hasCff: false,
    };
  }

  const version: 'V2' | 'V3' =
    hint === 'MoonSec-V3'
      ? 'V3'
      : hint === 'MoonSec-V2'
      ? 'V2'
      : isV3Sig
      ? 'V3'
      : 'V2';

  const sandboxCode =
    version === 'V3'
      ? prepareMoonSecV3Code(rawCode)
      : preprocessLuau(rawCode, true).code;

  const poolEntries = extractMoonSecPool(rawCode, version);
  const hasAntiTamper =
    version === 'V3' ||
    /__secureeq|islclosure|is_l_closure|getconstants|string\.dump/.test(rawCode);
  const hasCff =
    version === 'V3' || /\bwhile\s+[A-Za-z_]\w*\s*[<>]=?/.test(rawCode.slice(0, 8000));

  return {
    detected: true,
    version,
    sandboxCode,
    poolEntries,
    hasAntiTamper,
    hasCff,
  };
}

interface PsuExtraction {
  detected: boolean;
  version: '4.5' | '5.0' | null;
  isDecoyMalformed: boolean;
  sandboxCode: string;
  poolEntries: ConstantPoolEntry[];
  decodedBytes: Uint8Array | null;
  reconstructedNote?: string;
  hasAntiTamper: boolean;
}

function preparePsuCode(rawCode: string): string {
  // Fengari (Lua 5.3) iterates `{string.byte(s, a, b)}` in reverse order with `pairs()`.
  // Rewriting the PSU string-decryption loop to numeric `1..#arr` on the SAME line preserves
  // PSU's `pcall` line-number delta check (`a == 1`) while restoring forward character order.
  return rawCode.replace(
    /for\s+([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s+in\s+([A-Za-z_]\w*)\(([A-Za-z_]\w*)\)\s*do\s+local\s+([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\(\2\s*,\s*([A-Za-z_]\w*)\);\s*\7\s*=\s*\5%([A-Za-z_]\w*);\s*([A-Za-z_]\w*)\s*=\s*\9\.\.([A-Za-z_]\w*)\[\5\];\s*end;/g,
    'for __pIdx=1,#$4,1 do local $5=$6($4[__pIdx],$7);$7=$5%$8;$9=$9..$10[$5];end;'
  );
}

function isPsuWatermarkString(s: string): boolean {
  return (
    /PSU Obfuscator (?:4\.5\.A|v?5\.0A)/i.test(s) ||
    /discord\.gg\/psu/i.test(s) ||
    /https?:\/\/(?:www\.)?psu\.dev/i.test(s)
  );
}

function extractPsuPool(patchedCode: string): ConstantPoolEntry[] {
  const hooked = patchedCode.replace(
    /([A-Za-z_]\w*)\[([A-Za-z_]\w*)\]=nil\s+end;end;/g,
    '$1[$2]=nil end;end;if __CAPTURE_PSU then __CAPTURE_PSU($1) end;'
  );
  if (hooked === patchedCode) return [];

  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);

  const collected = new Set<string>();
  lua.lua_pushjsfunction(L, (state: any) => {
    if (lua.lua_istable(state, 1)) {
      collectLuaTableStrings(state, 1, collected, new Set<number>());
    }
    return 0;
  });
  lua.lua_setglobal(L, to_luastring('__CAPTURE_PSU'));

  const bootstrap = `
    local _orig_unpack = table.unpack or unpack
    unpack = _orig_unpack
    string.gfind = string.gmatch
    math.ldexp = math.ldexp or function(x, exp) return (x or 0) * (2 ^ (exp or 0)) end
    math.frexp = math.frexp or function(x)
      if not x or x == 0 then return 0, 0 end
      local e = math.floor(math.log(math.abs(x)) / math.log(2)) + 1
      return x / (2 ^ e), e
    end
    local _env = _ENV
    getfenv = function() return _env end
    setfenv = function(f, e) return f end
    newproxy = function(m)
      local t = {}
      if m then setmetatable(t, {}) end
      return t
    end
    bit32 = bit32 or {
      bxor = function(a, b) return (math.floor(a or 0) ~ math.floor(b or 0)) end,
      band = function(a, b) return (math.floor(a or 0) & math.floor(b or 0)) end,
      bor = function(a, b) return (math.floor(a or 0) | math.floor(b or 0)) end,
    }
  `;
  if (lauxlib.luaL_dostring(L, to_luastring(bootstrap)) !== lua.LUA_OK) {
    return [];
  }
  if (lauxlib.luaL_loadstring(L, to_luastring(hooked)) !== lua.LUA_OK) {
    return [];
  }

  attachHookWithBudget(L, 2_000_000, 750);
  lua.lua_pcall(L, 0, 0, 0);
  lua.lua_sethook(L, null, 0, 0);

  const entries: ConstantPoolEntry[] = [];
  let idx = 1;
  for (const s of collected) {
    if (isPsuWatermarkString(s)) continue;
    entries.push(classifyConstant(idx++, s, false));
  }
  return entries;
}

function extractPsuV5DecoyTail(rawCode: string): {
  poolEntries: ConstantPoolEntry[];
  reconstructedNote: string;
} {
  const markerIdx = rawCode.indexOf('BASH_1092.id');
  const tailStart =
    markerIdx !== -1
      ? rawCode.indexOf('local function ', markerIdx)
      : rawCode.lastIndexOf('local function ');
  const tail = tailStart !== -1 ? rawCode.slice(tailStart) : rawCode.slice(-30_000);

  const tblStart = tail.indexOf('({[');
  const tblEnd = tail.indexOf('})[');
  const poolEntries: ConstantPoolEntry[] = [];
  const charTokens: string[] = [];
  let numConstCount = 0;

  if (tblStart !== -1 && tblEnd > tblStart) {
    const tblExpr = tail.slice(tblStart + 1, tblEnd + 1);
    const L = lauxlib.luaL_newstate();
    lualib.luaL_openlibs(L);
    attachHookWithBudget(L, 400_000, 300);
    const status = lauxlib.luaL_dostring(
      L,
      to_luastring(`return (function(...) return ${tblExpr} end)()`)
    );
    lua.lua_sethook(L, null, 0, 0);

    if (status === lua.LUA_OK && lua.lua_istable(L, -1)) {
      const seenStr = new Set<string>();
      let idx = 1;
      lua.lua_pushnil(L);
      while (lua.lua_next(L, -2) !== 0) {
        const vt = lua.lua_type(L, -1);
        if (vt === lua.LUA_TSTRING) {
          const decoded = safeLuaBytesToString(lua.lua_tostring(L, -1));
          if (!decoded.isBinary && decoded.text) {
            if (decoded.text.length === 1) {
              charTokens.push(decoded.text);
            } else if (!isPsuWatermarkString(decoded.text) && !seenStr.has(decoded.text)) {
              seenStr.add(decoded.text);
              poolEntries.push(classifyConstant(idx++, decoded.text, false));
            }
          }
        } else if (vt === lua.LUA_TNUMBER) {
          numConstCount++;
        }
        lua.lua_pop(L, 1);
      }
    }
  }

  if (charTokens.length === 0) {
    const strLitRe = /=\s*\(\s*"([^"\\]*(?:\\.[^"\\]*)*)"\s*\)/g;
    let sm: RegExpExecArray | null;
    while ((sm = strLitRe.exec(tail)) !== null) {
      const bytes = unescapeLuaBytes(sm[1]);
      if (bytes.length === 1 && bytes[0] >= 32 && bytes[0] <= 126) {
        charTokens.push(String.fromCharCode(bytes[0]));
      }
    }
    if (numConstCount === 0) {
      numConstCount = (tail.match(/=\s*\(\(\d+\)\)/g) || []).length;
    }
  }

  if (charTokens.length > 0 && poolEntries.length === 0) {
    const uniqueChars = Array.from(new Set(charTokens));
    poolEntries.push({
      index: 1,
      value: `VM char map (${uniqueChars.length}): ${uniqueChars.join('')}`,
      kind: 'string',
    });
  }

  const junkFillerBytes = markerIdx !== -1 ? markerIdx : Math.max(0, rawCode.length - tail.length);
  const tailLines = [
    '-- PSU Obfuscator v5.0A Anti-Decompiler Shell Detected',
    `-- Header / Decoy Filler: ${junkFillerBytes.toLocaleString()} bytes stripped before VM tail`,
    `-- Recovered VM Tail: ${tail.length.toLocaleString()} bytes`,
    charTokens.length > 0
      ? `-- Decoded VM Tail Character Table (${charTokens.length} entries): ${Array.from(
          new Set(charTokens)
        )
          .map((c) => JSON.stringify(c))
          .join(', ')}`
      : '-- Decoded VM Tail Character Table: none',
    `-- Numeric VM Dispatcher / Key Constants Recovered: ${numConstCount}`,
    '-- Note: This PSU v5.0A sample uses a malformed 1 MB anti-decompiler decoy header',
    '-- wrapped around a stripped register-VM tail without an executable user payload.',
    '',
    formatLuaCode(tail.slice(0, 6000)),
  ];

  return {
    poolEntries,
    reconstructedNote: tailLines.join('\n'),
  };
}

function extractPsu(rawCode: string, hint: ObfuscatorHint): PsuExtraction {
  const head = rawCode.slice(0, 2600);
  const isV5Decoy =
    /PSU Obfuscator v?5\.0A/i.test(head) &&
    (/return\s*\(\s*function\s*\(\s*\.\.\.\s*\)\s*;\s*_local\b/i.test(head) ||
      rawCode.includes('BASH_1092.id'));
  const isV5Sig = isV5Decoy || /PSU Obfuscator v?5\.0A/i.test(head);
  const isV45Sig =
    /PSU Obfuscator 4\.5\.A|discord\.gg\/psu|www\.psu\.dev/i.test(head) ||
    (/["']PSU\|[0-9A-Za-z]{20,}["']/.test(rawCode.slice(0, 12_000)) &&
      /for\s+[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s+in\s+[A-Za-z_]\w*\([A-Za-z_]\w*\)\s*do\s+local\s+[A-Za-z_]\w*\s*=/.test(
        rawCode
      ));

  const forced = hint === 'PSU-4.5' || hint === 'PSU-5.0';
  if (!isV5Sig && !isV45Sig && !forced) {
    return {
      detected: false,
      version: null,
      isDecoyMalformed: false,
      sandboxCode: rawCode,
      poolEntries: [],
      decodedBytes: null,
      hasAntiTamper: false,
    };
  }

  const version: '4.5' | '5.0' =
    hint === 'PSU-5.0' ? '5.0' : hint === 'PSU-4.5' ? '4.5' : isV5Sig ? '5.0' : '4.5';

  if (isV5Decoy) {
    const recovered = extractPsuV5DecoyTail(rawCode);
    return {
      detected: true,
      version: '5.0',
      isDecoyMalformed: true,
      sandboxCode: '',
      poolEntries: recovered.poolEntries,
      decodedBytes: null,
      reconstructedNote: recovered.reconstructedNote,
      hasAntiTamper: true,
    };
  }

  const patched = preparePsuCode(preprocessLuau(rawCode, true).code);
  const payloadMatch = /["']PSU\|([0-9A-Za-z]+)["']/.exec(rawCode);
  const decodedBytes = payloadMatch ? decodeIronBrewLzw(payloadMatch[1]) : null;
  const poolEntries = extractPsuPool(patched);

  return {
    detected: true,
    version,
    isDecoyMalformed: false,
    sandboxCode: patched,
    poolEntries,
    decodedBytes,
    hasAntiTamper:
      /pcall\s*\(|line|string\.dump|getfenv/i.test(head) || rawCode.includes(':(%d+):'),
  };
}

interface SandboxResult {
  decryptedStrings: string[];
  calls: string[];
  urls: string[];
  envDump: EnvDumpResult;
  error?: string;
}

function emptyEnvDump(): EnvDumpResult {
  return { globalsRead: [], globalsWritten: [], eventLog: [], outputLines: [] };
}

function runSandboxedExtraction(
  code: string,
  ib2Bytes?: Uint8Array | null,
  opts?: { disableStringDump?: boolean }
): SandboxResult {
  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);
  if (ib2Bytes && ib2Bytes.length > 0) {
    lua.lua_pushlstring(L, ib2Bytes, ib2Bytes.length);
    lua.lua_setglobal(L, to_luastring('__IB2_DECODED'));
  }

  // Expose Luau preprocessor to nested loadstring()/load() stages in sandbox
  lua.lua_pushjsfunction(L, (state: any) => {
    const rawBytes = lauxlib.luaL_checkstring(state, 1);
    const decoded = safeLuaBytesToString(rawBytes);
    if (decoded.isBinary) {
      lua.lua_pushlstring(state, rawBytes, rawBytes.length);
      return 1;
    }
    const prepped = preprocessLuau(decoded.text, true).code;
    lua.lua_pushstring(state, to_luastring(prepped));
    return 1;
  });
  lua.lua_setglobal(L, to_luastring('__PREP_LUA_SANDBOX'));

  const prelude = `
    local __loadDepth = 0
    local __strings = {}
    local __seenStr = {}
    local __calls = {}
    local __callCounts = {}
    local __callbacks = {}
    local __seenCallbacks = {}
    local __virtualClock = 1000.0
    local __aliasCounts = {}
    local __inCallback = false
    local __cbCalls = nil
    local __cbCallCounts = nil
    local __nestedDepth = 0
    local __builtins = {}
    local __vfs = {}
    local __waitCount = 0
    local __lastWaitTickByProp = {}
    local __waitPollCountByProp = {}
    local __envReadOrder = {}
    local __envReads = {}
    local __envReadKinds = {}
    local __envWrites = {}
    local __envLog = {}
    local __envLineCounts = {}
    local __seenProxyReads = {}

    local function __recEnv(tag, detail)
      if #__envLog < 650 then
        local prefix = __inCallback and "  [" or "["
        local line = prefix .. tag .. "] " .. detail
        local cnt = (__envLineCounts[line] or 0) + 1
        __envLineCounts[line] = cnt
        if cnt <= 3 then
          table.insert(__envLog, line)
        end
      end
    end

    local function __reg(fn)
      if type(fn) == "function" then
        __builtins[fn] = true
      end
      return fn
    end

    local function __recStr(s)
      if type(s) == "string" and #s >= 2 and #s <= 1024 and not __seenStr[s] then
        local printable = true
        for i = 1, #s do
          local b = string.byte(s, i)
          if (b < 32 and b ~= 9 and b ~= 10 and b ~= 13) or b > 126 then
            printable = false
            break
          end
        end
        if printable then
          __seenStr[s] = true
          table.insert(__strings, s)
        end
      end
    end

    local function __recCall(line)
      if __inCallback and __cbCalls then
        if #__cbCalls < 350 then
          local isStruct = line == "end)" or line:match("^task%.%a+%(function%(") ~= nil
          local c = (__cbCallCounts[line] or 0) + 1
          __cbCallCounts[line] = c
          if isStruct or c <= 10 then
            table.insert(__cbCalls, line)
          end
        end
        return
      end
      if #__calls < 1200 then
        local c = (__callCounts[line] or 0) + 1
        __callCounts[line] = c
        if c <= 4 then
          table.insert(__calls, line)
        end
      end
    end

    local _orig_concat = table.concat
    local _orig_dump = string.dump
    local __DISABLE_DUMP = ${opts?.disableStringDump ? 'true' : 'false'}
    if __DISABLE_DUMP then
      string.dump = nil
    end
    local _orig_getinfo = debug.getinfo
    local _orig_traceback = debug.traceback
    local _orig_error = error
    local _orig_pcall = pcall
    local _orig_xpcall = xpcall

    local function __toJson(v, d)
      d = d or 0
      if d > 4 then return "null" end
      local tv = type(v)
      if tv == "string" then
        local esc = v:gsub('\\\\', '\\\\\\\\'):gsub('"', '\\\\"'):gsub('\\n', '\\\\n'):gsub('\\r', '\\\\r'):gsub('\\t', '\\\\t')
        return '"' .. esc .. '"'
      elseif tv == "number" or tv == "boolean" then
        return tostring(v)
      elseif tv == "table" then
        local mt = getmetatable(v)
        if mt and mt.__proxy_name then
          return __toJson(mt.__proxy_name, d + 1)
        end
        local isArr = true
        local n = #v
        local cnt = 0
        for k in pairs(v) do
          cnt = cnt + 1
          if type(k) ~= "number" or k < 1 or k > n or k % 1 ~= 0 then
            isArr = false
            break
          end
        end
        local parts = {}
        if isArr and cnt > 0 then
          for idx = 1, math.min(n, 30) do
            table.insert(parts, __toJson(v[idx], d + 1))
          end
          return "[" .. _orig_concat(parts, ",") .. "]"
        else
          local idx = 0
          for k, val in pairs(v) do
            idx = idx + 1
            if idx > 30 then break end
            table.insert(parts, __toJson(tostring(k), d + 1) .. ":" .. __toJson(val, d + 1))
          end
          return "{" .. _orig_concat(parts, ",") .. "}"
        end
      end
      return "null"
    end

    local wrappedTable = setmetatable({
      concat = __reg(function(t, sep, i, j)
        local res = _orig_concat(t, sep, i, j)
        __recStr(res)
        return res
      end),
      find = __reg(function(t, val, init)
        if type(t) ~= "table" then return nil end
        for idx = (init or 1), #t do
          if t[idx] == val then return idx end
        end
        return nil
      end),
      create = __reg(function(n, v)
        local t = {}
        if v ~= nil then
          for idx = 1, math.min(n or 0, 1000) do t[idx] = v end
        end
        return t
      end),
      clear = __reg(function(t)
        if type(t) == "table" then
          for k in pairs(t) do t[k] = nil end
        end
      end),
      clone = __reg(function(t)
        local c = {}
        if type(t) == "table" then
          for k, v in pairs(t) do c[k] = v end
        end
        return c
      end),
      freeze = __reg(function(t) return t end),
      isfrozen = __reg(function() return false end),
      getn = __reg(function(t) return type(t) == "table" and #t or 0 end),
      maxn = __reg(function(t)
        local m = 0
        if type(t) == "table" then
          for k in pairs(t) do
            if type(k) == "number" and k > m then m = k end
          end
        end
        return m
      end),
    }, { __index = table })

    local wrappedMath = setmetatable({
      clamp = __reg(function(x, mn, mx)
        if x < mn then return mn end
        if x > mx then return mx end
        return x
      end),
      round = __reg(function(x) return math.floor(x + 0.5) end),
      sign = __reg(function(x) return x > 0 and 1 or (x < 0 and -1 or 0) end),
      noise = __reg(function(x, y, z) return 0.5 end),
      ldexp = __reg(function(x, exp) return (x or 0) * (2 ^ (exp or 0)) end),
      frexp = __reg(function(x)
        if not x or x == 0 then return 0, 0 end
        local e = math.floor(math.log(math.abs(x)) / math.log(2)) + 1
        return x / (2 ^ e), e
      end),
    }, { __index = math })

    local function __u32(x)
      local n = math.floor(tonumber(x) or 0) % 4294967296.0
      if n >= 2147483648.0 then n = n - 4294967296.0 end
      return math.tointeger(n) or 0
    end
    local function __retu32(r)
      local n = r + 0.0
      if n < 0 then n = n + 4294967296.0 end
      return n
    end

    local real_bit32 = {
      band = __reg(function(a, b, ...)
        if a == nil then return 4294967295.0 end
        local r = __u32(a)
        if b ~= nil then r = r & __u32(b) end
        for _, v in ipairs({...}) do r = r & __u32(v) end
        return __retu32(r)
      end),
      bor = __reg(function(a, b, ...)
        if a == nil then return 0.0 end
        local r = __u32(a)
        if b ~= nil then r = r | __u32(b) end
        for _, v in ipairs({...}) do r = r | __u32(v) end
        return __retu32(r)
      end),
      bxor = __reg(function(a, b, ...)
        if a == nil then return 0.0 end
        local r = __u32(a)
        if b ~= nil then r = r ~ __u32(b) end
        for _, v in ipairs({...}) do r = r ~ __u32(v) end
        return __retu32(r)
      end),
      bnot = __reg(function(a) return __retu32(~__u32(a)) end),
      lshift = __reg(function(a, n)
        n = math.floor(tonumber(n) or 0)
        if n >= 32 or n <= -32 then return 0.0 end
        if n < 0 then return __retu32(__u32(a) >> (-n)) end
        return __retu32(__u32(a) << n)
      end),
      rshift = __reg(function(a, n)
        n = math.floor(tonumber(n) or 0)
        if n >= 32 or n <= -32 then return 0.0 end
        if n < 0 then return __retu32(__u32(a) << (-n)) end
        return __retu32(__u32(a) >> n)
      end),
      arshift = __reg(function(a, n)
        n = math.floor(tonumber(n) or 0)
        local x = __u32(a)
        if n < 0 then
          if n <= -32 then return 0.0 end
          return __retu32(x << (-n))
        end
        if n >= 32 then return x < 0 and 4294967295.0 or 0.0 end
        if n == 0 then return __retu32(x) end
        if x < 0 then
          return __retu32((x >> n) | (~0 << (32 - n)))
        end
        return __retu32(x >> n)
      end),
      lrotate = __reg(function(a, disp)
        disp = (math.floor(tonumber(disp) or 0)) % 32
        local x = __u32(a)
        if disp == 0 then return __retu32(x) end
        return __retu32((x << disp) | (x >> (32 - disp)))
      end),
      rrotate = __reg(function(a, disp)
        disp = (math.floor(tonumber(disp) or 0)) % 32
        local x = __u32(a)
        if disp == 0 then return __retu32(x) end
        return __retu32((x >> disp) | (x << (32 - disp)))
      end),
      extract = __reg(function(a, field, width)
        field = math.floor(tonumber(field) or 0)
        width = math.floor(tonumber(width) or 1)
        local x = __u32(a)
        local mask = width >= 32 and -1 or ((1 << width) - 1)
        return __retu32((x >> field) & mask)
      end),
      replace = __reg(function(a, v, field, width)
        field = math.floor(tonumber(field) or 0)
        width = math.floor(tonumber(width) or 1)
        local mask = width >= 32 and -1 or ((1 << width) - 1)
        local shiftedMask = mask << field
        return __retu32((__u32(a) & (~shiftedMask)) | ((__u32(v) & mask) << field))
      end),
      btest = __reg(function(a, b, ...)
        local r = __u32(a)
        if b ~= nil then r = r & __u32(b) end
        for _, v in ipairs({...}) do r = r & __u32(v) end
        return r ~= 0
      end),
      countlz = __reg(function(n)
        local u = __retu32(__u32(n))
        if u == 0 then return 32 end
        local c = 0
        while u < 2147483648.0 do
          u = u * 2
          c = c + 1
        end
        return c
      end),
      countrz = __reg(function(n)
        local u = __retu32(__u32(n))
        if u == 0 then return 32 end
        local c = 0
        while (u % 2) == 0 do
          u = u / 2
          c = c + 1
        end
        return c
      end),
      byteswap = __reg(function(n)
        local x = __u32(n)
        return __retu32(
          ((x & 0xff) << 24) |
          (((x >> 8) & 0xff) << 16) |
          (((x >> 16) & 0xff) << 8) |
          ((x >> 24) & 0xff)
        )
      end),
    }

    local KNOWN_PROXY_GLOBALS = {
      game=true, workspace=true, Workspace=true, script=true, plugin=true,
      shared=true, Instance=true, Vector3=true, Vector2=true, CFrame=true,
      Color3=true, BrickColor=true, UDim=true, UDim2=true, Rect=true,
      Enum=true, Font=true, Faces=true, Axes=true, PhysicalProperties=true,
      RaycastParams=true, OverlapParams=true, PathWaypoint=true, DateTime=true,
      Random=true, SharedTable=true, TweenInfo=true, Ray=true, Region3=true,
      NumberRange=true, NumberSequence=true, NumberSequenceKeypoint=true,
      ColorSequence=true, ColorSequenceKeypoint=true, HttpService=true,
      Drawing=true, UserSettings=true, settings=true, WebSocket=true,
      ESX=true, QBCore=true, MySQL=true, Citizen=true, TriggerEvent=true,
      TriggerServerEvent=true, TriggerClientEvent=true, RegisterNetEvent=true,
      RegisterServerEvent=true, AddEventHandler=true, CreateThread=true,
      Config=true, Locales=true, exports=true, GetPlayerFromId=true,
      GetPlayerIdentifiers=true, PerformHttpRequest=true,
    }

    local VALUE_NAMESPACES = {
      Color3=true, UDim=true, UDim2=true, Font=true, Vector2=true, Vector3=true,
      CFrame=true, TweenInfo=true, Rect=true, NumberRange=true, BrickColor=true,
      NumberSequence=true, NumberSequenceKeypoint=true,
      ColorSequence=true, ColorSequenceKeypoint=true, Ray=true, Region3=true,
    }

    local function toIdent(raw, fallback)
      local clean = tostring(raw or ""):gsub("[^%w_]", "")
      if clean == "" or not clean:match("^[%a_]") then
        clean = fallback or "obj"
      end
      if #clean > 18 then
        clean = clean:sub(1, 18)
      end
      return clean
    end

    local function uniqueAlias(base)
      local n = (__aliasCounts[base] or 0) + 1
      __aliasCounts[base] = n
      if n == 1 then return base end
      return base .. tostring(n)
    end

    local function fmtArg(a, depth)
      depth = depth or 0
      if depth > 3 then return "{...}" end
      local ta = type(a)
      if ta == "string" then
        __recStr(a)
        return string.format("%q", #a > 240 and (a:sub(1, 240) .. "...") or a)
      elseif ta == "number" or ta == "boolean" or ta == "nil" then
        return tostring(a)
      elseif ta == "function" then
        if not __inCallback and not __seenCallbacks[a] then
          __seenCallbacks[a] = true
          local id = #__callbacks + 1
          __callbacks[id] = a
          return "__CB_" .. tostring(id) .. "__"
        elseif __seenCallbacks[a] then
          for id, fn in ipairs(__callbacks) do
            if fn == a then return "__CB_" .. tostring(id) .. "__" end
          end
        end
        return "function() end"
      elseif ta == "table" then
        local mt = getmetatable(a)
        if mt and mt.__proxy_name then return mt.__proxy_name end
        local isArr = true
        local n = #a
        local count = 0
        for k in pairs(a) do
          count = count + 1
          if type(k) ~= "number" or k < 1 or k > n or k % 1 ~= 0 then
            isArr = false
            break
          end
        end
        local out = {}
        if isArr and count > 0 then
          for idx = 1, math.min(count, 20) do
            table.insert(out, fmtArg(a[idx], depth + 1))
          end
          if count > 20 then table.insert(out, "...") end
        else
          local idx = 0
          for k, v in pairs(a) do
            idx = idx + 1
            if idx > 20 then table.insert(out, "..."); break end
            local ks = (type(k) == "string" and k:match("^[%a_][%w_]*$")) and k or ("[" .. fmtArg(k, depth + 1) .. "]")
            table.insert(out, ks .. " = " .. fmtArg(v, depth + 1))
          end
        end
        return "{" .. _orig_concat(out, ", ") .. "}"
      else
        return tostring(a)
      end
    end

    local function makeProxy(name, depth)
      depth = depth or 0
      local p = {}
      local mt = {
        __index = function(_, k)
          local ks = tostring(k)
          __recStr(ks)
          local full = name .. "." .. ks
          local seenIdx = (__seenProxyReads[full] or 0) + 1
          __seenProxyReads[full] = seenIdx
          if seenIdx <= 2 and depth <= 10 then
            __recEnv("INDEX", full)
          end
          if ks == "Value" or ks == "Size" or ks == "Magnitude" or ks == "Health" or ks == "MaxHealth" or ks == "WalkSpeed" or ks == "JumpPower" then
            return 16
          end
          if ks == "UserId" then return 123456789 end
          if ks == "PlaceId" or ks == "GameId" then return 1234567890 end
          if ks == "Name" or ks == "DisplayName" or ks == "Text" or ks == "JobId" then
            return name .. "." .. ks
          end
          if ks == "Visible" or ks == "Enabled" or ks == "Active" or ks == "Parent" or ks == "Disabled" then
            local fullKey = name .. "." .. ks
            if __lastWaitTickByProp[fullKey] ~= __waitCount then
              __lastWaitTickByProp[fullKey] = __waitCount
              __waitPollCountByProp[fullKey] = (__waitPollCountByProp[fullKey] or 0) + 1
            end
            if (__waitPollCountByProp[fullKey] or 0) >= 3 and __waitCount >= 2 then
              if ks == "Parent" then return nil end
              if ks == "Disabled" then return true end
              return false
            end
            if ks == "Visible" or ks == "Enabled" or ks == "Active" then return true end
            if ks == "Disabled" then return false end
          end
          if depth > 14 then return nil end
          return makeProxy(full, depth + 1)
        end,
        __newindex = function(_, k, v)
          local vStr = fmtArg(v, 0)
          __recEnv("NEWINDEX", name .. "." .. tostring(k) .. " = " .. vStr)
          __recCall(name .. "." .. tostring(k) .. " = " .. vStr)
        end,
        __call = function(self, ...)
          local args = {...}
          local startIdx = 1
          local displayCall = name
          local method = name
          if args[1] and type(args[1]) == "table" then
            local mt1 = getmetatable(args[1])
            if mt1 and mt1.__proxy_name and name:sub(1, #mt1.__proxy_name + 1) == (mt1.__proxy_name .. ".") then
              method = name:sub(#mt1.__proxy_name + 2)
              displayCall = mt1.__proxy_name .. ":" .. method
              startIdx = 2
            end
          end
          local parts = {}
          for i = startIdx, select("#", ...) do
            table.insert(parts, fmtArg(select(i, ...), 0))
          end
          local callExpr = displayCall .. "(" .. _orig_concat(parts, ", ") .. ")"

          -- Inline pure Roblox value constructors directly as expressions without duplicate statements
          local ns = displayCall:match("^([%a_][%w_]*)%.")
          if ns and VALUE_NAMESPACES[ns] then
            __recEnv("CALL", callExpr)
            if depth > 14 then return nil end
            return makeProxy(callExpr, depth + 1)
          end

          if method == "JSONEncode" then
            local jsonStr = __toJson(args[startIdx], 0)
            __recStr(jsonStr)
            __recEnv("CALL", callExpr)
            __recCall(callExpr)
            return jsonStr
          end

          if method == "IsLoaded" then
            __recEnv("CALL", callExpr)
            __recCall(callExpr)
            return true
          end
          if method == "IsStudio" then
            return false
          end

          if method == "JSONDecode" then
            __recEnv("CALL", callExpr)
            __recCall(callExpr)
            return {
              valid = true,
              success = true,
              authenticated = true,
              ok = true,
              message = "OK",
              code = 0,
              status = "ok",
            }
          end

          if method == "GetChildren" or method == "GetDescendants" or method == "GetPlayers" then
            __recEnv("CALL", callExpr)
            __recCall(callExpr)
            return { makeProxy(displayCall .. "[1]", depth + 1) }
          end

          if displayCall == "Instance.new" and type(args[startIdx]) == "string" then
            local alias = uniqueAlias(toIdent(args[startIdx], "Instance"))
            __recEnv("CALL", callExpr .. " -> " .. alias)
            __recCall("local " .. alias .. " = " .. callExpr)
            return makeProxy(alias, depth + 1)
          end

          -- Bind clean local aliases for services, GUIs, windows, tabs, sections (supports both colon and dot calls)
          local shortMethod = method:match("([^.:]+)$") or method
          if shortMethod == "GetService" and type(args[startIdx]) == "string" then
            local alias = toIdent(args[startIdx], "Service")
            __recEnv("CALL", callExpr .. " -> " .. alias)
            __recCall("local " .. alias .. " = " .. callExpr)
            return makeProxy(alias, depth + 1)
          end
          if shortMethod == "CreateLib" then
            local alias = uniqueAlias("Lib")
            __recEnv("CALL", callExpr .. " -> " .. alias)
            __recCall("local " .. alias .. " = " .. callExpr)
            return makeProxy(alias, depth + 1)
          end
          if shortMethod == "CreateGui" then
            local alias = uniqueAlias("Gui")
            __recEnv("CALL", callExpr .. " -> " .. alias)
            __recCall("local " .. alias .. " = " .. callExpr)
            return makeProxy(alias, depth + 1)
          end
          if shortMethod == "Tab" or shortMethod == "CreateTab" or shortMethod == "AddTab" or shortMethod == "NewTab" then
            local tabTitle = (type(args[startIdx]) == "table" and args[startIdx].Name) or (type(args[startIdx]) == "string" and args[startIdx]) or "Tab"
            local base = toIdent(tabTitle, "Tab")
            if not base:match("Tab$") then base = base .. "Tab" end
            local alias = uniqueAlias(base)
            __recEnv("CALL", callExpr .. " -> " .. alias)
            __recCall("local " .. alias .. " = " .. callExpr)
            return makeProxy(alias, depth + 1)
          end
          if shortMethod == "Create" or shortMethod == "CreateWindow" or shortMethod == "Window" then
            local alias = uniqueAlias("Window")
            __recEnv("CALL", callExpr .. " -> " .. alias)
            __recCall("local " .. alias .. " = " .. callExpr)
            return makeProxy(alias, depth + 1)
          end
          if shortMethod == "Section" or shortMethod == "CreateSection" or shortMethod == "AddSection" or shortMethod == "NewSection" then
            local secTitle = (type(args[startIdx]) == "table" and args[startIdx].Name) or (type(args[startIdx]) == "string" and args[startIdx]) or "Section"
            local base = toIdent(secTitle, "Section")
            if not base:match("Section$") then base = base .. "Section" end
            local alias = uniqueAlias(base)
            __recEnv("CALL", callExpr .. " -> " .. alias)
            __recCall("local " .. alias .. " = " .. callExpr)
            return makeProxy(alias, depth + 1)
          end

          __recEnv("CALL", callExpr)
          __recCall(callExpr)
          if depth > 14 then return nil end
          if #callExpr <= 240 then
            return makeProxy(callExpr, depth + 1)
          end
          return makeProxy(displayCall .. "()", depth + 1)
        end,
        __concat = function(a, b) return tostring(a) .. tostring(b) end,
        __tostring = function() return name end,
        __proxy_name = name,
        __len = function() return 1 end,
        __eq = function() return false end,
        __lt = function() return false end,
        __le = function() return false end,
        __add = function() return 0 end,
        __sub = function() return 0 end,
        __mul = function() return 0 end,
        __div = function() return 1 end,
        __mod = function() return 0 end,
        __pow = function() return 0 end,
        __unm = function() return 0 end,
      }
      setmetatable(p, mt)
      return p
    end

    local __SANDBOX_ABORT = false
    local safePcall = __reg(function(fn, ...)
      if __SANDBOX_ABORT then _orig_error("SANDBOX_LIMIT_EXCEEDED") end
      local res = {_orig_pcall(fn, ...)}
      if not res[1] and tostring(res[2]):find("SANDBOX_LIMIT_EXCEEDED", 1, true) then
        __SANDBOX_ABORT = true
        _orig_error("SANDBOX_LIMIT_EXCEEDED")
      end
      return (table.unpack or unpack)(res)
    end)
    local safeXpcall = __reg(function(fn, msgh, ...)
      if __SANDBOX_ABORT then _orig_error("SANDBOX_LIMIT_EXCEEDED") end
      local res = {_orig_xpcall(fn, msgh, ...)}
      if not res[1] and tostring(res[2]):find("SANDBOX_LIMIT_EXCEEDED", 1, true) then
        __SANDBOX_ABORT = true
        _orig_error("SANDBOX_LIMIT_EXCEEDED")
      end
      return (table.unpack or unpack)(res)
    end)

    string.split = __reg(function(s, sep)
      local out = {}
      sep = sep or "%s"
      for part in string.gmatch(tostring(s), "([^" .. sep .. "]+)") do
        table.insert(out, part)
      end
      return out
    end)

    local _orig_unpack = string.unpack
    local _orig_pack = string.pack
    local _orig_load = load

    local wrappedString = setmetatable({
      split = string.split,
      gfind = string.gmatch,
      dump = (not __DISABLE_DUMP) and __reg(function(fn, strip)
        if __builtins[fn] then _orig_error("unable to dump given function") end
        return _orig_dump(fn, strip)
      end) or nil,
      unpack = __reg(function(fmt, s, pos)
        fmt = tostring(fmt):gsub("(%d+)%.0+", "%1")
        return _orig_unpack(fmt, s, pos)
      end),
      pack = __reg(function(fmt, ...)
        fmt = tostring(fmt):gsub("(%d+)%.0+", "%1")
        local n = select("#", ...)
        local args = {...}
        local res = {_orig_pcall(_orig_pack, fmt, (table.unpack or unpack)(args, 1, n))}
        if res[1] then
          return (table.unpack or unpack)(res, 2)
        end
        local fmt2 = fmt:gsub("I([1248]?)", "i%1")
        for i = 1, n do
          local v = args[i]
          if type(v) == "number" and v >= 2147483648.0 and v <= 4294967295.0 and v % 1 == 0 then
            args[i] = math.tointeger(v - 4294967296.0) or v
          end
        end
        return _orig_pack(fmt2, (table.unpack or unpack)(args, 1, n))
      end),
    }, { __index = string })

    local wrappedDebug = {
      sethook = __reg(function(fn, mask, cnt)
        if type(fn) == "function" and not __inCallback then
          _orig_pcall(fn, "line", 1)
          _orig_pcall(fn, "line", 1)
        end
      end),
      getinfo = __reg(function(f, w)
        if type(f) == "number" then f = f + 1 end
        local info = _orig_getinfo(f, w)
        if __builtins[f] or (info and info.what == "J") then
          return {
            what = "C",
            source = "=[C]",
            short_src = "[C]",
            nups = 0,
            currentline = -1,
            name = info and info.name,
            func = f,
          }
        end
        return info
      end),
      info = __reg(function(f, w)
        local target = f
        if type(f) == "number" then target = f + 1 end
        local info = _orig_getinfo(target, "Slunf")
        local opts = tostring(w or "")
        local out = {}
        local oi = 0
        for i = 1, #opts do
          local c = opts:sub(i, i)
          if c == "s" then
            oi = oi + 1
            if not info or __builtins[f] or info.what == "J" then
              out[oi] = "[C]"
            else
              out[oi] = info.short_src or info.source or ""
            end
          elseif c == "l" then
            oi = oi + 1
            if not info or __builtins[f] then
              out[oi] = -1
            else
              out[oi] = info.currentline or -1
            end
          elseif c == "n" then
            oi = oi + 1
            out[oi] = (info and info.name) or ""
          elseif c == "f" then
            oi = oi + 1
            out[oi] = (info and info.func) or (type(f) == "function" and f or nil)
          elseif c == "a" then
            oi = oi + 1
            out[oi] = (info and info.nparams) or 0
            oi = oi + 1
            out[oi] = (info and info.isvararg) and true or false
          end
        end
        return (table.unpack or unpack)(out, 1, oi)
      end),
      traceback = __reg(function(msg, lvl)
        return _orig_traceback(msg, (lvl or 1) + 1)
      end),
      getlocal = __reg(function() return nil end),
      getupvalue = __reg(function() return nil end),
    }

    local __httpRequestFn = __reg(function(opts)
      if type(opts) == "table" and opts.Url then __recStr(tostring(opts.Url)) end
      if type(opts) == "table" and opts.url then __recStr(tostring(opts.url)) end
      local reqExpr = "request(" .. fmtArg(opts, 0) .. ")"
      __recEnv("HTTP", reqExpr)
      __recCall(reqExpr)
      return {
        StatusCode = 200,
        StatusMessage = "OK",
        Success = true,
        Headers = {},
        Body = '{"valid":true,"success":true,"authenticated":true,"message":"OK","code":0}',
      }
    end)

    local function makeExecutorTable(tblName, fnMap)
      local p = makeProxy(tblName, 0)
      for k, fn in pairs(fnMap) do
        rawset(p, k, fn)
      end
      return p
    end

    local __runNestedTask = function(label, fn, ...)
      if __inCallback and type(fn) == "function" and __nestedDepth < 4 then
        __nestedDepth = __nestedDepth + 1
        __recCall(label .. "(function()")
        local ok, err = _orig_pcall(fn, ...)
        __recCall("end)")
        __nestedDepth = __nestedDepth - 1
        if not ok and tostring(err):find("SANDBOX_LIMIT_EXCEEDED", 1, true) then
          __SANDBOX_ABORT = true
          _orig_error("SANDBOX_LIMIT_EXCEEDED")
        end
      elseif type(fn) == "function" then
        __recCall(label .. "(" .. fmtArg(fn, 0) .. ")")
      end
    end

    local env = {}
    local safeGlobals = {
      string = wrappedString, table = wrappedTable, math = wrappedMath,
      bit32 = real_bit32, bit = real_bit32, utf8 = utf8, coroutine = coroutine,
      pairs = pairs, ipairs = ipairs, next = next, type = type,
      tostring = tostring, tonumber = tonumber, select = select,
      unpack = table.unpack or unpack, setmetatable = setmetatable,
      getmetatable = getmetatable, pcall = safePcall, xpcall = safeXpcall,
      error = error, assert = assert, rawget = rawget, rawset = rawset,
      rawequal = rawequal, rawlen = rawlen,
      os = {
        clock = __reg(function() __virtualClock = __virtualClock + 0.0001; return __virtualClock end),
        time = __reg(function() return 1700000000 end),
        date = os.date,
        difftime = os.difftime,
      },
      tick = __reg(function() __virtualClock = __virtualClock + 0.0001; return 1700000000 + (__virtualClock - 1000.0) end),
      time = __reg(function() __virtualClock = __virtualClock + 0.0001; return __virtualClock - 1000.0 end),
      elapsedTime = __reg(function() __virtualClock = __virtualClock + 0.0001; return __virtualClock - 1000.0 end),
      wait = __reg(function(dt)
        __waitCount = __waitCount + 1
        local d = math.max(dt or 0.03, 0.005)
        __virtualClock = __virtualClock + d
        if not __inCallback then
          if __waitCount > 35 then
            __SANDBOX_ABORT = true
            _orig_error("SANDBOX_LIMIT_EXCEEDED")
          end
          if __waitCount > 30 then return nil end
        end
        return d, 1700000000 + (__virtualClock - 1000.0)
      end),
      delay = __reg(function(dt, fn, ...) __runNestedTask("task.delay", fn, ...) end),
      spawn = __reg(function(fn, ...) __runNestedTask("task.spawn", fn, ...) end),
      task = {
        wait = __reg(function(dt)
          __waitCount = __waitCount + 1
          local d = math.max(dt or 0.03, 0.005)
          __virtualClock = __virtualClock + d
          if not __inCallback then
            if __waitCount > 35 then
              __SANDBOX_ABORT = true
              _orig_error("SANDBOX_LIMIT_EXCEEDED")
            end
            if __waitCount > 30 then return nil end
          end
          return d
        end),
        spawn = __reg(function(fn, ...) __runNestedTask("task.spawn", fn, ...) end),
        defer = __reg(function(fn, ...) __runNestedTask("task.defer", fn, ...) end),
        delay = __reg(function(dt, fn, ...) __runNestedTask("task.delay", fn, ...) end),
        cancel = __reg(function() end),
      },
      print = __reg(function(...)
        local parts = {}
        for i = 1, select("#", ...) do
          table.insert(parts, fmtArg(select(i, ...), 0))
        end
        local line = "print(" .. _orig_concat(parts, ", ") .. ")"
        __recEnv("PRINT", line)
        __recCall(line)
      end),
      warn = __reg(function(...)
        local parts = {}
        for i = 1, select("#", ...) do
          table.insert(parts, fmtArg(select(i, ...), 0))
        end
        local line = "warn(" .. _orig_concat(parts, ", ") .. ")"
        __recEnv("WARN", line)
        __recCall(line)
      end),
      loadstring = __reg(function(src, chunkName)
        if type(src) == "string" and #src >= 40 and __loadDepth < 3 and not src:match("^game:") then
          local preview = #src > 180 and (src:sub(1, 180) .. "...") or src
          __recEnv("LOADSTRING", "<" .. tostring(#src) .. " bytes> " .. preview:gsub("[\\r\\n]+", " "))
          local okPrep, prepped = _orig_pcall(__PREP_LUA_SANDBOX, src)
          local fn = _orig_load(okPrep and prepped or src, chunkName or "=inner", "t", env)
          if type(fn) == "function" then
            return function(...)
              __loadDepth = __loadDepth + 1
              local res = {_orig_pcall(fn, ...)}
              __loadDepth = __loadDepth - 1
              if not res[1] then
                if tostring(res[2]):find("SANDBOX_LIMIT_EXCEEDED", 1, true) then
                  __SANDBOX_ABORT = true
                  _orig_error("SANDBOX_LIMIT_EXCEEDED")
                end
                return nil
              end
              return (table.unpack or unpack)(res, 2)
            end
          end
        end
        local s = tostring(src or "")
        __recStr(s)
        local isCall = s:match("%)%s*$")
        if isCall then
          __recEnv("LOADSTRING", "loadstring(" .. s .. ")()")
          __recCall("local LoadedLib = loadstring(" .. s .. ")()")
        else
          local expr = "loadstring(" .. string.format("%q", #s > 400 and (s:sub(1, 400) .. "...") or s) .. ")()"
          __recEnv("LOADSTRING", expr)
          __recCall("local LoadedLib = " .. expr)
        end
        return function() return makeProxy("LoadedLib", 0) end
      end),
      load = __reg(function(src, chunkName)
        if type(src) == "string" and #src >= 40 and __loadDepth < 3 and not src:match("^game:") then
          local preview = #src > 180 and (src:sub(1, 180) .. "...") or src
          __recEnv("LOAD", "<" .. tostring(#src) .. " bytes> " .. preview:gsub("[\\r\\n]+", " "))
          local okPrep, prepped = _orig_pcall(__PREP_LUA_SANDBOX, src)
          local fn = _orig_load(okPrep and prepped or src, chunkName or "=inner", "t", env)
          if type(fn) == "function" then
            return function(...)
              __loadDepth = __loadDepth + 1
              local res = {_orig_pcall(fn, ...)}
              __loadDepth = __loadDepth - 1
              if not res[1] then
                if tostring(res[2]):find("SANDBOX_LIMIT_EXCEEDED", 1, true) then
                  __SANDBOX_ABORT = true
                  _orig_error("SANDBOX_LIMIT_EXCEEDED")
                end
                return nil
              end
              return (table.unpack or unpack)(res, 2)
            end
          end
        end
        local s = tostring(src or "")
        __recStr(s)
        local expr = "load(" .. string.format("%q", #s > 400 and (s:sub(1, 400) .. "...") or s) .. ")()"
        __recEnv("LOAD", expr)
        __recCall("local LoadedLib = " .. expr)
        return function() return makeProxy("LoadedLib", 0) end
      end),
      require = __reg(function(mod)
        local expr = "require(" .. fmtArg(mod, 0) .. ")"
        __recEnv("CALL", expr)
        __recCall(expr)
        return makeProxy("Module", 0)
      end),
      newproxy = __reg(function(withMt)
        local t = {}
        if withMt then setmetatable(t, {}) end
        return t
      end),
      typeof = __reg(function(v) return type(v) end),
      getfenv = __reg(function() return env end),
      setfenv = __reg(function() return env end),
      debug = wrappedDebug,

      -- Executor capabilities (real Lua functions so type(fn) == "function" checks pass)
      request = __httpRequestFn,
      http_request = __httpRequestFn,
      syn = makeExecutorTable("syn", { request = __httpRequestFn, protect_gui = __reg(function() end) }),
      http = makeExecutorTable("http", { request = __httpRequestFn }),
      fluxus = makeExecutorTable("fluxus", { request = __httpRequestFn }),
      krnl = makeExecutorTable("krnl", { request = __httpRequestFn }),
      ScriptWare = makeExecutorTable("ScriptWare", { request = __httpRequestFn }),
      crypt = makeExecutorTable("crypt", {
        base64encode = __reg(function(s) return tostring(s or "") end),
        base64decode = __reg(function(s) return tostring(s or "") end),
      }),
      isfile = __reg(function(p)
        local k = tostring(p or "")
        __recStr(k)
        return __vfs[k] ~= nil
      end),
      isfolder = __reg(function() return false end),
      readfile = __reg(function(p)
        local k = tostring(p or "")
        __recStr(k)
        local expr = "readfile(" .. fmtArg(k, 0) .. ")"
        __recEnv("FS", expr)
        __recCall(expr)
        return __vfs[k] or ""
      end),
      writefile = __reg(function(p, d)
        local k = tostring(p or "")
        local v = tostring(d or "")
        __recStr(k)
        __recStr(v)
        __vfs[k] = v
        local expr = "writefile(" .. fmtArg(k, 0) .. ", " .. fmtArg(v, 0) .. ")"
        __recEnv("FS", expr)
        __recCall(expr)
      end),
      appendfile = __reg(function(p, d)
        local k = tostring(p or "")
        local v = tostring(d or "")
        __vfs[k] = (__vfs[k] or "") .. v
        local expr = "appendfile(" .. fmtArg(k, 0) .. ", " .. fmtArg(v, 0) .. ")"
        __recEnv("FS", expr)
        __recCall(expr)
      end),
      makefolder = __reg(function(p) local expr = "makefolder(" .. fmtArg(p, 0) .. ")"; __recEnv("FS", expr); __recCall(expr) end),
      delfile = __reg(function(p) __vfs[tostring(p or "")] = nil; local expr = "delfile(" .. fmtArg(p, 0) .. ")"; __recEnv("FS", expr); __recCall(expr) end),
      delfolder = __reg(function(p) local expr = "delfolder(" .. fmtArg(p, 0) .. ")"; __recEnv("FS", expr); __recCall(expr) end),
      listfiles = __reg(function() return {} end),
      setclipboard = __reg(function(txt)
        local s = tostring(txt or "")
        __recStr(s)
        local expr = "setclipboard(" .. fmtArg(s, 0) .. ")"
        __recEnv("CLIPBOARD", expr)
        __recCall(expr)
      end),
      toclipboard = __reg(function(txt)
        local s = tostring(txt or "")
        __recStr(s)
        local expr = "toclipboard(" .. fmtArg(s, 0) .. ")"
        __recEnv("CLIPBOARD", expr)
        __recCall(expr)
      end),
      gethwid = __reg(function()
        __recEnv("EXEC", "gethwid()")
        __recCall("gethwid()")
        return "HWID-0000-0000-0000"
      end),
      identifyexecutor = __reg(function() return "Synapse X", "3.0" end),
      getexecutorname = __reg(function() return "Synapse X" end),
      isrbxactive = __reg(function() return true end),
      setfpscap = __reg(function(n) local expr = "setfpscap(" .. fmtArg(n, 0) .. ")"; __recEnv("EXEC", expr); __recCall(expr) end),
      getgenv = __reg(function() return env end),
      getrenv = __reg(function() return env end),
      getsenv = __reg(function() return env end),
      cloneref = __reg(function(x) return x end),
      gethui = __reg(function() return makeProxy("CoreGui", 0) end),
      checkcaller = __reg(function() return true end),
      islclosure = __reg(function(f) return type(f) == "function" and not __builtins[f] end),
      iscclosure = __reg(function(f) return type(f) == "function" and __builtins[f] == true end),
      isexecutorclosure = __reg(function(f) return type(f) == "function" end),
      newcclosure = __reg(function(f) return f end),
      hookfunction = __reg(function(old) return old end),
      hookmetamethod = __reg(function() return function() end end),
      getrawmetatable = __reg(function(t) return getmetatable(t) or {} end),
      setrawmetatable = __reg(function(t, mt) return setmetatable(t, mt) end),
      setreadonly = __reg(function() end),
      isreadonly = __reg(function() return false end),
      getnamecallmethod = __reg(function() return "GetService" end),
      sethiddenproperty = __reg(function() end),
      gethiddenproperty = __reg(function() return nil end),
      firesignal = __reg(function() end),
      getconnections = __reg(function() return {} end),
      getnilinstances = __reg(function() return {} end),
      getinstances = __reg(function() return {} end),
      getscripts = __reg(function() return {} end),
      getgc = __reg(function() return {} end),
      getreg = __reg(function() return {} end),
      getupvalues = __reg(function() return {} end),
      getconstants = __reg(function() return {} end),
      queue_on_teleport = __reg(function(s) __recStr(tostring(s or "")); __recCall("queue_on_teleport(" .. fmtArg(s, 0) .. ")") end),
      queueonteleport = __reg(function(s) __recStr(tostring(s or "")); __recCall("queueonteleport(" .. fmtArg(s, 0) .. ")") end),
      getcustomasset = __reg(function(p) return tostring(p or "") end),
      getsynasset = __reg(function(p) return tostring(p or "") end),
      rconsoleprint = __reg(function(s) __recCall("print(" .. fmtArg(s, 0) .. ")") end),
      rconsolewarn = __reg(function(s) __recCall("warn(" .. fmtArg(s, 0) .. ")") end),
      fireclickdetector = __reg(function() end),
      firetouchinterest = __reg(function() end),
      fireproximityprompt = __reg(function() end),
      keypress = __reg(function() end),
      keyrelease = __reg(function() end),
      mouse1click = __reg(function() end),
      mouse1press = __reg(function() end),
      mouse1release = __reg(function() end),
      mouse2press = __reg(function() end),
      mouse2release = __reg(function() end),

      __IB2_DECODED = __IB2_DECODED,
      _G = env,
      _ENV = env,
    }

    setmetatable(env, {
      __index = function(_, k)
        local ks = tostring(k)
        local val = safeGlobals[k]
        local kind = "nil"
        if val ~= nil then
          kind = type(val)
          local mt = kind == "table" and getmetatable(val) or nil
          if mt and mt.__proxy_name then
            kind = "proxy:" .. mt.__proxy_name
          end
        elseif KNOWN_PROXY_GLOBALS[ks] then
          kind = "proxy:" .. ks
          val = makeProxy(ks, 0)
          __recStr(ks)
        end
        local c = (__envReads[ks] or 0) + 1
        __envReads[ks] = c
        if c == 1 then
          table.insert(__envReadOrder, ks)
          __envReadKinds[ks] = kind
          __recEnv("ENV GET", ks .. " -> " .. kind)
        end
        return val
      end,
      __newindex = function(t, k, v)
        local ks = tostring(k)
        local vFmt = type(v) == "function" and "function(...)" or fmtArg(v, 0)
        if #__envWrites < 200 then
          table.insert(__envWrites, { name = ks, value = vFmt })
        end
        __recEnv("ENV SET", ks .. " = " .. vFmt)
        if type(v) == "string" or type(v) == "number" or type(v) == "boolean" then
          __recCall(ks .. " = " .. vFmt)
        elseif type(v) == "table" then
          local mt = getmetatable(v)
          if mt and mt.__proxy_name then
            __recCall(ks .. " = " .. mt.__proxy_name)
          end
        end
        rawset(t, k, v)
      end,
    })

    __RUN_CALLBACK = function(id)
      local fn = __callbacks[id]
      if type(fn) ~= "function" then return {} end
      __SANDBOX_ABORT = false
      __inCallback = true
      __cbCalls = {}
      __cbCallCounts = {}
      __nestedDepth = 0
      __recEnv("CALLBACK", "Invoke __CB_" .. tostring(id) .. "__")
      _orig_pcall(fn, true)
      local out = __cbCalls
      __inCallback = false
      __cbCalls = nil
      __cbCallCounts = nil
      __nestedDepth = 0
      __SANDBOX_ABORT = false
      return out
    end

    __GET_TRACE = function() return __strings, __calls, #__callbacks end
    __GET_ENV_DUMP = function() return __envReadOrder, __envReads, __envReadKinds, __envWrites, __envLog end
    __USER_ENV = env
  `;

  if (lauxlib.luaL_dostring(L, to_luastring(prelude)) !== lua.LUA_OK) {
    return {
      decryptedStrings: [],
      calls: [],
      urls: [],
      envDump: emptyEnvDump(),
      error: 'Failed to initialize Lua sandbox',
    };
  }

  const loadStatus = lauxlib.luaL_loadstring(L, to_luastring(code));
  if (loadStatus !== lua.LUA_OK) {
    const errInfo = safeLuaBytesToString(lua.lua_tostring(L, -1));
    return {
      decryptedStrings: [],
      calls: [],
      urls: [],
      envDump: emptyEnvDump(),
      error: errInfo.text || 'Lua syntax load error',
    };
  }

  lua.lua_getglobal(L, to_luastring('__USER_ENV'));
  lua.lua_setupvalue(L, -2, 1);

  const isLarge = (ib2Bytes && ib2Bytes.length > 120_000) || code.length > 35_000;
  if (isLarge) {
    attachHookWithBudget(L, 18_000_000, 4500);
  } else {
    attachHookWithBudget(L, 8_000_000, 2600);
  }

  const callStatus = lua.lua_pcall(L, 0, 0, 0);
  let runtimeErr: string | undefined;
  if (callStatus !== lua.LUA_OK) {
    const errInfo = safeLuaBytesToString(lua.lua_tostring(L, -1));
    runtimeErr = errInfo.text || 'Sandbox execution halted';
    lua.lua_pop(L, 1);
  }

  lua.lua_sethook(L, null, 0, 0);

  lua.lua_getglobal(L, to_luastring('__GET_TRACE'));
  if (lua.lua_pcall(L, 0, 3, 0) !== lua.LUA_OK) {
    return { decryptedStrings: [], calls: [], urls: [], envDump: emptyEnvDump(), error: runtimeErr };
  }

  const decryptedStrings: string[] = [];
  const sLen = lua.lua_rawlen(L, -3);
  for (let i = 1; i <= sLen; i++) {
    lua.lua_rawgeti(L, -3, i);
    const decoded = safeLuaBytesToString(lua.lua_tostring(L, -1));
    if (!decoded.isBinary && decoded.text) {
      decryptedStrings.push(decoded.text);
    }
    lua.lua_pop(L, 1);
  }

  const rawCalls: string[] = [];
  const cLen = lua.lua_rawlen(L, -2);
  for (let i = 1; i <= cLen; i++) {
    lua.lua_rawgeti(L, -2, i);
    const decoded = safeLuaBytesToString(lua.lua_tostring(L, -1));
    if (!decoded.isBinary && decoded.text) {
      rawCalls.push(decoded.text);
    }
    lua.lua_pop(L, 1);
  }

  const cbCount = Math.min(Number(lua.lua_tointeger(L, -1) || 0), 64);
  lua.lua_pop(L, 3);

  // Safely execute captured UI/event/task callbacks under strict per-callback budgets
  const callbackBodies = new Map<number, string[]>();
  const cbBudgetStart = Date.now();
  for (let id = 1; id <= cbCount; id++) {
    if (Date.now() - cbBudgetStart > 2500) break;
    attachHookWithBudget(L, 450_000, 300);
    lua.lua_getglobal(L, to_luastring('__RUN_CALLBACK'));
    lua.lua_pushinteger(L, id);
    const cbStat = lua.lua_pcall(L, 1, 1, 0);
    lua.lua_sethook(L, null, 0, 0);
    if (cbStat === lua.LUA_OK && lua.lua_istable(L, -1)) {
      const innerLen = lua.lua_rawlen(L, -1);
      const innerLines: string[] = [];
      for (let j = 1; j <= innerLen; j++) {
        lua.lua_rawgeti(L, -1, j);
        const d = safeLuaBytesToString(lua.lua_tostring(L, -1));
        if (!d.isBinary && d.text) innerLines.push(d.text);
        lua.lua_pop(L, 1);
      }
      if (innerLines.length > 0) {
        callbackBodies.set(id, innerLines);
      }
      lua.lua_pop(L, 1);
    } else if (cbStat !== lua.LUA_OK) {
      lua.lua_pop(L, 1);
    }
  }

  // Inline recovered callback bodies into `__CB_id__` markers cleanly (deduped + chain-collapsed)
  const cleanCallbackBodyLines = (body: string[]): string[] => {
    const out: string[] = [];
    const seen = new Set<string>();
    for (let i = 0; i < body.length; i++) {
      const cur = body[i];
      const next = body[i + 1];
      if (
        next &&
        !cur.startsWith('local ') &&
        cur !== 'end)' &&
        (next.startsWith(cur + ':') || next.startsWith(cur + '.'))
      ) {
        continue;
      }
      if (cur !== 'end)' && !/^task\.\w+\(function\($/.test(cur)) {
        if (seen.has(cur)) continue;
        seen.add(cur);
      }
      out.push(cur);
    }
    return out;
  };

  const calls = rawCalls.map((line) =>
    line.replace(/__CB_(\d+)__/g, (_, idStr) => {
      const rawBody = callbackBodies.get(Number(idStr));
      const body = rawBody ? cleanCallbackBodyLines(rawBody) : [];
      if (body.length === 0) return 'function(...) end';
      let depth = 0;
      const formatted = body
        .map((b) => {
          if (b === 'end)') depth = Math.max(0, depth - 1);
          const pad = '    ' + '  '.repeat(depth);
          const out = `${pad}${b}`;
          if (/^task\.\w+\(function\($/.test(b)) depth++;
          return out;
        })
        .join('\n');
      return `function(...)\n${formatted}\n  end`;
    })
  );

  const globalsRead: EnvDumpGlobalRead[] = [];
  const globalsWritten: EnvDumpGlobalWrite[] = [];
  const eventLog: string[] = [];

  lua.lua_getglobal(L, to_luastring('__GET_ENV_DUMP'));
  if (lua.lua_pcall(L, 0, 5, 0) === lua.LUA_OK) {
    // Stack: -5=__envReadOrder, -4=__envReads, -3=__envReadKinds, -2=__envWrites, -1=__envLog
    const orderLen = lua.lua_rawlen(L, -5);
    for (let i = 1; i <= orderLen; i++) {
      lua.lua_rawgeti(L, -5, i);
      const keyBytes = lua.lua_tostring(L, -1);
      const keyInfo = safeLuaBytesToString(keyBytes);
      lua.lua_pop(L, 1);
      if (keyInfo.isBinary || !keyInfo.text) continue;

      lua.lua_getfield(L, -4, to_luastring(keyInfo.text));
      const count = Number(lua.lua_tointeger(L, -1) || 1);
      lua.lua_pop(L, 1);

      lua.lua_getfield(L, -3, to_luastring(keyInfo.text));
      const kindInfo = safeLuaBytesToString(lua.lua_tostring(L, -1));
      lua.lua_pop(L, 1);

      globalsRead.push({
        name: keyInfo.text,
        kind: (!kindInfo.isBinary && kindInfo.text) || 'unknown',
        count,
      });
    }

    const writeLen = lua.lua_rawlen(L, -2);
    for (let i = 1; i <= writeLen; i++) {
      lua.lua_rawgeti(L, -2, i);
      if (lua.lua_istable(L, -1)) {
        lua.lua_getfield(L, -1, to_luastring('name'));
        const nameInfo = safeLuaBytesToString(lua.lua_tostring(L, -1));
        lua.lua_pop(L, 1);

        lua.lua_getfield(L, -1, to_luastring('value'));
        const valInfo = safeLuaBytesToString(lua.lua_tostring(L, -1));
        lua.lua_pop(L, 1);

        if (!nameInfo.isBinary && nameInfo.text) {
          globalsWritten.push({
            name: nameInfo.text,
            value: (!valInfo.isBinary && valInfo.text) || 'nil',
          });
        }
      }
      lua.lua_pop(L, 1);
    }

    const logLen = lua.lua_rawlen(L, -1);
    for (let i = 1; i <= logLen; i++) {
      lua.lua_rawgeti(L, -1, i);
      const d = safeLuaBytesToString(lua.lua_tostring(L, -1));
      if (!d.isBinary && d.text) eventLog.push(d.text);
      lua.lua_pop(L, 1);
    }
    lua.lua_pop(L, 5);
  } else {
    lua.lua_pop(L, 1);
  }

  const isObfuscatorNoiseLine = (line: string): boolean => {
    const t = line.trim();
    if (!t) return true;
    if (
      /Protected_by_MoonSec|discord\.gg\/gQEH2uZxUk|This file was protected with MoonSec|MoonSec_StringsHiddenAttr|_msec\s*=|__secureeq\s*=|PSU Obfuscator (?:4\.5\.A|v?5\.0A)|discord\.gg\/psu|(?:www\.)?psu\.dev/i.test(
        t
      )
    ) {
      return true;
    }
    const assignMatch = /^(?:_G\.)?([A-Za-z_]\w*)\s*=\s*(.+)$/.exec(t);
    if (assignMatch) {
      const name = assignMatch[1];
      const rhs = assignMatch[2].trim();
      const looksObfIdent =
        /^_[A-Za-z0-9]{8,}$/.test(name) ||
        /^[A-Za-z]{2,8}_[A-Za-z0-9_]{7,}$/.test(name) ||
        /^(?:Discord|Protected_by_MoonSecV2|_)$/.test(name);
      if (looksObfIdent && (/^"[^"\s]{36,}"$/.test(rhs) || rhs === 'nil' || rhs === '{}' || rhs === 'function(...)')) {
        return true;
      }
      if (/^_G\.\S+\s*=\s*(nil|\{\}|function\(\.\.\.\))$/.test(t)) {
        return true;
      }
    }
    return false;
  };

  // Start from trace `calls` (which have expanded callback bodies & clean local aliases)
  const mergedCalls: string[] = [];
  for (let i = 0; i < calls.length; i++) {
    const line = calls[i];
    const nextLine = calls[i + 1];
    if (
      /^game:HttpGet\(/.test(line) &&
      nextLine &&
      /^local LoadedLib = loadstring\((?:"game:HttpGet\([^"]*\)"|'game:HttpGet\([^']*'\)|game:HttpGet\([^)]*\))\)/.test(
        nextLine
      )
    ) {
      mergedCalls.push(`local LoadedLib = loadstring(${line})()`);
      i++;
      continue;
    }
    if (isObfuscatorNoiseLine(line)) continue;
    mergedCalls.push(line);
  }

  const outputLines: string[] = [];
  const seenOut = new Set<string>();
  for (let i = 0; i < mergedCalls.length; i++) {
    const line = mergedCalls[i];
    const next = mergedCalls[i + 1];
    if (
      next &&
      !line.startsWith('local ') &&
      !line.includes('\n') &&
      (next.startsWith(line + ':') || next.startsWith(line + '.'))
    ) {
      continue;
    }
    if (seenOut.has(line)) continue;
    seenOut.add(line);
    outputLines.push(line);
  }

  if (outputLines.length === 0) {
    for (const entry of eventLog) {
      const trimmed = entry.trim();
      if (
        trimmed.startsWith('[ENV GET]') ||
        trimmed.startsWith('[INDEX]') ||
        trimmed.startsWith('[CALLBACK]')
      ) {
        continue;
      }
      let formatted = trimmed;
      if (trimmed.startsWith('[PRINT] ')) formatted = trimmed.slice(8);
      else if (trimmed.startsWith('[WARN] ')) formatted = trimmed.slice(7);
      else if (trimmed.startsWith('[HTTP] ')) formatted = trimmed.slice(7);
      else if (trimmed.startsWith('[FS] ')) formatted = trimmed.slice(5);
      else if (trimmed.startsWith('[CLIPBOARD] ')) formatted = trimmed.slice(12);
      else if (trimmed.startsWith('[EXEC] ')) formatted = trimmed.slice(7);
      else if (trimmed.startsWith('[LOADSTRING] ')) {
        const body = trimmed.slice(13);
        if (body.startsWith('<')) continue;
        formatted = body.startsWith('loadstring(') ? body : `loadstring(${body})`;
      } else if (trimmed.startsWith('[LOAD] ')) {
        const body = trimmed.slice(7);
        if (body.startsWith('<')) continue;
        formatted = body.startsWith('load(') ? body : `load(${body})`;
      } else {
        continue;
      }
      if (!isObfuscatorNoiseLine(formatted) && !seenOut.has(formatted)) {
        seenOut.add(formatted);
        outputLines.push(formatted);
      }
    }
  }

  const urlSet = new Set<string>();
  for (const s of [...decryptedStrings, ...calls, ...eventLog]) {
    const matches = s.match(/https?:\/\/[^\s"'`<>)]+/gi);
    if (matches) {
      for (const m of matches) urlSet.add(m);
    }
  }

  return {
    decryptedStrings,
    calls,
    urls: Array.from(urlSet),
    envDump: {
      globalsRead,
      globalsWritten,
      eventLog,
      outputLines,
    },
    error: runtimeErr,
  };
}

function formatLuaCode(raw: string): string {
  const src = raw.trim();
  if (!src) return '';
  const lines = src.split('\n');
  if (lines.length > 8 && src.length / lines.length < 180) {
    return src;
  }

  let result = '';
  let indent = 0;
  let i = 0;
  const len = src.length;
  const maxFormatLen = 400_000;
  const target = len > maxFormatLen ? src.slice(0, maxFormatLen) : src;

  const pushNewline = () => {
    result = result.replace(/[ \t]+$/, '') + '\n' + '  '.repeat(Math.max(0, indent));
  };

  while (i < target.length) {
    const ch = target[i];

    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      while (j < target.length) {
        if (target[j] === '\\') {
          j += 2;
          continue;
        }
        if (target[j] === quote) {
          j++;
          break;
        }
        j++;
      }
      result += target.slice(i, j);
      i = j;
      continue;
    }

    if (ch === '-' && target[i + 1] === '-') {
      const nl = target.indexOf('\n', i);
      if (nl === -1) {
        result += target.slice(i);
        break;
      }
      result += target.slice(i, nl);
      i = nl;
      continue;
    }

    if (ch === ';') {
      result += '; ';
      i++;
      continue;
    }

    if (/[a-zA-Z_]/.test(ch) && (i === 0 || !/[a-zA-Z0-9_]/.test(target[i - 1]))) {
      let j = i + 1;
      while (j < target.length && /[a-zA-Z0-9_]/.test(target[j])) j++;
      const word = target.slice(i, j);

      if (word === 'end' || word === 'until' || word === 'elseif' || word === 'else') {
        indent = Math.max(0, indent - 1);
        pushNewline();
        result += word;
        if (word === 'else') {
          indent++;
          pushNewline();
        }
        i = j;
        continue;
      }

      result += word;
      if (word === 'then' || word === 'do') {
        indent++;
        pushNewline();
      }
      i = j;
      continue;
    }

    result += ch;
    i++;
  }

  return result.trim();
}

function transformSourceWithAst(
  code: string,
  ast: any,
  prometheus: PrometheusExtraction,
  luaObfuscator?: LuaObfuscatorExtraction,
  moonVeil?: MoonVeilExtraction
): { transformedCode: string; foldedExpressions: number; inlinedLookups: number } {
  // First attempt true CFG un-flattening + register lifting for Prometheus/WeAreDevs VMs
  if (prometheus.detected && prometheus.mainVmFnRange) {
    const lifted = liftPrometheusCfg({
      code,
      ast,
      lookupFnName: prometheus.lookupFnName,
      lookupMap: prometheus.lookupMap,
      poolTableName: prometheus.poolTableName,
      innerBodyRange: prometheus.innerBodyRange,
      mainVmFnRange: prometheus.mainVmFnRange,
      envParamName: prometheus.envParamName,
    });
    if (lifted) {
      return {
        transformedCode: lifted.liftedCode,
        foldedExpressions: lifted.foldedExpressions,
        inlinedLookups: lifted.inlinedLookups,
      };
    }
  }

  const stats = { foldedExpressions: 0, inlinedLookups: 0 };
  const replacements: Array<{ start: number; end: number; text: string }> = [];

  let targetRange: [number, number] = [0, code.length];
  let targetNode: any = ast;

  if (prometheus.detected && prometheus.mainVmFnRange) {
    targetRange = prometheus.mainVmFnRange;
    const innerCall =
      ast.body[0].arguments[0].base.body[ast.body[0].arguments[0].base.body.length - 1]
        .arguments[0];
    const innerFn = innerCall.base;
    const assignStmt = innerFn.body.find((s: any) => s.type === 'AssignmentStatement');
    targetNode = assignStmt.init.find(
      (n: any) =>
        n?.type === 'FunctionDeclaration' &&
        n.range?.[0] === targetRange[0] &&
        n.range?.[1] === targetRange[1]
    );
  } else if (prometheus.detected && prometheus.innerBodyRange) {
    targetRange = prometheus.innerBodyRange;
    targetNode =
      ast.body[0].arguments[0].base.body[ast.body[0].arguments[0].base.body.length - 1];
  }

  function visit(node: any) {
    if (!node || typeof node !== 'object') return;

    if (
      luaObfuscator?.detected &&
      luaObfuscator.xorFnName &&
      node.type === 'CallExpression' &&
      node.base?.type === 'Identifier' &&
      node.base.name === luaObfuscator.xorFnName &&
      node.range
    ) {
      const key = `${node.range[0]}:${node.range[1]}`;
      const decoded = luaObfuscator.decodedCallMap.get(key);
      if (decoded !== undefined) {
        stats.inlinedLookups++;
        replacements.push({
          start: node.range[0],
          end: node.range[1],
          text: formatLuaLiteral(decoded),
        });
        return;
      }
    }

    if (
      moonVeil?.detected &&
      moonVeil.xorFnName &&
      node.type === 'CallExpression' &&
      node.base?.type === 'Identifier' &&
      node.base.name === moonVeil.xorFnName &&
      node.range
    ) {
      const key = `${node.range[0]}:${node.range[1]}`;
      const decoded = moonVeil.decodedCallMap.get(key);
      if (decoded !== undefined) {
        stats.inlinedLookups++;
        replacements.push({
          start: node.range[0],
          end: node.range[1],
          text: formatLuaLiteral(decoded),
        });
        return;
      }
    }

    if (
      prometheus.lookupFnName &&
      node.type === 'CallExpression' &&
      node.base?.type === 'Identifier' &&
      node.base.name === prometheus.lookupFnName &&
      node.arguments?.length === 1 &&
      node.range
    ) {
      const idx = foldNumericAst(node.arguments[0], stats);
      if (idx !== null && prometheus.lookupMap.has(idx)) {
        const val = prometheus.lookupMap.get(idx)!;
        stats.inlinedLookups++;
        replacements.push({
          start: node.range[0],
          end: node.range[1],
          text: formatLuaLiteral(val),
        });
        return;
      }
    }

    if ((node.type === 'BinaryExpression' || node.type === 'UnaryExpression') && node.range) {
      const folded = foldNumericAst(node, stats);
      if (folded !== null) {
        replacements.push({
          start: node.range[0],
          end: node.range[1],
          text: String(folded),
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

    for (const key of Object.keys(node)) {
      if (key === 'range' || key === 'loc') continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) visit(item);
      } else if (child && typeof child === 'object' && child.type) {
        visit(child);
      }
    }
  }

  if (targetNode) {
    visit(targetNode);
  }

  replacements.sort((a, b) => b.start - a.start);
  const [baseOffset, sliceEnd] = targetRange;

  let out = code.slice(baseOffset, sliceEnd);
  let lastAppliedStart = Infinity;
  for (const r of replacements) {
    const relStart = r.start - baseOffset;
    const relEnd = r.end - baseOffset;
    if (relStart < 0 || relEnd > out.length || relEnd > lastAppliedStart) continue;
    out = out.slice(0, relStart) + r.text + out.slice(relEnd);
    lastAppliedStart = relStart;
  }

  return {
    transformedCode: formatLuaCode(out),
    foldedExpressions: stats.foldedExpressions,
    inlinedLookups: stats.inlinedLookups,
  };
}

function buildSecurityIndicators(
  urls: string[],
  constants: ConstantPoolEntry[],
  decryptedStrings: string[],
  calls: string[]
): SecurityIndicator[] {
  const indicators: SecurityIndicator[] = [];
  const allText = [...urls, ...constants.map((c) => c.value), ...decryptedStrings, ...calls];

  for (const url of urls) {
    if (/discord(app)?\.com\/api\/webhooks/i.test(url)) {
      indicators.push({
        severity: 'high',
        category: 'Discord Webhook Exfiltration',
        detail: url,
      });
    } else {
      indicators.push({
        severity: 'medium',
        category: 'External Network Endpoint',
        detail: url,
      });
    }
  }

  if (allText.some((t) => /loadstring|HttpGet|HttpPost/i.test(t))) {
    indicators.push({
      severity: 'medium',
      category: 'Dynamic Remote Code Loader',
      detail: 'Uses loadstring / HttpGet to fetch and execute external Lua code',
    });
  }

  if (allText.some((t) => /\b(setclipboard|toclipboard)\b/i.test(t))) {
    indicators.push({
      severity: 'info',
      category: 'Clipboard Access',
      detail: 'Reads or writes user clipboard via setclipboard',
    });
  }

  if (allText.some((t) => /\bShutdown\b/.test(t))) {
    indicators.push({
      severity: 'info',
      category: 'Client Shutdown / Kick Call',
      detail: 'References game:Shutdown() or anti-tamper termination',
    });
  }

  return indicators;
}

function buildCleanDeobfuscatedSource(
  sandbox: SandboxResult,
  astTransformedCode: string
): string {
  // Prefer recovered Lua API/statement reconstruction whenever any statements were captured
  if (sandbox.calls.length > 0) {
    const cleanLines: string[] = [];
    for (let i = 0; i < sandbox.calls.length; i++) {
      const line = sandbox.calls[i];
      if (isPsuWatermarkString(line) || /Protected_by_MoonSec|discord\.gg\/gQEH2uZxUk/i.test(line)) {
        continue;
      }
      const nextLine = sandbox.calls[i + 1];
      if (
        /^game:HttpGet\(/.test(line) &&
        nextLine &&
        /^local LoadedLib = loadstring\(["']game:HttpGet\(\)["']\)/.test(nextLine)
      ) {
        cleanLines.push(`local LoadedLib = loadstring(${line})()`);
        i++;
        continue;
      }
      cleanLines.push(line);
    }
    if (cleanLines.length > 0) {
      return cleanLines.join('\n');
    }
  }

  return astTransformedCode;
}

export function deobfuscateLua(
  rawCode: string,
  options?: { obfuscatorHint?: ObfuscatorHint }
): DeobfuscateResult {
  const startMs = Date.now();
  const inputBytes = Buffer.byteLength(rawCode || '', 'utf8');
  const hint: ObfuscatorHint = options?.obfuscatorHint || 'auto';

  if (!rawCode || !rawCode.trim()) {
    return {
      success: false,
      error: 'Input Lua code is empty.',
      obfuscator: 'Plain Lua',
      layers: [],
      durationMs: Date.now() - startMs,
      inputBytes: 0,
      outputBytes: 0,
      deobfuscatedCode: '',
      reconstructedTraceCode: '',
      constants: [],
      decryptedRuntimeStrings: [],
      apiCalls: [],
      urls: [],
      securityIndicators: [],
      stats: {
        poolCount: 0,
        readablePoolCount: 0,
        runtimeDecryptedCount: 0,
        foldedExpressions: 0,
        inlinedLookups: 0,
        sandboxCalls: 0,
      },
    };
  }

  if (inputBytes > MAX_INPUT_BYTES) {
    return {
      success: false,
      error: `Input exceeds ${(MAX_INPUT_BYTES / 1024 / 1024).toFixed(1)} MB safety limit.`,
      obfuscator: 'Plain Lua',
      layers: [],
      durationMs: Date.now() - startMs,
      inputBytes,
      outputBytes: 0,
      deobfuscatedCode: '',
      reconstructedTraceCode: '',
      constants: [],
      decryptedRuntimeStrings: [],
      apiCalls: [],
      urls: [],
      securityIndicators: [],
      stats: {
        poolCount: 0,
        readablePoolCount: 0,
        runtimeDecryptedCount: 0,
        foldedExpressions: 0,
        inlinedLookups: 0,
        sandboxCalls: 0,
      },
    };
  }

  const earlyPsu =
    hint === 'PSU-4.5' ||
    hint === 'PSU-5.0' ||
    hint === 'auto'
      ? extractPsu(rawCode, hint)
      : {
          detected: false,
          version: null as '4.5' | '5.0' | null,
          isDecoyMalformed: false,
          sandboxCode: rawCode,
          poolEntries: [],
          decodedBytes: null as Uint8Array | null,
          hasAntiTamper: false,
        };

  let workingCode = rawCode;
  let usedLuauDesugar = false;
  let ast: any = null;
  if (!earlyPsu.isDecoyMalformed && inputBytes <= MAX_AST_BYTES) {
    try {
      ast = luaparse.parse(workingCode, { luaVersion: '5.1', ranges: true });
    } catch {
      try {
        ast = luaparse.parse(workingCode, { luaVersion: '5.3', ranges: true });
      } catch (e2: any) {
        const desugared = preprocessLuau(rawCode, false);
        if (desugared.changed) {
          try {
            ast = luaparse.parse(desugared.code, { luaVersion: '5.3', ranges: true });
            workingCode = desugared.code;
            usedLuauDesugar = true;
          } catch (e3: any) {
            return {
              success: false,
              error: `Lua parse error: ${e3?.message || e2?.message || 'Invalid Lua syntax'}`,
              obfuscator: 'Plain Lua',
              layers: [],
              durationMs: Date.now() - startMs,
              inputBytes,
              outputBytes: 0,
              deobfuscatedCode: '',
              reconstructedTraceCode: '',
              constants: [],
              decryptedRuntimeStrings: [],
              apiCalls: [],
              urls: [],
              securityIndicators: [],
              stats: {
                poolCount: 0,
                readablePoolCount: 0,
                runtimeDecryptedCount: 0,
                foldedExpressions: 0,
                inlinedLookups: 0,
                sandboxCalls: 0,
              },
            };
          }
        } else {
          return {
            success: false,
            error: `Lua parse error: ${e2?.message || 'Invalid Lua syntax'}`,
            obfuscator: 'Plain Lua',
            layers: [],
            durationMs: Date.now() - startMs,
            inputBytes,
            outputBytes: 0,
            deobfuscatedCode: '',
            reconstructedTraceCode: '',
            constants: [],
            decryptedRuntimeStrings: [],
            apiCalls: [],
            urls: [],
            securityIndicators: [],
            stats: {
              poolCount: 0,
              readablePoolCount: 0,
              runtimeDecryptedCount: 0,
              foldedExpressions: 0,
              inlinedLookups: 0,
              sandboxCalls: 0,
            },
          };
        }
      }
    }
  } else if (!earlyPsu.isDecoyMalformed) {
    const desugared = preprocessLuau(rawCode, false);
    if (desugared.changed) {
      workingCode = desugared.code;
      usedLuauDesugar = true;
    }
  }

  const tryProm =
    !earlyPsu.detected &&
    (hint === 'auto' || hint === 'WeAreDevs' || hint === 'Prometheus');
  const prometheus: PrometheusExtraction = tryProm
    ? ast
      ? extractPrometheusOuter(workingCode, ast)
      : {
          detected:
            workingCode.includes('wearedevs.net/obfuscator') ||
            /return\s*\(\s*function\s*\(\s*\.\.\.\s*\)/.test(workingCode.slice(0, 400)),
          isWeAreDevs:
            hint === 'WeAreDevs' || workingCode.includes('wearedevs.net/obfuscator'),
          lookupFnName: null,
          poolTableName: null,
          poolEntries: [],
          lookupMap: new Map(),
          lookupOffset: null,
          innerBodyRange: null,
          mainVmFnRange: null,
          mainVmParamNames: [],
          envParamName: null,
          hasAntiTamper: false,
          hasEncryptStrings: false,
          hasControlFlowFlattening: true,
        }
    : {
        detected: false,
        isWeAreDevs: false,
        lookupFnName: null,
        poolTableName: null,
        poolEntries: [],
        lookupMap: new Map(),
        lookupOffset: null,
        innerBodyRange: null,
        mainVmFnRange: null,
        mainVmParamNames: [],
        envParamName: null,
        hasAntiTamper: false,
        hasEncryptStrings: false,
        hasControlFlowFlattening: false,
      };

  const tryLuaObf =
    hint === 'LuaObfuscator' || (hint === 'auto' && !prometheus.detected);
  const luaObfuscator = tryLuaObf
    ? extractLuaObfuscator(workingCode, ast)
    : {
        detected: false,
        isChaoticEvil: false,
        xorFnName: null,
        poolEntries: [],
        decodedCallMap: new Map<string, string>(),
      };

  const tryMoonVeil =
    hint === 'MoonVeil-1.4.5' ||
    hint === 'MoonVeil-2.0.26' ||
    (hint === 'auto' && !prometheus.detected && !luaObfuscator.detected);
  const rawMoonVeil = tryMoonVeil
    ? extractMoonVeil(workingCode, ast)
    : {
        detected: false,
        version: null as 'v1.4.5' | '2.0.26' | null,
        isLightXor: false,
        xorFnName: null,
        b64FnName: null,
        poolEntries: [],
        decodedCallMap: new Map<string, string>(),
        hasCff: false,
        hasBinaryLiterals: false,
      };
  const moonVeil =
    rawMoonVeil.detected && (hint === 'MoonVeil-1.4.5' || hint === 'MoonVeil-2.0.26')
      ? {
          ...rawMoonVeil,
          version: (hint === 'MoonVeil-2.0.26' ? '2.0.26' : 'v1.4.5') as 'v1.4.5' | '2.0.26',
        }
      : rawMoonVeil;

  const tryMoonSec =
    hint === 'MoonSec-V2' ||
    hint === 'MoonSec-V3' ||
    (hint === 'auto' && !prometheus.detected && !luaObfuscator.detected && !moonVeil.detected);
  const moonSec = tryMoonSec
    ? extractMoonSec(workingCode, hint)
    : {
        detected: false,
        version: null as 'V2' | 'V3' | null,
        sandboxCode: workingCode,
        poolEntries: [],
        hasAntiTamper: false,
        hasCff: false,
      };

  const tryPsu =
    hint === 'PSU-4.5' ||
    hint === 'PSU-5.0' ||
    (hint === 'auto' &&
      !prometheus.detected &&
      !luaObfuscator.detected &&
      !moonVeil.detected &&
      !moonSec.detected);
  const psu: PsuExtraction = tryPsu
    ? earlyPsu
    : {
        detected: false,
        version: null,
        isDecoyMalformed: false,
        sandboxCode: workingCode,
        poolEntries: [],
        decodedBytes: null,
        hasAntiTamper: false,
      };

  const tryIb2 =
    hint === 'IronBrew2' ||
    (hint === 'auto' &&
      !prometheus.detected &&
      !luaObfuscator.detected &&
      !moonVeil.detected &&
      !moonSec.detected &&
      !psu.detected);
  const ironbrew = tryIb2
    ? extractIronBrew2(workingCode)
    : { detected: false, sandboxCode: workingCode, decodedBytes: null, poolEntries: [] };

  const forceLuauPrep =
    moonVeil.detected ||
    usedLuauDesugar ||
    hint === 'MoonVeil-1.4.5' ||
    hint === 'MoonVeil-2.0.26';
  const sandboxSource = psu.detected
    ? psu.sandboxCode
    : moonSec.detected
    ? moonSec.sandboxCode
    : forceLuauPrep
    ? preprocessLuau(
        moonVeil.detected || hint === 'MoonVeil-1.4.5' || hint === 'MoonVeil-2.0.26'
          ? rawCode
          : ironbrew.sandboxCode,
        true
      ).code
    : ironbrew.sandboxCode;

  const sandbox: SandboxResult = psu.isDecoyMalformed
    ? {
        decryptedStrings: [],
        calls: [],
        urls: [],
        envDump: {
          globalsRead: [],
          globalsWritten: [],
          eventLog: ['[PSU 5.0A] Malformed 1 MB anti-decompiler decoy shell detected; skipped unsafe VM execution.'],
          outputLines: [
            '-- PSU v5.0A Decoy Shell: 1 MB malformed anti-decompiler header stripped.',
            '-- Constant character table & VM tail metadata recovered statically.',
          ],
        },
      }
    : runSandboxedExtraction(sandboxSource, ironbrew.decodedBytes, {
        disableStringDump: moonSec.detected && moonSec.version === 'V3',
      });

  const astTransform = ast
    ? transformSourceWithAst(workingCode, ast, prometheus, luaObfuscator, moonVeil)
    : {
        transformedCode:
          psu.isDecoyMalformed && psu.reconstructedNote
            ? psu.reconstructedNote
            : formatLuaCode(workingCode.slice(0, 120_000)),
        foldedExpressions: 0,
        inlinedLookups: 0,
      };

  const layers: string[] = [];
  let obfuscator: ObfuscatorFamily = 'Plain Lua';

  if (prometheus.detected) {
    layers.push('Custom Base64 String Pool');
    layers.push('Array Slice Reversal');
    if (astTransform.foldedExpressions > 0) layers.push('Numbers-to-Expressions');
    if (prometheus.hasEncryptStrings) layers.push('EncryptStrings (Binary XOR/PRNG)');
    if (prometheus.hasControlFlowFlattening) layers.push('Control-Flow Flattening');
    if (prometheus.hasAntiTamper) layers.push('Anti-Tamper Check');
    layers.push('Proxy Locals & Environment Wrapping');

    if (hint === 'WeAreDevs' || prometheus.isWeAreDevs) {
      obfuscator = 'WeAreDevs v1.0.0 (Prometheus)';
    } else if (prometheus.hasAntiTamper && prometheus.hasEncryptStrings) {
      obfuscator = 'Prometheus (Strong / Anti-Tamper)';
    } else if (prometheus.hasControlFlowFlattening || prometheus.hasEncryptStrings) {
      obfuscator = 'Prometheus (Medium)';
    } else if (prometheus.poolEntries.length <= 20 && !prometheus.hasControlFlowFlattening) {
      obfuscator = 'Prometheus (Weak)';
    } else {
      obfuscator = 'Prometheus (Custom / Unknown)';
    }
  } else if (luaObfuscator.detected) {
    if (luaObfuscator.isChaoticEvil) {
      obfuscator = 'LuaObfuscator (ChaoticEvil)';
      if (luaObfuscator.xorFnName) layers.push('Repeating-Key XOR String Preamble');
      layers.push('LOL! RLE Bytecode Stream');
      layers.push('Custom Lua 5.1 Register VM');
      layers.push('Environment & Upvalue Wrapping');
      if (astTransform.foldedExpressions > 0) layers.push('Numbers-to-Expressions');
    } else {
      obfuscator = 'LuaObfuscator (ChaoticGood)';
      if (luaObfuscator.xorFnName) layers.push('Inline Repeating-Key XOR Strings');
      if (astTransform.foldedExpressions > 0) layers.push('Numbers-to-Expressions');
      if (/while\s+true\s+do\s+if\s*\(/.test(workingCode)) {
        layers.push('Control-Flow Flattening');
      }
      if (usedLuauDesugar) layers.push('Luau Compound Assignment');
    }
  } else if (moonVeil.detected) {
    if (moonVeil.version === '2.0.26') {
      obfuscator = 'MoonVeil (2.0.26)';
      if (moonVeil.hasBinaryLiterals || workingCode.includes('4294967295')) {
        layers.push('Luau Binary Literals & Bitwise MBA');
      }
      if (moonVeil.hasCff) layers.push('Control-Flow Flattening (State Machine)');
      layers.push('Ascii85 / Custom Luau VM');
      if (astTransform.foldedExpressions > 0) layers.push('Constant Arithmetic Folding');
    } else {
      obfuscator = 'MoonVeil (v1.4.5)';
      if (moonVeil.isLightXor) {
        layers.push('Base64 + Zero-Based XOR Strings');
      } else {
        layers.push('Custom Base64 & Bit32 String Encryption');
        if (moonVeil.hasCff) layers.push('Control-Flow Flattening & Luau Idioms');
        layers.push('MoonVeil Luau Bytecode VM');
      }
      if (astTransform.foldedExpressions > 0) layers.push('Constant Arithmetic Folding');
    }
  } else if (moonSec.detected) {
    if (moonSec.version === 'V3') {
      obfuscator = 'MoonSec (V3)';
      layers.push('Control-Flow Flattened Dispatcher');
      layers.push('Custom Nibble Bytecode Stream');
      layers.push('MoonSec V3 Virtual Machine');
      layers.push('string.dump Anti-Dump Protection');
      if (astTransform.foldedExpressions > 0) layers.push('Constant Arithmetic Folding');
    } else {
      obfuscator = 'MoonSec (V2)';
      layers.push('_msec VM Dispatch & Custom Opcode Map');
      layers.push('Hex/Expression Constant Decoding');
      if (moonSec.hasAntiTamper) layers.push('Anti-Tamper & Environment Checks');
      if (usedLuauDesugar) layers.push('Luau Compound Assignment');
      if (astTransform.foldedExpressions > 0) layers.push('Constant Arithmetic Folding');
    }
  } else if (psu.detected) {
    if (psu.version === '5.0') {
      obfuscator = 'PSU (5.0)';
      if (psu.isDecoyMalformed) {
        layers.push('Anti-Decompiler Decoy Preamble (1 MB)');
        layers.push('PSU v5.0A Register VM Tail');
        layers.push('Constant Table & Character Map');
      } else {
        layers.push('PSU| LZW Base36 Bytecode Stream');
        layers.push('XOR Rolling-Key String Encryption');
        layers.push('Custom PSU v5.0A Register VM');
      }
      if (psu.hasAntiTamper) layers.push('Tamper & Line-Check Guard');
      if (astTransform.foldedExpressions > 0) layers.push('Constant Arithmetic Folding');
    } else {
      obfuscator = 'PSU (4.5)';
      layers.push('PSU| LZW Base36 Bytecode Stream');
      layers.push('XOR Rolling-Key String Encryption');
      layers.push('PSU 4.5.A Custom Register VM');
      if (psu.hasAntiTamper) layers.push('Line-Delta & Tamper Protection');
      if (astTransform.foldedExpressions > 0) layers.push('Constant Arithmetic Folding');
    }
  } else if (ironbrew.detected) {
    obfuscator = 'IronBrew2 (Lua VM)';
    layers.push('LZW Base36 Bytecode Stream');
    layers.push('XOR-Encrypted Chunk Deserializer');
    layers.push('Custom Lua 5.1 Register VM');
    layers.push('Environment Upvalue Wrapping');
    if (astTransform.foldedExpressions > 0) layers.push('Constant Arithmetic Folding');
  } else if (/\\(\d{3}|x[0-9a-fA-F]{2})/.test(workingCode) || workingCode.split('\n').length <= 3) {
    obfuscator = 'Minified / Escaped Lua';
    if (astTransform.foldedExpressions > 0) layers.push('Constant Arithmetic Folding');
    layers.push('String Escape Decoding');
  }

  if (hint !== 'auto') {
    layers.unshift(`Target Mode: ${hint}`);
  }

  let allConstants: ConstantPoolEntry[] =
    luaObfuscator.poolEntries.length > 0 && prometheus.poolEntries.length === 0
      ? luaObfuscator.poolEntries
      : moonVeil.poolEntries.length > 0 && prometheus.poolEntries.length === 0
      ? moonVeil.poolEntries
      : moonSec.poolEntries.length > 0 && prometheus.poolEntries.length === 0
      ? moonSec.poolEntries
      : psu.poolEntries.length > 0 && prometheus.poolEntries.length === 0
      ? psu.poolEntries
      : ironbrew.poolEntries.length > 0 && prometheus.poolEntries.length === 0
      ? ironbrew.poolEntries
      : [
          ...prometheus.poolEntries,
          ...luaObfuscator.poolEntries,
          ...moonVeil.poolEntries,
          ...moonSec.poolEntries,
          ...psu.poolEntries,
          ...ironbrew.poolEntries,
        ];

  if (
    (moonVeil.detected || moonSec.detected || psu.detected) &&
    allConstants.length === 0 &&
    sandbox.decryptedStrings.length > 0
  ) {
    const seen = new Set<string>();
    let mvIdx = 1;
    allConstants = sandbox.decryptedStrings
      .filter((s) => {
        if (seen.has(s) || isPrometheusNoiseIdentifier(s) || isPsuWatermarkString(s)) return false;
        seen.add(s);
        return true;
      })
      .map((s) => classifyConstant(mvIdx++, s, false));
  }

  const readableConstants = allConstants.filter(
    (c) => c.kind !== 'encrypted_binary' && !isPrometheusNoiseIdentifier(c.value)
  );

  const urlSet = new Set<string>(
    sandbox.urls.filter((u) => !isPsuWatermarkString(u))
  );
  for (const c of allConstants) {
    if (c.kind === 'url' && !isPsuWatermarkString(c.value)) urlSet.add(c.value);
    const m = c.value.match(/https?:\/\/[^\s"'`<>)]+/gi);
    if (m) m.filter((u) => !isPsuWatermarkString(u)).forEach((u) => urlSet.add(u));
  }
  const urls = Array.from(urlSet);

  const decryptedRuntimeStrings = sandbox.decryptedStrings.filter(
    (s) => !isPrometheusNoiseIdentifier(s) && !isPsuWatermarkString(s)
  );

  const filteredApiCalls = sandbox.calls.filter(
    (c) => !isPsuWatermarkString(c) && !/Protected_by_MoonSec|discord\.gg\/gQEH2uZxUk/i.test(c)
  );

  const securityIndicators = buildSecurityIndicators(
    urls,
    allConstants,
    decryptedRuntimeStrings,
    filteredApiCalls
  );

  const deobfuscatedCode =
    psu.isDecoyMalformed && psu.reconstructedNote
      ? psu.reconstructedNote
      : buildCleanDeobfuscatedSource(sandbox, astTransform.transformedCode);

  return {
    success: true,
    obfuscator,
    selectedObfuscator: hint,
    layers,
    durationMs: Date.now() - startMs,
    inputBytes,
    outputBytes: Buffer.byteLength(deobfuscatedCode, 'utf8'),
    deobfuscatedCode,
    reconstructedTraceCode: astTransform.transformedCode,
    constants: allConstants,
    decryptedRuntimeStrings,
    apiCalls: filteredApiCalls,
    urls,
    securityIndicators,
    envDump: sandbox.envDump,
    stats: {
      poolCount: allConstants.length,
      readablePoolCount: readableConstants.length,
      runtimeDecryptedCount: decryptedRuntimeStrings.length,
      foldedExpressions: astTransform.foldedExpressions,
      inlinedLookups: astTransform.inlinedLookups,
      sandboxCalls: filteredApiCalls.length,
      sandboxError: sandbox.error,
    },
  };
}
