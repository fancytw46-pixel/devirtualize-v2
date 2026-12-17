import type { SampleFileItem, SampleFolder } from '../src/types/deobfuscator.ts';

const GITHUB_API_BASE = 'https://api.github.com/repos/terrorlua/obfuscator-samples/contents';
const GITHUB_RAW_BASE = 'https://raw.githubusercontent.com/terrorlua/obfuscator-samples/main';

export const ALLOWED_FOLDERS = new Set([
  'WeAreDevs',
  'Weak',
  'Medium',
  'Strong',
  'unknown',
  'IronBrew2',
  'ChaoticGood',
  'ChaoticEvil',
  'MoonVeil-1.4.5',
  'MoonVeil-2.0.26',
  'MoonSec-V2',
  'MoonSec-V3',
  'PSU-4.5',
  'PSU-5.0',
]);

export const FOLDER_METADATA: SampleFolder[] = [
  {
    name: 'WeAreDevs',
    description: 'WeAreDevs v1.0.0 Lua obfuscator samples (Prometheus engine + EncryptStrings + Anti-Tamper)',
    count: 1000,
  },
  {
    name: 'Weak',
    description: 'Prometheus Weak preset (String pool, slice shuffling, custom Base64)',
    count: 1000,
  },
  {
    name: 'Medium',
    description: 'Prometheus Medium preset (NumbersToExpressions, Control-Flow Flattening, EncryptStrings)',
    count: 1000,
  },
  {
    name: 'Strong',
    description: 'Prometheus Strong preset (Full VM wrapping, Anti-Tamper, deep CFG flattening)',
    count: 1000,
  },
  {
    name: 'unknown',
    description: 'Real-world Prometheus samples with mixed / custom obfuscation configurations',
    count: 1000,
  },
  {
    name: 'IronBrew2',
    description: 'IronBrew2 Lua 5.1 VM obfuscator samples (LZW Base36 bytecode, XOR constant pool, custom VM)',
    count: 1000,
  },
  {
    name: 'ChaoticGood',
    description: 'LuaObfuscator ChaoticGood samples (Repeating-key XOR strings, CFG flattening, expression mangling)',
    count: 1000,
  },
  {
    name: 'ChaoticEvil',
    description: 'LuaObfuscator ChaoticEvil samples (XOR string preamble + LOL! RLE bytecode VM + anti-tamper)',
    count: 42,
  },
  {
    name: 'MoonVeil-1.4.5',
    description: 'MoonVeil Obfuscator v1.4.5 samples (Luau VM + Base64/Bit32 encryption + Light XOR+Base64)',
    count: 471,
  },
  {
    name: 'MoonVeil-2.0.26',
    description: 'MoonVeil 2.0.26 samples (Luau binary literals, 32-bit MBA, CFF, Ascii85 & multi-stage VM)',
    count: 6,
  },
  {
    name: 'MoonSec-V2',
    description: 'MoonSec V2 samples (Obfuscated Lua VM with custom _msec dispatch, expression math, & anti-tamper)',
    count: 883,
  },
  {
    name: 'MoonSec-V3',
    description: 'MoonSec V3 samples (Control-flow flattened VM, nibble-encoded bytecode, & string.dump anti-dump checks)',
    count: 792,
  },
  {
    name: 'PSU-4.5',
    description: 'PSU Obfuscator 4.5.A samples (LZW Base36 bytecode, XOR ciphered string table, & line-delta tamper check)',
    count: 273,
  },
  {
    name: 'PSU-5.0',
    description: 'PSU Obfuscator v5.0A samples (1 MB decoy anti-decompiler preamble, register VM tail, & constant character map)',
    count: 1,
  },
];

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

const folderListCache = new Map<string, CacheEntry<SampleFileItem[]>>();
const rawFileCache = new Map<string, CacheEntry<string>>();

const LIST_TTL_MS = 10 * 60 * 1000;
const RAW_TTL_MS = 30 * 60 * 1000;

function getRepoDirForFolder(folder: string): string {
  if (folder === 'IronBrew2') return 'IronBrew2';
  if (folder === 'ChaoticGood' || folder === 'ChaoticEvil') return `LuaObfuscator/${folder}`;
  if (folder === 'MoonVeil-1.4.5') return 'MoonVeil/v1.4.5';
  if (folder === 'MoonVeil-2.0.26') return 'MoonVeil/2.0.26';
  if (folder === 'MoonSec-V2') return 'MoonSec/V2';
  if (folder === 'MoonSec-V3') return 'MoonSec/V3';
  if (folder === 'PSU-4.5') return 'PSU/v4.5A';
  if (folder === 'PSU-5.0') return 'PSU/v5.0A';
  return `Prometheus/${folder}`;
}

export function validateSamplePath(
  samplePath: string
): { folder: string; filename: string; canonicalPath: string } | null {
  const normalized = samplePath.trim().replace(/^\/+/, '');
  const promMatch = /^Prometheus\/(WeAreDevs|Weak|Medium|Strong|unknown)\/([A-Za-z0-9._-]+\.lua)$/.exec(
    normalized
  );
  if (promMatch) {
    if (promMatch[2].includes('..')) return null;
    return {
      folder: promMatch[1],
      filename: promMatch[2],
      canonicalPath: `Prometheus/${promMatch[1]}/${promMatch[2]}`,
    };
  }

  const ib2Match = /^IronBrew2\/([A-Za-z0-9._-]+\.lua)$/.exec(normalized);
  if (ib2Match) {
    if (ib2Match[1].includes('..')) return null;
    return {
      folder: 'IronBrew2',
      filename: ib2Match[1],
      canonicalPath: `IronBrew2/${ib2Match[1]}`,
    };
  }

  const luaObfMatch = /^LuaObfuscator\/(ChaoticGood|ChaoticEvil)\/([A-Za-z0-9._-]+\.lua)$/.exec(
    normalized
  );
  if (luaObfMatch) {
    if (luaObfMatch[2].includes('..')) return null;
    return {
      folder: luaObfMatch[1],
      filename: luaObfMatch[2],
      canonicalPath: `LuaObfuscator/${luaObfMatch[1]}/${luaObfMatch[2]}`,
    };
  }

  const moonVeilMatch = /^MoonVeil\/(v1\.4\.5|2\.0\.26)\/([A-Za-z0-9._-]+\.lua)$/.exec(
    normalized
  );
  if (moonVeilMatch) {
    if (moonVeilMatch[2].includes('..')) return null;
    const versionDir = moonVeilMatch[1];
    return {
      folder: versionDir === 'v1.4.5' ? 'MoonVeil-1.4.5' : 'MoonVeil-2.0.26',
      filename: moonVeilMatch[2],
      canonicalPath: `MoonVeil/${versionDir}/${moonVeilMatch[2]}`,
    };
  }

  const moonSecMatch = /^MoonSec\/(V2|V3)\/([A-Za-z0-9._-]+\.lua)$/.exec(normalized);
  if (moonSecMatch) {
    if (moonSecMatch[2].includes('..')) return null;
    const versionDir = moonSecMatch[1];
    return {
      folder: versionDir === 'V2' ? 'MoonSec-V2' : 'MoonSec-V3',
      filename: moonSecMatch[2],
      canonicalPath: `MoonSec/${versionDir}/${moonSecMatch[2]}`,
    };
  }

  const psuMatch = /^PSU\/(v4\.5A|v5\.0A)\/([A-Za-z0-9._-]+\.lua)$/.exec(normalized);
  if (psuMatch) {
    if (psuMatch[2].includes('..')) return null;
    const versionDir = psuMatch[1];
    return {
      folder: versionDir === 'v4.5A' ? 'PSU-4.5' : 'PSU-5.0',
      filename: psuMatch[2],
      canonicalPath: `PSU/${versionDir}/${psuMatch[2]}`,
    };
  }

  return null;
}

export function validateAllowedGitHubRawUrl(urlStr: string): string | null {
  try {
    const u = new URL(urlStr.trim());
    if (u.protocol !== 'https:') return null;
    if (u.hostname !== 'raw.githubusercontent.com' && u.hostname !== 'github.com') {
      return null;
    }
    if (u.hostname === 'github.com') {
      const m = /^\/terrorlua\/obfuscator-samples\/blob\/(.+)$/.exec(u.pathname);
      if (!m) return null;
      const samplePath = m[1].replace(/^main\//, '');
      const valid = validateSamplePath(samplePath);
      if (!valid) return null;
      return `${GITHUB_RAW_BASE}/${valid.canonicalPath}`;
    }
    const m = /^\/terrorlua\/obfuscator-samples\/main\/(.+)$/.exec(u.pathname);
    if (!m) return null;
    const valid = validateSamplePath(m[1]);
    if (!valid) return null;
    return `${GITHUB_RAW_BASE}/${valid.canonicalPath}`;
  } catch {
    return null;
  }
}

export async function listSamplesInFolder(folder: string): Promise<{
  items: SampleFileItem[];
  cached: boolean;
  rateLimited?: boolean;
}> {
  if (!ALLOWED_FOLDERS.has(folder)) {
    throw new Error(`Unsupported sample folder: ${folder}`);
  }

  const now = Date.now();
  const cached = folderListCache.get(folder);
  if (cached && cached.expiresAt > now) {
    return { items: cached.value, cached: true };
  }

  const repoDir = getRepoDirForFolder(folder);
  const res = await fetch(`${GITHUB_API_BASE}/${repoDir}`, {
    headers: {
      'User-Agent': 'DeobfBot-Studio',
      Accept: 'application/vnd.github.v3+json',
    },
  });

  if (!res.ok) {
    if (cached) {
      return { items: cached.value, cached: true, rateLimited: res.status === 403 };
    }
    throw new Error(`GitHub API error (${res.status}) while listing ${repoDir}`);
  }

  const json = (await res.json()) as any[];
  const items: SampleFileItem[] = json
    .filter((entry) => entry.type === 'file' && typeof entry.name === 'string' && entry.name.endsWith('.lua'))
    .map((entry) => ({
      name: entry.name,
      path: entry.path,
      size: Number(entry.size || 0),
      folder,
      downloadUrl: `${GITHUB_RAW_BASE}/${entry.path}`,
      htmlUrl: entry.html_url || `https://github.com/terrorlua/obfuscator-samples/blob/main/${entry.path}`,
    }));

  folderListCache.set(folder, { value: items, expiresAt: now + LIST_TTL_MS });
  return { items, cached: false };
}

export async function fetchSampleSource(samplePath: string): Promise<string> {
  const parsed = validateSamplePath(samplePath);
  if (!parsed) {
    throw new Error(
      'Invalid sample path. Must match Prometheus/..., IronBrew2/..., LuaObfuscator/..., MoonVeil/(v1.4.5|2.0.26)/..., MoonSec/(V2|V3)/..., or PSU/(v4.5A|v5.0A)/<file>.lua'
    );
  }

  const canonical = parsed.canonicalPath;
  const now = Date.now();
  const cached = rawFileCache.get(canonical);
  if (cached && cached.expiresAt > now) {
    return cached.value;
  }

  const res = await fetch(`${GITHUB_RAW_BASE}/${canonical}`, {
    headers: { 'User-Agent': 'DeobfBot-Studio' },
  });

  if (!res.ok) {
    if (cached) return cached.value;
    throw new Error(`Failed to fetch sample ${canonical} (HTTP ${res.status})`);
  }

  const text = await res.text();
  rawFileCache.set(canonical, { value: text, expiresAt: now + RAW_TTL_MS });
  return text;
}

const ALLOWED_JNKIE_HOSTS = new Set([
  'api.jnkie.com',
  'jnkie.com',
  'www.jnkie.com',
  'api.junkie-development.de',
  'junkie-development.de',
]);

function isAllowedJunkieUrl(urlObj: URL): boolean {
  return urlObj.protocol === 'https:' && ALLOWED_JNKIE_HOSTS.has(urlObj.hostname.toLowerCase());
}

export function resolveJunkieScriptUrl(rawInput: string): string | null {
  const trimmed = rawInput.trim();
  if (!trimmed) return null;

  // Support pasted Lua loadstring(game:HttpGet("https://api.jnkie.com/...")) snippets
  const urlMatch = /https?:\/\/[^\s"'`<>)]+/i.exec(trimmed);
  const candidate = urlMatch ? urlMatch[0] : trimmed;

  if (/^https?:\/\//i.test(candidate)) {
    try {
      const normalized = candidate.replace(/^http:\/\//i, 'https://');
      const u = new URL(normalized);
      if (!isAllowedJunkieUrl(u)) return null;
      return u.toString();
    } catch {
      return null;
    }
  }

  // Support bare Junkie script ID (e.g. abc123 or UUID)
  if (/^[A-Za-z0-9_-]{4,128}$/.test(trimmed)) {
    return `https://api.jnkie.com/api/v1/luascripts/public/${encodeURIComponent(trimmed)}/download`;
  }

  return null;
}

export async function fetchJunkieScript(rawInput: string): Promise<{
  url: string;
  code: string;
  bytes: number;
}> {
  const resolvedUrl = resolveJunkieScriptUrl(rawInput);
  if (!resolvedUrl) {
    throw new Error(
      'Invalid Junkie target. Provide an https://api.jnkie.com/... (or junkie-development.de) URL, loadstring, or script ID.'
    );
  }

  let currentUrl = resolvedUrl;
  let res: Response | null = null;

  for (let hop = 0; hop < 4; hop++) {
    const parsed = new URL(currentUrl);
    if (!isAllowedJunkieUrl(parsed)) {
      throw new Error('Blocked redirect to non-Junkie host.');
    }

    res = await fetch(currentUrl, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
      headers: {
        'User-Agent': 'Roblox/WinInet',
        Accept: 'text/plain, application/json, */*',
      },
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location) {
        throw new Error(`Junkie API returned redirect (${res.status}) without Location header.`);
      }
      const nextUrl = new URL(location, currentUrl);
      if (!isAllowedJunkieUrl(nextUrl)) {
        throw new Error(`Blocked Junkie redirect to disallowed host: ${nextUrl.hostname}`);
      }
      currentUrl = nextUrl.toString();
      continue;
    }
    break;
  }

  if (!res) {
    throw new Error('Failed to connect to Junkie API.');
  }

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    const snippet = errText.replace(/\s+/g, ' ').trim().slice(0, 140);
    throw new Error(
      `Junkie API error (HTTP ${res.status})${snippet ? `: ${snippet}` : ''}`
    );
  }

  const text = await res.text();
  const bytes = Buffer.byteLength(text, 'utf8');
  if (bytes > 6_000_000) {
    throw new Error('Fetched Junkie script exceeds 6.0 MB limit.');
  }
  if (!text.trim()) {
    throw new Error('Junkie API returned an empty response.');
  }
  if (/^\s*<!doctype html/i.test(text) || /^\s*<html/i.test(text)) {
    throw new Error('Junkie endpoint returned an HTML page (key verification or browser check required) instead of a Lua script.');
  }

  return {
    url: currentUrl,
    code: text,
    bytes,
  };
}
