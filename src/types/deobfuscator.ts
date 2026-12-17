export type ObfuscatorFamily =
  | 'WeAreDevs v1.0.0 (Prometheus)'
  | 'Prometheus (Weak)'
  | 'Prometheus (Medium)'
  | 'Prometheus (Strong / Anti-Tamper)'
  | 'Prometheus (Custom / Unknown)'
  | 'IronBrew2 (Lua VM)'
  | 'LuaObfuscator (ChaoticGood)'
  | 'LuaObfuscator (ChaoticEvil)'
  | 'MoonVeil (v1.4.5)'
  | 'MoonVeil (2.0.26)'
  | 'MoonSec (V2)'
  | 'MoonSec (V3)'
  | 'PSU (4.5)'
  | 'PSU (5.0)'
  | 'Minified / Escaped Lua'
  | 'Plain Lua';

export interface SecurityIndicator {
  severity: 'high' | 'medium' | 'info';
  category: string;
  detail: string;
}

export interface ConstantPoolEntry {
  index: number;
  value: string;
  kind: 'string' | 'url' | 'api' | 'encrypted_binary' | 'identifier';
}

export type ObfuscatorHint =
  | 'auto'
  | 'WeAreDevs'
  | 'Prometheus'
  | 'MoonVeil-1.4.5'
  | 'MoonVeil-2.0.26'
  | 'MoonSec-V2'
  | 'MoonSec-V3'
  | 'PSU-4.5'
  | 'PSU-5.0'
  | 'IronBrew2'
  | 'LuaObfuscator';

export interface EnvDumpGlobalRead {
  name: string;
  kind: string;
  count: number;
}

export interface EnvDumpGlobalWrite {
  name: string;
  value: string;
}

export interface EnvDumpResult {
  globalsRead: EnvDumpGlobalRead[];
  globalsWritten: EnvDumpGlobalWrite[];
  eventLog: string[];
  outputLines: string[];
}

export interface DeobfuscateResult {
  success: boolean;
  error?: string;
  obfuscator: ObfuscatorFamily;
  selectedObfuscator?: ObfuscatorHint;
  layers: string[];
  durationMs: number;
  inputBytes: number;
  outputBytes: number;
  deobfuscatedCode: string;
  reconstructedTraceCode: string;
  constants: ConstantPoolEntry[];
  decryptedRuntimeStrings: string[];
  apiCalls: string[];
  urls: string[];
  securityIndicators: SecurityIndicator[];
  envDump?: EnvDumpResult;
  stats: {
    poolCount: number;
    readablePoolCount: number;
    runtimeDecryptedCount: number;
    foldedExpressions: number;
    inlinedLookups: number;
    sandboxCalls: number;
    sandboxError?: string;
  };
}

export interface SampleFolder {
  name:
    | 'WeAreDevs'
    | 'Weak'
    | 'Medium'
    | 'Strong'
    | 'unknown'
    | 'IronBrew2'
    | 'ChaoticGood'
    | 'ChaoticEvil'
    | 'MoonVeil-1.4.5'
    | 'MoonVeil-2.0.26'
    | 'MoonSec-V2'
    | 'MoonSec-V3'
    | 'PSU-4.5'
    | 'PSU-5.0';
  description: string;
  count: number;
}

export interface SampleFileItem {
  name: string;
  path: string;
  size: number;
  folder: string;
  downloadUrl: string;
  htmlUrl: string;
}

export type BotCommandName =
  | 'deobf'
  | 'l'
  | 'detect'
  | 'get'
  | 'supported'
  | 'deobfuscate'
  | 'analyze'
  | 'strings'
  | 'identify'
  | 'sample'
  | 'ping'
  | 'help';

export interface BotCommandConfig {
  name: BotCommandName;
  description: string;
  usage: string;
  slashSyntax: string;
  prefixSyntax: string;
  enabled: boolean;
  executions: number;
}

export interface BotLogEntry {
  id: string;
  timestamp: string;
  level: 'info' | 'success' | 'warn' | 'error' | 'command';
  source: 'gateway' | 'slash' | 'prefix' | 'console' | 'system';
  message: string;
  detail?: string;
  userTag?: string;
  guildName?: string;
  command?: string;
  durationMs?: number;
}

export interface BotGuildInfo {
  id: string;
  name: string;
  memberCount: number;
  iconUrl: string | null;
}

export interface BotStatusSnapshot {
  status: 'disconnected' | 'connecting' | 'connected' | 'error';
  error?: string;
  hasEnvToken: boolean;
  botUser: {
    id: string;
    username: string;
    tag: string;
    avatarUrl: string | null;
  } | null;
  prefix: string;
  slashSynced: boolean;
  slashCommandCount: number;
  pingMs: number | null;
  uptimeSeconds: number;
  connectedAt: string | null;
  guilds: BotGuildInfo[];
  commands: BotCommandConfig[];
  logs: BotLogEntry[];
}
