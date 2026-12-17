import { EventEmitter } from 'node:events';
import {
  ActionRowBuilder,
  AttachmentBuilder,
  ButtonBuilder,
  ButtonStyle,
  Client,
  EmbedBuilder,
  Events,
  ModalBuilder,
  GatewayIntentBits,
  REST,
  Routes,
  SlashCommandBuilder,
  TextInputBuilder,
  TextInputStyle,
  type ButtonInteraction,
  type ChatInputCommandInteraction,
  type Message,
  type ModalSubmitInteraction,
} from 'discord.js';
import type {
  BotCommandConfig,
  BotCommandName,
  BotGuildInfo,
  BotLogEntry,
  BotStatusSnapshot,
  DeobfuscateResult,
  ObfuscatorHint,
} from '../src/types/deobfuscator.ts';
import { deobfuscateLua } from './deobfuscator.ts';
import {
  ALLOWED_FOLDERS,
  fetchJunkieScript,
  fetchSampleSource,
  listSamplesInFolder,
  resolveJunkieScriptUrl,
  validateAllowedGitHubRawUrl,
  validateSamplePath,
} from './samples.ts';

const DEFAULT_COMMANDS: BotCommandConfig[] = [
  {
    name: 'deobf',
    description: 'Deobfuscate Lua scripts with obfuscator selector & Auto-Detect buttons',
    usage: 'deobf [code | .lua attachment | sample_path | jnkie URL]',
    slashSyntax: '/deobf [code] [file] [obfuscator]',
    prefixSyntax: '.deobf [lua code / attachment / url]',
    enabled: true,
    executions: 0,
  },
  {
    name: 'l',
    description: 'Environment dump: run script in sandbox and return runtime output only',
    usage: 'l [code | .lua attachment | sample_path | jnkie URL]',
    slashSyntax: '/l [code] [file] [sample_path]',
    prefixSyntax: '.l <lua code / attachment / url>',
    enabled: true,
    executions: 0,
  },
  {
    name: 'detect',
    description: 'Detect obfuscator family and protection layers on any script',
    usage: 'detect [code | .lua attachment | sample_path | jnkie URL]',
    slashSyntax: '/detect [code] [file] [sample_path]',
    prefixSyntax: '.detect <lua code / attachment / url>',
    enabled: true,
    executions: 0,
  },
  {
    name: 'get',
    description: 'Fetch a Lua script from Junkie (api.jnkie.com / junkie-development.de) by URL or script ID',
    usage: 'get <jnkie_url | loadstring | script_id>',
    slashSyntax: '/get target:<url_or_id> [deobfuscate:false]',
    prefixSyntax: '.get <jnkie URL / loadstring / script_id>',
    enabled: true,
    executions: 0,
  },
  {
    name: 'supported',
    description: 'List all supported obfuscators and presets for deobfuscation',
    usage: 'supported',
    slashSyntax: '/supported',
    prefixSyntax: '.supported',
    enabled: true,
    executions: 0,
  },
  {
    name: 'help',
    description: 'See all connected bot commands with easy examples',
    usage: 'help',
    slashSyntax: '/help',
    prefixSyntax: '.help',
    enabled: true,
    executions: 0,
  },
  {
    name: 'deobfuscate',
    description: 'Deobfuscate WeAreDevs, Prometheus, IronBrew2, LuaObfuscator, MoonVeil, MoonSec, or PSU scripts',
    usage: 'deobfuscate [code | .lua attachment | sample_path]',
    slashSyntax: '/deobfuscate [code] [file] [sample_path]',
    prefixSyntax: '.deobfuscate <lua code / codeblock / attachment>',
    enabled: true,
    executions: 0,
  },
  {
    name: 'analyze',
    description: 'Inspect obfuscator preset, protection passes, URLs, and security indicators',
    usage: 'analyze [code | .lua attachment | sample_path]',
    slashSyntax: '/analyze [code] [file] [sample_path]',
    prefixSyntax: '.analyze <lua code / codeblock / attachment>',
    enabled: true,
    executions: 0,
  },
  {
    name: 'strings',
    description: 'Extract and dump all decoded and runtime-decrypted string constants',
    usage: 'strings [code | .lua attachment | sample_path]',
    slashSyntax: '/strings [code] [file] [sample_path]',
    prefixSyntax: '.strings [code / attachment]',
    enabled: true,
    executions: 0,
  },
  {
    name: 'identify',
    description: 'Fingerprint obfuscator family (Prometheus, IronBrew2, LuaObfuscator, MoonVeil, MoonSec, PSU)',
    usage: 'identify [code | .lua attachment]',
    slashSyntax: '/identify [code] [file]',
    prefixSyntax: '.identify <lua code / attachment>',
    enabled: true,
    executions: 0,
  },
  {
    name: 'sample',
    description: 'Load and deobfuscate a live sample from terrorlua/obfuscator-samples (incl. MoonVeil, MoonSec & PSU)',
    usage: 'sample <WeAreDevs|Weak|Medium|Strong|unknown|IronBrew2|ChaoticGood|ChaoticEvil|MoonVeil-1.4.5|MoonVeil-2.0.26|MoonSec-V2|MoonSec-V3|PSU-4.5|PSU-5.0>',
    slashSyntax: '/sample category:<preset> [deobfuscate:true]',
    prefixSyntax: '.sample <WeAreDevs|...|MoonVeil-1.4.5|MoonVeil-2.0.26|MoonSec-V2|MoonSec-V3|PSU-4.5|PSU-5.0>',
    enabled: true,
    executions: 0,
  },
  {
    name: 'ping',
    description: 'Check live Discord gateway latency, uptime, and connected command status',
    usage: 'ping',
    slashSyntax: '/ping',
    prefixSyntax: '.ping',
    enabled: true,
    executions: 0,
  },
];

function isAllowedDiscordAttachmentUrl(urlStr: string): boolean {
  try {
    const u = new URL(urlStr);
    return (
      u.protocol === 'https:' &&
      (u.hostname === 'cdn.discordapp.com' || u.hostname === 'media.discordapp.net')
    );
  } catch {
    return false;
  }
}

async function fetchDiscordAttachmentText(urlStr: string, size?: number): Promise<string> {
  if (!isAllowedDiscordAttachmentUrl(urlStr)) {
    throw new Error('Attachment URL must be hosted on Discord CDN.');
  }
  if (size && size > 6_000_000) {
    throw new Error('Attachment exceeds 6.0 MB limit.');
  }
  const res = await fetch(urlStr);
  if (!res.ok) {
    throw new Error(`Failed to download attachment (HTTP ${res.status})`);
  }
  const text = await res.text();
  if (Buffer.byteLength(text, 'utf8') > 6_000_000) {
    throw new Error('Attachment exceeds 6.0 MB limit.');
  }
  return text;
}

function extractCodeBlockOrInline(raw: string): string {
  const trimmed = raw.trim();
  const blockMatch = /```(?:lua|luau)?\s*\n?([\s\S]*?)```/i.exec(trimmed);
  if (blockMatch) {
    return blockMatch[1].trim();
  }
  return trimmed;
}

function normalizeSampleCategory(raw?: string): string {
  const val = (raw || '').trim();
  if (!val) return 'WeAreDevs';
  if (ALLOWED_FOLDERS.has(val)) return val;

  const lower = val.toLowerCase();
  if (
    lower === 'moonveil-1.4.5' ||
    lower === 'moonveil1.4.5' ||
    lower === 'moonveil/v1.4.5' ||
    lower === 'v1.4.5' ||
    lower === '1.4.5' ||
    lower === 'mv1.4.5'
  ) {
    return 'MoonVeil-1.4.5';
  }
  if (
    lower === 'moonveil-2.0.26' ||
    lower === 'moonveil2.0.26' ||
    lower === 'moonveil/2.0.26' ||
    lower === '2.0.26' ||
    lower === 'v2.0.26' ||
    lower === 'mv2.0.26'
  ) {
    return 'MoonVeil-2.0.26';
  }
  if (
    lower === 'moonsec-v2' ||
    lower === 'moonsec v2' ||
    lower === 'moonsec/v2' ||
    lower === 'moonsecv2' ||
    lower === 'msv2' ||
    lower === 'v2'
  ) {
    return 'MoonSec-V2';
  }
  if (
    lower === 'moonsec-v3' ||
    lower === 'moonsec v3' ||
    lower === 'moonsec/v3' ||
    lower === 'moonsecv3' ||
    lower === 'moonsec' ||
    lower === 'msv3' ||
    lower === 'v3'
  ) {
    return 'MoonSec-V3';
  }

  if (
    lower === 'psu-4.5' ||
    lower === 'psu 4.5' ||
    lower === 'psu4.5' ||
    lower === 'psu/v4.5a' ||
    lower === 'v4.5a' ||
    lower === '4.5' ||
    lower === '4.5a' ||
    lower === 'psu'
  ) {
    return 'PSU-4.5';
  }
  if (
    lower === 'psu-5.0' ||
    lower === 'psu 5.0' ||
    lower === 'psu5.0' ||
    lower === 'psu/v5.0a' ||
    lower === 'v5.0a' ||
    lower === '5.0' ||
    lower === '5.0a'
  ) {
    return 'PSU-5.0';
  }

  for (const folder of ALLOWED_FOLDERS) {
    if (folder.toLowerCase() === lower) return folder;
  }
  return 'WeAreDevs';
}

const OBFUSCATOR_OPTIONS: Array<{ id: ObfuscatorHint; label: string }> = [
  { id: 'auto', label: 'Auto-Detect' },
  { id: 'WeAreDevs', label: 'WeAreDevs' },
  { id: 'Prometheus', label: 'Prometheus' },
  { id: 'MoonVeil-1.4.5', label: 'MoonVeil 1.4.5' },
  { id: 'MoonVeil-2.0.26', label: 'MoonVeil 2.0.26' },
  { id: 'MoonSec-V2', label: 'MoonSec V2' },
  { id: 'MoonSec-V3', label: 'MoonSec V3' },
  { id: 'PSU-4.5', label: 'PSU 4.5' },
  { id: 'PSU-5.0', label: 'PSU 5.0' },
  { id: 'IronBrew2', label: 'IronBrew2' },
  { id: 'LuaObfuscator', label: 'LuaObfuscator' },
];

function normalizeObfuscatorHint(raw?: string | null): ObfuscatorHint {
  const val = (raw || '').trim().toLowerCase();
  if (!val || val === 'auto' || val === 'auto-detect') return 'auto';
  if (val === 'wearedevs' || val === 'wad') return 'WeAreDevs';
  if (val === 'prometheus' || val === 'prom') return 'Prometheus';
  if (val === 'moonveil-1.4.5' || val === 'moonveil 1.4.5' || val === '1.4.5') return 'MoonVeil-1.4.5';
  if (val === 'moonveil-2.0.26' || val === 'moonveil 2.0.26' || val === '2.0.26') return 'MoonVeil-2.0.26';
  if (val === 'moonsec-v2' || val === 'moonsec v2' || val === 'moonsecv2' || val === 'v2') return 'MoonSec-V2';
  if (val === 'moonsec-v3' || val === 'moonsec v3' || val === 'moonsecv3' || val === 'moonsec' || val === 'v3') return 'MoonSec-V3';
  if (val === 'psu-4.5' || val === 'psu 4.5' || val === 'psu4.5' || val === 'v4.5a' || val === '4.5' || val === 'psu') return 'PSU-4.5';
  if (val === 'psu-5.0' || val === 'psu 5.0' || val === 'psu5.0' || val === 'v5.0a' || val === '5.0') return 'PSU-5.0';
  if (val === 'ironbrew2' || val === 'ironbrew' || val === 'ib2') return 'IronBrew2';
  if (val === 'luaobfuscator') return 'LuaObfuscator';
  return 'auto';
}

function buildDeobfActionRows(
  sessionId: string | null,
  activeHint?: ObfuscatorHint
): ActionRowBuilder<ButtonBuilder>[] {
  const makeBtn = (opt: { id: ObfuscatorHint; label: string }) => {
    const isActive = activeHint !== undefined && opt.id === activeHint;
    const customId = sessionId
      ? `deobf_run:${sessionId}:${opt.id}`
      : `deobf_pick:${opt.id}`;
    return new ButtonBuilder()
      .setCustomId(customId)
      .setLabel(opt.label)
      .setStyle(
        isActive
          ? ButtonStyle.Primary
          : opt.id === 'auto'
          ? ButtonStyle.Success
          : ButtonStyle.Secondary
      );
  };

  const rows: ActionRowBuilder<ButtonBuilder>[] = [];
  for (let i = 0; i < OBFUSCATOR_OPTIONS.length; i += 5) {
    rows.push(
      new ActionRowBuilder<ButtonBuilder>().addComponents(
        OBFUSCATOR_OPTIONS.slice(i, i + 5).map(makeBtn)
      )
    );
  }
  return rows;
}

function buildSlashCommandDefinitions() {
  const obfChoices = [
    { name: 'Auto-Detect (Recommended)', value: 'auto' },
    { name: 'WeAreDevs', value: 'WeAreDevs' },
    { name: 'Prometheus', value: 'Prometheus' },
    { name: 'MoonVeil 1.4.5', value: 'MoonVeil-1.4.5' },
    { name: 'MoonVeil 2.0.26', value: 'MoonVeil-2.0.26' },
    { name: 'MoonSec V2', value: 'MoonSec-V2' },
    { name: 'MoonSec V3', value: 'MoonSec-V3' },
    { name: 'PSU 4.5', value: 'PSU-4.5' },
    { name: 'PSU 5.0', value: 'PSU-5.0' },
    { name: 'IronBrew2', value: 'IronBrew2' },
    { name: 'LuaObfuscator', value: 'LuaObfuscator' },
  ];

  return [
    new SlashCommandBuilder()
      .setName('deobf')
      .setDescription('Deobfuscate Prometheus, IronBrew2, LuaObfuscator, MoonVeil, MoonSec, or PSU scripts')
      .addAttachmentOption((opt) =>
        opt.setName('file').setDescription('Obfuscated .lua or .txt script').setRequired(false)
      )
      .addStringOption((opt) =>
        opt.setName('code').setDescription('Inline obfuscated Lua code').setRequired(false)
      )
      .addStringOption((opt) =>
        opt
          .setName('obfuscator')
          .setDescription('Select obfuscator (or Auto-Detect if unsure)')
          .setRequired(false)
          .addChoices(...obfChoices)
      )
      .addStringOption((opt) =>
        opt
          .setName('sample_path')
          .setDescription('Sample path e.g. MoonVeil/v1.4.5/... or MoonVeil/2.0.26/...')
          .setRequired(false)
      ),
    new SlashCommandBuilder()
      .setName('l')
      .setDescription('Environment Dump: run script in sandbox and return runtime output only')
      .addAttachmentOption((opt) =>
        opt.setName('file').setDescription('Obfuscated or plain .lua / .txt script').setRequired(false)
      )
      .addStringOption((opt) =>
        opt.setName('code').setDescription('Inline Lua code').setRequired(false)
      )
      .addStringOption((opt) =>
        opt
          .setName('sample_path')
          .setDescription('Sample path e.g. MoonVeil/v1.4.5/... or Prometheus/WeAreDevs/...')
          .setRequired(false)
      ),
    new SlashCommandBuilder()
      .setName('detect')
      .setDescription('Detect the obfuscator family and protection layers in a Lua script')
      .addAttachmentOption((opt) =>
        opt.setName('file').setDescription('Obfuscated .lua or .txt script').setRequired(false)
      )
      .addStringOption((opt) =>
        opt.setName('code').setDescription('Inline obfuscated Lua code').setRequired(false)
      )
      .addStringOption((opt) =>
        opt
          .setName('sample_path')
          .setDescription('Sample path e.g. MoonVeil/2.0.26/... or LuaObfuscator/ChaoticEvil/...')
          .setRequired(false)
      ),
    new SlashCommandBuilder()
      .setName('get')
      .setDescription('Fetch a Lua script from Junkie API (api.jnkie.com / junkie-development.de)')
      .addStringOption((opt) =>
        opt
          .setName('target')
          .setDescription('Junkie API URL, loadstring snippet, or script ID')
          .setRequired(true)
      )
      .addBooleanOption((opt) =>
        opt
          .setName('deobfuscate')
          .setDescription('Deobfuscate the fetched script immediately (default false)')
          .setRequired(false)
      ),
    new SlashCommandBuilder()
      .setName('supported')
      .setDescription('List all supported obfuscators and presets for deobfuscation'),
    new SlashCommandBuilder()
      .setName('deobfuscate')
      .setDescription('Deobfuscate Prometheus, IronBrew2, LuaObfuscator, MoonVeil, MoonSec, or PSU scripts')
      .addAttachmentOption((opt) =>
        opt.setName('file').setDescription('Obfuscated .lua or .txt script').setRequired(false)
      )
      .addStringOption((opt) =>
        opt.setName('code').setDescription('Inline obfuscated Lua code').setRequired(false)
      )
      .addStringOption((opt) =>
        opt
          .setName('sample_path')
          .setDescription('Path e.g. MoonVeil/v1.4.5/... or Prometheus/WeAreDevs/...')
          .setRequired(false)
      ),
    new SlashCommandBuilder()
      .setName('analyze')
      .setDescription('Inspect obfuscator layers, URLs, and security indicators')
      .addAttachmentOption((opt) =>
        opt.setName('file').setDescription('Obfuscated .lua or .txt script').setRequired(false)
      )
      .addStringOption((opt) =>
        opt.setName('code').setDescription('Inline obfuscated Lua code').setRequired(false)
      )
      .addStringOption((opt) =>
        opt
          .setName('sample_path')
          .setDescription('Path e.g. MoonVeil/2.0.26/... or IronBrew2/...')
          .setRequired(false)
      ),
    new SlashCommandBuilder()
      .setName('strings')
      .setDescription('Extract all decoded and decrypted strings from a script')
      .addAttachmentOption((opt) =>
        opt.setName('file').setDescription('Obfuscated .lua or .txt script').setRequired(false)
      )
      .addStringOption((opt) =>
        opt.setName('code').setDescription('Inline obfuscated Lua code').setRequired(false)
      )
      .addStringOption((opt) =>
        opt.setName('sample_path').setDescription('Prometheus/..., IronBrew2/..., LuaObfuscator/..., or MoonVeil/... path').setRequired(false)
      ),
    new SlashCommandBuilder()
      .setName('identify')
      .setDescription('Fingerprint the obfuscator family and active passes')
      .addAttachmentOption((opt) =>
        opt.setName('file').setDescription('Obfuscated .lua or .txt script').setRequired(false)
      )
      .addStringOption((opt) =>
        opt.setName('code').setDescription('Inline obfuscated Lua code').setRequired(false)
      ),
    new SlashCommandBuilder()
      .setName('sample')
      .setDescription('Fetch & deobfuscate a sample from terrorlua/obfuscator-samples')
      .addStringOption((opt) =>
        opt
          .setName('category')
          .setDescription('Obfuscator sample folder')
          .setRequired(true)
          .addChoices(
            { name: 'WeAreDevs', value: 'WeAreDevs' },
            { name: 'Weak', value: 'Weak' },
            { name: 'Medium', value: 'Medium' },
            { name: 'Strong', value: 'Strong' },
            { name: 'unknown', value: 'unknown' },
            { name: 'IronBrew2', value: 'IronBrew2' },
            { name: 'ChaoticGood', value: 'ChaoticGood' },
            { name: 'ChaoticEvil', value: 'ChaoticEvil' },
            { name: 'MoonVeil 1.4.5', value: 'MoonVeil-1.4.5' },
            { name: 'MoonVeil 2.0.26', value: 'MoonVeil-2.0.26' },
            { name: 'MoonSec V2', value: 'MoonSec-V2' },
            { name: 'MoonSec V3', value: 'MoonSec-V3' },
            { name: 'PSU 4.5', value: 'PSU-4.5' },
            { name: 'PSU 5.0', value: 'PSU-5.0' }
          )
      )
      .addBooleanOption((opt) =>
        opt.setName('deobfuscate').setDescription('Run deobfuscator on the fetched sample (default true)')
      ),
    new SlashCommandBuilder()
      .setName('ping')
      .setDescription('Check live Discord bot latency and connected command status'),
    new SlashCommandBuilder()
      .setName('help')
      .setDescription('Show all connected deobfuscator bot commands'),
  ].map((cmd) => cmd.toJSON());
}

export interface ConsoleCommandOutput {
  ok: boolean;
  command: BotCommandName;
  title: string;
  summary: string;
  fields: Array<{ name: string; value: string }>;
  attachmentName?: string;
  attachmentContent?: string;
  deobfResult?: DeobfuscateResult;
  sessionId?: string;
  selectedObfuscator?: ObfuscatorHint;
  buttons?: Array<{ id: ObfuscatorHint; label: string; active: boolean }>;
  durationMs: number;
}

class DiscordBotManager extends EventEmitter {
  private client: Client | null = null;
  private status: BotStatusSnapshot['status'] = 'disconnected';
  private errorMessage: string | undefined;
  private prefix = '.';
  private slashSynced = false;
  private slashCommandCount = 0;
  private connectedAt: Date | null = null;
  private commands: BotCommandConfig[] = DEFAULT_COMMANDS.map((c) => ({ ...c }));
  private logs: BotLogEntry[] = [];
  private logCounter = 0;
  private pendingDeobfInputs = new Map<string, { code: string; label: string }>();
  private sessionCounter = 0;

  constructor() {
    super();
    this.addLog('info', 'system', 'Bot manager initialized. Ready to connect a Discord bot token.');
  }

  private addLog(
    level: BotLogEntry['level'],
    source: BotLogEntry['source'],
    message: string,
    extra?: Partial<BotLogEntry>
  ) {
    const entry: BotLogEntry = {
      id: `log-${Date.now()}-${++this.logCounter}`,
      timestamp: new Date().toISOString(),
      level,
      source,
      message,
      ...extra,
    };
    this.logs.unshift(entry);
    if (this.logs.length > 120) {
      this.logs.length = 120;
    }
    this.emit('update', this.getSnapshot());
  }

  public getSnapshot(): BotStatusSnapshot {
    const user = this.client?.user;
    const guilds: BotGuildInfo[] = this.client
      ? Array.from(this.client.guilds.cache.values()).map((g) => ({
          id: g.id,
          name: g.name,
          memberCount: g.memberCount || 0,
          iconUrl: g.iconURL({ size: 64 }),
        }))
      : [];

    const uptimeSeconds =
      this.connectedAt && this.status === 'connected'
        ? Math.floor((Date.now() - this.connectedAt.getTime()) / 1000)
        : 0;

    return {
      status: this.status,
      error: this.errorMessage,
      hasEnvToken: Boolean(process.env.DISCORD_BOT_TOKEN && process.env.DISCORD_BOT_TOKEN.trim()),
      botUser: user
        ? {
            id: user.id,
            username: user.username,
            tag: user.tag,
            avatarUrl: user.displayAvatarURL({ size: 128 }),
          }
        : null,
      prefix: this.prefix,
      slashSynced: this.slashSynced,
      slashCommandCount: this.slashCommandCount,
      pingMs:
        this.status === 'connected' && this.client?.ws?.ping !== undefined && this.client.ws.ping >= 0
          ? Math.round(this.client.ws.ping)
          : null,
      uptimeSeconds,
      connectedAt: this.connectedAt ? this.connectedAt.toISOString() : null,
      guilds,
      commands: this.commands.map((c) => ({ ...c })),
      logs: this.logs.slice(0, 60),
    };
  }

  private incrementCommandExecution(name: BotCommandName) {
    const cmd = this.commands.find((c) => c.name === name);
    if (cmd) cmd.executions += 1;
  }

  private isCommandEnabled(name: BotCommandName): boolean {
    const cmd = this.commands.find((c) => c.name === name);
    return cmd ? cmd.enabled : false;
  }

  public async connect(options: {
    token?: string;
    useEnvToken?: boolean;
    prefix?: string;
    autoSyncSlash?: boolean;
  }): Promise<BotStatusSnapshot> {
    const rawToken = options.useEnvToken
      ? process.env.DISCORD_BOT_TOKEN || ''
      : options.token || '';
    const token = rawToken.trim();

    if (!token) {
      throw new Error(
        options.useEnvToken
          ? 'DISCORD_BOT_TOKEN environment secret is not configured.'
          : 'Please provide a valid Discord Bot Token.'
      );
    }

    if (options.prefix && options.prefix.trim()) {
      this.prefix = options.prefix.trim().slice(0, 5);
    }

    await this.disconnect(true);

    this.status = 'connecting';
    this.errorMessage = undefined;
    this.slashSynced = false;
    this.addLog('info', 'gateway', 'Connecting to Discord Gateway...');

    const tryLogin = async (withMessageContent: boolean): Promise<void> => {
      const intents = withMessageContent
        ? [
            GatewayIntentBits.Guilds,
            GatewayIntentBits.GuildMessages,
            GatewayIntentBits.MessageContent,
            GatewayIntentBits.DirectMessages,
          ]
        : [GatewayIntentBits.Guilds, GatewayIntentBits.GuildMessages];

      const client = new Client({ intents });
      this.client = client;
      this.attachClientHandlers(client, withMessageContent, options.autoSyncSlash !== false);

      await new Promise<void>((resolve, reject) => {
        const timeout = setTimeout(() => {
          reject(new Error('Discord Gateway connection timed out after 15s.'));
        }, 15_000);

        client.once(Events.ClientReady, () => {
          clearTimeout(timeout);
          resolve();
        });

        client.login(token).catch((err) => {
          clearTimeout(timeout);
          reject(err);
        });
      });
    };

    try {
      try {
        await tryLogin(true);
      } catch (err: any) {
        const msg = String(err?.message || '');
        if (/disallowed intent/i.test(msg)) {
          this.addLog(
            'warn',
            'gateway',
            'Message Content Intent is disabled in your Discord Developer Portal. Reconnecting with Slash Command intents only (enable Message Content Intent for !prefix commands).'
          );
          if (this.client) {
            await this.client.destroy().catch(() => {});
            this.client = null;
          }
          await tryLogin(false);
        } else {
          throw err;
        }
      }

      if (options.autoSyncSlash !== false && this.client?.user) {
        await this.syncSlashCommands(token, this.client.user.id);
      }

      return this.getSnapshot();
    } catch (err: any) {
      this.status = 'error';
      const safeErr =
        /token/i.test(String(err?.message)) && /invalid/i.test(String(err?.message))
          ? 'Invalid Discord bot token rejected by Discord Gateway.'
          : err?.message || 'Failed to connect Discord bot.';
      this.errorMessage = safeErr;
      if (this.client) {
        await this.client.destroy().catch(() => {});
        this.client = null;
      }
      this.addLog('error', 'gateway', safeErr);
      throw new Error(safeErr);
    }
  }

  private async syncSlashCommands(token: string, clientId: string) {
    try {
      const rest = new REST({ version: '10' }).setToken(token);
      const defs = buildSlashCommandDefinitions();
      await rest.put(Routes.applicationCommands(clientId), { body: defs });
      this.slashSynced = true;
      this.slashCommandCount = defs.length;
      this.addLog(
        'success',
        'gateway',
        `Registered ${defs.length} slash commands globally with Discord REST API (/deobf, /l, /detect, /get, /supported, /help, and extended utilities).`
      );
    } catch (err: any) {
      this.slashSynced = false;
      this.addLog(
        'warn',
        'gateway',
        `Connected, but slash command registration failed: ${err?.message || 'Unknown REST error'}`
      );
    }
  }

  private attachClientHandlers(
    client: Client,
    messageContentEnabled: boolean,
    _autoSync: boolean
  ) {
    client.once(Events.ClientReady, (readyClient) => {
      this.status = 'connected';
      this.connectedAt = new Date();
      this.errorMessage = undefined;
      this.addLog(
        'success',
        'gateway',
        `Connected live as ${readyClient.user.tag} across ${readyClient.guilds.cache.size} server(s).${
          messageContentEnabled ? ` Prefix "${this.prefix}" and Slash commands active.` : ' Slash commands active.'
        }`
      );
    });

    client.on(Events.GuildCreate, (guild) => {
      this.addLog('info', 'gateway', `Joined server: ${guild.name} (${guild.memberCount} members)`, {
        guildName: guild.name,
      });
    });

    client.on(Events.GuildDelete, (guild) => {
      this.addLog('info', 'gateway', `Removed from server: ${guild.name}`, {
        guildName: guild.name,
      });
    });

    client.on(Events.Error, (err) => {
      this.addLog('error', 'gateway', `Gateway error: ${err.message}`);
    });

    client.on(Events.InteractionCreate, async (interaction) => {
      if (interaction.isChatInputCommand()) {
        await this.handleSlashInteraction(interaction);
        return;
      }
      if (interaction.isButton()) {
        await this.handleButtonInteraction(interaction);
        return;
      }
      if (interaction.isModalSubmit()) {
        await this.handleModalSubmit(interaction);
      }
    });

    client.on(Events.MessageCreate, async (message) => {
      if (message.author.bot) return;
      await this.handlePrefixMessage(message);
    });
  }

  private saveDeobfSession(code: string, label: string): string {
    const id = `${Date.now().toString(36)}${(++this.sessionCounter).toString(36)}`;
    this.pendingDeobfInputs.set(id, { code, label });
    if (this.pendingDeobfInputs.size > 100) {
      const oldestKey = this.pendingDeobfInputs.keys().next().value;
      if (oldestKey) this.pendingDeobfInputs.delete(oldestKey);
    }
    return id;
  }

  private async handleButtonInteraction(interaction: ButtonInteraction) {
    const id = interaction.customId;
    try {
      if (id.startsWith('deobf_pick:')) {
        const hint = normalizeObfuscatorHint(id.slice('deobf_pick:'.length));
        const label = OBFUSCATOR_OPTIONS.find((o) => o.id === hint)?.label || 'Auto-Detect';
        const modal = new ModalBuilder()
          .setCustomId(`deobf_modal:${hint}`)
          .setTitle(`Deobfuscate (${label})`.slice(0, 45));

        const scriptInput = new TextInputBuilder()
          .setCustomId('script_input')
          .setLabel('Paste Lua script, Junkie URL, or sample path')
          .setStyle(TextInputStyle.Paragraph)
          .setRequired(true)
          .setPlaceholder('print("hello") or https://api.jnkie.com/...');

        modal.addComponents(new ActionRowBuilder<TextInputBuilder>().addComponents(scriptInput));
        await interaction.showModal(modal);
        return;
      }

      if (id.startsWith('deobf_run:')) {
        await interaction.deferUpdate();
        const parts = id.split(':');
        const sessionId = parts[1] || '';
        const hint = normalizeObfuscatorHint(parts.slice(2).join(':'));
        const saved = this.pendingDeobfInputs.get(sessionId);
        if (!saved) {
          await interaction.followUp({
            content: 'This deobfuscation session expired. Run `.deobf` or `/deobf` with your script again.',
            ephemeral: true,
          });
          return;
        }

        const start = Date.now();
        const res = deobfuscateLua(saved.code, { obfuscatorHint: hint });
        const formatted = this.formatDeobfCommandOutput('deobf', saved.label, res, start, hint, sessionId);
        const embed = this.buildDiscordEmbed(formatted);
        const components = buildDeobfActionRows(sessionId, hint);
        const files: AttachmentBuilder[] = [];
        if (formatted.attachmentContent && formatted.attachmentName) {
          files.push(
            new AttachmentBuilder(Buffer.from(formatted.attachmentContent, 'utf8'), {
              name: formatted.attachmentName,
            })
          );
        }

        await interaction.editReply({ embeds: [embed], files, components });
        this.addLog('command', 'slash', `Button deobf -> ${hint}`, {
          command: `/deobf (${hint})`,
          userTag: interaction.user.tag,
          guildName: interaction.guild?.name || 'DM',
          durationMs: Date.now() - start,
          detail: formatted.summary,
        });
      }
    } catch (err: any) {
      const msg = err?.message || 'Button interaction failed';
      this.addLog('error', 'slash', `Button failed (${id}): ${msg}`);
      if (!interaction.replied && !interaction.deferred) {
        await interaction.reply({ content: `Error: ${msg}`, ephemeral: true }).catch(() => {});
      } else {
        await interaction.followUp({ content: `Error: ${msg}`, ephemeral: true }).catch(() => {});
      }
    }
  }

  private async handleModalSubmit(interaction: ModalSubmitInteraction) {
    if (!interaction.customId.startsWith('deobf_modal:')) return;
    const hint = normalizeObfuscatorHint(interaction.customId.slice('deobf_modal:'.length));
    const rawInput = interaction.fields.getTextInputValue('script_input').trim();

    await interaction.deferReply();
    const start = Date.now();
    try {
      let sourceCode = extractCodeBlockOrInline(rawInput);
      let sourceLabel = 'modal input';
      const samplePathMatch = validateSamplePath(rawInput);
      const ghUrl = validateAllowedGitHubRawUrl(rawInput);
      const jnkieUrl = resolveJunkieScriptUrl(rawInput);
      if (samplePathMatch) {
        sourceCode = await fetchSampleSource(rawInput);
        sourceLabel = rawInput;
      } else if (ghUrl) {
        const pathPart = new URL(ghUrl).pathname.replace(/^\/terrorlua\/obfuscator-samples\/main\//, '');
        sourceCode = await fetchSampleSource(pathPart);
        sourceLabel = pathPart;
      } else if (jnkieUrl && /^https?:\/\//i.test(rawInput)) {
        const fetched = await fetchJunkieScript(rawInput);
        sourceCode = fetched.code;
        sourceLabel = fetched.url;
      }

      const result = await this.executeCommandCore('deobf', {
        code: sourceCode,
        sourceLabel,
        obfuscatorHint: hint,
      });

      const embed = this.buildDiscordEmbed(result);
      const files: AttachmentBuilder[] = [];
      if (result.attachmentContent && result.attachmentName) {
        files.push(
          new AttachmentBuilder(Buffer.from(result.attachmentContent, 'utf8'), {
            name: result.attachmentName,
          })
        );
      }
      const components = result.buttons
        ? buildDeobfActionRows(result.sessionId || null, result.selectedObfuscator || hint)
        : [];
      await interaction.editReply({ embeds: [embed], files, components });
    } catch (err: any) {
      await interaction.editReply({ content: `Error: ${err?.message || 'Deobfuscation failed'}` }).catch(() => {});
    }
  }

  private buildDiscordEmbed(result: ConsoleCommandOutput): EmbedBuilder {
    const embed = new EmbedBuilder()
      .setTitle(result.title)
      .setDescription(result.summary)
      .setColor(result.ok ? 0x3b82f6 : 0xdc2626)
      .setFooter({ text: `DeobfBot Studio · ${result.durationMs}ms` })
      .setTimestamp();

    for (const f of result.fields.slice(0, 8)) {
      embed.addFields({
        name: f.name.slice(0, 256),
        value: f.value.slice(0, 1024) || '—',
        inline: false,
      });
    }
    return embed;
  }

  private async handleSlashInteraction(interaction: ChatInputCommandInteraction) {
    const cmdName = interaction.commandName as BotCommandName;
    if (!this.commands.some((c) => c.name === cmdName)) return;

    if (!this.isCommandEnabled(cmdName)) {
      await interaction.reply({
        content: `Command \`/${cmdName}\` is currently disabled in the DeobfBot Studio dashboard.`,
        ephemeral: true,
      });
      return;
    }

    await interaction.deferReply();
    const start = Date.now();

    try {
      const attachment = interaction.options.getAttachment('file');
      const inlineCode = interaction.options.getString('code') || '';
      const samplePath = interaction.options.getString('sample_path') || '';
      const category = interaction.options.getString('category') || '';
      const target = interaction.options.getString('target') || '';
      const obfuscatorRaw = interaction.options.getString('obfuscator');
      const obfuscatorHint = normalizeObfuscatorHint(obfuscatorRaw);
      const deobfFlag = interaction.options.getBoolean('deobfuscate');

      let sourceCode = '';
      let sourceLabel = '';

      if (attachment) {
        sourceCode = await fetchDiscordAttachmentText(attachment.url, attachment.size);
        sourceLabel = attachment.name;
      } else if (samplePath) {
        sourceCode = await fetchSampleSource(samplePath);
        sourceLabel = samplePath;
      } else if (inlineCode) {
        sourceCode = extractCodeBlockOrInline(inlineCode);
        sourceLabel = 'inline input';
      }

      const shouldPromptFirst =
        (cmdName === 'deobf' || cmdName === 'deobfuscate') &&
        !obfuscatorRaw &&
        Boolean(sourceCode.trim());

      const result = await this.executeCommandCore(cmdName, {
        code: sourceCode,
        sourceLabel,
        category,
        target,
        obfuscatorHint,
        promptBeforeDeobf: shouldPromptFirst,
        deobfuscateSample: cmdName === 'get' ? Boolean(deobfFlag) : deobfFlag !== false,
      });

      const embed = this.buildDiscordEmbed(result);

      const files: AttachmentBuilder[] = [];
      if (result.attachmentContent && result.attachmentName) {
        files.push(
          new AttachmentBuilder(Buffer.from(result.attachmentContent, 'utf8'), {
            name: result.attachmentName,
          })
        );
      }

      const components = result.buttons
        ? buildDeobfActionRows(result.sessionId || null, result.selectedObfuscator)
        : [];

      await interaction.editReply({ embeds: [embed], files, components });

      this.addLog('command', 'slash', `/${cmdName} executed`, {
        command: `/${cmdName}`,
        userTag: interaction.user.tag,
        guildName: interaction.guild?.name || 'DM',
        durationMs: Date.now() - start,
        detail: result.summary,
      });
    } catch (err: any) {
      const msg = err?.message || 'Command failed';
      await interaction.editReply({ content: `Error: ${msg}` }).catch(() => {});
      this.addLog('error', 'slash', `/${cmdName} failed: ${msg}`, {
        command: `/${cmdName}`,
        userTag: interaction.user.tag,
        guildName: interaction.guild?.name || 'DM',
      });
    }
  }

  private async handlePrefixMessage(message: Message) {
    const usedPrefix = message.content.startsWith(this.prefix)
      ? this.prefix
      : message.content.startsWith('.')
      ? '.'
      : null;
    if (!usedPrefix) return;

    const withoutPrefix = message.content.slice(usedPrefix.length).trim();
    if (!withoutPrefix) return;

    const firstSpace = withoutPrefix.search(/\s/);
    const cmdRaw = (firstSpace === -1 ? withoutPrefix : withoutPrefix.slice(0, firstSpace)).toLowerCase();
    const rest = firstSpace === -1 ? '' : withoutPrefix.slice(firstSpace + 1).trim();

    if (!this.commands.some((c) => c.name === cmdRaw)) return;
    const cmdName = cmdRaw as BotCommandName;

    if (!this.isCommandEnabled(cmdName)) {
      await message.reply(`Command \`${usedPrefix}${cmdName}\` is currently disabled in the dashboard.`);
      return;
    }

    const start = Date.now();
    try {
      let sourceCode = '';
      let sourceLabel = '';
      let category = '';
      let target = '';
      let autoDeobfOnGet = false;

      const attachment = message.attachments.first();
      if (attachment) {
        sourceCode = await fetchDiscordAttachmentText(attachment.url, attachment.size);
        sourceLabel = attachment.name;
      } else if (cmdName === 'get') {
        const parts = rest.split(/\s+/).filter(Boolean);
        if (parts[0] === '--deobf' || parts[0] === 'deobf') {
          autoDeobfOnGet = true;
          target = parts.slice(1).join(' ');
        } else {
          target = rest;
        }
      } else if (cmdName === 'sample') {
        category = rest.split(/\s+/)[0] || 'WeAreDevs';
      } else if (rest) {
        const samplePathMatch = validateSamplePath(rest);
        const ghUrl = validateAllowedGitHubRawUrl(rest);
        const jnkieUrl = resolveJunkieScriptUrl(rest);
        if (samplePathMatch) {
          sourceCode = await fetchSampleSource(rest);
          sourceLabel = rest;
        } else if (ghUrl) {
          const pathPart = new URL(ghUrl).pathname.replace(/^\/terrorlua\/obfuscator-samples\/main\//, '');
          sourceCode = await fetchSampleSource(pathPart);
          sourceLabel = pathPart;
        } else if (jnkieUrl && /^https?:\/\//i.test(rest.trim())) {
          const fetched = await fetchJunkieScript(rest);
          sourceCode = fetched.code;
          sourceLabel = fetched.url;
        } else {
          sourceCode = extractCodeBlockOrInline(rest);
          sourceLabel = 'message code';
        }
      }

      const result = await this.executeCommandCore(cmdName, {
        code: sourceCode,
        sourceLabel,
        category,
        target,
        promptBeforeDeobf: (cmdName === 'deobf' || cmdName === 'deobfuscate') && Boolean(sourceCode.trim()),
        deobfuscateSample: cmdName === 'get' ? autoDeobfOnGet : true,
      });

      const embed = this.buildDiscordEmbed(result);

      const files: AttachmentBuilder[] = [];
      if (result.attachmentContent && result.attachmentName) {
        files.push(
          new AttachmentBuilder(Buffer.from(result.attachmentContent, 'utf8'), {
            name: result.attachmentName,
          })
        );
      }

      const components = result.buttons
        ? buildDeobfActionRows(result.sessionId || null, result.selectedObfuscator)
        : [];

      await message.reply({ embeds: [embed], files, components });

      this.addLog('command', 'prefix', `${usedPrefix}${cmdName} executed`, {
        command: `${usedPrefix}${cmdName}`,
        userTag: message.author.tag,
        guildName: message.guild?.name || 'DM',
        durationMs: Date.now() - start,
        detail: result.summary,
      });
    } catch (err: any) {
      const msg = err?.message || 'Command failed';
      await message.reply(`Error: ${msg}`).catch(() => {});
      this.addLog('error', 'prefix', `${usedPrefix}${cmdName} failed: ${msg}`, {
        command: `${usedPrefix}${cmdName}`,
        userTag: message.author.tag,
        guildName: message.guild?.name || 'DM',
      });
    }
  }

  public async runConsoleCommand(input: {
    command: BotCommandName;
    code?: string;
    samplePath?: string;
    category?: string;
    target?: string;
    deobfuscate?: boolean;
    obfuscator?: ObfuscatorHint;
    sessionId?: string;
    promptOnly?: boolean;
  }): Promise<ConsoleCommandOutput> {
    if (!this.isCommandEnabled(input.command)) {
      throw new Error(`Command "${input.command}" is currently disabled.`);
    }

    let sourceCode = input.code || '';
    let sourceLabel = input.samplePath || input.target || 'workbench input';

    if (!sourceCode && input.sessionId) {
      const saved = this.pendingDeobfInputs.get(input.sessionId);
      if (saved) {
        sourceCode = saved.code;
        sourceLabel = saved.label;
      }
    }

    if (!sourceCode && input.samplePath) {
      sourceCode = await fetchSampleSource(input.samplePath);
    }

    const result = await this.executeCommandCore(input.command, {
      code: sourceCode,
      sourceLabel,
      category: input.category || 'WeAreDevs',
      target: input.target,
      obfuscatorHint: input.obfuscator || 'auto',
      promptBeforeDeobf: Boolean(input.promptOnly) && Boolean(sourceCode.trim()),
      deobfuscateSample:
        input.command === 'get' ? Boolean(input.deobfuscate) : true,
    });

    this.addLog('command', 'console', `Ran ${this.prefix}${input.command} from web console`, {
      command: `${this.prefix}${input.command}`,
      durationMs: result.durationMs,
      detail: result.summary,
    });

    return result;
  }

  private async executeCommandCore(
    cmd: BotCommandName,
    ctx: {
      code: string;
      sourceLabel?: string;
      category?: string;
      target?: string;
      deobfuscateSample?: boolean;
      obfuscatorHint?: ObfuscatorHint;
      promptBeforeDeobf?: boolean;
    }
  ): Promise<ConsoleCommandOutput> {
    const start = Date.now();
    this.incrementCommandExecution(cmd);
    const hint: ObfuscatorHint = ctx.obfuscatorHint || 'auto';

    if (cmd === 'ping') {
      const ping =
        this.status === 'connected' && this.client?.ws?.ping !== undefined && this.client.ws.ping >= 0
          ? `${Math.round(this.client.ws.ping)} ms`
          : 'Not connected to Discord Gateway';
      const activeCount = this.commands.filter((c) => c.enabled).length;
      return {
        ok: true,
        command: 'ping',
        title: 'DeobfBot Gateway Status',
        summary: `Bot status: **${this.status}** · Active commands: **${activeCount}/${this.commands.length}**`,
        fields: [
          { name: 'Gateway Latency', value: ping },
          {
            name: 'Connected Account',
            value: this.client?.user ? `${this.client.user.tag} (${this.client.guilds.cache.size} servers)` : 'Local console mode',
          },
          { name: 'Command Prefix', value: `\`${this.prefix}\` and \`/\` slash commands` },
        ],
        durationMs: Date.now() - start,
      };
    }

    if (cmd === 'supported') {
      return {
        ok: true,
        command: 'supported',
        title: 'Supported Lua Obfuscators',
        summary:
          'Supported engines for `.deobf` (deobfuscation), `.l` (environment dump), and `.detect`, plus live Junkie fetching with `.get`:',
        fields: [
          {
            name: 'WeAreDevs & Prometheus',
            value:
              '• WeAreDevs v1.0.0 (Prometheus + EncryptStrings + Anti-Tamper)\n• Prometheus Weak / Medium / Strong / Custom presets',
          },
          {
            name: 'MoonVeil (v1.4.5 & 2.0.26)',
            value:
              '• MoonVeil v1.4.5 (Luau VM, Bit32/Base64 string encryption, Light XOR+Base64)\n• MoonVeil 2.0.26 (Luau binary literals, 32-bit MBA, CFF, Ascii85 & multi-stage VM)',
          },
          {
            name: 'MoonSec (V2 & V3)',
            value:
              '• MoonSec V2 (_msec VM dispatch, expression math, Luau compound ops, anti-tamper)\n• MoonSec V3 (Control-flow flattened VM, nibble bytecode stream, anti-dump bypass)',
          },
          {
            name: 'PSU (4.5 & 5.0)',
            value:
              '• PSU 4.5 (PSU| LZW Base36 bytecode, XOR string table, line-delta tamper guard)\n• PSU 5.0 (Decoy anti-decompiler recovery, register VM tail & character constant table)',
          },
          {
            name: 'IronBrew2',
            value: '• IronBrew2 Lua 5.1 VM (LZW Base36 bytecode + XOR constant pool)',
          },
          {
            name: 'LuaObfuscator',
            value:
              '• LuaObfuscator ChaoticGood (Repeating-key XOR + CFG/expressions + Luau ops)\n• LuaObfuscator ChaoticEvil (XOR preamble + LOL! RLE bytecode VM)',
          },
          {
            name: 'Additional Formats & Sources',
            value:
              '• Minified / Escaped Lua & Plain Lua\n• Junkie API Script Fetcher (`.get <jnkie_url | script_id>`)',
          },
        ],
        durationMs: Date.now() - start,
      };
    }

    if (cmd === 'help') {
      const p = this.prefix || '.';
      return {
        ok: true,
        command: 'help',
        title: 'Commands',
        summary: `Prefix \`${p}\` or Slash \`/\` · Attach a \`.lua\` file, paste code, or pass a URL.`,
        fields: [
          {
            name: 'Core',
            value: [
              `\`${p}deobf\` — Deobfuscate Lua (choose obfuscator or Auto-Detect)`,
              `\`${p}l <script>\` — Environment dump (runtime output only)`,
              `\`${p}detect <script>\` — Auto-detect obfuscator & layers`,
              `\`${p}get <url/id>\` — Fetch script from Junkie`,
            ].join('\n'),
          },
          {
            name: 'Tools',
            value: `\`${p}strings\` (extract strings) · \`${p}sample\` (load test file) · \`${p}supported\` · \`${p}ping\``,
          },
          {
            name: 'Supported Obfuscators',
            value: 'Auto-Detect · WeAreDevs · Prometheus · MoonVeil (1.4.5 / 2.0.26) · MoonSec (V2 / V3) · PSU (4.5 / 5.0) · IronBrew2 · LuaObfuscator',
          },
        ],
        durationMs: Date.now() - start,
      };
    }

    if (cmd === 'get') {
      const rawTarget = (ctx.target || ctx.code || '').trim();
      if (!rawTarget) {
        return {
          ok: false,
          command: 'get',
          title: 'Missing Junkie Target',
          summary: `Provide a \`jnkie.com\` / \`junkie-development.de\` script URL, loadstring snippet, or script ID (e.g. \`${this.prefix}get https://api.jnkie.com/api/v1/luascripts/public/<id>/download\`).`,
          fields: [],
          durationMs: Date.now() - start,
        };
      }

      const fetched = await fetchJunkieScript(rawTarget);
      const deobf = deobfuscateLua(fetched.code);

      if (ctx.deobfuscateSample) {
        return this.formatDeobfCommandOutput('get', fetched.url, deobf, start);
      }

      const previewBody =
        fetched.code.length > 900
          ? fetched.code.slice(0, 900) + '\n-- ... full script attached in jnkie_script.lua'
          : fetched.code;

      return {
        ok: true,
        command: 'get',
        title: 'Fetched Junkie API Script',
        summary: `Downloaded \`${fetched.bytes.toLocaleString()} B\` from \`${fetched.url}\` · Detected: **${deobf.obfuscator}**`,
        fields: [
          {
            name: 'Fetched Lua Source',
            value: '```lua\n' + (previewBody || '-- Empty script') + '\n```',
          },
          {
            name: 'Detected Protection',
            value:
              deobf.layers.length > 0
                ? deobf.layers.join(', ')
                : deobf.obfuscator,
          },
        ],
        attachmentName: 'jnkie_script.lua',
        attachmentContent: fetched.code,
        deobfResult: deobf,
        durationMs: Date.now() - start,
      };
    }

    if (cmd === 'sample') {
      const cat = normalizeSampleCategory(ctx.category);
      const list = await listSamplesInFolder(cat);
      const smaller = list.items.filter((i) => i.size > 500 && i.size < 120_000);
      const pool = smaller.length > 0 ? smaller : list.items;
      if (pool.length === 0) {
        throw new Error(`No samples found in ${cat}`);
      }
      const chosen = pool[Math.floor(Math.random() * Math.min(pool.length, 25))];
      const raw = await fetchSampleSource(chosen.path);

      if (ctx.deobfuscateSample === false) {
        const categoryDisplay =
          cat === 'IronBrew2'
            ? 'IronBrew2'
            : cat === 'ChaoticGood' || cat === 'ChaoticEvil'
            ? `LuaObfuscator / ${cat}`
            : cat === 'MoonVeil-1.4.5'
            ? 'MoonVeil / v1.4.5'
            : cat === 'MoonVeil-2.0.26'
            ? 'MoonVeil / 2.0.26'
            : cat === 'MoonSec-V2'
            ? 'MoonSec / V2'
            : cat === 'MoonSec-V3'
            ? 'MoonSec / V3'
            : cat === 'PSU-4.5'
            ? 'PSU / v4.5A'
            : cat === 'PSU-5.0'
            ? 'PSU / v5.0A'
            : `Prometheus / ${cat}`;
        return {
          ok: true,
          command: 'sample',
          title: `Sample: ${chosen.path}`,
          summary: `Fetched \`${chosen.name}\` (${chosen.size} bytes) from \`terrorlua/obfuscator-samples\`.`,
          fields: [
            { name: 'Category', value: categoryDisplay },
            { name: 'GitHub Path', value: chosen.htmlUrl },
          ],
          attachmentName: chosen.name,
          attachmentContent: raw,
          durationMs: Date.now() - start,
        };
      }

      const res = deobfuscateLua(raw);
      return this.formatDeobfCommandOutput('sample', chosen.path, res, start);
    }

    if (!ctx.code || !ctx.code.trim()) {
      if (cmd === 'deobf' || cmd === 'deobfuscate') {
        const p = this.prefix || '.';
        return {
          ok: true,
          command: cmd,
          title: 'Select Obfuscator to Deobfuscate',
          summary: `Choose an obfuscator below (or click **Auto-Detect** if unsure) to paste your script, or run \`${p}deobf <code / .lua file / url>\`.`,
          fields: [],
          buttons: OBFUSCATOR_OPTIONS.map((o) => ({
            id: o.id,
            label: o.label,
            active: false,
          })),
          durationMs: Date.now() - start,
        };
      }
      return {
        ok: false,
        command: cmd,
        title: `Missing Lua Input for ${cmd}`,
        summary: 'Attach a `.lua` / `.txt` file, paste Lua code, or pass a Junkie / sample path.',
        fields: [],
        durationMs: Date.now() - start,
      };
    }

    if ((cmd === 'deobf' || cmd === 'deobfuscate') && ctx.promptBeforeDeobf) {
      const sessionId = this.saveDeobfSession(ctx.code, ctx.sourceLabel || 'script.lua');
      const bytes = Buffer.byteLength(ctx.code, 'utf8');
      return {
        ok: true,
        command: cmd,
        title: 'Select Obfuscator to Deobfuscate',
        summary: `Script ready (\`${ctx.sourceLabel || 'script.lua'}\` · ${bytes.toLocaleString()} B). Click an obfuscator below, or click **Auto-Detect** if you don't know.`,
        fields: [],
        sessionId,
        buttons: OBFUSCATOR_OPTIONS.map((o) => ({
          id: o.id,
          label: o.label,
          active: false,
        })),
        durationMs: Date.now() - start,
      };
    }

    const res = deobfuscateLua(ctx.code, { obfuscatorHint: hint });
    const sessionId =
      cmd === 'deobf' || cmd === 'deobfuscate'
        ? this.saveDeobfSession(ctx.code, ctx.sourceLabel || 'script.lua')
        : undefined;
    return this.formatDeobfCommandOutput(
      cmd,
      ctx.sourceLabel || 'script.lua',
      res,
      start,
      hint,
      sessionId
    );
  }

  private formatDeobfCommandOutput(
    cmd: BotCommandName,
    label: string,
    res: DeobfuscateResult,
    start: number,
    hint: ObfuscatorHint = 'auto',
    sessionId?: string
  ): ConsoleCommandOutput {
    if (!res.success) {
      return {
        ok: false,
        command: cmd,
        title: `Failed to parse ${label}`,
        summary: res.error || 'Unknown deobfuscation error.',
        fields: [],
        deobfResult: res,
        durationMs: Date.now() - start,
      };
    }

    if (cmd === 'l') {
      const outputLines = res.envDump?.outputLines || [];
      const outputText =
        outputLines.length > 0 ? outputLines.join('\n') : '-- No runtime output emitted';
      const preview =
        outputText.length > 940
          ? outputText.slice(0, 940) + '\n-- ... full output attached in env_output.txt'
          : outputText;

      return {
        ok: true,
        command: cmd,
        title: 'Environment Output',
        summary: `\`${label}\` · ${res.obfuscator} · ${res.durationMs}ms`,
        fields: [
          {
            name: 'Output',
            value: '```lua\n' + preview + '\n```',
          },
        ],
        ...(outputLines.length > 0
          ? {
              attachmentName: 'env_output.txt',
              attachmentContent: outputText,
            }
          : {}),
        deobfResult: res,
        durationMs: Date.now() - start,
      };
    }

    if (cmd === 'identify' || cmd === 'detect') {
      return {
        ok: true,
        command: cmd,
        title: `Obfuscator Detected: ${res.obfuscator}`,
        summary: `Scanned \`${label}\` (${res.inputBytes.toLocaleString()} bytes) in ${res.durationMs}ms.`,
        fields: [
          {
            name: 'Detected Protection Layers',
            value: res.layers.length > 0 ? res.layers.map((l) => `• ${l}`).join('\n') : 'None detected',
          },
          {
            name: 'Constants & Expressions',
            value: `Pool entries: ${res.stats.poolCount} · Folded math: ${res.stats.foldedExpressions} · Inlined lookups: ${res.stats.inlinedLookups}`,
          },
          ...(res.urls.length > 0
            ? [{ name: 'Detected URLs', value: res.urls.slice(0, 6).join('\n') }]
            : []),
        ],
        deobfResult: res,
        durationMs: Date.now() - start,
      };
    }

    if (cmd === 'strings') {
      const merged = Array.from(
        new Set([
          ...res.constants.filter((c) => c.kind !== 'encrypted_binary').map((c) => c.value),
          ...res.decryptedRuntimeStrings,
        ])
      );
      const preview = merged
        .slice(0, 20)
        .map((s) => `• ${JSON.stringify(s)}`)
        .join('\n');

      return {
        ok: true,
        command: cmd,
        title: `Extracted Strings (${merged.length} unique)`,
        summary: `Fingerprint: **${res.obfuscator}** · Pool: ${res.stats.poolCount} · Runtime decrypted: ${res.stats.runtimeDecryptedCount}`,
        fields: [
          { name: 'String Preview', value: preview || 'No readable strings recovered' },
          ...(res.urls.length > 0
            ? [{ name: 'Detected URLs', value: res.urls.slice(0, 10).join('\n') }]
            : []),
        ],
        attachmentName: 'extracted_strings.txt',
        attachmentContent: merged.join('\n'),
        deobfResult: res,
        durationMs: Date.now() - start,
      };
    }

    if (cmd === 'analyze') {
      const indicatorsText =
        res.securityIndicators.length > 0
          ? res.securityIndicators
              .map((i) => `[${i.severity.toUpperCase()}] ${i.category}: ${i.detail}`)
              .join('\n')
          : 'No suspicious webhooks or remote loaders detected';

      return {
        ok: true,
        command: cmd,
        title: `Script Analysis: ${res.obfuscator}`,
        summary: `Analyzed \`${label}\` (${res.inputBytes.toLocaleString()} bytes) in ${res.durationMs}ms.`,
        fields: [
          {
            name: 'Protection Layers',
            value: res.layers.join(', ') || 'None',
          },
          {
            name: 'Security Indicators',
            value: indicatorsText,
          },
          {
            name: 'Captured API Calls',
            value:
              res.apiCalls.length > 0
                ? '```lua\n' + res.apiCalls.slice(0, 12).join('\n') + '\n```'
                : 'No runtime API calls triggered in sandbox',
          },
        ],
        deobfResult: res,
        durationMs: Date.now() - start,
      };
    }

    // deobfuscate / sample -> only pure deobfuscated source (no trace)
    const sourceText = res.deobfuscatedCode || '';
    const previewBody =
      sourceText.length > 900
        ? sourceText.slice(0, 900) + '\n-- ... full source attached in deobfuscated.lua'
        : sourceText;

    const showButtons = cmd === 'deobf' || cmd === 'deobfuscate';
    const modeLabel =
      hint === 'auto'
        ? 'Auto-Detect'
        : OBFUSCATOR_OPTIONS.find((o) => o.id === hint)?.label || hint;

    return {
      ok: true,
      command: cmd,
      title: `Deobfuscated · ${res.obfuscator}`,
      summary: `\`${label}\` · Mode: **${modeLabel}** · ${res.inputBytes.toLocaleString()} B → ${res.outputBytes.toLocaleString()} B · ${res.durationMs}ms`,
      fields: [
        {
          name: 'Deobfuscated Lua',
          value: '```lua\n' + (previewBody || '-- Empty output') + '\n```',
        },
      ],
      attachmentName: 'deobfuscated.lua',
      attachmentContent: sourceText,
      deobfResult: res,
      ...(showButtons
        ? {
            sessionId,
            selectedObfuscator: hint,
            buttons: OBFUSCATOR_OPTIONS.map((o) => ({
              id: o.id,
              label: o.label,
              active: o.id === hint,
            })),
          }
        : {}),
      durationMs: Date.now() - start,
    };
  }

  public async updateConfig(opts: {
    prefix?: string;
    toggleCommand?: { name: BotCommandName; enabled: boolean };
    resyncSlash?: boolean;
  }): Promise<BotStatusSnapshot> {
    if (opts.prefix && opts.prefix.trim()) {
      this.prefix = opts.prefix.trim().slice(0, 5);
      this.addLog('info', 'system', `Updated command prefix to "${this.prefix}".`);
    }

    if (opts.toggleCommand) {
      const target = this.commands.find((c) => c.name === opts.toggleCommand!.name);
      if (target) {
        target.enabled = opts.toggleCommand.enabled;
        this.addLog(
          'info',
          'system',
          `Command "${target.name}" ${target.enabled ? 'enabled' : 'disabled'}.`
        );
      }
    }

    if (opts.resyncSlash) {
      if (this.status === 'connected' && this.client?.user && this.client.token) {
        await this.syncSlashCommands(this.client.token, this.client.user.id);
      } else {
        throw new Error('Connect the bot before re-syncing Discord slash commands.');
      }
    }

    this.emit('update', this.getSnapshot());
    return this.getSnapshot();
  }

  public async disconnect(silent = false): Promise<BotStatusSnapshot> {
    if (this.client) {
      await this.client.destroy().catch(() => {});
      this.client = null;
    }
    this.status = 'disconnected';
    this.connectedAt = null;
    this.slashSynced = false;
    this.errorMessage = undefined;
    if (!silent) {
      this.addLog('info', 'gateway', 'Disconnected from Discord Gateway.');
    } else {
      this.emit('update', this.getSnapshot());
    }
    return this.getSnapshot();
  }
}

export const discordBotManager = new DiscordBotManager();
