import React, { useCallback, useEffect, useState } from 'react';
import {
  Bot,
  Code2,
  FolderGit2,
  Menu,
  Terminal,
  X,
} from 'lucide-react';
import { BotCommandsPanel } from './components/BotCommandsPanel';
import { DeobfuscatorWorkbench } from './components/DeobfuscatorWorkbench';
import { LiveBotPanel } from './components/LiveBotPanel';
import { SamplesBrowser } from './components/SamplesBrowser';
import type { BotStatusSnapshot, DeobfuscateResult, ObfuscatorHint } from './types/deobfuscator';

type NavSection = 'workbench' | 'samples' | 'bot' | 'commands';

const INITIAL_BOT_STATUS: BotStatusSnapshot = {
  status: 'disconnected',
  hasEnvToken: false,
  botUser: null,
  prefix: '.',
  slashSynced: false,
  slashCommandCount: 0,
  pingMs: null,
  uptimeSeconds: 0,
  connectedAt: null,
  guilds: [],
  commands: [],
  logs: [],
};

const QUICK_SAMPLE_PATHS: Record<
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
  | 'PSU-5.0',
  string
> = {
  WeAreDevs: 'Prometheus/WeAreDevs/0003d9e06049f5ed.lua',
  Weak: 'Prometheus/Weak/a3437f4f1d903603.lua',
  Medium: 'Prometheus/Medium/005c846f519dedbb.lua',
  Strong: 'Prometheus/Strong/018839c8301ad17d.lua',
  unknown: 'Prometheus/unknown/0cb3db9bc3fa57f1.lua',
  IronBrew2: 'IronBrew2/0052224cca3e5836.lua',
  ChaoticGood: 'LuaObfuscator/ChaoticGood/009519f1ac1d6c08.lua',
  ChaoticEvil: 'LuaObfuscator/ChaoticEvil/17893787171525fa.lua',
  'MoonVeil-1.4.5': 'MoonVeil/v1.4.5/0194972669a322d2.lua',
  'MoonVeil-2.0.26': 'MoonVeil/2.0.26/e1602123afa08e6a.lua',
  'MoonSec-V2': 'MoonSec/V2/0165d0a7afe68fd0.lua',
  'MoonSec-V3': 'MoonSec/V3/000a52d75667a3ad.lua',
  'PSU-4.5': 'PSU/v4.5A/03c4a7eae0abf041.lua',
  'PSU-5.0': 'PSU/v5.0A/4b2057eb1d6bc0d4.lua',
};

const SECTION_META: Record<NavSection, { title: string; breadcrumb: string }> = {
  workbench: { title: 'Deobfuscator Workbench', breadcrumb: 'Workspace / Deobfuscator' },
  samples: { title: 'Prometheus, IronBrew2, LuaObfuscator, MoonVeil, MoonSec & PSU Samples', breadcrumb: 'Workspace / Samples' },
  bot: { title: 'Live Discord Bot Connection', breadcrumb: 'Workspace / Live Discord Bot' },
  commands: { title: 'Connected Bot Commands', breadcrumb: 'Workspace / Bot Commands' },
};

export default function App() {
  const [section, setSection] = useState<NavSection>('workbench');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [code, setCode] = useState('');
  const [selectedObfuscator, setSelectedObfuscator] = useState<ObfuscatorHint>('auto');
  const [deobfResult, setDeobfResult] = useState<DeobfuscateResult | null>(null);
  const [deobfLoading, setDeobfLoading] = useState(false);
  const [sampleLoadingFolder, setSampleLoadingFolder] = useState<string | null>(null);

  const [botStatus, setBotStatus] = useState<BotStatusSnapshot>(INITIAL_BOT_STATUS);

  const refreshBotStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/bot/status');
      if (res.ok) {
        const json = (await res.json()) as BotStatusSnapshot;
        setBotStatus(json);
      }
    } catch {
      // Ignore transient network errors
    }
  }, []);

  useEffect(() => {
    refreshBotStatus();

    const eventSource = new EventSource('/api/bot/events');
    eventSource.onmessage = (event) => {
      try {
        const snapshot = JSON.parse(event.data) as BotStatusSnapshot;
        setBotStatus(snapshot);
      } catch {
        // Ignore malformed SSE keepalive/frame
      }
    };
    return () => {
      eventSource.close();
    };
  }, [refreshBotStatus]);

  const runDeobfuscate = useCallback(
    async (overrideCode?: string, overrideObfuscator?: ObfuscatorHint) => {
      const targetCode = overrideCode !== undefined ? overrideCode : code;
      const targetObf = overrideObfuscator ?? selectedObfuscator;
      if (!targetCode.trim()) return;
      setDeobfLoading(true);
      try {
        const res = await fetch('/api/deobfuscate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ code: targetCode, obfuscator: targetObf }),
        });
        const json = (await res.json()) as DeobfuscateResult;
        setDeobfResult(json);
      } catch (err: any) {
        setDeobfResult({
          success: false,
          error: err?.message || 'Request failed',
          obfuscator: 'Plain Lua',
          layers: [],
          durationMs: 0,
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
        });
      } finally {
        setDeobfLoading(false);
      }
    },
    [code, selectedObfuscator]
  );

  const handleSelectObfuscator = useCallback((hint: ObfuscatorHint) => {
    setSelectedObfuscator(hint);
  }, []);

  const loadSamplePath = useCallback(async (samplePath: string, folderLabel?: string) => {
    setSampleLoadingFolder(folderLabel || 'sample');
    try {
      const res = await fetch(`/api/samples/raw?path=${encodeURIComponent(samplePath)}`);
      const json = await res.json();
      if (res.ok && typeof json.code === 'string') {
        setCode(json.code);
        setDeobfResult(null);
        setSection('workbench');
      }
    } finally {
      setSampleLoadingFolder(null);
    }
  }, []);

  const handleLoadQuickSample = useCallback(
    async (
      folder:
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
        | 'PSU-5.0'
    ) => {
      await loadSamplePath(QUICK_SAMPLE_PATHS[folder], folder);
    },
    [loadSamplePath]
  );

  // Load initial WeAreDevs sample cleanly once on startup
  useEffect(() => {
    loadSamplePath(QUICK_SAMPLE_PATHS.WeAreDevs, 'WeAreDevs').catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const navItems: Array<{ id: NavSection; label: string; icon: React.ReactNode }> = [
    { id: 'workbench', label: 'Deobfuscator', icon: <Code2 className="w-4 h-4" /> },
    { id: 'samples', label: 'Sample Corpus', icon: <FolderGit2 className="w-4 h-4" /> },
    { id: 'bot', label: 'Live Discord Bot', icon: <Bot className="w-4 h-4" /> },
    { id: 'commands', label: 'Bot Commands', icon: <Terminal className="w-4 h-4" /> },
  ];

  const isBotConnected = botStatus.status === 'connected';

  return (
    <div className="min-h-screen bg-[#0B0F17] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden md:flex md:w-[252px] md:shrink-0 md:flex-col border-r border-slate-800 bg-[#0E131E]">
        <div className="h-14 px-5 flex items-center border-b border-slate-800">
          <span className="font-display text-base font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0">
            DeobfBot Studio
          </span>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'bg-blue-600/15 text-blue-400 border border-blue-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                }`}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Live Discord Bot Status Summary */}
        <div className="p-4 border-t border-slate-800 text-xs space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-slate-400 font-medium">Discord Gateway</span>
            <span
              className={`font-medium ${
                isBotConnected
                  ? 'text-emerald-400'
                  : botStatus.status === 'error'
                  ? 'text-red-400'
                  : 'text-slate-400'
              }`}
            >
              {isBotConnected ? 'Connected' : botStatus.status === 'connecting' ? 'Connecting' : 'Offline'}
            </span>
          </div>
          {botStatus.botUser ? (
            <div className="text-slate-300 font-mono truncate">
              {botStatus.botUser.tag}
            </div>
          ) : (
            <div className="text-slate-500">
              No bot token connected
            </div>
          )}
          <div className="text-slate-500 font-mono tabular-nums">
            {botStatus.commands.filter((c) => c.enabled).length} commands active · prefix {botStatus.prefix}
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 md:hidden flex">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-50 w-64 bg-[#0E131E] border-r border-slate-800 flex flex-col">
            <div className="h-14 px-4 flex items-center justify-between border-b border-slate-800">
              <span className="font-display text-base font-bold text-slate-100">
                DeobfBot Studio
              </span>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                className="p-1.5 text-slate-400 hover:text-slate-200"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="p-3 space-y-1">
              {navItems.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setSection(item.id);
                    setMobileNavOpen(false);
                  }}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors ${
                    section === item.id
                      ? 'bg-blue-600/15 text-blue-400'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              ))}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb on left, 1 primary action on right */}
        <header className="h-14 px-4 sm:px-6 border-b border-slate-800 bg-[#0E131E] flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="md:hidden p-1.5 text-slate-400 hover:text-slate-100"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-sm font-medium text-slate-300 truncate">
              {SECTION_META[section].breadcrumb}
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {section !== 'bot' ? (
              <button
                type="button"
                onClick={() => setSection('bot')}
                className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {isBotConnected ? 'Manage Live Bot' : 'Connect Discord Bot'}
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setSection('workbench')}
                className="px-4 py-2 text-xs font-semibold text-slate-100 bg-[#161E2E] hover:bg-slate-800 border border-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Open Deobfuscator
              </button>
            )}
          </div>
        </header>

        {/* Viewport */}
        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          <div className="mb-5">
            <h1 className="font-display text-xl font-semibold text-slate-100">
              {SECTION_META[section].title}
            </h1>
          </div>

          {section === 'workbench' && (
            <DeobfuscatorWorkbench
              code={code}
              onCodeChange={setCode}
              selectedObfuscator={selectedObfuscator}
              onSelectObfuscator={handleSelectObfuscator}
              result={deobfResult}
              loading={deobfLoading}
              onRunDeobfuscate={runDeobfuscate}
              onClearResult={() => setDeobfResult(null)}
              onLoadQuickSample={handleLoadQuickSample}
              sampleLoadingFolder={sampleLoadingFolder}
            />
          )}

          {section === 'samples' && (
            <SamplesBrowser
              onSelectSample={(samplePath) => {
                loadSamplePath(samplePath).catch(() => {});
              }}
            />
          )}

          {section === 'bot' && (
            <LiveBotPanel
              botStatus={botStatus}
              onRefresh={refreshBotStatus}
            />
          )}

          {section === 'commands' && (
            <BotCommandsPanel
              botStatus={botStatus}
              workbenchCode={code}
              onRefresh={refreshBotStatus}
            />
          )}
        </main>
      </div>
    </div>
  );
}
