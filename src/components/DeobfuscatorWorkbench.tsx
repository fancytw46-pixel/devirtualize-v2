import React, { useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileCode2,
  Play,
  ShieldAlert,
  Trash2,
  Upload,
} from 'lucide-react';
import type { DeobfuscateResult, ObfuscatorHint } from '../types/deobfuscator';

const OBFUSCATOR_CHOICES: Array<{ id: ObfuscatorHint; label: string }> = [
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

interface Props {
  code: string;
  onCodeChange: (next: string) => void;
  selectedObfuscator: ObfuscatorHint;
  onSelectObfuscator: (hint: ObfuscatorHint) => void;
  result: DeobfuscateResult | null;
  loading: boolean;
  onRunDeobfuscate: (overrideCode?: string) => void;
  onClearResult?: () => void;
  onLoadQuickSample: (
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
  ) => void;
  sampleLoadingFolder: string | null;
}

type OutputTab = 'reconstructed' | 'ast' | 'envdump' | 'constants' | 'trace';

export const DeobfuscatorWorkbench: React.FC<Props> = ({
  code,
  onCodeChange,
  selectedObfuscator,
  onSelectObfuscator,
  result,
  loading,
  onRunDeobfuscate,
  onClearResult,
  onLoadQuickSample,
  sampleLoadingFolder,
}) => {
  const [activeTab, setActiveTab] = useState<OutputTab>('reconstructed');
  const [copied, setCopied] = useState(false);
  const [constFilter, setConstFilter] = useState<'all' | 'readable' | 'urls'>('readable');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const inputStats = useMemo(() => {
    const bytes = new Blob([code]).size;
    const lines = code ? code.split('\n').length : 0;
    return { bytes, lines };
  }, [code]);

  const displayedCode = useMemo(() => {
    if (!result) return '';
    return activeTab === 'reconstructed'
      ? result.deobfuscatedCode
      : result.reconstructedTraceCode;
  }, [result, activeTab]);

  const filteredConstants = useMemo(() => {
    if (!result) return [];
    if (constFilter === 'urls') {
      return result.constants.filter((c) => c.kind === 'url');
    }
    if (constFilter === 'readable') {
      return result.constants.filter((c) => c.kind !== 'encrypted_binary');
    }
    return result.constants;
  }, [result, constFilter]);

  const envDumpText = useMemo(() => {
    const lines = result?.envDump?.outputLines || [];
    return lines.length > 0 ? lines.join('\n') : '';
  }, [result]);

  const handleCopy = async () => {
    const text =
      activeTab === 'envdump'
        ? envDumpText
        : activeTab === 'constants'
        ? filteredConstants.map((c) => `[${c.index}] (${c.kind}) ${c.value}`).join('\n')
        : activeTab === 'trace'
        ? (result?.apiCalls || []).join('\n')
        : displayedCode;
    if (!text) return;
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  const handleDownload = () => {
    if (!result) return;
    const isEnv = activeTab === 'envdump';
    const content = isEnv ? envDumpText : result.deobfuscatedCode;
    if (!content) return;
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = isEnv ? 'env_output.txt' : 'deobfuscated.lua';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    onCodeChange(text);
    onClearResult?.();
    e.target.value = '';
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Toolbar: Obfuscator Target + Actions + Quick Samples */}
      <div className="flex flex-col border border-slate-800 bg-[#111827] rounded-lg divide-y divide-slate-800/80">
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-slate-400 mr-1 whitespace-nowrap">
              Obfuscator:
            </span>
            <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0B0F17] rounded-md border border-slate-800">
              {OBFUSCATOR_CHOICES.map((opt) => {
                const active = selectedObfuscator === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    disabled={loading}
                    onClick={() => onSelectObfuscator(opt.id)}
                    className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50 ${
                      active
                        ? 'bg-blue-600 text-white'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/70'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <input
              ref={fileInputRef}
              type="file"
              accept=".lua,.luau,.txt"
              onChange={handleFileUpload}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-300 bg-[#161E2E] hover:bg-slate-800 border border-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              Upload Lua
            </button>
            <button
              type="button"
              onClick={() => {
                onCodeChange('');
                onClearResult?.();
              }}
              disabled={!code}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-400 hover:text-slate-200 bg-[#161E2E] hover:bg-slate-800 border border-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-40 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear
            </button>
            <button
              type="button"
              onClick={() => onRunDeobfuscate()}
              disabled={loading || !code.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              {loading ? 'Deobfuscating...' : 'Deobfuscate'}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 px-4 py-2.5 bg-[#0E131E]/60">
          <span className="text-xs font-medium text-slate-500 mr-1.5 whitespace-nowrap">
            Samples:
          </span>
          {(
            [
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
            ] as const
          ).map((folder) => (
            <button
              key={folder}
              type="button"
              disabled={sampleLoadingFolder !== null}
              onClick={() => onLoadQuickSample(folder)}
              className="px-2.5 py-1 text-xs font-medium text-slate-300 bg-[#161E2E] hover:bg-slate-800 border border-slate-800 rounded transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
            >
              {sampleLoadingFolder === folder ? `Loading ${folder}...` : folder}
            </button>
          ))}
        </div>
      </div>

      {/* Analysis Summary Strip (unboxed clean metadata) */}
      {result && (
        <div className="flex flex-wrap items-center justify-between gap-4 border border-slate-800 bg-[#111827] px-4 py-3 rounded-lg">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            <span
              className={`font-semibold ${
                result.success ? 'text-emerald-400' : 'text-red-400'
              }`}
            >
              {result.success ? 'Deobfuscated' : 'Parse Error'}
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-medium text-slate-100">{result.obfuscator}</span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-400">
              {result.durationMs} ms
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-400">
              {result.stats.poolCount} pool constants
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-400">
              {result.stats.foldedExpressions.toLocaleString()} folded ops
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-400">
              {result.stats.inlinedLookups.toLocaleString()} inlined lookups
            </span>
          </div>
          {result.layers.length > 0 && (
            <div className="text-xs text-slate-400 truncate max-w-xl">
              {result.layers.join(' · ')}
            </div>
          )}
        </div>
      )}

      {/* Split Editor & Output */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 items-stretch">
        {/* Left: Input Lua */}
        <div className="flex flex-col border border-slate-800 bg-[#111827] rounded-lg overflow-hidden min-h-[540px]">
          <div className="flex items-center justify-between px-4 py-3 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <FileCode2 className="w-4 h-4 text-slate-400" />
              <h2 className="text-sm font-semibold text-slate-100">Obfuscated Lua Input</h2>
            </div>
            <div className="text-xs font-mono tabular-nums text-slate-400">
              {inputStats.lines.toLocaleString()} lines · {(inputStats.bytes / 1024).toFixed(1)} KB
            </div>
          </div>
          <textarea
            value={code}
            onChange={(e) => onCodeChange(e.target.value)}
            spellCheck={false}
            placeholder="Paste WeAreDevs, Prometheus, IronBrew2, LuaObfuscator, MoonVeil, MoonSec, or PSU Lua script here, or click a preset above..."
            className="flex-1 w-full bg-[#0B0F17] p-4 font-mono text-xs leading-6 text-slate-200 placeholder:text-slate-600 resize-none focus:outline-none"
          />
        </div>

        {/* Right: Deobfuscated Output */}
        <div className="flex flex-col border border-slate-800 bg-[#111827] rounded-lg overflow-hidden min-h-[540px]">
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 border-b border-slate-800">
            <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0B0F17] rounded-md border border-slate-800">
              {(
                [
                  ['reconstructed', 'Deobfuscated Source'],
                  ['ast', 'Transformed AST'],
                  ['envdump', `Env Output (${result?.envDump?.outputLines?.length || 0})`],
                  ['constants', `Constants (${result?.constants.length || 0})`],
                  ['trace', `Security (${result?.securityIndicators.length || 0})`],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setActiveTab(key)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    activeTab === key
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleCopy}
                disabled={!result?.success}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-300 bg-[#161E2E] hover:bg-slate-800 border border-slate-800 rounded transition-colors whitespace-nowrap shrink-0 disabled:opacity-40 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
              <button
                type="button"
                onClick={handleDownload}
                disabled={!result?.success}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-300 bg-[#161E2E] hover:bg-slate-800 border border-slate-800 rounded transition-colors whitespace-nowrap shrink-0 disabled:opacity-40 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                {activeTab === 'envdump' ? 'Save .txt' : 'Save .lua'}
              </button>
            </div>
          </div>

          <div className="flex-1 bg-[#0B0F17] overflow-auto">
            {!result && !loading && (
              <div className="h-full flex flex-col items-center justify-center text-center p-8 gap-3">
                <p className="text-sm font-medium text-slate-300">
                  Selected obfuscator:{' '}
                  <span className="text-blue-400">
                    {OBFUSCATOR_CHOICES.find((o) => o.id === selectedObfuscator)?.label || 'Auto-Detect'}
                  </span>
                </p>
                <p className="text-xs text-slate-500 max-w-md">
                  Choose an obfuscator above (or Auto-Detect if unsure), then click Deobfuscate to unpack the string pool, XOR/VM layers, and runtime environment output.
                </p>
                {code.trim() && (
                  <button
                    type="button"
                    onClick={() => onRunDeobfuscate()}
                    className="mt-1 inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" />
                    Deobfuscate Now
                  </button>
                )}
              </div>
            )}

            {loading && (
              <div className="p-5 space-y-3">
                <div className="h-4 w-2/3 bg-slate-800/70 rounded animate-pulse" />
                <div className="h-4 w-1/2 bg-slate-800/70 rounded animate-pulse" />
                <div className="h-4 w-5/6 bg-slate-800/70 rounded animate-pulse" />
                <div className="h-4 w-3/4 bg-slate-800/70 rounded animate-pulse" />
              </div>
            )}

            {result && !result.success && !loading && (
              <div className="p-5 text-sm text-red-400 font-mono">
                {result.error}
              </div>
            )}

            {result && result.success && !loading && (
              <>
                {(activeTab === 'reconstructed' || activeTab === 'ast') && (
                  <pre className="p-4 font-mono text-xs leading-6 text-slate-200 whitespace-pre-wrap break-words">
                    {displayedCode}
                  </pre>
                )}

                {activeTab === 'envdump' && (
                  <pre className="p-4 font-mono text-xs leading-6 text-slate-200 whitespace-pre-wrap break-words">
                    {envDumpText || '-- No runtime output emitted during sandbox execution.'}
                  </pre>
                )}

                {activeTab === 'constants' && (
                  <div className="p-4 flex flex-col gap-4">
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex items-center gap-1 p-1 bg-[#111827] rounded-md border border-slate-800">
                        {(
                          [
                            ['readable', 'Readable Strings'],
                            ['urls', `URLs (${result.urls.length})`],
                            ['all', `All Pool (${result.constants.length})`],
                          ] as const
                        ).map(([k, label]) => (
                          <button
                            key={k}
                            type="button"
                            onClick={() => setConstFilter(k)}
                            className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer ${
                              constFilter === k
                                ? 'bg-blue-600 text-white'
                                : 'text-slate-400 hover:text-slate-200'
                            }`}
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                      {result.decryptedRuntimeStrings.length > 0 && (
                        <span className="text-xs text-slate-400 font-mono tabular-nums">
                          {result.decryptedRuntimeStrings.length} runtime decrypted
                        </span>
                      )}
                    </div>

                    <div className="border border-slate-800 rounded-md overflow-hidden">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b border-slate-800 bg-[#111827] text-slate-400">
                            <th className="py-2 px-3 font-medium w-16">#</th>
                            <th className="py-2 px-3 font-medium w-32">Kind</th>
                            <th className="py-2 px-3 font-medium">Decoded Value</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 font-mono">
                          {filteredConstants.slice(0, 200).map((entry) => (
                            <tr key={`${entry.index}-${entry.kind}`} className="hover:bg-slate-900/60">
                              <td className="py-2 px-3 text-slate-500 tabular-nums">{entry.index}</td>
                              <td className="py-2 px-3 text-slate-400">{entry.kind}</td>
                              <td className="py-2 px-3 text-slate-200 break-all">{entry.value}</td>
                            </tr>
                          ))}
                          {filteredConstants.length === 0 && (
                            <tr>
                              <td colSpan={3} className="py-6 text-center text-slate-500 font-sans">
                                No matching constants in this filter.
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {activeTab === 'trace' && (
                  <div className="p-4 flex flex-col gap-5">
                    {result.securityIndicators.length > 0 && (
                      <div>
                        <h3 className="text-xs font-semibold text-slate-300 mb-2 flex items-center gap-1.5">
                          <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                          Security Indicators
                        </h3>
                        <div className="border border-slate-800 rounded-md divide-y divide-slate-800">
                          {result.securityIndicators.map((ind, idx) => (
                            <div key={idx} className="px-3 py-2.5 text-xs flex flex-col gap-1">
                              <div className="flex items-center gap-2">
                                <span
                                  className={`font-semibold uppercase ${
                                    ind.severity === 'high'
                                      ? 'text-red-400'
                                      : ind.severity === 'medium'
                                      ? 'text-amber-400'
                                      : 'text-blue-400'
                                  }`}
                                >
                                  {ind.severity}
                                </span>
                                <span className="text-slate-600" aria-hidden="true">·</span>
                                <span className="font-medium text-slate-200">{ind.category}</span>
                              </div>
                              <div className="font-mono text-slate-400 break-all">{ind.detail}</div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    <div>
                      <h3 className="text-xs font-semibold text-slate-300 mb-2">
                        Captured API Calls ({result.apiCalls.length})
                      </h3>
                      {result.apiCalls.length > 0 ? (
                        <pre className="p-3 border border-slate-800 rounded-md bg-[#111827] font-mono text-xs leading-6 text-slate-200 whitespace-pre-wrap break-all">
                          {result.apiCalls.join('\n')}
                        </pre>
                      ) : (
                        <p className="text-xs text-slate-500">
                          No runtime API calls were emitted during sandboxed evaluation.
                          {result.stats.sandboxError ? ` (${result.stats.sandboxError})` : ''}
                        </p>
                      )}
                    </div>

                    {result.decryptedRuntimeStrings.length > 0 && (
                      <div>
                        <h3 className="text-xs font-semibold text-slate-300 mb-2">
                          Runtime & Concatenated Strings ({result.decryptedRuntimeStrings.length})
                        </h3>
                        <div className="border border-slate-800 rounded-md bg-[#111827] p-3 font-mono text-xs text-slate-300 space-y-1">
                          {result.decryptedRuntimeStrings.map((s, i) => (
                            <div key={i} className="break-all">
                              {s}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
