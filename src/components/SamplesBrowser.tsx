import React, { useEffect, useState } from 'react';
import { ArrowUpRight, FlaskConical, Play, Search } from 'lucide-react';
import type { SampleFileItem } from '../types/deobfuscator';

interface BatchResultItem {
  folder: string;
  sample: string;
  path: string;
  size: number;
  success: boolean;
  obfuscator: string;
  layers: string[];
  durationMs: number;
  stats: {
    poolCount: number;
    readablePoolCount: number;
    foldedExpressions: number;
    inlinedLookups: number;
    sandboxCalls: number;
  };
  apiCalls: string[];
}

interface Props {
  onSelectSample: (samplePath: string) => void;
}

const FOLDERS: Array<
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
> = [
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
];

function formatFolderLabel(folder: (typeof FOLDERS)[number]): string {
  if (folder === 'IronBrew2') return 'IronBrew2';
  if (folder === 'ChaoticGood' || folder === 'ChaoticEvil') return `LuaObfuscator / ${folder}`;
  if (folder === 'MoonVeil-1.4.5') return 'MoonVeil / v1.4.5';
  if (folder === 'MoonVeil-2.0.26') return 'MoonVeil / 2.0.26';
  if (folder === 'MoonSec-V2') return 'MoonSec / V2';
  if (folder === 'MoonSec-V3') return 'MoonSec / V3';
  if (folder === 'PSU-4.5') return 'PSU / v4.5A';
  if (folder === 'PSU-5.0') return 'PSU / v5.0A';
  return `Prometheus / ${folder}`;
}

export const SamplesBrowser: React.FC<Props> = ({ onSelectSample }) => {
  const [activeFolder, setActiveFolder] = useState<(typeof FOLDERS)[number]>('WeAreDevs');
  const [search, setSearch] = useState('');
  const [items, setItems] = useState<SampleFileItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [batchLoading, setBatchLoading] = useState(false);
  const [batchResults, setBatchResults] = useState<BatchResultItem[] | null>(null);
  const [batchError, setBatchError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      setLoading(true);
      setError(null);
      try {
        const params = new URLSearchParams({
          folder: activeFolder,
          limit: '80',
          ...(search.trim() ? { q: search.trim() } : {}),
        });
        const res = await fetch(`/api/samples/list?${params.toString()}`);
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || 'Failed to fetch samples');
        if (!cancelled) {
          setItems(json.items || []);
          setTotal(json.total || 0);
        }
      } catch (err: any) {
        if (!cancelled) setError(err?.message || 'Unable to load GitHub samples');
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    const timer = setTimeout(load, 150);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [activeFolder, search]);

  const handleBatchTest = async () => {
    setBatchLoading(true);
    setBatchError(null);
    try {
      const res = await fetch('/api/samples/batch-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ folders: FOLDERS }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Batch suite failed');
      setBatchResults(json.results || []);
    } catch (err: any) {
      setBatchError(err?.message || 'Batch suite failed');
    } finally {
      setBatchLoading(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Header Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4 border border-slate-800 bg-[#111827] p-4 rounded-lg">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            Prometheus, IronBrew2, LuaObfuscator, MoonVeil, MoonSec & PSU Sample Corpus
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Live files from terrorlua/obfuscator-samples across all 14 supported obfuscator categories (including MoonVeil v1.4.5/2.0.26, MoonSec V2/V3 & PSU 4.5/5.0)
          </p>
        </div>

        <button
          type="button"
          onClick={handleBatchTest}
          disabled={batchLoading}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
        >
          <FlaskConical className="w-3.5 h-3.5" />
          {batchLoading ? 'Testing All 14 Presets...' : 'Test All 14 Presets'}
        </button>
      </div>

      {/* Batch Test Results */}
      {batchError && (
        <div className="border border-red-900/60 bg-red-950/30 px-4 py-3 rounded-lg text-xs text-red-300">
          {batchError}
        </div>
      )}

      {batchResults && (
        <div className="border border-slate-800 bg-[#111827] rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">
              14-Category Deobfuscation Verification
            </h3>
            <span className="text-xs text-slate-400 font-mono tabular-nums">
              {batchResults.filter((r) => r.success).length}/{batchResults.length} passed
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#0B0F17] text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Folder</th>
                  <th className="py-2.5 px-4 font-medium">Sample</th>
                  <th className="py-2.5 px-4 font-medium">Detected Family</th>
                  <th className="py-2.5 px-4 font-medium text-right">Pool</th>
                  <th className="py-2.5 px-4 font-medium text-right">Folded Ops</th>
                  <th className="py-2.5 px-4 font-medium text-right">Duration</th>
                  <th className="py-2.5 px-4 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {batchResults.map((row) => (
                  <tr key={row.path} className="hover:bg-slate-900/50">
                    <td className="py-2.5 px-4 font-medium text-slate-200">{row.folder}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-300">{row.sample}</td>
                    <td className="py-2.5 px-4 text-slate-300">{row.obfuscator}</td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-300">
                      {row.stats.poolCount}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-300">
                      {row.stats.foldedExpressions.toLocaleString()}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-400">
                      {row.durationMs} ms
                    </td>
                    <td className="py-2.5 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => onSelectSample(row.path)}
                        className="text-blue-400 hover:text-blue-300 font-medium whitespace-nowrap cursor-pointer"
                      >
                        Open
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#111827] border border-slate-800 rounded-lg">
          {FOLDERS.map((folder) => (
            <button
              key={folder}
              type="button"
              onClick={() => setActiveFolder(folder)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeFolder === folder
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {folder}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={`Search in ${activeFolder}...`}
            className="w-full bg-[#111827] border border-slate-800 rounded-md pl-8 pr-3 py-2 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
          />
        </div>
      </div>

      {/* File Table */}
      <div className="border border-slate-800 bg-[#111827] rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between text-xs text-slate-400">
          <span>{formatFolderLabel(activeFolder)}</span>
          <span className="font-mono tabular-nums">
            Showing {items.length} of {total} samples
          </span>
        </div>

        {error && (
          <div className="p-6 text-xs text-red-400">{error}</div>
        )}

        {loading && (
          <div className="p-4 space-y-2.5">
            {Array.from({ length: 6 }).map((_, i) => (
              <div key={i} className="h-9 bg-slate-800/50 rounded animate-pulse" />
            ))}
          </div>
        )}

        {!loading && !error && (
          <div className="overflow-x-auto max-h-[480px] overflow-y-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="sticky top-0 bg-[#0B0F17] border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2.5 px-4 font-medium">File</th>
                  <th className="py-2.5 px-4 font-medium">Repository Path</th>
                  <th className="py-2.5 px-4 font-medium text-right">Size</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((item) => (
                  <tr key={item.path} className="hover:bg-slate-900/60 h-10">
                    <td className="py-2 px-4 font-mono text-slate-200">{item.name}</td>
                    <td className="py-2 px-4 font-mono text-slate-400">{item.path}</td>
                    <td className="py-2 px-4 font-mono tabular-nums text-right text-slate-400">
                      {(item.size / 1024).toFixed(1)} KB
                    </td>
                    <td className="py-2 px-4 text-right">
                      <div className="inline-flex items-center gap-3">
                        <a
                          href={item.htmlUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-200 whitespace-nowrap"
                        >
                          GitHub
                          <ArrowUpRight className="w-3 h-3" />
                        </a>
                        <button
                          type="button"
                          onClick={() => onSelectSample(item.path)}
                          className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300 font-medium whitespace-nowrap cursor-pointer"
                        >
                          <Play className="w-3 h-3" />
                          Deobfuscate
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {items.length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-slate-500">
                      No matching samples found in {formatFolderLabel(activeFolder)}.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
