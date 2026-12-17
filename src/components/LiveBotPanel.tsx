import React, { useState } from 'react';
import { Bot, Eye, EyeOff, KeyRound, Power, PowerOff, RefreshCw, Server } from 'lucide-react';
import type { BotStatusSnapshot } from '../types/deobfuscator';

interface Props {
  botStatus: BotStatusSnapshot;
  onRefresh: () => void;
}

export const LiveBotPanel: React.FC<Props> = ({ botStatus, onRefresh }) => {
  const [token, setToken] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [prefix, setPrefix] = useState(botStatus.prefix || '.');
  const [autoSyncSlash, setAutoSyncSlash] = useState(true);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const handleConnect = async (useEnvToken = false) => {
    setBusy(true);
    setActionError(null);
    try {
      const res = await fetch('/api/bot/connect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token: useEnvToken ? undefined : token,
          useEnvToken,
          prefix,
          autoSyncSlash,
        }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Connection failed');
      setToken(''); // Clear token from client memory immediately after server login
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Failed to connect Discord bot');
    } finally {
      setBusy(false);
    }
  };

  const handleDisconnect = async () => {
    setBusy(true);
    setActionError(null);
    try {
      await fetch('/api/bot/disconnect', { method: 'POST' });
      onRefresh();
    } finally {
      setBusy(false);
    }
  };

  const handleUpdatePrefix = async () => {
    setBusy(true);
    setActionError(null);
    try {
      const res = await fetch('/api/bot/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prefix }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to update prefix');
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Update failed');
    } finally {
      setBusy(false);
    }
  };

  const handleResyncSlash = async () => {
    setBusy(true);
    setActionError(null);
    try {
      const res = await fetch('/api/bot/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ resyncSlash: true }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to sync slash commands');
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Sync failed');
    } finally {
      setBusy(false);
    }
  };

  const isConnected = botStatus.status === 'connected';

  return (
    <div className="flex flex-col gap-5">
      {/* Top Grid: Connection Form + Active Bot Identity */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {/* Left: Gateway Connection Controls */}
        <div className="lg:col-span-7 border border-slate-800 bg-[#111827] rounded-lg p-5 flex flex-col justify-between gap-5">
          <div>
            <div className="flex items-center justify-between gap-4 mb-4">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  Live Discord Bot Gateway
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Connect your Discord Bot Token to activate all slash and prefix deobfuscator commands in your servers.
                </p>
              </div>
              <div className="flex items-center gap-2 text-xs font-medium shrink-0">
                {isConnected ? (
                  <>
                    <span className="w-2 h-2 rounded-full bg-emerald-500" />
                    <span className="text-emerald-400">Connected</span>
                  </>
                ) : botStatus.status === 'connecting' ? (
                  <span className="text-amber-400">Connecting...</span>
                ) : botStatus.status === 'error' ? (
                  <span className="text-red-400">Connection Error</span>
                ) : (
                  <span className="text-slate-400">Disconnected</span>
                )}
              </div>
            </div>

            <div className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Discord Bot Token
                </label>
                <div className="flex gap-2">
                  <div className="relative flex-1">
                    <KeyRound className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type={showToken ? 'text' : 'password'}
                      value={token}
                      onChange={(e) => setToken(e.target.value)}
                      placeholder={
                        isConnected
                          ? 'Connected in server memory (enter new token to switch bots)'
                          : 'Paste bot token from Discord Developer Portal'
                      }
                      autoComplete="off"
                      className="w-full bg-[#0B0F17] border border-slate-800 rounded-md pl-9 pr-10 py-2 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                    />
                    <button
                      type="button"
                      onClick={() => setShowToken((v) => !v)}
                      aria-label={showToken ? 'Hide token' : 'Show token'}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300 cursor-pointer"
                    >
                      {showToken ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>
                <p className="text-[11px] text-slate-500 mt-1.5">
                  Held strictly in server process memory for the active session; never persisted to browser storage.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Prefix Command Trigger
                  </label>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={prefix}
                      maxLength={5}
                      onChange={(e) => setPrefix(e.target.value)}
                      className="w-24 bg-[#0B0F17] border border-slate-800 rounded-md px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-blue-500"
                    />
                    {isConnected && (
                      <button
                        type="button"
                        onClick={handleUpdatePrefix}
                        disabled={busy}
                        className="px-3 py-2 text-xs font-medium text-slate-200 bg-[#161E2E] hover:bg-slate-800 border border-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        Update Prefix
                      </button>
                    )}
                  </div>
                </div>

                <div className="flex items-end pb-2">
                  <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={autoSyncSlash}
                      onChange={(e) => setAutoSyncSlash(e.target.checked)}
                      className="rounded border-slate-700 bg-[#0B0F17] text-blue-600 focus:ring-blue-500"
                    />
                    Auto-register all 11 Slash Commands on connect
                  </label>
                </div>
              </div>

              {(actionError || botStatus.error) && (
                <div className="border border-red-900/60 bg-red-950/30 px-3 py-2.5 rounded-md text-xs text-red-300">
                  {actionError || botStatus.error}
                </div>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={() => handleConnect(false)}
              disabled={busy || !token.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
            >
              <Power className="w-3.5 h-3.5" />
              {busy ? 'Connecting...' : isConnected ? 'Reconnect Token' : 'Connect Live Bot'}
            </button>

            {botStatus.hasEnvToken && (
              <button
                type="button"
                onClick={() => handleConnect(true)}
                disabled={busy}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-[#161E2E] hover:bg-slate-800 border border-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Connect Env Secret
              </button>
            )}

            {isConnected && (
              <>
                <button
                  type="button"
                  onClick={handleResyncSlash}
                  disabled={busy}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-[#161E2E] hover:bg-slate-800 border border-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Sync Slash Commands
                </button>
                <button
                  type="button"
                  onClick={handleDisconnect}
                  disabled={busy}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-red-300 bg-red-950/30 hover:bg-red-950/60 border border-red-900/50 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ml-auto"
                >
                  <PowerOff className="w-3.5 h-3.5" />
                  Disconnect
                </button>
              </>
            )}
          </div>
        </div>

        {/* Right: Connected Bot Identity & Servers */}
        <div className="lg:col-span-5 border border-slate-800 bg-[#111827] rounded-lg p-5 flex flex-col justify-between gap-4">
          {botStatus.botUser ? (
            <>
              <div className="flex items-center gap-3.5">
                {botStatus.botUser.avatarUrl ? (
                  <img
                    src={botStatus.botUser.avatarUrl}
                    alt={botStatus.botUser.username}
                    referrerPolicy="no-referrer"
                    className="w-12 h-12 rounded-lg border border-slate-800 object-cover"
                  />
                ) : (
                  <div className="w-12 h-12 rounded-lg border border-slate-800 bg-[#161E2E] flex items-center justify-center">
                    <Bot className="w-6 h-6 text-blue-400" />
                  </div>
                )}
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-slate-100 truncate">
                    {botStatus.botUser.tag}
                  </div>
                  <div className="text-xs font-mono text-slate-400 truncate">
                    ID: {botStatus.botUser.id}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3 border-y border-slate-800 py-3">
                <div>
                  <div className="text-[11px] text-slate-400">Gateway Ping</div>
                  <div className="text-sm font-mono tabular-nums font-semibold text-slate-100 mt-0.5">
                    {botStatus.pingMs !== null ? `${botStatus.pingMs} ms` : '—'}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Slash Synced</div>
                  <div className="text-sm font-mono tabular-nums font-semibold text-slate-100 mt-0.5">
                    {botStatus.slashSynced ? `${botStatus.slashCommandCount} cmds` : 'Pending'}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Servers</div>
                  <div className="text-sm font-mono tabular-nums font-semibold text-slate-100 mt-0.5">
                    {botStatus.guilds.length}
                  </div>
                </div>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-300 mb-2 flex items-center gap-1.5">
                  <Server className="w-3.5 h-3.5 text-slate-400" />
                  Connected Servers
                </div>
                {botStatus.guilds.length > 0 ? (
                  <div className="max-h-36 overflow-y-auto divide-y divide-slate-800/70 border border-slate-800 rounded-md bg-[#0B0F17]">
                    {botStatus.guilds.map((g) => (
                      <div
                        key={g.id}
                        className="px-3 py-2 flex items-center justify-between text-xs"
                      >
                        <span className="text-slate-200 truncate">{g.name}</span>
                        <span className="font-mono tabular-nums text-slate-400 shrink-0 ml-2">
                          {g.memberCount.toLocaleString()} members
                        </span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-500">
                    No servers joined yet. Invite this bot with scopes <code className="text-slate-300">bot</code> and <code className="text-slate-300">applications.commands</code>.
                  </p>
                )}
              </div>
            </>
          ) : (
            <div className="h-full flex flex-col justify-center gap-3">
              <div className="w-10 h-10 rounded-lg border border-slate-800 bg-[#161E2E] flex items-center justify-center">
                <Bot className="w-5 h-5 text-slate-400" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-slate-200">
                  No Bot Connected
                </h3>
                <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                  Paste your Discord bot token on the left to bring your bot online. Once connected, all 11 bot commands automatically bind to both Slash (<code className="text-slate-300">/deobf</code>) and Prefix (<code className="text-slate-300">{botStatus.prefix}deobf</code>) listeners.
                </p>
              </div>
              <div className="text-xs text-slate-500 border-t border-slate-800 pt-3 space-y-1">
                <div>Required OAuth2 Scopes: <span className="font-mono text-slate-300">bot, applications.commands</span></div>
                <div>Bot Permissions: <span className="font-mono text-slate-300">Send Messages, Attach Files, Embed Links</span></div>
                <div>Optional Intent: <span className="font-mono text-slate-300">Message Content Intent</span> (for {botStatus.prefix}prefix commands)</div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Live SSE Gateway & Command Activity Log */}
      <div className="border border-slate-800 bg-[#111827] rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100">
            Live Bot Activity Stream
          </h3>
          <span className="text-xs font-mono tabular-nums text-slate-400">
            {botStatus.logs.length} events
          </span>
        </div>

        <div className="max-h-80 overflow-y-auto bg-[#0B0F17] divide-y divide-slate-800/60">
          {botStatus.logs.map((entry) => (
            <div
              key={entry.id}
              className="px-4 py-2.5 flex flex-wrap items-baseline justify-between gap-2 text-xs"
            >
              <div className="flex flex-wrap items-baseline gap-2.5 min-w-0">
                <span className="font-mono tabular-nums text-slate-500 shrink-0">
                  {new Date(entry.timestamp).toLocaleTimeString()}
                </span>
                <span
                  className={`font-semibold uppercase shrink-0 ${
                    entry.level === 'success'
                      ? 'text-emerald-400'
                      : entry.level === 'error'
                      ? 'text-red-400'
                      : entry.level === 'warn'
                      ? 'text-amber-400'
                      : entry.level === 'command'
                      ? 'text-blue-400'
                      : 'text-slate-400'
                  }`}
                >
                  {entry.source}
                </span>
                <span className="text-slate-200 break-all">{entry.message}</span>
                {entry.userTag && (
                  <span className="text-slate-400 font-mono">
                    by {entry.userTag} {entry.guildName ? `in ${entry.guildName}` : ''}
                  </span>
                )}
              </div>
              {entry.durationMs !== undefined && (
                <span className="font-mono tabular-nums text-slate-500 shrink-0">
                  {entry.durationMs} ms
                </span>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
