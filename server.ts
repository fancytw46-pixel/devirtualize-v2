import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { BotCommandName, ObfuscatorHint } from './src/types/deobfuscator.ts';
import { deobfuscateLua } from './server/deobfuscator.ts';
import { discordBotManager } from './server/discordBot.ts';
import {
  ALLOWED_FOLDERS,
  FOLDER_METADATA,
  fetchSampleSource,
  listSamplesInFolder,
  validateSamplePath,
} from './server/samples.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const VALID_COMMANDS = new Set<BotCommandName>([
  'deobf',
  'l',
  'detect',
  'get',
  'supported',
  'deobfuscate',
  'analyze',
  'strings',
  'identify',
  'sample',
  'ping',
  'help',
]);

async function createServer() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  // --- Deobfuscator API ---
  app.post('/api/deobfuscate', (req, res) => {
    const code = typeof req.body?.code === 'string' ? req.body.code : '';
    const obfuscator =
      typeof req.body?.obfuscator === 'string'
        ? (req.body.obfuscator as ObfuscatorHint)
        : undefined;
    const result = deobfuscateLua(code, { obfuscatorHint: obfuscator });
    res.json(result);
  });

  // --- Prometheus / WeAreDevs GitHub Sample Browser API ---
  app.get('/api/samples/folders', (_req, res) => {
    res.json({ folders: FOLDER_METADATA });
  });

  app.get('/api/samples/list', async (req, res) => {
    try {
      const folder = String(req.query.folder || 'WeAreDevs');
      if (!ALLOWED_FOLDERS.has(folder)) {
        res.status(400).json({ error: 'Invalid folder name' });
        return;
      }
      const search = String(req.query.q || '').trim().toLowerCase();
      const limit = Math.min(Math.max(Number(req.query.limit || 60), 1), 250);
      const offset = Math.max(Number(req.query.offset || 0), 0);

      const { items, cached, rateLimited } = await listSamplesInFolder(folder);
      const filtered = search
        ? items.filter((item) => item.name.toLowerCase().includes(search))
        : items;

      res.json({
        folder,
        total: filtered.length,
        cached,
        rateLimited: Boolean(rateLimited),
        items: filtered.slice(offset, offset + limit),
      });
    } catch (err: any) {
      res.status(502).json({ error: err?.message || 'Failed to fetch sample list' });
    }
  });

  app.get('/api/samples/raw', async (req, res) => {
    try {
      const samplePath = String(req.query.path || '');
      if (!validateSamplePath(samplePath)) {
        res.status(400).json({ error: 'Invalid sample path' });
        return;
      }
      const code = await fetchSampleSource(samplePath);
      res.json({ path: samplePath, code });
    } catch (err: any) {
      res.status(502).json({ error: err?.message || 'Failed to fetch sample file' });
    }
  });

  app.post('/api/samples/batch-test', async (req, res) => {
    try {
      const requestedFolders = Array.isArray(req.body?.folders)
        ? req.body.folders.filter((f: unknown) => typeof f === 'string' && ALLOWED_FOLDERS.has(f))
        : [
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

      const results = [];
      for (const folder of requestedFolders) {
        const { items } = await listSamplesInFolder(folder);
        const candidate =
          items.find((i) => i.size > 600 && i.size < 90_000) || items[0];
        if (!candidate) continue;

        const code = await fetchSampleSource(candidate.path);
        const deobf = deobfuscateLua(code);
        results.push({
          folder,
          sample: candidate.name,
          path: candidate.path,
          size: candidate.size,
          success: deobf.success,
          obfuscator: deobf.obfuscator,
          layers: deobf.layers,
          durationMs: deobf.durationMs,
          stats: deobf.stats,
          urls: deobf.urls,
          apiCalls: deobf.apiCalls.slice(0, 6),
        });
      }

      res.json({ testedAt: new Date().toISOString(), results });
    } catch (err: any) {
      res.status(502).json({ error: err?.message || 'Batch test failed' });
    }
  });

  // --- Live Discord Bot API ---
  app.get('/api/bot/status', (_req, res) => {
    res.json(discordBotManager.getSnapshot());
  });

  app.post('/api/bot/connect', async (req, res) => {
    try {
      const token = typeof req.body?.token === 'string' ? req.body.token : '';
      const useEnvToken = Boolean(req.body?.useEnvToken);
      const prefix = typeof req.body?.prefix === 'string' ? req.body.prefix : '.';
      const autoSyncSlash = req.body?.autoSyncSlash !== false;

      const snapshot = await discordBotManager.connect({
        token,
        useEnvToken,
        prefix,
        autoSyncSlash,
      });
      res.json(snapshot);
    } catch (err: any) {
      res.status(400).json({
        error: err?.message || 'Failed to connect Discord bot',
        snapshot: discordBotManager.getSnapshot(),
      });
    }
  });

  app.post('/api/bot/disconnect', async (_req, res) => {
    const snapshot = await discordBotManager.disconnect(false);
    res.json(snapshot);
  });

  app.post('/api/bot/config', async (req, res) => {
    try {
      const prefix = typeof req.body?.prefix === 'string' ? req.body.prefix : undefined;
      const resyncSlash = Boolean(req.body?.resyncSlash);
      let toggleCommand: { name: BotCommandName; enabled: boolean } | undefined;

      if (
        req.body?.toggleCommand &&
        VALID_COMMANDS.has(req.body.toggleCommand.name) &&
        typeof req.body.toggleCommand.enabled === 'boolean'
      ) {
        toggleCommand = {
          name: req.body.toggleCommand.name,
          enabled: req.body.toggleCommand.enabled,
        };
      }

      const snapshot = await discordBotManager.updateConfig({
        prefix,
        toggleCommand,
        resyncSlash,
      });
      res.json(snapshot);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || 'Failed to update bot config' });
    }
  });

  app.post('/api/bot/run-command', async (req, res) => {
    try {
      const command = req.body?.command as BotCommandName;
      if (!VALID_COMMANDS.has(command)) {
        res.status(400).json({ error: 'Unsupported bot command' });
        return;
      }
      const code = typeof req.body?.code === 'string' ? req.body.code : undefined;
      const samplePath =
        typeof req.body?.samplePath === 'string' ? req.body.samplePath : undefined;
      const category = typeof req.body?.category === 'string' ? req.body.category : undefined;
      const target = typeof req.body?.target === 'string' ? req.body.target : undefined;
      const deobfuscate =
        typeof req.body?.deobfuscate === 'boolean' ? req.body.deobfuscate : undefined;
      const obfuscator =
        typeof req.body?.obfuscator === 'string'
          ? (req.body.obfuscator as ObfuscatorHint)
          : undefined;
      const sessionId =
        typeof req.body?.sessionId === 'string' ? req.body.sessionId : undefined;
      const promptOnly =
        typeof req.body?.promptOnly === 'boolean' ? req.body.promptOnly : undefined;

      if (samplePath && !validateSamplePath(samplePath)) {
        res.status(400).json({ error: 'Invalid samplePath' });
        return;
      }

      const output = await discordBotManager.runConsoleCommand({
        command,
        code,
        samplePath,
        category,
        target,
        deobfuscate,
        obfuscator,
        sessionId,
        promptOnly,
      });
      res.json(output);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || 'Command execution failed' });
    }
  });

  app.get('/api/bot/events', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const sendSnapshot = (snapshot: unknown) => {
      res.write(`data: ${JSON.stringify(snapshot)}\n\n`);
    };

    sendSnapshot(discordBotManager.getSnapshot());

    const onUpdate = (snapshot: unknown) => sendSnapshot(snapshot);
    discordBotManager.on('update', onUpdate);

    const heartbeat = setInterval(() => {
      res.write(': keepalive\n\n');
    }, 15_000);

    req.on('close', () => {
      clearInterval(heartbeat);
      discordBotManager.off('update', onUpdate);
    });
  });

  // --- Vite Dev Middleware / Production Static Serving ---
  const isProd = process.env.NODE_ENV === 'production';
  const distDir = path.resolve(__dirname, 'dist');

  if (!isProd || !fs.existsSync(distDir)) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const PORT = 3000;
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`DeobfBot Studio running at http://0.0.0.0:${PORT}`);
    // Auto-connect if DISCORD_BOT_TOKEN is configured in environment
    if (process.env.DISCORD_BOT_TOKEN && process.env.DISCORD_BOT_TOKEN.trim()) {
      discordBotManager
        .connect({ useEnvToken: true, prefix: '.', autoSyncSlash: true })
        .catch((err) => {
          console.error('Auto-connect DISCORD_BOT_TOKEN failed:', err?.message);
        });
    }
  });
}

createServer().catch((err) => {
  console.error('Fatal server error:', err);
  process.exit(1);
});
