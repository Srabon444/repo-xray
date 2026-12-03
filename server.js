import { createServer } from 'node:http';
import { rmSync } from 'node:fs';
import { readFile, readdir, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeRepo, parseRepoInput, UserError, TMP_PREFIX, activeHomes } from './analyze.js';

const PORT = Number(process.env.PORT) || 4321;
const HOST = process.env.HOST || '127.0.0.1';
const MAX_JOBS = Number(process.env.MAX_JOBS) || 2;
const MAX_BODY = 2048;
const ALLOWED_HOSTS = new Set([
  `localhost:${PORT}`,
  `127.0.0.1:${PORT}`,
  `[::1]:${PORT}`,
  ...[process.env.VERCEL_URL, process.env.VERCEL_BRANCH_URL, process.env.VERCEL_PROJECT_PRODUCTION_URL].filter(Boolean),
  ...(process.env.ALLOWED_HOSTS?.split(',').map((h) => h.trim()).filter(Boolean) ?? []),
]);

const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/theme.js': ['theme.js', 'text/javascript; charset=utf-8'],
};

const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};

const inflight = new Set();
const controllers = new Set();

function sendJson(res, status, body, extra = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS, ...extra });
  res.end(JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) reject(new Error('too large'));
      else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function handleAnalyze(req, res) {
  const origin = req.headers.origin;
  if (origin && URL.parse(origin)?.host !== req.headers.host) return sendJson(res, 403, { error: 'Cross-origin requests are not allowed.' });
  if (!String(req.headers['content-type']).startsWith('application/json')) return sendJson(res, 415, { error: 'Expected application/json.' });

  let body;
  try {
    body = await readBody(req);
  } catch {
    res.on('finish', () => req.destroy());
    return sendJson(res, 413, { error: 'Request too large.' }, { Connection: 'close' });
  }

  let target;
  try {
    target = parseRepoInput(JSON.parse(body)?.url);
  } catch (e) {
    return sendJson(res, 400, { error: e instanceof UserError ? e.message : 'Invalid request.' });
  }

  const key = target.slug.toLowerCase();
  if (inflight.has(key)) return sendJson(res, 429, { error: 'This repository is already being scanned.' });
  if (inflight.size >= MAX_JOBS) return sendJson(res, 429, { error: 'Busy with other scans — try again in a minute.' });
  inflight.add(key);

  const ac = new AbortController();
  controllers.add(ac);
  res.on('close', () => {
    if (!res.writableEnded) ac.abort();
  });
  res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS });
  const send = (o) => {
    if (!res.destroyed) res.write(JSON.stringify(o) + '\n');
  };

  try {
    const result = await analyzeRepo(target, (stage, msg) => send({ stage, msg }), ac.signal);
    send({ result });
  } catch (e) {
    if (!(e instanceof UserError)) console.error(`[repo-xray] ${target.slug}: ${e.message}`);
    send({ error: e instanceof UserError ? e.message : 'Something went wrong while analysing this repository.' });
  } finally {
    inflight.delete(key);
    controllers.delete(ac);
    res.end();
  }
}

async function handle(req, res) {
  if (!ALLOWED_HOSTS.has(req.headers.host)) return sendJson(res, 421, { error: 'Unknown host.' });
  const path = new URL(req.url, 'http://x').pathname;
  if (req.method === 'POST' && path === '/api/analyze') return handleAnalyze(req, res);
  const file = STATIC[path];
  if (req.method !== 'GET' || !file) return sendJson(res, 404, { error: 'Not found.' });
  const data = await readFile(new URL(`./public/${file[0]}`, import.meta.url));
  res.writeHead(200, { 'Content-Type': file[1], 'Cache-Control': 'no-cache', ...SECURITY_HEADERS });
  res.end(data);
}

async function sweepStaleTmp() {
  const names = await readdir(tmpdir()).catch(() => []);
  const cutoff = Date.now() - 60 * 60 * 1000;
  for (const n of names.filter((n) => n.startsWith(TMP_PREFIX))) {
    const dir = join(tmpdir(), n);
    const s = await stat(dir).catch(() => null);
    if (s?.isDirectory() && s.mtimeMs < cutoff) await rm(dir, { recursive: true, force: true });
  }
}

function shutdown() {
  for (const ac of controllers) ac.abort();
  for (const home of activeHomes) rmSync(home, { recursive: true, force: true });
  process.exit(0);
}

await sweepStaleTmp();
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

createServer((req, res) => {
  handle(req, res).catch((e) => {
    console.error(`[repo-xray] ${e.message}`);
    if (!res.headersSent) sendJson(res, 500, { error: 'Internal error.' });
    else res.end();
  });
}).listen(PORT, HOST, () => console.log(`repo-xray → http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}`));
