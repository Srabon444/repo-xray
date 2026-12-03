import { spawn } from 'node:child_process';
import { chmod, copyFile, mkdtemp, rm, readdir, stat } from 'node:fs/promises';
import { rmSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { tmpdir } from 'node:os';
import { join, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setImmediate as tick } from 'node:timers/promises';
import { RULES, scanText, redact, sensitiveFile, isTestPath, isWeakRule, envHasSecret } from './secrets.js';

export const TMP_PREFIX = 'repo-xray-';
const MAX_BLOB = 5 * 1024 * 1024;
const ON_VERCEL = Boolean(process.env.VERCEL);
const MAX_REPO_MB = Number(process.env.MAX_REPO_MB) || (ON_VERCEL ? 400 : 1024);
const CLONE_TIMEOUT_MS = (Number(process.env.CLONE_TIMEOUT_S) || (ON_VERCEL ? 90 : 180)) * 1000;
const SCAN_BUDGET_MS = (Number(process.env.SCAN_BUDGET_S) || (ON_VERCEL ? 140 : 150)) * 1000;
const COMMIT_LOOKUP_MS = 30 * 1000;
const MAX_FINDINGS = 200;

const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;

export class UserError extends Error {}

export function parseRepoInput(input) {
  const raw = String(input ?? '').trim();
  if (!raw || raw.length > 300) throw new UserError('Paste a GitHub repository URL, e.g. https://github.com/owner/repo');
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw)
    ? raw
    : /^(?:www\.)?github\.com\//i.test(raw) ? `https://${raw}` : `https://github.com/${raw}`;
  let url;
  try {
    url = new URL(withScheme);
  } catch {
    throw new UserError('That does not look like a URL.');
  }
  if (!/^https?:$/.test(url.protocol) || !/^(?:www\.)?github\.com$/i.test(url.hostname) || url.port || url.username || url.password) {
    throw new UserError('Only public github.com repositories are supported.');
  }
  const [owner, rawRepo] = url.pathname.split('/').filter(Boolean);
  const repo = rawRepo?.replace(/\.git$/i, '');
  if (!owner || !repo || !OWNER_RE.test(owner) || !REPO_RE.test(repo) || repo === '.' || repo === '..') {
    throw new UserError('Expected a repository URL like https://github.com/owner/repo');
  }
  return { owner, repo, slug: `${owner}/${repo}`, url: `https://github.com/${owner}/${repo}` };
}

const BASE_ARGS = ['-c', 'credential.helper=', '-c', 'core.quotePath=false', '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always', '-c', 'core.fsmonitor=false'];

const BUNDLED_GIT = {
  bin: fileURLToPath(new URL('./node_modules/dugite/git/bin/git', import.meta.url)),
  remote: fileURLToPath(new URL('./node_modules/dugite/git/libexec/git-core/git-remote-http', import.meta.url)),
  ca: fileURLToPath(new URL('./node_modules/dugite/git/ssl/cacert.pem', import.meta.url)),
};

let gitRuntime;

function resolveGit() {
  gitRuntime ??= (async () => {
    const dir = await mkdtemp(join(tmpdir(), 'rxgit-'));
    try {
      await copyFile(BUNDLED_GIT.bin, join(dir, 'git'));
      await copyFile(BUNDLED_GIT.remote, join(dir, 'git-remote-https'));
      await Promise.all(['git', 'git-remote-https'].map((f) => chmod(join(dir, f), 0o755)));
      process.once('exit', () => rmSync(dir, { recursive: true, force: true }));
      return { bin: join(dir, 'git'), env: { GIT_EXEC_PATH: dir, GIT_SSL_CAINFO: BUNDLED_GIT.ca } };
    } catch {
      await rm(dir, { recursive: true, force: true });
      return { bin: 'git', env: {} };
    }
  })();
  return gitRuntime;
}

function gitEnv(home, git) {
  const env = {
    ...git.env,
    PATH: process.env.PATH,
    HOME: home,
    LC_ALL: 'C',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_SYSTEM: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_TERMINAL_PROMPT: '0',
    GIT_LFS_SKIP_SMUDGE: '1',
    GIT_OPTIONAL_LOCKS: '0',
  };
  for (const k of ['HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy']) if (process.env[k]) env[k] = process.env[k];
  return env;
}

export const activeHomes = new Set();

export async function createCtx(dir, signal) {
  const home = await mkdtemp(join(tmpdir(), TMP_PREFIX));
  activeHomes.add(home);
  const ctx = { home, git: await resolveGit(), dir: dir ?? join(home, 'repo.git'), procs: new Set(), signal: signal ?? new AbortController().signal };
  ctx.signal.addEventListener('abort', () => killAll(ctx), { once: true });
  return ctx;
}

export async function disposeCtx(ctx) {
  killAll(ctx);
  await rm(ctx.home, { recursive: true, force: true });
  activeHomes.delete(ctx.home);
}

function kill(p) {
  try {
    process.kill(-p.pid, 'SIGKILL');
  } catch {}
}

export function killAll(ctx) {
  for (const p of ctx.procs) kill(p);
}

function spawnGit(ctx, args, { stdin = false, cwd = ctx.dir } = {}) {
  if (ctx.signal.aborted) throw new UserError('Cancelled.');
  const p = spawn(ctx.git.bin, [...BASE_ARGS, ...args], {
    cwd,
    env: gitEnv(ctx.home, ctx.git),
    stdio: [stdin ? 'pipe' : 'ignore', 'pipe', 'pipe'],
    detached: true,
  });
  ctx.procs.add(p);
  p.on('close', () => ctx.procs.delete(p));
  p.on('error', () => {});
  if (stdin) p.stdin.on('error', () => {});
  return p;
}

function collect(p, maxBytes = 512 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const out = [];
    let size = 0;
    let err = '';
    p.stdout.on('data', (c) => {
      size += c.length;
      if (size > maxBytes) {
        kill(p);
        return;
      }
      out.push(c);
    });
    p.stderr.on('data', (c) => {
      if (err.length < 4000) err += c;
    });
    p.on('error', reject);
    p.on('close', (code) => resolve({ code, out: Buffer.concat(out), err, overflow: size > maxBytes }));
  });
}

async function git(ctx, args, { ok = [0] } = {}) {
  const r = await collect(spawnGit(ctx, args));
  if (ctx.signal.aborted) throw new UserError('Cancelled.');
  if (!ok.includes(r.code) || r.overflow) throw new Error(`git ${args[0]} failed (${r.code}): ${r.err.trim().split('\n').pop()}`);
  return r;
}

async function dirSize(dir) {
  try {
    const names = await readdir(dir, { recursive: true });
    const sizes = await Promise.all(names.map((n) => stat(join(dir, n)).then((s) => (s.isFile() ? s.size : 0), () => 0)));
    return sizes.reduce((a, b) => a + b, 0);
  } catch {
    return 0;
  }
}

async function clone(ctx, url) {
  const p = spawnGit(ctx, ['clone', '--bare', '--quiet', '--', `${url}.git`, ctx.dir], { cwd: ctx.home });
  let reason = null;
  const timer = setTimeout(() => {
    reason = 'timeout';
    kill(p);
  }, CLONE_TIMEOUT_MS);
  const poll = setInterval(async () => {
    if ((await dirSize(ctx.dir)) > MAX_REPO_MB * 1024 * 1024) {
      reason = 'size';
      kill(p);
    }
  }, 1000);
  try {
    const r = await collect(p).catch((e) => {
      throw e.code === 'ENOENT' ? new UserError('git is not installed on this server, so repositories cannot be cloned here.') : e;
    });
    if (ctx.signal.aborted) throw new UserError('Cancelled.');
    if (reason === 'timeout') throw new UserError(`Clone took longer than ${CLONE_TIMEOUT_MS / 1000}s — repository too large for this tool.`);
    if (reason === 'size') throw new UserError(`Repository is larger than the ${MAX_REPO_MB} MB limit.`);
    if (r.code !== 0) {
      if (/not found|could not read username|authentication|terminal prompts disabled|403|404/i.test(r.err)) {
        throw new UserError('Repository not found or not public.');
      }
      throw new UserError('Clone failed. Check the URL and try again.');
    }
  } finally {
    clearTimeout(timer);
    clearInterval(poll);
  }
}

async function fetchMeta(owner, repo, signal) {
  const headers = { 'User-Agent': 'repo-xray', Accept: 'application/vnd.github+json' };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  try {
    const res = await fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers, signal: AbortSignal.any([signal, AbortSignal.timeout(8000)]) });
    if (res.status === 404) return { notFound: true };
    if (!res.ok) return null;
    const j = await res.json();
    return {
      private: j.private,
      fullName: j.full_name,
      description: j.description,
      stars: j.stargazers_count,
      forks: j.forks_count,
      watchers: j.subscribers_count,
      openIssues: j.open_issues_count,
      license: j.license?.spdx_id && j.license.spdx_id !== 'NOASSERTION' ? j.license.spdx_id : j.license?.name ?? null,
      defaultBranch: j.default_branch,
      sizeKB: j.size,
      archived: j.archived,
      fork: j.fork,
      createdAt: j.created_at,
      pushedAt: j.pushed_at,
      topics: Array.isArray(j.topics) ? j.topics.slice(0, 8) : [],
    };
  } catch {
    return null;
  }
}

const LANGS = {
  js: 'JavaScript', jsx: 'JavaScript', mjs: 'JavaScript', cjs: 'JavaScript',
  ts: 'TypeScript', tsx: 'TypeScript', mts: 'TypeScript', cts: 'TypeScript',
  py: 'Python', pyi: 'Python', rb: 'Ruby', go: 'Go', rs: 'Rust', java: 'Java', kt: 'Kotlin', kts: 'Kotlin',
  swift: 'Swift', c: 'C', h: 'C', cc: 'C++', cpp: 'C++', cxx: 'C++', hpp: 'C++', hh: 'C++', cs: 'C#',
  php: 'PHP', scala: 'Scala', dart: 'Dart', lua: 'Lua', r: 'R', sh: 'Shell', bash: 'Shell', zsh: 'Shell',
  ps1: 'PowerShell', sql: 'SQL', html: 'HTML', htm: 'HTML', css: 'CSS', scss: 'CSS', sass: 'CSS', less: 'CSS',
  vue: 'Vue', svelte: 'Svelte', json: 'JSON', yml: 'YAML', yaml: 'YAML', toml: 'TOML', xml: 'XML',
  md: 'Markdown', mdx: 'Markdown', rst: 'reStructuredText', ex: 'Elixir', exs: 'Elixir', erl: 'Erlang',
  hs: 'Haskell', clj: 'Clojure', ml: 'OCaml', jl: 'Julia', zig: 'Zig', nim: 'Nim', tf: 'Terraform',
  gradle: 'Gradle', proto: 'Protobuf', graphql: 'GraphQL', gql: 'GraphQL', txt: 'Text', ipynb: 'Jupyter',
};
const NAMED_LANGS = { Dockerfile: 'Dockerfile', Makefile: 'Makefile', Rakefile: 'Ruby', Gemfile: 'Ruby', Jenkinsfile: 'Groovy' };
const VENDORED = /(?:^|\/)(?:node_modules|vendor|third_party|bower_components|\.yarn)\/|^(?:dist|build|out)\/|\.min\.(?:js|css)$|(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|Gemfile\.lock|Cargo\.lock|poetry\.lock|go\.sum|bun\.lockb)$/;
const BINARY_EXT = new Set('png jpg jpeg gif webp ico bmp tif tiff psd ai pdf zip gz tgz bz2 xz 7z rar jar war ear class so dll exe dylib o a lib woff woff2 ttf otf eot mp3 mp4 m4a mov avi mkv webm wav flac ogg iso dmg apk ipa aab wasm pyc parquet h5 pt pth onnx npy npz glb gltf fbx blend svgz'.split(' '));

function langOf(path) {
  const base = path.split('/').pop();
  if (NAMED_LANGS[base]) return NAMED_LANGS[base];
  if (base.startsWith('Dockerfile')) return 'Dockerfile';
  return LANGS[extname(base).slice(1).toLowerCase()] ?? 'Other';
}

function isBinaryPath(path) {
  return BINARY_EXT.has(extname(path).slice(1).toLowerCase());
}

function countLines(text) {
  if (!text) return { lines: 0, blank: 0 };
  const lines = text.split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  let blank = 0;
  for (const l of lines) if (!l.trim()) blank++;
  return { lines: lines.length, blank };
}

const NOREPLY = /^(?:\d+\+)?([A-Za-z0-9-]+)@users\.noreply\.github\.com$/i;

async function contributors(ctx) {
  const { out } = await git(ctx, ['shortlog', '-sne', 'HEAD']);
  const rows = [];
  for (const line of out.toString('utf8').split('\n')) {
    const m = line.match(/^\s*(\d+)\t(.*?) <([^>]*)>$/);
    if (m) rows.push({ commits: Number(m[1]), name: m[2], email: m[3].toLowerCase(), login: m[3].match(NOREPLY)?.[1] ?? null });
  }
  const parent = rows.map((_, i) => i);
  const login = rows.map((r) => r.login?.toLowerCase() ?? null);
  const find = (i) => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  const union = (i, j, strict) => {
    const a = find(i);
    const b = find(j);
    if (a === b || (strict && login[a] && login[b] && login[a] !== login[b])) return;
    parent[b] = a;
    login[a] ??= login[b];
  };
  const seen = new Map();
  rows.forEach((r, i) => {
    const keys = [[r.email && `e:${r.email}`, false], [login[i] && `l:${login[i]}`, false], [`n:${r.name.trim().toLowerCase()}`, true]];
    for (const [k, strict] of keys) {
      if (!k) continue;
      if (seen.has(k)) union(seen.get(k), i, strict);
      else seen.set(k, i);
    }
  });
  const groups = new Map();
  rows.forEach((r, i) => {
    const root = find(i);
    const g = groups.get(root) ?? { name: r.name, login: null, commits: 0, bot: false, top: 0 };
    if (r.commits > g.top) Object.assign(g, { name: r.name, top: r.commits });
    g.login ??= r.login && r.login.toLowerCase() === login[root] ? r.login : null;
    g.commits += r.commits;
    g.bot ||= /\[bot\]$|^dependabot|^renovate/i.test(r.name);
    groups.set(root, g);
  });
  return [...groups.values()].map(({ top, ...g }) => g).sort((a, b) => b.commits - a.commits);
}

async function headTree(ctx) {
  const { out } = await git(ctx, ['ls-tree', '-r', '-z', '-l', '--full-tree', 'HEAD']);
  const entries = [];
  for (const rec of out.toString('utf8').split('\0')) {
    const tab = rec.indexOf('\t');
    if (tab < 0) continue;
    const [mode, type, sha, size] = rec.slice(0, tab).split(/ +/);
    if (type !== 'blob' || (mode !== '100644' && mode !== '100755')) continue;
    entries.push({ path: rec.slice(tab + 1), sha, size: Number(size) });
  }
  return entries;
}

async function allBlobs(ctx) {
  const rev = spawnGit(ctx, ['rev-list', '--objects', '--all']);
  const chk = spawnGit(ctx, ['cat-file', '--batch-check=%(objectname) %(objecttype) %(objectsize) %(rest)'], { stdin: true });
  rev.stdout.pipe(chk.stdin);
  let revErr = '';
  rev.stderr.on('data', (c) => {
    if (revErr.length < 4000) revErr += c;
  });
  const revCode = new Promise((resolve) => rev.on('close', resolve));
  const [code, r2] = await Promise.all([revCode, collect(chk)]);
  if (ctx.signal.aborted) throw new UserError('Cancelled.');
  if (code !== 0 || r2.code !== 0 || r2.overflow) throw new Error(`object listing failed: ${(revErr || r2.err).trim()}`);
  const blobs = new Map();
  for (const line of r2.out.toString('utf8').split('\n')) {
    const [sha, type, size] = line.split(' ', 3);
    if (type !== 'blob') continue;
    const path = line.slice(sha.length + type.length + size.length + 3);
    blobs.set(sha, { size: Number(size), path });
  }
  return blobs;
}

async function* catBlobs(ctx, shas) {
  const p = spawnGit(ctx, ['cat-file', '--batch'], { stdin: true });
  p.stdin.end(shas.join('\n') + '\n');
  let pending = [];
  let size = 0;
  let header = null;
  const take = () => {
    const b = pending.length === 1 ? pending[0] : Buffer.concat(pending, size);
    pending = [b];
    return b;
  };
  const keep = (b) => {
    pending = [b];
    size = b.length;
  };
  try {
    for await (const chunk of p.stdout) {
      pending.push(chunk);
      size += chunk.length;
      while (true) {
        if (!header) {
          const b = take();
          const nl = b.indexOf(10);
          if (nl < 0) break;
          const [sha, type, len] = b.toString('latin1', 0, nl).split(' ');
          keep(b.subarray(nl + 1));
          if (type === 'missing' || len === undefined) continue;
          header = { sha, type, need: Number(len) + 1 };
        }
        if (size < header.need) break;
        const b = take();
        const item = { sha: header.sha, data: b.subarray(0, header.need - 1) };
        keep(b.subarray(header.need));
        const isBlob = header.type === 'blob';
        header = null;
        if (isBlob) yield item;
      }
    }
  } finally {
    kill(p);
  }
}

function decode(data) {
  const head = data.subarray(0, 8000);
  if (!head.includes(0)) return { text: data.toString('utf8'), binary: false };
  let oddNul = 0;
  for (let i = 1; i < head.length; i += 2) if (head[i] === 0) oddNul++;
  const le = (data[0] === 0xff && data[1] === 0xfe) || oddNul > head.length * 0.45;
  if (le) return { text: data.toString('utf16le'), binary: false };
  if (data[0] === 0xfe && data[1] === 0xff) {
    const b = Buffer.from(data.subarray(0, data.length - (data.length % 2)));
    return { text: b.swap16().toString('utf16le'), binary: false };
  }
  return { text: data.toString('latin1'), binary: true };
}

async function scanMessages(ctx, onFinding, deadline) {
  const p = spawnGit(ctx, ['log', '--all', '--format=%H%x1f%aI%x1f%B%x1e']);
  p.stdout.setEncoding('utf8');
  let buf = '';
  let complete = true;
  try {
    for await (const chunk of p.stdout) {
      const parts = (buf + chunk).split('\x1e');
      buf = parts.pop();
      for (const rec of parts) {
        const [commit, date, msg = ''] = rec.replace(/^\n/, '').split('\x1f');
        for (const f of scanText(msg)) if (!isWeakRule(f.rule)) onFinding(f, { path: '(commit message)', line: f.line, commit, date, atHead: false });
      }
      if (Date.now() > deadline || ctx.signal.aborted) {
        complete = false;
        break;
      }
    }
  } finally {
    kill(p);
  }
  return complete;
}

async function introCommits(ctx, targets) {
  const found = new Map();
  if (!targets.size) return found;
  const p = spawnGit(ctx, ['log', '--all', '--reverse', '--raw', '--no-abbrev', '--no-renames', '--format=%x00%H %aI']);
  const timer = setTimeout(() => kill(p), COMMIT_LOOKUP_MS);
  let cur = null;
  let idx = 0;
  try {
    for await (const line of createInterface({ input: p.stdout, crlfDelay: Infinity })) {
      if (line.startsWith('\0')) {
        const [commit, date] = line.slice(1).split(' ');
        cur = { commit, date, idx: idx++ };
        continue;
      }
      if (line[0] !== ':') continue;
      const sha = line.slice(1, line.indexOf('\t')).split(' ')[3];
      if (targets.has(sha) && !found.has(sha)) {
        found.set(sha, cur);
        if (found.size === targets.size) break;
      }
    }
  } finally {
    clearTimeout(timer);
    kill(p);
  }
  return found;
}

const DATA_LANGS = new Set(['Markdown', 'Text', 'JSON', 'YAML', 'TOML', 'XML', 'reStructuredText', 'Jupyter', 'Other']);

export async function analyzeDir(ctx, emit = () => {}) {
  const started = Date.now();
  const hasHead = (await git(ctx, ['rev-parse', '-q', '--verify', 'HEAD^{commit}'], { ok: [0, 1] })).code === 0;
  const refs = (await git(ctx, ['for-each-ref', '--format=%(refname)', 'refs/heads', 'refs/tags'])).out.toString('utf8').split('\n').filter(Boolean);

  emit('history', 'Reading commit history');
  let times = [];
  let people = [];
  let entries = [];
  if (hasHead) {
    times = (await git(ctx, ['log', 'HEAD', '--format=%at'])).out.toString('utf8').split('\n').filter(Boolean).map(Number);
    people = await contributors(ctx);
    entries = await headTree(ctx);
  }

  emit('objects', 'Listing every file version in every branch and tag');
  const blobs = await allBlobs(ctx);
  const headShas = new Set(entries.map((e) => e.sha));
  const headPaths = new Set(entries.map((e) => e.path));
  const headPathBySha = new Map();
  for (const e of entries) if (!headPathBySha.has(e.sha)) headPathBySha.set(e.sha, e.path);
  const pathOf = (sha) => headPathBySha.get(sha) ?? blobs.get(sha)?.path ?? '';

  const toScan = [];
  let skippedLarge = 0;
  let headSkipped = 0;
  const headFirst = [...headShas, ...[...blobs.keys()].filter((s) => !headShas.has(s))];
  for (const sha of headFirst) {
    const b = blobs.get(sha);
    if (!b || isBinaryPath(pathOf(sha))) continue;
    if (b.size > MAX_BLOB) {
      skippedLarge++;
      if (headShas.has(sha)) headSkipped++;
      continue;
    }
    toScan.push(sha);
  }
  const envShas = new Set(toScan.filter((s) => sensitiveFile(pathOf(s))?.needsContent));

  const findings = new Map();
  const overflow = new Set();
  const testIgnored = new Set();
  const record = (f, loc) => {
    const key = f.rule + '\0' + f.value;
    if (isWeakRule(f.rule) && isTestPath(loc.path)) {
      testIgnored.add(key);
      return;
    }
    let e = findings.get(key);
    if (!e) {
      if (findings.size >= MAX_FINDINGS) {
        overflow.add(key);
        return;
      }
      e = { rule: f.rule, label: f.label, value: f.value, atHead: false, locations: [], blobs: new Set(), commit: null, date: null };
      findings.set(key, e);
    }
    e.atHead ||= loc.atHead;
    if (loc.blob && e.blobs.size < 20) e.blobs.add(loc.blob);
    if (loc.commit && (!e.date || new Date(loc.date) < new Date(e.date))) Object.assign(e, { commit: loc.commit, date: loc.date });
    if (e.locations.length < 6 && !e.locations.some((l) => l.path === loc.path && l.line === loc.line)) {
      e.locations.push({ path: loc.path, line: loc.line, atHead: loc.atHead });
    }
  };

  emit('scan', `Scanning ${toScan.length.toLocaleString('en-US')} file versions with ${RULES.length} rules`);
  const deadline = Date.now() + SCAN_BUDGET_MS;
  const lineStats = new Map();
  const envSecretShas = new Set();
  let scanned = 0;
  let truncated = false;
  let lastEmit = Date.now();
  const pendingHead = new Set(toScan.filter((s) => headShas.has(s)));

  for await (const { sha, data } of catBlobs(ctx, toScan)) {
    if (ctx.signal.aborted) throw new UserError('Cancelled.');
    if (Date.now() > deadline) {
      truncated = true;
      break;
    }
    scanned++;
    pendingHead.delete(sha);
    if (scanned % 200 === 0) await tick();
    if (Date.now() - lastEmit > 1000) {
      lastEmit = Date.now();
      emit('scan', `Scanned ${scanned.toLocaleString('en-US')} / ${toScan.length.toLocaleString('en-US')}`);
    }
    const { text, binary } = decode(data);
    if (headShas.has(sha) && !binary) lineStats.set(sha, countLines(text));
    if (envShas.has(sha) && envHasSecret(text)) envSecretShas.add(sha);
    const atHead = headShas.has(sha);
    const path = pathOf(sha);
    for (const f of scanText(text)) record(f, { path, line: f.line, blob: sha, atHead });
  }
  const headIncomplete = headSkipped > 0 || pendingHead.size > 0;

  emit('messages', 'Scanning commit messages');
  const messagesComplete = truncated ? false : await scanMessages(ctx, record, deadline);
  emit('messages', `Scanned ${scanned.toLocaleString('en-US')} file versions and commit messages`);

  const sensitive = new Map();
  const addSensitive = (sha, path, size) => {
    if (!path || !size) return;
    const s = sensitiveFile(path);
    if (!s || (s.needsContent && (!envSecretShas.has(sha) || isTestPath(path)))) return;
    const e = sensitive.get(path) ?? { label: s.label, path, atHead: headPaths.has(path), blobs: new Set() };
    e.blobs.add(sha);
    sensitive.set(path, e);
  };
  for (const [sha, b] of blobs) addSensitive(sha, b.path, b.size);
  for (const e of entries) addSensitive(e.sha, e.path, e.size);

  const found = [...findings.values()];
  const targets = new Set([...found.flatMap((f) => [...f.blobs]), ...[...sensitive.values()].flatMap((s) => [...s.blobs])]);
  if (targets.size) emit('commits', 'Finding the commit that introduced each leak');
  const intro = await introCommits(ctx, targets);
  const earliest = (shas, fallback = {}) => {
    let best = null;
    for (const s of shas) {
      const c = intro.get(s);
      if (c && (!best || c.idx < best.idx)) best = c;
    }
    if (fallback.date && (!best || new Date(fallback.date) < new Date(best.date))) return fallback;
    return best ?? fallback;
  };

  const shape = (f) => {
    const c = earliest(f.blobs, f.commit ? { commit: f.commit, date: f.date } : {});
    const [first, ...rest] = f.locations;
    return {
      type: f.label,
      rule: f.rule,
      value: redact(f.value, f.rule),
      path: first.path,
      line: first.line,
      also: rest.map((l) => `${l.path}:${l.line}`),
      atHead: f.atHead,
      commit: c.commit ?? null,
      date: c.date ?? null,
    };
  };
  const shapeFile = (s) => {
    const c = earliest(s.blobs);
    return { type: s.label, path: s.path, atHead: s.atHead, commit: c.commit ?? null, date: c.date ?? null };
  };

  const headFound = found.filter((f) => f.atHead);
  const empty = !hasHead && refs.length === 0;
  const incomplete = truncated || !messagesComplete;
  const checks = [
    {
      id: 'head-secrets',
      titles: { pass: 'No credentials in the current code', fail: 'Credentials found in the current code', warn: 'Current code could not be fully checked' },
      status: headFound.length ? 'fail' : !hasHead || headIncomplete ? 'warn' : 'pass',
      note: !hasHead ? 'No default branch to check.' : headIncomplete ? 'Some files were too large or the time budget ran out.' : null,
      findings: headFound.map(shape),
    },
    {
      id: 'history-secrets',
      titles: { pass: 'No credentials anywhere in git history', fail: 'Credentials found in git history', warn: 'Git history could not be fully checked' },
      status: found.length ? 'fail' : empty || incomplete || skippedLarge > 0 ? 'warn' : 'pass',
      note: empty
        ? 'Repository is empty.'
        : incomplete
          ? `Time budget ran out after ${scanned.toLocaleString('en-US')} of ${toScan.length.toLocaleString('en-US')} file versions.`
          : skippedLarge > 0
            ? `${skippedLarge} text file version(s) over 5 MB were not scanned.`
            : null,
      findings: found.map(shape),
      more: overflow.size,
    },
    {
      id: 'sensitive-files',
      titles: { pass: 'No secret files (.env, SSH keys, keystores) ever committed', fail: 'Secret files (.env, SSH keys, keystores) were committed', warn: 'Secret files could not be checked' },
      status: sensitive.size ? 'fail' : empty ? 'warn' : 'pass',
      note: empty ? 'Repository is empty.' : null,
      findings: [...sensitive.values()].map(shapeFile),
    },
  ];

  for (const c of checks) {
    c.title = c.titles[c.status];
    delete c.titles;
  }

  const langs = new Map();
  let lines = 0;
  let blank = 0;
  let codeLines = 0;
  let docLines = 0;
  let textFiles = 0;
  let vendored = 0;
  const sized = [];
  for (const e of entries) {
    if (VENDORED.test(e.path)) {
      vendored++;
      continue;
    }
    const s = lineStats.get(e.sha);
    if (!s) continue;
    textFiles++;
    lines += s.lines;
    blank += s.blank;
    const name = langOf(e.path);
    if (DATA_LANGS.has(name)) {
      docLines += s.lines - s.blank;
      continue;
    }
    codeLines += s.lines - s.blank;
    const l = langs.get(name) ?? { name, lines: 0, files: 0 };
    l.lines += s.lines - s.blank;
    l.files++;
    langs.set(name, l);
    sized.push({ path: e.path, lines: s.lines });
  }
  const languages = [...langs.values()]
    .sort((a, b) => b.lines - a.lines)
    .map((l) => ({ ...l, pct: codeLines ? Math.round((l.lines / codeLines) * 1000) / 10 : 0 }));

  return {
    empty,
    stats: {
      commits: times.length,
      firstCommit: times.length ? new Date(times.reduce((a, b) => Math.min(a, b)) * 1000).toISOString() : null,
      lastCommit: times.length ? new Date(times.reduce((a, b) => Math.max(a, b)) * 1000).toISOString() : null,
      branches: refs.filter((r) => r.startsWith('refs/heads/')).length,
      tags: refs.filter((r) => r.startsWith('refs/tags/')).length,
      files: entries.length,
      textFiles,
      vendoredFiles: vendored,
      lines,
      codeLines,
      docLines,
      blankLines: blank,
      partial: headIncomplete,
      languages,
      largest: sized.sort((a, b) => b.lines - a.lines).slice(0, 5),
    },
    contributors: { total: people.length, list: people },
    checks,
    scan: {
      rules: RULES.length,
      versions: blobs.size,
      scanned,
      skippedLarge,
      truncated: incomplete,
      testIgnored: [...testIgnored].filter((k) => !findings.has(k)).length,
      ms: Date.now() - started,
    },
  };
}

export async function analyzeRepo(target, emit, signal) {
  const ctx = await createCtx(null, signal);
  try {
    emit('meta', 'Fetching repository info from GitHub');
    const meta = await fetchMeta(target.owner, target.repo, ctx.signal);
    if (ctx.signal.aborted) throw new UserError('Cancelled.');
    if (meta?.notFound || meta?.private) throw new UserError('Repository not found or not public.');
    if (meta?.sizeKB && meta.sizeKB / 1024 > MAX_REPO_MB) {
      throw new UserError(`Repository is about ${Math.round(meta.sizeKB / 1024)} MB — over the ${MAX_REPO_MB} MB limit.`);
    }
    emit('clone', 'Cloning all branches and tags (bare)');
    await clone(ctx, target.url);
    const report = await analyzeDir(ctx, emit);
    const slug = meta?.fullName ?? target.slug;
    return { repo: { slug, url: `https://github.com/${slug}`, ...(meta ?? {}), metaAvailable: !!meta }, ...report };
  } finally {
    await disposeCtx(ctx);
  }
}
