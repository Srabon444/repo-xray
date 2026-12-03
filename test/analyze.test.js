import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeDir, createCtx, disposeCtx, parseRepoInput } from '../analyze.js';

const env = {
  PATH: process.env.PATH,
  HOME: tmpdir(),
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'Ada',
  GIT_AUTHOR_EMAIL: '1+ada@users.noreply.github.com',
  GIT_COMMITTER_NAME: 'Ada',
  GIT_COMMITTER_EMAIL: 'ada@example.com',
};

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'rxtest-'));
  const g = (...a) => execFileSync('git', a, { cwd: dir, env, stdio: 'pipe' });
  g('init', '-q', '-b', 'main');
  writeFileSync(join(dir, '.gitattributes'), '* -diff\n');
  writeFileSync(join(dir, 'config.js'), `module.exports = { key: "${'AKIA' + 'Z7Q3XK4M2P9LWB8N'}" };\n`);
  writeFileSync(join(dir, '.env'), `DB_PASSWORD=${'Xk9mpL2mQ7vR'}\n`);
  g('add', '-A');
  g('commit', '-qm', 'init');
  unlinkSync(join(dir, 'config.js'));
  unlinkSync(join(dir, '.env'));
  writeFileSync(join(dir, 'app.js'), 'const a = 1;\n\nconsole.log(a);\n');
  writeFileSync(join(dir, 'README.md'), '# demo\n');
  mkdirSync(join(dir, 'tests'));
  writeFileSync(join(dir, 'tests', 'api.test.ts'), `login({ password: '${'Zx81pQm4Lw9r'}' });\n`);
  writeFileSync(join(dir, 'tests', 'aws.test.ts'), `const k = '${'AKIA' + 'Q7Z3XK4M2P9LWB8N'}';\n`);
  g('add', '-A');
  g('commit', '-qm', 'remove secrets', '--author', 'Bob <bob@example.com>');
  g('checkout', '-qb', 'feature');
  writeFileSync(join(dir, 'deploy.sh'), `export GH=${'ghp_' + 'a1B2'.repeat(9)}\n`);
  g('add', '-A');
  g('commit', '-qm', 'feature');
  g('checkout', '-q', 'main');
  return dir;
}

test('detects secrets removed from HEAD and on other branches', async () => {
  const dir = fixture();
  const ctx = await createCtx(dir);
  try {
    const r = await analyzeDir(ctx);
    const check = (id) => r.checks.find((c) => c.id === id);
    assert.equal(check('head-secrets').status, 'fail');
    assert.deepEqual(check('head-secrets').findings.map((f) => f.path), ['tests/aws.test.ts']);
    assert.equal(r.scan.testIgnored, 1);
    assert.equal(check('history-secrets').status, 'fail');
    const rules = check('history-secrets').findings.map((f) => f.rule).sort();
    assert.deepEqual(rules, ['aws-key-id', 'aws-key-id', 'generic-secret', 'github-token']);
    const aws = check('history-secrets').findings.find((f) => f.path === 'config.js');
    assert.equal(aws.path, 'config.js');
    assert.equal(aws.atHead, false);
    assert.match(aws.commit, /^[0-9a-f]{40}$/);
    assert.ok(!JSON.stringify(r).includes('Z7Q3XK4M2P9LWB8N'));
    assert.ok(!JSON.stringify(r).includes('Xk9mpL2mQ7vR'));
    const env = check('sensitive-files');
    assert.equal(env.status, 'fail');
    assert.deepEqual(env.findings.map((f) => [f.path, f.atHead]), [['.env', false]]);
    assert.equal(r.stats.commits, 2);
    assert.equal(r.stats.branches, 2);
    assert.equal(r.contributors.total, 2);
    assert.equal(r.contributors.list.find((c) => c.name === 'Ada').login, 'ada');
    assert.equal(r.stats.lines, 7);
    assert.equal(r.stats.codeLines, 4);
    assert.equal(r.stats.docLines, 2);
    assert.equal(r.stats.languages[0].name, 'JavaScript');
  } finally {
    await disposeCtx(ctx);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('secret still at HEAD fails the HEAD check', async () => {
  const dir = fixture();
  execFileSync('git', ['checkout', '-q', 'feature'], { cwd: dir, env });
  const ctx = await createCtx(dir);
  try {
    const r = await analyzeDir(ctx);
    const head = r.checks.find((c) => c.id === 'head-secrets');
    assert.equal(head.status, 'fail');
    assert.deepEqual(head.findings.map((f) => f.rule).sort(), ['aws-key-id', 'github-token']);
  } finally {
    await disposeCtx(ctx);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('empty repo never shows green', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rxtest-'));
  execFileSync('git', ['init', '-q'], { cwd: dir, env });
  const ctx = await createCtx(dir);
  try {
    const r = await analyzeDir(ctx);
    assert.ok(r.checks.every((c) => c.status === 'warn'));
    assert.equal(r.empty, true);
  } finally {
    await disposeCtx(ctx);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('parseRepoInput accepts common forms and rejects others', () => {
  for (const s of ['https://github.com/expressjs/express', 'github.com/expressjs/express.git', 'expressjs/express',
    'https://www.github.com/expressjs/express/tree/master/lib?x=1#readme', 'http://github.com/expressjs/express/']) {
    assert.equal(parseRepoInput(s).url, 'https://github.com/expressjs/express', s);
  }
  for (const s of ['', 'https://gitlab.com/a/b', 'https://github.com.evil.io/a/b', 'https://user:pw@github.com/a/b',
    'https://github.com:8443/a/b', 'file:///etc/passwd', 'https://github.com/a', 'https://github.com/-a/b',
    'https://github.com/a/..', 'ssh://git@github.com/a/b', 'https://github.com/a%2Fb/c']) {
    assert.throws(() => parseRepoInput(s), undefined, s);
  }
});

function repo(build) {
  const dir = mkdtempSync(join(tmpdir(), 'rxtest-'));
  const g = (...a) => execFileSync('git', a, { cwd: dir, env, stdio: 'pipe' });
  g('init', '-q', '-b', 'main');
  build(dir, g);
  return dir;
}

async function run(dir) {
  const ctx = await createCtx(dir);
  try {
    return await analyzeDir(ctx);
  } finally {
    await disposeCtx(ctx);
    rmSync(dir, { recursive: true, force: true });
  }
}

const KEY = 'AKIA' + 'Z7Q3XK4M2P9LWB8N';
const TOKEN = 'ghp_' + 'a1B2'.repeat(9);

test('secrets in UTF-16, binary-looking files and commit messages fail', async () => {
  const r = await run(repo((dir, g) => {
    writeFileSync(join(dir, 'notes.txt'), Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`key=${KEY}\n`, 'utf16le')]));
    writeFileSync(join(dir, 'creds.db'), Buffer.concat([Buffer.from([0, 1, 2, 0]), Buffer.from(` ${TOKEN} `), Buffer.from([0, 0])]));
    g('add', '-A');
    g('commit', '-qm', `deploy with ${'ghp_' + 'Zz9Y'.repeat(9)}`);
  }));
  const hist = r.checks.find((c) => c.id === 'history-secrets');
  const where = hist.findings.map((f) => `${f.rule}@${f.path}`).sort();
  assert.deepEqual(where, ['aws-key-id@notes.txt', 'github-token@(commit message)', 'github-token@creds.db']);
  assert.ok(hist.findings.every((f) => /^[0-9a-f]{40}$/.test(f.commit)));
});

test('"added in" is the commit that introduced the secret, and every file is listed', async () => {
  const dir = repo((dir, g) => {
    writeFileSync(join(dir, 'a.js'), `k="${KEY}"\n`);
    g('add', '-A');
    g('commit', '-qm', 'first');
    writeFileSync(join(dir, 'a.js'), `k="${KEY}"\nmore\n`);
    mkdirSync(join(dir, 'deep'));
    writeFileSync(join(dir, 'deep', 'b.js'), `\nk2="${KEY}"\n`);
    g('add', '-A');
    g('commit', '-qm', 'second');
  });
  const first = execFileSync('git', ['rev-list', '--max-parents=0', 'HEAD'], { cwd: dir, env }).toString().trim();
  const r = await run(dir);
  const [f] = r.checks.find((c) => c.id === 'head-secrets').findings;
  assert.equal(f.commit, first);
  assert.deepEqual([`${f.path}:${f.line}`, ...f.also].sort(), ['a.js:1', 'deep/b.js:2']);
});

test('harmless .env and debug keystore are not flagged; data is not code', async () => {
  const r = await run(repo((dir, g) => {
    writeFileSync(join(dir, '.env'), 'PORT=3000\nNODE_ENV=development\n');
    mkdirSync(join(dir, 'android'));
    writeFileSync(join(dir, 'android', 'debug.keystore'), 'x');
    writeFileSync(join(dir, 'users.csv'), 'a,b\n'.repeat(1000));
    writeFileSync(join(dir, 'main.py'), 'print(1)\nprint(2)\n');
    mkdirSync(join(dir, 'src', 'build'), { recursive: true });
    writeFileSync(join(dir, 'src', 'build', 'gen.js'), 'a()\n'.repeat(10));
    g('add', '-A');
    g('commit', '-qm', 'init');
  }));
  assert.equal(r.checks.find((c) => c.id === 'sensitive-files').status, 'pass');
  assert.equal(r.stats.codeLines, 12);
  assert.equal(r.stats.docLines, 1003);
});

test('.env with a real secret is flagged', async () => {
  const r = await run(repo((dir, g) => {
    writeFileSync(join(dir, '.env'), `PORT=3000\nSTRIPE_SECRET=${'Zq81mPx2LwKd9'}\n`);
    g('add', '-A');
    g('commit', '-qm', 'init');
  }));
  assert.equal(r.checks.find((c) => c.id === 'sensitive-files').status, 'fail');
});

test('contributors merge by email, login and name, but never across different GitHub logins', async () => {
  const r = await run(repo((dir, g) => {
    const as = (name, email, i) => {
      writeFileSync(join(dir, `f${i}.txt`), `${i}\n`);
      g('add', '-A');
      g('commit', '-qm', `c${i}`, '--author', `${name} <${email}>`);
    };
    as('Ada', 'ada@x.com', 1);
    as('Ada Lovelace', 'ada@x.com', 2);
    as('ada lovelace', 'ada@work.com', 3);
    as('Alex', '1+alex@users.noreply.github.com', 4);
    as('Alex', '2+alex2@users.noreply.github.com', 5);
  }));
  const list = r.contributors.list.map((c) => [c.login, c.commits]).sort((a, b) => String(a[0]).localeCompare(String(b[0])));
  assert.equal(r.contributors.total, 3);
  assert.deepEqual(list, [['alex', 1], ['alex2', 1], [null, 3]]);
});

test('check titles describe the outcome, not the goal', async () => {
  const r = await run(repo((dir, g) => {
    writeFileSync(join(dir, 'a.js'), `k="${KEY}"\n`);
    g('add', '-A');
    g('commit', '-qm', 'init');
  }));
  const titles = Object.fromEntries(r.checks.map((c) => [c.id, `${c.status}: ${c.title}`]));
  assert.equal(titles['head-secrets'], 'fail: Credentials found in the current code');
  assert.equal(titles['history-secrets'], 'fail: Credentials found in git history');
  assert.equal(titles['sensitive-files'], 'pass: No secret files (.env, SSH keys, keystores) ever committed');
});
