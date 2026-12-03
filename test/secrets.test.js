import test from 'node:test';
import assert from 'node:assert/strict';
import { scanText, redact, sensitiveFile } from '../secrets.js';

const hits = {
  'aws-key-id': `const k = "${'AKIA' + 'Z7Q3XK4M2P9LWB8N'}";`,
  'aws-secret': `AWS_SECRET_ACCESS_KEY="${'wJalrXUtnFEMI/K7MDENG/' + 'bPxRfiCYzQ8vT2mN4k'}"`,
  'github-token': `token: ${'ghp_' + 'a1B2'.repeat(9)}`,
  'github-pat': `${'github_pat_' + '11AB'.repeat(6)}`,
  'gitlab-token': `${'glpat-' + 'x9Y8z7W6v5U4t3S2r1Q0'}`,
  'slack-token': `${'xoxb-' + '123456789012-abcdefABCDEF'}`,
  'slack-webhook': `${'https://hooks.slack.com/services/' + 'T00000000/B00000000/XXXXabcd1234'}`,
  'stripe-key': `${'sk_live_' + '4eC39HqLyjWDarjtT1zdp7dc'}`,
  'google-api-key': `${'AIza' + 'SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBW-'}"`,
  'google-oauth-secret': `${'GOCSPX-' + 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4'}`,
  'private-key': '-----BEGIN RSA ' + 'PRIVATE KEY-----',
  'openai-key': `${'sk-proj-' + 'abcdEFGH1234' + 'T3BlbkFJ' + 'ijklMNOP5678qrstUVWX'}`,
  'anthropic-key': `${'sk-ant-' + 'api03-' + 'Ab1_'.repeat(20)}`,
  'sendgrid-key': `${'SG.' + 'a'.repeat(22) + '.' + 'B'.repeat(43)}`,
  'npm-token': `${'npm_' + 'Ab12'.repeat(9)}`,
  'telegram-token': `${'123456789:AA' + 'Hc'.repeat(16) + 'x'}`,
  'url-password': `DATABASE_URL=${'postgres://app:' + 'Zq81mPx2Lw'}@db.prod.example.net:5432/app`,
  'generic-secret': `DB_PASSWORD=${'Xk9mpL2mQ7vR'}`,
};

for (const [rule, text] of Object.entries(hits)) {
  test(`hit: ${rule}`, () => {
    assert.ok(scanText(text).some((f) => f.rule === rule), `${rule} missed: ${text}`);
  });
}

test('generic rule ignores placeholders, urls, identifiers and words', () => {
  const misses = [
    'password = "changeme123"',
    'DB_PASSWORD=${DB_PASSWORD}',
    'authUrl = "https://accounts.google.com/o/oauth2/v2/auth"',
    "tokenEndpoint: 'https://oauth2.googleapis.com/token'",
    'secretName = "prod/my-service/db-credentials"',
    'author = "https://github.com/someone/repo-x"',
    'passwordResetLabel: "Forgot-your-password-link"',
    'password: process.env.DB_PASS1',
    'api_key = os.environ["API_KEY"]',
    'postgres://' + 'postgres:postgres' + '@localhost:5432/db',
    'postgres://' + 'user:Zq81mPx2Lw' + '@localhost/db',
    "apiKey: 'tenant-openai-key-1234'",
    "apiKey: 'pin-key-2468'",
    'DATABASE_URL: postgres://app_rw:${APP_RW_DB_PASSWORD:-app_rw_dev}@postgres:5432/app',
    'credentials: { accessKeyId: c.S3_ACCESS_KEY, secretAccessKey: c.S3_SECRET_KEY }',
  ];
  for (const m of misses) assert.deepEqual(scanText(m), [], m);
});

test('review regressions: glued keys, AWS JSON form, URL creds, new providers', () => {
  const must = {
    'aws-key-id': `KEY_${'AKIA' + 'Z7Q3XK4M2P9LWB8N'}_prod`,
    'github-token': `GH_TOKEN_${'ghp_' + 'a1B2'.repeat(9)}`,
    'aws-secret': `{"SecretAccessKey": "${'wJalrXUtnFEMI/K7MDENG/' + 'bPxRfiCYzQ8vT2mN4k'}"}`,
    'url-password': `git remote add o ${'https://deploy:' + 'Zq81mPx2Lw'}@git.example.com/r.git`,
    'huggingface-token': `${'hf_' + 'aBcDeFgHiJ'.repeat(3) + 'kLmN'}`,
    'npm-auth': `//registry.npmjs.org/:_authToken=${'npm' + 'AbCd1234EfGh5678IjKl'}`,
  };
  for (const [rule, text] of Object.entries(must)) assert.ok(scanText(text).some((f) => f.rule === rule), `${rule}: ${text}`);
  for (const text of ['DB_PASSWORD=Fastest9Kd2mQvR', 'password = "Xk9mpL2token7Rq"', `JWT_SECRET=${'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.' + 'SflKxwRJSMeKKF2QT4fw'}`, 'password = "Ab1/Cd2+Ef3=Gh4"']) {
    assert.ok(scanText(text).some((f) => f.rule === 'generic-secret'), text);
  }
  for (const text of ['privateKey: Uint8Array;', 'secret: Uint8Array', '"passwordHint": "Use8CharsAndNumbers"', 'apiKeyHeader = "X-Api-Key-V2"', "const HEADER = '-----BEGIN " + "PRIVATE KEY-----';"]) {
    assert.deepEqual(scanText(text), [], text);
  }
  assert.ok(scanText('-----BEGIN RSA ' + 'PRIVATE KEY-----').length === 1);
  assert.ok(scanText('"key": "-----BEGIN ' + 'PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC"').length === 1);
});

test('reports line numbers', () => {
  const [f] = scanText(`a\nb\nkey=${'AKIA' + 'Z7Q3XK4M2P9LWB8N'}\n`);
  assert.equal(f.line, 3);
});

test('secret inside a very long minified line is still found', () => {
  const t = 'x'.repeat(50000) + ' "' + 'AKIA' + 'Z7Q3XK4M2P9LWB8N' + '" ' + 'y'.repeat(50000);
  assert.ok(scanText(t).some((f) => f.rule === 'aws-key-id'));
});

test('adversarial input stays fast', () => {
  const evil = [
    'sk-'.repeat(350000) + 'T3BlbkFJ',
    'password='.repeat(120000),
    'a_'.repeat(500000) + 'secret',
    'postgres://' + ':'.repeat(1000000),
  ];
  for (const e of evil) {
    const t0 = Date.now();
    scanText(e);
    assert.ok(Date.now() - t0 < 1500, `slow: ${Date.now() - t0}ms on ${e.slice(0, 20)}`);
  }
});

test('redaction never reveals the full value', () => {
  const tok = 'ghp_' + 'a1B2'.repeat(9);
  const r = redact(tok, 'github-token');
  assert.ok(!r.includes(tok.slice(4, 20)));
  assert.ok(r.length < tok.length / 3);
  assert.equal(redact('Xk9mpL2mQ7vR', 'generic-secret'), '••••••••');
  assert.equal(redact('Zq81mPx2LwLongerThanTwenty', 'url-password'), '••••••••');
});

test('sensitive file names', () => {
  assert.ok(sensitiveFile('.env'));
  assert.ok(sensitiveFile('config/.env.production'));
  assert.ok(sensitiveFile('home/.ssh/' + 'id_' + 'rsa'));
  assert.ok(sensitiveFile('android/release.keystore'));
  assert.equal(sensitiveFile('android/app/debug.keystore'), null);
  assert.ok(sensitiveFile('.git-credentials'));
  assert.ok(sensitiveFile('keys/id_ed25519_github'));
  assert.equal(sensitiveFile('.env.example'), null);
  assert.equal(sensitiveFile('id_rsa.pub'), null);
  assert.equal(sensitiveFile('src/env.js'), null);
});
