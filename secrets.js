const PLACEHOLDER = /^(?:\$|\{|<|%|\[|@|\()|x{4,}|\*{3,}|\.{3}|^(?:change.?me|changeit|your|my|example|dummy|sample|placeholder|redacted|fake|test|mock|foo|demo|default)(?:[-_.\d]|$)|(?:[-_.]|^)(?:here|example|placeholder|changeme)$|^(?:null|none|undefined|todo|secret|password|passwd|token|pass|admin|root|true|false)$/i;
const LOCAL_HOST = /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|host\.docker\.internal|\[::1\])$/i;
const NOT_A_SECRET_KEY = /(?:hint|label|header|name|field|hash|sha|length|len|min|max|policy|regex|pattern|url|uri|path|file|type|placeholder|prompt|message|msg|text|title|reset|confirm|strength|visible|id)$/i;

export function entropy(s) {
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function looksLikeRealPassword(v) {
  if (PLACEHOLDER.test(v)) return false;
  if (!/[A-Za-z]/.test(v) || !/\d/.test(v)) return false;
  if (/:\/\/|[(){}[\]\s@$]|^-/.test(v)) return false;
  if (/^\.{0,2}\//.test(v) || /^[\w.-]+(?:\/[\w.-]+)+\/?$/.test(v)) return false;
  if (!v.startsWith('eyJ') && /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/.test(v)) return false;
  if (/^(?:[a-z]+|\d+)(?:[-_.](?:[a-z]+|\d+))+$/i.test(v)) return false;
  return entropy(v) >= 3;
}

function privateKeyBody(_v, m) {
  const after = m.input.slice(m.index + m[0].length);
  return after.trim() === '' || /^(?:\\r)?\\n[A-Za-z0-9+/]{16}/.test(after) || /^\s+[A-Za-z0-9+/]{40}/.test(after);
}

export const RULES = [
  { id: 'aws-key-id', label: 'AWS access key ID', kw: ['akia', 'asia'], re: /(?<![A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Za-z0-9])/g },
  { id: 'aws-secret', label: 'AWS secret access key', kw: ['secret'], re: /(?:secret_?access_?key|aws_?secret_?key)["']?\s{0,5}[:=]\s{0,5}["']?([A-Za-z0-9\/+=]{40})(?![A-Za-z0-9\/+=])/gi },
  { id: 'github-token', label: 'GitHub token', kw: ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'], re: /(?<![A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{36,255})(?![A-Za-z0-9])/g },
  { id: 'github-pat', label: 'GitHub fine-grained token', kw: ['github_pat_'], re: /(?<![A-Za-z0-9])(github_pat_[A-Za-z0-9_]{22,255})/g },
  { id: 'gitlab-token', label: 'GitLab token', kw: ['glpat-'], re: /(?<![A-Za-z0-9])(glpat-[A-Za-z0-9_-]{20,})/g },
  { id: 'slack-token', label: 'Slack token', kw: ['xox', 'xapp-'], re: /(?<![A-Za-z0-9])((?:xox[baprs]|xapp)-[A-Za-z0-9-]{10,})/g },
  { id: 'slack-webhook', label: 'Slack webhook URL', kw: ['hooks.slack.com'], re: /(https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]+)/g },
  { id: 'stripe-key', label: 'Stripe live key', kw: ['k_live_'], re: /(?<![A-Za-z0-9])([sr]k_live_[A-Za-z0-9]{20,})/g },
  { id: 'google-api-key', label: 'Google API key', kw: ['aiza'], re: /(?<![A-Za-z0-9])(AIza[0-9A-Za-z_-]{35})/g },
  { id: 'google-oauth-secret', label: 'Google OAuth client secret', kw: ['gocspx-'], re: /(?<![A-Za-z0-9])(GOCSPX-[A-Za-z0-9_-]{28})/g },
  { id: 'private-key', label: 'Private key', kw: ['private key'], re: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)/g, public: true, valid: privateKeyBody },
  { id: 'openai-key', label: 'OpenAI API key', kw: ['t3blbkfj'], re: /(?<![A-Za-z0-9])(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})/g, valid: (v) => v.includes('T3BlbkFJ') },
  { id: 'anthropic-key', label: 'Anthropic API key', kw: ['sk-ant-'], re: /(?<![A-Za-z0-9])(sk-ant-[A-Za-z0-9_-]{80,})/g },
  { id: 'huggingface-token', label: 'Hugging Face token', kw: ['hf_'], re: /(?<![A-Za-z0-9])(hf_[A-Za-z]{34})(?![A-Za-z0-9])/g },
  { id: 'shopify-token', label: 'Shopify access token', kw: ['shpat_', 'shpss_', 'shpca_', 'shppa_'], re: /(?<![A-Za-z0-9])(shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32})(?![A-Za-z0-9])/g },
  { id: 'digitalocean-token', label: 'DigitalOcean token', kw: ['_v1_'], re: /(?<![A-Za-z0-9])(do[por]_v1_[a-f0-9]{64})(?![A-Za-z0-9])/g },
  { id: 'azure-storage-key', label: 'Azure storage account key', kw: ['accountkey='], re: /AccountKey=([A-Za-z0-9+\/]{86}==)/gi },
  { id: 'sendgrid-key', label: 'SendGrid API key', kw: ['sg.'], re: /(?<![A-Za-z0-9])(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})/g },
  { id: 'twilio-key', label: 'Twilio API key', kw: ['sk'], re: /(?<![A-Za-z0-9])(SK[0-9a-fA-F]{32})(?![A-Za-z0-9])/g },
  { id: 'npm-token', label: 'npm token', kw: ['npm_'], re: /(?<![A-Za-z0-9])(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])/g },
  { id: 'npm-auth', label: 'npm registry auth token', kw: ['_auth'], re: /_auth(?:Token)?\s{0,5}=\s{0,5}["']?([^\s"'$]{20,})/g, mask: true },
  { id: 'telegram-token', label: 'Telegram bot token', kw: [':aa'], re: /(?<![A-Za-z0-9])(\d{8,10}:AA[A-Za-z0-9_-]{33})/g },
  {
    id: 'url-password', label: 'Password inside a URL', kw: ['://'], mask: true, weak: true,
    re: /(?<![A-Za-z0-9])(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?|s?ftp|smtps?|git):\/\/([^\s:\/@]{0,64}):([^\s@\/]{3,128})@([^\s\/:?#"'`]+)/gi,
    pick: (m) => m[2],
    valid: (pass, m) => !LOCAL_HOST.test(m[3]) && pass !== m[1] && !PLACEHOLDER.test(pass) && pass.length >= 6 && !/^\$|^\{|^</.test(pass),
  },
  {
    id: 'generic-secret', label: 'Hard-coded password / secret', kw: ['pass', 'pwd', 'secret', 'key', 'token'], mask: true, weak: true,
    re: /((?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)[A-Za-z0-9_-]{0,20})["']?\s{0,5}(:=|=>|:|=)\s{0,5}(["'`]?)([^"'\s,;`]{8,200})/gi,
    pick: (m) => m[4],
    valid: (v, m) => !NOT_A_SECRET_KEY.test(m[1]) && (m[3] || m[2] !== ':' || v.length >= 12) && looksLikeRealPassword(v),
  },
];

const WINDOW = 4000;
const OVERLAP = 300;

function* windows(line) {
  if (line.length <= WINDOW) {
    yield line;
    return;
  }
  for (let i = 0; i < line.length; i += WINDOW - OVERLAP) yield line.slice(i, i + WINDOW);
}

export function scanText(text) {
  const lower = text.toLowerCase();
  const active = RULES.filter((r) => r.kw.some((k) => lower.includes(k)));
  if (!active.length) return [];
  const out = [];
  const seen = new Set();
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    for (const chunk of windows(lines[i])) {
      for (const rule of active) {
        rule.re.lastIndex = 0;
        for (const m of chunk.matchAll(rule.re)) {
          const value = rule.pick ? rule.pick(m) : m[1];
          if (rule.valid && !rule.valid(value, m)) continue;
          const key = rule.id + '\0' + value;
          if (seen.has(key)) continue;
          seen.add(key);
          out.push({ rule: rule.id, label: rule.label, value, line: i + 1 });
        }
      }
    }
  }
  const specific = out.filter((f) => f.rule !== 'generic-secret').map((f) => f.value);
  return out.filter((f) => f.rule !== 'generic-secret' || !specific.some((v) => v.includes(f.value) || f.value.includes(v)));
}

export function redact(value, ruleId) {
  const rule = RULES.find((r) => r.id === ruleId);
  if (rule?.public) return value;
  if (rule?.mask || value.length < 20) return '•'.repeat(8);
  const head = value.slice(0, Math.min(4, Math.floor(value.length * 0.12)));
  return `${head}…${value.slice(-2)}`;
}

const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|spec|specs|fixtures?|__fixtures__|__mocks__|mocks?|e2e|cypress|testdata|test-data|examples?|samples?)\/|\.(?:test|spec|e2e|stories)\.[a-z0-9]+$|_test\.(?:go|py|rb|exs)$|(?:^|\/)test_[^/]+\.py$|(?:^|\/)conftest\.py$/i;

export function isTestPath(path) {
  return TEST_PATH.test(path);
}

export function isWeakRule(ruleId) {
  return !!RULES.find((r) => r.id === ruleId)?.weak;
}

const ENV_SAFE = /\.(?:example|sample|template|tmpl|tpl|dist|defaults?|schema)$/i;
const ENV_SECRET_LINE = /^\s*(?:export\s+)?[A-Za-z0-9_.-]*(?:PASS|SECRET|TOKEN|KEY|PRIVATE|CREDENTIAL|AUTH|DSN|DATABASE_URL)[A-Za-z0-9_]*\s*=\s*["']?([^"'#\s]+)/i;

export function envHasSecret(text) {
  return text.split('\n').some((line) => {
    const v = line.match(ENV_SECRET_LINE)?.[1];
    return !!v && v.length >= 6 && !/^\d+$/.test(v) && !PLACEHOLDER.test(v);
  });
}

const SENSITIVE_FILES = [
  [/^\.env(?:\..+)?$/i, 'Environment file with secrets (.env)', 'env'],
  [/^id_(?:rsa|dsa|ecdsa|ed25519)(?:[_-][\w-]+)?$/, 'SSH private key'],
  [/\.(?:p12|pfx)$/i, 'PKCS#12 certificate bundle'],
  [/^(?!debug\.keystore$).+\.(?:jks|keystore)$/i, 'Java / Android keystore'],
  [/\.kdbx$/i, 'KeePass database'],
  [/^\.htpasswd$/, 'htpasswd file'],
  [/^\.netrc$/, '.netrc credentials'],
  [/^\.pypirc$/, '.pypirc credentials'],
  [/^\.git-credentials$/, 'Git credential store'],
  [/^\.pgpass$/, 'PostgreSQL password file'],
  [/^\.dockercfg$/, 'Docker registry credentials'],
  [/^terraform\.tfstate(?:\.backup)?$/, 'Terraform state'],
  [/^service[-_]?account.*\.json$/i, 'Cloud service-account key'],
];

export function sensitiveFile(path) {
  const base = path.split('/').pop();
  if (/^\.env/i.test(base) && ENV_SAFE.test(base)) return null;
  for (const [re, label, kind] of SENSITIVE_FILES) if (re.test(base)) return { label, needsContent: kind === 'env' };
  return null;
}
