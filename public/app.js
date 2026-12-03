const DOCS_URL = 'https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository';
const $ = (s) => document.querySelector(s);
const fmt = (n) => Number(n ?? 0).toLocaleString('en-US');

function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
  return el;
}

const gh = (...parts) => 'https://github.com/' + parts.map(encodeURIComponent).join('/');

function parseRepo(raw) {
  const s = raw.trim();
  if (!s) return { error: 'Paste a repository link first.' };
  const full = /^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : /^(?:www\.)?github\.com\//i.test(s) ? `https://${s}` : `https://github.com/${s}`;
  let url;
  try {
    url = new URL(full);
  } catch {
    return { error: 'That does not look like a link.' };
  }
  if (!/^(?:www\.)?github\.com$/i.test(url.hostname) || url.port || url.username) return { error: 'Only public github.com repositories work here.' };
  const [owner, repo] = url.pathname.split('/').filter(Boolean);
  const name = repo?.replace(/\.git$/i, '');
  if (!owner || !name || !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(owner) || !/^[A-Za-z0-9._-]{1,100}$/.test(name)) {
    return { error: 'Use a repository link like github.com/owner/repo.' };
  }
  return { slug: `${owner}/${name}` };
}

function ago(iso) {
  const days = (Date.now() - new Date(iso)) / 864e5;
  if (days < 1) return 'today';
  if (days < 60) return `${Math.round(days)}d ago`;
  if (days < 730) return `${Math.round(days / 30)}mo ago`;
  return `${Math.round(days / 365)}y ago`;
}

const day = (iso) => (iso ? iso.slice(0, 10) : '—');

function bar(pct, cells = 20) {
  const n = Math.max(pct > 0 ? 1 : 0, Math.round((pct / 100) * cells));
  return h('span', { class: 'bar', 'aria-hidden': 'true' }, h('span', { class: 'fill' }, '█'.repeat(n)), h('span', { class: 'rest' }, '░'.repeat(cells - n)));
}

const form = $('#scan');
const input = $('#url');
const hint = $('#hint');
const clear = $('#clear');
const syncClear = () => {
  clear.hidden = !input.value || input.readOnly;
};
const go = $('#go');
const log = $('#log');
const report = $('#report');
let controller = null;
let timer = null;

function setHint(msg) {
  hint.textContent = msg || '';
  input.setAttribute('aria-invalid', msg ? 'true' : 'false');
}

function setBusy(busy) {
  go.textContent = busy ? 'Stop scan' : 'Scan repo';
  go.classList.toggle('stop', busy);
  input.readOnly = busy;
  syncClear();
}

function logLine(stage, msg) {
  const last = log.lastElementChild;
  if (last?.dataset.stage === stage && last.classList.contains('run')) {
    last.querySelector('.msg').textContent = msg;
    return;
  }
  if (last?.classList.contains('run')) {
    last.className = 'ok';
    last.querySelector('.st').textContent = 'ok';
  }
  log.append(h('li', { class: 'run', 'data-stage': stage }, h('span', { class: 'st' }, '....'), h('span', { class: 'msg' }, msg)));
}

function finishLog(ok, msg) {
  const last = log.lastElementChild;
  if (last?.classList.contains('run')) {
    last.className = ok ? 'ok' : 'err';
    last.querySelector('.st').textContent = ok ? 'ok' : 'fail';
  }
  if (msg) log.append(h('li', { class: ok ? 'ok' : 'err' }, h('span', { class: 'st' }, ok ? 'done' : 'error'), h('span', { class: 'msg' }, msg)));
}

function startTimer() {
  const t0 = Date.now();
  const tick = () => {
    const s = Math.floor((Date.now() - t0) / 1000);
    $('#timer').textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  };
  tick();
  timer = setInterval(tick, 1000);
}

async function scan(raw) {
  const parsed = parseRepo(raw);
  if (parsed.error) {
    setHint(parsed.error);
    input.focus();
    return;
  }
  setHint('');
  history.replaceState(null, '', `?repo=${encodeURIComponent(parsed.slug)}`);
  controller = new AbortController();
  setBusy(true);
  report.hidden = true;
  report.replaceChildren();
  log.replaceChildren();
  $('#feed-title').textContent = `Scanning ${parsed.slug}`;
  $('#progress').hidden = false;
  startTimer();
  let settled = false;
  const t0 = Date.now();
  try {
    const res = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: parsed.slug }),
      signal: controller.signal,
    });
    if (!res.ok || !res.body) {
      const j = await res.json().catch(() => ({}));
      throw new Error(j.error || `Server answered ${res.status}.`);
    }
    const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
    let buf = '';
    const handle = (line) => {
      if (!line.trim()) return;
      const ev = JSON.parse(line);
      if (ev.stage) logLine(ev.stage, ev.msg);
      else if (ev.error) {
        settled = true;
        finishLog(false, ev.error);
        setHint(ev.error);
      } else if (ev.result) {
        settled = true;
        try {
          render(ev.result);
          finishLog(true, `Report ready in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
        } catch {
          finishLog(false, 'The report could not be displayed.');
        }
      }
    };
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += value;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        handle(buf.slice(0, i));
        buf = buf.slice(i + 1);
      }
    }
    handle(buf);
    if (!settled) throw new Error('The connection closed before the scan finished.');
  } catch (e) {
    if (!settled) {
      const msg = e.name === 'AbortError' ? 'Scan stopped.' : e.message || 'The scan failed.';
      finishLog(false, msg);
      if (e.name !== 'AbortError') setHint(msg);
    }
  } finally {
    clearInterval(timer);
    controller = null;
    setBusy(false);
  }
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  if (controller) controller.abort();
  else scan(input.value);
});

input.addEventListener('input', () => {
  if (hint.textContent) setHint('');
  syncClear();
});

clear.addEventListener('click', () => {
  input.value = '';
  setHint('');
  syncClear();
  input.focus();
});

input.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !clear.hidden) {
    e.preventDefault();
    clear.click();
  }
});

document.querySelectorAll('.sample').forEach((b) =>
  b.addEventListener('click', () => {
    if (controller) return;
    input.value = `github.com/${b.dataset.repo}`;
    syncClear();
    scan(input.value);
  }),
);

function section(title, aside, ...body) {
  return h('section', {}, h('h2', {}, title, aside ? h('small', {}, aside) : null), ...body);
}

function table(head, rows, cls) {
  return h(
    'div',
    { class: 'scroll' },
    h('table', { class: cls }, h('thead', {}, h('tr', {}, head.map(([label, cls]) => h('th', { class: cls }, label)))), h('tbody', {}, rows)),
  );
}

function commitCell(slug, f) {
  if (!f.commit) return h('td', { class: 'muted', 'data-label': 'Added in' }, 'unknown');
  return h('td', { 'data-label': 'Added in' }, h('a', { href: `${gh(...slug.split('/'))}/commit/${f.commit}`, target: '_blank', rel: 'noopener noreferrer' }, f.commit.slice(0, 7)), h('span', { class: 'muted' }, ` ${day(f.date)}`));
}

const TAGS = { pass: '[ OK ]', fail: '[FAIL]', warn: '[ ?? ]' };
const STATUS_TEXT = { pass: 'Passed', fail: 'Failed', warn: 'Could not confirm' };

function renderCheck(slug, c) {
  const n = c.findings.length + (c.more || 0);
  const note = c.status === 'fail' ? `${fmt(n)} found${c.note ? ` · ${c.note}` : ''}` : c.note;
  const isFile = c.id === 'sensitive-files';
  const rows = c.findings.map((f) =>
    h(
      'tr',
      {},
      h('td', { 'data-label': 'Type' }, f.type),
      h('td', { class: 'path', 'data-label': 'Where' }, f.line ? `${f.path}:${f.line}` : f.path, f.also?.length ? h('span', { class: 'also' }, f.also.map((a) => h('span', {}, `also ${a}`))) : null),
      commitCell(slug, f),
      isFile ? null : h('td', { 'data-label': 'Value' }, h('code', {}, f.value)),
      h('td', { 'data-label': 'Now' }, f.atHead ? 'still in code' : 'history only'),
    ),
  );
  const head = [['Type'], ['Where'], ['Added in'], ...(isFile ? [] : [['Value']]), ['Now']];
  return h(
    'li',
    { class: `check ${c.status}` },
    h(
      'div',
      { class: 'check-row' },
      h('span', { class: 'tag', 'aria-hidden': 'true' }, TAGS[c.status]),
      h('div', {}, h('p', { class: 'check-title' }, c.title), note ? h('p', { class: 'check-note' }, `${STATUS_TEXT[c.status]}. ${note}`) : h('p', { class: 'check-note' }, STATUS_TEXT[c.status] + '.')),
    ),
    c.findings.length
      ? h('details', { open: c.status === 'fail' && c.findings.length <= 5 }, h('summary', {}, `Show ${c.findings.length === 1 ? 'finding' : `${fmt(c.findings.length)} findings`}`), table(head, rows, 'findings'), c.more ? h('p', { class: 'muted' }, `+ ${fmt(c.more)} more not listed`) : null)
      : null,
  );
}

function fixBox() {
  return h(
    'aside',
    { class: 'fix', 'aria-labelledby': 'fix-title' },
    h('h3', { id: 'fix-title' }, 'Credentials were committed. Deleting the file is not enough.'),
    h('p', {}, 'A secret stays in git history, forks and clones even after a new commit removes it. Clean it up in this order:'),
    h(
      'ol',
      {},
      h('li', {}, h('strong', {}, 'Revoke and rotate'), ' every exposed key or password now. Assume it has already been copied.'),
      h('li', {}, h('strong', {}, 'Rewrite history'), ' with ', h('code', {}, 'git filter-repo'), ' (or BFG) to purge the files and strings.'),
      h('li', {}, h('strong', {}, 'Force-push'), ' the cleaned branches and tags, and have collaborators re-clone.'),
      h('li', {}, h('strong', {}, 'Contact GitHub Support'), ' to drop cached views and pull-request references.'),
    ),
    h('a', { class: 'doc', href: DOCS_URL, target: '_blank', rel: 'noopener noreferrer' }, 'GitHub Docs: Removing sensitive data from a repository ↗'),
  );
}

function render(r) {
  const slug = r.repo.slug;
  const [owner, name] = slug.split('/');
  const s = r.stats;
  const facts = [];
  if (r.repo.metaAvailable) {
    facts.push(`★ ${fmt(r.repo.stars)} stars`, `⑂ ${fmt(r.repo.forks)} forks`);
    if (r.repo.license) facts.push(`license ${r.repo.license}`);
    if (r.repo.defaultBranch) facts.push(`branch ${r.repo.defaultBranch}`);
  }
  const head = h(
    'section',
    {},
    h('p', { class: 'repo-title' }, h('a', { href: gh(owner, name), target: '_blank', rel: 'noopener noreferrer' }, `${owner}/`, h('strong', {}, name))),
    r.repo.description ? h('p', { class: 'repo-desc' }, r.repo.description) : null,
    h(
      'ul',
      { class: 'facts' },
      facts.map((f) => h('li', {}, f)),
      r.repo.archived ? h('li', { class: 'flag' }, 'archived') : null,
      r.repo.fork ? h('li', { class: 'flag' }, 'fork') : null,
    ),
  );

  const passed = r.checks.filter((c) => c.status === 'pass').length;
  const anyFail = r.checks.some((c) => c.status === 'fail');
  const checks = section(
    'Credential checks',
    `${passed} of ${r.checks.length} passed`,
    h('ul', { class: 'checks' }, r.checks.map((c) => renderCheck(slug, c))),
    anyFail ? fixBox() : null,
    h('p', { class: 'muted' }, `Scanned ${fmt(r.scan.scanned)} file versions across all branches and tags with ${r.scan.rules} rules. Pull-request refs and forks are not included.`),
    r.scan.testIgnored ? h('p', { class: 'muted' }, `Ignored ${fmt(r.scan.testIgnored)} hard-coded test value${r.scan.testIgnored === 1 ? '' : 's'} in test, fixture and mock files. Real provider keys (AWS, GitHub, Stripe…) still fail there.`) : null,
  );

  const codebase = section(
    'Codebase',
    s.commits ? `default branch, as of ${day(s.lastCommit)}` : 'empty repository',
    s.partial ? h('p', { class: 'check-note' }, 'Partial count: some files were over 5 MB or the time budget ran out.') : null,
    h(
      'div',
      { class: 'big' },
      h('div', {}, h('strong', {}, fmt(s.codeLines)), h('span', {}, 'lines of code')),
      h('div', {}, h('strong', {}, fmt(r.contributors.total)), h('span', {}, 'contributors')),
      h('div', {}, h('strong', {}, fmt(s.commits)), h('span', {}, 'commits')),
    ),
    h(
      'ul',
      { class: 'ledger' },
      [
        ['Docs & data lines', fmt(s.docLines)],
        ['Total lines (incl. blank)', fmt(s.lines)],
        ['Files', fmt(s.files)],
        ['Text files counted', fmt(s.textFiles)],
        ['Vendored / generated skipped', fmt(s.vendoredFiles)],
        ['Languages', fmt(s.languages.length)],
        ['Branches', fmt(s.branches)],
        ['Tags', fmt(s.tags)],
        ['First commit', s.firstCommit ? `${day(s.firstCommit)} (${ago(s.firstCommit)})` : '—'],
        ['Last commit', s.lastCommit ? `${day(s.lastCommit)} (${ago(s.lastCommit)})` : '—'],
        ...(r.repo.metaAvailable && r.repo.sizeKB ? [['Repository size', `${fmt(Math.max(1, Math.round(r.repo.sizeKB / 1024)))} MB`]] : []),
      ].map(([k, v]) => h('li', {}, h('span', { class: 'k' }, k), h('span', { class: 'dots' }), h('span', { class: 'v' }, v))),
    ),
  );

  const langs = s.languages.length
    ? section(
        'Languages',
        'share of code lines',
        table(
          [['Language'], ['Share', 'num'], ['', 'barcol'], ['Lines', 'num'], ['Files', 'num']],
          s.languages.slice(0, 12).map((l) => h('tr', {}, h('td', {}, l.name), h('td', { class: 'num' }, `${l.pct}%`), h('td', { class: 'barcol' }, bar(l.pct)), h('td', { class: 'num' }, fmt(l.lines)), h('td', { class: 'num' }, fmt(l.files)))),
        ),
      )
    : null;

  const people = r.contributors.list;
  const top = people[0]?.commits || 1;
  const personRow = (p, i) =>
    h(
      'tr',
      {},
      h('td', { class: 'num muted' }, i + 1),
      h('td', {}, p.login ? h('a', { href: gh(p.login), target: '_blank', rel: 'noopener noreferrer' }, p.name) : p.name, p.bot ? h('span', { class: 'bot' }, ' bot') : null),
      h('td', { class: 'num' }, fmt(p.commits)),
      h('td', { class: 'barcol' }, bar((p.commits / top) * 100, 16)),
    );
  const tbodyRows = people.slice(0, 15).map(personRow);
  const contribTable = table([['#', 'num'], ['Name'], ['Commits', 'num'], ['', 'barcol']], tbodyRows);
  const showAll =
    people.length > 15
      ? h(
          'button',
          {
            type: 'button',
            class: 'more',
            onclick: (e) => {
              contribTable.querySelector('tbody').replaceChildren(...people.map(personRow));
              e.currentTarget.remove();
            },
          },
          `Show all ${fmt(people.length)}`,
        )
      : null;
  const contributors = people.length
    ? section('Contributors', `${fmt(people.length)} commit authors on the default branch`, contribTable, showAll)
    : null;

  const largest = s.largest.length
    ? section(
        'Largest files',
        'by lines',
        table(
          [['File'], ['Lines', 'num']],
          s.largest.map((f) => h('tr', {}, h('td', { class: 'path' }, f.path), h('td', { class: 'num' }, fmt(f.lines)))),
        ),
      )
    : null;

  report.replaceChildren(...[head, checks, codebase, langs, contributors, largest].filter(Boolean));
  report.hidden = false;
  head.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
}

const preset = new URLSearchParams(location.search).get('repo');
if (preset) {
  input.value = `github.com/${preset}`;
  syncClear();
  go.focus();
}
