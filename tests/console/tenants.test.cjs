// Browser test of the console's tenant pages (tenancy on, ADR-0039). Run it with
// scripts/console-smoke.sh, which starts crates/attenuo-server/examples/console_tenants.rs (a
// real server whose tenancy is turned on through the test-only constructor, since a config
// file cannot turn it on yet) with console sign-in and the fake provider of
// examples/console_sso.rs, plus the users' identity provider of examples/mock_idp.rs.
//
// The server has three tenants, alpha, beta and gamma, with the same agent id, the same user
// and identity provider and the same upstream name. The provider's user starts in the groups
// staff (the default tenant's operator), team-alpha (alpha's admin) and team-beta (beta's
// viewer), and in none of gamma's. Each tenant is filled over its own routes with calls of a
// tool named after it, so a page can be told apart by what it shows.
//
// The steps share one page, in order: the picker lists alpha, beta and default and never gamma;
// every page, for alpha and for beta, shows only that tenant's data and sends every request to
// that tenant's prefix; gamma is not reachable by the picker, the address or a crafted id; a
// name in whoami that breaks the tenant name rule is left out; a slow answer of alpha that
// lands after a switch to beta is dropped; an approval grant in alpha
// with an old sign-in steps up and is retried in alpha; then the platform's admin (a second
// sign-in with the platform's group) lists the tenants and opens an access to gamma, which the
// picker then lists with its end. Every page is checked in both themes.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { Console } = require('./lib/browser.cjs');

function need(k) {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is not set; run the smoke test with scripts/console-smoke.sh`);
  return v;
}

const UI = need('CONSOLE_SMOKE_TEN_UI');
const SERVER = need('CONSOLE_SMOKE_TEN_SERVER');
const IDP = need('CONSOLE_SMOKE_TEN_IDP');
const USER_IDP = need('CONSOLE_SMOKE_TEN_USER_IDP');
const AGENT_SECRET = need('CONSOLE_SMOKE_TEN_AGENT_SECRET');
const OPERATORS = Object.fromEntries(need('CONSOLE_SMOKE_TEN_OPERATOR_TOKENS').trim().split(/\s+/).map((p) => p.split('=')));
const SHOTS = process.env.CONSOLE_SMOKE_SHOTS;
const NAME = 'Tess <i>Tenant</i>';
const TENANTS = ['alpha', 'beta', 'gamma'];
const BASE_GROUPS = ['staff', 'team-alpha', 'team-beta'];

/** What each tenant holds: its lease, chain, pending approval, first record and tool. */
const data = {};
let c;

/** The tool every call of tenant `t` names, which no other tenant has in its log. */
const tool = (t) => `get_${t}_notes`;

async function call(t, path, init = {}) {
  const resp = await fetch(`${SERVER}/t/${t}${path}`, init);
  const text = await resp.text();
  assert.ok(resp.ok, `${init.method || 'GET'} /t/${t}${path}: ${resp.status} ${text.slice(0, 200)}`);
  return JSON.parse(text);
}

/** Read `path` of tenant `t` with its own operator token. */
const asOperator = (t, path) => call(t, path, { headers: { Authorization: `Bearer ${OPERATORS[t]}` } });

/**
 * Fill tenant `t` over its own routes: alice's ID token from the users' provider, exchanged by
 * the planner for a root token; an allowed call of the tenant's tool; and a delete_repo the
 * policy holds for an approval.
 */
async function fill(t) {
  const idToken = (await (await fetch(`${USER_IDP}/demo/id-token`)).text()).trim();
  const basic = Buffer.from(`planner:${AGENT_SECRET}`).toString('base64');
  const caps = [{ type: 'attenuo_capabilities', capabilities: [{ server: 'github', tool: tool(t) }, { server: 'github', tool: 'delete_repo' }] }];
  const root = await call(t, '/token', {
    method: 'POST',
    headers: { Authorization: `Basic ${basic}`, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: idToken,
      subject_token_type: 'urn:ietf:params:oauth:token-type:id_token',
      authorization_details: JSON.stringify(caps),
    }),
  });
  const evaluate = (name) => call(t, '/access/v1/evaluation', {
    method: 'POST',
    headers: { Authorization: `Bearer ${root.access_token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      subject: { type: 'agent', id: '' }, action: { name },
      resource: { type: 'tool', id: `github/${name}`, properties: { server: 'github' } },
      context: { input: { repo: 'acme/api' } },
    }),
  });
  assert.equal((await evaluate(tool(t))).decision, true, `${t}: the tool call was not allowed`);
  const held = await evaluate('delete_repo');
  assert.equal(held.context.reason, 'approval_required', `${t}: delete_repo was not held`);
  // The root token's record: the first of its chain.
  const { entries } = await asOperator(t, `/admin/audit?chain_id=${root.lease}&order=asc&limit=1`);
  data[t] = {
    lease: root.lease, approval: held.context.approval_id, record: entries[0].record.id,
    seq: entries[0].seq, chain: entries[0].record.chain_id, tool: tool(t),
  };
}

async function setGroups(groups) {
  const resp = await fetch(`${IDP}/control/groups`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ groups }),
  });
  assert.equal(resp.status, 200, 'the provider did not take the groups');
}

async function setAuthAge(seconds) {
  const resp = await fetch(`${IDP}/control/auth-age`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ seconds }),
  });
  assert.equal(resp.status, 200, 'the provider did not take the sign-in age');
}

async function signIn(p) {
  await p.page.locator('#sign-in').click();
  await p.page.locator('#nav:not([hidden])').waitFor();
}

/** Every request the page sends to the console's admin API (the page's own files aside). */
function recordAdminRequests(page) {
  const out = [];
  page.on('request', (req) => {
    const u = new URL(req.url());
    if (u.origin !== new URL(UI).origin || u.pathname.startsWith('/admin/ui/')) return;
    if (u.pathname.startsWith('/admin/') || u.pathname.startsWith('/t/')) out.push({ method: req.method(), path: u.pathname });
  });
  return out;
}

/** The options of the tenant picker, as values and as shown. */
async function pickerOptions(p) {
  return p.page.locator('#tenant-select option').evaluateAll((os) => os.map((o) => [o.value, o.textContent]));
}

async function select(p, t) {
  await p.page.locator('#tenant-select').selectOption(t);
  assert.equal(await p.page.locator('#tenant-select').inputValue(), t);
}

/** The page's text, header and main. */
const pageText = (p) => p.page.evaluate(() => document.body.innerText);

/** In both themes: contrast, no sideways scroll, and a screenshot when there is a directory. */
async function bothThemes(p, name) {
  for (const theme of ['light', 'dark']) {
    await p.setTheme(theme);
    assert.deepEqual(await p.lowContrast(4.5), [], `${name}, ${theme} theme: text below 4.5:1 contrast`);
    const overflow = await p.page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert.ok(overflow <= 0, `${name}, ${theme} theme: the page scrolls sideways by ${overflow}px`);
    if (SHOTS) await p.screenshot(SHOTS, `${name}-${theme}`);
  }
}

/**
 * The page's problems, apart from the answers a step expects and the reads a switch of tenant
 * (or a sign-in) aborts on purpose.
 */
async function problemsBut(p, allowed) {
  const aborted = /^request failed: GET \S+ net::ERR_ABORTED$/;
  return (await p.allProblems()).filter((x) => !aborted.test(x) && !allowed.some((re) => re.test(x)));
}

/** Nothing in Web Storage: the selected tenant lives in the page's memory only. */
async function noStorage(p) {
  assert.deepEqual(await p.page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0]);
}

test.before(async () => {
  for (const t of TENANTS) await fill(t);
  await setGroups(BASE_GROUPS);
  c = await Console.open(UI);
});

test.after(async () => {
  if (c) await c.close();
});

test('the picker lists the tenants the user has a role in, as text, and never gamma', async () => {
  await c.page.locator('#sign-in').waitFor();
  assert.equal(await c.page.locator('#tenant-picker').isHidden(), true, 'the picker shows before sign-in');
  await signIn(c);
  assert.equal(await c.page.locator('#tenant-picker').isVisible(), true, 'no picker');
  assert.deepEqual(await pickerOptions(c), [['alpha', 'alpha'], ['beta', 'beta'], ['default', 'default']]);
  // The default tenant first: the user's role there is operator.
  assert.equal(await c.page.locator('#tenant-select').inputValue(), 'default');
  assert.equal(await c.page.locator('#whoami').innerText(), `${NAME} · operator`);
  assert.equal(await c.page.locator('#whoami i').count(), 0, 'the display name was parsed as HTML');
  // No platform role: no Platform link.
  assert.equal(await c.page.locator('#nav-platform').isHidden(), true);
  const who = await c.page.evaluate(async () => (await (await fetch('/admin/whoami', { credentials: 'same-origin' })).json()).roles);
  assert.deepEqual(who, {
    platform: null,
    tenants: [
      { tenant: 'alpha', role: 'admin', access_until: null },
      { tenant: 'beta', role: 'viewer', access_until: null },
      { tenant: 'default', role: 'operator', access_until: null },
    ],
  });
  assert.doesNotMatch(await pageText(c), /gamma/);
  await noStorage(c);
  await bothThemes(c, 'tenants-default');
});

test('every page shows only the selected tenant\'s data, over that tenant\'s prefix', async () => {
  const expected404 = [];
  for (const [t, other] of [['alpha', 'beta'], ['beta', 'alpha']]) {
    await select(c, t);
    const mine = data[t];
    const theirs = data[other];
    const requests = recordAdminRequests(c.page);
    const role = t === 'alpha' ? 'admin' : 'viewer';
    assert.equal(await c.page.locator('#whoami').innerText(), `${NAME} · ${role}`);

    const shows = async (hash, ready, wanted, asked = null) => {
      await c.go(hash);
      await c.page.locator(ready).first().waitFor();
      const text = await c.page.locator('#main').innerText();
      for (const w of wanted) assert.ok(text.includes(w), `${t} ${hash}: ${w} is not shown`);
      // The id the address asks for may be echoed ("No such record"); nothing else of theirs.
      const strip = asked ? text.split(asked).join('') : text;
      for (const x of [theirs.tool, data.gamma.tool, theirs.chain, theirs.lease, theirs.approval, theirs.record, `${other}-permit`, 'gamma-permit']) {
        assert.ok(!strip.includes(x), `${t} ${hash}: ${x} of another tenant is shown`);
      }
      return text;
    };

    await shows('#/audit', '#main table tbody tr', [mine.tool]);
    await shows('#/approvals', '#main table tbody tr', [mine.approval.slice(0, 8)]);
    await shows(`#/approval/${mine.approval}`, '#approval-title', ['delete_repo']);
    await shows(`#/record/${mine.record}`, '.verdict', [mine.chain]);
    await shows(`#/entry/${mine.seq}`, '.verdict', [mine.chain]);
    await shows(`#/lease/${mine.lease}`, 'ul.leases', [mine.lease]);
    await shows('#/policy', '#main pre, #main code, #main table', [`${t}-permit`]);
    await shows('#/verify', '#main section.panel', []);
    await shows('#/reload', '#reload-policies', []);
    assert.equal(await c.page.locator('#reload-keys').count(), 1, `${t}: no keys reload`);
    for (const id of ['#reload-operators', '#reload-agents']) {
      assert.equal(await c.page.locator(id).count(), 0, `${t}: ${id} is the default tenant's only`);
    }

    // Another tenant's ids under this tenant: not found, and nothing of the other shown.
    for (const [hash, path, ready, id] of [
      [`#/record/${theirs.record}`, `/t/${t}/admin/audit/records/${theirs.record}`, '#main h1', theirs.record],
      [`#/lease/${theirs.lease}`, `/t/${t}/admin/leases/${theirs.lease}/tree`, '#main h1, #main .callout', theirs.lease],
      [`#/approval/${theirs.approval}`, `/t/${t}/admin/approvals/${theirs.approval}`, '#main h1, #main .callout', theirs.approval],
    ]) {
      await shows(hash, ready, [], id);
      assert.ok(requests.some((r) => r.path === path), `${t}: ${path} was not asked`);
      expected404.push(path);
    }
    await c.go('#/audit');
    await c.page.locator('#main table tbody tr').first().waitFor();

    // Every request went to this tenant's prefix; the platform's whoami is the one exception.
    const off = requests.filter((r) => !r.path.startsWith(`/t/${t}/admin/`));
    assert.deepEqual(off, [], `${t}: requests outside /t/${t}/admin/`);
    if (t === 'alpha') {
      await c.go('#/audit');
      await c.page.locator('#main table tbody tr').first().waitFor();
      await bothThemes(c, 'tenants-alpha-audit');
    }
  }
  // Back to the default tenant: unprefixed, and nothing of alpha or beta.
  await select(c, 'default');
  const requests = recordAdminRequests(c.page);
  await c.go('#/policy');
  await c.page.locator('#main section.panel').first().waitFor();
  await c.go('#/audit');
  await c.page.locator('#main section, #main .empty, #main table').first().waitFor();
  const text = await c.page.locator('#main').innerText();
  for (const t of TENANTS) assert.ok(!text.includes(data[t].tool), `default: ${t}'s tool is shown`);
  assert.ok(requests.length > 0 && requests.every((r) => r.path.startsWith('/admin/')), 'the default tenant used a prefix');
  // Each id of another tenant asked under this one: a 404, as the browser and the page log it.
  const allowed = expected404.map((p) => new RegExp(`(HTTP 404: GET |status of 404 \\(Not Found\\) \\()${UI}${p}\\)?$`.replace(/\./g, '\\.')));
  // Before sign-in, whoami answers 401.
  assert.deepEqual(await problemsBut(c, [...allowed, /401.*\/admin\/whoami$/, /401 \(Unauthorized\) \(\S+\/admin\/whoami\)$/]), []);
  c.problems.length = 0;
  await noStorage(c);
});

test('gamma is not reachable: not by the picker, the address or a crafted id', async () => {
  await select(c, 'alpha');
  const requests = recordAdminRequests(c.page);
  // A forged option in the picker: the page checks the name against whoami and stays on alpha.
  await c.page.evaluate(() => {
    const s = document.getElementById('tenant-select');
    const o = document.createElement('option');
    o.value = 'gamma';
    o.textContent = 'gamma';
    s.append(o);
    s.value = 'gamma';
    s.dispatchEvent(new Event('change'));
  });
  await c.page.locator('#main table tbody tr').first().waitFor();
  assert.deepEqual((await pickerOptions(c)).map(([v]) => v), ['alpha', 'beta', 'default']);
  assert.equal(await c.page.locator('#tenant-select').inputValue(), 'alpha');
  // The address carries no tenant: a tenant in the query or a path in an id goes nowhere else.
  for (const hash of ['#/audit?tenant=gamma', `#/lease/${encodeURIComponent('../../t/gamma/admin/audit')}`, '#/record/..%2F..%2F..%2Ft%2Fgamma%2Fadmin%2Faudit']) {
    await c.go(hash);
    await c.page.locator('#main h1, #main table tbody tr, #main .callout').first().waitFor();
  }
  assert.ok(requests.length > 0, 'no request was recorded');
  for (const r of requests) {
    assert.ok(r.path.startsWith('/t/alpha/admin/'), `a request left alpha: ${r.path}`);
    assert.ok(!r.path.includes('gamma') || r.path.includes('%2F'), `a request named gamma as a path: ${r.path}`);
  }
  // The session asks gamma directly, with and without its CSRF token: the same answer as a
  // tenant that does not exist.
  const answers = await c.page.evaluate(async () => {
    const csrf = (await (await fetch('/admin/whoami', { credentials: 'same-origin' })).json()).csrf_token;
    const out = [];
    for (const headers of [{ 'X-Attenuo-CSRF': csrf }, {}]) {
      for (const t of ['gamma', 'nosuch']) {
        const r = await fetch(`/t/${t}/admin/audit`, { credentials: 'same-origin', headers });
        out.push([r.status, await r.text()]);
      }
    }
    return out;
  });
  for (let i = 0; i < answers.length; i += 2) {
    assert.equal(answers[i][0], 404);
    assert.deepEqual(answers[i], answers[i + 1], 'gamma answers unlike a tenant that does not exist');
    assert.match(answers[i][1], /tenant_unknown/);
  }
  assert.doesNotMatch(await pageText(c), /gamma/);
  c.problems.length = 0;
});

test('a tenant name in whoami that breaks the name rule is left out of the picker and of every path', async () => {
  const p = await Console.open(UI);
  try {
    // The server never answers such names; the page checks them all the same.
    await p.page.route((u) => u.pathname === '/admin/whoami', async (route) => {
      const resp = await route.fetch();
      const body = await resp.json();
      if (body.roles) {
        body.roles.tenants.push(
          { tenant: '../../admin', role: 'admin', access_until: null },
          { tenant: 'gamma/../alpha', role: 'admin', access_until: null },
          { tenant: 'Bad<b>name</b>', role: 'admin', access_until: null },
          { tenant: 'attenuo-x', role: 'admin', access_until: null },
          { tenant: 'platform', role: 'admin', access_until: null },
          { tenant: 'delta', role: 'owner', access_until: null },
        );
      }
      await route.fulfill({ response: resp, json: body });
    });
    const requests = recordAdminRequests(p.page);
    await signIn(p);
    assert.deepEqual((await pickerOptions(p)).map(([v]) => v), ['alpha', 'beta', 'default']);
    for (const t of ['alpha', 'beta']) {
      await select(p, t);
      await p.go('#/audit');
      await p.page.locator('#main', { hasText: data[t].tool }).waitFor();
    }
    for (const r of requests) {
      assert.match(r.path, /^\/(admin|t\/(alpha|beta)\/admin)\//, `a request outside the known tenants: ${r.path}`);
    }
    assert.equal(await p.page.locator('#tenant-picker b').count(), 0);
  } finally {
    await p.close();
  }
});

test('a slow answer of alpha that lands after a switch to beta is dropped', async () => {
  await select(c, 'alpha');
  await c.go('#/policy');
  await c.page.locator('#main section.panel').first().waitFor();
  c.problems.length = 0;
  let release;
  const held = new Promise((r) => { release = r; });
  let seen;
  const asked = new Promise((r) => { seen = r; });
  // Alpha's audit page and a record of beta's asked under alpha (a 404 that would show an
  // error) are both held until the page has switched to beta.
  const hold = async (route) => {
    seen();
    await held;
    try { await route.continue(); } catch { /* the page aborted it at the switch */ }
  };
  await c.page.route((u) => u.pathname === '/t/alpha/admin/audit' || u.pathname.startsWith('/t/alpha/admin/audit/records/'), hold);
  try {
    await c.go(`#/record/${data.beta.record}`);
    await asked;
    await select(c, 'beta');
    await c.go('#/audit');
    await c.page.locator('#main table tbody tr').first().waitFor();
    release();
    // One more request of beta after the release, answered and drawn, so a late answer of
    // alpha has had its turn.
    await c.go('#/policy');
    await c.page.locator('#main', { hasText: 'beta-permit' }).waitFor();
    await c.go('#/audit');
    await c.page.locator('#main', { hasText: data.beta.tool }).waitFor();
  } finally {
    release();
    await c.page.unroute((u) => u.pathname === '/t/alpha/admin/audit' || u.pathname.startsWith('/t/alpha/admin/audit/records/'), hold);
  }
  const text = await c.page.locator('#main').innerText();
  assert.ok(!text.includes(data.alpha.tool), 'alpha\'s audit page was drawn over beta');
  assert.equal((await c.page.locator('#status').innerText()).trim(), '', 'an error of alpha\'s request shows on beta\'s page');
  assert.equal(await c.page.locator('#tenant-select').inputValue(), 'beta');
  assert.deepEqual(await problemsBut(c, [/request failed: GET .*\/t\/alpha\/admin\//]), []);
  c.problems.length = 0;
});

test('step-up: an approval grant in alpha with an old sign-in steps up and is retried in alpha', async () => {
  await setAuthAge(3600);
  try {
    await c.page.locator('#lock').click();
    await c.page.locator('#sign-in').waitFor();
    await signIn(c);
    await select(c, 'alpha');
    const requests = recordAdminRequests(c.page);
    const path = `/t/alpha/admin/approvals/${data.alpha.approval}`;
    await c.go(`#/approval/${data.alpha.approval}`);
    await c.page.locator('#approval-title').waitFor();
    await c.page.getByRole('button', { name: 'Grant', exact: true }).click();
    await c.page.locator('#status', { hasText: `Signed in again. POST /admin/approvals/${data.alpha.approval} was done.` }).waitFor();
    const posts = requests.filter((r) => r.method === 'POST');
    assert.deepEqual(posts.map((r) => r.path), [path, path], 'the grant was not sent to alpha, refused, then retried in alpha');
    assert.equal(await c.page.locator('#tenant-select').inputValue(), 'alpha', 'the page came back on another tenant');
    assert.equal((await asOperator('alpha', `/admin/approvals/${data.alpha.approval}`)).state, 'granted');
    assert.equal((await asOperator('beta', `/admin/approvals/${data.beta.approval}`)).state, 'pending', 'beta\'s approval changed');
    await noStorage(c);
  } finally {
    await setAuthAge(0);
  }
  assert.deepEqual(await problemsBut(c, [/401.*\/t\/alpha\/admin\/approvals\//, /401.*\/admin\/whoami/]), []);
});

test('the platform\'s admin lists the tenants as text and opens an access to gamma', async () => {
  await setGroups([...BASE_GROUPS, 'console-admins']);
  const p = await Console.open(UI);
  try {
    await signIn(p);
    assert.equal(await p.page.locator('#nav-platform').isVisible(), true, 'no Platform link');
    assert.deepEqual((await pickerOptions(p)).map(([v]) => v), ['alpha', 'beta', 'default']);
    await p.go('#/platform');
    const rows = p.page.locator('#platform-tenants tbody tr');
    await rows.first().waitFor();
    const cells = [];
    for (const row of await rows.all()) cells.push((await row.locator('td').allInnerTexts()).slice(0, 2));
    assert.deepEqual(cells, TENANTS.map((t) => [t, `Team ${t} <b>bold</b>`]));
    assert.equal(await p.page.locator('#platform-tenants b').count(), 0, 'a display name was parsed as HTML');
    await bothThemes(p, 'tenants-platform');

    const before = (await asOperator('gamma', '/admin/audit?order=desc&limit=1')).entries[0].seq;
    await p.page.locator('#access-tenant').selectOption('gamma');
    await p.page.locator('#access-reason').fill('smoke test: look at gamma');
    await p.page.locator('#access-open').click();
    await p.page.locator('#access-result .callout.ok').waitFor();
    const options = await pickerOptions(p);
    assert.deepEqual(options.map(([v]) => v), ['alpha', 'beta', 'default', 'gamma']);
    assert.match(options[3][1], /^gamma \(access until \d{4}-\d\d-\d\dT/);
    assert.equal(await p.page.locator('#platform-held dt', { hasText: 'gamma' }).count(), 1, 'the access is not listed');
    // The access is in gamma's own log.
    const after = await asOperator('gamma', `/admin/audit?order=desc&limit=5`);
    assert.ok(after.entries[0].seq > before, 'gamma\'s log has no record of the access');
    // Now gamma's pages work, with its data only.
    await select(p, 'gamma');
    assert.equal(await p.page.locator('#whoami').innerText(), `${NAME} · admin`);
    await p.go('#/audit');
    await p.page.locator('#main', { hasText: data.gamma.tool }).waitFor();
    const text = await p.page.locator('#main').innerText();
    assert.ok(!text.includes(data.alpha.tool) && !text.includes(data.beta.tool), 'another tenant\'s data on gamma\'s page');
    await noStorage(p);
    assert.deepEqual(await problemsBut(p, [/401.*\/admin\/whoami/]), []);
  } finally {
    await p.close();
    await setGroups(BASE_GROUPS);
  }
});
