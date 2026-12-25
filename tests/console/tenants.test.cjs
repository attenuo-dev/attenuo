// Browser test of the console's tenant pages (tenancy on, ADR-0039). Run it with
// scripts/console-smoke.sh, which starts crates/attenuo-server/examples/console_tenants.rs (a
// real server that marks its own store for tenancy through a test-only constructor, where an
// operator runs `attenuo store enable-tenancy`) with console sign-in and the fake provider of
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
// picker then lists with its end. Then: a reload in flight at a switch does not block the next
// one; a download is aborted at a switch; selecting the same tenant aborts nothing, a platform
// read survives a switch and the picker is inert while an access is opened; a path with a `.`
// or `..` segment is never sent; the step-up's kept action is checked against whoami; the URL
// builder refuses what it must; a lock and a sign-out drop what is in flight; a tenant's own
// operator logs in with its token and sees its tenant only; and an access that ends moves the
// page off the tenant, its cached policies forgotten. Every page is checked in both themes.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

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
const TENANTS_DIR = need('CONSOLE_SMOKE_TEN_DIR');
/** The tenancy server's `[admin] token` (scripts/console-smoke.sh). */
const PLATFORM_TOKEN = 'demo-admin-token';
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

/**
 * Sign out, and wait until the server has ended the session: a page closed before that leaves
 * its session live. A user has at most 8 of them. One more ends the one used longest ago, to
 * the second, which can be that of the page `c` that every test here uses.
 */
async function signOut(p) {
  const ended = p.page.waitForResponse((r) => new URL(r.url()).pathname === '/admin/ui/logout');
  await p.page.locator('#lock').click();
  assert.ok((await ended).ok(), 'the server did not end the session');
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

/** The answers of the platform chain routes of a node that does not hold that chain. */
const NOT_READY = /^HTTP 503: GET \S+\/admin\/platform\/audit(\/checkpoints)?\?/;
/** The browser's own line for each of those answers. */
const NOT_READY_LOG = /^console\.error: Failed to load resource: the server responded with a status of 503 \(Service Unavailable\) \(\S+\/admin\/platform\/audit(\/checkpoints)?\?\S+\)$/;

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
    await signOut(p);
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
    // The server's own platform chain: this sign-in is in it.
    const records = p.page.locator('#platform-records-list tbody tr');
    await records.filter({ hasText: 'admin.console.login' }).first().waitFor();
    assert.equal(await p.page.locator('#platform-records .callout.bad').count(), 0, 'a platform read failed');
    await bothThemes(p, 'tenants-platform');

    const before = (await asOperator('gamma', '/admin/audit?order=desc&limit=1')).entries[0].seq;
    await p.page.locator('#access-tenant').selectOption('gamma');
    await p.page.locator('#access-reason').fill('smoke test: look at gamma');
    await p.page.locator('#access-open').click();
    await p.page.locator('#access-result .callout.ok').waitFor();
    // The page says so first, and then reads the caller's tenants again.
    await p.page.locator('#tenant-select option[value="gamma"]').waitFor({ state: 'attached' });
    const options = await pickerOptions(p);
    assert.deepEqual(options.map(([v]) => v), ['alpha', 'beta', 'default', 'gamma']);
    assert.match(options[3][1], /^gamma \(access until \d{4}-\d\d-\d\dT/);
    assert.equal(await p.page.locator('#platform-held dt', { hasText: 'gamma' }).count(), 1, 'the access is not listed');
    // The access is in the platform's records, whose chain verifies.
    await p.page.locator('#platform-records-group').selectOption('access');
    await p.page.locator('#platform-records-list tr.platform-access').first().waitFor();
    for (const row of await records.all()) assert.match(await row.innerText(), /platform\.access/);
    await p.page.locator('#platform-verify-run').click();
    await p.page.locator('#platform-verify .pill.big').waitFor();
    assert.equal(await p.page.locator('#platform-verify .pill.big').textContent(), 'verified');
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
    // The access is marked in gamma's log. This store keeps its reason as a digest only.
    const marked = p.page.locator('#main tr.platform-access');
    assert.ok(await marked.count() >= 1, 'the access is not marked in the tenant\'s log');
    assert.match(await marked.first().innerText(), /attenuo \/ platform\.access\s+platform access/i);
    await noStorage(p);
    assert.deepEqual(await problemsBut(p, [/401.*\/admin\/whoami/]), []);
  } finally {
    await p.close();
    await setGroups(BASE_GROUPS);
  }
});

/** Hold the requests whose path `match` accepts until `release()`; `seen` resolves at the first. */
async function holdRequests(page, match) {
  let release;
  const held = new Promise((r) => { release = r; });
  let seen;
  const asked = new Promise((r) => { seen = r; });
  const handler = async (route) => {
    seen(route.request());
    await held;
    try { await route.continue(); } catch { /* the page aborted it */ }
  };
  const pred = (u) => match(u.pathname);
  await page.route(pred, handler);
  return {
    asked,
    release: async () => {
      release();
      await page.unroute(pred, handler);
    },
  };
}

/** Wait until the page aborts a request whose path `match` accepts. */
function abortOf(page, match) {
  return page.waitForEvent('requestfailed', {
    predicate: (r) => match(new URL(r.url()).pathname) && /ERR_ABORTED/.test(r.failure()?.errorText || ''),
    timeout: 5000,
  });
}

test('a reload in flight when the tenant changes does not block the next one', async () => {
  // The step-up test above leaves its expected 401s.
  c.problems.length = 0;
  await select(c, 'alpha');
  await c.go('#/reload');
  await c.page.locator('#reload-keys button.primary').click();
  const hold = await holdRequests(c.page, (p) => p === '/t/alpha/admin/keys/reload');
  try {
    await c.page.locator('dialog[open] button[type="submit"]').click();
    await hold.asked;
    const aborted = abortOf(c.page, (p) => p === '/t/alpha/admin/keys/reload');
    await select(c, 'beta');
    await aborted;
    assert.equal(await c.page.locator('dialog').count(), 0, 'the dialog outlived the switch');
    await select(c, 'alpha');
    await c.go('#/reload');
    await c.page.locator('#reload-keys button.primary').click();
    // The kind is free again: the confirmation opens.
    await c.page.locator('#reload-keys-title').waitFor({ timeout: 5000 });
    await c.page.locator('dialog[open] button', { hasText: 'Cancel' }).click();
  } finally {
    await hold.release();
  }
  assert.deepEqual(await problemsBut(c, [/request failed: POST .*\/t\/alpha\/admin\/keys\/reload/]), []);
  c.problems.length = 0;
});

test('a download is aborted when the tenant changes, and nothing is saved', async () => {
  await select(c, 'alpha');
  await c.go('#/audit');
  await c.page.locator('#main table tbody tr').first().waitFor();
  const downloads = [];
  const onDownload = (d) => downloads.push(d.suggestedFilename());
  c.page.on('download', onDownload);
  const hold = await holdRequests(c.page, (p) => p === '/t/alpha/admin/audit/export');
  try {
    await c.page.getByRole('button', { name: 'Export this range' }).click();
    await hold.asked;
    const aborted = abortOf(c.page, (p) => p === '/t/alpha/admin/audit/export');
    await select(c, 'beta');
    await aborted;
  } finally {
    await hold.release();
  }
  await c.go('#/policy');
  await c.page.locator('#main', { hasText: 'beta-permit' }).waitFor();
  c.page.off('download', onDownload);
  assert.deepEqual(downloads, [], 'alpha\'s export was saved after the switch');
  assert.equal((await c.page.locator('#status').innerText()).trim(), '');
  assert.deepEqual(await problemsBut(c, [/request failed: GET .*\/t\/alpha\/admin\/audit\/export/]), []);
  c.problems.length = 0;
});

test('selecting the selected tenant again aborts nothing', async () => {
  await select(c, 'alpha');
  await c.go('#/policy');
  await c.page.locator('#main', { hasText: 'alpha-permit' }).waitFor();
  const hold = await holdRequests(c.page, (p) => p === '/t/alpha/admin/audit');
  try {
    await c.go('#/audit');
    await hold.asked;
    assert.equal(await c.page.evaluate(async () => (await import('/admin/ui/api.js')).selectTenant('alpha')), true);
  } finally {
    await hold.release();
  }
  await c.page.locator('#main', { hasText: data.alpha.tool }).waitFor({ timeout: 5000 });
  assert.deepEqual(await problemsBut(c, []), []);
  c.problems.length = 0;
});

test('a path with an empty, "." or ".." segment is never sent', async () => {
  await select(c, 'alpha');
  await c.go('#/audit');
  await c.page.locator('#main table tbody tr').first().waitFor();
  const requests = recordAdminRequests(c.page);
  for (const hash of ['#/approval/.', '#/lease/..', '#/lease/%2e%2E', '#/entry/..']) {
    await c.go(hash);
    await c.page.locator('#status', { hasText: 'or a backslash or line break, so it is not sent' }).waitFor({ timeout: 5000 });
  }
  assert.deepEqual(requests, [], 'a path with a dot segment was sent');
  const urls = await c.page.evaluate(async () => {
    const { tenantUrl } = await import('/admin/ui/api.js');
    return [
      tenantUrl('/admin/approvals/.', false, 'alpha'),
      tenantUrl('/admin/leases/../tree', false, 'alpha'),
      tenantUrl('/admin/leases/%2E%2e/tree', false, 'alpha'),
      tenantUrl('/admin//audit', false, 'alpha'),
      tenantUrl('/admin/tenants/./access', true),
      tenantUrl('/admin/leases/..\\..\\tenants', false, 'alpha'),
      tenantUrl('/admin/leases/.\t./tree', false, 'alpha'),
      tenantUrl('/admin/approvals/a\nb', false, 'alpha'),
      tenantUrl('/admin/approvals/a\rb', false, 'alpha'),
    ];
  });
  assert.deepEqual(urls, [null, null, null, null, null, null, null, null, null]);
  c.problems.length = 0;
});

test('the URL builder takes a tenant route and a well-formed name only', async () => {
  const urls = await c.page.evaluate(async () => {
    const { tenantUrl, isTenantRoute } = await import('/admin/ui/api.js');
    return {
      routes: ['/admin/audit', '/admin/leases/x/tree', '/admin/tenants', '/admin/operators/reload', '/admin/audit/prune'].map(isTenantRoute),
      urls: [
        tenantUrl('/admin/audit?limit=1', false, 'alpha'),
        tenantUrl('/admin/audit', false, 'default'),
        tenantUrl('/admin/operators/reload', false, 'alpha'),
        tenantUrl('/admin/operators/reload', false, 'default'),
        tenantUrl('/admin/audit', false, '../x'),
        tenantUrl('/admin/audit', false, 'attenuo-x'),
        tenantUrl('/admin/audit', false, 'platform'),
        tenantUrl('/admin/audit', false, 'Alpha'),
        tenantUrl('/admin/audit', false, null),
        tenantUrl('/admin/tenants', true),
      ],
    };
  });
  assert.deepEqual(urls.routes, [true, true, false, false, false]);
  assert.deepEqual(urls.urls, [
    '/t/alpha/admin/audit?limit=1', '/admin/audit', null, '/admin/operators/reload',
    null, null, null, null, null, '/admin/tenants',
  ]);
});

test('the step-up\'s kept action is checked: a malformed tenant is dropped, one whoami no longer lists is not sent', async () => {
  const kept = (tenant) => ({
    method: 'POST', path: `/admin/approvals/${data.gamma.approval}`, body: { decision: 'grant' },
    hash: '#/approvals', at: Date.now(), tenant, platform: false,
  });
  const taken = await c.page.evaluate(async (actions) => {
    const { takeStepUpAction } = await import('/admin/ui/api.js');
    const out = [];
    for (const a of actions) {
      sessionStorage.setItem('attenuo-console-step-up', JSON.stringify(a));
      const t = takeStepUpAction();
      out.push(t && t.tenant);
    }
    return out;
  }, [kept('../x'), kept('Gamma'), kept('attenuo-x'), kept('gamma'), kept(null)]);
  assert.deepEqual(taken, [null, null, null, 'gamma', null]);
  // Back from a step-up with an action for gamma, where whoami lists no role: nothing is sent.
  await c.page.evaluate((a) => sessionStorage.setItem('attenuo-console-step-up', JSON.stringify(a)), kept('gamma'));
  const requests = recordAdminRequests(c.page);
  await c.page.goto(`${UI}/admin/ui/?step_up=done`);
  await c.page.locator('#status', { hasText: 'was not sent: you have no role in that tenant now' }).waitFor();
  assert.deepEqual(requests.filter((r) => r.method === 'POST'), [], 'the kept action was sent');
  assert.equal((await asOperator('gamma', `/admin/approvals/${data.gamma.approval}`)).state, 'pending');
  await noStorage(c);
  c.problems.length = 0;
});

test('a sign-out drops the requests in flight, a platform read\'s too', async () => {
  await setGroups([...BASE_GROUPS, 'console-admins']);
  const p = await Console.open(UI);
  try {
    await signIn(p);
    await select(p, 'alpha');
    await p.go('#/policy');
    await p.page.locator('#main', { hasText: 'alpha-permit' }).waitFor();
    // A platform read survives a switch of tenant.
    const tenantsRead = await holdRequests(p.page, (x) => x === '/admin/tenants');
    try {
      await p.go('#/platform');
      await tenantsRead.asked;
      await select(p, 'beta');
    } finally {
      await tenantsRead.release();
    }
    await p.page.locator('#platform-tenants tbody tr').first().waitFor({ timeout: 5000 });
    // The picker is inert while an access is opened.
    const access = await holdRequests(p.page, (x) => x === '/admin/tenants/gamma/access');
    try {
      await p.page.locator('#access-tenant').selectOption('gamma');
      await p.page.locator('#access-reason').fill('smoke test: the picker waits');
      await p.page.locator('#access-open').click();
      await access.asked;
      assert.equal(await p.page.locator('#tenant-select').isDisabled(), true, 'the picker is live during an access');
      await p.page.evaluate(() => {
        const s = document.getElementById('tenant-select');
        s.value = 'alpha';
        s.dispatchEvent(new Event('change'));
      });
      assert.equal(await p.page.locator('#tenant-select').inputValue(), 'beta');
    } finally {
      await access.release();
    }
    await p.page.locator('#access-result .callout.ok').waitFor();
    assert.equal(await p.page.locator('#tenant-select').isDisabled(), false);
    assert.equal(await p.page.locator('#tenant-select').inputValue(), 'beta');
    // A tenant read and a platform read in flight at a sign-out: both aborted.
    await p.go('#/policy');
    await p.page.locator('#main', { hasText: 'beta-permit' }).waitFor();
    const tenantHold = await holdRequests(p.page, (x) => x === '/t/beta/admin/audit');
    const platformHold = await holdRequests(p.page, (x) => x === '/admin/tenants');
    try {
      await p.go('#/audit');
      await tenantHold.asked;
      // The tenants list, read by the page's own api() as the Platform page does.
      p.page.evaluate(async () => {
        const { api } = await import('/admin/ui/api.js');
        api('/admin/tenants', { platform: true }).catch(() => {});
      }).catch(() => {});
      await platformHold.asked;
      const aborted = Promise.all([
        abortOf(p.page, (x) => x === '/t/beta/admin/audit'),
        abortOf(p.page, (x) => x === '/admin/tenants'),
      ]);
      await signOut(p);
      await aborted;
      await p.page.locator('#sign-in').waitFor();
    } finally {
      await tenantHold.release();
      await platformHold.release();
    }
  } finally {
    await p.close();
    await setGroups(BASE_GROUPS);
  }
});

test('a tenant\'s own operator logs in with its token and sees its tenant only; Lock drops what is in flight', async () => {
  const p = await Console.open(UI);
  try {
    const requests = recordAdminRequests(p.page);
    await p.page.locator('#sign-in').waitFor();
    await p.page.locator('#token-tenant summary').click();
    await p.page.locator('#admin-token-tenant').fill('alpha');
    await p.page.locator('#admin-token').fill(OPERATORS.alpha);
    await p.page.getByRole('button', { name: 'Log in' }).click();
    await p.page.locator('#nav:not([hidden])').waitFor();
    assert.deepEqual(await pickerOptions(p), [['alpha', 'alpha']]);
    assert.equal(await p.page.locator('#nav-platform').isHidden(), true, 'a Platform link for a tenant operator');
    assert.equal(await p.page.locator('#whoami').innerText(), 'ops · admin');
    await p.page.locator('#main', { hasText: data.alpha.tool }).waitFor();
    await p.go('#/platform');
    await p.page.locator('#main h1', { hasText: 'Not found' }).waitFor();
    await p.go('#/policy');
    await p.page.locator('#main', { hasText: 'alpha-permit' }).waitFor();
    const text = await pageText(p);
    for (const t of ['beta', 'gamma']) assert.ok(!text.includes(data[t].tool) && !text.includes(`${t}-permit`), `${t} shows`);
    // The records panel, drawn by hand: a tenant's operator has no platform role, so it
    // asks nothing.
    await p.page.evaluate(async () => {
      const { platformRecords } = await import('/admin/ui/view-platform.js');
      document.getElementById('main').append(platformRecords());
    });
    await p.page.locator('#platform-records-role').waitFor();
    for (const r of requests) assert.ok(r.path.startsWith('/t/alpha/admin/'), `a request outside alpha: ${r.path}`);
    // Lock with a read in flight: it is aborted.
    const hold = await holdRequests(p.page, (x) => x === '/t/alpha/admin/audit');
    try {
      await p.go('#/audit');
      await hold.asked;
      const aborted = abortOf(p.page, (x) => x === '/t/alpha/admin/audit');
      await p.page.locator('#lock').click();
      await aborted;
    } finally {
      await hold.release();
    }
    await p.page.locator('#sign-in').waitFor();
    // Another tenant's name with alpha's token: refused, nothing kept.
    await p.page.locator('#token-tenant summary').click();
    await p.page.locator('#admin-token-tenant').fill('beta');
    await p.page.locator('#admin-token').fill(OPERATORS.alpha);
    await p.page.getByRole('button', { name: 'Log in' }).click();
    await p.page.locator('.login .callout.bad', { hasText: 'That token was refused for that tenant.' }).waitFor();
    await noStorage(p);
  } finally {
    await p.close();
  }
});

test('an access that ends moves the page off the tenant, its cached policies forgotten', async () => {
  await setGroups([...BASE_GROUPS, 'console-admins']);
  const p = await Console.open(UI);
  try {
    await signIn(p);
    await p.go('#/platform');
    await p.page.locator('#access-tenant').selectOption('gamma');
    await p.page.locator('#access-reason').fill('smoke test: an access that ends');
    await p.page.locator('#access-open').click();
    await p.page.locator('#access-result .callout.ok').waitFor();
    await select(p, 'gamma');
    await p.go('#/policy');
    await p.page.locator('#main', { hasText: 'gamma-permit' }).waitFor();
    await p.go('#/audit');
    await p.page.locator('#main', { hasText: data.gamma.tool }).waitFor();
    // A tenants reload that loads gamma with other files ends every access to it.
    const file = path.join(TENANTS_DIR, 'gamma', 'tenant.toml');
    fs.appendFileSync(file, '\n# changed by the browser test\n');
    const resp = await fetch(`${SERVER}/admin/tenants/reload`, {
      method: 'POST', headers: { Authorization: `Bearer ${PLATFORM_TOKEN}`, 'Content-Type': 'application/json' }, body: '{}',
    });
    assert.equal(resp.status, 200, await resp.text());
    // The next page of gamma answers as a tenant that does not exist: the page reads whoami
    // again and moves to the default tenant, whose policy page is its own (gamma's policies,
    // which the page had read, are not shown).
    await p.go('#/approvals');
    await p.page.locator('#status', { hasText: 'You no longer have a role in gamma; showing default.' }).waitFor({ timeout: 5000 });
    assert.equal(await p.page.locator('#tenant-select').inputValue(), 'default');
    assert.deepEqual((await pickerOptions(p)).map(([v]) => v), ['alpha', 'beta', 'default']);
    await p.page.locator('#main section, #main .empty, #main table').first().waitFor();
    await p.go('#/policy');
    await p.page.locator('#main .policy-item, #main .empty').first().waitFor();
    const text = await p.page.locator('#main').innerText();
    assert.ok(!text.includes('gamma-permit'), 'gamma\'s cached policies were shown for the default tenant');
    assert.equal(await p.page.locator('#whoami').innerText(), `${NAME} · operator`);
    assert.deepEqual(await problemsBut(p, [/401.*\/admin\/whoami/, /404.*\/t\/gamma\/admin\/approvals/]), []);
  } finally {
    await p.close();
    await setGroups(BASE_GROUPS);
  }
});

/** Rewrite tenant `t`'s tenant.toml with `edit` and reload the tenants; returns the old text. */
async function editTenant(t, edit) {
  const file = path.join(TENANTS_DIR, t, 'tenant.toml');
  const before = fs.readFileSync(file, 'utf8');
  fs.writeFileSync(file, edit(before));
  const resp = await fetch(`${SERVER}/admin/tenants/reload`, {
    method: 'POST', headers: { Authorization: `Bearer ${PLATFORM_TOKEN}`, 'Content-Type': 'application/json' }, body: '{}',
  });
  assert.equal(resp.status, 200, await resp.text());
  return before;
}

test('a fresh whoami with another role in the same tenant redraws the header and the buttons', async () => {
  await select(c, 'beta');
  await c.go('#/reload');
  const keys = c.page.locator('#reload-keys button.primary');
  await keys.waitFor();
  assert.equal(await keys.isDisabled(), true, 'beta\'s viewer may reload keys');
  assert.equal(await c.page.locator('#whoami').innerText(), `${NAME} · viewer`);
  const old = await editTenant('beta', (t) => t.replace('role = "viewer"', 'role = "admin"'));
  try {
    // One tenant route answered as an unknown tenant: the page reads whoami again, finds beta
    // still there with another role, and redraws without leaving it.
    let once = false;
    const fake = async (route) => {
      if (once) return route.continue();
      once = true;
      await route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ code: 'tenant_unknown', detail: 'no such tenant' }) });
    };
    const pred = (u) => u.pathname === '/t/beta/admin/audit';
    await c.page.route(pred, fake);
    try {
      c.page.evaluate(async () => {
        const { api } = await import('/admin/ui/api.js');
        await api('/admin/audit?limit=1').catch(() => {});
      }).catch(() => {});
      await c.page.locator('#whoami', { hasText: `${NAME} · admin` }).waitFor({ timeout: 5000 });
      await c.page.locator('#reload-keys button.primary:not([disabled])').waitFor({ timeout: 5000 });
    } finally {
      await c.page.unroute(pred, fake);
    }
    assert.equal(await c.page.locator('#tenant-select').inputValue(), 'beta');
  } finally {
    await editTenant('beta', () => old);
  }
  c.problems.length = 0;
});

test('the Platform page shows why a tenant\'s console roles give no role, as text', async () => {
  // beta maps a claim the platform does not list.
  const old = await editTenant('beta', (t) => t.replace('claim = "groups"', 'claim = "<b>team</b>"'));
  await setGroups([...BASE_GROUPS, 'console-admins']);
  const p = await Console.open(UI);
  try {
    await signIn(p);
    await p.go('#/platform');
    await p.page.locator('#platform-tenants tbody tr').first().waitFor();
    const rows = {};
    for (const row of await p.page.locator('#platform-tenants tbody tr').all()) {
      const cells = await row.locator('td').allInnerTexts();
      rows[cells[0]] = cells[4];
    }
    assert.match(rows.beta, /^\[\[console_roles\]\] entry 0: the claim "<b>team<\/b>" is not in the platform's \[admin_ui\.oidc\] tenant_claims \(\["groups"\]\)/);
    assert.equal(rows.alpha, 'in force');
    assert.equal(await p.page.locator('#platform-tenants td b').count(), 0);
    assert.ok(!(await pickerOptions(p)).some(([v]) => v === 'beta'), 'beta still gives a role');
  } finally {
    await p.close();
    await setGroups(BASE_GROUPS);
    await editTenant('beta', () => old);
  }
});

/** A record of the platform chain as `GET /admin/platform/audit` gives it. */
function platformEntry(seq, record) {
  return {
    seq,
    entry_hash: `${seq}`.padStart(64, '0'),
    record: {
      id: `00000000-0000-4000-8000-${`${seq}`.padStart(12, '0')}`, at: '2026-12-01T10:00:00Z',
      kind: 'admin', decision: 'allow', reason: 'admin_action', originating_subject: 'urn:attenuo:admin:ops',
      agents: [], leases: [], server: 'attenuo', tenant: 'platform', ...record,
    },
  };
}

/** Markup in a value from the server: shown as text, it creates no element and runs nothing. */
const HOSTILE = '<img src=x onerror="window.__pwned=1"><b>bold</b>';

/** The platform chain this test serves in place of the server's: values no server writes. */
const PLATFORM_ENTRIES = [
  platformEntry(7, {
    tool: 'platform.access',
    access: {
      tenant: 'gamma', reason: `${HOSTILE} look at gamma`, expires_at: '2026-12-01T11:00:00Z',
      tenant_record_id: '00000000-0000-4000-8000-000000000071', platform_record_id: '00000000-0000-4000-8000-000000000007',
    },
  }),
  platformEntry(6, { tool: 'admin.console.login', originating_subject: HOSTILE }),
  platformEntry(5, { tool: 'cluster.promote' }),
  platformEntry(4, { tool: 'admin.tenants.reload', decision: 'deny', reason: 'tenants_reload_refused' }),
  // An agent's call to a tool of the same name, on an upstream named like the server: a
  // decision, never an access.
  platformEntry(3, { tool: 'platform.access', kind: 'decision', access: { tenant: 'alpha', reason: 'forged', expires_at: '2026-12-01T11:00:00Z' } }),
  platformEntry(2, { tool: 'admin.console.step_up' }),
  // A record of that tool from another server: not an access either.
  platformEntry(1, { tool: 'platform.access', server: 'github', access: { tenant: 'beta', reason: 'forged', expires_at: '2026-12-01T11:00:00Z' } }),
];

/**
 * Serve `/admin/platform/*` from `chain`, the fixture above; `verifies` are the verify answers, in
 * order (`{status, body}`). Returns the paths the page asked for and a function that removes
 * the route.
 */
async function servePlatformChain(page, verifies, chain = PLATFORM_ENTRIES) {
  const asked = [];
  const pred = (u) => u.pathname.startsWith('/admin/platform/');
  const handler = async (route) => {
    const u = new URL(route.request().url());
    asked.push(`${u.pathname}${u.search}`);
    const json = (body, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
    if (u.pathname === '/admin/platform/audit') {
      const tool = u.searchParams.get('tool');
      const entries = chain.filter((e) => tool === null || e.record.tool === tool);
      return json({ entries, head: 7, first: 1, next_cursor: null });
    }
    if (u.pathname === '/admin/platform/audit/checkpoints') {
      return json({ checkpoints: [{ seq: 7, head_hash: 'ab'.repeat(32), at: '2026-12-01T10:05:00Z', kid: `${HOSTILE}kid`, signature: 'c2ln', tenant: 'platform' }], next_cursor: null });
    }
    if (u.pathname === '/admin/platform/audit/verify' && verifies.length) {
      const next = verifies.shift();
      return json(next.body, next.status);
    }
    return json({ code: 'not_found', detail: 'not served by the test' }, 404);
  };
  await page.route(pred, handler);
  return { asked, unroute: () => page.unroute(pred, handler) };
}

/** No element the server's values could have made, and nothing they ran. */
async function nothingParsed(p, where) {
  assert.equal(await p.page.locator(`${where} img, ${where} b, ${where} script`).count(), 0, `markup from the server was parsed in ${where}`);
  assert.equal(await p.page.evaluate(() => window.__pwned), undefined, 'a value from the server ran');
}

test('the platform records show the platform chain as text, by tool group, and a failed verify as failed', async () => {
  await setGroups([...BASE_GROUPS, 'console-admins']);
  const p = await Console.open(UI);
  const failedReport = {
    ok: false, entries: 7, first_bad_seq: 3, checkpoints: 1, last_signed_seq: 7, unsigned_tail: 0,
    bad_checkpoints: [{ seq: 7, reason: HOSTILE }], bad_anchors: [], span_counts_ok: true, span_count_mismatches: [],
  };
  const served = await servePlatformChain(p.page, [
    { status: 200, body: failedReport },
    { status: 500, body: { error: 'server_error', code: 'server_error', detail: `${HOSTILE} the store failed` } },
    // An `ok` that is not the value true is not a verified chain.
    { status: 200, body: { ...failedReport, ok: 'true', bad_checkpoints: [] } },
    { status: 200, body: { ...failedReport, ok: true, first_bad_seq: null, bad_checkpoints: [] } },
  ]);
  try {
    await signIn(p);
    // From a tenant other than the default: the platform's reads still go as they are.
    await select(p, 'alpha');
    await p.go('#/platform');
    const rows = p.page.locator('#platform-records-list tbody tr');
    await rows.first().waitFor();
    assert.equal(await rows.count(), PLATFORM_ENTRIES.length);
    // The access: marked, with its tenant, reason and end as text. The agent's call of a tool
    // of that name is not marked.
    const access = p.page.locator('#platform-records-list tr.platform-access');
    assert.equal(await access.count(), 1, 'only the access record is marked');
    assert.equal(await access.locator('.reason-text').innerText(), `${HOSTILE} look at gamma`);
    assert.match(await access.innerText(), /Tenant\s+gamma/);
    assert.equal(await access.locator('.access time').getAttribute('datetime'), '2026-12-01T11:00:00Z');
    assert.ok((await p.page.locator('#platform-records-list').innerText()).includes(HOSTILE), 'the subject is not shown as text');
    // The newest checkpoint, its key id as text, and what is said of its delivery.
    await p.page.locator('#platform-checkpoint-delivery').waitFor();
    assert.ok((await p.page.locator('#platform-checkpoint').innerText()).includes(`${HOSTILE}kid`));
    await nothingParsed(p, '#platform-records');
    await bothThemes(p, 'tenants-platform-records');

    // A group of several tools: one read per tool, merged newest first.
    served.asked.length = 0;
    await p.page.locator('#platform-records-group').selectOption('console');
    await p.page.locator('#platform-records-list tbody tr').nth(1).waitFor();
    await p.page.locator('#platform-records-list tbody tr').nth(2).waitFor({ state: 'detached' });
    assert.deepEqual(await p.page.locator('#platform-records-list tbody tr td:first-child').allInnerTexts(), ['6', '2']);
    assert.deepEqual(served.asked.slice().sort(), [
      '/admin/platform/audit?order=desc&limit=50&tool=admin.console.login',
      '/admin/platform/audit?order=desc&limit=50&tool=admin.console.logout',
      '/admin/platform/audit?order=desc&limit=50&tool=admin.console.sessions.revoke',
      '/admin/platform/audit?order=desc&limit=50&tool=admin.console.step_up',
      '/admin/platform/audit?order=desc&limit=50&tool=console.sessions.reset',
    ]);
    await p.page.locator('#platform-records-group').selectOption('access');
    await p.page.locator('#platform-records-list tbody tr td:first-child', { hasText: '7' }).waitFor();
    assert.deepEqual(await p.page.locator('#platform-records-list tbody tr td:first-child').allInnerTexts(), ['7', '3', '1']);

    // Verify: a failed verify reads as failed, with the bad checkpoint's reason as text.
    const run = p.page.locator('#platform-verify-run');
    const out = p.page.locator('#platform-verify');
    await run.click();
    await out.locator('.pill.big').waitFor();
    assert.equal(await out.locator('.pill.big').textContent(), 'failed');
    await out.locator('#platform-verify-failed').waitFor();
    assert.ok((await out.innerText()).includes(HOSTILE), 'the bad checkpoint\'s reason is not shown as text');
    await nothingParsed(p, '#platform-verify');
    // A refusal of the server: its code and its text, as text, and no verdict.
    await run.click();
    await out.locator('.callout.bad', { hasText: 'server_error' }).waitFor();
    assert.ok((await out.innerText()).includes(`${HOSTILE} the store failed`));
    assert.equal(await out.locator('.pill').count(), 0, 'a verdict for a verify that did not run');
    await nothingParsed(p, '#platform-verify');
    // An `ok` that is not the value true: failed.
    await run.click();
    await out.locator('.pill.big').waitFor();
    assert.equal(await out.locator('.pill.big').textContent(), 'failed');
    await run.click();
    await out.locator('.pill.big', { hasText: 'verified' }).waitFor();
    assert.equal(await out.locator('#platform-verify-failed').count(), 0);
    // Nothing here signs a checkpoint.
    assert.ok(!served.asked.some((a) => a.split('?')[0] === '/admin/platform/audit/checkpoint'), 'a checkpoint was signed');
    assert.deepEqual(await problemsBut(p, [/401.*\/admin\/whoami/, /500.*\/admin\/platform\/audit\/verify/]), []);
  } finally {
    await served.unroute();
    await p.close();
    await setGroups(BASE_GROUPS);
  }
});

test('a platform record that was not opened shows no tag as a name, and an opened access is marked', async () => {
  await setGroups([...BASE_GROUPS, 'console-viewers']);
  const p = await Console.open(UI);
  const tag = (n) => `t1:${String(n).repeat(32)}`;
  const [opened] = PLATFORM_ENTRIES;
  const { id, at, kind, decision, reason } = opened.record;
  const header = { sealed: 'attenuo-sealed-record-v1', dek: 'dek-1', ix: 'ix-1', id, at, kind, decision, reason, subject: tag(1), server: tag(2), tool: tag(3) };
  const served = await servePlatformChain(p.page, [], [
    { ...opened, content: 'opened' },
    { ...opened, seq: 6, record: header, content: 'key_withdrawn' },
    { ...opened, seq: 5, record: header },
    { ...opened, seq: 4, record: { ...opened.record, tool: tag(3), originating_subject: tag(1), access: undefined }, content: 'key_unavailable' },
    { ...opened, seq: 3, record: header, content: 'not_asked' },
  ]);
  try {
    await signIn(p);
    await p.go('#/platform');
    const rows = p.page.locator('#platform-records-list tbody tr');
    await rows.nth(4).waitFor();
    assert.equal(await p.page.locator('#platform-records-list tr.platform-access').count(), 1);
    assert.equal(await rows.nth(0).getAttribute('class'), 'platform-access');
    for (const n of [1, 2, 3, 4]) {
      const cells = await rows.nth(n).locator('td').allInnerTexts();
      assert.equal(cells[3], 'sealed may be a platform access or a prune');
      assert.equal(cells[4], 'sealed');
      assert.equal(cells[5], reason);
      assert.equal(cells[6], 'sealed');
    }
    const notes = await p.page.locator('#platform-records-list .entries-not-held p').allInnerTexts();
    assert.deepEqual(notes.map((t) => t.split(':')[0]), ['Seq 6', 'Seq 5', 'Seq 4', 'Seq 3']);
    assert.match(notes[3], /did not ask for its key/);
    assert.equal((await p.page.locator('#platform-records-list').innerText()).includes('t1:'), false);
    assert.deepEqual(await problemsBut(p, [/401.*\/admin\/whoami/]), []);
    await signOut(p);
  } finally {
    await served.unroute();
    await p.close();
    await setGroups(BASE_GROUPS);
  }
});

test('the platform page of a node without the platform chain says so as text', async () => {
  await setGroups([...BASE_GROUPS, 'console-admins']);
  const p = await Console.open(UI);
  const pred = (u) => u.pathname.startsWith('/admin/platform/');
  const handler = (route) => route.fulfill({
    status: 503, contentType: 'application/json',
    body: JSON.stringify({ error: 'temporarily_unavailable', error_description: 'platform_chain_not_ready' }),
  });
  await p.page.route(pred, handler);
  try {
    await signIn(p);
    await p.go('#/platform');
    await p.page.locator('#platform-records-list .callout.bad', { hasText: 'platform_chain_not_ready' }).waitFor();
    await p.page.locator('#platform-checkpoint .callout.bad', { hasText: 'platform_chain_not_ready' }).waitFor();
    // The rest of the page works.
    await p.page.locator('#platform-tenants tbody tr').first().waitFor();
    assert.deepEqual(await problemsBut(p, [/401.*\/admin\/whoami/, NOT_READY, NOT_READY_LOG]), []);
    await signOut(p);
  } finally {
    await p.page.unroute(pred, handler);
    await p.close();
    await setGroups(BASE_GROUPS);
  }
});

test('without the platform\'s viewer role the platform records ask nothing; the viewer reads them', async () => {
  // No platform role: no page, and the panel drawn by hand sends nothing.
  const p = await Console.open(UI);
  try {
    const requests = recordAdminRequests(p.page);
    await signIn(p);
    assert.equal(await p.page.locator('#nav-platform').isHidden(), true);
    await p.go('#/platform');
    await p.page.locator('#main h1', { hasText: 'Not found' }).waitFor();
    await p.page.evaluate(async () => {
      const { platformRecords } = await import('/admin/ui/view-platform.js');
      document.getElementById('main').append(platformRecords());
    });
    await p.page.locator('#platform-records-role').waitFor();
    assert.deepEqual(requests.filter((r) => r.path.startsWith('/admin/platform/')), []);
  } finally {
    await p.close();
  }
  // The platform's viewer: the records, but not the tenants list, which needs admin.
  await setGroups([...BASE_GROUPS, 'console-viewers']);
  const v = await Console.open(UI);
  const served = await servePlatformChain(v.page, []);
  try {
    const requests = recordAdminRequests(v.page);
    await signIn(v);
    await v.go('#/platform');
    await v.page.locator('#platform-records-list tbody tr').first().waitFor();
    await v.page.locator('#platform-tenants', { hasText: 'Listing the tenants needs the platform’s admin role.' }).waitFor();
    assert.ok(!requests.some((r) => r.path === '/admin/tenants'), 'a viewer asked for the tenants list');
    assert.deepEqual(await problemsBut(v, [/401.*\/admin\/whoami/]), []);
  } finally {
    await served.unroute();
    await v.close();
    await setGroups(BASE_GROUPS);
  }
});

test('the tenant\'s audit page marks a platform access and shows its reason as text', async () => {
  await select(c, 'default');
  const pred = (u) => u.pathname === '/admin/audit';
  const entries = PLATFORM_ENTRIES.filter((e) => e.record.tool === 'platform.access')
    .map((e) => ({ ...e, record: { ...e.record, tenant: undefined, chain_id: null } }));
  const handler = (route) => route.fulfill({
    status: 200, contentType: 'application/json',
    body: JSON.stringify({ entries, head: 7, first: 1, next_cursor: null }),
  });
  await c.page.route(pred, handler);
  try {
    await c.go('#/verify');
    await c.go('#/audit');
    const marked = c.page.locator('#main tr.platform-access');
    await marked.first().waitFor();
    assert.equal(await marked.count(), 1, 'only the server\'s access record is marked');
    assert.equal(await marked.locator('.pill', { hasText: 'platform access' }).count(), 1);
    assert.equal(await marked.locator('.reason-text').innerText(), `${HOSTILE} look at gamma`);
    assert.equal(await c.page.locator('#main .pill', { hasText: 'platform access' }).count(), 1, 'the agent\'s call is marked');
    await nothingParsed(c, '#main');
  } finally {
    await c.page.unroute(pred, handler);
  }
});
