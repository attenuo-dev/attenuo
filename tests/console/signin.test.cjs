// Browser test of console sign-in (`[admin_ui.oidc]`, ADR-0039 section 9). Run it with
// scripts/console-smoke.sh, which starts two attenuo-server processes from config files with
// sign-in on, each with the fake identity provider of
// crates/attenuo-server/examples/console_sso.rs:
//
//   - CONSOLE_SMOKE_SSO_UI: token login allowed (break-glass); the provider's user is admin;
//   - CONSOLE_SMOKE_SSO_OFF_UI: token login off; the provider's user is operator.
//
// The provider's display name, CONSOLE_SMOKE_SSO_NAME, holds markup that the page must show
// as text. The steps share one page, in order: Sign in, the role in the header, a write with
// the CSRF header, a page on another origin of the same host that cannot write (the preflight
// blocks the CSRF header; a request without it is refused by the Origin check), a step-up (an
// old sign-in, a reload sent back to the provider and retried once), the kept action's rules
// (one retry, only after a step-up, only a fresh POST to an admin route), an approval grant
// with an old sign-in (sent back to the provider and retried once, as the reload), a reload that
// keeps the session, a session the server no longer knows (the page goes back to Sign in),
// Sign out through the provider's sign-out page, and the token form as break-glass.
'use strict';

const http = require('node:http');
const test = require('node:test');
const assert = require('node:assert/strict');
const { Console } = require('./lib/browser.cjs');
const { env, populateRoles } = require('./lib/populate.cjs');

function need(k) {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is not set; run the smoke test with scripts/console-smoke.sh`);
  return v;
}

const UI = need('CONSOLE_SMOKE_SSO_UI');
const OFF_UI = need('CONSOLE_SMOKE_SSO_OFF_UI');
const NAME = need('CONSOLE_SMOKE_SSO_NAME');
const ADMIN_TOKEN = need('CONSOLE_SMOKE_ADMIN_TOKEN');
const PLAIN_UI = need('CONSOLE_SMOKE_UI');
const IDP = need('CONSOLE_SMOKE_SSO_IDP');
// The sign-in server's main listener, where the CLI makes a call the policy holds.
const SSO_SERVER = need('CONSOLE_SMOKE_SSO_SERVER');
const SHOTS = process.env.CONSOLE_SMOKE_SHOTS;
const SESSION = '__Host-attenuo-session';
const RELOAD = '/admin/operators/reload';

let c;
// The other origin on the same host: http://localhost:<another port>. Cookies ignore the
// port, so it is the same site as the console, and the browser sends the session cookie.
let evil;
let evilOrigin;

/** GET `path` on the sign-in server with the admin token (break-glass is allowed there). */
async function admin(path) {
  const resp = await fetch(`${UI}${path}`, { headers: { Authorization: `Bearer ${ADMIN_TOKEN}`, Accept: 'application/json' } });
  assert.equal(resp.status, 200, `GET ${path}`);
  return resp.json();
}

/** How many operator reloads the log holds. */
async function reloads() {
  return (await admin(`/admin/audit?tool=admin.operators.reload&limit=1000`)).entries.length;
}

/** Every request the page sent to the admin API, with its headers. */
function recordAdminRequests(page) {
  const out = [];
  page.on('request', async (req) => {
    const u = new URL(req.url());
    if (u.origin !== new URL(UI).origin || !u.pathname.startsWith('/admin/') || u.pathname.startsWith('/admin/ui/')) return;
    out.push({ method: req.method(), path: u.pathname, headers: req.headers() });
  });
  return out;
}

/** The page's own problems, apart from the answers a step expects. */
async function problemsBut(p, allowed) {
  return (await p.allProblems()).filter((x) => !allowed.some((re) => re.test(x)));
}

async function sessionCookie(context) {
  return (await context.cookies(UI)).find((k) => k.name === SESSION);
}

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

/** How old the fake provider says its next ordinary sign-ins are (`auth_time`), in seconds. */
async function setAuthAge(seconds) {
  const resp = await fetch(`${IDP}/control/auth-age`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ seconds }),
  });
  assert.equal(resp.status, 200, 'the provider did not take the sign-in age');
}

/** Sign out with the header button (it leaves for the provider's sign-out page and back). */
async function signOut(p) {
  await p.idle();
  await p.page.locator('#lock').click();
  await p.page.locator('#sign-in').waitFor();
}

async function signIn(p) {
  await p.idle();
  await p.page.locator('#sign-in').click();
  await p.page.locator('#nav:not([hidden])').waitFor();
}

test.before(async () => {
  evil = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><title>another origin</title><p>another page on this host</p>');
  });
  await new Promise((resolve) => evil.listen(0, '127.0.0.1', resolve));
  evilOrigin = `http://localhost:${evil.address().port}`;
  c = await Console.open(UI);
});

test.after(async () => {
  if (c) await c.close();
  if (evil) evil.close();
});

test('the page says sign-in is on, offers Sign in and the token form as break-glass', async () => {
  await c.page.locator('#sign-in').waitFor();
  assert.equal(await c.page.locator('#nav').isHidden(), true, 'the nav shows before sign-in');
  const meta = await c.page.evaluate(() => document.querySelector('meta[name="attenuo-console-sign-in"]')?.getAttribute('content'));
  assert.equal(meta, 'token-login-allowed');
  assert.equal(await c.page.locator('#break-glass #admin-token').count(), 1, 'no break-glass token form');
  assert.equal(await sessionCookie(c.context), undefined, 'a cookie before sign-in');
  await bothThemes(c, 'signin');
});

test('Sign in at the provider: the header shows the display name as text and the role', async () => {
  const requests = recordAdminRequests(c.page);
  await signIn(c);
  assert.equal(new URL(c.page.url()).pathname, '/admin/ui/');
  const who = c.page.locator('#whoami');
  assert.equal(await who.innerText(), `${NAME} · admin`);
  // The markup in the name is text: no element was made from it, and nothing ran.
  assert.equal(await c.page.locator('#pwned, #whoami img, #whoami b').count(), 0, 'the display name was parsed as HTML');
  assert.match(await who.getAttribute('title'), /^Signed in as .* \(ada-0001 at http:\/\/127\.0\.0\.1:\d+\), role admin$/);
  assert.equal(await c.page.locator('#lock').innerText(), 'Sign out');
  await c.page.locator('#main table tbody tr').first().waitFor();
  await bothThemes(c, 'signin-signed-in');

  // The session cookie is HttpOnly, Secure and SameSite=Strict: script cannot read it.
  const cookie = await sessionCookie(c.context);
  assert.ok(cookie, 'no session cookie after sign-in');
  assert.equal(cookie.httpOnly, true);
  assert.equal(cookie.secure, true);
  assert.equal(cookie.sameSite, 'Strict');
  assert.equal(await c.page.evaluate(() => document.cookie), '', 'script can read a cookie');
  // The CSRF token lives in page memory only.
  assert.deepEqual(await c.page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0], 'something was put in Web Storage');

  // The first request asks who the session is, with no CSRF header (it is how the page learns
  // it); every later one carries it and no bearer.
  await c.page.locator('#main table tbody tr').first().waitFor();
  assert.equal(requests[0].path, '/admin/whoami');
  assert.equal(requests[0].headers['x-attenuo-csrf'], undefined);
  const later = requests.slice(1);
  assert.ok(later.length > 0, 'the audit page made no request');
  for (const r of later) {
    assert.ok(r.headers['x-attenuo-csrf'], `${r.method} ${r.path} has no X-Attenuo-CSRF`);
    assert.equal(r.headers.authorization, undefined, `${r.method} ${r.path} sent a bearer`);
  }
  assert.deepEqual(await problemsBut(c, [/401.*\/admin\/whoami/]), []);
});

test('a write with the session: the operators reload carries the CSRF header, Origin and JSON', async () => {
  const requests = recordAdminRequests(c.page);
  const before = await reloads();
  await c.go('#/reload');
  const panel = c.page.locator('#reload-operators');
  await panel.waitFor();
  await panel.getByRole('button', { name: 'Reload operators…' }).click();
  const dialog = c.page.locator('dialog[open]');
  await dialog.locator('h2').waitFor();
  await dialog.getByRole('button', { name: 'Reload', exact: true }).click();
  await c.page.locator('#reload-operators-result dl.kv').first().waitFor();
  assert.match(await c.page.locator('#status').innerText(), /Operators reloaded/);
  assert.equal(await reloads(), before + 1, 'the reload left no record');

  const post = requests.find((r) => r.method === 'POST' && r.path === RELOAD);
  assert.ok(post, 'no POST of the reload');
  assert.ok(post.headers['x-attenuo-csrf'], 'the write has no X-Attenuo-CSRF');
  assert.equal(post.headers.authorization, undefined, 'the write sent a bearer');
  assert.match(post.headers['content-type'], /^application\/json/);
  // The record's actor is the signed-in account, not the admin token.
  const [last] = (await admin(`/admin/audit?tool=admin.operators.reload&order=desc&limit=1`)).entries;
  assert.equal(last.record.decision, 'allow');
  assert.match(last.record.originating_subject, /^urn:attenuo:admin:oidc:/);
});

test('step-up: a reload with an old sign-in goes back to the provider and is retried once', async () => {
  await setAuthAge(3600);
  try {
    // Sign out and in again: the provider now says this sign-in is an hour old.
    await signOut(c);
    await signIn(c);
    const who = await c.page.evaluate(async () => (await (await fetch('/admin/whoami', { credentials: 'same-origin' })).json()).sso);
    assert.ok(Date.now() / 1000 - who.auth_time > 3000, `the sign-in is not old: ${who.auth_time}`);
    const before = await reloads();
    const authorize = [];
    const onRequest = (r) => {
      const u = new URL(r.url());
      if (u.pathname === '/authorize') authorize.push(u);
    };
    c.page.on('request', onRequest);
    const requests = recordAdminRequests(c.page);
    await c.go('#/reload');
    const panel = c.page.locator('#reload-operators');
    await panel.waitFor();
    await panel.getByRole('button', { name: 'Reload operators…' }).click();
    const dialog = c.page.locator('dialog[open]');
    await dialog.locator('h2').waitFor();
    await dialog.getByRole('button', { name: 'Reload', exact: true }).click();
    // 401 step_up_required, the provider with prompt=login and max_age=0, back to the page,
    // and the reload sent once more.
    await c.page.locator('#status', { hasText: 'Signed in again. POST /admin/operators/reload was done.' }).waitFor();
    c.page.off('request', onRequest);
    assert.equal(authorize.length, 1, 'the provider was not asked for exactly one new sign-in');
    assert.equal(authorize[0].searchParams.get('prompt'), 'login');
    assert.equal(authorize[0].searchParams.get('max_age'), '0');
    const posts = requests.filter((r) => r.method === 'POST' && r.path === RELOAD);
    assert.equal(posts.length, 2, 'the reload was not sent, refused, then retried once');
    for (const r of posts) assert.ok(r.headers['x-attenuo-csrf'], 'a reload without X-Attenuo-CSRF');
    assert.equal(await reloads(), before + 1, 'the retried reload left no record');
    const url = new URL(c.page.url());
    assert.equal(url.pathname, '/admin/ui/');
    assert.equal(url.search, '', 'the step-up marker stayed in the address');
    assert.equal(url.hash, '#/reload', 'the page did not come back to the reload page');
    assert.equal(await c.page.locator('#whoami').innerText(), `${NAME} · admin`);
    // The kept action is gone from sessionStorage, and the session's sign-in is recent.
    assert.deepEqual(await c.page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0]);
    const after = await c.page.evaluate(async () => (await (await fetch('/admin/whoami', { credentials: 'same-origin' })).json()).sso);
    assert.ok(Date.now() / 1000 - after.auth_time < 120, `the step-up did not raise auth_time: ${after.auth_time}`);
    const [up] = (await admin('/admin/audit?tool=admin.console.step_up&order=desc&limit=1')).entries;
    assert.equal(up.record.decision, 'allow');
    assert.match(up.record.originating_subject, /^urn:attenuo:admin:oidc:/);
  } finally {
    await setAuthAge(0);
  }
});

test('step-up: a kept action is retried once, only back from a step-up, only fresh and only a POST to an admin route', async () => {
  const KEY = 'attenuo-console-step-up';
  await setAuthAge(3600);
  try {
    // An hour-old sign-in, so the reload is refused with step_up_required whenever it is sent.
    await signOut(c);
    await signIn(c);
    const posts = [];
    const authorize = [];
    const onRequest = (r) => {
      const u = new URL(r.url());
      if (u.origin === new URL(UI).origin && r.method() !== 'GET') posts.push(`${r.method()} ${u.pathname}`);
      if (u.pathname === '/authorize') authorize.push(u);
    };
    c.page.on('request', onRequest);
    // Plant `entry` as the kept action, load the page at `query`, and wait until it is in the
    // console (the retry, if any, comes before that). What the page sent, and what was left.
    const load = async (entry, query) => {
      posts.length = 0;
      await c.page.evaluate(([k, v]) => sessionStorage.setItem(k, v), [KEY, JSON.stringify(entry)]);
      // Through a blank page, so that the same address loads the page again (sessionStorage
      // belongs to the tab and stays).
      await c.idle();
      await c.page.goto('about:blank');
      await c.page.goto(`${UI}/admin/ui/${query}#/reload`);
      await c.page.locator('#nav:not([hidden])').waitFor();
      await c.page.locator('#reload-operators').waitFor();
      const left = await c.page.evaluate(() => sessionStorage.length);
      return { sent: posts.slice(), left };
    };
    const fresh = (over = {}) => ({ method: 'POST', path: RELOAD, body: {}, hash: '#/reload', at: Date.now(), ...over });
    try {
      // Back from a step-up and refused again: sent once, shown, and no second step-up.
      let r = await load(fresh(), '?step_up=done');
      await c.page.locator('#status', { hasText: 'Signed in again, but POST /admin/operators/reload failed' }).waitFor();
      assert.deepEqual(r.sent, [`POST ${RELOAD}`], 'the kept action was not sent exactly once');
      assert.equal(authorize.length, 0, 'a refused retry started another step-up');
      assert.equal(r.left, 0);
      assert.equal(new URL(c.page.url()).search, '');
      // Not back from a step-up: the kept action is dropped, not sent.
      r = await load(fresh(), '');
      assert.deepEqual(r.sent, [], 'a kept action was sent without ?step_up=done');
      assert.equal(r.left, 0, 'a kept action stayed in sessionStorage');
      // Back from a step-up, but the kept action is not one to send: each is dropped.
      for (const [what, entry] of [
        ['older than 10 minutes', fresh({ at: Date.now() - 11 * 60 * 1000 })],
        ['stamped in the future', fresh({ at: Date.now() + 60 * 1000 })],
        ['not a POST', fresh({ method: 'DELETE' })],
        ['a sign-in route', fresh({ path: '/admin/ui/logout' })],
        ['not an admin route', fresh({ path: '/healthz' })],
      ]) {
        r = await load(entry, '?step_up=done');
        assert.deepEqual(r.sent, [], `a kept action ${what} was sent`);
        assert.equal(r.left, 0, `a kept action ${what} stayed in sessionStorage`);
      }
      assert.equal(authorize.length, 0);
      assert.equal(await c.page.locator('#whoami').innerText(), `${NAME} · admin`, 'the session ended');
    } finally {
      c.page.off('request', onRequest);
    }
  } finally {
    await setAuthAge(0);
  }
});

test('step-up: an approval grant with an old sign-in goes back to the provider and is granted once', async () => {
  const { pendingApproval } = populateRoles({ ...env(), server: SSO_SERVER });
  const path = `/admin/approvals/${pendingApproval}`;
  await setAuthAge(3600);
  try {
    await signOut(c);
    await signIn(c);
    const authorize = [];
    const onRequest = (r) => {
      const u = new URL(r.url());
      if (u.pathname === '/authorize') authorize.push(u);
    };
    c.page.on('request', onRequest);
    const requests = recordAdminRequests(c.page);
    await c.go(`#/approval/${pendingApproval}`);
    await c.page.locator('#approval-title').waitFor();
    await c.page.getByRole('button', { name: 'Grant', exact: true }).click();
    // 401 step_up_required for the grant, the provider, back to the page, the grant once more.
    await c.page.locator('#status', { hasText: `Signed in again. POST ${path} was done.` }).waitFor();
    c.page.off('request', onRequest);
    assert.equal(authorize.length, 1, 'the provider was not asked for exactly one new sign-in');
    const posts = requests.filter((r) => r.method === 'POST' && r.path === path);
    assert.equal(posts.length, 2, 'the grant was not sent, refused, then retried once');
    assert.equal((await admin(path)).state, 'granted');
    assert.equal(new URL(c.page.url()).hash, `#/approval/${pendingApproval}`);
  } finally {
    await setAuthAge(0);
  }
});

test('a page on another origin of the same host cannot write with the session', async () => {
  const before = await reloads();
  const page = await c.context.newPage();
  // Every answer to the reload path that this page's requests got.
  const seen = [];
  page.on('response', (resp) => {
    if (new URL(resp.url()).pathname === RELOAD) seen.push(resp);
  });
  const answered = page.waitForEvent('response', { predicate: (r) => new URL(r.url()).pathname === RELOAD, timeout: 10_000 });
  answered.catch(() => {}); // awaited below; a closed page must not leave it unhandled
  try {
    await page.goto(`${evilOrigin}/`);
    // Even with the real CSRF token (as if it had leaked), the custom header makes the
    // browser ask first; the console answers no CORS headers, so the write is never sent.
    const csrf = await c.page.evaluate(async () => (await (await fetch('/admin/whoami', { credentials: 'same-origin' })).json()).csrf_token);
    assert.ok(csrf, 'whoami gave no CSRF token');
    const out = await page.evaluate(async ({ ui, path, csrf }) => {
      const results = {};
      try {
        await fetch(`${ui}${path}`, {
          method: 'POST', credentials: 'include', body: '{}',
          headers: { 'Content-Type': 'application/json', 'X-Attenuo-CSRF': csrf },
        });
        results.preflighted = 'sent';
      } catch (e) {
        results.preflighted = `blocked: ${e.name}`;
      }
      // Nor can it read the CSRF token: no CORS headers, so the answer is not readable.
      try {
        await (await fetch(`${ui}/admin/whoami`, { credentials: 'include' })).json();
        results.read = 'read';
      } catch (e) {
        results.read = `blocked: ${e.name}`;
      }
      return results;
    }, { ui: UI, path: RELOAD, csrf });
    assert.deepEqual(out, { preflighted: 'blocked: TypeError', read: 'blocked: TypeError' });

    // The classic forged write: a form that posts to the console. The browser sends it
    // without asking first, with the cookie (same site) and the page's Origin; the server
    // refuses it for its Origin before anything else.
    await page.evaluate(({ ui, path }) => {
      const f = document.createElement('form');
      f.method = 'POST';
      f.action = `${ui}${path}`;
      f.enctype = 'text/plain';
      const i = document.createElement('input');
      i.name = '{"a":"';
      i.value = '"}';
      f.append(i);
      document.body.append(f);
      f.submit();
    }, { ui: UI, path: RELOAD });
    const resp = await answered;
    await resp.finished();
    // Only the form's request reached the server: the cookie went with it, and the server
    // refused it for its Origin.
    assert.deepEqual(seen.map((r) => r.request().method()), ['POST'], 'the reload path got more than the form request');
    const sent = await resp.request().allHeaders();
    assert.match(sent.cookie || '', new RegExp(`${SESSION}=`), 'the same-site page did not send the cookie');
    assert.equal(sent.origin, evilOrigin);
    assert.equal(sent['x-attenuo-csrf'], undefined);
    assert.equal(resp.status(), 403);
    assert.equal((await resp.json()).code, 'console_origin_mismatch');
    assert.equal(await reloads(), before, 'a page on another origin reloaded the operators');
  } finally {
    await page.close();
  }
});

test('a reload of the page keeps the session; a session the server does not know goes back to Sign in', async () => {
  await c.idle();
  await c.page.reload();
  await c.page.locator('#nav:not([hidden])').waitFor();
  assert.equal(await c.page.locator('#whoami').innerText(), `${NAME} · admin`);

  // The session ends at the server while the page still holds its cookie (as when it times
  // out or is ended from elsewhere): the next request is 401 console_session_invalid.
  const cookie = await sessionCookie(c.context);
  const csrf = await c.page.evaluate(async () => (await (await fetch('/admin/whoami', { credentials: 'same-origin' })).json()).csrf_token);
  const ended = await fetch(`${UI}/admin/ui/logout`, {
    method: 'POST', body: '{}',
    headers: { Cookie: `${SESSION}=${cookie.value}`, Origin: new URL(UI).origin, 'Content-Type': 'application/json', 'X-Attenuo-CSRF': csrf },
  });
  assert.equal(ended.status, 200);
  assert.ok(await sessionCookie(c.context), 'the browser lost its cookie');
  await c.go('#/verify');
  await c.page.locator('#sign-in').waitFor();
  assert.equal(await c.page.locator('#nav').isHidden(), true);
  assert.match(await c.page.locator('.login > p.callout').innerText(), /Your console session has ended\. Sign in again\./);
  assert.equal(await c.page.locator('#whoami').isHidden(), true);
});

test('Sign out ends the session at the server and follows the provider sign-out page back', async () => {
  await signIn(c);
  const cookie = await sessionCookie(c.context);
  assert.ok(cookie);
  const idp = [];
  c.page.on('request', (r) => { if (new URL(r.url()).pathname === '/logout') idp.push(r.url()); });
  await c.idle();
  await c.page.locator('#lock').click();
  await c.page.locator('#sign-in').waitFor();
  assert.equal(idp.length, 1, 'the provider sign-out page was not visited');
  const back = new URL(idp[0]).searchParams.get('post_logout_redirect_uri');
  assert.equal(back, `${UI}/admin/ui/`);
  assert.equal(new URL(c.page.url()).origin, new URL(UI).origin);
  assert.equal(await sessionCookie(c.context), undefined, 'the cookie is still there');
  // The old cookie is dead at the server too.
  const resp = await fetch(`${UI}/admin/whoami`, { headers: { Cookie: `${SESSION}=${cookie.value}` } });
  assert.equal(resp.status, 401);
  assert.equal((await resp.json()).code, 'console_session_invalid');
});

test('break-glass: the token form logs in with the admin token and sends a bearer, no CSRF header', async () => {
  const requests = recordAdminRequests(c.page);
  await c.page.locator('#break-glass #admin-token').fill(ADMIN_TOKEN);
  await c.page.getByRole('button', { name: 'Log in' }).click();
  await c.page.locator('#nav:not([hidden])').waitFor();
  assert.equal(await c.page.locator('#whoami').innerText(), 'admin · admin');
  assert.equal(await c.page.locator('#lock').innerText(), 'Lock');
  await c.page.locator('#main table tbody tr').first().waitFor();
  assert.ok(requests.length > 0);
  for (const r of requests) {
    assert.equal(r.headers.authorization, `Bearer ${ADMIN_TOKEN}`, `${r.method} ${r.path}`);
    assert.equal(r.headers['x-attenuo-csrf'], undefined, `${r.method} ${r.path}`);
  }
  await c.page.locator('#lock').click();
  await c.page.locator('#sign-in').waitFor();
});

test('no page error or CSP violation in the sign-in run, and only the expected refusals', async () => {
  assert.deepEqual(await c.cspViolations(), []);
  assert.deepEqual(await problemsBut(c, [
    // The probe at load, and the requests the unknown session was refused on.
    /401.*\/admin\//,
  ]), []);
});

test('with token login off there is no token form; sign-in works and shows the operator role', async () => {
  const p = await Console.open(OFF_UI);
  try {
    await p.page.locator('#sign-in').waitFor();
    const meta = await p.page.evaluate(() => document.querySelector('meta[name="attenuo-console-sign-in"]')?.getAttribute('content'));
    assert.equal(meta, 'token-login-off');
    assert.equal(await p.page.locator('#admin-token').count(), 0, 'a token form while token login is off');
    assert.equal(await p.page.locator('#break-glass').count(), 0);
    await bothThemes(p, 'signin-token-login-off');
    await signIn(p);
    assert.equal(await p.page.locator('#whoami').innerText(), `${NAME} · operator`);
    assert.equal(await p.page.locator('#pwned').count(), 0);

    // The page follows only an http(s) sign-out URL. A server answering anything else (here
    // a stubbed answer) leaves the page on its own sign-in screen.
    await p.page.route('**/admin/ui/logout', (route) => route.fulfill({
      status: 200, contentType: 'application/json',
      body: JSON.stringify({ end_session_url: 'data:text/html,<p>elsewhere</p>' }),
    }));
    await p.page.locator('#lock').click();
    await p.page.locator('#sign-in').waitFor();
    assert.equal(new URL(p.page.url()).origin, new URL(OFF_UI).origin);
    assert.match(await p.page.locator('.login > p.callout').innerText(), /^Signed out\.$/);
    await p.page.unroute('**/admin/ui/logout');
    assert.deepEqual(await p.cspViolations(), []);
    assert.deepEqual(await problemsBut(p, [/401.*\/admin\/whoami/]), []);
  } finally {
    await p.close();
  }
});

test('without [admin_ui.oidc] the console page has no sign-in signal and shows the token form only', async () => {
  const p = await Console.open(PLAIN_UI);
  try {
    await p.page.locator('#admin-token').waitFor();
    assert.equal(await p.page.locator('meta[name="attenuo-console-sign-in"]').count(), 0);
    assert.equal(await p.page.locator('#sign-in, #break-glass').count(), 0);
    assert.equal(await p.page.locator('#login-title').innerText(), 'Log in');
    assert.deepEqual(await p.allProblems(), []);
  } finally {
    await p.close();
  }
});
