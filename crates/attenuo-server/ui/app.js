// Entry point: the shell, login, idle lock, theme toggle and the hash router.
//
// With console sign-in on (the server says so in the page, see api.js SIGN_IN), the login
// screen offers "Sign in" (the identity provider) and, only while token login is allowed, the
// token form as break-glass; at load the page asks `GET /admin/whoami` whether the browser
// already has a session. Without sign-in the page behaves as it always did.
//
// Routes: #/audit[?filters], #/entry/{seq}, #/record/{id}, #/lease/{id}, #/policy, #/reload,
// #/verify, #/approvals[?filters], #/approval/{id}, and with tenancy on #/platform.
//
// Tenancy on (the server's `whoami` has `roles`): the tenant picker in the top bar lists the
// tenants `whoami` names, and nothing else. The selected tenant lives in api.js only, never in
// the URL or browser storage. Every change of the selected tenant, whatever its cause (the
// picker, a `whoami` read again after an access, an access that ended or a mapping removed,
// which a tenant route answers `404 tenant_unknown`, a step-up's return), goes through
// applyTenant(): it drops every tenant answer still on its way, forgets every cached or
// in-flight state of the old tenant, stops the page and its dialogs and draws the page again
// for the new tenant. The picker is inert while an access is being opened.
// Each view is a function (main, params) => Promise that fills `main` and may return a cleanup
// function, which the router calls before the next view (the audit view uses it to stop
// following the log).
'use strict';

import { h, replace } from './dom.js';
import {
  api, setToken, forgetToken, hasToken, setUnauthorizedHandler, clearStatus, showError,
  setIdentity, getIdentity, SIGN_IN, LOGIN_PATH, setSession, inSession, signOut,
  takeStepUpAction, showNotice, tenantsOf, tenancyOn, platformRole, selectTenant, selectedTenant,
  clearTenant, currentRole, DEFAULT_TENANT, setTenantGoneHandler, whoamiPath, tenantNameOk,
  tenantLogin,
} from './api.js';
import { approvalsView, approvalView } from './view-approvals.js';
import { auditView } from './view-audit.js';
import { entryView } from './view-entry.js';
import { leaseView } from './view-lease.js';
import { policyView, forgetPolicyCache } from './view-policy.js';
import { reloadView, forgetReloadsInFlight } from './view-reload.js';
import { verifyView } from './view-verify.js';
import { platformView } from './view-platform.js';

const IDLE_MS = 15 * 60 * 1000;

const main = document.getElementById('main');
const nav = document.getElementById('nav');
const lockBtn = document.getElementById('lock');
const whoEl = document.getElementById('whoami');
const themeBtn = document.getElementById('theme-toggle');
const pickerEl = document.getElementById('tenant-picker');
const tenantSelect = document.getElementById('tenant-select');
const platformLink = document.getElementById('nav-platform');

let cleanup = null;
let idleTimer = null;
// Bumped on every navigation, so a slow view that finishes after the user moved on can tell
// its result is stale and must not touch the page.
let generation = 0;

// ---- theme --------------------------------------------------------------------------------

// Dark is the default; the system may ask for light. The toggle sets data-theme on <html> for
// this page load only.
function currentTheme() {
  const set = document.documentElement.getAttribute('data-theme');
  if (set) return set;
  return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

function syncThemeButton() {
  const next = currentTheme() === 'dark' ? 'light' : 'dark';
  themeBtn.textContent = next === 'light' ? 'Light theme' : 'Dark theme';
  themeBtn.setAttribute('aria-label', `Switch to the ${next} theme`);
}

themeBtn.addEventListener('click', () => {
  document.documentElement.setAttribute('data-theme', currentTheme() === 'dark' ? 'light' : 'dark');
  syncThemeButton();
});
window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', syncThemeButton);
syncThemeButton();

// ---- lock and idle timeout ----------------------------------------------------------------

function stopView() {
  if (cleanup) {
    try { cleanup(); } catch { /* a failing cleanup must not keep the old view alive */ }
    cleanup = null;
  }
  // Views open their dialogs (revoke, sign) on <body>, outside the view's container. A dialog
  // must not outlive its page: after Back or the idle lock, its submit would still act on the
  // lease or log of the page it came from.
  for (const d of document.querySelectorAll('dialog')) {
    if (d.open) d.close();
    d.remove();
  }
}

/** Forget the token and everything cached with it, then show the login screen. */
function lock(message) {
  generation++;
  stopView();
  forgetToken();
  forgetPolicyCache();
  forgetReloadsInFlight();
  setAccessBusy(false);
  clearTimeout(idleTimer);
  idleTimer = null;
  nav.hidden = true;
  lockBtn.hidden = true;
  whoEl.hidden = true;
  whoEl.textContent = '';
  pickerEl.hidden = true;
  tenantSelect.replaceChildren();
  platformLink.hidden = true;
  clearStatus();
  showLogin(message);
}

function resetIdle() {
  if (!hasToken()) return;
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => {
    // A session is ended on the server too, but the provider's own sign-out is not followed:
    // nobody is at the keyboard to see it.
    if (inSession()) endSession('Signed out after 15 minutes without activity.', false);
    else lock('Locked after 15 minutes without activity.');
  }, IDLE_MS);
}

// Any user input counts as activity. Background polling does not, on purpose.
for (const ev of ['pointerdown', 'keydown', 'wheel', 'touchstart', 'mousemove']) {
  window.addEventListener(ev, resetIdle, { passive: true });
}

lockBtn.addEventListener('click', () => {
  if (inSession()) endSession('Signed out.', true);
  else lock('Locked. The token was forgotten.');
});

/**
 * Cookie mode: end the session on the server, forget the CSRF token, then follow the
 * provider's sign-out page when it has one and `follow` is true, else show the login screen.
 */
async function endSession(message, follow) {
  generation++;
  stopView();
  lockBtn.disabled = true;
  const next = await signOut();
  lockBtn.disabled = false;
  if (follow && next !== null) {
    location.assign(next);
    return;
  }
  lock(message);
}
setUnauthorizedHandler((msg) => lock(msg));

// ---- login --------------------------------------------------------------------------------

function showLogin(message) {
  if (SIGN_IN !== null) {
    showSignIn(message);
    return;
  }
  replace(main, loginCard(message, tokenForm()));
  document.getElementById('admin-token').focus();
}

/**
 * With console sign-in: "Sign in" goes to the identity provider (a top-level navigation to
 * `GET /admin/ui/login`). The token form is shown under it only when `allow_token_login` is
 * true, as break-glass for when the provider is down; otherwise it is not in the page at all.
 */
function showSignIn(message) {
  const signIn = h('button', {
    type: 'button', class: 'primary', id: 'sign-in',
    on: { click: () => location.assign(LOGIN_PATH) },
  }, 'Sign in');
  const card = h('section', { class: 'login', 'aria-labelledby': 'login-title' },
    h('h1', { id: 'login-title' }, 'Sign in'),
    message ? h('p', { class: 'callout' }, message) : null,
    h('p', null, signIn),
    h('p', { class: 'note' },
      'Sign in through your identity provider. The session is kept in a cookie that ',
      'scripts cannot read; Sign out, or 15 minutes without activity, ends it.'));
  if (SIGN_IN.tokenLogin) {
    card.append(h('section', { class: 'break-glass', id: 'break-glass', 'aria-labelledby': 'break-glass-title' },
      h('h2', { id: 'break-glass-title' }, 'Break-glass: log in with an admin token'),
      h('p', { class: 'note' }, 'For when the identity provider cannot be reached. Each token login is logged and counted.'),
      tokenForm()));
  }
  replace(main, card);
  signIn.focus();
}

/** The login card of token mode: the form, and the note on where the token lives. */
function loginCard(message, form) {
  return h('section', { class: 'login', 'aria-labelledby': 'login-title' },
    h('h1', { id: 'login-title' }, 'Log in'),
    message ? h('p', { class: 'callout' }, message) : null,
    form,
    h('p', { class: 'note' },
      'The token is the server’s [admin] token or an operator’s token ([[admin.operators]]). ',
      'It stays in this tab’s memory only: ',
      'reloading, Lock, or 15 minutes without activity forget it.'));
}

/** The token form: checks a token with `GET /admin/whoami` and enters the console. */
function tokenForm() {
  const input = h('input', {
    type: 'password', id: 'admin-token', name: 'admin-token', autocomplete: 'off',
    spellcheck: 'false', required: true, autofocus: true,
  });
  // A tenant's own operator token is a credential under that tenant's path only.
  const tenantInput = h('input', {
    type: 'text', id: 'admin-token-tenant', name: 'admin-token-tenant', autocomplete: 'off',
    spellcheck: 'false', 'aria-describedby': 'admin-token-tenant-help',
  });
  const tenantField = h('details', { class: 'field', id: 'token-tenant' },
    h('summary', null, 'A tenant’s operator token?'),
    h('label', { for: 'admin-token-tenant' }, 'Tenant'),
    tenantInput,
    h('p', { class: 'small muted', id: 'admin-token-tenant-help' },
      'The name of your tenant, for a token from its [[operators]]. Leave it empty for the platform’s tokens.'));
  const error = h('p', { class: 'callout bad', role: 'alert' });
  error.hidden = true;
  const submit = h('button', { type: 'submit', class: 'primary' }, 'Log in');

  const form = h('form', {
    on: {
      submit: async (ev) => {
        ev.preventDefault();
        submit.disabled = true;
        error.hidden = true;
        const ok = await tryLogin(input.value.trim(), tenantInput.value.trim(), error);
        submit.disabled = false;
        if (ok) {
          input.value = '';
          tenantInput.value = '';
          enterConsole();
        } else {
          input.select();
        }
      },
    },
  },
  h('div', { class: 'field' }, h('label', { for: 'admin-token' }, 'Admin token'), input),
  tenantField,
  error,
  submit);
  return form;
}

/**
 * Check a token with `GET /admin/whoami` (with `forTenant`, a tenant's name, under that
 * tenant's path: a tenant operator's token is a credential there only); keep it, and who it
 * is, only if the server accepts it.
 */
async function tryLogin(candidate, forTenant, errorEl) {
  if (!candidate) return false;
  if (forTenant && (forTenant === DEFAULT_TENANT || !tenantNameOk(forTenant))) {
    errorEl.textContent = 'That is not a tenant name. Leave it empty for the platform’s tokens and the default tenant’s.';
    errorEl.hidden = false;
    return false;
  }
  setToken(candidate, forTenant || null);
  try {
    setIdentity(await api(whoamiPath(), { loginCheck: true, platform: true, quiet: [401, 403, 404] }));
    if (forTenant && !tenantsOf().some((t) => t.tenant === forTenant)) throw Object.assign(new Error('no role in that tenant'), { status: 404, code: '' });
    return true;
  } catch (e) {
    forgetToken();
    errorEl.textContent = e.status === 401
      ? (e.code === 'admin_credential_expired' ? 'That token has expired.' : 'That token was refused.')
      : e.status === 403 && e.code === 'console_token_login_disabled'
        ? 'Token login is off on this console. Sign in instead.'
        : e.status === 403
          ? 'The server has no admin credential configured ([admin] token or [[admin.operators]]), so the admin API is disabled.'
          : e.status === 404 && forTenant
            ? 'That token was refused for that tenant.'
            : `Could not log in: ${e.message}`;
    errorEl.hidden = false;
    return false;
  }
}

/**
 * With console sign-in: whether the browser already has a session. `GET /admin/whoami` with
 * the cookie and no CSRF header (the one request that needs none) answers the identity, the
 * role and the CSRF token; the token is kept in memory only. False on a 401 (no session).
 */
async function trySession() {
  try {
    const who = await api('/admin/whoami', { loginCheck: true, quiet: [401] });
    if (!who || who.auth !== 'session' || typeof who.csrf_token !== 'string' || !who.csrf_token) return false;
    setSession(who.csrf_token);
    setIdentity(who);
    return true;
  } catch {
    forgetToken();
    return false;
  }
}

/**
 * After a step-up: send the kept action once more, once (a second `step_up_required` is not
 * followed). A function that shows the outcome once the page is drawn, or null when the
 * session ended meanwhile.
 */
async function retryStepUp(action) {
  // The tenant it was for must be one `whoami` names now; else it is not sent at all.
  if (action.tenant !== null) {
    setUpTenants(action.tenant, false);
    if (selectedTenant() !== action.tenant) {
      return () => showError(`Signed in again, but ${action.method} ${action.path} was not sent: you have no role in that tenant now.`);
    }
  }
  try {
    await api(action.path, {
      method: action.method, body: action.body, stepUp: false, platform: action.platform,
      quiet: [400, 401, 403, 404, 409, 410, 413, 415, 422, 429, 500, 502, 503, 504],
    });
    return () => showNotice(`Signed in again. ${action.method} ${action.path} was done.`);
  } catch (e) {
    if (!hasToken()) return null;
    return () => showError(`Signed in again, but ${action.method} ${action.path} failed: ${e.message} (${e.status} ${e.code})`);
  }
}

// The role the header shows now: a fresh `whoami` with another one redraws the page.
let shownRole = null;

/** The header's name and role: the role where the page acts now (the selected tenant's). */
function showWho() {
  const who = getIdentity();
  shownRole = currentRole();
  const role = currentRole() ?? (platformRole() ? `platform ${platformRole()}` : 'no role');
  if (who && inSession()) {
    // Every part is text: the display name comes from the identity provider's claims.
    const sso = who.sso && typeof who.sso === 'object' ? who.sso : {};
    whoEl.textContent = `${who.name} · ${role}`;
    whoEl.title = `Signed in as ${who.name}`
      + (typeof sso.sub === 'string' && typeof sso.issuer === 'string' ? ` (${sso.sub} at ${sso.issuer})` : '')
      + `, role ${role}`;
    whoEl.hidden = false;
  } else if (who) {
    // `expires_at` is RFC 3339 or null (ADR-0016): show its date, and the full time on hover.
    const expires = typeof who.expires_at === 'string' ? who.expires_at : null;
    whoEl.textContent = expires
      ? `${who.name} · ${role} · expires ${expires.slice(0, 10)}`
      : `${who.name} · ${role}`;
    whoEl.title = `Logged in as the operator ${who.name}, role ${role}`
      + (expires ? `; the token expires at ${expires}` : '');
    whoEl.hidden = false;
  }
}

/**
 * Tenancy on: fill the picker with the tenants of `whoami` (text only, each name checked by
 * api.js) and select `want` when it is one of them, else the one selected now, else the
 * default tenant, else the first, through applyTenant() (`redraw` as there). Shows the
 * Platform page's link for a platform role. Nothing with tenancy off. Whether the selected
 * tenant changed.
 */
function setUpTenants(want = null, redraw = true) {
  if (!tenancyOn()) {
    pickerEl.hidden = true;
    platformLink.hidden = true;
    return false;
  }
  const list = tenantsOf();
  const names = list.map((t) => t.tenant);
  const pick = [want, selectedTenant(), DEFAULT_TENANT, names[0]].find((n) => n && names.includes(n)) ?? null;
  tenantSelect.replaceChildren(...list.map((t) => h('option', { value: t.tenant, selected: t.tenant === pick },
    t.accessUntil ? `${t.tenant} (access until ${t.accessUntil})` : t.tenant)));
  pickerEl.hidden = list.length === 0;
  platformLink.hidden = platformRole() === null;
  const changed = applyTenant(pick, redraw);
  syncNav();
  return changed;
}

/** The tenant pages' links show only while a tenant is selected. */
function syncNav() {
  for (const a of nav.querySelectorAll('a')) {
    if (a !== platformLink) a.hidden = tenancyOn() && selectedTenant() === null;
  }
}

/** Whether the page shown now is one of the selected tenant's (every page but the Platform
 * page). */
function onTenantPage() {
  return (parseHash().segments[0] || 'audit') !== 'platform';
}

/**
 * The one place the selected tenant changes, to `name` (one of the tenants of `whoami`, or
 * null for none). When it is another tenant than the selected one: every tenant answer still
 * on its way is dropped (api.js), the old tenant's cached and in-flight state is forgotten
 * (the policies, the reloads in flight), and a tenant page is stopped with its dialogs and,
 * with `redraw`, drawn again for the new tenant (the Platform page is the platform's, and
 * stays). Whether the selected tenant changed.
 */
function applyTenant(name, redraw = true) {
  if (name === selectedTenant()) {
    // The same tenant, maybe with another role in a fresh `whoami`: the header and a tenant
    // page's buttons follow it. Nothing in flight is aborted.
    const before = shownRole;
    showWho();
    if (currentRole() !== before && redraw && hasToken() && onTenantPage()) route();
    return false;
  }
  forgetPolicyCache();
  forgetReloadsInFlight();
  if (name === null || !selectTenant(name)) clearTenant();
  if (tenantSelect.value !== (selectedTenant() ?? '')) tenantSelect.value = selectedTenant() ?? '';
  syncNav();
  showWho();
  if (onTenantPage()) {
    generation++;
    stopView();
    clearStatus();
    replace(main);
    if (redraw && hasToken()) route();
  }
  return true;
}

// Whether an access is being opened (the Platform page): the picker is inert meanwhile.
let accessBusy = false;

function setAccessBusy(on) {
  accessBusy = on;
  tenantSelect.disabled = on;
}

/**
 * Switch to the tenant `name` (from the picker): checked against the tenants of `whoami`
 * (any other name puts the picker back), then applyTenant(). Nothing while an access is being
 * opened.
 */
function switchTenant(name) {
  if (accessBusy || !tenantsOf().some((t) => t.tenant === name)) {
    setUpTenants();
    return;
  }
  applyTenant(name);
}

tenantSelect.addEventListener('change', () => switchTenant(tenantSelect.value));

/**
 * Read `whoami` again: after an access (the Platform page), so the picker shows the tenant the
 * access opened with its end, and after a tenant route answered `404 tenant_unknown`, so the
 * page moves off a tenant it no longer has a role in (through applyTenant()).
 */
async function refreshIdentity() {
  const who = await api(whoamiPath(), { platform: true, quiet: [401, 404] });
  setIdentity(who);
  setUpTenants();
  showWho();
}

// A tenant route answered `404 tenant_unknown`: read `whoami` again, once at a time.
let goneCheck = null;
setTenantGoneHandler((gone) => {
  if (goneCheck !== null) return;
  goneCheck = (async () => {
    try {
      await refreshIdentity();
      if (gone !== null && selectedTenant() !== gone) {
        showNotice(`You no longer have a role in ${gone}${selectedTenant() ? `; showing ${selectedTenant()}` : ''}.`);
      }
    } catch (e) {
      // A tenant operator's own tenant is gone: nothing is left to show.
      if (e.status === 404 && tenantLogin() !== null) lock('Your tenant is no longer served here. Log in again.');
    } finally {
      goneCheck = null;
    }
  })();
});

function enterConsole(after = null, tenant = null) {
  nav.hidden = false;
  lockBtn.hidden = false;
  lockBtn.textContent = inSession() ? 'Sign out' : 'Lock';
  setUpTenants(tenant, false);
  showWho();
  clearStatus();
  resetIdle();
  if (!location.hash || location.hash === '#' || location.hash === '#/') {
    location.hash = tenancyOn() && selectedTenant() === null && platformRole() !== null ? '#/platform' : '#/audit';
  } else {
    route().then(() => { if (after) after(); });
  }
}

// ---- router -------------------------------------------------------------------------------

/** Split the hash into decoded path segments and query parameters. */
function parseHash() {
  const raw = location.hash.replace(/^#\/?/, '');
  const [path, query = ''] = raw.split('?');
  const segments = path.split('/').filter(Boolean).map((s) => {
    try { return decodeURIComponent(s); } catch { return s; }
  });
  return { segments, params: new URLSearchParams(query) };
}

const ROUTES = {
  audit: (m, s, p) => auditView(m, p),
  entry: (m, s) => entryView(m, { seq: s[1] }),
  record: (m, s) => entryView(m, { id: s[1] }),
  lease: (m, s) => leaseView(m, s[1]),
  policy: (m) => policyView(m),
  reload: (m) => reloadView(m),
  verify: (m) => verifyView(m),
  approvals: (m, s, p) => approvalsView(m, p),
  approval: (m, s) => approvalView(m, s[1]),
  platform: (m) => platformView(m, refreshIdentity, setAccessBusy),
};

const NAV_FOR = { audit: 'audit', entry: 'audit', record: 'audit', lease: 'audit', policy: 'policy', reload: 'reload', verify: 'verify', approvals: 'approvals', approval: 'approvals', platform: 'platform' };

async function route() {
  if (!hasToken()) return;
  stopView();
  // A message belongs to the page it was shown on.
  clearStatus();
  const gen = ++generation;
  const { segments, params } = parseHash();
  const name = segments[0] || 'audit';
  const view = ROUTES[name];
  for (const a of nav.querySelectorAll('a')) {
    if (a.dataset.page === NAV_FOR[name]) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  const list = name !== 'audit' && name !== 'policy' && name !== 'reload' && name !== 'verify' && name !== 'approvals' && name !== 'platform';
  if (!view || (list && !segments[1]) || (name === 'platform' && (!tenancyOn() || platformRole() === null))) {
    replace(main, h('section', { class: 'panel' }, h('h1', null, 'Not found'),
      h('p', null, 'There is no such page. '), h('a', { href: '#/audit' }, 'Go to the audit log')));
    return;
  }
  if (tenancyOn() && name !== 'platform' && selectedTenant() === null) {
    replace(main, h('section', { class: 'panel' }, h('h1', null, 'No tenant'),
      h('p', null, 'You have no role in any tenant. '),
      platformRole() !== null ? h('a', { href: '#/platform' }, 'Go to the platform page') : null));
    return;
  }
  // A view gets its own container, so a stale view finishing late writes into a detached node.
  const container = h('div', { class: 'stack' });
  replace(main, container);
  try {
    const result = await view(container, segments, params);
    if (gen !== generation) {
      if (typeof result === 'function') result();
      return;
    }
    if (typeof result === 'function') cleanup = result;
  } catch (e) {
    if (gen !== generation || e.status === 401) return;
    // api() has already shown API errors in the status line.
    if (!e.status) showError(`Could not show this page: ${e.message}`);
  }
}

window.addEventListener('hashchange', route);
if (SIGN_IN !== null) {
  // A session may already be there (the provider just sent the browser back, or a reload).
  // Back from a step-up (`?step_up=done`): the kept action is retried once, on its page.
  const kept = takeStepUpAction();
  const back = new URLSearchParams(location.search).get('step_up') === 'done';
  if (back) history.replaceState(null, '', location.pathname + (kept ? kept.hash : location.hash));
  trySession().then(async (ok) => {
    if (!ok) {
      showLogin();
      return;
    }
    const after = back && kept ? await retryStepUp(kept) : null;
    if (hasToken()) enterConsole(after, back && kept ? kept.tenant : null);
  });
} else {
  showLogin();
}
