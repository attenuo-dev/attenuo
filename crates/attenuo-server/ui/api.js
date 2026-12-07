// The one fetch wrapper the console uses, and the credential it carries.
//
// Two modes. Token mode (always, without console sign-in): the admin token lives in a
// module-scoped variable and nowhere else: not in localStorage, sessionStorage, a cookie or the
// URL. Reloading the page, pressing Lock or 15 minutes without user input forget it. Cookie
// mode (console sign-in, `[admin_ui.oidc]`): the browser holds the session in an HttpOnly
// cookie that no script can read, and this module holds only the session's CSRF token, in a
// module-scoped variable as well, learnt from `GET /admin/whoami`. Every request is
// same-origin (the console listener serves both the page and the API), so the browser never
// sends either anywhere else.
//
// Step-up (cookie mode only): an action the server keeps for a recent sign-in answers
// 401 `step_up_required`. api() then asks `POST /admin/ui/step-up` for the provider's URL,
// keeps the action (method, path and JSON body, never a credential) in sessionStorage for the
// round trip, and sends the browser to the provider. Back on the page with `?step_up=done`,
// app.js takes the action out of sessionStorage and sends it once more, once; a second
// `step_up_required` is shown, not followed.
'use strict';

import { h, replace } from './dom.js';

let token = null;
// Cookie mode: the session's CSRF token, sent in X-Attenuo-CSRF. Never stored anywhere else.
let csrf = null;
// `GET /admin/whoami` of the token: {name, role, expires_at}. The server enforces roles (ADR-0016); the
// console only uses this to name the operator and to disable buttons the role cannot use.
let identity = null;
let onUnauthorized = () => {};

/** Where the browser starts a sign-in, and where a session ends. */
export const LOGIN_PATH = '/admin/ui/login';
const LOGOUT_PATH = '/admin/ui/logout';
/** Where the page starts a step-up (the server's `step_up.start`, which the page never takes from an answer). */
const STEP_UP_PATH = '/admin/ui/step-up';
/** The sessionStorage key of the action a step-up will retry. */
const STEP_UP_KEY = 'attenuo-console-step-up';
/** How long a kept action stays retryable: a sign-in must complete within 10 minutes. */
const STEP_UP_TTL_MS = 10 * 60 * 1000;

/**
 * Console sign-in, from the `<meta name="attenuo-console-sign-in">` the server puts in the
 * page when `[admin_ui.oidc]` is on: null without it (token mode only, as always), else
 * `{tokenLogin: bool}`, whether the token form is offered as break-glass.
 */
export const SIGN_IN = (() => {
  const meta = document.querySelector('meta[name="attenuo-console-sign-in"]');
  if (!meta) return null;
  const v = meta.getAttribute('content');
  if (v === 'token-login-allowed') return { tokenLogin: true };
  // Any other value: sign-in on, no token form.
  return { tokenLogin: false };
})();

const ROLE_RANK = { viewer: 0, operator: 1, admin: 2 };

/** Install the callback that shows the login screen after a 401. */
export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

export function setToken(t) {
  token = t;
  csrf = null;
}

/** Cookie mode: keep the session's CSRF token (from `GET /admin/whoami`), in memory only. */
export function setSession(csrfToken) {
  token = null;
  csrf = csrfToken;
}

/** Whether the page holds a credential: an admin token, or a session's CSRF token. */
export function hasToken() {
  return token !== null || csrf !== null;
}

/** Whether the page is signed in with a console session (cookie mode). */
export function inSession() {
  return csrf !== null;
}

/** Forget the token or the CSRF token, and who they were. The session cookie stays until
 * signOut() or the server ends it. */
export function forgetToken() {
  token = null;
  csrf = null;
  identity = null;
}

export function setIdentity(who) {
  identity = who && typeof who.name === 'string' && typeof who.role === 'string' ? who : null;
  if (identity && (identity.console === null || typeof identity.console !== 'object')) identity.console = null;
}

export function getIdentity() {
  return identity;
}

/**
 * Whether this console listener mounts the write routes (`[admin_ui] allow_write`), from the
 * `console` member its `GET /admin/whoami` adds: true, false, or null when the server did not
 * say (an older server), in which case a write is tried and a 404 says writes are off.
 */
export function writesAllowed() {
  const v = identity && identity.console ? identity.console.allow_write : undefined;
  return typeof v === 'boolean' ? v : null;
}

/** `[audit.retention] prune` of the server (`off`, `manual` or `auto`), or null when unknown. */
export function auditPruneMode() {
  const v = identity && identity.console ? identity.console.audit_prune : undefined;
  return typeof v === 'string' ? v : null;
}

/** The text shown in place of a write action on a listener without `allow_write`. */
export const WRITES_OFF = 'Writes are disabled on this listener ([admin_ui] allow_write is off), so the console does not offer this action. Use the attenuo CLI against the admin API instead.';

/** Whether the logged-in operator's role reaches `min` (`viewer`, `operator` or `admin`). */
export function roleAllows(min) {
  if (identity === null) return true;
  return (ROLE_RANK[identity.role] ?? -1) >= ROLE_RANK[min];
}

/**
 * Disable `btn` for good when the operator's role is below `min`, and say why in its title.
 * Returns `btn`, so it wraps an h('button', ...) call. A disabled button only saves a 403:
 * the server checks the role on every request.
 */
export function needsRole(btn, min) {
  if (btn && !roleAllows(min)) {
    btn.disabled = true;
    btn.dataset.role = min;
    btn.title = `Needs the ${min} role; you are ${identity.role}.`;
  }
  return btn;
}

/**
 * An error answer from the admin API: status, the API's stable `code` (its `error` for a server
 * that sends no `code`), its human-readable message, and the answer's JSON object (`body`, or
 * null), for the codes that carry more members (a 410 `audit_pruned` names the boundary).
 */
export class ApiError extends Error {
  constructor(status, code, message, body = null) {
    super(message);
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

function headers(extra = {}) {
  const hdrs = { Accept: 'application/json', ...extra };
  if (token !== null) hdrs.Authorization = `Bearer ${token}`;
  else if (csrf !== null) hdrs['X-Attenuo-CSRF'] = csrf;
  return hdrs;
}

// The session cookie goes only with requests of cookie mode: with console sign-in on and no
// token. A token request never carries the cookie, and without sign-in no request does.
function credentials() {
  return SIGN_IN !== null && token === null ? 'same-origin' : 'omit';
}

/**
 * The text shown when the server refuses the credential (any 401). In cookie mode it is one
 * text whatever the code: the first refusal (`console_session_invalid`) also clears the
 * cookie, so requests in flight at the same time are refused without one, and the text the
 * operator reads must not depend on which answer came last.
 */
function refusedText() {
  return SIGN_IN !== null && token === null
    ? 'Your console session has ended. Sign in again.'
    : 'The server refused the admin token. Log in again.';
}

async function errorFrom(resp) {
  let code = `http_${resp.status}`;
  let message = resp.statusText || `HTTP ${resp.status}`;
  let obj = null;
  try {
    const body = await resp.json();
    if (body && typeof body === 'object') {
      obj = body;
      // `code` is the stable machine code; `detail` is text for people. `error_description`
      // is a deprecated copy of the code, read only from a server that sends neither.
      code = body.code || body.error_description || body.error || code;
      message = body.detail || body.message || body.error_description || message;
    }
  } catch {
    // Not JSON: keep the status text.
  }
  return new ApiError(resp.status, code, message, obj);
}

/**
 * api(path, {method, body, quiet}): call the admin API and return the parsed JSON.
 *
 * - Adds the bearer (token mode) or the session's CSRF token in `X-Attenuo-CSRF` and no
 *   bearer (cookie mode), `Accept: application/json`, and `Content-Type: application/json` on
 *   POST (the console listener refuses a POST without it, which is what stops cross-site
 *   forms).
 * - 401: forgets the token or the CSRF token, shows the login screen, throws.
 * - Any other error: shown in the status line unless its status is in `quiet`, then thrown as
 *   an ApiError so the caller can render it in place too.
 */
export async function api(path, opts = {}) {
  const method = opts.method || 'GET';
  const init = { method, headers: headers(), cache: 'no-store', credentials: credentials() };
  if (method === 'POST') {
    init.headers = headers({ 'Content-Type': 'application/json' });
    init.body = JSON.stringify(opts.body ?? {});
  }
  let resp;
  try {
    resp = await fetch(path, init);
  } catch (e) {
    const err = new ApiError(0, 'network', `Could not reach the server: ${e.message}`);
    showError(err.message);
    throw err;
  }
  if (resp.status === 401 && !opts.loginCheck && csrf !== null && token === null) {
    // A step-up action with a sign-in that is not recent enough: not a logout.
    const err = await errorFrom(resp.clone());
    if (err.code === 'step_up_required') {
      if (opts.stepUp !== false) await beginStepUp({ method, path, body: opts.body ?? {} });
      if (!(opts.quiet || []).includes(401)) showError(`${path}: ${err.message} (${err.status} ${err.code})`);
      throw err;
    }
  }
  if (resp.status === 401 && !opts.loginCheck) {
    const text = refusedText();
    forgetToken();
    onUnauthorized(text);
    throw new ApiError(401, 'unauthorized', 'admin token refused');
  }
  if (!resp.ok) {
    const err = await errorFrom(resp);
    if (!(opts.quiet || []).includes(resp.status)) showError(`${path}: ${err.message} (${err.status} ${err.code})`);
    throw err;
  }
  return resp.json();
}

/**
 * Cookie mode: start a step-up for `action` ({method, path, body}): `POST /admin/ui/step-up`
 * with the CSRF rules answers the provider's URL; the action is kept in sessionStorage and the
 * browser goes to the provider, which sends it back to `/admin/ui/?step_up=done`. Does not
 * return when it navigates; returns after showing an error when the step-up cannot start.
 */
async function beginStepUp(action) {
  let url = null;
  try {
    const resp = await fetch(STEP_UP_PATH, {
      method: 'POST', headers: headers({ 'Content-Type': 'application/json' }), body: '{}',
      cache: 'no-store', credentials: 'same-origin',
    });
    if (resp.ok) {
      const body = await resp.json();
      url = body && typeof body.authorization_url === 'string' ? body.authorization_url : null;
    }
  } catch {
    url = null;
  }
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') url = null;
  } catch {
    url = null;
  }
  if (url === null) {
    showError('This action needs a recent sign-in, and the step-up could not be started. Sign out and sign in again.');
    return;
  }
  try {
    sessionStorage.setItem(STEP_UP_KEY, JSON.stringify({
      method: action.method, path: action.path, body: action.body, hash: location.hash, at: Date.now(),
    }));
  } catch {
    // No storage: the step-up still happens, the action is not retried.
  }
  showNotice('This action needs a recent sign-in. Sending you to the identity provider…');
  location.assign(url);
  await new Promise(() => {});
}

/**
 * The action a step-up kept, taken out of sessionStorage (it is removed whatever is found):
 * `{method, path, body, hash}`, or null when there is none, it is older than 10 minutes, or it
 * is not a POST to an admin route.
 */
export function takeStepUpAction() {
  let raw = null;
  try {
    raw = sessionStorage.getItem(STEP_UP_KEY);
    sessionStorage.removeItem(STEP_UP_KEY);
  } catch {
    return null;
  }
  let a;
  try {
    a = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!a || typeof a !== 'object' || a.method !== 'POST' || typeof a.path !== 'string'
    || !a.path.startsWith('/admin/') || a.path.startsWith('/admin/ui/')
    || typeof a.at !== 'number' || Date.now() - a.at > STEP_UP_TTL_MS || Date.now() < a.at) return null;
  const hash = typeof a.hash === 'string' && a.hash.startsWith('#/') ? a.hash : '#/audit';
  return { method: 'POST', path: a.path, body: a.body ?? {}, hash };
}

/**
 * Fetch `path` with the bearer and save the body as a file. A plain link cannot carry the
 * Authorization header, so the console downloads into a Blob and clicks a temporary
 * blob: link with a `download` name.
 */
export async function download(path, filename) {
  const resp = await fetch(path, { headers: headers({ Accept: 'application/x-ndjson' }), cache: 'no-store', credentials: credentials() });
  if (resp.status === 401) {
    const text = refusedText();
    forgetToken();
    onUnauthorized(text);
    return;
  }
  if (!resp.ok) {
    const err = await errorFrom(resp);
    showError(`${path}: ${err.message} (${err.status})`);
    throw err;
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.setAttribute('href', url);
  a.setAttribute('download', filename);
  document.body.append(a);
  a.click();
  a.remove();
  // Give the browser a moment to start the download before the URL is released.
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/**
 * Cookie mode: end the console session with `POST /admin/ui/logout` (the browser adds
 * `Origin`; the CSRF header and the JSON type are the server's rules for it), then forget the
 * CSRF token whatever the answer. Returns the provider's `end_session_url` to follow, or null
 * when it has none, when the answer is not an `http(s)` URL, or when the request failed.
 */
export async function signOut() {
  const hdrs = headers({ 'Content-Type': 'application/json' });
  let url = null;
  try {
    const resp = await fetch(LOGOUT_PATH, {
      method: 'POST', headers: hdrs, body: '{}', cache: 'no-store', credentials: 'same-origin',
    });
    if (resp.ok) {
      const body = await resp.json();
      url = body && typeof body.end_session_url === 'string' ? body.end_session_url : null;
    }
  } catch {
    // The server is gone or refused: the page forgets the session anyway.
  }
  forgetToken();
  if (url !== null) {
    try {
      const u = new URL(url);
      if (u.protocol !== 'https:' && u.protocol !== 'http:') url = null;
    } catch {
      url = null;
    }
  }
  return url;
}

// ---- audit retention -----------------------------------------------------------------

/** The tool of a prune's own audit record. */
export const PRUNE_TOOL = 'admin.audit.prune';

/**
 * The newest prune of a log whose first retained seq is `first`: `{pruned_through, prune_seq,
 * first}`, or null when it cannot be read. One request: the entry at `first - 1` is at the
 * newest prune's boundary, so the server answers it with 410 `audit_pruned` and those members.
 * Quiet: a failure puts nothing in the status line (a 401 still logs out, and is thrown).
 */
export async function newestPrune(first) {
  if (!Number.isInteger(first) || first <= 1) return null;
  try {
    await api(`/admin/audit/entries/${first - 1}`, { quiet: [400, 404, 410, 429, 500, 502, 503, 504] });
  } catch (e) {
    if (e.status === 401) throw e;
    const b = e.body;
    if (e.status === 410 && e.code === 'audit_pruned' && b && Number.isInteger(b.prune_seq) && Number.isInteger(b.pruned_through)) {
      return { pruned_through: b.pruned_through, prune_seq: b.prune_seq, first: Number.isInteger(b.first) ? b.first : first };
    }
  }
  return null;
}

/** Build a query string from an object, skipping empty values. */
export function qs(params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : '';
}

// ---- status line ------------------------------------------------------------------------

function statusEl() {
  return document.getElementById('status');
}

function show(text, ok) {
  const msg = h('div', { class: `status-msg${ok ? ' ok' : ''}` },
    h('span', null, text),
    h('button', { type: 'button', class: 'linkish', on: { click: clearStatus } }, 'Dismiss'));
  replace(statusEl(), msg);
}

export function showError(text) {
  show(text, false);
}

export function showNotice(text) {
  show(text, true);
}

export function clearStatus() {
  replace(statusEl());
}
