// Platform page (#/platform), with tenancy on, for a caller with a role on the platform: the
// tenants as the server loaded them (`GET /admin/tenants`, role admin), and a platform admin's
// access to one tenant (`POST /admin/tenants/{tenant}/access` with a reason): it is recorded in
// the tenant's own audit log and in the platform's, gives the tenant's admin role for one hour,
// and, for a console session, needs a recent sign-in (a step-up). The accesses held now, with
// their end, come from `whoami`, and the tenant picker lists those tenants until then.
//
// The platform's own records (`/admin/platform/audit*`, the platform's viewer role): the newest
// records, filtered by a group of tools, a verify of the whole platform chain on request, and
// the newest checkpoint. Without the platform's viewer role the page asks for none of them.
// An access record shows its tenant, reason and end. Nothing here asks the platform's
// checkpoint route, which signs a checkpoint when the head has none: only the stored ones are
// read.
//
// Every value from the server (a tenant's name, its display name, a reason, a record's
// fields, a refusal's text) is shown as text only.
'use strict';

import {
  h, append, replace, mono, short, kv, table, time, empty, loading, pill, decisionPill,
  isPlatformAccess, accessDetails, holdsRecord, sealedValue, sealedTool, notHeldNote,
} from './dom.js';
import {
  api, qs, writesAllowed, platformRole, platformRoleAllows, tenantsOf, tenantNameOk, showNotice,
  WRITES_OFF, DEFAULT_TENANT,
} from './api.js';

/** The longest reason the server takes, in characters. */
const MAX_REASON = 500;

/** The newest platform records shown. */
const PAGE = 50;

/**
 * The filter of the platform records: each group of the platform's tools (the tenancy design,
 * section 3.8). A group of several tools is read once per tool and merged.
 */
export const TOOL_GROUPS = [
  ['tenants', 'Tenants and guard reloads', ['admin.tenants.reload', 'admin.guard.reload']],
  ['access', 'Accesses to a tenant', ['platform.access']],
  ['takeover', 'Takeovers', ['cluster.promote']],
  ['restored', 'Restored backups', ['admin.store.restored']],
  ['reloads', 'Operators and TLS reloads', ['admin.operators.reload', 'admin.tls.reload']],
  ['console', 'Console sign-ins', ['admin.console.login', 'admin.console.logout', 'admin.console.step_up', 'admin.console.sessions.revoke', 'console.sessions.reset']],
  ['accounts', 'Console accounts', ['admin.console.accounts.create', 'admin.console.accounts.activate', 'admin.console.accounts.deactivate', 'admin.console.accounts.delete']],
  ['groups', 'Console groups', ['admin.console.groups.create', 'admin.console.groups.change', 'admin.console.groups.delete']],
  ['keys', 'Platform key reloads', ['admin.platform.keys.reload']],
];

/** The answers a platform read may give that the panel shows in place (not in the status line). */
const QUIET = [400, 403, 404, 409, 500, 503];

/** A refusal or failure of the server, as text: its code and its message. */
function failed(what, e) {
  return h('p', { class: 'callout bad', role: 'alert' }, what, ' ', mono(String(e.code)), ` ${e.message}`);
}

export async function platformView(root, refreshIdentity, setBusy = () => {}) {
  let held = accessHeld();
  append(root, [
    h('div', { class: 'page-head' }, h('h1', null, 'Platform'),
      h('span', { class: 'sub' }, `Your role on the platform: ${platformRole() ?? 'none'}.`)),
    held,
  ]);
  // After an access: whoami again, then the accesses held drawn from it.
  const afterAccess = async () => {
    await refreshIdentity();
    const next = accessHeld();
    held.replaceWith(next);
    held = next;
  };
  const listBox = h('div', { class: 'stack' }, loading());
  const accessBox = h('div', { class: 'stack' });
  append(root, [
    h('section', { class: 'panel', id: 'platform-tenants', 'aria-labelledby': 'platform-tenants-title' },
      h('header', null, h('h2', { id: 'platform-tenants-title' }, 'Tenants')), listBox),
    h('section', { class: 'panel', id: 'platform-access', 'aria-labelledby': 'platform-access-title' },
      h('header', null, h('h2', { id: 'platform-access-title' }, 'Access to a tenant')), accessBox),
    platformRecords(),
  ]);
  if (platformRole() !== 'admin') {
    replace(listBox, h('p', { class: 'muted' }, 'Listing the tenants needs the platform’s admin role.'));
    replace(accessBox, h('p', { class: 'muted' }, 'An access needs the platform’s admin role.'));
    return;
  }
  let list;
  try {
    list = await api('/admin/tenants', { platform: true, quiet: [404] });
  } catch (e) {
    if (e.status === 401) return;
    replace(listBox, h('p', { class: 'callout bad' }, 'The tenants could not be read: ', mono(e.code), ` ${e.message}`));
    return;
  }
  const tenants = Array.isArray(list.tenants) ? list.tenants.filter((t) => t && tenantNameOk(t.name)) : [];
  replace(listBox, tenants.length
    ? table(['Name', 'Display name', 'State', 'Loaded at', 'Console roles', 'Last error'], tenants.map((t) => h('tr', null,
      h('td', null, mono(t.name)),
      h('td', null, typeof t.display_name === 'string' ? t.display_name : h('span', { class: 'muted' }, 'none')),
      h('td', null, t.enabled ? pill('enabled', 'active') : t.loaded ? pill('disabled', 'expired') : pill('not loaded', 'revoked')),
      h('td', null, time(typeof t.loaded_at === 'string' ? t.loaded_at : null)),
      // Why the tenant's [[console_roles]] give no role (a claim the platform does not list).
      h('td', { class: 'wrap' }, typeof t.console_roles_refused === 'string'
        ? h('span', { class: 'console-roles-refused' }, t.console_roles_refused)
        : h('span', { class: 'muted' }, 'in force')),
      h('td', { class: 'wrap' }, typeof t.last_error === 'string' ? t.last_error : h('span', { class: 'muted' }, 'none')))))
    : empty('No tenant other than the default.'));
  replace(accessBox, accessForm([DEFAULT_TENANT, ...tenants.filter((t) => t.enabled).map((t) => t.name)], afterAccess, setBusy));
}

/** The accesses `whoami` says the caller holds now, each with its end. */
function accessHeld() {
  const held = tenantsOf().filter((t) => t.accessUntil !== null);
  return h('section', { class: 'panel', id: 'platform-held' },
    h('header', null, h('h2', null, 'Your accesses')),
    held.length
      ? kv(held.map((t) => [t.tenant, h('span', null, 'admin until ', time(t.accessUntil))]))
      : h('p', { class: 'muted' }, 'None. An access opens one tenant for one hour; the tenant picker then lists it.'));
}

/** The form of an access: the tenant, the reason, and the outcome with its end. `setBusy`
 * makes the tenant picker inert while the access is being opened. */
function accessForm(names, afterAccess, setBusy) {
  if (writesAllowed() === false) return h('p', { class: 'callout', id: 'access-writes-off' }, WRITES_OFF);
  const select = h('select', { id: 'access-tenant', name: 'tenant' }, names.map((n) => h('option', { value: n }, n)));
  const reason = h('textarea', { id: 'access-reason', name: 'reason', rows: 2, maxlength: MAX_REASON, required: true });
  const out = h('div', { class: 'stack', id: 'access-result', 'aria-live': 'polite' });
  // The page shows this form to the platform's admin only (the role of the selected tenant
  // does not matter here).
  const go = h('button', { type: 'submit', class: 'primary', id: 'access-open' }, 'Open access for one hour');
  const form = h('form', {
    on: {
      submit: async (ev) => {
        ev.preventDefault();
        const name = select.value;
        if (!names.includes(name) || !tenantNameOk(name)) return;
        go.disabled = true;
        setBusy(true);
        replace(out);
        try {
          const r = await api(`/admin/tenants/${encodeURIComponent(name)}/access`, {
            method: 'POST', platform: true, body: { reason: reason.value }, quiet: [400, 403, 404, 409, 503],
          });
          reason.value = '';
          replace(out, h('p', { class: 'callout ok' }, 'Access to ', mono(String(r.tenant)), ' until ',
            time(typeof r.expires_at === 'string' ? r.expires_at : null), '. It is recorded in the tenant’s log (record ', mono(String(r.audit_id)), ').'));
          showNotice(`Access to ${name} opened for one hour.`);
          await afterAccess();
        } catch (e) {
          if (e.status === 401) return;
          replace(out, h('p', { class: 'callout bad', role: 'alert' }, 'No access was opened: ', mono(e.code), ` ${e.message}`));
        } finally {
          go.disabled = false;
          setBusy(false);
        }
      },
    },
  },
  h('p', null, 'An access gives you the tenant’s admin role for one hour. It is written to the tenant’s own audit log first, then to the platform’s; if either cannot be written, nothing is opened. A second access within the hour starts a new hour.'),
  h('div', { class: 'field' }, h('label', { for: 'access-tenant' }, 'Tenant'), select),
  h('div', { class: 'field' }, h('label', { for: 'access-reason' }, 'Reason (the tenant and the platform’s record readers see it)'), reason),
  h('div', { class: 'buttons' }, go));
  return h('div', { class: 'stack' }, form, out);
}

/**
 * The platform's records panel. Without the platform's viewer role it says so and sends
 * nothing; with it, it reads the newest records and the newest checkpoint, and verifies the
 * platform chain on request.
 */
export function platformRecords() {
  const panel = h('section', { class: 'panel', id: 'platform-records', 'aria-labelledby': 'platform-records-title' },
    h('header', null, h('h2', { id: 'platform-records-title' }, 'Platform records')));
  if (!platformRoleAllows('viewer')) {
    append(panel, [h('p', { class: 'muted', id: 'platform-records-role' }, 'Reading the platform’s records needs the platform’s viewer role.')]);
    return panel;
  }
  const listBox = h('div', { class: 'stack', id: 'platform-records-list', 'aria-live': 'polite' }, loading());
  const checkpointBox = h('div', { class: 'stack', id: 'platform-checkpoint' }, loading());
  const verifyOut = h('div', { class: 'stack', id: 'platform-verify', 'aria-live': 'polite' });
  const group = h('select', { id: 'platform-records-group', name: 'group' },
    h('option', { value: '' }, 'every tool'),
    TOOL_GROUPS.map(([key, label]) => h('option', { value: key }, label)));
  // Only the answer of the newest choice is drawn.
  let asked = 0;
  const load = (key) => {
    const mine = ++asked;
    loadRecords(listBox, key, () => mine === asked);
  };
  group.addEventListener('change', () => load(group.value));
  const verifyBtn = h('button', { type: 'button', class: 'primary', id: 'platform-verify-run' }, 'Verify the platform chain');
  verifyBtn.addEventListener('click', () => runVerify(verifyBtn, verifyOut));
  append(panel, [
    h('p', { class: 'small muted' }, 'The platform’s own records: tenants and guard reloads, accesses to a tenant, takeovers, operators and TLS reloads, console sign-ins and accounts, and the platform key’s reloads. Each access is also recorded in the log of the tenant it opens, with the same reason, so the tenant sees who entered, when, why and until when.'),
    h('div', { class: 'row' }, h('div', { class: 'field' }, h('label', { for: 'platform-records-group' }, 'Tools'), group)),
    listBox,
    h('h3', null, 'Verification'),
    h('div', { class: 'row' }, verifyBtn),
    verifyOut,
    h('p', { class: 'small muted' }, 'Walks every record of the platform chain and checks each stored checkpoint signature against the platform key this node holds.'),
    h('h3', null, 'Newest checkpoint'),
    checkpointBox,
  ]);
  load('');
  loadCheckpoint(checkpointBox);
  return panel;
}

/** The newest records of the group `key` (every tool for ''), newest first. */
async function readRecords(key) {
  const found = TOOL_GROUPS.find(([k]) => k === key);
  const tools = found ? found[2] : [null];
  const pages = await Promise.all(tools.map((tool) => api(
    `/admin/platform/audit${qs({ order: 'desc', limit: PAGE, tool: tool ?? undefined })}`,
    { platform: true, quiet: QUIET },
  )));
  const bySeq = new Map();
  for (const page of pages) {
    for (const e of Array.isArray(page && page.entries) ? page.entries : []) {
      if (e && Number.isInteger(e.seq) && e.record && typeof e.record === 'object') bySeq.set(e.seq, e);
    }
  }
  return [...bySeq.values()].sort((a, b) => b.seq - a.seq).slice(0, PAGE);
}

/** Text of a record's field: a string as it is, anything else as a muted 'none'. */
function field(v) {
  return typeof v === 'string' ? v : h('span', { class: 'muted' }, 'none');
}

async function loadRecords(box, key, current) {
  replace(box, loading());
  let entries;
  try {
    entries = await readRecords(key);
  } catch (e) {
    if (e.status === 401 || !current()) return;
    replace(box, failed('The platform’s records could not be read:', e));
    return;
  }
  if (!current()) return;
  if (!entries.length) {
    replace(box, empty(key ? 'No record of these tools among the newest.' : 'The platform chain holds no record yet.'));
    return;
  }
  replace(box, notHeldNote(entries), table(['Seq', 'Time', 'Decision', 'Tool', 'Who', 'Reason', 'Access'], entries.map((e) => {
    const r = e.record;
    const held = holdsRecord(e);
    const access = held && isPlatformAccess(r);
    return h('tr', { class: access ? 'platform-access' : null },
      h('td', { class: 'num' }, mono(String(e.seq))),
      h('td', null, time(typeof r.at === 'string' ? r.at : null)),
      h('td', null, decisionPill(typeof r.decision === 'string' ? r.decision : '')),
      h('td', { class: 'wrap' }, held ? mono(typeof r.tool === 'string' ? r.tool : '') : sealedTool(e), access ? [' ', pill('platform access', 'warn')] : null),
      h('td', { class: 'wrap' }, held ? field(r.originating_subject) : sealedValue(e)),
      h('td', null, mono(typeof r.reason === 'string' ? r.reason : '')),
      h('td', { class: 'wrap' }, access
        ? accessDetails(r.access) ?? h('span', { class: 'muted' }, 'kept as a digest only')
        : held ? h('span', { class: 'muted' }, 'none') : sealedValue(e)));
  })));
}

async function loadCheckpoint(box) {
  let page;
  try {
    page = await api('/admin/platform/audit/checkpoints?limit=1', { platform: true, quiet: QUIET });
  } catch (e) {
    if (e.status === 401) return;
    replace(box, failed('The platform’s checkpoints could not be read:', e));
    return;
  }
  const c = Array.isArray(page && page.checkpoints) ? page.checkpoints[0] : null;
  const delivery = h('p', { class: 'small muted', id: 'platform-checkpoint-delivery' },
    'Delivery: this server does not report yet whether the platform chain’s checkpoints reached the audit sink. Keep a copy off the host with ',
    mono('attenuo audit export --platform'), ' and check it with ', mono('attenuo audit verify --platform'), '.');
  if (!c || typeof c !== 'object') {
    replace(box, empty('No checkpoint of the platform chain is stored yet.'), delivery);
    return;
  }
  replace(box, kv([
    ['Seq', mono(String(c.seq))],
    ['Signed at', time(typeof c.at === 'string' ? c.at : null)],
    ['Key id', mono(typeof c.kid === 'string' ? c.kid : '')],
    ['Head hash', short(typeof c.head_hash === 'string' ? c.head_hash : '', 16)],
  ]), delivery);
}

/**
 * Verify the platform chain. Only an answer whose `ok` is `true` reads as verified; any other
 * answer is a failed verify, shown as failed. A refusal or a failure to run is shown as text.
 */
async function runVerify(btn, out) {
  btn.disabled = true;
  replace(out, loading());
  try {
    const r = await api('/admin/platform/audit/verify', { platform: true, quiet: QUIET });
    const report = r && typeof r === 'object' ? r : {};
    const verified = report.ok === true;
    const bad = Array.isArray(report.bad_checkpoints) ? report.bad_checkpoints : [];
    const badAnchors = Array.isArray(report.bad_anchors) ? report.bad_anchors : [];
    const num = (v) => (Number.isInteger(v) ? mono(String(v)) : h('span', { class: 'muted' }, 'none'));
    replace(out,
      h('div', { class: 'row' },
        verified ? pill('verified', 'ok', true) : pill('failed', 'bad', true),
        h('span', { class: 'small muted' }, `checked at ${new Date().toLocaleTimeString()}`)),
      verified ? null : h('p', { class: 'callout bad', id: 'platform-verify-failed' }, report.newer_records
        ? 'The platform chain did not verify. It holds records with members this server does not know: verify with a newer version of attenuo. See also the first bad seq and the bad checkpoints below.'
        : 'The platform chain did not verify: a record or a checkpoint does not match. See the first bad seq and the bad checkpoints below.'),
      kv([
        ['Entries', num(report.entries)],
        ['First bad seq', num(report.first_bad_seq)],
        ['Checkpoints', num(report.checkpoints)],
        ['Last signed seq', num(report.last_signed_seq)],
        ['Unsigned tail', num(report.unsigned_tail)],
      ]),
      bad.length
        ? table(['Checkpoint seq', 'Problem'], bad.map((b) => h('tr', null,
          h('td', { class: 'num' }, num(b && b.seq)), h('td', { class: 'wrap' }, field(b && b.reason)))), { short: true })
        : null,
      badAnchors.length
        ? table(['Anchor through seq', 'Problem'], badAnchors.map((b) => h('tr', null,
          h('td', { class: 'num' }, num(b && b.through_seq)), h('td', { class: 'wrap' }, field(b && b.reason)))), { short: true })
        : null);
  } catch (e) {
    if (e.status !== 401) replace(out, failed('The verification could not run:', e));
    else replace(out);
  } finally {
    btn.disabled = false;
  }
}
