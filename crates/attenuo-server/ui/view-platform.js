// Platform page (#/platform), with tenancy on, for a caller with a role on the platform: the
// tenants as the server loaded them (`GET /admin/tenants`, role admin), and a platform admin's
// access to one tenant (`POST /admin/tenants/{tenant}/access` with a reason): it is recorded in
// the tenant's own audit log and in the platform's, gives the tenant's admin role for one hour,
// and, for a console session, needs a recent sign-in (a step-up). The accesses held now, with
// their end, come from `whoami`, and the tenant picker lists those tenants until then.
//
// Every value from the server (a tenant's name, its display name, a refusal's text) is shown
// as text only.
'use strict';

import { h, append, replace, mono, kv, table, time, empty, loading, pill } from './dom.js';
import {
  api, writesAllowed, platformRole, tenantsOf, tenantNameOk, showNotice, WRITES_OFF,
  DEFAULT_TENANT,
} from './api.js';

/** The longest reason the server takes, in characters. */
const MAX_REASON = 500;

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
    h('section', { class: 'panel', id: 'platform-records' },
      h('header', null, h('h2', null, 'Platform records')),
      h('p', null, 'The platform’s own records (tenants reloads, accesses, the guard) are kept in the default tenant’s audit log until the platform has a log of its own. Each access is also recorded in the log of the tenant it opens, so the tenant sees who entered, when and until when.')),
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
  h('div', { class: 'field' }, h('label', { for: 'access-reason' }, 'Reason (kept in the record as a digest)'), reason),
  h('div', { class: 'buttons' }, go));
  return h('div', { class: 'stack' }, form, out);
}
