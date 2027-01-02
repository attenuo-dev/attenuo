// Browser test of the connect pages (`[connect]`, ADR-0046 section 8). Run it with
// scripts/console-smoke.sh, which starts crates/attenuo-server/examples/connect_pages.rs: a
// server that accepts `[connect]` for this test, the identity provider of its users, and a tool.
//
// A user signs in, sees their name as text, signs in as someone else and signs out with the form
// of the page. What it is about is what a browser does with the headers of the pages: the style
// sheet loads, the forms and the redirects are allowed, the cookies are kept, and `Origin` and
// `Sec-Fetch-Site` come as the server wants them. A form on a page of another origin ends
// nothing. A user who is signed in sees the tools, and connects one: from the link of an agent over
// the page on which the user agrees and the page of the tool, which is another site, and back. The
// button of the list ends the connection, and the tool is asked to end the login.
'use strict';

const http = require('node:http');
const test = require('node:test');
const assert = require('node:assert/strict');
const { chromium } = require('playwright');

function need(k) {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is not set; run the smoke test with scripts/console-smoke.sh`);
  return v;
}

const AT = need('CONSOLE_SMOKE_CONNECT');
const NAME = need('CONSOLE_SMOKE_CONNECT_NAME');
const IDP = need('CONSOLE_SMOKE_CONNECT_IDP');
const SESSION = '__Host-attenuo-connect.default';

test('the connect pages in a browser', async (t) => {
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const context = await browser.newContext();
  const page = await context.newPage();
  const problems = [];
  const posts = [];
  page.on('console', (msg) => {
    if (['error', 'warning'].includes(msg.type())) problems.push(msg.text());
  });
  page.on('pageerror', (err) => problems.push(err.message));
  page.on('dialog', (dialog) => { problems.push('a dialog'); dialog.dismiss(); });
  page.on('request', (req) => { if (req.method() === 'POST') posts.push(req); });

  const session = async () => (await context.cookies(AT)).find((k) => k.name === SESSION);
  const signedIn = (key) => page.getByText(`(${key})`).waitFor();
  const signInLink = page.getByRole('link', { name: 'Sign in with company' });

  await t.test('a user signs in', async () => {
    await page.goto(`${AT}/connect`);
    // The style sheet is there.
    const width = await page.evaluate(() => getComputedStyle(document.querySelector('main')).maxWidth);
    assert.notEqual(width, 'none');
    await signInLink.click();
    await signedIn('ada-0001');
    assert.equal(page.url(), `${AT}/connect`);
    const cookie = await session();
    assert.ok(cookie.httpOnly && cookie.secure);
    assert.equal(cookie.sameSite, 'Lax');
    assert.equal(cookie.expires, -1);
    assert.equal((await context.cookies(AT)).length, 1, 'the cookie of the sign-in is gone');
  });

  await t.test('a name is text', async () => {
    assert.equal(await page.locator('strong').innerText(), NAME);
    assert.equal(await page.locator('script, img').count(), 0);
  });

  await t.test('the user sees the tools', async () => {
    const row = page.locator('tbody tr');
    assert.deepEqual(await row.locator('td').allInnerTexts(), ['tracker', 'github', 'not connected', '', '']);
    assert.equal(await page.locator('.note').count(), 0);
  });

  await t.test('someone else signs in', async () => {
    const before = await session();
    await page.getByRole('link', { name: 'Sign in as someone else' }).click();
    await signedIn('grace-0002');
    assert.notEqual((await session()).value, before.value);
  });

  const cell = (n) => page.locator('tbody tr td').nth(n);
  const state = cell(2);

  await t.test('the link of an agent connects the tool', async () => {
    await page.goto(`${IDP}/link?user=grace-0002`);
    await signedIn('grace-0002');
    assert.ok(page.url().startsWith(`${AT}/connect/to/tracker?e=`));
    const text = await page.locator('main').innerText();
    for (const shown of [NAME, 'tracker', new URL(IDP).host, 'github']) {
      assert.ok(text.includes(shown), `${shown}: ${text}`);
    }
    posts.length = 0;
    await page.getByRole('button', { name: 'Connect' }).click();
    const onward = page.getByRole('link', { name: 'Go on to tracker' });
    await onward.waitFor();
    assert.equal(posts.length, 1);
    assert.equal((await posts[0].allHeaders()).origin, AT);
    assert.equal((await context.cookies(AT)).length, 2, 'the flow has a cookie');
    const [asked] = await Promise.all([
      page.waitForRequest((req) => req.url().startsWith(`${IDP}/tool/authorize`)),
      onward.click(),
    ]);
    assert.equal((await asked.allHeaders()).referer, undefined);
    await page.getByRole('link', { name: 'Allow' }).click();
    await signedIn('grace-0002');
    assert.equal(page.url(), `${AT}/connect`, 'no code is in the address bar');
    assert.equal(await state.innerText(), 'connected');
    assert.equal((await context.cookies(AT)).length, 1, 'the cookie of the flow is gone');
    assert.equal(await cell(3).innerText(), 'not named by the tool');
  });

  await t.test('the link of another user begins nothing', async () => {
    const other = await context.newPage();
    try {
      const answer = await other.goto(`${IDP}/link?user=ada-0001`);
      assert.equal(answer.status(), 403);
      await other.getByText('made for someone else').first().waitFor();
      assert.equal(await other.getByRole('button', { name: 'Connect' }).count(), 0);
    } finally {
      await other.close();
    }
  });

  await t.test('a user who is not signed in comes back to the link', async () => {
    const fresh = await browser.newContext();
    try {
      const own = await fresh.newPage();
      await own.goto(`${IDP}/link?user=ada-0001`);
      const link = own.url();
      await own.getByRole('link', { name: 'Sign in with company' }).click();
      await own.getByRole('button', { name: 'Connect' }).waitFor();
      assert.equal(own.url(), link);
    } finally {
      await fresh.close();
    }
  });

  await t.test('a form of another origin ends nothing', async () => {
    const evil = http.createServer((req, res) => {
      res.setHeader('content-type', 'text/html');
      res.end(`<form method="post" action="${AT}/connect/sign-out"><button>go</button></form>`);
    });
    await new Promise((resolve) => evil.listen(0, 'localhost', resolve));
    const other = await context.newPage();
    try {
      await other.goto(`http://localhost:${evil.address().port}/`);
      const [answer] = await Promise.all([
        other.waitForResponse(`${AT}/connect/sign-out`),
        other.getByRole('button').click(),
      ]);
      assert.equal(answer.status(), 403);
    } finally {
      await other.close();
      evil.close();
    }
    await page.reload();
    await signedIn('grace-0002');
  });

  const ended = async () => (await (await context.request.get(`${IDP}/tool/ended`)).json());

  await t.test('the user disconnects the tool', async () => {
    assert.equal(await ended(), 0);
    posts.length = 0;
    await page.getByRole('button', { name: 'Disconnect tracker' }).click();
    await page.getByRole('heading', { name: 'The tool is not connected' }).waitFor();
    assert.equal(page.url(), `${AT}/connect/disconnect/tracker`);
    assert.equal(posts.length, 1);
    assert.equal((await posts[0].allHeaders()).origin, AT);
    const text = await page.locator('main').innerText();
    assert.ok(text.includes(new URL(IDP).host), text);
    assert.equal(await page.locator('script, img').count(), 0);
    // The tool is asked after the answer.
    for (let i = 0; i < 100 && (await ended()) === 0; i += 1) await page.waitForTimeout(100);
    assert.equal(await ended(), 1);
    await page.goto(`${AT}/connect`);
    assert.equal(await state.innerText(), 'not connected');
    assert.equal(await page.getByRole('button', { name: 'Disconnect tracker' }).count(), 0);
  });

  await t.test('the user signs out', async () => {
    posts.length = 0;
    await page.getByRole('button', { name: 'Sign out' }).click();
    await signInLink.waitFor();
    assert.equal(posts.length, 1);
    const headers = await posts[0].allHeaders();
    assert.equal(headers.origin, AT);
    assert.equal(headers['sec-fetch-site'], 'same-origin');
    assert.equal(await session(), undefined);
  });

  assert.deepEqual(problems, []);
});
