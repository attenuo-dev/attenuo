// Browser test of the connect pages (`[connect]`, ADR-0046 section 8). Run it with
// scripts/console-smoke.sh, which starts crates/attenuo-server/examples/connect_pages.rs: a
// server that accepts `[connect]` for this test, and the identity provider of its users.
//
// A user signs in, sees their name as text, signs in as someone else and signs out with the form
// of the page. What it is about is what a browser does with the headers of the pages: the style
// sheet loads, the forms and the redirects are allowed, the cookies are kept, and `Origin` and
// `Sec-Fetch-Site` come as the server wants them. A form on a page of another origin ends
// nothing. A user who is signed in sees the tools and that none is connected.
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
    assert.deepEqual(await row.locator('td').allInnerTexts(), ['tracker', 'github', 'not connected']);
    assert.equal(await page.locator('.note').count(), 0);
  });

  await t.test('someone else signs in', async () => {
    const before = await session();
    await page.getByRole('link', { name: 'Sign in as someone else' }).click();
    await signedIn('grace-0002');
    assert.notEqual((await session()).value, before.value);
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
