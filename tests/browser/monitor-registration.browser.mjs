import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {chromium} from 'playwright';

const EMAIL = 'member@studio.example';
const RECOVERY = 'リカバリーコード';

async function startFixture(mfa) {
  const args = ['-u','-m','tests.fixtures.google_sso_browser_server','--policy','domain','--stop-on-eof'];
  if (mfa) args.push('--mfa');
  const fixture = spawn(process.env.PYTHON || 'python', args, {stdio:['pipe','pipe','inherit']});
  const lines = createInterface({input:fixture.stdout});
  const exited = once(fixture, 'exit');
  const [line] = await Promise.race([
    once(lines, 'line', {signal:AbortSignal.timeout(30000)}),
    exited.then(([code]) => { throw Error('検収サーバーが起動前に終了しました（'+code+'）'); }),
  ]);
  const urls = JSON.parse(line);
  assert.equal(new URL(urls.monitor).hostname, '127.0.0.1');
  assert.equal(new URL(urls.provider).hostname, 'localhost');
  assert.equal(new URL(urls.monitor).protocol, 'https:');
  assert.equal(new URL(urls.provider).protocol, 'https:');
  assert.match(urls.spkiPin, /^[A-Za-z0-9+/]{43}=$/);
  return {fixture, lines, exited, urls};
}

async function stopFixture({fixture, lines, exited}) {
  lines.close();
  fixture.stdin.end();
  await exited;
}

function launch(channel, spkiPin) {
  return chromium.launch({channel,
    args:['--ignore-certificate-errors-spki-list=' + spkiPin]});
}

async function openPage(browser, {monitor, provider}, width, forced) {
  const page = await browser.newPage({
    viewport:{width, height:850}, reducedMotion:'reduce',
    colorScheme:forced ? 'dark' : 'light',
    forcedColors:forced ? 'active' : 'none',
  });
  const errors = [], unexpected = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', route => {
    const url = route.request().url();
    if (url.startsWith('data:image/')) return route.continue();
    const origin = new URL(url).origin;
    if (origin === monitor || origin === provider) return route.continue();
    if (!/^https?:$/.test(new URL(url).protocol)) return route.continue();
    unexpected.push(origin);
    return route.abort();
  });
  return {page, errors, unexpected};
}


async function register(page, { monitor, provider }) {
  await page.goto(monitor + '/auth/login?next=' + encodeURIComponent('/decision?view=blue'));

  await page.getByRole('link', { name: '新規登録' }).click();

  const email = page.locator('input#email');
  await email.waitFor({ state: 'visible' });
  assert.strictEqual(await page.locator('#code').count(), 0);
  await page.getByText('管理者が許可したドメインのメールアドレスを使ってください。').waitFor({ state: 'visible' });

  await page.keyboard.press('Tab');
  assert.ok(await email.evaluate(el => el.matches(':focus-visible')));
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));

  await email.click();
  await email.fill('');
  await page.getByRole('button', { name: 'Google で新規登録' }).click();
  assert.strictEqual(await email.evaluate(el => el.validity.valueMissing), true);
  assert.ok(page.url().startsWith(monitor + '/auth/register'));

  await email.fill('member@other.example');
  await page.getByRole('button', { name: 'Google で新規登録' }).click();

  await page.waitForURL(provider + '/**');
  await page.getByText('未許可の利用者').click();

  await page.getByRole('heading', { name: 'このアカウントでは利用できません' }).waitFor();
  await page.getByRole('link', { name: '別のメールアドレスで新規登録' }).click();

  await page.locator('input#email').waitFor({ state: 'visible' });
  await page.locator('input#email').fill('member@studio.example');
  await page.getByRole('button', { name: 'Google で新規登録' }).click();

  await page.waitForURL(provider + '/**');
  const url = new URL(page.url());
  assert.strictEqual(url.origin, provider);
  assert.strictEqual(url.searchParams.get('login_hint'), 'member@studio.example');
  await page.getByText('許可した利用者').click();

  await page.waitForURL(monitor + '/auth/mfa**');
  await page.getByRole('heading', { name: '認証アプリの登録' }).waitFor();

  const cookies = await page.context().cookies(monitor);
  assert.strictEqual(cookies.filter(c => c.name.startsWith('aym_session_')).length, 0);
  const health = await page.evaluate(async () => (await fetch('/api/health')).status);
  assert.strictEqual(health, 401);
}


async function enroll(page, monitor) {
  const assert = (await import('node:assert')).strict;
  const { createHmac } = await import('node:crypto');

  const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const decodeBase32 = (input) => {
    const clean = String(input).toUpperCase().replace(/=+$/, '').replace(/[\s-]/g, '');
    let bits = 0, value = 0;
    const bytes = [];
    for (const ch of clean) {
      const idx = B32.indexOf(ch);
      if (idx < 0) throw new Error('base32 decode failed');
      value = (value << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        bytes.push((value >>> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return Buffer.from(bytes);
  };

  const totpAt = (seed, counter) => {
    const key = decodeBase32(seed);
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(counter));
    const digest = createHmac('sha1', key).update(buf).digest();
    const offset = digest[digest.length - 1] & 0x0f;
    return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6, '0');
  };

  const nowCounter = () => Math.floor(Date.now() / 30000);

  const seed = (await page.locator('code.seed').textContent()).trim();
  assert.ok(seed.length > 0, 'enrollment seed unavailable');

  const qr = page.locator('.qr-block img');
  await qr.waitFor({ state: 'attached' });
  await page.waitForFunction(() => {
    const img = document.querySelector('.qr-block img');
    return !!img && img.complete && img.naturalWidth > 0;
  }, null, { polling: 200, timeout: 15000 });
  assert.ok(await page.evaluate(() => {
    const img = document.querySelector('.qr-block img');
    return !!img && img.naturalWidth > 0;
  }), 'QR image did not load');

  const c0 = nowCounter();
  const valid = new Set([totpAt(seed, c0 - 1), totpAt(seed, c0), totpAt(seed, c0 + 1)]);
  const bad = ['000000', '000001', '000002', '000003'].find((code) => !valid.has(code));
  assert.ok(bad !== undefined, 'no invalid candidate found');

  await page.fill('#code', bad);
  await page.click('button[type="submit"]');
  await page.waitForSelector('[role="alert"]', { state: 'visible' });
  const alertVisible = await page.locator('[role="alert"]').isVisible();
  assert.ok(alertVisible, 'error alert not visible after wrong code');
  assert.ok(await page.locator('#code').count() > 0, 'code input missing after rejection');
  assert.strictEqual(await page.locator('code.seed').count(), 0, 'code.seed not cleared after rejection');
  const rejectedStatus = await page.evaluate(async () => {
    const res = await fetch('/api/health');
    return res.status;
  });
  assert.strictEqual(rejectedStatus, 401, 'モニターは認証完了まで保護される');

  const good = totpAt(seed, nowCounter());
  await page.fill('#code', good);
  await page.click('button[type="submit"]');
  await page.locator('ol.code-list').waitFor({ timeout: 30000 });

  const codes = await page.evaluate(() => {
    const items = Array.from(document.querySelectorAll('ol.code-list li code'));
    return items.map((el) => (el.textContent || '').trim());
  });
  assert.ok(codes.length === 10, 'expected 10 recovery codes');
  assert.ok(new Set(codes).size === 10, 'recovery codes not unique');

  const [download] = await Promise.all([
    page.waitForEvent('download', { timeout: 30000 }),
    page.getByText('リカバリーコードをダウンロード', { exact: true }).click(),
  ]);
  const fs = await import('node:fs/promises');
  const downloadedText = await fs.readFile(await download.path(), 'utf8');
  const expected = codes.join('\n') + '\n';
  assert.ok(downloadedText === expected, 'downloaded bytes mismatch');

  const overflow = await page.evaluate(() => {
    const el = document.scrollingElement || document.documentElement;
    return el.scrollWidth <= el.clientWidth;
  });
  assert.ok(overflow, 'horizontal overflow detected');

  await Promise.all([
    page.waitForURL(monitor + '/decision?view=blue', { timeout: 30000 }),
    page.click('text=保存して先へ進む'),
  ]);
  const healthAfter = await page.evaluate(async () => {
    const res = await fetch('/api/health');
    return res.status;
  });
  assert.strictEqual(healthAfter, 200, 'health endpoint not 200');

  return codes[0];
}


async function exercise(browser, urls, width) {
  const {page, errors, unexpected} = await openPage(browser, urls, width, width === 320);
  page.setDefaultTimeout(7000);
  try {
    await register(page, urls);
    const recoveryCode = await enroll(page, urls.monitor);

    const loginWithRecovery = async () => {
      await page.getByRole('button', {name: 'ログアウト'}).click();
      await page.waitForURL(urls.monitor + '/');
      await page.getByRole('link', {name: 'Google でログイン'}).click();
      await page.getByRole('link', {name: '許可した利用者', exact: true}).click();
      await page.getByRole('heading', {name: '確認コードの入力'}).waitFor();
      await page.getByRole('link', {name: 'リカバリーコードで入力'}).click();
      await page.locator('#code').fill(recoveryCode);
      await page.getByRole('button', {name: '確認する'}).click();
    };

    await loginWithRecovery();
    await page.waitForURL(urls.monitor + '/');
    const health = await page.evaluate(async () => (await fetch('/api/health')).status);
    if (health !== 200) throw new Error('health not 200 after first login');
    const forced = await page.evaluate(() => matchMedia('(forced-colors: active)').matches);
    if (forced !== (width === 320)) throw new Error('unexpected forced-colors at width ' + width);
    const overflow = await page.evaluate(() =>
      document.documentElement.scrollWidth > document.documentElement.clientWidth);
    if (overflow) throw new Error('horizontal overflow at width ' + width);

    await loginWithRecovery();
    await page.getByRole('heading', {name: 'リカバリーコードの入力'}).waitFor();
    await page.getByRole('alert').waitFor();
    const reusedHealth = await page.evaluate(async () => (await fetch('/api/health')).status);
    if (reusedHealth !== 401) throw new Error('health not 401 after reuse');
    if (errors.length || unexpected.length) {
      throw new Error('errors=' + errors.length + ' unexpected=' + unexpected.length);
    }
    console.log(width + ' recovery login ok');
  } finally {
    await page.close();
  }
}


for (const width of [1440, 320]) {
  const session = await startFixture(true);
  let browser;
  try {
    browser = await launch(process.env.AYM_BROWSER_CHANNEL || undefined, session.urls.spkiPin);
    try {
      await exercise(browser, session.urls, width);
    } finally {
      await browser.close();
    }
  } finally {
    await stopFixture(session);
  }
}
