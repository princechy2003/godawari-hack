#!/usr/bin/env node
// Offline demo smoke test in real Chromium (no extension, no backend).
// Start a static server first: python3 -m http.server 8099 --bind 127.0.0.1
// Then run: node tests/browser/demo-smoke.js
'use strict';
const path = require('path');
const fs = require('fs');
const assert = require('assert');
const { chromium } = require('playwright');

const ROOT = path.resolve(__dirname, '..', '..');
const BASE = process.env.DEMO_URL || 'http://127.0.0.1:8099/demo/index.html';
const RESULTS = path.join(__dirname, 'demo-results.json');
const scenarioOrder = ['legit-login', 'cashback-otp', 'password-reset', 'external-payment', 'nepali-telecom'];
const out = { timestamp: new Date().toISOString(), url: BASE, scenarios: [], flagship: {}, errors: [], externalRequests: [] };

async function run(browser) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  page.on('pageerror', function (e) { out.errors.push(e.message); });
  page.on('request', function (r) {
    const u = r.url();
    if (u.indexOf(BASE.replace(/\/demo\/index\.html$/, '')) !== 0 && u.indexOf('data:') !== 0 && u.indexOf('about:') !== 0) out.externalRequests.push(u);
  });
  await page.goto(BASE, { waitUntil: 'load' });
  await page.waitForSelector('[data-scenario]');

  for (const id of scenarioOrder) {
    await page.click('[data-scenario="' + id + '"]');
    await page.waitForFunction(function (sid) {
      const f = document.getElementById('demo-frame');
      const btn = document.querySelector('[data-scenario="' + sid + '"]');
      return f && f.src && f.src.indexOf('scenarios/') !== -1 && btn && btn.classList.contains('active');
    }, id);
    await page.waitForTimeout(500);
    await page.click('#demo-run');
    await page.waitForFunction(function () { return !document.getElementById('demo-review').disabled; }, null, { timeout: 6000 });
    const text = (await page.locator('#demo-analysis').innerText()).replace(/\s+/g, ' ').trim();
    const scoreMatch = text.match(/(\d{1,3})\s*\/\s*100/);
    out.scenarios.push({ id: id, scoreShown: scoreMatch ? Number(scoreMatch[1]) : null, analysisLength: text.length, excerpt: text.slice(0, 180) });
  }

  // Flagship flow: cashback + OTP purpose "Password reset" -> serious mismatch -> Scam Replay.
  await page.click('[data-scenario="cashback-otp"]');
  await page.waitForFunction(function () {
    const f = document.getElementById('demo-frame');
    const btn = document.querySelector('[data-scenario="cashback-otp"]');
    return f && f.src && f.src.indexOf('cashback-otp') !== -1 && btn && btn.classList.contains('active');
  });
  await page.waitForTimeout(500);
  await page.click('#demo-run');
  await page.waitForFunction(function () { return !document.getElementById('demo-review').disabled; });
  await page.click('#demo-review');
  await page.waitForSelector('#shivax-ui-host .svx-dialog', { timeout: 5000 });
  const dialog = page.locator('#shivax-ui-host .svx-dialog');
  const q = await dialog.innerText();
  assert.ok(q.indexOf('What does your verification message say this code is for?') !== -1, 'OTP question is shown');
  const options = (await dialog.locator('[data-svx="otp-purpose"]').allInnerTexts()).map(function (s) { return s.trim(); });
  assert.deepEqual(options, ['Login', 'Payment', 'Password reset', 'Device registration', 'Account linking', 'Other', 'I am unsure']);
  await dialog.locator('[data-svx="otp-purpose"][data-id="password_reset"]').click();
  const after = await dialog.innerText();
  assert.match(after, /Serious mismatch/i, 'serious mismatch after selecting Password reset');
  assert.ok(after.indexOf('What does your verification message say this code is for?') !== -1);
  await page.waitForTimeout(400);
  await page.screenshot({ path: path.join(ROOT, 'docs', 'screenshots', '10-demo-flagship-mismatch.png') });
  out.flagship = { otpQuestion: true, options: options.length, seriousMismatch: true };

  await dialog.locator('[data-svx="replay"]').first().click();
  const stages = [];
  for (let i = 0; i < 5; i++) {
    const st = dialog.locator('.svx-stage');
    stages.push({ id: await st.getAttribute('data-stage'), title: (await st.locator('.svx-stage-title').innerText()).trim() });
    if (i < 4) await dialog.locator('[data-svx="next"]').click();
  }
  assert.deepEqual(stages.map(function (s) { return s.id; }), ['promise', 'request', 'destination', 'consequence', 'recovery']);
  const last = await dialog.innerText();
  assert.match(last, /Safer steps you can take right now/i);
  await page.waitForTimeout(350);
  await page.screenshot({ path: path.join(ROOT, 'docs', 'screenshots', '11-demo-flagship-recovery.png') });
  out.flagship.stages = stages;
  await dialog.locator('[data-svx="back-to-review"]').click();
  await dialog.locator('.svx-actions [data-svx="close"]').first().click();
  await page.waitForFunction(function () { return !document.getElementById('shivax-ui-host'); });

  // Nepali demo language
  await page.click('#demo-lang');
  await page.waitForTimeout(250);
  const navText = await page.locator('#demo-lang').innerText();
  out.nepaliToggle = { buttonText: navText.trim(), devanagari: /[\u0900-\u097F]/.test(await page.locator('.demo-disclaimer').innerText()) };
  return page;
}

(async function () {
  let browser = null;
  try {
    browser = await chromium.launch({ headless: true, channel: 'chromium', args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'] });
    await run(browser);
    out.passed = out.errors.length === 0 && out.externalRequests.length === 0;
  } catch (e) {
    out.passed = false;
    out.error = (e && e.stack) || String(e);
  } finally {
    if (browser) await browser.close();
  }
  fs.writeFileSync(RESULTS, JSON.stringify(out, null, 2) + '\n');
  console.log(JSON.stringify({ passed: out.passed, scenarios: out.scenarios.map(function (s) { return s.id + ':' + s.scoreShown; }), flagship: out.flagship, errors: out.errors, externalRequests: out.externalRequests, error: out.error ? out.error.split('\n')[0] : null }, null, 1));
  process.exit(out.passed ? 0 : 1);
})();
