#!/usr/bin/env node
// Real Chromium browser test for the SHIVAX extension (Manifest V3).
// Run with: npm run test:browser
// Needs Playwright's Chromium and Linux libraries (see docs/BROWSER_TEST_REPORT.md).
// Every result in tests/browser/results.json is recorded from this run.
'use strict';

const path = require('path');
const fs = require('fs');
const os = require('os');
const http = require('http');
const assert = require('assert');
const { chromium } = require('playwright');

const ROOT = path.resolve(__dirname, '..', '..');
const SHOTS = path.join(ROOT, 'docs', 'screenshots');
const RESULTS_PATH = path.join(__dirname, 'results.json');
const H = {
  legit: 'www.northwind.test',
  cashback: 'rewards.cashback-offer.test',
  soft: 'offer.cashback-offer.test',
  dynamic: 'win.prize-claim.test',
  collect: 'collect.pay-portal.test',
  collect2: 'steal.pay-portal.test'
};
const SENTINEL = 'SENTINEL-OTP-987654-CARD-4111111111111111-PASSWORD-Hunter2!';
const OTP_QUESTION = 'What does your verification message say this code is for?';
const OTP_OPTION_LABELS = ['Login', 'Payment', 'Password reset', 'Device registration', 'Account linking', 'Other', 'I am unsure'];

const results = [];
const pageRequests = [];
function watchRequests(page) {
  page.on('request', function (r) { pageRequests.push(r.url()); });
}
let context = null;
let server = null;
let basePort = 0;
let extId = '';
let chromiumVersion = '';

function origin(host) { return 'http://' + host + ':' + basePort; }

// --------------------------------------------------------------------------- test pages
function shell(title, body, script) {
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>' + title + '</title>' +
    '<style>body{font-family:Arial,sans-serif;margin:16px;max-width:640px}label{display:block;margin-top:8px}input,textarea,button{display:block;margin-top:4px;padding:6px;font-size:14px}form{margin-top:8px}</style>' +
    '</head><body>' + body + (script ? '<script>' + script + '</script>' : '') + '</body></html>';
}

function pageLegit() {
  return shell('Northwind Ledger — Sign in',
    '<main><h1>Sign in to Northwind Ledger</h1>' +
    '<p>Use your username and password to open your ledger.</p>' +
    '<form id="login-form" action="/session" method="post">' +
    '<label for="username">Username</label><input id="username" name="username" type="text" autocomplete="username">' +
    '<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">' +
    '<button type="submit" id="signin">Sign in</button></form></main>');
}

function pageCashback() {
  const action = origin(H.collect) + '/collect';
  return shell('Cashback Offer — Claim Rs 5,000',
    '<main><h1>Congratulations! You have Rs 5,000 cashback waiting</h1>' +
    '<p>Your cashback will expire soon. To release the money to your wallet, enter the one-time verification code that was sent to your phone.</p>' +
    '<p>Offer expires in 09:58 minutes</p>' +
    '<form id="claim-form" action="' + action + '" method="post" autocomplete="off">' +
    '<label for="otp">Enter the OTP you received</label>' +
    '<input id="otp" name="otp" type="text" inputmode="numeric" placeholder="6-digit code" autocomplete="off">' +
    '<button type="submit" id="claim">Claim cashback</button>' +
    '<p>Do not share this code with anyone.</p></form>' +
    '<label for="notes">Notes</label><textarea id="notes" rows="2"></textarea></main>',
    'document.getElementById("claim-form").addEventListener("submit", function (e) { e.preventDefault(); window.__submits = (window.__submits || 0) + 1; });');
}

// High-risk (not critical) page: shows the non-blocking banner, so the page stays clickable.
function pageSoft() {
  const action = origin(H.collect) + '/collect';
  return shell('Cashback Offer',
    '<main><h1>Cashback Offer</h1>' +
    '<p>Claim your cashback reward of Rs 1,000.</p>' +
    '<form id="claim-form" action="' + action + '" method="post">' +
    '<label for="otp">Enter the 6-digit code sent to your phone</label>' +
    '<input id="otp" name="otp" type="text" inputmode="numeric" maxlength="6" autocomplete="one-time-code">' +
    '<button type="submit" id="claim">Continue</button></form>' +
    '<label for="notes">Notes</label><textarea id="notes" rows="2"></textarea></main>',
    'document.getElementById("claim-form").addEventListener("submit", function (e) { e.preventDefault(); window.__submits = (window.__submits || 0) + 1; });');
}

// Page without any form at first. A script adds a suspicious form later (dynamic form test).
function pageDynamic() {
  const action = origin(H.collect) + '/collect';
  return shell('Prize Notice',
    '<main><div id="root"><h1>Prize Notice</h1><p>Please wait while we check your reward.</p></div></main>',
    'setTimeout(function () {' +
    ' var root = document.getElementById("root");' +
    ' var wrap = document.createElement("div");' +
    ' wrap.innerHTML = "<p>Congratulations! Claim your prize reward now.</p>' +
    '<form id=\\"dyn-form\\" action=\\"' + action + '\\" method=\\"post\\">' +
    '<label for=\\"dyn-otp\\">Enter the 6-digit code sent to your phone</label>' +
    '<input id=\\"dyn-otp\\" name=\\"otp\\" type=\\"text\\" inputmode=\\"numeric\\" maxlength=\\"6\\">' +
    '<button type=\\"submit\\">Claim prize</button></form>";' +
    ' root.appendChild(wrap);' +
    ' document.getElementById("dyn-form").addEventListener("submit", function (e) { e.preventDefault(); window.__submits = (window.__submits || 0) + 1; });' +
    '}, 700);');
}

function startServer() {
  return new Promise(function (resolve) {
    server = http.createServer(function (req, res) {
      if (!basePort) basePort = server.address().port;
      const u = new URL(req.url, 'http://127.0.0.1');
      const send = function (status, body, type) {
        res.writeHead(status, { 'Content-Type': type || 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(body);
      };
      if (req.method === 'GET' && u.pathname === '/') return send(200, pageLegit());
      if (req.method === 'POST' && u.pathname === '/session') {
        req.resume();
        return send(200, shell('Northwind Ledger — Home', '<main><h1>Signed in</h1><p id="welcome">Signed in. Welcome back.</p></main>'));
      }
      if (req.method === 'GET' && u.pathname === '/cashback') return send(200, pageCashback());
      if (req.method === 'GET' && u.pathname === '/cashback-soft') return send(200, pageSoft());
      if (req.method === 'GET' && u.pathname === '/dynamic') return send(200, pageDynamic());
      if (req.method === 'POST' && (u.pathname === '/collect' || u.pathname === '/collect-2')) {
        req.resume();
        return send(200, 'collected', 'text/plain');
      }
      return send(404, 'not found', 'text/plain');
    });
    server.listen(0, '127.0.0.1', function () {
      basePort = server.address().port;
      resolve();
    });
  });
}

// --------------------------------------------------------------------------- small helpers
async function step(name, fn) {
  const t0 = Date.now();
  try {
    const detail = await fn();
    results.push({ name: name, status: 'passed', ms: Date.now() - t0, detail: detail === undefined ? null : detail });
    console.log('PASS  ' + name + ' (' + (Date.now() - t0) + ' ms)' + (detail ? '  ' + JSON.stringify(detail).slice(0, 240) : ''));
  } catch (err) {
    results.push({ name: name, status: 'failed', ms: Date.now() - t0, error: (err && err.stack) || String(err) });
    console.log('FAIL  ' + name + ' (' + (Date.now() - t0) + ' ms)\n      ' + String((err && err.message) || err).split('\n')[0]);
  }
}

async function getSW() {
  let sw = context.serviceWorkers().find(function (w) { return w.url().indexOf(extId) !== -1; });
  if (!sw) sw = await context.waitForEvent('serviceworker', { predicate: function (w) { return w.url().indexOf(extId) !== -1; }, timeout: 10000 });
  return sw;
}
async function swEval(fn, arg) {
  let lastErr = null;
  for (let i = 0; i < 3; i++) {
    try {
      const sw = await getSW();
      return await sw.evaluate(fn, arg);
    } catch (e) { lastErr = e; await new Promise(function (r) { setTimeout(r, 250); }); }
  }
  throw lastErr;
}
let extPage = null;
async function storageAll() {
  if (extPage && !extPage.isClosed()) {
    try {
      return await extPage.evaluate(function () { return new Promise(function (r) { chrome.storage.local.get(null, r); }); });
    } catch (e) { /* fall back to the service worker */ }
  }
  return swEval(function () { return new Promise(function (r) { chrome.storage.local.get(null, r); }); });
}

async function dialogOf(page) {
  await page.waitForSelector('#shivax-ui-host .svx-dialog', { timeout: 6000 });
  return page.locator('#shivax-ui-host .svx-dialog');
}
async function waitDialogClosed(page) {
  await page.waitForFunction(function () { return !document.getElementById('shivax-ui-host'); }, null, { timeout: 6000 });
}
async function dialogApproveEnabled(page) {
  return page.evaluate(function () {
    const host = document.getElementById('shivax-ui-host');
    const btn = host && host.shadowRoot && host.shadowRoot.querySelector('.svx-actions [data-svx="approve"]');
    return !!(btn && !btn.disabled);
  });
}
async function waitApproveEnabled(page) {
  await page.waitForFunction(function () {
    const host = document.getElementById('shivax-ui-host');
    const btn = host && host.shadowRoot && host.shadowRoot.querySelector('.svx-actions [data-svx="approve"]');
    return !!(btn && !btn.disabled);
  }, null, { timeout: 4000 });
}
// Selects the requested OTP purpose and the explicit override, then returns when approve is enabled.
async function prepareApproval(page, dialog, otpPurposeId) {
  const otpBtn = dialog.locator('[data-svx="otp-purpose"][data-id="' + otpPurposeId + '"]');
  assert.equal(await otpBtn.count(), 1, 'OTP purpose option exists: ' + otpPurposeId);
  await otpBtn.first().click();
  const intentBtn = dialog.locator('[data-svx="intent"][data-id="claim_cashback"]');
  if (await intentBtn.count()) {
    if (await intentBtn.first().getAttribute('aria-pressed') !== 'true') await intentBtn.first().click();
  }
  const cb = dialog.locator('[data-svx="override-checkbox"]');
  if (await cb.count()) await cb.first().check();
  await waitApproveEnabled(page);
}
async function clickApprove(page, dialog) {
  await dialog.locator('.svx-actions [data-svx="approve"]').first().click();
  await waitDialogClosed(page);
}
async function warningState(page) {
  return page.evaluate(function () {
    const host = document.getElementById('shivax-page-warning-host');
    const root = host && host.shadowRoot;
    const el = root && root.querySelector('.svx-banner, .svx-block');
    return {
      hasBanner: !!(root && root.querySelector('.svx-banner')),
      hasBlock: !!(root && root.querySelector('.svx-block')),
      level: el ? el.getAttribute('data-level') : null,
      text: el ? el.textContent.slice(0, 600) : ''
    };
  });
}
async function fontLoaded(page, family, text) {
  await page.waitForFunction(function (args) {
    return Array.from(document.fonts).some(function (f) {
      return f.family.replace(/["']/g, '') === args.family && f.status === 'loaded';
    });
  }, { family: family }, { timeout: 5000 });
  // Also confirm the browser can shape real Devanagari text with that family.
  return page.evaluate(function (args) { return document.fonts.check('16px "' + args.family + '"', args.text); }, { family: family, text: text });
}
async function warningText(page) {
  return page.evaluate(function () {
    const host = document.getElementById('shivax-page-warning-host');
    return host && host.shadowRoot ? host.shadowRoot.textContent : '';
  });
}
async function dialogText(dialog) { return dialog.innerText(); }
async function shot(page, name) {
  fs.mkdirSync(SHOTS, { recursive: true });
  // Wait for the bundled Devanagari font so screenshots show the final text, not the swap frame.
  try { await page.evaluate(function () { return document.fonts && document.fonts.ready ? document.fonts.ready : true; }); } catch (e) {}
  await page.waitForTimeout(90);
  await page.screenshot({ path: path.join(SHOTS, name) });
}

// --------------------------------------------------------------------------- main
async function main() {
  await startServer();
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shivax-browser-'));
  const resolver = 'MAP *.test 127.0.0.1, ' + Object.values(H).map(function (h) { return 'MAP ' + h + ' 127.0.0.1'; }).join(', ');
  const args = [
    '--no-sandbox',
    '--disable-dev-shm-usage',
    '--disable-gpu',
    '--autoplay-policy=no-user-gesture-required',
    '--disable-extensions-except=' + ROOT,
    '--load-extension=' + ROOT,
    '--host-resolver-rules=' + resolver
  ];
  context = await chromium.launchPersistentContext(userDataDir, {
    headless: true,
    channel: 'chromium',
    args: args,
    viewport: { width: 1000, height: 800 }
  });
  context.setDefaultTimeout(10000);
  context.setDefaultNavigationTimeout(15000);
  // The MV3 service worker can start during launch, before a listener exists, so poll for it.
  let sw = context.serviceWorkers()[0];
  for (let i = 0; !sw && i < 60; i++) {
    await new Promise(function (r) { setTimeout(r, 250); });
    sw = context.serviceWorkers()[0];
  }
  if (!sw) throw new Error('Extension service worker did not start; extension was not loaded');
  extId = new URL(sw.url()).host;
  const ua = await sw.evaluate(function () { return navigator.userAgent; });
  chromiumVersion = (ua.match(/Chrome\/([\d.]+)/) || [])[1] || 'unknown';

  // ---------------------------------------------------------------- T1: extension loads
  await step('extension loads in real Chromium (MV3 service worker, manifest permissions)', async function () {
    assert.ok(/^[a-p]{32}$/.test(extId), 'extension id looks valid: ' + extId);
    const info = await swEval(function () {
      const m = chrome.runtime.getManifest();
      return { name: m.name, version: m.version, manifest_version: m.manifest_version, permissions: m.permissions.slice().sort(), hosts: m.host_permissions.slice().sort(), contentScripts: m.content_scripts[0].js.length };
    });
    assert.equal(info.manifest_version, 3);
    assert.equal(info.version, '0.1.0');
    assert.deepEqual(info.permissions, ['notifications', 'storage', 'webNavigation']);
    assert.deepEqual(info.hosts, ['http://*/*', 'https://*/*']);
    assert.equal(info.contentScripts, 17);
    return { chromium: chromiumVersion, extensionIdPresent: true, version: info.version, permissions: info.permissions, contentScripts: info.contentScripts };
  });

  // ---------------------------------------------------------------- T2 / T3: legit login
  const legit = await context.newPage();
  watchRequests(legit);
  await step('normal login is not interrupted: page stays usable, no warning, form submits', async function () {
    await legit.goto(origin(H.legit) + '/', { waitUntil: 'load' });
    await legit.waitForTimeout(1400);
    assert.equal(await legit.locator('#shivax-page-warning-host').count(), 0, 'no page warning on the low-risk login page');
    assert.equal(await legit.locator('#shivax-ui-host').count(), 0, 'no modal on load');
    await legit.fill('#username', 'demo_user');
    await legit.fill('#password', 'correct horse battery staple');
    assert.equal(await legit.locator('#shivax-ui-host').count(), 0, 'typing into a password field on a low-risk page does not open the firewall');
    await Promise.all([
      legit.waitForURL('**/session', { timeout: 6000 }),
      legit.click('#signin')
    ]);
    await legit.waitForSelector('#welcome');
    assert.match(await legit.locator('#welcome').innerText(), /Signed in/);
    // Read the background risk state for this tab through the extension page context.
    return { navigatedTo: new URL(legit.url()).pathname, warningShown: false, interrupted: false };
  });

  await step('web page cannot reach extension APIs and content-script globals stay isolated', async function () {
    const iso = await legit.evaluate(function () {
      return {
        engine: typeof window.SHIVAXIntentEngine,
        runtime: typeof chrome !== 'undefined' && !!(chrome.runtime && chrome.runtime.sendMessage),
        storage: typeof chrome !== 'undefined' && !!(chrome.storage && chrome.storage.local)
      };
    });
    assert.equal(iso.engine, 'undefined', 'engine globals are not visible to page scripts');
    assert.equal(iso.runtime, false, 'page scripts cannot send extension messages');
    assert.equal(iso.storage, false, 'page scripts cannot read extension storage');
    return iso;
  });

  // ---------------------------------------------------------------- T4: cashback critical flow
  const cash = await context.newPage();
  watchRequests(cash);
  await step('automatic scan shows a blocking warning on a critical page without opening the popup', async function () {
    await cash.goto(origin(H.cashback) + '/cashback', { waitUntil: 'load' });
    await cash.waitForSelector('#shivax-page-warning-host', { state: 'attached', timeout: 9000 });
    const state = await warningState(cash);
    assert.equal(state.hasBlock, true, 'critical page gets the blocking overlay');
    assert.equal(state.level, 'critical');
    assert.match(state.text, /Critical risk/);
    assert.match(state.text, /Leave this page/);
    assert.match(state.text, /Review in SHIVAX/);
    await cash.waitForTimeout(350);
    await shot(cash, '00-critical-block.png');
    return { autoWarning: true, overlay: state.level, popupUsed: false };
  });

  await step('Intent Firewall review: OTP purpose question, 7 options, serious mismatch after selecting Password reset', async function () {
    await cash.locator('#shivax-page-warning-host [data-svx-warn="review"]').click();
    const dialog = await dialogOf(cash);
    const text = await dialogText(dialog);
    assert.ok(text.indexOf(OTP_QUESTION) !== -1, 'exact OTP question is shown');
    assert.match(text, /Never type the code here|Never type the code/i);
    const labels = (await dialog.locator('[data-svx="otp-purpose"]').allInnerTexts()).map(function (s) { return s.trim(); });
    assert.deepEqual(labels, OTP_OPTION_LABELS);
    const ribbon = await dialog.locator('.svx-ribbon').first().innerText();
    const beforeText = text;
    assert.ok(!/Serious mismatch/i.test(beforeText), 'no mismatch is claimed before the user establishes the OTP purpose');
    assert.match(beforeText, /What this page appears to ask/i);
    await dialog.locator('[data-svx="otp-purpose"][data-id="password_reset"]').click();
    const after = await dialogText(dialog);
    assert.match(after, /Serious mismatch/i, 'serious mismatch headline appears: ' + after.slice(0, 700));
    assert.match(after, /reset/i);
    assert.match(after, /Potential consequence:/i);
    assert.ok(after.indexOf(OTP_QUESTION) !== -1);
    assert.equal(await dialog.locator('.svx-actions [data-svx="approve"]').count(), 0, 'review mode has no approve button');
    await cash.waitForTimeout(350);
    await shot(cash, '01-review-otp-mismatch.png');
    return { ribbon: ribbon.trim(), options: labels.length, mismatchShownBeforePurpose: false, mismatchShownAfterSelection: true };
  });

  await step('Scam Replay in the live page: 5 stages (Promise, Request, Destination, Consequence, Recovery) with simulation disclaimer', async function () {
    const dialog = await dialogOf(cash);
    await dialog.locator('[data-svx="replay"]').first().click();
    const titles = [];
    const stageIds = [];
    let stage4Text = '';
    let stage5Text = '';
    for (let i = 0; i < 5; i++) {
      const stage = dialog.locator('.svx-stage');
      titles.push((await stage.locator('.svx-stage-title').innerText()).trim());
      stageIds.push(await stage.getAttribute('data-stage'));
      if (i === 3) { stage4Text = await dialogText(dialog); await cash.waitForTimeout(350); await shot(cash, '02-scam-replay-consequence.png'); }
      if (i === 4) stage5Text = await dialogText(dialog);
      if (i < 4) {
        assert.equal(await dialog.locator('[data-svx="next"]').count(), 1, 'Next button on stage ' + (i + 1));
        await dialog.locator('[data-svx="next"]').click();
      }
    }
    assert.match(stage4Text, /Consequence \(Potential Outcome\)/i, 'stage 4 is labelled as a potential outcome');
    assert.match(stage4Text, /Simulation: potential outcomes only/i, 'stage 4 carries the simulation disclaimer');
    assert.match(stage5Text, /Safer steps you can take right now/i);
    assert.equal(titles.length, 5);
    assert.match(titles[0], /Stage 1 · The Promise/i);
    assert.match(titles[1], /Stage 2 · The Request/i);
    assert.match(titles[2], /Stage 3 · The Destination/i);
    assert.match(titles[3], /Stage 4 · The Consequence/i);
    assert.match(titles[4], /Stage 5 · The Recovery/i);
    const text = await dialogText(dialog);
    assert.match(text, /Back to review/i);
    assert.match(text, /Return to safety/i);
    assert.equal(await dialog.locator('[data-svx="prev"]').isEnabled(), true);
    assert.equal(await dialog.locator('[data-svx="next"]').count(), 0, 'no Next button on the last stage');
    await cash.waitForTimeout(350);
    await shot(cash, '02-scam-replay-recovery.png');
    await dialog.locator('[data-svx="back-to-review"]').click();
    await dialog.locator('.svx-actions [data-svx="close"]').first().click();
    await waitDialogClosed(cash);
    return { stages: stageIds, titles: titles };
  });

  // ---------------------------------------------------------------- T5: soft (high) page: before-you-type, submit, approvals
  const soft = await context.newPage();
  watchRequests(soft);
  await step('high-risk page: non-blocking banner, before-you-type lock blocks typing, cancel clears and blurs the field', async function () {
    await soft.goto(origin(H.soft) + '/cashback-soft', { waitUntil: 'load' });
    await soft.waitForSelector('#shivax-page-warning-host', { state: 'attached', timeout: 9000 });
    const banner = await warningState(soft);
    assert.equal(banner.hasBanner, true, 'high-risk page shows a non-blocking banner');
    assert.equal(banner.level, 'high');
    await soft.fill('#notes', SENTINEL);
    await soft.locator('#shivax-page-warning-host [data-svx-warn="dismiss"]').click();
    await soft.click('#otp');
    const dialog = await dialogOf(soft);
    const text = await dialogText(dialog);
    assert.match(text, /Stop before you type/i);
    const ribbon = (await dialog.locator('.svx-ribbon').first().innerText()).trim();
    assert.ok(!/Critical risk/i.test(ribbon), 'page is high risk, not critical: ' + ribbon);
    assert.equal(await dialogApproveEnabled(soft), false, 'approve is disabled before any question is answered');
    await soft.waitForTimeout(350);
    await shot(soft, '03-before-you-type.png');
    await soft.keyboard.type('123456');
    await soft.keyboard.insertText('654321');
    assert.equal(await soft.inputValue('#otp'), '', 'typing and paste are blocked while the field is locked');
    await dialog.locator('[data-svx="cancel"]').first().click();
    await waitDialogClosed(soft);
    assert.equal(await soft.inputValue('#otp'), '', 'cancelled lock leaves the field empty');
    const focusedId = await soft.evaluate(function () { return document.activeElement ? document.activeElement.id : ''; });
    assert.notEqual(focusedId, 'otp', 'cancelled lock removes focus from the field');
    return { banner: banner.level, ribbon: ribbon, blockedValueLength: 0, focusedAfterCancel: focusedId || '(none)' };
  });

  await step('submit review: cancel prevents submission; approval is single-use; changed destination forces fresh review', async function () {
    // 1. Cancel prevents submission.
    await soft.click('#claim');
    let dialog = await dialogOf(soft);
    let text = await dialogText(dialog);
    assert.match(text, /Review before you submit/i);
    assert.match(text, /Approve & submit/i);
    assert.equal(await dialogApproveEnabled(soft), false, 'approve disabled until purpose + override');
    await dialog.locator('[data-svx="cancel"]').first().click();
    await waitDialogClosed(soft);
    assert.equal(await soft.evaluate(function () { return window.__submits || 0; }), 0, 'cancel prevents the submission');

    // 2. Answer the question, confirm override, approve -> one submission.
    await soft.click('#claim');
    dialog = await dialogOf(soft);
    await prepareApproval(soft, dialog, 'login');
    await clickApprove(soft, dialog);
    await soft.waitForFunction(function () { return (window.__submits || 0) === 1; }, null, { timeout: 4000 });
    assert.equal(await soft.evaluate(function () { return window.__submits || 0; }), 1);

    // 3. The same approval cannot be reused: the next submit opens review again.
    await soft.click('#claim');
    dialog = await dialogOf(soft);
    assert.match(await dialogText(dialog), /Review before you submit/i);
    assert.equal(await soft.evaluate(function () { return window.__submits || 0; }), 1, 'approval was not reused');
    await dialog.locator('[data-svx="cancel"]').first().click();
    await waitDialogClosed(soft);

    // 4. Change the declared destination: review opens again and shows the new recipient.
    await soft.evaluate(function (newAction) { document.getElementById('claim-form').setAttribute('action', newAction); }, origin(H.collect2) + '/collect-2');
    await soft.click('#claim');
    dialog = await dialogOf(soft);
    text = await dialogText(dialog);
    assert.match(text, /steal\.pay-portal\.test/, 'review shows the changed destination');
    assert.equal(await soft.evaluate(function () { return window.__submits || 0; }), 1, 'changed destination is not submitted without fresh approval');
    await prepareApproval(soft, dialog, 'login');
    await clickApprove(soft, dialog);
    await soft.waitForFunction(function () { return (window.__submits || 0) === 2; }, null, { timeout: 4000 });
    assert.equal(await soft.evaluate(function () { return window.__submits || 0; }), 2);
    await soft.click('#claim');
    dialog = await dialogOf(soft);
    assert.equal(await soft.evaluate(function () { return window.__submits || 0; }), 2, 'second approval is also single-use');
    await dialog.locator('[data-svx="cancel"]').first().click();
    await waitDialogClosed(soft);
    return { submitsAfterCancel: 0, submitsAfterFirstApprove: 1, submitsAfterChangedDestinationApprove: 2, reusedApprovalBlocked: true };
  });

  // ---------------------------------------------------------------- T6: history privacy
  let historyEntry = null;
  await step('history: off by default, opt-in only, allow-listed fields, no typed secrets, capped at 50', async function () {
    const before = await storageAll();
    assert.ok(before.history === undefined || before.history.length === 0, 'no history is stored while the setting is off');
    assert.equal(before.historyEnabled === undefined || before.historyEnabled === false, true, 'history is off by default');
    await swEval(function () { return new Promise(function (r) { chrome.storage.local.set({ historyEnabled: true }, r); }); });
    await soft.waitForTimeout(200);
    // A submit review writes one entry before the dialog opens.
    await soft.click('#claim');
    const dialog = await dialogOf(soft);
    await dialog.locator('[data-svx="cancel"]').first().click();
    await waitDialogClosed(soft);
    await soft.waitForTimeout(250);
    const after = await storageAll();
    assert.ok(Array.isArray(after.history) && after.history.length >= 1, 'history entry saved after opt-in');
    historyEntry = after.history[0];
    assert.deepEqual(Object.keys(historyEntry).sort(), ['domain', 'intentId', 'kind', 'level', 'score', 'timestamp']);
    assert.equal(historyEntry.domain, H.soft);
    assert.ok(historyEntry.score >= 60 && historyEntry.score <= 79, 'saved score matches the high-risk band: ' + historyEntry.score);
    const raw = JSON.stringify(after);
    ['SENTINEL-OTP', '987654', '4111111111111111', 'Hunter2', '123456', '654321'].forEach(function (s) {
      assert.equal(raw.indexOf(s), -1, 'storage must not contain typed text fragment: ' + s);
    });
    // Fill past the limit, then save one more entry.
    await swEval(function () {
      return new Promise(function (r) {
        const pad = [];
        for (let i = 0; i < 55; i++) pad.push({ domain: 'pad.test', score: 10, level: 'low', intentId: 'uncertain', kind: 'scan', timestamp: Date.now() - i * 1000 });
        chrome.storage.local.set({ history: pad }, r);
      });
    });
    await soft.click('#claim');
    const d2 = await dialogOf(soft);
    await d2.locator('[data-svx="cancel"]').first().click();
    await waitDialogClosed(soft);
    await soft.waitForTimeout(250);
    const capped = await storageAll();
    assert.equal(capped.history.length, 50, 'history is capped at 50 entries');
    return { defaultOff: true, entryKeys: Object.keys(historyEntry).sort(), sampleEntry: historyEntry, cappedAt: capped.history.length, secretFound: false };
  });

  // ---------------------------------------------------------------- T7: dynamic form observer
  const dyn = await context.newPage();
  watchRequests(dyn);
  await step('dynamic form: injected form is detected by the bounded observer and focus protection works via delegation', async function () {
    await dyn.goto(origin(H.dynamic) + '/dynamic', { waitUntil: 'load' });
    await dyn.waitForSelector('#dyn-form', { timeout: 5000 });
    await dyn.waitForSelector('#shivax-page-warning-host', { state: 'attached', timeout: 9000 });
    const level = await warningState(dyn);
    assert.ok(level.level === 'high' || level.level === 'critical', 'auto rescan raised the risk after the form was added: ' + level.level);
    if (level.level === 'critical') {
      await dyn.locator('#shivax-page-warning-host [data-svx-warn="review"]').click();
      const d = await dialogOf(dyn);
      await d.locator('.svx-actions [data-svx="close"]').first().click();
      await waitDialogClosed(dyn);
    } else {
      await dyn.locator('#shivax-page-warning-host [data-svx-warn="dismiss"]').click();
    }
    await dyn.click('#dyn-otp');
    const dialog = await dialogOf(dyn);
    assert.match(await dialogText(dialog), /Stop before you type/i);
    await dyn.keyboard.type('999999');
    assert.equal(await dyn.inputValue('#dyn-otp'), '', 'typing is blocked in the dynamically added field');
    await dialog.locator('[data-svx="cancel"]').first().click();
    await waitDialogClosed(dyn);
    return { observedLevel: level.level, injectedFormHandled: true };
  });

  // ---------------------------------------------------------------- T8: Nepali on-page warning + dialog
  await step('Nepali: on-page warning and OTP dialog render Devanagari; dialog language switch returns to English', async function () {
    await swEval(function () { return new Promise(function (r) { chrome.storage.local.set({ language: 'ne' }, r); }); });
    await soft.goto(origin(H.soft) + '/cashback-soft', { waitUntil: 'load' });
    await soft.waitForSelector('#shivax-page-warning-host', { state: 'attached', timeout: 9000 });
    const warn = await warningText(soft);
    assert.ok(/[\u0900-\u097F]/.test(warn), 'Nepali warning text is Devanagari');
    await soft.locator('#shivax-page-warning-host [data-svx-warn="review"]').click();
    const dialog = await dialogOf(soft);
    const neText = await dialogText(dialog);
    assert.ok(/[\u0900-\u097F]/.test(neText), 'Nepali dialog text is Devanagari');
    assert.ok(neText.indexOf('सत्यापन') !== -1, 'Nepali OTP question is shown');
    const neOptions = await dialog.locator('[data-svx="otp-purpose"]').allInnerTexts();
    assert.equal(neOptions.length, 7);
    assert.ok(neOptions.every(function (o) { return /[\u0900-\u097F]/.test(o); }), 'all OTP options are in Nepali');
    const fontOk = await fontLoaded(soft, 'Noto Sans Devanagari', 'सत्यापन');
    assert.equal(fontOk, true, 'bundled Devanagari font is loaded for the on-page dialog');
    await soft.waitForTimeout(350);
    await shot(soft, '04-page-dialog-nepali.png');
    await dialog.locator('[data-svx="lang"]').click();
    const enText = await dialogText(dialog);
    assert.ok(enText.indexOf(OTP_QUESTION) !== -1, 'dialog language button switches back to English');
    await dialog.locator('.svx-actions [data-svx="close"]').first().click();
    await waitDialogClosed(soft);
    await swEval(function () { return new Promise(function (r) { chrome.storage.local.set({ language: 'en' }, r); }); });
    return { warningDevanagari: true, optionCount: neOptions.length };
  });

  // ---------------------------------------------------------------- T9: popup UI/UX in a real tab
  await cash.bringToFront();
  const popup = await context.newPage();
  extPage = popup;
  const popupRequests = [];
  popup.on('request', function (r) { popupRequests.push(r.url()); });
  popup.on('pageerror', function (e) { console.log('      [popup pageerror] ' + e.message); });
  await popup.setViewportSize({ width: 400, height: 860 });

  await step('popup opened as an extension tab analyzes the most recent web page into the Overview', async function () {
    await popup.goto('chrome-extension://' + extId + '/popup.html', { waitUntil: 'load' });
    await popup.waitForSelector('#result-state:not(.hidden)', { timeout: 10000 });
    const overview = await popup.evaluate(function () {
      return {
        domain: document.getElementById('domain-display').textContent,
        score: Number(document.getElementById('risk-score').textContent),
        level: document.getElementById('risk-level').textContent,
        status: document.getElementById('scan-status').textContent,
        summary: document.getElementById('risk-summary').textContent,
        findings: document.querySelectorAll('#findings-list .finding').length,
        positives: document.querySelectorAll('#positive-list .finding').length,
        recommendation: document.getElementById('recommendation-text').textContent,
        intent: document.getElementById('intent-body').textContent,
        server: document.getElementById('status-text').textContent,
        tabs: Array.from(document.querySelectorAll('.nav-btn')).map(function (b) { return b.textContent.trim(); })
      };
    });
    assert.match(overview.domain, /cashback-offer\.test/);
    assert.ok(overview.score >= 80 && overview.score <= 100, 'critical page score in the critical band: ' + overview.score);
    assert.match(overview.level, /Critical/i);
    assert.ok(overview.status.length > 0);
    assert.ok(overview.findings >= 1, 'key findings are listed');
    assert.ok(overview.recommendation.length > 10, 'recommended action is shown');
    assert.ok(overview.intent.indexOf(OTP_QUESTION) !== -1, 'OTP purpose question is visible on Overview');
    assert.ok(overview.intent.length > 80, 'Overview keeps the information-rich intent card');
    assert.match(overview.server, /Local mode/i);
    assert.equal(overview.tabs.length, 5);
    await popup.waitForTimeout(250);
    await shot(popup, '05-popup-overview.png');
    return { domain: overview.domain, score: overview.score, level: overview.level, findings: overview.findings, tabs: overview.tabs, requestCount: popupRequests.length };
  });

  await step('popup Full Analysis: URL, backend unknowns, page signals, manipulation, destination flow, score breakdown, AI advisory', async function () {
    await popup.click('#btn-full-analysis');
    assert.equal(await popup.locator('#screen-full').getAttribute('class'), 'screen active');
    const text = await popup.locator('#full-analysis-content').innerText();
    const upper = text.toUpperCase();
    ['Web address analysis', 'Optional backend is off', 'These are shown as unknown', 'Page analysis', 'Psychological manipulation analysis',
      'Intent Firewall analysis', 'Data destination', 'Risk score breakdown', 'What was checked', 'What could not be checked (unknown)',
      'Local AI advisory', 'Advisory', 'heuristic indicator, not a measured probability', 'collect.pay-portal.test'].forEach(function (needle) {
      assert.ok(upper.indexOf(needle.toUpperCase()) !== -1, 'Full Analysis includes: ' + needle + ' (content length ' + text.length + ')');
    });
    assert.match(upper, /SCAM-PATTERN SCORE \(ADVISORY ONLY\)/);
    await shot(popup, '06-popup-full-analysis.png');
    return { sectionsVerified: 12, textLength: text.length };
  });

  await step('popup Scam Replay tab: 5-step stepper, next, listen (bundled audio), open replay on the live page', async function () {
    await popup.click('.nav-btn[data-screen="replay"]');
    assert.equal(await popup.locator('#screen-replay').getAttribute('class'), 'screen active');
    assert.equal(await popup.locator('#popup-replay .replay-step').count(), 5);
    assert.match(await popup.locator('#popup-replay .replay-title').innerText(), /Stage 1 · The Promise/i);
    await popup.click('#popup-replay [data-replay="next"]');
    assert.match(await popup.locator('#popup-replay .replay-title').innerText(), /Stage 2 · The Request/i);
    await popup.evaluate(function () {
      window.__svxAudio = [];
      const RealAudio = window.Audio;
      window.Audio = function (src) {
        window.__svxAudio.push({ src: String(src) });
        const a = new RealAudio(src);
        a.play = function () { window.__svxAudio.push({ play: true, src: String(src) }); return Promise.resolve(); };
        return a;
      };
      SHIVAXVoice._synthOverride = { getVoices: function () { return []; }, speak: function () {} };
    });
    await popup.click('#popup-replay [data-replay="listen"]');
    await popup.waitForTimeout(150);
    const audio = await popup.evaluate(function () { return window.__svxAudio; });
    assert.ok(audio.some(function (a) { return a.play && /audio\/voice-.*\.mp3$/.test(a.src); }), 'bundled offline audio fallback is played: ' + JSON.stringify(audio));
    // Open replay on the live cashback tab via the background message bridge.
    await popup.click('#popup-replay [data-replay="open-page"]');
    const liveDialog = await dialogOf(cash);
    assert.equal(await liveDialog.locator('.svx-step-dot').count(), 5, 'live page replay shows 5 steps');
    assert.match(await dialogText(liveDialog), /educational simulation/i);
    await shot(cash, '02b-live-replay.png');
    await liveDialog.locator('.svx-actions [data-svx="close"]').first().click();
    await waitDialogClosed(cash);
    await popup.waitForTimeout(150);
    await popup.bringToFront();
    return { stepperSteps: 5, audio: audio[0] ? audio[0].src.replace('chrome-extension://' + extId, '') : null, liveReplayOpened: true };
  });

  await step('popup History tab: opt-in entries listed (max 50), Clear history empties storage', async function () {
    await popup.click('.nav-btn[data-screen="history"]');
    await popup.waitForSelector('#history-list .history-item', { timeout: 4000 });
    const count = await popup.locator('#history-list .history-item').count();
    assert.ok(count >= 1 && count <= 50, 'history list length: ' + count);
    const firstText = await popup.locator('#history-list .history-item').first().innerText();
    assert.ok(firstText.length > 0);
    await shot(popup, '07-popup-history.png');
    await popup.click('#btn-clear-history');
    await popup.waitForFunction(function () { return !document.querySelector('#history-list .history-item'); }, null, { timeout: 3000 });
    await popup.waitForTimeout(200);
    const after = await storageAll();
    assert.deepEqual(after.history, [], 'cleared history is empty in storage');
    return { listedEntries: count, storageAfterClear: 0 };
  });

  await step('popup Settings + language toggle: Nepali renders, html lang switches, English restores', async function () {
    await popup.click('.nav-btn[data-screen="settings"]');
    assert.equal(await popup.locator('#screen-settings').getAttribute('class'), 'screen active');
    await popup.click('#lang-toggle');
    const ne = await popup.evaluate(function () {
      return {
        lang: document.documentElement.lang,
        nav: Array.from(document.querySelectorAll('.nav-btn')).map(function (b) { return b.textContent.trim(); }),
        title: document.getElementById('version-text').textContent,
        heading: document.querySelector('#screen-settings .screen-title').textContent,
        controls: Array.from(document.querySelectorAll('[data-i18n]')).slice(0, 5).map(function (e) { return e.textContent; })
      };
    });
    assert.equal(ne.lang, 'ne');
    assert.ok(ne.heading.indexOf('सेटिङ') !== -1, 'settings title is Nepali');
    assert.ok(ne.nav.every(function (t) { return /[\u0900-\u097F]/.test(t); }), 'all five tab labels are Nepali');
    assert.ok(ne.title.indexOf('संस्करण') !== -1);
    const fontOkPopup = await fontLoaded(popup, 'Noto Sans Devanagari', 'सेटिङ');
    assert.equal(fontOkPopup, true, 'bundled Devanagari font loaded in the popup');
    const fontInfo = { check: fontOkPopup, family: await popup.evaluate(function () { return getComputedStyle(document.querySelector('.nav-btn')).fontFamily; }) };
    assert.match(fontInfo.family, /Noto Sans Devanagari/);
    await shot(popup, '08-popup-nepali-settings.png');
    await popup.click('.nav-btn[data-screen="overview"]');
    const neOverview = await popup.locator('#risk-level').innerText();
    assert.ok(/[\u0900-\u097F]/.test(neOverview), 'overview risk label is Nepali');
    await shot(popup, '09-popup-nepali-overview.png');
    await popup.click('#lang-toggle');
    assert.equal(await popup.evaluate(function () { return document.documentElement.lang; }), 'en');
    assert.match(await popup.locator('.nav-btn[data-screen="overview"]').innerText(), /Overview/);
    return { nepaliSettingsHeading: ne.heading, nepaliRiskLabel: neOverview, bundledFontLoaded: fontInfo.check, backToEnglish: true };
  });

  await step('popup voice test: simulated speech failure falls back to the bundled MP3 and plays it', async function () {
    await popup.click('.nav-btn[data-screen="settings"]');
    await popup.evaluate(function () {
      window.__svxAudio = [];
      SHIVAXVoice._synthOverride = { getVoices: function () { return []; }, speak: function () {} };
    });
    await popup.click('#btn-test-voice');
    await popup.waitForTimeout(200);
    const audio = await popup.evaluate(function () { return window.__svxAudio; });
    const play = audio.filter(function (a) { return a.play; });
    assert.ok(play.length >= 1, 'play() called on fallback audio');
    assert.ok(/\/audio\/voice-mismatch-en\.mp3$/.test(play[0].src), 'mismatch clip is used: ' + play[0].src);
    const res = await cash.evaluate(function (url) {
      return fetch(url).then(function (r) { return { status: r.status, type: r.headers.get('content-type'), size: r.headers.get('content-length') }; }).catch(function (e) { return { error: String(e) }; });
    }, 'chrome-extension://' + extId + '/audio/voice-mismatch-en.mp3');
    assert.equal(res.status, 200, 'web-accessible audio clip is served to the content script context: ' + JSON.stringify(res));
    return { clip: 'audio/voice-mismatch-en.mp3', played: true, webAccessibleStatus: res.status, contentType: res.type };
  });

  await step('popup keyboard navigation, reduced motion, rescan timing and local engine timing', async function () {
    await popup.click('.nav-btn[data-screen="overview"]');
    await popup.locator('.nav-btn[data-screen="overview"]').focus();
    await popup.keyboard.press('ArrowRight');
    let active = await popup.evaluate(function () { return { screen: document.querySelector('.screen.active').id, selected: document.querySelector('.nav-btn[aria-selected="true"]').getAttribute('data-screen'), focused: document.activeElement.getAttribute('data-screen') }; });
    assert.equal(active.screen, 'screen-full');
    assert.equal(active.selected, 'full');
    assert.equal(active.focused, 'full');
    await popup.keyboard.press('ArrowLeft');
    active = await popup.evaluate(function () { return { screen: document.querySelector('.screen.active').id, selected: document.querySelector('.nav-btn[aria-selected="true"]').getAttribute('data-screen') }; });
    assert.equal(active.screen, 'screen-overview');
    assert.equal(active.selected, 'overview');

    await popup.emulateMedia({ reducedMotion: 'reduce' });
    const motion = await popup.evaluate(function () {
      const toSeconds = function (v) { return String(v).trim().endsWith('ms') ? parseFloat(v) / 1000 : parseFloat(v); };
      const nav = getComputedStyle(document.querySelector('.nav-btn'));
      const card = getComputedStyle(document.querySelector('.card'));
      return { navTransition: toSeconds(nav.transitionDuration), cardTransition: toSeconds(card.transitionDuration) };
    });
    assert.ok(motion.navTransition <= 0.01 && motion.cardTransition <= 0.01, 'reduced motion removes transitions: ' + JSON.stringify(motion));
    await popup.emulateMedia({ reducedMotion: 'no-preference' });

    const rescanMs = await popup.evaluate(function () {
      return new Promise(function (resolve) {
        const start = performance.now();
        const result = document.getElementById('result-state');
        document.getElementById('btn-rescan').click();
        const iv = setInterval(function () {
          if (!result.classList.contains('hidden') && document.getElementById('loading-state').classList.contains('hidden')) {
            clearInterval(iv);
            resolve(performance.now() - start);
          } else if (performance.now() - start > 5000) {
            clearInterval(iv);
            resolve(-1);
          }
        }, 4);
      });
    });
    assert.ok(rescanMs > 0 && rescanMs < 3000, 'rescan round trip in ms: ' + rescanMs);

    const timing = await popup.evaluate(function () {
      const ctx = {
        url: 'https://rewards.cashback-offer.test/claim', hostname: 'rewards.cashback-offer.test', protocol: 'https:',
        title: 'Exclusive Cashback Reward — Claim Now', headings: ['Your Rs 5,000 Cashback Is Waiting'],
        buttons: ['Claim cashback now'], labels: ['Enter the 6-digit code sent to your phone', 'Card number', 'CVV'],
        textSample: 'Congratulations! You have been selected to receive a cashback reward of Rs 5,000. Your account will be suspended within 24 hours. This is your final warning. Verify now to claim your cashback!',
        sensitiveFields: [{ category: 'otp', label: 'Verification code (OTP)', required: true }, { category: 'payment_card', label: 'Card number', required: true }, { category: 'cvv', label: 'CVV', required: true }],
        sensitiveCategories: ['otp', 'payment_card', 'cvv'],
        forms: [{ index: 0, actionDeclared: 'https://collect.pay-portal.test/collect', destination: { valid: true, url: 'https://collect.pay-portal.test/collect', hostname: 'collect.pay-portal.test', pathname: '/collect', protocol: 'https:', method: 'POST', sameSite: false, isExternal: true, isHTTPS: true }, method: 'POST', target: '', fieldCategories: ['otp', 'payment_card', 'cvv'], submitLabels: ['Claim cashback now'] }],
        declaredDestinations: [{ host: 'collect.pay-portal.test', path: '/collect', method: 'POST', protocol: 'https:', isExternal: true, isHTTPS: true, source: 'declared_form_action', fieldCategories: ['otp', 'payment_card', 'cvv'] }],
        metaRefresh: [], signals: { hiddenIframes: 0, formsCount: 1, hasPasswordField: false, hasPaymentField: true, hasLoginForm: false, overlayElements: 0, hiddenIframeList: [], fakeSecurityBadges: [], metaRefresh: [] }
      };
      const runs = [];
      let last = null;
      for (let i = 0; i < 25; i++) { const t0 = performance.now(); last = SHIVAXIntentEngine.analyzeContext(ctx, { includeDemoBrands: false }); runs.push(performance.now() - t0); }
      runs.sort(function (a, b) { return a - b; });
      let aiMs = null;
      if (last && last.ai && last.ai.available) {
        const t0 = performance.now();
        for (let i = 0; i < 25; i++) SHIVAXAI.predict(ctx.textSample);
        aiMs = (performance.now() - t0) / 25;
      }
      return { avg: runs.reduce(function (a, b) { return a + b; }, 0) / runs.length, median: runs[12], p95: runs[23], score: last.risk.score, level: last.risk.level, aiAvgMs: aiMs };
    });
    assert.ok(timing.median >= 0 && timing.median < 100, 'engine median in ms: ' + timing.median);
    return { keyboardNav: true, reducedMotion: motion, rescanRoundTripMs: Math.round(rescanMs * 10) / 10, engine25Runs: { avgMs: Math.round(timing.avg * 100) / 100, medianMs: Math.round(timing.median * 100) / 100, p95Ms: Math.round(timing.p95 * 100) / 100 }, aiAvgMs: timing.aiAvgMs === null ? null : Math.round(timing.aiAvgMs * 100) / 100 };
  });

  await step('privacy: popup makes no external network request; clear-all removes SHIVAX data', async function () {
    const external = popupRequests.filter(function (u) { return u.indexOf('chrome-extension://' + extId + '/') !== 0 && u.indexOf('data:') !== 0; });
    assert.deepEqual(external, [], 'popup only loads its own extension files');
    const all = await storageAll();
    assert.equal(all.enableBackend === undefined || all.enableBackend === false, true, 'backend stays off');
    await popup.click('.nav-btn[data-screen="settings"]');
    await popup.click('#btn-clear-all');
    const armed = await popup.locator('#btn-clear-all').innerText();
    assert.match(armed, /Confirm/i);
    await popup.click('#btn-clear-all');
    await popup.waitForTimeout(300);
    const cleared = await storageAll();
    assert.ok(!cleared.history || cleared.history.length === 0, 'history cleared');
    assert.ok(cleared.historyEnabled === undefined || cleared.historyEnabled === false, 'settings reset to defaults');
    // Listening for remote requests on a content page during this session: only local test-server URLs.
    return { externalPopupRequests: external.length, extensionOwnRequests: popupRequests.length, storageKeysAfterClearAll: Object.keys(cleared) };
  });

  // ---------------------------------------------------------------- T10: network hygiene
  await step('network hygiene: test pages and popup requested only the local test hosts and the extension package', async function () {
    const all = pageRequests.concat(popupRequests);
    const offenders = all.filter(function (u) {
      if (/^(chrome-extension|data|about|blob):/.test(u)) return false;
      try {
        const h = new URL(u).hostname;
        return !(h === '127.0.0.1' || /\.test$/.test(h));
      } catch (e) { return true; }
    });
    assert.deepEqual(offenders, [], 'unexpected external requests: ' + offenders.join(', '));
    const hosts = Array.from(new Set(all.filter(function (u) { return /^https?:/.test(u); }).map(function (u) { return new URL(u).hostname; }))).sort();
    const storage = await storageAll();
    assert.equal(JSON.stringify(storage).indexOf('http://') === -1 && JSON.stringify(storage).indexOf('https://') === -1, true, 'storage holds no URLs');
    return { totalRequests: all.length, httpHosts: hosts, extensionRequests: all.filter(function (u) { return u.indexOf('chrome-extension://') === 0; }).length, externalRequests: 0, storageContainsUrls: false };
  });

  return { userDataDir: userDataDir };
}

function sh_shot(page, name) { return shot(page, name); }

(async function () {
  let summary = null;
  let fatal = null;
  try {
    const out = await main();
    summary = {
      timestamp: new Date().toISOString(),
      node: process.version,
      playwright: require('playwright/package.json').version,
      chromium: chromiumVersion,
      extensionVersion: '0.1.0',
      browser: 'Playwright Chromium, headless, real extension loaded with --load-extension',
      tests: results
    };
    if (out && out.userDataDir) { try { fs.rmSync(out.userDataDir, { recursive: true, force: true }); } catch (e) {} }
  } catch (err) {
    fatal = (err && err.stack) || String(err);
    summary = {
      timestamp: new Date().toISOString(),
      node: process.version,
      playwright: require('playwright/package.json').version,
      chromium: chromiumVersion,
      extensionVersion: '0.1.0',
      fatal: fatal,
      tests: results
    };
  } finally {
    try { if (context) await context.close(); } catch (e) {}
    try { if (server) await new Promise(function (r) { server.close(r); }); } catch (e) {}
  }
  const passed = results.filter(function (r) { return r.status === 'passed'; }).length;
  const failed = results.filter(function (r) { return r.status === 'failed'; }).length;
  summary.summary = { total: results.length, passed: passed, failed: failed, fatal: !!fatal };
  fs.writeFileSync(RESULTS_PATH, JSON.stringify(summary, null, 2) + '\n');
  console.log('\nBrowser tests: ' + passed + ' passed, ' + failed + ' failed, ' + results.length + ' total' + (fatal ? ' (fatal error)' : ''));
  if (fatal) console.log(fatal);
  process.exit(failed === 0 && !fatal ? 0 : 1);
})();
