const test = require('node:test');
const assert = require('node:assert/strict');
const { loadEngine, baseContext } = require('./helpers/load-engine');

const E = loadEngine();

function cashbackContext(extra) {
  return baseContext(Object.assign({
    url: 'https://himalpay-rewards.example/claim',
    hostname: 'himalpay-rewards.example',
    title: 'HimalPay Cashback — Claim Rs 5,000',
    headings: ['You have a cashback of Rs 5,000'],
    buttons: ['Claim cashback'],
    labels: ['Enter the OTP you received'],
    textSample: 'HimalPay cashback offer. Limited time offer. Enter the OTP you received to claim your cashback.',
    sensitiveFields: [{ category: 'otp' }],
    sensitiveCategories: ['otp'],
    forms: [{
      index: 0, actionDeclared: 'https://secure-verify.example/collect', method: 'POST',
      destination: { valid: true, isExternal: true, isHTTPS: true, hostname: 'secure-verify.example', pathname: '/collect', method: 'POST', sameSite: false, protocol: 'https:', url: 'https://secure-verify.example/collect' },
      fieldCategories: ['otp'], submitLabels: ['Claim cashback']
    }]
  }, extra || {}));
}

// ---------------------------------------------------------------- risk bands
test('risk bands match the required 0-100 thresholds', function () {
  const cases = [
    [0, 'low'], [15, 'low'], [29, 'low'],
    [30, 'caution'], [45, 'caution'], [59, 'caution'],
    [60, 'high'], [79, 'high'],
    [80, 'critical'], [100, 'critical']
  ];
  cases.forEach(function (pair) {
    const band = E.SHIVAXScanner.getBand(pair[0]);
    assert.equal(band.id, pair[1], 'score ' + pair[0]);
  });
  assert.equal(E.SHIVAXScanner.getBand(-5).id, 'low');
  assert.equal(E.SHIVAXScanner.getBand(150).id, 'critical');
  ['low', 'caution', 'high', 'critical'].forEach(function (id) {
    const b = E.SHIVAXScanner.getBand(id === 'low' ? 0 : id === 'caution' ? 30 : id === 'high' ? 60 : 80);
    assert.ok(b.label && b.labelNe && /^#[0-9a-f]{6}$/i.test(b.color), 'band has label, Nepali label and colour');
  });
});

// ---------------------------------------------------------------- URL analysis
test('URL analysis: HTTPS alone never proves legitimacy and unknown stays unknown', function () {
  const ok = E.SHIVAXScanner.analyzeURL('https://google.com/');
  assert.equal(ok.isHTTPS, true);
  assert.equal(ok.isKnownSafe, true);

  const lookalike = E.SHIVAXScanner.analyzeURL('https://google.com.secure-login.xyz/account');
  assert.equal(lookalike.isHTTPS, true);
  assert.equal(lookalike.isKnownSafe, false, 'an HTTPS lookalike is not on the trusted list');
  assert.equal(lookalike.hasSuspiciousTLD, true);
  assert.equal(lookalike.isKnownMalicious, false, 'lookalike is not on the demo malicious list, only indicators fire');

  const http = E.SHIVAXScanner.analyzeURL('http://example.com/');
  assert.equal(http.isHTTPS, false);
  const ip = E.SHIVAXScanner.analyzeURL('http://192.168.1.10/login');
  assert.equal(ip.isIP, true);
  const shortener = E.SHIVAXScanner.analyzeURL('https://bit.ly/abc123');
  assert.equal(shortener.isShortener, true);
  const at = E.SHIVAXScanner.analyzeURL('https://trusted.example@evil-lookalike.xyz/');
  assert.equal(at.hasAtSymbol, true);
  const known = E.SHIVAXScanner.analyzeURL('https://secure-paypal.com/login');
  assert.equal(known.isKnownMalicious, true);
});

// ---------------------------------------------------------------- intents
test('supported user actions are recognized from page wording', function () {
  const cases = [
    ['receive_money', 'Accept the transfer of Rs 5,000 into your wallet'],
    ['claim_cashback', 'Claim your cashback of Rs 500 today'],
    ['login', 'Log in to your account'],
    ['make_payment', 'Complete the payment to confirm your order'],
    ['reset_password', 'Reset your password'],
    ['register_device', 'Register this new device to continue'],
    ['update_kyc', 'Update your KYC now'],
    ['claim_prize', 'You won a prize! Claim your prize now'],
    ['request_refund', 'Request a refund for your order']
  ];
  cases.forEach(function (pair) {
    const ctx = baseContext({ title: pair[1], textSample: pair[1] });
    const result = E.SHIVAXIntentEngine.analyze(ctx);
    assert.equal(result.intent.expectedId, pair[0], pair[0] + ' from: ' + pair[1]);
    assert.equal(result.intent.uncertain, false);
  });

  // Nepali KYC wording, including "अद्यावधिक".
  const ne = E.SHIVAXIntentEngine.analyze(baseContext({ title: 'केवाईसी अद्यावधिक गर्नुहोस्' }));
  assert.equal(ne.intent.expectedId, 'update_kyc');

  // No recognizable action: the engine must stay uncertain instead of guessing.
  const unclear = E.SHIVAXIntentEngine.analyze(baseContext({ title: 'Welcome', textSample: 'Learn more about our products and services.' }));
  assert.equal(unclear.intent.expectedId, null);
  assert.equal(unclear.intent.uncertain, true);
  assert.equal(unclear.intent.confidence, 'low');
});

// ---------------------------------------------------------------- OTP prompts
test('OTP prompt and selectable purposes match the required wording', function () {
  assert.deepEqual(Array.from(E.SHIVAXIntentRules.OTP_PURPOSES.map(function (p) { return p.id; })),
    ['login', 'payment', 'password_reset', 'device_registration', 'account_linking', 'other', 'unsure']);
  assert.deepEqual(Array.from(E.SHIVAXIntentRules.OTP_PURPOSES.map(function (p) { return p.label; })),
    ['Login', 'Payment', 'Password reset', 'Device registration', 'Account linking', 'Other', 'I am unsure']);
  const prompts = E.SHIVAXIntentEngine.analyze(cashbackContext()).prompts;
  assert.equal(prompts.otpQuestion.en, 'What does your verification message say this code is for?');
  assert.ok(prompts.otpQuestion.ne.length > 5);
  assert.ok(/never/i.test(prompts.otpPrivacyNote.en));
  E.SHIVAXIntentRules.OTP_PURPOSES.forEach(function (p) {
    assert.ok(p.labelNe && p.labelNe.length > 0, 'purpose has a Nepali label: ' + p.id);
  });
});

// ---------------------------------------------------------------- OTP matrix
test('OTP authorization matrix: verdict, points, seriousness and voice line for every pair', function () {
  const A = E.SHIVAXAuthorization;
  const R = E.SHIVAXIntentRules;
  const pointMap = { ok: 0, unclear: 0, caution: 12, high: 30, critical: 45 };
  Object.keys(R.OTP_MATRIX).forEach(function (intentId) {
    ['login', 'payment', 'password_reset', 'device_registration', 'account_linking', 'other'].forEach(function (purposeId) {
      const res = A.evaluateOtp(intentId, purposeId);
      const expected = R.OTP_MATRIX[intentId][purposeId];
      assert.equal(res.established, true, intentId + '/' + purposeId);
      assert.equal(res.verdict, expected, intentId + '/' + purposeId);
      assert.equal(res.points, pointMap[expected]);
      assert.equal(res.serious, expected === 'high' || expected === 'critical');
      assert.ok(res.headline.en && res.headline.ne && res.explanation.en && res.explanation.ne);
      assert.ok(res.consequence.en && res.consequence.ne && res.recommendation.en && res.recommendation.ne);
      if (expected === 'ok') assert.equal(res.voice, null, 'no warning voice when purpose matches');
      else assert.ok(res.voice && res.voice.en && res.voice.ne, 'mismatch has a bilingual voice line');
    });
  });
});

test('OTP purpose is never assumed when it is missing, unsure or unknown', function () {
  const A = E.SHIVAXAuthorization;
  [null, undefined, '', 'unsure'].forEach(function (purpose) {
    const res = A.evaluateOtp('claim_cashback', purpose);
    assert.equal(res.established, false, 'purpose ' + purpose);
    assert.equal(res.verdict, 'unclear');
    assert.equal(res.serious, false);
    assert.equal(res.points, 0);
    assert.match(res.headline.en, /could not establish what this code is for/i);
    assert.equal(A.VERDICT_RANK[res.verdict] > 0, true);
  });

  // No inferred goal yet: the engine must not claim what the code is for.
  const noGoal = A.evaluateOtp(null, 'password_reset');
  assert.equal(noGoal.established, false);
  assert.equal(noGoal.points, 0);
  assert.match(noGoal.headline.en, /tell shivax what you are trying to do first/i);

  // The selected purpose options are the only accepted values.
  assert.notEqual(A.evaluateOtp('claim_cashback', 'made_up_purpose').verdict, 'critical');
});

test('cashback + OTP: serious mismatch appears only after the user reports the code purpose', function () {
  const before = E.SHIVAXIntentEngine.analyze(cashbackContext());
  assert.equal(before.asksForOtp, true);
  assert.equal(before.authorization.otpEstablished, false);
  assert.equal(before.riskIndicators.some(function (r) { return r.id === 'otp_purpose_mismatch'; }), false);
  // The page-level alert may describe the observed mismatch, but the OTP object must
  // state that the purpose is not established and must not name a purpose.
  assert.match(before.authorization.otp.headline.en, /could not establish what this code is for/i);
  assert.ok(before.authorization.headline.en.length > 0);
  assert.doesNotMatch(before.authorization.headline.en, /resetting your password|for a payment|device registration/i);

  const after = E.SHIVAXIntentEngine.analyze(cashbackContext(), { otpPurposeId: 'password_reset' });
  assert.equal(after.intent.expectedId, 'claim_cashback');
  assert.equal(after.authorization.established, true);
  assert.equal(after.authorization.verdict, 'critical');
  assert.equal(after.authorization.serious, true);
  const ind = after.riskIndicators.find(function (r) { return r.id === 'otp_purpose_mismatch'; });
  assert.ok(ind, 'mismatch adds an intent indicator');
  assert.equal(ind.points, 45);
  assert.match(after.authorization.voice.en, /claiming cashback/i);
  assert.match(after.authorization.voice.en, /resetting your password/i);
  assert.match(after.authorization.voice.en, /cancelling this request/i);
  assert.ok(after.authorization.voice.ne.length > 10);
  assert.match(after.authorization.consequence.en, /take over your account/i);
  assert.match(after.authorization.recommendation.en, /cancelling this request/i);

  const unsure = E.SHIVAXIntentEngine.analyze(cashbackContext(), { otpPurposeId: 'unsure' });
  assert.equal(unsure.authorization.otpEstablished, false);
  assert.equal(unsure.riskIndicators.some(function (r) { return r.id === 'otp_purpose_mismatch'; }), false);
});

test('"Something else" confirms the goal but never produces an automatic ok', function () {
  const res = E.SHIVAXAuthorization.evaluateOtp('other', 'login');
  assert.equal(res.established, true);
  assert.equal(res.verdict, 'caution');
  assert.equal(res.serious, false);
  assert.ok(res.headline.ne.length > 0);

  const analysis = E.SHIVAXIntentEngine.analyze(cashbackContext({ sensitiveCategories: [] }), {
    userIntentId: 'other', otpPurposeId: 'login'
  });
  assert.equal(analysis.intent.expectedId, 'other');
  assert.equal(analysis.intent.confirmed, true);
  assert.equal(analysis.authorization.otpEstablished, true);
  assert.equal(analysis.authorization.verdict, 'caution');
  assert.equal(analysis.asksForOtp, false);
});

// ---------------------------------------------------------------- sensitive data
test('sensitive data expectations: normal flows are not flagged, mismatches are', function () {
  const A = E.SHIVAXAuthorization;
  const find = function (list, cat) { return list.find(function (x) { return x.category === cat; }); };

  assert.equal(A.evaluateSensitive('login', ['email', 'password', 'otp']).length, 0);
  assert.equal(A.evaluateSensitive('make_payment', ['payment_card', 'cvv', 'wallet_pin']).length, 0);
  assert.equal(A.evaluateSensitive('reset_password', ['password', 'otp']).length, 0);
  assert.equal(A.evaluateSensitive('update_kyc', ['citizenship', 'otp']).length, 0);

  const cashbackPassword = find(A.evaluateSensitive('claim_cashback', ['password']), 'password');
  assert.ok(cashbackPassword && cashbackPassword.serious === true);
  const cashbackOtp = find(A.evaluateSensitive('claim_cashback', ['otp']), 'otp');
  assert.equal(cashbackOtp.verdict, 'high');
  assert.equal(cashbackOtp.points, 30);
  const loginCard = find(A.evaluateSensitive('login', ['payment_card']), 'payment_card');
  assert.ok(loginCard && loginCard.verdict === 'high');
  assert.equal(A.evaluateSensitive(null, ['otp']).length, 0, 'no goal means no asserted sensitive mismatch');
});

// ---------------------------------------------------------------- manipulation
test('manipulation detector: English, Nepali and Romanized phrases with evidence', function () {
  const M = E.SHIVAXManipulationDetector;
  const en = M.analyze([{ source: 'text', text: 'Limited time offer! Claim your cashback now. Your account will be suspended in 2 hours.' }], {});
  assert.ok(en.distinctCategories >= 3, 'English text triggers several categories, got ' + en.distinctCategories);
  ['artificial_urgency', 'fake_rewards', 'account_suspension'].forEach(function (cat) {
    assert.ok(en.categories.some(function (c) { return c.id === cat; }), 'English category ' + cat);
  });
  assert.equal(en.combined, true);
  assert.ok(en.matches.length > 0);
  en.matches.forEach(function (m) {
    assert.ok(m.evidence && m.evidence.length > 0, 'match has highlighted evidence text');
    assert.ok(['en', 'ne', 'rom'].indexOf(m.language) !== -1);
  });
  assert.ok(en.noteEn && en.noteNe);

  const ne = M.analyze([{ source: 'text', text: 'तुरुन्तै गर्नुहोस्! तपाईंको खाता बन्द हुनेछ। पुरस्कार दाबी गर्नुहोस्।' }], {});
  assert.ok(ne.distinctCategories >= 2, 'Nepali text triggers several categories, got ' + ne.distinctCategories);
  assert.ok(ne.matches.some(function (m) { return m.language === 'ne'; }));
  assert.ok(ne.categories.every(function (c) { return c.labelNe && c.labelNe.length > 0; }));

  const rom = M.analyze([{ source: 'text', text: 'Turant garnuhos! Tapailai puraskar dabi garnuhos. Khata banda hunecha, shulka tirnuhos.' }], {});
  assert.ok(rom.distinctCategories >= 3, 'Romanized Nepali triggers several categories, got ' + rom.distinctCategories);
  assert.ok(rom.matches.some(function (m) { return m.language === 'rom'; }));
});

test('manipulation detector: an isolated phrase is weak evidence, never proof of fraud', function () {
  const M = E.SHIVAXManipulationDetector;
  const none = M.analyze([{ source: 'text', text: 'Welcome to our website. Learn more about our products and services.' }], {});
  assert.equal(none.matches.length, 0);
  assert.equal(none.distinctCategories, 0);
  assert.equal(none.score, 0);
  assert.equal(none.combined, false);

  // "pay now" and "send money" are normal wallet words and must not be flagged on their own.
  const wallet = M.analyze([{ source: 'text', text: 'Send money, pay bills and view your balance. Pay now from your wallet.' }], {});
  assert.equal(wallet.matches.length, 0, 'ordinary wallet wording is not pressure language');

  const single = M.analyze([{ source: 'text', text: 'Limited time offer on winter coats at our store.' }], {});
  assert.equal(single.distinctCategories, 1);
  assert.equal(single.combined, false);
  assert.ok(single.score <= 6, 'single phrase without sensitive context scores at most 6, got ' + single.score);
  assert.ok(single.score < 30, 'single phrase never reaches high risk');
});

// ---------------------------------------------------------------- unified scoring
test('unified risk score: bounded, explained, capped by group, and lists unchecked areas', function () {
  const analysis = E.SHIVAXIntentEngine.analyzeContext(cashbackContext(), { includeDemoBrands: false });
  const risk = analysis.risk;
  assert.ok(risk.score >= 0 && risk.score <= 100);
  assert.equal(risk.score, Math.round(risk.score));
  assert.equal(risk.level, risk.band.id);
  assert.equal(risk.level, E.SHIVAXScanner.getBand(risk.score).id);
  assert.ok(risk.awardedIndicators.length > 0);
  assert.ok(risk.checked.length > 0);
  assert.ok(risk.notChecked.length > 0, 'backend check is reported as not run');
  assert.ok(risk.notChecked.some(function (n) { return n.id === 'backend'; }));
  assert.ok(risk.summary.en.includes(String(risk.score)));
  assert.ok(risk.summary.ne.includes(String(risk.score)));
  assert.ok(risk.recommendedAction.en && risk.recommendedAction.ne);
  assert.ok(risk.positiveSignals.length > 0, 'HTTPS is listed as a positive observation only');

  // Every awarded indicator explains itself and never exceeds its own points.
  const explained = {};
  risk.awardedIndicators.forEach(function (ind) {
    assert.ok(ind.label && ind.labelNe && ind.explanation, 'indicator has bilingual label and explanation');
    assert.ok(ind.awardedPoints > 0 && ind.awardedPoints <= ind.points);
    assert.ok(!explained[ind.id], 'indicator counted once: ' + ind.id);
    explained[ind.id] = true;
  });

  // Score equals the sum of capped group totals; each group stays within its cap.
  let sum = 0;
  risk.groups.forEach(function (g) {
    const cap = E.SHIVAXConfig.GROUP_CAPS[g.id];
    assert.ok(g.total <= cap, 'group ' + g.id + ' total ' + g.total + ' <= cap ' + cap);
    sum += g.total;
  });
  assert.equal(risk.score, Math.min(100, Math.round(sum)));
});

test('cashback + OTP + external form end-to-end: high/critical, explained and actionable', function () {
  const analysis = E.SHIVAXIntentEngine.analyzeContext(cashbackContext(), { includeDemoBrands: false });
  assert.ok(['high', 'critical'].indexOf(analysis.risk.level) !== -1, 'risk level ' + analysis.risk.level);
  assert.ok(analysis.risk.score >= 60);
  assert.equal(analysis.destination.declaredRecipient.isExternal, true);
  assert.equal(analysis.destination.declaredRecipient.host, 'secure-verify.example');
  assert.equal(analysis.destination.networkVerification.status, 'not_verified');
  assert.ok(analysis.intentAnalysis.asksFor.some(function (c) { return c.id === 'otp'; }));

  // With a confirmed mismatch the seriousness is explicit and the recommendation is to cancel.
  const mismatch = E.SHIVAXIntentEngine.analyzeContext(cashbackContext(), { includeDemoBrands: false, userIntentId: 'claim_cashback', otpPurposeId: 'password_reset' });
  assert.equal(mismatch.authorization.serious, true);
  assert.ok(mismatch.risk.score >= analysis.risk.score, 'serious mismatch does not lower the score');
  assert.match(mismatch.risk.recommendedAction.en, /Cancel this request/i);
  assert.ok(['high', 'critical'].indexOf(mismatch.risk.level) !== -1, 'mismatch level ' + mismatch.risk.level + ' score ' + mismatch.risk.score);
  assert.ok(mismatch.risk.awardedIndicators.some(function (i) { return i.id === 'otp_purpose_mismatch'; }));
});

test('ordinary legitimate login page stays in the low risk band', function () {
  const legit = baseContext({
    url: 'https://wallet.himalpay.demo/login',
    hostname: 'wallet.himalpay.demo',
    protocol: 'https:',
    title: 'HimalPay Wallet — Log in',
    headings: ['Welcome back to HimalPay'],
    buttons: ['Log in'],
    labels: ['Email address', 'Password'],
    textSample: 'Log in to your wallet to send money, pay bills and view your balance. HimalPay never asks for your password or OTP by phone or message.',
    sensitiveFields: [{ category: 'email' }, { category: 'password' }],
    sensitiveCategories: ['email', 'password'],
    forms: [{
      index: 0, actionDeclared: '/login', method: 'POST',
      destination: { valid: true, isExternal: false, isHTTPS: true, hostname: 'wallet.himalpay.demo', pathname: '/login', method: 'POST', sameSite: true, protocol: 'https:', url: 'https://wallet.himalpay.demo/login' },
      fieldCategories: ['email', 'password'], submitLabels: ['Log in']
    }]
  });
  const analysis = E.SHIVAXIntentEngine.analyzeContext(legit, { includeDemoBrands: true });
  assert.equal(analysis.intentAnalysis.intent.expectedId, 'login');
  assert.equal(analysis.intentAnalysis.authorization.otpQuestionAsked, false);
  assert.ok(analysis.risk.score < 30, 'legit login score ' + analysis.risk.score);
  assert.equal(analysis.risk.level, 'low');
  // Only weak address-shape observations (a "wallet" subdomain and /login path) may fire.
  analysis.risk.awardedIndicators.forEach(function (ind) {
    assert.ok(['suspicious_keyword', 'suspicious_path'].indexOf(ind.id) !== -1, 'unexpected indicator on legit login: ' + ind.id);
    assert.ok(ind.points <= 6);
  });
  assert.equal(analysis.risk.awardedIndicators.some(function (ind) { return ind.group === 'intent' || ind.group === 'brand' || ind.group === 'content'; }), false);
  assert.ok(analysis.risk.positiveSignals.some(function (p) { return p.id === 'https'; }));
});

test('demo brands are only used when includeDemoBrands is enabled', function () {
  const claim = { title: 'HimalPay Cashback', hostname: 'himalpay-rewards.example' };
  const real = E.SHIVAXAnalyzer.detectBrandMismatch(claim.title, claim.title, claim.hostname, {});
  const demo = E.SHIVAXAnalyzer.detectBrandMismatch(claim.title, claim.title, claim.hostname, { includeDemoBrands: true });
  assert.equal(real.length, 0);
  assert.ok(demo.length > 0);
  assert.equal(demo[0].brand, 'HimalPay');
});

// ---------------------------------------------------------------- context classifier
test('field classifier uses metadata only and classifies sensitive categories', function () {
  const C = E.SHIVAXContextAnalyzer;
  const cases = [
    [{ type: 'text', name: 'otp', placeholder: '6-digit code' }, 'otp'],
    [{ type: 'text', name: 'x', labelText: 'Enter OTP you received' }, 'otp'],
    [{ type: 'text', autocomplete: 'one-time-code', name: 'code' }, 'otp'],
    [{ type: 'password', name: 'cvv', labelText: 'CVV' }, 'cvv'],
    [{ type: 'text', name: 'card_cvc', placeholder: 'CVC' }, 'cvv'],
    [{ type: 'password', name: 'password', labelText: 'Password' }, 'password'],
    [{ type: 'password', name: 'wallet_pin', labelText: 'Wallet PIN' }, 'wallet_pin'],
    [{ type: 'text', name: 'citizenship_number', labelText: 'नागरिकता नम्बर' }, 'citizenship'],
    [{ type: 'text', name: 'passport_no' }, 'passport'],
    [{ type: 'text', autocomplete: 'cc-number', name: 'card' }, 'payment_card'],
    [{ type: 'text', name: 'bank_account_number' }, 'bank_info'],
    [{ type: 'text', name: 'card_number' }, 'payment_card'],
    [{ type: 'email', name: 'email' }, 'email'],
    [{ type: 'hidden', name: 'otp' }, null],
    [{ type: 'submit', name: 'otp' }, null],
    // A value that looks like an OTP must never influence classification.
    [{ type: 'text', name: 'notes', value: 'otp 123456 password cvv' }, null]
  ];
  cases.forEach(function (pair) {
    assert.equal(C.classifyField(pair[0]), pair[1], JSON.stringify(pair[0]));
  });
  const meta = E.SHIVAXIntentRules.getSensitive('otp');
  assert.equal(meta.beforeTyping, true);
  assert.equal(E.SHIVAXIntentRules.getSensitive('email').beforeTyping, false);
});

// ---------------------------------------------------------------- destination
test('destination visualizer: declared recipient vs verified request, no secrets, no assumptions', function () {
  const D = E.SHIVAXDestination;
  const externalForm = {
    valid: true, isExternal: true, isHTTPS: true, hostname: 'secure-verify.example', pathname: '/collect', method: 'POST', sameSite: false, protocol: 'https:', url: 'https://secure-verify.example/collect?token=abc'
  };
  const model = D.build({
    url: 'https://shop.example.com/claim?session=secret#frag', hostname: 'shop.example.com', https: true,
    claimedBrands: [{ brand: 'HimalPay' }], sensitiveCategories: ['otp', 'payment_card'],
    forms: [{ fieldCategories: ['otp'], destination: externalForm }],
    intentId: 'claim_cashback'
  });
  assert.equal(model.currentWebsite.host, 'shop.example.com');
  assert.equal(model.currentWebsite.urlSanitized, 'https://shop.example.com/claim', 'query and fragment are stripped');
  assert.equal(model.claimedOrganization.name, 'HimalPay');
  assert.equal(model.claimedOrganization.verified, false);
  assert.equal(model.declaredRecipient.isExternal, true);
  assert.equal(model.declaredRecipient.host, 'secure-verify.example');
  assert.equal(model.declaredRecipient.transport, 'https');
  assert.equal(model.declaredRecipient.recognizedPaymentProcessor, false);
  assert.equal(model.networkVerification.status, 'not_verified');
  assert.ok(model.requestedInformation.some(function (c) { return c.id === 'otp'; }));
  assert.ok(model.riskIndicators.some(function (r) { return r.id === 'external_recipient'; }));
  assert.match(model.consequence.en, /could be/i, 'consequence is worded as a possibility');

  const sameSite = D.build({
    url: 'https://shop.example.com/login', hostname: 'shop.example.com', https: true,
    forms: [{ fieldCategories: ['password'], destination: { valid: true, isExternal: false, isHTTPS: true, hostname: 'shop.example.com', pathname: '/login', method: 'POST', sameSite: true, protocol: 'https:', url: 'https://shop.example.com/login' } }],
    sensitiveCategories: ['password']
  });
  assert.equal(sameSite.declaredRecipient.isExternal, false);
  assert.equal(sameSite.riskIndicators.some(function (r) { return r.id === 'external_recipient'; }), false);

  // A recognized payment processor is informational only, never "safe".
  const processor = D.build({
    url: 'https://shop.example.com/pay', hostname: 'shop.example.com', https: true, sensitiveCategories: ['payment_card'],
    forms: [{ fieldCategories: ['payment_card'], destination: { valid: true, isExternal: true, isHTTPS: true, hostname: 'checkout.stripe.com', pathname: '/pay', method: 'POST', sameSite: false, protocol: 'https:', url: 'https://checkout.stripe.com/pay' } }]
  });
  assert.equal(processor.declaredRecipient.recognizedPaymentProcessor, true);
  assert.ok(processor.riskIndicators.some(function (r) { return r.id === 'external_recipient'; }), 'external is still shown');
  const info = processor.riskIndicators.find(function (r) { return r.id === 'recognized_processor'; });
  assert.ok(info && /not proof of safety/i.test(info.en));

  const htmlEn = D.renderFlowHTML(model, 'en');
  const htmlNe = D.renderFlowHTML(model, 'ne');
  [htmlEn, htmlNe].forEach(function (html) {
    assert.ok(html.includes('You') || html.includes('तपाईं'));
    assert.ok(html.includes('secure-verify.example'));
    assert.ok(/actual network request/i.test(html) || /वास्तविक नेटवर्क अनुरोध/.test(html));
    assert.ok(!html.includes('token=abc') && !html.includes('session=secret'), 'sanitized destination only');
  });
  // HTML injection in a hostname or brand is escaped.
  const evil = D.build({ url: 'https://x.example/', hostname: 'x.example', https: true, claimedBrands: [{ brand: '<img src=x onerror=alert(1)>' }], sensitiveCategories: ['otp'], forms: [] });
  const evilHtml = D.renderFlowHTML(evil, 'en');
  assert.ok(!evilHtml.includes('<img src=x'));
  assert.ok(evilHtml.includes('&lt;img'));
  assert.equal(D.sanitizeUrl('javascript:alert(1)'), '');
});

// ---------------------------------------------------------------- replay
test('Scam Replay: five stages, potential outcomes only, English and Nepali', function () {
  const analysis = E.SHIVAXIntentEngine.analyzeContext(cashbackContext(), { includeDemoBrands: false, userIntentId: 'claim_cashback', otpPurposeId: 'password_reset' });
  const en = E.SHIVAXReplay.build({ intentAnalysis: analysis.intentAnalysis, risk: analysis.risk, destination: analysis.destination }, 'en');
  assert.equal(en.stages.length, 5);
  assert.deepEqual(Array.from(en.stages.map(function (s) { return s.id; })), ['promise', 'request', 'destination', 'consequence', 'recovery']);
  assert.deepEqual(Array.from(en.stages.map(function (s) { return s.step; })), [1, 2, 3, 4, 5]);
  assert.match(en.stages[3].title, /Potential Outcome/i);
  assert.match(en.stages[3].disclaimer, /Simulation/i);
  assert.match(en.disclaimer, /potential, not measured/i);
  assert.match(en.controls.cancelSubmission, /Cancel/i);
  assert.match(en.controls.returnToSafety, /Return to safety/i);
  assert.match(en.controls.listen, /Listen/i);
  en.stages.forEach(function (stage) {
    assert.ok(stage.title && stage.body && stage.bullets.length > 0);
    stage.bullets.forEach(function (b) { assert.ok(b.en && b.ne); });
  });
  const stage4Text = en.stages[3].bullets.map(function (b) { return b.en; }).join(' ');
  assert.match(stage4Text, /Potential outcome/i);
  assert.match(stage4Text, /not measured results/i);
  assert.match(stage4Text, /Serious mismatch/i);

  const ne = E.SHIVAXReplay.build({ intentAnalysis: analysis.intentAnalysis, risk: analysis.risk, destination: analysis.destination }, 'ne');
  assert.equal(ne.language, 'ne');
  assert.ok(/[\u0900-\u097F]/.test(ne.stages[0].title), 'Nepali stage title uses Devanagari');
  assert.ok(/[\u0900-\u097F]/.test(ne.stages[4].title));
  assert.ok(ne.stages.every(function (s) { return s.bullets.every(function (b) { return /[\u0900-\u097F]/.test(b.ne); }); }));
  assert.equal(ne.stages.length, 5);
});

// ---------------------------------------------------------------- voice
test('voice assistant: no overlap, dedupe, mute, warning-only mode, fallback and replay', function () {
  const V = E.SHIVAXVoice;
  const spoken = [];
  let cancels = 0;
  const synth = {
    speak: function (u) { spoken.push(u); },
    cancel: function () { cancels++; },
    getVoices: function () { return [{ name: 'English One', lang: 'en-US' }, { name: 'Nepali One', lang: 'ne-NP' }]; }
  };
  const played = [];
  V.resetForTests();
  V.configure({
    muted: false, language: 'en', mode: 'warning-only', siteSummary: false,
    synth: synth, audioPlayer: function (file) { played.push(file); return true; }
  });
  try {
    const first = V.speak({ key: 'k1', en: 'You are claiming cashback, but the code is for resetting your password. I recommend cancelling this request.', ne: 'नेपाली पाठ', type: 'mismatch' });
    assert.equal(first.spoken, true);
    assert.equal(first.mode, 'speech-api');
    assert.equal(spoken.length, 1);
    assert.ok(cancels >= 1, 'previous speech is cancelled before a new one, so speech never overlaps');
    assert.equal(spoken[0].voice.name, 'English One');

    const dup = V.speak({ key: 'k1', en: 'same', ne: 'same', type: 'mismatch' });
    assert.equal(dup.spoken, false);
    assert.equal(dup.reason, 'duplicate');
    assert.equal(spoken.length, 1, 'the same announcement is not repeated');

    const ne = V.speak({ key: 'k2', en: 'English', ne: 'तपाईंको खाता जोखिममा छ', type: 'mismatch', lang: 'ne' });
    assert.equal(ne.mode, 'speech-api');
    assert.equal(ne.lang, 'ne');
    assert.equal(spoken[1].voice.name, 'Nepali One');

    const summary = V.speak({ key: 's1', en: 'Site summary', ne: 'सारांश', type: 'site-summary', lang: 'en' });
    assert.equal(summary.spoken, false);
    assert.equal(summary.reason, 'warning-only-mode');

    V.configure({ muted: true });
    const muted = V.speak({ key: 'k3', en: 'Should not play', ne: 'बज्दैन', type: 'warning' });
    assert.equal(muted.spoken, false);
    assert.equal(muted.reason, 'muted');
    V.configure({ muted: false });

    // No Nepali voice available: fall back to bundled English audio clip; Nepali text stays on screen.
    synth.getVoices = function () { return [{ name: 'English One', lang: 'en-US' }]; };
    const fallback = V.speak({ key: 'k4', en: 'English text', ne: 'नेपाली पाठ यहाँ देखिन्छ', type: 'mismatch', lang: 'ne' });
    assert.equal(fallback.mode, 'audio-fallback');
    assert.equal(fallback.fallbackTextLang, 'en');
    assert.equal(fallback.file, 'voice-mismatch-en.mp3');
    assert.equal(played[played.length - 1], 'voice-mismatch-en.mp3');

    // No speech synthesis at all: audio fallback still works.
    V.configure({ synth: null });
    const offline = V.speak({ key: 'k5', en: 'Offline warning', ne: 'अफलाइन चेतावनी', type: 'warning', lang: 'en' });
    assert.equal(offline.spoken, true);
    assert.equal(offline.mode, 'audio-fallback');
    assert.equal(offline.file, 'voice-warning-en.mp3');

    const replayed = V.replayLast();
    assert.equal(replayed.spoken, true, 'manual replay always works');
    const safety = V.speak({ key: 'k6', en: 'Safe', ne: 'सुरक्षित', type: 'safe' });
    assert.equal(safety.file, 'voice-safe-en.mp3');

    V.configure({ siteSummary: true });
    synth.getVoices = function () { return [{ name: 'English One', lang: 'en-US' }]; };
    V.configure({ synth: synth });
    const summaryAllowed = V.speak({ key: 's2', en: 'Short summary', ne: 'छोटो सारांश', type: 'site-summary', lang: 'en' });
    assert.equal(summaryAllowed.spoken, true);
  } finally {
    V.resetForTests();
  }
});

test('voice message builder explains what happened, why it matters and what to do next', function () {
  const analysis = E.SHIVAXIntentEngine.analyzeContext(cashbackContext(), { includeDemoBrands: false, userIntentId: 'claim_cashback', otpPurposeId: 'password_reset' });
  const msg = E.SHIVAXVoice.buildMessage(analysis, 'en', 'mismatch');
  assert.match(msg, /claiming cashback/i);
  assert.match(msg, /resetting your password/i);
  assert.match(msg, /cancelling this request/i);
  const neMsg = E.SHIVAXVoice.buildMessage(analysis, 'ne', 'mismatch');
  assert.ok(/[\u0900-\u097F]/.test(neMsg));
});
