// Local AI model tests: reproducibility of recorded metrics from the bundled
// model, dataset hygiene, explainability, advisory cap and no remote inference.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { loadEngine, ROOT } = require('./helpers/load-engine');

const E = loadEngine();
const dataset = JSON.parse(fs.readFileSync(path.join(ROOT, 'ml', 'dataset.json'), 'utf8'));
const metrics = JSON.parse(fs.readFileSync(path.join(ROOT, 'ml', 'metrics.json'), 'utf8'));
const modelCard = JSON.parse(fs.readFileSync(path.join(ROOT, 'ml', 'model-card.json'), 'utf8'));
const modelFile = fs.readFileSync(path.join(ROOT, 'engine', 'model', 'shivax-ai-model.js'), 'utf8');
const modelJsonText = modelFile.slice(modelFile.indexOf('const SHIVAX_AI_MODEL = ') + 'const SHIVAX_AI_MODEL = '.length, modelFile.lastIndexOf(';\nif (typeof module'));
const bundledModel = JSON.parse(modelJsonText);

function normalized(s) { return String(s).toLowerCase().replace(/\s+/g, ' ').trim(); }

test('dataset: counts, fields, origins and group-wise split have no leakage', function () {
  assert.equal(dataset.examples.length, dataset.stats.total);
  assert.equal(dataset.examples.length, 137);
  const train = dataset.examples.filter(function (e) { return e.split === 'train'; });
  const testSet = dataset.examples.filter(function (e) { return e.split === 'test'; });
  assert.equal(train.length, dataset.stats.train);
  assert.equal(testSet.length, dataset.stats.test);
  assert.equal(train.length, 95);
  assert.equal(testSet.length, 42);

  const count = function (list, key, value) { return list.filter(function (e) { return e[key] === value; }).length; };
  assert.equal(count(dataset.examples, 'label', 'legit'), dataset.stats.legit);
  assert.equal(count(dataset.examples, 'label', 'scam'), dataset.stats.scam);
  ['en', 'ne', 'rom'].forEach(function (lang) {
    assert.equal(count(dataset.examples, 'lang', lang), dataset.stats.byLang[lang], 'language count ' + lang);
  });
  const origins = new Set(dataset.examples.map(function (e) { return e.origin; }));
  assert.deepEqual(Array.from(origins).sort(), ['curated_public', 'synthetic'], 'synthetic and curated examples are labelled separately');
  Object.keys(dataset.stats.byOrigin).forEach(function (origin) {
    assert.equal(count(dataset.examples, 'origin', origin), dataset.stats.byOrigin[origin], 'origin count ' + origin);
  });

  const ids = new Set();
  dataset.examples.forEach(function (e) {
    assert.ok(e.id && !ids.has(e.id), 'unique id: ' + e.id);
    ids.add(e.id);
    assert.ok(e.group && e.category && e.text && e.text.length > 5);
    assert.ok(['legit', 'scam'].includes(e.label));
    assert.ok(['train', 'test'].includes(e.split));
    assert.ok(['en', 'ne', 'rom'].includes(e.lang));
    assert.ok(['synthetic', 'curated_public'].includes(e.origin));
  });

  // Group-wise split: a group never appears on both sides.
  const trainGroups = new Set(train.map(function (e) { return e.group; }));
  const testGroups = new Set(testSet.map(function (e) { return e.group; }));
  testGroups.forEach(function (g) { assert.ok(!trainGroups.has(g), 'test group leaked into train: ' + g); });
  assert.equal(trainGroups.size + testGroups.size, dataset.stats.groups);

  // No identical wording across splits.
  const trainTexts = new Set(train.map(function (e) { return normalized(e.text); }));
  testSet.forEach(function (e) {
    assert.ok(!trainTexts.has(normalized(e.text)), 'held-out text appears in training: ' + e.id);
  });

  // Notes must state that no private data is included.
  assert.match(dataset.notes, /No private messages or real personal data/i);
});

test('model bundle: versioned, intact and matches the recorded hash', function () {
  assert.equal(bundledModel.name, 'shivax-intent-ai');
  assert.equal(bundledModel.version, metrics.modelVersion);
  assert.equal(bundledModel.version, modelCard.version);
  assert.equal(bundledModel.algorithm, 'logistic-regression-word-char-trigram');
  assert.equal(bundledModel.dataset.trainCount, dataset.stats.train);
  assert.equal(bundledModel.dataset.testCount, dataset.stats.test);
  assert.equal(bundledModel.dataset.groupWiseSplit, true);
  assert.equal(bundledModel.threshold, 0.5);
  assert.ok(typeof bundledModel.bias === 'number');

  const hash = crypto.createHash('sha256').update(modelJsonText).digest('hex');
  assert.equal(hash, metrics.modelSha256, 'bundled model hash matches ml/metrics.json');
  assert.ok(Object.keys(bundledModel.features).length <= bundledModel.hyperparameters.maxVocab);
  assert.equal(modelCard.features, Object.keys(bundledModel.features).length);
  assert.ok(bundledModel.limitations.length >= 3 && /advisory/i.test(bundledModel.limitations.join(' ')));
  assert.ok(Array.isArray(metrics.warnings) && metrics.warnings.length >= 2);
});

test('re-evaluating the bundled model on the held-out split reproduces the recorded metrics', function () {
  assert.equal(E.SHIVAXAI.isAvailable(), true);
  const testSet = dataset.examples.filter(function (e) { return e.split === 'test'; });
  let tp = 0, fp = 0, tn = 0, fn = 0;
  testSet.forEach(function (ex) {
    const out = E.SHIVAXAI.predict(ex.text);
    assert.equal(out.available, true);
    const predictedScam = out.probability >= bundledModel.threshold;
    const actualScam = ex.label === 'scam';
    if (predictedScam && actualScam) tp++;
    else if (predictedScam && !actualScam) fp++;
    else if (!predictedScam && actualScam) fn++;
    else tn++;
  });
  const recorded = metrics.heldOutTest;
  assert.equal(testSet.length, recorded.count);
  assert.equal(tp, recorded.tp, 'true positives');
  assert.equal(fp, recorded.fp, 'false positives');
  assert.equal(tn, recorded.tn, 'true negatives');
  assert.equal(fn, recorded.fn, 'false negatives');
  const precision = Number((tp / Math.max(1, tp + fp)).toFixed(4));
  const recall = Number((tp / Math.max(1, tp + fn)).toFixed(4));
  const f1 = Number((2 * precision * recall / Math.max(1e-9, precision + recall)).toFixed(4));
  const fpr = Number((fp / Math.max(1, fp + tn)).toFixed(4));
  const fnr = Number((fn / Math.max(1, fn + tp)).toFixed(4));
  const accuracy = Number(((tp + tn) / testSet.length).toFixed(4));
  assert.equal(precision, recorded.precision);
  assert.equal(recall, recorded.recall);
  assert.equal(f1, recorded.f1);
  assert.equal(fpr, recorded.falsePositiveRate);
  assert.equal(fnr, recorded.falseNegativeRate);
  assert.equal(accuracy, recorded.accuracy);

  // Small-sample quality gates. These are honest floors for this dataset, not universal claims.
  assert.ok(recorded.precision >= 0.7);
  assert.ok(recorded.recall >= 0.75);
  assert.ok(recorded.f1 >= 0.75);
  assert.ok(recorded.falsePositiveRate <= 0.25);
  assert.ok(recorded.falseNegativeRate <= 0.25);
});

test('inference is local, deterministic, explainable and bounded in latency', function () {
  const text = 'Congratulations! Claim your cashback now. Share the OTP you received to release your reward.';
  const a = E.SHIVAXAI.predict(text);
  const b = E.SHIVAXAI.predict(text);
  assert.equal(a.available, true);
  assert.equal(a.advisory, true);
  assert.equal(a.probability, b.probability, 'deterministic output');
  assert.ok(a.probability >= 0 && a.probability <= 1);
  assert.ok(a.probability > 0.5, 'clear scam wording scores above the threshold');
  assert.equal(a.label, 'scam_pattern');
  assert.ok(a.contributions.length > 0 && a.contributions.length <= 8);
  a.contributions.forEach(function (c) {
    assert.ok(c.feature.startsWith('w:') || c.feature.startsWith('c:'));
    assert.equal(typeof c.weight, 'number');
    assert.equal(c.weight, bundledModel.features[c.feature], 'explanation shows the real model weight');
  });
  assert.equal(a.note, 'Advisory local model output. Not a verdict and not a measured fraud probability.');
  assert.ok(a.inferenceMs >= 0 && a.inferenceMs < 250, 'inference latency in ms: ' + a.inferenceMs);

  const benign = E.SHIVAXAI.predict('Welcome to Sunrise Bank online banking. Sign in with your username and password.');
  assert.ok(benign.probability < 0.5, 'benign login wording stays below the threshold');
  assert.equal(benign.label, 'legit_pattern');

  // Empty input is handled without throwing.
  const empty = E.SHIVAXAI.predict('');
  assert.ok(empty.available && empty.probability >= 0 && empty.probability <= 1);

  // Without the bundled model, inference returns an explicit unavailable result.
  const bare = loadEngine({ files: ['engine/ai-model.js'] });
  assert.equal(bare.SHIVAXAI.isAvailable(), false);
  const unavailable = bare.SHIVAXAI.predict('text');
  assert.equal(unavailable.available, false);
  assert.ok(unavailable.reason);
});

test('AI output is advisory only: capped at 10 points and never required', function () {
  const noAi = E.SHIVAXScanner.getRiskScore({
    url: 'https://example.com/', pageAnalysis: null, backend: null, manipulation: null, intent: null, ai: null
  });
  const withAi = E.SHIVAXScanner.getRiskScore({
    url: 'https://example.com/', pageAnalysis: null, backend: null, manipulation: null, intent: null,
    ai: { available: true, probability: 0.999, label: 'scam_pattern', modelVersion: '1.0.0' }
  });
  const aiGroup = withAi.groups.find(function (g) { return g.id === 'ai_advisory'; });
  assert.ok(aiGroup, 'AI advisory group is present');
  assert.ok(aiGroup.total <= 10, 'AI points are capped at 10, got ' + aiGroup.total);
  assert.ok(withAi.score - noAi.score <= 10);
  const indicator = withAi.awardedIndicators.find(function (i) { return i.group === 'ai_advisory'; });
  assert.ok(indicator && /advisory|model/i.test(indicator.label));
  assert.ok(/not.*verdict|advisory/i.test(indicator.explanation) || /advisory/i.test(indicator.explanation));
  // No AI output means no points and no error.
  assert.equal(noAi.groups.some(function (g) { return g.id === 'ai_advisory' && g.total > 0; }), false);
});

test('no remote inference: AI code and model contain no network or credential references', function () {
  const aiCode = fs.readFileSync(path.join(ROOT, 'engine', 'ai-model.js'), 'utf8');
  const stripped = aiCode.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
  assert.ok(!/\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|api[_-]?key|https?:\/\//i.test(stripped), 'ai-model.js is fully local');
  assert.ok(!/https?:\/\/|api[_-]?key|openai|anthropic/i.test(modelJsonText), 'model bundle has no endpoints or keys');
  assert.ok(!/require\(|import\s/.test(stripped), 'no runtime dependency in ai-model.js');
  // Feature extraction is the single shared implementation (no duplicated inference code).
  const trainer = fs.readFileSync(path.join(ROOT, 'ml', 'train.js'), 'utf8');
  assert.ok(trainer.includes("require('../engine/ai-model.js')"), 'trainer uses the same runtime feature extractor and predictor');
});
