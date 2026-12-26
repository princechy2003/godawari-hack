#!/usr/bin/env node
// Trains the SHIVAX local text model and evaluates it on the held-out split.
// Algorithm: logistic regression over word + character trigram features.
// Deterministic: full-batch gradient descent, no random numbers.
// Run: node ml/train.js
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const datasetPath = path.join(__dirname, 'dataset.json');
if (!fs.existsSync(datasetPath)) {
  console.error('dataset.json not found. Run: node ml/build-dataset.js');
  process.exit(1);
}
const dataset = JSON.parse(fs.readFileSync(datasetPath, 'utf8'));
const SHIVAXAI = require('../engine/ai-model.js');

const HYPER = {
  maxVocab: 2500,
  minDf: 2,
  epochs: 800,
  learningRate: 0.6,
  l2: 0.01,
  threshold: 0.5
};

const train = dataset.examples.filter(function (e) { return e.split === 'train'; });
const test = dataset.examples.filter(function (e) { return e.split === 'test'; });

// Vocabulary is built ONLY from training examples (prevents test leakage).
const df = Object.create(null);
const trainFeatures = train.map(function (ex) {
  const f = SHIVAXAI.extractFeatures(ex.text);
  Object.keys(f).forEach(function (k) { df[k] = (df[k] || 0) + 1; });
  return f;
});
const vocab = Object.keys(df)
  .filter(function (k) { return df[k] >= HYPER.minDf; })
  .sort(function (a, b) { return df[b] - df[a] || (a < b ? -1 : 1); })
  .slice(0, HYPER.maxVocab);
const vocabSet = Object.create(null);
vocab.forEach(function (k) { vocabSet[k] = true; });

const index = Object.create(null);
vocab.forEach(function (k, i) { index[k] = i; });

function toVector(features) {
  const keys = Object.keys(features).filter(function (k) { return vocabSet[k]; });
  return keys.map(function (k) { return index[k]; });
}

const X = trainFeatures.map(toVector);
const Y = train.map(function (e) { return e.label === 'scam' ? 1 : 0; });

const weights = new Float64Array(vocab.length);
let bias = Math.log((Y.reduce(function (a, b) { return a + b; }, 0) + 1) / (Y.length - Y.reduce(function (a, b) { return a + b; }, 0) + 1));

function sigmoid(z) {
  if (z >= 0) { const e = Math.exp(-z); return 1 / (1 + e); }
  const e = Math.exp(z);
  return e / (1 + e);
}

for (let epoch = 0; epoch < HYPER.epochs; epoch++) {
  const grad = new Float64Array(vocab.length);
  let gradBias = 0;
  for (let i = 0; i < X.length; i++) {
    let z = bias;
    for (let j = 0; j < X[i].length; j++) z += weights[X[i][j]];
    const p = sigmoid(z);
    const err = p - Y[i];
    gradBias += err;
    for (let j = 0; j < X[i].length; j++) grad[X[i][j]] += err;
  }
  const n = X.length;
  for (let k = 0; k < weights.length; k++) {
    weights[k] -= HYPER.learningRate * (grad[k] / n + HYPER.l2 * weights[k]);
  }
  bias -= HYPER.learningRate * (gradBias / n);
}

const model = {
  name: 'shivax-intent-ai',
  version: '1.0.0',
  algorithm: 'logistic-regression-word-char-trigram',
  createdAt: '2026-12-26',
  threshold: HYPER.threshold,
  bias: Number(bias.toFixed(6)),
  features: {},
  hyperparameters: HYPER,
  dataset: {
    version: dataset.version,
    sha256Examples: dataset.sha256Examples,
    trainCount: train.length,
    testCount: test.length,
    groupWiseSplit: true
  },
  limitations: [
    'Advisory only. Not a verdict and not a measured probability of fraud.',
    'Trained on a small reviewed dataset (about 100 examples) with English, Nepali and Romanized Nepali text.',
    'May miss new scam wording and may misclassify unusual legitimate wording.',
    'Nepali training data is limited. Evaluate independently before relying on it.'
  ]
};
vocab.forEach(function (k, i) { model.features[k] = Number(weights[i].toFixed(6)); });

// Evaluate on the held-out test split using the real runtime predictor.

SHIVAXAI.MODEL = null;
SHIVAXAI.load(model);

function metricsFor(list) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  const latencies = [];
  list.forEach(function (ex) {
    const t0 = process.hrtime.bigint();
    const out = SHIVAXAI.predict(ex.text);
    const t1 = process.hrtime.bigint();
    latencies.push(Number(t1 - t0) / 1e6);
    const predictedScam = out.probability >= model.threshold;
    const actualScam = ex.label === 'scam';
    if (predictedScam && actualScam) tp++;
    else if (predictedScam && !actualScam) fp++;
    else if (!predictedScam && actualScam) fn++;
    else tn++;
  });
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 = precision + recall > 0 ? 2 * precision * recall / (precision + recall) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
  const fnr = fn + tp > 0 ? fn / (fn + tp) : 0;
  const accuracy = (tp + tn) / Math.max(1, list.length);
  latencies.sort(function (a, b) { return a - b; });
  const avg = latencies.reduce(function (a, b) { return a + b; }, 0) / Math.max(1, latencies.length);
  const p95 = latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95))] || 0;
  return {
    count: list.length, tp: tp, fp: fp, tn: tn, fn: fn,
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1: Number(f1.toFixed(4)),
    falsePositiveRate: Number(fpr.toFixed(4)),
    falseNegativeRate: Number(fnr.toFixed(4)),
    accuracy: Number(accuracy.toFixed(4)),
    latencyMs: { avg: Number(avg.toFixed(4)), p95: Number(p95.toFixed(4)) }
  };
}

function groupBy(list, key) {
  const map = {};
  list.forEach(function (ex) { (map[ex[key]] = map[ex[key]] || []).push(ex); });
  return map;
}

const testMetrics = metricsFor(test);
const trainMetrics = metricsFor(train);
const byOrigin = {};
Object.keys(groupBy(test, 'origin')).forEach(function (k) { byOrigin[k] = metricsFor(groupBy(test, 'origin')[k]); });
const byLang = {};
Object.keys(groupBy(test, 'lang')).forEach(function (k) { byLang[k] = metricsFor(groupBy(test, 'lang')[k]); });
const byLabel = {};
Object.keys(groupBy(test, 'label')).forEach(function (k) { byLabel[k] = metricsFor(groupBy(test, 'label')[k]); });

// Write model as a classic script so the extension, demo and tests load it synchronously.
const modelJson = JSON.stringify(model, null, 2);
const modelJs = '// AUTO-GENERATED by ml/train.js. Do not edit by hand.\n' +
  '// SHIVAX local text model (advisory only). See docs/AI_MODEL.md.\n' +
  'const SHIVAX_AI_MODEL = ' + modelJson + ';\n' +
  'if (typeof module !== \'undefined\' && module.exports) { module.exports = SHIVAX_AI_MODEL; }\n';
const modelPath = path.join(__dirname, '..', 'engine', 'model', 'shivax-ai-model.js');
fs.writeFileSync(modelPath, modelJs);

const modelHash = crypto.createHash('sha256').update(modelJson).digest('hex');
const metrics = {
  generatedAt: new Date().toISOString(),
  modelVersion: model.version,
  modelSha256: modelHash,
  datasetSha256: dataset.sha256Examples,
  split: { train: train.length, test: test.length, groupWise: true },
  heldOutTest: testMetrics,
  trainingFit: trainMetrics,
  heldOutByOrigin: byOrigin,
  heldOutByLanguage: byLang,
  heldOutByLabel: byLabel,
  latencyNote: 'Measured in Node.js on this machine during evaluation. Browser latency depends on the device.',
  warnings: [
    'Small dataset. Metrics are estimates on a small held-out set and can change with more data.',
    'Evaluate independently before relying on this model.'
  ]
};
fs.writeFileSync(path.join(__dirname, 'metrics.json'), JSON.stringify(metrics, null, 2));
fs.writeFileSync(path.join(__dirname, 'model-card.json'), JSON.stringify({
  name: model.name, version: model.version, algorithm: model.algorithm,
  features: vocab.length, bias: model.bias, threshold: model.threshold,
  datasetVersion: dataset.version, datasetSha256: dataset.sha256Examples,
  limitations: model.limitations
}, null, 2));

console.log('Model written: ' + modelPath + ' (' + Object.keys(model.features).length + ' features)');
console.log('Held-out test metrics:');
console.log(JSON.stringify(testMetrics, null, 2));
console.log('By language:');
console.log(JSON.stringify(byLang, null, 2));
console.log('By origin:');
console.log(JSON.stringify(byOrigin, null, 2));
