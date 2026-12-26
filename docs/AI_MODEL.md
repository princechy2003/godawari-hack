# Local AI model

## 1. Purpose and limits

The local model is a **small advisory text classifier**. It estimates whether visible
page wording looks like a scam pattern. It is not a verdict, not a probability of fraud
and not required for any protection feature. Its contribution to the risk score is
capped at **10 points**.

Everything runs in the browser. There are no API keys, no remote inference calls and no
runtime dependencies.

## 2. Model

| Property | Value |
| --- | --- |
| Name / version | `shivax-intent-ai` 1.0.0 |
| Algorithm | Logistic regression over sparse text features |
| Features | 782: word tokens (`w:`) and character trigrams (`c:`) with a minimum document frequency |
| Bias | -2.139755 |
| Threshold | 0.5 |
| Model bundle | `engine/model/shivax-ai-model.js` (sha256 `47651ccea3eed635947dce9d6245fac2374564ef4daa8fe7f5dd58342059731a`) |
| Runtime | `engine/ai-model.js` (feature extraction, prediction, top contributions) |
| Trainer | `ml/train.js` (imports the same feature extractor and predictor) |

Prediction returns `{ available, probability, label, contributions, inferenceMs, modelVersion, note }`.
`contributions` lists up to 8 features with their real model weights. The popup shows
the probability, model version, inference time and top tokens.

## 3. Dataset

`ml/dataset.json` is built by `ml/build-dataset.js` from a reviewed phrase set.

| Split | Examples |
| --- | --- |
| Total | 137 |
| Train | 95 |
| Held-out test | 42 |
| Legit / scam | 71 / 66 |
| Groups | 71 (group-wise split: no group and no identical text on both sides) |
| Origin: synthetic / curated_public | 96 / 41 |
| Language: English / Nepali / Romanized Nepali | 58 / 59 / 20 |

Categories include legitimate banking and wallet messages, normal authentication flows,
suspicious reward offers, phishing, brand impersonation, OTP manipulation, fake refunds
and Nepali or Romanized scam wording. `origin` distinguishes synthetic examples from
reviewed public-pattern examples. The dataset notes state that it contains no private
messages or real personal data. The test suite checks counts, fields and group-wise
leakage on every run.

## 4. Training and reproducibility

```bash
npm run train     # node ml/build-dataset.js && node ml/train.js
```

- Deterministic split by group hash (no random seed state).
- Fixed number of epochs, L2 regularization, learning rate from `ml/train.js`.
- Writes `ml/dataset.json`, `ml/metrics.json`, `ml/model-card.json` and the bundled
  model file.
- `ml/metrics.json` records the model and dataset hashes. `tests/ai.test.js` checks the
  bundled model hash and **recomputes all held-out metrics** from the bundled model.
  If the model, data or feature code drifts, the test fails.

## 5. Measured results (held-out test split)

Measured by `ml/train.js` in Node.js on the build machine and rechecked by the test suite.

| Metric | Value |
| --- | --- |
| True positives / false positives | 15 / 4 |
| True negatives / false negatives | 20 / 3 |
| Precision | 0.7895 |
| Recall | 0.8333 |
| F1 | 0.8108 |
| False-positive rate | 0.1667 |
| False-negative rate | 0.1667 |
| Accuracy | 0.8333 |
| Latency (Node, avg / p95) | 0.1107 ms / 0.1344 ms |

Small-sample breakdowns (same run):

| Slice | Count | Precision | Recall | F1 | FPR |
| --- | --- | --- | --- | --- | --- |
| Synthetic | 31 | 0.7273 | 0.8889 | 0.8000 | 0.1364 |
| Curated public patterns | 11 | 0.8750 | 0.7778 | 0.8235 | 0.5000 |
| English | 19 | 0.8333 | 0.6250 | 0.7143 | 0.0909 |
| Nepali | 18 | 0.7000 | 1.0000 | 0.8235 | 0.2727 |
| Romanized Nepali | 5 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

In the browser test, 25 predictions in a popup averaged **0.14 ms** per call on the
test machine (single run, headless Chromium). Treat this as an indication, not a benchmark.

## 6. Interpretation and warnings

- The dataset is small. Slice metrics, especially for Nepali (3 false positives of 11
  legitimate examples) and curated public patterns, have wide uncertainty.
- The training fit reaches 1.0. That shows memorization of a small dataset, not real-world
  performance. Only the held-out numbers above are reported as results.
- The model can miss new scam wording and can misclassify unusual legitimate wording.
- Nepali training data is limited and written in one style.
- The model is advisory until an independent evaluation with larger, diverse data is done.
- The AI cannot create a risky verdict by itself. Its contribution is capped at 10
  points, and tests check that the cap holds and that `available:false` from the model
  is handled as "not counted". Core verdicts come from rules and the user's OTP answer,
  not from the model.

## 7. Improving the model later

1. Add more reviewed examples per intent and language, especially legitimate Nepali
   banking and wallet wording.
2. Keep group-wise splits and report held-out metrics only.
3. Evaluate against real (consented, de-identified) page text offline before changing
   the advisory status.
4. Version the model and datasets. Keep the hash checks in CI.
