// SHIVAX local AI inference (advisory only).
// Lightweight logistic regression over word and character n-gram features.
// The model file is bundled with the extension. No network call is made.
const SHIVAXAI = {
  MODEL: null,
  _loadAttempted: false,

  load(model) {
    if (model) { this.MODEL = model; return true; }
    try {
      if (typeof SHIVAX_AI_MODEL !== 'undefined' && SHIVAX_AI_MODEL) { this.MODEL = SHIVAX_AI_MODEL; return true; }
    } catch (e) {}
    this.MODEL = null;
    return false;
  },

  isAvailable() {
    if (!this.MODEL) this.load();
    return !!(this.MODEL && this.MODEL.features && typeof this.MODEL.bias === 'number');
  },

  // Feature extraction must stay identical to ml/train.js.
  extractFeatures(text) {
    const lower = String(text == null ? '' : text).toLowerCase().replace(/\s+/g, ' ').trim();
    const words = lower.match(/[\p{L}\p{N}]+/gu) || [];
    const features = Object.create(null);
    const MAX_WORDS = 220;
    words.slice(0, MAX_WORDS).forEach(function (w) {
      features['w:' + w] = 1;
      if (w.length >= 4) {
        const padded = '^' + w + '$';
        for (let i = 0; i + 3 <= padded.length && i < 24; i++) {
          features['c:' + padded.slice(i, i + 3)] = 1;
        }
      }
    });
    return features;
  },

  _sigmoid(x) {
    if (x >= 0) { const z = Math.exp(-x); return 1 / (1 + z); }
    const z = Math.exp(x);
    return z / (1 + z);
  },

  // predict(text) -> { available, label, probability, contributions, modelVersion, advisory }
  predict(text) {
    if (!this.isAvailable()) {
      return { available: false, reason: 'Model not loaded' };
    }
    const model = this.MODEL;
    const t0 = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
    const feats = this.extractFeatures(text);
    let z = model.bias;
    const contributions = [];
    for (const key in feats) {
      const w = model.features[key];
      if (typeof w === 'number') {
        z += w;
        contributions.push({ feature: key, weight: w });
      }
    }
    const p = this._sigmoid(z);
    contributions.sort(function (a, b) { return Math.abs(b.weight) - Math.abs(a.weight); });
    const t1 = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
    return {
      available: true,
      advisory: true,
      label: p >= (model.threshold || 0.5) ? 'scam_pattern' : 'legit_pattern',
      probability: Number(p.toFixed(4)),
      contributions: contributions.slice(0, 8),
      modelVersion: model.version,
      modelName: model.name,
      inferenceMs: Math.max(0, Number((t1 - t0).toFixed(3))),
      note: 'Advisory local model output. Not a verdict and not a measured fraud probability.'
    };
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXAI;
}
