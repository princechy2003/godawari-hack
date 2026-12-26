// SHIVAX psychological manipulation detector.
// Explainable, bilingual (English, Nepali, Romanized Nepali) and local.
// Design rule: a single phrase is weak evidence. Several categories, or one
// category combined with sensitive context, are needed for a strong signal.
const SHIVAXManipulationDetector = {
  SEVERITY_POINTS: { high: 10, medium: 7, low: 4 },
  CATEGORY_CAP: 10,
  TOTAL_CAP: 30,

  _extractEvidence(text, index, matchLength) {
    const limit = (typeof SHIVAXConfig !== 'undefined' && SHIVAXConfig.LIMITS.maxEvidence) || 140;
    const start = Math.max(0, index - 30);
    const end = Math.min(text.length, index + matchLength + 40);
    let snippet = text.slice(start, end).replace(/\s+/g, ' ').trim();
    if (start > 0) snippet = '\u2026' + snippet;
    if (end < text.length) snippet = snippet + '\u2026';
    return SHIVAXUtils.truncate(snippet, limit);
  },

  // sources: array of { source: 'title'|'heading'|'button'|'label'|'text', text: string }
  // options: { requestsOtp, hasSensitiveFields }
  analyze(sources, options) {
    options = options || {};
    const rules = SHIVAXIntentRules;
    const patterns = rules.MANIPULATION_PATTERNS;
    const matches = [];
    const seen = Object.create(null);
    const categories = Object.create(null);

    (sources || []).forEach(function (src) {
      const text = SHIVAXUtils.normalizeText(src && src.text);
      if (!text) return;
      const sourceName = (src && src.source) || 'text';
      for (let p = 0; p < patterns.length; p++) {
        const pattern = patterns[p];
        const m = pattern.regex.exec(text);
        if (!m) continue;
        const key = pattern.category + '|' + pattern.lang + '|' + m[0].toLowerCase();
        if (seen[key]) continue;
        seen[key] = true;
        const cat = rules.MANIPULATION_CATEGORIES[pattern.category];
        matches.push({
          patternId: pattern.id,
          category: pattern.category,
          categoryLabel: cat ? cat.label : pattern.category,
          categoryLabelNe: cat ? cat.labelNe : pattern.category,
          language: pattern.lang,
          severity: pattern.severity,
          evidence: this._extractEvidence(text, m.index, m[0].length),
          source: sourceName,
          trigger: m[0],
          points: this.SEVERITY_POINTS[pattern.severity] || 4,
          explanationEn: cat ? cat.explanationEn : '',
          explanationNe: cat ? cat.explanationNe : ''
        });
      }
    }, this);

    // Group by category, keep the strongest match per category for scoring,
    // and list extra evidence separately (avoid double counting).
    matches.forEach(function (mt) {
      if (!categories[mt.category]) {
        categories[mt.category] = {
          id: mt.category,
          label: mt.categoryLabel,
          labelNe: mt.categoryLabelNe,
          explanationEn: mt.explanationEn,
          explanationNe: mt.explanationNe,
          count: 0,
          maxPoints: 0,
          languages: []
        };
      }
      const c = categories[mt.category];
      c.count++;
      c.maxPoints = Math.max(c.maxPoints, mt.points);
      if (c.languages.indexOf(mt.language) === -1) c.languages.push(mt.language);
    });

    const categoryList = Object.keys(categories).map(function (id) {
      const c = categories[id];
      c.weight = Math.min(this.CATEGORY_CAP, c.maxPoints);
      return c;
    }, this).sort(function (a, b) { return b.weight - a.weight; });

    const distinct = categoryList.length;
    const rawSum = categoryList.reduce(function (sum, c) { return sum + c.weight; }, 0);
    const sensitiveContext = !!(options.requestsOtp || options.hasSensitiveFields);
    let score = 0;
    let combined = false;
    let noteEn = '';
    let noteNe = '';

    if (distinct >= 2) {
      combined = true;
      score = Math.min(this.TOTAL_CAP, rawSum);
      noteEn = 'Several different pressure tactics appear together. Combined pressure is stronger evidence than one phrase.';
      noteNe = '\u090f\u0915\u092d\u0928\u094d\u0926\u093e \u092c\u0922\u0940 \u092a\u094d\u0930\u0915\u093e\u0930\u0915\u093e \u0926\u092c\u093e\u092c\u0915\u093e \u0924\u0930\u093f\u0915\u093e \u0938\u0901\u0917\u0948 \u0926\u0947\u0916\u093f\u0928\u094d\u091b\u0928\u094d\u0964 \u090f\u0915\u0932\u0948 \u0936\u092c\u094d\u0926\u092d\u0928\u094d\u0926\u093e \u092f\u094b \u092c\u0932\u093f\u092f\u094b \u092a\u094d\u0930\u092e\u093e\u0923 \u0939\u094b\u0964';
    } else if (distinct === 1) {
      if (sensitiveContext) {
        combined = true;
        score = Math.min(10, categoryList[0].weight);
        noteEn = 'One pressure phrase appears together with a request for sensitive information. This is supporting evidence, not proof.';
        noteNe = '\u090f\u0915 \u0926\u092c\u093e\u092c\u0915\u094b \u0935\u093e\u0915\u094d\u092f\u093e\u0902\u0936 \u0938\u0902\u0935\u0947\u0926\u0928\u0936\u0940\u0932 \u091c\u093e\u0928\u0915\u093e\u0930\u0940\u0915\u094b \u0905\u0928\u0941\u0930\u094b\u0927\u0938\u0901\u0917 \u0926\u0947\u0916\u093f\u0928\u094d\u091b\u0964 \u092f\u094b \u0938\u0939\u093e\u092f\u0915 \u092a\u094d\u0930\u092e\u093e\u0923 \u0939\u094b, \u0928\u093f\u0936\u094d\u091a\u093f\u0924 \u092a\u094d\u0930\u092e\u093e\u0923 \u0939\u094b\u0907\u0928\u0964';
      } else {
        combined = false;
        score = Math.min(6, Math.round(categoryList[0].weight * 0.6));
        noteEn = 'Only one pressure phrase was found. One phrase on its own is weak evidence and is not treated as fraud.';
        noteNe = '\u0915\u0947\u0935\u0932 \u090f\u0915 \u0926\u092c\u093e\u092c\u0915\u094b \u0935\u093e\u0915\u094d\u092f\u093e\u0902\u0936 \u092d\u0947\u091f\u093f\u092f\u094b\u0964 \u090f\u0915\u0932\u0948 \u0935\u093e\u0915\u094d\u092f\u093e\u0902\u0936 \u0915\u092e\u091c\u094b\u0930 \u092a\u094d\u0930\u092e\u093e\u0923 \u0939\u094b \u0930 \u092f\u0938\u0932\u093e\u0908 \u0920\u0917\u0928\u093e\u0915\u094b \u092a\u094d\u0930\u092e\u093e\u0923 \u092e\u093e\u0928\u093f\u0901\u0926\u0948\u0928\u0964';
      }
    } else {
      noteEn = 'No common manipulation phrases were found in the visible text.';
      noteNe = '\u0926\u0947\u0916\u093f\u0928\u0947 \u092a\u093e\u0920\u092e\u093e \u0938\u093e\u092e\u093e\u0928\u094d\u092f \u0920\u0917\u0928\u093e\u0915\u093e \u0935\u093e\u0915\u094d\u092f\u093e\u0902\u0936 \u092d\u0947\u091f\u093f\u090f\u0928\u0964';
    }

    score = Math.max(0, Math.min(this.TOTAL_CAP, score));

    return {
      matches: matches,
      categories: categoryList,
      distinctCategories: distinct,
      combined: combined,
      score: score,
      noteEn: noteEn,
      noteNe: noteNe
    };
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXManipulationDetector;
}
