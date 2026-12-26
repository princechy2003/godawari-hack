// SHIVAX context-aware voice assistant.
// Uses the browser's built-in speech synthesis (English, Nepali where a voice
// exists) and bundled offline audio clips as a fallback. It never opens the
// microphone and never accepts voice as an authorization.
const SHIVAXVoice = {
  _settings: {
    muted: false,
    language: 'en',
    mode: 'warning-only', // 'warning-only' | 'every-site'
    siteSummary: false,
    audioBase: '',
    volume: 1
  },
  _lastKey: null,
  _lastAt: 0,
  _lastMessage: null,
  _speaking: false,
  _dedupeMs: 45000,
  _synthOverride: null,
  _audioPlayerOverride: null,

  configure(settings) {
    const s = settings || {};
    if (s.muted !== undefined) this._settings.muted = !!s.muted;
    if (s.language) this._settings.language = s.language === 'ne' ? 'ne' : 'en';
    if (s.mode) this._settings.mode = s.mode;
    if (s.siteSummary !== undefined) this._settings.siteSummary = !!s.siteSummary;
    if (s.audioBase !== undefined) this._settings.audioBase = s.audioBase;
    if (s.synth !== undefined) this._synthOverride = s.synth;
    if (s.audioPlayer !== undefined) this._audioPlayerOverride = s.audioPlayer;
    if (this._settings.muted) this.stop();
  },

  resetForTests() {
    this._lastKey = null;
    this._lastAt = 0;
    this._lastMessage = null;
    this._speaking = false;
    this._synthOverride = null;
    this._audioPlayerOverride = null;
  },

  _getSynth() {
    if (this._synthOverride) return this._synthOverride;
    try {
      if (typeof window !== 'undefined' && window.speechSynthesis) return window.speechSynthesis;
      if (typeof speechSynthesis !== 'undefined') return speechSynthesis;
    } catch (e) {}
    return null;
  },

  _getVoices(synth) {
    try { return (synth && synth.getVoices && synth.getVoices()) || []; } catch (e) { return []; }
  },

  pickVoice(lang) {
    const synth = this._getSynth();
    const voices = this._getVoices(synth).slice();
    if (!voices.length) return null;
    const want = lang === 'ne' ? ['ne', 'hi'] : ['en'];
    for (let w = 0; w < want.length; w++) {
      for (let i = 0; i < voices.length; i++) {
        const v = voices[i];
        const code = String(v.lang || '').toLowerCase();
        if (code === want[w] || code.indexOf(want[w] + '-') === 0 || code.indexOf(want[w] + '_') === 0) return v;
      }
    }
    return null;
  },

  fallbackFile(type) {
    if (type === 'mismatch') return 'voice-mismatch-en.mp3';
    if (type === 'safe') return 'voice-safe-en.mp3';
    return 'voice-warning-en.mp3';
  },

  _audioUrl(file) {
    const base = this._settings.audioBase || '';
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getURL && base.indexOf('chrome-extension://') !== 0) {
      return chrome.runtime.getURL('audio/' + file);
    }
    return base + file;
  },

  _playAudio(file, onEnd) {
    if (this._audioPlayerOverride) {
      try { return !!this._audioPlayerOverride(file, onEnd); } catch (e) { return false; }
    }
    try {
      if (typeof Audio === 'undefined') return false;
      const audio = new Audio(this._audioUrl(file));
      audio.volume = this._settings.volume;
      this._audio = audio;
      const done = () => { this._speaking = false; if (onEnd) onEnd(); };
      audio.onended = done;
      audio.onerror = done;
      const p = audio.play();
      if (p && p.catch) p.catch(done);
      return true;
    } catch (e) {
      return false;
    }
  },

  // Build the spoken explanation for an analysis.
  buildMessage(analysis, lang, type) {
    const ne = lang === 'ne';
    const ia = (analysis && analysis.intentAnalysis) || {};
    if (type === 'mismatch' && ia.authorization && ia.authorization.voice) {
      return ne ? ia.authorization.voice.ne : ia.authorization.voice.en;
    }
    if (ia.voice && (type === 'mismatch' || type === 'warning')) {
      return ne ? ia.voice.ne : ia.voice.en;
    }
    const risk = analysis && analysis.risk;
    if (risk) {
      if (type === 'safe') {
        return ne
          ? 'SHIVAX \u0932\u0947 \u0917\u092e\u094d\u092d\u0940\u0930 \u092e\u093f\u0932\u0928\u094d\u0928\u0924\u093e \u092d\u0947\u091f\u093e\u090f\u0928\u0964 \u0915\u0947\u0939\u0940 \u0932\u0947\u0916\u094d\u0928\u0941 \u0905\u0917\u093f \u0935\u0947\u092c\u0938\u093e\u0907\u091f\u0915\u094b \u0920\u0947\u0917\u093e\u0928\u093e \u091c\u093e\u0901\u091a \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
          : 'SHIVAX found no serious mismatch. Check the website address before you enter anything.';
      }
      const top = (risk.awardedIndicators || [])[0];
      return ne
        ? risk.band.labelNe + '\u0964 ' + (top ? top.labelNe + '\u0964 ' : '') + risk.recommendedAction.ne
        : risk.band.label + ' with a risk score of ' + risk.score + ' out of 100. ' + (top ? top.label + '. ' : '') + risk.recommendedAction.en;
    }
    return '';
  },

  // speak({ key, en, ne, type, lang, force }) -> { spoken, mode, reason, text, lang }
  speak(opts) {
    opts = opts || {};
    const type = opts.type || 'warning';
    const lang = opts.lang || this._settings.language || 'en';
    const force = !!opts.force;
    const text = lang === 'ne' ? (opts.ne || opts.en || '') : (opts.en || opts.ne || '');
    if (!text) return { spoken: false, mode: 'none', reason: 'empty' };
    if (this._settings.muted && !force) return { spoken: false, mode: 'none', reason: 'muted' };
    if (this._settings.mode === 'warning-only' && type === 'site-summary' && !force && !this._settings.siteSummary) {
      return { spoken: false, mode: 'none', reason: 'warning-only-mode' };
    }
    const now = Date.now();
    const key = opts.key || text;
    if (!force && key === this._lastKey && now - this._lastAt < this._dedupeMs) {
      return { spoken: false, mode: 'none', reason: 'duplicate', text: text, lang: lang };
    }

    this.stop();
    this._lastKey = key;
    this._lastAt = now;
    this._lastMessage = { key: key, en: opts.en, ne: opts.ne, type: type, lang: lang };

    const synth = this._getSynth();
    const voice = this.pickVoice(lang);
    if (synth && voice && typeof SpeechSynthesisUtterance !== 'undefined') {
      try {
        synth.cancel();
        const utter = new SpeechSynthesisUtterance(text);
        utter.lang = voice.lang;
        utter.voice = voice;
        utter.rate = 1;
        utter.volume = this._settings.volume;
        this._speaking = true;
        const self = this;
        utter.onend = function () { self._speaking = false; };
        utter.onerror = function () { self._speaking = false; };
        synth.speak(utter);
        return { spoken: true, mode: 'speech-api', text: text, lang: lang, voice: voice.name || voice.lang };
      } catch (e) { /* fall through to audio */ }
    }

    // Bundled offline fallback (English clips). Nepali text stays visible on screen.
    const file = this.fallbackFile(type);
    const played = this._playAudio(file, null);
    if (played) {
      this._speaking = true;
      return { spoken: true, mode: 'audio-fallback', text: text, lang: lang, file: file, fallbackTextLang: 'en' };
    }
    return { spoken: false, mode: 'none', reason: 'no-voice-available', text: text, lang: lang };
  },

  replayLast() {
    if (!this._lastMessage) return { spoken: false, mode: 'none', reason: 'nothing-to-replay' };
    const m = Object.assign({}, this._lastMessage, { force: true });
    return this.speak(m);
  },

  stop() {
    try {
      const synth = this._getSynth();
      if (synth && synth.cancel) synth.cancel();
    } catch (e) {}
    try {
      if (this._audio) { this._audio.pause(); this._audio = null; }
    } catch (e) {}
    this._speaking = false;
  },

  isSpeaking() {
    return !!this._speaking;
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXVoice;
}
