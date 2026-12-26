// SHIVAX Intervention UI.
// Renders the Intent Firewall modal, the 5-stage Scam Replay and the automatic
// page warning. Uses an open Shadow DOM so page styles cannot break the layout.
// Every action checks event.isTrusted, so page scripts cannot click the buttons.
// Key reaches this module only after validation by background.js (content source only).
(function () {
  function esc(s) { return SHIVAXUtils.escapeHtml(String(s == null ? '' : s)); }

  function styles() {
    return `
:host { all: initial; font-family: "Noto Sans Devanagari", -apple-system, BlinkMacSystemFont, "Segoe UI", "Mukta", Roboto, sans-serif; color: #e8eefc; }
.svx-host { all: initial; position: fixed; inset: 0; z-index: 2147483647; font-family: "Noto Sans Devanagari", -apple-system, BlinkMacSystemFont, "Segoe UI", "Mukta", Roboto, sans-serif; color: #e8eefc; pointer-events: none; }
.svx-host *, .svx-host *::before, .svx-host *::after { box-sizing: border-box; }
.svx-overlay { position: fixed; inset: 0; background: rgba(3, 8, 20, 0.82); backdrop-filter: blur(6px); display: flex; align-items: center; justify-content: center; padding: 16px; pointer-events: auto; overflow-y: auto; }
.svx-dialog { width: 100%; max-width: 560px; max-height: calc(100vh - 32px); overflow-y: auto; background: #0a1326; border: 1px solid #1d3157; border-radius: 18px; box-shadow: 0 24px 80px rgba(0, 0, 0, 0.6); outline: none; animation: svx-in 0.22s ease-out; }
@keyframes svx-in { from { opacity: 0; transform: translateY(10px) scale(0.985); } to { opacity: 1; transform: none; } }
.svx-head { display: flex; align-items: center; gap: 10px; padding: 16px 18px 12px; border-bottom: 1px solid #16274a; position: sticky; top: 0; background: #0a1326; z-index: 2; border-radius: 18px 18px 0 0; }
.svx-mark { width: 34px; height: 34px; border-radius: 10px; background: linear-gradient(135deg, #18c79b, #2563eb); display: flex; align-items: center; justify-content: center; font-weight: 800; color: #04101f; font-size: 14px; flex-shrink: 0; }
.svx-head-text { flex: 1; min-width: 0; }
.svx-title { font-size: 15px; font-weight: 700; color: #f1f5ff; letter-spacing: 0.2px; margin: 0; }
.svx-subtitle { font-size: 11px; color: #8fa3cb; margin-top: 2px; }
.svx-lang, .svx-close { background: #101d38; border: 1px solid #223d6e; color: #b9c9ea; border-radius: 8px; font-size: 11px; padding: 6px 9px; cursor: pointer; font-family: inherit; }
.svx-close { font-size: 14px; padding: 4px 9px; }
.svx-lang:hover, .svx-close:hover { background: #17294d; }
.svx-lang:focus-visible, .svx-close:focus-visible, .svx-btn:focus-visible, .svx-chip-btn:focus-visible, .svx-override input:focus-visible + span { outline: 2px solid #5ea0ff; outline-offset: 2px; }
.svx-body { padding: 16px 18px 18px; display: flex; flex-direction: column; gap: 14px; }
.svx-ribbon { display: inline-flex; align-items: center; gap: 8px; align-self: flex-start; padding: 5px 11px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.4px; }
.svx-level-low { background: rgba(46, 230, 166, 0.12); color: #2ee6a6; border: 1px solid rgba(46, 230, 166, 0.35); }
.svx-level-caution { background: rgba(245, 165, 36, 0.12); color: #f5a524; border: 1px solid rgba(245, 165, 36, 0.35); }
.svx-level-high { background: rgba(255, 122, 69, 0.12); color: #ff7a45; border: 1px solid rgba(255, 122, 69, 0.4); }
.svx-level-critical { background: rgba(255, 77, 94, 0.14); color: #ff4d5e; border: 1px solid rgba(255, 77, 94, 0.45); }
.svx-lead { font-size: 15px; font-weight: 650; color: #f3f7ff; line-height: 1.4; margin: 0; }
.svx-text { font-size: 12.5px; color: #a9b9d8; line-height: 1.55; margin: 0; }
.svx-muted { color: #7f93bb; }
.svx-card { background: #0d1830; border: 1px solid #1b3058; border-radius: 12px; padding: 12px 13px; }
.svx-card-title { font-size: 10px; font-weight: 700; letter-spacing: 1.2px; text-transform: uppercase; color: #7f93bb; margin: 0 0 8px; }
.svx-alert { border-radius: 12px; padding: 12px 13px; font-size: 12.5px; line-height: 1.55; }
.svx-alert-critical { background: rgba(255, 77, 94, 0.1); border: 1px solid rgba(255, 77, 94, 0.45); color: #ffd4d9; }
.svx-alert-warn { background: rgba(245, 165, 36, 0.09); border: 1px solid rgba(245, 165, 36, 0.35); color: #ffe3b3; }
.svx-alert-ok { background: rgba(46, 230, 166, 0.09); border: 1px solid rgba(46, 230, 166, 0.35); color: #c8f7e5; }
.svx-alert-info { background: rgba(94, 160, 255, 0.09); border: 1px solid rgba(94, 160, 255, 0.35); color: #cfe1ff; }
.svx-alert-title { font-weight: 700; font-size: 13.5px; margin-bottom: 4px; }
.svx-alert p { margin: 0 0 4px; }
.svx-chips { display: flex; flex-wrap: wrap; gap: 6px; }
.svx-chip { font-size: 11px; padding: 4px 9px; border-radius: 999px; background: #12213f; border: 1px solid #243f73; color: #c4d4f3; }
.svx-chip-critical { border-color: rgba(255, 77, 94, 0.5); color: #ff9ba6; }
.svx-chip-high { border-color: rgba(255, 122, 69, 0.5); color: #ffb18f; }
.svx-chip-medium { border-color: rgba(245, 165, 36, 0.5); color: #ffd28a; }
.svx-q { margin: 0 0 8px; font-size: 13px; font-weight: 650; color: #eef4ff; }
.svx-options { display: flex; flex-wrap: wrap; gap: 6px; }
.svx-chip-btn { background: #101f3c; border: 1px solid #28457c; color: #cddcf8; border-radius: 9px; padding: 7px 10px; font-size: 12px; cursor: pointer; font-family: inherit; transition: background 0.15s, border-color 0.15s; }
.svx-chip-btn:hover { background: #16294e; }
.svx-chip-btn[aria-pressed="true"] { background: #1d4ed8; border-color: #5ea0ff; color: #ffffff; font-weight: 650; }
.svx-note { font-size: 11px; color: #8fa3cb; margin-top: 8px; line-height: 1.5; }
.svx-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 7px; }
.svx-finding { display: flex; gap: 8px; align-items: flex-start; font-size: 12px; color: #c4d4f3; line-height: 1.5; }
.svx-dot { width: 6px; height: 6px; border-radius: 50%; margin-top: 6px; flex-shrink: 0; background: #5ea0ff; }
.svx-dot-bad { background: #ff4d5e; } .svx-dot-warn { background: #f5a524; } .svx-dot-ok { background: #2ee6a6; }
.svx-quote { color: #e4ecfb; font-style: italic; }
.svx-evidence { font-size: 11px; color: #9fb2d6; margin-top: 2px; }
.svx-foot { padding: 14px 18px 18px; border-top: 1px solid #16274a; display: flex; flex-direction: column; gap: 10px; position: sticky; bottom: 0; background: #0a1326; border-radius: 0 0 18px 18px; }
.svx-override { display: flex; align-items: flex-start; gap: 8px; font-size: 11.5px; color: #c4d4f3; line-height: 1.45; cursor: pointer; }
.svx-override input { margin-top: 2px; width: 15px; height: 15px; accent-color: #f5a524; flex-shrink: 0; }
.svx-actions { display: flex; flex-wrap: wrap; gap: 8px; justify-content: flex-end; }
.svx-btn { border-radius: 10px; padding: 9px 14px; font-size: 12.5px; font-weight: 650; cursor: pointer; font-family: inherit; border: 1px solid #28457c; background: #101f3c; color: #d6e3fb; transition: background 0.15s; }
.svx-btn:hover:not(:disabled) { background: #17294e; }
.svx-btn:disabled { opacity: 0.45; cursor: not-allowed; }
.svx-btn-primary { background: #2563eb; border-color: #4f8ff7; color: #ffffff; }
.svx-btn-primary:hover:not(:disabled) { background: #1d4ed8; }
.svx-btn-danger { background: #16a06a; border-color: #2ee6a6; color: #04150f; }
.svx-btn-danger:hover:not(:disabled) { background: #12905f; }
.svx-btn-ghost { background: transparent; }
.svx-btn-warn { background: rgba(245, 165, 36, 0.14); border-color: rgba(245, 165, 36, 0.5); color: #ffd28a; }
.svx-flow { display: flex; flex-direction: column; gap: 4px; }
.svx-flow-step { display: grid; grid-template-columns: 26px 1fr; gap: 8px; background: #0b1730; border: 1px solid #1b3058; border-radius: 10px; padding: 8px 10px; }
.svx-flow-icon { font-size: 15px; line-height: 1.4; text-align: center; }
.svx-flow-label { font-size: 9.5px; letter-spacing: 1px; text-transform: uppercase; color: #7f93bb; font-weight: 700; }
.svx-flow-value { font-size: 12px; color: #e4ecfb; line-height: 1.5; word-break: break-word; }
.svx-flow-path { color: #8fa3cb; font-size: 11px; margin-left: 4px; }
.svx-flow-caption { font-size: 10.5px; color: #8fa3cb; margin-top: 3px; }
.svx-flow-tags { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
.svx-flow-consequence { color: #ffd4d9; }
.svx-flow-arrow { text-align: center; color: #3d5c99; font-size: 12px; line-height: 1; }
.svx-flow-step.svx-tone-bad { border-color: rgba(255, 77, 94, 0.45); background: rgba(255, 77, 94, 0.06); }
.svx-flow-step.svx-tone-warn { border-color: rgba(245, 165, 36, 0.4); }
.svx-flow-step.svx-tone-ok { border-color: rgba(46, 230, 166, 0.35); }
.svx-badge { display: inline-block; font-size: 9.5px; font-weight: 700; padding: 2px 6px; border-radius: 6px; border: 1px solid #28457c; color: #b9c9ea; }
.svx-badge-ok { border-color: rgba(46, 230, 166, 0.5); color: #2ee6a6; }
.svx-badge-bad { border-color: rgba(255, 77, 94, 0.55); color: #ff8a97; }
.svx-badge-warn { border-color: rgba(245, 165, 36, 0.5); color: #f5a524; }
.svx-badge-info { border-color: rgba(94, 160, 255, 0.5); color: #9cc2ff; }
.svx-flow-risks { margin: 8px 0 0; padding-left: 16px; font-size: 11.5px; color: #c4d4f3; line-height: 1.5; }
.svx-flow-note { font-size: 10.5px; color: #8fa3cb; line-height: 1.5; margin: 8px 0 0; }
.svx-stepper { display: flex; gap: 5px; flex-wrap: wrap; }
.svx-step-dot { flex: 1; min-width: 44px; text-align: center; font-size: 9px; font-weight: 700; letter-spacing: 0.4px; text-transform: uppercase; padding: 5px 2px; border-radius: 7px; background: #0d1830; border: 1px solid #1b3058; color: #7f93bb; }
.svx-step-dot.svx-step-active { background: #1d4ed8; border-color: #5ea0ff; color: #fff; }
.svx-step-dot.svx-step-done { color: #2ee6a6; border-color: rgba(46, 230, 166, 0.4); }
.svx-stage { animation: svx-stage-in 0.26s ease-out; }
@keyframes svx-stage-in { from { opacity: 0; transform: translateX(12px); } to { opacity: 1; transform: none; } }
.svx-stage-title { font-size: 15px; font-weight: 700; color: #f3f7ff; margin: 0 0 4px; }
.svx-stage-body { font-size: 12.5px; color: #a9b9d8; line-height: 1.55; margin: 0 0 9px; }
.svx-disclaimer { font-size: 11px; color: #ffd28a; background: rgba(245, 165, 36, 0.08); border: 1px solid rgba(245, 165, 36, 0.3); border-radius: 9px; padding: 8px 10px; line-height: 1.5; }
.svx-warn-host { all: initial; position: fixed; top: 0; left: 0; right: 0; z-index: 2147483646; pointer-events: none; font-family: "Noto Sans Devanagari", -apple-system, BlinkMacSystemFont, "Segoe UI", "Mukta", sans-serif; }
.svx-warn-host * { box-sizing: border-box; }
.svx-banner { pointer-events: auto; margin: 10px; background: #0a1326; border: 1px solid #f5a524; border-left: 4px solid #f5a524; border-radius: 12px; padding: 10px 12px; display: flex; gap: 10px; align-items: center; box-shadow: 0 10px 30px rgba(0, 0, 0, 0.45); color: #e8eefc; }
.svx-banner.svx-banner-high { border-color: #ff7a45; border-left-color: #ff7a45; }
.svx-banner.svx-banner-caution { max-width: 520px; margin-left: auto; }
.svx-banner-text { flex: 1; min-width: 0; font-size: 12px; line-height: 1.45; }
.svx-banner-text strong { display: block; font-size: 12.5px; margin-bottom: 2px; }
.svx-banner-actions { display: flex; gap: 6px; flex-shrink: 0; }
.svx-banner button { pointer-events: auto; border-radius: 8px; padding: 6px 10px; font-size: 11.5px; font-weight: 650; cursor: pointer; font-family: inherit; border: 1px solid #28457c; background: #101f3c; color: #d6e3fb; }
.svx-banner button.svx-b-primary { background: #2563eb; border-color: #4f8ff7; color: #fff; }
.svx-block { pointer-events: auto; position: fixed; inset: 0; background: rgba(4, 9, 22, 0.96); display: flex; align-items: center; justify-content: center; padding: 20px; }
.svx-block-card { max-width: 500px; width: 100%; background: #0a1326; border: 1px solid rgba(255, 77, 94, 0.6); border-radius: 18px; padding: 22px; color: #e8eefc; box-shadow: 0 24px 80px rgba(0, 0, 0, 0.6); }
.svx-block-card h2 { margin: 10px 0 6px; font-size: 19px; color: #ff8a97; }
.svx-block-card p { margin: 0 0 8px; font-size: 13px; color: #b9c9ea; line-height: 1.55; }
.svx-block-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 14px; }
.svx-block-actions button { border-radius: 10px; padding: 9px 14px; font-size: 12.5px; font-weight: 650; cursor: pointer; font-family: inherit; border: 1px solid #28457c; background: #101f3c; color: #d6e3fb; }
.svx-block-actions button.svx-b-primary { background: #16a06a; border-color: #2ee6a6; color: #04150f; }
@media (prefers-reduced-motion: reduce) {
  .svx-dialog, .svx-stage { animation: none !important; }
  .svx-chip-btn, .svx-btn { transition: none !important; }
}
`;
  }

  const SHIVAXInterventionUI = {
    _state: null,
    _host: null,
    _shadow: null,
    _warnHost: null,
    _warnShadow: null,
    _prevFocus: null,
    _keyHandler: null,
    _warnCallbacks: null,
    _fontRequested: false,

    // Chromium ignores @font-face rules inside shadow roots. Add one document-level style
    // rule for the bundled Devanagari font so Nepali text renders in the warning and dialog
    // even when the system has no Nepali font. Page CSP can block it; system fonts remain
    // the fallback in that case.
    _ensureFont() {
      if (this._fontRequested) return;
      this._fontRequested = true;
      try {
        const doc = this._doc();
        if (!doc || typeof chrome === 'undefined' || !chrome.runtime || !chrome.runtime.getURL) return;
        if (doc.getElementById('shivax-font-style')) return;
        const url = chrome.runtime.getURL('fonts/NotoSansDevanagari.woff2');
        const style = doc.createElement('style');
        style.id = 'shivax-font-style';
        style.textContent = "@font-face { font-family: 'Noto Sans Devanagari'; font-style: normal; font-weight: 400 700; font-display: swap; src: url('" + url + "') format('woff2'); }";
        (doc.head || doc.documentElement).appendChild(style);
      } catch (e) { /* system fonts stay as fallback */ }
    },

    isOpen() {
      return !!this._state;
    },

    _doc() {
      return typeof document !== 'undefined' ? document : null;
    },

    _t(en, ne) {
      return this._state && this._state.lang === 'ne' ? ne : en;
    },

    open(options) {
      const doc = this._doc();
      if (!doc) return;
      this._ensureFont();
      options = options || {};
      if (this._state) this.close('replaced', true);
      this._prevFocus = doc.activeElement;
      const lang = options.lang === 'ne' ? 'ne' : 'en';
      const analysis = options.analysis || null;
      const mode = options.mode || 'review';
      this._state = {
        options: options,
        lang: lang,
        mode: mode,
        analysis: analysis,
        risk: options.risk || (analysis && analysis.risk) || null,
        destination: options.destination || (analysis && analysis.destination) || null,
        view: mode === 'replay' ? 'replay' : 'main',
        stageIndex: 0,
        selection: {
          intentId: (analysis && analysis.intentAnalysis.intent.userIntentId) || null,
          otpPurposeId: null
        },
        overrideChecked: false
      };
      this._mount();
      this._render();
      this._autoSpeak();
    },

    close(reason, silent) {
      if (!this._state) return;
      const st = this._state;
      const cb = st.options && st.options.callbacks;
      this._state = null;
      if (this._host && this._host.parentNode) this._host.parentNode.removeChild(this._host);
      this._host = null;
      this._shadow = null;
      if (this._keyHandler) { try { document.removeEventListener('keydown', this._keyHandler, true); } catch (e) {} this._keyHandler = null; }
      if (!silent && cb && typeof cb.onClose === 'function') {
        try { cb.onClose(reason || 'closed'); } catch (e) {}
      }
    },

    _mount() {
      const doc = this._doc();
      const host = doc.createElement('div');
      host.id = 'shivax-ui-host';
      host.className = 'svx-host';
      (doc.documentElement || doc.body).appendChild(host);
      this._host = host;
      this._shadow = host.attachShadow({ mode: 'open' });
      const self = this;
      this._keyHandler = function (e) {
        if (!self._state || !self._shadow) return;
        if (e.key === 'Escape') {
          e.preventDefault();
          self._handleCancel();
          return;
        }
        if (e.key === 'Tab') {
          const focusables = Array.prototype.slice.call(self._shadow.querySelectorAll('button:not([disabled]), input:not([disabled]), [tabindex="0"]'));
          if (!focusables.length) return;
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          const active = self._shadow.activeElement;
          if (e.shiftKey && (active === first || !active)) { e.preventDefault(); last.focus(); }
          else if (!e.shiftKey && active === last) { e.preventDefault(); first.focus(); }
        }
      };
      try { doc.addEventListener('keydown', this._keyHandler, true); } catch (e) {}
    },

    _ia() {
      return (this._state && this._state.analysis && this._state.analysis.intentAnalysis) || {};
    },

    _askOtp() {
      const ia = this._ia();
      return !!(ia.asksForOtp || (ia.authorization && ia.authorization.otpQuestionAsked));
    },

    _showIntentQuestion() {
      const ia = this._ia();
      const intent = ia.intent || {};
      return !!(intent.uncertain || !intent.selected || !intent.expectedId || this._state.selection.intentId || (intent.confidence && intent.confidence !== 'high' && intent.confidence !== 'confirmed'));
    },

    _verdict() {
      const ia = this._ia();
      return (ia.authorization && ia.authorization.verdict) || 'ok';
    },

    _needsOverride() {
      const st = this._state;
      const verdict = this._verdict();
      if (verdict !== 'ok') return true;
      if ((st.mode === 'submit' || st.mode === 'type') && st.risk && (st.risk.level === 'high' || st.risk.level === 'critical')) return true;
      return false;
    },

    _canProceedBase() {
      const st = this._state;
      const ia = this._ia();
      if (this._askOtp() && !st.selection.otpPurposeId) return false;
      if (this._showIntentQuestion() && !st.selection.intentId && !ia.intent.confirmed) return false;
      return true;
    },

    _canApprove() {
      return this._canProceedBase() && (!this._needsOverride() || this._state.overrideChecked);
    },

    _speakPayload(force) {
      if (typeof SHIVAXVoice === 'undefined') return null;
      const st = this._state;
      const ia = this._ia();
      const auth = ia.authorization || {};
      const lang = st.lang;
      let type = 'warning';
      let en = '';
      let ne = '';
      if (auth.serious && auth.voice) {
        type = 'mismatch';
        en = auth.voice.en;
        ne = auth.voice.ne;
      } else if (auth.established && auth.voice && auth.verdict !== 'ok') {
        type = 'mismatch';
        en = auth.voice.en;
        ne = auth.voice.ne;
      } else if (ia.voice) {
        en = ia.voice.en;
        ne = ia.voice.ne;
        type = 'warning';
      } else if (auth.headline) {
        en = (auth.headline.en || '') + ' ' + ((auth.explanation && auth.explanation.en) || '') + ' ' + ((auth.recommendation && auth.recommendation.en) || '');
        ne = (auth.headline.ne || '') + ' ' + ((auth.explanation && auth.explanation.ne) || '') + ' ' + ((auth.recommendation && auth.recommendation.ne) || '');
        type = auth.serious ? 'mismatch' : 'warning';
      } else if (st.risk) {
        en = 'Risk score ' + st.risk.score + ' out of 100. ' + st.risk.recommendedAction.en;
        ne = 'जोखिम स्कोर ' + st.risk.score + '/100। ' + st.risk.recommendedAction.ne;
      }
      const key = [st.mode, (st.analysis && st.analysis.context && st.analysis.context.hostname) || '', st.selection.otpPurposeId || 'none', (ia.intent && ia.intent.expectedId) || 'none', this._verdict()].join('|');
      return SHIVAXVoice.speak({ key: key, en: en, ne: ne, type: type, lang: lang, force: !!force });
    },

    _autoSpeak() {
      const st = this._state;
      if (!st || st.mode === 'replay') return;
      const verdict = this._verdict();
      const risk = st.risk;
      const meaningful = verdict !== 'ok' || (risk && (risk.level === 'high' || risk.level === 'critical' || risk.level === 'caution'));
      if (meaningful) this._speakPayload(false);
    },

    _recompute() {
      const st = this._state;
      const opts = st.options;
      if (!opts || typeof opts.recompute !== 'function') return;
      const updated = opts.recompute({
        intentId: st.selection.intentId,
        otpPurposeId: st.selection.otpPurposeId
      });
      if (updated && updated.analysis) {
        st.analysis = updated.analysis;
        st.risk = updated.risk || (updated.analysis && updated.analysis.risk) || st.risk;
        st.destination = updated.destination || (updated.analysis && updated.analysis.destination) || st.destination;
        if (opts.callbacks && typeof opts.callbacks.onStateChange === 'function') {
          try { opts.callbacks.onStateChange(st.analysis, st.risk); } catch (e) {}
        }
        this._autoSpeak();
      }
    },

    _render() {
      const st = this._state;
      if (!st || !this._shadow) return;
      const html = '<style>' + styles() + '</style>' +
        '<div class="svx-overlay" data-svx-overlay="1">' +
        '<div class="svx-dialog" role="dialog" aria-modal="true" aria-labelledby="svx-dialog-title" tabindex="-1">' +
        this._renderHeader() +
        (st.view === 'replay' ? this._renderReplay() : this._renderMain()) +
        '</div></div>';
      this._shadow.innerHTML = html;
      this._bind();
      try {
        const dialog = this._shadow.querySelector('.svx-dialog');
        if (dialog) dialog.focus({ preventScroll: true });
      } catch (e) {}
    },

    _riskPill() {
      const risk = this._state.risk;
      if (!risk || !risk.band) return '';
      const ne = this._state.lang === 'ne';
      return '<span class="svx-ribbon svx-level-' + esc(risk.level) + '">' + (ne ? 'जोखिम ' : 'Risk ') + risk.score + '/100 · ' + esc(ne ? risk.band.labelNe : risk.band.label) + '</span>';
    },

    _renderHeader() {
      const st = this._state;
      const ne = st.lang === 'ne';
      const modeTitle = st.view === 'replay'
        ? (ne ? 'स्क्याम रिप्ले' : 'Scam Replay')
        : st.mode === 'type' ? (ne ? 'टाइप गर्नु अघि रोक्नुहोस्' : 'Stop before you type')
          : st.mode === 'submit' ? (ne ? 'पेश गर्नु अघि समीक्षा' : 'Review before you submit')
            : (ne ? 'इन्टेन्ट फायरवाल समीक्षा' : 'Intent Firewall review');
      return '<div class="svx-head">' +
        '<div class="svx-mark" aria-hidden="true">SX</div>' +
        '<div class="svx-head-text">' +
        '<h2 class="svx-title" id="svx-dialog-title">SHIVAX Intent Firewall</h2>' +
        '<div class="svx-subtitle">' + esc(modeTitle) + (st.options.fieldLabel ? ' · ' + esc(st.options.fieldLabel) : '') + '</div>' +
        '</div>' +
        '<button type="button" class="svx-lang" data-svx="lang" aria-label="' + (ne ? 'Switch to English' : 'नेपालीमा हेर्नुहोस्') + '">' + (ne ? 'EN' : 'नेपाली') + '</button>' +
        '<button type="button" class="svx-close" data-svx="close" aria-label="' + (ne ? 'बन्द गर्नुहोस्' : 'Close') + '">✕</button>' +
        '</div>';
    },

    _renderAuthAlert() {
      const st = this._state;
      const ne = st.lang === 'ne';
      const ia = this._ia();
      const auth = ia.authorization || {};
      if (!auth.headline) return '';
      const verdict = auth.verdict || 'ok';
      let cls = 'svx-alert-info';
      if (verdict === 'critical' || verdict === 'high') cls = 'svx-alert-critical';
      else if (verdict === 'caution') cls = 'svx-alert-warn';
      else if (verdict === 'ok' && auth.established) cls = 'svx-alert-ok';
      const parts = [];
      parts.push('<div class="svx-alert-title">' + esc(ne ? auth.headline.ne : auth.headline.en) + '</div>');
      const expl = auth.explanation && (ne ? auth.explanation.ne : auth.explanation.en);
      if (expl) parts.push('<p lang="' + (ne ? 'ne' : 'en') + '">' + esc(expl) + '</p>');
      const cons = auth.consequence && (ne ? auth.consequence.ne : auth.consequence.en);
      if (cons) parts.push('<p><strong>' + (ne ? 'सम्भावित परिणाम: ' : 'Potential consequence: ') + '</strong>' + esc(cons) + '</p>');
      const rec = auth.recommendation && (ne ? auth.recommendation.ne : auth.recommendation.en);
      if (rec) parts.push('<p><strong>' + (ne ? 'सुझाव: ' : 'Recommended: ') + '</strong>' + esc(rec) + '</p>');
      if (auth.established && auth.serious) {
        parts.push('<p class="svx-muted">' + (ne ? 'यो सम्भावित परिणाम हो, निश्चित भविष्यवाणी होइन।' : 'This is a potential outcome, not a certain prediction.') + '</p>');
      }
      return '<div class="svx-alert ' + cls + '" role="status">' + parts.join('') + '</div>';
    },

    _renderQuestions() {
      const st = this._state;
      const ne = st.lang === 'ne';
      const ia = this._ia();
      const rules = SHIVAXIntentRules;
      let html = '';

      if (this._showIntentQuestion()) {
        const q = (ia.prompts && ia.prompts.intentQuestion) || { en: 'What are you trying to do?', ne: 'तपाईं के गर्न खोज्दै हुनुहुन्छ?' };
        const current = st.selection.intentId || (ia.intent && ia.intent.expectedId) || '';
        html += '<div class="svx-card"><p class="svx-q">' + esc(ne ? q.ne : q.en) + '</p><div class="svx-options" role="group" aria-label="' + esc(ne ? q.ne : q.en) + '">';
        rules.INTENTS.forEach(function (intent) {
          html += '<button type="button" class="svx-chip-btn" data-svx="intent" data-id="' + esc(intent.id) + '" aria-pressed="' + (current === intent.id ? 'true' : 'false') + '">' + esc(ne ? intent.labelNe : intent.label) + '</button>';
        });
        html += '<button type="button" class="svx-chip-btn" data-svx="intent" data-id="other" aria-pressed="' + (current === 'other' ? 'true' : 'false') + '">' + (ne ? 'अरु केही' : 'Something else') + '</button>';
        html += '</div></div>';
      }

      if (this._askOtp()) {
        const q = (ia.prompts && ia.prompts.otpQuestion) || { en: 'What does your verification message say this code is for?', ne: 'तपाईंको सत्यापन सन्देशले यो कोड कसका लागि हो भन्छ?' };
        const note = (ia.prompts && ia.prompts.otpPrivacyNote) || { en: 'Never type the code here. SHIVAX never asks for your OTP or password.', ne: 'यहाँ कोड कदापि नलेख्नुहोस्। SHIVAX ले कदापि OTP वा पासवर्ड माग्दैन।' };
        html += '<div class="svx-card"><p class="svx-q">' + esc(ne ? q.ne : q.en) + '</p><div class="svx-options" role="group" aria-label="' + esc(ne ? q.ne : q.en) + '">';
        rules.OTP_PURPOSES.forEach(function (p) {
          html += '<button type="button" class="svx-chip-btn" data-svx="otp-purpose" data-id="' + esc(p.id) + '" aria-pressed="' + (st.selection.otpPurposeId === p.id ? 'true' : 'false') + '">' + esc(ne ? p.labelNe : p.label) + '</button>';
        });
        html += '</div><p class="svx-note">' + esc(ne ? note.ne : note.en) + '</p></div>';
      }
      return html;
    },

    _renderSummary() {
      const st = this._state;
      const ne = st.lang === 'ne';
      const ia = this._ia();
      const intent = ia.intent || {};
      const cats = ia.asksFor || [];
      const promises = ia.promises || [];
      let html = '<div class="svx-card">';
      html += '<p class="svx-card-title">' + (ne ? 'यो पेजले के माग्छ' : 'What this page appears to ask') + '</p>';
      if (intent.expectedLabel || intent.expectedLabelNe) {
        const conf = intent.confirmed ? (ne ? 'तपाईंले पुष्टि गरेको' : 'confirmed by you') : (intent.confidence === 'high' ? (ne ? 'उच्च विश्वस्तता' : 'high confidence') : intent.confidence === 'medium' ? (ne ? 'मध्यम विश्वस्तता' : 'medium confidence') : (ne ? 'कम विश्वस्तता' : 'low confidence'));
        html += '<p class="svx-text">' + (ne ? 'काम: ' : 'Action: ') + '<strong>' + esc(ne ? intent.expectedLabelNe : intent.expectedLabel) + '</strong> <span class="svx-muted">(' + esc(conf) + ')</span></p>';
      } else {
        html += '<p class="svx-text svx-muted">' + (ne ? 'काम स्पष्ट छैन। कृपया तल बताउनुहोस्।' : 'The action is not clear yet. Please confirm it below.') + '</p>';
      }
      if (cats.length) {
        html += '<div class="svx-chips" style="margin-top:8px">' + cats.map(function (c) {
          return '<span class="svx-chip svx-chip-' + esc(c.risk) + '">' + esc(ne ? c.labelNe : c.label) + '</span>';
        }).join('') + '</div>';
      }
      if (promises.length) {
        html += '<ul class="svx-list" style="margin-top:9px">' + promises.slice(0, 3).map(function (p) {
          return '<li class="svx-finding"><span class="svx-dot svx-dot-warn"></span><span>' + (ne ? 'पेजमा दाबा: ' : 'Page claim: ') + '<span class="svx-quote">“' + esc(p.text) + '”</span> (' + esc(String(p.type).replace(/_/g, ' ')) + ')</span></li>';
        }).join('') + '</ul>';
      }
      html += '</div>';
      return html;
    },

    _renderManipulation() {
      const st = this._state;
      const ne = st.lang === 'ne';
      const manip = this._ia().manipulation;
      if (!manip || !manip.categories || !manip.categories.length) return '';
      let html = '<div class="svx-card"><p class="svx-card-title">' + (ne ? 'भावनात्मक दबाब संकेत' : 'Persuasion pressure detected') + '</p><ul class="svx-list">';
      manip.categories.slice(0, 4).forEach(function (cat) {
        const ev = (manip.matches || []).filter(function (m) { return m.category === cat.id; }).slice(0, 2);
        html += '<li class="svx-finding"><span class="svx-dot svx-dot-warn"></span><span><strong>' + esc(ne ? cat.labelNe : cat.label) + '</strong> — ' + esc(ne ? cat.explanationNe : cat.explanationEn) +
          (ev.length ? '<div class="svx-evidence">' + ev.map(function (m) { return '“' + esc(m.evidence) + '”'; }).join(' · ') + '</div>' : '') + '</span></li>';
      });
      html += '</ul>';
      if (manip.noteEn) html += '<p class="svx-note">' + esc(ne ? manip.noteNe : manip.noteEn) + '</p>';
      html += '</div>';
      return html;
    },

    _renderDestination() {
      const st = this._state;
      const dest = st.destination;
      if (!dest || typeof SHIVAXDestination === 'undefined') return '';
      return '<div class="svx-card"><p class="svx-card-title">' + (st.lang === 'ne' ? 'जानकारीको गन्तव्य' : 'Where the information is declared to go') + '</p>' +
        SHIVAXDestination.renderFlowHTML(dest, st.lang) + '</div>';
    },

    _renderFindings() {
      const st = this._state;
      const ne = st.lang === 'ne';
      const risk = st.risk;
      if (!risk) return '';
      const top = (risk.awardedIndicators || []).slice(0, 5);
      if (!top.length) return '';
      let html = '<div class="svx-card"><p class="svx-card-title">' + (ne ? 'मुख्य संकेत' : 'Why this risk score') + '</p><ul class="svx-list">';
      top.forEach(function (ind) {
        html += '<li class="svx-finding"><span class="svx-dot ' + (ind.points >= 20 ? 'svx-dot-bad' : 'svx-dot-warn') + '"></span><span><strong>' + esc(ne ? ind.labelNe : ind.label) + '</strong> <span class="svx-muted">+' + ind.awardedPoints + '</span><div class="svx-evidence">' + esc(ind.explanation) + '</div></span></li>';
      });
      html += '</ul>';
      if (risk.notChecked && risk.notChecked.length) {
        html += '<p class="svx-note">' + (ne ? 'नचलेका जाँच: ' : 'Not checked: ') + esc(risk.notChecked.map(function (n) { return n.label; }).join(', ')) + '. ' + (ne ? 'नचलेको जानकारी अज्ञात मानिन्छ।' : 'Unknown information is shown as unknown.') + '</p>';
      }
      const ai = st.analysis && st.analysis.ai;
      if (ai && ai.available) {
        html += '<p class="svx-note">' + (ne ? 'स्थानीय AI सल्लाह: ' : 'Local AI advisory: ') + Math.round(ai.probability * 100) + '% ' + (ne ? 'स्क्याम ढाँचा' : 'scam-pattern score') + ' (' + esc(ai.modelVersion || '') + ', ' + (ne ? 'सल्लाह मात्र' : 'advisory only') + ')</p>';
      }
      html += '</div>';
      return html;
    },

    _renderOverride() {
      const st = this._state;
      const ne = st.lang === 'ne';
      if (!this._needsOverride()) return '';
      const label = st.mode === 'type'
        ? (ne ? 'म बुझ्छु कि यो जोखिमपूर्ण हुन सक्छ र म जे भए पनि जारी राख्न चाहन्छु।' : 'I understand this may be risky and I want to continue anyway.')
        : (ne ? 'म बुझ्छु कि यसले मेरो जानकारी जोखिमपूर्ण गन्तव्यमा पठाउन सक्छ।' : 'I understand this may send my information to a risky destination.');
      return '<label class="svx-override"><input type="checkbox" data-svx="override-checkbox"' + (st.overrideChecked ? ' checked' : '') + '><span>' + esc(label) + '</span></label>';
    },

    _renderMain() {
      const st = this._state;
      const ne = st.lang === 'ne';
      const ia = this._ia();
      const auth = ia.authorization || {};
      const mode = st.mode;
      const canBase = this._canProceedBase();
      const canApprove = this._canApprove();
      const needsOverride = this._needsOverride();

      let leadEn = 'SHIVAX checked this page before anything is sent.';
      let leadNe = 'केही पठाउनु अघि SHIVAX ले यो पेज जाँच गर्‍यो।';
      if (mode === 'type') {
        leadEn = 'Pause. Check what this field is for before you type.';
        leadNe = 'एकछिन रोक्नुहोस्। लेख्नु अघि यो फाँट कसका लागि हो जाँच्नुहोस्।';
      } else if (mode === 'submit') {
        leadEn = 'A form is about to send sensitive information.';
        leadNe = 'एउटा फारमले संवेदनशील जानकारी पठाउन लागेको छ।';
      }
      let body = '<div class="svx-body">';
      body += '<div>' + this._riskPill() + '</div>';
      body += '<p class="svx-lead">' + esc(ne ? leadNe : leadEn) + '</p>';
      body += this._renderSummary();
      body += this._renderQuestions();
      if (auth.headline) body += this._renderAuthAlert();
      body += this._renderDestination();
      body += this._renderManipulation();
      body += this._renderFindings();
      if (ia.summary) body += '<p class="svx-note">' + esc(ne ? ia.summary.ne : ia.summary.en) + '</p>';
      body += '</div>';

      let footer = '<div class="svx-foot">';
      if ((mode === 'type' || mode === 'submit')) {
        if (needsOverride) footer += this._renderOverride();
        if (!canBase) {
          footer += '<p class="svx-note">' + (this._askOtp() && !st.selection.otpPurposeId
            ? (ne ? 'जारी राख्नु अघि कोड कसका लागि हो छान्नुहोस्।' : 'Select what the code is for before you continue.')
            : (ne ? 'जारी राख्नु अघि तपाईं के गर्दै हुनुहुन्छ छान्नुहोस्।' : 'Select what you are trying to do before you continue.')) + '</p>';
        }
      }
      footer += '<div class="svx-actions">';
      if (mode === 'type' || mode === 'submit') {
        footer += '<button type="button" class="svx-btn svx-btn-danger" data-svx="cancel">' + (mode === 'type' ? (ne ? 'रद्द गरेर फर्कनुहोस्' : 'Cancel and go back') : (ne ? 'पेश नगर्नुहोस्' : 'Cancel submission')) + '</button>';
        footer += '<button type="button" class="svx-btn" data-svx="listen">' + (ne ? 'सुन्नुहोस्' : 'Listen') + '</button>';
        footer += '<button type="button" class="svx-btn svx-btn-warn" data-svx="replay">' + (ne ? 'स्क्याम रिप्ले' : 'Scam Replay') + '</button>';
        footer += '<button type="button" class="svx-btn svx-btn-primary" data-svx="approve"' + (canApprove ? '' : ' disabled') + '>' +
          (mode === 'type' ? (needsOverride ? (ne ? 'जे भए पनि लेख्नुहोस्' : 'Type anyway') : (ne ? 'लेख्न जारी राख्नुहोस्' : 'Continue typing')) : (ne ? 'स्वीकृत गरी पेश गर्नुहोस्' : 'Approve & submit')) + '</button>';
      } else {
        footer += '<button type="button" class="svx-btn" data-svx="close">' + (ne ? 'बन्द गर्नुहोस्' : 'Close') + '</button>';
        footer += '<button type="button" class="svx-btn" data-svx="listen">' + (ne ? 'सुन्नुहोस्' : 'Listen') + '</button>';
        footer += '<button type="button" class="svx-btn svx-btn-danger" data-svx="return-safety">' + (ne ? 'सुरक्षित फर्कनुहोस्' : 'Return to safety') + '</button>';
        footer += '<button type="button" class="svx-btn svx-btn-warn" data-svx="replay">' + (ne ? 'स्क्याम रिप्ले' : 'Scam Replay') + '</button>';
      }
      footer += '</div></div>';
      return body + footer;
    },

    _replay() {
      const st = this._state;
      return SHIVAXReplay.build({ intentAnalysis: st.analysis && st.analysis.intentAnalysis, risk: st.risk, destination: st.destination }, st.lang);
    },

    _renderReplay() {
      const st = this._state;
      const ne = st.lang === 'ne';
      const replay = this._replay();
      const stage = replay.stages[Math.min(st.stageIndex, replay.stages.length - 1)];
      const c = replay.controls;
      const canApprove = this._canApprove();
      const canProceed = this._canProceedBase();
      const isLast = st.stageIndex >= replay.stages.length - 1;

      let body = '<div class="svx-body">';
      body += '<div>' + this._riskPill() + '</div>';
      body += '<div class="svx-stepper">' + replay.stages.map(function (s, i) {
        const cls = i === st.stageIndex ? 'svx-step-active' : (i < st.stageIndex ? 'svx-step-done' : '');
        return '<div class="svx-step-dot ' + cls + '" aria-current="' + (i === st.stageIndex ? 'step' : 'false') + '">' + (i + 1) + ' · ' + esc(String(s.title).split(' ')[0]) + '</div>';
      }).join('') + '</div>';
      body += '<div class="svx-stage" data-stage="' + esc(stage.id) + '">';
      body += '<h3 class="svx-stage-title">' + esc((ne ? 'चरण ' : 'Stage ') + stage.step + ' · ' + stage.title) + '</h3>';
      body += '<p class="svx-stage-body">' + esc(stage.body) + '</p>';
      body += '<ul class="svx-list">' + stage.bullets.map(function (b) {
        return '<li class="svx-finding"><span class="svx-dot ' + (stage.tone === 'bad' ? 'svx-dot-bad' : stage.tone === 'warn' ? 'svx-dot-warn' : stage.tone === 'ok' ? 'svx-dot-ok' : '') + '"></span><span>' + esc(ne ? b.ne : b.en) + '</span></li>';
      }).join('') + '</ul>';
      body += '</div>';
      body += '<div class="svx-disclaimer">' + esc(stage.disclaimer || replay.disclaimer) + '</div>';
      body += '</div>';

      let footer = '<div class="svx-foot">';
      if (this._needsOverride() && (st.mode === 'type' || st.mode === 'submit')) footer += this._renderOverride();
      footer += '<div class="svx-actions">';
      footer += '<button type="button" class="svx-btn" data-svx="prev"' + (st.stageIndex === 0 ? ' disabled' : '') + '>' + esc(c.previous) + '</button>';
      footer += '<button type="button" class="svx-btn" data-svx="replay-restart">' + esc(c.replay) + '</button>';
      footer += '<button type="button" class="svx-btn" data-svx="listen-stage">' + esc(c.listen) + '</button>';
      if (isLast) {
        footer += '<button type="button" class="svx-btn svx-btn-primary" data-svx="back-to-review">' + (ne ? 'समीक्षामा फर्कनुहोस्' : 'Back to review') + '</button>';
      } else {
        footer += '<button type="button" class="svx-btn svx-btn-primary" data-svx="next">' + esc(c.next) + '</button>';
      }
      footer += '</div>';
      footer += '<div class="svx-actions">';
      if (st.mode === 'type' || st.mode === 'submit') {
        footer += '<button type="button" class="svx-btn svx-btn-danger" data-svx="cancel">' + esc(st.mode === 'type' ? (ne ? 'रद्द गरेर फर्कनुहोस्' : 'Cancel and go back') : c.cancelSubmission) + '</button>';
        footer += '<button type="button" class="svx-btn svx-btn-ghost" data-svx="return-safety">' + esc(c.returnToSafety) + '</button>';
        footer += '<button type="button" class="svx-btn svx-btn-primary" data-svx="approve"' + (canApprove ? '' : ' disabled') + '>' +
          (st.mode === 'type' ? (ne ? 'जारी राख्नुहोस्' : 'Continue') : (c.overrideConfirm)) + '</button>';
      } else {
        footer += '<button type="button" class="svx-btn svx-btn-ghost" data-svx="close">' + esc(c.returnToSafety) + '</button>';
      }
      footer += '</div>';
      if (!canProceed && (st.mode === 'type' || st.mode === 'submit')) {
        footer += '<p class="svx-note">' + (ne ? 'स्वीकृति दिनु अघि समीक्षामा प्रश्नको जवाफ दिनुहोस्।' : 'Answer the questions in review before you approve.') + '</p>';
      }
      if (st.mode === 'review') {
        footer += '<p class="svx-note">' + (ne ? 'यो प्रयोग गर्ने अवस्था होइन; कुनै फारम पेश हुँदैन।' : 'This is an educational replay only. No form is submitted.') + '</p>';
      }
      footer += '</div>';
      return body + footer;
    },

    _bind() {
      const self = this;
      const root = this._shadow.querySelector('.svx-root, .svx-overlay');
      if (!root) return;
      root.addEventListener('click', function (e) {
        if (!e.isTrusted) return;
        const target = e.target && e.target.closest ? e.target.closest('[data-svx]') : null;
        if (!target) return;
        self._onAction(target.getAttribute('data-svx'), target);
      });
      this._shadow.querySelectorAll('[data-svx="override-checkbox"]').forEach(function (cb) {
        cb.addEventListener('change', function () {
          if (!self._state) return;
          self._state.overrideChecked = !!cb.checked;
          const approve = self._shadow.querySelector('[data-svx="approve"]');
          if (approve) approve.disabled = !self._canApprove();
        });
      });
    },

    _onAction(action, el) {
      const st = this._state;
      if (!st) return;
      const cb = (st.options && st.options.callbacks) || {};

      if (action === 'lang') {
        st.lang = st.lang === 'ne' ? 'en' : 'ne';
        this._render();
        return;
      }
      if (action === 'close') {
        if (st.mode === 'type' || st.mode === 'submit') {
          this._handleCancel();
          return;
        }
        if (typeof cb.onClose === 'function') cb.onClose('closed');
        this.close('closed', true);
        return;
      }
      if (action === 'cancel') {
        this._handleCancel();
        return;
      }
      if (action === 'return-safety') {
        if (typeof cb.onCancel === 'function') { try { cb.onCancel('return-to-safety'); } catch (e) {} }
        this.close('return-to-safety', true);
        return;
      }
      if (action === 'intent') {
        st.selection.intentId = el.getAttribute('data-id');
        st.overrideChecked = false;
        this._recompute();
        this._render();
        return;
      }
      if (action === 'otp-purpose') {
        st.selection.otpPurposeId = el.getAttribute('data-id');
        st.overrideChecked = false;
        this._recompute();
        this._render();
        return;
      }
      if (action === 'listen') {
        this._speakPayload(true);
        return;
      }
      if (action === 'replay') {
        st.view = 'replay';
        st.stageIndex = 0;
        this._render();
        return;
      }
      if (action === 'next') {
        st.stageIndex = Math.min(st.stageIndex + 1, 4);
        this._render();
        return;
      }
      if (action === 'prev') {
        st.stageIndex = Math.max(0, st.stageIndex - 1);
        this._render();
        return;
      }
      if (action === 'replay-restart') {
        st.stageIndex = 0;
        this._render();
        return;
      }
      if (action === 'back-to-review') {
        st.view = 'main';
        this._render();
        return;
      }
      if (action === 'listen-stage') {
        const replay = this._replay();
        const stage = replay.stages[Math.min(st.stageIndex, replay.stages.length - 1)];
        if (typeof SHIVAXVoice !== 'undefined') {
          const textEn = stage.title + '. ' + stage.body + ' ' + stage.bullets.map(function (b) { return b.en; }).join(' ');
          const textNe = stage.title + '। ' + stage.body + ' ' + stage.bullets.map(function (b) { return b.ne; }).join(' ');
          SHIVAXVoice.speak({ key: 'replay:' + (st.analysis && st.analysis.context && st.analysis.context.hostname) + ':' + st.stageIndex + ':' + st.lang, en: textEn, ne: textNe, type: st.stageIndex === 3 ? 'mismatch' : 'warning', lang: st.lang, force: true });
        }
        return;
      }
      if (action === 'approve') {
        if (!this._canApprove()) return;
        if (typeof cb.onApprove === 'function') {
          const mode = st.mode;
          const selection = {
            intentId: st.selection.intentId,
            otpPurposeId: st.selection.otpPurposeId,
            analysis: st.analysis,
            risk: st.risk
          };
          this.close('approved', true);
          try { cb.onApprove(selection, mode); } catch (e) {}
        }
        return;
      }
    },

    _handleCancel() {
      const st = this._state;
      if (!st) return;
      const cb = (st.options && st.options.callbacks) || {};
      const mode = st.mode;
      this.close('cancelled', true);
      if (typeof cb.onCancel === 'function') {
        try { cb.onCancel(mode === 'submit' ? 'cancel-submit' : 'cancel'); } catch (e) {}
      }
    },

    // ----------------------------------------------------------------
    // Automatic page warning (banner / blocking overlay) in a Shadow DOM
    // ----------------------------------------------------------------
    showPageWarning(opts) {
      const doc = this._doc();
      if (!doc || !opts || !opts.risk) return;
      this._ensureFont();
      const ne = opts.lang === 'ne';
      const risk = opts.risk;
      const level = risk.level;
      if (level === 'low') { this.hidePageWarning(); return; }
      this._warnCallbacks = opts;
      if (!this._warnHost) {
        const host = doc.createElement('div');
        host.id = 'shivax-page-warning-host';
        host.className = 'svx-warn-host';
        (doc.documentElement || doc.body).appendChild(host);
        this._warnHost = host;
        this._warnShadow = host.attachShadow({ mode: 'open' });
      }
      const self = this;
      const top = (risk.awardedIndicators || [])[0];
      const summary = top ? (ne ? top.labelNe : top.label) : (ne ? risk.band.labelNe : risk.band.label);
      let inner = '<style>' + styles() + '</style>';
      if (level === 'caution') {
        inner += '<div class="svx-banner svx-banner-caution" role="status">' +
          '<div class="svx-banner-text"><strong>' + (ne ? 'सावधान · जोखिम ' : 'Caution · risk ') + risk.score + '/100</strong>' + esc(summary) + '</div>' +
          '<div class="svx-banner-actions"><button type="button" data-svx-warn="review">' + (ne ? 'हेर्नुहोस्' : 'Review') + '</button><button type="button" data-svx-warn="dismiss" aria-label="Dismiss">✕</button></div></div>';
      } else if (level === 'high') {
        inner += '<div class="svx-banner svx-banner-high" role="alert">' +
          '<div class="svx-banner-text"><strong>' + (ne ? 'मार्का उच्च जोखिम · ' : 'High risk · ') + risk.score + '/100</strong>' + esc(summary) + ' — ' + esc(ne ? risk.recommendedAction.ne : risk.recommendedAction.en) + '</div>' +
          '<div class="svx-banner-actions"><button type="button" class="svx-b-primary" data-svx-warn="review">' + (ne ? 'समीक्षा गर्नुहोस्' : 'Review') + '</button><button type="button" data-svx-warn="dismiss" aria-label="Dismiss">✕</button></div></div>';
      } else {
        inner += '<div class="svx-block" role="alertdialog" aria-modal="true" aria-label="SHIVAX critical risk warning">' +
          '<div class="svx-block-card">' +
          '<span class="svx-ribbon svx-level-critical">' + (ne ? 'अत्यधिक जोखिम · ' : 'Critical risk · ') + risk.score + '/100</span>' +
          '<h2>' + (ne ? 'यो पेज जोखिमपूर्ण देखिन्छ' : 'This page looks dangerous') + '</h2>' +
          '<p>' + (ne ? risk.band.labelNe : risk.band.label) + '. ' + esc(summary) + '.</p>' +
          '<p>' + esc(ne ? risk.recommendedAction.ne : risk.recommendedAction.en) + '</p>' +
          '<p>' + (ne ? 'यो जोखिम स्कोर संकेत हो, नापिएको सम्भावना होइन।' : 'This risk score is a heuristic indicator, not a measured probability.') + '</p>' +
          '<div class="svx-block-actions">' +
          '<button type="button" class="svx-b-primary" data-svx-warn="leave">' + (ne ? 'यो पेज छोड्नुहोस्' : 'Leave this page') + '</button>' +
          '<button type="button" data-svx-warn="review">' + (ne ? 'SHIVAX मा समीक्षा गर्नुहोस्' : 'Review in SHIVAX') + '</button>' +
          '</div></div></div>';
      }
      this._warnShadow.innerHTML = inner;
      const rootEl = this._warnShadow.querySelector('.svx-banner, .svx-block');
      if (rootEl) rootEl.setAttribute('data-level', level);
      if (!this._warnClickHandler) {
        this._warnClickHandler = function (e) {
          if (!e.isTrusted) return;
          const btn = e.target && e.target.closest ? e.target.closest('[data-svx-warn]') : null;
          if (!btn) return;
          const action = btn.getAttribute('data-svx-warn');
          const cbs = self._warnCallbacks || {};
          if (action === 'review') { if (typeof cbs.onReview === 'function') cbs.onReview(); }
          else if (action === 'dismiss') { self.hidePageWarning(); }
          else if (action === 'leave') { if (typeof cbs.onLeave === 'function') cbs.onLeave(); }
        };
        this._warnShadow.addEventListener('click', this._warnClickHandler);
      }
    },

    hidePageWarning() {
      if (this._warnHost && this._warnHost.parentNode) this._warnHost.parentNode.removeChild(this._warnHost);
      this._warnHost = null;
      this._warnShadow = null;
      this._warnClickHandler = null;
      this._warnCallbacks = null;
    }
  };

  if (typeof window !== 'undefined') window.SHIVAXInterventionUI = SHIVAXInterventionUI;
  if (typeof self !== 'undefined') self.SHIVAXInterventionUI = SHIVAXInterventionUI;
  if (typeof module !== 'undefined' && module.exports) module.exports = SHIVAXInterventionUI;
})();
