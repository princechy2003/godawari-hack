// Loads the browser engine files into a Node VM context, in the same order as
// the extension content script list. No browser APIs are required.
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..', '..');

const ENGINE_FILES = [
  'engine/utils.js',
  'engine/config.js',
  'engine/scanner.js',
  'engine/analyzer.js',
  'engine/intent-rules.js',
  'engine/manipulation-detector.js',
  'engine/authorization-check.js',
  'engine/destination-visualizer.js',
  'engine/replay-script.js',
  'engine/voice.js',
  'engine/model/shivax-ai-model.js',
  'engine/ai-model.js',
  'engine/context-analyzer.js',
  'engine/intent-engine.js',
  'engine/intervention-ui.js'
];

const EXPORTS = [
  'SHIVAXUtils', 'SHIVAXConfig', 'SHIVAXScanner', 'SHIVAXAnalyzer', 'SHIVAXIntentRules',
  'SHIVAXManipulationDetector', 'SHIVAXAuthorization', 'SHIVAXDestination', 'SHIVAXReplay',
  'SHIVAXVoice', 'SHIVAXAI', 'SHIVAXContextAnalyzer', 'SHIVAXIntentEngine', 'SHIVAXInterventionUI'
];

function loadEngine(options) {
  options = options || {};
  const files = (options.files || ENGINE_FILES).slice();
  const sandbox = {
    console: console,
    URL: URL,
    AbortController: AbortController,
    setTimeout: setTimeout,
    clearTimeout: clearTimeout,
    module: { exports: {} },
    exports: {},
    // Minimal SpeechSynthesisUtterance for voice tests (no browser speech engine in Node).
    SpeechSynthesisUtterance: function SpeechSynthesisUtterance(text) { this.text = text; this.lang = ''; }
  };
  if (options.extraGlobals) Object.assign(sandbox, options.extraGlobals);
  sandbox.globalThis = sandbox;
  // UI modules attach themselves to window/self.
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  vm.createContext(sandbox);
  files.forEach(function (file) {
    vm.runInContext(fs.readFileSync(path.join(ROOT, file), 'utf8'), sandbox, { filename: file });
  });
  return vm.runInContext('({' + EXPORTS.map(function (name) {
    return name + ": (typeof " + name + " !== 'undefined' ? " + name + ' : undefined)';
  }).join(',') + '})', sandbox);
}

function baseContext(overrides) {
  return Object.assign({
    url: 'https://shop.example.com/account',
    hostname: 'shop.example.com',
    protocol: 'https:',
    title: '',
    headings: [],
    buttons: [],
    labels: [],
    textSample: '',
    sensitiveFields: [],
    sensitiveCategories: [],
    forms: [],
    declaredDestinations: [],
    metaRefresh: [],
    signals: {}
  }, overrides || {});
}

module.exports = { loadEngine, baseContext, ENGINE_FILES, ROOT };
