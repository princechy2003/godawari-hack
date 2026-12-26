// SHIVAX configuration: scoring weights, risk bands, brands and limits.
// Every number here is a heuristic weight, not a measured probability.
const SHIVAXConfig = {
  VERSION: '0.1.0',
  PRODUCT: 'SHIVAX Intent Firewall',

  // Optional backend (never required to use the extension)
  API_URLS: ['http://localhost:3000'],
  ENABLE_BACKEND: false,

  DEFAULT_LANGUAGE: 'en',

  // Risk bands required by the product spec (0 = low risk, 100 = critical risk)
  RISK_BANDS: [
    { id: 'low', min: 0, max: 29, label: 'Low observed risk', labelNe: '\u0915\u092E \u091c\u094b\u0916\u093f\u092E', color: '#2ee6a6' },
    { id: 'caution', min: 30, max: 59, label: 'Caution', labelNe: '\u0938\u093e\u0935\u0927\u093e\u0928', color: '#f5a524' },
    { id: 'high', min: 60, max: 79, label: 'High risk', labelNe: '\u092e\u093e\u0930\u094d\u0915\u093e \u0909\u091a\u094d\u091a \u091c\u094b\u0916\u093f\u092E', color: '#ff7a45' },
    { id: 'critical', min: 80, max: 100, label: 'Critical risk', labelNe: '\u0905\u0924\u094d\u092f\u0927\u093f\u0915 \u091c\u094b\u0916\u093f\u092E', color: '#ff4d5e' }
  ],

  // Group caps stop correlated signals from being counted again and again.
  GROUP_CAPS: {
    threat_intel: 75,
    domain_reputation: 40,
    transport: 25,
    url_structure: 30,
    page_content: 35,
    brand: 25,
    manipulation: 30,
    intent: 50,
    redirects: 15,
    ai_advisory: 10
  },

  GROUP_LABELS: {
    threat_intel: 'Threat intelligence',
    domain_reputation: 'Domain registration',
    transport: 'Connection security',
    url_structure: 'Web address structure',
    page_content: 'Page code and layout',
    brand: 'Organization identity',
    manipulation: 'Persuasion pressure',
    intent: 'Intent comparison',
    redirects: 'Redirect behavior',
    ai_advisory: 'Local AI advisory'
  },

  SCORE: {
    KNOWN_MALICIOUS_LIST: 70,
    SAFE_BROWSING_MALWARE: 65,
    SAFE_BROWSING_SOCIAL_ENGINEERING: 60,
    SAFE_BROWSING_UNWANTED: 40,
    SAFE_BROWSING_OTHER: 45,

    RDAP_AGE_1D: 35,
    RDAP_AGE_7D: 25,
    RDAP_AGE_30D: 12,
    RDAP_AGE_90D: 4,
    RDAP_PRIVACY: 2,

    NO_HTTPS: 15,
    TLS_SELF_SIGNED: 15,
    TLS_EXPIRED: 20,
    TLS_HOSTNAME_MISMATCH: 25,
    TLS_UNTRUSTED_ISSUER: 8,
    TLS_NOT_YET_VALID: 15,
    PASSWORD_ON_HTTP: 15,

    IP_ADDRESS: 20,
    PUNYCODE: 20,
    EXCESSIVE_SUBDOMAINS: 6,
    SUSPICIOUS_TLD: 6,
    LONG_URL: 3,
    ENCODED_CHARS: 3,
    SHORTENER: 10,
    SUSPICIOUS_KEYWORDS: 4,
    SUSPICIOUS_PATH: 4,
    AT_SYMBOL: 8,

    HIDDEN_IFRAMES: 12,
    OBFUSCATED_JS: 8,
    CLIPBOARD_HIJACK: 10,
    CRYPTO_MINER: 20,
    DATA_EXFIL: 10,
    EXTERNAL_FORM_ACTION: 8,
    FAKE_LOGIN_PAGE: 12,
    FAKE_SECURITY_BADGE: 6,
    OVERLAY_POPUP: 5,
    BASE_TAG_HIJACK: 12,
    META_REFRESH_EXTERNAL: 8,
    CRYPTO_WALLET_CONNECT: 10,
    EXCESSIVE_KEYLOGGERS: 5,

    BRAND_MISMATCH: 25,
    BRAND_DOMAIN_LOOKALIKE: 20,

    REDIRECT_CROSS_DOMAIN: 8,
    REDIRECT_HTTPS_DOWNGRADE: 12,
    REDIRECT_MANY_HOPS: 5
  },

  // Curated demonstration list. These exact hosts are flagged as known-malicious.
  KNOWN_MALICIOUS: [
    'evil.com', 'evil.net', 'malware.com', 'phishing.com',
    'secure-bankofamerica.com', 'secure-paypal.com',
    'login-facebook.com', 'google-verify.com',
    'apple-id-verify.com', 'microsoft-security.com',
    'amazon-verify.com', 'netflix-billing.com',
    'crypto-wallet-verify.com', 'metamask-verify.com'
  ],

  // Recognized legitimate domains. A match removes no evidence from the score;
  // it only adds a positive observation.
  KNOWN_SAFE: [
    'google.com', 'youtube.com', 'google.co.uk', 'google.de', 'google.fr', 'google.ca', 'google.co.jp', 'google.com.au', 'google.org',
    'facebook.com', 'fb.com', 'fbcdn.net', 'instagram.com', 'whatsapp.com', 'whatsapp.net', 'meta.com',
    'twitter.com', 'x.com', 'twimg.com', 'linkedin.com', 'licdn.com',
    'microsoft.com', 'live.com', 'outlook.com', 'office.com', 'office365.com', 'azure.com', 'msn.com', 'bing.com', 'xbox.com', 'windows.com',
    'apple.com', 'icloud.com', 'mzstatic.com',
    'amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.ca', 'amazon.in', 'aws.amazon.com',
    'github.com', 'netflix.com', 'paypal.com', 'ebay.com', 'etsy.com', 'shopify.com', 'medium.com',
    'reddit.com', 'stackoverflow.com', 'wikipedia.org', 'imdb.com', 'spotify.com', 'twitch.tv',
    'discord.com', 'pinterest.com', 'zoom.us', 'dropbox.com', 'slack.com', 'adobe.com',
    'esewa.com.np', 'khalti.com', 'imepay.com.np', 'connectips.com', 'nabilbank.com', 'nicasiabank.com', 'nrb.org.np'
  ],

  SUSPICIOUS_TLDS: [
    '.xyz', '.top', '.buzz', '.tk', '.ml', '.ga', '.cf', '.gq',
    '.click', '.download', '.link', '.racing', '.win', '.bid',
    '.stream', '.date', '.review', '.trade', '.accountant',
    '.science', '.party', '.cricket', '.faith', '.loan',
    '.kim', '.men', '.gdn', '.cam', '.lol', '.sbs', '.cfd', '.cyou', '.uno', '.monster', '.surf'
  ],

  SHORTENERS: [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd',
    'buff.ly', 'ow.ly', 'rb.gy', 'cutt.ly', 'shorturl.at',
    'adf.ly', 'bc.vc', 'tiny.cc', 'lnkd.in', 'youtu.be',
    't.ly', 'v.gd', 'qr.ae'
  ],

  SUSPICIOUS_HOST_KEYWORDS: [
    'login', 'verify', 'account', 'secure', 'update',
    'password', 'signin', 'confirm', 'auth', 'banking',
    'wallet', 'crypto', 'airdrop', 'support', 'recover',
    'restore', 'suspended', 'locked', 'urgent', 'alert', 'notice'
  ],

  SUSPICIOUS_PATHS: [
    /\/login/i, /\/signin/i, /\/verify/i, /\/account/i,
    /\/update.*password/i, /\/confirm/i, /\/banking/i,
    /\/wp-admin/i, /\/cgi-bin/i, /\/\.env/i,
    /\.php.*\?/, /\.asp.*\?/, /\/claim/i, /\/reward/i, /\/airdrop/i,
    /\/connect.*wallet/i
  ],

  // Payment processors that are commonly used by real shops.
  // Being on this list is informational and never proves a page is safe.
  RECOGNIZED_PAYMENT_PROCESSORS: [
    'stripe.com', 'paypal.com', 'checkout.com', 'razorpay.com', 'adyen.com',
    'esewa.com.np', 'khalti.com', 'imepay.com.np', 'connectips.com'
  ],

  // Real organizations checked for impersonation.
  BRANDS: {
    google: { name: 'Google', keywords: ['google', 'gmail', 'youtube', 'google account', 'google sign-in', 'google workspace'], domains: ['google.com', 'gmail.com', 'youtube.com', 'google.co.uk', 'google.de', 'google.fr', 'google.ca', 'google.com.au', 'google.co.np', 'google.org', 'googleapis.com', 'gstatic.com'] },
    facebook: { name: 'Facebook', keywords: ['facebook', 'fb login', 'meta account', 'instagram login', 'whatsapp'], domains: ['facebook.com', 'fb.com', 'fbcdn.net', 'instagram.com', 'whatsapp.com', 'whatsapp.net', 'meta.com'] },
    apple: { name: 'Apple', keywords: ['apple account', 'icloud', 'apple id', 'apple sign-in', 'itunes'], domains: ['apple.com', 'icloud.com', 'mzstatic.com', 'itunes.apple.com'] },
    microsoft: { name: 'Microsoft', keywords: ['microsoft account', 'outlook login', 'office 365', 'azure', 'windows live', 'msn'], domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'office365.com', 'azure.com', 'msn.com', 'bing.com', 'xbox.com', 'windows.com'] },
    amazon: { name: 'Amazon', keywords: ['amazon account', 'aws login', 'amazon prime'], domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.ca', 'amazon.in', 'aws.amazon.com'] },
    paypal: { name: 'PayPal', keywords: ['paypal login', 'paypal account'], domains: ['paypal.com', 'paypal.co.uk'] },
    netflix: { name: 'Netflix', keywords: ['netflix login', 'netflix account', 'netflix billing'], domains: ['netflix.com'] },
    github: { name: 'GitHub', keywords: ['github login', 'github account'], domains: ['github.com'] },
    esewa: { name: 'eSewa', keywords: ['esewa', 'esewa wallet'], domains: ['esewa.com.np'] },
    khalti: { name: 'Khalti', keywords: ['khalti', 'khalti wallet'], domains: ['khalti.com'] },
    imepay: { name: 'IME Pay', keywords: ['ime pay', 'imepay', 'ime pay wallet'], domains: ['imepay.com.np'] },
    connectips: { name: 'ConnectIPS', keywords: ['connectips', 'connect ips'], domains: ['connectips.com'] },
    nabilbank: { name: 'Nabil Bank', keywords: ['nabil bank', 'nabil banking'], domains: ['nabilbank.com'] },
    nicasiabank: { name: 'NIC Asia Bank', keywords: ['nic asia', 'nic asia bank'], domains: ['nicasiabank.com'] }
  },

  // Fictional organizations used only by the offline demo. Never used for real sites.
  DEMO_BRANDS: {
    himalpay: { name: 'HimalPay', keywords: ['himalpay', 'himalpay wallet', 'himalpay account'], domains: ['himalpay.demo', 'wallet.himalpay.demo'] },
    sagarmathabank: { name: 'Sagarmatha Bank', keywords: ['sagarmatha bank', 'sagarmatha internet banking'], domains: ['sagarmatha-bank.demo', 'ib.sagarmatha-bank.demo'] },
    lumbinimart: { name: 'Lumbini Mart', keywords: ['lumbini mart', 'lumbini store'], domains: ['lumbinimart.demo'] },
    everesttelecom: { name: 'Everest Telecom', keywords: ['everest telecom', 'everest mobile'], domains: ['everesttelecom.demo'] }
  },

  LIMITS: {
    maxText: 6000,
    maxHeadings: 25,
    maxButtons: 30,
    maxForms: 20,
    maxEvidence: 140,
    maxHistory: 50
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXConfig;
}
