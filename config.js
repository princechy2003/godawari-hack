const TrustLensConfig = {
  // Backend API URLs (tried in order, first working one is used)
  // For development: http://localhost:3000
  // For production: change to your deployed server URL
  API_URLS: [
    'http://localhost:3000',
    'https://trustlens-api.onrender.com'
  ],
  API_URL: 'http://localhost:3000', // fallback, auto-updated

  // Enable/disable backend
  ENABLE_BACKEND: false,

  // Feature toggles
  PASSWORD_SHIELD: true,
  DEEPFAKE_DETECTION: true,

  // Show alert on high-risk pages
  SHOW_ALERTS: true,

  // ===== SCORING =====
  // Unknown domains start with a BASE penalty (not 100).
  // This is critical - we should NOT assume unknown sites are safe.
  BASE_SCORE_UNKOWN: 80,
  BASE_SCORE_KNOWN_SAFE: 95,

  SCORE: {
    // === THREAT INTELLIGENCE (highest weight) ===
    SAFE_BROWSING_MALWARE: 60,
    SAFE_BROWSING_SOCIAL_ENGINEERING: 55,
    SAFE_BROWSING_UNWANTED: 40,
    PHISHTANK_LISTED: 60,
    URLHAUS_LISTED: 55,
    VIRUSTOTAL_MALICIOUS: 50,
    VIRUSTOTAL_SUSPICIOUS: 15,

    // === DOMAIN REPUTATION ===
    KNOWN_MALICIOUS_DOMAIN: 70,
    DOMAIN_AGE_1D: 40,
    DOMAIN_AGE_7D: 30,
    DOMAIN_AGE_30D: 15,
    DOMAIN_AGE_90D: 5,
    SUSPICIOUS_REGISTRAR: 10,
    PRIVACY_PROTECTED: 3,

    // === SSL/TLS ===
    NO_HTTPS: 20,
    SSL_SELF_SIGNED: 20,
    SSL_EXPIRED: 25,
    SSL_HOSTNAME_MISMATCH: 30,
    SSL_ISSUER_UNTRUSTED: 10,

    // === URL SIGNALS ===
    IP_ADDRESS: 25,
    PUNYCODE: 25,
    EXCESSIVE_SUBDOMAINS: 10,
    SUSPICIOUS_TLD: 10,
    LONG_URL: 5,
    ENCODED_CHARS: 5,
    SHORTENER: 15,
    SUSPICIOUS_KEYWORDS: 5,
    SUSPICIOUS_PATH: 5,

    // === PAGE ANALYSIS ===
    HIDDEN_IFRAMES: 20,
    OBFUSCATED_JS: 15,
    CLIPBOARD_HIJACK: 20,
    CRYPTO_MINER: 30,
    DATA_EXFIL: 15,
    FORM_SUBMITS_EXTERNALLY: 10,
    PASSWORD_FIELD_NO_HTTPS: 15,
    BRAND_MISMATCH: 30,

    // === DECEPTIVE PATTERNS (NEW) ===
    FAKE_LOGIN_PAGE: 25,
    URGENCY_LANGUAGE: 10,
    FAKE_SECURITY_BADGE: 15,
    DOWNLOAD_PROMPT: 10,
    REDIRECT_CHAIN: 15,
    SCRIPT_FROM_SUSPICIOUS_SOURCE: 10,
    OVERLAY_POPUP: 10,
    CRYPTO_WALLET_CONNECT: 20,

    // === POSITIVE SIGNALS ===
    DOMAIN_AGE_2Y: 3,
    KNOWN_SAFE_DOMAIN: 0,
    NO_SUSPICIOUS_INDICATORS: 2,

    // === DEEPFAKE DETECTION ===
    DEEPFAKE_AI_SOURCE: 30,
    DEEPFAKE_AI_DIMENSIONS: 10,
    DEEPFAKE_DOMAIN: 50,
    DEEPFAKE_GENERATED_SITE: 50,

    // === PASSWORD BREACH ===
    PASSWORD_BREACHED: 10,
  },

  // Known malicious domains (common phishing/malware targets)
  KNOWN_MALICIOUS: [
    'evil.com', 'evil.net', 'malware.com', 'phishing.com',
    'hack.com', 'crack.com', 'keylog.com',
    'secure-bankofamerica.com', 'secure-paypal.com',
    'login-facebook.com', 'google-verify.com',
    'apple-id-verify.com', 'microsoft-security.com',
    'amazon-verify.com', 'netflix-billing.com',
    'crypto-wallet-verify.com', 'metamask-verify.com',
    'uniswap-connect.com', 'airdrop-claim.com'
  ],

  // Known safe domains (only these get the safe bonus)
  KNOWN_SAFE: [
    'google.com', 'youtube.com', 'google.co.uk', 'google.de',
    'google.fr', 'google.ca', 'google.co.jp', 'google.com.au',
    'google.org', 'facebook.com', 'fb.com', 'fbcdn.net', 'instagram.com',
    'whatsapp.com', 'whatsapp.net', 'meta.com',
    'twitter.com', 'x.com', 'twimg.com',
    'linkedin.com', 'licdn.com',
    'microsoft.com', 'live.com', 'outlook.com', 'office.com',
    'office365.com', 'azure.com', 'msn.com', 'bing.com',
    'xbox.com', 'windows.com',
    'apple.com', 'icloud.com', 'mzstatic.com',
    'amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr',
    'amazon.ca', 'amazon.in', 'aws.amazon.com',
    'github.com', 
    'netflix.com', 'paypal.com', 'ebay.com', 'etsy.com',
    'shopify.com', 'medium.com',
    'reddit.com', 'stackoverflow.com', 'wikipedia.org',
    'quora.com', 'imdb.com', 'spotify.com', 'twitch.tv',
    'discord.com', 'pinterest.com', 'zoom.us', 'dropbox.com',
    'slack.com', 'adobe.com', 'oracle.com', 'ibm.com',
    'intel.com', 'nvidia.com', 'tesla.com', 'cloudflare.com',
    'mozilla.org', 'firefox.com', 
    'akamai.com', 'fastly.net'
  ],

  // Suspicious TLDs
  SUSPICIOUS_TLDS: [
    '.xyz', '.top', '.buzz', '.tk', '.ml', '.ga', '.cf', '.gq',
    '.click', '.download', '.link', '.racing', '.win', '.bid',
    '.stream', '.date', '.review', '.trade', '.accountant',
    '.science', '.party', '.cricket', '.faith', '.loan',
    '.melbourne', '.kim', '.men', '.gdn', '.cam', '.lol',
    '.sbs', '.cfd', '.cyou', '.uno', '.monster', '.surf'
  ],

  // URL shorteners
  SHORTENERS: [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd',
    'buff.ly', 'ow.ly', 'rb.gy', 'cutt.ly', 'shorturl.at',
    'adf.ly', 'bc.vc', 'tiny.cc', 'lnkd.in', 'youtu.be',
    't.ly', 'ooO.uy', 'v.gd', 'qr.ae'
  ],

  // Suspicious keywords in hostname
  SUSPICIOUS_HOST_KEYWORDS: [
    'login', 'verify', 'account', 'secure', 'update',
    'password', 'signin', 'confirm', 'auth', 'banking',
    'wallet', 'crypto', 'metamask', 'uniswap', 'airdrop',
    'support', 'help', 'recover', 'restore', 'suspended',
    'locked', 'urgent', 'alert', 'notice'
  ],

  // Suspicious path patterns
  SUSPICIOUS_PATHS: [
    /\/login/i, /\/signin/i, /\/verify/i, /\/account/i,
    /\/update.*password/i, /\/confirm/i, /\/banking/i,
    /\/wp-admin/i, /\/cgi-bin/i, /\/\.env/i, /\/config/i,
    /\.php.*\?/, /\.asp.*\?/, /\.exe$/i, /\.bat$/i,
    /\/download/i, /\/install/i, /\/setup/i,
    /\/free/i, /\/claim/i, /\/reward/i,
    /\/airdrop/i, /\/connect.*wallet/i
  ],

  // Deceptive page patterns
  DECEPTIVE_PATTERNS: {
    urgencyWords: [
      'act now', 'expires today', 'immediate action',
      'account suspended', 'account locked',
      'verify now', 'confirm identity', 'unauthorized access',
      'suspicious activity', 'security alert',
      'your account will be', 'respond immediately'
    ],
    fakeBadges: [
      'secured by', 'ssl secured', 'https secured',
      'protected by', 'trust seal', 'security verified',
      'mcafee secure', 'norton secured', 'verisign trusted'
    ],
    downloadTriggers: [
      'download now', 'install now', 'update now', 'free download',
      'click to download', 'your file is ready', 'download complete',
      'download manager', 'required update', 'security update'
    ]
  },

  // Brands to check for impersonation
  BRANDS: {
    google: {
      name: 'Google',
      keywords: ['google', 'gmail', 'youtube', 'google account', 'google sign-in', 'google workspace'],
      domains: ['google.com', 'gmail.com', 'youtube.com', 'google.co.uk', 'google.de', 'google.fr', 'google.ca', 'google.com.au', 'google.org', 'googleapis.com', 'gstatic.com']
    },
    facebook: {
      name: 'Facebook',
      keywords: ['facebook', 'fb login', 'meta account', 'instagram login', 'whatsapp'],
      domains: ['facebook.com', 'fb.com', 'fbcdn.net', 'instagram.com', 'whatsapp.com', 'whatsapp.net', 'meta.com']
    },
    apple: {
      name: 'Apple',
      keywords: ['apple account', 'icloud', 'apple id', 'apple sign-in', 'itunes'],
      domains: ['apple.com', 'icloud.com', 'mzstatic.com', 'itunes.apple.com']
    },
    microsoft: {
      name: 'Microsoft',
      keywords: ['microsoft account', 'outlook login', 'office 365', 'azure', 'windows live', 'msn'],
      domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'office365.com', 'azure.com', 'msn.com', 'bing.com', 'xbox.com', 'windows.com']
    },
    amazon: {
      name: 'Amazon',
      keywords: ['amazon account', 'aws login', 'amazon prime'],
      domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.ca', 'amazon.in', 'aws.amazon.com']
    },
    paypal: {
      name: 'PayPal',
      keywords: ['paypal login', 'paypal account'],
      domains: ['paypal.com', 'paypal.co.uk']
    },
    twitter: {
      name: 'Twitter/X',
      keywords: ['twitter', 'x login', 'x account'],
      domains: ['twitter.com', 'x.com', 'twimg.com']
    },
    linkedin: {
      name: 'LinkedIn',
      keywords: ['linkedin login', 'linkedin account'],
      domains: ['linkedin.com', 'licdn.com']
    },
    netflix: {
      name: 'Netflix',
      keywords: ['netflix login', 'netflix account'],
      domains: ['netflix.com']
    },
    github: {
      name: 'GitHub',
      keywords: ['github login', 'github account'],
      domains: ['github.com']
    },
    coinbase: {
      name: 'Coinbase',
      keywords: ['coinbase login', 'coinbase account', 'coinbase wallet'],
      domains: ['coinbase.com']
    },
    metamask: {
      name: 'MetaMask',
      keywords: ['metamask login', 'metamask wallet', 'metamask extension'],
      domains: ['metamask.io']
    },
    binance: {
      name: 'Binance',
      keywords: ['binance login', 'binance account', 'binance wallet'],
      domains: ['binance.com', 'binance.org']
    },
    whatsapp: {
      name: 'WhatsApp',
      keywords: ['whatsapp login', 'whatsapp web', 'whatsapp account'],
      domains: ['whatsapp.com', 'whatsapp.net']
    },
    telegram: {
      name: 'Telegram',
      keywords: ['telegram login', 'telegram web', 'telegram account'],
      domains: ['telegram.org', 't.me']
    }
  }
};

if (typeof module !== 'undefined') {
  module.exports = TrustLensConfig;
}
