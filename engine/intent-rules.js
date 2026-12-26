// SHIVAX intent rules: supported user actions, sensitive data categories,
// OTP purposes, the authorization matrix and bilingual manipulation patterns.
// All matching runs locally. Nothing in this file sends or stores user input.
const SHIVAXIntentRules = {
  // -------------------------------------------------------------------------
  // Sensitive information categories
  // -------------------------------------------------------------------------
  SENSITIVE_CATEGORIES: {
    otp: { id: 'otp', label: 'Verification code (OTP)', labelNe: '\u0938\u0924\u094d\u092f\u093e\u092a\u0928 \u0915\u094b\u0921 (OTP)', risk: 'critical', beforeTyping: true },
    password: { id: 'password', label: 'Password', labelNe: '\u092a\u093e\u0938\u0935\u0930\u094d\u0921', risk: 'critical', beforeTyping: true },
    payment_card: { id: 'payment_card', label: 'Card number', labelNe: '\u0915\u093e\u0930\u094d\u0921 \u0928\u092e\u094d\u092c\u0930', risk: 'critical', beforeTyping: true },
    cvv: { id: 'cvv', label: 'Card security code (CVV)', labelNe: 'CVV \u0938\u0941\u0930\u0915\u094d\u0937\u093e \u0915\u094b\u0921', risk: 'critical', beforeTyping: true },
    wallet_pin: { id: 'wallet_pin', label: 'Wallet / transaction PIN', labelNe: '\u0935\u093e\u0932\u0947\u091f \u092a\u093f\u0928', risk: 'critical', beforeTyping: true },
    bank_info: { id: 'bank_info', label: 'Bank account information', labelNe: '\u092c\u0948\u0902\u0915 \u0916\u093e\u0924\u093e \u0935\u093f\u0935\u0930\u0923', risk: 'high', beforeTyping: true },
    citizenship: { id: 'citizenship', label: 'Citizenship information', labelNe: '\u0928\u093e\u0917\u0930\u093f\u0915\u0924\u093e \u0935\u093f\u0935\u0930\u0923', risk: 'high', beforeTyping: true },
    passport: { id: 'passport', label: 'Passport information', labelNe: '\u0930\u093e\u0939\u0926\u093e\u0928\u0940 \u0935\u093f\u0935\u0930\u0923', risk: 'high', beforeTyping: true },
    personal_id: { id: 'personal_id', label: 'National ID information', labelNe: '\u0930\u093e\u0937\u094d\u091f\u094d\u0930\u093f\u092f \u092a\u0930\u093f\u091a\u092f\u092a\u0924\u094d\u0930 \u0935\u093f\u0935\u0930\u0923', risk: 'high', beforeTyping: true },
    email: { id: 'email', label: 'Email address', labelNe: '\u0907\u092e\u0947\u0932', risk: 'medium', beforeTyping: false },
    phone: { id: 'phone', label: 'Phone number', labelNe: '\u092b\u094b\u0928 \u0928\u092e\u094d\u092c\u0930', risk: 'medium', beforeTyping: false },
    name: { id: 'name', label: 'Name', labelNe: '\u0928\u093e\u092e', risk: 'low', beforeTyping: false },
    address: { id: 'address', label: 'Address', labelNe: '\u0920\u0947\u0917\u093e\u0928\u093e', risk: 'low', beforeTyping: false },
    dob: { id: 'dob', label: 'Date of birth', labelNe: '\u091c\u0928\u094d\u092e \u092e\u093f\u0924\u093f', risk: 'medium', beforeTyping: false }
  },

  // Field keyword patterns used to classify an input without reading its value.
  FIELD_PATTERNS: {
    otp: /\b(otp|one[\s-]?time[\s-]?(code|password|pin)?|verification[\s_-]?code|verify[\s_-]?code|sms[\s_-]?code|auth[\s_-]?code|security[\s_-]?code(?=.*(sms|phone|message))|2fa|mfa)\b|\u0913\u091f\u0940\u092a\u0940|\u0938\u0924\u094d\u092f\u093e\u092a\u0928 \u0915\u094b\u0921|\u092d\u0947\u0930\u093f\u092b\u093f\u0915\u0947\u0938\u0928 \u0915\u094b\u0921|\u090f\u0915 \u092a\u091f\u0915 \u0915\u094b\u0921/i,
    password: /\b(password|passwd|pwd|passphrase|current[\s_-]?password|new[\s_-]?password|pass[\s_-]?code)\b|\u092a\u093e\u0938\u0935\u0930\u094d\u0921|\u0917\u0941\u092a\u094d\u0924 \u0936\u092c\u094d\u0926/i,
    wallet_pin: /\b(wallet[\s_-]?pin|transaction[\s_-]?pin|mpin|m-pin|upi[\s_-]?pin|atm[\s_-]?pin|tpin|card[\s_-]?pin|security[\s_-]?pin)\b|\u0935\u093e\u0932\u0947\u091f \u092a\u093f\u0928|\u092a\u093f\u0928 \u0928\u092e\u094d\u092c\u0930/i,
    payment_card: /\b(card[\s_-]?(number|no|num)|credit[\s_-]?card|debit[\s_-]?card|cc[\s_-]?number|ccnum|cardnumber|expiry|expiration|exp[\s_-]?date|valid[\s_-]?thru)\b|\u0915\u093e\u0930\u094d\u0921 \u0928\u092e\u094d\u092c\u0930|\u0915\u094d\u0930\u0947\u0921\u093f\u091f \u0915\u093e\u0930\u094d\u0921|\u0921\u0947\u092c\u093f\u091f \u0915\u093e\u0930\u094d\u0921/i,
    cvv: /\b(cvv|cvc|csc|card[\s_-]?verification|security[\s_-]?code|card[\s_-]?code)\b|\u0938\u093f\u092d\u093f\u092d\u093f|\u0938\u0941\u0930\u0915\u094d\u0937\u093e \u0915\u094b\u0921/i,
    bank_info: /\b(bank[\s_-]?(account|acct)([\s_-]?(number|no|num|name))?|account[\s_-]?(number|no|num)|acct[\s_-]?(no|num)|ifsc|swift[\s_-]?code|routing[\s_-]?number|branch[\s_-]?code|iban)\b|\u092c\u0948\u0902\u0915 \u0916\u093e\u0924\u093e|\u0916\u093e\u0924\u093e \u0928\u092e\u094d\u092c\u0930/i,
    citizenship: /\b(citizenship([\s_-]?(number|no|num|id))?|nagarikta)\b|\u0928\u093e\u0917\u0930\u093f\u0915\u0924\u093e/i,
    passport: /\b(passport([\s_-]?(number|no|num))?)\b|\u0930\u093e\u0939\u0926\u093e\u0928\u0940|\u092a\u093e\u0938\u092a\u094b\u0930\u094d\u091f/i,
    personal_id: /\b(national[\s_-]?id|nid|ssn|social[\s_-]?security|tax[\s_-]?id|pan[\s_-]?number|driver[\s_-]?licen[cs]e|license[\s_-]?number)\b|\u0930\u093e\u0937\u094d\u091f\u094d\u0930\u093f\u092f \u092a\u0930\u093f\u091a\u092f|\u092a\u0930\u093f\u091a\u092f\u092a\u0924\u094d\u0930/i,
    email: /\b(e[\s_-]?mail|emailaddress)\b|\u0907\u092e\u0947\u0932/i,
    phone: /\b(phone|mobile|tel|telephone|msisdn|contact[\s_-]?number)\b|\u092b\u094b\u0928|\u092e\u094b\u092c\u093e\u0907\u0932/i,
    dob: /\b(dob|date[\s_-]?of[\s_-]?birth|birth[\s_-]?date|birthday)\b|\u091c\u0928\u094d\u092e \u092e\u093f\u0924\u093f/i,
    address: /\b(address|street|city|district|zip|postal[\s_-]?code|province)\b|\u0920\u0947\u0917\u093e\u0928\u093e|\u092a\u094d\u0930\u0926\u0947\u0936|\u0928\u0917\u0930/i
  },

  // -------------------------------------------------------------------------
  // Supported user intents
  // -------------------------------------------------------------------------
  INTENTS: [
    {
      id: 'receive_money',
      label: 'Receiving money',
      labelNe: '\u092a\u0948\u0938\u093e \u092a\u094d\u0930\u093e\u092a\u094d\u0924 \u0917\u0930\u094d\u0928\u0947',
      patterns: [
        /\b(receive|accept|get|collect)\b.{0,25}\b(money|payment|transfer|funds|amount|cash|rs\.?|npr)\b/gi,
        /\b(paisa|rakam|payment)\b.{0,20}\b(prapta|linu|line|swikar|accept)\b/gi,
        /(पैसा|रकम|भुक्तानी).{0,20}(प्राप्त|लिन|स्वीकार)/gu,
        /(प्राप्त गर्ने|पैसा आयो|रकम आएको)/gu,
        /\b(sent you)\b.{0,20}\b(rs|npr|money|amount)\b/gi
      ]
    },
    {
      id: 'claim_cashback',
      label: 'Claiming cashback',
      labelNe: '\u0915\u094d\u092f\u093e\u0938\u092c\u094d\u092f\u093e\u0915 \u0926\u093e\u092c\u0940 \u0917\u0930\u094d\u0928\u0947',
      patterns: [
        /\bcash[\s-]?back\b/gi,
        /\bkyasbek\b/gi,
        /(क्यासब्याक|क्यास ब्याक|क्यासव्याक)/gu
      ]
    },
    {
      id: 'login',
      label: 'Logging in',
      labelNe: '\u0932\u0917\u0907\u0928 \u0917\u0930\u094d\u0928\u0947',
      patterns: [
        /\b(log[\s-]?in|sign[\s-]?in|sign[\s-]?on|authenticate|login)\b/gi,
        /(लगइन|साइन इन|साइनइन|प्रवेश)/gu,
        /\b(login garnuhos|login garnu|sign in garnuhos)\b/gi
      ]
    },
    {
      id: 'make_payment',
      label: 'Making a payment',
      labelNe: '\u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940 \u0917\u0930\u094d\u0928\u0947',
      patterns: [
        /\b(make (a )?payment|complete (the )?payment|confirm (your )?payment|pay (now|bill|fee|rs\.?|npr\.?|for|the)|checkout|payment of)\b/gi,
        /\b(bhuktani|payment)\b.{0,20}\b(garnuhos|garnu|gara|tirnuhos)\b/gi,
        /(भुक्तानी|भुक्तान|पेमेन्ट|बिल तिर्न|रकम तिर्न)/gu
      ]
    },
    {
      id: 'reset_password',
      label: 'Resetting a password',
      labelNe: '\u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u0930\u093f\u0938\u0947\u091f \u0917\u0930\u094d\u0928\u0947',
      patterns: [
        /\b(reset|recover|change|forgot|set (a )?new)\b.{0,20}\bpassword\b/gi,
        /\bpassword\b.{0,20}\b(reset|change|update|recover)\b/gi,
        /(पासवर्ड).{0,20}(रिसेट|परिवर्तन|पुनः|नयाँ|बिर्स|फेर्न)/gu,
        /\bpassword\b.{0,20}\b(birs|naya|paribartan|reset)\b/gi
      ]
    },
    {
      id: 'register_device',
      label: 'Registering a new device',
      labelNe: '\u0928\u092f\u093e\u0901 \u092f\u0928\u094d\u0924\u094d\u0930 \u0926\u0930\u094d\u0924\u093e \u0917\u0930\u094d\u0928\u0947',
      patterns: [
        /\b(register|verify|link|add|activate|approve)\b.{0,25}\b(new |this )?device\b/gi,
        /\bnew device\b.{0,25}\b(login|sign[\s-]?in|registration|verify)\b/gi,
        /(नयाँ|नयाँ यन्त्र|यन्त्र|डिभाइस).{0,20}(दर्ता|थप|लिङ्क|सक्रिय)/gu,
        /\b(naya|device|dibhais)\b.{0,20}\b(register|darta|link|activate)\b/gi
      ]
    },
    {
      id: 'update_kyc',
      label: 'Updating KYC',
      labelNe: '\u0915\u0947\u0935\u093e\u0907\u0938\u0940 \u0905\u092a\u0921\u0947\u091f \u0917\u0930\u094d\u0928\u0947',
      patterns: [
        /\b(update|complete|verify|re-?verify|submit)\b.{0,20}\bkyc\b/gi,
        /\bkyc\b.{0,20}\b(update|pending|verification|required|complete)\b/gi,
        /(केवाईसी|केवाइसी|के\.वाई\.सी).{0,20}(अपडेट|अद्यावधिक|प्रमाणित|पूरा|पेश)/gu,
        /\bkyc\b/gi
      ]
    },
    {
      id: 'claim_prize',
      label: 'Claiming a prize',
      labelNe: '\u092a\u0941\u0930\u0938\u094d\u0915\u093e\u0930 \u0926\u093e\u092c\u0940 \u0917\u0930\u094d\u0928\u0947',
      patterns: [
        /\b(claim|win|won|release|get)\b.{0,30}\b(prize|reward|gift|iphone|lottery|voucher|jackpot|inam)\b/gi,
        /\b(prize|reward|gift|lottery|voucher|jackpot)\b.{0,25}\b(claim|won|win|release)\b/gi,
        /(पुरस्कार|इनाम|उपहार|लटरी|जित).{0,25}(दाबी|पाउन|जित|लिन|पठाउन)/gu,
        /\b(puraskar|inam|lottery|prize|uphar)\b.{0,20}\b(dabi|garnuhos|paun|jit|linu)\b/gi
      ]
    },
    {
      id: 'request_refund',
      label: 'Requesting a refund',
      labelNe: '\u0930\u093f\u092b\u0928\u094d\u0921 \u092e\u093e\u0917\u094d\u0928\u0947',
      patterns: [
        /\b(refund|money[\s-]?back|reimburse|reversal)\b/gi,
        /(रिफन्ड|रकम फिर्ता|फिर्ता रकम)/gu,
        /\b(rakam phirta|phirta rakam|ferta rakam|refund)\b/gi
      ]
    }
  ],

  // -------------------------------------------------------------------------
  // OTP purposes the user can select (never the OTP itself)
  // -------------------------------------------------------------------------
  OTP_PURPOSES: [
    { id: 'login', label: 'Login', labelNe: '\u0932\u0917\u0907\u0928' },
    { id: 'payment', label: 'Payment', labelNe: '\u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940' },
    { id: 'password_reset', label: 'Password reset', labelNe: '\u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u0930\u093f\u0938\u0947\u091f' },
    { id: 'device_registration', label: 'Device registration', labelNe: '\u0928\u092f\u093e\u0901 \u092f\u0928\u094d\u0924\u094d\u0930 \u0926\u0930\u094d\u0924\u093e' },
    { id: 'account_linking', label: 'Account linking', labelNe: '\u0916\u093e\u0924\u093e \u0932\u093f\u0919\u094d\u0915\u093f\u0919' },
    { id: 'other', label: 'Other', labelNe: '\u0905\u0928\u094d\u092f' },
    { id: 'unsure', label: 'I am unsure', labelNe: '\u092e\u0932\u093e\u0908 \u0925\u093e\u0939\u093e \u091b\u0948\u0928' }
  ],

  // -------------------------------------------------------------------------
  // OTP authorization matrix: intent id -> OTP purpose -> verdict
  // ok / caution / high / critical / unclear
  // -------------------------------------------------------------------------
  OTP_MATRIX: {
    receive_money: { login: 'high', payment: 'high', password_reset: 'critical', device_registration: 'critical', account_linking: 'critical', other: 'high' },
    claim_cashback: { login: 'high', payment: 'high', password_reset: 'critical', device_registration: 'critical', account_linking: 'critical', other: 'high' },
    claim_prize: { login: 'high', payment: 'high', password_reset: 'critical', device_registration: 'critical', account_linking: 'critical', other: 'high' },
    login: { login: 'ok', account_linking: 'caution', device_registration: 'caution', password_reset: 'caution', payment: 'high', other: 'caution' },
    make_payment: { payment: 'ok', login: 'caution', account_linking: 'high', device_registration: 'high', password_reset: 'critical', other: 'caution' },
    reset_password: { password_reset: 'ok', login: 'caution', device_registration: 'caution', account_linking: 'high', payment: 'critical', other: 'caution' },
    register_device: { device_registration: 'ok', login: 'caution', account_linking: 'caution', password_reset: 'high', payment: 'high', other: 'caution' },
    update_kyc: { login: 'ok', device_registration: 'ok', account_linking: 'caution', password_reset: 'high', payment: 'critical', other: 'caution' },
    request_refund: { login: 'caution', payment: 'caution', password_reset: 'critical', device_registration: 'critical', account_linking: 'critical', other: 'high' }
  },

  // What sensitive data each action normally needs.
  SENSITIVE_EXPECTATIONS: {
    receive_money: { bank_info: 'ok', otp: 'high', password: 'critical', payment_card: 'critical', cvv: 'critical', wallet_pin: 'critical', citizenship: 'high', passport: 'high', personal_id: 'high' },
    claim_cashback: { bank_info: 'caution', otp: 'high', password: 'high', payment_card: 'critical', cvv: 'critical', wallet_pin: 'critical', citizenship: 'high', passport: 'high', personal_id: 'high' },
    claim_prize: { bank_info: 'caution', otp: 'high', password: 'high', payment_card: 'critical', cvv: 'critical', wallet_pin: 'critical', citizenship: 'high', passport: 'high', personal_id: 'high' },
    login: { email: 'ok', password: 'ok', otp: 'ok', payment_card: 'high', cvv: 'critical', wallet_pin: 'caution', bank_info: 'caution', citizenship: 'caution', passport: 'caution', personal_id: 'caution' },
    make_payment: { payment_card: 'ok', cvv: 'ok', otp: 'ok', wallet_pin: 'ok', password: 'caution', bank_info: 'caution', personal_id: 'caution' },
    reset_password: { password: 'ok', otp: 'ok', email: 'ok' },
    register_device: { otp: 'ok', phone: 'ok', email: 'ok', password: 'caution' },
    update_kyc: { citizenship: 'ok', passport: 'ok', personal_id: 'ok', otp: 'ok', bank_info: 'caution', password: 'caution', payment_card: 'high', cvv: 'critical' },
    request_refund: { bank_info: 'ok', otp: 'caution', password: 'high', payment_card: 'caution', cvv: 'critical', wallet_pin: 'critical', email: 'ok' }
  },

  // -------------------------------------------------------------------------
  // Psychological manipulation categories
  // -------------------------------------------------------------------------
  MANIPULATION_CATEGORIES: {
    artificial_urgency: {
      label: 'Artificial urgency', labelNe: '\u0915\u0943\u0924\u094d\u0930\u093f\u092e \u0939\u0924\u093e\u0930',
      explanationEn: 'A short deadline pressures you to act before you can check the request.',
      explanationNe: '\u0928\u093e\u092a\u093e\u0915 \u0938\u092e\u092f\u0938\u0940\u092e\u093e\u0932\u0947 \u0924\u092a\u093e\u0908\u0902\u0932\u093e\u0908 \u091c\u093e\u0901\u091a \u0928\u0917\u0930\u0940 \u0939\u0924\u093e\u0930\u092e\u093e \u0928\u093f\u0930\u094d\u0923\u092f \u0917\u0930\u094d\u0928 \u0926\u092c\u093e\u092c \u0926\u093f\u0928\u094d\u091b\u0964'
    },
    fear_threats: {
      label: 'Fear and threats', labelNe: '\u0921\u0930 \u0930 \u0927\u092e\u094d\u0915\u0940',
      explanationEn: 'Threats of loss, fines or legal action are used to make people act out of fear.',
      explanationNe: '\u0917\u0941\u092e\u094d\u0928\u0947 \u0921\u0930, \u091c\u0930\u093f\u0935\u093e\u0928\u093e \u0935\u093e \u0915\u093e\u0928\u0941\u0928\u0940 \u0915\u093e\u0930\u092c\u093e\u0939\u0940\u0915\u094b \u0927\u092e\u094d\u0915\u0940\u0932\u0947 \u092e\u093e\u0928\u093f\u0938\u0932\u093e\u0908 \u0921\u0930\u093e\u090f\u0930 \u0939\u0924\u093e\u0930\u092e\u093e \u0928\u093f\u0930\u094d\u0923\u092f \u0917\u0930\u093e\u0909\u0901\u091b\u0964'
    },
    fake_rewards: {
      label: 'Fake rewards', labelNe: '\u0928\u0915\u0932\u0940 \u092a\u0941\u0930\u0938\u094d\u0915\u093e\u0930',
      explanationEn: 'Unexpected prizes or rewards are common bait to make people share codes, money or personal details.',
      explanationNe: '\u0905\u092a\u094d\u0930\u0924\u094d\u092f\u093e\u0936\u093f\u0924 \u092a\u0941\u0930\u0938\u094d\u0915\u093e\u0930 \u0935\u093e \u0928\u0917\u0926\u0915\u094b \u0932\u094b\u092d\u0932\u0947 \u0915\u094b\u0921, \u092a\u0948\u0938\u093e \u0935\u093e \u0935\u094d\u092f\u0915\u094d\u0924\u093f\u0917\u0924 \u0935\u093f\u0935\u0930\u0923 \u0938\u093e\u091f\u094d\u0928 \u0932\u0917\u093e\u0909\u0901\u091b\u0964'
    },
    authority_impersonation: {
      label: 'Authority impersonation', labelNe: '\u0905\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u092d\u0947\u0937',
      explanationEn: 'The page claims official authority. Real banks and police do not ask for codes or transfers through unknown web pages.',
      explanationNe: '\u092a\u0947\u091c \u0906\u092b\u0942\u0932\u093e\u0908 \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u0928\u093f\u0915\u093e\u092f \u092d\u0928\u094d\u091b\u0964 \u0935\u093e\u0938\u094d\u0924\u0935\u093f\u0915 \u092c\u0948\u0902\u0915 \u0935\u093e \u092a\u094d\u0930\u0939\u0930\u0940\u0932\u0947 \u0905\u0928\u091c\u093e\u0928 \u0935\u0947\u092c \u092a\u0947\u091c\u092c\u093e\u091f \u0915\u094b\u0921 \u0935\u093e \u0930\u0915\u092e \u092e\u093e\u0917\u094d\u0926\u0948\u0928\u0928\u094d\u0964'
    },
    financial_pressure: {
      label: 'Financial pressure', labelNe: '\u0906\u0930\u094d\u0925\u093f\u0915 \u0926\u092c\u093e\u092c',
      explanationEn: 'You are asked to pay or send money to unlock something. Real prizes and refunds never need an advance fee.',
      explanationNe: '\u0915\u0947\u0939\u0940 \u092a\u093e\u0909\u0928 \u092a\u0939\u093f\u0932\u0947 \u0936\u0941\u0932\u094d\u0915 \u0935\u093e \u0930\u0915\u092e \u092a\u0920\u093e\u0909\u0928 \u092d\u0928\u093f\u090f\u0915\u094b \u091b\u0964 \u0935\u093e\u0938\u094d\u0924\u0935\u093f\u0915 \u092a\u0941\u0930\u0938\u094d\u0915\u093e\u0930 \u0935\u093e \u0930\u093f\u092b\u0928\u094d\u0921\u092e\u093e \u0905\u0917\u094d\u0930\u093f\u092e \u0936\u0941\u0932\u094d\u0915 \u0939\u0941\u0901\u0926\u0948\u0928\u0964'
    },
    account_suspension: {
      label: 'Account suspension threat', labelNe: '\u0916\u093e\u0924\u093e \u0928\u093f\u0932\u092e\u094d\u092c\u0928 \u0927\u092e\u094d\u0915\u0940',
      explanationEn: 'The page says your account will be blocked unless you act. Banks contact you inside their official app, not on an unknown page.',
      explanationNe: '\u0916\u093e\u0924\u093e \u092c\u0928\u094d\u0926 \u0939\u0941\u0928\u0947 \u092d\u0928\u094d\u0926\u0948 \u0921\u0930 \u0926\u0947\u0916\u093e\u0907\u090f\u0915\u094b \u091b\u0964 \u092c\u0948\u0902\u0915\u0932\u0947 \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u090f\u092a\u092d\u093f\u0924\u094d\u0930 \u092e\u093e\u0924\u094d\u0930 \u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u0926\u093f\u0928\u094d\u091b\u0964'
    },
    suspicious_refund: {
      label: 'Suspicious refund request', labelNe: '\u0936\u0902\u0915\u093e\u0938\u094d\u092a\u0926 \u0930\u093f\u092b\u0928\u094d\u0921 \u0905\u0928\u0941\u0930\u094b\u0927',
      explanationEn: 'A refund is promised through an unusual path. Real refunds go back to the original payment method and need no code or fee.',
      explanationNe: '\u0905\u0938\u093e\u092e\u093e\u0928\u094d\u092f \u0924\u0930\u093f\u0915\u093e\u0932\u0947 \u0930\u093f\u092b\u0928\u094d\u0921\u0915\u094b \u092a\u094d\u0930\u0938\u094d\u0924\u093e\u0935 \u0917\u0930\u093f\u090f\u0915\u094b \u091b\u0964 \u0935\u093e\u0938\u094d\u0924\u0935\u093f\u0915 \u0930\u093f\u092b\u0928\u094d\u0921 \u092a\u0939\u093f\u0932\u0947\u0915\u094b \u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940 \u092e\u093e\u0927\u094d\u092f\u092e\u092e\u0948 \u092b\u0930\u094d\u0915\u093f\u0928\u094d\u091b \u0930 \u0915\u094b\u0921 \u0935\u093e \u0936\u0941\u0932\u094d\u0915 \u092e\u093e\u0917\u094d\u0926\u0948\u0928\u0964'
    },
    unnecessary_otp: {
      label: 'Unnecessary OTP request', labelNe: '\u0905\u0928\u093e\u0935\u0936\u094d\u092f\u0915 OTP \u0905\u0928\u0941\u0930\u094b\u0927',
      explanationEn: 'OTPs are one-time keys. A page that asks for a code to get money or a reward may use it to take over an account.',
      explanationNe: 'OTP \u090f\u0915\u092a\u091f\u0915 \u092a\u094d\u0930\u092f\u094b\u0917 \u0939\u0941\u0928\u0947 \u0938\u093e\u0901\u091a\u094b \u0939\u094b\u0964 \u0909\u092a\u0939\u093e\u0930 \u0935\u093e \u092a\u0948\u0938\u093e\u0915\u093e \u0932\u093e\u0917\u093f \u0915\u094b\u0921 \u092e\u093e\u0917\u094d\u0928\u0947 \u092a\u0947\u091c\u0932\u0947 \u0916\u093e\u0924\u093e \u0915\u092c\u094d\u091c\u093e \u0917\u0930\u094d\u0928 \u0916\u094b\u091c\u094d\u0928 \u0938\u0915\u094d\u091b\u0964'
    },
    fake_verification: {
      label: 'Fake verification requirement', labelNe: '\u0928\u0915\u0932\u0940 \u092a\u094d\u0930\u092e\u093e\u0923\u0940\u0915\u0930\u0923 \u092e\u093e\u0917',
      explanationEn: 'You are told to verify your identity in a hurry. Check the website address and use the official app instead.',
      explanationNe: '\u0924\u0941\u0930\u0941\u0928\u094d\u0924\u0948 \u092a\u0939\u093f\u091a\u093e\u0928 \u092a\u094d\u0930\u092e\u093e\u0923\u093f\u0924 \u0917\u0930\u094d\u0928 \u092d\u0928\u093f\u090f\u0915\u094b \u091b\u0964 \u0935\u0947\u092c\u0938\u093e\u0907\u091f\u0915\u094b \u0920\u0947\u0917\u093e\u0928\u093e \u091c\u093e\u0901\u091a \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d \u0930 \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u090f\u092a \u092a\u094d\u0930\u092f\u094b\u0917 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
    }
  },

  // Each pattern is a hint. The detector combines categories and context;
  // one keyword alone is never treated as proof of fraud.
  MANIPULATION_PATTERNS: [
    // --- Artificial urgency ---
    { id: 'urg_en_1', category: 'artificial_urgency', lang: 'en', severity: 'high', regex: /\b(act now|act immediately|right now|immediately|last chance|final warning|limited time|expires? (today|soon|in \d+)|hurry( up)?|urgent(ly)?|only today|offer ends|respond immediately|time is running out)\b/i },
    { id: 'urg_en_2', category: 'artificial_urgency', lang: 'en', severity: 'high', regex: /\bwithin \d+\s*(minutes?|mins?|hours?|hrs?|days?)\b/i },
    { id: 'urg_ne_1', category: 'artificial_urgency', lang: 'ne', severity: 'high', regex: /(\u0924\u0941\u0930\u0941\u0928\u094d\u0924\u0948|\u0924\u0941\u0930\u0941\u0928\u094d\u0924|\u0905\u0939\u093f\u0932\u0947 \u0928\u0948|\u0905\u0939\u093f\u0932\u094d\u092f\u0948|\u0906\u091c\u0948|\u0905\u0928\u094d\u0924\u093f\u092e \u092e\u094c\u0915\u093e|\u0938\u092e\u092f \u0938\u0915\u093f\u092f\u094b|\u0922\u093f\u0932\u094b \u0928\u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d|\u0922\u093f\u0932\u094b \u092d\u092f\u094b|\u091c\u0932\u094d\u0926\u0940 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d|(\u0968\u096a|\u0967\u0968)\s*\u0918\u0923\u094d\u091f\u093e|\u0938\u0940\u092e\u093f\u0924 \u0938\u092e\u092f|\u092d\u094b\u0932\u093f\u0938\u092e\u094d\u092e)/u },
    { id: 'urg_rom_1', category: 'artificial_urgency', lang: 'rom', severity: 'high', regex: /\b(turant(ai)?|ahile nai|aajai|ajhai nai|antim mauka|samaya sakiyo|dhilo nagarnuhos|dhilo bhayo|jhatpat|bholi samma|24 ghanta|12 ghanta|simit samaya)\b/i },

    // --- Fear and threats ---
    { id: 'fear_en_1', category: 'fear_threats', lang: 'en', severity: 'high', regex: /\b(legal action|you will lose|lose access|arrest(ed)?|police case|cyber ?crime|fine of|penalty|prosecut(ed|ion)|blocked permanently|case (will be )?registered|permanently (closed|locked|deleted)|will be returned|avoid arrest)\b/i },
    { id: 'fear_ne_1', category: 'fear_threats', lang: 'ne', severity: 'high', regex: /(\u0915\u093e\u0928\u0941\u0928\u0940 \u0915\u093e\u0930\u092c\u093e\u0939\u0940|\u092a\u0915\u094d\u0930\u093e\u0909|\u091c\u0930\u093f\u0935\u093e\u0928\u093e|\u092e\u0941\u0926\u094d\u0926\u093e|\u092a\u0915\u094d\u0930\u093e\u0909 \u092a\u0930\u094d\u0928\u0941\u0939\u0941\u0928\u094d\u091b|\u0938\u093e\u0907\u092c\u0930 \u0905\u092a\u0930\u093e\u0927|\u0915\u093e\u0930\u092c\u093e\u0939\u0940 \u0939\u0941\u0928\u0947\u091b|\u0917\u0941\u092e\u093e\u0909\u0928\u0941\u0939\u0941\u0928\u094d\u091b|\u092b\u093f\u0930\u094d\u0924\u093e \u0939\u0941\u0928\u0947\u091b|\u0938\u094d\u0925\u093e\u092f\u0940 \u0930\u0942\u092a\u092e\u093e \u092c\u0928\u094d\u0926)/u },
    { id: 'fear_rom_1', category: 'fear_threats', lang: 'rom', severity: 'high', regex: /\b(kanuni karbahi|pakrau|pakrau parnuhunchha|jahirwana|mudda|saybar aparadh|karbahi hunchha|gumaunuhunchha|gumauna|sthayi rupama banda)\b/i },

    // --- Fake rewards ---
    { id: 'reward_en_1', category: 'fake_rewards', lang: 'en', severity: 'high', regex: /\b(you('ve| have)? won|congratulations|congrats|claim your (prize|reward|cashback|gift|bonus)|free gift|lottery|cash prize|jackpot|win (a |an |rs\.?|npr )|won (rs\.?|npr|an? ))\b/i },
    { id: 'reward_en_2', category: 'fake_rewards', lang: 'en', severity: 'low', regex: /\b(cashback|bonus|reward of|ip ?hone \d+|prize|voucher)\b/i },
    { id: 'reward_ne_1', category: 'fake_rewards', lang: 'ne', severity: 'high', regex: /(\u092c\u0927\u093e\u0908 \u091b|\u092c\u0927\u093e\u0907|\u0924\u092a\u093e\u0908\u0902\u0932\u0947 \u091c\u093f\u0924\u094d\u0928\u0941\u092d\u092f\u094b|\u091c\u093f\u0924\u094d\u0928\u0941\u092d\u092f\u094b|\u0928\u0917\u0926 \u092a\u0941\u0930\u0938\u094d\u0915\u093e\u0930|\u0932\u091f\u0930\u0940|\u0928\u093f\u0903\u0936\u0941\u0932\u094d\u0915 \u0909\u092a\u0939\u093e\u0930|\u0926\u093e\u092c\u0940 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d)/u },
    { id: 'reward_ne_2', category: 'fake_rewards', lang: 'ne', severity: 'low', regex: /(\u092a\u0941\u0930\u0938\u094d\u0915\u093e\u0930|\u0907\u0928\u093e\u092e|\u0915\u094d\u092f\u093e\u0938\u092c\u094d\u092f\u093e\u0915|\u092c\u094b\u0928\u0938|\u0909\u092a\u0939\u093e\u0930)/u },
    { id: 'reward_rom_1', category: 'fake_rewards', lang: 'rom', severity: 'high', regex: /\b(badhai (chha|cha)|tapailai jitnu bhayo|jitnu bhayo|nagad (puraskar|inam)|lottery|nihshulka uphar|dabi garnuhos|daabi)\b/i },
    { id: 'reward_rom_2', category: 'fake_rewards', lang: 'rom', severity: 'low', regex: /\b(puraskar|inam|cashback|bonus|uphar)\b/i },

    // --- Authority impersonation ---
    { id: 'auth_en_1', category: 'authority_impersonation', lang: 'en', severity: 'high', regex: /\b(security team|bank official|government (notice|order)|official notice|nepal police|cyber cell|income tax|customs (office|department)|central bank|regulator|microsoft support|from your bank)\b/i },
    { id: 'auth_ne_1', category: 'authority_impersonation', lang: 'ne', severity: 'high', regex: /(\u092a\u094d\u0930\u0939\u0930\u0940|\u092c\u0948\u0902\u0915 \u0905\u0927\u093f\u0915\u093e\u0930\u0940|\u0938\u0930\u0915\u093e\u0930\u0940 \u0938\u0942\u091a\u0928\u093e|\u0928\u0947\u092a\u093e\u0932 \u0938\u0930\u0915\u093e\u0930|\u0905\u0930\u094d\u0925 \u092e\u0928\u094d\u0924\u094d\u0930\u093e\u0932\u092f|\u0930\u093e\u0937\u094d\u091f\u094d\u0930 \u092c\u0948\u0902\u0915|\u0915\u0930 \u0915\u093e\u0930\u094d\u092f\u093e\u0932\u092f|\u0938\u0941\u0930\u0915\u094d\u0937\u093e \u091f\u093f\u092e|\u0917\u094d\u0930\u093e\u0939\u0915 \u0938\u0947\u0935\u093e|\u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u0938\u0942\u091a\u0928\u093e|\u092d\u0928\u094d\u0938\u093e\u0930|\u0938\u093e\u0907\u092c\u0930 \u0938\u0947\u0932|\u0928\u0947\u092a\u093e\u0932 \u092a\u094d\u0930\u0939\u0930\u0940)/u },
    { id: 'auth_rom_1', category: 'authority_impersonation', lang: 'rom', severity: 'high', regex: /\b(bank adhikari|sarkari suchana|nepal sarkar|arth mantralaya|rastra bank|kar karyalaya|surakshya team|grahak sewa|adhikarik suchana|bhansar|cyber cell)\b/i },

    // --- Financial pressure ---
    { id: 'fin_en_1', category: 'financial_pressure', lang: 'en', severity: 'high', regex: /\b(processing fee|service charge|advance payment|security deposit|registration fee|refundable deposit|pay (a |the )?(small |registration )?fee|release your (prize|refund|money|parcel)|pay (rs\.?|npr\.?)\s*\d|delivery charge|unlock your (prize|refund))/i },
    { id: 'fin_en_2', category: 'financial_pressure', lang: 'en', severity: 'medium', regex: /\b(pay now to (release|unlock|claim|receive)|send money to (unlock|release|claim|verify)|transfer (rs\.?|npr)|top ?up fee|minimum balance)\b/i },
    { id: 'fin_ne_1', category: 'financial_pressure', lang: 'ne', severity: 'high', regex: /(\u0936\u0941\u0932\u094d\u0915 \u0924\u093f\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d|\u0930\u0915\u092e \u092a\u0920\u093e\u0909\u0928\u0941\u0939\u094b\u0938\u094d|\u092a\u0948\u0938\u093e \u092a\u0920\u093e\u0909\u0928\u0941\u0939\u094b\u0938\u094d|\u092a\u094d\u0930\u094b\u0938\u0947\u0938\u093f\u0919 \u0936\u0941\u0932\u094d\u0915|\u0938\u0947\u0935\u093e \u0936\u0941\u0932\u094d\u0915|\u0905\u0917\u094d\u0930\u093f\u092e \u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940|\u0936\u0941\u0932\u094d\u0915 \u0928\u0924\u093f\u0930\u0947|\u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d|\u0930\u0915\u092e \u0924\u093f\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d)/u },
    { id: 'fin_rom_1', category: 'financial_pressure', lang: 'rom', severity: 'high', regex: /\b(shulka tirnuhos|rakam pathaunuhos|paisa pathaunuhos|sewa shulka|agrim bhugtan|bhuktani garnuhos|shulka natire|paisa pathau|rakam jamma)\b/i },

    // --- Account suspension ---
    { id: 'susp_en_1', category: 'account_suspension', lang: 'en', severity: 'high', regex: /\b(account (has been |is |will be )?(suspended|locked|deactivated|blocked|frozen|disabled|restricted)|temporarily suspended|kyc (is )?pending|verify (your )?account to (restore|unlock)|restore access|reactivate (your )?account|suspended in \d+ hours?)/i },
    { id: 'susp_en_2', category: 'account_suspension', lang: 'en', severity: 'medium', regex: /\b(unusual activity|suspicious (activity|login|sign-in|sign in attempt))\b/i },
    { id: 'susp_ne_1', category: 'account_suspension', lang: 'ne', severity: 'high', regex: /(\u0916\u093e\u0924\u093e (\u0928\u093f\u0932\u092e\u094d\u092c\u093f\u0924|\u0928\u093f\u0932\u092e\u094d\u092c\u0928|\u0932\u0915|\u092c\u0928\u094d\u0926|\u0938\u0940\u092e\u093f\u0924|\u0930\u094b\u0915\u093f\u090f\u0915\u094b)|\u0905\u0938\u093e\u092e\u093e\u0928\u094d\u092f \u0917\u0924\u093f\u0935\u093f\u0927\u093f|\u0936\u0902\u0915\u093e\u0938\u094d\u092a\u0926 (\u0917\u0924\u093f\u0935\u093f\u0927\u093f|\u0932\u0917\u0907\u0928)|\u092a\u0941\u0928\u0903 \u0938\u0915\u094d\u0930\u093f\u092f|\u0916\u093e\u0924\u093e \u0932\u0915 \u092d\u090f\u0915\u094b)/u },
    { id: 'susp_rom_1', category: 'account_suspension', lang: 'rom', severity: 'high', regex: /\b(khata nilambit|khata lock|khata banda|khata band bhayo|asamanya gatibidhi|shankaspad login|punah sakriya|lock bhayo|khata rok)\b/i },

    // --- Suspicious refund ---
    { id: 'refund_en_1', category: 'suspicious_refund', lang: 'en', severity: 'high', regex: /\b(claim (your )?refund|refund.{0,25}(immediately|now|otp|code|fee|share)|failed transaction.{0,25}refund|double (payment|charge) refund|refund request (fee|charge))\b/i },
    { id: 'refund_en_2', category: 'suspicious_refund', lang: 'en', severity: 'low', regex: /\b(refund|money back|reversal)\b/i },
    { id: 'refund_ne_1', category: 'suspicious_refund', lang: 'ne', severity: 'high', regex: /((\u0930\u093f\u092b\u0928\u094d\u0921|\u0930\u0915\u092e \u092b\u093f\u0930\u094d\u0924\u093e|\u092b\u093f\u0930\u094d\u0924\u093e \u0930\u0915\u092e).{0,25}(\u0924\u0941\u0930\u0941\u0928\u094d\u0924\u0948|\u0913\u091f\u0940\u092a\u0940|\u0915\u094b\u0921|\u092a\u0920\u093e\u0909|\u0926\u093e\u092c\u0940|\u0936\u0941\u0932\u094d\u0915)|\u0905\u0938\u092b\u0932 \u0915\u093e\u0930\u094b\u092c\u093e\u0930|\u0926\u094b\u0939\u094b\u0930\u094b \u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940)/u },
    { id: 'refund_rom_1', category: 'suspicious_refund', lang: 'rom', severity: 'high', regex: /\b(refund|rakam phirta|phirta rakam|ferta rakam|asaphal karobar|dohoro bhuktani)\b/i },

    // --- Unnecessary OTP request ---
    { id: 'otp_en_1', category: 'unnecessary_otp', lang: 'en', severity: 'high', regex: /\b(share (the |your )?(otp|code|verification code|pin)|send (the |your )?(otp|code|verification code)|(provide|tell|read out|forward|give) (the |your )?(otp|code|verification code)|otp (to|for) (verify|claim|receive|refund|cashback|unlock|confirm)|code (to|for) (claim|receive|refund|cashback|verify your account))\b/i },
    { id: 'otp_en_2', category: 'unnecessary_otp', lang: 'en', severity: 'medium', regex: /\b(enter|submit|type) (the |your )?(otp|verification code|code)\b.{0,40}\b(claim|receive|reward|cashback|refund|prize|unlock|release)\b/i },
    { id: 'otp_ne_1', category: 'unnecessary_otp', lang: 'ne', severity: 'high', regex: /((ओटीपी|ओ\.टी\.पी|सत्यापन कोड|भेरिफिकेसन कोड|कोड).{0,25}(पठाउनुहोस्|पठाऊ|सेयर|दिनुहोस्|भन्नुहोस्|प्रविष्ट|हाल्नुहोस्|सेयर गर्नुहोस्))|(ओटीपी.{0,20}प्रविष्ट.{0,20}(दाबी|पुरस्कार|पाउन))/u },
    { id: 'otp_rom_1', category: 'unnecessary_otp', lang: 'rom', severity: 'high', regex: /\b(otp (pathaunuhos|pathau|share|dinuhos|bhannuhos|hala|halnu|hala)|code (pathaunuhos|share garnuhos|dinuhos)|otp share|otp (dabi|claim))\b/i },

    // --- Fake verification ---
    { id: 'verif_en_1', category: 'fake_verification', lang: 'en', severity: 'medium', regex: /\b(verify (your )?(identity|account|details)|confirm (your )?identity|complete (the )?verification|re-?verify|identity verification (is )?required|verify (now )?to (continue|restore|unlock|receive)|confirm your (details|account) to)\b/i },
    { id: 'verif_ne_1', category: 'fake_verification', lang: 'ne', severity: 'medium', regex: /(\u092a\u0939\u093f\u091a\u093e\u0928 (\u092a\u094d\u0930\u092e\u093e\u0923\u093f\u0924|\u092a\u0941\u0937\u094d\u091f\u093f)|\u092a\u094d\u0930\u092e\u093e\u0923\u0940\u0915\u0930\u0923 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d|\u092a\u0941\u0937\u094d\u091f\u093f \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d|\u092b\u0947\u0930\u093f \u092a\u094d\u0930\u092e\u093e\u0923\u093f\u0924|\u092a\u0939\u093f\u091a\u093e\u0928 \u092a\u0941\u0937\u094d\u091f\u093f|\u092a\u094d\u0930\u092e\u093e\u0923\u093f\u0924 \u0928\u092d\u090f\u0938\u092e\u094d\u092e|\u0935\u093f\u0935\u0930\u0923 \u092a\u0941\u0937\u094d\u091f\u093f)/u },
    { id: 'verif_rom_1', category: 'fake_verification', lang: 'rom', severity: 'medium', regex: /\b(pahichan pramanit|pramanikaran garnuhos|pusti garnuhos|feri pramanit|pahichan pusti|verify garnuhos|details pusti)\b/i }
  ],

  getIntent(id) {
    return this.INTENTS.filter(function (i) { return i.id === id; })[0] || null;
  },
  getPurpose(id) {
    return this.OTP_PURPOSES.filter(function (p) { return p.id === id; })[0] || null;
  },
  getCategory(id) {
    return this.MANIPULATION_CATEGORIES[id] || null;
  },
  getSensitive(id) {
    return this.SENSITIVE_CATEGORIES[id] || null;
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXIntentRules;
}
