// SHIVAX authorization comparison.
// Compares the action the user expects with the purpose of an OTP or the
// sensitive data a page asks for. Runs fully locally. Never asks for the OTP.
const SHIVAXAuthorization = {
  VERDICT_POINTS: { ok: 0, unclear: 0, caution: 12, high: 30, critical: 45 },
  VERDICT_RANK: { ok: 0, unclear: 1, caution: 2, high: 3, critical: 4 },

  PURPOSES: {
    login: { en: 'logging in', ne: '\u0932\u0917\u0907\u0928 \u0917\u0930\u094d\u0928\u0915\u094b \u0932\u093e\u0917\u093f' },
    payment: { en: 'making a payment', ne: '\u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940 \u0917\u0930\u094d\u0928\u0915\u094b \u0932\u093e\u0917\u093f' },
    password_reset: { en: 'resetting your password', ne: '\u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u0930\u093f\u0938\u0947\u091f \u0917\u0930\u094d\u0928\u0915\u094b \u0932\u093e\u0917\u093f' },
    device_registration: { en: 'registering a new device', ne: '\u0928\u092f\u093e\u0901 \u092f\u0928\u094d\u0924\u094d\u0930 \u0926\u0930\u094d\u0924\u093e \u0917\u0930\u094d\u0928\u0915\u094b \u0932\u093e\u0917\u093f' },
    account_linking: { en: 'linking an account', ne: '\u0916\u093e\u0924\u093e \u0932\u093f\u0919\u094d\u0915 \u0917\u0930\u094d\u0928\u0915\u094b \u0932\u093e\u0917\u093f' },
    other: { en: 'another purpose', ne: '\u0905\u0928\u094d\u092f \u0909\u0926\u094d\u0926\u0947\u0936\u094d\u092f\u0915\u093e \u0932\u093e\u0917\u093f' },
    unsure: { en: 'an unknown purpose', ne: '\u0905\u091c\u094d\u091e\u093e\u0924 \u0909\u0926\u094d\u0926\u0947\u0936\u094d\u092f\u0915\u093e \u0932\u093e\u0917\u093f' }
  },

  CONSEQUENCES: {
    password_reset: {
      en: 'Someone could use this code to change your password and take over your account.',
      ne: '\u0915\u094b\u0939\u0940\u0932\u0947 \u092f\u094b \u0915\u094b\u0921 \u092a\u094d\u0930\u092f\u094b\u0917 \u0917\u0930\u0947\u0930 \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u092c\u0926\u0932\u0947\u0930 \u0916\u093e\u0924\u093e \u0915\u092c\u094d\u091c\u093e \u0917\u0930\u094d\u0928 \u0938\u0915\u094d\u091b\u0928\u094d\u0964'
    },
    payment: {
      en: 'Someone could use this code to approve a payment or money transfer from your account.',
      ne: '\u0915\u094b\u0939\u0940\u0932\u0947 \u092f\u094b \u0915\u094b\u0921 \u092a\u094d\u0930\u092f\u094b\u0917 \u0917\u0930\u0947\u0930 \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0916\u093e\u0924\u093e\u092c\u093e\u091f \u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940 \u0935\u093e \u0930\u0915\u092e \u0938\u094d\u0925\u093e\u0928\u093e\u0928\u094d\u0924\u0930 \u0938\u094d\u0935\u0940\u0915\u0943\u0924 \u0917\u0930\u094d\u0928 \u0938\u0915\u094d\u091b\u0928\u094d\u0964'
    },
    login: {
      en: 'Someone could use this code to sign in to your account.',
      ne: '\u0915\u094b\u0939\u0940\u0932\u0947 \u092f\u094b \u0915\u094b\u0921 \u092a\u094d\u0930\u092f\u094b\u0917 \u0917\u0930\u0947\u0930 \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0916\u093e\u0924\u093e\u092e\u093e \u0932\u0917\u0907\u0928 \u0917\u0930\u094d\u0928 \u0938\u0915\u094d\u091b\u0928\u094d\u0964'
    },
    device_registration: {
      en: 'Someone could register their own device to your account and keep access to it.',
      ne: '\u0915\u094b\u0939\u0940\u0932\u0947 \u0906\u092b\u094d\u0928\u094b \u092f\u0928\u094d\u0924\u094d\u0930 \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0916\u093e\u0924\u093e\u092e\u093e \u0926\u0930\u094d\u0924\u093e \u0917\u0930\u0947\u0930 \u092a\u0939\u0941\u0901\u091a \u0930\u093e\u0916\u094d\u0928 \u0938\u0915\u094d\u091b\u0928\u094d\u0964'
    },
    account_linking: {
      en: 'Someone could link your account to theirs and control it.',
      ne: '\u0915\u094b\u0939\u0940\u0932\u0947 \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0916\u093e\u0924\u093e \u0906\u092b\u094d\u0928\u094b \u0916\u093e\u0924\u093e\u0938\u0901\u0917 \u0932\u093f\u0919\u094d\u0915 \u0917\u0930\u0947\u0930 \u0928\u093f\u092f\u0928\u094d\u0924\u094d\u0930\u0923 \u0917\u0930\u094d\u0928 \u0938\u0915\u094d\u091b\u0928\u094d\u0964'
    },
    other: {
      en: 'Someone could use this code for an action you did not intend.',
      ne: '\u0915\u094b\u0939\u0940\u0932\u0947 \u092f\u094b \u0915\u094b\u0921 \u0924\u092a\u093e\u0908\u0902\u0932\u0947 \u0928\u091a\u093e\u0939\u0947\u0915\u094b \u0915\u093e\u092e\u0915\u093e \u0932\u093e\u0917\u093f \u092a\u094d\u0930\u092f\u094b\u0917 \u0917\u0930\u094d\u0928 \u0938\u0915\u094d\u091b\u0928\u094d\u0964'
    },
    unsure: {
      en: 'If you do not know what this code is for, do not share it.',
      ne: '\u092f\u094b \u0915\u094b\u0921 \u0915\u0938\u0915\u093e \u0932\u093e\u0917\u093f \u0939\u094b \u0925\u093e\u0939\u093e \u0928\u092d\u090f \u092f\u093e\u0938\u0932\u093e\u0908 \u0938\u093e\u091f\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0928\u0964'
    }
  },

  SENSITIVE_MISMATCH_POINTS: { high: 30, critical: 45, caution: 12 },

  // Compare a user-confirmed OTP purpose with the inferred intent.
  evaluateOtp(intentId, purposeId) {
    const rules = SHIVAXIntentRules;
    const intent = rules.getIntent(intentId);
    const purpose = rules.getPurpose(purposeId);
    const purposeText = this.PURPOSES[purposeId] || this.PURPOSES.unsure;
    const consequence = this.CONSEQUENCES[purposeId] || this.CONSEQUENCES.unsure;

    // Purpose not established yet: never claim a mismatch.
    if (!purposeId || purposeId === 'unsure') {
      return {
        kind: 'otp',
        established: false,
        verdict: 'unclear',
        serious: false,
        intentId: intentId || null,
        purposeId: purposeId || null,
        points: 0,
        headline: {
          en: 'We could not establish what this code is for.',
          ne: '\u092f\u094b \u0915\u094b\u0921 \u0915\u0938\u0915\u093e \u0932\u093e\u0917\u093f \u0939\u094b \u092d\u0928\u094d\u0928 \u092a\u094d\u0930\u092e\u093e\u0923\u093f\u0924 \u0917\u0930\u094d\u0928 \u0938\u0915\u093f\u090f\u0928\u0964'
        },
        explanation: {
          en: 'Check the message in your own phone or app first. Do not share this code until you know what it authorizes.',
          ne: '\u092a\u0939\u093f\u0932\u0947 \u0906\u092b\u094d\u0928\u094b \u092b\u094b\u0928 \u0935\u093e \u090f\u092a\u092e\u093e \u0938\u0902\u0926\u0947\u0936 \u0939\u0947\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u0915\u094b\u0921\u0932\u0947 \u0915\u0941\u0928 \u0915\u093e\u092e \u0938\u094d\u0935\u0940\u0915\u0943\u0924 \u0917\u0930\u094d\u091b \u0925\u093e\u0939\u093e \u0928\u092d\u090f\u0938\u092e\u094d\u092e \u092f\u094b \u0915\u094b\u0921 \u0938\u093e\u091f\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0928\u0964'
        },
        consequence: {
          en: 'A code shared without checking can give another person access to your account.',
          ne: '\u091c\u093e\u0901\u091a \u0928\u0917\u0930\u0940 \u0938\u093e\u091f\u0947\u0915\u094b \u0915\u094b\u0921\u0932\u0947 \u0905\u0930\u094d\u0915\u094b \u0935\u094d\u092f\u0915\u094d\u0924\u093f\u0932\u093e\u0908 \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0916\u093e\u0924\u093e\u092e\u093e \u092a\u0939\u0941\u0901\u091a \u0926\u093f\u0928 \u0938\u0915\u094d\u091b\u0964'
        },
        recommendation: {
          en: 'Cancel this request. Then open the official app or call the official number on your card.',
          ne: '\u092f\u094b \u0905\u0928\u0941\u0930\u094b\u0927 \u0930\u0926\u094d\u0926 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u0924\u092a\u0938\u094d\u092a\u091b\u093f \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u090f\u092a \u0916\u094b\u0932\u094d\u0928\u0941\u0939\u094b\u0938\u094d \u0935\u093e \u0915\u093e\u0930\u094d\u0921\u092e\u093e \u092d\u090f\u0915\u094b \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u0928\u092e\u094d\u092c\u0930\u092e\u093e \u092b\u094b\u0928 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
        }
      };
    }

    if (!intent && intentId !== 'other') {
      return {
        kind: 'otp',
        established: false,
        verdict: 'unclear',
        serious: false,
        intentId: null,
        purposeId: purposeId,
        points: 0,
        headline: { en: 'Tell SHIVAX what you are trying to do first.', ne: '\u092a\u0939\u093f\u0932\u0947 \u0924\u092a\u093e\u0908\u0902 \u0915\u0947 \u0917\u0930\u094d\u0926\u0948 \u0939\u0941\u0928\u0941\u0939\u0941\u0928\u094d\u091b \u092d\u0928\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964' },
        explanation: { en: 'SHIVAX compares your goal with the code purpose only after you confirm your goal.', ne: '\u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0909\u0926\u094d\u0926\u0947\u0936\u094d\u092f \u092a\u0941\u0937\u094d\u091f\u093f \u092d\u090f\u092a\u091b\u093f \u092e\u093e\u0924\u094d\u0930 SHIVAX \u0932\u0947 \u0924\u0941\u0932\u0928\u093e \u0917\u0930\u094d\u091b\u0964' },
        consequence: { en: '', ne: '' },
        recommendation: { en: 'Select what you are trying to do above.', ne: '\u092e\u093e\u0925\u093f \u0924\u092a\u093e\u0908\u0902 \u0915\u0947 \u0917\u0930\u094d\u0926\u0948 \u0939\u0941\u0928\u0941\u0939\u0941\u0928\u094d\u091b \u091b\u093e\u0928\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964' }
      };
    }

    // 'other' means the user confirmed a goal that is not in the supported list.
    // No purpose is asserted to match it, so every purpose is a caution, never 'ok'.
    const matrix = intentId === 'other'
      ? { login: 'caution', payment: 'caution', password_reset: 'caution', device_registration: 'caution', account_linking: 'caution', other: 'caution' }
      : (rules.OTP_MATRIX[intentId] || {});
    const verdict = purposeId === 'other' ? (matrix.other || 'caution') : (matrix[purposeId] || 'caution');
    const intentLabel = intentId === 'other'
      ? { en: 'doing something else', ne: 'अरु केही गर्दै' }
      : { en: intent.label.toLowerCase(), ne: intent.labelNe };
    const points = this.VERDICT_POINTS[verdict] || 0;
    const serious = verdict === 'high' || verdict === 'critical';

    let headline;
    let explanation;
    if (verdict === 'ok') {
      headline = {
        en: 'The code purpose matches your action.',
        ne: '\u0915\u094b\u0921\u0915\u094b \u0909\u0926\u094d\u0926\u0947\u0936\u094d\u092f \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0915\u093e\u092e\u0938\u0901\u0917 \u092e\u093f\u0932\u094d\u091b\u0964'
      };
      explanation = {
        en: 'You are ' + intentLabel.en + ', and the code is for ' + purposeText.en + '. This looks consistent. Still check the website address.',
        ne: '\u0924\u092a\u093e\u0908\u0902 ' + intentLabel.ne + ' \u0939\u0941\u0928\u0941\u0939\u0941\u0928\u094d\u091b \u0930 \u0915\u094b\u0921 ' + purposeText.ne + ' \u0939\u094b\u0964 \u092f\u094b \u092e\u093f\u0932\u094d\u0928\u0947 \u0926\u0947\u0916\u093f\u0928\u094d\u091b\u0964 \u0924\u0948\u092a\u0928\u093f \u0935\u0947\u092c\u0938\u093e\u0907\u091f\u0915\u094b \u0920\u0947\u0917\u093e\u0928\u093e \u091c\u093e\u0901\u091a \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
      };
    } else if (verdict === 'caution') {
      headline = {
        en: 'Please double-check this code.',
        ne: '\u0915\u0943\u092a\u092f\u093e \u092f\u094b \u0915\u094b\u0921 \u092a\u0941\u0928\u0903 \u091c\u093e\u0901\u091a \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
      };
      explanation = {
        en: 'You are ' + intentLabel.en + ', but the code is for ' + purposeText.en + '. That is unusual for this action. Confirm it in your own app before you continue.',
        ne: '\u0924\u092a\u093e\u0908\u0902 ' + intentLabel.ne + ' \u0939\u0941\u0928\u0941\u0939\u0941\u0928\u094d\u091b, \u0924\u0930 \u0915\u094b\u0921 ' + purposeText.ne + ' \u0939\u094b\u0964 \u092f\u094b \u0915\u093e\u092e\u0915\u093e \u0932\u093e\u0917\u093f \u0905\u0938\u093e\u092e\u093e\u0928\u094d\u092f \u0939\u094b\u0964 \u091c\u093e\u0930\u0940 \u0930\u093e\u0916\u094d\u0928\u0941 \u0905\u0918\u093f \u0906\u092b\u094d\u0928\u094b \u090f\u092a\u092e\u093e \u092a\u0941\u0937\u094d\u091f\u093f \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
      };
    } else {
      headline = {
        en: 'Serious mismatch: this code is not for what you are doing.',
        ne: '\u0917\u092e\u094d\u092d\u0940\u0930 \u092e\u093f\u0932\u0928\u094d\u0928\u0924\u093e: \u092f\u094b \u0915\u094b\u0921 \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0915\u093e\u092e\u0915\u093e \u0932\u093e\u0917\u093f \u0939\u094b\u0907\u0928\u0964'
      };
      explanation = {
        en: 'You are ' + intentLabel.en + ', but the verification code you described is for ' + purposeText.en + '.',
        ne: '\u0924\u092a\u093e\u0908\u0902 ' + intentLabel.ne + ' \u0939\u0941\u0928\u0941\u0939\u0941\u0928\u094d\u091b, \u0924\u0930 \u0924\u092a\u093e\u0908\u0902\u0932\u0947 \u092c\u0924\u093e\u0928\u0941\u092d\u090f\u0915\u094b \u0938\u0924\u094d\u092f\u093e\u092a\u0928 \u0915\u094b\u0921 ' + purposeText.ne + ' \u0939\u094b\u0964'
      };
    }

    const rec = verdict === 'ok'
      ? { en: 'Continue, but check the address first and never share the code with anyone who calls or messages you.', ne: '\u091c\u093e\u0930\u0940 \u0930\u093e\u0916\u094d\u0928\u0941\u0939\u094b\u0938\u094d, \u0924\u0930 \u092a\u0939\u093f\u0932\u0947 \u0920\u0947\u0917\u093e\u0928\u093e \u091c\u093e\u0901\u091a \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d \u0930 \u092b\u094b\u0928 \u0917\u0930\u094d\u0928\u0947 \u0935\u093e \u092e\u0947\u0938\u0947\u091c \u0917\u0930\u094d\u0928\u0947 \u0915\u0938\u0948\u0932\u093e\u0908 \u0915\u094b\u0921 \u0928\u0926\u093f\u0928\u0941\u0939\u094b\u0938\u094d\u0964' }
      : { en: 'I recommend cancelling this request. Close this page and use the official app or website.', ne: '\u092e \u092f\u094b \u0905\u0928\u0941\u0930\u094b\u0927 \u0930\u0926\u094d\u0926 \u0917\u0930\u094d\u0928 \u0938\u093f\u092b\u093e\u0930\u093f\u0938 \u0917\u0930\u094d\u091b\u0941\u0964 \u092f\u094b \u092a\u0947\u091c \u092c\u0928\u094d\u0926 \u0917\u0930\u0947\u0930 \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u090f\u092a \u0935\u093e \u0935\u0947\u092c\u0938\u093e\u0907\u091f \u092a\u094d\u0930\u092f\u094b\u0917 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964' };

    return {
      kind: 'otp',
      established: true,
      verdict: verdict,
      serious: serious,
      intentId: intentId,
      purposeId: purposeId,
      points: points,
      headline: headline,
      explanation: explanation,
      consequence: { en: consequence.en, ne: consequence.ne },
      recommendation: rec,
      voice: verdict === 'ok' ? null : {
        en: verdict === 'unclear'
          ? 'We could not establish what this code is for. Check your message first and do not share the code.'
          : 'You are ' + intentLabel.en + ', but the verification code you described is for ' + purposeText.en + '. I recommend cancelling this request.',
        ne: verdict === 'unclear'
          ? '\u092f\u094b \u0915\u094b\u0921 \u0915\u0938\u0915\u093e \u0932\u093e\u0917\u093f \u0939\u094b \u0925\u093e\u0939\u093e \u091b\u0948\u0928\u0964 \u092a\u0939\u093f\u0932\u0947 \u0938\u0902\u0926\u0947\u0936 \u0939\u0947\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d \u0930 \u0915\u094b\u0921 \u0928\u0938\u093e\u091f\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
          : '\u0924\u092a\u093e\u0908\u0902 ' + intentLabel.ne + ' \u0939\u0941\u0928\u0941\u0939\u0941\u0928\u094d\u091b, \u0924\u0930 \u0924\u092a\u093e\u0908\u0902\u0932\u0947 \u092c\u0924\u093e\u0928\u0941\u092d\u090f\u0915\u094b \u0938\u0924\u094d\u092f\u093e\u092a\u0928 \u0915\u094b\u0921 ' + purposeText.ne + ' \u0939\u094b\u0964 \u092e \u092f\u094b \u0905\u0928\u0941\u0930\u094b\u0927 \u0930\u0926\u094d\u0926 \u0917\u0930\u094d\u0928 \u0938\u093f\u092b\u093e\u0930\u093f\u0938 \u0917\u0930\u094d\u091b\u0941\u0964'
      }
    };
  },

  // Compare the action the user expects with the data types a form asks for.
  evaluateSensitive(intentId, categories) {
    const rules = SHIVAXIntentRules;
    const intent = rules.getIntent(intentId);
    if (!intent) return [];
    const expectations = rules.SENSITIVE_EXPECTATIONS[intentId] || {};
    const results = [];
    (categories || []).forEach(function (catId) {
      const expected = expectations[catId];
      if (!expected || expected === 'ok') return;
      const cat = rules.getSensitive(catId);
      if (!cat) return;
      results.push({
        category: catId,
        label: cat.label,
        labelNe: cat.labelNe,
        verdict: expected,
        points: expected === 'caution' ? 8 : (this.SENSITIVE_MISMATCH_POINTS[expected] || 0),
        serious: expected === 'high' || expected === 'critical'
      });
    }, this);
    return results.sort(function (a, b) {
      return SHIVAXAuthorization.VERDICT_RANK[b.verdict] - SHIVAXAuthorization.VERDICT_RANK[a.verdict];
    });
  },

  worstVerdict(list) {
    let worst = 'ok';
    (list || []).forEach(function (item) {
      if (SHIVAXAuthorization.VERDICT_RANK[item.verdict] > SHIVAXAuthorization.VERDICT_RANK[worst]) worst = item.verdict;
    });
    return worst;
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXAuthorization;
}
