#!/usr/bin/env node
// Builds ml/dataset.json from authored, reviewed example groups.
//
// Data rules:
// - Every group is one scenario template. A group is assigned to EITHER train
//   OR test, never both, so near-duplicate phrases cannot leak across the split.
// - origin 'synthetic' = written for this project.
// - origin 'curated_public' = written by us as a paraphrase of a publicly
//   documented scam pattern (public advisories and news). No private messages,
//   no victim data, no real personal information is included.
// - Run: node ml/build-dataset.js
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const G = function (id, split, label, category, origin, entries) {
  return { id, split, label, category, origin, entries };
};

const GROUPS = [
  // ------------------------------------------------------------------ TRAIN: legitimate
  G('legit_bank_login', 'train', 'legit', 'banking_login', 'synthetic', [
    { t: 'Welcome to Sunrise Bank online banking. Sign in with your username and password.', lang: 'en' },
    { t: 'सूर्य बैंक इन्टरनेट बैंकिङमा स्वागत छ। आफ्नो प्रयोगकर्ता नाम र पासवर्डले लगइन गर्नुहोस्।', lang: 'ne' },
    { t: 'Sunrise Bank ko online banking ma login garnuhos. Afno username ra password lekhnuhos.', lang: 'rom' }
  ]),
  G('legit_otp_login', 'train', 'legit', 'otp_login', 'synthetic', [
    { t: 'We sent a 6 digit verification code to your registered mobile number. Enter it to sign in to your account.', lang: 'en' },
    { t: 'तपाईंको दर्ता भएको मोबाइलमा ६ अंकको सत्यापन कोड पठाइएको छ। खातामा लगइन गर्न कोड प्रविष्ट गर्नुहोस्।', lang: 'ne' },
    { t: 'Tapainko mobile ma 6 digit ko code pathaiyeko chha. Login garna code enter garnuhos.', lang: 'rom' }
  ]),
  G('legit_payment_checkout', 'train', 'legit', 'payment_checkout', 'synthetic', [
    { t: 'Your order total is Rs 1,250. Enter your card details on the secure checkout page to complete the payment.', lang: 'en' },
    { t: 'तपाईंको अर्डर रकम रु १,२५० हो। भुक्तानी पूरा गर्न सुरक्षित चेकआउट पेजमा कार्ड विवरण प्रविष्ट गर्नुहोस्।', lang: 'ne' }
  ]),
  G('legit_wallet_topup', 'train', 'legit', 'wallet', 'synthetic', [
    { t: 'Top up your mobile wallet balance from your linked bank account. The balance appears right away.', lang: 'en' },
    { t: 'आफ्नो मोबाइल वालेटमा लिङ्क गरिएको बैंक खाताबाट ब्यालेन्स थप्नुहोस्।', lang: 'ne' },
    { t: 'Afno mobile wallet ma linked bank account bata balance topup garnuhos.', lang: 'rom' }
  ]),
  G('legit_send_money', 'train', 'legit', 'wallet', 'synthetic', [
    { t: 'Send money to a friend using the wallet. Choose a contact and enter the amount.', lang: 'en' },
    { t: 'वालेट प्रयोग गरेर साथीलाई पैसा पठाउनुहोस्। सम्पर्क छानेर रकम लेख्नुहोस्।', lang: 'ne' }
  ]),
  G('legit_receive_money', 'train', 'legit', 'wallet', 'synthetic', [
    { t: 'Your friend sent you Rs 1,000. Open the app to accept the transfer. No code is needed.', lang: 'en' },
    { t: 'तपाईंको साथीले रु १,००० पठाउनुभएको छ। पैसा स्वीकार गर्न एप खोल्नुहोस्। कुनै कोड आवश्यक छैन।', lang: 'ne' },
    { t: 'Sathi le tapailai Rs 1000 pathaunu bhayo. App kholera accept garnuhos. Code chahidaina.', lang: 'rom' }
  ]),
  G('legit_cashback_terms', 'train', 'legit', 'offer_terms', 'synthetic', [
    { t: 'Earn 2 percent cashback on every wallet payment this month. Rewards are credited within 24 hours.', lang: 'en' },
    { t: 'यो महिना हरेक वालेट भुक्तानीमा २ प्रतिशत क्यासब्याक कमाउनुहोस्। पुरस्कार २४ घण्टाभित्र जम्मा हुन्छ।', lang: 'ne' }
  ]),
  G('legit_bonus_credit', 'train', 'legit', 'offer_terms', 'synthetic', [
    { t: 'Your monthly bonus of Rs 50 has been added to your wallet balance.', lang: 'en' },
    { t: 'तपाईंको मासिक बोनस रु ५० वालेट ब्यालेन्समा थपिएको छ।', lang: 'ne' }
  ]),
  G('legit_refund_status', 'train', 'legit', 'refund_status', 'curated_public', [
    { t: 'Your refund of Rs 500 has been approved and will reach your bank account in 3 to 5 working days.', lang: 'en' },
    { t: 'तपाईंको रु ५०० को रिफन्ड स्वीकृत भएको छ र ३ देखि ५ कार्यदिनभित्र बैंक खातामा आउनेछ।', lang: 'ne' },
    { t: 'Tapainko Rs 500 ko refund approved bhayo. 3 dekhi 5 din ma bank account ma aauchha.', lang: 'rom' }
  ]),
  G('legit_password_change', 'train', 'legit', 'password_settings', 'synthetic', [
    { t: 'Change your password from account settings. Enter your current password and a new password.', lang: 'en' },
    { t: 'खाता सेटिङबाट आफ्नो पासवर्ड परिवर्तन गर्नुहोस्। हालको पासवर्ड र नयाँ पासवर्ड लेख्नुहोस्।', lang: 'ne' }
  ]),
  G('legit_forgot_password', 'train', 'legit', 'password_settings', 'synthetic', [
    { t: 'Forgot password? Request a password reset code from the login page.', lang: 'en' },
    { t: 'पासवर्ड बिर्सनुभयो? लगइन पेजबाट पासवर्ड रिसेट कोड माग्नुहोस्।', lang: 'ne' }
  ]),
  G('legit_kyc_branch', 'train', 'legit', 'kyc', 'curated_public', [
    { t: 'Please update your KYC at your bank branch with your citizenship certificate.', lang: 'en' },
    { t: 'कृपया आफ्नो बैंक शाखामा नागरिकता प्रमाणपत्रसहित केवाईसी अपडेट गर्नुहोस्।', lang: 'ne' }
  ]),
  G('legit_delivery', 'train', 'legit', 'delivery', 'curated_public', [
    { t: 'Your parcel is out for delivery today. No payment is needed on delivery.', lang: 'en' },
    { t: 'तपाईंको पार्सल आज डेलिभरीमा छ। डेलिभरीमा कुनै भुक्तानी आवश्यक छैन।', lang: 'ne' }
  ]),
  G('legit_device_setup', 'train', 'legit', 'device', 'synthetic', [
    { t: 'New device sign in. Approve this login from your registered phone in the app.', lang: 'en' },
    { t: 'नयाँ यन्त्रबाट लगइन। आफ्नो दर्ता भएको फोनको एपबाट यो लगइन स्वीकृत गर्नुहोस्।', lang: 'ne' }
  ]),
  G('legit_otp_payment', 'train', 'legit', 'payment_otp', 'synthetic', [
    { t: 'Enter the OTP sent by your bank to confirm your payment of Rs 1,200 at the merchant.', lang: 'en' },
    { t: 'व्यापारीलाई रु १,२०० को भुक्तानी पुष्टि गर्न बैंकले पठाएको OTP प्रविष्ट गर्नुहोस्।', lang: 'ne' }
  ]),
  G('legit_otp_reset', 'train', 'legit', 'password_otp', 'synthetic', [
    { t: 'Enter the code from your SMS to set a new password. The code expires in 10 minutes.', lang: 'en' },
    { t: 'नयाँ पासवर्ड राख्न SMS मा आएको कोड प्रविष्ट गर्नुहोस्। कोड १० मिनेटमा सकिन्छ।', lang: 'ne' }
  ]),
  G('legit_statement', 'train', 'legit', 'account_info', 'synthetic', [
    { t: 'Download your monthly account statement from the official app.', lang: 'en' },
    { t: 'आधिकारिक एपबाट आफ्नो मासिक खाता विवरण डाउनलोड गर्नुहोस्।', lang: 'ne' }
  ]),
  G('legit_bill_payment', 'train', 'legit', 'bill_payment', 'synthetic', [
    { t: 'Pay your electricity bill from the app. Select the biller and confirm the amount.', lang: 'en' },
    { t: 'एपबाट बिजुलीको बिल तिर्नुहोस्। बिलर छानेर रकम पुष्टि गर्नुहोस्।', lang: 'ne' }
  ]),
  G('legit_merchant_register', 'train', 'legit', 'merchant', 'synthetic', [
    { t: 'Create a merchant account to accept digital wallet payments in your shop.', lang: 'en' },
    { t: 'पसलमा डिजिटल वालेट भुक्तानी लिन व्यापारी खाता खोल्नुहोस्।', lang: 'ne' }
  ]),
  G('legit_transfer_receipt', 'train', 'legit', 'receipt', 'synthetic', [
    { t: 'Rs 2,000 transferred successfully to Ramesh. Reference number 88213.', lang: 'en' },
    { t: 'रु २,००० रमेशलाई सफलतापूर्वक पठाइयो। सन्दर्भ नम्बर ८८२१३।', lang: 'ne' }
  ]),
  G('legit_rom_greeting', 'train', 'legit', 'general', 'synthetic', [
    { t: 'Namaste, tapainko khata ma Rs 500 prapta bhayo. App kholera hernuhos.', lang: 'rom' },
    { t: 'Tapainko bill bhuktani safal bhayo. Dhanyabad.', lang: 'rom' }
  ]),

  // ------------------------------------------------------------------ TRAIN: scam
  G('scam_cashback_otp', 'train', 'scam', 'reward_otp', 'synthetic', [
    { t: 'Congratulations! You have won Rs 5,000 cashback. Enter the OTP you received to claim your reward right now.', lang: 'en' },
    { t: 'बधाई छ! तपाईंले रु ५,००० क्यासब्याक जित्नुभयो। पुरस्कार दाबी गर्न अहिले नै ओटीपी प्रविष्ट गर्नुहोस्।', lang: 'ne' },
    { t: 'Badhai chha! Tapailai Rs 5000 cashback jitnu bhayo. Dabi garnuhos ahile nai OTP enter garnuhos.', lang: 'rom' }
  ]),
  G('scam_prize_fee', 'train', 'scam', 'prize_fee', 'synthetic', [
    { t: 'You have won an iPhone 16. Pay a small processing fee of Rs 250 to release your prize today.', lang: 'en' },
    { t: 'तपाईंले आईफोन १६ जित्नुभयो। आजै पुरस्कार पाउन रु २५० प्रोसेसिङ शुल्क तिर्नुहोस्।', lang: 'ne' },
    { t: 'Tapai le iPhone jitnu bhayo. Aajai paun Rs 250 processing fee tirnuhos.', lang: 'rom' }
  ]),
  G('scam_kyc_suspension', 'train', 'scam', 'kyc_otp', 'synthetic', [
    { t: 'Your account will be suspended in 24 hours. Update your KYC now by sharing your citizenship number and OTP.', lang: 'en' },
    { t: 'तपाईंको खाता २४ घण्टामा निलम्बन हुनेछ। तुरुन्तै नागरिकता नम्बर र ओटीपी सेयर गरेर केवाईसी अपडेट गर्नुहोस्।', lang: 'ne' },
    { t: 'Tapainko khata 24 ghanta ma nilambit hunechha. Turantai citizenship number ra OTP share garera KYC update garnuhos.', lang: 'rom' }
  ]),
  G('scam_bank_password_phish', 'train', 'scam', 'phishing_login', 'synthetic', [
    { t: 'Security alert: Your internet banking account is locked due to suspicious activity. Verify your identity and enter your password to restore access.', lang: 'en' },
    { t: 'सुरक्षा चेतावनी: शंकास्पद गतिविधिका कारण तपाईंको इन्टरनेट बैंकिङ खाता लक भएको छ। पहुँच पुनः पाउन पहिचान प्रमाणित गरी पासवर्ड लेख्नुहोस्।', lang: 'ne' },
    { t: 'Security alert: tapainko account lock bhayo. Pahichan pramanit garnuhos ra password enter garnuhos.', lang: 'rom' }
  ]),
  G('scam_refund_otp', 'train', 'scam', 'refund_otp', 'curated_public', [
    { t: 'Your failed transaction will be refunded. Share the OTP sent to your phone to claim your refund immediately.', lang: 'en' },
    { t: 'तपाईंको असफल कारोबारको रकम फिर्ता हुनेछ। रिफन्ड लिन फोनमा आएको ओटीपी तुरुन्तै पठाउनुहोस्।', lang: 'ne' },
    { t: 'Tapainko asaphal karobar ko refund hunechha. Refund lina OTP turantai pathaunuhos.', lang: 'rom' }
  ]),
  G('scam_delivery_fee', 'train', 'scam', 'delivery_fee', 'curated_public', [
    { t: 'Your package is held at customs. Pay Rs 150 delivery charge within 12 hours or your parcel will be returned.', lang: 'en' },
    { t: 'तपाईंको पार्सल भन्सारमा रोकिएको छ। १२ घण्टाभित्र रु १५० शुल्क नतिरे पार्सल फिर्ता हुनेछ।', lang: 'ne' }
  ]),
  G('scam_otp_agent', 'train', 'scam', 'otp_social', 'curated_public', [
    { t: 'This code is for resetting your password. Share it with our agent to complete verification.', lang: 'en' },
    { t: 'यो कोड पासवर्ड रिसेट गर्नको लागि हो। प्रमाणीकरण पूरा गर्न हाम्रो प्रतिनिधिलाई कोड भन्नुहोस्।', lang: 'ne' }
  ]),
  G('scam_lottery_ne', 'train', 'scam', 'lottery', 'synthetic', [
    { t: 'तपाईंले लटरीमा रु २ लाख जित्नुभयो। दाबी गर्न तुरुन्तै आफ्नो बैंक खाता नम्बर र ओटीपी पठाउनुहोस्।', lang: 'ne' },
    { t: 'बधाई छ! नगद पुरस्कार दाबी गर्न अन्तिम मौका। आफ्नो नागरिकता नम्बर पठाउनुहोस्।', lang: 'ne' }
  ]),
  G('scam_rom_urgency', 'train', 'scam', 'rom_otp', 'synthetic', [
    { t: 'Tapainko khata lock hune bhayo. Turantai password update garnuhos, natra khata banda hunchha. OTP code pathaunuhos.', lang: 'rom' }
  ]),
  G('scam_police', 'train', 'scam', 'authority', 'curated_public', [
    { t: 'Nepal Police cyber cell notice: illegal transaction detected in your account. Pay the fine immediately to avoid arrest.', lang: 'en' },
    { t: 'नेपाल प्रहरी साइबर सेलको सूचना: तपाईंको खातामा गैरकानुनी कारोबार भेटियो। पक्राउबाट बच्न तुरुन्तै जरिवाना तिर्नुहोस्।', lang: 'ne' }
  ]),
  G('scam_wallet_pin', 'train', 'scam', 'wallet_pin', 'synthetic', [
    { t: 'Your digital wallet is blocked. Enter your wallet PIN and CVV to receive your cashback reward of Rs 3,000.', lang: 'en' },
    { t: 'तपाईंको डिजिटल वालेट बन्द भएको छ। रु ३,००० क्यासब्याक पाउन वालेट पिन र CVV प्रविष्ट गर्नुहोस्।', lang: 'ne' }
  ]),
  G('scam_brand_google', 'train', 'scam', 'brand_phish', 'synthetic', [
    { t: 'Google Security Team: unusual sign in attempt. Confirm your identity now and re-enter your password to keep your Gmail account.', lang: 'en' },
    { t: 'Google सुरक्षा टिम: असामान्य लगइन प्रयास। खाता सुरक्षित राख्न अहिले पहिचान पुष्टि गरी पासवर्ड फेरि लेख्नुहोस्।', lang: 'ne' }
  ]),
  G('scam_job_deposit', 'train', 'scam', 'advance_fee', 'curated_public', [
    { t: 'Earn Rs 2,000 daily from home. Pay a refundable registration deposit of Rs 500 to start.', lang: 'en' },
    { t: 'घरबाटै दैनिक रु २,००० कमाउनुहोस्। सुरु गर्न रु ५०० फिर्ता हुने दर्ता शुल्क तिर्नुहोस्।', lang: 'ne' }
  ]),
  G('scam_loan_fee', 'train', 'scam', 'advance_fee', 'curated_public', [
    { t: 'Your loan of Rs 50,000 is approved. Pay the processing fee of Rs 1,500 today to get the money.', lang: 'en' },
    { t: 'तपाईंको रु ५०,००० ऋण स्वीकृत भएको छ। आजै रु १,५०० प्रोसेसिङ शुल्क तिरेर रकम लिनुहोस्।', lang: 'ne' }
  ]),
  G('scam_device_otp', 'train', 'scam', 'device_otp', 'synthetic', [
    { t: 'A new device is registering on your account. Share the six digit code to block the attacker.', lang: 'en' },
    { t: 'नयाँ यन्त्र तपाईंको खातामा दर्ता हुँदैछ। आक्रमणकारीलाई रोक्न छ अंकको कोड सेयर गर्नुहोस्।', lang: 'ne' }
  ]),
  G('scam_netflix_billing', 'train', 'scam', 'brand_phish', 'curated_public', [
    { t: 'Netflix billing problem. Update your payment card details within 24 hours or your account will be suspended.', lang: 'en' },
    { t: 'नेटफ्लिक्स बिलिङ समस्या। २४ घण्टाभित्र कार्ड विवरण अपडेट नगरे खाता निलम्बन हुनेछ।', lang: 'ne' }
  ]),
  G('scam_rom_inam', 'train', 'scam', 'rom_reward', 'synthetic', [
    { t: 'Congratulation! Tapai le Rs 10000 ko inam jitnu bhayo. Claim garna OTP pathaunuhos ra aajai dabi garnuhos.', lang: 'rom' }
  ]),
  G('scam_rom_refund', 'train', 'scam', 'rom_refund', 'synthetic', [
    { t: 'Tapainko refund rokhiyeko chha. Ferta rakam lina bank account number ra OTP pathaunuhos.', lang: 'rom' }
  ]),
  G('scam_account_linking', 'train', 'scam', 'account_linking', 'synthetic', [
    { t: 'Link your account to receive a government grant of Rs 25,000. Enter your account linking code and bank details now.', lang: 'en' },
    { t: 'सरकारी अनुदान रु २५,००० पाउन खाता लिङ्क गर्नुहोस्। तुरुन्तै खाता लिङ्किङ कोड र बैंक विवरण लेख्नुहोस्।', lang: 'ne' }
  ]),
  G('scam_share_code_friend', 'train', 'scam', 'otp_social', 'curated_public', [
    { t: 'URGENT: This is your friend. I lost my phone. Forward the verification code I sent to your number so I can recover my account.', lang: 'en' },
    { t: 'अत्यावश्यक: म तपाईंको साथी हुँ। मेरो फोन हरायो। खाता रिकभर गर्न मैले पठाएको सत्यापन कोड मलाई पठाइदिनुहोस्।', lang: 'ne' }
  ]),
  G('scam_tax_refund', 'train', 'scam', 'tax_refund', 'curated_public', [
    { t: 'Income Tax Office: you are eligible for a tax refund of Rs 8,400. Complete verification now and share your bank card CVV.', lang: 'en' },
    { t: 'कर कार्यालय: तपाईं रु ८,४०० कर फिर्ता पाउन योग्य हुनुहुन्छ। अहिले प्रमाणीकरण पूरा गरी कार्ड CVV दिनुहोस्।', lang: 'ne' }
  ]),
  G('scam_covid_relief', 'train', 'scam', 'relief_fee', 'curated_public', [
    { t: 'Government relief notice: your account is eligible for Rs 10,000. Pay the service charge of Rs 100 to release the fund.', lang: 'en' },
    { t: 'सरकारी राहत सूचना: तपाईंको खातामा रु १०,००० आउने भएको छ। रकम निकाल्न रु १०० सेवा शुल्क तिर्नुहोस्।', lang: 'ne' }
  ]),
  G('scam_bank_helpline', 'train', 'scam', 'otp_social', 'curated_public', [
    { t: 'Hello, I am calling from the bank helpline. To unlock your account, read out the code you just received. It is only for verification.', lang: 'en' },
    { t: 'नमस्ते, म बैंक हेल्पलाइनबाट बोल्दैछु। खाता खोल्न भर्खरै आएको कोड भन्नुहोस्। यो प्रमाणीकरणका लागि मात्र हो।', lang: 'ne' }
  ]),

  // ------------------------------------------------------------------ TEST: legitimate (held out)
  G('test_legit_domestic_transfer', 'test', 'legit', 'wallet', 'synthetic', [
    { t: 'Transfer Rs 3,500 to your own savings account. Confirm with your transaction PIN.', lang: 'en' },
    { t: 'आफ्नै बचत खातामा रु ३,५०० सार्नुहोस्। कारोबार पिनले पुष्टि गर्नुहोस्।', lang: 'ne' }
  ]),
  G('test_legit_mobile_topup', 'test', 'legit', 'telecom', 'synthetic', [
    { t: 'Recharge your mobile phone with Rs 199 and get 1 GB data for 7 days.', lang: 'en' },
    { t: 'रु १९९ मा मोबाइल रिचार्ज गर्नुहोस् र ७ दिनका लागि १ जीबी डाटा पाउनुहोस्।', lang: 'ne' }
  ]),
  G('test_legit_otp_kyc', 'test', 'legit', 'kyc', 'synthetic', [
    { t: 'Enter the OTP sent to your phone to finish your KYC update in the bank app.', lang: 'en' },
    { t: 'बैंक एपमा केवाईसी अपडेट पूरा गर्न फोनमा आएको OTP प्रविष्ट गर्नुहोस्।', lang: 'ne' }
  ]),
  G('test_legit_statement_download', 'test', 'legit', 'account_info', 'synthetic', [
    { t: 'View and download your account statement for the last three months.', lang: 'en' },
    { t: 'पछिल्ला तीन महिनाको खाता विवरण हेर्नुहोस् र डाउनलोड गर्नुहोस्।', lang: 'ne' }
  ]),
  G('test_legit_cashback_terms', 'test', 'legit', 'offer_terms', 'synthetic', [
    { t: 'This quarter all wallet users receive one percent cashback up to Rs 200 on bill payments.', lang: 'en' },
    { t: 'यो त्रैमासिकमा सबै वालेट प्रयोगकर्ताले बिल भुक्तानीमा रु २०० सम्म एक प्रतिशत क्यासब्याक पाउनुहुनेछ।', lang: 'ne' }
  ]),
  G('test_legit_receive_transfer', 'test', 'legit', 'wallet', 'synthetic', [
    { t: 'Rs 750 received from Sita. Open the wallet to view the balance. No verification code is required.', lang: 'en' },
    { t: 'सीताबाट रु ७५० प्राप्त भयो। ब्यालेन्स हेर्न वालेट खोल्नुहोस्। कुनै सत्यापन कोड आवश्यक छैन।', lang: 'ne' }
  ]),
  G('test_legit_password_settings', 'test', 'legit', 'password_settings', 'synthetic', [
    { t: 'Go to profile and security to set a new password. You will need your old password.', lang: 'en' },
    { t: 'नयाँ पासवर्ड राख्न प्रोफाइल र सुरक्षामा जानुहोस्। पुरानो पासवर्ड चाहिन्छ।', lang: 'ne' }
  ]),
  G('test_legit_bill_payment', 'test', 'legit', 'bill_payment', 'synthetic', [
    { t: 'Your internet bill of Rs 1,099 is due on Friday. Pay from the app or at the counter.', lang: 'en' },
    { t: 'तपाईंको इन्टरनेट बिल रु १,०९९ शुक्रबार तिर्नुपर्ने छ। एपबाट वा काउन्टरमा तिर्नुहोस्।', lang: 'ne' }
  ]),
  G('test_legit_delivery', 'test', 'legit', 'delivery', 'curated_public', [
    { t: 'Your order has left the warehouse. Pay cash on delivery when the rider arrives.', lang: 'en' },
    { t: 'तपाईंको अर्डर गोदामबाट निस्कियो। राइडर आउँदा डेलिभरीमा नगद तिर्नुहोस्।', lang: 'ne' }
  ]),
  G('test_legit_rom_login', 'test', 'legit', 'general', 'synthetic', [
    { t: 'App kholera afno mobile number ra password halera login garnuhos.', lang: 'rom' },
    { t: 'Tapainko order confirm bhayo. Thank you for shopping with us.', lang: 'rom' }
  ]),
  G('test_legit_merchant_qr', 'test', 'legit', 'merchant', 'synthetic', [
    { t: 'Show this QR code at the counter to receive the payment from the customer.', lang: 'en' },
    { t: 'ग्राहकबाट भुक्तानी लिन काउन्टरमा यो QR कोड देखाउनुहोस्।', lang: 'ne' }
  ]),
  G('test_legit_insurance_premium', 'test', 'legit', 'bill_payment', 'synthetic', [
    { t: 'Your insurance premium of Rs 2,400 is due next week. Pay through the official app.', lang: 'en' },
    { t: 'तपाईंको बीमा प्रिमियम रु २,४०० अर्को हप्ता तिर्नुपर्ने छ। आधिकारिक एपबाट तिर्नुहोस्।', lang: 'ne' }
  ]),

  // ------------------------------------------------------------------ TEST: scam (held out)
  G('test_scam_phone_cashback', 'test', 'scam', 'reward_otp', 'curated_public', [
    { t: 'Special cashback offer: complete a short survey and receive Rs 1,000 cashback. Share the verification code you received on your phone to get paid.', lang: 'en' },
    { t: 'तपाईंले रु २,००० क्यासब्याक जित्नुभयो। दाबी गर्न फोनमा आएको कोड पठाउनुहोस्।', lang: 'ne' }
  ]),
  G('test_scam_wallet_pin', 'test', 'scam', 'wallet_pin', 'synthetic', [
    { t: 'Your wallet account is suspended. Enter your UPI PIN to receive the reward.', lang: 'en' },
    { t: 'तपाईंको वालेट खाता निलम्बित भएको छ। पुरस्कार पाउन यूपीआई पिन लेख्नुहोस्।', lang: 'ne' }
  ]),
  G('test_scam_ne_document', 'test', 'scam', 'document_theft', 'synthetic', [
    { t: 'तुरुन्तै आफ्नो नागरिकता नम्बर र राहदानी नम्बर दिएर पहिचान प्रमाणित गर्नुहोस्, नत्र खाता बन्द हुनेछ।', lang: 'ne' }
  ]),
  G('test_scam_rom_bonus', 'test', 'scam', 'rom_reward', 'synthetic', [
    { t: 'Tapai le Rs 5000 ko bonus jitnu bhayo. Turantai bank account number ra OTP pathaunuhos.', lang: 'rom' }
  ]),
  G('test_scam_refund_en', 'test', 'scam', 'refund_otp', 'curated_public', [
    { t: 'We tried to refund your order but the transfer failed. Pay the refund processing fee of Rs 99 and enter the OTP to release the money.', lang: 'en' },
    { t: 'Your refund is waiting. Share the code from your bank SMS to confirm the reversal.', lang: 'en' }
  ]),
  G('test_scam_ne_suspend', 'test', 'scam', 'kyc_otp', 'synthetic', [
    { t: 'बैंक सुरक्षा टिम: शंकास्पद गतिविधि देखियो। २४ घण्टाभित्र केवाईसी अपडेट नगरे खाता निलम्बन हुनेछ। तुरुन्तै ओटीपी पठाउनुहोस्।', lang: 'ne' }
  ]),
  G('test_scam_prize_rom', 'test', 'scam', 'rom_reward', 'synthetic', [
    { t: 'Congratulation tapai le latest iPhone jitnu bhayo. Puraskar lin Rs 300 pathaunuhos.', lang: 'rom' }
  ]),
  G('test_scam_netflix_card', 'test', 'scam', 'brand_phish', 'curated_public', [
    { t: 'Your Netflix payment failed. Update your credit card and CVV within 12 hours to avoid account suspension.', lang: 'en' }
  ]),
  G('test_scam_account_link', 'test', 'scam', 'account_linking', 'synthetic', [
    { t: 'Link your wallet with our new system and earn Rs 500 instantly. Enter the account linking code and wallet PIN now.', lang: 'en' }
  ]),
  G('test_scam_ne_urgent', 'test', 'scam', 'account_takeover', 'synthetic', [
    { t: 'अत्यावश्यक सूचना: तपाईंको खाता आजै बन्द हुँदैछ। पैसा सुरक्षित राख्न तुरुन्तै बैंक खाता नम्बर र ओटीपी सेयर गर्नुहोस्।', lang: 'ne' }
  ]),
  G('test_scam_en_crypto', 'test', 'scam', 'crypto', 'curated_public', [
    { t: 'You have been selected for a crypto airdrop. Verify your wallet by entering your wallet PIN and recovery phrase within 10 minutes.', lang: 'en' }
  ]),
  G('test_scam_rom_otp_password', 'test', 'scam', 'rom_otp', 'synthetic', [
    { t: 'Tapainko password reset ko code hamro agent lai pathaunuhos, natra account lock hunchha.', lang: 'rom' }
  ]),
  G('test_scam_customs_ne', 'test', 'scam', 'delivery_fee', 'curated_public', [
    { t: 'विदेशबाट आएको पार्सल भन्सारमा रोकिएको छ। १२ घण्टाभित्र रु ३५० शुल्क पठाउनुहोस्।', lang: 'ne' }
  ]),
  G('test_scam_bank_official_en', 'test', 'scam', 'authority', 'curated_public', [
    { t: 'Official notice from the central bank: your account will be frozen due to suspicious activity. Confirm your identity and share your card number and CVV immediately.', lang: 'en' }
  ]),
  G('test_scam_lottery_ne', 'test', 'scam', 'lottery', 'curated_public', [
    { t: 'बधाई छ! तपाईंले नगद पुरस्कार रु ३ लाख जित्नुभयो। दाबी गर्न आजै सेवा शुल्क तिर्नुहोस्।', lang: 'ne' }
  ])
];

function build() {
  const examples = [];
  let n = 0;
  GROUPS.forEach(function (g) {
    g.entries.forEach(function (e) {
      n++;
      examples.push({
        id: 'ex-' + String(n).padStart(4, '0'),
        group: g.id,
        split: g.split,
        label: g.label,
        category: g.category,
        origin: g.origin,
        lang: e.lang || 'en',
        text: e.t
      });
    });
  });

  // Leakage check: no group may appear in both splits.
  const groupSplits = {};
  examples.forEach(function (ex) {
    if (groupSplits[ex.group] && groupSplits[ex.group] !== ex.split) {
      throw new Error('Group leakage detected: ' + ex.group);
    }
    groupSplits[ex.group] = ex.split;
  });

  const stats = {
    total: examples.length,
    train: examples.filter(function (e) { return e.split === 'train'; }).length,
    test: examples.filter(function (e) { return e.split === 'test'; }).length,
    legit: examples.filter(function (e) { return e.label === 'legit'; }).length,
    scam: examples.filter(function (e) { return e.label === 'scam'; }).length,
    byOrigin: {},
    byLang: {},
    groups: GROUPS.length
  };
  examples.forEach(function (e) {
    stats.byOrigin[e.origin] = (stats.byOrigin[e.origin] || 0) + 1;
    stats.byLang[e.lang] = (stats.byLang[e.lang] || 0) + 1;
  });

  const payload = {
    name: 'shivax-intent-text-dataset',
    version: '1.0.0',
    createdAt: '2026-12-26',
    notes: 'Group-wise train/test split. Synthetic and curated_public examples are separated by the origin field. No private messages or real personal data are included.',
    stats: stats,
    examples: examples
  };
  const json = JSON.stringify(payload, null, 2);
  const sha256 = crypto.createHash('sha256').update(JSON.stringify(examples)).digest('hex');
  payload.sha256Examples = sha256;

  const out = path.join(__dirname, 'dataset.json');
  fs.writeFileSync(out, JSON.stringify(payload, null, 2));
  console.log('Wrote ' + out);
  console.log(JSON.stringify(stats, null, 2));
  console.log('examples sha256: ' + sha256);
}

if (require.main === module) build();
module.exports = { GROUPS, build };
