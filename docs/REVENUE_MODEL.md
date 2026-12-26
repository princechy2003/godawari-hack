# Proposed revenue model

Status: proposal only. SHIVAX has no paying customers, no revenue and no validated
willingness to pay. The numbers below are hypotheses to test, not forecasts.

## 1. Principle

The consumer extension stays free. Protection should not depend on a person's ability
to pay. Revenue comes from organizations that need deployment, visibility or integration.

## 2. Revenue streams

### A. Team plan (small organizations, cooperatives, NGOs)

- **What**: managed backend (domain intelligence, redirect and TLS checks), a small admin
  console with aggregate, opt-in risk trends (no user secrets, no history contents), and
  deployment via managed Chrome policy.
- **Who buys**: cooperatives, microfinance institutions, digital agencies and NGOs in
  Nepal that want extra protection for staff browsers.
- **Pricing hypothesis**: per seat per month, for example Rs 150–300 (about USD 1–2), billed
  annually. Minimum seat count to keep support simple.
- **Cost driver**: backend hosting and support. The extension itself costs nothing to run.

### B. API / intelligence licence for banks, wallets and telecom operators

- **What**: licensed access to SHIVAX's intent and manipulation rule set as a local SDK or
  API, so a bank's own app or website can show its customers an independent
  intent-mismatch warning before high-risk actions.
- **Why it fits Nepal**: cashback and KYC scams that target wallet users are the flagship
  scenario. Regulated institutions need a local vendor that supports Nepali and Romanized
  Nepali wording.
- **Pricing hypothesis**: annual licence with a tiered fee based on user count, plus an
  integration fee. Requires security review and a support contract.
- **Evidence needed**: pilot results, false-positive rate on the institution's traffic,
  and a security questionnaire completed successfully.

### C. Self-hosted backend licence

- **What**: annual licence for the backend package with updates and support, for
  organizations that must keep all URL data inside their own network.
- **Why**: privacy-sensitive customers will not send URLs to a third party.
- **Pricing hypothesis**: flat annual fee per installation, separate from the seat plan.

### D. Sponsorships and grants (near term)

- **What**: digital-safety grants or sponsorships from telecom operators, fintech
  associations or cybersecurity programs for the free consumer extension and Nepali
  awareness content.
- **Why**: builds distribution and credibility before commercial sales.
- **Risk**: grant dependence; keep it as a bridge.

## 3. What stays free

- All local protection: Intent Firewall, before-you-type, submit review, manipulation
  detector, destination visualizer, Scam Replay, bilingual UI and voice, offline demo.
- Local AI model and rules.
- History with opt-in, 50 entries and clear-all.
- No ads, no sale of browsing data, no paid "safe site" certification.

## 4. Cost structure (estimates, not measured)

| Cost | Driver |
| --- | --- |
| Backend hosting | Requests per day, RDAP/TLS lookups, outbound bandwidth |
| Safe Browsing | Free API within quota; quota limits at scale |
| Support and updates | Rule updates for new scam wording, browser changes |
| Compliance and security reviews | Required for bank and telecom customers |
| Distribution | Extension store listing, documentation, training material |

Local analysis keeps marginal cost per free user close to zero, which allows a generous
free tier.

## 5. Go-to-market sequence

1. **Now → 3 months**: publish the free extension and demo, collect feedback from Nepali
   wallet and bank users in controlled tests, publish false-positive results with consent.
2. **3 → 9 months**: pilot the team plan with 2–3 cooperatives or agencies; pilot the
   backend with one wallet or bank.
3. **9 → 18 months**: convert successful pilots to paid licences; publish an annual
   transparency note on what data is and is not processed.

## 6. Key assumptions to validate

- Users will act on an intent mismatch warning instead of ignoring it.
- Organizations value an independent warning layer that runs on the user's device.
- False-positive rates stay low enough for institutions to accept the rules.
- Banks and wallets accept a local integration and Nepali-language rule maintenance.
- The team can maintain rules and support contracts without a large operations cost.

If assumption 1 fails in user tests, the product needs clearer copy and stronger replay
education before any commercial plan matters.
