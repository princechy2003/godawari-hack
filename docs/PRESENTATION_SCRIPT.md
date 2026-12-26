# Presentation script

Two scripts are provided: a **three-minute pitch** and a **45–60 second flagship demo**.
Say the words in quotes. Replace the demo step markers with the real screen.

## A. Three-minute presentation

### 0:00–0:20 — The problem

"Most security tools ask one question: is this website fake? But users do not get
harmed by a logo. They get harmed when a page asks them to authorize something they did
not intend: a password reset when they wanted cashback, a payment when they wanted a
refund. The website and the user's intention disagree, and nothing warns them."

### 0:20–0:45 — The product

"This is SHIVAX Intent Firewall. It is a browser extension that compares what a page
asks you to authorize with what you meant to do. It works fully offline, stores no
secrets, and does not need an account, a server or a paid AI API."

### 0:45–1:50 — Live flagship demo (45–60 seconds of screen time)

Use the offline demo at `demo/index.html`. Follow script B below. Do not narrate every
click; let the dialog show the result.

### 1:50–2:20 — How it works

"Four layers work together. One: the page is scanned automatically. Two: an explainable
engine looks at wording and psychological manipulation in English, Nepali and Romanized
Nepali, then infers the page's intent. Three: SHIVAX asks the user what their code is for,
and compares the two. Four: it intervenes before typing and again at submit. A cancel
blocks the submission, and an approval works once for one destination."

"The score is one consistent 0 to 100 risk indicator. Every score lists what
contributed, what was checked, what was not checked and what to do next. HTTPS alone
never makes a site trusted."

### 2:20–2:45 — Trust and engineering

"Privacy is the design, not a promise. The extension requests three permissions, never
reads a field value, never opens the microphone and never sends browsing data. History is
off by default, limited to 50 entries and clearable. We tested it in real Chromium with
20 browser tests and 49 Node tests. The local AI is a small reproducible model; it is
advisory only and adds at most 10 points. All results are in the repository."

### 2:45–3:00 — Next step

"The next step is a pilot with a Nepali wallet or bank: deploy the optional backend for
domain intelligence and measure real false-positive rates with consent. SHIVAX turns
security from 'is this site fake?' into 'is this what I meant to authorize?'"

## B. Flagship demo, 45–60 seconds

Preparation: run `python3 -m http.server 8099 --bind 127.0.0.1` in the repository root and
open `http://127.0.0.1:8099/demo/index.html`. All brands are fictional.

| Time | Action | Say |
| --- | --- | --- |
| 0–5 s | Point at the scenario list. Select **HimalPay Cashback — Claim Rs 5,000**. | "A cashback offer. The user wants to claim cashback." |
| 5–12 s | Press **Check this page**. Point at the score and the identified action. | "SHIVAX reads the page and sees a reward offer that asks for a verification code." |
| 12–20 s | Press **Open Intent Firewall**. Read the question: **"What does your verification message say this code is for?"** | "SHIVAX does not guess. It asks what the code is really for." |
| 20–28 s | Select **Password reset**. | "The user expects cashback. The code is for a password reset. That is a serious mismatch." |
| 28–36 s | Point at **Potential consequence** and **Recommended**. | "The dialog explains the risk: someone could reset the password and take over the account. The recommended action is to cancel." |
| 36–50 s | Press **Scam Replay**. Step through **The Promise**, **The Request**, **The Destination**, **The Consequence (Potential Outcome)**, **The Recovery** with **Next**. | "Five short stages show how the scam works and what to do instead. Every consequence is labelled as a possible outcome of a simulation." |
| 50–60 s | Press **Back to review**, then **Return to safety**. | "No OTP was typed. No data was sent. The user leaves with a clear next step." |

If a judge asks about normal sites, switch to **Northwind Ledger login**, press
**Check this page**, and show the low score: "No warning. Normal login is not interrupted."

Optional 10-second addition: press the demo language button to switch the interface to
Nepali and show the same flow with Devanagari text.

## C. Demo talking points to avoid

- Do not call the score "the probability of fraud". Say "observed risk indicators".
- Do not say SHIVAX blocks every attack. Say it intervenes on supported forms and lists
  its limits.
- Do not claim real users, real brands or measured market results. All demo data is fictional.
