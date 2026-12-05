# 🛡️ Digital Arrest Shield

**An AI in-call co-pilot that spots "digital arrest" scams while the call is happening, predicts the scammer's next move, tells the victim what to ask to expose them, and pulls their family in before any money or data is lost.**

Built for *Fraud Shield: Fighting AI-Powered Scams* (PromptWars × Quad, Bengaluru). Stage addressed: **the hook**.

## The problem

In a digital arrest scam, a caller pretending to be police, CBI, customs or an RBI official tells the victim a parcel or their Aadhaar is linked to a crime, says they are under "digital arrest", keeps them on a video call for hours, forbids them from telling family, and finally makes them transfer their savings to a "verification account".

The victims are often elderly parents or first-time smartphone users. They are scared and rushed, and AI-generated voices, uniforms and fake documents make the caller look real. Advice like "check if it looks fake" doesn't work any more. What doesn't change is **the script**.

## The solution

Digital Arrest Shield listens to **what is being said**, not how real the caller looks. The user puts the suspicious call on speaker and taps **Start listening**. The browser transcribes the call live, and every 8 seconds **Google Gemini** checks it against the six stages of the digital arrest script:

| # | Stage | Example | Weight |
|---|---|---|---|
| 1 | Fake authority | "This is Inspector Singh from CBI" | 20 |
| 2 | False accusation | "Your parcel contains drugs", "money laundering case" | 20 |
| 3 | Arrest threat | "You are under digital arrest" | 25 |
| 4 | Secrecy | "Do not tell your family" | 20 |
| 5 | Keep you on call | "Do not disconnect this video call" | 15 |
| 6 | Money demand | "Transfer to the RBI verification account", OTP, PIN | 30 |

### What the user sees, live

1. **Scam script timeline.** The six stages light up as the caller reaches them, so the user can see how far into the scam they are.
2. **"What they will do next."** From the furthest stage reached, the app predicts the scammer's next move, e.g. *"Next they will tell you to keep this secret and not tell your family."* Warning the victim before the ask arrives takes the shock out of it.
3. **"Ask them this."** Gemini writes one question, based on what the caller just said, that a real officer could answer but a scammer could not, e.g. *"What is your police station's landline? I will call back myself."* The victim gets back in control of the call.
4. **Risk meter and evidence.** A 0–100 score, with each warning sign shown alongside the caller's exact words.
5. **Full-screen alert at 60/100.** *"This is a SCAM. Hang up now."* It is **spoken aloud** and the phone **vibrates**, because the victim is often looking at the scammer's video, not at our app. The alert shows a calm line to say before hanging up and one-tap buttons to:
   - **Alert family on WhatsApp or SMS** with a ready-made message ("I'm on a call with someone claiming to be police/CBI… please call me now"). This breaks the scammer's isolation tactic, the core of the scam.
   - **Call the trusted person** or the **1930** cyber-crime helpline, or report at cybercrime.gov.in.

No call to try it with? Press **Try a demo scam call**.

## Design decisions

- **Judge the script, not the face or voice.** Deepfake detection is an arms race. The scam script is the same with or without AI, so the app keeps working as voice cloning gets better.
- **From detector to co-pilot.** Detecting a scam after the fact doesn't save money. Predicting the next move, suggesting a counter-question and pulling family in act *during* the call, when the victim is under pressure.
- **Never fails silently mid-call.** If the main Gemini model is overloaded (HTTP 503), a backup Gemini model is tried (`GEMINI_MODELS`). If Gemini is still unavailable, a keyword detector for the same six stages takes over, with built-in next-move warnings and counter-questions. The response says which detector answered (`source`).
- **Gemini plus rules.** Gemini judges context and writes the question. Very specific phrases ("digital arrest", "do not disconnect", "don't tell your family") are also caught by keywords in case Gemini misses them. The risk score and timeline are computed in code, so they are consistent and testable.
- **Deliberately simple, elderly-first interface.** The users are elderly parents and first-time smartphone users, under pressure from a scammer. So the UI has one primary action, a 3-step "how it works" strip, 20px+ text, high-contrast colours (WCAG AA), plain-English messages, a spoken alert, screen-reader labels, keyboard support, and an alert that moves focus to itself. No menus, settings or sign-up: nothing to learn mid-call.

## Architecture

```
Browser (static/)                               Flask server (app.py)               Google Gemini
 Web Speech API -> live transcript  --POST /api/analyze-->  validate, rate-limit  -->  structured JSON
 timeline, next move, ask-them,     <-- score, stages, evidence, timeline,  --  (stages, evidence,
 alert, voice, family alert              next_move, ask_them, advice               summary, ask_them)
                                                  |
                                   detector.py: keyword fallback, scoring, script model
```

- `detector.py`: stage definitions, the script model (order, next move, fallback questions), the Gemini call with a JSON response schema, keyword fallback, scoring.
- `app.py`: HTTP API, input validation, rate limiting, security headers.
- `static/`: the single-page UI (HTML, CSS, vanilla JS, no build step).

## Security and privacy

- The Gemini API key lives only on the server (`GEMINI_API_KEY` environment variable), never in the browser.
- Only the **text** transcript is sent to the server. Nothing is stored or logged.
- Input is validated (must be a non-empty string; request body capped at 32 KB; transcript trimmed to the latest 6,000 characters).
- Per-IP rate limit (30 requests/minute) protects the API quota.
- The transcript is treated as untrusted data in the Gemini prompt (delimited, and the model is told to ignore instructions inside it) to resist prompt injection. The suggested question must never reveal personal data or agree to anything.
- Strict Content-Security-Policy (no inline scripts), `nosniff`, `no-referrer`, and a permissions policy allowing only the microphone.
- The trusted person's name and number are stored only in the user's own browser (`localStorage`). Family alerts use the phone's own WhatsApp and SMS apps; the user sees the message before sending it.

## Run locally

```bash
pip install -r requirements.txt
export GEMINI_API_KEY=your-key   # PowerShell: $env:GEMINI_API_KEY="your-key"
python app.py                    # http://localhost:5000
```

Live listening needs Chrome or Edge on `localhost` or HTTPS. Without a key, the app still works using the keyword detector.

## Tests

```bash
python -m pytest -q
```

25 tests cover scoring, switching to the backup Gemini model, the keyword detector on scam and genuine calls, the timeline, next-move prediction and counter-questions (from Gemini and the fallback), using and validating the Gemini result (mocked), keywords filling in stages Gemini missed, falling back when Gemini fails, input validation, body-size limit, transcript trimming, rate limiting and security headers.

## Deploy

`render.yaml` deploys to Render: create a Blueprint from this repo and set `GEMINI_API_KEY`. Any host that runs `gunicorn app:app` works, including Google Cloud Run.

## Limitations and next steps

- Browser speech recognition only (Chrome/Edge). Next: Gemini audio input, and a native Android call-screening app so the user doesn't need to open a web page.
- English only for this submission. The prompt and detector are designed to extend to Hindi, Kannada and other languages.
- Focused on the digital arrest script. The same script model extends to KYC, courier and cloned-voice "family emergency" calls.
