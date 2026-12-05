# ðŸ›¡ï¸ Digital Arrest Shield

**An AI live-call companion that spots "digital arrest" scams while the call is happening, and helps the person hang up before any money or data is lost.**

Built for *Fraud Shield: Fighting AI-Powered Scams* (PromptWars Ã— Quad, Bengaluru). Stage addressed: **the hook**.

## The problem

In a digital arrest scam, a caller pretending to be police, CBI, customs or an RBI official tells the victim a parcel or their Aadhaar is linked to a crime, says they are under "digital arrest", keeps them on a video call for hours, forbids them from telling family, and finally makes them transfer their savings to a "verification account".

The victims are often elderly parents or first-time smartphone users. They are scared and rushed, and AI-generated voices, uniforms and fake documents make the caller look real. Advice like "check if it looks fake" doesn't work any more. What doesn't change is **the script**.

## The solution

Digital Arrest Shield listens to **what is being said**, not how real the caller looks.

1. The user puts the suspicious call on speaker and taps **Start listening**.
2. The browser transcribes the call live. Every 8 seconds the transcript is checked by **Google Gemini** for the six stages of the digital arrest script:

| Stage | Example | Weight |
|---|---|---|
| Authority claim | "This is Inspector Singh from CBI" | 20 |
| Accusation | "Your parcel contains drugs", "money laundering case" | 20 |
| Arrest threat | "You are under digital arrest" | 25 |
| Isolation / secrecy | "Do not tell your family" | 20 |
| Stay on the call | "Do not disconnect this video call" | 15 |
| Money or data request | "Transfer to the RBI verification account", OTP, PIN | 30 |

3. A **risk meter** rises as stages appear. Each warning sign is shown with the **exact words** that triggered it, so the user understands why.
4. At 60/100 a full-screen alert takes over: *"This is a SCAM. Hang up now."* It shows a calm line to say before hanging up, one-tap buttons to call the user's **trusted person** and the **1930** cyber-crime helpline, and a link to cybercrime.gov.in.

No call to try it with? Press **Try a demo scam call**.

## Design decisions

- **Judge the script, not the face or voice.** Deepfake detection is an arms race. The scam script is the same with or without AI, so the app keeps working as voice cloning gets better.
- **Never fails silently mid-call.** If Gemini is unavailable or rate-limited, a keyword detector for the same six stages takes over, and the response says which detector answered (`source`).
- **One score, two detectors.** The risk score is computed in code from the detected stages, so it is consistent and testable whichever detector found them.
- **Built for scared, non-technical users.** 20px+ text, one big button, high-contrast colours, plain-English messages, screen-reader labels, keyboard support, and an alert that moves focus to itself.

## Architecture

```
Browser (static/)                          Flask server (app.py)                 Google Gemini
 Web Speech API â†’ live transcript  â”€â”€POST /api/analyzeâ”€â”€â–¶  validate, rate-limit â”€â”€â–¶  structured JSON
 risk meter, alert, demo           â—€â”€â”€â”€â”€ risk score, stages, evidence, advice â”€â”€â”€â”€  (stages + evidence)
                                                    â”‚
                                          detector.py: keyword fallback + scoring
```

- `detector.py`: stage definitions, Gemini call with a JSON response schema, keyword fallback, scoring.
- `app.py`: HTTP API, input validation, rate limiting, security headers.
- `static/`: the single-page UI (HTML, CSS, vanilla JS, no build step).

## Security and privacy

- The Gemini API key lives only on the server (`GEMINI_API_KEY` environment variable), never in the browser.
- Only the **text** transcript is sent to the server. Nothing is stored or logged.
- Input is validated (must be a non-empty string; request body capped at 32 KB; transcript trimmed to the latest 6,000 characters).
- Per-IP rate limit (30 requests/minute) protects the API quota.
- The transcript is treated as untrusted data in the Gemini prompt (delimited, and the model is told to ignore instructions inside it) to resist prompt injection.
- Strict Content-Security-Policy (no inline scripts), `nosniff`, `no-referrer`, and a permissions policy allowing only the microphone.
- The trusted contact's number is stored only in the user's own browser (`localStorage`).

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

18 tests cover scoring, the keyword detector on scam and genuine calls, using and validating the Gemini result (mocked), keywords filling in stages Gemini missed, falling back when Gemini fails, input validation, body-size limit, transcript trimming, rate limiting and security headers.

## Deploy

`render.yaml` deploys to Render: create a Blueprint from this repo and set `GEMINI_API_KEY`. Any host that runs `gunicorn app:app` works, including Google Cloud Run.

## Limitations and next steps

- Browser speech recognition only (Chrome/Edge). Next: Gemini audio input, and a native Android call-screening app so the user doesn't need to open a web page.
- English only for this submission. The prompt and detector are designed to extend to Hindi, Kannada and other languages.
- Focused on the digital arrest script. The same stage model extends to KYC, courier and cloned-voice "family emergency" calls.
