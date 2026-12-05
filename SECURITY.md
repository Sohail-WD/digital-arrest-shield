# Security

Digital Arrest Shield handles live call transcripts from people who may be in a scam call, so it is built to collect as little as possible and trust nothing it receives.

## Security model

| Threat | Mitigation |
|---|---|
| API key theft | The Gemini key is a server-side environment variable only. It is never sent to the browser or committed. |
| Abuse / quota exhaustion | Per-IP sliding-window rate limit (30/min) with bounded memory. The client IP comes from exactly one trusted proxy hop, so a spoofed `X-Forwarded-For` header can't bypass the limit. |
| Oversized or malformed input | JSON only (415 otherwise), body capped at 32 KB (413), transcript must be a non-empty string (400) and is trimmed to the latest 6,000 characters. |
| Prompt injection via the transcript | The transcript is delimited and marked as untrusted data in the prompt. The model's answer is constrained by a JSON schema and validated again in code: unknown stages are dropped, every text field is reduced to plain single-line text and length-capped (`clean_text`). The risk score is computed in code, never taken from the model. |
| XSS | The UI only ever uses `textContent` / DOM nodes, never `innerHTML`. A strict Content-Security-Policy forbids inline and third-party scripts. |
| Clickjacking, sniffing, leaks | `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, HSTS, `Cross-Origin-Opener-Policy: same-origin`, and a Permissions-Policy allowing only the microphone. |
| Sensitive data retention | Transcripts are not stored or logged, and API responses are `Cache-Control: no-store`. The trusted contact stays in the user's own browser (`localStorage`). |
| Error leakage | All HTTP errors return short JSON messages, never stack traces. |
| Supply chain | Runtime and dev dependencies are pinned. CI runs `ruff` with the bandit security rules (`S`) and the test suite on every push. |

## Reporting a vulnerability

Please open a private security advisory on this GitHub repository (Security → Report a vulnerability) instead of a public issue.
