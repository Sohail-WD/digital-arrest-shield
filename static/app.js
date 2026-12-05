"use strict";

const $ = (id) => document.getElementById(id);
const AUTO_CHECK_MS = 8000;

// A scripted digital arrest call, so anyone can see the app work without a real scam call.
const DEMO_CALL = [
  "Hello, am I speaking with Mr Sharma? This is Inspector Vikram Singh from Mumbai Cyber Crime.",
  "A parcel in your name was seized by customs. It contains fake passports and drugs.",
  "Your Aadhaar is also linked to a money laundering case. An arrest warrant has been issued.",
  "You are now under digital arrest. Do not disconnect this video call.",
  "This is a confidential national security matter. Do not tell anyone in your family.",
  "To prove you are innocent, transfer your savings to the RBI verification account. It will be returned in 24 hours.",
];

let lastChecked = "";
let checkSeq = 0;
let alertDismissedAt = -1;
let listening = false;
let recognition = null;
let autoTimer = null;

// Decorative emoji are hidden from screen readers so they read only the words.
function setIconText(el, icon, text) {
  const span = document.createElement("span");
  span.setAttribute("aria-hidden", "true");
  span.textContent = icon + " ";
  el.replaceChildren(span, text);
}

// While the scam alert is open, everything behind it is unreachable by keyboard and screen readers.
function setBackgroundInert(on) {
  for (const el of document.querySelectorAll("body > :not(#alert):not(script)")) el.inert = on;
}

// ---------- trusted contact ----------
for (const id of ["c-name", "c-phone"]) {
  $(id).value = localStorage.getItem(id) || "";
  $(id).addEventListener("input", () => localStorage.setItem(id, $(id).value.trim()));
}

// ---------- analysis ----------
async function check() {
  const transcript = $("transcript").value.trim();
  if (!transcript || transcript === lastChecked) return;
  lastChecked = transcript;
  const mySeq = ++checkSeq;
  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ transcript }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || res.status);
    if (mySeq === checkSeq) render(data); // a newer check started meanwhile: don't show stale results
  } catch (err) {
    lastChecked = ""; // allow retry
    $("status").textContent = "Could not check right now (" + err.message + "). If they ask for money, hang up.";
  }
}

const LEVEL_TEXT = { safe: "Safe so far", caution: "Warning signs", danger: "SCAM LIKELY" };

function render(r) {
  $("meter").value = r.risk_score;
  $("meter").textContent = r.risk_score;
  $("risk-score").textContent = r.risk_score;
  $("risk-level").textContent = LEVEL_TEXT[r.level];
  $("risk-text").className = "risk " + r.level;
  $("summary").textContent = r.summary;
  $("advice").textContent = r.advice;
  $("source").hidden = false;
  if (r.source === "gemini") setIconText($("source"), "🤖", "Analysed by Google Gemini");
  else setIconText($("source"), "⚙️", "Offline keyword check (AI temporarily unavailable)");

  $("ask-box").hidden = !r.ask_them;
  $("ask-them").textContent = r.ask_them ? "“" + r.ask_them + "”" : "";
  $("next-box").hidden = !r.next_move;
  $("next-move").textContent = r.next_move || "";
  for (const step of r.timeline) {
    const li = document.querySelector('#timeline li[data-stage="' + step.stage + '"]');
    li.classList.toggle("reached", step.reached);
    li.setAttribute("aria-label", step.name + (step.reached ? ": reached" : ": not reached"));
  }

  const list = $("signs");
  list.replaceChildren();
  if (!r.stages.length) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = "None yet.";
    list.append(li);
  }
  for (const s of r.stages) {
    const li = document.createElement("li");
    setIconText(li, "⚠️", s.label);
    if (s.evidence) {
      const q = document.createElement("q");
      q.textContent = s.evidence;
      li.append(q);
    }
    list.append(li);
  }

  // Show the alert once per escalation: not again after "I have hung up" unless the risk rises further.
  if (r.level === "danger" && r.risk_score > alertDismissedAt) showAlert(r);
}

// Breaks the scammer's isolation tactic: a ready-made message to family.
function familyMessage(r) {
  const signs = r.stages.map((s) => "- " + s.label).join("\n");
  return "URGENT: I am on a call right now with someone claiming to be police/CBI. " +
    "Digital Arrest Shield says it is very likely a scam.\n" + signs +
    "\nPlease CALL ME immediately.";
}

// WhatsApp needs the country code; assume India for 10-digit numbers.
function waNumber(phone) {
  const digits = phone.replace(/\D/g, "");
  return digits.length === 10 ? "91" + digits : digits;
}

function speakWarning() {
  // Browsers only allow vibration after the user has tapped the page.
  if (navigator.vibrate && navigator.userActivation?.hasBeenActive) navigator.vibrate([600, 200, 600, 200, 600]);
  if (!window.speechSynthesis) return;
  speechSynthesis.cancel();
  const u = new SpeechSynthesisUtterance("Warning. This is a scam. Do not send any money. Hang up now.");
  u.lang = "en-IN";
  u.rate = 0.9;
  speechSynthesis.speak(u);
}

function showAlert(r) {
  $("alert-summary").textContent = r.summary;
  $("say-this").textContent = r.say_this;
  const name = $("c-name").value.trim();
  const phone = $("c-phone").value.replace(/[^\d+]/g, "");
  const who = name || "your trusted person";
  const text = encodeURIComponent(familyMessage(r));

  $("whatsapp-family").href = "https://wa.me/" + (phone ? waNumber(phone) : "") + "?text=" + text;
  setIconText($("whatsapp-family"), "💬", "Alert " + (name || "family") + " on WhatsApp");
  for (const id of ["sms-family", "call-contact"]) $(id).hidden = !phone;
  if (phone) {
    $("sms-family").href = "sms:" + phone + "?&body=" + text;
    setIconText($("sms-family"), "✉️", "Alert " + who + " by SMS");
    $("call-contact").href = "tel:" + phone;
    setIconText($("call-contact"), "📞", "Call " + who);
  }
  stopListening(); // before speaking, so the microphone doesn't transcribe our own warning
  setBackgroundInert(true);
  $("alert").hidden = false;
  $("alert-h").focus();
  speakWarning();
}

function closeAlert() {
  alertDismissedAt = Number($("risk-score").textContent);
  if (window.speechSynthesis) speechSynthesis.cancel();
  $("alert").hidden = true;
  setBackgroundInert(false);
  $("listen").focus();
}

$("close-alert").addEventListener("click", closeAlert);
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("alert").hidden) closeAlert(); });
$("check").addEventListener("click", check);

// ---------- live listening (browser speech recognition) ----------
const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;

function startListening() {
  if (!SpeechRecognition) {
    $("status").textContent = "Live listening needs Chrome or Edge. You can still type what the caller says and press Check now.";
    return;
  }
  listening = true;
  const before = $("transcript").value.trim();
  recognition = new SpeechRecognition();
  recognition.lang = "en-IN";
  recognition.continuous = true;
  recognition.interimResults = true;
  recognition.onresult = (e) => {
    const heard = Array.from(e.results, (r) => r[0].transcript).join(" ");
    $("transcript").value = (before ? before + " " : "") + heard;
  };
  recognition.onerror = (e) => {
    if (e.error === "not-allowed") {
      $("status").textContent = "Microphone permission was blocked. Allow it in the browser, or type what you hear.";
      stopListening();
    }
  };
  // Chrome stops after silence; restart while the user still wants to listen.
  recognition.onend = () => { if (listening) startListening(); };
  recognition.start();
  autoTimer = autoTimer || setInterval(check, AUTO_CHECK_MS);
  $("listen").classList.add("on");
  setIconText($("listen"), "⏹", "Stop listening");
  $("status").textContent = "Listening… keep the call on speaker.";
}

function stopListening() {
  listening = false;
  if (recognition) recognition.stop();
  clearInterval(autoTimer);
  autoTimer = null;
  $("listen").classList.remove("on");
  setIconText($("listen"), "🎤", "Start listening");
  $("status").textContent = "Not listening.";
  check();
}

$("listen").addEventListener("click", () => (listening ? stopListening() : startListening()));

// ---------- demo ----------
$("demo").addEventListener("click", async () => {
  if (listening) stopListening();
  $("demo").disabled = true;
  $("transcript").value = "";
  lastChecked = "";
  alertDismissedAt = -1;
  for (let i = 0; i < DEMO_CALL.length; i++) {
    $("status").textContent = "Demo call playing… (" + (i + 1) + "/" + DEMO_CALL.length + ")";
    $("transcript").value += (i ? " " : "") + DEMO_CALL[i];
    if (i % 2 === 1) await check();
    else await new Promise((r) => setTimeout(r, 1500));
  }
  $("status").textContent = "Demo finished.";
  $("demo").disabled = false;
});
