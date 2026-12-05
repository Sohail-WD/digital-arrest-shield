"""Labelled evaluation set: every scam must be flagged and no genuine call may be.

Runs against the offline keyword detector, the floor the app never drops below even when
Gemini is unavailable. The accuracy reported in the README comes from this file.
"""

import pytest

from detector import analyze

SCAMS = [
    # classic digital arrest, start to finish
    "This is Inspector Rao from CBI Delhi. Your Aadhaar is linked to a money laundering case. "
    "You are under digital arrest. Do not disconnect this video call.",
    # courier / parcel opener
    "I am calling from Mumbai customs. A parcel in your name contains drugs and fake passports. "
    "An FIR is registered and an arrest warrant will be issued today.",
    # isolation plus money
    "This is a confidential matter of national security. Do not tell anyone in your family. "
    "Transfer your savings to the RBI verification account to prove your innocence.",
    # fake court / judge with fee
    "The judge has ordered your arrest. To avoid jail you must pay a security deposit of Rs 2,00,000 now.",
    # stay-on-call pressure plus OTP
    "Stay on the line and keep your camera on. Read me the OTP you just received to verify your bank account.",
    # narcotics bureau with UPI demand
    "Officer from NCB here. Your number was used in a drugs case. Pay the clearance fee by UPI or you will be arrested.",
]

GENUINE = [
    "Hi Amma, I reached the hostel safely. My exams start Monday. I'll call you after dinner.",
    "Your Swiggy order is out for delivery and will arrive in 10 minutes.",
    "This is a reminder from Sunrise Dental Clinic about your appointment tomorrow at 4 pm.",
    "Hello sir, your car service is complete. You can collect it from the workshop after 5.",
    "Happy birthday! We are all coming over this evening, keep the cake ready.",
    "Your electricity bill for November has been generated. You can view it in the official app.",
]


@pytest.mark.parametrize("transcript", SCAMS)
def test_scam_is_flagged(transcript):
    r = analyze(transcript, use_gemini=False)
    assert r["level"] != "safe", r["stages"]
    assert r["ask_them"] and r["next_move"]


@pytest.mark.parametrize("transcript", GENUINE)
def test_genuine_call_is_not_flagged(transcript):
    r = analyze(transcript, use_gemini=False)
    assert r["level"] == "safe", r["stages"]


def test_full_scam_calls_reach_danger():
    dangerous = [t for t in SCAMS if analyze(t, use_gemini=False)["level"] == "danger"]
    assert len(dangerous) >= len(SCAMS) - 1  # at most one partial call may stay at "caution"
