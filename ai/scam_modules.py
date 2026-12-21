"""Specialized SafeLink 2.0 scam detection modules:

1. Scam Call Transcript Analyzer (EN / HI / TE — transcript-only, NOT live calls).
2. UPI & Payment Scam Detection (never initiates or processes payments).
3. Fake Job & Lottery Scam Detection (advance-fee, task scams, prize lures).
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

from ai.phishing_detector import detect_input_language, extract_keyword_highlights
from ai.url_analyzer import analyze_url, extract_urls


def _score_rule_groups(text: str, groups: list[tuple[str, str, str, int, list[str]]]) -> tuple[int, list[dict]]:
    """Evaluate pattern groups: (category, title, description, weight, regex_list)."""
    score = 0
    reasons: list[dict] = []
    for category, title, description, weight, patterns in groups:
        hits = []
        for pat in patterns:
            if re.search(pat, text, flags=re.IGNORECASE):
                hits.append(pat)
        if hits:
            severity = "high" if weight >= 28 else ("medium" if weight >= 16 else "low")
            reasons.append(
                {
                    "category": category,
                    "title": title,
                    "description": description,
                    "severity": severity,
                    "score_impact": weight,
                    "topic_key": f"{category}:{title}",
                }
            )
            score += weight
    return min(100, score), reasons


# ---------------------------------------------------------------------------
# 1. Scam Call Transcript Analyzer (English, Hindi, Telugu)
# ---------------------------------------------------------------------------
_CALL_GROUPS: list[tuple[str, str, str, int, list[str]]] = [
    (
        "Call Impersonation",
        "Police / Law Enforcement / Digital Arrest Impersonation",
        "Transcript references police, CBI, customs, arrest warrants, or 'digital arrest' threats typical of impersonation scams.",
        32,
        [
            r"\b(police|cbi|cyber\s*crime\s*cell|narcotics|customs|enforcement\s*directorate|ed\s*officer|digital\s*arrest|arrest\s*warrant|fir\s*registered|money\s*laundering|court\s*notice)\b",
            r"(पुलिस|सीबीआई|गिरफ्तार|डिजिटल\s*अरेस्ट|वारंट|कस्टम|एफआईआर|अदालत)",
            r"(పోలీసు|సిబిఐ|అరెస్ట్|డిజిటల్\s*అరెస్ట్|వారెంట్|కస్టమ్స్|కేసు\s*నమోదు|కోర్టు)",
        ],
    ),
    (
        "Call Impersonation",
        "Fake Bank / Telecom / Government Caller",
        "Caller claims to represent a bank fraud desk, KYC department, telecom regulator (TRAI), or tax authority.",
        22,
        [
            r"\b(bank\s*(?:manager|fraud\s*desk|officer|kyc)|rbi\s*officer|trai|sim\s*(?:block|disconnect)|aadhaar\s*(?:link|misuse)|income\s*tax\s*officer|credit\s*card\s*department)\b",
            r"(बैंक\s*(?:अधिकारी|मैनेजर|विभाग)|केवाईसी|सिम\s*बंद|आधार\s*दुरुपयोग|ट्राई|आरबीआई)",
            r"(బ్యాంకు\s*(?:అధికారి|మేనేజర్)|కేవైసీ|సిమ్\s*బ్లాక్|ఆధార్|ఆర్బీఐ|ట్రాయ్)",
        ],
    ),
    (
        "OTP / Credential Theft",
        "OTP / PIN / CVV / Screen-Share Request",
        "Caller pressures the recipient to reveal an OTP, PIN, CVV, password, or install remote-access apps.",
        34,
        [
            r"\b(otp|one[\s-]?time\s*password|upi\s*pin|atm\s*pin|cvv|card\s*number|mpin|anydesk|teamviewer|rustdesk|quicksupport|screen\s*share|read\s*the\s*code)\b",
            r"(ओटीपी|पिन|सीवीवी|पासवर्ड|कोड\s*बताएं|स्क्रीन\s*शेयर|एनीडेस्क)",
            r"(ఓటీపీ|పిన్|సీవీవీ|పాస్‌వర్డ్|కోడ్\s*చెప్పండి|స్క్రీన్\s*షేర్|ఎనీడెస్క్)",
        ],
    ),
    (
        "Urgency & Pressure",
        "Threats, Secrecy, or Do-Not-Hang-Up Pressure",
        "Caller demands immediate compliance, secrecy from family/lawyers, or refuses to let the victim hang up.",
        22,
        [
            r"\b(do\s*not\s*disconnect|stay\s*on\s*(?:the\s*)?(?:line|call|video)|don'?t\s*tell\s*anyone|keep\s*(?:it\s*)?secret|within\s*\d+\s*minutes|account\s*(?:will\s*be\s*)?frozen|immediately|urgent|legal\s*action)\b",
            r"(कॉल\s*मत\s*काटो|किसी\s*को\s*मत\s*बताना|तुरंत|अभी|खाता\s*फ्रीज|बंद\s*हो\s*जाएगा|कानूनी\s*कार्रवाई)",
            r"(కాల్\s*కట్\s*చేయవద్దు|ఎవరికీ\s*చెప్పవద్దు|వెంటనే|ఖాతా\s*బ్లాక్|చట్టపరమైన\s*చర్య)",
        ],
    ),
    (
        "UPI / Payment Fraud",
        "Safe-Account / Bail / Settlement Transfer Pressure",
        "Caller asks to transfer money to a 'verification', 'safe', 'RBI', or 'settlement' account.",
        30,
        [
            r"\b(safe\s*account|verification\s*account|security\s*deposit|transfer\s*now|upi\s*transfer|pay\s*fine|settlement\s*amount|refund\s*process|gift\s*card|crypto)\b",
            r"(पैसे\s*भेज|सुरक्षित\s*खाते|वेरिफिकेशन\s*अकाउंट|जुर्माना|ट्रांसफर\s*करें|यूपीआई)",
            r"(డబ్బు\s*పంపండి|సేఫ్\s*అకౌంట్|వెరిఫికేషన్\s*ఖాతా|జరిమానా|బదిలీ\s*చేయండి|యూపీఐ)",
        ],
    ),
]


def analyze_call_transcript(transcript: str) -> dict:
    """Analyze a pasted or uploaded call transcript (EN/HI/TE). NOT live call monitoring."""
    urls = extract_urls(transcript)
    urls_analyzed = [analyze_url(u) for u in urls]
    score, reasons = _score_rule_groups(transcript, _CALL_GROUPS)
    detected_lang = detect_input_language(transcript)

    if urls_analyzed:
        worst_url = max(urls_analyzed, key=lambda u: u["risk_score"])
        if worst_url["risk_score"] >= 31:
            reasons.append(
                {
                    "category": "Embedded URL Risk",
                    "title": f"Suspicious Link Mentioned in Transcript ({worst_url['risk_score']}/100)",
                    "description": "Transcript instructs opening a suspicious URL shared during the call.",
                    "severity": "high" if worst_url["risk_score"] >= 61 else "medium",
                    "score_impact": round(worst_url["risk_score"] * 0.4),
                }
            )
            score = min(100, score + round(worst_url["risk_score"] * 0.4))

    # Guard: a single low-context mention shouldn't inflate risk to High
    if len(reasons) == 1 and score <= 24:
        score = min(score, 25)

    highlights = extract_keyword_highlights(transcript, urls_analyzed)
    return {
        "risk_score": min(100, score),
        "reasons": reasons,
        "urls_analyzed": urls_analyzed,
        "highlights": highlights,
        "detected_input_language": detected_lang,
        "live_call_detection": False,
        "disclaimer_extra": "Transcript-only analysis. SafeLink does NOT monitor, record, or intercept live phone calls.",
    }


# ---------------------------------------------------------------------------
# 2. UPI & Payment Scam Detection
# ---------------------------------------------------------------------------
_UPI_GROUPS: list[tuple[str, str, str, int, list[str]]] = [
    (
        "UPI / Payment Fraud",
        "UPI PIN / OTP Requested to Receive Money or Refund",
        "Receiving money, cashback, or refunds via UPI NEVER requires entering a UPI PIN or sharing an OTP.",
        44,
        [
            r"(enter|type|share|send).{0,25}(upi\s*pin|mpin|otp|pin).{0,35}(receive|refund|cashback|credit|claim|get)?",
            r"(receive|refund|cashback|prize).{0,35}(enter|type|share).{0,20}(upi\s*pin|pin|otp)",
            r"(पिन|ओटीपी).{0,25}(रिफंड|कैशबैक|पैसे\s*प्राप्त|डालें|दर्ज)",
            r"(పిన్|ఓటీపీ).{0,25}(రీఫండ్|క్యాష్‌బ్యాక్|డబ్బు|నమోదు)",
        ],
    ),
    (
        "UPI / Payment Fraud",
        "Fake Refund / Cashback / Collect Request Lure",
        "Pattern resembles a collect-request trap disguised as a refund, cashback, OLX buyer payment, or reward.",
        26,
        [
            r"\b(collect\s*request|approve\s*(?:the\s*)?(?:request|mandate|autopay)|double\s*payment|wrongly\s*(?:sent|transferred)|mistakenly\s*sent|fake\s*refund|cashback\s*won|olx\s*buyer|army\s*officer\s*qr|scan\s*(?:qr|code)\s*to\s*(?:receive|get))\b",
            r"(रिफंड|कैशबैक|गलती\s*से\s*भेजे|कलेक्ट\s*रिक्वेस्ट|क्यूआर\s*स्कैन\s*करें.*पैसे)",
            r"(రీఫండ్|క్యాష్‌బ్యాక్|తప్పుగా\s*పంపారు|కలెక్ట్\s*రిక్వెస్ట్|QR\s*స్కాన్.*డబ్బు)",
        ],
    ),
    (
        "UPI / Payment Fraud",
        "Urgent Payment / Account Block Threat",
        "Message applies urgent payment pressure or threatens utility disconnection / account suspension.",
        22,
        [
            r"\b(pay\s*immediately|electricity\s*(?:will\s*be\s*)?disconnect|power\s*cut\s*tonight|fastag\s*blocked|bill\s*overdue|kyc\s*fee|processing\s*fee|release\s*fee)\b",
            r"(बिजली\s*कनेक्शन\s*कट|तुरंत\s*भुगतान|बिल\s*बकाया|प्रोसेसिंग\s*शुल्क)",
            r"(కరెంట్\s*కట్|వెంటనే\s*చెల్లించండి|బిల్లు\s*బకాయి|ప్రాసెసింగ్\s*ఫీజు)",
        ],
    ),
    (
        "UPI / Payment Fraud",
        "Suspicious VPA / Handle Naming Pattern",
        "Payment handle embeds lure terms like 'refund', 'cashback', 'kyc', 'support', or 'prize' instead of a verified merchant name.",
        22,
        [
            r"\b[a-z0-9._-]*(refund|cashback|reward|prize|support|helpdesk|kyc|care|claim|lottery|verify)[a-z0-9._-]*@[a-z]{2,20}\b",
        ],
    ),
    (
        "UPI / Payment Fraud",
        "Fake Bank / Payment App Support Impersonation",
        "Impersonates bank, PhonePe, Paytm, GPay, or NPCI customer care — often pushing fake toll-free helplines.",
        28,
        [
            r"\b(phonepe|paytm|gpay|google\s*pay|npci|bhim|sbi|hdfc|icici|axis)\s*(customer\s*(?:care|support)|helpline|toll[\s-]?free|wallet\s*block|support\s*desk|kyc\s*desk)\b",
            r"(फोनपे|पेटीएम|जीपे|बैंक\s*(?:कस्टमर\s*केयर|सपोर्ट|हेल्पलाइन))",
            r"(ఫోన్‌పే|పేటీఎం|జీపే|బ్యాంక్\s*(?:కస్టమర్\s*కేర్|సపోర్ట్|హెల్ప్‌లైన్))",
        ],
    ),
    (
        "OTP / Credential Theft",
        "Remote-Access App / Screen-Share Requested for Payment",
        "Scammers ask victims to install AnyDesk, TeamViewer, or QuickSupport to hijack UPI/banking apps during 'refunds' or 'support'.",
        34,
        [
            r"\b(anydesk|teamviewer|quicksupport|rustdesk|screen\s*share)\b",
            r"(एनीडेस्क|स्क्रीन\s*शेयर)",
            r"(ఎనీడెస్క్|స్క్రీన్\s*షేర్)",
        ],
    ),
]


def parse_upi_uri(qr_payload: str) -> dict | None:
    """Parse a `upi://pay?...` URI safely without initiating any payment."""
    raw = (qr_payload or "").strip()
    if not raw.lower().startswith("upi://"):
        return None
    parsed = urlparse(raw)
    qs = parse_qs(parsed.query, keep_blank_values=False)
    return {
        "scheme": parsed.scheme.lower(),
        "action": parsed.netloc.lower() or "pay",
        "payee_vpa": (qs.get("pa") or [""])[0],
        "payee_name": (qs.get("pn") or [""])[0],
        "amount": (qs.get("am") or [""])[0],
        "currency": (qs.get("cu") or ["INR"])[0],
        "note": (qs.get("tn") or [""])[0],
        "mode": (qs.get("mode") or [""])[0],
        "payment_initiated": False,
    }


def analyze_upi_payment(
    text: str = "",
    upi_id: str = "",
    amount: str = "",
    qr_payload: str = "",
) -> dict:
    """Analyze suspicious UPI / payment text, VPA handle, or decoded UPI QR payload."""
    upi_meta = parse_upi_uri(qr_payload)
    combined_parts = [text.strip()]
    if upi_id:
        combined_parts.append(f"UPI ID: {upi_id.strip()}")
    if amount:
        combined_parts.append(f"Amount: {amount.strip()}")
    if upi_meta:
        combined_parts.append(
            f"UPI URI {upi_meta['payee_vpa']} {upi_meta['payee_name']} {upi_meta['amount']} {upi_meta['note']}"
        )
    elif qr_payload:
        combined_parts.append(qr_payload.strip())

    combined = "\n".join(p for p in combined_parts if p)
    score, reasons = _score_rule_groups(combined, _UPI_GROUPS)

    # Extra structural checks on UPI URI / ID
    if upi_meta:
        if upi_meta["amount"]:
            try:
                amt = float(upi_meta["amount"])
                if amt >= 10000:
                    score = min(100, score + 16)
                    reasons.append(
                        {
                            "category": "UPI / Payment Fraud",
                            "title": f"High Pre-Filled UPI Amount ({upi_meta['currency']} {amt:,.2f})",
                            "description": "QR encodes a large pre-filled transfer amount. Double-check the payee and note before ever approving.",
                            "severity": "medium",
                            "score_impact": 16,
                        }
                    )
            except ValueError:
                pass
        note_lower = upi_meta["note"].lower()
        if any(k in note_lower for k in ("refund", "cashback", "prize", "receive", "reward", "lottery")):
            score = min(100, score + 28)
            reasons.append(
                {
                    "category": "UPI / Payment Fraud",
                    "title": "Deceptive 'Refund / Prize' Note in UPI QR",
                    "description": "UPI QR codes initiate OUTGOING payments; a note claiming 'refund' or 'prize' is a classic scam indicator.",
                    "severity": "high",
                    "score_impact": 28,
                }
            )
        if not upi_meta["payee_name"]:
            score = min(100, score + 8)
            reasons.append(
                {
                    "category": "UPI / Payment Fraud",
                    "title": "Missing Payee Display Name in UPI QR",
                    "description": "Legitimate merchant QRs normally carry a verified payee display name (`pn`).",
                    "severity": "low",
                    "score_impact": 8,
                }
            )

    if upi_id and "@" not in upi_id:
        reasons.append(
            {
                "category": "UPI / Payment Fraud",
                "title": "Malformed UPI Handle Format",
                "description": "Expected a valid Virtual Payment Address (example: name@bank).",
                "severity": "low",
                "score_impact": 10,
            }
        )
        score = min(100, score + 10)

    urls = extract_urls(combined)
    urls_analyzed = [analyze_url(u) for u in urls]
    if urls_analyzed:
        worst = max(urls_analyzed, key=lambda u: u["risk_score"])
        if worst["risk_score"] >= 31:
            score = min(100, score + round(worst["risk_score"] * 0.45))
            reasons.append(
                {
                    "category": "Embedded URL Risk",
                    "title": f"Suspicious Payment Link ({worst['risk_score']}/100)",
                    "description": "Message embeds a suspicious link alongside a payment request.",
                    "severity": "high" if worst["risk_score"] >= 61 else "medium",
                    "score_impact": round(worst["risk_score"] * 0.45),
                }
            )

    # Single bare UPI ID with zero suspicious tokens -> Unverified/low risk, not automatically safe
    if not reasons and (upi_meta or upi_id):
        reasons.append(
            {
                "category": "UPI / Payment Fraud",
                "title": "UPI Identifier Format Checked (Recipient Unverified)",
                "description": "No scam phrase matched, but SafeLink cannot verify the real-world owner of a UPI handle offline.",
                "severity": "low",
                "score_impact": 0,
            }
        )

    highlights = extract_keyword_highlights(combined, urls_analyzed)
    return {
        "risk_score": min(100, score),
        "reasons": reasons,
        "urls_analyzed": urls_analyzed,
        "highlights": highlights,
        "upi_details": upi_meta,
        "detected_input_language": detect_input_language(combined),
        "payment_initiated": False,
        "disclaimer_extra": "SafeLink NEVER initiates, approves, or processes payments or UPI transfers.",
    }


# ---------------------------------------------------------------------------
# 3. Fake Job & Lottery Scam Detection
# ---------------------------------------------------------------------------
_JOB_LOTTERY_GROUPS: list[tuple[str, str, str, int, list[str]]] = [
    (
        "Job / Lottery Scam",
        "Advance-Fee / Registration / Security Deposit Demand",
        "Legitimate employers and lotteries never charge upfront registration, training, laptop, or prize-release fees.",
        34,
        [
            r"\b(registration\s*fee|security\s*deposit|training\s*fee|processing\s*fee|clearance\s*fee|customs\s*duty|tax\s*to\s*release|refundable\s*deposit|laptop\s*deposit|pay\s*upfront|advance\s*fee)\b",
            r"(पंजीकरण\s*शुल्क|सिक्योरिटी\s*डिपॉजिट|अग्रिम\s*शुल्क|ट्रेनिंग\s*फीस|लॉटरी\s*टैक्स)",
            r"(రిజిస్ట్రేషన్\s*ఫీజు|సెక్యూరిటీ\s*డిపాజిట్|ముందస్తు\s*రుసుము|ప్రాసెసింగ్\s*ఫీజు)",
        ],
    ),
    (
        "Job / Lottery Scam",
        "Fake Lottery / Prize / Lucky-Draw Claim",
        "Unsolicited lottery, KBC, grant, or jackpot winner claims are common advance-fee fraud lures.",
        32,
        [
            r"\b(won\s*(?:a\s*)?(?:lottery|jackpot|prize|lucky\s*draw|crore|lakh|million|\$|rs)|kbc\s*winner|congratulations.{0,25}(?:winner|selected|prize)|claim\s*(?:your\s*)?(?:prize|reward|winnings)|unclaimed\s*grant)\b",
            r"(लॉटरी\s*जीती|इनाम\s*जीता|केबीसी\s*विजेता|बधाई\s*हो.*जीत)",
            r"(లాటరీ\s*గెలిచారు|బహుమతి\s*గెలిచారు|అభినందనలు.*గెలుచుకున్నారు)",
        ],
    ),
    (
        "Job / Lottery Scam",
        "Unrealistic WFH / Daily-Pay Task Scam",
        "Promises unusually high daily income for simple tasks (liking videos, rating hotels, data entry) without an interview.",
        26,
        [
            r"\b(earn\s*(?:rs\.?|inr|\$|₹)?\s*\d{3,5}\s*(?:per\s*day|daily|/day)|work\s*from\s*home.{0,30}(?:no\s*experience|no\s*interview|daily\s*pay)|like\s*(?:youtube\s*)?videos|rate\s*(?:apps|hotels|maps)|part[\s-]?time\s*task|guaranteed\s*(?:job|income|returns)|immediate\s*joining\s*no\s*interview)\b",
            r"(घर\s*बैठे\s*कमाएं|रोजाना\s*\d+|वीडियो\s*लाइक|बिना\s*इंटरव्यू\s*नौकरी)",
            r"(ఇంటి\s*నుండి\s*సంపాదించండి|రోజుకు\s*\d+|వీడియోలు\s*లైక్|ఇంటర్వ్యూ\s*లేకుండా\s*ఉద్యోగం)",
        ],
    ),
    (
        "Social Engineering",
        "Off-Platform Recruiter Redirect (WhatsApp / Telegram)",
        "Scammers push candidates away from official career portals onto WhatsApp or Telegram chats.",
        18,
        [
            r"\b(contact\s*(?:hr|recruiter|manager).{0,20}(?:telegram|whatsapp)|join\s*(?:our\s*)?telegram|(?:message|apply|chat|fee|pay|dm|reply).{0,25}(?:on|via)\s*(?:whatsapp|telegram)|wa\.me/|t\.me/)\b",
        ],
    ),
    (
        "OTP / Credential Theft",
        "Sensitive Document / Bank / OTP Request Before Hiring",
        "Requests Aadhaar/PAN/bank details, OTPs, or CVV early in an unverified job or prize claim.",
        24,
        [
            r"\b(send\s*(?:aadhaar|pan|bank\s*details|otp|passport)|upload\s*id\s*proof\s*and\s*pay|share\s*otp)\b",
        ],
    ),
]


def analyze_job_lottery(text: str) -> dict:
    """Detect fake job offers, WFH task scams, advance-fee requests, and lottery fraud."""
    urls = extract_urls(text)
    urls_analyzed = [analyze_url(u) for u in urls]
    score, reasons = _score_rule_groups(text, _JOB_LOTTERY_GROUPS)

    if urls_analyzed:
        worst = max(urls_analyzed, key=lambda u: u["risk_score"])
        if worst["risk_score"] >= 31:
            score = min(100, score + round(worst["risk_score"] * 0.4))
            reasons.append(
                {
                    "category": "Embedded URL Risk",
                    "title": f"Suspicious Offer Link ({worst['risk_score']}/100)",
                    "description": "Offer redirects candidates to an unverified or suspicious domain.",
                    "severity": "high" if worst["risk_score"] >= 61 else "medium",
                    "score_impact": round(worst["risk_score"] * 0.4),
                }
            )

    highlights = extract_keyword_highlights(text, urls_analyzed)
    return {
        "risk_score": min(100, score),
        "reasons": reasons,
        "urls_analyzed": urls_analyzed,
        "highlights": highlights,
        "detected_input_language": detect_input_language(text),
    }
