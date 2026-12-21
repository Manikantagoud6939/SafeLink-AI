"""Multilingual localization helpers for SafeLink AI (English, Hindi, Telugu)."""

from __future__ import annotations

RISK_LEVEL_TRANSLATIONS = {
    "en": {
        "Low Risk": "Low Risk",
        "Medium Risk": "Medium Risk",
        "High Risk": "High Risk",
    },
    "hi": {
        "Low Risk": "कम जोखिम",
        "Medium Risk": "मध्यम जोखिम",
        "High Risk": "उच्च जोखिम",
    },
    "te": {
        "Low Risk": "తక్కువ ప్రమాదం",
        "Medium Risk": "మధ్యస్థ ప్రమాదం",
        "High Risk": "అధిక ప్రమాదం",
    },
}

PREDICTION_TRANSLATIONS = {
    "en": {
        "Phishing / Scam": "Phishing / Scam",
        "Legitimate": "Legitimate",
        "Heuristic Fallback": "Heuristic Fallback",
    },
    "hi": {
        "Phishing / Scam": "फ़िशिंग / घोटाला",
        "Legitimate": "वैध संदेश",
        "Heuristic Fallback": "नियम-आधारित विश्लेषण",
    },
    "te": {
        "Phishing / Scam": "ఫిషింగ్ / మోసం",
        "Legitimate": "సురక్షిత సందేశం",
        "Heuristic Fallback": "నియమ ఆధారిత విశ్లేషణ",
    },
}

CATEGORY_TRANSLATIONS = {
    "en": {},
    "hi": {
        "ML Classifier": "ML वर्गीकरण",
        "Sender Anomaly": "प्रेषक विसंगति",
        "Brand Impersonation": "ब्रांड प्रतिरूपण",
        "Header Mismatch": "हेडर असंगति",
        "Urgency & Pressure": "तत्काल दबाव",
        "Credential Request": "पासवर्ड/क्रेडेंशियल मांग",
        "Financial / BEC Scam": "वित्तीय / BEC घोटाला",
        "Social Engineering": "सोशल इंजीनियरिंग",
        "Embedded URL Risk": "संदिग्ध लिंक जोखिम",
        "Compound Threat Pattern": "संयुक्त खतरा पैटर्न",
        "OTP / Credential Theft": "OTP / क्रेडेंशियल चोरी",
        "Fake Offer / Prize": "नकली पुरस्कार / ऑफ़र",
        "Payment / Delivery Smishing": "भुगतान / डिलीवरी घोटाला",
        "KYC / Banking Fraud": "KYC / बैंकिंग धोखाधड़ी",
        "Suspicious SMS Link": "संदिग्ध SMS लिंक",
        "Transport Security": "HTTPS सुरक्षा जांच",
        "URL Obfuscation": "URL छिपाने का तरीका",
        "Domain Reputation": "डोमेन प्रतिष्ठा",
        "Domain Spoofing": "नकली डोमेन",
        "Obfuscated Destination": "छोटा / छिपा हुआ लिंक",
        "Domain Characteristics": "डोमेन विशेषताएं",
        "URL Structure": "URL संरचना",
        "Network Anomaly": "नेटवर्क विसंगति",
        "Suspicious Path Pattern": "संदिग्ध URL पथ",
        "Payload Risk": "खतरनाक फ़ाइल जोखिम",
        "Attachment Risk": "संदिग्ध अटैचमेंट जोखिम",
        "QR Code Destination": "QR कोड गंतव्य",
        "Threat Intelligence API": "थ्रेट इंटेलिजेंस API",
        "Domain Intelligence": "डोमेन इंटेलिजेंस",
        "Email Authentication": "ईमेल प्रमाणीकरण",
        "Call Impersonation": "नकली कॉल प्रतिरूपण",
        "UPI / Payment Fraud": "UPI / भुगतान धोखाधड़ी",
        "Job / Lottery Scam": "नकली नौकरी / लॉटरी घोटाला",
        "Screenshot OCR": "स्क्रीनशॉट OCR",
        "Redirect Parameter": "रीडायरेक्ट पैरामीटर",
    },
    "te": {
        "ML Classifier": "ML వర్గీకరణ",
        "Sender Anomaly": "పంపినవారి అసాధారణత",
        "Brand Impersonation": "బ్రాండ్ నకిలీ",
        "Header Mismatch": "హెడర్ అసమతుల్యత",
        "Urgency & Pressure": "అత్యవసర ఒత్తిడి",
        "Credential Request": "పాస్‌వర్డ్ / లాగిన్ అభ్యర్థన",
        "Financial / BEC Scam": "ఆర్థిక / BEC మోసం",
        "Social Engineering": "సోషల్ ఇంజనీరింగ్",
        "Embedded URL Risk": "సందేశంలోని లింక్ ప్రమాదం",
        "Compound Threat Pattern": "మిశ్రమ ప్రమాద సంకేతాలు",
        "OTP / Credential Theft": "OTP / పిన్ దొంగతనం",
        "Fake Offer / Prize": "నకిలీ బహుమతి / ఆఫర్",
        "Payment / Delivery Smishing": "చెల్లింపు / డెలివరీ మోసం",
        "KYC / Banking Fraud": "KYC / బ్యాంకింగ్ మోసం",
        "Suspicious SMS Link": "అనుమానాస్పద SMS లింక్",
        "Transport Security": "HTTPS భద్రత",
        "URL Obfuscation": "URL దాచిపెట్టే పద్ధతి",
        "Domain Reputation": "డొమైన్ విశ్వసనీయత",
        "Domain Spoofing": "నకిలీ డొమైన్",
        "Obfuscated Destination": "షార్ట్ URL లింక్",
        "Domain Characteristics": "డొమైన్ లక్షణాలు",
        "URL Structure": "URL నిర్మాణం",
        "Network Anomaly": "నెట్‌వర్క్ అసాధారణత",
        "Suspicious Path Pattern": "అనుమానాస్పద URL మార్గం",
        "Payload Risk": "ప్రమాదకర ఫైల్ పొడిగింపు",
        "Attachment Risk": "అనుమానాస్పద అటాచ్‌మెంట్ ప్రమాదం",
        "QR Code Destination": "QR కోడ్ గమ్యస్థానం",
        "Threat Intelligence API": "థ్రెట్ ఇంటెలిజెన్స్ API",
        "Domain Intelligence": "డొమైన్ ఇంటెలిజెన్స్",
        "Email Authentication": "ఇమెయిల్ ధృవీకరణ",
        "Call Impersonation": "నకిలీ కాల్ మోసం",
        "UPI / Payment Fraud": "UPI / చెల్లింపు మోసం",
        "Job / Lottery Scam": "నకిలీ ఉద్యోగం / లాటరీ మోసం",
        "Screenshot OCR": "స్క్రీన్‌షాట్ OCR",
        "Redirect Parameter": "రీడైరెక్ట్ పారామీటర్",
    },
}

RECOMMENDATION_TRANSLATIONS = {
    "en": {},
    "hi": {
        "Do not click any links, download attachments, or reply to this message.": "किसी भी लिंक पर क्लिक न करें, अटैचमेंट डाउनलोड न करें और इस संदेश का उत्तर न दें।",
        "Treat this content with caution until verified through an independent official channel.": "किसी स्वतंत्र आधिकारिक माध्यम से पुष्टि होने तक इस संदेश को सावधानी से देखें।",
        "Few or no risk indicators were found, but always stay alert for unexpected requests.": "कम या कोई जोखिम संकेत नहीं मिले, फिर भी अनपेक्षित अनुरोधों से सतर्क रहें।",
        "Never share OTPs, passwords, PINs, or MFA approval prompts with anyone.": "अपना OTP, पासवर्ड, PIN या MFA अनुमोदन कभी किसी के साथ साझा न करें।",
        "Verify the sender independently using an official directory, phone number, or Microsoft Teams.": "आधिकारिक वेबसाइट, फ़ोन नंबर या Microsoft Teams के माध्यम से प्रेषक की स्वतंत्र पुष्टि करें।",
        "Avoid blindly opening shortened URLs from unsolicited messages.": "अनचाहे संदेशों के छोटे (shortened) लिंक बिना जांचे न खोलें।",
        "Navigate directly by typing the official website address in your browser.": "अपने ब्राउज़र में सीधे आधिकारिक वेबसाइट का पता टाइप करके खोलें।",
        "Confirm any invoice, wire transfer, gift card, or delivery fee request out-of-band before paying.": "भुगतान करने से पहले किसी भी इनवॉइस, बैंक ट्रांसफर, गिफ्ट कार्ड या डिलीवरी शुल्क की अलग से पुष्टि करें।",
        "Report suspicious messages to your IT security team or Microsoft Defender Report Phishing.": "संदिग्ध संदेशों की सूचना अपनी IT सुरक्षा टीम या Microsoft Defender को दें।",
        "Do not scan or open unknown QR destinations in your browser; inspect the decoded URL first.": "अज्ञात QR कोड के लिंक को सीधे ब्राउज़र में न खोलें; पहले डिकोड किए गए URL की जांच करें।",
        "Never enter your UPI PIN or share an OTP to receive money or a refund.": "पैसे या रिफंड प्राप्त करने के लिए कभी भी UPI PIN दर्ज न करें या OTP साझा न करें।",
        "Hang up immediately and call the official bank, police, or agency number independently.": "कॉल तुरंत काट दें और आधिकारिक बैंक, पुलिस या एजेंसी के नंबर पर स्वयं कॉल करके पुष्टि करें।",
        "Never pay registration, training, security-deposit, or lottery-release fees upfront.": "किसी भी नौकरी, प्रशिक्षण, सुरक्षा जमा या लॉटरी के लिए अग्रिम शुल्क कभी न दें।",
        "Verify email sender headers (SPF, DKIM, DMARC) in your mail client before trusting urgent requests.": "तत्काल अनुरोधों पर भरोसा करने से पहले मेल हेडर (SPF, DKIM, DMARC) की जांच करें।",
        "Report suspected cyber fraud on cybercrime.gov.in or helpline 1930 (India) or your local IT team.": "संदिग्ध साइबर धोखाधड़ी की रिपोर्ट cybercrime.gov.in, हेल्पलाइन 1930 या अपनी IT टीम को करें।",
    },
    "te": {
        "Do not click any links, download attachments, or reply to this message.": "ఏ లింక్‌పైనా క్లిక్ చేయవద్దు, ఫైళ్లను డౌన్‌లోడ్ చేయవద్దు మరియు ఈ సందేశానికి ప్రత్యుత్తరం ఇవ్వవద్దు.",
        "Treat this content with caution until verified through an independent official channel.": "అధికారిక మార్గం ద్వారా ధృవీకరించే వరకు ఈ సందేశాన్ని జాగ్రత్తగా పరిశీలించండి.",
        "Few or no risk indicators were found, but always stay alert for unexpected requests.": "ప్రమాద సంకేతాలు కనిపించలేదు, కానీ ఊహించని అభ్యర్థనల పట్ల ఎల్లప్పుడూ అప్రమత్తంగా ఉండండి.",
        "Never share OTPs, passwords, PINs, or MFA approval prompts with anyone.": "మీ OTP, పాస్‌వర్డ్, PIN లేదా MFA అనుమతులను ఎవరితోనూ పంచుకోవద్దు.",
        "Verify the sender independently using an official directory, phone number, or Microsoft Teams.": "అధికారిక వెబ్‌సైట్, ఫోన్ నంబర్ లేదా Microsoft Teams ద్వారా పంపినవారిని స్వతంత్రంగా ధృవీకరించండి.",
        "Avoid blindly opening shortened URLs from unsolicited messages.": "అపరిచిత సందేశాలలోని షార్ట్ URL లింక్‌లను నేరుగా తెరవకండి.",
        "Navigate directly by typing the official website address in your browser.": "బ్రౌజర్‌లో అధికారిక వెబ్‌సైట్ చిరునామాను స్వయంగా టైప్ చేసి తెరవండి.",
        "Confirm any invoice, wire transfer, gift card, or delivery fee request out-of-band before paying.": "చెల్లింపు చేసే ముందు ఇన్‌వాయిస్, బ్యాంక్ బదిలీ, గిఫ్ట్ కార్డ్ లేదా డెలివరీ ఫీజును వేరే అధికారిక మార్గంలో నిర్ధారించండి.",
        "Report suspicious messages to your IT security team or Microsoft Defender Report Phishing.": "అనుమానాస్పద సందేశాలను మీ IT భద్రతా బృందానికి లేదా Microsoft Defender కు నివేదించండి.",
        "Do not scan or open unknown QR destinations in your browser; inspect the decoded URL first.": "తెలియని QR కోడ్ లింక్‌లను బ్రౌజర్‌లో నేరుగా తెరవవద్దు; ముందుగా డీకోడ్ చేసిన URL ను తనిఖీ చేయండి.",
        "Never enter your UPI PIN or share an OTP to receive money or a refund.": "డబ్బు లేదా రీఫండ్ పొందడానికి ఎప్పుడూ UPI PIN నమోదు చేయవద్దు లేదా OTP పంచుకోవద్దు.",
        "Hang up immediately and call the official bank, police, or agency number independently.": "వెంటనే కాల్ కట్ చేసి, బ్యాంక్ లేదా పోలీసుల అధికారిక నంబర్‌కు స్వయంగా కాల్ చేసి నిర్ధారించండి.",
        "Never pay registration, training, security-deposit, or lottery-release fees upfront.": "ఉద్యోగం, శిక్షణ, సెక్యూరిటీ డిపాజిట్ లేదా లాటరీ కోసం ముందుగా డబ్బు చెల్లించవద్దు.",
        "Verify email sender headers (SPF, DKIM, DMARC) in your mail client before trusting urgent requests.": "అత్యవసర అభ్యర్థనలను నమ్మే ముందు ఇమెయిల్ హెడర్‌లను (SPF, DKIM, DMARC) తనిఖీ చేయండి.",
        "Report suspected cyber fraud on cybercrime.gov.in or helpline 1930 (India) or your local IT team.": "సైబర్ మోసాన్ని cybercrime.gov.in, హెల్ప్‌లైన్ 1930 లేదా మీ IT బృందానికి నివేదించండి.",
    },
}

SUMMARY_TEMPLATES = {
    "en": "{channel} classified as {risk_level}; prediction: {prediction} ({count} indicator(s)).",
    "hi": "{channel} को {risk_level} श्रेणी में रखा गया; अनुमान: {prediction} ({count} संकेत मिले)।",
    "te": "{channel} ను {risk_level} గా వర్గీకరించబడింది; అంచనా: {prediction} ({count} సంకేతాలు గుర్తించబడ్డాయి).",
}

DISCLAIMER_TRANSLATIONS = {
    "en": "Scores (0-100) reflect combined ML, heuristic, and URL threat signals. Model confidence is the classifier probability for its predicted label, not a security guarantee.",
    "hi": "स्कोर (0-100) ML, नियम और URL जांच संकेतों को दर्शाता है। मॉडल कॉन्फिडेंस केवल वर्गीकरण संभावना है, पूर्ण सुरक्षा की गारंटी नहीं।",
    "te": "స్కోర్ (0-100) ML, నియమాలు మరియు URL సంకేతాల కలయికను చూపుతుంది. మోడల్ కాన్ఫిడెన్స్ అనేది వర్గీకరణ సంభావ్యత మాత్రమే, పూర్తి భద్రతా హామీ కాదు.",
}

ERROR_TRANSLATIONS = {
    "en": {
        "Validation Error": "Validation Error",
        "Payload Too Large": "Payload Too Large",
        "Rate Limit Exceeded": "Rate Limit Exceeded",
        "Internal Server Error": "Internal Server Error",
    },
    "hi": {
        "Validation Error": "इनपुट सत्यापन त्रुटि",
        "Payload Too Large": "अनुरोध का आकार सीमा से अधिक है",
        "Rate Limit Exceeded": "अनुरोध सीमा पार हो गई है, कृपया थोड़ी देर बाद प्रयास करें",
        "Internal Server Error": "आंतरिक सर्वर त्रुटि",
    },
    "te": {
        "Validation Error": "ఇన్‌పుట్ ధృవీకరణ లోపం",
        "Payload Too Large": "డేటా పరిమాణం పరిమితిని మించింది",
        "Rate Limit Exceeded": "అభ్యర్థనల పరిమితి మించిపోయింది, కొద్దిసేపటి తర్వాత ప్రయత్నించండి",
        "Internal Server Error": "అంతర్గత సర్వర్ లోపం",
    },
}


def translate_risk_level(risk_level: str, lang: str) -> str:
    return RISK_LEVEL_TRANSLATIONS.get(lang, RISK_LEVEL_TRANSLATIONS["en"]).get(risk_level, risk_level)


def translate_prediction(prediction: str, lang: str) -> str:
    return PREDICTION_TRANSLATIONS.get(lang, PREDICTION_TRANSLATIONS["en"]).get(prediction, prediction)


def translate_category(category: str, lang: str) -> str:
    if lang == "en":
        return category
    return CATEGORY_TRANSLATIONS.get(lang, {}).get(category, category)


def translate_recommendation(rec: str, lang: str) -> str:
    if lang == "en":
        return rec
    return RECOMMENDATION_TRANSLATIONS.get(lang, {}).get(rec, rec)


def build_localized_summary(channel: str, risk_level: str, prediction: str, count: int, lang: str) -> str:
    template = SUMMARY_TEMPLATES.get(lang, SUMMARY_TEMPLATES["en"])
    return template.format(
        channel=channel.upper(),
        risk_level=translate_risk_level(risk_level, lang),
        prediction=translate_prediction(prediction, lang),
        count=count,
    )


def translate_disclaimer(lang: str) -> str:
    return DISCLAIMER_TRANSLATIONS.get(lang, DISCLAIMER_TRANSLATIONS["en"])


def translate_error_title(title: str, lang: str) -> str:
    return ERROR_TRANSLATIONS.get(lang, ERROR_TRANSLATIONS["en"]).get(title, title)


QR_WARNING_TRANSLATIONS = {
    "en": "Do NOT open this QR destination automatically. Inspect the defanged domain above first.",
    "hi": "इस QR गंतव्य को स्वतः न खोलें। पहले ऊपर दिखाए गए सुरक्षित डोमेन की जांच करें।",
    "te": "ఈ QR గమ్యస్థానాన్ని స్వయంగా తెరవకండి. ముందుగా పైన ఉన్న సురక్షిత డొమైన్‌ను పరిశీలించండి.",
}


def translate_qr_warning(lang: str) -> str:
    return QR_WARNING_TRANSLATIONS.get(lang, QR_WARNING_TRANSLATIONS["en"])


SEVERITY_TIER_TRANSLATIONS = {
    "en": {
        "Safe": "Safe",
        "Unverified": "Unverified (No Patterns Found)",
        "Suspicious": "Suspicious",
        "High Risk": "High Risk",
        "Critical Risk": "Critical Risk",
    },
    "hi": {
        "Safe": "सुरक्षित",
        "Unverified": "असत्यापित (कोई संदिग्ध पैटर्न नहीं)",
        "Suspicious": "संदिग्ध",
        "High Risk": "उच्च जोखिम",
        "Critical Risk": "अत्यंत गंभीर जोखिम",
    },
    "te": {
        "Safe": "సురక్షితం",
        "Unverified": "ధృవీకరించబడనిది (సంకేతాలు లేవు)",
        "Suspicious": "అనుమానాస్పదం",
        "High Risk": "అధిక ప్రమాదం",
        "Critical Risk": "తీవ్రమైన ప్రమాదం",
    },
}


def translate_severity_tier(tier: str, lang: str) -> str:
    return SEVERITY_TIER_TRANSLATIONS.get(lang, SEVERITY_TIER_TRANSLATIONS["en"]).get(tier, tier)
