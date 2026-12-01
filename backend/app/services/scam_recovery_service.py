
import re


REPORTING_PORTALS = {
    "cybercrime": {
        "name": "National Cyber Crime Reporting Portal",
        "url": "https://cybercrime.gov.in/"
    },
    "telecom": {
        "name": "Sanchar Saathi - Chakshu",
        "url": "https://sancharsaathi.gov.in/"
    },
    "investment": {
        "name": "SEBI SCORES",
        "url": "https://scores.sebi.gov.in/"
    },
    "consumer": {
        "name": "National Consumer Helpline",
        "url": "https://consumerhelpline.gov.in/"
    }
}


SCAM_RULES = {
    "financial_fraud": [
        "upi", "bank", "otp", "kyc", "payment",
        "credit card", "debit card", "transaction"
    ],
    "job_scam": [
        "job", "work from home", "part time",
        "registration fee", "recruitment", "salary"
    ],
    "investment_fraud": [
        "investment", "trading", "crypto",
        "bitcoin", "guaranteed returns", "stock market"
    ],
    "malware": [
        "malware", "virus", "apk", "ransomware",
        "anydesk", "teamviewer", "infected", "spyware"
    ],
    "identity_theft": [
        "identity theft", "aadhaar", "pan card",
        "impersonation", "fake profile"
    ],
    "digital_arrest": [
        "digital arrest", "arrest warrant",
        "police custody", "customs officer",
        "money laundering"
    ],
    "shopping_fraud": [
        "shopping", "parcel", "delivery",
        "fake seller", "online order", "fake website"
    ],
    "phishing": [
        "phishing", "suspicious link",
        "password", "fake login", "account blocked"
    ]
}


RECOVERY_ACTIONS = {
    "financial_fraud": [
        "If money was lost, immediately contact your bank "
        "and call the cybercrime helpline 1930.",
        "Report the incident at cybercrime.gov.in.",
        "Secure affected banking accounts and payment apps.",
        "Preserve transaction IDs and payment receipts.",
        "Never share OTPs, PINs or banking passwords."
    ],
    "job_scam": [
        "Stop communication with the suspected recruiter.",
        "Do not pay additional registration or training fees.",
        "Preserve job advertisements and chat records.",
        "Verify the employer through its official website.",
        "Report the incident through the cybercrime portal."
    ],
    "investment_fraud": [
        "Stop transferring money to the platform.",
        "Do not pay fees to unlock withdrawals.",
        "Preserve investment and transaction records.",
        "Verify whether the intermediary is SEBI registered.",
        "Report suspected fraud through the cybercrime portal."
    ],
    "malware": [
        "Disconnect the affected device from the internet.",
        "Do not open additional suspicious files.",
        "Run a trusted security scan.",
        "Change important passwords from a clean device.",
        "Seek professional assistance if files are encrypted."
    ],
    "identity_theft": [
        "Secure affected accounts immediately.",
        "Change compromised passwords.",
        "Enable multi-factor authentication.",
        "Contact the affected identity or account provider.",
        "Preserve evidence and report the incident."
    ],
    "digital_arrest": [
        "End communication with the suspected impersonator.",
        "Do not transfer money or share confidential details.",
        "Independently verify claims through official police channels.",
        "Preserve call records and messages.",
        "Report the incident through the cybercrime portal."
    ],
    "shopping_fraud": [
        "Stop further payments.",
        "Contact your payment provider if money was lost.",
        "Preserve order details and seller communications.",
        "Report the fraudulent seller.",
        "Use official consumer grievance channels where applicable."
    ],
    "phishing": [
        "Do not open the suspicious link.",
        "If credentials were entered, change them using the official site.",
        "Enable multi-factor authentication.",
        "Review account activity for unauthorized access.",
        "Preserve and report the suspicious message."
    ],
    "unknown": [
        "Stop interacting with the suspected scammer.",
        "Do not share confidential information.",
        "Preserve screenshots and relevant evidence.",
        "Provide more incident details for specific guidance."
    ]
}



STRONG_INDICATORS = {
    "financial_fraud": [
        "share your otp", "verify your kyc",
        "unauthorized transaction",
        "money deducted", "upi scam",
        "bank account blocked",
        "payment fraud", "bank fraud",
        "ಹಣ ಕಳೆದುಕೊಂಡೆ", "ಬ್ಯಾಂಕ್ ವಂಚನೆ",
        "पैसे कट गए", "बैंक धोखाधड़ी"
    ],
    "job_scam": [
        "registration fee", "fake job",
        "job offer scam", "training fee",
        "pay for interview", "task scam",
        "ಉದ್ಯೋಗ ವಂಚನೆ", "नौकरी के नाम पर"
    ],
    "investment_fraud": [
        "guaranteed returns", "double your money",
        "withdrawal fee", "fake trading",
        "investment scam", "crypto scam",
        "ಹೂಡಿಕೆ ವಂಚನೆ", "निवेश धोखाधड़ी"
    ],
    "malware": [
        "installed apk", "malicious apk",
        "remote access", "files encrypted",
        "ransomware", "anydesk",
        "teamviewer", "spyware"
    ],
    "digital_arrest": [
        "digital arrest", "fake police",
        "arrest warrant", "police custody",
        "money laundering case",
        "ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್", "डिजिटल अरेस्ट"
    ],
    "identity_theft": [
        "identity theft", "fake profile",
        "stolen identity", "aadhaar misuse",
        "account impersonation"
    ],
    "shopping_fraud": [
        "fake seller", "fake shopping",
        "order never arrived",
        "delivery scam", "parcel scam",
        "refund scam"
    ],
    "phishing": [
        "phishing", "fake login",
        "suspicious link", "verify account",
        "click this link", "reset your password",
        "account suspension"
    ]
}


def classify_scam(message: str):
    message = message.casefold()

    scores = {}

    for category, keywords in SCAM_RULES.items():
        score = sum(
            1 for keyword in keywords
            if re.search(
                r"\b" + re.escape(keyword) + r"\b",
                message
            )
        )

        score += sum(
            4 for phrase in
            STRONG_INDICATORS.get(category, [])
            if phrase.casefold() in message
        )

        scores[category] = score

    category = max(scores, key=scores.get)

    if scores[category] < 2:
        return "unknown"

    return category


def get_recovery_guidance(message: str):

    category = classify_scam(message)

    portals = [REPORTING_PORTALS["cybercrime"]]

    if category == "investment_fraud":
        portals.append(REPORTING_PORTALS["investment"])

    elif category == "shopping_fraud":
        portals.append(REPORTING_PORTALS["consumer"])

    elif category == "phishing":
        portals.append(REPORTING_PORTALS["telecom"])

    return {
        "scam_type": category,
        "classification_method": "keyword_rules",
        "recovery_actions": RECOVERY_ACTIONS[category],
        "reporting_portals": portals,
        "financial_fraud_helpline": "1930",
        "disclaimer": (
            "CyberTrace is independent and is not affiliated with government authorities. Classification is preliminary. "
            "CyberTrace provides guidance and cannot "
            "guarantee financial recovery or submit "
            "complaints automatically."
        )
    }

# CYBERTRACE FINAL REFINEMENT V3

STRONG_INDICATORS["financial_fraud"].extend([
    "upi ವಂಚನೆ",
    "upi धोखाधड़ी",
    "ಹಣ ಕಳೆದುಕೊಂಡೆ",
    "पैसे कट गए",
    "पैसे चोरी",
    "unauthorised transaction",
    "unauthorized payment",
])

STRONG_INDICATORS["job_scam"].extend([
    "ಅನುಮಾನಾಸ್ಪದ ಉದ್ಯೋಗ",
    "ಉದ್ಯೋಗದ ಕೊಡುಗೆ",
    "संदिग्ध नौकरी",
    "suspicious job offer",
    "fake recruitment",
])

STRONG_INDICATORS["malware"].extend([
    "ಅನುಮಾನಾಸ್ಪದ ಅಪ್ಲಿಕೇಶನ್",
    "ಸಂದೇಹಾಸ್ಪದ ಆಪ್",
    "संदिग्ध ऐप",
    "installed a suspicious application",
    "installed a suspicious app",
])

STRONG_INDICATORS["phishing"].extend([
    "ಫಿಶಿಂಗ್ ಸಂದೇಶ",
    "ನಕಲಿ ಲಿಂಕ್",
    "फिशिंग संदेश",
    "फर्जी लिंक",
])

STRONG_INDICATORS["digital_arrest"].extend([
    "ಬಂಧನದ ಬೆದರಿಕೆ",
    "गिरफ्तारी की धमकी",
])

STRONG_INDICATORS["investment_fraud"].extend([
    "ಖಚಿತ ಲಾಭ",
    "ಹಣ ದ್ವಿಗುಣ",
    "गारंटीड रिटर्न",
    "पैसे दोगुने",
])

STRONG_INDICATORS["identity_theft"].extend([
    "ಗುರುತಿನ ಕಳವು",
    "पहचान की चोरी",
])

STRONG_INDICATORS["shopping_fraud"].extend([
    "ನಕಲಿ ಮಾರಾಟಗಾರ",
    "ನಕಲಿ ಆರ್ಡರ್",
    "फर्जी विक्रेता",
    "ऑनलाइन खरीदारी धोखाधड़ी",
])

# Remove repeated phrases so they cannot inflate scores.
for category in STRONG_INDICATORS:
    STRONG_INDICATORS[category] = list(
        dict.fromkeys(STRONG_INDICATORS[category])
    )
