from datetime import date

from app.services.scam_recovery_service import classify_scam


CATEGORIES = {
    "financial_fraud": (
        "Financial Fraud",
        "ಹಣಕಾಸು ವಂಚನೆ",
        "वित्तीय धोखाधड़ी"
    ),
    "job_scam": (
        "Online Job Fraud",
        "ಆನ್‌ಲೈನ್ ಉದ್ಯೋಗ ವಂಚನೆ",
        "ऑनलाइन नौकरी धोखाधड़ी"
    ),
    "investment_fraud": (
        "Investment Fraud",
        "ಹೂಡಿಕೆ ವಂಚನೆ",
        "निवेश धोखाधड़ी"
    ),
    "malware": (
        "Malware Incident",
        "ಹಾನಿಕಾರಕ ಸಾಫ್ಟ್‌ವೇರ್ ಘಟನೆ",
        "हानिकारक सॉफ्टवेयर की घटना"
    ),
    "identity_theft": (
        "Identity Theft",
        "ಗುರುತು ಕಳವು",
        "पहचान की चोरी"
    ),
    "digital_arrest": (
        "Digital Arrest Scam",
        "ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್ ವಂಚನೆ",
        "डिजिटल अरेस्ट धोखाधड़ी"
    ),
    "shopping_fraud": (
        "Online Shopping Fraud",
        "ಆನ್‌ಲೈನ್ ಖರೀದಿ ವಂಚನೆ",
        "ऑनलाइन खरीदारी धोखाधड़ी"
    ),
    "phishing": (
        "Phishing Incident",
        "ಫಿಶಿಂಗ್ ಘಟನೆ",
        "फिशिंग की घटना"
    ),
    "unknown": (
        "Cybercrime",
        "ಸೈಬರ್ ಅಪರಾಧ",
        "साइबर अपराध"
    )
}


TEMPLATES = {
    "en": {
        "to": "To",
        "recipient": "Concerned Cybercrime Authority",
        "subject": "Subject",
        "subject_prefix": "Complaint Regarding Suspected",
        "greeting": "Respected Sir/Madam,",
        "intro": (
            "I wish to report a suspected cybercrime "
            "incident and request appropriate assistance."
        ),
        "date": "Complaint date",
        "name": "Complainant",
        "incident_date": "Incident date",
        "category": "Suspected incident type",
        "amount": "Reported financial loss (INR)",
        "transaction": "Transaction reference",
        "contact": "Suspected contact",
        "description": "Incident Description",
        "request": (
            "I request that the incident be investigated "
            "and appropriate action be taken."
        ),
        "evidence": (
            "I am prepared to provide available "
            "supporting evidence through an authorized "
            "reporting channel."
        ),
        "acknowledge": (
            "Kindly acknowledge this complaint "
            "and advise me regarding the next steps."
        ),
        "thanks": "Thank you.",
        "closing": "Yours faithfully,",
        "name_placeholder": "[Your Name]",
        "date_placeholder": "[Incident Date]",
        "warning": (
            "Review all details before sending. "
            "Never include passwords, OTPs, PINs or CVV."
        )
    },

    "kn": {
        "to": "ಗೆ",
        "recipient": "ಸಂಬಂಧಪಟ್ಟ ಸೈಬರ್ ಅಪರಾಧ ಪ್ರಾಧಿಕಾರ",
        "subject": "ವಿಷಯ",
        "subject_prefix": "ಶಂಕಿತ ಘಟನೆಯ ಕುರಿತು ದೂರು",
        "greeting": "ಮಾನ್ಯರೇ,",
        "intro": (
            "ನಾನು ಶಂಕಿತ ಸೈಬರ್ ಅಪರಾಧದ ಘಟನೆಯನ್ನು "
            "ವರದಿ ಮಾಡಲು ಮತ್ತು ಸೂಕ್ತ ಸಹಾಯ ಪಡೆಯಲು "
            "ಈ ದೂರನ್ನು ಸಲ್ಲಿಸುತ್ತಿದ್ದೇನೆ."
        ),
        "date": "ದೂರಿನ ದಿನಾಂಕ",
        "name": "ದೂರುದಾರರ ಹೆಸರು",
        "incident_date": "ಘಟನೆಯ ದಿನಾಂಕ",
        "category": "ಶಂಕಿತ ಘಟನೆಯ ವಿಧ",
        "amount": "ವರದಿ ಮಾಡಿದ ಹಣಕಾಸು ನಷ್ಟ (ರೂ.)",
        "transaction": "ವಹಿವಾಟಿನ ಉಲ್ಲೇಖ ಸಂಖ್ಯೆ",
        "contact": "ಶಂಕಿತ ಸಂಪರ್ಕ ವಿವರ",
        "description": "ಘಟನೆಯ ವಿವರಣೆ",
        "request": (
            "ದಯವಿಟ್ಟು ಈ ಘಟನೆಯ ಕುರಿತು ತನಿಖೆ ನಡೆಸಿ "
            "ಸೂಕ್ತ ಕ್ರಮ ಕೈಗೊಳ್ಳಬೇಕಾಗಿ ವಿನಂತಿಸುತ್ತೇನೆ."
        ),
        "evidence": (
            "ಲಭ್ಯವಿರುವ ಪೂರಕ ಸಾಕ್ಷ್ಯಗಳನ್ನು ಅಧಿಕೃತ "
            "ಮಾರ್ಗದ ಮೂಲಕ ಒದಗಿಸಲು ಸಿದ್ಧನಿದ್ದೇನೆ."
        ),
        "acknowledge": (
            "ದಯವಿಟ್ಟು ಈ ದೂರಿನ ಸ್ವೀಕೃತಿಯನ್ನು ದೃಢಪಡಿಸಿ "
            "ಮುಂದಿನ ಕ್ರಮಗಳ ಕುರಿತು ಮಾರ್ಗದರ್ಶನ ನೀಡಿ."
        ),
        "thanks": "ಧನ್ಯವಾದಗಳು.",
        "closing": "ಇಂತಿ ನಿಮ್ಮ ವಿಶ್ವಾಸಿ,",
        "name_placeholder": "[ನಿಮ್ಮ ಹೆಸರು]",
        "date_placeholder": "[ಘಟನೆಯ ದಿನಾಂಕ]",
        "warning": (
            "ಕಳುಹಿಸುವ ಮೊದಲು ಎಲ್ಲಾ ವಿವರಗಳನ್ನು ಪರಿಶೀಲಿಸಿ. "
            "ಪಾಸ್‌ವರ್ಡ್, OTP, PIN ಅಥವಾ CVV ಸೇರಿಸಬೇಡಿ."
        )
    },

    "hi": {
        "to": "सेवा में",
        "recipient": "संबंधित साइबर अपराध प्राधिकरण",
        "subject": "विषय",
        "subject_prefix": "संदिग्ध घटना के संबंध में शिकायत",
        "greeting": "माननीय महोदय/महोदया,",
        "intro": (
            "मैं एक संदिग्ध साइबर अपराध की घटना "
            "की रिपोर्ट करना चाहता/चाहती हूं और "
            "उचित सहायता का अनुरोध करता/करती हूं।"
        ),
        "date": "शिकायत की तारीख",
        "name": "शिकायतकर्ता का नाम",
        "incident_date": "घटना की तारीख",
        "category": "संदिग्ध घटना का प्रकार",
        "amount": "रिपोर्ट की गई वित्तीय हानि (रु.)",
        "transaction": "लेनदेन संदर्भ संख्या",
        "contact": "संदिग्ध संपर्क विवरण",
        "description": "घटना का विवरण",
        "request": (
            "कृपया इस घटना की जांच करें "
            "और उचित कार्रवाई करें।"
        ),
        "evidence": (
            "मैं उपलब्ध सहायक साक्ष्य अधिकृत "
            "रिपोर्टिंग माध्यम से प्रदान करने के "
            "लिए तैयार हूं।"
        ),
        "acknowledge": (
            "कृपया शिकायत की प्राप्ति की पुष्टि "
            "करें और अगले कदमों के बारे में बताएं।"
        ),
        "thanks": "धन्यवाद।",
        "closing": "भवदीय,",
        "name_placeholder": "[आपका नाम]",
        "date_placeholder": "[घटना की तारीख]",
        "warning": (
            "भेजने से पहले सभी विवरण जांचें। "
            "पासवर्ड, OTP, PIN या CVV शामिल न करें।"
        )
    }
}


def generate_complaint(
    description: str,
    name: str = "",
    incident_date: str = "",
    amount: str = "",
    transaction_id: str = "",
    suspect_contact: str = "",
    recipient: str = "Concerned Cybercrime Authority",
    language: str = "en"
):
    description = description.strip()

    if not description:
        raise ValueError("Incident description is required.")

    if language not in TEMPLATES:
        language = "en"

    t = TEMPLATES[language]

    index = {"en": 0, "kn": 1, "hi": 2}[language]

    scam_type = classify_scam(description)

    category = CATEGORIES.get(
        scam_type,
        CATEGORIES["unknown"]
    )[index]

    subject = (
        t["subject_prefix"] + ": " + category
    )

    if recipient == "Concerned Cybercrime Authority":
        recipient = t["recipient"]

    details = [
        f'{t["date"]}: {date.today().isoformat()}',
        f'{t["name"]}: {name or t["name_placeholder"]}',
        f'{t["incident_date"]}: '
        f'{incident_date or t["date_placeholder"]}',
        f'{t["category"]}: {category}'
    ]

    if amount:
        details.append(
            f'{t["amount"]}: {amount}'
        )

    if transaction_id:
        details.append(
            f'{t["transaction"]}: {transaction_id}'
        )

    if suspect_contact:
        details.append(
            f'{t["contact"]}: {suspect_contact}'
        )

    complaint = "\n".join([
        f'{t["to"]}: {recipient}',
        "",
        f'{t["subject"]}: {subject}',
        "",
        t["greeting"],
        "",
        t["intro"],
        "",
        *details,
        "",
        t["description"] + ":",
        description,
        "",
        t["request"],
        "",
        t["evidence"],
        "",
        t["acknowledge"],
        "",
        t["thanks"],
        "",
        t["closing"],
        name or t["name_placeholder"]
    ])

    return {
        "scam_type": scam_type,
        "subject": subject,
        "complaint": complaint,
        "language": language,
        "status": "draft",
        "submitted": False,
        "requires_user_review": True,
        "warning": t["warning"]
    }
