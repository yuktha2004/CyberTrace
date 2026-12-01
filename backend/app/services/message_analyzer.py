import re
from email.utils import parseaddr

from app.services.url_analyzer import analyze_url


# ============================================================
# CYBERTRACE - SHARED MESSAGE SCAM ANALYSIS ENGINE
# ============================================================
#
# Supported channels:
#   - Email
#   - SMS
#   - WhatsApp
#
# This engine performs static, explainable heuristic analysis.
# It does not visit URLs, access private accounts, download
# attachments, or verify the identity of message senders.
#
# URLhaus intelligence enrichment is handled at the API layer.
# ============================================================


SUPPORTED_CHANNELS = {
    "email",
    "sms",
    "whatsapp",
}

MAX_MESSAGE_LENGTH = 50000
MAX_EXTRACTED_URLS = 30
MAX_SUBJECT_LENGTH = 200
MAX_SENDER_LENGTH = 100


# ============================================================
# MESSAGE DETECTION RULES
# ============================================================


MESSAGE_RULES = (
    {
        "category": "urgency",
        "label": "Urgency or pressure",
        "weight": 15,
        "patterns": (
            r"\bact\s+now\b",
            r"\bimmediate(?:ly)?\b",
            r"\burgent(?:ly)?\b",
            r"\bfinal\s+warning\b",
            r"\blast\s+chance\b",
            r"\bwithin\s+\d+\s+(?:minutes?|hours?)\b",
            r"\baction\s+required\b",
            r"\blimited\s+time\b",
            r"\brespond\s+now\b",
        ),
    },
    {
        "category": "account_threat",
        "label": "Account suspension or threatening language",
        "weight": 20,
        "patterns": (
            r"\baccount\s+(?:has\s+been\s+|will\s+be\s+)?"
            r"(?:blocked|suspended|disabled|locked|closed)\b",
            r"\baccount\s+suspension\b",
            r"\blegal\s+action\b",
            r"\barrest\s+warrant\b",
            r"\bdigital\s+arrest\b",
            r"\bservice\s+will\s+be\s+disconnected\b",
            r"\baccount\s+will\s+expire\b",
        ),
    },
    {
        "category": "credential_request",
        "label": "Request for sensitive credentials",
        "weight": 30,
        "patterns": (
            r"\b(?:share|send|provide|enter|submit|confirm|"
            r"tell|forward|reply\s+with)\s+"
            r"(?:us\s+)?(?:your\s+|the\s+)?"
            r"(?:otp|password|pin|cvv|verification\s+code|"
            r"security\s+code|upi\s+pin|login\s+credentials)\b",
            r"\bverify\s+your\s+password\b",
            r"\bconfirm\s+your\s+bank\s+details\b",
            r"\bprovide\s+your\s+card\s+details\b",
            r"\bshare\s+your\s+screen\b",
            r"\bprovide\s+your\s+aadhaar\s+number\b",
        ),
    },
    {
        "category": "banking_kyc",
        "label": "Banking or KYC-related request",
        "weight": 15,
        "patterns": (
            r"\bkyc\s+(?:update|verification|expired|pending)\b",
            r"\bupdate\s+(?:your\s+)?kyc\b",
            r"\bcomplete\s+(?:your\s+)?kyc\b",
            r"\bverify\s+(?:your\s+)?bank\s+account\b",
            r"\bpan\s+card\s+update\b",
            r"\baadhaar\s+verification\b",
            r"\breactivate\s+(?:your\s+)?account\b",
            r"\bnet\s+banking\s+verification\b",
        ),
    },
    {
        "category": "reward_scam",
        "label": "Unexpected prize, lottery or reward",
        "weight": 25,
        "patterns": (
            r"\byou\s+have\s+won\b",
            r"\byou\s+won\b",
            r"\blottery\s+winner\b",
            r"\bclaim\s+(?:your\s+)?(?:prize|reward|cashback)\b",
            r"\bcongratulations.{0,50}\b(?:winner|won|prize)\b",
            r"\bfree\s+(?:iphone|gift\s+card|cash|money)\b",
            r"\blucky\s+winner\b",
            r"\bselected\s+for\s+a\s+reward\b",
        ),
    },
    {
        "category": "job_scam",
        "label": "Potential fake job or recruitment offer",
        "weight": 20,
        "patterns": (
            r"\bearn\s+.{0,30}\b(?:daily|per\s+day)\b",
            r"\bjob\s+without\s+interview\b",
            r"\bregistration\s+fee\b",
            r"\bpay\s+.{0,30}\b(?:job|interview|training)\b",
            r"\bguaranteed\s+job\b",
            r"\bpaid\s+review\s+task\b",
            r"\bearn\s+money\s+by\s+liking\b",
            r"\bpart[\s-]?time\s+task\s+job\b",
        ),
    },
    {
        "category": "investment_scam",
        "label": "Unrealistic investment or profit claims",
        "weight": 25,
        "patterns": (
            r"\bguaranteed\s+(?:profit|returns?|income)\b",
            r"\bdouble\s+your\s+money\b",
            r"\brisk[\s-]?free\s+investment\b",
            r"\binstant\s+profit\b",
            r"\bcrypto\s+giveaway\b",
            r"\b(?:100|200|300|500|1000)\s*%\s+"
            r"(?:profit|returns?)\b",
            r"\bno\s+risk\s+high\s+returns?\b",
            r"\bguaranteed\s+trading\s+signals?\b",
        ),
    },
    {
        "category": "payment_request",
        "label": "Suspicious payment or advance-fee request",
        "weight": 20,
        "patterns": (
            r"\bprocessing\s+fee\b",
            r"\badvance\s+payment\b",
            r"\brefundable\s+deposit\b",
            r"\bpay\s+to\s+claim\b",
            r"\bsend\s+money\s+immediately\b",
            r"\btransfer\s+money\s+now\b",
            r"\bscan\s+(?:this\s+|the\s+)?qr\s+code\s+"
            r"to\s+receive\b",
            r"\bpay\s+to\s+receive\b",
            r"\bupi\s+collect\s+request\b",
            r"\bpurchase\s+gift\s+cards?\b",
        ),
    },
    {
        "category": "delivery_scam",
        "label": "Delivery or parcel-related request",
        "weight": 15,
        "patterns": (
            r"\bdelivery\s+(?:failed|pending|suspended)\b",
            r"\bparcel\s+(?:held|blocked|returned)\b",
            r"\bupdate\s+(?:your\s+)?delivery\s+address\b",
            r"\bpay\s+(?:the\s+)?delivery\s+fee\b",
            r"\bcustoms\s+clearance\s+fee\b",
            r"\bpackage\s+could\s+not\s+be\s+delivered\b",
            r"\breschedule\s+(?:your\s+)?delivery\b",
        ),
    },
    {
        "category": "impersonation",
        "label": "Possible impersonation or authority claim",
        "weight": 10,
        "patterns": (
            r"\bthis\s+is\s+your\s+bank\b",
            r"\bfrom\s+the\s+fraud\s+department\b",
            r"\bpolice\s+department\b",
            r"\bcyber\s+crime\s+department\b",
            r"\bgovernment\s+official\b",
            r"\bofficial\s+support\s+team\b",
            r"\bthis\s+is\s+my\s+new\s+number\b",
            r"\bdo\s+not\s+tell\s+anyone\b",
            r"\bkeep\s+this\s+confidential\b",
        ),
    },
    {
        "category": "remote_access",
        "label": "Remote access or software installation request",
        "weight": 25,
        "patterns": (
            r"\binstall\s+(?:the\s+|this\s+)?apk\b",
            r"\bdownload\s+(?:the\s+|this\s+)?apk\b",
            r"\binstall\s+anydesk\b",
            r"\binstall\s+teamviewer\b",
            r"\binstall\s+quicksupport\b",
            r"\benable\s+remote\s+access\b",
            r"\bgrant\s+accessibility\s+permission\b",
            r"\bdisable\s+(?:your\s+)?antivirus\b",
        ),
    },
)


# ============================================================
# URL EXTRACTION
# ============================================================


URL_PATTERN = re.compile(
    r"""(?<![\w@])(?:https?://|www\.)[^\s<>"']+""",
    re.IGNORECASE,
)


ATTACHMENT_PATTERN = re.compile(
    r"\b[\w.-]+\."
    r"(?:exe|scr|bat|cmd|msi|apk|js|vbs|ps1|lnk|hta)"
    r"\b",
    re.IGNORECASE,
)


# ============================================================
# EMAIL SENDER ANALYSIS
# ============================================================


FREE_EMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "icloud.com",
}


BRAND_DOMAINS = {
    "paypal": ("paypal.com",),
    "google": ("google.com",),
    "microsoft": ("microsoft.com",),
    "apple": ("apple.com",),
    "amazon": ("amazon.com", "amazon.in"),
    "facebook": ("facebook.com",),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "netflix": ("netflix.com",),
    "sbi": ("sbi.co.in", "bank.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
}


EMAIL_PATTERN = re.compile(
    r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$"
)


def domain_matches(domain: str, allowed_domains: tuple) -> bool:
    """
    Compare a domain against configured domain references.
    """

    return any(
        domain == allowed
        or domain.endswith("." + allowed)
        for allowed in allowed_domains
    )


def analyze_email_sender(sender: str) -> dict:
    """
    Inspect a user-supplied sender address.

    This is not SPF, DKIM, DMARC, DNS, or sender
    identity verification.
    """

    result = {
        "sender": sender or None,
        "domain": None,
        "risk_score": 0,
        "indicators": [],
    }

    if not sender or not sender.strip():
        return result

    display_name, address = parseaddr(sender.strip())

    if not EMAIL_PATTERN.fullmatch(address):
        result["indicators"].append(
            "The supplied sender address could not be "
            "interpreted as a conventional email address."
        )

        result["risk_score"] = 10

        return result

    local_part, domain = address.rsplit("@", 1)

    domain = domain.lower().rstrip(".")

    result["domain"] = domain

    sender_identity = (
        display_name + " " + local_part + " " + domain
    ).lower()

    for brand, allowed_domains in BRAND_DOMAINS.items():

        brand_pattern = (
            r"(?<![a-z0-9])"
            + re.escape(brand)
            + r"(?![a-z0-9])"
        )

        if re.search(brand_pattern, sender_identity):

            if not domain_matches(domain, allowed_domains):

                result["indicators"].append(
                    f"The sender contains the brand-like "
                    f"term '{brand}', but its domain is "
                    "not in the configured domain references. "
                    "Verify the sender independently."
                )

                result["risk_score"] += 20

                break

    official_terms = (
        "official",
        "security",
        "bank",
        "support",
        "verification",
        "customer care",
        "helpdesk",
    )

    if domain in FREE_EMAIL_DOMAINS:

        if any(
            term in sender_identity
            for term in official_terms
        ):

            result["indicators"].append(
                "The sender uses a free email service "
                "while presenting an official or "
                "support-related identity. This warrants "
                "independent verification."
            )

            result["risk_score"] += 15

    try:
        ascii_domain = domain.encode("idna").decode("ascii")

        if "xn--" in ascii_domain:

            result["indicators"].append(
                "The sender domain contains an "
                "internationalized domain label. "
                "Check for lookalike characters."
            )

            result["risk_score"] += 15

    except (UnicodeError, ValueError):

        result["indicators"].append(
            "The sender domain could not be "
            "interpreted reliably."
        )

        result["risk_score"] += 10

    result["risk_score"] = min(
        result["risk_score"],
        40,
    )

    return result


# ============================================================
# SHARED HELPER FUNCTIONS
# ============================================================


def get_risk_category(score: int) -> str:
    """
    Use the same risk categories as the existing URL analyzer.
    """

    if score >= 60:
        return "high_suspicion"

    if score >= 30:
        return "moderate_suspicion"

    if score > 0:
        return "low_suspicion"

    return "no_obvious_indicators"


def extract_urls(text: str) -> list[str]:
    """
    Extract unique HTTP, HTTPS and www-prefixed URLs.

    No URL is visited or resolved.
    """

    urls = []
    seen = set()

    for match in URL_PATTERN.finditer(text):

        candidate = match.group(0).rstrip(".,;!?")

        # Remove unmatched closing brackets while
        # preserving balanced brackets inside URLs.
        for opening, closing in (
            ("(", ")"),
            ("[", "]"),
            ("{", "}"),
        ):
            while (
                candidate.endswith(closing)
                and candidate.count(closing)
                > candidate.count(opening)
            ):
                candidate = candidate[:-1]

        if not candidate:
            continue

        if candidate in seen:
            continue

        seen.add(candidate)
        urls.append(candidate)

    return urls


def normalize_message(text: str) -> str:
    """
    Normalize whitespace for message rule matching.

    Original message content is not modified.
    """

    return re.sub(
        r"\s+",
        " ",
        text,
    ).strip().lower()


def invalid_result(
    channel: str,
    explanation: str,
) -> dict:
    """
    Return a consistent result for invalid input.
    """

    return {
        "channel": channel,
        "risk_score": 0,
        "threat_category": "invalid_input",
        "summary": "The supplied message could not be analyzed.",
        "explanation": explanation,
        "indicators": [explanation],
        "detected_categories": [],
        "matched_rules": [],
        "message_risk_score": 0,
        "url_risk_score": 0,
        "sender_risk_score": 0,
        "url_count": 0,
        "analyzed_url_count": 0,
        "urls": [],
        "url_results": [],
        "sender_analysis": None,
        "attachment_references": [],
        "analysis_limited": False,
    }


# ============================================================
# MAIN MESSAGE ANALYSIS FUNCTION
# ============================================================


def analyze_message(
    content: str,
    channel: str = "email",
    sender: str = "",
    subject: str = "",
) -> dict:
    """
    Perform static scam detection for Email, SMS and WhatsApp.

    Risk scores are heuristic policy scores, not calibrated
    probabilities of fraud.

    A low score does not establish that a message is safe.
    """

    # --------------------------------------------------------
    # 1. Validate input
    # --------------------------------------------------------

    if not isinstance(channel, str):

        return invalid_result(
            "unknown",
            "The message channel must be text.",
        )

    channel = channel.strip().lower()

    if channel not in SUPPORTED_CHANNELS:

        return invalid_result(
            channel,
            "Supported channels are email, sms and whatsapp.",
        )

    if not isinstance(content, str):

        return invalid_result(
            channel,
            "Message content must be provided as text.",
        )

    if not content.strip():

        return invalid_result(
            channel,
            "Enter a message to begin analysis.",
        )

    if len(content) > MAX_MESSAGE_LENGTH:

        return invalid_result(
            channel,
            f"The message exceeds the maximum supported "
            f"length of {MAX_MESSAGE_LENGTH} characters.",
        )

    if sender is None:
        sender = ""

    if subject is None:
        subject = ""

    if not isinstance(sender, str):

        return invalid_result(
            channel,
            "Sender information must be text.",
        )

    if not isinstance(subject, str):

        return invalid_result(
            channel,
            "The subject must be text.",
        )

    if len(sender) > MAX_SENDER_LENGTH:

        return invalid_result(
            channel,
            f"Sender information exceeds "
            f"{MAX_SENDER_LENGTH} characters.",
        )

    if len(subject) > MAX_SUBJECT_LENGTH:

        return invalid_result(
            channel,
            f"The subject exceeds "
            f"{MAX_SUBJECT_LENGTH} characters.",
        )

    sender = sender.strip()
    subject = subject.strip()

    indicators = []
    detected_categories = []
    matched_rules = []

    message_score = 0
    url_score = 0
    sender_score = 0

    analysis_limited = False

    # Include the subject in message analysis.
    combined_text = (
        subject + "\n" + content
    ).strip()

    normalized_text = normalize_message(
        combined_text
    )

    # --------------------------------------------------------
    # 2. Detect suspicious message patterns
    # --------------------------------------------------------

    for rule in MESSAGE_RULES:

        matches = []

        for pattern in rule["patterns"]:

            match = re.search(
                pattern,
                normalized_text,
                re.IGNORECASE,
            )

            if match:

                matched_text = match.group(0)

                if matched_text not in matches:
                    matches.append(matched_text)

        if matches:

            message_score += rule["weight"]

            detected_categories.append(
                rule["category"]
            )

            matched_rules.append(
                {
                    "category": rule["category"],
                    "label": rule["label"],
                    "weight": rule["weight"],
                    "matched_terms": matches,
                }
            )

            indicators.append(
                f"{rule['label']} detected: "
                + ", ".join(
                    repr(term)
                    for term in matches
                )
                + "."
            )

    # --------------------------------------------------------
    # 3. Detect suspicious attachment references
    # --------------------------------------------------------

    attachment_references = list(
        dict.fromkeys(
            ATTACHMENT_PATTERN.findall(
                combined_text
            )
        )
    )

    if attachment_references:

        message_score += 20

        detected_categories.append(
            "suspicious_attachment"
        )

        indicators.append(
            "The message references potentially executable "
            "or script files: "
            + ", ".join(
                attachment_references[:10]
            )
            + ". Do not download or execute unverified files."
        )

    # --------------------------------------------------------
    # 4. Extract and analyze URLs
    # --------------------------------------------------------

    extracted_urls = extract_urls(
        combined_text
    )

    urls_to_analyze = extracted_urls[
        :MAX_EXTRACTED_URLS
    ]

    url_results = []

    if len(extracted_urls) > MAX_EXTRACTED_URLS:

        analysis_limited = True

        indicators.append(
            f"The message contains {len(extracted_urls)} "
            f"unique URL candidates. Only the first "
            f"{MAX_EXTRACTED_URLS} were analyzed."
        )

    for url in urls_to_analyze:

        result = analyze_url(url)

        current_score = int(
            result.get("risk_score", 0)
        )

        url_results.append(
            {
                "url": url,
                "risk_score": current_score,
                "threat_category": result.get(
                    "threat_category"
                ),
                "summary": result.get(
                    "summary"
                ),
                "explanation": result.get(
                    "explanation"
                ),
                "indicators": result.get(
                    "indicators",
                    [],
                ),
            }
        )

        if result.get("threat_category") in (
            "invalid_input",
            "invalid_url",
        ):

            analysis_limited = True

            indicators.append(
                "An extracted URL candidate could not "
                "be analyzed reliably."
            )

            continue

        url_score = max(
            url_score,
            current_score,
        )

    if extracted_urls:

        indicators.append(
            f"Detected {len(extracted_urls)} unique "
            "URL candidate(s) in the message."
        )

    if url_score > 0:

        detected_categories.append(
            "suspicious_url"
        )

        indicators.append(
            f"The highest embedded URL heuristic "
            f"risk score is {url_score}/100."
        )

    # --------------------------------------------------------
    # 5. Analyze the email sender
    # --------------------------------------------------------

    sender_analysis = None

    if channel == "email":

        sender_analysis = analyze_email_sender(
            sender
        )

        sender_score = sender_analysis[
            "risk_score"
        ]

        if sender_score > 0:

            detected_categories.append(
                "suspicious_sender"
            )

            indicators.extend(
                sender_analysis["indicators"]
            )

    # --------------------------------------------------------
    # 6. Combine risk scores
    # --------------------------------------------------------

    message_score = min(
        message_score,
        100,
    )

    combined_score = min(
        message_score
        + url_score
        + sender_score,
        100,
    )

    threat_category = get_risk_category(
        combined_score
    )

    # --------------------------------------------------------
    # 7. Generate an explainable summary
    # --------------------------------------------------------

    channel_label = {
        "email": "Email",
        "sms": "SMS",
        "whatsapp": "WhatsApp",
    }[channel]

    if combined_score >= 60:

        summary = (
            f"{channel_label} message contains multiple "
            "or strongly weighted suspicious indicators. "
            "Treat the message with caution and verify "
            "its claims independently."
        )

    elif combined_score >= 30:

        summary = (
            f"{channel_label} message contains suspicious "
            "indicators that warrant further investigation."
        )

    elif combined_score > 0:

        summary = (
            f"{channel_label} message contains some "
            "potentially suspicious characteristics."
        )

    else:

        summary = (
            f"No configured suspicious indicators were "
            f"detected in the {channel_label} message."
        )

    explanation_parts = list(indicators)

    explanation_parts.append(
        f"Message risk score: {message_score}/100. "
        f"Highest URL risk score: {url_score}/100. "
        f"Sender risk score: {sender_score}/100. "
        f"Combined heuristic score: {combined_score}/100."
    )

    if analysis_limited:

        explanation_parts.append(
            "Some extracted URL candidates were not "
            "fully analyzed. The assessment is incomplete."
        )

    explanation_parts.append(
        "This assessment uses static heuristic rules. "
        "The score is not a probability of fraud. "
        "Legitimate messages may trigger these rules, "
        "and malicious messages may evade them. "
        "No links were visited, attachments opened, "
        "or sender identities authenticated. "
        "A low score does not establish safety."
    )

    # --------------------------------------------------------
    # 8. Return structured analysis
    # --------------------------------------------------------

    return {
        "channel": channel,
        "risk_score": combined_score,
        "threat_category": threat_category,
        "summary": summary,
        "explanation": " ".join(explanation_parts),
        "indicators": indicators,
        "detected_categories": list(
            dict.fromkeys(detected_categories)
        ),
        "matched_rules": matched_rules,
        "message_risk_score": message_score,
        "url_risk_score": url_score,
        "sender_risk_score": sender_score,
        "url_count": len(extracted_urls),
        "analyzed_url_count": len(url_results),
        "urls": urls_to_analyze,
        "url_results": url_results,
        "sender_analysis": sender_analysis,
        "attachment_references": attachment_references,
        "analysis_limited": analysis_limited,
    }
# ============================================================
# CYBERTRACE ADVANCED MESSAGE ENGINE V2
# ============================================================

import unicodedata

ENGINE_VERSION = "2.0"

ADDITIONAL_PATTERNS = {
    "urgency": (
        r"तुरंत",
        r"अभी जवाब",
        r"अंतिम चेतावनी",
        r"ತಕ್ಷಣ",
        r"ಕೊನೆಯ ಎಚ್ಚರಿಕೆ",
    ),

    "credential_request": (
        r"\botp\b.{0,25}\b(?:send|share|provide|reply)\b",
        r"\b(?:send|share|provide|enter)\b.{0,20}\botp\b",
        r"(?:otp|ओटीपी|पिन|पासवर्ड).{0,30}(?:बताएं|भेजें|साझा करें|बताओ)",
        r"(?:otp|ಒಟಿಪಿ|ಪಿನ್|ಪಾಸ್‌ವರ್ಡ್).{0,30}(?:ಹೇಳಿ|ಕಳುಹಿಸಿ|ಹಂಚಿಕೊಳ್ಳಿ)",
    ),

    "account_threat": (
        r"डिजिटल अरेस्ट",
        r"गिरफ्तारी की धमकी",
        r"खाता बंद हो जाएगा",
        r"ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್",
        r"ಖಾತೆ ಸ್ಥಗಿತ",
        r"ಬಂಧನದ ಬೆದರಿಕೆ",
    ),

    "banking_kyc": (
        r"केवाईसी अपडेट",
        r"बैंक खाता सत्यापित",
        r"kyc.{0,20}अपडेट",
        r"kyc.{0,20}ನವೀಕರಿಸಿ",
        r"ಬ್ಯಾಂಕ್ ಖಾತೆ ಪರಿಶೀಲಿಸಿ",
    ),

    "job_scam": (
        r"संदिग्ध नौकरी",
        r"नौकरी.{0,50}(?:पैसे|रुपये|शुल्क|जमा)",
        r"बिना इंटरव्यू नौकरी",
        r"ಅನುಮಾನಾಸ್ಪದ ಉದ್ಯೋಗ",
        r"ಉದ್ಯೋಗ.{0,50}(?:ಹಣ|ಶುಲ್ಕ|ಪಾವತಿ)",
    ),

    "investment_scam": (
        r"गारंटीड रिटर्न",
        r"पैसे दोगुने",
        r"बिना जोखिम मुनाफा",
        r"ಖಚಿತ ಲಾಭ",
        r"ಹಣ ದ್ವಿಗುಣ",
        r"ಅಪಾಯವಿಲ್ಲದ ಹೂಡಿಕೆ",
    ),

    "payment_request": (
        r"पैसे जमा करें",
        r"पैसे भेजें",
        r"अग्रिम भुगतान",
        r"upi.{0,30}धोखाधड़ी",
        r"ಹಣ ಕಳುಹಿಸಿ",
        r"ಮುಂಗಡ ಪಾವತಿ",
        r"upi.{0,30}ವಂಚನೆ",
    ),

    "reward_scam": (
        r"लॉटरी जीती",
        r"इनाम पाने",
        r"ಬಹುಮಾನ ಗೆದ್ದ",
        r"ಲಾಟರಿ ಗೆದ್ದ",
    ),

    "remote_access": (
        r"संदिग्ध ऐप इंस्टॉल",
        r"स्क्रीन शेयर करें",
        r"अनजान ऐप डाउनलोड",
        r"ಅನುಮಾನಾಸ್ಪದ ಅಪ್ಲಿಕೇಶನ್",
        r"ಸ್ಕ್ರೀನ್ ಹಂಚಿಕೊಳ್ಳಿ",
    ),
}

# Extend existing categories without duplicating their weights.

MESSAGE_RULES = tuple(
    {
        **rule,
        "patterns": (
            rule["patterns"]
            + ADDITIONAL_PATTERNS.get(
                rule["category"], ()
            )
        )
    }
    for rule in MESSAGE_RULES
)

MESSAGE_RULES += (
    {
        "category": "phishing",
        "label": "Possible phishing or fake verification",
        "weight": 20,
        "patterns": (
            r"\bverify.{0,30}(?:click|link)\b",
            r"\bclick.{0,30}(?:verify|login|password)\b",
            r"\bphishing message\b",
            r"फिशिंग संदेश",
            r"फर्जी लिंक",
            r"ಫಿಶಿಂಗ್ ಸಂದೇಶ",
            r"ನಕಲಿ ಲಿಂಕ್",
        ),
    },
)

ATTACHMENT_PATTERN = re.compile(
    r"\b[\w.-]+\."
    r"(?:exe|scr|bat|cmd|msi|apk|js|vbs|"
    r"ps1|lnk|hta|jar|com|wsf|vbe|"
    r"docm|xlsm|pptm|iso|img)"
    r"\b",
    re.IGNORECASE,
)

_original_normalize = normalize_message


def normalize_message(text: str) -> str:

    normalized = unicodedata.normalize(
        "NFKC", text
    )

    # Remove selected invisible formatting characters.
    # Keep the original submitted evidence unchanged.

    normalized = re.sub(
        r"[\u200b\u2060\ufeff\u202a-\u202e]",
        "",
        normalized,
    )

    return _original_normalize(normalized)


_original_analyze_message = analyze_message


def analyze_message(
    content: str,
    channel: str = "email",
    sender: str = "",
    subject: str = "",
) -> dict:

    result = _original_analyze_message(
        content, channel, sender, subject
    )

    if result.get("threat_category") == "invalid_input":
        return result

    categories = set(
        result.get("detected_categories", [])
    )

    bonuses = []

    if "credential_request" in categories:

        if categories & {
            "urgency",
            "account_threat",
            "banking_kyc",
            "phishing",
            "suspicious_url",
        }:

            bonuses.append((
                20,
                "Credential request combined with "
                "pressure or suspicious verification."
            ))

    if {
        "job_scam",
        "payment_request"
    }.issubset(categories):

        bonuses.append((
            15,
            "Recruitment offer combined with "
            "a suspicious payment request."
        ))

    if {
        "remote_access",
        "credential_request"
    }.issubset(categories):

        bonuses.append((
            20,
            "Remote access combined with a request "
            "for sensitive credentials."
        ))

    if bonuses:

        bonus = sum(
            weight for weight, _ in bonuses
        )

        result["message_risk_score"] = min(
            100,
            result["message_risk_score"] + bonus,
        )

        result["risk_score"] = min(
            100,
            result["message_risk_score"]
            + result["url_risk_score"]
            + result["sender_risk_score"],
        )

        result["threat_category"] = get_risk_category(
            result["risk_score"]
        )

        for _, explanation in bonuses:
            result["indicators"].append(explanation)

        result["summary"] = (
            "Combined social-engineering indicators "
            "detected. Verify the message independently."
        )

        result["explanation"] += (
            " Advanced combined-rule assessment: "
            + " ".join(
                explanation for _, explanation in bonuses
            )
            + f" Final score: {result['risk_score']}/100."
        )

    result["engine_version"] = ENGINE_VERSION

    return result

# CYBERTRACE FINAL REFINEMENT V3

ENGINE_VERSION = "3.0"

REGIONAL_PATTERNS = {
    "urgency": (
        r"जल्दी करें",
        r"अभी भुगतान",
        r"तಕ್ಷಣವೇ",
        r"ಈಗಲೇ",
    ),
    "credential_request": (
        r"(?:बताएं|भेजें|साझा करें).{0,20}(?:otp|ओटीपी|पिन)",
        r"(?:ಹೇಳಿ|ಕಳುಹಿಸಿ).{0,20}(?:otp|ಒಟಿಪಿ|ಪಿನ್)",
        r"(?:otp|ओटीपी).{0,20}(?:दीजिए|देना होगा)",
        r"(?:otp|ಒಟಿಪಿ).{0,20}(?:ನೀಡಿ|ಕೊಡಿ)",
    ),
    "payment_request": (
        r"(?:पैसे|रुपये|राशि).{0,20}(?:भेजो|भेजें|जमा करें)",
        r"(?:ಹಣ|ರೂಪಾಯಿ).{0,20}(?:ಪಾವತಿಸಿ|ಕಳುಹಿಸಿ)",
        r"(?:upi|ಯುಪಿಐ).{0,30}(?:ಪಾವತಿಸಿ|ಕಳುಹಿಸಿ)",
    ),
    "impersonation": (
        r"पुलिस अधिकारी",
        r"सीबीआई अधिकारी",
        r"कस्टम अधिकारी",
        r"ಪೊಲೀಸ್ ಅಧಿಕಾರಿ",
        r"ಸಿಬಿಐ ಅಧಿಕಾರಿ",
    ),
    "account_threat": (
        r"गिरफ्तार कर",
        r"खाता ब्लॉक",
        r"ಬಂಧಿಸಲಾಗುತ್ತದೆ",
        r"ಖಾತೆ.{0,20}ಮುಚ್ಚಲಾಗುತ್ತದೆ",
    ),
    "job_scam": (
        r"नौकरी.{0,40}(?:फीस|शुल्क)",
        r"ಉದ್ಯೋಗ.{0,40}(?:ಶುಲ್ಕ|ಪಾವತಿಸಿ)",
    ),
    "phishing": (
        r"लिंक.{0,30}(?:क्लिक|सत्यापित)",
        r"ಲಿಂಕ್.{0,30}(?:ಕ್ಲಿಕ್|ಪರಿಶೀಲಿಸಿ)",
    ),
}

MESSAGE_RULES = tuple(
    {
        **rule,
        "patterns": rule["patterns"]
        + REGIONAL_PATTERNS.get(rule["category"], ())
    }
    for rule in MESSAGE_RULES
)

_v2_normalize_message = normalize_message

def normalize_message(text: str) -> str:
    text = _v2_normalize_message(text)

    # Suppress narrow, explicit safety-warning phrases.
    # Other suspicious content remains available for analysis.
    text = re.sub(
        r"\b(?:never|do not|don't|must not)\s+"
        r"(?:share|send|provide|reveal|tell|enter)\s+"
        r"(?:(?:anyone|us)\s+)?"
        r"(?:your\s+|the\s+)?"
        r"(?:otp|password|pin|cvv|upi pin)\b",
        " [credential safety warning] ",
        text,
    )

    text = re.sub(
        r"(?:otp|ओटीपी|पिन)\s+"
        r"(?:किसी को\s+)?(?:मत बताएं|मत भेजें|साझा न करें)",
        " [credential safety warning] ",
        text,
    )

    text = re.sub(
        r"(?:otp|ಒಟಿಪಿ|ಪಿನ್)\s+"
        r"(?:ಯಾರಿಗೂ\s+)?(?:ಹೇಳಬೇಡಿ|ಕಳುಹಿಸಬೇಡಿ|ಹಂಚಿಕೊಳ್ಳಬೇಡಿ)",
        " [credential safety warning] ",
        text,
    )

    return text


# Avoid interpreting common website domains as .com executables.
ATTACHMENT_PATTERN = re.compile(
    r"\b[\w.-]+\."
    r"(?:exe|scr|bat|cmd|msi|apk|js|vbs|"
    r"ps1|lnk|hta|jar|wsf|vbe|"
    r"docm|xlsm|pptm|iso|img)\b",
    re.IGNORECASE,
)

_v2_analyze_message = analyze_message

def analyze_message(
    content: str,
    channel: str = "email",
    sender: str = "",
    subject: str = "",
) -> dict:

    result = _v2_analyze_message(
        content, channel, sender, subject
    )

    if result.get("threat_category") == "invalid_input":
        return result

    categories = set(result["detected_categories"])
    extra = []

    if {"account_threat", "payment_request"} <= categories:
        extra.append((
            20,
            "Threatening language combined with a payment request."
        ))

    if {"reward_scam", "payment_request"} <= categories:
        extra.append((
            15,
            "Unexpected reward combined with an advance payment."
        ))

    if {"impersonation", "account_threat"} <= categories:
        extra.append((
            15,
            "Authority impersonation combined with threatening language."
        ))

    for weight, explanation in extra:
        result["message_risk_score"] = min(
            100, result["message_risk_score"] + weight
        )
        result["indicators"].append(explanation)

    # Show combined-rule bonuses in the structured breakdown.
    existing_bonuses = {
        "Credential request combined with pressure or suspicious verification.": 20,
        "Recruitment offer combined with a suspicious payment request.": 15,
        "Remote access combined with a request for sensitive credentials.": 20,
    }

    bonuses = [
        (weight, text)
        for text, weight in existing_bonuses.items()
        if text in result["indicators"]
    ] + extra

    for index, (weight, text) in enumerate(bonuses):
        result["matched_rules"].append({
            "category": "combined_rule_" + str(index + 1),
            "label": "Combined social-engineering indicators",
            "weight": weight,
            "matched_terms": [text],
        })

    if result["attachment_references"]:
        result["matched_rules"].append({
            "category": "suspicious_attachment",
            "label": "Suspicious attachment reference",
            "weight": 20,
            "matched_terms": [],
        })

    result["risk_score"] = min(
        100,
        result["message_risk_score"]
        + result["url_risk_score"]
        + result["sender_risk_score"]
    )

    score = result["risk_score"]
    result["threat_category"] = get_risk_category(score)

    if score >= 60:
        result["summary"] = (
            "Strong suspicious indicators detected. "
            "Verify the message independently."
        )
    elif score >= 30:
        result["summary"] = (
            "Suspicious indicators warrant further investigation."
        )
    elif score > 0:
        result["summary"] = (
            "Some potentially suspicious characteristics detected."
        )
    else:
        result["summary"] = (
            "No configured suspicious indicators were detected."
        )

    parts = list(dict.fromkeys(result["indicators"]))

    parts.append(
        f"Message risk score: {result['message_risk_score']}/100. "
        f"Highest URL risk score: {result['url_risk_score']}/100. "
        f"Sender risk score: {result['sender_risk_score']}/100. "
        f"Combined heuristic score: {score}/100."
    )

    if result.get("analysis_limited"):
        parts.append("Some URL candidates could not be fully analyzed.")

    parts.append(
        "Rule weights are capped at 100. "
        "This is a static heuristic assessment, not a probability of fraud. "
        "No links were visited, attachments opened, "
        "or sender identities authenticated. "
        "A low score does not establish safety."
    )

    result["explanation"] = " ".join(parts)
    result["engine_version"] = ENGINE_VERSION

    return result
