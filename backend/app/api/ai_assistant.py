
import re
from typing import Literal
from urllib.parse import urlencode, quote

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.api.auth import get_current_user

from app.services.ollama_service import (
    check_ai_status,
    generate_ai_with_provider
)

from app.services.scam_recovery_service import (
    get_recovery_guidance
)

from app.services.complaint_service import (
    generate_complaint
)


router = APIRouter(
    prefix="/api/assistant",
    tags=["CyberTrace AI Assistant"],
    dependencies=[Depends(get_current_user)]
)


# Basic privacy protection

def mask_sensitive_data(text: str) -> str:

    patterns = [
        (
            r"(?i)\b(otp|pin|cvv|password|passcode)"
            r"\s*(?:is|:|=)?\s*([^\s,;]+)",
            r"\1 [REDACTED]"
        ),
        (
            r"\b\d{4}[\s-]?\d{4}[\s-]?"
            r"\d{4}[\s-]?\d{4}\b",
            "[CARD NUMBER REDACTED]"
        ),
        (
            r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
            "[IDENTITY NUMBER REDACTED]"
        ),
        (
            r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
            "[PAN REDACTED]"
        ),
        (
            r"\b[A-Za-z0-9._%+-]+@"
            r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            "[EMAIL REDACTED]"
        ),
        (
            r"(?<!\d)(?:\+91[\s-]?)?"
            r"[6-9]\d{9}(?!\d)",
            "[PHONE REDACTED]"
        )
    ]

    for pattern, replacement in patterns:
        text = re.sub(pattern, replacement, text)

    text = re.sub(
        r"(?i)\b(?:account|a/c|account number)"
        r"\s*[:=]?\s*\d{8,18}\b",
        "[ACCOUNT REDACTED]",
        text
    )

    text = re.sub(
        r"(?i)\b(?:api[_ -]?key|access[_ -]?token)"
        r"\s*[:=]\s*\S+",
        "[SECRET REDACTED]",
        text
    )

    return text


# Request schemas

class ChatRequest(BaseModel):

    message: str = Field(
        min_length=3,
        max_length=3000
    )

    use_ai: bool = True

    language: Literal["en", "kn", "hi"] = "en"

    history: list[str] = Field(
        default_factory=list,
        max_length=5
    )

    allow_cloud: bool = False


class ComplaintRequest(BaseModel):

    language: Literal["en", "kn", "hi"] = "en"

    description: str = Field(
        min_length=3,
        max_length=3000
    )

    name: str = Field(default="", max_length=100)

    incident_date: str = Field(
        default="",
        max_length=30
    )

    amount: str = Field(default="", max_length=30)

    transaction_id: str = Field(
        default="",
        max_length=100
    )

    suspect_contact: str = Field(
        default="",
        max_length=200
    )


# Additional safety assessment


def assess_urgency(message: str):
    text = message.casefold()

    patterns = [
        r"\blost\s+(?:rs\.?\s*|inr\s*|₹\s*)?"
        r"\d[\d,]*",
        r"\b(?:lost|stolen|deducted|debited)"
        r"\s+(?:my\s+)?money\b",
        r"\bmoney\s+(?:deducted|stolen|lost)\b",
        r"\bunauthori[sz]ed\s+(?:payment|transaction)\b",
        r"\b(?:paid|transferred|sent)\s+"
        r"(?:money|rs\.?\s*\d|₹\s*\d|\d)",
        r"\baccount hacked\b",
        r"\bfiles encrypted\b",
        r"\bbeing threatened\b",
        r"\bdigital arrest\b",
        r"\bremote access\b",
        r"\bransomware\b",
        r"ಹಣ ಕಳೆದುಕೊಂಡೆ",
        r"पैसे कट गए",
        r"पैसे चोरी"
    ]

    if any(re.search(p, text) for p in patterns):
        return "urgent"

    return "assessment_required"


LOCALIZED = {
    "kn": {
        "summary": (
            "ಇದು ಸಂಭಾವ್ಯ ಸೈಬರ್ ವಂಚನೆ. "
            "ಕೆಳಗಿನ ಸುರಕ್ಷತಾ ಕ್ರಮಗಳನ್ನು ಅನುಸರಿಸಿ."
        ),
        "unknown": (
            "ಏನಾಯಿತು ಎಂದು ಇನ್ನಷ್ಟು ವಿವರಿಸಿ. "
            "ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದೀರಾ ಅಥವಾ "
            "ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶ ಬಂದಿದೆಯೇ?"
        ),
        "urgent": (
            "ಹಣಕಾಸು ವಂಚನೆ ನಡೆದಿದ್ದರೆ ತಕ್ಷಣ "
            "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಸಂಪರ್ಕಿಸಿ ಮತ್ತು "
            "1930 ಗೆ ಕರೆ ಮಾಡಿ."
        ),
        "stop": (
            "ಅನುಮಾನಾಸ್ಪದ ವ್ಯಕ್ತಿಗೆ ಹಣ ಕಳುಹಿಸಬೇಡಿ. "
            "OTP ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ."
        ),
        "evidence": (
            "ಸಂದೇಶಗಳು, ಸ್ಕ್ರೀನ್‌ಶಾಟ್‌ಗಳು ಮತ್ತು "
            "ವಹಿವಾಟಿನ ದಾಖಲೆಗಳನ್ನು ಸುರಕ್ಷಿತವಾಗಿ ಉಳಿಸಿ."
        ),
        "report": (
            "ಅಧಿಕೃತ ಸೈಬರ್ ಅಪರಾಧ ಪೋರ್ಟಲ್‌ನಲ್ಲಿ "
            "ಘಟನೆಯನ್ನು ವರದಿ ಮಾಡಿ."
        )
    },
    "hi": {
        "summary": (
            "यह संभावित साइबर धोखाधड़ी है। "
            "नीचे दिए गए सुरक्षा कदम अपनाएं।"
        ),
        "unknown": (
            "घटना के बारे में अधिक जानकारी दें। "
            "क्या पैसे कटे हैं या कोई संदिग्ध "
            "संदेश प्राप्त हुआ है?"
        ),
        "urgent": (
            "यदि वित्तीय धोखाधड़ी हुई है तो "
            "तुरंत अपने बैंक से संपर्क करें "
            "और 1930 पर कॉल करें।"
        ),
        "stop": (
            "संदिग्ध व्यक्ति को पैसे न भेजें। "
            "OTP या पासवर्ड साझा न करें।"
        ),
        "evidence": (
            "संदेश, स्क्रीनशॉट और लेनदेन "
            "के रिकॉर्ड सुरक्षित रखें।"
        ),
        "report": (
            "आधिकारिक साइबर अपराध पोर्टल "
            "पर घटना की रिपोर्ट करें।"
        )
    }
}


def contextual_message(data):
    history = [
        str(item)[:1000]
        for item in data.history[-5:]
    ]

    return "\n".join(
        history + [data.message]
    )[-6000:]


def fallback_response(guidance: dict):

    category = guidance["scam_type"]

    if category == "unknown":
        return (
            "I need a little more information about "
            "what happened. Did you lose money, "
            "share account details, install a file "
            "or receive a suspicious message?"
        )

    readable_category = category.replace("_", " ")

    return (
        f"Your description may be related to "
        f"{readable_category}. Follow the recovery "
        "steps provided below. Avoid further "
        "communication or payments until the "
        "incident has been independently verified."
    )


# AI status endpoint

@router.get("/status")
def assistant_status():

    status = check_ai_status()

    from app.services.ollama_service import AI_PROVIDER

    return {
        "assistant": "CyberTrace Assist",
        "status": "available",
        "ai_engine": status,
        "fallback_available": True,
        "local_inference": AI_PROVIDER == "local",
        "provider": AI_PROVIDER
    }


# Recovery guidance endpoint

@router.post("/recovery")
def recovery(data: ChatRequest):

    guidance = get_recovery_guidance(data.message)

    return {
        **guidance,
        "urgency": assess_urgency(data.message)
    }


# Main AI conversation endpoint


@router.post("/chat")
def assistant_chat(data: ChatRequest):
    from app.services.ollama_service import AI_PROVIDER

    context = contextual_message(data)
    safe_message = mask_sensitive_data(context)

    guidance = get_recovery_guidance(context)
    urgency = assess_urgency(context)

    actions = list(guidance["recovery_actions"])

    if (
        urgency == "urgent"
        and not any("1930" in action for action in actions)
    ):
        actions.insert(
            0,
            "If financial fraud occurred, contact "
            "your bank immediately and call 1930. "
            "Do not wait for AI."
        )

    reply = fallback_response(guidance)
    localized_actions = []

    if data.language in LOCALIZED:
        language = LOCALIZED[data.language]

        reply = language[
            "unknown"
            if guidance["scam_type"] == "unknown"
            else "summary"
        ]

        localized_actions = [
            language["stop"],
            language["evidence"],
            language["report"]
        ]

        if urgency == "urgent":
            localized_actions.insert(
                0, language["urgent"]
            )

    ai_summary = None

    ai_provider_used = None

    permitted = AI_PROVIDER in (
        "local", "cloud", "auto"
    )

    # Never delay urgent recovery instructions
    # while waiting for an AI model.
    if (
        data.use_ai
        and permitted
        and urgency != "urgent"
    ):
        prompt = (
            "Summarize this incident in one short "
            "English sentence. Do not give advice "
            "or instructions. Incident:\n"
            + safe_message[-2400:]
        )

        generated = generate_ai_with_provider(
            prompt,
            allow_cloud=data.allow_cloud
        )

        if generated:
            candidate = generated["text"].strip()

            blocked = [
                "http", "www.", "guaranteed",
                "send money", "share your",
                "complaint submitted",
                "click", "call", "contact",
                "download", "install", "report to"
            ]

            if (
                len(candidate) <= 500
                and not any(
                    word in candidate.lower()
                    for word in blocked
                )
            ):
                ai_summary = mask_sensitive_data(
                    candidate
                )
                ai_provider_used = generated["provider"]

    return {
        "assistant": "CyberTrace Assist",
        "reply": reply,
        "ai_summary": ai_summary,
        "ai_used": ai_summary is not None,
        "ai_provider_used": ai_provider_used,
        "response_mode": (
            "hybrid" if ai_summary else "rule_based"
        ),
        "scam_type": guidance["scam_type"],
        "urgency": urgency,
        "recovery_actions": list(dict.fromkeys(actions)),
        "localized_actions": localized_actions,
        "language": data.language,
        "context_used": bool(data.history),
        "incident_context": safe_message[-3000:],
        "reporting_portals": guidance["reporting_portals"],
        "financial_fraud_helpline": "1930",
        "privacy_masking_applied": safe_message != context,
        "complaint_available": True,
        "disclaimer": guidance["disclaimer"]
    }


# Complaint generation endpoint

@router.post("/complaint")
def create_complaint(data: ComplaintRequest):

    result = generate_complaint(
        description=mask_sensitive_data(
            data.description
        ),
        name=data.name,
        incident_date=data.incident_date,
        amount=data.amount,
        transaction_id=data.transaction_id,
        suspect_contact=data.suspect_contact,
        language=data.language
    )

    guidance = get_recovery_guidance(
        data.description
    )

    return {
        **result,
        "reporting_portals": guidance[
            "reporting_portals"
        ],
        "can_copy": True,
        "can_download": True,
        "requires_user_review": True
    }


# Assisted email drafting

@router.post("/email-draft")
def create_email_draft(data: ComplaintRequest):

    result = generate_complaint(
        description=mask_sensitive_data(
            data.description
        ),
        name=data.name,
        incident_date=data.incident_date,
        amount=data.amount,
        transaction_id=data.transaction_id,
        suspect_contact=data.suspect_contact,
        language=data.language
    )

    parameters = urlencode(
        {
            "subject": result["subject"],
            "body": result["complaint"]
        },
        quote_via=quote
    )

    return {
        "subject": result["subject"],
        "body": result["complaint"],
        "mailto_url": "mailto:?" + parameters,
        "recipient_verified": False,
        "sent": False,
        "status": "draft",
        "requires_user_review": True,
        "instruction": (
            "Verify the official recipient address "
            "before sending this complaint."
        )
    }

# CYBERTRACE FINAL REFINEMENT V3

_previous_assess_urgency = assess_urgency

def assess_urgency(message: str):

    if _previous_assess_urgency(message) == "urgent":
        return "urgent"

    text = message.casefold()

    patterns = (
        r"ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್",
        r"डिजिटल अरेस्ट",
        r"ಬಂಧನದ ಬೆದರಿಕೆ",
        r"गिरफ्तारी की धमकी",
        r"ಹಣ ಕಳೆದುಕೊಂಡ",
        r"ಹಣ ಕಡಿತವಾಗಿದೆ",
        r"ಅನಧಿಕೃತ ವಹಿವಾಟು",
        r"पैसे कटे",
        r"पैसे खो दिए",
        r"अनधिकृत लेनदेन",
        r"ಖಾತೆ ಹ್ಯಾಕ್",
        r"खाता हैक",
        r"files.{0,20}encrypted",
        r"money.{0,20}(?:was )?stolen",
    )

    if any(re.search(pattern, text) for pattern in patterns):
        return "urgent"

    return "assessment_required"
