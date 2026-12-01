
import re
from urllib.parse import urlencode, quote

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.api.auth import get_current_user

from app.services.ollama_service import (
    check_ai_status,
    generate_ai_response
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

    return text


# Request schemas

class ChatRequest(BaseModel):

    message: str = Field(
        min_length=3,
        max_length=3000
    )

    use_ai: bool = True


class ComplaintRequest(BaseModel):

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

    text = message.lower()

    financial_loss = any(
        phrase in text for phrase in [
            "lost money",
            "lost rs",
            "lost rupees",
            "money deducted",
            "money stolen",
            "unauthorized transaction",
            "transferred money",
            "paid money",
            "debited",
            "lost 5000"
        ]
    )

    active_threat = any(
        phrase in text for phrase in [
            "ransomware",
            "digital arrest",
            "remote access",
            "files encrypted",
            "account hacked",
            "being threatened"
        ]
    )

    if financial_loss or active_threat:
        return "urgent"

    return "assessment_required"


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

    return {
        "assistant": "CyberTrace Assist",
        "status": "available",
        "ai_engine": status,
        "fallback_available": True,
        "local_inference": True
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

    safe_message = mask_sensitive_data(data.message)

    guidance = get_recovery_guidance(data.message)

    urgency = assess_urgency(data.message)

    reply = fallback_response(guidance)

    ai_used = False

    if data.use_ai:

        # AI receives masked text only.
        # Its output is not used to choose reporting
        # destinations or official recovery actions.

        prompt = (
            "Summarize the following suspected scam "
            "incident in one short sentence. "
            "Do not provide advice, URLs, contacts, "
            "instructions or promises of recovery. "
            "Incident description:\n"
            + safe_message
        )

        generated = generate_ai_response(prompt)

        if generated:

            candidate = generated.strip()

            blocked = [
                "http://",
                "https://",
                "www.",
                "guaranteed",
                "share your otp",
                "share your password",
                "send money",
                "complaint submitted"
            ]

            if (
                len(candidate) <= 600
                and not any(
                    word in candidate.lower()
                    for word in blocked
                )
            ):
                reply = mask_sensitive_data(candidate)
                ai_used = True

    actions = list(guidance["recovery_actions"])

    if urgency == "urgent":

        actions.insert(
            0,
            "If financial fraud has occurred, contact "
            "your bank immediately and call 1930. "
            "Do not wait for the AI response."
        )

    return {
        "assistant": "CyberTrace Assist",
        "reply": reply,
        "ai_used": ai_used,
        "response_mode": (
            "hybrid" if ai_used else "rule_based"
        ),
        "scam_type": guidance["scam_type"],
        "urgency": urgency,
        "recovery_actions": actions,
        "reporting_portals": guidance[
            "reporting_portals"
        ],
        "financial_fraud_helpline": "1930",
        "privacy_masking_applied": (
            safe_message != data.message
        ),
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
        suspect_contact=data.suspect_contact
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
        suspect_contact=data.suspect_contact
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
