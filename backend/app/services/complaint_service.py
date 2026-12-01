
from datetime import date

from app.services.scam_recovery_service import classify_scam


COMPLAINT_SUBJECTS = {
    "financial_fraud": "Report of Suspected Financial Fraud",
    "job_scam": "Complaint Regarding Online Job Fraud",
    "investment_fraud": "Report of Suspected Investment Fraud",
    "malware": "Report of Suspected Malware Incident",
    "identity_theft": "Complaint Regarding Identity Theft",
    "digital_arrest": "Report of Digital Arrest Scam",
    "shopping_fraud": "Complaint Regarding Online Shopping Fraud",
    "phishing": "Report of Suspected Phishing Incident",
    "unknown": "Report of Suspected Cybercrime"
}


def generate_complaint(
    description: str,
    name: str = "",
    incident_date: str = "",
    amount: str = "",
    transaction_id: str = "",
    suspect_contact: str = "",
    recipient: str = "Concerned Cybercrime Authority"
):
    description = description.strip()

    if not description:
        raise ValueError("Incident description is required.")

    scam_type = classify_scam(description)

    subject = COMPLAINT_SUBJECTS.get(
        scam_type,
        COMPLAINT_SUBJECTS["unknown"]
    )

    details = [
        f"Complaint date: {date.today().isoformat()}",
        f"Complainant: {name or '[Your Name]'}",
        f"Incident date: {incident_date or '[Incident Date]'}",
        f"Suspected incident type: {scam_type.replace('_', ' ').title()}",
    ]

    if amount:
        details.append(f"Reported financial loss: INR {amount}")

    if transaction_id:
        details.append(f"Transaction reference: {transaction_id}")

    if suspect_contact:
        details.append(f"Suspected contact: {suspect_contact}")

    complaint = "\n".join([
        f"To: {recipient}",
        "",
        f"Subject: {subject}",
        "",
        "Respected Sir/Madam,",
        "",
        "I wish to report a suspected cybercrime incident "
        "and request appropriate assistance.",
        "",
        *details,
        "",
        "Incident Description:",
        description,
        "",
        "I request that the incident be investigated "
        "and appropriate action be taken.",
        "",
        "I am prepared to provide available supporting "
        "evidence through an authorized reporting channel.",
        "",
        "Kindly acknowledge this complaint and advise me "
        "regarding the next steps.",
        "",
        "Thank you.",
        "",
        "Yours faithfully,",
        name or "[Your Name]"
    ])

    return {
        "scam_type": scam_type,
        "subject": subject,
        "complaint": complaint,
        "status": "draft",
        "submitted": False,
        "requires_user_review": True,
        "warning": (
            "Review all details before sending. "
            "Never include passwords, OTPs, PINs or CVV numbers."
        )
    }
