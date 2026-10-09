
import ipaddress
from urllib.parse import urlparse


def analyze_url(url: str) -> dict:
    """Produce a preliminary, explainable URL risk assessment."""

    indicators = []
    score = 0

    candidate = url.strip()

    if not candidate:
        return {
            "risk_score": 0,
            "threat_category": "invalid_input",
            "summary": "No URL was provided.",
            "explanation": "Enter a URL to begin analysis.",
            "indicators": [],
        }

    if "://" not in candidate:
        candidate = "https://" + candidate

    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname
    except ValueError:
        hostname = None
        parsed = None

    if not parsed or not hostname:
        return {
            "risk_score": 0,
            "threat_category": "invalid_url",
            "summary": "The URL could not be parsed.",
            "explanation": "Check the URL format and try again.",
            "indicators": [],
        }

    if parsed.scheme.lower() not in ("http", "https"):
        indicators.append("Unsupported or unexpected URL scheme.")
        score += 20

    if parsed.scheme.lower() == "http":
        indicators.append("The URL uses HTTP rather than HTTPS.")
        score += 10

    try:
        ipaddress.ip_address(hostname)
        indicators.append("The hostname is an IP address.")
        score += 20
    except ValueError:
        pass

    if "@" in parsed.netloc:
        indicators.append("The URL contains an @ symbol in its authority.")
        score += 20

    if hostname.startswith("xn--") or ".xn--" in hostname:
        indicators.append("The hostname contains an internationalized domain label.")
        score += 15

    if hostname.count(".") >= 4:
        indicators.append("The hostname contains an unusually high number of dots.")
        score += 10

    if len(candidate) > 100:
        indicators.append("The URL is unusually long.")
        score += 10

    suspicious_terms = (
        "login", "verify", "secure", "account",
        "update", "password", "wallet", "payment",
    )

    matched_terms = [
        term for term in suspicious_terms
        if term in candidate.lower()
    ]

    if matched_terms:
        indicators.append(
            "Potentially sensitive terms appear in the URL: "
            + ", ".join(matched_terms)
            + ". These terms alone do not prove maliciousness."
        )
        score += min(15, len(matched_terms) * 5)

    score = min(score, 100)

    if score >= 60:
        category = "high_suspicion"
    elif score >= 30:
        category = "moderate_suspicion"
    elif score > 0:
        category = "low_suspicion"
    else:
        category = "no_obvious_indicators"

    if indicators:
        summary = "The URL contains indicators that warrant further review."
        explanation = " ".join(indicators)
    else:
        summary = "No configured suspicious indicators were detected."
        explanation = (
            "This preliminary check found no configured indicators. "
            "It does not establish that the URL is safe."
        )

    return {
        "risk_score": score,
        "threat_category": category,
        "summary": summary,
        "explanation": explanation,
        "indicators": indicators,
    }
