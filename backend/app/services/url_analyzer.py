import ipaddress
import re
from urllib.parse import urlparse, unquote


SUSPICIOUS_TERMS = (
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "password",
    "wallet",
    "payment",
    "signin",
    "sign-in",
    "banking",
    "credential",
    "confirm",
    "authentication",
    "recover",
    "suspended",
    "unlock",
    "urgent",
    "validate",
)

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "ow.ly",
    "buff.ly",
    "rebrand.ly",
    "tiny.cc",
}

SUSPICIOUS_FILE_EXTENSIONS = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".msi",
    ".apk",
    ".js",
    ".vbs",
    ".ps1",
)

MAX_URL_LENGTH = 2048


def _result(
    score: int,
    category: str,
    summary: str,
    indicators: list[str],
) -> dict:
    """Return a consistent, explainable assessment."""

    score = max(0, min(int(score), 100))

    return {
        "risk_score": score,
        "threat_category": category,
        "summary": summary,
        "explanation": (
            " ".join(indicators)
            if indicators
            else (
                "This preliminary check found no configured indicators. "
                "It does not establish that the URL is safe."
            )
        ),
        "indicators": indicators,
    }


def _get_category(score: int) -> str:
    """Map the heuristic score to a descriptive category."""

    if score >= 60:
        return "high_suspicion"

    if score >= 30:
        return "moderate_suspicion"

    if score > 0:
        return "low_suspicion"

    return "no_obvious_indicators"


def analyze_url(url: str) -> dict:
    """
    Perform a lightweight, explainable URL assessment.

    This function uses static URL characteristics only.
    It does not visit the URL, execute content, verify reputation,
    or establish whether a website is malicious.
    """

    indicators = []
    score = 0

    # 1. Validate input.
    if not isinstance(url, str):
        return _result(
            0,
            "invalid_input",
            "The supplied URL must be text.",
            ["Provide a URL as a text string."],
        )

    candidate = url.strip()

    if not candidate:
        return _result(
            0,
            "invalid_input",
            "No URL was provided.",
            ["Enter a URL to begin analysis."],
        )

    if len(candidate) > MAX_URL_LENGTH:
        return _result(
            0,
            "invalid_url",
            "The URL exceeds the supported length.",
            [
                f"The URL exceeds the maximum supported length "
                f"of {MAX_URL_LENGTH} characters."
            ],
        )

    # Reject control characters and whitespace embedded in the URL.
    if any(ord(char) < 32 or ord(char) == 127 for char in candidate):
        return _result(
            0,
            "invalid_url",
            "The URL contains invalid control characters.",
            ["Remove control characters and submit the URL again."],
        )

    if re.search(r"\s", candidate):
        return _result(
            0,
            "invalid_url",
            "The URL contains whitespace.",
            ["Remove spaces and submit a properly formatted URL."],
        )

    # 2. Normalize a URL without an explicit scheme.
    if "://" not in candidate:
        candidate = "https://" + candidate

    try:
        parsed = urlparse(candidate)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except (ValueError, UnicodeError):
        return _result(
            0,
            "invalid_url",
            "The URL could not be parsed.",
            ["Check the URL format, hostname, and port."],
        )

    if scheme not in ("http", "https"):
        return _result(
            0,
            "invalid_url",
            "The URL scheme is not supported.",
            [
                "Only HTTP and HTTPS URLs are supported by this analyzer."
            ],
        )

    if not hostname:
        return _result(
            0,
            "invalid_url",
            "The URL does not contain a valid hostname.",
            ["Provide a URL with a hostname, such as example.com."],
        )

    if parsed.username is not None or parsed.password is not None:
        indicators.append(
            "The URL contains embedded user-information credentials, "
            "which can obscure the destination."
        )
        score += 25

    # 3. Examine the hostname.
    hostname = hostname.rstrip(".").lower()

    if not hostname:
        return _result(
            0,
            "invalid_url",
            "The URL does not contain a valid hostname.",
            ["Provide a valid domain name or IP address."],
        )

    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
    except ValueError:
        is_ip_address = False

    if is_ip_address:
        indicators.append(
            "The destination uses an IP address instead of a domain name. "
            "This can occur in legitimate services as well as suspicious URLs."
        )
        score += 20

    else:
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return _result(
                0,
                "invalid_url",
                "The hostname could not be interpreted.",
                [
                    "Check the domain name and internationalized characters."
                ],
            )

        hostname_pattern = (
            r"(?=.{1,253}$)"
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        )

        if not re.fullmatch(hostname_pattern, ascii_hostname):
            return _result(
                0,
                "invalid_url",
                "The hostname format is invalid.",
                ["Check the domain labels and try again."],
            )

        if "xn--" in ascii_hostname:
            indicators.append(
                "The hostname contains an internationalized domain label. "
                "Inspect the displayed domain carefully for lookalike characters."
            )
            score += 15

        labels = ascii_hostname.split(".")

        if len(labels) >= 5:
            indicators.append(
                "The hostname contains many subdomain labels."
            )
            score += 10

        if len(ascii_hostname) > 100:
            indicators.append("The hostname is unusually long.")
            score += 10

        # Check for a domain that visually resembles a sensitive brand name.
        brand_terms = (
            "paypal",
            "google",
            "microsoft",
            "apple",
            "amazon",
            "facebook",
            "instagram",
            "whatsapp",
            "netflix",
        )

        for brand in brand_terms:
            if brand in ascii_hostname and not (
                ascii_hostname == f"{brand}.com"
                or ascii_hostname.endswith(f".{brand}.com")
            ):
                indicators.append(
                    f"The hostname contains the brand-like term '{brand}'. "
                    "Verify the registered domain independently."
                )
                score += 15
                break

        # Check exact hostname against known URL-shortening services.
        if ascii_hostname in SHORTENER_DOMAINS:
            indicators.append(
                "The hostname belongs to a known URL-shortening service. "
                "The final destination is not visible from this URL alone."
            )
            score += 10

    # 4. Inspect the URL scheme.
    if scheme == "http":
        indicators.append("The URL uses HTTP rather than HTTPS.")
        score += 10

    # 5. Inspect the path and query without treating every occurrence
    # as proof of maliciousness.
    decoded_url = unquote(candidate)
    lower_url = decoded_url.lower()

    matched_terms = [
        term for term in SUSPICIOUS_TERMS
        if term in lower_url
    ]

    if matched_terms:
        indicators.append(
            "Potentially sensitive or urgency-related terms appear in "
            "the URL: "
            + ", ".join(matched_terms)
            + ". These terms can also occur on legitimate websites."
        )
        score += min(20, len(matched_terms) * 4)

    if len(candidate) > 150:
        indicators.append(
            "The URL is unusually long and may be difficult to inspect."
        )
        score += 10

    if re.search(r"%[0-9a-fA-F]{2}", candidate):
        indicators.append(
            "The URL contains percent-encoded characters. "
            "Encoding is common on legitimate websites but can obscure content."
        )
        score += 5

    if re.search(r"(?:\?|&)[^=&#]+=[^&#]*@[^&#]*", candidate):
        indicators.append(
            "The URL query contains an at-sign in a parameter value. "
            "Inspect the destination and parameters carefully."
        )
        score += 5

    path = parsed.path.lower()

    if any(path.endswith(ext) for ext in SUSPICIOUS_FILE_EXTENSIONS):
        indicators.append(
            "The URL path appears to reference a potentially executable "
            "or script file. Do not download or run it unless its source "
            "is verified."
        )
        score += 15

    if port is not None and port not in (80, 443):
        indicators.append(
            f"The URL specifies a non-default port ({port}). "
            "This may be legitimate, but the service should be verified."
        )
        score += 10

    # 6. Produce the final assessment.
    score = min(score, 100)
    category = _get_category(score)

    if indicators:
        summary = (
            "The URL contains indicators that warrant further review."
        )
    else:
        summary = (
            "No configured suspicious indicators were detected."
        )

    return _result(
        score=score,
        category=category,
        summary=summary,
        indicators=indicators,
    )
# ============================================================
# CYBERTRACE ADVANCED URL ENGINE V2
# ============================================================

ENGINE_VERSION = "2.0"

PROTECTED_DOMAINS = {
    "paypal": ("paypal.com",),
    "google": ("google.com",),
    "microsoft": ("microsoft.com", "live.com"),
    "amazon": ("amazon.com", "amazon.in"),
    "apple": ("apple.com",),
    "sbi": ("sbi.co.in", "bank.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
}

_original_analyze_url = analyze_url


def analyze_url(url: str) -> dict:

    result = _original_analyze_url(url)

    if result["threat_category"] in (
        "invalid_input",
        "invalid_url",
    ):
        return result

    candidate = url.strip()

    if "://" not in candidate:
        candidate = "https://" + candidate

    parsed = urlparse(candidate)

    hostname = (
        parsed.hostname or ""
    ).lower().rstrip(".")

    decoded_path = unquote(
        parsed.path
    ).lower()

    extra = []

    for brand, domains in PROTECTED_DOMAINS.items():

        legitimate_reference = any(
            hostname == domain
            or hostname.endswith("." + domain)
            for domain in domains
        )

        if legitimate_reference:
            continue

        if re.search(
            r"(?:^|[.-])"
            + re.escape(brand)
            + r"(?:$|[.-])",
            hostname,
        ):

            # Avoid duplicating the original brand rule.

            if not any(
                "brand-like term" in item
                for item in result["indicators"]
            ):

                extra.append((
                    25,
                    "Brand-like domain does not match "
                    "configured official domain references."
                ))

            break

    if re.search(
        r"\.(?:pdf|jpg|jpeg|png|docx|xlsx|txt)"
        r"\.(?:exe|scr|bat|cmd|apk|js|vbs|lnk|msi)$",
        decoded_path,
    ):

        extra.append((
            30,
            "Double-extension filename may disguise "
            "an executable or script as a document."
        ))

    elif decoded_path.endswith((
        ".exe", ".scr", ".apk", ".bat",
        ".cmd", ".js", ".vbs", ".lnk", ".msi",
    )) and not any(
        "potentially executable" in item
        for item in result["indicators"]
    ):

        extra.append((
            15,
            "Decoded URL path references a potentially "
            "executable or script file."
        ))

    if re.search(
        r"%(?:25)(?:2f|5c|40|2e)",
        candidate,
        re.IGNORECASE,
    ):

        extra.append((
            10,
            "Nested percent encoding may obscure "
            "URL characters."
        ))

    if "\\" in candidate:

        extra.append((
            20,
            "Backslash characters may cause inconsistent "
            "URL interpretation between applications."
        ))

    if extra:

        result["risk_score"] = min(
            100,
            result["risk_score"]
            + sum(weight for weight, _ in extra),
        )

        result["threat_category"] = _get_category(
            result["risk_score"]
        )

        result["indicators"].extend(
            explanation for _, explanation in extra
        )

        result["summary"] = (
            "The URL contains indicators "
            "that warrant further review."
        )

        result["explanation"] = " ".join(
            result["indicators"]
        )

    result["engine_version"] = ENGINE_VERSION

    return result

# CYBERTRACE FINAL REFINEMENT V3

ENGINE_VERSION = "3.0"

PROTECTED_DOMAINS.update({
    "facebook": ("facebook.com",),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "netflix": ("netflix.com",),
})

_v2_analyze_url = analyze_url

def analyze_url(url: str) -> dict:

    result = _v2_analyze_url(url)

    if result["threat_category"] in (
        "invalid_input", "invalid_url"
    ):
        return result

    candidate = url.strip()

    if "://" not in candidate:
        candidate = "https://" + candidate

    hostname = (
        urlparse(candidate).hostname or ""
    ).lower().rstrip(".")

    indicators = result["indicators"]
    score = result["risk_score"]

    # Correct the older .com-only brand rule.
    # Do not remove unrelated URL warnings.
    for item in list(indicators):
        match = re.search(
            r"brand-like term '([^']+)'",
            item
        )

        if not match:
            continue

        brand = match.group(1)
        domains = PROTECTED_DOMAINS.get(brand, ())

        if any(
            hostname == domain
            or hostname.endswith("." + domain)
            for domain in domains
        ):
            indicators.remove(item)
            score = max(0, score - 15)

    result["risk_score"] = score
    result["threat_category"] = _get_category(score)

    result["summary"] = (
        "The URL contains indicators that warrant further review."
        if indicators else
        "No configured suspicious indicators were detected."
    )

    result["explanation"] = (
        " ".join(indicators)
        + f" Heuristic risk score: {score}/100. "
        + "Configured domain references do not verify website safety. "
        + "No website was visited."
    ).strip()

    result["engine_version"] = ENGINE_VERSION

    return result
