
import rules from "./fallbackRules.json";

const category = score =>
  score >= 60 ? "high_suspicion" :
  score >= 30 ? "moderate_suspicion" :
  score > 0 ? "low_suspicion" :
  "no_obvious_indicators";

const matchesDomain = (host, domain) =>
  host === domain || host.endsWith("." + domain);

function result(score, indicators, extra = {}) {
  score = Math.min(100, Math.max(0, score));

  return {
    risk_score: score,
    threat_category: category(score),
    indicators,
    summary: indicators.length
      ? "Local inspection found indicators requiring review."
      : "No configured suspicious indicators detected.",
    explanation: [
      ...indicators,
      "Browser-only heuristic assessment.",
      "Live threat intelligence was not checked.",
      "A low score does not establish safety."
    ].join(" "),
    analysis_mode: "browser",
    engine_version: rules.version + "-browser",
    saved: false,
    ...extra
  };
}

function decode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

// URL ANALYSIS

export function analyzeLocalUrl(input) {
  const value = String(input ?? "").trim();

  if (!value || value.length > rules.limits.url ||
      /[\s\u0000-\u001f\u007f]/.test(value)) {
    throw new Error("Enter a valid URL.");
  }

  let parsed;

  try {
    parsed = new URL(
      value.includes("://")
        ? value
        : "https://" + value
    );
  } catch {
    throw new Error("Invalid URL format.");
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("Only HTTP and HTTPS are supported.");
  }

  const host = parsed.hostname.toLowerCase()
    .replace(/\.$/, "");

  const path = decode(parsed.pathname).toLowerCase();
  const indicators = [];
  let score = 0;

  function add(weight, reason) {
    score += weight;
    indicators.push(reason);
  }

  if (parsed.username || parsed.password)
    add(25, "Embedded URL credentials.");

  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) ||
      host.startsWith("["))
    add(20, "IP address used instead of a domain.");

  if (host.includes("xn--"))
    add(15, "Internationalized domain label.");

  if (host.split(".").length >= 5)
    add(10, "Multiple subdomain labels.");

  if (host.length > 100)
    add(10, "Unusually long hostname.");

  for (const [brand, domains] of
       Object.entries(rules.protected_domains)) {
    if (host.includes(brand) &&
        !domains.some(d => matchesDomain(host, d))) {
      add(25, "Possible brand impersonation: " + brand);
      break;
    }
  }

  if (rules.shortener_domains.includes(host))
    add(10, "Shortened URL hides its destination.");

  if (parsed.protocol === "http:")
    add(10, "Unencrypted HTTP connection.");

  const terms = rules.suspicious_terms.filter(
    term => decode(value).toLowerCase().includes(term)
  );

  if (terms.length)
    add(Math.min(20, terms.length * 4),
        "Sensitive URL terms: " + terms.join(", "));

  if (value.length > 150)
    add(10, "Unusually long URL.");

  if (/%[a-f0-9]{2}/i.test(value))
    add(5, "Percent-encoded URL characters.");

  if (/(?:\?|&)[^=&#]+=[^&#]*@[^&#]*/.test(value))
    add(5, "At-sign inside URL query.");

  if (/\.(pdf|jpg|jpeg|png|docx|xlsx|txt)\.(exe|scr|bat|cmd|apk|js|vbs|lnk|msi)$/.test(path))
    add(30, "Disguised executable filename.");
  else if (rules.suspicious_extensions.some(
    ext => path.endsWith(ext)
  ) || path.endsWith(".lnk"))
    add(15, "Potential executable or script download.");

  if (/%25(?:2f|5c|40|2e)/i.test(value))
    add(10, "Nested URL encoding.");

  if (value.includes("\\"))
    add(20, "Ambiguous backslash characters.");

  if (parsed.port &&
      !["80", "443"].includes(parsed.port))
    add(10, "Non-default network port.");

  return result(score, indicators, {
    url: value
  });
}

// MULTILINGUAL MESSAGE ANALYSIS

const compiledRules = rules.message_rules.map(rule => ({
  ...rule,
  patterns: rule.patterns.map(
    pattern => new RegExp(pattern, "iu")
  )
}));

export function analyzeLocalMessage(
  content,
  channel = "sms",
  sender = "",
  subject = ""
) {
  if (!["email", "sms", "whatsapp"].includes(channel))
    throw new Error("Unsupported message channel.");

  if (typeof content !== "string" ||
      !content.trim() ||
      content.length > rules.limits.message ||
      sender.length > rules.limits.sender ||
      subject.length > rules.limits.subject)
    throw new Error("Invalid message or input length.");

  const combined = subject + "\n" + content;

  const text = combined
    .normalize("NFKC")
    .replace(/[\u200b\u2060\ufeff\u202a-\u202e]/g, "")
    .replace(/\s+/g, " ")
    .toLowerCase()
    .replace(
      /\b(?:never|do not|don't|must not)\s+(?:share|send|provide|reveal|tell|enter)\s+(?:(?:anyone|us)\s+)?(?:your\s+|the\s+)?(?:otp|password|pin|cvv|upi pin)\b/gi,
      " [credential safety warning] "
    )
    .replace(
      /(?:otp|ओटीपी|पिन)\s+(?:किसी को\s+)?(?:मत बताएं|मत भेजें|साझा न करें)/giu,
      " [credential safety warning] "
    )
    .replace(
      /(?:otp|ಒಟಿಪಿ|ಪಿನ್)\s+(?:ಯಾರಿಗೂ\s+)?(?:ಹೇಳಬೇಡಿ|ಕಳುಹಿಸಬೇಡಿ|ಹಂಚಿಕೊಳ್ಳಬೇಡಿ)/giu,
      " [credential safety warning] "
    );

  const indicators = [];
  const categories = new Set();
  const matchedRules = [];

  let messageScore = 0;
  let urlScore = 0;
  let senderScore = 0;
  let limited = false;

  for (const rule of compiledRules) {
    if (rule.patterns.some(pattern => pattern.test(text))) {
      messageScore += rule.weight;
      categories.add(rule.category);
      indicators.push(rule.label);

      matchedRules.push({
        category: rule.category,
        label: rule.label,
        weight: rule.weight,
        matched_terms: []
      });
    }
  }

  const attachments = [...new Set(
    combined.match(
      new RegExp(rules.attachment_pattern, "giu")
    ) || []
  )];

  if (attachments.length) {
    messageScore += 20;
    categories.add("suspicious_attachment");
    indicators.push("Potential executable attachment.");
  }

  const urls = [...new Set(
    (combined.match(
      new RegExp(rules.url_pattern, "giu")
    ) || []).map(url => url.replace(/[.,;!?]+$/, ""))
  )];

  const urlResults = [];

  if (urls.length > rules.limits.extracted_urls)
    limited = true;

  for (const url of urls.slice(
    0, rules.limits.extracted_urls
  )) {
    try {
      const assessment = analyzeLocalUrl(url);
      urlResults.push(assessment);
      urlScore = Math.max(
        urlScore, assessment.risk_score
      );
    } catch {
      limited = true;
    }
  }

  if (urlScore > 0) {
    categories.add("suspicious_url");
    indicators.push("Suspicious embedded URL.");
  }

  if (channel === "email" && sender.trim()) {
    const address = (
      sender.match(/<([^<>]+)>/)?.[1] || sender
    ).trim().toLowerCase();

    if (!/^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$/.test(address)) {
      senderScore += 10;
      indicators.push("Unrecognized sender address.");
    } else {
      const domain = address.split("@").pop();

      for (const [brand, domains] of
           Object.entries(rules.email_brand_domains)) {
        if (sender.toLowerCase().includes(brand) &&
            !domains.some(d => matchesDomain(domain, d))) {
          senderScore += 20;
          indicators.push("Possible sender impersonation.");
          break;
        }
      }

      if (rules.free_email_domains.includes(domain) &&
          /official|security|bank|support|verification|helpdesk|customer care/i.test(sender)) {
        senderScore += 15;
        indicators.push("Official identity using free email.");
      }

      if (domain.includes("xn--")) {
        senderScore += 15;
        indicators.push("Internationalized sender domain.");
      }
    }
  }

  senderScore = Math.min(40, senderScore);

  const has = name => categories.has(name);

  function bonus(weight, label) {
    messageScore += weight;
    indicators.push(label);
  }

  if (has("credential_request") &&
      ["urgency", "account_threat", "banking_kyc",
       "phishing", "suspicious_url"].some(has))
    bonus(20, "Credential request combined with pressure.");

  if (has("job_scam") && has("payment_request"))
    bonus(15, "Recruitment combined with payment request.");

  if (has("remote_access") && has("credential_request"))
    bonus(20, "Remote access combined with credential request.");

  if (has("account_threat") && has("payment_request"))
    bonus(20, "Threatening language combined with payment.");

  if (has("reward_scam") && has("payment_request"))
    bonus(15, "Unexpected reward combined with advance payment.");

  if (has("impersonation") && has("account_threat"))
    bonus(15, "Authority impersonation combined with threats.");

  if (limited)
    indicators.push("Some URL candidates were not fully analyzed.");

  messageScore = Math.min(100, messageScore);

  return result(
    messageScore + urlScore + senderScore,
    indicators,
    {
      channel,
      detected_categories: [...categories],
      matched_rules: matchedRules,
      message_risk_score: messageScore,
      url_risk_score: urlScore,
      sender_risk_score: senderScore,
      url_count: urls.length,
      url_results: urlResults,
      analyzed_url_count: urlResults.length,
      attachment_references: attachments,
      analysis_limited: limited
    }
  );
}

// BASIC LOCAL FILE INSPECTION

export async function analyzeLocalFile(file) {
  if (!file || file.size > 10 * 1024 * 1024)
    throw new Error("Select a file no larger than 10 MB.");

  const bytes = await file.arrayBuffer();
  const header = new Uint8Array(bytes, 0,
    Math.min(bytes.byteLength, 16));

  const name = file.name.toLowerCase();
  const indicators = [];
  const fileIndicators = [];
  let score = 0;

  const add = (weight, reason) => {
    score += weight;
    indicators.push(reason);
    fileIndicators.push({
      code: "local_" + fileIndicators.length,
      description: reason,
      weight
    });
  };

  if (/\.(exe|scr|bat|cmd|msi|apk|js|vbs|ps1|lnk|com|hta|jar)$/.test(name))
    add(25, "Potential executable or script extension.");

  if (/\.(docm|xlsm|pptm)$/.test(name))
    add(15, "Macro-enabled document.");

  if (/\.(pdf|jpg|jpeg|png|docx|xlsx|txt)\.(exe|scr|bat|cmd|apk|js|vbs|lnk|msi)$/.test(name))
    add(30, "Suspicious double extension.");

  if (/[\u200b\u202a-\u202e\u2060\ufeff]/.test(name))
    add(20, "Invisible filename formatting characters.");

  if (header[0] === 0x4d && header[1] === 0x5a) {
    add(35, "Windows executable signature.");

    if (!/\.(exe|dll|scr|com)$/.test(name))
      add(30, "Executable signature and filename mismatch.");
  }

  if (header[0] === 0x50 && header[1] === 0x4b)
    indicators.push(
      "ZIP-based content detected. Archive contents were not inspected."
    );

  let sha256 = null;

  if (globalThis.crypto?.subtle) {
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    sha256 = Array.from(new Uint8Array(digest))
      .map(byte => byte.toString(16).padStart(2, "0"))
      .join("");
  }

  return result(score, indicators, {
    filename: file.name,
    file_indicators: fileIndicators,
    size: file.size,
    sha256,
    analysis_limited: true,
    limitations: [
      "No antivirus or malware execution.",
      "No archive member inspection.",
      "No live hash reputation lookup."
    ]
  });
}
