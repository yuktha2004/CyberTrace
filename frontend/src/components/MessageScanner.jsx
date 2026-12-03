import { scannerFetch, localMessage } from "../services/fallbackIntegration";
import { useState } from "react";

import {
  Mail,
  MessageSquare,
  MessageCircle,
  ShieldCheck,
  ShieldAlert,
  Search,
  Radar,
  LoaderCircle,
  AlertTriangle,
  CheckCircle2,
  LockKeyhole,
  Clock3,
  ExternalLink,
  RefreshCw
} from "lucide-react";

import { API_URL } from "../config/api";

const CHANNELS = {
  email: {
    name: "Email",
    icon: Mail,
    description:
      "Analyze suspicious emails for phishing, impersonation and fraud.",
    placeholder:
      "Paste the suspicious email content here..."
  },

  sms: {
    name: "SMS",
    icon: MessageSquare,
    description:
      "Detect suspicious text messages, fraudulent links and smishing indicators.",
    placeholder:
      "Paste the suspicious SMS message here..."
  },

  whatsapp: {
    name: "WhatsApp",
    icon: MessageCircle,
    description:
      "Identify suspicious WhatsApp messages, job scams and fraudulent offers.",
    placeholder:
      "Paste the suspicious WhatsApp message here..."
  }
};

const fieldStyle = {
  width: "100%",
  boxSizing: "border-box",
  padding: "13px 15px",
  border: "1px solid rgba(148,163,184,0.25)",
  borderRadius: "10px",
  background: "rgba(15,23,42,0.65)",
  color: "#e2e8f0",
  fontFamily: "inherit",
  fontSize: "14px",
  lineHeight: 1.7
};

function formatTime(value) {
  if (!value) return "Time unavailable";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? "Time unavailable"
    : date.toLocaleString("en-IN", {
        dateStyle: "medium",
        timeStyle: "short"
      });
}

function formatLabel(value) {
  return String(value || "Unknown")
    .replaceAll("_", " ")
    .replace(/\b\w/g, letter =>
      letter.toUpperCase()
    );
}

function getRiskDetails(score) {
  if (score >= 60) {
    return {
      label: "HIGH SUSPICION",
      className: "high",
      color: "#f87171"
    };
  }

  if (score >= 30) {
    return {
      label: "MODERATE SUSPICION",
      className: "medium",
      color: "#f59e0b"
    };
  }

  if (score > 0) {
    return {
      label: "LOW SUSPICION",
      className: "low",
      color: "#38bdf8"
    };
  }

  return {
    label: "NO INDICATORS DETECTED",
    className: "none",
    color: "#34d399"
  };
}

function RiskBreakdown({ label, value, color }) {
  const numericValue = Math.max(
    0,
    Math.min(100, Number(value) || 0)
  );

  return (
    <div style={{ marginBottom: "18px" }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          gap: "12px",
          marginBottom: "8px",
          fontSize: "13px"
        }}
      >
        <span style={{ color: "#94a3b8" }}>
          {label}
        </span>

        <strong style={{ color }}>
          {numericValue}/100
        </strong>
      </div>

      <div
        style={{
          height: "7px",
          background: "rgba(148,163,184,0.12)",
          borderRadius: "10px",
          overflow: "hidden"
        }}
      >
        <div
          style={{
            width: `${numericValue}%`,
            height: "100%",
            background: color,
            borderRadius: "10px",
            transition: "width 0.4s ease"
          }}
        />
      </div>
    </div>
  );
}

/*
 * CyberTrace Multi-Channel Message Scanner
 *
 * Supports Email, SMS and WhatsApp analysis.
 *
 * hideChannelSelector:
 * Allows the parent application to manage channel
 * selection without displaying duplicate cards.
 *
 * onLoadingChange:
 * Notifies the parent when analysis starts or ends.
 */

export default function MessageScanner({
  token,
  currentUser,
  onLogout,
  onScanComplete,
  initialChannel = "email",
  hideChannelSelector = false,
  onLoadingChange,
  externalLoading = false
}) {
  const [channel, setChannel] = useState(
    CHANNELS[initialChannel]
      ? initialChannel
      : "email"
  );

  const [sender, setSender] = useState("");
  const [subject, setSubject] = useState("");
  const [content, setContent] = useState("");

  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const busy = loading || externalLoading;

  const selectedChannel = CHANNELS[channel];
  const ChannelIcon = selectedChannel.icon;

  /*
   * Standalone channel selection
   */

  function changeChannel(nextChannel) {
    if (
      busy ||
      hideChannelSelector ||
      nextChannel === channel ||
      !CHANNELS[nextChannel]
    ) {
      return;
    }

    setChannel(nextChannel);
    setSender("");
    setSubject("");
    setContent("");
    setResult(null);
    setError("");
  }

  /*
   * Reset current scanner
   */

  function resetScanner() {
    if (busy) return;

    setSender("");
    setSubject("");
    setContent("");
    setResult(null);
    setError("");
  }

  /*
   * API response validation
   */

  async function checkResponse(response, fallback) {
    if (response.status === 401) {
      onLogout?.();

      throw new Error(
        "Your session expired. Please sign in again."
      );
    }

    if (!response.ok) {
      let message = fallback;

      try {
        const data = await response.json();

        if (typeof data.detail === "string") {
          message = data.detail;
        }
      } catch {
        // Use the fallback error message.
      }

      throw new Error(message);
    }

    return response.json();
  }

  /*
   * Submit and analyze message evidence
   */

  async function scanMessage(event) {
    event.preventDefault();

    if (busy) return;

    const message = content.trim();

    if (!message) {
      setError(
        "Paste a message before starting the analysis."
      );
      return;
    }

    if (message.length > 50000) {
      setError(
        "Message content cannot exceed 50,000 characters."
      );
      return;
    }

    if (!token || !currentUser?.id) {
      setError(
        "Please sign in before submitting a message."
      );
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      // Notify the parent application.
      onLoadingChange?.(true);

      const headers = {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`
      };

      const payload = {
        user_id: currentUser.id,
        evidence_type: channel,

        title:
          channel === "email"
            ? subject.trim()
            : `${selectedChannel.name} Scanner Submission`,

        content: message,

        source:
          channel === "email"
            ? sender.trim()
            : `CyberTrace ${selectedChannel.name} Scanner`
      };

      const evidenceResponse = await scannerFetch(
        `${API_URL}/api/evidence/`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(payload)
        }
      );

      const evidence = await checkResponse(
        evidenceResponse,
        "Could not submit message evidence."
      );

      const analysisResponse = await scannerFetch(
        `${API_URL}/api/analysis/analyze-message/${evidence.id}`,
        {
          method: "POST",
          headers
        }
      );

      const analysis = await checkResponse(
        analysisResponse,
        "Message analysis failed."
      );

      setResult({
        ...analysis,

        scannedAt:
          evidence.submitted_at ||
          new Date().toISOString()
      });

      try {
        await onScanComplete?.();
      } catch {
        // The completed analysis remains available
        // even if refreshing scan history fails.
      }
    } catch (err) {
      if (err.fallbackAllowed &&
          localStorage.getItem("cybertrace_token") === token) {
        try {
          setResult(localMessage(
            message, channel, sender, subject
          ));
          return;
        } catch (localError) {
          setError(localError.message);
          return;
        }
      }

      setError(
        err.message ||
          "Could not connect to CyberTrace backend."
      );
    } finally {
      setLoading(false);

      // Release the parent scanner selection lock.
      onLoadingChange?.(false);
    }
  }

  /*
   * Analysis result helpers
   */

  const score =
    result?.risk_score == null
      ? null
      : Number(result.risk_score);

  const risk = getRiskDetails(score ?? 0);

  const details = result?.message_analysis || {};

  const matchedRules = Array.isArray(
    details.matched_rules
  )
    ? details.matched_rules
    : [];

  const indicators = Array.isArray(
    details.indicators
  )
    ? details.indicators
    : [];

  const detectedCategories = Array.isArray(
    details.detected_categories
  )
    ? details.detected_categories
    : [];

  const intelligenceMatches = Array.isArray(
    result?.threat_intelligence_matches
  )
    ? result.threat_intelligence_matches
    : [];

  const urlResults = Array.isArray(
    details.url_results
  )
    ? details.url_results
    : [];

  return (
    <>
      {/* Page heading */}

      <section className="page-heading">
        <div>
          <div className="eyebrow">
            <Radar size={15} />
            MULTI-CHANNEL THREAT ANALYSIS
          </div>

          <h1>
            Think before you{" "}
            <span>trust.</span>
          </h1>

          <p className="page-description">
            Analyze suspicious emails, SMS and
            WhatsApp messages using explainable
            security indicators.
          </p>
        </div>

        <div className="scanner-badge">
          <ShieldCheck size={17} />
          Preliminary Message Analysis
        </div>
      </section>

      {/* Optional standalone scanner channel selection */}

      {!hideChannelSelector && (
        <div
          style={{
            display: "grid",
            gridTemplateColumns:
              "repeat(auto-fit, minmax(180px, 1fr))",
            gap: "14px",
            marginBottom: "22px"
          }}
        >
          {Object.entries(CHANNELS).map(
            ([key, item]) => {
              const Icon = item.icon;
              const active = channel === key;

              return (
                <button
                  key={key}
                  type="button"
                  disabled={busy}
                  aria-pressed={active}
                  onClick={() => changeChannel(key)}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "12px",
                    padding: "18px",
                    textAlign: "left",
                    borderRadius: "12px",

                    border: active
                      ? "1px solid #38bdf8"
                      : "1px solid rgba(148,163,184,0.2)",

                    background: active
                      ? "rgba(56,189,248,0.1)"
                      : "rgba(15,23,42,0.6)",

                    color: active
                      ? "#38bdf8"
                      : "#94a3b8",

                    cursor: busy
                      ? "not-allowed"
                      : "pointer",

                    fontFamily: "inherit"
                  }}
                >
                  <Icon size={23} />

                  <div>
                    <strong
                      style={{
                        display: "block",
                        fontSize: "14px"
                      }}
                    >
                      {item.name} Scanner
                    </strong>

                    <small
                      style={{
                        display: "block",
                        marginTop: "5px",
                        fontSize: "11px"
                      }}
                    >
                      {active
                        ? "SELECTED CHANNEL"
                        : "SELECT CHANNEL"}
                    </small>
                  </div>
                </button>
              );
            }
          )}
        </div>
      )}

      {/* Message submission form */}

      <section className="scanner-card">
        <div className="section-heading">
          <div className="section-icon">
            <ChannelIcon size={20} />
          </div>

          <div>
            <h2>
              {selectedChannel.name} Security Scanner
            </h2>

            <p>{selectedChannel.description}</p>
          </div>
        </div>

        <form onSubmit={scanMessage}>
          {channel === "email" && (
            <div
              style={{
                display: "grid",
                gridTemplateColumns:
                  "repeat(auto-fit, minmax(220px, 1fr))",
                gap: "16px",
                marginBottom: "18px"
              }}
            >
              <div>
                <label
                  className="field-label"
                  htmlFor="message-sender"
                >
                  SENDER EMAIL (OPTIONAL)
                </label>

                <input
                  id="message-sender"
                  type="text"
                  value={sender}
                  maxLength={100}
                  disabled={busy}
                  autoComplete="off"
                  placeholder="sender@example.com"
                  onChange={event =>
                    setSender(event.target.value)
                  }
                  style={fieldStyle}
                />
              </div>

              <div>
                <label
                  className="field-label"
                  htmlFor="message-subject"
                >
                  EMAIL SUBJECT (OPTIONAL)
                </label>

                <input
                  id="message-subject"
                  type="text"
                  value={subject}
                  maxLength={200}
                  disabled={busy}
                  autoComplete="off"
                  placeholder="Enter email subject"
                  onChange={event =>
                    setSubject(event.target.value)
                  }
                  style={fieldStyle}
                />
              </div>
            </div>
          )}

          <label
            className="field-label"
            htmlFor="message-content"
          >
            {selectedChannel.name.toUpperCase()} CONTENT
          </label>

          <textarea
            id="message-content"
            value={content}
            disabled={busy}
            maxLength={50000}
            placeholder={selectedChannel.placeholder}
            onChange={event =>
              setContent(event.target.value)
            }
            style={{
              ...fieldStyle,
              minHeight: "200px",
              resize: "vertical"
            }}
          />

          <div
            style={{
              display: "flex",
              justifyContent: "flex-end",
              marginTop: "7px",
              color: "#94a3b8",
              fontSize: "11px"
            }}
          >
            {content.length.toLocaleString()} / 50,000
            characters
          </div>

          <div
            className="input-hint"
            style={{
              marginTop: "12px",
              lineHeight: 1.7
            }}
          >
            <LockKeyhole size={15} />

            <span>
              Analysis uses submitted text and stored
              threat intelligence. It does not open
              links, access private accounts or inspect
              actual attachments.
            </span>
          </div>

          <div
            style={{
              marginTop: "12px",
              padding: "12px",
              borderRadius: "8px",
              background: "rgba(245,158,11,0.06)",
              border:
                "1px solid rgba(245,158,11,0.18)",
              color: "#cbd5e1",
              fontSize: "12px",
              lineHeight: 1.7
            }}
          >
            Submitted messages are saved in your
            CyberTrace scan history. Remove passwords,
            OTPs, financial details and unnecessary
            personal information before submitting.
          </div>

          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              gap: "12px",
              marginTop: "20px"
            }}
          >
            <button
              className="scan-button"
              type="submit"
              disabled={busy}
            >
              {busy ? (
                <LoaderCircle
                  className="spin"
                  size={18}
                />
              ) : (
                <Search size={18} />
              )}

              {busy
                ? "Analyzing..."
                : `Analyze ${selectedChannel.name}`}
            </button>

            <button
              className="scan-button"
              type="button"
              disabled={busy}
              onClick={resetScanner}
              style={{
                background: "transparent",
                border:
                  "1px solid rgba(148,163,184,0.25)",
                color: "#94a3b8"
              }}
            >
              <RefreshCw size={16} />
              Clear
            </button>
          </div>
        </form>

        {error && (
          <div
            className="error-message"
            role="alert"
          >
            <AlertTriangle size={18} />
            {error}
          </div>
        )}
      </section>

      {/* Analysis results */}

      {result && score !== null ? (
        <section className="results-section">
          <div className="results-heading">
            <div>
              <div className="eyebrow">
                ANALYSIS COMPLETE
              </div>

              <h2>
                {selectedChannel.name} security assessment
              </h2>
            </div>

            <span className="result-time">
              <Clock3 size={14} />
              {formatTime(result.scannedAt)}
            </span>
          </div>

          <div className="results-grid">
            {/* Overall risk score */}

            <article className="result-card score-card">
              <div className="card-overline">
                PRELIMINARY RISK SCORE
              </div>

              <div className="score-display">
                <div
                  className="score-ring"
                  style={{
                    "--score-angle": `${
                      Math.max(
                        0,
                        Math.min(100, score)
                      ) * 3.6
                    }deg`
                  }}
                >
                  <div className="score-inner">
                    <strong>{score}</strong>
                    <span> / 100</span>
                  </div>
                </div>

                <div className="score-description">
                  <span
                    className={
                      `risk-label risk-${risk.className}`
                    }
                  >
                    {risk.label}
                  </span>

                  <p>
                    {result.summary ||
                      "Message analysis completed."}
                  </p>
                </div>
              </div>

              <div className="score-disclaimer">
                This heuristic score is not a
                probability of maliciousness.
              </div>
            </article>

            {/* Risk breakdown */}

            <article className="result-card">
              <div className="card-overline">
                RISK BREAKDOWN
              </div>

              <div style={{ marginTop: "20px" }}>
                <RiskBreakdown
                  label="Message content"
                  value={details.message_risk_score}
                  color="#f59e0b"
                />

                <RiskBreakdown
                  label="Extracted URL indicators"
                  value={details.url_risk_score}
                  color="#38bdf8"
                />

                {channel === "email" && (
                  <RiskBreakdown
                    label="Sender indicators"
                    value={details.sender_risk_score}
                    color="#a78bfa"
                  />
                )}
              </div>

              <p
                style={{
                  fontSize: "11px",
                  color: "#94a3b8",
                  lineHeight: 1.7
                }}
              >
                Individual heuristic scores are
                combined and capped at 100.
                Stored URLhaus matches can increase
                the overall score to at least 90.
              </p>
            </article>

            {/* Detected indicators */}

            <article className="result-card">
              <div className="card-overline">
                DETECTED INDICATORS
              </div>

              <div className="indicator-list">
                {indicators.length > 0 ? (
                  indicators.map((indicator, index) => (
                    <div
                      className="indicator-item"
                      key={index}
                    >
                      <ShieldAlert size={18} />

                      <span>
                        {String(indicator)}
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="empty-indicators">
                    <CheckCircle2 size={25} />

                    <strong>
                      No configured message indicators
                      detected
                    </strong>

                    <p>
                      This does not establish that
                      the message is safe.
                    </p>
                  </div>
                )}
              </div>
            </article>

            {/* Scam categories */}

            <article className="result-card">
              <div className="card-overline">
                DETECTED SCAM CATEGORIES
              </div>

              {detectedCategories.length > 0 ? (
                <div
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    gap: "8px",
                    marginTop: "18px"
                  }}
                >
                  {detectedCategories.map(
                    (category, index) => (
                      <span
                        key={index}
                        style={{
                          padding: "7px 10px",
                          borderRadius: "6px",
                          background:
                            "rgba(245,158,11,0.1)",
                          border:
                            "1px solid rgba(245,158,11,0.25)",
                          color: "#fbbf24",
                          fontSize: "12px"
                        }}
                      >
                        {formatLabel(category)}
                      </span>
                    )
                  )}
                </div>
              ) : (
                <p
                  style={{
                    color: "#94a3b8",
                    marginTop: "18px",
                    fontSize: "13px"
                  }}
                >
                  No configured scam categories
                  detected.
                </p>
              )}

              {matchedRules.length > 0 && (
                <div style={{ marginTop: "20px" }}>
                  {matchedRules.map((rule, index) => (
                    <div
                      key={index}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        gap: "12px",
                        padding: "11px 0",
                        borderBottom:
                          "1px solid rgba(148,163,184,0.1)",
                        fontSize: "12px"
                      }}
                    >
                      <span style={{ color: "#cbd5e1" }}>
                        {rule.label ||
                          formatLabel(rule.category)}
                      </span>

                      <strong style={{ color: "#f59e0b" }}>
                        +{rule.weight ?? 0}
                      </strong>
                    </div>
                  ))}
                </div>
              )}
            </article>

            {/* Extracted URL analysis */}

            <article className="result-card">
              <div className="card-overline">
                EMBEDDED URL ANALYSIS
              </div>

              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "1fr 1fr",
                  gap: "12px",
                  marginTop: "18px"
                }}
              >
                <div>
                  <small style={{ color: "#94a3b8" }}>
                    URLs detected
                  </small>

                  <strong
                    style={{
                      display: "block",
                      fontSize: "28px",
                      marginTop: "5px",
                      color: "#38bdf8"
                    }}
                  >
                    {details.url_count ?? 0}
                  </strong>
                </div>

                <div>
                  <small style={{ color: "#94a3b8" }}>
                    URLs analyzed
                  </small>

                  <strong
                    style={{
                      display: "block",
                      fontSize: "28px",
                      marginTop: "5px",
                      color: "#38bdf8"
                    }}
                  >
                    {details.analyzed_url_count ?? 0}
                  </strong>
                </div>
              </div>

              {urlResults.map((item, index) => (
                <div
                  key={index}
                  style={{
                    padding: "12px",
                    marginTop: "12px",
                    borderRadius: "8px",
                    border:
                      "1px solid rgba(148,163,184,0.15)",
                    overflowWrap: "anywhere"
                  }}
                >
                  <strong style={{ fontSize: "13px" }}>
                    Extracted URL #{index + 1}
                  </strong>

                  <p
                    style={{
                      color: "#94a3b8",
                      fontSize: "12px",
                      lineHeight: 1.7
                    }}
                  >
                    {item.summary ||
                      item.explanation ||
                      "URL indicators evaluated."}
                  </p>

                  <span
                    style={{
                      color: getRiskDetails(
                        Number(item.risk_score) || 0
                      ).color,
                      fontSize: "12px",
                      fontWeight: 700
                    }}
                  >
                    Risk: {item.risk_score ?? 0}/100
                  </span>
                </div>
              ))}

              {details.analysis_limited && (
                <div
                  style={{
                    marginTop: "15px",
                    color: "#fbbf24",
                    fontSize: "12px"
                  }}
                >
                  Analysis limits were reached.
                  Some URL candidates may not have
                  been evaluated.
                </div>
              )}
            </article>

            {/* URLhaus intelligence */}

            <article className="result-card">
              <div className="card-overline">
                URLHAUS THREAT INTELLIGENCE
              </div>

              {intelligenceMatches.length > 0 ? (
                <>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "10px",
                      color: "#f87171",
                      marginTop: "18px",
                      fontSize: "13px",
                      fontWeight: 700
                    }}
                  >
                    <ShieldAlert size={21} />

                    {intelligenceMatches.length}{" "}
                    EXACT URL MATCH(ES)
                  </div>

                  {intelligenceMatches.map(
                    (match, index) => (
                      <div
                        key={index}
                        style={{
                          padding: "14px",
                          marginTop: "14px",
                          borderRadius: "8px",
                          background:
                            "rgba(239,68,68,0.06)",
                          border:
                            "1px solid rgba(239,68,68,0.2)",
                          overflowWrap: "anywhere"
                        }}
                      >
                        <strong
                          style={{
                            color: "#fca5a5",
                            fontSize: "12px"
                          }}
                        >
                          {match.url ||
                            "Matched URL"}
                        </strong>

                        <p
                          style={{
                            color: "#cbd5e1",
                            fontSize: "12px"
                          }}
                        >
                          Threat:{" "}
                          {formatLabel(match.threat_type)}
                        </p>

                        <p
                          style={{
                            color: "#94a3b8",
                            fontSize: "12px"
                          }}
                        >
                          Source: URLhaus
                        </p>

                        <p
                          style={{
                            color: "#94a3b8",
                            fontSize: "12px"
                          }}
                        >
                          Reported status:{" "}
                          {match.status || "Unknown"}
                        </p>

                        <p
                          style={{
                            color: "#94a3b8",
                            fontSize: "12px"
                          }}
                        >
                          First reported:{" "}
                          {formatTime(match.first_seen)}
                        </p>

                        {match.source_reference &&
                          /^https:\/\/urlhaus\.abuse\.ch\/url\/\d+\/?$/.test(
                            match.source_reference
                          ) && (
                            <a
                              href={match.source_reference}
                              target="_blank"
                              rel="noopener noreferrer"
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "6px",
                                color: "#38bdf8",
                                fontSize: "12px",
                                textDecoration: "none"
                              }}
                            >
                              View URLhaus report
                              <ExternalLink size={13} />
                            </a>
                          )}
                      </div>
                    )
                  )}
                </>
              ) : (
                <div className="empty-indicators">
                  <ShieldCheck size={25} />

                  <strong>
                    {result.analysis_mode === "browser" ? "URLhaus was not checked. No reputation conclusion is available." : "No stored exact URLhaus matches"}
                  </strong>

                  <p>
                    Absence of a match does not
                    establish that a URL or message
                    is safe.
                  </p>
                </div>
              )}

              <p
                style={{
                  color: "#94a3b8",
                  fontSize: "11px",
                  lineHeight: 1.7,
                  marginTop: "15px"
                }}
              >
                Matches use stored URLhaus reports.
                Reported statuses are not fresh
                connectivity checks.
              </p>
            </article>

            {/* Sender analysis */}

            {channel === "email" &&
              details.sender_analysis && (
                <article className="result-card">
                  <div className="card-overline">
                    EMAIL SENDER ANALYSIS
                  </div>

                  <div style={{ marginTop: "16px" }}>
                    <RiskBreakdown
                      label="Sender risk score"
                      value={
                        details.sender_analysis.risk_score
                      }
                      color="#a78bfa"
                    />
                  </div>

                  {Array.isArray(
                    details.sender_analysis.indicators
                  ) &&
                    details.sender_analysis.indicators.map(
                      (indicator, index) => (
                        <div
                          className="indicator-item"
                          key={index}
                        >
                          <ShieldAlert size={17} />

                          <span>
                            {String(indicator)}
                          </span>
                        </div>
                      )
                    )}

                  <p
                    style={{
                      color: "#94a3b8",
                      fontSize: "12px",
                      lineHeight: 1.7
                    }}
                  >
                    Sender analysis evaluates supplied
                    sender text. It does not authenticate
                    the sender or verify SPF, DKIM
                    or DMARC records.
                  </p>
                </article>
              )}

            {/* Explanation and safety guidance */}

            <article className="result-card explanation-card">
              <div className="card-overline">
                WHAT THIS MEANS
              </div>

              <p
                className="explanation-text"
                style={{ overflowWrap: "anywhere" }}
              >
                {result.explanation ||
                  result.summary}
              </p>

              {Number(
                details.attachment_reference_count
              ) > 0 && (
                <p
                  style={{
                    color: "#fbbf24",
                    fontSize: "12px",
                    lineHeight: 1.7
                  }}
                >
                  Attachment filename references
                  detected:{" "}
                  {details.attachment_reference_count}.
                  Actual attachment files were not
                  inspected.
                </p>
              )}

              <div className="guidance-note">
                <ShieldCheck size={19} />

                <div>
                  <strong>Protect yourself</strong>

                  <p>
                    Do not share passwords, OTPs or
                    payment details. Avoid opening
                    suspicious links or attachments.
                    Verify unexpected requests through
                    trusted official channels.
                  </p>
                </div>
              </div>
            </article>
          </div>
        </section>
      ) : (
        <section className="empty-state">
          <div className="empty-state-icon">
            <ChannelIcon size={27} />
          </div>

          <h2>
            Your next message scan starts here.
          </h2>

          <p>
            Submit a suspicious{" "}
            {selectedChannel.name} message to
            receive an explainable preliminary
            security assessment.
          </p>

          <div className="empty-state-features">
            <span>
              <CheckCircle2 size={15} />
              Scam indicator checks
            </span>

            <span>
              <CheckCircle2 size={15} />
              URLhaus intelligence
            </span>

            <span>
              <CheckCircle2 size={15} />
              Saved analysis
            </span>
          </div>
        </section>
      )}
    </>
  );
}