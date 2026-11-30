import {
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  Database,
  CalendarDays,
  Fingerprint,
  ExternalLink
} from "lucide-react";


function getIndicatorItems(explanation) {
  if (!explanation) {
    return [];
  }

  const text = String(explanation);

  if (
    text.startsWith(
      "URLHAUS THREAT INTELLIGENCE MATCH."
    )
  ) {
    const match = text.match(
      /^(.+?) Existing heuristic analysis: (.*)$/s
    );

    if (match) {
      const intelligenceDetails = match[1];
      const heuristicDetails = match[2];

      return [
        intelligenceDetails,
        ...heuristicDetails
          .split(/(?<=\.)\s+(?=The |This |Inspect )/)
          .filter(Boolean)
      ];
    }
  }

  return [text];
}


function getInterpretation(result) {
  if (!result) {
    return "";
  }

  const explanation = String(
    result.explanation || ""
  );

  if (
    result.threat_intelligence?.matched ||
    explanation.startsWith(
      "URLHAUS THREAT INTELLIGENCE MATCH."
    )
  ) {
    return (
      "This exact URL appears in CyberTrace's stored " +
      "URLhaus malicious URL intelligence. Treat it as " +
      "high risk. Do not visit the destination, download " +
      "files, or enter sensitive information. The source " +
      "status is based on stored reports, not a live check."
    );
  }

  if (
    result.threat_category === "invalid_url" ||
    result.threat_category === "invalid_input"
  ) {
    return (
      result.summary ||
      "The submitted URL could not be analyzed."
    );
  }

  if (Number(result.risk_score) >= 60) {
    return (
      "Several URL characteristics warrant careful " +
      "review. This is a heuristic assessment, not " +
      "confirmation that the destination is malicious."
    );
  }

  if (Number(result.risk_score) >= 30) {
    return (
      "Some potentially suspicious URL characteristics " +
      "were found. Verify the destination independently " +
      "before trusting it."
    );
  }

  return (
    "This preliminary scan found few or no configured " +
    "warning signs. It does not establish that the URL " +
    "is safe."
  );
}


function formatThreatType(value) {
  if (!value) {
    return "Not specified";
  }

  return String(value)
    .replace(/_/g, " ")
    .replace(/\b\w/g, (character) =>
      character.toUpperCase()
    );
}


function formatFirstSeen(value) {
  if (!value) {
    return "Not available";
  }

  const normalized = String(value)
    .trim()
    .replace(" ", "T");

  const date = new Date(normalized);

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return date.toLocaleString("en-IN", {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: "Asia/Kolkata"
  });
}


function getSafeReference(value) {
  if (!value) {
    return null;
  }

  try {
    const url = new URL(String(value));

    if (
      url.protocol === "https:" &&
      url.hostname === "urlhaus.abuse.ch" &&
      /^\/url\/\d+\/?$/.test(url.pathname)
    ) {
      return url.href;
    }
  } catch {
    return null;
  }

  return null;
}


function ThreatIntelligenceCard({ intelligence }) {
  if (!intelligence?.matched) {
    return null;
  }

  const sourceReference = getSafeReference(
    intelligence.source_reference
  );

  return (
    <article className="result-card explanation-card">

      <div className="card-overline">
        THREAT INTELLIGENCE DETAILS
      </div>

      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: "12px",
          marginTop: "16px",
          marginBottom: "20px"
        }}
      >
        <Database size={24} />

        <div>
          <strong>
            Stored Threat Intelligence Match
          </strong>

          <p
            style={{
              marginTop: "5px",
              marginBottom: 0,
              fontSize: "13px",
              opacity: 0.75
            }}
          >
            Exact match against a stored
            malicious URL indicator.
          </p>
        </div>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns:
            "repeat(auto-fit, minmax(180px, 1fr))",
          gap: "12px"
        }}
      >

        <div className="indicator-item">
          <div>
            <small>
              INTELLIGENCE SOURCE
            </small>

            <p>
              <strong>
                {intelligence.source || "Unknown"}
              </strong>
            </p>
          </div>
        </div>

        <div className="indicator-item">
          <div>
            <small>
              REPORTED THREAT TYPE
            </small>

            <p>
              <strong>
                {formatThreatType(
                  intelligence.threat_type
                )}
              </strong>
            </p>
          </div>
        </div>

        <div className="indicator-item">
          <div>
            <small>
              LAST STORED STATUS
            </small>

            <p>
              <strong>
                {intelligence.status || "Unknown"}
              </strong>
            </p>
          </div>
        </div>

        <div className="indicator-item">
          <div>
            <small>
              DETECTION METHOD
            </small>

            <p>
              <strong>
                {intelligence.detection_method ===
                "exact_url_match"
                  ? "Exact URL Match"
                  : intelligence.detection_method ||
                    "Unknown"}
              </strong>
            </p>
          </div>
        </div>

        <div className="indicator-item">
          <CalendarDays size={18} />

          <div>
            <small>
              FIRST SEEN
            </small>

            <p>
              <strong>
                {formatFirstSeen(
                  intelligence.first_seen
                )}
              </strong>
            </p>
          </div>
        </div>

        <div className="indicator-item">
          <Fingerprint size={18} />

          <div>
            <small>
              INDICATOR TYPE
            </small>

            <p>
              <strong>
                {String(
                  intelligence.indicator_type ||
                    "url"
                ).toUpperCase()}
              </strong>
            </p>
          </div>
        </div>

      </div>

      {sourceReference && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            marginTop: "18px",
            flexWrap: "wrap"
          }}
        >
          <ExternalLink size={18} />

          <a
            href={sourceReference}
            target="_blank"
            rel="noopener noreferrer"
          >
            View URLhaus Threat Report
          </a>
        </div>
      )}

      <div
        className="guidance-note"
        style={{
          marginTop: "18px"
        }}
      >
        <ShieldCheck size={19} />

        <div>
          <strong>
            Intelligence data notice
          </strong>

          <p>
            This match comes from CyberTrace's
            stored URLhaus intelligence records.
            The reported status is historical
            source data, not a live connectivity
            check of the destination.
            Do not visit the suspicious URL.
          </p>
        </div>
      </div>

    </article>
  );
}


export default function ScanResultDetails({ result }) {
  const indicators = getIndicatorItems(
    result?.explanation
  );

  return (
    <>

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
                  {indicator}
                </span>
              </div>
            ))
          ) : (
            <div className="empty-indicators">

              <CheckCircle2 size={25} />

              <strong>
                No configured indicators detected
              </strong>

              <p>
                This does not establish that the URL
                is safe.
              </p>

            </div>
          )}

        </div>
      </article>


      <article className="result-card explanation-card">

        <div className="card-overline">
          WHAT THIS MEANS
        </div>

        <p className="explanation-text">
          {getInterpretation(result)}
        </p>

        <div className="guidance-note">

          <ShieldCheck size={19} />

          <div>
            <strong>
              Protect yourself
            </strong>

            <p>
              Avoid entering passwords, OTPs,
              or payment details into links
              you do not trust.
              Verify the domain independently.
            </p>
          </div>

        </div>

      </article>


      <ThreatIntelligenceCard
        intelligence={result?.threat_intelligence}
      />

    </>
  );
}