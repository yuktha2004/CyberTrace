
import { useEffect, useState } from "react";
import { Activity, ExternalLink, RadioTower } from "lucide-react";

import { API_URL } from "../config/api";

function formatDate(value) {
  if (!value) return "Unknown";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return "Unknown";
  }

  return date.toLocaleString("en-IN", {
    dateStyle: "medium",
    timeStyle: "short"
  });
}

export default function URLhausIntelligence({ token }) {
  const [overview, setOverview] = useState(null);
  const [status, setStatus] = useState("connecting");

  useEffect(() => {
    let active = true;

    async function loadIntelligence() {
      try {
        const response = await fetch(
          `${API_URL}/api/intelligence/overview`,
          {
            headers: token
              ? { Authorization: `Bearer ${token}` }
              : {},
            cache: "no-store"
          }
        );

        if (!response.ok) {
          throw new Error("Intelligence API unavailable");
        }

        const data = await response.json();

        if (!active) return;

        setOverview(data);
        setStatus("connected");
      } catch (error) {
        if (active) {
          setStatus("unavailable");
        }
      }
    }

    loadIntelligence();

    const interval = window.setInterval(
      loadIntelligence,
      60000
    );

    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [token]);

  const threats = Array.isArray(overview?.recent_threats)
    ? overview.recent_threats
    : [];

  return (
    <section className="monitor-feed">
      <div className="monitor-feed-title">
        <Activity size={14} />
        LATEST URLHAUS INTELLIGENCE
      </div>

      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          gap: "10px",
          marginBottom: "16px"
        }}
      >
        <span className="monitor-status">
          <RadioTower size={14} />
          {status === "connected"
            ? "FEED CONNECTED"
            : status === "connecting"
              ? "CONNECTING"
              : "FEED UNAVAILABLE"}
        </span>

        <span>Reported online: {overview?.online_indicators ?? "—"}</span>

        <span>Reported offline: {overview?.offline_indicators ?? "—"}</span>
      </div>

      {threats.length > 0 ? (
        <div
          style={{
            display: "grid",
            gap: "12px",
            maxHeight: "400px",
            overflowY: "auto"
          }}
        >
          {threats.map(threat => (
            <article
              className="monitor-event"
              key={threat.id}
              style={{
                display: "block",
                overflowWrap: "anywhere"
              }}
            >
              <div>
                <strong>
                  {threat.indicator_value}
                </strong>

                <small style={{ display: "block", marginTop: "6px" }}>
                  {threat.threat_type?.replaceAll("_", " ") ||
                    "Reported malicious URL"}
                  {" · "}
                  {formatDate(threat.first_seen)}
                </small>

                <small style={{ display: "block", marginTop: "4px" }}>
                  Last reported status: {threat.status || "Unknown"}
                </small>

                {threat.source_reference && (
                  <a
                    href={threat.source_reference}
                    target="_blank"
                    rel="noopener noreferrer"
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "5px",
                      marginTop: "7px"
                    }}
                  >
                    View URLhaus report
                    <ExternalLink size={13} />
                  </a>
                )}
              </div>
            </article>
          ))}
        </div>
      ) : (
        <p className="monitor-empty">
          {status === "unavailable"
            ? "Could not load URLhaus intelligence."
            : status === "connecting"
              ? "Loading reported malicious URLs..."
              : "No reported indicators are available."}
        </p>
      )}

      <p
        style={{
          fontSize: "12px",
          opacity: 0.7,
          marginTop: "14px"
        }}
      >
        Source: URLhaus. These are reported malicious URLs,
        not attacks against CyberTrace. Status reflects the
        latest stored report, not a fresh connectivity test.
        The globe is a visual demonstration.
      </p>
    </section>
  );
}
