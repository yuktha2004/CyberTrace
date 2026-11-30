
import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  GitCompareArrows,
  LoaderCircle,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";

import {
  getCorrelations,
  analyzeCorrelations,
} from "../services/correlationApi";

import "./CorrelationDashboard.css";

export default function CorrelationDashboard() {
  const [correlations, setCorrelations] = useState([]);
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadCorrelations = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const records = await getCorrelations();
      setCorrelations(Array.isArray(records) ? records : []);
    } catch (err) {
      setError(err.message || "Could not load correlations.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadCorrelations();
  }, [loadCorrelations]);

  async function runAnalysis() {
    setAnalyzing(true);
    setError("");
    setNotice("");

    try {
      const result = await analyzeCorrelations();

      const records = await getCorrelations();
      setCorrelations(Array.isArray(records) ? records : []);

      setNotice(
        `Analysis complete: ${result.evidence_records_checked} evidence records checked, ` +
        `${result.threat_events_created} new events created, and ` +
        `${result.correlations_created} new correlations created.`
      );
    } catch (err) {
      setError(err.message || "Analysis could not be completed.");
    } finally {
      setAnalyzing(false);
    }
  }

  return (
    <section className="correlation-dashboard" id="correlations">
      <div className="correlation-header">
        <div>
          <div className="correlation-eyebrow">
            <Activity size={15} />
            THREAT INTELLIGENCE
          </div>

          <h2>Threat Correlation</h2>

          <p>
            Explore possible relationships between your submitted evidence.
          </p>
        </div>

        <div className="correlation-actions">
          <button
            className="correlation-button secondary"
            type="button"
            onClick={loadCorrelations}
            disabled={loading || analyzing}
          >
            <RefreshCw size={16} />
            Refresh
          </button>

          <button
            className="correlation-button primary"
            type="button"
            onClick={runAnalysis}
            disabled={loading || analyzing}
          >
            {analyzing ? (
              <LoaderCircle className="correlation-spin" size={16} />
            ) : (
              <GitCompareArrows size={16} />
            )}
            {analyzing ? "Analyzing..." : "Analyze Evidence"}
          </button>
        </div>
      </div>

      <div className="correlation-summary">
        <article className="correlation-stat">
          <span>Saved relationships</span>
          <strong>{correlations.length}</strong>
          <small>Retrieved from CyberTrace</small>
        </article>

        <article className="correlation-stat">
          <span>Shared domains</span>
          <strong>
            {correlations.filter(
              (item) => item.correlation_type === "shared_domain"
            ).length}
          </strong>
          <small>Domain-based relationships</small>
        </article>

        <article className="correlation-stat">
          <span>Shared URLs</span>
          <strong>
            {correlations.filter(
              (item) => item.correlation_type === "shared_url"
            ).length}
          </strong>
          <small>URL-based relationships</small>
        </article>
      </div>

      {error && (
        <div className="correlation-message error" role="alert">
          <AlertTriangle size={18} />
          {error}
        </div>
      )}

      {notice && (
        <div className="correlation-message success" role="status">
          <ShieldCheck size={18} />
          {notice}
        </div>
      )}

      <div className="correlation-list-card">
        <div className="correlation-list-heading">
          <div>
            <h3>Evidence relationships</h3>
            <p>Each relationship includes its stored explanation.</p>
          </div>

          <span className="correlation-count">
            {correlations.length} saved
          </span>
        </div>

        {loading ? (
          <div className="correlation-empty">
            <LoaderCircle className="correlation-spin" size={22} />
            Loading correlations...
          </div>
        ) : correlations.length === 0 ? (
          <div className="correlation-empty">
            <GitCompareArrows size={27} />
            <strong>No saved relationships yet</strong>
            <p>
              Analyze submitted evidence to look for shared URL or domain
              indicators.
            </p>
          </div>
        ) : (
          <div className="correlation-records">
            {correlations.map((item) => (
              <article className="correlation-record" key={item.id}>
                <div className="correlation-record-top">
                  <span className="correlation-type">
                    {item.correlation_type.replaceAll("_", " ")}
                  </span>

                  <span className="correlation-score">
                    {item.correlation_score}/100
                  </span>
                </div>

                <div className="correlation-relationship">
                  <div className="event-node">
                    <span>EVENT</span>
                    <strong>#{item.source_event_id}</strong>
                  </div>

                  <div className="relationship-line">
                    <span />
                    <ArrowRight size={19} />
                    <span />
                  </div>

                  <div className="event-node">
                    <span>EVENT</span>
                    <strong>#{item.related_event_id}</strong>
                  </div>
                </div>

                <p className="correlation-explanation">
                  {item.explanation}
                </p>

                <div className="correlation-record-footer">
                  <span>
                    <Activity size={14} />
                    Correlation score
                  </span>

                  <time>
                    {item.created_at
                      ? new Date(item.created_at).toLocaleString("en-IN", {
                          dateStyle: "medium",
                          timeStyle: "short",
                        })
                      : "Time unavailable"}
                  </time>
                </div>
              </article>
            ))}
          </div>
        )}
      </div>

      <div className="correlation-disclaimer">
        <AlertTriangle size={18} />
        <p>
          <strong>Interpret results carefully.</strong> Shared indicators
          suggest a possible relationship; they do not prove a common scam,
          malicious activity, or attacker identity. Scores are heuristic
          correlation scores, not probabilities of maliciousness.
        </p>
      </div>
    </section>
  );
}
