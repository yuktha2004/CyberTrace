import { useState, useEffect, useCallback } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  Search,
  Link as LinkIcon,
  LayoutDashboard,
  Globe,
  Activity,
  FileSearch,
  Settings,
  ArrowUpRight,
  LockKeyhole,
  LoaderCircle,
  CheckCircle2,
  AlertTriangle,
  Clock3,
  Radar,
  RefreshCw,
} from "lucide-react";
import "./App.css";

const API_URL = "http://127.0.0.1:8000";

function formatTime(value) {
  if (!value) return "Time unavailable";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? "Time unavailable"
    : date.toLocaleString("en-IN", {
        dateStyle: "medium",
        timeStyle: "short",
      });
}

export default function App() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [history, setHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [error, setError] = useState("");
  const [historyError, setHistoryError] = useState("");

  const loadHistory = useCallback(async () => {
    setHistoryLoading(true);
    setHistoryError("");

    try {
      const [response, evidenceResponse] = await Promise.all([
        fetch(`${API_URL}/api/analysis/history`),
        fetch(`${API_URL}/api/evidence/`),
      ]);

      if (!response.ok) {
        throw new Error(
          `History request failed (${response.status}).`
        );
      }

      if (!evidenceResponse.ok) {
        throw new Error(
          `Evidence request failed (${evidenceResponse.status}).`
        );
      }

      const [records, evidenceRecords] = await Promise.all([
        response.json(),
        evidenceResponse.json(),
      ]);

      const evidenceById = new Map(
        evidenceRecords.map((item) => [item.id, item])
      );

      const savedScans = records.map((record) => {
        const evidence = evidenceById.get(record.evidence_id);

        return {
          ...record,
          url:
            evidence?.content ||
            evidence?.title ||
            "Unknown evidence",
          scannedAt:
            evidence?.submitted_at ??
            record.analyzed_at ??
            record.created_at ??
            null,
        };
      });

      setHistory(savedScans);
    } catch (err) {
      setHistoryError(
        err.message || "Could not load saved scan history."
      );
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  async function scanUrl(event) {
    event.preventDefault();

    const value = url.trim();

    if (!value) {
      setError("Enter a URL to begin your security check.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const evidenceResponse = await fetch(
        `${API_URL}/api/evidence/`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            user_id: 1,
            evidence_type: "url",
            title: "URL Scanner Submission",
            content: value,
            source: "CyberTrace URL Scanner",
          }),
        }
      );

      if (!evidenceResponse.ok) {
        throw new Error(
          `Evidence submission failed (${evidenceResponse.status}).`
        );
      }

      const evidence = await evidenceResponse.json();

      const analysisResponse = await fetch(
        `${API_URL}/api/analysis/analyze-url/${evidence.id}`,
        { method: "POST" }
      );

      if (!analysisResponse.ok) {
        throw new Error(
          `URL analysis failed (${analysisResponse.status}).`
        );
      }

      const analysis = await analysisResponse.json();

      setResult({
        ...analysis,
        url: value,
        scannedAt:
          evidence.submitted_at || new Date().toISOString(),
      });

      await loadHistory();
    } catch (err) {
      setError(
        err.message ||
          "Could not connect to CyberTrace. Check that the backend is running."
      );
    } finally {
      setLoading(false);
    }
  }

  const score =
    result && result.risk_score != null
      ? Number(result.risk_score)
      : null;

  const riskLabel =
    score === null
      ? ""
      : score >= 60
        ? "HIGH SUSPICION"
        : score >= 30
          ? "MODERATE SUSPICION"
          : score > 0
            ? "LOW SUSPICION"
            : "NO INDICATORS DETECTED";

  const categoryClass =
    score === null
      ? "none"
      : score >= 60
        ? "high"
        : score >= 30
          ? "medium"
          : score > 0
            ? "low"
            : "none";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#home">
          <div className="brand-mark">
            <ShieldCheck size={25} />
          </div>
          <div>
            <div className="brand-name">CyberTrace</div>
            <div className="brand-subtitle">
              CYBER INTELLIGENCE
            </div>
          </div>
        </a>

        <div className="nav-label">WORKSPACE</div>

        <nav className="navigation">
          <a className="nav-item" href="#home">
            <LayoutDashboard size={18} />
            Overview
          </a>

          <a className="nav-item active" href="#scanner">
            <Search size={18} />
            URL Scanner
            <span className="nav-dot" />
          </a>

          <a className="nav-item" href="#history">
            <Clock3 size={18} />
            Scan History
          </a>

          <a className="nav-item" href="#intelligence">
            <Globe size={18} />
            Threat Intelligence
          </a>

          <a className="nav-item" href="#health">
            <Activity size={18} />
            Cyber Health
          </a>

          <a className="nav-item" href="#evidence">
            <FileSearch size={18} />
            Evidence Center
          </a>
        </nav>

        <div className="sidebar-bottom">
          <div className="protection-card">
            <div className="protection-icon">
              <LockKeyhole size={19} />
            </div>
            <div className="protection-title">
              Stay one step ahead.
            </div>
            <p>
              Understand suspicious activity before it becomes a
              bigger risk.
            </p>
            <div className="protection-status">
              <span />
              Analysis service ready
            </div>
          </div>

          <a className="nav-item" href="#settings">
            <Settings size={18} />
            Settings
          </a>

          <div className="sidebar-footer">
            CYBERTRACE · DEVELOPMENT BUILD
          </div>
        </div>
      </aside>

      <main className="main-content" id="home">
        <header className="topbar">
          <div className="breadcrumb">
            Workspace <span>/</span>{" "}
            <strong>URL Scanner</strong>
          </div>

          <div className="topbar-right">
            <span className="environment">
              <span />
              LOCAL ENVIRONMENT
            </span>
            <div className="avatar">CT</div>
          </div>
        </header>

        <section className="page-heading" id="scanner">
          <div>
            <div className="eyebrow">
              <Radar size={15} />
              PROACTIVE THREAT ANALYSIS
            </div>

            <h1>
              See beyond the <span>suspicious.</span>
            </h1>

            <p className="page-description">
              Analyze a URL, understand its risk indicators, and
              make a more informed security decision.
            </p>
          </div>

          <div className="scanner-badge">
            <ShieldCheck size={17} />
            <span>Preliminary URL Analysis</span>
          </div>
        </section>

        <section className="scanner-card">
          <div className="section-heading">
            <div className="section-icon">
              <LinkIcon size={19} />
            </div>
            <div>
              <h2>URL Security Scanner</h2>
              <p>
                Submit a link for an explainable, preliminary
                assessment.
              </p>
            </div>
          </div>

          <form onSubmit={scanUrl}>
            <label className="field-label" htmlFor="url-input">
              WEBSITE URL
            </label>

            <div className="url-input-row">
              <Search className="input-icon" size={19} />

              <input
                id="url-input"
                type="text"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                placeholder="https://example.com"
                autoComplete="url"
              />

              <button
                className="scan-button"
                type="submit"
                disabled={loading}
              >
                {loading ? (
                  <LoaderCircle className="spin" size={18} />
                ) : (
                  <Search size={18} />
                )}
                {loading ? "Analyzing..." : "Analyze URL"}
                {!loading && <ArrowUpRight size={17} />}
              </button>
            </div>

            <div className="input-hint">
              <LockKeyhole size={14} />
              Enter a URL to inspect configured indicators. The
              scanner does not open the submitted website.
            </div>
          </form>

          {error && (
            <div className="error-message" role="alert">
              <AlertTriangle size={18} />
              {error}
            </div>
          )}
        </section>

        {result && score !== null && (
          <section className="results-section">
            <div className="results-heading">
              <div>
                <div className="eyebrow">ANALYSIS COMPLETE</div>
                <h2>Security assessment</h2>
              </div>

              <span className="result-time">
                <Clock3 size={14} />
                {formatTime(result.scannedAt)}
              </span>
            </div>

            <div className="results-grid">
              <article className="result-card score-card">
                <div className="card-overline">
                  PRELIMINARY RISK SCORE
                </div>

                <div className="score-display">
                  <div
                    className="score-ring"
                    style={{
                      "--score-angle": `${score * 3.6}deg`,
                    }}
                  >
                    <div className="score-inner">
                      <strong>{score}</strong>
                      <span> / 100</span>
                    </div>
                  </div>

                  <div className="score-description">
                    <span
                      className={`risk-label risk-${categoryClass}`}
                    >
                      {riskLabel}
                    </span>
                    <p>{result.summary}</p>
                  </div>
                </div>

                <div className="score-disclaimer">
                  This heuristic score is not a probability of
                  maliciousness.
                </div>
              </article>

              <article className="result-card">
                <div className="card-overline">
                  DETECTED INDICATORS
                </div>

                <div className="indicator-list">
                  {result.explanation &&
                  result.threat_category !==
                    "no_obvious_indicators" &&
                  result.threat_category !== "invalid_input" &&
                  result.threat_category !== "invalid_url" ? (
                    <div className="indicator-item">
                      <ShieldAlert size={18} />
                      <span>{result.explanation}</span>
                    </div>
                  ) : (
                    <div className="empty-indicators">
                      <CheckCircle2 size={25} />
                      <strong>
                        No configured indicators detected
                      </strong>
                      <p>
                        This does not establish that the URL is
                        safe.
                      </p>
                    </div>
                  )}
                </div>
              </article>

              <article className="result-card explanation-card">
                <div className="card-overline">WHAT THIS MEANS</div>
                <p className="explanation-text">
                  {result.explanation}
                </p>

                <div className="guidance-note">
                  <ShieldCheck size={19} />
                  <div>
                    <strong>Protect yourself</strong>
                    <p>
                      Avoid entering passwords, OTPs, or payment
                      details into links you do not trust. Verify
                      the domain independently.
                    </p>
                  </div>
                </div>
              </article>
            </div>
          </section>
        )}

        {!result && (
          <section className="empty-state">
            <div className="empty-state-icon">
              <Radar size={27} />
            </div>
            <h2>Your next scan starts here.</h2>
            <p>
              Submit a URL above to see its preliminary risk
              assessment and evidence-based explanation.
            </p>

            <div className="empty-state-features">
              <span>
                <CheckCircle2 size={15} />
                Indicator checks
              </span>
              <span>
                <CheckCircle2 size={15} />
                Explainable results
              </span>
              <span>
                <CheckCircle2 size={15} />
                Saved analysis
              </span>
            </div>
          </section>
        )}

        <section className="history-section" id="history">
          <div className="history-heading">
            <div>
              <h2>Recent scans</h2>
              <p>Saved analyses retrieved from CyberTrace.</p>
            </div>

            <button
              className="scan-button"
              type="button"
              onClick={loadHistory}
              disabled={historyLoading}
            >
              {historyLoading ? (
                <LoaderCircle className="spin" size={15} />
              ) : (
                <RefreshCw size={15} />
              )}
              Refresh
            </button>
          </div>

          {historyError && (
            <div className="error-message" role="alert">
              <AlertTriangle size={18} />
              {historyError}
            </div>
          )}

          {historyLoading ? (
            <div className="history-empty">
              <LoaderCircle className="spin" size={18} />
              Loading saved scans...
            </div>
          ) : history.length === 0 ? (
            <div className="history-empty">
              <Clock3 size={18} />
              No saved analyses found.
            </div>
          ) : (
            <div className="history-list">
              {history.map((item) => (
                <div className="history-row" key={item.id}>
                  <div className="history-symbol">
                    <LinkIcon size={17} />
                  </div>

                  <div className="history-url">
                    <strong>{item.url}</strong>
                    <span>
                      {formatTime(item.scannedAt)} · Analysis #
                      {item.id}
                    </span>
                  </div>

                  <span
                    className={`history-score ${
                      Number(item.risk_score) >= 30
                        ? "score-warning"
                        : ""
                    }`}
                  >
                    {item.risk_score ?? "—"}/100
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>

        <footer className="page-footer">
          <span>CYBERTRACE © 2026</span>
          <span>
            Designed for awareness. Built for safer decisions.
          </span>
        </footer>
      </main>
    </div>
  );
}