import OfflineWorkspace from "./OfflineWorkspace";
import { scannerFetch, localUrl } from "./services/fallbackIntegration";

import { FileSearch } from "lucide-react";


import { useState, useEffect, useCallback, lazy, Suspense } from "react";

import {
  Routes,
  Route,
  NavLink,
  Navigate,
  useLocation
} from "react-router-dom";

import {
  ShieldCheck,
  Search,
  Link as LinkIcon,
  LayoutDashboard,
  Globe,
  Activity,
  ArrowUpRight,
  LockKeyhole,
  LoaderCircle,
  CheckCircle2,
  AlertTriangle,
  Clock3,
  Radar,
  RefreshCw,
  LogOut,
  RadioTower,
  ExternalLink,
  Copy,
  Mail,
  MessageSquare,
  MessageCircle
} from "lucide-react";

import "./Atmosphere.css";
import "./App.css";





import ScanResultDetails from "./components/ScanResultDetails";



import { API_URL } from "./config/api";
import {
  resilientFetch,
  useServiceHealth,
  serviceLabels,
  serviceColors
} from "./services/resilience";

const FileScanner = lazy(() => import("./FileScanner"));
const ScreenshotScanner = lazy(() => import("./ScreenshotScanner"));
const AIAssistant = lazy(() => import("./AIAssistant"));
const Auth = lazy(() => import("./auth/Auth"));
const CorrelationDashboard = lazy(() => import("./components/CorrelationDashboard"));
const ThreatGlobe = lazy(() => import("./components/ThreatGlobe"));
const ThreatIntelligenceExplorer = lazy(() => import("./components/ThreatIntelligenceExplorer"));
const MessageScanner = lazy(() => import("./components/MessageScanner"));
const Dashboard = lazy(() => import("./pages/Dashboard"));

// CYBERTRACE PERFORMANCE V1

function WorkspaceLoading() {
  return (
    <div
      className="ct-workspace-loading"
      role="status"
      aria-live="polite"
      aria-busy="true"
    >
      <div className="ct-loading-symbol">
        <LoaderCircle size={28} className="spin" />
      </div>

      <strong>Loading workspace</strong>

      <span>
        Preparing your CyberTrace security tools...
      </span>
    </div>
  );
}


const SCANNER_CHANNELS = [
  {
    id: "file",
    name: "File Scanner",
    description: "Inspect suspicious files and attachments",
    icon: FileSearch,
    color: "#22d3ee"
  },
  {
    id: "url",
    name: "URL Scanner",
    description: "Analyze suspicious websites and links",
    icon: LinkIcon,
    color: "#38bdf8"
  },
  {
    id: "email",
    name: "Email Scanner",
    description: "Detect phishing and impersonation",
    icon: Mail,
    color: "#a78bfa"
  },
  {
    id: "sms",
    name: "SMS Scanner",
    description: "Identify suspicious text messages",
    icon: MessageSquare,
    color: "#fbbf24"
  },
  {
    id: "whatsapp",
    name: "WhatsApp Scanner",
    description: "Analyze scams and fraudulent offers",
    icon: MessageCircle,
    color: "#34d399"
  }
];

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

function formatThreatType(value) {
  if (!value) return "Reported malicious URL";

  return String(value)
    .replaceAll("_", " ")
    .replace(/\b\w/g, letter => letter.toUpperCase());
}

/*
 * Multi-channel scanner selection
 */

function ScannerSelector({
  scannerType,
  onSelect,
  disabled
}) {
  return (
    <section
      aria-label="Scanner selection"
      style={{ marginBottom: "24px" }}
    >
      <div style={{ marginBottom: "14px" }}>
        <div className="eyebrow">
          <Radar size={15} />
          MULTI-CHANNEL THREAT DETECTION
        </div>

        <h2
          style={{
            margin: "10px 0 6px",
            fontSize: "24px",
            color: "#e2e8f0"
          }}
        >
          Choose your scanner
        </h2>

        <p
          style={{
            margin: 0,
            fontSize: "13px",
            color: "#94a3b8"
          }}
        >
          Analyze suspicious links, emails and messages
          before taking action.
        </p>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns:
            "repeat(auto-fit, minmax(min(175px, 100%), 1fr))",
          gap: "12px"
        }}
      >
        {SCANNER_CHANNELS.map(channel => {
          const Icon = channel.icon;
          const active = scannerType === channel.id;

          return (
            <button
              key={channel.id}
              type="button"
              disabled={disabled}
              aria-pressed={active}
              onClick={() => onSelect(channel.id)}
              style={{
                display: "flex",
                flexDirection: "column",
                alignItems: "flex-start",
                textAlign: "left",
                gap: "12px",
                padding: "18px",
                minWidth: 0,
                borderRadius: "14px",
                border: active
                  ? `1px solid ${channel.color}`
                  : "1px solid rgba(148,163,184,0.15)",
                background: active
                  ? `${channel.color}12`
                  : "rgba(15,23,42,0.65)",
                boxShadow: active
                  ? `0 0 22px ${channel.color}12`
                  : "none",
                cursor: disabled
                  ? "not-allowed"
                  : "pointer",
                opacity: disabled ? 0.7 : 1,
                transition:
                  "background 0.2s, border-color 0.2s"
              }}
            >
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  width: "100%"
                }}
              >
                <div
                  style={{
                    display: "grid",
                    placeItems: "center",
                    width: "42px",
                    height: "42px",
                    borderRadius: "11px",
                    background: `${channel.color}15`,
                    color: channel.color
                  }}
                >
                  <Icon size={21} />
                </div>

                {active && (
                  <CheckCircle2
                    size={17}
                    color={channel.color}
                  />
                )}
              </div>

              <strong
                style={{
                  fontSize: "14px",
                  color: "#e2e8f0"
                }}
              >
                {channel.name}
              </strong>

              <span
                style={{
                  fontSize: "12px",
                  lineHeight: 1.6,
                  color: "#94a3b8"
                }}
              >
                {channel.description}
              </span>
            </button>
          );
        })}
      </div>
    </section>
  );
}

/*
 * URLhaus Threat Intelligence Monitor
 *
 * The feed contains reported malicious URLs.
 * Stored source statuses are not live verification.
 * The globe is an illustrative visualization.
 */

function GlobalThreatMonitor({ token }) {
  const [overview, setOverview] = useState(null);
  const [feedState, setFeedState] = useState("connecting");
  const [lastUpdated, setLastUpdated] = useState(null);

  useEffect(() => {
    if (!token) return undefined;

    let active = true;
    let refreshing = false;
    const controller = new AbortController();

    async function refresh() {
      if (
        !active ||
        refreshing ||
        document.visibilityState === "hidden"
      ) {
        return;
      }

      refreshing = true;

      try {
        const response = await resilientFetch(
          `${API_URL}/api/intelligence/overview`,
          {
            headers: {
              Authorization: `Bearer ${token}`
            },
            cache: "no-store",
            signal: controller.signal
          }
        );

        if (!response.ok) {
          throw new Error(
            `Intelligence API returned ${response.status}`
          );
        }

        const data = await response.json();

        if (!active) return;

        setOverview(data);
        setFeedState("connected");
        setLastUpdated(new Date());
      } catch (error) {
        if (error.name === "AbortError" || !active) {
          return;
        }

        console.error(
          "CyberTrace intelligence request failed:",
          error
        );

        if (active) {
          setFeedState("unavailable");
        }
      } finally {
        refreshing = false;
      }
    }

    refresh();

    const timer = window.setInterval(refresh, 60000);

    function handleVisibility() {
      if (document.visibilityState === "visible") {
        refresh();
      }
    }

    document.addEventListener(
      "visibilitychange",
      handleVisibility
    );

    return () => {
      active = false;
      controller.abort();
      window.clearInterval(timer);

      document.removeEventListener(
        "visibilitychange",
        handleVisibility
      );
    };
  }, [token]);

  const threats = Array.isArray(overview?.recent_threats)
    ? overview.recent_threats
    : [];

  const totalIndicators =
    overview?.total_indicators ?? "—";

  const onlineIndicators =
    overview?.online_indicators ?? "—";

  const offlineIndicators =
    overview?.offline_indicators ?? "—";

  return (
    <section className="global-monitor" id="intelligence">
      <div className="monitor-header">
        <div>
          <div className="monitor-kicker">
            <span className="monitor-live-dot" />
            GLOBAL THREAT INTELLIGENCE
          </div>

          <h2>Worldwide threat activity</h2>

          <p>
            Reported malicious URL intelligence from URLhaus
          </p>
        </div>

        <div className={`monitor-status ${feedState}`}>
          <RadioTower size={14} />

          {feedState === "connected"
            ? "FEED CONNECTED"
            : feedState === "connecting"
              ? "CONNECTING"
              : "FEED NOT CONNECTED"}
        </div>
      </div>

      <div className="monitor-content">
        <div className="monitor-map">
          <Suspense fallback={<WorkspaceLoading />}>
            <ThreatGlobe />
          </Suspense>
        </div>

        <div className="monitor-side">
          <div className="monitor-stats">
            <div className="monitor-stat">
              <span>Indicators</span>
              <strong>{totalIndicators}</strong>
            </div>

            <div className="monitor-stat">
              <span>Reported online</span>
              <strong>{onlineIndicators}</strong>
            </div>

            <div className="monitor-stat">
              <span>Reported offline</span>
              <strong>{offlineIndicators}</strong>
            </div>

            <div className="monitor-stat">
              <span>Refresh</span>
              <strong>60 sec</strong>
            </div>
          </div>

          <div className="monitor-feed">
            <div className="monitor-feed-title">
              <Activity size={14} />
              LATEST URLHAUS INTELLIGENCE
            </div>

            {threats.length > 0 ? (
              <div
                style={{
                  display: "grid",
                  gap: "10px",
                  maxHeight: "390px",
                  overflowY: "auto",
                  paddingRight: "4px"
                }}
              >
                {threats.map((threat, index) => (
                  <article
                    className="monitor-event"
                    key={
                      threat.id ??
                      threat.source_reference ??
                      index
                    }
                    style={{
                      display: "block",
                      overflowWrap: "anywhere"
                    }}
                  >
                    <div
                      style={{
                        minWidth: 0,
                        width: "100%"
                      }}
                    >
                      <strong
                        style={{
                          display: "block",
                          fontSize: "12px",
                          lineHeight: 1.6,
                          overflowWrap: "anywhere"
                        }}
                      >
                        {threat.indicator_value ||
                          "URL unavailable"}
                      </strong>

                      <small
                        style={{
                          display: "block",
                          marginTop: "7px"
                        }}
                      >
                        {formatThreatType(threat.threat_type)}
                      </small>

                      <small
                        style={{
                          display: "block",
                          marginTop: "5px"
                        }}
                      >
                        First reported:{" "}
                        {formatTime(threat.first_seen)}
                      </small>

                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          flexWrap: "wrap",
                          gap: "8px",
                          marginTop: "9px"
                        }}
                      >
                        <span
                          style={{
                            fontSize: "10px",
                            fontWeight: 700,
                            letterSpacing: "0.05em",
                            textTransform: "uppercase",
                            color:
                              threat.status === "online"
                                ? "#f59e0b"
                                : "#94a3b8"
                          }}
                        >
                          {threat.status
                            ? `Reported ${threat.status}`
                            : "Status unknown"}
                        </span>

                        {threat.source_reference &&
                          /^https:\/\/urlhaus\.abuse\.ch\/url\/\d+\/?$/.test(
                            threat.source_reference
                          ) && (
                            <a
                              href={threat.source_reference}
                              target="_blank"
                              rel="noopener noreferrer"
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "5px",
                                fontSize: "11px",
                                color: "#38bdf8",
                                textDecoration: "none"
                              }}
                            >
                              View URLhaus report
                              <ExternalLink size={12} />
                            </a>
                          )}
                      </div>
                    </div>
                  </article>
                ))}
              </div>
            ) : (
              <p className="monitor-empty">
                {feedState === "unavailable"
                  ? "The intelligence service is unavailable. No updated reports can be displayed."
                  : feedState === "connecting"
                    ? "Loading URLhaus threat intelligence..."
                    : "No reported malicious URL indicators are currently available."}
              </p>
            )}
          </div>
        </div>
      </div>

      <div className="monitor-footnote">
        {feedState === "connected"
          ? `Last dashboard refresh: ${
              lastUpdated?.toLocaleTimeString("en-IN") ||
              "recently"
            }. Source: URLhaus. Indicators are reported malicious URLs, not attacks against CyberTrace. Online/offline status is based on stored source reports. Globe visualization is illustrative.`
          : "URLhaus intelligence is not currently available. The globe remains an illustrative visualization, not a live attack map."}
      </div>
    </section>
  );
}

/*
 * Main CyberTrace Application
 */

export default function App() {
  const route = useLocation();

  if (route.pathname === "/offline") {
    return <OfflineWorkspace />;
  }

  return <AuthenticatedWorkspace />;
}

function AuthenticatedWorkspace() {
  const location = useLocation();
  const serviceHealth = useServiceHealth();
  const [sessionUnavailable, setSessionUnavailable] =
    useState(false);
  const [sessionAttempt, setSessionAttempt] =
    useState(0);

  const [token, setToken] = useState(
    () => localStorage.getItem("cybertrace_token") || ""
  );

  const [currentUser, setCurrentUser] = useState(() => {
    try {
      return JSON.parse(
        localStorage.getItem("cybertrace_user") || "null"
      );
    } catch {
      return null;
    }
  });

  const [authReady, setAuthReady] = useState(false);
  const [url, setUrl] = useState("");
  const [scannerType, setScannerType] = useState("url");
  const [result, setResult] = useState(null);

  // URL scanner loading state
  const [loading, setLoading] = useState(false);

  // Shared message scanner loading state
  const [messageLoading, setMessageLoading] = useState(false);

  // Prevent switching scanners while analysis is running
  const scannerBusy = loading || messageLoading;

  const [history, setHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [error, setError] = useState("");
  const [historyError, setHistoryError] = useState("");
  const [copiedId, setCopiedId] = useState(null);
  const [copyErrorId, setCopyErrorId] = useState(null);

  /*
   * Authentication
   */

  const handleLogin = useCallback(
    (accessToken, user) => {
      localStorage.setItem(
        "cybertrace_token",
        accessToken
      );

      localStorage.setItem(
        "cybertrace_user",
        JSON.stringify(user)
      );

      setToken(accessToken);
      setCurrentUser(user);
      setAuthReady(true);
    },
    []
  );

  const handleLogout = useCallback(() => {
    localStorage.removeItem("cybertrace_token");
    localStorage.removeItem("cybertrace_user");

    setToken("");
    setCurrentUser(null);
    setResult(null);
    setHistory([]);
    setUrl("");
    setScannerType("url");
    setCopiedId(null);
    setCopyErrorId(null);

    // Reset scanner loading states
    setLoading(false);
    setMessageLoading(false);

    setAuthReady(true);
  }, []);

  /*
   * Synchronize message scanner loading state
   */

  const handleMessageLoadingChange = useCallback(
    isLoading => {
      // Ignore callbacks belonging to an expired session.
      if (
        localStorage.getItem("cybertrace_token") !== token
      ) {
        return;
      }

      setMessageLoading(Boolean(isLoading));
    },
    [token]
  );

  /*
   * Validate existing session
   */

  useEffect(() => {
    let cancelled = false;

    async function validateSession() {
      const savedToken =
        localStorage.getItem("cybertrace_token");

      if (!savedToken) {
        if (!cancelled) {
          setAuthReady(true);
        }
        return;
      }

      try {
        const response = await resilientFetch(
          `${API_URL}/api/auth/me`,
          {
            headers: {
              Authorization: `Bearer ${savedToken}`
            }
          }
        );

        if (cancelled) return;

        if (response.status === 401 ||
            response.status === 403) {
          localStorage.removeItem("cybertrace_token");
          localStorage.removeItem("cybertrace_user");
          setToken("");
          setCurrentUser(null);
          setSessionUnavailable(false);
          return;
        }

        if (!response.ok) {
          throw new Error("Session service unavailable");
        }

        setSessionUnavailable(false);

        const user = await response.json();

        if (!cancelled) {
          setToken(savedToken);
          setCurrentUser(user);

          localStorage.setItem(
            "cybertrace_user",
            JSON.stringify(user)
          );
        }
      } catch {
        if (!cancelled) {
          setSessionUnavailable(true);
        }
      } finally {
        if (!cancelled) {
          setAuthReady(true);
        }
      }
    }

    validateSession();

    return () => {
      cancelled = true;
    };
  }, [sessionAttempt]);

  /*
   * Load saved multi-channel scan history
   *
   * Message content is not displayed in history.
   * Only URL evidence retains its copyable URL.
   */

  const loadHistory = useCallback(
    async () => {
      if (!token) return;

      setHistoryLoading(true);
      setHistoryError("");

      try {
        const headers = {
          Authorization: `Bearer ${token}`
        };

        const [
          analysisResponse,
          evidenceResponse
        ] = await Promise.all([
          resilientFetch(
            `${API_URL}/api/analysis/history`,
            { headers }
          ),

          resilientFetch(
            `${API_URL}/api/evidence/`,
            { headers }
          )
        ]);

        if (
          analysisResponse.status === 401 ||
          evidenceResponse.status === 401
        ) {
          handleLogout();

          throw new Error(
            "Your session expired. Please sign in again."
          );
        }

        if (
          !analysisResponse.ok ||
          !evidenceResponse.ok
        ) {
          throw new Error(
            "Could not retrieve scan history."
          );
        }

        const [
          records,
          evidenceRecords
        ] = await Promise.all([
          analysisResponse.json(),
          evidenceResponse.json()
        ]);

        const evidenceById = new Map(
          evidenceRecords.map(item => [
            item.id,
            item
          ])
        );

        setHistory(
          records.map(record => {
            const evidence = evidenceById.get(
              record.evidence_id
            );

            const evidenceType = String(
              evidence?.evidence_type || "unknown"
            ).toLowerCase();

            return {
              ...record,

              evidenceType,

              url:
                evidenceType === "url"
                  ? evidence?.content || ""
                  : "",

              scannedAt:
                evidence?.submitted_at ||
                record.analyzed_at ||
                record.created_at
            };
          })
        );
      } catch (err) {
        setHistoryError(
          err.message ||
          "Could not load scan history."
        );
      } finally {
        setHistoryLoading(false);
      }
    },
    [token, handleLogout]
  );

  useEffect(() => {
    if (
      authReady &&
      token &&
      currentUser
    ) {
      loadHistory();
    }
  }, [
    authReady,
    token,
    currentUser,
    loadHistory
  ]);

  /*
   * Copy URL as text without opening it
   */

  async function copyScanUrl(item) {
    if (
      item.evidenceType !== "url" ||
      !item.url
    ) {
      return;
    }

    try {
      await navigator.clipboard.writeText(
        String(item.url)
      );

      setCopiedId(item.id);
      setCopyErrorId(null);
    } catch (err) {
      console.error("Could not copy URL:", err);
      setCopiedId(null);
      setCopyErrorId(item.id);
    }
  }

  /*
   * Scanner channel selection
   */

  function selectScanner(channel) {
    // Lock channel selection during any active scan.
    if (scannerBusy) return;

    const validChannel = SCANNER_CHANNELS.some(
      item => item.id === channel
    );

    if (!validChannel) return;

    setScannerType(channel);
  }

  /*
   * URL Scanner
   */

  async function scanUrl(event) {
    event.preventDefault();

    // Prevent overlapping scanner submissions.
    if (scannerBusy) return;

    const value = url.trim();

    if (!value) {
      setError(
        "Enter a URL to begin your security check."
      );
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const headers = {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`
      };

      const evidenceResponse = await scannerFetch(
        `${API_URL}/api/evidence/`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({
            user_id: currentUser.id,
            evidence_type: "url",
            title: "URL Scanner Submission",
            content: value,
            source: "CyberTrace URL Scanner"
          })
        }
      );

      if (evidenceResponse.status === 401) {
        handleLogout();

        throw new Error(
          "Your session expired. Please sign in again."
        );
      }

      if (!evidenceResponse.ok) {
        throw new Error(
          "Could not submit URL evidence."
        );
      }

      const evidence = await evidenceResponse.json();

      const analysisResponse = await scannerFetch(
        `${API_URL}/api/analysis/analyze-url/${evidence.id}`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`
          }
        }
      );

      if (analysisResponse.status === 401) {
        handleLogout();

        throw new Error(
          "Your session expired. Please sign in again."
        );
      }

      if (!analysisResponse.ok) {
        throw new Error("URL analysis failed.");
      }

      const analysis = await analysisResponse.json();

      setResult({
        ...analysis,
        url: value,
        scannedAt:
          evidence.submitted_at ||
          new Date().toISOString()
      });

      await loadHistory();
    } catch (err) {
      if (err.fallbackAllowed &&
          localStorage.getItem("cybertrace_token") === token) {
        try {
          setResult(localUrl(value));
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
    }
  }

  /*
   * Authentication screens
   */

  if (sessionUnavailable) {
    return (
      <div className="auth-loading-screen">
        <ShieldCheck size={32} />
        <strong>Session verification unavailable</strong>
        <span>{serviceLabels[serviceHealth]}</span>
        <p style={{ textAlign: "center", maxWidth: 420 }}>
          Your saved session has not been deleted.
          Reconnect to verify your identity securely.
        </p>
        <button
          className="scan-button"
          onClick={() => {
            setAuthReady(false);
            setSessionUnavailable(false);
            setSessionAttempt(n => n + 1);
          }}
        >
          Retry connection
        </button>
        <a href="/offline" className="scan-button">
          Open local scanner
        </a>
        <button
          className="auth-logout"
          onClick={() => {
            handleLogout();
            setSessionUnavailable(false);
          }}
        >
          Sign out
        </button>
      </div>
    );
  }

  if (!authReady) {
    return (
      <div className="auth-loading-screen">
        <ShieldCheck size={28} />
        <span>SECURE SESSION CHECK</span>
      </div>
    );
  }

  if (!token || !currentUser) {
    return (
      <Suspense fallback={<WorkspaceLoading />}>
        <Auth onLogin={handleLogin} />
        <div style={{
          textAlign: "center",
          padding: 16
        }}>
          <a href="/offline" style={{color: "#38bdf8"}}>
            Continue with local scanner
          </a>
        </div>
      </Suspense>
    );
  }

  /*
   * Risk score helpers
   */

  const score =
    result?.risk_score == null
      ? null
      : Number(result.risk_score);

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

  const riskClass =
    score === null
      ? "none"
      : score >= 60
        ? "high"
        : score >= 30
          ? "medium"
          : score > 0
            ? "low"
            : "none";

  /*
   * Sidebar navigation
   */

  const navigationItems = [
    {
      to: "/dashboard",
      icon: LayoutDashboard,
      label: "Overview"
    },
    {
      to: "/scanner",
      icon: Search,
      label: "Threat Scanner"
    },
    {
      to: "/history",
      icon: Clock3,
      label: "Scan History"
    },
    {
      to: "/correlations",
      icon: Activity,
      label: "Threat Correlation"
    },
    {
      to: "/intelligence",
      icon: Globe,
      label: "Threat Intelligence"
    },
    { to: "/assistant", icon: ShieldCheck, label: "AI Assistant" }
  ];

  const pageTitles = {
    "/assistant": "CyberTrace Assist",
    "/dashboard": "Overview",
    "/scanner": "Threat Scanner",
    "/history": "Scan History",
    "/correlations": "Threat Correlation",
    "/intelligence": "Threat Intelligence"
  };

  const currentPageTitle =
    pageTitles[location.pathname] || "Overview";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <NavLink
          className="brand"
          to="/dashboard"
        >
          <div className="brand-mark">
            <ShieldCheck size={25} />
          </div>

          <div>
            <div className="brand-name">
              CyberTrace
            </div>

            <div className="brand-subtitle">
              CYBER INTELLIGENCE
            </div>
          </div>
        </NavLink>

        <div className="nav-label">
          WORKSPACE
        </div>

        <nav className="navigation">
          {navigationItems.map(
            ({ to, icon: Icon, label }) => (
              <NavLink
                key={to}
                to={to}
                className={({ isActive }) =>
                  `nav-item ${isActive ? "active" : ""}`
                }
              >
                <Icon size={18} />
                {label}
              </NavLink>
            )
          )}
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
              Understand suspicious activity
              before it becomes a bigger risk.
            </p>

            <div className="protection-status">
              <span />
              {serviceLabels[serviceHealth]}
            </div>
          </div>

          <div className="sidebar-footer">
            CYBERTRACE · DEVELOPMENT BUILD
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumb">
            Workspace
            <span>/</span>
            <strong>{currentPageTitle}</strong>
          </div>

          <div className="topbar-right">
            <span
              className="environment"
              role="status"
              style={{ color: serviceColors[serviceHealth] }}
            >
              <span style={{
                background: serviceColors[serviceHealth]
              }} />
              {serviceLabels[serviceHealth]}
            </span>

            <div className="signed-in-user">
              <span className="signed-in-name">
                {currentUser.full_name}
              </span>

              <div className="avatar">
                {(
                  currentUser.full_name ||
                  "CT"
                )
                  .split(/\s+/)
                  .slice(0, 2)
                  .map(part => part[0])
                  .join("")
                  .toUpperCase()}
              </div>

              <button
                className="auth-logout"
                onClick={handleLogout}
              >
                <LogOut size={15} />
                Sign out
              </button>
            </div>
          </div>
        </header>

        <Suspense fallback={<WorkspaceLoading />}>
        <Routes>
          <Route path="/assistant" element={<><ScreenshotScanner token={token} apiUrl={API_URL} /><AIAssistant token={token} currentUser={currentUser} onLogout={handleLogout} apiUrl={API_URL} /></>} />
          <Route
            path="/"
            element={
              <Navigate
                to="/dashboard"
                replace
              />
            }
          />

          <Route
            path="/dashboard"
            element={<Dashboard />}
          />

          <Route
            path="/intelligence"
            element={
              <>
                <GlobalThreatMonitor token={token} />
                <ThreatIntelligenceExplorer token={token} />
              </>
            }
          />

          {/* Multi-channel threat scanner */}

          <Route
            path="/scanner"
            element={
              <>
                <ScannerSelector
                  scannerType={scannerType}
                  onSelect={selectScanner}
                  disabled={scannerBusy}
                />

                {scannerType === "file" ? (
                  <FileScanner
                    token={token}
                    apiUrl={API_URL}
                    onLogout={handleLogout}
                    onLoadingChange={handleMessageLoadingChange}
                    externalLoading={scannerBusy}
                  />
                ) : scannerType === "url" ? (
                  <>
                    <section
                      className="page-heading"
                      id="scanner"
                    >
                      <div>
                        <div className="eyebrow">
                          <Radar size={15} />
                          PROACTIVE THREAT ANALYSIS
                        </div>

                        <h1>
                          See beyond the{" "}
                          <span>suspicious.</span>
                        </h1>

                        <p className="page-description">
                          Analyze a URL, understand its
                          risk indicators, and make informed
                          security decisions.
                        </p>
                      </div>

                      <div className="scanner-badge">
                        <ShieldCheck size={17} />
                        Preliminary URL Analysis
                      </div>
                    </section>

                    <section className="scanner-card">
                      <div className="section-heading">
                        <div className="section-icon">
                          <LinkIcon size={19} />
                        </div>

                        <div>
                          <h2>
                            URL Security Scanner
                          </h2>

                          <p>
                            Submit a link for an explainable,
                            preliminary assessment.
                          </p>
                        </div>
                      </div>

                      <form onSubmit={scanUrl}>
                        <label
                          className="field-label"
                          htmlFor="url-input"
                        >
                          WEBSITE URL
                        </label>

                        <div className="url-input-row">
                          <Search
                            className="input-icon"
                            size={19}
                          />

                          <input
                            id="url-input"
                            type="text"
                            value={url}
                            disabled={scannerBusy}
                            onChange={event =>
                              setUrl(event.target.value)
                            }
                            placeholder="https://example.com"
                            autoComplete="url"
                          />

                          <button
                            className="scan-button"
                            type="submit"
                            disabled={scannerBusy}
                          >
                            {loading ? (
                              <LoaderCircle
                                className="spin"
                                size={18}
                              />
                            ) : (
                              <Search size={18} />
                            )}

                            {loading
                              ? "Analyzing..."
                              : "Analyze URL"}

                            {!loading && (
                              <ArrowUpRight size={17} />
                            )}
                          </button>
                        </div>

                        <div className="input-hint">
                          <LockKeyhole size={14} />
                          The scanner checks configured
                          indicators and does not open
                          the submitted website.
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

                    {result && score !== null ? (
                      <section className="results-section">
                        <div className="results-heading">
                          <div>
                            <div className="eyebrow">
                              ANALYSIS COMPLETE
                            </div>

                            <h2>
                              Security assessment
                            </h2>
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
                                  "--score-angle": `${
                                    Math.max(
                                      0,
                                      Math.min(100, score)
                                    ) * 3.6
                                  }deg`
                                }}
                              >
                                <div className="score-inner">
                                  <strong>
                                    {score}
                                  </strong>

                                  <span>
                                    {" "}/ 100
                                  </span>
                                </div>
                              </div>

                              <div className="score-description">
                                <span
                                  className={
                                    `risk-label risk-${riskClass}`
                                  }
                                >
                                  {riskLabel}
                                </span>

                                <p>
                                  {result.summary ||
                                    result.explanation ||
                                    "Analysis completed."}
                                </p>
                              </div>
                            </div>

                            <div className="score-disclaimer">
                              This heuristic score is not a
                              probability of maliciousness.
                            </div>
                          </article>

                          <ScanResultDetails result={result} />
                        </div>
                      </section>
                    ) : (
                      <section className="empty-state">
                        <div className="empty-state-icon">
                          <Radar size={27} />
                        </div>

                        <h2>
                          Your next scan starts here.
                        </h2>

                        <p>
                          Submit a URL above to see its
                          preliminary risk assessment
                          and evidence-based explanation.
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
                  </>
                ) : (
                  <MessageScanner
                    key={scannerType}
                    token={token}
                    currentUser={currentUser}
                    initialChannel={scannerType}
                    onLogout={handleLogout}
                    onScanComplete={loadHistory}
                    hideChannelSelector={true}
                    onLoadingChange={handleMessageLoadingChange}
                    externalLoading={scannerBusy}
                  />
                )}
              </>
            }
          />

          {/* Multi-channel Scan History */}

          <Route
            path="/history"
            element={
              <section
                className="history-section"
                id="history"
              >
                <div className="history-heading">
                  <div>
                    <h2>
                      Recent scans
                    </h2>

                    <p>
                      Saved analyses retrieved
                      from CyberTrace.
                    </p>
                  </div>

                  <button
                    className="scan-button"
                    onClick={loadHistory}
                    disabled={historyLoading}
                  >
                    {historyLoading ? (
                      <LoaderCircle
                        className="spin"
                        size={15}
                      />
                    ) : (
                      <RefreshCw size={15} />
                    )}

                    Refresh
                  </button>
                </div>

                {historyError && (
                  <div className="error-message">
                    <AlertTriangle size={18} />
                    {historyError}
                  </div>
                )}

                {historyLoading ? (
                  <div className="history-empty">
                    <LoaderCircle
                      className="spin"
                      size={18}
                    />
                    Loading saved scans...
                  </div>
                ) : history.length === 0 ? (
                  <div className="history-empty">
                    <Clock3 size={18} />
                    No saved analyses found.
                  </div>
                ) : (
                  <div className="history-list">
                    {history.map(item => {
                      const channel =
                        SCANNER_CHANNELS.find(
                          entry =>
                            entry.id === item.evidenceType
                        );

                      const Icon =
                        channel?.icon || Clock3;

                      const label = channel
                        ? channel.name.replace(
                            "Scanner",
                            "Scan"
                          )
                        : "Other Evidence";

                      const isUrl =
                        item.evidenceType === "url";

                      return (
                        <div
                          className="history-row"
                          key={item.id}
                        >
                          <div
                            className="history-symbol"
                            style={{
                              color:
                                channel?.color ||
                                "#94a3b8"
                            }}
                          >
                            <Icon size={17} />
                          </div>

                          <div
                            className="history-url"
                            style={{
                              minWidth: 0,
                              overflowWrap: "anywhere"
                            }}
                          >
                            <strong
                              style={{
                                display: "block",
                                overflowWrap: "anywhere",
                                wordBreak: "break-word",
                                cursor: "text",
                                userSelect: "text"
                              }}
                            >
                              {label}

                              {isUrl && (
                                <span
                                  style={{
                                    display: "block",
                                    overflowWrap: "anywhere"
                                  }}
                                >
                                  {item.url ||
                                    "URL unavailable"}
                                </span>
                              )}
                            </strong>

                            <span>
                              {formatTime(item.scannedAt)}
                              {" · "}
                              Analysis #{item.id}
                            </span>

                            {isUrl && item.url && (
                              <div
                                style={{
                                  marginTop: "8px"
                                }}
                              >
                                <button
                                  type="button"
                                  onClick={() =>
                                    copyScanUrl(item)
                                  }
                                  aria-label={
                                    `Copy URL from analysis ${item.id}`
                                  }
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: "5px",
                                    padding: "5px 9px",
                                    border:
                                      "1px solid rgba(148,163,184,0.3)",
                                    borderRadius: "6px",
                                    background: "transparent",
                                    color: "#94a3b8",
                                    fontSize: "11px",
                                    cursor: "pointer"
                                  }}
                                >
                                  <Copy size={12} />

                                  {copiedId === item.id
                                    ? "Copied"
                                    : copyErrorId === item.id
                                      ? "Copy failed"
                                      : "Copy URL"}
                                </button>
                              </div>
                            )}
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
                      );
                    })}
                  </div>
                )}
              </section>
            }
          />

          {/* Threat Correlation */}

          <Route
            path="/correlations"
            element={
              <div id="correlations">
                <CorrelationDashboard />
              </div>
            }
          />

          <Route
            path="*"
            element={
              <Navigate
                to="/dashboard"
                replace
              />
            }
          />
        </Routes>
        </Suspense>

        <footer className="page-footer">
          <span>
            CYBERTRACE © 2026
          </span>

          <span>
            Designed for awareness.
            Built for safer decisions.
          </span>
        </footer>
      </main>
    </div>
  );
}