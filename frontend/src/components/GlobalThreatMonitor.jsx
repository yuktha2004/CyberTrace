
import { useEffect, useState } from "react";
import {
  Activity,
  RadioTower,
  ExternalLink,
} from "lucide-react";

import { API_URL } from "../config/api";
const REFRESH_MS = 60000;

function formatThreatType(value) {
  if (!value) return "Reported threat";

  return String(value)
    .replace(/_/g, " ")
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

function formatTimestamp(value) {
  if (!value) return "Time unavailable";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? "Time unavailable"
    : date.toLocaleString();
}

function getSafeReference(value) {
  try {
    const url = new URL(value);

    if (
      url.protocol === "https:" &&
      url.hostname === "urlhaus.abuse.ch" &&
      /^\/url\/\d+\/?$/.test(url.pathname)
    ) {
      return url.href;
    }
  } catch {
    // Ignore invalid references.
  }

  return null;
}

export default function GlobalThreatMonitor({ token }) {
  const [overview, setOverview] = useState(null);
  const [feedState, setFeedState] = useState("connecting");
  const [lastUpdated, setLastUpdated] = useState(null);

  useEffect(() => {
    let active = true;

    async function refresh() {
      try {
        const headers = {};

        if (token) {
          headers.Authorization = `Bearer ${token}`;
        }

        const response = await fetch(
          `${API_URL}/api/intelligence/overview`,
          {
            headers,
            cache: "no-store",
          }
        );

        if (!response.ok) {
          throw new Error(
            `Intelligence API returned ${response.status}`
          );
        }

        const data = await response.json();

        if (
          data.status !== "connected" ||
          !Array.isArray(data.recent_threats)
        ) {
          throw new Error("Unexpected intelligence response");
        }

        if (!active) return;

        setOverview(data);
        setFeedState("connected");
        setLastUpdated(new Date());
      } catch (error) {
        if (!active) return;

        console.error(
          "CyberTrace intelligence feed:",
          error.message
        );

        setFeedState("unavailable");
      }
    }

    refresh();

    const timer = window.setInterval(
      refresh,
      REFRESH_MS
    );

    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [token]);

  const connected = feedState === "connected";

  const threats =
    connected && Array.isArray(overview?.recent_threats)
      ? overview.recent_threats.slice(0, 5)
      : [];

  return (
    <section
      className="global-monitor"
      aria-label="Global threat intelligence monitor"
    >
      <div className="monitor-header">
        <div>
          <div className="monitor-kicker">
            <span className="monitor-live-dot" />
            GLOBAL THREAT INTELLIGENCE
          </div>

          <h2 className="monitor-heading">
            Worldwide threat intelligence
          </h2>

          <p className="monitor-subtitle">
            Real malicious URL reports collected from URLhaus
          </p>
        </div>

        <div className="monitor-status">
          <RadioTower
            size={12}
            style={{
              verticalAlign: "middle",
              marginRight: 6,
            }}
          />

          {connected
            ? "URLHAUS FEED CONNECTED"
            : feedState === "connecting"
              ? "CONNECTING TO FEED"
              : "FEED NOT CONNECTED"}
        </div>
      </div>

      <div className="monitor-layout">
        <div className="monitor-map">
          <svg
            viewBox="0 0 1000 440"
            role="img"
            aria-label="Decorative world map without verified geographic threat locations"
          >
            <defs>
              <linearGradient
                id="monitorOcean"
                x1="0"
                y1="0"
                x2="1"
                y2="1"
              >
                <stop
                  offset="0%"
                  stopColor="#102b37"
                  stopOpacity=".5"
                />
                <stop
                  offset="100%"
                  stopColor="#06121c"
                  stopOpacity=".2"
                />
              </linearGradient>
            </defs>

            <rect
              width="1000"
              height="440"
              fill="url(#monitorOcean)"
            />

            {[88, 176, 264, 352].map((y) => (
              <line
                key={`h${y}`}
                x1="0"
                y1={y}
                x2="1000"
                y2={y}
                className="monitor-map-grid"
              />
            ))}

            {[125, 250, 375, 500, 625, 750, 875].map(
              (x) => (
                <line
                  key={`v${x}`}
                  x1={x}
                  y1="0"
                  x2={x}
                  y2="440"
                  className="monitor-map-grid"
                />
              )
            )}

            <g className="monitor-land">
              <path d="M80 92 L112 61 174 48 220 66 247 102 224 132 197 143 184 181 154 198 132 173 108 151 87 124Z" />
              <path d="M220 208 L250 220 270 257 260 300 242 343 220 380 204 346 209 302 192 265Z" />
              <path d="M420 82 L456 61 492 71 516 91 501 111 469 119 449 107Z" />
              <path d="M462 132 L505 113 551 126 579 157 568 201 541 239 523 286 493 278 477 231 451 195Z" />
              <path d="M535 80 L590 55 666 59 718 83 766 90 819 119 850 151 825 180 777 169 741 190 702 175 674 199 634 176 604 145 566 137Z" />
              <path d="M751 270 L789 253 829 267 846 296 820 322 780 318 755 298Z" />
              <path d="M875 350 L899 342 913 354 901 369 881 366Z" />
            </g>

            <text
              x="500"
              y="208"
              textAnchor="middle"
              fill="#9bb4c1"
              fontSize="19"
              fontWeight="600"
            >
              Geographic threat data unavailable
            </text>

            <text
              x="500"
              y="234"
              textAnchor="middle"
              fill="#7893a2"
              fontSize="13"
            >
              URLhaus reports do not provide verified
              attack locations
            </text>
          </svg>

          <div className="monitor-map-legend">
            <span>
              <i className="monitor-legend-dot" />
              URLHAUS INTELLIGENCE
            </span>

            <span>
              GEOGRAPHIC DATA NOT AVAILABLE
            </span>
          </div>
        </div>

        <div className="monitor-side">
          <div className="monitor-stat-grid">
            <div className="monitor-stat">
              <span>Reported indicators</span>
              <strong>
                {connected
                  ? overview.total_indicators
                  : "—"}
              </strong>
            </div>

            <div className="monitor-stat">
              <span>Reported online</span>
              <strong>
                {connected
                  ? overview.online_indicators
                  : "—"}
              </strong>
            </div>

            <div className="monitor-stat">
              <span>Reported offline</span>
              <strong>
                {connected
                  ? overview.offline_indicators
                  : "—"}
              </strong>
            </div>

            <div className="monitor-stat">
              <span>Dashboard refresh</span>
              <strong>60s</strong>
            </div>
          </div>

          <div className="monitor-feed">
            <div className="monitor-feed-title">
              <Activity
                size={12}
                style={{
                  verticalAlign: "middle",
                  marginRight: 6,
                }}
              />
              LATEST URLHAUS REPORTS
            </div>

            {connected && threats.length > 0 ? (
              threats.map((threat, index) => {
                const reference = getSafeReference(
                  threat.source_reference
                );

                return (
                  <div
                    className="monitor-feed-row"
                    key={threat.id ?? index}
                  >
                    <div
                      style={{
                        minWidth: 0,
                        flex: 1,
                      }}
                    >
                      <strong>
                        {formatThreatType(
                          threat.threat_type
                        )}
                      </strong>

                      <small
                        style={{
                          display: "block",
                          overflowWrap: "anywhere",
                          wordBreak: "break-word",
                        }}
                      >
                        {threat.indicator_value}
                      </small>

                      <small
                        style={{
                          display: "block",
                        }}
                      >
                        {formatTimestamp(
                          threat.first_seen
                        )}
                      </small>

                      {reference && (
                        <small
                          style={{
                            display: "block",
                          }}
                        >
                          <a
                            href={reference}
                            target="_blank"
                            rel="noopener noreferrer"
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: 4,
                            }}
                          >
                            View URLhaus report
                            <ExternalLink size={11} />
                          </a>
                        </small>
                      )}
                    </div>

                    <span className="monitor-severity">
                      {String(
                        threat.status || "UNKNOWN"
                      ).toUpperCase()}
                    </span>
                  </div>
                );
              })
            ) : (
              <p className="monitor-feed-empty">
                {feedState === "unavailable"
                  ? "The intelligence API is unavailable. No current database records can be displayed."
                  : feedState === "connecting"
                    ? "Connecting to CyberTrace intelligence API..."
                    : "No URLhaus indicators are currently stored."}
              </p>
            )}
          </div>
        </div>
      </div>

      <div className="monitor-footnote">
        {connected
          ? `Source: URLhaus. ${overview.total_indicators} stored indicators. Dashboard last checked ${
              lastUpdated
                ? lastUpdated.toLocaleTimeString()
                : "recently"
            }. Status values reflect the last synchronization, not continuous live verification.`
          : "The map is decorative. CyberTrace does not invent attack locations, geographic statistics, or threat events."}
      </div>
    </section>
  );
}
