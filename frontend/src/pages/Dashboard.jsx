
import {
  ShieldCheck,
  Search,
  Globe,
  History,
  Activity,
  ArrowUpRight
} from "lucide-react";

import { Link } from "react-router-dom";
import ThreatGlobe from "../components/ThreatGlobe";

export default function Dashboard() {
  const features = [
    {
      icon: Search,
      title: "URL Scanner",
      description: "Analyze suspicious website links.",
      path: "/scanner"
    },
    {
      icon: Globe,
      title: "Threat Intelligence",
      description: "Explore reported malicious URLs.",
      path: "/intelligence"
    },
    {
      icon: History,
      title: "Scan History",
      description: "Review your previous analyses.",
      path: "/history"
    },
    {
      icon: Activity,
      title: "Threat Correlation",
      description: "Explore relationships between threats.",
      path: "/correlations"
    }
  ];

  return (
    <div
      className="cybertrace-dashboard"
      style={{
        paddingTop: "24px",
        minWidth: 0
      }}
    >
      <section className="page-heading">
        <div>
          <div className="eyebrow">
            <ShieldCheck size={16} />
            CYBERTRACE SECURITY CENTER
          </div>

          <h1>
            Global Security <span>Overview.</span>
          </h1>

          <p className="page-description">
            Monitor reported cyber threats, analyze
            suspicious links, and explore your security
            activity from one command center.
          </p>
        </div>

        <div className="scanner-badge">
          <ShieldCheck size={17} />
          Security Command Center
        </div>
      </section>

      <section
        className="global-monitor"
        style={{
          position: "relative",
          width: "100%",
          margin: "20px 0 28px",
          padding: 0,
          border: "none",
          borderRadius: 0,
          boxShadow: "none",
          background: "transparent",
          overflow: "visible"
        }}
      >
        <div
          className="monitor-header"
          style={{
            padding: "12px 0 8px",
            position: "relative",
            zIndex: 2
          }}
        >
          <div>
            <div className="monitor-kicker">
              GLOBAL THREAT VISUALIZATION
            </div>

            <h2>Worldwide Cyber Threat Landscape</h2>

            <p>
              Explore the CyberTrace interactive
              globe visualization.
            </p>
          </div>
        </div>

        <div
          className="monitor-map"
          style={{
            position: "relative",
            width: "100%",
            height: "clamp(500px, 70vh, 760px)",
            minHeight: "500px",
            margin: 0,
            padding: 0,
            border: "none",
            borderRadius: 0,
            boxShadow: "none",
            background: "transparent",
            overflow: "hidden"
          }}
        >
          <ThreatGlobe />
        </div>

        <div
          className="monitor-footnote"
          style={{
            padding: "12px 0",
            color: "#728799",
            fontSize: "10px",
            lineHeight: 1.7,
            border: "none",
            background: "transparent"
          }}
        >
          This globe is an illustrative visualization.
          It does not represent verified live attacks
          or their geographic origins.
          Visit Threat Intelligence for URLhaus
          threat reports.
        </div>
      </section>

      <section style={{ marginTop: "30px" }}>
        <div className="history-heading">
          <div>
            <h2>Security Tools</h2>
            <p>
              Choose a CyberTrace tool to get started.
            </p>
          </div>
        </div>

        <div
          style={{
            display: "grid",
            gridTemplateColumns:
              "repeat(auto-fit, minmax(220px, 1fr))",
            gap: "18px",
            marginTop: "20px"
          }}
        >
          {features.map(
            ({ icon: Icon, title, description, path }) => (
              <Link
                key={title}
                to={path}
                className="result-card"
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: "12px",
                  padding: "22px",
                  color: "inherit",
                  textDecoration: "none"
                }}
              >
                <Icon size={25} />

                <h3 style={{ margin: 0 }}>
                  {title}
                </h3>

                <p style={{ margin: 0, flex: 1 }}>
                  {description}
                </p>

                <span
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "6px",
                    color: "#38bdf8",
                    fontSize: "13px",
                    fontWeight: 600
                  }}
                >
                  Open tool
                  <ArrowUpRight size={15} />
                </span>
              </Link>
            )
          )}
        </div>
      </section>
    </div>
  );
}
