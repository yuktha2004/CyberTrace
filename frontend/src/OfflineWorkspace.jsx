
import { useState, useRef } from "react";
import { ShieldCheck, Radar, WifiOff } from "lucide-react";

import {
  analyzeLocalUrl,
  analyzeLocalMessage,
  analyzeLocalFile
} from "./services/fallbackEngine";

const channels = [
  ["url", "URL"],
  ["email", "Email"],
  ["sms", "SMS"],
  ["whatsapp", "WhatsApp"],
  ["file", "File"]
];

const field = {
  width: "100%",
  boxSizing: "border-box",
  padding: 14,
  marginBottom: 12,
  borderRadius: 10,
  background: "#0f172a",
  color: "#e2e8f0",
  border: "1px solid #334155",
  font: "inherit"
};

export default function OfflineWorkspace() {
  const [channel, setChannel] = useState("url");
  const [content, setContent] = useState("");
  const [sender, setSender] = useState("");
  const [subject, setSubject] = useState("");
  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const lock = useRef(false);

  function clear() {
    setContent("");
    setSender("");
    setSubject("");
    setFile(null);
    setResult(null);
    setError("");
  }

  async function scan(event) {
    event.preventDefault();

    if (lock.current) return;

    lock.current = true;
    setBusy(true);
    setResult(null);
    setError("");

    try {
      let data;

      if (channel === "file") {
        if (!file) throw new Error("Choose a file.");
        if (!file.size) throw new Error("File is empty.");
        data = await analyzeLocalFile(file);
      } else if (channel === "url") {
        data = analyzeLocalUrl(content);
      } else {
        data = analyzeLocalMessage(
          content, channel, sender, subject
        );
      }

      if (!Number.isFinite(Number(data.risk_score))) {
        throw new Error("Invalid analysis result.");
      }

      setResult(data);
    } catch (err) {
      setError(err.message || "Local analysis failed.");
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }

  const score = Number(result?.risk_score || 0);

  const color =
    score >= 60 ? "#f87171" :
    score >= 30 ? "#fbbf24" :
    score > 0 ? "#38bdf8" : "#34d399";

  const indicators = Array.isArray(result?.indicators)
    ? result.indicators : [];

  return (
    <main style={{
      minHeight: "100vh",
      background: "#07111f",
      color: "#e2e8f0",
      padding: "24px 16px",
      boxSizing: "border-box"
    }}>
      <div style={{
        maxWidth: 900,
        margin: "0 auto"
      }}>
        <div className="eyebrow">
          <ShieldCheck size={20} />
          CYBERTRACE LOCAL WORKSPACE
        </div>

        <h1>Protection beyond connectivity.</h1>

        <div style={{
          padding: 16,
          border: "1px solid #92400e",
          background: "#78350f22",
          borderRadius: 12,
          margin: "20px 0"
        }}>
          <WifiOff size={18} />
          {" "}Browser analysis only.
          <p>
            No live threat intelligence, cloud AI or
            account access. Inputs are processed locally
            and results are not saved by this workspace.
          </p>
        </div>

        <a href="/" style={{color: "#38bdf8"}}>
          Return to online workspace
        </a>

        <section className="scanner-card"
          style={{marginTop: 24}}>

          <div className="eyebrow">
            <Radar size={18} />
            LOCAL THREAT SCANNER
          </div>

          <div style={{
            display: "flex",
            flexWrap: "wrap",
            gap: 8,
            margin: "20px 0"
          }}>
            {channels.map(([id, label]) => (
              <button
                key={id}
                type="button"
                disabled={busy}
                aria-pressed={channel === id}
                onClick={() => {
                  clear();
                  setChannel(id);
                }}
                style={{
                  padding: "12px 18px",
                  borderRadius: 9,
                  border: "1px solid #334155",
                  background: channel === id
                    ? "#075985" : "#0f172a",
                  color: "#e2e8f0",
                  cursor: "pointer"
                }}
              >
                {label}
              </button>
            ))}
          </div>

          <form onSubmit={scan}>

            {channel === "file" ? (
              <input
                key="file"
                type="file"
                aria-label="Choose file"
                disabled={busy}
                style={field}
                onChange={e => {
                  setFile(e.target.files?.[0] || null);
                  setResult(null);
                  setError("");
                }}
              />
            ) : (
              <>
                {channel === "email" && (
                  <>
                    <input
                      style={field}
                      aria-label="Sender"
                      placeholder="Sender (optional)"
                      value={sender}
                      maxLength={100}
                      disabled={busy}
                      onChange={e => setSender(e.target.value)}
                    />

                    <input
                      style={field}
                      aria-label="Subject"
                      placeholder="Subject (optional)"
                      value={subject}
                      maxLength={200}
                      disabled={busy}
                      onChange={e => setSubject(e.target.value)}
                    />
                  </>
                )}

                <textarea
                  style={{
                    ...field,
                    minHeight: channel === "url" ? 70 : 180
                  }}
                  aria-label="Content to analyze"
                  placeholder={
                    channel === "url"
                      ? "Paste a suspicious URL"
                      : "Paste suspicious message content"
                  }
                  value={content}
                  disabled={busy}
                  maxLength={channel === "url" ? 2048 : 50000}
                  onChange={e => setContent(e.target.value)}
                />
              </>
            )}

            <button
              type="submit"
              className="scan-button"
              disabled={busy}
            >
              {busy ? "Analyzing..." : "Analyze locally"}
            </button>
          </form>

          {error && (
            <p role="alert" style={{color: "#f87171"}}>
              {error}
            </p>
          )}
        </section>

        {result && (
          <section className="scanner-card"
            style={{marginTop: 20}}
            aria-live="polite">

            <div className="eyebrow">
              BROWSER ANALYSIS COMPLETE
            </div>

            <h2 style={{color, fontSize: 36}}>
              {score}/100
            </h2>

            <strong style={{color}}>
              {score >= 60 ? "HIGH SUSPICION" :
               score >= 30 ? "MODERATE SUSPICION" :
               score > 0 ? "LOW SUSPICION" :
               "NO OBVIOUS INDICATORS"}
            </strong>

            <p>{result.summary}</p>

            <h3>Detected indicators</h3>

            {indicators.length ? (
              <ul>
                {indicators.map((item, i) => (
                  <li key={i} style={{
                    marginBottom: 8,
                    overflowWrap: "anywhere"
                  }}>
                    {typeof item === "string"
                      ? item
                      : item.description ||
                        item.reason ||
                        item.code ||
                        "Detected indicator"}
                  </li>
                ))}
              </ul>
            ) : (
              <p>No configured indicators detected.</p>
            )}

            {result.sha256 && (
              <p style={{overflowWrap: "anywhere"}}>
                SHA-256: {result.sha256}
              </p>
            )}

            <p>{result.explanation}</p>

            <p style={{color: "#fbbf24"}}>
              Live intelligence was not checked.
              This is not antivirus protection.
              A low score does not establish safety.
              No analysis has been saved.
            </p>
          </section>
        )}

        <p style={{
          color: "#94a3b8",
          marginTop: 24
        }}>
          CYBERTRACE · LOCAL SECURITY ASSISTANCE
        </p>
      </div>
    </main>
  );
}
