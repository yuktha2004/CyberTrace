import { scannerFetch, localFile } from "./services/fallbackIntegration";
import { useState, useRef } from "react";

import {
  FileSearch, ShieldCheck, Upload,
  AlertTriangle, Copy, LoaderCircle
} from "lucide-react";

export default function FileScanner({
  token,
  apiUrl,
  onLogout,
  onLoadingChange,
  externalLoading
}) {

  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const inputRef = useRef(null);
  const lock = useRef(false);

  const panel = {
    background: "#0f172a",
    border: "1px solid #334155",
    borderRadius: 14,
    padding: 20,
    marginBottom: 16,
    overflowWrap: "anywhere",
    color: "#e2e8f0"
  };

  const muted = {
    color: "#94a3b8",
    fontSize: 13,
    lineHeight: 1.7
  };

  async function scan() {

    if (!file || lock.current || externalLoading) return;

    if (!file.size || file.size > 10 * 1024 * 1024) {
      setError("Choose a non-empty file up to 10 MB.");
      return;
    }

    lock.current = true;
    setBusy(true);
    onLoadingChange?.(true);
    setError("");
    setNotice("");
    setResult(null);

    try {
      const body = new FormData();
      body.append("file", file);

      const response = await scannerFetch(
        `${apiUrl}/api/assistant/file-scan`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`
          },
          body,
          cache: "no-store",
          signal: AbortSignal.timeout(60000)
        }
      );

      if (response.status === 401) {
        onLogout?.();
        return;
      }

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          typeof data.detail === "string"
            ? data.detail
            : "File analysis failed."
        );
      }

      setResult(data);

    } catch (err) {
      if (err.fallbackAllowed &&
          localStorage.getItem("cybertrace_token") === token) {
        try {
          const local = await localFile(file);
          if (localStorage.getItem("cybertrace_token") === token) {
            setResult(local);
          }
          return;
        } catch (localError) {
          setError(localError.message);
          return;
        }
      }

      setError(err.message || "File analysis failed.");
    } finally {
      lock.current = false;
      setBusy(false);
      onLoadingChange?.(false);
    }
  }

  function clear() {
    setFile(null);
    setResult(null);
    setError("");
    setNotice("");

    if (inputRef.current) {
      inputRef.current.value = "";
    }
  }

  const color =
    result?.risk_score >= 60 ? "#f87171" :
    result?.risk_score >= 30 ? "#fbbf24" :
    "#38bdf8";

  return (
    <>
      <section className="page-heading">
        <div>
          <div className="eyebrow">
            <FileSearch size={15} />
            STATIC FILE INTELLIGENCE
          </div>

          <h1>
            Inspect before you <span>open.</span>
          </h1>

          <p className="page-description">
            Examine file fingerprints, signatures and
            suspicious attachment characteristics.
          </p>
        </div>

        <div className="scanner-badge">
          <ShieldCheck size={17} />
          Static File Analysis
        </div>
      </section>

      <section className="scanner-card">
        <div className="section-heading">
          <div className="section-icon">
            <FileSearch size={21} />
          </div>
          <div>
            <h2>File Security Scanner</h2>
            <p>Preliminary attachment risk assessment</p>
          </div>
        </div>

        <div style={{
          ...panel,
          border: "1px dashed #475569",
          textAlign: "center",
          padding: 28
        }}>
          <Upload size={32} color="#38bdf8" />

          <h3>Select a file for inspection</h3>

          <p style={muted}>
            Maximum 10 MB. Files are never executed.
          </p>

          <input
            ref={inputRef}
            type="file"
            disabled={busy || externalLoading}
            aria-label="Select file for security analysis"
            onChange={e => {
              setFile(e.target.files?.[0] || null);
              setResult(null);
              setError("");
              setNotice("");
            }}
            style={{
              maxWidth: "100%",
              color: "#cbd5e1",
              margin: "12px 0"
            }}
          />

          {file && (
            <p style={muted}>
              {file.name} · {file.size.toLocaleString()} bytes
            </p>
          )}
        </div>

        <p style={{...muted, color: "#fbbf24"}}>
          Files are uploaded to the CyberTrace backend
          for temporary processing. They are not added
          to scan history or sent to external services.
          Avoid uploading confidential files.
        </p>

        <div style={{
          display: "flex",
          gap: 12,
          flexWrap: "wrap"
        }}>
          <button
            className="scan-button"
            disabled={!file || busy || externalLoading}
            onClick={scan}
          >
            {busy
              ? <LoaderCircle className="spin" size={17} />
              : <ShieldCheck size={17} />}
            {busy ? "Inspecting..." : "Analyze File"}
          </button>

          <button
            className="scan-button"
            disabled={busy || externalLoading}
            onClick={clear}
          >
            Clear
          </button>
        </div>

        {error && (
          <p className="error-message" role="alert">
            <AlertTriangle size={17} />
            {error}
          </p>
        )}
      </section>

      {result && (
        <section className="results-section">

          <div style={panel}>
            <div className="eyebrow">
              ANALYSIS COMPLETE
            </div>

            <h2>File security assessment</h2>

            <div style={{
              display: "flex",
              alignItems: "center",
              gap: 22,
              flexWrap: "wrap"
            }}>
              <div style={{
                width: 116,
                height: 116,
                borderRadius: "50%",
                border: `6px solid ${color}`,
                display: "grid",
                placeItems: "center",
                color,
                fontSize: 30,
                fontWeight: 700
              }}>
                {result.risk_score}/100
              </div>

              <div>
                <h3 style={{color}}>
                  {result.risk_category}
                </h3>
                <p style={muted}>
                  {result.filename}
                </p>
                <p style={muted}>
                  {result.detected_format}
                </p>
                <p style={muted}>
                  {result.size_bytes.toLocaleString()} bytes
                </p>
              </div>
            </div>

            <p style={muted}>{result.disclaimer}</p>
          </div>

          <div style={panel}>
            <h3>Detected security indicators</h3>

            {result.indicators.length === 0 ? (
              <p style={muted}>
                No configured indicators detected.
                This does not prove the file is safe.
              </p>
            ) : result.indicators.map(item => (
              <div key={item.code} style={{
                padding: "12px 0",
                borderBottom: "1px solid #334155",
                display: "flex",
                justifyContent: "space-between",
                gap: 12
              }}>
                <span>{item.description}</span>
                <strong style={{color: "#fbbf24"}}>
                  +{item.weight}
                </strong>
              </div>
            ))}

            <p style={muted}>
              Combined indicator weights are capped at 100.
            </p>
          </div>

          <div style={panel}>
            <h3>File fingerprints</h3>

            {Object.entries(result.hashes).map(
              ([algorithm, hash]) => (
                <div key={algorithm} style={{
                  marginBottom: 16
                }}>
                  <strong>{algorithm.toUpperCase()}</strong>

                  <p style={{
                    fontFamily: "monospace",
                    overflowWrap: "anywhere",
                    color: "#67e8f9"
                  }}>
                    {hash}
                  </p>

                  <button
                    className="scan-button"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(hash);
                        setNotice(
                          algorithm.toUpperCase() + " copied."
                        );
                      } catch {
                        setNotice("Copy failed. Select the hash manually.");
                      }
                    }}
                  >
                    <Copy size={14} /> Copy
                  </button>
                </div>
              )
            )}

            {notice && <p role="status">{notice}</p>}

            <p style={muted}>
              Hashes identify file contents. They do not
              independently establish whether a file is malicious.
            </p>
          </div>

          {result.archive && (
            <div style={panel}>
              <h3>Archive inspection</h3>

              <p>
                Entries: {result.archive.entry_count}
              </p>

              <p style={muted}>
                Declared expanded size:{" "}
                {result.archive.declared_uncompressed_bytes
                  .toLocaleString()} bytes
              </p>

              <div style={{
                maxHeight: 350,
                overflowY: "auto"
              }}>
                {result.archive.entries.map((entry, i) => (
                  <div key={i} style={{
                    borderBottom: "1px solid #334155",
                    padding: 10
                  }}>
                    <strong>{entry.name}</strong>

                    <p style={muted}>
                      {entry.size.toLocaleString()} bytes
                    </p>

                    {entry.flags.map(flag => (
                      <p key={flag} style={{
                        color: "#fbbf24",
                        fontSize: 13
                      }}>
                        {flag}
                      </p>
                    ))}
                  </div>
                ))}
              </div>

              {result.archive.truncated && (
                <p style={muted}>
                  Display limited to the first 100 entries.
                </p>
              )}
            </div>
          )}

          <div style={panel}>
            <h3>Protect yourself</h3>

            <p>
              Do not open unexpected attachments.
              Verify the sender independently and use
              a trusted antivirus before opening files.
            </p>

            {result.limitations.map(item => (
              <p key={item} style={muted}>{item}</p>
            ))}

            <p style={muted}>
              No file execution, external reputation
              lookup or permanent scan-history storage.
            </p>
          </div>
        </section>
      )}
    </>
  );
}
