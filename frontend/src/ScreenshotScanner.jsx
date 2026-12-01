import { useAssistantLanguage } from "./assistantLanguage";

import React, { useState, useRef } from "react";

export default function ScreenshotScanner({
  token,
  apiUrl
}) {
  const { lang, setLang, tr } = useAssistantLanguage();
  const [file, setFile] = useState(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [languages, setLanguages] = useState([]);
  const [notice, setNotice] = useState("");
  const lock = useRef(false);
  const fileInput = useRef(null);

  const base = (
    apiUrl || "http://127.0.0.1:8001"
  ).replace(/\/$/, "");

  async function request(path, body, json = false) {
    const response = await fetch(
      `${base}/api/assistant/${path}`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          ...(json
            ? {"Content-Type": "application/json"}
            : {})
        },
        body: json ? JSON.stringify(body) : body,
        signal: AbortSignal.timeout(120000)
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(
        typeof data.detail === "string"
          ? data.detail
          : "Request failed."
      );
    }

    return data;
  }

  async function extract() {
    if (!file || lock.current) return;

    if (file.size > 5 * 1024 * 1024) {
      setError("Maximum image size is 5 MB.");
      return;
    }

    lock.current = true;
    setBusy(true);
    setError("");
    setResult(null);
    setText("");
    setNotice("");

    try {
      const body = new FormData();
      body.append("file", file);

      const data = await request(
        "screenshot", body
      );

      setText(data.text || "");
      setLanguages(data.languages || []);

      setNotice(
        data.truncated
          ? "Text shortened to 3000 characters."
          : data.text
          ? "Review the extracted text below."
          : "No readable text found."
      );
    } catch (err) {
      setError(err.message);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }

  async function analyze() {
    if (text.trim().length < 3 || lock.current) {
      return;
    }

    lock.current = true;
    setBusy(true);
    setError("");
    setResult(null);

    try {
      const data = await request(
        "chat",
        {
          message: text.trim(),
          use_ai: false,
          language: lang
        },
        true
      );

      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }

  function clear() {
    setFile(null);
    setText("");
    setResult(null);
    setError("");
    setNotice("");
    setLanguages([]);

    if (fileInput.current) {
      fileInput.current.value = "";
    }
  }

  const trusted = new Set([
    "https://cybercrime.gov.in/",
    "https://sancharsaathi.gov.in/",
    "https://scores.sebi.gov.in/",
    "https://consumerhelpline.gov.in/"
  ]);

  const button = {
    background: "#0891b2",
    color: "#ffffff",
    border: "none",
    borderRadius: 8,
    padding: "10px 16px",
    cursor: busy ? "wait" : "pointer"
  };

  return (
    <section style={{
      background: "#0f172a",
      color: "#e2e8f0",
      border: "1px solid #334155",
      borderRadius: 16,
      padding: 22,
      margin: "16px 0",
      overflowWrap: "anywhere"
    }}>
      <select
          value={lang}
          onChange={e => setLang(e.target.value)}
          aria-label={tr("Interface language")}
          style={{
            background: "#172a40",
            color: "#ffffff",
            padding: 10,
            borderRadius: 8,
            marginBottom: 12
          }}
        >
          <option value="en">English</option>
          <option value="kn">ಕನ್ನಡ</option>
          <option value="hi">हिन्दी</option>
        </select>

        <h2 style={{marginTop: 0}}>{tr("Screenshot Intelligence")}</h2>

      <p>{tr("Upload a suspicious SMS, WhatsApp message, email or payment screenshot.")}</p>

      <p style={{color: "#fbbf24", fontSize: 13}}>{tr("Crop or hide OTPs, passwords, account numbers and other private details before uploading. Images are processed by the CyberTrace backend.")}</p>

      <input
        ref={fileInput}
        type="file"
        accept="image/png,image/jpeg,image/webp"
        disabled={busy}
        onChange={e => {
          setFile(e.target.files?.[0] || null);
          setText("");
          setResult(null);
          setError("");
          setNotice("");
        }}
      />

      <div style={{
        display: "flex",
        flexWrap: "wrap",
        gap: 10,
        marginTop: 16
      }}>
        <button
          style={button}
          disabled={!file || busy}
          onClick={extract}
        >{tr("Extract screenshot text")}</button>

        <button
          style={button}
          disabled={busy}
          onClick={clear}
        >{tr("Clear")}</button>
      </div>

      {busy && <p>{tr("Processing, please wait...")}</p>}

      {error && (
        <p role="alert" style={{color: "#fca5a5"}}>
          {tr(error)}
        </p>
      )}

      {notice && <p>{tr(notice)}</p>}

      {languages.length > 0 && (
        <p>
          {tr("OCR languages:")} {languages.join(", ")}
        </p>
      )}

      <textarea
        aria-label={tr("Extracted screenshot text")}
        placeholder={tr("Extracted text appears here...")}
        value={text}
        maxLength={3000}
        disabled={busy}
        onChange={e => {
          setText(e.target.value);
          setResult(null);
        }}
        rows={6}
        style={{
          width: "100%",
          boxSizing: "border-box",
          margin: "16px 0",
          padding: 12,
          background: "#020617",
          color: "#e2e8f0",
          border: "1px solid #475569",
          borderRadius: 8,
          resize: "vertical"
        }}
      />

      <button
        style={button}
        disabled={busy || text.trim().length < 3}
        onClick={analyze}
      >{tr("Analyze extracted text")}</button>

      {result && (
        <div style={{marginTop: 20}}>
          <h3>{tr("Analysis result")}</h3>

          <p>
            {tr("Category:")} {tr(result.scam_type || "unknown")}
          </p>

          <p>
            {tr("Urgency:")} {tr(result.urgency)}
          </p>

          <h4>{tr("Recommended recovery actions")}</h4>

          <ol>
            {[...new Set(
              result.recovery_actions || []
            )].map(action => (
              <li key={action}>{tr(action)}</li>
            ))}
          </ol>

          <h4>{tr("Official reporting resources")}</h4>

          {(result.reporting_portals || [])
            .filter(portal => trusted.has(portal.url))
            .map(portal => (
              <p key={portal.url}>
                <a
                  href={portal.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{color: "#67e8f9"}}
                >
                  {tr(portal.name)}
                </a>
              </p>
            ))}

          <p>
            {tr("Financial cyber fraud helpline:")}{" "}
            <a
              href="tel:1930"
              style={{color: "#67e8f9"}}
            >
              1930
            </a>
          </p>

          <button
            style={button}
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(
                  text
                );
                setNotice(
                  "Text copied. Paste it into the "
                  + "AI Assistant to prepare a complaint."
                );
              } catch {
                setError(
                  "Clipboard unavailable. "
                  + "Copy the text manually."
                );
              }
            }}
          >{tr("Copy text for complaint")}</button>

          <p style={{fontSize: 12, opacity: 0.8}}>{tr("Automated classification may be incorrect. CyberTrace is independent and is not affiliated with government authorities. No complaint is automatically submitted.")}</p>
        </div>
      )}
    </section>
  );
}
