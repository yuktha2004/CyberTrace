import { useAssistantLanguage } from "./assistantLanguage";

import React, { useState, useEffect, useRef } from "react";

const empty = {
  description: "",
  name: "",
  incident_date: "",
  amount: "",
  transaction_id: "",
  suspect_contact: ""
};

const portals = new Set([
  "https://cybercrime.gov.in/",
  "https://sancharsaathi.gov.in/",
  "https://scores.sebi.gov.in/",
  "https://consumerhelpline.gov.in/"
]);

const labels = {
  en: [
    "Describe what happened",
    "Send",
    "Recovery steps",
    "Draft complaint",
    "Clear history"
  ],
  kn: [
    "ಏನಾಯಿತು ಎಂದು ವಿವರಿಸಿ",
    "ಕಳುಹಿಸಿ",
    "ಸುರಕ್ಷತಾ ಕ್ರಮಗಳು",
    "ದೂರು ರಚಿಸಿ",
    "ಇತಿಹಾಸ ಅಳಿಸಿ"
  ],
  hi: [
    "बताएं क्या हुआ",
    "भेजें",
    "सुरक्षा के कदम",
    "शिकायत तैयार करें",
    "इतिहास मिटाएं"
  ]
};

export default function AIAssistant({
  token,
  currentUser,
  onLogout,
  apiUrl = "http://127.0.0.1:8001"
}) {
  const key = `cybertrace_assist_${currentUser?.id}`;

  const [messages, setMessages] = useState([]);
  const [remember, setRemember] = useState(false);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [status, setStatus] = useState(null);
  const { lang, setLang, tr } = useAssistantLanguage();
  const [useAI, setUseAI] = useState(true);
  const [listening, setListening] = useState(false);
  const [allowCloud, setAllowCloud] = useState(false);
  const [form, setForm] = useState(empty);
  const [draft, setDraft] = useState("");
  const [subject, setSubject] = useState("");
  const [editor, setEditor] = useState(false);

  const lock = useRef(false);
  const speech = useRef(null);
  const end = useRef(null);

  const t = labels[lang];

  // Backend API integration

  async function api(path, body) {
    const response = await fetch(
      `${apiUrl.replace(/\/$/, "")}/api/assistant/${path}`,
      {
        method: body === undefined ? "GET" : "POST",

        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json"
        },

        ...(body === undefined
          ? {}
          : { body: JSON.stringify(body) }),

        signal: AbortSignal.timeout(120000)
      }
    );

    if (response.status === 401) {
      onLogout?.();
      throw Error("Session expired. Sign in again.");
    }

    if (!response.ok) {
      throw Error(`Request failed (${response.status})`);
    }

    return response.json();
  }

  // AI availability

  async function refresh() {
    try {
      setStatus(await api("status"));
    } catch (e) {
      setStatus(null);
      setError(e.message);
    }
  }

  useEffect(() => {
    refresh();

    return () => {
      speech.current?.abort();
      window.speechSynthesis?.cancel();
    };
  }, [token, apiUrl]);

  useEffect(() => {
    end.current?.scrollIntoView({
      behavior: "smooth",
      block: "nearest"
    });
  }, [messages, busy]);


  // Incident history is session-only.

  useEffect(() => {
    try {
      localStorage.removeItem(key);
    } catch {
      // Browser storage may be unavailable.
    }
  }, [key]);

  function toggleHistory() {
    setRemember(false);
    setNotice(
      "For privacy, incident history is kept only in this session."
    );
  }

  // Request management

  async function run(fn) {
    if (lock.current) return;

    lock.current = true;
    setBusy(true);
    setError("");
    setNotice("");

    try {
      await fn();
    } catch (e) {
      setError(e.message || "Request failed");
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }

  // AI conversation

  function send(value = input) {
    const text = value.trim();

    if (text.length < 3 || text.length > 3000) {
      setError("Enter 3–3000 characters.");
      return;
    }

    run(async () => {
      setMessages(m => [
        ...m,
        { role: "user", text }
      ]);

      setInput("");

      try {
        const result = await api("chat", {
          message: text,
          use_ai: useAI,
          language: lang,
          allow_cloud: allowCloud,
          history: messages
            .filter(m => m.role === "user")
            .slice(-5)
            .map(m => String(m.text).slice(0, 1000))
        });

        setMessages(m => [
          ...m,
          {
            role: "assistant",
            result,
            incident:
              result.incident_context || text
          }
        ]);
      } catch (e) {
        setInput(text);
        throw e;
      }
    });
  }

  // Complaint generation

  function openDraft(incident) {
    setForm({
      ...empty,
      description: incident
    });

    setDraft("");
    setSubject("");
    setEditor(true);
  }

  function generate() {
    run(async () => {
      const result = await api("complaint", {
        ...form,
        language: lang
      });

      setDraft(result.complaint);
      setSubject(result.subject);

      setNotice(
        "Draft generated. Review before sharing."
      );
    });
  }

  // Copy complaint

  async function copy() {
    try {
      await navigator.clipboard.writeText(draft);
      setNotice("Copied.");
    } catch {
      setError(
        "Clipboard unavailable. Select and copy the draft manually."
      );
    }
  }

  // Download complaint

  function download() {
    const url = URL.createObjectURL(
      new Blob([draft], {
        type: "text/plain;charset=utf-8"
      })
    );

    const a = document.createElement("a");

    a.href = url;
    a.download = "CyberTrace-complaint.txt";
    a.click();

    setTimeout(
      () => URL.revokeObjectURL(url),
      1000
    );
  }

  // Assisted email drafting

  function email() {
    if (
      window.confirm(
        "Open your email application with this reviewed draft? Verify the official recipient yourself."
      )
    ) {
      window.location.href =
        `mailto:?subject=${encodeURIComponent(subject)}` +
        `&body=${encodeURIComponent(draft)}`;
    }
  }

  // Voice recognition

  function listen() {
    if (listening) {
      speech.current?.stop();
      setListening(false);
      return;
    }

    setError("");

    const Recognition =
      window.SpeechRecognition ||
      window.webkitSpeechRecognition;

    if (!Recognition) {
      setError(
        "Voice input is unavailable in this browser."
      );
      return;
    }

    if (
      !window.confirm(
        "Browser speech recognition may send audio to an external service. Continue?"
      )
    ) {
      return;
    }

    speech.current?.abort();

    const recognition = new Recognition();

    speech.current = recognition;

    recognition.continuous = false;
    recognition.interimResults = false;

    recognition.onstart = () => {
      setListening(true);
      setNotice("Listening. Speak clearly.");
    };

    recognition.onend = () => {
      setListening(false);
      setNotice("");
    };

    recognition.lang = {
      en: "en-IN",
      kn: "kn-IN",
      hi: "hi-IN"
    }[lang];

    recognition.onresult = event => {
      setInput(value =>
        (
          value +
          " " +
          event.results[0][0].transcript
        )
          .trim()
          .slice(0, 3000)
      );
    };

    recognition.onerror = event => {
      setListening(false);

      const errors = {
        "not-allowed":
          "Allow microphone access in browser settings.",
        "no-speech":
          "No speech detected. Try again or type your message.",
        "audio-capture":
          "Microphone unavailable. Check Windows input settings.",
        "network":
          "Speech service unavailable. Use text input.",
        "aborted":
          "Voice input stopped."
      };

      setError(
        errors[event.error] ||
        `Voice input: ${event.error}`
      );
    };

    try {
      recognition.start();
    } catch (e) {
      setError(e.message);
    }
  }

  // Voice output

  function speak(text) {
    if (!window.speechSynthesis) {
      setError("Speech output unavailable.");
      return;
    }

    window.speechSynthesis.cancel();

    const utterance =
      new SpeechSynthesisUtterance(text);

    utterance.lang = {
      en: "en-IN",
      kn: "kn-IN",
      hi: "hi-IN"
    }[lang];

    window.speechSynthesis.speak(utterance);
  }

  return (
    <section className="cta" lang={lang}>

      <style>{`

        .cta {
          color: #e2e8f0;
          background: #0b1424;
          border: 1px solid #263a50;
          border-radius: 20px;
          padding: clamp(12px, 3vw, 28px);
          font-family: inherit;
          overflow-wrap: anywhere;
        }

        .cta * {
          box-sizing: border-box;
        }

        .cta h1 {
          font-size: clamp(24px, 4vw, 36px);
          margin: 8px 0;
          color: #f8fafc;
        }

        .cta h2,
        .cta h3 {
          color: #e2e8f0;
        }

        .cta p {
          line-height: 1.6;
        }

        .cta .ctbar,
        .cta .ctactions {
          display: flex;
          gap: 8px;
          flex-wrap: wrap;
          align-items: center;
        }

        .cta .ctbar {
          justify-content: space-between;
        }

        .cta button,
        .cta select,
        .cta .ctlink {
          border: 1px solid #36516c;
          border-radius: 9px;
          padding: 10px 13px;
          background: #172a40;
          color: #e2e8f0;
          font: inherit;
          cursor: pointer;
          text-decoration: none;
        }

        .cta button:hover,
        .cta .ctlink:hover {
          background: #24425c;
        }

        .cta button:disabled {
          opacity: 0.45;
          cursor: not-allowed;
        }

        .cta .ctprimary {
          background: #087e91;
          color: white;
        }

        .cta textarea,
        .cta input {
          width: 100%;
          background: #0b1728;
          color: #f8fafc;
          border: 1px solid #36516c;
          border-radius: 9px;
          padding: 12px;
          font: inherit;
        }

        .cta textarea {
          resize: vertical;
        }

        .cta .ctpanel {
          background: #122237;
          border: 1px solid #29415a;
          border-radius: 14px;
          padding: 16px;
          margin: 14px 0;
        }

        .cta .ctchat {
          max-height: 65vh;
          overflow: auto;
          padding: 8px;
          min-height: 180px;
        }

        .cta .ctuser {
          background: #164e63;
          margin: 12px 0 12px auto;
          max-width: 85%;
          padding: 14px;
          border-radius: 14px;
          white-space: pre-wrap;
        }

        .cta .ctreply {
          background: #17283e;
          border-radius: 14px;
          padding: 16px;
          margin: 12px 0;
        }

        .cta .cturgent {
          color: #fda4af;
        }

        .cta .ctmuted {
          color: #a5b8cc;
          font-size: 13px;
        }

        .cta .ctgrid {
          display: grid;
          grid-template-columns:
            repeat(
              auto-fit,
              minmax(min(100%, 220px), 1fr)
            );
          gap: 12px;
        }

        .cta label {
          display: block;
          margin: 8px 0;
        }

        .cta input[type=checkbox] {
          width: auto;
        }

        .cta a {
          color: #7dd3fc;
        }

        .cta .cterror {
          color: #fda4af;
        }

        .cta .ctreply li {
          margin: 8px 0;
        }

        .cta .ctnotice {
          color: #86efac;
        }

      `}</style>

      {/* Assistant heading */}

      <div className="ctbar">
        <div>
          <div className="ctmuted">{tr("CYBER INTELLIGENCE / VICTIM ASSISTANCE")}</div>

          <h1>{tr("CyberTrace Assist")}</h1>

          <p>{tr("Identify suspected scams. Take safer next steps.")}</p>
        </div>

        <div className="ctactions">
          <span>
            {status?.ai_engine?.online &&
            status?.ai_engine?.model_available
              ? (
                  status?.provider === "local"
                    ? tr("● Local AI ready")
                    : "● Recent cloud AI success"
                )
              : status
                ? (
                    status?.ai_engine?.cloud_configured
                      ? "● Cloud configured / rules available"
                      : tr("● Rule-based assistance")
                  )
                : tr("● Status unknown")}
          </span>

          <button onClick={refresh}>{tr("Refresh status")}</button>
        </div>
      </div>

      {/* Emergency assistance */}

      <div className="ctpanel">

        <strong className="cturgent">{tr("Lost money to online fraud in India?")}</strong>

        <p>{tr("Contact your bank immediately. Do not wait for AI.")}</p>

        <div className="ctactions">

          <a className="ctlink" href="tel:1930">{tr("Call 1930")}</a>

          <a
            className="ctlink"
            href="https://cybercrime.gov.in/"
            target="_blank"
            rel="noopener noreferrer"
          >{tr("Official reporting portal")}</a>

        </div>
      </div>

      {/* Assistant settings */}

      <div className="ctbar">

        <div className="ctactions">

          <select
            aria-label={tr("Interface language")}
            value={lang}
            onChange={e => setLang(e.target.value)}
          >
            <option value="en">English</option>
            <option value="kn">ಕನ್ನಡ</option>
            <option value="hi">हिन्दी</option>
          </select>

          <label>
            <input
              type="checkbox"
              checked={useAI}
              onChange={e =>
                setUseAI(e.target.checked)
              }
            />
            {" "}{tr("Enable AI summaries")}
          </label>

          {["cloud", "auto"].includes(status?.provider) && (
            <label>
              <input
                type="checkbox"
                checked={allowCloud}
                onChange={e => {
                  if (!e.target.checked) {
                    setAllowCloud(false);
                    return;
                  }
                  setAllowCloud(window.confirm(
                    "Allow masked incident text to be sent to configured cloud AI providers, including a backup provider if needed? Masking is not complete."
                  ));
                }}
              />
              {" "}{tr("Allow cloud AI")}
            </label>
          )}

          <label>
            <input
              type="checkbox"
              checked={remember}
              disabled
              onChange={toggleHistory}
            />
            {" "}{tr("Session-only history")}
          </label>

        </div>

        <button
          disabled={busy}
          onClick={() => {
            setMessages([]);
            localStorage.removeItem(key);
            setDraft("");
            setForm(empty);
            setEditor(false);
            setInput("");
          }}
        >
          {t[4]}
        </button>

      </div>

      <p className="ctmuted">
        {tr("Never enter OTPs, passwords, PINs or card numbers. Masking is limited. Clear history before starting a different incident.")}
        </p>

      {/* Quick scam actions */}

      <div className="ctactions">

        {[
          "I received a suspicious job offer",
          "I lost money in a UPI scam",
          "Someone is threatening me in a digital arrest scam",
          "I installed a suspicious application",
          "I received a phishing message"
        ].map(value => (
          <button
            key={tr(value)}
            disabled={busy}
            onClick={() => setInput(tr(value))}
          >
            {tr(value)}
          </button>
        ))}

      </div>

      {/* Conversation area */}

      <div className="ctchat" aria-live="polite">

        {!messages.length && (
          <p>{tr("Tell me what happened, without sharing private credentials.")}</p>
        )}

        {messages.map((message, index) =>

          message.role === "user" ? (

            <div className="ctuser" key={index}>
              {message.text}
            </div>

          ) : (

            <article
              className="ctreply"
              key={index}
            >

              <div className="ctbar">

                <strong>
                  {tr(message.result.scam_type || "unknown")}
                </strong>

                <span
                  className={
                    message.result.urgency === "urgent"
                      ? "cturgent"
                      : "ctmuted"
                  }
                >
                  {message.result.urgency === "urgent"
                    ? tr("URGENT")
                    : tr("Preliminary assessment")}
                </span>

              </div>

              <p className="ctmuted">

                {message.result.ai_used
                  ? tr("AI-assisted assessment")
                  : tr("Rule-based assessment")}

                {" · "}

                {message.result.privacy_masking_applied
                  ? tr("Masking applied")
                  : tr("No masking triggered")}

              </p>

              <p>{tr(
          message.result.scam_type === "unknown"
          ? "Please provide more details about the incident."
          : "Your description may indicate a cyber scam. Follow the recovery steps below."
        )}</p>

              {message.result.context_used && (
                <p className="ctmuted">{tr("Previous incident messages included.")}</p>
              )}

              {message.result.ai_summary && (
                <div className="ctpanel">
                  <strong>{tr("AI-generated summary — unverified")}</strong>
                  <p>{message.result.ai_summary}</p>
                  <small className="ctmuted">
                    Provider: {message.result.ai_provider_used || "Unknown"}
                  </small>
                </div>
              )}

              <h3>{t[2]}</h3>

              <ol>

                {[
                  ...new Set(
                    message.result.recovery_actions ||
                    []
                  )
                ].map(action => (
                  <li key={action}>{tr(action)}</li>
                ))}

              </ol>

              <div className="ctactions">

                {(
                  message.result.reporting_portals ||
                  []
                )
                  .filter(portal =>
                    portals.has(portal.url)
                  )
                  .map(portal => (
                    <a
                      className="ctlink"
                      key={portal.url}
                      href={portal.url}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      {tr(portal.name)}
                    </a>
                  ))}

                <button
                  disabled={busy}
                  onClick={() =>
                    openDraft(message.incident)
                  }
                >
                  {t[3]}
                </button>

                <button
                  onClick={() =>
                    speak(
                      (
                        message.result.recovery_actions ||
                        []
                      ).map(tr).join(". ")
                    )
                  }
                >{tr("Read guidance aloud")}</button>

              </div>

              <p className="ctmuted">
                {tr(message.result.disclaimer)}
              </p>

            </article>
          )
        )}

        {busy && (
          <p>{tr("Processing request...")}</p>
        )}

        <div ref={end} />

      </div>

      {/* Chat input */}

      <form
        onSubmit={e => {
          e.preventDefault();
          send();
        }}
      >

        <textarea
          aria-label={t[0]}
          placeholder={t[0]}
          rows={4}
          maxLength={3000}
          value={input}
          onChange={e => setInput(e.target.value)}
        />

        <div className="ctbar">

          <span className="ctmuted">
            {input.length}/3000
          </span>

          <div className="ctactions">

            <button
              type="button"
              disabled={busy}
              onClick={listen}
            >
              {listening
                ? tr("Stop listening")
                : tr("Voice input")}
            </button>

            <button
              type="submit"
              className="ctprimary"
              disabled={
                busy || input.trim().length < 3
              }
            >
              {t[1]}
            </button>

          </div>
        </div>

      </form>

      <div className="ctactions">

        <button
          disabled={busy}
          onClick={() => openDraft(input)}
        >
          {t[3]}
        </button>

        <a className="ctlink" href="/scanner">{tr("Open existing threat scanner")}</a>

      </div>

      {/* Complaint workspace */}

      {editor && (

        <div className="ctpanel">

          <div className="ctbar">

            <h2>{tr("Complaint workspace")}</h2>

            <button
              disabled={busy}
              onClick={() => {
                setEditor(false);
                setDraft("");
                setForm(empty);
              }}
            >{tr("Close")}</button>

          </div>

          <form
            onSubmit={e => {
              e.preventDefault();
              generate();
            }}
          >

            <label>{tr("Incident description")}<textarea
                required
                minLength={3}
                maxLength={3000}
                rows={4}
                value={form.description}
                onChange={e =>
                  setForm(f => ({
                    ...f,
                    description: e.target.value
                  }))
                }
              />

            </label>

            <div className="ctgrid">

              {[
                ["name", "Name", 100],
                ["incident_date", "Incident date", 30],
                ["amount", "Amount lost (INR)", 30],
                ["transaction_id", "Transaction reference", 100],
                ["suspect_contact", "Suspected contact", 200]
              ].map(([key, label, max]) => (

                <label key={key}>

                  {tr(label)}

                  <input
                    type={
                      key === "incident_date"
                        ? "date"
                        : "text"
                    }
                    maxLength={max}
                    value={form[key]}
                    onChange={e =>
                      setForm(f => ({
                        ...f,
                        [key]: e.target.value
                      }))
                    }
                  />

                </label>

              ))}

            </div>

            <button
              className="ctprimary"
              disabled={busy}
            >{tr("Generate complaint")}</button>

          </form>

          {draft && (

            <>

              <label>{tr("Subject")}<input
                  value={subject}
                  onChange={e =>
                    setSubject(e.target.value)
                  }
                />

              </label>

              <label>{tr("Review and edit draft")}<textarea
                  rows={16}
                  value={draft}
                  onChange={e =>
                    setDraft(e.target.value)
                  }
                />

              </label>

              <div className="ctactions">

                <button onClick={copy}>{tr("Copy")}</button>

                <button onClick={download}>{tr("Download TXT")}</button>

                <button onClick={email}>{tr("Open email draft")}</button>

              </div>

              <p className="ctmuted">{tr("Not submitted. Verify the recipient and all details before sending.")}</p>

            </>

          )}

        </div>

      )}

      {/* Notifications */}

      {error && (
        <p role="alert" className="cterror">
          {tr(error)}
        </p>
      )}

      {notice && (
        <p role="status" className="ctnotice">
          {tr(notice)}
        </p>
      )}

    </section>
  );
}
