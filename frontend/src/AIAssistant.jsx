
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
  const [lang, setLang] = useState("en");
  const [useAI, setUseAI] = useState(true);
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

  // Optional local history

  useEffect(() => {
    if (remember) {
      try {
        localStorage.setItem(
          key,
          JSON.stringify(messages.slice(-30))
        );
      } catch {
        setNotice("History could not be saved.");
      }
    }
  }, [messages, remember, key]);

  function toggleHistory() {
    if (remember) {
      localStorage.removeItem(key);
      setRemember(false);
    } else if (
      window.confirm(
        "Save incident descriptions on this device? Other people using this browser may access them."
      )
    ) {
      try {
        const saved = JSON.parse(
          localStorage.getItem(key) || "[]"
        );

        if (
          Array.isArray(saved) &&
          saved.length &&
          !messages.length
        ) {
          setMessages(saved);
        }
      } catch {
        // Invalid saved history is ignored.
      }

      setRemember(true);
    }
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
          use_ai: useAI
        });

        setMessages(m => [
          ...m,
          {
            role: "assistant",
            result,
            incident: text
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
      const result = await api("complaint", form);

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
      setError(`Voice input: ${event.error}`);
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

    utterance.lang = "en-IN";

    window.speechSynthesis.speak(utterance);
  }

  return (
    <section className="cta">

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
          <div className="ctmuted">
            CYBER INTELLIGENCE / VICTIM ASSISTANCE
          </div>

          <h1>CyberTrace Assist</h1>

          <p>
            Identify suspected scams.
            Take safer next steps.
          </p>
        </div>

        <div className="ctactions">
          <span>
            {status?.ai_engine?.online &&
            status?.ai_engine?.model_available
              ? "● Local AI ready"
              : status
                ? "● Rule-based assistance"
                : "● Status unknown"}
          </span>

          <button onClick={refresh}>
            Refresh status
          </button>
        </div>
      </div>

      {/* Emergency assistance */}

      <div className="ctpanel">

        <strong className="cturgent">
          Lost money to online fraud in India?
        </strong>

        <p>
          Contact your bank immediately.
          Do not wait for AI.
        </p>

        <div className="ctactions">

          <a className="ctlink" href="tel:1930">
            Call 1930
          </a>

          <a
            className="ctlink"
            href="https://cybercrime.gov.in/"
            target="_blank"
            rel="noopener noreferrer"
          >
            Official reporting portal
          </a>

        </div>
      </div>

      {/* Assistant settings */}

      <div className="ctbar">

        <div className="ctactions">

          <select
            aria-label="Interface language"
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
            {" "}Local AI
          </label>

          <label>
            <input
              type="checkbox"
              checked={remember}
              onChange={toggleHistory}
            />
            {" "}Save on this device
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
        Never enter OTPs, passwords, PINs or card
        numbers. Masking is limited. Language
        selection changes key controls and voice
        input; backend guidance is currently English.
        Each request is assessed independently.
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
            key={value}
            disabled={busy}
            onClick={() => setInput(value)}
          >
            {value}
          </button>
        ))}

      </div>

      {/* Conversation area */}

      <div className="ctchat" aria-live="polite">

        {!messages.length && (
          <p>
            Tell me what happened, without sharing
            private credentials.
          </p>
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
                  {String(
                    message.result.scam_type ||
                    "unknown"
                  )
                    .replaceAll("_", " ")
                    .toUpperCase()}
                </strong>

                <span
                  className={
                    message.result.urgency === "urgent"
                      ? "cturgent"
                      : "ctmuted"
                  }
                >
                  {message.result.urgency === "urgent"
                    ? "URGENT"
                    : "Preliminary assessment"}
                </span>

              </div>

              <p className="ctmuted">

                {message.result.ai_used
                  ? "AI-assisted assessment"
                  : "Rule-based assessment"}

                {" · "}

                {message.result.privacy_masking_applied
                  ? "Masking applied"
                  : "No masking triggered"}

              </p>

              <h3>{t[2]}</h3>

              <ol>

                {[
                  ...new Set(
                    message.result.recovery_actions ||
                    []
                  )
                ].map(action => (
                  <li key={action}>{action}</li>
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
                      {portal.name}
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
                      ).join(". ")
                    )
                  }
                >
                  Read guidance aloud
                </button>

              </div>

              <p className="ctmuted">
                {message.result.disclaimer}
              </p>

            </article>
          )
        )}

        {busy && (
          <p>Processing request...</p>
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
              Voice input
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

        <a className="ctlink" href="/scanner">
          Open existing threat scanner
        </a>

      </div>

      {/* Complaint workspace */}

      {editor && (

        <div className="ctpanel">

          <div className="ctbar">

            <h2>Complaint workspace</h2>

            <button
              disabled={busy}
              onClick={() => {
                setEditor(false);
                setDraft("");
                setForm(empty);
              }}
            >
              Close
            </button>

          </div>

          <form
            onSubmit={e => {
              e.preventDefault();
              generate();
            }}
          >

            <label>

              Incident description

              <textarea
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

                  {label}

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
            >
              Generate complaint
            </button>

          </form>

          {draft && (

            <>

              <label>

                Subject

                <input
                  value={subject}
                  onChange={e =>
                    setSubject(e.target.value)
                  }
                />

              </label>

              <label>

                Review and edit draft

                <textarea
                  rows={16}
                  value={draft}
                  onChange={e =>
                    setDraft(e.target.value)
                  }
                />

              </label>

              <div className="ctactions">

                <button onClick={copy}>
                  Copy
                </button>

                <button onClick={download}>
                  Download TXT
                </button>

                <button onClick={email}>
                  Open email draft
                </button>

              </div>

              <p className="ctmuted">
                Not submitted. Verify the recipient
                and all details before sending.
              </p>

            </>

          )}

        </div>

      )}

      {/* Notifications */}

      {error && (
        <p role="alert" className="cterror">
          {error}
        </p>
      )}

      {notice && (
        <p role="status" className="ctnotice">
          {notice}
        </p>
      )}

    </section>
  );
}
