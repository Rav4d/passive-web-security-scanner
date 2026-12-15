import { useState } from "react";
import "./App.css";

const API_URL = "http://127.0.0.1:8000/scan";
const SAMPLE_SITES = ["example.com", "github.com", "httpbin.org"];

const VERDICTS = {
  A: "Strong. Nearly every protection is in place.",
  B: "Good. A few protections are missing.",
  C: "Fair. Several protections are missing.",
  D: "Weak. Most protections are missing.",
  F: "Poor. Almost no protections are in place.",
};

export default function App() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState("all");
  const [copiedId, setCopiedId] = useState("");

  async function runScan(target) {
    const cleaned = target.trim();
    setError("");
    setResult(null);

    if (!cleaned) {
      setError("Enter a website address, for example example.com.");
      return;
    }

    setLoading(true);
    try {
      const response = await fetch(API_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: cleaned }),
      });
      const data = await response.json();

      if (!response.ok) {
        setError(
          typeof data.detail === "string"
            ? data.detail
            : "The scan failed. Check the address and try again."
        );
      } else {
        setResult(data);
        setFilter("all");
      }
    } catch {
      setError(
        "Can't reach the scanner backend at 127.0.0.1:8000. Start it with uvicorn main:app --reload, and make sure CORS allows this page."
      );
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(e) {
    e.preventDefault();
    runScan(url);
  }

  function handleSample(site) {
    setUrl(site);
    runScan(site);
  }

  async function copyFix(text, id) {
    try {
      await navigator.clipboard.writeText(text.replace(/^Add:\s*/, ""));
      setCopiedId(id);
      setTimeout(() => setCopiedId(""), 1500);
    } catch {
      /* clipboard can be blocked; nothing to do */
    }
  }

  const findings = result?.findings ?? [];
  const passed = findings.filter((f) => f.status === "pass").length;
  const failed = findings.length - passed;

  // Failures first, because those are what the person needs to act on.
  const sorted = [...findings].sort(
    (a, b) => (a.status === "pass") - (b.status === "pass")
  );
  const visible = sorted.filter((f) => {
    if (filter === "pass") return f.status === "pass";
    if (filter === "fail") return f.status !== "pass";
    return true;
  });

  const score = result ? Math.min(100, Math.max(0, result.score)) : 0;

  return (
    <main className="page">
      <header className="masthead">
        <h1>Website security scanner</h1>
        <p>
          Enter a website address. The scanner reads the security headers the
          site sends, grades them, and tells you how to fix what is missing.
        </p>
      </header>

      <form className="scan-form" onSubmit={handleSubmit}>
        <label htmlFor="target" className="sr-only">
          Website address
        </label>
        <input
          id="target"
          type="text"
          inputMode="url"
          autoComplete="off"
          spellCheck="false"
          placeholder="example.com"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />
        <button type="submit" disabled={loading}>
          {loading ? "Scanning…" : "Scan site"}
        </button>
      </form>

      <div className="samples">
        <span>Try</span>
        {SAMPLE_SITES.map((site) => (
          <button
            key={site}
            type="button"
            className="link-button"
            disabled={loading}
            onClick={() => handleSample(site)}
          >
            {site}
          </button>
        ))}
      </div>

      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}

      {result && (
        <>
          <section className="verdict" data-grade={result.grade}>
            <div className="grade-letter" aria-label={`Grade ${result.grade}`}>
              {result.grade}
            </div>
            <div className="verdict-body">
              <p className="verdict-text">
                {VERDICTS[result.grade] ?? "Scan complete."}
              </p>
              <p className="score-line">
                {score} out of 100. {passed} of {findings.length} checks passed.
              </p>
              <div className="bar" aria-hidden="true">
                <div className="bar-fill" style={{ width: `${score}%` }} />
              </div>
              <dl className="target">
                <div>
                  <dt>Scanned</dt>
                  <dd>{result.url}</dd>
                </div>
                <div>
                  <dt>Response</dt>
                  <dd>HTTP {result.status_code}</dd>
                </div>
              </dl>
            </div>
          </section>

          <section className="findings">
            <div className="findings-head">
              <h2>Findings</h2>
              <div className="tabs" role="group" aria-label="Filter findings">
                {[
                  { id: "all", label: `All ${findings.length}` },
                  { id: "fail", label: `To fix ${failed}` },
                  { id: "pass", label: `Passing ${passed}` },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    aria-pressed={filter === tab.id}
                    className={filter === tab.id ? "tab active" : "tab"}
                    onClick={() => setFilter(tab.id)}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
            </div>

            <ul className="finding-list">
              {visible.map((item, i) => {
                const ok = item.status === "pass";
                const id = `${item.check}-${i}`;
                return (
                  <li key={id} className={ok ? "finding pass" : "finding fail"}>
                    <div className="finding-top">
                      <h3>{item.check}</h3>
                      <span className="status">{ok ? "Pass" : "Fail"}</span>
                    </div>
                    <p className="detail">{item.detail}</p>
                    {!ok && item.fix && (
                      <div className="fix">
                        <code>{item.fix}</code>
                        <button
                          type="button"
                          className="link-button"
                          onClick={() => copyFix(item.fix, id)}
                        >
                          {copiedId === id ? "Copied" : "Copy fix"}
                        </button>
                      </div>
                    )}
                  </li>
                );
              })}
              {visible.length === 0 && (
                <li className="empty">Nothing in this group.</li>
              )}
            </ul>
          </section>
        </>
      )}

      <footer>
        Only scan sites you own or have permission to test. This scanner makes a
        normal request and reads the response; it does not attack anything.
      </footer>
    </main>
  );
}
