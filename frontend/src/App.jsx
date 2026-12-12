import { useState } from "react";

const API_URL = "http://127.0.0.1:8000/scan";

const SAMPLE_TARGETS = [
  "https://example.com",
  "https://github.com",
  "https://httpbin.org",
];

function getGradeTheme(grade) {
  switch (grade) {
    case "A":
      return { bg: "rgba(16, 185, 129, 0.14)", border: "#10b981", text: "#34d399", label: "Strong Posture" };
    case "B":
      return { bg: "rgba(59, 130, 246, 0.14)", border: "#3b82f6", text: "#60a5fa", label: "Good Posture" };
    case "C":
      return { bg: "rgba(245, 158, 11, 0.14)", border: "#f59e0b", text: "#fbbf24", label: "Needs Hardening" };
    case "D":
      return { bg: "rgba(249, 115, 22, 0.14)", border: "#f97316", text: "#fb923c", label: "Weak Posture" };
    default:
      return { bg: "rgba(239, 68, 68, 0.14)", border: "#ef4444", text: "#f87171", label: "Critical Gaps" };
  }
}

export default function App() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState("all");

  async function runScan(target) {
    const cleaned = target.trim();
    setError("");
    setResult(null);

    if (!cleaned) {
      setError("Please enter a valid domain or URL (e.g., https://example.com).");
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
        setError(data.detail || "Scan failed. Verify the target URL and try again.");
      } else {
        setResult(data);
        setFilter("all");
      }
    } catch {
      setError("Unable to reach the FastAPI backend at http://127.0.0.1:8000. Make sure uvicorn is running.");
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(e) {
    e.preventDefault();
    runScan(url);
  }

  function handleQuickTarget(sample) {
    setUrl(sample);
    runScan(sample);
  }

  const findings = result?.findings || [];
  const passedCount = findings.filter((f) => f.status === "pass").length;
  const failedCount = findings.filter((f) => f.status !== "pass").length;
  const filteredFindings = findings.filter((f) => {
    if (filter === "pass") return f.status === "pass";
    if (filter === "fail") return f.status !== "pass";
    return true;
  });

  const gradeTheme = result ? getGradeTheme(result.grade) : null;

  return (
    <div style={styles.page}>
      <div style={styles.container}>
        {/* Header */}
        <header style={styles.header}>
          <div style={styles.badge}>PASSIVE RECON &amp; POSTURE AUDIT</div>
          <h1 style={styles.title}>Web Security Posture Scanner</h1>
          <p style={styles.subtitle}>
            Analyze HTTP response headers, transport encryption, cookie attributes, server banner leaks, and exposed paths without intrusive probing.
          </p>
        </header>

        {/* Search Card */}
        <section style={styles.card}>
          <form onSubmit={handleSubmit} style={styles.form}>
            <input
              type="text"
              placeholder="Enter target URL (e.g., https://example.com)"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              style={styles.input}
              aria-label="Target URL"
            />
            <button
              type="submit"
              disabled={loading}
              style={{
                ...styles.primaryButton,
                opacity: loading ? 0.7 : 1,
                cursor: loading ? "not-allowed" : "pointer",
              }}
            >
              {loading ? "Scanning Target..." : "Run Audit"}
            </button>
          </form>

          <div style={styles.sampleRow}>
            <span style={styles.sampleLabel}>Quick test:</span>
            {SAMPLE_TARGETS.map((sample) => (
              <button
                key={sample}
                type="button"
                disabled={loading}
                onClick={() => handleQuickTarget(sample)}
                style={styles.sampleChip}
              >
                {sample.replace("https://", "")}
              </button>
            ))}
          </div>
        </section>

        {/* Error Banner */}
        {error && (
          <div style={styles.errorBox} role="alert">
            <strong>Scan Error:</strong> {error}
          </div>
        )}

        {/* Results Dashboard */}
        {result && gradeTheme && (
          <>
            <section style={styles.summaryGrid}>
              {/* Score & Grade Card */}
              <div style={styles.summaryCard}>
                <div style={styles.cardEyebrow}>OVERALL SECURITY SCORE</div>
                <div style={styles.scoreRow}>
                  <span style={styles.scoreNumber}>{result.score}</span>
                  <span style={styles.scoreOutOf}>/ 100</span>
                  <span
                    style={{
                      ...styles.gradePill,
                      backgroundColor: gradeTheme.bg,
                      borderColor: gradeTheme.border,
                      color: gradeTheme.text,
                    }}
                  >
                    Grade {result.grade} · {gradeTheme.label}
                  </span>
                </div>
                <div style={styles.progressTrack}>
                  <div
                    style={{
                      ...styles.progressFill,
                      width: `${Math.min(100, Math.max(0, result.score))}%`,
                      backgroundColor: gradeTheme.border,
                    }}
                  />
                </div>
              </div>

              {/* Target Metadata & Breakdown */}
              <div style={styles.summaryCard}>
                <div style={styles.cardEyebrow}>TARGET &amp; CHECK SUMMARY</div>
                <div style={styles.targetUrl} title={result.url}>
                  {result.url}
                </div>
                <div style={styles.metaPills}>
                  <span style={styles.neutralPill}>HTTP {result.status_code}</span>
                  <span style={styles.passPill}>{passedCount} Passed</span>
                  <span style={styles.failPill}>{failedCount} Failed</span>
                </div>
              </div>
            </section>

            {/* Filter Bar & Findings List */}
            <section style={styles.findingsSection}>
              <div style={styles.findingsHeader}>
                <h2 style={styles.sectionTitle}>Audit Findings ({filteredFindings.length})</h2>
                <div style={styles.filterGroup}>
                  {[
                    { id: "all", label: `All (${findings.length})` },
                    { id: "fail", label: `Failed (${failedCount})` },
                    { id: "pass", label: `Passed (${passedCount})` },
                  ].map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setFilter(tab.id)}
                      style={{
                        ...styles.filterBtn,
                        ...(filter === tab.id ? styles.filterBtnActive : {}),
                      }}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
              </div>

              <div style={styles.findingsList}>
                {filteredFindings.map((item, idx) => {
                  const passed = item.status === "pass";
                  return (
                    <article
                      key={`${item.check}-${idx}`}
                      style={{
                        ...styles.findingCard,
                        borderLeftColor: passed ? "#10b981" : "#ef4444",
                      }}
                    >
                      <div style={styles.findingTop}>
                        <h3 style={styles.findingTitle}>{item.check}</h3>
                        <span style={passed ? styles.statusPass : styles.statusFail}>
                          {passed ? "PASS" : "FAIL"}
                        </span>
                      </div>
                      <p style={styles.findingDetail}>{item.detail}</p>
                      {!passed && item.fix && (
                        <div style={styles.fixBox}>
                          <span style={styles.fixLabel}>Recommended Fix: </span>
                          <code style={styles.fixCode}>{item.fix}</code>
                        </div>
                      )}
                    </article>
                  );
                })}
              </div>
            </section>
          </>
        )}

        <footer style={styles.footer}>
          For authorized educational and defensive security assessments only.
        </footer>
      </div>
    </div>
  );
}

const styles = {
  page: {
    minHeight: "100vh",
    backgroundColor: "#0b1120",
    color: "#e2e8f0",
    fontFamily: "Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif",
    padding: "2.5rem 1rem 3rem",
    boxSizing: "border-box",
  },
  container: {
    maxWidth: "920px",
    margin: "0 auto",
  },
  header: {
    marginBottom: "1.75rem",
  },
  badge: {
    display: "inline-block",
    fontSize: "0.72rem",
    fontWeight: 700,
    letterSpacing: "0.08em",
    color: "#38bdf8",
    backgroundColor: "rgba(56, 189, 248, 0.12)",
    border: "1px solid rgba(56, 189, 248, 0.3)",
    padding: "0.28rem 0.65rem",
    borderRadius: "999px",
    marginBottom: "0.75rem",
  },
  title: {
    margin: "0 0 0.5rem",
    fontSize: "2rem",
    fontWeight: 700,
    color: "#f8fafc",
    letterSpacing: "-0.02em",
  },
  subtitle: {
    margin: 0,
    color: "#94a3b8",
    fontSize: "0.98rem",
    lineHeight: 1.55,
    maxWidth: "700px",
  },
  card: {
    backgroundColor: "#111827",
    border: "1px solid #1e293b",
    borderRadius: "12px",
    padding: "1.25rem",
    marginBottom: "1.5rem",
    boxShadow: "0 10px 25px -5px rgba(0, 0, 0, 0.35)",
  },
  form: {
    display: "flex",
    flexWrap: "wrap",
    gap: "0.75rem",
  },
  input: {
    flex: "1 1 280px",
    backgroundColor: "#0f172a",
    border: "1px solid #334155",
    borderRadius: "8px",
    padding: "0.75rem 1rem",
    fontSize: "0.98rem",
    color: "#f8fafc",
    outline: "none",
  },
  primaryButton: {
    backgroundColor: "#2563eb",
    color: "#ffffff",
    border: "none",
    borderRadius: "8px",
    padding: "0.75rem 1.4rem",
    fontSize: "0.95rem",
    fontWeight: 600,
  },
  sampleRow: {
    display: "flex",
    flexWrap: "wrap",
    alignItems: "center",
    gap: "0.5rem",
    marginTop: "0.85rem",
  },
  sampleLabel: {
    fontSize: "0.82rem",
    color: "#64748b",
  },
  sampleChip: {
    backgroundColor: "#1e293b",
    color: "#cbd5e1",
    border: "1px solid #334155",
    borderRadius: "6px",
    padding: "0.25rem 0.6rem",
    fontSize: "0.8rem",
    cursor: "pointer",
  },
  errorBox: {
    backgroundColor: "rgba(239, 68, 68, 0.12)",
    border: "1px solid rgba(239, 68, 68, 0.4)",
    color: "#fca5a5",
    padding: "0.9rem 1rem",
    borderRadius: "10px",
    marginBottom: "1.5rem",
    fontSize: "0.92rem",
  },
  summaryGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(290px, 1fr))",
    gap: "1rem",
    marginBottom: "1.75rem",
  },
  summaryCard: {
    backgroundColor: "#111827",
    border: "1px solid #1e293b",
    borderRadius: "12px",
    padding: "1.25rem",
  },
  cardEyebrow: {
    fontSize: "0.72rem",
    fontWeight: 700,
    letterSpacing: "0.08em",
    color: "#64748b",
    marginBottom: "0.65rem",
  },
  scoreRow: {
    display: "flex",
    alignItems: "baseline",
    flexWrap: "wrap",
    gap: "0.5rem",
    marginBottom: "0.85rem",
  },
  scoreNumber: {
    fontSize: "2.35rem",
    fontWeight: 800,
    color: "#f8fafc",
    lineHeight: 1,
  },
  scoreOutOf: {
    fontSize: "1rem",
    color: "#64748b",
    marginRight: "0.35rem",
  },
  gradePill: {
    fontSize: "0.82rem",
    fontWeight: 600,
    padding: "0.25rem 0.65rem",
    borderRadius: "999px",
    border: "1px solid",
  },
  progressTrack: {
    width: "100%",
    height: "8px",
    backgroundColor: "#1e293b",
    borderRadius: "999px",
    overflow: "hidden",
  },
  progressFill: {
    height: "100%",
    borderRadius: "999px",
    transition: "width 0.35s ease",
  },
  targetUrl: {
    fontSize: "1.02rem",
    fontWeight: 600,
    color: "#f1f5f9",
    marginBottom: "0.85rem",
    wordBreak: "break-all",
  },
  metaPills: {
    display: "flex",
    flexWrap: "wrap",
    gap: "0.5rem",
  },
  neutralPill: {
    fontSize: "0.8rem",
    fontWeight: 600,
    padding: "0.25rem 0.6rem",
    borderRadius: "6px",
    backgroundColor: "#1e293b",
    color: "#cbd5e1",
  },
  passPill: {
    fontSize: "0.8rem",
    fontWeight: 600,
    padding: "0.25rem 0.6rem",
    borderRadius: "6px",
    backgroundColor: "rgba(16, 185, 129, 0.14)",
    color: "#34d399",
  },
  failPill: {
    fontSize: "0.8rem",
    fontWeight: 600,
    padding: "0.25rem 0.6rem",
    borderRadius: "6px",
    backgroundColor: "rgba(239, 68, 68, 0.14)",
    color: "#f87171",
  },
  findingsSection: {
    marginTop: "0.5rem",
  },
  findingsHeader: {
    display: "flex",
    flexWrap: "wrap",
    justifyContent: "space-between",
    alignItems: "center",
    gap: "0.75rem",
    marginBottom: "1rem",
  },
  sectionTitle: {
    margin: 0,
    fontSize: "1.15rem",
    fontWeight: 600,
    color: "#f8fafc",
  },
  filterGroup: {
    display: "flex",
    gap: "0.4rem",
  },
  filterBtn: {
    backgroundColor: "#111827",
    color: "#94a3b8",
    border: "1px solid #1e293b",
    borderRadius: "7px",
    padding: "0.38rem 0.75rem",
    fontSize: "0.82rem",
    fontWeight: 600,
    cursor: "pointer",
  },
  filterBtnActive: {
    backgroundColor: "#1e293b",
    color: "#f8fafc",
    borderColor: "#38bdf8",
  },
  findingsList: {
    display: "grid",
    gap: "0.8rem",
  },
  findingCard: {
    backgroundColor: "#111827",
    border: "1px solid #1e293b",
    borderLeftWidth: "4px",
    borderRadius: "10px",
    padding: "1rem 1.15rem",
  },
  findingTop: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    gap: "0.75rem",
    marginBottom: "0.4rem",
  },
  findingTitle: {
    margin: 0,
    fontSize: "1rem",
    fontWeight: 600,
    color: "#f8fafc",
  },
  statusPass: {
    fontSize: "0.75rem",
    fontWeight: 700,
    letterSpacing: "0.05em",
    color: "#34d399",
    backgroundColor: "rgba(16, 185, 129, 0.14)",
    padding: "0.2rem 0.55rem",
    borderRadius: "6px",
  },
  statusFail: {
    fontSize: "0.75rem",
    fontWeight: 700,
    letterSpacing: "0.05em",
    color: "#f87171",
    backgroundColor: "rgba(239, 68, 68, 0.14)",
    padding: "0.2rem 0.55rem",
    borderRadius: "6px",
  },
  findingDetail: {
    margin: 0,
    color: "#cbd5e1",
    fontSize: "0.92rem",
    lineHeight: 1.5,
  },
  fixBox: {
    marginTop: "0.65rem",
    backgroundColor: "#0f172a",
    border: "1px solid #1e293b",
    borderRadius: "7px",
    padding: "0.6rem 0.8rem",
    fontSize: "0.85rem",
    lineHeight: 1.45,
  },
  fixLabel: {
    color: "#38bdf8",
    fontWeight: 600,
  },
  fixCode: {
    color: "#e2e8f0",
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
    wordBreak: "break-word",
  },
  footer: {
    marginTop: "2.25rem",
    textAlign: "center",
    fontSize: "0.8rem",
    color: "#64748b",
  },
};