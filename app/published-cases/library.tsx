"use client";

import { useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { projectRequest } from "../projects/shared";

const initial = "casino, cazino, games, pariuri, bonus, romania";
const actions = { alert: "Would alert", review: "Review only", miss: "No match" };
type Score = { score: number; action: keyof typeof actions; reasons: { points: number; text: string }[] };
type Decision = {
  ref: string; decided: string; brand: string; domain: string; scope: string; pattern: string;
  summary: string; url: string; consent: boolean; baseline: Score; replay: Score;
};
type Report = { version: string; threshold: number; cases: Decision[]; keywords: string[] };

function Breakdown({ title, result }: { title: string; result: Score }) {
  return <section className="replay-score">
    <strong>{title}</strong>
    <p><b>{result.score}</b> / 100 · {actions[result.action]}</p>
    {result.reasons.map((item) => <div key={item.text}><span>+{item.points}</span>{item.text}</div>)}
    {!result.reasons.length && <div>No hostname signals matched.</div>}
  </section>;
}

function RecordCard({ item, expanded, toggle }: { item: Decision; expanded: boolean; toggle: () => void }) {
  const date = new Date(item.decided + "T00:00:00Z").toLocaleDateString("en-GB",
    { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  return <article className="dispute">
    <button className="dispute-row" aria-expanded={expanded} onClick={toggle}>
      <span><strong>{item.domain}</strong><small>{item.brand} · {item.pattern}</small></span>
      <span>{item.scope}<small>{date}</small></span>
      <span className="dispute-reference">{item.ref}<small>{item.consent ? "Transfer by consent" : "Transfer ordered"}</small></span>
      <span className={"replay-outcome outcome-" + item.replay.action}>{actions[item.replay.action]}
        <small>{item.baseline.score} → {item.replay.score} points</small>
      </span>
      <span aria-hidden="true">{expanded ? "−" : "+"}</span>
    </button>
    {expanded && <div className="dispute-details">
      <div>
        <h3>Decision summary</h3>
        <p>{item.summary}</p>
        <a href={item.url} rel="noreferrer" target="_blank">Read WIPO {item.ref} ↗</a>
      </div>
      <Breakdown title="Brand alone" result={item.baseline} />
      <Breakdown title="With keywords" result={item.replay} />
    </div>}
  </article>;
}

export function PublishedCases() {
  const [report, setReport] = useState<Report>();
  const [terms, setTerms] = useState(initial);
  const [submitted, setSubmitted] = useState({ value: initial });
  const params = useSearchParams();
  const [scope, setScope] = useState(params.get("scope") === "ro" ? "Romania" : "All");
  const [search, setSearch] = useState("");
  const [active, setActive] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [pending, setPending] = useState(true);

  useEffect(() => {
    const controller = new AbortController();
    const keywords = submitted.value.split(",").map((term) => term.trim()).filter(Boolean);
    projectRequest<Report>("/api/published-cases", "POST", { keywords }, controller.signal)
      .then((data) => { if (!controller.signal.aborted) setReport(data); })
      .catch((reason) => { if (!controller.signal.aborted) setError(reason.message); })
      .finally(() => { if (!controller.signal.aborted) setPending(false); });
    return () => controller.abort();
  }, [submitted]);

  const rows = (report?.cases ?? []).filter((item) => (scope === "All" || item.scope === scope) &&
    [item.brand, item.domain, item.ref, item.pattern].some((value) => value.toLowerCase().includes(search.trim().toLowerCase())));
  const selected = active ?? rows[0]?.ref;
  const before = rows.filter((item) => item.baseline.action === "alert").length;
  const after = rows.filter((item) => item.replay.action === "alert").length;

  return <section className="disputes">
    <div className="dispute-filter">
      {["All", "Romania", "International"].map((option) =>
        <button key={option} aria-pressed={scope === option} onClick={() => { setScope(option); setActive(null); }}>
          {option === "All" ? "All decisions" : option}
        </button>)}
      <input type="search" aria-label="Search published cases" placeholder="Brand, domain or case number"
        value={search} onChange={(e) => { setSearch(e.target.value); setActive(null); }} />
      <a href="/investigations">My investigations →</a>
    </div>
    <div className="replay-panel">
      <div className="replay-totals" aria-live="polite">
        <div><small>Decisions</small><strong>{report ? rows.length : "—"}</strong></div>
        <div><small>Brand alone</small><strong>{report ? before : "—"} <span>{before === 1 ? "alert" : "alerts"}</span></strong></div>
        <div><small>With keywords</small><strong>{report ? after : "—"} <span>{after === 1 ? "alert" : "alerts"}</span></strong></div>
      </div>
      <form onSubmit={(event) => {
        event.preventDefault();
        setError(""); setPending(true); setSubmitted({ value: terms });
      }}>
        <label htmlFor="replay-terms">Test keywords on these decisions</label>
        <div><input id="replay-terms" value={terms} onChange={(event) => setTerms(event.target.value)} />
          <button disabled={pending}>{pending ? "Scoring…" : "Run replay"}</button></div>
      </form>
    </div>
    {error && <p role="alert">Replay failed. {error}</p>}
    {report && <>
      <p className="replay-note">{report.version} · Alert threshold {report.threshold} · Hostname only · Applied terms {report.keywords.join(", ") || "none"}</p>
      <p className="replay-note">This offline comparison uses historical names without an allowlist. It does not check websites, create alerts or change projects.</p>
      {rows.map((item) => <RecordCard key={item.ref} item={item} expanded={selected === item.ref}
        toggle={() => setActive(selected === item.ref ? "" : item.ref)} />)}
      {!rows.length && <p className="ops-empty">No published decisions match these filters.</p>}
    </>}
  </section>;
}
