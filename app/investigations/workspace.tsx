"use client";

import { useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { marketLabel, projectRequest, queueLink, type Portfolio } from "../projects/shared";
import { caseLink, caseList, openCase, type Case } from "./actions";

type Snapshot = {
  source: string; score: number; severity: string; detector: string; unicode_domain: string;
  evidence_ids: string[]; summary: string; contributions: { signal: string; explanation: string; weight: number; value: number }[];
};
type Finding = {
  id: string; domain: string; score: number; status: string; severity: string;
  calculated_severity: string; rationale: string | null; latest: Snapshot | null; reviewed: Snapshot | null;
};
type Entry = {
  at: string; kind: string; actor: string; domain?: string;
  data: Partial<Snapshot> & { body?: string; title?: string; hash?: string; type?: string; domains?: string[];
    rationale?: string; to?: string; assigned_to?: string; previous_rationale?: string };
};
type Detail = Case & { version: string; findings: Finding[]; timeline: Entry[] };
const api = "/api/investigations";
const levels = ["informational", "low", "medium", "high", "critical"];

function date(value: string) {
  return new Date(/(?:Z|[+-]\d\d:\d\d)$/i.test(value) ? value : value + "Z").toLocaleString("en-GB");
}

export function Investigations() {
  const params = useSearchParams();
  const id = params.get("case");
  const project = params.get("project") ?? "";
  return <section className="investigations">{id ? <Review key={id} id={id} /> : <Directory key={project} project={project} />}</section>;
}

function Directory({ project }: { project: string }) {
  const [portfolio, setPortfolio] = useState<Portfolio>();
  const [rows, setRows] = useState<Case[]>();
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [creating, setCreating] = useState(false);
  const [saving, setSaving] = useState(false);
  const [domain, setDomain] = useState("");
  const [projectId, setProjectId] = useState(project);

  useEffect(() => {
    projectRequest<Portfolio>("/api/projects").then(setPortfolio).catch((err) => setError(err.message));
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams({ query: search, project_id: project });
    const timer = setTimeout(() => {
      projectRequest<Case[]>(api + "?" + params, "GET", undefined, controller.signal)
        .then(setRows).catch((err) => { if (!controller.signal.aborted) setError(err.message); });
    }, search ? 180 : 0);
    return () => { controller.abort(); clearTimeout(timer); };
  }, [project, search]);

  const available = portfolio?.projects.filter((item) => ["active", "paused"].includes(item.status)) ?? [];
  const selected = available.some((p) => p.id === projectId) ? projectId : project ? "" : available[0]?.id;
  const [matches, setMatches] = useState<Case[]>([]);
  useEffect(() => {
    if (!selected || !creating || !domain.trim()) return;
    let host: string;
    try {
      host = new URL(domain.includes("://") ? domain : "https://" + domain).hostname;
    } catch { return; }
    if (!host.includes(".")) return;
    const controller = new AbortController();
    const params = new URLSearchParams({ domain: host, project_id: selected });
    const timer = setTimeout(() => {
      projectRequest<Case[]>(api + "?" + params, "GET", undefined, controller.signal)
        .then((items) => { if (!controller.signal.aborted) setMatches(items); })
        .catch(() => { /* The server rechecks membership on save. */ });
    }, 200);
    return () => { controller.abort(); clearTimeout(timer); };
  }, [selected, creating, domain]);

  async function create(form: HTMLFormElement) {
    const fields = new FormData(form);
    setSaving(true);
    setError("");
    try {
      await openCase({ project_id: selected, domain, title: String(fields.get("title")).trim() || undefined,
        note: String(fields.get("note")).trim() || undefined });
    } catch (reason) {
      setError((reason as Error).message);
      setSaving(false);
    }
  }

  const visible = rows?.filter((row) => {
    if (status === "review") return row.status === "open" && (!row.reviewed_at || row.needs_review);
    if (status === "unassigned") return row.status === "open" && !row.assigned_to;
    return !status || row.status === status;
  });
  const open = rows?.filter((row) => row.status === "open");
  const totals = [
    ["open", "Open", open?.length, "Active investigations"],
    ["review", "Needs review", open?.filter((row) => !row.reviewed_at || row.needs_review).length, "New or updated cases"],
    ["unassigned", "Unassigned", open?.filter((row) => !row.assigned_to).length, "Open without an owner"],
    ["closed", "Closed", rows?.filter((row) => row.status === "closed").length, "Completed investigations"],
  ] as const;
  const projects = new Map(portfolio?.projects.map((p) => [p.id, p]));
  return <>
    <header className="topbar">
      <div><p className="eyebrow">Threat operations / Case management</p><h1>Investigations</h1></div>
      <div className="finding-nav">
        <a className="secondary-button" href="/published-cases">Published disputes →</a>
        <button className="primary-button" disabled={!available.length || saving || (!!project && !selected)}
          aria-expanded={creating} onClick={() => setCreating(!creating)}>
          {creating ? "Cancel" : "+ New investigation"}
        </button>
      </div>
    </header>
    <section className="metrics-grid finding-metrics directory-metrics" aria-label="Investigation filters">
      {totals.map(([key, title, count, description]) => <button key={key} className="metric-card"
        aria-pressed={status === key} onClick={() => setStatus(status === key ? "" : key)}>
        <div>{title}<i className={"case-dot dot-" + key} /></div>
        <strong>{count ?? "—"}</strong><span>{description}</span>
      </button>)}
    </section>
    {creating && <form className="review-block case-form" onSubmit={(e) => { e.preventDefault(); void create(e.currentTarget); }}>
      <h2>Investigate a suspicious domain</h2>
      <div className="case-tools"><label>Monitoring project<select value={selected} onChange={(e) => { setMatches([]); setProjectId(e.target.value); }}>
        {available.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
      </select></label>
      <label>Suspicious domain or URL<input required minLength={3} maxLength={2048} value={domain} onChange={(e) => { setMatches([]); setDomain(e.target.value); }} placeholder="example.test" /></label>
      <label>Title (optional)<input name="title" placeholder={domain || "Defaults to domain"} maxLength={260} minLength={2} /></label></div>
      <label>Initial note (optional)<textarea name="note" maxLength={4000} rows={2} /></label>
      {matches.map((match) => <a key={match.id} href={caseLink(match.id)}>Matching {match.status} investigation · {match.title} →</a>)}
      <p>Matching open investigations are reused. The official domain list stays unchanged.</p>
      <button disabled={saving} className="primary-button">{matches.some((m) => m.status === "open") ? "Continue existing investigation" : "Open investigation"}</button>
    </form>}
    {error && <p role="alert">{error}</p>}
    <section className="panel directory-panel">
      <div className="panel-heading">
        <div><p className="eyebrow">Case directory</p><h2>{visible ? visible.length + (visible.length === 1 ? " investigation" : " investigations") : "Loading investigations…"}</h2></div>
        <a href={queueLink(project || "")}>Select findings from queue →</a>
      </div>
      <div className="case-tools directory-filters">
        <input type="search" aria-label="Search investigations" placeholder="Search title, domain or project" maxLength={200} value={search} onChange={(e) => setSearch(e.target.value)} />
        <select aria-label="Project filter" value={project} onChange={(e) => location.assign(caseList(e.target.value))}>
          <option value="">All projects</option>
          {portfolio?.projects.map((p) => <option key={p.id} value={p.id}>{p.name} · {marketLabel(p.market)}</option>)}
        </select>
        <select aria-label="Case status" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All statuses</option>
          {totals.map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select>
      </div>
      <div className="directory-row directory-labels" aria-hidden="true">
        <span>Investigation / Project</span><span>Findings</span><span>Status</span><span>Owner</span><span>Updated</span><span />
      </div>
      {visible?.map((row) => <a key={row.id} href={caseLink(row.id)} className="directory-row">
        <div><strong>{row.title}</strong><small>{row.project_name} · {marketLabel(projects.get(row.project_id)?.market)}</small></div>
        <span className="case-quantity">{row.count}<span> {row.count === 1 ? "finding" : "findings"}</span></span>
        <div><span className={"status state-" + row.status}>{row.status}</span>
          {row.needs_review && <small className="review-alert">Updated since review</small>}</div>
        <span>{row.assigned_to ?? "Unassigned"}</span>
        <time>{date(row.updated_at)}</time><span aria-hidden="true">→</span>
      </a>)}
      {!error && visible?.length === 0 && <div className="case-empty">
        <h2>{search || status ? "No investigations match these filters" : "No investigations yet"}</h2>
        {search || status ? <button className="secondary-button" onClick={() => {setSearch(""); setStatus("");}}>Clear filters</button>
          : <p>Start with a suspicious domain or select related findings in the incident queue.</p>}
      </div>}
    </section>
  </>;
}

function FindingRow({ item, reviewed }: { item: Finding; reviewed: boolean }) {
  const before = item.reviewed;
  const now = item.latest;
  const added = now?.evidence_ids.filter((id) => !before?.evidence_ids.includes(id)).length ?? 0;
  return <div className="case-member">
    <div><a href={"/incidents/" + encodeURIComponent(item.id)}>{item.domain} ↗</a>
      {now && now.unicode_domain !== item.domain && <small>{now.unicode_domain}</small>}
      <div className="finding-meta">
        <span className={"severity severity-" + item.severity}>{item.severity}</span>
        <span>{item.status.replaceAll("_", " ")}</span>
        {item.calculated_severity !== item.severity && <small>Calculated {item.calculated_severity}</small>}
      </div>
      {item.rationale && <p>{item.rationale}</p>}
      {reviewed && added > 0 && <strong className="review-alert">+{added} evidence items since review</strong>}
      {before && now && before.summary !== now.summary && <details><summary>Score explanation changed</summary>
        <p>Previously · {before.summary}</p><p>Now · {now.summary}</p></details>}
    </div>
    <div><small>Risk score</small><strong>{before && before.score !== item.score && before.score + " → "}{item.score}/100</strong></div>
  </div>;
}

const labels: Record<string, string> = {
  "investigation.opened": "Investigation opened", "investigation.linked": "Findings linked",
  "investigation.note": "Investigation note", "investigation.review": "Decision saved",
  "investigation.close": "Investigation closed", "investigation.reopen": "Investigation reopened",
  "investigation.assign": "Assigned", "investigation.unassign": "Unassigned",
  "incident.triaged": "Finding decision", "incident.assigned": "Finding assigned",
  "incident.created": "Finding submitted", "incident.resubmitted": "Repeat submission",
  "incident.note": "Finding note", evidence: "Evidence collected", score: "Score recorded",
};

function Timeline({ entries }: { entries: Entry[] }) {
  return <ol className="review-history">{entries.map(({ kind, actor, domain, at, data }, index) =>
    <li key={at + index}><div className="case-tools"><strong>{labels[kind] ?? kind}</strong><time>{date(at)}</time></div>
      <small>{domain && domain + " · "}{actor}</small>
      {kind === "score" ? <details><summary>{data.score}/100 · {data.severity} · {data.detector}</summary>
        <p>{data.summary}</p>
        {data.contributions?.map((signal, i) => <p key={i}>{signal.signal} · {signal.value} × {signal.weight}</p>)}
        {data.evidence_ids?.map((id) => <small key={id}>Evidence {id}</small>)}
      </details> : kind === "evidence" ? <details><summary>{data.type}</summary><small>SHA-256 · {data.hash}</small></details>
        : <><p>{data.body ?? data.rationale ?? data.domains?.join(", ") ?? data.title}</p>
          {data.previous_rationale && <small>Previous decision · {data.previous_rationale}</small>}
          {data.to && <small>Changed to {data.to}</small>}
          {data.severity && <small>Severity · {data.severity}</small>}</>}
    </li>)}</ol>;
}

function Review({ id }: { id: string }) {
  const [item, setItem] = useState<Detail>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [saved, setSaved] = useState("");
  const [reason, setReason] = useState("");
  const [severity, setSeverity] = useState("");
  const path = api + "/" + encodeURIComponent(id);
  useEffect(() => {
    projectRequest<Detail>(path).then((row) => {
      setItem(row);
      setSeverity(row.severity_override ?? "");
    }).catch((err) => setError(err.message));
  }, [path]);

  async function change(action: string) {
    setError("");
    setSaved("");
    setBusy(true);
    try {
      const decision = ["review", "close", "reopen"].includes(action);
      await projectRequest(path, "PATCH", { action, body: decision ? reason : action === "note" ? note : undefined,
        version: decision ? item?.version : undefined, severity: decision ? severity || null : undefined });
      if (decision) setReason("");
      if (action === "note") setNote("");
      const updated = await projectRequest<Detail>(path);
      setItem(updated);
      if (decision) setSeverity(updated.severity_override ?? "");
      setSaved(action);
    } catch (err) {
      setError((err as Error).message);
    } finally { setBusy(false); }
  }

  if (!item) return error ? <p role="alert">{error}</p> : <p>Loading investigation…</p>;
  const auto = levels[Math.max(0, ...item.findings.map((row) => levels.indexOf(row.severity)))];
  const closed = item.status === "closed";
  const highest = Math.max(0, ...item.findings.map((row) => row.score));
  const evidence = item.timeline.filter((entry) => entry.kind === "evidence").length;
  const notes = item.timeline.filter((entry) => entry.kind.endsWith(".note")).length;
  const effective = item.severity_override ?? auto;
  return <>
    <header className="topbar review-heading">
      <div>
        <p className="eyebrow">Threat operations / Investigation</p>
        <h1>{item.title}</h1>
        <div className="finding-meta">
          <span className={"status state-" + item.status}>{item.status}</span>
          <strong>{item.project_name}</strong>
          <span>{item.reviewed_at ? "Reviewed " + date(item.reviewed_at) : "Awaiting review"}</span>
          {item.needs_review && <b className="review-alert">Updated since review</b>}
        </div>
      </div>
      <div className="finding-nav">
        <a className="secondary-button" href={caseList(item.project_id)}>← Investigations</a>
        <a className="secondary-button" href={queueLink(item.project_id)}>Project queue →</a>
      </div>
    </header>
    <section className="metrics-grid finding-metrics" aria-label="Investigation summary">
      <article className="metric-card"><div>Top risk score <span className={"severity severity-" + effective}>{effective}</span></div>
        <strong>{highest}<small> / 100</small></strong><div className="finding-meter"><i style={{width: highest + "%"}} /></div></article>
      <article className="metric-card"><div>Linked findings</div><strong>{item.findings.length}</strong><a href="#findings">View findings ↓</a></article>
      <article className="metric-card"><div>Evidence items</div><strong>{evidence}</strong><a href="#activity">View timeline ↓</a></article>
      <article className="metric-card"><div>All notes</div><strong>{notes}</strong><a href="#notes">Add a note ↓</a></article>
    </section>
    <nav className="case-tools directory-info" aria-label="Investigation actions">
      <a href="#decision">Analyst decision ↓</a>
      <a href={"/api/exports/case/" + item.id} download>Download report · JSON</a>
      <button className="secondary-button" onClick={() => window.print()}>Print / PDF</button>
    </nav>
    <div className="finding-grid review-columns">
      <section className="case-card" id="findings">
        <p className="eyebrow">Scope</p><h2>Linked findings</h2>
        {item.findings.map((finding) => <FindingRow key={finding.id} item={finding} reviewed={!!item.reviewed_at} />)}
      </section>
      <aside className="finding-controls" aria-label="Investigation handling">
        <article className="case-card decision-card" id="decision">
          <div className="assigned-line">
            <span className="avatar">{item.assigned_to?.slice(0,2).toUpperCase() ?? "—"}</span>
            <div><small>Owner</small><strong>{item.assigned_to ?? "Unassigned"}</strong></div>
            <button disabled={busy} className="secondary-button" onClick={() => change(item.assigned_to ? "unassign" : "assign")}>
              {item.assigned_to ? "Unassign" : "Assign to me"}
            </button>
          </div>
          <h2>Analyst decision</h2>
          {item.rationale && <details open><summary>Last decision</summary><p>{item.rationale}</p></details>}
          <label>Investigation severity<select disabled={busy} value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">Auto · highest finding ({auto})</option>
            {levels.map((level) => <option key={level} value={level}>{level}</option>)}
          </select></label>
          <label>Decision rationale<textarea rows={4} disabled={busy} maxLength={4000} value={reason} onChange={(e) => setReason(e.target.value)}
            placeholder={closed ? "Why reopen this investigation?" : "Record your assessment and next steps"} /></label>
          <p className="decision-help">At least 5 characters. Closing the investigation keeps each finding’s status unchanged.</p>
          {!closed && <button className="primary-button full" disabled={busy || reason.trim().length < 5} onClick={() => change("review")}>Save decision</button>}
          <button className={(closed ? "primary-button" : "secondary-button") + " full"} disabled={busy || reason.trim().length < 5} onClick={() => change(closed ? "reopen" : "close")}>
            {closed ? "Reopen investigation" : "Close investigation"}
          </button>
          {saved && saved !== "note" && <p role="status" className="case-feedback">{labels["investigation." + saved]}</p>}
        </article>
        {error && <p role="alert">{error}</p>}
        <section className="case-card notes-card" id="notes">
          <p className="eyebrow">Case journal</p><h2>Investigation note</h2>
          <textarea aria-label="Investigation note" placeholder="Record an observation or next step…" disabled={busy} rows={3} maxLength={4000} value={note} onChange={(e) => setNote(e.target.value)} />
          <div className="input-foot"><small>{note.length} / 4000</small>
            <button className="secondary-button" disabled={busy || !note.trim()} onClick={() => change("note")}>Add note</button></div>
          {saved === "note" && <p role="status" className="case-feedback">Note added to the timeline.</p>}
        </section>
      </aside>
      <section className="case-card" id="activity">
        <p className="eyebrow">Timeline</p><h2>Evidence and activity</h2>
        <Timeline entries={item.timeline} />
      </section>
    </div>
  </>;
}
