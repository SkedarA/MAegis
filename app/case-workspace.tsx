"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import Image from "next/image";
import { Sidebar } from "./sidebar";
import { localTime } from "./operations-feed";
import { FindingCases, caseList } from "./investigations/actions";
import { marketLabel, ProjectSwitcher, queueLink, type Project } from "./projects/shared";
import type { AnalystAccount, DomainContext, EvidenceItem, Incident, IncidentNote } from "./incident-types";

const STATUS_OPTIONS = ["investigating", "likely_abuse", "confirmed", "false_positive", "monitoring", "closed"];
const SEVERITY_OPTIONS = ["informational", "low", "medium", "high", "critical"];

function titleCase(value: string) {
  return value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function safeUrl(value: unknown) {
  if (typeof value !== "string") return null;
  try { const url = new URL(value); return url.protocol === "https:" ? url.toString() : null; } catch { return null; }
}

function evidenceSummary(item: EvidenceItem) {
  if (/^visual[ _]similarity$/i.test(item.source)) return "Archived screenshot similarity " + item.payload.visual_score + "/100. Compare the layout and branding before acting.";
  if (item.evidenceType === "Dns") {
    const records = item.payload.records as Record<string, unknown[]> | undefined;
    return records ? Object.entries(records).filter(([, values]) => values.length).map(([type, values]) => `${type} ${values.length}`).join(" · ") || "No active records" : "DNS response recorded";
  }
  if (item.evidenceType === "Rdap") return `${((item.payload.events as unknown[]) ?? []).length} registry events · ${((item.payload.nameservers as unknown[]) ?? []).length} nameservers`;
  if (item.evidenceType === "Tls Certificate") return String(item.payload.issuer ?? "Certificate metadata recorded");
  if (item.evidenceType === "Enrichment Error") return `${item.source} returned ${String(item.payload.error_type ?? "an error")}`;
  if (item.payload.title_brand) return "The protected name was found in the reported page title.";
  if (item.payload.path_brand) return "The protected name was found in a reported URL path.";
  if (item.payload.onjn_snapshot) return "Romanian gambling list snapshot · " + item.payload.onjn_snapshot;
  if (item.payload.phishing_report) return "Reported by a threat feed. Verify the connection to the brand.";
  return String(item.payload.explanation ?? "Source observation retained with integrity hash");
}

export function CaseWorkspace({ incidentId }: { incidentId: string }) {
  const [projects, setProjects] = useState<Project[]>([]);
  const [incident, setIncident] = useState<Incident | null>(null);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [context, setContext] = useState<DomainContext | null>(null);
  const [me, setMe] = useState<AnalystAccount | null>(null);
  const [analysts, setAnalysts] = useState<AnalystAccount[]>([]);
  const [notes, setNotes] = useState<IncidentNote[]>([]);
  const [noteBody, setNoteBody] = useState("");
  const [status, setStatus] = useState("investigating");
  const [severity, setSeverity] = useState("medium");
  const [rationale, setRationale] = useState("");
  const [feedback, setFeedback] = useState<string | null>(null);
  const [action, setAction] = useState("");
  const [feedbackKind, setFeedbackKind] = useState<"success" | "error">("success");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/projects", { signal: controller.signal }).then((response) => response.json())
      .then((body) => setProjects(body.projects ?? [])).catch(() => undefined);
    Promise.all([
      fetch(`/api/incidents/${encodeURIComponent(incidentId)}`, { signal: controller.signal }).then((r) => r.json()),
      fetch(`/api/incidents/${encodeURIComponent(incidentId)}/evidence`, { signal: controller.signal }).then((r) => r.json()),
      fetch(`/api/incidents/${encodeURIComponent(incidentId)}/context`, { signal: controller.signal }).then((r) => r.json()),
      fetch("/api/accounts", { signal: controller.signal }).then((r) => r.json()),
      fetch(`/api/incidents/${encodeURIComponent(incidentId)}/notes`, { signal: controller.signal }).then((r) => r.json()),
    ]).then(([incidentBody, evidenceBody, contextBody, accountBody, notesBody]) => {
      if (!incidentBody.incident) throw new Error(incidentBody.error ?? "Incident unavailable");
      setIncident(incidentBody.incident);
      setStatus(incidentBody.incident.status.toLowerCase().replaceAll(" ", "_") === "new" ? "investigating" : incidentBody.incident.status.toLowerCase().replaceAll(" ", "_"));
      setSeverity(incidentBody.incident.severityOverride ?? "");
      setEvidence(evidenceBody.evidence ?? []);
      setContext(contextBody.context ?? null);
      setMe(accountBody.me ?? null);
      setAnalysts(accountBody.analysts ?? []);
      setNotes(notesBody.notes ?? []);
    }).catch((error) => { if (error.name !== "AbortError") { setFeedbackKind("error"); setFeedback(error.message); } }).finally(() => setLoading(false));
    return () => controller.abort();
  }, [incidentId]);

  const screenshot = useMemo(() => evidence.find((item) => item.evidenceType.toLowerCase().includes("screenshot")), [evidence]);
  const screenshotUrl = screenshot ? safeUrl(screenshot.payload.url ?? screenshot.payload.artifact_url) : null;
  const assignedAnalyst = useMemo(() => analysts.find((analyst) => analyst.email === incident?.assignedTo), [analysts, incident?.assignedTo]);
  const isAssignedToMe = Boolean(me && incident?.assignedTo === me.email);

  async function assign(analystId: string) {
    if (!analystId) return;
    setAction("assign");
    setBusy(true); setFeedback(null); setFeedbackKind("success");
    try {
      const response = await fetch(`/api/incidents/${encodeURIComponent(incidentId)}/assign`, { method: "POST", headers: { "Content-Type": "application/json", "X-MAegis-Request": "console" }, body: JSON.stringify({ analystId }) });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error ?? "Assignment failed");
      setIncident(body.incident); setFeedback(`Assigned to ${body.incident.assignedTo}.`);
    } catch (error) { setFeedbackKind("error"); setFeedback(error instanceof Error ? error.message : "Assignment failed"); }
    finally { setBusy(false); }
  }

  async function addNote() {
    if (noteBody.trim().length < 2) return;
    setAction("note");
    setBusy(true); setFeedback(null); setFeedbackKind("success");
    try {
      const response = await fetch(`/api/incidents/${encodeURIComponent(incidentId)}/notes`, { method: "POST", headers: { "Content-Type": "application/json", "X-MAegis-Request": "console" }, body: JSON.stringify({ body: noteBody }) });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error ?? "Note could not be saved");
      setNotes((current) => [...current, body.note]); setNoteBody(""); setFeedback("Note added to the audit trail.");
    } catch (error) { setFeedbackKind("error"); setFeedback(error instanceof Error ? error.message : "Note could not be saved"); }
    finally { setBusy(false); }
  }

  const reopening = incident && ["Closed", "False Positive"].includes(incident.status) && !["closed", "false_positive"].includes(status);

  async function saveDecision() {
    if (rationale.trim().length < 5) return;
    setAction("decision");
    setBusy(true); setFeedback(null); setFeedbackKind("success");
    try {
      const response = await fetch(`/api/incidents/${encodeURIComponent(incidentId)}/triage`, { method: "POST", headers: { "Content-Type": "application/json", "X-MAegis-Request": "console" }, body: JSON.stringify({ status, severity, reopen: reopening, rationale }) });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error ?? "Decision could not be saved");
      setIncident(body.incident); setRationale(""); setFeedback("Decision saved and audited.");
    } catch (error) { setFeedbackKind("error"); setFeedback(error instanceof Error ? error.message : "Decision could not be saved"); }
    finally { setBusy(false); }
  }

  if (loading) return <main className="app-shell"><Sidebar current="incidents" me={me} /><section className="workspace case-loading" role="status">Preparing analyst workspace…</section></main>;
  if (!incident) return <main className="app-shell"><Sidebar current="incidents" me={me} /><section className="workspace case-loading"><strong>Case unavailable</strong><span>{feedback}</span><Link href="/incidents">Return to queue</Link></section></main>;

  const project = projects.find((item) => item.brand_id === incident.brandId || item.id === incident.projectId);
  const projectId = project?.id ?? incident.projectId;
  const repeatsSignals = incident.signals.length > 0 && incident.summary === incident.signals.join("; ");
  const queue = queueLink(projectId || "");
  const owner = assignedAnalyst?.display_name || incident.assignedTo || "Unassigned";
  const message = (area: string) => action === area && feedback &&
    <p className={"case-feedback " + feedbackKind} role={feedbackKind === "error" ? "alert" : "status"}>{feedback}</p>;

  return <main className="app-shell">
    <Sidebar current="incidents" me={me} queue={queue} investigations={projectId ? caseList(projectId) : undefined} />
    <section className="workspace finding-workspace">
      <header className="topbar">
        <div>
          <p className="eyebrow">Threat operations / Incident review</p>
          <h1><bdi>{incident.domain}</bdi></h1>
          <div className="finding-meta">
            <span className={"status status-" + incident.status.toLowerCase().replaceAll(" ", "-")}>{incident.status}</span>
            <strong>{incident.brand}</strong>
            {project && <span>{marketLabel(project.market)}</span>}
            <span title={incident.firstSeen}>First seen {incident.age} ago</span>
          </div>
        </div>
        <div className="finding-nav">
          <ProjectSwitcher projects={projects} current={projectId} />
          <a className="secondary-button" href={queue}>← Review queue</a>
        </div>
      </header>

      <section className="metrics-grid finding-metrics" aria-label="Incident summary">
        <article className="metric-card">
          <div>Risk score <span className={"severity severity-" + incident.severity.toLowerCase()}>{incident.severity}</span></div>
          <strong>{incident.score}<small> / 100</small></strong>
          <div className="finding-meter"><i style={{width: incident.score + "%"}} /></div>
        </article>
        <article className="metric-card"><div>Confidence</div><strong>{incident.confidence}%</strong>
          <div className="finding-meter confidence"><i style={{width: incident.confidence + "%"}} /></div>
        </article>
        <article className="metric-card"><div>Evidence items</div><strong>{evidence.length}</strong><a href="#evidence">View timeline ↓</a></article>
        <article className="metric-card"><div>Analyst notes</div><strong>{notes.length}</strong><a href="#notes">Add a note ↓</a></article>
      </section>

      <nav className="finding-jumps" aria-label="Incident sections">
        <a href="#assessment">Assessment</a><a href="#decision">Decision</a><a href="#evidence">Evidence</a><a href="#notes">Notes</a>
      </nav>
      <div className="finding-grid">
        <article className="panel case-card case-summary" id="assessment">
          <p className="eyebrow">Assessment</p><h2>Why this needs review</h2>
          {!repeatsSignals && <p className="finding-description">{incident.summary}</p>}
          {!!incident.signals.length && <ul>{incident.signals.map((signal, index) =>
            <li key={index}><span aria-hidden="true">{String(index + 1).padStart(2, "0")}</span>{signal}</li>)}</ul>}
        </article>
        <aside className="finding-controls" aria-label="Incident handling">
          <article className="panel case-card decision-card" id="decision">
            <div className="assigned-line">
              <span className="avatar">{owner === "Unassigned" ? "—" : owner.slice(0, 2).toUpperCase()}</span>
              <div><small>Owner</small><strong title={assignedAnalyst?.email}>{owner}</strong></div>
              <button className="secondary-button" disabled={busy || !me || isAssignedToMe}
                onClick={() => me && assign(me.id)}>{isAssignedToMe ? "Assigned to you" : "Assign to me"}</button>
            </div>
            {message("assign")}
            <h2>Analyst decision</h2>
            <div className="decision-grid">
              <label>Status<select value={status} onChange={(event) => setStatus(event.target.value)} disabled={busy}>
                {STATUS_OPTIONS.map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
              </select></label>
              <label>Severity<select value={severity} onChange={(event) => setSeverity(event.target.value)} disabled={busy}>
                <option value="">Auto · {titleCase(incident.calculatedSeverity ?? incident.severity)}</option>
                {SEVERITY_OPTIONS.map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
              </select></label>
            </div>
            {incident.rationale && <details open><summary>Last decision</summary><p>{incident.rationale}</p></details>}
            <label>Rationale<textarea value={rationale} disabled={busy} maxLength={4000} onChange={(event) => setRationale(event.target.value)}
              placeholder="What supports your decision? Include any uncertainty." /></label>
            <p className="decision-help">At least 5 characters. Saving records your decision without sending a takedown request.</p>
            <button className="primary-button full" disabled={busy || rationale.trim().length < 5} onClick={saveDecision}>
              {busy && action === "decision" ? "Saving…" : reopening ? "Reopen finding" : "Save decision"}
            </button>
            {message("decision")}
          </article>
          <FindingCases id={incident.id} projectId={projectId} />
        </aside>

        <div className="finding-record">
          <article className="panel case-card" id="evidence">
            <p className="eyebrow">Collected records</p><h2>Evidence timeline</h2>
            {!evidence.length && <p className="finding-description">No evidence items have been saved for this finding.</p>}
            <ol className="case-timeline">{evidence.map((item) => {
              const scan = String(item.payload.scan_id ?? "");
              const ref = String(item.payload.reference_scan ?? "");
              const validScan = (id: string) => /^[a-f0-9-]{36}$/.test(id) && /^visual[ _]similarity$/i.test(item.source);
              const sourceUrl = validScan(scan) ? "https://urlscan.io/screenshots/" + scan + ".png" : safeUrl(item.payload.scan_url ?? item.payload.url);
              return <li key={item.id}>
                <div><strong>{item.evidenceType}</strong><time>{localTime(item.collectedAt)}</time></div>
                <p>{evidenceSummary(item)}</p>
                <small>{item.source} · SHA256 {item.rawHash.slice(0, 12)} {sourceUrl && <a href={sourceUrl} target="_blank" rel="noreferrer">Open source ↗</a>}
                    {validScan(ref) && <a href={"https://urlscan.io/screenshots/" + ref + ".png"} target="_blank" rel="noreferrer"> Reference ↗</a>}</small>
              </li>;
            })}</ol>
            <details className="finding-capture" open={!!screenshotUrl}>
              <summary>Website capture · {screenshotUrl ? "Available" : "Unavailable"}</summary>
              {screenshotUrl ? <a href={screenshotUrl} target="_blank" rel="noreferrer">
                <Image unoptimized width={1200} height={720} src={screenshotUrl} alt={"Isolated capture of " + incident.domain} />
              </a> : <p>No local capture. Archived visual matches link to screenshots in the evidence timeline.</p>}
            </details>
          </article>

          <article className="panel case-card notes-card" id="notes">
            <p className="eyebrow">Activity</p><h2>Analyst notes</h2>
            <div className="notes-list">{notes.map((note) => <div key={note.id}>
              <strong>{note.author_name}</strong> <time>{localTime(note.created_at)}</time><p>{note.body}</p>
            </div>)}</div>
            <textarea aria-label="New analyst note" disabled={busy} value={noteBody} onChange={(event) => setNoteBody(event.target.value)}
              maxLength={8000} placeholder="Record an observation or next step…" />
            <div className="input-foot"><small>{noteBody.length} / 8000</small>
              <button className="secondary-button" disabled={busy || noteBody.trim().length < 2} onClick={addNote}>Add note</button>
            </div>
            {message("note")}
          </article>
          <article className="case-card intelligence-card"><div className="case-card-head"><div><span>Infrastructure</span><h2>Domain intelligence</h2></div></div>{context?.domain_type === "platform_tenant" && <p className="platform-notice"><strong>Hosted platform tenant</strong>Review the customer subdomain. Registration details for the parent domain do not describe this tenant.</p>}<dl><div><dt>Domain type</dt><dd>{!context ? "Unknown" : context.domain_type === "platform_tenant" ? "Hosted platform tenant" : "Registered domain"}</dd></div><div><dt>Registry domain</dt><dd>{context?.registrable_domain ?? "Unknown"}</dd></div><div><dt>Hosting provider</dt><dd>{context?.hosting_provider.name ?? "Not identified"}{context?.hosting_provider.contact && <a href={context.hosting_provider.contact.startsWith("http") ? context.hosting_provider.contact : `mailto:${context.hosting_provider.contact}`}>Contact provider ↗</a>}</dd></div><div><dt>Registrar</dt><dd>{!context ? "Unknown" : context.registration_relevant ? context.registrar.name ?? "Not available" : "Not applicable to platform tenant"}{context?.registrar.contact && <a href={context.registrar.contact.startsWith("http") ? context.registrar.contact : `mailto:${context.registrar.contact}`}>Contact registrar ↗</a>}</dd></div><div><dt>Registration date</dt><dd>{!context ? "Unknown" : context.registration_relevant ? context.registration_date ? new Date(context.registration_date).toLocaleDateString("en-GB") : "Not available" : "Suppressed — platform registration is unrelated"}</dd></div></dl></article>
          <p className="finding-ref">First seen {incident.firstSeen} · Incident {incident.id}</p>
        </div>
      </div>
    </section>
  </main>;
}
