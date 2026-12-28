"use client";

import { projectRequest } from "./projects/shared";
import { caseLink, openCase } from "./investigations/actions";
import { useEffect, useState } from "react";
import type { EvidenceItem, Incident, IncidentSeverity, IncidentStatus } from "./incident-types";

const STATUS_VALUES: Array<[string, IncidentStatus]> = [
  ["investigating", "Investigating"], ["likely_abuse", "Likely Abuse"], ["confirmed", "Confirmed"],
  ["false_positive", "False Positive"], ["monitoring", "Monitoring"], ["closed", "Closed"],
];
const SEVERITY_VALUES: Array<[string, IncidentSeverity]> = [
  ["informational", "Informational"], ["low", "Low"], ["medium", "Medium"], ["high", "High"], ["critical", "Critical"],
];

function evidenceSummary(item: EvidenceItem) {
  const payload = item.payload;
  if (/^visual[ _]similarity$/i.test(item.source)) return "Archived screenshot similarity " + item.payload.visual_score + "/100. Compare the layout and branding before acting.";
  if (item.evidenceType === "Dns") {
    const records = payload.records as Record<string, unknown[]> | undefined;
    return records ? Object.entries(records).filter(([, values]) => values.length).map(([type, values]) => `${type} ${values.length}`).join(" · ") || "No active records" : "DNS response recorded";
  }
  if (item.evidenceType === "Rdap") {
    const events = payload.events as Array<{ eventAction?: string }> | undefined;
    return `${events?.length ?? 0} registration events · ${((payload.nameservers as unknown[]) ?? []).length} nameservers`;
  }
  if (item.evidenceType === "Tls Certificate") return String(payload.issuer ?? "Certificate metadata recorded");
  if (item.evidenceType === "Enrichment Error") return `${item.source} collection returned ${String(payload.error_type ?? "an error")}`;
  if (item.evidenceType === "Score Signal") return String(payload.explanation ?? "Explainable score contribution");
  return "Source observation retained with integrity hash";
}

function seededEvidence(incident: Incident): EvidenceItem[] {
  const signals = incident.signals.map((signal, index) => ({ id: `${incident.id}-signal-${index}`, evidenceType: "Score Signal", source: "Rules Engine", payload: { explanation: signal }, rawHash: "demo", collectedAt: incident.firstSeen }));
  const sources = (incident.references ?? []).map((reference, index) => ({ id: `${incident.id}-source-${index}`, evidenceType: "Source Record", source: reference.label, payload: { url: reference.url }, rawHash: "public-source", collectedAt: incident.firstSeen }));
  return [...sources, ...signals];
}

function statusValue(status: IncidentStatus) {
  const value = status.toLowerCase().replaceAll(" ", "_");
  return value === "new" ? "investigating" : value;
}

function safeSourceUrl(value: unknown) {
  if (typeof value !== "string") return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" ? url.toString() : null;
  } catch { return null; }
}

export function IncidentDetail({ incident, mode, onClose, onUpdated, pageTypes, onClassified }: {
  pageTypes?: string[]; onClassified?: () => void; incident: Incident; mode: "demo" | "live"; onClose: () => void; onUpdated: (incident: Incident) => void }) {
  const [evidence, setEvidence] = useState<EvidenceItem[]>(() => mode === "demo" ? seededEvidence(incident) : []);
  const [loading, setLoading] = useState(mode === "live");
  const [status, setStatus] = useState(statusValue(incident.status));
  const [severity, setSeverity] = useState(incident.severityOverride ?? "");
  const [rationale, setRationale] = useState("");
  const [feedback, setFeedback] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [categoryError, setCategoryError] = useState("");
  async function classify(value: string) {
    setSaving(true);
    setCategoryError("");
    try {
      await projectRequest("/api/incidents/" + encodeURIComponent(incident.id) + "/page-category", "POST", { category: value || null });
      onClassified?.();
    } catch (error) {
      setCategoryError(error instanceof Error ? error.message : "Page category could not be saved.");
    } finally { setSaving(false); }
  }

  useEffect(() => {
    if (mode === "demo") return;
    const controller = new AbortController();
    fetch(`/api/incidents/${encodeURIComponent(incident.id)}/evidence`, { signal: controller.signal })
      .then((response) => response.ok ? response.json() : Promise.reject(new Error("Evidence unavailable")))
      .then((body: { evidence: EvidenceItem[] }) => setEvidence(body.evidence))
      .catch((error) => { if (error.name !== "AbortError") setFeedback("Evidence could not be loaded."); })
      .finally(() => setLoading(false));
    return () => controller.abort();
  }, [incident.id, mode]);

  async function startCase() {
    setSaving(true);
    try {
      await openCase({ project_id: incident.projectId, finding_ids: [incident.id] });
    } catch (reason) {
      setFeedback((reason as Error).message);
      setSaving(false);
    }
  }

  const reopening = ["Closed", "False Positive"].includes(incident.status) && !["closed", "false_positive"].includes(status);
  async function submitTriage(nextStatus = status, nextRationale = rationale) {
    if (mode !== "live") { setFeedback("Triage mutations require the private MAegis API."); return; }
    setSaving(true); setFeedback(null);
    try {
      const response = await fetch(`/api/incidents/${encodeURIComponent(incident.id)}/triage`, {
        method: "POST", headers: { "Content-Type": "application/json", "X-MAegis-Request": "console" },
        body: JSON.stringify({ status: nextStatus, severity, reopen: reopening, rationale: nextRationale }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error ?? "Triage update failed");
      onUpdated(body.incident);
      setRationale(""); setFeedback("Decision saved and audit event recorded.");
    } catch (error) { setFeedback(error instanceof Error ? error.message : "Triage update failed"); }
    finally { setSaving(false); }
  }

  return <aside className="panel evidence-panel" aria-live="polite">
    <div className="evidence-head"><div><span className={`severity severity-${incident.severity.toLowerCase()}`}>{incident.severity}</span><span title={incident.id}>{incident.status}</span></div><button aria-label="Close incident detail" onClick={onClose}>×</button></div>
    <h2>{incident.domain}</h2><p className="muted">{incident.brand} · observed {incident.age} ago</p>
    {mode === "live" && pageTypes && incident.category && <div className="page-classification">
      <label>Page type
        <select disabled={saving} value={incident.category.page_source === "Analyst" ? incident.category.page_type : ""}
          onChange={event => void classify(event.target.value)}>
          <option value="">{incident.category.page_source === "Analyst" ? "Reset to automatic" : "Automatic · " + incident.category.page_type}</option>
          {pageTypes.map(type => <option key={type} value={type}>{type}</option>)}
        </select>
      </label>
      {incident.category.priority && <p><strong>{incident.category.priority}</strong> · {incident.category.priority_reason}</p>}
      {incident.category.app_download && <p><strong>Suspected app download</strong> · Brand and download prompt visible. File contents and publisher are unverified.</p>}
      {incident.category.shared_with && Object.entries(incident.category.shared_with).map(([domain, kind]) =>
        <p key={domain}>{kind === "identical" ? "Identical capture" : "Similar layout"} · {domain}</p>)}
      {incident.category.screenshot_scan && /^[a-f0-9-]{36}$/.test(incident.category.screenshot_scan) &&
        <a className="archive-report" href={"https://urlscan.io/result/" + incident.category.screenshot_scan + "/"}
          target="_blank" rel="noopener noreferrer">View screenshot evidence ↗</a>}
      {incident.category.previous_type && <p>Page changed from {incident.category.previous_type} ({incident.category.previous_date}) to {incident.category.page_type} ({incident.category.page_date}).</p>}
      <small>{incident.category.hosting} · {incident.category.page_source}{incident.category.page_date && " · " + incident.category.page_date}</small>
      {incident.category.page_capture && /^\d{14}\/https?:\/\/[a-z0-9.-]+\/?$/i.test(incident.category.page_capture) &&
        <a className="archive-report" href={"https://web.archive.org/web/" + incident.category.page_capture}
          target="_blank" rel="noopener noreferrer">Review Wayback capture ↗</a>}
      {incident.category.page_scan && /^[a-f0-9-]{36}$/.test(incident.category.page_scan) &&
        <a className="archive-report" href={"https://urlscan.io/result/" + incident.category.page_scan + "/"}
          target="_blank" rel="noopener noreferrer">Review archived scan ↗</a>}
      {categoryError && <p role="alert">{categoryError}</p>}
    </div>}
    <div className="score-block"><div className="large-score">{incident.score}<span>/100</span></div><div><strong>Risk score</strong><span>Confidence {incident.confidence}%</span></div></div>
    <p className="summary">{incident.summary}</p>
    {mode === "live" && <div className="detail-actions">{incident.investigationId ? <a className="primary-button case-open-button" href={caseLink(incident.investigationId)}>View investigation</a>
      : <button className="primary-button" disabled={saving || !incident.projectId} onClick={startCase}>Start investigation</button>}<a className="secondary-button case-open-button" href={`/incidents/${encodeURIComponent(incident.id)}`} target="_blank" rel="noreferrer">Open workspace ↗</a></div>}

    <section className="evidence-timeline" id="evidence-timeline">
      <h3>Evidence timeline <span>{evidence.length}</span></h3>
      {loading && <p className="timeline-message">Loading evidence…</p>}
      {!loading && evidence.length === 0 && <p className="timeline-message">No evidence has been collected yet.</p>}
      <ol>{evidence.map((item) => { const sourceUrl = safeSourceUrl(item.payload.url); return <li key={item.id}><i /><div><div><strong>{item.evidenceType}</strong><time>{new Date(item.collectedAt).toLocaleString("en-GB")}</time></div><p>{sourceUrl ? <a href={sourceUrl} target="_blank" rel="noreferrer">Open primary source ↗</a> : evidenceSummary(item)}</p><span>{item.source} · sha256 {item.rawHash.slice(0, 10)}</span></div></li>; })}</ol>
    </section>

    {mode === "live" && <form className="triage-form" onSubmit={(event) => { event.preventDefault(); submitTriage(); }}>
      <h3>Analyst decision</h3>
      <div className="triage-fields"><label>Status<select value={status} onChange={(event) => setStatus(event.target.value)}>{STATUS_VALUES.map(([value, label]) => <option value={value} key={value}>{label}</option>)}</select></label><label>Severity<select value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="">Auto · {incident.calculatedSeverity ?? incident.severity}</option>{SEVERITY_VALUES.map(([value, label]) => <option value={value} key={value}>{label}</option>)}</select></label></div>
      {incident.rationale && <p>Last decision · {incident.rationale}</p>}
      <p>Assigned to {incident.assignedTo ?? "no one"}. Open the workspace to take ownership.</p>
      <label>Decision rationale<textarea value={rationale} onChange={(event) => setRationale(event.target.value)} minLength={5} maxLength={4000} required placeholder="State what the evidence supports and what remains uncertain." /></label>
      <button className="primary-button full" disabled={saving || rationale.trim().length < 5}>{saving ? "Saving…" : reopening ? "Reopen finding" : "Save decision"}</button>
      {feedback && <p role="status" className="form-feedback">{feedback}</p>}
    </form>}
  </aside>;
}
