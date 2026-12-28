"use client";

import { PublishedCases } from "./published-cases/library";
import { DomainReview } from "./domains/review";
import { localTime, OperationsFeed } from "./operations-feed";
import { Sidebar } from "./sidebar";
import { Investigations } from "./investigations/workspace";
import { ProjectPortfolio } from "./projects/portfolio";
import { Discovery, type Connector, type OperationsSummary } from "./discovery/workspace";
import { useEffect, useState } from "react";
import type { AnalystAccount } from "./incident-types";

type Section = "published" | "domains" | "inbox" | "investigations" | "projects" | "discovery" | "audit" | "settings";
type AuditEvent = { id: string; actor: string; action: string; resource_type: string; resource_id: string; payload: Record<string, unknown>; created_at: string };
type OperationalSettings = { environment: string; capture_enabled: boolean; detector_version: string; max_generated_candidates: number; discovery_brand_batch_size: number; discovery_dns_batch_size: number; discovery_rdap_batch_size: number; fresh_registration_max_age_days: number; discovery_poll_interval_seconds: number; worker_health_stale_seconds: number };

const META: Record<Section, { eyebrow: string; title: string; description: string }> = {
  published: { eyebrow: "Investigations / Casino & betting", title: "Published disputes", description: "Historical WIPO decisions involving Romanian domains, Romanian branding and international cases for comparison. Current ownership and site activity are unknown." },
  domains: { eyebrow: "Detection", title: "Observed domains", description: "Recheck saved observations using current rules. Reviewing this list makes no external requests to the domains." },
  inbox: { eyebrow: "Monitoring", title: "Inbox", description: "Daily digests and priority findings from your monitoring projects." },
  investigations: { eyebrow: "Case management", title: "Investigations", description: "Group related findings, compare evidence and record decisions." },
  projects: { eyebrow: "Protected brands", title: "Projects", description: "Manage official domains and open a project’s review queue." },
  discovery: { eyebrow: "Collection operations", title: "Discovery control", description: "Check when each source last responded and which searches need attention." },
  audit: { eyebrow: "Accountability", title: "Audit trail", description: "Review sensitive actions, case decisions, assignments, notes, and configuration changes." },
  settings: { eyebrow: "Runtime policy", title: "Operational settings", description: "Review active safety limits and discovery budgets. Secrets are intentionally never displayed." },
};

function humanize(value: string) { return value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase()); }
function formatDate(value: string | null) { return value ? localTime(value) : "Never"; }
export function OperationsConsole({ section }: { section: Section }) {
  const [me, setMe] = useState<AnalystAccount | null>(null);
  const [connectors, setConnectors] = useState<Connector[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [summary, setSummary] = useState<OperationsSummary | null>(null);
  const [settings, setSettings] = useState<OperationalSettings | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const [revision, setRevision] = useState(0);
  const redesigned = section === "investigations" || section === "discovery";

  function refresh() {
    setLoading(true);
    setFeedback(null);
    setUnavailable(false);
    setRevision((value) => value + 1);
  }

  useEffect(() => {
    if (section === "discovery" && busy) return;
    const controller = new AbortController();
    async function readResponse(response: Response) {
      if (!response.ok) throw new Error("API unavailable");
      const data = await response.json();
      if (data.mode === "demo") throw new Error("No live service");
      return data;
    }
    const requests: Promise<void>[] = [fetch("/api/accounts", { signal: controller.signal }).then(readResponse).then((body) => { setMe(body.me ?? null); })];
    if (section === "discovery") {
      requests.push(fetch("/api/connectors", { signal: controller.signal }).then(readResponse).then((body) => setConnectors(body.connectors ?? [])));
      requests.push(fetch("/api/operations", { signal: controller.signal }).then(readResponse).then((body) => setSummary(body.summary ?? null)));
    }
    if (section === "audit") requests.push(fetch("/api/audit", { signal: controller.signal }).then(readResponse).then((body) => setAuditEvents(body.events ?? [])));
    if (section === "settings") requests.push(fetch("/api/settings", { signal: controller.signal }).then(readResponse).then((body) => setSettings(body.settings ?? null)));
    Promise.all(requests).catch((error) => { if (!controller.signal.aborted && error.name !== "AbortError") { setUnavailable(true); setFeedback("Operational data unavailable. Refresh to retry."); } }).finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [section, revision, busy]);

  useEffect(() => {
    if (section !== "discovery" || loading || busy || unavailable) return;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") setRevision((value) => value + 1);
    }, 30000);
    return () => clearInterval(timer);
  }, [section, loading, busy, unavailable]);

  const workerReady = summary?.worker.fresh && ["running", "healthy"].includes(summary.worker.status);

  async function toggleConnector(connector: Connector) {
    setBusy(true); setFeedback(null);
    setRevision((value) => value + 1);
    try {
      const response = await fetch(`/api/connectors/${encodeURIComponent(connector.id)}`, { method: "PATCH", headers: { "Content-Type": "application/json", "X-MAegis-Request": "console" }, body: JSON.stringify({ enabled: !connector.enabled }) });
      const body = await response.json(); if (!response.ok) throw new Error(body.error ?? "Connector update failed");
      setConnectors((current) => current.map((item) => item.id === connector.id ? body.connector : item)); setFeedback(`${humanize(connector.type)} ${body.connector.enabled ? "enabled" : "disabled"}.`);
    } catch (error) { setFeedback(error instanceof Error ? error.message : "Connector update failed"); } finally { setBusy(false); }
  }

  return <main className="app-shell ops-shell">
    <Sidebar current={section === "domains" ? "projects" : section === "published" ? "investigations" : section} me={me}
      status={summary ? {
        ready: !!workerReady, title: workerReady ? "Monitoring active" : "Check worker",
        detail: "Cycle " + (summary.worker.cycle_count ?? 0),
      } : undefined} />

    <section className={redesigned ? "workspace finding-workspace" : "workspace ops-workspace"}>
      {!redesigned && <header className="ops-header"><div><p className="eyebrow">{META[section].eyebrow}</p><h1>{META[section].title}</h1><p>{META[section].description}</p></div></header>}
      {section === "projects" && <ProjectPortfolio />}
      {section === "domains" && <DomainReview />}
      {section === "published" && <PublishedCases />}
      {section === "investigations" && <Investigations />}
      {section === "inbox" && <OperationsFeed kind="inbox" />}
      {section === "discovery" && <Discovery summary={summary} connectors={connectors}
        busy={busy} loading={loading} feedback={feedback} unavailable={unavailable}
        refresh={refresh} toggle={toggleConnector} />}
      {section !== "discovery" && feedback && <div className="ops-feedback" role="status">{feedback}</div>}
      {redesigned || unavailable ? null : loading ? <div className="ops-loading">Loading operational data…</div> : <>



        {section === "audit" && <section className="ops-panel"><div className="ops-panel-head"><div><h2>Recent sensitive actions</h2><p>{auditEvents.length} newest tenant-scoped events</p></div></div><div className="audit-table"><div className="audit-row audit-head"><span>Time</span><span>Actor</span><span>Action</span><span>Resource</span></div>{auditEvents.map((event) => <div className="audit-row" key={event.id}><time>{formatDate(event.created_at)}</time><span>{event.actor}</span><strong>{humanize(event.action)}</strong><span>{humanize(event.resource_type)} · {event.resource_id.slice(0, 8)}</span></div>)}{auditEvents.length === 0 && <div className="ops-empty">No audit events are available.</div>}</div></section>}

        {section === "settings" && <section className="ops-grid settings-grid"><article className="ops-panel"><div className="ops-panel-head"><div><h2>Detection policy</h2><p>Active server-side configuration</p></div></div><dl className="settings-list"><div><dt>Detector version</dt><dd>{settings?.detector_version ?? "Unavailable"}</dd></div><div><dt>Generated candidates / brand</dt><dd>{settings?.max_generated_candidates ?? "—"}</dd></div><div><dt>Fresh-registration window</dt><dd>{settings ? `${settings.fresh_registration_max_age_days} days` : "—"}</dd></div><div><dt>RDAP checks / selected brand</dt><dd>{settings?.discovery_rdap_batch_size ?? "—"}</dd></div><div><dt>DNS checks / selected brand</dt><dd>{settings?.discovery_dns_batch_size ?? "—"}</dd></div></dl></article><article className="ops-panel"><div className="ops-panel-head"><div><h2>Safety and runtime</h2><p>Changes require environment configuration and restart</p></div></div><dl className="settings-list"><div><dt>Environment</dt><dd>{humanize(settings?.environment ?? "unavailable")}</dd></div><div><dt>Live capture</dt><dd>{settings?.capture_enabled ? "Enabled" : "Disabled"}</dd></div><div><dt>Brands / cycle</dt><dd>{settings?.discovery_brand_batch_size ?? "—"}</dd></div><div><dt>Polling interval</dt><dd>{settings ? `${Math.round(settings.discovery_poll_interval_seconds / 60)} minutes` : "—"}</dd></div><div><dt>Worker stale threshold</dt><dd>{settings ? `${Math.round(settings.worker_health_stale_seconds / 60)} minutes` : "—"}</dd></div></dl></article><article className="ops-callout"><strong>Secrets remain hidden</strong><p>API keys, database credentials, provider tokens, and tunnel configuration are never returned to the browser.</p></article></section>}
      </>}
    </section>
  </main>;
}
