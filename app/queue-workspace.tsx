"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { sourceLabel } from "./source-label";
import { Sidebar } from "./sidebar";
import { useSearchParams } from "next/navigation";
import { ProjectSwitcher, queueLink, type Project } from "./projects/shared";
import { caseLink, caseList, GroupActions, type Selection } from "./investigations/actions";
import { IncidentDetail } from "./incident-detail";
import type { AnalystAccount, Incident } from "./incident-types";

type Source = {
  id: string;
  type: string;
  status: string;
  enabled: boolean;
  observations_seen: number;
  last_success_at: string | null;
};

type WorkerRuntime = {
  configured: boolean;
  fresh: boolean;
  status: string;
  cycle_count?: number;
  last_cycle_completed_at?: string | null;
};

type Campaign = { kind?: "visual" | "infrastructure"; reports?: Record<string, string[]>; downloads?: number; basis?: string; key: string; project_id: string; project: string; label: string; total: number; domains: number; open: number };
type Categories = { priorities?: Record<string, number>; hosting: Record<string, number>; pages: Record<string, number> };
type Totals = { all: number; total: number; new: number; investigating: number; critical: number; unassigned: number; brands: number };
const views = ["All", "New", "Investigating", "Unassigned", "Critical", "Closed"];

function severityClass(severity: Incident["severity"]) {
  return `severity severity-${severity.toLowerCase()}`;
}

export function QueueWorkspace({ focused = false }: { focused?: boolean }) {
  const projectId = useSearchParams().get("project") ?? "";
  return <Queue focused={focused} key={projectId} projectId={projectId} />;
}

function Queue({ projectId, focused }: { projectId: string; focused: boolean }) {
  const [desktop, setDesktop] = useState(false);
  const [projects, setProjects] = useState<Project[]>([]);
  const [totals, setTotals] = useState<Totals | null>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [recent, setRecent] = useState<string[]>([]);
  const [ready, setReady] = useState(false);
  const recentRank = (id: string) => recent.includes(id) ? recent.indexOf(id) : recent.length;
  const selectedProject = projects.find((item) => item.id === projectId);
  const brands = projects.filter((item) => (!projectId || item.id === projectId) && ["active", "paused"].includes(item.status));
  const storageKey = "maegis.queue." + (projectId || "all");
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [dataMode, setDataMode] = useState<"loading" | "demo" | "live" | "unavailable">("loading");
  const [sources, setSources] = useState<Source[] | null>(null);
  const [refreshed, setRefreshed] = useState<string | null>(null);
  const [reload, setReload] = useState(0);
  const [worker, setWorker] = useState<WorkerRuntime | null>(null);
  const [filter, setFilter] = useState("All");
  const [query, setQuery] = useState("");
  const [checked, setChecked] = useState<Selection[]>([]);
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [campaignKey, setCampaignKey] = useState("");
  const [eligible, setEligible] = useState<Selection[]>([]);
  const [loadedScope, setLoadedScope] = useState("");
  const [categories, setCategories] = useState<Categories | null>(null);
  const [hosting, setHosting] = useState("");
  const [pageType, setPageType] = useState("");
  const [priority, setPriority] = useState("");
  const scope = JSON.stringify([campaignKey, filter, query, hosting, pageType, priority]);
  function changeCategories(site: string, type: string) {
    setChecked([]);
    setPage(1);
    setHosting(site);
    setPageType(type);
  }
  const current = loadedScope === scope;
  const campaign = campaigns.find(item => item.key === campaignKey);
  function openCampaign(key: string) {
    setChecked([]);
    setPage(1);
    setFilter("All");
    setQuery("");
    setCampaignKey(key);
    setSelected(null);
  }
  const [selected, setSelected] = useState<Incident | null>(null);
  const [showSubmission, setShowSubmission] = useState(false);
  const [me, setMe] = useState<AnalystAccount | null>(null);
  const [submissionBrandId, setSubmissionBrandId] = useState("");
  const [submissionValue, setSubmissionValue] = useState("");
  const [submissionFeedback, setSubmissionFeedback] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const queueStats = useMemo(() => {
    if (totals) return { ...totals, newCount: totals.new };
    const open = incidents.filter((incident) => !["Closed", "False Positive"].includes(incident.status));
    return {
      newCount: open.filter((incident) => incident.status === "New").length,
      investigating: open.filter((incident) => incident.status === "Investigating").length,
      critical: open.filter((incident) => incident.severity === "Critical").length,
      unassigned: open.filter((incident) => !incident.assignedTo).length,
      brands: new Set(incidents.map((incident) => incident.brand)).size,
    };
  }, [incidents, totals]);

  useEffect(() => {
    void Promise.resolve().then(() => {
      try {
        const previous = JSON.parse(sessionStorage.getItem(storageKey) || "{}");
        if (views.includes(previous.view)) setFilter(previous.view);
        if (typeof previous.query === "string") setQuery(previous.query);
        const ids = JSON.parse(localStorage.getItem("maegis.recent") || "[]");
        const next = projectId ? [projectId, ...ids.filter((id: string) => id !== projectId)].slice(0, 6) : ids;
        setRecent(next);
        localStorage.setItem("maegis.recent", JSON.stringify(next));
      } catch { /* Storage is optional in private windows. */ }
      setReady(true);
    });
  }, [storageKey, projectId]);

  const visible = useMemo(() => {
    if (dataMode !== "demo") return incidents;
    return incidents.filter((incident) => {
      const matchesFilter = filter === "All"
        || (filter === "Unassigned" ? !incident.assignedTo && !["Closed", "False Positive"].includes(incident.status) : incident.status === filter || incident.severity === filter);
      const haystack = `${incident.domain} ${incident.brand} ${incident.source}`.toLowerCase();
      return matchesFilter && haystack.includes(query.toLowerCase());
    });
  }, [dataMode, filter, query, incidents]);

  useEffect(() => {
    if (!ready) return;
    try {
      sessionStorage.setItem(storageKey, JSON.stringify({ view: filter, query }));
    } catch { /* Browsers may disable storage. */ }
    const params = new URLSearchParams({ view: filter, query, page: String(page) });
    if (projectId) params.set("project_id", projectId);
    if (focused) {
      params.set("include_campaigns", "true");
      params.set("categories", "true");
      if (hosting) params.set("hosting", hosting);
      if (priority) params.set("priority", priority);
      if (pageType) params.set("page_type", pageType);
    }
    if (campaignKey) params.set("campaign", campaignKey);
    const controller = new AbortController();
    const { signal } = controller;

    async function load(path: string) {
      const response = await fetch(path, { signal, cache: "no-store" });
      if (!response.ok) throw new Error("Operational API unavailable");
      return response.json();
    }

    async function refresh() {
      const [queue, runtime, telemetry, account, portfolio] = await Promise.all([
        load("/api/incidents?" + params).catch(() => null),
        load("/api/runtime").catch(() => null),
        load("/api/connectors").catch(() => null),
        load("/api/accounts").catch(() => null),
        load("/api/projects").catch(() => null),
      ]);
      if (signal.aborted) return;
      if (!queue || !Array.isArray(queue.incidents) || !["demo", "live"].includes(queue.mode)) {
        setDataMode("unavailable");
        setWorker(null);
        setSources(null);
        setShowSubmission(false);
        return;
      }
      const rows: Incident[] = queue.incidents;
      const catalog: Campaign[] = queue.campaigns ?? [];
      const group = catalog.find(item => item.key === campaignKey);
      setCampaigns(catalog);
      setCategories(queue.categories ?? null);
      setEligible(group ? (queue.eligible ?? []).map((row: Selection) => ({ ...row, projectId: group.project_id })) : []);
      setLoadedScope(scope);
      if (campaignKey && !group) setChecked([]);
      setTotals(queue.totals ?? null);
      setPageSize(queue.size ?? 50);
      if (queue.totals && page > 1 && !rows.length) setPage(1);
      setDataMode(queue.mode);
      setIncidents(rows);
      setSelected((current) => rows.find((row) => row.id === current?.id) ?? rows[0] ?? null);
      setWorker(runtime?.mode === "live" ? runtime.worker : null);
      setSources(telemetry?.mode === "live" ? telemetry.connectors : null);
      setMe(account?.me ?? null);
      const available: Project[] = portfolio?.projects ?? [];
      setDesktop(!!portfolio?.desktop && !portfolio?.monitor);
      setProjects(available);
      const choices = available.filter((item) => (!projectId || item.id === projectId) && ["active", "paused"].includes(item.status));
      setSubmissionBrandId((current) => choices.some((item) => item.brand_id === current) ? current : choices[0]?.brand_id ?? "");
      setRefreshed(new Date().toLocaleTimeString());
    }

    const debounce = setTimeout(refresh, query ? 220 : 0);
    const timer = setInterval(refresh, 60000);
    return () => { controller.abort(); clearInterval(timer); clearTimeout(debounce); };
  }, [ready, storageKey, projectId, reload, query, page, filter, focused, campaignKey, scope, hosting, pageType, priority]);

  const workerReady = worker?.fresh && ["healthy", "running"].includes(worker.status);
  const degraded = sources?.filter((item) => item.enabled && item.status === "degraded").length;
  const sourceNotice = !sources ? "Source telemetry unavailable" : !sources.length ? "No sources configured"
    : degraded ? degraded + " degraded" : sources.filter((item) => item.enabled).length + " enabled";
  const workerLabel = desktop ? "Local review" : !worker ? "Worker unavailable" : !worker.fresh ? "Worker stale or missing"
    : worker.status === "running" ? "Discovery running" : worker.status === "healthy" ? "Worker healthy"
    : "Worker " + worker.status;
  const banner = dataMode === "demo" ? "Read-only demonstration"
    : dataMode === "loading" ? "Connecting to MAegis"
    : dataMode === "unavailable" ? "Queue unavailable" : workerLabel;
  const healthNote = dataMode === "demo" ? "Historical reference cases"
    : dataMode === "unavailable" ? "Displayed data may be stale. Retrying every minute."
    : desktop ? "Desktop · Automatic collection is off" : dataMode === "live" ? sourceNotice + " · Last completed cycle " + (worker?.last_cycle_completed_at
        ? new Date(worker.last_cycle_completed_at).toLocaleString() : "unavailable") : "Checking services";

  function reviewFinding(incident: Incident) {
    if (!focused && incident.status === "Investigating") {
      window.open("/incidents/" + encodeURIComponent(incident.id), "_blank", "noopener,noreferrer");
      return;
    }
    setSelected(incident);
    if (window.matchMedia("(max-width: 850px)").matches) {
      requestAnimationFrame(() => document.querySelector(".evidence-panel")?.scrollIntoView({ block: "start" }));
    }
  }

  async function submitDomain() {
    if (!submissionBrandId || submissionValue.trim().length < 3) return;
    setSubmitting(true); setSubmissionFeedback(null);
    try {
      const response = await fetch("/api/submissions", { method: "POST", headers: { "Content-Type": "application/json", "X-MAegis-Request": "console" }, body: JSON.stringify({ brandId: submissionBrandId, value: submissionValue }) });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error ?? "Analysis could not be queued");
      setFilter("All");
      setQuery("");
      setPage(1);
      setReload((count) => count + 1);
      setSelected(body.incident); setSubmissionValue(""); setShowSubmission(false);
    } catch (error) { setSubmissionFeedback(error instanceof Error ? error.message : "Analysis could not be queued"); }
    finally { setSubmitting(false); }
  }

  return (
    <main className="app-shell">
      <Sidebar current={focused ? "incidents" : "overview"} queue={queueLink(projectId)} me={me} count={totals?.all ?? (dataMode === "demo" ? incidents.length : undefined)} investigations={caseList(projectId)}
        status={{ ready: !!workerReady, title: banner, detail: desktop ? "Desktop" : (worker?.cycle_count ?? 0) + " completed cycles" }} />

      <section className="workspace" id="overview">
        <header className="topbar">
          <div><p className="eyebrow">Threat operations / {focused ? "Review queue" : "Overview"}</p><h1>{focused ? "Incidents" : selectedProject?.name ?? "Brand risk command"}</h1></div>
          <div className="top-actions">
            <label className="search"><span>⌕</span><input value={query} maxLength={200} onChange={(event) => { setPage(1); if (focused) setChecked([]); setQuery(event.target.value); }} placeholder="Search domains, brands, projects…" aria-label="Search incidents" /></label>
            <button className="primary-button" disabled={dataMode !== "live" || !brands.length} onClick={() => setShowSubmission(true)}>+ Analyze domain</button>
          </div>
        </header>

        {dataMode !== "demo" && <div className="project-bar">
          <ProjectSwitcher projects={projects} current={projectId} />
          {selectedProject && <span>{selectedProject.status} · {selectedProject.official_domains.length} official domains · Check {selectedProject.check_state.replaceAll("_", " ")}</span>}
          {!projectId && <span>{projects.length} projects</span>}
          {selectedProject && <a href={"/domains?project=" + encodeURIComponent(projectId)}>Observed domains</a>}
          <a href={caseList(projectId)}>Investigations →</a><a href="/projects">Manage projects →</a>
        </div>}
        <div className="operational-banner" role="status">
          <span className={workerReady ? "pulse-dot" : "pulse-dot inactive"} />
          <strong>{banner}</strong><span>{healthNote}</span><span className="banner-rule" />
          <span>Last queue refresh {refreshed ?? "pending"}</span>
          <button className="text-button" onClick={() => setReload((count) => count + 1)}>Refresh</button>
        </div>

        {focused && dataMode === "live" && (campaigns.length > 0 || campaignKey) && (
          <section className="incident-campaigns" aria-label="Possible campaigns">
            <div className="campaign-intro">
              <p className="eyebrow">Related incidents</p>
              <h2>{campaign ? campaign.label : campaignKey ? "Campaign unavailable" : `${campaigns.length} possible campaigns`}</h2>
              <p>{campaign ? `${campaign.project} · ${campaign.domains} domains · ${campaign.open} open of ${campaign.total} incidents`
                : "Group by shared infrastructure, matching screenshots or names within a project. Each # represents a digit. Verify ownership separately."}</p>
              {campaign?.basis && <p>{campaign.basis}</p>}
            </div>
            <label>Campaign
              <select value={campaignKey} onChange={event => openCampaign(event.target.value)}>
                <option value="">All incidents</option>
                {campaignKey && !campaign && <option value={campaignKey}>No longer available</option>}
                {([["Infrastructure", "infrastructure"], ["Matching screenshots", "visual"], ["Naming patterns", undefined]] as const).map(([label, kind]) => {
                  const choices = campaigns.filter(group => group.kind === kind);
                  return choices.length > 0 && <optgroup key={label} label={label}>
                    {choices.map(group => <option key={group.key} value={group.key}>
                      {group.project} · {group.label} · {group.open} open / {group.total}{group.downloads ? " · " + group.downloads + " download prompts" : ""}
                    </option>)}
                  </optgroup>;
                })}
              </select>
            </label>
            {campaignKey && <button className="text-button" onClick={() => openCampaign("")}>Clear campaign ×</button>}
            {campaign && current && <div className="campaign-pick">
              <button className="secondary-button" disabled={!eligible.length} onClick={() => setChecked(eligible)}>
                {eligible.length === 100 ? "Select first 100 eligible" : `Select ${eligible.length} eligible`}
              </button>
              <span>Select up to 100 open incidents across filtered pages. Incidents already in an investigation are excluded.</span>
            </div>}
          </section>
        )}

        {!focused && <section className="metrics-grid" aria-label="Key risk metrics">
          <article className="metric-card"><div><span>New findings</span><b className="trend alert">Needs triage</b></div><strong>{queueStats.newCount}</strong><p>Unconfirmed detections waiting for first review</p></article>
          <article className="metric-card"><div><span>Investigating</span><b className="trend">Active cases</b></div><strong>{queueStats.investigating}</strong><p>Cases currently owned by an analyst</p><div className="risk-ring"><span>{queueStats.investigating}</span></div></article>
          <article className="metric-card"><div><span>Critical open risk</span><b className="trend alert">Priority</b></div><strong>{queueStats.critical}</strong><p>Open findings requiring accelerated review</p><div className="source-stack"><i /><i /><i /><i /></div></article>
          <article className="metric-card"><div><span>Unassigned</span><b className={queueStats.unassigned ? "trend alert" : "trend good"}>{queueStats.brands} {queueStats.brands === 1 ? "brand" : "brands"}</b></div><strong>{queueStats.unassigned}</strong><p>Open cases without a current owner</p></article>
        </section>}

        <section className="content-grid">
          <article className="panel incidents-panel" id="incidents">
            <div className="panel-heading"><div><p className="eyebrow">Prioritized analyst workflow</p><h2>{dataMode === "demo" ? "Reference cases" : "Incident review queue"}</h2></div><span className="queue-count">{visible.length} of {totals?.total ?? visible.length} · {focused && categories?.priorities ? "priority then risk" : "risk ordered"}</span></div>
            <div className="filters" role="group" aria-label="Filter incidents">{views.map((item) => <button key={item} className={filter === item ? "selected" : ""} onClick={() => { setPage(1); if (focused) setChecked([]); setFilter(item); }}>{item}{item === "All" && <span>{totals?.all ?? incidents.length}</span>}{item === "Unassigned" && <span>{queueStats.unassigned}</span>}</button>)}</div>
            {focused && categories && <div className="finding-facets" role="group" aria-label="Finding categories">
              {categories.priorities && <label>Review priority
                <select value={priority} onChange={event => { setPriority(event.target.value); setChecked([]); setPage(1); }}>
                  <option value="">All priorities</option>
                  {Object.entries(categories.priorities).map(([name, count]) => <option key={name} value={name}>{name} ({count})</option>)}
                </select>
              </label>}
              <label>Hosting
                <select value={hosting} onChange={event => changeCategories(event.target.value, pageType)}>
                  <option value="">All platforms ({Object.values(categories.hosting).reduce((a,b) => a+b, 0)})</option>
                  {Object.entries(categories.hosting).filter(([name, count]) => count || name === hosting || name === "Cloudflare Pages")
                    .map(([name, count]) => <option key={name} value={name}>{name} ({count})</option>)}
                </select>
              </label>
              <label>Page type
                <select value={pageType} onChange={event => changeCategories(hosting, event.target.value)}>
                  <option value="">All page types ({Object.values(categories.pages).reduce((a,b) => a+b, 0)})</option>
                  <option value="Hide parked">Hide parked</option>
                  {Object.entries(categories.pages).map(([name, count]) => <option key={name} value={name}>{name} ({count})</option>)}
                </select>
              </label>
              {(hosting || pageType || priority) && <button className="text-button" onClick={() => { setPriority(""); changeCategories("", ""); }}>Reset categories ×</button>}
            </div>}
            {checked.length > 0 && current && dataMode === "live" && <GroupActions key={campaign?.key ?? checked[0].id} campaign={campaign} rows={checked} clear={() => setChecked([])} />}
            <div className="table-wrap">
              <table>
                <thead><tr><th>Finding</th><th>Risk</th><th>Status</th><th>Owner</th><th>First seen</th></tr></thead>
                <tbody>{visible.map((incident) => <tr key={incident.id} onClick={() => reviewFinding(incident)} className={selected?.id === incident.id ? "active-row" : ""} tabIndex={0} onKeyDown={(event) => { if (event.key === "Enter") window.open(`/incidents/${encodeURIComponent(incident.id)}`, "_blank", "noopener,noreferrer"); }}>
                  <td>{dataMode === "live" && <input type="checkbox" className="pick-finding" aria-label={"Select " + incident.domain}
                    checked={checked.some((row) => row.id === incident.id)}
                    disabled={!current || !brands.some((item) => item.id === incident.projectId)
                      || (!!checked.length && checked[0].projectId !== incident.projectId)
                      || (checked.length >= 100 && !checked.some(row => row.id === incident.id))
                      || (!!campaignKey && (!campaign || incident.campaignKey !== campaignKey || !!incident.investigationId
                        || ["Closed", "False Positive"].includes(incident.status)))}
                    onClick={(event) => event.stopPropagation()} onKeyDown={(event) => event.stopPropagation()}
                    onChange={(event) => setChecked(event.target.checked ? [...checked, incident] : checked.filter((row) => row.id !== incident.id))} />}
                    <a className="incident-link" href={`/incidents/${encodeURIComponent(incident.id)}`} target="_blank" rel="noreferrer" onClick={(event) => event.stopPropagation()}>{incident.domain} <span>↗</span></a><span>{incident.brand} · {incident.source}</span>
                    {focused && incident.category && <div className="finding-labels">
                      {incident.category.priority && incident.category.priority !== "Standard" &&
                        <span className="triage-badge" data-level={incident.category.priority} title={incident.category.priority_reason}>{incident.category.priority}</span>}
                      {incident.category.app_download && <span className="triage-badge" data-level="change">Suspected app download</span>}
                      {incident.category.shared_with && Object.keys(incident.category.shared_with).length > 0 &&
                        <span className="triage-badge">Shared screenshot · {Object.keys(incident.category.shared_with).length + 1} hosts</span>}
                      {incident.category.previous_type && <span className="triage-badge" data-level="change"
                        title={incident.category.previous_date + " → " + incident.category.page_date}>Was {incident.category.previous_type}</span>}
                      {incident.category.hosting !== "Other domains" && <button type="button"
                        onKeyDown={event => event.stopPropagation()} onClick={event => {
                          event.stopPropagation(); changeCategories(incident.category!.hosting, pageType);
                        }}>{incident.category.hosting}</button>}
                      {incident.category.page_type !== "Unknown" && <button type="button"
                        title={[incident.category.page_source, incident.category.page_date].filter(Boolean).join(" · ")}
                        onKeyDown={event => event.stopPropagation()} onClick={event => {
                          event.stopPropagation(); changeCategories(hosting, incident.category!.page_type);
                        }}>{incident.category.page_type}</button>}
                    </div>}
                    {focused && !campaignKey && incident.infrastructureKeys?.map(key =>
                      <button key={key} className="incident-series" type="button"
                        onKeyDown={event => event.stopPropagation()}
                        onClick={event => {
                          event.stopPropagation();
                          openCampaign(key);
                          document.querySelector(".incident-campaigns")?.scrollIntoView({ block: "start" });
                        }}>{campaigns.find(group => group.key === key)?.label} · Review group →</button>)}
                    {campaign?.reports?.[incident.domain]?.map((scan, index) =>
                      <a key={scan} className="incident-series" href={`https://urlscan.io/result/${scan}/`}
                        target="_blank" rel="noreferrer" onClick={event => event.stopPropagation()}
                        onKeyDown={event => event.stopPropagation()}>urlscan evidence {index + 1} ↗</a>)}
                    {focused && !campaignKey && incident.visualCampaignKey && <button className="incident-series" type="button"
                      onKeyDown={event => event.stopPropagation()}
                      onClick={event => {
                        event.stopPropagation();
                        openCampaign(incident.visualCampaignKey!);
                        document.querySelector(".incident-campaigns")?.scrollIntoView({ block: "start" });
                      }}>Review screenshot group →</button>}
                    {focused && !campaignKey && incident.campaignKey && <button className="incident-series" type="button"
                      onKeyDown={event => event.stopPropagation()}
                      onClick={event => {
                        event.stopPropagation();
                        openCampaign(incident.campaignKey!);
                        document.querySelector(".incident-campaigns")?.scrollIntoView({ block: "start" });
                      }}>
                      {campaigns.find(group => group.key === incident.campaignKey)?.label} · Review campaign →
                    </button>}
                    {incident.investigationId && <a className="finding-case" onClick={(e) => e.stopPropagation()} href={caseLink(incident.investigationId)}>View investigation →</a>}</td>
                  <td><div className="score"><b>{incident.score}</b><span className={severityClass(incident.severity)}>{incident.severity}</span></div></td>
                  <td><span className={`status status-${incident.status.toLowerCase().replaceAll(" ", "-")}`}>{incident.status}</span></td>
                  <td><span className={incident.assignedTo ? "owner owner-assigned" : "owner owner-unassigned"}>{incident.assignedTo ?? "Unassigned"}</span></td>
                  <td><strong>{incident.age}</strong><span>ago</span></td>
                </tr>)}</tbody>
              </table>
              {visible.length === 0 && <div className="empty-state">{dataMode === "unavailable" ? "Queue unavailable. Retry the connection." : dataMode === "loading" ? "Loading findings…" : <>
                {filter !== "All" || query || hosting || pageType || priority ? <>No incidents match this view. <button className="text-button" onClick={() => { setPage(1); setChecked([]); setFilter("All"); setQuery(""); setPriority(""); changeCategories("", ""); }}>Clear filters</button></> : "No incidents in this queue."}
                {projectId && <> · <Link className="text-button" href="/incidents">All projects</Link></>}
              </>}</div>}
            </div>
            {totals && totals.total > pageSize && <nav className="queue-pages" aria-label="Queue pages">
              <button disabled={page === 1} onClick={() => setPage(page - 1)}>← Previous</button>
              <span>Page {page} of {Math.ceil(totals.total / pageSize)}</span>
              <button disabled={page * pageSize >= totals.total} onClick={() => setPage(page + 1)}>Next →</button>
            </nav>}
          </article>

          {selected && (dataMode === "live" || dataMode === "demo") ? <IncidentDetail key={selected.id} incident={selected} mode={dataMode} pageTypes={categories ? Object.keys(categories.pages) : undefined} onClassified={() => { setChecked([]); setReload(n => n + 1); }} onClose={() => setSelected(null)} onUpdated={(updated) => { setReload((count) => count + 1); setSelected(updated); setIncidents((current) => current.map((item) => item.id === updated.id ? updated : item)); }} /> : <aside className="panel evidence-panel"><div className="empty-detail"><span>◇</span><h3>Select an incident</h3><p>Review its score, evidence, and investigation state.</p></div></aside>}
        </section>

        {!focused && <section className="bottom-grid">
          <article className="panel" id="sources">
            <div className="panel-heading"><div><p className="eyebrow">Ingestion</p><h2>Source health</h2></div>
              <Link href="/discovery" className="text-button">{sourceNotice} · Discovery</Link>
            </div>
            <div className="source-list">
              {!sources?.length && <p className="empty-state">{dataMode === "demo" ? "Read-only reference cases" : "Check the discovery settings for details."}</p>}
              {sources?.map((source) => <div key={source.id}>
                <span className="source-icon">{source.type[0].toUpperCase()}</span>
                <div><strong>{sourceLabel(source.type)}</strong>
                  <span>{source.observations_seen.toLocaleString()} observations</span></div>
                <div className="source-state"><strong>{source.status}</strong>
                  <span>Last success {source.last_success_at ? new Date(source.last_success_at).toLocaleString() : "never"}</span>
                </div>
              </div>)}
            </div>
          </article>
          <article className="panel coverage-panel" id="brands">
            <div className="panel-heading"><div><p className="eyebrow">Portfolio</p><h2>Pinned &amp; recent projects</h2></div>
              <a className="text-button" href="/projects">View all →</a></div>
            <div className="portfolio-links">
              {[...projects].sort((a, b) => Number(b.pinned) - Number(a.pinned) ||
                recentRank(a.id) - recentRank(b.id)).slice(0, 6).map((item) =>
                <a key={item.id} href={queueLink(item.id)}>
                  <span><strong>{item.pinned && "★ "}{item.name}</strong>
                    <small>{item.status} · {item.last_success_at ? "Last check " + new Date(item.last_success_at).toLocaleString() : "No successful check yet"}</small></span>
                  <span>{item.new_count} new · {item.open_investigations} investigations</span>
                </a>)}
              {!projects.length && <p className="empty-state">{dataMode === "live" ? "Open Projects to manage your portfolio." : "Portfolio unavailable"}</p>}
            </div>
          </article>
        </section>}
      </section>

      {showSubmission && <div className="modal-backdrop" role="presentation" onMouseDown={() => setShowSubmission(false)}><form className="modal" role="dialog" aria-modal="true" aria-labelledby="submission-title" onSubmit={(event) => { event.preventDefault(); submitDomain(); }} onMouseDown={(event) => event.stopPropagation()}><button type="button" className="modal-close" onClick={() => setShowSubmission(false)} aria-label="Close">×</button><p className="eyebrow">Manual submission</p><h2 id="submission-title">Analyze a domain or URL</h2><p>{dataMode === "live" ? "Submit an observation to the same evidence and scoring pipeline used by live connectors." : "Connect the operational API to submit live observations. Demonstration cases remain read-only."}</p><label>Domain or URL<input autoFocus value={submissionValue} onChange={(event) => setSubmissionValue(event.target.value)} placeholder="example-login.com" maxLength={2048} disabled={dataMode !== "live"} /></label><label>Protected brand<select value={submissionBrandId} onChange={(event) => setSubmissionBrandId(event.target.value)} disabled={dataMode !== "live" || brands.length === 0}><option value="">Choose a monitored brand…</option>{brands.map((brand) => <option key={brand.id} value={brand.brand_id}>{brand.name} · {brand.protected_name}</option>)}</select></label><button className="primary-button full" disabled={submitting || dataMode !== "live" || !submissionBrandId || submissionValue.trim().length < 3}>{submitting ? "Queueing…" : "Queue analysis"}</button>{submissionFeedback && <p className="modal-error" role="alert">{submissionFeedback}</p>}</form></div>}
    </main>
  );
}
