"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { localTime } from "../operations-feed";
import { caseList } from "../investigations/actions";
import { MarketSearch } from "./market-search";
import { ProjectEditor, type Editor } from "./editor";
import { marketLabel, matches, projectRequest, queueLink, type Portfolio, type Project } from "./shared";

const scanSteps = { saved: "Saved domains", reports: "Public reports", certificates: "Certificate history", daily: "Daily CT" };

function ScanProgress({ project, busy, retry }: { project: Project; busy: boolean; retry: () => void }) {
  const scan = project.initial_scan;
  if (!scan || project.status !== "active") return null;
  const keys = Object.keys(scanSteps) as Array<keyof typeof scanSteps>;
  const finished = keys.filter((key) => !["running", "queued"].includes(scan[key])).length;
  const partial = keys.filter((key) => scan[key] === "partial");
  return <section className="scan-progress" aria-label={"Initial discovery for " + project.name}>
    <div role="status"><strong>Initial discovery</strong>
      <progress value={finished} max={keys.length} aria-label="Initial discovery stages" />
      <span>{finished} of {keys.length} finished</span>
      <a href={"/domains?project=" + encodeURIComponent(project.id)}>{project.observed_count ?? 0} observed {project.observed_count === 1 ? "domain" : "domains"} →</a>
    </div>
    <ul>{keys.map((key) => <li key={key} className={scan[key]}>
      {scanSteps[key]} · {scan[key]}{key === "saved" && scan.checked != null && " (" + scan.checked.toLocaleString() + " checked)"}
    </li>)}</ul>
    {partial.length > 0 && <div className="scan-recovery">
      <span>{partial.map((key) => scanSteps[key]).join(", ")} · incomplete</span>
      <button className="secondary-button" disabled={busy || (partial.includes("reports") && project.check_state === "running")}
        onClick={retry}>Retry incomplete checks</button>
      <Link href="/discovery">Source health →</Link>
    </div>}
  </section>;
}

export function ProjectPortfolio() {
  const [data, setData] = useState<Portfolio | null>(null);
  const [search, setSearch] = useState("");
  const [state, setState] = useState("All");
  const [research, setResearch] = useState(false);
  const [editor, setEditor] = useState<Editor | null>(null);
  const [feedback, setFeedback] = useState("");
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);
  const [busy, setBusy] = useState(false);
  const [archive, setArchive] = useState("");

  const scanning = data?.projects.some((project) => project.initial_scan &&
    Object.values(project.initial_scan).some((value) => value === "queued" || value === "running"));
  useEffect(() => {
    const controller = new AbortController();
    async function refresh() {
      try {
        const next = await projectRequest<Portfolio>("/api/projects", "GET", undefined, controller.signal);
        if (!controller.signal.aborted) {
          setData(next);
          setError("");
        }
      } catch (reason) {
        if (!controller.signal.aborted) setError((reason as Error).message);
      }
    }
    void refresh();
    const timer = setInterval(refresh, scanning ? 4000 : 15000);
    return () => { controller.abort(); clearInterval(timer); };
  }, [reload, scanning]);

  function saved(message: string) {
    setFeedback(message);
    setSearch("");
    setState("All");
    setEditor(null);
    setReload((value) => value + 1);
  }

  async function change(project: Project, action: string) {
    setBusy(true);
    setArchive("");
    setFeedback("");
    try {
      await projectRequest("/api/projects/" + project.id, "PATCH", { action });
      if (action === "retry_discovery") setFeedback("Retry requested for " + project.name + ". Completed stages are unchanged.");
      setReload((value) => value + 1);
    } catch (reason) {
      setFeedback((reason as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const localOnly = data?.desktop && !data.monitor;
  const projects = data?.projects ?? [];
  const allPaused = projects.length > 0 && projects.every((project) => project.status === "paused");
  const markets = ["GLOBAL", ...(data?.markets ?? []).filter((code) => code !== "GLOBAL").sort((a,b) => marketLabel(a).localeCompare(marketLabel(b)))];
  const visible = projects.filter((item) => (state === "All" || state.toLowerCase() === item.status) && matches(item, search));

  return <section className="portfolio" aria-label="Project portfolio">
    {data?.monitor && allPaused && <div className="ops-feedback" role="status"><b>All projects are paused.</b> Saved findings are available. To start discovery, choose <b>Edit or activate</b> on a project, then <b>Start monitoring</b>.</div>}
    {data?.monitor && !allPaused && <div className="ops-feedback">Docker · New projects start discovery automatically. Follow-up report checks run every 15 minutes by default. Check Discovery for individual source schedules and snapshot dates. Review <b>Observed domains</b> for weaker matches. A match alone does not establish abuse. <a href="/discovery">Source health →</a></div>}
    {localOnly && <div className="ops-feedback">Desktop · Local review only. Save a project, then choose <b>Check domains</b> to import reported names. No automatic collection. <a href="/published-cases?scope=ro">Romanian disputes →</a></div>}
    {research && data && <MarketSearch markets={markets} offline={!!localOnly}
      start={(name, market) => setEditor({ research: { name, market } })} />}
    <div className="project-tools">
      <input type="search" className="project-search" placeholder="Search projects, markets or domains" aria-label="Find a project" value={search} onChange={(event) => setSearch(event.target.value)} />
      <select aria-label="Filter project status" value={state} onChange={(event) => setState(event.target.value)}>
        {["All", "Active", "Paused", "Draft", "Archived"].map((item) => <option key={item} value={item}>{item === "All" ? "All statuses" : item}</option>)}
      </select>
      <button className="secondary-button" disabled={!data || !!error} aria-expanded={research}
        onClick={() => setResearch(!research)}>Market search</button>
      <button className="primary-button" disabled={!data || !!error} onClick={() => setEditor({})}>+ New project</button>
    </div>
    {error && <p className="scope-error" role="alert">{error} <button className="text-button" onClick={() => setReload((v) => v + 1)}>Retry</button></p>}
    {feedback && <p className="ops-feedback" role="status">{feedback}</p>}
    {!data && !error && <p className="ops-loading">Loading projects…</p>}
    {data && <>
      <div className="project-summary">
        <strong>{projects.filter((item) => item.status === "active").length} active</strong>
        <span>{new Set(projects.flatMap((item) => item.official_domains)).size} distinct official domains</span>
        <span>{data.templates.length} saved {data.templates.length === 1 ? "template" : "templates"}</span>
        <Link href="/">All findings →</Link>
      </div>
      {!visible.length && <div className="portfolio-empty">
        <h2>{projects.length ? "No matching projects" : "Create your first monitoring project"}</h2>
        <p>{projects.length ? "Try another name, domain or status." : "Paste all official domains at once. You can save a draft before monitoring begins."}</p>
      </div>}
      {visible.map((project) => <article className="project-row" key={project.id}>
        <div className="project-info">
          <div className="project-title">
            <button type="button" aria-label={(project.pinned ? "Unpin " : "Pin ") + project.name} aria-pressed={project.pinned} disabled={busy} onClick={() => change(project, project.pinned ? "unpin" : "pin")}>{project.pinned ? "★" : "☆"}</button>
            <a href={queueLink(project.id)}>{project.name}</a>
            <span className={"project-badge " + project.status}>{localOnly && project.status === "paused" ? "Local" : project.status}</span>
          </div>
          <p><span className="market-label">{marketLabel(project.market)}</span> Protecting <b>{project.protected_name}</b> · {project.official_domains.length} {project.official_domains.length === 1 ? "domain" : "domains"}</p>
          <div className="scope-domains">{project.official_domains.slice(0, 3).map((domain) => <span key={domain}>{domain}</span>)}
            {project.official_domains.length > 3 && <span>+{project.official_domains.length - 3} more</span>}</div>
        </div>
        <div className="project-count"><strong>{project.open_count} open</strong><small>{project.new_count} new {project.new_count === 1 ? "finding" : "findings"}</small></div>
        <div className="project-check"><strong>{localOnly ? "Local review" : project.status === "active" ? "Check " + project.check_state.replaceAll("_", " ") : "Monitoring off"}</strong>
          <small>{localOnly ? "No external lookups" : project.last_success_at ? "Last success " + localTime(project.last_success_at) : "No successful check yet"}</small>
          {project.next_check_at && <small>Next due {localTime(project.next_check_at)}</small>}
          {project.initial_scan?.reports !== "partial" && ["degraded", "no_sources"].includes(project.check_state) && <button className="text-button" disabled={busy} onClick={() => change(project, "retry")}>Retry check</button>}
        </div>
        {localOnly && project.status === "paused"
          ? <a className="primary-button project-open" href={"/domains?project=" + encodeURIComponent(project.id)}>Check domains</a>
          : <a className="secondary-button project-open" href={queueLink(project.id)}>Open queue →</a>}
        {data.monitor && <ScanProgress project={project} busy={busy} retry={() => change(project, "retry_discovery")} />}
        <div className="project-actions">
          {localOnly && project.status === "paused"
            ? <a href={queueLink(project.id)}>Open queue</a>
            : <a href={"/domains?project=" + encodeURIComponent(project.id)}>Observed domains{data.monitor ? " · " + (project.observed_count ?? 0) : ""}</a>}
          {data.monitor && <a href={"/domains?project=" + encodeURIComponent(project.id) + "&focus=unbranded"}>No brand in hostname</a>}
          <a href={"/api/exports/project/" + project.id} download>Export CSV</a>
          <a href={caseList(project.id)}>Investigations · {project.open_investigations} open</a>
          {project.status === "archived" ? <button disabled={busy} onClick={() => change(project, "restore")}>Restore without monitoring</button> : <>
            <button onClick={() => setEditor({ edit: project })}>{localOnly || project.status === "active" ? "Edit scope" : "Edit or activate"}</button>
            {project.status === "active" && <button disabled={busy} onClick={() => change(project, "pause")}>Pause</button>}
          </>}
          <button onClick={() => setEditor({ copy: project })}>Duplicate settings</button>
          <button onClick={() => setEditor({ templateFor: project })}>Save as template</button>
          {project.status !== "archived" && (archive !== project.id
            ? <button onClick={() => setArchive(project.id)}>Archive</button>
            : <><button disabled={busy} onClick={() => change(project, "archive")}>Confirm archive</button><button onClick={() => setArchive("")}>Cancel</button></>)}
        </div>
      </article>)}
      {editor && <ProjectEditor markets={markets} editor={editor} desktop={data.desktop} monitor={data.monitor} templates={data.templates} close={() => setEditor(null)} saved={saved} />}
    </>}
  </section>;
}
