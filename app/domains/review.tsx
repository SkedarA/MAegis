"use client";

import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import { sourceLabel } from "../source-label";
import { marketLabel, projectRequest, queueLink } from "../projects/shared";

const labels = {
  alert: "Meets alert rules", possible: "Possible match", other: "Other",
  official: "Official", invalid: "Check format",
};
type Row = {
  campaign_pattern?: string;
  no_brand?: boolean; no_keywords?: boolean;
  tags: string[]; notes: string[];
  domain: string; display: string; match: keyof typeof labels; score: number | null;
  finding: { id: string; status: string } | null; reasons: string[]; sources: string[];
  last_seen: string; count: number; partial: boolean; score_source?: string; scored_observation_at?: string;
};
type Batch = {
  visual_monitor?: boolean; visual_reference?: string | null;
  market: string; desktop: boolean; project: string; status: string; brand_id: string; version: string; threshold: number;
  through: string; next: string | null; items: Row[];
};
const views = ["All observed", "No brand in hostname", "No project keywords", "Needs review", "Meets rules without incident", "Score met, no alert", "Zero-score leads", "No finding", "With finding"] as const;
const pageSize = 25;
const formatTime = (time: string) => new Date(time).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });

function needsReview(row: Row) {
  return !row.finding && (row.match === "alert" || row.match === "possible" || row.match === "invalid" || row.partial);
}
function relevance(row: Row) {
  const tags = row.tags ?? [];
  if (tags.includes("Threat list")) return 5;
  if (tags.includes("Known affiliate")) return -1;
  return Number(tags.includes("Market match")) + Number(tags.includes("Multiple sources"))
    + Number(tags.includes("Local wording")) + 2 * Number(tags.includes("Promotion with action"));
}
function priority(row: Row) {
  if (needsReview(row)) return row.match === "alert" ? 0 : 1;
  return row.finding ? 2 : 3;
}

export function DomainReview() {
  const project = useSearchParams().get("project");
  const [message, setMessage] = useState("");
  const [revision, setRevision] = useState(0);
  if (!project) return <a href="/projects">Choose a project to review its observations →</a>;
  return <>{message && <p className="ops-feedback" role="status">{message}</p>}
    <ReviewList key={project + revision} id={project} refresh={(note = "") => { setMessage(note); setRevision(revision + 1); }} /></>;
}

function ReviewList({ id, refresh }: { id: string; refresh: (message?: string) => void }) {
  const [result, setResult] = useState<Batch | null>(null);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState("");
  const [batch, setBatch] = useState("");
  const [busy, setBusy] = useState("");
  const focus = useSearchParams().get("focus");
  const [view, setView] = useState<typeof views[number]>(focus === "unbranded" ? "No brand in hostname" : "All observed");
  const [campaign, setCampaign] = useState("");
  const [tag, setTag] = useState("");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    async function read() {
      const params = new URLSearchParams();
      const items: Row[] = [];
      while (!controller.signal.aborted) {
        const batch = await projectRequest<Batch>("/api/projects/" + encodeURIComponent(id) + "/observations?" + params,
          "GET", undefined, controller.signal);
        if (controller.signal.aborted) return;
        items.push(...batch.items);
        setProgress(items.length);
        if (!batch.next) {
          items.sort((a, b) => priority(a) - priority(b) || relevance(b) - relevance(a) || (b.score ?? -1) - (a.score ?? -1) || b.last_seen.localeCompare(a.last_seen));
          setResult({ ...batch, items });
          return;
        }
        params.set("after", batch.next);
        params.set("through", batch.through);
      }
    }
    read().catch((e) => { if (!controller.signal.aborted) setError(e.message); });
    return () => controller.abort();
  }, [id]);

  const counts = useMemo(() => {
    const totals = new Map<string, number>();
    for (const row of result?.items ?? []) {
      for (const key of row.tags ?? []) totals.set(key, (totals.get(key) ?? 0) + 1);
    }
    return [...totals.entries()].sort(([a],[b]) => a.localeCompare(b));
  }, [result]);

  // Aggregate only after all pages arrive, so a series spanning two batches stays together.
  const campaigns = useMemo(() => {
    const buckets = new Map<string, Row[]>();
    for (const row of result?.items ?? []) {
      const key = row.campaign_pattern;
      if (!key) continue;
      if (!buckets.has(key)) buckets.set(key, []);
      buckets.get(key)!.push(row);
    }
    return new Map([...buckets].filter(([, rows]) => rows.length > 1)
      .sort(([a, first], [b, second]) => second.length - first.length || a.localeCompare(b)));
  }, [result]);
  const members = campaigns.get(campaign);
  function openCampaign(key: string) {
    setCampaign(key);
    setPage(0);
    setTag("");
    setQuery("");
    setView("All observed");
  }

  const groups = useMemo(() => {
    const term = query.toLowerCase().trim();
    const rows = (members ?? result?.items ?? []).filter((row) =>
      (!tag || row.tags?.includes(tag)) && [row.domain, row.display, ...row.sources, ...row.sources.map(sourceLabel), ...(row.tags ?? [])].some((value) => value.toLowerCase().includes(term)));
    return {
      "Score met, no alert": rows.filter((row) => !row.finding && row.match === "possible" &&
        row.score !== null && result && row.score >= result.threshold),
      "Zero-score leads": rows.filter((row) => !row.finding && row.match === "possible" && row.score === 0),
      "Meets rules without incident": rows.filter((row) => !row.finding && row.match === "alert"),
      "All observed": rows, "Needs review": rows.filter(needsReview),
      "No brand in hostname": rows.filter((row) => row.no_brand),
      "No project keywords": rows.filter((row) => row.no_keywords),
      "No finding": rows.filter((row) => !row.finding), "With finding": rows.filter((row) => row.finding),
    };
  }, [result, query, tag, members]);
  const filtered = groups[view];

  async function saveReference(file: File | null) {
    setBusy("reference");
    setError("");
    try {
      if (file && file.size > 5 * 1024 * 1024) throw new Error("Choose a screenshot up to 5 MiB.");
      const image = file ? await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result).split(",")[1]);
        reader.onerror = () => reject(new Error("Could not read the screenshot."));
        reader.readAsDataURL(file);
      }) : null;
      await projectRequest("/api/projects/" + encodeURIComponent(id) + "/visual-reference", "POST", { image });
      refresh(file ? "Reference saved. Monitoring status is unchanged." : "Automatic reference selection restored.");
    } catch (reason) {
      setError((reason as Error).message);
      setBusy("");
    }
  }

  async function importNames() {
    setBusy("import");
    setError("");
    try {
      const domains = batch.split(/\r?\n/).map((part) => part.trim()).filter(Boolean);
      const saved = await projectRequest<{ added: number; duplicates: number }>(
        "/api/projects/" + encodeURIComponent(id) + "/observations", "POST", { domains });
      refresh(saved.added + " added · " + saved.duplicates + " duplicates skipped");
    } catch (reason) {
      setError((reason as Error).message);
      setBusy("");
    }
  }

  async function queue(domain: string) {
    if (!result) return;
    setBusy(domain);
    setError("");
    try {
      const response = await projectRequest<{ incident: { id: string } }>("/api/submissions", "POST",
        { brandId: result.brand_id, value: domain });
      location.assign("/incidents/" + encodeURIComponent(response.incident.id));
    } catch (reason) {
      setError((reason as Error).message);
      setBusy("");
    }
  }

  return <section className="observed">
    <div className="observed-tools">
      <div><h2>{result?.project ?? "Project observations"}</h2>
        {result && <p>{marketLabel(result.market)} · {progress} unique domains · {result.version} · Alert threshold {result.threshold} · {formatTime(result.through)}</p>}</div>
      <a href={queueLink(id)}>Project queue →</a>
      <button className="secondary-button" disabled={!!busy} onClick={() => refresh()}>Recheck</button>
    </div>
    {error && <p className="ops-error" role="alert">{!result && "Recheck incomplete. "}{error}</p>}
    {!result && !error && <p role="status">Rechecking saved domains… {progress} checked</p>}
    {result && <>
      {["active", "paused"].includes(result.status) && <details className="domain-import" open={result.desktop && progress === 0}>
        <summary>Check reported domains</summary>
        <label>Paste up to 500 domains or URLs, one per line. Only hostnames are saved. No sites are visited.
          <textarea rows={5} value={batch} disabled={!!busy} spellCheck={false} onChange={(e) => setBatch(e.target.value)} />
        </label>
        <button className="primary-button" disabled={!batch.trim() || !!busy} onClick={importNames}>
          {busy === "import" ? "Checking…" : "Check and save"}</button>
      </details>}
      {result.visual_monitor && ["active", "paused"].includes(result.status) && <details className="domain-import">
        <summary>Visual reference · {result.visual_reference || "Automatic selection"}</summary>
        <p>Use a trusted desktop screenshot of the official homepage without pop-ups or personal information. Only a reduced visual fingerprint and file hash are kept locally.</p>
        <p>{result.status === "paused" ? "Comparisons wait until monitoring resumes." : "MAegis checks available public urlscan screenshots on the next visual check."}</p>
        <label>Set or replace reference · PNG or JPEG up to 5 MiB
          <input type="file" accept="image/png,image/jpeg" disabled={!!busy} onChange={(event) => {
            const file = event.target.files?.[0];
            event.target.value = "";
            if (file) void saveReference(file);
          }} />
        </label>
        {result.visual_reference === "Uploaded screenshot" && <button className="secondary-button" disabled={!!busy}
          onClick={() => saveReference(null)}>Use automatic selection</button>}
      </details>}
      {campaigns.size > 0 && <section className="campaign-review" aria-label="Possible campaigns">
        <div>
          <h3>Possible campaigns · {campaigns.size}</h3>
          <p>Grouped by naming pattern within this project. Each # represents one digit. Shared names alone cannot establish common ownership.</p>
        </div>
        <select aria-label="Review a campaign" value={campaign} onChange={(event) => openCampaign(event.target.value)}>
          <option value="">All domains</option>
          {[...campaigns].map(([key, rows]) => <option key={key} value={key}>{key} · {rows.length} domains</option>)}
        </select>
        {members && <div className="campaign-summary" role="status">
          <strong>{campaign}</strong>
          <span>{members.length} domains</span>
          <span>{members.filter(row => row.finding).length} with findings</span>
          <span>{members.filter(needsReview).length} need review</span>
          <button type="button" onClick={() => openCampaign("")}>Clear campaign ×</button>
        </div>}
      </section>}
      <div className="observed-tools observed-filters">
        {views.map((name) => <button key={name} aria-pressed={name === view}
          onClick={() => { setView(name); setPage(0); }}>{name} <b>{groups[name].length}</b></button>)}
        <select aria-label="Filter by signal" value={tag} onChange={(event) => { setTag(event.target.value); setPage(0); }}>
          <option value="">All signals</option>
          {counts.map(([key, count]) => <option key={key} value={key}>{key} ({count})</option>)}
        </select>
        <input type="search" aria-label="Search observed domains" placeholder="Search domain or source"
          value={query} onChange={(event) => { setQuery(event.target.value); setPage(0); }} />
      </div>
      {view === "Score met, no alert" && <div className="ops-feedback">
        These possible matches reached {result.threshold} points. The evidence still lacks a qualifying combination of brand and risk signals.
      </div>}
      {view === "Zero-score leads" && <div className="ops-feedback">
        MAegis found a possible brand connection but awarded no points. Check the name and source evidence before dismissing the lead.
      </div>}
      {view === "Meets rules without incident" && <div className="ops-feedback">
        These saved domains qualify under the current rules. Review the evidence before opening an incident.
        A matching title can also belong to a legitimate local review.
      </div>}
      {(view === "No brand in hostname" || view === "No project keywords") && <div className="ops-feedback">
        <b>{view === "No project keywords" ? "Neither the brand nor your project keywords appear in the hostname." : "The protected name is absent from the hostname."}</b>{" "}
        Review the page title, URL path and name similarity signals below. News, affiliates and review sites can mention a brand legitimately.
      </div>}
      <p className="observed-note">Review leads are grouped by alert status and prioritized using market, campaign and source signals. Market clues do not establish location. Saved findings keep their original history.</p>
      <div className="observed-rows">
        {filtered.slice(page * pageSize, (page + 1) * pageSize).map((row) =>
          <article key={row.domain} className="observed-row">
            <div className="observed-name">
              <strong><bdi>{row.display}</bdi></strong>
              {row.display !== row.domain && <small>{row.domain}</small>}
              {row.no_brand && <small><b>Matched by {row.tags.filter((t) => ["Page title", "URL path", "Name similarity", "Visual match"].includes(t)).join(" + ")}</b></small>}
              <small>{row.sources.map(sourceLabel).join(", ")} · {row.count} {row.count === 1 ? "sighting" : "sightings"}</small>
              <div className="review-tags">{row.tags?.map((key) => <button key={key} onClick={() => { setTag(key); setPage(0); }}>{key}</button>)}</div>
              {row.campaign_pattern && !members && campaigns.has(row.campaign_pattern) &&
                <button type="button" className="campaign-link" onClick={() => openCampaign(row.campaign_pattern!)}>
                  {row.campaign_pattern} · {campaigns.get(row.campaign_pattern)?.length} domains →
                </button>}
              <small>Last seen {formatTime(row.last_seen)}</small>
            </div>
            <div>
              <span className={"observed-match match-" + row.match}>{labels[row.match]} {row.score !== null && "· " + row.score}</span>
              {row.match === "possible" && !row.finding && row.score !== null && <small>
                {row.score >= result.threshold ? "Score threshold met. Alert criteria incomplete."
                  : row.score === 0 ? "Possible brand connection without scoring evidence."
                  : `${Number((result.threshold - row.score).toFixed(2))} points below the alert threshold.`}
              </small>}
              {row.partial && <small>Some saved evidence could not be scored.</small>}
              <details><summary>Why this result?</summary>
                {row.notes?.map((note) => <p key={note}>{note}</p>)}
                {row.reasons.map((reason) => <p key={reason}>{reason}</p>)}
                {row.match === "other" && <p>No qualifying link to the protected name or its official domains.</p>}
                {row.match === "possible" && <p>The score and the evidence rules must both qualify. Check for a brand link paired with a risk signal, a qualifying page title or a visual match.</p>}
                {row.scored_observation_at && <small>{row.score_source} · {formatTime(row.scored_observation_at)}</small>}
              </details>
            </div>
            <div className="observed-action">
              {row.finding ? <><a href={"/incidents/" + encodeURIComponent(row.finding.id)}>View finding →</a>
                <small>{row.finding.status.replaceAll("_", " ")}</small></> :
                ["active", "paused"].includes(result.status) && !["official", "invalid"].includes(row.match)
                  ? <button className="secondary-button" disabled={!!busy} onClick={() => queue(row.domain)}>
                    {busy === row.domain ? "Saving…" : result.desktop ? "Create incident" : "Queue analysis"}</button> : <small>No finding</small>}
            </div>
          </article>)}
        {!filtered.length && <p className="ops-empty">{!progress ? "No saved observations for this project." : "No domains match this view."}</p>}
      </div>
      {filtered.length > pageSize && <div className="queue-pages">
        <button className="secondary-button" disabled={!page} onClick={() => setPage(page - 1)}>Previous</button>
        <span>Page {page + 1} of {Math.ceil(filtered.length / pageSize)}</span>
        <button className="secondary-button" disabled={(page + 1) * pageSize >= filtered.length} onClick={() => setPage(page + 1)}>Next</button>
      </div>}
    </>}
  </section>;
}
