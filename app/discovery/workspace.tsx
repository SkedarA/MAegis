import { sourceLabel } from "../source-label";
import Link from "next/link";
import { useState } from "react";
import { localTime, OperationsFeed } from "../operations-feed";

export type Connector = { checkpoint?: { window_days?: number; bytes?: number; catalog?: string[]; streams?: Record<string, { next?: number; head?: number; checked?: string; warning?: string }>; brands?: Record<string, { label?: string; day?: string; logs?: Record<string, { latest_entry?: string; warning?: string; shard?: string }>; failed_since?: string; searches?: Record<string, { last_poll?: string; gap_since?: string }>; snapshot?: string; certificates?: number; hosts_checked?: number; reference_label?: string; app_count?: number; shared_count?: number; skipped?: number; retrying?: number; matches?: number; pending?: number; older?: string; last_poll?: string; warning?: string }> }; id: string; type: string; enabled: boolean; status: string; observations_seen: number; last_success_at: string | null; last_error: string | null };
export type OperationsSummary = { brands: number; active_brands: number; observations: number; candidates: number; incidents: number; open_incidents: number; evidence_items: number; jobs: Record<string, number>; worker: { fresh: boolean; status: string; cycle_count?: number; last_cycle_completed_at?: string | null } };

function humanize(value: string) { return value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase()); }
function Coverage({ connector }: { connector: Connector }) {
  const history = connector.type === "page_history" || connector.type === "wayback";
  const rows = Object.entries(connector.checkpoint?.brands ?? {}).filter(([, row]) => row.label);
  const streams = Object.entries(connector.checkpoint?.streams ?? {}).filter(([key, data]) =>
    connector.checkpoint?.catalog?.includes(key) || data.warning || (data.head ?? 0) > (data.next ?? 0));
  if ((!rows.length && !streams.length) || !connector.enabled) return null;
  return <details>
    <summary>Project coverage</summary>
    {connector.type === "safebet_onjn_snapshot" && <p>Checked every 12 hours. Licensing context only. <a href="https://safebet.ai/ro/data/#blacklist" target="_blank" rel="noreferrer">SafeBet.ai dataset</a></p>}
    {connector.type === "phishtank" && <p>Checked every 12 hours. Free public download.</p>}
    {connector.type === "urlscan_titles" && <p>Checked every 6 hours. Mentions alone are review leads.</p>}
    {connector.type === "live_ct" && <>
      <p>Continuous names-only monitoring across Sycamore and Willow. Pending entries are measured at the last log check. All projects share one download. Counts reset at midnight UTC.</p>
      <p><b>{((connector.checkpoint?.bytes ?? 0) / 1000000).toFixed(2)} MB</b> processed today across all projects</p>
      {streams.map(([key, data]) => {
        const pending = Math.max(0, (data.head ?? 0) - (data.next ?? 0));
        return <p key={key}><b>{humanize(key.replace("/", " "))}</b> · {data.warning ? data.warning + " · Retrying" :
          pending ? pending.toLocaleString() + " entries pending" : data.checked ? "Caught up" : "Starting"}
          {data.checked && " · Last check " + localTime(data.checked)}</p>;
      })}
    </>}
    {connector.type === "wayback" && <p>Checks archived homepages for public findings still missing a label. Captures can be years old and may reflect a different owner. Missing evidence retries weekly.</p>}
    {connector.type === "page_history" && <p>Checks public archive reports for unknown pages on active projects. Parked, unavailable, blocked and coming-soon pages are checked daily for new reports. Only previously public hostnames are searched. Results describe the page on the scan date. Unmatched names retry weekly.{connector.checkpoint?.window_days && <strong> Search window · {connector.checkpoint.window_days} days</strong>}</p>}
    {connector.type === "visual_similarity" && <p>Checks archived screenshots for shared branded layouts and suspected app downloads. A project reference enables an additional comparison. Missing captures leave gaps.</p>}
    {connector.type === "hosted_ct" && <p>Every 12 hours, <a href="https://crt.live/about" target="_blank" rel="noreferrer">crt.live</a> checks historical certificate names containing the brand on pages.dev, vercel.app, netlify.app, workers.dev, github.io and web.app. Coverage is limited to these platforms. First seen dates may change as older records are indexed.</p>}
    {connector.type === "daily_ct" && <p>Checked hourly for new daily snapshots. Names from The Hacker’s Choice, converted by <a href="https://huggingface.co/datasets/xfox25/ct-daily-domains" target="_blank" rel="noreferrer">xfox25 (CC BY 4.0)</a>. MAegis filters these locally for potential matches.</p>}
    {connector.type === "certificate_transparency" && <p>MAegis checks both keyword matches and brand labels across domain endings. It retries incomplete searches automatically. Counts reflect the last response and can include renewals.</p>}
    {rows.map(([id, row]) => <p key={id}>
      <b>{row.label}</b> · {row.warning || (row.last_poll ? localTime(row.last_poll) : history ? "Archive coverage" : "Pending")}
      {row.failed_since && <><br />Recovery pending since {localTime(row.failed_since)}</>}
      {Object.entries(row.searches ?? {}).map(([name, search]) => <span key={name}>
        <br />{humanize(name)} · {search.last_poll ? "Last result " + localTime(search.last_poll) : "Awaiting results"}
        {search.gap_since && " · Gap since " + localTime(search.gap_since)}
      </span>)}
      {row.day && " · " + row.day + " UTC"}
      {row.snapshot && " · Snapshot dated " + row.snapshot}
      {row.certificates != null && " · " + row.certificates.toLocaleString() + (row.certificates === 1 ? " certificate" : " certificates")}
      {history && <><br />{row.matches ?? 0} classified · {row.pending ?? 0} due · {row.skipped ?? 0} without evidence{row.retrying ? " · " + row.retrying + " retrying after errors" : ""}</>}
      {connector.type === "visual_similarity" && <><br />{row.reference_label || "No official reference"}<br />{row.shared_count ?? 0} hosts with shared screenshots · {row.app_count ?? 0} suspected app downloads
        {row.matches != null && <> · {row.matches} matched · {row.skipped ?? 0} unavailable · {row.pending ?? 0} pending</>}</>}
      {row.hosts_checked != null && " · " + row.hosts_checked.toLocaleString() + " names checked"}
      {Object.entries(row.logs ?? {}).map(([log, data]) => <span key={log}>
        <br />{humanize(log)} {data.shard} · {data.warning || (data.latest_entry ? "Latest entry " + localTime(data.latest_entry) : "Pending")}
      </span>)}
      {row.older && " · Older pages pending"}
    </p>)}
  </details>;
}

type Props = {
  summary: OperationsSummary | null;
  connectors: Connector[];
  busy: boolean;
  loading: boolean;
  unavailable: boolean;
  feedback: string | null;
  refresh: () => void;
  toggle: (connector: Connector) => void;
};

function needsAttention(source: Connector) {
  return source.enabled && (source.status !== "healthy" || Boolean(source.last_error)
    || Object.values(source.checkpoint?.brands ?? {}).some((row) => row.warning));
}

export function Discovery({ summary, connectors, busy, loading, unavailable, feedback, refresh, toggle }: Props) {
  const [filter, setFilter] = useState("All sources");
  const enabled = connectors.filter((item) => item.enabled);
  const attention = connectors.filter(needsAttention);
  const groups = [
    { label: "All sources", rows: connectors },
    { label: "Needs attention", rows: attention },
    { label: "Disabled", rows: connectors.filter((item) => !item.enabled) },
  ];
  const visible = groups.find((group) => group.label === filter)!.rows;
  const worker = summary?.worker;
  const ready = worker?.fresh && ["running", "healthy"].includes(worker.status);
  return <>
    <header className="topbar">
      <div><p className="eyebrow">Threat operations / Discovery</p><h1>Discovery control</h1>
        <div className="finding-meta"><span>Source health and project coverage</span></div>
      </div>
      <div className="finding-nav">
        <button className="secondary-button" disabled={busy || loading} onClick={refresh}>{loading ? "Refreshing…" : "Refresh"}</button>
        <Link className="primary-button" href="/incidents">Review incidents →</Link>
      </div>
    </header>
    {feedback && <div className="ops-feedback" role="status">{feedback}</div>}
    {!loading && !unavailable && summary && worker && <>
      <section className="metrics-grid finding-metrics" aria-label="Discovery totals">
        <article className="metric-card"><div>Observations</div><strong>{summary.observations.toLocaleString()}</strong><small>Collected across projects</small></article>
        <article className="metric-card"><div>Candidates</div><strong>{summary.candidates.toLocaleString()}</strong><small>Flagged for analysis</small></article>
        <article className="metric-card"><div>Open incidents</div><strong>{summary.open_incidents.toLocaleString()}</strong><small>Across all projects</small></article>
        <article className="metric-card"><div>Evidence items</div><strong>{summary.evidence_items.toLocaleString()}</strong><small>Stored for review</small></article>
      </section>
      <div className="discovery-grid">
        <section className="panel source-directory">
          <div className="panel-heading"><div><p className="eyebrow">Monitoring</p><h2>Source connectors</h2></div>
            <span className="queue-count">{enabled.length} of {connectors.length} enabled</span>
          </div>
          <div className="filters" role="group" aria-label="Filter sources">
            {groups.map(({ label, rows }) => <button key={label} aria-pressed={filter === label} className={filter === label ? "selected" : ""}
              onClick={() => setFilter(label)}>{label} <span>{rows.length}</span></button>)}
          </div>
          {visible.map((source) => {
            const name = sourceLabel(source.type);
            const warning = needsAttention(source);
            const action = source.enabled ? "Disable" : "Enable";
            return <article className="discovery-source" key={source.id}>
              <div>
                <div className="source-heading"><h3>{name}</h3>
                  <span className={"ops-state " + (!source.enabled ? "state-muted" : warning ? "state-warn" : "state-good")}>
                    {!source.enabled ? "Disabled" : warning && source.status === "healthy" ? "Warning" : humanize(source.status)}
                  </span>
                </div>
                <p>{source.observations_seen.toLocaleString()} observations · Last success {source.last_success_at ? localTime(source.last_success_at) : "Never"}</p>
                {source.last_error && <p className="ops-error">{source.last_error}</p>}
                <Coverage connector={source} />
              </div>
              <button className="secondary-button" disabled={busy || source.status === "unavailable"}
                aria-label={action + " " + name} onClick={() => toggle(source)}>{action}</button>
            </article>;
          })}
          {!visible.length && <div className="empty-state">{connectors.length ? "No sources in this view." : "No sources configured."}</div>}
        </section>
        <aside className="finding-record">
          <section className="case-card discovery-worker">
            <p className="eyebrow">Background worker</p>
            <h2>{ready ? "Worker healthy" : worker.fresh ? humanize(worker.status) : "Check worker heartbeat"}</h2>
            <dl>
              <div><dt>Active projects</dt><dd>{summary.active_brands} / {summary.brands}</dd></div>
              <div><dt>Completed cycles</dt><dd>{worker.cycle_count ?? 0}</dd></div>
              <div><dt>Last completed</dt><dd>{worker.last_cycle_completed_at ? localTime(worker.last_cycle_completed_at) : "Never"}</dd></div>
              {Object.entries(summary.jobs).map(([status, count]) => <div key={status}><dt>{humanize(status)} jobs</dt><dd>{count}</dd></div>)}
            </dl>
            {attention.length > 0 && <button onClick={() => setFilter("Needs attention")}>Review {attention.length} {attention.length === 1 ? "source" : "sources"} →</button>}
          </section>
          <OperationsFeed kind="jobs" />
        </aside>
      </div>
    </>}
  </>;
}
