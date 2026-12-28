"use client";

import { useEffect, useState } from "react";
import { projectRequest } from "./projects/shared";

type Notice = {
  id: string; title: string; body: string; read_at: string | null;
  incident_id: string | null; created_at: string;
};
type Failure = { id: string; domain: string; attempts: number; last_error: string; created_at: string };
type Feed = { more: boolean } & (
  { unread: number; items: Notice[] } | { oldest_queued_at: string | null; failed: Failure[] }
);

export function localTime(value: string) {
  return new Date(/(?:Z|[+-]\d\d:\d\d)$/i.test(value) ? value : value + "Z").toLocaleString("en-GB");
}

export function OperationsFeed({ kind }: { kind: "inbox" | "jobs" }) {
  const [data, setData] = useState<Feed>();
  const [page, setPage] = useState(1);
  const [reload, setReload] = useState(0);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const path = "/api/operations/" + kind;

  useEffect(() => {
    const controller = new AbortController();
    async function refresh() {
      try {
        const feed = await projectRequest<Feed>(path + "?page=" + page, "GET", undefined, controller.signal);
        if (controller.signal.aborted) return;
        if (page > 1 && !("items" in feed ? feed.items : feed.failed).length) setPage(page - 1);
        setError("");
        setData(feed);
      } catch (reason) {
        if (!controller.signal.aborted) setError((reason as Error).message);
      }
    }
    void refresh();
    const timer = setInterval(refresh, 30000);
    return () => { controller.abort(); clearInterval(timer); };
  }, [path, page, reload]);

  async function act(id: string) {
    setBusy(true);
    try {
      await projectRequest(path + "?id=" + id, "POST", {});
      setReload((n) => n + 1);
    } catch (reason) { setError((reason as Error).message); }
    finally { setBusy(false); }
  }

  return <section className="ops-panel operations-feed">
    {error && <p role="alert">{error} <button className="text-button" onClick={() => setReload((n) => n + 1)}>Refresh</button></p>}
    {!data && !error && <p>Loading…</p>}
    {data && ("items" in data ? <>
      <h2>{data.unread} unread</h2>
      {!data.items.length && <p>Daily digests appear here when the worker is running. Enable priority alerts in project settings.</p>}
      {data.items.map((row) => <article key={row.id}>
        <div><strong>{!row.read_at && <span className="notice-dot" aria-label="Unread" />}{row.title}</strong>
          <p>{row.incident_id ? <a href={"/incidents/" + row.incident_id}>{row.body} ↗</a> : row.body}</p>
          <small>{localTime(row.created_at)}</small>
        </div>
        {!row.read_at && <button className="secondary-button" disabled={busy} onClick={() => act(row.id)}>Mark read</button>}
      </article>)}
    </> : <>
      <h2>Failed jobs</h2>
      <p>{data.oldest_queued_at ? "Oldest queued job · " + localTime(data.oldest_queued_at) : "No enrichment jobs waiting"}</p>
      {!data.failed.length && <p>No failed enrichment jobs.</p>}
      {data.failed.map((job) => <article key={job.id}>
        <div><strong>{job.domain}</strong><p>{job.attempts} attempts · {job.last_error ?? "Unknown error"}</p>
          <small>Created {localTime(job.created_at)}</small></div>
        <button className="secondary-button" disabled={busy} onClick={() => act(job.id)}>Retry job</button>
      </article>)}
    </>)}
    {(page > 1 || data?.more) && <nav className="queue-pages">
      <button disabled={page === 1} onClick={() => setPage(page - 1)}>← Previous</button>
      <span>Page {page}</span>
      <button disabled={!data?.more} onClick={() => setPage(page + 1)}>Next →</button>
    </nav>}
  </section>;
}
