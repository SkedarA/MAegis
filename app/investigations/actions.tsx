"use client";

import { useEffect, useState } from "react";
import type { Incident } from "../incident-types";
import { projectRequest } from "../projects/shared";

export type Case = {
  id: string; project_id: string; project_name: string; title: string; count: number;
  status: "open" | "closed"; assigned_to: string | null; severity_override: string | null;
  reviewed_at: string | null; updated_at: string; rationale: string | null; needs_review: boolean;
};

export const caseLink = (id: string) => "/investigations?case=" + encodeURIComponent(id);
export const caseList = (project: string) => "/investigations?project=" + encodeURIComponent(project);

export async function openCase(payload: object) {
  const result = await projectRequest<{ id: string }>("/api/investigations", "POST", payload);
  location.assign(caseLink(result.id));
}

export type Selection = Pick<Incident, "id" | "domain" | "projectId">;

export function GroupActions({ rows, clear, campaign }: {
  rows: Selection[]; clear: () => void; campaign?: { key: string; label: string };
}) {
  const [choices, setChoices] = useState<Case[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const project = rows[0].projectId;
  const [title, setTitle] = useState(campaign ? ("Campaign · " + campaign.label).slice(0, 260) : rows[0].domain);
  const [target, setTarget] = useState("");
  useEffect(() => {
    if (!project) return;
    const controller = new AbortController();
    projectRequest<Case[]>("/api/investigations?status=open&project_id=" + encodeURIComponent(project),
      "GET", undefined, controller.signal).then(setChoices).catch((err) => {
        if (!controller.signal.aborted) setError(err.message);
      });
    return () => controller.abort();
  }, [project]);

  async function save() {
    setBusy(true);
    try {
      await openCase({ project_id: project, campaign: campaign?.key, finding_ids: rows.map((row) => row.id),
        investigation_id: target || undefined, title: target ? undefined : title.trim() });
    } catch (reason) {
      setBusy(false);
      setError((reason as Error).message);
    }
  }

  return <div className="group-actions">
    <strong>{rows.length} selected</strong>
    <select value={target} onChange={(e) => setTarget(e.target.value)} aria-label="Investigation destination">
      <option value="">New investigation</option>
      {choices.map((item) => <option key={item.id} value={item.id}>Add to {item.title}</option>)}
    </select>
    {!target && <input aria-label="Investigation title" maxLength={260} value={title} onChange={(e) => setTitle(e.target.value)} />}
    <button className="primary-button" disabled={busy || (!target && title.trim().length < 2)} onClick={save}>
      {target ? "Add to existing" : "Create investigation"}
    </button>
    <button className="text-button" onClick={clear}>Clear</button>
    {error && <span role="alert">{error}</span>}
  </div>;
}

export function FindingCases({ id, projectId }: { id: string; projectId?: string }) {
  const [loading, setLoading] = useState(true);
  const [working, setWorking] = useState(false);
  async function start() {
    setWorking(true);
    try {
      await openCase({ project_id: projectId, finding_ids: [id] });
    } catch (reason) {
      setWorking(false);
      setError((reason as Error).message);
    }
  }
  const [cases, setCases] = useState<Case[]>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    projectRequest<Case[]>("/api/investigations?finding_id=" + encodeURIComponent(id))
      .then(setCases).catch((reason) => setError(reason.message)).finally(() => setLoading(false));
  }, [id]);
  return <article className="case-card investigation-links">
    <h2>Investigations</h2>
    {error || cases.map((item) => <a key={item.id} href={caseLink(item.id)}>{item.title} · {item.status} →</a>)}
    {loading && <p>Loading investigations…</p>}
    {!loading && !error && !cases.length && <>
      <p>Group this finding with related domains for a shared review.</p>
      {projectId && <button className="secondary-button full" disabled={working} onClick={start}>
        {working ? "Creating…" : "Start investigation"}
      </button>}
    </>}
  </article>;
}
