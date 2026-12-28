"use client";

import { useEffect, useRef, useState } from "react";
import { marketLabel, projectRequest, type Project, type Template } from "./shared";

export type Editor = { research?: { name: string; market: string }; edit?: Project; copy?: Project; templateFor?: Project };

type Scope = {
  domains: string[];
  issues: { value: string; reason: string }[];
  shared: { project: string; domain: string; other: string }[];
};

function split(value: string) {
  return value.split(/[\n,;\r]+/).map((part) => part.trim()).filter(Boolean);
}

type Props = {
  desktop?: boolean;
  monitor?: boolean;
  markets: string[];
  editor: Editor;
  templates: Template[];
  close: () => void;
  saved: (message: string) => void;
};

export function ProjectEditor({ desktop, monitor, markets, editor, templates, close, saved }: Props) {
  const { edit, copy, templateFor } = editor;
  const dialog = useRef<HTMLDialogElement>(null);
  const initial = editor.research ? undefined : templates.find((item) => item.is_default);
  const source = edit ?? copy ?? initial;
  const [name, setName] = useState(editor.research?.name ?? edit?.name ?? "");
  const [protectedName, setProtectedName] = useState(editor.research?.name ?? source?.protected_name ?? "");
  const [market, setMarket] = useState(editor.research?.market ?? source?.market ?? "GLOBAL");
  const [affiliates, setAffiliates] = useState(edit?.affiliates?.join("\n") ?? "");
  const [keywords, setKeywords] = useState(source?.keywords.join(", ") ?? "");
  const [template, setTemplate] = useState(copy ? "" : initial?.id ?? "");
  const [intervalMinutes, setIntervalMinutes] = useState(edit?.interval_minutes?.toString() ?? "");
  const [alerts, setAlerts] = useState(edit?.priority_alerts ?? false);
  const [asDefault, setAsDefault] = useState(false);
  const [raw, setRaw] = useState(edit?.official_domains.join("\n") ?? "");
  const [scope, setScope] = useState<Scope | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [shared, setShared] = useState(false);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const [requestId] = useState(() => crypto.randomUUID());
  const hints = [name, protectedName, raw].join(" ").toLowerCase();
  const suggestions = /bet|casino|poker|slots/.test(hints) ? ["casino", "betting", "bonus", "slots", "sportsbook"]
    : /bank|finance|wallet|credit/.test(hints) ? ["banking", "transfer", "wallet", "payment"]
    : /courier|parcel|post|delivery/.test(hints) ? ["delivery", "tracking", "parcel", "shipping"]
    : ["login", "support", "account", "verify"];
  const missing = suggestions.filter((word) => !split(keywords.toLowerCase()).includes(word));
  const title = templateFor ? "Save template" : edit ? "Edit project" : copy ? "Duplicate settings" : "New project";

  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);

  useEffect(() => {
    if (templateFor) return;
    const controller = new AbortController();
    const timer = setTimeout(async () => {
      try {
        const result = await projectRequest<Scope>("/api/projects/preview", "POST",
          { project_id: edit?.id, official_domains: split(raw) }, controller.signal);
        if (!controller.signal.aborted) setScope(result);
      } catch (reason) {
        if (!controller.signal.aborted) setError((reason as Error).message);
      }
    }, 180);
    return () => { controller.abort(); clearTimeout(timer); };
  }, [raw, edit, templateFor]);

  function changeDomains(value: string) {
    if (value === raw) return;
    setRaw(value);
    setScope(null);
    setShared(false);
    setConfirmed(false);
    setError("");
  }

  function applyTemplate(id: string) {
    const item = templates.find((candidate) => candidate.id === id);
    setTemplate(id);
    setMarket(item?.market ?? "GLOBAL");
    setProtectedName(item?.protected_name ?? "");
    setKeywords(item?.keywords.join(", ") ?? "");
    setConfirmed(false);
  }

  const invalid = scope?.issues.some((issue) => issue.reason === "invalid");
  const ready = Boolean(scope && !invalid && (!scope.shared.length || shared) && name.trim().length >= 2);
  const canStart = ready && (desktop || confirmed) && Boolean(scope?.domains.length);

  async function save(status: Project["status"]) {
    if (working) return;
    setWorking(true);
    setError("");
    try {
      if (templateFor) {
        await projectRequest("/api/project-templates", "POST", { name, project_id: templateFor.id, is_default: asDefault });
        saved("Template saved.");
      } else {
        const payload = {
          name, protected_name: protectedName.trim() || name.trim(), keywords: split(keywords),
          market, affiliates: split(affiliates), official_domains: split(raw), status, confirmed, shared_confirmed: shared,
          interval_minutes: intervalMinutes ? Number(intervalMinutes) : null, priority_alerts: alerts,
          request_id: edit ? undefined : requestId,
        };
        await projectRequest(edit ? "/api/projects/" + edit.id : "/api/projects", edit ? "PUT" : "POST", payload);
        saved(monitor && status === "active" && edit?.status !== "active"
          ? "Monitoring started for " + name.trim() + ". Initial discovery results appear as each source responds."
          : status === "active" ? "Project saved. Check progress in the project list." : "Project saved as " + status + ".");
      }
    } catch (reason) {
      setError((reason as Error).message);
      setWorking(false);
    }
  }

  return <dialog className="project-dialog" aria-labelledby="editor-title" ref={dialog}
    onCancel={(event) => { event.preventDefault(); if (!working) close(); }}>
    <form onSubmit={(event) => { event.preventDefault(); if (templateFor || canStart) void save(desktop && !monitor ? "paused" : "active"); }}>
      <header><div><p className="eyebrow">Monitoring portfolio</p><h2 id="editor-title">{title}</h2></div>
        <button type="button" aria-label="Close editor" disabled={working} onClick={close}>×</button></header>
      <fieldset disabled={working}>
        {templateFor ? <>
          <p>Save the protected name, market and keywords from <b>{templateFor.name}</b>. Domains, findings and history stay in the original project.</p>
          <label>Template name<input required minLength={2} maxLength={160} value={name} onChange={(event) => setName(event.target.value)} /></label>
          <label className="scope-check"><input type="checkbox" checked={asDefault} onChange={(event) => setAsDefault(event.target.checked)} />Use for new projects by default</label>
        </> : <>
          {copy && <p>Copied the protected name, market and keywords from <b>{copy.name}</b>. Add a new project name and its official domains.</p>}
          {!edit && !copy && templates.length > 0 && <label>Template<select value={template} onChange={(event) => applyTemplate(event.target.value)}>
            <option value="">Start blank</option>{templates.map((item) => <option value={item.id} key={item.id}>{item.name}{item.is_default ? " · Default" : ""}</option>)}
          </select></label>}
          <div className="project-fields">
            <label>Project name<input required minLength={2} maxLength={160} value={name} placeholder="Example Europe" onChange={(event) => { setName(event.target.value); setConfirmed(false); }} /></label>
            <label>Protected name<input maxLength={160} value={protectedName} placeholder={name || "Defaults to project name"} onChange={(event) => { setProtectedName(event.target.value); setConfirmed(false); }} /></label>
          </div>
          <label>Country or region
            <select value={market} onChange={(event) => { setMarket(event.target.value); setConfirmed(false); }}>
              {markets.map((code) => <option value={code} key={code}>{marketLabel(code)}</option>)}
            </select>
          </label>
          <p className="scope-hint">Prioritize local signals while monitoring worldwide. Add market-specific words under Keywords.</p>
          <label>Official domains<textarea aria-label="Official domains" rows={4} spellCheck={false} value={raw} onChange={(event) => changeDomains(event.target.value)}
            placeholder={"example.com\nexample.ro"} /></label>
          <p className="scope-hint">Paste domain names separated by commas or new lines. Each entry also covers its subdomains. Official domains are excluded from alerts.</p>
          <div className="scope-preview" aria-live="polite">
            <strong>{scope ? scope.domains.length + (scope.domains.length === 1 ? " unique domain" : " unique domains") : "Checking domains…"}</strong>
            {scope && <div className="scope-domains">{scope.domains.map((domain) => <span key={domain}>{domain}</span>)}</div>}
            {scope?.issues.map((item, index) => <p key={index} className={item.reason === "invalid" ? "scope-error" : ""}>{item.value} · {item.reason}</p>)}
            {scope?.shared.map((match, index) => <p key={index}>{match.domain} overlaps {match.other} in {match.project}</p>)}
          </div>
          {Boolean(scope?.shared.length) && <label className="scope-check"><input type="checkbox" checked={shared} onChange={(event) => setShared(event.target.checked)} />I confirm the shared scope across these projects.</label>}
          {monitor && !edit && <p className="scope-hint">Starting monitoring also checks saved public domains, recent certificate history and public feeds.</p>}
          <label>Keywords<input placeholder="support, account, login" value={keywords} onChange={(event) => { setKeywords(event.target.value); setConfirmed(false); }} /></label>
          {monitor && missing.length > 0 && <div className="keyword-picks">
            <span>Suggested keywords</span>
            {missing.map((word) => <button key={word} type="button" onClick={() => {
              setKeywords([...split(keywords), word].join(", ")); setConfirmed(false);
            }}>+ {word}</button>)}
          </div>}
          <details className="affiliate-editor" open={Boolean(edit?.affiliates?.length)}>
            <summary>Known affiliates · {split(affiliates).length}</summary>
            <label>Verified affiliate hosts<textarea rows={2} placeholder="partner.example" value={affiliates}
              onChange={(event) => setAffiliates(event.target.value)} /></label>
            <p>One exact hostname per line. Affiliates remain visible and eligible for alerts. This list stays with this project.</p>
          </details>
          {!desktop && <><div className="project-fields">
            <label>Check interval<select value={intervalMinutes} onChange={(e) => setIntervalMinutes(e.target.value)}>
              <option value="">Worker default</option>
              {Array.from(new Set(["60", "360", "1440", "10080", intervalMinutes])).filter(Boolean).map((minutes) =>
                <option key={minutes} value={minutes}>{Number(minutes) % 60 ? minutes + " minutes" : Number(minutes) / 60 + " h"}</option>)}
            </select></label>
            <label>Inbox alerts<select value={alerts ? "on" : "off"} onChange={(e) => setAlerts(e.target.value === "on")}>
              <option value="off">Daily digest only</option><option value="on">High and critical findings</option>
            </select></label>
          </div>
          <label className="scope-check"><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />I’m authorized to monitor this scope and have reviewed the domains.</label></>}
        </>}
        {error && <p role="alert" className="scope-error">{error}</p>}
      </fieldset>
      <footer>
        {templateFor ? <button className="primary-button" disabled={working || name.trim().length < 2}>{templates.some((t) => t.name === name.trim()) ? "Replace template" : "Save template"}</button> : <>
          {(!desktop || monitor) && edit?.status !== "active" && <button className="secondary-button" type="button" disabled={!ready || working} onClick={() => save(edit?.status === "paused" ? "paused" : "draft")}>{edit?.status === "paused" ? "Save paused" : "Save draft"}</button>}
          <button className="primary-button" disabled={!canStart || working}>{working ? "Saving…" : desktop && !monitor ? "Save local project" : edit?.status === "active" ? "Save changes" : "Start monitoring"}</button>
        </>}
      </footer>
    </form>
  </dialog>;
}
