"use client";

import { useState } from "react";
import { MarketEvidence, type Evidence } from "./market-evidence";
import { marketLabel, projectRequest } from "./shared";

type BulletinIndex = {
  records: number; total: number; checked: string; expected: number; issues: string[];
  hits: {name: string; issue: string; filing: string; registration?: string; classes: number[]; exact: boolean; url: string; page: number}[];
};

function RomanianMarks({ index }: {index?: BulletinIndex | null}) {
  return <section className="osim-panel" aria-label="Romanian trademark publications">
    <h4>Romania / OSIM trademark publications</h4>
    {!index || !index.records ? <p>Local index unavailable or starting. Check the register directly.</p> : <>
      <p role="status"><strong>{index.total} matching publications</strong> across {index.records.toLocaleString()} indexed records.
        {" "}{index.issues.length} of {index.expected} bulletins indexed. Catalog checked {new Date(index.checked).toLocaleDateString()}.</p>
      {index.hits.length > 0 && <div className="market-hits">
        {index.hits.map(hit => <div key={hit.issue + hit.filing + hit.page}>
          <strong>{hit.name} <small>{hit.exact ? "Normalized match" : "Contains name"}</small></strong>
          <span>{hit.registration ? "Registration published #" + hit.registration : "Application published"} / {hit.filing}</span>
          {hit.classes.length > 0 && <span>Classes seen {hit.classes.join(", ")}</span>}
          <a target="_blank" rel="noreferrer" href={hit.url}>{hit.issue} / PDF p. {hit.page} &#8599;</a>
        </div>)}
      </div>}
      {index.total > 30 && <p>Showing the first 30 matches.</p>}
      <details><summary>Indexed issues and limitations</summary>
        <p>{index.issues.join(", ")}</p>
        <p>Matching ignores accents, spaces, punctuation and case. Logos, variant spellings and unreadable entries may be missed. Classes are partial.</p>
      </details>
    </>}
    <p>Publication history cannot confirm current protection. Check status and wider coverage in
      {" "}<a href="https://api.osim.ro:8443/tm-registry" target="_blank" rel="noreferrer">OSIM</a>,
      {" "}<a href="https://www.tmdn.org/tmview/#/tmview" target="_blank" rel="noreferrer">TMview</a> and
      {" "}<a href="https://branddb.wipo.int/" target="_blank" rel="noreferrer">WIPO</a>.</p>
  </section>;
}

type Search = {
  osim?: BulletinIndex | null;
  counts: Record<string, number>; checked: number; total: number; local: number; public: string; existing: string[];
  results: {domain: string; reason: string; cues: string[]; saved: boolean; scan?: string}[];
};

export function MarketSearch({ markets, offline, start }: {
  markets: string[]; offline: boolean; start: (name: string, market: string) => void;
}) {
  const [name, setName] = useState("");
  const [market, setMarket] = useState("GLOBAL");
  const [external, setExternal] = useState(false);
  const [evidence, setEvidence] = useState<Evidence>();
  const [externalError, setExternalError] = useState(false);
  const [online, setOnline] = useState(false);
  const [result, setResult] = useState<Search>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [local, setLocal] = useState(false);

  function reset() {
    setEvidence(undefined);
    setExternalError(false);
    setResult(undefined);
    setError("");
    setLocal(false);
  }

  async function check() {
    reset();
    setBusy(true);
    const input = { name: name.trim(), market };
    await Promise.all([
      projectRequest<Search>("/api/projects/market-search", "POST", { ...input, public: online && !offline })
        .then(setResult).catch(reason => setError(reason.message)),
      external && !offline && projectRequest<Evidence>("/api/projects/market-sources", "POST", { ...input, public: true })
        .then(setEvidence).catch(() => setExternalError(true)),
    ]);
    setBusy(false);
  }

  return <section className="market-research" aria-label="Market search">
    <h3>Check a name before creating a project</h3>
    <form onSubmit={event => { event.preventDefault(); if (!busy) void check(); }}>
      <div className="project-tools">
        <input aria-label="Proposed brand name" required minLength={3} maxLength={160} disabled={busy}
          className="project-search" placeholder="Proposed brand name" value={name}
          onChange={event => { reset(); setName(event.target.value); setOnline(false); setExternal(false); }} />
        <select aria-label="Research market" value={market} disabled={busy}
          onChange={event => { reset(); setMarket(event.target.value); }}>
          {markets.map(code => <option value={code} key={code}>{marketLabel(code)}</option>)}
        </select>
        <button className="primary-button" disabled={busy}>{busy ? "Checking..." : "Check name"}</button>
      </div>
      {!offline && <label className="market-opt"><input type="checkbox" checked={external} disabled={busy}
        onChange={event => { reset(); setExternal(event.target.checked); }} /> Check domain registration, businesses, apps and trademarks</label>}
      {!offline && <p>External checks share the name or domain variants with registries, Google DNS, GLEIF, Apple and TMview when connected.</p>}
      {!offline && <label><input type="checkbox" checked={online} disabled={busy}
        onChange={event => { reset(); setOnline(event.target.checked); }} /> Include public reports (sends this name to urlscan, last 30 days)</label>}
    </form>
    <p>Saved hosts are checked for matching names and close spellings. Romania and Global also search local OSIM records automatically.</p>
    {error && <p role="alert" className="scope-error">{error}</p>}
    {externalError && <p className="scope-error" role="alert">External checks unavailable. Try again later.</p>}
    {result && (market === "RO" || market === "GLOBAL") && <RomanianMarks index={result.osim} />}
    {evidence && <MarketEvidence data={evidence} market={market} name={name.trim()} />}
    {result && <>
      <div className="project-summary" role="status">
        <strong>{result.total} matching hosts</strong>
        <span>{result.checked.toLocaleString()} saved hosts checked</span>
        {market !== "GLOBAL" && <label><input type="checkbox" checked={local} onChange={e => setLocal(e.target.checked)} /> Market cues only ({result.local})</label>}
        {result.public !== "off" && <span>{result.public === "unavailable" ? "Public search unavailable. Saved results only."
          : result.public === "limited" ? "First 100 public reports checked" : "Public reports checked"}</span>}
      </div>
      <p>{Object.entries(result.counts).map(([label, count]) => label + " (" + count + ")").join("  /  ")}</p>
      {result.existing.length > 0 && <p><b>Already protected</b> {result.existing.join(", ")}</p>}
      {result.total > 100 && <p>Showing the top 100 hosts, with local matches first.</p>}
      <div className="market-hits">
        {result.results.filter(r => !local || r.cues.length).map(r => <div key={r.domain}>
          <strong>{r.domain}</strong><span>{r.reason}</span><span>{r.cues.join(" / ")}</span>
          {r.saved && <small>Saved</small>}
          {r.scan && <a target="_blank" rel="noreferrer" href={"https://urlscan.io/result/" + r.scan + "/"}>Report &#8599;</a>}
        </div>)}
      </div>
      <button className="secondary-button" onClick={() => start(name.trim(), market)}>Use name and market in new project</button>
    </>}
  </section>;
}
