"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";

export function marketLabel(code = "GLOBAL") {
  if (code === "GLOBAL") return "Global";
  const name = new Intl.DisplayNames(["en"], { type: "region" }).of(code);
  return (name || code) + " · " + (code === "GB" ? "UK" : code);
}

export type Settings = { market?: string; protected_name: string; keywords: string[] };
export type Project = Settings & {
  id: string;
  name: string;
  brand_id: string;
  affiliates?: string[];
  official_domains: string[];
  status: "draft" | "active" | "paused" | "archived";
  check_state: string;
  initial_scan?: (Record<"saved" | "reports" | "certificates" | "daily", "queued" | "running" | "complete" | "disabled" | "partial"> & { checked?: number }) | null;
  interval_minutes: number | null;
  priority_alerts: boolean;
  next_check_at: string | null;
  last_success_at: string | null;
  pinned: boolean;
  observed_count?: number;
  open_count: number;
  open_investigations: number;
  new_count: number;
};
export type Template = Settings & { id: string; name: string; is_default: boolean };
export type Portfolio = { markets?: string[]; monitor?: boolean; desktop?: boolean; projects: Project[]; templates: Template[] };

export async function projectRequest<T>(path: string, method = "GET", data?: unknown, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, {
    method,
    body: data ? JSON.stringify(data) : undefined,
    headers: data ? { "Content-Type": "application/json", "X-MAegis-Request": "console" } : {},
    cache: "no-store",
    signal,
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error ?? "Project service unavailable");
  return result;
}

export function matches(project: Project, search: string) {
  const term = search.trim().toLowerCase();
  return [project.name, project.protected_name, marketLabel(project.market), project.market ?? "", ...project.official_domains].some((value) => value.toLowerCase().includes(term));
}

export function queueLink(id: string) {
  return id ? "/incidents?project=" + encodeURIComponent(id) : "/incidents";
}

export function ProjectSwitcher({ projects, current }: { projects: Project[]; current?: string }) {
  const [query, setQuery] = useState("");
  const menu = useRef<HTMLDetailsElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const selected = projects.find((project) => project.id === current);
  const choices = projects.filter((project) => matches(project, query));

  useEffect(() => {
    function close(event: MouseEvent) {
      if (menu.current && !menu.current.contains(event.target as Node)) menu.current.open = false;
    }
    document.addEventListener("click", close);
    return () => document.removeEventListener("click", close);
  }, []);

  return <details className="project-switch" ref={menu}
    onToggle={(event) => { if (event.currentTarget.open) { setQuery(""); search.current?.focus(); } }}
    onKeyDown={(event) => {
      if (event.key === "Escape") {
        event.currentTarget.open = false;
        event.currentTarget.querySelector("summary")?.focus();
      }
    }}>
    <summary aria-label="Switch project"><span>{selected?.name ?? (current ? "Project unavailable" : "All projects")}</span>⌄</summary>
    <div className="switch-menu">
      <input ref={search} placeholder="Find a project or domain" aria-label="Search projects" value={query}
        onChange={(event) => setQuery(event.target.value)}
        onKeyDown={(event) => { if (event.key === "Enter" && choices[0]) location.assign(queueLink(choices[0].id)); }} />
      <Link href="/incidents">All projects</Link>
      {choices.map((project) => <a href={queueLink(project.id)} key={project.id} aria-current={current === project.id ? "page" : undefined}>
        <span>{project.pinned && "★ "}{project.name}</span><small>{project.market === "GB" ? "UK" : project.market} · {project.status}</small>
      </a>)}
      {!choices.length && <p>No matching projects</p>}
      <a href="/projects">Manage projects →</a>
    </div>
  </details>;
}
