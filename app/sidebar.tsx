import Link from "next/link";
import { MobileMenu } from "./mobile-menu";
import type { AnalystAccount } from "./incident-types";

const icons = {
  overview: <><rect x="3" y="3" width="7" height="10" rx="1.6" /><rect x="14" y="3" width="7" height="6" rx="1.6" /><rect x="3" y="17" width="7" height="4" rx="1.5" /><rect x="14" y="13" width="7" height="8" rx="1.6" /></>,
  incidents: <><path d="M12 2.5 21 6v5c0 5-4 8.6-9 10.5C7 19.6 3 16 3 11V6Z" /><path d="M12 7v5m0 3.5v.1" /></>,
  inbox: <><path d="m3 12.5 3.3-7A2 2 0 0 1 8.1 4.4h7.8a2 2 0 0 1 1.8 1.1l3.3 7v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z" /><path d="M3 12.5h5.3a3.8 3.8 0 0 0 7.4 0H21" /></>,
  investigations: <><path d="M9.5 19H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h5l2 2.5h7a2 2 0 0 1 2 2V10" /><circle cx="15.5" cy="15" r="4.25" /><path d="m18.7 18.2 3.1 3.1" /></>,
  discovery: <><path d="M20.7 9.6a9 9 0 1 1-6.3-6.3M17 12a5 5 0 1 1-5-5m0 5 8.3-8.3" /><circle cx="12" cy="12" r="1" /></>,
  projects: <><path d="m2 7.2 10-5 10 5-10 5Z" fill="currentColor" fillOpacity=".15" /><path d="m2 12 10 5 10-5M2 16.8l10 5 10-5" /></>,
  audit: <><rect x="4" y="3" width="16" height="18" rx="2.5" /><path d="M8 8h8M8 12h8M8 16h4" /></>,
  settings: <><circle cx="12" cy="12" r="3.3" /><path d="m10 2-.7 2.4-2 .9L5 4.6 2.9 8.2l1.8 1.9v3.8l-1.8 1.9L5 19.4l2.3-.7 2 .9L10 22h4l.7-2.4 2-.9 2.3.7 2.1-3.6-1.8-1.9v-3.8l1.8-1.9L19 4.6l-2.3.7-2-.9L14 2Z" /></>,
};
type Destination = keyof typeof icons;
const names: Record<Destination, string> = {
  overview: "Overview", incidents: "Incidents", inbox: "Inbox", investigations: "Investigations",
  discovery: "Discovery", projects: "Projects", audit: "Audit log", settings: "Settings",
};

type Props = {
  current: Destination;
  me: AnalystAccount | null;
  count?: number;
  queue?: string;
  investigations?: string;
  status?: { title: string; detail: string; ready: boolean };
};

export function Sidebar({ current, me, count, queue, investigations, status }: Props) {
  const name = me?.display_name || "Local Analyst";
  const initials = name.split(/[\s@._-]+/).map((part) => part[0]).join("").slice(0, 2).toUpperCase();
  const links: Record<Destination, string> = {
    overview: current === "overview" ? "#overview" : "/", incidents: queue ?? "/incidents", inbox: "/inbox",
    investigations: investigations || "/investigations", discovery: "/discovery",
    projects: "/projects", audit: "/audit", settings: "/settings",
  };
  function item(key: Destination) {
    return <Link key={key} href={links[key]} className="nav-item" aria-current={key === current ? "page" : undefined}>
      <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor"
        strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{icons[key]}</svg>
      <span>{names[key]}</span>
      {key === "incidents" && count !== undefined && <b title={String(count)}>{(count ?? 0) > 99 ? "99+" : count}</b>}
    </Link>;
  }
  const navigation = <nav aria-label="Primary navigation">
    <div className="nav-group">
      <p className="nav-label">Monitor</p>
      {item("overview")}{item("incidents")}{item("inbox")}
      {item("investigations")}{item("discovery")}{item("projects")}
    </div>
    <div className="nav-group">
      <p className="nav-label">Operate</p>
      {item("audit")}{item("settings")}
    </div>
  </nav>;

  return <aside className="sidebar">
    <Link className="wordmark" href="/" aria-label="MAegis home">
      <svg width="38" height="42" viewBox="0 0 38 42" fill="none" aria-hidden="true">
        <path d="M19 1 36 7v14c0 8-7 14-17 20C9 35 2 29 2 21V7Z" fill="currentColor" />
        <path d="m8 24 0-14 11 10 11-10v14l-4 4V19l-7 6.5-7-6.5v9Z" fill="#142321" />
        <path d="m19 6 6 2.2-6 5.6-6-5.6Z" fill="#4a725b" />
        <path d="m19 30 3-2.8v5L19 34.5l-3-2.3v-5Z" fill="#4a725b" />
      </svg>
      <span>MAEGIS</span>
    </Link>
    {navigation}
    <MobileMenu>{navigation}</MobileMenu>
    <footer className="sidebar-footer">
      {status && <div className="sidebar-status" title={status.title + " · " + status.detail}>
        <i className={status.ready ? "pulse-dot" : "pulse-dot inactive"} />
        <div><strong>{status.title}</strong><small>{status.detail}</small></div>
      </div>}
      <div className="sidebar-user" title={name + " · " + (me?.role ?? "analyst")}>
        <span className="sidebar-avatar" aria-hidden="true">{initials}</span>
        <div><strong>{name}</strong><small>{me?.role ?? "analyst"}</small></div>
      </div>
    </footer>
  </aside>;
}
