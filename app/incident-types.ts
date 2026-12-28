export type IncidentSeverity = "Informational" | "Low" | "Medium" | "High" | "Critical";
export type IncidentStatus = "New" | "Investigating" | "Likely Abuse" | "Confirmed" | "False Positive" | "Monitoring" | "Closed";

export type Incident = {
  brandId?: string;
  projectId?: string;
  campaignKey?: string;
  infrastructureKeys?: string[];
  visualCampaignKey?: string;
  category?: { shared_with?: Record<string, string>; app_download?: boolean; screenshot_scan?: string; priority?: string; priority_reason?: string; previous_type?: string; previous_date?: string; hosting: string; page_type: string; page_source: string; page_date?: string | null; page_scan?: string | null; page_capture?: string | null };
  investigationId?: string;
  calculatedSeverity?: string;
  severityOverride?: string | null;
  rationale?: string | null;
  id: string;
  domain: string;
  brand: string;
  source: string;
  score: number;
  confidence: number;
  severity: IncidentSeverity;
  status: IncidentStatus;
  age: string;
  firstSeen: string;
  assignedTo: string | null;
  signals: string[];
  summary: string;
  references?: Array<{ label: string; url: string }>;
};

export type EvidenceItem = {
  id: string;
  evidenceType: string;
  source: string;
  payload: Record<string, unknown>;
  rawHash: string;
  collectedAt: string;
};

export type AnalystAccount = {
  id: string;
  email: string;
  display_name: string;
  role: string;
  active: boolean;
};

export type IncidentNote = {
  id: string;
  incident_id: string;
  author_id: string;
  author_email: string;
  author_name: string;
  body: string;
  created_at: string;
};

export type DomainContext = {
  domain_type: "platform_tenant" | "registered_domain";
  registrable_domain: string;
  platform_suffix: string | null;
  hosting_provider: { name: string | null; contact: string | null };
  registrar: { name: string | null; contact: string | null };
  registration_date: string | null;
  registration_relevant: boolean;
};
