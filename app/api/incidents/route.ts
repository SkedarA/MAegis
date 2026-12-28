import { seededIncidents } from "./demo";
import { backendHeaders, backendUrl, toConsoleIncident, type ApiIncident } from "./shared";

export async function GET(request: Request) {
  const input = new URL(request.url).searchParams;
  const params = new URLSearchParams();
  for (const key of ["project_id", "page", "view", "query", "include_campaigns", "campaign", "categories", "hosting", "page_type", "priority"]) {
    if (input.get(key)) params.set(key, input.get(key)!);
  }
  const url = backendUrl("/api/v1/queue?" + params);
  if (!url) return Response.json({ mode: "demo", incidents: seededIncidents });

  try {
    const response = await fetch(url, {
      headers: backendHeaders(request),
      cache: "no-store",
      signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) throw new Error(`Backend returned ${response.status}`);
    const { items, totals, size, campaigns, eligible, categories } = await response.json();
    const incidents = (items as ApiIncident[]).map((row) => toConsoleIncident(row));
    return Response.json({ mode: "live", incidents, totals, size, campaigns, eligible, categories }, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return Response.json({ mode: "unavailable", error: "Operational API unavailable" }, { status: 503, headers: { "Cache-Control": "no-store" } });
  }
}
