import { backendHeaders, backendUrl } from "../incidents/shared";

export async function GET(request: Request) {
  const url = backendUrl("/api/v1/analysts");
  if (!url) return Response.json({ mode: "demo", me: null, analysts: [] });
  try {
    const response = await fetch(url, { headers: backendHeaders(request), cache: "no-store", signal: AbortSignal.timeout(7000) });
    const body = await response.json();
    if (!response.ok) throw new Error("Accounts unavailable");
    return Response.json({ mode: "live", ...body }, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return Response.json({ mode: "unavailable", error: "Operational API unavailable" }, { status: 503, headers: { "Cache-Control": "no-store" } });
  }
}
