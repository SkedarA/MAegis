import { backendHeaders, backendUrl } from "../incidents/shared";

export async function forwardProject(request: Request, path: string) {
  const url = backendUrl("/api/v1/" + path);
  if (!url) return Response.json({ error: "Projects require the private console" }, { status: 409 });
  try {
    const response = await fetch(url, {
      method: request.method,
      headers: backendHeaders(request, { "Content-Type": "application/json" }),
      body: request.method === "GET" ? undefined : await request.text(),
      cache: "no-store",
      signal: AbortSignal.timeout(path.startsWith("projects/market-") ? 30000 : 10000),
    });
    const data = await response.json();
    if (!response.ok) {
      const error = typeof data.detail === "string" ? data.detail
        : data.detail?.[0]?.msg ?? "Check project settings";
      return Response.json({ error }, { status: response.status });
    }
    return Response.json(data, { status: response.status, headers: { "Cache-Control": "no-store" } });
  } catch {
    return Response.json({ error: "Project service unavailable" }, { status: 503 });
  }
}
