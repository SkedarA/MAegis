import { backendHeaders, backendUrl } from "../../../incidents/shared";

type Context = { params: Promise<{ kind: string; id: string }> };

export async function GET(request: Request, context: Context) {
  const { kind, id } = await context.params;
  if (!/^[\da-f-]{36}$/i.test(id) || (kind !== "case" && kind !== "project")) {
    return new Response(null, { status: 404 });
  }
  const report = kind === "case";
  const url = backendUrl("/api/v1/" + (report ? "investigations/" + id + "/report" : "projects/" + id + "/export"));
  if (!url) return new Response("A private console is required.", { status: 409 });
  try {
    const response = await fetch(url, {
      headers: backendHeaders(request), cache: "no-store", signal: AbortSignal.timeout(60000),
    });
    if (!response.ok) return new Response("Export unavailable.", { status: response.status });
    return new Response(response.body, { headers: {
      "Content-Type": report ? "application/json" : "text/csv; charset=utf-8",
      "Content-Disposition": 'attachment; filename="maegis-' + kind + "-" + id + (report ? '.json"' : '.csv"'),
      "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    } });
  } catch {
    return new Response("Export unavailable.", { status: 503 });
  }
}
