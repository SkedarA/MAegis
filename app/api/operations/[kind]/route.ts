import { forwardProject } from "../../projects/proxy";

type Context = { params: Promise<{ kind: string }> };

export async function GET(request: Request, context: Context) {
  const { kind } = await context.params;
  if (kind !== "jobs" && kind !== "inbox") return new Response(null, { status: 404 });
  const page = new URL(request.url).searchParams.get("page") || "1";
  return forwardProject(request, kind + "?page=" + encodeURIComponent(page));
}

export async function POST(request: Request, context: Context) {
  const { kind } = await context.params;
  if (kind !== "jobs" && kind !== "inbox") return new Response(null, { status: 404 });
  const id = new URL(request.url).searchParams.get("id") ?? "";
  if (!/^[\da-f-]{36}$/i.test(id)) return Response.json({ error: "Invalid record" }, { status: 400 });
  return forwardProject(request, kind + "/" + id + (kind === "jobs" ? "/retry" : "/read"));
}
