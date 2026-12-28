import { demoEnabled, ownerAccess } from "./app/owner";

export function proxy(request: Request) {
  if (demoEnabled()) {
    if (["GET", "HEAD"].includes(request.method)) return;
    return Response.json({ error: "Demo is read-only" }, { status: 409 });
  }
  const status = ownerAccess(request);
  if (status === 200) return;
  const headers = new Headers({ "Cache-Control": "private, no-store" });
  if (status === 401) headers.set("WWW-Authenticate", 'Basic realm="MAegis", charset="UTF-8"');
  return Response.json({ error: status === 503 ? "Private console is not configured" : "Owner access required" },
    { status, headers });
}
