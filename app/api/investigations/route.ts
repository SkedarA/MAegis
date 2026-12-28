import { forwardProject } from "../projects/proxy";

export function GET(request: Request) {
  const input = new URL(request.url).searchParams;
  const params = new URLSearchParams();
  for (const key of ["project_id", "finding_id", "domain", "query", "status"]) {
    const value = input.get(key);
    if (value) params.set(key, value);
  }
  return forwardProject(request, "investigations?" + params);
}

export function POST(request: Request) {
  return forwardProject(request, "investigations");
}
