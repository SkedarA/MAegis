import { forwardProject } from "../../proxy";

export async function GET(request: Request, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  if (!/^[a-f0-9-]{36}$/i.test(id)) return Response.json({ error: "Invalid project" }, { status: 400 });
  const input = new URL(request.url).searchParams;
  const params = new URLSearchParams();
  for (const key of ["after", "through"]) {
    const value = input.get(key);
    if (value) params.set(key, value);
  }
  return forwardProject(request, "projects/" + id + "/observations?" + params);
}

export { GET as POST };
