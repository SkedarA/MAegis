import { forwardProject } from "../../proxy";

export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  if (!/^[a-f0-9-]{36}$/i.test(id)) return Response.json({ error: "Invalid project" }, { status: 400 });
  return forwardProject(request, "projects/" + id + "/visual-reference");
}
