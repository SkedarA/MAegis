import { forwardProject } from "../proxy";

type Context = { params: Promise<{ id: string }> };

async function change(request: Request, context: Context) {
  const { id } = await context.params;
  if (!/^[a-f0-9-]{36}$/i.test(id)) return Response.json({ error: "Invalid project" }, { status: 400 });
  return forwardProject(request, "projects/" + id);
}

export { change as PUT, change as PATCH };
