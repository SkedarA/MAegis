import { forwardProject } from "../../projects/proxy";

type Context = { params: Promise<{ id: string }> };

async function change(request: Request, context: Context) {
  const { id } = await context.params;
  if (!/^[a-f0-9-]{36}$/i.test(id)) return Response.json({ error: "Invalid investigation" }, { status: 400 });
  return forwardProject(request, "investigations/" + id);
}

export { change as GET, change as PATCH };
