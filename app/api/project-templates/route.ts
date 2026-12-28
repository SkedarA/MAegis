import { forwardProject } from "../projects/proxy";

export function POST(request: Request) {
  return forwardProject(request, "project-templates");
}
