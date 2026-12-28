import { forwardProject } from "./proxy";

export function GET(request: Request) {
  return forwardProject(request, "projects");
}

export function POST(request: Request) {
  return forwardProject(request, "projects");
}
