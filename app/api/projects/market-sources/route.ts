import { forwardProject } from "../proxy";

export function POST(request: Request) {
  return forwardProject(request, "projects/market-sources");
}
