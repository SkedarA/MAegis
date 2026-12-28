import { timingSafeEqual } from "node:crypto";
import { Buffer } from "node:buffer";

export function demoEnabled() {
  return process.env.MAEGIS_DEMO === "true" && !process.env.MAEGIS_API_URL;
}

export function ownerAccess(request: Request) {
  const email = process.env.MAEGIS_OWNER_EMAIL?.trim().toLowerCase();
  const password = process.env.MAEGIS_OWNER_PASSWORD;
  if (!email || !password || password.length < 16 || password.startsWith("replace-") ||
      !process.env.MAEGIS_API_URL || !process.env.MAEGIS_API_KEY || password === process.env.MAEGIS_API_KEY) {
    return 503;
  }
  const supplied = Buffer.from(request.headers.get("authorization") ?? "");
  const expected = Buffer.from("Basic " + Buffer.from(email + ":" + password).toString("base64"));
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return 401;

  if (!["GET", "HEAD"].includes(request.method)) {
    const origin = request.headers.get("origin");
    const allowed = process.env.MAEGIS_CONSOLE_ORIGIN || new URL(request.url).origin;
    if (origin !== allowed || request.headers.get("x-maegis-request") !== "console") return 403;
  }
  return 200;
}
