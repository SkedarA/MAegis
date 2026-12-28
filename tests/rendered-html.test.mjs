import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

// Tests always control their environment and never contact configured services.
process.env.MAEGIS_DEMO = "true";
delete process.env.MAEGIS_API_URL;
import test from "node:test";

async function request(path = "/", init) {
  const workerUrl = new URL("../dist/server/index.js", import.meta.url);
  workerUrl.searchParams.set("test", `${process.pid}-${Date.now()}`);
  const { default: worker } = await import(workerUrl.href);
  return worker.fetch(new Request(`http://localhost${path}`, init ?? { headers: { accept: "text/html" } }), { ASSETS: { fetch: async () => new Response("Not found", { status: 404 }) } }, { waitUntil() {}, passThroughOnException() {} });
}

test("renders the operational analyst console", async () => {
  const response = await request();
  assert.equal(response.status, 200);
  const html = await response.text();
  assert.match(html, /MAegis/i);
  assert.match(html, /Brand risk command/i);
  assert.doesNotMatch(html, /bitdefender-download\.com/i);
  assert.match(html, /Source health/i);
  const demo = await request("/api/incidents");
  const payload = await demo.json();
  assert.equal(payload.mode, "demo");
  assert.ok(payload.incidents.some((row) => row.domain === "bitdefender-download.com"));
  assert.match(html, /New findings/i);
  assert.match(html, /Unassigned/i);
  assert.match(html, /Incident review queue|Real brand-abuse cases/i);
  assert.doesNotMatch(html, /codex-preview|react-loading-skeleton/i);
});

test("evidence route has a safe unconfigured fallback", async () => {
  const response = await request("/api/incidents/demo/evidence");
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { mode: "demo", evidence: [] });
});

test("runtime route fails closed when the private worker is unconfigured", async () => {
  const response = await request("/api/runtime");
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { mode: "demo", worker: null });
});

test("live queue labels do not claim detections are verified", async () => {
  const page = await readFile(new URL("../app/queue-workspace.tsx", import.meta.url), "utf8");
  assert.match(page, /Unconfirmed detections waiting for first review/);
  assert.match(page, /Incident review queue/);
});

test("dedicated incident workspace renders as a separate route", async () => {
  const response = await request("/incidents/demo-case");
  assert.equal(response.status, 200);
  assert.match(await response.text(), /Preparing analyst workspace/);
});

test("account and domain-context routes fail closed without a private API", async () => {
  const accounts = await request("/api/accounts");
  assert.deepEqual(await accounts.json(), { mode: "demo", me: null, analysts: [] });
  const context = await request("/api/incidents/demo/context");
  assert.deepEqual(await context.json(), { context: null });
});

test("manual analysis is read-only when the operational API is absent", async () => {
  const brands = await request("/api/brands");
  assert.deepEqual(await brands.json(), { mode: "demo", brands: [] });
  const submission = await request("/api/submissions", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ brandId: "demo", value: "example.test" }),
  });
  assert.equal(submission.status, 409);
});

test("triage route refuses mutations without a private API", async () => {
  const response = await request("/api/incidents/demo/triage", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status: "investigating", severity: "high", rationale: "Analyst review" }),
  });
  assert.equal(response.status, 409);
  assert.deepEqual(await response.json(), { error: "Demo is read-only" });
});

test("operational console routes render their dedicated workspaces", async () => {
  for (const [path, title] of [
    ["/brands", "Protected brands"],
    ["/projects", "New project"],
    ["/investigations", "Investigations"],
    ["/inbox", "Inbox"],
    ["/discovery", "Discovery control"],
    ["/audit", "Audit trail"],
    ["/settings", "Operational settings"],
  ]) {
    const response = await request(path);
    assert.equal(response.status, 200, path);
    assert.match(await response.text(), new RegExp(title, "i"), path);
  }
});

test("operational read routes fail closed without the private API", async () => {
  const expected = [
    ["/api/connectors", { mode: "demo", connectors: [] }],
    ["/api/audit", { mode: "demo", events: [] }],
    ["/api/operations", { mode: "demo", summary: null }],
    ["/api/settings", { mode: "demo", settings: null }],
  ];
  for (const [path, body] of expected) {
    const response = await request(path);
    assert.equal(response.status, 200, path);
    assert.deepEqual(await response.json(), body, path);
  }
});

test("operational mutations are read-only without the private API", async () => {
  for (const path of ["/api/brands/demo", "/api/connectors/demo", "/api/accounts/demo"]) {
    const response = await request(path, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: false, active: false, monitoring_enabled: false }),
    });
    assert.equal(response.status, 409, path);
  }
});

const owner = "owner@example.test";
const password = "only-used-in-a-local-fixture";
const authorization = "Basic " + Buffer.from(owner + ":" + password).toString("base64");

function configureOwner() {
  delete process.env.MAEGIS_DEMO;
  process.env.MAEGIS_API_URL = "http://backend.test";
  process.env.MAEGIS_API_KEY = "service-fixture";
  process.env.MAEGIS_OWNER_EMAIL = owner;
  process.env.MAEGIS_OWNER_PASSWORD = password;
  process.env.MAEGIS_CONSOLE_ORIGIN = "http://localhost";
}

test("private console requires a configured owner on pages and API routes", async () => {
  delete process.env.MAEGIS_DEMO;
  delete process.env.MAEGIS_API_URL;
  assert.equal((await request("/")).status, 503);
  configureOwner();
  for (const path of ["/", "/incidents", "/discovery", "/projects", "/api/projects", "/investigations", "/api/investigations", "/api/incidents", "/api/brands"]) {
    const response = await request(path, { headers: { "oai-authenticated-user-email": owner } });
    assert.equal(response.status, 401, path);
    assert.match(response.headers.get("www-authenticate"), /Basic/);
  }
  assert.equal((await request("/", { headers: { authorization: "Basic invalid" } })).status, 401);
  const home = await request("/", { headers: { authorization, accept: "text/html" } });
  assert.equal(home.status, 200);
  assert.doesNotMatch(await home.text(), /Analyst team|bitdefender-download|14,829|service-fixture/);
  for (const headers of [{ authorization }, { authorization, origin: "https://other.test", "x-maegis-request": "console" }]) {
    assert.equal((await request("/api/brands", { method: "POST", headers })).status, 403);
  }
});

test("configured outages never return demo data and live calls use server identity", async (t) => {
  configureOwner();
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push({ url, headers: new Headers(init.headers) });
    if (url.endsWith("/runtime/worker")) return Response.json({ fresh: true, status: "degraded" });
    if (url.endsWith("/brands")) return Response.json([]);
    throw new Error("simulated outage");
  });
  const headers = { authorization, "x-role": "viewer", "x-tenant-id": "other" };
  for (const path of ["/api/incidents", "/api/connectors", "/api/operations", "/api/settings", "/api/accounts", "/api/audit"]) {
    const response = await request(path, { headers });
    assert.equal(response.status, 503, path);
    assert.equal((await response.json()).mode, "unavailable");
  }
  const health = await request("/api/runtime", { headers });
  assert.equal((await health.json()).worker.status, "degraded");
  const saved = await request("/api/brands", {
    method: "POST", headers: { ...headers, origin: "http://localhost", "x-maegis-request": "console" }, body: "{}",
  });
  assert.equal(saved.status, 200);
  assert.ok(calls.length > 0);
  for (const call of calls) {
    assert.equal(call.headers.get("x-user-email"), owner);
    assert.equal(call.headers.get("x-api-key"), "service-fixture");
    assert.equal(call.headers.get("x-tenant-id"), null);
    assert.equal(call.headers.get("authorization"), null);
  }
});

test("project mutations and scoped queues use the private service identity", async (t) => {
  configureOwner();
  const id = "215fdc7c-323d-4c3f-a77a-d0748a3c4553";
  const headers = { authorization, origin: "http://localhost", "x-maegis-request": "console" };
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const target = new URL(url);
    calls.push({ target, init });
    if (target.pathname === "/api/v1/queue") {
      return Response.json({ items: [], totals: { total: 60 }, size: 50 });
    }
    if (init.method === "PUT") return Response.json({ detail: "Confirm shared scope" }, { status: 409 });
    return Response.json({ id });
  });
  const path = "/api/projects/" + id;
  assert.equal((await request(path, { method: "PATCH", headers: { authorization } })).status, 403);
  const body = JSON.stringify({ action: "pause" });
  assert.equal((await request(path, { method: "PATCH", headers, body })).status, 200);
  assert.equal(calls[0].target.pathname, "/api/v1/projects/" + id);
  assert.equal(calls[0].init.body, body);
  const conflict = await request(path, { method: "PUT", headers, body: "{}" });
  assert.equal(conflict.status, 409);
  assert.equal((await conflict.json()).error, "Confirm shared scope");
  const params = new URLSearchParams({ project_id: id, page: "2", view: "New", query: "a & b" });
  const queue = await request("/api/incidents?" + params + "&tenant_id=ignored", { headers });
  assert.deepEqual(await queue.json(), { mode: "live", incidents: [], totals: { total: 60 }, size: 50 });
  assert.equal(calls[2].target.pathname, "/api/v1/queue");
  assert.equal(calls[2].target.search, "?" + params);
  for (const { init } of calls) {
    const identity = new Headers(init.headers);
    assert.equal(identity.get("x-user-email"), owner);
    assert.equal(identity.get("x-api-key"), "service-fixture");
    assert.equal(identity.get("authorization"), null);
  }
});
