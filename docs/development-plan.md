# MAegis development plan

**Goal** — One operator can open a monitoring project for one client, protect multiple official domains, and manage several investigations per project. The operator can explain what was checked, what failed, and why a case was closed.

Reviewed on 16 December 2026 against [595f38a](https://github.com/SkedarA/MAegis/commit/595f38a837ed1598ddd6b908e54bf4e0d86b22d9). The review and verification baseline describe that commit. The Phase 1–4 checklists track the subsequent local implementation.

## What the first release should feel like

1. **Open a project.** Choose **New project**, type a name, and paste official domains, one per line or comma-separated. Use a saved template or defaults. Preview the normalized list, duplicates, conflicts with other projects, and invalid rows. Confirm the scope, then start monitoring or save a draft.
2. **Find work.** The home screen shows recent and pinned projects, open investigations, unreviewed findings, and the last successful check for each project. A keyboard-accessible switcher searches project names and domains. Opening a project restores its last queue filters.
3. **Investigate.** Select one or more findings and choose **New investigation** or **Add to existing**. Alternatively, start with a suspicious domain and a note. Preselect the current project. Show matching open work before creating anything. Keep suspicious submissions separate from the official allowlist.
4. **Decide.** Review evidence, record a rationale, and choose a disposition. Related findings share one investigation timeline. Show the machine score alongside the operator's decision. New evidence creates a visible update for review and preserves the decision.
5. **Resume or report.** Reopen a case by link, search, or recent activity. Export an investigation summary with timestamps, sources, evidence hashes, and the decision history. Pause or archive a project without losing its cases.

### Proposed acceptance targets

| Task | Target for the first release | How to verify |
| --- | --- | --- |
| Start a project with ten valid domains | Under 60 seconds from **New project** to a saved project with a queued first check | Time three runs with a prepared list. Measure external lookups separately. |
| Open an investigation from the queue | At most two actions with a suggested title and current project selected | Select a finding, then create the investigation. Repeating the action opens the existing case. |
| Resume work | Recent project or case opens in one selection | Reload and reopen a saved link. Verify project, scope and history. |
| Trust the queue | All findings searchable, including older results beyond the first 500 | Seed 600 findings across two projects and compare counts, filters, exports and navigation with database results. |
| Recover after interruption | No lost decisions, duplicate active findings or permanently stuck jobs | Restart during work, replay the input, then restore a backup into a disposable database and compare records. |

These are first-release targets. The Phase 2 checks below cover automated project creation and queue pagination. Human onboarding time and external lookup latency remain unmeasured.

## What to keep and what to change

Keep the React console, FastAPI service, SQLAlchemy models, PostgreSQL queue, and deterministic scoring. Keep the existing tenant boundary and configure one client. Use one private operator login. Defer customer provisioning, billing, team invitation flows, extra infrastructure and AI summaries. Keep the catalog optional so a new installation starts with the client's actual scope.

| Priority | Evidence from the repository | Operational consequence |
| --- | --- | --- |
| Release blocker | The [production worker](../deploy/compose.production.yml#L65) joins only an internal network. [Docker documents that this network has no external gateway](https://docs.docker.com/compose/how-tos/networking/#internal-networks). | The checked-in configuration gives the worker no direct route to external sources. Confirm with a deployment test. |
| Release blocker | [The proxy](../app/api/incidents/shared.ts#L25) can default to administrator. [API permissions](../services/api/app/security.py#L18) use headers and do not consult the stored account's role or active flag. | Changing a team record alone cannot be relied on to revoke access. Require verified owner identity for the private installation. |
| Release blocker | [The queue proxy](../app/api/incidents/route.ts) returns demo mode on a configured API error. [The home page](../app/page.tsx#L149) contains fixed source counts and lag. Its banner treats a fresh heartbeat as healthy even when the worker reports degradation. | An outage can leave reference cases on screen alongside a live status. Separate demo data, API availability, worker status and source success. |
| Daily workflow | [The creation form](../app/operations-console.tsx#L71) sends one domain and sets confirmation automatically. [The API](../services/api/app/main.py#L144) accepts a list on creation but only edits monitoring status. | A second official domain needs an editable scope. An official domain currently suppresses matching alerts, so adding it is a consequential action. |
| Daily workflow | [Manual submission](../services/api/app/main.py#L228) reuses the candidate but always inserts an incident. [Rediscovery and enrichment](../services/api/app/worker.py#L139) write the same severity field as triage. | Repeated work splits the history. Background processing can undo a decision. |
| Reliability | [Job processing](../services/api/app/worker.py#L253) commits a running state without a lease. Up to 50 jobs run after source polling, followed by a default 15-minute sleep. [Brand rotation](../services/api/app/brand_schedule.py) lives in memory. | New work can wait behind polling. A crash can strand a job or restart the rotation unfairly. |
| Coverage | [Observation uniqueness](../services/api/app/models.py#L87) excludes brand and domain. [Certificate observations](../services/api/app/connectors.py#L42) can share the same source payload across several names. | One record can suppress a different name or a match in another project. Preserve each distinct association while deduplicating replays. |
| Capability gaps | The worker skips capture jobs, the [capture utility](../services/capture/capture.py) takes CLI arguments, and URLhaus is absent from [the polling loop](../services/api/app/worker.py#L152). | Keep these controls unavailable until a test proves that an enabled integration delivers evidence or reports a failure. |

## Data model and transition

Use the existing records where they already represent the right thing. Keep the portfolio, monitoring configuration and investigation history distinct.

| Record | Purpose and proposed change |
| --- | --- |
| Client | Bind the existing tenant ID to the private installation. No client picker. |
| Project | Add a stable ID, display name, lifecycle, timestamps and optional template reference. One project starts with one protected brand. Allow more brand records in the same project when distinct names need monitoring. |
| Protected brand and official domains | Keep the current matching name and domain list initially. Add a project reference. Keep project display names independent of detection terms. Audit added and removed domains. Surface the existing subdomain allowlist behavior in the preview. |
| Finding | Keep the existing incident ID and evidence links. Present it as a finding in the queue. Enforce one active finding per tenant, brand and normalized candidate. Record repeat observations and link earlier closed findings. |
| Investigation | Add a project-scoped case with title, status, severity override, rationale, timestamps and timeline. Link several findings to one investigation. Initially allow a finding in only one open investigation. Keep previous closed associations. |
| Evidence and decisions | Keep evidence on the finding. Reference it from case events. Keep versioned score snapshots and append decision events with actor, reason and time. Derive effective severity from an explicit override when present. |

**Migration sequence.** Introduce Alembic and baseline the existing schema, which currently uses `create_all`. Test both a fresh database and an upgrade from a populated copy. Back up first. Add nullable references, create one default project per existing brand, and backfill without changing incident IDs or enabling paused monitoring. Keep untouched alerts in the inbox. Preserve reviewed cases, notes and audit links. Flag duplicate active cases for review before enforcing uniqueness. Verify row counts, original links and a restore before requiring the new references.

**Scope rules.** Derive project membership on the server and enforce it on detail views, notes, search, exports and case links. Allow an official domain to be shared only after explicit confirmation. Removing a domain changes future matching and preserves past evidence. Templates copy settings only. Never copy findings, credentials, decisions or monitoring history.

## Delivery order

### 1. Establish a trustworthy private installation

- [x] Fix the time-dependent RDAP test with an injected clock. Cover the 90-day boundary and day 91. Resolve the Cloudflare type errors and run type checking plus capture tests in CI.
- [x] Add PostgreSQL integration tests and a migration baseline. Start with a synthetic owner, two projects' worth of brand data and mocked source responses. Keep live polling off in tests.
- [x] Restrict the console to the configured owner, bind the tenant on the server, and remove production role fallbacks. Hide team administration for the single-operator profile. Retain a separate, explicitly enabled read-only demo.
- [x] Configure worker egress, keep PostgreSQL private, simulate a source outage on loopback and show real connector data and refresh time.
- [ ] Verify the production Compose stack on a Docker host. The CI smoke test has been added. Confirm TLS and owner login before use with client data.

**Done when** a clean installation can authenticate the owner, run a controlled check and show its result. A failed check displays the failure, an API outage never shows sample cases, and missing identity cannot read or change client data.

### 2. Ship the project launcher and multi-domain editor

- [x] Add the project model, migration, create/edit/archive operations and a searchable project list. Preserve existing links. Add a project switcher to the queue and case workspace.
- [x] Replace the single-domain form with paste, validation and preview. Normalize case, trailing dots and internationalized names consistently. Highlight duplicates, shared scope and subdomain coverage. Require explicit confirmation before monitoring starts.
- [x] Support saved defaults and **Duplicate settings**. Add editable keywords and protected names. Queue an initial check on activation, show progress, and make retries safe. Keep a project usable while checks run.
- [x] Use server-side project filters, stable pagination and totals. Offer both **All projects** and project-specific views. Keep paused and archived work searchable.

**Done when** the ten-domain timing test passes, an operator can add or remove a domain without recreating a project, and pausing one project leaves another running. Copying settings produces an empty inbox.

**Local verification.** The [browser test](../tests/project_browser.py) timed three ten-domain projects from opening the editor to seeing a queued check. Each automated run finished in under one second using prepared lists, local Chrome and disposable SQLite. This excludes worker execution. The [API tests](../services/api/tests/test_private_workflow.py) exercise migration, independent project state, overlapping scope, replay handling and a 600-finding queue on SQLite and PostgreSQL. Production deployment remains a separate check.

### 3. Ship investigations and preserve decisions

- [x] Unify manual submission and worker ingestion around the same candidate and active-finding rules. Protect concurrent retries in PostgreSQL. Reuse an existing open case and retain a separate submission event.
- [x] Add grouped investigations, search, notes and an evidence timeline. Support creation from selected findings or a suspicious domain. Prevent cross-project links. Allow closing one case without changing unrelated findings.
- [x] Separate calculated severity from analyst overrides. Preserve the Unicode form, detector version, score explanation and evidence references on each rescore. Show what changed since the previous review.
- [x] Make assignment and status changes explicit. Record decision history and offer a deliberate reopen action when new evidence arrives on a closed case.

**Done when** one project contains two independent investigations, one with several findings. Repeated submission creates no duplicate open work. Rescoring, refreshing and restarting preserve the decision, rationale and all evidence.

**Local verification.** The investigation tests cover two independent cases, cross-project rejection, historical links, saved decisions, stale reviews and a rescore after closure. The PostgreSQL suite exercises concurrent manual and worker submissions. The Chrome workflow tests a grouped investigation and a separate domain submission in one project. It checks notes and decisions after an API restart with the same disposable database.

### 4. Prove the system can run unattended

- [x] Process queued work independently of the discovery sleep. Add job leases, expiration recovery, bounded retries, a failed-job view and per-project scheduling. Persist rotation across restarts. Track oldest queued job, last successful check and next scheduled run.
- [x] Test replay of a source record with multiple names and overlapping projects. Ensure domain parsing, allowlists and case context agree for internationalized names, hosted subdomains and compound suffixes.
- [x] Add a daily digest and optional high-priority notifications with duplicate suppression. Start with an in-app inbox. Add an external channel only after its destination is configured and tested.
- [x] Export a case report and a project CSV. Automate backups, check integrity, restore a disposable copy and document the recovery procedure.
- [ ] Verify the production Compose backup and systemd timer on the deployment host. Run the [seven-day private trial](operations.md#seven-day-private-trial) before relying on the system for daily work.

**Done when** a restart mid-job recovers cleanly, a source outage is visible, the restored database matches the original case histories, and a sample report can be traced back to the stored evidence.

**Local verification.** Tests cover interrupted jobs, expired claims, operator retries, persisted rotation, inbox deduplication, exports and recovery from a simulated source outage. A synthetic PostgreSQL dump restored into a separate database matched ten history tables. Browser tests cover both downloads, retrying a simulated failure and reading a notice. Production scheduling and the private trial remain pending.

## Verification baseline

| Check | Result on the reviewed commit |
| --- | --- |
| Web lint, production build and rendered-route tests | Lint and build passed. 12 of 12 tests passed. These tests mainly cover rendering and unconfigured behavior. |
| TypeScript without emission | Three errors in [db/index.ts](../db/index.ts) and [worker/index.ts](../worker/index.ts) for Cloudflare runtime types. |
| API tests on Python 3.13 | 42 of 43 passed. The [fixture dated 28 July 2026](../services/api/tests/test_connectors.py#L82) aged out of the default 90-day window. |
| Capture | Four validation tests passed with dependencies installed directly. Local package installation failed because setuptools discovered both `capture` and `test_capture`. No browser was launched. |
| Offline lifecycle check | With in-memory SQLite and mocked DNS and RDAP, submitting the same example twice produced one candidate, two incidents and two jobs. Manual creation recorded `rules-1.0` while the detector was `rules-2.2`. Enrichment changed a critical decision to low. |
| Deployment | Docker was unavailable. Production networking, PostgreSQL concurrency, restore and live integrations remain unverified. No live monitoring was started. |

## Original pull request outline

1. **Repeatable checks.** Fix the dated test fixture, TypeScript setup and capture packaging. Run all three test suites and type checking in CI. Verify the same results with a future test date.
2. **Private workflow baseline.** Introduce PostgreSQL integration tests and a versioned database baseline. Exercise a synthetic submission through triage and mocked enrichment. Require duplicate submission and severity preservation regression tests to pass. Require a verified owner for operational requests.
3. **Reliable status.** Test the production network with a controlled outbound endpoint. Show live, degraded, unavailable and explicit demo states independently. Verify that a configured API failure never replaces client data with examples.

The original duplicate submission and severity regressions have passing tests. Phase 3 added shared finding identity rules and separate severity overrides.
