# MAegis

**Moving an existing Docker desktop workspace to a Linux server?** Follow the [private server migration guide](docs/server-migration.md) before starting a new database.

MAegis is a private brand-abuse monitoring console for one operator and one client. It tracks suspicious domains, records evidence and scores, and supports manual review. See the [development plan](docs/development-plan.md) for the rollout, verification results and remaining operational work.

![MAegis social preview](public/og.png)

## Windows desktop review

Open **MAegis** from the desktop to launch the built console in Chrome. The shortcut uses this repository, the compiled web assets, Node and the Python environment in `work/phase1`. Run `desktop/install.ps1` to recreate a missing shortcut after a build.

With Docker Desktop running, close the console and run `.\work\phase1\Scripts\python.exe desktop/monitor.py` from the repository root to enable or update Docker monitoring. The first run imports the local workspace once and activates the unchanged Superbet, NetBet and Betano starter projects. Later runs respect pauses. The API listens on loopback port 3186. The **maegis-desktop** services continue after Chrome closes while Docker is running and the computer is awake. Stop or restart the group in Docker Desktop.

**Initial discovery** starts automatically when you activate a Docker monitoring project or change its protected name, market, keywords or official domains. Four stages run independently. MAegis rechecks saved public hostnames from the same workspace, runs the project’s scheduled public feeds, asks crt.sh for current certificates and those expired within 30 days, and checks the latest daily CT snapshot. Private imports and case notes from other projects are excluded. The daily connector keeps one validated archive in its temporary directory for reuse while the worker runs. Industry keyword suggestions in the form are optional. A partial stage means at least one check failed or coverage was incomplete. Discovery shows provider details. On an active project, select **Retry incomplete checks** to queue only the partial stages. Completed stages and certificate recovery progress are preserved. Later successful scheduled checks also clear the corresponding partial status. Drafts and paused projects stay idle.

**Projects** shows check status and the next due time. Active projects read recent urlscan reports (30 days, up to three pages per cycle with a saved cursor), [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), [Phishing Army](https://www.phishing.army/downloads/) and the [DNSniffer daily export](https://www.dnsniffer.com/guides/how-to-get-newly-registered-domains) every 15 minutes by default. The daily export mixes certificate and zone data. It does not imply malicious activity or a verified registration date. A separate desktop worker checks crt.sh for both keyword matches and brand labels across domain endings. If one search times out or returns a gateway error, it retries with the alternate expiration filter and keeps results from the working search. An HTTP 200 response with no rows or only certificates that expired before the recovery window triggers a check with the other expiration filter. If both keyword plans return empty results or fail with transient HTTP or network errors, MAegis also tries a narrower prefix search. The initial and scheduled desktop sweeps share a single crt.sh request queue. After a failed network poll the queue waits 30 seconds, or at least five minutes for access or rate-limit errors. Longer numeric Retry-After delays take priority. Prefix results are saved while the original search stays pending. Even a genuinely empty search can remain flagged as unverified. MAegis tracks gaps per project and search, requests historical records on recovery, and ignores certificates that expired before the gap. A partial response stays flagged until the pending search succeeds. Retries reuse recent successful searches. After more than two polling intervals without a check, the worker requests history from the last check, including certificates that expired during downtime. If both searches fail, recovery retains the oldest outstanding gap. Live and daily CT run independently while crt.sh is unavailable. The worker waits up to five minutes between sweeps and skips healthy projects until their normal interval elapses (15 minutes by default). Long provider responses can delay a sweep.

**Discovery → Live CT · Let’s Encrypt** follows the [names tiles](https://github.com/FiloSottile/sunlight/blob/main/names-tiles.md) for all usable [Sycamore and Willow](https://letsencrypt.org/docs/ct-logs/) partitions listed by Chrome. MAegis refreshes the catalog every six hours and checks the logs about every 20 seconds. Previously sampled partitions start after the last saved full tile. New partitions start with the latest complete tile and any partial tail. This does not reconstruct the earlier sampling period. Every active project shares one names feed. Matching happens locally. Names are unverified leads.

Each partition saves its exact next entry in the same transaction as observations and incident changes. Restarts, pauses and failed downloads retain the cursor. Recovery processes up to 48 tiles per partition per round and retries missing entries without skipping ahead. Recovery depends on the provider continuing to serve the missing tiles. Project counts include log entries across partitions, which may contain the same certificate. Discovery shows pending entries relative to the most recent checkpoint and the compressed payload volume of committed batches, excluding failed transfers, HTTP overhead and other feeds. Budget roughly 1.3–1.6 GB/day under measured conditions, with higher usage during recovery.

**Incidents → Hosting and Page type** filters the whole queue before pagination. Combine a platform such as Cloudflare Pages with a page type, or select **Hide parked** to keep unknown pages visible. Campaign selection respects both filters. Hosting uses known hostname suffixes such as pages.dev and workers.dev. Custom domains appear under Other domains unless the hostname identifies a supported platform.

Page types describe the latest available urlscan landing-page evidence. The desktop worker keeps a category from the scan title and response status without saving the raw title. Older findings can use saved title cues. Missing evidence stays Unknown. An archived page can change, and a parked page can become active. Select a page type in the incident panel to save an audited override, or choose **Reset to automatic** to return to the latest scan. Classification leaves incident decisions and risk scores unchanged.

**Discovery → Page history · urlscan** automatically checks Unknown findings while desktop monitoring runs. Each minute it can send up to 50 hostnames already observed by public sources in active projects to urlscan's archive search. It never visits the sites or submits scans. Manual-only imports and analyst labels are excluded. Disable Page history or urlscan to stop lookups.

Incidents show the newest usable archived title or HTTP status classification for the exact landing hostname, with a scan date and report link when available. Existing labels take precedence. Scores and incident statuses stay unchanged. Archive access may cover only 30 days. Missing evidence leaves the finding Unknown for a weekly retry. Matches refresh after 30 days.

**Discovery → Page history · Wayback Machine** checks one public hostname at a time for active desktop projects. The worker searches the Internet Archive CDX index for the last 12 homepage records and uses the newest eligible HTML capture on the exact hostname. For a successful page it reads only the archived title from a bounded response and verifies the capture date. Archived error status codes can identify unavailable or blocked pages. The worker never follows redirects, runs scripts, or submits a site for archiving. It saves the category, date and capture reference. Analyst labels, local page evidence and urlscan classifications take priority. Historical pages may predate the current owner. Disable this source independently in Discovery.

**Incidents → Shared screenshot and Suspected app download** are overlapping filters under Review priority. Desktop visual monitoring reads public urlscan screenshots and uses local Tesseract OCR (included in the Docker image). Each project is checked separately, excluding official domains and listed affiliates. The worker compares the latest eligible capture per hostname using exact image hashes and a conservative layout and color comparison. Both pages must visibly name the brand. Matching designs may be shared marketing templates and do not establish common ownership.

A suspected app download requires visible branding, a short installation or download prompt, app or store language, and supporting context such as a store template, APK reference, reused screenshot or hostname without the brand. The worker never follows download links. It keeps derived fingerprints and scan identifiers, discarding screenshot bytes and OCR text after processing. These checks work without an official reference screenshot. Missing or sparse captures leave gaps.

**Incidents → Review priority** orders the full filtered queue by review priority, then risk. Review first highlights critical cases, threat or screenshot matches, analyst-confirmed concerns, and recent account, download or higher-intent branding evidence. Watch groups inactive and editorial pages unless stronger signals take priority. Standard covers the remaining open queue. Resolved keeps closed and false-positive decisions separate. Page changed is an overlapping filter showing dated transitions from parked, unavailable or coming-soon pages to visible content. The panel explains the reason and dates. These labels do not change risk scores or analyst decisions.

**Operator language** flags a prominent brand in a public landing title alongside gaming terms and an official claim, registration or online-play language. Online play alone with gaming terms requires a brand of at least five characters. This can surface domains without the brand in their name. Editorial and affiliate wording exclude this rule. Operators may be legitimate. Verify ownership before acting.

**Page monitoring** uses desktop urlscan page history to recheck public inactive and blocked findings daily, subject to provider availability. MAegis compares dated public reports on the same hostname without visiting sites. No report means no inferred change. A page becoming accessible is evidence for review and does not establish impersonation. Analyst category overrides take precedence.

**Projects → Market search** compares a proposed protected name with saved observations, incidents and official hosts. Choose a country to prioritize local wording and country signals. Use the resulting name and market in a new project without automatically adding any domains to its official scope. Results are limited to the first 100 matching hosts.

For Romania and Global, the Docker desktop build also checks a local index of [OSIM trademark bulletins](https://www.osim.ro/marci-buletinul-oficial-de-proprietate-industriala). This works with all external search options unchecked and requires no API key. The separate trademarks container downloads public issues independently of user searches. It has no project data volume. It keeps only searchable publication fields, the source link and the PDF page. The first backfill targets up to 120 monthly issues and 30 recent application issues, spaced 90 seconds apart. This can take several hours and several GB of downloads. After a pass the indexer waits 12 hours before checking again. Previously downloaded daily records remain searchable.

The interface reports indexed issues and distinguishes registration publications from filings. It matches normalized text in the mark field. The index is partial and can miss marks without a readable name, logo-only marks, other spellings, updates and international rights. Classes shown come from readable first-page headings. Check the original PDF and current registers before acting on a result.

External searches are optional. Editing the name switches them off. The urlscan option checks up to 100 public reports from the last 30 days. The separate registration and business option sends the name or generated domains to the following services.

- GLEIF checks legal entity names by legal address. Apple checks software names and publishers in the selected store. Global uses the US store as a sample. Missing listings do not establish non-use.
- IANA identifies registry RDAP services. MAegis checks common country suffixes plus .com and .net, including joined and hyphenated spellings. Google DNS provides fallback evidence. A negative DNS response cannot establish availability. Confirm price, eligibility, reservations and availability directly with a registrar. For Romania use the RoTLD links.
- Trademark review includes links to TMview, WIPO and selected national offices. To enable automatic EU searches, obtain access to [TMview Search](https://dev.euipo.europa.eu/product/tmview-search_100/api/tmview-search). Provide MAEGIS_EUIPO_CLIENT_ID and MAEGIS_EUIPO_CLIENT_SECRET to the Docker Compose environment and recreate the API service. Keep credentials outside version control. The connector checks up to 20 results from EUIPO and participating national or regional EU offices. Global covers this same collection. Non-EU markets require manual review. Check international designations, status and similar marks for relevant goods and services before making decisions. No search provides legal clearance.

**Incidents → Campaign** groups findings by infrastructure, matching screenshots and naming patterns.

**Infrastructure** uses the last 30 days of public urlscan search reports collected during regular monitoring (up to 1,000 per brand per search type). Two or more incident hosts in one project must share a branded redirect destination, a specific tracking parameter and value on branded landing pages, or both a public IP and an identical branded title. Official domains and configured affiliates are excluded. Shared hosting alone is insufficient. Groups may overlap and expire as reports age. Open a group to review the supporting urlscan reports. Coverage depends on public scans. Grouping does not change scores or confirm impersonation.

**Matching screenshots** tracks visual similarity. Choose **Review screenshot group** on a row to see a group of hosts linked by reciprocal screenshot matches in the same project. Similarity groups may include indirect links. A finding can belong to both a naming group and a screenshot group. If membership changes before you link a selection, refresh the queue and review the updated group. Select a campaign or use **Review campaign** beside a finding. Search and status filters narrow the selection across pages. Select up to 100 open, unlinked incidents per action, adjust the checkboxes, then create an investigation or add them to an existing one. Repeat for larger groups. Linking preserves individual incident statuses. Campaigns suggest related names and do not establish common ownership.

**Observed domains → Possible campaigns** groups two or more unique hostnames within one project using a shared naming pattern. Select a pattern to review its members, then filter by finding status or source. Each # represents one digit. A numbered series keeps its domain ending, digit count and separators. Projects with an official numbered domain that splits the brand across the dot also recognize their specific mirror format. Other groups collect regional variants, repeated letters, local transpositions or gambling-specific endings. Additional review groups include the same brand across domain endings and combinations with app, login or betting terms. The latter preserve explicit country markers. Short names with both letters and digits require an exact label or a separated activity term. Ambiguous numeric extensions stay separate. Groups are computed from saved names, including names with no incident. They do not merge cases, change risk scores or establish who runs a site.

**Detector 3.1** uses certificate observations to flag narrowly defined brand variants for review. These include matching regional labels, repeated final letters on country domains, adjacent letter swaps in the project market and selected gambling terms for betting projects. These rules require a brand of at least six characters and exclude official and affiliate domains. A qualifying variant reaches the review threshold without adding points for each duplicate sighting. A certificate does not prove a site is active or infringing. Check **Meets rules without incident** for older matches before opening a case.

**Visual website similarity** runs hourly for active, monitored desktop projects with an official domain. The worker searches public urlscan archives for a reference on one official hostname or its www variant, rotating domains between searches. It refreshes automatic references after 24 hours. Under **Observed domains → Visual reference**, you can override this with a trusted PNG or JPEG viewport screenshot (up to 5 MiB and 12 megapixels). Exclude personal data. MAegis keeps a 64 × 48 color thumbnail fingerprint, dimensions ratio and file hash locally, without saving the original upload.

The worker considers the latest 5,000 project urlscan observations, checks up to six landing-page captures per batch and runs every 15 minutes while work remains. It requests archived images only and never visits or submits candidate sites. Missing captures, sparse pages, incompatible viewport shapes and inaccessible references limit coverage. Official hosts and listed affiliates are excluded. A layout and color score of 84/100 or higher flags a possible match for review. This provisional threshold is separate from incident risk and does not establish impersonation. Check the evidence timeline before taking action.

**Discovery → Historical CT · crt.live** reads the [free hostname API](https://crt.live/about) during the initial public reports scan and refreshes completed platforms every 12 hours. MAegis sends the normalized brand label to crt.live for substring matching under pages.dev, vercel.app, netlify.app, workers.dev, github.io and web.app. It reads up to 1,000 records per platform per scheduled check and resumes unfinished pages from saved cursors. The archive includes historical names and may revise first-seen dates as it backfills. A match does not establish current activity or abuse. This source is independent of crt.sh and cannot search across arbitrary registered domains. Disable it in Discovery to stop these requests.

**Discovery → Daily CT · CertStream** is an independent desktop feed. It uses The Hacker’s Choice CertStream dumps converted to Parquet by [xfox25](https://huggingface.co/datasets/xfox25/ct-daily-domains) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). MAegis filters and normalizes these names locally and applies the same project exclusions and incident scoring as other passive sources. A match is a lead for review. The worker checks hourly and starts with the latest completed UTC day. After downtime it advances one published day per sweep. If an archive is absent from the listing, MAegis records the date, continues processing later days and returns to the missing archive when published. A failed first check retains the first day due across restarts. Allow several hundred MB per daily file, shared across projects processing the same day. Files are temporary. Disable this source in Discovery to stop future downloads. The daily dataset cannot guarantee coverage of every issuance.

Review **Discovery → Certificate Transparency → Project coverage** separately. Both searches depend on crt.sh, so outages and incomplete indexing can still leave gaps. A completed project check only covers the scheduled reports. These checks do not visit candidate sites. The sources can lag, miss names or include legitimate sites. Verify the official domains under **Edit scope**. Review stronger leads in **Open queue**, weaker matches in **Observed domains**, and provider failures in **Discovery**. Historical disputes remain separate.

Free desktop sources include the [CERT Polska Warning List](https://cert.pl/en/warning-list/), [PhishTank](https://phishtank.org/developer_info.php) verified online feed and [SafeBet.ai, Romania's gambling blacklist, address by address](https://safebet.ai/ro/data/#blacklist). The latter is a dated secondary copy of the ONJN list. The console displays its checked date under Discovery. Treat it as licensing context only. PhishTank and SafeBet refresh every 12 hours. An additional [urlscan page title search](https://docs.urlscan.io/pages/search-api-reference) runs every six hours and retains the landing hostname, scan reference, time and matching brand. It does not store raw page titles. Title mentions alone appear in Observed domains for review. Phishing feeds can overlap and do not provide independent confirmation of abuse.

The Docker volume `maegis-desktop_workspace` holds the current SQLite database after activation. Preserve it when updating. The original `%LOCALAPPDATA%\MAegis\workspace.sqlite` remains a pre-monitoring snapshot. Keep the databases and `monitor.key` private. MAegis does not encrypt them. Without Docker activation, the shortcut starts a temporary local API for manual review only. Use **Check domains** in that mode, or **Observed domains** with monitoring, to import up to 500 names or URLs at once. Only normalized hostnames are saved from manual imports.

## Market and campaign review

Choose **Country or region** per project. Global is the default. The Romanian starter projects use RO, and UK maps to GB. Copies and templates retain the market. Verified affiliate hosts are exact matches and stay private to their original project. They remain eligible for alerts.

All projects retain worldwide monitoring. **Observed domains** shows market clues from domain endings and selected country or currency terms. Built-in language rules cover Romanian, English, German, French, Spanish, Portuguese, Italian, Polish, Dutch and Turkish vocabulary in selected markets. Add project keywords for other languages and markets. Search and filter by signal to review offers paired with account access or downloads, affiliate and editorial language, and reports across source groups. Copies of the same feed do not multiply risk points. Title processing retains rule labels instead of raw text. These are review clues, not proof of location, authorization or abuse. Saved findings keep historical scores.

### Leads without a brand in the hostname

Choose **Projects → No brand in hostname** for saved leads where the normalized protected name is absent across all hostname labels. The stricter **No project keywords** view also excludes hosts containing configured project terms. The filters ignore case, dots and hyphens and skip official assets. Lookalikes and reported mentions are labeled separately. Public URL paths are checked locally for whole brand tokens of at least four characters. Queries and fragments are ignored. Only the matching host, scan reference, time and brand marker are retained for these path leads. A title or path mention alone does not open a finding.

**Observed domains → Meets rules without incident** shows saved leads that qualify under the current detector and have no existing incident. A urlscan landing title with the current brand and a country clue matching the hostname ending can qualify even when the title mentions a review. Non-editorial titles with account access or app download language can also qualify. These signals qualify for manual review at 45 points and do not establish that the website copied the brand. Official domains, listed affiliate hosts and affiliate language are excluded from this title rule. Select **Create incident** to retain the saved title evidence without activating a paused desktop project. Activation rechecks saved observations and skips domains with existing decisions.

Rules also check explicit app and official-site claims, brand-like shared hosting addresses and numbered betting brand variants. No website visit is required.

Detector 2.9 evaluates saved evidence within one project and hostname. A brand title can qualify alongside an exact brand hostname, a promotional cue, a phishing listing, a certificate for a brand-bearing hostname or another matching scan on a different UTC day. Repeated title checks require distinct public scan IDs. Renewals alone never qualify. The combined decision retains both supporting observations and raises the score to the review threshold when needed. A promotional title can also describe a legitimate offer. Inspect the evidence before taking action.

Compound labels can include up to three complete action or project words and a number of up to six digits. Betting projects also recognize multilingual access terms outside their configured market. Official domains stay excluded. These rules identify leads for investigation and do not verify page contents.

## Current milestone

The repository implements the first production-shaped vertical slice:

- single-owner access, server-bound tenant scope and searchable monitoring projects with editable multi-domain scope, reusable templates and per-project queues;
- targeted Certificate Transparency and passive urlscan metadata search, durably rotating DNS and RDAP candidate sweeps, and a streaming CZDS zone-file adapter;
- IDNA normalization, Unicode confusable checks, edit distance, shared-hosting and deceptive-subdomain detection, registry-wildcard suppression, deterministic scoring, and explicit score contributions;
- durable observations, candidates, incidents, evidence, connector checkpoints, audit events, and PostgreSQL jobs;
- tenant-scoped incident APIs and an interactive analyst console;
- API-backed incident evidence timelines, assignment, severity/status decisions, rationale capture, and audited triage;
- RDAP enrichment jobs and a separately containerized page-capture utility with SSRF controls;
- fail-soft A/AAAA/CNAME/MX/NS/TXT, RDAP, and TLS certificate enrichment with public-IP enforcement and deterministic rescoring;
- Docker Compose, CI, unit tests, health checks, and operational documentation.
- a small-VM profile with a TLS console, private API and PostgreSQL, Alembic migrations, worker heartbeats, and a backup script.

Generated lookalikes cover alternate TLDs, omissions, duplications, transpositions, keyboard substitutions and insertions, ASCII homoglyphs, vowel substitutions, affixes, pluralization, hyphenation, and brand-keyword combinations. Mutation families and TLDs are interleaved so the bounded pool remains diverse. Per-brand cursors fully rotate the pool instead of repeatedly scanning the same prefix. RDAP checks identify registrations before DNS or web content appears and emit only candidates inside the configurable freshness window (90 days by default).

The near-zero-cost defaults generate at most 750 candidates per brand and check 20 RDAP candidates per selected brand per cycle. Tune `MAEGIS_MAX_GENERATED_CANDIDATES`, `MAEGIS_DISCOVERY_RDAP_BATCH_SIZE`, and `MAEGIS_FRESH_REGISTRATION_MAX_AGE_DAYS` to match the public RDAP service's limits. Registered domains without a usable registration event, old registrations, and unregistered candidates remain outside the fresh-registration incident path.

Live connectors are intentionally best effort. CZDS files require approved access, URLhaus polling is unavailable, public RDAP services enforce rate limits, and the included CT search adapter should be replaced by a dedicated checkpointed CT monitor as volume grows.

## Start a monitoring project

1. Open **Projects → New project** in the private console. Give the project a display name. Each project has one protected name, which defaults to the display name. Add optional keywords.
2. Paste up to 500 official domain entries, separated by commas or new lines. Use bare hostnames. Review the normalized list. Official domains and their subdomains are excluded from alerts. Resolve invalid entries and explicitly confirm any scope shared with another project.
3. Choose **Save draft** to defer monitoring. To activate, confirm authorization and choose **Start monitoring**. The first check is queued for an available worker cycle. You can open the queue immediately. Check status and the last successful run appear on the project row.
4. Use **Edit scope** to change domains, or **Pause** to stop automatic checks for one project. Archived projects remain searchable. Restoring one leaves monitoring off.

**Duplicate settings** and **Save as template** reuse only the protected name and keywords. You can mark a template as the default. Each new project starts with an empty domain list and no findings or history. Use the switcher in a queue or case to search by project, protected name or official domain. Each project remembers its queue filters for the browser session.

## Tune domain findings

Under **Projects → Edit scope**, add distinctive words that someone impersonating this project might use, such as a local billing term. In a project for Nordhaven, adding `factura` raises `nordhaven-factura.test` from 22 to 48 points. This crosses the 45-point review threshold. The same word alone cannot open a finding. Duplicate terms count once. Custom terms need at least three letters or digits and at least one letter.

Rules 2.5 check observed hostnames for the protected name, close spellings, digit and Unicode lookalikes, and complete official addresses embedded under a different suffix. They also recognize names spread across adjacent labels, typos joined to risk terms and qualifying labels from other official domains in the same project. A matching term can be separate or joined directly to the name. Short names and short spelling variants require more evidence. Official hosts and their subdomains stay out of automatic review. A malicious source verdict still needs a match to the project. Known hosting suffixes and registry endings are excluded from keyword matching.

### Review missed matches

1. Open **Projects → Observed domains** or use the same link in a project queue. The page rechecks all saved observations for the project in batches of 100 distinct domains. It uses current rules, the project’s current scope and saved source evidence. Each domain shows its strongest single observation, with registration age evaluated at the time of that observation.
2. Start with **Needs review** for unlinked matches, including names below the automatic alert threshold and records with incomplete evidence. Expand **Why this result?** to see the reasons. A name inside a longer word can appear here without contributing any points.
3. Choose **All observed** to include official names, unrelated records and existing findings. Search by Unicode name, ASCII hostname or source. **Queue analysis** starts the usual manual submission workflow. **View finding** opens an existing decision.
4. Choose **Recheck** after a scope change or to include newer sightings. An interrupted read reports an incomplete recheck. Each completed review holds the project’s domain summaries in browser memory. Large histories can take longer to load.

Rechecking uses saved observations only. It makes no domain requests, creates no jobs and leaves old score snapshots and decisions intact. Rule changes do not automatically promote historical records. Sources can miss domains, and names discarded before ingestion are absent from this view. The [triage tests](services/api/tests/test_domain_triage.py) and [coverage tests](services/api/tests/test_detection_coverage.py) exercise synthetic cases offline.

## Replay published disputes

Open **Investigations → Published disputes**. The private console includes twelve [source-linked WIPO decisions](services/api/app/published_cases.py). Five cases involve a Romanian domain or Romanian branding. Seven international Betano decisions provide comparisons. Every row links to the original decision, with disputed hostnames shown as plain text. One transfer was by consent. The records describe historical proceedings and make no claim about present site activity.

Compare scores from the brand alone and with the editable keyword list. Clear the keywords to repeat the baseline. This is a retrospective hostname test with an empty allowlist, no external lookups and no registration, website or reputation evidence. The score does not incorporate the panel’s decision. A name could qualify for an alert here even if a live source never returned it. The selected records contain no representative sample of benign activity, so these results cannot estimate overall detection accuracy.

The owner-only POST endpoint at `/api/v1/published-cases` accepts up to 30 keywords. It never writes to the project, investigation or background job tables. The records are curated and do not update automatically.

## Work with investigations

- In a project queue, select one or more findings. Keep the suggested title or edit it and choose **Create investigation**. Choose an existing case in the destination menu to add findings to it. A finding can belong to only one open investigation in the same project.
- Alternatively, go to **Investigations → New investigation**, choose the project, and enter a suspicious domain or URL with an optional note. Matching open work is reused. Each submission is recorded. Submitting a domain leaves the official domain list untouched.
- Search investigations by project, title or domain. Open one to see its linked findings, score changes, evidence hashes, notes and decisions. The automatic case severity follows the highest effective severity among its findings. An explicit override remains in effect until you select **Automatic**.
- Assigning a case leaves its status unchanged. Save a decision or close the investigation with a reason. Closing preserves finding decisions and links. Subsequent scores flag the case for review. Reopening requires a reason and is unavailable while a linked finding belongs to another open investigation. A closed finding also requires an explicit reopen action.

## Run and review

- In **Projects**, choose the check interval and opt into high and critical alerts. **Inbox** shows a daily UTC summary. **Discovery** shows waiting and failed enrichment jobs, with an audited manual retry.
- Choose **Export CSV** on a project to download the whole findings queue, including older results. In an investigation choose **Download report · JSON** for the timeline, decisions, score versions and evidence hashes, or **Print / PDF** for a readable summary.
- See the [operations runbook](docs/operations.md) for installing the backup timer, testing restoration and verifying the deployment before a seven-day trial.

## Architecture

```mermaid
flowchart LR
    CT["CT / urlscan / CZDS"] --> DW["Discovery worker"]
    DG["Generated candidates"] --> DW
    DW --> DE["Detection + scoring"]
    DE --> PG[("PostgreSQL")]
    PG --> API["FastAPI"]
    API --> UI["Analyst console"]
    PG --> EW["Enrichment jobs"]
    EW --> RDAP["RDAP / DNS"]
```

The control plane is a modular monolith. Discovery and page capture run independently because their dependencies and failure modes differ. A transactional job table provides durable work without adding Kafka or Redis to the first release.

## Run locally

1. Copy `.env.example` to `.env`. Set `MAEGIS_OWNER_EMAIL` to your lowercase login and replace both secret placeholders. Use independent random values for `MAEGIS_OWNER_PASSWORD` (at least 16 characters) and `MAEGIS_API_KEY` (at least 32 characters). Keep the tenant ID unchanged for an existing installation.
2. Start the stack:

   ```bash
   docker compose up --build
   ```

3. Open the console at `http://localhost:3000` and sign in at the browser prompt with the owner email and password. Local ports bind to loopback. The API docs are at `http://localhost:8000/docs`. The migration service runs before the API and worker.

For a separate read-only demo, start the web server with `MAEGIS_DEMO=true` and no `MAEGIS_API_URL`. A configured API always takes precedence. Outages never load reference cases.

The API examples below assume that `MAEGIS_API_KEY` and `MAEGIS_OWNER_EMAIL` are exported in your shell. The browser only needs the owner credentials.

For development outside Docker use Python 3.12, PostgreSQL and Node 22.13 or later. Run `python -m pip install -e "./services/api[test]" ./services/capture` and `python -m alembic -c services/api/alembic.ini upgrade head` at the repository root with the configured database. Start `python -m uvicorn app.main:app` and `pnpm dev` in separate terminals. Start `python -m app.worker` only when ready for monitoring.

### Register a monitored brand

```bash
curl -X POST http://localhost:8000/api/v1/brands \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $MAEGIS_API_KEY" \
  -H "X-User-Email: $MAEGIS_OWNER_EMAIL" \
  -d '{
    "name": "Example Company",
    "official_domains": ["example.com"],
    "trademarks": ["Example"],
    "keywords": ["login", "support"],
    "permitted_variations": [],
    "legitimate_interest_confirmed": true
  }'
```

The discovery worker polls enrolled brands and retains only relevant observations. Put approved `*.zone.gz` files under `data/czds/`; full zone contents are streamed and are not inserted into PostgreSQL.

### Enroll the Romanian operational catalog

MAegis includes a reviewed catalog of 32 high-value Romanian and Romanian-international brands. It spans banking, energy, technology, retail, logistics, healthcare, aviation, property, and manufacturing. Official domains are allowlisted assets; inclusion does not imply that abuse has occurred.

Enroll missing catalog entries for the configured tenant. Repeating enrollment preserves edited scopes and paused or archived projects. Use the project editor to review overlapping domains.

```bash
docker compose exec api python -m app.seed_brands
```

Use `--paused` to prepare the records without live polling, or repeat `--brand KEY` to enroll a subset. The equivalent administrator API is `GET /api/v1/brand-catalog` followed by `POST /api/v1/brand-catalog/enroll` with legitimate-interest confirmation. To respect a small operational budget, discovery rotates through five brands every 15 minutes by default; both values are configurable with `MAEGIS_DISCOVERY_BRAND_BATCH_SIZE` and `MAEGIS_DISCOVERY_POLL_INTERVAL_SECONDS`.

### Submit a live finding manually

```bash
curl -X POST http://localhost:8000/api/v1/submissions \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $MAEGIS_API_KEY" \
  -H "X-User-Email: $MAEGIS_OWNER_EMAIL" \
  -d '{"brand_id":"BRAND_ID","value":"example-login.com","request_capture":false}'
```

The response contains the normalized domain, risk, confidence, severity, detector version, and every score contribution.

The enrichment worker stores each DNS, RDAP, and TLS result independently. Retrieve the evidence timeline with `GET /api/v1/incidents/{id}/evidence`. DNS records pointing to non-public space remain visible as evidence, but MAegis will not establish a TLS connection to those addresses.

For an operational deployment, use `deploy/compose.production.yml` and follow [the operations runbook](docs/operations.md). The dashboard refreshes every minute and reports queue availability, worker status and source results separately.

## Safety defaults

- Page capture is a standalone utility. The operational API refuses capture requests until a consumer exists.
- Private, loopback, link-local, reserved, credential-bearing, non-HTTP, and nonstandard-port targets are rejected.
- Redirects and subresources are validated independently.
- Capture does not enter credentials, submit forms, accept downloads, or preserve sessions.
- Detection is evidence, not an accusation. Analyst confirmation and takedown remain manual.
- Tenant scope is applied server-side to operational queries.

Read [the architecture decisions](docs/architecture.md), [threat model](docs/threat-model.md), and [operations runbook](docs/operations.md) before enabling live monitoring.

## Tests

```bash
pnpm install --frozen-lockfile
pnpm typecheck
pnpm lint
pnpm test
python -m pytest services/api
python -m unittest discover -s services/capture
```

The integration suite uses SQLite locally unless `MAEGIS_TEST_DATABASE_URL` is set to a dedicated PostgreSQL test database. It creates and removes an isolated schema per test. CI runs PostgreSQL tests, builds the private stack and checks a controlled source and API outage without starting live discovery.

For the optional browser test, install the API test dependencies and Python Playwright, build the console with `pnpm build`, then run `python tests/project_browser.py` from the repository root with Chrome installed. The test starts both services on loopback with temporary credentials and SQLite. It times three ten-domain launches, edits and pauses a project, verifies settings reuse, and checks grouping, search, notes and decisions across an API restart. It never starts the discovery worker.

For a PostgreSQL recovery drill, run `python tests/restore_roundtrip.py` with `MAEGIS_TEST_DATABASE_URL` pointing to a dedicated loopback PostgreSQL test server. The test needs matching `pg_dump` and `pg_restore` tools on PATH and permission to create two disposable databases. It compares ten history tables and removes only those test databases.
